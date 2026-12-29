"""Fail-closed GitHub OAuth / GitHub App OAuth org-membership gate with multi-org session scoping."""
from __future__ import annotations

import base64
import hashlib
import hmac
import ipaddress
import json
import logging
import re
import secrets
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any
from urllib.parse import quote, urlencode, urlparse

import httpx
from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import JSONResponse, RedirectResponse
from pydantic import BaseModel, Field
from sqlalchemy import and_, delete, event, func, or_, select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from roe_bisect.backend_settings import clear_backend_settings_cache, is_org_agy_allowed
from roe_bisect.config import Settings
from roe_bisect.custom_domain_service import (
    find_active_custom_domain_org,
    normalize_host_header,
)
from roe_bisect.d1_dialect import db_cache_scope, db_cache_scope_for_engine
from roe_bisect.db import get_db
from roe_bisect.github_app import (
    create_github_client,
    has_configured_github_app,
    has_effective_oauth_credentials,
    resolve_effective_oauth_credentials,
    resolve_github_app_install_url,
)
from roe_bisect.github_client import normalize_org_role
from roe_bisect.models import (
    AuthHandoffNonce,
    GitHubTeam,
    GitHubUser,
    McpSetupCode,
    McpToken,
    Organization,
    OrgMembership,
    Repo,
    TeamMembership,
)
from roe_bisect.org_service import (
    _displace_stale_org_login_collision,
    get_user_org_membership,
    list_user_orgs,
    serialize_org_summary,
    update_org_installation_permissions,
    upsert_org_from_installation,
    upsert_org_membership,
)

logger = logging.getLogger(__name__)

SESSION_COOKIE = "bisect_session"
STATE_COOKIE = "bisect_oauth_state"
SETUP_STATE_COOKIE = "bisect_setup_state"
SETUP_TOKEN_HEADER = "x-bisect-setup-token"
ACTIVE_ORG_HEADER = "x-bisect-org"
RESOLVED_ORG_HEADER = "X-Bisect-Resolved-Org"
STATE_TTL_SECONDS = 600
HANDOFF_TTL_SECONDS = 60
MCP_TOKEN_PREFIX = "bmcp_"
MCP_SETUP_CODE_PREFIX = "bsetup_"
MCP_GH_TOKEN_TTL_DAYS = 14
MCP_DEFAULT_TOKEN_TTL_DAYS = 90
MCP_SETUP_CODE_TTL_SECONDS = 600
MCP_TOKEN_TTL_SECONDS = MCP_GH_TOKEN_TTL_DAYS * 86400
ORG_REVERIFY_INTERVAL = timedelta(hours=6)
ORG_REVERIFY_GRACE = timedelta(hours=24)
ORG_ROLE_CACHE_TTL_SECONDS = 60.0
# Trigger a single-flight background refresh when a valid positive entry has <20s left
# (age 40-60s). Never extends or serves entries past the strict 60s revocation ceiling.
ORG_ROLE_REFRESH_LEAD_SECONDS = 20.0
_ORG_ROLE_CACHE_MAX_SIZE = 512
_ORG_ROLE_MAX_CONCURRENT_REFRESHES = 16
_org_role_cache_lock = threading.Lock()
_org_role_cache_gen = 0
_org_role_refresh_seq = 0
_org_role_refreshing: dict[tuple[str, str, str], int] = {}
_org_role_cache: dict[tuple[str, str, str], tuple[float, bool, str | None, bool | None]] = {}

# Process-local TTL cache for DB-backed org + membership snapshot inside request auth middleware.
# Collapses 2-3 serial D1 round-trips per API request to 0 on warm cache (1 combined JOIN on miss).
ORG_CTX_CACHE_TTL_SECONDS = 30.0
_ORG_CTX_CACHE_MAX_SIZE = 512
_org_ctx_cache_lock = threading.Lock()


@dataclass(frozen=True)
class _OrgMemberSnapshot:
    id: int
    github_login: str
    account_type: str
    github_account_id: int | None
    installation_id: int | None
    installation_status: str
    member_role: str | None
    user_gh_id: int | None


# (scope_id, selector_kind, selector_val, login_lower) -> (expires_mono, snapshot)
_org_ctx_cache: dict[tuple[int, str, str, str], tuple[float, _OrgMemberSnapshot]] = {}
# scope_id -> (expires_mono, strict_bool)
_multi_org_strict_cache: dict[int, tuple[float, bool]] = {}


def _clear_org_ctx_cache_for_scope(scope_id: int | None = None) -> None:
    with _org_ctx_cache_lock:
        if scope_id is None:
            _org_ctx_cache.clear()
            _multi_org_strict_cache.clear()
        else:
            stale = [k for k in _org_ctx_cache if k[0] == scope_id]
            for k in stale:
                _org_ctx_cache.pop(k, None)
            _multi_org_strict_cache.pop(scope_id, None)


@event.listens_for(Organization, "after_insert")
@event.listens_for(Organization, "after_update")
@event.listens_for(Organization, "after_delete")
@event.listens_for(OrgMembership, "after_insert")
@event.listens_for(OrgMembership, "after_update")
@event.listens_for(OrgMembership, "after_delete")
def _on_org_membership_table_change(_mapper: object, connection: object, _target: object) -> None:
    engine = getattr(connection, "engine", None)
    _clear_org_ctx_cache_for_scope(db_cache_scope_for_engine(engine) if engine is not None else None)
TOUCH_DEBOUNCE_SECONDS = 60
MCP_HEADER_SAFE_RE = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")
ALLOWED_TRANSPORTS = frozenset({"stdio", "streamable-http"})
GH_CLI_TOKEN_LABEL = "GitHub CLI (gh)"
MUTATING_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})
PUBLIC_API_PATHS = frozenset(
    {
        "/api/auth/login",
        "/api/auth/callback",
        "/api/auth/handoff",
        "/api/auth/logout",
        "/api/auth/me",
        "/api/auth/github-token",
        "/api/auth/mcp-codes/exchange",
        "/api/setup/status",
        "/api/setup/github-manifest/payload",
        "/api/setup/github-manifest/callback",
        "/api/setup/github-install/callback",
        "/api/setup/provider",
        "/api/setup/complete",
    }
)


class MintTokenRequest(BaseModel):
    label: str = Field(default="Personal MCP token", min_length=1, max_length=128)
    ttl_days: int = Field(default=MCP_DEFAULT_TOKEN_TTL_DAYS, ge=1, le=180)


class SetupCodeCreateRequest(BaseModel):
    label: str = Field(default="Local stdio MCP", min_length=1, max_length=128)
    ttl_days: int = Field(default=MCP_DEFAULT_TOKEN_TTL_DAYS, ge=7, le=180)


class SetupCodeExchangeRequest(BaseModel):
    code: str = Field(min_length=12, max_length=256)


class ActiveOrgSwitchRequest(BaseModel):
    org_id: int = Field(ge=1)


GITHUB_AUTHORIZE_URL = "https://github.com/login/oauth/authorize"
GITHUB_TOKEN_URL = "https://github.com/login/oauth/access_token"
GITHUB_API_BASE = "https://api.github.com"


def _b64_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64_decode(token: str) -> bytes:
    pad = "=" * (-len(token) % 4)
    return base64.urlsafe_b64decode(token + pad)


def sign_payload(payload: dict[str, Any], secret: str) -> str:
    body = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
    encoded = _b64_encode(body)
    sig = hmac.new(secret.encode("utf-8"), encoded.encode("ascii"), hashlib.sha256).digest()
    return f"{encoded}.{_b64_encode(sig)}"


def verify_signed_payload(
    token: str | None, secret: str | None, *, now: float | None = None
) -> dict[str, Any] | None:
    if not token or not secret or "." not in token:
        return None
    encoded, provided_sig = token.split(".", 1)
    expected_sig = _b64_encode(
        hmac.new(secret.encode("utf-8"), encoded.encode("ascii"), hashlib.sha256).digest()
    )
    if not hmac.compare_digest(provided_sig, expected_sig):
        return None
    try:
        data = json.loads(_b64_decode(encoded).decode("utf-8"))
    except Exception:
        return None
    if not isinstance(data, dict):
        return None
    exp = data.get("exp")
    ts = time.time() if now is None else now
    if not isinstance(exp, int | float) or exp <= ts:
        return None
    return data


def sanitize_next_path(raw: str | None) -> str:
    if not raw:
        return "/analytics"
    cleaned = raw.strip()
    if (
        not cleaned.startswith("/")
        or cleaned.startswith("//")
        or "\\" in cleaned
        or "\r" in cleaned
        or "\n" in cleaned
    ):
        return "/analytics"
    return cleaned


def is_instance_setup_complete(db: Session | None, settings: Settings) -> bool:
    """Return True when the deployment does not need the first-run BYOVM `/setup` wizard."""
    if settings.deployment_mode == "saas":
        return True
    env_github = bool(settings.has_github_app or settings.github_token)
    env_llm = bool(settings.agy_enabled or any(settings.configured_providers.values()))
    if env_github and env_llm:
        return True
    if db is not None:
        orgs = db.scalars(select(Organization).order_by(Organization.id.asc())).all()
        if orgs:
            return any(bool(o.setup_complete) for o in orgs)
        repo_count = db.scalar(select(func.count(Repo.id))) or 0
        if repo_count > 0:
            return True
    return False


def is_valid_setup_token_request(
    request: Request, settings: Settings, db: Session | None
) -> bool:
    """Return True when request carries a valid `X-Bisect-Setup-Token` while `!setup_complete`."""
    if settings.deployment_mode != "self_hosted":
        return False
    expected = (settings.setup_token or "").strip()
    if not expected:
        return False
    provided = (request.headers.get(SETUP_TOKEN_HEADER) or "").strip()
    if not provided:
        return False
    if not hmac.compare_digest(provided.encode("utf-8"), expected.encode("utf-8")):
        return False
    return not is_instance_setup_complete(db, settings)


def auth_config_error(settings: Settings, db: Session | None = None) -> str | None:
    if not settings.auth_enabled:
        return None
    if not settings.session_secret or len(settings.session_secret.strip()) < 16:
        return "BISECT_SESSION_SECRET must be at least 16 characters when auth is enabled."
    if not has_effective_oauth_credentials(settings, db=db):
        return (
            "GitHub OAuth credentials (GITHUB_OAUTH_CLIENT_ID/SECRET or platform GitHub App) "
            "must be configured when auth is enabled."
        )
    return None


def _normalize_origin(url: str) -> str:
    try:
        parsed = urlparse(url.strip())
        _ = parsed.port
    except ValueError:
        return ""
    if not parsed.scheme or not parsed.netloc:
        return ""
    if (
        parsed.username is not None
        or parsed.password is not None
        or "@" in parsed.netloc
        or any(ch.isspace() for ch in parsed.netloc)
    ):
        return ""
    return f"{parsed.scheme.lower()}://{parsed.netloc.lower()}"


def is_trusted_proxy_request(request: Request, settings: Settings) -> bool:
    """Return True iff the direct peer IP belongs to `settings.trusted_proxy_networks`."""
    nets = settings.trusted_proxy_networks
    if not nets:
        return False
    client = getattr(request, "client", None)
    peer = (getattr(client, "host", None) or "").strip()
    if not peer:
        return False
    if peer == "testclient":
        # Starlette TestClient uses literal peer host "testclient"; treat as loopback only
        # when loopback (127.0.0.1) is explicitly included in trusted_proxy_networks.
        peer_ip: ipaddress.IPv4Address | ipaddress.IPv6Address = ipaddress.IPv4Address("127.0.0.1")
    else:
        try:
            peer_ip = ipaddress.ip_address(peer)
        except ValueError:
            return False
        if isinstance(peer_ip, ipaddress.IPv6Address) and peer_ip.ipv4_mapped is not None:
            peer_ip = peer_ip.ipv4_mapped
    return any(peer_ip in net for net in nets)


def _select_rightmost_header_value(raw: str | None, hops: int) -> str:
    text = (raw or "").strip()
    if not text:
        return ""
    parts = [p.strip() for p in text.split(",") if p.strip()]
    if not parts:
        return ""
    idx = max(0, len(parts) - max(1, int(hops)))
    return parts[idx]


def resolve_trusted_request_host_and_proto(
    request: Request, settings: Settings
) -> tuple[str, str]:
    """Resolve `(host_header, scheme)` trusting `X-Forwarded-*` only from trusted proxies.

    When behind a proxy that appends comma-separated forwarding values, selects the
    rightmost trusted hop (`entries[-trusted_proxy_hops]`) rather than client-controlled `[0]`.
    """
    hops = max(1, int(getattr(settings, "trusted_proxy_hops", 1)))
    trusted = is_trusted_proxy_request(request, settings)
    raw_host = ""
    raw_proto = ""
    if trusted:
        xfh = request.headers.get("x-forwarded-host")
        if xfh:
            raw_host = _select_rightmost_header_value(xfh, hops)
        xfp = request.headers.get("x-forwarded-proto")
        if xfp:
            cand_proto = _select_rightmost_header_value(xfp, hops).lower()
            if cand_proto in ("http", "https"):
                raw_proto = cand_proto
    if not raw_host:
        direct_host = (request.headers.get("host") or "").strip()
        if direct_host and "," not in direct_host:
            raw_host = direct_host
    if not raw_proto:
        scheme = (getattr(request.url, "scheme", None) or "").strip().lower()
        raw_proto = scheme if scheme in ("http", "https") else "http"
    return raw_host.lower(), raw_proto


def resolve_trusted_request_host(request: Request, settings: Settings) -> str:
    """Return the normalized bare hostname from trusted proxy headers or direct Host."""
    raw_host, _ = resolve_trusted_request_host_and_proto(request, settings)
    return normalize_host_header(raw_host)


def is_canonical_allowed_origin(request: Request, settings: Settings) -> bool:
    """Fast DB-free check whether the request `Origin` matches canonical `public_url` or `cors_origins`."""
    origin = request.headers.get("origin")
    if not origin:
        return True
    norm = _normalize_origin(origin)
    if not norm:
        return False
    allowed = {_normalize_origin(settings.public_url)}
    allowed.update(_normalize_origin(o) for o in settings.cors_origin_list)
    allowed.discard("")
    return norm in allowed


def is_allowed_origin(
    request: Request,
    settings: Settings,
    *,
    db: Session | None = None,
    db_factory: Callable[[], Any] | None = None,
) -> bool:
    """Validate mutating request `Origin` against canonical URL, CORS allowlist, or verified custom domain.

    Never blindly adds unverified `X-Forwarded-Host` / `Host` values to the allowed origins set.
    """
    origin = request.headers.get("origin")
    if not origin:
        return True
    norm = _normalize_origin(origin)
    if not norm:
        return False
    if is_canonical_allowed_origin(request, settings):
        return True

    # In hosted SaaS mode, allow verified active custom domains ONLY when the trusted
    # request host matches the Origin host AND is verified active in `organizations`.
    if settings.deployment_mode != "saas":
        return False

    try:
        parsed_origin = urlparse(norm)
        origin_port = parsed_origin.port
    except ValueError:
        return False
    origin_scheme = (parsed_origin.scheme or "").lower()
    if origin_scheme != "https" and settings.cookie_secure:
        return False
    if origin_scheme not in ("http", "https"):
        return False
    origin_host = normalize_host_header(parsed_origin.netloc)
    if not origin_host:
        return False

    trusted_netloc, trusted_proto = resolve_trusted_request_host_and_proto(request, settings)
    trusted_host = normalize_host_header(trusted_netloc)
    if not trusted_host or trusted_host != origin_host or trusted_proto != origin_scheme:
        return False
    default_port = 443 if origin_scheme == "https" else 80
    try:
        parsed_trusted = urlparse(f"{trusted_proto}://{trusted_netloc}")
        trusted_port = parsed_trusted.port
    except ValueError:
        return False
    effective_trusted_port = trusted_port if trusted_port is not None else default_port
    effective_origin_port = origin_port if origin_port is not None else default_port
    if effective_trusted_port != effective_origin_port:
        return False

    if db is not None:
        return find_active_custom_domain_org(db, trusted_host) is not None
    if db_factory is not None:
        gen = db_factory()
        try:
            sess = next(gen)
            return find_active_custom_domain_org(sess, trusted_host) is not None
        finally:
            gen.close()
    return False


def exchange_oauth_code(
    *,
    client_id: str,
    client_secret: str,
    code: str,
    redirect_uri: str,
) -> str:
    resp = httpx.post(
        GITHUB_TOKEN_URL,
        headers={"Accept": "application/json", "User-Agent": "bisect/0.1.0"},
        data={
            "client_id": client_id,
            "client_secret": client_secret,
            "code": code,
            "redirect_uri": redirect_uri,
        },
        timeout=20.0,
    )
    resp.raise_for_status()
    data = resp.json()
    token = data.get("access_token")
    if not token:
        raise ValueError(data.get("error_description") or data.get("error") or "oauth_exchange_failed")
    return str(token)


def _is_personal_account_owner(
    *,
    user_login: str,
    org_login: str,
    user_github_id: int | None,
    org_github_account_id: int | None,
) -> bool:
    """Verify personal (`User`) workspace ownership without recycled-login takeover.

    When the workspace has an immutable numeric `org_github_account_id`, require an exact
    numeric `user_github_id` match (never falling back to mutable login comparison). Only
    legacy rows with `org_github_account_id is None` fall back to case-insensitive login match.
    """
    if org_github_account_id is not None:
        return (
            user_github_id is not None
            and int(user_github_id) == int(org_github_account_id)
        )
    norm_user = (user_login or "").strip().lower()
    norm_org = (org_login or "").strip().lower()
    return bool(norm_user and norm_org and norm_user == norm_org)


def _lookup_user_github_id(db: Session | None, login: str) -> int | None:
    if db is None:
        return None
    cleaned = (login or "").strip()
    if not cleaned:
        return None
    raw = db.scalar(
        select(GitHubUser.github_id).where(func.lower(GitHubUser.login) == cleaned.lower())
    )
    return int(raw) if raw is not None else None


def _displace_stale_login_collision(
    db: Session,
    *,
    login: str,
    incoming_github_id: int,
    exclude_row_id: int | None = None,
) -> None:
    """Preserve prior GitHubUser row(s) with immutable github_id when GitHub recycles a login."""
    candidates = list(
        db.scalars(
            select(GitHubUser).where(func.lower(GitHubUser.login) == login.lower())
        ).all()
    )
    displaced = False
    for stale in candidates:
        if exclude_row_id is not None and stale.id == exclude_row_id:
            continue
        if stale.github_id is not None and int(stale.github_id) == incoming_github_id:
            continue
        suffix = (
            f"#ghid-{stale.github_id}" if stale.github_id is not None else f"#stale-{stale.id}"
        )
        max_prefix = max(1, 128 - len(suffix))
        stale.login = f"{stale.login[:max_prefix]}{suffix}"
        displaced = True
    if displaced:
        db.flush()


def fetch_verified_org_user(
    access_token: str,
    org: str,
    *,
    account_type: str = "Organization",
    github_account_id: int | None = None,
) -> dict[str, Any] | None:
    headers = {
        "Authorization": f"Bearer {access_token}",
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
        "User-Agent": "bisect/0.1.0",
    }
    with httpx.Client(timeout=20.0, headers=headers) as client:
        user_resp = client.get(f"{GITHUB_API_BASE}/user")
        user_resp.raise_for_status()
        user = user_resp.json()
        login = str(user["login"])
        uid = int(user["id"]) if user.get("id") is not None else None

        # Personal (`User`) GitHub accounts do not have `/orgs/{login}/...` endpoints (they 404).
        if str(account_type or "").strip().lower() == "user":
            if not _is_personal_account_owner(
                user_login=login,
                org_login=org,
                user_github_id=uid,
                org_github_account_id=github_account_id,
            ):
                return None
            return {
                "login": login,
                "github_user_id": uid,
                "name": user.get("name"),
                "avatar_url": user.get("avatar_url"),
                "role": "admin",
                "is_admin": True,
                "admin_reason": "org_owner",
                "org": org,
                "account_type": "User",
            }

        mem_resp = client.get(f"{GITHUB_API_BASE}/user/memberships/orgs/{quote(org, safe='')}")
        if mem_resp.status_code != 200:
            return None
        membership = mem_resp.json()
        if str(membership.get("state") or "").lower() != "active":
            return None
        role = normalize_org_role(membership.get("role")) or "member"
        return {
            "login": login,
            "github_user_id": uid,
            "name": user.get("name"),
            "avatar_url": user.get("avatar_url"),
            "role": role,
            "is_admin": role == "admin",
            "admin_reason": "org_owner" if role == "admin" else None,
            "org": org,
            "account_type": "Organization",
        }


_ORIG_FETCH_VERIFIED_ORG_USER = fetch_verified_org_user


def _match_verified_org_from_candidates(
    access_token: str,
    candidates: list[Organization],
) -> tuple[dict[str, Any] | None, Organization | None]:
    """Match the caller's GitHub token against multiple installed orgs in O(1) GitHub requests."""
    headers = {
        "Authorization": f"Bearer {access_token}",
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
        "User-Agent": "bisect/0.1.0",
    }
    with httpx.Client(timeout=15.0, headers=headers) as client:
        user_resp = client.get(f"{GITHUB_API_BASE}/user")
        user_resp.raise_for_status()
        gh_user = user_resp.json()
        login = str(gh_user["login"])
        uid = int(gh_user["id"]) if gh_user.get("id") is not None else None

        org_roles_by_login: dict[str, str] = {}
        has_org_candidates = any(
            str(c.account_type or "Organization").strip().lower() != "user" for c in candidates
        )
        truncated_memberships = False
        if has_org_candidates:
            next_url: str | None = f"{GITHUB_API_BASE}/user/memberships/orgs"
            next_params: dict[str, Any] | None = {"state": "active", "per_page": 100}
            pages_fetched = 0
            max_pages = 10
            while next_url and pages_fetched < max_pages:
                mem_resp = client.get(next_url, params=next_params)
                next_params = None
                pages_fetched += 1
                if mem_resp.status_code != 200:
                    break
                payload = mem_resp.json()
                if not isinstance(payload, list):
                    break
                for entry in payload:
                    if not isinstance(entry, dict):
                        continue
                    if str(entry.get("state") or "").lower() != "active":
                        continue
                    org_obj = entry.get("organization")
                    if not isinstance(org_obj, dict) or not org_obj.get("login"):
                        continue
                    org_roles_by_login[str(org_obj["login"]).strip().lower()] = (
                        normalize_org_role(entry.get("role")) or "member"
                    )
                next_link = (mem_resp.links.get("next") or {}).get("url")
                next_url = str(next_link) if next_link else None
            if next_url is not None:
                truncated_memberships = True

        for cand in candidates:
            if str(cand.account_type or "").strip().lower() == "user":
                if _is_personal_account_owner(
                    user_login=login,
                    org_login=cand.github_login or "",
                    user_github_id=uid,
                    org_github_account_id=cand.github_account_id,
                ):
                    return (
                        {
                            "login": login,
                            "github_user_id": uid,
                            "name": gh_user.get("name"),
                            "avatar_url": gh_user.get("avatar_url"),
                            "role": "admin",
                            "is_admin": True,
                            "admin_reason": "org_owner",
                            "org": cand.github_login,
                            "account_type": "User",
                        },
                        cand,
                    )
            else:
                role = org_roles_by_login.get((cand.github_login or "").strip().lower())
                if role is None and truncated_memberships and cand.github_login:
                    direct_resp = client.get(
                        f"{GITHUB_API_BASE}/user/memberships/orgs/{quote(cand.github_login, safe='')}"
                    )
                    if direct_resp.status_code == 200:
                        direct_data = direct_resp.json()
                        if (
                            isinstance(direct_data, dict)
                            and str(direct_data.get("state") or "").lower() == "active"
                        ):
                            role = normalize_org_role(direct_data.get("role")) or "member"
                if role is not None:
                    return (
                        {
                            "login": login,
                            "github_user_id": uid,
                            "name": gh_user.get("name"),
                            "avatar_url": gh_user.get("avatar_url"),
                            "role": role,
                            "is_admin": role == "admin",
                            "admin_reason": "org_owner" if role == "admin" else None,
                            "org": cand.github_login,
                            "account_type": "Organization",
                        },
                        cand,
                    )
    return None, None


def _upsert_gh_user_record(db: Session, user_data: dict[str, Any]) -> GitHubUser:
    login = str(user_data["login"])
    uid = int(user_data["id"]) if user_data.get("id") is not None else None
    row: GitHubUser | None = None
    if uid is not None:
        row = db.scalar(select(GitHubUser).where(GitHubUser.github_id == uid))
        if row is None:
            by_login = db.scalar(
                select(GitHubUser).where(func.lower(GitHubUser.login) == login.lower())
            )
            if by_login is not None:
                if by_login.github_id is None:
                    row = by_login
                else:
                    # Different immutable GitHub ID owns the old row: displace its stale login
                    # instead of overwriting github_id or transferring its org memberships.
                    _displace_stale_login_collision(
                        db, login=login, incoming_github_id=uid
                    )
    else:
        row = db.scalar(
            select(GitHubUser).where(func.lower(GitHubUser.login) == login.lower())
        )
    if row is None:
        row = GitHubUser(
            github_id=uid,
            login=login,
            name=user_data.get("name"),
            avatar_url=user_data.get("avatar_url"),
            is_bot=False,
            is_org_member=True,
        )
        db.add(row)
        db.flush()
        return row
    if uid is not None and row.login != login:
        _displace_stale_login_collision(
            db, login=login, incoming_github_id=uid, exclude_row_id=row.id
        )
    row.login = login
    if uid is not None and row.github_id is None:
        row.github_id = uid
    if user_data.get("name"):
        row.name = user_data.get("name")
    if user_data.get("avatar_url"):
        row.avatar_url = user_data.get("avatar_url")
    db.flush()
    return row


def fetch_verified_multi_org_user(
    access_token: str,
    db: Session,
    settings: Settings,
    *,
    client: httpx.Client | None = None,
) -> tuple[dict[str, Any], list[tuple[Organization, str]]]:
    """Resolve user identity and all accessible installed orgs via GitHub App OAuth.

    Calls `GET /user` + `GET /user/installations` + per-installed-org role verification.
    Handles personal `User` accounts directly (`user_id == org.github_account_id -> admin`)
    without calling `/orgs/{user}/...`.
    """
    headers = {
        "Authorization": f"Bearer {access_token}",
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
        "User-Agent": "bisect/0.1.0",
    }
    own_client = client is None
    http = client or httpx.Client(timeout=20.0, headers=headers)
    try:
        user_resp = http.get(f"{GITHUB_API_BASE}/user", headers=headers)
        user_resp.raise_for_status()
        user_json = user_resp.json()
        login = str(user_json["login"])
        uid = int(user_json["id"]) if user_json.get("id") is not None else None
        gh_user = _upsert_gh_user_record(db, user_json)

        inst_resp = http.get(
            f"{GITHUB_API_BASE}/user/installations",
            params={"per_page": 100},
            headers=headers,
        )
        installations: list[dict[str, Any]] = []
        if inst_resp.status_code == 200:
            body = inst_resp.json()
            raw_list = body.get("installations") if isinstance(body, dict) else body
            if isinstance(raw_list, list):
                installations = [item for item in raw_list if isinstance(item, dict)]

        accessible: list[tuple[Organization, str]] = []
        seen_org_ids: set[int] = set()
        revoked_org_ids: set[int] = set()

        def _delete_stale_membership(target_org: Organization) -> None:
            db.execute(
                delete(OrgMembership).where(
                    OrgMembership.org_id == target_org.id,
                    OrgMembership.user_id == gh_user.id,
                )
            )
            db.flush()
            invalidate_org_role_cache(target_org.github_login, login)

        def _verify_org_role_live(
            target_org: Organization,
            *,
            norm_type: str,
            prefer_app_check: bool = False,
        ) -> tuple[str | None, bool]:
            """Verify live GitHub membership for `target_org`.

            Returns `(role, definitively_revoked)`:
            - `(role, False)`: GitHub confirmed active membership with `role`.
            - `(None, True)`: GitHub confirmed non-membership / inactive state / user mismatch.
            - `(None, False)`: verification could not complete (transient network/5xx or missing creds).
            """
            if norm_type == "User":
                # Personal account: verify immutable owner ID directly; NEVER hit `/orgs/{user}/...`.
                if _is_personal_account_owner(
                    user_login=login,
                    org_login=target_org.github_login,
                    user_github_id=uid,
                    org_github_account_id=target_org.github_account_id,
                ):
                    return "admin", False
                return None, True

            def _try_app_check() -> tuple[str | None, bool] | None:
                live = check_org_membership_role_for_org(
                    settings,
                    login,
                    org_login=target_org.github_login,
                    account_type="Organization",
                    installation_id=target_org.installation_id,
                    db=db,
                )
                if live is None:
                    return None
                if live[0]:
                    return normalize_org_role(live[1]) or "member", False
                return None, True

            def _try_oauth_check(*, treat_403_as_revoked: bool) -> tuple[str | None, bool]:
                try:
                    mem_resp = http.get(
                        f"{GITHUB_API_BASE}/user/memberships/orgs/{quote(target_org.github_login, safe='')}",
                        headers=headers,
                    )
                except Exception as exc:
                    logger.warning(
                        "Failed live OAuth org membership check for %s in %s: %s",
                        login,
                        target_org.github_login,
                        exc,
                    )
                    return None, False
                if mem_resp.status_code == 200:
                    mem_data = mem_resp.json()
                    if isinstance(mem_data, dict) and str(mem_data.get("state") or "").lower() == "active":
                        return normalize_org_role(mem_data.get("role")) or "member", False
                    return None, True
                if mem_resp.status_code == 404:
                    return None, True
                if mem_resp.status_code in (401, 403):
                    return None, treat_403_as_revoked
                return None, False

            has_app_fallback = bool(
                target_org.installation_id is not None and has_configured_github_app(settings, db=db)
            )
            if prefer_app_check:
                app_res = _try_app_check()
                if app_res is not None:
                    return app_res
                return _try_oauth_check(treat_403_as_revoked=(not has_app_fallback))

            oauth_role, oauth_revoked = _try_oauth_check(
                treat_403_as_revoked=(not has_app_fallback)
            )
            if oauth_role is not None:
                return oauth_role, False
            if has_app_fallback:
                app_res = _try_app_check()
                if app_res is not None:
                    return app_res
            return None, oauth_revoked

        for inst in installations:
            inst_id_raw = inst.get("id")
            account = inst.get("account") or {}
            acct_login = str(account.get("login") or "").strip()
            acct_id_raw = account.get("id")
            acct_type = str(account.get("type") or "Organization")
            if not acct_login:
                continue
            inst_id = int(inst_id_raw) if inst_id_raw is not None else None
            acct_id = int(acct_id_raw) if acct_id_raw is not None else None

            org: Organization | None = None
            if inst_id is not None:
                by_inst = db.scalar(
                    select(Organization).where(Organization.installation_id == inst_id)
                )
                if by_inst is not None and (
                    acct_id is None
                    or by_inst.github_account_id is None
                    or int(by_inst.github_account_id) == acct_id
                ):
                    org = by_inst
            if org is None and acct_id is not None:
                org = db.scalar(
                    select(Organization).where(Organization.github_account_id == acct_id)
                )
            if org is None:
                org = db.scalar(
                    select(Organization).where(
                        func.lower(Organization.github_login) == acct_login.lower(),
                        Organization.github_account_id.is_(None),
                    )
                )
            if org is None:
                if settings.deployment_mode == "saas":
                    org = upsert_org_from_installation(
                        db,
                        github_account_id=acct_id,
                        github_login=acct_login,
                        account_type=acct_type,
                        installation_id=inst_id,
                        status="active",
                        permissions=inst.get("permissions"),
                        settings=settings,
                    )
                else:
                    continue
            else:
                if (
                    org.installation_status != "uninstalled"
                    and acct_id is not None
                    and org.github_account_id is not None
                    and int(org.github_account_id) == acct_id
                    and org.github_login.lower() != acct_login.lower()
                ):
                    _displace_stale_org_login_collision(
                        db,
                        github_login=acct_login,
                        incoming_account_id=acct_id,
                        exclude_org_id=org.id,
                    )
                    org.github_login = acct_login
                    db.flush()
                if inst.get("permissions"):
                    update_org_installation_permissions(org, inst.get("permissions"))

            if org.installation_status == "uninstalled":
                revoked_org_ids.add(org.id)
                continue

            norm_type = "User" if (acct_type.lower() == "user" or org.account_type == "User") else "Organization"
            role, definitively_revoked = _verify_org_role_live(
                org, norm_type=norm_type, prefer_app_check=False
            )

            if role is None:
                revoked_org_ids.add(org.id)
                if definitively_revoked:
                    _delete_stale_membership(org)
                continue

            upsert_org_membership(db, org_id=org.id, user_id=gh_user.id, role=role)
            if org.id not in seen_org_ids:
                seen_org_ids.add(org.id)
                accessible.append((org, role))

        # Verify any remaining DB org memberships not returned by `GET /user/installations`
        # before preserving them, pruning revoked memberships so former members never regain access.
        for existing_org, _existing_role in list_user_orgs(db, login):
            if (
                existing_org.id in seen_org_ids
                or existing_org.id in revoked_org_ids
                or existing_org.installation_status == "uninstalled"
            ):
                continue
            norm_type = "User" if existing_org.account_type == "User" else "Organization"
            verified_role, definitively_revoked = _verify_org_role_live(
                existing_org, norm_type=norm_type, prefer_app_check=True
            )
            if verified_role is not None:
                upsert_org_membership(db, org_id=existing_org.id, user_id=gh_user.id, role=verified_role)
                seen_org_ids.add(existing_org.id)
                accessible.append((existing_org, verified_role))
            else:
                revoked_org_ids.add(existing_org.id)
                if definitively_revoked:
                    _delete_stale_membership(existing_org)

        primary_org, primary_role = accessible[0] if accessible else (None, "member")
        user_payload: dict[str, Any] = {
            "login": login,
            "github_user_id": uid,
            "name": user_json.get("name"),
            "avatar_url": user_json.get("avatar_url"),
            "role": primary_role,
            "is_admin": primary_role == "admin",
            "admin_reason": "org_owner" if primary_role == "admin" else None,
            "org": primary_org.github_login if primary_org is not None else "",
            "active_org_id": primary_org.id if primary_org is not None else None,
            "account_type": primary_org.account_type if primary_org is not None else "Organization",
            "multi_org": True,
        }
        return user_payload, accessible
    finally:
        if own_client:
            http.close()


def extract_bearer_token(request: Request) -> str | None:
    raw = request.headers.get("authorization") or ""
    parts = raw.strip().split(" ", 1)
    if len(parts) != 2 or parts[0].lower() != "bearer":
        return None
    token = parts[1].strip()
    return token or None


def hash_secret(raw: str) -> str:
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def _as_utc(dt: datetime) -> datetime:
    return dt.replace(tzinfo=UTC) if dt.tzinfo is None else dt.astimezone(UTC)


def _sanitize_header_token(raw: str | None) -> str | None:
    if not raw:
        return None
    cleaned = raw.strip()
    return cleaned if MCP_HEADER_SAFE_RE.match(cleaned) else None


def is_org_admin(user: dict[str, Any] | None) -> bool:
    """Return True when the user is a GitHub org owner or a verified member of BISECT_ADMIN_TEAMS."""
    if not user:
        return False
    if normalize_org_role(user.get("role")) == "admin":
        return True
    return user.get("is_admin") is True and user.get("admin_reason") in ("admin_team", "setup_token")


def admin_actor_login(user: dict[str, Any] | None) -> str:
    if user and user.get("login"):
        return str(user["login"])
    return "local"


def _teams_cache_key(admin_teams: frozenset[str]) -> str:
    return ",".join(sorted(admin_teams)) if admin_teams else ""


def _cache_org_membership(
    org: str,
    login: str,
    is_member: bool,
    role: str | None,
    *,
    team_admin: bool | None = None,
    admin_teams: frozenset[str] = frozenset(),
    expected_gen: int | None = None,
) -> None:
    key = (org.lower(), login.lower(), _teams_cache_key(admin_teams))
    now_mono = time.monotonic()
    with _org_role_cache_lock:
        if expected_gen is not None and _org_role_cache_gen != expected_gen:
            return
        if len(_org_role_cache) >= _ORG_ROLE_CACHE_MAX_SIZE and key not in _org_role_cache:
            expired = [k for k, (exp, _, _, _) in _org_role_cache.items() if exp <= now_mono]
            for k in expired:
                _org_role_cache.pop(k, None)
            if len(_org_role_cache) >= _ORG_ROLE_CACHE_MAX_SIZE:
                oldest_key = min(_org_role_cache.items(), key=lambda item: item[1][0])[0]
                _org_role_cache.pop(oldest_key, None)
        _org_role_cache[key] = (now_mono + ORG_ROLE_CACHE_TTL_SECONDS, is_member, role, team_admin)


def invalidate_org_role_cache(org: str, login: str) -> None:
    """Drop any cached live GitHub membership/role and DB org-context entries for a member."""
    global _org_role_cache_gen
    org_l = org.lower()
    login_l = login.lower()
    with _org_role_cache_lock:
        _org_role_cache_gen += 1
        stale = [k for k in _org_role_cache if k[0] == org_l and k[1] == login_l]
        for k in stale:
            _org_role_cache.pop(k, None)
    with _org_ctx_cache_lock:
        stale_ctx = [k for k in _org_ctx_cache if k[3] == login_l]
        for k in stale_ctx:
            _org_ctx_cache.pop(k, None)


def clear_org_role_cache() -> None:
    """Clear process-local GitHub org membership/role, DB org-context, and settings TTL caches."""
    global _org_role_cache_gen
    with _org_role_cache_lock:
        _org_role_cache_gen += 1
        _org_role_cache.clear()
        _org_role_refreshing.clear()
    _clear_org_ctx_cache_for_scope()
    clear_backend_settings_cache()


def _refresh_org_role_in_background(
    *,
    key: tuple[str, str, str],
    settings: Settings,
    login: str,
    target_org_login: str,
    installation_id: int | None,
    admin_teams: frozenset[str],
) -> None:
    """Proactively refresh a still-valid membership entry in the 40-60s window before expiry.

    Runs only when env-level GitHub credentials are configured (passing `db=None` so a
    request's SQLAlchemy Session is never touched from a daemon thread) and discards its
    result if `invalidate_org_role_cache()` / `clear_org_role_cache()` ran while in flight.
    """
    global _org_role_refresh_seq
    if not (settings.github_token or settings.has_github_app):
        return
    with _org_role_cache_lock:
        if key in _org_role_refreshing or len(_org_role_refreshing) >= _ORG_ROLE_MAX_CONCURRENT_REFRESHES:
            return
        _org_role_refresh_seq += 1
        refresh_tok = _org_role_refresh_seq
        _org_role_refreshing[key] = refresh_tok
        start_gen = _org_role_cache_gen

    def _run() -> None:
        try:
            live = check_org_membership_role_for_org(
                settings,
                login,
                org_login=target_org_login,
                account_type="Organization",
                installation_id=installation_id,
                db=None,
            )
            if live is None:
                return
            is_member, live_role = live
            if not is_member:
                _cache_org_membership(
                    target_org_login,
                    login,
                    False,
                    None,
                    team_admin=False,
                    admin_teams=admin_teams,
                    expected_gen=start_gen,
                )
                return
            resolved = normalize_org_role(live_role) or "member"
            cached_team_val: bool | None = (
                False if (resolved == "admin" or not admin_teams) else None
            )
            if resolved != "admin" and admin_teams:
                if (
                    target_org_login.lower() == settings.github_org.strip().lower()
                    and installation_id is None
                ):
                    live_team = check_admin_team_membership(settings, login)
                else:
                    live_team = check_admin_team_membership(
                        settings,
                        login,
                        org_login=target_org_login,
                        installation_id=installation_id,
                        db=None,
                    )
                if live_team is not None:
                    cached_team_val = live_team
            _cache_org_membership(
                target_org_login,
                login,
                True,
                resolved,
                team_admin=cached_team_val,
                admin_teams=admin_teams,
                expected_gen=start_gen,
            )
        except Exception:
            logger.debug(
                "Background org role refresh failed for %s in %s",
                login,
                target_org_login,
                exc_info=True,
            )
        finally:
            with _org_role_cache_lock:
                if _org_role_refreshing.get(key) == refresh_tok:
                    _org_role_refreshing.pop(key, None)

    try:
        threading.Thread(
            target=_run,
            name=f"org-role-refresh-{target_org_login}-{login}",
            daemon=True,
        ).start()
    except Exception:
        with _org_role_cache_lock:
            if _org_role_refreshing.get(key) == refresh_tok:
                _org_role_refreshing.pop(key, None)


def check_admin_team_membership(
    settings: Settings,
    login: str,
    *,
    org_login: str | None = None,
    installation_id: int | None = None,
    db: Session | None = None,
) -> bool | None:
    """Return True if user is an active member of any team in BISECT_ADMIN_TEAMS, False if not, else None."""
    teams = settings.admin_team_set
    if not teams:
        return False
    has_creds = bool(settings.github_token or has_configured_github_app(settings, db=db))
    if not has_creds:
        return None
    target_org = (org_login or settings.github_org).strip()
    saw_unknown = False
    try:
        with create_github_client(settings, installation_id=installation_id, db=db) as gh:
            org_q = quote(target_org, safe="")
            login_q = quote(login, safe="")
            for slug in sorted(teams):
                url = f"{gh.REST_BASE}/orgs/{org_q}/teams/{quote(slug, safe='')}/memberships/{login_q}"
                try:
                    resp = gh._client.get(url, timeout=5.0)
                except Exception as exc:
                    logger.warning("Failed verifying team '%s' membership for %s: %s", slug, login, exc)
                    saw_unknown = True
                    continue
                if resp.status_code == 200:
                    data = resp.json()
                    if isinstance(data, dict) and str(data.get("state") or "").lower() == "active":
                        return True
                    continue
                if resp.status_code == 404:
                    continue
                logger.warning(
                    "Unexpected GitHub status %d verifying team '%s' membership for %s",
                    resp.status_code,
                    slug,
                    login,
                )
                saw_unknown = True
    except Exception as exc:
        logger.warning("Failed creating GitHub client to verify admin teams for %s: %s", login, exc)
        return None
    return None if saw_unknown else False


def _db_user_in_admin_teams(
    db: Session | None, settings: Settings, login: str, *, org_id: int | None = None
) -> bool:
    teams = settings.admin_team_set
    if db is None or not teams:
        return False
    stmt = (
        select(TeamMembership.id)
        .join(GitHubTeam, GitHubTeam.id == TeamMembership.team_id)
        .join(GitHubUser, GitHubUser.id == TeamMembership.user_id)
        .where(
            func.lower(GitHubUser.login) == login.lower(),
            func.lower(GitHubTeam.slug).in_(teams),
        )
    )
    if org_id is not None:
        stmt = stmt.where((GitHubTeam.org_id == org_id) | (GitHubTeam.org_id.is_(None)))
    return db.scalar(stmt.limit(1)) is not None


def _decorate_org_user(base: dict[str, Any], role: str, *, team_admin: bool) -> dict[str, Any]:
    normalized = normalize_org_role(role) or "member"
    if normalized == "admin":
        return {**base, "role": "admin", "is_admin": True, "admin_reason": "org_owner"}
    if team_admin:
        return {**base, "role": "member", "is_admin": True, "admin_reason": "admin_team"}
    return {**base, "role": "member", "is_admin": False, "admin_reason": None}


def check_org_membership_role(settings: Settings, login: str) -> tuple[bool, str | None] | None:
    """Return (True, 'admin'|'member') if active, (False, None) if removed/inactive, else None."""
    has_creds = bool(settings.github_token or settings.has_github_app)
    if not has_creds:
        return None
    try:
        with create_github_client(settings) as gh:
            url = (
                f"{gh.REST_BASE}/orgs/{quote(settings.github_org, safe='')}"
                f"/memberships/{quote(login, safe='')}"
            )
            resp = gh._client.get(url, timeout=5.0)
            if resp.status_code == 200:
                data = resp.json()
                if not isinstance(data, dict):
                    return None
                if str(data.get("state") or "").lower() != "active":
                    return (False, None)
                return (True, normalize_org_role(data.get("role")) or "member")
            if resp.status_code == 404:
                return (False, None)
            logger.warning(
                "Unexpected GitHub status %d verifying org role for %s",
                resp.status_code,
                login,
            )
            return None
    except Exception as exc:
        logger.warning("Failed verifying GitHub org role for %s: %s", login, exc)
        return None


def check_org_membership_role_for_org(
    settings: Settings,
    login: str,
    *,
    org_login: str,
    account_type: str = "Organization",
    github_account_id: int | None = None,
    user_github_id: int | None = None,
    installation_id: int | None = None,
    db: Session | None = None,
) -> tuple[bool, str | None] | None:
    """Verify org membership & role, branching cleanly for personal `User` accounts."""
    if str(account_type or "").strip().lower() == "user":
        resolved_uid = (
            user_github_id
            if user_github_id is not None
            else _lookup_user_github_id(db, login)
        )
        return (
            (True, "admin")
            if _is_personal_account_owner(
                user_login=login,
                org_login=org_login,
                user_github_id=resolved_uid,
                org_github_account_id=github_account_id,
            )
            else (False, None)
        )

    if org_login.strip().lower() == settings.github_org.strip().lower() and installation_id is None:
        return check_org_membership_role(settings, login)

    has_creds = bool(settings.github_token or has_configured_github_app(settings, db=db))
    if not has_creds:
        return None
    try:
        with create_github_client(settings, installation_id=installation_id, db=db) as gh:
            url = (
                f"{gh.REST_BASE}/orgs/{quote(org_login.strip(), safe='')}"
                f"/memberships/{quote(login, safe='')}"
            )
            resp = gh._client.get(url, timeout=5.0)
            if resp.status_code == 200:
                data = resp.json()
                if not isinstance(data, dict):
                    return None
                if str(data.get("state") or "").lower() != "active":
                    return (False, None)
                return (True, normalize_org_role(data.get("role")) or "member")
            if resp.status_code == 404:
                return (False, None)
            logger.warning(
                "Unexpected GitHub status %d verifying org '%s' role for %s",
                resp.status_code,
                org_login,
                login,
            )
            return None
    except Exception as exc:
        logger.warning("Failed verifying GitHub org '%s' role for %s: %s", org_login, login, exc)
        return None


def _is_org_uninstalled(org_or_snap: Any) -> bool:
    if org_or_snap is None:
        return False
    return (
        str(getattr(org_or_snap, "installation_status", "") or "").strip().lower()
        == "uninstalled"
    )


def _load_org_member_snapshot(
    db: Session,
    *,
    active_org_id: int | None,
    org_login_hint: str,
    login: str,
    use_cache: bool,
) -> _OrgMemberSnapshot | None:
    """Fetch org + membership role + user github_id in ONE JOIN query (with 30s TTL when cached)."""
    if isinstance(active_org_id, int):
        selector_kind = "id"
        selector_val = str(active_org_id)
    elif org_login_hint:
        selector_kind = "login"
        selector_val = org_login_hint.lower()
    else:
        return None

    scope = db_cache_scope(db)
    login_l = login.lower()
    cache_key = (scope, selector_kind, selector_val, login_l)
    now_mono = time.monotonic()

    if use_cache:
        with _org_ctx_cache_lock:
            hit = _org_ctx_cache.get(cache_key)
            if hit is not None and hit[0] > now_mono:
                return hit[1]

    stmt = (
        select(
            Organization.id,
            Organization.github_login,
            Organization.account_type,
            Organization.github_account_id,
            Organization.installation_id,
            Organization.installation_status,
            OrgMembership.role,
            GitHubUser.github_id,
        )
        .select_from(Organization)
        .outerjoin(GitHubUser, func.lower(GitHubUser.login) == login_l)
        .outerjoin(
            OrgMembership,
            and_(
                OrgMembership.org_id == Organization.id,
                OrgMembership.user_id == GitHubUser.id,
            ),
        )
    )
    if selector_kind == "id":
        stmt = stmt.where(Organization.id == int(selector_val))
    else:
        stmt = stmt.where(func.lower(Organization.github_login) == selector_val)

    row = db.execute(stmt.limit(1)).first()
    if row is None:
        return None

    snap = _OrgMemberSnapshot(
        id=int(row[0]),
        github_login=str(row[1]),
        account_type=str(row[2] or "Organization"),
        github_account_id=int(row[3]) if row[3] is not None else None,
        installation_id=int(row[4]) if row[4] is not None else None,
        installation_status=str(row[5] or "active"),
        member_role=str(row[6]) if row[6] is not None else None,
        user_gh_id=int(row[7]) if row[7] is not None else None,
    )
    # Cache only active orgs where membership is present so newly installed orgs / newly invited
    # members are reflected immediately without waiting for TTL expiry.
    if (
        use_cache
        and snap.installation_status.strip().lower() != "uninstalled"
        and snap.member_role is not None
    ):
        with _org_ctx_cache_lock:
            if len(_org_ctx_cache) >= _ORG_CTX_CACHE_MAX_SIZE:
                expired = [k for k, (exp, _) in _org_ctx_cache.items() if exp <= now_mono]
                for k in expired:
                    _org_ctx_cache.pop(k, None)
                if len(_org_ctx_cache) >= _ORG_CTX_CACHE_MAX_SIZE:
                    _org_ctx_cache.clear()
            _org_ctx_cache[cache_key] = (now_mono + ORG_CTX_CACHE_TTL_SECONDS, snap)
    return snap


def resolve_effective_org_user_with_meta(
    settings: Settings,
    user: dict[str, Any],
    *,
    use_cache: bool = True,
    db: Session | None = None,
    header_org: str = "",
) -> tuple[dict[str, Any] | None, tuple[int, str, str] | None]:
    """Resolve effective org user plus `(org_id, org_login, verified_header)` when org membership was verified.

    Allows FastAPI middleware to pass a verified request-scoped org context to route handlers
    without re-querying `Organization` and `OrgMembership` in a second DB session.
    """
    login = str(user["login"])
    fallback_role = normalize_org_role(user.get("role")) or "member"
    base = {k: v for k, v in user.items() if k not in ("is_admin", "admin_reason")}

    org_snap: _OrgMemberSnapshot | None = None
    active_org_id = user.get("active_org_id")
    org_login_hint = str(user.get("org") or "").strip()
    if db is not None and (isinstance(active_org_id, int) or org_login_hint):
        org_snap = _load_org_member_snapshot(
            db,
            active_org_id=active_org_id if isinstance(active_org_id, int) else None,
            org_login_hint=org_login_hint,
            login=login,
            use_cache=use_cache,
        )
    if _is_org_uninstalled(org_snap):
        return None, None

    def _matches_header(snap: _OrgMemberSnapshot | None) -> bool:
        if snap is None:
            return False
        if not header_org:
            return True
        if header_org.isascii() and header_org.isdigit():
            return int(header_org) == snap.id
        return header_org.lower() == snap.github_login.lower()

    # SaaS user signed in before installing the app on any org yet: keep authenticated with no org.
    if settings.deployment_mode == "saas" and org_snap is None and active_org_id is None and not user.get("org"):
        return _decorate_org_user(base, "member", team_admin=False), None

    target_org_login = (
        org_snap.github_login
        if org_snap is not None
        else str(user.get("org") or settings.github_org)
    )
    target_account_type = (
        org_snap.account_type
        if org_snap is not None
        else str(user.get("account_type") or "Organization")
    )
    target_account_id = org_snap.github_account_id if org_snap is not None else None
    user_gh_id = user.get("github_user_id")
    if user_gh_id is None and org_snap is not None:
        user_gh_id = org_snap.user_gh_id
    if user_gh_id is None and db is not None and org_snap is None:
        user_gh_id = db.scalar(
            select(GitHubUser.github_id).where(func.lower(GitHubUser.login) == login.lower())
        )

    # Personal (`User`) account branch: owner check by immutable account ID, NEVER `/orgs/{user}/...`.
    if str(target_account_type).strip().lower() == "user":
        if not _is_personal_account_owner(
            user_login=login,
            org_login=target_org_login,
            user_github_id=int(user_gh_id) if user_gh_id is not None else None,
            org_github_account_id=target_account_id,
        ):
            return None, None
        verified_meta: tuple[int, str, str] | None = None
        if org_snap is not None and _matches_header(org_snap):
            if org_snap.member_role is not None or settings.deployment_mode == "self_hosted":
                verified_meta = (org_snap.id, org_snap.github_login, header_org)
        return (
            _decorate_org_user(
                {**base, "org": target_org_login, "account_type": "User"},
                "admin",
                team_admin=False,
            ),
            verified_meta,
        )

    # If a DB membership exists for this org, use it as the fallback role and record verification.
    verified_org_meta: tuple[int, str, str] | None = None
    if org_snap is not None:
        if org_snap.member_role is not None:
            fallback_role = normalize_org_role(org_snap.member_role) or fallback_role
            if _matches_header(org_snap):
                verified_org_meta = (org_snap.id, org_snap.github_login, header_org)
        elif (
            settings.deployment_mode == "self_hosted"
            and _matches_header(org_snap)
            and str(user.get("org") or "").lower() == org_snap.github_login.lower()
        ):
            verified_org_meta = (org_snap.id, org_snap.github_login, header_org)

    admin_teams = effective_admin_teams_for_org(db, settings, org=org_snap)  # type: ignore[arg-type]
    key = (target_org_login.lower(), login.lower(), _teams_cache_key(admin_teams))
    if use_cache:
        now_mono = time.monotonic()
        with _org_role_cache_lock:
            cached = _org_role_cache.get(key)
        if cached is not None and cached[0] > now_mono:
            expires_at, is_member, cached_role, cached_team_admin = cached
            if not is_member:
                return None, None
            resolved = normalize_org_role(cached_role) or "member"
            if resolved == "admin" or not admin_teams or cached_team_admin is not None:
                if (expires_at - now_mono) < ORG_ROLE_REFRESH_LEAD_SECONDS:
                    _refresh_org_role_in_background(
                        key=key,
                        settings=settings,
                        login=login,
                        target_org_login=target_org_login,
                        installation_id=org_snap.installation_id if org_snap is not None else None,
                        admin_teams=admin_teams,
                    )
                return (
                    _decorate_org_user(base, resolved, team_admin=bool(cached_team_admin)),
                    verified_org_meta,
                )

    inst_id = org_snap.installation_id if org_snap is not None else None
    live = check_org_membership_role_for_org(
        settings,
        login,
        org_login=target_org_login,
        account_type="Organization",
        installation_id=inst_id,
        db=db,
    )
    if live is not None:
        is_member, live_role = live
        if not is_member:
            _cache_org_membership(
                target_org_login, login, False, None, team_admin=False, admin_teams=admin_teams
            )
            return None, None
        resolved = normalize_org_role(live_role) or "member"
    else:
        resolved = fallback_role

    team_admin = False
    cached_team_val: bool | None = False if (resolved == "admin" or not admin_teams) else None
    if resolved != "admin" and admin_teams:
        if target_org_login.lower() == settings.github_org.strip().lower() and inst_id is None:
            live_team = check_admin_team_membership(settings, login)
        else:
            live_team = check_admin_team_membership(
                settings,
                login,
                org_login=target_org_login,
                installation_id=inst_id,
                db=db,
            )
        if live_team is not None:
            team_admin = live_team
            cached_team_val = live_team
        else:
            team_admin = _db_user_in_admin_teams(
                db, settings, login, org_id=org_snap.id if org_snap else None
            )

    if live is not None:
        _cache_org_membership(
            target_org_login,
            login,
            True,
            resolved,
            team_admin=cached_team_val,
            admin_teams=admin_teams,
        )
    return _decorate_org_user(base, resolved, team_admin=team_admin), verified_org_meta


def resolve_effective_org_user(
    settings: Settings,
    user: dict[str, Any],
    *,
    use_cache: bool = True,
    db: Session | None = None,
) -> dict[str, Any] | None:
    """Refresh a verified user's GitHub org role and delegated admin-team status.

    Handles both GitHub Organizations and personal `User` accounts (never calling `/orgs/{user}/...`).
    Returns None when GitHub confirms the user is no longer an active org member.
    """
    effective, _ = resolve_effective_org_user_with_meta(
        settings, user, use_cache=use_cache, db=db
    )
    return effective


def effective_admin_teams_for_org(
    db: Session | None,
    settings: Settings,
    *,
    org: Organization | None = None,
    org_id: int | None = None,
) -> frozenset[str]:
    """Return delegated admin team slugs for `org` (self-hosted or CLI-allowlisted org only)."""
    if not settings.admin_team_set:
        return frozenset()
    if settings.deployment_mode == "self_hosted":
        return settings.admin_team_set
    if is_org_agy_allowed(db, settings, org=org, org_id=org_id, require_local_runtime=False):
        return settings.admin_team_set
    return frozenset()


def _admin_requirement_detail(
    settings: Settings,
    org_login: str | None = None,
    *,
    admin_teams: frozenset[str] | None = None,
) -> str:
    org_name = org_login or settings.github_org
    teams = (
        sorted(admin_teams)
        if admin_teams is not None
        else (sorted(settings.admin_team_set) if settings.deployment_mode == "self_hosted" else [])
    )
    if teams:
        team_list = ", ".join(teams)
        return (
            f"Only GitHub organization owners of '{org_name}' "
            f"or members of admin team(s) ({team_list}) can perform this action."
        )
    return f"Only GitHub organization owners of '{org_name}' can edit settings or rules."


def _lookup_org_by_header(db: Session, raw_header: str) -> Organization | None:
    cleaned = raw_header.strip()
    if not cleaned:
        return None
    if cleaned.isascii() and cleaned.isdigit():
        return db.get(Organization, int(cleaned))
    return db.scalar(
        select(Organization).where(func.lower(Organization.github_login) == cleaned.lower())
    )


def resolve_request_org(
    request: Request, db: Session, settings: Settings
) -> Organization | None:
    """Resolve and authorize the active `Organization` for an HTTP request.

    Priority:
      1. `X-Bisect-Org` header (integer org id or GitHub login) — strictly verified against
         the authenticated user's `OrgMembership` when auth is enabled (403 on unauthorized org!).
      2. Authenticated user's `active_org_id` (from session cookie or MCP token).
      3. Authenticated user's `org` login lookup.
      4. Default organization in `self_hosted` mode (returns None on empty DB so legacy unit
         tests without org rows stay 100% compatible).
    """
    raw_header = (request.headers.get(ACTIVE_ORG_HEADER) or "").strip()
    session_cache_key = (id(db), raw_header)
    if getattr(request.state, "_resolved_org_cache_key", None) == session_cache_key:
        return getattr(request.state, "_resolved_org_cache_val", None)

    user = getattr(request.state, "user", None)
    login = str(user.get("login") or "").strip() if isinstance(user, dict) else ""
    is_setup_token_actor = (
        isinstance(user, dict) and user.get("admin_reason") == "setup_token"
    )
    mcp_token_id = getattr(request.state, "mcp_token_id", None)

    def _cache_and_return(org_val: Organization | None) -> Organization | None:
        if (
            org_val is not None
            and settings.auth_enabled
            and not is_setup_token_actor
            and _is_org_uninstalled(org_val)
        ):
            raise HTTPException(
                status_code=403,
                detail="Organization GitHub App installation is uninstalled.",
            )
        request.state._resolved_org_cache_key = session_cache_key
        request.state._resolved_org_cache_val = org_val
        request.state.resolved_org_id = org_val.id if org_val is not None else None
        return org_val

    verified_org_id = getattr(request.state, "verified_org_id", None)
    verified_org_header = getattr(request.state, "verified_org_header", None)
    if (
        mcp_token_id is None
        and isinstance(verified_org_id, int)
        and verified_org_header is not None
        and verified_org_header == raw_header
    ):
        org = db.get(Organization, verified_org_id)
        if org is not None:
            return _cache_and_return(org)

    if raw_header:
        org = _lookup_org_by_header(db, raw_header)
        if settings.auth_enabled and not is_setup_token_actor:
            if not login:
                raise HTTPException(status_code=401, detail="Authentication required.")
            if mcp_token_id is not None:
                raw_active_id = (
                    user.get("active_org_id") if isinstance(user, dict) else None
                )
                token_org_id: int | None = (
                    int(raw_active_id)
                    if isinstance(raw_active_id, int) and not isinstance(raw_active_id, bool)
                    else None
                )
                if token_org_id is None:
                    tok_row = db.get(McpToken, int(mcp_token_id))
                    if tok_row is not None and tok_row.org_id is not None:
                        token_org_id = int(tok_row.org_id)
                if token_org_id is not None:
                    if org is None or org.id != token_org_id:
                        raise HTTPException(
                            status_code=403,
                            detail="MCP token is scoped to a different organization.",
                        )
                else:
                    token_org_login = (
                        str(user.get("org") or "").strip().lower()
                        if isinstance(user, dict)
                        else ""
                    )
                    if (
                        is_multi_org_strict(db, settings)
                        or org is None
                        or not token_org_login
                        or org.github_login.lower() != token_org_login
                    ):
                        raise HTTPException(
                            status_code=403,
                            detail="MCP token is scoped to a different organization.",
                        )
            if org is None:
                raise HTTPException(
                    status_code=403,
                    detail="You do not have access to the requested organization.",
                )
            if _is_org_uninstalled(org):
                raise HTTPException(
                    status_code=403,
                    detail="Organization GitHub App installation is uninstalled.",
                )
            mem = get_user_org_membership(db, user_login=login, org_id=org.id)
            if mem is None:
                # Allow single-org self-hosted legacy cookies whose `org` matches and no org_memberships exist.
                user_org = str(user.get("org") or "").lower()
                if not (
                    settings.deployment_mode == "self_hosted"
                    and user_org == org.github_login.lower()
                ):
                    raise HTTPException(
                        status_code=403,
                        detail="You do not have access to the requested organization.",
                    )
        else:
            if org is None:
                raise HTTPException(status_code=404, detail="Organization not found.")
        return _cache_and_return(org)

    if isinstance(user, dict):
        active_id = user.get("active_org_id")
        if isinstance(active_id, int):
            org = db.get(Organization, active_id)
            if org is not None:
                if (
                    settings.auth_enabled
                    and not is_setup_token_actor
                    and _is_org_uninstalled(org)
                ):
                    raise HTTPException(
                        status_code=403,
                        detail="Organization GitHub App installation is uninstalled.",
                    )
                if settings.auth_enabled and login and not is_setup_token_actor:
                    mem = get_user_org_membership(db, user_login=login, org_id=org.id)
                    if mem is None and settings.deployment_mode == "saas":
                        raise HTTPException(
                            status_code=403,
                            detail="You do not have active membership in the selected organization.",
                        )
                return _cache_and_return(org)
        user_org_login = str(user.get("org") or "").strip()
        if user_org_login:
            org = db.scalar(
                select(Organization).where(
                    func.lower(Organization.github_login) == user_org_login.lower()
                )
            )
            if org is not None:
                return _cache_and_return(org)
        if settings.deployment_mode == "saas":
            return _cache_and_return(None)

    if settings.deployment_mode == "self_hosted":
        target = (settings.github_org or "").strip()
        if target:
            org = db.scalar(
                select(Organization).where(
                    func.lower(Organization.github_login) == target.lower()
                )
            )
            if org is not None:
                return _cache_and_return(org)
        return _cache_and_return(
            db.scalar(select(Organization).order_by(Organization.id.asc()).limit(1))
        )
    return _cache_and_return(None)


def resolve_request_org_id(
    request: Request, db: Session, settings: Settings
) -> int | None:
    """Resolve and authorize the active `org_id` for an HTTP request."""
    raw_header = (request.headers.get(ACTIVE_ORG_HEADER) or "").strip()
    verified_org_id = getattr(request.state, "verified_org_id", None)
    verified_org_header = getattr(request.state, "verified_org_header", None)
    if (
        getattr(request.state, "mcp_token_id", None) is None
        and isinstance(verified_org_id, int)
        and verified_org_header is not None
        and verified_org_header == raw_header
    ):
        request.state.resolved_org_id = verified_org_id
        return verified_org_id
    org = resolve_request_org(request, db, settings)
    resolved_id = org.id if org is not None else None
    request.state.resolved_org_id = resolved_id
    return resolved_id


def is_multi_org_strict(db: Session, settings: Settings) -> bool:
    """Return True when strict `org_id == active_org_id` filtering must exclude legacy NULL rows."""
    if settings.deployment_mode == "saas":
        return True
    cached = db.info.get("_is_multi_org_strict")
    if isinstance(cached, bool):
        return cached
    scope = db_cache_scope(db)
    now_mono = time.monotonic()
    with _org_ctx_cache_lock:
        hit = _multi_org_strict_cache.get(scope)
        if hit is not None and hit[0] > now_mono:
            db.info["_is_multi_org_strict"] = hit[1]
            return hit[1]
    org_count = db.scalar(select(func.count(Organization.id))) or 0
    strict = int(org_count) > 1
    db.info["_is_multi_org_strict"] = strict
    with _org_ctx_cache_lock:
        if len(_multi_org_strict_cache) > 128:
            _multi_org_strict_cache.clear()
        _multi_org_strict_cache[scope] = (now_mono + ORG_CTX_CACHE_TTL_SECONDS, strict)
    return strict


def org_id_filter_clause(
    column: Any,
    org_id: int | None,
    db: Session,
    settings: Settings,
) -> Any | None:
    """Build a SQLAlchemy filter expression scoping `column` (`*.org_id`) to `org_id`.

    - In multi-org / SaaS mode: strictly `column == org_id` (or impossible `column == -1` if
      `org_id is None`) so tenants can NEVER read rows belonging to other orgs or NULL rows.
    - In single-org `self_hosted` mode: matches `(column == org_id) | (column.is_(None))` when
      an org row exists, or returns None when no org rows exist yet (legacy SQLite tests).
    """
    strict = is_multi_org_strict(db, settings)
    if strict:
        if org_id is None:
            return column == -1
        return column == org_id
    if org_id is None:
        return None
    return or_(column == org_id, column.is_(None))


def bind_user_to_org(
    db: Session,
    settings: Settings,
    user: dict[str, Any] | None,
    org_id: int | None,
    *,
    require_membership: bool = False,
) -> dict[str, Any] | None:
    """Return a cloned user dict bound to `org_id` with DB-verified org context and role.

    Never carries a prior organization's `role="admin"`, `is_admin`, or `admin_reason` across
    organization boundaries. Returns `None` when `user` is `None`, the target organization is
    missing/uninstalled, or membership in `org_id` is absent or revoked.
    """
    if user is None:
        return None
    cloned: dict[str, Any] = {
        k: v for k, v in user.items() if k not in ("is_admin", "admin_reason")
    }
    if org_id is None:
        return cloned

    target_org = db.get(Organization, org_id)
    if target_org is None or _is_org_uninstalled(target_org):
        return None

    login = str(user.get("login") or "").strip()
    if not login:
        return None

    mem = get_user_org_membership(db, user_login=login, org_id=target_org.id)
    if mem is not None:
        role = normalize_org_role(mem[1]) or "member"
    else:
        if require_membership or is_multi_org_strict(db, settings):
            return None

        user_active_org_id = user.get("active_org_id")
        effective_user_org = (
            str(user.get("org") or "").strip() or settings.github_org.strip()
        ).lower()
        same_org = (
            isinstance(user_active_org_id, int) and user_active_org_id == target_org.id
        ) or (
            user_active_org_id is None
            and bool(effective_user_org)
            and effective_user_org == target_org.github_login.lower()
        )
        if not same_org:
            return None

        org_has_memberships = (
            db.scalar(
                select(OrgMembership.id).where(OrgMembership.org_id == target_org.id).limit(1)
            )
            is not None
        )
        if org_has_memberships:
            return None

        gh_user = db.scalar(
            select(GitHubUser).where(func.lower(GitHubUser.login) == login.lower())
        )
        if gh_user is not None and not gh_user.is_org_member:
            return None

        if str(target_org.account_type or "").strip().lower() == "user":
            role = "member"
        else:
            role = normalize_org_role(user.get("role")) or "member"

    cloned["active_org_id"] = target_org.id
    cloned["org"] = target_org.github_login
    cloned["account_type"] = target_org.account_type
    cloned["role"] = role
    return cloned


def require_org_admin(
    request: Request, settings: Settings, *, db: Session | None = None
) -> dict[str, Any] | None:
    """Require an interactive browser session for a live-verified org owner or admin-team member.

    Also permits a valid `X-Bisect-Setup-Token` during first-run BYOVM setup (`!setup_complete`).
    """
    if is_valid_setup_token_request(request, settings, db):
        setup_user = {
            "login": "setup",
            "role": "admin",
            "is_admin": True,
            "admin_reason": "setup_token",
            "org": settings.github_org,
        }
        request.state.user = setup_user
        return setup_user

    if not settings.auth_enabled:
        return None
    has_bearer = extract_bearer_token(request) is not None
    cookie_user = None if has_bearer else get_cookie_session_user(request, settings)
    if cookie_user is None:
        if has_bearer or getattr(request.state, "user", None) is not None:
            raise HTTPException(
                status_code=403,
                detail=(
                    "Settings and rules can only be edited from an interactive browser session "
                    "by a Bisect admin."
                ),
            )
        raise HTTPException(status_code=401, detail="Authentication required.")

    # If the caller explicitly targeted an org via X-Bisect-Org, verify admin role on THAT org!
    target_user = dict(cookie_user)
    raw_org_hdr = (request.headers.get(ACTIVE_ORG_HEADER) or "").strip()
    target_org_login = str(cookie_user.get("org") or settings.github_org)
    if raw_org_hdr and db is not None:
        hdr_org = _lookup_org_by_header(db, raw_org_hdr)
        if hdr_org is None:
            raise HTTPException(
                status_code=403,
                detail="You do not have access to the requested organization.",
            )
        if _is_org_uninstalled(hdr_org):
            raise HTTPException(
                status_code=403,
                detail="Organization GitHub App installation is uninstalled.",
            )
        mem = get_user_org_membership(db, user_login=str(cookie_user["login"]), org_id=hdr_org.id)
        if mem is None:
            if not (
                settings.deployment_mode == "self_hosted"
                and str(cookie_user.get("org") or "").lower() == hdr_org.github_login.lower()
            ):
                raise HTTPException(
                    status_code=403,
                    detail="You do not have access to the requested organization.",
                )
        else:
            target_user["role"] = mem[1]
        target_user["active_org_id"] = hdr_org.id
        target_user["org"] = hdr_org.github_login
        target_user["account_type"] = hdr_org.account_type
        target_org_login = hdr_org.github_login
    elif db is not None:
        target_org: Organization | None = None
        raw_active_id = cookie_user.get("active_org_id")
        if isinstance(raw_active_id, int) and not isinstance(raw_active_id, bool):
            target_org = db.get(Organization, raw_active_id)
        if target_org is None:
            lookup_login = str(cookie_user.get("org") or "").strip() or (
                settings.github_org.strip() if settings.deployment_mode == "self_hosted" else ""
            )
            if lookup_login:
                target_org = db.scalar(
                    select(Organization).where(
                        func.lower(Organization.github_login) == lookup_login.lower()
                    )
                )
        if _is_org_uninstalled(target_org):
            raise HTTPException(
                status_code=403,
                detail="Organization GitHub App installation is uninstalled.",
            )

    effective = resolve_effective_org_user(settings, target_user, use_cache=False, db=db)
    if effective is None:
        raise HTTPException(
            status_code=401,
            detail=f"Active membership in GitHub organization '{target_org_login}' is required.",
        )
    request.state.user = effective
    if not is_org_admin(effective):
        eff_org_id = effective.get("active_org_id")
        eff_teams = effective_admin_teams_for_org(
            db,
            settings,
            org_id=int(eff_org_id) if isinstance(eff_org_id, int) else None,
        )
        raise HTTPException(
            status_code=403,
            detail=_admin_requirement_detail(settings, target_org_login, admin_teams=eff_teams),
        )
    return effective


def _resolve_target_org_admin(
    db: Session,
    settings: Settings,
    user: dict[str, Any],
    target_org_id: int,
) -> bool:
    """Resolve whether `user` is a GitHub org admin or verified BISECT_ADMIN_TEAMS member in `target_org_id`."""
    login = str(user.get("login") or "").strip()
    user_org_id = user.get("active_org_id")
    if login:
        if (
            isinstance(user_org_id, int)
            and user_org_id == target_org_id
            and user.get("admin_reason") in ("admin_team", "setup_token")
            and is_org_admin(user)
        ):
            mem = get_user_org_membership(db, user_login=login, org_id=target_org_id)
            if mem is not None and not _is_org_uninstalled(mem[0]):
                return True
        bound = bind_user_to_org(db, settings, user, target_org_id)
        if bound is None:
            return False
        effective = resolve_effective_org_user(settings, bound, use_cache=True, db=db)
        return is_org_admin(effective)
    if isinstance(user_org_id, int) and user_org_id == target_org_id and is_org_admin(user):
        target_org = db.get(Organization, target_org_id)
        if _is_org_uninstalled(target_org):
            return False
        return True
    return False


def is_request_org_admin(
    request: Request,
    settings: Settings,
    *,
    db: Session | None = None,
    org_id: int | None = None,
) -> bool:
    """Non-raising, target-org-scoped admin check for read/redaction paths."""
    if not settings.auth_enabled:
        return True
    if is_valid_setup_token_request(request, settings, db):
        return True
    user = getattr(request.state, "user", None)
    if not isinstance(user, dict):
        cookie_user = get_cookie_session_user(request, settings)
        user = cookie_user if isinstance(cookie_user, dict) else None
    if not isinstance(user, dict):
        return False

    target_org_id = org_id
    if target_org_id is None and db is not None:
        try:
            target_org_id = resolve_request_org_id(request, db, settings)
        except HTTPException:
            return False
        except Exception:
            target_org_id = None

    if target_org_id is not None and db is not None:
        return _resolve_target_org_admin(db, settings, user, target_org_id)

    return is_org_admin(user)


def is_mcp_user_org_admin(
    user: dict[str, Any] | None,
    settings: Settings,
    *,
    db: Session | None = None,
    org_id: int | None = None,
) -> bool:
    """Check whether a server-side MCP caller holds org admin privileges for `org_id`."""
    if not settings.auth_enabled:
        return True
    if not isinstance(user, dict):
        return False

    user_org_id = user.get("active_org_id")
    eff_org = org_id if org_id is not None else (user_org_id if isinstance(user_org_id, int) else None)
    if eff_org is not None and db is not None:
        return _resolve_target_org_admin(db, settings, user, eff_org)

    return is_org_admin(user)


def revoke_user_mcp_credentials(
    db: Session,
    login: str,
    *,
    org_id: int | None = None,
    now: datetime | None = None,
) -> int:
    """Immediately revoke active MCP Bearer tokens and unconsumed setup codes for `login`."""
    ts = now or datetime.now(UTC)
    lower = login.strip().lower()
    if not lower:
        return 0
    tok_where = [func.lower(McpToken.user_login) == lower, McpToken.revoked_at.is_(None)]
    code_where = [func.lower(McpSetupCode.user_login) == lower, McpSetupCode.consumed_at.is_(None)]
    if org_id is not None:
        tok_where.append(McpToken.org_id == org_id)
        code_where.append(McpSetupCode.org_id == org_id)
    revoked_tokens = db.execute(update(McpToken).where(*tok_where).values(revoked_at=ts))
    db.execute(update(McpSetupCode).where(*code_where).values(consumed_at=ts))
    return int(revoked_tokens.rowcount or 0)


def check_org_membership_status(
    settings: Settings,
    login: str,
    *,
    org_login: str | None = None,
    account_type: str = "Organization",
    github_account_id: int | None = None,
    user_github_id: int | None = None,
    installation_id: int | None = None,
    db: Session | None = None,
) -> bool | None:
    """Return True if confirmed active org member (204), False if removed (404), else None."""
    target_org = (org_login or settings.github_org).strip()
    if str(account_type or "").strip().lower() == "user":
        resolved_uid = (
            user_github_id
            if user_github_id is not None
            else _lookup_user_github_id(db, login)
        )
        return _is_personal_account_owner(
            user_login=login,
            org_login=target_org,
            user_github_id=resolved_uid,
            org_github_account_id=github_account_id,
        )

    has_creds = bool(settings.github_token or has_configured_github_app(settings, db=db))
    if not has_creds:
        return None
    try:
        with create_github_client(settings, installation_id=installation_id, db=db) as gh:
            url = f"{gh.REST_BASE}/orgs/{quote(target_org, safe='')}/members/{quote(login, safe='')}"
            resp = gh._client.get(url, timeout=5.0)
            if resp.status_code == 204:
                return True
            if resp.status_code == 404:
                return False
            logger.warning(
                "Unexpected GitHub status %d re-verifying org membership for %s",
                resp.status_code,
                login,
            )
            return None
    except Exception as exc:
        logger.warning("Failed re-verifying GitHub org membership for %s: %s", login, exc)
        return None


def serialize_mcp_token(row: McpToken, *, now: datetime | None = None) -> dict[str, Any]:
    ts = now or datetime.now(UTC)
    exp = _as_utc(row.expires_at)
    active = row.revoked_at is None and exp > ts
    return {
        "id": row.id,
        "org_id": row.org_id,
        "label": row.label,
        "token_prefix": row.token_prefix,
        "last_transport": row.last_transport,
        "last_tool": row.last_tool,
        "last_seen_at": _as_utc(row.last_seen_at).isoformat() if row.last_seen_at else None,
        "org_verified_at": _as_utc(row.org_verified_at).isoformat() if row.org_verified_at else None,
        "expires_at": exp.isoformat(),
        "revoked_at": _as_utc(row.revoked_at).isoformat() if row.revoked_at else None,
        "created_at": _as_utc(row.created_at).isoformat() if row.created_at else None,
        "active": active,
    }


def create_persisted_mcp_token(
    db: Session,
    *,
    user: dict[str, Any],
    label: str,
    ttl_days: int,
    org_id: int | None = None,
    prune_expired_label: str | None = None,
) -> dict[str, Any]:
    """Create and persist a SHA-256-hashed `bmcp_` token; raw secret is returned once."""
    now = datetime.now(UTC)
    ttl_seconds = max(3600, int(ttl_days) * 86400)
    expires_at = now + timedelta(seconds=ttl_seconds)
    raw_token = f"{MCP_TOKEN_PREFIX}{secrets.token_urlsafe(32)}"
    prefix = raw_token[:13]
    clean_label = (label or "Personal MCP token").strip()[:128] or "Personal MCP token"
    login = str(user["login"])
    role = str(user.get("role") or "member")[:32]
    resolved_org_id = org_id if org_id is not None else (
        user.get("active_org_id") if isinstance(user.get("active_org_id"), int) else None
    )
    if prune_expired_label:
        db.execute(
            delete(McpToken).where(
                func.lower(McpToken.user_login) == login.lower(),
                McpToken.label == prune_expired_label,
                McpToken.expires_at <= now,
            )
        )
    row = McpToken(
        org_id=resolved_org_id,
        user_login=login,
        user_role=role,
        label=clean_label,
        token_prefix=prefix,
        token_hash=hash_secret(raw_token),
        org_verified_at=now,
        expires_at=expires_at,
    )
    db.add(row)
    db.commit()
    db.refresh(row)
    return {
        "id": row.id,
        "token": raw_token,
        "token_prefix": row.token_prefix,
        "label": row.label,
        "token_type": "Bearer",
        "expires_in": ttl_seconds,
        "expires_at": expires_at.isoformat(),
        "user": user,
    }


def create_mcp_setup_code(
    db: Session,
    *,
    user: dict[str, Any],
    label: str,
    ttl_days: int = MCP_DEFAULT_TOKEN_TTL_DAYS,
    org_id: int | None = None,
) -> dict[str, Any]:
    """Mint a single-use 10-minute setup code exchanged locally for a long-lived `bmcp_` token."""
    now = datetime.now(UTC)
    login = str(user["login"])
    role = str(user.get("role") or "member")[:32]
    clean_label = (label or "Local stdio MCP").strip()[:128] or "Local stdio MCP"
    clamped_days = max(7, min(int(ttl_days), 180))
    resolved_org_id = org_id if org_id is not None else (
        user.get("active_org_id") if isinstance(user.get("active_org_id"), int) else None
    )
    db.execute(
        delete(McpSetupCode).where(
            func.lower(McpSetupCode.user_login) == login.lower(),
            McpSetupCode.expires_at <= now,
        )
    )
    raw_code = f"{MCP_SETUP_CODE_PREFIX}{secrets.token_urlsafe(32)}"
    expires_at = now + timedelta(seconds=MCP_SETUP_CODE_TTL_SECONDS)
    row = McpSetupCode(
        org_id=resolved_org_id,
        user_login=login,
        user_role=role,
        label=clean_label,
        ttl_days=clamped_days,
        code_hash=hash_secret(raw_code),
        expires_at=expires_at,
    )
    db.add(row)
    db.commit()
    return {
        "code": raw_code,
        "label": clean_label,
        "ttl_days": clamped_days,
        "expires_in": MCP_SETUP_CODE_TTL_SECONDS,
        "expires_at": expires_at.isoformat(),
    }


def redeem_mcp_setup_code(
    db: Session, settings: Settings, raw_code: str
) -> dict[str, Any] | None:
    """Atomically consume a valid `bsetup_` code and issue the corresponding persisted `bmcp_` token."""
    cleaned = raw_code.strip()
    if not cleaned.startswith(MCP_SETUP_CODE_PREFIX):
        return None
    now = datetime.now(UTC)
    claimed = db.execute(
        update(McpSetupCode)
        .where(
            McpSetupCode.code_hash == hash_secret(cleaned),
            McpSetupCode.consumed_at.is_(None),
            McpSetupCode.expires_at > now,
        )
        .values(consumed_at=now)
        .returning(
            McpSetupCode.user_login,
            McpSetupCode.user_role,
            McpSetupCode.label,
            McpSetupCode.ttl_days,
            McpSetupCode.org_id,
        )
    ).first()
    if claimed is None:
        db.rollback()
        return None
    user_login, user_role, label, ttl_days, code_org_id = claimed
    org_row = db.get(Organization, code_org_id) if code_org_id is not None else None
    if _is_org_uninstalled(org_row):
        db.commit()
        return None
    if org_row is None and code_org_id is None and (settings.github_org or "").strip():
        legacy_org = db.scalar(
            select(Organization).where(
                func.lower(Organization.github_login) == settings.github_org.strip().lower()
            )
        )
        if _is_org_uninstalled(legacy_org):
            db.commit()
            return None
    if org_row is not None and org_row.account_type == "User":
        if not _is_personal_account_owner(
            user_login=str(user_login),
            org_login=org_row.github_login,
            user_github_id=_lookup_user_github_id(db, str(user_login)),
            org_github_account_id=org_row.github_account_id,
        ):
            db.commit()
            return None
    else:
        if org_row is None or (
            org_row.github_login.lower() == settings.github_org.strip().lower()
            and org_row.installation_id is None
        ):
            status_ok = check_org_membership_status(settings, str(user_login))
        else:
            status_ok = check_org_membership_status(
                settings,
                str(user_login),
                org_login=org_row.github_login,
                installation_id=org_row.installation_id,
                db=db,
            )
        if status_ok is False:
            db.commit()
            return None
    user = {
        "login": str(user_login),
        "name": None,
        "avatar_url": None,
        "role": str(user_role or "member"),
        "org": org_row.github_login if org_row else settings.github_org,
        "active_org_id": code_org_id,
        "account_type": org_row.account_type if org_row else "Organization",
    }
    return create_persisted_mcp_token(
        db, user=user, label=str(label), ttl_days=int(ttl_days), org_id=code_org_id
    )


def touch_mcp_token(
    db: Session,
    token_id: int,
    *,
    transport: str | None = None,
    tool_name: str | None = None,
    now: datetime | None = None,
) -> None:
    """Update `last_seen_at` / `last_transport` / `last_tool` with a 60s write debounce."""
    row = db.get(McpToken, token_id)
    if row is None or row.revoked_at is not None:
        return
    ts = now or datetime.now(UTC)
    clean_transport = transport if transport in ALLOWED_TRANSPORTS else None
    clean_tool = _sanitize_header_token(tool_name)
    changed_meta = (clean_transport is not None and clean_transport != row.last_transport) or (
        clean_tool is not None and row.last_tool is None
    )
    stale = row.last_seen_at is None or (ts - _as_utc(row.last_seen_at)).total_seconds() >= TOUCH_DEBOUNCE_SECONDS
    if not changed_meta and not stale:
        return
    row.last_seen_at = ts
    if clean_transport is not None:
        row.last_transport = clean_transport
    if clean_tool is not None:
        row.last_tool = clean_tool
    db.commit()


def authenticate_persisted_mcp_token(
    db: Session,
    settings: Settings,
    raw_token: str,
    *,
    transport: str | None = None,
    tool_name: str | None = None,
    now: datetime | None = None,
) -> tuple[dict[str, Any], int] | None:
    """Validate a `bmcp_` token hash, enforce expiry/revocation and periodic GitHub org membership."""
    if not raw_token.startswith(MCP_TOKEN_PREFIX):
        return None
    row = db.scalar(select(McpToken).where(McpToken.token_hash == hash_secret(raw_token)))
    if row is None or row.revoked_at is not None:
        return None
    ts = now or datetime.now(UTC)
    if _as_utc(row.expires_at) <= ts:
        return None

    org_row = db.get(Organization, row.org_id) if row.org_id is not None else None
    if _is_org_uninstalled(org_row):
        row.revoked_at = ts
        db.commit()
        return None
    if org_row is None and row.org_id is None and (settings.github_org or "").strip():
        legacy_org = db.scalar(
            select(Organization).where(
                func.lower(Organization.github_login) == settings.github_org.strip().lower()
            )
        )
        if _is_org_uninstalled(legacy_org):
            row.revoked_at = ts
            db.commit()
            return None
    target_org_login = org_row.github_login if org_row else settings.github_org
    target_acct_type = org_row.account_type if org_row else "Organization"

    age_since_verify = ts - _as_utc(row.org_verified_at)
    if age_since_verify >= ORG_REVERIFY_INTERVAL:
        if org_row is None or (
            target_org_login.lower() == settings.github_org.lower()
            and org_row.installation_id is None
            and target_acct_type == "Organization"
        ):
            status = check_org_membership_status(settings, row.user_login)
        else:
            status = check_org_membership_status(
                settings,
                row.user_login,
                org_login=target_org_login,
                account_type=target_acct_type,
                github_account_id=org_row.github_account_id if org_row else None,
                installation_id=org_row.installation_id if org_row else None,
                db=db,
            )
        if status is False:
            row.revoked_at = ts
            db.commit()
            return None
        if status is True:
            role_info = check_org_membership_role_for_org(
                settings,
                row.user_login,
                org_login=target_org_login,
                account_type=target_acct_type,
                github_account_id=org_row.github_account_id if org_row else None,
                installation_id=org_row.installation_id if org_row else None,
                db=db,
            )
            if role_info is not None:
                is_member, live_role = role_info
                _cache_org_membership(
                    target_org_login,
                    row.user_login,
                    is_member,
                    live_role,
                    admin_teams=effective_admin_teams_for_org(db, settings, org=org_row),
                )
                if not is_member:
                    row.revoked_at = ts
                    db.commit()
                    return None
                row.user_role = normalize_org_role(live_role) or "member"
            row.org_verified_at = ts
            db.commit()
        elif age_since_verify >= ORG_REVERIFY_GRACE:
            return None
    touch_mcp_token(db, row.id, transport=transport, tool_name=tool_name, now=ts)
    role = normalize_org_role(row.user_role) or "member"
    user = {
        "login": row.user_login,
        "name": None,
        "avatar_url": None,
        "role": role,
        "is_admin": role == "admin",
        "admin_reason": "org_owner" if role == "admin" else None,
        "org": target_org_login,
        "active_org_id": row.org_id,
        "account_type": target_acct_type,
    }
    return user, row.id


def mcp_headers_from_request(request: Request) -> tuple[str | None, str | None]:
    raw_t = (request.headers.get("x-bisect-mcp-transport") or "").strip().lower()
    transport = raw_t if raw_t in ALLOWED_TRANSPORTS else None
    tool_name = _sanitize_header_token(request.headers.get("x-bisect-mcp-tool"))
    return transport, tool_name


def mint_mcp_token(
    user: dict[str, Any], secret: str, *, ttl_seconds: int = MCP_TOKEN_TTL_SECONDS
) -> dict[str, Any]:
    ttl = max(300, int(ttl_seconds))
    exp = int(time.time()) + ttl
    token = sign_payload({**user, "typ": "mcp", "exp": exp}, secret)
    return {
        "token": token,
        "token_type": "Bearer",
        "expires_in": ttl,
        "expires_at": datetime.fromtimestamp(exp, tz=UTC).isoformat(),
        "user": user,
    }


def _session_payload_matches_deployment(payload: dict[str, Any], settings: Settings) -> bool:
    if settings.deployment_mode == "saas":
        return True
    if payload.get("active_org_id") is not None or payload.get("multi_org") is True:
        return True
    return str(payload.get("org") or "").lower() == settings.github_org.lower()


def _user_dict_from_session_payload(payload: dict[str, Any]) -> dict[str, Any]:
    role = normalize_org_role(payload.get("role")) or "member"
    out: dict[str, Any] = {
        "login": str(payload["login"]),
        "name": payload.get("name"),
        "avatar_url": payload.get("avatar_url"),
        "role": role,
        "is_admin": role == "admin",
        "admin_reason": "org_owner" if role == "admin" else None,
        "org": str(payload.get("org") or ""),
    }
    if isinstance(payload.get("active_org_id"), int):
        out["active_org_id"] = payload["active_org_id"]
    if isinstance(payload.get("github_user_id"), int):
        out["github_user_id"] = payload["github_user_id"]
    if payload.get("account_type"):
        out["account_type"] = str(payload["account_type"])
    if payload.get("multi_org") is True:
        out["multi_org"] = True
    return out


def get_cookie_session_user(request: Request, settings: Settings) -> dict[str, Any] | None:
    """Authenticate strictly from the browser GitHub OAuth session cookie (excludes Bearer tokens)."""
    if not settings.session_secret:
        return None
    payload = verify_signed_payload(request.cookies.get(SESSION_COOKIE), settings.session_secret)
    if payload is None:
        return None
    if not _session_payload_matches_deployment(payload, settings):
        return None
    if payload.get("typ") == "mcp":
        return None
    if not payload.get("login"):
        return None
    return _user_dict_from_session_payload(payload)


def get_session_user(request: Request, settings: Settings) -> dict[str, Any] | None:
    if not settings.session_secret:
        return None
    raw_token = extract_bearer_token(request) or request.cookies.get(SESSION_COOKIE)
    payload = verify_signed_payload(raw_token, settings.session_secret)
    if payload is None:
        return None
    if not _session_payload_matches_deployment(payload, settings):
        return None
    if not payload.get("login"):
        return None
    return _user_dict_from_session_payload(payload)


def _login_error_redirect(code: str) -> RedirectResponse:
    return RedirectResponse(url=f"/login?{urlencode({'error': code})}", status_code=302)


def _resolve_orgs_for_auth_me(
    db: Session,
    settings: Settings,
    user: dict[str, Any] | None,
) -> tuple[list[dict[str, Any]], dict[str, Any] | None, Organization | None]:
    """Compute `(orgs, active_org, active_org_obj)` summaries for `/api/auth/me`."""
    if user is None:
        if not settings.auth_enabled and settings.deployment_mode == "self_hosted":
            all_orgs = list(db.scalars(select(Organization).order_by(Organization.id.asc())).all())
            if all_orgs:
                summaries = [
                    serialize_org_summary(
                        o, role="admin", billing_enabled=settings.billing_enabled
                    )
                    for o in all_orgs
                ]
                return summaries, summaries[0], all_orgs[0]
        return [], None, None

    login = str(user.get("login") or "").strip()
    memberships = [
        (org, role)
        for org, role in (list_user_orgs(db, login) if login else [])
        if not _is_org_uninstalled(org)
    ]
    summaries = [
        serialize_org_summary(org, role=role, billing_enabled=settings.billing_enabled)
        for org, role in memberships
    ]
    org_by_id: dict[int, Organization] = {org.id: org for org, _ in memberships}

    # Single-org legacy session without an org_memberships row yet: surface the matching org if present.
    if not summaries and settings.deployment_mode == "self_hosted":
        org_login = str(user.get("org") or settings.github_org).strip()
        row = db.scalar(
            select(Organization).where(func.lower(Organization.github_login) == org_login.lower())
        )
        if row is not None and not _is_org_uninstalled(row):
            role = normalize_org_role(user.get("role")) or "member"
            summaries = [
                serialize_org_summary(row, role=role, billing_enabled=settings.billing_enabled)
            ]
            org_by_id[row.id] = row

    active_org: dict[str, Any] | None = None
    active_org_id = user.get("active_org_id")
    if isinstance(active_org_id, int):
        for item in summaries:
            if item["id"] == active_org_id:
                active_org = item
                break
    if active_org is None and user.get("org"):
        want = str(user["org"]).lower()
        for item in summaries:
            if item["github_login"].lower() == want:
                active_org = item
                break
    if active_org is None and summaries:
        active_org = summaries[0]
    active_org_obj = (
        org_by_id.get(int(active_org["id"]))
        if isinstance(active_org, dict) and active_org.get("id") is not None
        else None
    )
    return summaries, active_org, active_org_obj


def build_auth_router(settings: Settings) -> APIRouter:
    router = APIRouter(prefix="/api/auth", tags=["auth"])

    @router.get("/me", response_model=None)
    def auth_me(request: Request, db: Session = Depends(get_db)) -> dict[str, Any] | JSONResponse:
        unauth_admin_teams = (
            sorted(settings.admin_team_set) if settings.deployment_mode == "self_hosted" else []
        )
        setup_complete = is_instance_setup_complete(db, settings)
        install_url = resolve_github_app_install_url(settings, db=db)
        unauth_agy_enabled = is_org_agy_allowed(
            db, settings, org_id=None, require_local_runtime=False
        )

        if not settings.auth_enabled:
            orgs, active_org, active_org_obj = _resolve_orgs_for_auth_me(db, settings, None)
            active_org_id_val = (
                int(active_org["id"])
                if isinstance(active_org, dict) and active_org.get("id") is not None
                else None
            )
            return {
                "auth_required": False,
                "authenticated": False,
                "is_admin": False,
                "can_edit_settings": True,
                "admin_teams": sorted(
                    effective_admin_teams_for_org(
                        db, settings, org=active_org_obj, org_id=active_org_id_val
                    )
                ),
                "org": active_org["github_login"] if active_org else settings.github_org,
                "agy_enabled": is_org_agy_allowed(
                    db,
                    settings,
                    org=active_org_obj,
                    org_id=active_org_id_val,
                    require_local_runtime=False,
                ),
                "billing_enabled": settings.billing_enabled,
                "deployment_mode": settings.deployment_mode,
                "setup_complete": setup_complete,
                "orgs": orgs,
                "active_org": active_org,
                "github_app_install_url": install_url,
                "user": None,
            }
        err = auth_config_error(settings, db=db)
        if err is not None:
            return {
                "auth_required": True,
                "authenticated": False,
                "misconfigured": True,
                "is_admin": False,
                "can_edit_settings": False,
                "admin_teams": unauth_admin_teams,
                "org": settings.github_org,
                "agy_enabled": unauth_agy_enabled,
                "billing_enabled": settings.billing_enabled,
                "deployment_mode": settings.deployment_mode,
                "setup_complete": setup_complete,
                "orgs": [],
                "active_org": None,
                "github_app_install_url": install_url,
                "user": None,
            }
        bearer = extract_bearer_token(request)
        cookie_user = None if bearer is not None else get_cookie_session_user(request, settings)
        user = getattr(request.state, "user", None)
        if user is None:
            if bearer and bearer.startswith(MCP_TOKEN_PREFIX):
                transport, tool_name = mcp_headers_from_request(request)
                auth_hit = authenticate_persisted_mcp_token(
                    db, settings, bearer, transport=transport, tool_name=tool_name
                )
                if auth_hit is not None:
                    user, token_id = auth_hit
                    request.state.user = user
                    request.state.mcp_token_id = token_id
            elif bearer is not None:
                user = get_session_user(request, settings)
            else:
                user = cookie_user
        if user is None:
            return {
                "auth_required": True,
                "authenticated": False,
                "is_admin": False,
                "can_edit_settings": False,
                "admin_teams": unauth_admin_teams,
                "org": settings.github_org,
                "agy_enabled": unauth_agy_enabled,
                "billing_enabled": settings.billing_enabled,
                "deployment_mode": settings.deployment_mode,
                "setup_complete": setup_complete,
                "orgs": [],
                "active_org": None,
                "github_app_install_url": install_url,
                "user": None,
            }
        effective = resolve_effective_org_user(settings, user, use_cache=True, db=db)
        mcp_token_id = getattr(request.state, "mcp_token_id", None)
        if effective is None:
            if mcp_token_id is not None:
                row = db.get(McpToken, mcp_token_id)
                if row is not None and row.revoked_at is None:
                    row.revoked_at = datetime.now(UTC)
                    db.commit()
            resp = JSONResponse(
                {
                    "auth_required": True,
                    "authenticated": False,
                    "is_admin": False,
                    "can_edit_settings": False,
                    "admin_teams": unauth_admin_teams,
                    "org": settings.github_org,
                    "agy_enabled": unauth_agy_enabled,
                    "billing_enabled": settings.billing_enabled,
                    "deployment_mode": settings.deployment_mode,
                    "setup_complete": setup_complete,
                    "orgs": [],
                    "active_org": None,
                    "github_app_install_url": install_url,
                    "user": None,
                }
            )
            if cookie_user is not None:
                resp.delete_cookie(SESSION_COOKIE, path="/")
            return resp
        if mcp_token_id is not None:
            row = db.get(McpToken, mcp_token_id)
            if row is not None and row.revoked_at is None and row.user_role != effective["role"]:
                row.user_role = effective["role"]
                db.commit()
        admin = is_org_admin(effective)
        orgs, active_org, active_org_obj = _resolve_orgs_for_auth_me(db, settings, effective)
        active_org_login = (
            active_org["github_login"]
            if active_org is not None
            else (effective.get("org") or settings.github_org)
        )
        active_org_id_val = (
            int(active_org["id"])
            if isinstance(active_org, dict) and active_org.get("id") is not None
            else None
        )
        request.state.resolved_org_id = active_org_id_val
        return {
            "auth_required": True,
            "authenticated": True,
            "is_admin": admin,
            "can_edit_settings": admin and (cookie_user is not None),
            "admin_teams": sorted(
                effective_admin_teams_for_org(
                    db, settings, org=active_org_obj, org_id=active_org_id_val
                )
            ),
            "org": active_org_login,
            "agy_enabled": is_org_agy_allowed(
                db,
                settings,
                org=active_org_obj,
                org_id=active_org_id_val,
                require_local_runtime=False,
            ),
            "billing_enabled": settings.billing_enabled,
            "deployment_mode": settings.deployment_mode,
            "setup_complete": setup_complete,
            "orgs": orgs,
            "active_org": active_org,
            "github_app_install_url": install_url,
            "user": effective,
        }

    @router.post("/active-org", response_model=None)
    def switch_active_org(
        body: ActiveOrgSwitchRequest,
        request: Request,
        db: Session = Depends(get_db),
    ) -> JSONResponse:
        org = db.get(Organization, body.org_id)
        if org is None:
            raise HTTPException(status_code=404, detail="Organization not found.")
        if settings.auth_enabled and _is_org_uninstalled(org):
            raise HTTPException(
                status_code=403,
                detail="Organization GitHub App installation is uninstalled.",
            )

        setup_complete = is_instance_setup_complete(db, settings)
        install_url = resolve_github_app_install_url(settings, db=db)

        if not settings.auth_enabled:
            all_orgs = db.scalars(select(Organization).order_by(Organization.id.asc())).all()
            summaries = [
                serialize_org_summary(o, role="admin", billing_enabled=settings.billing_enabled)
                for o in all_orgs
            ]
            active_summary = serialize_org_summary(
                org, role="admin", billing_enabled=settings.billing_enabled
            )
            return JSONResponse(
                {
                    "auth_required": False,
                    "authenticated": False,
                    "is_admin": False,
                    "can_edit_settings": True,
                    "admin_teams": sorted(effective_admin_teams_for_org(db, settings, org=org)),
                    "org": org.github_login,
                    "agy_enabled": is_org_agy_allowed(
                        db, settings, org=org, require_local_runtime=False
                    ),
                    "billing_enabled": settings.billing_enabled,
                    "deployment_mode": settings.deployment_mode,
                    "setup_complete": setup_complete,
                    "orgs": summaries,
                    "active_org": active_summary,
                    "github_app_install_url": install_url,
                    "user": None,
                }
            )

        cookie_user = get_cookie_session_user(request, settings)
        if cookie_user is None:
            raise HTTPException(status_code=401, detail="Interactive browser session required.")
        login = str(cookie_user["login"])
        mem = get_user_org_membership(db, user_login=login, org_id=org.id)
        if mem is None:
            raise HTTPException(
                status_code=403,
                detail="You do not have active membership in the requested organization.",
            )
        _, role = mem
        if org.account_type == "User":
            role = "admin"
        updated_user = {
            **cookie_user,
            "org": org.github_login,
            "active_org_id": org.id,
            "account_type": org.account_type,
            "role": role,
            "multi_org": True,
        }
        effective = resolve_effective_org_user(settings, updated_user, use_cache=False, db=db)
        if effective is None:
            raise HTTPException(
                status_code=403,
                detail="You do not have active membership in the requested organization.",
            )
        assert settings.session_secret
        ttl_seconds = max(300, settings.session_ttl_hours * 3600)
        session_token = sign_payload(
            {
                "login": effective["login"],
                "github_user_id": effective.get("github_user_id"),
                "name": effective.get("name"),
                "avatar_url": effective.get("avatar_url"),
                "role": effective["role"],
                "org": org.github_login,
                "active_org_id": org.id,
                "account_type": org.account_type,
                "multi_org": True,
                "exp": int(time.time()) + ttl_seconds,
            },
            settings.session_secret,
        )
        orgs, active_summary, _ = _resolve_orgs_for_auth_me(db, settings, effective)
        admin = is_org_admin(effective)
        resp = JSONResponse(
            {
                "auth_required": True,
                "authenticated": True,
                "is_admin": admin,
                "can_edit_settings": admin,
                "admin_teams": sorted(effective_admin_teams_for_org(db, settings, org=org)),
                "org": org.github_login,
                "agy_enabled": is_org_agy_allowed(
                    db, settings, org=org, require_local_runtime=False
                ),
                "billing_enabled": settings.billing_enabled,
                "deployment_mode": settings.deployment_mode,
                "setup_complete": setup_complete,
                "orgs": orgs,
                "active_org": active_summary,
                "github_app_install_url": install_url,
                "user": effective,
            }
        )
        resp.set_cookie(
            key=SESSION_COOKIE,
            value=session_token,
            max_age=ttl_seconds,
            httponly=True,
            secure=settings.cookie_secure,
            samesite="lax",
            path="/",
        )
        return resp

    @router.get("/login", response_model=None)
    def auth_login(
        request: Request,
        next: str = "/analytics",
        custom_host: str | None = None,
        db: Session = Depends(get_db),
    ) -> RedirectResponse | JSONResponse:
        safe_next = sanitize_next_path(next)
        if not settings.auth_enabled:
            return RedirectResponse(url=safe_next, status_code=302)
        err = auth_config_error(settings, db=db)
        if err is not None:
            return JSONResponse({"detail": err}, status_code=503)
        client_id, _ = resolve_effective_oauth_credentials(settings, db=db)
        assert settings.session_secret and client_id

        incoming_host = resolve_trusted_request_host(request, settings)
        canonical_host = normalize_host_header(urlparse(settings.public_url).netloc)

        # When login starts on a verified org custom domain, bounce to the canonical SaaS
        # host first so STATE_COOKIE and GitHub's registered callback URL share the same origin.
        if (
            settings.deployment_mode == "saas"
            and incoming_host
            and canonical_host
            and incoming_host != canonical_host
        ):
            custom_org = find_active_custom_domain_org(db, incoming_host)
            if custom_org is not None and custom_org.custom_domain:
                bounce_query = urlencode(
                    {"next": safe_next, "custom_host": custom_org.custom_domain}
                )
                return RedirectResponse(
                    url=f"{settings.public_url.rstrip('/')}/api/auth/login?{bounce_query}",
                    status_code=302,
                    headers={"Cache-Control": "no-store"},
                )

        verified_custom_host: str | None = None
        if settings.deployment_mode == "saas" and custom_host:
            custom_org = find_active_custom_domain_org(db, custom_host)
            if custom_org is not None and custom_org.custom_domain:
                verified_custom_host = custom_org.custom_domain

        nonce = secrets.token_urlsafe(24)
        state_payload: dict[str, Any] = {
            "nonce": nonce,
            "next": safe_next,
            "exp": int(time.time()) + STATE_TTL_SECONDS,
        }
        if verified_custom_host:
            state_payload["custom_host"] = verified_custom_host
        state_cookie_val = sign_payload(state_payload, settings.session_secret)
        redirect_uri = f"{settings.public_url.rstrip('/')}/api/auth/callback"
        params: dict[str, str] = {
            "client_id": client_id,
            "redirect_uri": redirect_uri,
            "state": nonce,
        }
        # GitHub App OAuth (`Iv*` client IDs) derives permissions from App settings (`members: read`).
        if not client_id.startswith("Iv"):
            params["scope"] = "read:org read:user"
        query = urlencode(params)
        resp = RedirectResponse(url=f"{GITHUB_AUTHORIZE_URL}?{query}", status_code=302)
        resp.set_cookie(
            key=STATE_COOKIE,
            value=state_cookie_val,
            max_age=STATE_TTL_SECONDS,
            httponly=True,
            secure=settings.cookie_secure,
            samesite="lax",
            path="/api/auth",
        )
        return resp

    @router.get("/callback", response_model=None)
    def auth_callback(
        request: Request,
        code: str | None = None,
        state: str | None = None,
        error: str | None = None,
        db: Session = Depends(get_db),
    ) -> RedirectResponse | JSONResponse:
        if not settings.auth_enabled:
            return RedirectResponse(url="/analytics", status_code=302)
        err = auth_config_error(settings, db=db)
        if err is not None:
            return JSONResponse({"detail": err}, status_code=503)
        if error:
            return _login_error_redirect("oauth_denied")
        client_id, client_secret = resolve_effective_oauth_credentials(settings, db=db)
        assert settings.session_secret and client_id and client_secret
        state_data = verify_signed_payload(request.cookies.get(STATE_COOKIE), settings.session_secret)
        if (
            not code
            or not state
            or not state_data
            or not hmac.compare_digest(str(state_data.get("nonce") or ""), state)
        ):
            return _login_error_redirect("invalid_state")

        redirect_uri = f"{settings.public_url.rstrip('/')}/api/auth/callback"
        accessible: list[tuple[Organization, str]] = []
        use_multi_org = False
        try:
            access_token = exchange_oauth_code(
                client_id=client_id,
                client_secret=client_secret,
                code=code,
                redirect_uri=redirect_uri,
            )
            org_count = db.scalar(select(func.count(Organization.id))) or 0
            use_multi_org = settings.deployment_mode == "saas" or int(org_count) > 1
            if use_multi_org:
                user, accessible = fetch_verified_multi_org_user(access_token, db, settings)
                db.commit()
                if settings.deployment_mode != "saas" and not accessible:
                    user = None
            else:
                single_org = db.scalar(select(Organization).order_by(Organization.id.asc()).limit(1))
                if single_org is not None and single_org.account_type == "User":
                    user = fetch_verified_org_user(
                        access_token,
                        single_org.github_login,
                        account_type="User",
                        github_account_id=single_org.github_account_id,
                    )
                    if user is not None:
                        user["active_org_id"] = single_org.id
                else:
                    target_login = single_org.github_login if single_org is not None else settings.github_org
                    user = fetch_verified_org_user(access_token, target_login)
                    if user is not None and single_org is not None:
                        user["active_org_id"] = single_org.id
        except Exception:
            return _login_error_redirect("oauth_failed")

        if user is None:
            resp = _login_error_redirect("not_org_member")
            resp.delete_cookie(STATE_COOKIE, path="/api/auth")
            return resp

        target = sanitize_next_path(str(state_data.get("next") or "/analytics"))
        custom_host = str(state_data.get("custom_host") or "").strip().lower()
        if settings.deployment_mode == "saas" and custom_host:
            target_org = find_active_custom_domain_org(db, custom_host)
            authorized_role: str | None = None
            if target_org is not None:
                if use_multi_org:
                    for org_row, role_name in accessible:
                        if int(org_row.id) == int(target_org.id):
                            authorized_role = role_name
                            break
                elif int(user.get("active_org_id") or 0) == int(target_org.id):
                    authorized_role = str(user.get("role") or "member")

            if target_org is None or not target_org.custom_domain or authorized_role is None:
                resp = _login_error_redirect("not_org_member")
                resp.delete_cookie(STATE_COOKIE, path="/api/auth")
                return resp

            handoff_user = {
                **user,
                "active_org_id": int(target_org.id),
                "org": target_org.github_login,
                "role": authorized_role,
            }
            handoff_token = sign_payload(
                {
                    "typ": "oauth_handoff",
                    "jti": secrets.token_urlsafe(24),
                    "target_host": target_org.custom_domain,
                    "org_id": int(target_org.id),
                    "next": target,
                    "user": handoff_user,
                    "exp": int(time.time()) + HANDOFF_TTL_SECONDS,
                },
                settings.session_secret,
            )
            handoff_url = (
                f"https://{target_org.custom_domain}/api/auth/handoff?"
                f"{urlencode({'token': handoff_token})}"
            )
            resp = RedirectResponse(
                url=handoff_url,
                status_code=302,
                headers={
                    "Cache-Control": "no-store",
                    "Referrer-Policy": "no-referrer",
                },
            )
            resp.delete_cookie(STATE_COOKIE, path="/api/auth")
            return resp

        if user.get("org"):
            raw_uid = user.get("active_org_id")
            _cache_org_membership(
                str(user["org"]),
                user["login"],
                True,
                user["role"],
                admin_teams=effective_admin_teams_for_org(
                    db, settings, org_id=int(raw_uid) if isinstance(raw_uid, int) else None
                ),
            )
        ttl_seconds = max(300, settings.session_ttl_hours * 3600)
        session_token = sign_payload(
            {**user, "exp": int(time.time()) + ttl_seconds},
            settings.session_secret,
        )
        resp = RedirectResponse(url=target, status_code=302)
        resp.delete_cookie(STATE_COOKIE, path="/api/auth")
        resp.set_cookie(
            key=SESSION_COOKIE,
            value=session_token,
            max_age=ttl_seconds,
            httponly=True,
            secure=settings.cookie_secure,
            samesite="lax",
            path="/",
        )
        return resp

    @router.get("/handoff", response_model=None)
    def auth_handoff(
        request: Request,
        token: str | None = None,
        db: Session = Depends(get_db),
    ) -> RedirectResponse | JSONResponse:
        if not settings.auth_enabled:
            return RedirectResponse(url="/analytics", status_code=302)
        if settings.deployment_mode != "saas" or not settings.session_secret or not token:
            return _login_error_redirect("invalid_state")

        payload = verify_signed_payload(token, settings.session_secret)
        if not isinstance(payload, dict) or payload.get("typ") != "oauth_handoff":
            return _login_error_redirect("invalid_state")

        jti = str(payload.get("jti") or "").strip()
        target_host = normalize_host_header(str(payload.get("target_host") or ""))
        handoff_user = payload.get("user")
        raw_org_id = payload.get("org_id")
        exp_ts = payload.get("exp")
        incoming_host = resolve_trusted_request_host(request, settings)

        if (
            not jti
            or len(jti) > 120
            or not target_host
            or not incoming_host
            or not hmac.compare_digest(incoming_host, target_host)
            or not isinstance(handoff_user, dict)
            or not handoff_user.get("login")
            or not isinstance(raw_org_id, int)
        ):
            return _login_error_redirect("invalid_state")

        target_org = find_active_custom_domain_org(db, target_host)
        if target_org is None or int(target_org.id) != raw_org_id:
            return _login_error_redirect("invalid_state")

        now = datetime.now(UTC)
        exp_dt = (
            datetime.fromtimestamp(int(exp_ts), tz=UTC)
            if isinstance(exp_ts, (int, float))
            else now + timedelta(seconds=HANDOFF_TTL_SECONDS)
        )
        # Opportunistically prune expired nonces and atomically consume `jti` (prevents replay).
        db.execute(delete(AuthHandoffNonce).where(AuthHandoffNonce.expires_at < now))
        db.add(AuthHandoffNonce(nonce=jti, expires_at=exp_dt))
        try:
            db.commit()
        except IntegrityError:
            db.rollback()
            return _login_error_redirect("invalid_state")

        if handoff_user.get("org"):
            _cache_org_membership(
                str(handoff_user["org"]),
                str(handoff_user["login"]),
                True,
                str(handoff_user.get("role") or "member"),
                admin_teams=effective_admin_teams_for_org(db, settings, org=target_org),
            )
        ttl_seconds = max(300, settings.session_ttl_hours * 3600)
        session_token = sign_payload(
            {**handoff_user, "exp": int(time.time()) + ttl_seconds},
            settings.session_secret,
        )
        target = sanitize_next_path(str(payload.get("next") or "/analytics"))
        resp = RedirectResponse(
            url=target,
            status_code=302,
            headers={
                "Cache-Control": "no-store",
                "Referrer-Policy": "no-referrer",
            },
        )
        resp.set_cookie(
            key=SESSION_COOKIE,
            value=session_token,
            max_age=ttl_seconds,
            httponly=True,
            secure=settings.cookie_secure,
            samesite="lax",
            path="/",
        )
        return resp

    @router.post("/github-token", response_model=None)
    def exchange_github_token(
        request: Request, db: Session = Depends(get_db)
    ) -> dict[str, Any] | JSONResponse:
        if not settings.auth_enabled:
            return {"auth_required": False, "token": None, "user": None}
        github_token = extract_bearer_token(request)
        if not github_token:
            return JSONResponse(
                {"detail": "Send your GitHub token in the Authorization: Bearer header."},
                status_code=401,
            )
        raw_org_header = (request.headers.get(ACTIVE_ORG_HEADER) or "").strip()
        org_row: Organization | None = None
        target_org_login = settings.github_org
        user: dict[str, Any] | None = None
        try:
            if raw_org_header:
                org_row = _lookup_org_by_header(db, raw_org_header)
                if org_row is None or _is_org_uninstalled(org_row):
                    return JSONResponse(
                        {"detail": f"Organization '{raw_org_header}' is not installed."},
                        status_code=403,
                    )
                target_org_login = org_row.github_login
                if org_row.account_type == "User":
                    user = fetch_verified_org_user(
                        github_token,
                        org_row.github_login,
                        account_type="User",
                        github_account_id=org_row.github_account_id,
                    )
                else:
                    user = fetch_verified_org_user(github_token, org_row.github_login)
            else:
                all_orgs = list(
                    db.scalars(select(Organization).order_by(Organization.id.asc())).all()
                )
                active_orgs = [o for o in all_orgs if not _is_org_uninstalled(o)]
                if not active_orgs:
                    if all_orgs:
                        return JSONResponse(
                            {"detail": "Organization GitHub App installation is uninstalled."},
                            status_code=403,
                        )
                    target_org_login = settings.github_org
                    user = fetch_verified_org_user(github_token, settings.github_org)
                else:
                    candidates: list[Organization] = active_orgs
                    if settings.deployment_mode == "self_hosted":
                        preferred = [
                            o
                            for o in active_orgs
                            if o.github_login.lower() == settings.github_org.lower()
                        ]
                        if preferred:
                            pref_ids = {o.id for o in preferred}
                            candidates = preferred + [
                                o for o in active_orgs if o.id not in pref_ids
                            ]
                    target_org_login = candidates[0].github_login
                    if (
                        len(candidates) > 1
                        and fetch_verified_org_user is _ORIG_FETCH_VERIFIED_ORG_USER
                    ):
                        matched, matched_org = _match_verified_org_from_candidates(
                            github_token, candidates
                        )
                        if matched is not None and matched_org is not None:
                            user = matched
                            org_row = matched_org
                            target_org_login = matched_org.github_login
                    else:
                        for cand in candidates:
                            if cand.account_type == "User":
                                matched = fetch_verified_org_user(
                                    github_token,
                                    cand.github_login,
                                    account_type="User",
                                    github_account_id=cand.github_account_id,
                                )
                            else:
                                matched = fetch_verified_org_user(github_token, cand.github_login)
                            if matched is not None:
                                user = matched
                                org_row = cand
                                target_org_login = cand.github_login
                                break
        except httpx.HTTPStatusError as exc:
            if exc.response.status_code in (401, 403):
                return JSONResponse({"detail": "Invalid or unauthorized GitHub token."}, status_code=401)
            return JSONResponse({"detail": "GitHub verification failed."}, status_code=502)
        except httpx.HTTPError:
            return JSONResponse({"detail": "Could not reach GitHub API."}, status_code=502)
        if user is None:
            return JSONResponse(
                {
                    "detail": (
                        f"Active membership in GitHub organization '{target_org_login}' "
                        "with read:org scope is required."
                    )
                },
                status_code=403,
            )
        _cache_org_membership(
            target_org_login,
            user["login"],
            True,
            user["role"],
            admin_teams=effective_admin_teams_for_org(db, settings, org=org_row),
        )
        return create_persisted_mcp_token(
            db,
            user=user,
            label=GH_CLI_TOKEN_LABEL,
            ttl_days=MCP_GH_TOKEN_TTL_DAYS,
            org_id=org_row.id if org_row is not None else None,
            prune_expired_label=GH_CLI_TOKEN_LABEL,
        )

    @router.post("/token", response_model=None)
    def issue_mcp_token(
        request: Request,
        body: MintTokenRequest | None = None,
        db: Session = Depends(get_db),
    ) -> dict[str, Any] | JSONResponse:
        if not settings.auth_enabled:
            return {"auth_required": False, "token": None, "user": None}
        user = get_cookie_session_user(request, settings)
        if user is None:
            status = 403 if getattr(request.state, "user", None) is not None else 401
            detail = (
                "Personal MCP tokens can only be minted from an interactive browser session."
                if status == 403
                else "Authentication required."
            )
            return JSONResponse({"detail": detail}, status_code=status)
        label = body.label if body is not None else "Personal MCP token"
        ttl_days = body.ttl_days if body is not None else MCP_DEFAULT_TOKEN_TTL_DAYS
        active_org_id = resolve_request_org_id(request, db, settings)
        bound_user = bind_user_to_org(db, settings, user, active_org_id)
        if bound_user is None:
            return JSONResponse(
                {"detail": "You do not have active membership in the requested organization."},
                status_code=403,
            )
        db.rollback()
        effective_user = resolve_effective_org_user(
            settings, bound_user, use_cache=False, db=db
        )
        if effective_user is None:
            return JSONResponse(
                {"detail": "You do not have active membership in the requested organization."},
                status_code=403,
            )
        return create_persisted_mcp_token(
            db, user=effective_user, label=label, ttl_days=ttl_days, org_id=active_org_id
        )

    @router.post("/mcp-codes", response_model=None)
    def issue_mcp_setup_code(
        request: Request,
        body: SetupCodeCreateRequest | None = None,
        db: Session = Depends(get_db),
    ) -> dict[str, Any] | JSONResponse:
        if not settings.auth_enabled:
            return {"auth_required": False, "code": None}
        user = get_cookie_session_user(request, settings)
        if user is None:
            status = 403 if getattr(request.state, "user", None) is not None else 401
            detail = (
                "Setup codes can only be created from an interactive browser session."
                if status == 403
                else "Authentication required."
            )
            return JSONResponse({"detail": detail}, status_code=status)
        label = body.label if body is not None else "Local stdio MCP"
        ttl_days = body.ttl_days if body is not None else MCP_DEFAULT_TOKEN_TTL_DAYS
        active_org_id = resolve_request_org_id(request, db, settings)
        bound_user = bind_user_to_org(db, settings, user, active_org_id)
        if bound_user is None:
            return JSONResponse(
                {"detail": "You do not have active membership in the requested organization."},
                status_code=403,
            )
        db.rollback()
        effective_user = resolve_effective_org_user(
            settings, bound_user, use_cache=False, db=db
        )
        if effective_user is None:
            return JSONResponse(
                {"detail": "You do not have active membership in the requested organization."},
                status_code=403,
            )
        return create_mcp_setup_code(
            db, user=effective_user, label=label, ttl_days=ttl_days, org_id=active_org_id
        )

    @router.post("/mcp-codes/exchange", response_model=None)
    def exchange_mcp_setup_code(
        body: SetupCodeExchangeRequest, db: Session = Depends(get_db)
    ) -> dict[str, Any] | JSONResponse:
        if not settings.auth_enabled:
            return {"auth_required": False, "token": None, "user": None}
        issued = redeem_mcp_setup_code(db, settings, body.code)
        if issued is None:
            return JSONResponse({"detail": "Invalid, expired, or already-used setup code."}, status_code=401)
        return issued

    @router.post("/logout")
    def auth_logout() -> JSONResponse:
        resp = JSONResponse({"status": "logged_out"})
        resp.delete_cookie(SESSION_COOKIE, path="/")
        resp.delete_cookie(STATE_COOKIE, path="/api/auth")
        return resp

    return router
