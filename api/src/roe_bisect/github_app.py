"""GitHub App JWT generation, DB-backed app credential loading, and cached installation tokens."""
from __future__ import annotations

import hashlib
import logging
import threading
import time
from collections.abc import Sequence
from datetime import datetime
from pathlib import Path
from typing import Any

import httpx
import jwt
from sqlalchemy import event, select
from sqlalchemy.orm import Session

from roe_bisect.config import Settings
from roe_bisect.d1_dialect import db_cache_scope, db_cache_scope_for_engine
from roe_bisect.github_client import GitHubClient, resolve_github_token
from roe_bisect.models import Organization, PlatformGitHubApp, Repo
from roe_bisect.org_service import (
    get_platform_github_app,
    get_platform_github_app_credentials,
)

logger = logging.getLogger(__name__)

REST_BASE = "https://api.github.com"
REFRESH_SKEW_SECONDS = 300
_MAX_CACHED_TOKENS = 256


def normalize_token_repositories(
    repositories: Sequence[str] | None,
) -> tuple[str, ...] | None:
    """Normalize an optional repository allowlist to sorted short GitHub repo names.

    GitHub's `POST /app/installations/{installation_id}/access_tokens` endpoint
    accepts short repository names (e.g. `["bisect"]`, not `["roe-ai/bisect"]`).
    Returns `None` when unscoped (installation-wide discovery/sync paths).
    """
    if repositories is None:
        return None
    raw_items: Sequence[str] = (repositories,) if isinstance(repositories, str) else repositories
    cleaned: set[str] = set()
    for raw in raw_items:
        item = str(raw or "").strip()
        if not item:
            continue
        short = item.rsplit("/", 1)[-1].strip() if "/" in item else item
        if short:
            cleaned.add(short)
    if not cleaned:
        return None
    return tuple(sorted(cleaned))


class GitHubAppAuth:
    """Mints short-lived GitHub App installation tokens using an RS256 private key."""

    def __init__(
        self,
        *,
        app_id: str,
        private_key_pem: str,
        org: str,
        installation_id: int | None = None,
        app_slug: str | None = None,
        timeout: float = 30.0,
    ) -> None:
        self.app_id = str(app_id).strip()
        self.private_key_pem = private_key_pem
        self.org = org
        self._installation_id = installation_id
        self._app_slug = (app_slug or "").strip() or None
        self._timeout = timeout
        self._lock = threading.Lock()
        self._cached_tokens: dict[tuple[int, tuple[str, ...] | None], tuple[str, float]] = {}

    @classmethod
    def from_settings(cls, settings: Settings) -> GitHubAppAuth:
        if not settings.github_app_id:
            raise RuntimeError(
                "GITHUB_APP_ID and either GITHUB_APP_PRIVATE_KEY_PATH or "
                "GITHUB_APP_PRIVATE_KEY_PEM must be configured."
            )
        if settings.github_app_private_key_path:
            pem_path = Path(settings.github_app_private_key_path)
            if not pem_path.is_file():
                raise FileNotFoundError(f"GitHub App private key not found at {pem_path}")
            pem_text = pem_path.read_text(encoding="utf-8")
        elif settings.normalized_github_app_private_key_pem:
            pem_text = settings.normalized_github_app_private_key_pem
        else:
            raise RuntimeError(
                "GITHUB_APP_ID and either GITHUB_APP_PRIVATE_KEY_PATH or "
                "GITHUB_APP_PRIVATE_KEY_PEM must be configured."
            )
        return cls(
            app_id=settings.github_app_id,
            private_key_pem=pem_text,
            org=settings.github_org,
            installation_id=settings.github_app_installation_id,
        )

    @classmethod
    def from_platform_app(
        cls,
        *,
        app_id: str | int,
        private_key_pem: str,
        org: str,
        app_slug: str | None = None,
        installation_id: int | None = None,
    ) -> GitHubAppAuth:
        return cls(
            app_id=str(app_id),
            private_key_pem=private_key_pem,
            org=org,
            app_slug=app_slug,
            installation_id=installation_id,
        )

    def build_app_jwt(self, *, now: float | None = None) -> str:
        ts = int(time.time() if now is None else now)
        payload = {
            "iat": ts - 60,
            "exp": ts + 540,
            "iss": self.app_id,
        }
        token = jwt.encode(payload, self.private_key_pem, algorithm="RS256")
        return token if isinstance(token, str) else token.decode("ascii")

    def _app_headers(self) -> dict[str, str]:
        return {
            "Authorization": f"Bearer {self.build_app_jwt()}",
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
            "User-Agent": "bisect/0.1.0",
        }

    def get_app_slug(self, *, client: httpx.Client | None = None) -> str | None:
        """Fetch and cache the GitHub App slug from `GET /app`."""
        if self._app_slug:
            return self._app_slug
        with self._lock:
            if self._app_slug:
                return self._app_slug
            own_client = client is None
            http = client or httpx.Client(timeout=self._timeout)
            try:
                resp = http.get(f"{REST_BASE}/app", headers=self._app_headers())
                if resp.status_code == 200:
                    slug = str((resp.json() or {}).get("slug") or "").strip()
                    if slug:
                        self._app_slug = slug
                        return self._app_slug
            except Exception as exc:
                logger.warning("Failed fetching GitHub App metadata for app_id=%s: %s", self.app_id, exc)
            finally:
                if own_client:
                    http.close()
            return self._app_slug

    def resolve_installation_id(self, *, client: httpx.Client | None = None) -> int:
        if self._installation_id is not None:
            return self._installation_id
        own_client = client is None
        http = client or httpx.Client(timeout=self._timeout)
        try:
            headers = self._app_headers()
            resp = http.get(f"{REST_BASE}/orgs/{self.org}/installation", headers=headers)
            if resp.status_code == 200:
                self._installation_id = int(resp.json()["id"])
                return self._installation_id
            list_resp = http.get(f"{REST_BASE}/app/installations", headers=headers)
            list_resp.raise_for_status()
            installations = list_resp.json()
            for inst in installations:
                acct = (inst.get("account") or {}).get("login", "")
                if acct.lower() == self.org.lower():
                    self._installation_id = int(inst["id"])
                    return self._installation_id
            if len(installations) == 1:
                self._installation_id = int(installations[0]["id"])
                return self._installation_id
            raise RuntimeError(
                f"No GitHub App installation found for org {self.org!r}. "
                "Set GITHUB_APP_INSTALLATION_ID explicitly or install the app on the org."
            )
        finally:
            if own_client:
                http.close()

    def get_installation_token(
        self,
        *,
        installation_id: int | None = None,
        repositories: Sequence[str] | None = None,
        client: httpx.Client | None = None,
        force_refresh: bool = False,
    ) -> str:
        repo_scope = normalize_token_repositories(repositories)
        with self._lock:
            inst_id = installation_id or self.resolve_installation_id(client=client)
            cache_key = (inst_id, repo_scope)
            cached = self._cached_tokens.get(cache_key)
            now = time.time()
            if not force_refresh and cached and cached[1] - REFRESH_SKEW_SECONDS > now:
                return cached[0]

            own_client = client is None
            http = client or httpx.Client(timeout=self._timeout)
            try:
                post_kwargs: dict[str, Any] = {"headers": self._app_headers()}
                if repo_scope is not None:
                    post_kwargs["json"] = {"repositories": list(repo_scope)}
                resp = http.post(
                    f"{REST_BASE}/app/installations/{inst_id}/access_tokens",
                    **post_kwargs,
                )
                resp.raise_for_status()
                body = resp.json()
                token = str(body["token"])
                expires_raw = body.get("expires_at")
                expires_at = (
                    datetime.fromisoformat(expires_raw.replace("Z", "+00:00")).timestamp()
                    if expires_raw
                    else now + 3000
                )
                if len(self._cached_tokens) >= _MAX_CACHED_TOKENS:
                    expired_keys = [
                        k for k, (_, exp) in self._cached_tokens.items() if exp - REFRESH_SKEW_SECONDS <= now
                    ]
                    for k in expired_keys:
                        self._cached_tokens.pop(k, None)
                    if len(self._cached_tokens) >= _MAX_CACHED_TOKENS:
                        self._cached_tokens.clear()
                self._cached_tokens[cache_key] = (token, expires_at)
                return token
            finally:
                if own_client:
                    http.close()


_app_auth_lock = threading.Lock()
_app_auth_key: tuple[str, str, str, int | None] | None = None
_app_auth_instance: GitHubAppAuth | None = None

# Process-local TTL cache for non-secret `platform_github_app` presence/slug/oauth metadata.
# Avoids 1-3 redundant D1 round-trips on every `/api/auth/me` and auth middleware check.
_PLATFORM_APP_META_TTL_SECONDS = 60.0
_platform_app_meta_lock = threading.Lock()
# scope_id -> (expires_mono, exists, app_slug, has_oauth)
_platform_app_meta_cache: dict[int, tuple[float, bool, str | None, bool]] = {}


def _invalidate_platform_app_meta(scope_id: int | None = None) -> None:
    with _platform_app_meta_lock:
        if scope_id is None:
            _platform_app_meta_cache.clear()
        else:
            _platform_app_meta_cache.pop(scope_id, None)


def _get_platform_app_meta(db: Session) -> tuple[bool, str | None, bool]:
    """Return `(exists, app_slug, has_oauth)` for singleton `platform_github_app` with 60s TTL."""
    scope = db_cache_scope(db)
    now_mono = time.monotonic()
    with _platform_app_meta_lock:
        cached = _platform_app_meta_cache.get(scope)
        if cached is not None and cached[0] > now_mono:
            return cached[1], cached[2], cached[3]

    row = get_platform_github_app(db)
    if row is None:
        meta = (False, None, False)
    else:
        meta = (
            True,
            (row.app_slug or "").strip() or None,
            bool(row.client_id) and bool(row.client_secret_ciphertext),
        )
    with _platform_app_meta_lock:
        if len(_platform_app_meta_cache) > 128:
            _platform_app_meta_cache.clear()
        _platform_app_meta_cache[scope] = (now_mono + _PLATFORM_APP_META_TTL_SECONDS, *meta)
    return meta


@event.listens_for(PlatformGitHubApp, "after_insert")
@event.listens_for(PlatformGitHubApp, "after_update")
@event.listens_for(PlatformGitHubApp, "after_delete")
def _on_platform_github_app_change(_mapper: object, connection: object, _target: object) -> None:
    engine = getattr(connection, "engine", None)
    _invalidate_platform_app_meta(db_cache_scope_for_engine(engine) if engine is not None else None)


def clear_github_app_auth_cache() -> None:
    """Clear the cached `GitHubAppAuth` singleton (e.g. after manifest provisioning or in tests)."""
    global _app_auth_key, _app_auth_instance
    with _app_auth_lock:
        _app_auth_key = None
        _app_auth_instance = None
    _invalidate_platform_app_meta()
    try:
        from roe_bisect.async_github import clear_async_github_app_auth_cache

        clear_async_github_app_auth_cache()
    except Exception:
        pass


def resolve_org_installation_id(
    db: Session,
    *,
    org_id: int | None = None,
    repo: Repo | None = None,
    settings: Settings | None = None,
) -> int | None:
    """Resolve the GitHub App `installation_id` for `org_id` / `repo`, if stored in `organizations`."""
    resolved_org_id = org_id
    if resolved_org_id is None and repo is not None:
        resolved_org_id = repo.org_id
    if resolved_org_id is not None:
        org = db.get(Organization, resolved_org_id)
        if org is not None and org.installation_id is not None:
            return int(org.installation_id)
    if resolved_org_id is None and (
        settings is None or settings.deployment_mode == "self_hosted"
    ):
        inst_ids = list(
            db.scalars(
                select(Organization.installation_id)
                .where(
                    Organization.installation_id.is_not(None),
                    Organization.installation_status != "uninstalled",
                )
                .order_by(Organization.id.asc())
                .limit(2)
            ).all()
        )
        if len(inst_ids) == 1 and inst_ids[0] is not None:
            return int(inst_ids[0])
    return None


def has_configured_github_app(settings: Settings, db: Session | None = None) -> bool:
    """Return True when either env-based or DB-backed `platform_github_app` credentials exist."""
    if settings.has_github_app:
        return True
    if db is not None:
        exists, _, _ = _get_platform_app_meta(db)
        if exists:
            return True
    return False


def get_github_app_auth(settings: Settings, *, db: Session | None = None) -> GitHubAppAuth:
    """Return a cached `GitHubAppAuth` (path env -> DB `platform_github_app` -> direct PEM env)."""
    global _app_auth_key, _app_auth_instance
    if settings.github_app_id and settings.github_app_private_key_path:
        key = (
            str(settings.github_app_id),
            str(settings.github_app_private_key_path),
            settings.github_org,
            settings.github_app_installation_id,
        )
        with _app_auth_lock:
            if _app_auth_instance is None or _app_auth_key != key:
                _app_auth_instance = GitHubAppAuth.from_settings(settings)
                _app_auth_key = key
            return _app_auth_instance

    if db is not None:
        creds = get_platform_github_app_credentials(db, settings)
        if creds is not None:
            pem_fp = hashlib.sha256(creds["pem"].encode("utf-8")).hexdigest()[:16]
            key = (
                f"db:{creds['app_id']}",
                pem_fp,
                settings.github_org,
                settings.github_app_installation_id,
            )
            with _app_auth_lock:
                if _app_auth_instance is None or _app_auth_key != key:
                    _app_auth_instance = GitHubAppAuth.from_platform_app(
                        app_id=creds["app_id"],
                        private_key_pem=creds["pem"],
                        org=settings.github_org,
                        app_slug=creds.get("app_slug"),
                        installation_id=settings.github_app_installation_id,
                    )
                    _app_auth_key = key
                return _app_auth_instance

    pem_env = settings.normalized_github_app_private_key_pem
    if settings.github_app_id and pem_env:
        pem_fp = hashlib.sha256(pem_env.encode("utf-8")).hexdigest()[:16]
        key = (
            f"env-pem:{settings.github_app_id}",
            pem_fp,
            settings.github_org,
            settings.github_app_installation_id,
        )
        with _app_auth_lock:
            if _app_auth_instance is None or _app_auth_key != key:
                _app_auth_instance = GitHubAppAuth(
                    app_id=settings.github_app_id,
                    private_key_pem=pem_env,
                    org=settings.github_org,
                    installation_id=settings.github_app_installation_id,
                )
                _app_auth_key = key
            return _app_auth_instance

    return GitHubAppAuth.from_settings(settings)


def resolve_github_app_slug(
    settings: Settings, *, db: Session | None = None, allow_network: bool = False
) -> str | None:
    """Return the GitHub App slug from env, DB, or cached `GET /app` metadata."""
    env_slug = (settings.github_app_slug or "").strip()
    if env_slug and all(ch.isascii() and (ch.isalnum() or ch == "-") for ch in env_slug):
        return env_slug
    has_key_path = bool(settings.github_app_id and settings.github_app_private_key_path)
    db_exists = False
    db_slug: str | None = None
    if db is not None:
        db_exists, db_slug, _ = _get_platform_app_meta(db)
        if not has_key_path and db_slug:
            return db_slug
    if settings.has_github_app:
        try:
            auth = get_github_app_auth(settings, db=db if db_exists else None)
            if auth._app_slug:
                return auth._app_slug
            if allow_network:
                return auth.get_app_slug()
        except Exception:
            return None
    if db_slug:
        return db_slug
    return None


def resolve_github_app_install_url(
    settings: Settings, *, db: Session | None = None, allow_network: bool = False
) -> str | None:
    """Return the GitHub App installation URL if an App slug is known."""
    slug = resolve_github_app_slug(settings, db=db, allow_network=allow_network)
    if slug:
        return f"https://github.com/apps/{slug}/installations/new"
    return None


def resolve_effective_webhook_secret(settings: Settings, db: Session | None = None) -> str | None:
    """Return the GitHub webhook secret, preferring env `GITHUB_WEBHOOK_SECRET` over DB."""
    if settings.github_webhook_secret:
        return settings.github_webhook_secret
    if db is not None:
        creds = get_platform_github_app_credentials(db, settings)
        if creds is not None:
            return str(creds["webhook_secret"])
    return None


def has_effective_oauth_credentials(
    settings: Settings, db: Session | None = None
) -> bool:
    """Fast check whether OAuth credentials exist (env or DB) without Fernet-decrypting secrets."""
    if settings.github_oauth_client_id and settings.github_oauth_client_secret:
        return True
    if db is not None:
        _, _, has_oauth = _get_platform_app_meta(db)
        if has_oauth:
            return True
    return False


def resolve_effective_oauth_credentials(
    settings: Settings, db: Session | None = None
) -> tuple[str | None, str | None]:
    """Return `(client_id, client_secret)` preferring env OAuth vars over DB `platform_github_app`."""
    if settings.github_oauth_client_id and settings.github_oauth_client_secret:
        return settings.github_oauth_client_id, settings.github_oauth_client_secret
    if db is not None:
        creds = get_platform_github_app_credentials(db, settings)
        if creds is not None:
            return str(creds["client_id"]), str(creds["client_secret"])
    return settings.github_oauth_client_id, settings.github_oauth_client_secret


def resolve_runtime_github_token(
    settings: Settings,
    *,
    installation_id: int | None = None,
    repositories: Sequence[str] | None = None,
    db: Session | None = None,
) -> str:
    """Return a GitHub App installation token when configured (env or DB), else PAT / `gh`."""
    if has_configured_github_app(settings, db=db):
        return get_github_app_auth(settings, db=db).get_installation_token(
            installation_id=installation_id,
            repositories=repositories,
        )
    return resolve_github_token(settings.github_token)


def create_github_client(
    settings: Settings,
    *,
    installation_id: int | None = None,
    repositories: Sequence[str] | None = None,
    db: Session | None = None,
    timeout: float = 60.0,
    max_retries: int = 5,
) -> GitHubClient:
    repo_scope = normalize_token_repositories(repositories)
    if has_configured_github_app(settings, db=db):
        auth = get_github_app_auth(settings, db=db)
        token = auth.get_installation_token(
            installation_id=installation_id,
            repositories=repo_scope,
        )
        return GitHubClient(
            token=token,
            timeout=timeout,
            max_retries=max_retries,
            token_refresher=lambda: auth.get_installation_token(
                installation_id=installation_id,
                repositories=repo_scope,
                force_refresh=True,
            ),
        )
    return GitHubClient(
        token=resolve_runtime_github_token(
            settings,
            installation_id=installation_id,
            repositories=repo_scope,
            db=db,
        ),
        timeout=timeout,
        max_retries=max_retries,
    )
