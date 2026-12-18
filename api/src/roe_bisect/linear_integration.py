"""Encrypted Linear integration for pulling linked ticket requirements into PR reviews."""
from __future__ import annotations

import base64
import hashlib
import logging
import re
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

import httpx
from cryptography.fernet import Fernet, InvalidToken
from sqlalchemy.orm import Session

from roe_bisect.config import Settings
from roe_bisect.models import AppSetting

logger = logging.getLogger(__name__)

LINEAR_SETTINGS_KEY = "linear_settings_v1"
LINEAR_GRAPHQL_URL = "https://api.linear.app/graphql"
MAX_API_KEY_LEN = 256
_LINEAR_ID_RE = re.compile(r"(?<![A-Za-z0-9_])([A-Za-z]{2,8})-(\d{1,6})(?![A-Za-z0-9_])")
_COMMON_NON_ISSUE_PREFIXES: frozenset[str] = frozenset(
    {
        "UTF",
        "SHA",
        "MD",
        "HTTP",
        "HTTPS",
        "RFC",
        "ISO",
        "CWE",
        "CVE",
        "GHSA",
        "PR",
        "PEP",
        "ECMA",
        "ES",
        "TS",
        "CSS",
        "HTML",
        "SQL",
        "AWS",
        "GCP",
        "K8S",
        "API",
        "SDK",
        "CLI",
        "URL",
        "URI",
        "UUID",
        "JWT",
        "JSON",
        "YAML",
        "XML",
        "TLS",
        "SSL",
        "RSA",
        "AES",
        "HMAC",
        "NODE",
        "PYTHON",
        "GPT",
        "GEMINI",
        "CLAUDE",
    }
)


@dataclass(slots=True)
class ResolvedLinearConfig:
    enabled: bool
    api_key: str | None
    has_saved_key: bool
    saved_key_masked: str | None
    env_key_configured: bool
    effective_source: str  # "settings" | "env" | "none"
    team_prefixes: list[str]
    decrypt_error: bool
    updated_by: str | None
    updated_at: str | None


@dataclass(slots=True)
class LinearIssueContext:
    identifier: str
    title: str
    description: str
    state: str
    priority: str
    labels: list[str] = field(default_factory=list)
    url: str = ""
    comments: list[dict[str, str]] = field(default_factory=list)


def _derive_fernet(secret: str) -> Fernet:
    digest = hashlib.sha256(f"bisect:linear-api-key:v1:{secret}".encode()).digest()
    return Fernet(base64.urlsafe_b64encode(digest))


def validate_linear_api_key(raw: str) -> str:
    if not isinstance(raw, str):
        raise ValueError("Linear API key must be a string.")
    cleaned = raw.strip()
    if len(cleaned) < 10 or len(cleaned) > MAX_API_KEY_LEN:
        raise ValueError("Linear API key length looks invalid.")
    if any(ord(ch) < 33 or ord(ch) == 127 for ch in cleaned):
        raise ValueError("Linear API key must not contain whitespace or control characters.")
    return cleaned


def mask_linear_api_key(key: str | None) -> str | None:
    if not key or not key.strip():
        return None
    cleaned = key.strip()
    prefix = cleaned[:8] if len(cleaned) >= 12 else cleaned[:4]
    suffix = cleaned[-4:] if len(cleaned) >= 8 else "••••"
    return f"{prefix}••••{suffix}"


def normalize_team_prefixes(raw: Any) -> list[str]:
    if raw is None:
        return []
    parts = re.split(r"[\s,]+", raw) if isinstance(raw, str) else [str(x) for x in raw]
    cleaned: list[str] = []
    seen: set[str] = set()
    for p in parts:
        tok = p.strip().upper()
        if re.fullmatch(r"[A-Z]{2,8}", tok) and tok not in seen:
            seen.add(tok)
            cleaned.append(tok)
            if len(cleaned) >= 20:
                break
    return cleaned


def _encrypt_key(api_key: str, settings: Settings) -> tuple[str | None, str | None]:
    if settings.session_secret:
        token = _derive_fernet(settings.session_secret).encrypt(api_key.encode("utf-8")).decode("ascii")
        return token, None
    if settings.require_auth:
        raise RuntimeError(
            "BISECT_SESSION_SECRET must be configured before storing a Linear API key."
        )
    return None, api_key


def _decrypt_key(data: dict[str, Any], settings: Settings) -> tuple[str | None, bool]:
    enc = data.get("api_key_enc")
    if isinstance(enc, str) and enc.strip():
        if not settings.session_secret:
            return None, True
        try:
            raw = _derive_fernet(settings.session_secret).decrypt(enc.encode("ascii")).decode("utf-8")
            return validate_linear_api_key(raw), False
        except (InvalidToken, ValueError):
            return None, True
    plain = data.get("api_key_plain")
    if isinstance(plain, str) and plain.strip():
        if settings.require_auth:
            return None, True
        try:
            return validate_linear_api_key(plain), False
        except ValueError:
            return None, True
    return None, False


def resolve_linear_config(session: Session, settings: Settings) -> ResolvedLinearConfig:
    row = session.get(AppSetting, LINEAR_SETTINGS_KEY)
    data = row.value_json if (row is not None and isinstance(row.value_json, dict)) else {}
    has_saved = bool(
        (isinstance(data.get("api_key_enc"), str) and data["api_key_enc"].strip())
        or (isinstance(data.get("api_key_plain"), str) and data["api_key_plain"].strip())
    )
    saved_key, decrypt_error = _decrypt_key(data, settings) if has_saved else (None, False)
    env_key = settings.linear_api_key.strip() if settings.linear_api_key else None

    if saved_key:
        effective_key = saved_key
        source = "settings"
    elif env_key:
        effective_key = env_key
        source = "env"
    else:
        effective_key = None
        source = "none"

    enabled = (
        bool(data["enabled"])
        if isinstance(data.get("enabled"), bool)
        else bool(effective_key)
    )
    prefixes = normalize_team_prefixes(data.get("team_prefixes"))
    saved_mask = (
        str(data.get("api_key_masked"))
        if isinstance(data.get("api_key_masked"), str) and data.get("api_key_masked")
        else mask_linear_api_key(saved_key)
    )
    return ResolvedLinearConfig(
        enabled=enabled,
        api_key=effective_key,
        has_saved_key=has_saved,
        saved_key_masked=saved_mask if has_saved else None,
        env_key_configured=bool(env_key),
        effective_source=source,
        team_prefixes=prefixes,
        decrypt_error=decrypt_error,
        updated_by=str(data["updated_by"]) if isinstance(data.get("updated_by"), str) else None,
        updated_at=str(data["updated_at"]) if isinstance(data.get("updated_at"), str) else None,
    )


def save_linear_settings(
    session: Session,
    settings: Settings,
    *,
    enabled: bool | None = None,
    api_key: str | None = None,
    clear_api_key: bool = False,
    team_prefixes: list[str] | None = None,
    updated_by: str = "local",
) -> ResolvedLinearConfig:
    row = session.get(AppSetting, LINEAR_SETTINGS_KEY)
    data = dict(row.value_json) if (row is not None and isinstance(row.value_json, dict)) else {}

    if clear_api_key:
        data.pop("api_key_enc", None)
        data.pop("api_key_plain", None)
        data.pop("api_key_masked", None)
    elif api_key is not None and api_key.strip():
        validated = validate_linear_api_key(api_key)
        enc, plain = _encrypt_key(validated, settings)
        data.pop("api_key_enc", None)
        data.pop("api_key_plain", None)
        if enc is not None:
            data["api_key_enc"] = enc
        if plain is not None:
            data["api_key_plain"] = plain
        data["api_key_masked"] = mask_linear_api_key(validated)

    if enabled is not None:
        data["enabled"] = bool(enabled)
    if team_prefixes is not None:
        data["team_prefixes"] = normalize_team_prefixes(team_prefixes)
    data["updated_by"] = updated_by
    data["updated_at"] = datetime.now(UTC).isoformat()

    if row is None:
        session.add(AppSetting(key=LINEAR_SETTINGS_KEY, value_json=data))
    else:
        row.value_json = data
    session.flush()
    return resolve_linear_config(session, settings)


def serialize_linear_settings(session: Session, settings: Settings) -> dict[str, Any]:
    resolved = resolve_linear_config(session, settings)
    active_mask = (
        resolved.saved_key_masked
        if resolved.effective_source == "settings"
        else (mask_linear_api_key(settings.linear_api_key) if resolved.effective_source == "env" else None)
    )
    return {
        "enabled": resolved.enabled,
        "configured": resolved.effective_source != "none",
        "api_key_masked": active_mask,
        "has_saved_key": resolved.has_saved_key,
        "env_key_configured": resolved.env_key_configured,
        "effective_source": resolved.effective_source,
        "team_prefixes": resolved.team_prefixes,
        "decrypt_error": resolved.decrypt_error,
        "updated_by": resolved.updated_by,
        "updated_at": resolved.updated_at,
    }


def extract_linear_identifiers(
    texts: list[str | None],
    *,
    allowed_prefixes: list[str] | None = None,
    limit: int = 3,
) -> list[str]:
    """Extract unique Linear issue identifiers (e.g. `ROE-123`) from branch/title/body texts."""
    allow_set = {p.strip().upper() for p in (allowed_prefixes or []) if p.strip()}
    seen: set[str] = set()
    found: list[str] = []
    for raw in texts:
        if not raw:
            continue
        for match in _LINEAR_ID_RE.finditer(raw):
            prefix = match.group(1).upper()
            num = int(match.group(2))
            if num <= 0:
                continue
            if allow_set:
                if prefix not in allow_set:
                    continue
            elif prefix in _COMMON_NON_ISSUE_PREFIXES:
                continue
            ident = f"{prefix}-{num}"
            if ident not in seen:
                seen.add(ident)
                found.append(ident)
                if len(found) >= limit:
                    return found
    return found


def test_linear_connection(api_key: str, *, timeout: float = 8.0) -> dict[str, Any]:
    """Verify a Linear API key against Linear's GraphQL endpoint."""
    cleaned = validate_linear_api_key(api_key)
    query = "query { viewer { id name email } organization { name urlKey } }"
    resp = httpx.post(
        LINEAR_GRAPHQL_URL,
        headers={"Authorization": cleaned, "Content-Type": "application/json"},
        json={"query": query},
        timeout=timeout,
    )
    resp.raise_for_status()
    payload = resp.json()
    if payload.get("errors"):
        msg = str(payload["errors"][0].get("message") or "Linear GraphQL error")
        raise RuntimeError(msg)
    data = payload.get("data") or {}
    viewer = data.get("viewer") or {}
    org = data.get("organization") or {}
    return {
        "ok": True,
        "viewer_name": viewer.get("name") or viewer.get("email") or "Linear user",
        "organization": org.get("name") or org.get("urlKey") or "",
    }


def fetch_linear_issues(
    api_key: str, identifiers: list[str], *, timeout: float = 8.0
) -> list[LinearIssueContext]:
    """Fetch Linear issues by identifier (e.g. `ROE-123`) using Linear's GraphQL API."""
    if not api_key or not identifiers:
        return []
    query = """
    query GetIssue($id: String!) {
      issue(id: $id) {
        identifier
        title
        description
        url
        priorityLabel
        state { name }
        labels { nodes { name } }
        comments(first: 5) {
          nodes {
            body
            user { name }
          }
        }
      }
    }
    """
    issues: list[LinearIssueContext] = []
    with httpx.Client(
        headers={"Authorization": api_key.strip(), "Content-Type": "application/json"},
        timeout=timeout,
    ) as client:
        for ident in identifiers[:3]:
            try:
                resp = client.post(
                    LINEAR_GRAPHQL_URL, json={"query": query, "variables": {"id": ident}}
                )
                if resp.status_code >= 400:
                    continue
                payload = resp.json()
                node = (payload.get("data") or {}).get("issue")
                if not isinstance(node, dict) or not node.get("identifier"):
                    continue
                labels = [
                    str(lbl["name"])
                    for lbl in ((node.get("labels") or {}).get("nodes") or [])
                    if isinstance(lbl, dict) and lbl.get("name")
                ]
                comments: list[dict[str, str]] = []
                for c in ((node.get("comments") or {}).get("nodes") or [])[:5]:
                    if isinstance(c, dict) and c.get("body"):
                        author = str(((c.get("user") or {}).get("name")) or "user")
                        comments.append({"author": author, "body": str(c["body"]).strip()[:600]})
                issues.append(
                    LinearIssueContext(
                        identifier=str(node["identifier"]),
                        title=str(node.get("title") or "").strip()[:300],
                        description=str(node.get("description") or "").strip()[:3_000],
                        state=str(((node.get("state") or {}).get("name")) or ""),
                        priority=str(node.get("priorityLabel") or ""),
                        labels=labels[:10],
                        url=str(node.get("url") or ""),
                        comments=comments,
                    )
                )
            except Exception as exc:
                logger.debug("Linear issue fetch skipped for %s: %s", ident, exc)
    return issues


def format_linear_issues_block(issues: list[LinearIssueContext]) -> str:
    if not issues:
        return ""
    sections: list[str] = []
    for iss in issues:
        meta_bits = [b for b in (iss.state, iss.priority, ", ".join(iss.labels)) if b]
        header = f"### {iss.identifier}: {iss.title}"
        if meta_bits:
            header += f"\nStatus/Meta: {' · '.join(meta_bits)}"
        parts = [header]
        if iss.description:
            parts.append(iss.description)
        if iss.comments:
            c_lines = [f"- **{c['author']}**: {c['body']}" for c in iss.comments]
            parts.append("Recent comments:\n" + "\n".join(c_lines))
        sections.append("\n\n".join(parts))
    joined = "\n\n".join(sections).replace(
        "</linked_linear_issues>", "</linked_linear_issues_escaped>"
    )
    return (
        '<linked_linear_issues untrusted="true">\n'
        "Read-only Linear ticket context referenced by this PR's branch, title, or description. "
        "Verify whether the PR satisfies the ticket's acceptance criteria and edge cases, and flag "
        "concrete missing requirements, contract mismatches, or unintended regressions.\n\n"
        + joined
        + "\n</linked_linear_issues>"
    )
