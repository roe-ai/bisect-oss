"""Production incident ingestion (Sentry & Datadog) -> roe-kb incident dossiers."""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import logging
import re
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from cryptography.fernet import Fernet, InvalidToken
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from roe_bisect.config import Settings
from roe_bisect.models import AppSetting, IncidentEvent, KbDoc, KbSnapshot, PullRequest, Repo

logger = logging.getLogger(__name__)

INCIDENT_SETTINGS_KEY = "incident_integrations_v1"
VALID_INCIDENT_PROVIDERS = frozenset({"sentry", "datadog"})
MAX_SECRET_LEN = 256
_SHA_RE = re.compile(r"\b([0-9a-f]{7,40})\b", re.IGNORECASE)
_FILE_PATH_RE = re.compile(
    r"(?<![A-Za-z0-9_./-])([A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)+\.(?:py|ts|tsx|js|jsx|go|rs|java|rb|sql|yml|yaml))"
)
_SLUG_RE = re.compile(r"[^a-z0-9]+")


@dataclass(slots=True)
class ResolvedProviderSecret:
    secret: str | None
    has_saved: bool
    masked: str | None
    env_configured: bool
    effective_source: str  # "settings" | "env" | "none"
    decrypt_error: bool


@dataclass(slots=True)
class ResolvedIncidentConfig:
    sentry: ResolvedProviderSecret
    datadog: ResolvedProviderSecret
    updated_by: str | None
    updated_at: str | None


def _derive_fernet(secret: str) -> Fernet:
    digest = hashlib.sha256(f"bisect:incident-webhooks:v1:{secret}".encode()).digest()
    return Fernet(base64.urlsafe_b64encode(digest))


def validate_webhook_secret(raw: str) -> str:
    if not isinstance(raw, str):
        raise ValueError("Webhook secret must be a string.")
    cleaned = raw.strip()
    if len(cleaned) < 8 or len(cleaned) > MAX_SECRET_LEN:
        raise ValueError("Webhook secret must be between 8 and 256 characters.")
    if any(ord(ch) < 33 or ord(ch) == 127 for ch in cleaned):
        raise ValueError("Webhook secret must not contain whitespace or control characters.")
    return cleaned


def _mask_secret(val: str | None) -> str | None:
    if not val or not val.strip():
        return None
    s = val.strip()
    if len(s) <= 8:
        return "••••••••"
    return f"{s[:4]}••••{s[-4:]}"


def _encrypt_secret(value: str, settings: Settings) -> tuple[str | None, str | None]:
    if settings.session_secret:
        token = _derive_fernet(settings.session_secret).encrypt(value.encode("utf-8")).decode("ascii")
        return token, None
    if settings.require_auth:
        raise RuntimeError(
            "BISECT_SESSION_SECRET must be configured before storing incident webhook secrets."
        )
    return None, value


def _decrypt_provider(data: dict[str, Any], provider: str, env_secret: str | None, settings: Settings) -> ResolvedProviderSecret:
    enc = data.get(f"{provider}_secret_enc")
    plain = data.get(f"{provider}_secret_plain")
    has_saved = bool((isinstance(enc, str) and enc.strip()) or (isinstance(plain, str) and plain.strip()))
    saved_val: str | None = None
    decrypt_error = False

    if isinstance(enc, str) and enc.strip():
        if settings.session_secret:
            try:
                raw = _derive_fernet(settings.session_secret).decrypt(enc.encode("ascii")).decode("utf-8")
                saved_val = validate_webhook_secret(raw)
            except (InvalidToken, ValueError):
                decrypt_error = True
        else:
            decrypt_error = True
    elif isinstance(plain, str) and plain.strip():
        if settings.require_auth:
            decrypt_error = True
        else:
            try:
                saved_val = validate_webhook_secret(plain)
            except ValueError:
                decrypt_error = True

    env_val = (env_secret or "").strip() or None
    if saved_val:
        return ResolvedProviderSecret(
            secret=saved_val,
            has_saved=True,
            masked=_mask_secret(saved_val),
            env_configured=bool(env_val),
            effective_source="settings",
            decrypt_error=False,
        )
    if env_val:
        return ResolvedProviderSecret(
            secret=env_val,
            has_saved=has_saved,
            masked=_mask_secret(env_val),
            env_configured=True,
            effective_source="env",
            decrypt_error=decrypt_error,
        )
    return ResolvedProviderSecret(
        secret=None,
        has_saved=has_saved,
        masked=None,
        env_configured=False,
        effective_source="none",
        decrypt_error=decrypt_error,
    )


def resolve_incident_config(session: Session, settings: Settings) -> ResolvedIncidentConfig:
    row = session.get(AppSetting, INCIDENT_SETTINGS_KEY)
    data = row.value_json if (row is not None and isinstance(row.value_json, dict)) else {}
    return ResolvedIncidentConfig(
        sentry=_decrypt_provider(data, "sentry", settings.sentry_webhook_secret, settings),
        datadog=_decrypt_provider(data, "datadog", settings.datadog_webhook_secret, settings),
        updated_by=str(data["updated_by"]) if isinstance(data.get("updated_by"), str) else None,
        updated_at=str(data["updated_at"]) if isinstance(data.get("updated_at"), str) else None,
    )


def serialize_incident_settings(session: Session, settings: Settings) -> dict[str, Any]:
    cfg = resolve_incident_config(session, settings)
    base = (settings.public_url or "").rstrip("/")

    def _p(item: ResolvedProviderSecret, name: str) -> dict[str, Any]:
        return {
            "configured": item.effective_source != "none",
            "has_saved_secret": item.has_saved,
            "secret_masked": item.masked,
            "env_configured": item.env_configured,
            "effective_source": item.effective_source,
            "decrypt_error": item.decrypt_error,
            "webhook_url": f"{base}/webhooks/incidents/{name}" if base else f"/webhooks/incidents/{name}",
        }

    return {
        "sentry": _p(cfg.sentry, "sentry"),
        "datadog": _p(cfg.datadog, "datadog"),
        "updated_by": cfg.updated_by,
        "updated_at": cfg.updated_at,
    }


def save_incident_settings(
    session: Session,
    settings: Settings,
    *,
    actor: str,
    sentry_secret: str | None = None,
    datadog_secret: str | None = None,
) -> tuple[dict[str, Any], dict[str, Any]]:
    before = serialize_incident_settings(session, settings)
    row = session.get(AppSetting, INCIDENT_SETTINGS_KEY)
    current = dict(row.value_json) if (row is not None and isinstance(row.value_json, dict)) else {}

    for prov, raw_val in (("sentry", sentry_secret), ("datadog", datadog_secret)):
        if raw_val is None:
            continue
        cleaned = validate_webhook_secret(raw_val)
        enc, plain = _encrypt_secret(cleaned, settings)
        current[f"{prov}_secret_enc"] = enc
        current[f"{prov}_secret_plain"] = plain

    current["updated_by"] = (actor or "admin")[:128]
    current["updated_at"] = datetime.now(UTC).isoformat()

    if row is None:
        session.add(AppSetting(key=INCIDENT_SETTINGS_KEY, value_json=current))
    else:
        row.value_json = current
    session.flush()
    after = serialize_incident_settings(session, settings)
    return before, after


def clear_incident_secret(
    session: Session, settings: Settings, *, provider: str, actor: str
) -> tuple[dict[str, Any], dict[str, Any]]:
    if provider not in VALID_INCIDENT_PROVIDERS:
        raise ValueError("Unsupported incident provider.")
    before = serialize_incident_settings(session, settings)
    row = session.get(AppSetting, INCIDENT_SETTINGS_KEY)
    current = dict(row.value_json) if (row is not None and isinstance(row.value_json, dict)) else {}
    current.pop(f"{provider}_secret_enc", None)
    current.pop(f"{provider}_secret_plain", None)
    current["updated_by"] = (actor or "admin")[:128]
    current["updated_at"] = datetime.now(UTC).isoformat()
    if row is None:
        session.add(AppSetting(key=INCIDENT_SETTINGS_KEY, value_json=current))
    else:
        row.value_json = current
    session.flush()
    return before, serialize_incident_settings(session, settings)


def verify_incident_signature(
    provider: str, raw_body: bytes, signature_header: str | None, secret: str
) -> bool:
    """Verify Sentry or Datadog webhook HMAC-SHA256 signature in constant time."""
    if not secret or not signature_header:
        return False
    sig = signature_header.strip()
    if provider == "datadog" and sig.lower().startswith("sha256="):
        sig = sig[7:].strip()
    expected = hmac.new(secret.encode("utf-8"), raw_body, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected.lower(), sig.lower())


def extract_incident_fields(provider: str, payload: dict[str, Any]) -> dict[str, Any]:
    """Normalize Sentry or Datadog webhook JSON payloads into a common incident structure."""
    stack_files: list[str] = []
    seen_files: set[str] = set()

    def _add_file(raw: Any) -> None:
        if not isinstance(raw, str):
            return
        cleaned = raw.strip().lstrip("./").lstrip("/")
        if not cleaned or ".." in cleaned or cleaned.startswith("site-packages"):
            return
        if "node_modules/" in cleaned or "/usr/" in cleaned or cleaned.startswith("venv/"):
            return
        if cleaned not in seen_files and len(stack_files) < 20:
            seen_files.add(cleaned)
            stack_files.append(cleaned)

    if provider == "sentry":
        data = payload.get("data") if isinstance(payload.get("data"), dict) else payload
        issue = data.get("issue") if isinstance(data.get("issue"), dict) else {}
        event = data.get("event") if isinstance(data.get("event"), dict) else {}
        ext_id = str(
            event.get("event_id")
            or issue.get("id")
            or payload.get("event_id")
            or payload.get("id")
            or hashlib.sha256(
                json.dumps(payload, sort_keys=True, default=str)[:4096].encode()
            ).hexdigest()[:24]
        ).strip()[:255]
        title = str(
            issue.get("title") or event.get("title") or payload.get("message") or "Sentry Incident"
        ).strip()[:512]
        culprit = str(issue.get("culprit") or event.get("culprit") or "").strip()[:512] or None
        environment = str(
            event.get("environment") or payload.get("environment") or "production"
        ).strip()[:64]
        release_raw = str(event.get("release") or payload.get("release") or "").strip()
        sha_match = _SHA_RE.search(release_raw)
        release_sha = sha_match.group(1) if sha_match else None
        project_obj = issue.get("project") if isinstance(issue.get("project"), dict) else {}
        repo_hint = str(
            project_obj.get("slug")
            or payload.get("project_slug")
            or payload.get("project")
            or payload.get("repository")
            or ""
        ).strip()
        issue_url = str(issue.get("permalink") or payload.get("url") or "").strip()[:512]

        exc_obj = event.get("exception") if isinstance(event.get("exception"), dict) else {}
        for val in (exc_obj.get("values") or [])[:5]:
            if not isinstance(val, dict):
                continue
            st = val.get("stacktrace") if isinstance(val.get("stacktrace"), dict) else {}
            for frame in (st.get("frames") or [])[-15:]:
                if isinstance(frame, dict):
                    _add_file(frame.get("filename") or frame.get("abs_path"))
        if culprit:
            for m in _FILE_PATH_RE.findall(culprit):
                _add_file(m)
        return {
            "external_event_id": ext_id,
            "title": title,
            "culprit": culprit,
            "environment": environment,
            "release_sha": release_sha,
            "repo_hint": repo_hint,
            "stack_files": stack_files,
            "issue_url": issue_url,
        }

    # Datadog monitor / alert payload
    ext_id = str(
        payload.get("id")
        or payload.get("alert_id")
        or payload.get("event_id")
        or hashlib.sha256(
            f"{payload.get('title', '')}:{payload.get('date', '')}".encode()
        ).hexdigest()[:24]
    ).strip()[:255]
    title = str(
        payload.get("title") or payload.get("event_title") or payload.get("alert_title") or "Datadog Alert"
    ).strip()[:512]
    body_text = str(payload.get("body") or payload.get("text") or payload.get("event_msg") or "")
    raw_tags = payload.get("tags")
    tags_list: list[str] = []
    if isinstance(raw_tags, list):
        tags_list = [str(t).strip() for t in raw_tags if t]
    elif isinstance(raw_tags, str):
        tags_list = [t.strip() for t in raw_tags.split(",") if t.strip()]

    environment = "production"
    repo_hint = str(payload.get("repository") or payload.get("service") or "").strip()
    release_sha: str | None = None
    for tag in tags_list:
        low = tag.lower()
        if low.startswith("env:"):
            environment = tag.split(":", 1)[1].strip()[:64] or environment
        elif low.startswith(("repo:", "repository:", "service:")):
            repo_hint = repo_hint or tag.split(":", 1)[1].strip()
        elif low.startswith(("version:", "sha:", "commit:")):
            m = _SHA_RE.search(tag.split(":", 1)[1])
            if m:
                release_sha = m.group(1)

    for m in _FILE_PATH_RE.findall(f"{title}\n{body_text[:4000]}"):
        _add_file(m)

    return {
        "external_event_id": ext_id,
        "title": title,
        "culprit": str(payload.get("alert_metric") or payload.get("hostname") or "").strip()[:512] or None,
        "environment": environment,
        "release_sha": release_sha,
        "repo_hint": repo_hint,
        "stack_files": stack_files,
        "issue_url": str(payload.get("link") or payload.get("url") or "").strip()[:512],
    }


def _resolve_repo_and_pr(
    session: Session, *, repo_hint: str, release_sha: str | None
) -> tuple[Repo | None, int | None]:
    repo: Repo | None = None
    matched_pr: int | None = None

    if release_sha and len(release_sha) >= 7:
        pr = session.scalar(
            select(PullRequest)
            .where(
                PullRequest.merge_commit_sha.startswith(release_sha)
                | PullRequest.head_sha.startswith(release_sha)
            )
            .order_by(PullRequest.id.desc())
            .limit(1)
        )
        if pr is not None:
            matched_pr = pr.number
            repo = session.get(Repo, pr.repo_id)

    if repo is None and repo_hint:
        hint_clean = repo_hint.strip().lower()
        hint_short = hint_clean.rsplit("/", 1)[-1]
        repos = list(session.scalars(select(Repo)).all())
        for cand in repos:
            if cand.full_name.lower() == hint_clean or cand.name.lower() == hint_short:
                repo = cand
                break

    if repo is not None and matched_pr is None:
        recent_pr = session.scalar(
            select(PullRequest)
            .where(PullRequest.repo_id == repo.id, PullRequest.state == "MERGED")
            .order_by(PullRequest.merged_at.desc(), PullRequest.id.desc())
            .limit(1)
        )
        if recent_pr is not None:
            matched_pr = recent_pr.number

    return repo, matched_pr


def _sanitize_markdown_line(text: str, max_len: int = 300) -> str:
    cleaned = (text or "").replace("\r", " ").replace("\n", " ").strip()
    cleaned = cleaned.replace("```", "` ` `")
    return cleaned[:max_len]


def _write_incident_kb_dossier(
    session: Session,
    settings: Settings,
    *,
    repo: Repo,
    provider: str,
    fields: dict[str, Any],
    matched_pr: int | None,
) -> str | None:
    snap = session.scalar(
        select(KbSnapshot).where(KbSnapshot.repo_id == repo.id, KbSnapshot.is_current.is_(True))
    )
    if snap is None:
        return None

    now = datetime.now(UTC)
    slug = _SLUG_RE.sub("-", fields["title"].lower()).strip("-")[:48] or "alert"
    short_hash = hashlib.sha256(
        f"{provider}:{fields['external_event_id']}".encode()
    ).hexdigest()[:8]
    rel_path = f"reverts/incident-{now.strftime('%Y%m%d')}-{slug}-{short_hash}.md"

    title_safe = _sanitize_markdown_line(fields["title"], 200)
    lines = [
        f"# Incident: {title_safe}",
        "",
        f"- **Source:** `{provider}` (`{_sanitize_markdown_line(fields['external_event_id'], 80)}`)",
        f"- **Environment:** `{_sanitize_markdown_line(fields.get('environment') or 'production', 64)}`",
        f"- **Recorded:** {now.strftime('%Y-%m-%d %H:%M UTC')}",
    ]
    if fields.get("culprit"):
        lines.append(f"- **Culprit:** `{_sanitize_markdown_line(fields['culprit'], 200)}`")
    if fields.get("release_sha"):
        lines.append(f"- **Release SHA:** `{fields['release_sha']}`")
    if matched_pr is not None:
        lines.append(f"- **Correlated PR:** `{repo.full_name}#{matched_pr}`")
    issue_url = _sanitize_markdown_line(str(fields.get("issue_url") or ""), 300)
    if issue_url.startswith("https://") and not any(
        ch.isspace() or ch in "<>()" for ch in issue_url
    ):
        lines.append(f"- **Incident Link:** {issue_url}")

    stack_files: list[str] = list(fields.get("stack_files") or [])
    if stack_files:
        lines.extend(["", "## Implicated Files", ""])
        for fpath in stack_files:
            lines.append(f"- `{_sanitize_markdown_line(fpath, 240)}`")

    lines.extend(
        [
            "",
            "## Review Guidance",
            "",
            "Future PRs modifying the implicated files above should verify error handling, "
            "edge-case inputs, and regression test coverage related to this production incident.",
        ]
    )
    content = "\n".join(lines) + "\n"

    existing = session.scalar(
        select(KbDoc).where(KbDoc.snapshot_id == snap.id, KbDoc.path == rel_path)
    )
    if existing is None:
        session.add(
            KbDoc(
                snapshot_id=snap.id,
                repo_id=repo.id,
                section="reverts",
                path=rel_path,
                title=f"Incident: {title_safe}"[:255],
                globs=stack_files[:15],
                content=content,
                character_count=len(content),
            )
        )
    else:
        existing.content = content
        existing.character_count = len(content)
        existing.globs = stack_files[:15]
    session.flush()

    # Safely mirror dossier to local roe-kb directory if present (full symlink containment check).
    if settings.kb_dir.is_dir():
        kb_root = settings.kb_dir.resolve()
        cand_full = settings.kb_dir / repo.full_name
        cand_short = settings.kb_dir / repo.name
        raw_base = cand_full if cand_full.is_dir() else cand_short
        if raw_base.is_dir() and not raw_base.is_symlink():
            base_dir = raw_base.resolve()
            try:
                base_dir.relative_to(kb_root)
                reverts_dir = base_dir / "reverts"
                if not reverts_dir.exists():
                    reverts_dir.mkdir(parents=True, exist_ok=True)
                raw_target = base_dir / rel_path
                has_symlink = raw_target.is_symlink()
                cur = raw_target.parent
                while not has_symlink and cur != kb_root and cur != cur.parent:
                    if cur.is_symlink():
                        has_symlink = True
                        break
                    cur = cur.parent
                target = raw_target.resolve()
                target.relative_to(base_dir)
                if not has_symlink and target.parent.is_dir():
                    target.write_text(content, encoding="utf-8")
            except (OSError, ValueError):
                pass

    return rel_path


def ingest_incident_event(
    session: Session,
    settings: Settings,
    *,
    provider: str,
    payload: dict[str, Any],
) -> dict[str, Any]:
    """Deduplicate, correlate, persist, and synthesize a KB dossier for an inbound production incident."""
    if provider not in VALID_INCIDENT_PROVIDERS:
        raise ValueError(f"Unsupported incident provider: {provider}")

    fields = extract_incident_fields(provider, payload)
    existing = session.scalar(
        select(IncidentEvent).where(
            IncidentEvent.provider == provider,
            IncidentEvent.external_event_id == fields["external_event_id"],
        )
    )
    if existing is not None:
        return {
            "status": "duplicate",
            "incident_id": existing.id,
            "kb_doc_path": existing.kb_doc_path,
        }

    repo, matched_pr = _resolve_repo_and_pr(
        session,
        repo_hint=fields["repo_hint"],
        release_sha=fields["release_sha"],
    )

    event = IncidentEvent(
        org_id=repo.org_id if repo else None,
        provider=provider,
        external_event_id=fields["external_event_id"],
        repo_id=repo.id if repo else None,
        title=fields["title"],
        culprit=fields["culprit"],
        environment=fields["environment"],
        release_sha=fields["release_sha"],
        stack_files=fields["stack_files"],
        matched_pr_number=matched_pr,
        status="recorded",
    )
    try:
        with session.begin_nested():
            session.add(event)
            session.flush()
    except IntegrityError:
        dup = session.scalar(
            select(IncidentEvent).where(
                IncidentEvent.provider == provider,
                IncidentEvent.external_event_id == fields["external_event_id"],
            )
        )
        return {
            "status": "duplicate",
            "incident_id": dup.id if dup else None,
            "kb_doc_path": dup.kb_doc_path if dup else None,
        }

    kb_doc_path: str | None = None
    if repo is not None:
        kb_doc_path = _write_incident_kb_dossier(
            session,
            settings,
            repo=repo,
            provider=provider,
            fields=fields,
            matched_pr=matched_pr,
        )
        if kb_doc_path:
            event.kb_doc_path = kb_doc_path
            event.status = "dossier_written"
            session.flush()

    return {
        "status": event.status,
        "incident_id": event.id,
        "repository": repo.full_name if repo else None,
        "matched_pr_number": matched_pr,
        "kb_doc_path": kb_doc_path,
    }
