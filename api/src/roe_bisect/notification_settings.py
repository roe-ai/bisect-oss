"""Runtime Slack OnCall notification settings stored in `org_settings` / `app_settings`.

Supports an org-admin-managed Slack Incoming Webhook (or Slack Workflow webhook)
stored encrypted at rest using a Fernet key derived from `BISECT_SESSION_SECRET`.
In single-org `self_hosted` mode, falls back cleanly to legacy `app_settings` and
deployment environment variables (`BISECT_ONCALL_SLACK_WEBHOOK_URL`,
`BISECT_SLACK_WEBHOOK_URL`, or `BISECT_SLACK_BOT_TOKEN` + `BISECT_ONCALL_SLACK_CHANNEL`).
In multi-org / `saas` mode, settings are strictly isolated per organization in
`org_settings` with zero global `app_settings` or host-environment fallback.
"""
from __future__ import annotations

import base64
import hashlib
import logging
import re
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any, Literal
from urllib.parse import urlparse

from cryptography.fernet import Fernet, InvalidToken
from sqlalchemy.orm import Session

from roe_bisect.config import Settings
from roe_bisect.models import AppSetting, OrgSetting

logger = logging.getLogger(__name__)

NOTIFICATION_SETTINGS_KEY = "notification_settings_v1"
ALLOWED_SLACK_WEBHOOK_HOSTS = frozenset({"hooks.slack.com"})
SLACK_WEBHOOK_PATH_RE = re.compile(
    r"^/(?:services|triggers)/[A-Za-z0-9_-]{4,64}/[A-Za-z0-9_-]{4,64}/[A-Za-z0-9_-]{8,128}$"
)
MAX_WEBHOOK_URL_LEN = 512

NotificationSource = Literal["settings_webhook", "env_webhook", "env_bot", "none"]


@dataclass(slots=True)
class ResolvedNotificationConfig:
    enabled: bool
    webhook_url: str | None
    has_saved_webhook: bool
    saved_webhook_masked: str | None
    env_webhook_url: str | None
    bot_token: str | None
    bot_channel: str | None
    effective_source: NotificationSource
    decrypt_error: bool
    updated_by: str | None
    updated_at: str | None
    weekly_digest_enabled: bool = False


def validate_slack_webhook_url(raw: str) -> str:
    """Strictly validate a Slack Incoming/Workflow Webhook URL to prevent SSRF."""
    if not isinstance(raw, str):
        raise ValueError("Slack webhook URL must be a string.")
    cleaned = raw.strip()
    if not cleaned:
        raise ValueError("Slack webhook URL cannot be empty.")
    if len(cleaned) > MAX_WEBHOOK_URL_LEN:
        raise ValueError(f"Slack webhook URL exceeds {MAX_WEBHOOK_URL_LEN} characters.")
    if any(ord(ch) < 33 or ord(ch) == 127 for ch in cleaned):
        raise ValueError("Slack webhook URL must not contain whitespace or control characters.")

    parsed = urlparse(cleaned)
    if parsed.scheme.lower() != "https":
        raise ValueError("Slack webhook URL must use https://.")
    if parsed.username is not None or parsed.password is not None:
        raise ValueError("Slack webhook URL must not include embedded credentials.")
    if parsed.port is not None:
        raise ValueError("Slack webhook URL must not specify a custom port.")
    host = (parsed.hostname or "").lower()
    if host not in ALLOWED_SLACK_WEBHOOK_HOSTS:
        raise ValueError("Slack webhook URL must point to https://hooks.slack.com/services/… or /triggers/…")
    if parsed.query or parsed.fragment:
        raise ValueError("Slack webhook URL must not include query parameters or fragments.")

    path = parsed.path or ""
    if not SLACK_WEBHOOK_PATH_RE.fullmatch(path):
        raise ValueError(
            "Slack webhook path must match /services/<team>/<channel>/<token> or /triggers/<team>/<workflow>/<token>."
        )

    return f"https://hooks.slack.com{path}"


def mask_slack_webhook_url(url: str | None) -> str | None:
    """Return a non-secret display mask showing only the prefix and final 4 characters."""
    if not url:
        return None
    cleaned = url.strip()
    if not cleaned:
        return None
    parsed = urlparse(cleaned)
    path = parsed.path or ""
    prefix = "/triggers/" if path.startswith("/triggers/") else "/services/"
    tail = path.rstrip("/").rsplit("/", 1)[-1]
    suffix = tail[-4:] if len(tail) >= 4 else "••••"
    return f"https://hooks.slack.com{prefix}••••{suffix}"


def _derive_fernet(secret: str) -> Fernet:
    digest = hashlib.sha256(f"bisect:slack-webhook:v1:{secret}".encode()).digest()
    return Fernet(base64.urlsafe_b64encode(digest))


def _encrypt_webhook(url: str, settings: Settings) -> tuple[str | None, str | None]:
    """Return `(encrypted_token, plaintext_dev_fallback)`."""
    if settings.session_secret:
        token = _derive_fernet(settings.session_secret).encrypt(url.encode("utf-8")).decode("ascii")
        return token, None
    if settings.require_auth:
        raise RuntimeError(
            "BISECT_SESSION_SECRET must be configured before storing a Slack webhook URL."
        )
    return None, url


def _decrypt_webhook(
    data: dict[str, Any], settings: Settings
) -> tuple[str | None, bool]:
    """Return `(plaintext_url, decrypt_error)`."""
    enc = data.get("webhook_url_enc")
    if isinstance(enc, str) and enc.strip():
        if not settings.session_secret:
            logger.warning(
                "Encrypted Slack webhook exists in app_settings, but BISECT_SESSION_SECRET is unset."
            )
            return None, True
        try:
            raw = _derive_fernet(settings.session_secret).decrypt(enc.encode("ascii")).decode("utf-8")
            return validate_slack_webhook_url(raw), False
        except (InvalidToken, ValueError):
            logger.warning(
                "Could not decrypt stored Slack webhook URL (BISECT_SESSION_SECRET may have rotated)."
            )
            return None, True

    plain = data.get("webhook_url_plain")
    if isinstance(plain, str) and plain.strip():
        if settings.require_auth:
            logger.warning("Ignoring unencrypted dev Slack webhook while BISECT_REQUIRE_AUTH=true.")
            return None, True
        try:
            return validate_slack_webhook_url(plain), False
        except ValueError:
            return None, True
    return None, False


def _load_notification_data(
    session: Session,
    *,
    org_id: int | None = None,
    allow_app_fallback: bool = True,
) -> dict[str, Any]:
    """Load raw notification JSON from `org_settings`, falling back to `app_settings` if allowed."""
    if org_id is not None:
        org_row = session.get(OrgSetting, (org_id, NOTIFICATION_SETTINGS_KEY))
        if org_row is not None and isinstance(org_row.value_json, dict):
            return dict(org_row.value_json)
    if allow_app_fallback:
        app_row = session.get(AppSetting, NOTIFICATION_SETTINGS_KEY)
        if app_row is not None and isinstance(app_row.value_json, dict):
            return dict(app_row.value_json)
    return {}


def resolve_notification_config(
    session: Session,
    settings: Settings,
    *,
    org_id: int | None = None,
    allow_app_fallback: bool = True,
    allow_env_fallback: bool = True,
) -> ResolvedNotificationConfig:
    """Resolve effective Slack OnCall alert settings from DB overrides + optional env defaults."""
    data = _load_notification_data(
        session, org_id=org_id, allow_app_fallback=allow_app_fallback
    )

    enabled = (
        bool(data["enabled"])
        if isinstance(data.get("enabled"), bool)
        else (bool(settings.audit_slack_enabled) if allow_env_fallback else False)
    )
    weekly_digest_enabled = bool(data.get("weekly_digest_enabled", False))
    has_stored_entry = bool(
        (isinstance(data.get("webhook_url_enc"), str) and data["webhook_url_enc"].strip())
        or (isinstance(data.get("webhook_url_plain"), str) and data["webhook_url_plain"].strip())
    )
    saved_url, decrypt_error = _decrypt_webhook(data, settings) if has_stored_entry else (None, False)
    saved_masked = (
        str(data.get("webhook_masked"))
        if isinstance(data.get("webhook_masked"), str) and data.get("webhook_masked")
        else mask_slack_webhook_url(saved_url)
    )

    env_webhook_raw = (
        (settings.oncall_slack_webhook_url or settings.slack_webhook_url)
        if allow_env_fallback
        else None
    )
    env_webhook: str | None = None
    if env_webhook_raw:
        try:
            env_webhook = validate_slack_webhook_url(env_webhook_raw)
        except ValueError:
            logger.warning("Ignoring invalid Slack webhook URL from environment configuration.")

    bot_token = settings.slack_bot_token if allow_env_fallback else None
    bot_channel = settings.oncall_slack_channel if allow_env_fallback else None

    if saved_url:
        effective_webhook: str | None = saved_url
        source: NotificationSource = "settings_webhook"
    elif env_webhook:
        effective_webhook = env_webhook
        source = "env_webhook"
    elif bot_token and bot_channel:
        effective_webhook = None
        source = "env_bot"
    else:
        effective_webhook = None
        source = "none"

    return ResolvedNotificationConfig(
        enabled=enabled,
        webhook_url=effective_webhook,
        has_saved_webhook=has_stored_entry,
        saved_webhook_masked=saved_masked if has_stored_entry else None,
        env_webhook_url=env_webhook,
        bot_token=bot_token,
        bot_channel=bot_channel,
        effective_source=source,
        decrypt_error=decrypt_error,
        updated_by=str(data["updated_by"]) if isinstance(data.get("updated_by"), str) else None,
        updated_at=str(data["updated_at"]) if isinstance(data.get("updated_at"), str) else None,
        weekly_digest_enabled=weekly_digest_enabled,
    )


def effective_notification_settings(
    session: Session,
    settings: Settings,
    *,
    org_id: int | None = None,
    allow_app_fallback: bool = True,
    allow_env_fallback: bool = True,
) -> Settings:
    """Return a shallow `Settings` copy carrying the DB-resolved OnCall Slack configuration."""
    resolved = resolve_notification_config(
        session,
        settings,
        org_id=org_id,
        allow_app_fallback=allow_app_fallback,
        allow_env_fallback=allow_env_fallback,
    )
    updates: dict[str, Any] = {
        "audit_slack_enabled": resolved.enabled,
        "oncall_slack_webhook_url": resolved.webhook_url,
        "slack_webhook_url": None,
        "slack_bot_token": resolved.bot_token,
        "oncall_slack_channel": resolved.bot_channel,
    }
    return settings.model_copy(update=updates)


def serialize_notification_settings(
    session: Session,
    settings: Settings,
    *,
    org_id: int | None = None,
    allow_app_fallback: bool = True,
    allow_env_fallback: bool = True,
) -> dict[str, Any]:
    """Return a secret-free status payload safe to render in the dashboard Settings UI."""
    resolved = resolve_notification_config(
        session,
        settings,
        org_id=org_id,
        allow_app_fallback=allow_app_fallback,
        allow_env_fallback=allow_env_fallback,
    )
    active_mask: str | None = None
    if resolved.effective_source == "settings_webhook":
        active_mask = resolved.saved_webhook_masked or mask_slack_webhook_url(resolved.webhook_url)
    elif resolved.effective_source == "env_webhook":
        active_mask = mask_slack_webhook_url(resolved.env_webhook_url)
    elif resolved.has_saved_webhook:
        active_mask = resolved.saved_webhook_masked

    return {
        "enabled": resolved.enabled,
        "weekly_digest_enabled": resolved.weekly_digest_enabled,
        "webhook_configured": resolved.effective_source in ("settings_webhook", "env_webhook"),
        "webhook_masked": active_mask,
        "has_saved_webhook": resolved.has_saved_webhook,
        "env_webhook_configured": bool(resolved.env_webhook_url),
        "bot_configured": bool(resolved.bot_token and resolved.bot_channel),
        "bot_channel": resolved.bot_channel if (resolved.bot_token and resolved.bot_channel) else None,
        "effective_source": resolved.effective_source,
        "decrypt_error": resolved.decrypt_error,
        "audit_hour_utc": settings.audit_hour_utc,
        "audit_weekday_utc": settings.audit_weekday_utc,
        "updated_by": resolved.updated_by,
        "updated_at": resolved.updated_at,
    }


def _audit_snapshot(resolved: ResolvedNotificationConfig) -> dict[str, Any]:
    return {
        "enabled": resolved.enabled,
        "weekly_digest_enabled": resolved.weekly_digest_enabled,
        "has_saved_webhook": resolved.has_saved_webhook,
        "webhook_masked": resolved.saved_webhook_masked,
        "effective_source": resolved.effective_source,
    }


def _persist_notification_data(
    session: Session,
    payload: dict[str, Any],
    *,
    org_id: int | None,
    allow_app_fallback: bool,
) -> None:
    now = datetime.now(UTC)
    if not allow_app_fallback:
        if org_id is None:
            raise ValueError("An active organization is required to save notification settings.")
        org_row = session.get(OrgSetting, (org_id, NOTIFICATION_SETTINGS_KEY))
        if org_row is None:
            session.add(
                OrgSetting(
                    org_id=org_id,
                    key=NOTIFICATION_SETTINGS_KEY,
                    value_json=dict(payload),
                    updated_at=now,
                )
            )
        else:
            org_row.value_json = dict(payload)
            org_row.updated_at = now
        session.flush()
        return

    row = session.get(AppSetting, NOTIFICATION_SETTINGS_KEY)
    if row is None:
        session.add(AppSetting(key=NOTIFICATION_SETTINGS_KEY, value_json=dict(payload)))
    else:
        row.value_json = dict(payload)
    if org_id is not None:
        org_row = session.get(OrgSetting, (org_id, NOTIFICATION_SETTINGS_KEY))
        if org_row is not None:
            org_row.value_json = dict(payload)
            org_row.updated_at = now
    session.flush()


def save_notification_settings(
    session: Session,
    settings: Settings,
    *,
    actor: str,
    enabled: bool | None = None,
    webhook_url: str | None = None,
    weekly_digest_enabled: bool | None = None,
    org_id: int | None = None,
    allow_app_fallback: bool = True,
    allow_env_fallback: bool = True,
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Persist Slack alert enablement and/or encrypted webhook URL; return masked audit before/after."""
    if not allow_app_fallback and org_id is None:
        raise ValueError("An active organization is required to save notification settings.")
    before_resolved = resolve_notification_config(
        session,
        settings,
        org_id=org_id,
        allow_app_fallback=allow_app_fallback,
        allow_env_fallback=allow_env_fallback,
    )
    before_audit = _audit_snapshot(before_resolved)

    current = _load_notification_data(
        session, org_id=org_id, allow_app_fallback=allow_app_fallback
    )

    if enabled is not None:
        current["enabled"] = bool(enabled)
    elif "enabled" not in current:
        current["enabled"] = before_resolved.enabled

    if weekly_digest_enabled is not None:
        current["weekly_digest_enabled"] = bool(weekly_digest_enabled)

    if webhook_url is not None:
        validated = validate_slack_webhook_url(webhook_url)
        enc, plain = _encrypt_webhook(validated, settings)
        current.pop("webhook_url_enc", None)
        current.pop("webhook_url_plain", None)
        if enc is not None:
            current["webhook_url_enc"] = enc
        else:
            current["webhook_url_plain"] = plain
        current["webhook_masked"] = mask_slack_webhook_url(validated)

    current["updated_by"] = (actor or "local").strip()[:128] or "local"
    current["updated_at"] = datetime.now(UTC).isoformat()

    _persist_notification_data(
        session,
        current,
        org_id=org_id,
        allow_app_fallback=allow_app_fallback,
    )

    after_resolved = resolve_notification_config(
        session,
        settings,
        org_id=org_id,
        allow_app_fallback=allow_app_fallback,
        allow_env_fallback=allow_env_fallback,
    )
    return before_audit, _audit_snapshot(after_resolved)


def clear_saved_webhook(
    session: Session,
    settings: Settings,
    *,
    actor: str,
    org_id: int | None = None,
    allow_app_fallback: bool = True,
    allow_env_fallback: bool = True,
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Remove the DB-stored Slack webhook override while preserving the enabled toggle."""
    if not allow_app_fallback and org_id is None:
        raise ValueError("An active organization is required to clear notification settings.")
    before_resolved = resolve_notification_config(
        session,
        settings,
        org_id=org_id,
        allow_app_fallback=allow_app_fallback,
        allow_env_fallback=allow_env_fallback,
    )
    before_audit = _audit_snapshot(before_resolved)

    current = _load_notification_data(
        session, org_id=org_id, allow_app_fallback=allow_app_fallback
    )
    if current:
        current.pop("webhook_url_enc", None)
        current.pop("webhook_url_plain", None)
        current.pop("webhook_masked", None)
        current["updated_by"] = (actor or "local").strip()[:128] or "local"
        current["updated_at"] = datetime.now(UTC).isoformat()
        _persist_notification_data(
            session,
            current,
            org_id=org_id,
            allow_app_fallback=allow_app_fallback,
        )

    after_resolved = resolve_notification_config(
        session,
        settings,
        org_id=org_id,
        allow_app_fallback=allow_app_fallback,
        allow_env_fallback=allow_env_fallback,
    )
    return before_audit, _audit_snapshot(after_resolved)
