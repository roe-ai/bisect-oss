"""Runtime review-backend, provider, model, and per-org BYOK overrides.

`BISECT_BACKEND`, `BISECT_REVIEW_MODEL`, and `BISECT_FAST_MODEL` remain the deployment
defaults. In single-org `self_hosted` deployments, global overrides live in `app_settings`
(with per-org overrides in `org_settings` taking precedence). In multi-org / `saas`
deployments, provider, model, BYOK API keys (`org_secrets`), and spend caps are strictly
isolated per `Organization`.
"""
from __future__ import annotations

import logging
import re
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from roe_bisect.config import (
    VALID_LLM_PROVIDERS,
    BackendKind,
    LlmProviderKind,
    Settings,
    infer_provider_for_model,
)
from roe_bisect.models import AppSetting, Organization, OrgSetting
from roe_bisect.org_service import PROVIDER_SECRET_KINDS, get_org_secret

logger = logging.getLogger(__name__)

REVIEW_BACKEND_KEY = "review_backend"
REVIEWER_MODEL_SETTINGS_KEY = "reviewer_model_settings_v1"
LEGACY_ORG_PROVIDER_SETTINGS_KEY = "reviewer_provider"
VALID_BACKENDS: tuple[BackendKind, ...] = ("agy", "gemini-api")
MODEL_NAME_MAX_LENGTH = 64
MODEL_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/-]{0,63}$")


def _is_valid_model_name(cleaned: str) -> bool:
    return (
        len(cleaned) <= MODEL_NAME_MAX_LENGTH
        and bool(MODEL_NAME_RE.fullmatch(cleaned))
        and ".." not in cleaned
        and "//" not in cleaned
    )


def validate_model_name(raw: str, *, field_name: str = "model") -> str:
    cleaned = raw.strip()
    if not cleaned:
        raise ValueError(f"{field_name} must be a non-empty string.")
    if len(cleaned) > MODEL_NAME_MAX_LENGTH:
        raise ValueError(f"{field_name} must be at most {MODEL_NAME_MAX_LENGTH} characters.")
    if not MODEL_NAME_RE.fullmatch(cleaned):
        raise ValueError(
            f"{field_name} must start with a letter or digit and may only contain "
            "letters, digits, and '-', '_', '.', ':', '/'."
        )
    if ".." in cleaned or "//" in cleaned:
        raise ValueError(f"{field_name} must not contain '..' or '//'.")
    return cleaned


def _allow_app_settings_fallback(
    session: Session, settings: Settings | None, org_id: int | None
) -> bool:
    if settings is not None:
        if settings.deployment_mode == "saas":
            return False
        if org_id is not None:
            org_count = session.scalar(select(func.count(Organization.id))) or 0
            if int(org_count) > 1:
                return False
    return True


def _load_raw_model_settings(
    session: Session,
    *,
    org_id: int | None = None,
    allow_app_fallback: bool = True,
) -> dict[str, Any] | None:
    if org_id is not None:
        org_row = session.get(OrgSetting, (org_id, REVIEWER_MODEL_SETTINGS_KEY))
        if org_row is not None and isinstance(org_row.value_json, dict):
            return org_row.value_json
        legacy_row = session.get(OrgSetting, (org_id, LEGACY_ORG_PROVIDER_SETTINGS_KEY))
        if legacy_row is not None and isinstance(legacy_row.value_json, dict):
            return legacy_row.value_json
        if not allow_app_fallback:
            return None
    if allow_app_fallback:
        row = session.get(AppSetting, REVIEWER_MODEL_SETTINGS_KEY)
        if row is not None and isinstance(row.value_json, dict):
            return row.value_json
    return None


def is_org_agy_allowed(
    session: Session | None,
    settings: Settings,
    *,
    org: Organization | None = None,
    org_id: int | None = None,
    require_local_runtime: bool = False,
) -> bool:
    """Return True iff the given organization is authorized to use the Antigravity CLI (`agy`).

    Security invariants:
    - When `require_local_runtime=True` (actual `agy` execution or credential hydration/mutation),
      requires `settings.agy_runtime_enabled` so public `BisectApiContainer` processes
      (`BISECT_ENABLE_AGY=false`) NEVER execute `agy` or decrypt `agy` credentials.
    - When `require_local_runtime=False` (UI feature advertising in `/api/auth/me` or reviewer
      metadata), also honors `settings.agy_routed_externally=True` when the edge Worker routes
      allowlisted-org `agy` requests/jobs to a separate, isolated container pool.
    - In `saas` mode without `BISECT_AGY_ALLOWED_ORG_IDS` / `BISECT_AGY_ALLOWED_ORGS`: always False.
    - When an allowlist is configured, strictly requires an `Organization` row (never personal
      `User` workspaces) matching configured GitHub numeric account IDs and/or logins.
    - In `self_hosted` mode with no allowlist, preserves legacy deployment-wide `agy_runtime_enabled`.
    """
    runtime_ok = settings.agy_runtime_enabled
    if require_local_runtime:
        if not runtime_ok:
            return False
    else:
        if not (runtime_ok or (settings.agy_routed_externally and settings.has_agy_org_allowlist)):
            return False

    if not settings.has_agy_org_allowlist:
        return settings.deployment_mode != "saas" and runtime_ok

    target_org = org
    if target_org is None and org_id is not None and session is not None:
        target_org = session.get(Organization, org_id)
    if target_org is None:
        return False
    if (target_org.account_type or "").strip().lower() != "organization":
        return False
    inst_status = (target_org.installation_status or "active").strip().lower()
    if inst_status and inst_status != "active":
        return False

    allowed_ids = settings.agy_allowed_org_id_set
    if allowed_ids:
        if target_org.github_account_id is None:
            return False
        if int(target_org.github_account_id) not in allowed_ids:
            return False

    allowed_logins = settings.agy_allowed_org_login_set
    if allowed_logins:
        login_norm = (target_org.github_login or "").strip().lower()
        if not login_norm or login_norm not in allowed_logins:
            return False

    return True


def load_backend_override(
    session: Session,
    *,
    org_id: int | None = None,
    allow_app_fallback: bool = True,
) -> dict[str, Any] | None:
    """Return the saved override, or None when the deployment default should win."""
    if org_id is not None:
        org_row = session.get(OrgSetting, (org_id, REVIEW_BACKEND_KEY))
        if org_row is not None and isinstance(org_row.value_json, dict):
            org_backend = org_row.value_json.get("backend")
            if org_backend in VALID_BACKENDS:
                return {
                    "backend": org_backend,
                    "updated_by": org_row.value_json.get("updated_by"),
                    "updated_at": org_row.value_json.get("updated_at"),
                }
    if not allow_app_fallback:
        return None
    row = session.get(AppSetting, REVIEW_BACKEND_KEY)
    if row is None:
        return None
    data = row.value_json or {}
    backend = data.get("backend")
    if backend not in VALID_BACKENDS:
        return None
    return {
        "backend": backend,
        "updated_by": data.get("updated_by"),
        "updated_at": data.get("updated_at"),
    }


def load_model_overrides(
    session: Session,
    *,
    org_id: int | None = None,
    allow_app_fallback: bool = True,
) -> dict[str, Any] | None:
    """Return saved model overrides (`review_model` / `fast_model`), or None when unset."""
    data = _load_raw_model_settings(
        session, org_id=org_id, allow_app_fallback=allow_app_fallback
    )
    if data is None:
        return None
    review_model = data.get("review_model")
    fast_model = data.get("fast_model")
    valid_review = (
        review_model.strip()
        if isinstance(review_model, str) and _is_valid_model_name(review_model.strip())
        else None
    )
    valid_fast = (
        fast_model.strip()
        if isinstance(fast_model, str) and _is_valid_model_name(fast_model.strip())
        else None
    )
    if valid_review is None and valid_fast is None:
        return None
    return {
        "review_model": valid_review,
        "fast_model": valid_fast,
        "updated_by": data.get("updated_by"),
        "updated_at": data.get("updated_at"),
    }


def validate_provider_name(raw: str) -> LlmProviderKind:
    cleaned = (raw or "").strip().lower()
    if cleaned not in VALID_LLM_PROVIDERS:
        raise ValueError(f"Unsupported LLM provider: {raw!r}")
    return cleaned  # type: ignore[return-value]


def load_provider_override(
    session: Session,
    *,
    org_id: int | None = None,
    allow_app_fallback: bool = True,
) -> LlmProviderKind | None:
    """Return the saved LLM provider override (`gemini` | `anthropic` | `openai`), or None."""
    data = _load_raw_model_settings(
        session, org_id=org_id, allow_app_fallback=allow_app_fallback
    )
    if data is None:
        return None
    raw = data.get("provider")
    if isinstance(raw, str):
        cleaned = raw.strip().lower()
        if cleaned in VALID_LLM_PROVIDERS:
            return cleaned  # type: ignore[return-value]
    return None


def resolve_provider(
    session: Session, settings: Settings, *, org_id: int | None = None
) -> LlmProviderKind:
    """Return the effective LLM provider applying any saved override over deployment defaults."""
    allow_fallback = _allow_app_settings_fallback(session, settings, org_id)
    saved = load_provider_override(
        session, org_id=org_id, allow_app_fallback=allow_fallback
    )
    if saved is not None:
        return saved
    if settings.llm_provider in VALID_LLM_PROVIDERS:
        return settings.llm_provider
    return infer_provider_for_model(settings.review_model, default="gemini")


def resolve_models(
    session: Session, settings: Settings, *, org_id: int | None = None
) -> tuple[str, str]:
    """Return `(effective_review_model, effective_fast_model)` applying any saved overrides."""
    allow_fallback = _allow_app_settings_fallback(session, settings, org_id)
    overrides = load_model_overrides(
        session, org_id=org_id, allow_app_fallback=allow_fallback
    )
    review_model = (overrides or {}).get("review_model") or settings.review_model
    fast_model = (overrides or {}).get("fast_model") or settings.fast_model
    return review_model, fast_model


def resolve_backend(
    session: Session,
    settings: Settings,
    *,
    org_id: int | None = None,
    require_local_runtime: bool = True,
) -> BackendKind:
    agy_ok = is_org_agy_allowed(
        session, settings, org_id=org_id, require_local_runtime=require_local_runtime
    )
    if not agy_ok:
        return "gemini-api"
    override = load_backend_override(session, org_id=org_id, allow_app_fallback=True)
    if override is None:
        if (
            not require_local_runtime
            and not settings.agy_runtime_enabled
            and settings.agy_routed_externally
        ):
            return "agy"
        return settings.backend
    if override["backend"] == "agy" and not agy_ok:
        return "gemini-api"
    return override["backend"]


def with_backend(settings: Settings, backend: BackendKind) -> Settings:
    if backend == settings.backend:
        return settings
    return settings.model_copy(update={"backend": backend})


def _resolve_single_self_hosted_org_id(session: Session, settings: Settings) -> int | None:
    """In single-org `self_hosted` mode, fall back to the sole `Organization` row if present."""
    if settings.deployment_mode != "self_hosted":
        return None
    org_ids = list(session.scalars(select(Organization.id).order_by(Organization.id.asc()).limit(2)).all())
    if len(org_ids) == 1:
        return int(org_ids[0])
    return None


def effective_settings(
    session: Session, settings: Settings, *, org_id: int | None = None
) -> Settings:
    """Settings carrying active backend, provider, models, per-org BYOK keys, and spend caps.

    - In `saas` mode, host environment LLM API keys are stripped so tenants can only ever use
      their own decrypted `org_secrets`.
    - In `self_hosted` mode, per-org `org_secrets` and `org_settings` override env defaults;
      when `org_id` is omitted on a single-org instance (e.g. BYOVM `/setup`), the sole
      installed `Organization` row is resolved automatically.
    """
    resolved_org_id = org_id
    if resolved_org_id is None:
        resolved_org_id = _resolve_single_self_hosted_org_id(session, settings)

    backend = resolve_backend(
        session, settings, org_id=resolved_org_id, require_local_runtime=True
    )
    org_agy_local = is_org_agy_allowed(
        session, settings, org_id=resolved_org_id, require_local_runtime=True
    )
    review_model, fast_model = resolve_models(session, settings, org_id=resolved_org_id)
    llm_provider = resolve_provider(session, settings, org_id=resolved_org_id)
    updates: dict[str, Any] = {}
    if backend != settings.backend:
        updates["backend"] = backend
    if llm_provider != settings.llm_provider:
        updates["llm_provider"] = llm_provider
    if review_model != settings.review_model:
        updates["review_model"] = review_model
    if fast_model != settings.fast_model:
        updates["fast_model"] = fast_model

    if settings.deployment_mode == "saas" and not org_agy_local:
        # Strip host environment LLM keys in SaaS mode so external tenants never fall back to host keys.
        updates["gemini_api_key"] = None
        updates["anthropic_api_key"] = ""
        updates["openai_api_key"] = ""

    if resolved_org_id is not None:
        for provider_name, secret_kind in PROVIDER_SECRET_KINDS.items():
            try:
                decrypted = get_org_secret(
                    session, settings, org_id=resolved_org_id, secret_kind=secret_kind
                )
            except Exception as exc:
                logger.warning(
                    "Failed to decrypt %s for org_id=%s: %s",
                    secret_kind,
                    resolved_org_id,
                    exc,
                )
                decrypted = None
            if decrypted:
                if provider_name == "gemini":
                    updates["gemini_api_key"] = decrypted
                elif provider_name == "anthropic":
                    updates["anthropic_api_key"] = decrypted
                elif provider_name == "openai":
                    updates["openai_api_key"] = decrypted

        org = session.get(Organization, resolved_org_id)
        if org is not None:
            if org.daily_spend_cap_usd is not None:
                updates["daily_budget_usd"] = float(org.daily_spend_cap_usd)
            if org.monthly_spend_cap_usd is not None:
                updates["monthly_budget_usd"] = float(org.monthly_spend_cap_usd)

    if not updates:
        return settings
    return settings.model_copy(update=updates)


def save_backend_override(
    session: Session,
    backend: BackendKind,
    actor: str,
    *,
    org_id: int | None = None,
    write_app_setting: bool = True,
) -> dict[str, Any]:
    if backend not in VALID_BACKENDS:
        raise ValueError(f"Unsupported backend: {backend!r}")
    now = datetime.now(UTC)
    payload: dict[str, Any] = {
        "backend": backend,
        "updated_by": (actor or "local").strip()[:128],
        "updated_at": now.isoformat(),
    }
    if org_id is not None:
        org_row = session.get(OrgSetting, (org_id, REVIEW_BACKEND_KEY))
        if org_row is None:
            session.add(
                OrgSetting(
                    org_id=org_id,
                    key=REVIEW_BACKEND_KEY,
                    value_json=payload,
                    updated_at=now,
                )
            )
        else:
            org_row.value_json = payload
            org_row.updated_at = now
    if write_app_setting or org_id is None:
        row = session.get(AppSetting, REVIEW_BACKEND_KEY)
        if row is None:
            session.add(AppSetting(key=REVIEW_BACKEND_KEY, value_json=payload))
        else:
            row.value_json = payload
    session.flush()
    return payload


def save_provider_override(
    session: Session,
    provider: str,
    actor: str,
    *,
    org_id: int | None = None,
) -> LlmProviderKind:
    cleaned = validate_provider_name(provider)
    now = datetime.now(UTC)
    if org_id is not None:
        row = session.get(OrgSetting, (org_id, REVIEWER_MODEL_SETTINGS_KEY))
        existing = (
            dict(row.value_json)
            if (row is not None and isinstance(row.value_json, dict))
            else {}
        )
        existing["provider"] = cleaned
        existing["updated_by"] = (actor or "local").strip()[:128]
        existing["updated_at"] = now.isoformat()
        if row is None:
            session.add(
                OrgSetting(
                    org_id=org_id,
                    key=REVIEWER_MODEL_SETTINGS_KEY,
                    value_json=existing,
                    updated_at=now,
                )
            )
        else:
            row.value_json = existing
            row.updated_at = now
        session.flush()
        return cleaned

    row = session.get(AppSetting, REVIEWER_MODEL_SETTINGS_KEY)
    existing = dict(row.value_json) if (row is not None and isinstance(row.value_json, dict)) else {}
    existing["provider"] = cleaned
    existing["updated_by"] = (actor or "local").strip()[:128]
    existing["updated_at"] = now.isoformat()
    if row is None:
        session.add(AppSetting(key=REVIEWER_MODEL_SETTINGS_KEY, value_json=existing))
    else:
        row.value_json = existing
    session.flush()
    return cleaned


def save_model_overrides(
    session: Session,
    *,
    review_model: str | None = None,
    fast_model: str | None = None,
    provider: LlmProviderKind | None = None,
    actor: str,
    org_id: int | None = None,
) -> dict[str, Any]:
    existing = (
        load_model_overrides(session, org_id=org_id, allow_app_fallback=(org_id is None))
        or {}
    )
    existing_provider = load_provider_override(
        session, org_id=org_id, allow_app_fallback=(org_id is None)
    )
    next_review = (
        validate_model_name(review_model, field_name="review_model")
        if review_model is not None
        else existing.get("review_model")
    )
    next_fast = (
        validate_model_name(fast_model, field_name="fast_model")
        if fast_model is not None
        else existing.get("fast_model")
    )
    next_provider = (
        validate_provider_name(provider) if provider is not None else existing_provider
    )
    now = datetime.now(UTC)
    payload: dict[str, Any] = {
        "review_model": next_review,
        "fast_model": next_fast,
        "updated_by": (actor or "local").strip()[:128],
        "updated_at": now.isoformat(),
    }
    if next_provider is not None:
        payload["provider"] = next_provider

    if org_id is not None:
        row = session.get(OrgSetting, (org_id, REVIEWER_MODEL_SETTINGS_KEY))
        if row is None:
            session.add(
                OrgSetting(
                    org_id=org_id,
                    key=REVIEWER_MODEL_SETTINGS_KEY,
                    value_json=payload,
                    updated_at=now,
                )
            )
        else:
            row.value_json = payload
            row.updated_at = now
        session.flush()
        return payload

    row = session.get(AppSetting, REVIEWER_MODEL_SETTINGS_KEY)
    if row is None:
        session.add(AppSetting(key=REVIEWER_MODEL_SETTINGS_KEY, value_json=payload))
    else:
        row.value_json = payload
    session.flush()
    return payload


def clear_backend_override(
    session: Session, *, org_id: int | None = None, clear_app_setting: bool = True
) -> None:
    if org_id is not None:
        org_row = session.get(OrgSetting, (org_id, REVIEW_BACKEND_KEY))
        if org_row is not None:
            session.delete(org_row)
    if clear_app_setting or org_id is None:
        row = session.get(AppSetting, REVIEW_BACKEND_KEY)
        if row is not None:
            session.delete(row)


def clear_model_overrides(session: Session, *, org_id: int | None = None) -> None:
    if org_id is not None:
        row = session.get(OrgSetting, (org_id, REVIEWER_MODEL_SETTINGS_KEY))
        if row is not None:
            session.delete(row)
        legacy = session.get(OrgSetting, (org_id, LEGACY_ORG_PROVIDER_SETTINGS_KEY))
        if legacy is not None:
            session.delete(legacy)
        return
    row = session.get(AppSetting, REVIEWER_MODEL_SETTINGS_KEY)
    if row is not None:
        session.delete(row)
