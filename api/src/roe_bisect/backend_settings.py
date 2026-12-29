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
import threading
import time
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import event, func, select
from sqlalchemy.orm import Session

from roe_bisect.config import (
    VALID_LLM_PROVIDERS,
    BackendKind,
    LlmProviderKind,
    Settings,
    infer_provider_for_model,
)
from roe_bisect.d1_dialect import db_cache_scope, db_cache_scope_for_engine, execute_read_batch
from roe_bisect.models import AppSetting, Organization, OrgSetting
from roe_bisect.org_service import PROVIDER_SECRET_KINDS, get_org_secret

logger = logging.getLogger(__name__)

REVIEW_BACKEND_KEY = "review_backend"
REVIEWER_MODEL_SETTINGS_KEY = "reviewer_model_settings_v1"
LEGACY_ORG_PROVIDER_SETTINGS_KEY = "reviewer_provider"
VALID_BACKENDS: tuple[BackendKind, ...] = ("agy", "gemini-api")
MODEL_NAME_MAX_LENGTH = 64
MODEL_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/-]{0,63}$")

_BACKEND_SETTINGS_CACHE_TTL_SECONDS = 30.0
_BACKEND_SETTINGS_CACHE_MAX_SIZE = 256
_backend_settings_cache_lock = threading.Lock()
_backend_settings_cache: dict[tuple[int, int | None, str], tuple[float, _OrgConfigSnapshot]] = {}


@dataclass(frozen=True)
class _OrgConfigSnapshot:
    resolved_org_id: int | None
    org_exists: bool
    account_type: str | None
    installation_status: str | None
    github_account_id: int | None
    github_login: str | None
    daily_spend_cap_usd: float | None
    monthly_spend_cap_usd: float | None
    org_count_gt_one: bool
    org_backend_json: dict[str, Any] | None
    app_backend_json: dict[str, Any] | None
    org_model_json: dict[str, Any] | None
    org_legacy_provider_json: dict[str, Any] | None
    app_model_json: dict[str, Any] | None


def clear_backend_settings_cache(scope_id: int | None = None) -> None:
    """Clear process-local cached backend/model/org settings (all or one DB engine scope)."""
    with _backend_settings_cache_lock:
        if scope_id is None:
            _backend_settings_cache.clear()
        else:
            stale = [k for k in _backend_settings_cache if k[0] == scope_id]
            for k in stale:
                _backend_settings_cache.pop(k, None)


@event.listens_for(Organization, "after_insert")
@event.listens_for(Organization, "after_update")
@event.listens_for(Organization, "after_delete")
@event.listens_for(OrgSetting, "after_insert")
@event.listens_for(OrgSetting, "after_update")
@event.listens_for(OrgSetting, "after_delete")
@event.listens_for(AppSetting, "after_insert")
@event.listens_for(AppSetting, "after_update")
@event.listens_for(AppSetting, "after_delete")
def _on_backend_settings_table_change(_mapper: object, connection: object, _target: object) -> None:
    engine = getattr(connection, "engine", None)
    clear_backend_settings_cache(db_cache_scope_for_engine(engine) if engine is not None else None)


def _load_org_config_snapshot(
    session: Session,
    settings: Settings,
    org_id: int | None,
) -> _OrgConfigSnapshot:
    """Load org + `org_settings` + `app_settings` in ONE D1 batch with a 30s in-process TTL."""
    scope = db_cache_scope(session)
    cache_key = (scope, org_id, settings.deployment_mode)
    now_mono = time.monotonic()
    with _backend_settings_cache_lock:
        hit = _backend_settings_cache.get(cache_key)
        if hit is not None and hit[0] > now_mono:
            return hit[1]

    resolved_org_id = org_id
    is_saas = settings.deployment_mode == "saas"
    org_count_gt_one = False
    org_row: Organization | None = None

    stmts: list[Any] = []
    idx_org: int | None = None
    idx_self_org_ids: int | None = None
    idx_org_count: int | None = None
    idx_org_settings: int | None = None
    idx_app_settings: int | None = None

    if resolved_org_id is not None:
        idx_org = len(stmts)
        stmts.append(select(Organization).where(Organization.id == resolved_org_id))
        idx_org_settings = len(stmts)
        stmts.append(
            select(OrgSetting.key, OrgSetting.value_json).where(
                OrgSetting.org_id == resolved_org_id,
                OrgSetting.key.in_(
                    (
                        REVIEW_BACKEND_KEY,
                        REVIEWER_MODEL_SETTINGS_KEY,
                        LEGACY_ORG_PROVIDER_SETTINGS_KEY,
                    )
                ),
            )
        )
        if not is_saas:
            idx_org_count = len(stmts)
            stmts.append(select(func.count(Organization.id)))
    elif not is_saas:
        idx_self_org_ids = len(stmts)
        stmts.append(select(Organization).order_by(Organization.id.asc()).limit(2))

    # Fetch AppSetting keys (always needed for backend fallback or self-hosted model fallback).
    idx_app_settings = len(stmts)
    app_keys = (
        (REVIEW_BACKEND_KEY,)
        if is_saas
        else (REVIEW_BACKEND_KEY, REVIEWER_MODEL_SETTINGS_KEY)
    )
    stmts.append(
        select(AppSetting.key, AppSetting.value_json).where(AppSetting.key.in_(app_keys))
    )

    results = execute_read_batch(session, stmts)

    if idx_org is not None:
        org_row = results[idx_org].scalars().first()
    if idx_org_count is not None:
        org_count_gt_one = int(results[idx_org_count].scalar() or 0) > 1
    if idx_self_org_ids is not None:
        found_orgs = list(results[idx_self_org_ids].scalars().all())
        org_count_gt_one = len(found_orgs) > 1
        if len(found_orgs) == 1:
            org_row = found_orgs[0]
            resolved_org_id = int(org_row.id)

    org_settings_map: dict[str, dict[str, Any]] = {}
    if idx_org_settings is not None:
        for k, v in results[idx_org_settings].all():
            if isinstance(v, dict):
                org_settings_map[str(k)] = v
    elif resolved_org_id is not None:
        # Single-org self_hosted auto-resolved org_id: fetch its OrgSetting rows once.
        for k, v in session.execute(
            select(OrgSetting.key, OrgSetting.value_json).where(
                OrgSetting.org_id == resolved_org_id,
                OrgSetting.key.in_(
                    (
                        REVIEW_BACKEND_KEY,
                        REVIEWER_MODEL_SETTINGS_KEY,
                        LEGACY_ORG_PROVIDER_SETTINGS_KEY,
                    )
                ),
            )
        ).all():
            if isinstance(v, dict):
                org_settings_map[str(k)] = v

    app_settings_map: dict[str, dict[str, Any]] = {}
    if idx_app_settings is not None:
        for k, v in results[idx_app_settings].all():
            if isinstance(v, dict):
                app_settings_map[str(k)] = v

    snap = _OrgConfigSnapshot(
        resolved_org_id=resolved_org_id,
        org_exists=org_row is not None,
        account_type=org_row.account_type if org_row is not None else None,
        installation_status=org_row.installation_status if org_row is not None else None,
        github_account_id=org_row.github_account_id if org_row is not None else None,
        github_login=org_row.github_login if org_row is not None else None,
        daily_spend_cap_usd=(
            float(org_row.daily_spend_cap_usd)
            if (org_row is not None and org_row.daily_spend_cap_usd is not None)
            else None
        ),
        monthly_spend_cap_usd=(
            float(org_row.monthly_spend_cap_usd)
            if (org_row is not None and org_row.monthly_spend_cap_usd is not None)
            else None
        ),
        org_count_gt_one=org_count_gt_one,
        org_backend_json=org_settings_map.get(REVIEW_BACKEND_KEY),
        app_backend_json=app_settings_map.get(REVIEW_BACKEND_KEY),
        org_model_json=org_settings_map.get(REVIEWER_MODEL_SETTINGS_KEY),
        org_legacy_provider_json=org_settings_map.get(LEGACY_ORG_PROVIDER_SETTINGS_KEY),
        app_model_json=app_settings_map.get(REVIEWER_MODEL_SETTINGS_KEY),
    )
    with _backend_settings_cache_lock:
        if len(_backend_settings_cache) >= _BACKEND_SETTINGS_CACHE_MAX_SIZE:
            expired = [k for k, (exp, _) in _backend_settings_cache.items() if exp <= now_mono]
            for k in expired:
                _backend_settings_cache.pop(k, None)
            if len(_backend_settings_cache) >= _BACKEND_SETTINGS_CACHE_MAX_SIZE:
                _backend_settings_cache.clear()
        _backend_settings_cache[cache_key] = (
            now_mono + _BACKEND_SETTINGS_CACHE_TTL_SECONDS,
            snap,
        )
    return snap


def _backend_override_from_snapshot(
    snap: _OrgConfigSnapshot, *, allow_app_fallback: bool = True
) -> dict[str, Any] | None:
    if isinstance(snap.org_backend_json, dict):
        org_backend = snap.org_backend_json.get("backend")
        if org_backend in VALID_BACKENDS:
            return {
                "backend": org_backend,
                "updated_by": snap.org_backend_json.get("updated_by"),
                "updated_at": snap.org_backend_json.get("updated_at"),
            }
    if not allow_app_fallback:
        return None
    if isinstance(snap.app_backend_json, dict):
        backend = snap.app_backend_json.get("backend")
        if backend in VALID_BACKENDS:
            return {
                "backend": backend,
                "updated_by": snap.app_backend_json.get("updated_by"),
                "updated_at": snap.app_backend_json.get("updated_at"),
            }
    return None


def _raw_model_settings_from_snapshot(
    snap: _OrgConfigSnapshot, *, allow_app_fallback: bool = True
) -> dict[str, Any] | None:
    if isinstance(snap.org_model_json, dict):
        return snap.org_model_json
    if isinstance(snap.org_legacy_provider_json, dict):
        return snap.org_legacy_provider_json
    if allow_app_fallback and isinstance(snap.app_model_json, dict):
        return snap.app_model_json
    return None


def _is_org_agy_allowed_from_snapshot(
    snap: _OrgConfigSnapshot,
    settings: Settings,
    *,
    require_local_runtime: bool = False,
) -> bool:
    runtime_ok = settings.agy_runtime_enabled
    if require_local_runtime:
        if not runtime_ok:
            return False
    else:
        if not (runtime_ok or (settings.agy_routed_externally and settings.has_agy_org_allowlist)):
            return False

    if not settings.has_agy_org_allowlist:
        return settings.deployment_mode != "saas" and runtime_ok

    if not snap.org_exists:
        return False
    if (snap.account_type or "").strip().lower() != "organization":
        return False
    inst_status = (snap.installation_status or "active").strip().lower()
    if inst_status and inst_status != "active":
        return False

    allowed_ids = settings.agy_allowed_org_id_set
    if allowed_ids:
        if snap.github_account_id is None or int(snap.github_account_id) not in allowed_ids:
            return False

    allowed_logins = settings.agy_allowed_org_login_set
    if allowed_logins:
        login_norm = (snap.github_login or "").strip().lower()
        if not login_norm or login_norm not in allowed_logins:
            return False

    return True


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
        snap = _load_org_config_snapshot(session, settings, org_id)
        return _is_org_agy_allowed_from_snapshot(
            snap, settings, require_local_runtime=require_local_runtime
        )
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


def resolve_model_and_provider_settings(
    session: Session,
    settings: Settings,
    *,
    org_id: int | None = None,
    allow_app_fallback: bool | None = None,
) -> tuple[LlmProviderKind, str, str, dict[str, Any] | None]:
    """Resolve provider, review/fast models, and raw model overrides via cached org snapshot."""
    snap = _load_org_config_snapshot(session, settings, org_id)
    if allow_app_fallback is None:
        fallback = (settings.deployment_mode != "saas") and not (
            org_id is not None and snap.org_count_gt_one
        )
    else:
        fallback = allow_app_fallback
    data = _raw_model_settings_from_snapshot(snap, allow_app_fallback=fallback)
    model_override: dict[str, Any] | None = None
    saved_provider: LlmProviderKind | None = None
    if data is not None:
        raw_prov = data.get("provider")
        if isinstance(raw_prov, str) and raw_prov.strip().lower() in VALID_LLM_PROVIDERS:
            saved_provider = raw_prov.strip().lower()  # type: ignore[assignment]
        review_model_raw = data.get("review_model")
        fast_model_raw = data.get("fast_model")
        valid_review = (
            review_model_raw.strip()
            if isinstance(review_model_raw, str) and _is_valid_model_name(review_model_raw.strip())
            else None
        )
        valid_fast = (
            fast_model_raw.strip()
            if isinstance(fast_model_raw, str) and _is_valid_model_name(fast_model_raw.strip())
            else None
        )
        if valid_review is not None or valid_fast is not None:
            model_override = {
                "review_model": valid_review,
                "fast_model": valid_fast,
                "updated_by": data.get("updated_by"),
                "updated_at": data.get("updated_at"),
            }

    effective_review_model = (model_override or {}).get("review_model") or settings.review_model
    effective_fast_model = (model_override or {}).get("fast_model") or settings.fast_model
    if saved_provider is not None:
        effective_provider: LlmProviderKind = saved_provider
    elif settings.llm_provider in VALID_LLM_PROVIDERS:
        effective_provider = settings.llm_provider
    else:
        effective_provider = infer_provider_for_model(settings.review_model, default="gemini")
    return effective_provider, effective_review_model, effective_fast_model, model_override


def resolve_provider(
    session: Session, settings: Settings, *, org_id: int | None = None
) -> LlmProviderKind:
    """Return the effective LLM provider applying any saved override over deployment defaults."""
    provider, _, _, _ = resolve_model_and_provider_settings(session, settings, org_id=org_id)
    return provider


def resolve_models(
    session: Session, settings: Settings, *, org_id: int | None = None
) -> tuple[str, str]:
    """Return `(effective_review_model, effective_fast_model)` applying any saved overrides."""
    _, review_model, fast_model, _ = resolve_model_and_provider_settings(
        session, settings, org_id=org_id
    )
    return review_model, fast_model


def resolve_backend(
    session: Session,
    settings: Settings,
    *,
    org_id: int | None = None,
    require_local_runtime: bool = True,
) -> BackendKind:
    runtime_ok = settings.agy_runtime_enabled
    if require_local_runtime and not runtime_ok:
        return "gemini-api"
    if not (runtime_ok or (settings.agy_routed_externally and settings.has_agy_org_allowlist)):
        return "gemini-api"
    if not settings.has_agy_org_allowlist and settings.deployment_mode == "saas":
        return "gemini-api"
    snap = _load_org_config_snapshot(session, settings, org_id)
    agy_ok = _is_org_agy_allowed_from_snapshot(
        snap, settings, require_local_runtime=require_local_runtime
    )
    if not agy_ok:
        return "gemini-api"
    override = _backend_override_from_snapshot(snap, allow_app_fallback=True)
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


def resolve_usage_context(
    session: Session, settings: Settings, *, org_id: int | None = None
) -> dict[str, Any]:
    """Lightweight org settings for analytics/usage endpoints (avoids decrypting BYOK secrets)."""
    snap = _load_org_config_snapshot(session, settings, org_id)
    resolved_org_id = snap.resolved_org_id
    org_agy_local = _is_org_agy_allowed_from_snapshot(
        snap, settings, require_local_runtime=True
    )
    if not org_agy_local:
        effective_backend: BackendKind = "gemini-api"
    else:
        override = _backend_override_from_snapshot(snap, allow_app_fallback=True)
        effective_backend = (
            override["backend"] if override is not None else settings.backend
        )

    fallback = (settings.deployment_mode != "saas") and not (
        resolved_org_id is not None and snap.org_count_gt_one
    )
    raw_model = _raw_model_settings_from_snapshot(snap, allow_app_fallback=fallback)
    review_override = (
        raw_model.get("review_model").strip()
        if isinstance(raw_model, dict)
        and isinstance(raw_model.get("review_model"), str)
        and _is_valid_model_name(raw_model["review_model"].strip())
        else None
    )
    fast_override = (
        raw_model.get("fast_model").strip()
        if isinstance(raw_model, dict)
        and isinstance(raw_model.get("fast_model"), str)
        and _is_valid_model_name(raw_model["fast_model"].strip())
        else None
    )
    review_model = review_override or settings.review_model
    fast_model = fast_override or settings.fast_model
    daily_budget_usd = (
        snap.daily_spend_cap_usd
        if snap.daily_spend_cap_usd is not None
        else settings.daily_budget_usd
    )
    monthly_budget_usd = (
        snap.monthly_spend_cap_usd
        if snap.monthly_spend_cap_usd is not None
        else settings.monthly_budget_usd
    )
    return {
        "org_id": resolved_org_id,
        "backend": effective_backend,
        "org_agy_local": org_agy_local,
        "review_model": review_model,
        "fast_model": fast_model,
        "daily_budget_usd": daily_budget_usd,
        "monthly_budget_usd": monthly_budget_usd,
    }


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
    clear_backend_settings_cache(db_cache_scope(session))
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
        clear_backend_settings_cache(db_cache_scope(session))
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
    clear_backend_settings_cache(db_cache_scope(session))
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
    clear_backend_settings_cache(db_cache_scope(session))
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
    clear_backend_settings_cache(db_cache_scope(session))


def clear_model_overrides(session: Session, *, org_id: int | None = None) -> None:
    if org_id is not None:
        row = session.get(OrgSetting, (org_id, REVIEWER_MODEL_SETTINGS_KEY))
        if row is not None:
            session.delete(row)
        legacy = session.get(OrgSetting, (org_id, LEGACY_ORG_PROVIDER_SETTINGS_KEY))
        if legacy is not None:
            session.delete(legacy)
        clear_backend_settings_cache(db_cache_scope(session))
        return
    row = session.get(AppSetting, REVIEWER_MODEL_SETTINGS_KEY)
    if row is not None:
        session.delete(row)
    clear_backend_settings_cache(db_cache_scope(session))
