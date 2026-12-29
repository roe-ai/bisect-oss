"""Shared repository setting normalization, org-wide new-repo defaults, and admin audit helpers."""
from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from sqlalchemy.orm import Session

from roe_bisect.config import Settings, default_excluded_authors_for_org
from roe_bisect.models import AdminAuditLog, AppSetting, OrgSetting, Repo

REPO_DEFAULTS_KEY = "repo_defaults_v1"
PAUSED_AUTHORS_KEY = "paused_review_authors_v1"
DEFAULT_OPT_OUT_LABELS: tuple[str, ...] = ("do-not-merge", "wip", "hold")
VALID_TRIGGER_MODES = frozenset({"mention", "push"})
VALID_THINKING_LEVELS = frozenset({"auto", "low", "medium", "high", "xhigh"})
VALID_MERGE_METHODS = frozenset({"AUTO", "SQUASH", "MERGE", "REBASE"})
VALID_AUDIT_CADENCES = frozenset({"off", "daily", "weekly"})
VALID_DEEP_AUDIT_MODES = frozenset({"off", "surface_delta", "weekly_full"})
VALID_AUTOFIX_MODES = frozenset({"off", "manual", "auto"})
VALID_STRICTNESS_LEVELS = frozenset({"low", "medium", "high"})
VALID_SWARM_MODES = frozenset({"off", "auto", "always"})
VALID_IMPACT_LEVELS = frozenset({"low", "medium", "high", "critical"})
VALID_ROUTING_FIELDS = frozenset({"path", "branch", "label", "author"})
VALID_ROUTING_OPERATORS = frozenset({"matches", "equals", "contains"})
VALID_ROUTING_EFFORTS = frozenset({"low", "medium", "high", "xhigh"})
DEFAULT_SUMMARY_SETTINGS: dict[str, Any] = {
    "include_diagram": True,
    "include_findings_table": True,
    "collapsible_summary": False,
    "collapsible_diagram": False,
    "update_pr_description": False,
    "comment_header": "",
}
BOOL_FIELDS = frozenset(
    {
        "kb_enabled",
        "reviews_enabled",
        "review_drafts",
        "auto_merge_enabled",
        "auto_approve_on_5",
        "auto_approve_admins_only",
        "ci_forensics_enabled",
        "runtime_verify_enabled",
        "auto_request_reviewers",
        "security_sandbox_verify",
    }
)
LIST_FIELDS = frozenset(
    {
        "excluded_authors",
        "opt_out_labels",
        "require_human_paths",
        "auto_merge_branches",
        "preview_smoke_hosts",
    }
)
REPO_SETTING_FIELDS: tuple[str, ...] = (
    "kb_enabled",
    "kb_tier",
    "security_audit_cadence",
    "security_deep_audit_mode",
    "security_sandbox_verify",
    "test_audit_cadence",
    "security_autofix_mode",
    "test_autofix_mode",
    "reviews_enabled",
    "trigger_mode",
    "review_drafts",
    "thinking_level",
    "strictness_level",
    "swarm_mode",
    "summary_settings",
    "routing_rules",
    "auto_merge_enabled",
    "auto_approve_on_5",
    "auto_approve_admins_only",
    "auto_merge_max_impact",
    "auto_merge_branches",
    "ci_forensics_enabled",
    "runtime_verify_enabled",
    "preview_smoke_hosts",
    "auto_request_reviewers",
    "merge_method",
    "excluded_authors",
    "auto_merge_opt_in_label",
    "opt_out_labels",
    "require_human_paths",
)
GITHUB_GATE_SETTING_FIELDS: frozenset[str] = frozenset(
    {"reviews_enabled", "trigger_mode", "auto_merge_enabled", "auto_approve_on_5"}
)


def normalize_trigger_mode(raw: object) -> str:
    cleaned = raw.strip().lower() if isinstance(raw, str) else ""
    if cleaned in ("push", "opened"):
        return "push"
    return "mention"


def is_repo_strict_5_gated(
    *,
    reviews_enabled: bool,
    trigger_mode: str,
    auto_merge_enabled: bool,
    auto_approve_on_5: bool = False,
) -> bool:
    """Return True when a repo requires a strict 5/5 Bisect check before merging."""
    return bool(
        reviews_enabled
        and (
            normalize_trigger_mode(trigger_mode) == "push"
            or auto_merge_enabled
            or auto_approve_on_5
        )
    )


def normalize_tier(raw: object) -> str:
    cleaned = raw.strip().lower() if isinstance(raw, str) else ""
    if cleaned == "micro":
        return "micro"
    if cleaned in ("monorepo", "full"):
        return "monorepo"
    return "standard"


def _clean_str_list(raw: object) -> list[str]:
    if not isinstance(raw, list):
        return []
    seen: set[str] = set()
    result: list[str] = []
    for item in raw:
        if not isinstance(item, str):
            continue
        cleaned = item.strip()
        if cleaned and cleaned not in seen:
            seen.add(cleaned)
            result.append(cleaned)
    return result


def sanitize_summary_settings(raw: object) -> dict[str, Any]:
    out = dict(DEFAULT_SUMMARY_SETTINGS)
    if not isinstance(raw, dict):
        return out
    for key in (
        "include_diagram",
        "include_findings_table",
        "collapsible_summary",
        "collapsible_diagram",
        "update_pr_description",
    ):
        if isinstance(raw.get(key), bool):
            out[key] = raw[key]
    header = raw.get("comment_header")
    if isinstance(header, str):
        out["comment_header"] = header.strip()[:500]
    return out


def sanitize_routing_rules(raw: object) -> list[dict[str, str]]:
    if not isinstance(raw, list):
        return []
    cleaned: list[dict[str, str]] = []
    for item in raw[:25]:
        if not isinstance(item, dict):
            continue
        field = str(item.get("field") or "").strip().lower()
        operator = str(item.get("operator") or "matches").strip().lower()
        value = str(item.get("value") or "").strip()[:200]
        effort = str(item.get("effort") or "").strip().lower()
        if (
            field in VALID_ROUTING_FIELDS
            and operator in VALID_ROUTING_OPERATORS
            and effort in VALID_ROUTING_EFFORTS
            and value
        ):
            cleaned.append(
                {"field": field, "operator": operator, "value": value, "effort": effort}
            )
    return cleaned


def default_repo_template(
    *, github_org: str | None = None, settings: Settings | None = None
) -> dict[str, Any]:
    excluded = (
        list(settings.default_excluded_authors)
        if settings is not None
        else list(default_excluded_authors_for_org(github_org))
    )
    return {
        "kb_enabled": False,
        "kb_tier": "standard",
        "security_audit_cadence": "off",
        "security_deep_audit_mode": "off",
        "security_sandbox_verify": False,
        "test_audit_cadence": "off",
        "security_autofix_mode": "manual",
        "test_autofix_mode": "manual",
        "reviews_enabled": True,
        "trigger_mode": "mention",
        "review_drafts": False,
        "thinking_level": "auto",
        "strictness_level": "medium",
        "swarm_mode": "off",
        "summary_settings": dict(DEFAULT_SUMMARY_SETTINGS),
        "routing_rules": [],
        "auto_merge_enabled": False,
        "auto_approve_on_5": False,
        "auto_approve_admins_only": False,
        "auto_merge_max_impact": "critical",
        "auto_merge_branches": [],
        "ci_forensics_enabled": False,
        "runtime_verify_enabled": False,
        "preview_smoke_hosts": [],
        "auto_request_reviewers": False,
        "merge_method": "AUTO",
        "excluded_authors": excluded,
        "auto_merge_opt_in_label": None,
        "opt_out_labels": list(DEFAULT_OPT_OUT_LABELS),
        "require_human_paths": [],
    }


def repo_defaults_to_model_kwargs(template: dict[str, Any]) -> dict[str, Any]:
    """Return Repo ORM constructor kwargs from a defaults template (keeping legacy columns synced)."""
    kwargs: dict[str, Any] = {}
    for k, v in template.items():
        if isinstance(v, list):
            kwargs[k] = [dict(x) if isinstance(x, dict) else x for x in v]
        elif isinstance(v, dict):
            kwargs[k] = dict(v)
        else:
            kwargs[k] = v
    kwargs["trigger_mode"] = normalize_trigger_mode(kwargs.get("trigger_mode"))
    kwargs["auto_approve_on_5"] = bool(
        kwargs.get("auto_approve_on_5", False) or kwargs.get("auto_merge_enabled", False)
    )
    return kwargs


def sanitize_repo_settings_updates(updates: dict[str, Any]) -> dict[str, Any]:
    """Normalize a partial or full dict of repo setting updates, dropping unknown/invalid entries."""
    cleaned: dict[str, Any] = {}
    for key, value in updates.items():
        if key not in REPO_SETTING_FIELDS:
            continue
        if key in BOOL_FIELDS:
            if isinstance(value, bool):
                cleaned[key] = value
        elif key == "kb_tier":
            cleaned[key] = normalize_tier(value)
        elif key in ("security_audit_cadence", "test_audit_cadence") and isinstance(value, str):
            lower = value.strip().lower()
            if lower in VALID_AUDIT_CADENCES:
                cleaned[key] = lower
        elif key == "security_deep_audit_mode" and isinstance(value, str):
            lower = value.strip().lower()
            if lower in VALID_DEEP_AUDIT_MODES:
                cleaned[key] = lower
        elif key in ("security_autofix_mode", "test_autofix_mode") and isinstance(value, str):
            lower = value.strip().lower()
            if lower in VALID_AUTOFIX_MODES:
                cleaned[key] = lower
        elif key == "trigger_mode" and isinstance(value, str):
            lower = value.strip().lower()
            if lower in VALID_TRIGGER_MODES:
                cleaned[key] = lower
        elif key == "thinking_level" and isinstance(value, str) and value in VALID_THINKING_LEVELS:
            cleaned[key] = value
        elif key == "strictness_level" and isinstance(value, str):
            lower = value.strip().lower()
            if lower in VALID_STRICTNESS_LEVELS:
                cleaned[key] = lower
        elif key == "swarm_mode" and isinstance(value, str):
            lower = value.strip().lower()
            if lower in VALID_SWARM_MODES:
                cleaned[key] = lower
        elif key == "auto_merge_max_impact" and isinstance(value, str):
            lower = value.strip().lower()
            if lower in VALID_IMPACT_LEVELS:
                cleaned[key] = lower
        elif key == "summary_settings" and isinstance(value, dict):
            cleaned[key] = sanitize_summary_settings(value)
        elif key == "routing_rules" and isinstance(value, list):
            cleaned[key] = sanitize_routing_rules(value)
        elif key == "merge_method" and isinstance(value, str):
            upper = value.strip().upper()
            if upper in VALID_MERGE_METHODS:
                cleaned[key] = upper
        elif key == "auto_merge_opt_in_label":
            if value is None:
                cleaned[key] = None
            elif isinstance(value, str):
                trimmed = value.strip()
                cleaned[key] = trimmed[:64] if trimmed else None
        elif key == "preview_smoke_hosts" and isinstance(value, list):
            hosts: list[str] = []
            seen_h: set[str] = set()
            for item in value[:20]:
                if not isinstance(item, str):
                    continue
                h = item.strip().lower().rstrip(".")
                if h.startswith("https://"):
                    h = h[len("https://") :].split("/", 1)[0]
                elif h.startswith("http://") or "://" in h or "/" in h or "@" in h or ":" in h:
                    continue
                # Allow exact DNS hostnames or `*.domain.tld` wildcards (never bare `*` or `*.tld`).
                if not h or h in ("*", "localhost") or h.endswith(".local") or h.endswith(".internal"):
                    continue
                check = h[2:] if h.startswith("*.") else h
                if "." not in check or not all(
                    part and all(c.isalnum() or c == "-" for c in part) for part in check.split(".")
                ):
                    continue
                if h not in seen_h:
                    seen_h.add(h)
                    hosts.append(h)
            cleaned[key] = hosts
        elif key in LIST_FIELDS and isinstance(value, list):
            cleaned[key] = _clean_str_list(value)
    return cleaned


def load_repo_defaults(
    session: Session,
    *,
    github_org: str | None = None,
    settings: Settings | None = None,
    org_id: int | None = None,
    allow_app_fallback: bool = True,
) -> dict[str, Any]:
    """Return the effective organization-wide template applied when registering new repositories."""
    base = default_repo_template(github_org=github_org, settings=settings)
    if org_id is not None:
        org_row = session.get(OrgSetting, (org_id, REPO_DEFAULTS_KEY))
        if org_row is not None and isinstance(org_row.value_json, dict):
            raw = dict(org_row.value_json)
            if raw.get("trigger_mode") == "opened":
                raw["trigger_mode"] = "push"
            base.update(sanitize_repo_settings_updates(raw))
            if base.get("auto_merge_enabled"):
                base["auto_approve_on_5"] = True
            return base
        if not allow_app_fallback:
            return base
    if allow_app_fallback:
        row = session.get(AppSetting, REPO_DEFAULTS_KEY)
        if row is not None and isinstance(row.value_json, dict):
            raw = dict(row.value_json)
            if raw.get("trigger_mode") == "opened":
                raw["trigger_mode"] = "push"
            base.update(sanitize_repo_settings_updates(raw))
            if base.get("auto_merge_enabled"):
                base["auto_approve_on_5"] = True
    return base


def save_repo_defaults(
    session: Session,
    updates: dict[str, Any],
    *,
    github_org: str | None = None,
    settings: Settings | None = None,
    org_id: int | None = None,
    allow_app_fallback: bool = True,
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Persist updated default settings for newly synced repos and return (before, after)."""
    before = load_repo_defaults(
        session,
        github_org=github_org,
        settings=settings,
        org_id=org_id,
        allow_app_fallback=allow_app_fallback,
    )
    cleaned = sanitize_repo_settings_updates(updates)
    merged = {**before, **cleaned}
    if cleaned.get("auto_merge_enabled") is True:
        merged["auto_approve_on_5"] = True
    elif cleaned.get("auto_approve_on_5") is False and "auto_merge_enabled" not in cleaned:
        merged["auto_merge_enabled"] = False
    elif merged.get("auto_merge_enabled"):
        merged["auto_approve_on_5"] = True
    if not allow_app_fallback:
        if org_id is None:
            raise ValueError("An active organization is required to save repository defaults.")
        now = datetime.now(UTC)
        org_row = session.get(OrgSetting, (org_id, REPO_DEFAULTS_KEY))
        if org_row is None:
            session.add(
                OrgSetting(
                    org_id=org_id,
                    key=REPO_DEFAULTS_KEY,
                    value_json=merged,
                    updated_at=now,
                )
            )
        else:
            org_row.value_json = merged
            org_row.updated_at = now
        session.flush()
        return before, merged

    row = session.get(AppSetting, REPO_DEFAULTS_KEY)
    if row is None:
        session.add(AppSetting(key=REPO_DEFAULTS_KEY, value_json=merged))
    else:
        row.value_json = merged
    return before, merged


def load_paused_authors(
    session: Session,
    *,
    org_id: int | None = None,
    allow_app_fallback: bool = True,
) -> list[str]:
    """Return sorted lowercase GitHub logins whose PRs are paused from automatic Bisect reviews."""
    if org_id is not None:
        org_row = session.get(OrgSetting, (org_id, PAUSED_AUTHORS_KEY))
        if org_row is not None and isinstance(org_row.value_json, dict):
            items = org_row.value_json.get("authors")
            if isinstance(items, list):
                return sorted({str(a).strip().lstrip("@").lower() for a in items if str(a).strip()})
        if not allow_app_fallback:
            return []
    if allow_app_fallback:
        row = session.get(AppSetting, PAUSED_AUTHORS_KEY)
        if row is not None and isinstance(row.value_json, dict):
            items = row.value_json.get("authors")
            if isinstance(items, list):
                return sorted({str(a).strip().lstrip("@").lower() for a in items if str(a).strip()})
    return []


def save_paused_authors(
    session: Session,
    authors: list[str],
    *,
    actor: str,
    org_id: int | None = None,
    allow_app_fallback: bool = True,
) -> tuple[list[str], list[str]]:
    """Persist the org-wide list of paused GitHub developer logins and return (before, after)."""
    before = load_paused_authors(
        session, org_id=org_id, allow_app_fallback=allow_app_fallback
    )
    after = sorted(
        {
            str(a).strip().lstrip("@").lower()
            for a in authors
            if isinstance(a, str) and str(a).strip().lstrip("@")
        }
    )[:200]
    now = datetime.now(UTC)
    payload = {
        "authors": after,
        "updated_by": (actor or "local").strip()[:128],
        "updated_at": now.isoformat(),
    }
    if not allow_app_fallback:
        if org_id is None:
            raise ValueError("An active organization is required to save paused authors.")
        org_row = session.get(OrgSetting, (org_id, PAUSED_AUTHORS_KEY))
        if org_row is None:
            session.add(
                OrgSetting(
                    org_id=org_id,
                    key=PAUSED_AUTHORS_KEY,
                    value_json=payload,
                    updated_at=now,
                )
            )
        else:
            org_row.value_json = payload
            org_row.updated_at = now
        session.flush()
        return before, after

    row = session.get(AppSetting, PAUSED_AUTHORS_KEY)
    if row is None:
        session.add(AppSetting(key=PAUSED_AUTHORS_KEY, value_json=payload))
    else:
        row.value_json = payload
    session.flush()
    return before, after


def snapshot_repo_settings(repo: Repo) -> dict[str, Any]:
    """Capture a copy of all mutable repository configuration fields for diffing and audits."""
    return {
        "kb_enabled": bool(repo.kb_enabled),
        "kb_tier": normalize_tier(repo.kb_tier),
        "security_audit_cadence": str(repo.security_audit_cadence or "off"),
        "security_deep_audit_mode": str(
            getattr(repo, "security_deep_audit_mode", None) or "off"
        ),
        "security_sandbox_verify": bool(getattr(repo, "security_sandbox_verify", False)),
        "test_audit_cadence": str(repo.test_audit_cadence or "off"),
        "security_autofix_mode": str(repo.security_autofix_mode or "manual"),
        "test_autofix_mode": str(repo.test_autofix_mode or "manual"),
        "reviews_enabled": bool(repo.reviews_enabled),
        "trigger_mode": normalize_trigger_mode(repo.trigger_mode),
        "review_drafts": bool(repo.review_drafts),
        "thinking_level": str(repo.thinking_level),
        "strictness_level": str(getattr(repo, "strictness_level", None) or "medium"),
        "swarm_mode": str(getattr(repo, "swarm_mode", None) or "off"),
        "summary_settings": sanitize_summary_settings(getattr(repo, "summary_settings", None)),
        "routing_rules": sanitize_routing_rules(getattr(repo, "routing_rules", None)),
        "auto_merge_enabled": bool(repo.auto_merge_enabled),
        "auto_approve_on_5": bool(repo.auto_approve_on_5),
        "auto_approve_admins_only": bool(getattr(repo, "auto_approve_admins_only", False)),
        "auto_merge_max_impact": str(getattr(repo, "auto_merge_max_impact", None) or "critical"),
        "auto_merge_branches": list(getattr(repo, "auto_merge_branches", None) or []),
        "ci_forensics_enabled": bool(getattr(repo, "ci_forensics_enabled", False)),
        "runtime_verify_enabled": bool(getattr(repo, "runtime_verify_enabled", False)),
        "preview_smoke_hosts": list(getattr(repo, "preview_smoke_hosts", None) or []),
        "auto_request_reviewers": bool(getattr(repo, "auto_request_reviewers", False)),
        "merge_method": str(repo.merge_method),
        "excluded_authors": list(repo.excluded_authors or []),
        "auto_merge_opt_in_label": repo.auto_merge_opt_in_label,
        "opt_out_labels": list(repo.opt_out_labels or []),
        "require_human_paths": list(repo.require_human_paths or []),
    }


def apply_repo_settings_patch(
    repo: Repo, updates: dict[str, Any]
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Apply sanitized updates to `repo` and return dicts containing only changed fields."""
    # Heal any pre-existing inconsistent row (auto_merge_enabled=True with auto_approve_on_5=False)
    # before diffing so toggling auto_merge_enabled off preserves the UI-displayed Approve 5/5 state.
    if repo.auto_merge_enabled and not repo.auto_approve_on_5:
        repo.auto_approve_on_5 = True
    before_full = snapshot_repo_settings(repo)
    cleaned = sanitize_repo_settings_updates(updates)
    # Enforce monotonic invariant: auto_merge_enabled=True implies auto_approve_on_5=True,
    # and disabling auto_approve_on_5 also disables auto_merge_enabled.
    if cleaned.get("auto_merge_enabled") is True:
        cleaned["auto_approve_on_5"] = True
    elif (
        cleaned.get("auto_approve_on_5") is False
        and "auto_merge_enabled" not in cleaned
        and bool(repo.auto_merge_enabled)
    ):
        cleaned["auto_merge_enabled"] = False
    changed_before: dict[str, Any] = {}
    changed_after: dict[str, Any] = {}
    for key, new_val in cleaned.items():
        old_val = before_full.get(key)
        if old_val != new_val:
            changed_before[key] = old_val
            changed_after[key] = (
                [dict(x) if isinstance(x, dict) else x for x in new_val]
                if isinstance(new_val, list)
                else (dict(new_val) if isinstance(new_val, dict) else new_val)
            )
            setattr(repo, key, new_val)
    # Keep legacy rows normalized even when patching another field.
    if repo.trigger_mode == "opened":
        repo.trigger_mode = "push"
    if repo.auto_merge_enabled and not repo.auto_approve_on_5:
        repo.auto_approve_on_5 = True
    return changed_before, changed_after


def diff_dicts(before: dict[str, Any], after: dict[str, Any]) -> tuple[dict[str, Any], dict[str, Any]]:
    changed_before: dict[str, Any] = {}
    changed_after: dict[str, Any] = {}
    for key in sorted(set(before) | set(after)):
        if before.get(key) != after.get(key):
            changed_before[key] = before.get(key)
            changed_after[key] = after.get(key)
    return changed_before, changed_after


def record_audit_log(
    session: Session,
    *,
    actor_login: str,
    action: str,
    resource_type: str,
    resource_id: str | int | None = None,
    resource_label: str | None = None,
    before: dict[str, Any] | None = None,
    after: dict[str, Any] | None = None,
    org_id: int | None = None,
) -> AdminAuditLog:
    row = AdminAuditLog(
        org_id=org_id,
        actor_login=(actor_login or "local").strip()[:128] or "local",
        action=action[:48],
        resource_type=resource_type[:32],
        resource_id=str(resource_id)[:128] if resource_id is not None else None,
        resource_label=resource_label[:255] if resource_label is not None else None,
        before_json=before,
        after_json=after,
    )
    session.add(row)
    return row
