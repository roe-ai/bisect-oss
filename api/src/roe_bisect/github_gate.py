"""Synchronize Bisect's per-repo `Bisect 5/5 Gate` GitHub ruleset and `allow_auto_merge` setting."""
from __future__ import annotations

import logging
from dataclasses import dataclass
from typing import Any

import httpx

from roe_bisect.repo_settings import is_repo_strict_5_gated

logger = logging.getLogger(__name__)

CHECK_RUN_NAME = "Bisect Review"
BISECT_GATE_RULESET_NAME = "Bisect 5/5 Gate"
# GitHub built-in repository role ID for Repository Admin (allows emergency bypass).
GITHUB_REPO_ADMIN_ROLE_ID = 5


@dataclass(frozen=True, slots=True)
class GateSyncResult:
    ok: bool
    gated: bool
    ruleset_action: str
    ruleset_id: int | None
    allow_auto_merge_enabled: bool = False
    error: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "gated": self.gated,
            "ruleset_action": self.ruleset_action,
            "ruleset_id": self.ruleset_id,
            "allow_auto_merge_enabled": self.allow_auto_merge_enabled,
            "error": self.error,
        }


def parse_integration_id(app_id: str | None) -> int | None:
    if not app_id:
        return None
    cleaned = str(app_id).strip()
    if cleaned.isdigit():
        val = int(cleaned)
        return val if val > 0 else None
    return None


def build_bisect_gate_ruleset_payload(*, integration_id: int | None = None) -> dict[str, Any]:
    """Return the GitHub REST payload for Bisect's additive `Bisect 5/5 Gate` branch ruleset."""
    check_entry: dict[str, Any] = {"context": CHECK_RUN_NAME}
    if integration_id is not None and integration_id > 0:
        check_entry["integration_id"] = integration_id
    return {
        "name": BISECT_GATE_RULESET_NAME,
        "target": "branch",
        "enforcement": "active",
        "conditions": {
            "ref_name": {
                "include": ["~DEFAULT_BRANCH"],
                "exclude": [],
            }
        },
        "bypass_actors": [
            {
                "actor_id": GITHUB_REPO_ADMIN_ROLE_ID,
                "actor_type": "RepositoryRole",
                "bypass_mode": "always",
            }
        ],
        "rules": [
            {
                "type": "required_status_checks",
                "parameters": {
                    "strict_required_status_checks_policy": False,
                    "do_not_enforce_on_create": True,
                    "required_status_checks": [check_entry],
                },
            }
        ],
    }


def _find_bisect_ruleset(
    rulesets: list[dict[str, Any]], *, tracked_id: int | None
) -> dict[str, Any] | None:
    by_name = [
        rs
        for rs in rulesets
        if isinstance(rs, dict)
        and str(rs.get("name") or "") == BISECT_GATE_RULESET_NAME
        and str(rs.get("target") or "branch") == "branch"
        and rs.get("source_type") in (None, "Repository")
        and rs.get("id") is not None
    ]
    if tracked_id is not None:
        for rs in by_name:
            if int(rs["id"]) == tracked_id:
                return rs
    return by_name[0] if by_name else None


def _format_sync_error(exc: Exception, *, action: str) -> str:
    if isinstance(exc, httpx.HTTPStatusError):
        status = exc.response.status_code
        detail = ""
        try:
            body = exc.response.json()
            if isinstance(body, dict) and body.get("message"):
                detail = str(body["message"]).strip()
        except Exception:
            detail = ""
        if status == 403:
            return (
                "GitHub returned 403 — grant Repository Administration: Read and write to "
                "the Bisect GitHub App to auto-sync the Bisect 5/5 Gate ruleset."
            )
        if status == 404:
            return (
                f"GitHub returned 404 while {action} (check repo access and that Rulesets are "
                "available on this repository's GitHub plan)."
            )
        suffix = f": {detail[:180]}" if detail else ""
        return f"GitHub {status} while {action}{suffix}"
    return f"Failed while {action}: {str(exc)[:200]}"


def sync_repo_github_gate(
    gh: Any,
    *,
    full_name: str,
    reviews_enabled: bool,
    trigger_mode: str,
    auto_merge_enabled: bool,
    auto_approve_on_5: bool = False,
    tracked_ruleset_id: int | None = None,
    app_id: str | None = None,
) -> GateSyncResult:
    """Create, update, or remove Bisect's `Bisect 5/5 Gate` ruleset (and enable `allow_auto_merge`).

    Never raises on GitHub permission/API errors so saving Bisect DB settings always succeeds.
    """
    should_gate = is_repo_strict_5_gated(
        reviews_enabled=reviews_enabled,
        trigger_mode=trigger_mode,
        auto_merge_enabled=auto_merge_enabled,
        auto_approve_on_5=auto_approve_on_5,
    )
    wants_auto_merge = bool(reviews_enabled and auto_merge_enabled)
    if "/" not in full_name:
        return GateSyncResult(
            ok=False,
            gated=should_gate,
            ruleset_action="error",
            ruleset_id=tracked_ruleset_id,
            error=f"Invalid repository name: {full_name}",
        )
    owner, name = full_name.split("/", 1)
    integration_id = parse_integration_id(app_id)

    try:
        rulesets = gh.list_repository_rulesets(owner, name, includes_parents=False)
    except Exception as exc:
        if not should_gate and tracked_ruleset_id is None:
            logger.info(
                "Skipping ruleset cleanup for ungated repo %s (no tracked ruleset): %s",
                full_name,
                exc,
            )
            return GateSyncResult(
                ok=True,
                gated=False,
                ruleset_action="noop",
                ruleset_id=None,
            )
        msg = _format_sync_error(exc, action="listing repository rulesets")
        logger.warning("GitHub gate sync failed for %s: %s", full_name, msg)
        return GateSyncResult(
            ok=False,
            gated=should_gate,
            ruleset_action="error",
            ruleset_id=tracked_ruleset_id,
            error=msg,
        )

    existing = _find_bisect_ruleset(rulesets, tracked_id=tracked_ruleset_id)
    ruleset_id = int(existing["id"]) if existing is not None else tracked_ruleset_id
    ruleset_action = "noop"

    if should_gate:
        payload = build_bisect_gate_ruleset_payload(integration_id=integration_id)
        try:
            if existing is not None:
                updated = gh.update_repository_ruleset(owner, name, int(existing["id"]), payload)
                ruleset_id = int(updated.get("id") or existing["id"])
                ruleset_action = "updated"
            else:
                created = gh.create_repository_ruleset(owner, name, payload)
                ruleset_id = int(created["id"]) if created.get("id") is not None else None
                ruleset_action = "created"
        except Exception as exc:
            msg = _format_sync_error(exc, action="syncing the Bisect 5/5 Gate ruleset")
            logger.warning("GitHub ruleset sync failed for %s: %s", full_name, msg)
            return GateSyncResult(
                ok=False,
                gated=True,
                ruleset_action="error",
                ruleset_id=ruleset_id,
                error=msg,
            )

        auto_merge_enabled_on_gh = False
        if wants_auto_merge:
            try:
                repo_meta = gh.get_repository(owner, name)
                if bool(repo_meta.get("allow_auto_merge")):
                    auto_merge_enabled_on_gh = True
                else:
                    gh.update_repository(owner, name, {"allow_auto_merge": True})
                    auto_merge_enabled_on_gh = True
            except Exception as exc:
                msg = _format_sync_error(exc, action="enabling GitHub allow_auto_merge")
                logger.warning("GitHub allow_auto_merge sync failed for %s: %s", full_name, msg)
                return GateSyncResult(
                    ok=False,
                    gated=True,
                    ruleset_action=ruleset_action,
                    ruleset_id=ruleset_id,
                    allow_auto_merge_enabled=False,
                    error=msg,
                )

        return GateSyncResult(
            ok=True,
            gated=True,
            ruleset_action=ruleset_action,
            ruleset_id=ruleset_id,
            allow_auto_merge_enabled=auto_merge_enabled_on_gh,
        )

    # Repo is not gated: remove Bisect's own ruleset if present; leave human rulesets & allow_auto_merge alone.
    if existing is not None:
        try:
            gh.delete_repository_ruleset(owner, name, int(existing["id"]))
            ruleset_action = "deleted"
        except Exception as exc:
            msg = _format_sync_error(exc, action="removing the Bisect 5/5 Gate ruleset")
            logger.warning("GitHub ruleset removal failed for %s: %s", full_name, msg)
            return GateSyncResult(
                ok=False,
                gated=False,
                ruleset_action="error",
                ruleset_id=int(existing["id"]),
                error=msg,
            )

    return GateSyncResult(
        ok=True,
        gated=False,
        ruleset_action=ruleset_action,
        ruleset_id=None,
    )
