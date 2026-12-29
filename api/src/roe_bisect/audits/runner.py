"""Audit runner, stateful finding reconciliation, queued job processing, and OnCall Slack digests."""
from __future__ import annotations

import logging
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import httpx
from sqlalchemy import func, select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from roe_bisect.audits import (
    APPSEC_CATEGORY_SET,
    AUDIT_KIND_CI_TESTS,
    AUDIT_KIND_SECURITY,
    VALID_AUDIT_KINDS,
)
from roe_bisect.audits.ci_test_scanner import run_deterministic_ci_test_scan
from roe_bisect.audits.kb_sync import sync_security_kb_artifacts
from roe_bisect.audits.llm_auditor import audit_ci_and_tests, triage_security_findings
from roe_bisect.audits.pentest_auditor import run_whitebox_pentest_audit
from roe_bisect.audits.sandbox_verify import verify_candidates_in_sandbox
from roe_bisect.audits.schemas import AuditCandidate
from roe_bisect.audits.security_scanner import (
    is_version_only_outdated_candidate,
    run_deterministic_security_scan,
)
from roe_bisect.backend_settings import effective_settings
from roe_bisect.config import Settings
from roe_bisect.github_client import GitHubClient
from roe_bisect.models import Repo, RepoAuditFinding, RepoAuditRun
from roe_bisect.notification_settings import (
    effective_notification_settings,
    validate_slack_webhook_url,
)
from roe_bisect.reviewer.context import LocalKbReader
from roe_bisect.reviewer.worktree import MirrorManager

logger = logging.getLogger(__name__)

AUDIT_JOB_STALE_MINUTES = 30
ACTIVE_FINDING_STATUSES = ("open", "claimed", "in_pr")
WEEKLY_FULL_DEEP_INTERVAL = timedelta(days=6, hours=18)


def _as_utc(dt: datetime) -> datetime:
    return dt.replace(tzinfo=UTC) if dt.tzinfo is None else dt.astimezone(UTC)


def _parse_iso_utc(raw: Any) -> datetime | None:
    if not isinstance(raw, str) or not raw.strip():
        return None
    try:
        return _as_utc(datetime.fromisoformat(raw.strip().replace("Z", "+00:00")))
    except ValueError:
        return None


def _last_full_deep_audit_at(
    session: Session,
    *,
    repo_id: int,
    exclude_run_id: int | None,
    prior_metrics: dict[str, Any],
) -> datetime | None:
    """Return UTC timestamp of the most recent completed full white-box deep audit for `repo_id`."""
    direct = _parse_iso_utc(prior_metrics.get("last_full_deep_at"))
    if direct is not None:
        return direct
    stmt = (
        select(RepoAuditRun.metrics_json, RepoAuditRun.completed_at)
        .where(
            RepoAuditRun.repo_id == repo_id,
            RepoAuditRun.audit_kind == AUDIT_KIND_SECURITY,
            RepoAuditRun.status == "completed",
            RepoAuditRun.completed_at.is_not(None),
        )
        .order_by(RepoAuditRun.completed_at.desc(), RepoAuditRun.id.desc())
        .limit(20)
    )
    if exclude_run_id is not None:
        stmt = stmt.where(RepoAuditRun.id != exclude_run_id)
    for row_metrics, completed_at in session.execute(stmt).all():
        if not isinstance(row_metrics, dict):
            continue
        ts = _parse_iso_utc(row_metrics.get("last_full_deep_at"))
        if ts is not None:
            return ts
        deep_info = row_metrics.get("deep_audit")
        if isinstance(deep_info, dict) and (
            deep_info.get("full_sweep") is True
            or (
                deep_info.get("full_sweep") is None
                and deep_info.get("mode") in ("weekly_full", "deep")
            )
        ):
            playbooks_run = deep_info.get("playbooks_run") or []
            playbooks_failed = deep_info.get("playbooks_failed") or []
            playbooks_budget_skipped = deep_info.get("playbooks_budget_skipped") or []
            if (playbooks_run or (not playbooks_failed and not playbooks_budget_skipped)) and completed_at is not None:
                return _as_utc(completed_at)
    return None


def deliver_oncall_slack_message(
    settings: Settings,
    text: str,
    *,
    override_webhook_url: str | None = None,
    ignore_disabled: bool = False,
) -> tuple[bool, str, str]:
    """Deliver a Slack OnCall message and return `(ok, method, detail)`.

    Strictly enforces `https://hooks.slack.com/(services|triggers)/...` with
    `follow_redirects=False` so webhooks cannot be abused as an SSRF pivot.
    """
    if not ignore_disabled and not settings.audit_slack_enabled:
        return False, "none", "Slack notifications are currently disabled."

    raw_webhook = (
        override_webhook_url
        if override_webhook_url is not None
        else (settings.oncall_slack_webhook_url or settings.slack_webhook_url)
    )
    if raw_webhook:
        try:
            validated_url = validate_slack_webhook_url(raw_webhook)
        except ValueError as exc:
            logger.warning("Rejected invalid OnCall Slack webhook URL: %s", exc)
            return False, "webhook", str(exc)
        try:
            resp = httpx.post(
                validated_url,
                json={"text": text},
                timeout=10.0,
                follow_redirects=False,
            )
            if 300 <= resp.status_code < 400:
                return False, "webhook", f"Slack webhook returned unexpected redirect ({resp.status_code})."
            resp.raise_for_status()
            return True, "webhook", "Delivered via Slack webhook."
        except httpx.HTTPStatusError as exc:
            status = exc.response.status_code if exc.response is not None else "unknown"
            body = (exc.response.text or "").strip()[:160] if exc.response is not None else ""
            detail = f"Slack webhook rejected the message (HTTP {status}{f': {body}' if body else ''})."
            logger.warning("Failed posting OnCall Slack webhook alert: %s", detail)
            return False, "webhook", detail
        except Exception as exc:
            # Never log raw exception string for webhook calls since httpx errors can echo the secret URL.
            logger.warning("Failed posting OnCall Slack webhook alert (%s)", type(exc).__name__)
            return False, "webhook", f"Could not reach Slack webhook: {type(exc).__name__}."

    if settings.slack_bot_token and settings.oncall_slack_channel:
        try:
            resp = httpx.post(
                "https://slack.com/api/chat.postMessage",
                headers={"Authorization": f"Bearer {settings.slack_bot_token}"},
                json={"channel": settings.oncall_slack_channel, "text": text, "unfurl_links": False},
                timeout=10.0,
                follow_redirects=False,
            )
            resp.raise_for_status()
            body = resp.json()
            if not body.get("ok"):
                err = str(body.get("error") or "unknown_error")
                logger.warning("Slack chat.postMessage error: %s", err)
                return False, "bot", f"Slack Bot API returned error: {err}."
            return True, "bot", f"Delivered via Slack Bot API to {settings.oncall_slack_channel}."
        except Exception as exc:
            logger.warning("Failed posting OnCall Slack bot message (%s)", type(exc).__name__)
            return False, "bot", f"Could not reach Slack Bot API: {type(exc).__name__}."

    return False, "none", "No Slack webhook URL or bot token is configured."


def send_oncall_slack_message(settings: Settings, text: str) -> bool:
    """Deliver an audit digest/alert to the OnCall Slack channel via webhook or Slack Bot API."""
    ok, _method, _detail = deliver_oncall_slack_message(settings, text)
    return ok


def expire_claims_and_snoozes(
    session: Session,
    *,
    repo_id: int | None = None,
    repo_ids: list[int] | set[int] | None = None,
    audit_kind: str | None = None,
    claim_ttl_hours: int = 72,
    now: datetime | None = None,
) -> dict[str, int]:
    """Re-open stale unclaimed PR-less claims and snoozed items whose snooze window expired."""
    ts = _as_utc(now) if now is not None else datetime.now(UTC)
    claim_cutoff = ts - timedelta(hours=max(1, claim_ttl_hours))

    claim_upd = (
        update(RepoAuditFinding)
        .where(
            RepoAuditFinding.status == "claimed",
            RepoAuditFinding.linked_pr_number.is_(None),
            RepoAuditFinding.claimed_at.is_not(None),
            RepoAuditFinding.claimed_at <= claim_cutoff,
        )
        .values(status="open", claimed_by=None, claimed_at=None)
    )
    snooze_upd = (
        update(RepoAuditFinding)
        .where(
            RepoAuditFinding.status == "snoozed",
            RepoAuditFinding.snooze_until.is_not(None),
            RepoAuditFinding.snooze_until <= ts,
        )
        .values(status="open", snooze_until=None)
    )
    if repo_ids is not None and repo_id is None:
        rid_list = sorted(set(repo_ids))
        if not rid_list:
            return {"expired_claims": 0, "woken_snoozes": 0}
        if audit_kind is not None:
            claim_upd = claim_upd.where(RepoAuditFinding.audit_kind == audit_kind)
            snooze_upd = snooze_upd.where(RepoAuditFinding.audit_kind == audit_kind)
        expired_claims = 0
        woken_snoozes = 0
        for i in range(0, len(rid_list), 80):
            chunk = rid_list[i : i + 80]
            expired_claims += int(
                session.execute(
                    claim_upd.where(RepoAuditFinding.repo_id.in_(chunk)).execution_options(
                        synchronize_session=False
                    )
                ).rowcount
                or 0
            )
            woken_snoozes += int(
                session.execute(
                    snooze_upd.where(RepoAuditFinding.repo_id.in_(chunk)).execution_options(
                        synchronize_session=False
                    )
                ).rowcount
                or 0
            )
        return {"expired_claims": expired_claims, "woken_snoozes": woken_snoozes}

    if repo_id is not None:
        claim_upd = claim_upd.where(RepoAuditFinding.repo_id == repo_id)
        snooze_upd = snooze_upd.where(RepoAuditFinding.repo_id == repo_id)
    if audit_kind is not None:
        claim_upd = claim_upd.where(RepoAuditFinding.audit_kind == audit_kind)
        snooze_upd = snooze_upd.where(RepoAuditFinding.audit_kind == audit_kind)

    expired_claims = int(
        session.execute(claim_upd.execution_options(synchronize_session=False)).rowcount or 0
    )
    woken_snoozes = int(
        session.execute(snooze_upd.execution_options(synchronize_session=False)).rowcount or 0
    )

    return {"expired_claims": expired_claims, "woken_snoozes": woken_snoozes}


def reconcile_audit_findings(
    session: Session,
    *,
    repo: Repo,
    audit_kind: str,
    run: RepoAuditRun,
    candidates: list[AuditCandidate],
    commit_sha: str,
    claim_ttl_hours: int = 72,
    incomplete_sources: set[str] | None = None,
) -> dict[str, Any]:
    """Upsert active findings by stable fingerprint, preserving human triage & auto-resolving fixed items."""
    now = datetime.now(UTC)
    skipped_sources = set(incomplete_sources or ())
    expire_claims_and_snoozes(
        session,
        repo_id=repo.id,
        audit_kind=audit_kind,
        claim_ttl_hours=claim_ttl_hours,
        now=now,
    )

    existing_rows = session.scalars(
        select(RepoAuditFinding).where(
            RepoAuditFinding.repo_id == repo.id,
            RepoAuditFinding.audit_kind == audit_kind,
        )
    ).all()
    by_fp = {r.fingerprint: r for r in existing_rows}

    seen_fps: set[str] = set()
    new_findings: list[RepoAuditFinding] = []
    updated_count = 0

    for cand in candidates:
        seen_fps.add(cand.fingerprint)
        version_only_outdated = is_version_only_outdated_candidate(cand)
        effective_severity = (
            "P2" if version_only_outdated and cand.severity in ("P0", "P1") else cand.severity
        )
        existing = by_fp.get(cand.fingerprint)
        if existing is None:
            row = RepoAuditFinding(
                repo_id=repo.id,
                audit_kind=audit_kind,
                fingerprint=cand.fingerprint,
                category=cand.category,
                action_type=cand.action_type,
                severity=effective_severity,
                risk_level=cand.risk_level,
                reachability=cand.reachability,
                sensitivity=cand.sensitivity or "standard",
                verification_status=cand.verification_status,
                asvs_id=cand.asvs_id[:32] if cand.asvs_id else None,
                source=cand.source,
                title=cand.title[:512],
                summary=cand.summary,
                path=cand.path[:512],
                start_line=cand.start_line,
                end_line=cand.end_line,
                package_name=cand.package_name[:255] if cand.package_name else None,
                ecosystem=cand.ecosystem[:32] if cand.ecosystem else None,
                current_version=cand.current_version[:128] if cand.current_version else None,
                target_version=cand.target_version[:128] if cand.target_version else None,
                bundle_key=cand.bundle_key[:128] if cand.bundle_key else None,
                advisory_ids_json=list(cand.advisory_ids),
                evidence_json=dict(cand.evidence),
                remediation_json=dict(cand.remediation),
                status="open",
                first_seen_run_id=run.id,
                last_seen_run_id=run.id,
                first_seen_at=now,
                last_seen_at=now,
            )
            session.add(row)
            session.flush()
            new_findings.append(row)
            continue

        # Refresh metadata while strictly honoring human triage states (`dismissed`, `snoozed`, `claimed`, `in_pr`)
        existing.last_seen_run_id = run.id
        existing.last_seen_at = now
        existing.category = cand.category
        existing.action_type = cand.action_type
        existing.source = cand.source
        existing.title = cand.title[:512]
        # Preserve prior LLM triage (severity, risk, reachability, summary, Fix Pack) on subsequent $0 deterministic runs.
        preserve_prior_llm = bool((existing.evidence_json or {}).get("llm_triaged")) and not bool(
            cand.evidence.get("llm_triaged")
        )
        if not preserve_prior_llm:
            existing.severity = effective_severity
            existing.risk_level = cand.risk_level
            if cand.reachability is not None:
                existing.reachability = cand.reachability
            existing.summary = cand.summary
            existing.evidence_json = {**(existing.evidence_json or {}), **cand.evidence}
            existing.remediation_json = {**(existing.remediation_json or {}), **cand.remediation}
            if cand.bundle_key:
                existing.bundle_key = cand.bundle_key[:128]
        else:
            if (
                version_only_outdated
                and not (existing.advisory_ids_json or [])
                and existing.severity in ("P0", "P1")
            ):
                # Heal legacy P0/P1 version-only dep_outdated rows on subsequent scans.
                existing.severity = "P2"
            existing.evidence_json = {**cand.evidence, **(existing.evidence_json or {})}
        # Never downgrade `restricted` sensitivity or stronger behavioral verification status.
        if cand.sensitivity == "restricted":
            existing.sensitivity = "restricted"
        if cand.verification_status:
            ver_rank = {"static_only": 0, "code_verified": 1, "reproduced_in_test": 2, "refuted": -1}
            cur_rank = ver_rank.get(existing.verification_status or "", -1)
            new_rank = ver_rank.get(cand.verification_status, -1)
            if new_rank >= cur_rank or existing.verification_status is None:
                existing.verification_status = cand.verification_status
        if cand.asvs_id:
            existing.asvs_id = cand.asvs_id[:32]
        existing.path = cand.path[:512]
        existing.start_line = cand.start_line
        existing.end_line = cand.end_line
        if cand.package_name:
            existing.package_name = cand.package_name[:255]
        if cand.ecosystem:
            existing.ecosystem = cand.ecosystem[:32]
        if cand.current_version:
            existing.current_version = cand.current_version[:128]
        if cand.target_version:
            existing.target_version = cand.target_version[:128]
        if cand.advisory_ids:
            existing.advisory_ids_json = list(dict.fromkeys([*(existing.advisory_ids_json or []), *cand.advisory_ids]))

        # Re-open a previously auto-resolved finding if it regressed back onto main!
        if existing.status == "resolved":
            existing.status = "open"
            existing.resolved_at = None
            existing.resolution_note = None
            new_findings.append(existing)
        else:
            updated_count += 1

    # Auto-resolve active findings no longer present on latest `main`, EXCEPT from incomplete/errored sources!
    resolved_count = 0
    for row in existing_rows:
        if (
            row.fingerprint not in seen_fps
            and row.status in ACTIVE_FINDING_STATUSES
            and row.source not in skipped_sources
        ):
            row.status = "resolved"
            row.resolved_at = now
            row.resolution_note = f"Auto-resolved on `{commit_sha[:7]}` scan (no longer present on default branch)."
            resolved_count += 1

    session.flush()
    active_rows = session.scalars(
        select(RepoAuditFinding).where(
            RepoAuditFinding.repo_id == repo.id,
            RepoAuditFinding.audit_kind == audit_kind,
            RepoAuditFinding.status.in_(ACTIVE_FINDING_STATUSES),
        )
    ).all()

    return {
        "new_count": len(new_findings),
        "new_p0_p1": [r for r in new_findings if r.severity in ("P0", "P1") and r.status == "open"],
        "updated_count": updated_count,
        "resolved_count": resolved_count,
        "open_total": len(active_rows),
        "open_p0": sum(1 for r in active_rows if r.severity == "P0"),
        "open_p1": sum(1 for r in active_rows if r.severity == "P1"),
        "open_p2": sum(1 for r in active_rows if r.severity == "P2"),
        "reachable_count": sum(1 for r in active_rows if r.reachability == "reachable"),
        "est_prunable_tests": sum(
            int((r.remediation_json or {}).get("est_tests_removed") or 0) for r in active_rows
        ),
        "est_time_saved_seconds": round(
            sum(float((r.remediation_json or {}).get("est_time_saved_seconds") or 0.0) for r in active_rows),
            1,
        ),
    }


def run_repo_audit(
    session: Session,
    settings: Settings,
    gh: GitHubClient | None,
    repo: Repo,
    audit_kind: str,
    *,
    trigger_type: str = "scheduled",
    requested_by: str = "scheduler",
    existing_run: RepoAuditRun | None = None,
    local_repo: Path | None = None,
    enable_llm: bool = True,
    query_external_apis: bool = True,
    force_llm: bool = False,
    scan_mode: str = "auto",
) -> RepoAuditRun:
    """Execute one Security or CI/CD Test audit on `repo`'s default branch and persist results."""
    if audit_kind not in VALID_AUDIT_KINDS:
        raise ValueError(f"Unsupported audit_kind: {audit_kind!r}")

    now = datetime.now(UTC)
    run = existing_run
    if run is None:
        run = RepoAuditRun(
            repo_id=repo.id,
            audit_kind=audit_kind,
            trigger_type=trigger_type,
            requested_by=requested_by,
            status="running",
            started_at=now,
        )
        session.add(run)
        session.flush()
    else:
        run.status = "running"
        run.started_at = run.started_at or now
        run.error_message = None
        session.flush()

    run_id = int(run.id) if run.id is not None else None
    repo_full_name = str(repo.full_name)
    run_settings = effective_settings(session, settings, org_id=repo.org_id)
    owner, repo_short = (
        repo_full_name.split("/", 1) if "/" in repo_full_name else (settings.github_org, repo.name)
    )

    try:
        # Resolve default branch HEAD SHA
        head_sha: str
        if gh is not None:
            head_sha = gh.get_branch_head_sha(owner, repo_short, repo.default_branch)
        elif local_repo is not None:
            import subprocess

            from roe_bisect.reviewer.worktree import _sanitized_env

            head_sha = subprocess.run(
                ["git", "-c", "core.hooksPath=/dev/null", "rev-parse", "HEAD"],
                cwd=local_repo,
                env=_sanitized_env(),
                capture_output=True,
                text=True,
                check=True,
            ).stdout.strip()
        else:
            raise RuntimeError("Either a GitHub client or local_repo path is required to run an audit.")

        run.commit_sha = head_sha
        run.backend = run_settings.backend

        # Snapshot repo & prior run fields before persisting intermediate progress commits
        # so SQLAlchemy `expire_on_commit` never triggers N+1 lazy reloads on D1/Postgres.
        repo_id = int(repo.id)
        repo_org_id = repo.org_id
        repo_deep_mode = str(getattr(repo, "security_deep_audit_mode", None) or "off").lower()
        repo_sandbox_verify = bool(getattr(repo, "security_sandbox_verify", False))
        eff_scan_mode = (scan_mode or "auto").strip().lower()
        base_requested_mode = str(
            (run.metrics_json or {}).get("requested_scan_mode") or eff_scan_mode
        )
        progress_state: dict[str, Any] = {"requested_scan_mode": base_requested_mode}

        # Durably commit the initial running RepoAuditRun (status, commit_sha, backend)
        # BEFORE best-effort `_persist_progress` checkpoints so a transient DB error +
        # rollback inside `_persist_progress` can never undo row creation or strip metadata.
        session.commit()

        def _persist_progress(
            stage: str,
            detail: str,
            *,
            completed_steps: int | None = None,
            total_steps: int | None = None,
            extra: dict[str, Any] | None = None,
        ) -> None:
            prog: dict[str, Any] = {
                "stage": stage,
                "detail": detail[:240],
                "updated_at": datetime.now(UTC).isoformat(),
            }
            if completed_steps is not None:
                prog["completed_steps"] = int(completed_steps)
            if total_steps is not None:
                prog["total_steps"] = int(total_steps)
            if extra:
                for k, v in extra.items():
                    if v is not None:
                        prog[k] = v
            progress_state["progress"] = prog
            try:
                run.metrics_json = dict(progress_state)
                session.commit()
            except Exception as exc:
                logger.debug("Skipping audit progress checkpoint for %s: %s", repo_full_name, exc)
                try:
                    session.rollback()
                except Exception:
                    pass

        # Check prior completed run for smart SHA delta skipping on CI/Test audits
        prior_completed = session.scalar(
            select(RepoAuditRun)
            .where(
                RepoAuditRun.repo_id == repo_id,
                RepoAuditRun.audit_kind == audit_kind,
                RepoAuditRun.status == "completed",
                RepoAuditRun.id != run.id,
            )
            .order_by(RepoAuditRun.completed_at.desc(), RepoAuditRun.id.desc())
            .limit(1)
        )
        prior_completed_sha = prior_completed.commit_sha if prior_completed is not None else None
        prior_completed_metrics = (
            dict(prior_completed.metrics_json or {}) if prior_completed is not None else {}
        )
        existing_findings = session.scalars(
            select(RepoAuditFinding).where(
                RepoAuditFinding.repo_id == repo_id,
                RepoAuditFinding.audit_kind == audit_kind,
            )
        ).all()
        existing_triaged_fps = {
            f.fingerprint
            for f in existing_findings
            if (f.evidence_json or {}).get("llm_triaged") or f.status == "dismissed"
        }
        dismissed_titles = [f.title for f in existing_findings if f.status == "dismissed"]
        existing_pentest_cands: list[AuditCandidate] = [
            AuditCandidate(
                audit_kind="security",
                fingerprint=prev.fingerprint,
                category=prev.category,
                action_type=prev.action_type,
                severity=prev.severity,  # type: ignore[arg-type]
                risk_level=prev.risk_level,  # type: ignore[arg-type]
                reachability=prev.reachability,  # type: ignore[arg-type]
                sensitivity=prev.sensitivity or "restricted",  # type: ignore[arg-type]
                verification_status=prev.verification_status,  # type: ignore[arg-type]
                asvs_id=prev.asvs_id,
                source=prev.source,
                title=prev.title,
                summary=prev.summary,
                path=prev.path,
                start_line=prev.start_line,
                end_line=prev.end_line,
                bundle_key=prev.bundle_key,
                advisory_ids=list(prev.advisory_ids_json or []),
                evidence=dict(prev.evidence_json or {}),
                remediation=dict(prev.remediation_json or {}),
            )
            for prev in existing_findings
            if prev.source == "pentest_agent" and prev.status in ACTIVE_FINDING_STATUSES
        ]
        existing_ci_llm_cands: list[AuditCandidate] = [
            AuditCandidate(
                audit_kind="ci_tests",
                fingerprint=prev.fingerprint,
                category=prev.category,
                action_type=prev.action_type,
                severity=prev.severity,  # type: ignore[arg-type]
                risk_level=prev.risk_level,  # type: ignore[arg-type]
                source=prev.source,
                title=prev.title,
                summary=prev.summary,
                path=prev.path,
                start_line=prev.start_line,
                end_line=prev.end_line,
                bundle_key=prev.bundle_key,
                evidence=dict(prev.evidence_json or {}),
                remediation=dict(prev.remediation_json or {}),
            )
            for prev in existing_findings
            if prev.source == "llm_audit" and prev.status in ACTIVE_FINDING_STATUSES
        ]

        kb_reader = LocalKbReader(settings.kb_dir, repo_full_name) if settings.kb_dir.is_dir() else None

        expected_deep_run = (
            audit_kind == AUDIT_KIND_SECURITY
            and enable_llm
            and bool(getattr(run_settings, "security_deep_audit_enabled", True))
            and (
                eff_scan_mode == "deep"
                or (eff_scan_mode == "auto" and repo_deep_mode in ("surface_delta", "weekly_full"))
            )
        )
        prior_full_deep_at = (
            _last_full_deep_audit_at(
                session,
                repo_id=repo_id,
                exclude_run_id=run.id,
                prior_metrics=prior_completed_metrics,
            )
            if (repo_deep_mode == "weekly_full" or expected_deep_run)
            else _parse_iso_utc(prior_completed_metrics.get("last_full_deep_at"))
        )

        _persist_progress(
            "cloning",
            f"Checking out {head_sha[:7]} worktree",
            completed_steps=0,
            total_steps=9 if expected_deep_run else 3,
        )

        def _execute_in_root(
            worktree_root: Path,
        ) -> tuple[
            list[AuditCandidate],
            dict[str, Any],
            str,
            float,
            str | None,
            dict[str, int],
            Any,
            dict[str, Any] | None,
        ]:
            if audit_kind == AUDIT_KIND_SECURITY:
                _persist_progress(
                    "deterministic_scan",
                    "Mapping attack surface & running Opengrep, Gitleaks, Trivy & OSV",
                    completed_steps=1,
                    total_steps=9 if expected_deep_run else 3,
                )
                bundle = run_deterministic_security_scan(
                    worktree_root,
                    owner=owner,
                    repo_name=repo_short,
                    gh=gh,
                    enable_semgrep=run_settings.enable_semgrep,
                    semgrep_bin=run_settings.semgrep_bin,
                    opengrep_bin=run_settings.opengrep_bin,
                    gitleaks_bin=run_settings.gitleaks_bin,
                    trivy_bin=run_settings.trivy_bin,
                    semgrep_configs=tuple(run_settings.semgrep_config_list),
                    query_external_apis=query_external_apis,
                )
                surf_counts = (
                    bundle.attack_surface.counts if bundle.attack_surface is not None else {}
                )
                files_mapped = (
                    bundle.attack_surface.files_scanned if bundle.attack_surface is not None else 0
                )
                routes_mapped = int(surf_counts.get("routes") or 0)
                untriaged = (
                    {c.fingerprint for c in bundle.candidates}
                    if force_llm
                    else {c.fingerprint for c in bundle.candidates if c.fingerprint not in existing_triaged_fps}
                )
                from roe_bisect.pricing import TokenUsage

                total_usage = TokenUsage()
                total_cost = 0.0
                model_used = (
                    run_settings.review_model
                    if run_settings.backend == "agy"
                    else run_settings.resolve_fast_model()
                )
                if enable_llm and untriaged:
                    _persist_progress(
                        "triage",
                        f"Mapped {files_mapped:,} files · triaging {len(untriaged)} new deterministic finding(s)",
                        completed_steps=2,
                        total_steps=9 if expected_deep_run else 3,
                        extra={"files_scanned": files_mapped, "routes": routes_mapped},
                    )
                    candidates, summary_md, usage, cost_usd, model_used = triage_security_findings(
                        run_settings,
                        repo_full_name=repo_full_name,
                        commit_sha=head_sha,
                        worktree_root=worktree_root,
                        bundle=bundle,
                        untriaged_fingerprints=untriaged,
                        dismissed_titles=dismissed_titles,
                        kb_reader=kb_reader,
                    )
                    total_usage.merge(usage)
                    total_cost += float(cost_usd or 0.0)
                else:
                    candidates = list(bundle.candidates)
                    summary_md = (
                        f"Security scan at `{head_sha[:7]}` inspected {bundle.dependencies_scanned} "
                        f"dependencies ({len(candidates)} active items; LLM triage skipped — no new untriaged deltas)."
                    )

                # Layer 2: White-box neuro-symbolic self-pentesting playbooks (OWASP ASVS 5.0)
                deep_mode = repo_deep_mode
                should_run_deep = (
                    enable_llm
                    and bool(getattr(run_settings, "security_deep_audit_enabled", True))
                    and bundle.attack_surface is not None
                    and (eff_scan_mode == "deep" or (eff_scan_mode == "auto" and deep_mode in ("surface_delta", "weekly_full")))
                )
                prior_metrics = prior_completed_metrics
                prior_surface = prior_metrics.get("attack_surface") if isinstance(prior_metrics, dict) else {}
                prior_pb_hashes = (
                    dict(prior_surface.get("playbook_hashes") or {})
                    if isinstance(prior_surface, dict)
                    else {}
                )
                prior_spec = (
                    prior_metrics.get("repo_security_spec")
                    if isinstance(prior_metrics, dict)
                    else None
                )
                prior_surface_hash = (
                    str(prior_surface.get("overall_hash") or "")
                    if isinstance(prior_surface, dict)
                    else None
                )
                security_spec_out: dict[str, Any] | None = (
                    dict(prior_spec) if isinstance(prior_spec, dict) else None
                )

                if should_run_deep and bundle.attack_surface is not None:
                    weekly_full_due = (
                        deep_mode == "weekly_full"
                        and (
                            prior_full_deep_at is None
                            or (datetime.now(UTC) - prior_full_deep_at) >= WEEKLY_FULL_DEEP_INTERVAL
                        )
                    )
                    force_full_deep = (
                        eff_scan_mode == "deep"
                        or force_llm
                        or weekly_full_due
                    )

                    def _on_pentest_progress(evt: dict[str, Any]) -> None:
                        pb_done = int(evt.get("playbooks_completed") or 0)
                        pb_tot = max(1, int(evt.get("playbooks_total") or 6))
                        stage_name = str(evt.get("stage") or "playbook_hunt")
                        base_steps = 2 if stage_name == "iris_spec" else (3 + pb_done)
                        _persist_progress(
                            stage_name,
                            str(evt.get("detail") or "Running deep AppSec playbooks"),
                            completed_steps=base_steps,
                            total_steps=pb_tot + 4,
                            extra={
                                "files_scanned": files_mapped,
                                "routes": routes_mapped,
                                "current_playbook": evt.get("current_playbook"),
                                "playbooks_completed": pb_done,
                                "playbooks_total": pb_tot,
                                "findings_so_far": int(evt.get("findings_so_far") or 0),
                            },
                        )

                    deep_cands, deep_meta, deep_usage, deep_cost, deep_model = (
                        run_whitebox_pentest_audit(
                            run_settings,
                            repo_full_name=repo_full_name,
                            commit_sha=head_sha,
                            worktree_root=worktree_root,
                            inventory=bundle.attack_surface,
                            verify_commands=bundle.verify_commands,
                            dismissed_titles=dismissed_titles,
                            kb_reader=kb_reader,
                            prior_playbook_hashes=prior_pb_hashes,
                            prior_security_spec=security_spec_out,
                            prior_surface_hash=prior_surface_hash,
                            force_full=force_full_deep,
                            on_progress=_on_pentest_progress,
                        )
                    )
                    total_usage.merge(deep_usage)
                    total_cost += float(deep_cost or 0.0)
                    model_used = deep_model or model_used
                    if isinstance(deep_meta.get("repo_security_spec"), dict) and deep_meta["repo_security_spec"]:
                        security_spec_out = deep_meta["repo_security_spec"]
                    deep_incomplete = list(deep_meta.get("incomplete_playbooks") or [])
                    deep_ran = list(deep_meta.get("playbooks_run") or [])
                    completed_full_sweep = bool(force_full_deep and not deep_incomplete)
                    # Advance weekly full-sweep timestamp once a forced full run makes forward progress
                    # (or has 0 incomplete playbooks); any partial failed/budget-skipped playbooks already
                    # have their `playbook_hashes` rolled back so the next daily surface_delta pass retries them.
                    advanced_full_timer = bool(force_full_deep and (deep_ran or not deep_incomplete))
                    effective_deep_mode = (
                        "deep"
                        if eff_scan_mode == "deep"
                        else ("weekly_full" if force_full_deep and deep_mode == "weekly_full" else "surface_delta")
                    )
                    bundle.metrics["deep_audit"] = {
                        "mode": effective_deep_mode,
                        "configured_mode": deep_mode,
                        "full_sweep": completed_full_sweep,
                        "playbooks_run": deep_ran,
                        "playbooks_skipped_unchanged": deep_meta.get("playbooks_skipped_unchanged") or [],
                        "playbooks_failed": deep_meta.get("playbooks_failed") or [],
                        "playbooks_budget_skipped": deep_meta.get("playbooks_budget_skipped") or [],
                        "injection_detected": bool(deep_meta.get("injection_detected")),
                        "findings_discovered": len(deep_cands),
                    }
                    if advanced_full_timer:
                        bundle.metrics["last_full_deep_at"] = datetime.now(UTC).isoformat()
                    elif prior_full_deep_at is not None:
                        bundle.metrics["last_full_deep_at"] = prior_full_deep_at.isoformat()
                    if security_spec_out:
                        bundle.metrics["repo_security_spec"] = security_spec_out

                    # Preserve existing active `pentest_agent` findings for playbooks that were
                    # skipped unchanged or incomplete so reconciliation never falsely auto-resolves them.
                    preserve_playbooks = set(deep_meta.get("playbooks_skipped_unchanged") or []) | set(
                        deep_meta.get("incomplete_playbooks") or []
                    )
                    if preserve_playbooks:
                        for prev_cand in existing_pentest_cands:
                            if prev_cand.category in preserve_playbooks:
                                deep_cands.append(prev_cand)
                    if deep_meta.get("incomplete_playbooks"):
                        bundle.metrics.setdefault("incomplete_sources", [])
                        if "pentest_agent" not in bundle.metrics["incomplete_sources"]:
                            bundle.metrics["incomplete_sources"].append("pentest_agent")
                        # Do not cache new playbook hashes for failed/budget-skipped playbooks so the next
                        # surface_delta sweep retries them instead of skipping them permanently.
                        surf_dict = bundle.metrics.get("attack_surface")
                        if isinstance(surf_dict, dict) and isinstance(surf_dict.get("playbook_hashes"), dict):
                            pb_hashes_mut = dict(surf_dict["playbook_hashes"])
                            for inc_pb in deep_meta["incomplete_playbooks"]:
                                if inc_pb in prior_pb_hashes:
                                    pb_hashes_mut[inc_pb] = prior_pb_hashes[inc_pb]
                                else:
                                    pb_hashes_mut.pop(inc_pb, None)
                            surf_dict["playbook_hashes"] = pb_hashes_mut

                    # Layer 3: Isolated zero-secret sandbox behavioral verification (opt-in)
                    if repo_sandbox_verify and deep_cands:
                        _persist_progress(
                            "sandbox_verify",
                            f"Running offline regression tests for {len(deep_cands)} finding(s)",
                            completed_steps=len(deep_ran) + 3,
                            total_steps=len(deep_ran) + 4,
                            extra={
                                "files_scanned": files_mapped,
                                "routes": routes_mapped,
                                "findings_so_far": len(deep_cands),
                            },
                        )
                        sb_stats = verify_candidates_in_sandbox(
                            run_settings,
                            worktree_root=worktree_root,
                            commit_sha=head_sha,
                            candidates=deep_cands,
                            repo_full_name=repo_full_name,
                            github_token=(gh.token if gh is not None else ""),
                            org_id=repo_org_id,
                            repo_id=repo_id,
                        )
                        bundle.metrics["sandbox_verify"] = sb_stats
                        deep_cands = [
                            c for c in deep_cands if c.verification_status != "refuted"
                        ]

                    # Merge deterministic + deep candidates by fingerprint (prefer verified deep findings)
                    merged_sec: dict[str, AuditCandidate] = {c.fingerprint: c for c in candidates}
                    for dc in deep_cands:
                        merged_sec[dc.fingerprint] = dc
                    candidates = list(merged_sec.values())
                    if deep_meta.get("playbooks_run"):
                        summary_md = (
                            f"{summary_md}\n\nWhite-box AppSec audit ran "
                            f"{len(deep_meta['playbooks_run'])} playbook(s) "
                            f"({', '.join(deep_meta['playbooks_run'])})."
                        ).strip()
                else:
                    # Standard scan did not run deep pentest playbooks -> never auto-resolve prior `pentest_agent` rows
                    # and never advance `playbook_hashes` so future `surface_delta` sweeps audit changed playbooks.
                    bundle.metrics.setdefault("incomplete_sources", [])
                    if "pentest_agent" not in bundle.metrics["incomplete_sources"]:
                        bundle.metrics["incomplete_sources"].append("pentest_agent")
                    surf_dict = bundle.metrics.get("attack_surface")
                    if isinstance(surf_dict, dict):
                        surf_dict["playbook_hashes"] = dict(prior_pb_hashes)
                    if prior_full_deep_at is not None:
                        bundle.metrics["last_full_deep_at"] = prior_full_deep_at.isoformat()

                usage_dict = {
                    "prompt": total_usage.prompt_tokens,
                    "cached": total_usage.cached_tokens,
                    "output": total_usage.output_tokens,
                    "thinking": total_usage.thinking_tokens,
                }
                return (
                    candidates,
                    bundle.metrics,
                    summary_md,
                    round(total_cost, 6),
                    model_used,
                    usage_dict,
                    bundle.attack_surface,
                    security_spec_out,
                )

            # CI/CD & Tests audit
            _persist_progress(
                "deterministic_scan",
                "Scanning test suites & GitHub Actions workflows",
                completed_steps=1,
                total_steps=3,
            )
            ci_bundle = run_deterministic_ci_test_scan(
                worktree_root,
                owner=owner,
                repo_name=repo_short,
                gh=gh,
            )
            same_sha = prior_completed_sha == head_sha
            if enable_llm and (force_llm or not same_sha):
                _persist_progress(
                    "llm_audit",
                    "Analyzing CI workflows & test health recommendations",
                    completed_steps=2,
                    total_steps=3,
                )
                candidates, summary_md, usage, cost_usd, model_used = audit_ci_and_tests(
                    run_settings,
                    repo_full_name=repo_full_name,
                    commit_sha=head_sha,
                    worktree_root=worktree_root,
                    bundle=ci_bundle,
                    dismissed_titles=dismissed_titles,
                    kb_reader=kb_reader,
                )
                usage_dict = {
                    "prompt": usage.prompt_tokens,
                    "cached": usage.cached_tokens,
                    "output": usage.output_tokens,
                    "thinking": usage.thinking_tokens,
                }
                return candidates, ci_bundle.metrics, summary_md, cost_usd, model_used, usage_dict, None, None

            # Same SHA as previous completed run — reuse deterministic metrics & skip LLM spend!
            summary_md = (
                f"CI/Test scan at `{head_sha[:7]}` analyzed {ci_bundle.metrics.get('test_files', 0)} test files "
                f"({ci_bundle.metrics.get('test_cases', 0)} tests, ratio {ci_bundle.metrics.get('test_to_code_ratio', 0)}x)."
            )
            if same_sha:
                # Preserve still-active LLM recommendations from the identical commit SHA so we don't auto-resolve them.
                preserved = [*ci_bundle.candidates, *existing_ci_llm_cands]
                return preserved, ci_bundle.metrics, summary_md, 0.0, run_settings.review_model, {
                    "prompt": 0,
                    "cached": 0,
                    "output": 0,
                    "thinking": 0,
                }, None, None
            if not enable_llm:
                ci_bundle.metrics.setdefault("incomplete_sources", [])
                if "llm_audit" not in ci_bundle.metrics["incomplete_sources"]:
                    ci_bundle.metrics["incomplete_sources"].append("llm_audit")
            return ci_bundle.candidates, ci_bundle.metrics, summary_md, 0.0, run_settings.review_model, {
                "prompt": 0,
                "cached": 0,
                "output": 0,
                "thinking": 0,
            }, None, None

        if local_repo is not None and local_repo.is_dir():
            (
                candidates,
                scan_metrics,
                summary_md,
                cost_usd,
                model_used,
                usage_dict,
                attack_surface_inv,
                security_spec_out,
            ) = _execute_in_root(local_repo)
        else:
            mirrors = MirrorManager(
                settings.mirrors_dir,
                settings.worktrees_dir,
                github_token=gh.token if gh else None,
            )
            with mirrors.checkout_worktree(
                repo_full_name, base_sha=head_sha, head_sha=head_sha
            ) as sandbox:
                (
                    candidates,
                    scan_metrics,
                    summary_md,
                    cost_usd,
                    model_used,
                    usage_dict,
                    attack_surface_inv,
                    security_spec_out,
                ) = _execute_in_root(sandbox.root)

        _persist_progress(
            "reconciling",
            "Reconciling findings & updating security posture",
            completed_steps=(progress_state.get("progress") or {}).get("total_steps"),
            total_steps=(progress_state.get("progress") or {}).get("total_steps"),
        )
        incomplete_sources = {
            str(s) for s in (scan_metrics.get("incomplete_sources") or []) if isinstance(s, str)
        }
        rec = reconcile_audit_findings(
            session,
            repo=repo,
            audit_kind=audit_kind,
            run=run,
            candidates=candidates,
            commit_sha=head_sha,
            claim_ttl_hours=settings.audit_claim_ttl_hours,
            incomplete_sources=incomplete_sources,
        )
        if audit_kind == AUDIT_KIND_SECURITY and attack_surface_inv is not None:
            try:
                kb_upserted = sync_security_kb_artifacts(
                    session,
                    repo=repo,
                    commit_sha=head_sha,
                    inventory=attack_surface_inv,
                    security_spec=security_spec_out,
                )
                if kb_upserted:
                    scan_metrics["kb_security_docs_synced"] = kb_upserted
            except Exception as exc:
                logger.debug("Skipping security KB sync for %s: %s", repo_full_name, exc)

        merged_metrics = {
            **scan_metrics,
            "requested_scan_mode": base_requested_mode,
            "open_findings": rec["open_total"],
            "open_p0": rec["open_p0"],
            "open_p1": rec["open_p1"],
            "open_p2": rec["open_p2"],
            "reachable_count": rec["reachable_count"],
            "new_findings": rec["new_count"],
            "resolved_findings": rec["resolved_count"],
            "estimated_prunable_tests": rec["est_prunable_tests"],
            "estimated_time_saved_seconds": rec["est_time_saved_seconds"],
        }
        run.status = "completed"
        run.commit_sha = head_sha
        run.backend = run_settings.backend
        run.summary_markdown = summary_md
        run.metrics_json = merged_metrics
        run.model = model_used
        run.prompt_tokens = usage_dict["prompt"]
        run.cached_tokens = usage_dict["cached"]
        run.output_tokens = usage_dict["output"]
        run.thinking_tokens = usage_dict["thinking"]
        run.cost_usd = round(float(cost_usd), 6)
        run.completed_at = datetime.now(UTC)
        session.commit()
        return run

    except Exception as exc:
        logger.exception("Audit %s failed for %s", audit_kind, repo_full_name)
        session.rollback()
        if run_id is not None:
            failed_row = session.get(RepoAuditRun, run_id)
            if failed_row is not None:
                failed_row.status = "failed"
                failed_row.error_message = str(exc)[:500]
                failed_row.completed_at = datetime.now(UTC)
                session.commit()
                return failed_row
        raise


def recover_stale_audit_runs(
    session: Session, *, stale_minutes: int = AUDIT_JOB_STALE_MINUTES
) -> int:
    """Fail audit jobs left running past `stale_minutes` after a scheduler restart."""
    now = datetime.now(UTC)
    cutoff = now - timedelta(minutes=max(5, stale_minutes))
    res = session.execute(
        update(RepoAuditRun)
        .where(
            RepoAuditRun.status == "running",
            RepoAuditRun.started_at.is_not(None),
            RepoAuditRun.started_at <= cutoff,
        )
        .values(
            status="failed",
            error_message="Interrupted by scheduler restart or timeout.",
            completed_at=now,
        )
    )
    count = int(res.rowcount or 0)
    if count:
        session.commit()
    return count


def has_queued_audit_run(session: Session) -> bool:
    return (
        session.scalar(select(RepoAuditRun.id).where(RepoAuditRun.status == "queued").limit(1))
        is not None
    )


def enqueue_audit_run(
    session: Session,
    *,
    repo: Repo,
    audit_kind: str,
    requested_by: str,
    trigger_type: str = "manual",
    scan_mode: str = "auto",
) -> tuple[RepoAuditRun, bool]:
    """Queue an on-demand audit run if one isn't already queued/running for `(repo, audit_kind)`."""
    if audit_kind not in VALID_AUDIT_KINDS:
        raise ValueError(f"Unsupported audit_kind: {audit_kind!r}")
    recover_stale_audit_runs(session)
    active = session.scalar(
        select(RepoAuditRun)
        .where(
            RepoAuditRun.repo_id == repo.id,
            RepoAuditRun.audit_kind == audit_kind,
            RepoAuditRun.status.in_(("queued", "running")),
        )
        .limit(1)
    )
    if active is not None:
        return active, False
    norm_mode = (scan_mode or "auto").strip().lower()
    if norm_mode not in ("auto", "standard", "deep"):
        norm_mode = "auto"
    row = RepoAuditRun(
        repo_id=repo.id,
        audit_kind=audit_kind,
        trigger_type=trigger_type,
        requested_by=requested_by[:128],
        status="queued",
        metrics_json={"requested_scan_mode": norm_mode} if norm_mode != "auto" else {},
    )
    session.add(row)
    session.flush()
    return row, True


def process_next_audit_run(
    session: Session, settings: Settings, gh: GitHubClient
) -> dict[str, Any] | None:
    """Atomically claim and run the oldest queued manual/scheduled audit job."""
    recover_stale_audit_runs(session)
    candidate_id = session.scalar(
        select(RepoAuditRun.id)
        .where(RepoAuditRun.status == "queued")
        .order_by(RepoAuditRun.created_at.asc(), RepoAuditRun.id.asc())
        .limit(1)
    )
    if candidate_id is None:
        return None
    now = datetime.now(UTC)
    claimed = session.execute(
        update(RepoAuditRun)
        .where(RepoAuditRun.id == candidate_id, RepoAuditRun.status == "queued")
        .values(status="running", started_at=now, error_message=None)
    )
    if not claimed.rowcount:
        session.rollback()
        return None
    session.commit()

    run_row = session.get(RepoAuditRun, candidate_id)
    if run_row is None:
        return None
    repo = session.get(Repo, run_row.repo_id)
    if repo is None:
        run_row.status = "failed"
        run_row.error_message = "Repository record no longer exists."
        run_row.completed_at = datetime.now(UTC)
        session.commit()
        return {"run_id": candidate_id, "status": "failed"}

    req_mode = str((run_row.metrics_json or {}).get("requested_scan_mode") or "auto")
    completed = run_repo_audit(
        session,
        settings,
        gh,
        repo,
        run_row.audit_kind,
        trigger_type=run_row.trigger_type,
        requested_by=run_row.requested_by,
        existing_run=run_row,
        force_llm=(run_row.trigger_type == "manual"),
        scan_mode=req_mode,
    )
    return {
        "run_id": completed.id,
        "repo": repo.full_name,
        "audit_kind": completed.audit_kind,
        "status": completed.status,
        "cost_usd": round(float(completed.cost_usd or 0.0), 4),
    }


def format_security_oncall_alert(
    settings: Settings,
    new_items: list[tuple[str, RepoAuditFinding]],
) -> str:
    """Build a concise Slack OnCall alert for newly discovered P0/P1 security findings.

    Strictly redacts titles, file paths, entry points, and exploit traces for `restricted`
    AppSec findings so unpatched vulnerability details are never leaked into Slack channels.
    """
    base_url = settings.public_url.rstrip("/")
    p0_count = sum(1 for _, f in new_items if f.severity == "P0")
    p1_count = sum(1 for _, f in new_items if f.severity == "P1")
    lines = [
        f":shield: *Bisect Security Alert* — {len(new_items)} new high-priority finding(s) "
        f"(`{p0_count}` P0, `{p1_count}` P1)",
    ]
    for repo_name, f in new_items[:10]:
        is_restricted = (
            getattr(f, "sensitivity", "standard") == "restricted"
            or f.category in APPSEC_CATEGORY_SET
        )
        if is_restricted:
            asvs_tag = f", ASVS `{f.asvs_id}`" if getattr(f, "asvs_id", None) else ""
            ver_tag = (
                f" · _{f.verification_status}_"
                if getattr(f, "verification_status", None)
                else ""
            )
            lines.append(
                f"• *[{f.severity}]* `{repo_name}` — Restricted AppSec finding (`{f.category}`{asvs_tag}){ver_tag} · _details hidden in Slack; admin view in Bisect_"
            )
            continue
        pkg_part = (
            f" `{f.package_name}` ({f.current_version or '?'} → {f.target_version or 'latest'})"
            if f.package_name
            else (f" `{f.path}`" if f.path else "")
        )
        reach_tag = f" · _{f.reachability}_" if f.reachability else ""
        lines.append(f"• *[{f.severity}]* `{repo_name}`:{pkg_part} — {f.title[:110]}{reach_tag}")
    if len(new_items) > 10:
        lines.append(f"_…and {len(new_items) - 10} more._")
    lines.append(
        f"<{base_url}/security|Open Bisect Security> · Pick up & test locally via MCP prompt `bisect_fix_security`."
    )
    return "\n".join(lines)


def format_weekly_oncall_digest(
    session: Session,
    settings: Settings,
    *,
    org_id: int | None = None,
    org_login: str | None = None,
) -> str | None:
    """Build a Monday weekly rollup of Security posture & CI/Test bloat for the OnCall channel."""
    base_url = settings.public_url.rstrip("/")
    sec_stmt = (
        select(Repo.full_name, RepoAuditFinding.severity, func.count(RepoAuditFinding.id))
        .join(Repo, Repo.id == RepoAuditFinding.repo_id)
        .where(
            RepoAuditFinding.audit_kind == AUDIT_KIND_SECURITY,
            RepoAuditFinding.status.in_(ACTIVE_FINDING_STATUSES),
        )
    )
    test_stmt = (
        select(Repo.full_name, RepoAuditFinding)
        .join(Repo, Repo.id == RepoAuditFinding.repo_id)
        .where(
            RepoAuditFinding.audit_kind == AUDIT_KIND_CI_TESTS,
            RepoAuditFinding.status.in_(ACTIVE_FINDING_STATUSES),
        )
    )
    if org_id is not None:
        sec_stmt = sec_stmt.where(Repo.org_id == org_id)
        test_stmt = test_stmt.where(Repo.org_id == org_id)

    sec_rows = session.execute(
        sec_stmt.group_by(Repo.full_name, RepoAuditFinding.severity)
    ).all()
    test_rows = session.execute(
        test_stmt.order_by(RepoAuditFinding.severity.asc(), RepoAuditFinding.id.desc()).limit(50)
    ).all()

    if not sec_rows and not test_rows:
        return None

    p0 = sum(int(c) for _, s, c in sec_rows if s == "P0")
    p1 = sum(int(c) for _, s, c in sec_rows if s == "P1")
    p2 = sum(int(c) for _, s, c in sec_rows if s == "P2")
    sec_repos = sorted({r for r, _, _ in sec_rows})

    prunable_tests = sum(
        int((f.remediation_json or {}).get("est_tests_removed") or 0) for _, f in test_rows
    )
    time_saved_s = sum(
        float((f.remediation_json or {}).get("est_time_saved_seconds") or 0.0) for _, f in test_rows
    )

    display_org = (org_login or "").strip()
    if not display_org and org_id is not None:
        from roe_bisect.models import Organization

        org_row = session.get(Organization, org_id)
        if org_row is not None:
            display_org = org_row.github_login
    header = (
        f":bar_chart: *Bisect Weekly Repo Health Digest ({display_org})*"
        if display_org
        else ":bar_chart: *Bisect Weekly Repo Health Digest*"
    )
    lines = [
        header,
        f"• *Security:* `{p0}` P0 · `{p1}` P1 · `{p2}` P2 open across {len(sec_repos)} repo(s) — <{base_url}/security|View Security>",
        f"• *CI/CD & Tests:* `{len(test_rows)}` open optimization(s) (~`{prunable_tests}` prunable/consolidatable tests, ~`{round(time_saved_s / 60.0, 1)}m` est. CI saved) — <{base_url}/ci-tests|View CI & Tests>",
    ]
    if test_rows:
        lines.append("*Top CI/Test Wins:*")
        for rname, f in test_rows[:4]:
            lines.append(f"  - `{rname}` ({f.action_type}, {f.risk_level} risk): {f.title[:100]}")
    lines.append("Run MCP prompts `bisect_fix_security` or `bisect_clean_tests` locally to remediate & test.")
    return "\n".join(lines)


def run_scheduled_audits(
    session: Session,
    settings: Settings,
    gh: GitHubClient,
    *,
    audit_kind: str,
    cadences: tuple[str, ...],
    send_alert: bool = True,
) -> list[dict[str, Any]]:
    """Run scheduled Security or CI/Test audits across all non-archived repos matching `cadences`."""
    col = (
        Repo.security_audit_cadence
        if audit_kind == AUDIT_KIND_SECURITY
        else Repo.test_audit_cadence
    )
    repos = session.scalars(
        select(Repo)
        .where(Repo.is_archived.is_(False), col.in_(cadences))
        .order_by(Repo.full_name.asc())
    ).all()

    results: list[dict[str, Any]] = []
    new_high_sec_by_org: dict[int | None, list[tuple[str, RepoAuditFinding]]] = {}
    for repo in repos:
        # Skip if already queued/running
        active = session.scalar(
            select(RepoAuditRun.id)
            .where(
                RepoAuditRun.repo_id == repo.id,
                RepoAuditRun.audit_kind == audit_kind,
                RepoAuditRun.status.in_(("queued", "running")),
            )
            .limit(1)
        )
        if active is not None:
            continue
        try:
            run = run_repo_audit(
                session,
                settings,
                gh,
                repo,
                audit_kind,
                trigger_type="scheduled",
                requested_by="scheduler",
            )
        except IntegrityError:
            session.rollback()
            logger.info("Skipping scheduled %s audit for %s (already active).", audit_kind, repo.full_name)
            continue
        except Exception as exc:
            session.rollback()
            logger.warning("Scheduled %s audit errored for %s: %s", audit_kind, repo.full_name, exc)
            results.append({"repo": repo.full_name, "audit_kind": audit_kind, "status": "failed"})
            continue
        results.append(
            {
                "repo": repo.full_name,
                "audit_kind": audit_kind,
                "run_id": run.id,
                "status": run.status,
                "cost_usd": round(float(run.cost_usd or 0.0), 4),
            }
        )
        if run.status == "completed":
            if audit_kind == AUDIT_KIND_SECURITY:
                newly_added = session.scalars(
                    select(RepoAuditFinding).where(
                        RepoAuditFinding.repo_id == repo.id,
                        RepoAuditFinding.audit_kind == AUDIT_KIND_SECURITY,
                        RepoAuditFinding.first_seen_run_id == run.id,
                        RepoAuditFinding.status == "open",
                        RepoAuditFinding.severity.in_(("P0", "P1")),
                    )
                ).all()
                if newly_added:
                    bucket = new_high_sec_by_org.setdefault(repo.org_id, [])
                    for f in newly_added:
                        bucket.append((repo.full_name, f))
            # Opt-in scheduled Auto-PR creation when repo.<kind>_autofix_mode == "auto"
            from roe_bisect.audits.autofix import maybe_enqueue_scheduled_autofix

            try:
                with session.begin_nested():
                    maybe_enqueue_scheduled_autofix(
                        session, settings, repo=repo, audit_kind=audit_kind
                    )
            except Exception as exc:
                logger.warning("Scheduled Auto-PR enqueue failed for %s: %s", repo.full_name, exc)

    if send_alert and audit_kind == AUDIT_KIND_SECURITY and new_high_sec_by_org:
        from roe_bisect.server.auth import is_multi_org_strict

        strict = is_multi_org_strict(session, settings)
        for oid, items in new_high_sec_by_org.items():
            if strict and oid is None:
                continue
            notif_settings = effective_notification_settings(
                session,
                settings,
                org_id=oid,
                allow_app_fallback=(not strict),
                allow_env_fallback=(not strict),
            )
            send_oncall_slack_message(
                notif_settings, format_security_oncall_alert(notif_settings, items)
            )

    return results
