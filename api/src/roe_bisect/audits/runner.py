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

from roe_bisect.audits import AUDIT_KIND_CI_TESTS, AUDIT_KIND_SECURITY, VALID_AUDIT_KINDS
from roe_bisect.audits.ci_test_scanner import run_deterministic_ci_test_scan
from roe_bisect.audits.llm_auditor import audit_ci_and_tests, triage_security_findings
from roe_bisect.audits.schemas import AuditCandidate
from roe_bisect.audits.security_scanner import run_deterministic_security_scan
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


def _as_utc(dt: datetime) -> datetime:
    return dt.replace(tzinfo=UTC) if dt.tzinfo is None else dt.astimezone(UTC)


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
    if repo_id is not None:
        claim_upd = claim_upd.where(RepoAuditFinding.repo_id == repo_id)
        snooze_upd = snooze_upd.where(RepoAuditFinding.repo_id == repo_id)
    if audit_kind is not None:
        claim_upd = claim_upd.where(RepoAuditFinding.audit_kind == audit_kind)
        snooze_upd = snooze_upd.where(RepoAuditFinding.audit_kind == audit_kind)

    expired_claims = int(
        session.execute(claim_upd.execution_options(synchronize_session="fetch")).rowcount or 0
    )
    woken_snoozes = int(
        session.execute(snooze_upd.execution_options(synchronize_session="fetch")).rowcount or 0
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
        existing = by_fp.get(cand.fingerprint)
        if existing is None:
            row = RepoAuditFinding(
                repo_id=repo.id,
                audit_kind=audit_kind,
                fingerprint=cand.fingerprint,
                category=cand.category,
                action_type=cand.action_type,
                severity=cand.severity,
                risk_level=cand.risk_level,
                reachability=cand.reachability,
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
            existing.severity = cand.severity
            existing.risk_level = cand.risk_level
            if cand.reachability is not None:
                existing.reachability = cand.reachability
            existing.summary = cand.summary
            existing.evidence_json = {**(existing.evidence_json or {}), **cand.evidence}
            existing.remediation_json = {**(existing.remediation_json or {}), **cand.remediation}
            if cand.bundle_key:
                existing.bundle_key = cand.bundle_key[:128]
        else:
            existing.evidence_json = {**cand.evidence, **(existing.evidence_json or {})}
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

    run_settings = effective_settings(session, settings, org_id=repo.org_id)
    owner, repo_short = (
        repo.full_name.split("/", 1) if "/" in repo.full_name else (settings.github_org, repo.name)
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

        # Check prior completed run for smart SHA delta skipping on CI/Test audits
        prior_completed = session.scalar(
            select(RepoAuditRun)
            .where(
                RepoAuditRun.repo_id == repo.id,
                RepoAuditRun.audit_kind == audit_kind,
                RepoAuditRun.status == "completed",
                RepoAuditRun.id != run.id,
            )
            .order_by(RepoAuditRun.completed_at.desc(), RepoAuditRun.id.desc())
            .limit(1)
        )
        existing_findings = session.scalars(
            select(RepoAuditFinding).where(
                RepoAuditFinding.repo_id == repo.id,
                RepoAuditFinding.audit_kind == audit_kind,
            )
        ).all()
        existing_triaged_fps = {
            f.fingerprint
            for f in existing_findings
            if (f.evidence_json or {}).get("llm_triaged") or f.status == "dismissed"
        }
        dismissed_titles = [f.title for f in existing_findings if f.status == "dismissed"]

        kb_reader = LocalKbReader(settings.kb_dir, repo.full_name) if settings.kb_dir.is_dir() else None

        def _execute_in_root(worktree_root: Path) -> tuple[list[AuditCandidate], dict[str, Any], str, float, str | None, dict[str, int]]:
            if audit_kind == AUDIT_KIND_SECURITY:
                bundle = run_deterministic_security_scan(
                    worktree_root,
                    owner=owner,
                    repo_name=repo_short,
                    gh=gh,
                    enable_semgrep=run_settings.enable_semgrep,
                    semgrep_bin=run_settings.semgrep_bin,
                    semgrep_configs=tuple(run_settings.semgrep_config_list),
                    query_external_apis=query_external_apis,
                )
                untriaged = (
                    {c.fingerprint for c in bundle.candidates}
                    if force_llm
                    else {c.fingerprint for c in bundle.candidates if c.fingerprint not in existing_triaged_fps}
                )
                if enable_llm and untriaged:
                    candidates, summary_md, usage, cost_usd, model_used = triage_security_findings(
                        run_settings,
                        repo_full_name=repo.full_name,
                        commit_sha=head_sha,
                        worktree_root=worktree_root,
                        bundle=bundle,
                        untriaged_fingerprints=untriaged,
                        dismissed_titles=dismissed_titles,
                        kb_reader=kb_reader,
                    )
                else:
                    candidates = bundle.candidates
                    summary_md = (
                        f"Security scan at `{head_sha[:7]}` inspected {bundle.dependencies_scanned} "
                        f"dependencies ({len(candidates)} active items; LLM skipped — no new untriaged deltas)."
                    )
                    usage_dict = {"prompt": 0, "cached": 0, "output": 0, "thinking": 0}
                    skipped_model = (
                        run_settings.review_model
                        if run_settings.backend == "agy"
                        else run_settings.resolve_fast_model()
                    )
                    return candidates, bundle.metrics, summary_md, 0.0, skipped_model, usage_dict
                usage_dict = {
                    "prompt": usage.prompt_tokens,
                    "cached": usage.cached_tokens,
                    "output": usage.output_tokens,
                    "thinking": usage.thinking_tokens,
                }
                return candidates, bundle.metrics, summary_md, cost_usd, model_used, usage_dict

            # CI/CD & Tests audit
            ci_bundle = run_deterministic_ci_test_scan(
                worktree_root,
                owner=owner,
                repo_name=repo_short,
                gh=gh,
            )
            same_sha = prior_completed is not None and prior_completed.commit_sha == head_sha
            if enable_llm and (force_llm or not same_sha):
                candidates, summary_md, usage, cost_usd, model_used = audit_ci_and_tests(
                    run_settings,
                    repo_full_name=repo.full_name,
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
                return candidates, ci_bundle.metrics, summary_md, cost_usd, model_used, usage_dict

            # Same SHA as previous completed run — reuse deterministic metrics & skip LLM spend!
            summary_md = (
                f"CI/Test scan at `{head_sha[:7]}` analyzed {ci_bundle.metrics.get('test_files', 0)} test files "
                f"({ci_bundle.metrics.get('test_cases', 0)} tests, ratio {ci_bundle.metrics.get('test_to_code_ratio', 0)}x)."
            )
            if same_sha:
                # Preserve still-active LLM recommendations from the identical commit SHA so we don't auto-resolve them.
                preserved = list(ci_bundle.candidates)
                for prev in existing_findings:
                    if prev.source == "llm_audit" and prev.status in ACTIVE_FINDING_STATUSES:
                        preserved.append(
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
                        )
                return preserved, ci_bundle.metrics, summary_md, 0.0, run_settings.review_model, {
                    "prompt": 0,
                    "cached": 0,
                    "output": 0,
                    "thinking": 0,
                }
            if not enable_llm:
                ci_bundle.metrics.setdefault("incomplete_sources", [])
                if "llm_audit" not in ci_bundle.metrics["incomplete_sources"]:
                    ci_bundle.metrics["incomplete_sources"].append("llm_audit")
            return ci_bundle.candidates, ci_bundle.metrics, summary_md, 0.0, run_settings.review_model, {
                "prompt": 0,
                "cached": 0,
                "output": 0,
                "thinking": 0,
            }

        if local_repo is not None and local_repo.is_dir():
            candidates, scan_metrics, summary_md, cost_usd, model_used, usage_dict = _execute_in_root(
                local_repo
            )
        else:
            mirrors = MirrorManager(
                settings.mirrors_dir,
                settings.worktrees_dir,
                github_token=gh.token if gh else None,
            )
            with mirrors.checkout_worktree(
                repo.full_name, base_sha=head_sha, head_sha=head_sha
            ) as sandbox:
                candidates, scan_metrics, summary_md, cost_usd, model_used, usage_dict = _execute_in_root(
                    sandbox.root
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

        merged_metrics = {
            **scan_metrics,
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
        logger.exception("Audit %s failed for %s", audit_kind, repo.full_name)
        run_id = run.id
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
    row = RepoAuditRun(
        repo_id=repo.id,
        audit_kind=audit_kind,
        trigger_type=trigger_type,
        requested_by=requested_by[:128],
        status="queued",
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
    """Build a concise Slack OnCall alert for newly discovered P0/P1 security findings."""
    base_url = settings.public_url.rstrip("/")
    p0_count = sum(1 for _, f in new_items if f.severity == "P0")
    p1_count = sum(1 for _, f in new_items if f.severity == "P1")
    lines = [
        f":shield: *Bisect Security Alert* — {len(new_items)} new high-priority finding(s) "
        f"(`{p0_count}` P0, `{p1_count}` P1)",
    ]
    for repo_name, f in new_items[:10]:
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


def format_weekly_oncall_digest(session: Session, settings: Settings) -> str | None:
    """Build a Monday weekly rollup of Security posture & CI/Test bloat for the OnCall channel."""
    base_url = settings.public_url.rstrip("/")
    sec_rows = session.execute(
        select(Repo.full_name, RepoAuditFinding.severity, func.count(RepoAuditFinding.id))
        .join(Repo, Repo.id == RepoAuditFinding.repo_id)
        .where(
            RepoAuditFinding.audit_kind == AUDIT_KIND_SECURITY,
            RepoAuditFinding.status.in_(ACTIVE_FINDING_STATUSES),
        )
        .group_by(Repo.full_name, RepoAuditFinding.severity)
    ).all()

    test_rows = session.execute(
        select(Repo.full_name, RepoAuditFinding)
        .join(Repo, Repo.id == RepoAuditFinding.repo_id)
        .where(
            RepoAuditFinding.audit_kind == AUDIT_KIND_CI_TESTS,
            RepoAuditFinding.status.in_(ACTIVE_FINDING_STATUSES),
        )
        .order_by(RepoAuditFinding.severity.asc(), RepoAuditFinding.id.desc())
        .limit(50)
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

    lines = [
        ":bar_chart: *Bisect Weekly Repo Health Digest*",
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
    new_high_sec: list[tuple[str, RepoAuditFinding]] = []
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
                for f in newly_added:
                    new_high_sec.append((repo.full_name, f))
            # Opt-in scheduled Auto-PR creation when repo.<kind>_autofix_mode == "auto"
            from roe_bisect.audits.autofix import maybe_enqueue_scheduled_autofix

            try:
                with session.begin_nested():
                    maybe_enqueue_scheduled_autofix(
                        session, settings, repo=repo, audit_kind=audit_kind
                    )
            except Exception as exc:
                logger.warning("Scheduled Auto-PR enqueue failed for %s: %s", repo.full_name, exc)

    if send_alert and audit_kind == AUDIT_KIND_SECURITY and new_high_sec:
        notif_settings = effective_notification_settings(session, settings)
        send_oncall_slack_message(
            notif_settings, format_security_oncall_alert(notif_settings, new_high_sec)
        )

    return results
