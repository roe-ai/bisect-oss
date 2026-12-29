"""Postgres-backed PR review worker daemon with incremental publishing and guarded 5/5 auto-merge."""
from __future__ import annotations

import asyncio
import contextvars
import json
import logging
import os
import signal
import threading
import time
from collections.abc import Callable, Mapping, Sequence
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from typing import Any

import httpx
from sqlalchemy import and_, func, or_, select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session, sessionmaker

from roe_bisect.audits.autofix import claim_next_autofix_job, process_autofix_job
from roe_bisect.backend_settings import effective_settings
from roe_bisect.backfill.greptile import (
    classify_reply_disposition,
    derive_finding_status,
    make_finding_fingerprint,
)
from roe_bisect.billing_service import check_org_saas_entitlement
from roe_bisect.clusters_service import load_cluster_sibling_kb_context
from roe_bisect.config import Settings, check_trigger_authorized, infer_provider_for_model
from roe_bisect.db import get_session_factory
from roe_bisect.github_app import (
    create_github_client,
    has_configured_github_app,
    resolve_org_installation_id,
)
from roe_bisect.github_client import GitHubClient, is_bot_login, parse_gh_datetime
from roe_bisect.github_gate import CHECK_RUN_NAME
from roe_bisect.kb.db_reader import load_kb_reader
from roe_bisect.linear_integration import (
    extract_linear_identifiers,
    fetch_linear_issues,
    format_linear_issues_block,
    resolve_linear_config,
)
from roe_bisect.llm.client import LlmClient
from roe_bisect.llm.metering import metering_session_scope, sum_usage_usd
from roe_bisect.models import (
    AutoMergeEvent,
    BotFinding,
    BotReviewRun,
    CiFailureAnalysis,
    CommitPushProvenance,
    FindingReply,
    GitHubTeam,
    GitHubUser,
    LocalPrereview,
    McpToken,
    Organization,
    OrgMembership,
    Repo,
    RepoAuditFinding,
    ReviewJob,
    Rule,
    TeamMembership,
)
from roe_bisect.r2_storage import (
    build_offloaded_trace_stub,
    is_r2_configured,
    offload_trace_json,
    publish_coordinator_event,
)
from roe_bisect.repo_settings import (
    is_repo_strict_5_gated,
    record_audit_log,
    sanitize_routing_rules,
    sanitize_summary_settings,
)

try:
    from roe_bisect.reviewer.agy_cli import (
        AgyLocationUnsupportedError,
        is_agy_location_unsupported_error,
        record_agy_egress_recycle,
    )
except ImportError:

    class AgyLocationUnsupportedError(RuntimeError):  # type: ignore[no-redef]
        pass

    def is_agy_location_unsupported_error(_detail: str | None) -> bool:  # type: ignore[misc]
        return False

    def record_agy_egress_recycle(_reason: str = "location_unsupported") -> None:  # type: ignore[misc]
        return None


try:
    from roe_bisect.reviewer.agy_quota import (
        attribute_cli_run_quota,
        format_cli_quota_pct,
        is_cli_plan_run,
        refresh_settled_window_calibration,
    )
except ImportError:

    def attribute_cli_run_quota(*_args: Any, **_kwargs: Any) -> dict[str, Any] | None:  # type: ignore[misc]
        return None

    def format_cli_quota_pct(*_args: Any, **_kwargs: Any) -> str:  # type: ignore[misc]
        return ""

    def is_cli_plan_run(*_args: Any, **_kwargs: Any) -> bool:  # type: ignore[misc]
        return False

    def refresh_settled_window_calibration(*_args: Any, **_kwargs: Any) -> None:  # type: ignore[misc]
        return None
from roe_bisect.reviewer.auto_merge import (
    BISECT_AUTOFIX_LABEL,
    AutoMergeInput,
    _path_matches,
    detect_prompt_injection,
    dismiss_stale_bisect_approvals,
    evaluate_auto_merge,
    extract_allowed_merge_methods,
    get_bisect_bot_logins,
    resolve_merge_method,
)
from roe_bisect.reviewer.factory import create_reviewer
from roe_bisect.reviewer.formatter import (
    SUMMARY_MARKER,
    McpPrereviewTipMode,
    merge_pr_description_summary,
    normalize_https_url,
    render_followup_comment,
    render_inline_comment,
    render_summary_comment,
    sanitize_pr_mermaid_diagram,
)
from roe_bisect.reviewer.pr_remediation import (
    correlate_known_flakes,
    diagnose_ci_failure,
    evaluate_final_local_checks,
    extract_error_excerpt,
    render_ci_forensics_comment,
    run_pr_fix_agent,
    stage_and_commit_pr_fix,
)
from roe_bisect.reviewer.reconciler import RECONCILE_TRIGGER_TYPE, reconcile_merged_pr
from roe_bisect.reviewer.reviewer_routing import suggest_human_reviewers
from roe_bisect.reviewer.runtime_verify import (
    PREVIEW_SMOKE_MARKER,
    format_runtime_verification_block,
    render_preview_smoke_comment,
    run_preview_smoke_check,
    run_worktree_verification,
)
from roe_bisect.reviewer.schemas import (
    ABLATION_PRESETS,
    CandidateFinding,
    PriorThread,
    ReviewResult,
    StackedPullRequest,
)
from roe_bisect.reviewer.stacked import (
    _git_sibling_diff,
    _load_candidate_nodes_from_db,
    _rest_sibling_diff,
    _walk_branch_stack,
    extract_referenced_pr_numbers,
)
from roe_bisect.reviewer.thread_reply import (
    generate_thread_reply,
    render_thread_reply_comment,
)
from roe_bisect.reviewer.worktree import MirrorManager
from roe_bisect.rules_service import (
    derive_rule_title,
    format_rule_for_prompt,
    load_github_rule_creation_policy,
    load_matching_rules,
    normalize_file_globs,
    resolve_rule_id_from_ref,
    rule_matches_files,
)
from roe_bisect.server.auth import is_multi_org_strict
from roe_bisect.server.webhooks import (
    NON_REVIEW_TRIGGER_TYPES,
    should_overwrite_finding_status,
    upsert_pr_from_rest,
)

logger = logging.getLogger(__name__)

AUTHORIZED_ASSOCIATIONS = frozenset({"OWNER", "MEMBER", "COLLABORATOR"})
ORG_MEMBER_ASSOCIATIONS = frozenset({"OWNER", "MEMBER"})
MCP_TIP_THINKING_LEVELS = frozenset({"medium", "high", "xhigh"})

GitHubFactory = Callable[[], GitHubClient]
MirrorFactory = Callable[[str], MirrorManager]
ReviewerFactory = Callable[[Settings], Any]


def post_slack_notice(webhook_url: str | None, text: str) -> None:
    if not webhook_url:
        return
    try:
        httpx.post(webhook_url, json={"text": text}, timeout=10.0)
    except Exception as exc:
        logger.warning("Failed posting Slack notification: %s", exc)


def reclaim_stale_job_ids(
    session: Session,
    *,
    stale_lock_minutes: int,
    max_attempts: int | None = None,
    org_id: int | None = None,
    limit: int | None = None,
    max_runtime_minutes: int | None = None,
) -> tuple[list[int], int]:
    """Reclaim stale-locked running ReviewJobs, returning `(requeued_job_ids, total_reclaimed)`.

    Jobs below `max_attempts` transition back to `queued` and their IDs are returned in
    `requeued_job_ids` so push-based dispatchers (e.g. SaaS Cloudflare Queues) can re-dispatch them.
    Jobs at or above `max_attempts` transition to `failed` and are counted in `total_reclaimed`
    only (never returned in `requeued_job_ids`). When `max_runtime_minutes` is provided, jobs
    running past that absolute ceiling from `locked_at` are also reclaimed even if heartbeats
    kept firing (livelock defense).
    """
    effective_max_attempts = 3 if max_attempts is None else max(1, int(max_attempts))
    now = datetime.now(UTC)
    safe_stale_minutes = max(1, int(stale_lock_minutes))
    cutoff = now - timedelta(minutes=safe_stale_minutes)
    stale_clause: Any = func.coalesce(ReviewJob.heartbeat_at, ReviewJob.locked_at) < cutoff
    max_runtime_cutoff: datetime | None = None
    if max_runtime_minutes is not None:
        effective_max_runtime = max(safe_stale_minutes, int(max_runtime_minutes))
        max_runtime_cutoff = now - timedelta(minutes=effective_max_runtime)
        stale_clause = or_(stale_clause, ReviewJob.locked_at < max_runtime_cutoff)
    stmt = select(ReviewJob).where(
        ReviewJob.status == "running",
        ReviewJob.locked_at.is_not(None),
        stale_clause,
    )
    if org_id is not None:
        org_repo_ids = select(Repo.id).where(Repo.org_id == org_id)
        stmt = stmt.where(ReviewJob.repo_id.in_(org_repo_ids))
    stmt = stmt.order_by(ReviewJob.locked_at.asc(), ReviewJob.id.asc())
    if limit is not None:
        stmt = stmt.limit(max(1, int(limit)))
    if session.bind is not None and session.bind.dialect.name == "postgresql":
        stmt = stmt.with_for_update(skip_locked=True)
    stale = session.scalars(stmt).all()
    requeued_ids: list[int] = []
    for job in stale:
        exceeded_max_runtime = False
        if max_runtime_cutoff is not None and job.locked_at is not None:
            locked_utc = (
                job.locked_at
                if job.locked_at.tzinfo is not None
                else job.locked_at.replace(tzinfo=UTC)
            )
            hb_ts = job.heartbeat_at or job.locked_at
            hb_utc = hb_ts if hb_ts.tzinfo is not None else hb_ts.replace(tzinfo=UTC)
            exceeded_max_runtime = locked_utc < max_runtime_cutoff and hb_utc >= cutoff
        if (job.attempts or 0) >= effective_max_attempts:
            job.status = "failed"
            job.completed_at = now
            job.heartbeat_at = None
            job.next_attempt_at = None
            job.error_message = (
                "Worker job exceeded maximum runtime after reaching max attempts."
                if exceeded_max_runtime
                else "Worker lock expired after reaching max attempts."
            )
        else:
            job.status = "queued"
            job.locked_at = None
            job.heartbeat_at = None
            job.next_attempt_at = None
            job.error_message = (
                "Re-queued after exceeding maximum job runtime."
                if exceeded_max_runtime
                else "Re-queued after stale worker lock expired."
            )
            requeued_ids.append(int(job.id))
    if stale:
        session.flush()
    return requeued_ids, len(stale)


def reclaim_stale_jobs(
    session: Session,
    *,
    stale_lock_minutes: int,
    max_attempts: int,
    org_id: int | None = None,
    max_runtime_minutes: int | None = None,
) -> int:
    _, total_reclaimed = reclaim_stale_job_ids(
        session,
        stale_lock_minutes=stale_lock_minutes,
        max_attempts=max_attempts,
        org_id=org_id,
        max_runtime_minutes=max_runtime_minutes,
    )
    return total_reclaimed


DEFAULT_API_WORKER_CONCURRENCY = 16
DEFAULT_RECLAIM_INTERVAL_SECONDS = 60.0
DEFAULT_BATCH_HEARTBEAT_INTERVAL_SECONDS = 30.0


def resolve_worker_concurrency(
    settings: Settings, explicit: int | None = None
) -> int:
    """Resolve worker concurrency (`1` default for `agy`, `16` default for API mode, env override)."""
    if explicit is not None:
        return max(1, int(explicit))
    env_raw = os.environ.get("BISECT_WORKER_CONCURRENCY", "").strip()
    if env_raw:
        try:
            parsed = int(env_raw)
            if parsed >= 1:
                return parsed
        except ValueError:
            pass
    if settings.backend == "agy":
        return 1
    attr_val = getattr(settings, "worker_concurrency", None)
    if isinstance(attr_val, int) and not isinstance(attr_val, bool) and attr_val >= 1:
        return attr_val
    return DEFAULT_API_WORKER_CONCURRENCY


def claim_next_jobs(
    session: Session,
    *,
    limit: int = 1,
    reclaim_stale: bool = False,
    stale_lock_minutes: int = 20,
    max_attempts: int = 3,
) -> list[ReviewJob]:
    """Atomically batch-claim up to `limit` queued jobs (`FOR UPDATE SKIP LOCKED` on Postgres).

    Stale-lock reclamation is off by default so high-frequency polls never scan `status='running'`
    rows; the async worker supervisor runs `reclaim_stale_jobs()` on a separate 60s periodic task.
    """
    batch_limit = max(1, int(limit))
    if reclaim_stale:
        reclaim_stale_jobs(
            session, stale_lock_minutes=stale_lock_minutes, max_attempts=max_attempts
        )
    now = datetime.now(UTC)
    stmt = (
        select(ReviewJob)
        .where(
            ReviewJob.status == "queued",
            or_(ReviewJob.next_attempt_at.is_(None), ReviewJob.next_attempt_at <= now),
        )
        .order_by(ReviewJob.created_at.asc(), ReviewJob.id.asc())
        .limit(batch_limit)
    )
    if session.bind is not None and session.bind.dialect.name == "postgresql":
        stmt = stmt.with_for_update(skip_locked=True)
    jobs = list(session.scalars(stmt).all())
    if not jobs:
        return []
    for job in jobs:
        job.status = "running"
        job.locked_at = now
        job.heartbeat_at = now
        job.next_attempt_at = None
        job.attempts = (job.attempts or 0) + 1
    session.flush()
    return jobs


def claim_next_job(
    session: Session,
    *,
    stale_lock_minutes: int = 20,
    max_attempts: int = 3,
    reclaim_stale: bool = True,
) -> ReviewJob | None:
    """Atomically claim the oldest queued job (`FOR UPDATE SKIP LOCKED` on Postgres)."""
    jobs = claim_next_jobs(
        session,
        limit=1,
        reclaim_stale=reclaim_stale,
        stale_lock_minutes=stale_lock_minutes,
        max_attempts=max_attempts,
    )
    return jobs[0] if jobs else None


def refresh_running_job_heartbeats(
    session: Session,
    job_ids_or_attempts: Sequence[int] | Mapping[int, int],
) -> int:
    """Refresh `ReviewJob.heartbeat_at` for all active in-flight jobs in ONE batched SQL UPDATE."""
    if not job_ids_or_attempts:
        return 0
    now = datetime.now(UTC)
    if isinstance(job_ids_or_attempts, Mapping):
        pairs = [(int(jid), int(att)) for jid, att in job_ids_or_attempts.items()]
        if not pairs:
            return 0
        ids = [jid for jid, _ in pairs]
        fence = or_(*(and_(ReviewJob.id == jid, ReviewJob.attempts == att) for jid, att in pairs))
        stmt = (
            update(ReviewJob)
            .where(ReviewJob.id.in_(ids), ReviewJob.status == "running", fence)
            .values(heartbeat_at=now)
        )
    else:
        ids = list(dict.fromkeys(int(jid) for jid in job_ids_or_attempts))
        if not ids:
            return 0
        stmt = (
            update(ReviewJob)
            .where(ReviewJob.id.in_(ids), ReviewJob.status == "running")
            .values(heartbeat_at=now)
        )
    res = session.execute(stmt)
    return int(res.rowcount or 0)


def _open_worker_github_client(
    session_factory: sessionmaker[Session],
    settings: Settings,
    *,
    org_id: int | None = None,
    installation_id: int | None = None,
    repositories: Sequence[str] | None = None,
    gh_factory: GitHubFactory | None = None,
) -> GitHubClient:
    """Create a GitHub client for a worker job using per-org `installation_id` and single-repo scope."""
    if gh_factory is not None:
        return gh_factory()
    repo_kwargs: dict[str, Any] = {"repositories": list(repositories)} if repositories else {}
    with session_factory() as db:
        inst_id = (
            installation_id
            if installation_id is not None
            else resolve_org_installation_id(db, org_id=org_id, settings=settings)
        )
        if inst_id is not None or (
            not settings.has_github_app
            and not settings.github_token
            and has_configured_github_app(settings, db=db)
        ):
            try:
                return create_github_client(
                    settings, installation_id=inst_id, db=db, **repo_kwargs
                )
            except TypeError:
                if repo_kwargs:
                    return create_github_client(settings, installation_id=inst_id, db=db)
                raise
    try:
        return create_github_client(settings, **repo_kwargs)
    except TypeError:
        if repo_kwargs:
            return create_github_client(settings)
        raise


def _sum_billed_api_review_spend(
    session: Session, since: datetime, *, org_id: int | None = None
) -> float:
    """Sum billed API PR review spend since `since`, excluding Antigravity CLI plan runs."""
    non_agy_stmt = select(func.coalesce(func.sum(BotReviewRun.cost_usd), 0.0)).where(
        BotReviewRun.source == "bisect",
        BotReviewRun.backend != "agy",
        BotReviewRun.started_at >= since,
    )
    agy_stmt = select(
        BotReviewRun.cost_usd, BotReviewRun.backend, BotReviewRun.billing_mode
    ).where(
        BotReviewRun.source == "bisect",
        BotReviewRun.backend == "agy",
        BotReviewRun.started_at >= since,
    )
    if org_id is not None:
        non_agy_stmt = non_agy_stmt.join(Repo, Repo.id == BotReviewRun.repo_id).where(
            Repo.org_id == org_id
        )
        agy_stmt = agy_stmt.join(Repo, Repo.id == BotReviewRun.repo_id).where(
            Repo.org_id == org_id
        )
    non_agy = float(session.scalar(non_agy_stmt) or 0.0)
    agy_rows = session.execute(agy_stmt).all()
    agy_billed = sum(
        float(cost or 0.0)
        for cost, backend, billing_mode in agy_rows
        if not is_cli_plan_run(backend, billing_mode=billing_mode)
    )
    return non_agy + agy_billed


def _sum_ledger_api_spend(
    session: Session, since: datetime, *, org_id: int | None = None
) -> float:
    """Return total metered LLM spend recorded in `llm_usage_events` since `since`."""
    try:
        return sum_usage_usd(session, since, org_id=org_id)
    except Exception as exc:
        logger.debug("Falling back to BotReviewRun spend; llm_usage_events query failed: %s", exc)
        return 0.0


def check_org_spend_budget(
    session: Session, settings: Settings, *, org_id: int | None = None
) -> tuple[bool, str | None]:
    now = datetime.now(UTC)
    day_start = now.replace(hour=0, minute=0, second=0, microsecond=0)
    month_start = day_start.replace(day=1)

    daily_cap = settings.daily_budget_usd
    monthly_cap = settings.monthly_budget_usd
    if org_id is not None:
        org = session.get(Organization, org_id)
        if org is not None:
            if org.daily_spend_cap_usd is not None:
                daily_cap = float(org.daily_spend_cap_usd)
            if org.monthly_spend_cap_usd is not None:
                monthly_cap = float(org.monthly_spend_cap_usd)

    if daily_cap > 0:
        day_spend = max(
            _sum_billed_api_review_spend(session, day_start, org_id=org_id),
            _sum_ledger_api_spend(session, day_start, org_id=org_id),
        )
        if day_spend >= daily_cap:
            return (
                False,
                f"Daily budget cap reached (${day_spend:.2f} / ${daily_cap:.2f}).",
            )
    if monthly_cap > 0:
        month_spend = max(
            _sum_billed_api_review_spend(session, month_start, org_id=org_id),
            _sum_ledger_api_spend(session, month_start, org_id=org_id),
        )
        if month_spend >= monthly_cap:
            return (
                False,
                f"Monthly budget cap reached (${month_spend:.2f} / ${monthly_cap:.2f}).",
            )
    return True, None


def _make_review_job_heartbeat(
    session_factory: sessionmaker[Session],
    job_id: int,
    *,
    expected_attempts: int | None = None,
    min_interval_seconds: float = 30.0,
) -> Callable[[str], None]:
    """Return a thread-safe, attempt-fenced progress callback refreshing `ReviewJob.heartbeat_at`."""
    lock = threading.Lock()
    last_touch_mono = 0.0

    def _heartbeat(_phase: str) -> None:
        nonlocal last_touch_mono
        now_mono = time.monotonic()
        with lock:
            if last_touch_mono > 0.0 and (now_mono - last_touch_mono) < min_interval_seconds:
                return
            last_touch_mono = now_mono
        try:
            with session_factory() as hb_session:
                row = hb_session.get(ReviewJob, job_id)
                if (
                    row is not None
                    and row.status == "running"
                    and (expected_attempts is None or int(row.attempts or 0) == expected_attempts)
                ):
                    row.heartbeat_at = datetime.now(UTC)
                    hb_session.commit()
        except Exception as exc:
            logger.debug("Review job %d lock heartbeat failed: %s", job_id, exc)

    return _heartbeat


def _has_newer_job(session: Session, job: ReviewJob) -> bool:
    if job.trigger_type in NON_REVIEW_TRIGGER_TYPES:
        return False
    newer = session.scalar(
        select(ReviewJob.id)
        .where(
            ReviewJob.repo_id == job.repo_id,
            ReviewJob.pr_number == job.pr_number,
            ReviewJob.shadow_mode.is_(job.shadow_mode),
            ReviewJob.trigger_type.notin_(tuple(NON_REVIEW_TRIGGER_TYPES)),
            ReviewJob.id > job.id,
            ReviewJob.status.in_(("queued", "running", "completed")),
        )
        .limit(1)
    )
    return newer is not None


def reconcile_prior_threads(
    session: Session,
    gh: GitHubClient,
    repo: Repo,
    pr_number: int,
    *,
    pr_merged: bool = False,
    prefetched_threads: list[dict[str, Any]] | None = None,
) -> tuple[list[PriorThread], int]:
    """Sync live GitHub resolution & reply states for prior `bisect` findings on a PR."""
    findings = session.scalars(
        select(BotFinding)
        .where(
            BotFinding.repo_id == repo.id,
            BotFinding.pr_number == pr_number,
            BotFinding.source == "bisect",
        )
        .order_by(BotFinding.id.asc())
    ).all()
    if not findings:
        return [], 0

    owner, name = repo.full_name.split("/", 1)
    thread_by_comment_id: dict[int, dict[str, Any]] = {}
    if prefetched_threads is not None:
        threads = prefetched_threads
    else:
        try:
            threads = gh.list_pr_review_threads(owner, name, pr_number)
        except Exception as exc:
            logger.warning(
                "Failed fetching review threads for %s#%d: %s", repo.full_name, pr_number, exc
            )
            threads = []

    for thread in threads:
        nodes = (thread.get("comments") or {}).get("nodes") or []
        for node in nodes:
            db_id = node.get("databaseId")
            if db_id is not None:
                thread_by_comment_id[int(db_id)] = thread

    prior_threads: list[PriorThread] = []
    unresolved_count = 0
    for finding in findings:
        thread = (
            thread_by_comment_id.get(int(finding.github_comment_id))
            if finding.github_comment_id is not None
            else None
        )
        is_outdated = False
        if thread is not None:
            if thread.get("id"):
                finding.github_thread_id = str(thread["id"])
            finding.thread_resolved = bool(thread.get("isResolved", False))
            is_outdated = bool(thread.get("isOutdated", False))
            nodes = (thread.get("comments") or {}).get("nodes") or []
            for node in nodes:
                cid = node.get("databaseId")
                if cid is None or (
                    finding.github_comment_id is not None and int(cid) == int(finding.github_comment_id)
                ):
                    continue
                existing_reply = session.scalar(
                    select(FindingReply).where(FindingReply.github_comment_id == int(cid))
                )
                if existing_reply is not None:
                    continue
                author = node.get("author") or {}
                login = str(author.get("login") or "ghost")
                bot_flag = is_bot_login(login, author.get("__typename"))
                body = str(node.get("body") or "")
                session.add(
                    FindingReply(
                        github_comment_id=int(cid),
                        finding_id=finding.id,
                        author_login=login,
                        author_is_bot=bot_flag,
                        body=body,
                        disposition="other" if bot_flag else classify_reply_disposition(body),
                        created_at_github=parse_gh_datetime(node.get("createdAt")) or datetime.now(UTC),
                    )
                )
            session.flush()
            human_replies = session.scalars(
                select(FindingReply).where(
                    FindingReply.finding_id == finding.id, FindingReply.author_is_bot.is_(False)
                )
            ).all()
            status, reason = derive_finding_status(
                reply_dispositions=[r.disposition for r in human_replies],
                thread_resolved=finding.thread_resolved,
                is_outdated=is_outdated,
                upvotes=finding.upvotes,
                downvotes=finding.downvotes,
                pr_merged=pr_merged,
            )
            if should_overwrite_finding_status(finding.status, finding.status_reason, status):
                finding.status = status
                finding.status_reason = reason

        if finding.github_comment_id is not None and not finding.thread_resolved and finding.status == "open":
            unresolved_count += 1

        replies_for_prompt = [
            {"author": r.author_login, "disposition": r.disposition, "body": r.body[:1000]}
            for r in session.scalars(
                select(FindingReply)
                .where(FindingReply.finding_id == finding.id)
                .order_by(FindingReply.created_at_github.asc())
            ).all()
        ]
        sev = finding.severity if finding.severity in ("P0", "P1", "P2") else "P2"
        prior_threads.append(
            PriorThread(
                path=finding.path,
                line=finding.start_line,
                severity=sev,  # type: ignore[arg-type]
                title=finding.title,
                body=finding.body[:1200],
                is_resolved=finding.thread_resolved or finding.status != "open",
                replies=replies_for_prompt[-6:],
            )
        )

    return prior_threads[-40:], unresolved_count


def _load_active_rules(
    session: Session,
    repo_id: int,
    *,
    changed_files: list[str] | None = None,
    org_id: int | None = None,
    settings: Settings | None = None,
) -> list[str]:
    rows = load_matching_rules(
        session, repo_id, changed_files=changed_files, org_id=org_id, settings=settings
    )
    return [format_rule_for_prompt(r) for r in rows]


def _resolve_repo_org_context(
    session: Session, repo: Repo, settings: Settings
) -> tuple[str, str]:
    """Resolve `(org_login, account_type)` for `repo`, preferring its `Organization` row."""
    org: Organization | None = None
    if repo.org_id is not None:
        org = session.get(Organization, repo.org_id)
    owner = (
        repo.full_name.split("/", 1)[0].strip()
        if repo.full_name and "/" in repo.full_name
        else ""
    )
    if org is None and owner:
        org = session.scalar(
            select(Organization).where(func.lower(Organization.github_login) == owner.lower())
        )
    if org is not None:
        acct_type = (
            "User"
            if str(org.account_type or "").strip().lower() == "user"
            else "Organization"
        )
        return org.github_login, acct_type
    if owner:
        return owner, "Organization"
    return settings.github_org, "Organization"


def _is_login_repo_org_member(
    gh: GitHubClient,
    org_login: str,
    login: str,
    *,
    account_type: str = "Organization",
) -> bool:
    """Return True if `login` belongs to `org_login` (or owns the personal `User` account)."""
    clean_org = (org_login or "").strip()
    clean_login = (login or "").strip()
    if not clean_org or not clean_login:
        return False
    if str(account_type or "").strip().lower() == "user":
        return clean_login.lower() == clean_org.lower()
    try:
        return bool(gh.is_org_member(clean_org, clean_login))
    except Exception:
        return False


def _is_github_login_org_admin(
    session: Session,
    settings: Settings,
    login: str,
    *,
    org_id: int | None = None,
    org_login: str | None = None,
    account_type: str = "Organization",
) -> bool:
    norm = login.strip().lower()
    if not norm:
        return False
    if str(account_type or "").strip().lower() == "user" and org_login:
        return norm == org_login.strip().lower()
    user_row = session.scalar(select(GitHubUser).where(func.lower(GitHubUser.login) == norm))
    if user_row is None:
        return False
    if org_id is not None:
        mem_role = session.scalar(
            select(OrgMembership.role).where(
                OrgMembership.org_id == org_id,
                OrgMembership.user_id == user_row.id,
            )
        )
        if (mem_role or "").strip().lower() == "admin":
            return True
        org_has_memberships = (
            session.scalar(
                select(OrgMembership.id).where(OrgMembership.org_id == org_id).limit(1)
            )
            is not None
        )
        user_has_any_membership = (
            session.scalar(
                select(OrgMembership.id).where(OrgMembership.user_id == user_row.id).limit(1)
            )
            is not None
        )
        multi_org_db = (session.scalar(select(func.count(Organization.id))) or 0) > 1
        if (
            settings.deployment_mode != "saas"
            and not multi_org_db
            and not org_has_memberships
            and not user_has_any_membership
            and (user_row.org_role or "").strip().lower() == "admin"
        ):
            return True
    else:
        if (
            settings.deployment_mode != "saas"
            and (user_row.org_role or "").strip().lower() == "admin"
        ):
            return True
    from roe_bisect.server.auth import effective_admin_teams_for_org

    admin_teams = effective_admin_teams_for_org(session, settings, org_id=org_id)
    if admin_teams:
        team_stmt = (
            select(TeamMembership.id)
            .join(GitHubTeam, GitHubTeam.id == TeamMembership.team_id)
            .where(
                TeamMembership.user_id == user_row.id,
                func.lower(GitHubTeam.slug).in_(tuple(admin_teams)),
            )
        )
        if org_id is not None:
            team_stmt = team_stmt.where(GitHubTeam.org_id == org_id)
        match = session.scalar(team_stmt.limit(1))
        if match is not None:
            return True
    return False


def _post_command_reply(
    gh: GitHubClient,
    owner: str,
    name: str,
    pr_number: int,
    *,
    body: str,
    comment_kind: str | None,
    parent_comment_id: int | None,
) -> dict[str, Any] | None:
    if (
        comment_kind == "review"
        and parent_comment_id is not None
        and hasattr(gh, "reply_to_pull_request_review_comment")
    ):
        try:
            return gh.reply_to_pull_request_review_comment(
                owner, name, pr_number, parent_comment_id, body
            )
        except Exception as exc:
            logger.warning(
                "Inline thread reply failed on %s/%s#%d (comment %s); falling back to PR comment: %s",
                owner,
                name,
                pr_number,
                parent_comment_id,
                exc,
            )
    try:
        return gh.create_issue_comment(owner, name, pr_number, body)
    except Exception as exc:
        logger.warning(
            "Could not post command reply on %s/%s#%d: %s", owner, name, pr_number, exc
        )
        return None


def _process_teach_rule_job(
    session_factory: sessionmaker[Session],
    settings: Settings,
    job_id: int,
    *,
    gh_factory: GitHubFactory | None = None,
) -> str:
    """Handle an `@bisect remember <rule>` GitHub comment job safely."""
    with session_factory() as session:
        job = session.get(ReviewJob, job_id)
        if job is None:
            return "missing"
        repo = session.get(Repo, job.repo_id)
        if repo is None or "/" not in repo.full_name:
            job.status = "failed"
            job.completed_at = datetime.now(UTC)
            job.error_message = "Associated repository row no longer exists."
            session.commit()
            return "failed"
        repo_id = repo.id
        repo_org_id = repo.org_id
        repo_org_login, repo_account_type = _resolve_repo_org_context(session, repo, settings)
        repo_inst_id = resolve_org_installation_id(session, repo=repo, settings=settings)
        repo_full_name = repo.full_name
        pr_number = job.pr_number
        actor = (job.triggered_by or "").strip()
        comment_id = job.trigger_comment_id
        comment_kind = job.trigger_comment_kind
        parent_comment_id = job.parent_comment_id
        raw_hint = job.trigger_hint or ""
        policy = load_github_rule_creation_policy(
            session,
            org_id=repo_org_id,
            allow_app_fallback=(not is_multi_org_strict(session, settings)),
        )
        actor_is_admin = _is_github_login_org_admin(
            session,
            settings,
            actor,
            org_id=repo_org_id,
            org_login=repo_org_login,
            account_type=repo_account_type,
        )
    owner, name = repo_full_name.split("/", 1)
    make_gh = lambda: _open_worker_github_client(  # noqa: E731
        session_factory,
        settings,
        org_id=repo_org_id,
        installation_id=repo_inst_id,
        repositories=[name],
        gh_factory=gh_factory,
    )

    try:
        parsed = json.loads(raw_hint) if raw_hint.startswith("{") else {"rule_body": raw_hint}
    except json.JSONDecodeError:
        parsed = {"rule_body": raw_hint}
    rule_body = str(parsed.get("rule_body") or "").strip()[:2000]
    rule_scope = "organization" if str(parsed.get("rule_scope") or "") == "organization" else "repository"
    rule_globs = normalize_file_globs(parsed.get("rule_globs"))
    comment_url = str(parsed.get("comment_url") or "").strip()[:512] or None
    author_assoc = str(parsed.get("author_association") or "").upper()

    gh = make_gh()
    eyes_reaction: tuple[str, int] | None = None
    try:
        if comment_id is not None:
            eyes_reaction = _react_to_comment_safely(
                gh, owner, name, comment_id, "eyes", comment_kind=comment_kind
            )

        is_member = author_assoc in ORG_MEMBER_ASSOCIATIONS
        if not is_member and actor:
            is_member = _is_login_repo_org_member(
                gh, repo_org_login, actor, account_type=repo_account_type
            )

        if not is_member:
            _post_command_reply(
                gh,
                owner,
                name,
                pr_number,
                body=(
                    f"Only `{repo_org_login}` repository owners can teach Bisect permanent review rules."
                    if repo_account_type == "User"
                    else f"Only `{repo_org_login}` organization members can teach Bisect permanent review rules."
                ),
                comment_kind=comment_kind,
                parent_comment_id=parent_comment_id,
            )
        elif rule_scope == "organization" and not actor_is_admin:
            _post_command_reply(
                gh,
                owner,
                name,
                pr_number,
                body=(
                    "Only Bisect admins can save **organization-wide** (`--org`) rules. "
                    "Drop `--org` to save a repository-scoped rule, or ask an org admin."
                ),
                comment_kind=comment_kind,
                parent_comment_id=parent_comment_id,
            )
        elif policy == "admins" and not actor_is_admin:
            _post_command_reply(
                gh,
                owner,
                name,
                pr_number,
                body=(
                    "GitHub `@bisect remember` rule creation is currently restricted to Bisect admins. "
                    "An admin can update this policy in the Rules page."
                ),
                comment_kind=comment_kind,
                parent_comment_id=parent_comment_id,
            )
        elif len(rule_body) < 5:
            _post_command_reply(
                gh,
                owner,
                name,
                pr_number,
                body="Please provide a concrete rule after `@bisect remember`, e.g. `@bisect remember --glob api/** Always validate tenant_id`.",
                comment_kind=comment_kind,
                parent_comment_id=parent_comment_id,
            )
        elif detect_prompt_injection([rule_body]):
            _post_command_reply(
                gh,
                owner,
                name,
                pr_number,
                body="Refused to save this rule because it contains review-override / prompt-injection phrasing.",
                comment_kind=comment_kind,
                parent_comment_id=parent_comment_id,
            )
        else:
            title = derive_rule_title(rule_body)
            with session_factory() as session:
                new_rule = Rule(
                    org_id=repo_org_id,
                    repo_id=None if rule_scope == "organization" else repo_id,
                    scope=rule_scope,
                    kind="taught",
                    title=title,
                    body=rule_body,
                    file_globs=rule_globs,
                    source_url=comment_url,
                    created_by=actor or None,
                    enabled=True,
                )
                session.add(new_rule)
                session.flush()
                rule_id = new_rule.id
                record_audit_log(
                    session,
                    actor_login=actor or "github",
                    action="rule.taught",
                    resource_type="rule",
                    resource_id=rule_id,
                    resource_label=title,
                    after={
                        "scope": rule_scope,
                        "repo": None if rule_scope == "organization" else repo_full_name,
                        "kind": "taught",
                        "title": title,
                        "body": rule_body,
                        "file_globs": rule_globs,
                        "source_url": comment_url,
                    },
                    org_id=repo_org_id,
                )
                session.commit()

            scope_label = "organization-wide" if rule_scope == "organization" else f"`{repo_full_name}`"
            glob_note = (
                f" scoped to {', '.join(f'`{g}`' for g in rule_globs)}"
                if rule_globs
                else ""
            )
            base_url = normalize_https_url(settings.public_url)
            manage_link = f" · [Manage in Bisect]({base_url}/rules)" if base_url else ""
            _post_command_reply(
                gh,
                owner,
                name,
                pr_number,
                body=(
                    f"Saved **rule `#{rule_id}`** ({scope_label}{glob_note}):\n"
                    f"> {rule_body}\n\n"
                    f"<sub>Taught by `@{actor}`{manage_link}</sub>"
                ),
                comment_kind=comment_kind,
                parent_comment_id=parent_comment_id,
            )
            if comment_id is not None:
                _react_to_comment_safely(
                    gh, owner, name, comment_id, "+1", comment_kind=comment_kind
                )

        with session_factory() as session:
            job = session.get(ReviewJob, job_id)
            if job is not None:
                job.status = "completed"
                job.completed_at = datetime.now(UTC)
                job.error_message = None
                session.commit()
        return "completed"
    except Exception as exc:
        logger.exception("Teach-rule job %d failed for %s#%d", job_id, repo_full_name, pr_number)
        with session_factory() as session:
            job = session.get(ReviewJob, job_id)
            if job is not None:
                job.status = "failed"
                job.completed_at = datetime.now(UTC)
                job.error_message = str(exc)[:2000]
                session.commit()
        return "failed"
    finally:
        if comment_id is not None and eyes_reaction is not None:
            _delete_comment_reaction_safely(
                gh, owner, name, comment_id, eyes_reaction[1], comment_kind=eyes_reaction[0]
            )
        gh.close()


def _process_thread_reply_job(
    session_factory: sessionmaker[Session],
    settings: Settings,
    job_id: int,
    *,
    gh_factory: GitHubFactory | None = None,
    mirror_factory: MirrorFactory | None = None,
) -> str:
    """Answer an inline `@bisect` follow-up question inside a finding thread without a full review."""
    make_mirrors = mirror_factory or (
        lambda token: MirrorManager(settings.mirrors_dir, settings.worktrees_dir, github_token=token)
    )

    with session_factory() as session:
        job = session.get(ReviewJob, job_id)
        if job is None:
            return "missing"
        repo = session.get(Repo, job.repo_id)
        if repo is None or "/" not in repo.full_name:
            job.status = "failed"
            job.completed_at = datetime.now(UTC)
            job.error_message = "Associated repository row no longer exists."
            session.commit()
            return "failed"
        repo_org_id = repo.org_id
        repo_org_login, repo_account_type = _resolve_repo_org_context(session, repo, settings)
        repo_inst_id = resolve_org_installation_id(session, repo=repo, settings=settings)
        run_settings = effective_settings(session, settings, org_id=repo_org_id)
        repo_id = repo.id
        repo_full_name = repo.full_name
        pr_number = job.pr_number
        asker_login = (job.triggered_by or "").strip() or "author"
        user_question = (job.trigger_hint or "").strip()
        trigger_comment_id = job.trigger_comment_id
        parent_comment_id = job.parent_comment_id
        finding = (
            session.scalar(
                select(BotFinding).where(BotFinding.github_comment_id == parent_comment_id)
            )
            if parent_comment_id is not None
            else None
        )
        if finding is None:
            job.status = "completed"
            job.completed_at = datetime.now(UTC)
            job.error_message = "Parent Bisect finding not found for thread reply."
            session.commit()
            return "completed"
        finding_id = finding.id
        finding_path = finding.path
        finding_start_line = finding.start_line
        finding_end_line = finding.end_line
        finding_severity = finding.severity
        finding_title = finding.title
        finding_body = finding.body
        finding_verification_note = finding.verification_note
        finding_kb_doc_path = finding.kb_doc_path
        root_comment_id = finding.github_comment_id
        reply_rows = session.scalars(
            select(FindingReply)
            .where(FindingReply.finding_id == finding.id)
            .order_by(FindingReply.created_at_github.asc(), FindingReply.id.asc())
        ).all()
        thread_history = [
            {
                "author": r.author_login,
                "is_bot": bool(r.author_is_bot),
                "body": r.body,
            }
            for r in reply_rows
            if r.github_comment_id != trigger_comment_id
        ]

    owner, name = repo_full_name.split("/", 1)
    gh = _open_worker_github_client(
        session_factory,
        settings,
        org_id=repo_org_id,
        installation_id=repo_inst_id,
        repositories=[name],
        gh_factory=gh_factory,
    )
    eyes_reaction: tuple[str, int] | None = None
    try:
        if trigger_comment_id is not None:
            eyes_reaction = _react_to_comment_safely(
                gh, owner, name, trigger_comment_id, "eyes", comment_kind="review"
            )
        pr_data = gh.get_pull_request(owner, name, pr_number)
        pr_author = str((pr_data.get("user") or {}).get("login") or "")
        head_repo_full = str(((pr_data.get("head") or {}).get("repo") or {}).get("full_name") or "")
        is_fork = bool(head_repo_full and head_repo_full.lower() != repo_full_name.lower())
        auth_ok, auth_reason = check_trigger_authorized(
            triggered_by=asker_login, pr_author=pr_author, settings=run_settings
        )
        if not auth_ok:
            with session_factory() as session:
                job = session.get(ReviewJob, job_id)
                if job is not None:
                    job.status = "failed"
                    job.completed_at = datetime.now(UTC)
                    job.error_message = auth_reason
                    session.commit()
            return "failed"

        # Block external users on public repos from triggering thread replies or dismissing findings.
        asker_authorized = False
        if asker_login:
            asker_authorized = _is_login_repo_org_member(
                gh, repo_org_login, asker_login, account_type=repo_account_type
            )
            if not asker_authorized and asker_login.lower() == pr_author.lower():
                asker_authorized = _is_author_authorized(
                    gh,
                    repo_org_login,
                    pr_data,
                    is_fork=is_fork,
                    account_type=repo_account_type,
                )
        if not asker_authorized:
            with session_factory() as session:
                job = session.get(ReviewJob, job_id)
                if job is not None:
                    job.status = "failed"
                    job.completed_at = datetime.now(UTC)
                    job.error_message = (
                        f"User '{asker_login}' is not an authorized {repo_org_login} member or collaborator."
                    )
                    session.commit()
            return "failed"

        if run_settings.backend != "agy":
            with session_factory() as session:
                budget_ok, budget_reason = check_org_spend_budget(
                    session, run_settings, org_id=repo_org_id
                )
            if not budget_ok:
                with session_factory() as session:
                    job = session.get(ReviewJob, job_id)
                    if job is not None:
                        job.status = "failed"
                        job.completed_at = datetime.now(UTC)
                        job.error_message = budget_reason
                        session.commit()
                return "failed"

        base_sha = str((pr_data.get("base") or {}).get("sha") or "")
        head_sha = str((pr_data.get("head") or {}).get("sha") or "")
        pr_title = str(pr_data.get("title") or "")
        kb_reader = load_kb_reader(
            session_factory, settings, repo_id=repo_id, repo_full_name=repo_full_name
        )
        mirrors = make_mirrors(gh.token)

        try:
            with mirrors.checkout_worktree(
                repo_full_name,
                base_sha=base_sha,
                head_sha=head_sha,
                pr_number=pr_number,
            ) as sandbox:
                payload, _usage, _cost, _model = generate_thread_reply(
                    run_settings,
                    sandbox=sandbox,
                    repo_full_name=repo_full_name,
                    pr_number=pr_number,
                    pr_title=pr_title,
                    finding_path=finding_path,
                    finding_start_line=finding_start_line,
                    finding_end_line=finding_end_line,
                    finding_severity=finding_severity,
                    finding_title=finding_title,
                    finding_body=finding_body,
                    finding_verification_note=finding_verification_note,
                    finding_kb_doc_path=finding_kb_doc_path,
                    thread_replies=thread_history,
                    user_question=user_question,
                    asker_login=asker_login,
                    kb_reader=kb_reader,
                )
        finally:
            if kb_reader is not None and hasattr(kb_reader, "close"):
                kb_reader.close()

        status_updated_to: str | None = None
        if not payload.injection_detected:
            if payload.disposition == "retract_false_positive":
                status_updated_to = "dismissed"
            elif payload.disposition == "resolved_by_author":
                status_updated_to = "addressed"

        reply_markdown = render_thread_reply_comment(
            payload, status_updated_to=status_updated_to
        )
        posted = _post_command_reply(
            gh,
            owner,
            name,
            pr_number,
            body=reply_markdown,
            comment_kind="review",
            parent_comment_id=root_comment_id,
        )
        posted_id = int(posted["id"]) if isinstance(posted, dict) and posted.get("id") else None

        with session_factory() as session:
            finding_row = session.get(BotFinding, finding_id)
            if finding_row is not None:
                if status_updated_to == "dismissed":
                    finding_row.status = "dismissed"
                    reason_detail = (payload.retraction_reason or "").strip()[:200]
                    finding_row.status_reason = (
                        f"retracted_by_bisect: {reason_detail}"
                        if reason_detail
                        else "retracted_by_bisect"
                    )
                elif status_updated_to == "addressed":
                    finding_row.status = "addressed"
                    finding_row.status_reason = "verified_resolved_in_thread"
                existing_bot_reply = (
                    session.scalar(
                        select(FindingReply).where(FindingReply.github_comment_id == posted_id)
                    )
                    if posted_id is not None
                    else None
                )
                if existing_bot_reply is None:
                    try:
                        with session.begin_nested():
                            session.add(
                                FindingReply(
                                    github_comment_id=posted_id,
                                    finding_id=finding_row.id,
                                    author_login="roe-bisect[bot]",
                                    author_is_bot=True,
                                    body=reply_markdown,
                                    disposition="other",
                                    created_at_github=datetime.now(UTC),
                                )
                            )
                            session.flush()
                    except IntegrityError:
                        logger.debug(
                            "Bot FindingReply %s already inserted by concurrent webhook.", posted_id
                        )
            job = session.get(ReviewJob, job_id)
            if job is not None:
                job.status = "completed"
                job.completed_at = datetime.now(UTC)
                job.error_message = None
            session.commit()
        return "completed"
    except Exception as exc:
        logger.exception("Thread-reply job %d failed for %s#%d", job_id, repo_full_name, pr_number)
        with session_factory() as session:
            job = session.get(ReviewJob, job_id)
            if job is not None:
                job.status = "failed"
                job.completed_at = datetime.now(UTC)
                job.error_message = str(exc)[:2000]
                session.commit()
        return "failed"
    finally:
        if trigger_comment_id is not None and eyes_reaction is not None:
            _delete_comment_reaction_safely(
                gh, owner, name, trigger_comment_id, eyes_reaction[1], comment_kind=eyes_reaction[0]
            )
        gh.close()


def _process_ci_diagnosis_job(
    session_factory: sessionmaker[Session],
    settings: Settings,
    job_id: int,
    *,
    gh_factory: GitHubFactory | None = None,
) -> str:
    """Diagnose a failed GitHub Actions `workflow_run` on an open PR and correlate known flakes."""
    with session_factory() as session:
        job = session.get(ReviewJob, job_id)
        if job is None:
            return "missing"
        repo = session.get(Repo, job.repo_id)
        if repo is None:
            job.status = "failed"
            job.completed_at = datetime.now(UTC)
            job.error_message = "Associated repository row no longer exists."
            session.commit()
            return "failed"
        repo_org_id = repo.org_id
        repo_inst_id = resolve_org_installation_id(session, repo=repo, settings=settings)
        run_settings = effective_settings(session, settings, org_id=repo_org_id)
        repo_id = repo.id
        repo_full_name = repo.full_name
        pr_number = job.pr_number
        job_head_sha = job.head_sha
        try:
            meta = json.loads(job.trigger_hint or "{}")
            if not isinstance(meta, dict):
                meta = {}
        except json.JSONDecodeError:
            meta = {}
        analysis_id = int(meta["analysis_id"]) if meta.get("analysis_id") else None
        workflow_run_id = int(meta["workflow_run_id"]) if meta.get("workflow_run_id") else None
        workflow_name = str(meta.get("workflow_name") or "CI")
        workflow_url = str(meta.get("workflow_url") or "") or None
        open_ci_findings = list(
            session.scalars(
                select(RepoAuditFinding).where(
                    RepoAuditFinding.repo_id == repo_id,
                    RepoAuditFinding.audit_kind == "ci_tests",
                    RepoAuditFinding.status == "open",
                )
            ).all()
        )

    if workflow_run_id is None:
        with session_factory() as session:
            job = session.get(ReviewJob, job_id)
            if job is not None:
                job.status = "completed"
                job.completed_at = datetime.now(UTC)
                job.error_message = "Missing workflow_run_id in CI diagnosis job."
                session.commit()
        return "completed"

    owner, name = repo_full_name.split("/", 1)
    gh = _open_worker_github_client(
        session_factory,
        settings,
        org_id=repo_org_id,
        installation_id=repo_inst_id,
        repositories=[name],
        gh_factory=gh_factory,
    )
    try:
        if run_settings.backend != "agy":
            with session_factory() as session:
                budget_ok, budget_reason = check_org_spend_budget(
                    session, run_settings, org_id=repo_org_id
                )
            if not budget_ok:
                with session_factory() as session:
                    if analysis_id is not None:
                        row = session.get(CiFailureAnalysis, analysis_id)
                        if row is not None:
                            row.status = "failed"
                            row.root_cause_summary = budget_reason
                    job = session.get(ReviewJob, job_id)
                    if job is not None:
                        job.status = "failed"
                        job.completed_at = datetime.now(UTC)
                        job.error_message = budget_reason
                    session.commit()
                return "failed"

        pr_data = gh.get_pull_request(owner, name, pr_number)
        pr_state = str(pr_data.get("state") or "").lower()
        live_head = str((pr_data.get("head") or {}).get("sha") or "")
        if pr_state != "open" or (live_head and job_head_sha and live_head != job_head_sha):
            with session_factory() as session:
                if analysis_id is not None:
                    row = session.get(CiFailureAnalysis, analysis_id)
                    if row is not None:
                        row.status = "skipped"
                job = session.get(ReviewJob, job_id)
                if job is not None:
                    job.status = "completed"
                    job.completed_at = datetime.now(UTC)
                    job.error_message = "PR closed or head moved before CI diagnosis ran."
                session.commit()
            return "completed"

        pr_title = str(pr_data.get("title") or "")
        raw_jobs = gh.list_workflow_run_jobs(owner, name, workflow_run_id)
        failed_jobs: list[dict[str, Any]] = []
        for j in raw_jobs:
            concl = str(j.get("conclusion") or "").lower()
            if concl not in ("failure", "timed_out"):
                continue
            failed_step = ""
            for step in j.get("steps") or []:
                if isinstance(step, dict) and str(step.get("conclusion") or "").lower() in (
                    "failure",
                    "timed_out",
                ):
                    failed_step = str(step.get("name") or "")
                    break
            excerpt = ""
            if len(failed_jobs) < 3 and j.get("id"):
                try:
                    raw_log = gh.get_actions_job_logs(owner, name, int(j["id"]), max_chars=12_000)
                    excerpt = extract_error_excerpt(raw_log)
                except Exception as exc:
                    logger.debug("Could not fetch CI log for job %s: %s", j.get("id"), exc)
            failed_jobs.append(
                {
                    "id": j.get("id"),
                    "name": str(j.get("name") or "CI job"),
                    "conclusion": concl,
                    "failed_step": failed_step,
                    "html_url": str(j.get("html_url") or "") or None,
                    "excerpt": excerpt,
                }
            )

        changed_files: list[str] = []
        try:
            pr_files = gh.list_pr_files(owner, name, pr_number)
            changed_files = [
                str(f["filename"]) for f in pr_files if isinstance(f, dict) and f.get("filename")
            ]
        except Exception:
            pass

        matched_flakes = correlate_known_flakes(failed_jobs, open_ci_findings)
        payload, _usage, _cost, _model = diagnose_ci_failure(
            run_settings,
            repo_full_name=repo_full_name,
            pr_number=pr_number,
            pr_title=pr_title,
            workflow_name=workflow_name,
            head_sha=job_head_sha,
            changed_files=changed_files,
            failed_jobs=failed_jobs,
            matched_flakes=matched_flakes,
        )

        comment_body = render_ci_forensics_comment(
            payload,
            repo_full_name=repo_full_name,
            pr_number=pr_number,
            workflow_name=workflow_name,
            workflow_url=workflow_url,
            head_sha=job_head_sha,
            failed_jobs=failed_jobs,
            matched_flakes=matched_flakes,
        )
        posted = _post_command_reply(
            gh,
            owner,
            name,
            pr_number,
            body=comment_body,
            comment_kind="issue",
            parent_comment_id=None,
        )
        posted_id = int(posted["id"]) if isinstance(posted, dict) and posted.get("id") else None

        with session_factory() as session:
            row = (
                session.get(CiFailureAnalysis, analysis_id)
                if analysis_id is not None
                else session.scalar(
                    select(CiFailureAnalysis).where(
                        CiFailureAnalysis.repo_id == repo_id,
                        CiFailureAnalysis.workflow_run_id == workflow_run_id,
                    )
                )
            )
            if row is not None:
                row.status = "completed"
                row.classification = payload.classification
                row.failing_jobs_json = [
                    {
                        "id": fj.get("id"),
                        "name": fj.get("name"),
                        "conclusion": fj.get("conclusion"),
                        "failed_step": fj.get("failed_step"),
                        "html_url": fj.get("html_url"),
                    }
                    for fj in failed_jobs[:8]
                ]
                row.matched_flakes_json = matched_flakes[:5]
                row.root_cause_summary = payload.root_cause_summary
                row.suggested_fix = payload.suggested_fix or None
                row.github_comment_id = posted_id
            job = session.get(ReviewJob, job_id)
            if job is not None:
                job.status = "completed"
                job.completed_at = datetime.now(UTC)
                job.error_message = None
            session.commit()
        return "completed"
    except Exception as exc:
        logger.exception("CI diagnosis job %d failed for %s#%d", job_id, repo_full_name, pr_number)
        with session_factory() as session:
            if analysis_id is not None:
                row = session.get(CiFailureAnalysis, analysis_id)
                if row is not None:
                    row.status = "failed"
            job = session.get(ReviewJob, job_id)
            if job is not None:
                job.status = "failed"
                job.completed_at = datetime.now(UTC)
                job.error_message = str(exc)[:2000]
            session.commit()
        return "failed"
    finally:
        gh.close()


def _process_pr_fix_job(
    session_factory: sessionmaker[Session],
    settings: Settings,
    job_id: int,
    *,
    gh_factory: GitHubFactory | None = None,
    mirror_factory: MirrorFactory | None = None,
) -> str:
    """Handle an `@bisect fix` or `@bisect fix-ci` automated PR remediation command safely."""
    make_mirrors = mirror_factory or (
        lambda token: MirrorManager(settings.mirrors_dir, settings.worktrees_dir, github_token=token)
    )
    with session_factory() as session:
        job = session.get(ReviewJob, job_id)
        if job is None:
            return "missing"
        repo = session.get(Repo, job.repo_id)
        if repo is None:
            job.status = "failed"
            job.completed_at = datetime.now(UTC)
            job.error_message = "Associated repository row no longer exists."
            session.commit()
            return "failed"
        repo_org_id = repo.org_id
        repo_org_login, repo_account_type = _resolve_repo_org_context(session, repo, settings)
        repo_inst_id = resolve_org_installation_id(session, repo=repo, settings=settings)
        run_settings = effective_settings(session, settings, org_id=repo_org_id)
        mode: str = "fix_ci" if job.trigger_type == "fix_ci" else "fix_pr"
        repo_id = repo.id
        repo_full_name = repo.full_name
        default_branch = repo.default_branch or "main"
        pr_number = job.pr_number
        requester = (job.triggered_by or "").strip()
        user_hint = (job.trigger_hint or "").strip() or None
        trigger_comment_id = job.trigger_comment_id
        comment_kind = job.trigger_comment_kind or "issue"
        parent_comment_id = job.parent_comment_id
        open_findings = list(
            session.scalars(
                select(BotFinding)
                .where(
                    BotFinding.repo_id == repo_id,
                    BotFinding.pr_number == pr_number,
                    BotFinding.status == "open",
                )
                .order_by(BotFinding.id.asc())
            ).all()
        )
        if parent_comment_id is not None:
            focused = [f for f in open_findings if f.github_comment_id == parent_comment_id]
            if focused:
                open_findings = focused
        saved_ci_analyses = list(
            session.scalars(
                select(CiFailureAnalysis)
                .where(
                    CiFailureAnalysis.repo_id == repo_id,
                    CiFailureAnalysis.pr_number == pr_number,
                    CiFailureAnalysis.status == "completed",
                )
                .order_by(CiFailureAnalysis.id.desc())
                .limit(3)
            ).all()
        )

    owner, name = repo_full_name.split("/", 1)
    gh = _open_worker_github_client(
        session_factory,
        settings,
        org_id=repo_org_id,
        installation_id=repo_inst_id,
        repositories=[name],
        gh_factory=gh_factory,
    )
    eyes_reaction: tuple[str, int] | None = None
    try:
        if trigger_comment_id is not None:
            eyes_reaction = _react_to_comment_safely(
                gh, owner, name, trigger_comment_id, "eyes", comment_kind=comment_kind
            )
        pr_data = gh.get_pull_request(owner, name, pr_number)
        pr_state = str(pr_data.get("state") or "").lower()
        pr_title = str(pr_data.get("title") or "")
        pr_author = str((pr_data.get("user") or {}).get("login") or "")
        pr_base_ref = str((pr_data.get("base") or {}).get("ref") or default_branch)
        pr_head_ref = str((pr_data.get("head") or {}).get("ref") or "")
        live_head_sha = str((pr_data.get("head") or {}).get("sha") or "")
        head_repo_full = str(((pr_data.get("head") or {}).get("repo") or {}).get("full_name") or "")
        is_fork = bool(head_repo_full and head_repo_full.lower() != repo_full_name.lower())

        auth_ok, auth_reason = check_trigger_authorized(
            triggered_by=requester, pr_author=pr_author, settings=run_settings
        )
        requester_authorized = False
        if auth_ok and requester:
            requester_authorized = _is_login_repo_org_member(
                gh, repo_org_login, requester, account_type=repo_account_type
            )
            if not requester_authorized and requester.lower() == pr_author.lower():
                requester_authorized = _is_author_authorized(
                    gh,
                    repo_org_login,
                    pr_data,
                    is_fork=is_fork,
                    account_type=repo_account_type,
                )
        if not auth_ok or not requester_authorized:
            reason_msg = (
                auth_reason
                if not auth_ok
                else f"User '{requester}' is not an authorized {repo_org_login} member or collaborator."
            )
            with session_factory() as session:
                job = session.get(ReviewJob, job_id)
                if job is not None:
                    job.status = "failed"
                    job.completed_at = datetime.now(UTC)
                    job.error_message = reason_msg
                session.commit()
            return "failed"

        if pr_state != "open" or not live_head_sha:
            _post_command_reply(
                gh,
                owner,
                name,
                pr_number,
                body="Cannot apply automated fix because this pull request is no longer open.",
                comment_kind=comment_kind,
                parent_comment_id=parent_comment_id,
            )
            with session_factory() as session:
                job = session.get(ReviewJob, job_id)
                if job is not None:
                    job.status = "completed"
                    job.completed_at = datetime.now(UTC)
                    job.error_message = "PR is not open."
                session.commit()
            return "completed"

        if is_fork:
            _post_command_reply(
                gh,
                owner,
                name,
                pr_number,
                body=(
                    "Automated `@bisect fix` is disabled for external fork PRs so untrusted fork "
                    "commits are never pushed onto a branch inside this repository. Use the "
                    "collapsible **Prompt for AI Agents** or the `get_pr_fix_plan` MCP tool locally instead."
                ),
                comment_kind=comment_kind,
                parent_comment_id=parent_comment_id,
            )
            with session_factory() as session:
                job = session.get(ReviewJob, job_id)
                if job is not None:
                    job.status = "completed"
                    job.completed_at = datetime.now(UTC)
                    job.error_message = "Refused automated fix on external fork PR."
                session.commit()
            return "completed"

        if run_settings.backend != "agy":
            with session_factory() as session:
                budget_ok, budget_reason = check_org_spend_budget(
                    session, run_settings, org_id=repo_org_id
                )
            if not budget_ok:
                _post_command_reply(
                    gh,
                    owner,
                    name,
                    pr_number,
                    body=f"Could not run automated fix: {budget_reason}",
                    comment_kind=comment_kind,
                    parent_comment_id=parent_comment_id,
                )
                with session_factory() as session:
                    job = session.get(ReviewJob, job_id)
                    if job is not None:
                        job.status = "failed"
                        job.completed_at = datetime.now(UTC)
                        job.error_message = budget_reason
                    session.commit()
                return "failed"

        ci_context = ""
        if mode == "fix_ci":
            ci_parts: list[str] = []
            for row in saved_ci_analyses:
                if row.head_sha == live_head_sha and row.root_cause_summary:
                    ci_parts.append(
                        f"Workflow `{row.workflow_name}` ({row.classification}): {row.root_cause_summary}"
                    )
            try:
                wf_runs = gh.list_workflow_runs_for_sha(owner, name, live_head_sha)
                for wf in wf_runs:
                    if str(wf.get("conclusion") or "").lower() not in ("failure", "timed_out"):
                        continue
                    wf_id = int(wf["id"])
                    wf_jobs = gh.list_workflow_run_jobs(owner, name, wf_id)
                    for j in wf_jobs:
                        if str(j.get("conclusion") or "").lower() not in ("failure", "timed_out"):
                            continue
                        if j.get("id"):
                            raw_log = gh.get_actions_job_logs(
                                owner, name, int(j["id"]), max_chars=8_000
                            )
                            excerpt = extract_error_excerpt(raw_log, max_chars=3_000)
                            ci_parts.append(
                                f"### Workflow `{wf.get('name', 'CI')}` / Job `{j.get('name', 'job')}`\n```\n{excerpt}\n```"
                            )
                        if len(ci_parts) >= 4:
                            break
                    if len(ci_parts) >= 4:
                        break
            except Exception as exc:
                logger.debug("Could not fetch live CI failure logs for %s#%d: %s", repo_full_name, pr_number, exc)
            ci_context = "\n\n".join(ci_parts)
            if not ci_context and not user_hint:
                _post_command_reply(
                    gh,
                    owner,
                    name,
                    pr_number,
                    body=f"No failing GitHub Actions runs found on `{live_head_sha[:7]}`. Re-run `@bisect fix-ci <details>` if you want me to target a specific failure.",
                    comment_kind=comment_kind,
                    parent_comment_id=parent_comment_id,
                )
                with session_factory() as session:
                    job = session.get(ReviewJob, job_id)
                    if job is not None:
                        job.status = "completed"
                        job.completed_at = datetime.now(UTC)
                        job.error_message = None
                    session.commit()
                return "completed"
        elif not open_findings and not user_hint:
            _post_command_reply(
                gh,
                owner,
                name,
                pr_number,
                body="There are no open Bisect findings left on this PR to fix.",
                comment_kind=comment_kind,
                parent_comment_id=parent_comment_id,
            )
            with session_factory() as session:
                job = session.get(ReviewJob, job_id)
                if job is not None:
                    job.status = "completed"
                    job.completed_at = datetime.now(UTC)
                    job.error_message = None
                session.commit()
            return "completed"

        kb_reader = load_kb_reader(
            session_factory, settings, repo_id=repo_id, repo_full_name=repo_full_name
        )
        mirrors = make_mirrors(gh.token)
        heartbeat = _make_review_job_heartbeat(session_factory, job_id)

        with mirrors.writable_pr_worktree(
            repo_full_name, start_ref=live_head_sha, pr_number=pr_number
        ) as wt_root:
            try:
                summary, _usage, _cost, _model, local_checks = run_pr_fix_agent(
                    run_settings,
                    mode=mode,  # type: ignore[arg-type]
                    repo_full_name=repo_full_name,
                    pr_number=pr_number,
                    pr_title=pr_title,
                    worktree_root=wt_root,
                    open_findings=open_findings if mode == "fix_pr" else open_findings[:4],
                    ci_context=ci_context,
                    user_hint=user_hint,
                    remaining_budget_usd=min(1.75, run_settings.max_cost_usd_per_run),
                    kb_reader=kb_reader,
                    on_progress=heartbeat,
                    base_ref=live_head_sha,
                    org_id=repo_org_id,
                    repo_id=repo_id,
                    installation_id=repo_inst_id,
                    github_token=gh.token,
                )
            finally:
                if kb_reader is not None and hasattr(kb_reader, "close"):
                    kb_reader.close()
            if summary.status == "unable_to_fix":
                reason = summary.unable_to_fix_reason.strip() or "Automated remediation was not safe to apply."
                _post_command_reply(
                    gh,
                    owner,
                    name,
                    pr_number,
                    body=f"Could not safely auto-fix this PR: {reason}",
                    comment_kind=comment_kind,
                    parent_comment_id=parent_comment_id,
                )
                with session_factory() as session:
                    job = session.get(ReviewJob, job_id)
                    if job is not None:
                        job.status = "completed"
                        job.completed_at = datetime.now(UTC)
                        job.error_message = None
                    session.commit()
                return "completed"

            failed_local_checks = evaluate_final_local_checks(local_checks)
            if failed_local_checks:
                failed_lines = "\n".join(
                    f"- `{c.get('command', 'check')}` (exit {c.get('exit_code', 1)})"
                    for c in failed_local_checks[:5]
                )
                _post_command_reply(
                    gh,
                    owner,
                    name,
                    pr_number,
                    body=(
                        "Skipped pushing automated fix because local verification failed:\n\n"
                        f"{failed_lines}\n\n"
                        "No commits were pushed to your branch."
                    ),
                    comment_kind=comment_kind,
                    parent_comment_id=parent_comment_id,
                )
                with session_factory() as session:
                    job = session.get(ReviewJob, job_id)
                    if job is not None:
                        job.status = "completed"
                        job.completed_at = datetime.now(UTC)
                        job.error_message = None
                    session.commit()
                return "completed"

            default_msg = (
                f"fix: resolve CI failure on PR #{pr_number}"
                if mode == "fix_ci"
                else f"fix: address Bisect review findings on PR #{pr_number}"
            )
            committed, changed_files, commit_err = stage_and_commit_pr_fix(
                wt_root, commit_message=summary.commit_message or default_msg
            )
            if not committed:
                _post_command_reply(
                    gh,
                    owner,
                    name,
                    pr_number,
                    body=f"Skipped pushing PR fix: {commit_err or 'no safe changes produced.'}",
                    comment_kind=comment_kind,
                    parent_comment_id=parent_comment_id,
                )
                with session_factory() as session:
                    job = session.get(ReviewJob, job_id)
                    if job is not None:
                        job.status = "completed"
                        job.completed_at = datetime.now(UTC)
                        job.error_message = None
                    session.commit()
                return "completed"

            # Re-check live PR state & head before deciding direct push vs. stacked PR fallback.
            fresh_pr = gh.get_pull_request(owner, name, pr_number)
            fresh_state = str(fresh_pr.get("state") or "").lower()
            if fresh_state != "open":
                _post_command_reply(
                    gh,
                    owner,
                    name,
                    pr_number,
                    body="Skipped pushing automated fix because this PR was closed or merged while preparing the fix.",
                    comment_kind=comment_kind,
                    parent_comment_id=parent_comment_id,
                )
                with session_factory() as session:
                    job = session.get(ReviewJob, job_id)
                    if job is not None:
                        job.status = "completed"
                        job.completed_at = datetime.now(UTC)
                        job.error_message = "PR closed while preparing fix."
                    session.commit()
                return "completed"

            fresh_head = str((fresh_pr.get("head") or {}).get("sha") or "")
            pushed_sha: str | None = None
            stacked_pr_url: str | None = None
            fallback_reason: str | None = None

            if pr_head_ref and fresh_head == live_head_sha:
                try:
                    pushed_sha = mirrors.push_pr_branch(
                        wt_root,
                        target_branch=pr_head_ref,
                        default_branch=default_branch,
                    )
                except Exception as push_exc:
                    fallback_reason = str(push_exc)[:240]
                    logger.info(
                        "Direct PR push failed on %s#%d (%s); falling back to stacked PR.",
                        repo_full_name,
                        pr_number,
                        fallback_reason,
                    )
            else:
                fallback_reason = "PR head moved while preparing fix"

            if pushed_sha is None:
                stacked_branch = f"bisect/autofix/pr-{pr_number}-{job_id}"
                pushed_sha = mirrors.push_branch(wt_root, stacked_branch)
                target_base = pr_head_ref or pr_base_ref
                pr_fix_title = (
                    summary.pr_title.strip()[:90]
                    or f"fix: Bisect remediation for #{pr_number}"
                )
                checks_md = "\n".join(
                    f"- `{'PASS' if c.get('passed') else 'FAIL'}` `{c.get('command', '')}`"
                    for c in local_checks[:8]
                )
                stacked_body = (
                    f"Automated Bisect remediation requested by `@{requester}` for #{pr_number}.\n\n"
                    f"Opened as a stacked PR ({fallback_reason}).\n\n"
                    f"### Changes\n{summary.summary_markdown.strip() or 'Applied targeted fix.'}\n\n"
                    + (f"### Local verification\n{checks_md}\n" if checks_md else "")
                )
                created_pr = gh.create_pull_request(
                    owner,
                    name,
                    title=pr_fix_title,
                    body=stacked_body,
                    head=stacked_branch,
                    base=target_base,
                    draft=False,
                )
                stacked_pr_url = str(created_pr.get("html_url") or "") or None
                created_num = int(created_pr["number"]) if created_pr.get("number") else None
                if created_num is not None:
                    try:
                        gh.add_issue_labels(owner, name, created_num, [BISECT_AUTOFIX_LABEL])
                    except Exception:
                        pass

        files_list = ", ".join(f"`{p}`" for p in changed_files[:8])
        if len(changed_files) > 8:
            files_list += f" (+{len(changed_files) - 8} more)"
        checks_summary = ""
        if local_checks:
            passed_n = sum(1 for c in local_checks if c.get("passed"))
            checks_summary = f"\n\n**Local verification:** {passed_n}/{len(local_checks)} checks passed."
        elif summary.verification_notes.strip():
            checks_summary = f"\n\n**Verification:** {summary.verification_notes.strip()[:400]}"

        if stacked_pr_url:
            reply_body = (
                f"Opened stacked fix PR {stacked_pr_url} (`{pushed_sha[:7]}`) because direct push to `{pr_head_ref}` was unavailable ({fallback_reason}).\n\n"
                f"**Files updated:** {files_list}\n\n"
                f"{summary.summary_markdown.strip()}{checks_summary}"
            )
        else:
            reply_body = (
                f"Pushed fix commit `{pushed_sha[:7]}` directly to `{pr_head_ref}` (Bisect will re-review automatically).\n\n"
                f"**Files updated:** {files_list}\n\n"
                f"{summary.summary_markdown.strip()}{checks_summary}"
            )
        _post_command_reply(
            gh,
            owner,
            name,
            pr_number,
            body=reply_body,
            comment_kind=comment_kind,
            parent_comment_id=parent_comment_id,
        )

        with session_factory() as session:
            job = session.get(ReviewJob, job_id)
            if job is not None:
                job.status = "completed"
                job.completed_at = datetime.now(UTC)
                job.error_message = None
            session.commit()
        return "completed"
    except Exception as exc:
        logger.exception("PR fix job %d failed for %s#%d", job_id, repo_full_name, pr_number)
        with session_factory() as session:
            job = session.get(ReviewJob, job_id)
            if job is not None:
                job.status = "failed"
                job.completed_at = datetime.now(UTC)
                job.error_message = str(exc)[:2000]
            session.commit()
        return "failed"
    finally:
        if trigger_comment_id is not None and eyes_reaction is not None:
            _delete_comment_reaction_safely(
                gh, owner, name, trigger_comment_id, eyes_reaction[1], comment_kind=eyes_reaction[0]
            )
        gh.close()


def _extract_reaction_id(resp: Any) -> int | None:
    if isinstance(resp, dict) and resp.get("id") is not None:
        try:
            return int(resp["id"])
        except (TypeError, ValueError):
            return None
    return None


def _react_to_comment_safely(
    gh: GitHubClient,
    owner: str,
    name: str,
    comment_id: int,
    content: str,
    *,
    comment_kind: str | None = None,
) -> tuple[str, int] | None:
    """React to a PR issue or inline review comment, returning `(kind, reaction_id)` if available."""
    if comment_kind == "review":
        if not hasattr(gh, "add_pull_request_comment_reaction"):
            return None
        try:
            resp = gh.add_pull_request_comment_reaction(owner, name, comment_id, content)
            rid = _extract_reaction_id(resp)
            return ("review", rid) if rid is not None else None
        except Exception as exc:
            logger.debug(
                "Could not add %r reaction to review comment %s: %s", content, comment_id, exc
            )
            return None

    try:
        resp = gh.add_issue_comment_reaction(owner, name, comment_id, content)
        rid = _extract_reaction_id(resp)
        return ("issue", rid) if rid is not None else None
    except httpx.HTTPStatusError as exc:
        if (
            comment_kind is None
            and exc.response.status_code == 404
            and hasattr(gh, "add_pull_request_comment_reaction")
        ):
            try:
                resp = gh.add_pull_request_comment_reaction(owner, name, comment_id, content)
                rid = _extract_reaction_id(resp)
                return ("review", rid) if rid is not None else None
            except Exception as inner:
                logger.debug(
                    "Could not add %r reaction to review comment %s: %s", content, comment_id, inner
                )
                return None
        logger.debug("Could not add %r reaction to comment %s: %s", content, comment_id, exc)
    except Exception as exc:
        logger.debug("Could not add %r reaction to comment %s: %s", content, comment_id, exc)
    return None


def _delete_comment_reaction_safely(
    gh: GitHubClient,
    owner: str,
    name: str,
    comment_id: int,
    reaction_id: int,
    *,
    comment_kind: str,
) -> None:
    """Best-effort removal of a reaction previously added by Bisect."""
    method_name = (
        "delete_pull_request_comment_reaction"
        if comment_kind == "review"
        else "delete_issue_comment_reaction"
    )
    delete_fn = getattr(gh, method_name, None)
    if delete_fn is None:
        return
    try:
        delete_fn(owner, name, comment_id, reaction_id)
    except Exception as exc:
        logger.debug(
            "Could not delete %s comment reaction %s on %s: %s",
            comment_kind,
            reaction_id,
            comment_id,
            exc,
        )


def _post_followup_comment_safely(
    gh: GitHubClient, owner: str, name: str, pr_number: int, body: str
) -> None:
    try:
        gh.create_issue_comment(owner, name, pr_number, body)
    except Exception as exc:
        logger.warning(
            "Could not post follow-up update comment on %s/%s#%d: %s", owner, name, pr_number, exc
        )


def _upsert_summary_comment(
    gh: GitHubClient,
    owner: str,
    name: str,
    pr_number: int,
    body: str,
    *,
    preferred_comment_id: int | None = None,
) -> int:
    if preferred_comment_id is not None:
        try:
            updated = gh.update_issue_comment(owner, name, preferred_comment_id, body)
            return int(updated["id"])
        except httpx.HTTPStatusError as exc:
            if exc.response.status_code != 404:
                raise
    for existing in gh.list_pr_issue_comments(owner, name, pr_number):
        if SUMMARY_MARKER in str(existing.get("body") or ""):
            updated = gh.update_issue_comment(owner, name, int(existing["id"]), body)
            return int(updated["id"])
    created = gh.create_issue_comment(owner, name, pr_number, body)
    return int(created["id"])


def _inline_payload(finding: CandidateFinding) -> dict[str, Any]:
    entry: dict[str, Any] = {
        "path": finding.path,
        "line": finding.end_line,
        "side": "RIGHT",
        "body": render_inline_comment(finding),
    }
    if finding.end_line > finding.start_line:
        entry["start_line"] = finding.start_line
        entry["start_side"] = "RIGHT"
    return entry


def _publish_inline_findings(
    gh: GitHubClient,
    owner: str,
    name: str,
    pr_number: int,
    head_sha: str,
    findings: list[CandidateFinding],
) -> dict[int, tuple[int, str]]:
    """Post diff-anchored inline findings, returning map of finding index -> `(comment_id, url)`."""
    anchored: list[tuple[int, CandidateFinding, dict[str, Any]]] = [
        (idx, f, _inline_payload(f))
        for idx, f in enumerate(findings)
        if f.line_anchor_valid and f.in_diff_hunk
    ]
    if not anchored:
        return {}

    posted: dict[int, tuple[int, str]] = {}
    try:
        review = gh.create_pull_request_review(
            owner,
            name,
            pr_number,
            commit_id=head_sha,
            event="COMMENT",
            body="",
            comments=[item[2] for item in anchored],
        )
        review_id = review.get("id")
        if review_id is not None:
            gh_comments = [
                c
                for c in gh.list_pr_review_comments(owner, name, pr_number)
                if c.get("pull_request_review_id") == review_id
            ]
            by_key: dict[tuple[str, int | None, str], dict[str, Any]] = {}
            for c in gh_comments:
                key = (
                    str(c.get("path") or ""),
                    c.get("line") or c.get("original_line"),
                    str(c.get("body") or "").strip(),
                )
                by_key[key] = c
            for idx, f, payload in anchored:
                match = by_key.get((f.path, f.end_line, payload["body"].strip()))
                if match and match.get("id") is not None:
                    posted[idx] = (int(match["id"]), str(match.get("html_url") or ""))
        return posted
    except httpx.HTTPStatusError as exc:
        if exc.response.status_code != 422:
            raise
        logger.warning(
            "Batch inline review returned 422 on %s/%s#%d; retrying comments individually.",
            owner,
            name,
            pr_number,
        )

    for idx, f, payload in anchored:
        try:
            review = gh.create_pull_request_review(
                owner,
                name,
                pr_number,
                commit_id=head_sha,
                event="COMMENT",
                body="",
                comments=[payload],
            )
            review_id = review.get("id")
            if review_id is not None:
                for c in gh.list_pr_review_comments(owner, name, pr_number):
                    if c.get("pull_request_review_id") == review_id and c.get("id") is not None:
                        posted[idx] = (int(c["id"]), str(c.get("html_url") or ""))
                        break
        except httpx.HTTPStatusError as exc:
            if exc.response.status_code == 422:
                f.line_anchor_valid = False
                logger.info("Dropped unanchorable inline line %s:%d", f.path, f.end_line)
            else:
                raise
    return posted


def _fetch_allowed_merge_methods(
    gh: Any, owner: str, name: str, pr_payload: dict[str, Any] | None
) -> tuple[str, ...] | None:
    base_repo = ((pr_payload or {}).get("base") or {}).get("repo")
    allowed = extract_allowed_merge_methods(base_repo)
    if allowed is not None:
        return allowed
    if not hasattr(gh, "rest_get"):
        return None
    try:
        repo_meta = gh.rest_get(f"repos/{owner}/{name}")
    except Exception as exc:
        logger.debug("Could not fetch allowed merge methods for %s/%s: %s", owner, name, exc)
        return None
    return extract_allowed_merge_methods(repo_meta)


def _has_net_human_approval(reviews: list[dict[str, Any]]) -> bool:
    latest_by_user: dict[str, str] = {}
    for rev in reviews:
        user = rev.get("user") or {}
        login = str(user.get("login") or "")
        if not login or is_bot_login(login, user.get("type")):
            continue
        state = str(rev.get("state") or "").upper()
        if state in ("APPROVED", "CHANGES_REQUESTED", "DISMISSED"):
            latest_by_user[login.lower()] = state
    return "APPROVED" in latest_by_user.values() and "CHANGES_REQUESTED" not in latest_by_user.values()


def _is_author_authorized(
    gh: GitHubClient,
    org: str,
    live_pr: dict[str, Any],
    *,
    is_fork: bool,
    account_type: str = "Organization",
) -> bool:
    if is_fork:
        return False
    assoc = str(live_pr.get("author_association") or "").upper()
    if assoc in AUTHORIZED_ASSOCIATIONS:
        return True
    login = str((live_pr.get("user") or {}).get("login") or "")
    if not login:
        return False
    return _is_login_repo_org_member(gh, org, login, account_type=account_type)


def _load_commit_push_provenance(
    session_factory: sessionmaker[Session], repo_id: int, commit_shas: set[str]
) -> dict[str, set[str]]:
    """Load append-only webhook push provenance for `commit_shas` in D1-safe 80-item chunks."""
    ordered = sorted({s.strip().lower() for s in commit_shas if s and s.strip()})
    if not ordered:
        return {}
    result: dict[str, set[str]] = {}
    with session_factory() as session:
        for idx in range(0, len(ordered), 80):
            chunk = ordered[idx : idx + 80]
            rows = session.execute(
                select(CommitPushProvenance.commit_sha, CommitPushProvenance.pushed_by).where(
                    CommitPushProvenance.repo_id == repo_id,
                    CommitPushProvenance.commit_sha.in_(chunk),
                )
            ).all()
            for c_sha, actor in rows:
                s_sha = str(c_sha or "").strip().lower()
                s_actor = str(actor or "").strip()
                if s_sha and s_actor:
                    result.setdefault(s_sha, set()).add(s_actor)
    return result


def _is_author_repo_admin(
    gh: GitHubClient,
    owner: str,
    name: str,
    live_pr: dict[str, Any],
    *,
    is_fork: bool,
    pr_number: int | None = None,
    triggered_by: str | None = None,
    expected_head_sha: str | None = None,
    recorded_pushers: dict[str, set[str]] | None = None,
    provenance_loader: Callable[[set[str]], dict[str, set[str]]] | None = None,
) -> bool:
    """Return True iff the PR creator, trigger actor, authenticated pushers, and every PR commit author/committer are verified non-bot repo admins (fail-closed)."""
    if is_fork:
        return False
    if not hasattr(gh, "get_collaborator_permission") or not hasattr(gh, "list_pull_request_commits"):
        return False

    perm_cache: dict[str, bool] = {}

    def _is_verified_admin(login_raw: object, user_type_raw: object = None) -> bool:
        login = str(login_raw or "").strip()
        user_type = str(user_type_raw).strip() if user_type_raw is not None else None
        if not login or (user_type and user_type.lower() == "bot") or is_bot_login(login, user_type):
            return False
        cache_key = login.lower()
        cached = perm_cache.get(cache_key)
        if cached is not None:
            return cached
        try:
            perm = gh.get_collaborator_permission(owner, name, login)
        except Exception as exc:
            logger.warning(
                "Could not verify repository admin permission for %s on %s/%s: %s",
                login,
                owner,
                name,
                exc,
            )
            perm_cache[cache_key] = False
            return False
        is_admin = str(perm or "").strip().lower() == "admin"
        perm_cache[cache_key] = is_admin
        return is_admin

    user = live_pr.get("user")
    if not isinstance(user, dict):
        return False
    if not _is_verified_admin(user.get("login"), user.get("type")):
        return False

    # Require the actor who triggered this review (pr_*, mention, manual, retrigger) to be a verified repo admin.
    if not _is_verified_admin(triggered_by):
        return False

    resolved_pr_number = pr_number if pr_number is not None else live_pr.get("number")
    if resolved_pr_number is None:
        return False
    try:
        commits = gh.list_pull_request_commits(owner, name, int(resolved_pr_number))
    except Exception as exc:
        logger.warning(
            "Could not list commits on %s/%s#%s to verify repo-admin authorship: %s",
            owner,
            name,
            resolved_pr_number,
            exc,
        )
        return False
    if not isinstance(commits, list) or not commits:
        return False

    live_commit_count = live_pr.get("commits")
    if isinstance(live_commit_count, int) and live_commit_count > len(commits):
        return False

    head_sha_check = (
        expected_head_sha or str((live_pr.get("head") or {}).get("sha") or "")
    ).strip().lower()
    commit_shas: set[str] = set()
    for commit_entry in commits:
        if not isinstance(commit_entry, dict):
            return False
        c_sha = str(commit_entry.get("sha") or "").strip().lower()
        if not c_sha:
            return False
        commit_shas.add(c_sha)

    if head_sha_check and head_sha_check not in commit_shas:
        return False

    push_map: dict[str, set[str]] = {
        k.strip().lower(): set(v) for k, v in (recorded_pushers or {}).items() if k and k.strip()
    }
    if provenance_loader is not None:
        try:
            loaded_map = provenance_loader(commit_shas)
        except Exception as exc:
            logger.warning(
                "Could not load commit push provenance for %s/%s#%s: %s",
                owner,
                name,
                resolved_pr_number,
                exc,
            )
            return False
        for sha_k, actors_v in loaded_map.items():
            norm_k = sha_k.strip().lower()
            if norm_k:
                push_map.setdefault(norm_k, set()).update(actors_v)

    for commit_entry in commits:
        c_sha = str(commit_entry.get("sha") or "").strip().lower()
        commit_meta = commit_entry.get("commit")
        verification = commit_meta.get("verification") if isinstance(commit_meta, dict) else None
        commit_verified = isinstance(verification, dict) and verification.get("verified") is True

        author_obj = commit_entry.get("author")
        if not isinstance(author_obj, dict) or not _is_verified_admin(
            author_obj.get("login"), author_obj.get("type")
        ):
            return False

        committer_obj = commit_entry.get("committer")
        if not isinstance(committer_obj, dict):
            return False
        committer_login = str(committer_obj.get("login") or "").strip()
        if committer_login.lower() == "web-flow":
            if not commit_verified:
                return False
        elif not _is_verified_admin(committer_login, committer_obj.get("type")):
            return False

        # Every recorded webhook pusher for this commit must be a verified repo admin,
        # and every unsigned commit must itself have authenticated admin push provenance.
        actors_for_commit = push_map.get(c_sha)
        if actors_for_commit:
            for actor_login in actors_for_commit:
                if not _is_verified_admin(actor_login):
                    return False
        elif not commit_verified:
            return False

    return True


def _as_utc(dt: datetime) -> datetime:
    return dt.replace(tzinfo=UTC) if dt.tzinfo is None else dt.astimezone(UTC)


def _user_has_bisect_mcp(
    session: Session, login: str, *, now: datetime | None = None
) -> bool:
    """Return True if `login` holds an active MCP token or has ever submitted a local pre-review."""
    normalized = login.strip().lower()
    if not normalized:
        return False
    ts = _as_utc(now) if now is not None else datetime.now(UTC)
    has_prereview = session.scalar(
        select(LocalPrereview.id)
        .where(func.lower(LocalPrereview.reviewer_login) == normalized)
        .limit(1)
    )
    if has_prereview is not None:
        return True
    expiries = session.scalars(
        select(McpToken.expires_at).where(
            func.lower(McpToken.user_login) == normalized,
            McpToken.revoked_at.is_(None),
            McpToken.expires_at > ts - timedelta(days=1),
        )
    ).all()
    return any(_as_utc(exp) > ts for exp in expiries)


def _mcp_tip_candidate_login(
    pr_data: dict[str, Any],
    *,
    repo_full_name: str,
    public_url: str | None,
    shadow_mode: bool,
    has_local_prereview: bool,
    thinking_level: str,
) -> str | None:
    """Return the PR author login when eligible for a Bisect MCP footer tip, or None to skip."""
    if shadow_mode or has_local_prereview:
        return None
    if thinking_level not in MCP_TIP_THINKING_LEVELS:
        return None
    if not normalize_https_url(public_url):
        return None
    user = pr_data.get("user")
    if not isinstance(user, dict):
        return None
    login = str(user.get("login") or "").strip()
    raw_type = user.get("type")
    user_type = str(raw_type).strip() if raw_type is not None else None
    if (
        not login
        or login.lower() == "ghost"
        or is_bot_login(login, user_type)
        or (user_type and user_type.lower() != "user")
    ):
        return None
    head = pr_data.get("head")
    head_repo = head.get("repo") if isinstance(head, dict) else None
    head_repo_full = (
        str(head_repo.get("full_name") or "").strip() if isinstance(head_repo, dict) else ""
    )
    if not head_repo_full or head_repo_full.lower() != repo_full_name.lower():
        return None
    return login


def _is_author_org_member(
    gh: GitHubClient,
    org: str,
    pr_data: dict[str, Any],
    login: str,
    *,
    account_type: str = "Organization",
) -> bool:
    """Check org membership for internal-only tips (excludes unverified outside collaborators)."""
    assoc = str(pr_data.get("author_association") or "").upper()
    if assoc in ORG_MEMBER_ASSOCIATIONS:
        return True
    if not org or not login:
        return False
    return _is_login_repo_org_member(gh, org, login, account_type=account_type)


def _process_preview_smoke_job(
    session_factory: sessionmaker[Session],
    settings: Settings,
    job_id: int,
    *,
    gh_factory: GitHubFactory | None = None,
) -> str:
    """Execute an SSRF-guarded preview deployment smoke check and post a sticky PR summary."""
    with session_factory() as session:
        job = session.get(ReviewJob, job_id)
        if job is None:
            return "missing"
        repo = session.get(Repo, job.repo_id)
        if repo is None or "/" not in repo.full_name:
            job.status = "failed"
            job.completed_at = datetime.now(UTC)
            job.error_message = "Associated repository row no longer exists."
            session.commit()
            return "failed"
        repo_org_id = repo.org_id
        repo_inst_id = resolve_org_installation_id(session, repo=repo, settings=settings)
        repo_full_name = repo.full_name
        pr_number = job.pr_number
        head_sha = job.head_sha
        shadow_mode = job.shadow_mode
        allowed_hosts = list(getattr(repo, "preview_smoke_hosts", None) or [])
        raw_hint = job.trigger_hint or "{}"
    owner, name = repo_full_name.split("/", 1)
    make_gh = lambda: _open_worker_github_client(  # noqa: E731
        session_factory,
        settings,
        org_id=repo_org_id,
        installation_id=repo_inst_id,
        repositories=[name],
        gh_factory=gh_factory,
    )

    try:
        meta = json.loads(raw_hint) if raw_hint else {}
    except Exception:
        meta = {}
    preview_url = str(meta.get("url") or "").strip()
    env_name = str(meta.get("environment") or "preview").strip() or "preview"

    try:
        smoke_res = run_preview_smoke_check(preview_url, allowed_hosts)
        if not shadow_mode and not smoke_res.get("blocked"):
            comment_body = render_preview_smoke_comment(
                smoke_res, head_sha=head_sha, environment=env_name
            )
            gh = make_gh()
            try:
                bot_handles = {
                    h.strip().lower().lstrip("@")
                    for h in (settings.bot_handle or "").split(",")
                    if h.strip().lstrip("@")
                }
                bot_handles.update({f"{h}[bot]" for h in list(bot_handles)})
                existing_id: int | None = None
                try:
                    for c in gh.list_pr_issue_comments(owner, name, pr_number):
                        body_text = str(c.get("body") or "")
                        if not body_text.lstrip().startswith(PREVIEW_SMOKE_MARKER):
                            continue
                        user = c.get("user") if isinstance(c.get("user"), dict) else {}
                        author_login = str(user.get("login") or "").strip().lower()
                        if author_login and author_login not in bot_handles:
                            continue
                        existing_id = int(c["id"])
                        break
                except Exception:
                    existing_id = None
                if existing_id is not None:
                    try:
                        gh.update_issue_comment(owner, name, existing_id, comment_body)
                    except httpx.HTTPStatusError as exc:
                        if exc.response.status_code in (403, 404):
                            gh.create_issue_comment(owner, name, pr_number, comment_body)
                        else:
                            raise
                else:
                    gh.create_issue_comment(owner, name, pr_number, comment_body)
            finally:
                gh.close()

        with session_factory() as session:
            job = session.get(ReviewJob, job_id)
            if job is not None:
                job.status = "completed"
                job.completed_at = datetime.now(UTC)
                job.error_message = None if smoke_res.get("ok") else str(smoke_res.get("error") or "")[:500]
            session.commit()
        return "completed"
    except Exception as exc:
        logger.exception("Preview smoke job %d failed for %s#%d", job_id, repo_full_name, pr_number)
        with session_factory() as session:
            job = session.get(ReviewJob, job_id)
            if job is not None:
                job.status = "failed"
                job.completed_at = datetime.now(UTC)
                job.error_message = str(exc)[:2000]
            session.commit()
        return "failed"


def _process_reconcile_merged_pr_job(
    session_factory: sessionmaker[Session],
    settings: Settings,
    job_id: int,
    *,
    gh_factory: GitHubFactory | None = None,
    mirror_factory: MirrorFactory | None = None,
) -> str:
    """Reconcile open Bisect findings after a PR merges into the repository default branch."""
    make_mirrors = mirror_factory or (
        lambda token: MirrorManager(settings.mirrors_dir, settings.worktrees_dir, github_token=token)
    )
    with session_factory() as session:
        job = session.get(ReviewJob, job_id)
        if job is None:
            return "missing"
        repo = session.get(Repo, job.repo_id)
        if repo is None or "/" not in repo.full_name:
            job.status = "failed"
            job.completed_at = datetime.now(UTC)
            job.error_message = "Associated repository row no longer exists."
            session.commit()
            return "failed"
        repo_org_id = repo.org_id
        repo_inst_id = resolve_org_installation_id(session, repo=repo, settings=settings)
        run_settings = effective_settings(session, settings, org_id=repo_org_id)
        repo_id = repo.id
        repo_full_name = repo.full_name
        pr_number = job.pr_number
        merge_sha = job.head_sha
        triggered_by = job.triggered_by
        job_attempt = int(job.attempts or 0)
        job_was_claimed = job.status == "running" and job.locked_at is not None
        raw_hint = job.trigger_hint or "{}"
        if not run_settings.finding_reconcile_enabled:
            job.status = "completed"
            job.completed_at = datetime.now(UTC)
            job.error_message = "Post-merge finding reconciliation is disabled."
            session.commit()
            return "completed"
        auth_ok, auth_reason = check_trigger_authorized(
            triggered_by=triggered_by, pr_author=triggered_by, settings=run_settings
        )
        if not auth_ok:
            job.status = "completed"
            job.completed_at = datetime.now(UTC)
            job.error_message = auth_reason
            session.commit()
            return "completed"
        if run_settings.backend != "agy":
            budget_ok, budget_reason = check_org_spend_budget(
                session, run_settings, org_id=repo_org_id
            )
            if not budget_ok:
                job.status = "failed"
                job.completed_at = datetime.now(UTC)
                job.error_message = budget_reason
                session.commit()
                return "failed"

    try:
        hint_meta = json.loads(raw_hint) if raw_hint else {}
        if not isinstance(hint_meta, dict):
            hint_meta = {}
    except json.JSONDecodeError:
        hint_meta = {}

    gh = _open_worker_github_client(
        session_factory,
        settings,
        org_id=repo_org_id,
        installation_id=repo_inst_id,
        repositories=[repo_full_name.rsplit("/", 1)[-1]],
        gh_factory=gh_factory,
    )
    try:
        mirrors = make_mirrors(gh.token)
        heartbeat = _make_review_job_heartbeat(
            session_factory, job_id, expected_attempts=job_attempt
        )
        rec_summary = reconcile_merged_pr(
            session_factory,
            run_settings,
            repo_id=repo_id,
            pr_number=pr_number,
            merge_sha=merge_sha,
            hint_meta=hint_meta,
            gh=gh,
            mirrors=mirrors,
            on_progress=heartbeat,
        )
        logger.info(
            "Post-merge reconciliation %s#%d@%s: checked=%d before_merge=%d followup=%d still_open=%d skipped=%d threads_resolved=%d",
            repo_full_name,
            pr_number,
            rec_summary.target_sha[:7],
            rec_summary.checked,
            rec_summary.addressed_before_merge,
            rec_summary.addressed_followup,
            rec_summary.still_open,
            rec_summary.skipped,
            rec_summary.threads_resolved,
        )
        def _reconcile_still_owned(cur_job: ReviewJob | None) -> bool:
            if cur_job is None or int(cur_job.attempts or 0) != job_attempt:
                return False
            if job_was_claimed and (cur_job.status != "running" or cur_job.locked_at is None):
                return False
            return True

        with session_factory() as session:
            job = session.get(ReviewJob, job_id)
            if _reconcile_still_owned(job):
                assert job is not None
                job.status = "completed"
                job.completed_at = datetime.now(UTC)
                job.error_message = None
                session.commit()
                return "completed"
            if job is not None:
                logger.warning(
                    "Ignoring stale completion for reconcile job %d (attempt %d, current status=%s attempt=%d).",
                    job_id,
                    job_attempt,
                    job.status,
                    int(job.attempts or 0),
                )
                return "stale_attempt"
        return "completed"
    except Exception as exc:
        logger.exception(
            "Post-merge reconciliation job %d failed for %s#%d", job_id, repo_full_name, pr_number
        )
        final_status = "failed"
        with session_factory() as session:
            job = session.get(ReviewJob, job_id)
            still_owned = (
                job is not None
                and int(job.attempts or 0) == job_attempt
                and (not job_was_claimed or (job.status == "running" and job.locked_at is not None))
            )
            if still_owned:
                assert job is not None
                job.error_message = str(exc)[:2000]
                if job.attempts < settings.worker_max_attempts:
                    backoff_s = min(300, 15 * (2 ** max(0, (job.attempts or 1) - 1)))
                    job.status = "queued"
                    job.locked_at = None
                    job.heartbeat_at = None
                    job.next_attempt_at = datetime.now(UTC) + timedelta(seconds=backoff_s)
                    final_status = "requeued"
                else:
                    job.status = "failed"
                    job.completed_at = datetime.now(UTC)
                    job.next_attempt_at = None
                session.commit()
            elif job is not None:
                logger.warning(
                    "Ignoring stale failure for reconcile job %d (attempt %d, current status=%s attempt=%d).",
                    job_id,
                    job_attempt,
                    job.status,
                    int(job.attempts or 0),
                )
                final_status = "stale_attempt"
        return final_status
    finally:
        gh.close()


def _complete_check_run_safely(
    gh: GitHubClient,
    owner: str,
    name: str,
    check_run_id: int | None,
    *,
    conclusion: str,
    title: str,
    summary: str,
    details_url: str | None = None,
) -> None:
    if check_run_id is None:
        return
    try:
        gh.update_check_run(
            owner,
            name,
            check_run_id,
            status="completed",
            conclusion=conclusion,
            title=title,
            summary=summary,
            details_url=details_url,
        )
    except Exception as exc:
        logger.warning("Failed updating check run %s: %s", check_run_id, exc)


def _prefetch_pr_review_threads(
    gh: GitHubClient, owner: str, name: str, pr_number: int, repo_full_name: str
) -> list[dict[str, Any]]:
    """Fetch PR review threads from GitHub outside any open DB transaction."""
    try:
        return gh.list_pr_review_threads(owner, name, pr_number)
    except Exception as exc:
        logger.warning("Failed fetching review threads for %s#%d: %s", repo_full_name, pr_number, exc)
        return []


def _resolve_stacked_pull_requests_detached(
    *,
    session_factory: sessionmaker[Session],
    repo_full_name: str,
    pr_number: int,
    base_ref: str,
    head_ref: str,
    pr_title: str,
    pr_body: str | None,
    trigger_hint: str | None,
    gh: GitHubClient,
    mirrors: MirrorManager | None,
    max_results: int = 4,
    total_diff_budget: int = 14_000,
) -> list[StackedPullRequest]:
    """Resolve stacked sibling PRs without holding a DB session open across git/GitHub I/O."""
    with session_factory() as session:
        default_branch, nodes = _load_candidate_nodes_from_db(session, repo_full_name, as_of=None)
    if not nodes:
        return []

    referenced = extract_referenced_pr_numbers([pr_title, pr_body, trigger_hint], exclude=pr_number)
    related = _walk_branch_stack(
        pr_number=pr_number,
        base_ref=base_ref,
        head_ref=head_ref,
        default_branch=default_branch,
        nodes=nodes,
        referenced=referenced,
        max_results=max_results,
    )
    if not related:
        return []

    git_dir = None
    if mirrors is not None and hasattr(mirrors, "_mirror_path"):
        cand = mirrors._mirror_path(repo_full_name)
        if cand.exists():
            git_dir = cand

    results: list[StackedPullRequest] = []
    remaining_budget = total_diff_budget
    per_pr_cap = max(2_000, total_diff_budget // max(1, len(related)))
    for relation, node in related:
        cap = min(per_pr_cap, remaining_budget)
        head_sha = node.head_sha
        changed: list[str] = []
        diff_excerpt = ""
        if cap > 300:
            if git_dir is not None:
                try:
                    resolved_sha, changed, diff_excerpt = _git_sibling_diff(
                        git_dir,
                        mirrors.github_token if mirrors else gh.token,
                        node,
                        as_of=None,
                        max_chars=cap,
                    )
                    if resolved_sha:
                        head_sha = resolved_sha
                except Exception as exc:
                    logger.debug(
                        "Sibling git diff failed for %s#%d: %s", repo_full_name, node.number, exc
                    )
            else:
                changed, diff_excerpt = _rest_sibling_diff(
                    gh, repo_full_name, node.number, max_chars=cap
                )
        remaining_budget = max(0, remaining_budget - len(diff_excerpt))
        results.append(
            StackedPullRequest(
                number=node.number,
                relation=relation,
                title=node.title,
                author_login=node.author_login,
                base_ref=node.base_ref,
                head_ref=node.head_ref,
                head_sha=head_sha[:12] if head_sha else None,
                body_excerpt=(node.body or "").strip()[:600],
                changed_files=changed,
                diff_excerpt=diff_excerpt,
            )
        )
    return results


def process_review_job(
    session_factory: sessionmaker[Session],
    settings: Settings,
    job_id: int,
    *,
    gh_factory: GitHubFactory | None = None,
    mirror_factory: MirrorFactory | None = None,
    reviewer_factory: ReviewerFactory | None = None,
    use_per_job_heartbeat: bool = True,
) -> str:
    """Execute one claimed `ReviewJob` end-to-end and return its final job status."""
    with metering_session_scope(session_factory):
        return _process_review_job_impl(
            session_factory,
            settings,
            job_id,
            gh_factory=gh_factory,
            mirror_factory=mirror_factory,
            reviewer_factory=reviewer_factory,
            use_per_job_heartbeat=use_per_job_heartbeat,
        )


def _process_review_job_impl(
    session_factory: sessionmaker[Session],
    settings: Settings,
    job_id: int,
    *,
    gh_factory: GitHubFactory | None = None,
    mirror_factory: MirrorFactory | None = None,
    reviewer_factory: ReviewerFactory | None = None,
    use_per_job_heartbeat: bool = True,
) -> str:
    make_mirrors = mirror_factory or (
        lambda token: MirrorManager(settings.mirrors_dir, settings.worktrees_dir, github_token=token)
    )
    make_reviewer = reviewer_factory or create_reviewer

    # Dispatch non-review job types AFTER closing the outer DB session so no idle-in-transaction
    # Postgres connection is leaked across multi-minute LLM / git / GitHub work.
    with session_factory() as session:
        job = session.get(ReviewJob, job_id)
        if job is None:
            return "missing"
        trigger_type = job.trigger_type

    if trigger_type == "teach_rule":
        return _process_teach_rule_job(
            session_factory, settings, job_id, gh_factory=gh_factory
        )
    if trigger_type == "thread_reply":
        return _process_thread_reply_job(
            session_factory,
            settings,
            job_id,
            gh_factory=gh_factory,
            mirror_factory=mirror_factory,
        )
    if trigger_type in ("fix_pr", "fix_ci"):
        return _process_pr_fix_job(
            session_factory,
            settings,
            job_id,
            gh_factory=gh_factory,
            mirror_factory=mirror_factory,
        )
    if trigger_type == "ci_diagnosis":
        return _process_ci_diagnosis_job(
            session_factory,
            settings,
            job_id,
            gh_factory=gh_factory,
        )
    if trigger_type == "preview_smoke":
        return _process_preview_smoke_job(
            session_factory,
            settings,
            job_id,
            gh_factory=gh_factory,
        )
    if trigger_type == RECONCILE_TRIGGER_TYPE:
        return _process_reconcile_merged_pr_job(
            session_factory,
            settings,
            job_id,
            gh_factory=gh_factory,
            mirror_factory=mirror_factory,
        )

    early_status: str | None = None
    budget_reason: str | None = None
    entitlement_reason: str | None = None
    with session_factory() as session:
        job = session.get(ReviewJob, job_id)
        if job is None:
            return "missing"
        repo = session.get(Repo, job.repo_id)
        if repo is None:
            job.status = "failed"
            job.completed_at = datetime.now(UTC)
            job.error_message = "Associated repository row no longer exists."
            session.commit()
            return "failed"
        repo_id = repo.id
        repo_org_id = repo.org_id
        repo_org_login, repo_account_type = _resolve_repo_org_context(session, repo, settings)
        repo_inst_id = resolve_org_installation_id(session, repo=repo, settings=settings)
        repo_full_name = repo.full_name
        pr_number = job.pr_number
        job_triggered_by = job.triggered_by
        shadow_mode = job.shadow_mode
        initial_head_sha = job.head_sha
        initial_check_run_id = job.check_run_id
        owner, name = repo_full_name.split("/", 1)
        if _has_newer_job(session, job):
            job.status = "superseded"
            job.completed_at = datetime.now(UTC)
            job.error_message = "Superseded before start by a newer review job."
            session.commit()
            early_status = "superseded"
        else:
            # Admin override of the review backend (settings dashboard) wins over BISECT_BACKEND.
            run_settings = effective_settings(session, settings, org_id=repo_org_id)
            job_started_at = job.locked_at or datetime.now(UTC)
            job_attempt = int(job.attempts or 0)
            job_was_claimed = job.status == "running" and job.locked_at is not None

            # Defense-in-depth hosted SaaS entitlement enforcement (trial/billing/daily cap/concurrency).
            if settings.deployment_mode == "saas":
                org_row = (
                    session.get(Organization, repo_org_id)
                    if repo_org_id is not None
                    else None
                )
                entitled, entitlement_reason = check_org_saas_entitlement(
                    session, org_row, settings, exclude_job_id=job_id
                )
                if not entitled:
                    job.status = "failed"
                    job.completed_at = datetime.now(UTC)
                    job.error_message = entitlement_reason
                    session.commit()
                    early_status = "entitlement_failed"

            # API daily/monthly USD caps apply to API-billed runs; CLI plan runs are
            # bounded by Antigravity plan quota (and re-check the API budget if they fall back).
            if early_status is None and run_settings.backend != "agy":
                budget_ok, budget_reason = check_org_spend_budget(
                    session, run_settings, org_id=repo_org_id
                )
                if not budget_ok:
                    job.status = "failed"
                    job.completed_at = datetime.now(UTC)
                    job.error_message = budget_reason
                    session.commit()
                    early_status = "budget_failed"

    make_gh = lambda: _open_worker_github_client(  # noqa: E731
        session_factory,
        settings,
        org_id=repo_org_id,
        installation_id=repo_inst_id,
        repositories=[name],
        gh_factory=gh_factory,
    )

    if early_status == "superseded":
        if not shadow_mode and initial_check_run_id is not None:
            gh_cancel = make_gh()
            try:
                _complete_check_run_safely(
                    gh_cancel,
                    owner,
                    name,
                    initial_check_run_id,
                    conclusion="cancelled",
                    title="Superseded by newer review",
                    summary="A newer review job was queued before this run started.",
                )
            finally:
                gh_cancel.close()
        return "superseded"

    if early_status == "entitlement_failed":
        if not shadow_mode and initial_check_run_id is not None:
            gh_ent = make_gh()
            try:
                _complete_check_run_safely(
                    gh_ent,
                    owner,
                    name,
                    initial_check_run_id,
                    conclusion="action_required",
                    title="Bisect review paused (plan limit)",
                    summary=entitlement_reason or "Hosted SaaS plan limit reached.",
                )
            finally:
                gh_ent.close()
        publish_coordinator_event(
            repo_org_id,
            "review_job.failed",
            {
                "job_id": job_id,
                "repo": repo_full_name,
                "pr_number": pr_number,
                "status": "failed",
                "reason": entitlement_reason,
            },
            settings,
        )
        return "failed"

    if early_status == "budget_failed":
        if not shadow_mode and initial_check_run_id is not None:
            gh_budget = make_gh()
            try:
                _complete_check_run_safely(
                    gh_budget,
                    owner,
                    name,
                    initial_check_run_id,
                    conclusion="failure",
                    title="Bisect review paused (budget limit)",
                    summary=budget_reason or "Spend budget limit reached.",
                )
            finally:
                gh_budget.close()
        post_slack_notice(
            settings.slack_webhook_url,
            f":warning: `bisect` paused review for `{repo_full_name}#{pr_number}`: {budget_reason}",
        )
        return "failed"

    publish_coordinator_event(
        repo_org_id,
        "review_job.started",
        {
            "job_id": job_id,
            "repo": repo_full_name,
            "pr_number": pr_number,
            "head_sha": initial_head_sha,
        },
        settings,
    )

    check_run_id: int | None = initial_check_run_id
    trigger_comment_id: int | None = None
    trigger_comment_kind: str | None = None
    eyes_reaction: tuple[str, int] | None = None
    should_clear_eyes = True
    kb_reader: Any = None
    gh = make_gh()
    try:
        pr_data = gh.get_pull_request(owner, name, pr_number)
        pr_state = str(pr_data.get("state") or "open").upper()
        pr_author = str((pr_data.get("user") or {}).get("login") or "ghost")
        base_sha = str((pr_data.get("base") or {}).get("sha") or "")
        live_head_sha = str((pr_data.get("head") or {}).get("sha") or "")
        head_sha = live_head_sha if live_head_sha else initial_head_sha

        pr_closed_state: str | None = None
        auth_fail_reason: str | None = None
        has_prior_findings = False
        pr_is_merged = False
        with session_factory() as session:
            job = session.get(ReviewJob, job_id)
            repo = session.get(Repo, job.repo_id) if job else None
            assert job is not None and repo is not None
            pr_row = upsert_pr_from_rest(session, repo, pr_data)
            pr_id = pr_row.id
            pr_is_merged = pr_row.state == "MERGED"

            if pr_state != "OPEN" or pr_row.state != "OPEN":
                job.status = "superseded"
                job.completed_at = datetime.now(UTC)
                job.error_message = f"PR is no longer open ({pr_row.state})."
                session.commit()
                pr_closed_state = pr_row.state
            else:
                auth_ok, auth_reason = check_trigger_authorized(
                    triggered_by=job.triggered_by, pr_author=pr_author, settings=run_settings
                )
                if not auth_ok:
                    job.status = "failed"
                    job.completed_at = datetime.now(UTC)
                    job.error_message = auth_reason
                    session.commit()
                    auth_fail_reason = auth_reason or "Review authorization required."
                else:
                    prior_check_run_id = job.check_run_id
                    prev_job_head_sha = job.head_sha
                    job.head_sha = head_sha
                    prev_run = session.scalar(
                        select(BotReviewRun)
                        .where(
                            BotReviewRun.repo_id == repo.id,
                            BotReviewRun.pr_number == pr_number,
                            BotReviewRun.source == "bisect",
                            BotReviewRun.shadow_mode.is_(shadow_mode),
                            BotReviewRun.status == "completed",
                        )
                        .order_by(BotReviewRun.id.desc())
                        .limit(1)
                    )
                    prev_reviewed_sha = prev_run.head_sha if prev_run else None
                    if prev_reviewed_sha == head_sha:
                        prev_reviewed_sha = None
                    prev_conversation_id = prev_run.conversation_id if prev_run else None
                    preferred_summary_id = prev_run.summary_comment_id if prev_run else None
                    round_number = (prev_run.round_number + 1) if prev_run else 1
                    active_rule_rows = load_matching_rules(
                        session, repo.id, org_id=repo_org_id, settings=run_settings
                    )
                    # Detach lightweight rule specs before leaving the session so glob filtering works inside worktree.
                    active_rule_specs: list[tuple[int, str, str, list[str]]] = [
                        (r.id, r.title, r.body, normalize_file_globs(r.file_globs))
                        for r in active_rule_rows
                    ]
                    has_prior_findings = (
                        session.scalar(
                            select(BotFinding.id)
                            .where(
                                BotFinding.repo_id == repo.id,
                                BotFinding.pr_number == pr_number,
                                BotFinding.source == "bisect",
                            )
                            .limit(1)
                        )
                        is not None
                    )
                    has_effort_override = job.effort_override in ("low", "medium", "high", "xhigh")
                    if has_effort_override:
                        thinking_level = job.effort_override
                    elif repo.thinking_level in ("auto", "low", "medium", "high", "xhigh"):
                        thinking_level = repo.thinking_level
                    else:
                        thinking_level = settings.default_thinking_level
                    repo_strictness = (
                        repo.strictness_level
                        if getattr(repo, "strictness_level", None) in ("low", "medium", "high")
                        else "medium"
                    )
                    repo_swarm_mode = (
                        repo.swarm_mode
                        if getattr(repo, "swarm_mode", None) in ("off", "auto", "always")
                        else "off"
                    )
                    repo_summary_settings = sanitize_summary_settings(
                        getattr(repo, "summary_settings", None)
                    )
                    repo_routing_rules = sanitize_routing_rules(
                        getattr(repo, "routing_rules", None)
                    )
                    repo_runtime_verify_enabled = bool(
                        getattr(repo, "runtime_verify_enabled", False)
                    )
                    repo_auto_request_reviewers = bool(
                        getattr(repo, "auto_request_reviewers", False)
                    )
                    repo_require_human_paths = list(repo.require_human_paths or [])
                    repo_auto_merge_enabled = bool(repo.auto_merge_enabled)
                    repo_auto_approve_on_5 = bool(repo.auto_approve_on_5)
                    repo_strict_5_gated = is_repo_strict_5_gated(
                        reviews_enabled=repo.reviews_enabled,
                        trigger_mode=repo.trigger_mode,
                        auto_merge_enabled=repo_auto_merge_enabled,
                        auto_approve_on_5=repo_auto_approve_on_5,
                    )
                    cluster_context_block, cluster_siblings = load_cluster_sibling_kb_context(
                        session, settings, repo.id
                    )
                    linear_cfg = (
                        None
                        if is_multi_org_strict(session, settings)
                        else resolve_linear_config(session, settings)
                    )
                    wants_auto_merge_method = bool(
                        repo.auto_merge_enabled
                        and (repo.merge_method or "").strip().upper() == "AUTO"
                    )
                    trigger_comment_id = job.trigger_comment_id
                    trigger_comment_kind = job.trigger_comment_kind
                    triggered_by = job.triggered_by
                    trigger_hint = job.trigger_hint
                    prereview_row = session.scalar(
                        select(LocalPrereview)
                        .where(
                            LocalPrereview.repo_id == repo.id,
                            func.lower(LocalPrereview.head_sha) == head_sha.lower(),
                        )
                        .order_by(LocalPrereview.id.desc())
                        .limit(1)
                    )
                    local_prereview_payload: dict[str, Any] | None = (
                        {
                            "id": prereview_row.id,
                            "pr_number": prereview_row.pr_number,
                            "branch": prereview_row.branch,
                            "head_sha": prereview_row.head_sha,
                            "tree_sha": prereview_row.tree_sha,
                            "reviewer_login": prereview_row.reviewer_login,
                            "client_name": prereview_row.client_name,
                            "model_name": prereview_row.model_name,
                            "lenses_completed": list(prereview_row.lenses_completed or []),
                            "verifier_completed": prereview_row.verifier_completed,
                            "prechecks_run": prereview_row.prechecks_run,
                            "precheck_warnings_count": prereview_row.precheck_warnings_count,
                            "files_reviewed": list(prereview_row.files_reviewed or []),
                            "kb_docs_read": list(prereview_row.kb_docs_read or []),
                            "issues_found_and_fixed": list(
                                prereview_row.issues_found_and_fixed or []
                            ),
                            "remaining_findings": list(prereview_row.remaining_findings or []),
                            "local_confidence_score": prereview_row.local_confidence_score,
                            "notes": prereview_row.notes,
                            "created_at": prereview_row.created_at.isoformat(),
                        }
                        if prereview_row is not None
                        else None
                    )
                    kb_reader = load_kb_reader(
                        session, settings, repo_id=repo.id, repo_full_name=repo_full_name
                    )
                    session.commit()

        if pr_closed_state is not None:
            if not shadow_mode and check_run_id is not None:
                _complete_check_run_safely(
                    gh,
                    owner,
                    name,
                    check_run_id,
                    conclusion="cancelled",
                    title="Pull request no longer open",
                    summary=f"Review cancelled because the PR is `{pr_closed_state}`.",
                )
            return "superseded"

        if auth_fail_reason is not None:
            if not shadow_mode and check_run_id is not None:
                _complete_check_run_safely(
                    gh,
                    owner,
                    name,
                    check_run_id,
                    conclusion="action_required",
                    title="Review authorization required",
                    summary=auth_fail_reason,
                )
            return "failed"

        prior_threads: list[PriorThread] = []
        existing_fingerprints: set[str] = set()
        if has_prior_findings:
            prefetched_threads = _prefetch_pr_review_threads(
                gh, owner, name, pr_number, repo_full_name
            )
            with session_factory() as session:
                repo = session.get(Repo, repo_id)
                if repo is not None:
                    prior_threads, _ = reconcile_prior_threads(
                        session,
                        gh,
                        repo,
                        pr_number,
                        pr_merged=pr_is_merged,
                        prefetched_threads=prefetched_threads,
                    )
                    existing_fingerprints = set(
                        session.scalars(
                            select(BotFinding.fingerprint).where(
                                BotFinding.repo_id == repo.id,
                                BotFinding.pr_number == pr_number,
                                BotFinding.source == "bisect",
                                BotFinding.status.in_(("open", "dismissed")),
                            )
                        ).all()
                    )
                    session.commit()

        if not shadow_mode:
            if trigger_comment_id is not None:
                eyes_reaction = _react_to_comment_safely(
                    gh,
                    owner,
                    name,
                    trigger_comment_id,
                    "eyes",
                    comment_kind=trigger_comment_kind,
                )
            if prior_check_run_id is not None and prev_job_head_sha == head_sha:
                check_run_id = prior_check_run_id
                try:
                    gh.update_check_run(
                        owner,
                        name,
                        check_run_id,
                        status="in_progress",
                        title="Reviewing pull request…",
                        summary=f"Running `bisect` round {round_number} on `{head_sha[:7]}`.",
                    )
                except Exception as exc:
                    logger.warning("Could not transition check run %s to in_progress: %s", check_run_id, exc)
                    check_run_id = None
            else:
                if prior_check_run_id is not None:
                    _complete_check_run_safely(
                        gh,
                        owner,
                        name,
                        prior_check_run_id,
                        conclusion="cancelled",
                        title="Superseded by newer commit",
                        summary=f"Retrying review on newer commit `{head_sha[:7]}`.",
                    )
                check_run_id = None
            if check_run_id is None:
                try:
                    cr = gh.create_check_run(
                        owner,
                        name,
                        name=CHECK_RUN_NAME,
                        head_sha=head_sha,
                        status="in_progress",
                        title="Reviewing pull request…",
                        summary=f"Running `bisect` round {round_number} on `{head_sha[:7]}`.",
                    )
                    check_run_id = int(cr["id"]) if cr.get("id") is not None else None
                    if check_run_id is not None:
                        with session_factory() as session:
                            job = session.get(ReviewJob, job_id)
                            if job is not None:
                                job.check_run_id = check_run_id
                                session.commit()
                except Exception as exc:
                    logger.warning("Could not create in-progress check run: %s", exc)

        ablation = replace(
            ABLATION_PRESETS["A4"],
            thinking_level=thinking_level,  # type: ignore[arg-type]
            strictness_level=repo_strictness,  # type: ignore[arg-type]
            swarm_mode=repo_swarm_mode,  # type: ignore[arg-type]
            run_specialist_pass=settings.enable_specialist_pass,
        )
        pr_base_ref = str((pr_data.get("base") or {}).get("ref") or "main")
        pr_head_ref = str((pr_data.get("head") or {}).get("ref") or "")
        pr_labels_list = [
            str(lbl["name"])
            for lbl in (pr_data.get("labels") or [])
            if isinstance(lbl, dict) and lbl.get("name")
        ]
        extra_context_blocks: list[str] = []
        if cluster_context_block:
            extra_context_blocks.append(cluster_context_block)
        linear_issue_ids: list[str] = []
        if linear_cfg is not None and linear_cfg.enabled and linear_cfg.api_key:
            linear_ids = extract_linear_identifiers(
                [pr_head_ref, str(pr_data.get("title") or ""), pr_data.get("body")],
                allowed_prefixes=linear_cfg.team_prefixes,
            )
            if linear_ids:
                fetched_linear = fetch_linear_issues(linear_cfg.api_key, linear_ids)
                if fetched_linear:
                    linear_issue_ids = [i.identifier for i in fetched_linear]
                    extra_context_blocks.append(format_linear_issues_block(fetched_linear))
        mirrors = make_mirrors(gh.token)
        stacked_prs = []
        try:
            stacked_prs = _resolve_stacked_pull_requests_detached(
                session_factory=session_factory,
                repo_full_name=repo_full_name,
                pr_number=pr_number,
                base_ref=str((pr_data.get("base") or {}).get("ref") or "main"),
                head_ref=str((pr_data.get("head") or {}).get("ref") or ""),
                pr_title=str(pr_data.get("title") or ""),
                pr_body=pr_data.get("body"),
                trigger_hint=trigger_hint,
                gh=gh,
                mirrors=mirrors if hasattr(mirrors, "_mirror_path") else None,
            )
        except Exception as exc:
            logger.debug("Stacked PR lookup skipped for %s#%d: %s", repo_full_name, pr_number, exc)

        allowed_merge_methods = (
            _fetch_allowed_merge_methods(gh, owner, name, pr_data)
            if (not shadow_mode and wants_auto_merge_method)
            else None
        )
        choose_merge_method = bool(
            not shadow_mode
            and wants_auto_merge_method
            and (allowed_merge_methods is None or len(allowed_merge_methods) > 1)
        )
        matched_rule_rows: list[Rule] = []
        runtime_verify_results: list[dict[str, Any]] = []
        suggested_reviewers: dict[str, Any] | None = None
        with mirrors.checkout_worktree(
            repo_full_name,
            base_sha=base_sha,
            head_sha=head_sha,
            prev_reviewed_sha=prev_reviewed_sha,
            pr_number=pr_number,
        ) as sandbox:
            sandbox_changed = (
                sandbox.list_changed_files() if hasattr(sandbox, "list_changed_files") else None
            )
            if repo_runtime_verify_enabled and sandbox_changed and hasattr(sandbox, "root"):
                runtime_verify_results = run_worktree_verification(sandbox.root, sandbox_changed)
                rv_block = format_runtime_verification_block(runtime_verify_results)
                if rv_block:
                    extra_context_blocks.append(rv_block)
            if repo_require_human_paths and sandbox_changed and hasattr(sandbox, "root"):
                protected_hits = [
                    f
                    for f in sandbox_changed
                    if any(_path_matches(f, pat) for pat in repo_require_human_paths)
                ]
                if protected_hits:
                    suggested_reviewers = suggest_human_reviewers(
                        sandbox.root,
                        protected_hits,
                        pr_author=pr_author,
                    )
            matched_rule_rows = [
                Rule(id=rid, title=rtitle, body=rbody, file_globs=rglobs)
                for rid, rtitle, rbody, rglobs in active_rule_specs
                if rule_matches_files(rglobs, sandbox_changed)
            ]
            custom_rules = [format_rule_for_prompt(r) for r in matched_rule_rows]
            heartbeat = (
                _make_review_job_heartbeat(session_factory, job_id, expected_attempts=job_attempt)
                if use_per_job_heartbeat
                else None
            )
            if heartbeat is not None:
                heartbeat("worktree_ready")
            review_kwargs: dict[str, Any] = {
                "repo_full_name": repo_full_name,
                "pr_number": pr_number,
                "pr_title": str(pr_data.get("title") or ""),
                "pr_body": pr_data.get("body"),
                "trigger_hint": trigger_hint,
                "prev_reviewed_sha": prev_reviewed_sha,
                "prev_conversation_id": prev_conversation_id,
                "round_number": round_number,
                "prior_threads": prior_threads,
                "stacked_prs": stacked_prs,
                "custom_rules": custom_rules,
                "extra_context_blocks": extra_context_blocks,
                "routing_rules": [] if has_effort_override else repo_routing_rules,
                "pr_base_ref": pr_base_ref,
                "pr_head_ref": pr_head_ref,
                "pr_labels": pr_labels_list,
                "pr_author_login": pr_author,
                "kb_reader": kb_reader,
                "local_prereview": local_prereview_payload,
                "choose_merge_method": choose_merge_method,
                "allowed_merge_methods": allowed_merge_methods,
                "ablation": ablation,
                "on_progress": heartbeat,
            }
            try:
                reviewer = make_reviewer(run_settings)
                result: ReviewResult = reviewer.review(sandbox, **review_kwargs)
            except Exception as agy_exc:
                location_blocked = isinstance(
                    agy_exc, AgyLocationUnsupportedError
                ) or is_agy_location_unsupported_error(str(agy_exc))
                if location_blocked:
                    record_agy_egress_recycle("location_unsupported")
                fallback_model: str | None = None
                can_fallback = False
                if run_settings.backend == "agy" and run_settings.agy_fallback_to_api:
                    fallback_model = LlmClient(run_settings).resolve_preferred_model(
                        run_settings.review_model
                    )
                    can_fallback = bool(run_settings.resolve_api_key_for_model(fallback_model))
                fallback_provider = (
                    infer_provider_for_model(fallback_model, default=run_settings.llm_provider)
                    if fallback_model
                    else None
                )
                can_recycle_host = bool(settings.cloudflare_coordinator_url.strip())
                max_geo_attempts = max(1, int(settings.worker_max_attempts)) + 2
                if location_blocked and can_fallback and (
                    fallback_provider == "gemini"
                    or (can_recycle_host and job_attempt < max_geo_attempts)
                ):
                    logger.warning(
                        "Review backend (%s) hit host egress geo-block for %s#%d (%s); "
                        "skipping same-host API fallback so the worker can recycle and retry on a healthy slot.",
                        run_settings.backend,
                        repo_full_name,
                        pr_number,
                        str(agy_exc)[:300],
                    )
                    raise
                if not can_fallback or not fallback_model:
                    raise
                with session_factory() as budget_session:
                    fb_budget_ok, fb_budget_reason = check_org_spend_budget(
                        budget_session, run_settings, org_id=repo_org_id
                    )
                if not fb_budget_ok:
                    raise RuntimeError(
                        f"Antigravity CLI failed ({str(agy_exc)[:300]}); "
                        f"API backup skipped: {fb_budget_reason}"
                    ) from agy_exc
                logger.warning(
                    "Antigravity CLI review failed for %s#%d (%s); falling back to API (%s) on the same run.",
                    repo_full_name,
                    pr_number,
                    str(agy_exc)[:300],
                    fallback_model,
                )
                api_updates: dict[str, Any] = {"backend": "gemini-api"}
                if fallback_model != run_settings.review_model:
                    api_updates["review_model"] = fallback_model
                    api_updates["llm_provider"] = infer_provider_for_model(
                        fallback_model, default=run_settings.llm_provider
                    )
                api_settings = run_settings.model_copy(update=api_updates)
                fallback_kwargs = {**review_kwargs, "prev_conversation_id": None}
                try:
                    fallback_reviewer = make_reviewer(api_settings)
                    result = fallback_reviewer.review(sandbox, **fallback_kwargs)
                except Exception as api_exc:
                    raise RuntimeError(
                        f"Antigravity CLI failed ({str(agy_exc)[:300]}); "
                        f"API fallback ({fallback_model}) also failed ({api_exc})"
                    ) from api_exc
                result.fallback_from_backend = "agy"
                result.fallback_reason = str(agy_exc).strip()[:500]
            if heartbeat is not None:
                heartbeat("publishing")

        def _attempt_still_owned(cur_job: ReviewJob | None) -> bool:
            if cur_job is None or int(cur_job.attempts or 0) != job_attempt:
                return False
            if job_was_claimed and (cur_job.status != "running" or cur_job.locked_at is None):
                return False
            return True

        superseded_mid_run = False
        reclaimed_mid_run = False
        with session_factory() as session:
            job_check = session.get(ReviewJob, job_id)
            if job_check is not None and not _attempt_still_owned(job_check):
                logger.warning(
                    "Skipping publish for reclaimed job %d (attempt %d, current status=%s attempt=%d).",
                    job_id,
                    job_attempt,
                    job_check.status,
                    int(job_check.attempts or 0),
                )
                reclaimed_mid_run = True
            elif job_check is not None and _has_newer_job(session, job_check):
                job_check.status = "superseded"
                job_check.completed_at = datetime.now(UTC)
                job_check.error_message = "Superseded while running by a newer review job."
                session.commit()
                superseded_mid_run = True
        if reclaimed_mid_run:
            should_clear_eyes = False
            return "stale_attempt"
        if superseded_mid_run:
            _complete_check_run_safely(
                gh,
                owner,
                name,
                check_run_id,
                conclusion="skipped",
                title="Superseded by newer review",
                summary="A newer commit or review trigger queued while this run was in flight.",
            )
            return "superseded"

        new_findings: list[tuple[CandidateFinding, str]] = []
        seen_fps = set(existing_fingerprints)
        for finding in result.findings:
            fp = make_finding_fingerprint(finding.path, finding.title, finding.start_line)
            if fp in seen_fps:
                continue
            seen_fps.add(fp)
            new_findings.append((finding, fp))

        resolved_titles = {t.strip().lower() for t in result.resolved_prior_titles if t.strip()}
        local_prereview_by = (
            str(local_prereview_payload["reviewer_login"]).strip() or None
            if local_prereview_payload
            else None
        )
        tip_candidate_login = _mcp_tip_candidate_login(
            pr_data,
            repo_full_name=repo_full_name,
            public_url=settings.public_url,
            shadow_mode=shadow_mode,
            has_local_prereview=local_prereview_payload is not None,
            thinking_level=result.thinking_level,
        )
        author_has_mcp: bool | None = None
        open_prior_count = 0
        post_reconcile_threads: list[dict[str, Any]] | None = None
        needs_post_reconcile = not shadow_mode and (
            round_number > 1
            or repo_auto_merge_enabled
            or repo_auto_approve_on_5
            or repo_strict_5_gated
        )
        if needs_post_reconcile:
            with session_factory() as session:
                has_any_findings = (
                    session.scalar(
                        select(BotFinding.id)
                        .where(
                            BotFinding.repo_id == repo_id,
                            BotFinding.pr_number == pr_number,
                            BotFinding.source == "bisect",
                        )
                        .limit(1)
                    )
                    is not None
                )
            if has_any_findings:
                post_reconcile_threads = _prefetch_pr_review_threads(
                    gh, owner, name, pr_number, repo_full_name
                )
        with session_factory() as session:
            repo = session.get(Repo, repo_id)
            if repo is not None:
                if needs_post_reconcile and post_reconcile_threads is not None:
                    reconcile_prior_threads(
                        session,
                        gh,
                        repo,
                        pr_number,
                        prefetched_threads=post_reconcile_threads,
                    )
                    session.flush()
                open_prior_rows = session.scalars(
                    select(BotFinding).where(
                        BotFinding.repo_id == repo.id,
                        BotFinding.pr_number == pr_number,
                        BotFinding.source == "bisect",
                        BotFinding.status == "open",
                    )
                ).all()
                open_prior_count = sum(
                    1 for pf in open_prior_rows if pf.title.strip().lower() not in resolved_titles
                )
                if tip_candidate_login is not None:
                    author_has_mcp = _user_has_bisect_mcp(session, tip_candidate_login)
                if is_cli_plan_run(result.backend, billing_mode=result.billing_mode):
                    attribute_cli_run_quota(
                        session,
                        result,
                        started_at=job_started_at,
                        completed_at=datetime.now(UTC),
                        active_job_id=job_id,
                    )
                session.commit()

        mcp_prereview_tip: McpPrereviewTipMode | None = None
        if (
            tip_candidate_login is not None
            and author_has_mcp is not None
            and _is_author_org_member(
                gh,
                repo_org_login,
                pr_data,
                tip_candidate_login,
                account_type=repo_account_type,
            )
        ):
            mcp_prereview_tip = "remind" if author_has_mcp else "install"
        if result.mermaid_diagram:
            result.mermaid_diagram = sanitize_pr_mermaid_diagram(result.mermaid_diagram)
        if (
            not shadow_mode
            and repo_auto_request_reviewers
            and suggested_reviewers
            and suggested_reviewers.get("reviewers")
        ):
            existing_req = {
                str(u.get("login") or "").strip().lower()
                for u in (pr_data.get("requested_reviewers") or [])
                if isinstance(u, dict)
            }
            to_request = [
                u for u in suggested_reviewers["reviewers"] if u.strip().lower() not in existing_req
            ]
            if to_request:
                try:
                    gh.request_pull_request_reviewers(owner, name, pr_number, to_request)
                    suggested_reviewers = {**suggested_reviewers, "auto_requested": True}
                except Exception as exc:
                    logger.warning(
                        "Could not auto-request suggested reviewers on %s#%d: %s",
                        repo_full_name,
                        pr_number,
                        exc,
                    )
        summary_markdown = render_summary_comment(
            result,
            public_url=settings.public_url,
            repo_full_name=repo_full_name,
            pr_number=pr_number,
            open_prior_count=open_prior_count,
            local_prereview_by=local_prereview_by,
            mcp_prereview_tip=mcp_prereview_tip,
            summary_settings=repo_summary_settings,
            suggested_reviewers=suggested_reviewers,
        )
        summary_comment_id: int | None = None
        posted_inline: dict[int, tuple[int, str]] = {}
        if not shadow_mode:
            summary_comment_id = _upsert_summary_comment(
                gh,
                owner,
                name,
                pr_number,
                summary_markdown,
                preferred_comment_id=preferred_summary_id,
            )
            if repo_summary_settings.get("update_pr_description") and result.summary_bullets:
                try:
                    # Re-fetch live PR body so we never clobber author edits made during review.
                    fresh_pr = gh.get_pull_request(owner, name, pr_number)
                    live_body = fresh_pr.get("body") if isinstance(fresh_pr, dict) else pr_data.get("body")
                    updated_body = merge_pr_description_summary(
                        live_body,
                        summary_bullets=result.summary_bullets,
                        confidence_score=result.confidence_score,
                        impact_level=result.impact_level,
                    )
                    if updated_body and updated_body != (live_body or ""):
                        gh.update_pull_request(owner, name, pr_number, body=updated_body)
                except Exception as exc:
                    logger.debug(
                        "Could not update PR description summary on %s#%d: %s",
                        repo_full_name,
                        pr_number,
                        exc,
                    )
            posted_inline = _publish_inline_findings(
                gh,
                owner,
                name,
                pr_number,
                head_sha,
                [item[0] for item in new_findings],
            )

        now = datetime.now(UTC)
        with session_factory() as session:
            job = session.get(ReviewJob, job_id)
            repo = session.get(Repo, job.repo_id) if job else None
            assert job is not None and repo is not None

            if resolved_titles:
                open_prior = session.scalars(
                    select(BotFinding).where(
                        BotFinding.repo_id == repo.id,
                        BotFinding.pr_number == pr_number,
                        BotFinding.source == "bisect",
                        BotFinding.status == "open",
                    )
                ).all()
                for pf in open_prior:
                    if pf.title.strip().lower() in resolved_titles:
                        pf.status = "addressed"
                        pf.status_reason = "cleared_on_rereview"

            full_trace_json: dict[str, Any] = {
                "ablation": result.ablation,
                "billing_mode": result.billing_mode,
                "cli_weekly_usage_pct": result.cli_weekly_usage_pct,
                "cli_5h_usage_pct": result.cli_5h_usage_pct,
                "cli_usage_method": result.cli_usage_method,
                "cli_quota_before": result.cli_quota_before,
                "cli_quota_after": result.cli_quota_after,
                "effort_reason": result.effort_reason,
                "fallback_from_backend": result.fallback_from_backend,
                "fallback_reason": result.fallback_reason,
                "local_prereview_id": (
                    local_prereview_payload["id"] if local_prereview_payload else None
                ),
                "local_prereview_by": (
                    local_prereview_payload["reviewer_login"]
                    if local_prereview_payload
                    else None
                ),
                "kb_docs_loaded": result.kb_docs_loaded,
                "rule_files_loaded": result.rule_files_loaded,
                "cluster_siblings_loaded": cluster_siblings,
                "linear_issues_loaded": linear_issue_ids,
                "strictness_level": repo_strictness,
                "swarm_mode": repo_swarm_mode,
                **(
                    {
                        "specialist_status": result.specialist_status,
                        "specialist_error": result.specialist_error,
                    }
                    if result.specialist_status is not None
                    else {}
                ),
                "assessed_risks": [r.model_dump() for r in result.assessed_risks[:6]],
                "code_tour": [s.model_dump() for s in result.code_tour[:8]],
                "runtime_verify": runtime_verify_results,
                "suggested_reviewers": suggested_reviewers,
                "dropped_findings": result.dropped_findings,
                "turns": [t.model_dump() for t in result.traces],
            }
            run = BotReviewRun(
                source="bisect",
                external_id=f"job-{job.id}",
                repo_id=repo.id,
                pull_request_id=pr_id,
                pr_number=pr_number,
                pr_author_login=pr_author,
                triggered_by=triggered_by,
                trigger_comment_id=trigger_comment_id,
                trigger_hint=trigger_hint,
                round_number=round_number,
                base_sha=base_sha,
                head_sha=head_sha,
                prev_reviewed_sha=prev_reviewed_sha,
                shadow_mode=shadow_mode,
                status="completed",
                confidence_score=result.confidence_score,
                impact_level=result.impact_level,
                summary_markdown=summary_markdown,
                mermaid_diagram=result.mermaid_diagram,
                summary_comment_id=summary_comment_id,
                backend=result.backend,
                conversation_id=result.conversation_id,
                model=result.model,
                thinking_level=result.thinking_level,
                turns_used=result.turns_used,
                prompt_tokens=result.prompt_tokens,
                cached_tokens=result.cached_tokens,
                output_tokens=result.output_tokens,
                thinking_tokens=result.thinking_tokens,
                cost_usd=result.cost_usd,
                latency_ms=result.latency_ms,
                budget_exhausted=result.budget_exhausted,
                verifier_completed=result.verifier_completed,
                injection_detected=result.injection_detected,
                trace_json=full_trace_json,
                started_at=job_started_at,
                completed_at=now,
            )
            session.add(run)
            session.flush()
            run_id = run.id
            if (
                is_cli_plan_run(result.backend, billing_mode=result.billing_mode)
                and result.cli_quota_after is not None
            ):
                refresh_settled_window_calibration(
                    session, result.cli_quota_after, exclude_job_id=job_id
                )

            for idx, (finding, fp) in enumerate(new_findings):
                gh_cid, gh_url = posted_inline.get(idx, (None, ""))
                matched_rule_id = resolve_rule_id_from_ref(finding.rule_ref, matched_rule_rows)
                session.add(
                    BotFinding(
                        source="bisect",
                        external_id=f"job-{job.id}-{idx}",
                        run_id=run.id,
                        repo_id=repo.id,
                        pull_request_id=pr_id,
                        pr_number=pr_number,
                        pr_author_login=pr_author,
                        rule_id=matched_rule_id,
                        kb_doc_path=finding.kb_doc_path,
                        fingerprint=fp,
                        path=finding.path,
                        start_line=finding.start_line,
                        end_line=finding.end_line,
                        severity=finding.severity,
                        is_security=finding.is_security,
                        title=finding.title,
                        body=finding.body,
                        verification_note=finding.verification_note,
                        suggested_fix=finding.suggested_fix,
                        status="open",
                        status_reason="posted" if not shadow_mode else "shadow",
                        thread_resolved=False,
                        line_anchor_valid=finding.line_anchor_valid,
                        github_comment_id=gh_cid,
                        url=gh_url,
                        created_at_github=now,
                    )
                )
            session.flush()

            auto_merge_enabled = bool(repo.auto_merge_enabled)
            auto_approve_on_5 = bool(repo.auto_approve_on_5)
            auto_approve_admins_only = bool(getattr(repo, "auto_approve_admins_only", False))
            should_approve_on_5 = auto_approve_on_5 or auto_merge_enabled
            strict_5_gated = is_repo_strict_5_gated(
                reviews_enabled=repo.reviews_enabled,
                trigger_mode=repo.trigger_mode,
                auto_merge_enabled=auto_merge_enabled,
                auto_approve_on_5=auto_approve_on_5,
            )
            merge_method = repo.merge_method
            opt_out_labels = list(repo.opt_out_labels or [])
            auto_merge_opt_in_label = repo.auto_merge_opt_in_label
            require_human_paths = list(repo.require_human_paths or [])
            auto_merge_max_impact = str(
                getattr(repo, "auto_merge_max_impact", None) or "critical"
            )
            auto_merge_branches = list(getattr(repo, "auto_merge_branches", None) or [])
            open_rows = session.scalars(
                select(BotFinding).where(
                    BotFinding.repo_id == repo.id,
                    BotFinding.pr_number == pr_number,
                    BotFinding.source == "bisect",
                    BotFinding.status == "open",
                )
            ).all()
            open_finding_count = len(open_rows)
            unresolved_threads = sum(
                1
                for pf in open_rows
                if pf.github_comment_id is not None and not pf.thread_resolved
            )
            session.commit()

        # Offload oversized trace payloads to Cloudflare R2 outside the DB transaction.
        if is_r2_configured(settings):
            r2_key = offload_trace_json(repo_org_id, run_id, full_trace_json, settings)
            if r2_key:
                with session_factory() as session:
                    run_ref = session.get(BotReviewRun, run_id)
                    if run_ref is not None:
                        run_ref.trace_r2_key = r2_key
                        run_ref.trace_json = build_offloaded_trace_stub(full_trace_json)
                        session.commit()

        live_pr: dict[str, Any] | None = None
        live_sha: str | None = head_sha
        if not shadow_mode and should_approve_on_5:
            live_pr = gh.get_pull_request(owner, name, pr_number)
            live_sha = str((live_pr.get("head") or {}).get("sha") or "")
        elif not shadow_mode and (round_number > 1 or strict_5_gated):
            try:
                live_pr = gh.get_pull_request(owner, name, pr_number)
                live_sha = str((live_pr.get("head") or {}).get("sha") or "")
            except Exception as exc:
                logger.warning(
                    "Could not verify live head SHA for %s#%d: %s", repo_full_name, pr_number, exc
                )
                live_sha = None
        head_unverified = live_sha is None
        head_drifted = live_sha is not None and live_sha != head_sha

        is_clean_5_of_5 = (
            result.confidence_score == 5
            and result.verifier_completed
            and not result.findings
            and not result.injection_detected
            and not result.budget_exhausted
            and open_finding_count == 0
            and unresolved_threads == 0
            and not head_drifted
            and not head_unverified
        )

        if not shadow_mode and round_number > 1:
            is_followup_clean = is_clean_5_of_5
            if is_followup_clean and trigger_comment_id is not None:
                resolved_kind = trigger_comment_kind or (eyes_reaction[0] if eyes_reaction else None)
                _react_to_comment_safely(
                    gh,
                    owner,
                    name,
                    trigger_comment_id,
                    "+1",
                    comment_kind=resolved_kind,
                )
            followup_markdown = render_followup_comment(
                result,
                is_clean=is_followup_clean,
                head_sha=head_sha,
                summary_comment_id=summary_comment_id,
                new_finding_count=len(new_findings),
                open_finding_count=open_finding_count,
                unresolved_threads=unresolved_threads,
                head_drifted=head_drifted,
                head_unverified=head_unverified,
                live_head_sha=live_sha,
            )
            _post_followup_comment_safely(gh, owner, name, pr_number, followup_markdown)

        if not shadow_mode and trigger_comment_id is not None and eyes_reaction is not None:
            _delete_comment_reaction_safely(
                gh, owner, name, trigger_comment_id, eyes_reaction[1], comment_kind=eyes_reaction[0]
            )
            eyes_reaction = None

        details_url = f"{settings.public_url.rstrip('/')}/pulls?run={run_id}"
        auto_merge_note = ""
        if not shadow_mode and should_approve_on_5:
            assert live_pr is not None and live_sha is not None
            head_repo_full = ((live_pr.get("head") or {}).get("repo") or {}).get("full_name")
            is_fork = bool(head_repo_full and str(head_repo_full).lower() != repo_full_name.lower())
            labels = [
                str(lbl["name"])
                for lbl in (live_pr.get("labels") or [])
                if isinstance(lbl, dict) and lbl.get("name")
            ]
            changed_files = (
                [str(f["filename"]) for f in gh.list_pull_request_files(owner, name, pr_number) if f.get("filename")]
                if require_human_paths
                else []
            )
            needs_human_check = bool(
                require_human_paths or auto_merge_max_impact != "critical"
            )
            has_human_approval = (
                _has_net_human_approval(gh.list_pr_reviews(owner, name, pr_number))
                if needs_human_check
                else False
            )
            author_ok = _is_author_authorized(
                gh,
                repo_org_login,
                live_pr,
                is_fork=is_fork,
                account_type=repo_account_type,
            )
            author_is_repo_admin = (
                _is_author_repo_admin(
                    gh,
                    owner,
                    name,
                    live_pr,
                    is_fork=is_fork,
                    pr_number=pr_number,
                    triggered_by=job_triggered_by,
                    expected_head_sha=live_sha,
                    provenance_loader=lambda shas: _load_commit_push_provenance(
                        session_factory, repo_id, shas
                    ),
                )
                if auto_approve_admins_only
                else False
            )

            bisect_bot_logins = get_bisect_bot_logins(settings)
            gate_input = AutoMergeInput(
                repo_auto_merge_enabled=should_approve_on_5,
                shadow_mode=shadow_mode,
                run_status="completed",
                verifier_completed=result.verifier_completed,
                budget_exhausted=result.budget_exhausted,
                injection_detected=result.injection_detected,
                reviewed_head_sha=head_sha,
                live_head_sha=live_sha,
                confidence_score=result.confidence_score,
                open_finding_count=open_finding_count,
                unresolved_bot_threads=unresolved_threads,
                pr_state="MERGED" if live_pr.get("merged") else str(live_pr.get("state") or "open"),
                is_draft=bool(live_pr.get("draft", False)),
                is_fork=is_fork,
                author_authorized=author_ok,
                require_admin_author=auto_approve_admins_only,
                author_is_repo_admin=author_is_repo_admin,
                pr_labels=labels,
                opt_in_label=auto_merge_opt_in_label,
                opt_out_labels=opt_out_labels,
                changed_files=changed_files,
                require_human_paths=require_human_paths,
                has_human_approval=has_human_approval,
                pr_author_login=str((live_pr.get("user") or {}).get("login") or ""),
                impact_level=result.impact_level,
                max_impact_level=auto_merge_max_impact,
                base_ref=str((live_pr.get("base") or {}).get("ref") or pr_base_ref),
                allowed_branches=auto_merge_branches,
                bot_logins=bisect_bot_logins,
            )

            decision = evaluate_auto_merge(gate_input)
            event_action = "blocked"
            event_reasons = decision.reasons
            if decision.eligible:
                if auto_merge_enabled:
                    try:
                        gh.create_pull_request_review(
                            owner,
                            name,
                            pr_number,
                            commit_id=head_sha,
                            event="APPROVE",
                            body=f"Approved automatically by `bisect` (Confidence Score: 5/5 on `{head_sha[:7]}`).",
                        )
                    except Exception as exc:
                        logger.warning("Auto-approve failed on %s#%d: %s", repo_full_name, pr_number, exc)
                    allowed_for_merge = allowed_merge_methods
                    if (merge_method or "").strip().upper() == "AUTO" and allowed_for_merge is None:
                        allowed_for_merge = _fetch_allowed_merge_methods(gh, owner, name, live_pr)
                    effective_method, method_source = resolve_merge_method(
                        merge_method,
                        recommended=result.recommended_merge_method,
                        allowed_methods=allowed_for_merge,
                    )
                    try:
                        gh.enable_auto_merge(
                            str(live_pr["node_id"]),
                            merge_method=effective_method,
                            expected_head_oid=head_sha,
                        )
                        event_action = "enabled"
                        event_reasons = []
                        if (merge_method or "").strip().upper() == "AUTO":
                            reason_bits = (result.merge_method_reason or "").strip()[:200]
                            suffix = (
                                f", auto-selected: {reason_bits}"
                                if method_source == "model_recommendation" and reason_bits
                                else ", auto-selected"
                            )
                            auto_merge_note = f"\n\nAuto-merge enabled (`{effective_method}`{suffix}) for `{head_sha[:7]}`."
                        else:
                            auto_merge_note = f"\n\nAuto-merge enabled (`{effective_method}`) for `{head_sha[:7]}`."
                    except Exception as exc:
                        event_action = "error"
                        event_reasons = [str(exc)[:300]]
                        auto_merge_note = f"\n\nAuto-merge failed: `{str(exc)[:200]}`"
                else:
                    try:
                        approve_scope = (
                            "repo admin manual merge"
                            if auto_approve_admins_only
                            else "ready for manual merge"
                        )
                        gh.create_pull_request_review(
                            owner,
                            name,
                            pr_number,
                            commit_id=head_sha,
                            event="APPROVE",
                            body=(
                                f"Approved automatically by `bisect` "
                                f"(Confidence Score: 5/5 on `{head_sha[:7]}`; {approve_scope})."
                            ),
                        )
                        event_action = "approved"
                        event_reasons = []
                        if auto_approve_admins_only:
                            auto_merge_note = (
                                f"\n\nAuto-approved for repo admin manual merge (`{head_sha[:7]}`)."
                            )
                        else:
                            auto_merge_note = f"\n\nAuto-approved for manual merge (`{head_sha[:7]}`)."
                    except Exception as exc:
                        logger.warning("Auto-approve failed on %s#%d: %s", repo_full_name, pr_number, exc)
                        event_action = "error"
                        event_reasons = [str(exc)[:300]]
                        auto_merge_note = f"\n\nAuto-approve failed: `{str(exc)[:200]}`"
            else:
                dismiss_stale_bisect_approvals(
                    gh,
                    owner,
                    name,
                    pr_number,
                    head_sha,
                    reason=(
                        f"Dismissing prior `bisect` auto-approval after re-review on `{head_sha[:7]}` "
                        f"({', '.join(decision.reasons[:3])})."
                    ),
                    include_current_sha=True,
                    bot_logins=bisect_bot_logins,
                )
                hold_label = "Auto-merge" if auto_merge_enabled else "Auto-approve"
                auto_merge_note = (
                    f"\n\n{hold_label} held: `{', '.join(decision.reasons)}`."
                )
            with session_factory() as session:
                job_ref = session.get(ReviewJob, job_id)
                if job_ref is not None:
                    session.add(
                        AutoMergeEvent(
                            repo_id=job_ref.repo_id,
                            pr_number=pr_number,
                            run_id=run_id,
                            head_sha=head_sha,
                            action=event_action,
                            reasons=event_reasons,
                        )
                    )
                    session.commit()

        if is_cli_plan_run(result.backend, billing_mode=result.billing_mode):
            cost_summary_label = (
                f"{format_cli_quota_pct(result.cli_weekly_usage_pct)} weekly quota"
                if result.cli_weekly_usage_pct is not None
                else "CLI plan"
            )
        else:
            cost_summary_label = f"${result.cost_usd:.3f}"

        if shadow_mode:
            post_slack_notice(
                settings.slack_webhook_url,
                (
                    f"[shadow] `bisect` scored `{repo_full_name}#{pr_number}` "
                    f"(`{head_sha[:7]}`): *{result.confidence_score}/5* · "
                    f"{len(result.findings)} finding(s) · {cost_summary_label} · "
                    f"{result.latency_ms / 1000.0:.1f}s ({details_url})"
                ),
            )
        else:
            if is_clean_5_of_5:
                conclusion = "success"
                check_title = "Confidence Score: 5/5 (0 findings)"
            elif strict_5_gated:
                conclusion = "failure"
                if result.confidence_score != 5:
                    check_title = (
                        f"Confidence Score: {result.confidence_score}/5 — "
                        f"5/5 required ({open_finding_count} open finding(s))"
                    )
                elif open_finding_count > 0:
                    check_title = f"Confidence Score: 5/5 — {open_finding_count} open finding(s) remaining"
                elif unresolved_threads > 0:
                    check_title = f"Confidence Score: 5/5 — {unresolved_threads} unresolved thread(s)"
                elif head_drifted:
                    check_title = "Confidence Score: 5/5 — superseded by newer commit"
                else:
                    check_title = "Confidence Score: 5/5 — verification incomplete"
            else:
                conclusion = "neutral"
                check_title = f"Confidence Score: {result.confidence_score}/5 ({len(result.findings)} finding(s))"
            fallback_note = (
                " · API backup (agy failed)" if result.fallback_from_backend == "agy" else ""
            )
            _complete_check_run_safely(
                gh,
                owner,
                name,
                check_run_id,
                conclusion=conclusion,
                title=check_title,
                summary=(
                    f"Round {round_number} on `{head_sha[:7]}` · `{result.model}` ({result.thinking_level}) · "
                    f"{cost_summary_label}{fallback_note}{auto_merge_note}"
                ),
                details_url=details_url,
            )

        completed_owned = False
        with session_factory() as session:
            job = session.get(ReviewJob, job_id)
            if _attempt_still_owned(job):
                assert job is not None
                job.status = "completed"
                job.completed_at = datetime.now(UTC)
                job.error_message = None
                session.commit()
                completed_owned = True
            elif job is not None:
                logger.warning(
                    "Ignoring stale completion for job %d (attempt %d, current status=%s attempt=%d).",
                    job_id,
                    job_attempt,
                    job.status,
                    int(job.attempts or 0),
                )
        if not completed_owned:
            should_clear_eyes = False
            return "stale_attempt"
        publish_coordinator_event(
            repo_org_id,
            "review_job.completed",
            {
                "job_id": job_id,
                "run_id": run_id,
                "repo": repo_full_name,
                "pr_number": pr_number,
                "head_sha": head_sha,
                "confidence_score": result.confidence_score,
                "findings_count": len(new_findings),
            },
            settings,
        )
        return "completed"
    except Exception as exc:
        logger.exception("Review job %d failed for %s#%d", job_id, repo_full_name, pr_number)
        location_blocked = isinstance(
            exc, AgyLocationUnsupportedError
        ) or is_agy_location_unsupported_error(str(exc))
        if location_blocked:
            record_agy_egress_recycle("location_unsupported")
        can_recycle_host = bool(settings.cloudflare_coordinator_url.strip())
        effective_max_attempts = (
            max(1, int(settings.worker_max_attempts)) + 2
            if (location_blocked and can_recycle_host)
            else max(1, int(settings.worker_max_attempts))
        )
        final_status = "failed"
        attempt_still_owned = False
        with session_factory() as session:
            job = session.get(ReviewJob, job_id)
            still_owned = (
                job is not None
                and int(job.attempts or 0) == job_attempt
                and (not job_was_claimed or (job.status == "running" and job.locked_at is not None))
            )
            if still_owned:
                assert job is not None
                attempt_still_owned = True
                job.error_message = str(exc)[:2000]
                if (job.attempts or 0) < effective_max_attempts:
                    if location_blocked and can_recycle_host:
                        job.next_attempt_at = None
                    else:
                        backoff_s = min(300, 15 * (2 ** max(0, (job.attempts or 1) - 1)))
                        job.next_attempt_at = datetime.now(UTC) + timedelta(seconds=backoff_s)
                    job.status = "queued"
                    job.locked_at = None
                    job.heartbeat_at = None
                    final_status = "requeued"
                    should_clear_eyes = False
                else:
                    job.status = "failed"
                    job.completed_at = datetime.now(UTC)
                    job.next_attempt_at = None
                    final_status = "failed"
                    session.add(
                        BotReviewRun(
                            source="bisect",
                            external_id=f"job-{job.id}-failed",
                            repo_id=job.repo_id,
                            pr_number=pr_number,
                            triggered_by=job.triggered_by,
                            trigger_comment_id=job.trigger_comment_id,
                            head_sha=job.head_sha,
                            shadow_mode=shadow_mode,
                            status="failed",
                            backend=run_settings.backend,
                            model=run_settings.review_model,
                            error_message=str(exc)[:2000],
                            started_at=job_started_at,
                            completed_at=datetime.now(UTC),
                        )
                    )
                session.commit()
            elif job is not None:
                logger.warning(
                    "Ignoring stale failure for job %d (attempt %d != current attempt %d).",
                    job_id,
                    job_attempt,
                    int(job.attempts or 0),
                )
                final_status = "stale_attempt"
                should_clear_eyes = False
        if not shadow_mode and attempt_still_owned and final_status == "failed":
            _complete_check_run_safely(
                gh,
                owner,
                name,
                check_run_id,
                conclusion="failure",
                title="Bisect review failed",
                summary=f"Review failed after exhausting retries: `{str(exc)[:300]}`",
            )
        if attempt_still_owned:
            publish_coordinator_event(
                repo_org_id,
                "review_job.failed",
                {
                    "job_id": job_id,
                    "repo": repo_full_name,
                    "pr_number": pr_number,
                    "status": final_status,
                    "error": str(exc)[:300],
                },
                settings,
            )
        return final_status
    finally:
        if kb_reader is not None and hasattr(kb_reader, "close"):
            try:
                kb_reader.close()
            except Exception:
                pass
        if should_clear_eyes and trigger_comment_id is not None and eyes_reaction is not None:
            _delete_comment_reaction_safely(
                gh, owner, name, trigger_comment_id, eyes_reaction[1], comment_kind=eyes_reaction[0]
            )
        gh.close()


async def run_async_worker_loop(
    settings: Settings,
    *,
    max_concurrency: int | None = None,
    once: bool = False,
    stop_event: threading.Event | None = None,
    session_factory: sessionmaker[Session] | None = None,
    job_processor: Callable[[sessionmaker[Session], Settings, int], str] | None = None,
    autofix_processor: Callable[[sessionmaker[Session], Settings, int], str] | None = None,
    reclaim_interval_seconds: float = DEFAULT_RECLAIM_INTERVAL_SECONDS,
    heartbeat_interval_seconds: float = DEFAULT_BATCH_HEARTBEAT_INTERVAL_SECONDS,
    poll_seconds: float | None = None,
) -> None:
    """High-concurrency `asyncio` worker supervisor with batch claiming, batched heartbeats, and 60s reclaim."""
    factory = session_factory or get_session_factory()
    concurrency = resolve_worker_concurrency(settings, max_concurrency)
    poll_s = max(0.05, float(poll_seconds if poll_seconds is not None else settings.worker_poll_seconds))
    reclaim_s = max(0.05, float(reclaim_interval_seconds))
    heartbeat_s = max(0.05, float(heartbeat_interval_seconds))

    sig_stop = False
    prev_sigterm: Any = None
    prev_sigint: Any = None
    installed_signals = False
    is_main_thread = threading.current_thread() is threading.main_thread()

    def _handle_signal(signum: int, _frame: Any) -> None:
        nonlocal sig_stop
        logger.info("Worker received signal %d; draining in-flight jobs before exiting.", signum)
        sig_stop = True

    if is_main_thread:
        try:
            prev_sigterm = signal.signal(signal.SIGTERM, _handle_signal)
            prev_sigint = signal.signal(signal.SIGINT, _handle_signal)
            installed_signals = True
        except ValueError:
            installed_signals = False

    def _should_stop() -> bool:
        return sig_stop or (stop_event is not None and stop_event.is_set())

    in_flight_tasks: set[asyncio.Task[Any]] = set()
    in_flight_review_attempts: dict[int, int] = {}
    bg_stop = asyncio.Event()
    loop = asyncio.get_running_loop()
    job_executor = ThreadPoolExecutor(
        max_workers=concurrency, thread_name_prefix="bisect-job"
    )
    control_executor = ThreadPoolExecutor(
        max_workers=4, thread_name_prefix="bisect-ctrl"
    )

    def _run_in_pool(
        pool: ThreadPoolExecutor, fn: Callable[..., Any], *args: Any
    ) -> asyncio.Future[Any]:
        ctx = contextvars.copy_context()
        return loop.run_in_executor(pool, ctx.run, fn, *args)

    def _claim_review_batch(limit: int) -> list[tuple[int, int]]:
        with factory() as session:
            claimed = claim_next_jobs(session, limit=limit, reclaim_stale=False)
            pairs = [(job.id, int(job.attempts or 1)) for job in claimed]
            session.commit()
            return pairs

    def _claim_autofix_one() -> int | None:
        with factory() as session:
            claimed_af = claim_next_autofix_job(
                session, stale_lock_minutes=settings.autofix_stale_lock_minutes
            )
            af_id = claimed_af.id if claimed_af else None
            session.commit()
            return af_id

    def _run_reclaim_once() -> int:
        with factory() as session:
            count = reclaim_stale_jobs(
                session,
                stale_lock_minutes=settings.worker_stale_lock_minutes,
                max_attempts=settings.worker_max_attempts,
                max_runtime_minutes=settings.worker_max_runtime_minutes,
            )
            session.commit()
            return count

    def _run_batched_heartbeat_once(snapshot: dict[int, int]) -> int:
        with factory() as session:
            updated = refresh_running_job_heartbeats(session, snapshot)
            session.commit()
            return updated

    async def _reclaim_loop() -> None:
        while not bg_stop.is_set() and not _should_stop():
            try:
                await asyncio.wait_for(bg_stop.wait(), timeout=reclaim_s)
                break
            except TimeoutError:
                pass
            if bg_stop.is_set() or _should_stop():
                break
            try:
                reclaimed = await _run_in_pool(control_executor, _run_reclaim_once)
                if reclaimed:
                    logger.info("Reclaimed %d stale review job(s).", reclaimed)
            except Exception:
                logger.exception("Periodic stale-job reclaim failed.")

    async def _heartbeat_loop() -> None:
        while not bg_stop.is_set():
            try:
                await asyncio.wait_for(bg_stop.wait(), timeout=heartbeat_s)
                break
            except TimeoutError:
                pass
            if bg_stop.is_set():
                break
            snapshot = dict(in_flight_review_attempts)
            if not snapshot:
                continue
            try:
                await _run_in_pool(control_executor, _run_batched_heartbeat_once, snapshot)
            except Exception:
                logger.exception("Batched job heartbeat update failed.")

    def _exec_review(job_id: int) -> str:
        with metering_session_scope(factory):
            if job_processor is not None:
                return job_processor(factory, settings, job_id)
            return process_review_job(factory, settings, job_id, use_per_job_heartbeat=False)

    def _exec_autofix(af_id: int) -> str:
        with metering_session_scope(factory):
            if autofix_processor is not None:
                return autofix_processor(factory, settings, af_id)
            return process_autofix_job(factory, settings, af_id)

    async def _review_task_coro(job_id: int) -> None:
        try:
            status = await _run_in_pool(job_executor, _exec_review, job_id)
            logger.info("Finished job %d -> %s", job_id, status)
        except Exception:
            logger.exception("Unhandled error in async review worker task for job %d", job_id)
        finally:
            in_flight_review_attempts.pop(job_id, None)

    async def _autofix_task_coro(af_id: int) -> None:
        try:
            status = await _run_in_pool(job_executor, _exec_autofix, af_id)
            logger.info("Finished autofix job %d -> %s", af_id, status)
        except Exception:
            logger.exception("Unhandled error in async autofix worker task for job %d", af_id)

    logger.info(
        "Starting roe-bisect async worker (backend=%s, concurrency=%d, auth_scope=%s, poll=%.2fs)",
        settings.backend,
        concurrency,
        settings.auth_scope,
        poll_s,
    )

    reclaim_task: asyncio.Task[None] | None = None
    heartbeat_task: asyncio.Task[None] | None = None
    if not once:
        reclaim_task = asyncio.create_task(_reclaim_loop(), name="bisect-reclaim-loop")
        heartbeat_task = asyncio.create_task(_heartbeat_loop(), name="bisect-heartbeat-loop")

    try:
        while not _should_stop():
            # Prune completed tasks first.
            done_now = {t for t in in_flight_tasks if t.done()}
            in_flight_tasks.difference_update(done_now)

            available = concurrency - len(in_flight_tasks)
            dispatched = 0
            if available > 0:
                claim_limit = 1 if once else available
                claimed_pairs = await _run_in_pool(control_executor, _claim_review_batch, claim_limit)
                for job_id, attempts in claimed_pairs:
                    in_flight_review_attempts[job_id] = attempts
                    task = asyncio.create_task(
                        _review_task_coro(job_id), name=f"bisect-review-{job_id}"
                    )
                    in_flight_tasks.add(task)
                    dispatched += 1

                if once and dispatched > 0:
                    await asyncio.gather(*in_flight_tasks, return_exceptions=True)
                    in_flight_tasks.clear()
                    return

                if dispatched == 0 and settings.autofix_enabled and len(in_flight_tasks) < concurrency:
                    af_id = await _run_in_pool(control_executor, _claim_autofix_one)
                    if af_id is not None:
                        task = asyncio.create_task(
                            _autofix_task_coro(af_id), name=f"bisect-autofix-{af_id}"
                        )
                        in_flight_tasks.add(task)
                        dispatched += 1
                        if once:
                            await asyncio.gather(*in_flight_tasks, return_exceptions=True)
                            in_flight_tasks.clear()
                            return

                if once and dispatched == 0:
                    logger.info("No queued jobs found.")
                    return

                if dispatched > 0 and len(in_flight_tasks) < concurrency:
                    # More capacity may remain; loop immediately to drain queue.
                    continue

            # Sleep until either a task finishes or poll interval elapses (checking stop_event smoothly).
            remaining = poll_s
            while remaining > 0 and not _should_stop():
                step = min(0.25, remaining)
                if in_flight_tasks:
                    done, _ = await asyncio.wait(
                        in_flight_tasks,
                        timeout=step,
                        return_when=asyncio.FIRST_COMPLETED,
                    )
                    if done:
                        in_flight_tasks.difference_update(done)
                        break
                else:
                    await asyncio.sleep(step)
                remaining -= step
    finally:
        if in_flight_tasks:
            await asyncio.gather(*in_flight_tasks, return_exceptions=True)
            in_flight_tasks.clear()
        bg_stop.set()
        bg_tasks = [t for t in (reclaim_task, heartbeat_task) if t is not None]
        if bg_tasks:
            await asyncio.gather(*bg_tasks, return_exceptions=True)
        job_executor.shutdown(wait=True, cancel_futures=True)
        control_executor.shutdown(wait=True, cancel_futures=True)
        if installed_signals:
            try:
                signal.signal(signal.SIGTERM, prev_sigterm)
                signal.signal(signal.SIGINT, prev_sigint)
            except ValueError:
                pass


def run_worker_loop(
    settings: Settings,
    *,
    once: bool = False,
    max_concurrency: int | None = None,
    stop_event: threading.Event | None = None,
) -> None:
    """Poll `review_jobs` concurrently until signaled or `stop_event` is set (or drain one job if `once=True`)."""
    asyncio.run(
        run_async_worker_loop(
            settings,
            max_concurrency=max_concurrency,
            once=once,
            stop_event=stop_event,
        )
    )
