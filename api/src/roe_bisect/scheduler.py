"""Periodic webhook reconciliation, daily KB/revert refresh, and weekly reply learnings."""
from __future__ import annotations

import json
import logging
import re
import shutil
import signal
import subprocess
import tempfile
import threading
import time
from collections.abc import Generator, Sequence
from contextlib import contextmanager
from dataclasses import asdict
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from sqlalchemy import case, func, or_, select, update
from sqlalchemy.orm import Session, sessionmaker

from roe_bisect.audits import AUDIT_KIND_CI_TESTS, AUDIT_KIND_SECURITY
from roe_bisect.audits.autofix import poll_awaiting_autofix_jobs, reclaim_stale_autofix_jobs
from roe_bisect.audits.runner import (
    enqueue_audit_run,
    format_security_oncall_alert,
    format_weekly_oncall_digest,
    has_queued_audit_run,
    recover_stale_audit_runs,
    run_repo_audit,
    send_oncall_slack_message,
)
from roe_bisect.backend_settings import effective_settings
from roe_bisect.backfill.github_org import backfill_github_org
from roe_bisect.billing_service import check_org_saas_entitlement
from roe_bisect.config import Settings
from roe_bisect.db import get_session_factory, session_scope
from roe_bisect.github_app import (
    create_github_client,
    has_configured_github_app,
    resolve_org_installation_id,
)
from roe_bisect.github_client import GitHubClient
from roe_bisect.kb.pipeline import (
    bootstrap_kb,
    generate_revert_dossiers,
    refresh_dirty_kb_docs,
    sync_kb_dir_to_db,
)
from roe_bisect.kb.verifier import extract_human_blocks, merge_human_blocks
from roe_bisect.llm.metering import metering_session_scope
from roe_bisect.models import (
    AppSetting,
    AuditAutofixJob,
    BotFinding,
    BotReviewRun,
    FindingReply,
    KbDoc,
    KbRefreshJob,
    KbSnapshot,
    Organization,
    OrgSetting,
    PullRequest,
    Repo,
    RepoAuditFinding,
    RepoAuditRun,
    ReviewJob,
)
from roe_bisect.notification_settings import (
    NOTIFICATION_SETTINGS_KEY,
    effective_notification_settings,
    resolve_notification_config,
)
from roe_bisect.reviewer.reconciler import sweep_stale_open_findings
from roe_bisect.reviewer.worktree import (
    _UNTRUSTED_GIT_CONFIG_ARGS,
    MirrorManager,
    _git_fetch_args,
    _sanitized_env,
    git_network_env,
)
from roe_bisect.server.auth import is_multi_org_strict
from roe_bisect.server.webhooks import KB_DIRTY_REPOS_KEY
from roe_bisect.worker import (
    _prefetch_pr_review_threads,
    check_org_spend_budget,
    reclaim_stale_job_ids,
    reconcile_prior_threads,
)

logger = logging.getLogger(__name__)

LAST_KB_REFRESH_KEY = "scheduler_last_kb_refresh_date"
LAST_LEARNINGS_WEEK_KEY = "scheduler_last_learnings_week"
LAST_SECURITY_AUDIT_DATE_KEY = "scheduler_last_security_audit_date"
LAST_TEST_AUDIT_DATE_KEY = "scheduler_last_test_audit_date"
LAST_WEEKLY_ONCALL_DIGEST_KEY = "scheduler_last_weekly_oncall_digest"
LAST_WEEKLY_PR_DIGEST_KEY = "scheduler_last_weekly_pr_digest"
LAST_FINDING_RECONCILE_KEY = "scheduler_last_finding_reconcile_at"
LAST_ACTIVITY_RECONCILE_KEY = "scheduler_last_activity_reconcile_at"
KB_JOB_STALE_MINUTES = 30


def _get_setting_str(session: Session, key: str) -> str | None:
    row = session.get(AppSetting, key)
    if row is None or not isinstance(row.value_json, dict):
        return None
    val = row.value_json.get("value")
    return str(val) if val is not None else None


def _set_setting_str(session: Session, key: str, value: str) -> None:
    row = session.get(AppSetting, key)
    payload = {"value": value, "updated_at": datetime.now(UTC).isoformat()}
    if row is None:
        session.add(AppSetting(key=key, value_json=payload))
    else:
        row.value_json = payload


def _get_org_setting_str(session: Session, org_id: int, key: str) -> str | None:
    row = session.get(OrgSetting, (org_id, key))
    if row is None or not isinstance(row.value_json, dict):
        return None
    val = row.value_json.get("value")
    return str(val) if val is not None else None


def _set_org_setting_str(session: Session, org_id: int, key: str, value: str) -> None:
    now = datetime.now(UTC)
    row = session.get(OrgSetting, (org_id, key))
    payload = {"value": value, "updated_at": now.isoformat()}
    if row is None:
        session.add(OrgSetting(org_id=org_id, key=key, value_json=payload, updated_at=now))
    else:
        row.value_json = payload
        row.updated_at = now


_SAFE_PATH_SEG_RE = re.compile(r"^[A-Za-z0-9._-]+$")


@contextmanager
def _scheduler_session(
    session_factory: sessionmaker[Session] | None = None,
) -> Generator[Session, None, None]:
    if session_factory is None:
        with session_scope() as session:
            yield session
        return
    session = session_factory()
    try:
        yield session
        session.commit()
    except Exception:
        session.rollback()
        raise
    finally:
        session.close()


def _safe_kb_segment(raw: str, fallback: str) -> str:
    seg = (raw or "").strip()
    if seg and seg not in (".", "..") and _SAFE_PATH_SEG_RE.fullmatch(seg):
        return seg
    return fallback


def _resolve_repo_kb_paths(
    settings: Settings,
    *,
    repo_id: int,
    repo_org_id: int | None,
    repo_full_name: str,
    repo_name: str,
    strict_multi_org: bool,
    org_slug: str | None = None,
) -> tuple[Path, Path]:
    """Return `(effective_kb_root, repo_kb_dir)` scoped per org to avoid cross-org disk collisions.

    `kb/pipeline.py` writes to `<kb_root>/<repo_short>`, so returning
    `(kb_root / org_seg, kb_root / org_seg / safe_name)` ensures manifest reads,
    `bootstrap_kb`, `refresh_dirty_kb_docs`, `generate_revert_dossiers`, and `sync_kb_dir_to_db`
    all operate on the exact same org-scoped directory.

    Falls back to flat `kb_root / safe_name` ONLY in single-org `self_hosted` mode for the
    default org (or legacy rows with `org_id is None`).
    """
    kb_root = settings.kb_dir
    owner = repo_full_name.split("/", 1)[0].strip() if "/" in (repo_full_name or "") else ""
    repo_short = (
        repo_full_name.split("/")[-1].strip()
        if "/" in (repo_full_name or "")
        else (repo_name or "").strip()
    )
    safe_name = _safe_kb_segment(repo_short or repo_name, f"repo-{repo_id}")
    default_org = (settings.github_org or "").strip().lower()
    raw_slug = owner or (org_slug or "").strip()

    use_legacy_flat = (
        not strict_multi_org
        and settings.deployment_mode == "self_hosted"
        and (
            repo_org_id is None
            or (raw_slug and default_org and raw_slug.lower() == default_org)
        )
    )
    if use_legacy_flat:
        return kb_root, kb_root / safe_name

    org_fallback = f"org-{repo_org_id}" if repo_org_id is not None else f"repo-{repo_id}"
    org_seg = _safe_kb_segment(owner, "") or _safe_kb_segment(org_slug or "", org_fallback)
    scoped_root = kb_root / org_seg
    scoped_dir = scoped_root / safe_name
    if not scoped_dir.resolve().is_relative_to(kb_root.resolve()):
        org_seg = org_fallback
        scoped_root = kb_root / org_seg
        scoped_dir = scoped_root / safe_name
    return scoped_root, scoped_dir


def _learnings_repo_kb_dir(settings: Settings, repo: Repo) -> tuple[Path, str]:
    """Return `(repo_kb_dir, relative_conventions_path)` scoped per org to avoid slug collisions."""
    kb_root = settings.kb_dir
    safe_name = _safe_kb_segment(repo.name, f"repo-{repo.id}")
    owner = repo.full_name.split("/", 1)[0].strip() if "/" in (repo.full_name or "") else ""
    legacy_dir = kb_root / safe_name
    if repo.org_id is None or (
        settings.deployment_mode == "self_hosted"
        and owner
        and owner.lower() == (settings.github_org or "").strip().lower()
        and legacy_dir.is_dir()
    ):
        return legacy_dir, f"{safe_name}/learnings/conventions.md"

    org_seg = _safe_kb_segment(owner, f"org-{repo.org_id}")
    scoped_dir = kb_root / org_seg / safe_name
    if not scoped_dir.resolve().is_relative_to(kb_root.resolve()):
        org_seg = f"org-{repo.org_id}"
        scoped_dir = kb_root / org_seg / safe_name
    return scoped_dir, f"{org_seg}/{safe_name}/learnings/conventions.md"


def reconcile_recent_activity(
    session: Session,
    settings: Settings,
    gh: GitHubClient,
    *,
    days: int = 2,
    org: str | None = None,
    org_id: int | None = None,
    account_type: str = "Organization",
) -> dict[str, Any]:
    """Catch missed webhooks over the past `days` and refresh open `bisect` finding threads."""
    target_org = org or settings.github_org
    target_org_id = org_id
    target_account_type = account_type
    if org is None and org_id is None:
        orgs = list(
            session.scalars(
                select(Organization)
                .where(Organization.installation_status == "active")
                .order_by(Organization.id.asc())
                .limit(2)
            ).all()
        )
        if len(orgs) == 1:
            target_org = orgs[0].github_login
            target_org_id = orgs[0].id
            target_account_type = orgs[0].account_type or "Organization"
    summary = backfill_github_org(
        session,
        gh,
        org=target_org,
        days=days,
        org_id=target_org_id,
        account_type=target_account_type,
    )
    cutoff = datetime.now(UTC) - timedelta(days=7)
    stmt = (
        select(Repo, BotFinding.pr_number, PullRequest.state)
        .join(Repo, Repo.id == BotFinding.repo_id)
        .outerjoin(PullRequest, PullRequest.id == BotFinding.pull_request_id)
        .where(
            BotFinding.source == "bisect",
            BotFinding.status == "open",
            BotFinding.created_at_github >= cutoff,
        )
    )
    if target_org_id is not None:
        stmt = stmt.where(Repo.org_id == target_org_id)
    open_prs = session.execute(stmt.distinct()).all()
    threads_synced = 0
    for repo, pr_number, pr_state in open_prs:
        reconcile_prior_threads(session, gh, repo, pr_number, pr_merged=(pr_state == "MERGED"))
        threads_synced += 1
    return {"github_sync": asdict(summary), "open_prs_reconciled": threads_synced}


def _open_scheduler_github_client(
    settings: Settings,
    *,
    session_factory: sessionmaker[Session] | None = None,
    org_id: int | None = None,
    installation_id: int | None = None,
    repositories: Sequence[str] | None = None,
) -> GitHubClient:
    """Build a GitHub client for scheduler tasks using per-org `installation_id` and optional repo scope."""
    factory = session_factory or get_session_factory()
    repo_kwargs: dict[str, Any] = {"repositories": list(repositories)} if repositories else {}
    with factory() as db:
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


def run_daily_kb_maintenance(
    session: Session,
    settings: Settings,
    gh: GitHubClient,
) -> list[dict[str, Any]]:
    """Refresh dirty KB domain docs and mine recent revert dossiers for indexed repos."""
    dirty_row = session.get(AppSetting, KB_DIRTY_REPOS_KEY)
    dirty_map: dict[str, Any] = dict((dirty_row.value_json or {}) if dirty_row else {})

    repos = session.scalars(
        select(Repo).where(Repo.is_archived.is_(False), Repo.kb_enabled.is_(True))
    ).all()
    strict_multi = is_multi_org_strict(session, settings)
    org_slugs = dict(session.execute(select(Organization.id, Organization.github_login)).all())
    enabled_names = {r.full_name for r in repos}
    dirty_map = {k: v for k, v in dirty_map.items() if k in enabled_names}
    mirrors = MirrorManager(settings.mirrors_dir, settings.worktrees_dir, github_token=gh.token)
    results: list[dict[str, Any]] = []

    for repo in repos:
        run_settings = effective_settings(session, settings, org_id=repo.org_id)
        repo_kb_root, repo_kb_dir = _resolve_repo_kb_paths(
            settings,
            repo_id=repo.id,
            repo_org_id=repo.org_id,
            repo_full_name=repo.full_name,
            repo_name=repo.name,
            strict_multi_org=strict_multi,
            org_slug=org_slugs.get(repo.org_id) if repo.org_id is not None else None,
        )
        manifest_path = repo_kb_dir / "manifest.json"
        has_manifest = manifest_path.is_file()
        owner, name = repo.full_name.split("/", 1)
        try:
            head_sha = gh.get_branch_head_sha(owner, name, repo.default_branch)
            if has_manifest:
                manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
                prev_sha = str(manifest.get("last_indexed_sha") or head_sha)
                if prev_sha == head_sha and repo.full_name not in dirty_map:
                    continue
            else:
                prev_sha = head_sha
            with mirrors.checkout_worktree(
                repo.full_name, base_sha=prev_sha, head_sha=head_sha
            ) as sandbox:
                kb_res = refresh_dirty_kb_docs(
                    run_settings,
                    repo_full_name=repo.full_name,
                    head_sha=head_sha,
                    worktree_root=sandbox.root,
                    kb_root=repo_kb_root,
                    tier_override=repo.kb_tier,
                    session=session,
                )
                revert_res = generate_revert_dossiers(
                    session,
                    run_settings,
                    repo_full_name=repo.full_name,
                    worktree_root=sandbox.root,
                    kb_root=repo_kb_root,
                    days=14,
                    limit=5,
                )
            dirty_map.pop(repo.full_name, None)
            results.append(
                {"repo": repo.full_name, "kb": asdict(kb_res), "reverts": revert_res}
            )
        except Exception as exc:
            logger.exception("Daily KB refresh failed for %s", repo.full_name)
            results.append({"repo": repo.full_name, "error": str(exc)[:300]})

    if dirty_row is not None:
        dirty_row.value_json = dirty_map
    _set_setting_str(session, LAST_KB_REFRESH_KEY, datetime.now(UTC).date().isoformat())
    return results


def recover_stale_kb_refresh_jobs(
    session: Session, *, stale_minutes: int = KB_JOB_STALE_MINUTES
) -> int:
    """Fail on-demand KB refresh jobs left running past `stale_minutes` after a crash or restart."""
    now = datetime.now(UTC)
    cutoff = now - timedelta(minutes=max(5, stale_minutes))
    res = session.execute(
        update(KbRefreshJob)
        .where(
            KbRefreshJob.status == "running",
            KbRefreshJob.started_at.is_not(None),
            KbRefreshJob.started_at <= cutoff,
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


def has_queued_kb_refresh_job(session: Session) -> bool:
    return (
        session.scalar(select(KbRefreshJob.id).where(KbRefreshJob.status == "queued").limit(1))
        is not None
    )


def _clear_repo_dirty_marker(session: Session, repo_full_name: str, indexed_sha: str) -> None:
    dirty_row = session.get(AppSetting, KB_DIRTY_REPOS_KEY)
    if dirty_row is None or not isinstance(dirty_row.value_json, dict):
        return
    if repo_full_name not in dirty_row.value_json:
        return
    entry = dirty_row.value_json[repo_full_name]
    if isinstance(entry, dict) and entry.get("head_sha") and entry.get("head_sha") != indexed_sha:
        return
    updated = dict(dirty_row.value_json)
    updated.pop(repo_full_name, None)
    dirty_row.value_json = updated


def claim_next_kb_refresh_job(
    session: Session,
    *,
    stale_minutes: int = KB_JOB_STALE_MINUTES,
    recover_stale: bool = True,
) -> KbRefreshJob | None:
    """Atomically claim the oldest queued `KbRefreshJob` using `FOR UPDATE SKIP LOCKED` on Postgres."""
    if recover_stale:
        recover_stale_kb_refresh_jobs(session, stale_minutes=stale_minutes)
    stmt = (
        select(KbRefreshJob)
        .where(KbRefreshJob.status == "queued")
        .order_by(KbRefreshJob.created_at.asc(), KbRefreshJob.id.asc())
        .limit(1)
    )
    if session.bind is not None and session.bind.dialect.name == "postgresql":
        stmt = stmt.with_for_update(skip_locked=True)
    job = session.scalar(stmt)
    if job is None:
        return None
    now = datetime.now(UTC)
    if session.bind is not None and session.bind.dialect.name == "postgresql":
        job.status = "running"
        job.started_at = now
        job.error_message = None
        session.flush()
        return job
    claimed = session.execute(
        update(KbRefreshJob)
        .where(KbRefreshJob.id == job.id, KbRefreshJob.status == "queued")
        .values(status="running", started_at=now, error_message=None)
    )
    if not claimed.rowcount:
        session.rollback()
        return None
    session.flush()
    session.refresh(job)
    return job


def enqueue_kb_refresh_job(
    session: Session,
    repo: Repo,
    *,
    mode: str = "incremental",
    requested_by: str = "scheduler",
) -> tuple[KbRefreshJob, bool]:
    """Thin enqueue helper: queue a `KbRefreshJob` if none is currently queued or running."""
    recover_stale_kb_refresh_jobs(session)
    active = session.scalar(
        select(KbRefreshJob)
        .where(
            KbRefreshJob.repo_id == repo.id,
            KbRefreshJob.status.in_(("queued", "running")),
        )
        .limit(1)
    )
    if active is not None:
        return active, False
    row = KbRefreshJob(
        repo_id=repo.id,
        mode="full" if mode == "full" else "incremental",
        status="queued",
        requested_by=(requested_by or "scheduler")[:128],
    )
    session.add(row)
    session.flush()
    return row, True


def enqueue_scheduled_kb_refreshes(
    session: Session,
    settings: Settings,
    *,
    requested_by: str = "scheduler",
) -> list[int]:
    """Enqueue incremental KB refresh jobs for all active KB-enabled repos so workers can drain them."""
    repos = session.scalars(
        select(Repo)
        .where(Repo.is_archived.is_(False), Repo.kb_enabled.is_(True))
        .order_by(Repo.id.asc())
    ).all()
    enqueued: list[int] = []
    for repo in repos:
        job, created = enqueue_kb_refresh_job(
            session, repo, mode="incremental", requested_by=requested_by
        )
        if created:
            enqueued.append(job.id)
    return enqueued


def enqueue_scheduled_audits(
    session: Session,
    settings: Settings,
    *,
    audit_kind: str,
    cadences: Sequence[str],
    requested_by: str = "scheduler",
) -> list[int]:
    """Enqueue scheduled security or CI/test audit runs so the worker fleet can drain them in parallel."""
    cadence_col = (
        Repo.security_audit_cadence
        if audit_kind == AUDIT_KIND_SECURITY
        else Repo.test_audit_cadence
    )
    repos = session.scalars(
        select(Repo)
        .where(Repo.is_archived.is_(False), cadence_col.in_(tuple(cadences)))
        .order_by(Repo.id.asc())
    ).all()
    enqueued: list[int] = []
    for repo in repos:
        run, created = enqueue_audit_run(
            session,
            repo=repo,
            audit_kind=audit_kind,
            requested_by=requested_by,
            trigger_type="scheduled",
        )
        if created:
            enqueued.append(run.id)
    return enqueued


def process_kb_refresh_job(
    session_factory: sessionmaker[Session],
    settings: Settings,
    job_id: int,
    *,
    gh: GitHubClient | None = None,
) -> dict[str, Any]:
    """Execute one `KbRefreshJob` by ID without holding a DB session open across git/LLM I/O."""
    with metering_session_scope(session_factory):
        return _process_kb_refresh_job_impl(session_factory, settings, job_id, gh=gh)


def _process_kb_refresh_job_impl(
    session_factory: sessionmaker[Session],
    settings: Settings,
    job_id: int,
    *,
    gh: GitHubClient | None = None,
) -> dict[str, Any]:
    with session_factory() as session:
        job = session.get(KbRefreshJob, job_id)
        if job is None:
            return {"job_id": job_id, "status": "missing"}
        if job.status == "queued":
            job.status = "running"
            job.started_at = datetime.now(UTC)
            job.error_message = None
            session.flush()
        repo = session.get(Repo, job.repo_id)
        if repo is None or "/" not in repo.full_name:
            job.status = "failed"
            job.error_message = "Repository record no longer exists."
            job.completed_at = datetime.now(UTC)
            session.commit()
            return {"job_id": job_id, "status": "failed", "error": job.error_message}
        mode = "full" if job.mode == "full" else "incremental"
        repo_org_id = repo.org_id
        repo_org_row = session.get(Organization, repo_org_id) if repo_org_id is not None else None
        if settings.deployment_mode == "saas":
            entitled, entitlement_reason = check_org_saas_entitlement(
                session,
                repo_org_row,
                settings,
                ignore_daily_pr_limit=True,
                ignore_concurrency_limit=True,
            )
            if not entitled:
                job.status = "failed"
                job.error_message = entitlement_reason
                job.completed_at = datetime.now(UTC)
                session.commit()
                return {
                    "job_id": job_id,
                    "repo": repo.full_name,
                    "mode": mode,
                    "status": "failed",
                    "error": entitlement_reason,
                }
        repo_org_slug = repo_org_row.github_login if repo_org_row is not None else None
        strict_multi = is_multi_org_strict(session, settings)
        repo_inst_id = resolve_org_installation_id(session, repo=repo, settings=settings)
        run_settings = effective_settings(session, settings, org_id=repo_org_id)
        repo_id = repo.id
        repo_full_name = repo.full_name
        repo_short = repo.name
        default_branch = repo.default_branch
        tier_override = repo.kb_tier
        session.commit()

    owner, name = repo_full_name.split("/", 1)
    repo_kb_root, repo_kb_dir = _resolve_repo_kb_paths(
        settings,
        repo_id=repo_id,
        repo_org_id=repo_org_id,
        repo_full_name=repo_full_name,
        repo_name=repo_short,
        strict_multi_org=strict_multi,
        org_slug=repo_org_slug,
    )
    own_gh = gh is None
    active_gh: GitHubClient | None = gh
    try:
        if active_gh is None:
            active_gh = _open_scheduler_github_client(
                settings,
                session_factory=session_factory,
                org_id=repo_org_id,
                installation_id=repo_inst_id,
                repositories=[name],
            )
        mirrors = MirrorManager(
            settings.mirrors_dir, settings.worktrees_dir, github_token=active_gh.token
        )
        head_sha = active_gh.get_branch_head_sha(owner, name, default_branch)
        prev_sha = head_sha
        manifest_path = repo_kb_dir / "manifest.json"
        if mode == "incremental" and not manifest_path.is_file():
            _hydrate_kb_dir_from_db(session_factory, repo_id, repo_kb_dir)
        if mode == "incremental" and manifest_path.is_file():
            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
            prev_sha = str(manifest.get("last_indexed_sha") or head_sha)
        with mirrors.checkout_worktree(
            repo_full_name, base_sha=prev_sha, head_sha=head_sha
        ) as sandbox:
            if mode == "full":
                kb_res = bootstrap_kb(
                    run_settings,
                    repo_full_name=repo_full_name,
                    commit_sha=head_sha,
                    worktree_root=sandbox.root,
                    kb_root=repo_kb_root,
                    tier_override=tier_override,
                    resume=False,
                    session=None,
                )
            else:
                kb_res = refresh_dirty_kb_docs(
                    run_settings,
                    repo_full_name=repo_full_name,
                    head_sha=head_sha,
                    worktree_root=sandbox.root,
                    kb_root=repo_kb_root,
                    tier_override=tier_override,
                    session=None,
                )

        with session_factory() as session:
            repo_row = session.get(Repo, repo_id)
            if repo_row is not None and (mode == "full" or int(kb_res.docs_written) > 0):
                sync_kb_dir_to_db(
                    session,
                    repo_row,
                    repo_kb_dir,
                    cost_usd=float(kb_res.cost_usd or 0.0),
                )
            _clear_repo_dirty_marker(session, repo_full_name, head_sha)
            job_row = session.get(KbRefreshJob, job_id)
            if job_row is not None:
                job_row.status = "completed"
                job_row.commit_sha = head_sha
                job_row.docs_written = int(kb_res.docs_written)
                job_row.cost_usd = round(float(kb_res.cost_usd or 0.0), 6)
                job_row.completed_at = datetime.now(UTC)
            session.commit()
        return {
            "job_id": job_id,
            "repo": repo_full_name,
            "mode": mode,
            "status": "completed",
            "docs_written": kb_res.docs_written,
            "cost_usd": round(float(kb_res.cost_usd or 0.0), 4),
        }
    except Exception as exc:
        logger.exception("KB %s refresh failed for %s (job #%d)", mode, repo_full_name, job_id)
        with session_factory() as session:
            job_row = session.get(KbRefreshJob, job_id)
            if job_row is not None:
                job_row.status = "failed"
                job_row.error_message = str(exc)[:500]
                job_row.completed_at = datetime.now(UTC)
                session.commit()
        return {
            "job_id": job_id,
            "repo": repo_full_name,
            "mode": mode,
            "status": "failed",
            "error": str(exc)[:300],
        }
    finally:
        if own_gh and active_gh is not None:
            active_gh.close()


def process_audit_run_by_id(
    session_factory: sessionmaker[Session],
    settings: Settings,
    run_id: int,
    *,
    gh: GitHubClient | None = None,
) -> dict[str, Any]:
    """Claim (if queued) and execute a specific `RepoAuditRun` by ID."""
    with metering_session_scope(session_factory):
        return _process_audit_run_by_id_impl(session_factory, settings, run_id, gh=gh)


def _process_audit_run_by_id_impl(
    session_factory: sessionmaker[Session],
    settings: Settings,
    run_id: int,
    *,
    gh: GitHubClient | None = None,
) -> dict[str, Any]:
    with session_factory() as session:
        run_row = session.get(RepoAuditRun, run_id)
        if run_row is None:
            return {"run_id": run_id, "status": "missing"}
        if run_row.status == "queued":
            run_row.status = "running"
            run_row.started_at = datetime.now(UTC)
            run_row.error_message = None
            session.flush()
        repo = session.get(Repo, run_row.repo_id)
        if repo is None:
            run_row.status = "failed"
            run_row.error_message = "Repository record no longer exists."
            run_row.completed_at = datetime.now(UTC)
            session.commit()
            return {"run_id": run_id, "status": "failed"}
        repo_org_id = repo.org_id
        if settings.deployment_mode == "saas":
            repo_org_row = (
                session.get(Organization, repo_org_id) if repo_org_id is not None else None
            )
            entitled, entitlement_reason = check_org_saas_entitlement(
                session,
                repo_org_row,
                settings,
                ignore_daily_pr_limit=True,
                ignore_concurrency_limit=True,
            )
            if not entitled:
                run_row.status = "failed"
                run_row.error_message = entitlement_reason
                run_row.completed_at = datetime.now(UTC)
                session.commit()
                return {
                    "run_id": run_id,
                    "status": "failed",
                    "error": entitlement_reason,
                }
        repo_inst_id = resolve_org_installation_id(session, repo=repo, settings=settings)
        repo_full_name = repo.full_name
        audit_kind = run_row.audit_kind
        session.commit()

    own_gh = gh is None
    active_gh: GitHubClient | None = gh
    try:
        if active_gh is None:
            active_gh = _open_scheduler_github_client(
                settings,
                session_factory=session_factory,
                org_id=repo_org_id,
                installation_id=repo_inst_id,
                repositories=[repo_full_name.rsplit("/", 1)[-1]],
            )
        with session_factory() as session:
            run_row = session.get(RepoAuditRun, run_id)
            if run_row is None:
                return {"run_id": run_id, "status": "missing"}
            repo = session.get(Repo, run_row.repo_id)
            if repo is None:
                run_row.status = "failed"
                run_row.error_message = "Repository record no longer exists."
                run_row.completed_at = datetime.now(UTC)
                session.commit()
                return {"run_id": run_id, "status": "failed"}
            req_scan_mode = str((run_row.metrics_json or {}).get("requested_scan_mode") or "auto")
            completed = run_repo_audit(
                session,
                settings,
                active_gh,
                repo,
                run_row.audit_kind,
                trigger_type=run_row.trigger_type,
                requested_by=run_row.requested_by,
                existing_run=run_row,
                force_llm=(run_row.trigger_type == "manual"),
                scan_mode=req_scan_mode,
            )
            alert_payload: tuple[Settings, str] | None = None
            if (
                completed.trigger_type == "scheduled"
                and completed.audit_kind == AUDIT_KIND_SECURITY
                and completed.status == "completed"
            ):
                new_high = list(
                    session.scalars(
                        select(RepoAuditFinding).where(
                            RepoAuditFinding.repo_id == repo.id,
                            RepoAuditFinding.audit_kind == AUDIT_KIND_SECURITY,
                            RepoAuditFinding.first_seen_run_id == completed.id,
                            RepoAuditFinding.status == "open",
                            RepoAuditFinding.severity.in_(("P0", "P1")),
                        )
                    ).all()
                )
                if new_high:
                    strict_alert = is_multi_org_strict(session, settings)
                    if not strict_alert or repo.org_id is not None:
                        notif_settings = effective_notification_settings(
                            session,
                            settings,
                            org_id=repo.org_id,
                            allow_app_fallback=(not strict_alert),
                            allow_env_fallback=(not strict_alert),
                        )
                        if notif_settings.audit_slack_enabled and (
                            notif_settings.oncall_slack_webhook_url
                            or (
                                notif_settings.slack_bot_token
                                and notif_settings.oncall_slack_channel
                            )
                        ):
                            alert_payload = (
                                notif_settings,
                                format_security_oncall_alert(
                                    notif_settings,
                                    [(repo.full_name, f) for f in new_high],
                                ),
                            )
            result_payload = {
                "run_id": completed.id,
                "repo": repo.full_name,
                "audit_kind": completed.audit_kind,
                "status": completed.status,
                "cost_usd": round(float(completed.cost_usd or 0.0), 4),
            }
        if alert_payload is not None:
            try:
                send_oncall_slack_message(alert_payload[0], alert_payload[1])
            except Exception:
                logger.warning(
                    "Failed delivering scheduled security Slack alert for %s (run #%d)",
                    repo_full_name,
                    run_id,
                    exc_info=True,
                )
        return result_payload
    except Exception as exc:
        logger.exception(
            "Repo %s audit failed for %s (run #%d)", audit_kind, repo_full_name, run_id
        )
        with session_factory() as session:
            failed_row = session.get(RepoAuditRun, run_id)
            if failed_row is not None and failed_row.status != "completed":
                failed_row.status = "failed"
                failed_row.error_message = str(exc)[:500]
                failed_row.completed_at = datetime.now(UTC)
                session.commit()
        return {
            "run_id": run_id,
            "repo": repo_full_name,
            "audit_kind": audit_kind,
            "status": "failed",
            "error": str(exc)[:300],
        }
    finally:
        if own_gh and active_gh is not None:
            active_gh.close()


def process_next_kb_refresh_job(
    session: Session, settings: Settings, gh: GitHubClient
) -> dict[str, Any] | None:
    """Atomically claim and execute the oldest queued manual KB refresh job (`SKIP LOCKED`)."""
    job = claim_next_kb_refresh_job(session, recover_stale=True)
    if job is None:
        return None
    candidate_id = job.id
    session.commit()

    job = session.get(KbRefreshJob, candidate_id)
    if job is None:
        return None
    repo = session.get(Repo, job.repo_id)
    if repo is None or "/" not in repo.full_name:
        job.status = "failed"
        job.error_message = "Repository record no longer exists."
        job.completed_at = datetime.now(UTC)
        session.commit()
        return {"job_id": candidate_id, "status": "failed", "error": job.error_message}

    mode = "full" if job.mode == "full" else "incremental"
    run_settings = effective_settings(session, settings, org_id=repo.org_id)
    strict_multi = is_multi_org_strict(session, settings)
    org_row = session.get(Organization, repo.org_id) if repo.org_id is not None else None
    repo_full_name = repo.full_name
    repo_short = repo.name
    default_branch = repo.default_branch
    tier_override = repo.kb_tier
    owner, name = repo_full_name.split("/", 1)
    mirrors = MirrorManager(settings.mirrors_dir, settings.worktrees_dir, github_token=gh.token)
    repo_kb_root, repo_kb_dir = _resolve_repo_kb_paths(
        settings,
        repo_id=repo.id,
        repo_org_id=repo.org_id,
        repo_full_name=repo_full_name,
        repo_name=repo_short,
        strict_multi_org=strict_multi,
        org_slug=org_row.github_login if org_row is not None else None,
    )
    try:
        head_sha = gh.get_branch_head_sha(owner, name, default_branch)
        prev_sha = head_sha
        manifest_path = repo_kb_dir / "manifest.json"
        if mode == "incremental" and manifest_path.is_file():
            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
            prev_sha = str(manifest.get("last_indexed_sha") or head_sha)
        with mirrors.checkout_worktree(
            repo_full_name, base_sha=prev_sha, head_sha=head_sha
        ) as sandbox:
            if mode == "full":
                kb_res = bootstrap_kb(
                    run_settings,
                    repo_full_name=repo_full_name,
                    commit_sha=head_sha,
                    worktree_root=sandbox.root,
                    kb_root=repo_kb_root,
                    tier_override=tier_override,
                    resume=False,
                    session=session,
                )
            else:
                kb_res = refresh_dirty_kb_docs(
                    run_settings,
                    repo_full_name=repo_full_name,
                    head_sha=head_sha,
                    worktree_root=sandbox.root,
                    kb_root=repo_kb_root,
                    tier_override=tier_override,
                    session=session,
                )
        _clear_repo_dirty_marker(session, repo_full_name, head_sha)
        job_row = session.get(KbRefreshJob, candidate_id)
        if job_row is not None:
            job_row.status = "completed"
            job_row.commit_sha = head_sha
            job_row.docs_written = int(kb_res.docs_written)
            job_row.cost_usd = round(float(kb_res.cost_usd or 0.0), 6)
            job_row.completed_at = datetime.now(UTC)
        session.commit()
        return {
            "job_id": candidate_id,
            "repo": repo_full_name,
            "mode": mode,
            "status": "completed",
            "docs_written": kb_res.docs_written,
            "cost_usd": round(float(kb_res.cost_usd or 0.0), 4),
        }
    except Exception as exc:
        logger.exception("Manual KB %s failed for %s (job #%d)", mode, repo_full_name, candidate_id)
        session.rollback()
        job_row = session.get(KbRefreshJob, candidate_id)
        if job_row is not None:
            job_row.status = "failed"
            job_row.error_message = str(exc)[:500]
            job_row.completed_at = datetime.now(UTC)
            session.commit()
        return {
            "job_id": candidate_id,
            "repo": repo_full_name,
            "mode": mode,
            "status": "failed",
            "error": str(exc)[:300],
        }


def _drain_manual_kb_jobs(settings: Settings, *, should_stop: Any = None) -> None:
    factory = get_session_factory()
    with session_scope() as session:
        recover_stale_kb_refresh_jobs(session)
        if not has_queued_kb_refresh_job(session):
            return
    while not (should_stop and should_stop()):
        with session_scope() as session:
            claimed = claim_next_kb_refresh_job(session, recover_stale=False)
            job_id = claimed.id if claimed is not None else None
        if job_id is None:
            return
        # DB session is closed before git/GitHub/LLM execution inside `process_kb_refresh_job`.
        res = process_kb_refresh_job(factory, settings, job_id, gh=None)
        logger.info("Manual KB refresh job processed: %s", json.dumps(res))


def _claim_next_audit_run_id(session: Session) -> int | None:
    stmt = (
        select(RepoAuditRun)
        .where(RepoAuditRun.status == "queued")
        .order_by(RepoAuditRun.created_at.asc(), RepoAuditRun.id.asc())
        .limit(1)
    )
    if session.bind is not None and session.bind.dialect.name == "postgresql":
        stmt = stmt.with_for_update(skip_locked=True)
    run_row = session.scalar(stmt)
    if run_row is None:
        return None
    now = datetime.now(UTC)
    if session.bind is not None and session.bind.dialect.name == "postgresql":
        run_row.status = "running"
        run_row.started_at = now
        run_row.error_message = None
        session.flush()
        return run_row.id
    claimed = session.execute(
        update(RepoAuditRun)
        .where(RepoAuditRun.id == run_row.id, RepoAuditRun.status == "queued")
        .values(status="running", started_at=now, error_message=None)
    )
    if not claimed.rowcount:
        session.rollback()
        return None
    session.flush()
    return run_row.id


def _drain_manual_audit_jobs(settings: Settings, *, should_stop: Any = None) -> None:
    factory = get_session_factory()
    with session_scope() as session:
        recover_stale_audit_runs(session)
        if not has_queued_audit_run(session):
            return
    while not (should_stop and should_stop()):
        with session_scope() as session:
            run_id = _claim_next_audit_run_id(session)
        if run_id is None:
            return
        res = process_audit_run_by_id(factory, settings, run_id, gh=None)
        logger.info("Manual repo audit job processed: %s", json.dumps(res))


def render_weekly_learnings_markdown(
    session: Session,
    repo: Repo,
    *,
    days: int = 14,
    existing_markdown: str = "",
) -> tuple[str, int]:
    """Compile recent human pushback/fix replies into `learnings/conventions.md`."""
    cutoff = datetime.now(UTC) - timedelta(days=days)
    rows = session.execute(
        select(FindingReply, BotFinding)
        .join(BotFinding, BotFinding.id == FindingReply.finding_id)
        .where(
            BotFinding.repo_id == repo.id,
            FindingReply.author_is_bot.is_(False),
            FindingReply.disposition.in_(("pushback", "fixed")),
            FindingReply.created_at_github >= cutoff,
        )
        .order_by(FindingReply.created_at_github.desc())
        .limit(80)
    ).all()
    if not rows:
        return existing_markdown, 0

    pushbacks: list[str] = []
    confirmed: list[str] = []
    seen_titles: set[tuple[str, str]] = set()
    for reply, finding in rows:
        key = (reply.disposition, finding.title.strip().lower())
        if key in seen_titles:
            continue
        seen_titles.add(key)
        snippet = " ".join(reply.body.strip().split())[:220]
        bullet = (
            f"- **PR #{finding.pr_number}** (`{finding.path}` · {finding.title}): "
            f"@{reply.author_login} noted: \"{snippet}\""
        )
        if reply.disposition == "pushback":
            pushbacks.append(bullet)
        else:
            confirmed.append(bullet)

    generated_at = datetime.now(UTC).date().isoformat()
    lines = [
        f"# Review Learnings — {repo.name}",
        "",
        f"_Auto-compiled from human review replies over the last {days} days (updated {generated_at})._",
        "",
        "## Intentional Patterns & Pushback (Avoid Re-Flagging)",
        "",
        *(pushbacks or ["_None recorded in this window._"]),
        "",
        "## Confirmed Recurring Defects (Keep Enforcing)",
        "",
        *(confirmed or ["_None recorded in this window._"]),
        "",
    ]
    rendered = "\n".join(lines)
    if existing_markdown:
        rendered = merge_human_blocks(rendered, extract_human_blocks(existing_markdown))
    return rendered, len(pushbacks) + len(confirmed)


def _open_learnings_pr(
    gh: GitHubClient,
    kb_repo: str,
    week_tag: str,
    updated_files: list[tuple[str, Path]],
) -> str | None:
    owner, name = kb_repo.split("/", 1)
    meta = gh.rest_get(f"repos/{owner}/{name}")
    base_branch = str(meta.get("default_branch") or "main")
    branch_name = f"bisect/learnings-{week_tag.lower()}"
    tmp_dir = Path(tempfile.mkdtemp(prefix="bisect-kb-pr-"))
    try:
        url = f"https://github.com/{kb_repo}.git"
        git_prefix = _git_fetch_args()
        env = _sanitized_env()
        with git_network_env(gh.token) as net_env:
            subprocess.run(
                [*git_prefix, "clone", "--depth", "1", "--branch", base_branch, url, str(tmp_dir)],
                env=net_env,
                check=True,
                capture_output=True,
            )
        subprocess.run(
            ["git", *_UNTRUSTED_GIT_CONFIG_ARGS, "-C", str(tmp_dir), "config", "core.symlinks", "false"],
            env=env,
            check=True,
            capture_output=True,
        )
        subprocess.run(
            ["git", *_UNTRUSTED_GIT_CONFIG_ARGS, "-C", str(tmp_dir), "checkout", "-B", branch_name],
            env=env,
            check=True,
            capture_output=True,
        )
        for rel_path, src_path in updated_files:
            dest = (tmp_dir / rel_path).resolve()
            dest.relative_to(tmp_dir.resolve())
            dest.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(src_path, dest)
        diff_proc = subprocess.run(
            ["git", *_UNTRUSTED_GIT_CONFIG_ARGS, "-C", str(tmp_dir), "status", "--porcelain"],
            env=env,
            capture_output=True,
            text=True,
            check=True,
        )
        if not diff_proc.stdout.strip():
            return None
        subprocess.run(
            ["git", *_UNTRUSTED_GIT_CONFIG_ARGS, "-C", str(tmp_dir), "config", "user.name", "bisect[bot]"],
            env=env,
            check=True,
            capture_output=True,
        )
        subprocess.run(
            [
                "git",
                *_UNTRUSTED_GIT_CONFIG_ARGS,
                "-C",
                str(tmp_dir),
                "config",
                "user.email",
                "bisect[bot]@users.noreply.github.com",
            ],
            env=env,
            check=True,
            capture_output=True,
        )
        subprocess.run(
            ["git", *_UNTRUSTED_GIT_CONFIG_ARGS, "-C", str(tmp_dir), "add", "."],
            env=env,
            check=True,
            capture_output=True,
        )
        subprocess.run(
            [
                "git",
                *_UNTRUSTED_GIT_CONFIG_ARGS,
                "-C",
                str(tmp_dir),
                "commit",
                "-m",
                f"chore(kb): weekly review learnings ({week_tag})",
            ],
            env=env,
            check=True,
            capture_output=True,
        )
        with git_network_env(gh.token) as net_env:
            subprocess.run(
                [*git_prefix, "-C", str(tmp_dir), "push", "--force-with-lease", "origin", branch_name],
                env=net_env,
                check=True,
                capture_output=True,
            )
        pr = gh.create_pull_request(
            owner,
            name,
            title=f"Weekly review learnings ({week_tag})",
            body="Automated summary of recent human pushback and confirmed findings across reviewed repositories.",
            head=branch_name,
            base=base_branch,
        )
        return str(pr.get("html_url") or "")
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)


def run_weekly_learnings(
    session: Session,
    settings: Settings,
    gh: GitHubClient | None = None,
    *,
    days: int = 14,
) -> dict[str, Any]:
    """Update local `learnings/conventions.md` drafts, sync to DB, and optionally open a KB PR."""
    iso_year, iso_week, _ = datetime.now(UTC).isocalendar()
    week_tag = f"{iso_year}-W{iso_week:02d}"
    repos = session.scalars(
        select(Repo).where(Repo.is_archived.is_(False), Repo.kb_enabled.is_(True))
    ).all()
    updated_files: list[tuple[str, Path]] = []
    counts: dict[str, int] = {}

    for repo in repos:
        repo_kb_dir, rel_path = _learnings_repo_kb_dir(settings, repo)
        dest = repo_kb_dir / "learnings" / "conventions.md"
        existing = dest.read_text(encoding="utf-8") if dest.is_file() else ""
        rendered, count = render_weekly_learnings_markdown(
            session, repo, days=days, existing_markdown=existing
        )
        if count == 0:
            continue
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_text(rendered, encoding="utf-8")
        sync_kb_dir_to_db(session, repo, repo_kb_dir)
        updated_files.append((rel_path, dest))
        counts[repo.full_name] = count

    pr_url: str | None = None
    if updated_files and settings.learnings_pr_enabled and settings.kb_repo and gh is not None:
        try:
            pr_url = _open_learnings_pr(gh, settings.kb_repo, week_tag, updated_files)
        except Exception as exc:
            logger.warning("Failed opening weekly learnings PR on %s: %s", settings.kb_repo, exc)

    _set_setting_str(session, LAST_LEARNINGS_WEEK_KEY, week_tag)
    return {"week": week_tag, "repos_updated": counts, "pr_url": pr_url}


def format_weekly_pr_digest(
    session: Session,
    settings: Settings,
    *,
    days: int = 7,
    org_id: int | None = None,
    org_login: str | None = None,
) -> tuple[str, dict[str, Any]]:
    """Build a concise 7-day engineering PR & Bisect review Slack digest."""
    cutoff = datetime.now(UTC) - timedelta(days=days)

    run_stmt = select(
        func.count(BotReviewRun.id),
        func.coalesce(
            func.sum(case((BotReviewRun.confidence_score == 5, 1), else_=0)), 0
        ),
    ).where(
        BotReviewRun.source == "bisect",
        BotReviewRun.status == "completed",
        BotReviewRun.shadow_mode.is_(False),
        BotReviewRun.started_at >= cutoff,
    )
    finding_stmt = (
        select(
            Repo.full_name,
            BotFinding.severity,
            BotFinding.status,
            func.count(BotFinding.id),
        )
        .join(Repo, Repo.id == BotFinding.repo_id)
        .where(
            BotFinding.source == "bisect",
            BotFinding.created_at_github >= cutoff,
        )
    )
    pr_stmt = select(func.count(PullRequest.id)).where(
        PullRequest.state == "MERGED",
        PullRequest.merged_at.is_not(None),
        PullRequest.merged_at >= cutoff,
    )
    if org_id is not None:
        run_stmt = run_stmt.join(Repo, Repo.id == BotReviewRun.repo_id).where(
            Repo.org_id == org_id
        )
        finding_stmt = finding_stmt.where(Repo.org_id == org_id)
        pr_stmt = pr_stmt.join(Repo, Repo.id == PullRequest.repo_id).where(
            Repo.org_id == org_id
        )

    run_row = session.execute(run_stmt).one()
    review_runs = int(run_row[0] or 0)
    clean_5 = int(run_row[1] or 0)
    merged_prs_count = int(session.scalar(pr_stmt) or 0)
    finding_rows = session.execute(
        finding_stmt.group_by(Repo.full_name, BotFinding.severity, BotFinding.status)
    ).all()

    p0 = 0
    p1 = 0
    p2 = 0
    addressed = 0
    total_f = 0
    counts_by_repo: dict[str, int] = {}
    for rname, sev, st, cnt_raw in finding_rows:
        cnt = int(cnt_raw or 0)
        total_f += cnt
        if sev == "P0":
            p0 += cnt
        elif sev == "P1":
            p1 += cnt
        elif sev == "P2":
            p2 += cnt
        if st == "addressed":
            addressed += cnt
        if sev in ("P0", "P1"):
            counts_by_repo[str(rname)] = counts_by_repo.get(str(rname), 0) + cnt

    addr_pct = round(100.0 * addressed / total_f, 1) if total_f else 0.0
    top_repos = sorted(counts_by_repo.items(), key=lambda kv: (-kv[1], kv[0]))[:4]
    stats = {
        "days": days,
        "merged_prs": merged_prs_count,
        "review_runs": review_runs,
        "clean_5_runs": clean_5,
        "findings_total": total_f,
        "p0": p0,
        "p1": p1,
        "p2": p2,
        "addressed_rate_pct": addr_pct,
    }
    display_org = (org_login or "").strip()
    if not display_org and org_id is not None:
        org_row = session.get(Organization, org_id)
        if org_row is not None:
            display_org = org_row.github_login
    if not display_org:
        display_org = settings.github_org
    base_url = (settings.public_url or "").rstrip("/")
    lines = [
        f"*Bisect Weekly PR Digest ({display_org}, last {days}d)*",
        f"• *Merged PRs:* {merged_prs_count} · *Bisect reviews:* {review_runs} ({clean_5} clean 5/5)",
        f"• *Bugs caught:* {total_f} total ({p0} P0, {p1} P1, {p2} P2) · *Addressed:* {addr_pct:.1f}%",
    ]
    if top_repos:
        hot = ", ".join(f"`{name.split('/')[-1]}` ({cnt} P0/P1)" for name, cnt in top_repos)
        lines.append(f"• *Most P0/P1 catches:* {hot}")
    if base_url.startswith("https://"):
        lines.append(f"<{base_url}/analytics|Open Bisect Analytics>")
    return "\n".join(lines), stats


def run_weekly_pr_digest(
    session: Session,
    settings: Settings,
    *,
    force: bool = False,
    org_id: int | None = None,
    org_login: str | None = None,
) -> dict[str, Any]:
    """Send the weekly PR & review summary digest to Slack when enabled."""
    strict = is_multi_org_strict(session, settings)
    if strict and org_id is None:
        return {"sent": False, "reason": "disabled_in_multi_org"}
    allow_fallback = not strict
    now = datetime.now(UTC)
    iso_year, iso_week, _ = now.isocalendar()
    week_tag = f"{iso_year}-W{iso_week:02d}"
    resolved = resolve_notification_config(
        session,
        settings,
        org_id=org_id,
        allow_app_fallback=allow_fallback,
        allow_env_fallback=allow_fallback,
    )
    last_sent = (
        _get_org_setting_str(session, org_id, LAST_WEEKLY_PR_DIGEST_KEY)
        if (strict and org_id is not None)
        else _get_setting_str(session, LAST_WEEKLY_PR_DIGEST_KEY)
    )
    if not force:
        if not resolved.weekly_digest_enabled:
            return {"sent": False, "reason": "disabled"}
        if last_sent == week_tag:
            return {"sent": False, "reason": "already_sent"}
    eff = effective_notification_settings(
        session,
        settings,
        org_id=org_id,
        allow_app_fallback=allow_fallback,
        allow_env_fallback=allow_fallback,
    )
    if not (eff.oncall_slack_webhook_url or (eff.slack_bot_token and eff.oncall_slack_channel)):
        return {"sent": False, "reason": "no_slack_destination"}
    text, stats = format_weekly_pr_digest(
        session, settings, org_id=org_id, org_login=org_login
    )
    # Release any read transaction before outbound Slack HTTP delivery.
    session.rollback()
    # Force-allow sending digest via configured Slack destination even if audit alerts toggle is off.
    send_cfg = eff.model_copy(update={"audit_slack_enabled": True})
    sent = send_oncall_slack_message(send_cfg, text)
    if sent:
        if strict and org_id is not None:
            _set_org_setting_str(session, org_id, LAST_WEEKLY_PR_DIGEST_KEY, week_tag)
        else:
            _set_setting_str(session, LAST_WEEKLY_PR_DIGEST_KEY, week_tag)
    return {"sent": sent, "week": week_tag, "stats": stats}


def _run_multi_org_weekly_digests(
    session_factory: sessionmaker[Session],
    settings: Settings,
    *,
    week_tag: str,
) -> tuple[int, int]:
    """Deliver org-scoped weekly Repo Health and PR digests for active orgs with Slack configured."""
    oncall_sent = 0
    pr_sent = 0
    with session_factory() as session:
        orgs = list(
            session.execute(
                select(Organization.id, Organization.github_login)
                .join(OrgSetting, OrgSetting.org_id == Organization.id)
                .where(
                    Organization.installation_status == "active",
                    OrgSetting.key == NOTIFICATION_SETTINGS_KEY,
                )
                .order_by(Organization.id.asc())
            ).all()
        )

    for org_id_raw, org_login_raw in orgs:
        oid = int(org_id_raw)
        ologin = str(org_login_raw or "").strip() or None
        with session_factory() as session:
            last_oncall_week = _get_org_setting_str(session, oid, LAST_WEEKLY_ONCALL_DIGEST_KEY)
            last_pr_week = _get_org_setting_str(session, oid, LAST_WEEKLY_PR_DIGEST_KEY)
            notif_cfg = resolve_notification_config(
                session,
                settings,
                org_id=oid,
                allow_app_fallback=False,
                allow_env_fallback=False,
            )

        if (
            last_oncall_week != week_tag
            and notif_cfg.enabled
            and notif_cfg.effective_source != "none"
        ):
            try:
                with session_factory() as session:
                    notif_settings = effective_notification_settings(
                        session,
                        settings,
                        org_id=oid,
                        allow_app_fallback=False,
                        allow_env_fallback=False,
                    )
                    digest_text = format_weekly_oncall_digest(
                        session, notif_settings, org_id=oid, org_login=ologin
                    )
                delivered = True if digest_text is None else send_oncall_slack_message(
                    notif_settings, digest_text
                )
                if delivered:
                    with session_factory() as session:
                        _set_org_setting_str(session, oid, LAST_WEEKLY_ONCALL_DIGEST_KEY, week_tag)
                        session.commit()
                    if digest_text is not None:
                        oncall_sent += 1
            except Exception:
                logger.exception(
                    "Org-scoped weekly OnCall digest failed for org_id=%d (%s).", oid, ologin
                )

        if (
            last_pr_week != week_tag
            and notif_cfg.weekly_digest_enabled
            and notif_cfg.effective_source != "none"
        ):
            try:
                with session_factory() as session:
                    eff = effective_notification_settings(
                        session,
                        settings,
                        org_id=oid,
                        allow_app_fallback=False,
                        allow_env_fallback=False,
                    )
                    digest_text, _ = format_weekly_pr_digest(
                        session, settings, org_id=oid, org_login=ologin
                    )
                send_cfg = eff.model_copy(update={"audit_slack_enabled": True})
                if send_oncall_slack_message(send_cfg, digest_text):
                    with session_factory() as session:
                        _set_org_setting_str(session, oid, LAST_WEEKLY_PR_DIGEST_KEY, week_tag)
                        session.commit()
                    pr_sent += 1
            except Exception:
                logger.exception(
                    "Org-scoped weekly PR digest failed for org_id=%d (%s).", oid, ologin
                )

    return oncall_sent, pr_sent


def run_periodic_finding_reconciliation(
    settings: Settings,
    gh: GitHubClient | None = None,
    *,
    force: bool = False,
    session_factory: sessionmaker[Session] | None = None,
) -> dict[str, Any]:
    """Run the rate-limited periodic sweep over stale open Bisect findings on merged PRs."""
    factory = session_factory or get_session_factory()
    now = datetime.now(UTC)
    with factory() as session:
        run_settings = effective_settings(session, settings)
        if not force and not run_settings.finding_reconcile_enabled:
            return {"ran": False, "reason": "disabled"}
        last_iso = _get_setting_str(session, LAST_FINDING_RECONCILE_KEY)
        if not force and last_iso:
            try:
                last_dt = datetime.fromisoformat(last_iso)
                if last_dt.tzinfo is None:
                    last_dt = last_dt.replace(tzinfo=UTC)
                interval = timedelta(hours=max(1, int(run_settings.finding_reconcile_sweep_interval_hours)))
                if (now - last_dt) < interval:
                    return {"ran": False, "reason": "cooldown"}
            except ValueError:
                pass
        if run_settings.backend != "agy":
            budget_ok, budget_reason = check_org_spend_budget(session, run_settings)
            if not budget_ok:
                return {"ran": False, "reason": budget_reason}
        if gh is None and not (
            settings.has_github_app
            or (settings.github_token or "").strip()
            or has_configured_github_app(settings, db=session)
        ):
            return {"ran": False, "reason": "github_credentials_not_configured"}

    if gh is not None:
        report = sweep_stale_open_findings(
            factory,
            settings,
            gh,
            days=settings.finding_reconcile_lookback_days,
            limit=settings.finding_reconcile_sweep_max,
        )
    else:
        with _open_scheduler_github_client(settings, session_factory=factory) as own_gh:
            report = sweep_stale_open_findings(
                factory,
                settings,
                own_gh,
                days=settings.finding_reconcile_lookback_days,
                limit=settings.finding_reconcile_sweep_max,
            )
    with factory() as session:
        _set_setting_str(session, LAST_FINDING_RECONCILE_KEY, datetime.now(UTC).isoformat())
        session.commit()
    return {"ran": True, **report}


def _reconcile_recent_activity_detached(
    settings: Settings,
    gh: GitHubClient | None = None,
    *,
    days: int = 2,
    session_factory: sessionmaker[Session] | None = None,
) -> dict[str, Any]:
    """Run per-org backfill and open-PR thread reconciliation with short-lived DB checkouts."""
    with _scheduler_session(session_factory) as session:
        has_env_creds = bool(settings.has_github_app or (settings.github_token or "").strip())
        has_any_creds = bool(
            gh is not None or has_env_creds or has_configured_github_app(settings, db=session)
        )
        if not has_any_creds:
            return {
                "skipped": True,
                "reason": "github_credentials_not_configured",
                "orgs_reconciled": 0,
                "open_prs_reconciled": 0,
            }
        all_orgs = list(
            session.scalars(select(Organization).order_by(Organization.id.asc())).all()
        )
        targets: list[tuple[int | None, str, str, int | None]] = []
        include_null_org_repos = False
        if all_orgs:
            active_orgs = [
                o
                for o in all_orgs
                if str(o.installation_status or "active").strip().lower() == "active"
            ]
            for org in active_orgs:
                if org.installation_id is not None:
                    targets.append(
                        (
                            org.id,
                            org.github_login,
                            org.account_type or "Organization",
                            int(org.installation_id),
                        )
                    )
                elif gh is not None or (
                    settings.deployment_mode == "self_hosted" and has_env_creds
                ):
                    targets.append(
                        (
                            org.id,
                            org.github_login,
                            org.account_type or "Organization",
                            None,
                        )
                    )
            if (
                settings.deployment_mode == "self_hosted"
                and len(all_orgs) == 1
                and len(targets) == 1
            ):
                include_null_org_repos = True
        elif settings.deployment_mode == "self_hosted" and (gh is not None or has_env_creds):
            targets.append(
                (
                    None,
                    settings.github_org,
                    "Organization",
                    settings.github_app_installation_id,
                )
            )
            include_null_org_repos = True

    if not targets:
        return {
            "skipped": True,
            "reason": "no_active_organizations",
            "orgs_reconciled": 0,
            "open_prs_reconciled": 0,
        }

    cutoff = datetime.now(UTC) - timedelta(days=7)
    per_org_results: list[dict[str, Any]] = []
    total_threads_synced = 0

    for target_org_id, target_login, target_account_type, target_inst_id in targets:
        active_gh: GitHubClient | None = None
        owns_client = gh is None
        org_entry: dict[str, Any] = {
            "org": target_login,
            "org_id": target_org_id,
            "account_type": target_account_type,
        }
        try:
            active_gh = (
                gh
                if gh is not None
                else _open_scheduler_github_client(
                    settings,
                    session_factory=session_factory,
                    org_id=target_org_id,
                    installation_id=target_inst_id,
                )
            )
            try:
                with _scheduler_session(session_factory) as session:
                    summary = backfill_github_org(
                        session,
                        active_gh,
                        org=target_login,
                        days=days,
                        org_id=target_org_id,
                        account_type=target_account_type,
                    )
                org_entry["github_sync"] = asdict(summary)
            except Exception as exc:
                logger.exception("GitHub org backfill failed for %s", target_login)
                org_entry["backfill_error"] = str(exc)[:300]

            with _scheduler_session(session_factory) as session:
                stmt = (
                    select(Repo, BotFinding.pr_number, PullRequest.state)
                    .join(Repo, Repo.id == BotFinding.repo_id)
                    .outerjoin(PullRequest, PullRequest.id == BotFinding.pull_request_id)
                    .where(
                        BotFinding.source == "bisect",
                        BotFinding.status == "open",
                        BotFinding.created_at_github >= cutoff,
                    )
                )
                if target_org_id is not None:
                    if include_null_org_repos:
                        stmt = stmt.where(
                            or_(Repo.org_id == target_org_id, Repo.org_id.is_(None))
                        )
                    else:
                        stmt = stmt.where(Repo.org_id == target_org_id)
                open_prs = [
                    (repo.id, repo.full_name, int(pr_number), pr_state == "MERGED")
                    for repo, pr_number, pr_state in session.execute(stmt.distinct()).all()
                ]

            threads_synced = 0
            for repo_id, repo_full_name, pr_number, pr_merged in open_prs:
                owner, name = repo_full_name.split("/", 1)
                prefetched = _prefetch_pr_review_threads(
                    active_gh, owner, name, pr_number, repo_full_name
                )
                with _scheduler_session(session_factory) as session:
                    repo_row = session.get(Repo, repo_id)
                    if repo_row is not None:
                        reconcile_prior_threads(
                            session,
                            active_gh,
                            repo_row,
                            pr_number,
                            pr_merged=pr_merged,
                            prefetched_threads=prefetched,
                        )
                        threads_synced += 1
            org_entry["open_prs_reconciled"] = threads_synced
            total_threads_synced += threads_synced
        except Exception as exc:
            logger.exception("Reconciliation failed for org %s", target_login)
            org_entry["error"] = str(exc)[:300]
        finally:
            if owns_client and active_gh is not None:
                try:
                    active_gh.close()
                except Exception:
                    pass
        per_org_results.append(org_entry)

    result: dict[str, Any] = {
        "orgs_reconciled": len(per_org_results),
        "open_prs_reconciled": total_threads_synced,
        "orgs": per_org_results,
    }
    if len(per_org_results) == 1 and "github_sync" in per_org_results[0]:
        result["github_sync"] = per_org_results[0]["github_sync"]
    return result


def _run_daily_kb_maintenance_detached(
    settings: Settings,
    gh: GitHubClient | None = None,
    *,
    session_factory: sessionmaker[Session] | None = None,
) -> list[dict[str, Any]]:
    """Run daily KB refresh across enabled repos closing DB sessions during git/LLM execution."""
    with _scheduler_session(session_factory) as session:
        dirty_row = session.get(AppSetting, KB_DIRTY_REPOS_KEY)
        dirty_map: dict[str, Any] = dict((dirty_row.value_json or {}) if dirty_row else {})
        strict_multi = is_multi_org_strict(session, settings)
        org_slugs = dict(session.execute(select(Organization.id, Organization.github_login)).all())
        repo_specs = [
            (
                r.id,
                r.org_id,
                org_slugs.get(r.org_id) if r.org_id is not None else None,
                resolve_org_installation_id(session, repo=r, settings=settings),
                r.full_name,
                r.name,
                r.default_branch,
                r.kb_tier,
                effective_settings(session, settings, org_id=r.org_id),
            )
            for r in session.scalars(
                select(Repo).where(Repo.is_archived.is_(False), Repo.kb_enabled.is_(True))
            ).all()
        ]
    enabled_names = {spec[4] for spec in repo_specs}
    dirty_map = {k: v for k, v in dirty_map.items() if k in enabled_names}
    results: list[dict[str, Any]] = []
    gh_clients: dict[tuple[int | None, str] | None, GitHubClient] = {}
    if gh is not None:
        gh_clients[None] = gh

    try:
        for (
            repo_id,
            repo_org_id,
            repo_org_slug,
            repo_inst_id,
            repo_full_name,
            repo_name,
            default_branch,
            kb_tier,
            run_settings,
        ) in repo_specs:
            repo_kb_root, repo_kb_dir = _resolve_repo_kb_paths(
                settings,
                repo_id=repo_id,
                repo_org_id=repo_org_id,
                repo_full_name=repo_full_name,
                repo_name=repo_name,
                strict_multi_org=strict_multi,
                org_slug=repo_org_slug,
            )
            manifest_path = repo_kb_dir / "manifest.json"
            has_manifest = manifest_path.is_file()
            owner, name = repo_full_name.split("/", 1)
            try:
                if gh is not None:
                    active_gh = gh
                else:
                    gh_key = (repo_inst_id, name)
                    if gh_key not in gh_clients:
                        gh_clients[gh_key] = _open_scheduler_github_client(
                            settings,
                            session_factory=session_factory,
                            org_id=repo_org_id,
                            installation_id=repo_inst_id,
                            repositories=[name],
                        )
                    active_gh = gh_clients[gh_key]
                mirrors = MirrorManager(
                    settings.mirrors_dir, settings.worktrees_dir, github_token=active_gh.token
                )
                head_sha = active_gh.get_branch_head_sha(owner, name, default_branch)
                if has_manifest:
                    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
                    prev_sha = str(manifest.get("last_indexed_sha") or head_sha)
                    if prev_sha == head_sha and repo_full_name not in dirty_map:
                        continue
                else:
                    prev_sha = head_sha
                with mirrors.checkout_worktree(
                    repo_full_name, base_sha=prev_sha, head_sha=head_sha
                ) as sandbox:
                    kb_res = refresh_dirty_kb_docs(
                        run_settings,
                        repo_full_name=repo_full_name,
                        head_sha=head_sha,
                        worktree_root=sandbox.root,
                        kb_root=repo_kb_root,
                        tier_override=kb_tier,
                        session=None,
                    )
                    with _scheduler_session(session_factory) as session:
                        repo_row = session.get(Repo, repo_id)
                        if repo_row is not None and int(kb_res.docs_written) > 0:
                            sync_kb_dir_to_db(
                                session, repo_row, repo_kb_dir, cost_usd=float(kb_res.cost_usd or 0.0)
                            )
                        revert_res = generate_revert_dossiers(
                            session,
                            run_settings,
                            repo_full_name=repo_full_name,
                            worktree_root=sandbox.root,
                            kb_root=repo_kb_root,
                            days=14,
                            limit=5,
                        )
                dirty_map.pop(repo_full_name, None)
                results.append(
                    {"repo": repo_full_name, "kb": asdict(kb_res), "reverts": revert_res}
                )
            except Exception as exc:
                logger.exception("Daily KB refresh failed for %s", repo_full_name)
                results.append({"repo": repo_full_name, "error": str(exc)[:300]})
    finally:
        if gh is None:
            for client in gh_clients.values():
                try:
                    client.close()
                except Exception:
                    pass

    with _scheduler_session(session_factory) as session:
        dirty_row = session.get(AppSetting, KB_DIRTY_REPOS_KEY)
        if dirty_row is not None:
            dirty_row.value_json = dirty_map
        _set_setting_str(session, LAST_KB_REFRESH_KEY, datetime.now(UTC).date().isoformat())
    return results


def _run_weekly_learnings_detached(
    settings: Settings,
    gh: GitHubClient | None = None,
    *,
    days: int = 14,
    session_factory: sessionmaker[Session] | None = None,
) -> dict[str, Any]:
    """Compile weekly learnings without holding a DB session open during git clone/push/PR creation."""
    iso_year, iso_week, _ = datetime.now(UTC).isocalendar()
    week_tag = f"{iso_year}-W{iso_week:02d}"
    updated_files: list[tuple[str, Path]] = []
    counts: dict[str, int] = {}

    with _scheduler_session(session_factory) as session:
        repos = session.scalars(
            select(Repo).where(Repo.is_archived.is_(False), Repo.kb_enabled.is_(True))
        ).all()
        for repo in repos:
            repo_kb_dir, rel_path = _learnings_repo_kb_dir(settings, repo)
            dest = repo_kb_dir / "learnings" / "conventions.md"
            existing = dest.read_text(encoding="utf-8") if dest.is_file() else ""
            rendered, count = render_weekly_learnings_markdown(
                session, repo, days=days, existing_markdown=existing
            )
            if count == 0:
                continue
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_text(rendered, encoding="utf-8")
            sync_kb_dir_to_db(session, repo, repo_kb_dir)
            updated_files.append((rel_path, dest))
            counts[repo.full_name] = count

    pr_url: str | None = None
    if updated_files and settings.learnings_pr_enabled and settings.kb_repo and gh is not None:
        try:
            pr_url = _open_learnings_pr(gh, settings.kb_repo, week_tag, updated_files)
        except Exception as exc:
            logger.warning("Failed opening weekly learnings PR on %s: %s", settings.kb_repo, exc)

    with _scheduler_session(session_factory) as session:
        _set_setting_str(session, LAST_LEARNINGS_WEEK_KEY, week_tag)
    return {"week": week_tag, "repos_updated": counts, "pr_url": pr_url}


def _run_scheduled_audits_detached(
    settings: Settings,
    gh: GitHubClient | None,
    *,
    audit_kind: str,
    cadences: Sequence[str],
    send_alert: bool,
    last_date_key: str,
    today: str,
) -> list[dict[str, Any]]:
    """Run scheduled repo audits with per-repo DB sessions instead of one multi-minute session."""
    cadence_col = (
        Repo.security_audit_cadence
        if audit_kind == AUDIT_KIND_SECURITY
        else Repo.test_audit_cadence
    )
    with session_scope() as session:
        repo_ids = list(
            session.scalars(
                select(Repo.id)
                .where(Repo.is_archived.is_(False), cadence_col.in_(tuple(cadences)))
                .order_by(Repo.id.asc())
            ).all()
        )
        strict_multi = is_multi_org_strict(session, settings)

    results: list[dict[str, Any]] = []
    alert_items_by_org: dict[int | None, list[tuple[str, RepoAuditFinding]]] = {}
    gh_clients: dict[tuple[int | None, str] | None, GitHubClient] = {}
    if gh is not None:
        gh_clients[None] = gh
    try:
        for repo_id in repo_ids:
            with session_scope() as session:
                repo = session.get(Repo, repo_id)
                if repo is None:
                    continue
                if gh is not None:
                    active_gh = gh
                else:
                    inst_id = resolve_org_installation_id(session, repo=repo, settings=settings)
                    gh_key = (inst_id, repo.name)
                    if gh_key not in gh_clients:
                        gh_clients[gh_key] = _open_scheduler_github_client(
                            settings,
                            org_id=repo.org_id,
                            installation_id=inst_id,
                            repositories=[repo.name],
                        )
                    active_gh = gh_clients[gh_key]
                run = run_repo_audit(
                    session,
                    settings,
                    active_gh,
                    repo,
                    audit_kind,
                    trigger_type="scheduled",
                    requested_by="scheduler",
                )
                results.append(
                    {
                        "run_id": run.id,
                        "repo": repo.full_name,
                        "status": run.status,
                        "cost_usd": round(float(run.cost_usd or 0.0), 4),
                    }
                )
                if (
                    send_alert
                    and audit_kind == AUDIT_KIND_SECURITY
                    and run.status == "completed"
                    and (not strict_multi or repo.org_id is not None)
                ):
                    new_high = session.scalars(
                        select(RepoAuditFinding).where(
                            RepoAuditFinding.first_seen_run_id == run.id,
                            RepoAuditFinding.severity.in_(("P0", "P1")),
                            RepoAuditFinding.status == "open",
                        )
                    ).all()
                    if new_high:
                        bucket = alert_items_by_org.setdefault(repo.org_id, [])
                        for finding in new_high:
                            session.expunge(finding)
                            bucket.append((repo.full_name, finding))
    finally:
        if gh is None:
            for client in gh_clients.values():
                try:
                    client.close()
                except Exception:
                    pass

    if send_alert and alert_items_by_org:
        for oid, items in alert_items_by_org.items():
            if strict_multi and oid is None:
                continue
            with session_scope() as session:
                notif_settings = effective_notification_settings(
                    session,
                    settings,
                    org_id=oid,
                    allow_app_fallback=(not strict_multi),
                    allow_env_fallback=(not strict_multi),
                )
            send_oncall_slack_message(
                notif_settings, format_security_oncall_alert(notif_settings, items)
            )

    with session_scope() as session:
        _set_setting_str(session, last_date_key, today)
    return results


def run_scheduler_loop(
    settings: Settings,
    *,
    once: bool = False,
    with_kb: bool = False,
    with_learnings: bool = False,
    with_security_audit: bool = False,
    with_test_audit: bool = False,
    with_finding_reconcile: bool = False,
    stop_event: threading.Event | None = None,
) -> None:
    """Run periodic reconciliation (15m), daily KB & security audits, and weekly learnings & CI/test audits."""
    stop_flag = False
    prev_sigterm: Any = None
    prev_sigint: Any = None
    installed_signals = False
    is_main_thread = threading.current_thread() is threading.main_thread()

    def _handle_signal(signum: int, _frame: Any) -> None:
        nonlocal stop_flag
        logger.info("Scheduler received signal %d; stopping.", signum)
        stop_flag = True

    if is_main_thread:
        try:
            prev_sigterm = signal.signal(signal.SIGTERM, _handle_signal)
            prev_sigint = signal.signal(signal.SIGINT, _handle_signal)
            installed_signals = True
        except ValueError:
            installed_signals = False

    def _should_stop() -> bool:
        return stop_flag or (stop_event is not None and stop_event.is_set())

    interval_s = max(60, settings.reconcile_interval_minutes * 60)
    last_reconcile = 0.0
    logger.info(
        "Starting roe-bisect scheduler (reconcile=%dm, kb_enabled=%s @ %02d:00 UTC, learnings_pr=%s)",
        settings.reconcile_interval_minutes,
        settings.kb_refresh_enabled,
        settings.kb_refresh_hour_utc,
        settings.learnings_pr_enabled,
    )

    try:
        while not _should_stop():
            with metering_session_scope(get_session_factory()):
                now = datetime.now(UTC)
                mono = time.monotonic()
                if once or (mono - last_reconcile) >= interval_s:
                    try:
                        rec = _reconcile_recent_activity_detached(settings)
                        if rec.get("skipped"):
                            logger.debug("Reconciliation skipped: %s", rec.get("reason"))
                        else:
                            logger.info("Reconciliation complete: %s", json.dumps(rec))
                    except Exception:
                        logger.exception("Reconciliation sweep failed.")
                    last_reconcile = time.monotonic()

                today = now.date().isoformat()
                should_kb = with_kb or (
                    not once and settings.kb_refresh_enabled and now.hour >= settings.kb_refresh_hour_utc
                )
                if should_kb and not _should_stop():
                    with session_scope() as session:
                        last_day = _get_setting_str(session, LAST_KB_REFRESH_KEY)
                    if with_kb or last_day != today:
                        try:
                            res = _run_daily_kb_maintenance_detached(settings, None)
                            logger.info("Daily KB maintenance complete (%d repo(s)).", len(res))
                        except Exception:
                            logger.exception("Daily KB maintenance failed.")

                iso_year, iso_week, _ = now.isocalendar()
                week_tag = f"{iso_year}-W{iso_week:02d}"
                should_learn = with_learnings or (
                    not once
                    and settings.learnings_pr_enabled
                    and now.weekday() == settings.learnings_weekday_utc
                    and now.hour >= settings.kb_refresh_hour_utc
                )
                if should_learn and not _should_stop():
                    with session_scope() as session:
                        last_week = _get_setting_str(session, LAST_LEARNINGS_WEEK_KEY)
                    if with_learnings or last_week != week_tag:
                        try:
                            with _open_scheduler_github_client(settings) as gh:
                                res = _run_weekly_learnings_detached(settings, gh)
                                logger.info("Weekly learnings run complete: %s", json.dumps(res))
                        except Exception:
                            logger.exception("Weekly learnings job failed.")

                if not _should_stop():
                    try:
                        _drain_manual_kb_jobs(settings, should_stop=_should_stop)
                    except Exception:
                        logger.exception("Manual KB refresh polling failed.")

                # Scheduled Security audits (daily repos every day; weekly repos on audit_weekday_utc)
                should_sec = with_security_audit or (
                    not once
                    and settings.security_audit_enabled
                    and now.hour >= settings.audit_hour_utc
                )
                if should_sec and not _should_stop():
                    with session_scope() as session:
                        last_sec_day = _get_setting_str(session, LAST_SECURITY_AUDIT_DATE_KEY)
                    if with_security_audit or last_sec_day != today:
                        cadences: tuple[str, ...] = (
                            ("daily", "weekly")
                            if (with_security_audit or now.weekday() == settings.audit_weekday_utc)
                            else ("daily",)
                        )
                        try:
                            sec_res = _run_scheduled_audits_detached(
                                settings,
                                None,
                                audit_kind=AUDIT_KIND_SECURITY,
                                cadences=cadences,
                                send_alert=True,
                                last_date_key=LAST_SECURITY_AUDIT_DATE_KEY,
                                today=today,
                            )
                            logger.info(
                                "Scheduled security audits complete (%d repo(s)).", len(sec_res)
                            )
                        except Exception:
                            logger.exception("Scheduled security audits failed.")

                # Scheduled CI/CD & Test audits (daily repos every day; weekly repos on audit_weekday_utc)
                should_test = with_test_audit or (
                    not once
                    and settings.test_audit_enabled
                    and now.hour >= settings.audit_hour_utc
                )
                if should_test and not _should_stop():
                    with session_scope() as session:
                        last_test_day = _get_setting_str(session, LAST_TEST_AUDIT_DATE_KEY)
                    if with_test_audit or last_test_day != today:
                        cadences = (
                            ("daily", "weekly")
                            if (with_test_audit or now.weekday() == settings.audit_weekday_utc)
                            else ("daily",)
                        )
                        try:
                            test_res = _run_scheduled_audits_detached(
                                settings,
                                None,
                                audit_kind=AUDIT_KIND_CI_TESTS,
                                cadences=cadences,
                                send_alert=False,
                                last_date_key=LAST_TEST_AUDIT_DATE_KEY,
                                today=today,
                            )
                            logger.info(
                                "Scheduled CI/test audits complete (%d repo(s)).", len(test_res)
                            )
                        except Exception:
                            logger.exception("Scheduled CI/test audits failed.")

                # Weekly OnCall Slack rollup digest (Mondays at audit_hour_utc)
                should_digest = (
                    not once
                    and now.weekday() == settings.audit_weekday_utc
                    and now.hour >= settings.audit_hour_utc
                )
                if should_digest and not _should_stop():
                    with session_scope() as session:
                        strict_digest = is_multi_org_strict(session, settings)
                        last_digest_week = _get_setting_str(session, LAST_WEEKLY_ONCALL_DIGEST_KEY)
                        last_pr_digest_week = _get_setting_str(session, LAST_WEEKLY_PR_DIGEST_KEY)
                        single_org_id = (
                            session.scalar(select(Organization.id).order_by(Organization.id.asc()).limit(1))
                            if not strict_digest
                            else None
                        )
                        notif_cfg = (
                            resolve_notification_config(
                                session,
                                settings,
                                org_id=single_org_id,
                                allow_app_fallback=True,
                                allow_env_fallback=True,
                            )
                            if not strict_digest
                            else None
                        )
                    if strict_digest:
                        try:
                            _run_multi_org_weekly_digests(
                                get_session_factory(), settings, week_tag=week_tag
                            )
                        except Exception:
                            logger.exception("Multi-org weekly digests failed.")
                    else:
                        if (
                            notif_cfg is not None
                            and last_digest_week != week_tag
                            and notif_cfg.enabled
                            and notif_cfg.effective_source != "none"
                        ):
                            try:
                                with session_scope() as session:
                                    notif_settings = effective_notification_settings(
                                        session,
                                        settings,
                                        org_id=single_org_id,
                                        allow_app_fallback=True,
                                        allow_env_fallback=True,
                                    )
                                    digest_text = format_weekly_oncall_digest(
                                        session, notif_settings
                                    )
                                delivered = (
                                    True
                                    if digest_text is None
                                    else send_oncall_slack_message(notif_settings, digest_text)
                                )
                                if delivered:
                                    with session_scope() as session:
                                        _set_setting_str(
                                            session, LAST_WEEKLY_ONCALL_DIGEST_KEY, week_tag
                                        )
                            except Exception:
                                logger.exception("Weekly OnCall audit digest failed.")

                        if (
                            notif_cfg is not None
                            and last_pr_digest_week != week_tag
                            and notif_cfg.weekly_digest_enabled
                            and notif_cfg.effective_source != "none"
                        ):
                            try:
                                with session_scope() as session:
                                    eff = effective_notification_settings(
                                        session,
                                        settings,
                                        org_id=single_org_id,
                                        allow_app_fallback=True,
                                        allow_env_fallback=True,
                                    )
                                    digest_text, _ = format_weekly_pr_digest(session, settings)
                                send_cfg = eff.model_copy(update={"audit_slack_enabled": True})
                                if send_oncall_slack_message(send_cfg, digest_text):
                                    with session_scope() as session:
                                        _set_setting_str(
                                            session, LAST_WEEKLY_PR_DIGEST_KEY, week_tag
                                        )
                            except Exception:
                                logger.exception("Weekly PR digest failed.")

                if not _should_stop():
                    try:
                        _drain_manual_audit_jobs(settings, should_stop=_should_stop)
                    except Exception:
                        logger.exception("Manual repo audit polling failed.")

                if settings.autofix_enabled and not _should_stop():
                    try:
                        polled = poll_awaiting_autofix_jobs(get_session_factory(), settings)
                        if polled:
                            logger.info("Polled Auto-PR gates: %s", json.dumps(polled))
                    except Exception:
                        logger.exception("Auto-PR gate polling failed.")

                if (
                    with_finding_reconcile or (not once and settings.finding_reconcile_enabled)
                ) and not _should_stop():
                    try:
                        frec = run_periodic_finding_reconciliation(
                            settings, force=with_finding_reconcile
                        )
                        if frec.get("ran"):
                            logger.info(
                                "Periodic finding reconciliation complete: checked=%s before_merge=%s followup=%s still_open=%s skipped=%s",
                                frec.get("checked"),
                                frec.get("addressed_before_merge"),
                                frec.get("addressed_followup"),
                                frec.get("still_open"),
                                frec.get("skipped"),
                            )
                    except Exception:
                        logger.exception("Periodic finding reconciliation sweep failed.")

                if once:
                    return

                for tick in range(30):
                    if _should_stop():
                        break
                    if tick > 0 and tick % 5 == 0:
                        try:
                            _drain_manual_kb_jobs(settings, should_stop=_should_stop)
                        except Exception:
                            logger.exception("Manual KB refresh polling failed.")
                        try:
                            _drain_manual_audit_jobs(settings, should_stop=_should_stop)
                        except Exception:
                            logger.exception("Manual repo audit polling failed.")
                    if stop_event is not None:
                        if stop_event.wait(timeout=1.0):
                            break
                    else:
                        time.sleep(1.0)
    finally:
        if installed_signals:
            try:
                signal.signal(signal.SIGTERM, prev_sigterm)
                signal.signal(signal.SIGINT, prev_sigint)
            except ValueError:
                pass


def _hydrate_kb_dir_from_db(
    session_factory: sessionmaker[Session],
    repo_id: int,
    repo_kb_dir: Path,
) -> bool:
    """Hydrate `repo_kb_dir` from the latest DB `KbSnapshot` + `KbDoc` rows on ephemeral containers.

    Preserves `manifest.json` (`last_indexed_sha`) and existing `<!-- bisect:human -->` blocks
    when an incremental KB refresh executes on a fresh stateless container filesystem.
    """
    with session_factory() as session:
        snap = session.scalar(
            select(KbSnapshot)
            .where(KbSnapshot.repo_id == repo_id, KbSnapshot.is_current.is_(True))
            .order_by(KbSnapshot.id.desc())
            .limit(1)
        )
        if snap is None:
            snap = session.scalar(
                select(KbSnapshot)
                .where(KbSnapshot.repo_id == repo_id)
                .order_by(KbSnapshot.id.desc())
                .limit(1)
            )
        if snap is None:
            return False
        manifest_data = dict(snap.manifest_json) if isinstance(snap.manifest_json, dict) else {}
        if snap.commit_sha and not manifest_data.get("last_indexed_sha"):
            manifest_data["last_indexed_sha"] = snap.commit_sha
        docs = list(
            session.execute(
                select(KbDoc.path, KbDoc.content).where(KbDoc.snapshot_id == snap.id)
            ).all()
        )

    repo_kb_dir.mkdir(parents=True, exist_ok=True)
    resolved_root = repo_kb_dir.resolve()
    for rel_path, content in docs:
        cleaned = str(rel_path or "").strip().replace("\\", "/").lstrip("/")
        if not cleaned or "\x00" in cleaned or ".." in cleaned.split("/"):
            continue
        dest = (repo_kb_dir / cleaned).resolve()
        if not dest.is_relative_to(resolved_root):
            continue
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_text(str(content or ""), encoding="utf-8")

    manifest_dest = repo_kb_dir / "manifest.json"
    manifest_dest.write_text(json.dumps(manifest_data, indent=2) + "\n", encoding="utf-8")
    return True


def run_cloudflare_cron_tick(
    session_factory: sessionmaker[Session],
    settings: Settings,
) -> dict[str, Any]:
    """Execute one non-blocking Cloudflare Cron maintenance tick and return queued jobs for fan-out.

    Unlike `run_scheduler_loop`, never executes long-running LLM jobs inline; instead creates
    DB job rows and returns them in `enqueued_jobs` so the Cloudflare Worker pushes them onto
    `JOB_QUEUE` for parallel container execution.
    """
    enqueued_jobs: list[dict[str, Any]] = []
    seen_jobs: set[tuple[str, int]] = set()
    summary: dict[str, Any] = {
        "reclaimed_review_jobs": 0,
        "reclaimed_autofix_jobs": 0,
        "orphaned_jobs_swept": 0,
        "activity_reconciled": False,
        "kb_enqueued": 0,
        "security_audits_enqueued": 0,
        "test_audits_enqueued": 0,
        "oncall_digest_sent": False,
        "pr_digest_sent": False,
        "autofix_polled": 0,
        "finding_reconcile_ran": False,
    }

    def _add_job(job_type: str, job_id: int, org_id: int | None) -> None:
        key = (job_type, int(job_id))
        if key in seen_jobs or int(job_id) < 1:
            return
        seen_jobs.add(key)
        entry: dict[str, Any] = {"job_type": job_type, "job_id": int(job_id)}
        if org_id is not None and int(org_id) > 0:
            entry["org_id"] = int(org_id)
        enqueued_jobs.append(entry)

    now = datetime.now(UTC)
    today = now.date().isoformat()
    iso_year, iso_week, _ = now.isocalendar()
    week_tag = f"{iso_year}-W{iso_week:02d}"
    orphan_cutoff = now - timedelta(seconds=30)

    with metering_session_scope(session_factory):
        # 1. Reclaim stale-locked jobs and sweep any orphaned queued jobs.
        with session_factory() as session:
            reclaimed_review_ids, reclaimed_total = reclaim_stale_job_ids(
                session,
                stale_lock_minutes=settings.worker_stale_lock_minutes,
                max_attempts=settings.worker_max_attempts,
                limit=100,
                max_runtime_minutes=settings.worker_max_runtime_minutes,
            )
            summary["reclaimed_review_jobs"] = reclaimed_total
            recover_stale_kb_refresh_jobs(session)
            recover_stale_audit_runs(session)
            summary["reclaimed_autofix_jobs"] = reclaim_stale_autofix_jobs(session)

            if reclaimed_review_ids:
                for jid, oid in session.execute(
                    select(ReviewJob.id, Repo.org_id)
                    .join(Repo, Repo.id == ReviewJob.repo_id)
                    .where(ReviewJob.id.in_(reclaimed_review_ids))
                ).all():
                    _add_job("review", int(jid), int(oid) if oid is not None else None)

            orphan_count = 0
            for jid, oid in session.execute(
                select(ReviewJob.id, Repo.org_id)
                .join(Repo, Repo.id == ReviewJob.repo_id)
                .where(
                    ReviewJob.status == "queued",
                    ReviewJob.created_at <= orphan_cutoff,
                    or_(ReviewJob.next_attempt_at.is_(None), ReviewJob.next_attempt_at <= now),
                )
                .order_by(ReviewJob.id.asc())
                .limit(50)
            ).all():
                prev_len = len(enqueued_jobs)
                _add_job("review", int(jid), int(oid) if oid is not None else None)
                if len(enqueued_jobs) > prev_len:
                    orphan_count += 1

            for jid, oid in session.execute(
                select(KbRefreshJob.id, Repo.org_id)
                .join(Repo, Repo.id == KbRefreshJob.repo_id)
                .where(KbRefreshJob.status == "queued", KbRefreshJob.created_at <= orphan_cutoff)
                .order_by(KbRefreshJob.id.asc())
                .limit(25)
            ).all():
                prev_len = len(enqueued_jobs)
                _add_job("kb_refresh", int(jid), int(oid) if oid is not None else None)
                if len(enqueued_jobs) > prev_len:
                    orphan_count += 1

            for jid, oid in session.execute(
                select(RepoAuditRun.id, Repo.org_id)
                .join(Repo, Repo.id == RepoAuditRun.repo_id)
                .where(RepoAuditRun.status == "queued", RepoAuditRun.created_at <= orphan_cutoff)
                .order_by(RepoAuditRun.id.asc())
                .limit(25)
            ).all():
                prev_len = len(enqueued_jobs)
                _add_job("audit", int(jid), int(oid) if oid is not None else None)
                if len(enqueued_jobs) > prev_len:
                    orphan_count += 1

            for jid, oid in session.execute(
                select(AuditAutofixJob.id, Repo.org_id)
                .join(Repo, Repo.id == AuditAutofixJob.repo_id)
                .where(
                    AuditAutofixJob.status == "queued",
                    AuditAutofixJob.created_at <= orphan_cutoff,
                )
                .order_by(AuditAutofixJob.id.asc())
                .limit(25)
            ).all():
                prev_len = len(enqueued_jobs)
                _add_job("autofix", int(jid), int(oid) if oid is not None else None)
                if len(enqueued_jobs) > prev_len:
                    orphan_count += 1

            summary["orphaned_jobs_swept"] = orphan_count
            session.commit()

        # 2. Poll awaiting Auto-PR gates (works in both self_hosted and saas modes).
        if settings.autofix_enabled:
            try:
                polled = poll_awaiting_autofix_jobs(session_factory, settings)
                summary["autofix_polled"] = len(polled)
                if polled:
                    with session_factory() as session:
                        for jid, oid in session.execute(
                            select(AuditAutofixJob.id, Repo.org_id)
                            .join(Repo, Repo.id == AuditAutofixJob.repo_id)
                            .where(AuditAutofixJob.status == "queued")
                            .order_by(AuditAutofixJob.id.asc())
                            .limit(25)
                        ).all():
                            _add_job("autofix", int(jid), int(oid) if oid is not None else None)
                        for jid, oid in session.execute(
                            select(ReviewJob.id, Repo.org_id)
                            .join(Repo, Repo.id == ReviewJob.repo_id)
                            .where(
                                ReviewJob.status == "queued",
                                ReviewJob.trigger_type == "autofix",
                            )
                            .order_by(ReviewJob.id.asc())
                            .limit(25)
                        ).all():
                            _add_job("review", int(jid), int(oid) if oid is not None else None)
            except Exception:
                logger.exception("Cloudflare cron Auto-PR gate polling failed.")

        # Self-hosted periodic maintenance (SaaS uses per-org OrgCoordinator Alarms).
        if settings.deployment_mode == "self_hosted":
            # 3. Periodic activity reconciliation (catch missed webhooks & refresh open threads).
            reconcile_due = True
            with session_factory() as session:
                last_rec_iso = _get_setting_str(session, LAST_ACTIVITY_RECONCILE_KEY)
                if last_rec_iso:
                    try:
                        last_dt = datetime.fromisoformat(last_rec_iso)
                        if last_dt.tzinfo is None:
                            last_dt = last_dt.replace(tzinfo=UTC)
                        interval = timedelta(minutes=max(5, int(settings.reconcile_interval_minutes)))
                        reconcile_due = (now - last_dt) >= interval
                    except ValueError:
                        reconcile_due = True
            if reconcile_due:
                try:
                    rec = _reconcile_recent_activity_detached(
                        settings, session_factory=session_factory
                    )
                    if not rec.get("skipped"):
                        summary["activity_reconciled"] = True
                        with session_factory() as session:
                            _set_setting_str(
                                session, LAST_ACTIVITY_RECONCILE_KEY, datetime.now(UTC).isoformat()
                            )
                            session.commit()
                except Exception:
                    logger.exception("Cloudflare cron activity reconciliation failed.")

            # 4. Daily KB refresh enqueue (once/day after kb_refresh_hour_utc).
            if settings.kb_refresh_enabled and now.hour >= settings.kb_refresh_hour_utc:
                with session_factory() as session:
                    last_kb_day = _get_setting_str(session, LAST_KB_REFRESH_KEY)
                    if last_kb_day != today:
                        dirty_row = session.get(AppSetting, KB_DIRTY_REPOS_KEY)
                        dirty_map = (
                            dict(dirty_row.value_json)
                            if (dirty_row is not None and isinstance(dirty_row.value_json, dict))
                            else {}
                        )
                        kb_repos = list(
                            session.scalars(
                                select(Repo)
                                .where(Repo.is_archived.is_(False), Repo.kb_enabled.is_(True))
                                .order_by(Repo.id.asc())
                            ).all()
                        )
                        for repo in kb_repos:
                            has_snap = (
                                session.scalar(
                                    select(KbSnapshot.id)
                                    .where(
                                        KbSnapshot.repo_id == repo.id,
                                        KbSnapshot.is_current.is_(True),
                                    )
                                    .limit(1)
                                )
                                is not None
                            )
                            if has_snap and repo.full_name not in dirty_map:
                                continue
                            kb_mode = "incremental" if has_snap else "full"
                            kb_job, created = enqueue_kb_refresh_job(
                                session, repo, mode=kb_mode, requested_by="scheduled"
                            )
                            if created:
                                summary["kb_enqueued"] += 1
                                _add_job("kb_refresh", kb_job.id, repo.org_id)
                        _set_setting_str(session, LAST_KB_REFRESH_KEY, today)
                        session.commit()

            # 5. Daily/Weekly Security & CI/Test audit enqueue.
            for audit_enabled, audit_kind, date_key, count_key in (
                (
                    settings.security_audit_enabled,
                    AUDIT_KIND_SECURITY,
                    LAST_SECURITY_AUDIT_DATE_KEY,
                    "security_audits_enqueued",
                ),
                (
                    settings.test_audit_enabled,
                    AUDIT_KIND_CI_TESTS,
                    LAST_TEST_AUDIT_DATE_KEY,
                    "test_audits_enqueued",
                ),
            ):
                if not audit_enabled or now.hour < settings.audit_hour_utc:
                    continue
                cadences: tuple[str, ...] = (
                    ("daily", "weekly")
                    if now.weekday() == settings.audit_weekday_utc
                    else ("daily",)
                )
                cadence_col = (
                    Repo.security_audit_cadence
                    if audit_kind == AUDIT_KIND_SECURITY
                    else Repo.test_audit_cadence
                )
                with session_factory() as session:
                    if _get_setting_str(session, date_key) == today:
                        continue
                    audit_repos = list(
                        session.scalars(
                            select(Repo)
                            .where(
                                Repo.is_archived.is_(False),
                                cadence_col.in_(cadences),
                            )
                            .order_by(Repo.id.asc())
                        ).all()
                    )
                    for repo in audit_repos:
                        run_row, created = enqueue_audit_run(
                            session,
                            repo=repo,
                            audit_kind=audit_kind,
                            requested_by="scheduled",
                            trigger_type="scheduled",
                        )
                        if created:
                            summary[count_key] += 1
                            _add_job("audit", run_row.id, repo.org_id)
                    _set_setting_str(session, date_key, today)
                    session.commit()

            # 7. Periodic finding reconciliation sweep (rate-limited internally).
            if settings.finding_reconcile_enabled:
                try:
                    frec = run_periodic_finding_reconciliation(
                        settings, session_factory=session_factory
                    )
                    summary["finding_reconcile_ran"] = bool(frec.get("ran"))
                except Exception:
                    logger.exception("Cloudflare cron finding reconciliation failed.")

        # 6. Monday OnCall Slack rollup digest & Weekly PR review digest (both self_hosted & saas).
        if now.weekday() == settings.audit_weekday_utc and now.hour >= settings.audit_hour_utc:
            with session_factory() as session:
                strict_digest = is_multi_org_strict(session, settings)
                last_oncall_week = (
                    _get_setting_str(session, LAST_WEEKLY_ONCALL_DIGEST_KEY)
                    if not strict_digest
                    else None
                )
                last_pr_week = (
                    _get_setting_str(session, LAST_WEEKLY_PR_DIGEST_KEY)
                    if not strict_digest
                    else None
                )
                single_org_id = (
                    session.scalar(
                        select(Organization.id).order_by(Organization.id.asc()).limit(1)
                    )
                    if not strict_digest
                    else None
                )
                notif_cfg = (
                    resolve_notification_config(
                        session,
                        settings,
                        org_id=single_org_id,
                        allow_app_fallback=True,
                        allow_env_fallback=True,
                    )
                    if not strict_digest
                    else None
                )

            if strict_digest:
                try:
                    oncall_cnt, pr_cnt = _run_multi_org_weekly_digests(
                        session_factory, settings, week_tag=week_tag
                    )
                    summary["oncall_digest_sent"] = oncall_cnt > 0
                    summary["pr_digest_sent"] = pr_cnt > 0
                    summary["oncall_digests_sent"] = oncall_cnt
                    summary["pr_digests_sent"] = pr_cnt
                except Exception:
                    logger.exception("Cloudflare cron multi-org weekly digests failed.")
            else:
                if (
                    notif_cfg is not None
                    and last_oncall_week != week_tag
                    and notif_cfg.enabled
                    and notif_cfg.effective_source != "none"
                ):
                    try:
                        with session_factory() as session:
                            notif_settings = effective_notification_settings(
                                session,
                                settings,
                                org_id=single_org_id,
                                allow_app_fallback=True,
                                allow_env_fallback=True,
                            )
                            digest_text = format_weekly_oncall_digest(session, notif_settings)
                        delivered = (
                            True
                            if digest_text is None
                            else send_oncall_slack_message(notif_settings, digest_text)
                        )
                        if delivered:
                            with session_factory() as session:
                                _set_setting_str(session, LAST_WEEKLY_ONCALL_DIGEST_KEY, week_tag)
                                session.commit()
                            if digest_text is not None:
                                summary["oncall_digest_sent"] = True
                    except Exception:
                        logger.exception("Cloudflare cron weekly OnCall digest failed.")
                if (
                    notif_cfg is not None
                    and last_pr_week != week_tag
                    and notif_cfg.weekly_digest_enabled
                    and notif_cfg.effective_source != "none"
                ):
                    try:
                        with session_factory() as session:
                            eff = effective_notification_settings(
                                session,
                                settings,
                                org_id=single_org_id,
                                allow_app_fallback=True,
                                allow_env_fallback=True,
                            )
                            digest_text, _ = format_weekly_pr_digest(session, settings)
                        send_cfg = eff.model_copy(update={"audit_slack_enabled": True})
                        if send_oncall_slack_message(send_cfg, digest_text):
                            with session_factory() as session:
                                _set_setting_str(session, LAST_WEEKLY_PR_DIGEST_KEY, week_tag)
                                session.commit()
                            summary["pr_digest_sent"] = True
                    except Exception:
                        logger.exception("Cloudflare cron weekly PR digest failed.")

    return {
        "ok": True,
        "enqueued_jobs": enqueued_jobs,
        **summary,
    }
