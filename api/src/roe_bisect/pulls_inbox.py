"""PR-centric inbox query, structured filter parsing, and batched live GitHub merge-status enrichment."""
from __future__ import annotations

import math
import re
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any, Literal

from sqlalchemy import case, func, or_, select
from sqlalchemy.orm import Session, defer

from roe_bisect.backend_settings import resolve_backend
from roe_bisect.config import Settings
from roe_bisect.d1_dialect import db_cache_scope, execute_read_batch
from roe_bisect.models import BotFinding, BotReviewRun, PullRequest, Repo, ReviewJob
from roe_bisect.pr_context import (
    apply_cached_pr_context,
    compute_pr_merge_status,
    refresh_open_prs_live_context,
)
from roe_bisect.reviewer.reconciler import RECONCILE_TRIGGER_TYPE
from roe_bisect.server.analytics import github_pr_url
from roe_bisect.server.auth import is_multi_org_strict, org_id_filter_clause

_FACETS_CACHE_LOCK = threading.Lock()
_FACETS_CACHE: dict[tuple[Any, ...], tuple[float, list[str], list[str]]] = {}
_FACETS_CACHE_TTL_SECONDS = 60.0
_FACETS_CACHE_MAX = 64


def clear_inbox_facets_cache() -> None:
    with _FACETS_CACHE_LOCK:
        _FACETS_CACHE.clear()

PrStateFilter = Literal["open", "closed", "all"]
InboxSort = Literal[
    "activity",
    "created",
    "confidence",
    "impact",
    "merge_status",
    "findings",
    "size",
    "title",
]
SortDir = Literal["asc", "desc"]
ConfidenceOp = Literal["eq", "gt", "lt", "gte", "lte"]

_IMPACT_RANK: dict[str, int] = {"critical": 4, "high": 3, "medium": 2, "low": 1}
_MERGE_STATUS_RANK: dict[str, int] = {
    "ready_to_merge": 15,
    "reviewing": 14,
    "checks_pending": 13,
    "behind": 12,
    "review_outdated": 11,
    "blocked": 10,
    "changes_requested": 9,
    "checks_blocking": 8,
    "conflicts": 7,
    "error": 6,
    "not_reviewed": 5,
    "draft": 4,
    "checking": 3,
    "open": 2,
    "merged": 1,
    "closed": 0,
}


def _iso_sort_ts(raw: Any) -> float:
    if not raw or not isinstance(raw, str):
        return 0.0
    s = raw.strip()
    if not s:
        return 0.0
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(s)
        dt = dt.astimezone(UTC) if dt.tzinfo else dt.replace(tzinfo=UTC)
        return dt.timestamp()
    except ValueError:
        return 0.0
_TOKEN_RE = re.compile(r'(-?)([a-z]+):("[^"]+"|\S+)', re.IGNORECASE)
_CONF_EXPR_RE = re.compile(r"^(>=|<=|>|<|=)?([1-5])$")
_CONF_OP_MAP: dict[str, ConfidenceOp] = {
    "=": "eq",
    "": "eq",
    ">": "gt",
    "<": "lt",
    ">=": "gte",
    "<=": "lte",
}
_STATUS_ALIASES: dict[str, str] = {
    "ready": "ready_to_merge",
    "ready_to_merge": "ready_to_merge",
    "blocking": "checks_blocking",
    "checks_blocking": "checks_blocking",
    "pending": "checks_pending",
    "checks_pending": "checks_pending",
    "outdated": "review_outdated",
    "review_outdated": "review_outdated",
    "conflicts": "conflicts",
    "conflict": "conflicts",
    "draft": "draft",
    "changes_requested": "changes_requested",
    "blocked": "blocked",
    "behind": "behind",
    "not_reviewed": "not_reviewed",
    "unreviewed": "not_reviewed",
    "reviewing": "reviewing",
    "merged": "merged",
    "closed": "closed",
    "findings": "findings",
    "clean": "clean",
    "error": "error",
}


def parse_inbox_search_tokens(raw_q: str | None) -> dict[str, Any]:
    """Parse Greptile-style structured tokens (`author:x`, `-repo:y`, `impact:high`, `confidence:>=4`, `status:outdated`)."""
    out: dict[str, Any] = {
        "text": "",
        "authors": [],
        "exclude_authors": [],
        "repos": [],
        "exclude_repos": [],
        "impacts": [],
        "exclude_impacts": [],
        "statuses": [],
        "exclude_statuses": [],
        "confidence_op": None,
        "confidence_val": None,
        "review_requested": False,
        "state_override": None,
    }
    if not raw_q or not raw_q.strip():
        return out

    residual_parts: list[str] = []
    pos = 0
    s = raw_q.strip()
    for m in _TOKEN_RE.finditer(s):
        if m.start() > pos:
            residual_parts.append(s[pos : m.start()])
        pos = m.end()
        neg = m.group(1) == "-"
        key = m.group(2).lower()
        val = m.group(3).strip().strip('"').strip()
        val_l = val.lower()
        if not val_l:
            continue
        if key == "author":
            (out["exclude_authors"] if neg else out["authors"]).append(val_l.lstrip("@"))
        elif key == "repo":
            (out["exclude_repos"] if neg else out["repos"]).append(val_l)
        elif key == "impact":
            for part in val_l.split(","):
                p = part.strip()
                if p in _IMPACT_RANK:
                    (out["exclude_impacts"] if neg else out["impacts"]).append(p)
        elif key in ("status", "merge"):
            for part in val_l.split(","):
                mapped = _STATUS_ALIASES.get(part.strip())
                if mapped:
                    (out["exclude_statuses"] if neg else out["statuses"]).append(mapped)
        elif key == "confidence":
            cm = _CONF_EXPR_RE.match(val_l)
            if cm:
                out["confidence_op"] = _CONF_OP_MAP[cm.group(1) or "="]
                out["confidence_val"] = int(cm.group(2))
        elif key == "review" and val_l in ("requested", "requested_from_you", "me"):
            out["review_requested"] = True
        elif key == "state" and val_l in ("open", "closed", "all"):
            out["state_override"] = val_l
        else:
            residual_parts.append(m.group(0))
    if pos < len(s):
        residual_parts.append(s[pos:])
    out["text"] = " ".join(" ".join(residual_parts).split()).strip().lower()
    return out


def _matches_confidence(score: int | None, op: ConfidenceOp | None, val: int | None) -> bool:
    if op is None or val is None:
        return True
    if score is None:
        return False
    if op == "eq":
        return score == val
    if op == "gt":
        return score > val
    if op == "lt":
        return score < val
    if op == "gte":
        return score >= val
    if op == "lte":
        return score <= val
    return True


def _matches_status_filter(
    code: str,
    *,
    has_latest_run: bool,
    open_findings: int,
    total_findings: int,
    target: str,
) -> bool:
    if target == "findings":
        return has_latest_run and (open_findings > 0 or total_findings > 0)
    if target == "clean":
        return has_latest_run and open_findings == 0 and total_findings == 0
    return code == target


def _parse_positive_int(raw: Any) -> int | None:
    if raw is None or isinstance(raw, bool):
        return None
    try:
        val = int(str(raw).strip())
        return val if val > 0 else None
    except (TypeError, ValueError):
        return None


def _clean_opt_str(raw: Any) -> str | None:
    if raw is None:
        return None
    s = str(raw).strip()
    return s or None


def _build_inbox_hydration_stmts(
    prs: list[tuple[PullRequest, str]],
    *,
    source: Literal["all", "bisect", "greptile"] = "all",
    include_active_jobs: bool = True,
) -> tuple[list[Any], list[tuple[set[tuple[int, int]], int, int, int | None]]]:
    """Build batched hydration queries (`latest_run`, `findings_counts`, optional `ReviewJob`)."""
    if not prs:
        return [], []
    _HYDRATE_BATCH_SIZE = 40
    chunk_meta: list[tuple[set[tuple[int, int]], int, int, int | None]] = []
    batch_stmts: list[Any] = []
    for batch_start in range(0, len(prs), _HYDRATE_BATCH_SIZE):
        batch_prs = prs[batch_start : batch_start + _HYDRATE_BATCH_SIZE]
        batch_pair_set = {(pr.repo_id, pr.number) for pr, _ in batch_prs}
        batch_repo_ids = {pr.repo_id for pr, _ in batch_prs}
        batch_pr_numbers = {pr.number for pr, _ in batch_prs}

        rn_col = (
            func.row_number()
            .over(
                partition_by=(BotReviewRun.repo_id, BotReviewRun.pr_number),
                order_by=(BotReviewRun.started_at.desc(), BotReviewRun.id.desc()),
            )
            .label("rn")
        )
        ranked_ids_stmt = select(
            BotReviewRun.id.label("win_id"),
            rn_col,
        ).where(
            BotReviewRun.repo_id.in_(batch_repo_ids),
            BotReviewRun.pr_number.in_(batch_pr_numbers),
        )
        if source != "all":
            ranked_ids_stmt = ranked_ids_stmt.where(BotReviewRun.source == source)
        ranked_ids_subq = ranked_ids_stmt.subquery()

        latest_stmt = (
            select(
                BotReviewRun.id.label("id"),
                BotReviewRun.repo_id.label("repo_id"),
                BotReviewRun.pr_number.label("pr_number"),
                BotReviewRun.source.label("source"),
                BotReviewRun.backend.label("backend"),
                BotReviewRun.round_number.label("round_number"),
                BotReviewRun.head_sha.label("head_sha"),
                BotReviewRun.status.label("status"),
                BotReviewRun.confidence_score.label("confidence_score"),
                BotReviewRun.impact_level.label("impact_level"),
                BotReviewRun.model.label("model"),
                BotReviewRun.thinking_level.label("thinking_level"),
                BotReviewRun.cost_usd.label("cost_usd"),
                BotReviewRun.latency_ms.label("latency_ms"),
                BotReviewRun.started_at.label("started_at"),
                BotReviewRun.effort_reason.label("effort_reason"),
                BotReviewRun.local_prereview_id.label("local_prereview_id"),
                BotReviewRun.local_prereview_by.label("local_prereview_by"),
            )
            .join(ranked_ids_subq, BotReviewRun.id == ranked_ids_subq.c.win_id)
            .where(ranked_ids_subq.c.rn == 1)
        )

        # Combined findings count query (1 index-friendly query per batch instead of 2):
        # computes both per-run (total, open) and per-PR open counts in one pass.
        f_stmt = (
            select(
                BotFinding.repo_id,
                BotFinding.pr_number,
                BotFinding.run_id,
                func.count(BotFinding.id),
                func.sum(case((BotFinding.status.in_(("open", "OPEN")), 1), else_=0)),
            )
            .where(
                BotFinding.repo_id.in_(batch_repo_ids),
                BotFinding.pr_number.in_(batch_pr_numbers),
            )
            .group_by(BotFinding.repo_id, BotFinding.pr_number, BotFinding.run_id)
        )
        if source != "all":
            f_stmt = f_stmt.where(BotFinding.source == source)

        idx_latest = len(batch_stmts)
        batch_stmts.append(latest_stmt)
        idx_findings = len(batch_stmts)
        batch_stmts.append(f_stmt)
        idx_jobs: int | None = None
        if source != "greptile" and include_active_jobs:
            idx_jobs = len(batch_stmts)
            batch_stmts.append(
                select(ReviewJob)
                .where(
                    ReviewJob.repo_id.in_(batch_repo_ids),
                    ReviewJob.pr_number.in_(batch_pr_numbers),
                    ReviewJob.trigger_type != RECONCILE_TRIGGER_TYPE,
                    ReviewJob.status.in_(("queued", "running")),
                )
                .order_by(ReviewJob.created_at.desc(), ReviewJob.id.desc())
            )
        chunk_meta.append((batch_pair_set, idx_latest, idx_findings, idx_jobs))
    return batch_stmts, chunk_meta


def _assemble_hydrated_inbox_rows(
    prs: list[tuple[PullRequest, str]],
    batch_results: list[Any],
    chunk_meta: list[tuple[set[tuple[int, int]], int, int, int | None]],
    *,
    source: Literal["all", "bisect", "greptile"] = "all",
    preloaded_active_jobs: list[dict[str, Any]] | None = None,
) -> list[dict[str, Any]]:
    """Assemble hydrated inbox rows from pre-executed Batch 2 results."""
    if not prs:
        return []

    pair_set = {(pr.repo_id, pr.number) for pr, _ in prs}
    repo_name_to_id = {repo_name: pr.repo_id for pr, repo_name in prs}

    latest_run_by_pair: dict[tuple[int, int], Any] = {}
    total_findings_by_run: dict[int, int] = {}
    open_findings_by_run: dict[int, int] = {}
    open_findings_by_pair: dict[tuple[int, int], int] = {}
    active_job_payload_by_pair: dict[tuple[int, int], dict[str, Any]] = {}

    if source != "greptile" and preloaded_active_jobs is not None:
        for item in preloaded_active_jobs:
            if item.get("trigger_type") == RECONCILE_TRIGGER_TYPE:
                continue
            rid_opt = repo_name_to_id.get(str(item.get("repository") or ""))
            if rid_opt is None:
                continue
            pair = (rid_opt, int(item.get("pr_number") or 0))
            if pair in pair_set and pair not in active_job_payload_by_pair:
                active_job_payload_by_pair[pair] = {
                    "id": item["id"],
                    "status": item["status"],
                    "trigger_type": item["trigger_type"],
                    "created_at": item["created_at"],
                    "locked_at": item.get("locked_at"),
                }

    for batch_pair_set, idx_latest, idx_findings, idx_jobs in chunk_meta:
        batch_run_ids: set[int] = set()
        for row in batch_results[idx_latest].mappings().all():
            key = (int(row["repo_id"]), int(row["pr_number"]))
            if key in batch_pair_set and key not in latest_run_by_pair:
                latest_run_by_pair[key] = row
                batch_run_ids.add(int(row["id"]))

        for rid, pnum, run_id_val, total_cnt, open_cnt in batch_results[idx_findings].all():
            key = (int(rid), int(pnum))
            if key not in batch_pair_set:
                continue
            oc = int(open_cnt or 0)
            if oc:
                open_findings_by_pair[key] = open_findings_by_pair.get(key, 0) + oc
            if run_id_val is not None:
                run_i = int(run_id_val)
                if run_i in batch_run_ids:
                    total_findings_by_run[run_i] = int(total_cnt or 0)
                    open_findings_by_run[run_i] = oc

        if idx_jobs is not None:
            for job in batch_results[idx_jobs].scalars().all():
                key = (job.repo_id, job.pr_number)
                if key in batch_pair_set and key not in active_job_payload_by_pair:
                    active_job_payload_by_pair[key] = {
                        "id": job.id,
                        "status": job.status,
                        "trigger_type": job.trigger_type,
                        "created_at": job.created_at.isoformat(),
                        "locked_at": job.locked_at.isoformat() if job.locked_at else None,
                    }

    hydrated: list[dict[str, Any]] = []
    for pr, repo_full_name in prs:
        pair = (pr.repo_id, pr.number)
        run = latest_run_by_pair.get(pair)
        job_payload = active_job_payload_by_pair.get(pair)
        merge_status = compute_pr_merge_status(
            pr_state=pr.state,
            is_draft=bool(pr.is_draft),
            pr_head_sha=pr.head_sha,
            mergeable=pr.mergeable,
            merge_state_status=pr.merge_state_status,
            review_decision=pr.review_decision,
            checks_state=pr.checks_state,
            checks_blocking_count=int(pr.checks_blocking_count or 0),
            checks_pending_count=int(pr.checks_pending_count or 0),
            github_context_synced_at=pr.github_context_synced_at,
            latest_run_head_sha=run["head_sha"] if run is not None else None,
            has_latest_run=run is not None,
            has_active_job=job_payload is not None,
            latest_run_status=run["status"] if run is not None else None,
        )
        run_payload: dict[str, Any] | None = None
        if run is not None:
            rid = int(run["id"])
            effort_reason = _clean_opt_str(run["effort_reason"])
            pre_id = _parse_positive_int(run["local_prereview_id"])
            pre_by = _clean_opt_str(run["local_prereview_by"])
            run_total_f = total_findings_by_run.get(rid, 0)
            run_open_f = open_findings_by_run.get(rid, 0)
            started_at_val = run["started_at"]
            run_payload = {
                "id": rid,
                "source": run["source"],
                "backend": run["backend"],
                "round_number": run["round_number"],
                "head_sha": run["head_sha"],
                "status": run["status"],
                "confidence_score": run["confidence_score"],
                "impact_level": run["impact_level"],
                "findings_count": run_total_f,
                "open_findings_count": run_open_f,
                "model": run["model"],
                "thinking_level": run["thinking_level"],
                "effort_reason": effort_reason,
                "local_prereview_id": pre_id,
                "local_prereview_by": pre_by,
                "cost_usd": run["cost_usd"],
                "latency_ms": run["latency_ms"],
                "started_at": (
                    started_at_val.isoformat()
                    if hasattr(started_at_val, "isoformat")
                    else str(started_at_val)
                ),
            }

        hydrated.append(
            {
                "pr_id": pr.id,
                "repository": repo_full_name,
                "pr_number": pr.number,
                "pr_title": pr.title or f"PR #{pr.number}",
                "pr_url": github_pr_url(repo_full_name, pr.number, pr.url or None),
                "pr_author": pr.author_login,
                "author_is_bot": bool(pr.author_is_bot),
                "pr_state": pr.state,
                "is_draft": bool(pr.is_draft),
                "base_ref": pr.base_ref,
                "head_ref": pr.head_ref,
                "head_sha": pr.head_sha,
                "additions": int(pr.additions or 0),
                "deletions": int(pr.deletions or 0),
                "changed_files": int(pr.changed_files or 0),
                "labels": list(pr.labels or []),
                "requested_reviewers": list(pr.requested_reviewers or []),
                "open_findings_count": open_findings_by_pair.get(pair, 0),
                "created_at": pr.created_at_github.isoformat(),
                "updated_at": pr.updated_at_github.isoformat(),
                "merged_at": pr.merged_at.isoformat() if pr.merged_at else None,
                "closed_at": pr.closed_at.isoformat() if pr.closed_at else None,
                "merge_status": merge_status,
                "mergeable": pr.mergeable,
                "merge_state_status": pr.merge_state_status,
                "review_decision": pr.review_decision,
                "checks_state": pr.checks_state,
                "checks_blocking_count": int(pr.checks_blocking_count or 0),
                "checks_pending_count": int(pr.checks_pending_count or 0),
                "github_context_synced_at": (
                    pr.github_context_synced_at.isoformat()
                    if pr.github_context_synced_at
                    else None
                ),
                "active_job": job_payload,
                "latest_run": run_payload,
            }
        )
    return hydrated


def _hydrate_inbox_rows(
    db: Session,
    prs: list[tuple[PullRequest, str]],
    *,
    source: Literal["all", "bisect", "greptile"] = "all",
    preloaded_active_jobs: list[dict[str, Any]] | None = None,
) -> list[dict[str, Any]]:
    """Attach latest BotReviewRun (scalar projection), open findings counts, and active ReviewJob."""
    if not prs:
        return []
    batch_stmts, chunk_meta = _build_inbox_hydration_stmts(
        prs,
        source=source,
        include_active_jobs=preloaded_active_jobs is None,
    )
    batch_results = execute_read_batch(db, batch_stmts)
    return _assemble_hydrated_inbox_rows(
        prs,
        batch_results,
        chunk_meta,
        source=source,
        preloaded_active_jobs=preloaded_active_jobs,
    )


@dataclass(slots=True)
class InboxBatch1Plan:
    effective_state: PrStateFilter
    source: Literal["all", "bisect", "greptile"]
    sort: InboxSort
    sort_dir: SortDir
    page: int
    page_size: int
    offset: int
    needs_post_filter: bool
    state_conds: list[Any]
    order_cols: tuple[Any, ...]
    batch1_stmts: list[Any]
    idx_total_text: int | None
    idx_primary_rows: int
    idx_repo_opts: int | None
    idx_author_opts: int | None
    need_facets_query: bool
    facets_cache_key: tuple[Any, ...] | None
    now_mono: float
    repo_options: list[str]
    author_options: list[str]
    inc_impacts: set[str]
    exc_impacts: set[str]
    inc_statuses: set[str]
    exc_statuses: set[str]
    eff_conf_op: ConfidenceOp | None
    eff_conf_val: int | None
    eff_req_for: str | None
    text_query: str
    org_id: int | None


@dataclass(slots=True)
class InboxBatch2Stage:
    rows_to_hydrate: list[tuple[PullRequest, str]]
    hydration_stmts: list[Any]
    chunk_meta: list[tuple[set[tuple[int, int]], int, int, int | None]]
    state_counts: dict[str, int]
    repo_options: list[str]
    author_options: list[str]
    total: int
    page: int
    total_pages: int
    offset: int
    truncated: bool


def prepare_inbox_batch1(
    db: Session,
    settings: Settings,
    *,
    state: PrStateFilter = "open",
    q: str | None = None,
    repos: list[str] | None = None,
    exclude_repos: list[str] | None = None,
    authors: list[str] | None = None,
    exclude_authors: list[str] | None = None,
    review_requested_for: str | None = None,
    current_user_login: str | None = None,
    source: Literal["all", "bisect", "greptile"] = "all",
    merge_statuses: list[str] | None = None,
    impacts: list[str] | None = None,
    confidence_op: ConfidenceOp | None = None,
    confidence_val: int | None = None,
    exclude_bots: bool = False,
    sort: InboxSort = "activity",
    sort_dir: SortDir = "desc",
    page: int = 1,
    page_size: int = 20,
    include_facets: bool = True,
    org_id: int | None = None,
) -> InboxBatch1Plan:
    """Build Batch 1 read statements for `query_pulls_inbox` so callers can co-batch siblings."""
    tokens = parse_inbox_search_tokens(q)
    effective_state: PrStateFilter = tokens["state_override"] or state

    def _resolve_me(raw: str) -> str:
        cleaned = raw.strip().lower().lstrip("@")
        if cleaned in ("me", "@me", "you") and current_user_login:
            return current_user_login.strip().lower()
        return cleaned

    inc_repos = {r.strip().lower() for r in (repos or []) + tokens["repos"] if r.strip()}
    exc_repos = {r.strip().lower() for r in (exclude_repos or []) + tokens["exclude_repos"] if r.strip()}
    inc_authors = {_resolve_me(a) for a in (authors or []) + tokens["authors"] if a.strip()}
    exc_authors = {_resolve_me(a) for a in (exclude_authors or []) + tokens["exclude_authors"] if a.strip()}
    inc_impacts = {i.strip().lower() for i in (impacts or []) + tokens["impacts"] if i.strip().lower() in _IMPACT_RANK}
    exc_impacts = {i.strip().lower() for i in tokens["exclude_impacts"] if i.strip().lower() in _IMPACT_RANK}
    inc_statuses = {
        _STATUS_ALIASES[s.strip().lower()]
        for s in (merge_statuses or []) + tokens["statuses"]
        if s.strip().lower() in _STATUS_ALIASES
    }
    exc_statuses = {
        _STATUS_ALIASES[s.strip().lower()]
        for s in tokens["exclude_statuses"]
        if s.strip().lower() in _STATUS_ALIASES
    }

    eff_conf_op: ConfidenceOp | None = confidence_op or tokens["confidence_op"]
    eff_conf_val: int | None = confidence_val if confidence_val is not None else tokens["confidence_val"]
    eff_req_for = (
        _resolve_me(review_requested_for)
        if review_requested_for
        else (current_user_login.strip().lower() if tokens["review_requested"] and current_user_login else None)
    )
    text_query = tokens["text"]

    base_conds: list[Any] = [Repo.is_archived.is_(False)]
    org_clause = org_id_filter_clause(Repo.org_id, org_id, db, settings)
    if org_clause is not None:
        base_conds.append(org_clause)
    if exclude_bots:
        base_conds.append(PullRequest.author_is_bot.is_(False))
    if inc_repos:
        base_conds.append(
            func.lower(Repo.full_name).in_(inc_repos) | func.lower(Repo.name).in_(inc_repos)
        )
    if exc_repos:
        base_conds.append(
            func.lower(Repo.full_name).not_in(exc_repos) & func.lower(Repo.name).not_in(exc_repos)
        )
    if inc_authors:
        base_conds.append(func.lower(PullRequest.author_login).in_(inc_authors))
    if exc_authors:
        base_conds.append(func.lower(PullRequest.author_login).not_in(exc_authors))

    state_conds = list(base_conds)
    if effective_state == "open":
        state_conds.append(PullRequest.state == "OPEN")
    elif effective_state == "closed":
        state_conds.append(PullRequest.state.in_(("MERGED", "CLOSED")))

    has_computed_post_filter = bool(
        inc_impacts
        or exc_impacts
        or inc_statuses
        or exc_statuses
        or eff_conf_op is not None
        or eff_req_for
        or source != "all"
        or sort in ("confidence", "impact", "merge_status", "findings")
    )
    sql_text_pushed = False
    if text_query and not has_computed_post_filter:
        escaped = text_query.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
        like_pat = f"%{escaped}%"
        text_ors: list[Any] = [
            PullRequest.title.ilike(like_pat, escape="\\"),
            Repo.full_name.ilike(like_pat, escape="\\"),
            PullRequest.author_login.ilike(like_pat, escape="\\"),
            PullRequest.head_ref.ilike(like_pat, escape="\\"),
        ]
        stripped_num = text_query.lstrip("#")
        if stripped_num.isascii() and stripped_num.isdigit() and len(stripped_num) <= 10:
            pr_num = int(stripped_num)
            if 1 <= pr_num <= 2_147_483_647:
                text_ors.append(PullRequest.number == pr_num)
        state_conds.append(or_(*text_ors))
        sql_text_pushed = True

    needs_post_filter = has_computed_post_filter
    is_desc = sort_dir == "desc"
    if sort == "created":
        order_cols: tuple[Any, ...] = (
            (PullRequest.created_at_github.desc(), PullRequest.id.desc())
            if is_desc
            else (PullRequest.created_at_github.asc(), PullRequest.id.asc())
        )
    elif sort == "title":
        order_cols = (
            (func.lower(PullRequest.title).desc(), PullRequest.id.desc())
            if is_desc
            else (func.lower(PullRequest.title).asc(), PullRequest.id.asc())
        )
    elif sort == "size":
        size_expr = func.coalesce(PullRequest.additions, 0) + func.coalesce(
            PullRequest.deletions, 0
        )
        order_cols = (
            (size_expr.desc(), PullRequest.updated_at_github.desc(), PullRequest.id.desc())
            if is_desc
            else (size_expr.asc(), PullRequest.updated_at_github.desc(), PullRequest.id.desc())
        )
    elif sort == "activity":
        order_cols = (
            (PullRequest.updated_at_github.desc(), PullRequest.id.desc())
            if is_desc
            else (PullRequest.updated_at_github.asc(), PullRequest.id.asc())
        )
    else:
        # Computed post-hydration sorts scan the 1,500 most recently updated PRs.
        order_cols = (PullRequest.updated_at_github.desc(), PullRequest.id.desc())

    page = max(1, int(page))
    page_size = min(max(10, int(page_size)), 100)
    offset = (page - 1) * page_size

    repo_options: list[str] = []
    author_options: list[str] = []
    facets_cache_key: tuple[Any, ...] | None = None
    need_facets_query = False
    now_mono = time.monotonic()
    if include_facets:
        strict_multi = is_multi_org_strict(db, settings)
        facets_cache_key = (db_cache_scope(db), org_id, settings.deployment_mode, strict_multi)
        with _FACETS_CACHE_LOCK:
            hit = _FACETS_CACHE.get(facets_cache_key)
            if hit is not None and (now_mono - hit[0]) < _FACETS_CACHE_TTL_SECONDS:
                repo_options, author_options = list(hit[1]), list(hit[2])
            else:
                need_facets_query = True

    state_counts_stmt = (
        select(PullRequest.state, func.count(PullRequest.id))
        .join(Repo, Repo.id == PullRequest.repo_id)
        .where(*base_conds)
        .group_by(PullRequest.state)
    )
    batch1_stmts: list[Any] = [state_counts_stmt]
    idx_total_text: int | None = None
    if not needs_post_filter:
        if sql_text_pushed:
            idx_total_text = len(batch1_stmts)
            batch1_stmts.append(
                select(func.count(PullRequest.id))
                .join(Repo, Repo.id == PullRequest.repo_id)
                .where(*state_conds)
            )
        idx_primary_rows = len(batch1_stmts)
        batch1_stmts.append(
            select(PullRequest, Repo.full_name)
            .join(Repo, Repo.id == PullRequest.repo_id)
            .options(defer(PullRequest.body))
            .where(*state_conds)
            .order_by(*order_cols)
            .offset(offset)
            .limit(page_size)
        )
    else:
        idx_primary_rows = len(batch1_stmts)
        batch1_stmts.append(
            select(PullRequest, Repo.full_name)
            .join(Repo, Repo.id == PullRequest.repo_id)
            .options(defer(PullRequest.body))
            .where(*state_conds)
            .order_by(*order_cols)
            .limit(1_500)
        )

    idx_repo_opts: int | None = None
    idx_author_opts: int | None = None
    if need_facets_query:
        repo_opt_stmt = select(Repo.full_name).where(Repo.is_archived.is_(False))
        if org_clause is not None:
            repo_opt_stmt = repo_opt_stmt.where(org_clause)
        idx_repo_opts = len(batch1_stmts)
        batch1_stmts.append(repo_opt_stmt.order_by(Repo.full_name.asc()).limit(500))

        author_opt_stmt = (
            select(PullRequest.author_login)
            .join(Repo, Repo.id == PullRequest.repo_id)
            .where(Repo.is_archived.is_(False))
        )
        if org_clause is not None:
            author_opt_stmt = author_opt_stmt.where(org_clause)
        idx_author_opts = len(batch1_stmts)
        batch1_stmts.append(
            author_opt_stmt.distinct().order_by(PullRequest.author_login.asc()).limit(200)
        )

    return InboxBatch1Plan(
        effective_state=effective_state,
        source=source,
        sort=sort,
        sort_dir=sort_dir,
        page=page,
        page_size=page_size,
        offset=offset,
        needs_post_filter=needs_post_filter,
        state_conds=state_conds,
        order_cols=order_cols,
        batch1_stmts=batch1_stmts,
        idx_total_text=idx_total_text,
        idx_primary_rows=idx_primary_rows,
        idx_repo_opts=idx_repo_opts,
        idx_author_opts=idx_author_opts,
        need_facets_query=need_facets_query,
        facets_cache_key=facets_cache_key,
        now_mono=now_mono,
        repo_options=repo_options,
        author_options=author_options,
        inc_impacts=inc_impacts,
        exc_impacts=exc_impacts,
        inc_statuses=inc_statuses,
        exc_statuses=exc_statuses,
        eff_conf_op=eff_conf_op,
        eff_conf_val=eff_conf_val,
        eff_req_for=eff_req_for,
        text_query=text_query,
        org_id=org_id,
    )


def process_inbox_batch1(
    db: Session,
    settings: Settings,
    plan: InboxBatch1Plan,
    batch1_res: list[Any],
    *,
    refresh_live: bool = False,
    include_active_jobs_in_hydration: bool = True,
    gh_factory: Callable[[Settings], Any] | None = None,
) -> InboxBatch2Stage:
    """Process Batch 1 results and prepare Batch 2 hydration statements."""
    open_count = 0
    closed_count = 0
    for st, cnt in batch1_res[0].all():
        c = int(cnt or 0)
        if str(st or "").upper() == "OPEN":
            open_count += c
        else:
            closed_count += c
    state_counts = {"open": open_count, "closed": closed_count, "all": open_count + closed_count}

    repo_options = plan.repo_options
    author_options = plan.author_options
    if (
        plan.need_facets_query
        and plan.idx_repo_opts is not None
        and plan.idx_author_opts is not None
    ):
        repo_options = [str(r) for r in batch1_res[plan.idx_repo_opts].scalars().all()]
        author_options = [str(a) for a in batch1_res[plan.idx_author_opts].scalars().all() if a]
        if plan.facets_cache_key is not None:
            with _FACETS_CACHE_LOCK:
                if len(_FACETS_CACHE) >= _FACETS_CACHE_MAX:
                    _FACETS_CACHE.clear()
                _FACETS_CACHE[plan.facets_cache_key] = (
                    plan.now_mono,
                    list(repo_options),
                    list(author_options),
                )

    page = plan.page
    offset = plan.offset
    truncated = False
    total = 0
    total_pages = 1
    if not plan.needs_post_filter:
        if plan.idx_total_text is not None:
            total = int(batch1_res[plan.idx_total_text].scalar() or 0)
        else:
            total = int(state_counts.get(plan.effective_state, 0))
        total_pages = max(1, math.ceil(total / plan.page_size)) if total > 0 else 1
        if page > total_pages:
            page = total_pages
            offset = (page - 1) * plan.page_size
            rows_to_hydrate = [
                (pr, rname)
                for pr, rname in db.execute(
                    select(PullRequest, Repo.full_name)
                    .join(Repo, Repo.id == PullRequest.repo_id)
                    .options(defer(PullRequest.body))
                    .where(*plan.state_conds)
                    .order_by(*plan.order_cols)
                    .offset(offset)
                    .limit(plan.page_size)
                ).all()
            ]
        else:
            rows_to_hydrate = [(pr, rname) for pr, rname in batch1_res[plan.idx_primary_rows].all()]
        page_prs = [pr for pr, _ in rows_to_hydrate]
        if refresh_live:
            refresh_open_prs_live_context(
                db,
                settings,
                page_prs,
                gh_factory=gh_factory,
                max_prs=min(plan.page_size, 25),
                org_id=plan.org_id,
            )
        else:
            apply_cached_pr_context(page_prs)
    else:
        rows_to_hydrate = [(pr, rname) for pr, rname in batch1_res[plan.idx_primary_rows].all()]
        truncated = len(rows_to_hydrate) >= 1_500
        open_candidate_prs = [pr for pr, _ in rows_to_hydrate if pr.state == "OPEN"]
        if refresh_live and plan.effective_state in ("open", "all"):
            refresh_open_prs_live_context(
                db,
                settings,
                open_candidate_prs,
                gh_factory=gh_factory,
                max_prs=25,
                org_id=plan.org_id,
            )
        elif plan.effective_state in ("open", "all"):
            apply_cached_pr_context(open_candidate_prs)

    hydration_stmts, chunk_meta = _build_inbox_hydration_stmts(
        rows_to_hydrate,
        source=plan.source,
        include_active_jobs=include_active_jobs_in_hydration,
    )
    return InboxBatch2Stage(
        rows_to_hydrate=rows_to_hydrate,
        hydration_stmts=hydration_stmts,
        chunk_meta=chunk_meta,
        state_counts=state_counts,
        repo_options=repo_options,
        author_options=author_options,
        total=total,
        page=page,
        total_pages=total_pages,
        offset=offset,
        truncated=truncated,
    )


def finalize_inbox_batch2(
    db: Session,
    settings: Settings,
    plan: InboxBatch1Plan,
    stage: InboxBatch2Stage,
    hydration_results: list[Any],
    *,
    preloaded_active_jobs: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Assemble final paginated inbox response from Batch 2 hydration results."""
    hydrated = _assemble_hydrated_inbox_rows(
        stage.rows_to_hydrate,
        hydration_results,
        stage.chunk_meta,
        source=plan.source,
        preloaded_active_jobs=preloaded_active_jobs,
    )

    page = stage.page
    offset = stage.offset
    total = stage.total
    total_pages = stage.total_pages

    if not plan.needs_post_filter:
        items = hydrated
    else:
        filtered: list[dict[str, Any]] = []
        for item in hydrated:
            run = item["latest_run"]
            if plan.source != "all" and (run is None or run["source"] != plan.source):
                continue
            if plan.eff_req_for:
                reqs = {r.lower() for r in item["requested_reviewers"]}
                if plan.eff_req_for not in reqs:
                    continue
            if plan.text_query:
                pr_num_str = f"#{item['pr_number']}"
                hay = (
                    f"{pr_num_str} {item['pr_number']} {item['pr_title']} "
                    f"{item['repository']} {item['pr_author']} {item['head_ref']} "
                    f"{item['merge_status']['label']}"
                ).lower()
                if plan.text_query not in hay:
                    continue
            imp = str((run or {}).get("impact_level") or "").lower()
            if plan.inc_impacts and imp not in plan.inc_impacts:
                continue
            if plan.exc_impacts and imp in plan.exc_impacts:
                continue
            conf = run["confidence_score"] if run is not None else None
            if not _matches_confidence(conf, plan.eff_conf_op, plan.eff_conf_val):
                continue
            st_code = item["merge_status"]["code"]
            run_open = max(
                int((run or {}).get("open_findings_count") or 0),
                int(item.get("open_findings_count") or 0),
            )
            run_tot = max(int((run or {}).get("findings_count") or 0), run_open)
            if plan.inc_statuses and not any(
                _matches_status_filter(
                    st_code,
                    has_latest_run=run is not None,
                    open_findings=run_open,
                    total_findings=run_tot,
                    target=t,
                )
                for t in plan.inc_statuses
            ):
                continue
            if plan.exc_statuses and any(
                _matches_status_filter(
                    st_code,
                    has_latest_run=run is not None,
                    open_findings=run_open,
                    total_findings=run_tot,
                    target=t,
                )
                for t in plan.exc_statuses
            ):
                continue
            filtered.append(item)

        is_desc = plan.sort_dir == "desc"
        if plan.sort == "confidence":

            def _conf_key(x: dict[str, Any]) -> tuple[Any, ...]:
                score = (x["latest_run"] or {}).get("confidence_score")
                has_score = score is not None
                val = int(score) if has_score else 0
                return (
                    0 if has_score else 1,
                    -val if is_desc else val,
                    -_iso_sort_ts(x.get("updated_at")),
                    -int(x.get("pr_id") or 0),
                )

            filtered.sort(key=_conf_key)
        elif plan.sort == "impact":

            def _impact_key(x: dict[str, Any]) -> tuple[Any, ...]:
                rank = _IMPACT_RANK.get(
                    str((x["latest_run"] or {}).get("impact_level") or "").lower(), 0
                )
                return (
                    0 if rank > 0 else 1,
                    -rank if is_desc else rank,
                    -_iso_sort_ts(x.get("updated_at")),
                    -int(x.get("pr_id") or 0),
                )

            filtered.sort(key=_impact_key)
        elif plan.sort == "merge_status":

            def _merge_status_key(x: dict[str, Any]) -> tuple[Any, ...]:
                code = str((x.get("merge_status") or {}).get("code") or "").lower()
                rank = _MERGE_STATUS_RANK.get(code, -1)
                return (
                    -rank if is_desc else rank,
                    -_iso_sort_ts(x.get("updated_at")),
                    -int(x.get("pr_id") or 0),
                )

            filtered.sort(key=_merge_status_key)
        elif plan.sort == "findings":

            def _findings_key(x: dict[str, Any]) -> tuple[Any, ...]:
                cnt = int(x.get("open_findings_count") or 0)
                return (
                    -cnt if is_desc else cnt,
                    -_iso_sort_ts(x.get("updated_at")),
                    -int(x.get("pr_id") or 0),
                )

            filtered.sort(key=_findings_key)

        total = len(filtered)
        total_pages = max(1, math.ceil(total / plan.page_size)) if total > 0 else 1
        if page > total_pages:
            page = total_pages
            offset = (page - 1) * plan.page_size
        items = filtered[offset : offset + plan.page_size]

    return {
        "items": items,
        "total": total,
        "page": page,
        "page_size": plan.page_size,
        "total_pages": total_pages,
        "truncated": stage.truncated,
        "state": plan.effective_state,
        "state_counts": stage.state_counts,
        "repos": stage.repo_options,
        "authors": stage.author_options,
        "effective_backend": resolve_backend(db, settings, org_id=plan.org_id),
    }


def query_pulls_inbox(
    db: Session,
    settings: Settings,
    *,
    state: PrStateFilter = "open",
    q: str | None = None,
    repos: list[str] | None = None,
    exclude_repos: list[str] | None = None,
    authors: list[str] | None = None,
    exclude_authors: list[str] | None = None,
    review_requested_for: str | None = None,
    current_user_login: str | None = None,
    source: Literal["all", "bisect", "greptile"] = "all",
    merge_statuses: list[str] | None = None,
    impacts: list[str] | None = None,
    confidence_op: ConfidenceOp | None = None,
    confidence_val: int | None = None,
    exclude_bots: bool = False,
    sort: InboxSort = "activity",
    sort_dir: SortDir = "desc",
    page: int = 1,
    page_size: int = 20,
    refresh_live: bool = False,
    include_facets: bool = True,
    preloaded_active_jobs: list[dict[str, Any]] | None = None,
    gh_factory: Callable[[Settings], Any] | None = None,
    org_id: int | None = None,
) -> dict[str, Any]:
    """Query the paginated PR-centric review inbox with live GitHub merge/check status."""
    plan = prepare_inbox_batch1(
        db,
        settings,
        state=state,
        q=q,
        repos=repos,
        exclude_repos=exclude_repos,
        authors=authors,
        exclude_authors=exclude_authors,
        review_requested_for=review_requested_for,
        current_user_login=current_user_login,
        source=source,
        merge_statuses=merge_statuses,
        impacts=impacts,
        confidence_op=confidence_op,
        confidence_val=confidence_val,
        exclude_bots=exclude_bots,
        sort=sort,
        sort_dir=sort_dir,
        page=page,
        page_size=page_size,
        include_facets=include_facets,
        org_id=org_id,
    )
    batch1_res = execute_read_batch(db, plan.batch1_stmts)
    stage = process_inbox_batch1(
        db,
        settings,
        plan,
        batch1_res,
        refresh_live=refresh_live,
        include_active_jobs_in_hydration=preloaded_active_jobs is None,
        gh_factory=gh_factory,
    )
    hydration_results = (
        execute_read_batch(db, stage.hydration_stmts) if stage.hydration_stmts else []
    )
    return finalize_inbox_batch2(
        db,
        settings,
        plan,
        stage,
        hydration_results,
        preloaded_active_jobs=preloaded_active_jobs,
    )
