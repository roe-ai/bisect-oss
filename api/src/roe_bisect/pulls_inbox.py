"""PR-centric inbox query, structured filter parsing, and batched live GitHub merge-status enrichment."""
from __future__ import annotations

import math
import re
from collections.abc import Callable
from typing import Any, Literal

from sqlalchemy import case, func, select
from sqlalchemy.orm import Session

from roe_bisect.backend_settings import resolve_backend
from roe_bisect.config import Settings
from roe_bisect.models import BotFinding, BotReviewRun, PullRequest, Repo, ReviewJob
from roe_bisect.pr_context import compute_pr_merge_status, refresh_open_prs_live_context
from roe_bisect.reviewer.reconciler import RECONCILE_TRIGGER_TYPE
from roe_bisect.server.analytics import github_pr_url
from roe_bisect.server.auth import org_id_filter_clause

PrStateFilter = Literal["open", "closed", "all"]
InboxSort = Literal["activity", "created", "confidence", "impact"]
ConfidenceOp = Literal["eq", "gt", "lt", "gte", "lte"]

_IMPACT_RANK: dict[str, int] = {"critical": 4, "high": 3, "medium": 2, "low": 1}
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


def _hydrate_inbox_rows(
    db: Session,
    prs: list[tuple[PullRequest, str]],
    *,
    source: Literal["all", "bisect", "greptile"] = "all",
) -> list[dict[str, Any]]:
    """Attach latest BotReviewRun (scalar projection), open findings counts, and active ReviewJob."""
    if not prs:
        return []

    repo_ids = {pr.repo_id for pr, _ in prs}
    pr_numbers = {pr.number for pr, _ in prs}
    pair_set = {(pr.repo_id, pr.number) for pr, _ in prs}

    # 1. Select ONLY the single latest BotReviewRun per (repo_id, pr_number) via ROW_NUMBER(),
    # projecting scalar columns + SQL JSON path extractions so large trace_json/markdown blobs
    # are never transferred into Python memory.
    rn_col = (
        func.row_number()
        .over(
            partition_by=(BotReviewRun.repo_id, BotReviewRun.pr_number),
            order_by=(BotReviewRun.started_at.desc(), BotReviewRun.id.desc()),
        )
        .label("rn")
    )
    ranked_runs_stmt = select(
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
        BotReviewRun.trace_json["effort_reason"].as_string().label("effort_reason"),
        BotReviewRun.trace_json["local_prereview_id"].as_string().label("local_prereview_id"),
        BotReviewRun.trace_json["local_prereview_by"].as_string().label("local_prereview_by"),
        rn_col,
    ).where(
        BotReviewRun.repo_id.in_(repo_ids),
        BotReviewRun.pr_number.in_(pr_numbers),
    )
    if source != "all":
        ranked_runs_stmt = ranked_runs_stmt.where(BotReviewRun.source == source)
    ranked_subq = ranked_runs_stmt.subquery()

    latest_run_by_pair: dict[tuple[int, int], Any] = {}
    for row in db.execute(select(ranked_subq).where(ranked_subq.c.rn == 1)).mappings().all():
        key = (int(row["repo_id"]), int(row["pr_number"]))
        if key in pair_set and key not in latest_run_by_pair:
            latest_run_by_pair[key] = row

    # 2. Findings counts (total + open) for those latest runs
    run_ids = [int(r["id"]) for r in latest_run_by_pair.values()]
    total_findings_by_run: dict[int, int] = {}
    open_findings_by_run: dict[int, int] = {}
    if run_ids:
        for rid, total_cnt, open_cnt in db.execute(
            select(
                BotFinding.run_id,
                func.count(BotFinding.id),
                func.sum(case((func.lower(BotFinding.status) == "open", 1), else_=0)),
            )
            .where(BotFinding.run_id.in_(run_ids))
            .group_by(BotFinding.run_id)
        ).all():
            if rid is not None:
                total_findings_by_run[int(rid)] = int(total_cnt or 0)
                open_findings_by_run[int(rid)] = int(open_cnt or 0)

    # Also count open findings directly on the PR (across runs, including legacy pull_request_id=None rows)
    open_findings_by_pair: dict[tuple[int, int], int] = {}
    if pair_set:
        f_stmt = (
            select(BotFinding.repo_id, BotFinding.pr_number, func.count(BotFinding.id))
            .where(
                BotFinding.repo_id.in_(repo_ids),
                BotFinding.pr_number.in_(pr_numbers),
                func.lower(BotFinding.status) == "open",
            )
            .group_by(BotFinding.repo_id, BotFinding.pr_number)
        )
        if source != "all":
            f_stmt = f_stmt.where(BotFinding.source == source)
        for rid, pnum, cnt in db.execute(f_stmt).all():
            key = (int(rid), int(pnum))
            if key in pair_set:
                open_findings_by_pair[key] = int(cnt or 0)

    # 3. Active queued/running ReviewJobs per (repo_id, pr_number)
    active_job_by_pair: dict[tuple[int, int], ReviewJob] = {}
    if source != "greptile":
        for job in db.scalars(
            select(ReviewJob)
            .where(
                ReviewJob.repo_id.in_(repo_ids),
                ReviewJob.pr_number.in_(pr_numbers),
                ReviewJob.trigger_type != RECONCILE_TRIGGER_TYPE,
                ReviewJob.status.in_(("queued", "running")),
            )
            .order_by(ReviewJob.created_at.desc(), ReviewJob.id.desc())
        ).all():
            key = (job.repo_id, job.pr_number)
            if key in pair_set and key not in active_job_by_pair:
                active_job_by_pair[key] = job

    hydrated: list[dict[str, Any]] = []
    for pr, repo_full_name in prs:
        pair = (pr.repo_id, pr.number)
        run = latest_run_by_pair.get(pair)
        job = active_job_by_pair.get(pair)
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
            has_active_job=job is not None,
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
        job_payload: dict[str, Any] | None = None
        if job is not None:
            job_payload = {
                "id": job.id,
                "status": job.status,
                "trigger_type": job.trigger_type,
                "created_at": job.created_at.isoformat(),
                "locked_at": job.locked_at.isoformat() if job.locked_at else None,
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
    page: int = 1,
    page_size: int = 20,
    refresh_live: bool = True,
    gh_factory: Callable[[Settings], Any] | None = None,
    org_id: int | None = None,
) -> dict[str, Any]:
    """Query the paginated PR-centric review inbox with live GitHub merge/check status."""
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

    # Base SQL conditions (excluding state so we can compute open/closed counts cleanly)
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

    # Global state counts across base repo/author scope
    open_count = 0
    closed_count = 0
    for st, cnt in db.execute(
        select(PullRequest.state, func.count(PullRequest.id))
        .join(Repo, Repo.id == PullRequest.repo_id)
        .where(*base_conds)
        .group_by(PullRequest.state)
    ).all():
        c = int(cnt or 0)
        if str(st or "").upper() == "OPEN":
            open_count += c
        else:
            closed_count += c
    state_counts = {"open": open_count, "closed": closed_count, "all": open_count + closed_count}

    state_conds = list(base_conds)
    if effective_state == "open":
        state_conds.append(PullRequest.state == "OPEN")
    elif effective_state == "closed":
        state_conds.append(PullRequest.state.in_(("MERGED", "CLOSED")))

    needs_post_filter = bool(
        text_query
        or inc_impacts
        or exc_impacts
        or inc_statuses
        or exc_statuses
        or eff_conf_op is not None
        or eff_req_for
        or source != "all"
        or sort in ("confidence", "impact")
    )

    order_cols = (
        (PullRequest.created_at_github.desc(), PullRequest.id.desc())
        if sort == "created"
        else (PullRequest.updated_at_github.desc(), PullRequest.id.desc())
    )

    page = max(1, int(page))
    page_size = min(max(10, int(page_size)), 100)
    offset = (page - 1) * page_size

    if not needs_post_filter:
        total = int(
            db.scalar(
                select(func.count(PullRequest.id))
                .join(Repo, Repo.id == PullRequest.repo_id)
                .where(*state_conds)
            )
            or 0
        )
        total_pages = max(1, math.ceil(total / page_size)) if total > 0 else 1
        if page > total_pages:
            page = total_pages
            offset = (page - 1) * page_size

        page_rows = [
            (pr, rname)
            for pr, rname in db.execute(
                select(PullRequest, Repo.full_name)
                .join(Repo, Repo.id == PullRequest.repo_id)
                .where(*state_conds)
                .order_by(*order_cols)
                .offset(offset)
                .limit(page_size)
            ).all()
        ]
        if refresh_live:
            refresh_open_prs_live_context(
                db,
                settings,
                [pr for pr, _ in page_rows],
                gh_factory=gh_factory,
                max_prs=min(page_size, 25),
            )
        items = _hydrate_inbox_rows(db, page_rows, source=source)
    else:
        # Bounded candidate pool (all open PRs easily fit; closed capped to 1,500 most recent)
        candidate_rows = [
            (pr, rname)
            for pr, rname in db.execute(
                select(PullRequest, Repo.full_name)
                .join(Repo, Repo.id == PullRequest.repo_id)
                .where(*state_conds)
                .order_by(*order_cols)
                .limit(1_500)
            ).all()
        ]
        if refresh_live and effective_state in ("open", "all"):
            refresh_open_prs_live_context(
                db,
                settings,
                [pr for pr, _ in candidate_rows if pr.state == "OPEN"],
                gh_factory=gh_factory,
                max_prs=25,
            )
        hydrated_all = _hydrate_inbox_rows(db, candidate_rows, source=source)
        filtered: list[dict[str, Any]] = []
        for item in hydrated_all:
            run = item["latest_run"]
            if source != "all" and (run is None or run["source"] != source):
                continue
            if eff_req_for:
                reqs = {r.lower() for r in item["requested_reviewers"]}
                if eff_req_for not in reqs:
                    continue
            if text_query:
                pr_num_str = f"#{item['pr_number']}"
                hay = (
                    f"{pr_num_str} {item['pr_number']} {item['pr_title']} "
                    f"{item['repository']} {item['pr_author']} {item['head_ref']} "
                    f"{item['merge_status']['label']}"
                ).lower()
                if text_query not in hay:
                    continue
            imp = str((run or {}).get("impact_level") or "").lower()
            if inc_impacts and imp not in inc_impacts:
                continue
            if exc_impacts and imp in exc_impacts:
                continue
            conf = run["confidence_score"] if run is not None else None
            if not _matches_confidence(conf, eff_conf_op, eff_conf_val):
                continue
            st_code = item["merge_status"]["code"]
            run_open = max(
                int((run or {}).get("open_findings_count") or 0),
                int(item.get("open_findings_count") or 0),
            )
            run_tot = max(int((run or {}).get("findings_count") or 0), run_open)
            if inc_statuses and not any(
                _matches_status_filter(
                    st_code,
                    has_latest_run=run is not None,
                    open_findings=run_open,
                    total_findings=run_tot,
                    target=t,
                )
                for t in inc_statuses
            ):
                continue
            if exc_statuses and any(
                _matches_status_filter(
                    st_code,
                    has_latest_run=run is not None,
                    open_findings=run_open,
                    total_findings=run_tot,
                    target=t,
                )
                for t in exc_statuses
            ):
                continue
            filtered.append(item)

        if sort == "confidence":
            filtered.sort(
                key=lambda x: (
                    x["latest_run"] is not None,
                    int((x["latest_run"] or {}).get("confidence_score") or -1),
                    x["updated_at"],
                ),
                reverse=True,
            )
        elif sort == "impact":
            filtered.sort(
                key=lambda x: (
                    _IMPACT_RANK.get(str((x["latest_run"] or {}).get("impact_level") or "").lower(), 0),
                    x["updated_at"],
                ),
                reverse=True,
            )

        total = len(filtered)
        total_pages = max(1, math.ceil(total / page_size)) if total > 0 else 1
        if page > total_pages:
            page = total_pages
            offset = (page - 1) * page_size
        items = filtered[offset : offset + page_size]

    # Distinct repo & author facets for quick filter dropdowns (strictly org-scoped)
    repo_opt_stmt = select(Repo.full_name).where(Repo.is_archived.is_(False))
    if org_clause is not None:
        repo_opt_stmt = repo_opt_stmt.where(org_clause)
    repo_options = [
        str(r)
        for r in db.scalars(repo_opt_stmt.order_by(Repo.full_name.asc())).all()
    ]
    author_opt_stmt = (
        select(PullRequest.author_login)
        .join(Repo, Repo.id == PullRequest.repo_id)
        .where(Repo.is_archived.is_(False))
    )
    if org_clause is not None:
        author_opt_stmt = author_opt_stmt.where(org_clause)
    author_options = [
        str(a)
        for a in db.scalars(
            author_opt_stmt
            .distinct()
            .order_by(PullRequest.author_login.asc())
            .limit(200)
        ).all()
        if a
    ]

    return {
        "items": items,
        "total": total,
        "page": page,
        "page_size": page_size,
        "total_pages": total_pages,
        "state": effective_state,
        "state_counts": state_counts,
        "repos": repo_options,
        "authors": author_options,
        "effective_backend": resolve_backend(db, settings, org_id=org_id),
    }
