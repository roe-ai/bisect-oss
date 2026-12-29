"""GitHub PR mergeability, check rollup, and review-status helpers for the PR Inbox & Bugs views."""
from __future__ import annotations

import logging
import threading
import time
from collections.abc import Callable, Sequence
from datetime import UTC, datetime
from typing import Any

import httpx
from sqlalchemy import bindparam, select
from sqlalchemy import update as sql_update
from sqlalchemy.orm import Session
from sqlalchemy.orm.attributes import set_committed_value

from roe_bisect.config import Settings
from roe_bisect.github_app import (
    create_github_client,
    has_configured_github_app,
    resolve_org_installation_id,
)
from roe_bisect.github_client import graphql_allow_partial_forbidden
from roe_bisect.models import PullRequest, Repo

logger = logging.getLogger(__name__)

LIVE_PR_CONTEXT_TTL_SECONDS = 60.0
_LIVE_PR_CACHE_LOCK = threading.Lock()
_LIVE_PR_CACHE: dict[str, tuple[float, dict[str, Any]]] = {}
_LIVE_PR_INFLIGHT: dict[str, threading.Event] = {}
_LIVE_PR_CACHE_MAX = 1_000
_INFLIGHT_WAIT_SECONDS = 6.5
_MAX_BATCH_TOKEN_REPOS = 100


def _is_token_scope_rejection(exc: Exception) -> bool:
    """Return True when GitHub rejects a batched multi-repo installation token request (HTTP 422)."""
    if isinstance(exc, httpx.HTTPStatusError):
        return exc.response.status_code == 422
    status_code = getattr(exc, "status_code", None)
    if status_code == 422:
        return True
    resp = getattr(exc, "response", None)
    return getattr(resp, "status_code", None) == 422

_FAILING_CHECK_CONCLUSIONS: frozenset[str] = frozenset(
    {"FAILURE", "TIMED_OUT", "STARTUP_FAILURE", "ACTION_REQUIRED", "CANCELLED"}
)
_FAILING_STATUS_STATES: frozenset[str] = frozenset({"FAILURE", "ERROR"})
_PENDING_STATUS_STATES: frozenset[str] = frozenset({"PENDING", "EXPECTED"})
_PENDING_CHECK_STATUSES: frozenset[str] = frozenset(
    {"QUEUED", "IN_PROGRESS", "WAITING", "PENDING", "REQUESTED"}
)

PR_LIVE_CONTEXT_BATCH_QUERY = """
query($ids: [ID!]!) {
  nodes(ids: $ids) {
    ... on PullRequest {
      id
      state
      isDraft
      headRefOid
      mergeable
      mergeStateStatus
      reviewDecision
      mergedAt
      closedAt
      updatedAt
      reviewRequests(first: 20) {
        nodes {
          requestedReviewer {
            __typename
            ... on User { login }
            ... on Team { slug }
          }
        }
      }
      commits(last: 1) {
        nodes {
          commit {
            oid
            statusCheckRollup {
              state
              contexts(last: 60) {
                nodes {
                  __typename
                  ... on CheckRun {
                    name
                    status
                    conclusion
                  }
                  ... on StatusContext {
                    context
                    state
                  }
                }
              }
            }
          }
        }
      }
    }
  }
}
"""


def reset_pr_context_cache() -> None:
    """Clear the in-memory live PR context cache and release any waiters (used in tests)."""
    with _LIVE_PR_CACHE_LOCK:
        _LIVE_PR_CACHE.clear()
        for ev in _LIVE_PR_INFLIGHT.values():
            ev.set()
        _LIVE_PR_INFLIGHT.clear()


def invalidate_pr_context_cache(node_id: str | None) -> None:
    """Drop a single PR's live context cache entry when a webhook mutates it."""
    cleaned = (node_id or "").strip()
    if not cleaned:
        return
    with _LIVE_PR_CACHE_LOCK:
        _LIVE_PR_CACHE.pop(cleaned, None)


def extract_graphql_pr_context(node: dict[str, Any]) -> dict[str, Any]:
    """Parse GitHub GraphQL PullRequest mergeability, checks rollup, and review requests."""
    raw_state = str(node.get("state") or "").strip().upper() or None
    mergeable = str(node.get("mergeable") or "").strip().upper() or None
    merge_state = str(node.get("mergeStateStatus") or "").strip().upper() or None
    review_decision = str(node.get("reviewDecision") or "").strip().upper() or None
    head_sha = str(node.get("headRefOid") or "").strip() or None
    is_draft = node.get("isDraft")

    requested: list[str] = []
    seen_req: set[str] = set()
    req_nodes = ((node.get("reviewRequests") or {}).get("nodes") or [])
    for item in req_nodes:
        if not isinstance(item, dict):
            continue
        reviewer = item.get("requestedReviewer")
        if not isinstance(reviewer, dict):
            continue
        handle = str(reviewer.get("login") or reviewer.get("slug") or "").strip().lower()
        if handle and handle not in seen_req:
            seen_req.add(handle)
            requested.append(handle)

    checks_state: str | None = None
    blocking_count = 0
    pending_count = 0
    commit_nodes = ((node.get("commits") or {}).get("nodes") or [])
    if commit_nodes and isinstance(commit_nodes[-1], dict):
        commit_obj = commit_nodes[-1].get("commit") or {}
        if not head_sha and isinstance(commit_obj, dict) and commit_obj.get("oid"):
            head_sha = str(commit_obj["oid"])
        rollup = commit_obj.get("statusCheckRollup") if isinstance(commit_obj, dict) else None
        if isinstance(rollup, dict):
            checks_state = str(rollup.get("state") or "").strip().upper() or None
            # Deduplicate checks by name/context keeping the last (most recent) entry
            latest_by_name: dict[str, tuple[str, str, str]] = {}
            for ctx in (rollup.get("contexts") or {}).get("nodes") or []:
                if not isinstance(ctx, dict):
                    continue
                typename = str(ctx.get("__typename") or "")
                if typename == "CheckRun" or "conclusion" in ctx or "status" in ctx:
                    cname = str(ctx.get("name") or "").strip()
                    if not cname:
                        continue
                    cstatus = str(ctx.get("status") or "").strip().upper()
                    cconc = str(ctx.get("conclusion") or "").strip().upper()
                    latest_by_name[f"cr:{cname}"] = ("CheckRun", cstatus, cconc)
                elif typename == "StatusContext" or "context" in ctx:
                    cname = str(ctx.get("context") or "").strip()
                    if not cname:
                        continue
                    cstate = str(ctx.get("state") or "").strip().upper()
                    latest_by_name[f"sc:{cname}"] = ("StatusContext", cstate, "")

            for kind, st, conc in latest_by_name.values():
                if kind == "CheckRun":
                    if st in _PENDING_CHECK_STATUSES:
                        pending_count += 1
                    elif conc in _FAILING_CHECK_CONCLUSIONS:
                        blocking_count += 1
                else:
                    if st in _PENDING_STATUS_STATES:
                        pending_count += 1
                    elif st in _FAILING_STATUS_STATES:
                        blocking_count += 1

            # Fallback if rollup state indicates failure/pending when contexts list was empty
            if not latest_by_name:
                if checks_state in _FAILING_STATUS_STATES:
                    blocking_count = 1
                elif checks_state in _PENDING_STATUS_STATES:
                    pending_count = 1

    return {
        "state": raw_state,
        "is_draft": bool(is_draft) if isinstance(is_draft, bool) else None,
        "head_sha": head_sha,
        "mergeable": mergeable,
        "merge_state_status": merge_state,
        "review_decision": review_decision,
        "checks_state": checks_state,
        "checks_blocking_count": blocking_count,
        "checks_pending_count": pending_count,
        "requested_reviewers": requested,
        "merged_at": node.get("mergedAt"),
        "closed_at": node.get("closedAt"),
    }


def _parse_iso_dt(raw: Any) -> datetime | None:
    if not raw or not isinstance(raw, str):
        return None
    s = raw.strip()
    if not s:
        return None
    try:
        dt = datetime.fromisoformat(s.replace("Z", "+00:00"))
        return dt.replace(tzinfo=UTC) if dt.tzinfo is None else dt.astimezone(UTC)
    except ValueError:
        return None


def _build_pr_context_values(
    pr: PullRequest, ctx: dict[str, Any], *, synced_at: datetime
) -> dict[str, Any]:
    """Compute column values to persist/apply from a parsed GraphQL PR context."""
    values: dict[str, Any] = {
        "checks_state": str(ctx["checks_state"])[:24] if ctx.get("checks_state") else None,
        "checks_blocking_count": max(0, int(ctx.get("checks_blocking_count") or 0)),
        "checks_pending_count": max(0, int(ctx.get("checks_pending_count") or 0)),
        "github_context_synced_at": synced_at,
    }
    next_state = pr.state
    if ctx.get("state") in ("OPEN", "CLOSED", "MERGED"):
        next_state = str(ctx["state"])
        values["state"] = next_state
    if isinstance(ctx.get("is_draft"), bool):
        values["is_draft"] = bool(ctx["is_draft"])
    if ctx.get("head_sha"):
        values["head_sha"] = str(ctx["head_sha"])
    merged_dt = _parse_iso_dt(ctx.get("merged_at"))
    if merged_dt is not None:
        values["merged_at"] = merged_dt
    closed_dt = _parse_iso_dt(ctx.get("closed_at"))
    if closed_dt is not None:
        values["closed_at"] = closed_dt
    if ctx.get("mergeable") is not None:
        values["mergeable"] = str(ctx["mergeable"])[:24]
    if ctx.get("merge_state_status") is not None:
        values["merge_state_status"] = str(ctx["merge_state_status"])[:32]
    if ctx.get("review_decision") is not None:
        values["review_decision"] = str(ctx["review_decision"])[:32]
    elif next_state == "OPEN":
        values["review_decision"] = None
    if isinstance(ctx.get("requested_reviewers"), list):
        values["requested_reviewers"] = [
            str(r) for r in ctx["requested_reviewers"] if str(r).strip()
        ]
    return values


def apply_pr_context_to_row(
    pr: PullRequest,
    ctx: dict[str, Any],
    *,
    synced_at: datetime | None = None,
    mark_committed: bool = False,
) -> dict[str, Any]:
    """Apply parsed GitHub PR context fields onto a `PullRequest` ORM row."""
    values = _build_pr_context_values(pr, ctx, synced_at=synced_at or datetime.now(UTC))
    for col, val in values.items():
        if mark_committed:
            set_committed_value(pr, col, val)
        else:
            setattr(pr, col, val)
    return values


def _release_clean_read_transaction(db: Session) -> None:
    """Close any implicit read-only transaction before blocking network I/O or waits."""
    if not db.new and not db.dirty and not db.deleted and db.in_transaction():
        try:
            db.commit()
        except Exception:
            db.rollback()


def apply_cached_pr_context(
    prs: Sequence[PullRequest],
    *,
    ttl_seconds: float = LIVE_PR_CONTEXT_TTL_SECONDS,
) -> int:
    """Apply warm in-memory live GitHub PR context hits onto OPEN PR rows with 0 I/O."""
    if not prs:
        return 0
    now_mono = time.monotonic()
    now_utc = datetime.now(UTC)
    hits: list[tuple[PullRequest, dict[str, Any]]] = []
    with _LIVE_PR_CACHE_LOCK:
        for pr in prs:
            if pr.state != "OPEN" or not pr.node_id:
                continue
            cached = _LIVE_PR_CACHE.get(str(pr.node_id))
            if cached is not None and (now_mono - cached[0]) < ttl_seconds:
                hits.append((pr, cached[1]))
    for pr, ctx in hits:
        apply_pr_context_to_row(
            pr, ctx, synced_at=pr.github_context_synced_at or now_utc, mark_committed=True
        )
    return len(hits)


def refresh_open_prs_live_context(
    db: Session,
    settings: Settings,
    prs: Sequence[PullRequest],
    *,
    gh_factory: Callable[[Settings], Any] | None = None,
    max_prs: int = 25,
    ttl_seconds: float = LIVE_PR_CONTEXT_TTL_SECONDS,
    org_id: int | None = None,
) -> int:
    """Refresh stale GitHub mergeability & check counts for visible OPEN PRs in one GraphQL batch.

    Uses single-flight deduplication per PR node_id, closes any open read-only DB transaction
    before outbound GitHub HTTP calls, and commits updates in a single batched `executemany`
    UPDATE (1 D1 `/batch` round-trip instead of N sequential UPDATEs).
    """
    can_query = gh_factory is not None or bool(
        settings.has_github_app or settings.github_token or has_configured_github_app(settings, db=db)
    )
    if not can_query or not prs:
        return 0

    now_mono = time.monotonic()
    now_utc = datetime.now(UTC)
    to_fetch: list[PullRequest] = []
    cached_hits: list[tuple[PullRequest, dict[str, Any]]] = []
    inflight_waiters: list[tuple[PullRequest, threading.Event]] = []
    batch_event: threading.Event | None = None
    claimed_ids: list[str] = []

    with _LIVE_PR_CACHE_LOCK:
        for pr in prs:
            if pr.state != "OPEN" or not pr.node_id:
                continue
            nid = str(pr.node_id)
            cached = _LIVE_PR_CACHE.get(nid)
            if cached is not None and (now_mono - cached[0]) < ttl_seconds:
                cached_hits.append((pr, cached[1]))
                continue
            synced = pr.github_context_synced_at
            if synced is not None:
                synced_utc = (
                    synced.replace(tzinfo=UTC) if synced.tzinfo is None else synced.astimezone(UTC)
                )
                if (now_utc - synced_utc).total_seconds() < ttl_seconds:
                    continue
            existing_ev = _LIVE_PR_INFLIGHT.get(nid)
            if existing_ev is not None:
                inflight_waiters.append((pr, existing_ev))
                continue
            if len(to_fetch) < max_prs:
                to_fetch.append(pr)
        if to_fetch:
            batch_event = threading.Event()
            for pr in to_fetch:
                nid = str(pr.node_id)
                claimed_ids.append(nid)
                _LIVE_PR_INFLIGHT[nid] = batch_event

    if not to_fetch and not inflight_waiters:
        for pr, ctx in cached_hits:
            apply_pr_context_to_row(
                pr, ctx, synced_at=pr.github_context_synced_at or now_utc, mark_committed=True
            )
        return 0

    inst_id: int | None = None
    use_db_gh = False
    repo_names_by_id: dict[int, str] = {}
    scoped_repo_names: list[str] | None = None
    if gh_factory is None and to_fetch:
        inst_id = resolve_org_installation_id(db, org_id=org_id, settings=settings)
        use_db_gh = inst_id is not None or (
            not settings.has_github_app
            and not settings.github_token
            and has_configured_github_app(settings, db=db)
        )
        repo_ids = sorted({int(pr.repo_id) for pr in to_fetch if pr.repo_id is not None})
        if repo_ids:
            for start in range(0, len(repo_ids), 80):
                chunk = repo_ids[start : start + 80]
                for rid, rname in db.execute(
                    select(Repo.id, Repo.name).where(Repo.id.in_(chunk))
                ).all():
                    cleaned = str(rname or "").strip()
                    if cleaned:
                        repo_names_by_id[int(rid)] = cleaned
            cleaned_names = sorted(set(repo_names_by_id.values()))
            if cleaned_names:
                scoped_repo_names = cleaned_names

    # Release any implicit read-only transaction before blocking on network or single-flight waits.
    _release_clean_read_transaction(db)

    def _open_live_gh(repo_scope: list[str] | None) -> Any:
        if gh_factory is not None:
            return gh_factory(settings)
        if use_db_gh:
            try:
                try:
                    return create_github_client(
                        settings,
                        installation_id=inst_id,
                        repositories=repo_scope,
                        db=db,
                        timeout=6.0,
                        max_retries=0,
                    )
                except TypeError:
                    return create_github_client(
                        settings, installation_id=inst_id, db=db, timeout=6.0, max_retries=0
                    )
            finally:
                _release_clean_read_transaction(db)
        try:
            return create_github_client(
                settings,
                repositories=repo_scope,
                timeout=6.0,
                max_retries=0,
            )
        except TypeError:
            return create_github_client(settings, timeout=6.0, max_retries=0)

    def _fetch_graphql_nodes(gh_client: Any, node_ids: list[str]) -> list[dict[str, Any]]:
        try:
            data = graphql_allow_partial_forbidden(
                gh_client,
                PR_LIVE_CONTEXT_BATCH_QUERY,
                {"ids": node_ids},
            )
        finally:
            gh_client.close()
        raw_nodes = data.get("nodes") if isinstance(data, dict) else None
        if not isinstance(raw_nodes, list):
            return []
        return [n for n in raw_nodes if isinstance(n, dict)]

    updated = 0
    if to_fetch:
        by_node_id = {str(pr.node_id): pr for pr in to_fetch if pr.node_id}
        fetched_pairs: list[tuple[PullRequest, dict[str, Any]]] = []
        try:
            nodes: list[dict[str, Any]] = []
            use_per_repo_fallback = False
            if (
                gh_factory is not None
                or not scoped_repo_names
                or len(scoped_repo_names) <= 1
            ):
                gh = _open_live_gh(scoped_repo_names)
                nodes = _fetch_graphql_nodes(gh, claimed_ids)
            elif len(scoped_repo_names) <= _MAX_BATCH_TOKEN_REPOS:
                try:
                    gh = _open_live_gh(scoped_repo_names)
                except Exception as batch_exc:
                    if _is_token_scope_rejection(batch_exc):
                        logger.debug(
                            "Batched multi-repo GitHub token rejected (422); falling back per-repo: %s",
                            batch_exc,
                        )
                        use_per_repo_fallback = True
                    else:
                        raise
                else:
                    nodes = _fetch_graphql_nodes(gh, claimed_ids)
            else:
                use_per_repo_fallback = True

            if use_per_repo_fallback:
                prs_by_repo: dict[int, list[PullRequest]] = {}
                for pr in to_fetch:
                    if pr.repo_id is None or not pr.node_id:
                        continue
                    prs_by_repo.setdefault(int(pr.repo_id), []).append(pr)
                for rid, repo_prs in prs_by_repo.items():
                    rname = repo_names_by_id.get(rid)
                    if not rname:
                        continue
                    repo_node_ids = [str(pr.node_id) for pr in repo_prs if pr.node_id]
                    if not repo_node_ids:
                        continue
                    try:
                        repo_gh = _open_live_gh([rname])
                        nodes.extend(_fetch_graphql_nodes(repo_gh, repo_node_ids))
                    except Exception as repo_exc:
                        logger.debug(
                            "Live GraphQL PR context refresh skipped for repo %s: %s",
                            rname,
                            repo_exc,
                        )

            if nodes:
                fetched_at = time.monotonic()
                with _LIVE_PR_CACHE_LOCK:
                    if len(_LIVE_PR_CACHE) > _LIVE_PR_CACHE_MAX:
                        _LIVE_PR_CACHE.clear()
                    for node in nodes:
                        nid = str(node.get("id") or "").strip()
                        pr = by_node_id.get(nid)
                        if pr is None:
                            continue
                        ctx = extract_graphql_pr_context(node)
                        _LIVE_PR_CACHE[nid] = (fetched_at, ctx)
                        fetched_pairs.append((pr, ctx))
        except Exception as exc:
            logger.debug("Live GraphQL PR context refresh skipped: %s", exc)
        finally:
            if batch_event is not None:
                with _LIVE_PR_CACHE_LOCK:
                    for nid in claimed_ids:
                        if _LIVE_PR_INFLIGHT.get(nid) is batch_event:
                            _LIVE_PR_INFLIGHT.pop(nid, None)
                batch_event.set()

        if fetched_pairs:
            # Persist in ascending primary-key order using one batched executemany UPDATE (1 D1 /batch).
            fetched_pairs.sort(key=lambda pair: pair[0].id)
            write_synced_at = datetime.now(UTC)
            batch_rows: list[dict[str, Any]] = []
            for pr, ctx in fetched_pairs:
                values = _build_pr_context_values(pr, ctx, synced_at=write_synced_at)
                batch_rows.append(
                    {
                        "b_pr_id": pr.id,
                        "b_state": values.get("state", pr.state),
                        "b_is_draft": values.get("is_draft", pr.is_draft),
                        "b_head_sha": values.get("head_sha", pr.head_sha),
                        "b_merged_at": values.get("merged_at", pr.merged_at),
                        "b_closed_at": values.get("closed_at", pr.closed_at),
                        "b_mergeable": values.get("mergeable", pr.mergeable),
                        "b_merge_state_status": values.get(
                            "merge_state_status", pr.merge_state_status
                        ),
                        "b_review_decision": values.get("review_decision", pr.review_decision),
                        "b_checks_state": values.get("checks_state", pr.checks_state),
                        "b_checks_blocking_count": values.get(
                            "checks_blocking_count", pr.checks_blocking_count
                        ),
                        "b_checks_pending_count": values.get(
                            "checks_pending_count", pr.checks_pending_count
                        ),
                        "b_requested_reviewers": values.get(
                            "requested_reviewers", list(pr.requested_reviewers or [])
                        ),
                        "b_github_context_synced_at": write_synced_at,
                    }
                )
            batch_stmt = (
                sql_update(PullRequest)
                .where(PullRequest.id == bindparam("b_pr_id"))
                .values(
                    state=bindparam("b_state"),
                    is_draft=bindparam("b_is_draft"),
                    head_sha=bindparam("b_head_sha"),
                    merged_at=bindparam("b_merged_at"),
                    closed_at=bindparam("b_closed_at"),
                    mergeable=bindparam("b_mergeable"),
                    merge_state_status=bindparam("b_merge_state_status"),
                    review_decision=bindparam("b_review_decision"),
                    checks_state=bindparam("b_checks_state"),
                    checks_blocking_count=bindparam("b_checks_blocking_count"),
                    checks_pending_count=bindparam("b_checks_pending_count"),
                    requested_reviewers=bindparam("b_requested_reviewers"),
                    github_context_synced_at=bindparam("b_github_context_synced_at"),
                )
            )
            try:
                db.connection().execute(batch_stmt, batch_rows)
                db.commit()
                updated = len(fetched_pairs)
            except Exception:
                db.rollback()
            for pr, ctx in fetched_pairs:
                apply_pr_context_to_row(pr, ctx, synced_at=write_synced_at, mark_committed=True)

    if inflight_waiters:
        seen_events: set[int] = set()
        for _, ev in inflight_waiters:
            if id(ev) not in seen_events:
                seen_events.add(id(ev))
                ev.wait(timeout=_INFLIGHT_WAIT_SECONDS)
        wait_now = time.monotonic()
        with _LIVE_PR_CACHE_LOCK:
            for pr, _ in inflight_waiters:
                nid = str(pr.node_id or "")
                cached = _LIVE_PR_CACHE.get(nid)
                if cached is not None and (wait_now - cached[0]) < ttl_seconds:
                    cached_hits.append((pr, cached[1]))

    for pr, ctx in cached_hits:
        apply_pr_context_to_row(
            pr, ctx, synced_at=pr.github_context_synced_at or now_utc, mark_committed=True
        )

    return updated


def compute_pr_merge_status(
    *,
    pr_state: str | None,
    is_draft: bool,
    pr_head_sha: str | None,
    mergeable: str | None,
    merge_state_status: str | None,
    review_decision: str | None,
    checks_state: str | None,
    checks_blocking_count: int,
    checks_pending_count: int,
    github_context_synced_at: datetime | None,
    latest_run_head_sha: str | None,
    has_latest_run: bool,
    has_active_job: bool,
    latest_run_status: str | None = None,
) -> dict[str, Any]:
    """Compute unified Greptile-style merge & review status badge for a PR row."""
    state = (pr_state or "OPEN").upper()
    is_outdated = bool(
        state == "OPEN"
        and has_latest_run
        and pr_head_sha
        and latest_run_head_sha
        and pr_head_sha != latest_run_head_sha
    )

    if state == "MERGED":
        return {
            "code": "merged",
            "label": "Merged",
            "tone": "purple",
            "is_outdated": False,
        }
    if state == "CLOSED":
        return {
            "code": "closed",
            "label": "Closed",
            "tone": "muted",
            "is_outdated": False,
        }
    if has_active_job:
        return {
            "code": "reviewing",
            "label": "Reviewing",
            "tone": "accent",
            "is_outdated": is_outdated,
        }
    if is_draft:
        return {
            "code": "draft",
            "label": "Pull request is a draft",
            "tone": "muted",
            "is_outdated": is_outdated,
        }
    if not has_latest_run:
        return {
            "code": "not_reviewed",
            "label": "Not reviewed",
            "tone": "muted",
            "is_outdated": False,
        }
    if latest_run_status == "failed":
        return {
            "code": "error",
            "label": "Review error",
            "tone": "danger",
            "is_outdated": is_outdated,
        }
    if is_outdated:
        return {
            "code": "review_outdated",
            "label": "Review outdated",
            "tone": "warning",
            "is_outdated": True,
        }
    if (mergeable or "").upper() == "CONFLICTING" or (merge_state_status or "").upper() == "DIRTY":
        return {
            "code": "conflicts",
            "label": "Merge conflicts",
            "tone": "danger",
            "is_outdated": False,
        }
    if checks_blocking_count > 0:
        noun = "check" if checks_blocking_count == 1 else "checks"
        return {
            "code": "checks_blocking",
            "label": f"{checks_blocking_count} {noun} blocking",
            "tone": "danger",
            "is_outdated": False,
        }
    if checks_pending_count > 0:
        noun = "check" if checks_pending_count == 1 else "checks"
        return {
            "code": "checks_pending",
            "label": f"{checks_pending_count} {noun} running",
            "tone": "warning",
            "is_outdated": False,
        }
    if (review_decision or "").upper() == "CHANGES_REQUESTED":
        return {
            "code": "changes_requested",
            "label": "Changes requested",
            "tone": "warning",
            "is_outdated": False,
        }
    ms = (merge_state_status or "").upper()
    if ms == "BLOCKED":
        return {
            "code": "blocked",
            "label": "Review or checks required",
            "tone": "warning",
            "is_outdated": False,
        }
    if ms == "BEHIND":
        return {
            "code": "behind",
            "label": "Branch out of date",
            "tone": "warning",
            "is_outdated": False,
        }
    if ms == "UNSTABLE":
        return {
            "code": "checks_blocking",
            "label": "Checks failing",
            "tone": "danger",
            "is_outdated": False,
        }
    if ms in ("CLEAN", "HAS_HOOKS") or (
        (mergeable or "").upper() == "MERGEABLE"
        and (checks_state or "").upper() in ("SUCCESS", "")
        and ms in ("", "UNKNOWN")
    ):
        return {
            "code": "ready_to_merge",
            "label": "Ready to merge",
            "tone": "positive",
            "is_outdated": False,
        }
    if github_context_synced_at is None:
        return {
            "code": "checking",
            "label": "Checking merge status",
            "tone": "muted",
            "is_outdated": False,
        }
    return {
        "code": "open",
        "label": "Open",
        "tone": "muted",
        "is_outdated": False,
    }
