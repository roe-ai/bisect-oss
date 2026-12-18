"""Org-wide GitHub & code-review analytics queries mirroring Greptile's dashboard contract."""
from __future__ import annotations

import calendar
import statistics
from collections import defaultdict
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from sqlalchemy import and_, case, func, or_, select
from sqlalchemy.orm import Session

from roe_bisect.models import (
    AppSetting,
    AuditAutofixJob,
    BotFinding,
    BotReviewRun,
    EvalCase,
    EvalRun,
    FindingReply,
    GitHubTeam,
    GitHubUser,
    HumanReview,
    HumanReviewComment,
    KbSnapshot,
    LocalPrereview,
    McpToken,
    PullRequest,
    Repo,
    RepoAuditRun,
    TeamMembership,
)
from roe_bisect.pr_context import compute_pr_merge_status
from roe_bisect.pricing import TokenUsage, all_model_rates_dict, compute_cost_breakdown

try:
    from roe_bisect.reviewer.agy_quota import (
        extract_cli_usage_from_fields,
        is_cli_plan_run,
        is_run_in_weekly_window,
        resolve_cli_quota_calibration,
        resolve_live_weekly_window_start,
    )
except ImportError:

    def extract_cli_usage_from_fields(  # type: ignore[misc]
        *,
        source: str,
        backend: str | None = None,
        cost_usd: float | None = None,
        billing_mode: str | None = None,
        **_kwargs: Any,
    ) -> dict[str, Any]:
        return {
            "billing_mode": "external" if source != "bisect" else (billing_mode or "api_payg"),
            "is_cli_plan": False,
            "cli_weekly_usage_pct": None,
            "cli_5h_usage_pct": None,
            "cli_usage_method": None,
        }

    def is_cli_plan_run(*_args: Any, **_kwargs: Any) -> bool:  # type: ignore[misc]
        return False

    def is_run_in_weekly_window(*_args: Any, **_kwargs: Any) -> bool:  # type: ignore[misc]
        return False

    def resolve_cli_quota_calibration(*_args: Any, **_kwargs: Any) -> dict[str, Any] | None:  # type: ignore[misc]
        return None

    def resolve_live_weekly_window_start(*_args: Any, **_kwargs: Any) -> datetime | None:  # type: ignore[misc]
        return None


def github_pr_url(repo_full_name: str, pr_number: int, stored_url: str | None = None) -> str:
    if stored_url and stored_url.startswith("https://github.com/"):
        return stored_url
    if repo_full_name and pr_number > 0:
        return f"https://github.com/{repo_full_name}/pull/{pr_number}"
    return ""


def github_commit_url(repo_full_name: str, commit_sha: str | None) -> str | None:
    sha = (commit_sha or "").strip()
    if repo_full_name and sha:
        return f"https://github.com/{repo_full_name}/commit/{sha}"
    return None


@dataclass(slots=True)
class _LightPr:
    repo_id: int
    number: int
    author_login: str
    merged_at: datetime | None
    merge_time_seconds: int | None


@dataclass(slots=True)
class _LightRun:
    id: int
    source: str
    repo_id: int
    pull_request_id: int | None
    pr_number: int
    pr_author_login: str
    triggered_by: str | None
    round_number: int
    shadow_mode: bool
    status: str
    confidence_score: int | None
    backend: str
    model: str
    thinking_level: str | None
    turns_used: int
    prompt_tokens: int
    cached_tokens: int
    output_tokens: int
    thinking_tokens: int
    cost_usd: float
    latency_ms: int | None
    budget_exhausted: bool
    started_at: datetime
    completed_at: datetime | None
    billing_mode: str | None
    stored_weekly_pct: str | None
    stored_5h_pct: str | None
    stored_method: str | None
    fallback_from_backend: str | None


@dataclass(slots=True)
class _LightFinding:
    id: int
    source: str
    run_id: int
    repo_id: int
    pr_number: int
    pr_author_login: str
    severity: str
    is_security: bool
    status: str
    upvotes: int
    downvotes: int
    title: str
    url: str
    created_at_github: datetime


def _run_usage(r: _LightRun | BotReviewRun) -> TokenUsage:
    return TokenUsage(
        prompt_tokens=r.prompt_tokens or 0,
        cached_tokens=r.cached_tokens or 0,
        output_tokens=r.output_tokens or 0,
        thinking_tokens=r.thinking_tokens or 0,
    )


def _is_light_run_cli(r: _LightRun) -> bool:
    return is_cli_plan_run(r.backend, billing_mode=r.billing_mode, source=r.source)


def _extract_light_run_cli_usage(
    r: _LightRun,
    calibration: dict[str, Any] | None = None,
    *,
    weekly_window_start: datetime | None = None,
) -> dict[str, Any]:
    in_cur_week: bool | None = (
        is_run_in_weekly_window(r.started_at, r.completed_at, weekly_window_start)
        if weekly_window_start is not None
        else None
    )
    return extract_cli_usage_from_fields(
        source=r.source,
        backend=r.backend,
        cost_usd=r.cost_usd,
        billing_mode=r.billing_mode,
        stored_weekly_pct=r.stored_weekly_pct,
        stored_5h_pct=r.stored_5h_pct,
        stored_method=r.stored_method,
        calibration=calibration,
        in_current_weekly_window=in_cur_week,
    )


def _percentile(sorted_vals: list[float], q: float) -> float | None:
    if not sorted_vals:
        return None
    idx = min(len(sorted_vals) - 1, max(0, int(len(sorted_vals) * q)))
    return sorted_vals[idx]


def _chunked_seq(items: Iterable[Any], size: int = 80) -> list[list[Any]]:
    """Split an iterable into bounded chunks so `IN (...)` stays under Cloudflare D1's 100-param cap."""
    seq = list(items)
    return [seq[i : i + size] for i in range(0, len(seq), size)]


def _load_pr_meta(
    session: Session,
    *,
    pr_ids: set[int] | None = None,
    repo_pr_pairs: set[tuple[int, int]] | None = None,
) -> tuple[dict[int, tuple[str, str]], dict[tuple[int, int], tuple[str, str]]]:
    by_id: dict[int, tuple[str, str]] = {}
    by_pair: dict[tuple[int, int], tuple[str, str]] = {}
    if pr_ids:
        for chunk in _chunked_seq(pr_ids, 80):
            for pid, rid, num, title, url in session.execute(
                select(
                    PullRequest.id,
                    PullRequest.repo_id,
                    PullRequest.number,
                    PullRequest.title,
                    PullRequest.url,
                ).where(PullRequest.id.in_(chunk))
            ).all():
                by_id[pid] = (title or "", url or "")
                by_pair[(rid, num)] = (title or "", url or "")
    missing_pairs = (repo_pr_pairs or set()) - set(by_pair.keys())
    if missing_pairs:
        by_repo_nums: dict[int, list[int]] = defaultdict(list)
        for rid, num in missing_pairs:
            by_repo_nums[rid].append(num)
        for rid, nums in by_repo_nums.items():
            for num_chunk in _chunked_seq(nums, 80):
                for pid, r_id, num, title, url in session.execute(
                    select(
                        PullRequest.id,
                        PullRequest.repo_id,
                        PullRequest.number,
                        PullRequest.title,
                        PullRequest.url,
                    ).where(PullRequest.repo_id == rid, PullRequest.number.in_(num_chunk))
                ).all():
                    if (r_id, num) in missing_pairs:
                        by_id[pid] = (title or "", url or "")
                        by_pair[(r_id, num)] = (title or "", url or "")
    return by_id, by_pair


@dataclass(slots=True)
class AnalyticsFilters:
    start_time: datetime
    end_time: datetime
    time_zone: str = "UTC"
    granularity: str = "auto"
    team_names: list[str] | None = None
    repository_names: list[str] | None = None
    author_logins: list[str] | None = None
    exclude_bots: bool = True
    source: str = "all"  # "all" | "bisect" | "greptile"


def resolve_range(
    start_time: datetime | None,
    end_time: datetime | None,
    time_zone: str = "UTC",
    granularity: str = "auto",
) -> tuple[datetime, datetime, ZoneInfo, str]:
    try:
        tz = ZoneInfo(time_zone)
    except ZoneInfoNotFoundError as exc:
        raise ValueError(f"Unknown IANA time zone: {time_zone!r}") from exc

    now_utc = datetime.now(UTC)
    if start_time is None and end_time is None:
        local_now = now_utc.astimezone(tz)
        local_start = local_now.replace(day=1, hour=0, minute=0, second=0, microsecond=0)
        start_utc = local_start.astimezone(UTC)
        end_utc = now_utc
    elif start_time is not None and end_time is not None:
        start_utc = start_time.astimezone(UTC) if start_time.tzinfo else start_time.replace(tzinfo=UTC)
        end_utc = end_time.astimezone(UTC) if end_time.tzinfo else end_time.replace(tzinfo=UTC)
        if start_utc >= end_utc:
            raise ValueError("start_time must be before end_time.")
    else:
        raise ValueError("Supply start_time and end_time together, or omit both.")

    span_days = (end_utc - start_utc).total_seconds() / 86400.0
    if granularity == "auto":
        if span_days <= 2.5:
            gran = "hour"
        elif span_days <= 95:
            gran = "day"
        elif span_days <= 420:
            gran = "week"
        else:
            gran = "month"
    elif granularity in ("hour", "day", "week", "month", "year"):
        gran = granularity
    else:
        raise ValueError(f"Invalid granularity: {granularity!r}")
    return start_utc, end_utc, tz, gran


def _as_utc(dt: datetime) -> datetime:
    return dt.astimezone(UTC) if dt.tzinfo else dt.replace(tzinfo=UTC)


def _bucket_key(dt: datetime, tz: ZoneInfo, granularity: str) -> str:
    local = _as_utc(dt).astimezone(tz)
    if granularity == "hour":
        return local.replace(minute=0, second=0, microsecond=0).isoformat()
    if granularity == "day":
        return local.date().isoformat()
    if granularity == "week":
        monday = local.date() - timedelta(days=local.weekday())
        return monday.isoformat()
    if granularity == "month":
        return f"{local.year:04d}-{local.month:02d}-01"
    return f"{local.year:04d}-01-01"


def _pct_delta(current: float | None, previous: float | None) -> float | None:
    if current is None or previous is None:
        return None
    if previous == 0:
        return 100.0 if current > 0 else 0.0
    return round(((current - previous) / previous) * 100.0, 1)


def _resolve_scope(
    session: Session, filters: AnalyticsFilters
) -> tuple[dict[int, Repo], set[str] | None]:
    repos = session.scalars(select(Repo).order_by(Repo.full_name)).all()
    if filters.repository_names:
        wanted = set(filters.repository_names)
        repos = [r for r in repos if r.full_name in wanted or r.name in wanted]
    repo_map = {r.id: r for r in repos}

    author_scope: set[str] | None = None
    if filters.team_names:
        teams = session.scalars(
            select(GitHubTeam).where(
                GitHubTeam.name.in_(filters.team_names) | GitHubTeam.slug.in_(filters.team_names)
            )
        ).all()
        team_ids = [t.id for t in teams]
        if not team_ids:
            author_scope = set()
        else:
            logins = session.scalars(
                select(GitHubUser.login)
                .join(TeamMembership, TeamMembership.user_id == GitHubUser.id)
                .where(TeamMembership.team_id.in_(team_ids))
            ).all()
            author_scope = set(logins)

    if filters.author_logins:
        explicit = set(filters.author_logins)
        author_scope = explicit if author_scope is None else (author_scope & explicit)

    return repo_map, author_scope


def list_filter_options(session: Session) -> dict[str, Any]:
    repos = session.scalars(select(Repo).where(Repo.is_archived.is_(False)).order_by(Repo.full_name)).all()
    teams = session.scalars(select(GitHubTeam).order_by(GitHubTeam.name)).all()
    users = session.scalars(select(GitHubUser).order_by(GitHubUser.login)).all()
    return {
        "repositories": [
            {
                "id": r.id,
                "full_name": r.full_name,
                "name": r.name,
                "reviews_enabled": r.reviews_enabled,
                "auto_merge_enabled": r.auto_merge_enabled,
                "kb_tier": r.kb_tier,
            }
            for r in repos
        ],
        "teams": [{"slug": t.slug, "name": t.name} for t in teams],
        "authors": [
            {
                "login": u.login,
                "name": u.name,
                "avatar_url": u.avatar_url,
                "is_bot": u.is_bot,
                "is_org_member": u.is_org_member,
                "org_role": (u.org_role or "member") if u.is_org_member else None,
            }
            for u in users
        ],
        "sources": ["all", "bisect", "greptile"],
        "severities": ["P0", "P1", "P2"],
        "statuses": ["open", "addressed", "dismissed"],
    }


def _load_merged_prs_light(
    session: Session,
    *,
    repo_ids: set[int],
    author_scope: set[str] | None,
    exclude_bots: bool,
    start_utc: datetime,
    end_utc: datetime,
) -> list[_LightPr]:
    if not repo_ids or (author_scope is not None and not author_scope):
        return []
    pr_stmt = select(
        PullRequest.repo_id,
        PullRequest.number,
        PullRequest.author_login,
        PullRequest.merged_at,
        PullRequest.merge_time_seconds,
    ).where(
        PullRequest.repo_id.in_(repo_ids),
        PullRequest.merged_at.is_not(None),
        PullRequest.merged_at >= start_utc,
        PullRequest.merged_at < end_utc,
    )
    if exclude_bots:
        pr_stmt = pr_stmt.where(PullRequest.author_is_bot.is_(False))
    if author_scope is not None:
        pr_stmt = pr_stmt.where(PullRequest.author_login.in_(author_scope))
    return [
        _LightPr(
            repo_id=row[0],
            number=row[1],
            author_login=row[2],
            merged_at=row[3],
            merge_time_seconds=row[4],
        )
        for row in session.execute(pr_stmt).all()
    ]


def _load_runs_light(
    session: Session,
    *,
    repo_ids: set[int],
    author_scope: set[str] | None,
    exclude_bots: bool,
    source: str,
    start_utc: datetime,
    end_utc: datetime,
    bot_logins: set[str],
    include_all_bisect: bool = False,
    order_desc: bool = False,
) -> list[_LightRun]:
    """Load BotReviewRun rows using scalar + JSON-key projections (skips heavy trace/markdown blobs)."""
    if not repo_ids or (author_scope is not None and not author_scope):
        return []
    stmt = select(
        BotReviewRun.id,
        BotReviewRun.source,
        BotReviewRun.repo_id,
        BotReviewRun.pull_request_id,
        BotReviewRun.pr_number,
        BotReviewRun.pr_author_login,
        BotReviewRun.triggered_by,
        BotReviewRun.round_number,
        BotReviewRun.shadow_mode,
        BotReviewRun.status,
        BotReviewRun.confidence_score,
        BotReviewRun.backend,
        BotReviewRun.model,
        BotReviewRun.thinking_level,
        BotReviewRun.turns_used,
        BotReviewRun.prompt_tokens,
        BotReviewRun.cached_tokens,
        BotReviewRun.output_tokens,
        BotReviewRun.thinking_tokens,
        BotReviewRun.cost_usd,
        BotReviewRun.latency_ms,
        BotReviewRun.budget_exhausted,
        BotReviewRun.started_at,
        BotReviewRun.completed_at,
        BotReviewRun.trace_json["billing_mode"].as_string(),
        BotReviewRun.trace_json["cli_weekly_usage_pct"].as_string(),
        BotReviewRun.trace_json["cli_5h_usage_pct"].as_string(),
        BotReviewRun.trace_json["cli_usage_method"].as_string(),
        BotReviewRun.trace_json["fallback_from_backend"].as_string(),
    ).where(
        BotReviewRun.repo_id.in_(repo_ids),
        BotReviewRun.started_at >= start_utc,
        BotReviewRun.started_at < end_utc,
    )
    if include_all_bisect:
        if source == "bisect":
            stmt = stmt.where(BotReviewRun.source == "bisect")
        elif source == "greptile":
            stmt = stmt.where(
                BotReviewRun.source == "greptile",
                BotReviewRun.shadow_mode.is_(False),
                BotReviewRun.status == "completed",
            )
        else:
            stmt = stmt.where(
                or_(
                    BotReviewRun.source == "bisect",
                    and_(
                        BotReviewRun.shadow_mode.is_(False),
                        BotReviewRun.status == "completed",
                    ),
                )
            )
    else:
        stmt = stmt.where(
            BotReviewRun.shadow_mode.is_(False),
            BotReviewRun.status == "completed",
        )
        if source in ("bisect", "greptile"):
            stmt = stmt.where(BotReviewRun.source == source)

    if author_scope is not None:
        stmt = stmt.where(BotReviewRun.pr_author_login.in_(author_scope))
    if exclude_bots and bot_logins:
        stmt = stmt.where(BotReviewRun.pr_author_login.not_in(bot_logins))
    if order_desc:
        stmt = stmt.order_by(BotReviewRun.started_at.desc())

    return [_LightRun(*row) for row in session.execute(stmt).all()]


def _load_findings_light(
    session: Session,
    *,
    repo_ids: set[int],
    author_scope: set[str] | None,
    exclude_bots: bool,
    source: str,
    start_utc: datetime,
    end_utc: datetime,
    bot_logins: set[str],
) -> list[_LightFinding]:
    if not repo_ids or (author_scope is not None and not author_scope):
        return []
    find_stmt = select(
        BotFinding.id,
        BotFinding.source,
        BotFinding.run_id,
        BotFinding.repo_id,
        BotFinding.pr_number,
        BotFinding.pr_author_login,
        BotFinding.severity,
        BotFinding.is_security,
        BotFinding.status,
        BotFinding.upvotes,
        BotFinding.downvotes,
        BotFinding.title,
        BotFinding.url,
        BotFinding.created_at_github,
    ).where(
        BotFinding.repo_id.in_(repo_ids),
        BotFinding.created_at_github >= start_utc,
        BotFinding.created_at_github < end_utc,
    )
    if source in ("bisect", "greptile"):
        find_stmt = find_stmt.where(BotFinding.source == source)
    if author_scope is not None:
        find_stmt = find_stmt.where(BotFinding.pr_author_login.in_(author_scope))
    if exclude_bots and bot_logins:
        find_stmt = find_stmt.where(BotFinding.pr_author_login.not_in(bot_logins))
    return [_LightFinding(*row) for row in session.execute(find_stmt).all()]


def get_analytics_overview(
    session: Session,
    filters: AnalyticsFilters,
    *,
    live_agy_quota: dict[str, Any] | None = None,
) -> dict[str, Any]:
    start_utc, end_utc, tz, gran = resolve_range(
        filters.start_time, filters.end_time, filters.time_zone, filters.granularity
    )
    duration = end_utc - start_utc
    prev_start = start_utc - duration
    prev_end = start_utc

    repo_map, author_scope = _resolve_scope(session, filters)
    repo_ids = set(repo_map.keys())
    bot_logins = set(session.scalars(select(GitHubUser.login).where(GitHubUser.is_bot.is_(True))).all())

    prs = _load_merged_prs_light(
        session,
        repo_ids=repo_ids,
        author_scope=author_scope,
        exclude_bots=filters.exclude_bots,
        start_utc=start_utc,
        end_utc=end_utc,
    )
    runs = _load_runs_light(
        session,
        repo_ids=repo_ids,
        author_scope=author_scope,
        exclude_bots=filters.exclude_bots,
        source=filters.source,
        start_utc=start_utc,
        end_utc=end_utc,
        bot_logins=bot_logins,
    )
    findings = _load_findings_light(
        session,
        repo_ids=repo_ids,
        author_scope=author_scope,
        exclude_bots=filters.exclude_bots,
        source=filters.source,
        start_utc=start_utc,
        end_utc=end_utc,
        bot_logins=bot_logins,
    )
    prev_prs = _load_merged_prs_light(
        session,
        repo_ids=repo_ids,
        author_scope=author_scope,
        exclude_bots=filters.exclude_bots,
        start_utc=prev_start,
        end_utc=prev_end,
    )
    prev_runs = _load_runs_light(
        session,
        repo_ids=repo_ids,
        author_scope=author_scope,
        exclude_bots=filters.exclude_bots,
        source=filters.source,
        start_utc=prev_start,
        end_utc=prev_end,
        bot_logins=bot_logins,
    )
    prev_findings = _load_findings_light(
        session,
        repo_ids=repo_ids,
        author_scope=author_scope,
        exclude_bots=filters.exclude_bots,
        source=filters.source,
        start_utc=prev_start,
        end_utc=prev_end,
        bot_logins=bot_logins,
    )

    finding_ids = [f.id for f in findings]
    reply_dispositions: dict[str, int] = defaultdict(int)
    if finding_ids:
        for fid_chunk in _chunked_seq(finding_ids, 80):
            for disp, cnt in session.execute(
                select(FindingReply.disposition, func.count(FindingReply.id))
                .where(
                    FindingReply.finding_id.in_(fid_chunk),
                    FindingReply.author_is_bot.is_(False),
                )
                .group_by(FindingReply.disposition)
            ).all():
                reply_dispositions[disp] += int(cnt or 0)

    reviewed_pr_keys = {(r.repo_id, r.pr_number) for r in runs}
    merged_reviewed = [p for p in prs if (p.repo_id, p.number) in reviewed_pr_keys]
    prev_reviewed_keys = {(r.repo_id, r.pr_number) for r in prev_runs}
    prev_merged_reviewed = [p for p in prev_prs if (p.repo_id, p.number) in prev_reviewed_keys]

    merge_hours = [p.merge_time_seconds / 3600.0 for p in prs if p.merge_time_seconds is not None]
    prev_merge_hours = [
        p.merge_time_seconds / 3600.0 for p in prev_prs if p.merge_time_seconds is not None
    ]
    avg_merge_h = round(statistics.mean(merge_hours), 2) if merge_hours else None
    median_merge_h = round(statistics.median(merge_hours), 2) if merge_hours else None
    prev_avg_merge_h = round(statistics.mean(prev_merge_hours), 2) if prev_merge_hours else None

    addressed = sum(1 for f in findings if f.status == "addressed")
    dismissed = sum(1 for f in findings if f.status == "dismissed")
    addressed_rate = round((addressed / len(findings)) * 100.0, 1) if findings else None
    prev_addressed = sum(1 for f in prev_findings if f.status == "addressed")
    prev_addressed_rate = (
        round((prev_addressed / len(prev_findings)) * 100.0, 1) if prev_findings else None
    )

    bisect_overview_runs = [r for r in runs if r.source == "bisect"]
    prev_bisect_runs = [r for r in prev_runs if r.source == "bisect"]
    has_any_cli = any(_is_light_run_cli(r) for r in (*bisect_overview_runs, *prev_bisect_runs))
    weekly_window_start = resolve_live_weekly_window_start(live_agy_quota)
    cli_cal = (
        resolve_cli_quota_calibration(session, live_quota=live_agy_quota)
        if has_any_cli
        else None
    )
    ov_cli_meta = {
        r.id: _extract_light_run_cli_usage(r, cli_cal, weekly_window_start=weekly_window_start)
        for r in bisect_overview_runs
    }
    prev_cli_meta = {
        r.id: _extract_light_run_cli_usage(r, cli_cal, weekly_window_start=weekly_window_start)
        for r in prev_bisect_runs
    }

    api_overview_runs = [r for r in bisect_overview_runs if not ov_cli_meta[r.id]["is_cli_plan"]]
    cli_overview_runs = [r for r in bisect_overview_runs if ov_cli_meta[r.id]["is_cli_plan"]]
    prev_api_runs = [r for r in prev_bisect_runs if not prev_cli_meta[r.id]["is_cli_plan"]]
    prev_cli_runs = [r for r in prev_bisect_runs if prev_cli_meta[r.id]["is_cli_plan"]]

    total_cost = round(sum(r.cost_usd for r in api_overview_runs), 4) if api_overview_runs else None
    prev_total_cost = round(sum(r.cost_usd for r in prev_api_runs), 4) if prev_api_runs else None
    cli_weekly_vals = [
        ov_cli_meta[r.id]["cli_weekly_usage_pct"]
        for r in cli_overview_runs
        if ov_cli_meta[r.id]["cli_weekly_usage_pct"] is not None
    ]
    cli_cur_week_runs = 0
    cli_cur_week_vals: list[float] = []
    cli_prior_weeks_runs = 0
    cli_prior_weeks_vals: list[float] = []
    for r in cli_overview_runs:
        w_val = ov_cli_meta[r.id]["cli_weekly_usage_pct"]
        if weekly_window_start is None or is_run_in_weekly_window(
            r.started_at, r.completed_at, weekly_window_start
        ):
            cli_cur_week_runs += 1
            if w_val is not None:
                cli_cur_week_vals.append(w_val)
        else:
            cli_prior_weeks_runs += 1
            if w_val is not None:
                cli_prior_weeks_vals.append(w_val)
    prev_cli_weekly_vals = [
        prev_cli_meta[r.id]["cli_weekly_usage_pct"]
        for r in prev_cli_runs
        if prev_cli_meta[r.id]["cli_weekly_usage_pct"] is not None
    ]
    cli_weekly_total = round(sum(cli_weekly_vals), 2) if cli_weekly_vals else None
    cli_cur_week_total = round(sum(cli_cur_week_vals), 2) if cli_cur_week_vals else None
    cli_prior_weeks_total = round(sum(cli_prior_weeks_vals), 2) if cli_prior_weeks_vals else None
    prev_cli_weekly_total = round(sum(prev_cli_weekly_vals), 2) if prev_cli_weekly_vals else None
    cli_pr_keys = {(r.repo_id, r.pr_number) for r in cli_overview_runs}
    api_pr_keys = {(r.repo_id, r.pr_number) for r in api_overview_runs}

    total_prompt = sum(r.prompt_tokens for r in bisect_overview_runs)
    total_cached = sum(r.cached_tokens for r in bisect_overview_runs)
    cache_hit_pct = round((total_cached / total_prompt) * 100.0, 1) if total_prompt > 0 else None
    bisect_cache_savings = sum(
        compute_cost_breakdown(r.model, _run_usage(r)).cache_savings_usd for r in api_overview_runs
    )
    overview_kb_rows = (
        session.execute(
            select(KbSnapshot.created_at, KbSnapshot.cost_usd).where(
                KbSnapshot.repo_id.in_(repo_ids),
                KbSnapshot.created_at >= start_utc,
                KbSnapshot.created_at < end_utc,
            )
        ).all()
        if repo_ids and filters.source != "greptile"
        else []
    )
    overview_kb_cost = round(sum(float(cost or 0.0) for _, cost in overview_kb_rows), 4)

    cost_series_map: dict[str, dict[str, Any]] = {}
    cost_by_pr: dict[tuple[int, int], dict[str, Any]] = {}
    for r in bisect_overview_runs:
        cli = ov_cli_meta[r.id]
        is_cli = cli["is_cli_plan"]
        w_pct = cli["cli_weekly_usage_pct"]
        bk = _bucket_key(r.started_at, tz, gran)
        crow = cost_series_map.setdefault(
            bk,
            {
                "bucket": bk,
                "review_cost_usd": 0.0,
                "kb_cost_usd": 0.0,
                "bisect_runs": 0,
                "api_runs": 0,
                "cli_runs": 0,
                "cli_weekly_usage_pct": 0.0,
                "_has_cli_pct": False,
            },
        )
        crow["bisect_runs"] += 1
        if is_cli:
            crow["cli_runs"] += 1
            if w_pct is not None:
                crow["cli_weekly_usage_pct"] += w_pct
                crow["_has_cli_pct"] = True
        else:
            crow["api_runs"] += 1
            crow["review_cost_usd"] += r.cost_usd
        pk = (r.repo_id, r.pr_number)
        entry = cost_by_pr.setdefault(
            pk,
            {
                "repo_id": r.repo_id,
                "repository": repo_map[r.repo_id].full_name,
                "pr_number": r.pr_number,
                "rounds": 0,
                "api_rounds": 0,
                "cli_rounds": 0,
                "cost_usd": 0.0,
                "cli_weekly_usage_pct": 0.0,
                "_has_cli_pct": False,
                "equivalent_api_usd": 0.0,
                "latest_run_id": r.id,
                "_latest_at": _as_utc(r.started_at),
            },
        )
        entry["rounds"] += 1
        entry["equivalent_api_usd"] += r.cost_usd
        if is_cli:
            entry["cli_rounds"] += 1
            if w_pct is not None:
                entry["cli_weekly_usage_pct"] += w_pct
                entry["_has_cli_pct"] = True
        else:
            entry["api_rounds"] += 1
            entry["cost_usd"] += r.cost_usd
        if _as_utc(r.started_at) >= entry["_latest_at"]:
            entry["_latest_at"] = _as_utc(r.started_at)
            entry["latest_run_id"] = r.id
    for snap_created_at, snap_cost in overview_kb_rows:
        bk = _bucket_key(snap_created_at, tz, gran)
        crow = cost_series_map.setdefault(
            bk,
            {
                "bucket": bk,
                "review_cost_usd": 0.0,
                "kb_cost_usd": 0.0,
                "bisect_runs": 0,
                "api_runs": 0,
                "cli_runs": 0,
                "cli_weekly_usage_pct": 0.0,
                "_has_cli_pct": False,
            },
        )
        crow["kb_cost_usd"] += float(snap_cost or 0.0)

    # Time series buckets
    reviews_series: dict[str, dict[str, Any]] = {}
    pr_keys_by_bucket: dict[str, set[tuple[int, int]]] = defaultdict(set)
    findings_per_pr_bucket: dict[str, dict[tuple[int, int], int]] = defaultdict(
        lambda: defaultdict(int)
    )
    for r in runs:
        bk = _bucket_key(r.started_at, tz, gran)
        row = reviews_series.setdefault(bk, {"bucket": bk, "total_reviews": 0, "prs_reviewed": 0})
        row["total_reviews"] += 1
        pr_keys_by_bucket[bk].add((r.repo_id, r.pr_number))
    for f in findings:
        bk = _bucket_key(f.created_at_github, tz, gran)
        findings_per_pr_bucket[bk][(f.repo_id, f.pr_number)] += 1
    for bk, row in reviews_series.items():
        pr_cnt = len(pr_keys_by_bucket[bk])
        row["prs_reviewed"] = pr_cnt
        row["avg_reviews_per_pr"] = round(row["total_reviews"] / pr_cnt, 2) if pr_cnt else 0.0
        counts = [findings_per_pr_bucket[bk].get(k, 0) for k in pr_keys_by_bucket[bk]]
        row["median_comments_per_pr"] = round(statistics.median(counts), 2) if counts else 0.0
        row["mean_comments_per_pr"] = round(statistics.mean(counts), 2) if counts else 0.0

    bugs_series: dict[str, dict[str, Any]] = {}
    addressed_series: dict[str, dict[str, int]] = defaultdict(lambda: {"total": 0, "addressed": 0, "dismissed": 0})
    ratings_series: dict[str, dict[str, int]] = defaultdict(lambda: {"upvotes": 0, "downvotes": 0})
    for f in findings:
        bk = _bucket_key(f.created_at_github, tz, gran)
        b_row = bugs_series.setdefault(bk, {"bucket": bk, "P0": 0, "P1": 0, "P2": 0, "security": 0, "total": 0})
        b_row[f.severity if f.severity in ("P0", "P1", "P2") else "P2"] += 1
        if f.is_security:
            b_row["security"] += 1
        b_row["total"] += 1
        addressed_series[bk]["total"] += 1
        if f.status == "addressed":
            addressed_series[bk]["addressed"] += 1
        elif f.status == "dismissed":
            addressed_series[bk]["dismissed"] += 1
        ratings_series[bk]["upvotes"] += f.upvotes
        ratings_series[bk]["downvotes"] += f.downvotes

    merge_buckets: dict[str, list[float]] = defaultdict(list)
    contrib_buckets: dict[str, dict[str, int]] = defaultdict(lambda: defaultdict(int))
    contrib_repos: dict[str, dict[str, int]] = defaultdict(lambda: defaultdict(int))
    repo_merge_hours: dict[str, list[float]] = defaultdict(list)
    for p in prs:
        assert p.merged_at is not None
        bk = _bucket_key(p.merged_at, tz, gran)
        rname = repo_map[p.repo_id].full_name
        if p.merge_time_seconds is not None:
            hrs = p.merge_time_seconds / 3600.0
            merge_buckets[bk].append(hrs)
            repo_merge_hours[rname].append(hrs)
        contrib_buckets[bk][p.author_login] += 1
        contrib_repos[p.author_login][rname] += 1

    # Leaderboards
    reviews_by_repo: dict[str, int] = defaultdict(int)
    for r in runs:
        reviews_by_repo[repo_map[r.repo_id].full_name] += 1

    bugs_by_repo: dict[str, int] = defaultdict(int)
    addr_by_repo: dict[str, dict[str, int]] = defaultdict(lambda: {"total": 0, "addressed": 0})
    comments_by_pr: dict[tuple[str, int], int] = defaultdict(int)
    for f in findings:
        rname = repo_map[f.repo_id].full_name
        bugs_by_repo[rname] += 1
        addr_by_repo[rname]["total"] += 1
        if f.status == "addressed":
            addr_by_repo[rname]["addressed"] += 1
        comments_by_pr[(rname, f.pr_number)] += 1

    top_upvoted = sorted(
        (f for f in findings if f.upvotes > 0), key=lambda f: (-f.upvotes, f.created_at_github)
    )[:10]
    top_cost_entries = sorted(
        cost_by_pr.values(),
        key=lambda x: (-x["equivalent_api_usd"], -x["cost_usd"], -x["rounds"]),
    )[:15]
    top_cli_entries = sorted(
        (x for x in cost_by_pr.values() if x["cli_rounds"] > 0),
        key=lambda x: (-x["cli_weekly_usage_pct"], -x["equivalent_api_usd"], -x["cli_rounds"]),
    )[:15]
    top_api_entries = sorted(
        (x for x in cost_by_pr.values() if x["api_rounds"] > 0),
        key=lambda x: (-x["cost_usd"], -x["api_rounds"]),
    )[:15]
    _, cost_pr_meta = _load_pr_meta(
        session,
        repo_pr_pairs={
            (e["repo_id"], e["pr_number"])
            for e in (*top_cost_entries, *top_cli_entries, *top_api_entries)
        },
    )

    def _serialize_overview_pr(e: dict[str, Any]) -> dict[str, Any]:
        return {
            "repository": e["repository"],
            "pr_number": e["pr_number"],
            "pr_title": cost_pr_meta.get((e["repo_id"], e["pr_number"]), ("", ""))[0],
            "pr_url": github_pr_url(
                e["repository"],
                e["pr_number"],
                cost_pr_meta.get((e["repo_id"], e["pr_number"]), ("", ""))[1],
            ),
            "rounds": e["rounds"],
            "api_rounds": e["api_rounds"],
            "cli_rounds": e["cli_rounds"],
            "is_cli_only": e["cli_rounds"] > 0 and e["api_rounds"] == 0,
            "cost_usd": round(e["cost_usd"], 4),
            "cli_weekly_usage_pct": round(e["cli_weekly_usage_pct"], 2)
            if e["_has_cli_pct"]
            else None,
            "equivalent_api_usd": round(e["equivalent_api_usd"], 4),
            "latest_run_id": e["latest_run_id"],
        }

    return {
        "range": {
            "start_time": start_utc.isoformat(),
            "end_time": end_utc.isoformat(),
            "time_zone": filters.time_zone,
            "granularity": gran,
        },
        "summary": {
            "merged_prs_all": len(prs),
            "merged_prs_all_delta_pct": _pct_delta(len(prs), len(prev_prs)),
            "merged_prs_reviewed": len(merged_reviewed),
            "merged_prs_reviewed_delta_pct": _pct_delta(len(merged_reviewed), len(prev_merged_reviewed)),
            "prs_reviewed": len(reviewed_pr_keys),
            "prs_reviewed_delta_pct": _pct_delta(len(reviewed_pr_keys), len(prev_reviewed_keys)),
            "total_reviews": len(runs),
            "total_reviews_delta_pct": _pct_delta(len(runs), len(prev_runs)),
            "avg_merge_time_hours": avg_merge_h,
            "median_merge_time_hours": median_merge_h,
            "avg_merge_time_delta_pct": _pct_delta(avg_merge_h, prev_avg_merge_h),
            "bugs_caught": len(findings),
            "bugs_caught_repos": len({f.repo_id for f in findings}),
            "bugs_caught_delta_pct": _pct_delta(len(findings), len(prev_findings)),
            "addressed_rate_pct": addressed_rate,
            "addressed_rate_delta_pct": _pct_delta(addressed_rate, prev_addressed_rate),
            "dismissed_count": dismissed,
            "bisect_runs": len(bisect_overview_runs),
            "api_runs": len(api_overview_runs),
            "cli_runs": len(cli_overview_runs),
            "total_cost_usd": total_cost,
            "prior_cost_usd": prev_total_cost,
            "total_cost_delta_pct": _pct_delta(total_cost, prev_total_cost),
            "cli_weekly_usage_pct": cli_weekly_total,
            "cli_current_week_runs": cli_cur_week_runs,
            "cli_current_week_usage_pct": cli_cur_week_total,
            "cli_prior_weeks_runs": cli_prior_weeks_runs,
            "cli_prior_weeks_usage_pct": cli_prior_weeks_total,
            "prior_cli_weekly_usage_pct": prev_cli_weekly_total,
            "cli_weekly_usage_delta_pct": _pct_delta(cli_weekly_total, prev_cli_weekly_total),
            "avg_cli_weekly_pct_per_run": (
                round(cli_weekly_total / len(cli_weekly_vals), 2)
                if cli_weekly_total is not None and cli_weekly_vals
                else None
            ),
            "cli_weekly_pct_per_pr": (
                round(cli_weekly_total / len(cli_pr_keys), 2)
                if cli_weekly_total is not None and cli_pr_keys
                else None
            ),
            "cli_equivalent_api_usd": (
                round(sum(r.cost_usd for r in cli_overview_runs), 4) if cli_overview_runs else 0.0
            ),
            "kb_cost_usd": overview_kb_cost,
            "avg_cost_per_run_usd": (
                round(total_cost / len(api_overview_runs), 4)
                if total_cost is not None and api_overview_runs
                else None
            ),
            "cost_per_pr_usd": (
                round(total_cost / len(api_pr_keys), 4)
                if total_cost is not None and api_pr_keys
                else None
            ),
            "cache_hit_pct": cache_hit_pct,
            "cache_savings_usd": round(bisect_cache_savings, 4) if api_overview_runs else None,
            "budget_exhausted_runs": sum(1 for r in bisect_overview_runs if r.budget_exhausted),
        },
        "series": {
            "reviews": [reviews_series[k] for k in sorted(reviews_series)],
            "bugs": [bugs_series[k] for k in sorted(bugs_series)],
            "merge_time": [
                {
                    "bucket": bk,
                    "mean_hours": round(statistics.mean(vals), 2),
                    "median_hours": round(statistics.median(vals), 2),
                    "p90_hours": round(sorted(vals)[min(len(vals) - 1, int(len(vals) * 0.9))], 2),
                }
                for bk, vals in sorted(merge_buckets.items())
            ],
            "contributors": [
                {"bucket": bk, "by_author": dict(counts)}
                for bk, counts in sorted(contrib_buckets.items())
            ],
            "addressed_rate": [
                {
                    "bucket": bk,
                    "total": vals["total"],
                    "addressed": vals["addressed"],
                    "dismissed": vals["dismissed"],
                    "rate_pct": round((vals["addressed"] / vals["total"]) * 100.0, 1)
                    if vals["total"]
                    else 0.0,
                }
                for bk, vals in sorted(addressed_series.items())
            ],
            "ratings": [
                {"bucket": bk, **vals} for bk, vals in sorted(ratings_series.items())
            ],
            "cost": [
                {
                    "bucket": bk,
                    "review_cost_usd": round(v["review_cost_usd"], 4),
                    "kb_cost_usd": round(v["kb_cost_usd"], 4),
                    "total_cost_usd": round(v["review_cost_usd"] + v["kb_cost_usd"], 4),
                    "bisect_runs": v["bisect_runs"],
                    "api_runs": v["api_runs"],
                    "cli_runs": v["cli_runs"],
                    "cli_weekly_usage_pct": round(v["cli_weekly_usage_pct"], 2)
                    if v["_has_cli_pct"]
                    else 0.0,
                    "avg_cost_per_run_usd": (
                        round(v["review_cost_usd"] / v["api_runs"], 4)
                        if v["api_runs"] > 0
                        else None
                    ),
                }
                for bk, v in sorted(cost_series_map.items())
            ],
        },
        "leaderboards": {
            "top_repos_by_reviews": [
                {"repository": repo, "reviews": cnt}
                for repo, cnt in sorted(reviews_by_repo.items(), key=lambda x: -x[1])[:15]
            ],
            "prs_with_most_comments": [
                {
                    "repository": repo,
                    "pr_number": num,
                    "pr_url": github_pr_url(repo, num),
                    "comments": cnt,
                }
                for (repo, num), cnt in sorted(comments_by_pr.items(), key=lambda x: -x[1])[:15]
            ],
            "top_prs_by_cost": [_serialize_overview_pr(e) for e in top_cost_entries],
            "top_prs_by_cli_quota": [_serialize_overview_pr(e) for e in top_cli_entries],
            "top_prs_by_api_cost": [_serialize_overview_pr(e) for e in top_api_entries],
            "top_repos_by_bugs": [
                {"repository": repo, "bugs": cnt}
                for repo, cnt in sorted(bugs_by_repo.items(), key=lambda x: -x[1])[:15]
            ],
            "top_repos_by_merge_time": [
                {
                    "repository": repo,
                    "mean_hours": round(statistics.mean(vals), 2),
                    "median_hours": round(statistics.median(vals), 2),
                    "merged_prs": len(vals),
                }
                for repo, vals in sorted(
                    repo_merge_hours.items(), key=lambda x: -statistics.mean(x[1])
                )[:15]
            ],
            "top_contributors": [
                {
                    "login": login,
                    "merged_prs": sum(rc.values()),
                    "repositories": [
                        {"repository": r, "merged_prs": c}
                        for r, c in sorted(rc.items(), key=lambda x: -x[1])
                    ],
                }
                for login, rc in sorted(
                    contrib_repos.items(), key=lambda x: -sum(x[1].values())
                )[:25]
            ],
            "top_repos_by_addressed_rate": [
                {
                    "repository": repo,
                    "addressed": vals["addressed"],
                    "total": vals["total"],
                    "rate_pct": round((vals["addressed"] / vals["total"]) * 100.0, 1),
                }
                for repo, vals in sorted(
                    addr_by_repo.items(),
                    key=lambda x: (-(x[1]["addressed"] / x[1]["total"]), -x[1]["total"]),
                )[:15]
            ],
            "most_upvoted_comments": [
                {
                    "id": f.id,
                    "repository": repo_map[f.repo_id].full_name,
                    "pr_number": f.pr_number,
                    "pr_url": github_pr_url(repo_map[f.repo_id].full_name, f.pr_number),
                    "title": f.title,
                    "severity": f.severity,
                    "upvotes": f.upvotes,
                    "url": f.url,
                }
                for f in top_upvoted
            ],
        },
        "feedback": {
            "total_upvotes": sum(f.upvotes for f in findings),
            "total_downvotes": sum(f.downvotes for f in findings),
            "reply_dispositions": dict(reply_dispositions),
        },
    }


def list_analytics_findings(
    session: Session,
    filters: AnalyticsFilters,
    *,
    severities: list[str] | None = None,
    security_only: bool = False,
    statuses: list[str] | None = None,
    pr_state: str = "all",
    sort: str = "newest",
    search: str | None = None,
    limit: int = 25,
    offset: int = 0,
) -> dict[str, Any]:
    start_utc, end_utc, _, _ = resolve_range(
        filters.start_time, filters.end_time, filters.time_zone, filters.granularity
    )
    repo_map, author_scope = _resolve_scope(session, filters)
    repo_ids = set(repo_map.keys())
    if not repo_ids or (author_scope is not None and not author_scope):
        return {
            "total": 0,
            "severity_counts": {"P0": 0, "P1": 0, "P2": 0},
            "security_count": 0,
            "pr_state_counts": {"all": 0, "open": 0, "closed": 0},
            "limit": limit,
            "offset": offset,
            "has_more": False,
            "items": [],
        }

    bot_logins = (
        set(session.scalars(select(GitHubUser.login).where(GitHubUser.is_bot.is_(True))).all())
        if filters.exclude_bots
        else set()
    )

    conditions: list[Any] = [
        BotFinding.repo_id.in_(repo_ids),
        BotFinding.created_at_github >= start_utc,
        BotFinding.created_at_github < end_utc,
    ]
    if filters.source in ("bisect", "greptile"):
        conditions.append(BotFinding.source == filters.source)
    if author_scope is not None:
        conditions.append(BotFinding.pr_author_login.in_(author_scope))
    if filters.exclude_bots and bot_logins:
        conditions.append(BotFinding.pr_author_login.not_in(bot_logins))
    if severities:
        sev_set = {s.upper() for s in severities}
        conditions.append(func.upper(BotFinding.severity).in_(sev_set))
    if security_only:
        conditions.append(BotFinding.is_security.is_(True))
    if statuses:
        st_set = {s.lower() for s in statuses}
        conditions.append(func.lower(BotFinding.status).in_(st_set))

    norm_pr_state = (pr_state or "all").strip().lower()
    if norm_pr_state not in ("all", "open", "closed"):
        norm_pr_state = "all"
    norm_sort = (sort or "newest").strip().lower()
    if norm_sort not in ("newest", "oldest", "severity"):
        norm_sort = "newest"

    sev_rank_expr = case(
        (func.upper(BotFinding.severity) == "P0", 0),
        (func.upper(BotFinding.severity) == "P1", 1),
        else_=2,
    )
    if norm_sort == "oldest":
        order_clauses: tuple[Any, ...] = (BotFinding.created_at_github.asc(), BotFinding.id.asc())
    elif norm_sort == "severity":
        order_clauses = (
            sev_rank_expr.asc(),
            BotFinding.is_security.desc(),
            BotFinding.created_at_github.desc(),
            BotFinding.id.desc(),
        )
    else:
        order_clauses = (BotFinding.created_at_github.desc(), BotFinding.id.desc())

    sev_counts = {"P0": 0, "P1": 0, "P2": 0}
    sec_count = 0
    total = 0
    pr_state_counts = {"all": 0, "open": 0, "closed": 0}

    pr_join_cond = (PullRequest.repo_id == BotFinding.repo_id) & (
        PullRequest.number == BotFinding.pr_number
    )

    if search and search.strip():
        q = search.strip().lower()
        rows = list(
            session.execute(
                select(BotFinding, PullRequest)
                .outerjoin(PullRequest, pr_join_cond)
                .where(*conditions)
                .order_by(*order_clauses)
            ).all()
        )
        matched_rows: list[tuple[BotFinding, PullRequest | None]] = []
        for f, pr_row in rows:
            pr_title = (pr_row.title if pr_row is not None else "") or ""
            if (
                q in f.title.lower()
                or q in f.body.lower()
                or q in f.path.lower()
                or q in f.pr_author_login.lower()
                or q in repo_map[f.repo_id].full_name.lower()
                or q in pr_title.lower()
                or q in (f.status_reason or "").lower()
                or q in (f.resolution_note or "").lower()
                or q == f"#{f.pr_number}"
                or q == f.severity.lower()
                or (q in ("security", "security issue", "security issues") and f.is_security)
            ):
                matched_rows.append((f, pr_row))
                pr_state_counts["all"] += 1
                if pr_row is not None:
                    if pr_row.state == "OPEN":
                        pr_state_counts["open"] += 1
                    elif pr_row.state in ("MERGED", "CLOSED"):
                        pr_state_counts["closed"] += 1

        if norm_pr_state == "open":
            filtered_rows = [(f, pr) for f, pr in matched_rows if pr is not None and pr.state == "OPEN"]
        elif norm_pr_state == "closed":
            filtered_rows = [
                (f, pr) for f, pr in matched_rows if pr is not None and pr.state in ("MERGED", "CLOSED")
            ]
        else:
            filtered_rows = matched_rows

        for f, _ in filtered_rows:
            if f.severity in sev_counts:
                sev_counts[f.severity] += 1
            if f.is_security:
                sec_count += 1
        total = len(filtered_rows)
        page_rows = filtered_rows[offset : offset + limit]
    else:
        for st_val, cnt in session.execute(
            select(PullRequest.state, func.count(BotFinding.id))
            .select_from(BotFinding)
            .outerjoin(PullRequest, pr_join_cond)
            .where(*conditions)
            .group_by(PullRequest.state)
        ).all():
            c = int(cnt or 0)
            pr_state_counts["all"] += c
            if st_val == "OPEN":
                pr_state_counts["open"] += c
            elif st_val in ("MERGED", "CLOSED"):
                pr_state_counts["closed"] += c

        state_conds = list(conditions)
        if norm_pr_state == "open":
            state_conds.append(PullRequest.state == "OPEN")
        elif norm_pr_state == "closed":
            state_conds.append(PullRequest.state.in_(("MERGED", "CLOSED")))

        for sev, is_sec, cnt in session.execute(
            select(BotFinding.severity, BotFinding.is_security, func.count(BotFinding.id))
            .select_from(BotFinding)
            .outerjoin(PullRequest, pr_join_cond)
            .where(*state_conds)
            .group_by(BotFinding.severity, BotFinding.is_security)
        ).all():
            c = int(cnt or 0)
            total += c
            if sev in sev_counts:
                sev_counts[sev] += c
            if is_sec:
                sec_count += c

        page_rows = list(
            session.execute(
                select(BotFinding, PullRequest)
                .outerjoin(PullRequest, pr_join_cond)
                .where(*state_conds)
                .order_by(*order_clauses)
                .offset(offset)
                .limit(limit)
            ).all()
        )

    # Load the latest BotReviewRun per (repo_id, pr_number) for open PRs on this page
    # so older-round findings and legacy run_id=None findings show the PR's current merge status.
    open_pr_pairs = {
        (pr_row.repo_id, pr_row.number)
        for _, pr_row in page_rows
        if pr_row is not None and pr_row.state == "OPEN"
    }
    latest_run_by_pair: dict[tuple[int, int], tuple[str | None, str | None]] = {}
    if open_pr_pairs:
        open_rids = {rid for rid, _ in open_pr_pairs}
        open_nums = {num for _, num in open_pr_pairs}
        rn_col = (
            func.row_number()
            .over(
                partition_by=(BotReviewRun.repo_id, BotReviewRun.pr_number),
                order_by=(BotReviewRun.started_at.desc(), BotReviewRun.id.desc()),
            )
            .label("rn")
        )
        latest_stmt = select(
            BotReviewRun.repo_id.label("repo_id"),
            BotReviewRun.pr_number.label("pr_number"),
            BotReviewRun.head_sha.label("head_sha"),
            BotReviewRun.status.label("status"),
            rn_col,
        ).where(
            BotReviewRun.repo_id.in_(open_rids),
            BotReviewRun.pr_number.in_(open_nums),
        )
        if filters.source != "all":
            latest_stmt = latest_stmt.where(BotReviewRun.source == filters.source)
        latest_subq = latest_stmt.subquery()
        for rid, pnum, hsha, rst in session.execute(
            select(
                latest_subq.c.repo_id,
                latest_subq.c.pr_number,
                latest_subq.c.head_sha,
                latest_subq.c.status,
            ).where(latest_subq.c.rn == 1)
        ).all():
            pair = (int(rid), int(pnum))
            if pair in open_pr_pairs:
                latest_run_by_pair[pair] = (hsha, rst)

    items_out: list[dict[str, Any]] = []
    for f, pr_row in page_rows:
        pr_merge_status: dict[str, Any] | None = None
        if pr_row is not None:
            latest_meta = latest_run_by_pair.get((pr_row.repo_id, pr_row.number))
            run_sha = latest_meta[0] if latest_meta is not None else None
            run_st = latest_meta[1] if latest_meta is not None else None
            pr_merge_status = compute_pr_merge_status(
                pr_state=pr_row.state,
                is_draft=bool(pr_row.is_draft),
                pr_head_sha=pr_row.head_sha,
                mergeable=pr_row.mergeable,
                merge_state_status=pr_row.merge_state_status,
                review_decision=pr_row.review_decision,
                checks_state=pr_row.checks_state,
                checks_blocking_count=int(pr_row.checks_blocking_count or 0),
                checks_pending_count=int(pr_row.checks_pending_count or 0),
                github_context_synced_at=pr_row.github_context_synced_at,
                latest_run_head_sha=run_sha,
                has_latest_run=latest_meta is not None,
                has_active_job=False,
                latest_run_status=run_st,
            )
        items_out.append(
            {
                "id": f.id,
                "run_id": f.run_id,
                "source": f.source,
                "repository": repo_map[f.repo_id].full_name,
                "pr_number": f.pr_number,
                "pr_url": github_pr_url(repo_map[f.repo_id].full_name, f.pr_number),
                "pr_title": (pr_row.title if pr_row is not None else "") or "",
                "pr_author": f.pr_author_login,
                "pr_state": pr_row.state if pr_row is not None else None,
                "pr_is_draft": bool(pr_row.is_draft) if pr_row is not None else False,
                "pr_checks_blocking_count": (
                    int(pr_row.checks_blocking_count or 0) if pr_row is not None else 0
                ),
                "pr_merge_status": pr_merge_status,
                "path": f.path,
                "start_line": f.start_line,
                "end_line": f.end_line,
                "severity": f.severity,
                "is_security": f.is_security,
                "title": f.title,
                "body": f.body,
                "verification_note": f.verification_note,
                "kb_doc_path": f.kb_doc_path,
                "status": f.status,
                "status_reason": f.status_reason,
                "resolved_by_pr_number": f.resolved_by_pr_number,
                "resolved_by_pr_url": (
                    github_pr_url(repo_map[f.repo_id].full_name, f.resolved_by_pr_number)
                    if f.resolved_by_pr_number is not None
                    else None
                ),
                "resolved_by_commit_sha": f.resolved_by_commit_sha,
                "resolved_by_commit_url": github_commit_url(
                    repo_map[f.repo_id].full_name, f.resolved_by_commit_sha
                ),
                "resolution_note": f.resolution_note,
                "upvotes": f.upvotes,
                "downvotes": f.downvotes,
                "url": f.url,
                "created_at": _as_utc(f.created_at_github).isoformat(),
            }
        )

    return {
        "total": total,
        "severity_counts": sev_counts,
        "security_count": sec_count,
        "pr_state_counts": pr_state_counts,
        "limit": limit,
        "offset": offset,
        "has_more": offset + len(items_out) < total,
        "items": items_out,
    }


def list_user_analytics(
    session: Session,
    filters: AnalyticsFilters,
    *,
    org_role: str | None = None,
    mcp_status: str | None = None,
    admin_teams: frozenset[str] | None = None,
    live_agy_quota: dict[str, Any] | None = None,
) -> list[dict[str, Any]]:
    """Aggregate shipping, peer-review, bot-review, MCP adoption, and token/cost metrics for users."""
    start_utc, end_utc, _, _ = resolve_range(
        filters.start_time, filters.end_time, filters.time_zone, filters.granularity
    )
    repo_map, author_scope = _resolve_scope(session, filters)
    repo_ids = set(repo_map.keys())
    if not repo_ids or (author_scope is not None and not author_scope):
        return []

    users_by_login = {u.login: u for u in session.scalars(select(GitHubUser)).all()}
    now_utc = datetime.now(UTC)
    mcp_by_login: dict[str, tuple[datetime | None, str | None]] = {}
    for tok_login, tok_seen, tok_transport in session.execute(
        select(McpToken.user_login, McpToken.last_seen_at, McpToken.last_transport).where(
            McpToken.revoked_at.is_(None),
            McpToken.expires_at > now_utc,
        )
    ).all():
        key = str(tok_login).lower()
        seen_utc = _as_utc(tok_seen) if tok_seen is not None else None
        prev = mcp_by_login.get(key)
        if prev is None:
            mcp_by_login[key] = (seen_utc, tok_transport if seen_utc is not None else None)
        elif seen_utc is not None and (prev[0] is None or seen_utc > prev[0]):
            mcp_by_login[key] = (seen_utc, tok_transport)

    prereview_counts: dict[str, int] = {
        str(rev_login).lower(): int(cnt)
        for rev_login, cnt in session.execute(
            select(func.lower(LocalPrereview.reviewer_login), func.count(LocalPrereview.id))
            .where(
                LocalPrereview.repo_id.in_(repo_ids),
                LocalPrereview.created_at >= start_utc,
                LocalPrereview.created_at < end_utc,
            )
            .group_by(func.lower(LocalPrereview.reviewer_login))
        ).all()
        if rev_login
    }

    team_admin_logins: set[str] = set()
    if admin_teams:
        team_admin_logins = {
            str(lg).lower()
            for lg in session.scalars(
                select(GitHubUser.login)
                .join(TeamMembership, TeamMembership.user_id == GitHubUser.id)
                .join(GitHubTeam, GitHubTeam.id == TeamMembership.team_id)
                .where(func.lower(GitHubTeam.slug).in_(admin_teams))
            ).all()
        }

    opened_pr_counts = session.execute(
        select(PullRequest.author_login, func.count(PullRequest.id))
        .where(
            PullRequest.repo_id.in_(repo_ids),
            PullRequest.created_at_github >= start_utc,
            PullRequest.created_at_github < end_utc,
        )
        .group_by(PullRequest.author_login)
    ).all()
    merged_pr_rows = session.execute(
        select(
            PullRequest.repo_id,
            PullRequest.author_login,
            PullRequest.is_revert_or_hotfix,
            PullRequest.additions,
            PullRequest.deletions,
            PullRequest.merge_time_seconds,
        ).where(
            PullRequest.repo_id.in_(repo_ids),
            PullRequest.merged_at.is_not(None),
            PullRequest.merged_at >= start_utc,
            PullRequest.merged_at < end_utc,
        )
    ).all()
    human_review_counts = session.execute(
        select(HumanReview.author_login, HumanReview.state, func.count(HumanReview.id))
        .where(
            HumanReview.repo_id.in_(repo_ids),
            HumanReview.submitted_at >= start_utc,
            HumanReview.submitted_at < end_utc,
        )
        .group_by(HumanReview.author_login, HumanReview.state)
    ).all()
    human_comment_counts = session.execute(
        select(HumanReviewComment.author_login, func.count(HumanReviewComment.id))
        .where(
            HumanReviewComment.repo_id.in_(repo_ids),
            HumanReviewComment.created_at_github >= start_utc,
            HumanReviewComment.created_at_github < end_utc,
        )
        .group_by(HumanReviewComment.author_login)
    ).all()
    bot_runs = _load_runs_light(
        session,
        repo_ids=repo_ids,
        author_scope=None,
        exclude_bots=False,
        source=filters.source,
        start_utc=start_utc,
        end_utc=end_utc,
        bot_logins=set(),
    )
    find_stmt = select(
        BotFinding.pr_author_login,
        BotFinding.severity,
        BotFinding.status,
        func.count(BotFinding.id),
    ).where(
        BotFinding.repo_id.in_(repo_ids),
        BotFinding.created_at_github >= start_utc,
        BotFinding.created_at_github < end_utc,
    )
    if filters.source in ("bisect", "greptile"):
        find_stmt = find_stmt.where(BotFinding.source == filters.source)
    bot_finding_counts = session.execute(
        find_stmt.group_by(BotFinding.pr_author_login, BotFinding.severity, BotFinding.status)
    ).all()
    user_has_cli = any(_is_light_run_cli(r) for r in bot_runs)
    user_weekly_window_start = resolve_live_weekly_window_start(live_agy_quota)
    user_cli_cal = (
        resolve_cli_quota_calibration(session, live_quota=live_agy_quota)
        if user_has_cli
        else None
    )

    stats: dict[str, dict[str, Any]] = {}

    def _entry(login: str) -> dict[str, Any]:
        if login not in stats:
            u = users_by_login.get(login)
            login_lower = login.lower()
            is_member = u.is_org_member if u else False
            resolved_org_role = (u.org_role or "member") if (u and u.is_org_member) else None
            tok_info = mcp_by_login.get(login_lower)
            last_seen_utc = tok_info[0] if tok_info is not None else None
            stats[login] = {
                "login": login,
                "name": u.name if u else None,
                "avatar_url": u.avatar_url if u else None,
                "is_bot": u.is_bot if u else login_lower.endswith("[bot]"),
                "is_org_member": is_member,
                "org_role": resolved_org_role,
                "is_bisect_admin": bool(
                    is_member and (resolved_org_role == "admin" or login_lower in team_admin_logins)
                ),
                "mcp_has_active_token": tok_info is not None,
                "mcp_connected": last_seen_utc is not None,
                "mcp_last_seen_at": last_seen_utc.isoformat() if last_seen_utc is not None else None,
                "mcp_last_transport": tok_info[1] if tok_info is not None else None,
                "local_prereviews": prereview_counts.get(login_lower, 0),
                "prs_opened": 0,
                "prs_merged": 0,
                "revert_or_hotfix_prs": 0,
                "additions": 0,
                "deletions": 0,
                "_pr_sizes": [],
                "_merge_hours": [],
                "_repos": defaultdict(int),
                "human_reviews_given": 0,
                "human_approvals_given": 0,
                "human_changes_requested": 0,
                "human_review_comments": 0,
                "bot_reviews_triggered": 0,
                "bot_runs_on_authored_prs": 0,
                "_rounds_to_5": {},
                "first_pass_5_count": 0,
                "findings_received": 0,
                "findings_p0": 0,
                "findings_p1": 0,
                "findings_p2": 0,
                "findings_addressed": 0,
                "findings_dismissed": 0,
                "prompt_tokens": 0,
                "uncached_prompt_tokens": 0,
                "cached_tokens": 0,
                "output_tokens": 0,
                "thinking_tokens": 0,
                "bisect_runs_attributed": 0,
                "api_runs_attributed": 0,
                "cli_runs_attributed": 0,
                "cost_usd": 0.0,
                "cli_weekly_usage_pct": 0.0,
                "cli_5h_usage_pct": 0.0,
                "cli_equivalent_api_usd": 0.0,
                "cli_uncached_equiv_usd": 0.0,
                "cli_cached_equiv_usd": 0.0,
                "cli_output_equiv_usd": 0.0,
                "cli_thinking_equiv_usd": 0.0,
                "cli_cache_savings_equiv_usd": 0.0,
                "uncached_input_cost_usd": 0.0,
                "cached_input_cost_usd": 0.0,
                "output_cost_usd": 0.0,
                "thinking_cost_usd": 0.0,
                "cache_savings_usd": 0.0,
                "_has_bisect_cost": False,
                "_has_cli_pct": False,
                "_has_cli_5h_pct": False,
            }
        return stats[login]

    for author_login, cnt in opened_pr_counts:
        _entry(author_login)["prs_opened"] += int(cnt or 0)
    for pr_repo_id, author_login, is_rev, additions, deletions, merge_secs in merged_pr_rows:
        e = _entry(author_login)
        e["prs_merged"] += 1
        if is_rev:
            e["revert_or_hotfix_prs"] += 1
        e["additions"] += additions
        e["deletions"] += deletions
        e["_pr_sizes"].append(additions + deletions)
        if merge_secs is not None:
            e["_merge_hours"].append(merge_secs / 3600.0)
        e["_repos"][repo_map[pr_repo_id].full_name] += 1

    for hr_author, hr_state, cnt in human_review_counts:
        c = int(cnt or 0)
        e = _entry(hr_author)
        e["human_reviews_given"] += c
        if hr_state == "APPROVED":
            e["human_approvals_given"] += c
        elif hr_state == "CHANGES_REQUESTED":
            e["human_changes_requested"] += c
    for hc_author, cnt in human_comment_counts:
        _entry(hc_author)["human_review_comments"] += int(cnt or 0)

    for r in bot_runs:
        if r.pr_author_login:
            ea = _entry(r.pr_author_login)
            ea["bot_runs_on_authored_prs"] += 1
            if r.confidence_score == 5:
                key = (r.repo_id, r.pr_number)
                prev = ea["_rounds_to_5"].get(key)
                if prev is None or r.round_number < prev:
                    ea["_rounds_to_5"][key] = r.round_number
        spender = r.triggered_by or r.pr_author_login
        if spender:
            es = _entry(spender)
            if r.triggered_by:
                es["bot_reviews_triggered"] += 1
            es["prompt_tokens"] += r.prompt_tokens
            es["cached_tokens"] += r.cached_tokens
            es["output_tokens"] += r.output_tokens
            es["thinking_tokens"] += r.thinking_tokens
            if r.source == "bisect":
                usage = _run_usage(r)
                bd = compute_cost_breakdown(r.model, usage)
                cli = _extract_light_run_cli_usage(
                    r, user_cli_cal, weekly_window_start=user_weekly_window_start
                )
                es["bisect_runs_attributed"] += 1
                es["uncached_prompt_tokens"] += usage.uncached_prompt_tokens
                if cli["is_cli_plan"]:
                    es["cli_runs_attributed"] += 1
                    es["cli_equivalent_api_usd"] += r.cost_usd
                    es["cli_uncached_equiv_usd"] += bd.uncached_input_usd
                    es["cli_cached_equiv_usd"] += bd.cached_input_usd
                    es["cli_output_equiv_usd"] += bd.output_usd
                    es["cli_thinking_equiv_usd"] += bd.thinking_usd
                    es["cli_cache_savings_equiv_usd"] += bd.cache_savings_usd
                    if cli["cli_weekly_usage_pct"] is not None:
                        es["cli_weekly_usage_pct"] += cli["cli_weekly_usage_pct"]
                        es["_has_cli_pct"] = True
                    if cli["cli_5h_usage_pct"] is not None:
                        es["cli_5h_usage_pct"] += cli["cli_5h_usage_pct"]
                        es["_has_cli_5h_pct"] = True
                else:
                    es["api_runs_attributed"] += 1
                    es["cost_usd"] += r.cost_usd
                    es["uncached_input_cost_usd"] += bd.uncached_input_usd
                    es["cached_input_cost_usd"] += bd.cached_input_usd
                    es["output_cost_usd"] += bd.output_usd
                    es["thinking_cost_usd"] += bd.thinking_usd
                    es["cache_savings_usd"] += bd.cache_savings_usd
                    es["_has_bisect_cost"] = True

    for f_author, f_sev, f_status, cnt in bot_finding_counts:
        if not f_author:
            continue
        c = int(cnt or 0)
        e = _entry(f_author)
        e["findings_received"] += c
        if f_sev == "P0":
            e["findings_p0"] += c
        elif f_sev == "P1":
            e["findings_p1"] += c
        else:
            e["findings_p2"] += c
        if f_status == "addressed":
            e["findings_addressed"] += c
        elif f_status == "dismissed":
            e["findings_dismissed"] += c

    role_filter = (org_role or "all").strip().lower()
    mcp_filter = (mcp_status or "all").strip().lower()
    rows: list[dict[str, Any]] = []
    for login, e in stats.items():
        if filters.exclude_bots and e["is_bot"]:
            continue
        if author_scope is not None and login not in author_scope:
            continue
        if role_filter == "admin" and not (e["is_org_member"] and e["org_role"] == "admin"):
            continue
        if role_filter == "member" and not (e["is_org_member"] and e["org_role"] != "admin"):
            continue
        if role_filter == "external" and e["is_org_member"]:
            continue
        if mcp_filter == "connected" and not e["mcp_connected"]:
            continue
        if mcp_filter == "unconnected" and e["mcp_connected"]:
            continue
        sizes = e.pop("_pr_sizes")
        mhrs = e.pop("_merge_hours")
        repos_d = e.pop("_repos")
        r5_vals = list(e.pop("_rounds_to_5").values())
        e["median_pr_size"] = int(statistics.median(sizes)) if sizes else 0
        e["avg_merge_time_hours"] = round(statistics.mean(mhrs), 2) if mhrs else None
        e["median_merge_time_hours"] = round(statistics.median(mhrs), 2) if mhrs else None
        e["avg_rounds_to_5"] = round(statistics.mean(r5_vals), 2) if r5_vals else None
        e["first_pass_5_count"] = sum(1 for v in r5_vals if v == 1)
        recv = e["findings_received"]
        e["addressed_rate_pct"] = round((e["findings_addressed"] / recv) * 100.0, 1) if recv else None
        e["pushback_rate_pct"] = round((e["findings_dismissed"] / recv) * 100.0, 1) if recv else None
        e["cache_hit_pct"] = (
            round((e["cached_tokens"] / e["prompt_tokens"]) * 100.0, 1)
            if e["prompt_tokens"] > 0
            else None
        )
        has_bisect_cost = e.pop("_has_bisect_cost")
        has_cli_pct = e.pop("_has_cli_pct")
        has_cli_5h_pct = e.pop("_has_cli_5h_pct")
        api_cnt = e["api_runs_attributed"]
        cli_cnt = e["cli_runs_attributed"]
        e["cost_usd"] = round(e["cost_usd"], 4) if has_bisect_cost else None
        e["avg_cost_per_run_usd"] = (
            round(e["cost_usd"] / api_cnt, 4) if has_bisect_cost and api_cnt > 0 else None
        )
        e["cli_weekly_usage_pct"] = round(e["cli_weekly_usage_pct"], 2) if has_cli_pct else None
        e["cli_5h_usage_pct"] = round(e["cli_5h_usage_pct"], 2) if has_cli_5h_pct else None
        e["avg_cli_weekly_pct_per_run"] = (
            round(e["cli_weekly_usage_pct"] / cli_cnt, 2) if has_cli_pct and cli_cnt > 0 else None
        )
        e["cli_equivalent_api_usd"] = (
            round(e["cli_equivalent_api_usd"], 4) if cli_cnt > 0 else None
        )
        e["cli_uncached_equiv_usd"] = (
            round(e["cli_uncached_equiv_usd"], 4) if cli_cnt > 0 else None
        )
        e["cli_cached_equiv_usd"] = round(e["cli_cached_equiv_usd"], 4) if cli_cnt > 0 else None
        e["cli_output_equiv_usd"] = round(e["cli_output_equiv_usd"], 4) if cli_cnt > 0 else None
        e["cli_thinking_equiv_usd"] = round(e["cli_thinking_equiv_usd"], 4) if cli_cnt > 0 else None
        e["cli_cache_savings_equiv_usd"] = (
            round(e["cli_cache_savings_equiv_usd"], 4) if cli_cnt > 0 else None
        )
        e["uncached_input_cost_usd"] = round(e["uncached_input_cost_usd"], 4) if has_bisect_cost else None
        e["cached_input_cost_usd"] = round(e["cached_input_cost_usd"], 4) if has_bisect_cost else None
        e["output_cost_usd"] = round(e["output_cost_usd"], 4) if has_bisect_cost else None
        e["thinking_cost_usd"] = round(e["thinking_cost_usd"], 4) if has_bisect_cost else None
        e["cache_savings_usd"] = round(e["cache_savings_usd"], 4) if has_bisect_cost else None
        e["repositories"] = [
            {"repository": r, "merged_prs": c}
            for r, c in sorted(repos_d.items(), key=lambda x: -x[1])
        ]
        rows.append(e)

    rows.sort(key=lambda r: (-r["prs_merged"], -r["prs_opened"], -r["human_reviews_given"], r["login"]))
    return rows


def _load_all_bisect_runs(
    session: Session,
    *,
    repo_ids: set[int],
    author_scope: set[str] | None,
    exclude_bots: bool,
    start_utc: datetime,
    end_utc: datetime,
    bot_logins: set[str],
) -> list[_LightRun]:
    """Load every Bisect review run (including shadow and non-completed runs) for billed spend."""
    return _load_runs_light(
        session,
        repo_ids=repo_ids,
        author_scope=author_scope,
        exclude_bots=exclude_bots,
        source="bisect",
        start_utc=start_utc,
        end_utc=end_utc,
        bot_logins=bot_logins,
        include_all_bisect=True,
        order_desc=True,
    )


def _compute_org_budget_snapshot(
    session: Session,
    *,
    daily_budget_usd: float,
    monthly_budget_usd: float,
    max_cost_usd_per_run: float,
    org_repo_ids: set[int] | None = None,
    org_repo_names: set[str] | None = None,
) -> dict[str, Any]:
    """Live UTC spend snapshot aligned with worker.check_org_spend_budget (API-billed runs only)."""
    now_utc = datetime.now(UTC)
    day_start = now_utc.replace(hour=0, minute=0, second=0, microsecond=0)
    month_start = day_start.replace(day=1)
    days_in_month = calendar.monthrange(now_utc.year, now_utc.month)[1]
    week_start = now_utc - timedelta(days=7)
    earliest_since = min(month_start, week_start)

    today_utc_usd = 0.0
    mtd_utc_usd = 0.0
    rolling_7d_usd = 0.0
    first_mtd_run: datetime | None = None
    mtd_kb_usd = 0.0
    today_kb_utc_usd = 0.0
    mtd_eval_usd = 0.0
    mtd_audit_usd = 0.0

    has_org_repos = org_repo_ids is None or len(org_repo_ids) > 0
    if has_org_repos:
        runs_stmt = select(
            BotReviewRun.cost_usd,
            BotReviewRun.backend,
            BotReviewRun.trace_json["billing_mode"].as_string(),
            BotReviewRun.started_at,
        ).where(
            BotReviewRun.source == "bisect",
            BotReviewRun.started_at >= earliest_since,
        )
        if org_repo_ids is not None:
            runs_stmt = runs_stmt.where(BotReviewRun.repo_id.in_(org_repo_ids))

        for cost_raw, backend, billing_mode, started_at in session.execute(runs_stmt).all():
            if is_cli_plan_run(backend, billing_mode=billing_mode, source="bisect"):
                continue
            cost_val = float(cost_raw or 0.0)
            st_utc = _as_utc(started_at) if started_at is not None else None
            if st_utc is None:
                continue
            if st_utc >= day_start:
                today_utc_usd += cost_val
            if st_utc >= week_start:
                rolling_7d_usd += cost_val
            if st_utc >= month_start:
                mtd_utc_usd += cost_val
                if first_mtd_run is None or st_utc < first_mtd_run:
                    first_mtd_run = st_utc

        kb_stmt = select(
            func.coalesce(func.sum(KbSnapshot.cost_usd), 0.0),
            func.coalesce(
                func.sum(
                    case((KbSnapshot.created_at >= day_start, KbSnapshot.cost_usd), else_=0.0)
                ),
                0.0,
            ),
        ).where(KbSnapshot.created_at >= month_start)
        if org_repo_ids is not None:
            kb_stmt = kb_stmt.where(KbSnapshot.repo_id.in_(org_repo_ids))
        kb_row = session.execute(kb_stmt).one()
        mtd_kb_usd = float(kb_row[0] or 0.0)
        today_kb_utc_usd = float(kb_row[1] or 0.0)

        if org_repo_names is None or len(org_repo_names) > 0:
            eval_stmt = select(
                func.coalesce(func.sum(EvalRun.cost_usd), 0.0),
                func.coalesce(func.sum(EvalRun.judge_cost_usd), 0.0),
            ).where(EvalRun.created_at >= month_start)
            if org_repo_names is not None:
                eval_stmt = eval_stmt.join(EvalCase, EvalCase.id == EvalRun.case_id).where(
                    func.lower(EvalCase.repo_full_name).in_(org_repo_names)
                )
            mtd_eval_row = session.execute(eval_stmt).one()
            mtd_eval_usd = float(mtd_eval_row[0] or 0.0) + float(mtd_eval_row[1] or 0.0)

        audit_stmt = select(func.coalesce(func.sum(RepoAuditRun.cost_usd), 0.0)).where(
            RepoAuditRun.created_at >= month_start,
        )
        autofix_stmt = select(func.coalesce(func.sum(AuditAutofixJob.cost_usd), 0.0)).where(
            AuditAutofixJob.created_at >= month_start,
        )
        if org_repo_ids is not None:
            audit_stmt = audit_stmt.where(RepoAuditRun.repo_id.in_(org_repo_ids))
            autofix_stmt = autofix_stmt.where(AuditAutofixJob.repo_id.in_(org_repo_ids))
        mtd_audit_usd = float(session.scalar(audit_stmt) or 0.0) + float(
            session.scalar(autofix_stmt) or 0.0
        )

    elapsed_month_days = max((now_utc - month_start).total_seconds() / 86400.0, 1e-6)
    remaining_days = max(0.0, days_in_month - elapsed_month_days)
    if first_mtd_run is not None:
        first_utc = _as_utc(first_mtd_run)
        if first_utc > month_start + timedelta(hours=12):
            active_days = max(1.0, (now_utc - first_utc).total_seconds() / 86400.0)
            projection_basis = "active_day_pace"
        else:
            active_days = max(1.0, elapsed_month_days)
            projection_basis = "mtd_pace"
        daily_rate = mtd_utc_usd / active_days
        projected_review = mtd_utc_usd + daily_rate * remaining_days
        projected_total = (
            (mtd_utc_usd + mtd_kb_usd + mtd_eval_usd + mtd_audit_usd)
            + daily_rate * remaining_days
        )
    else:
        active_days = 0.0
        projection_basis = "no_runs"
        daily_rate = 0.0
        projected_review = None
        projected_total = None

    return {
        "as_of_utc": now_utc.isoformat(),
        "today_utc_usd": round(today_utc_usd, 4),
        "today_kb_utc_usd": round(today_kb_utc_usd, 4),
        "daily_budget_usd": round(daily_budget_usd, 2),
        "daily_pct": round((today_utc_usd / daily_budget_usd) * 100.0, 1)
        if daily_budget_usd > 0
        else None,
        "mtd_utc_usd": round(mtd_utc_usd, 4),
        "monthly_budget_usd": round(monthly_budget_usd, 2),
        "monthly_pct": round((mtd_utc_usd / monthly_budget_usd) * 100.0, 1)
        if monthly_budget_usd > 0
        else None,
        "mtd_kb_usd": round(mtd_kb_usd, 4),
        "mtd_eval_usd": round(mtd_eval_usd, 4),
        "mtd_audit_usd": round(mtd_audit_usd, 4),
        "mtd_all_api_usd": round(mtd_utc_usd + mtd_kb_usd + mtd_eval_usd + mtd_audit_usd, 4),
        "rolling_7d_daily_avg_usd": round(rolling_7d_usd / 7.0, 4),
        "active_days_mtd": round(active_days, 1),
        "remaining_days_in_month": round(remaining_days, 1),
        "daily_run_rate_usd": round(daily_rate, 4) if first_mtd_run is not None else None,
        "projected_month_review_usd": round(projected_review, 2) if projected_review is not None else None,
        "projected_month_total_usd": round(projected_total, 2) if projected_total is not None else None,
        "projection_basis": projection_basis,
        "max_cost_usd_per_run": round(max_cost_usd_per_run, 2),
    }


def list_cost_runs_export(
    session: Session,
    filters: AnalyticsFilters,
    *,
    live_agy_quota: dict[str, Any] | None = None,
) -> list[dict[str, Any]]:
    """Flat per-run spend & CLI quota rows (including shadow & failed runs) for CSV/JSON export."""
    start_utc, end_utc, _, _ = resolve_range(
        filters.start_time, filters.end_time, filters.time_zone, filters.granularity
    )
    repo_map, author_scope = _resolve_scope(session, filters)
    repo_ids = set(repo_map.keys())
    if not repo_ids or filters.source == "greptile":
        return []
    bot_logins = (
        set(session.scalars(select(GitHubUser.login).where(GitHubUser.is_bot.is_(True))).all())
        if filters.exclude_bots
        else set()
    )
    runs = _load_all_bisect_runs(
        session,
        repo_ids=repo_ids,
        author_scope=author_scope,
        exclude_bots=filters.exclude_bots,
        start_utc=start_utc,
        end_utc=end_utc,
        bot_logins=bot_logins,
    )
    export_has_cli = any(_is_light_run_cli(r) for r in runs)
    export_weekly_start = resolve_live_weekly_window_start(live_agy_quota)
    export_cli_cal = (
        resolve_cli_quota_calibration(session, live_quota=live_agy_quota)
        if export_has_cli
        else None
    )
    pr_by_id, pr_by_pair = _load_pr_meta(
        session,
        pr_ids={r.pull_request_id for r in runs if r.pull_request_id is not None},
        repo_pr_pairs={(r.repo_id, r.pr_number) for r in runs},
    )
    out: list[dict[str, Any]] = []
    for r in runs:
        repo_name = repo_map[r.repo_id].full_name
        meta = pr_by_id.get(r.pull_request_id or -1) or pr_by_pair.get((r.repo_id, r.pr_number), ("", ""))
        usage = _run_usage(r)
        bd = compute_cost_breakdown(r.model, usage)
        cli = _extract_light_run_cli_usage(
            r, export_cli_cal, weekly_window_start=export_weekly_start
        )
        billed_usd = 0.0 if cli["is_cli_plan"] else round(r.cost_usd, 6)
        out.append(
            {
                "run_id": r.id,
                "started_at": _as_utc(r.started_at).isoformat(),
                "repository": repo_name,
                "pr_number": r.pr_number,
                "pr_title": meta[0],
                "pr_url": github_pr_url(repo_name, r.pr_number, meta[1]),
                "pr_author": r.pr_author_login,
                "triggered_by": r.triggered_by or "",
                "round_number": r.round_number,
                "status": r.status,
                "shadow_mode": r.shadow_mode,
                "backend": r.backend,
                "billing_mode": cli["billing_mode"],
                "is_cli_plan": cli["is_cli_plan"],
                "model": r.model,
                "thinking_level": r.thinking_level or "",
                "turns_used": r.turns_used,
                "budget_exhausted": r.budget_exhausted,
                "confidence_score": r.confidence_score if r.confidence_score is not None else "",
                "latency_s": round(r.latency_ms / 1000.0, 2) if r.latency_ms is not None else "",
                "prompt_tokens": usage.prompt_tokens,
                "uncached_prompt_tokens": usage.uncached_prompt_tokens,
                "cached_tokens": usage.cached_tokens,
                "output_tokens": usage.output_tokens,
                "thinking_tokens": usage.thinking_tokens,
                "cache_hit_pct": round(usage.cache_hit_rate * 100.0, 1) if usage.prompt_tokens > 0 else "",
                "uncached_input_cost_usd": round(bd.uncached_input_usd, 6),
                "cached_input_cost_usd": round(bd.cached_input_usd, 6),
                "output_cost_usd": round(bd.output_usd, 6),
                "thinking_cost_usd": round(bd.thinking_usd, 6),
                "cache_savings_usd": round(bd.cache_savings_usd, 6),
                "cost_usd": billed_usd,
                "equivalent_api_cost_usd": round(r.cost_usd, 6),
                "cli_weekly_usage_pct": (
                    round(cli["cli_weekly_usage_pct"], 4)
                    if cli["cli_weekly_usage_pct"] is not None
                    else ""
                ),
                "cli_5h_usage_pct": (
                    round(cli["cli_5h_usage_pct"], 4)
                    if cli["cli_5h_usage_pct"] is not None
                    else ""
                ),
                "cli_usage_method": cli["cli_usage_method"] or "",
            }
        )
    return out


def _kb_usage(snap: KbSnapshot) -> TokenUsage:
    return TokenUsage(
        prompt_tokens=snap.prompt_tokens or 0,
        cached_tokens=snap.cached_tokens or 0,
        output_tokens=snap.output_tokens or 0,
        thinking_tokens=snap.thinking_tokens or 0,
    )


def _github_commit_url(repo_full_name: str, sha: str | None) -> str:
    if repo_full_name and sha and sha != "unknown":
        return f"https://github.com/{repo_full_name}/commit/{sha}"
    return ""


def _compute_kb_schedule_snapshot(
    session: Session,
    *,
    kb_refresh_enabled: bool,
    kb_refresh_hour_utc: int,
    kb_model: str,
    org_repo_ids: set[int] | None = None,
) -> dict[str, Any]:
    now_utc = datetime.now(UTC)
    today_str = now_utc.date().isoformat()
    hour = max(0, min(23, int(kb_refresh_hour_utc)))
    last_row = session.get(AppSetting, "scheduler_last_kb_refresh_date")
    last_val = last_row.value_json if (last_row and isinstance(last_row.value_json, dict)) else {}
    last_date = str(last_val.get("value") or "") or None
    last_at = str(last_val.get("updated_at") or "") or None

    next_refresh_utc: str | None = None
    if kb_refresh_enabled:
        today_slot = now_utc.replace(hour=hour, minute=0, second=0, microsecond=0)
        next_dt = today_slot + timedelta(days=1) if last_date == today_str else today_slot
        next_refresh_utc = next_dt.isoformat()

    if org_repo_ids is not None and not org_repo_ids:
        indexed_repos: list[str] = []
        enabled_set: set[str] = set()
    else:
        indexed_stmt = (
            select(Repo.full_name)
            .join(KbSnapshot, KbSnapshot.repo_id == Repo.id)
            .where(KbSnapshot.is_current.is_(True), Repo.is_archived.is_(False))
        )
        enabled_stmt = select(Repo.full_name).where(
            Repo.is_archived.is_(False), Repo.kb_enabled.is_(True)
        )
        if org_repo_ids is not None:
            indexed_stmt = indexed_stmt.where(Repo.id.in_(org_repo_ids))
            enabled_stmt = enabled_stmt.where(Repo.id.in_(org_repo_ids))
        indexed_repos = sorted(set(session.scalars(indexed_stmt).all()))
        enabled_set = set(session.scalars(enabled_stmt).all())
    indexed_set = set(indexed_repos)
    dirty_row = session.get(AppSetting, "kb_dirty_repos")
    dirty_raw = dirty_row.value_json if (dirty_row and isinstance(dirty_row.value_json, dict)) else {}
    pending_dirty = sorted((set(dirty_raw) & enabled_set) | (enabled_set - indexed_set))

    return {
        "enabled": kb_refresh_enabled,
        "cadence": "daily" if kb_refresh_enabled else "manual",
        "hour_utc": hour,
        "model": kb_model,
        "mode": "incremental",
        "last_refresh_date": last_date,
        "last_refresh_at": last_at,
        "next_refresh_utc": next_refresh_utc,
        "indexed_repos": indexed_repos,
        "pending_dirty_repos": pending_dirty,
        "gated_by_review_budget": False,
    }


def _earliest_billed_kb_ids(session: Session, repo_ids: set[int]) -> dict[int, int]:
    if not repo_ids:
        return {}
    rows = session.execute(
        select(KbSnapshot.repo_id, KbSnapshot.id)
        .where(KbSnapshot.repo_id.in_(repo_ids), KbSnapshot.cost_usd > 0)
        .order_by(KbSnapshot.repo_id, KbSnapshot.created_at.asc(), KbSnapshot.id.asc())
    ).all()
    earliest: dict[int, int] = {}
    for rid, sid in rows:
        earliest.setdefault(rid, sid)
    return earliest


def _classify_kb_snapshot(snap: KbSnapshot, earliest_billed: dict[int, int]) -> str:
    if (snap.cost_usd or 0.0) <= 0 and (snap.prompt_tokens or 0) == 0:
        return "import"
    if earliest_billed.get(snap.repo_id) == snap.id:
        return "initial"
    return "refresh"


def list_kb_snapshots_export(
    session: Session, filters: AnalyticsFilters, *, kb_model: str = "gemini-4-neon"
) -> list[dict[str, Any]]:
    """Flat per-snapshot KB generation/refresh rows for CSV/JSON export."""
    start_utc, end_utc, _, _ = resolve_range(
        filters.start_time, filters.end_time, filters.time_zone, filters.granularity
    )
    repo_map, _ = _resolve_scope(session, filters)
    repo_ids = set(repo_map.keys())
    if not repo_ids or filters.source == "greptile":
        return []
    snaps = list(
        session.scalars(
            select(KbSnapshot)
            .where(
                KbSnapshot.repo_id.in_(repo_ids),
                KbSnapshot.created_at >= start_utc,
                KbSnapshot.created_at < end_utc,
            )
            .order_by(KbSnapshot.created_at.desc(), KbSnapshot.id.desc())
        ).all()
    )
    earliest = _earliest_billed_kb_ids(session, {s.repo_id for s in snaps})
    out: list[dict[str, Any]] = []
    for s in snaps:
        rname = repo_map[s.repo_id].full_name
        usage = _kb_usage(s)
        bd = compute_cost_breakdown(kb_model, usage)
        manifest = s.manifest_json if isinstance(s.manifest_json, dict) else {}
        domains = manifest.get("domains") if isinstance(manifest.get("domains"), list) else []
        out.append(
            {
                "snapshot_id": s.id,
                "created_at": _as_utc(s.created_at).isoformat(),
                "repository": rname,
                "kind": _classify_kb_snapshot(s, earliest),
                "is_current": s.is_current,
                "tier": str(manifest.get("tier") or repo_map[s.repo_id].kb_tier or ""),
                "domain_count": len(domains),
                "version_id": s.version_id,
                "commit_sha": s.commit_sha,
                "commit_url": _github_commit_url(rname, s.commit_sha),
                "model": kb_model,
                "prompt_tokens": usage.prompt_tokens,
                "uncached_prompt_tokens": usage.uncached_prompt_tokens,
                "cached_tokens": usage.cached_tokens,
                "output_tokens": usage.output_tokens,
                "thinking_tokens": usage.thinking_tokens,
                "cache_hit_pct": round(usage.cache_hit_rate * 100.0, 1) if usage.prompt_tokens > 0 else "",
                "uncached_input_cost_usd": round(bd.uncached_input_usd, 6),
                "cached_input_cost_usd": round(bd.cached_input_usd, 6),
                "output_cost_usd": round(bd.output_usd, 6),
                "thinking_cost_usd": round(bd.thinking_usd, 6),
                "cache_savings_usd": round(bd.cache_savings_usd, 6),
                "cost_usd": round(s.cost_usd, 6),
            }
        )
    return out


def get_usage_analytics(
    session: Session,
    filters: AnalyticsFilters,
    *,
    greptile_credit_usd: float = 1.0,
    daily_budget_usd: float = 60.0,
    monthly_budget_usd: float = 1200.0,
    max_cost_usd_per_run: float = 2.50,
    kb_refresh_enabled: bool = True,
    kb_refresh_hour_utc: int = 6,
    kb_model: str = "gemini-4-neon",
    live_agy_quota: dict[str, Any] | None = None,
    org_repo_ids: set[int] | None = None,
    org_repo_names: set[str] | None = None,
) -> dict[str, Any]:
    start_utc, end_utc, tz, gran = resolve_range(
        filters.start_time, filters.end_time, filters.time_zone, filters.granularity
    )
    prev_start = start_utc - (end_utc - start_utc)
    prev_end = start_utc
    repo_map, author_scope = _resolve_scope(session, filters)
    repo_ids = set(repo_map.keys())
    repo_names_in_scope = {r.full_name for r in repo_map.values()}
    bot_logins = (
        set(session.scalars(select(GitHubUser.login).where(GitHubUser.is_bot.is_(True))).all())
        if filters.exclude_bots
        else set()
    )
    combined_runs = _load_runs_light(
        session,
        repo_ids=repo_ids,
        author_scope=author_scope,
        exclude_bots=filters.exclude_bots,
        source=filters.source,
        start_utc=start_utc,
        end_utc=end_utc,
        bot_logins=bot_logins,
        include_all_bisect=True,
        order_desc=True,
    )
    runs = [r for r in combined_runs if (not r.shadow_mode) and r.status == "completed"]
    all_bisect_runs = (
        [r for r in combined_runs if r.source == "bisect"]
        if filters.source != "greptile"
        else []
    )
    bisect_findings = (
        _load_findings_light(
            session,
            repo_ids=repo_ids,
            author_scope=author_scope,
            exclude_bots=filters.exclude_bots,
            source="bisect",
            start_utc=start_utc,
            end_utc=end_utc,
            bot_logins=bot_logins,
        )
        if filters.source != "greptile"
        else []
    )

    prev_review_cost: float | None = None
    if repo_ids and filters.source != "greptile" and (author_scope is None or author_scope):
        prev_stmt = select(
            BotReviewRun.cost_usd,
            BotReviewRun.backend,
            BotReviewRun.trace_json["billing_mode"].as_string(),
        ).where(
            BotReviewRun.source == "bisect",
            BotReviewRun.repo_id.in_(repo_ids),
            BotReviewRun.shadow_mode.is_(False),
            BotReviewRun.status == "completed",
            BotReviewRun.started_at >= prev_start,
            BotReviewRun.started_at < prev_end,
        )
        if author_scope is not None:
            prev_stmt = prev_stmt.where(BotReviewRun.pr_author_login.in_(author_scope))
        if filters.exclude_bots and bot_logins:
            prev_stmt = prev_stmt.where(BotReviewRun.pr_author_login.not_in(bot_logins))
        prev_api_costs = [
            float(cost or 0.0)
            for cost, backend, bmode in session.execute(prev_stmt).all()
            if not is_cli_plan_run(backend, billing_mode=bmode, source="bisect")
        ]
        if prev_api_costs:
            prev_review_cost = round(sum(prev_api_costs), 4)

    kb_snaps = (
        list(
            session.scalars(
                select(KbSnapshot)
                .where(
                    KbSnapshot.repo_id.in_(repo_ids),
                    KbSnapshot.created_at >= start_utc,
                    KbSnapshot.created_at < end_utc,
                )
                .order_by(KbSnapshot.created_at.desc(), KbSnapshot.id.desc())
            ).all()
        )
        if (repo_ids and filters.source != "greptile")
        else []
    )
    prev_kb_cost_raw = (
        float(
            session.scalar(
                select(func.coalesce(func.sum(KbSnapshot.cost_usd), 0.0)).where(
                    KbSnapshot.repo_id.in_(repo_ids),
                    KbSnapshot.created_at >= prev_start,
                    KbSnapshot.created_at < prev_end,
                    KbSnapshot.cost_usd > 0,
                )
            )
            or 0.0
        )
        if (repo_ids and filters.source != "greptile")
        else 0.0
    )
    eval_rows: list[tuple[float, float, datetime]] = []
    if filters.source != "greptile" and author_scope is None and repo_names_in_scope:
        eval_stmt = (
            select(EvalRun.cost_usd, EvalRun.judge_cost_usd, EvalRun.created_at)
            .join(EvalCase, EvalCase.id == EvalRun.case_id)
            .where(
                EvalRun.created_at >= start_utc,
                EvalRun.created_at < end_utc,
            )
        )
        if filters.repository_names:
            eval_stmt = eval_stmt.where(EvalCase.repo_full_name.in_(repo_names_in_scope))
        eval_rows = [
            (float(c or 0.0), float(jc or 0.0), created_at)
            for c, jc, created_at in session.execute(eval_stmt).all()
        ]

    audit_run_rows: list[tuple[float, datetime]] = (
        [
            (float(c or 0.0), created_at)
            for c, created_at in session.execute(
                select(RepoAuditRun.cost_usd, RepoAuditRun.created_at).where(
                    RepoAuditRun.repo_id.in_(repo_ids),
                    RepoAuditRun.created_at >= start_utc,
                    RepoAuditRun.created_at < end_utc,
                )
            ).all()
        ]
        if (repo_ids and filters.source != "greptile")
        else []
    )
    autofix_job_rows: list[tuple[float, datetime]] = (
        [
            (float(c or 0.0), created_at)
            for c, created_at in session.execute(
                select(AuditAutofixJob.cost_usd, AuditAutofixJob.created_at).where(
                    AuditAutofixJob.repo_id.in_(repo_ids),
                    AuditAutofixJob.created_at >= start_utc,
                    AuditAutofixJob.created_at < end_utc,
                )
            ).all()
        ]
        if (repo_ids and filters.source != "greptile")
        else []
    )

    has_cli_runs = any(_is_light_run_cli(r) for r in all_bisect_runs)
    weekly_window_start = resolve_live_weekly_window_start(live_agy_quota)
    cli_cal = (
        resolve_cli_quota_calibration(session, live_quota=live_agy_quota)
        if (has_cli_runs or live_agy_quota is not None)
        else None
    )
    run_cli_meta = {
        r.id: _extract_light_run_cli_usage(r, cli_cal, weekly_window_start=weekly_window_start)
        for r in all_bisect_runs
    }
    api_bisect_runs = [r for r in all_bisect_runs if not run_cli_meta[r.id]["is_cli_plan"]]
    cli_bisect_runs = [r for r in all_bisect_runs if run_cli_meta[r.id]["is_cli_plan"]]
    cli_run_ids = {r.id for r in cli_bisect_runs}

    def _empty_bucket(bk: str) -> dict[str, Any]:
        return {
            "bucket": bk,
            "runs": 0,
            "bisect_runs": 0,
            "api_runs": 0,
            "cli_runs": 0,
            "cli_active_runs": 0,
            "review_cost_usd": 0.0,
            "shadow_and_failed_cost_usd": 0.0,
            "cli_weekly_usage_pct": 0.0,
            "cli_5h_usage_pct": 0.0,
            "cli_equivalent_api_usd": 0.0,
            "_has_cli_pct": False,
            "cli_prompt_tokens": 0,
            "cli_cached_tokens": 0,
            "kb_cost_usd": 0.0,
            "kb_snapshots": 0,
            "eval_cost_usd": 0.0,
            "audit_cost_usd": 0.0,
            "greptile_equivalent_usd": 0.0,
            "prompt_tokens": 0,
            "cached_tokens": 0,
            "uncached_input_cost_usd": 0.0,
            "cached_input_cost_usd": 0.0,
            "output_cost_usd": 0.0,
            "thinking_cost_usd": 0.0,
            "cache_savings_usd": 0.0,
        }

    daily: dict[str, dict[str, Any]] = {}
    by_repo: dict[str, dict[str, Any]] = defaultdict(
        lambda: {
            "runs": 0,
            "bisect_runs": 0,
            "api_runs": 0,
            "cli_runs": 0,
            "cli_active_runs": 0,
            "cli_prompt_tokens": 0,
            "cli_cached_tokens": 0,
            "prompt_tokens": 0,
            "uncached_prompt_tokens": 0,
            "cached_tokens": 0,
            "output_tokens": 0,
            "thinking_tokens": 0,
            "cost_usd": 0.0,
            "kb_cost_usd": 0.0,
            "uncached_input_cost_usd": 0.0,
            "cached_input_cost_usd": 0.0,
            "output_cost_usd": 0.0,
            "thinking_cost_usd": 0.0,
            "cache_savings_usd": 0.0,
            "cli_weekly_usage_pct": 0.0,
            "cli_5h_usage_pct": 0.0,
            "cli_equivalent_api_usd": 0.0,
            "_has_cli_pct": False,
            "_has_cli_5h_pct": False,
            "budget_exhausted_runs": 0,
            "_prs": set(),
            "_api_prs": set(),
            "_cli_prs": set(),
            "findings": 0,
        }
    )
    by_user: dict[str, dict[str, Any]] = defaultdict(
        lambda: {
            "runs": 0,
            "bisect_runs": 0,
            "api_runs": 0,
            "cli_runs": 0,
            "cli_active_runs": 0,
            "cli_prompt_tokens": 0,
            "cli_cached_tokens": 0,
            "cost_usd": 0.0,
            "cli_weekly_usage_pct": 0.0,
            "cli_5h_usage_pct": 0.0,
            "cli_equivalent_api_usd": 0.0,
            "_has_cli_pct": False,
            "_has_cli_5h_pct": False,
            "prompt_tokens": 0,
            "cached_tokens": 0,
            "output_tokens": 0,
            "thinking_tokens": 0,
            "cache_savings_usd": 0.0,
        }
    )
    by_effort: dict[str, dict[str, Any]] = defaultdict(
        lambda: {
            "runs": 0,
            "api_runs": 0,
            "cli_runs": 0,
            "cli_active_runs": 0,
            "turns": 0,
            "api_turns": 0,
            "cli_turns": 0,
            "latencies": [],
            "api_latencies": [],
            "cli_latencies": [],
            "costs": [],
            "cli_weekly_pcts": [],
            "cli_weekly_usage_pct": 0.0,
            "cli_5h_usage_pct": 0.0,
            "cli_equivalent_api_usd": 0.0,
            "_has_cli_pct": False,
            "_has_cli_5h_pct": False,
            "prompt_tokens": 0,
            "cached_tokens": 0,
            "api_prompt_tokens": 0,
            "api_cached_tokens": 0,
            "cli_prompt_tokens": 0,
            "cli_cached_tokens": 0,
            "output_tokens": 0,
            "thinking_tokens": 0,
            "cost_usd": 0.0,
            "cache_savings_usd": 0.0,
            "budget_exhausted_runs": 0,
        }
    )
    by_model: dict[str, dict[str, Any]] = defaultdict(
        lambda: {
            "runs": 0,
            "api_runs": 0,
            "cli_runs": 0,
            "cli_active_runs": 0,
            "cli_prompt_tokens": 0,
            "cli_cached_tokens": 0,
            "prompt_tokens": 0,
            "cached_tokens": 0,
            "output_tokens": 0,
            "thinking_tokens": 0,
            "cost_usd": 0.0,
            "cli_weekly_usage_pct": 0.0,
            "cli_5h_usage_pct": 0.0,
            "cli_equivalent_api_usd": 0.0,
            "_has_cli_pct": False,
            "_has_cli_5h_pct": False,
            "cache_savings_usd": 0.0,
        }
    )
    latencies: list[float] = []

    findings_by_pr: dict[tuple[int, int], int] = defaultdict(int)
    for f in bisect_findings:
        findings_by_pr[(f.repo_id, f.pr_number)] += 1
        by_repo[repo_map[f.repo_id].full_name]["findings"] += 1

    all_bisect_ids = [r.id for r in all_bisect_runs]
    findings_by_run: dict[int, int] = {}
    for rid_chunk in _chunked_seq(all_bisect_ids, 80):
        for run_id_val, cnt_val in session.execute(
            select(BotFinding.run_id, func.count(BotFinding.id))
            .where(BotFinding.run_id.in_(rid_chunk))
            .group_by(BotFinding.run_id)
        ).all():
            findings_by_run[int(run_id_val)] = int(cnt_val or 0)

    for r in runs:
        bk = _bucket_key(r.started_at, tz, gran)
        row = daily.setdefault(bk, _empty_bucket(bk))
        row["runs"] += 1
        rname = repo_map[r.repo_id].full_name
        by_repo[rname]["runs"] += 1
        actor = r.triggered_by or r.pr_author_login or "unknown"
        by_user[actor]["runs"] += 1
        if r.latency_ms is not None:
            latencies.append(r.latency_ms / 1000.0)

    completed_live_cost = 0.0
    shadow_cost = 0.0
    failed_cost = 0.0
    api_completed_runs = 0
    shadow_runs = 0
    failed_runs = 0
    tot_prompt = 0
    tot_uncached = 0
    tot_cached = 0
    tot_output = 0
    tot_thinking = 0
    tot_uncached_usd = 0.0
    tot_cached_usd = 0.0
    tot_output_usd = 0.0
    tot_thinking_usd = 0.0
    tot_cache_savings_usd = 0.0
    tot_turns = 0
    budget_exhausted_runs = 0
    billed_run_costs: list[float] = []
    api_pr_keys: set[tuple[int, int]] = set()
    cli_pr_keys: set[tuple[int, int]] = set()
    cli_completed_runs = 0
    cli_active_runs = 0
    cli_shadow_runs = 0
    cli_failed_runs = 0
    cli_weekly_pct_total = 0.0
    cli_completed_weekly_pct = 0.0
    cli_weekly_pct_vals: list[float] = []
    cli_5h_pct_total = 0.0
    cli_5h_pct_vals: list[float] = []
    cli_equiv_usd = 0.0
    cli_completed_equiv_usd = 0.0
    cli_prompt = 0
    cli_uncached = 0
    cli_cached = 0
    cli_output = 0
    cli_thinking = 0
    cli_uncached_usd = 0.0
    cli_cached_usd = 0.0
    cli_output_usd = 0.0
    cli_thinking_usd = 0.0
    cli_cache_savings_usd = 0.0
    cli_turns = 0
    cli_latencies: list[float] = []
    cli_active_run_rows: list[_LightRun] = []
    cli_cur_week_runs = 0
    cli_cur_week_usage_pct = 0.0
    cli_cur_week_pct_count = 0
    cli_cur_week_equiv_usd = 0.0
    cli_prior_weeks_runs = 0
    cli_prior_weeks_usage_pct = 0.0
    cli_prior_weeks_pct_count = 0
    cli_prior_weeks_equiv_usd = 0.0
    api_turns = 0
    api_latencies: list[float] = []
    api_prompt = 0
    api_cached = 0
    api_failover_runs = 0
    pr_rollups: dict[tuple[int, int], dict[str, Any]] = {}
    run_breakdowns: dict[int, dict[str, float]] = {}

    for r in all_bisect_runs:
        is_completed_live = (not r.shadow_mode) and r.status == "completed"
        cli = run_cli_meta[r.id]
        is_cli = cli["is_cli_plan"]
        w_pct = cli["cli_weekly_usage_pct"]
        h_pct = cli["cli_5h_usage_pct"]
        usage = _run_usage(r)
        cli_consumed = is_cli and (
            is_completed_live or (r.cost_usd or 0.0) > 0 or usage.prompt_tokens > 0
        )
        bd = compute_cost_breakdown(r.model, usage)
        run_breakdowns[r.id] = bd.to_dict(digits=4)
        bk = _bucket_key(r.started_at, tz, gran)
        row = daily.setdefault(bk, _empty_bucket(bk))
        row["bisect_runs"] += 1
        row["prompt_tokens"] += usage.prompt_tokens
        row["cached_tokens"] += usage.cached_tokens

        tot_prompt += usage.prompt_tokens
        tot_uncached += usage.uncached_prompt_tokens
        tot_cached += usage.cached_tokens
        tot_output += usage.output_tokens
        tot_thinking += usage.thinking_tokens
        if not is_cli or cli_consumed:
            tot_turns += r.turns_used or 0
        if r.budget_exhausted:
            budget_exhausted_runs += 1

        if is_cli:
            row["cli_runs"] += 1
            row["cli_equivalent_api_usd"] += r.cost_usd
            row["cli_prompt_tokens"] += usage.prompt_tokens
            row["cli_cached_tokens"] += usage.cached_tokens
            if is_completed_live:
                cli_completed_runs += 1
                cli_completed_equiv_usd += r.cost_usd
                row["greptile_equivalent_usd"] += greptile_credit_usd
            elif r.shadow_mode:
                cli_shadow_runs += 1
            else:
                cli_failed_runs += 1
            if cli_consumed:
                cli_active_runs += 1
                cli_active_run_rows.append(r)
                row["cli_active_runs"] += 1
                cli_turns += r.turns_used or 0
                if r.latency_ms is not None:
                    cli_latencies.append(r.latency_ms / 1000.0)
                cli_pr_keys.add((r.repo_id, r.pr_number))
                in_cur_week = weekly_window_start is None or is_run_in_weekly_window(
                    r.started_at, r.completed_at, weekly_window_start
                )
                if in_cur_week:
                    cli_cur_week_runs += 1
                    cli_cur_week_equiv_usd += r.cost_usd
                else:
                    cli_prior_weeks_runs += 1
                    cli_prior_weeks_equiv_usd += r.cost_usd
                if w_pct is not None:
                    row["cli_weekly_usage_pct"] += w_pct
                    row["_has_cli_pct"] = True
                    cli_weekly_pct_total += w_pct
                    cli_weekly_pct_vals.append(w_pct)
                    if in_cur_week:
                        cli_cur_week_usage_pct += w_pct
                        cli_cur_week_pct_count += 1
                    else:
                        cli_prior_weeks_usage_pct += w_pct
                        cli_prior_weeks_pct_count += 1
                    if is_completed_live:
                        cli_completed_weekly_pct += w_pct
                if h_pct is not None:
                    row["cli_5h_usage_pct"] += h_pct
                    cli_5h_pct_total += h_pct
                    cli_5h_pct_vals.append(h_pct)
            cli_equiv_usd += r.cost_usd
            cli_prompt += usage.prompt_tokens
            cli_uncached += usage.uncached_prompt_tokens
            cli_cached += usage.cached_tokens
            cli_output += usage.output_tokens
            cli_thinking += usage.thinking_tokens
            cli_uncached_usd += bd.uncached_input_usd
            cli_cached_usd += bd.cached_input_usd
            cli_output_usd += bd.output_usd
            cli_thinking_usd += bd.thinking_usd
            cli_cache_savings_usd += bd.cache_savings_usd
        else:
            row["api_runs"] += 1
            api_turns += r.turns_used or 0
            api_prompt += usage.prompt_tokens
            api_cached += usage.cached_tokens
            if r.latency_ms is not None:
                api_latencies.append(r.latency_ms / 1000.0)
            if r.fallback_from_backend == "agy":
                api_failover_runs += 1
            if is_completed_live:
                api_completed_runs += 1
                completed_live_cost += r.cost_usd
                row["review_cost_usd"] += r.cost_usd
                row["greptile_equivalent_usd"] += greptile_credit_usd
            elif r.shadow_mode:
                shadow_runs += 1
                shadow_cost += r.cost_usd
                row["shadow_and_failed_cost_usd"] += r.cost_usd
            else:
                failed_runs += 1
                failed_cost += r.cost_usd
                row["shadow_and_failed_cost_usd"] += r.cost_usd
            row["uncached_input_cost_usd"] += bd.uncached_input_usd
            row["cached_input_cost_usd"] += bd.cached_input_usd
            row["output_cost_usd"] += bd.output_usd
            row["thinking_cost_usd"] += bd.thinking_usd
            row["cache_savings_usd"] += bd.cache_savings_usd
            tot_uncached_usd += bd.uncached_input_usd
            tot_cached_usd += bd.cached_input_usd
            tot_output_usd += bd.output_usd
            tot_thinking_usd += bd.thinking_usd
            tot_cache_savings_usd += bd.cache_savings_usd
            billed_run_costs.append(r.cost_usd)
            api_pr_keys.add((r.repo_id, r.pr_number))

        rname = repo_map[r.repo_id].full_name
        rr = by_repo[rname]
        rr["bisect_runs"] += 1
        rr["prompt_tokens"] += usage.prompt_tokens
        rr["uncached_prompt_tokens"] += usage.uncached_prompt_tokens
        rr["cached_tokens"] += usage.cached_tokens
        rr["output_tokens"] += usage.output_tokens
        rr["thinking_tokens"] += usage.thinking_tokens
        if is_cli:
            rr["cli_runs"] += 1
            rr["cli_equivalent_api_usd"] += r.cost_usd
            rr["cli_prompt_tokens"] += usage.prompt_tokens
            rr["cli_cached_tokens"] += usage.cached_tokens
            if cli_consumed:
                rr["cli_active_runs"] += 1
                if w_pct is not None:
                    rr["cli_weekly_usage_pct"] += w_pct
                    rr["_has_cli_pct"] = True
                if h_pct is not None:
                    rr["cli_5h_usage_pct"] += h_pct
                    rr["_has_cli_5h_pct"] = True
                rr["_cli_prs"].add(r.pr_number)
        else:
            rr["api_runs"] += 1
            rr["cost_usd"] += r.cost_usd
            rr["uncached_input_cost_usd"] += bd.uncached_input_usd
            rr["cached_input_cost_usd"] += bd.cached_input_usd
            rr["output_cost_usd"] += bd.output_usd
            rr["thinking_cost_usd"] += bd.thinking_usd
            rr["cache_savings_usd"] += bd.cache_savings_usd
            rr["_api_prs"].add(r.pr_number)
        if r.budget_exhausted:
            rr["budget_exhausted_runs"] += 1
        if not is_cli or cli_consumed:
            rr["_prs"].add(r.pr_number)

        actor = r.triggered_by or r.pr_author_login or "unknown"
        bu = by_user[actor]
        bu["bisect_runs"] += 1
        bu["prompt_tokens"] += usage.prompt_tokens
        bu["cached_tokens"] += usage.cached_tokens
        bu["output_tokens"] += usage.output_tokens
        bu["thinking_tokens"] += usage.thinking_tokens
        if is_cli:
            bu["cli_runs"] += 1
            bu["cli_equivalent_api_usd"] += r.cost_usd
            bu["cli_prompt_tokens"] += usage.prompt_tokens
            bu["cli_cached_tokens"] += usage.cached_tokens
            if cli_consumed:
                bu["cli_active_runs"] += 1
                if w_pct is not None:
                    bu["cli_weekly_usage_pct"] += w_pct
                    bu["_has_cli_pct"] = True
                if h_pct is not None:
                    bu["cli_5h_usage_pct"] += h_pct
                    bu["_has_cli_5h_pct"] = True
        else:
            bu["api_runs"] += 1
            bu["cost_usd"] += r.cost_usd
            bu["cache_savings_usd"] += bd.cache_savings_usd

        effort_key = (r.thinking_level or "unspecified").lower()
        ef = by_effort[effort_key]
        ef["runs"] += 1
        if not is_cli or cli_consumed:
            ef["turns"] += r.turns_used or 0
            if r.latency_ms is not None:
                ef["latencies"].append(r.latency_ms / 1000.0)
        ef["prompt_tokens"] += usage.prompt_tokens
        ef["cached_tokens"] += usage.cached_tokens
        ef["output_tokens"] += usage.output_tokens
        ef["thinking_tokens"] += usage.thinking_tokens
        if is_cli:
            ef["cli_runs"] += 1
            ef["cli_equivalent_api_usd"] += r.cost_usd
            ef["cli_prompt_tokens"] += usage.prompt_tokens
            ef["cli_cached_tokens"] += usage.cached_tokens
            if cli_consumed:
                ef["cli_active_runs"] += 1
                ef["cli_turns"] += r.turns_used or 0
                if r.latency_ms is not None:
                    ef["cli_latencies"].append(r.latency_ms / 1000.0)
                if w_pct is not None:
                    ef["cli_weekly_usage_pct"] += w_pct
                    ef["cli_weekly_pcts"].append(w_pct)
                    ef["_has_cli_pct"] = True
                if h_pct is not None:
                    ef["cli_5h_usage_pct"] += h_pct
                    ef["_has_cli_5h_pct"] = True
        else:
            ef["api_runs"] += 1
            ef["api_turns"] += r.turns_used or 0
            ef["api_prompt_tokens"] += usage.prompt_tokens
            ef["api_cached_tokens"] += usage.cached_tokens
            if r.latency_ms is not None:
                ef["api_latencies"].append(r.latency_ms / 1000.0)
            ef["costs"].append(r.cost_usd)
            ef["cost_usd"] += r.cost_usd
            ef["cache_savings_usd"] += bd.cache_savings_usd
        if r.budget_exhausted:
            ef["budget_exhausted_runs"] += 1

        model_key = r.model or "unknown"
        bm = by_model[model_key]
        bm["runs"] += 1
        bm["prompt_tokens"] += usage.prompt_tokens
        bm["cached_tokens"] += usage.cached_tokens
        bm["output_tokens"] += usage.output_tokens
        bm["thinking_tokens"] += usage.thinking_tokens
        if is_cli:
            bm["cli_runs"] += 1
            bm["cli_equivalent_api_usd"] += r.cost_usd
            bm["cli_prompt_tokens"] += usage.prompt_tokens
            bm["cli_cached_tokens"] += usage.cached_tokens
            if cli_consumed:
                bm["cli_active_runs"] += 1
                if w_pct is not None:
                    bm["cli_weekly_usage_pct"] += w_pct
                    bm["_has_cli_pct"] = True
                if h_pct is not None:
                    bm["cli_5h_usage_pct"] += h_pct
                    bm["_has_cli_5h_pct"] = True
        else:
            bm["api_runs"] += 1
            bm["cost_usd"] += r.cost_usd
            bm["cache_savings_usd"] += bd.cache_savings_usd

        if is_cli and not cli_consumed:
            continue

        pk = (r.repo_id, r.pr_number)
        pr_row = pr_rollups.setdefault(
            pk,
            {
                "repo_id": r.repo_id,
                "pull_request_id": r.pull_request_id,
                "repository": rname,
                "pr_number": r.pr_number,
                "pr_author": r.pr_author_login,
                "rounds": 0,
                "api_rounds": 0,
                "cli_rounds": 0,
                "prompt_tokens": 0,
                "cached_tokens": 0,
                "total_cost_usd": 0.0,
                "cli_weekly_usage_pct": 0.0,
                "cli_5h_usage_pct": 0.0,
                "cli_equivalent_api_usd": 0.0,
                "_has_cli_pct": False,
                "_has_cli_5h_pct": False,
                "cache_savings_usd": 0.0,
                "budget_exhausted_count": 0,
                "findings": findings_by_pr.get(pk, 0),
                "_levels": set(),
                "latest_run_id": r.id,
                "latest_confidence_score": r.confidence_score,
                "_latest_at": _as_utc(r.started_at),
            },
        )
        pr_row["rounds"] += 1
        pr_row["prompt_tokens"] += usage.prompt_tokens
        pr_row["cached_tokens"] += usage.cached_tokens
        if is_cli:
            pr_row["cli_rounds"] += 1
            pr_row["cli_equivalent_api_usd"] += r.cost_usd
            if w_pct is not None:
                pr_row["cli_weekly_usage_pct"] += w_pct
                pr_row["_has_cli_pct"] = True
            if h_pct is not None:
                pr_row["cli_5h_usage_pct"] += h_pct
                pr_row["_has_cli_5h_pct"] = True
        else:
            pr_row["api_rounds"] += 1
            pr_row["total_cost_usd"] += r.cost_usd
            pr_row["cache_savings_usd"] += bd.cache_savings_usd
        if r.budget_exhausted:
            pr_row["budget_exhausted_count"] += 1
        if r.thinking_level:
            pr_row["_levels"].add(r.thinking_level.lower())
        if not pr_row["pull_request_id"] and r.pull_request_id:
            pr_row["pull_request_id"] = r.pull_request_id
        if _as_utc(r.started_at) >= pr_row["_latest_at"]:
            pr_row["_latest_at"] = _as_utc(r.started_at)
            pr_row["latest_run_id"] = r.id
            pr_row["latest_confidence_score"] = r.confidence_score

    earliest_kb_billed = _earliest_billed_kb_ids(session, {s.repo_id for s in kb_snaps})
    kb_tot_prompt = 0
    kb_tot_uncached = 0
    kb_tot_cached = 0
    kb_tot_output = 0
    kb_tot_thinking = 0
    kb_tot_uncached_usd = 0.0
    kb_tot_cached_usd = 0.0
    kb_tot_output_usd = 0.0
    kb_tot_thinking_usd = 0.0
    kb_tot_cache_savings_usd = 0.0
    kb_billed_count = 0
    kb_by_repo_map: dict[str, dict[str, Any]] = {}
    kb_snapshot_rows: list[dict[str, Any]] = []

    for snap in kb_snaps:
        bk = _bucket_key(snap.created_at, tz, gran)
        row = daily.setdefault(bk, _empty_bucket(bk))
        row["kb_cost_usd"] += snap.cost_usd
        row["kb_snapshots"] += 1
        rname = repo_map[snap.repo_id].full_name
        by_repo[rname]["kb_cost_usd"] += snap.cost_usd

        kusage = _kb_usage(snap)
        kbd = compute_cost_breakdown(kb_model, kusage)
        kind = _classify_kb_snapshot(snap, earliest_kb_billed)
        manifest = snap.manifest_json if isinstance(snap.manifest_json, dict) else {}
        domains = manifest.get("domains") if isinstance(manifest.get("domains"), list) else []
        domain_cnt = len(domains)
        if snap.cost_usd > 0:
            kb_billed_count += 1
        kb_tot_prompt += kusage.prompt_tokens
        kb_tot_uncached += kusage.uncached_prompt_tokens
        kb_tot_cached += kusage.cached_tokens
        kb_tot_output += kusage.output_tokens
        kb_tot_thinking += kusage.thinking_tokens
        kb_tot_uncached_usd += kbd.uncached_input_usd
        kb_tot_cached_usd += kbd.cached_input_usd
        kb_tot_output_usd += kbd.output_usd
        kb_tot_thinking_usd += kbd.thinking_usd
        kb_tot_cache_savings_usd += kbd.cache_savings_usd

        snap_at = _as_utc(snap.created_at)
        krepo = kb_by_repo_map.setdefault(
            rname,
            {
                "repository": rname,
                "snapshots": 0,
                "billed_snapshots": 0,
                "domain_count": domain_cnt,
                "latest_commit_sha": snap.commit_sha,
                "latest_commit_url": _github_commit_url(rname, snap.commit_sha),
                "latest_created_at": snap_at.isoformat(),
                "_latest_at": snap_at,
                "prompt_tokens": 0,
                "uncached_prompt_tokens": 0,
                "cached_tokens": 0,
                "output_tokens": 0,
                "thinking_tokens": 0,
                "cost_usd": 0.0,
            },
        )
        krepo["snapshots"] += 1
        if snap.cost_usd > 0:
            krepo["billed_snapshots"] += 1
        krepo["prompt_tokens"] += kusage.prompt_tokens
        krepo["uncached_prompt_tokens"] += kusage.uncached_prompt_tokens
        krepo["cached_tokens"] += kusage.cached_tokens
        krepo["output_tokens"] += kusage.output_tokens
        krepo["thinking_tokens"] += kusage.thinking_tokens
        krepo["cost_usd"] += snap.cost_usd
        if snap_at >= krepo["_latest_at"]:
            krepo["_latest_at"] = snap_at
            krepo["domain_count"] = domain_cnt
            krepo["latest_commit_sha"] = snap.commit_sha
            krepo["latest_commit_url"] = _github_commit_url(rname, snap.commit_sha)
            krepo["latest_created_at"] = snap_at.isoformat()

        if len(kb_snapshot_rows) < 50:
            kb_snapshot_rows.append(
                {
                    "id": snap.id,
                    "repository": rname,
                    "kind": kind,
                    "is_current": snap.is_current,
                    "tier": str(manifest.get("tier") or repo_map[snap.repo_id].kb_tier or ""),
                    "domain_count": domain_cnt,
                    "version_id": snap.version_id,
                    "commit_sha": snap.commit_sha,
                    "commit_url": _github_commit_url(rname, snap.commit_sha),
                    "prompt_tokens": kusage.prompt_tokens,
                    "uncached_prompt_tokens": kusage.uncached_prompt_tokens,
                    "cached_tokens": kusage.cached_tokens,
                    "output_tokens": kusage.output_tokens,
                    "thinking_tokens": kusage.thinking_tokens,
                    "cache_hit_pct": round(kusage.cache_hit_rate * 100.0, 1)
                    if kusage.prompt_tokens > 0
                    else None,
                    "cost_usd": round(snap.cost_usd, 4),
                    "cost_breakdown": kbd.to_dict(digits=4),
                    "created_at": snap_at.isoformat(),
                }
            )

    kb_by_repository = [
        {
            "repository": kr["repository"],
            "snapshots": kr["snapshots"],
            "billed_snapshots": kr["billed_snapshots"],
            "domain_count": kr["domain_count"],
            "latest_commit_sha": kr["latest_commit_sha"],
            "latest_commit_url": kr["latest_commit_url"],
            "latest_created_at": kr["latest_created_at"],
            "prompt_tokens": kr["prompt_tokens"],
            "uncached_prompt_tokens": kr["uncached_prompt_tokens"],
            "cached_tokens": kr["cached_tokens"],
            "output_tokens": kr["output_tokens"],
            "thinking_tokens": kr["thinking_tokens"],
            "cache_hit_pct": round((kr["cached_tokens"] / kr["prompt_tokens"]) * 100.0, 1)
            if kr["prompt_tokens"] > 0
            else None,
            "cost_usd": round(kr["cost_usd"], 4),
        }
        for kr in sorted(
            kb_by_repo_map.values(),
            key=lambda x: (-x["cost_usd"], -x["snapshots"], x["repository"]),
        )
    ]

    eval_review_cost = 0.0
    eval_judge_cost = 0.0
    for ec, jc, er_created_at in eval_rows:
        eval_review_cost += ec
        eval_judge_cost += jc
        bk = _bucket_key(er_created_at, tz, gran)
        row = daily.setdefault(bk, _empty_bucket(bk))
        row["eval_cost_usd"] += ec + jc

    audit_cost = 0.0
    for ac, ar_created_at in audit_run_rows:
        audit_cost += ac
        bk = _bucket_key(ar_created_at, tz, gran)
        row = daily.setdefault(bk, _empty_bucket(bk))
        row["audit_cost_usd"] += ac
    for ac, aj_created_at in autofix_job_rows:
        audit_cost += ac
        bk = _bucket_key(aj_created_at, tz, gran)
        row = daily.setdefault(bk, _empty_bucket(bk))
        row["audit_cost_usd"] += ac

    series = []
    running_total = 0.0
    running_review = 0.0
    running_kb = 0.0
    running_cli_weekly = 0.0
    for bk in sorted(daily):
        row = daily[bk]
        p = row["prompt_tokens"]
        cp = row["cli_prompt_tokens"]
        b_review_total = row["review_cost_usd"] + row["shadow_and_failed_cost_usd"]
        bucket_total = b_review_total + row["kb_cost_usd"] + row["eval_cost_usd"] + row["audit_cost_usd"]
        running_total += bucket_total
        running_review += b_review_total
        running_kb += row["kb_cost_usd"]
        cli_wk = row["cli_weekly_usage_pct"] if row["_has_cli_pct"] else 0.0
        running_cli_weekly += cli_wk
        b_cnt = row["bisect_runs"]
        api_cnt = row["api_runs"]
        cli_cnt = row["cli_runs"]
        cli_act = row["cli_active_runs"]
        series.append(
            {
                "bucket": bk,
                "runs": row["runs"],
                "bisect_runs": b_cnt,
                "api_runs": api_cnt,
                "cli_runs": cli_cnt,
                "cli_active_runs": cli_act,
                "review_cost_usd": round(row["review_cost_usd"], 4),
                "shadow_and_failed_cost_usd": round(row["shadow_and_failed_cost_usd"], 4),
                "cli_weekly_usage_pct": round(cli_wk, 2),
                "cli_cumulative_weekly_usage_pct": round(running_cli_weekly, 2),
                "cli_avg_weekly_pct_per_run": round(cli_wk / cli_act, 2)
                if (cli_act > 0 and row["_has_cli_pct"])
                else None,
                "cli_5h_usage_pct": round(row["cli_5h_usage_pct"], 2),
                "cli_equivalent_api_usd": round(row["cli_equivalent_api_usd"], 4),
                "cli_cache_hit_pct": round((row["cli_cached_tokens"] / cp) * 100.0, 1)
                if cp > 0
                else None,
                "kb_cost_usd": round(row["kb_cost_usd"], 4),
                "kb_snapshots": row["kb_snapshots"],
                "eval_cost_usd": round(row["eval_cost_usd"], 4),
                "audit_cost_usd": round(row["audit_cost_usd"], 4),
                "total_cost_usd": round(bucket_total, 4),
                "cumulative_cost_usd": round(running_total, 4),
                "review_cumulative_cost_usd": round(running_review, 4),
                "kb_cumulative_cost_usd": round(running_kb, 4),
                "avg_cost_per_run_usd": round(b_review_total / api_cnt, 4) if api_cnt > 0 else None,
                "uncached_input_cost_usd": round(row["uncached_input_cost_usd"], 4),
                "cached_input_cost_usd": round(row["cached_input_cost_usd"], 4),
                "output_cost_usd": round(row["output_cost_usd"], 4),
                "thinking_cost_usd": round(row["thinking_cost_usd"], 4),
                "cache_savings_usd": round(row["cache_savings_usd"], 4),
                "greptile_equivalent_usd": round(row["greptile_equivalent_usd"], 2),
                "cache_hit_pct": round((row["cached_tokens"] / p) * 100.0, 1) if p > 0 else None,
            }
        )

    kb_cost = sum(s.cost_usd for s in kb_snaps)
    eval_cost = eval_review_cost + eval_judge_cost
    completed_bisect_runs = [r for r in runs if r.source == "bisect"]
    billed_review_cost = completed_live_cost + shadow_cost + failed_cost
    has_billed = len(api_bisect_runs) > 0
    has_completed_api = api_completed_runs > 0
    has_completed_bisect = len(completed_bisect_runs) > 0
    greptile_equiv = len(completed_bisect_runs) * greptile_credit_usd
    sorted_lat = sorted(latencies)
    p50 = round(statistics.median(sorted_lat), 2) if sorted_lat else None
    p90_raw = _percentile(sorted_lat, 0.9)
    p90 = round(p90_raw, 2) if p90_raw is not None else None
    sorted_costs = sorted(billed_run_costs)
    api_findings = [f for f in bisect_findings if f.run_id not in cli_run_ids]
    cli_findings = [f for f in bisect_findings if f.run_id in cli_run_ids]
    addressed_bisect = sum(1 for f in bisect_findings if f.status == "addressed")
    addressed_api = sum(1 for f in api_findings if f.status == "addressed")
    addressed_cli = sum(1 for f in cli_findings if f.status == "addressed")
    total_api_spend = billed_review_cost + kb_cost + eval_cost + audit_cost

    top_prs_raw = sorted(
        pr_rollups.values(),
        key=lambda x: (-(x["total_cost_usd"] + x["cli_equivalent_api_usd"]), -x["rounds"]),
    )[:15]
    cli_top_prs_raw = sorted(
        (x for x in pr_rollups.values() if x["cli_rounds"] > 0),
        key=lambda x: (-x["cli_equivalent_api_usd"], -x["cli_rounds"]),
    )[:15]
    cli_active_ids = {r.id for r in cli_active_run_rows}
    expensive_raw = sorted(
        (
            r
            for r in all_bisect_runs
            if (not run_cli_meta[r.id]["is_cli_plan"]) or r.id in cli_active_ids
        ),
        key=lambda r: (-r.cost_usd, -_as_utc(r.started_at).timestamp()),
    )[:20]
    cli_top_runs_raw = sorted(
        cli_active_run_rows, key=lambda r: (-r.cost_usd, -_as_utc(r.started_at).timestamp())
    )[:20]
    cli_timeline_raw = sorted(
        cli_active_run_rows, key=lambda r: (_as_utc(r.started_at).timestamp(), r.id)
    )[-30:]
    pr_ids_needed = (
        {x["pull_request_id"] for x in (*top_prs_raw, *cli_top_prs_raw) if x["pull_request_id"]}
        | {
            r.pull_request_id
            for r in (*expensive_raw, *cli_top_runs_raw, *cli_timeline_raw)
            if r.pull_request_id
        }
    )
    pr_pairs_needed = (
        {(x["repo_id"], x["pr_number"]) for x in (*top_prs_raw, *cli_top_prs_raw)}
        | {
            (r.repo_id, r.pr_number)
            for r in (*expensive_raw, *cli_top_runs_raw, *cli_timeline_raw)
        }
    )
    pr_by_id, pr_by_pair = _load_pr_meta(session, pr_ids=pr_ids_needed, repo_pr_pairs=pr_pairs_needed)

    effort_order = {"low": 0, "medium": 1, "high": 2, "xhigh": 3, "unspecified": 4}
    effort_rows = []
    for level, ef in sorted(
        by_effort.items(),
        key=lambda x: (effort_order.get(x[0], 9), -(x[1]["cost_usd"] + x[1]["cli_equivalent_api_usd"])),
    ):
        sc = sorted(ef["costs"])
        sl = sorted(ef["latencies"])
        sl_api = sorted(ef["api_latencies"])
        sl_cli = sorted(ef["cli_latencies"])
        scw = sorted(ef["cli_weekly_pcts"])
        ep90 = _percentile(sc, 0.9)
        cp90 = _percentile(scw, 0.9)
        api_c = ef["api_runs"]
        cli_c = ef["cli_runs"]
        cli_act = ef["cli_active_runs"]
        active_effort_runs = api_c + cli_act
        effort_rows.append(
            {
                "thinking_level": level,
                "runs": ef["runs"],
                "api_runs": api_c,
                "cli_runs": cli_c,
                "cli_active_runs": cli_act,
                "avg_turns": round(ef["turns"] / active_effort_runs, 1) if active_effort_runs else 0.0,
                "api_avg_turns": round(ef["api_turns"] / api_c, 1) if api_c else None,
                "cli_avg_turns": round(ef["cli_turns"] / cli_act, 1) if cli_act else None,
                "avg_latency_s": round(statistics.mean(sl), 1) if sl else None,
                "api_avg_latency_s": round(statistics.mean(sl_api), 1) if sl_api else None,
                "cli_avg_latency_s": round(statistics.mean(sl_cli), 1) if sl_cli else None,
                "cache_hit_pct": round((ef["cached_tokens"] / ef["prompt_tokens"]) * 100.0, 1)
                if ef["prompt_tokens"] > 0
                else None,
                "api_cache_hit_pct": round(
                    (ef["api_cached_tokens"] / ef["api_prompt_tokens"]) * 100.0, 1
                )
                if ef["api_prompt_tokens"] > 0
                else None,
                "cli_cache_hit_pct": round(
                    (ef["cli_cached_tokens"] / ef["cli_prompt_tokens"]) * 100.0, 1
                )
                if ef["cli_prompt_tokens"] > 0
                else None,
                "cost_usd": round(ef["cost_usd"], 4),
                "avg_cost_per_run_usd": round(ef["cost_usd"] / api_c, 4) if api_c > 0 else 0.0,
                "p90_cost_per_run_usd": round(ep90, 4) if ep90 is not None else None,
                "cli_weekly_usage_pct": round(ef["cli_weekly_usage_pct"], 2)
                if ef["_has_cli_pct"]
                else None,
                "cli_avg_weekly_pct_per_run": round(ef["cli_weekly_usage_pct"] / cli_act, 2)
                if (ef["_has_cli_pct"] and cli_act > 0)
                else None,
                "cli_p90_weekly_pct_per_run": round(cp90, 2) if cp90 is not None else None,
                "cli_5h_usage_pct": round(ef["cli_5h_usage_pct"], 2)
                if ef["_has_cli_5h_pct"]
                else None,
                "cli_equivalent_api_usd": round(ef["cli_equivalent_api_usd"], 4) if cli_c > 0 else 0.0,
                "cache_savings_usd": round(ef["cache_savings_usd"], 4),
                "budget_exhausted_runs": ef["budget_exhausted_runs"],
            }
        )

    def _model_provider_label(model_name: str) -> str:
        cleaned = (model_name or "").strip().lower()
        if cleaned.startswith("models/"):
            cleaned = cleaned.removeprefix("models/")
        if not cleaned or cleaned == "unknown":
            return "other"
        if cleaned.startswith(("anthropic/", "claude")):
            return "anthropic"
        if cleaned.startswith(("openai/", "gpt-", "gpt4", "gpt5", "gpt6", "chatgpt")) or (
            len(cleaned) >= 2
            and cleaned[:2] in ("o1", "o3", "o4")
            and (len(cleaned) == 2 or cleaned[2] in "._:-")
        ):
            return "openai"
        if cleaned.startswith(("google/", "gemini")):
            return "gemini"
        return "other"

    model_rows = [
        {
            "model": m,
            "provider": _model_provider_label(m),
            "runs": bm["runs"],
            "api_runs": bm["api_runs"],
            "cli_runs": bm["cli_runs"],
            "cli_active_runs": bm["cli_active_runs"],
            "prompt_tokens": bm["prompt_tokens"],
            "cached_tokens": bm["cached_tokens"],
            "output_tokens": bm["output_tokens"],
            "thinking_tokens": bm["thinking_tokens"],
            "cache_hit_pct": round((bm["cached_tokens"] / bm["prompt_tokens"]) * 100.0, 1)
            if bm["prompt_tokens"] > 0
            else None,
            "cli_cache_hit_pct": round((bm["cli_cached_tokens"] / bm["cli_prompt_tokens"]) * 100.0, 1)
            if bm["cli_prompt_tokens"] > 0
            else None,
            "cost_usd": round(bm["cost_usd"], 4),
            "avg_cost_per_run_usd": round(bm["cost_usd"] / bm["api_runs"], 4)
            if bm["api_runs"] > 0
            else 0.0,
            "cli_weekly_usage_pct": round(bm["cli_weekly_usage_pct"], 2)
            if bm["_has_cli_pct"]
            else None,
            "cli_avg_weekly_pct_per_run": round(
                bm["cli_weekly_usage_pct"] / bm["cli_active_runs"], 2
            )
            if (bm["_has_cli_pct"] and bm["cli_active_runs"] > 0)
            else None,
            "cli_5h_usage_pct": round(bm["cli_5h_usage_pct"], 2) if bm["_has_cli_5h_pct"] else None,
            "cli_equivalent_api_usd": round(bm["cli_equivalent_api_usd"], 4)
            if bm["cli_runs"] > 0
            else 0.0,
            "cache_savings_usd": round(bm["cache_savings_usd"], 4),
        }
        for m, bm in sorted(
            by_model.items(),
            key=lambda x: (-(x[1]["cost_usd"] + x[1]["cli_equivalent_api_usd"]), -x[1]["runs"]),
        )
    ]

    repo_rows = []
    for repo, vals in sorted(
        by_repo.items(),
        key=lambda x: (
            x[1]["bisect_runs"] > 0,
            x[1]["cost_usd"] + x[1]["kb_cost_usd"] + x[1]["cli_equivalent_api_usd"],
            x[1]["runs"],
        ),
        reverse=True,
    ):
        pr_cnt = len(vals["_prs"])
        api_pr_cnt = len(vals["_api_prs"])
        cli_pr_cnt = len(vals["_cli_prs"])
        bc = vals["bisect_runs"]
        api_c = vals["api_runs"]
        cli_c = vals["cli_runs"]
        cli_act = vals["cli_active_runs"]
        repo_rows.append(
            {
                "repository": repo,
                "runs": vals["runs"],
                "bisect_runs": bc,
                "api_runs": api_c,
                "cli_runs": cli_c,
                "cli_active_runs": cli_act,
                "prs_reviewed": pr_cnt,
                "cli_prs_reviewed": cli_pr_cnt,
                "findings": vals["findings"],
                "budget_exhausted_runs": vals["budget_exhausted_runs"],
                "prompt_tokens": vals["prompt_tokens"],
                "uncached_prompt_tokens": vals["uncached_prompt_tokens"],
                "cached_tokens": vals["cached_tokens"],
                "output_tokens": vals["output_tokens"],
                "thinking_tokens": vals["thinking_tokens"],
                "cost_usd": round(vals["cost_usd"], 4) if api_c > 0 else None,
                "kb_cost_usd": round(vals["kb_cost_usd"], 4),
                "total_cost_usd": round(vals["cost_usd"] + vals["kb_cost_usd"], 4)
                if (api_c > 0 or vals["kb_cost_usd"] > 0)
                else None,
                "avg_cost_per_run_usd": round(vals["cost_usd"] / api_c, 4) if api_c > 0 else None,
                "cost_per_pr_usd": round(vals["cost_usd"] / api_pr_cnt, 4) if api_pr_cnt > 0 else None,
                "cli_weekly_usage_pct": round(vals["cli_weekly_usage_pct"], 2)
                if vals["_has_cli_pct"]
                else None,
                "cli_avg_weekly_pct_per_run": round(vals["cli_weekly_usage_pct"] / cli_act, 2)
                if (vals["_has_cli_pct"] and cli_act > 0)
                else None,
                "cli_weekly_pct_per_pr": round(vals["cli_weekly_usage_pct"] / cli_pr_cnt, 2)
                if (vals["_has_cli_pct"] and cli_pr_cnt > 0)
                else None,
                "cli_5h_usage_pct": round(vals["cli_5h_usage_pct"], 2)
                if vals["_has_cli_5h_pct"]
                else None,
                "cli_equivalent_api_usd": round(vals["cli_equivalent_api_usd"], 4)
                if cli_c > 0
                else 0.0,
                "uncached_input_cost_usd": round(vals["uncached_input_cost_usd"], 4) if api_c > 0 else None,
                "cached_input_cost_usd": round(vals["cached_input_cost_usd"], 4) if api_c > 0 else None,
                "output_cost_usd": round(vals["output_cost_usd"], 4) if api_c > 0 else None,
                "thinking_cost_usd": round(vals["thinking_cost_usd"], 4) if api_c > 0 else None,
                "cache_savings_usd": round(vals["cache_savings_usd"], 4) if api_c > 0 else None,
                "cache_hit_pct": round((vals["cached_tokens"] / vals["prompt_tokens"]) * 100.0, 1)
                if vals["prompt_tokens"] > 0
                else None,
                "cli_cache_hit_pct": round(
                    (vals["cli_cached_tokens"] / vals["cli_prompt_tokens"]) * 100.0, 1
                )
                if vals["cli_prompt_tokens"] > 0
                else None,
            }
        )

    user_rows = [
        {
            "login": login,
            "runs": v["runs"],
            "bisect_runs": v["bisect_runs"],
            "api_runs": v["api_runs"],
            "cli_runs": v["cli_runs"],
            "cli_active_runs": v["cli_active_runs"],
            "cost_usd": round(v["cost_usd"], 4) if v["api_runs"] > 0 else None,
            "avg_cost_per_run_usd": round(v["cost_usd"] / v["api_runs"], 4)
            if v["api_runs"] > 0
            else None,
            "cli_weekly_usage_pct": round(v["cli_weekly_usage_pct"], 2) if v["_has_cli_pct"] else None,
            "cli_avg_weekly_pct_per_run": round(
                v["cli_weekly_usage_pct"] / v["cli_active_runs"], 2
            )
            if (v["_has_cli_pct"] and v["cli_active_runs"] > 0)
            else None,
            "cli_5h_usage_pct": round(v["cli_5h_usage_pct"], 2) if v["_has_cli_5h_pct"] else None,
            "cli_equivalent_api_usd": round(v["cli_equivalent_api_usd"], 4)
            if v["cli_runs"] > 0
            else 0.0,
            "prompt_tokens": v["prompt_tokens"],
            "cached_tokens": v["cached_tokens"],
            "output_tokens": v["output_tokens"],
            "thinking_tokens": v["thinking_tokens"],
            "cache_hit_pct": round((v["cached_tokens"] / v["prompt_tokens"]) * 100.0, 1)
            if v["prompt_tokens"] > 0
            else None,
            "cli_cache_hit_pct": round(
                (v["cli_cached_tokens"] / v["cli_prompt_tokens"]) * 100.0, 1
            )
            if v["cli_prompt_tokens"] > 0
            else None,
            "cache_savings_usd": round(v["cache_savings_usd"], 4) if v["api_runs"] > 0 else None,
        }
        for login, v in sorted(
            by_user.items(),
            key=lambda x: (
                x[1]["bisect_runs"] > 0,
                x[1]["cost_usd"] + x[1]["cli_equivalent_api_usd"],
                x[1]["runs"],
            ),
            reverse=True,
        )
    ]

    def _serialize_pr_rollup(x: dict[str, Any]) -> dict[str, Any]:
        meta = pr_by_id.get(x["pull_request_id"] or -1) or pr_by_pair.get(
            (x["repo_id"], x["pr_number"]), ("", "")
        )
        api_r = x["api_rounds"]
        cli_r = x["cli_rounds"]
        return {
            "repository": x["repository"],
            "pr_number": x["pr_number"],
            "pr_title": meta[0],
            "pr_url": github_pr_url(x["repository"], x["pr_number"], meta[1]),
            "pr_author": x["pr_author"],
            "rounds": x["rounds"],
            "api_rounds": api_r,
            "cli_rounds": cli_r,
            "is_cli_only": cli_r > 0 and api_r == 0,
            "findings": x["findings"],
            "latest_run_id": x["latest_run_id"],
            "latest_confidence_score": x["latest_confidence_score"],
            "budget_exhausted_count": x["budget_exhausted_count"],
            "thinking_levels": sorted(x["_levels"], key=lambda lv: effort_order.get(lv, 9)),
            "cache_hit_pct": round((x["cached_tokens"] / x["prompt_tokens"]) * 100.0, 1)
            if x["prompt_tokens"] > 0
            else None,
            "total_cost_usd": round(x["total_cost_usd"], 4),
            "avg_cost_per_round_usd": round(x["total_cost_usd"] / api_r, 4) if api_r > 0 else 0.0,
            "cli_weekly_usage_pct": round(x["cli_weekly_usage_pct"], 2) if x["_has_cli_pct"] else None,
            "cli_avg_weekly_pct_per_round": round(x["cli_weekly_usage_pct"] / cli_r, 2)
            if (x["_has_cli_pct"] and cli_r > 0)
            else None,
            "cli_5h_usage_pct": round(x["cli_5h_usage_pct"], 2) if x["_has_cli_5h_pct"] else None,
            "cli_equivalent_api_usd": round(x["cli_equivalent_api_usd"], 4) if cli_r > 0 else 0.0,
            "cache_savings_usd": round(x["cache_savings_usd"], 4),
            "last_run_at": x["_latest_at"].isoformat(),
        }

    def _serialize_expensive_run(r: _LightRun) -> dict[str, Any]:
        rname = repo_map[r.repo_id].full_name
        meta = pr_by_id.get(r.pull_request_id or -1) or pr_by_pair.get((r.repo_id, r.pr_number), ("", ""))
        cli = run_cli_meta[r.id]
        is_cli = cli["is_cli_plan"]
        return {
            "id": r.id,
            "repository": rname,
            "pr_number": r.pr_number,
            "pr_title": meta[0],
            "pr_url": github_pr_url(rname, r.pr_number, meta[1]),
            "pr_author": r.pr_author_login,
            "triggered_by": r.triggered_by,
            "round_number": r.round_number,
            "status": r.status,
            "shadow_mode": r.shadow_mode,
            "backend": r.backend,
            "billing_mode": cli["billing_mode"],
            "is_cli_plan": is_cli,
            "model": r.model,
            "thinking_level": r.thinking_level,
            "turns_used": r.turns_used,
            "budget_exhausted": r.budget_exhausted,
            "confidence_score": r.confidence_score,
            "findings_count": findings_by_run.get(r.id, 0),
            "latency_ms": r.latency_ms,
            "prompt_tokens": r.prompt_tokens,
            "cached_tokens": r.cached_tokens,
            "output_tokens": r.output_tokens,
            "thinking_tokens": r.thinking_tokens,
            "cache_hit_pct": round((r.cached_tokens / r.prompt_tokens) * 100.0, 1)
            if r.prompt_tokens > 0
            else None,
            "cost_usd": 0.0 if is_cli else round(r.cost_usd, 4),
            "equivalent_api_usd": round(r.cost_usd, 4),
            "cli_weekly_usage_pct": round(cli["cli_weekly_usage_pct"], 2)
            if cli["cli_weekly_usage_pct"] is not None
            else None,
            "cli_5h_usage_pct": round(cli["cli_5h_usage_pct"], 2)
            if cli["cli_5h_usage_pct"] is not None
            else None,
            "cli_usage_method": cli["cli_usage_method"],
            "cost_breakdown": run_breakdowns[r.id],
            "started_at": _as_utc(r.started_at).isoformat(),
        }

    top_prs = [_serialize_pr_rollup(x) for x in top_prs_raw]
    cli_top_prs = [_serialize_pr_rollup(x) for x in cli_top_prs_raw]
    expensive_runs = [_serialize_expensive_run(r) for r in expensive_raw]
    cli_top_runs = [_serialize_expensive_run(r) for r in cli_top_runs_raw]
    cli_run_timeline = [
        {
            **_serialize_expensive_run(r),
            "label": f"#{r.pr_number}" + (f" r{r.round_number}" if r.round_number > 1 else ""),
            "latency_s": round(r.latency_ms / 1000.0, 1) if r.latency_ms is not None else None,
        }
        for r in cli_timeline_raw
    ]

    budget_snapshot = _compute_org_budget_snapshot(
        session,
        daily_budget_usd=daily_budget_usd,
        monthly_budget_usd=monthly_budget_usd,
        max_cost_usd_per_run=max_cost_usd_per_run,
        org_repo_ids=org_repo_ids,
        org_repo_names=org_repo_names,
    )
    today_kb_utc_usd = float(budget_snapshot["today_kb_utc_usd"])
    prev_kb_cost = round(prev_kb_cost_raw, 4) if prev_kb_cost_raw > 0 else None
    p90_cost_raw = _percentile(sorted_costs, 0.9)
    sorted_cli_w = sorted(cli_weekly_pct_vals)
    cli_p90_w = _percentile(sorted_cli_w, 0.9)
    sorted_cli_lat = sorted(cli_latencies)
    cli_p90_lat = _percentile(sorted_cli_lat, 0.9)
    sorted_api_lat = sorted(api_latencies)
    api_p90_lat = _percentile(sorted_api_lat, 0.9)
    has_cli_w = len(cli_weekly_pct_vals) > 0
    has_cli_h = len(cli_5h_pct_vals) > 0
    cli_runs_total = len(cli_bisect_runs)
    avg_cli_wk = (cli_weekly_pct_total / len(cli_weekly_pct_vals)) if has_cli_w else None
    cur_week_avg_cli_wk = (
        (cli_cur_week_usage_pct / cli_cur_week_pct_count) if cli_cur_week_pct_count > 0 else None
    )
    pace_avg_cli_wk = cur_week_avg_cli_wk if cli_cur_week_pct_count >= 3 else avg_cli_wk
    avg_cli_5h = (cli_5h_pct_total / len(cli_5h_pct_vals)) if has_cli_h else None

    live_w_bucket = (live_agy_quota or {}).get("weekly") if isinstance(live_agy_quota, dict) else None
    live_h_bucket = (live_agy_quota or {}).get("five_hour") if isinstance(live_agy_quota, dict) else None
    est_weekly_runs_left: int | None = None
    est_5h_runs_left: int | None = None
    weekly_rem_equiv_usd: float | None = None
    five_h_rem_equiv_usd: float | None = None
    if isinstance(live_w_bucket, dict):
        rem_w_pct = float(live_w_bucket.get("remaining_pct") or 0.0)
        rem_w_frac = float(live_w_bucket.get("remaining_fraction") or 0.0)
        if pace_avg_cli_wk is not None and pace_avg_cli_wk > 0:
            est_weekly_runs_left = int(rem_w_pct // pace_avg_cli_wk)
        if cli_cal and cli_cal.get("weekly_capacity_usd_equiv"):
            weekly_rem_equiv_usd = round(rem_w_frac * float(cli_cal["weekly_capacity_usd_equiv"]), 2)
    if isinstance(live_h_bucket, dict):
        rem_h_pct = float(live_h_bucket.get("remaining_pct") or 0.0)
        rem_h_frac = float(live_h_bucket.get("remaining_fraction") or 0.0)
        if avg_cli_5h is not None and avg_cli_5h > 0:
            est_5h_runs_left = int(rem_h_pct // avg_cli_5h)
        if cli_cal and cli_cal.get("five_hour_capacity_usd_equiv"):
            five_h_rem_equiv_usd = round(
                rem_h_frac * float(cli_cal["five_hour_capacity_usd_equiv"]), 2
            )

    return {
        "budget": budget_snapshot,
        "cli_quota": {
            "live": live_agy_quota,
            "calibration": cli_cal,
            "runway": {
                "est_weekly_runs_remaining": est_weekly_runs_left,
                "est_5h_runs_remaining": est_5h_runs_left,
                "weekly_remaining_equiv_usd": weekly_rem_equiv_usd,
                "five_hour_remaining_equiv_usd": five_h_rem_equiv_usd,
            },
            "totals": {
                "runs": cli_runs_total,
                "active_runs": cli_active_runs,
                "completed_runs": cli_completed_runs,
                "shadow_runs": cli_shadow_runs,
                "failed_runs": cli_failed_runs,
                "current_week_start": weekly_window_start.isoformat()
                if weekly_window_start is not None
                else None,
                "current_week_runs": cli_cur_week_runs,
                "current_week_usage_pct": round(cli_cur_week_usage_pct, 2)
                if cli_cur_week_pct_count > 0
                else None,
                "current_week_avg_pct_per_run": round(cur_week_avg_cli_wk, 2)
                if cur_week_avg_cli_wk is not None
                else None,
                "current_week_equivalent_api_usd": round(cli_cur_week_equiv_usd, 4),
                "prior_weeks_runs": cli_prior_weeks_runs,
                "prior_weeks_usage_pct": round(cli_prior_weeks_usage_pct, 2)
                if cli_prior_weeks_pct_count > 0
                else None,
                "prior_weeks_equivalent_api_usd": round(cli_prior_weeks_equiv_usd, 4),
                "prs_reviewed": len(cli_pr_keys),
                "findings_count": len(cli_findings),
                "addressed_findings_count": addressed_cli,
                "weekly_usage_pct": round(cli_weekly_pct_total, 2) if has_cli_w else None,
                "five_hour_usage_pct": round(cli_5h_pct_total, 2) if has_cli_h else None,
                "avg_weekly_pct_per_run": round(avg_cli_wk, 2) if avg_cli_wk is not None else None,
                "p50_weekly_pct_per_run": round(statistics.median(sorted_cli_w), 2)
                if sorted_cli_w
                else None,
                "p90_weekly_pct_per_run": round(cli_p90_w, 2) if cli_p90_w is not None else None,
                "max_weekly_pct_per_run": round(sorted_cli_w[-1], 2) if sorted_cli_w else None,
                "weekly_pct_per_reviewed_pr": round(cli_weekly_pct_total / len(cli_pr_keys), 2)
                if (has_cli_w and cli_pr_keys)
                else None,
                "weekly_pct_per_finding": round(cli_completed_weekly_pct / len(cli_findings), 2)
                if (has_cli_w and cli_completed_runs > 0 and cli_findings)
                else None,
                "weekly_pct_per_addressed_finding": round(cli_completed_weekly_pct / addressed_cli, 2)
                if (has_cli_w and cli_completed_runs > 0 and addressed_cli > 0)
                else None,
                "avg_5h_pct_per_run": round(avg_cli_5h, 2) if avg_cli_5h is not None else None,
                "equivalent_api_usd": round(cli_equiv_usd, 4),
                "completed_equivalent_api_usd": round(cli_completed_equiv_usd, 4),
                "avg_turns_per_run": round(cli_turns / cli_active_runs, 1)
                if cli_active_runs > 0
                else None,
                "p50_latency_s": round(statistics.median(sorted_cli_lat), 2) if sorted_cli_lat else None,
                "p90_latency_s": round(cli_p90_lat, 2) if cli_p90_lat is not None else None,
                "prompt_tokens": cli_prompt,
                "uncached_prompt_tokens": cli_uncached,
                "cached_tokens": cli_cached,
                "output_tokens": cli_output,
                "thinking_tokens": cli_thinking,
                "uncached_input_equiv_usd": round(cli_uncached_usd, 4),
                "cached_input_equiv_usd": round(cli_cached_usd, 4),
                "output_equiv_usd": round(cli_output_usd, 4),
                "thinking_equiv_usd": round(cli_thinking_usd, 4),
                "cache_savings_equiv_usd": round(cli_cache_savings_usd, 4) if cli_active_runs > 0 else None,
                "cache_hit_pct": round((cli_cached / cli_prompt) * 100.0, 1) if cli_prompt > 0 else None,
            },
            "run_timeline": cli_run_timeline,
            "top_prs": cli_top_prs,
            "top_runs": cli_top_runs,
        },
        "kb": {
            "totals": {
                "snapshots": len(kb_snaps),
                "billed_snapshots": kb_billed_count,
                "repos_indexed": len(kb_by_repo_map),
                "cost_usd": round(kb_cost, 4),
                "prior_cost_usd": prev_kb_cost,
                "cost_delta_pct": _pct_delta(round(kb_cost, 4) if kb_billed_count > 0 else None, prev_kb_cost),
                "avg_cost_per_billed_snapshot_usd": round(kb_cost / kb_billed_count, 4)
                if kb_billed_count > 0
                else None,
                "prompt_tokens": kb_tot_prompt,
                "uncached_prompt_tokens": kb_tot_uncached,
                "cached_tokens": kb_tot_cached,
                "output_tokens": kb_tot_output,
                "thinking_tokens": kb_tot_thinking,
                "uncached_input_cost_usd": round(kb_tot_uncached_usd, 4),
                "cached_input_cost_usd": round(kb_tot_cached_usd, 4),
                "output_cost_usd": round(kb_tot_output_usd, 4),
                "thinking_cost_usd": round(kb_tot_thinking_usd, 4),
                "cache_savings_usd": round(kb_tot_cache_savings_usd, 4) if kb_billed_count > 0 else None,
                "cache_hit_pct": round((kb_tot_cached / kb_tot_prompt) * 100.0, 1)
                if kb_tot_prompt > 0
                else None,
                "today_utc_usd": round(today_kb_utc_usd, 4),
                "mtd_utc_usd": budget_snapshot["mtd_kb_usd"],
            },
            "schedule": _compute_kb_schedule_snapshot(
                session,
                kb_refresh_enabled=kb_refresh_enabled,
                kb_refresh_hour_utc=kb_refresh_hour_utc,
                kb_model=kb_model,
                org_repo_ids=org_repo_ids,
            ),
            "by_repository": kb_by_repository,
            "snapshots": kb_snapshot_rows,
        },
        "totals": {
            "runs": len(runs),
            "bisect_runs": len(completed_bisect_runs),
            "api_completed_runs": api_completed_runs,
            "billed_bisect_runs": len(api_bisect_runs),
            "cli_bisect_runs": cli_runs_total,
            "cli_active_runs": cli_active_runs,
            "api_failover_runs": api_failover_runs,
            "api_avg_turns_per_run": round(api_turns / len(api_bisect_runs), 1)
            if api_bisect_runs
            else None,
            "api_p50_latency_s": round(statistics.median(sorted_api_lat), 2)
            if sorted_api_lat
            else None,
            "api_p90_latency_s": round(api_p90_lat, 2) if api_p90_lat is not None else None,
            "api_cache_hit_pct": round((api_cached / api_prompt) * 100.0, 1)
            if api_prompt > 0
            else None,
            "shadow_runs": shadow_runs,
            "failed_runs": failed_runs,
            "kb_snapshots": len(kb_snaps),
            "kb_billed_snapshots": kb_billed_count,
            "eval_runs": len(eval_rows),
            "reference_review_cost_usd": round(completed_live_cost, 4) if has_completed_api else None,
            "billed_review_cost_usd": round(billed_review_cost, 4) if has_billed else None,
            "shadow_review_cost_usd": round(shadow_cost, 4),
            "failed_review_cost_usd": round(failed_cost, 4),
            "kb_cost_usd": round(kb_cost, 4),
            "eval_review_cost_usd": round(eval_review_cost, 4),
            "eval_judge_cost_usd": round(eval_judge_cost, 4),
            "eval_cost_usd": round(eval_cost, 4),
            "audit_runs": len(audit_run_rows),
            "audit_cost_usd": round(audit_cost, 4),
            "total_api_spend_usd": round(total_api_spend, 4)
            if (has_billed or kb_cost > 0 or eval_cost > 0 or audit_cost > 0)
            else None,
            "prior_review_cost_usd": prev_review_cost,
            "review_cost_delta_pct": _pct_delta(
                round(completed_live_cost, 4) if has_completed_api else None,
                prev_review_cost,
            ),
            "avg_cost_per_run_usd": round(billed_review_cost / len(api_bisect_runs), 4) if has_billed else None,
            "p50_cost_per_run_usd": round(statistics.median(sorted_costs), 4) if sorted_costs else None,
            "p90_cost_per_run_usd": round(p90_cost_raw, 4) if p90_cost_raw is not None else None,
            "max_cost_per_run_usd": round(sorted_costs[-1], 4) if sorted_costs else None,
            "prs_reviewed_by_bisect": len(pr_rollups),
            "api_prs_reviewed_by_bisect": len(api_pr_keys),
            "cost_per_reviewed_pr_usd": round(billed_review_cost / len(api_pr_keys), 4) if api_pr_keys else None,
            "findings_count": len(bisect_findings),
            "api_findings_count": len(api_findings),
            "addressed_findings_count": addressed_bisect,
            "cost_per_finding_usd": round(completed_live_cost / len(api_findings), 4)
            if (has_completed_api and api_findings)
            else None,
            "cost_per_addressed_finding_usd": round(completed_live_cost / addressed_api, 4)
            if (has_completed_api and addressed_api > 0)
            else None,
            "budget_exhausted_runs": budget_exhausted_runs,
            "avg_turns_per_run": round(tot_turns / (len(api_bisect_runs) + cli_active_runs), 1)
            if (len(api_bisect_runs) + cli_active_runs) > 0
            else None,
            "prompt_tokens": tot_prompt,
            "uncached_prompt_tokens": tot_uncached,
            "cached_tokens": tot_cached,
            "output_tokens": tot_output,
            "thinking_tokens": tot_thinking,
            "uncached_input_cost_usd": round(tot_uncached_usd, 4),
            "cached_input_cost_usd": round(tot_cached_usd, 4),
            "output_cost_usd": round(tot_output_usd, 4),
            "thinking_cost_usd": round(tot_thinking_usd, 4),
            "cache_savings_usd": round(tot_cache_savings_usd, 4) if has_billed else None,
            "estimated_savings_vs_greptile_usd": (
                round(greptile_equiv - completed_live_cost, 2) if has_completed_bisect else None
            ),
            "greptile_credit_usd": round(greptile_credit_usd, 2),
            "cache_hit_pct": round((tot_cached / tot_prompt) * 100.0, 1) if tot_prompt > 0 else None,
            "p50_latency_s": p50,
            "p90_latency_s": p90,
        },
        "series": series,
        "by_repository": repo_rows,
        "by_user": user_rows,
        "by_effort": effort_rows,
        "by_model": model_rows,
        "top_prs": top_prs,
        "expensive_runs": expensive_runs,
        "rates": all_model_rates_dict(),
    }
