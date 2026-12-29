"""Org-wide GitHub & code-review analytics queries mirroring Greptile's dashboard contract."""
from __future__ import annotations

import calendar
import statistics
import threading
import time
from collections import defaultdict
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from sqlalchemy import String, and_, case, cast, event, exists, func, literal, not_, or_, select
from sqlalchemy.orm import Session, defer

from roe_bisect.d1_dialect import (
    db_cache_scope,
    db_cache_scope_for_engine,
    execute_read_batch,
    is_d1_session,
)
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
    OrgMembership,
    PullRequest,
    Repo,
    RepoAuditRun,
    TeamMembership,
)
from roe_bisect.pr_context import compute_pr_merge_status
from roe_bisect.pricing import (
    TokenUsage,
    all_model_rates_dict,
    compute_cost_breakdown,
    lookup_rates,
)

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
    stored_weekly_pct: float | str | None
    stored_5h_pct: float | str | None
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
        id_stmts = [
            select(
                PullRequest.id,
                PullRequest.repo_id,
                PullRequest.number,
                PullRequest.title,
                PullRequest.url,
            ).where(PullRequest.id.in_(chunk))
            for chunk in _chunked_seq(pr_ids, 80)
        ]
        for res in execute_read_batch(session, id_stmts):
            for pid, rid, num, title, url in res.all():
                by_id[pid] = (title or "", url or "")
                by_pair[(rid, num)] = (title or "", url or "")
    missing_pairs = (repo_pr_pairs or set()) - set(by_pair.keys())
    if missing_pairs:
        by_repo_nums: dict[int, list[int]] = defaultdict(list)
        for rid, num in missing_pairs:
            by_repo_nums[rid].append(num)
        pair_stmts = [
            select(
                PullRequest.id,
                PullRequest.repo_id,
                PullRequest.number,
                PullRequest.title,
                PullRequest.url,
            ).where(PullRequest.repo_id == rid, PullRequest.number.in_(num_chunk))
            for rid, nums in by_repo_nums.items()
            for num_chunk in _chunked_seq(nums, 80)
        ]
        for res in execute_read_batch(session, pair_stmts):
            for pid, r_id, num, title, url in res.all():
                if (r_id, num) in missing_pairs:
                    by_id[pid] = (title or "", url or "")
                    by_pair[(r_id, num)] = (title or "", url or "")
    return by_id, by_pair


@dataclass(slots=True)
class _LightRepo:
    id: int
    full_name: str
    name: str
    kb_tier: str | None


@dataclass(slots=True)
class _LightKbSnapshot:
    id: int
    repo_id: int
    version_id: str | None
    commit_sha: str
    is_current: bool
    prompt_tokens: int
    cached_tokens: int
    output_tokens: int
    thinking_tokens: int
    cost_usd: float
    created_at: datetime
    tier: str
    domain_count: int


def _escape_like(value: str) -> str:
    return value.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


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
    org_id: int | None = None
    strict_multi_org: bool = False


_MAX_ANALYTICS_SPAN_DAYS = 1500.0
_MAX_HOURLY_GRANULARITY_DAYS = 14.0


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
    if span_days > _MAX_ANALYTICS_SPAN_DAYS:
        raise ValueError(
            f"Date range cannot exceed {int(_MAX_ANALYTICS_SPAN_DAYS)} days."
        )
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
        if gran == "hour" and span_days > _MAX_HOURLY_GRANULARITY_DAYS:
            raise ValueError(
                f"Hourly granularity is only supported for ranges up to {int(_MAX_HOURLY_GRANULARITY_DAYS)} days."
            )
    else:
        raise ValueError(f"Invalid granularity: {granularity!r}")
    return start_utc, end_utc, tz, gran


def _as_utc(dt: datetime) -> datetime:
    return dt.astimezone(UTC) if dt.tzinfo else dt.replace(tzinfo=UTC)


def _parse_sql_dt(val: Any) -> datetime | None:
    """Parse a SQLAlchemy DateTime value or raw SQLite ISO string returned by aggregate funcs."""
    if val is None:
        return None
    if isinstance(val, datetime):
        return _as_utc(val)
    if isinstance(val, str):
        text = val.strip()
        if not text:
            return None
        if text.endswith("Z"):
            text = text[:-1] + "+00:00"
        try:
            return _as_utc(datetime.fromisoformat(text))
        except ValueError:
            return None
    return None


def _is_whole_hour_tz(tz: ZoneInfo, start_utc: datetime, end_utc: datetime) -> bool:
    """Return True when `tz` has whole-hour UTC offsets across `[start_utc, end_utc]`."""
    mid_utc = start_utc + (end_utc - start_utc) / 2
    for sample in (start_utc, mid_utc, end_utc):
        off = sample.astimezone(tz).utcoffset()
        if off is None or int(off.total_seconds()) % 3600 != 0:
            return False
    return True


def _utc_hour_str_to_bucket(hour_str: str, tz: ZoneInfo, granularity: str) -> str:
    """Map SQLite `strftime('%Y-%m-%d %H', col)` UTC hour string to exact local bucket key."""
    # Format: "YYYY-MM-DD HH"
    dt = datetime(
        int(hour_str[0:4]),
        int(hour_str[5:7]),
        int(hour_str[8:10]),
        int(hour_str[11:13]),
        tzinfo=UTC,
    )
    return _bucket_key(dt, tz, granularity)


def _sql_is_cli_plan_expr() -> Any:
    """Strict 2-valued SQL predicate matching `is_cli_plan_run(backend, billing_mode, source)`.

    Uses `COALESCE` on all columns so `not_(_sql_is_cli_plan_expr())` never evaluates to SQL
    `UNKNOWN` (NULL) on legacy rows.
    """
    return and_(
        func.coalesce(BotReviewRun.source, "") == "bisect",
        func.coalesce(BotReviewRun.backend, "") == "agy",
        func.trim(func.coalesce(BotReviewRun.billing_mode, "")).not_in(
            ("agy_gemini_api", "api_payg")
        ),
    )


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


_ORG_REPOS_CACHE_TTL_SECONDS = 30.0
_ORG_REPOS_CACHE_LOCK = threading.Lock()
# (engine_scope, org_id_or_none, strict_multi_org) -> (expires_mono, list[_LightRepo])
_ORG_REPOS_CACHE: dict[tuple[int, int | None, bool], tuple[float, list[_LightRepo]]] = {}


def clear_analytics_repo_cache(scope_id: int | None = None) -> None:
    """Clear process-local cached org repo maps used by analytics scope resolution."""
    with _ORG_REPOS_CACHE_LOCK:
        if scope_id is None:
            _ORG_REPOS_CACHE.clear()
        else:
            stale = [k for k in _ORG_REPOS_CACHE if k[0] == scope_id]
            for k in stale:
                _ORG_REPOS_CACHE.pop(k, None)


@event.listens_for(Repo, "after_insert")
@event.listens_for(Repo, "after_update")
@event.listens_for(Repo, "after_delete")
def _on_repo_table_change(_mapper: object, connection: object, _target: object) -> None:
    engine = getattr(connection, "engine", None)
    clear_analytics_repo_cache(db_cache_scope_for_engine(engine) if engine is not None else None)


def get_cached_org_repo_map(
    session: Session,
    *,
    org_id: int | None,
    strict_multi_org: bool,
) -> dict[int, _LightRepo]:
    """Return `{repo_id: _LightRepo}` for an org, cached per-session and (on D1) for 30s."""
    if strict_multi_org and org_id is None:
        return {}
    sess_key = (org_id if strict_multi_org else None, bool(strict_multi_org))
    sess_cache = session.info.get("_bisect_org_repos_cache")
    if isinstance(sess_cache, dict) and sess_key in sess_cache:
        return dict(sess_cache[sess_key])

    use_d1_cache = is_d1_session(session)
    cache_key: tuple[int, int | None, bool] | None = None
    now_mono = time.monotonic()
    if use_d1_cache:
        cache_key = (db_cache_scope(session), sess_key[0], sess_key[1])
        with _ORG_REPOS_CACHE_LOCK:
            hit = _ORG_REPOS_CACHE.get(cache_key)
            if hit is not None and hit[0] > now_mono:
                repo_map = {r.id: r for r in hit[1]}
                session.info.setdefault("_bisect_org_repos_cache", {})[sess_key] = repo_map
                return dict(repo_map)

    repo_stmt = select(Repo.id, Repo.full_name, Repo.name, Repo.kb_tier).order_by(Repo.full_name)
    if strict_multi_org:
        repo_stmt = repo_stmt.where(Repo.org_id == org_id)
    light_repos = [
        _LightRepo(id=int(rid), full_name=fname, name=rname, kb_tier=ktier)
        for rid, fname, rname, ktier in session.execute(repo_stmt).all()
    ]
    repo_map = {r.id: r for r in light_repos}
    session.info.setdefault("_bisect_org_repos_cache", {})[sess_key] = repo_map
    if cache_key is not None:
        with _ORG_REPOS_CACHE_LOCK:
            if len(_ORG_REPOS_CACHE) > 256:
                expired = [k for k, (exp, _) in _ORG_REPOS_CACHE.items() if exp <= now_mono]
                for k in expired:
                    _ORG_REPOS_CACHE.pop(k, None)
                if len(_ORG_REPOS_CACHE) > 256:
                    _ORG_REPOS_CACHE.clear()
            _ORG_REPOS_CACHE[cache_key] = (
                now_mono + _ORG_REPOS_CACHE_TTL_SECONDS,
                light_repos,
            )
    return dict(repo_map)


def _resolve_scope(
    session: Session, filters: AnalyticsFilters
) -> tuple[dict[int, _LightRepo], set[str] | None]:
    if filters.strict_multi_org and filters.org_id is None:
        return {}, set()
    if filters.repository_names == ["__bisect_empty_org_scope__"]:
        return {}, set()

    repo_map = get_cached_org_repo_map(
        session, org_id=filters.org_id, strict_multi_org=filters.strict_multi_org
    )
    if filters.repository_names:
        wanted = set(filters.repository_names)
        repo_map = {
            rid: repo
            for rid, repo in repo_map.items()
            if repo.full_name in wanted or repo.name in wanted
        }
    if not repo_map:
        return {}, set() if filters.author_logins is not None or filters.team_names else None

    author_scope: set[str] | None = None
    if filters.team_names:
        team_stmt = select(GitHubTeam.id).where(
            GitHubTeam.name.in_(filters.team_names) | GitHubTeam.slug.in_(filters.team_names)
        )
        if filters.strict_multi_org:
            team_stmt = team_stmt.where(GitHubTeam.org_id == filters.org_id)
        team_ids = list(session.scalars(team_stmt).all())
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


def list_filter_options(
    session: Session,
    *,
    org_id: int | None = None,
    strict_multi_org: bool = False,
) -> dict[str, Any]:
    if strict_multi_org and org_id is None:
        return {
            "repositories": [],
            "teams": [],
            "authors": [],
            "sources": ["all", "bisect", "greptile"],
            "severities": ["P0", "P1", "P2"],
            "statuses": ["open", "addressed", "dismissed"],
        }

    repo_stmt = (
        select(
            Repo.id,
            Repo.full_name,
            Repo.name,
            Repo.reviews_enabled,
            Repo.auto_merge_enabled,
            Repo.kb_tier,
        )
        .where(Repo.is_archived.is_(False))
        .order_by(Repo.full_name)
    )
    team_stmt = select(GitHubTeam.slug, GitHubTeam.name).order_by(GitHubTeam.name)
    if strict_multi_org:
        repo_stmt = repo_stmt.where(Repo.org_id == org_id)
        team_stmt = team_stmt.where(GitHubTeam.org_id == org_id)

    user_stmt = select(
        GitHubUser.login,
        GitHubUser.name,
        GitHubUser.avatar_url,
        GitHubUser.is_bot,
        GitHubUser.is_org_member,
        GitHubUser.org_role,
    ).order_by(GitHubUser.login)

    if strict_multi_org:
        member_stmt = (
            select(GitHubUser.login)
            .distinct()
            .join(OrgMembership, OrgMembership.user_id == GitHubUser.id)
            .where(OrgMembership.org_id == org_id)
            .limit(500)
        )
        pr_login_stmt = (
            select(PullRequest.author_login)
            .distinct()
            .join(Repo, Repo.id == PullRequest.repo_id)
            .where(Repo.org_id == org_id, PullRequest.author_login.is_not(None))
            .limit(500)
        )
        run_login_stmt = (
            select(BotReviewRun.pr_author_login)
            .distinct()
            .join(Repo, Repo.id == BotReviewRun.repo_id)
            .where(Repo.org_id == org_id, BotReviewRun.pr_author_login.is_not(None))
            .limit(500)
        )
        r_repos, r_teams, r_members, r_pr_logins, r_run_logins = execute_read_batch(
            session,
            [repo_stmt, team_stmt, member_stmt, pr_login_stmt, run_login_stmt],
        )
        repo_rows = r_repos.all()
        team_rows = r_teams.all()
        member_logins = r_members.scalars().all()
        pr_logins = r_pr_logins.scalars().all()
        run_logins = r_run_logins.scalars().all()
        allowed_authors_lower = {
            str(login).lower()
            for login in (*member_logins, *pr_logins, *run_logins)
            if login
        }
        if not allowed_authors_lower:
            user_rows = []
        elif len(allowed_authors_lower) <= 80:
            user_rows = list(
                session.execute(
                    user_stmt.where(func.lower(GitHubUser.login).in_(allowed_authors_lower))
                ).all()
            )
        else:
            collected_users: list[Any] = []
            chunk_stmts = [
                user_stmt.where(func.lower(GitHubUser.login).in_(login_chunk))
                for login_chunk in _chunked_seq(allowed_authors_lower, 80)
            ]
            for r_u in execute_read_batch(session, chunk_stmts):
                collected_users.extend(r_u.all())
            collected_users.sort(key=lambda r: str(r[0] or ""))
            user_rows = collected_users
    else:
        r_repos, r_teams, r_users = execute_read_batch(
            session, [repo_stmt, team_stmt, user_stmt]
        )
        repo_rows = r_repos.all()
        team_rows = r_teams.all()
        user_rows = r_users.all()

    return {
        "repositories": [
            {
                "id": int(rid),
                "full_name": full_name,
                "name": name,
                "reviews_enabled": bool(reviews_enabled),
                "auto_merge_enabled": bool(auto_merge_enabled),
                "kb_tier": kb_tier,
            }
            for rid, full_name, name, reviews_enabled, auto_merge_enabled, kb_tier in repo_rows
        ],
        "teams": [{"slug": slug, "name": name} for slug, name in team_rows],
        "authors": [
            {
                "login": login,
                "name": name,
                "avatar_url": avatar_url,
                "is_bot": bool(is_bot),
                "is_org_member": bool(is_org_member),
                "org_role": (org_role or "member") if is_org_member else None,
            }
            for login, name, avatar_url, is_bot, is_org_member, org_role in user_rows
        ],
        "sources": ["all", "bisect", "greptile"],
        "severities": ["P0", "P1", "P2"],
        "statuses": ["open", "addressed", "dismissed"],
    }


_REPO_SUBQUERY_THRESHOLD = 40


def _should_use_repo_subquery(
    repo_ids: set[int] | list[int],
    filters: AnalyticsFilters | None = None,
) -> bool:
    return (
        filters is not None
        and not filters.repository_names
        and len(repo_ids) > _REPO_SUBQUERY_THRESHOLD
    )


def _repo_scope_clause(
    col: Any,
    repo_ids: set[int] | list[int],
    filters: AnalyticsFilters | None = None,
) -> Any:
    """Return a repo_id SQL predicate that stays well below Cloudflare D1's 100-param cap."""
    if _should_use_repo_subquery(repo_ids, filters):
        assert filters is not None
        subq = select(Repo.id)
        if filters.strict_multi_org:
            subq = subq.where(Repo.org_id == filters.org_id)
        return col.in_(subq)
    return col.in_(repo_ids)


def _bot_logins_subquery() -> Any:
    return select(GitHubUser.login).where(
        GitHubUser.is_bot.is_(True), GitHubUser.login.is_not(None)
    )


def _build_merged_prs_light_stmts(
    *,
    repo_ids: set[int],
    author_scope: set[str] | None,
    exclude_bots: bool,
    start_utc: datetime,
    end_utc: datetime,
    filters: AnalyticsFilters | None = None,
) -> list[Any]:
    if not repo_ids or (author_scope is not None and not author_scope):
        return []
    use_subq = _should_use_repo_subquery(repo_ids, filters)
    chunks: list[list[int]] = [[]] if use_subq else _chunked_seq(repo_ids, 80)
    stmts: list[Any] = []
    for chunk in chunks:
        repo_cond = (
            _repo_scope_clause(PullRequest.repo_id, repo_ids, filters)
            if use_subq
            else PullRequest.repo_id.in_(chunk)
        )
        pr_stmt = select(
            PullRequest.repo_id,
            PullRequest.number,
            PullRequest.author_login,
            PullRequest.merged_at,
            PullRequest.merge_time_seconds,
        ).where(
            repo_cond,
            PullRequest.merged_at.is_not(None),
            PullRequest.merged_at >= start_utc,
            PullRequest.merged_at < end_utc,
        )
        if exclude_bots:
            pr_stmt = pr_stmt.where(PullRequest.author_is_bot.is_(False))
        if author_scope is not None:
            pr_stmt = pr_stmt.where(PullRequest.author_login.in_(author_scope))
        stmts.append(pr_stmt)
    return stmts


def _load_merged_prs_light(
    session: Session,
    *,
    repo_ids: set[int],
    author_scope: set[str] | None,
    exclude_bots: bool,
    start_utc: datetime,
    end_utc: datetime,
    filters: AnalyticsFilters | None = None,
) -> list[_LightPr]:
    stmts = _build_merged_prs_light_stmts(
        repo_ids=repo_ids,
        author_scope=author_scope,
        exclude_bots=exclude_bots,
        start_utc=start_utc,
        end_utc=end_utc,
        filters=filters,
    )
    if not stmts:
        return []
    out: list[_LightPr] = []
    for res in execute_read_batch(session, stmts):
        out.extend(
            _LightPr(
                repo_id=row[0],
                number=row[1],
                author_login=row[2],
                merged_at=row[3],
                merge_time_seconds=row[4],
            )
            for row in res.all()
        )
    return out


def _build_runs_light_stmts(
    *,
    repo_ids: set[int],
    author_scope: set[str] | None,
    exclude_bots: bool,
    source: str,
    start_utc: datetime,
    end_utc: datetime,
    bot_logins: set[str] | None = None,
    include_all_bisect: bool = False,
    order_desc: bool = False,
    include_triggered_by_in_author_scope: bool = False,
    filters: AnalyticsFilters | None = None,
) -> list[Any]:
    """Build scalar BotReviewRun projection queries (never touches heavy trace_json/markdown blobs)."""
    if not repo_ids or (author_scope is not None and not author_scope):
        return []
    use_subq = _should_use_repo_subquery(repo_ids, filters)
    chunks: list[list[int]] = [[]] if use_subq else _chunked_seq(repo_ids, 80)
    stmts: list[Any] = []
    for chunk in chunks:
        repo_cond = (
            _repo_scope_clause(BotReviewRun.repo_id, repo_ids, filters)
            if use_subq
            else BotReviewRun.repo_id.in_(chunk)
        )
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
            BotReviewRun.billing_mode,
            BotReviewRun.cli_weekly_usage_pct,
            BotReviewRun.cli_5h_usage_pct,
            BotReviewRun.cli_usage_method,
            BotReviewRun.fallback_from_backend,
        ).where(
            repo_cond,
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
            if include_triggered_by_in_author_scope:
                stmt = stmt.where(
                    or_(
                        BotReviewRun.pr_author_login.in_(author_scope),
                        BotReviewRun.triggered_by.in_(author_scope),
                    )
                )
            else:
                stmt = stmt.where(BotReviewRun.pr_author_login.in_(author_scope))
        if exclude_bots:
            if bot_logins is None:
                stmt = stmt.where(BotReviewRun.pr_author_login.not_in(_bot_logins_subquery()))
            elif bot_logins:
                stmt = stmt.where(BotReviewRun.pr_author_login.not_in(bot_logins))
        if order_desc:
            stmt = stmt.order_by(BotReviewRun.started_at.desc())
        stmts.append(stmt)
    return stmts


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
    include_triggered_by_in_author_scope: bool = False,
    filters: AnalyticsFilters | None = None,
) -> list[_LightRun]:
    """Load BotReviewRun rows using scalar projections (skips heavy trace/markdown blobs)."""
    stmts = _build_runs_light_stmts(
        repo_ids=repo_ids,
        author_scope=author_scope,
        exclude_bots=exclude_bots,
        source=source,
        start_utc=start_utc,
        end_utc=end_utc,
        bot_logins=bot_logins,
        include_all_bisect=include_all_bisect,
        order_desc=order_desc,
        include_triggered_by_in_author_scope=include_triggered_by_in_author_scope,
        filters=filters,
    )
    if not stmts:
        return []
    out: list[_LightRun] = []
    for res in execute_read_batch(session, stmts):
        out.extend(_LightRun(*row) for row in res.all())
    if order_desc and len(stmts) > 1:
        out.sort(key=lambda r: _as_utc(r.started_at), reverse=True)
    return out


def _build_findings_light_stmts(
    *,
    repo_ids: set[int],
    author_scope: set[str] | None,
    exclude_bots: bool,
    source: str,
    start_utc: datetime,
    end_utc: datetime,
    bot_logins: set[str] | None = None,
    filters: AnalyticsFilters | None = None,
) -> list[Any]:
    if not repo_ids or (author_scope is not None and not author_scope):
        return []
    use_subq = _should_use_repo_subquery(repo_ids, filters)
    chunks: list[list[int]] = [[]] if use_subq else _chunked_seq(repo_ids, 80)
    stmts: list[Any] = []
    for chunk in chunks:
        repo_cond = (
            _repo_scope_clause(BotFinding.repo_id, repo_ids, filters)
            if use_subq
            else BotFinding.repo_id.in_(chunk)
        )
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
            repo_cond,
            BotFinding.created_at_github >= start_utc,
            BotFinding.created_at_github < end_utc,
        )
        if source in ("bisect", "greptile"):
            find_stmt = find_stmt.where(BotFinding.source == source)
        if author_scope is not None:
            find_stmt = find_stmt.where(BotFinding.pr_author_login.in_(author_scope))
        if exclude_bots:
            if bot_logins is None:
                find_stmt = find_stmt.where(BotFinding.pr_author_login.not_in(_bot_logins_subquery()))
            elif bot_logins:
                find_stmt = find_stmt.where(BotFinding.pr_author_login.not_in(bot_logins))
        stmts.append(find_stmt)
    return stmts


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
    filters: AnalyticsFilters | None = None,
) -> list[_LightFinding]:
    stmts = _build_findings_light_stmts(
        repo_ids=repo_ids,
        author_scope=author_scope,
        exclude_bots=exclude_bots,
        source=source,
        start_utc=start_utc,
        end_utc=end_utc,
        bot_logins=bot_logins,
        filters=filters,
    )
    if not stmts:
        return []
    out: list[_LightFinding] = []
    for res in execute_read_batch(session, stmts):
        out.extend(_LightFinding(*row) for row in res.all())
    return out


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

    repo_map, author_scope = _resolve_scope(session, filters)
    repo_ids = set(repo_map.keys())
    has_scope = bool(repo_ids) and (author_scope is None or bool(author_scope))

    is_sqlite_dialect = (
        getattr(getattr(session.get_bind(), "dialect", None), "name", "") == "sqlite"
    )
    use_sql_hour_findings = is_sqlite_dialect and _is_whole_hour_tz(tz, start_utc, end_utc)
    use_subq = _should_use_repo_subquery(repo_ids, filters)
    repo_chunks: list[list[int]] = [[]] if use_subq else _chunked_seq(repo_ids, 80)

    def _rcond(col: Any, chunk: list[int]) -> Any:
        return _repo_scope_clause(col, repo_ids, filters) if use_subq else col.in_(chunk)

    def _run_common_conds(rcond: Any, win_start: datetime, win_end: datetime) -> list[Any]:
        conds: list[Any] = [
            rcond,
            BotReviewRun.started_at >= win_start,
            BotReviewRun.started_at < win_end,
            BotReviewRun.shadow_mode.is_(False),
            BotReviewRun.status == "completed",
        ]
        if filters.source in ("bisect", "greptile"):
            conds.append(BotReviewRun.source == filters.source)
        if author_scope is not None:
            conds.append(BotReviewRun.pr_author_login.in_(author_scope))
        if filters.exclude_bots:
            conds.append(BotReviewRun.pr_author_login.not_in(_bot_logins_subquery()))
        return conds

    def _find_common_conds(rcond: Any, win_start: datetime, win_end: datetime) -> list[Any]:
        conds: list[Any] = [
            rcond,
            BotFinding.created_at_github >= win_start,
            BotFinding.created_at_github < win_end,
        ]
        if filters.source in ("bisect", "greptile"):
            conds.append(BotFinding.source == filters.source)
        if author_scope is not None:
            conds.append(BotFinding.pr_author_login.in_(author_scope))
        if filters.exclude_bots:
            conds.append(BotFinding.pr_author_login.not_in(_bot_logins_subquery()))
        return conds

    def _pr_common_conds(rcond: Any, win_start: datetime, win_end: datetime) -> list[Any]:
        conds: list[Any] = [
            rcond,
            PullRequest.merged_at.is_not(None),
            PullRequest.merged_at >= win_start,
            PullRequest.merged_at < win_end,
        ]
        if filters.exclude_bots:
            conds.append(PullRequest.author_is_bot.is_(False))
        if author_scope is not None:
            conds.append(PullRequest.author_login.in_(author_scope))
        return conds

    # Batch ALL overview queries into ONE D1 /batch round-trip with SQL aggregates for the
    # prior period and current findings (cutting D1 wire payloads from ~3.5 MB to ~150 KB).
    ov_stmts: list[Any] = []
    cur_pr_stmts = _build_merged_prs_light_stmts(
        repo_ids=repo_ids,
        author_scope=author_scope,
        exclude_bots=filters.exclude_bots,
        start_utc=start_utc,
        end_utc=end_utc,
        filters=filters,
    )
    cur_pr_slice = (len(ov_stmts), len(ov_stmts) + len(cur_pr_stmts))
    ov_stmts.extend(cur_pr_stmts)

    # Current-period runs: slim 17-col projection for Bisect runs + 3-col projection for external runs.
    cur_bisect_stmts: list[Any] = []
    cur_ext_stmts: list[Any] = []
    if has_scope:
        for chunk in repo_chunks:
            rcond = _rcond(BotReviewRun.repo_id, chunk)
            r_base = _run_common_conds(rcond, start_utc, end_utc)
            if filters.source != "greptile":
                cur_bisect_stmts.append(
                    select(
                        BotReviewRun.id,
                        BotReviewRun.repo_id,
                        BotReviewRun.pull_request_id,
                        BotReviewRun.pr_number,
                        BotReviewRun.backend,
                        BotReviewRun.model,
                        BotReviewRun.prompt_tokens,
                        BotReviewRun.cached_tokens,
                        BotReviewRun.output_tokens,
                        BotReviewRun.thinking_tokens,
                        BotReviewRun.cost_usd,
                        BotReviewRun.budget_exhausted,
                        BotReviewRun.started_at,
                        BotReviewRun.completed_at,
                        BotReviewRun.billing_mode,
                        BotReviewRun.cli_weekly_usage_pct,
                        BotReviewRun.cli_usage_method,
                    ).where(*r_base, BotReviewRun.source == "bisect")
                )
            if filters.source != "bisect":
                cur_ext_stmts.append(
                    select(
                        BotReviewRun.repo_id,
                        BotReviewRun.pr_number,
                        BotReviewRun.started_at,
                    ).where(*r_base, BotReviewRun.source != "bisect")
                )
    cur_bisect_slice = (len(ov_stmts), len(ov_stmts) + len(cur_bisect_stmts))
    ov_stmts.extend(cur_bisect_stmts)
    cur_ext_slice = (len(ov_stmts), len(ov_stmts) + len(cur_ext_stmts))
    ov_stmts.extend(cur_ext_stmts)

    # Current-period findings: SQL GROUP BY on SQLite/D1 + whole-hour TZ (drops title/url blobs).
    cur_find_agg_stmts: list[Any] = []
    cur_find_pr_stmts: list[Any] = []
    cur_find_raw_stmts: list[Any] = []
    cur_find_upvoted_stmts: list[Any] = []
    if has_scope:
        for chunk in repo_chunks:
            f_conds = _find_common_conds(_rcond(BotFinding.repo_id, chunk), start_utc, end_utc)
            if use_sql_hour_findings:
                hour_expr = func.strftime("%Y-%m-%d %H", BotFinding.created_at_github)
                cur_find_agg_stmts.append(
                    select(
                        hour_expr,
                        BotFinding.repo_id,
                        BotFinding.severity,
                        BotFinding.is_security,
                        BotFinding.status,
                        func.count(BotFinding.id),
                        func.coalesce(func.sum(BotFinding.upvotes), 0),
                        func.coalesce(func.sum(BotFinding.downvotes), 0),
                    )
                    .where(*f_conds)
                    .group_by(
                        hour_expr,
                        BotFinding.repo_id,
                        BotFinding.severity,
                        BotFinding.is_security,
                        BotFinding.status,
                    )
                )
                cur_find_pr_stmts.append(
                    select(
                        hour_expr,
                        BotFinding.repo_id,
                        BotFinding.pr_number,
                        func.count(BotFinding.id),
                    )
                    .where(*f_conds)
                    .group_by(hour_expr, BotFinding.repo_id, BotFinding.pr_number)
                )
            else:
                cur_find_raw_stmts.append(
                    select(
                        BotFinding.repo_id,
                        BotFinding.pr_number,
                        BotFinding.severity,
                        BotFinding.is_security,
                        BotFinding.status,
                        BotFinding.upvotes,
                        BotFinding.downvotes,
                        BotFinding.created_at_github,
                    ).where(*f_conds)
                )
            cur_find_upvoted_stmts.append(
                select(
                    BotFinding.id,
                    BotFinding.repo_id,
                    BotFinding.pr_number,
                    BotFinding.severity,
                    BotFinding.upvotes,
                    BotFinding.title,
                    BotFinding.url,
                    BotFinding.created_at_github,
                )
                .where(*f_conds, BotFinding.upvotes > 0)
                .order_by(BotFinding.upvotes.desc(), BotFinding.created_at_github.asc())
                .limit(10)
            )
    cur_find_agg_slice = (len(ov_stmts), len(ov_stmts) + len(cur_find_agg_stmts))
    ov_stmts.extend(cur_find_agg_stmts)
    cur_find_pr_slice = (len(ov_stmts), len(ov_stmts) + len(cur_find_pr_stmts))
    ov_stmts.extend(cur_find_pr_stmts)
    cur_find_raw_slice = (len(ov_stmts), len(ov_stmts) + len(cur_find_raw_stmts))
    ov_stmts.extend(cur_find_raw_stmts)
    cur_find_upvoted_slice = (len(ov_stmts), len(ov_stmts) + len(cur_find_upvoted_stmts))
    ov_stmts.extend(cur_find_upvoted_stmts)

    # Prior-period SQL aggregates (1-row summaries instead of downloading ~1.6 MB of historical rows).
    prev_pr_agg_stmts: list[Any] = []
    prev_pr_rev_stmts: list[Any] = []
    prev_find_agg_stmts: list[Any] = []
    prev_run_agg_stmts: list[Any] = []
    prev_cli_run_stmts: list[Any] = []
    if has_scope:
        cli_expr = _sql_is_cli_plan_expr()
        pr_key_expr = (
            cast(BotReviewRun.repo_id, String) + literal(":") + cast(BotReviewRun.pr_number, String)
        )
        for chunk in repo_chunks:
            p_conds = _pr_common_conds(_rcond(PullRequest.repo_id, chunk), prev_start, start_utc)
            prev_pr_agg_stmts.append(
                select(
                    func.count(PullRequest.id),
                    func.count(PullRequest.merge_time_seconds),
                    func.coalesce(func.sum(PullRequest.merge_time_seconds), 0.0),
                ).where(*p_conds)
            )
            exists_conds: list[Any] = [
                BotReviewRun.repo_id == PullRequest.repo_id,
                BotReviewRun.pr_number == PullRequest.number,
                BotReviewRun.started_at >= prev_start,
                BotReviewRun.started_at < start_utc,
                BotReviewRun.shadow_mode.is_(False),
                BotReviewRun.status == "completed",
            ]
            if filters.source in ("bisect", "greptile"):
                exists_conds.append(BotReviewRun.source == filters.source)
            if author_scope is not None:
                exists_conds.append(BotReviewRun.pr_author_login.in_(author_scope))
            if filters.exclude_bots:
                exists_conds.append(BotReviewRun.pr_author_login.not_in(_bot_logins_subquery()))
            prev_pr_rev_stmts.append(
                select(func.count(PullRequest.id)).where(*p_conds, exists().where(*exists_conds))
            )

            pf_conds = _find_common_conds(_rcond(BotFinding.repo_id, chunk), prev_start, start_utc)
            prev_find_agg_stmts.append(
                select(
                    func.count(BotFinding.id),
                    func.coalesce(
                        func.sum(case((BotFinding.status == "addressed", 1), else_=0)), 0
                    ),
                ).where(*pf_conds)
            )

            prun_conds = _run_common_conds(_rcond(BotReviewRun.repo_id, chunk), prev_start, start_utc)
            is_prev_api = and_(BotReviewRun.source == "bisect", not_(cli_expr))
            prev_run_agg_stmts.append(
                select(
                    func.count(BotReviewRun.id),
                    func.count(func.distinct(pr_key_expr)),
                    func.coalesce(func.sum(case((is_prev_api, 1), else_=0)), 0),
                    func.coalesce(
                        func.sum(case((is_prev_api, BotReviewRun.cost_usd), else_=0.0)), 0.0
                    ),
                ).where(*prun_conds)
            )
            if filters.source != "greptile":
                prev_cli_run_stmts.append(
                    select(
                        BotReviewRun.cost_usd,
                        BotReviewRun.billing_mode,
                        BotReviewRun.cli_weekly_usage_pct,
                        BotReviewRun.cli_usage_method,
                        BotReviewRun.started_at,
                        BotReviewRun.completed_at,
                    ).where(*prun_conds, cli_expr)
                )

    prev_pr_agg_slice = (len(ov_stmts), len(ov_stmts) + len(prev_pr_agg_stmts))
    ov_stmts.extend(prev_pr_agg_stmts)
    prev_pr_rev_slice = (len(ov_stmts), len(ov_stmts) + len(prev_pr_rev_stmts))
    ov_stmts.extend(prev_pr_rev_stmts)
    prev_find_agg_slice = (len(ov_stmts), len(ov_stmts) + len(prev_find_agg_stmts))
    ov_stmts.extend(prev_find_agg_stmts)
    prev_run_agg_slice = (len(ov_stmts), len(ov_stmts) + len(prev_run_agg_stmts))
    ov_stmts.extend(prev_run_agg_stmts)
    prev_cli_run_slice = (len(ov_stmts), len(ov_stmts) + len(prev_cli_run_stmts))
    ov_stmts.extend(prev_cli_run_stmts)

    idx_replies: int | None = None
    if has_scope:
        reply_stmt = (
            select(FindingReply.disposition, func.count(FindingReply.id))
            .join(BotFinding, BotFinding.id == FindingReply.finding_id)
            .where(
                FindingReply.author_is_bot.is_(False),
                _repo_scope_clause(BotFinding.repo_id, repo_ids, filters),
                BotFinding.created_at_github >= start_utc,
                BotFinding.created_at_github < end_utc,
            )
        )
        if filters.source in ("bisect", "greptile"):
            reply_stmt = reply_stmt.where(BotFinding.source == filters.source)
        if author_scope is not None:
            reply_stmt = reply_stmt.where(BotFinding.pr_author_login.in_(author_scope))
        if filters.exclude_bots:
            reply_stmt = reply_stmt.where(BotFinding.pr_author_login.not_in(_bot_logins_subquery()))
        idx_replies = len(ov_stmts)
        ov_stmts.append(reply_stmt.group_by(FindingReply.disposition))

    idx_kb: int | None = None
    if repo_ids and filters.source != "greptile":
        idx_kb = len(ov_stmts)
        ov_stmts.append(
            select(KbSnapshot.created_at, KbSnapshot.cost_usd).where(
                _repo_scope_clause(KbSnapshot.repo_id, repo_ids, filters),
                KbSnapshot.created_at >= start_utc,
                KbSnapshot.created_at < end_utc,
            )
        )

    ov_res = execute_read_batch(session, ov_stmts) if ov_stmts else []

    prs: list[_LightPr] = []
    for res in ov_res[cur_pr_slice[0] : cur_pr_slice[1]]:
        for row in res.all():
            prs.append(
                _LightPr(
                    repo_id=row[0],
                    number=row[1],
                    author_login=row[2],
                    merged_at=row[3],
                    merge_time_seconds=row[4],
                )
            )

    bisect_overview_runs: list[tuple[Any, ...]] = []
    for res in ov_res[cur_bisect_slice[0] : cur_bisect_slice[1]]:
        bisect_overview_runs.extend(res.all())

    ext_overview_runs: list[tuple[int, int, datetime]] = []
    for res in ov_res[cur_ext_slice[0] : cur_ext_slice[1]]:
        ext_overview_runs.extend(res.all())

    # Aggregate prior-period SQL summaries
    prev_prs_count = 0
    prev_merge_cnt = 0
    prev_merge_sum_secs = 0.0
    for res in ov_res[prev_pr_agg_slice[0] : prev_pr_agg_slice[1]]:
        row = res.one()
        prev_prs_count += int(row[0] or 0)
        prev_merge_cnt += int(row[1] or 0)
        prev_merge_sum_secs += float(row[2] or 0.0)
    prev_avg_merge_h = (
        round((prev_merge_sum_secs / prev_merge_cnt) / 3600.0, 2) if prev_merge_cnt > 0 else None
    )

    prev_merged_reviewed_count = 0
    for res in ov_res[prev_pr_rev_slice[0] : prev_pr_rev_slice[1]]:
        prev_merged_reviewed_count += int(res.scalar() or 0)

    prev_findings_count = 0
    prev_addressed = 0
    for res in ov_res[prev_find_agg_slice[0] : prev_find_agg_slice[1]]:
        row = res.one()
        prev_findings_count += int(row[0] or 0)
        prev_addressed += int(row[1] or 0)
    prev_addressed_rate = (
        round((prev_addressed / prev_findings_count) * 100.0, 1) if prev_findings_count else None
    )

    prev_runs_count = 0
    prev_reviewed_prs_count = 0
    prev_api_runs_count = 0
    prev_api_cost_sum = 0.0
    for res in ov_res[prev_run_agg_slice[0] : prev_run_agg_slice[1]]:
        row = res.one()
        prev_runs_count += int(row[0] or 0)
        prev_reviewed_prs_count += int(row[1] or 0)
        prev_api_runs_count += int(row[2] or 0)
        prev_api_cost_sum += float(row[3] or 0.0)
    prev_total_cost = round(prev_api_cost_sum, 4) if prev_api_runs_count > 0 else None

    prev_cli_rows: list[tuple[Any, ...]] = []
    for res in ov_res[prev_cli_run_slice[0] : prev_cli_run_slice[1]]:
        prev_cli_rows.extend(res.all())

    # Aggregate current-period findings (from SQL GROUP BY on SQLite/D1 or slim raw fallback)
    total_findings_count = 0
    addressed = 0
    dismissed = 0
    total_upvotes = 0
    total_downvotes = 0
    findings_repo_ids: set[int] = set()
    bugs_series: dict[str, dict[str, Any]] = {}
    addressed_series: dict[str, dict[str, int]] = defaultdict(
        lambda: {"total": 0, "addressed": 0, "dismissed": 0}
    )
    ratings_series: dict[str, dict[str, int]] = defaultdict(
        lambda: {"upvotes": 0, "downvotes": 0}
    )
    bugs_by_repo: dict[str, int] = defaultdict(int)
    addr_by_repo: dict[str, dict[str, int]] = defaultdict(lambda: {"total": 0, "addressed": 0})
    findings_per_pr_bucket: dict[str, dict[tuple[int, int], int]] = defaultdict(
        lambda: defaultdict(int)
    )
    comments_by_pr: dict[tuple[str, int], int] = defaultdict(int)

    if use_sql_hour_findings:
        hour_bucket_cache: dict[str, str] = {}

        def _hour_to_bk(h_str: str) -> str:
            bk = hour_bucket_cache.get(h_str)
            if bk is None:
                bk = _utc_hour_str_to_bucket(h_str, tz, gran)
                hour_bucket_cache[h_str] = bk
            return bk

        for res in ov_res[cur_find_agg_slice[0] : cur_find_agg_slice[1]]:
            for hour_str, rid, sev, is_sec, st, cnt_raw, up_raw, down_raw in res.all():
                if not hour_str:
                    continue
                cnt = int(cnt_raw or 0)
                up = int(up_raw or 0)
                down = int(down_raw or 0)
                bk = _hour_to_bk(str(hour_str))
                rid_i = int(rid)
                rname = repo_map[rid_i].full_name
                total_findings_count += cnt
                findings_repo_ids.add(rid_i)
                total_upvotes += up
                total_downvotes += down
                b_row = bugs_series.setdefault(
                    bk, {"bucket": bk, "P0": 0, "P1": 0, "P2": 0, "security": 0, "total": 0}
                )
                b_row[sev if sev in ("P0", "P1", "P2") else "P2"] += cnt
                if is_sec:
                    b_row["security"] += cnt
                b_row["total"] += cnt
                addressed_series[bk]["total"] += cnt
                bugs_by_repo[rname] += cnt
                addr_by_repo[rname]["total"] += cnt
                if st == "addressed":
                    addressed += cnt
                    addressed_series[bk]["addressed"] += cnt
                    addr_by_repo[rname]["addressed"] += cnt
                elif st == "dismissed":
                    dismissed += cnt
                    addressed_series[bk]["dismissed"] += cnt
                ratings_series[bk]["upvotes"] += up
                ratings_series[bk]["downvotes"] += down

        for res in ov_res[cur_find_pr_slice[0] : cur_find_pr_slice[1]]:
            for hour_str, rid, pr_num, cnt_raw in res.all():
                if not hour_str:
                    continue
                cnt = int(cnt_raw or 0)
                bk = _hour_to_bk(str(hour_str))
                rid_i = int(rid)
                pnum_i = int(pr_num)
                findings_per_pr_bucket[bk][(rid_i, pnum_i)] += cnt
                comments_by_pr[(repo_map[rid_i].full_name, pnum_i)] += cnt
    else:
        for res in ov_res[cur_find_raw_slice[0] : cur_find_raw_slice[1]]:
            for rid, pr_num, sev, is_sec, st, up_raw, down_raw, created_at in res.all():
                rid_i = int(rid)
                pnum_i = int(pr_num)
                up = int(up_raw or 0)
                down = int(down_raw or 0)
                bk = _bucket_key(created_at, tz, gran)
                rname = repo_map[rid_i].full_name
                total_findings_count += 1
                findings_repo_ids.add(rid_i)
                total_upvotes += up
                total_downvotes += down
                b_row = bugs_series.setdefault(
                    bk, {"bucket": bk, "P0": 0, "P1": 0, "P2": 0, "security": 0, "total": 0}
                )
                b_row[sev if sev in ("P0", "P1", "P2") else "P2"] += 1
                if is_sec:
                    b_row["security"] += 1
                b_row["total"] += 1
                addressed_series[bk]["total"] += 1
                bugs_by_repo[rname] += 1
                addr_by_repo[rname]["total"] += 1
                if st == "addressed":
                    addressed += 1
                    addressed_series[bk]["addressed"] += 1
                    addr_by_repo[rname]["addressed"] += 1
                elif st == "dismissed":
                    dismissed += 1
                    addressed_series[bk]["dismissed"] += 1
                ratings_series[bk]["upvotes"] += up
                ratings_series[bk]["downvotes"] += down
                findings_per_pr_bucket[bk][(rid_i, pnum_i)] += 1
                comments_by_pr[(rname, pnum_i)] += 1

    upvoted_candidates: list[tuple[Any, ...]] = []
    for res in ov_res[cur_find_upvoted_slice[0] : cur_find_upvoted_slice[1]]:
        upvoted_candidates.extend(res.all())
    upvoted_candidates.sort(key=lambda r: (-int(r[4] or 0), _as_utc(r[7])))
    top_upvoted = upvoted_candidates[:10]

    reply_dispositions: dict[str, int] = defaultdict(int)
    if total_findings_count > 0 and idx_replies is not None:
        for disp, cnt in ov_res[idx_replies].all():
            reply_dispositions[disp] += int(cnt or 0)

    overview_kb_rows = ov_res[idx_kb].all() if idx_kb is not None else []

    reviewed_pr_keys: set[tuple[int, int]] = set()
    reviews_series: dict[str, dict[str, Any]] = {}
    pr_keys_by_bucket: dict[str, set[tuple[int, int]]] = defaultdict(set)
    reviews_by_repo: dict[str, int] = defaultdict(int)

    for row in bisect_overview_runs:
        rid_i = int(row[1])
        pnum_i = int(row[3])
        started_at = row[12]
        reviewed_pr_keys.add((rid_i, pnum_i))
        bk = _bucket_key(started_at, tz, gran)
        srow = reviews_series.setdefault(bk, {"bucket": bk, "total_reviews": 0, "prs_reviewed": 0})
        srow["total_reviews"] += 1
        pr_keys_by_bucket[bk].add((rid_i, pnum_i))
        reviews_by_repo[repo_map[rid_i].full_name] += 1

    for rid, pnum, started_at in ext_overview_runs:
        rid_i = int(rid)
        pnum_i = int(pnum)
        reviewed_pr_keys.add((rid_i, pnum_i))
        bk = _bucket_key(started_at, tz, gran)
        srow = reviews_series.setdefault(bk, {"bucket": bk, "total_reviews": 0, "prs_reviewed": 0})
        srow["total_reviews"] += 1
        pr_keys_by_bucket[bk].add((rid_i, pnum_i))
        reviews_by_repo[repo_map[rid_i].full_name] += 1

    total_runs_count = len(bisect_overview_runs) + len(ext_overview_runs)
    merged_reviewed_count = sum(1 for p in prs if (p.repo_id, p.number) in reviewed_pr_keys)

    merge_hours = [p.merge_time_seconds / 3600.0 for p in prs if p.merge_time_seconds is not None]
    avg_merge_h = round(statistics.mean(merge_hours), 2) if merge_hours else None
    median_merge_h = round(statistics.median(merge_hours), 2) if merge_hours else None
    addressed_rate = (
        round((addressed / total_findings_count) * 100.0, 1) if total_findings_count else None
    )

    has_any_cli = bool(prev_cli_rows) or any(
        is_cli_plan_run(row[4], billing_mode=row[14], source="bisect")
        for row in bisect_overview_runs
    )
    weekly_window_start = resolve_live_weekly_window_start(live_agy_quota)
    cli_cal = (
        resolve_cli_quota_calibration(session, live_quota=live_agy_quota)
        if has_any_cli
        else None
    )

    prev_cli_weekly_vals: list[float] = []
    for p_cost, p_bmode, p_wpct, p_method, p_started, p_completed in prev_cli_rows:
        in_cw = (
            is_run_in_weekly_window(p_started, p_completed, weekly_window_start)
            if weekly_window_start is not None
            else None
        )
        p_meta = extract_cli_usage_from_fields(
            source="bisect",
            backend="agy",
            cost_usd=float(p_cost or 0.0),
            billing_mode=p_bmode,
            stored_weekly_pct=p_wpct,
            stored_method=p_method,
            calibration=cli_cal,
            in_current_weekly_window=in_cw,
        )
        if p_meta["cli_weekly_usage_pct"] is not None:
            prev_cli_weekly_vals.append(p_meta["cli_weekly_usage_pct"])
    prev_cli_weekly_total = round(sum(prev_cli_weekly_vals), 2) if prev_cli_weekly_vals else None

    api_runs_count = 0
    cli_runs_count = 0
    api_cost_sum = 0.0
    cli_equiv_cost_sum = 0.0
    cli_weekly_vals: list[float] = []
    cli_cur_week_runs = 0
    cli_cur_week_vals: list[float] = []
    cli_prior_weeks_runs = 0
    cli_prior_weeks_vals: list[float] = []
    cli_pr_keys: set[tuple[int, int]] = set()
    api_pr_keys: set[tuple[int, int]] = set()
    total_prompt = 0
    total_cached = 0
    bisect_cache_savings = 0.0
    budget_exhausted_runs = 0
    cost_series_map: dict[str, dict[str, Any]] = {}
    cost_by_pr: dict[tuple[int, int], dict[str, Any]] = {}

    for row in bisect_overview_runs:
        (
            r_id,
            r_repo_id,
            r_pr_id,
            r_pr_num,
            r_backend,
            r_model,
            r_prompt,
            r_cached,
            r_output,
            r_thinking,
            r_cost,
            r_budget_ex,
            r_started,
            r_completed,
            r_bmode,
            r_wpct,
            r_method,
        ) = row
        r_cost_f = float(r_cost or 0.0)
        r_prompt_i = int(r_prompt or 0)
        r_cached_i = int(r_cached or 0)
        total_prompt += r_prompt_i
        total_cached += r_cached_i
        if r_budget_ex:
            budget_exhausted_runs += 1

        in_cw = (
            is_run_in_weekly_window(r_started, r_completed, weekly_window_start)
            if weekly_window_start is not None
            else None
        )
        cli = extract_cli_usage_from_fields(
            source="bisect",
            backend=r_backend,
            cost_usd=r_cost_f,
            billing_mode=r_bmode,
            stored_weekly_pct=r_wpct,
            stored_method=r_method,
            calibration=cli_cal,
            in_current_weekly_window=in_cw,
        )
        is_cli = cli["is_cli_plan"]
        w_pct = cli["cli_weekly_usage_pct"]

        bk = _bucket_key(r_started, tz, gran)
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
        pk = (int(r_repo_id), int(r_pr_num))
        if is_cli:
            cli_runs_count += 1
            cli_equiv_cost_sum += r_cost_f
            cli_pr_keys.add(pk)
            crow["cli_runs"] += 1
            if w_pct is not None:
                cli_weekly_vals.append(w_pct)
                crow["cli_weekly_usage_pct"] += w_pct
                crow["_has_cli_pct"] = True
            if weekly_window_start is None or in_cw:
                cli_cur_week_runs += 1
                if w_pct is not None:
                    cli_cur_week_vals.append(w_pct)
            else:
                cli_prior_weeks_runs += 1
                if w_pct is not None:
                    cli_prior_weeks_vals.append(w_pct)
        else:
            api_runs_count += 1
            api_cost_sum += r_cost_f
            api_pr_keys.add(pk)
            crow["api_runs"] += 1
            crow["review_cost_usd"] += r_cost_f
            usage = TokenUsage(
                prompt_tokens=r_prompt_i,
                cached_tokens=r_cached_i,
                output_tokens=int(r_output or 0),
                thinking_tokens=int(r_thinking or 0),
            )
            bisect_cache_savings += compute_cost_breakdown(r_model, usage).cache_savings_usd

        entry = cost_by_pr.setdefault(
            pk,
            {
                "repo_id": pk[0],
                "pull_request_id": r_pr_id,
                "repository": repo_map[pk[0]].full_name,
                "pr_number": pk[1],
                "rounds": 0,
                "api_rounds": 0,
                "cli_rounds": 0,
                "cost_usd": 0.0,
                "cli_weekly_usage_pct": 0.0,
                "_has_cli_pct": False,
                "equivalent_api_usd": 0.0,
                "latest_run_id": int(r_id),
                "_latest_at": _as_utc(r_started),
            },
        )
        if not entry["pull_request_id"] and r_pr_id:
            entry["pull_request_id"] = r_pr_id
        entry["rounds"] += 1
        entry["equivalent_api_usd"] += r_cost_f
        if is_cli:
            entry["cli_rounds"] += 1
            if w_pct is not None:
                entry["cli_weekly_usage_pct"] += w_pct
                entry["_has_cli_pct"] = True
        else:
            entry["api_rounds"] += 1
            entry["cost_usd"] += r_cost_f
        st_utc = _as_utc(r_started)
        if st_utc >= entry["_latest_at"]:
            entry["_latest_at"] = st_utc
            entry["latest_run_id"] = int(r_id)

    total_cost = round(api_cost_sum, 4) if api_runs_count > 0 else None
    cli_weekly_total = round(sum(cli_weekly_vals), 2) if cli_weekly_vals else None
    cli_cur_week_total = round(sum(cli_cur_week_vals), 2) if cli_cur_week_vals else None
    cli_prior_weeks_total = round(sum(cli_prior_weeks_vals), 2) if cli_prior_weeks_vals else None
    cache_hit_pct = round((total_cached / total_prompt) * 100.0, 1) if total_prompt > 0 else None
    overview_kb_cost = round(sum(float(cost or 0.0) for _, cost in overview_kb_rows), 4)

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

    for bk, row in reviews_series.items():
        pr_cnt = len(pr_keys_by_bucket[bk])
        row["prs_reviewed"] = pr_cnt
        row["avg_reviews_per_pr"] = round(row["total_reviews"] / pr_cnt, 2) if pr_cnt else 0.0
        counts = [findings_per_pr_bucket[bk].get(k, 0) for k in pr_keys_by_bucket[bk]]
        row["median_comments_per_pr"] = round(statistics.median(counts), 2) if counts else 0.0
        row["mean_comments_per_pr"] = round(statistics.mean(counts), 2) if counts else 0.0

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
    cost_pr_by_id, cost_pr_meta = _load_pr_meta(
        session,
        pr_ids={
            e["pull_request_id"]
            for e in (*top_cost_entries, *top_cli_entries, *top_api_entries)
            if e.get("pull_request_id")
        },
        repo_pr_pairs={
            (e["repo_id"], e["pr_number"])
            for e in (*top_cost_entries, *top_cli_entries, *top_api_entries)
        },
    )

    def _serialize_overview_pr(e: dict[str, Any]) -> dict[str, Any]:
        meta = cost_pr_by_id.get(e.get("pull_request_id") or -1) or cost_pr_meta.get(
            (e["repo_id"], e["pr_number"]), ("", "")
        )
        return {
            "repository": e["repository"],
            "pr_number": e["pr_number"],
            "pr_title": meta[0],
            "pr_url": github_pr_url(
                e["repository"],
                e["pr_number"],
                meta[1],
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
            "merged_prs_all_delta_pct": _pct_delta(len(prs), prev_prs_count),
            "merged_prs_reviewed": merged_reviewed_count,
            "merged_prs_reviewed_delta_pct": _pct_delta(
                merged_reviewed_count, prev_merged_reviewed_count
            ),
            "prs_reviewed": len(reviewed_pr_keys),
            "prs_reviewed_delta_pct": _pct_delta(len(reviewed_pr_keys), prev_reviewed_prs_count),
            "total_reviews": total_runs_count,
            "total_reviews_delta_pct": _pct_delta(total_runs_count, prev_runs_count),
            "avg_merge_time_hours": avg_merge_h,
            "median_merge_time_hours": median_merge_h,
            "avg_merge_time_delta_pct": _pct_delta(avg_merge_h, prev_avg_merge_h),
            "bugs_caught": total_findings_count,
            "bugs_caught_repos": len(findings_repo_ids),
            "bugs_caught_delta_pct": _pct_delta(total_findings_count, prev_findings_count),
            "addressed_rate_pct": addressed_rate,
            "addressed_rate_delta_pct": _pct_delta(addressed_rate, prev_addressed_rate),
            "dismissed_count": dismissed,
            "bisect_runs": len(bisect_overview_runs),
            "api_runs": api_runs_count,
            "cli_runs": cli_runs_count,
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
                round(cli_equiv_cost_sum, 4) if cli_runs_count > 0 else 0.0
            ),
            "kb_cost_usd": overview_kb_cost,
            "avg_cost_per_run_usd": (
                round(total_cost / api_runs_count, 4)
                if total_cost is not None and api_runs_count > 0
                else None
            ),
            "cost_per_pr_usd": (
                round(total_cost / len(api_pr_keys), 4)
                if total_cost is not None and api_pr_keys
                else None
            ),
            "cache_hit_pct": cache_hit_pct,
            "cache_savings_usd": round(bisect_cache_savings, 4) if api_runs_count > 0 else None,
            "budget_exhausted_runs": budget_exhausted_runs,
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
                    "id": int(u_row[0]),
                    "repository": repo_map[int(u_row[1])].full_name,
                    "pr_number": int(u_row[2]),
                    "pr_url": github_pr_url(repo_map[int(u_row[1])].full_name, int(u_row[2])),
                    "title": u_row[5],
                    "severity": u_row[3],
                    "upvotes": int(u_row[4] or 0),
                    "url": u_row[6],
                }
                for u_row in top_upvoted
            ],
        },
        "feedback": {
            "total_upvotes": total_upvotes,
            "total_downvotes": total_downvotes,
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

    conditions: list[Any] = [
        _repo_scope_clause(BotFinding.repo_id, repo_ids, filters),
        BotFinding.created_at_github >= start_utc,
        BotFinding.created_at_github < end_utc,
    ]
    if filters.source in ("bisect", "greptile"):
        conditions.append(BotFinding.source == filters.source)
    if author_scope is not None:
        conditions.append(BotFinding.pr_author_login.in_(author_scope))
    if filters.exclude_bots:
        conditions.append(BotFinding.pr_author_login.not_in(_bot_logins_subquery()))
    if severities:
        sev_variants: set[str] = set()
        for s in severities:
            sev_variants.update((s, s.upper(), s.lower()))
        conditions.append(BotFinding.severity.in_(sev_variants))
    if security_only:
        conditions.append(BotFinding.is_security.is_(True))
    if statuses:
        st_variants: set[str] = set()
        for s in statuses:
            st_variants.update((s, s.lower(), s.upper()))
        conditions.append(BotFinding.status.in_(st_variants))

    norm_pr_state = (pr_state or "all").strip().lower()
    if norm_pr_state not in ("all", "open", "closed"):
        norm_pr_state = "all"
    norm_sort = (sort or "newest").strip().lower()
    if norm_sort not in ("newest", "oldest", "severity"):
        norm_sort = "newest"

    sev_rank_expr = case(
        (BotFinding.severity.in_(("P0", "p0")), 0),
        (BotFinding.severity.in_(("P1", "p1")), 1),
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
        pattern = f"%{_escape_like(q)}%"
        search_ors: list[Any] = [
            BotFinding.title.ilike(pattern, escape="\\"),
            BotFinding.body.ilike(pattern, escape="\\"),
            BotFinding.path.ilike(pattern, escape="\\"),
            BotFinding.pr_author_login.ilike(pattern, escape="\\"),
            BotFinding.status_reason.ilike(pattern, escape="\\"),
            BotFinding.resolution_note.ilike(pattern, escape="\\"),
            PullRequest.title.ilike(pattern, escape="\\"),
        ]
        matched_repo_ids = [rid for rid, r in repo_map.items() if q in r.full_name.lower()]
        if matched_repo_ids:
            # Always use a subquery (1-2 bound params) so combined repo scope + search
            # predicates never exceed Cloudflare D1's 100-bind-parameter SQL cap.
            repo_match_subq = select(Repo.id).where(Repo.full_name.ilike(pattern, escape="\\"))
            if filters.strict_multi_org:
                repo_match_subq = repo_match_subq.where(Repo.org_id == filters.org_id)
            search_ors.append(BotFinding.repo_id.in_(repo_match_subq))
        if q.startswith("#") and q[1:].isascii() and q[1:].isdigit():
            digits = q[1:]
            if len(digits) <= 10:
                pr_num = int(digits)
                if 1 <= pr_num <= 2_147_483_647:
                    search_ors.append(BotFinding.pr_number == pr_num)
        if q in ("p0", "p1", "p2"):
            search_ors.append(BotFinding.severity.in_((q.upper(), q)))
        if q in ("security", "security issue", "security issues"):
            search_ors.append(BotFinding.is_security.is_(True))
        conditions.append(or_(*search_ors))

    counts_stmt = (
        select(
            PullRequest.state,
            BotFinding.severity,
            BotFinding.is_security,
            func.count(BotFinding.id),
        )
        .select_from(BotFinding)
        .outerjoin(PullRequest, pr_join_cond)
        .where(*conditions)
        .group_by(PullRequest.state, BotFinding.severity, BotFinding.is_security)
    )
    state_conds = list(conditions)
    if norm_pr_state == "open":
        state_conds.append(PullRequest.state == "OPEN")
    elif norm_pr_state == "closed":
        state_conds.append(PullRequest.state.in_(("MERGED", "CLOSED")))

    page_stmt = (
        select(BotFinding, PullRequest)
        .outerjoin(PullRequest, pr_join_cond)
        .options(
            defer(BotFinding.suggested_fix),
            defer(PullRequest.body),
            defer(PullRequest.labels),
            defer(PullRequest.requested_reviewers),
        )
        .where(*state_conds)
        .order_by(*order_clauses)
        .offset(offset)
        .limit(limit)
    )
    r_counts, r_page = execute_read_batch(session, [counts_stmt, page_stmt])

    for st_val, sev, is_sec, cnt in r_counts.all():
        c = int(cnt or 0)
        pr_state_counts["all"] += c
        if st_val == "OPEN":
            pr_state_counts["open"] += c
        elif st_val in ("MERGED", "CLOSED"):
            pr_state_counts["closed"] += c

        matches_state = (
            norm_pr_state == "all"
            or (norm_pr_state == "open" and st_val == "OPEN")
            or (norm_pr_state == "closed" and st_val in ("MERGED", "CLOSED"))
        )
        if matches_state:
            total += c
            sev_key = (sev or "").upper()
            if sev_key in sev_counts:
                sev_counts[sev_key] += c
            if is_sec:
                sec_count += c

    page_rows = list(r_page.all()) if total > offset else []

    # Load the latest BotReviewRun per (repo_id, pr_number) for open PRs on this page
    # so older-round findings and legacy run_id=None findings show the PR's current merge status.
    open_pr_pairs = {
        (pr_row.repo_id, pr_row.number)
        for _, pr_row in page_rows
        if pr_row is not None and pr_row.state == "OPEN"
    }
    latest_run_by_pair: dict[tuple[int, int], tuple[str | None, str | None]] = {}
    if open_pr_pairs:
        # Chunk pairs into <=40 so repo_ids + pr_numbers stay <=80 (well below D1's 100-param cap).
        pair_batches = _chunked_seq(sorted(open_pr_pairs), 40)
        latest_stmts: list[Any] = []
        for pair_batch in pair_batches:
            open_rids = {rid for rid, _ in pair_batch}
            open_nums = {num for _, num in pair_batch}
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
            latest_stmts.append(
                select(
                    latest_subq.c.repo_id,
                    latest_subq.c.pr_number,
                    latest_subq.c.head_sha,
                    latest_subq.c.status,
                ).where(latest_subq.c.rn == 1)
            )
        for pair_batch, res in zip(pair_batches, execute_read_batch(session, latest_stmts), strict=True):
            batch_pair_set = set(pair_batch)
            for rid, pnum, hsha, rst in res.all():
                pair = (int(rid), int(pnum))
                if pair in batch_pair_set:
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

    author_scope_lower = {a.lower() for a in author_scope} if author_scope is not None else None
    user_stmt = select(GitHubUser)
    if author_scope is not None:
        user_stmt = user_stmt.where(GitHubUser.login.in_(author_scope))

    now_utc = datetime.now(UTC)
    mcp_stmt = select(McpToken.user_login, McpToken.last_seen_at, McpToken.last_transport).where(
        McpToken.revoked_at.is_(None),
        McpToken.expires_at > now_utc,
    )
    if filters.strict_multi_org:
        mcp_stmt = mcp_stmt.where(McpToken.org_id == filters.org_id)
    if author_scope_lower is not None:
        mcp_stmt = mcp_stmt.where(func.lower(McpToken.user_login).in_(author_scope_lower))

    prereview_stmt = select(
        func.lower(LocalPrereview.reviewer_login), func.count(LocalPrereview.id)
    ).where(
        _repo_scope_clause(LocalPrereview.repo_id, repo_ids, filters),
        LocalPrereview.created_at >= start_utc,
        LocalPrereview.created_at < end_utc,
    )
    if author_scope_lower is not None:
        prereview_stmt = prereview_stmt.where(
            func.lower(LocalPrereview.reviewer_login).in_(author_scope_lower)
        )
    prereview_stmt = prereview_stmt.group_by(func.lower(LocalPrereview.reviewer_login))

    admin_stmt: Any | None = None
    if admin_teams:
        admin_stmt = (
            select(GitHubUser.login)
            .join(TeamMembership, TeamMembership.user_id == GitHubUser.id)
            .join(GitHubTeam, GitHubTeam.id == TeamMembership.team_id)
            .where(func.lower(GitHubTeam.slug).in_(admin_teams))
        )
        if filters.strict_multi_org:
            admin_stmt = admin_stmt.where(GitHubTeam.org_id == filters.org_id)
        if author_scope is not None:
            admin_stmt = admin_stmt.where(GitHubUser.login.in_(author_scope))

    bot_subq = _bot_logins_subquery() if (filters.exclude_bots and author_scope is None) else None

    opened_stmt = select(PullRequest.author_login, func.count(PullRequest.id)).where(
        _repo_scope_clause(PullRequest.repo_id, repo_ids, filters),
        PullRequest.created_at_github >= start_utc,
        PullRequest.created_at_github < end_utc,
    )
    if author_scope is not None:
        opened_stmt = opened_stmt.where(PullRequest.author_login.in_(author_scope))
    elif bot_subq is not None:
        opened_stmt = opened_stmt.where(PullRequest.author_login.not_in(bot_subq))
    opened_stmt = opened_stmt.group_by(PullRequest.author_login)

    merged_stmt = select(
        PullRequest.repo_id,
        PullRequest.author_login,
        PullRequest.is_revert_or_hotfix,
        PullRequest.additions,
        PullRequest.deletions,
        PullRequest.merge_time_seconds,
    ).where(
        _repo_scope_clause(PullRequest.repo_id, repo_ids, filters),
        PullRequest.merged_at.is_not(None),
        PullRequest.merged_at >= start_utc,
        PullRequest.merged_at < end_utc,
    )
    if author_scope is not None:
        merged_stmt = merged_stmt.where(PullRequest.author_login.in_(author_scope))
    elif bot_subq is not None:
        merged_stmt = merged_stmt.where(PullRequest.author_login.not_in(bot_subq))

    hr_stmt = select(
        HumanReview.author_login, HumanReview.state, func.count(HumanReview.id)
    ).where(
        _repo_scope_clause(HumanReview.repo_id, repo_ids, filters),
        HumanReview.submitted_at >= start_utc,
        HumanReview.submitted_at < end_utc,
    )
    if author_scope is not None:
        hr_stmt = hr_stmt.where(HumanReview.author_login.in_(author_scope))
    elif bot_subq is not None:
        hr_stmt = hr_stmt.where(HumanReview.author_login.not_in(bot_subq))
    hr_stmt = hr_stmt.group_by(HumanReview.author_login, HumanReview.state)

    hc_stmt = select(
        HumanReviewComment.author_login, func.count(HumanReviewComment.id)
    ).where(
        _repo_scope_clause(HumanReviewComment.repo_id, repo_ids, filters),
        HumanReviewComment.created_at_github >= start_utc,
        HumanReviewComment.created_at_github < end_utc,
    )
    if author_scope is not None:
        hc_stmt = hc_stmt.where(HumanReviewComment.author_login.in_(author_scope))
    elif bot_subq is not None:
        hc_stmt = hc_stmt.where(HumanReviewComment.author_login.not_in(bot_subq))
    hc_stmt = hc_stmt.group_by(HumanReviewComment.author_login)

    # SQL-aggregate BotReviewRun metrics (replaces transferring 1.3+ MB of 29-col run rows over D1):
    # 1. authored runs count per pr_author_login (~20 rows)
    # 2. min round_number to confidence_score=5 per (pr_author_login, repo_id, pr_number)
    # 3. spender token/cost/model sums grouped by (spender, source, is_cli, model) (~30 rows)
    # 4. slim 8-col CLI tuples ONLY for CLI plan runs (for exact active-week reconciliation)
    run_base_conds: list[Any] = [
        _repo_scope_clause(BotReviewRun.repo_id, repo_ids, filters),
        BotReviewRun.started_at >= start_utc,
        BotReviewRun.started_at < end_utc,
        BotReviewRun.shadow_mode.is_(False),
        BotReviewRun.status == "completed",
    ]
    if filters.source in ("bisect", "greptile"):
        run_base_conds.append(BotReviewRun.source == filters.source)
    if author_scope is not None:
        run_base_conds.append(
            or_(
                BotReviewRun.pr_author_login.in_(author_scope),
                BotReviewRun.triggered_by.in_(author_scope),
            )
        )

    authored_runs_stmt = (
        select(BotReviewRun.pr_author_login, func.count(BotReviewRun.id))
        .where(
            *run_base_conds,
            BotReviewRun.pr_author_login.is_not(None),
            BotReviewRun.pr_author_login != "",
        )
        .group_by(BotReviewRun.pr_author_login)
    )
    rounds_to_5_stmt = (
        select(
            BotReviewRun.pr_author_login,
            BotReviewRun.repo_id,
            BotReviewRun.pr_number,
            func.min(BotReviewRun.round_number),
        )
        .where(
            *run_base_conds,
            BotReviewRun.confidence_score == 5,
            BotReviewRun.pr_author_login.is_not(None),
            BotReviewRun.pr_author_login != "",
        )
        .group_by(BotReviewRun.pr_author_login, BotReviewRun.repo_id, BotReviewRun.pr_number)
    )

    spender_expr = func.coalesce(
        func.nullif(BotReviewRun.triggered_by, ""), BotReviewRun.pr_author_login
    )
    is_cli_case = case((_sql_is_cli_plan_expr(), 1), else_=0)
    triggered_case = case(
        (and_(BotReviewRun.triggered_by.is_not(None), BotReviewRun.triggered_by != ""), 1),
        else_=0,
    )
    p_tok = func.coalesce(BotReviewRun.prompt_tokens, 0)
    c_tok = func.coalesce(BotReviewRun.cached_tokens, 0)
    uncached_expr = case((p_tok > c_tok, p_tok - c_tok), else_=0)
    eff_cached_expr = case((c_tok < p_tok, c_tok), else_=p_tok)

    spender_agg_stmt = (
        select(
            spender_expr,
            BotReviewRun.source,
            is_cli_case,
            BotReviewRun.model,
            func.count(BotReviewRun.id),
            func.coalesce(func.sum(triggered_case), 0),
            func.coalesce(func.sum(p_tok), 0),
            func.coalesce(func.sum(c_tok), 0),
            func.coalesce(func.sum(uncached_expr), 0),
            func.coalesce(func.sum(eff_cached_expr), 0),
            func.coalesce(func.sum(func.coalesce(BotReviewRun.output_tokens, 0)), 0),
            func.coalesce(func.sum(func.coalesce(BotReviewRun.thinking_tokens, 0)), 0),
            func.coalesce(func.sum(func.coalesce(BotReviewRun.cost_usd, 0.0)), 0.0),
        )
        .where(*run_base_conds, spender_expr.is_not(None), spender_expr != "")
        .group_by(spender_expr, BotReviewRun.source, is_cli_case, BotReviewRun.model)
    )
    cli_pct_stmt = select(
        spender_expr,
        BotReviewRun.cost_usd,
        BotReviewRun.billing_mode,
        BotReviewRun.cli_weekly_usage_pct,
        BotReviewRun.cli_5h_usage_pct,
        BotReviewRun.cli_usage_method,
        BotReviewRun.started_at,
        BotReviewRun.completed_at,
    ).where(
        *run_base_conds,
        _sql_is_cli_plan_expr(),
        spender_expr.is_not(None),
        spender_expr != "",
    )

    find_stmt = select(
        BotFinding.pr_author_login,
        BotFinding.severity,
        BotFinding.status,
        func.count(BotFinding.id),
    ).where(
        _repo_scope_clause(BotFinding.repo_id, repo_ids, filters),
        BotFinding.created_at_github >= start_utc,
        BotFinding.created_at_github < end_utc,
    )
    if filters.source in ("bisect", "greptile"):
        find_stmt = find_stmt.where(BotFinding.source == filters.source)
    if author_scope is not None:
        find_stmt = find_stmt.where(BotFinding.pr_author_login.in_(author_scope))
    elif bot_subq is not None:
        find_stmt = find_stmt.where(BotFinding.pr_author_login.not_in(bot_subq))
    find_stmt = find_stmt.group_by(
        BotFinding.pr_author_login, BotFinding.severity, BotFinding.status
    )

    # Execute ALL independent user-analytics queries in ONE D1 /batch round-trip (~40 KB wire payload).
    ua_stmts: list[Any] = [
        user_stmt,
        mcp_stmt,
        prereview_stmt,
        opened_stmt,
        merged_stmt,
        hr_stmt,
        hc_stmt,
        find_stmt,
        authored_runs_stmt,
        rounds_to_5_stmt,
        spender_agg_stmt,
    ]
    idx_cli_pct: int | None = None
    if filters.source != "greptile":
        idx_cli_pct = len(ua_stmts)
        ua_stmts.append(cli_pct_stmt)
    idx_admin: int | None = None
    if admin_stmt is not None:
        idx_admin = len(ua_stmts)
        ua_stmts.append(admin_stmt)

    ua_res = execute_read_batch(session, ua_stmts)

    users_by_login = {u.login: u for u in ua_res[0].scalars().all()}

    mcp_by_login: dict[str, tuple[datetime | None, str | None]] = {}
    for tok_login, tok_seen, tok_transport in ua_res[1].all():
        key = str(tok_login).lower()
        seen_utc = _as_utc(tok_seen) if tok_seen is not None else None
        prev = mcp_by_login.get(key)
        if prev is None:
            mcp_by_login[key] = (seen_utc, tok_transport if seen_utc is not None else None)
        elif seen_utc is not None and (prev[0] is None or seen_utc > prev[0]):
            mcp_by_login[key] = (seen_utc, tok_transport)

    prereview_counts: dict[str, int] = {
        str(rev_login).lower(): int(cnt)
        for rev_login, cnt in ua_res[2].all()
        if rev_login
    }
    opened_pr_counts = ua_res[3].all()
    merged_pr_rows = ua_res[4].all()
    human_review_counts = ua_res[5].all()
    human_comment_counts = ua_res[6].all()
    bot_finding_counts = ua_res[7].all()
    authored_run_counts = ua_res[8].all()
    rounds_to_5_rows = ua_res[9].all()
    spender_agg_rows = ua_res[10].all()
    cli_pct_rows = ua_res[idx_cli_pct].all() if idx_cli_pct is not None else []
    team_admin_logins: set[str] = (
        {str(lg).lower() for lg in ua_res[idx_admin].scalars().all()}
        if idx_admin is not None
        else set()
    )
    user_has_cli = bool(cli_pct_rows)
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

    for author_login, cnt in authored_run_counts:
        if author_login:
            _entry(author_login)["bot_runs_on_authored_prs"] += int(cnt or 0)

    for author_login, r_repo_id, r_pr_num, min_round in rounds_to_5_rows:
        if author_login and min_round is not None:
            ea = _entry(author_login)
            key = (int(r_repo_id), int(r_pr_num))
            mr = int(min_round)
            prev_r = ea["_rounds_to_5"].get(key)
            if prev_r is None or mr < prev_r:
                ea["_rounds_to_5"][key] = mr

    for (
        spender,
        r_source,
        is_cli_int,
        r_model,
        cnt_raw,
        trig_raw,
        sum_p,
        sum_c,
        sum_uncached,
        sum_eff_cached,
        sum_out,
        sum_think,
        sum_cost,
    ) in spender_agg_rows:
        if not spender:
            continue
        es = _entry(spender)
        cnt = int(cnt_raw or 0)
        es["bot_reviews_triggered"] += int(trig_raw or 0)
        es["prompt_tokens"] += int(sum_p or 0)
        es["cached_tokens"] += int(sum_c or 0)
        es["output_tokens"] += int(sum_out or 0)
        es["thinking_tokens"] += int(sum_think or 0)
        if r_source == "bisect":
            rates = lookup_rates(r_model or "")
            unc_i = int(sum_uncached or 0)
            c_i = int(sum_c or 0)
            eff_c_i = int(sum_eff_cached or 0)
            out_i = int(sum_out or 0)
            th_i = int(sum_think or 0)
            cost_f = float(sum_cost or 0.0)
            unc_usd = (unc_i * rates.input_usd) / 1_000_000.0
            cad_usd = (c_i * rates.cached_input_usd) / 1_000_000.0
            out_usd = (out_i * rates.output_usd) / 1_000_000.0
            th_usd = (th_i * rates.output_usd) / 1_000_000.0
            sav_usd = (eff_c_i * max(0.0, rates.input_usd - rates.cached_input_usd)) / 1_000_000.0
            es["bisect_runs_attributed"] += cnt
            es["uncached_prompt_tokens"] += unc_i
            if int(is_cli_int or 0):
                es["cli_runs_attributed"] += cnt
                es["cli_equivalent_api_usd"] += cost_f
                es["cli_uncached_equiv_usd"] += unc_usd
                es["cli_cached_equiv_usd"] += cad_usd
                es["cli_output_equiv_usd"] += out_usd
                es["cli_thinking_equiv_usd"] += th_usd
                es["cli_cache_savings_equiv_usd"] += sav_usd
            else:
                es["api_runs_attributed"] += cnt
                es["cost_usd"] += cost_f
                es["uncached_input_cost_usd"] += unc_usd
                es["cached_input_cost_usd"] += cad_usd
                es["output_cost_usd"] += out_usd
                es["thinking_cost_usd"] += th_usd
                es["cache_savings_usd"] += sav_usd
                es["_has_bisect_cost"] = True

    for spender, c_cost, c_bmode, c_wpct, c_hpct, c_method, c_started, c_completed in cli_pct_rows:
        if not spender:
            continue
        es = _entry(spender)
        in_cw = (
            is_run_in_weekly_window(c_started, c_completed, user_weekly_window_start)
            if user_weekly_window_start is not None
            else None
        )
        cli = extract_cli_usage_from_fields(
            source="bisect",
            backend="agy",
            cost_usd=float(c_cost or 0.0),
            billing_mode=c_bmode,
            stored_weekly_pct=c_wpct,
            stored_5h_pct=c_hpct,
            stored_method=c_method,
            calibration=user_cli_cal,
            in_current_weekly_window=in_cw,
        )
        if cli["cli_weekly_usage_pct"] is not None:
            es["cli_weekly_usage_pct"] += cli["cli_weekly_usage_pct"]
            es["_has_cli_pct"] = True
        if cli["cli_5h_usage_pct"] is not None:
            es["cli_5h_usage_pct"] += cli["cli_5h_usage_pct"]
            es["_has_cli_5h_pct"] = True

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
    filters: AnalyticsFilters | None = None,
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
        filters=filters,
    )


@dataclass(slots=True)
class _OrgBudgetBatchMeta:
    now_utc: datetime
    day_start: datetime
    month_start: datetime
    days_in_month: int
    run_idxs: list[int]
    kb_idxs: list[int]
    audit_idxs: list[int]
    autofix_idxs: list[int]
    eval_idxs: list[int]


def _build_org_budget_stmts(
    *,
    org_repo_ids: set[int] | None = None,
    org_repo_names: set[str] | None = None,
    org_id: int | None = None,
) -> tuple[list[Any], _OrgBudgetBatchMeta]:
    """Build SQL-aggregated org budget queries so callers can co-batch them in 1 D1 RTT."""
    now_utc = datetime.now(UTC)
    day_start = now_utc.replace(hour=0, minute=0, second=0, microsecond=0)
    month_start = day_start.replace(day=1)
    days_in_month = calendar.monthrange(now_utc.year, now_utc.month)[1]
    week_start = now_utc - timedelta(days=7)
    earliest_since = min(month_start, week_start)

    b_stmts: list[Any] = []
    run_idxs: list[int] = []
    kb_idxs: list[int] = []
    audit_idxs: list[int] = []
    autofix_idxs: list[int] = []
    eval_idxs: list[int] = []

    has_org_repos = org_repo_ids is None or len(org_repo_ids) > 0
    if has_org_repos:
        use_org_subq = (
            org_repo_ids is not None
            and len(org_repo_ids) > _REPO_SUBQUERY_THRESHOLD
            and org_id is not None
        )
        repo_chunks: list[list[int] | None] = (
            [None]
            if (org_repo_ids is None or use_org_subq)
            else _chunked_seq(org_repo_ids, 80)
        )
        for rchunk in repo_chunks:
            runs_stmt = select(
                func.coalesce(
                    func.sum(
                        case(
                            (BotReviewRun.started_at >= day_start, BotReviewRun.cost_usd),
                            else_=0.0,
                        )
                    ),
                    0.0,
                ),
                func.coalesce(
                    func.sum(
                        case(
                            (BotReviewRun.started_at >= week_start, BotReviewRun.cost_usd),
                            else_=0.0,
                        )
                    ),
                    0.0,
                ),
                func.coalesce(
                    func.sum(
                        case(
                            (BotReviewRun.started_at >= month_start, BotReviewRun.cost_usd),
                            else_=0.0,
                        )
                    ),
                    0.0,
                ),
                func.min(
                    case(
                        (BotReviewRun.started_at >= month_start, BotReviewRun.started_at),
                        else_=None,
                    )
                ),
            ).where(
                BotReviewRun.source == "bisect",
                BotReviewRun.started_at >= earliest_since,
                not_(_sql_is_cli_plan_expr()),
            )
            kb_stmt = select(
                func.coalesce(func.sum(KbSnapshot.cost_usd), 0.0),
                func.coalesce(
                    func.sum(
                        case((KbSnapshot.created_at >= day_start, KbSnapshot.cost_usd), else_=0.0)
                    ),
                    0.0,
                ),
            ).where(KbSnapshot.created_at >= month_start)
            audit_stmt = select(func.coalesce(func.sum(RepoAuditRun.cost_usd), 0.0)).where(
                RepoAuditRun.created_at >= month_start,
            )
            autofix_stmt = select(func.coalesce(func.sum(AuditAutofixJob.cost_usd), 0.0)).where(
                AuditAutofixJob.created_at >= month_start,
            )
            if use_org_subq:
                org_subq = select(Repo.id).where(Repo.org_id == org_id)
                runs_stmt = runs_stmt.where(BotReviewRun.repo_id.in_(org_subq))
                kb_stmt = kb_stmt.where(KbSnapshot.repo_id.in_(org_subq))
                audit_stmt = audit_stmt.where(RepoAuditRun.repo_id.in_(org_subq))
                autofix_stmt = autofix_stmt.where(AuditAutofixJob.repo_id.in_(org_subq))
            elif rchunk is not None:
                runs_stmt = runs_stmt.where(BotReviewRun.repo_id.in_(rchunk))
                kb_stmt = kb_stmt.where(KbSnapshot.repo_id.in_(rchunk))
                audit_stmt = audit_stmt.where(RepoAuditRun.repo_id.in_(rchunk))
                autofix_stmt = autofix_stmt.where(AuditAutofixJob.repo_id.in_(rchunk))
            run_idxs.append(len(b_stmts))
            b_stmts.append(runs_stmt)
            kb_idxs.append(len(b_stmts))
            b_stmts.append(kb_stmt)
            audit_idxs.append(len(b_stmts))
            b_stmts.append(audit_stmt)
            autofix_idxs.append(len(b_stmts))
            b_stmts.append(autofix_stmt)

        if org_repo_names is None:
            eval_idxs.append(len(b_stmts))
            b_stmts.append(
                select(
                    func.coalesce(func.sum(EvalRun.cost_usd), 0.0),
                    func.coalesce(func.sum(EvalRun.judge_cost_usd), 0.0),
                ).where(EvalRun.created_at >= month_start)
            )
        elif org_repo_names:
            if use_org_subq:
                eval_idxs.append(len(b_stmts))
                b_stmts.append(
                    select(
                        func.coalesce(func.sum(EvalRun.cost_usd), 0.0),
                        func.coalesce(func.sum(EvalRun.judge_cost_usd), 0.0),
                    )
                    .join(EvalCase, EvalCase.id == EvalRun.case_id)
                    .where(
                        EvalRun.created_at >= month_start,
                        func.lower(EvalCase.repo_full_name).in_(
                            select(func.lower(Repo.full_name)).where(Repo.org_id == org_id)
                        ),
                    )
                )
            else:
                for name_chunk in _chunked_seq(org_repo_names, 80):
                    eval_idxs.append(len(b_stmts))
                    b_stmts.append(
                        select(
                            func.coalesce(func.sum(EvalRun.cost_usd), 0.0),
                            func.coalesce(func.sum(EvalRun.judge_cost_usd), 0.0),
                        )
                        .join(EvalCase, EvalCase.id == EvalRun.case_id)
                        .where(
                            EvalRun.created_at >= month_start,
                            func.lower(EvalCase.repo_full_name).in_(name_chunk),
                        )
                    )

    return b_stmts, _OrgBudgetBatchMeta(
        now_utc=now_utc,
        day_start=day_start,
        month_start=month_start,
        days_in_month=days_in_month,
        run_idxs=run_idxs,
        kb_idxs=kb_idxs,
        audit_idxs=audit_idxs,
        autofix_idxs=autofix_idxs,
        eval_idxs=eval_idxs,
    )


def _assemble_org_budget_snapshot(
    b_res: list[Any],
    meta: _OrgBudgetBatchMeta,
    *,
    daily_budget_usd: float,
    monthly_budget_usd: float,
    max_cost_usd_per_run: float,
) -> dict[str, Any]:
    today_utc_usd = 0.0
    mtd_utc_usd = 0.0
    rolling_7d_usd = 0.0
    first_mtd_run: datetime | None = None
    mtd_kb_usd = 0.0
    today_kb_utc_usd = 0.0
    mtd_eval_usd = 0.0
    mtd_audit_usd = 0.0

    for idx in meta.run_idxs:
        r_row = b_res[idx].one()
        today_utc_usd += float(r_row[0] or 0.0)
        rolling_7d_usd += float(r_row[1] or 0.0)
        mtd_utc_usd += float(r_row[2] or 0.0)
        first_dt = _parse_sql_dt(r_row[3])
        if first_dt is not None and (first_mtd_run is None or first_dt < first_mtd_run):
            first_mtd_run = first_dt
    for idx in meta.kb_idxs:
        kb_row = b_res[idx].one()
        mtd_kb_usd += float(kb_row[0] or 0.0)
        today_kb_utc_usd += float(kb_row[1] or 0.0)
    for idx in meta.audit_idxs:
        mtd_audit_usd += float(b_res[idx].scalar() or 0.0)
    for idx in meta.autofix_idxs:
        mtd_audit_usd += float(b_res[idx].scalar() or 0.0)
    for idx in meta.eval_idxs:
        mtd_eval_row = b_res[idx].one()
        mtd_eval_usd += float(mtd_eval_row[0] or 0.0) + float(mtd_eval_row[1] or 0.0)

    now_utc = meta.now_utc
    month_start = meta.month_start
    elapsed_month_days = max((now_utc - month_start).total_seconds() / 86400.0, 1e-6)
    remaining_days = max(0.0, meta.days_in_month - elapsed_month_days)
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


def _compute_org_budget_snapshot(
    session: Session,
    *,
    daily_budget_usd: float,
    monthly_budget_usd: float,
    max_cost_usd_per_run: float,
    org_repo_ids: set[int] | None = None,
    org_repo_names: set[str] | None = None,
    org_id: int | None = None,
) -> dict[str, Any]:
    """Live UTC spend snapshot aligned with worker.check_org_spend_budget (API-billed runs only)."""
    b_stmts, meta = _build_org_budget_stmts(
        org_repo_ids=org_repo_ids, org_repo_names=org_repo_names, org_id=org_id
    )
    b_res = execute_read_batch(session, b_stmts) if b_stmts else []
    return _assemble_org_budget_snapshot(
        b_res,
        meta,
        daily_budget_usd=daily_budget_usd,
        monthly_budget_usd=monthly_budget_usd,
        max_cost_usd_per_run=max_cost_usd_per_run,
    )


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
        filters=filters,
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


def _kb_usage(snap: KbSnapshot | _LightKbSnapshot) -> TokenUsage:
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


def _build_kb_schedule_stmts(
    *,
    org_repo_ids: set[int] | None = None,
    org_id: int | None = None,
) -> tuple[list[Any], list[int], list[int]]:
    sched_stmts: list[Any] = [
        select(AppSetting.key, AppSetting.value_json).where(
            AppSetting.key.in_(("scheduler_last_kb_refresh_date", "kb_dirty_repos"))
        )
    ]
    indexed_idxs: list[int] = []
    enabled_idxs: list[int] = []
    if org_repo_ids is None or len(org_repo_ids) > 0:
        use_org_filter = (
            org_repo_ids is not None
            and len(org_repo_ids) > _REPO_SUBQUERY_THRESHOLD
            and org_id is not None
        )
        repo_chunks: list[list[int] | None] = (
            [None]
            if (org_repo_ids is None or use_org_filter)
            else _chunked_seq(org_repo_ids, 80)
        )
        for rchunk in repo_chunks:
            indexed_stmt = (
                select(Repo.full_name)
                .join(KbSnapshot, KbSnapshot.repo_id == Repo.id)
                .where(KbSnapshot.is_current.is_(True), Repo.is_archived.is_(False))
            )
            enabled_stmt = select(Repo.full_name).where(
                Repo.is_archived.is_(False), Repo.kb_enabled.is_(True)
            )
            if use_org_filter:
                indexed_stmt = indexed_stmt.where(Repo.org_id == org_id)
                enabled_stmt = enabled_stmt.where(Repo.org_id == org_id)
            elif rchunk is not None:
                indexed_stmt = indexed_stmt.where(Repo.id.in_(rchunk))
                enabled_stmt = enabled_stmt.where(Repo.id.in_(rchunk))
            indexed_idxs.append(len(sched_stmts))
            sched_stmts.append(indexed_stmt)
            enabled_idxs.append(len(sched_stmts))
            sched_stmts.append(enabled_stmt)
    return sched_stmts, indexed_idxs, enabled_idxs


def _assemble_kb_schedule_snapshot(
    sched_res: list[Any],
    indexed_idxs: list[int],
    enabled_idxs: list[int],
    *,
    kb_refresh_enabled: bool,
    kb_refresh_hour_utc: int,
    kb_model: str,
) -> dict[str, Any]:
    now_utc = datetime.now(UTC)
    today_str = now_utc.date().isoformat()
    hour = max(0, min(23, int(kb_refresh_hour_utc)))
    app_map = {str(k): v for k, v in sched_res[0].all() if isinstance(v, dict)}
    last_val = app_map.get("scheduler_last_kb_refresh_date") or {}
    last_date = str(last_val.get("value") or "") or None
    last_at = str(last_val.get("updated_at") or "") or None

    next_refresh_utc: str | None = None
    if kb_refresh_enabled:
        today_slot = now_utc.replace(hour=hour, minute=0, second=0, microsecond=0)
        next_dt = today_slot + timedelta(days=1) if last_date == today_str else today_slot
        next_refresh_utc = next_dt.isoformat()

    indexed_acc: set[str] = set()
    enabled_set: set[str] = set()
    for idx in indexed_idxs:
        indexed_acc.update(sched_res[idx].scalars().all())
    for idx in enabled_idxs:
        enabled_set.update(sched_res[idx].scalars().all())
    indexed_repos = sorted(indexed_acc)
    indexed_set = set(indexed_repos)
    dirty_raw = app_map.get("kb_dirty_repos") or {}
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


def _compute_kb_schedule_snapshot(
    session: Session,
    *,
    kb_refresh_enabled: bool,
    kb_refresh_hour_utc: int,
    kb_model: str,
    org_repo_ids: set[int] | None = None,
    org_id: int | None = None,
) -> dict[str, Any]:
    sched_stmts, indexed_idxs, enabled_idxs = _build_kb_schedule_stmts(
        org_repo_ids=org_repo_ids, org_id=org_id
    )
    sched_res = execute_read_batch(session, sched_stmts)
    return _assemble_kb_schedule_snapshot(
        sched_res,
        indexed_idxs,
        enabled_idxs,
        kb_refresh_enabled=kb_refresh_enabled,
        kb_refresh_hour_utc=kb_refresh_hour_utc,
        kb_model=kb_model,
    )


def _build_earliest_billed_kb_stmts(
    repo_ids: set[int],
    *,
    filters: AnalyticsFilters | None = None,
) -> list[Any]:
    if not repo_ids:
        return []
    use_subq = _should_use_repo_subquery(repo_ids, filters)
    chunks: list[list[int]] = [[]] if use_subq else _chunked_seq(repo_ids, 80)
    stmts: list[Any] = []
    for chunk in chunks:
        rcond = (
            _repo_scope_clause(KbSnapshot.repo_id, repo_ids, filters)
            if use_subq
            else KbSnapshot.repo_id.in_(chunk)
        )
        rn_col = (
            func.row_number()
            .over(
                partition_by=KbSnapshot.repo_id,
                order_by=(KbSnapshot.created_at.asc(), KbSnapshot.id.asc()),
            )
            .label("rn")
        )
        subq = (
            select(
                KbSnapshot.repo_id.label("repo_id"),
                KbSnapshot.id.label("id"),
                rn_col,
            )
            .where(rcond, KbSnapshot.cost_usd > 0)
            .subquery()
        )
        stmts.append(select(subq.c.repo_id, subq.c.id).where(subq.c.rn == 1))
    return stmts


def _earliest_billed_kb_ids(session: Session, repo_ids: set[int]) -> dict[int, int]:
    stmts = _build_earliest_billed_kb_stmts(repo_ids)
    if not stmts:
        return {}
    out: dict[int, int] = {}
    for res in execute_read_batch(session, stmts):
        for rid, sid in res.all():
            out[int(rid)] = int(sid)
    return out


def _classify_kb_snapshot(
    snap: KbSnapshot | _LightKbSnapshot, earliest_billed: dict[int, int]
) -> str:
    if (snap.cost_usd or 0.0) <= 0 and (snap.prompt_tokens or 0) == 0:
        return "import"
    if earliest_billed.get(snap.repo_id) == snap.id:
        return "initial"
    return "refresh"


def _build_kb_snaps_light_stmts(
    session: Session,
    *,
    repo_ids: set[int],
    start_utc: datetime,
    end_utc: datetime,
    filters: AnalyticsFilters | None = None,
) -> tuple[bool, list[Any]]:
    if not repo_ids:
        return False, []
    dialect_name = ""
    try:
        bind = session.get_bind()
        dialect_name = getattr(getattr(bind, "dialect", None), "name", "") or ""
    except Exception:
        dialect_name = ""

    is_sqlite = dialect_name == "sqlite"
    use_subq = _should_use_repo_subquery(repo_ids, filters)
    chunks: list[list[int]] = [[]] if use_subq else _chunked_seq(repo_ids, 80)
    stmts: list[Any] = []
    if is_sqlite:
        domain_cnt_expr = case(
            (
                func.json_type(KbSnapshot.manifest_json, "$.domains") == "array",
                func.json_array_length(KbSnapshot.manifest_json, "$.domains"),
            ),
            else_=0,
        )
        for chunk in chunks:
            repo_cond = (
                _repo_scope_clause(KbSnapshot.repo_id, repo_ids, filters)
                if use_subq
                else KbSnapshot.repo_id.in_(chunk)
            )
            stmts.append(
                select(
                    KbSnapshot.id,
                    KbSnapshot.repo_id,
                    KbSnapshot.version_id,
                    KbSnapshot.commit_sha,
                    KbSnapshot.is_current,
                    KbSnapshot.prompt_tokens,
                    KbSnapshot.cached_tokens,
                    KbSnapshot.output_tokens,
                    KbSnapshot.thinking_tokens,
                    KbSnapshot.cost_usd,
                    KbSnapshot.created_at,
                    KbSnapshot.manifest_json["tier"].as_string(),
                    domain_cnt_expr,
                )
                .where(
                    repo_cond,
                    KbSnapshot.created_at >= start_utc,
                    KbSnapshot.created_at < end_utc,
                )
                .order_by(KbSnapshot.created_at.desc(), KbSnapshot.id.desc())
            )
    else:
        for chunk in chunks:
            repo_cond = (
                _repo_scope_clause(KbSnapshot.repo_id, repo_ids, filters)
                if use_subq
                else KbSnapshot.repo_id.in_(chunk)
            )
            stmts.append(
                select(
                    KbSnapshot.id,
                    KbSnapshot.repo_id,
                    KbSnapshot.version_id,
                    KbSnapshot.commit_sha,
                    KbSnapshot.is_current,
                    KbSnapshot.prompt_tokens,
                    KbSnapshot.cached_tokens,
                    KbSnapshot.output_tokens,
                    KbSnapshot.thinking_tokens,
                    KbSnapshot.cost_usd,
                    KbSnapshot.created_at,
                    KbSnapshot.manifest_json,
                )
                .where(
                    repo_cond,
                    KbSnapshot.created_at >= start_utc,
                    KbSnapshot.created_at < end_utc,
                )
                .order_by(KbSnapshot.created_at.desc(), KbSnapshot.id.desc())
            )
    return is_sqlite, stmts


def _parse_kb_snaps_light_results(
    is_sqlite: bool, results: list[Any]
) -> list[_LightKbSnapshot]:
    out: list[_LightKbSnapshot] = []
    if is_sqlite:
        for res in results:
            out.extend(
                _LightKbSnapshot(
                    id=int(r[0]),
                    repo_id=int(r[1]),
                    version_id=r[2],
                    commit_sha=str(r[3] or ""),
                    is_current=bool(r[4]),
                    prompt_tokens=int(r[5] or 0),
                    cached_tokens=int(r[6] or 0),
                    output_tokens=int(r[7] or 0),
                    thinking_tokens=int(r[8] or 0),
                    cost_usd=float(r[9] or 0.0),
                    created_at=r[10],
                    tier=str(r[11] or ""),
                    domain_count=int(r[12] or 0),
                )
                for r in res.all()
            )
    else:
        for res in results:
            for r in res.all():
                manifest = r[11] if isinstance(r[11], dict) else {}
                domains = (
                    manifest.get("domains") if isinstance(manifest.get("domains"), list) else []
                )
                out.append(
                    _LightKbSnapshot(
                        id=int(r[0]),
                        repo_id=int(r[1]),
                        version_id=r[2],
                        commit_sha=str(r[3] or ""),
                        is_current=bool(r[4]),
                        prompt_tokens=int(r[5] or 0),
                        cached_tokens=int(r[6] or 0),
                        output_tokens=int(r[7] or 0),
                        thinking_tokens=int(r[8] or 0),
                        cost_usd=float(r[9] or 0.0),
                        created_at=r[10],
                        tier=str(manifest.get("tier") or ""),
                        domain_count=len(domains),
                    )
                )
    if len(results) > 1:
        out.sort(key=lambda s: (_as_utc(s.created_at), s.id), reverse=True)
    return out


def _load_kb_snaps_light(
    session: Session,
    *,
    repo_ids: set[int],
    start_utc: datetime,
    end_utc: datetime,
    filters: AnalyticsFilters | None = None,
) -> list[_LightKbSnapshot]:
    """Load KB snapshot metrics without transferring large `manifest_json` blobs over D1."""
    is_sqlite, stmts = _build_kb_snaps_light_stmts(
        session,
        repo_ids=repo_ids,
        start_utc=start_utc,
        end_utc=end_utc,
        filters=filters,
    )
    if not stmts:
        return []
    return _parse_kb_snaps_light_results(is_sqlite, execute_read_batch(session, stmts))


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
    snaps = _load_kb_snaps_light(
        session, repo_ids=repo_ids, start_utc=start_utc, end_utc=end_utc, filters=filters
    )
    earliest = _earliest_billed_kb_ids(session, {s.repo_id for s in snaps})
    out: list[dict[str, Any]] = []
    for s in snaps:
        rname = repo_map[s.repo_id].full_name
        usage = _kb_usage(s)
        bd = compute_cost_breakdown(kb_model, usage)
        out.append(
            {
                "snapshot_id": s.id,
                "created_at": _as_utc(s.created_at).isoformat(),
                "repository": rname,
                "kind": _classify_kb_snapshot(s, earliest),
                "is_current": s.is_current,
                "tier": s.tier or str(repo_map[s.repo_id].kb_tier or ""),
                "domain_count": s.domain_count,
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

    # Batch ALL primary usage queries (bisect runs, slim external runs, SQL-grouped findings,
    # 1-row prior review cost, KB snapshots, earliest billed KB, prior KB cost, eval/audit/autofix,
    # org budget snapshot, and KB schedule snapshot) into ONE D1 /batch round-trip!
    u_stmts: list[Any] = []
    use_subq = _should_use_repo_subquery(repo_ids, filters)
    repo_chunks: list[list[int]] = [[]] if use_subq else _chunked_seq(repo_ids, 80)
    has_scope = bool(repo_ids) and (author_scope is None or bool(author_scope))

    bisect_run_stmts = (
        _build_runs_light_stmts(
            repo_ids=repo_ids,
            author_scope=author_scope,
            exclude_bots=filters.exclude_bots,
            source="bisect",
            start_utc=start_utc,
            end_utc=end_utc,
            bot_logins=None,
            include_all_bisect=True,
            order_desc=True,
            filters=filters,
        )
        if filters.source != "greptile"
        else []
    )
    bisect_run_slice = (len(u_stmts), len(u_stmts) + len(bisect_run_stmts))
    u_stmts.extend(bisect_run_stmts)

    # Non-Bisect (Greptile) completed runs only need 5 lightweight scalar columns for usage charts.
    ext_run_stmts: list[Any] = []
    if has_scope and filters.source != "bisect":
        for chunk in repo_chunks:
            rcond = (
                _repo_scope_clause(BotReviewRun.repo_id, repo_ids, filters)
                if use_subq
                else BotReviewRun.repo_id.in_(chunk)
            )
            ext_stmt = select(
                BotReviewRun.repo_id,
                BotReviewRun.pr_author_login,
                BotReviewRun.triggered_by,
                BotReviewRun.started_at,
                BotReviewRun.latency_ms,
            ).where(
                rcond,
                BotReviewRun.source != "bisect",
                BotReviewRun.shadow_mode.is_(False),
                BotReviewRun.status == "completed",
                BotReviewRun.started_at >= start_utc,
                BotReviewRun.started_at < end_utc,
            )
            if filters.source == "greptile":
                ext_stmt = ext_stmt.where(BotReviewRun.source == "greptile")
            if author_scope is not None:
                ext_stmt = ext_stmt.where(BotReviewRun.pr_author_login.in_(author_scope))
            if filters.exclude_bots:
                ext_stmt = ext_stmt.where(
                    BotReviewRun.pr_author_login.not_in(_bot_logins_subquery())
                )
            ext_run_stmts.append(ext_stmt)
    ext_run_slice = (len(u_stmts), len(u_stmts) + len(ext_run_stmts))
    u_stmts.extend(ext_run_stmts)

    # SQL-grouped Bisect findings (skips transferring title/url blobs over D1: ~600 KB -> ~30 KB).
    find_agg_stmts: list[Any] = []
    if has_scope and filters.source != "greptile":
        for chunk in repo_chunks:
            f_rcond = (
                _repo_scope_clause(BotFinding.repo_id, repo_ids, filters)
                if use_subq
                else BotFinding.repo_id.in_(chunk)
            )
            f_stmt = (
                select(
                    BotFinding.repo_id,
                    BotFinding.pr_number,
                    BotFinding.run_id,
                    func.count(BotFinding.id),
                    func.coalesce(
                        func.sum(case((BotFinding.status == "addressed", 1), else_=0)), 0
                    ),
                )
                .where(
                    f_rcond,
                    BotFinding.source == "bisect",
                    BotFinding.created_at_github >= start_utc,
                    BotFinding.created_at_github < end_utc,
                )
                .group_by(BotFinding.repo_id, BotFinding.pr_number, BotFinding.run_id)
            )
            if author_scope is not None:
                f_stmt = f_stmt.where(BotFinding.pr_author_login.in_(author_scope))
            if filters.exclude_bots:
                f_stmt = f_stmt.where(BotFinding.pr_author_login.not_in(_bot_logins_subquery()))
            find_agg_stmts.append(f_stmt)
    find_agg_slice = (len(u_stmts), len(u_stmts) + len(find_agg_stmts))
    u_stmts.extend(find_agg_stmts)

    idx_prev_runs: int | None = None
    if has_scope and filters.source != "greptile":
        prev_stmt = select(
            func.count(BotReviewRun.id),
            func.coalesce(func.sum(BotReviewRun.cost_usd), 0.0),
        ).where(
            BotReviewRun.source == "bisect",
            _repo_scope_clause(BotReviewRun.repo_id, repo_ids, filters),
            BotReviewRun.shadow_mode.is_(False),
            BotReviewRun.status == "completed",
            BotReviewRun.started_at >= prev_start,
            BotReviewRun.started_at < prev_end,
            not_(_sql_is_cli_plan_expr()),
        )
        if author_scope is not None:
            prev_stmt = prev_stmt.where(BotReviewRun.pr_author_login.in_(author_scope))
        if filters.exclude_bots:
            prev_stmt = prev_stmt.where(BotReviewRun.pr_author_login.not_in(_bot_logins_subquery()))
        idx_prev_runs = len(u_stmts)
        u_stmts.append(prev_stmt)

    kb_is_sqlite = False
    kb_stmts: list[Any] = []
    earliest_kb_stmts: list[Any] = []
    if repo_ids and filters.source != "greptile":
        kb_is_sqlite, kb_stmts = _build_kb_snaps_light_stmts(
            session, repo_ids=repo_ids, start_utc=start_utc, end_utc=end_utc, filters=filters
        )
        earliest_kb_stmts = _build_earliest_billed_kb_stmts(repo_ids, filters=filters)
    kb_slice = (len(u_stmts), len(u_stmts) + len(kb_stmts))
    u_stmts.extend(kb_stmts)
    earliest_kb_slice = (len(u_stmts), len(u_stmts) + len(earliest_kb_stmts))
    u_stmts.extend(earliest_kb_stmts)

    idx_prev_kb: int | None = None
    if repo_ids and filters.source != "greptile":
        idx_prev_kb = len(u_stmts)
        u_stmts.append(
            select(func.coalesce(func.sum(KbSnapshot.cost_usd), 0.0)).where(
                _repo_scope_clause(KbSnapshot.repo_id, repo_ids, filters),
                KbSnapshot.created_at >= prev_start,
                KbSnapshot.created_at < prev_end,
                KbSnapshot.cost_usd > 0,
            )
        )

    eval_stmts: list[Any] = []
    if filters.source != "greptile" and author_scope is None and repo_names_in_scope:
        eval_stmt = (
            select(EvalRun.cost_usd, EvalRun.judge_cost_usd, EvalRun.created_at)
            .join(EvalCase, EvalCase.id == EvalRun.case_id)
            .where(
                EvalRun.created_at >= start_utc,
                EvalRun.created_at < end_utc,
            )
        )
        if filters.repository_names or filters.strict_multi_org:
            if use_subq and filters.strict_multi_org and not filters.repository_names:
                eval_stmts.append(
                    eval_stmt.where(
                        func.lower(EvalCase.repo_full_name).in_(
                            select(func.lower(Repo.full_name)).where(
                                Repo.org_id == filters.org_id
                            )
                        )
                    )
                )
            else:
                lower_names = list({n.lower() for n in repo_names_in_scope})
                for chunk in _chunked_seq(lower_names, 80):
                    eval_stmts.append(eval_stmt.where(func.lower(EvalCase.repo_full_name).in_(chunk)))
        else:
            eval_stmts.append(eval_stmt)
    eval_slice = (len(u_stmts), len(u_stmts) + len(eval_stmts))
    u_stmts.extend(eval_stmts)

    idx_audit: int | None = None
    idx_autofix: int | None = None
    if repo_ids and filters.source != "greptile":
        idx_audit = len(u_stmts)
        u_stmts.append(
            select(RepoAuditRun.cost_usd, RepoAuditRun.created_at).where(
                _repo_scope_clause(RepoAuditRun.repo_id, repo_ids, filters),
                RepoAuditRun.created_at >= start_utc,
                RepoAuditRun.created_at < end_utc,
            )
        )
        idx_autofix = len(u_stmts)
        u_stmts.append(
            select(AuditAutofixJob.cost_usd, AuditAutofixJob.created_at).where(
                _repo_scope_clause(AuditAutofixJob.repo_id, repo_ids, filters),
                AuditAutofixJob.created_at >= start_utc,
                AuditAutofixJob.created_at < end_utc,
            )
        )

    # Co-batch org budget snapshot & KB schedule snapshot right into Batch 1 (eliminates 2 RTTs!).
    budget_org_id = filters.org_id if filters.strict_multi_org else None
    budget_stmts, budget_meta = _build_org_budget_stmts(
        org_repo_ids=org_repo_ids, org_repo_names=org_repo_names, org_id=budget_org_id
    )
    budget_slice = (len(u_stmts), len(u_stmts) + len(budget_stmts))
    u_stmts.extend(budget_stmts)

    sched_stmts, sched_indexed_idxs, sched_enabled_idxs = _build_kb_schedule_stmts(
        org_repo_ids=org_repo_ids, org_id=budget_org_id
    )
    sched_slice = (len(u_stmts), len(u_stmts) + len(sched_stmts))
    u_stmts.extend(sched_stmts)

    u_res = execute_read_batch(session, u_stmts) if u_stmts else []

    all_bisect_runs: list[_LightRun] = []
    for res in u_res[bisect_run_slice[0] : bisect_run_slice[1]]:
        all_bisect_runs.extend(_LightRun(*row) for row in res.all())
    if len(bisect_run_stmts) > 1:
        all_bisect_runs.sort(key=lambda r: _as_utc(r.started_at), reverse=True)

    ext_usage_runs: list[tuple[int, str | None, str | None, datetime, int | None]] = []
    for res in u_res[ext_run_slice[0] : ext_run_slice[1]]:
        ext_usage_runs.extend(res.all())

    completed_bisect_runs = [
        r for r in all_bisect_runs if (not r.shadow_mode) and r.status == "completed"
    ]
    total_completed_runs_count = len(completed_bisect_runs) + len(ext_usage_runs)

    find_agg_rows: list[tuple[int, int, int | None, int, int]] = []
    for res in u_res[find_agg_slice[0] : find_agg_slice[1]]:
        for rid_f, pnum_f, run_id_f, tot_f, addr_f in res.all():
            find_agg_rows.append(
                (
                    int(rid_f),
                    int(pnum_f),
                    int(run_id_f) if run_id_f is not None else None,
                    int(tot_f or 0),
                    int(addr_f or 0),
                )
            )

    prev_review_cost: float | None = None
    if idx_prev_runs is not None:
        prev_cnt_raw, prev_sum_raw = u_res[idx_prev_runs].one()
        if int(prev_cnt_raw or 0) > 0:
            prev_review_cost = round(float(prev_sum_raw or 0.0), 4)

    kb_snaps = (
        _parse_kb_snaps_light_results(kb_is_sqlite, u_res[kb_slice[0] : kb_slice[1]])
        if kb_stmts
        else []
    )
    earliest_kb_billed: dict[int, int] = {}
    for res in u_res[earliest_kb_slice[0] : earliest_kb_slice[1]]:
        for rid_k, sid_k in res.all():
            earliest_kb_billed[int(rid_k)] = int(sid_k)

    prev_kb_cost_raw = float(u_res[idx_prev_kb].scalar() or 0.0) if idx_prev_kb is not None else 0.0
    eval_rows: list[tuple[float, float, datetime]] = []
    for res in u_res[eval_slice[0] : eval_slice[1]]:
        eval_rows.extend(
            (float(c or 0.0), float(jc or 0.0), created_at)
            for c, jc, created_at in res.all()
        )
    audit_run_rows: list[tuple[float, datetime]] = (
        [(float(c or 0.0), created_at) for c, created_at in u_res[idx_audit].all()]
        if idx_audit is not None
        else []
    )
    autofix_job_rows: list[tuple[float, datetime]] = (
        [(float(c or 0.0), created_at) for c, created_at in u_res[idx_autofix].all()]
        if idx_autofix is not None
        else []
    )
    budget_snapshot = _assemble_org_budget_snapshot(
        u_res[budget_slice[0] : budget_slice[1]],
        budget_meta,
        daily_budget_usd=daily_budget_usd,
        monthly_budget_usd=monthly_budget_usd,
        max_cost_usd_per_run=max_cost_usd_per_run,
    )
    kb_schedule_snapshot = _assemble_kb_schedule_snapshot(
        u_res[sched_slice[0] : sched_slice[1]],
        sched_indexed_idxs,
        sched_enabled_idxs,
        kb_refresh_enabled=kb_refresh_enabled,
        kb_refresh_hour_utc=kb_refresh_hour_utc,
        kb_model=kb_model,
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
    bisect_findings_count = 0
    api_findings_count = 0
    cli_findings_count = 0
    addressed_bisect = 0
    addressed_api = 0
    addressed_cli = 0
    for f_rid, f_pnum, f_run_id, f_cnt, f_addr in find_agg_rows:
        findings_by_pr[(f_rid, f_pnum)] += f_cnt
        by_repo[repo_map[f_rid].full_name]["findings"] += f_cnt
        bisect_findings_count += f_cnt
        addressed_bisect += f_addr
        if f_run_id is not None and f_run_id in cli_run_ids:
            cli_findings_count += f_cnt
            addressed_cli += f_addr
        else:
            api_findings_count += f_cnt
            addressed_api += f_addr

    for r in completed_bisect_runs:
        bk = _bucket_key(r.started_at, tz, gran)
        row = daily.setdefault(bk, _empty_bucket(bk))
        row["runs"] += 1
        rname = repo_map[r.repo_id].full_name
        by_repo[rname]["runs"] += 1
        actor = r.triggered_by or r.pr_author_login or "unknown"
        by_user[actor]["runs"] += 1
        if r.latency_ms is not None:
            latencies.append(r.latency_ms / 1000.0)

    for e_rid, e_author, e_trig, e_started, e_lat in ext_usage_runs:
        bk = _bucket_key(e_started, tz, gran)
        row = daily.setdefault(bk, _empty_bucket(bk))
        row["runs"] += 1
        rname = repo_map[int(e_rid)].full_name
        by_repo[rname]["runs"] += 1
        actor = e_trig or e_author or "unknown"
        by_user[actor]["runs"] += 1
        if e_lat is not None:
            latencies.append(e_lat / 1000.0)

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
        domain_cnt = snap.domain_count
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
                    "tier": snap.tier or str(repo_map[snap.repo_id].kb_tier or ""),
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
    serialized_run_ids = {
        r.id for r in (*expensive_raw, *cli_top_runs_raw, *cli_timeline_raw)
    }

    # Batch 2 (1 single D1 RTT): PR metadata + per-run finding counts for top/timeline runs.
    b2_stmts: list[Any] = []
    for id_chunk in _chunked_seq(pr_ids_needed, 80):
        b2_stmts.append(
            select(
                PullRequest.id,
                PullRequest.repo_id,
                PullRequest.number,
                PullRequest.title,
                PullRequest.url,
            ).where(PullRequest.id.in_(id_chunk))
        )
    n_pr_id_stmts = len(b2_stmts)

    null_pr_pairs = {
        (x["repo_id"], x["pr_number"])
        for x in (*top_prs_raw, *cli_top_prs_raw)
        if not x["pull_request_id"]
    } | {
        (r.repo_id, r.pr_number)
        for r in (*expensive_raw, *cli_top_runs_raw, *cli_timeline_raw)
        if r.pull_request_id is None
    }
    by_null_repo: dict[int, list[int]] = defaultdict(list)
    for rid_p, num_p in null_pr_pairs:
        by_null_repo[rid_p].append(num_p)
    for rid_p, nums_p in by_null_repo.items():
        for num_chunk in _chunked_seq(nums_p, 80):
            b2_stmts.append(
                select(
                    PullRequest.id,
                    PullRequest.repo_id,
                    PullRequest.number,
                    PullRequest.title,
                    PullRequest.url,
                ).where(PullRequest.repo_id == rid_p, PullRequest.number.in_(num_chunk))
            )
    n_pr_stmts = len(b2_stmts)

    for rid_chunk in _chunked_seq(serialized_run_ids, 80):
        b2_stmts.append(
            select(BotFinding.run_id, func.count(BotFinding.id))
            .where(BotFinding.run_id.in_(rid_chunk))
            .group_by(BotFinding.run_id)
        )

    b2_res = execute_read_batch(session, b2_stmts) if b2_stmts else []
    pr_by_id: dict[int, tuple[str, str]] = {}
    pr_by_pair: dict[tuple[int, int], tuple[str, str]] = {}
    for res_p in b2_res[:n_pr_id_stmts]:
        for pid, r_id, num, title, url in res_p.all():
            pr_by_id[int(pid)] = (title or "", url or "")
            pr_by_pair[(int(r_id), int(num))] = (title or "", url or "")
    for res_p in b2_res[n_pr_id_stmts:n_pr_stmts]:
        for pid, r_id, num, title, url in res_p.all():
            if (int(r_id), int(num)) in pr_pairs_needed:
                pr_by_id[int(pid)] = (title or "", url or "")
                pr_by_pair[(int(r_id), int(num))] = (title or "", url or "")
    missing_pr_pairs = pr_pairs_needed - set(pr_by_pair.keys())
    if missing_pr_pairs:
        extra_by_id, extra_by_pair = _load_pr_meta(session, repo_pr_pairs=missing_pr_pairs)
        pr_by_id.update(extra_by_id)
        pr_by_pair.update(extra_by_pair)

    findings_by_run: dict[int, int] = {}
    for res_f in b2_res[n_pr_stmts:]:
        for run_id_val, cnt_val in res_f.all():
            findings_by_run[int(run_id_val)] = int(cnt_val or 0)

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
                "findings_count": cli_findings_count,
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
                "weekly_pct_per_finding": round(cli_completed_weekly_pct / cli_findings_count, 2)
                if (has_cli_w and cli_completed_runs > 0 and cli_findings_count > 0)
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
            "schedule": kb_schedule_snapshot,
            "by_repository": kb_by_repository,
            "snapshots": kb_snapshot_rows,
        },
        "totals": {
            "runs": total_completed_runs_count,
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
            "findings_count": bisect_findings_count,
            "api_findings_count": api_findings_count,
            "addressed_findings_count": addressed_bisect,
            "cost_per_finding_usd": round(completed_live_cost / api_findings_count, 4)
            if (has_completed_api and api_findings_count > 0)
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
