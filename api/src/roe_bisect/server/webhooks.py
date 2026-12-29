"""GitHub webhook signature verification, activity ingestion, and review-job queueing."""
from __future__ import annotations

import hashlib
import hmac
import json
import logging
import re
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any, Literal
from urllib.parse import urlsplit

import httpx
from fastapi import HTTPException
from sqlalchemy import and_, delete, func, or_, select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from roe_bisect.audits.service import resolve_linked_findings_for_merged_pr
from roe_bisect.backend_settings import effective_settings
from roe_bisect.backfill.github_org import REVERT_OR_HOTFIX_RE
from roe_bisect.backfill.greptile import classify_reply_disposition, derive_finding_status
from roe_bisect.billing_service import check_org_saas_entitlement
from roe_bisect.config import (
    Settings,
    check_trigger_authorized,
    default_excluded_authors_for_org,
)
from roe_bisect.github_app import create_github_client, has_configured_github_app
from roe_bisect.github_client import (
    GitHubClient,
    is_bot_login,
    normalize_org_role,
    parse_gh_datetime,
)
from roe_bisect.github_gate import CHECK_RUN_NAME, parse_integration_id
from roe_bisect.models import (
    AppSetting,
    BotFinding,
    BotReviewRun,
    CiFailureAnalysis,
    CommitPushProvenance,
    FindingReply,
    GitHubTeam,
    GitHubUser,
    HumanReview,
    HumanReviewComment,
    McpSetupCode,
    McpToken,
    Organization,
    OrgMembership,
    PullRequest,
    Repo,
    ReviewJob,
    TeamMembership,
    WebhookDelivery,
)
from roe_bisect.org_service import (
    CrossOrgRepoConflictError,
    derive_installation_capabilities,
    displace_stale_repo_full_name_collision,
    get_platform_github_app,
    resolve_repo_for_upsert,
    update_org_installation_permissions,
    upsert_org_from_installation,
    upsert_org_membership,
)
from roe_bisect.pr_context import invalidate_pr_context_cache
from roe_bisect.r2_storage import publish_coordinator_event
from roe_bisect.repo_settings import (
    is_repo_strict_5_gated,
    load_paused_authors,
    load_repo_defaults,
    normalize_trigger_mode,
    repo_defaults_to_model_kwargs,
)
from roe_bisect.reviewer.auto_merge import (
    dismiss_stale_bisect_approvals,
    get_bisect_bot_logins,
)
from roe_bisect.reviewer.reconciler import RECONCILE_TRIGGER_TYPE
from roe_bisect.reviewer.runtime_verify import host_matches_allowlist
from roe_bisect.rules_service import normalize_file_globs
from roe_bisect.server.auth import (
    _displace_stale_login_collision,
    clear_org_role_cache,
    invalidate_org_role_cache,
    is_multi_org_strict,
    revoke_user_mcp_credentials,
)

logger = logging.getLogger(__name__)
_UNSET: Any = object()

CODE_FENCE_RE = re.compile(r"```.*?```", re.DOTALL)
INLINE_CODE_RE = re.compile(r"`[^`\n]+`")
HTML_COMMENT_RE = re.compile(r"<!--.*?-->", re.DOTALL)
GREPTILE_TAG_RE = re.compile(r"(?<![A-Za-z0-9_-])@greptile(?:ai)?\b", re.IGNORECASE)
SHA_RE = re.compile(r"^[0-9a-fA-F]{7,64}$")
ZERO_SHAS = frozenset({"0" * 40, "0" * 64})
KB_DIRTY_REPOS_KEY = "kb_dirty_repos"
NON_REVIEW_TRIGGER_TYPES: frozenset[str] = frozenset(
    {
        "thread_reply",
        "teach_rule",
        "fix_pr",
        "fix_ci",
        "ci_diagnosis",
        "preview_smoke",
        RECONCILE_TRIGGER_TYPE,
    }
)
MERGE_GROUP_PR_RE = re.compile(r"(?:^|/)gh-readonly-queue/.+/pr-(\d+)-[0-9a-fA-F]{7,64}$")
STRICT_MERGE_GROUP_PASSING_CONCLUSIONS: frozenset[str] = frozenset({"success", "skipped"})

_TEACH_CMD_RE = re.compile(
    r"^(?:(?:remember|learn|add\s+rule|save\s+rule)\s+|rule(?:\s*:\s*|\s+))(.+)$",
    re.IGNORECASE | re.DOTALL,
)
_FIX_CI_CMD_RE = re.compile(
    r"^(?:fix[-_\s]+ci|autofix[-_\s]+ci|repair[-_\s]+ci)(?![A-Za-z0-9_-])[:\-\s]*(.*)$",
    re.IGNORECASE | re.DOTALL,
)
_FIX_PR_CMD_RE = re.compile(
    r"^(?:fix|autofix)(?![A-Za-z0-9_-])[:\-\s]*(.*)$",
    re.IGNORECASE | re.DOTALL,
)
_EXPLICIT_REVIEW_RE = re.compile(
    r"^(?:re-?review|review|retrigger|re-?run)\b[:\-\s]*(.*)$",
    re.IGNORECASE | re.DOTALL,
)
_EFFORT_PREFIX_RE = re.compile(
    r"^(?:(?:at|with|--effort=?)\s*)?(low|medium|high|xhigh)(?![A-Za-z0-9_-])[:\-\s]*(.*)$",
    re.IGNORECASE | re.DOTALL,
)
_GLOB_FLAG_RE = re.compile(
    r"(?:^|\s)--globs?(?:=|\s+)(?:\"([^\"]+)\"|'([^']+)'|(\S+))",
    re.IGNORECASE,
)
_ORG_FLAG_RE = re.compile(r"(?:^|\s)(?:--org(?:-wide)?|org-wide)(?=\s|$)", re.IGNORECASE)


@dataclass(slots=True)
class ParsedBotCommand:
    kind: Literal["review", "thread_reply", "teach_rule", "fix_pr", "fix_ci", "shadow_greptile"]
    hint: str | None = None
    effort_override: Literal["low", "medium", "high", "xhigh"] | None = None
    rule_body: str | None = None
    rule_scope: Literal["repository", "organization"] = "repository"
    rule_globs: list[str] = field(default_factory=list)

GitHubClientFactory = Callable[[], GitHubClient]


def verify_github_signature(payload: bytes, signature_header: str | None, secret: str | None) -> bool:
    """Validate GitHub's `X-Hub-Signature-256` header in constant time."""
    if not secret or not signature_header or not signature_header.startswith("sha256="):
        return False
    provided = signature_header.removeprefix("sha256=").strip().lower()
    expected = hmac.new(secret.encode("utf-8"), payload, hashlib.sha256).hexdigest()
    return hmac.compare_digest(provided, expected)


def _strip_html_and_quotes(body: str) -> str:
    without_comments = HTML_COMMENT_RE.sub(" ", body)
    lines = [line for line in without_comments.splitlines() if not line.lstrip().startswith(">")]
    return "\n".join(lines)


def _strip_quoted_and_code(body: str) -> str:
    without_quotes = _strip_html_and_quotes(body)
    without_fences = CODE_FENCE_RE.sub(" ", without_quotes)
    return INLINE_CODE_RE.sub(" ", without_fences)


def _remove_mention_outside_code(text: str, mention_re: re.Pattern[str]) -> str:
    """Strip `@bisect` mentions outside fenced/inline code spans so backticked paths stay intact."""
    parts = re.split(r"(```.*?```|`[^`\n]+`)", text, flags=re.DOTALL)
    out = [part if (idx % 2 == 1) else mention_re.sub("", part) for idx, part in enumerate(parts)]
    return "".join(out).strip()


def is_preserved_bisect_disposition(status_reason: str | None) -> bool:
    """Return True when a finding status was explicitly cleared/retracted by Bisect."""
    reason = (status_reason or "").strip()
    return (
        reason
        in (
            "cleared_on_rereview",
            "verified_resolved_in_thread",
            "fixed_before_merge",
            "fixed_in_followup_pr",
        )
        or reason.startswith(
            ("retracted_by_bisect", "fixed_before_merge", "fixed_in_followup_pr")
        )
    )


def should_overwrite_finding_status(
    current_status: str | None,
    current_reason: str | None,
    derived_status: str,
) -> bool:
    """Preserve Bisect-verified dispositions against downgrades to open or generic thread_resolved."""
    if not is_preserved_bisect_disposition(current_reason):
        return True
    if derived_status == "open":
        return False
    if current_status == "addressed" and derived_status == "addressed":
        return False
    return True


def parse_bot_command(
    body: str,
    bot_handle: str,
    *,
    shadow_on_greptile: bool = False,
    is_reply_to_bisect_finding: bool = False,
) -> ParsedBotCommand | None:
    """Parse an `@bisect` command (review, effort override, inline thread Q&A, or `remember`)."""
    if not body:
        return None
    cleaned = _strip_quoted_and_code(body)
    raw_unquoted = _strip_html_and_quotes(body)
    handles = [h.strip().lstrip("@") for h in bot_handle.split(",") if h.strip().lstrip("@")]
    if handles:
        alt = "|".join(re.escape(h) for h in sorted(handles, key=len, reverse=True))
        bot_re = re.compile(rf"(?<![A-Za-z0-9_-])@(?:{alt})(?:\[bot\])?(?![A-Za-z0-9_-])", re.IGNORECASE)
        if bot_re.search(cleaned):
            remainder = _remove_mention_outside_code(raw_unquoted, bot_re)
            if not remainder:
                return ParsedBotCommand(kind="review", hint=None)

            teach_match = _TEACH_CMD_RE.match(remainder)
            if teach_match:
                raw_rule = teach_match.group(1).strip()
                scope: Literal["repository", "organization"] = "repository"
                if _ORG_FLAG_RE.search(raw_rule):
                    scope = "organization"
                    raw_rule = _ORG_FLAG_RE.sub(" ", raw_rule).strip()
                raw_globs: list[str] = []
                for gm in _GLOB_FLAG_RE.finditer(raw_rule):
                    raw_globs.append((gm.group(1) or gm.group(2) or gm.group(3) or "").strip("`"))
                raw_rule = _GLOB_FLAG_RE.sub(" ", raw_rule).strip()
                raw_rule = re.sub(r"\s+", " ", raw_rule).strip(" \t\r\n:;-")
                if len(raw_rule) >= 5:
                    return ParsedBotCommand(
                        kind="teach_rule",
                        hint=raw_rule[:2000],
                        rule_body=raw_rule[:2000],
                        rule_scope=scope,
                        rule_globs=normalize_file_globs(",".join(raw_globs)),
                    )

            fix_ci_match = _FIX_CI_CMD_RE.match(remainder)
            if fix_ci_match:
                tail = fix_ci_match.group(1).strip()
                return ParsedBotCommand(
                    kind="fix_ci",
                    hint=(tail[:4000] if tail else None),
                )

            fix_pr_match = _FIX_PR_CMD_RE.match(remainder)
            if fix_pr_match:
                tail = fix_pr_match.group(1).strip()
                return ParsedBotCommand(
                    kind="fix_pr",
                    hint=(tail[:4000] if tail else None),
                )

            rev_match = _EXPLICIT_REVIEW_RE.match(remainder)
            if rev_match:
                after_rev = rev_match.group(1).strip()
                eff_match = _EFFORT_PREFIX_RE.match(after_rev) if after_rev else None
                if eff_match:
                    effort = eff_match.group(1).lower()
                    tail = eff_match.group(2).strip()
                    return ParsedBotCommand(
                        kind="review",
                        effort_override=effort,  # type: ignore[arg-type]
                        hint=(tail[:4000] if tail else None),
                    )
                return ParsedBotCommand(
                    kind="review",
                    hint=(after_rev[:4000] if after_rev else None),
                )

            eff_match = _EFFORT_PREFIX_RE.match(remainder)
            if eff_match:
                effort = eff_match.group(1).lower()
                tail = eff_match.group(2).strip()
                return ParsedBotCommand(
                    kind="review",
                    effort_override=effort,  # type: ignore[arg-type]
                    hint=(tail[:4000] if tail else None),
                )

            if is_reply_to_bisect_finding:
                return ParsedBotCommand(
                    kind="thread_reply",
                    hint=remainder[:4000],
                )

            return ParsedBotCommand(
                kind="review",
                hint=remainder[:4000],
            )

    if shadow_on_greptile and GREPTILE_TAG_RE.search(cleaned):
        hint = GREPTILE_TAG_RE.sub("", cleaned).strip()
        hint = re.sub(r"^review\b[:\-\s]*", "", hint, flags=re.IGNORECASE).strip()
        return ParsedBotCommand(kind="shadow_greptile", hint=(hint[:4000] if hint else None))
    return None


def parse_bot_mention(
    body: str,
    bot_handle: str,
    *,
    shadow_on_greptile: bool = False,
) -> tuple[str | None, str | None]:
    """Detect `@<bot_handle>` (or `@greptile` in shadow mode), returning `(trigger_type, hint)`."""
    cmd = parse_bot_command(body, bot_handle, shadow_on_greptile=shadow_on_greptile)
    if cmd is None:
        return None, None
    if cmd.kind == "shadow_greptile":
        return "shadow_greptile", cmd.hint
    return "mention", cmd.hint


def _is_in_target_org(payload: dict[str, Any], target_org: str) -> bool:
    want = target_org.strip().lower()
    if not want:
        return True
    repo_data = payload.get("repository") or {}
    owner_login = (repo_data.get("owner") or {}).get("login")
    if owner_login:
        return str(owner_login).lower() == want
    org_login = (payload.get("organization") or {}).get("login")
    if org_login:
        return str(org_login).lower() == want
    return False


def upsert_user_from_payload(
    session: Session,
    data: dict[str, Any] | None,
    *,
    is_org_member: bool | None = None,
    org_role: str | None = _UNSET,
) -> GitHubUser | None:
    if not data or not data.get("login"):
        return None
    login = str(data["login"])
    gh_id = int(data["id"]) if data.get("id") is not None else None
    user: GitHubUser | None = None
    if gh_id is not None:
        user = session.scalar(select(GitHubUser).where(GitHubUser.github_id == gh_id))
        if user is None:
            by_login = session.scalar(
                select(GitHubUser).where(func.lower(GitHubUser.login) == login.lower())
            )
            if by_login is not None:
                if by_login.github_id is None:
                    user = by_login
                else:
                    _displace_stale_login_collision(
                        session, login=login, incoming_github_id=gh_id
                    )
    else:
        user = session.scalar(
            select(GitHubUser).where(func.lower(GitHubUser.login) == login.lower())
        )
    bot_flag = is_bot_login(login, data.get("type"))
    if user is None:
        resolved_role = (
            ("member" if is_org_member else None)
            if org_role is _UNSET
            else normalize_org_role(org_role)
        )
        user = GitHubUser(
            github_id=gh_id,
            login=login,
            name=data.get("name"),
            avatar_url=data.get("avatar_url"),
            is_bot=bot_flag,
            is_org_member=bool(is_org_member) if is_org_member is not None else False,
            org_role=resolved_role,
        )
        session.add(user)
        session.flush()
        return user
    if gh_id is not None and user.login != login:
        _displace_stale_login_collision(
            session, login=login, incoming_github_id=gh_id, exclude_row_id=user.id
        )
    user.login = login
    if gh_id is not None and user.github_id is None:
        user.github_id = gh_id
    if data.get("name"):
        user.name = data["name"]
    if data.get("avatar_url"):
        user.avatar_url = data["avatar_url"]
    user.is_bot = bot_flag
    if is_org_member is not None:
        user.is_org_member = is_org_member
        if not is_org_member and org_role is _UNSET:
            user.org_role = None
        elif is_org_member and org_role is _UNSET and user.org_role is None:
            user.org_role = "member"
    if org_role is not _UNSET:
        user.org_role = normalize_org_role(org_role)
    return user


def record_webhook_delivery(
    session: Session, delivery_id: str | None, event_type: str
) -> bool:
    """Record `X-GitHub-Delivery` UUID in `webhook_deliveries`; return False on duplicate replay."""
    cleaned = (delivery_id or "").strip()[:128]
    if not cleaned:
        return True
    existing = session.get(WebhookDelivery, cleaned)
    if existing is not None:
        return False
    try:
        with session.begin_nested():
            session.add(WebhookDelivery(delivery_id=cleaned, event_type=(event_type or "")[:64]))
            session.flush()
        return True
    except IntegrityError:
        return False


def _release_webhook_delivery(session: Session, delivery_id: str | None) -> None:
    """Delete a recorded delivery ID before a retryable 503 (works on Postgres, SQLite, and autocommit D1)."""
    cleaned = (delivery_id or "").strip()[:128]
    if not cleaned:
        return
    try:
        session.execute(delete(WebhookDelivery).where(WebhookDelivery.delivery_id == cleaned))
        session.commit()
    except Exception:
        logger.debug("Could not release webhook delivery %s for retry", cleaned, exc_info=True)


def _record_commit_push_provenance(
    session: Session, repo_id: int, shas: Sequence[str], pushed_by: str
) -> None:
    """Append immutable webhook push provenance `(repo_id, commit_sha, pushed_by)` rows."""
    actor = (pushed_by or "").strip()[:128]
    if not actor or not shas:
        return
    unique_shas: list[str] = []
    seen: set[str] = set()
    for raw in shas:
        cleaned = (raw or "").strip().lower()[:64]
        if cleaned and cleaned not in ZERO_SHAS and cleaned not in seen:
            seen.add(cleaned)
            unique_shas.append(cleaned)
            if len(unique_shas) >= 250:
                break
    if not unique_shas:
        return
    existing: set[str] = set()
    for idx in range(0, len(unique_shas), 80):
        chunk = unique_shas[idx : idx + 80]
        rows = session.scalars(
            select(CommitPushProvenance.commit_sha).where(
                CommitPushProvenance.repo_id == repo_id,
                CommitPushProvenance.pushed_by == actor,
                CommitPushProvenance.commit_sha.in_(chunk),
            )
        ).all()
        existing.update(rows)
    # Flush pending outer-transaction updates (e.g. upsert_pr_from_rest head_sha) before opening
    # savepoints so a concurrent IntegrityError rollback only discards the duplicate provenance row.
    session.flush()
    for commit_sha in unique_shas:
        if commit_sha in existing:
            continue
        try:
            with session.begin_nested():
                session.add(
                    CommitPushProvenance(
                        repo_id=repo_id,
                        commit_sha=commit_sha,
                        pushed_by=actor,
                    )
                )
                session.flush()
        except IntegrityError:
            pass


def _payload_matches_org(payload: dict[str, Any], org: Organization) -> bool:
    """Verify repository owner or organization block matches the resolved installation org."""
    repo_data = payload.get("repository") or {}
    owner = repo_data.get("owner") or {}
    if owner:
        owner_id = owner.get("id")
        owner_login = str(owner.get("login") or "").strip()
        if org.github_account_id is not None and owner_id is not None:
            return int(owner_id) == int(org.github_account_id)
        if owner_login:
            return owner_login.lower() == org.github_login.lower()
    org_data = payload.get("organization") or {}
    if org_data:
        org_id_gh = org_data.get("id")
        org_login = str(org_data.get("login") or "").strip()
        if org.github_account_id is not None and org_id_gh is not None:
            return int(org_id_gh) == int(org.github_account_id)
        if org_login:
            return org_login.lower() == org.github_login.lower()
    return True


def upsert_repo_from_payload(
    session: Session,
    data: dict[str, Any],
    *,
    org_id: int | None = None,
    settings: Settings | None = None,
) -> Repo:
    full_name = str(data["full_name"])
    name = str(data.get("name") or full_name.rsplit("/", 1)[-1])
    gh_id = data.get("id")
    incoming_gh_id = int(gh_id) if gh_id is not None else None
    incoming_org_id = int(org_id) if org_id is not None else None

    repo = resolve_repo_for_upsert(
        session,
        full_name=full_name,
        incoming_github_id=incoming_gh_id,
        incoming_org_id=incoming_org_id,
    )
    pushed_raw = data.get("pushed_at")
    pushed_at: datetime | None = None
    if isinstance(pushed_raw, int | float):
        pushed_at = datetime.fromtimestamp(pushed_raw, tz=UTC)
    elif isinstance(pushed_raw, str):
        pushed_at = parse_gh_datetime(pushed_raw)

    if repo is None:
        inferred_org = full_name.split("/", 1)[0] if "/" in full_name else None
        strict_multi = (
            is_multi_org_strict(session, settings)
            if settings is not None
            else (int(session.scalar(select(func.count(Organization.id))) or 0) > 1)
        )
        defaults = load_repo_defaults(
            session,
            github_org=inferred_org,
            org_id=incoming_org_id,
            allow_app_fallback=(not strict_multi),
        )
        repo = Repo(
            org_id=incoming_org_id,
            github_id=incoming_gh_id,
            full_name=full_name,
            name=name,
            default_branch=str(data.get("default_branch") or "main"),
            is_private=bool(data.get("private", True)),
            is_archived=bool(data.get("archived", False)),
            is_fork=bool(data.get("fork", False)),
            pushed_at=pushed_at,
            **repo_defaults_to_model_kwargs(defaults),
        )
        session.add(repo)
        session.flush()
        return repo

    if incoming_org_id is not None and repo.org_id is None:
        repo.org_id = incoming_org_id
    if incoming_gh_id is not None and repo.github_id is None:
        repo.github_id = incoming_gh_id
    if repo.full_name != full_name:
        displace_stale_repo_full_name_collision(
            session,
            full_name=full_name,
            incoming_github_id=(
                incoming_gh_id if incoming_gh_id is not None else repo.github_id
            ),
            incoming_org_id=(
                incoming_org_id if incoming_org_id is not None else repo.org_id
            ),
            exclude_repo_id=repo.id,
        )
    repo.full_name = full_name
    repo.name = name
    if data.get("default_branch"):
        repo.default_branch = str(data["default_branch"])
    if "private" in data:
        repo.is_private = bool(data["private"])
    if "archived" in data:
        repo.is_archived = bool(data["archived"])
    if "fork" in data:
        repo.is_fork = bool(data["fork"])
    if pushed_at is not None:
        repo.pushed_at = pushed_at
    return repo


def upsert_pr_from_rest(session: Session, repo: Repo, pr_data: dict[str, Any]) -> PullRequest:
    number = int(pr_data["number"])
    author_data = pr_data.get("user") or {}
    author_login = str(author_data.get("login") or "ghost")
    author_is_bot = is_bot_login(author_login, author_data.get("type"))
    upsert_user_from_payload(session, author_data)

    merged_at = parse_gh_datetime(pr_data.get("merged_at"))
    closed_at = parse_gh_datetime(pr_data.get("closed_at"))
    now = datetime.now(UTC)
    created_at = parse_gh_datetime(pr_data.get("created_at")) or now
    updated_at = parse_gh_datetime(pr_data.get("updated_at")) or now
    raw_state = str(pr_data.get("state") or "open").upper()
    state = "MERGED" if merged_at is not None or pr_data.get("merged") else raw_state
    merge_time_seconds = (
        max(0, int((merged_at - created_at).total_seconds())) if merged_at is not None else None
    )

    head = pr_data.get("head") or {}
    base = pr_data.get("base") or {}
    head_repo_full = (head.get("repo") or {}).get("full_name")
    is_fork = bool(head_repo_full and str(head_repo_full).lower() != repo.full_name.lower())
    title = str(pr_data.get("title") or "")
    labels = [
        str(lbl["name"])
        for lbl in (pr_data.get("labels") or [])
        if isinstance(lbl, dict) and lbl.get("name")
    ]
    requested_reviewers: list[str] = []
    seen_req: set[str] = set()
    for item in pr_data.get("requested_reviewers") or []:
        if isinstance(item, dict) and item.get("login"):
            h = str(item["login"]).strip().lower()
            if h and h not in seen_req:
                seen_req.add(h)
                requested_reviewers.append(h)
    for item in pr_data.get("requested_teams") or []:
        if isinstance(item, dict) and item.get("slug"):
            h = str(item["slug"]).strip().lower()
            if h and h not in seen_req:
                seen_req.add(h)
                requested_reviewers.append(h)
    raw_mergeable = pr_data.get("mergeable")
    mergeable_str = (
        "MERGEABLE" if raw_mergeable is True else ("CONFLICTING" if raw_mergeable is False else None)
    )
    raw_merge_state = str(pr_data.get("mergeable_state") or "").strip().upper() or None

    pr = session.scalar(
        select(PullRequest).where(PullRequest.repo_id == repo.id, PullRequest.number == number)
    )
    if pr is None:
        pr = PullRequest(
            github_id=int(pr_data["id"]) if pr_data.get("id") is not None else None,
            node_id=pr_data.get("node_id"),
            repo_id=repo.id,
            number=number,
            title=title,
            body=pr_data.get("body"),
            state=state,
            is_draft=bool(pr_data.get("draft", False)),
            is_fork=is_fork,
            is_revert_or_hotfix=bool(REVERT_OR_HOTFIX_RE.search(title)),
            author_login=author_login,
            author_is_bot=author_is_bot,
            base_ref=str(base.get("ref") or repo.default_branch),
            head_ref=str(head.get("ref") or ""),
            base_sha=base.get("sha"),
            head_sha=head.get("sha"),
            merge_commit_sha=pr_data.get("merge_commit_sha"),
            additions=int(pr_data.get("additions") or 0),
            deletions=int(pr_data.get("deletions") or 0),
            changed_files=int(pr_data.get("changed_files") or 0),
            commits_count=int(pr_data.get("commits") or 0),
            labels=labels,
            url=str(pr_data.get("html_url") or ""),
            created_at_github=created_at,
            updated_at_github=updated_at,
            merged_at=merged_at,
            closed_at=closed_at,
            merge_time_seconds=merge_time_seconds,
            mergeable=mergeable_str,
            merge_state_status=raw_merge_state,
            requested_reviewers=requested_reviewers,
        )
        session.add(pr)
        session.flush()
        invalidate_pr_context_cache(pr.node_id)
        return pr

    prev_head_sha = pr.head_sha
    if pr_data.get("id") is not None:
        pr.github_id = int(pr_data["id"])
    if pr_data.get("node_id"):
        pr.node_id = pr_data["node_id"]
    pr.title = title
    pr.body = pr_data.get("body")
    pr.state = state
    pr.is_draft = bool(pr_data.get("draft", False))
    pr.is_fork = is_fork
    pr.is_revert_or_hotfix = bool(REVERT_OR_HOTFIX_RE.search(title))
    pr.author_login = author_login
    pr.author_is_bot = author_is_bot
    pr.base_ref = str(base.get("ref") or pr.base_ref)
    pr.head_ref = str(head.get("ref") or pr.head_ref)
    if base.get("sha"):
        pr.base_sha = base["sha"]
    if head.get("sha"):
        pr.head_sha = head["sha"]
    if pr_data.get("merge_commit_sha"):
        pr.merge_commit_sha = pr_data["merge_commit_sha"]
    if head.get("sha") and head.get("sha") != prev_head_sha:
        pr.checks_state = None
        pr.checks_blocking_count = 0
        pr.checks_pending_count = 0
        pr.mergeable = mergeable_str
        pr.merge_state_status = raw_merge_state
        pr.github_context_synced_at = None
    else:
        if mergeable_str is not None:
            pr.mergeable = mergeable_str
        if raw_merge_state is not None:
            pr.merge_state_status = raw_merge_state
    if "requested_reviewers" in pr_data or "requested_teams" in pr_data:
        pr.requested_reviewers = requested_reviewers
    invalidate_pr_context_cache(pr.node_id)
    if "additions" in pr_data:
        pr.additions = int(pr_data["additions"] or 0)
    if "deletions" in pr_data:
        pr.deletions = int(pr_data["deletions"] or 0)
    if "changed_files" in pr_data:
        pr.changed_files = int(pr_data["changed_files"] or 0)
    if "commits" in pr_data:
        pr.commits_count = int(pr_data["commits"] or 0)
    pr.labels = labels
    if pr_data.get("html_url"):
        pr.url = str(pr_data["html_url"])
    pr.updated_at_github = updated_at
    pr.merged_at = merged_at
    pr.closed_at = closed_at
    pr.merge_time_seconds = merge_time_seconds
    return pr


def _is_author_excluded(
    repo: Repo,
    author_login: str,
    *,
    paused_authors: list[str] | None = None,
    settings: Settings | None = None,
) -> bool:
    lower = author_login.strip().lower()
    if settings is not None:
        default_excluded = settings.default_excluded_authors
    else:
        inferred_org = repo.full_name.split("/", 1)[0] if "/" in repo.full_name else None
        default_excluded = default_excluded_authors_for_org(inferred_org)
    excluded = {a.lower() for a in default_excluded}
    excluded.update(str(a).lower() for a in (repo.excluded_authors or []))
    if paused_authors:
        excluded.update(str(a).strip().lower() for a in paused_authors if a)
    return lower in excluded


def supersede_queued_jobs(
    session: Session,
    *,
    repo_id: int,
    pr_number: int,
    keep_head_sha: str,
    shadow_mode: bool | None = None,
) -> int:
    stmt = select(ReviewJob).where(
        ReviewJob.repo_id == repo_id,
        ReviewJob.pr_number == pr_number,
        ReviewJob.status == "queued",
        ReviewJob.head_sha != keep_head_sha,
        ReviewJob.trigger_type.notin_(tuple(NON_REVIEW_TRIGGER_TYPES)),
    )
    if shadow_mode is not None:
        stmt = stmt.where(ReviewJob.shadow_mode.is_(shadow_mode))
    stale = session.scalars(stmt).all()
    now = datetime.now(UTC)
    for job in stale:
        job.status = "superseded"
        job.completed_at = now
        job.error_message = f"Superseded by newer head SHA {keep_head_sha[:7]}"
    return len(stale)


def enqueue_review_job(
    session: Session,
    *,
    repo: Repo,
    pr_number: int,
    head_sha: str,
    trigger_type: str,
    triggered_by: str | None,
    trigger_hint: str | None = None,
    trigger_comment_id: int | None = None,
    trigger_comment_kind: str | None = None,
    parent_comment_id: int | None = None,
    effort_override: str | None = None,
    shadow_mode: bool = False,
    debounce_seconds: int = 0,
) -> ReviewJob | None:
    """Insert a queued `ReviewJob` idempotently and supersede older queued SHAs."""
    if not head_sha or not SHA_RE.match(head_sha):
        return None
    is_non_review = trigger_type in NON_REVIEW_TRIGGER_TYPES
    if trigger_comment_id is not None:
        existing = session.scalar(
            select(ReviewJob).where(
                ReviewJob.repo_id == repo.id,
                ReviewJob.pr_number == pr_number,
                ReviewJob.trigger_comment_id == trigger_comment_id,
            )
        )
        if existing is not None:
            return None
    elif not is_non_review:
        existing_active = session.scalar(
            select(ReviewJob).where(
                ReviewJob.repo_id == repo.id,
                ReviewJob.pr_number == pr_number,
                ReviewJob.head_sha == head_sha,
                ReviewJob.shadow_mode.is_(shadow_mode),
                ReviewJob.trigger_type.notin_(tuple(NON_REVIEW_TRIGGER_TYPES)),
                ReviewJob.status.in_(("queued", "running")),
            )
        )
        if existing_active is not None:
            if (
                debounce_seconds <= 0
                and existing_active.status == "queued"
                and existing_active.next_attempt_at is not None
            ):
                existing_active.next_attempt_at = None
                session.flush()
            return None

    if not is_non_review:
        supersede_queued_jobs(
            session,
            repo_id=repo.id,
            pr_number=pr_number,
            keep_head_sha=head_sha,
            shadow_mode=shadow_mode,
        )
    next_attempt_at = (
        datetime.now(UTC) + timedelta(seconds=debounce_seconds)
        if debounce_seconds > 0
        else None
    )
    job = ReviewJob(
        repo_id=repo.id,
        pr_number=pr_number,
        trigger_type=trigger_type,
        trigger_comment_id=trigger_comment_id,
        trigger_comment_kind=trigger_comment_kind,
        parent_comment_id=parent_comment_id,
        triggered_by=triggered_by,
        trigger_hint=trigger_hint,
        effort_override=effort_override,
        shadow_mode=shadow_mode,
        head_sha=head_sha,
        status="queued",
        next_attempt_at=next_attempt_at,
    )
    session.add(job)
    session.flush()
    return job


def _mark_kb_repo_dirty(session: Session, repo_full_name: str, head_sha: str) -> None:
    setting = session.get(AppSetting, KB_DIRTY_REPOS_KEY)
    now_iso = datetime.now(UTC).isoformat()
    if setting is None:
        setting = AppSetting(
            key=KB_DIRTY_REPOS_KEY,
            value_json={repo_full_name: {"head_sha": head_sha, "pushed_at": now_iso}},
        )
        session.add(setting)
        return
    updated = dict(setting.value_json or {})
    updated[repo_full_name] = {"head_sha": head_sha, "pushed_at": now_iso}
    setting.value_json = updated


def _recompute_finding_status(session: Session, finding: BotFinding) -> None:
    replies = session.scalars(
        select(FindingReply).where(
            FindingReply.finding_id == finding.id, FindingReply.author_is_bot.is_(False)
        )
    ).all()
    pr = session.get(PullRequest, finding.pull_request_id) if finding.pull_request_id else None
    pr_merged = bool(pr and pr.state == "MERGED")
    status, reason = derive_finding_status(
        reply_dispositions=[r.disposition for r in replies],
        thread_resolved=finding.thread_resolved,
        is_outdated=finding.status_reason == "diff_hunk_updated_before_merge",
        upvotes=finding.upvotes,
        downvotes=finding.downvotes,
        pr_merged=pr_merged,
    )
    if not should_overwrite_finding_status(finding.status, finding.status_reason, status):
        return
    finding.status = status
    finding.status_reason = reason


def enqueue_reconcile_merged_pr_job(
    session: Session,
    *,
    repo: Repo,
    pr: PullRequest,
    triggered_by: str | None,
) -> ReviewJob | None:
    """Idempotently queue a lightweight post-merge finding reconciliation job if candidates exist."""
    merge_sha = (pr.merge_commit_sha or pr.head_sha or "").strip()
    if not merge_sha or merge_sha in ZERO_SHAS or not SHA_RE.match(merge_sha):
        return None

    # Fast non-blocking DB pre-filter: only queue if the repo has open Bisect findings
    # on this PR (Case A) or on any earlier merged PR (Case B).
    has_same_pr_open = (
        session.scalar(
            select(BotFinding.id)
            .join(BotReviewRun, BotReviewRun.id == BotFinding.run_id)
            .where(
                BotFinding.repo_id == repo.id,
                BotFinding.pr_number == pr.number,
                BotFinding.source == "bisect",
                BotFinding.status == "open",
                BotReviewRun.shadow_mode.is_(False),
            )
            .limit(1)
        )
        is not None
    )
    has_candidates = has_same_pr_open or (
        session.scalar(
            select(BotFinding.id)
            .join(BotReviewRun, BotReviewRun.id == BotFinding.run_id)
            .join(
                PullRequest,
                and_(
                    PullRequest.repo_id == BotFinding.repo_id,
                    PullRequest.number == BotFinding.pr_number,
                ),
            )
            .where(
                BotFinding.repo_id == repo.id,
                BotFinding.pr_number != pr.number,
                BotFinding.source == "bisect",
                BotFinding.status == "open",
                BotReviewRun.shadow_mode.is_(False),
                PullRequest.state == "MERGED",
                PullRequest.base_ref == repo.default_branch,
            )
            .limit(1)
        )
        is not None
    )
    if not has_candidates:
        return None

    existing = session.scalar(
        select(ReviewJob)
        .where(
            ReviewJob.repo_id == repo.id,
            ReviewJob.trigger_type == RECONCILE_TRIGGER_TYPE,
            ReviewJob.head_sha == merge_sha,
            ReviewJob.status.in_(("queued", "running", "completed")),
        )
        .limit(1)
    )
    if existing is not None:
        return None

    hint_payload = json.dumps(
        {
            "merge_commit_sha": pr.merge_commit_sha,
            "pr_head_sha": pr.head_sha,
            "base_ref": pr.base_ref,
            "base_sha": pr.base_sha,
            "pr_title": (pr.title or "")[:300],
        }
    )
    try:
        with session.begin_nested():
            job = enqueue_review_job(
                session,
                repo=repo,
                pr_number=pr.number,
                head_sha=merge_sha,
                trigger_type=RECONCILE_TRIGGER_TYPE,
                triggered_by=triggered_by,
                trigger_hint=hint_payload,
                shadow_mode=False,
            )
            return job
    except IntegrityError:
        logger.debug(
            "Reconciliation job already queued for %s@%s.", repo.full_name, merge_sha[:7]
        )
        return None


def _saas_entitlement_check_title(deny_reason: str | None) -> str:
    lowered = (deny_reason or "").lower()
    if "trial" in lowered:
        return "Bisect free trial expired"
    if "daily" in lowered:
        return "Daily PR review allowance reached"
    if "concurrency" in lowered:
        return "Organization concurrency limit reached"
    if "subscription" in lowered or "billing" in lowered:
        return "Bisect billing action required"
    return "Bisect review paused (plan or billing limit)"


def _post_webhook_check_run_safely(
    gh_factory: GitHubClientFactory | None,
    repo_full_name: str,
    *,
    head_sha: str,
    status: str,
    conclusion: str | None = None,
    title: str,
    summary: str,
) -> int | None:
    if gh_factory is None or "/" not in repo_full_name or not head_sha:
        return None
    owner, name = repo_full_name.split("/", 1)
    try:
        with gh_factory() as gh:
            if hasattr(gh, "set_request_policy"):
                gh.set_request_policy(timeout=5.0, max_retries=0)
            cr = gh.create_check_run(
                owner,
                name,
                name=CHECK_RUN_NAME,
                head_sha=head_sha,
                status=status,
                conclusion=conclusion,
                title=title,
                summary=summary,
            )
            return int(cr["id"]) if isinstance(cr, dict) and cr.get("id") is not None else None
    except Exception as exc:
        logger.warning(
            "Could not post %s check run on %s@%s: %s",
            status,
            repo_full_name,
            head_sha[:7],
            exc,
        )
        return None


def _resolve_pr_head_sha(
    session: Session,
    repo: Repo,
    pr_number: int,
    gh_factory: GitHubClientFactory | None,
) -> tuple[PullRequest | None, str | None]:
    pr = session.scalar(
        select(PullRequest).where(PullRequest.repo_id == repo.id, PullRequest.number == pr_number)
    )
    if pr is not None and pr.head_sha and gh_factory is None:
        return pr, pr.head_sha
    if gh_factory is not None:
        owner, name = repo.full_name.split("/", 1)
        try:
            with gh_factory() as gh:
                if hasattr(gh, "set_request_policy"):
                    gh.set_request_policy(timeout=5.0, max_retries=0)
                pr_data = gh.get_pull_request(owner, name, pr_number)
            pr = upsert_pr_from_rest(session, repo, pr_data)
            return pr, pr.head_sha
        except Exception as exc:
            logger.warning("Could not refresh PR %s#%d head SHA: %s", repo.full_name, pr_number, exc)
    return pr, pr.head_sha if pr else None


def _resolve_effective_github_app_id(session: Session, settings: Settings) -> int | None:
    """Resolve the active GitHub App ID (env key path -> DB platform app -> env app ID)."""
    if settings.github_app_id and settings.github_app_private_key_path:
        return parse_integration_id(settings.github_app_id)
    db_app = get_platform_github_app(session)
    if db_app is not None and db_app.app_id is not None:
        return parse_integration_id(str(db_app.app_id))
    return parse_integration_id(settings.github_app_id)


def _find_existing_repo_from_payload(
    session: Session,
    data: dict[str, Any],
    *,
    org_id: int | None = None,
) -> Repo | None:
    """Look up an existing `Repo` by immutable `github_id` first, then compatible `full_name`."""
    full_name = str(data.get("full_name") or "").strip()
    raw_gh_id = data.get("id")
    incoming_gh_id: int | None = None
    if raw_gh_id is not None and not isinstance(raw_gh_id, bool):
        try:
            incoming_gh_id = int(raw_gh_id)
        except (TypeError, ValueError):
            incoming_gh_id = None

    if incoming_gh_id is not None:
        by_gh_id = session.scalar(select(Repo).where(Repo.github_id == incoming_gh_id))
        if by_gh_id is not None:
            if org_id is not None and by_gh_id.org_id is not None and by_gh_id.org_id != org_id:
                return None
            return by_gh_id

    if not full_name:
        return None
    matches = session.scalars(
        select(Repo)
        .where(func.lower(Repo.full_name) == full_name.lower())
        .order_by(Repo.id.asc())
    ).all()
    for candidate in matches:
        if org_id is not None and candidate.org_id is not None and candidate.org_id != org_id:
            continue
        if (
            incoming_gh_id is not None
            and candidate.github_id is not None
            and int(candidate.github_id) != incoming_gh_id
        ):
            continue
        return candidate
    return None


def _check_run_matches_app_id(run: dict[str, Any], expected_app_id: int | None) -> bool:
    if expected_app_id is None:
        return True
    raw_app = run.get("app")
    if not isinstance(raw_app, dict):
        return False
    raw_id = raw_app.get("id")
    if raw_id is None or isinstance(raw_id, bool):
        return False
    try:
        return int(raw_id) == expected_app_id
    except (TypeError, ValueError):
        return False


def _check_run_id_key(run: dict[str, Any]) -> int:
    raw_id = run.get("id")
    if raw_id is None or isinstance(raw_id, bool):
        return 0
    try:
        return int(raw_id)
    except (TypeError, ValueError):
        return 0


def _is_permanent_github_client_error(exc: Exception) -> bool:
    """Return True for non-retryable GitHub 4xx responses (excluding 429 rate limits)."""
    return (
        isinstance(exc, httpx.HTTPStatusError)
        and 400 <= exc.response.status_code < 500
        and exc.response.status_code != 429
    )


def evaluate_merge_group_check(
    gh: Any,
    owner: str,
    name: str,
    head_ref: str,
    *,
    app_id: int | str | None = None,
    session: Session | None = None,
    repo_id: int | None = None,
) -> tuple[str, str, str]:
    """Return `(conclusion, title, summary)` for `Bisect Review` on a GitHub merge-queue commit.

    GitHub re-runs required status checks on synthetic `gh-readonly-queue` merge commits.
    Bisect does not re-review the merge commit: it verifies that the queued PR's live head SHA
    has a completed, passing `Bisect Review` check (`success` or non-draft excluded-author
    `skipped`) posted by this GitHub App and fails closed otherwise.
    """
    cleaned_ref = (head_ref or "").strip()
    match = MERGE_GROUP_PR_RE.search(cleaned_ref)
    if match is None:
        safe_ref = re.sub(r"[`\r\n]+", " ", cleaned_ref).strip()[:120] or "(missing)"
        return (
            "failure",
            "Unknown merge-queue entry",
            f"Could not determine a queued PR number from `{safe_ref}`.",
        )
    pr_number = int(match.group(1))
    if pr_number <= 0:
        return (
            "failure",
            "Unknown merge-queue entry",
            "Invalid pull request number in merge-queue ref.",
        )

    pr_data = gh.get_pull_request(owner, name, pr_number)
    head_obj = pr_data.get("head") if isinstance(pr_data, dict) else None
    pr_head_sha = str(head_obj.get("sha") or "").strip() if isinstance(head_obj, dict) else ""
    if not pr_head_sha or pr_head_sha in ZERO_SHAS or not SHA_RE.match(pr_head_sha):
        return (
            "failure",
            f"PR #{pr_number} has no head SHA",
            f"Could not resolve a valid head commit SHA for `#{pr_number}`.",
        )

    expected_app_id = (
        app_id
        if isinstance(app_id, int) and not isinstance(app_id, bool) and app_id > 0
        else parse_integration_id(str(app_id) if app_id is not None else None)
    )
    runs = gh.get_commit_check_runs(owner, name, pr_head_sha, check_name=CHECK_RUN_NAME)
    ours = [
        run
        for run in (runs or [])
        if isinstance(run, dict)
        and run.get("name") == CHECK_RUN_NAME
        and _check_run_matches_app_id(run, expected_app_id)
    ]
    latest = max(ours, key=_check_run_id_key, default=None)
    if latest is None:
        return (
            "failure",
            f"PR #{pr_number} has no passing {CHECK_RUN_NAME}",
            f"`{CHECK_RUN_NAME}` on `{pr_head_sha[:7]}` is missing (strict 5/5 requires `success` or `skipped`).",
        )

    latest_status = str(latest.get("status") or "").strip().lower()
    latest_conclusion = str(latest.get("conclusion") or "").strip().lower()
    if (
        latest_status == "completed"
        and latest_conclusion in STRICT_MERGE_GROUP_PASSING_CONCLUSIONS
    ):
        if latest_conclusion == "skipped":
            output = latest.get("output")
            out_title = str(output.get("title") or "").strip().lower() if isinstance(output, dict) else ""
            is_draft = isinstance(pr_data, dict) and bool(pr_data.get("draft"))
            if is_draft or not out_title.startswith("skipped (excluded author"):
                return (
                    "failure",
                    f"PR #{pr_number} {CHECK_RUN_NAME} was skipped (not excluded author)",
                    f"`{CHECK_RUN_NAME}` on `{pr_head_sha[:7]}` concluded `skipped` without an "
                    "excluded-author exemption; wait for a completed 5/5 review before merging.",
                )
        if session is not None and repo_id is not None:
            has_active_review = (
                session.scalar(
                    select(ReviewJob.id)
                    .where(
                        ReviewJob.repo_id == repo_id,
                        ReviewJob.pr_number == pr_number,
                        ReviewJob.head_sha == pr_head_sha,
                        ReviewJob.shadow_mode.is_(False),
                        ReviewJob.trigger_type.notin_(tuple(NON_REVIEW_TRIGGER_TYPES)),
                        ReviewJob.status.in_(("queued", "running")),
                    )
                    .limit(1)
                )
                is not None
            )
            if has_active_review:
                return (
                    "failure",
                    f"PR #{pr_number} {CHECK_RUN_NAME} is still in progress",
                    f"A `{CHECK_RUN_NAME}` job for `{pr_head_sha[:7]}` is still queued or running.",
                )
        return (
            "success",
            f"PR #{pr_number} passed {CHECK_RUN_NAME}",
            f"Verified from `{CHECK_RUN_NAME}` on `{pr_head_sha[:7]}` ({latest_conclusion}).",
        )

    raw_state = latest_conclusion or latest_status or "missing"
    safe_state = re.sub(r"[^a-zA-Z0-9_-]+", "", raw_state) or "unknown"
    return (
        "failure",
        f"PR #{pr_number} has no passing {CHECK_RUN_NAME}",
        f"`{CHECK_RUN_NAME}` on `{pr_head_sha[:7]}` is `{safe_state}` "
        "(strict 5/5 requires `success` or `skipped`).",
    )


def handle_github_webhook(
    session: Session,
    settings: Settings,
    event: str,
    payload: dict[str, Any],
    *,
    gh_factory: GitHubClientFactory | None = None,
    delivery_id: str | None = None,
) -> dict[str, Any]:
    """Process one verified GitHub webhook delivery inside the caller's DB session."""
    enqueued_job_ids: list[int] = []
    resolved_org_id: list[int | None] = [None]

    def _track_job(job: ReviewJob | None) -> ReviewJob | None:
        if job is not None and job.id is not None and int(job.id) not in enqueued_job_ids:
            enqueued_job_ids.append(int(job.id))
        return job

    try:
        result = _handle_github_webhook_impl(
            session,
            settings,
            event,
            payload,
            gh_factory=gh_factory,
            delivery_id=delivery_id,
            track_job=_track_job,
            resolved_org_id=resolved_org_id,
        )
    except CrossOrgRepoConflictError as exc:
        logger.warning(
            "Ignoring webhook %s due to cross-org repository github_id conflict: %s",
            event,
            exc,
        )
        result = {
            "status": "ignored",
            "event": event,
            "reason": "repo_org_mismatch",
        }
    result.setdefault("enqueued_job_ids", enqueued_job_ids)
    result.setdefault("org_id", resolved_org_id[0])
    return result


def _handle_github_webhook_impl(
    session: Session,
    settings: Settings,
    event: str,
    payload: dict[str, Any],
    *,
    gh_factory: GitHubClientFactory | None = None,
    delivery_id: str | None = None,
    track_job: Callable[[ReviewJob | None], ReviewJob | None],
    resolved_org_id: list[int | None],
) -> dict[str, Any]:
    if delivery_id and not record_webhook_delivery(session, delivery_id, event):
        return {
            "status": "ignored",
            "ignored": "duplicate_delivery",
            "event": event,
            "delivery_id": delivery_id,
        }

    if event == "ping":
        return {"status": "ok", "event": "ping", "zen": payload.get("zen")}

    action = str(payload.get("action") or "")

    # GitHub App lifecycle events provision/update tenant Organizations directly.
    if event == "installation":
        inst = payload.get("installation") or {}
        inst_id_raw = inst.get("id")
        account = inst.get("account") or {}
        acct_login = str(account.get("login") or "").strip()
        acct_id_raw = account.get("id")
        acct_type = str(account.get("type") or "Organization")
        if not acct_login:
            return {"status": "ignored", "event": event, "reason": "missing_installation_account"}

        status_map = {
            "created": "active",
            "unsuspend": "active",
            "new_permissions_accepted": "suspended" if inst.get("suspended_at") else "active",
            "suspend": "suspended",
            "deleted": "uninstalled",
        }
        next_status = status_map.get(action)
        if next_status is None:
            return {"status": "ignored", "event": event, "action": action}

        inst_id_int = int(inst_id_raw) if inst_id_raw is not None else None
        acct_id_int = int(acct_id_raw) if acct_id_raw is not None else None
        if action != "created":
            existing_org: Organization | None = None
            if inst_id_int is not None:
                existing_org = session.scalar(
                    select(Organization).where(Organization.installation_id == inst_id_int)
                )
            if existing_org is None and acct_id_int is not None:
                existing_org = session.scalar(
                    select(Organization).where(Organization.github_account_id == acct_id_int)
                )
            if existing_org is None:
                existing_org = session.scalar(
                    select(Organization).where(
                        func.lower(Organization.github_login) == acct_login.lower()
                    )
                )
            if existing_org is not None:
                existing_status = (existing_org.installation_status or "").strip().lower()
                if action != "deleted" and existing_status == "uninstalled":
                    return {
                        "status": "ignored",
                        "event": event,
                        "action": action,
                        "reason": "installation_uninstalled",
                        "org_id": existing_org.id,
                        "org": existing_org.github_login,
                        "installation_status": existing_org.installation_status,
                    }
                if (
                    inst_id_int is not None
                    and existing_org.installation_id is not None
                    and int(existing_org.installation_id) != inst_id_int
                ):
                    return {
                        "status": "ignored",
                        "event": event,
                        "action": action,
                        "reason": "stale_installation_id",
                        "org_id": existing_org.id,
                        "org": existing_org.github_login,
                        "installation_status": existing_org.installation_status,
                    }

        org = upsert_org_from_installation(
            session,
            github_account_id=acct_id_int,
            github_login=acct_login,
            account_type=acct_type,
            installation_id=inst_id_int,
            status=next_status,
            permissions=inst.get("permissions"),
            settings=settings,
        )
        synced_repos = 0
        if action == "created":
            for r_data in payload.get("repositories") or []:
                if isinstance(r_data, dict) and r_data.get("full_name"):
                    try:
                        upsert_repo_from_payload(
                            session, r_data, org_id=org.id, settings=settings
                        )
                        synced_repos += 1
                    except CrossOrgRepoConflictError as exc:
                        logger.warning(
                            "Skipping cross-org conflicting repo %s during installation.created for org %s: %s",
                            r_data.get("full_name"),
                            org.github_login,
                            exc,
                        )
            sender = payload.get("sender")
            if isinstance(sender, dict) and sender.get("login"):
                sender_user = upsert_user_from_payload(
                    session, sender, is_org_member=True, org_role="admin"
                )
                if sender_user is not None:
                    upsert_org_membership(
                        session, org_id=org.id, user_id=sender_user.id, role="admin"
                    )
        revoked_tokens = 0
        if action == "deleted":
            now_ts = datetime.now(UTC)
            strict_multi = is_multi_org_strict(session, settings)
            tok_org_cond = (
                McpToken.org_id == org.id
                if strict_multi
                else or_(McpToken.org_id == org.id, McpToken.org_id.is_(None))
            )
            code_org_cond = (
                McpSetupCode.org_id == org.id
                if strict_multi
                else or_(McpSetupCode.org_id == org.id, McpSetupCode.org_id.is_(None))
            )
            revoked_res = session.execute(
                update(McpToken)
                .where(tok_org_cond, McpToken.revoked_at.is_(None))
                .values(revoked_at=now_ts)
            )
            revoked_tokens = int(revoked_res.rowcount or 0)
            session.execute(
                update(McpSetupCode)
                .where(code_org_cond, McpSetupCode.consumed_at.is_(None))
                .values(consumed_at=now_ts)
            )
            session.execute(delete(OrgMembership).where(OrgMembership.org_id == org.id))
            session.flush()
            clear_org_role_cache()
        res: dict[str, Any] = {
            "status": "ok",
            "event": event,
            "action": action,
            "org_id": org.id,
            "org": org.github_login,
            "installation_status": org.installation_status,
            "repos_synced": synced_repos,
        }
        if action == "deleted":
            res["mcp_tokens_revoked"] = revoked_tokens
        return res

    if event == "installation_repositories":
        inst = payload.get("installation") or {}
        inst_id_raw = inst.get("id")
        org: Organization | None = None
        if inst_id_raw is not None:
            org = session.scalar(
                select(Organization).where(Organization.installation_id == int(inst_id_raw))
            )
        if org is None:
            account = inst.get("account") or {}
            acct_login = str(account.get("login") or "").strip()
            acct_id_raw = account.get("id")
            if acct_login:
                org = upsert_org_from_installation(
                    session,
                    github_account_id=int(acct_id_raw) if acct_id_raw is not None else None,
                    github_login=acct_login,
                    account_type=str(account.get("type") or "Organization"),
                    installation_id=int(inst_id_raw) if inst_id_raw is not None else None,
                    status="active",
                    permissions=inst.get("permissions"),
                    settings=settings,
                )
        elif inst.get("permissions"):
            update_org_installation_permissions(org, inst.get("permissions"))
        if org is None:
            return {"status": "ignored", "event": event, "reason": "unknown_installation"}

        added_count = 0
        for r_data in payload.get("repositories_added") or []:
            if isinstance(r_data, dict) and r_data.get("full_name"):
                try:
                    upsert_repo_from_payload(session, r_data, org_id=org.id, settings=settings)
                    added_count += 1
                except CrossOrgRepoConflictError as exc:
                    logger.warning(
                        "Skipping cross-org conflicting repo %s during installation_repositories for org %s: %s",
                        r_data.get("full_name"),
                        org.github_login,
                        exc,
                    )

        removed_count = 0
        for r_data in payload.get("repositories_removed") or []:
            if not isinstance(r_data, dict):
                continue
            r_full = str(r_data.get("full_name") or "").strip()
            r_gh_id = r_data.get("id")
            repo_row: Repo | None = None
            if r_gh_id is not None:
                repo_row = session.scalar(select(Repo).where(Repo.github_id == int(r_gh_id)))
            if repo_row is None and r_full:
                stmt = select(Repo).where(
                    func.lower(Repo.full_name) == r_full.lower(),
                    (Repo.org_id == org.id) | Repo.org_id.is_(None),
                )
                if r_gh_id is not None:
                    stmt = stmt.where(
                        (Repo.github_id == int(r_gh_id)) | Repo.github_id.is_(None)
                    )
                repo_row = session.scalar(stmt)
            if repo_row is not None and (repo_row.org_id is None or repo_row.org_id == org.id):
                repo_row.reviews_enabled = False
                repo_row.kb_enabled = False
                removed_count += 1

        return {
            "status": "ok",
            "event": event,
            "action": action,
            "org_id": org.id,
            "org": org.github_login,
            "added": added_count,
            "removed": removed_count,
        }

    # Resolve tenant organization from `installation.id` (falling back to single-org self_hosted).
    active_org: Organization | None = None
    inst_payload = payload.get("installation")
    inst_id_val = (
        int(inst_payload["id"])
        if isinstance(inst_payload, dict) and inst_payload.get("id") is not None
        else None
    )
    if inst_id_val is not None:
        active_org = session.scalar(
            select(Organization).where(Organization.installation_id == inst_id_val)
        )

    if active_org is not None:
        if active_org.installation_status != "active":
            return {
                "status": "ignored",
                "event": event,
                "reason": f"installation_{active_org.installation_status}",
            }
        if not _payload_matches_org(payload, active_org):
            return {"status": "ignored", "event": event, "reason": "installation_org_mismatch"}
        if (
            gh_factory is None
            and active_org.installation_id is not None
            and has_configured_github_app(settings, db=session)
        ):
            _org_inst_id = active_org.installation_id
            _repo_payload = payload.get("repository")
            _webhook_repo_name = (
                str(_repo_payload.get("name") or _repo_payload.get("full_name") or "").strip()
                if isinstance(_repo_payload, dict)
                and event
                not in (
                    "installation",
                    "installation_repositories",
                    "organization",
                    "member",
                    "membership",
                    "team",
                )
                else ""
            )
            _webhook_repos = [_webhook_repo_name] if _webhook_repo_name else None
            gh_factory = lambda: create_github_client(  # noqa: E731
                settings,
                installation_id=_org_inst_id,
                repositories=_webhook_repos,
                db=session,
                timeout=5.0,
                max_retries=0,
            )
    else:
        if settings.deployment_mode == "saas":
            return {"status": "ignored", "event": event, "reason": "unknown_installation"}
        if not _is_in_target_org(payload, settings.github_org):
            return {"status": "ignored", "event": event, "reason": "outside_target_org"}
        active_org = session.scalar(
            select(Organization).where(
                func.lower(Organization.github_login) == settings.github_org.strip().lower()
            )
        )

    active_org_id = active_org.id if active_org is not None else None
    resolved_org_id[0] = active_org_id
    active_org_login = active_org.github_login if active_org is not None else settings.github_org

    # The admin backend override changes whether the personal-seat trigger guard applies.
    guard_settings = effective_settings(session, settings, org_id=active_org_id)

    if event == "repository":
        repo_data = payload.get("repository")
        if not repo_data:
            return {"status": "ignored", "event": event, "reason": "missing_repository"}
        repo = upsert_repo_from_payload(session, repo_data, org_id=active_org_id, settings=settings)
        return {"status": "ok", "event": event, "action": action, "repo": repo.full_name}

    if event == "team":
        team_data = payload.get("team") or {}
        slug = team_data.get("slug")
        if not slug:
            return {"status": "ignored", "event": event, "reason": "missing_team"}
        team = None
        if team_data.get("id") is not None:
            by_id = session.scalar(
                select(GitHubTeam).where(GitHubTeam.github_id == int(team_data["id"]))
            )
            if by_id is not None and (
                active_org_id is None or by_id.org_id is None or by_id.org_id == active_org_id
            ):
                team = by_id
        if team is None:
            stmt = select(GitHubTeam).where(GitHubTeam.slug == str(slug))
            if active_org_id is not None:
                stmt = stmt.where(GitHubTeam.org_id == active_org_id)
            team = session.scalar(stmt)
        if action == "deleted":
            if team is not None:
                session.delete(team)
            if settings.admin_team_set:
                clear_org_role_cache()
            return {"status": "ok", "event": event, "action": action, "team": slug}
        if team is None:
            team = GitHubTeam(
                org_id=active_org_id,
                github_id=int(team_data["id"]) if team_data.get("id") is not None else None,
                slug=str(slug),
                name=str(team_data.get("name") or slug),
                description=team_data.get("description"),
            )
            session.add(team)
        else:
            if active_org_id is not None and team.org_id is None:
                team.org_id = active_org_id
            team.slug = str(slug)
            team.name = str(team_data.get("name") or slug)
            team.description = team_data.get("description")
        if settings.admin_team_set:
            clear_org_role_cache()
        return {"status": "ok", "event": event, "action": action, "team": slug}

    if event == "organization":
        membership = payload.get("membership") or {}
        user_data = membership.get("user") or payload.get("user") or {}
        login = user_data.get("login")
        if not login:
            return {"status": "ignored", "event": event, "reason": "missing_member"}
        if action == "member_added":
            role = normalize_org_role(membership.get("role")) or "member"
            user = upsert_user_from_payload(session, user_data, is_org_member=True, org_role=role)
            assert user is not None
            if active_org_id is not None:
                upsert_org_membership(session, org_id=active_org_id, user_id=user.id, role=role)
            invalidate_org_role_cache(active_org_login, user.login)
            return {
                "status": "ok",
                "event": event,
                "action": action,
                "member": user.login,
                "org_role": role,
            }
        if action == "member_removed":
            gh_id = user_data.get("id")
            existing: GitHubUser | None = None
            if gh_id is not None:
                existing = session.scalar(
                    select(GitHubUser).where(GitHubUser.github_id == int(gh_id))
                )
            if existing is None:
                by_login = session.scalar(
                    select(GitHubUser).where(func.lower(GitHubUser.login) == str(login).lower())
                )
                if by_login is not None and (
                    gh_id is None
                    or by_login.github_id is None
                    or int(by_login.github_id) == int(gh_id)
                ):
                    existing = by_login
            revoked_tokens = revoke_user_mcp_credentials(
                session,
                str(login),
                org_id=active_org_id if settings.deployment_mode == "saas" else None,
            )
            if existing is not None:
                if active_org_id is not None:
                    session.execute(
                        delete(OrgMembership).where(
                            OrgMembership.org_id == active_org_id,
                            OrgMembership.user_id == existing.id,
                        )
                    )
                if settings.deployment_mode == "self_hosted":
                    existing.is_org_member = False
                    existing.org_role = None
                if existing.login.lower() != str(login).lower():
                    revoked_tokens += revoke_user_mcp_credentials(
                        session,
                        existing.login,
                        org_id=active_org_id if settings.deployment_mode == "saas" else None,
                    )
                invalidate_org_role_cache(active_org_login, existing.login)
            invalidate_org_role_cache(active_org_login, str(login))
            if settings.deployment_mode == "saas" and active_org_id is not None:
                publish_coordinator_event(
                    active_org_id,
                    "member_removed",
                    {"login": str(login)},
                    settings,
                )
            return {
                "status": "ok",
                "event": event,
                "action": action,
                "member": str(login),
                "mcp_tokens_revoked": revoked_tokens,
            }
        return {"status": "ignored", "event": event, "action": action}

    if event == "membership":
        team_data = payload.get("team") or {}
        member_data = payload.get("member") or {}
        slug = team_data.get("slug")
        if not slug or not member_data.get("login"):
            return {"status": "ignored", "event": event, "reason": "incomplete_membership"}
        team = None
        if team_data.get("id") is not None:
            by_id = session.scalar(
                select(GitHubTeam).where(GitHubTeam.github_id == int(team_data["id"]))
            )
            if by_id is not None and (
                active_org_id is None or by_id.org_id is None or by_id.org_id == active_org_id
            ):
                team = by_id
        if team is None:
            stmt = select(GitHubTeam).where(GitHubTeam.slug == str(slug))
            if active_org_id is not None:
                stmt = stmt.where(GitHubTeam.org_id == active_org_id)
            team = session.scalar(stmt)
        if team is None:
            team = GitHubTeam(
                org_id=active_org_id,
                github_id=int(team_data["id"]) if team_data.get("id") is not None else None,
                slug=str(slug),
                name=str(team_data.get("name") or slug),
            )
            session.add(team)
            session.flush()
        user = upsert_user_from_payload(session, member_data, is_org_member=True)
        assert user is not None
        if action == "added":
            exists = session.scalar(
                select(TeamMembership).where(
                    TeamMembership.team_id == team.id, TeamMembership.user_id == user.id
                )
            )
            if exists is None:
                session.add(TeamMembership(team_id=team.id, user_id=user.id))
        elif action == "removed":
            session.execute(
                delete(TeamMembership).where(
                    TeamMembership.team_id == team.id, TeamMembership.user_id == user.id
                )
            )
            if settings.deployment_mode == "saas" and active_org_id is not None:
                publish_coordinator_event(
                    active_org_id,
                    "member_removed",
                    {"login": user.login, "team": str(slug)},
                    settings,
                )
        invalidate_org_role_cache(active_org_login, user.login)
        return {"status": "ok", "event": event, "action": action, "team": slug, "member": user.login}

    if event == "push":
        repo_data = payload.get("repository") or {}
        if not repo_data.get("full_name"):
            return {"status": "ignored", "event": event, "reason": "missing_repository"}
        repo = upsert_repo_from_payload(session, repo_data, org_id=active_org_id, settings=settings)
        after_sha = str(payload.get("after") or "")
        ref = str(payload.get("ref") or "")
        webhook_sender = str((payload.get("sender") or {}).get("login") or "").strip()
        if ref.startswith("refs/heads/") and webhook_sender:
            pushed_shas: list[str] = []
            raw_commits = payload.get("commits")
            if isinstance(raw_commits, list):
                for entry in raw_commits:
                    if isinstance(entry, dict):
                        cid = str(entry.get("id") or "").strip()
                        if cid and cid not in ZERO_SHAS and cid not in pushed_shas:
                            pushed_shas.append(cid)
            if after_sha and after_sha not in ZERO_SHAS and after_sha not in pushed_shas:
                pushed_shas.append(after_sha)
            if pushed_shas:
                _record_commit_push_provenance(session, repo.id, pushed_shas, webhook_sender)
        if (
            repo.kb_enabled
            and ref == f"refs/heads/{repo.default_branch}"
            and after_sha
            and after_sha not in ZERO_SHAS
        ):
            _mark_kb_repo_dirty(session, repo.full_name, after_sha)
            return {"status": "ok", "event": event, "repo": repo.full_name, "kb_dirty": True}
        return {"status": "ok", "event": event, "repo": repo.full_name, "kb_dirty": False}

    if event == "pull_request":
        repo_data = payload.get("repository") or {}
        pr_data = payload.get("pull_request") or {}
        if not repo_data.get("full_name") or not pr_data.get("number"):
            return {"status": "ignored", "event": event, "reason": "missing_pr"}
        repo = upsert_repo_from_payload(session, repo_data, org_id=active_org_id, settings=settings)
        pr = upsert_pr_from_rest(session, repo, pr_data)
        audit_findings_resolved = 0
        reconcile_job_id: int | None = None
        if action == "closed":
            from roe_bisect.audits.autofix import reconcile_autofix_jobs_for_closed_pr

            reconcile_autofix_jobs_for_closed_pr(
                session,
                repo_id=repo.id,
                pr_number=pr.number,
                merged=(pr.state == "MERGED"),
            )
            if pr.state == "MERGED" and pr.base_ref == repo.default_branch:
                audit_findings_resolved = resolve_linked_findings_for_merged_pr(
                    session,
                    repo_id=repo.id,
                    pr_number=pr.number,
                    merge_sha=pr.merge_commit_sha,
                )
                if guard_settings.finding_reconcile_enabled:
                    sender_login = (payload.get("sender") or {}).get("login") or pr.author_login
                    rec_job = track_job(
                        enqueue_reconcile_merged_pr_job(
                            session,
                            repo=repo,
                            pr=pr,
                            triggered_by=sender_login,
                        )
                    )
                    reconcile_job_id = rec_job.id if rec_job is not None else None
        superseded = 0
        dismissed_approvals = 0
        if action in ("opened", "synchronize") and pr.head_sha:
            webhook_sender = str((payload.get("sender") or {}).get("login") or "").strip()
            if webhook_sender:
                _record_commit_push_provenance(session, repo.id, [pr.head_sha], webhook_sender)
        if action == "synchronize" and pr.head_sha:
            superseded = supersede_queued_jobs(
                session, repo_id=repo.id, pr_number=pr.number, keep_head_sha=pr.head_sha
            )
            bisect_bot_logins = get_bisect_bot_logins(settings)
            has_local_bisect_approval = (
                session.scalar(
                    select(HumanReview.id).where(
                        HumanReview.pull_request_id == pr.id,
                        HumanReview.state == "APPROVED",
                        HumanReview.author_login.in_(tuple(bisect_bot_logins)),
                        HumanReview.commit_sha != pr.head_sha,
                    ).limit(1)
                )
                is not None
            )
            if gh_factory is not None and (
                repo.auto_merge_enabled or repo.auto_approve_on_5 or has_local_bisect_approval
            ):
                owner, name = repo.full_name.split("/", 1)
                with gh_factory() as gh:
                    dismissed_ids = dismiss_stale_bisect_approvals(
                        gh,
                        owner,
                        name,
                        pr.number,
                        pr.head_sha,
                        reason=f"Dismissing prior `bisect` auto-approval after new commit `{pr.head_sha[:7]}`.",
                        include_current_sha=False,
                        bot_logins=bisect_bot_logins,
                    )
                dismissed_approvals = len(dismissed_ids)
                if dismissed_ids:
                    rows = session.scalars(
                        select(HumanReview).where(HumanReview.github_id.in_(dismissed_ids))
                    ).all()
                    for row in rows:
                        row.state = "DISMISSED"
        queued_job_id: int | None = None
        skipped_reason: str | None = None
        trigger_mode = normalize_trigger_mode(repo.trigger_mode)
        strict_5_gated = is_repo_strict_5_gated(
            reviews_enabled=repo.reviews_enabled,
            trigger_mode=trigger_mode,
            auto_merge_enabled=repo.auto_merge_enabled,
            auto_approve_on_5=repo.auto_approve_on_5,
        )
        is_pr_head_action = action in ("opened", "reopened", "ready_for_review", "synchronize")
        paused_authors = load_paused_authors(
            session,
            org_id=repo.org_id,
            allow_app_fallback=(not is_multi_org_strict(session, settings)),
        )
        author_excluded = _is_author_excluded(
            repo, pr.author_login, paused_authors=paused_authors, settings=settings
        )
        draft_skipped = bool(pr.is_draft and not repo.review_drafts)
        should_trigger = (
            repo.reviews_enabled
            and pr.state == "OPEN"
            and not draft_skipped
            and not author_excluded
            and trigger_mode == "push"
            and is_pr_head_action
        )
        if should_trigger and pr.head_sha:
            already_reviewed_sha = (
                action in ("ready_for_review", "reopened")
                and session.scalar(
                    select(BotReviewRun.id)
                    .where(
                        BotReviewRun.repo_id == repo.id,
                        BotReviewRun.pr_number == pr.number,
                        BotReviewRun.source == "bisect",
                        BotReviewRun.status == "completed",
                        BotReviewRun.shadow_mode.is_(False),
                        BotReviewRun.head_sha == pr.head_sha,
                    )
                    .limit(1)
                )
                is not None
            )
            if already_reviewed_sha:
                logger.info(
                    "Skipping duplicate %s review on %s#%d@%s (already reviewed).",
                    action,
                    repo.full_name,
                    pr.number,
                    pr.head_sha[:7],
                )
            else:
                sender = (payload.get("sender") or {}).get("login") or pr.author_login
                ok, reason = check_trigger_authorized(
                    triggered_by=sender, pr_author=pr.author_login, settings=guard_settings
                )
                if ok:
                    entitled, deny_reason = check_org_saas_entitlement(
                        session, active_org, settings
                    )
                    if not entitled:
                        skipped_reason = deny_reason
                        logger.info(
                            "Skipping SaaS PR review enqueue on %s#%d: %s",
                            repo.full_name,
                            pr.number,
                            deny_reason,
                        )
                        if strict_5_gated and gh_factory is not None:
                            _post_webhook_check_run_safely(
                                gh_factory,
                                repo.full_name,
                                head_sha=pr.head_sha,
                                status="completed",
                                conclusion="action_required",
                                title=_saas_entitlement_check_title(deny_reason),
                                summary=deny_reason
                                or "Automated Bisect PR review was paused due to organization billing or plan limits.",
                            )
                    else:
                        debounce_s = (
                            max(0, int(guard_settings.synchronize_debounce_seconds))
                            if action == "synchronize"
                            else 0
                        )
                        job = track_job(
                            enqueue_review_job(
                                session,
                                repo=repo,
                                pr_number=pr.number,
                                head_sha=pr.head_sha,
                                trigger_type=f"pr_{action}",
                                triggered_by=sender,
                                debounce_seconds=debounce_s,
                            )
                        )
                        queued_job_id = job.id if job else None
                        if job is not None and strict_5_gated and gh_factory is not None:
                            cr_id = _post_webhook_check_run_safely(
                                gh_factory,
                                repo.full_name,
                                head_sha=pr.head_sha,
                                status="queued",
                                title="Queued for Bisect review",
                                summary=f"Queued `bisect` review for `{pr.head_sha[:7]}` (strict 5/5 required).",
                            )
                            if cr_id is not None:
                                job.check_run_id = cr_id
                else:
                    logger.info("Skipping auto-review on %s#%d: %s", repo.full_name, pr.number, reason)
                    if strict_5_gated and gh_factory is not None:
                        _post_webhook_check_run_safely(
                            gh_factory,
                            repo.full_name,
                            head_sha=pr.head_sha,
                            status="completed",
                            conclusion="action_required",
                            title="Waiting for authorized @bisect review",
                            summary=f"Auto-review skipped (`{reason}`). Comment `@bisect` to run a required 5/5 review.",
                        )
        elif (
            strict_5_gated
            and pr.state == "OPEN"
            and pr.head_sha
            and is_pr_head_action
            and gh_factory is not None
        ):
            if author_excluded or draft_skipped:
                skip_title = (
                    f"Skipped (excluded author `{pr.author_login}`)"
                    if author_excluded
                    else "Skipped (draft PR)"
                )
                skip_summary = (
                    "Excluded by repository auto-review settings; `Bisect 5/5 Gate` does not block this PR."
                    if author_excluded
                    else "Draft PR reviews are disabled for this repository; review will run when marked ready for review."
                )
                _post_webhook_check_run_safely(
                    gh_factory,
                    repo.full_name,
                    head_sha=pr.head_sha,
                    status="completed",
                    conclusion="skipped",
                    title=skip_title,
                    summary=skip_summary,
                )
            elif trigger_mode == "mention" and (repo.auto_merge_enabled or repo.auto_approve_on_5):
                has_completed_or_active = (
                    session.scalar(
                        select(BotReviewRun.id)
                        .where(
                            BotReviewRun.repo_id == repo.id,
                            BotReviewRun.pr_number == pr.number,
                            BotReviewRun.source == "bisect",
                            BotReviewRun.status == "completed",
                            BotReviewRun.shadow_mode.is_(False),
                            BotReviewRun.head_sha == pr.head_sha,
                        )
                        .limit(1)
                    )
                    is not None
                    or session.scalar(
                        select(ReviewJob.id)
                        .where(
                            ReviewJob.repo_id == repo.id,
                            ReviewJob.pr_number == pr.number,
                            ReviewJob.head_sha == pr.head_sha,
                            ReviewJob.shadow_mode.is_(False),
                            ReviewJob.status.in_(("queued", "running")),
                        )
                        .limit(1)
                    )
                    is not None
                )
                if not has_completed_or_active:
                    _post_webhook_check_run_safely(
                        gh_factory,
                        repo.full_name,
                        head_sha=pr.head_sha,
                        status="completed",
                        conclusion="action_required",
                        title="Waiting for @bisect review",
                        summary=(
                            "This repository requires a strict 5/5 Bisect review before merging. "
                            "Comment `@bisect` when ready."
                        ),
                    )
        pr_result: dict[str, Any] = {
            "status": "ok",
            "event": event,
            "action": action,
            "repo": repo.full_name,
            "pr_number": pr.number,
            "superseded_jobs": superseded,
            "dismissed_approvals": dismissed_approvals,
            "queued_job_id": queued_job_id,
            "reconcile_job_id": reconcile_job_id,
            "audit_findings_resolved": audit_findings_resolved,
        }
        if skipped_reason is not None:
            pr_result["skipped_reason"] = skipped_reason
        return pr_result

    if event == "pull_request_review":
        repo_data = payload.get("repository") or {}
        pr_data = payload.get("pull_request") or {}
        rev_data = payload.get("review") or {}
        if not repo_data.get("full_name") or not pr_data.get("number") or not rev_data.get("id"):
            return {"status": "ignored", "event": event, "reason": "missing_review"}
        repo = upsert_repo_from_payload(session, repo_data, org_id=active_org_id, settings=settings)
        pr = upsert_pr_from_rest(session, repo, pr_data)
        reviewer_data = rev_data.get("user") or {}
        reviewer_login = str(reviewer_data.get("login") or "ghost")
        reviewer_is_bot = is_bot_login(reviewer_login, reviewer_data.get("type"))
        upsert_user_from_payload(session, reviewer_data)
        submitted_at = parse_gh_datetime(rev_data.get("submitted_at")) or datetime.now(UTC)
        gh_id = int(rev_data["id"])
        existing = session.scalar(select(HumanReview).where(HumanReview.github_id == gh_id))
        rev_state = str(rev_data.get("state") or "COMMENTED").upper()
        if existing is None:
            session.add(
                HumanReview(
                    github_id=gh_id,
                    pull_request_id=pr.id,
                    repo_id=repo.id,
                    author_login=reviewer_login,
                    author_is_bot=reviewer_is_bot,
                    state=rev_state,
                    commit_sha=rev_data.get("commit_id"),
                    submitted_at=submitted_at,
                )
            )
        else:
            existing.state = str(rev_data.get("state") or existing.state).upper()
        if rev_state in ("APPROVED", "CHANGES_REQUESTED", "DISMISSED"):
            pr.github_context_synced_at = None
        if not reviewer_is_bot and (
            pr.first_human_review_at is None or submitted_at < pr.first_human_review_at
        ):
            pr.first_human_review_at = submitted_at
        return {"status": "ok", "event": event, "action": action, "review_id": gh_id}

    if event == "pull_request_review_comment":
        if action != "created":
            return {"status": "ignored", "event": event, "action": action}
        repo_data = payload.get("repository") or {}
        pr_data = payload.get("pull_request") or {}
        comment = payload.get("comment") or {}
        if not repo_data.get("full_name") or not pr_data.get("number") or not comment.get("id"):
            return {"status": "ignored", "event": event, "reason": "missing_comment"}
        repo = upsert_repo_from_payload(session, repo_data, org_id=active_org_id, settings=settings)
        pr = upsert_pr_from_rest(session, repo, pr_data)
        author_data = comment.get("user") or {}
        author_login = str(author_data.get("login") or "ghost")
        author_is_bot = is_bot_login(author_login, author_data.get("type"))
        upsert_user_from_payload(session, author_data)
        comment_id = int(comment["id"])
        created_at = parse_gh_datetime(comment.get("created_at")) or datetime.now(UTC)

        if not author_is_bot:
            existing_hc = session.scalar(
                select(HumanReviewComment).where(HumanReviewComment.github_id == comment_id)
            )
            if existing_hc is None:
                session.add(
                    HumanReviewComment(
                        github_id=comment_id,
                        pull_request_id=pr.id,
                        repo_id=repo.id,
                        author_login=author_login,
                        path=str(comment.get("path") or ""),
                        created_at_github=created_at,
                    )
                )

        body = str(comment.get("body") or "")
        parent_id = comment.get("in_reply_to_id")
        finding: BotFinding | None = None
        reply_recorded = False
        if parent_id is not None:
            finding = session.scalar(
                select(BotFinding).where(BotFinding.github_comment_id == int(parent_id))
            )
            if finding is None:
                prior_reply = session.scalar(
                    select(FindingReply).where(FindingReply.github_comment_id == int(parent_id))
                )
                if prior_reply is not None:
                    finding = session.get(BotFinding, prior_reply.finding_id)
            if finding is not None:
                existing_reply = session.scalar(
                    select(FindingReply).where(FindingReply.github_comment_id == comment_id)
                )
                if existing_reply is None:
                    session.add(
                        FindingReply(
                            github_comment_id=comment_id,
                            finding_id=finding.id,
                            author_login=author_login,
                            author_is_bot=author_is_bot,
                            body=body,
                            disposition="other"
                            if author_is_bot
                            else classify_reply_disposition(body),
                            created_at_github=created_at,
                        )
                    )
                    session.flush()
                    if not author_is_bot:
                        _recompute_finding_status(session, finding)
                    reply_recorded = True

        queued_job_id = None
        command_kind: str | None = None
        skipped_reason_rc: str | None = None
        if not author_is_bot and repo.reviews_enabled and pr.state == "OPEN" and pr.head_sha:
            is_bisect_thread = finding is not None and finding.source == "bisect"
            cmd = parse_bot_command(
                body,
                settings.bot_handle,
                shadow_on_greptile=settings.shadow_on_greptile,
                is_reply_to_bisect_finding=is_bisect_thread,
            )
            if cmd is not None:
                command_kind = cmd.kind
                ok, _ = check_trigger_authorized(
                    triggered_by=author_login, pr_author=pr.author_login, settings=guard_settings
                )
                if ok:
                    if cmd.kind == "teach_rule":
                        teach_payload = json.dumps(
                            {
                                "rule_body": cmd.rule_body,
                                "rule_scope": cmd.rule_scope,
                                "rule_globs": cmd.rule_globs,
                                "comment_url": str(comment.get("html_url") or ""),
                                "path": str(comment.get("path") or ""),
                                "author_association": str(comment.get("author_association") or ""),
                            }
                        )
                        job = track_job(
                            enqueue_review_job(
                                session,
                                repo=repo,
                                pr_number=pr.number,
                                head_sha=pr.head_sha,
                                trigger_type="teach_rule",
                                triggered_by=author_login,
                                trigger_hint=teach_payload,
                                trigger_comment_id=comment_id,
                                trigger_comment_kind="review",
                                parent_comment_id=(
                                    finding.github_comment_id
                                    if finding is not None and finding.github_comment_id is not None
                                    else (int(parent_id) if parent_id is not None else comment_id)
                                ),
                                shadow_mode=False,
                            )
                        )
                        queued_job_id = job.id if job else None
                    elif cmd.kind in ("fix_pr", "fix_ci"):
                        caps = derive_installation_capabilities(
                            active_org.installation_permissions if active_org is not None else None
                        )
                        if caps["permissions_known"] and not caps["autofix_prs"]:
                            skipped_reason_rc = (
                                "Bisect is installed in Read-Only mode (Contents: Read) and cannot "
                                "push autofix commits. Grant Contents: Read & Write to enable autofix."
                            )
                            readonly_reply = (
                                "Bisect is connected in **Read-Only mode** (`Contents: Read`) on this workspace, "
                                "so `@bisect fix` / `@bisect fix-ci` cannot push commits or open Auto-PRs. "
                                "Code reviews, inline comments, and Knowledge Base stay active; grant "
                                "`Contents: Read & Write` on a self-hosted GitHub App to enable autofix."
                            )
                            if gh_factory is not None and "/" in repo.full_name:
                                try:
                                    owner_name, repo_slug = repo.full_name.split("/", 1)
                                    reply_target_id = (
                                        finding.github_comment_id
                                        if finding is not None and finding.github_comment_id is not None
                                        else (int(parent_id) if parent_id is not None else comment_id)
                                    )
                                    with gh_factory() as gh:
                                        if reply_target_id is not None:
                                            gh.reply_to_pull_request_review_comment(
                                                owner_name,
                                                repo_slug,
                                                pr.number,
                                                int(reply_target_id),
                                                readonly_reply,
                                            )
                                        else:
                                            gh.create_issue_comment(
                                                owner_name, repo_slug, pr.number, readonly_reply
                                            )
                                except Exception:
                                    logger.debug(
                                        "Failed posting inline read-only autofix notice on %s#%s",
                                        repo.full_name,
                                        pr.number,
                                        exc_info=True,
                                    )
                        else:
                            entitled, deny_reason = check_org_saas_entitlement(
                                session, active_org, settings
                            )
                            if not entitled:
                                skipped_reason_rc = deny_reason
                            else:
                                job = track_job(
                                    enqueue_review_job(
                                        session,
                                        repo=repo,
                                        pr_number=pr.number,
                                        head_sha=pr.head_sha,
                                        trigger_type=cmd.kind,
                                        triggered_by=author_login,
                                        trigger_hint=cmd.hint,
                                        trigger_comment_id=comment_id,
                                        trigger_comment_kind="review",
                                        parent_comment_id=(
                                            finding.github_comment_id
                                            if finding is not None and finding.github_comment_id is not None
                                            else None
                                        ),
                                        shadow_mode=False,
                                    )
                                )
                                queued_job_id = job.id if job else None
                    elif cmd.kind == "thread_reply" and finding is not None:
                        job = track_job(
                            enqueue_review_job(
                                session,
                                repo=repo,
                                pr_number=pr.number,
                                head_sha=pr.head_sha,
                                trigger_type="thread_reply",
                                triggered_by=author_login,
                                trigger_hint=cmd.hint,
                                trigger_comment_id=comment_id,
                                trigger_comment_kind="review",
                                parent_comment_id=finding.github_comment_id,
                                shadow_mode=False,
                            )
                        )
                        queued_job_id = job.id if job else None
                    else:
                        entitled, deny_reason = check_org_saas_entitlement(
                            session, active_org, settings
                        )
                        if not entitled:
                            skipped_reason_rc = deny_reason
                            if (
                                cmd.kind != "shadow_greptile"
                                and pr.head_sha
                                and gh_factory is not None
                                and is_repo_strict_5_gated(
                                    reviews_enabled=repo.reviews_enabled,
                                    trigger_mode=repo.trigger_mode,
                                    auto_merge_enabled=repo.auto_merge_enabled,
                                    auto_approve_on_5=repo.auto_approve_on_5,
                                )
                            ):
                                _post_webhook_check_run_safely(
                                    gh_factory,
                                    repo.full_name,
                                    head_sha=pr.head_sha,
                                    status="completed",
                                    conclusion="action_required",
                                    title=_saas_entitlement_check_title(deny_reason),
                                    summary=deny_reason
                                    or "Automated Bisect PR review was paused due to organization billing or plan limits.",
                                )
                        else:
                            trig_type = (
                                "shadow_greptile" if cmd.kind == "shadow_greptile" else "mention"
                            )
                            job = track_job(
                                enqueue_review_job(
                                    session,
                                    repo=repo,
                                    pr_number=pr.number,
                                    head_sha=pr.head_sha,
                                    trigger_type=trig_type,
                                    triggered_by=author_login,
                                    trigger_hint=cmd.hint,
                                    trigger_comment_id=comment_id,
                                    trigger_comment_kind="review",
                                    effort_override=cmd.effort_override,
                                    shadow_mode=(trig_type == "shadow_greptile"),
                                )
                            )
                            queued_job_id = job.id if job else None
                            if (
                                job is not None
                                and trig_type != "shadow_greptile"
                                and gh_factory is not None
                                and is_repo_strict_5_gated(
                                    reviews_enabled=repo.reviews_enabled,
                                    trigger_mode=repo.trigger_mode,
                                    auto_merge_enabled=repo.auto_merge_enabled,
                                    auto_approve_on_5=repo.auto_approve_on_5,
                                )
                            ):
                                cr_id = _post_webhook_check_run_safely(
                                    gh_factory,
                                    repo.full_name,
                                    head_sha=pr.head_sha,
                                    status="queued",
                                    title="Queued for Bisect review",
                                    summary=f"Queued `bisect` review for `{pr.head_sha[:7]}` (triggered by @{author_login}).",
                                )
                                if cr_id is not None:
                                    job.check_run_id = cr_id

        rc_result: dict[str, Any] = {
            "status": "ok",
            "event": event,
            "reply_recorded": reply_recorded,
            "command_kind": command_kind,
            "queued_job_id": queued_job_id,
        }
        if skipped_reason_rc is not None:
            rc_result["skipped_reason"] = skipped_reason_rc
        return rc_result

    if event == "pull_request_review_thread":
        if action not in ("resolved", "unresolved"):
            return {"status": "ignored", "event": event, "action": action}
        thread = payload.get("thread") or {}
        thread_id = thread.get("node_id")
        first_comment_ids = [
            int(c["id"]) for c in (thread.get("comments") or []) if isinstance(c, dict) and c.get("id")
        ]
        updated = 0
        candidates: list[BotFinding] = []
        if thread_id:
            candidates.extend(
                session.scalars(select(BotFinding).where(BotFinding.github_thread_id == str(thread_id))).all()
            )
        if not candidates and first_comment_ids:
            candidates.extend(
                session.scalars(
                    select(BotFinding).where(BotFinding.github_comment_id.in_(first_comment_ids))
                ).all()
            )
        for finding in candidates:
            finding.thread_resolved = action == "resolved"
            if thread_id:
                finding.github_thread_id = str(thread_id)
            _recompute_finding_status(session, finding)
            updated += 1
        return {"status": "ok", "event": event, "action": action, "findings_updated": updated}

    if event == "issue_comment":
        if action != "created":
            return {"status": "ignored", "event": event, "action": action}
        issue = payload.get("issue") or {}
        if "pull_request" not in issue:
            return {"status": "ignored", "event": event, "reason": "not_a_pull_request"}
        comment = payload.get("comment") or {}
        author_data = comment.get("user") or {}
        author_login = str(author_data.get("login") or "")
        if is_bot_login(author_login, author_data.get("type")):
            return {"status": "ignored", "event": event, "reason": "bot_comment"}
        cmd = parse_bot_command(
            str(comment.get("body") or ""),
            settings.bot_handle,
            shadow_on_greptile=settings.shadow_on_greptile,
            is_reply_to_bisect_finding=False,
        )
        if cmd is None:
            return {"status": "ignored", "event": event, "reason": "no_mention"}
        repo_data = payload.get("repository") or {}
        if not repo_data.get("full_name"):
            return {"status": "ignored", "event": event, "reason": "missing_repository"}
        repo = upsert_repo_from_payload(session, repo_data, org_id=active_org_id, settings=settings)
        if not repo.reviews_enabled:
            return {"status": "ignored", "event": event, "reason": "reviews_disabled"}
        pr_number = int(issue["number"])
        pr_author = ((issue.get("user") or {}).get("login")) or None
        ok, reason = check_trigger_authorized(
            triggered_by=author_login, pr_author=pr_author, settings=guard_settings
        )
        if not ok:
            return {"status": "ignored", "event": event, "reason": reason}
        pr, head_sha = _resolve_pr_head_sha(session, repo, pr_number, gh_factory)
        if not head_sha:
            return {"status": "ignored", "event": event, "reason": "missing_head_sha"}
        if pr is not None and pr.state != "OPEN":
            return {"status": "ignored", "event": event, "reason": f"pr_state_{pr.state.lower()}"}
        comment_id = int(comment["id"]) if comment.get("id") is not None else None
        if cmd.kind == "teach_rule":
            teach_payload = json.dumps(
                {
                    "rule_body": cmd.rule_body,
                    "rule_scope": cmd.rule_scope,
                    "rule_globs": cmd.rule_globs,
                    "comment_url": str(comment.get("html_url") or ""),
                    "path": "",
                    "author_association": str(comment.get("author_association") or ""),
                }
            )
            job = track_job(
                enqueue_review_job(
                    session,
                    repo=repo,
                    pr_number=pr_number,
                    head_sha=head_sha,
                    trigger_type="teach_rule",
                    triggered_by=author_login,
                    trigger_hint=teach_payload,
                    trigger_comment_id=comment_id,
                    trigger_comment_kind="issue",
                    shadow_mode=False,
                )
            )
            return {
                "status": "queued" if job else "duplicate",
                "event": event,
                "trigger_type": "teach_rule",
                "shadow_mode": False,
                "repo": repo.full_name,
                "pr_number": pr_number,
                "job_id": job.id if job else None,
            }

        entitled, deny_reason = check_org_saas_entitlement(session, active_org, settings)
        if not entitled:
            if (
                cmd.kind not in ("shadow_greptile", "fix_pr", "fix_ci")
                and head_sha
                and gh_factory is not None
                and is_repo_strict_5_gated(
                    reviews_enabled=repo.reviews_enabled,
                    trigger_mode=repo.trigger_mode,
                    auto_merge_enabled=repo.auto_merge_enabled,
                    auto_approve_on_5=repo.auto_approve_on_5,
                )
            ):
                _post_webhook_check_run_safely(
                    gh_factory,
                    repo.full_name,
                    head_sha=head_sha,
                    status="completed",
                    conclusion="action_required",
                    title=_saas_entitlement_check_title(deny_reason),
                    summary=deny_reason
                    or "Automated Bisect PR review was paused due to organization billing or plan limits.",
                )
            return {
                "status": "skipped",
                "event": event,
                "skipped_reason": deny_reason,
                "reason": deny_reason,
                "repo": repo.full_name,
                "pr_number": pr_number,
                "job_id": None,
            }

        if cmd.kind in ("fix_pr", "fix_ci"):
            caps = derive_installation_capabilities(
                active_org.installation_permissions if active_org is not None else None
            )
            if caps["permissions_known"] and not caps["autofix_prs"]:
                readonly_msg = (
                    "Bisect is connected in **Read-Only mode** (`Contents: Read`) on this workspace, "
                    "so `@bisect fix` / `@bisect fix-ci` cannot push commits or open Auto-PRs. "
                    "Code reviews, inline comments, and Knowledge Base stay active; grant "
                    "`Contents: Read & Write` on a self-hosted GitHub App to enable autofix."
                )
                if gh_factory is not None and "/" in repo.full_name:
                    try:
                        owner_name, repo_slug = repo.full_name.split("/", 1)
                        with gh_factory() as gh:
                            gh.create_issue_comment(owner_name, repo_slug, pr_number, readonly_msg)
                    except Exception:
                        logger.debug(
                            "Failed posting read-only autofix notice on %s#%s",
                            repo.full_name,
                            pr_number,
                            exc_info=True,
                        )
                return {
                    "status": "skipped",
                    "event": event,
                    "skipped_reason": "missing_contents_write_permission",
                    "reason": "missing_contents_write_permission",
                    "repo": repo.full_name,
                    "pr_number": pr_number,
                    "job_id": None,
                }
            job = track_job(
                enqueue_review_job(
                    session,
                    repo=repo,
                    pr_number=pr_number,
                    head_sha=head_sha,
                    trigger_type=cmd.kind,
                    triggered_by=author_login,
                    trigger_hint=cmd.hint,
                    trigger_comment_id=comment_id,
                    trigger_comment_kind="issue",
                    shadow_mode=False,
                )
            )
            return {
                "status": "queued" if job else "duplicate",
                "event": event,
                "trigger_type": cmd.kind,
                "shadow_mode": False,
                "repo": repo.full_name,
                "pr_number": pr_number,
                "job_id": job.id if job else None,
            }

        trig_type = "shadow_greptile" if cmd.kind == "shadow_greptile" else "mention"
        job = track_job(
            enqueue_review_job(
                session,
                repo=repo,
                pr_number=pr_number,
                head_sha=head_sha,
                trigger_type=trig_type,
                triggered_by=author_login,
                trigger_hint=cmd.hint,
                trigger_comment_id=comment_id,
                trigger_comment_kind="issue",
                effort_override=cmd.effort_override,
                shadow_mode=(trig_type == "shadow_greptile"),
            )
        )
        if (
            job is not None
            and trig_type != "shadow_greptile"
            and gh_factory is not None
            and is_repo_strict_5_gated(
                reviews_enabled=repo.reviews_enabled,
                trigger_mode=repo.trigger_mode,
                auto_merge_enabled=repo.auto_merge_enabled,
                auto_approve_on_5=repo.auto_approve_on_5,
            )
        ):
            cr_id = _post_webhook_check_run_safely(
                gh_factory,
                repo.full_name,
                head_sha=head_sha,
                status="queued",
                title="Queued for Bisect review",
                summary=f"Queued `bisect` review for `{head_sha[:7]}` (triggered by @{author_login}).",
            )
            if cr_id is not None:
                job.check_run_id = cr_id
        return {
            "status": "queued" if job else "duplicate",
            "event": event,
            "trigger_type": trig_type,
            "effort_override": cmd.effort_override,
            "shadow_mode": trig_type == "shadow_greptile",
            "repo": repo.full_name,
            "pr_number": pr_number,
            "job_id": job.id if job else None,
        }

    if event == "workflow_run":
        if action != "completed":
            return {"status": "ignored", "event": event, "action": action}
        wf_run = payload.get("workflow_run") or {}
        conclusion = str(wf_run.get("conclusion") or "").lower()
        if conclusion not in ("failure", "timed_out"):
            return {"status": "ignored", "event": event, "reason": f"conclusion_{conclusion or 'none'}"}
        repo_data = payload.get("repository") or {}
        if not repo_data.get("full_name") or not wf_run.get("id"):
            return {"status": "ignored", "event": event, "reason": "missing_workflow_run"}
        repo = upsert_repo_from_payload(session, repo_data, org_id=active_org_id, settings=settings)
        if not getattr(repo, "ci_forensics_enabled", False):
            return {"status": "ignored", "event": event, "reason": "ci_forensics_disabled"}

        wf_run_id = int(wf_run["id"])
        wf_head_sha = str(wf_run.get("head_sha") or "").strip()
        wf_name = str(wf_run.get("name") or "CI").strip()[:255]
        wf_url = str(wf_run.get("html_url") or "").strip()[:512] or None
        if not wf_head_sha or not SHA_RE.match(wf_head_sha):
            return {"status": "ignored", "event": event, "reason": "missing_head_sha"}

        raw_wf_prs = [
            p for p in (wf_run.get("pull_requests") or []) if isinstance(p, dict) and p.get("number")
        ]
        # Avoid falsely matching an empty PR opened from default_branch when a default-branch push fails CI.
        wf_head_branch = str(wf_run.get("head_branch") or "").strip()
        if not raw_wf_prs and wf_head_branch and wf_head_branch == (repo.default_branch or "main"):
            return {"status": "ignored", "event": event, "reason": "default_branch_run"}

        # Match open PRs associated with this workflow run (prefer payload pull_requests, fallback to DB head_sha).
        target_pr_number: int | None = None
        target_pr_id: int | None = None
        for pr_ref in raw_wf_prs:
            num = int(pr_ref["number"])
            db_pr = session.scalar(
                select(PullRequest).where(PullRequest.repo_id == repo.id, PullRequest.number == num)
            )
            if db_pr is not None and db_pr.state != "OPEN":
                continue
            target_pr_number = num
            target_pr_id = db_pr.id if db_pr is not None else None
            break

        if target_pr_number is None:
            db_pr = session.scalar(
                select(PullRequest)
                .where(
                    PullRequest.repo_id == repo.id,
                    PullRequest.state == "OPEN",
                    PullRequest.head_sha == wf_head_sha,
                )
                .order_by(PullRequest.id.desc())
                .limit(1)
            )
            if db_pr is not None:
                target_pr_number = db_pr.number
                target_pr_id = db_pr.id

        if target_pr_number is None:
            return {"status": "ignored", "event": event, "reason": "no_matching_open_pr"}

        # Deduplicate atomically per (repo_id, workflow_run_id).
        existing_analysis = session.scalar(
            select(CiFailureAnalysis).where(
                CiFailureAnalysis.repo_id == repo.id,
                CiFailureAnalysis.workflow_run_id == wf_run_id,
            )
        )
        if existing_analysis is not None:
            return {
                "status": "duplicate",
                "event": event,
                "workflow_run_id": wf_run_id,
                "analysis_id": existing_analysis.id,
            }
        analysis = CiFailureAnalysis(
            repo_id=repo.id,
            pull_request_id=target_pr_id,
            pr_number=target_pr_number,
            workflow_run_id=wf_run_id,
            workflow_name=wf_name,
            workflow_url=wf_url,
            head_sha=wf_head_sha,
            status="queued",
            classification="unknown",
        )
        try:
            with session.begin_nested():
                session.add(analysis)
                session.flush()
        except IntegrityError:
            return {"status": "duplicate", "event": event, "workflow_run_id": wf_run_id}

        diag_payload = json.dumps(
            {
                "analysis_id": analysis.id,
                "workflow_run_id": wf_run_id,
                "workflow_name": wf_name,
                "workflow_url": wf_url,
                "conclusion": conclusion,
            }
        )
        job = track_job(
            enqueue_review_job(
                session,
                repo=repo,
                pr_number=target_pr_number,
                head_sha=wf_head_sha,
                trigger_type="ci_diagnosis",
                triggered_by=str(((wf_run.get("triggering_actor") or {}).get("login")) or "github-actions"),
                trigger_hint=diag_payload,
                shadow_mode=False,
            )
        )
        if job is None:
            analysis.status = "skipped"
        return {
            "status": "queued" if job else "duplicate",
            "event": event,
            "trigger_type": "ci_diagnosis",
            "repo": repo.full_name,
            "pr_number": target_pr_number,
            "workflow_run_id": wf_run_id,
            "analysis_id": analysis.id,
            "job_id": job.id if job else None,
        }

    if event == "deployment_status":
        repo_data = payload.get("repository") or {}
        ds = payload.get("deployment_status")
        dep = payload.get("deployment")
        if (
            action != "created"
            or not isinstance(repo_data, dict)
            or not repo_data.get("full_name")
            or not isinstance(ds, dict)
            or not isinstance(dep, dict)
        ):
            return {"status": "ignored", "event": event, "reason": "non_created_or_missing"}
        if str(ds.get("state") or "").lower() != "success":
            return {"status": "ignored", "event": event, "reason": "deployment_not_success"}
        repo = upsert_repo_from_payload(session, repo_data, org_id=active_org_id, settings=settings)
        allowed_hosts = list(getattr(repo, "preview_smoke_hosts", None) or [])
        if not allowed_hosts:
            return {"status": "ignored", "event": event, "reason": "preview_smoke_disabled"}
        preview_url = str(ds.get("environment_url") or ds.get("target_url") or "").strip()
        parsed_url = urlsplit(preview_url)
        try:
            parsed_port = parsed_url.port
        except ValueError:
            parsed_port = -1
        if (
            parsed_url.scheme.lower() != "https"
            or parsed_url.username
            or parsed_url.password
            or parsed_port not in (None, 443)
            or not host_matches_allowlist(parsed_url.hostname or "", allowed_hosts)
        ):
            return {"status": "ignored", "event": event, "reason": "preview_url_not_allowlisted"}

        dep_sha = str(dep.get("sha") or "").strip()
        dep_ref = str(dep.get("ref") or "").strip()
        if dep_ref and dep_ref == (repo.default_branch or "main"):
            return {"status": "ignored", "event": event, "reason": "default_branch_deployment"}

        pr_match: PullRequest | None = None
        if dep_sha and SHA_RE.match(dep_sha):
            pr_match = session.scalar(
                select(PullRequest)
                .where(
                    PullRequest.repo_id == repo.id,
                    PullRequest.state == "OPEN",
                    PullRequest.head_sha == dep_sha,
                )
                .order_by(PullRequest.id.desc())
                .limit(1)
            )
        if pr_match is None and dep_ref:
            pr_match = session.scalar(
                select(PullRequest)
                .where(
                    PullRequest.repo_id == repo.id,
                    PullRequest.state == "OPEN",
                    PullRequest.head_ref == dep_ref,
                )
                .order_by(PullRequest.id.desc())
                .limit(1)
            )
        if pr_match is None:
            return {"status": "ignored", "event": event, "reason": "no_matching_open_pr"}

        head_sha = dep_sha if (dep_sha and SHA_RE.match(dep_sha)) else (pr_match.head_sha or "")
        if not head_sha:
            return {"status": "ignored", "event": event, "reason": "missing_head_sha"}

        existing_smoke = session.scalar(
            select(ReviewJob.id)
            .where(
                ReviewJob.repo_id == repo.id,
                ReviewJob.pr_number == pr_match.number,
                ReviewJob.head_sha == head_sha,
                ReviewJob.trigger_type == "preview_smoke",
                ReviewJob.status.in_(("queued", "running", "completed")),
            )
            .limit(1)
        )
        if existing_smoke is not None:
            return {"status": "duplicate", "event": event, "job_id": existing_smoke}

        env_name = str(ds.get("environment") or dep.get("environment") or "preview")[:64]
        smoke_hint = json.dumps({"url": preview_url, "environment": env_name})
        job = track_job(
            enqueue_review_job(
                session,
                repo=repo,
                pr_number=pr_match.number,
                head_sha=head_sha,
                trigger_type="preview_smoke",
                triggered_by=str(((payload.get("sender") or {}).get("login")) or "deployment"),
                trigger_hint=smoke_hint,
                shadow_mode=False,
            )
        )
        return {
            "status": "queued" if job else "duplicate",
            "event": event,
            "trigger_type": "preview_smoke",
            "repo": repo.full_name,
            "pr_number": pr_match.number,
            "job_id": job.id if job else None,
        }

    if event == "merge_group":
        if action != "checks_requested":
            return {
                "status": "ignored",
                "event": event,
                "action": action,
                "reason": "not_checks_requested",
            }
        repo_data = payload.get("repository")
        group = payload.get("merge_group")
        if not isinstance(repo_data, dict) or not repo_data.get("full_name"):
            return {"status": "ignored", "event": event, "reason": "missing_repository"}
        if not isinstance(group, dict):
            return {"status": "ignored", "event": event, "reason": "missing_merge_group"}
        group_head_sha = str(group.get("head_sha") or "").strip()
        if not group_head_sha or group_head_sha in ZERO_SHAS or not SHA_RE.match(group_head_sha):
            return {"status": "ignored", "event": event, "reason": "missing_head_sha"}

        repo = _find_existing_repo_from_payload(session, repo_data, org_id=active_org_id)
        if repo is None:
            return {"status": "ignored", "event": event, "reason": "unknown_repo"}
        if not repo.reviews_enabled or repo.is_archived:
            return {"status": "ignored", "event": event, "reason": "reviews_disabled"}
        strict_5_gated = is_repo_strict_5_gated(
            reviews_enabled=repo.reviews_enabled,
            trigger_mode=repo.trigger_mode,
            auto_merge_enabled=repo.auto_merge_enabled,
            auto_approve_on_5=repo.auto_approve_on_5,
        )
        if not strict_5_gated:
            return {"status": "ignored", "event": event, "reason": "not_strict_5_gated"}
        if gh_factory is None:
            return {"status": "ignored", "event": event, "reason": "no_github_client"}
        if "/" not in repo.full_name:
            return {"status": "ignored", "event": event, "reason": "invalid_repo_name"}

        owner, name = repo.full_name.split("/", 1)
        head_ref = str(group.get("head_ref") or "").strip()
        base_sha = str(group.get("base_sha") or "").strip()
        expected_app_id = _resolve_effective_github_app_id(session, settings)
        conclusion = "failure"
        title = "Bisect Review lookup failed"
        summary = "Bisect could not verify the queued PR's `Bisect Review` check. See Bisect server logs."
        check_run_id: int | None = None
        check_run_posted = False
        try:
            with gh_factory() as gh:
                if hasattr(gh, "set_request_policy"):
                    gh.set_request_policy(timeout=5.0, max_retries=1)
                try:
                    conclusion, title, summary = evaluate_merge_group_check(
                        gh,
                        owner,
                        name,
                        head_ref,
                        app_id=expected_app_id,
                        session=session,
                        repo_id=repo.id,
                    )
                except Exception as exc:
                    logger.warning(
                        "Merge-group check lookup failed for %s (%s, base=%s): %s",
                        repo.full_name,
                        head_ref or group_head_sha[:7],
                        base_sha[:7] if base_sha else "?",
                        exc,
                    )
                try:
                    cr = gh.create_check_run(
                        owner,
                        name,
                        name=CHECK_RUN_NAME,
                        head_sha=group_head_sha,
                        status="completed",
                        conclusion=conclusion,
                        title=title,
                        summary=summary,
                    )
                    check_run_id = (
                        int(cr["id"])
                        if isinstance(cr, dict) and cr.get("id") is not None
                        else None
                    )
                    check_run_posted = True
                except Exception as exc:
                    logger.warning(
                        "Could not post merge-group check run on %s@%s: %s",
                        repo.full_name,
                        group_head_sha[:7],
                        exc,
                    )
                    if not _is_permanent_github_client_error(exc):
                        _release_webhook_delivery(session, delivery_id)
                        raise HTTPException(
                            status_code=503,
                            detail="Transient GitHub API failure posting merge_group check run.",
                        ) from exc
        except HTTPException:
            raise
        except Exception as exc:
            logger.warning(
                "Could not initialize GitHub client for merge_group on %s@%s: %s",
                repo.full_name,
                group_head_sha[:7],
                exc,
            )
            if not _is_permanent_github_client_error(exc):
                _release_webhook_delivery(session, delivery_id)
                raise HTTPException(
                    status_code=503,
                    detail="Transient GitHub API failure initializing merge_group client.",
                ) from exc
        return {
            "status": "ok",
            "event": event,
            "action": action,
            "repo": repo.full_name,
            "head_sha": group_head_sha,
            "conclusion": conclusion,
            "check_run_id": check_run_id,
            "check_run_posted": check_run_posted,
        }

    return {"status": "ignored", "event": event, "reason": "unhandled_event"}
