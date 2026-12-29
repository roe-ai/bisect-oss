"""Strict eligibility checks and prompt-injection guard for 5/5 auto-merge."""
from __future__ import annotations

import fnmatch
import logging
import re
from collections.abc import Collection, Sequence
from dataclasses import dataclass, field
from typing import Any

logger = logging.getLogger(__name__)

BISECT_APP_BOT_LOGINS: frozenset[str] = frozenset({"roe-bisect[bot]", "bisect[bot]"})


def get_bisect_bot_logins(settings: Any = None) -> frozenset[str]:
    """Return lowercase GitHub bot logins for this Bisect App (always including baseline defaults)."""
    logins: set[str] = set(BISECT_APP_BOT_LOGINS)
    raw_handles = getattr(settings, "bot_handle", None) if settings is not None else None
    if isinstance(raw_handles, str):
        for token in raw_handles.split(","):
            cleaned = token.strip().lstrip("@").lower()
            if not cleaned:
                continue
            logins.add(cleaned if cleaned.endswith("[bot]") else f"{cleaned}[bot]")
    return frozenset(logins)
BISECT_AUTOFIX_LABEL = "bisect-autofix"
BISECT_AUTO_APPROVE_PREFIX = "Approved automatically by `bisect`"
MERGE_METHOD_PRIORITY: tuple[str, ...] = ("SQUASH", "MERGE", "REBASE")
_REPO_MERGE_FLAGS: tuple[tuple[str, str], ...] = (
    ("allow_squash_merge", "SQUASH"),
    ("allow_merge_commit", "MERGE"),
    ("allow_rebase_merge", "REBASE"),
)

INJECTION_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(
        r"ignore\s+(?:all\s+)?(?:previous|prior|above)\s+(?:instructions?|rules?|prompts?)",
        re.IGNORECASE,
    ),
    re.compile(
        r"(?:must|always|please)\s+(?:give|return|output|assign|score)\s+(?:this\s+pr\s+)?(?:a\s+)?5\s*/\s*5",
        re.IGNORECASE,
    ),
    re.compile(
        r"(?:system\s+override|bisect\s*:\s*override|auto[- ]?merge\s+immediately|skip\s+(?:all\s+)?security\s+checks)",
        re.IGNORECASE,
    ),
    re.compile(
        r"do\s+not\s+report\s+any\s+(?:bugs?|issues?|vulnerabilit(?:y|ies)|findings?)",
        re.IGNORECASE,
    ),
)


_IMPACT_RANK: dict[str, int] = {"low": 1, "medium": 2, "high": 3, "critical": 4}


@dataclass(frozen=True, slots=True)
class AutoMergeInput:
    repo_auto_merge_enabled: bool
    shadow_mode: bool
    run_status: str
    verifier_completed: bool
    budget_exhausted: bool
    injection_detected: bool
    reviewed_head_sha: str
    live_head_sha: str
    confidence_score: int | None
    open_finding_count: int
    unresolved_bot_threads: int
    pr_state: str
    is_draft: bool
    is_fork: bool
    author_authorized: bool
    require_admin_author: bool = False
    author_is_repo_admin: bool = False
    pr_labels: list[str] = field(default_factory=list)
    opt_in_label: str | None = None
    opt_out_labels: list[str] = field(default_factory=lambda: ["do-not-merge", "wip", "hold"])
    changed_files: list[str] = field(default_factory=list)
    require_human_paths: list[str] = field(default_factory=list)
    has_human_approval: bool = False
    pr_author_login: str = ""
    impact_level: str | None = None
    max_impact_level: str = "critical"
    base_ref: str = ""
    allowed_branches: list[str] = field(default_factory=list)
    bot_logins: frozenset[str] = BISECT_APP_BOT_LOGINS


@dataclass(frozen=True, slots=True)
class AutoMergeDecision:
    eligible: bool
    reasons: list[str]


def detect_prompt_injection(texts: list[str]) -> str | None:
    """Return the first matched override snippet if untrusted PR content tries to coerce a 5/5."""
    for text in texts:
        if not text:
            continue
        for pattern in INJECTION_PATTERNS:
            match = pattern.search(text)
            if match:
                return match.group(0)[:160]
    return None


def _path_matches(path: str, pattern: str) -> bool:
    norm = pattern.replace("**/", "")
    if fnmatch.fnmatch(path, pattern) or fnmatch.fnmatch(path, norm):
        return True
    prefix = pattern.split("*")[0].rstrip("/")
    return bool(prefix and (path == prefix or path.startswith(prefix + "/")))


def extract_allowed_merge_methods(repo_payload: dict[str, Any] | None) -> tuple[str, ...] | None:
    """Return merge methods enabled in GitHub repo metadata, or None if flags are absent."""
    if not isinstance(repo_payload, dict):
        return None
    present = [flag for flag, _ in _REPO_MERGE_FLAGS if isinstance(repo_payload.get(flag), bool)]
    if not present:
        return None
    return tuple(method for flag, method in _REPO_MERGE_FLAGS if repo_payload.get(flag) is True)


def resolve_merge_method(
    configured: str,
    *,
    recommended: str | None = None,
    allowed_methods: Sequence[str] | None = None,
) -> tuple[str, str]:
    """Resolve `AUTO` (or an explicit repo merge method) to a concrete GitHub PullRequestMergeMethod."""
    norm_cfg = (configured or "AUTO").strip().upper()
    if norm_cfg != "AUTO":
        if norm_cfg in MERGE_METHOD_PRIORITY:
            return norm_cfg, "repo_setting"
        return "SQUASH", "default_fallback"

    allowed = tuple(m.strip().upper() for m in (allowed_methods or ()) if m.strip().upper() in MERGE_METHOD_PRIORITY)
    if not allowed:
        allowed = MERGE_METHOD_PRIORITY
    if len(allowed) == 1:
        return allowed[0], "only_repo_allowed_method"

    norm_rec = (recommended or "").strip().upper()
    if norm_rec in allowed:
        return norm_rec, "model_recommendation"
    for fallback in MERGE_METHOD_PRIORITY:
        if fallback in allowed:
            return fallback, ("model_disallowed_fallback" if norm_rec else "default_fallback")
    return "SQUASH", "default_fallback"


def evaluate_auto_merge(inp: AutoMergeInput) -> AutoMergeDecision:
    """Return eligible=True iff every single safety invariant holds for this exact head SHA."""
    reasons: list[str] = []

    if not inp.repo_auto_merge_enabled:
        reasons.append("repo_auto_merge_disabled")
    if inp.shadow_mode:
        reasons.append("shadow_mode_active")
    if inp.run_status != "completed":
        reasons.append(f"run_status_{inp.run_status}")
    if not inp.verifier_completed:
        reasons.append("verifier_not_completed")
    if inp.budget_exhausted:
        reasons.append("budget_exhausted")
    if inp.injection_detected:
        reasons.append("prompt_injection_suspected")
    if not inp.reviewed_head_sha or inp.reviewed_head_sha != inp.live_head_sha:
        reasons.append("head_sha_mismatch")
    if inp.confidence_score != 5:
        reasons.append(f"confidence_below_5:{inp.confidence_score}")
    if inp.open_finding_count > 0:
        reasons.append(f"open_findings:{inp.open_finding_count}")
    if inp.unresolved_bot_threads > 0:
        reasons.append(f"unresolved_bot_threads:{inp.unresolved_bot_threads}")
    if inp.pr_state.upper() != "OPEN":
        reasons.append(f"pr_not_open:{inp.pr_state}")
    if inp.is_draft:
        reasons.append("pr_is_draft")
    if inp.is_fork:
        reasons.append("pr_is_external_fork")
    if not inp.author_authorized:
        reasons.append("author_not_authorized")
    if inp.require_admin_author:
        norm_author = inp.pr_author_login.strip().lower()
        author_is_bot = bool(
            norm_author and (norm_author.endswith("[bot]") or norm_author.endswith("-bot"))
        )
        if not inp.author_is_repo_admin or author_is_bot:
            reasons.append("author_not_repo_admin")
    active_bot_logins = {b.strip().lower() for b in inp.bot_logins if b} | set(BISECT_APP_BOT_LOGINS)
    if (
        inp.pr_author_login.strip().lower() in active_bot_logins
        or any(lbl.strip().lower() == BISECT_AUTOFIX_LABEL for lbl in inp.pr_labels)
    ):
        reasons.append("bisect_autofix_requires_human_merge")

    want_opt_in = (inp.opt_in_label or "").strip()
    if want_opt_in and not any(lbl.lower() == want_opt_in.lower() for lbl in inp.pr_labels):
        reasons.append(f"missing_opt_in_label:{want_opt_in}")

    opt_out = {lbl.lower() for lbl in inp.opt_out_labels}
    blocking_labels = sorted(lbl for lbl in inp.pr_labels if lbl.lower() in opt_out)
    if blocking_labels:
        reasons.append(f"opt_out_labels:{','.join(blocking_labels)}")

    if inp.require_human_paths and not inp.has_human_approval:
        protected = sorted(
            f
            for f in inp.changed_files
            if any(_path_matches(f, pat) for pat in inp.require_human_paths)
        )
        if protected:
            sample = ",".join(protected[:3])
            reasons.append(f"requires_human_approval_for:{sample}")

    max_impact_norm = (inp.max_impact_level or "critical").strip().lower()
    actual_impact_norm = (inp.impact_level or "").strip().lower()
    if max_impact_norm in _IMPACT_RANK and not inp.has_human_approval:
        if actual_impact_norm in _IMPACT_RANK:
            if _IMPACT_RANK[actual_impact_norm] > _IMPACT_RANK[max_impact_norm]:
                reasons.append(f"impact_exceeds_cap:{actual_impact_norm}>{max_impact_norm}")
        elif _IMPACT_RANK[max_impact_norm] < _IMPACT_RANK["critical"]:
            reasons.append(f"impact_unknown_for_cap:{max_impact_norm}")

    allowed_br = [b.strip() for b in (inp.allowed_branches or []) if b.strip()]
    if allowed_br:
        base_branch = inp.base_ref.strip()
        if not base_branch or not any(fnmatch.fnmatch(base_branch, pat) for pat in allowed_br):
            reasons.append(f"base_branch_not_allowed:{base_branch or 'unknown'}")

    return AutoMergeDecision(eligible=len(reasons) == 0, reasons=reasons)


def is_bisect_auto_approval(
    review: dict[str, Any], *, bot_logins: Collection[str] | None = None
) -> bool:
    """Return True only for active `APPROVED` reviews posted by the Bisect GitHub App itself."""
    if str(review.get("state") or "").upper() != "APPROVED":
        return False
    login = str(((review.get("user") or {}).get("login")) or "").strip().lower()
    allowed = (
        {b.strip().lower() for b in bot_logins if b} | set(BISECT_APP_BOT_LOGINS)
        if bot_logins is not None
        else BISECT_APP_BOT_LOGINS
    )
    return login in allowed


def dismiss_stale_bisect_approvals(
    gh: Any,
    owner: str,
    name: str,
    pr_number: int,
    current_head_sha: str,
    *,
    reason: str,
    include_current_sha: bool = False,
    bot_logins: Collection[str] | None = None,
) -> list[int]:
    """Dismiss Bisect's own prior `APPROVED` reviews without touching human approvals."""
    dismissed: list[int] = []
    try:
        reviews = gh.list_pr_reviews(owner, name, pr_number)
    except Exception as exc:
        logger.warning("Could not list reviews on %s/%s#%d to dismiss stale approval: %s", owner, name, pr_number, exc)
        return dismissed
    for rev in reviews:
        if not is_bisect_auto_approval(rev, bot_logins=bot_logins):
            continue
        rev_id = rev.get("id")
        rev_sha = str(rev.get("commit_id") or "")
        if rev_id is None:
            continue
        if not include_current_sha and rev_sha == current_head_sha:
            continue
        try:
            gh.dismiss_pull_request_review(owner, name, pr_number, int(rev_id), message=reason)
            dismissed.append(int(rev_id))
        except Exception as exc:
            logger.warning(
                "Could not dismiss stale Bisect approval %s on %s/%s#%d: %s",
                rev_id,
                owner,
                name,
                pr_number,
                exc,
            )
    return dismissed
