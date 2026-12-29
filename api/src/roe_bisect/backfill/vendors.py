"""Multi-vendor PR review bot registry, auto-detection, parsers, and GitHub history importer.

Supports importing historical reviews, inline findings, human replies, and thread
resolution statuses from major AI PR review vendors without requiring vendor API keys:
- Greptile (`greptile`)
- CodeRabbit (`coderabbit`)
- GitHub Copilot (`copilot`)
- Cursor Bugbot (`cursor_bugbot`)
- Qodo / Codium PR-Agent (`qodo`)
- Claude (`claude`)
- OpenAI Codex (`codex`)
- Custom GitHub bot login filters (`custom`)
"""
from __future__ import annotations

import logging
import re
from collections.abc import Iterable
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any, Literal

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from roe_bisect.backfill.greptile import (
    BOLD_TITLE_RE,
    CONFIDENCE_RE,
    IMPACT_RE,
    MERMAID_RE,
    SECURITY_KEYWORDS_RE,
    SEVERITY_BADGE_RE,
    ParsedFinding,
    ParsedSummary,
    classify_reply_disposition,
    derive_finding_status,
    make_finding_fingerprint,
    parse_greptile_inline_comment,
    parse_greptile_summary,
)
from roe_bisect.github_client import GitHubClient, is_bot_login, parse_gh_datetime
from roe_bisect.models import BotFinding, BotReviewRun, FindingReply, PullRequest, Repo

logger = logging.getLogger(__name__)

VendorPricingModel = Literal["per_review", "per_seat", "hybrid"]

# Compiled patterns shared across vendor parsers & blind-eval sanitization.
HTML_COMMENT_RE = re.compile(r"<!--[\s\S]*?-->")
CODERABBIT_PROMPT_DETAILS_RE = re.compile(
    r"<details>\s*<summary>[^<]*(?:Prompt for AI Agents|Fingerprinting|Tools|Committable suggestion)[^<]*</summary>[\s\S]*?</details>",
    re.IGNORECASE,
)
CODERABBIT_STATUS_LINE_RE = re.compile(
    r"^\s*(?:_[^_\n]*(?:Potential issue|Critical|Major|Minor|Nitpick|Refactor suggestion|Verification agent)[^_\n]*_\s*\|?\s*)+",
    re.IGNORECASE | re.MULTILINE,
)
CODEX_BOLD_BADGE_PREFIX_RE = re.compile(
    r"^\s*\*\*(?:<sub>\s*)*!\[(?:P[012](?:\s+Badge)?|[^\]]*)\]\([^)]+\)(?:\s*</sub>)*\s*",
    re.IGNORECASE,
)
CODEX_BADGE_PREFIX_RE = re.compile(
    r"^\s*(?:<sub>\s*)*!\[(?:P[012](?:\s+Badge)?|[^\]]*)\]\([^)]+\)(?:\s*</sub>)*\s*",
    re.IGNORECASE,
)
EMPTY_SUB_RE = re.compile(r"</?sub>", re.IGNORECASE)
VENDOR_LINK_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(
        r"<a\s+href=[\"']https?://[^\"']*(?:greptile\.com|coderabbit\.ai|cursor\.com|cursor\.sh|qodo\.ai|codium\.ai|claude\.ai|anthropic\.com|chatgpt\.com|openai\.com)[^\"']*[\"'][^>]*>[\s\S]*?</a>",
        re.IGNORECASE,
    ),
    re.compile(
        r"\[(?:Fix in (?:Cursor|Web|IDE)|Open in (?:Cursor|IDE)|View in (?:Greptile|CodeRabbit|Qodo))[^\]]*\]\(https?://[^)]+\)",
        re.IGNORECASE,
    ),
    re.compile(
        r"!\[[^\]]*\]\(https?://[^)]*(?:greptile|coderabbit|cursor\.com|qodo|codium|img\.shields\.io/badge/P[012])[^)]*\)",
        re.IGNORECASE,
    ),
)
VENDOR_FOOTER_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"\n*(?:\*\*)?Knowledge Base Used:(?:\*\*)?[\s\S]*$", re.IGNORECASE),
    re.compile(r"\n*Copilot is powered by AI[^\n]*(?:\n.*)?$", re.IGNORECASE),
    re.compile(r"\n*(?:---\s*\n+)?(?:Generated|Reviewed)\s+(?:with|by)\s+(?:Claude|CodeRabbit|Cursor Bugbot|GitHub Copilot|Qodo|Codium|Codex|Greptile)[^\n]*$", re.IGNORECASE),
)

EXPLICIT_P_BADGE_RE = re.compile(
    r'(?:alt=["\'](P[012])(?:\s+Badge)?["\']|/badges/(p[012])\.svg|!\[(P[012])(?:\s+Badge)?\]|\[(P[012])\]|\*\*(P[012])\*\*|\bseverity\s*[:=]\s*(P[012])\b)',
    re.IGNORECASE,
)
P0_KEYWORDS_RE = re.compile(
    r"(?:🔴|\b(?:critical(?:\s+severity)?|blocker|sev\s*0)\b|\[critical\]|\*\*critical\*\*)",
    re.IGNORECASE,
)
P1_KEYWORDS_RE = re.compile(
    r"(?:🟠|⚠️\s*potential\s+issue|\b(?:high\s+severity|major(?:\s+issue)?|possible\s+issue|security\s+issue|vulnerability)\b|\[high\]|\[major\]|\*\*high(?:\s+severity)?\*\*|^###\s*bug\b)",
    re.IGNORECASE | re.MULTILINE,
)
P2_KEYWORDS_RE = re.compile(
    r"(?:🟡|🧹|🛠️|\b(?:medium\s+severity|low\s+severity|minor|nitpick|refactor\s+suggestion|suggestion|style|info)\b|\[medium\]|\[low\]|\[minor\]|\[nit(?:pick)?\]|\*\*(?:medium|low)\s+severity\*\*)",
    re.IGNORECASE,
)
SCORE_10_RE = re.compile(r"\b(?:importance|score|severity\s+score)\s*[:=]\s*(\d{1,2})\s*/\s*10\b", re.IGNORECASE)
HEADING_RE = re.compile(r"^\s*#{1,4}\s+(?:Bug:\s*)?(.+?)\s*$", re.MULTILINE)
GENERIC_LABEL_TITLES = {
    "potential issue",
    "critical",
    "major",
    "minor",
    "nitpick",
    "high severity",
    "medium severity",
    "low severity",
    "critical severity",
    "bug",
    "possible issue",
    "security",
    "suggestion",
    "refactor suggestion",
    "review comment",
}
BUG_HINT_RE = re.compile(
    r"\b(null\s*(?:pointer|dereference|reference)|undefined|race\s+condition|deadlock|"
    r"memory\s+leak|data\s+loss|crash|exception|unhandled|infinite\s+loop|off-by-one|"
    r"wrong\s+(?:variable|argument|order|type)|broken|bug)\b",
    re.IGNORECASE,
)


@dataclass(frozen=True, slots=True)
class VendorSpec:
    """Metadata, login matchers, trigger regex, and benchmark pricing for a PR review vendor."""

    id: str
    display_name: str
    exact_logins: tuple[str, ...]
    login_regexes: tuple[re.Pattern[str], ...]
    mention_re: re.Pattern[str] | None
    summary_markers: tuple[str, ...]
    pricing_model: VendorPricingModel
    default_cost_per_review_usd: float
    default_seat_usd_monthly: float | None
    pricing_notes: str

    def to_public_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "display_name": self.display_name,
            "known_logins": list(self.exact_logins),
            "pricing_model": self.pricing_model,
            "default_cost_per_review_usd": self.default_cost_per_review_usd,
            "default_seat_usd_monthly": self.default_seat_usd_monthly,
            "pricing_notes": self.pricing_notes,
        }


VENDOR_SPECS: dict[str, VendorSpec] = {
    "greptile": VendorSpec(
        id="greptile",
        display_name="Greptile",
        exact_logins=("greptile-apps[bot]", "greptile[bot]", "greptileai"),
        login_regexes=(re.compile(r"greptile", re.IGNORECASE),),
        mention_re=re.compile(r"@greptile(?:ai)?\b", re.IGNORECASE),
        summary_markers=("greptile_summary", "Confidence Score:"),
        pricing_model="per_review",
        default_cost_per_review_usd=1.00,
        default_seat_usd_monthly=30.0,
        pricing_notes="Greptile Pro list price: $1.00/standard review ($3.00 deeper); legacy seat benchmark $30/dev/mo.",
    ),
    "coderabbit": VendorSpec(
        id="coderabbit",
        display_name="CodeRabbit",
        exact_logins=("coderabbitai[bot]", "coderabbit[bot]", "coderabbitai"),
        login_regexes=(re.compile(r"coderabbit", re.IGNORECASE),),
        mention_re=re.compile(r"@coderabbit(?:ai)?\b", re.IGNORECASE),
        summary_markers=(
            "summarize by coderabbit.ai",
            "Summary by CodeRabbit",
            "Walkthrough",
            "coderabbit.ai",
        ),
        pricing_model="per_review",
        default_cost_per_review_usd=1.00,
        default_seat_usd_monthly=24.0,
        pricing_notes="CodeRabbit Essentials $1.00/review (Advanced $3.00); legacy annual seat plan $24/dev/mo.",
    ),
    "copilot": VendorSpec(
        id="copilot",
        display_name="GitHub Copilot",
        exact_logins=(
            "copilot-pull-request-reviewer[bot]",
            "copilot[bot]",
            "github-copilot[bot]",
        ),
        login_regexes=(
            re.compile(r"^(?:github-)?copilot(?:-pull-request-reviewer|-code-review)?\[bot\]$", re.IGNORECASE),
        ),
        mention_re=re.compile(r"@copilot\b", re.IGNORECASE),
        summary_markers=("Pull request overview", "Copilot reviewed", "Copilot encountered"),
        pricing_model="per_seat",
        default_cost_per_review_usd=0.50,
        default_seat_usd_monthly=19.0,
        pricing_notes="GitHub Copilot Business $19/dev/mo (Enterprise $39/dev/mo); ~$0.50/review effective benchmark.",
    ),
    "cursor_bugbot": VendorSpec(
        id="cursor_bugbot",
        display_name="Cursor Bugbot",
        exact_logins=("cursor[bot]", "cursor-bugbot[bot]", "bugbot[bot]", "cursor-ai[bot]"),
        login_regexes=(
            re.compile(r"^(?:cursor(?:-(?:bugbot|ai|review))?|bugbot)\[bot\]$", re.IGNORECASE),
        ),
        mention_re=re.compile(r"(?:@cursor\b|@bugbot\b|\bbugbot\s+run\b)", re.IGNORECASE),
        summary_markers=("Cursor Bugbot", "Bugbot reviewed", "BUGBOT_"),
        pricing_model="per_review",
        default_cost_per_review_usd=1.25,
        default_seat_usd_monthly=40.0,
        pricing_notes="Cursor Bugbot $1.00–$1.50/review (midpoint $1.25/review); seat add-on benchmark $40/dev/mo.",
    ),
    "qodo": VendorSpec(
        id="qodo",
        display_name="Qodo / Codium",
        exact_logins=(
            "qodo-merge-pro[bot]",
            "qodo-merge[bot]",
            "qodo-code-review[bot]",
            "qodo[bot]",
            "codiumai-agent[bot]",
            "codiumai[bot]",
            "pr-agent-pro[bot]",
            "pr-agent[bot]",
        ),
        login_regexes=(
            re.compile(r"^(?:qodo(?:-[a-z0-9-]+)?|codium(?:ai)?(?:-[a-z0-9-]+)?|pr-agent(?:-[a-z0-9-]+)?)\[bot\]$", re.IGNORECASE),
        ),
        mention_re=re.compile(r"(?:@qodo\b|@codiumai\b|/(?:review|improve|describe)\b)", re.IGNORECASE),
        summary_markers=("PR Reviewer Guide", "PR Compliance Guide", "qodo-merge", "codium.ai", "qodo.ai"),
        pricing_model="per_seat",
        default_cost_per_review_usd=0.80,
        default_seat_usd_monthly=30.0,
        pricing_notes="Qodo Teams $30/dev/mo benchmark (~$0.80/review effective at ~38 reviews/dev/mo).",
    ),
    "claude": VendorSpec(
        id="claude",
        display_name="Claude",
        exact_logins=(
            "claude[bot]",
            "claude-code[bot]",
            "anthropic-claude[bot]",
            "claude-review[bot]",
        ),
        login_regexes=(
            re.compile(r"^(?:anthropic-)?claude(?:-(?:code|review|bot))?\[bot\]$", re.IGNORECASE),
        ),
        mention_re=re.compile(r"@claude\b", re.IGNORECASE),
        summary_markers=("Claude Code Review", "Generated with Claude", "Claude Review"),
        pricing_model="per_review",
        default_cost_per_review_usd=0.75,
        default_seat_usd_monthly=None,
        pricing_notes="Claude Code GitHub Action / API usage benchmark (~$0.75/review).",
    ),
    "codex": VendorSpec(
        id="codex",
        display_name="Codex",
        exact_logins=(
            "chatgpt-codex-connector[bot]",
            "codex[bot]",
            "openai-codex[bot]",
            "codex-review[bot]",
        ),
        login_regexes=(
            re.compile(r"^(?:chatgpt-|openai-)?codex(?:-(?:connector|review|bot))?\[bot\]$", re.IGNORECASE),
        ),
        mention_re=re.compile(r"@codex\b", re.IGNORECASE),
        summary_markers=("Codex Review", "Codex didn't find", "chatgpt-codex"),
        pricing_model="per_review",
        default_cost_per_review_usd=0.75,
        default_seat_usd_monthly=None,
        pricing_notes="OpenAI Codex PR review connector usage benchmark (~$0.75/review).",
    ),
    "custom": VendorSpec(
        id="custom",
        display_name="Custom Bot",
        exact_logins=(),
        login_regexes=(),
        mention_re=None,
        summary_markers=(),
        pricing_model="per_review",
        default_cost_per_review_usd=1.00,
        default_seat_usd_monthly=None,
        pricing_notes="Custom incumbent PR review bot (override cost per review or monthly seat price).",
    ),
}

VENDOR_ALIASES: dict[str, str] = {
    "greptile": "greptile",
    "greptileai": "greptile",
    "coderabbit": "coderabbit",
    "coderabbitai": "coderabbit",
    "code-rabbit": "coderabbit",
    "copilot": "copilot",
    "github-copilot": "copilot",
    "github_copilot": "copilot",
    "gh-copilot": "copilot",
    "cursor": "cursor_bugbot",
    "bugbot": "cursor_bugbot",
    "cursor-bugbot": "cursor_bugbot",
    "cursor_bugbot": "cursor_bugbot",
    "qodo": "qodo",
    "codium": "qodo",
    "codiumai": "qodo",
    "pr-agent": "qodo",
    "pr_agent": "qodo",
    "claude": "claude",
    "claude-code": "claude",
    "claude_code": "claude",
    "anthropic": "claude",
    "codex": "codex",
    "openai-codex": "codex",
    "openai_codex": "codex",
    "chatgpt-codex": "codex",
    "custom": "custom",
}

KNOWN_VENDOR_IDS: tuple[str, ...] = (
    "greptile",
    "coderabbit",
    "copilot",
    "cursor_bugbot",
    "qodo",
    "claude",
    "codex",
)


@dataclass(slots=True)
class VendorImportStats:
    prs_scanned: int = 0
    runs_upserted: int = 0
    findings_upserted: int = 0
    replies_upserted: int = 0
    by_vendor: dict[str, dict[str, int]] = field(default_factory=dict)


def normalize_vendor_id(vendor: str) -> str:
    cleaned = (vendor or "").strip().lower()
    if cleaned == "auto":
        return "auto"
    resolved = VENDOR_ALIASES.get(cleaned)
    if resolved is None:
        valid = ", ".join(["auto", *VENDOR_SPECS.keys()])
        raise ValueError(f"Unknown PR review vendor {vendor!r}. Valid options: {valid}")
    return resolved


def get_vendor_spec(vendor: str) -> VendorSpec:
    vid = normalize_vendor_id(vendor)
    if vid == "auto":
        raise ValueError("Expected concrete vendor ID, got 'auto'.")
    return VENDOR_SPECS[vid]


def list_vendor_specs() -> list[VendorSpec]:
    return [VENDOR_SPECS[k] for k in (*KNOWN_VENDOR_IDS, "custom")]


def _normalize_custom_logins(custom_bot_logins: Iterable[str] | None) -> tuple[str, ...]:
    if not custom_bot_logins:
        return ()
    out: list[str] = []
    for raw in custom_bot_logins:
        for piece in str(raw).split(","):
            cleaned = piece.strip().lower()
            if cleaned and cleaned not in out:
                out.append(cleaned)
    return tuple(out)


def _login_matches_custom(login: str | None, custom_logins: tuple[str, ...]) -> bool:
    if not login or not custom_logins:
        return False
    low = login.strip().lower()
    base = low.removesuffix("[bot]")
    for target in custom_logins:
        t_base = target.removesuffix("[bot]")
        if low == target or base == t_base:
            return True
    return False


def _login_matches_spec(login: str | None, spec: VendorSpec) -> bool:
    if not login:
        return False
    low = login.strip().lower()
    if "bisect" in low:
        return False
    if low in spec.exact_logins:
        return True
    return any(rx.search(low) for rx in spec.login_regexes)


def detect_vendor_for_login(
    login: str | None,
    *,
    custom_bot_logins: Iterable[str] | None = None,
) -> VendorSpec | None:
    """Identify which known PR review vendor (or custom bot filter) owns `login`."""
    if not login:
        return None
    custom = _normalize_custom_logins(custom_bot_logins)
    if custom and _login_matches_custom(login, custom):
        # If the custom login also matches a known vendor, return custom when explicitly
        # requested as a custom filter? Prefer known vendor only if not explicitly custom;
        # callers filtering by custom_bot_logins handle vendor="custom" explicitly.
        return VENDOR_SPECS["custom"]
    for vid in KNOWN_VENDOR_IDS:
        spec = VENDOR_SPECS[vid]
        if _login_matches_spec(login, spec):
            return spec
    return None


def matches_vendor_login(
    login: str | None,
    *,
    vendor: str,
    custom_bot_logins: Iterable[str] | None = None,
) -> bool:
    if not login:
        return False
    custom = _normalize_custom_logins(custom_bot_logins)
    vid = normalize_vendor_id(vendor)
    if custom:
        return _login_matches_custom(login, custom)
    if vid == "auto":
        return detect_vendor_for_login(login) is not None
    if vid == "custom":
        return False
    return _login_matches_spec(login, VENDOR_SPECS[vid])


def strip_all_vendor_markers(text: str) -> str:
    """Remove vendor-identifying badges, IDE links, HTML comments, and footers for blind eval."""
    cleaned = text or ""
    cleaned = CODERABBIT_PROMPT_DETAILS_RE.sub("", cleaned)
    cleaned = HTML_COMMENT_RE.sub("", cleaned)
    cleaned = CODEX_BOLD_BADGE_PREFIX_RE.sub("**", cleaned)
    cleaned = CODEX_BADGE_PREFIX_RE.sub("", cleaned)
    for rx in VENDOR_LINK_PATTERNS:
        cleaned = rx.sub("", cleaned)
    cleaned = EMPTY_SUB_RE.sub("", cleaned)
    cleaned = CODERABBIT_STATUS_LINE_RE.sub("", cleaned)
    for rx in VENDOR_FOOTER_PATTERNS:
        cleaned = rx.sub("", cleaned)
    # Collapse excessive blank lines introduced by stripping wrappers.
    cleaned = re.sub(r"\n{3,}", "\n\n", cleaned)
    return cleaned.strip()


def _infer_generic_severity(raw: str, plain: str, *, is_security: bool) -> str:
    # 1. Explicit P0/P1/P2 badges or tags (Greptile, Codex, Claude, custom).
    m = EXPLICIT_P_BADGE_RE.search(raw) or SEVERITY_BADGE_RE.search(raw)
    if m:
        return next(g for g in m.groups() if g).upper()

    # 2. Numeric /10 importance score (Qodo / PR-Agent).
    score_m = SCORE_10_RE.search(raw)
    if score_m:
        score = int(score_m.group(1))
        if score >= 9:
            return "P0" if is_security else "P1"
        if score >= 7:
            return "P1"
        return "P2"

    # 3. Vendor severity keywords / emojis (CodeRabbit, Cursor Bugbot, Qodo, Claude).
    if P0_KEYWORDS_RE.search(raw):
        return "P0"
    if P1_KEYWORDS_RE.search(raw):
        return "P1"
    if P2_KEYWORDS_RE.search(raw):
        return "P2"

    # 4. Security or concrete defect heuristics for unbadged bots (e.g. GitHub Copilot).
    if is_security or BUG_HINT_RE.search(plain[:500]):
        return "P1"
    return "P2"


def _extract_clean_title(cleaned_md: str, plain: str) -> str:
    # Prefer markdown headings (e.g. Cursor Bugbot `### Bug: ...` or Claude `### ...`).
    for m in HEADING_RE.finditer(cleaned_md):
        cand = re.sub(r"[*_`]+", "", m.group(1)).strip(" :-")
        if cand and cand.lower() not in GENERIC_LABEL_TITLES:
            return cand[:500]

    # Next prefer bold titles, skipping generic badge labels like **High Severity**.
    for m in BOLD_TITLE_RE.finditer(cleaned_md):
        cand = re.sub(r"<[^>]+>", "", m.group(1)).strip(" :-")
        if cand and cand.lower() not in GENERIC_LABEL_TITLES:
            return cand[:500]

    # Fallback to first non-empty plain-text line / sentence.
    for line in plain.splitlines():
        stripped = line.strip(" -*#>\t")
        if stripped and stripped.lower() not in GENERIC_LABEL_TITLES:
            return stripped[:180]
    return "Finding"


def parse_vendor_summary(vendor: str, body: str) -> ParsedSummary:
    vid = normalize_vendor_id(vendor)
    if vid == "greptile":
        return parse_greptile_summary(body)
    conf_match = CONFIDENCE_RE.search(body)
    impact_match = IMPACT_RE.search(body)
    mermaid_match = MERMAID_RE.search(body)
    return ParsedSummary(
        confidence_score=int(conf_match.group(1)) if conf_match else None,
        impact_level=impact_match.group(1).lower() if impact_match else None,
        mermaid_diagram=mermaid_match.group(1).strip() if mermaid_match else None,
        body=body.strip(),
    )


def parse_vendor_inline_comment(vendor: str, body: str) -> ParsedFinding:
    """Parse an inline review comment from any supported vendor into a normalized `ParsedFinding`."""
    vid = normalize_vendor_id(vendor)
    if vid == "greptile":
        return parse_greptile_inline_comment(body)

    raw = body or ""
    # Strip vendor wrappers/links/HTML comments for clean title & body while keeping raw for severity badges.
    cleaned = strip_all_vendor_markers(raw)
    plain = re.sub(r"<[^>]+>", " ", cleaned)
    plain = re.sub(r"[ \t]+\n", "\n", plain).strip()

    title = _extract_clean_title(cleaned, plain)
    is_security = bool(SECURITY_KEYWORDS_RE.search(f"{title}\n{plain[:600]}"))
    severity = _infer_generic_severity(raw, f"{title}\n{plain[:600]}", is_security=is_security)

    return ParsedFinding(
        severity=severity,
        title=title[:500],
        body=plain or title,
        is_security=is_security,
        verification_note=None,
        kb_doc_path=None,
    )


def _extract_vendor_trigger_hint(spec: VendorSpec, comment_body: str, bot_login: str | None = None) -> str | None:
    text = comment_body or ""
    if spec.mention_re is not None:
        text = spec.mention_re.sub("", text).strip()
    elif bot_login:
        text = re.sub(rf"@{re.escape(bot_login.removesuffix('[bot]'))}\b", "", text, flags=re.IGNORECASE).strip()
    text = re.sub(r"^review\b[:\-\s]*", "", text, flags=re.IGNORECASE).strip()
    return text or None


def _as_utc(dt: datetime | None) -> datetime | None:
    """Normalize naive (SQLite/D1) or aware datetimes to timezone-aware UTC."""
    if dt is None:
        return None
    return dt.replace(tzinfo=UTC) if dt.tzinfo is None else dt.astimezone(UTC)


def _match_nearest_trigger(
    triggers: list[dict[str, Any]], review_time: datetime
) -> dict[str, Any] | None:
    review_utc = _as_utc(review_time)
    assert review_utc is not None
    best: dict[str, Any] | None = None
    best_delta = timedelta(minutes=30)
    for trig in triggers:
        t_at = _as_utc(parse_gh_datetime(trig.get("created_at")))
        if t_at is None or t_at > review_utc:
            continue
        delta = review_utc - t_at
        if delta <= best_delta:
            best = trig
            best_delta = delta
    return best


def _is_vendor_summary_comment(spec: VendorSpec, body: str) -> bool:
    if not body:
        return False
    if spec.id == "greptile":
        return "greptile_summary" in body or "Confidence Score:" in body
    low = body.lower()
    if any(marker.lower() in low for marker in spec.summary_markers):
        return True
    # Any substantial top-level issue comment from the bot (>= 80 chars) is treated as a summary.
    return len(body.strip()) >= 80


def detect_vendors_in_pr_activity(
    reviews: list[dict[str, Any]],
    issue_comments: list[dict[str, Any]],
    inline_comments: list[dict[str, Any]],
    *,
    vendor: str = "auto",
    custom_bot_logins: Iterable[str] | None = None,
) -> list[tuple[VendorSpec, str]]:
    """Return distinct `(VendorSpec, matched_bot_login)` pairs active on a PR."""
    vid = normalize_vendor_id(vendor)
    custom = _normalize_custom_logins(custom_bot_logins)
    if custom and vid == "auto":
        vid = "custom"

    found: dict[tuple[str, str], VendorSpec] = {}
    all_logins: list[str] = []
    for item in (*reviews, *issue_comments, *inline_comments):
        login = (item.get("user") or {}).get("login")
        if isinstance(login, str) and login.strip():
            all_logins.append(login.strip())

    for login in all_logins:
        if custom:
            if _login_matches_custom(login, custom):
                spec = VENDOR_SPECS["custom"] if vid == "custom" else VENDOR_SPECS[vid]
                found.setdefault((spec.id, login.lower()), spec)
            continue
        if vid == "auto":
            spec = detect_vendor_for_login(login)
            if spec is not None:
                found.setdefault((spec.id, login.lower()), spec)
        elif vid != "custom":
            spec = VENDOR_SPECS[vid]
            if _login_matches_spec(login, spec):
                found.setdefault((spec.id, login.lower()), spec)

    # Collapse multiple exact logins under the same built-in vendor (preserving first seen login).
    by_vendor: dict[str, tuple[VendorSpec, str]] = {}
    for (spec_id, login_low), spec in found.items():
        if spec_id == "custom":
            by_vendor[f"custom:{login_low}"] = (spec, login_low)
        else:
            by_vendor.setdefault(spec_id, (spec, login_low))
    return list(by_vendor.values())


def _import_single_vendor_for_pr(
    session: Session,
    gh: GitHubClient,
    repo: Repo,
    pr: PullRequest,
    *,
    spec: VendorSpec,
    bot_login_label: str,
    issue_comments: list[dict[str, Any]],
    reviews: list[dict[str, Any]],
    inline_comments: list[dict[str, Any]],
    thread_by_comment_id: dict[int, tuple[str, bool, bool]],
    custom_bot_logins: tuple[str, ...] = (),
) -> tuple[int, int, int]:
    def _matches(login: str | None) -> bool:
        if spec.id == "custom":
            return _login_matches_custom(login, (bot_login_label,) if bot_login_label else custom_bot_logins)
        if custom_bot_logins:
            return _login_matches_custom(login, custom_bot_logins)
        return _login_matches_spec(login, spec)

    vendor_summaries = [
        c
        for c in issue_comments
        if _matches((c.get("user") or {}).get("login"))
        and _is_vendor_summary_comment(spec, c.get("body") or "")
    ]
    vendor_reviews = [r for r in reviews if _matches((r.get("user") or {}).get("login"))]
    vendor_root_inlines = [
        c
        for c in inline_comments
        if not c.get("in_reply_to_id") and _matches((c.get("user") or {}).get("login"))
    ]
    if not vendor_summaries and not vendor_reviews and not vendor_root_inlines:
        return 0, 0, 0

    def _is_trigger(c: dict[str, Any]) -> bool:
        login = (c.get("user") or {}).get("login")
        if _matches(login):
            return False
        body = c.get("body") or ""
        if spec.mention_re is not None:
            return bool(spec.mention_re.search(body))
        if bot_login_label:
            handle = bot_login_label.removesuffix("[bot]")
            return bool(re.search(rf"@{re.escape(handle)}\b", body, re.IGNORECASE))
        return False

    triggers = [c for c in issue_comments if _is_trigger(c)]

    latest_summary = (
        parse_vendor_summary(spec.id, vendor_summaries[-1].get("body") or "")
        if vendor_summaries
        else None
    )
    summary_comment_id = vendor_summaries[-1]["id"] if vendor_summaries else None

    # External ID namespace: preserve exact legacy format for Greptile; prefix custom bots by login.
    ext_prefix = f"{bot_login_label}:" if spec.id == "custom" else ""
    model_value = bot_login_label if (spec.id == "custom" or custom_bot_logins) else spec.id

    def _compute_latency_ms(
        submitted_at: datetime | None, trig_at: datetime | None, round_idx: int
    ) -> int | None:
        sub_utc = _as_utc(submitted_at)
        if sub_utc is None:
            return None
        trig_utc = _as_utc(trig_at)
        if trig_utc is not None:
            return max(0, int((sub_utc - trig_utc).total_seconds() * 1000))
        # Auto-reviewers (CodeRabbit, Copilot, Bugbot, etc.) run automatically on PR open.
        pr_created_utc = _as_utc(pr.created_at_github)
        if (
            spec.id != "greptile"
            and round_idx == 1
            and pr_created_utc is not None
            and sub_utc >= pr_created_utc
        ):
            delta = sub_utc - pr_created_utc
            if delta <= timedelta(minutes=15):
                return int(delta.total_seconds() * 1000)
        return None

    vendor_reviews.sort(key=lambda r: r.get("submitted_at") or "")
    run_by_review_id: dict[int, BotReviewRun] = {}
    runs_upserted = 0

    if vendor_reviews:
        prev_sha: str | None = None
        for idx, rev in enumerate(vendor_reviews, start=1):
            submitted_at = parse_gh_datetime(rev.get("submitted_at")) or pr.updated_at_github
            trig = _match_nearest_trigger(triggers, submitted_at)
            trig_at = parse_gh_datetime(trig["created_at"]) if trig else None
            latency_ms = _compute_latency_ms(submitted_at, trig_at, idx)
            is_last = idx == len(vendor_reviews)
            ext_id = f"{ext_prefix}gh-review:{rev['id']}"
            run = session.scalar(
                select(BotReviewRun).where(
                    BotReviewRun.source == spec.id, BotReviewRun.external_id == ext_id
                )
            )
            if run is None:
                run = BotReviewRun(
                    source=spec.id,
                    external_id=ext_id,
                    repo_id=repo.id,
                    pull_request_id=pr.id,
                    pr_number=pr.number,
                    pr_author_login=pr.author_login,
                    backend=spec.id,
                    model=model_value,
                    cost_usd=0.0,
                    status="completed",
                )
                session.add(run)
            run.cost_usd = 0.0
            run.backend = spec.id
            run.model = model_value
            run.triggered_by = (trig.get("user") or {}).get("login") if trig else None
            run.trigger_comment_id = trig["id"] if trig else None
            run.trigger_hint = (
                _extract_vendor_trigger_hint(spec, trig["body"], bot_login_label) if trig else None
            )
            run.round_number = idx
            run.base_sha = pr.base_sha
            run.head_sha = rev.get("commit_id") or pr.head_sha
            run.prev_reviewed_sha = prev_sha
            run.summary_comment_id = summary_comment_id
            run.latency_ms = latency_ms
            run.started_at = trig_at or submitted_at
            run.completed_at = submitted_at
            # Capture summary from either dedicated summary comment or review body.
            rev_body = (rev.get("body") or "").strip()
            if is_last and latest_summary:
                run.confidence_score = latest_summary.confidence_score
                run.impact_level = latest_summary.impact_level
                run.summary_markdown = latest_summary.body
                run.mermaid_diagram = latest_summary.mermaid_diagram
            elif rev_body:
                parsed_rev_summary = parse_vendor_summary(spec.id, rev_body)
                run.confidence_score = parsed_rev_summary.confidence_score
                run.impact_level = parsed_rev_summary.impact_level
                run.summary_markdown = parsed_rev_summary.body
                run.mermaid_diagram = parsed_rev_summary.mermaid_diagram
            session.flush()
            run_by_review_id[int(rev["id"])] = run
            prev_sha = run.head_sha
            runs_upserted += 1
    elif vendor_summaries and latest_summary:
        sc = vendor_summaries[-1]
        created_at = parse_gh_datetime(sc.get("created_at")) or pr.updated_at_github
        trig = _match_nearest_trigger(triggers, created_at)
        trig_at = parse_gh_datetime(trig["created_at"]) if trig else None
        ext_id = f"{ext_prefix}gh-summary:{sc['id']}"
        run = session.scalar(
            select(BotReviewRun).where(
                BotReviewRun.source == spec.id, BotReviewRun.external_id == ext_id
            )
        )
        if run is None:
            run = BotReviewRun(
                source=spec.id,
                external_id=ext_id,
                repo_id=repo.id,
                pull_request_id=pr.id,
                pr_number=pr.number,
                pr_author_login=pr.author_login,
                backend=spec.id,
                model=model_value,
                cost_usd=0.0,
                status="completed",
            )
            session.add(run)
        run.cost_usd = 0.0
        run.backend = spec.id
        run.model = model_value
        run.triggered_by = (trig.get("user") or {}).get("login") if trig else None
        run.trigger_comment_id = trig["id"] if trig else None
        run.trigger_hint = (
            _extract_vendor_trigger_hint(spec, trig["body"], bot_login_label) if trig else None
        )
        run.base_sha = pr.base_sha
        run.head_sha = pr.head_sha
        run.confidence_score = latest_summary.confidence_score
        run.impact_level = latest_summary.impact_level
        run.summary_markdown = latest_summary.body
        run.mermaid_diagram = latest_summary.mermaid_diagram
        run.summary_comment_id = sc["id"]
        run.latency_ms = _compute_latency_ms(created_at, trig_at, 1)
        run.started_at = trig_at or created_at
        run.completed_at = created_at
        session.flush()
        run_by_review_id[-1] = run
        runs_upserted += 1
    elif vendor_root_inlines:
        # Synthesize a run when a bot posted inline review comments without a top-level review object.
        first_c = min(vendor_root_inlines, key=lambda c: c.get("created_at") or "")
        created_at = parse_gh_datetime(first_c.get("created_at")) or pr.updated_at_github
        trig = _match_nearest_trigger(triggers, created_at)
        trig_at = parse_gh_datetime(trig["created_at"]) if trig else None
        rev_ref = first_c.get("pull_request_review_id") or first_c["id"]
        ext_id = f"{ext_prefix}gh-inline-run:{rev_ref}"
        run = session.scalar(
            select(BotReviewRun).where(
                BotReviewRun.source == spec.id, BotReviewRun.external_id == ext_id
            )
        )
        if run is None:
            run = BotReviewRun(
                source=spec.id,
                external_id=ext_id,
                repo_id=repo.id,
                pull_request_id=pr.id,
                pr_number=pr.number,
                pr_author_login=pr.author_login,
                backend=spec.id,
                model=model_value,
                cost_usd=0.0,
                status="completed",
            )
            session.add(run)
        run.cost_usd = 0.0
        run.backend = spec.id
        run.model = model_value
        run.base_sha = pr.base_sha
        run.head_sha = first_c.get("commit_id") or pr.head_sha
        run.latency_ms = _compute_latency_ms(created_at, trig_at, 1)
        run.started_at = trig_at or created_at
        run.completed_at = created_at
        session.flush()
        run_by_review_id[int(first_c.get("pull_request_review_id") or -1)] = run
        runs_upserted += 1

    fallback_run = next(iter(run_by_review_id.values()))
    replies_by_root: dict[int, list[dict[str, Any]]] = {}
    for c in inline_comments:
        parent = c.get("in_reply_to_id")
        if parent:
            replies_by_root.setdefault(int(parent), []).append(c)

    findings_upserted = 0
    replies_upserted = 0
    pr_merged = pr.state.upper() == "MERGED"
    for c in vendor_root_inlines:
        cid = int(c["id"])
        parsed = parse_vendor_inline_comment(spec.id, c.get("body") or "")
        rev_id = int(c.get("pull_request_review_id") or -1)
        run = run_by_review_id.get(rev_id, fallback_run)
        start_line = (
            c.get("start_line")
            or c.get("original_start_line")
            or c.get("line")
            or c.get("original_line")
        )
        end_line = c.get("line") or c.get("original_line") or start_line
        reactions = c.get("reactions") or {}
        upvotes = int(reactions.get("+1") or 0)
        downvotes = int(reactions.get("-1") or 0)
        thread_id, thread_resolved, thread_outdated = thread_by_comment_id.get(
            cid, (None, False, c.get("line") is None)
        )

        child_replies = replies_by_root.get(cid, [])
        human_dispositions = [
            classify_reply_disposition(r.get("body") or "")
            for r in child_replies
            if not is_bot_login((r.get("user") or {}).get("login"))
            and not _matches((r.get("user") or {}).get("login"))
        ]
        status, status_reason = derive_finding_status(
            reply_dispositions=human_dispositions,
            thread_resolved=thread_resolved,
            is_outdated=thread_outdated,
            upvotes=upvotes,
            downvotes=downvotes,
            pr_merged=pr_merged,
        )

        ext_id = f"{ext_prefix}gh-comment:{cid}"
        finding = session.scalar(
            select(BotFinding).where(
                BotFinding.source == spec.id, BotFinding.external_id == ext_id
            )
        )
        path = c.get("path") or ""
        if finding is None:
            finding = BotFinding(
                source=spec.id,
                external_id=ext_id,
                run_id=run.id,
                repo_id=repo.id,
                pull_request_id=pr.id,
                pr_number=pr.number,
                pr_author_login=pr.author_login,
                fingerprint=make_finding_fingerprint(path, parsed.title, start_line),
            )
            session.add(finding)
        finding.path = path
        finding.start_line = start_line
        finding.end_line = end_line
        finding.severity = parsed.severity
        finding.is_security = parsed.is_security
        finding.title = parsed.title
        finding.body = parsed.body
        finding.verification_note = parsed.verification_note
        finding.kb_doc_path = parsed.kb_doc_path
        finding.status = status
        finding.status_reason = status_reason
        finding.thread_resolved = thread_resolved
        finding.github_comment_id = cid
        finding.github_thread_id = thread_id
        finding.url = c.get("html_url") or ""
        finding.upvotes = upvotes
        finding.downvotes = downvotes
        finding.created_at_github = parse_gh_datetime(c.get("created_at")) or run.started_at
        session.flush()
        findings_upserted += 1

        for r in child_replies:
            rid = int(r["id"])
            r_login = (r.get("user") or {}).get("login") or "ghost"
            r_body = (r.get("body") or "").strip()
            existing_reply = session.scalar(
                select(FindingReply).where(FindingReply.github_comment_id == rid)
            )
            if existing_reply is None:
                session.add(
                    FindingReply(
                        github_comment_id=rid,
                        finding_id=finding.id,
                        author_login=r_login,
                        author_is_bot=is_bot_login(r_login) or _matches(r_login),
                        body=r_body,
                        disposition=classify_reply_disposition(r_body),
                        created_at_github=parse_gh_datetime(r.get("created_at"))
                        or finding.created_at_github,
                    )
                )
                replies_upserted += 1
            else:
                existing_reply.body = r_body
                existing_reply.disposition = classify_reply_disposition(r_body)

    return runs_upserted, findings_upserted, replies_upserted


def import_vendor_for_pr(
    session: Session,
    gh: GitHubClient,
    repo: Repo,
    pr: PullRequest,
    *,
    vendor: str = "auto",
    custom_bot_logins: Iterable[str] | None = None,
    fetch_threads: bool = True,
) -> dict[str, tuple[int, int, int]]:
    """Import historical PR review runs, findings, and replies for one or auto-detected vendors.

    Returns `{vendor_id: (runs_upserted, findings_upserted, replies_upserted)}`.
    """
    owner, name = repo.full_name.split("/", 1)
    custom = _normalize_custom_logins(custom_bot_logins)
    vid = normalize_vendor_id(vendor)
    if vid == "custom" and not custom:
        raise ValueError("vendor='custom' requires at least one bot login in custom_bot_logins.")

    issue_comments = gh.list_pr_issue_comments(owner, name, pr.number)
    reviews = gh.list_pr_reviews(owner, name, pr.number)
    inline_comments = gh.list_pr_review_comments(owner, name, pr.number)

    matched_vendors = detect_vendors_in_pr_activity(
        reviews,
        issue_comments,
        inline_comments,
        vendor=vid,
        custom_bot_logins=custom,
    )
    if not matched_vendors:
        return {}

    thread_by_comment_id: dict[int, tuple[str, bool, bool]] = {}
    if fetch_threads and inline_comments:
        # Only query GraphQL review threads when at least one matched vendor has root inline comments.
        has_matched_inline = any(
            not c.get("in_reply_to_id")
            and any(
                (
                    _login_matches_custom((c.get("user") or {}).get("login"), (login_label,) if spec.id == "custom" else custom)
                    if (spec.id == "custom" or custom)
                    else _login_matches_spec((c.get("user") or {}).get("login"), spec)
                )
                for spec, login_label in matched_vendors
            )
            for c in inline_comments
        )
        if has_matched_inline:
            for thread in gh.list_pr_review_threads(owner, name, pr.number):
                tid = thread["id"]
                resolved = bool(thread.get("isResolved", False))
                outdated = bool(thread.get("isOutdated", False))
                for tc in (thread.get("comments") or {}).get("nodes") or []:
                    if tc and tc.get("databaseId"):
                        thread_by_comment_id[int(tc["databaseId"])] = (tid, resolved, outdated)

    results: dict[str, tuple[int, int, int]] = {}
    for spec, login_label in matched_vendors:
        runs, findings, replies = _import_single_vendor_for_pr(
            session,
            gh,
            repo,
            pr,
            spec=spec,
            bot_login_label=login_label,
            issue_comments=issue_comments,
            reviews=reviews,
            inline_comments=inline_comments,
            thread_by_comment_id=thread_by_comment_id,
            custom_bot_logins=custom,
        )
        if runs or findings or replies:
            prev = results.get(spec.id, (0, 0, 0))
            results[spec.id] = (prev[0] + runs, prev[1] + findings, prev[2] + replies)
    return results


def backfill_vendor_history(
    session: Session,
    gh: GitHubClient,
    *,
    vendor: str = "auto",
    custom_bot_logins: Iterable[str] | None = None,
    days: int = 180,
    only_repos: Iterable[str] | None = None,
    limit_per_repo: int | None = None,
) -> VendorImportStats:
    """Scan synced PRs in DB and import incumbent PR review vendor history from GitHub."""
    custom = _normalize_custom_logins(custom_bot_logins)
    vid = normalize_vendor_id(vendor)
    if vid == "custom" and not custom:
        raise ValueError("vendor='custom' requires at least one --bot-login value.")

    stats = VendorImportStats()
    cutoff = datetime.now(UTC) - timedelta(days=days)
    repo_stmt = select(Repo).where(Repo.is_archived.is_(False)).order_by(Repo.full_name)
    repos = session.scalars(repo_stmt).all()
    filter_set = {r.split("/")[-1].lower() for r in only_repos} if only_repos else None

    for repo in repos:
        if filter_set is not None and repo.name.lower() not in filter_set:
            continue
        pr_stmt = (
            select(PullRequest)
            .where(
                PullRequest.repo_id == repo.id,
                PullRequest.author_is_bot.is_(False),
                PullRequest.updated_at_github >= cutoff,
            )
            .order_by(PullRequest.updated_at_github.desc())
        )
        if limit_per_repo:
            pr_stmt = pr_stmt.limit(limit_per_repo)
        prs = session.scalars(pr_stmt).all()
        for pr in prs:
            stats.prs_scanned += 1
            per_vendor = import_vendor_for_pr(
                session,
                gh,
                repo,
                pr,
                vendor=vid,
                custom_bot_logins=custom,
            )
            any_runs = False
            for v_id, (runs, findings, replies) in per_vendor.items():
                stats.runs_upserted += runs
                stats.findings_upserted += findings
                stats.replies_upserted += replies
                bucket = stats.by_vendor.setdefault(
                    v_id, {"runs": 0, "findings": 0, "replies": 0}
                )
                bucket["runs"] += runs
                bucket["findings"] += findings
                bucket["replies"] += replies
                if runs:
                    any_runs = True
            if any_runs:
                session.commit()
        logger.info(
            "Vendor import (%s) %s: scanned=%d runs=%d findings=%d replies=%d vendors=%s",
            vid,
            repo.full_name,
            len(prs),
            stats.runs_upserted,
            stats.findings_upserted,
            stats.replies_upserted,
            list(stats.by_vendor.keys()),
        )
    return stats


_IN_CHUNK_SIZE = 80


def detect_imported_vendors(
    session: Session,
    *,
    repo_ids: Iterable[int] | None = None,
    repo_filter: Any | None = None,
) -> list[dict[str, Any]]:
    """Return incumbent (non-Bisect) vendors imported into `bot_review_runs`, ordered by volume."""
    finding_counts: dict[str, int] = {}
    runs_by_src: dict[str, int] = {}
    prs_by_src: dict[str, int] = {}

    def _accumulate(run_stmt: Any, find_stmt: Any) -> None:
        for src, cnt in session.execute(find_stmt).all():
            key = str(src)
            finding_counts[key] = finding_counts.get(key, 0) + int(cnt)
        for src_raw, _repo_id, _pr_num, run_cnt in session.execute(run_stmt).all():
            src = str(src_raw)
            runs_by_src[src] = runs_by_src.get(src, 0) + int(run_cnt)
            prs_by_src[src] = prs_by_src.get(src, 0) + 1

    base_run_stmt = (
        select(
            BotReviewRun.source,
            BotReviewRun.repo_id,
            BotReviewRun.pr_number,
            func.count(BotReviewRun.id),
        )
        .where(BotReviewRun.source != "bisect")
        .group_by(BotReviewRun.source, BotReviewRun.repo_id, BotReviewRun.pr_number)
    )
    base_find_stmt = (
        select(BotFinding.source, func.count(BotFinding.id))
        .where(BotFinding.source != "bisect")
        .group_by(BotFinding.source)
    )

    if repo_filter is not None:
        _accumulate(
            base_run_stmt.join(Repo, Repo.id == BotReviewRun.repo_id).where(repo_filter),
            base_find_stmt.join(Repo, Repo.id == BotFinding.repo_id).where(repo_filter),
        )
    elif repo_ids is not None:
        ids = list(dict.fromkeys(repo_ids))
        if not ids:
            return []
        for i in range(0, len(ids), _IN_CHUNK_SIZE):
            chunk = ids[i : i + _IN_CHUNK_SIZE]
            _accumulate(
                base_run_stmt.where(BotReviewRun.repo_id.in_(chunk)),
                base_find_stmt.where(BotFinding.repo_id.in_(chunk)),
            )
    else:
        _accumulate(base_run_stmt, base_find_stmt)

    items: list[dict[str, Any]] = []
    for src, run_cnt in runs_by_src.items():
        spec = VENDOR_SPECS.get(src) or VENDOR_SPECS["custom"]
        items.append(
            {
                "vendor": src,
                "display_name": spec.display_name if src in VENDOR_SPECS else src,
                "runs": run_cnt,
                "prs": prs_by_src.get(src, 0),
                "findings": finding_counts.get(src, 0),
                "pricing_model": spec.pricing_model,
                "default_cost_per_review_usd": spec.default_cost_per_review_usd,
                "default_seat_usd_monthly": spec.default_seat_usd_monthly,
            }
        )
    items.sort(key=lambda d: (-d["runs"], d["vendor"]))
    return items
