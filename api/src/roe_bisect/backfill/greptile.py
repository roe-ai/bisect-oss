"""Import historical Greptile reviews and findings with `source='greptile'`.

Reads directly from GitHub PR reviews, issue comments, inline comments, and
review-thread resolution state so backfills and dataset harvesting work without
requiring a Greptile API key.
"""
from __future__ import annotations

import hashlib
import logging
import re
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from roe_bisect.github_client import GitHubClient, is_bot_login, parse_gh_datetime
from roe_bisect.models import BotFinding, BotReviewRun, FindingReply, PullRequest, Repo

logger = logging.getLogger(__name__)

GREPTILE_MENTION_RE = re.compile(r"@greptile(?:ai)?\b", re.IGNORECASE)
CONFIDENCE_RE = re.compile(r"Confidence Score:\s*([0-5])\s*/\s*5", re.IGNORECASE)
IMPACT_RE = re.compile(r"\*\*\[(Low|Medium|High|Critical)\s+impact\]\*\*", re.IGNORECASE)
MERMAID_RE = re.compile(r"```mermaid\s*\n(.*?)```", re.DOTALL | re.IGNORECASE)
SEVERITY_BADGE_RE = re.compile(
    r'(?:alt=["\'](P[012])["\']|/badges/(p[012])\.svg|\[(P[012])\])',
    re.IGNORECASE,
)
BOLD_TITLE_RE = re.compile(r"\*\*([^*\n]{3,240})\*\*")
VERIFIED_RE = re.compile(
    r"(?:\*\*)?How this was verified:(?:\*\*)?\s*(.+?)(?:\n\n|\n(?:\*\*)?Knowledge Base Used:|\Z)",
    re.DOTALL | re.IGNORECASE,
)
KB_USED_RE = re.compile(r"(?:\*\*)?Knowledge Base Used:(?:\*\*)?\s*([^\n]+)", re.IGNORECASE)
IDE_LINK_RE = re.compile(r"<a\s+href=\"https://app\.greptile\.com/ide/.*?</a>", re.DOTALL | re.I)

SECURITY_KEYWORDS_RE = re.compile(
    r"\b(security|vulnerabilit\w*|credential\w*|secret\w*|api key|sql injection|"
    r"command injection|prompt injection|xss|csrf|ssrf|path traversal|auth(?:entication|orization)? bypass|"
    r"cross-tenant|cross-org|privilege escalation|unauthenticated|redaction|scrub|token leak|"
    r"sagemaker|exfiltrat\w*|open redirect)\b",
    re.IGNORECASE,
)

FIXED_REPLY_RE = re.compile(
    r"\b(fixed(?:\s+in)?|addressed(?:\s+in)?|resolved(?:\s+in)?|updated(?:\s+in)?|"
    r"good catch|great catch|nice catch|done|applied|patched|removed|added the check)\b",
    re.IGNORECASE,
)
PUSHBACK_REPLY_RE = re.compile(
    r"\b(intentional\w*|keeping this|by design|won'?t fix|wontfix|false positive|"
    r"not an issue|expected behavior|already handled|already enforced|already checked|"
    r"disagree|not needed|leave as[- ]is|leaving as[- ]is|out of scope|pre-existing|"
    r"stacked on|handled upstream|handled downstream|skip(?:ping)? this)\b",
    re.IGNORECASE,
)


@dataclass(slots=True)
class ParsedSummary:
    confidence_score: int | None
    impact_level: str | None
    mermaid_diagram: str | None
    body: str


@dataclass(slots=True)
class ParsedFinding:
    severity: str
    title: str
    body: str
    is_security: bool
    verification_note: str | None
    kb_doc_path: str | None


@dataclass(slots=True)
class GreptileImportStats:
    prs_scanned: int = 0
    runs_upserted: int = 0
    findings_upserted: int = 0
    replies_upserted: int = 0


def is_greptile_login(login: str | None) -> bool:
    return bool(login and "greptile" in login.lower())


def parse_greptile_summary(body: str) -> ParsedSummary:
    conf_match = CONFIDENCE_RE.search(body)
    impact_match = IMPACT_RE.search(body)
    mermaid_match = MERMAID_RE.search(body)
    return ParsedSummary(
        confidence_score=int(conf_match.group(1)) if conf_match else None,
        impact_level=impact_match.group(1).lower() if impact_match else None,
        mermaid_diagram=mermaid_match.group(1).strip() if mermaid_match else None,
        body=body.strip(),
    )


def strip_greptile_ide_links(body: str) -> str:
    return IDE_LINK_RE.sub("", body).strip()


def parse_greptile_inline_comment(body: str) -> ParsedFinding:
    cleaned = strip_greptile_ide_links(body)
    sev = "P2"
    sev_match = SEVERITY_BADGE_RE.search(cleaned)
    if sev_match:
        sev = next(g for g in sev_match.groups() if g).upper()

    title_match = BOLD_TITLE_RE.search(cleaned)
    if title_match:
        title = title_match.group(1).strip()
    else:
        first_line = re.sub(r"<[^>]+>", "", cleaned).strip().splitlines()[0] if cleaned else "Finding"
        title = first_line[:180]

    verified_match = VERIFIED_RE.search(cleaned)
    kb_match = KB_USED_RE.search(cleaned)
    plain = re.sub(r"<[^>]+>", " ", cleaned)
    is_security = bool(SECURITY_KEYWORDS_RE.search(f"{title}\n{plain[:600]}"))

    return ParsedFinding(
        severity=sev,
        title=title[:500],
        body=plain.strip(),
        is_security=is_security,
        verification_note=verified_match.group(1).strip() if verified_match else None,
        kb_doc_path=kb_match.group(1).strip()[:500] if kb_match else None,
    )


def classify_reply_disposition(body: str) -> str:
    text = body.strip()
    if not text:
        return "other"
    has_pushback = bool(PUSHBACK_REPLY_RE.search(text))
    has_fixed = bool(FIXED_REPLY_RE.search(text))
    if has_pushback and not has_fixed:
        return "pushback"
    if has_fixed:
        return "fixed"
    if "?" in text:
        return "question"
    return "other"


def extract_trigger_hint(comment_body: str) -> str | None:
    stripped = GREPTILE_MENTION_RE.sub("", comment_body).strip()
    stripped = re.sub(r"^review\b[:\-\s]*", "", stripped, flags=re.IGNORECASE).strip()
    return stripped or None


def make_finding_fingerprint(path: str, title: str, start_line: int | None) -> str:
    norm_title = re.sub(r"\s+", " ", title.lower().strip())
    bucket_line = (start_line or 0) // 10
    raw = f"{path.strip()}|{bucket_line}|{norm_title}"
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:32]


def derive_finding_status(
    *,
    reply_dispositions: list[str],
    thread_resolved: bool,
    is_outdated: bool,
    upvotes: int,
    downvotes: int,
    pr_merged: bool,
) -> tuple[str, str]:
    if "pushback" in reply_dispositions and "fixed" not in reply_dispositions:
        return "dismissed", "author_pushback_reply"
    if "fixed" in reply_dispositions:
        return "addressed", "author_fixed_reply"
    if downvotes > upvotes:
        return "dismissed", "net_downvoted"
    if upvotes > downvotes:
        return "addressed", "net_upvoted"
    if is_outdated and pr_merged:
        return "addressed", "diff_hunk_updated_before_merge"
    if thread_resolved:
        return "addressed", "thread_resolved"
    return "open", "unresolved"


def _match_nearest_trigger(
    triggers: list[dict[str, Any]], review_time: datetime
) -> dict[str, Any] | None:
    best: dict[str, Any] | None = None
    best_delta = timedelta(minutes=30)
    for trig in triggers:
        t_at = parse_gh_datetime(trig.get("created_at"))
        if t_at is None or t_at > review_time:
            continue
        delta = review_time - t_at
        if delta <= best_delta:
            best = trig
            best_delta = delta
    return best


def import_greptile_for_pr(
    session: Session,
    gh: GitHubClient,
    repo: Repo,
    pr: PullRequest,
    *,
    credit_usd: float = 1.0,
    fetch_threads: bool = True,
) -> tuple[int, int, int]:
    owner, name = repo.full_name.split("/", 1)
    _ = credit_usd  # GitHub does not expose actual Greptile tier/billing per run.
    issue_comments = gh.list_pr_issue_comments(owner, name, pr.number)
    reviews = gh.list_pr_reviews(owner, name, pr.number)
    inline_comments = gh.list_pr_review_comments(owner, name, pr.number)

    greptile_summaries = [
        c
        for c in issue_comments
        if is_greptile_login((c.get("user") or {}).get("login"))
        and ("greptile_summary" in (c.get("body") or "") or "Confidence Score:" in (c.get("body") or ""))
    ]
    greptile_reviews = [
        r for r in reviews if is_greptile_login((r.get("user") or {}).get("login"))
    ]
    if not greptile_summaries and not greptile_reviews:
        return 0, 0, 0

    triggers = [
        c
        for c in issue_comments
        if not is_greptile_login((c.get("user") or {}).get("login"))
        and GREPTILE_MENTION_RE.search(c.get("body") or "")
    ]

    thread_by_comment_id: dict[int, tuple[str, bool, bool]] = {}
    if fetch_threads and any(
        is_greptile_login((c.get("user") or {}).get("login")) for c in inline_comments
    ):
        for thread in gh.list_pr_review_threads(owner, name, pr.number):
            tid = thread["id"]
            resolved = bool(thread.get("isResolved", False))
            outdated = bool(thread.get("isOutdated", False))
            for tc in (thread.get("comments") or {}).get("nodes") or []:
                if tc and tc.get("databaseId"):
                    thread_by_comment_id[int(tc["databaseId"])] = (tid, resolved, outdated)

    latest_summary = (
        parse_greptile_summary(greptile_summaries[-1].get("body") or "")
        if greptile_summaries
        else None
    )
    summary_comment_id = greptile_summaries[-1]["id"] if greptile_summaries else None

    greptile_reviews.sort(key=lambda r: r.get("submitted_at") or "")
    run_by_review_id: dict[int, BotReviewRun] = {}
    runs_upserted = 0

    if greptile_reviews:
        prev_sha: str | None = None
        for idx, rev in enumerate(greptile_reviews, start=1):
            submitted_at = parse_gh_datetime(rev.get("submitted_at")) or pr.updated_at_github
            trig = _match_nearest_trigger(triggers, submitted_at)
            trig_at = parse_gh_datetime(trig["created_at"]) if trig else None
            latency_ms = int((submitted_at - trig_at).total_seconds() * 1000) if trig_at else None
            is_last = idx == len(greptile_reviews)
            ext_id = f"gh-review:{rev['id']}"
            run = session.scalar(
                select(BotReviewRun).where(
                    BotReviewRun.source == "greptile", BotReviewRun.external_id == ext_id
                )
            )
            if run is None:
                run = BotReviewRun(
                    source="greptile",
                    external_id=ext_id,
                    repo_id=repo.id,
                    pull_request_id=pr.id,
                    pr_number=pr.number,
                    pr_author_login=pr.author_login,
                    model="greptile",
                    cost_usd=0.0,
                    status="completed",
                )
                session.add(run)
            run.cost_usd = 0.0
            run.triggered_by = (trig.get("user") or {}).get("login") if trig else None
            run.trigger_comment_id = trig["id"] if trig else None
            run.trigger_hint = extract_trigger_hint(trig["body"]) if trig else None
            run.round_number = idx
            run.base_sha = pr.base_sha
            run.head_sha = rev.get("commit_id") or pr.head_sha
            run.prev_reviewed_sha = prev_sha
            run.summary_comment_id = summary_comment_id
            run.latency_ms = latency_ms
            run.started_at = trig_at or submitted_at
            run.completed_at = submitted_at
            if is_last and latest_summary:
                run.confidence_score = latest_summary.confidence_score
                run.impact_level = latest_summary.impact_level
                run.summary_markdown = latest_summary.body
                run.mermaid_diagram = latest_summary.mermaid_diagram
            session.flush()
            run_by_review_id[int(rev["id"])] = run
            prev_sha = run.head_sha
            runs_upserted += 1
    elif greptile_summaries and latest_summary:
        sc = greptile_summaries[-1]
        created_at = parse_gh_datetime(sc.get("created_at")) or pr.updated_at_github
        trig = _match_nearest_trigger(triggers, created_at)
        trig_at = parse_gh_datetime(trig["created_at"]) if trig else None
        ext_id = f"gh-summary:{sc['id']}"
        run = session.scalar(
            select(BotReviewRun).where(
                BotReviewRun.source == "greptile", BotReviewRun.external_id == ext_id
            )
        )
        if run is None:
            run = BotReviewRun(
                source="greptile",
                external_id=ext_id,
                repo_id=repo.id,
                pull_request_id=pr.id,
                pr_number=pr.number,
                pr_author_login=pr.author_login,
                model="greptile",
                cost_usd=0.0,
                status="completed",
            )
            session.add(run)
        run.cost_usd = 0.0
        run.triggered_by = (trig.get("user") or {}).get("login") if trig else None
        run.trigger_comment_id = trig["id"] if trig else None
        run.trigger_hint = extract_trigger_hint(trig["body"]) if trig else None
        run.base_sha = pr.base_sha
        run.head_sha = pr.head_sha
        run.confidence_score = latest_summary.confidence_score
        run.impact_level = latest_summary.impact_level
        run.summary_markdown = latest_summary.body
        run.mermaid_diagram = latest_summary.mermaid_diagram
        run.summary_comment_id = sc["id"]
        run.latency_ms = int((created_at - trig_at).total_seconds() * 1000) if trig_at else None
        run.started_at = trig_at or created_at
        run.completed_at = created_at
        session.flush()
        run_by_review_id[-1] = run
        runs_upserted += 1

    fallback_run = next(iter(run_by_review_id.values()))
    replies_by_root: dict[int, list[dict[str, Any]]] = {}
    root_comments: list[dict[str, Any]] = []
    for c in inline_comments:
        parent = c.get("in_reply_to_id")
        if parent:
            replies_by_root.setdefault(int(parent), []).append(c)
        elif is_greptile_login((c.get("user") or {}).get("login")):
            root_comments.append(c)

    findings_upserted = 0
    replies_upserted = 0
    pr_merged = pr.state.upper() == "MERGED"
    for c in root_comments:
        cid = int(c["id"])
        parsed = parse_greptile_inline_comment(c.get("body") or "")
        rev_id = int(c.get("pull_request_review_id") or -1)
        run = run_by_review_id.get(rev_id, fallback_run)
        start_line = c.get("start_line") or c.get("original_start_line") or c.get("line") or c.get("original_line")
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
        ]
        status, status_reason = derive_finding_status(
            reply_dispositions=human_dispositions,
            thread_resolved=thread_resolved,
            is_outdated=thread_outdated,
            upvotes=upvotes,
            downvotes=downvotes,
            pr_merged=pr_merged,
        )

        ext_id = f"gh-comment:{cid}"
        finding = session.scalar(
            select(BotFinding).where(
                BotFinding.source == "greptile", BotFinding.external_id == ext_id
            )
        )
        path = c.get("path") or ""
        if finding is None:
            finding = BotFinding(
                source="greptile",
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
                        author_is_bot=is_bot_login(r_login),
                        body=r_body,
                        disposition=classify_reply_disposition(r_body),
                        created_at_github=parse_gh_datetime(r.get("created_at")) or finding.created_at_github,
                    )
                )
                replies_upserted += 1
            else:
                existing_reply.body = r_body
                existing_reply.disposition = classify_reply_disposition(r_body)

    return runs_upserted, findings_upserted, replies_upserted


def backfill_greptile_history(
    session: Session,
    gh: GitHubClient,
    *,
    days: int = 180,
    only_repos: Iterable[str] | None = None,
    limit_per_repo: int | None = None,
    credit_usd: float = 1.0,
) -> GreptileImportStats:
    """Scan synced PRs in PostgreSQL and import Greptile reviews, findings, and replies."""
    stats = GreptileImportStats()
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
            runs, findings, replies = import_greptile_for_pr(
                session, gh, repo, pr, credit_usd=credit_usd
            )
            stats.runs_upserted += runs
            stats.findings_upserted += findings
            stats.replies_upserted += replies
            if runs:
                session.commit()
        logger.info(
            "Greptile import %s: scanned=%d runs=%d findings=%d replies=%d",
            repo.full_name,
            len(prs),
            stats.runs_upserted,
            stats.findings_upserted,
            stats.replies_upserted,
        )
    return stats
