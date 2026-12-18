"""Build a leakage-free stratified replay dataset (Buckets A–E) from imported Greptile runs."""
from __future__ import annotations

import json
import re
from collections import defaultdict
from dataclasses import dataclass
from datetime import timedelta
from pathlib import Path
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from roe_bisect.models import BotFinding, BotReviewRun, EvalCase, FindingReply, PullRequest, Repo

PR_REF_RE = re.compile(r"#(\d{2,6})")


@dataclass(frozen=True, slots=True)
class BucketTargets:
    confirmed_catches: int = 20  # Bucket A: addressed Greptile P0/P1 findings
    escaped_incidents: int = 15  # Bucket B: PRs referenced by later revert/hotfix PRs
    dismissed_noise: int = 10  # Bucket C: Greptile findings with author pushback
    clean_and_large: int = 10  # Bucket D: clean first-pass 5/5 merges + p90 large diffs
    rereview_rounds: int = 5  # Bucket E: round-2 snapshots with prior threads & human replies


def _serialize_finding(f: BotFinding, replies: list[FindingReply]) -> dict[str, Any]:
    return {
        "path": f.path,
        "start_line": f.start_line,
        "end_line": f.end_line,
        "severity": f.severity,
        "is_security": f.is_security,
        "title": f.title,
        "body": f.body,
        "status": f.status,
        "status_reason": f.status_reason,
        "is_resolved": f.thread_resolved,
        "replies": [
            {
                "author": r.author_login,
                "disposition": r.disposition,
                "body": r.body,
            }
            for r in replies
            if not r.author_is_bot
        ],
    }


def _upsert_case(session: Session, payload: dict[str, Any]) -> EvalCase:
    existing = session.scalar(
        select(EvalCase).where(
            EvalCase.dataset_name == payload["dataset_name"],
            EvalCase.repo_full_name == payload["repo_full_name"],
            EvalCase.pr_number == payload["pr_number"],
            EvalCase.head_sha == payload["head_sha"],
        )
    )
    if existing is None:
        case = EvalCase(**payload)
        session.add(case)
        session.flush()
        return case
    for k, v in payload.items():
        setattr(existing, k, v)
    session.flush()
    return existing


def harvest_eval_dataset(
    session: Session,
    *,
    dataset_name: str = "v1-60pr",
    repos: list[str] | None = None,
    targets: BucketTargets = BucketTargets(),
    include_p2: bool = False,
    export_json_path: Path | None = None,
) -> dict[str, int]:
    """Select stratified PR snapshots pinned strictly to Greptile's reviewed commit SHA."""
    repo_rows = session.scalars(select(Repo).where(Repo.is_archived.is_(False))).all()
    if repos:
        allow = {r.split("/")[-1].lower() for r in repos}
        repo_rows = [r for r in repo_rows if r.name.lower() in allow]
    repo_by_id = {r.id: r for r in repo_rows}
    if not repo_by_id:
        return {}

    prs = session.scalars(
        select(PullRequest)
        .where(
            PullRequest.repo_id.in_(repo_by_id.keys()),
            PullRequest.author_is_bot.is_(False),
            PullRequest.base_sha.is_not(None),
        )
        .order_by(PullRequest.updated_at_github.desc())
    ).all()
    pr_by_repo_num = {(p.repo_id, p.number): p for p in prs}

    runs = session.scalars(
        select(BotReviewRun)
        .where(
            BotReviewRun.source == "greptile",
            BotReviewRun.repo_id.in_(repo_by_id.keys()),
            BotReviewRun.head_sha.is_not(None),
        )
        .order_by(BotReviewRun.repo_id, BotReviewRun.pr_number, BotReviewRun.round_number)
    ).all()
    runs_by_pr: dict[tuple[int, int], list[BotReviewRun]] = defaultdict(list)
    for r in runs:
        runs_by_pr[(r.repo_id, r.pr_number)].append(r)

    findings = session.scalars(
        select(BotFinding).where(
            BotFinding.source == "greptile", BotFinding.repo_id.in_(repo_by_id.keys())
        )
    ).all()
    findings_by_run: dict[int, list[BotFinding]] = defaultdict(list)
    finding_ids = [f.id for f in findings]
    for f in findings:
        findings_by_run[f.run_id].append(f)

    replies_by_finding: dict[int, list[FindingReply]] = defaultdict(list)
    if finding_ids:
        for rep in session.scalars(
            select(FindingReply)
            .where(FindingReply.finding_id.in_(finding_ids))
            .order_by(FindingReply.created_at_github)
        ).all():
            replies_by_finding[rep.finding_id].append(rep)

    picked_keys: set[tuple[str, int, str]] = set()
    counts: dict[str, int] = defaultdict(int)
    exported: list[dict[str, Any]] = []

    def _add(
        bucket: str,
        repo: Repo,
        pr: PullRequest,
        run: BotReviewRun,
        ground_truth: list[dict[str, Any]],
        prior_threads: list[dict[str, Any]] | None = None,
    ) -> bool:
        assert pr.base_sha and run.head_sha
        key = (repo.full_name, pr.number, run.head_sha)
        if key in picked_keys:
            return False
        picked_keys.add(key)
        run_findings = [
            _serialize_finding(f, replies_by_finding[f.id]) for f in findings_by_run[run.id]
        ]
        payload = {
            "dataset_name": dataset_name,
            "bucket": bucket,
            "repo_full_name": repo.full_name,
            "pr_number": pr.number,
            "pr_title": pr.title,
            "pr_body": pr.body,
            "base_sha": run.base_sha or pr.base_sha,
            "head_sha": run.head_sha,
            "prev_reviewed_sha": run.prev_reviewed_sha if prior_threads is not None else None,
            "trigger_hint": run.trigger_hint,
            "prior_threads_json": prior_threads or [],
            "greptile_baseline_json": {
                "round_number": run.round_number,
                "total_rounds": len(runs_by_pr.get((repo.id, pr.number), [])) or 1,
                "model": run.model or "greptile-base",
                "cost_usd": float(run.cost_usd) if run.cost_usd is not None else 1.0,
                "confidence_score": run.confidence_score,
                "summary_markdown": run.summary_markdown,
                "latency_ms": run.latency_ms,
                "findings": run_findings,
            },
            "ground_truth_json": ground_truth,
            "reviewed_at": run.started_at,
        }
        _upsert_case(session, payload)
        counts[bucket] += 1
        exported.append({**payload, "reviewed_at": run.started_at.isoformat() if run.started_at else None})
        return True

    # Bucket B: PRs referenced as reverted/mitigated by a later revert/hotfix PR.
    reverted_targets: dict[tuple[int, int], PullRequest] = {}
    for pr in prs:
        if not pr.is_revert_or_hotfix or pr.state != "MERGED":
            continue
        blob = f"{pr.title}\n{(pr.body or '')[:2000]}"
        for m in PR_REF_RE.finditer(blob):
            ref_num = int(m.group(1))
            if ref_num != pr.number and (pr.repo_id, ref_num) in pr_by_repo_num:
                orig = pr_by_repo_num[(pr.repo_id, ref_num)]
                if orig.created_at_github < pr.created_at_github:
                    reverted_targets.setdefault((pr.repo_id, ref_num), pr)

    for (repo_id, orig_num), fix_pr in reverted_targets.items():
        if counts["B_escaped_incident"] >= targets.escaped_incidents:
            break
        orig_pr = pr_by_repo_num[(repo_id, orig_num)]
        pr_runs = runs_by_pr.get((repo_id, orig_num))
        if not pr_runs or not orig_pr.base_sha or not pr_runs[0].head_sha:
            continue
        gt = [
            {
                "kind": "escaped_incident",
                "severity": "P1",
                "followup_pr": fix_pr.number,
                "title": fix_pr.title,
                "description": (fix_pr.body or fix_pr.title)[:2000],
            }
        ]
        _add("B_escaped_incident", repo_by_id[repo_id], orig_pr, pr_runs[0], gt)

    # Bucket A: Round-1 PRs where Greptile caught P0/P1 findings later addressed.
    for pr in prs:
        if counts["A_confirmed_catch"] >= targets.confirmed_catches:
            break
        pr_runs = runs_by_pr.get((pr.repo_id, pr.number))
        if not pr_runs:
            continue
        r1 = pr_runs[0]
        allowed_sevs = ("P0", "P1", "P2") if include_p2 else ("P0", "P1")
        addressed_p01 = [
            f
            for f in findings_by_run[r1.id]
            if f.severity in allowed_sevs and f.status == "addressed"
        ]
        if addressed_p01:
            gt = [
                {
                    "kind": "confirmed_bug",
                    "severity": f.severity,
                    "path": f.path,
                    "start_line": f.start_line,
                    "title": f.title,
                    "description": f.body[:1500],
                }
                for f in addressed_p01
            ]
            _add("A_confirmed_catch", repo_by_id[pr.repo_id], pr, r1, gt)

    # Bucket C: Round-1 PRs with explicit developer pushback / false-positive dismissals.
    for pr in prs:
        if counts["C_dismissed_noise"] >= targets.dismissed_noise:
            break
        pr_runs = runs_by_pr.get((pr.repo_id, pr.number))
        if not pr_runs:
            continue
        r1 = pr_runs[0]
        dismissed = [f for f in findings_by_run[r1.id] if f.status == "dismissed"]
        if dismissed:
            gt = [
                {
                    "kind": "known_false_positive",
                    "severity": f.severity,
                    "path": f.path,
                    "start_line": f.start_line,
                    "title": f.title,
                    "description": f.body[:1000],
                    "author_replies": [
                        rep.body[:600]
                        for rep in replies_by_finding[f.id]
                        if not rep.author_is_bot
                    ],
                }
                for f in dismissed
            ]
            _add("C_dismissed_noise", repo_by_id[pr.repo_id], pr, r1, gt)

    # Bucket D: Clean first-pass 5/5 merges (60%) + large p90 diffs >1500 LOC (40%).
    large_quota = max(1, targets.clean_and_large * 2 // 5)
    clean_quota = targets.clean_and_large - large_quota
    large_added = 0
    clean_added = 0
    for pr in prs:
        if large_added >= large_quota and clean_added >= clean_quota:
            break
        if (pr.repo_id, pr.number) in reverted_targets or pr.state != "MERGED":
            continue
        pr_runs = runs_by_pr.get((pr.repo_id, pr.number))
        if not pr_runs:
            continue
        r1 = pr_runs[0]
        churn = pr.additions + pr.deletions
        if large_added < large_quota and churn >= 1500:
            if _add("D_clean_or_large", repo_by_id[pr.repo_id], pr, r1, [{"kind": "large_pr", "churn": churn}]):
                large_added += 1
        elif (
            clean_added < clean_quota
            and len(pr_runs) == 1
            and r1.confidence_score == 5
            and not findings_by_run[r1.id]
            and pr.merged_at is not None
            and (pr.merged_at - pr.created_at_github) >= timedelta(minutes=1)
        ):
            if _add("D_clean_or_large", repo_by_id[pr.repo_id], pr, r1, [{"kind": "clean_merge"}]):
                clean_added += 1

    # Bucket E: Round-2 incremental re-reviews with prior comments + human replies.
    for pr in prs:
        if counts["E_rereview"] >= targets.rereview_rounds:
            break
        pr_runs = runs_by_pr.get((pr.repo_id, pr.number))
        if not pr_runs or len(pr_runs) < 2:
            continue
        r1, r2 = pr_runs[0], pr_runs[1]
        if not r1.head_sha or not r2.head_sha or r1.head_sha == r2.head_sha:
            continue
        r1_findings = findings_by_run[r1.id]
        if not r1_findings:
            continue
        prior = []
        gt = []
        for f in r1_findings:
            reps = [r for r in replies_by_finding[f.id] if not r.author_is_bot]
            if not reps:
                continue
            prior.append(_serialize_finding(f, reps))
            gt.append(
                {
                    "kind": "prior_thread_expectation",
                    "title": f.title,
                    "path": f.path,
                    "expected_outcome": f.status,
                    "replies": [r.body[:500] for r in reps],
                }
            )
        if prior:
            _add("E_rereview", repo_by_id[pr.repo_id], pr, r2, gt, prior_threads=prior)

    session.commit()
    if export_json_path:
        export_json_path.parent.mkdir(parents=True, exist_ok=True)
        export_json_path.write_text(json.dumps(exported, indent=2), encoding="utf-8")
    return dict(counts)
