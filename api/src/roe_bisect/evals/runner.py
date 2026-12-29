"""Execute leakage-free backtest ablations over harvested EvalCase snapshots."""
from __future__ import annotations

import logging
import statistics
from concurrent.futures import FIRST_COMPLETED, Future, ThreadPoolExecutor, wait
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from roe_bisect.config import BackendKind, Settings, default_org_rules_for_repo
from roe_bisect.evals.judge import NeonEvalJudge
from roe_bisect.evals.report import (
    RoiAssumptions,
    RoiPricingMode,
    build_experiment_summary_report,
)
from roe_bisect.github_app import resolve_runtime_github_token
from roe_bisect.models import EvalCase, EvalRun, EvalVote, PullRequest, Repo
from roe_bisect.reviewer.context import LocalKbReader
from roe_bisect.reviewer.factory import create_reviewer
from roe_bisect.reviewer.schemas import (
    ABLATION_PRESETS,
    PriorThread,
    ReviewResult,
    StackedPullRequest,
)
from roe_bisect.reviewer.stacked import resolve_stacked_pull_requests
from roe_bisect.reviewer.worktree import MirrorManager

logger = logging.getLogger(__name__)


class BacktestBudgetGuard:
    """Concurrency-safe USD budget controller that halts before exceeding `max_budget_usd`.

    Tracks cumulative review + judge spend across resumed and newly completed cases.
    When `max_budget_usd` is configured and no prior cost samples exist yet, only a
    single calibration case is dispatched first so parallel workers cannot overshoot
    the configured budget on the opening wave.
    """

    def __init__(
        self,
        max_budget_usd: float | None,
        *,
        initial_spent_usd: float = 0.0,
        initial_samples: list[float] | None = None,
    ) -> None:
        if max_budget_usd is not None and max_budget_usd <= 0:
            raise ValueError("max_budget_usd must be positive.")
        self.max_budget_usd = float(max_budget_usd) if max_budget_usd is not None else None
        self.spent_usd = max(0.0, float(initial_spent_usd))
        self.samples: list[float] = [max(0.0, float(s)) for s in (initial_samples or [])]

    @property
    def estimated_case_cost_usd(self) -> float:
        if not self.samples:
            return 0.0
        return statistics.mean(self.samples)

    @property
    def remaining_usd(self) -> float | None:
        if self.max_budget_usd is None:
            return None
        return max(0.0, self.max_budget_usd - self.spent_usd)

    def record_spend(self, case_spend_usd: float) -> None:
        amt = max(0.0, float(case_spend_usd))
        self.spent_usd += amt
        self.samples.append(amt)

    def can_dispatch_next(self, *, in_flight: int = 0) -> tuple[bool, str | None]:
        if self.max_budget_usd is None:
            return True, None
        if self.spent_usd >= self.max_budget_usd:
            return False, "budget_limit_reached"
        if not self.samples:
            if in_flight == 0:
                return True, None
            return False, "awaiting_calibration_sample"
        est_unit = self.estimated_case_cost_usd
        if est_unit <= 0.0:
            return True, None
        projected = self.spent_usd + (in_flight + 1) * est_unit
        if projected > self.max_budget_usd + 1e-9:
            if in_flight > 0:
                return False, "awaiting_inflight_completion"
            return False, "projected_next_case_exceeds_budget"
        return True, None


@dataclass(slots=True)
class ExperimentReport:
    experiment_name: str
    ablation: str
    backend: str
    cases_run: int
    cases_failed: int
    avg_recall: float | None
    total_false_positive_hits: int
    avg_findings_per_pr: float
    avg_valid_anchor_rate: float
    avg_cache_hit_rate: float
    avg_cost_usd: float
    total_cost_usd: float
    p50_latency_s: float
    p90_latency_s: float
    judge_wins: int
    judge_ties: int
    judge_losses: int
    incumbent_vendor: str = "greptile"
    incumbent_vendor_label: str = "Greptile"
    max_budget_usd: float | None = None
    total_judge_cost_usd: float = 0.0
    total_spend_usd: float = 0.0
    budget_stopped: bool = False
    budget_stop_reason: str | None = None
    cases_skipped_for_budget: int = 0
    budget_remaining_usd: float | None = None
    summary_report: dict[str, Any] | None = None


def parse_case_id_spec(spec: str) -> list[int]:
    """Parse comma-separated eval case IDs and inclusive ranges like `'11-20,22-30'`."""
    ids: list[int] = []
    seen: set[int] = set()
    for part in spec.split(","):
        token = part.strip()
        if not token:
            continue
        if "-" in token:
            start_s, end_s = token.split("-", 1)
            start, end = int(start_s.strip()), int(end_s.strip())
            if start <= 0 or end < start:
                raise ValueError(f"Invalid case ID range: {token!r}")
            seq = range(start, end + 1)
        else:
            val = int(token)
            if val <= 0:
                raise ValueError(f"Invalid case ID: {token!r}")
            seq = (val,)
        for cid in seq:
            if cid not in seen:
                seen.add(cid)
                ids.append(cid)
    return ids


def run_eval_experiment(
    session: Session,
    settings: Settings,
    *,
    dataset_name: str,
    experiment_name: str,
    ablation_name: str = "A1",
    backend: BackendKind | None = None,
    buckets: list[str] | None = None,
    case_ids: list[int] | None = None,
    limit: int | None = None,
    concurrency: int = 3,
    resume: bool = True,
    include_stacked: bool = True,
    skip_judge: bool = False,
    local_repos_root: Path | None = None,
    kb_dir: Path | None = None,
    max_budget_usd: float | None = None,
    monthly_prs: int = 100,
    team_size: int = 10,
    reviews_per_pr: float | None = None,
    incumbent_pricing_model: RoiPricingMode = "auto",
    incumbent_cost_per_review_usd: float | None = None,
    incumbent_seat_usd_monthly: float | None = None,
    include_bisect_platform_fee: bool = True,
) -> ExperimentReport:
    if ablation_name not in ABLATION_PRESETS:
        raise ValueError(
            f"Unknown ablation {ablation_name!r}. Valid presets: {', '.join(ABLATION_PRESETS)}"
        )
    if max_budget_usd is not None and max_budget_usd <= 0:
        raise ValueError("max_budget_usd must be positive.")

    ablation = ABLATION_PRESETS[ablation_name]
    chosen_backend: BackendKind = backend or settings.backend
    reviewer = create_reviewer(settings, backend=chosen_backend)
    judge = None if skip_judge else NeonEvalJudge(settings, backend=chosen_backend)

    token = resolve_runtime_github_token(settings)
    mirrors = MirrorManager(settings.mirrors_dir, settings.worktrees_dir, github_token=token)
    kb_root = kb_dir or settings.kb_dir

    stmt = select(EvalCase).where(EvalCase.dataset_name == dataset_name).order_by(EvalCase.id)
    if buckets:
        stmt = stmt.where(EvalCase.bucket.in_(buckets))
    if case_ids:
        stmt = stmt.where(EvalCase.id.in_(case_ids))
    if limit:
        stmt = stmt.limit(limit)
    cases = session.scalars(stmt).all()

    already_done: set[int] = set()
    prior_spent_usd = 0.0
    prior_samples: list[float] = []
    if resume:
        prior_runs = session.scalars(
            select(EvalRun).where(EvalRun.experiment_name == experiment_name)
        ).all()
        already_done = {r.case_id for r in prior_runs}
        prior_samples = [
            float(r.cost_usd or 0.0) + float(r.judge_cost_usd or 0.0) for r in prior_runs
        ]
        prior_spent_usd = sum(prior_samples)
        if already_done:
            logger.info(
                "Resuming %s: skipping %d already-evaluated case(s) (prior spend=$%.4f).",
                experiment_name,
                len(already_done),
                prior_spent_usd,
            )

    budget_guard = BacktestBudgetGuard(
        max_budget_usd,
        initial_spent_usd=prior_spent_usd,
        initial_samples=prior_samples,
    )

    # Pre-resolve leakage-filtered stacked sibling PRs on the caller's session thread.
    prepared: list[tuple[EvalCase, Path | None, list[StackedPullRequest]]] = []
    for case in cases:
        if case.id in already_done:
            continue
        repo_short = case.repo_full_name.split("/")[-1]
        local_src = (local_repos_root / repo_short) if local_repos_root else None
        stacked: list[StackedPullRequest] = []
        if include_stacked:
            pr_row = session.scalar(
                select(PullRequest)
                .join(Repo, Repo.id == PullRequest.repo_id)
                .where(Repo.full_name == case.repo_full_name, PullRequest.number == case.pr_number)
            )
            if pr_row is not None:
                try:
                    stacked = resolve_stacked_pull_requests(
                        repo_full_name=case.repo_full_name,
                        pr_number=case.pr_number,
                        base_ref=pr_row.base_ref,
                        head_ref=pr_row.head_ref,
                        pr_title=case.pr_title,
                        pr_body=case.pr_body,
                        trigger_hint=case.trigger_hint,
                        session=session,
                        mirrors=mirrors,
                        local_source_repo=local_src,
                        as_of=case.reviewed_at,
                    )
                    if stacked:
                        logger.info(
                            "[%s] %s#%d resolved stacked PR(s): %s",
                            experiment_name,
                            case.repo_full_name,
                            case.pr_number,
                            ", ".join(f"#{sp.number}({sp.relation})" for sp in stacked),
                        )
                except Exception as exc:
                    logger.warning(
                        "Stacked PR resolution failed for %s#%d: %s",
                        case.repo_full_name,
                        case.pr_number,
                        exc,
                    )
        prepared.append((case, local_src, stacked))

    cases_planned = len(cases)

    def _eval_one(
        item: tuple[EvalCase, Path | None, list[StackedPullRequest]],
    ) -> tuple[EvalCase, list[StackedPullRequest], ReviewResult, dict[str, Any] | None, float, float | None, int | None]:
        case, local_src, stacked = item
        cutoff_date = case.reviewed_at.date() if case.reviewed_at else None
        kb_reader = (
            LocalKbReader(kb_root, case.repo_full_name, max_revert_date=cutoff_date)
            if kb_root.is_dir()
            else None
        )
        prior_threads = [
            PriorThread(
                path=t.get("path", ""),
                line=t.get("start_line") or t.get("line"),
                severity=t.get("severity", "P2"),
                title=t.get("title", ""),
                body=t.get("body", ""),
                is_resolved=bool(t.get("is_resolved", False)),
                replies=[
                    {"author": r.get("author", ""), "body": r.get("body", "")}
                    for r in t.get("replies") or []
                ],
            )
            for t in (case.prior_threads_json or [])
        ]
        with mirrors.checkout_worktree(
            case.repo_full_name,
            base_sha=case.base_sha,
            head_sha=case.head_sha,
            prev_reviewed_sha=case.prev_reviewed_sha,
            pr_number=case.pr_number,
            local_source_repo=local_src,
        ) as sandbox:
            result = reviewer.review(
                sandbox,
                repo_full_name=case.repo_full_name,
                pr_number=case.pr_number,
                pr_title=case.pr_title,
                pr_body=case.pr_body,
                trigger_hint=case.trigger_hint,
                prev_reviewed_sha=case.prev_reviewed_sha,
                prior_threads=prior_threads,
                stacked_prs=stacked,
                custom_rules=default_org_rules_for_repo(
                    case.repo_full_name, github_org=settings.github_org
                ),
                kb_reader=kb_reader,
                ablation=ablation,
            )

        cand_dicts = [f.model_dump() for f in result.findings]
        judge_json: dict[str, Any] | None = None
        judge_cost = 0.0
        recall_score: float | None = None
        case_fp: int | None = None
        if judge is not None:
            baseline_findings = (case.greptile_baseline_json or {}).get("findings") or []
            verdict, judge_cost = judge.score(
                bucket=case.bucket,
                pr_title=case.pr_title,
                ground_truth=case.ground_truth_json or [],
                candidate_findings=cand_dicts,
                baseline_findings=baseline_findings,
            )
            judge_json = verdict.model_dump()
            recall_score = verdict.recall_score
            case_fp = verdict.false_positive_hits
        else:
            judge_json = {}
        judge_json["_kb_docs_loaded"] = result.kb_docs_loaded
        judge_json["_dropped_findings"] = result.dropped_findings
        judge_json["_precheck_warnings"] = [w.model_dump() for w in result.precheck_warnings]
        judge_json["_effort_reason"] = result.effort_reason
        judge_json["_stacked_prs"] = [
            {"number": sp.number, "relation": sp.relation, "title": sp.title, "head_sha": sp.head_sha}
            for sp in stacked
        ]
        if max_budget_usd is not None:
            judge_json["_max_budget_usd"] = float(max_budget_usd)
        return case, stacked, result, judge_json, judge_cost, recall_score, case_fp

    def _persist(
        outcome: tuple[EvalCase, list[StackedPullRequest], ReviewResult, dict[str, Any] | None, float, float | None, int | None],
    ) -> None:
        case, stacked, result, judge_json, judge_cost, recall_score, case_fp = outcome
        cand_dicts = [f.model_dump() for f in result.findings]
        row = EvalRun(
            experiment_name=experiment_name,
            ablation=ablation.name,
            case_id=case.id,
            model=result.model,
            thinking_level=result.thinking_level,
            confidence_score=result.confidence_score,
            findings_json=cand_dicts,
            summary_markdown="\n".join(f"- {b}" for b in result.summary_bullets),
            valid_anchor_rate=result.valid_anchor_rate,
            prompt_tokens=result.prompt_tokens,
            cached_tokens=result.cached_tokens,
            output_tokens=result.output_tokens,
            thinking_tokens=result.thinking_tokens,
            cost_usd=result.cost_usd,
            latency_ms=result.latency_ms,
            judge_model=settings.judge_model if judge else None,
            judge_result_json=judge_json,
            judge_cost_usd=judge_cost,
            recall_score=recall_score,
            false_positive_hits=case_fp,
        )
        session.add(row)
        session.commit()
        verdict_str = (judge_json or {}).get("candidate_vs_baseline", "n/a")
        extra_real = (judge_json or {}).get("extra_likely_real_bugs", 0)
        logger.info(
            "[%s] %s#%d (%s): score=%d/5 effort=%s findings=%d dropped=%d prechecks=%d kb=%d stack=%d recall=%s extra_real=%s verdict=%s cost=$%.3f cache=%.0f%% %.1fs",
            experiment_name,
            case.repo_full_name,
            case.pr_number,
            case.bucket,
            result.confidence_score,
            result.thinking_level,
            len(cand_dicts),
            len(result.dropped_findings),
            len(result.precheck_warnings),
            len(result.kb_docs_loaded),
            len(stacked),
            f"{recall_score:.2f}" if recall_score is not None else "n/a",
            extra_real,
            verdict_str,
            result.cost_usd,
            result.cache_hit_rate * 100,
            result.latency_ms / 1000.0,
        )

    cases_failed = 0
    budget_stopped = False
    budget_stop_reason: str | None = None
    cases_skipped_for_budget = 0
    total_prepared = len(prepared)
    workers = max(1, min(concurrency, total_prepared or 1))
    queue_idx = 0

    if workers == 1:
        while queue_idx < total_prepared:
            can_go, reason = budget_guard.can_dispatch_next(in_flight=0)
            if not can_go:
                budget_stopped = True
                budget_stop_reason = reason
                cases_skipped_for_budget = total_prepared - queue_idx
                logger.info(
                    "[%s] Stopping cleanly before exceeding $%.2f budget (spent=$%.4f, reason=%s, skipped=%d case(s)).",
                    experiment_name,
                    max_budget_usd or 0.0,
                    budget_guard.spent_usd,
                    reason,
                    cases_skipped_for_budget,
                )
                break
            item = prepared[queue_idx]
            queue_idx += 1
            try:
                outcome = _eval_one(item)
                _persist(outcome)
                budget_guard.record_spend(outcome[2].cost_usd + outcome[4])
            except Exception as exc:
                cases_failed += 1
                logger.warning("Eval case %s#%d failed: %s", item[0].repo_full_name, item[0].pr_number, exc)
    else:
        with ThreadPoolExecutor(max_workers=workers) as pool:
            in_flight: dict[
                Future[
                    tuple[
                        EvalCase,
                        list[StackedPullRequest],
                        ReviewResult,
                        dict[str, Any] | None,
                        float,
                        float | None,
                        int | None,
                    ]
                ],
                tuple[EvalCase, Path | None, list[StackedPullRequest]],
            ] = {}
            while (not budget_stopped and queue_idx < total_prepared) or in_flight:
                while not budget_stopped and queue_idx < total_prepared and len(in_flight) < workers:
                    can_go, reason = budget_guard.can_dispatch_next(in_flight=len(in_flight))
                    if not can_go:
                        if reason in ("budget_limit_reached", "projected_next_case_exceeds_budget"):
                            budget_stopped = True
                            budget_stop_reason = reason
                        break
                    item = prepared[queue_idx]
                    queue_idx += 1
                    fut = pool.submit(_eval_one, item)
                    in_flight[fut] = item

                if not in_flight:
                    if budget_stopped:
                        cases_skipped_for_budget = total_prepared - queue_idx
                    break

                done, _ = wait(in_flight.keys(), return_when=FIRST_COMPLETED)
                for fut in done:
                    item = in_flight.pop(fut)
                    try:
                        outcome = fut.result()
                    except Exception as exc:
                        cases_failed += 1
                        logger.warning(
                            "Eval case %s#%d failed: %s",
                            item[0].repo_full_name,
                            item[0].pr_number,
                            exc,
                        )
                        continue
                    _persist(outcome)
                    budget_guard.record_spend(outcome[2].cost_usd + outcome[4])

                if budget_stopped and not in_flight:
                    cases_skipped_for_budget = total_prepared - queue_idx
                    break

            if budget_stopped:
                logger.info(
                    "[%s] Stopping cleanly before exceeding $%.2f budget (spent=$%.4f, reason=%s, skipped=%d case(s)).",
                    experiment_name,
                    max_budget_usd or 0.0,
                    budget_guard.spent_usd,
                    budget_stop_reason,
                    cases_skipped_for_budget,
                )

    # Aggregate across all saved runs for this experiment (including resumed ones).
    saved_pairs = list(
        session.execute(
            select(EvalRun, EvalCase)
            .join(EvalCase, EvalCase.id == EvalRun.case_id)
            .where(EvalRun.experiment_name == experiment_name)
            .order_by(EvalRun.id)
        ).all()
    )
    saved_runs = [r for r, _ in saved_pairs]

    # Persist authoritative final budget metadata onto the newest EvalRun row for dashboard/API visibility.
    if saved_runs and (max_budget_usd is not None or budget_stopped):
        newest = saved_runs[-1]
        merged_judge = dict(newest.judge_result_json or {})
        merged_judge["_max_budget_usd"] = float(max_budget_usd) if max_budget_usd is not None else None
        merged_judge["_budget_stopped"] = budget_stopped
        merged_judge["_budget_stop_reason"] = budget_stop_reason
        merged_judge["_cases_skipped_for_budget"] = cases_skipped_for_budget
        merged_judge["_cases_planned"] = cases_planned
        newest.judge_result_json = merged_judge
        session.commit()

    saved_votes = (
        list(
            session.scalars(
                select(EvalVote)
                .join(EvalRun, EvalRun.id == EvalVote.eval_run_id)
                .where(EvalRun.experiment_name == experiment_name)
            ).all()
        )
        if saved_runs
        else []
    )
    budget_meta = {
        "max_budget_usd": max_budget_usd,
        "budget_stopped": budget_stopped,
        "budget_stop_reason": budget_stop_reason,
        "cases_skipped_for_budget": cases_skipped_for_budget,
        "cases_planned": cases_planned,
    }
    summary = build_experiment_summary_report(
        experiment_name=experiment_name,
        runs_with_cases=[(r, c) for r, c in saved_pairs],
        votes=saved_votes,
        assumptions=RoiAssumptions(
            monthly_prs=monthly_prs,
            team_size=team_size,
            reviews_per_pr=reviews_per_pr,
            pricing_model=incumbent_pricing_model,
            incumbent_cost_per_review_usd=incumbent_cost_per_review_usd,
            incumbent_seat_usd_monthly=incumbent_seat_usd_monthly,
            include_bisect_platform_fee=include_bisect_platform_fee,
        ),
        backend=chosen_backend,
        cases_failed=cases_failed,
        cases_planned=cases_planned,
        budget_meta=budget_meta,
        default_greptile_cost=float(settings.greptile_credit_usd),
    )

    recalls = [r.recall_score for r in saved_runs if r.recall_score is not None]
    fp_hits = sum(r.false_positive_hits or 0 for r in saved_runs)
    finding_counts = [len(r.findings_json or []) for r in saved_runs]
    anchor_rates = [r.valid_anchor_rate for r in saved_runs]
    cache_rates = [
        (r.cached_tokens / r.prompt_tokens) if r.prompt_tokens > 0 else 0.0 for r in saved_runs
    ]
    costs = [r.cost_usd for r in saved_runs]
    judge_costs = [r.judge_cost_usd for r in saved_runs]
    latencies_s = [r.latency_ms / 1000.0 for r in saved_runs]
    wins = sum(
        1 for r in saved_runs if (r.judge_result_json or {}).get("candidate_vs_baseline") == "candidate"
    )
    ties = sum(
        1 for r in saved_runs if (r.judge_result_json or {}).get("candidate_vs_baseline") == "tie"
    )
    losses = sum(
        1 for r in saved_runs if (r.judge_result_json or {}).get("candidate_vs_baseline") == "baseline"
    )
    n = len(saved_runs)
    sorted_lat = sorted(latencies_s)
    p90 = sorted_lat[min(n - 1, int(n * 0.9))] if sorted_lat else 0.0
    total_review_cost = round(sum(costs), 4)
    total_judge_cost = round(sum(judge_costs), 4)
    total_spend = round(total_review_cost + total_judge_cost, 4)
    return ExperimentReport(
        experiment_name=experiment_name,
        ablation=ablation.name,
        backend=chosen_backend,
        cases_run=n,
        cases_failed=cases_failed,
        avg_recall=round(statistics.mean(recalls), 4) if recalls else None,
        total_false_positive_hits=fp_hits,
        avg_findings_per_pr=round(statistics.mean(finding_counts), 2) if n else 0.0,
        avg_valid_anchor_rate=round(statistics.mean(anchor_rates), 4) if n else 1.0,
        avg_cache_hit_rate=round(statistics.mean(cache_rates), 4) if n else 0.0,
        avg_cost_usd=round(statistics.mean(costs), 4) if n else 0.0,
        total_cost_usd=total_review_cost,
        p50_latency_s=round(statistics.median(sorted_lat), 2) if n else 0.0,
        p90_latency_s=round(p90, 2),
        judge_wins=wins,
        judge_ties=ties,
        judge_losses=losses,
        incumbent_vendor=summary.incumbent_vendor,
        incumbent_vendor_label=summary.incumbent_vendor_label,
        max_budget_usd=max_budget_usd,
        total_judge_cost_usd=total_judge_cost,
        total_spend_usd=total_spend,
        budget_stopped=budget_stopped,
        budget_stop_reason=budget_stop_reason,
        cases_skipped_for_budget=cases_skipped_for_budget,
        budget_remaining_usd=round(max(0.0, max_budget_usd - total_spend), 4)
        if max_budget_usd is not None
        else None,
        summary_report=summary.to_dict(),
    )
