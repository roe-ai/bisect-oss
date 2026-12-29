"""End-of-run backtest comparison summary and ROI dollar savings report."""
from __future__ import annotations

import statistics
from collections import Counter, defaultdict
from dataclasses import asdict, dataclass
from typing import Any, Literal

from roe_bisect.backfill.vendors import VENDOR_SPECS
from roe_bisect.models import EvalCase, EvalRun, EvalVote

# Bisect Cloud list pricing (matching landing/src/data/pricing.ts).
BISECT_CLOUD_PER_PR_USD = 0.10
BISECT_CLOUD_MIN_MONTHLY_USD = 20.0
DEFAULT_REVIEWS_PER_PR = 2.2
DEFAULT_SEAT_FALLBACK_USD = 30.0

RoiPricingMode = Literal["auto", "per_review", "per_seat", "custom"]


@dataclass(frozen=True, slots=True)
class RoiAssumptions:
    """User-configurable inputs for projecting Bisect vs. incumbent monthly/annual ROI."""

    monthly_prs: int = 100
    team_size: int = 10
    reviews_per_pr: float | None = None
    pricing_model: RoiPricingMode = "auto"
    incumbent_cost_per_review_usd: float | None = None
    incumbent_seat_usd_monthly: float | None = None
    include_bisect_platform_fee: bool = True
    bisect_per_pr_fee_usd: float = BISECT_CLOUD_PER_PR_USD
    bisect_min_monthly_fee_usd: float = BISECT_CLOUD_MIN_MONTHLY_USD


@dataclass(slots=True)
class BacktestSummaryReport:
    """Structured end-of-run quality, latency, budget, and ROI comparison report."""

    experiment_name: str
    dataset_name: str | None
    ablation: str
    backend: str
    model: str
    incumbent_vendor: str
    incumbent_vendor_label: str
    vendors_breakdown: dict[str, int]
    execution: dict[str, Any]
    quality: dict[str, Any]
    latency: dict[str, Any]
    roi: dict[str, Any]
    by_bucket: list[dict[str, Any]]

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def resolve_baseline_vendor(
    baseline_json: dict[str, Any] | None,
    *,
    default_greptile_cost: float = 1.0,
) -> tuple[str, str, float]:
    """Return `(vendor_id, vendor_label, effective_cost_per_review_usd)` for an EvalCase baseline."""
    base = baseline_json or {}
    vendor_raw = str(base.get("vendor") or "").strip().lower()
    if not vendor_raw:
        model_raw = str(base.get("model") or "").strip().lower()
        if model_raw in VENDOR_SPECS:
            vendor_raw = model_raw
        else:
            vendor_raw = "greptile"
    spec = VENDOR_SPECS.get(vendor_raw, VENDOR_SPECS["custom"])
    label = str(base.get("vendor_label") or "").strip()
    if not label:
        if vendor_raw == "custom":
            bot_login = str(base.get("bot_login") or base.get("model") or "").strip()
            label = bot_login or spec.display_name
        else:
            label = spec.display_name

    cost_raw = base.get("cost_usd")
    cost_val: float | None = None
    if cost_raw is not None:
        try:
            parsed = float(cost_raw)
            if parsed > 0.0:
                cost_val = parsed
        except (TypeError, ValueError):
            cost_val = None
    if cost_val is None:
        cost_val = (
            float(default_greptile_cost)
            if vendor_raw == "greptile"
            else float(spec.default_cost_per_review_usd)
        )
    return vendor_raw, label, cost_val


def _count_severities(findings: list[dict[str, Any]]) -> tuple[dict[str, int], int]:
    counts = {"P0": 0, "P1": 0, "P2": 0}
    security = 0
    for f in findings:
        if not isinstance(f, dict):
            continue
        sev = str(f.get("severity") or "P2").upper()
        if sev not in counts:
            sev = "P2"
        counts[sev] += 1
        if bool(f.get("is_security")):
            security += 1
    return counts, security


def _percentile(sorted_vals: list[float], pct: float) -> float:
    if not sorted_vals:
        return 0.0
    idx = min(len(sorted_vals) - 1, max(0, int(len(sorted_vals) * pct)))
    return sorted_vals[idx]


def build_experiment_summary_report(
    *,
    experiment_name: str,
    runs_with_cases: list[tuple[EvalRun, EvalCase]],
    votes: list[EvalVote] | None = None,
    assumptions: RoiAssumptions | None = None,
    backend: str = "gemini-api",
    cases_failed: int = 0,
    cases_planned: int | None = None,
    budget_meta: dict[str, Any] | None = None,
    default_greptile_cost: float = 1.0,
) -> BacktestSummaryReport:
    """Compute a complete Bisect vs. Incumbent quality, latency, budget, and ROI report."""
    roi_cfg = assumptions or RoiAssumptions()
    votes_list = votes or []

    n = len(runs_with_cases)
    dataset_name = runs_with_cases[0][1].dataset_name if n else None
    ablation = runs_with_cases[0][0].ablation if n else "A1"
    model = runs_with_cases[0][0].model if n else "unknown"

    vendor_counts: Counter[str] = Counter()
    vendor_labels: dict[str, str] = {}
    incumbent_costs: list[float] = []
    incumbent_rounds: list[float] = []
    incumbent_latencies_s: list[float] = []
    incumbent_scores: list[float] = []

    bisect_costs: list[float] = []
    judge_costs: list[float] = []
    bisect_latencies_s: list[float] = []
    bisect_scores: list[float] = []
    anchor_rates: list[float] = []
    cache_rates_pct: list[float] = []
    recalls: list[float] = []

    bisect_sev = {"P0": 0, "P1": 0, "P2": 0}
    bisect_security = 0
    bisect_total_findings = 0

    incumbent_sev = {"P0": 0, "P1": 0, "P2": 0}
    incumbent_security = 0
    incumbent_total_findings = 0
    incumbent_addressed = 0
    incumbent_dismissed = 0

    fp_hits = 0
    extra_real_bugs = 0
    extra_noise = 0
    matched_gt_bugs = 0
    total_gt_bugs = 0
    judge_wins = 0
    judge_ties = 0
    judge_losses = 0

    by_bucket_acc: dict[str, dict[str, Any]] = defaultdict(
        lambda: {
            "cases": 0,
            "recalls": [],
            "judge_wins": 0,
            "judge_ties": 0,
            "judge_losses": 0,
            "bisect_findings": 0,
            "incumbent_findings": 0,
            "bisect_cost_sum": 0.0,
            "incumbent_cost_sum": 0.0,
        }
    )

    latest_meta: dict[str, Any] = dict(budget_meta or {})
    if not latest_meta and runs_with_cases:
        # Pick the newest EvalRun by id for persisted budget metadata.
        newest_run = max((r for r, _ in runs_with_cases), key=lambda r: r.id or 0)
        jr = newest_run.judge_result_json if isinstance(newest_run.judge_result_json, dict) else {}
        if "_max_budget_usd" in jr or "_budget_stopped" in jr:
            latest_meta = {
                "max_budget_usd": jr.get("_max_budget_usd"),
                "budget_stopped": bool(jr.get("_budget_stopped", False)),
                "budget_stop_reason": jr.get("_budget_stop_reason"),
                "cases_skipped_for_budget": int(jr.get("_cases_skipped_for_budget") or 0),
                "cases_planned": jr.get("_cases_planned"),
            }

    for run, case in runs_with_cases:
        base = case.greptile_baseline_json if isinstance(case.greptile_baseline_json, dict) else {}
        v_id, v_label, v_cost = resolve_baseline_vendor(
            base, default_greptile_cost=default_greptile_cost
        )
        vendor_counts[v_id] += 1
        vendor_labels[v_id] = v_label
        incumbent_costs.append(v_cost)

        rounds_raw = base.get("total_rounds")
        if rounds_raw is not None:
            try:
                rv = float(rounds_raw)
                if rv > 0:
                    incumbent_rounds.append(rv)
            except (TypeError, ValueError):
                pass

        if base.get("latency_ms") is not None:
            try:
                incumbent_latencies_s.append(float(base["latency_ms"]) / 1000.0)
            except (TypeError, ValueError):
                pass

        if base.get("confidence_score") is not None:
            try:
                incumbent_scores.append(float(base["confidence_score"]))
            except (TypeError, ValueError):
                pass

        inc_findings = base.get("findings") if isinstance(base.get("findings"), list) else []
        incumbent_total_findings += len(inc_findings)
        i_sev, i_sec = _count_severities(inc_findings)
        for k in ("P0", "P1", "P2"):
            incumbent_sev[k] += i_sev[k]
        incumbent_security += i_sec
        for f in inc_findings:
            if not isinstance(f, dict):
                continue
            st = str(f.get("status") or "").lower()
            if st == "addressed":
                incumbent_addressed += 1
            elif st == "dismissed":
                incumbent_dismissed += 1

        b_findings = run.findings_json if isinstance(run.findings_json, list) else []
        bisect_total_findings += len(b_findings)
        b_sev, b_sec = _count_severities(b_findings)
        for k in ("P0", "P1", "P2"):
            bisect_sev[k] += b_sev[k]
        bisect_security += b_sec

        bisect_costs.append(float(run.cost_usd or 0.0))
        judge_costs.append(float(run.judge_cost_usd or 0.0))
        bisect_latencies_s.append(float(run.latency_ms or 0) / 1000.0)
        if run.confidence_score is not None:
            bisect_scores.append(float(run.confidence_score))
        anchor_rates.append(float(run.valid_anchor_rate if run.valid_anchor_rate is not None else 1.0))
        if (run.prompt_tokens or 0) > 0:
            cache_rates_pct.append((float(run.cached_tokens or 0) / float(run.prompt_tokens)) * 100.0)

        if run.recall_score is not None:
            recalls.append(float(run.recall_score))
        fp_hits += int(run.false_positive_hits or 0)

        jr = run.judge_result_json if isinstance(run.judge_result_json, dict) else {}
        extra_real_bugs += int(jr.get("extra_likely_real_bugs") or 0)
        extra_noise += int(jr.get("extra_likely_noise") or 0)
        verdict = jr.get("candidate_vs_baseline")
        if verdict == "candidate":
            judge_wins += 1
        elif verdict == "tie":
            judge_ties += 1
        elif verdict == "baseline":
            judge_losses += 1

        matches = jr.get("matches")
        if isinstance(matches, list):
            for m in matches:
                if not isinstance(m, dict):
                    continue
                if m.get("kind") in ("confirmed_bug", "escaped_incident"):
                    total_gt_bugs += 1
                    if m.get("matched"):
                        matched_gt_bugs += 1

        bkt = by_bucket_acc[case.bucket]
        bkt["cases"] += 1
        if run.recall_score is not None:
            bkt["recalls"].append(float(run.recall_score))
        if verdict == "candidate":
            bkt["judge_wins"] += 1
        elif verdict == "tie":
            bkt["judge_ties"] += 1
        elif verdict == "baseline":
            bkt["judge_losses"] += 1
        bkt["bisect_findings"] += len(b_findings)
        bkt["incumbent_findings"] += len(inc_findings)
        bkt["bisect_cost_sum"] += float(run.cost_usd or 0.0)
        bkt["incumbent_cost_sum"] += v_cost

    # Primary vendor resolution.
    if not vendor_counts:
        incumbent_vendor = "greptile"
        incumbent_vendor_label = "Greptile"
    elif len(vendor_counts) == 1:
        incumbent_vendor = next(iter(vendor_counts.keys()))
        incumbent_vendor_label = vendor_labels[incumbent_vendor]
    else:
        incumbent_vendor = "mixed"
        ordered_v = [v for v, _ in vendor_counts.most_common()]
        incumbent_vendor_label = " + ".join(vendor_labels[v] for v in ordered_v)

    # Execution & budget metrics.
    total_review_cost = round(sum(bisect_costs), 6)
    total_judge_cost = round(sum(judge_costs), 6)
    total_spend = round(total_review_cost + total_judge_cost, 6)
    max_budget = (
        float(latest_meta["max_budget_usd"])
        if latest_meta.get("max_budget_usd") is not None
        else None
    )
    budget_stopped = bool(latest_meta.get("budget_stopped", False))
    budget_stop_reason = latest_meta.get("budget_stop_reason")
    cases_skipped_budget = int(latest_meta.get("cases_skipped_for_budget") or 0)
    resolved_planned = (
        int(cases_planned)
        if cases_planned is not None
        else int(latest_meta.get("cases_planned") or (n + cases_failed + cases_skipped_budget))
    )
    budget_remaining = (
        round(max(0.0, max_budget - total_spend), 4) if max_budget is not None else None
    )
    budget_util_pct = (
        round(min(100.0, (total_spend / max_budget) * 100.0), 1)
        if max_budget is not None and max_budget > 0
        else None
    )

    # Quality metrics & blind votes.
    judged_total = judge_wins + judge_ties + judge_losses
    positive_signal = matched_gt_bugs + extra_real_bugs
    negative_signal = fp_hits + extra_noise
    estimated_precision_pct = (
        round((positive_signal / (positive_signal + negative_signal)) * 100.0, 1)
        if (positive_signal + negative_signal) > 0
        else None
    )
    inc_resolved_total = incumbent_addressed + incumbent_dismissed
    inc_addressed_pct = (
        round((incumbent_addressed / inc_resolved_total) * 100.0, 1)
        if inc_resolved_total > 0
        else None
    )

    blind_bisect = sum(1 for v in votes_list if v.winner == "bisect")
    blind_tie = sum(1 for v in votes_list if v.winner == "tie")
    blind_incumbent = sum(1 for v in votes_list if v.winner not in ("bisect", "tie"))

    quality = {
        "bisect": {
            "total_findings": bisect_total_findings,
            "avg_findings_per_pr": round(bisect_total_findings / n, 2) if n else 0.0,
            "severity_counts": bisect_sev,
            "security_findings": bisect_security,
            "avg_confidence_score": round(statistics.mean(bisect_scores), 2) if bisect_scores else None,
            "avg_recall": round(statistics.mean(recalls), 4) if recalls else None,
            "matched_ground_truth_bugs": matched_gt_bugs,
            "total_ground_truth_bugs": total_gt_bugs,
            "false_positive_hits": fp_hits,
            "extra_likely_real_bugs": extra_real_bugs,
            "extra_likely_noise": extra_noise,
            "estimated_precision_pct": estimated_precision_pct,
            "avg_valid_anchor_rate": round(statistics.mean(anchor_rates), 4) if anchor_rates else 1.0,
            "avg_cache_hit_pct": round(statistics.mean(cache_rates_pct), 1) if cache_rates_pct else None,
        },
        "incumbent": {
            "vendor": incumbent_vendor,
            "vendor_label": incumbent_vendor_label,
            "total_findings": incumbent_total_findings,
            "avg_findings_per_pr": round(incumbent_total_findings / n, 2) if n else 0.0,
            "severity_counts": incumbent_sev,
            "security_findings": incumbent_security,
            "avg_confidence_score": round(statistics.mean(incumbent_scores), 2)
            if incumbent_scores
            else None,
            "addressed_findings": incumbent_addressed,
            "dismissed_findings": incumbent_dismissed,
            "historical_addressed_rate_pct": inc_addressed_pct,
        },
        "head_to_head": {
            "judged_cases": judged_total,
            "judge_wins": judge_wins,
            "judge_ties": judge_ties,
            "judge_losses": judge_losses,
            "judge_win_rate_pct": round((judge_wins / judged_total) * 100.0, 1)
            if judged_total
            else None,
            "judge_non_loss_rate_pct": round(((judge_wins + judge_ties) / judged_total) * 100.0, 1)
            if judged_total
            else None,
            "blind_votes_total": len(votes_list),
            "blind_votes_bisect": blind_bisect,
            "blind_votes_incumbent": blind_incumbent,
            "blind_votes_tie": blind_tie,
        },
    }

    # Latency comparison.
    sorted_b_lat = sorted(bisect_latencies_s)
    sorted_i_lat = sorted(incumbent_latencies_s)
    b_avg_lat = round(statistics.mean(sorted_b_lat), 2) if sorted_b_lat else 0.0
    i_avg_lat = round(statistics.mean(sorted_i_lat), 2) if sorted_i_lat else None
    delta_lat = round(b_avg_lat - i_avg_lat, 2) if i_avg_lat is not None else None
    speedup = (
        round(i_avg_lat / b_avg_lat, 2)
        if (i_avg_lat is not None and i_avg_lat > 0 and b_avg_lat > 0)
        else None
    )
    latency = {
        "bisect_avg_s": b_avg_lat,
        "bisect_p50_s": round(statistics.median(sorted_b_lat), 2) if sorted_b_lat else 0.0,
        "bisect_p90_s": round(_percentile(sorted_b_lat, 0.9), 2) if sorted_b_lat else 0.0,
        "incumbent_avg_s": i_avg_lat,
        "incumbent_p50_s": round(statistics.median(sorted_i_lat), 2) if sorted_i_lat else None,
        "incumbent_p90_s": round(_percentile(sorted_i_lat, 0.9), 2) if sorted_i_lat else None,
        "delta_avg_s": delta_lat,
        "speedup_factor": speedup,
    }

    # ROI dollar savings computation.
    primary_spec = VENDOR_SPECS.get(incumbent_vendor, VENDOR_SPECS["custom"])
    monthly_prs = max(1, int(roi_cfg.monthly_prs))
    team_size = max(1, int(roi_cfg.team_size))
    observed_rounds = round(statistics.mean(incumbent_rounds), 2) if incumbent_rounds else None
    if roi_cfg.reviews_per_pr is not None and roi_cfg.reviews_per_pr > 0:
        reviews_per_pr = round(float(roi_cfg.reviews_per_pr), 2)
    elif observed_rounds is not None and observed_rounds > 0:
        reviews_per_pr = observed_rounds
    else:
        reviews_per_pr = DEFAULT_REVIEWS_PER_PR

    monthly_reviews = monthly_prs * reviews_per_pr
    avg_case_incumbent_cost = (
        statistics.mean(incumbent_costs)
        if incumbent_costs
        else primary_spec.default_cost_per_review_usd
    )

    if roi_cfg.pricing_model != "auto":
        effective_pricing_model = roi_cfg.pricing_model
    elif (
        roi_cfg.incumbent_seat_usd_monthly is not None
        and roi_cfg.incumbent_cost_per_review_usd is None
    ):
        effective_pricing_model = "per_seat"
    elif roi_cfg.incumbent_cost_per_review_usd is not None:
        effective_pricing_model = "custom"
    elif (
        primary_spec.pricing_model == "per_seat"
        and primary_spec.default_seat_usd_monthly is not None
    ):
        effective_pricing_model = "per_seat"
    else:
        effective_pricing_model = "per_review"

    resolved_seat_usd = (
        float(roi_cfg.incumbent_seat_usd_monthly)
        if roi_cfg.incumbent_seat_usd_monthly is not None
        else (
            float(primary_spec.default_seat_usd_monthly)
            if primary_spec.default_seat_usd_monthly is not None
            else (DEFAULT_SEAT_FALLBACK_USD if effective_pricing_model == "per_seat" else None)
        )
    )
    resolved_per_review_input = (
        float(roi_cfg.incumbent_cost_per_review_usd)
        if roi_cfg.incumbent_cost_per_review_usd is not None
        else float(avg_case_incumbent_cost)
    )

    if effective_pricing_model == "per_seat" and resolved_seat_usd is not None:
        incumbent_monthly_usd = team_size * resolved_seat_usd
        incumbent_cost_per_pr_usd = incumbent_monthly_usd / monthly_prs
        incumbent_cost_per_review_effective = incumbent_monthly_usd / monthly_reviews
    else:
        incumbent_cost_per_review_effective = resolved_per_review_input
        incumbent_cost_per_pr_usd = incumbent_cost_per_review_effective * reviews_per_pr
        incumbent_monthly_usd = monthly_reviews * incumbent_cost_per_review_effective

    bisect_avg_cost_per_review = statistics.mean(bisect_costs) if bisect_costs else 0.0
    bisect_ai_cost_per_pr = bisect_avg_cost_per_review * reviews_per_pr
    bisect_monthly_ai_usd = bisect_avg_cost_per_review * monthly_reviews
    bisect_platform_fee_monthly = (
        max(
            float(roi_cfg.bisect_min_monthly_fee_usd),
            monthly_prs * float(roi_cfg.bisect_per_pr_fee_usd),
        )
        if roi_cfg.include_bisect_platform_fee
        else 0.0
    )
    bisect_monthly_total_usd = bisect_monthly_ai_usd + bisect_platform_fee_monthly
    bisect_cost_per_pr_usd = bisect_monthly_total_usd / monthly_prs

    savings_per_review_usd = incumbent_cost_per_review_effective - bisect_avg_cost_per_review
    savings_per_pr_usd = incumbent_cost_per_pr_usd - bisect_cost_per_pr_usd
    monthly_savings_usd = incumbent_monthly_usd - bisect_monthly_total_usd
    annual_savings_usd = monthly_savings_usd * 12.0
    savings_pct = (
        round((monthly_savings_usd / incumbent_monthly_usd) * 100.0, 1)
        if incumbent_monthly_usd > 0
        else None
    )
    self_hosted_monthly_savings = incumbent_monthly_usd - bisect_monthly_ai_usd
    self_hosted_annual_savings = self_hosted_monthly_savings * 12.0

    roi = {
        "assumptions": {
            "monthly_prs": monthly_prs,
            "team_size": team_size,
            "reviews_per_pr": reviews_per_pr,
            "observed_reviews_per_pr": observed_rounds,
            "pricing_model": effective_pricing_model,
            "incumbent_cost_per_review_usd": round(incumbent_cost_per_review_effective, 4),
            "incumbent_seat_usd_monthly": round(resolved_seat_usd, 2)
            if resolved_seat_usd is not None
            else None,
            "include_bisect_platform_fee": roi_cfg.include_bisect_platform_fee,
            "bisect_platform_fee_monthly_usd": round(bisect_platform_fee_monthly, 2),
            "pricing_notes": primary_spec.pricing_notes,
        },
        "per_review": {
            "bisect_ai_usd": round(bisect_avg_cost_per_review, 4),
            "incumbent_usd": round(incumbent_cost_per_review_effective, 4),
            "savings_usd": round(savings_per_review_usd, 4),
            "savings_pct": round((savings_per_review_usd / incumbent_cost_per_review_effective) * 100.0, 1)
            if incumbent_cost_per_review_effective > 0
            else None,
        },
        "per_pr": {
            "bisect_ai_usd": round(bisect_ai_cost_per_pr, 4),
            "bisect_total_usd": round(bisect_cost_per_pr_usd, 4),
            "incumbent_usd": round(incumbent_cost_per_pr_usd, 4),
            "savings_usd": round(savings_per_pr_usd, 4),
            "savings_pct": round((savings_per_pr_usd / incumbent_cost_per_pr_usd) * 100.0, 1)
            if incumbent_cost_per_pr_usd > 0
            else None,
        },
        "monthly": {
            "bisect_ai_usd": round(bisect_monthly_ai_usd, 2),
            "bisect_platform_fee_usd": round(bisect_platform_fee_monthly, 2),
            "bisect_total_usd": round(bisect_monthly_total_usd, 2),
            "incumbent_usd": round(incumbent_monthly_usd, 2),
            "savings_usd": round(monthly_savings_usd, 2),
            "savings_pct": savings_pct,
            "self_hosted_savings_usd": round(self_hosted_monthly_savings, 2),
        },
        "annual": {
            "bisect_total_usd": round(bisect_monthly_total_usd * 12.0, 2),
            "incumbent_usd": round(incumbent_monthly_usd * 12.0, 2),
            "savings_usd": round(annual_savings_usd, 2),
            "savings_pct": savings_pct,
            "self_hosted_savings_usd": round(self_hosted_annual_savings, 2),
        },
    }

    by_bucket: list[dict[str, Any]] = []
    for bucket_name in sorted(by_bucket_acc.keys()):
        b = by_bucket_acc[bucket_name]
        cnt = b["cases"]
        by_bucket.append(
            {
                "bucket": bucket_name,
                "cases": cnt,
                "avg_recall": round(statistics.mean(b["recalls"]), 4) if b["recalls"] else None,
                "judge_wins": b["judge_wins"],
                "judge_ties": b["judge_ties"],
                "judge_losses": b["judge_losses"],
                "bisect_findings": b["bisect_findings"],
                "incumbent_findings": b["incumbent_findings"],
                "avg_bisect_cost_usd": round(b["bisect_cost_sum"] / cnt, 4) if cnt else 0.0,
                "avg_incumbent_cost_usd": round(b["incumbent_cost_sum"] / cnt, 4) if cnt else 0.0,
            }
        )

    execution = {
        "cases_planned": resolved_planned,
        "cases_run": n,
        "cases_failed": int(cases_failed),
        "cases_skipped_for_budget": cases_skipped_budget,
        "max_budget_usd": max_budget,
        "budget_stopped": budget_stopped,
        "budget_stop_reason": budget_stop_reason,
        "total_review_cost_usd": round(total_review_cost, 4),
        "total_judge_cost_usd": round(total_judge_cost, 4),
        "total_spend_usd": round(total_spend, 4),
        "budget_remaining_usd": budget_remaining,
        "budget_utilization_pct": budget_util_pct,
    }

    return BacktestSummaryReport(
        experiment_name=experiment_name,
        dataset_name=dataset_name,
        ablation=ablation,
        backend=backend,
        model=model,
        incumbent_vendor=incumbent_vendor,
        incumbent_vendor_label=incumbent_vendor_label,
        vendors_breakdown=dict(vendor_counts),
        execution=execution,
        quality=quality,
        latency=latency,
        roi=roi,
        by_bucket=by_bucket,
    )


def _fmt_usd(val: float | None, digits: int = 2) -> str:
    if val is None:
        return "—"
    if val < 0:
        return f"-${abs(val):,.{digits}f}"
    return f"${val:,.{digits}f}"


def _fmt_pct(val: float | None) -> str:
    if val is None:
        return "—"
    return f"{val:.1f}%"


def render_backtest_report_markdown(report: BacktestSummaryReport) -> str:
    """Render an executive-ready Markdown comparison & ROI savings report."""
    inc = report.incumbent_vendor_label
    ex = report.execution
    qb = report.quality["bisect"]
    qi = report.quality["incumbent"]
    h2h = report.quality["head_to_head"]
    lat = report.latency
    roi = report.roi
    assump = roi["assumptions"]

    lines: list[str] = [
        f"# Backtest Summary & ROI Report: `{report.experiment_name}`",
        "",
        (
            f"**Bisect** (`{report.model}`, ablation `{report.ablation}`, backend `{report.backend}`) "
            f"vs. **{inc}** · **{ex['cases_run']}** PRs evaluated"
            + (f" (dataset `{report.dataset_name}`)" if report.dataset_name else "")
        ),
        "",
    ]

    # Budget callout if configured.
    if ex["max_budget_usd"] is not None:
        status_note = (
            f"Stopped cleanly before exceeding cap (`{ex['budget_stop_reason']}`, "
            f"{ex['cases_skipped_for_budget']} case(s) skipped)"
            if ex["budget_stopped"]
            else "Completed within budget"
        )
        lines.extend(
            [
                f"> **Budget Guard:** Spent **{_fmt_usd(ex['total_spend_usd'], 4)}** / "
                f"**{_fmt_usd(ex['max_budget_usd'], 2)}** "
                f"({_fmt_pct(ex['budget_utilization_pct'])}; review {_fmt_usd(ex['total_review_cost_usd'], 4)} + "
                f"judge {_fmt_usd(ex['total_judge_cost_usd'], 4)}) — {status_note}.",
                "",
            ]
        )

    # ROI Savings Table.
    pricing_desc = (
        f"seat-based ({assump['team_size']} devs × {_fmt_usd(assump['incumbent_seat_usd_monthly'])}/dev/mo)"
        if assump["pricing_model"] == "per_seat"
        else f"per-review ({_fmt_usd(assump['incumbent_cost_per_review_usd'])}/review × {assump['reviews_per_pr']} rounds/PR)"
    )
    platform_desc = (
        f"includes Bisect Cloud platform fee ({_fmt_usd(assump['bisect_platform_fee_monthly_usd'])}/mo)"
        if assump["include_bisect_platform_fee"]
        else "self-hosted BYOK API cost only ($0 platform fee)"
    )

    lines.extend(
        [
            "## Estimated Dollar Savings (ROI)",
            "",
            f"*Assumptions: {assump['monthly_prs']:,} PRs/month, {assump['team_size']} developers, "
            f"{assump['reviews_per_pr']} reviews/PR; {inc} {pricing_desc}; Bisect {platform_desc}.*",
            "",
            f"| Horizon | Bisect | {inc} | Est. Savings | Savings % |",
            "| :--- | ---: | ---: | ---: | ---: |",
            (
                f"| **Per review (AI only)** | {_fmt_usd(roi['per_review']['bisect_ai_usd'], 3)} "
                f"| {_fmt_usd(roi['per_review']['incumbent_usd'], 3)} "
                f"| **{_fmt_usd(roi['per_review']['savings_usd'], 3)}** "
                f"| {_fmt_pct(roi['per_review']['savings_pct'])} |"
            ),
            (
                f"| **Per PR (all-in)** | {_fmt_usd(roi['per_pr']['bisect_total_usd'], 2)} "
                f"| {_fmt_usd(roi['per_pr']['incumbent_usd'], 2)} "
                f"| **{_fmt_usd(roi['per_pr']['savings_usd'], 2)}** "
                f"| {_fmt_pct(roi['per_pr']['savings_pct'])} |"
            ),
            (
                f"| **Projected monthly** | {_fmt_usd(roi['monthly']['bisect_total_usd'], 2)} "
                f"| {_fmt_usd(roi['monthly']['incumbent_usd'], 2)} "
                f"| **{_fmt_usd(roi['monthly']['savings_usd'], 2)}** "
                f"| {_fmt_pct(roi['monthly']['savings_pct'])} |"
            ),
            (
                f"| **Projected annual** | {_fmt_usd(roi['annual']['bisect_total_usd'], 2)} "
                f"| {_fmt_usd(roi['annual']['incumbent_usd'], 2)} "
                f"| **{_fmt_usd(roi['annual']['savings_usd'], 2)}** "
                f"| {_fmt_pct(roi['annual']['savings_pct'])} |"
            ),
            "",
        ]
    )

    # Quality comparison table.
    b_sev = qb["severity_counts"]
    i_sev = qi["severity_counts"]
    recall_str = _fmt_pct(qb["avg_recall"] * 100.0) if qb["avg_recall"] is not None else "—"
    lines.extend(
        [
            "## Quality & Latency Comparison",
            "",
            f"| Metric | Bisect | {inc} |",
            "| :--- | ---: | ---: |",
            f"| Total findings caught | {qb['total_findings']} ({qb['avg_findings_per_pr']}/PR) | {qi['total_findings']} ({qi['avg_findings_per_pr']}/PR) |",
            f"| Severity breakdown (P0 / P1 / P2) | {b_sev['P0']} / {b_sev['P1']} / {b_sev['P2']} | {i_sev['P0']} / {i_sev['P1']} / {i_sev['P2']} |",
            f"| Security findings | {qb['security_findings']} | {qi['security_findings']} |",
            f"| Ground-truth recall | {recall_str} | — |",
            f"| Estimated precision (judge) | {_fmt_pct(qb['estimated_precision_pct'])} | {_fmt_pct(qi['historical_addressed_rate_pct'])} (historical addressed) |",
            f"| Extra likely real bugs caught | +{qb['extra_likely_real_bugs']} | — |",
            f"| Repeated false-positive hits | {qb['false_positive_hits']} | — |",
            f"| Valid diff line anchor rate | {_fmt_pct(qb['avg_valid_anchor_rate'] * 100.0)} | — |",
            f"| Prompt cache hit rate | {_fmt_pct(qb['avg_cache_hit_pct'])} | — |",
            f"| Avg / P50 / P90 latency | {lat['bisect_avg_s']}s / {lat['bisect_p50_s']}s / {lat['bisect_p90_s']}s | "
            + (
                f"{lat['incumbent_avg_s']}s / {lat['incumbent_p50_s']}s / {lat['incumbent_p90_s']}s"
                if lat["incumbent_avg_s"] is not None
                else "—"
            )
            + " |",
            "",
            "### Head-to-Head Verdict",
            "",
            f"- **Automated Judge:** {h2h['judge_wins']} Bisect wins / {h2h['judge_ties']} ties / "
            f"{h2h['judge_losses']} {inc} wins "
            f"(win rate {_fmt_pct(h2h['judge_win_rate_pct'])}, non-loss rate {_fmt_pct(h2h['judge_non_loss_rate_pct'])})",
        ]
    )
    if h2h["blind_votes_total"] > 0:
        lines.append(
            f"- **Blinded Human Votes:** {h2h['blind_votes_bisect']} Bisect / "
            f"{h2h['blind_votes_tie']} tie / {h2h['blind_votes_incumbent']} {inc} "
            f"({h2h['blind_votes_total']} total)"
        )

    if report.by_bucket:
        lines.extend(
            [
                "",
                "## Breakdown by Evaluation Bucket",
                "",
                f"| Bucket | Cases | Recall | Judge W/T/L | Bisect Findings | {inc} Findings | Avg Bisect Cost |",
                "| :--- | ---: | ---: | ---: | ---: | ---: | ---: |",
            ]
        )
        for b in report.by_bucket:
            r_str = _fmt_pct(b["avg_recall"] * 100.0) if b["avg_recall"] is not None else "—"
            lines.append(
                f"| `{b['bucket']}` | {b['cases']} | {r_str} | "
                f"{b['judge_wins']}/{b['judge_ties']}/{b['judge_losses']} | "
                f"{b['bisect_findings']} | {b['incumbent_findings']} | "
                f"{_fmt_usd(b['avg_bisect_cost_usd'], 3)} |"
            )

    return "\n".join(lines) + "\n"
