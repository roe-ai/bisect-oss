"use client";

import {
  AlertTriangle,
  BookOpen,
  Calculator,
  Check,
  ChevronDown,
  ChevronRight,
  Copy,
  ExternalLink,
  FlaskConical,
  GitBranch,
  ShieldCheck,
} from "lucide-react";
import { Fragment, useCallback, useEffect, useMemo, useRef, useState } from "react";

import { useAuth } from "@/components/auth-context";
import { DashboardSkeleton } from "@/components/loading";
import { SeverityBadge } from "@/components/severity-badge";
import {
  buttonPrimaryCls,
  buttonSecondaryCls,
  EmptyState,
  ErrorBanner,
  inputCls,
  kpiStripCellCls,
  PageContainer,
  PageHeader,
  Pagination,
  SectionCard,
  SegmentedControl,
  Switch,
  TableSectionHeader,
  tableHeaderRowCls,
  tableHeaderRowCompactCls,
  tableRowHoverCls,
  toolbarCls,
} from "@/components/ui";
import {
  ApiError,
  apiFetch,
  formatPct,
  formatUsd,
  githubPrUrl,
  isAbortError,
  shortRepo,
} from "@/lib/api";
import type {
  BlindPair,
  EvalComparisonCase,
  EvalExperiment,
  EvalExperimentReport,
  EvalVendorsResponse,
} from "@/lib/types";
import { useDebouncedValue } from "@/lib/use-live-poll";

function formatSignedUsd(value: number | null | undefined, digits = 2): string {
  if (value === null || value === undefined || Number.isNaN(value)) return "—";
  if (value < 0) return `-${formatUsd(Math.abs(value), digits)}`;
  return formatUsd(value, digits);
}

function verdictBadge(verdict: EvalComparisonCase["judge_verdict"], incumbentLabel: string) {
  if (verdict === "candidate") {
    return (
      <span className="rounded bg-emerald-50 px-2 py-0.5 text-[11.5px] font-medium text-emerald-700 ring-1 ring-emerald-200">
        bisect win
      </span>
    );
  }
  if (verdict === "tie") {
    return (
      <span className="rounded bg-slate-100 px-2 py-0.5 text-[11.5px] font-medium text-slate-700 ring-1 ring-slate-200">
        Tie
      </span>
    );
  }
  if (verdict === "baseline") {
    return (
      <span className="rounded bg-amber-50 px-2 py-0.5 text-[11.5px] font-medium text-amber-800 ring-1 ring-amber-200">
        {incumbentLabel} win
      </span>
    );
  }
  return null;
}

export default function BacktestsPage() {
  const [experiments, setExperiments] = useState<EvalExperiment[]>([]);
  const [vendorsInfo, setVendorsInfo] = useState<EvalVendorsResponse | null>(null);
  const [loadingExperiments, setLoadingExperiments] = useState(true);
  const [experimentsLoaded, setExperimentsLoaded] = useState(false);
  const [experimentsError, setExperimentsError] = useState<string | null>(null);
  const [selectedExp, setSelectedExp] = useState("");
  const [viewMode, setViewMode] = useState<"report" | "compare" | "blind">("report");

  // Summary & ROI Report state
  const [report, setReport] = useState<EvalExperimentReport | null>(null);
  const [loadingReport, setLoadingReport] = useState(false);
  const [reportError, setReportError] = useState<string | null>(null);
  const [monthlyPrsInput, setMonthlyPrsInput] = useState("100");
  const [teamSizeInput, setTeamSizeInput] = useState("10");
  const [reviewsPerPrInput, setReviewsPerPrInput] = useState("");
  const [pricingMode, setPricingMode] = useState<"auto" | "per_review" | "per_seat">("auto");
  const [customPerReviewInput, setCustomPerReviewInput] = useState("");
  const [customSeatInput, setCustomSeatInput] = useState("");
  const [includePlatformFee, setIncludePlatformFee] = useState(true);
  const [copiedMarkdown, setCopiedMarkdown] = useState(false);

  // Comparison cases state
  const [cases, setCases] = useState<EvalComparisonCase[]>([]);
  const [casesTotal, setCasesTotal] = useState(0);
  const [casesPage, setCasesPage] = useState(1);
  const [loadingCases, setLoadingCases] = useState(false);
  const [casesError, setCasesError] = useState<string | null>(null);
  const [openDropped, setOpenDropped] = useState<Record<number, boolean>>({});
  const [verdictFilter, setVerdictFilter] = useState<"all" | "candidate" | "tie" | "baseline">(
    "all"
  );

  // Blinded voting state
  const { auth } = useAuth();
  // Default the blind-eval voter to the signed-in GitHub user until they type a different handle.
  const [voterInput, setVoter] = useState<string | null>(null);
  const voter = voterInput ?? auth?.user?.login ?? "";
  const [pairs, setPairs] = useState<BlindPair[]>([]);
  const [pairsTotal, setPairsTotal] = useState(0);
  const [pairsPage, setPairsPage] = useState(1);
  const [loadingPairs, setLoadingPairs] = useState(false);
  const [pairsError, setPairsError] = useState<string | null>(null);
  const [notesById, setNotesById] = useState<Record<number, string>>({});
  const [savingId, setSavingId] = useState<number | null>(null);
  const [voteError, setVoteError] = useState<string | null>(null);
  const EVAL_PAGE_SIZE = 20;

  const trimmedVoter = voter.trim();
  const debouncedVoter = useDebouncedValue(trimmedVoter, 250);
  const debouncedMonthlyPrs = useDebouncedValue(monthlyPrsInput.trim(), 250);
  const debouncedTeamSize = useDebouncedValue(teamSizeInput.trim(), 250);
  const debouncedReviewsPerPr = useDebouncedValue(reviewsPerPrInput.trim(), 250);
  const debouncedPerReview = useDebouncedValue(customPerReviewInput.trim(), 250);
  const debouncedSeat = useDebouncedValue(customSeatInput.trim(), 250);

  const experimentsCtrlRef = useRef<AbortController | null>(null);
  const experimentsReqIdRef = useRef(0);
  const reportCtrlRef = useRef<AbortController | null>(null);
  const reportReqIdRef = useRef(0);
  const casesCtrlRef = useRef<AbortController | null>(null);
  const casesReqIdRef = useRef(0);
  const pairsCtrlRef = useRef<AbortController | null>(null);
  const pairsReqIdRef = useRef(0);

  const loadExperiments = useCallback(() => {
    experimentsCtrlRef.current?.abort();
    const ctrl = new AbortController();
    experimentsCtrlRef.current = ctrl;
    const reqId = ++experimentsReqIdRef.current;

    setLoadingExperiments(true);
    setExperimentsError(null);
    Promise.all([
      apiFetch<{ items: EvalExperiment[] }>("/api/evals/experiments", { signal: ctrl.signal }),
      apiFetch<EvalVendorsResponse>("/api/evals/vendors", { signal: ctrl.signal }).catch(() => null),
    ])
      .then(([res, vRes]) => {
        if (ctrl.signal.aborted || reqId !== experimentsReqIdRef.current) return;
        setExperiments(res.items);
        if (vRes) setVendorsInfo(vRes);
        setSelectedExp((prev) => prev || res.items[0]?.experiment_name || "");
        setExperimentsLoaded(true);
        setExperimentsError(null);
      })
      .catch((err) => {
        if (isAbortError(err) || ctrl.signal.aborted || reqId !== experimentsReqIdRef.current) {
          return;
        }
        setExperimentsError(
          err instanceof ApiError ? err.detail : "Could not load backtest experiments."
        );
      })
      .finally(() => {
        if (experimentsCtrlRef.current === ctrl) {
          experimentsCtrlRef.current = null;
        }
        if (reqId === experimentsReqIdRef.current && !ctrl.signal.aborted) {
          setLoadingExperiments(false);
        }
      });
  }, []);

  useEffect(() => {
    loadExperiments();
    return () => {
      experimentsReqIdRef.current += 1;
      experimentsCtrlRef.current?.abort();
      experimentsCtrlRef.current = null;
    };
  }, [loadExperiments]);

  // Reset custom cost overrides when switching experiments so each vendor's defaults apply cleanly.
  const prevExpForResetRef = useRef("");
  useEffect(() => {
    if (prevExpForResetRef.current && prevExpForResetRef.current !== selectedExp) {
      setPricingMode("auto");
      setCustomPerReviewInput("");
      setCustomSeatInput("");
      setReviewsPerPrInput("");
    }
    prevExpForResetRef.current = selectedExp;
  }, [selectedExp]);

  const selectedExpSummary = useMemo(
    () => experiments.find((e) => e.experiment_name === selectedExp) ?? null,
    [experiments, selectedExp]
  );

  const selectedVendorDefaultPricingModel = useMemo(() => {
    const vid = selectedExpSummary?.incumbent_vendor;
    if (!vid || !vendorsInfo) return "per_review";
    return vendorsInfo.supported.find((v) => v.id === vid)?.pricing_model ?? "per_review";
  }, [selectedExpSummary?.incumbent_vendor, vendorsInfo]);

  const isSeatPricingInput =
    pricingMode === "per_seat" ||
    (pricingMode === "auto" && selectedVendorDefaultPricingModel === "per_seat");

  const loadReport = useCallback(
    (experimentName: string) => {
      reportCtrlRef.current?.abort();
      reportCtrlRef.current = null;
      const reqId = ++reportReqIdRef.current;

      if (!experimentName) {
        setReport(null);
        setReportError(null);
        setLoadingReport(false);
        return;
      }

      const sp = new URLSearchParams();
      const prsVal = Number.parseInt(debouncedMonthlyPrs, 10);
      if (Number.isFinite(prsVal) && prsVal >= 1 && prsVal <= 100_000) {
        sp.set("monthly_prs", String(prsVal));
      }
      const teamVal = Number.parseInt(debouncedTeamSize, 10);
      if (Number.isFinite(teamVal) && teamVal >= 1 && teamVal <= 50_000) {
        sp.set("team_size", String(teamVal));
      }
      const rppVal = Number.parseFloat(debouncedReviewsPerPr);
      if (Number.isFinite(rppVal) && rppVal > 0 && rppVal <= 50) {
        sp.set("reviews_per_pr", String(rppVal));
      }
      sp.set("incumbent_pricing_model", pricingMode);
      if (isSeatPricingInput) {
        const seatVal = Number.parseFloat(debouncedSeat);
        if (Number.isFinite(seatVal) && seatVal >= 0 && seatVal <= 10_000) {
          sp.set("incumbent_seat_usd_monthly", String(seatVal));
        }
      } else {
        const perRevVal = Number.parseFloat(debouncedPerReview);
        if (Number.isFinite(perRevVal) && perRevVal >= 0 && perRevVal <= 1000) {
          sp.set("incumbent_cost_per_review_usd", String(perRevVal));
        }
      }
      sp.set("include_bisect_platform_fee", String(includePlatformFee));
      sp.set("include_markdown", "true");

      const ctrl = new AbortController();
      reportCtrlRef.current = ctrl;
      setLoadingReport(true);
      setReportError(null);
      apiFetch<EvalExperimentReport>(
        `/api/evals/experiments/${encodeURIComponent(experimentName)}/report?${sp.toString()}`,
        { signal: ctrl.signal }
      )
        .then((res) => {
          if (ctrl.signal.aborted || reqId !== reportReqIdRef.current) return;
          setReport(res);
          setReportError(null);
        })
        .catch((err) => {
          if (isAbortError(err) || ctrl.signal.aborted || reqId !== reportReqIdRef.current) {
            return;
          }
          setReport(null);
          setReportError(
            err instanceof ApiError ? err.detail : "Could not load backtest summary & ROI report."
          );
        })
        .finally(() => {
          if (reportCtrlRef.current === ctrl) {
            reportCtrlRef.current = null;
          }
          if (reqId === reportReqIdRef.current && !ctrl.signal.aborted) {
            setLoadingReport(false);
          }
        });
    },
    [
      debouncedMonthlyPrs,
      debouncedTeamSize,
      debouncedReviewsPerPr,
      pricingMode,
      isSeatPricingInput,
      debouncedPerReview,
      debouncedSeat,
      includePlatformFee,
    ]
  );

  useEffect(() => {
    // Never fetch or retain unblinded summary report while in blinded A/B voting mode.
    if (viewMode !== "report") {
      reportReqIdRef.current += 1;
      reportCtrlRef.current?.abort();
      reportCtrlRef.current = null;
      if (viewMode === "blind") {
        setReport(null);
        setReportError(null);
      }
      setLoadingReport(false);
      return;
    }
    loadReport(selectedExp);
    return () => {
      reportReqIdRef.current += 1;
      reportCtrlRef.current?.abort();
      reportCtrlRef.current = null;
    };
  }, [viewMode, selectedExp, loadReport]);

  const loadCases = useCallback(
    (
      experimentName: string,
      opts?: { page?: number; verdict?: "all" | "candidate" | "tie" | "baseline" }
    ) => {
      casesCtrlRef.current?.abort();
      casesCtrlRef.current = null;
      const reqId = ++casesReqIdRef.current;

      if (!experimentName) {
        setCases([]);
        setCasesTotal(0);
        setCasesError(null);
        setLoadingCases(false);
        return;
      }

      const page = Math.max(1, opts?.page ?? 1);
      const verdict = opts?.verdict ?? "all";
      const sp = new URLSearchParams({
        limit: String(EVAL_PAGE_SIZE),
        offset: String((page - 1) * EVAL_PAGE_SIZE),
      });
      if (verdict !== "all") sp.set("verdict", verdict);

      const ctrl = new AbortController();
      casesCtrlRef.current = ctrl;
      setLoadingCases(true);
      setCasesError(null);
      apiFetch<{ items: EvalComparisonCase[]; total?: number }>(
        `/api/evals/experiments/${encodeURIComponent(experimentName)}/cases?${sp.toString()}`,
        { signal: ctrl.signal }
      )
        .then((res) => {
          if (ctrl.signal.aborted || reqId !== casesReqIdRef.current) return;
          setCases(res.items);
          setCasesTotal(res.total ?? res.items.length);
          setCasesError(null);
        })
        .catch((err) => {
          if (isAbortError(err) || ctrl.signal.aborted || reqId !== casesReqIdRef.current) {
            return;
          }
          setCases([]);
          setCasesTotal(0);
          setCasesError(
            err instanceof ApiError ? err.detail : "Could not load comparison cases."
          );
        })
        .finally(() => {
          if (casesCtrlRef.current === ctrl) {
            casesCtrlRef.current = null;
          }
          if (reqId === casesReqIdRef.current && !ctrl.signal.aborted) {
            setLoadingCases(false);
          }
        });
    },
    []
  );

  const prevCasesScopeRef = useRef(`${selectedExp}|${verdictFilter}`);
  const prevPairsScopeRef = useRef(`${selectedExp}|${debouncedVoter}`);

  useEffect(() => {
    // Never fetch unblinded comparison cases while in blinded A/B voting mode.
    if (viewMode !== "compare") {
      casesReqIdRef.current += 1;
      casesCtrlRef.current?.abort();
      casesCtrlRef.current = null;
      setCases([]);
      setCasesTotal(0);
      setCasesError(null);
      setLoadingCases(false);
      return;
    }
    const nextScope = `${selectedExp}|${verdictFilter}`;
    if (prevCasesScopeRef.current !== nextScope) {
      prevCasesScopeRef.current = nextScope;
      if (casesPage !== 1) {
        setCasesPage(1);
        return;
      }
    }
    loadCases(selectedExp, { page: casesPage, verdict: verdictFilter });
    return () => {
      casesReqIdRef.current += 1;
      casesCtrlRef.current?.abort();
      casesCtrlRef.current = null;
    };
  }, [viewMode, selectedExp, casesPage, verdictFilter, loadCases]);

  const loadPairs = useCallback((experimentName: string, voterLogin: string, page = 1) => {
    pairsCtrlRef.current?.abort();
    pairsCtrlRef.current = null;
    const reqId = ++pairsReqIdRef.current;
    const normalizedVoter = voterLogin.trim();

    setVoteError(null);
    if (!experimentName || !normalizedVoter) {
      setPairs([]);
      setPairsTotal(0);
      setPairsError(null);
      setLoadingPairs(false);
      return;
    }

    const sp = new URLSearchParams({
      voter_login: normalizedVoter,
      limit: String(EVAL_PAGE_SIZE),
      offset: String((Math.max(1, page) - 1) * EVAL_PAGE_SIZE),
    });

    const ctrl = new AbortController();
    pairsCtrlRef.current = ctrl;
    setLoadingPairs(true);
    setPairsError(null);
    apiFetch<{ items: BlindPair[]; total?: number }>(
      `/api/evals/blind/${encodeURIComponent(experimentName)}?${sp.toString()}`,
      { signal: ctrl.signal }
    )
      .then((res) => {
        if (ctrl.signal.aborted || reqId !== pairsReqIdRef.current) return;
        setPairs(res.items);
        setPairsTotal(res.total ?? res.items.length);
        setPairsError(null);
      })
      .catch((err) => {
        if (isAbortError(err) || ctrl.signal.aborted || reqId !== pairsReqIdRef.current) {
          return;
        }
        setPairs([]);
        setPairsTotal(0);
        setPairsError(
          err instanceof ApiError ? err.detail : "Could not load blinded review pairs."
        );
      })
      .finally(() => {
        if (pairsCtrlRef.current === ctrl) {
          pairsCtrlRef.current = null;
        }
        if (reqId === pairsReqIdRef.current && !ctrl.signal.aborted) {
          setLoadingPairs(false);
        }
      });
  }, []);

  useEffect(() => {
    if (viewMode !== "blind") {
      pairsReqIdRef.current += 1;
      pairsCtrlRef.current?.abort();
      pairsCtrlRef.current = null;
      setPairs([]);
      setPairsTotal(0);
      setPairsError(null);
      setVoteError(null);
      setLoadingPairs(false);
      return;
    }
    const nextScope = `${selectedExp}|${debouncedVoter}`;
    if (prevPairsScopeRef.current !== nextScope) {
      prevPairsScopeRef.current = nextScope;
      if (pairsPage !== 1) {
        setPairsPage(1);
        return;
      }
    }
    loadPairs(selectedExp, debouncedVoter, pairsPage);
    return () => {
      pairsReqIdRef.current += 1;
      pairsCtrlRef.current?.abort();
      pairsCtrlRef.current = null;
    };
  }, [viewMode, selectedExp, debouncedVoter, pairsPage, loadPairs]);

  const vote = async (evalRunId: number, picked: "A" | "B" | "tie") => {
    const voterLogin = debouncedVoter;
    if (!voterLogin || voterLogin !== trimmedVoter) return;
    const reqEpoch = pairsReqIdRef.current;
    setSavingId(evalRunId);
    setVoteError(null);
    try {
      await apiFetch("/api/evals/votes", {
        method: "POST",
        body: JSON.stringify({
          eval_run_id: evalRunId,
          voter_login: voterLogin,
          picked_side: picked,
          notes: notesById[evalRunId] || null,
        }),
      });
      if (pairsReqIdRef.current === reqEpoch) {
        setPairs((prev) =>
          prev.map((p) => (p.eval_run_id === evalRunId ? { ...p, already_voted: true } : p))
        );
      }
    } catch (err) {
      if (pairsReqIdRef.current === reqEpoch) {
        setVoteError(err instanceof ApiError ? err.detail : "Could not save blinded vote.");
      }
    } finally {
      setSavingId((curr) => (curr === evalRunId ? null : curr));
    }
  };

  const copyMarkdownReport = async () => {
    if (!report?.markdown) return;
    try {
      await navigator.clipboard.writeText(report.markdown);
      setCopiedMarkdown(true);
      setTimeout(() => setCopiedMarkdown(false), 2000);
    } catch {
      // Clipboard API unavailable in non-HTTPS contexts; ignore silently.
    }
  };

  const selectedVendorLabel =
    selectedExpSummary?.incumbent_vendor_label || report?.incumbent_vendor_label || "Greptile";

  const verdictCounts = useMemo(() => {
    if (selectedExpSummary) {
      return {
        all: selectedExpSummary.cases,
        candidate: selectedExpSummary.judge_wins,
        tie: selectedExpSummary.judge_ties,
        baseline: selectedExpSummary.judge_losses,
      };
    }
    let candidate = 0;
    let tie = 0;
    let baseline = 0;
    for (const c of cases) {
      if (c.judge_verdict === "candidate") candidate++;
      else if (c.judge_verdict === "tie") tie++;
      else if (c.judge_verdict === "baseline") baseline++;
    }
    return { all: casesTotal || cases.length, candidate, tie, baseline };
  }, [selectedExpSummary, cases, casesTotal]);

  const visibleCases = cases;

  return (
    <div className="min-h-full bg-[var(--bg-canvas)]">
      <PageHeader
        title="Backtests"
        subtitle="Multi-vendor ablation scorecards, ROI savings reports, side-by-side diffs, and blinded bake-off"
        actions={
          <>
            <SegmentedControl
              ariaLabel="Backtest view mode"
              value={viewMode}
              options={[
                { value: "report", label: "Summary & ROI" },
                { value: "compare", label: `Side-by-side vs. ${selectedVendorLabel}` },
                { value: "blind", label: "Blinded A/B vote" },
              ]}
              onChange={setViewMode}
            />
            {viewMode === "blind" && (
              <div className="flex items-center gap-2 text-[12.5px]">
                <label htmlFor="voter-input" className="text-[var(--ink-secondary)]">
                  Voter
                </label>
                <input
                  id="voter-input"
                  type="text"
                  value={voter}
                  onChange={(e) => setVoter(e.target.value)}
                  className={`w-36 ${inputCls}`}
                />
              </div>
            )}
          </>
        }
      />

      {experimentsError && (
        <ErrorBanner
          message={experimentsError}
          onRetry={loadExperiments}
          onDismiss={() => setExperimentsError(null)}
        />
      )}

      <section className="border-b border-[var(--border-hairline)] bg-[var(--bg-surface)]">
        <TableSectionHeader
          title="Experiments"
          count={experimentsLoaded ? experiments.length : undefined}
          description="Select an experiment to inspect quality & ROI savings, per-PR diffs, or blinded A/B review pairs."
        />

        {loadingExperiments && !experimentsLoaded ? (
          <DashboardSkeleton variant="table" label="Loading backtest experiments" />
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full border-collapse text-left text-[13px]">
              <thead>
                <tr className={tableHeaderRowCls}>
                  <th className="py-2.5 pl-6 pr-3">Experiment</th>
                  <th className="px-3 py-2.5">Incumbent</th>
                  <th className="px-3 py-2.5">Ablation</th>
                  <th className="px-3 py-2.5">Model</th>
                  <th className="px-3 py-2.5 text-right">Cases</th>
                  <th className="px-3 py-2.5 text-right">Recall</th>
                  <th className="px-3 py-2.5 text-right">W / T / L</th>
                  <th className="px-3 py-2.5 text-right">Extra real</th>
                  <th className="px-3 py-2.5 text-right">FP hits</th>
                  <th className="px-3 py-2.5 text-right">Findings/PR</th>
                  <th className="px-3 py-2.5 text-right">Avg cost</th>
                  <th className="px-3 py-2.5 text-right">Est. savings/PR</th>
                  <th className="py-2.5 pl-3 pr-6 text-right">Avg latency</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[var(--border-hairline)]">
                {experiments.length === 0 && (
                  <tr>
                    <td colSpan={13} className="p-0">
                      <EmptyState
                        icon={<FlaskConical className="h-4 w-4" />}
                        title="No backtest runs saved yet"
                        description="Import historical PR comments from any incumbent vendor (Greptile, CodeRabbit, Copilot, Cursor Bugbot, Qodo, Claude, Codex, or custom bot), harvest a dataset, and run a budget-capped backtest."
                        action={
                          <pre className="max-w-full overflow-x-auto rounded-md border border-[var(--border-hairline)] bg-[var(--bg-canvas)] px-3.5 py-2.5 text-left font-mono text-[11.5px] text-[var(--ink-primary)]">
{`uv run bisect backfill-vendor --vendor auto --repo <repo-name>
uv run bisect eval-harvest --dataset v1-60pr --vendor auto --repo <repo-name>
uv run bisect eval-run --dataset v1-60pr --experiment baseline-a4 --ablation A4 --max-budget-usd 5.00`}
                          </pre>
                        }
                      />
                    </td>
                  </tr>
                )}
                {experiments.map((exp) => {
                  const vendorLabel = exp.incumbent_vendor_label || "Greptile";
                  const incCost = exp.avg_incumbent_cost_usd ?? exp.avg_greptile_cost_usd;
                  const incLatency = exp.avg_incumbent_latency_s ?? exp.avg_greptile_latency_s;
                  return (
                    <tr
                      key={exp.experiment_name}
                      onClick={() => setSelectedExp(exp.experiment_name)}
                      className={`${tableRowHoverCls} cursor-pointer ${
                        selectedExp === exp.experiment_name ? "bg-[var(--accent-soft)]/50" : ""
                      }`}
                    >
                      <td className="py-3 pl-6 pr-3">
                        <div className="font-medium text-[var(--ink-primary)]">
                          {exp.experiment_name}
                        </div>
                        {exp.max_budget_usd !== null && exp.max_budget_usd !== undefined && (
                          <div className="mt-0.5 flex items-center gap-1.5 text-[11px]">
                            <span
                              className={`inline-flex items-center gap-1 rounded px-1.5 py-0.5 font-medium ${
                                exp.budget_stopped
                                  ? "bg-[var(--p1-soft)] text-[var(--p1)]"
                                  : "bg-[var(--bg-subtle)] text-[var(--ink-secondary)]"
                              }`}
                            >
                              {exp.budget_stopped ? "Budget cap reached" : "Budget"}:{" "}
                              {formatUsd(exp.total_spend_usd ?? exp.total_cost_usd ?? 0, 2)} /{" "}
                              {formatUsd(exp.max_budget_usd, 2)}
                            </span>
                          </div>
                        )}
                      </td>
                      <td className="px-3 py-3">
                        <span className="inline-flex rounded border border-[var(--border-hairline)] bg-[var(--bg-canvas)] px-2 py-0.5 text-[11.5px] font-medium text-[var(--ink-secondary)]">
                          {vendorLabel}
                        </span>
                      </td>
                      <td className="px-3 py-3 font-mono text-[12px]">{exp.ablation}</td>
                      <td className="px-3 py-3 font-mono text-[12px] text-[var(--ink-secondary)]">
                        {exp.model}
                      </td>
                      <td className="tabular px-3 py-3 text-right">{exp.cases}</td>
                      <td className="tabular px-3 py-3 text-right font-semibold">
                        {exp.avg_recall !== null ? formatPct(exp.avg_recall * 100) : "—"}
                      </td>
                      <td className="tabular px-3 py-3 text-right text-[12px] text-[var(--ink-secondary)]">
                        {exp.judge_wins ?? 0} / {exp.judge_ties ?? 0} / {exp.judge_losses ?? 0}
                      </td>
                      <td className="tabular px-3 py-3 text-right text-emerald-700">
                        {exp.extra_real_bugs ?? 0}
                      </td>
                      <td className="tabular px-3 py-3 text-right">{exp.false_positive_hits}</td>
                      <td className="tabular px-3 py-3 text-right">{exp.avg_findings}</td>
                      <td
                        className="tabular px-3 py-3 text-right"
                        title={`Bisect API-equivalent review cost vs. ${vendorLabel} baseline estimate`}
                      >
                        <div>{formatUsd(exp.avg_cost_usd, 2)}</div>
                        {incCost !== null && incCost !== undefined && (
                          <div className="text-[11px] text-[var(--ink-muted)]">
                            vs. ~{formatUsd(incCost, 2)}
                          </div>
                        )}
                      </td>
                      <td className="tabular px-3 py-3 text-right">
                        {exp.estimated_savings_per_pr_usd !== null &&
                        exp.estimated_savings_per_pr_usd !== undefined ? (
                          <div>
                            <div
                              className={
                                exp.estimated_savings_per_pr_usd > 0
                                  ? "font-medium text-[var(--positive)]"
                                  : "text-[var(--ink-secondary)]"
                              }
                            >
                              {formatSignedUsd(exp.estimated_savings_per_pr_usd, 2)}
                            </div>
                            {exp.estimated_savings_pct !== null &&
                              exp.estimated_savings_pct !== undefined && (
                                <div className="text-[11px] text-[var(--ink-muted)]">
                                  {formatPct(exp.estimated_savings_pct)}
                                </div>
                              )}
                          </div>
                        ) : (
                          "—"
                        )}
                      </td>
                      <td
                        className="tabular py-3 pl-3 pr-6 text-right"
                        title={`Average wall-clock review time vs. ${vendorLabel}`}
                      >
                        <div>{exp.avg_latency_s.toFixed(1)}s</div>
                        {incLatency !== null && incLatency !== undefined && (
                          <div className="text-[11px] text-[var(--ink-muted)]">
                            vs. {incLatency.toFixed(1)}s
                          </div>
                        )}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}

        {vendorsInfo && vendorsInfo.detected.length > 0 && (
          <div className="border-t border-[var(--border-hairline)] bg-[var(--bg-canvas)] px-6 py-2.5 text-[12px] text-[var(--ink-secondary)]">
            <strong className="font-medium text-[var(--ink-primary)]">
              Detected incumbent history:
            </strong>{" "}
            {vendorsInfo.detected.map((d, idx) => (
              <Fragment key={d.vendor}>
                {idx > 0 && " · "}
                <span className="font-medium text-[var(--ink-primary)]">{d.display_name}</span> (
                <span className="tabular">{d.prs}</span> PRs,{" "}
                <span className="tabular">{d.findings}</span> findings)
              </Fragment>
            ))}
          </div>
        )}
      </section>

      {viewMode === "report" && selectedExp && (
        <div>
          <TableSectionHeader
            surface="surface"
            title={
              <>
                Summary & ROI Report · <span className="font-mono">{selectedExp}</span>
              </>
            }
            description={`Quality comparison and projected dollar savings for Bisect vs. ${selectedVendorLabel}.`}
            actions={
              report?.markdown ? (
                <button
                  type="button"
                  onClick={copyMarkdownReport}
                  className={buttonPrimaryCls}
                >
                  {copiedMarkdown ? (
                    <>
                      <Check className="h-3.5 w-3.5" /> Copied Markdown
                    </>
                  ) : (
                    <>
                      <Copy className="h-3.5 w-3.5" /> Copy Markdown report
                    </>
                  )}
                </button>
              ) : undefined
            }
          />

          {reportError && (
            <ErrorBanner
              message={reportError}
              onRetry={() => loadReport(selectedExp)}
              onDismiss={() => setReportError(null)}
            />
          )}

          {loadingReport && !report ? (
            <DashboardSkeleton variant="table" label="Loading backtest summary report" />
          ) : report ? (
            <>
              {/* Full-bleed executive KPI strip */}
              <div className="grid grid-cols-1 divide-y divide-[var(--border-hairline)] border-b border-[var(--border-hairline)] bg-[var(--bg-surface)] sm:grid-cols-2 sm:divide-y-0 lg:grid-cols-4 lg:divide-x">
                <div className={kpiStripCellCls}>
                  <div className="text-[11.5px] font-medium uppercase tracking-[0.02em] text-[var(--ink-muted)]">
                    Est. annual savings
                  </div>
                  <div
                    className={`tabular mt-1 text-[24px] font-semibold tracking-[-0.025em] ${
                      report.roi.annual.savings_usd > 0
                        ? "text-[var(--positive)]"
                        : "text-[var(--ink-primary)]"
                    }`}
                  >
                    {formatSignedUsd(report.roi.annual.savings_usd, 0)}
                    {report.roi.annual.savings_pct !== null && (
                      <span className="ml-2 text-[13px] font-medium">
                        ({formatPct(report.roi.annual.savings_pct)})
                      </span>
                    )}
                  </div>
                  <div className="tabular mt-1 text-[12px] text-[var(--ink-muted)]">
                    {formatSignedUsd(report.roi.monthly.savings_usd, 0)}/mo ·{" "}
                    {formatUsd(report.roi.monthly.bisect_total_usd, 0)} vs.{" "}
                    {formatUsd(report.roi.monthly.incumbent_usd, 0)}
                  </div>
                </div>

                <div className={kpiStripCellCls}>
                  <div className="text-[11.5px] font-medium uppercase tracking-[0.02em] text-[var(--ink-muted)]">
                    Est. savings per PR
                  </div>
                  <div
                    className={`tabular mt-1 text-[24px] font-semibold tracking-[-0.025em] ${
                      report.roi.per_pr.savings_usd > 0
                        ? "text-[var(--positive)]"
                        : "text-[var(--ink-primary)]"
                    }`}
                  >
                    {formatSignedUsd(report.roi.per_pr.savings_usd, 2)}
                  </div>
                  <div className="tabular mt-1 text-[12px] text-[var(--ink-muted)]">
                    Bisect {formatUsd(report.roi.per_pr.bisect_total_usd, 2)} vs.{" "}
                    {report.incumbent_vendor_label} {formatUsd(report.roi.per_pr.incumbent_usd, 2)}
                  </div>
                </div>

                <div className={kpiStripCellCls}>
                  <div className="text-[11.5px] font-medium uppercase tracking-[0.02em] text-[var(--ink-muted)]">
                    Judge head-to-head
                  </div>
                  <div className="tabular mt-1 text-[24px] font-semibold tracking-[-0.025em] text-[var(--ink-primary)]">
                    {report.quality.head_to_head.judge_wins}W /{" "}
                    {report.quality.head_to_head.judge_ties}T /{" "}
                    {report.quality.head_to_head.judge_losses}L
                  </div>
                  <div className="tabular mt-1 text-[12px] text-[var(--ink-muted)]">
                    {report.quality.head_to_head.judge_non_loss_rate_pct !== null
                      ? `${formatPct(report.quality.head_to_head.judge_non_loss_rate_pct)} win/tie rate`
                      : "Unjudged"}
                    {report.quality.head_to_head.blind_votes_total > 0
                      ? ` · Blind votes: ${report.quality.head_to_head.blind_votes_bisect}-${report.quality.head_to_head.blind_votes_tie}-${report.quality.head_to_head.blind_votes_incumbent}`
                      : ""}
                  </div>
                </div>

                <div className={kpiStripCellCls}>
                  <div className="text-[11.5px] font-medium uppercase tracking-[0.02em] text-[var(--ink-muted)]">
                    Recall & precision
                  </div>
                  <div className="tabular mt-1 text-[24px] font-semibold tracking-[-0.025em] text-[var(--ink-primary)]">
                    {report.quality.bisect.avg_recall !== null
                      ? formatPct(report.quality.bisect.avg_recall * 100)
                      : "—"}
                    <span className="ml-2 text-[14px] font-medium text-[var(--ink-secondary)]">
                      /{" "}
                      {report.quality.bisect.estimated_precision_pct !== null
                        ? `${formatPct(report.quality.bisect.estimated_precision_pct)} prec`
                        : "—"}
                    </span>
                  </div>
                  <div className="tabular mt-1 text-[12px] text-[var(--ink-muted)]">
                    +{report.quality.bisect.extra_likely_real_bugs} extra real bugs ·{" "}
                    {report.quality.bisect.false_positive_hits} FP hits
                  </div>
                </div>
              </div>

              <PageContainer size="full">
                {/* Budget Guard status card when max_budget_usd was set */}
                {report.execution.max_budget_usd !== null && (
                  <SectionCard
                    icon={
                      report.execution.budget_stopped ? (
                        <AlertTriangle className="h-4 w-4 text-[var(--p1)]" />
                      ) : (
                        <ShieldCheck className="h-4 w-4 text-[var(--positive)]" />
                      )
                    }
                    title="Backtest budget guard"
                    description={
                      report.execution.budget_stopped
                        ? `Stopped cleanly before exceeding the ${formatUsd(report.execution.max_budget_usd, 2)} cap (${report.execution.cases_skipped_for_budget} case(s) skipped).`
                        : `Completed ${report.execution.cases_run} case(s) safely within the ${formatUsd(report.execution.max_budget_usd, 2)} cap.`
                    }
                    actions={
                      <span className="tabular font-mono text-[12px] text-[var(--ink-secondary)]">
                        {formatUsd(report.execution.total_spend_usd, 4)} /{" "}
                        {formatUsd(report.execution.max_budget_usd, 2)} (
                        {report.execution.budget_utilization_pct !== null
                          ? formatPct(report.execution.budget_utilization_pct)
                          : "—"}
                        )
                      </span>
                    }
                  >
                    <div className="space-y-2">
                      <div className="h-2 w-full overflow-hidden rounded-full bg-[var(--bg-subtle)]">
                        <div
                          className={`h-full rounded-full ${
                            report.execution.budget_stopped
                              ? "bg-[var(--p1)]"
                              : "bg-[var(--positive)]"
                          }`}
                          style={{
                            width: `${Math.min(100, report.execution.budget_utilization_pct ?? 0)}%`,
                          }}
                        />
                      </div>
                      <div className="tabular flex flex-wrap gap-4 text-[12px] text-[var(--ink-secondary)]">
                        <span>
                          Review spend: {formatUsd(report.execution.total_review_cost_usd, 4)}
                        </span>
                        <span>
                          Judge spend: {formatUsd(report.execution.total_judge_cost_usd, 4)}
                        </span>
                        <span>
                          Remaining: {formatUsd(report.execution.budget_remaining_usd ?? 0, 4)}
                        </span>
                      </div>
                    </div>
                  </SectionCard>
                )}

                {/* Interactive ROI assumptions */}
                <SectionCard
                  icon={<Calculator className="h-4 w-4 text-[var(--accent)]" />}
                  title="ROI projection inputs"
                  description={report.roi.assumptions.pricing_notes}
                  actions={
                    <SegmentedControl
                      ariaLabel="Incumbent pricing model"
                      value={pricingMode}
                      options={[
                        { value: "auto", label: "Auto" },
                        { value: "per_review", label: "Per review" },
                        { value: "per_seat", label: "Per seat" },
                      ]}
                      onChange={setPricingMode}
                    />
                  }
                >
                  <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-5">
                    <div>
                      <label
                        htmlFor="roi-monthly-prs"
                        className="block text-[11.5px] font-medium text-[var(--ink-secondary)]"
                      >
                        Monthly PRs
                      </label>
                      <input
                        id="roi-monthly-prs"
                        type="number"
                        min={1}
                        max={100000}
                        value={monthlyPrsInput}
                        onChange={(e) => setMonthlyPrsInput(e.target.value)}
                        className={`mt-1 w-full tabular ${inputCls}`}
                      />
                    </div>
                    <div>
                      <label
                        htmlFor="roi-team-size"
                        className="block text-[11.5px] font-medium text-[var(--ink-secondary)]"
                      >
                        Team size (devs)
                      </label>
                      <input
                        id="roi-team-size"
                        type="number"
                        min={1}
                        max={50000}
                        value={teamSizeInput}
                        onChange={(e) => setTeamSizeInput(e.target.value)}
                        className={`mt-1 w-full tabular ${inputCls}`}
                      />
                    </div>
                    <div>
                      <label
                        htmlFor="roi-reviews-per-pr"
                        className="block text-[11.5px] font-medium text-[var(--ink-secondary)]"
                      >
                        Reviews / PR
                      </label>
                      <input
                        id="roi-reviews-per-pr"
                        type="number"
                        step="0.1"
                        min={0.1}
                        max={50}
                        placeholder={String(report.roi.assumptions.reviews_per_pr)}
                        value={reviewsPerPrInput}
                        onChange={(e) => setReviewsPerPrInput(e.target.value)}
                        className={`mt-1 w-full tabular ${inputCls}`}
                      />
                    </div>
                    {isSeatPricingInput ? (
                      <div>
                        <label
                          htmlFor="roi-seat-usd"
                          className="block text-[11.5px] font-medium text-[var(--ink-secondary)]"
                        >
                          {report.incumbent_vendor_label} $/seat/mo
                        </label>
                        <input
                          id="roi-seat-usd"
                          type="number"
                          step="1"
                          min={0}
                          placeholder={String(
                            report.roi.assumptions.incumbent_seat_usd_monthly ?? 30
                          )}
                          value={customSeatInput}
                          onChange={(e) => setCustomSeatInput(e.target.value)}
                          className={`mt-1 w-full tabular ${inputCls}`}
                        />
                      </div>
                    ) : (
                      <div>
                        <label
                          htmlFor="roi-per-review-usd"
                          className="block text-[11.5px] font-medium text-[var(--ink-secondary)]"
                        >
                          {report.incumbent_vendor_label} $/review
                        </label>
                        <input
                          id="roi-per-review-usd"
                          type="number"
                          step="0.05"
                          min={0}
                          placeholder={String(report.roi.assumptions.incumbent_cost_per_review_usd)}
                          value={customPerReviewInput}
                          onChange={(e) => setCustomPerReviewInput(e.target.value)}
                          className={`mt-1 w-full tabular ${inputCls}`}
                        />
                      </div>
                    )}
                    <div className="flex items-end pb-1">
                      <div className="flex items-center gap-2.5">
                        <Switch
                          checked={includePlatformFee}
                          onChange={setIncludePlatformFee}
                          ariaLabel="Include Bisect Cloud platform fee in ROI calculation"
                        />
                        <span className="text-[12px] text-[var(--ink-secondary)]">
                          Bisect Cloud fee
                        </span>
                      </div>
                    </div>
                  </div>
                </SectionCard>

                {/* Two-column Quality & Cost/Latency Comparison */}
                <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
                  <SectionCard
                    title="Quality & severity comparison"
                    description={`Findings, severity distribution, and signal quality across ${report.execution.cases_run} PRs.`}
                    bodyClassName="p-0"
                  >
                    <table className="w-full border-collapse text-left text-[13px]">
                      <thead>
                        <tr className={tableHeaderRowCompactCls}>
                          <th className="py-2 pl-5 pr-3">Metric</th>
                          <th className="px-3 py-2 text-right">Bisect</th>
                          <th className="py-2 pl-3 pr-5 text-right">
                            {report.incumbent_vendor_label}
                          </th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-[var(--border-hairline)]">
                        <tr>
                          <td className="py-2.5 pl-5 pr-3 text-[var(--ink-secondary)]">
                            Total findings (avg/PR)
                          </td>
                          <td className="tabular px-3 py-2.5 text-right font-medium">
                            {report.quality.bisect.total_findings} (
                            {report.quality.bisect.avg_findings_per_pr})
                          </td>
                          <td className="tabular py-2.5 pl-3 pr-5 text-right">
                            {report.quality.incumbent.total_findings} (
                            {report.quality.incumbent.avg_findings_per_pr})
                          </td>
                        </tr>
                        <tr>
                          <td className="py-2.5 pl-5 pr-3 text-[var(--ink-secondary)]">
                            <span className="inline-flex items-center gap-1.5">
                              <SeverityBadge severity="P0" /> / <SeverityBadge severity="P1" /> /{" "}
                              <SeverityBadge severity="P2" />
                            </span>
                          </td>
                          <td className="tabular px-3 py-2.5 text-right font-medium">
                            {report.quality.bisect.severity_counts.P0} /{" "}
                            {report.quality.bisect.severity_counts.P1} /{" "}
                            {report.quality.bisect.severity_counts.P2}
                          </td>
                          <td className="tabular py-2.5 pl-3 pr-5 text-right">
                            {report.quality.incumbent.severity_counts.P0} /{" "}
                            {report.quality.incumbent.severity_counts.P1} /{" "}
                            {report.quality.incumbent.severity_counts.P2}
                          </td>
                        </tr>
                        <tr>
                          <td className="py-2.5 pl-5 pr-3 text-[var(--ink-secondary)]">
                            Security findings
                          </td>
                          <td className="tabular px-3 py-2.5 text-right font-medium">
                            {report.quality.bisect.security_findings}
                          </td>
                          <td className="tabular py-2.5 pl-3 pr-5 text-right">
                            {report.quality.incumbent.security_findings}
                          </td>
                        </tr>
                        <tr>
                          <td className="py-2.5 pl-5 pr-3 text-[var(--ink-secondary)]">
                            Ground-truth recall
                          </td>
                          <td className="tabular px-3 py-2.5 text-right font-semibold">
                            {report.quality.bisect.avg_recall !== null
                              ? formatPct(report.quality.bisect.avg_recall * 100)
                              : "—"}
                          </td>
                          <td className="tabular py-2.5 pl-3 pr-5 text-right text-[var(--ink-muted)]">
                            —
                          </td>
                        </tr>
                        <tr>
                          <td className="py-2.5 pl-5 pr-3 text-[var(--ink-secondary)]">
                            Est. precision / historical addressed
                          </td>
                          <td className="tabular px-3 py-2.5 text-right font-medium">
                            {report.quality.bisect.estimated_precision_pct !== null
                              ? formatPct(report.quality.bisect.estimated_precision_pct)
                              : "—"}
                          </td>
                          <td className="tabular py-2.5 pl-3 pr-5 text-right">
                            {report.quality.incumbent.historical_addressed_rate_pct !== null
                              ? formatPct(report.quality.incumbent.historical_addressed_rate_pct)
                              : "—"}
                          </td>
                        </tr>
                        <tr>
                          <td className="py-2.5 pl-5 pr-3 text-[var(--ink-secondary)]">
                            Extra likely real bugs caught
                          </td>
                          <td className="tabular px-3 py-2.5 text-right font-medium text-[var(--positive)]">
                            +{report.quality.bisect.extra_likely_real_bugs}
                          </td>
                          <td className="tabular py-2.5 pl-3 pr-5 text-right text-[var(--ink-muted)]">
                            —
                          </td>
                        </tr>
                        <tr>
                          <td className="py-2.5 pl-5 pr-3 text-[var(--ink-secondary)]">
                            Valid anchor / prompt cache hit
                          </td>
                          <td className="tabular px-3 py-2.5 text-right">
                            {formatPct(report.quality.bisect.avg_valid_anchor_rate * 100)} /{" "}
                            {report.quality.bisect.avg_cache_hit_pct !== null
                              ? formatPct(report.quality.bisect.avg_cache_hit_pct)
                              : "—"}
                          </td>
                          <td className="tabular py-2.5 pl-3 pr-5 text-right text-[var(--ink-muted)]">
                            —
                          </td>
                        </tr>
                      </tbody>
                    </table>
                  </SectionCard>

                  <SectionCard
                    title="Cost, ROI & latency comparison"
                    description={`Projected at ${report.roi.assumptions.monthly_prs.toLocaleString()} PRs/mo (${report.roi.assumptions.reviews_per_pr} reviews/PR).`}
                    bodyClassName="p-0"
                  >
                    <table className="w-full border-collapse text-left text-[13px]">
                      <thead>
                        <tr className={tableHeaderRowCompactCls}>
                          <th className="py-2 pl-5 pr-3">Metric</th>
                          <th className="px-3 py-2 text-right">Bisect</th>
                          <th className="px-3 py-2 text-right">
                            {report.incumbent_vendor_label}
                          </th>
                          <th className="py-2 pl-3 pr-5 text-right">Delta / Savings</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-[var(--border-hairline)]">
                        <tr>
                          <td className="py-2.5 pl-5 pr-3 text-[var(--ink-secondary)]">
                            Per review (AI only)
                          </td>
                          <td className="tabular px-3 py-2.5 text-right font-medium">
                            {formatUsd(report.roi.per_review.bisect_ai_usd, 3)}
                          </td>
                          <td className="tabular px-3 py-2.5 text-right">
                            {formatUsd(report.roi.per_review.incumbent_usd, 3)}
                          </td>
                          <td
                            className={`tabular py-2.5 pl-3 pr-5 text-right font-medium ${
                              report.roi.per_review.savings_usd > 0
                                ? "text-[var(--positive)]"
                                : report.roi.per_review.savings_usd < 0
                                  ? "text-[var(--p1)]"
                                  : "text-[var(--ink-secondary)]"
                            }`}
                          >
                            {formatSignedUsd(report.roi.per_review.savings_usd, 3)}
                          </td>
                        </tr>
                        <tr>
                          <td className="py-2.5 pl-5 pr-3 text-[var(--ink-secondary)]">
                            Per PR (all-in)
                          </td>
                          <td className="tabular px-3 py-2.5 text-right font-medium">
                            {formatUsd(report.roi.per_pr.bisect_total_usd, 2)}
                          </td>
                          <td className="tabular px-3 py-2.5 text-right">
                            {formatUsd(report.roi.per_pr.incumbent_usd, 2)}
                          </td>
                          <td
                            className={`tabular py-2.5 pl-3 pr-5 text-right font-medium ${
                              report.roi.per_pr.savings_usd > 0
                                ? "text-[var(--positive)]"
                                : report.roi.per_pr.savings_usd < 0
                                  ? "text-[var(--p1)]"
                                  : "text-[var(--ink-secondary)]"
                            }`}
                          >
                            {formatSignedUsd(report.roi.per_pr.savings_usd, 2)}
                          </td>
                        </tr>
                        <tr>
                          <td className="py-2.5 pl-5 pr-3 text-[var(--ink-secondary)]">
                            Monthly total
                          </td>
                          <td className="tabular px-3 py-2.5 text-right font-medium">
                            {formatUsd(report.roi.monthly.bisect_total_usd, 2)}
                          </td>
                          <td className="tabular px-3 py-2.5 text-right">
                            {formatUsd(report.roi.monthly.incumbent_usd, 2)}
                          </td>
                          <td
                            className={`tabular py-2.5 pl-3 pr-5 text-right font-semibold ${
                              report.roi.monthly.savings_usd > 0
                                ? "text-[var(--positive)]"
                                : report.roi.monthly.savings_usd < 0
                                  ? "text-[var(--p1)]"
                                  : "text-[var(--ink-secondary)]"
                            }`}
                          >
                            {formatSignedUsd(report.roi.monthly.savings_usd, 2)}
                          </td>
                        </tr>
                        <tr>
                          <td className="py-2.5 pl-5 pr-3 text-[var(--ink-secondary)]">
                            Annual total
                          </td>
                          <td className="tabular px-3 py-2.5 text-right font-medium">
                            {formatUsd(report.roi.annual.bisect_total_usd, 0)}
                          </td>
                          <td className="tabular px-3 py-2.5 text-right">
                            {formatUsd(report.roi.annual.incumbent_usd, 0)}
                          </td>
                          <td
                            className={`tabular py-2.5 pl-3 pr-5 text-right font-semibold ${
                              report.roi.annual.savings_usd > 0
                                ? "text-[var(--positive)]"
                                : report.roi.annual.savings_usd < 0
                                  ? "text-[var(--p1)]"
                                  : "text-[var(--ink-secondary)]"
                            }`}
                          >
                            {formatSignedUsd(report.roi.annual.savings_usd, 0)}
                          </td>
                        </tr>
                        <tr>
                          <td className="py-2.5 pl-5 pr-3 text-[var(--ink-secondary)]">
                            Self-hosted BYOK annual savings
                          </td>
                          <td className="tabular px-3 py-2.5 text-right text-[var(--ink-muted)]">
                            $0 fee
                          </td>
                          <td className="tabular px-3 py-2.5 text-right text-[var(--ink-muted)]">
                            —
                          </td>
                          <td
                            className={`tabular py-2.5 pl-3 pr-5 text-right font-medium ${
                              report.roi.annual.self_hosted_savings_usd > 0
                                ? "text-[var(--positive)]"
                                : report.roi.annual.self_hosted_savings_usd < 0
                                  ? "text-[var(--p1)]"
                                  : "text-[var(--ink-secondary)]"
                            }`}
                          >
                            {formatSignedUsd(report.roi.annual.self_hosted_savings_usd, 0)}
                          </td>
                        </tr>
                        <tr>
                          <td className="py-2.5 pl-5 pr-3 text-[var(--ink-secondary)]">
                            Latency avg / P50 / P90
                          </td>
                          <td className="tabular px-3 py-2.5 text-right font-medium">
                            {report.latency.bisect_avg_s}s / {report.latency.bisect_p50_s}s /{" "}
                            {report.latency.bisect_p90_s}s
                          </td>
                          <td className="tabular px-3 py-2.5 text-right">
                            {report.latency.incumbent_avg_s !== null
                              ? `${report.latency.incumbent_avg_s}s / ${report.latency.incumbent_p50_s}s / ${report.latency.incumbent_p90_s}s`
                              : "—"}
                          </td>
                          <td className="tabular py-2.5 pl-3 pr-5 text-right text-[var(--ink-secondary)]">
                            {report.latency.speedup_factor !== null
                              ? `${report.latency.speedup_factor}×`
                              : "—"}
                          </td>
                        </tr>
                      </tbody>
                    </table>
                  </SectionCard>
                </div>

                {/* By-Bucket Breakdown */}
                {report.by_bucket.length > 0 && (
                  <SectionCard
                    title="Breakdown by evaluation bucket"
                    description="Stratified recall, judge outcomes, finding density, and cost across replay buckets."
                    bodyClassName="p-0"
                  >
                    <div className="overflow-x-auto">
                      <table className="w-full border-collapse text-left text-[13px]">
                        <thead>
                          <tr className={tableHeaderRowCompactCls}>
                            <th className="py-2 pl-5 pr-3">Bucket</th>
                            <th className="px-3 py-2 text-right">Cases</th>
                            <th className="px-3 py-2 text-right">Recall</th>
                            <th className="px-3 py-2 text-right">W / T / L</th>
                            <th className="px-3 py-2 text-right">Bisect findings</th>
                            <th className="px-3 py-2 text-right">
                              {report.incumbent_vendor_label} findings
                            </th>
                            <th className="py-2 pl-3 pr-5 text-right">Avg cost</th>
                          </tr>
                        </thead>
                        <tbody className="divide-y divide-[var(--border-hairline)]">
                          {report.by_bucket.map((b) => (
                            <tr key={b.bucket} className={tableRowHoverCls}>
                              <td className="py-2.5 pl-5 pr-3 font-mono text-[12px]">
                                {b.bucket}
                              </td>
                              <td className="tabular px-3 py-2.5 text-right">{b.cases}</td>
                              <td className="tabular px-3 py-2.5 text-right font-medium">
                                {b.avg_recall !== null ? formatPct(b.avg_recall * 100) : "—"}
                              </td>
                              <td className="tabular px-3 py-2.5 text-right text-[12px] text-[var(--ink-secondary)]">
                                {b.judge_wins} / {b.judge_ties} / {b.judge_losses}
                              </td>
                              <td className="tabular px-3 py-2.5 text-right">
                                {b.bisect_findings}
                              </td>
                              <td className="tabular px-3 py-2.5 text-right">
                                {b.incumbent_findings}
                              </td>
                              <td className="tabular py-2.5 pl-3 pr-5 text-right">
                                {formatUsd(b.avg_bisect_cost_usd, 3)}{" "}
                                <span className="text-[11px] text-[var(--ink-muted)]">
                                  vs. {formatUsd(b.avg_incumbent_cost_usd, 2)}
                                </span>
                              </td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  </SectionCard>
                )}
              </PageContainer>
            </>
          ) : null}
        </div>
      )}

      {viewMode === "compare" && selectedExp && (
        <div>
          <TableSectionHeader
            surface="surface"
            title={
              <>
                Comparison cases · <span className="font-mono">{selectedExp}</span>
              </>
            }
            count={
              verdictFilter === "all"
                ? casesTotal || cases.length
                : `${casesTotal} of ${verdictCounts.all}`
            }
            description={`Side-by-side Bisect findings, verifier notes, latency, and cost compared against the ${selectedVendorLabel} baseline.`}
          />

          <div className={toolbarCls}>
            <div className="text-[12.5px] text-[var(--ink-secondary)]">
              Showing{" "}
              <strong className="tabular font-medium text-[var(--ink-primary)]">
                {visibleCases.length}
              </strong>{" "}
              of <span className="tabular">{casesTotal}</span> PR{casesTotal === 1 ? "" : "s"}
            </div>
            <SegmentedControl
              ariaLabel="Filter cases by judge verdict"
              value={verdictFilter}
              options={[
                { value: "all", label: "All", count: verdictCounts.all },
                { value: "candidate", label: "bisect wins", count: verdictCounts.candidate },
                { value: "tie", label: "Ties", count: verdictCounts.tie },
                {
                  value: "baseline",
                  label: `${selectedVendorLabel} wins`,
                  count: verdictCounts.baseline,
                },
              ]}
              onChange={setVerdictFilter}
            />
          </div>

          {casesError && (
            <ErrorBanner
              message={casesError}
              onRetry={() => loadCases(selectedExp, { page: casesPage, verdict: verdictFilter })}
              onDismiss={() => setCasesError(null)}
            />
          )}

          {loadingCases ? (
            <DashboardSkeleton variant="table" label="Loading comparison cases" />
          ) : visibleCases.length === 0 ? (
            <div className="bg-[var(--bg-surface)]">
              <EmptyState
                title={
                  verdictFilter === "all"
                    ? "No comparison cases recorded for this experiment"
                    : "No comparison cases match this verdict filter"
                }
                description={
                  verdictFilter === "all"
                    ? "Run an evaluation pass against a harvested dataset to inspect side-by-side PR outputs."
                    : "Switch the judge verdict filter above to view other evaluated PRs."
                }
                action={
                  verdictFilter !== "all" ? (
                    <button
                      type="button"
                      onClick={() => setVerdictFilter("all")}
                      className={buttonSecondaryCls}
                    >
                      Show all cases
                    </button>
                  ) : undefined
                }
              />
            </div>
          ) : (
            <PageContainer size="full">
              {visibleCases.map((item) => {
                const showDropped = Boolean(openDropped[item.eval_run_id]);
                const caseVendorLabel = item.incumbent_vendor_label || selectedVendorLabel;
                const incFindings = item.incumbent_findings ?? item.greptile_findings;
                const incCost = item.incumbent_cost_usd ?? item.greptile_cost_usd;
                const incLatency = item.incumbent_latency_s ?? item.greptile_latency_s;
                const incRounds = item.incumbent_total_rounds ?? item.greptile_total_rounds;
                const incScore =
                  item.incumbent_confidence_score ?? item.greptile_confidence_score;
                return (
                  <SectionCard
                    key={item.eval_run_id}
                    title={item.pr_title}
                    description={
                      <span className="mt-1 flex flex-col gap-1">
                        <span className="inline-flex flex-wrap items-center gap-2 font-mono text-[12px] text-[var(--ink-muted)]">
                          <a
                            href={githubPrUrl(item.repository, item.pr_number, item.pr_url)}
                            target="_blank"
                            rel="noreferrer"
                            className="inline-flex items-center gap-1 font-medium text-[var(--ink-primary)] hover:text-[var(--accent-ink)]"
                          >
                            {shortRepo(item.repository)} #{item.pr_number}
                            <ExternalLink className="h-3 w-3" />
                          </a>
                          <span>({item.head_sha.slice(0, 7)})</span>
                          <span className="rounded border border-[var(--border-hairline)] bg-[var(--bg-canvas)] px-1.5 py-0.5 font-sans text-[11px] text-[var(--ink-secondary)]">
                            {item.bucket}
                          </span>
                        </span>
                        {(item.kb_docs_loaded.length > 0 || item.stacked_prs.length > 0) && (
                          <span className="inline-flex flex-wrap items-center gap-3 text-[11.5px] text-[var(--ink-muted)]">
                            {item.kb_docs_loaded.length > 0 && (
                              <span className="inline-flex items-center gap-1">
                                <BookOpen className="h-3 w-3 text-[var(--accent)]" />
                                KB: {item.kb_docs_loaded.join(", ")}
                              </span>
                            )}
                            {item.stacked_prs.length > 0 && (
                              <span className="inline-flex flex-wrap items-center gap-1">
                                <GitBranch className="h-3 w-3 text-[var(--accent)]" />
                                Stack:{" "}
                                {item.stacked_prs.map((sp, idx) => (
                                  <Fragment key={sp.number}>
                                    {idx > 0 && ", "}
                                    <a
                                      href={githubPrUrl(item.repository, sp.number)}
                                      target="_blank"
                                      rel="noreferrer"
                                      title={sp.title}
                                      className="text-[var(--accent-ink)] hover:underline"
                                    >
                                      #{sp.number}
                                    </a>{" "}
                                    ({sp.relation})
                                  </Fragment>
                                ))}
                              </span>
                            )}
                          </span>
                        )}
                      </span>
                    }
                    actions={
                      <div className="flex flex-wrap items-center gap-2 text-[12px]">
                        {verdictBadge(item.judge_verdict, caseVendorLabel)}
                        {item.recall_score !== null && (
                          <span className="tabular rounded border border-[var(--border-hairline)] bg-[var(--bg-canvas)] px-2 py-0.5 text-[11.5px] font-medium">
                            Recall {formatPct(item.recall_score * 100)}
                          </span>
                        )}
                        {item.extra_likely_real_bugs > 0 && (
                          <span className="rounded bg-teal-50 px-2 py-0.5 text-[11.5px] font-medium text-teal-800 ring-1 ring-teal-200">
                            +{item.extra_likely_real_bugs} extra real
                          </span>
                        )}
                        <span
                          className="tabular font-mono text-[11.5px] text-[var(--ink-muted)]"
                          title={`Bisect wall-clock latency and cost vs. ${caseVendorLabel}`}
                        >
                          {item.latency_s}s
                          {incLatency !== null && incLatency !== undefined
                            ? ` (vs. ${incLatency}s)`
                            : ""}{" "}
                          · {formatUsd(item.cost_usd, 2)}
                          {incCost !== null && incCost !== undefined
                            ? ` (vs. ~${formatUsd(incCost, 2)})`
                            : ""}
                          {item.cache_hit_pct !== null
                            ? ` · ${formatPct(item.cache_hit_pct)} cache`
                            : ""}
                        </span>
                      </div>
                    }
                    bodyClassName="p-0"
                    footer={
                      item.judge_summary ? (
                        <span className="text-[12.5px] text-[var(--ink-secondary)]">
                          <strong className="font-medium text-[var(--ink-primary)]">
                            Judge note:
                          </strong>{" "}
                          {item.judge_summary}
                        </span>
                      ) : undefined
                    }
                  >
                    <div className="grid grid-cols-1 divide-y divide-[var(--border-hairline)] lg:grid-cols-2 lg:divide-x lg:divide-y-0">
                      <div className="p-5">
                        <div className="mb-3 flex items-center justify-between">
                          <h3 className="text-[12.5px] font-semibold text-[var(--accent-ink)]">
                            bisect ({item.bisect_findings.length} finding
                            {item.bisect_findings.length === 1 ? "" : "s"})
                          </h3>
                          <div className="flex flex-wrap items-center gap-2 font-mono text-[11.5px] text-[var(--ink-secondary)]">
                            <span className="text-[var(--ink-muted)]">
                              {item.latency_s}s · {formatUsd(item.cost_usd, 2)}
                            </span>
                            {item.confidence_score !== null && (
                              <span>Score {item.confidence_score}/5</span>
                            )}
                          </div>
                        </div>
                        {item.bisect_findings.length === 0 ? (
                          <p className="text-[12.5px] text-[var(--ink-muted)]">No issues raised.</p>
                        ) : (
                          <ul className="space-y-3">
                            {item.bisect_findings.map((f, i) => (
                              <li
                                key={i}
                                className="rounded border border-[var(--border-hairline)] bg-[var(--bg-canvas)]/40 p-3 text-[12.5px]"
                              >
                                <div className="flex flex-wrap items-center justify-between gap-2">
                                  <SeverityBadge severity={f.severity} />
                                  {f.kb_doc_path && (
                                    <span className="font-mono text-[10.5px] text-[var(--ink-muted)]">
                                      {f.kb_doc_path}
                                    </span>
                                  )}
                                </div>
                                <div className="mt-1.5 font-medium text-[var(--ink-primary)]">
                                  {f.title}
                                </div>
                                <div className="font-mono text-[11px] text-[var(--ink-muted)]">
                                  {f.path}
                                  {f.start_line ? `:${f.start_line}` : ""}
                                  {f.end_line && f.end_line !== f.start_line
                                    ? `-${f.end_line}`
                                    : ""}
                                </div>
                                <p className="mt-1.5 whitespace-pre-wrap text-[#1d2939]">
                                  {f.body}
                                </p>
                                {f.suggested_fix && (
                                  <p className="mt-2 whitespace-pre-wrap text-[12px] text-[var(--ink-primary)]">
                                    <span className="font-medium text-[var(--ink-secondary)]">
                                      Fix:{" "}
                                    </span>
                                    {f.suggested_fix}
                                  </p>
                                )}
                                {f.verification_note && (
                                  <details className="mt-2 border-t border-[var(--border-hairline)] pt-1.5 text-[11.5px] text-[var(--ink-secondary)]">
                                    <summary className="cursor-pointer select-none font-medium text-[var(--ink-muted)] hover:text-[var(--ink-primary)]">
                                      How this was verified
                                    </summary>
                                    <p className="mt-1 whitespace-pre-wrap italic">
                                      {f.verification_note}
                                    </p>
                                  </details>
                                )}
                              </li>
                            ))}
                          </ul>
                        )}
                        {item.dropped_findings.length > 0 && (
                          <div className="mt-3">
                            <button
                              type="button"
                              aria-expanded={showDropped}
                              onClick={() =>
                                setOpenDropped((prev) => ({
                                  ...prev,
                                  [item.eval_run_id]: !prev[item.eval_run_id],
                                }))
                              }
                              className="inline-flex cursor-pointer items-center gap-1 text-[11.5px] font-medium text-[var(--ink-muted)] hover:text-[var(--ink-primary)]"
                            >
                              {showDropped ? (
                                <ChevronDown className="h-3.5 w-3.5" />
                              ) : (
                                <ChevronRight className="h-3.5 w-3.5" />
                              )}
                              {item.dropped_findings.length} dropped by Pass 2 verifier
                            </button>
                            {showDropped && (
                              <ul className="mt-2 space-y-2">
                                {item.dropped_findings.map((d, idx) => (
                                  <li
                                    key={idx}
                                    className="rounded border border-dashed border-[var(--border-strong)] p-2.5 text-[11.5px] text-[var(--ink-secondary)]"
                                  >
                                    <div className="font-medium text-[var(--ink-primary)]">
                                      [{d.finding.severity}] {d.finding.title}{" "}
                                      <span className="font-mono text-[10.5px] text-[var(--ink-muted)]">
                                        ({d.finding.path})
                                      </span>
                                    </div>
                                    <div className="mt-0.5">Drop reason: {d.drop_reason}</div>
                                  </li>
                                ))}
                              </ul>
                            )}
                          </div>
                        )}
                      </div>

                      <div className="p-5">
                        <div className="mb-3 flex items-center justify-between">
                          <h3 className="text-[12.5px] font-semibold text-[var(--ink-secondary)]">
                            {caseVendorLabel} baseline ({incFindings.length} finding
                            {incFindings.length === 1 ? "" : "s"})
                          </h3>
                          <div className="flex flex-wrap items-center gap-2 font-mono text-[11.5px] text-[var(--ink-muted)]">
                            <span>
                              {incLatency !== null && incLatency !== undefined
                                ? `${incLatency}s · `
                                : ""}
                              {incCost !== null && incCost !== undefined
                                ? `est. ${formatUsd(incCost, 2)}`
                                : ""}
                              {incRounds && incRounds > 1
                                ? ` (${incRounds} rounds / ~${formatUsd(
                                    (incCost ?? 1) * incRounds,
                                    0
                                  )} PR)`
                                : ""}
                            </span>
                            {incScore !== null && incScore !== undefined && (
                              <span>Score {incScore}/5</span>
                            )}
                          </div>
                        </div>
                        {incFindings.length === 0 ? (
                          <p className="text-[12.5px] text-[var(--ink-muted)]">No issues raised.</p>
                        ) : (
                          <ul className="space-y-3">
                            {incFindings.map((f, i) => (
                              <li
                                key={i}
                                className="rounded border border-[var(--border-hairline)] p-3 text-[12.5px]"
                              >
                                <div className="flex flex-wrap items-center justify-between gap-2">
                                  <SeverityBadge severity={f.severity} />
                                  {f.status && (
                                    <span className="rounded bg-[var(--bg-canvas)] px-1.5 py-0.5 text-[10.5px] font-medium text-[var(--ink-secondary)] ring-1 ring-[var(--border-hairline)]">
                                      {f.status}
                                    </span>
                                  )}
                                </div>
                                <div className="mt-1.5 font-medium text-[var(--ink-primary)]">
                                  {f.title}
                                </div>
                                <div className="font-mono text-[11px] text-[var(--ink-muted)]">
                                  {f.path}
                                  {f.start_line ? `:${f.start_line}` : ""}
                                </div>
                                <p className="mt-1.5 whitespace-pre-wrap text-[#1d2939]">
                                  {f.body}
                                </p>
                                {f.replies && f.replies.length > 0 && (
                                  <div className="mt-2 space-y-1 border-t border-[var(--border-hairline)] pt-1.5 text-[11.5px] text-[var(--ink-secondary)]">
                                    {f.replies.slice(0, 3).map((rep, ri) => (
                                      <div key={ri}>
                                        <span className="font-mono font-medium">
                                          @{rep.author}
                                        </span>
                                        {rep.disposition ? ` (${rep.disposition})` : ""}:{" "}
                                        {(rep.body || "").slice(0, 220)}
                                      </div>
                                    ))}
                                  </div>
                                )}
                              </li>
                            ))}
                          </ul>
                        )}
                      </div>
                    </div>
                  </SectionCard>
                );
              })}
              {casesTotal > EVAL_PAGE_SIZE && (
                <div className="mt-4 overflow-hidden rounded-lg border border-[var(--border-hairline)]">
                  <Pagination
                    page={casesPage}
                    pageSize={EVAL_PAGE_SIZE}
                    total={casesTotal}
                    itemLabel="cases"
                    onPageChange={setCasesPage}
                  />
                </div>
              )}
            </PageContainer>
          )}
        </div>
      )}

      {viewMode === "blind" && selectedExp && (
        <div>
          <TableSectionHeader
            surface="surface"
            title={
              <>
                Blinded A/B bake-off · <span className="font-mono">{selectedExp}</span>
              </>
            }
            count={pairsTotal || pairs.length}
            description={
              !trimmedVoter ? (
                "Enter a voter handle above to load anonymized A/B review pairs."
              ) : trimmedVoter !== debouncedVoter ? (
                <>
                  Updating anonymized A/B assignments for{" "}
                  <strong className="font-medium text-[var(--ink-primary)]">{trimmedVoter}</strong>…
                </>
              ) : (
                <>
                  Sides A and B are anonymized and randomized independently for{" "}
                  <strong className="font-medium text-[var(--ink-primary)]">
                    {debouncedVoter}
                  </strong>
                  . Votes stay hidden while scoring.
                </>
              )
            }
          />

          {pairsError && (
            <ErrorBanner
              message={pairsError}
              onRetry={() => loadPairs(selectedExp, debouncedVoter, pairsPage)}
              onDismiss={() => setPairsError(null)}
            />
          )}

          {voteError && (
            <ErrorBanner message={voteError} onDismiss={() => setVoteError(null)} />
          )}

          {loadingPairs ? (
            <DashboardSkeleton variant="table" label="Loading blinded review pairs" />
          ) : pairs.length === 0 ? (
            <div className="bg-[var(--bg-surface)]">
              <EmptyState
                title={
                  debouncedVoter
                    ? "No blinded pairs available for this experiment"
                    : "Enter a voter handle to start scoring"
                }
                description={
                  debouncedVoter
                    ? "Select another experiment above or verify that this experiment has paired baseline runs."
                    : "Type your GitHub login in the Voter field in the page header to generate deterministic A/B assignments."
                }
              />
            </div>
          ) : (
            <PageContainer size="full">
              {pairs.map((pair) => (
                <SectionCard
                  key={pair.eval_run_id}
                  title={pair.pr_title}
                  description={
                    <span className="inline-flex flex-wrap items-center gap-2 font-mono text-[12px] text-[var(--ink-muted)]">
                      <span>
                        {shortRepo(pair.repository)} #{pair.pr_number} ({pair.head_sha.slice(0, 7)})
                      </span>
                      <a
                        href={`${githubPrUrl(pair.repository, pair.pr_number, pair.pr_url)}/files`}
                        target="_blank"
                        rel="noreferrer"
                        title="Opens Files changed on GitHub; avoid the Conversation tab while scoring blind"
                        className="inline-flex items-center gap-1 font-sans text-[11.5px] font-medium text-[var(--accent-ink)] hover:underline"
                      >
                        View diff
                        <ExternalLink className="h-3 w-3" />
                      </a>
                    </span>
                  }
                  actions={
                    <div className="flex items-center gap-2 text-[12px]">
                      <span className="rounded border border-[var(--border-hairline)] bg-[var(--bg-canvas)] px-2 py-0.5 text-[var(--ink-secondary)]">
                        {pair.bucket}
                      </span>
                      {pair.already_voted && (
                        <span className="inline-flex items-center gap-1 font-medium text-[var(--positive)]">
                          <Check className="h-3.5 w-3.5" /> Saved
                        </span>
                      )}
                    </div>
                  }
                  bodyClassName="p-0"
                  footer={
                    <div className="flex flex-wrap items-center justify-between gap-3">
                      <input
                        type="text"
                        placeholder="Optional grading note"
                        value={notesById[pair.eval_run_id] || ""}
                        onChange={(e) =>
                          setNotesById({ ...notesById, [pair.eval_run_id]: e.target.value })
                        }
                        className={`min-w-[240px] flex-1 ${inputCls}`}
                      />
                      <div className="flex gap-2">
                        {(
                          [
                            ["A", "Prefer A"],
                            ["tie", "Tie"],
                            ["B", "Prefer B"],
                          ] as const
                        ).map(([val, label]) => (
                          <button
                            key={val}
                            type="button"
                            disabled={
                              savingId === pair.eval_run_id ||
                              !debouncedVoter ||
                              trimmedVoter !== debouncedVoter
                            }
                            onClick={() => vote(pair.eval_run_id, val)}
                            className={`${buttonSecondaryCls} hover:border-[var(--accent)] hover:text-[var(--accent-ink)]`}
                          >
                            {label}
                          </button>
                        ))}
                      </div>
                    </div>
                  }
                >
                  <div className="grid grid-cols-1 divide-y divide-[var(--border-hairline)] lg:grid-cols-2 lg:divide-x lg:divide-y-0">
                    {(["A", "B"] as const).map((side) => {
                      const list = side === "A" ? pair.review_a : pair.review_b;
                      return (
                        <div key={side} className="p-5">
                          <h3 className="mb-3 text-[12.5px] font-semibold text-[var(--ink-secondary)]">
                            Review {side} ({list.length} findings)
                          </h3>
                          {list.length === 0 ? (
                            <p className="text-[12.5px] text-[var(--ink-muted)]">
                              No issues raised.
                            </p>
                          ) : (
                            <ul className="space-y-3">
                              {list.map((f, i) => (
                                <li
                                  key={i}
                                  className="rounded border border-[var(--border-hairline)] p-3 text-[12.5px]"
                                >
                                  <SeverityBadge severity={f.severity} />
                                  <div className="mt-1.5 font-medium">{f.title}</div>
                                  <div className="font-mono text-[11px] text-[var(--ink-muted)]">
                                    {f.path}
                                    {f.start_line ? `:${f.start_line}` : ""}
                                  </div>
                                  <p className="mt-1.5 whitespace-pre-wrap text-[#1d2939]">
                                    {f.body}
                                  </p>
                                </li>
                              ))}
                            </ul>
                          )}
                        </div>
                      );
                    })}
                  </div>
                </SectionCard>
              ))}
              {pairsTotal > EVAL_PAGE_SIZE && (
                <div className="mt-4 overflow-hidden rounded-lg border border-[var(--border-hairline)]">
                  <Pagination
                    page={pairsPage}
                    pageSize={EVAL_PAGE_SIZE}
                    total={pairsTotal}
                    itemLabel="pairs"
                    onPageChange={setPairsPage}
                  />
                </div>
              )}
            </PageContainer>
          )}
        </div>
      )}
    </div>
  );
}
