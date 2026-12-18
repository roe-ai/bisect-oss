"use client";

import {
  BookOpen,
  Check,
  ChevronDown,
  ChevronRight,
  ExternalLink,
  FlaskConical,
  GitBranch,
} from "lucide-react";
import { Fragment, useCallback, useEffect, useMemo, useRef, useState } from "react";

import { useAuth } from "@/components/auth-context";
import { DashboardSkeleton } from "@/components/loading";
import { SeverityBadge } from "@/components/severity-badge";
import {
  buttonSecondaryCls,
  EmptyState,
  ErrorBanner,
  inputCls,
  PageContainer,
  PageHeader,
  SectionCard,
  SegmentedControl,
  TableSectionHeader,
  tableHeaderRowCls,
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
import type { BlindPair, EvalComparisonCase, EvalExperiment } from "@/lib/types";
import { useDebouncedValue } from "@/lib/use-live-poll";

function verdictBadge(verdict: EvalComparisonCase["judge_verdict"]) {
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
        Greptile win
      </span>
    );
  }
  return null;
}

export default function BacktestsPage() {
  const [experiments, setExperiments] = useState<EvalExperiment[]>([]);
  const [loadingExperiments, setLoadingExperiments] = useState(true);
  const [experimentsLoaded, setExperimentsLoaded] = useState(false);
  const [experimentsError, setExperimentsError] = useState<string | null>(null);
  const [selectedExp, setSelectedExp] = useState("");
  const [viewMode, setViewMode] = useState<"compare" | "blind">("compare");
  const [cases, setCases] = useState<EvalComparisonCase[]>([]);
  const [loadingCases, setLoadingCases] = useState(false);
  const [casesError, setCasesError] = useState<string | null>(null);
  const [openDropped, setOpenDropped] = useState<Record<number, boolean>>({});
  const [verdictFilter, setVerdictFilter] = useState<"all" | "candidate" | "tie" | "baseline">("all");
  const { auth } = useAuth();
  // Default the blind-eval voter to the signed-in GitHub user until they type a different handle.
  const [voterInput, setVoter] = useState<string | null>(null);
  const voter = voterInput ?? auth?.user?.login ?? "";
  const [pairs, setPairs] = useState<BlindPair[]>([]);
  const [loadingPairs, setLoadingPairs] = useState(false);
  const [pairsError, setPairsError] = useState<string | null>(null);
  const [notesById, setNotesById] = useState<Record<number, string>>({});
  const [savingId, setSavingId] = useState<number | null>(null);
  const [voteError, setVoteError] = useState<string | null>(null);

  const trimmedVoter = voter.trim();
  const debouncedVoter = useDebouncedValue(trimmedVoter, 250);

  const experimentsCtrlRef = useRef<AbortController | null>(null);
  const experimentsReqIdRef = useRef(0);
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
    apiFetch<{ items: EvalExperiment[] }>("/api/evals/experiments", { signal: ctrl.signal })
      .then((res) => {
        if (ctrl.signal.aborted || reqId !== experimentsReqIdRef.current) return;
        setExperiments(res.items);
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

  const loadCases = useCallback((experimentName: string) => {
    casesCtrlRef.current?.abort();
    casesCtrlRef.current = null;
    const reqId = ++casesReqIdRef.current;

    if (!experimentName) {
      setCases([]);
      setCasesError(null);
      setLoadingCases(false);
      return;
    }

    const ctrl = new AbortController();
    casesCtrlRef.current = ctrl;
    setLoadingCases(true);
    setCasesError(null);
    apiFetch<{ items: EvalComparisonCase[] }>(
      `/api/evals/experiments/${encodeURIComponent(experimentName)}/cases`,
      { signal: ctrl.signal }
    )
      .then((res) => {
        if (ctrl.signal.aborted || reqId !== casesReqIdRef.current) return;
        setCases(res.items);
        setCasesError(null);
      })
      .catch((err) => {
        if (isAbortError(err) || ctrl.signal.aborted || reqId !== casesReqIdRef.current) {
          return;
        }
        setCases([]);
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
  }, []);

  useEffect(() => {
    loadCases(selectedExp);
    return () => {
      casesReqIdRef.current += 1;
      casesCtrlRef.current?.abort();
      casesCtrlRef.current = null;
    };
  }, [selectedExp, loadCases]);

  const loadPairs = useCallback((experimentName: string, voterLogin: string) => {
    pairsCtrlRef.current?.abort();
    pairsCtrlRef.current = null;
    const reqId = ++pairsReqIdRef.current;
    const normalizedVoter = voterLogin.trim();

    setVoteError(null);
    if (!experimentName || !normalizedVoter) {
      setPairs([]);
      setPairsError(null);
      setLoadingPairs(false);
      return;
    }

    const ctrl = new AbortController();
    pairsCtrlRef.current = ctrl;
    setLoadingPairs(true);
    setPairsError(null);
    apiFetch<{ items: BlindPair[] }>(
      `/api/evals/blind/${encodeURIComponent(experimentName)}?voter_login=${encodeURIComponent(normalizedVoter)}`,
      { signal: ctrl.signal }
    )
      .then((res) => {
        if (ctrl.signal.aborted || reqId !== pairsReqIdRef.current) return;
        setPairs(res.items);
        setPairsError(null);
      })
      .catch((err) => {
        if (isAbortError(err) || ctrl.signal.aborted || reqId !== pairsReqIdRef.current) {
          return;
        }
        setPairs([]);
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
      setPairsError(null);
      setVoteError(null);
      setLoadingPairs(false);
      return;
    }
    loadPairs(selectedExp, debouncedVoter);
    return () => {
      pairsReqIdRef.current += 1;
      pairsCtrlRef.current?.abort();
      pairsCtrlRef.current = null;
    };
  }, [viewMode, selectedExp, debouncedVoter, loadPairs]);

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

  const verdictCounts = useMemo(() => {
    let candidate = 0;
    let tie = 0;
    let baseline = 0;
    for (const c of cases) {
      if (c.judge_verdict === "candidate") candidate++;
      else if (c.judge_verdict === "tie") tie++;
      else if (c.judge_verdict === "baseline") baseline++;
    }
    return { candidate, tie, baseline };
  }, [cases]);

  const visibleCases =
    verdictFilter === "all" ? cases : cases.filter((c) => c.judge_verdict === verdictFilter);

  return (
    <div className="min-h-full bg-[var(--bg-canvas)]">
      <PageHeader
        title="Backtests"
        subtitle="Ablation scorecards, side-by-side diffs vs. Greptile, and blinded human bake-off"
        actions={
          <>
            <SegmentedControl
              ariaLabel="Backtest view mode"
              value={viewMode}
              options={[
                { value: "compare", label: "Side-by-side vs. Greptile" },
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
          description="Select an experiment row to inspect per-PR comparisons or score blinded A/B review pairs."
        />

        {loadingExperiments && !experimentsLoaded ? (
          <DashboardSkeleton variant="table" label="Loading backtest experiments" />
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full border-collapse text-left text-[13px]">
              <thead>
                <tr className={tableHeaderRowCls}>
                  <th className="py-2.5 pl-6 pr-3">Experiment</th>
                  <th className="px-3 py-2.5">Ablation</th>
                  <th className="px-3 py-2.5">Model</th>
                  <th className="px-3 py-2.5 text-right">Cases</th>
                  <th className="px-3 py-2.5 text-right">Recall</th>
                  <th className="px-3 py-2.5 text-right">W / T / L</th>
                  <th className="px-3 py-2.5 text-right">Extra real</th>
                  <th className="px-3 py-2.5 text-right">FP hits</th>
                  <th className="px-3 py-2.5 text-right">Findings/PR</th>
                  <th className="px-3 py-2.5 text-right">Cache</th>
                  <th className="px-3 py-2.5 text-right">Avg cost</th>
                  <th className="py-2.5 pl-3 pr-6 text-right">Avg latency</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[var(--border-hairline)]">
                {experiments.length === 0 && (
                  <tr>
                    <td colSpan={12} className="p-0">
                      <EmptyState
                        icon={<FlaskConical className="h-4 w-4" />}
                        title="No backtest runs saved yet"
                        description="Harvest a replay dataset and run an ablation experiment from the CLI."
                        action={
                          <pre className="max-w-full overflow-x-auto rounded-md border border-[var(--border-hairline)] bg-[var(--bg-canvas)] px-3.5 py-2.5 text-left font-mono text-[11.5px] text-[var(--ink-primary)]">
{`uv run bisect eval-harvest --dataset v1-60pr --repo <repo-name>
uv run bisect eval-run --dataset v1-60pr --experiment baseline-a4 --ablation A4 --limit 10`}
                          </pre>
                        }
                      />
                    </td>
                  </tr>
                )}
                {experiments.map((exp) => (
                  <tr
                    key={exp.experiment_name}
                    onClick={() => setSelectedExp(exp.experiment_name)}
                    className={`${tableRowHoverCls} cursor-pointer ${
                      selectedExp === exp.experiment_name ? "bg-[var(--accent-soft)]/50" : ""
                    }`}
                  >
                    <td className="py-3 pl-6 pr-3 font-medium text-[var(--ink-primary)]">
                      {exp.experiment_name}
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
                    <td className="tabular px-3 py-3 text-right">
                      {exp.avg_cache_hit_pct !== null && exp.avg_cache_hit_pct !== undefined
                        ? formatPct(exp.avg_cache_hit_pct)
                        : "—"}
                    </td>
                    <td
                      className="tabular px-3 py-3 text-right"
                      title="Gemini API-equivalent review cost vs. Greptile Base estimate ($1.00/credit)"
                    >
                      <div>{formatUsd(exp.avg_cost_usd, 2)}</div>
                      {exp.avg_greptile_cost_usd !== null &&
                        exp.avg_greptile_cost_usd !== undefined && (
                          <div className="text-[11px] text-[var(--ink-muted)]">
                            vs. ~{formatUsd(exp.avg_greptile_cost_usd, 2)}
                          </div>
                        )}
                    </td>
                    <td
                      className="tabular py-3 pl-3 pr-6 text-right"
                      title="Average wall-clock review time vs. Greptile trigger-to-post time"
                    >
                      <div>{exp.avg_latency_s.toFixed(1)}s</div>
                      {exp.avg_greptile_latency_s !== null &&
                        exp.avg_greptile_latency_s !== undefined && (
                          <div className="text-[11px] text-[var(--ink-muted)]">
                            vs. {exp.avg_greptile_latency_s.toFixed(1)}s
                          </div>
                        )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}

        {experiments.length > 0 && (
          <div className="border-t border-[var(--border-hairline)] bg-[var(--bg-canvas)] px-6 py-2.5 text-[12px] text-[var(--ink-secondary)]">
            <strong className="font-medium text-[var(--ink-primary)]">Judge note:</strong> In pre-
            <code className="font-mono text-[11.5px]">v4</code> runs (
            <code className="font-mono text-[11.5px]">a4</code>,{" "}
            <code className="font-mono text-[11.5px]">v2</code>,{" "}
            <code className="font-mono text-[11.5px]">v3</code>), Greptile&apos;s historical
            baseline still included follow-up reviewer/author replies (e.g. &ldquo;Fixed.&rdquo;),
            resolution status, and vendor links, which biased close head-to-head ties toward
            Greptile because replayed Bisect comments have no past replies.{" "}
            <code className="font-mono text-[11.5px]">v4</code> and newer runs strip replies and
            vendor markers so both sides are judged strictly on post-time output.
          </div>
        )}
      </section>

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
                ? cases.length
                : `${visibleCases.length} of ${cases.length}`
            }
            description="Side-by-side Bisect findings, verifier notes, latency, and cost compared against the Greptile baseline."
          />

          <div className={toolbarCls}>
            <div className="text-[12.5px] text-[var(--ink-secondary)]">
              Showing{" "}
              <strong className="tabular font-medium text-[var(--ink-primary)]">
                {visibleCases.length}
              </strong>{" "}
              of <span className="tabular">{cases.length}</span> PR{cases.length === 1 ? "" : "s"}
            </div>
            <SegmentedControl
              ariaLabel="Filter cases by judge verdict"
              value={verdictFilter}
              options={[
                { value: "all", label: "All", count: cases.length },
                { value: "candidate", label: "bisect wins", count: verdictCounts.candidate },
                { value: "tie", label: "Ties", count: verdictCounts.tie },
                { value: "baseline", label: "Greptile wins", count: verdictCounts.baseline },
              ]}
              onChange={setVerdictFilter}
            />
          </div>

          {casesError && (
            <ErrorBanner
              message={casesError}
              onRetry={() => loadCases(selectedExp)}
              onDismiss={() => setCasesError(null)}
            />
          )}

          {loadingCases ? (
            <DashboardSkeleton variant="table" label="Loading comparison cases" />
          ) : visibleCases.length === 0 ? (
            <div className="bg-[var(--bg-surface)]">
              <EmptyState
                title={
                  cases.length === 0
                    ? "No comparison cases recorded for this experiment"
                    : "No comparison cases match this verdict filter"
                }
                description={
                  cases.length === 0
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
                        {verdictBadge(item.judge_verdict)}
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
                          title="bisect wall-clock latency, Gemini API-equivalent cost, and cache hit rate"
                        >
                          {item.latency_s}s
                          {item.greptile_latency_s !== null &&
                          item.greptile_latency_s !== undefined
                            ? ` (vs. ${item.greptile_latency_s}s)`
                            : ""}{" "}
                          · {formatUsd(item.cost_usd, 2)}
                          {item.greptile_cost_usd !== null && item.greptile_cost_usd !== undefined
                            ? ` (vs. ~${formatUsd(item.greptile_cost_usd, 2)})`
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
                            Greptile baseline ({item.greptile_findings.length} finding
                            {item.greptile_findings.length === 1 ? "" : "s"})
                          </h3>
                          <div className="flex flex-wrap items-center gap-2 font-mono text-[11.5px] text-[var(--ink-muted)]">
                            <span>
                              {item.greptile_latency_s !== null &&
                              item.greptile_latency_s !== undefined
                                ? `${item.greptile_latency_s}s · `
                                : ""}
                              {item.greptile_cost_usd !== null &&
                              item.greptile_cost_usd !== undefined
                                ? `est. ${formatUsd(item.greptile_cost_usd, 2)}`
                                : ""}
                              {item.greptile_total_rounds && item.greptile_total_rounds > 1
                                ? ` (${item.greptile_total_rounds} rounds / ~${formatUsd(
                                    (item.greptile_cost_usd ?? 1) * item.greptile_total_rounds,
                                    0
                                  )} PR)`
                                : ""}
                            </span>
                            {item.greptile_confidence_score !== null && (
                              <span>Score {item.greptile_confidence_score}/5</span>
                            )}
                          </div>
                        </div>
                        {item.greptile_findings.length === 0 ? (
                          <p className="text-[12.5px] text-[var(--ink-muted)]">No issues raised.</p>
                        ) : (
                          <ul className="space-y-3">
                            {item.greptile_findings.map((f, i) => (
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
            count={pairs.length}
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
              onRetry={() => loadPairs(selectedExp, debouncedVoter)}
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
                            <p className="text-[12.5px] text-[var(--ink-muted)]">No issues raised.</p>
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
            </PageContainer>
          )}
        </div>
      )}
    </div>
  );
}
