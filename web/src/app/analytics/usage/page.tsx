"use client";

import {
  AlertTriangle,
  ArrowUpRight,
  BookOpen,
  Clock,
  Coins,
  ExternalLink,
  Gauge,
  GitPullRequest,
  RefreshCw,
} from "lucide-react";
import Link from "next/link";
import { useEffect, useMemo, useRef, useState } from "react";
import {
  Area,
  Bar,
  CartesianGrid,
  Cell,
  ComposedChart,
  Line,
  LineChart,
  ReferenceLine,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";

import { useAuth } from "@/components/auth-context";
import { COST_SEGMENT_COLORS, CostMixBar } from "@/components/cost-mix-bar";
import { FilterBar } from "@/components/filter-bar";
import { DashboardSkeleton, RevalidatingPill } from "@/components/loading";
import { ConfidencePill, ModelPill, ProviderBadge, StatusBadge } from "@/components/severity-badge";
import {
  buttonSecondaryCls,
  buttonSecondarySmCls,
  ErrorBanner,
  kpiStripCellCls,
  PageTabs,
  type PageTabItem,
  Pagination,
  SegmentedControl,
  TableSectionHeader,
  tableHeaderRowCls,
  tableHeaderRowCompactCls,
  tableRowHoverCls,
} from "@/components/ui";
import {
  apiFetchCached,
  DEFAULT_FILTERS,
  filtersToSearchParams,
  formatBucketLabel,
  formatInt,
  formatPct,
  formatQuotaPct,
  formatTokens,
  formatUsd,
  formatUsdCompact,
  getCachedApiEntry,
  getLlmProviderMeta,
  githubCommitUrl,
  githubPrUrl,
  githubUserUrl,
  inferModelProvider,
  invalidateApiCache,
  LLM_PROVIDERS,
  type LlmProviderKey,
  safeGithubUrl,
  semanticFilterCacheKey,
  shortRepo,
} from "@/lib/api";
import {
  formatLocalDailyHour,
  formatLocalDateTime,
  formatLocalDateTimeFull,
  formatLocalTime,
} from "@/lib/time";
import type { FilterState, UsageCliTimelineRun, UsageResponse } from "@/lib/types";

type BillingScope = "all" | "reviews" | "cli" | "kb";
type SpendChartMode = "source" | "tokens" | "cumulative" | "avg" | "cli";
type CliChartMode = "per_run" | "weekly" | "burst5h" | "cumulative";
type CliEffChartMode = "speed" | "cache" | "effort";
type CacheChartMode = "rate" | "savings";
type KbChartMode = "spend" | "cumulative" | "snapshots";
type DrilldownTab = "prs" | "runs";

function barTone(pct: number | null): string {
  if (pct === null) return "#0f766e";
  if (pct >= 95) return "#b42318";
  if (pct >= 75) return "#d97706";
  return "#0f766e";
}

function cliBarTone(pct: number | null): string {
  if (pct === null) return "#fe661a";
  if (pct >= 95) return "#b42318";
  if (pct >= 75) return "#d97706";
  return "#fe661a";
}

function effortBarColor(level: string | null | undefined): string {
  const normalized = (level || "").toLowerCase();
  if (normalized === "high" || normalized === "xhigh") return "#c2410c";
  if (normalized === "medium") return "#fe661a";
  if (normalized === "low") return "#0f766e";
  return "#98a2b3";
}

function formatAxisUsd(v: number): string {
  if (v === 0) return "$0";
  if (v < 1) return `$${v.toFixed(2)}`;
  if (v < 10) return `$${v.toFixed(1)}`;
  return `$${Math.round(v)}`;
}

function formatAxisPct(v: number): string {
  if (v === 0) return "0%";
  if (v < 1) return `${v.toFixed(1)}%`;
  if (v < 10) return `${v.toFixed(1).replace(/\.0$/, "")}%`;
  return `${Math.round(v)}%`;
}

function formatDurationShort(seconds: number | null | undefined): string {
  if (seconds == null || Number.isNaN(seconds)) return "—";
  const rounded = Math.round(seconds);
  if (rounded < 60) return `${rounded}s`;
  const mins = Math.floor(rounded / 60);
  const secs = rounded % 60;
  return secs > 0 ? `${mins}m ${secs}s` : `${mins}m`;
}

function formatCalibrationSource(source: string | null | undefined): string {
  if (!source) return "auto-calibrated";
  if (source === "isolated") return "isolated run measurement";
  if (source === "window_settled") return "settled window";
  if (source === "window_live") return "live window estimate";
  return source.replace(/_/g, " ");
}

function trimLeadingZeroSeries<T>(items: T[], isActive: (item: T) => boolean): T[] {
  if (items.length <= 3) return items;
  const firstActive = items.findIndex(isActive);
  if (firstActive <= 1) return items;
  return items.slice(Math.max(0, firstActive - 1));
}

function compactRunTick(label: string): string {
  const hashIdx = label.lastIndexOf("#");
  if (hashIdx >= 0 && label.length > 12) {
    return label.slice(hashIdx);
  }
  return label;
}

function DualCostCell({
  apiRuns,
  cliRuns,
  apiUsd,
  cliWeeklyPct,
  cli5hPct,
  cliEquivUsd,
  primary = false,
}: {
  apiRuns: number;
  cliRuns: number;
  apiUsd: number | null | undefined;
  cliWeeklyPct: number | null | undefined;
  cli5hPct?: number | null | undefined;
  cliEquivUsd?: number | null | undefined;
  primary?: boolean;
}) {
  const { agyEnabled } = useAuth();
  const effectiveCliRuns = agyEnabled ? cliRuns : 0;
  const cliTooltip =
    effectiveCliRuns > 0
      ? [
          cliWeeklyPct != null ? `${formatQuotaPct(cliWeeklyPct)} of weekly CLI limit` : "Included in CLI plan",
          cli5hPct != null ? `${formatQuotaPct(cli5hPct)} of 5h limit` : null,
          cliEquivUsd && cliEquivUsd > 0 ? `~${formatUsdCompact(cliEquivUsd)} API-equiv ref` : null,
        ]
          .filter(Boolean)
          .join(" · ")
      : undefined;

  if (apiRuns === 0 && effectiveCliRuns > 0) {
    return (
      <span
        className={`${primary ? "font-medium" : ""} text-[var(--accent-ink)]`}
        title={cliTooltip}
      >
        {cliWeeklyPct != null ? formatQuotaPct(cliWeeklyPct, "% wk") : "CLI plan"}
      </span>
    );
  }
  if (apiRuns > 0 && effectiveCliRuns > 0) {
    return (
      <div title={cliTooltip}>
        <div className={primary ? "font-medium text-[var(--ink-primary)]" : ""}>
          {formatUsdCompact(apiUsd)}
        </div>
        <div className="text-[11px] font-normal text-[var(--accent-ink)]">
          +{cliWeeklyPct != null ? formatQuotaPct(cliWeeklyPct, "% wk") : `${effectiveCliRuns} CLI`}
        </div>
      </div>
    );
  }
  return <span className={primary ? "font-medium" : ""}>{formatUsdCompact(apiUsd)}</span>;
}

function CliRunTooltip({
  active,
  payload,
}: {
  active?: boolean;
  payload?: Array<{ payload?: UsageCliTimelineRun }>;
}) {
  const run = payload?.[0]?.payload;
  if (!active || !run) return null;
  return (
    <div className="max-w-[280px] rounded-md border border-[var(--border-strong)] bg-[var(--bg-surface)] px-3 py-2.5 text-[12px] shadow-md">
      <div className="flex items-center justify-between gap-2 font-medium text-[var(--ink-primary)]">
        <span className="truncate">
          {shortRepo(run.repository)} #{run.pr_number} · r{run.round_number}
        </span>
        {run.thinking_level && (
          <span className="shrink-0 rounded bg-[var(--bg-subtle)] px-1.5 py-0.5 font-mono text-[10.5px] text-[var(--ink-secondary)]">
            {run.thinking_level}
          </span>
        )}
      </div>
      {run.pr_title && (
        <div className="mt-0.5 truncate text-[11px] text-[var(--ink-muted)]">{run.pr_title}</div>
      )}
      <div className="tabular mt-2 grid grid-cols-2 gap-x-4 gap-y-1 text-[11.5px]">
        <span className="text-[var(--ink-muted)]">Weekly quota</span>
        <span className="text-right font-medium text-[var(--accent-ink)]">
          {run.cli_weekly_usage_pct != null ? formatQuotaPct(run.cli_weekly_usage_pct, "% wk") : "CLI plan"}
        </span>
        {run.cli_5h_usage_pct != null && (
          <>
            <span className="text-[var(--ink-muted)]">5h burst</span>
            <span className="text-right text-[var(--ink-primary)]">
              {formatQuotaPct(run.cli_5h_usage_pct, "% 5h")}
            </span>
          </>
        )}
        <span className="text-[var(--ink-muted)]">Turns / time</span>
        <span className="text-right text-[var(--ink-primary)]">
          {run.turns_used} turns · {formatDurationShort(run.latency_s)}
        </span>
        <span className="text-[var(--ink-muted)]">Cache hit</span>
        <span className="text-right text-[var(--ink-primary)]">{formatPct(run.cache_hit_pct)}</span>
        {run.equivalent_api_usd != null && run.equivalent_api_usd > 0 && (
          <>
            <span className="text-[var(--ink-muted)]">API-equiv ref</span>
            <span className="text-right text-[var(--ink-secondary)]">
              ~{formatUsdCompact(run.equivalent_api_usd)}
            </span>
          </>
        )}
      </div>
    </div>
  );
}

type CliEffortChartDatum = {
  thinking_level: string;
  cli_active_runs: number;
  cli_avg_weekly_pct_per_run: number;
  cli_p90_weekly_pct_per_run: number | null;
  cli_weekly_usage_pct: number | null;
  cli_avg_turns: number | null;
  cli_avg_latency_s: number | null;
  cli_cache_hit_pct: number | null;
};

function CliEffortTooltip({
  active,
  payload,
}: {
  active?: boolean;
  payload?: Array<{ payload?: CliEffortChartDatum }>;
}) {
  const row = payload?.[0]?.payload;
  if (!active || !row) return null;
  return (
    <div className="rounded-md border border-[var(--border-strong)] bg-[var(--bg-surface)] px-3 py-2.5 text-[12px] shadow-md">
      <div className="font-mono text-[12px] font-medium text-[var(--ink-primary)]">
        effort: {row.thinking_level}
      </div>
      <div className="tabular mt-1.5 grid grid-cols-2 gap-x-4 gap-y-1 text-[11.5px]">
        <span className="text-[var(--ink-muted)]">Active runs</span>
        <span className="text-right font-medium text-[var(--ink-primary)]">
          {formatInt(row.cli_active_runs)}
        </span>
        <span className="text-[var(--ink-muted)]">Avg / run</span>
        <span className="text-right font-medium text-[var(--accent-ink)]">
          {formatQuotaPct(row.cli_avg_weekly_pct_per_run, "% wk")}
        </span>
        {row.cli_p90_weekly_pct_per_run != null && (
          <>
            <span className="text-[var(--ink-muted)]">p90 / run</span>
            <span className="text-right text-[var(--ink-secondary)]">
              {formatQuotaPct(row.cli_p90_weekly_pct_per_run, "% wk")}
            </span>
          </>
        )}
        <span className="text-[var(--ink-muted)]">Avg turns</span>
        <span className="text-right text-[var(--ink-primary)]">
          {row.cli_avg_turns != null ? row.cli_avg_turns.toFixed(1) : "—"}
        </span>
        <span className="text-[var(--ink-muted)]">Avg duration</span>
        <span className="text-right text-[var(--ink-primary)]">
          {formatDurationShort(row.cli_avg_latency_s)}
        </span>
        <span className="text-[var(--ink-muted)]">Cache hit</span>
        <span className="text-right text-[var(--ink-primary)]">{formatPct(row.cli_cache_hit_pct)}</span>
      </div>
    </div>
  );
}

function formatDateTimeShort(iso: string | null): string {
  return formatLocalDateTime(iso, { fallback: "Never" });
}

function formatScheduleHourLocalFirst(hourUtc: number): string {
  const { local, utc, isUtc } = formatLocalDailyHour(hourUtc);
  return isUtc ? utc : `${local} (${utc})`;
}

function sharePct(part: number, whole: number): string {
  if (whole <= 0 || part <= 0) return "0%";
  const pct = (part / whole) * 100;
  return pct < 1 ? "<1%" : `${Math.round(pct)}%`;
}

function KbKindBadge({ kind }: { kind: "initial" | "refresh" | "import" }) {
  if (kind === "initial") {
    return (
      <span className="rounded bg-[var(--p1-soft)] px-1.5 py-0.5 text-[10.5px] font-medium text-[var(--p1)]">
        initial build
      </span>
    );
  }
  if (kind === "refresh") {
    return (
      <span className="rounded bg-[#eff6ff] px-1.5 py-0.5 text-[10.5px] font-medium text-[#1d4ed8]">
        refresh
      </span>
    );
  }
  return (
    <span className="rounded bg-[var(--bg-subtle)] px-1.5 py-0.5 text-[10.5px] text-[var(--ink-secondary)]">
      import
    </span>
  );
}

export default function UsageAndSpendPage() {
  const { agyEnabled } = useAuth();
  const initialFilters: FilterState = { ...DEFAULT_FILTERS, excludeBots: false };
  const initialCached = getCachedApiEntry<UsageResponse>(
    semanticFilterCacheKey("/api/analytics/usage", initialFilters)
  );
  const [filters, setFilters] = useState<FilterState>(initialFilters);
  const [scope, setScope] = useState<BillingScope>(() => {
    if (!agyEnabled) return "all";
    const res = initialCached?.data;
    if (!res) return "all";
    const activeCli = res.cli_quota?.totals.active_runs ?? res.cli_quota?.totals.runs ?? 0;
    return res.backend === "agy" || (activeCli > 0 && res.totals.billed_bisect_runs === 0)
      ? "cli"
      : "all";
  });
  const scopeTouchedRef = useRef(false);
  const cliChartTouchedRef = useRef(false);
  const cliEffTouchedRef = useRef(false);
  const loadSeqRef = useRef(0);

  const [data, setData] = useState<UsageResponse | null>(() => initialCached?.data ?? null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(() => !initialCached);
  const [revalidating, setRevalidating] = useState(false);
  const [checkingQuota, setCheckingQuota] = useState(false);
  const [spendMode, setSpendMode] = useState<SpendChartMode>("source");
  const [cliChartMode, setCliChartMode] = useState<CliChartMode>("per_run");
  const [cliEffMode, setCliEffMode] = useState<CliEffChartMode>("speed");
  const [cacheMode, setCacheMode] = useState<CacheChartMode>("rate");
  const [kbChartMode, setKbChartMode] = useState<KbChartMode>("spend");
  const [drilldownTab, setDrilldownTab] = useState<DrilldownTab>("prs");
  const [modelProviderFilter, setModelProviderFilter] = useState<"all" | LlmProviderKey>("all");
  const [repoTablePage, setRepoTablePage] = useState(1);
  const [userTablePage, setUserTablePage] = useState(1);
  const [kbRepoPage, setKbRepoPage] = useState(1);
  const [kbSnapPage, setKbSnapPage] = useState(1);
  const [cliRepoPage, setCliRepoPage] = useState(1);
  const [cliUserPage, setCliUserPage] = useState(1);
  const USAGE_TABLE_PAGE_SIZE = 15;

  useEffect(() => {
    const view = new URLSearchParams(window.location.search).get("view");
    if (view === "reviews" || view === "kb" || view === "all" || (agyEnabled && view === "cli")) {
      scopeTouchedRef.current = true;
      setScope(view);
    }
  }, [agyEnabled]);

  const effectiveScope: BillingScope = !agyEnabled && scope === "cli" ? "all" : scope;

  const changeScope = (next: BillingScope) => {
    const normalized: BillingScope = !agyEnabled && next === "cli" ? "all" : next;
    scopeTouchedRef.current = true;
    setScope(normalized);
    if (typeof window !== "undefined") {
      const url = new URL(window.location.href);
      if (normalized === "all") url.searchParams.delete("view");
      else url.searchParams.set("view", normalized);
      window.history.replaceState(null, "", url.pathname + url.search);
    }
  };

  const applyUsageResponse = (res: UsageResponse) => {
    setData(res);
    if (!scopeTouchedRef.current) {
      if (!agyEnabled) {
        setScope("all");
      } else {
        const activeCli = res.cli_quota?.totals.active_runs ?? res.cli_quota?.totals.runs ?? 0;
        if (res.backend === "agy" || (activeCli > 0 && res.totals.billed_bisect_runs === 0)) {
          setScope("cli");
        } else {
          setScope("all");
        }
      }
    }
    if (!cliChartTouchedRef.current) {
      const cliBuckets = (res.series || []).filter(
        (s) => (s.cli_active_runs ?? s.cli_runs ?? 0) > 0 || (s.cli_weekly_usage_pct ?? 0) > 0
      ).length;
      const hasTimeline = (res.cli_quota?.run_timeline?.length ?? 0) > 0;
      setCliChartMode(cliBuckets <= 2 && hasTimeline ? "per_run" : "weekly");
    }
    if (!cliEffTouchedRef.current) {
      const hasTimeline = (res.cli_quota?.run_timeline?.length ?? 0) > 0;
      setCliEffMode(hasTimeline ? "speed" : "cache");
    }
  };

  const load = (includeQuota = false) => {
    const effectiveIncludeQuota = agyEnabled && includeQuota;
    const seq = ++loadSeqRef.current;
    const cacheKey = semanticFilterCacheKey("/api/analytics/usage", filters);
    setError(null);
    if (effectiveIncludeQuota) {
      invalidateApiCache("/api/analytics/");
    }
    const cached = effectiveIncludeQuota ? null : getCachedApiEntry<UsageResponse>(cacheKey);
    if (cached) {
      applyUsageResponse(cached.data);
      setLoading(false);
      if (cached.fresh) {
        setRevalidating(false);
        setCheckingQuota(false);
        return;
      }
      setRevalidating(true);
    } else {
      setLoading(!effectiveIncludeQuota && data === null);
      setRevalidating(!effectiveIncludeQuota && data !== null);
    }
    setCheckingQuota(effectiveIncludeQuota);
    const qs = filtersToSearchParams(filters, {
      include_agy_quota: effectiveIncludeQuota ? "true" : undefined,
    }).toString();
    apiFetchCached<UsageResponse>(cacheKey, `/api/analytics/usage?${qs}`, {
      force: effectiveIncludeQuota,
    })
      .then((res) => {
        if (seq !== loadSeqRef.current) return;
        applyUsageResponse(res);
        setError(null);
        setLoading(false);
        setRevalidating(false);
        setCheckingQuota(false);
      })
      .catch((err: unknown) => {
        if (seq !== loadSeqRef.current) return;
        setError(err instanceof Error ? err.message : "Failed to load usage and spend analytics.");
        setLoading(false);
        setRevalidating(false);
        setCheckingQuota(false);
      });
  };

  useEffect(() => {
    setRepoTablePage(1);
    setUserTablePage(1);
    setKbRepoPage(1);
    setKbSnapPage(1);
    setCliRepoPage(1);
    setCliUserPage(1);
    load(false);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [filters]);

  const t = data?.totals;
  const b = data?.budget;
  const kb = data?.kb;
  const cli = data?.cli_quota;
  const cliTotals = cli?.totals;
  const cliLive = cli?.live;
  const cliCal = cli?.calibration;
  const cliRunway = cli?.runway;
  const cliTimeline = useMemo(() => cli?.run_timeline || [], [cli?.run_timeline]);

  const isCliActive = agyEnabled && data?.backend === "agy";
  const cliRunsTotal = cliTotals?.runs ?? 0;
  const cliActiveRuns = cliTotals?.active_runs ?? cliRunsTotal;
  const cliCurWeekRuns = cliTotals?.current_week_runs ?? cliActiveRuns;
  const cliCurWeekPct = cliTotals?.current_week_usage_pct ?? null;
  const cliPriorWeeksRuns = cliTotals?.prior_weeks_runs ?? 0;
  const cliPriorWeeksPct = cliTotals?.prior_weeks_usage_pct ?? null;
  const cliZeroTokenFailed = Math.max(0, cliRunsTotal - cliActiveRuns);
  const cliExtraRuns = (cliTotals?.shadow_runs ?? 0) + (cliTotals?.failed_runs ?? 0);
  const apiBilledRuns = t?.billed_bisect_runs ?? 0;
  const apiFailoverRuns = t?.api_failover_runs ?? 0;

  const showCliCard = agyEnabled && Boolean(isCliActive || cliRunsTotal > 0 || cliLive || effectiveScope === "cli");
  const showBenchmark = agyEnabled && cliActiveRuns > 0 && apiBilledRuns > 0;
  const isScoped = Boolean(filters.repo || filters.team || filters.author || filters.source !== "all");
  const reviewSpend = t?.billed_review_cost_usd ?? 0;
  const kbSpend = kb?.totals.cost_usd ?? t?.kb_cost_usd ?? 0;
  const evalSpend = agyEnabled ? (t?.eval_cost_usd ?? 0) : 0;
  const combinedSpend = reviewSpend + kbSpend + evalSpend;
  const extraReviewCost = (t?.shadow_review_cost_usd ?? 0) + (t?.failed_review_cost_usd ?? 0);
  const extraReviewRuns = (t?.shadow_runs ?? 0) + (t?.failed_runs ?? 0);
  const rateEntries = useMemo(() => {
    const providerOrder: Record<LlmProviderKey, number> = {
      gemini: 0,
      anthropic: 1,
      openai: 2,
      other: 3,
    };
    return Object.entries(data?.rates || {}).sort(([a], [b]) => {
      const pa = providerOrder[inferModelProvider(a)];
      const pb = providerOrder[inferModelProvider(b)];
      if (pa !== pb) return pa - pb;
      return a.localeCompare(b);
    });
  }, [data?.rates]);

  const hasMultiProviderRates = useMemo(() => {
    const providers = new Set(rateEntries.map(([model]) => inferModelProvider(model)));
    return providers.size > 1 || Array.from(providers).some((p) => p !== "gemini");
  }, [rateEntries]);

  const providerSummary = useMemo(() => {
    const providerOrder: Record<LlmProviderKey, number> = {
      gemini: 0,
      anthropic: 1,
      openai: 2,
      other: 3,
    };
    const grouped = new Map<
      LlmProviderKey,
      {
        provider: LlmProviderKey;
        models: number;
        runs: number;
        apiRuns: number;
        cliRuns: number;
        costUsd: number;
        cacheSavingsUsd: number;
        cliWeeklyPct: number | null;
        cli5hPct: number | null;
        cliEquivUsd: number;
        promptTokens: number;
        cachedTokens: number;
      }
    >();

    for (const m of data?.by_model || []) {
      const provider = inferModelProvider(m.model, m.provider);
      const apiRuns = m.api_runs ?? m.runs;
      const cliRuns = agyEnabled ? (m.cli_active_runs ?? m.cli_runs ?? 0) : 0;
      const displayRuns = (m.api_runs ?? 0) + (agyEnabled ? (m.cli_active_runs ?? 0) : 0) || m.runs;
      const existing = grouped.get(provider);
      if (existing) {
        existing.models += 1;
        existing.runs += displayRuns;
        existing.apiRuns += apiRuns;
        existing.cliRuns += cliRuns;
        existing.costUsd += m.cost_usd || 0;
        existing.cacheSavingsUsd += m.cache_savings_usd || 0;
        if (m.cli_weekly_usage_pct != null) {
          existing.cliWeeklyPct = (existing.cliWeeklyPct ?? 0) + m.cli_weekly_usage_pct;
        }
        if (m.cli_5h_usage_pct != null) {
          existing.cli5hPct = (existing.cli5hPct ?? 0) + m.cli_5h_usage_pct;
        }
        existing.cliEquivUsd += m.cli_equivalent_api_usd || 0;
        existing.promptTokens += m.prompt_tokens || 0;
        existing.cachedTokens += m.cached_tokens || 0;
      } else {
        grouped.set(provider, {
          provider,
          models: 1,
          runs: displayRuns,
          apiRuns,
          cliRuns,
          costUsd: m.cost_usd || 0,
          cacheSavingsUsd: m.cache_savings_usd || 0,
          cliWeeklyPct: m.cli_weekly_usage_pct ?? null,
          cli5hPct: m.cli_5h_usage_pct ?? null,
          cliEquivUsd: m.cli_equivalent_api_usd || 0,
          promptTokens: m.prompt_tokens || 0,
          cachedTokens: m.cached_tokens || 0,
        });
      }
    }

    return Array.from(grouped.values())
      .map((entry) => ({
        ...entry,
        cacheHitPct:
          entry.promptTokens > 0 ? (entry.cachedTokens / entry.promptTokens) * 100 : null,
      }))
      .sort((a, b) => {
        if (b.costUsd !== a.costUsd) return b.costUsd - a.costUsd;
        if (b.runs !== a.runs) return b.runs - a.runs;
        return providerOrder[a.provider] - providerOrder[b.provider];
      });
  }, [data?.by_model, agyEnabled]);

  const totalProviderCostUsd = useMemo(
    () => providerSummary.reduce((acc, p) => acc + p.costUsd, 0),
    [providerSummary]
  );

  const hasMultiProviderUsage = useMemo(
    () => providerSummary.length > 1 || providerSummary.some((p) => p.provider !== "gemini"),
    [providerSummary]
  );

  const apiLabel = !agyEnabled || hasMultiProviderUsage ? "API" : "Gemini API";

  const effectiveModelProviderFilter: "all" | LlmProviderKey =
    modelProviderFilter !== "all" &&
    !providerSummary.some((p) => p.provider === modelProviderFilter)
      ? "all"
      : modelProviderFilter;

  const filteredModelRows = useMemo(() => {
    const rows = data?.by_model || [];
    if (effectiveModelProviderFilter === "all") return rows;
    return rows.filter(
      (m) => inferModelProvider(m.model, m.provider) === effectiveModelProviderFilter
    );
  }, [data?.by_model, effectiveModelProviderFilter]);

  const modelProviderFilterOptions = useMemo(() => {
    const order: LlmProviderKey[] = [...LLM_PROVIDERS, "other"];
    const byKey = new Map(providerSummary.map((p) => [p.provider, p]));
    const totalRuns = providerSummary.reduce((acc, p) => acc + p.runs, 0);
    return [
      { value: "all" as const, label: "All", count: totalRuns },
      ...order
        .filter((key) => byKey.has(key))
        .map((key) => {
          const meta = getLlmProviderMeta(key);
          const entry = byKey.get(key)!;
          return {
            value: key,
            label: meta.shortLabel,
            count: entry.runs,
            indicator: (
              <span
                className={`h-1.5 w-1.5 shrink-0 rounded-full ${meta.dotCls}`}
                aria-hidden="true"
              />
            ),
          };
        }),
    ];
  }, [providerSummary]);

  const effectiveSpendMode: SpendChartMode =
    spendMode === "cli" && (!agyEnabled || cliActiveRuns === 0) ? "source" : spendMode;
  const effectiveCliChartMode: CliChartMode =
    cliChartMode === "per_run" && cliTimeline.length === 0 ? "weekly" : cliChartMode;
  const effectiveCliEffMode: CliEffChartMode =
    cliEffMode === "speed" && cliTimeline.length === 0 ? "cache" : cliEffMode;

  const cliSeries = useMemo(
    () =>
      trimLeadingZeroSeries(
        data?.series || [],
        (s) => (s.cli_active_runs ?? s.cli_runs ?? 0) > 0 || (s.cli_weekly_usage_pct ?? 0) > 0
      ),
    [data?.series]
  );

  const activeCliBuckets = useMemo(
    () =>
      (data?.series || []).filter(
        (s) => (s.cli_active_runs ?? s.cli_runs ?? 0) > 0 || (s.cli_weekly_usage_pct ?? 0) > 0
      ).length,
    [data?.series]
  );

  const spendSeries = useMemo(
    () =>
      trimLeadingZeroSeries(
        data?.series || [],
        (s) =>
          s.review_cost_usd > 0 ||
          s.shadow_and_failed_cost_usd > 0 ||
          s.kb_cost_usd > 0 ||
          (agyEnabled && (s.eval_cost_usd > 0 || (s.cli_weekly_usage_pct ?? 0) > 0))
      ),
    [agyEnabled, data?.series]
  );

  const kbSeries = useMemo(
    () =>
      trimLeadingZeroSeries(data?.series || [], (s) => s.kb_cost_usd > 0 || s.kb_snapshots > 0),
    [data?.series]
  );

  const spendCacheNonNullCount = useMemo(
    () => spendSeries.filter((s) => s.cache_hit_pct != null).length,
    [spendSeries]
  );

  const cliCacheNonNullBuckets = useMemo(
    () => cliSeries.filter((s) => s.cli_cache_hit_pct != null).length,
    [cliSeries]
  );

  const cliEffortRows = useMemo(() => {
    const rows = data?.by_effort || [];
    if (cliActiveRuns > 0) return rows.filter((ef) => (ef.cli_active_runs ?? 0) > 0);
    return rows.filter((ef) => (ef.cli_runs ?? 0) > 0);
  }, [data?.by_effort, cliActiveRuns]);

  const cliEffortChartData = useMemo<CliEffortChartDatum[]>(
    () =>
      cliEffortRows
        .filter((ef) => ef.cli_avg_weekly_pct_per_run != null)
        .map((ef) => ({
          thinking_level: ef.thinking_level,
          cli_active_runs: ef.cli_active_runs ?? ef.cli_runs ?? 0,
          cli_avg_weekly_pct_per_run: ef.cli_avg_weekly_pct_per_run ?? 0,
          cli_p90_weekly_pct_per_run: ef.cli_p90_weekly_pct_per_run ?? null,
          cli_weekly_usage_pct: ef.cli_weekly_usage_pct ?? null,
          cli_avg_turns: ef.cli_avg_turns ?? null,
          cli_avg_latency_s: ef.cli_avg_latency_s ?? null,
          cli_cache_hit_pct: ef.cli_cache_hit_pct ?? null,
        })),
    [cliEffortRows]
  );

  const cliModelRows = useMemo(() => {
    const rows = data?.by_model || [];
    if (cliActiveRuns > 0) return rows.filter((m) => (m.cli_active_runs ?? 0) > 0);
    return rows.filter((m) => (m.cli_runs ?? 0) > 0);
  }, [data?.by_model, cliActiveRuns]);

  const cliRepoRows = useMemo(() => {
    const rows = data?.by_repository || [];
    if (cliActiveRuns > 0) return rows.filter((r) => (r.cli_active_runs ?? 0) > 0);
    return rows.filter((r) => (r.cli_runs ?? 0) > 0);
  }, [data?.by_repository, cliActiveRuns]);

  const cliUserRows = useMemo(() => {
    const rows = data?.by_user || [];
    if (cliActiveRuns > 0) return rows.filter((u) => (u.cli_active_runs ?? 0) > 0);
    return rows.filter((u) => (u.cli_runs ?? 0) > 0);
  }, [data?.by_user, cliActiveRuns]);

  const allRepoRows = useMemo(() => data?.by_repository || [], [data?.by_repository]);
  const allUserRows = useMemo(() => data?.by_user || [], [data?.by_user]);
  const kbRepoRows = useMemo(() => kb?.by_repository || [], [kb?.by_repository]);
  const kbSnapshotRows = useMemo(() => kb?.snapshots || [], [kb?.snapshots]);

  const pagedRepoRows = useMemo(() => {
    const safePage = Math.min(repoTablePage, Math.max(1, Math.ceil(allRepoRows.length / USAGE_TABLE_PAGE_SIZE)));
    return allRepoRows.slice((safePage - 1) * USAGE_TABLE_PAGE_SIZE, safePage * USAGE_TABLE_PAGE_SIZE);
  }, [allRepoRows, repoTablePage]);
  const pagedUserRows = useMemo(() => {
    const safePage = Math.min(userTablePage, Math.max(1, Math.ceil(allUserRows.length / USAGE_TABLE_PAGE_SIZE)));
    return allUserRows.slice((safePage - 1) * USAGE_TABLE_PAGE_SIZE, safePage * USAGE_TABLE_PAGE_SIZE);
  }, [allUserRows, userTablePage]);
  const pagedKbRepoRows = useMemo(() => {
    const safePage = Math.min(kbRepoPage, Math.max(1, Math.ceil(kbRepoRows.length / USAGE_TABLE_PAGE_SIZE)));
    return kbRepoRows.slice((safePage - 1) * USAGE_TABLE_PAGE_SIZE, safePage * USAGE_TABLE_PAGE_SIZE);
  }, [kbRepoRows, kbRepoPage]);
  const pagedKbSnapshotRows = useMemo(() => {
    const safePage = Math.min(kbSnapPage, Math.max(1, Math.ceil(kbSnapshotRows.length / USAGE_TABLE_PAGE_SIZE)));
    return kbSnapshotRows.slice((safePage - 1) * USAGE_TABLE_PAGE_SIZE, safePage * USAGE_TABLE_PAGE_SIZE);
  }, [kbSnapshotRows, kbSnapPage]);
  const pagedCliRepoRows = useMemo(() => {
    const safePage = Math.min(cliRepoPage, Math.max(1, Math.ceil(cliRepoRows.length / USAGE_TABLE_PAGE_SIZE)));
    return cliRepoRows.slice((safePage - 1) * USAGE_TABLE_PAGE_SIZE, safePage * USAGE_TABLE_PAGE_SIZE);
  }, [cliRepoRows, cliRepoPage]);
  const pagedCliUserRows = useMemo(() => {
    const safePage = Math.min(cliUserPage, Math.max(1, Math.ceil(cliUserRows.length / USAGE_TABLE_PAGE_SIZE)));
    return cliUserRows.slice((safePage - 1) * USAGE_TABLE_PAGE_SIZE, safePage * USAGE_TABLE_PAGE_SIZE);
  }, [cliUserRows, cliUserPage]);

  const projectedOverBudget =
    b != null && b.projected_month_review_usd != null && b.monthly_budget_usd > 0
      ? b.projected_month_review_usd / b.monthly_budget_usd
      : null;

  const usePerRunCliCache = activeCliBuckets <= 2 && cliTimeline.length > 0;
  const hasTimelineQuotaPct = useMemo(
    () => cliTimeline.some((r) => r.cli_weekly_usage_pct != null),
    [cliTimeline]
  );

  const cliCapacityHero = showCliCard ? (
    <section className="border-b border-[var(--border-hairline)] bg-[var(--bg-canvas)]">
      <div className="flex flex-wrap items-center justify-between gap-x-4 gap-y-2 border-b border-[var(--border-hairline)] px-6 py-2.5 text-[11.5px] text-[var(--ink-muted)]">
        <div className="flex min-w-0 grow basis-[260px] flex-wrap items-center gap-2">
          <span className="font-medium text-[var(--ink-primary)]">
            Antigravity CLI subscription capacity
          </span>
          <span className="rounded bg-[var(--bg-subtle)] px-1.5 py-0.5 font-mono text-[10.5px] text-[var(--ink-secondary)]">
            {cliLive?.group_name || "Gemini Models"}
          </span>
          {isCliActive && (
            <span className="inline-flex items-center gap-1 rounded bg-emerald-50 px-1.5 py-0.5 text-[10.5px] font-medium text-emerald-700 ring-1 ring-emerald-200/80">
              <span className="h-1.5 w-1.5 rounded-full bg-emerald-500" />
              Active backend · agy
            </span>
          )}
          <span className="hidden sm:inline">
            Flat-plan quota % — excluded from Gemini API USD caps
          </span>
        </div>
        <div className="flex shrink-0 items-center gap-2.5">
          {cliCal?.usd_per_weekly_pct != null && (
            <span className="tabular hidden text-[11px] text-[var(--ink-secondary)] md:inline">
              1% wk ≈ {formatUsdCompact(cliCal.usd_per_weekly_pct)}
              {cliCal.weekly_capacity_usd_equiv != null
                ? ` (~${formatUsd(cliCal.weekly_capacity_usd_equiv, 0)}/wk equiv)`
                : ""}
            </span>
          )}
          <button
            type="button"
            onClick={() => load(true)}
            disabled={checkingQuota}
            className={buttonSecondarySmCls}
          >
            <RefreshCw className={`h-3 w-3 ${checkingQuota ? "animate-spin" : ""}`} />
            Refresh quota
          </button>
        </div>
      </div>

      {data?.agy_quota && !data.agy_quota.available && data.agy_quota.error && (
        <ErrorBanner
          message={
            <>
              Live <code className="font-mono">agy usage</code> check failed: {data.agy_quota.error}
            </>
          }
        />
      )}

      <div className="grid grid-cols-1 gap-px bg-[var(--border-hairline)] lg:grid-cols-[1.2fr_1.2fr_1fr]">
        {/* Weekly rolling limit */}
        <div className={`bg-[var(--bg-surface)] ${kpiStripCellCls}`}>
          <div className="flex items-baseline justify-between gap-2">
            <span className="text-[12px] font-medium text-[var(--ink-secondary)]">
              Weekly rolling limit (7-day)
            </span>
            <span className="tabular text-[11px] text-[var(--ink-muted)]">
              {cliLive?.weekly?.reset_time
                ? `Resets ${formatDateTimeShort(cliLive.weekly.reset_time)}`
                : "7-day rolling window"}
            </span>
          </div>
          <div className="mt-1.5 flex items-baseline justify-between gap-3">
            <div className="flex items-baseline gap-1.5">
              <span className="tabular text-[24px] font-semibold tracking-[-0.025em] text-[var(--ink-primary)]">
                {cliLive?.weekly ? formatQuotaPct(cliLive.weekly.used_pct) : "—"}
              </span>
              <span className="text-[12px] text-[var(--ink-muted)]">used</span>
            </div>
            <span
              className={`tabular text-[13px] font-semibold ${
                cliLive?.weekly
                  ? cliLive.weekly.used_pct >= 95
                    ? "text-[var(--negative)]"
                    : cliLive.weekly.used_pct >= 75
                      ? "text-[var(--p1)]"
                      : "text-[var(--positive)]"
                  : "text-[var(--ink-muted)]"
              }`}
            >
              {cliLive?.weekly ? `${formatQuotaPct(cliLive.weekly.remaining_pct)} left` : "Unavailable"}
            </span>
          </div>
          <div className="mt-2.5 h-2 w-full overflow-hidden rounded-full bg-[var(--bg-subtle)]">
            <div
              className="h-full rounded-full transition-all"
              style={{
                width: `${Math.min(100, Math.max(cliLive?.weekly?.used_pct ? 1.5 : 0, cliLive?.weekly?.used_pct ?? 0))}%`,
                backgroundColor: cliBarTone(cliLive?.weekly?.used_pct ?? null),
              }}
            />
          </div>
          <div className="tabular mt-2 flex flex-wrap items-center justify-between gap-2 text-[11.5px] text-[var(--ink-muted)]">
            <span>
              {cliRunway?.est_weekly_runs_remaining != null ? (
                <>
                  Est.{" "}
                  <strong className="font-medium text-[var(--ink-primary)]">
                    ~{formatInt(cliRunway.est_weekly_runs_remaining)} reviews left
                  </strong>{" "}
                  at current pace
                </>
              ) : (
                "Runway calculates after first calibrated CLI run"
              )}
            </span>
            {cliRunway?.weekly_remaining_equiv_usd != null && (
              <span>~{formatUsd(cliRunway.weekly_remaining_equiv_usd, 0)} API-equiv left</span>
            )}
          </div>
        </div>

        {/* 5-hour burst limit */}
        <div className={`bg-[var(--bg-surface)] ${kpiStripCellCls}`}>
          <div className="flex items-baseline justify-between gap-2">
            <span className="text-[12px] font-medium text-[var(--ink-secondary)]">
              5-hour burst limit
            </span>
            <span className="tabular text-[11px] text-[var(--ink-muted)]">
              {cliLive?.five_hour?.reset_time
                ? `Resets ${formatDateTimeShort(cliLive.five_hour.reset_time)}`
                : "Short-window burst cap"}
            </span>
          </div>
          <div className="mt-1.5 flex items-baseline justify-between gap-3">
            <div className="flex items-baseline gap-1.5">
              <span className="tabular text-[24px] font-semibold tracking-[-0.025em] text-[var(--ink-primary)]">
                {cliLive?.five_hour ? formatQuotaPct(cliLive.five_hour.used_pct) : "—"}
              </span>
              <span className="text-[12px] text-[var(--ink-muted)]">used</span>
            </div>
            <span
              className={`tabular text-[13px] font-semibold ${
                cliLive?.five_hour
                  ? cliLive.five_hour.used_pct >= 95
                    ? "text-[var(--negative)]"
                    : cliLive.five_hour.used_pct >= 75
                      ? "text-[var(--p1)]"
                      : "text-[var(--positive)]"
                  : "text-[var(--ink-muted)]"
              }`}
            >
              {cliLive?.five_hour ? `${formatQuotaPct(cliLive.five_hour.remaining_pct)} left` : "Unavailable"}
            </span>
          </div>
          <div className="mt-2.5 h-2 w-full overflow-hidden rounded-full bg-[var(--bg-subtle)]">
            <div
              className="h-full rounded-full transition-all"
              style={{
                width: `${Math.min(100, Math.max(cliLive?.five_hour?.used_pct ? 1.5 : 0, cliLive?.five_hour?.used_pct ?? 0))}%`,
                backgroundColor: cliBarTone(cliLive?.five_hour?.used_pct ?? null),
              }}
            />
          </div>
          <div className="tabular mt-2 flex flex-wrap items-center justify-between gap-2 text-[11.5px] text-[var(--ink-muted)]">
            <span>
              {cliRunway?.est_5h_runs_remaining != null ? (
                <>
                  Est.{" "}
                  <strong className="font-medium text-[var(--ink-primary)]">
                    ~{formatInt(cliRunway.est_5h_runs_remaining)} burst reviews left
                  </strong>
                </>
              ) : (
                "Short-window headroom for burst pushes"
              )}
            </span>
            {cliRunway?.five_hour_remaining_equiv_usd != null && (
              <span>~{formatUsd(cliRunway.five_hour_remaining_equiv_usd, 0)} API-equiv left</span>
            )}
          </div>
        </div>

        {/* Subscription value absorbed & calibration */}
        <div className={`bg-[var(--bg-surface)] ${kpiStripCellCls}`}>
          <div className="flex items-baseline justify-between gap-2">
            <span className="text-[12px] font-medium text-[var(--ink-secondary)]">
              Plan value absorbed (window)
            </span>
            <span className="text-[11px] text-[var(--ink-muted)]">
              {cliCal ? formatCalibrationSource(cliCal.source) : "pending"}
            </span>
          </div>
          <div className="mt-1.5 flex items-baseline gap-2">
            <span
              className={`tabular text-[24px] font-semibold tracking-[-0.025em] ${
                cliTotals && cliTotals.equivalent_api_usd > 0
                  ? "text-[var(--positive)]"
                  : "text-[var(--ink-primary)]"
              }`}
            >
              {cliTotals && cliTotals.equivalent_api_usd > 0
                ? formatUsdCompact(cliTotals.equivalent_api_usd)
                : "$0.00"}
            </span>
            <span className="text-[11.5px] text-[var(--ink-muted)]">API-equiv covered</span>
          </div>
          <div className="tabular mt-2 space-y-1 text-[11.5px] text-[var(--ink-muted)]">
            <div className="flex items-center justify-between gap-2">
              <span>{cliPriorWeeksRuns > 0 ? "Current 7d bucket" : "Window CLI burn"}</span>
              <span className="font-medium text-[var(--accent-ink)]">
                {cliCurWeekPct != null
                  ? formatQuotaPct(cliCurWeekPct, "% wk")
                  : cliTotals?.weekly_usage_pct != null
                    ? formatQuotaPct(cliTotals.weekly_usage_pct, "% wk")
                    : cliActiveRuns > 0
                      ? "CLI plan"
                      : "0% wk"}{" "}
                <span className="font-normal text-[var(--ink-muted)]">
                  ({formatInt(cliPriorWeeksRuns > 0 ? cliCurWeekRuns : cliActiveRuns)}{" "}
                  {(cliPriorWeeksRuns > 0 ? cliCurWeekRuns : cliActiveRuns) === 1 ? "run" : "runs"})
                </span>
              </span>
            </div>
            {cliPriorWeeksRuns > 0 && (
              <div className="flex items-center justify-between gap-2">
                <span>Prior bucket(s) in range</span>
                <span className="text-[var(--ink-secondary)]">
                  {cliPriorWeeksPct != null ? formatQuotaPct(cliPriorWeeksPct, "% wk") : "—"}{" "}
                  <span className="text-[var(--ink-muted)]">
                    ({formatInt(cliPriorWeeksRuns)} before reset)
                  </span>
                </span>
              </div>
            )}
            <div className="flex flex-wrap items-center justify-between gap-2">
              {cliZeroTokenFailed > 0 ? (
                <span className="text-[11px] text-[var(--ink-muted)]">
                  {formatInt(cliZeroTokenFailed)} failed 0-tok runs excluded from avgs
                </span>
              ) : (
                <span>
                  {cliCal?.weekly_capacity_usd_equiv != null
                    ? `~${formatUsd(cliCal.weekly_capacity_usd_equiv, 0)}/wk plan equiv`
                    : "Scales proportionally with token weight"}
                </span>
              )}
              {apiFailoverRuns > 0 && (
                <button
                  type="button"
                  onClick={() => changeScope("reviews")}
                  className="cursor-pointer font-medium text-[#0f766e] hover:underline"
                >
                  {apiFailoverRuns} API {apiFailoverRuns === 1 ? "failover" : "failovers"} →
                </button>
              )}
            </div>
          </div>
        </div>
      </div>

      {data?.agy_quota && data.agy_quota.available && (
        <details className="border-t border-[var(--border-hairline)] px-6 py-2">
          <summary className="cursor-pointer text-[11.5px] font-medium text-[var(--ink-muted)] hover:text-[var(--ink-primary)]">
            Raw <code className="font-mono">agy usage --json</code> payload
          </summary>
          <pre className="mt-2 max-h-60 overflow-auto rounded border border-[var(--border-hairline)] bg-[var(--bg-surface)] p-3 font-mono text-[11px] text-[var(--ink-secondary)]">
            {JSON.stringify(data.agy_quota.data ?? data.agy_quota.raw, null, 2)}
          </pre>
        </details>
      )}
    </section>
  ) : null;

  const benchmarkStrip = showBenchmark ? (
    <section className="border-b border-[var(--border-hairline)] bg-[var(--bg-surface)]">
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[var(--border-hairline)] bg-[var(--bg-canvas)]/70 px-6 py-2.5">
        <div className="flex items-center gap-2">
          <h2 className="text-[12.5px] font-medium text-[var(--ink-secondary)]">
            CLI vs Gemini API benchmark (selected window)
          </h2>
          {apiFailoverRuns > 0 && (
            <span className="rounded bg-[var(--p1-soft)] px-1.5 py-0.5 text-[10.5px] font-medium text-[var(--p1)]">
              {apiFailoverRuns} auto-{apiFailoverRuns === 1 ? "failover" : "failovers"} to API
            </span>
          )}
        </div>
        <span className="text-[11.5px] text-[var(--ink-muted)]">
          Side-by-side efficiency across both backends in this window
        </span>
      </div>
      <div className="overflow-x-auto">
        <table className="w-full border-collapse text-left text-[12.5px]">
          <thead>
            <tr className={tableHeaderRowCompactCls}>
              <th className="py-2 pl-6 pr-3">Backend</th>
              <th className="px-3 py-2 text-right">Active runs</th>
              <th className="px-3 py-2 text-right">Avg turns</th>
              <th className="px-3 py-2 text-right">Latency p50 / p90</th>
              <th className="px-3 py-2 text-right">Cache hit %</th>
              <th className="px-3 py-2 text-right">Avg / run</th>
              <th className="py-2 pl-3 pr-6 text-right">Window total</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-[var(--border-hairline)]">
            <tr
              onClick={() => changeScope("cli")}
              className={`cursor-pointer ${tableRowHoverCls} ${scope === "cli" ? "bg-[var(--accent-soft)]/30" : ""}`}
            >
              <td className="whitespace-nowrap py-2.5 pl-6 pr-3 font-medium text-[var(--ink-primary)]">
                <span className="inline-flex items-center gap-2">
                  <span className="h-2 w-2 rounded-full bg-[var(--accent)]" />
                  Antigravity CLI (<code className="font-mono text-[11.5px]">agy</code>)
                  {isCliActive && (
                    <span className="rounded bg-emerald-50 px-1.5 py-0.5 text-[10px] font-medium text-emerald-700">
                      active
                    </span>
                  )}
                </span>
              </td>
              <td className="tabular px-3 py-2.5 text-right">{formatInt(cliActiveRuns)}</td>
              <td className="tabular px-3 py-2.5 text-right text-[var(--ink-secondary)]">
                {cliTotals?.avg_turns_per_run != null ? cliTotals.avg_turns_per_run.toFixed(1) : "—"}
              </td>
              <td className="tabular whitespace-nowrap px-3 py-2.5 text-right text-[var(--ink-secondary)]">
                {cliTotals?.p50_latency_s != null
                  ? `${formatDurationShort(cliTotals.p50_latency_s)} / ${formatDurationShort(cliTotals.p90_latency_s)}`
                  : "—"}
              </td>
              <td className="tabular px-3 py-2.5 text-right">{formatPct(cliTotals?.cache_hit_pct)}</td>
              <td className="tabular whitespace-nowrap px-3 py-2.5 text-right font-medium text-[var(--accent-ink)]">
                {cliTotals?.avg_weekly_pct_per_run != null
                  ? formatQuotaPct(cliTotals.avg_weekly_pct_per_run, "% wk")
                  : "CLI plan"}
              </td>
              <td className="tabular whitespace-nowrap py-2.5 pl-3 pr-6 text-right font-medium text-[var(--accent-ink)]">
                {cliTotals?.weekly_usage_pct != null
                  ? formatQuotaPct(cliTotals.weekly_usage_pct, "% wk")
                  : "CLI plan"}
                {cliTotals && cliTotals.equivalent_api_usd > 0 && (
                  <span className="ml-1.5 text-[11px] font-normal text-[var(--ink-muted)]">
                    (~{formatUsdCompact(cliTotals.equivalent_api_usd)})
                  </span>
                )}
              </td>
            </tr>
            <tr
              onClick={() => changeScope("reviews")}
              className={`cursor-pointer ${tableRowHoverCls} ${scope === "reviews" ? "bg-teal-50/40" : ""}`}
            >
              <td className="whitespace-nowrap py-2.5 pl-6 pr-3 font-medium text-[var(--ink-primary)]">
                <span className="inline-flex items-center gap-2">
                  <span className="h-2 w-2 rounded-full bg-[#0f766e]" />
                  Gemini API (<code className="font-mono text-[11.5px]">gemini-api</code>)
                  {!isCliActive && (
                    <span className="rounded bg-emerald-50 px-1.5 py-0.5 text-[10px] font-medium text-emerald-700">
                      active
                    </span>
                  )}
                </span>
              </td>
              <td className="tabular px-3 py-2.5 text-right">{formatInt(apiBilledRuns)}</td>
              <td className="tabular px-3 py-2.5 text-right text-[var(--ink-secondary)]">
                {t?.api_avg_turns_per_run != null ? t.api_avg_turns_per_run.toFixed(1) : "—"}
              </td>
              <td className="tabular whitespace-nowrap px-3 py-2.5 text-right text-[var(--ink-secondary)]">
                {t?.api_p50_latency_s != null
                  ? `${formatDurationShort(t.api_p50_latency_s)} / ${formatDurationShort(t.api_p90_latency_s)}`
                  : "—"}
              </td>
              <td className="tabular px-3 py-2.5 text-right">{formatPct(t?.api_cache_hit_pct)}</td>
              <td className="tabular whitespace-nowrap px-3 py-2.5 text-right font-medium text-[#0f766e]">
                {formatUsdCompact(t?.avg_cost_per_run_usd)}
              </td>
              <td className="tabular whitespace-nowrap py-2.5 pl-3 pr-6 text-right font-medium text-[var(--ink-primary)]">
                {formatUsdCompact(t?.billed_review_cost_usd)}
              </td>
            </tr>
          </tbody>
        </table>
      </div>
    </section>
  ) : null;

  const cliTabHeadlinePct =
    !isScoped && cliLive?.weekly
      ? cliLive.weekly.used_pct
      : cliPriorWeeksRuns > 0 && cliCurWeekPct != null
        ? cliCurWeekPct
        : cliTotals?.weekly_usage_pct ?? cliLive?.weekly?.used_pct ?? null;

  const tabMetricPill = (tabScope: BillingScope, text: string) => (
    <span
      className={`tabular inline-flex items-center rounded-full px-1.5 py-0.5 text-[10.5px] font-medium ${
        effectiveScope === tabScope
          ? "bg-[var(--accent-soft)] text-[var(--accent-ink)]"
          : "bg-[var(--bg-subtle)] text-[var(--ink-muted)]"
      }`}
    >
      {text}
    </span>
  );

  const cliTabItem: PageTabItem<BillingScope> | null = showCliCard
    ? {
        value: "cli",
        label: "CLI quota",
        icon: Gauge,
        highlightDot: isCliActive ? "positive" : undefined,
        badge: data
          ? tabMetricPill(
              "cli",
              cliTabHeadlinePct != null
                ? formatQuotaPct(cliTabHeadlinePct, "% wk")
                : cliActiveRuns > 0
                  ? "CLI plan"
                  : "0% wk"
            )
          : undefined,
      }
    : null;

  const allApiTabItem: PageTabItem<BillingScope> = {
    value: "all",
    label: `All ${apiLabel} spend`,
    icon: Coins,
    badge: data ? tabMetricPill("all", formatUsdCompact(t?.total_api_spend_usd)) : undefined,
  };

  const apiReviewsTabItem: PageTabItem<BillingScope> = {
    value: "reviews",
    label: showCliCard ? "PR reviews (API)" : "PR reviews",
    icon: GitPullRequest,
    highlightDot: !isCliActive && showCliCard ? "positive" : undefined,
    badge: data ? tabMetricPill("reviews", formatUsdCompact(t?.billed_review_cost_usd)) : undefined,
  };

  const kbTabItem: PageTabItem<BillingScope> = {
    value: "kb",
    label: "KB generation",
    icon: BookOpen,
    badge: data ? tabMetricPill("kb", formatUsdCompact(kbSpend)) : undefined,
  };

  const usageTabs: Array<PageTabItem<BillingScope>> = !agyEnabled
    ? [allApiTabItem, apiReviewsTabItem, kbTabItem]
    : isCliActive
      ? [
          ...(cliTabItem ? [cliTabItem] : []),
          allApiTabItem,
          apiReviewsTabItem,
          kbTabItem,
        ]
      : [
          allApiTabItem,
          apiReviewsTabItem,
          ...(cliTabItem ? [cliTabItem] : []),
          kbTabItem,
        ];

  const allApiBreakdownStrip = (
    <section className="border-b border-[var(--border-hairline)] bg-[var(--bg-surface)]">
      <div
        className={`grid grid-cols-2 gap-px bg-[var(--border-hairline)] ${
          agyEnabled ? "lg:grid-cols-4" : "lg:grid-cols-3"
        }`}
      >
        <div className={`bg-[var(--bg-surface)] ${kpiStripCellCls}`}>
          <div className="flex items-center justify-between gap-2 text-[12px] text-[var(--ink-secondary)]">
            <span className="font-medium">All {apiLabel} spend</span>
            <span className="text-[11px] text-[var(--ink-muted)]">Billed USD</span>
          </div>
          <div className="tabular mt-1 text-[24px] font-semibold tracking-[-0.025em] text-[var(--ink-primary)]">
            {loading ? "…" : formatUsdCompact(t?.total_api_spend_usd)}
          </div>
          <div className="tabular mt-0.5 text-[11.5px] text-[var(--ink-muted)]">
            {combinedSpend > 0
              ? `${sharePct(reviewSpend, combinedSpend)} reviews · ${sharePct(kbSpend, combinedSpend)} KB${
                  agyEnabled && evalSpend > 0 ? ` · ${sharePct(evalSpend, combinedSpend)} evals` : ""
                }`
              : agyEnabled && cliActiveRuns > 0
                ? "No billed API usage (reviews on CLI)"
                : "No billed API usage in window"}
          </div>
        </div>

        <div className={`bg-[var(--bg-surface)] ${kpiStripCellCls}`}>
          <div className="flex items-center justify-between gap-2 text-[12px] text-[var(--ink-secondary)]">
            <span className="inline-flex items-center gap-1.5 font-medium">
              <span className="h-2 w-2 rounded-full bg-[#0f766e]" />
              PR reviews{showCliCard ? " (API)" : ""}
            </span>
            <button
              type="button"
              onClick={() => changeScope("reviews")}
              className="cursor-pointer text-[11.5px] font-medium text-[var(--accent-ink)] hover:underline"
            >
              Details
            </button>
          </div>
          <div className="mt-1 flex items-baseline gap-2">
            <span className="tabular text-[24px] font-semibold tracking-[-0.025em] text-[var(--ink-primary)]">
              {loading ? "…" : formatUsdCompact(t?.billed_review_cost_usd)}
            </span>
            {t?.review_cost_delta_pct != null && (
              <span
                className={`tabular text-[11.5px] font-medium ${
                  t.review_cost_delta_pct <= 0 ? "text-[var(--positive)]" : "text-[var(--negative)]"
                }`}
              >
                {t.review_cost_delta_pct > 0 ? "+" : ""}
                {t.review_cost_delta_pct.toFixed(0)}%
              </span>
            )}
          </div>
          <div className="tabular mt-0.5 text-[11.5px] text-[var(--ink-muted)]">
            {t
              ? `${formatInt(t.billed_bisect_runs)} API ${t.billed_bisect_runs === 1 ? "run" : "runs"}${
                  agyEnabled && apiFailoverRuns > 0
                    ? ` (${apiFailoverRuns} failover)`
                    : t.avg_cost_per_run_usd != null
                      ? ` · ${formatUsdCompact(t.avg_cost_per_run_usd)}/run`
                      : ""
                }`
              : "Recurring per-PR cost"}
          </div>
        </div>

        <div className={`bg-[var(--bg-surface)] ${kpiStripCellCls}`}>
          <div className="flex items-center justify-between gap-2 text-[12px] text-[var(--ink-secondary)]">
            <span className="inline-flex items-center gap-1.5 font-medium">
              <span className="h-2 w-2 rounded-full bg-[#2b5b84]" />
              KB generation
            </span>
            <button
              type="button"
              onClick={() => changeScope("kb")}
              className="cursor-pointer text-[11.5px] font-medium text-[var(--accent-ink)] hover:underline"
            >
              Details
            </button>
          </div>
          <div className="tabular mt-1 text-[24px] font-semibold tracking-[-0.025em] text-[var(--ink-primary)]">
            {loading ? "…" : formatUsdCompact(kbSpend)}
          </div>
          <div className="tabular mt-0.5 text-[11.5px] text-[var(--ink-muted)]">
            {kb
              ? `${formatInt(kb.totals.billed_snapshots)} billed ${
                  kb.totals.billed_snapshots === 1 ? "build" : "builds"
                } · ${
                  kb.schedule.enabled
                    ? `daily ${formatLocalDailyHour(kb.schedule.hour_utc).local}`
                    : "manual"
                }`
              : "Initial builds & incremental refreshes"}
          </div>
        </div>

        {agyEnabled && (
          <div className={`bg-[var(--bg-surface)] ${kpiStripCellCls}`}>
            <div className="flex items-center justify-between gap-2 text-[12px] text-[var(--ink-secondary)]">
              <span className="inline-flex items-center gap-1.5 font-medium">
                <span className="h-2 w-2 rounded-full bg-[#5925dc]" />
                Evals &amp; judge
              </span>
              <Link href="/evals" className="text-[11.5px] font-medium text-[var(--accent-ink)] hover:underline">
                Backtests
              </Link>
            </div>
            <div className="tabular mt-1 text-[24px] font-semibold tracking-[-0.025em] text-[var(--ink-primary)]">
              {loading ? "…" : formatUsdCompact(evalSpend)}
            </div>
            <div className="tabular mt-0.5 text-[11.5px] text-[var(--ink-muted)]">
              {t && t.eval_runs > 0
                ? `${formatInt(t.eval_runs)} runs (${formatUsdCompact(t.eval_review_cost_usd)} rev · ${formatUsdCompact(
                    t.eval_judge_cost_usd
                  )} judge)`
                : "Offline benchmark runs"}
            </div>
          </div>
        )}
      </div>

      {combinedSpend > 0 && (
        <div className="flex h-1.5 w-full overflow-hidden bg-[var(--bg-subtle)]" aria-hidden="true">
          {reviewSpend > 0 && (
            <div
              style={{ width: `${(reviewSpend / combinedSpend) * 100}%`, backgroundColor: "#0f766e" }}
              title={`PR reviews: ${formatUsdCompact(reviewSpend)}`}
            />
          )}
          {kbSpend > 0 && (
            <div
              style={{ width: `${(kbSpend / combinedSpend) * 100}%`, backgroundColor: "#2b5b84" }}
              title={`KB generation: ${formatUsdCompact(kbSpend)}`}
            />
          )}
          {agyEnabled && evalSpend > 0 && (
            <div
              style={{ width: `${(evalSpend / combinedSpend) * 100}%`, backgroundColor: "#5925dc" }}
              title={`Evals & judge: ${formatUsdCompact(evalSpend)}`}
            />
          )}
        </div>
      )}
    </section>
  );

  return (
    <div>
      <FilterBar
        title="Usage and spend"
        titleBadge={revalidating ? <RevalidatingPill /> : undefined}
        subtitle={
          !agyEnabled
            ? "Billed LLM API spend across PR reviews and knowledge base generation"
            : isCliActive
              ? `Antigravity CLI plan quota capacity, per-run burn & efficiency alongside billed ${apiLabel} spend`
              : `Billed ${apiLabel} spend and Antigravity CLI plan quota separated across PR reviews, KB generation, and evals`
        }
        filters={filters}
        onChange={setFilters}
        exportDataset={effectiveScope === "kb" ? "kb" : "runs"}
        tabs={
          <PageTabs<BillingScope>
            ariaLabel="Usage and spend view"
            value={effectiveScope}
            tabs={usageTabs}
            onChange={changeScope}
          />
        }
      />

      {error && data && (
        <ErrorBanner
          title="Could not refresh usage analytics"
          message={error}
          onRetry={() => load(false)}
          onDismiss={() => setError(null)}
        />
      )}

      {loading && !data ? (
        <DashboardSkeleton
          variant="usage"
          label={agyEnabled ? "Loading usage & CLI quota" : "Loading usage and spend"}
        />
      ) : error && !data ? (
        <div className="p-6">
          <ErrorBanner
            variant="card"
            title="Could not load usage analytics"
            message={error}
            onRetry={() => load(false)}
          />
        </div>
      ) : (
        <>

      {effectiveScope === "kb" ? (
        <>
          {kb && (
            <section className="border-b border-[var(--border-hairline)] bg-[var(--bg-canvas)] px-6 py-4">
              <div className="flex flex-wrap items-start justify-between gap-4">
                <div className="space-y-1">
                  <div className="flex items-center gap-2 text-[13px] font-medium text-[var(--ink-primary)]">
                    <Clock className="h-4 w-4 text-[#2b5b84]" />
                    {kb.schedule.enabled
                      ? `Scheduled daily incremental refresh at ${formatScheduleHourLocalFirst(kb.schedule.hour_utc)}`
                      : "Scheduled KB refresh is disabled (manual CLI updates only)"}
                  </div>
                  <p className="max-w-3xl text-[12px] text-[var(--ink-muted)]">
                    Only repos already bootstrapped with a <code className="font-mono">manifest.json</code> are updated,
                    regenerating just the domain docs whose file globs overlap commits since the last indexed SHA. Uses{" "}
                    <code className="font-mono">{kb.schedule.model}</code> and is tracked separately from the PR review
                    UTC budget caps.
                  </p>
                </div>
                <Link
                  href="/kb"
                  className={`shrink-0 ${buttonSecondaryCls}`}
                >
                  <BookOpen className="h-3.5 w-3.5 text-[var(--ink-muted)]" />
                  Browse KB docs
                </Link>
              </div>

              <div className="mt-3 flex flex-wrap items-center gap-x-6 gap-y-2 border-t border-[var(--border-hairline)] pt-3 text-[12px] text-[var(--ink-secondary)]">
                <span>
                  Last sweep:{" "}
                  <strong
                    className="tabular font-medium text-[var(--ink-primary)]"
                    title={formatLocalDateTimeFull(kb.schedule.last_refresh_at)}
                  >
                    {formatLocalDateTime(kb.schedule.last_refresh_at, { fallback: "" }) ||
                      kb.schedule.last_refresh_date ||
                      "Never"}
                  </strong>
                </span>
                {kb.schedule.next_refresh_utc && (
                  <span>
                    Next sweep:{" "}
                    <strong
                      className="tabular font-medium text-[var(--ink-primary)]"
                      title={formatLocalDateTimeFull(kb.schedule.next_refresh_utc)}
                    >
                      {formatLocalDateTime(kb.schedule.next_refresh_utc, { includeTz: true })}
                    </strong>
                  </span>
                )}
                <span className="inline-flex flex-wrap items-center gap-1.5">
                  Indexed ({kb.schedule.indexed_repos.length}):
                  {kb.schedule.indexed_repos.length > 0 ? (
                    kb.schedule.indexed_repos.map((r) => (
                      <span
                        key={r}
                        className="rounded bg-[var(--bg-surface)] px-1.5 py-0.5 font-mono text-[11px] text-[var(--ink-primary)] ring-1 ring-[var(--border-hairline)]"
                      >
                        {shortRepo(r)}
                      </span>
                    ))
                  ) : (
                    <span className="text-[var(--ink-muted)]">None</span>
                  )}
                </span>
                <span className="inline-flex flex-wrap items-center gap-1.5">
                  Queued for next refresh ({kb.schedule.pending_dirty_repos.length}):
                  {kb.schedule.pending_dirty_repos.length > 0 ? (
                    kb.schedule.pending_dirty_repos.map((r) => (
                      <span
                        key={r}
                        className="rounded bg-[var(--p1-soft)] px-1.5 py-0.5 font-mono text-[11px] font-medium text-[var(--p1)]"
                      >
                        {shortRepo(r)}
                      </span>
                    ))
                  ) : (
                    <span className="text-[var(--ink-muted)]">Up to date</span>
                  )}
                </span>
              </div>
              {filters.author && (
                <div className="mt-2.5 text-[11.5px] text-[var(--ink-muted)]">
                  Note: KB generation runs at the repository level and is unaffected by the author filter (
                  <span className="font-mono">{filters.author}</span>).
                </div>
              )}
            </section>
          )}

          <div className="grid grid-cols-2 gap-px border-b border-[var(--border-hairline)] bg-[var(--border-hairline)] md:grid-cols-5">
            <div className={`bg-[var(--bg-surface)] ${kpiStripCellCls}`}>
              <div className="text-[12px] text-[var(--ink-secondary)]">KB spend (window)</div>
              <div className="mt-1 flex items-baseline gap-2">
                <span className="tabular text-[24px] font-semibold tracking-[-0.025em]">
                  {loading ? "…" : formatUsdCompact(kb?.totals.cost_usd)}
                </span>
                {kb?.totals.cost_delta_pct != null && (
                  <span
                    className={`tabular text-[11.5px] font-medium ${
                      kb.totals.cost_delta_pct <= 0 ? "text-[var(--positive)]" : "text-[var(--negative)]"
                    }`}
                  >
                    {kb.totals.cost_delta_pct > 0 ? "+" : ""}
                    {kb.totals.cost_delta_pct.toFixed(0)}%
                  </span>
                )}
              </div>
              <div className="tabular mt-0.5 text-[11.5px] text-[var(--ink-muted)]">
                {kb && kb.totals.repos_indexed > 0
                  ? `Across ${formatInt(kb.totals.repos_indexed)} ${kb.totals.repos_indexed === 1 ? "repo" : "repos"}`
                  : "No snapshots in window"}
              </div>
            </div>

            <div className={`bg-[var(--bg-surface)] ${kpiStripCellCls}`}>
              <div className="text-[12px] text-[var(--ink-secondary)]">Billed builds</div>
              <div className="tabular mt-1 text-[24px] font-semibold tracking-[-0.025em]">
                {loading ? "…" : formatInt(kb?.totals.billed_snapshots)}
              </div>
              <div className="tabular mt-0.5 text-[11.5px] text-[var(--ink-muted)]">
                {kb
                  ? `${formatInt(kb.totals.snapshots)} total snapshot${kb.totals.snapshots === 1 ? "" : "s"} (incl. imports)`
                  : "—"}
              </div>
            </div>

            <div className={`bg-[var(--bg-surface)] ${kpiStripCellCls}`}>
              <div className="text-[12px] text-[var(--ink-secondary)]">Avg / billed build</div>
              <div className="tabular mt-1 text-[24px] font-semibold tracking-[-0.025em]">
                {loading ? "…" : formatUsdCompact(kb?.totals.avg_cost_per_billed_snapshot_usd)}
              </div>
              <div className="tabular mt-0.5 text-[11.5px] text-[var(--ink-muted)]">
                {kb ? `${formatTokens(kb.totals.prompt_tokens)} prompt tokens` : "—"}
              </div>
            </div>

            <div className={`bg-[var(--bg-surface)] ${kpiStripCellCls}`}>
              <div className="text-[12px] text-[var(--ink-secondary)]">Today / MTD (UTC)</div>
              <div className="tabular mt-1 text-[24px] font-semibold tracking-[-0.025em]">
                {loading
                  ? "…"
                  : `${formatUsdCompact(kb?.totals.today_utc_usd)} / ${formatUsdCompact(kb?.totals.mtd_utc_usd)}`}
              </div>
              <div className="mt-0.5 text-[11.5px] text-[var(--ink-muted)]">Org-wide KB spend</div>
            </div>

            <div className={`col-span-2 bg-[var(--bg-surface)] ${kpiStripCellCls} md:col-span-1`}>
              <div className="text-[12px] text-[var(--ink-secondary)]">Cache hit rate</div>
              <div className="tabular mt-1 text-[24px] font-semibold tracking-[-0.025em]">
                {loading ? "…" : formatPct(kb?.totals.cache_hit_pct)}
              </div>
              <div className="tabular mt-0.5 text-[11.5px] text-[var(--ink-muted)]">
                {kb?.totals.cache_savings_usd
                  ? `Saved ${formatUsdCompact(kb.totals.cache_savings_usd)}`
                  : "Each domain doc synthesizes fresh"}
              </div>
            </div>
          </div>

          {kb && kb.totals.prompt_tokens > 0 && (
            <section className="border-b border-[var(--border-hairline)] bg-[var(--bg-surface)] px-6 py-4">
              <div className="mb-2.5 flex flex-wrap items-baseline justify-between gap-2">
                <h2 className="text-[13px] font-medium text-[var(--ink-secondary)]">
                  Token billing mix (KB generation · estimated at {kb.schedule.model} rates)
                </h2>
                <div className="tabular text-[12px] text-[var(--ink-muted)]">
                  {formatTokens(kb.totals.uncached_prompt_tokens)} uncached · {formatTokens(kb.totals.cached_tokens)}{" "}
                  cached · {formatTokens(kb.totals.output_tokens)} output · {formatTokens(kb.totals.thinking_tokens)}{" "}
                  thinking tokens
                </div>
              </div>
              <CostMixBar
                uncachedUsd={kb.totals.uncached_input_cost_usd}
                cachedUsd={kb.totals.cached_input_cost_usd}
                outputUsd={kb.totals.output_cost_usd}
                thinkingUsd={kb.totals.thinking_cost_usd}
              />
            </section>
          )}

          <div className="grid grid-cols-1 divide-y divide-[var(--border-hairline)] border-b border-[var(--border-hairline)] bg-[var(--bg-surface)] xl:grid-cols-[1.1fr_1.4fr] xl:divide-x xl:divide-y-0">
            <section className="p-6">
              <div className="mb-1 flex flex-wrap items-center justify-between gap-2">
                <h2 className="text-[13.5px] font-medium text-[var(--ink-secondary)]">KB generation over time</h2>
                <SegmentedControl
                  value={kbChartMode}
                  onChange={setKbChartMode}
                  ariaLabel="KB chart metric"
                  options={[
                    { value: "spend", label: "Spend $" },
                    { value: "cumulative", label: "Cumulative" },
                    { value: "snapshots", label: "Snapshots" },
                  ]}
                />
              </div>
              <p className="mb-4 text-[12px] text-[var(--ink-muted)]">
                Isolated from PR review traffic so initial repo indexing spikes stay separate from ongoing review spend.
              </p>
              <div className="h-[220px]">
                <ResponsiveContainer width="100%" height="100%">
                  <ComposedChart data={kbSeries} margin={{ top: 6, right: 8, left: -10, bottom: 0 }}>
                    <CartesianGrid vertical={false} stroke="#eceff3" />
                    <XAxis
                      dataKey="bucket"
                      tickFormatter={formatBucketLabel}
                      tick={{ fontSize: 11, fill: "#667085" }}
                      axisLine={false}
                      tickLine={false}
                    />
                    <YAxis
                      tick={{ fontSize: 11, fill: "#667085" }}
                      axisLine={false}
                      tickLine={false}
                      allowDecimals={kbChartMode !== "snapshots"}
                      tickFormatter={(v) => (kbChartMode === "snapshots" ? String(v) : formatAxisUsd(Number(v)))}
                    />
                    <Tooltip
                      labelFormatter={(v) => formatBucketLabel(String(v))}
                      formatter={(v) =>
                        kbChartMode === "snapshots" ? `${formatInt(Number(v))} snapshots` : formatUsdCompact(Number(v))
                      }
                      contentStyle={{ borderRadius: 6, border: "1px solid #d0d5dd", fontSize: 12 }}
                    />
                    {kbChartMode === "spend" && (
                      <Bar
                        dataKey="kb_cost_usd"
                        name="KB generation"
                        fill="#2b5b84"
                        radius={[3, 3, 0, 0]}
                        maxBarSize={28}
                      />
                    )}
                    {kbChartMode === "cumulative" && (
                      <Area
                        type="monotone"
                        dataKey="kb_cumulative_cost_usd"
                        name="Cumulative KB spend"
                        stroke="#2b5b84"
                        strokeWidth={2}
                        fill="#2b5b84"
                        fillOpacity={0.12}
                        dot={kbSeries.length <= 5 ? { r: 3, fill: "#2b5b84" } : false}
                      />
                    )}
                    {kbChartMode === "snapshots" && (
                      <Bar
                        dataKey="kb_snapshots"
                        name="Snapshots"
                        fill="#475467"
                        radius={[3, 3, 0, 0]}
                        maxBarSize={28}
                      />
                    )}
                  </ComposedChart>
                </ResponsiveContainer>
              </div>
            </section>

            <div className="overflow-x-auto">
              <div className="border-b border-[var(--border-hairline)] px-6 py-3 text-[13px] font-medium text-[var(--ink-secondary)]">
                KB spend by repository
              </div>
              <table className="w-full border-collapse text-left text-[13px]">
                <thead>
                  <tr className={tableHeaderRowCls}>
                    <th className="py-2.5 pl-6 pr-3">Repository</th>
                    <th className="px-3 py-2.5 text-right">Builds</th>
                    <th className="px-3 py-2.5 text-right">Domains</th>
                    <th className="px-3 py-2.5 text-right">In / out / think</th>
                    <th className="px-3 py-2.5">Latest SHA</th>
                    <th className="py-2.5 pl-3 pr-6 text-right">KB cost</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[var(--border-hairline)]">
                  {pagedKbRepoRows.map((r) => {
                    const commitUrl = safeGithubUrl(r.latest_commit_url);
                    return (
                      <tr key={r.repository} className={tableRowHoverCls}>
                        <td className="whitespace-nowrap py-2.5 pl-6 pr-3 font-mono text-[12px]">
                          <a
                            href={`https://github.com/${r.repository}`}
                            target="_blank"
                            rel="noreferrer"
                            className="hover:text-[var(--accent-ink)] hover:underline"
                          >
                            {shortRepo(r.repository)}
                          </a>
                        </td>
                        <td className="tabular whitespace-nowrap px-3 py-2.5 text-right">
                          {r.billed_snapshots}
                          {r.snapshots > r.billed_snapshots && (
                            <span className="text-[11px] text-[var(--ink-muted)]"> / {r.snapshots}</span>
                          )}
                        </td>
                        <td className="tabular px-3 py-2.5 text-right text-[var(--ink-secondary)]">
                          {r.domain_count > 0 ? r.domain_count : "—"}
                        </td>
                        <td className="tabular whitespace-nowrap px-3 py-2.5 text-right text-[11.5px] text-[var(--ink-muted)]">
                          {r.prompt_tokens > 0
                            ? `${formatTokens(r.prompt_tokens)} / ${formatTokens(r.output_tokens)} / ${formatTokens(
                                r.thinking_tokens
                              )}`
                            : "—"}
                        </td>
                        <td className="whitespace-nowrap px-3 py-2.5 font-mono text-[11.5px] text-[var(--ink-muted)]">
                          {commitUrl ? (
                            <a
                              href={commitUrl}
                              target="_blank"
                              rel="noreferrer"
                              className="hover:text-[var(--accent-ink)] hover:underline"
                            >
                              {r.latest_commit_sha.slice(0, 7)}
                            </a>
                          ) : (
                            r.latest_commit_sha.slice(0, 7)
                          )}
                        </td>
                        <td className="tabular py-2.5 pl-3 pr-6 text-right font-medium">{formatUsdCompact(r.cost_usd)}</td>
                      </tr>
                    );
                  })}
                  {(!kb || kb.by_repository.length === 0) && (
                    <tr>
                      <td colSpan={6} className="px-6 py-8 text-center text-[var(--ink-muted)]">
                        No KB snapshots recorded in this window.
                      </td>
                    </tr>
                  )}
                </tbody>
              </table>
              {kbRepoRows.length > USAGE_TABLE_PAGE_SIZE && (
                <Pagination
                  page={kbRepoPage}
                  pageSize={USAGE_TABLE_PAGE_SIZE}
                  total={kbRepoRows.length}
                  itemLabel="repos"
                  onPageChange={setKbRepoPage}
                />
              )}
            </div>
          </div>

          <section className="border-b border-[var(--border-hairline)] bg-[var(--bg-surface)]">
            <TableSectionHeader
              title="KB snapshot billing log"
              count={kb?.totals.snapshots ?? kb?.snapshots.length}
              description={
                kb && kb.totals.snapshots > kb.snapshots.length
                  ? `Showing the latest ${formatInt(kb.snapshots.length)} of ${formatInt(kb.totals.snapshots)} snapshots in this window.`
                  : "Initial builds, incremental refreshes, and imports recorded in the selected window."
              }
              actions={
                <span className="text-[11.5px] text-[var(--ink-muted)]">
                  Use &ldquo;Export CSV&rdquo; above to download KB snapshot rows
                </span>
              }
            />
            <div className="overflow-x-auto">
              <table className="w-full border-collapse text-left text-[13px]">
                <thead>
                  <tr className={tableHeaderRowCls}>
                    <th className="py-2.5 pl-6 pr-3">Repository</th>
                    <th className="px-3 py-2.5">Type</th>
                    <th className="px-3 py-2.5">Commit</th>
                    <th className="px-3 py-2.5 text-right">Domains</th>
                    <th className="px-3 py-2.5 text-right">Prompt</th>
                    <th className="px-3 py-2.5 text-right">Cached</th>
                    <th className="px-3 py-2.5 text-right">Output</th>
                    <th className="px-3 py-2.5 text-right">Thinking</th>
                    <th className="px-3 py-2.5">Cost mix</th>
                    <th className="px-3 py-2.5 text-right">Cost</th>
                    <th className="py-2.5 pl-3 pr-6 text-right">Created</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[var(--border-hairline)]">
                  {pagedKbSnapshotRows.map((s) => {
                    const commitUrl =
                      safeGithubUrl(s.commit_url) ||
                      (s.commit_sha && s.commit_sha !== "unknown"
                        ? githubCommitUrl(s.repository, s.commit_sha)
                        : undefined);
                    return (
                      <tr key={s.id} className={tableRowHoverCls}>
                        <td className="whitespace-nowrap py-2.5 pl-6 pr-3 font-mono text-[12px]">
                          {shortRepo(s.repository)}
                        </td>
                        <td className="whitespace-nowrap px-3 py-2.5">
                          <div className="inline-flex items-center gap-1.5">
                            <KbKindBadge kind={s.kind} />
                            {s.is_current && (
                              <span className="rounded bg-emerald-50 px-1.5 py-0.5 text-[10px] font-medium text-emerald-700">
                                current
                              </span>
                            )}
                          </div>
                        </td>
                        <td className="whitespace-nowrap px-3 py-2.5 font-mono text-[11.5px] text-[var(--ink-muted)]">
                          {commitUrl ? (
                            <a
                              href={commitUrl}
                              target="_blank"
                              rel="noreferrer"
                              className="inline-flex items-center gap-1 hover:text-[var(--accent-ink)] hover:underline"
                            >
                              {s.commit_sha.slice(0, 7)}
                              <ExternalLink className="h-3 w-3" />
                            </a>
                          ) : (
                            s.commit_sha.slice(0, 7)
                          )}
                        </td>
                        <td className="tabular px-3 py-2.5 text-right text-[var(--ink-secondary)]">
                          {s.domain_count > 0 ? s.domain_count : "—"}
                        </td>
                        <td className="tabular px-3 py-2.5 text-right">
                          {s.prompt_tokens > 0 ? formatTokens(s.prompt_tokens) : "—"}
                        </td>
                        <td className="tabular px-3 py-2.5 text-right text-[var(--ink-muted)]">
                          {s.prompt_tokens > 0 ? formatTokens(s.cached_tokens) : "—"}
                        </td>
                        <td className="tabular px-3 py-2.5 text-right text-[var(--ink-secondary)]">
                          {s.output_tokens > 0 ? formatTokens(s.output_tokens) : "—"}
                        </td>
                        <td className="tabular px-3 py-2.5 text-right text-[var(--ink-secondary)]">
                          {s.thinking_tokens > 0 ? formatTokens(s.thinking_tokens) : "—"}
                        </td>
                        <td className="w-24 px-3 py-2.5">
                          <CostMixBar
                            uncachedUsd={s.cost_breakdown.uncached_input_usd}
                            cachedUsd={s.cost_breakdown.cached_input_usd}
                            outputUsd={s.cost_breakdown.output_usd}
                            thinkingUsd={s.cost_breakdown.thinking_usd}
                            compact
                            showLegend={false}
                          />
                        </td>
                        <td className="tabular whitespace-nowrap px-3 py-2.5 text-right font-medium">
                          {formatUsdCompact(s.cost_usd)}
                        </td>
                        <td
                          className="tabular whitespace-nowrap py-2.5 pl-3 pr-6 text-right text-[12px] text-[var(--ink-muted)]"
                          title={formatLocalDateTimeFull(s.created_at)}
                        >
                          {formatDateTimeShort(s.created_at)}
                        </td>
                      </tr>
                    );
                  })}
                  {(!kb || kb.snapshots.length === 0) && (
                    <tr>
                      <td colSpan={11} className="px-6 py-8 text-center text-[var(--ink-muted)]">
                        No KB generation snapshots recorded in this window.
                      </td>
                    </tr>
                  )}
                </tbody>
              </table>
              {kbSnapshotRows.length > USAGE_TABLE_PAGE_SIZE && (
                <Pagination
                  page={kbSnapPage}
                  pageSize={USAGE_TABLE_PAGE_SIZE}
                  total={kbSnapshotRows.length}
                  itemLabel="snapshots"
                  onPageChange={setKbSnapPage}
                />
              )}
            </div>
          </section>
        </>
      ) : effectiveScope === "cli" ? (
        <>
          {cliCapacityHero}

          <div className="grid grid-cols-2 gap-px border-b border-[var(--border-hairline)] bg-[var(--border-hairline)] md:grid-cols-3 xl:grid-cols-6">
            <div className={`bg-[var(--bg-surface)] ${kpiStripCellCls}`}>
              <div className="text-[12px] text-[var(--ink-secondary)]">
                {cliPriorWeeksRuns > 0 ? "Selected range CLI burn" : "Current 7d CLI burn"}
              </div>
              <div className="tabular mt-1 text-[24px] font-semibold tracking-[-0.025em] text-[var(--accent-ink)]">
                {loading
                  ? "…"
                  : cliTotals?.weekly_usage_pct != null
                    ? formatQuotaPct(cliTotals.weekly_usage_pct, "% wk")
                    : cliActiveRuns > 0
                      ? "CLI plan"
                      : "0% wk"}
              </div>
              <div className="tabular mt-0.5 text-[11.5px] text-[var(--ink-muted)]">
                {cliPriorWeeksRuns > 0
                  ? `${formatQuotaPct(cliCurWeekPct, "%")} this wk (${formatInt(cliCurWeekRuns)}) · ${formatQuotaPct(
                      cliPriorWeeksPct,
                      "%"
                    )} prior (${formatInt(cliPriorWeeksRuns)})`
                  : cliTotals
                    ? `${formatInt(cliTotals.completed_runs)} completed${
                        cliExtraRuns > 0 ? ` · ${cliExtraRuns} shadow/err` : ""
                      }`
                    : "—"}
              </div>
            </div>

            <div className={`bg-[var(--bg-surface)] ${kpiStripCellCls}`}>
              <div className="text-[12px] text-[var(--ink-secondary)]">Avg weekly % / run</div>
              <div className="tabular mt-1 text-[24px] font-semibold tracking-[-0.025em]">
                {loading ? "…" : formatQuotaPct(cliTotals?.avg_weekly_pct_per_run, "% wk")}
              </div>
              <div className="tabular mt-0.5 text-[11.5px] text-[var(--ink-muted)]">
                {cliTotals?.p50_weekly_pct_per_run != null
                  ? `p50 ${formatQuotaPct(cliTotals.p50_weekly_pct_per_run, "%")} · p90 ${formatQuotaPct(
                      cliTotals.p90_weekly_pct_per_run,
                      "%"
                    )}`
                  : "Per-review share of weekly limit"}
              </div>
            </div>

            <div className={`bg-[var(--bg-surface)] ${kpiStripCellCls}`}>
              <div className="text-[12px] text-[var(--ink-secondary)]">Weekly % / PR</div>
              <div className="tabular mt-1 text-[24px] font-semibold tracking-[-0.025em]">
                {loading ? "…" : formatQuotaPct(cliTotals?.weekly_pct_per_reviewed_pr, "% wk")}
              </div>
              <div className="tabular mt-0.5 text-[11.5px] text-[var(--ink-muted)]">
                {cliTotals && cliTotals.prs_reviewed > 0
                  ? `${formatInt(cliTotals.prs_reviewed)} ${cliTotals.prs_reviewed === 1 ? "PR" : "PRs"} reviewed on CLI`
                  : "No CLI PRs in window"}
              </div>
            </div>

            <div className={`bg-[var(--bg-surface)] ${kpiStripCellCls}`}>
              <div className="text-[12px] text-[var(--ink-secondary)]">Weekly % / finding</div>
              <div className="tabular mt-1 text-[24px] font-semibold tracking-[-0.025em]">
                {loading ? "…" : formatQuotaPct(cliTotals?.weekly_pct_per_finding, "% wk")}
              </div>
              <div className="tabular mt-0.5 text-[11.5px] text-[var(--ink-muted)]">
                {cliTotals && cliTotals.findings_count > 0
                  ? `${formatInt(cliTotals.findings_count)} findings${
                      cliTotals.weekly_pct_per_addressed_finding != null
                        ? ` · ${formatQuotaPct(cliTotals.weekly_pct_per_addressed_finding, "%")}/fixed`
                        : ""
                    }`
                  : "No findings filed"}
              </div>
            </div>

            <div className={`bg-[var(--bg-surface)] ${kpiStripCellCls}`}>
              <div className="text-[12px] text-[var(--ink-secondary)]">Avg 5-hour % / run</div>
              <div className="tabular mt-1 text-[24px] font-semibold tracking-[-0.025em]">
                {loading ? "…" : formatQuotaPct(cliTotals?.avg_5h_pct_per_run, "% 5h")}
              </div>
              <div className="tabular mt-0.5 text-[11.5px] text-[var(--ink-muted)]">
                {cliTotals?.cache_hit_pct != null
                  ? `${formatPct(cliTotals.cache_hit_pct)} cache hit · ${formatUsdCompact(
                      cliTotals.equivalent_api_usd
                    )} equiv`
                  : "5-hour rolling window share"}
              </div>
            </div>

            <div className={`bg-[var(--bg-surface)] ${kpiStripCellCls}`}>
              <div className="text-[12px] text-[var(--ink-secondary)]">Latency p50 / p90</div>
              <div className="tabular mt-1 text-[24px] font-semibold tracking-[-0.025em]">
                {loading
                  ? "…"
                  : cliTotals?.p50_latency_s != null
                    ? `${formatDurationShort(cliTotals.p50_latency_s)} / ${formatDurationShort(cliTotals.p90_latency_s)}`
                    : "—"}
              </div>
              <div className="tabular mt-0.5 text-[11.5px] text-[var(--ink-muted)]">
                {cliTotals
                  ? `${cliTotals.avg_turns_per_run != null ? `avg ${cliTotals.avg_turns_per_run} turns · ` : ""}${formatInt(
                      cliActiveRuns
                    )} active`
                  : "—"}
              </div>
            </div>
          </div>

          {cliTotals && cliTotals.prompt_tokens > 0 && (
            <section className="border-b border-[var(--border-hairline)] bg-[var(--bg-surface)] px-6 py-4">
              <div className="mb-2.5 flex flex-wrap items-baseline justify-between gap-2">
                <h2 className="text-[13px] font-medium text-[var(--ink-secondary)]">
                  Token quota weight mix (Antigravity CLI plan · proportional to quota consumption)
                </h2>
                <div className="tabular text-[12px] text-[var(--ink-muted)]">
                  {formatTokens(cliTotals.uncached_prompt_tokens)} uncached ·{" "}
                  {formatTokens(cliTotals.cached_tokens)} cached · {formatTokens(cliTotals.output_tokens)} output ·{" "}
                  {formatTokens(cliTotals.thinking_tokens)} thinking
                  {cliTotals.cache_savings_equiv_usd != null && cliTotals.cache_savings_equiv_usd > 0 && (
                    <span className="ml-2 font-medium text-[var(--positive)]">
                      · ~{formatUsdCompact(cliTotals.cache_savings_equiv_usd)} saved via caching
                    </span>
                  )}
                </div>
              </div>
              <CostMixBar
                uncachedUsd={cliTotals.uncached_input_equiv_usd}
                cachedUsd={cliTotals.cached_input_equiv_usd}
                outputUsd={cliTotals.output_equiv_usd}
                thinkingUsd={cliTotals.thinking_equiv_usd}
              />
            </section>
          )}

          {/* Reworked CLI 2-column chart deck — always rich even on Day 1 */}
          <div className="grid grid-cols-1 divide-y divide-[var(--border-hairline)] border-b border-[var(--border-hairline)] bg-[var(--bg-surface)] lg:grid-cols-2 lg:divide-x lg:divide-y-0">
            <section className="p-6">
              <div className="mb-1 flex flex-wrap items-center justify-between gap-2">
                <h2 className="text-[13.5px] font-medium text-[var(--ink-secondary)]">
                  {effectiveCliChartMode === "per_run"
                    ? "CLI quota burn per review"
                    : effectiveCliChartMode === "weekly"
                      ? "CLI weekly quota usage over time"
                      : effectiveCliChartMode === "burst5h"
                        ? "CLI 5-hour burst quota over time"
                        : "Cumulative CLI weekly quota"}
                </h2>
                <SegmentedControl
                  value={effectiveCliChartMode}
                  onChange={(next) => {
                    cliChartTouchedRef.current = true;
                    setCliChartMode(next);
                  }}
                  ariaLabel="CLI quota chart view"
                  options={[
                    ...(cliTimeline.length > 0 ? [{ value: "per_run" as const, label: "Per run" }] : []),
                    { value: "weekly", label: "Weekly %" },
                    { value: "burst5h", label: "5h %" },
                    { value: "cumulative", label: "Cumulative" },
                  ]}
                />
              </div>
              <p className="mb-4 text-[12px] text-[var(--ink-muted)]">
                {effectiveCliChartMode === "per_run" &&
                  (hasTimelineQuotaPct
                    ? `Chronological weekly quota share for the latest ${cliTimeline.length} active CLI ${
                        cliTimeline.length === 1 ? "review" : "reviews"
                      }, shaded by thinking effort.`
                    : `API-equivalent weight for the latest ${cliTimeline.length} active CLI ${
                        cliTimeline.length === 1 ? "review" : "reviews"
                      } (pending live quota % calibration), shaded by thinking effort.`)}
                {effectiveCliChartMode === "weekly" &&
                  "Share of the 7-day rolling Antigravity CLI limit consumed by PR reviews in each bucket."}
                {effectiveCliChartMode === "burst5h" &&
                  "Share of the 5-hour burst limit consumed per time bucket."}
                {effectiveCliChartMode === "cumulative" &&
                  "Running cumulative weekly CLI quota percentage consumed across active buckets."}
              </p>
              <div className="h-[235px]">
                {effectiveCliChartMode === "per_run" ? (
                  <ResponsiveContainer width="100%" height="100%">
                    <ComposedChart data={cliTimeline} margin={{ top: 6, right: 8, left: -8, bottom: 0 }}>
                      <CartesianGrid vertical={false} stroke="#eceff3" />
                      <XAxis
                        dataKey="label"
                        tickFormatter={compactRunTick}
                        tick={{ fontSize: 11, fill: "#667085" }}
                        axisLine={false}
                        tickLine={false}
                      />
                      <YAxis
                        tick={{ fontSize: 11, fill: "#667085" }}
                        axisLine={false}
                        tickLine={false}
                        tickFormatter={(v) =>
                          hasTimelineQuotaPct ? formatAxisPct(Number(v)) : formatAxisUsd(Number(v))
                        }
                      />
                      <Tooltip content={<CliRunTooltip />} />
                      <Bar
                        dataKey={hasTimelineQuotaPct ? "cli_weekly_usage_pct" : "equivalent_api_usd"}
                        name={hasTimelineQuotaPct ? "Weekly quota %" : "API-equiv ref ($)"}
                        radius={[3, 3, 0, 0]}
                        maxBarSize={28}
                      >
                        {cliTimeline.map((entry) => (
                          <Cell key={entry.id} fill={effortBarColor(entry.thinking_level)} />
                        ))}
                      </Bar>
                    </ComposedChart>
                  </ResponsiveContainer>
                ) : (
                  <ResponsiveContainer width="100%" height="100%">
                    <ComposedChart data={cliSeries} margin={{ top: 6, right: 8, left: -8, bottom: 0 }}>
                      <CartesianGrid vertical={false} stroke="#eceff3" />
                      <XAxis
                        dataKey="bucket"
                        tickFormatter={formatBucketLabel}
                        tick={{ fontSize: 11, fill: "#667085" }}
                        axisLine={false}
                        tickLine={false}
                      />
                      <YAxis
                        tick={{ fontSize: 11, fill: "#667085" }}
                        axisLine={false}
                        tickLine={false}
                        tickFormatter={(v) => formatAxisPct(Number(v))}
                      />
                      <Tooltip
                        labelFormatter={(v) => formatBucketLabel(String(v))}
                        formatter={(v) =>
                          effectiveCliChartMode === "burst5h"
                            ? formatQuotaPct(Number(v), "% 5h")
                            : formatQuotaPct(Number(v), "% wk")
                        }
                        contentStyle={{ borderRadius: 6, border: "1px solid #d0d5dd", fontSize: 12 }}
                      />
                      {effectiveCliChartMode === "weekly" && (
                        <Bar
                          dataKey="cli_weekly_usage_pct"
                          name="CLI weekly quota"
                          fill="#fe661a"
                          radius={[3, 3, 0, 0]}
                          maxBarSize={28}
                        />
                      )}
                      {effectiveCliChartMode === "burst5h" && (
                        <Bar
                          dataKey="cli_5h_usage_pct"
                          name="CLI 5h burst quota"
                          fill="#c2410c"
                          radius={[3, 3, 0, 0]}
                          maxBarSize={28}
                        />
                      )}
                      {effectiveCliChartMode === "cumulative" && (
                        <Area
                          type="monotone"
                          dataKey="cli_cumulative_weekly_usage_pct"
                          name="Cumulative weekly %"
                          stroke="#fe661a"
                          strokeWidth={2}
                          fill="#fe661a"
                          fillOpacity={0.14}
                          dot={cliSeries.length <= 6 ? { r: 3.5, fill: "#fe661a" } : false}
                        />
                      )}
                    </ComposedChart>
                  </ResponsiveContainer>
                )}
              </div>
              {effectiveCliChartMode === "per_run" && (
                <div className="mt-2.5 flex flex-wrap items-center gap-x-4 gap-y-1 text-[11.5px] text-[var(--ink-muted)]">
                  <span className="inline-flex items-center gap-1.5">
                    <span className="h-2 w-2 rounded-full bg-[#c2410c]" /> high effort
                  </span>
                  <span className="inline-flex items-center gap-1.5">
                    <span className="h-2 w-2 rounded-full bg-[#fe661a]" /> medium effort
                  </span>
                  <span className="inline-flex items-center gap-1.5">
                    <span className="h-2 w-2 rounded-full bg-[#0f766e]" /> low effort
                  </span>
                </div>
              )}
            </section>

            <section className="p-6">
              <div className="mb-1 flex flex-wrap items-center justify-between gap-2">
                <h2 className="text-[13.5px] font-medium text-[var(--ink-secondary)]">
                  {effectiveCliEffMode === "speed"
                    ? "CLI turns & review duration"
                    : effectiveCliEffMode === "cache"
                      ? "CLI prefix-cache hit rate"
                      : "CLI quota weight by effort"}
                </h2>
                <SegmentedControl
                  value={effectiveCliEffMode}
                  onChange={(next) => {
                    cliEffTouchedRef.current = true;
                    setCliEffMode(next);
                  }}
                  ariaLabel="CLI efficiency chart view"
                  options={[
                    ...(cliTimeline.length > 0 ? [{ value: "speed" as const, label: "Turns & time" }] : []),
                    { value: "cache", label: "Cache %" },
                    ...(cliEffortChartData.length > 0 ? [{ value: "effort" as const, label: "By effort" }] : []),
                  ]}
                />
              </div>
              <p className="mb-4 text-[12px] text-[var(--ink-muted)]">
                {effectiveCliEffMode === "speed" &&
                  "Tool turns (bars) vs end-to-end duration in seconds (line) across recent active CLI runs."}
                {effectiveCliEffMode === "cache" &&
                  (usePerRunCliCache
                    ? "Per-run prefix-cache hit rate. Staying above 75% keeps multi-turn CLI reviews lean on quota."
                    : "Higher prefix caching lowers token weight and stretches weekly and 5-hour CLI limits further.")}
                {effectiveCliEffMode === "effort" &&
                  "Average weekly quota share per active CLI run grouped by automatic thinking effort."}
              </p>
              <div className="h-[235px]">
                {effectiveCliEffMode === "speed" ? (
                  <ResponsiveContainer width="100%" height="100%">
                    <ComposedChart data={cliTimeline} margin={{ top: 6, right: 6, left: -12, bottom: 0 }}>
                      <CartesianGrid vertical={false} stroke="#eceff3" />
                      <XAxis
                        dataKey="label"
                        tickFormatter={compactRunTick}
                        tick={{ fontSize: 11, fill: "#667085" }}
                        axisLine={false}
                        tickLine={false}
                      />
                      <YAxis
                        yAxisId="turns"
                        tick={{ fontSize: 11, fill: "#667085" }}
                        axisLine={false}
                        tickLine={false}
                        allowDecimals={false}
                      />
                      <YAxis
                        yAxisId="latency"
                        orientation="right"
                        tick={{ fontSize: 11, fill: "#667085" }}
                        axisLine={false}
                        tickLine={false}
                        tickFormatter={(v) => `${Math.round(Number(v))}s`}
                      />
                      <Tooltip content={<CliRunTooltip />} />
                      <Bar
                        yAxisId="turns"
                        dataKey="turns_used"
                        name="Turns"
                        fill="#0f766e"
                        fillOpacity={0.78}
                        radius={[3, 3, 0, 0]}
                        maxBarSize={24}
                      />
                      <Line
                        yAxisId="latency"
                        type="monotone"
                        dataKey="latency_s"
                        name="Duration (s)"
                        stroke="#fe661a"
                        strokeWidth={2}
                        dot={{ r: 3, fill: "#fe661a" }}
                        connectNulls
                      />
                    </ComposedChart>
                  </ResponsiveContainer>
                ) : effectiveCliEffMode === "effort" ? (
                  <ResponsiveContainer width="100%" height="100%">
                    <ComposedChart data={cliEffortChartData} margin={{ top: 6, right: 8, left: -8, bottom: 0 }}>
                      <CartesianGrid vertical={false} stroke="#eceff3" />
                      <XAxis
                        dataKey="thinking_level"
                        tick={{ fontSize: 11, fill: "#667085" }}
                        axisLine={false}
                        tickLine={false}
                      />
                      <YAxis
                        tick={{ fontSize: 11, fill: "#667085" }}
                        axisLine={false}
                        tickLine={false}
                        tickFormatter={(v) => formatAxisPct(Number(v))}
                      />
                      <Tooltip content={<CliEffortTooltip />} />
                      <Bar
                        dataKey="cli_avg_weekly_pct_per_run"
                        name="Avg weekly % / run"
                        radius={[3, 3, 0, 0]}
                        maxBarSize={44}
                      >
                        {cliEffortChartData.map((entry) => (
                          <Cell key={entry.thinking_level} fill={effortBarColor(entry.thinking_level)} />
                        ))}
                      </Bar>
                    </ComposedChart>
                  </ResponsiveContainer>
                ) : usePerRunCliCache ? (
                  <ResponsiveContainer width="100%" height="100%">
                    <LineChart data={cliTimeline} margin={{ top: 6, right: 8, left: -14, bottom: 0 }}>
                      <CartesianGrid vertical={false} stroke="#eceff3" />
                      <XAxis
                        dataKey="label"
                        tickFormatter={compactRunTick}
                        tick={{ fontSize: 11, fill: "#667085" }}
                        axisLine={false}
                        tickLine={false}
                      />
                      <YAxis
                        domain={[0, 100]}
                        tick={{ fontSize: 11, fill: "#667085" }}
                        axisLine={false}
                        tickLine={false}
                        tickFormatter={(v) => `${v}%`}
                      />
                      <Tooltip content={<CliRunTooltip />} />
                      <ReferenceLine y={75} stroke="#d97706" strokeDasharray="4 4" />
                      <Line
                        type="monotone"
                        dataKey="cache_hit_pct"
                        name="CLI cache hit %"
                        stroke="#0f766e"
                        strokeWidth={2}
                        dot={{ r: 3.5, fill: "#0f766e" }}
                        connectNulls
                      />
                    </LineChart>
                  </ResponsiveContainer>
                ) : (
                  <ResponsiveContainer width="100%" height="100%">
                    <LineChart data={cliSeries} margin={{ top: 6, right: 8, left: -14, bottom: 0 }}>
                      <CartesianGrid vertical={false} stroke="#eceff3" />
                      <XAxis
                        dataKey="bucket"
                        tickFormatter={formatBucketLabel}
                        tick={{ fontSize: 11, fill: "#667085" }}
                        axisLine={false}
                        tickLine={false}
                      />
                      <YAxis
                        domain={[0, 100]}
                        tick={{ fontSize: 11, fill: "#667085" }}
                        axisLine={false}
                        tickLine={false}
                        tickFormatter={(v) => `${v}%`}
                      />
                      <Tooltip
                        labelFormatter={(v) => formatBucketLabel(String(v))}
                        formatter={(v) => formatPct(Number(v))}
                        contentStyle={{ borderRadius: 6, border: "1px solid #d0d5dd", fontSize: 12 }}
                      />
                      <ReferenceLine y={75} stroke="#d97706" strokeDasharray="4 4" />
                      <Line
                        type="monotone"
                        dataKey="cli_cache_hit_pct"
                        name="CLI cache hit %"
                        stroke="#0f766e"
                        strokeWidth={2}
                        dot={cliCacheNonNullBuckets <= 8 ? { r: 3.5, fill: "#0f766e" } : false}
                        connectNulls
                      />
                    </LineChart>
                  </ResponsiveContainer>
                )}
              </div>
              {effectiveCliEffMode === "speed" && (
                <div className="mt-2.5 flex flex-wrap items-center gap-x-4 gap-y-1 text-[11.5px] text-[var(--ink-muted)]">
                  <span className="inline-flex items-center gap-1.5">
                    <span className="h-2 w-2 rounded-full bg-[#0f766e]" /> Tool turns (left axis)
                  </span>
                  <span className="inline-flex items-center gap-1.5">
                    <span className="h-2 w-2 rounded-full bg-[#fe661a]" /> Review duration in seconds (right axis)
                  </span>
                </div>
              )}
            </section>
          </div>

          {benchmarkStrip}

          <section className="border-b border-[var(--border-hairline)] bg-[var(--bg-surface)]">
            <TableSectionHeader
              title={drilldownTab === "prs" ? "Highest-usage CLI PRs" : "Highest-usage CLI runs"}
              count={drilldownTab === "prs" ? cli?.top_prs.length : cli?.top_runs.length}
              description={
                drilldownTab === "prs"
                  ? "Pull requests consuming the largest share of weekly CLI quota in this window."
                  : "Individual CLI review runs ranked by quota share."
              }
              actions={
                <>
                  <SegmentedControl<DrilldownTab>
                    ariaLabel="CLI usage drilldown view"
                    value={drilldownTab}
                    onChange={setDrilldownTab}
                    options={[
                      { value: "prs", label: "By PR", count: cli?.top_prs.length },
                      { value: "runs", label: "By run", count: cli?.top_runs.length },
                    ]}
                  />
                  <Link href="/pulls" className={buttonSecondaryCls}>
                    All code reviews
                    <ArrowUpRight className="h-3.5 w-3.5 text-[var(--ink-muted)]" />
                  </Link>
                </>
              }
            />

            <div className="overflow-x-auto">
              {drilldownTab === "prs" ? (
                <table className="w-full border-collapse text-left text-[13px]">
                  <thead>
                    <tr className={tableHeaderRowCls}>
                      <th className="py-2.5 pl-6 pr-3">Pull request</th>
                      <th className="px-3 py-2.5">Author</th>
                      <th className="px-3 py-2.5">Effort</th>
                      <th className="px-3 py-2.5">Score</th>
                      <th className="px-3 py-2.5 text-right">CLI rounds</th>
                      <th className="px-3 py-2.5 text-right">Findings</th>
                      <th className="px-3 py-2.5 text-right">Cache %</th>
                      <th className="px-3 py-2.5 text-right">Avg / round</th>
                      <th className="px-3 py-2.5 text-right">5h share</th>
                      <th className="px-3 py-2.5 text-right">Weekly %</th>
                      <th className="py-2.5 pl-3 pr-6 text-right">Trace</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[var(--border-hairline)]">
                    {(cli?.top_prs || []).map((p) => (
                      <tr key={`${p.repository}#${p.pr_number}`} className={tableRowHoverCls}>
                        <td className="max-w-[340px] py-2.5 pl-6 pr-3">
                          <a
                            href={githubPrUrl(p.repository, p.pr_number, p.pr_url)}
                            target="_blank"
                            rel="noreferrer"
                            className="inline-flex items-center gap-1 font-medium text-[var(--ink-primary)] hover:text-[var(--accent-ink)] hover:underline"
                          >
                            <span className="whitespace-nowrap">
                              {shortRepo(p.repository)} #{p.pr_number}
                            </span>
                            <ExternalLink className="h-3 w-3 shrink-0 text-[var(--ink-muted)]" />
                          </a>
                          {p.pr_title && (
                            <div className="truncate text-[11.5px] text-[var(--ink-muted)]" title={p.pr_title}>
                              {p.pr_title}
                            </div>
                          )}
                        </td>
                        <td className="whitespace-nowrap px-3 py-2.5 text-[var(--ink-secondary)]">
                          {p.pr_author ? (
                            <a
                              href={githubUserUrl(p.pr_author)}
                              target="_blank"
                              rel="noreferrer"
                              className="hover:underline"
                            >
                              {p.pr_author}
                            </a>
                          ) : (
                            "—"
                          )}
                        </td>
                        <td className="whitespace-nowrap px-3 py-2.5">
                          <div className="flex flex-wrap gap-1">
                            {p.thinking_levels.length > 0 ? (
                              p.thinking_levels.map((lv) => (
                                <span
                                  key={lv}
                                  className="rounded bg-[var(--bg-subtle)] px-1.5 py-0.5 font-mono text-[11px] text-[var(--ink-secondary)]"
                                >
                                  {lv}
                                </span>
                              ))
                            ) : (
                              <span className="text-[var(--ink-muted)]">—</span>
                            )}
                          </div>
                        </td>
                        <td className="px-3 py-2.5">
                          <ConfidencePill score={p.latest_confidence_score} />
                        </td>
                        <td className="tabular px-3 py-2.5 text-right">{p.cli_rounds ?? p.rounds}</td>
                        <td className="tabular px-3 py-2.5 text-right">{p.findings}</td>
                        <td className="tabular px-3 py-2.5 text-right">{formatPct(p.cache_hit_pct)}</td>
                        <td className="tabular px-3 py-2.5 text-right text-[var(--ink-secondary)]">
                          {formatQuotaPct(p.cli_avg_weekly_pct_per_round, "% wk")}
                        </td>
                        <td className="tabular px-3 py-2.5 text-right text-[var(--ink-muted)]">
                          {formatQuotaPct(p.cli_5h_usage_pct, "% 5h")}
                        </td>
                        <td
                          className="tabular whitespace-nowrap px-3 py-2.5 text-right font-medium text-[var(--accent-ink)]"
                          title={
                            p.cli_equivalent_api_usd
                              ? `~${formatUsdCompact(p.cli_equivalent_api_usd)} API-equiv ref`
                              : undefined
                          }
                        >
                          {p.cli_weekly_usage_pct != null
                            ? formatQuotaPct(p.cli_weekly_usage_pct, "% wk")
                            : "CLI plan"}
                        </td>
                        <td className="whitespace-nowrap py-2.5 pl-3 pr-6 text-right">
                          <Link
                            href={`/pulls?run=${p.latest_run_id}`}
                            className="text-[12px] text-[var(--accent-ink)] hover:underline"
                          >
                            Inspect
                          </Link>
                        </td>
                      </tr>
                    ))}
                    {(!cli || cli.top_prs.length === 0) && (
                      <tr>
                        <td colSpan={11} className="px-6 py-8 text-center text-[var(--ink-muted)]">
                          {cliZeroTokenFailed > 0
                            ? `No completed Antigravity CLI PR reviews in this window (${cliZeroTokenFailed} failed 0-token runs excluded).`
                            : "No Antigravity CLI PR reviews recorded in this window."}
                        </td>
                      </tr>
                    )}
                  </tbody>
                </table>
              ) : (
                <table className="w-full border-collapse text-left text-[13px]">
                  <thead>
                    <tr className={tableHeaderRowCls}>
                      <th className="py-2.5 pl-6 pr-3">Pull request</th>
                      <th className="px-3 py-2.5">Status</th>
                      <th className="px-3 py-2.5">Actor</th>
                      <th className="px-3 py-2.5">Model / effort</th>
                      <th className="px-3 py-2.5 text-right">Turns</th>
                      <th className="px-3 py-2.5 text-right">Duration</th>
                      <th className="px-3 py-2.5 text-right">Cache %</th>
                      <th className="px-3 py-2.5 text-right">5h %</th>
                      <th className="px-3 py-2.5 text-right">Weekly %</th>
                      <th className="py-2.5 pl-3 pr-6 text-right">Trace</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[var(--border-hairline)]">
                    {(cli?.top_runs || []).map((r) => (
                      <tr key={r.id} className={tableRowHoverCls}>
                        <td className="max-w-[320px] py-2.5 pl-6 pr-3">
                          <div className="flex items-center gap-1.5">
                            <a
                              href={githubPrUrl(r.repository, r.pr_number, r.pr_url)}
                              target="_blank"
                              rel="noreferrer"
                              className="inline-flex items-center gap-1 font-medium text-[var(--ink-primary)] hover:text-[var(--accent-ink)] hover:underline"
                            >
                              <span className="whitespace-nowrap">
                                {shortRepo(r.repository)} #{r.pr_number}
                              </span>
                              <ExternalLink className="h-3 w-3 shrink-0 text-[var(--ink-muted)]" />
                            </a>
                            <span className="tabular text-[11.5px] text-[var(--ink-muted)]">r{r.round_number}</span>
                          </div>
                          {r.pr_title && (
                            <div className="truncate text-[11.5px] text-[var(--ink-muted)]" title={r.pr_title}>
                              {r.pr_title}
                            </div>
                          )}
                        </td>
                        <td className="whitespace-nowrap px-3 py-2.5">
                          <div className="inline-flex items-center gap-1">
                            <StatusBadge status={r.status} />
                            {r.shadow_mode && (
                              <span className="rounded bg-[var(--bg-subtle)] px-1.5 py-0.5 text-[10.5px] text-[var(--ink-secondary)]">
                                shadow
                              </span>
                            )}
                          </div>
                        </td>
                        <td className="whitespace-nowrap px-3 py-2.5 text-[var(--ink-secondary)]">
                          {r.triggered_by || r.pr_author || "—"}
                        </td>
                        <td className="whitespace-nowrap px-3 py-2.5">
                          <div className="flex flex-col gap-0.5">
                            <ModelPill model={r.model} compact />
                            {r.thinking_level && (
                              <span className="font-mono text-[10.5px] text-[var(--ink-muted)]">
                                effort: {r.thinking_level}
                              </span>
                            )}
                          </div>
                        </td>
                        <td className="tabular px-3 py-2.5 text-right">{r.turns_used}</td>
                        <td className="tabular px-3 py-2.5 text-right text-[var(--ink-secondary)]">
                          {r.latency_ms != null ? formatDurationShort(r.latency_ms / 1000) : "—"}
                        </td>
                        <td className="tabular px-3 py-2.5 text-right">{formatPct(r.cache_hit_pct)}</td>
                        <td className="tabular px-3 py-2.5 text-right text-[var(--ink-muted)]">
                          {formatQuotaPct(r.cli_5h_usage_pct, "% 5h")}
                        </td>
                        <td
                          className="tabular whitespace-nowrap px-3 py-2.5 text-right font-medium text-[var(--accent-ink)]"
                          title={
                            r.equivalent_api_usd
                              ? `~${formatUsdCompact(r.equivalent_api_usd)} API-equiv ref`
                              : undefined
                          }
                        >
                          {r.cli_weekly_usage_pct != null
                            ? formatQuotaPct(r.cli_weekly_usage_pct, "% wk")
                            : "CLI plan"}
                        </td>
                        <td className="whitespace-nowrap py-2.5 pl-3 pr-6 text-right">
                          <Link href={`/pulls?run=${r.id}`} className="text-[12px] text-[var(--accent-ink)] hover:underline">
                            Inspect
                          </Link>
                        </td>
                      </tr>
                    ))}
                    {(!cli || cli.top_runs.length === 0) && (
                      <tr>
                        <td colSpan={10} className="px-6 py-8 text-center text-[var(--ink-muted)]">
                          {cliZeroTokenFailed > 0
                            ? `No active Antigravity CLI runs in this window (${cliZeroTokenFailed} failed 0-token runs excluded).`
                            : "No Antigravity CLI runs in this window."}
                        </td>
                      </tr>
                    )}
                  </tbody>
                </table>
              )}
            </div>
          </section>

          <div className="grid grid-cols-1 divide-y divide-[var(--border-hairline)] border-b border-[var(--border-hairline)] bg-[var(--bg-surface)] xl:grid-cols-2 xl:divide-x xl:divide-y-0">
            <div className="overflow-x-auto">
              <div className="border-b border-[var(--border-hairline)] px-6 py-3 text-[13px] font-medium text-[var(--ink-secondary)]">
                CLI reviews by thinking effort
              </div>
              <table className="w-full border-collapse text-left text-[13px]">
                <thead>
                  <tr className={tableHeaderRowCls}>
                    <th className="py-2.5 pl-6 pr-3">Effort</th>
                    <th className="px-3 py-2.5 text-right">Runs</th>
                    <th className="px-3 py-2.5 text-right">Turns</th>
                    <th className="px-3 py-2.5 text-right">Avg time</th>
                    <th className="px-3 py-2.5 text-right">Cache %</th>
                    <th className="px-3 py-2.5 text-right">Avg / run</th>
                    <th className="px-3 py-2.5 text-right">p90</th>
                    <th className="py-2.5 pl-3 pr-6 text-right">Weekly %</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[var(--border-hairline)]">
                  {cliEffortRows.map((ef) => (
                    <tr key={ef.thinking_level} className={tableRowHoverCls}>
                      <td className="py-2.5 pl-6 pr-3 font-mono text-[12px]">
                        <span className="inline-flex items-center gap-1.5">
                          <span
                            className="h-2 w-2 rounded-full"
                            style={{ backgroundColor: effortBarColor(ef.thinking_level) }}
                          />
                          {ef.thinking_level}
                        </span>
                      </td>
                      <td className="tabular px-3 py-2.5 text-right">
                        {formatInt(ef.cli_active_runs ?? ef.cli_runs)}
                      </td>
                      <td className="tabular px-3 py-2.5 text-right text-[var(--ink-secondary)]">
                        {ef.cli_avg_turns != null ? ef.cli_avg_turns.toFixed(1) : "—"}
                      </td>
                      <td className="tabular px-3 py-2.5 text-right text-[var(--ink-secondary)]">
                        {formatDurationShort(ef.cli_avg_latency_s)}
                      </td>
                      <td className="tabular px-3 py-2.5 text-right">
                        {formatPct(ef.cli_cache_hit_pct ?? ef.cache_hit_pct)}
                      </td>
                      <td className="tabular px-3 py-2.5 text-right">
                        {formatQuotaPct(ef.cli_avg_weekly_pct_per_run, "% wk")}
                      </td>
                      <td className="tabular px-3 py-2.5 text-right text-[var(--ink-muted)]">
                        {formatQuotaPct(ef.cli_p90_weekly_pct_per_run, "% wk")}
                      </td>
                      <td className="tabular py-2.5 pl-3 pr-6 text-right font-medium text-[var(--accent-ink)]">
                        {ef.cli_weekly_usage_pct != null
                          ? formatQuotaPct(ef.cli_weekly_usage_pct, "% wk")
                          : "CLI plan"}
                      </td>
                    </tr>
                  ))}
                  {cliEffortRows.length === 0 && (
                    <tr>
                      <td colSpan={8} className="px-6 py-8 text-center text-[var(--ink-muted)]">
                        No CLI effort data in this window.
                      </td>
                    </tr>
                  )}
                </tbody>
              </table>
            </div>

            <div className="overflow-x-auto">
              <div className="border-b border-[var(--border-hairline)] px-6 py-3 text-[13px] font-medium text-[var(--ink-secondary)]">
                CLI reviews by model
              </div>
              <table className="w-full border-collapse text-left text-[13px]">
                <thead>
                  <tr className={tableHeaderRowCls}>
                    <th className="py-2.5 pl-6 pr-3">Model</th>
                    <th className="px-3 py-2.5 text-right">CLI runs</th>
                    <th className="px-3 py-2.5 text-right">Cache %</th>
                    <th className="px-3 py-2.5 text-right">Avg / run</th>
                    <th className="py-2.5 pl-3 pr-6 text-right">Weekly %</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[var(--border-hairline)]">
                  {cliModelRows.map((m) => (
                    <tr key={m.model} className={tableRowHoverCls}>
                      <td className="py-2.5 pl-6 pr-3">
                        <ModelPill model={m.model} provider={m.provider} />
                      </td>
                      <td className="tabular px-3 py-2.5 text-right">
                        {formatInt(m.cli_active_runs ?? m.cli_runs)}
                      </td>
                      <td className="tabular px-3 py-2.5 text-right">
                        {formatPct(m.cli_cache_hit_pct ?? m.cache_hit_pct)}
                      </td>
                      <td className="tabular px-3 py-2.5 text-right">
                        {formatQuotaPct(m.cli_avg_weekly_pct_per_run, "% wk")}
                      </td>
                      <td className="tabular py-2.5 pl-3 pr-6 text-right font-medium text-[var(--accent-ink)]">
                        {m.cli_weekly_usage_pct != null
                          ? formatQuotaPct(m.cli_weekly_usage_pct, "% wk")
                          : "CLI plan"}
                      </td>
                    </tr>
                  ))}
                  {cliModelRows.length === 0 && (
                    <tr>
                      <td colSpan={5} className="px-6 py-8 text-center text-[var(--ink-muted)]">
                        No CLI model usage in this window.
                      </td>
                    </tr>
                  )}
                </tbody>
              </table>
            </div>
          </div>

          <div className="grid grid-cols-1 divide-y divide-[var(--border-hairline)] border-b border-[var(--border-hairline)] bg-[var(--bg-surface)] xl:grid-cols-[1.5fr_1fr] xl:divide-x xl:divide-y-0">
            <div className="overflow-x-auto">
              <div className="border-b border-[var(--border-hairline)] px-6 py-3 text-[13px] font-medium text-[var(--ink-secondary)]">
                CLI usage by repository
              </div>
              <table className="w-full border-collapse text-left text-[13px]">
                <thead>
                  <tr className={tableHeaderRowCls}>
                    <th className="py-2.5 pl-6 pr-3">Repository</th>
                    <th className="px-3 py-2.5 text-right">CLI runs</th>
                    <th className="px-3 py-2.5 text-right">PRs</th>
                    <th className="px-3 py-2.5 text-right">Cache %</th>
                    <th className="px-3 py-2.5 text-right">Avg / run</th>
                    <th className="px-3 py-2.5 text-right">Weekly % / PR</th>
                    <th className="py-2.5 pl-3 pr-6 text-right">Weekly %</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[var(--border-hairline)]">
                  {pagedCliRepoRows.map((r) => (
                    <tr key={r.repository} className={tableRowHoverCls}>
                      <td className="whitespace-nowrap py-2.5 pl-6 pr-3 font-mono text-[12px]">
                        <a
                          href={`https://github.com/${r.repository}`}
                          target="_blank"
                          rel="noreferrer"
                          className="hover:text-[var(--accent-ink)] hover:underline"
                        >
                          {shortRepo(r.repository)}
                        </a>
                      </td>
                      <td className="tabular px-3 py-2.5 text-right">
                        {formatInt(r.cli_active_runs ?? r.cli_runs)}
                      </td>
                      <td className="tabular px-3 py-2.5 text-right text-[var(--ink-secondary)]">
                        {formatInt(r.cli_prs_reviewed ?? r.prs_reviewed)}
                      </td>
                      <td className="tabular px-3 py-2.5 text-right">
                        {formatPct(r.cli_cache_hit_pct ?? r.cache_hit_pct)}
                      </td>
                      <td className="tabular px-3 py-2.5 text-right text-[var(--ink-secondary)]">
                        {formatQuotaPct(r.cli_avg_weekly_pct_per_run, "% wk")}
                      </td>
                      <td className="tabular px-3 py-2.5 text-right text-[var(--ink-secondary)]">
                        {formatQuotaPct(r.cli_weekly_pct_per_pr, "% wk")}
                      </td>
                      <td className="tabular py-2.5 pl-3 pr-6 text-right font-medium text-[var(--accent-ink)]">
                        {r.cli_weekly_usage_pct != null
                          ? formatQuotaPct(r.cli_weekly_usage_pct, "% wk")
                          : "CLI plan"}
                      </td>
                    </tr>
                  ))}
                  {cliRepoRows.length === 0 && (
                    <tr>
                      <td colSpan={7} className="px-6 py-8 text-center text-[var(--ink-muted)]">
                        No CLI repository usage in this window.
                      </td>
                    </tr>
                  )}
                </tbody>
              </table>
              {cliRepoRows.length > USAGE_TABLE_PAGE_SIZE && (
                <Pagination
                  page={cliRepoPage}
                  pageSize={USAGE_TABLE_PAGE_SIZE}
                  total={cliRepoRows.length}
                  itemLabel="repos"
                  onPageChange={setCliRepoPage}
                />
              )}
            </div>

            <div className="overflow-x-auto">
              <div className="border-b border-[var(--border-hairline)] px-6 py-3 text-[13px] font-medium text-[var(--ink-secondary)]">
                CLI usage by user
              </div>
              <table className="w-full border-collapse text-left text-[13px]">
                <thead>
                  <tr className={tableHeaderRowCls}>
                    <th className="py-2.5 pl-6 pr-3">User</th>
                    <th className="px-3 py-2.5 text-right">CLI runs</th>
                    <th className="px-3 py-2.5 text-right">Cache %</th>
                    <th className="px-3 py-2.5 text-right">Avg / run</th>
                    <th className="py-2.5 pl-3 pr-6 text-right">Weekly %</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[var(--border-hairline)]">
                  {pagedCliUserRows.map((u) => (
                    <tr key={u.login} className={tableRowHoverCls}>
                      <td className="whitespace-nowrap py-2.5 pl-6 pr-3 font-medium">
                        {u.login !== "unknown" ? (
                          <a
                            href={githubUserUrl(u.login)}
                            target="_blank"
                            rel="noreferrer"
                            className="hover:text-[var(--accent-ink)] hover:underline"
                          >
                            {u.login}
                          </a>
                        ) : (
                          u.login
                        )}
                      </td>
                      <td className="tabular px-3 py-2.5 text-right">
                        {formatInt(u.cli_active_runs ?? u.cli_runs)}
                      </td>
                      <td className="tabular px-3 py-2.5 text-right">
                        {formatPct(u.cli_cache_hit_pct ?? u.cache_hit_pct)}
                      </td>
                      <td className="tabular px-3 py-2.5 text-right text-[var(--ink-secondary)]">
                        {formatQuotaPct(u.cli_avg_weekly_pct_per_run, "% wk")}
                      </td>
                      <td className="tabular py-2.5 pl-3 pr-6 text-right font-medium text-[var(--accent-ink)]">
                        {u.cli_weekly_usage_pct != null
                          ? formatQuotaPct(u.cli_weekly_usage_pct, "% wk")
                          : "CLI plan"}
                      </td>
                    </tr>
                  ))}
                  {cliUserRows.length === 0 && (
                    <tr>
                      <td colSpan={5} className="px-6 py-8 text-center text-[var(--ink-muted)]">
                        No CLI user usage in this window.
                      </td>
                    </tr>
                  )}
                </tbody>
              </table>
              {cliUserRows.length > USAGE_TABLE_PAGE_SIZE && (
                <Pagination
                  page={cliUserPage}
                  pageSize={USAGE_TABLE_PAGE_SIZE}
                  total={cliUserRows.length}
                  itemLabel="users"
                  onPageChange={setCliUserPage}
                />
              )}
            </div>
          </div>
        </>
      ) : (
        <>
          {effectiveScope === "all" && allApiBreakdownStrip}
          {isCliActive && cliCapacityHero}
          {b && (
            <section className="border-b border-[var(--border-hairline)] bg-[var(--bg-canvas)]">
              <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[var(--border-hairline)] px-6 py-2 text-[11.5px] text-[var(--ink-muted)]">
                <span className="font-medium text-[var(--ink-secondary)]">
                  Org-wide {apiLabel} review budget guardrails (UTC)
                </span>
                <span>
                  {isScoped ? "Reflects full org regardless of filters · " : ""}
                  {agyEnabled
                    ? "Applies to API-billed PR reviews only (excludes CLI plan, KB & evals)"
                    : "Applies to API-billed PR reviews only (excludes KB generation)"}{" "}
                  · as of{" "}
                  <span title={formatLocalDateTimeFull(b.as_of_utc)}>
                    {formatLocalTime(b.as_of_utc)}
                  </span>
                </span>
              </div>
              <div className="grid grid-cols-1 gap-px bg-[var(--border-hairline)] sm:grid-cols-2 xl:grid-cols-4">
                <div className={`bg-[var(--bg-surface)] ${kpiStripCellCls}`}>
                  <div className="flex items-baseline justify-between gap-2">
                    <span className="text-[12px] text-[var(--ink-secondary)]">Reviews today (UTC)</span>
                    <span className="tabular text-[11.5px] text-[var(--ink-muted)]">
                      {formatPct(b.daily_pct)} of {formatUsd(b.daily_budget_usd, 0)}
                    </span>
                  </div>
                  <div className="tabular mt-1 text-[24px] font-semibold tracking-[-0.025em]">
                    {formatUsdCompact(b.today_utc_usd)}
                  </div>
                  <div className="mt-2 h-1.5 w-full overflow-hidden rounded-full bg-[var(--bg-subtle)]">
                    <div
                      className="h-full rounded-full transition-all"
                      style={{
                        width: `${Math.min(100, b.daily_pct ?? 0)}%`,
                        backgroundColor: barTone(b.daily_pct),
                      }}
                    />
                  </div>
                  {b.today_kb_utc_usd > 0 && (
                    <div className="tabular mt-1.5 text-[11px] text-[var(--ink-muted)]">
                      Separate KB today: {formatUsdCompact(b.today_kb_utc_usd)}
                    </div>
                  )}
                </div>

                <div className={`bg-[var(--bg-surface)] ${kpiStripCellCls}`}>
                  <div className="flex items-baseline justify-between gap-2">
                    <span className="text-[12px] text-[var(--ink-secondary)]">Reviews MTD (UTC)</span>
                    <span className="tabular text-[11.5px] text-[var(--ink-muted)]">
                      {formatPct(b.monthly_pct)} of {formatUsd(b.monthly_budget_usd, 0)}
                    </span>
                  </div>
                  <div className="tabular mt-1 text-[24px] font-semibold tracking-[-0.025em]">
                    {formatUsdCompact(b.mtd_utc_usd)}
                  </div>
                  <div className="mt-2 h-1.5 w-full overflow-hidden rounded-full bg-[var(--bg-subtle)]">
                    <div
                      className="h-full rounded-full transition-all"
                      style={{
                        width: `${Math.min(100, b.monthly_pct ?? 0)}%`,
                        backgroundColor: barTone(b.monthly_pct),
                      }}
                    />
                  </div>
                  {(b.mtd_kb_usd > 0 || (agyEnabled && b.mtd_eval_usd > 0)) && (
                    <div className="tabular mt-1.5 text-[11px] text-[var(--ink-muted)]">
                      Separate: {formatUsdCompact(b.mtd_kb_usd)} KB
                      {agyEnabled ? ` · ${formatUsdCompact(b.mtd_eval_usd)} evals` : ""} (
                      {formatUsdCompact(b.mtd_all_api_usd)} total)
                    </div>
                  )}
                </div>

                <div className={`bg-[var(--bg-surface)] ${kpiStripCellCls}`}>
                  <div className="flex items-baseline justify-between gap-2">
                    <span className="text-[12px] text-[var(--ink-secondary)]">Projected month-end reviews</span>
                    <span className="tabular text-[11.5px] text-[var(--ink-muted)]">
                      {b.remaining_days_in_month}d left
                    </span>
                  </div>
                  <div
                    className={`tabular mt-1 text-[24px] font-semibold tracking-[-0.025em] ${
                      projectedOverBudget !== null && projectedOverBudget >= 1
                        ? "text-[var(--negative)]"
                        : projectedOverBudget !== null && projectedOverBudget >= 0.85
                          ? "text-[var(--p1)]"
                          : ""
                    }`}
                  >
                    {b.projected_month_review_usd != null ? formatUsd(b.projected_month_review_usd, 2) : "—"}
                  </div>
                  <div className="tabular mt-1.5 text-[11px] text-[var(--ink-muted)]">
                    {b.daily_run_rate_usd != null
                      ? `${formatUsdCompact(b.daily_run_rate_usd)}/d (${
                          b.projection_basis === "active_day_pace" ? `${b.active_days_mtd}d active` : "MTD pace"
                        }) · 7d avg ${formatUsdCompact(b.rolling_7d_daily_avg_usd)}/d`
                      : "No Bisect runs recorded this month"}
                  </div>
                </div>

                <div className={`bg-[var(--bg-surface)] ${kpiStripCellCls}`}>
                  <div className="flex items-baseline justify-between gap-2">
                    <span className="text-[12px] text-[var(--ink-secondary)]">Per-run cap</span>
                    <span className="tabular text-[11.5px] text-[var(--ink-muted)]">Selected window</span>
                  </div>
                  <div className="tabular mt-1 text-[24px] font-semibold tracking-[-0.025em]">
                    {formatUsd(b.max_cost_usd_per_run, 2)}
                  </div>
                  <div
                    className={`tabular mt-1.5 text-[11px] ${
                      t && t.budget_exhausted_runs > 0
                        ? "inline-flex items-center gap-1 font-medium text-[var(--p1)]"
                        : "text-[var(--ink-muted)]"
                    }`}
                  >
                    {t && t.budget_exhausted_runs > 0 && <AlertTriangle className="h-3 w-3" />}
                    {t
                      ? `${formatInt(t.budget_exhausted_runs)} cap ${t.budget_exhausted_runs === 1 ? "hit" : "hits"}${
                          t.max_cost_per_run_usd != null ? ` · peak ${formatUsdCompact(t.max_cost_per_run_usd)}` : ""
                        }`
                      : "—"}
                  </div>
                </div>
              </div>
            </section>
          )}

          <div className="grid grid-cols-2 gap-px border-b border-[var(--border-hairline)] bg-[var(--border-hairline)] md:grid-cols-3 xl:grid-cols-6">
            <div className={`bg-[var(--bg-surface)] ${kpiStripCellCls}`}>
              <div className="text-[12px] text-[var(--ink-secondary)]">Live reviews{showCliCard ? " (API)" : ""}</div>
              <div className="tabular mt-1 text-[24px] font-semibold tracking-[-0.025em]">
                {loading ? "…" : formatUsdCompact(t?.reference_review_cost_usd)}
              </div>
              <div className="tabular mt-0.5 text-[11.5px] text-[var(--ink-muted)]">
                {t
                  ? `${formatInt(t.api_completed_runs ?? t.bisect_runs)} completed${
                      extraReviewRuns > 0
                        ? ` · ${extraReviewRuns} shadow/err (${formatUsdCompact(extraReviewCost)})`
                        : ""
                    }`
                  : "—"}
              </div>
            </div>

            <div className={`bg-[var(--bg-surface)] ${kpiStripCellCls}`}>
              <div className="text-[12px] text-[var(--ink-secondary)]">Avg cost / review</div>
              <div className="tabular mt-1 text-[24px] font-semibold tracking-[-0.025em]">
                {loading ? "…" : formatUsdCompact(t?.avg_cost_per_run_usd)}
              </div>
              <div className="tabular mt-0.5 text-[11.5px] text-[var(--ink-muted)]">
                {t?.p50_cost_per_run_usd != null
                  ? `p50 ${formatUsdCompact(t.p50_cost_per_run_usd)} · p90 ${formatUsdCompact(t.p90_cost_per_run_usd)}`
                  : agyEnabled
                    ? "Excludes CLI & KB builds"
                    : "Excludes KB builds"}
              </div>
            </div>

            <div className={`bg-[var(--bg-surface)] ${kpiStripCellCls}`}>
              <div className="text-[12px] text-[var(--ink-secondary)]">Review cost / PR</div>
              <div className="tabular mt-1 text-[24px] font-semibold tracking-[-0.025em]">
                {loading ? "…" : formatUsdCompact(t?.cost_per_reviewed_pr_usd)}
              </div>
              <div className="tabular mt-0.5 text-[11.5px] text-[var(--ink-muted)]">
                {t && (t.api_prs_reviewed_by_bisect ?? t.prs_reviewed_by_bisect) > 0
                  ? `${formatInt(t.api_prs_reviewed_by_bisect ?? t.prs_reviewed_by_bisect)} API PRs reviewed`
                  : "No API PRs reviewed"}
              </div>
            </div>

            <div className={`bg-[var(--bg-surface)] ${kpiStripCellCls}`}>
              <div className="text-[12px] text-[var(--ink-secondary)]">Cost / finding</div>
              <div className="tabular mt-1 text-[24px] font-semibold tracking-[-0.025em]">
                {loading ? "…" : formatUsdCompact(t?.cost_per_finding_usd)}
              </div>
              <div className="tabular mt-0.5 text-[11.5px] text-[var(--ink-muted)]">
                {t && (t.api_findings_count ?? t.findings_count) > 0
                  ? `${formatInt(t.api_findings_count ?? t.findings_count)} API findings${
                      t.cost_per_addressed_finding_usd != null
                        ? ` · ${formatUsdCompact(t.cost_per_addressed_finding_usd)}/fixed`
                        : ""
                    }`
                  : "No API findings filed"}
              </div>
            </div>

            <div className={`bg-[var(--bg-surface)] ${kpiStripCellCls}`}>
              <div className="text-[12px] text-[var(--ink-secondary)]">Review cache savings</div>
              <div
                className={`tabular mt-1 text-[24px] font-semibold tracking-[-0.025em] ${
                  t?.cache_savings_usd != null && t.cache_savings_usd > 0 ? "text-[var(--positive)]" : ""
                }`}
              >
                {loading ? "…" : formatUsdCompact(t?.cache_savings_usd)}
              </div>
              <div
                className={`tabular mt-0.5 text-[11.5px] ${
                  t?.api_cache_hit_pct != null && t.api_cache_hit_pct < 75
                    ? "font-medium text-[var(--p1)]"
                    : "text-[var(--ink-muted)]"
                }`}
              >
                {t?.api_cache_hit_pct != null
                  ? `${formatPct(t.api_cache_hit_pct)} hit rate · target 75%+`
                  : t?.cache_hit_pct != null
                    ? `${formatPct(t.cache_hit_pct)} hit rate · target 75%+`
                    : "Target 75%+"}
              </div>
            </div>

            <div className={`bg-[var(--bg-surface)] ${kpiStripCellCls}`}>
              <div className="text-[12px] text-[var(--ink-secondary)]">
                {effectiveScope === "reviews" ? "API latency p50 / p90" : "Latency p50 / p90"}
              </div>
              <div className="tabular mt-1 text-[24px] font-semibold tracking-[-0.025em]">
                {loading
                  ? "…"
                  : (effectiveScope === "reviews" ? t?.api_p50_latency_s : t?.p50_latency_s) != null
                    ? `${formatDurationShort(effectiveScope === "reviews" ? t?.api_p50_latency_s : t?.p50_latency_s)} / ${formatDurationShort(
                        effectiveScope === "reviews" ? t?.api_p90_latency_s : t?.p90_latency_s
                      )}`
                    : "—"}
              </div>
              <div className="tabular mt-0.5 text-[11.5px] text-[var(--ink-muted)]">
                {t
                  ? effectiveScope === "reviews"
                    ? `${t.api_avg_turns_per_run != null ? `avg ${t.api_avg_turns_per_run} turns · ` : ""}${formatInt(
                        t.billed_bisect_runs
                      )} API runs`
                    : `${t.avg_turns_per_run != null ? `avg ${t.avg_turns_per_run} turns · ` : ""}${formatInt(t.runs)} runs`
                  : "Target p90 under 240s"}
              </div>
            </div>
          </div>

          {t && t.billed_bisect_runs > 0 && (
            <section className="border-b border-[var(--border-hairline)] bg-[var(--bg-surface)] px-6 py-4">
              <div className="mb-2.5 flex flex-wrap items-baseline justify-between gap-2">
                <h2 className="text-[13px] font-medium text-[var(--ink-secondary)]">
                  Token billing mix (API PR reviews)
                </h2>
                <div className="tabular text-[12px] text-[var(--ink-muted)]">
                  {formatTokens(t.uncached_prompt_tokens)} uncached · {formatTokens(t.cached_tokens)} cached ·{" "}
                  {formatTokens(t.output_tokens)} output · {formatTokens(t.thinking_tokens)} thinking tokens
                </div>
              </div>
              <CostMixBar
                uncachedUsd={t.uncached_input_cost_usd}
                cachedUsd={t.cached_input_cost_usd}
                outputUsd={t.output_cost_usd}
                thinkingUsd={t.thinking_cost_usd}
              />
            </section>
          )}

          {!isCliActive && cliCapacityHero}

          <div className="grid grid-cols-1 divide-y divide-[var(--border-hairline)] border-b border-[var(--border-hairline)] bg-[var(--bg-surface)] lg:grid-cols-2 lg:divide-x lg:divide-y-0">
            <section className="p-6">
              <div className="mb-1 flex flex-wrap items-center justify-between gap-2">
                <h2 className="text-[13.5px] font-medium text-[var(--ink-secondary)]">
                  {effectiveSpendMode === "cli"
                    ? "CLI weekly quota usage over time"
                    : effectiveScope === "reviews"
                      ? "PR review spend over time"
                      : `${apiLabel} spend over time`}
                </h2>
                <SegmentedControl
                  value={effectiveSpendMode}
                  onChange={setSpendMode}
                  ariaLabel="Spend chart mode"
                  options={[
                    { value: "source", label: effectiveScope === "reviews" ? "By status" : "By source" },
                    { value: "tokens", label: "By token" },
                    { value: "cumulative", label: "Cumulative" },
                    { value: "avg", label: "Avg / run" },
                    ...(agyEnabled && cliActiveRuns > 0 ? [{ value: "cli" as const, label: "CLI %" }] : []),
                  ]}
                />
              </div>
              <p className="mb-4 text-[12px] text-[var(--ink-muted)]">
                {effectiveSpendMode === "source" &&
                  (effectiveScope === "reviews"
                    ? agyEnabled
                      ? "Completed live API reviews stacked with shadow/failed API runs (CLI plan, KB & evals excluded)."
                      : "Completed live API reviews stacked with shadow/failed API runs (KB generation excluded)."
                    : agyEnabled
                      ? "Stacked separately by API PR reviews, shadow/failed runs, KB generation, and evals. Click a category above to isolate its scale."
                      : "Stacked separately by API PR reviews, shadow/failed runs, and KB generation. Click a category above to isolate its scale.")}
                {effectiveSpendMode === "tokens" &&
                  "API PR review spend separated into uncached prompt, cached prompt, output, and thinking tokens."}
                {effectiveSpendMode === "cumulative" &&
                  (effectiveScope === "reviews"
                    ? agyEnabled
                      ? "Running cumulative API PR review spend across active buckets (excludes CLI plan, KB & evals)."
                      : "Running cumulative API PR review spend across active buckets (excludes KB generation)."
                    : agyEnabled
                      ? `Running cumulative ${apiLabel} spend across API reviews, KB generation, and evals.`
                      : `Running cumulative ${apiLabel} spend across API reviews and KB generation.`)}
                {effectiveSpendMode === "avg" && `Mean billed ${apiLabel} cost per API-billed PR review run in each bucket.`}
                {effectiveSpendMode === "cli" &&
                  "Share of the weekly Antigravity CLI quota consumed by CLI-mode PR reviews in each bucket."}
              </p>
              <div className="h-[230px]">
                <ResponsiveContainer width="100%" height="100%">
                  <ComposedChart data={spendSeries} margin={{ top: 6, right: 8, left: -10, bottom: 0 }}>
                    <CartesianGrid vertical={false} stroke="#eceff3" />
                    <XAxis
                      dataKey="bucket"
                      tickFormatter={formatBucketLabel}
                      tick={{ fontSize: 11, fill: "#667085" }}
                      axisLine={false}
                      tickLine={false}
                    />
                    <YAxis
                      tick={{ fontSize: 11, fill: "#667085" }}
                      axisLine={false}
                      tickLine={false}
                      tickFormatter={(v) =>
                        effectiveSpendMode === "cli" ? formatAxisPct(Number(v)) : formatAxisUsd(Number(v))
                      }
                    />
                    <Tooltip
                      labelFormatter={(v) => formatBucketLabel(String(v))}
                      formatter={(v) =>
                        effectiveSpendMode === "cli"
                          ? formatQuotaPct(Number(v), "% wk")
                          : formatUsdCompact(Number(v))
                      }
                      contentStyle={{ borderRadius: 6, border: "1px solid #d0d5dd", fontSize: 12 }}
                    />
                    {effectiveSpendMode === "source" && (
                      <>
                        <Bar dataKey="review_cost_usd" name="Live reviews" stackId="usd" fill="#0f766e" maxBarSize={26} />
                        <Bar
                          dataKey="shadow_and_failed_cost_usd"
                          name="Shadow & failed"
                          stackId="usd"
                          fill="#98a2b3"
                          radius={effectiveScope === "reviews" ? [3, 3, 0, 0] : [0, 0, 0, 0]}
                          maxBarSize={26}
                        />
                        {effectiveScope === "all" && (
                          <>
                            <Bar
                              dataKey="kb_cost_usd"
                              name="KB generation"
                              stackId="usd"
                              fill="#2b5b84"
                              radius={agyEnabled ? [0, 0, 0, 0] : [3, 3, 0, 0]}
                              maxBarSize={26}
                            />
                            {agyEnabled && (
                              <Bar
                                dataKey="eval_cost_usd"
                                name="Evals & judge"
                                stackId="usd"
                                fill="#5925dc"
                                radius={[3, 3, 0, 0]}
                                maxBarSize={26}
                              />
                            )}
                          </>
                        )}
                      </>
                    )}
                    {effectiveSpendMode === "tokens" && (
                      <>
                        <Bar
                          dataKey="uncached_input_cost_usd"
                          name="Uncached input"
                          stackId="tok"
                          fill={COST_SEGMENT_COLORS.uncached}
                          maxBarSize={26}
                        />
                        <Bar
                          dataKey="cached_input_cost_usd"
                          name="Cached input"
                          stackId="tok"
                          fill={COST_SEGMENT_COLORS.cached}
                          maxBarSize={26}
                        />
                        <Bar
                          dataKey="output_cost_usd"
                          name="Output"
                          stackId="tok"
                          fill={COST_SEGMENT_COLORS.output}
                          maxBarSize={26}
                        />
                        <Bar
                          dataKey="thinking_cost_usd"
                          name="Thinking"
                          stackId="tok"
                          fill={COST_SEGMENT_COLORS.thinking}
                          radius={[3, 3, 0, 0]}
                          maxBarSize={26}
                        />
                      </>
                    )}
                    {effectiveSpendMode === "cumulative" && (
                      <Area
                        type="monotone"
                        dataKey={effectiveScope === "reviews" ? "review_cumulative_cost_usd" : "cumulative_cost_usd"}
                        name={effectiveScope === "reviews" ? "Cumulative review spend" : "Cumulative total spend"}
                        stroke="#0f766e"
                        strokeWidth={2}
                        fill="#0f766e"
                        fillOpacity={0.1}
                        dot={spendSeries.length <= 5 ? { r: 3, fill: "#0f766e" } : false}
                      />
                    )}
                    {effectiveSpendMode === "avg" && (
                      <Line
                        type="monotone"
                        dataKey="avg_cost_per_run_usd"
                        name="Avg cost / run"
                        stroke="#fe661a"
                        strokeWidth={2}
                        dot={{ r: 3 }}
                        connectNulls
                      />
                    )}
                    {effectiveSpendMode === "cli" && (
                      <Bar
                        dataKey="cli_weekly_usage_pct"
                        name="CLI weekly quota"
                        fill="#fe661a"
                        radius={[3, 3, 0, 0]}
                        maxBarSize={26}
                      />
                    )}
                  </ComposedChart>
                </ResponsiveContainer>
              </div>
              {effectiveSpendMode === "source" && (
                <div className="tabular mt-2.5 flex flex-wrap gap-x-4 gap-y-1 text-[11.5px] text-[var(--ink-muted)]">
                  <span className="inline-flex items-center gap-1.5">
                    <span className="h-2 w-2 rounded-full bg-[#0f766e]" /> Live reviews (
                    {formatUsdCompact(t?.reference_review_cost_usd ?? 0)})
                  </span>
                  <span className="inline-flex items-center gap-1.5">
                    <span className="h-2 w-2 rounded-full bg-[#98a2b3]" /> Shadow &amp; failed (
                    {formatUsdCompact(extraReviewCost)})
                  </span>
                  {effectiveScope === "all" && (
                    <>
                      <span className="inline-flex items-center gap-1.5">
                        <span className="h-2 w-2 rounded-full bg-[#2b5b84]" /> KB generation (
                        {formatUsdCompact(kbSpend)})
                      </span>
                      {agyEnabled && (
                        <span className="inline-flex items-center gap-1.5">
                          <span className="h-2 w-2 rounded-full bg-[#5925dc]" /> Evals &amp; judge (
                          {formatUsdCompact(evalSpend)})
                        </span>
                      )}
                    </>
                  )}
                </div>
              )}
            </section>

            <section className="p-6">
              <div className="mb-1 flex flex-wrap items-center justify-between gap-2">
                <h2 className="text-[13.5px] font-medium text-[var(--ink-secondary)]">
                  {cacheMode === "rate" ? "PR review prefix-cache hit rate" : "Estimated review cache savings"}
                </h2>
                <SegmentedControl
                  value={cacheMode}
                  onChange={setCacheMode}
                  ariaLabel="Cache chart mode"
                  options={[
                    { value: "rate", label: "Hit rate %" },
                    { value: "savings", label: "Savings $" },
                  ]}
                />
              </div>
              <p className="mb-4 text-[12px] text-[var(--ink-muted)]">
                {cacheMode === "rate"
                  ? "Share of prompt tokens served from cache across multi-turn PR reviews. Dips below 75% signal prefix churn."
                  : "Dollars avoided compared with billing cached prompt tokens at each model's full uncached input rate."}
              </p>
              <div className="h-[230px]">
                <ResponsiveContainer width="100%" height="100%">
                  {cacheMode === "rate" ? (
                    <LineChart data={spendSeries} margin={{ top: 6, right: 8, left: -14, bottom: 0 }}>
                      <CartesianGrid vertical={false} stroke="#eceff3" />
                      <XAxis
                        dataKey="bucket"
                        tickFormatter={formatBucketLabel}
                        tick={{ fontSize: 11, fill: "#667085" }}
                        axisLine={false}
                        tickLine={false}
                      />
                      <YAxis
                        domain={[0, 100]}
                        tick={{ fontSize: 11, fill: "#667085" }}
                        axisLine={false}
                        tickLine={false}
                        tickFormatter={(v) => `${v}%`}
                      />
                      <Tooltip
                        labelFormatter={(v) => formatBucketLabel(String(v))}
                        formatter={(v) => formatPct(Number(v))}
                        contentStyle={{ borderRadius: 6, border: "1px solid #d0d5dd", fontSize: 12 }}
                      />
                      <ReferenceLine y={75} stroke="#d97706" strokeDasharray="4 4" />
                      <Line
                        type="monotone"
                        dataKey="cache_hit_pct"
                        name="Cache hit %"
                        stroke="#0f766e"
                        strokeWidth={2}
                        dot={spendCacheNonNullCount <= 8 ? { r: 3.5, fill: "#0f766e" } : false}
                        connectNulls
                      />
                    </LineChart>
                  ) : (
                    <ComposedChart data={spendSeries} margin={{ top: 6, right: 8, left: -10, bottom: 0 }}>
                      <CartesianGrid vertical={false} stroke="#eceff3" />
                      <XAxis
                        dataKey="bucket"
                        tickFormatter={formatBucketLabel}
                        tick={{ fontSize: 11, fill: "#667085" }}
                        axisLine={false}
                        tickLine={false}
                      />
                      <YAxis
                        tick={{ fontSize: 11, fill: "#667085" }}
                        axisLine={false}
                        tickLine={false}
                        tickFormatter={(v) => formatAxisUsd(Number(v))}
                      />
                      <Tooltip
                        labelFormatter={(v) => formatBucketLabel(String(v))}
                        formatter={(v) => formatUsdCompact(Number(v))}
                        contentStyle={{ borderRadius: 6, border: "1px solid #d0d5dd", fontSize: 12 }}
                      />
                      <Bar
                        dataKey="cache_savings_usd"
                        name="Cache savings"
                        fill="#067647"
                        radius={[3, 3, 0, 0]}
                        maxBarSize={26}
                      />
                    </ComposedChart>
                  )}
                </ResponsiveContainer>
              </div>
            </section>
          </div>

          {benchmarkStrip}

          {effectiveScope === "all" && kb && (kb.totals.snapshots > 0 || kb.schedule.indexed_repos.length > 0) && (
            <section className="flex flex-wrap items-center justify-between gap-3 border-b border-[var(--border-hairline)] bg-[var(--bg-canvas)] px-6 py-3 text-[12.5px]">
              <div className="flex flex-wrap items-center gap-x-4 gap-y-1 text-[var(--ink-secondary)]">
                <span className="inline-flex items-center gap-1.5 font-medium text-[var(--ink-primary)]">
                  <span className="h-2 w-2 rounded-full bg-[#2b5b84]" />
                  KB generation ({formatUsdCompact(kb.totals.cost_usd)})
                </span>
                <span className="tabular">
                  {kb.totals.billed_snapshots} billed {kb.totals.billed_snapshots === 1 ? "build" : "builds"}
                  {kb.by_repository.length > 0
                    ? `: ${kb.by_repository
                        .filter((r) => r.cost_usd > 0)
                        .map((r) => `${shortRepo(r.repository)} ${formatUsdCompact(r.cost_usd)}`)
                        .join(", ")}`
                    : ""}
                </span>
                <span className="text-[var(--ink-muted)]">
                  ·{" "}
                  {kb.schedule.enabled
                    ? `Daily incremental refresh @ ${formatScheduleHourLocalFirst(kb.schedule.hour_utc)}`
                    : "Manual refresh only"}
                </span>
              </div>
              <button
                type="button"
                onClick={() => changeScope("kb")}
                className="inline-flex cursor-pointer items-center gap-1 font-medium text-[var(--accent-ink)] hover:underline"
              >
                Inspect KB billing &amp; log <ArrowUpRight className="h-3.5 w-3.5" />
              </button>
            </section>
          )}

          <section className="border-b border-[var(--border-hairline)] bg-[var(--bg-surface)]">
            <TableSectionHeader
              title={drilldownTab === "prs" ? "Most expensive PRs" : "Most expensive runs"}
              count={drilldownTab === "prs" ? data?.top_prs.length : data?.expensive_runs.length}
              description={
                drilldownTab === "prs"
                  ? "Pull requests ranked by cumulative review spend in the selected window."
                  : "Individual review runs ranked by billed cost."
              }
              actions={
                <>
                  <SegmentedControl<DrilldownTab>
                    ariaLabel="Spend drilldown view"
                    value={drilldownTab}
                    onChange={setDrilldownTab}
                    options={[
                      { value: "prs", label: "By PR", count: data?.top_prs.length },
                      { value: "runs", label: "By run", count: data?.expensive_runs.length },
                    ]}
                  />
                  <Link href="/pulls" className={buttonSecondaryCls}>
                    All code reviews
                    <ArrowUpRight className="h-3.5 w-3.5 text-[var(--ink-muted)]" />
                  </Link>
                </>
              }
            />

            <div className="overflow-x-auto">
              {drilldownTab === "prs" ? (
                <table className="w-full border-collapse text-left text-[13px]">
                  <thead>
                    <tr className={tableHeaderRowCls}>
                      <th className="py-2.5 pl-6 pr-3">Pull request</th>
                      <th className="px-3 py-2.5">Author</th>
                      <th className="px-3 py-2.5">Effort</th>
                      <th className="px-3 py-2.5">Score</th>
                      <th className="px-3 py-2.5 text-right">Rounds</th>
                      <th className="px-3 py-2.5 text-right">Findings</th>
                      <th className="px-3 py-2.5 text-right">Cache %</th>
                      <th className="px-3 py-2.5 text-right">Saved</th>
                      <th className="px-3 py-2.5 text-right">Avg / round</th>
                      <th className="px-3 py-2.5 text-right">Total</th>
                      <th className="py-2.5 pl-3 pr-6 text-right">Trace</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[var(--border-hairline)]">
                    {(data?.top_prs || []).map((p) => (
                      <tr key={`${p.repository}#${p.pr_number}`} className={tableRowHoverCls}>
                        <td className="max-w-[340px] py-2.5 pl-6 pr-3">
                          <a
                            href={githubPrUrl(p.repository, p.pr_number, p.pr_url)}
                            target="_blank"
                            rel="noreferrer"
                            className="inline-flex items-center gap-1 font-medium text-[var(--ink-primary)] hover:text-[var(--accent-ink)] hover:underline"
                          >
                            <span className="whitespace-nowrap">
                              {shortRepo(p.repository)} #{p.pr_number}
                            </span>
                            <ExternalLink className="h-3 w-3 shrink-0 text-[var(--ink-muted)]" />
                          </a>
                          {p.pr_title && (
                            <div className="truncate text-[11.5px] text-[var(--ink-muted)]" title={p.pr_title}>
                              {p.pr_title}
                            </div>
                          )}
                        </td>
                        <td className="whitespace-nowrap px-3 py-2.5 text-[var(--ink-secondary)]">
                          {p.pr_author ? (
                            <a
                              href={githubUserUrl(p.pr_author)}
                              target="_blank"
                              rel="noreferrer"
                              className="hover:underline"
                            >
                              {p.pr_author}
                            </a>
                          ) : (
                            "—"
                          )}
                        </td>
                        <td className="whitespace-nowrap px-3 py-2.5">
                          <div className="flex flex-wrap gap-1">
                            {p.thinking_levels.length > 0 ? (
                              p.thinking_levels.map((lv) => (
                                <span
                                  key={lv}
                                  className="rounded bg-[var(--bg-subtle)] px-1.5 py-0.5 font-mono text-[11px] text-[var(--ink-secondary)]"
                                >
                                  {lv}
                                </span>
                              ))
                            ) : (
                              <span className="text-[var(--ink-muted)]">—</span>
                            )}
                          </div>
                        </td>
                        <td className="px-3 py-2.5">
                          <ConfidencePill score={p.latest_confidence_score} />
                        </td>
                        <td className="tabular px-3 py-2.5 text-right">{p.rounds}</td>
                        <td className="tabular px-3 py-2.5 text-right">{p.findings}</td>
                        <td className="tabular px-3 py-2.5 text-right">{formatPct(p.cache_hit_pct)}</td>
                        <td className="tabular px-3 py-2.5 text-right text-[var(--positive)]">
                          {agyEnabled && p.is_cli_only ? "—" : formatUsdCompact(p.cache_savings_usd)}
                        </td>
                        <td className="tabular px-3 py-2.5 text-right text-[var(--ink-secondary)]">
                          <DualCostCell
                            apiRuns={p.api_rounds ?? p.rounds}
                            cliRuns={p.cli_rounds ?? 0}
                            apiUsd={p.avg_cost_per_round_usd}
                            cliWeeklyPct={p.cli_avg_weekly_pct_per_round}
                            cli5hPct={p.cli_5h_usage_pct}
                            cliEquivUsd={p.cli_equivalent_api_usd}
                          />
                        </td>
                        <td className="tabular whitespace-nowrap px-3 py-2.5 text-right">
                          <div className="inline-flex items-center justify-end gap-1.5">
                            <DualCostCell
                              apiRuns={p.api_rounds ?? p.rounds}
                              cliRuns={p.cli_rounds ?? 0}
                              apiUsd={p.total_cost_usd}
                              cliWeeklyPct={p.cli_weekly_usage_pct}
                              cli5hPct={p.cli_5h_usage_pct}
                              cliEquivUsd={p.cli_equivalent_api_usd}
                              primary
                            />
                            {p.budget_exhausted_count > 0 && (
                              <span className="rounded bg-[var(--p1-soft)] px-1 py-0.5 text-[10px] font-medium text-[var(--p1)]">
                                cap ×{p.budget_exhausted_count}
                              </span>
                            )}
                          </div>
                        </td>
                        <td className="whitespace-nowrap py-2.5 pl-3 pr-6 text-right">
                          <Link
                            href={`/pulls?run=${p.latest_run_id}`}
                            className="text-[12px] text-[var(--accent-ink)] hover:underline"
                          >
                            Inspect
                          </Link>
                        </td>
                      </tr>
                    ))}
                    {(!data || data.top_prs.length === 0) && (
                      <tr>
                        <td colSpan={11} className="px-6 py-8 text-center text-[var(--ink-muted)]">
                          No billed Bisect PR reviews in this window.
                        </td>
                      </tr>
                    )}
                  </tbody>
                </table>
              ) : (
                <table className="w-full border-collapse text-left text-[13px]">
                  <thead>
                    <tr className={tableHeaderRowCls}>
                      <th className="py-2.5 pl-6 pr-3">Pull request</th>
                      <th className="px-3 py-2.5">Status</th>
                      <th className="px-3 py-2.5">Actor</th>
                      <th className="px-3 py-2.5">Model / effort</th>
                      <th className="px-3 py-2.5 text-right">Turns</th>
                      <th className="px-3 py-2.5 text-right">Duration</th>
                      <th className="px-3 py-2.5 text-right">Cache %</th>
                      <th className="px-3 py-2.5">Cost mix</th>
                      <th className="px-3 py-2.5 text-right">Cost</th>
                      <th className="py-2.5 pl-3 pr-6 text-right">Trace</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[var(--border-hairline)]">
                    {(data?.expensive_runs || []).map((r) => (
                      <tr key={r.id} className={tableRowHoverCls}>
                        <td className="max-w-[320px] py-2.5 pl-6 pr-3">
                          <div className="flex items-center gap-1.5">
                            <a
                              href={githubPrUrl(r.repository, r.pr_number, r.pr_url)}
                              target="_blank"
                              rel="noreferrer"
                              className="inline-flex items-center gap-1 font-medium text-[var(--ink-primary)] hover:text-[var(--accent-ink)] hover:underline"
                            >
                              <span className="whitespace-nowrap">
                                {shortRepo(r.repository)} #{r.pr_number}
                              </span>
                              <ExternalLink className="h-3 w-3 shrink-0 text-[var(--ink-muted)]" />
                            </a>
                            <span className="tabular text-[11.5px] text-[var(--ink-muted)]">r{r.round_number}</span>
                          </div>
                          {r.pr_title && (
                            <div className="truncate text-[11.5px] text-[var(--ink-muted)]" title={r.pr_title}>
                              {r.pr_title}
                            </div>
                          )}
                        </td>
                        <td className="whitespace-nowrap px-3 py-2.5">
                          <div className="inline-flex items-center gap-1">
                            <StatusBadge status={r.status} />
                            {agyEnabled && r.is_cli_plan && (
                              <span className="rounded bg-[var(--accent-soft)] px-1.5 py-0.5 text-[10.5px] font-medium text-[var(--accent-ink)]">
                                CLI
                              </span>
                            )}
                            {r.shadow_mode && (
                              <span className="rounded bg-[var(--bg-subtle)] px-1.5 py-0.5 text-[10.5px] text-[var(--ink-secondary)]">
                                shadow
                              </span>
                            )}
                            {r.budget_exhausted && (
                              <span className="rounded bg-[var(--p1-soft)] px-1.5 py-0.5 text-[10.5px] font-medium text-[var(--p1)]">
                                cap
                              </span>
                            )}
                          </div>
                        </td>
                        <td className="whitespace-nowrap px-3 py-2.5 text-[var(--ink-secondary)]">
                          {r.triggered_by || r.pr_author || "—"}
                        </td>
                        <td className="whitespace-nowrap px-3 py-2.5">
                          <div className="flex flex-col gap-0.5">
                            <ModelPill model={r.model} compact />
                            {r.thinking_level && (
                              <span className="font-mono text-[10.5px] text-[var(--ink-muted)]">
                                effort: {r.thinking_level}
                              </span>
                            )}
                          </div>
                        </td>
                        <td className="tabular px-3 py-2.5 text-right">{r.turns_used}</td>
                        <td className="tabular px-3 py-2.5 text-right text-[var(--ink-secondary)]">
                          {r.latency_ms != null ? formatDurationShort(r.latency_ms / 1000) : "—"}
                        </td>
                        <td className="tabular px-3 py-2.5 text-right">{formatPct(r.cache_hit_pct)}</td>
                        <td className="w-24 px-3 py-2.5">
                          <CostMixBar
                            uncachedUsd={r.cost_breakdown.uncached_input_usd}
                            cachedUsd={r.cost_breakdown.cached_input_usd}
                            outputUsd={r.cost_breakdown.output_usd}
                            thinkingUsd={r.cost_breakdown.thinking_usd}
                            compact
                            showLegend={false}
                          />
                        </td>
                        <td
                          className="tabular whitespace-nowrap px-3 py-2.5 text-right font-medium"
                          title={
                            agyEnabled && r.is_cli_plan
                              ? [
                                  r.cli_weekly_usage_pct != null
                                    ? `${formatQuotaPct(r.cli_weekly_usage_pct)} of weekly CLI limit`
                                    : "Included in Antigravity CLI plan",
                                  r.cli_5h_usage_pct != null
                                    ? `${formatQuotaPct(r.cli_5h_usage_pct)} of 5h limit`
                                    : null,
                                  r.equivalent_api_usd
                                    ? `~${formatUsdCompact(r.equivalent_api_usd)} API-equiv ref`
                                    : null,
                                ]
                                  .filter(Boolean)
                                  .join(" · ")
                              : undefined
                          }
                        >
                          {agyEnabled && r.is_cli_plan ? (
                            <span className="text-[var(--accent-ink)]">
                              {r.cli_weekly_usage_pct != null
                                ? formatQuotaPct(r.cli_weekly_usage_pct, "% wk")
                                : "CLI plan"}
                            </span>
                          ) : (
                            formatUsdCompact(r.cost_usd)
                          )}
                        </td>
                        <td className="whitespace-nowrap py-2.5 pl-3 pr-6 text-right">
                          <Link href={`/pulls?run=${r.id}`} className="text-[12px] text-[var(--accent-ink)] hover:underline">
                            Inspect
                          </Link>
                        </td>
                      </tr>
                    ))}
                    {(!data || data.expensive_runs.length === 0) && (
                      <tr>
                        <td colSpan={10} className="px-6 py-8 text-center text-[var(--ink-muted)]">
                          No billed Bisect runs in this window.
                        </td>
                      </tr>
                    )}
                  </tbody>
                </table>
              )}
            </div>
          </section>

          <div className="grid grid-cols-1 divide-y divide-[var(--border-hairline)] border-b border-[var(--border-hairline)] bg-[var(--bg-surface)] xl:grid-cols-2 xl:divide-x xl:divide-y-0">
            <div className="overflow-x-auto">
              <div className="border-b border-[var(--border-hairline)] px-6 py-3 text-[13px] font-medium text-[var(--ink-secondary)]">
                PR reviews by thinking effort
              </div>
              <table className="w-full border-collapse text-left text-[13px]">
                <thead>
                  <tr className={tableHeaderRowCls}>
                    <th className="py-2.5 pl-6 pr-3">Effort</th>
                    <th className="px-3 py-2.5 text-right">Runs</th>
                    <th className="px-3 py-2.5 text-right">Turns</th>
                    <th className="px-3 py-2.5 text-right">Avg time</th>
                    <th className="px-3 py-2.5 text-right">Cache %</th>
                    <th className="px-3 py-2.5 text-right">Avg / run</th>
                    <th className="px-3 py-2.5 text-right">p90</th>
                    <th className="px-3 py-2.5 text-right">Caps</th>
                    <th className="py-2.5 pl-3 pr-6 text-right">Total</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[var(--border-hairline)]">
                  {(data?.by_effort || []).map((ef) => {
                    const effApiRuns = ef.api_runs ?? ef.runs;
                    const effCliRuns = agyEnabled ? (ef.cli_active_runs ?? ef.cli_runs ?? 0) : 0;
                    const showApiOnly = effectiveScope === "reviews" && effApiRuns > 0;
                    const displayRuns = showApiOnly ? effApiRuns : effApiRuns + effCliRuns || ef.runs;
                    const displayTurns = showApiOnly ? ef.api_avg_turns ?? ef.avg_turns : ef.avg_turns;
                    const displayLatency = showApiOnly ? ef.api_avg_latency_s ?? ef.avg_latency_s : ef.avg_latency_s;
                    const displayCache = showApiOnly ? ef.api_cache_hit_pct ?? ef.cache_hit_pct : ef.cache_hit_pct;
                    return (
                      <tr key={ef.thinking_level} className={tableRowHoverCls}>
                        <td className="py-2.5 pl-6 pr-3 font-mono text-[12px]">{ef.thinking_level}</td>
                        <td className="tabular px-3 py-2.5 text-right">{formatInt(displayRuns)}</td>
                        <td className="tabular px-3 py-2.5 text-right text-[var(--ink-secondary)]">
                          {displayTurns != null ? displayTurns.toFixed(1) : "—"}
                        </td>
                        <td className="tabular px-3 py-2.5 text-right text-[var(--ink-secondary)]">
                          {formatDurationShort(displayLatency)}
                        </td>
                        <td className="tabular px-3 py-2.5 text-right">{formatPct(displayCache)}</td>
                        <td className="tabular px-3 py-2.5 text-right">
                          <DualCostCell
                            apiRuns={effApiRuns}
                            cliRuns={showApiOnly ? 0 : effCliRuns}
                            apiUsd={ef.avg_cost_per_run_usd}
                            cliWeeklyPct={ef.cli_avg_weekly_pct_per_run}
                            cliEquivUsd={ef.cli_equivalent_api_usd}
                          />
                        </td>
                        <td className="tabular px-3 py-2.5 text-right text-[var(--ink-muted)]">
                          <DualCostCell
                            apiRuns={effApiRuns}
                            cliRuns={showApiOnly ? 0 : effCliRuns}
                            apiUsd={ef.p90_cost_per_run_usd}
                            cliWeeklyPct={ef.cli_p90_weekly_pct_per_run}
                          />
                        </td>
                        <td
                          className={`tabular px-3 py-2.5 text-right ${
                            ef.budget_exhausted_runs > 0 ? "font-medium text-[var(--p1)]" : "text-[var(--ink-muted)]"
                          }`}
                        >
                          {ef.budget_exhausted_runs}
                        </td>
                        <td className="tabular py-2.5 pl-3 pr-6 text-right">
                          <DualCostCell
                            apiRuns={effApiRuns}
                            cliRuns={showApiOnly ? 0 : effCliRuns}
                            apiUsd={ef.cost_usd}
                            cliWeeklyPct={ef.cli_weekly_usage_pct}
                            cli5hPct={ef.cli_5h_usage_pct}
                            cliEquivUsd={ef.cli_equivalent_api_usd}
                            primary
                          />
                        </td>
                      </tr>
                    );
                  })}
                  {(!data || data.by_effort.length === 0) && (
                    <tr>
                      <td colSpan={9} className="px-6 py-8 text-center text-[var(--ink-muted)]">
                        No Bisect effort data in this window.
                      </td>
                    </tr>
                  )}
                </tbody>
              </table>
            </div>

            <div className="divide-y divide-[var(--border-hairline)]">
              <div className="overflow-x-auto">
                <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[var(--border-hairline)] px-6 py-2.5">
                  <div className="flex items-center gap-2 text-[13px] font-medium text-[var(--ink-secondary)]">
                    <span>PR reviews by model</span>
                    {providerSummary.length > 1 && (
                      <span className="tabular rounded-full bg-[var(--bg-subtle)] px-2 py-0.5 text-[10.5px] font-medium text-[var(--ink-muted)]">
                        {providerSummary.length} providers
                      </span>
                    )}
                  </div>
                  {providerSummary.length > 1 && (
                    <SegmentedControl
                      ariaLabel="Filter models by LLM provider"
                      value={effectiveModelProviderFilter}
                      options={modelProviderFilterOptions}
                      onChange={setModelProviderFilter}
                    />
                  )}
                </div>

                {providerSummary.length > 0 && (
                  <div className="border-b border-[var(--border-hairline)] bg-[var(--bg-canvas)]/70 px-6 py-3">
                    {providerSummary.length > 1 && totalProviderCostUsd > 0 && (
                      <div
                        className="mb-2.5 flex h-1.5 w-full overflow-hidden rounded-full bg-[var(--bg-subtle)]"
                        aria-hidden="true"
                      >
                        {providerSummary
                          .filter((p) => p.costUsd > 0)
                          .map((p) => {
                            const meta = getLlmProviderMeta(p.provider);
                            return (
                              <div
                                key={p.provider}
                                style={{
                                  width: `${(p.costUsd / totalProviderCostUsd) * 100}%`,
                                  backgroundColor: meta.accentColor,
                                }}
                                title={`${meta.label}: ${formatUsdCompact(p.costUsd)} (${sharePct(p.costUsd, totalProviderCostUsd)})`}
                              />
                            );
                          })}
                      </div>
                    )}
                    <div
                      className={`grid gap-2 ${
                        providerSummary.length >= 3
                          ? "grid-cols-1 sm:grid-cols-3"
                          : providerSummary.length === 2
                            ? "grid-cols-1 sm:grid-cols-2"
                            : "grid-cols-1"
                      }`}
                    >
                      {providerSummary.map((p) => {
                        const isFiltered = effectiveModelProviderFilter === p.provider;
                        const canToggleFilter = providerSummary.length > 1;
                        const cardBody = (
                          <>
                            <div className="flex items-start justify-between gap-2">
                              <ProviderBadge provider={p.provider} compact />
                              <div className="tabular text-right text-[12.5px] font-semibold text-[var(--ink-primary)]">
                                <DualCostCell
                                  apiRuns={p.apiRuns}
                                  cliRuns={p.cliRuns}
                                  apiUsd={p.costUsd}
                                  cliWeeklyPct={p.cliWeeklyPct}
                                  cli5hPct={p.cli5hPct}
                                  cliEquivUsd={p.cliEquivUsd}
                                  primary
                                />
                              </div>
                            </div>
                            <div className="tabular mt-1.5 flex flex-wrap items-center justify-between gap-x-2 gap-y-0.5 text-[11px] text-[var(--ink-muted)]">
                              <span>
                                {formatInt(p.runs)} {p.runs === 1 ? "run" : "runs"} · {p.models}{" "}
                                {p.models === 1 ? "model" : "models"}
                              </span>
                              <span>
                                {totalProviderCostUsd > 0 && p.costUsd > 0
                                  ? `${sharePct(p.costUsd, totalProviderCostUsd)} share`
                                  : p.cacheHitPct != null
                                    ? `${formatPct(p.cacheHitPct)} cache`
                                    : null}
                              </span>
                            </div>
                          </>
                        );

                        return canToggleFilter ? (
                          <button
                            key={p.provider}
                            type="button"
                            aria-pressed={isFiltered}
                            onClick={() =>
                              setModelProviderFilter(isFiltered ? "all" : p.provider)
                            }
                            className={`cursor-pointer rounded-md border px-3 py-2 text-left transition-colors ${
                              isFiltered
                                ? "border-[var(--accent)] bg-[var(--bg-surface)] ring-1 ring-[var(--accent)]/20"
                                : "border-[var(--border-hairline)] bg-[var(--bg-surface)] hover:border-[var(--border-hover)]"
                            }`}
                          >
                            {cardBody}
                          </button>
                        ) : (
                          <div
                            key={p.provider}
                            className="rounded-md border border-[var(--border-hairline)] bg-[var(--bg-surface)] px-3 py-2"
                          >
                            {cardBody}
                          </div>
                        );
                      })}
                    </div>
                  </div>
                )}

                <table className="w-full border-collapse text-left text-[13px]">
                  <thead>
                    <tr className={tableHeaderRowCls}>
                      <th className="py-2.5 pl-6 pr-3">Model</th>
                      <th className="px-3 py-2.5 text-right">Runs</th>
                      <th className="px-3 py-2.5 text-right">Cache %</th>
                      <th className="px-3 py-2.5 text-right">Avg / run</th>
                      <th className="px-3 py-2.5 text-right">Saved</th>
                      <th className="py-2.5 pl-3 pr-6 text-right">Total</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[var(--border-hairline)]">
                    {filteredModelRows.map((m) => (
                      <tr key={m.model} className={tableRowHoverCls}>
                        <td className="py-2.5 pl-6 pr-3">
                          <ModelPill model={m.model} provider={m.provider} />
                        </td>
                        <td className="tabular px-3 py-2.5 text-right">
                          {formatInt(
                            (m.api_runs ?? 0) + (agyEnabled ? (m.cli_active_runs ?? 0) : 0) || m.runs
                          )}
                        </td>
                        <td className="tabular px-3 py-2.5 text-right">{formatPct(m.cache_hit_pct)}</td>
                        <td className="tabular px-3 py-2.5 text-right">
                          <DualCostCell
                            apiRuns={m.api_runs ?? m.runs}
                            cliRuns={m.cli_active_runs ?? m.cli_runs ?? 0}
                            apiUsd={m.avg_cost_per_run_usd}
                            cliWeeklyPct={m.cli_avg_weekly_pct_per_run}
                            cliEquivUsd={m.cli_equivalent_api_usd}
                          />
                        </td>
                        <td className="tabular px-3 py-2.5 text-right text-[var(--positive)]">
                          {(m.api_runs ?? m.runs) > 0 ? formatUsdCompact(m.cache_savings_usd) : "—"}
                        </td>
                        <td className="tabular py-2.5 pl-3 pr-6 text-right">
                          <DualCostCell
                            apiRuns={m.api_runs ?? m.runs}
                            cliRuns={m.cli_active_runs ?? m.cli_runs ?? 0}
                            apiUsd={m.cost_usd}
                            cliWeeklyPct={m.cli_weekly_usage_pct}
                            cli5hPct={m.cli_5h_usage_pct}
                            cliEquivUsd={m.cli_equivalent_api_usd}
                            primary
                          />
                        </td>
                      </tr>
                    ))}
                    {filteredModelRows.length === 0 && (
                      <tr>
                        <td colSpan={6} className="px-6 py-6 text-center text-[var(--ink-muted)]">
                          No model usage in this window.
                        </td>
                      </tr>
                    )}
                  </tbody>
                </table>
              </div>

              {rateEntries.length > 0 && (
                <details className="px-6 py-3">
                  <summary className="cursor-pointer text-[12px] font-medium text-[var(--ink-muted)] hover:text-[var(--ink-primary)]">
                    {!agyEnabled || hasMultiProviderRates
                      ? "Configured model pricing table ($ per 1M tokens)"
                      : "Configured Gemini pricing table ($ per 1M tokens)"}
                  </summary>
                  <div className="mt-2.5 overflow-x-auto">
                    <table className="w-full border-collapse text-left text-[12px]">
                      <thead>
                        <tr className={tableHeaderRowCompactCls}>
                          <th className="py-1.5 pr-3">Model</th>
                          <th className="px-3 py-1.5 text-right">Input</th>
                          <th className="px-3 py-1.5 text-right">Cached input</th>
                          <th className="py-1.5 pl-3 text-right">Output + thinking</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-[var(--border-hairline)]">
                        {rateEntries.map(([model, rate]) => (
                          <tr key={model} className={tableRowHoverCls}>
                            <td className="py-1.5 pr-3">
                              <ModelPill model={model} compact />
                            </td>
                            <td className="tabular px-3 py-1.5 text-right">{formatUsdCompact(rate.input_usd)}</td>
                            <td className="tabular px-3 py-1.5 text-right text-[var(--positive)]">
                              {formatUsdCompact(rate.cached_input_usd)}
                            </td>
                            <td className="tabular py-1.5 pl-3 text-right">{formatUsdCompact(rate.output_usd)}</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                </details>
              )}
            </div>
          </div>

          <div className="grid grid-cols-1 divide-y divide-[var(--border-hairline)] border-b border-[var(--border-hairline)] bg-[var(--bg-surface)] xl:grid-cols-[1.65fr_1fr] xl:divide-x xl:divide-y-0">
            <div className="overflow-x-auto">
              <div className="border-b border-[var(--border-hairline)] px-6 py-3 text-[13px] font-medium text-[var(--ink-secondary)]">
                {effectiveScope === "reviews" ? "PR reviews by repository" : "By repository"}
              </div>
              <table className="w-full border-collapse text-left text-[13px]">
                <thead>
                  <tr className={tableHeaderRowCls}>
                    <th className="py-2.5 pl-6 pr-3">Repository</th>
                    <th className="px-3 py-2.5 text-right">Runs</th>
                    <th className="px-3 py-2.5 text-right">PRs</th>
                    <th className="px-3 py-2.5 text-right">Cache %</th>
                    <th className="px-3 py-2.5 text-right">Avg / run</th>
                    <th className="px-3 py-2.5 text-right">Cost / PR</th>
                    <th className="px-3 py-2.5 text-right">Reviews</th>
                    {effectiveScope === "all" && (
                      <>
                        <th className="px-3 py-2.5 text-right">KB</th>
                        <th className="py-2.5 pl-3 pr-6 text-right">Total</th>
                      </>
                    )}
                    {effectiveScope === "reviews" && <th className="py-2.5 pl-3 pr-6 text-right">Saved</th>}
                  </tr>
                </thead>
                <tbody className="divide-y divide-[var(--border-hairline)]">
                  {pagedRepoRows.map((r) => (
                    <tr key={r.repository} className={tableRowHoverCls}>
                      <td className="whitespace-nowrap py-2.5 pl-6 pr-3 font-mono text-[12px]">
                        <a
                          href={`https://github.com/${r.repository}`}
                          target="_blank"
                          rel="noreferrer"
                          className="hover:text-[var(--accent-ink)] hover:underline"
                        >
                          {shortRepo(r.repository)}
                        </a>
                      </td>
                      <td className="tabular whitespace-nowrap px-3 py-2.5 text-right">
                        {formatInt(r.bisect_runs)}
                        {r.runs > r.bisect_runs && (
                          <span className="text-[11px] text-[var(--ink-muted)]"> / {formatInt(r.runs)}</span>
                        )}
                      </td>
                      <td className="tabular px-3 py-2.5 text-right text-[var(--ink-secondary)]">
                        {r.prs_reviewed > 0 ? formatInt(r.prs_reviewed) : "—"}
                      </td>
                      <td className="tabular px-3 py-2.5 text-right">{formatPct(r.cache_hit_pct)}</td>
                      <td className="tabular px-3 py-2.5 text-right text-[var(--ink-secondary)]">
                        <DualCostCell
                          apiRuns={r.api_runs ?? r.bisect_runs}
                          cliRuns={r.cli_active_runs ?? r.cli_runs ?? 0}
                          apiUsd={r.avg_cost_per_run_usd}
                          cliWeeklyPct={r.cli_avg_weekly_pct_per_run}
                        />
                      </td>
                      <td className="tabular px-3 py-2.5 text-right text-[var(--ink-secondary)]">
                        <DualCostCell
                          apiRuns={r.api_runs ?? r.bisect_runs}
                          cliRuns={r.cli_active_runs ?? r.cli_runs ?? 0}
                          apiUsd={r.cost_per_pr_usd}
                          cliWeeklyPct={r.cli_weekly_pct_per_pr}
                        />
                      </td>
                      <td
                        className={`tabular px-3 py-2.5 text-right ${
                          effectiveScope === "reviews" ? "font-medium text-[var(--ink-primary)]" : "text-[var(--ink-primary)]"
                        }`}
                      >
                        <DualCostCell
                          apiRuns={r.api_runs ?? r.bisect_runs}
                          cliRuns={r.cli_active_runs ?? r.cli_runs ?? 0}
                          apiUsd={r.cost_usd}
                          cliWeeklyPct={r.cli_weekly_usage_pct}
                          cli5hPct={r.cli_5h_usage_pct}
                          cliEquivUsd={r.cli_equivalent_api_usd}
                          primary={effectiveScope === "reviews"}
                        />
                      </td>
                      {effectiveScope === "all" && (
                        <>
                          <td className="tabular px-3 py-2.5 text-right text-[#2b5b84]">
                            {r.kb_cost_usd > 0 ? formatUsdCompact(r.kb_cost_usd) : "—"}
                          </td>
                          <td className="tabular py-2.5 pl-3 pr-6 text-right font-medium">
                            {formatUsdCompact(r.total_cost_usd)}
                          </td>
                        </>
                      )}
                      {effectiveScope === "reviews" && (
                        <td className="tabular py-2.5 pl-3 pr-6 text-right text-[var(--positive)]">
                          {formatUsdCompact(r.cache_savings_usd)}
                        </td>
                      )}
                    </tr>
                  ))}
                  {(!data || data.by_repository.length === 0) && (
                    <tr>
                      <td colSpan={effectiveScope === "all" ? 9 : 8} className="px-6 py-8 text-center text-[var(--ink-muted)]">
                        No usage recorded yet.
                      </td>
                    </tr>
                  )}
                </tbody>
              </table>
              {allRepoRows.length > USAGE_TABLE_PAGE_SIZE && (
                <Pagination
                  page={repoTablePage}
                  pageSize={USAGE_TABLE_PAGE_SIZE}
                  total={allRepoRows.length}
                  itemLabel="repos"
                  onPageChange={setRepoTablePage}
                />
              )}
            </div>

            <div className="overflow-x-auto">
              <div className="border-b border-[var(--border-hairline)] px-6 py-3 text-[13px] font-medium text-[var(--ink-secondary)]">
                PR reviews by user
              </div>
              <table className="w-full border-collapse text-left text-[13px]">
                <thead>
                  <tr className={tableHeaderRowCls}>
                    <th className="py-2.5 pl-6 pr-3">User</th>
                    <th className="px-3 py-2.5 text-right">Runs</th>
                    <th className="px-3 py-2.5 text-right">Cache %</th>
                    <th className="px-3 py-2.5 text-right">Avg / run</th>
                    <th className="px-3 py-2.5 text-right">Saved</th>
                    <th className="py-2.5 pl-3 pr-6 text-right">Cost</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[var(--border-hairline)]">
                  {pagedUserRows.map((u) => (
                    <tr key={u.login} className={tableRowHoverCls}>
                      <td className="whitespace-nowrap py-2.5 pl-6 pr-3 font-medium">
                        {u.login !== "unknown" ? (
                          <a
                            href={githubUserUrl(u.login)}
                            target="_blank"
                            rel="noreferrer"
                            className="hover:text-[var(--accent-ink)] hover:underline"
                          >
                            {u.login}
                          </a>
                        ) : (
                          u.login
                        )}
                      </td>
                      <td className="tabular whitespace-nowrap px-3 py-2.5 text-right">
                        {formatInt(u.bisect_runs)}
                        {u.runs > u.bisect_runs && (
                          <span className="text-[11px] text-[var(--ink-muted)]"> / {formatInt(u.runs)}</span>
                        )}
                      </td>
                      <td className="tabular px-3 py-2.5 text-right">{formatPct(u.cache_hit_pct)}</td>
                      <td className="tabular px-3 py-2.5 text-right text-[var(--ink-secondary)]">
                        <DualCostCell
                          apiRuns={u.api_runs ?? u.bisect_runs}
                          cliRuns={u.cli_active_runs ?? u.cli_runs ?? 0}
                          apiUsd={u.avg_cost_per_run_usd}
                          cliWeeklyPct={u.cli_avg_weekly_pct_per_run}
                        />
                      </td>
                      <td className="tabular px-3 py-2.5 text-right text-[var(--positive)]">
                        {formatUsdCompact(u.cache_savings_usd)}
                      </td>
                      <td className="tabular py-2.5 pl-3 pr-6 text-right">
                        <DualCostCell
                          apiRuns={u.api_runs ?? u.bisect_runs}
                          cliRuns={u.cli_active_runs ?? u.cli_runs ?? 0}
                          apiUsd={u.cost_usd}
                          cliWeeklyPct={u.cli_weekly_usage_pct}
                          cli5hPct={u.cli_5h_usage_pct}
                          cliEquivUsd={u.cli_equivalent_api_usd}
                          primary
                        />
                      </td>
                    </tr>
                  ))}
                  {(!data || data.by_user.length === 0) && (
                    <tr>
                      <td colSpan={6} className="px-6 py-8 text-center text-[var(--ink-muted)]">
                        No user runs recorded yet.
                      </td>
                    </tr>
                  )}
                </tbody>
              </table>
              {allUserRows.length > USAGE_TABLE_PAGE_SIZE && (
                <Pagination
                  page={userTablePage}
                  pageSize={USAGE_TABLE_PAGE_SIZE}
                  total={allUserRows.length}
                  itemLabel="users"
                  onPageChange={setUserTablePage}
                />
              )}
            </div>
          </div>
        </>
      )}
        </>
      )}
    </div>
  );
}
