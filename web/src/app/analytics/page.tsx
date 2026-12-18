"use client";

import { ChevronDown, ChevronRight, ExternalLink } from "lucide-react";
import Link from "next/link";
import { Fragment, type ReactNode, useEffect, useMemo, useRef, useState } from "react";
import {
  Area,
  AreaChart,
  Bar,
  BarChart,
  CartesianGrid,
  Line,
  LineChart,
  ReferenceLine,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";

import { useAuth } from "@/components/auth-context";
import { FilterBar } from "@/components/filter-bar";
import { DashboardSkeleton, RevalidatingPill } from "@/components/loading";
import { ErrorBanner, kpiStripCellCls, SegmentedControl, Select } from "@/components/ui";
import {
  apiFetchCached,
  DEFAULT_FILTERS,
  filtersToSearchParams,
  formatBucketLabel,
  formatHours,
  formatInt,
  formatPct,
  formatQuotaPct,
  formatUsdCompact,
  getCachedApiEntry,
  githubPrUrl,
  safeGithubUrl,
  semanticFilterCacheKey,
  shortRepo,
} from "@/lib/api";
import type { FilterState, OverviewResponse } from "@/lib/types";

type ReviewMetric =
  | "prs_reviewed"
  | "total_reviews"
  | "avg_reviews_per_pr"
  | "median_comments_per_pr"
  | "mean_comments_per_pr";

type BugMetric = "all" | "P0" | "P1" | "P2" | "security";
type MergeMetric = "mean_hours" | "median_hours" | "p90_hours";

const AUTHOR_COLORS = ["#0f766e", "#2b5b84", "#6b7280", "#b54708", "#5925dc", "#cbd5e1"];

function Delta({
  value,
  invert = false,
}: {
  value: number | null;
  invert?: boolean;
}) {
  if (value === null) return <span className="text-[12px] text-[var(--ink-muted)]">No prior baseline</span>;
  const positive = invert ? value <= 0 : value >= 0;
  const sign = value > 0 ? "+" : "";
  return (
    <span
      className={`tabular text-[12px] font-medium ${
        value === 0
          ? "text-[var(--ink-muted)]"
          : positive
            ? "text-[var(--positive)]"
            : "text-[var(--negative)]"
      }`}
    >
      {sign}
      {value.toFixed(1).replace(/\.0$/, "")}% vs prior period
    </span>
  );
}

function RankedList({
  heading,
  rows,
  emptyText,
}: {
  heading: string;
  rows: Array<{ label: string; value: string; ratio: number; sub?: string; href?: string }>;
  emptyText: string;
}) {
  return (
    <div className="flex flex-col justify-between border-t border-[var(--border-hairline)] p-5 lg:border-l lg:border-t-0">
      <div>
        <h3 className="mb-3 text-[12.5px] font-medium text-[var(--ink-secondary)]">{heading}</h3>
        {rows.length === 0 ? (
          <p className="py-6 text-[12.5px] text-[var(--ink-muted)]">{emptyText}</p>
        ) : (
          <ul className="space-y-2.5">
            {rows.slice(0, 7).map((r) => (
              <li key={r.label + (r.sub || "")}>
                <div className="flex items-baseline justify-between gap-2 text-[13px]">
                  {r.href ? (
                    <a
                      href={r.href}
                      target="_blank"
                      rel="noreferrer"
                      title={r.label}
                      className="inline-flex min-w-0 items-center gap-1 text-[var(--ink-primary)] hover:text-[var(--accent-ink)] hover:underline"
                    >
                      <span className="truncate">{r.label}</span>
                      <ExternalLink className="h-3 w-3 shrink-0 text-[var(--ink-muted)]" />
                    </a>
                  ) : (
                    <span className="truncate text-[var(--ink-primary)]" title={r.label}>
                      {r.label}
                    </span>
                  )}
                  <span className="tabular shrink-0 font-medium text-[var(--ink-primary)]">
                    {r.value}
                  </span>
                </div>
                <div className="mt-1 h-[4px] w-full overflow-hidden rounded-full bg-[var(--bg-subtle)]">
                  <div
                    className="h-full rounded-full bg-[var(--accent)]/80"
                    style={{ width: `${Math.max(4, Math.min(100, r.ratio * 100))}%` }}
                  />
                </div>
                {r.sub && (
                  <div className="mt-0.5 truncate text-[11.5px] text-[var(--ink-muted)]" title={r.sub}>
                    {r.sub}
                  </div>
                )}
              </li>
            ))}
          </ul>
        )}
      </div>
    </div>
  );
}

function ChartBand({
  title,
  headline,
  control,
  children,
  sidebar,
}: {
  title: string;
  headline: string;
  control?: ReactNode;
  children: ReactNode;
  sidebar: ReactNode;
}) {
  return (
    <section className="grid grid-cols-1 border-b border-[var(--border-hairline)] bg-[var(--bg-surface)] lg:grid-cols-[1fr_300px]">
      <div className="min-w-0 p-6">
        <div className="mb-4 flex flex-wrap items-start justify-between gap-3">
          <div>
            <h2 className="text-[13.5px] font-medium text-[var(--ink-secondary)]">{title}</h2>
            <p className="tabular mt-0.5 text-[24px] font-semibold tracking-[-0.025em] text-[var(--ink-primary)]">
              {headline}
            </p>
          </div>
          {control}
        </div>
        <div className="h-[220px] w-full">{children}</div>
      </div>
      {sidebar}
    </section>
  );
}

export default function AnalyticsOverviewPage() {
  const { agyEnabled } = useAuth();
  const initialCached = getCachedApiEntry<OverviewResponse>(
    semanticFilterCacheKey("/api/analytics/overview", DEFAULT_FILTERS)
  );
  const [filters, setFilters] = useState<FilterState>(DEFAULT_FILTERS);
  const [data, setData] = useState<OverviewResponse | null>(() => initialCached?.data ?? null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(() => !initialCached);
  const [revalidating, setRevalidating] = useState(false);
  const [reloadSeq, setReloadSeq] = useState(0);
  const lastReloadSeqRef = useRef(0);

  const [prScope, setPrScope] = useState<"all" | "reviewed">("all");
  const [reviewMetric, setReviewMetric] = useState<ReviewMetric>("prs_reviewed");
  const [bugMetric, setBugMetric] = useState<BugMetric>("all");
  const [mergeMetric, setMergeMetric] = useState<MergeMetric>("mean_hours");
  const [usageView, setUsageView] = useState<"cli" | "api" | null>(null);
  const [expandedAuthor, setExpandedAuthor] = useState<string | null>(null);

  useEffect(() => {
    let active = true;
    const cacheKey = semanticFilterCacheKey("/api/analytics/overview", filters);
    const forceReload = reloadSeq !== lastReloadSeqRef.current;
    lastReloadSeqRef.current = reloadSeq;
    const cached = forceReload ? null : getCachedApiEntry<OverviewResponse>(cacheKey);
    setError(null);
    if (cached) {
      setData(cached.data);
      setLoading(false);
      if (cached.fresh) {
        setRevalidating(false);
        return () => {
          active = false;
        };
      }
      setRevalidating(true);
    } else {
      setLoading((prev) => prev || data === null);
      setRevalidating(data !== null);
    }
    const qs = filtersToSearchParams(filters).toString();
    apiFetchCached<OverviewResponse>(cacheKey, `/api/analytics/overview?${qs}`, {
      force: forceReload || Boolean(cached && !cached.fresh),
    })
      .then((res) => {
        if (!active) return;
        setData(res);
        setLoading(false);
        setRevalidating(false);
      })
      .catch((err: unknown) => {
        if (!active) return;
        setError(err instanceof Error ? err.message : "Failed to load overview analytics.");
        setLoading(false);
        setRevalidating(false);
      });
    return () => {
      active = false;
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [filters, reloadSeq]);

  const topAuthors = useMemo(() => {
    return (data?.leaderboards.top_contributors || []).slice(0, 5).map((c) => c.login);
  }, [data]);

  const contributorSeries = useMemo(() => {
    if (!data) return [];
    const topSet = new Set(topAuthors);
    return data.series.contributors.map((pt) => {
      const row: Record<string, string | number> = { bucket: pt.bucket };
      let other = 0;
      for (const a of topAuthors) row[a] = 0;
      for (const [login, count] of Object.entries(pt.by_author)) {
        if (topSet.has(login)) row[login] = count;
        else other += count;
      }
      if (other > 0) row["Other"] = other;
      return row;
    });
  }, [data, topAuthors]);

  const dispositionData = useMemo(() => {
    const disp = data?.feedback.reply_dispositions || {};
    return [
      { label: "Fixed", count: disp.fixed || 0 },
      { label: "Pushback", count: disp.pushback || 0 },
      { label: "Question", count: disp.question || 0 },
      { label: "Other", count: disp.other || 0 },
      { label: "Thumbs up", count: data?.feedback.total_upvotes || 0 },
      { label: "Thumbs down", count: data?.feedback.total_downvotes || 0 },
    ];
  }, [data]);

  const isEmpty =
    !loading &&
    data &&
    data.summary.merged_prs_all === 0 &&
    data.summary.total_reviews === 0 &&
    data.summary.bugs_caught === 0;

  const s = data?.summary;
  const maxReviews = Math.max(1, ...(data?.leaderboards.top_repos_by_reviews.map((r) => r.reviews) || [1]));
  const maxPrComments = Math.max(
    1,
    ...(data?.leaderboards.prs_with_most_comments.map((r) => r.comments) || [1])
  );
  const maxBugs = Math.max(1, ...(data?.leaderboards.top_repos_by_bugs.map((r) => r.bugs) || [1]));
  const isCliActiveBackend = agyEnabled && data?.backend === "agy";
  const isScoped = Boolean(filters.repo || filters.team || filters.author || filters.source !== "all");
  const cliCurWeekRuns = s?.cli_current_week_runs ?? (s?.cli_runs ?? 0);
  const cliPriorWeeksRuns = s?.cli_prior_weeks_runs ?? 0;
  const cliKpiHeadlinePct =
    !isScoped && data?.cli_quota_live?.weekly
      ? data.cli_quota_live.weekly.used_pct
      : cliPriorWeeksRuns > 0 && s?.cli_current_week_usage_pct != null
        ? s.cli_current_week_usage_pct
        : s?.cli_weekly_usage_pct ?? data?.cli_quota_live?.weekly?.used_pct ?? null;
  const hasCliActivity =
    agyEnabled && Boolean((s?.cli_runs ?? 0) > 0 || isCliActiveBackend || data?.cli_quota_live);
  const cliOnlyReviews =
    agyEnabled && Boolean(s && (s.cli_runs ?? 0) > 0 && (s.api_runs ?? 0) === 0);
  const defaultUsageView: "cli" | "api" =
    isCliActiveBackend || cliOnlyReviews ? "cli" : "api";
  const activeUsageView: "cli" | "api" = hasCliActivity
    ? (usageView ?? defaultUsageView)
    : "api";

  const trimmedCostSeries = useMemo(() => {
    const raw = data?.series.cost || [];
    if (raw.length <= 2) return raw;
    const firstActive = raw.findIndex((pt) =>
      activeUsageView === "cli"
        ? (pt.cli_runs ?? 0) > 0 || (pt.cli_weekly_usage_pct ?? 0) > 0
        : pt.total_cost_usd > 0 || (pt.api_runs ?? 0) > 0
    );
    if (firstActive <= 0) return raw;
    return raw.slice(Math.max(0, firstActive - 1));
  }, [data, activeUsageView]);

  const activeUsagePrs = useMemo(() => {
    if (!data) return [];
    if (activeUsageView === "cli") {
      return data.leaderboards.top_prs_by_cli_quota || data.leaderboards.top_prs_by_cost.filter((p) => (p.cli_rounds ?? 0) > 0);
    }
    return data.leaderboards.top_prs_by_api_cost || data.leaderboards.top_prs_by_cost.filter((p) => !p.is_cli_only);
  }, [data, activeUsageView]);

  const maxPrUsage = Math.max(
    0.0001,
    ...activeUsagePrs.map((r) =>
      activeUsageView === "cli"
        ? (r.cli_weekly_usage_pct ?? r.equivalent_api_usd ?? 0)
        : r.cost_usd
    )
  );
  const maxMerge = Math.max(
    1,
    ...(data?.leaderboards.top_repos_by_merge_time.map((r) => r.mean_hours) || [1])
  );

  const reviewHeadline = useMemo(() => {
    if (!s || !data) return "—";
    if (reviewMetric === "prs_reviewed") return `${formatInt(s.prs_reviewed)} PRs reviewed`;
    if (reviewMetric === "total_reviews") return `${formatInt(s.total_reviews)} runs`;
    if (reviewMetric === "avg_reviews_per_pr") {
      return s.prs_reviewed ? `${(s.total_reviews / s.prs_reviewed).toFixed(1)} runs / PR` : "—";
    }
    const vals = data.series.reviews.map((r) => r[reviewMetric]);
    if (!vals.length) return "—";
    const avg = vals.reduce((a, b) => a + b, 0) / vals.length;
    return `${avg.toFixed(1)} comments / PR`;
  }, [data, reviewMetric, s]);

  const bugTotal = useMemo(() => {
    if (!data) return 0;
    if (bugMetric === "all") return data.summary.bugs_caught;
    return data.series.bugs.reduce((sum, pt) => sum + pt[bugMetric], 0);
  }, [data, bugMetric]);

  return (
    <div>
      <FilterBar
        title="Overview"
        titleBadge={revalidating ? <RevalidatingPill /> : undefined}
        subtitle={
          data
            ? `Bucketed by ${data.range.granularity} in ${data.range.time_zone}`
            : "Pull request velocity and automated review coverage"
        }
        filters={filters}
        onChange={setFilters}
        exportDataset="users"
      />

      {error && (
        <ErrorBanner
          title="Could not load analytics"
          message={error}
          onRetry={() => setReloadSeq((n) => n + 1)}
        />
      )}

      {loading && !data ? (
        <DashboardSkeleton variant="overview" label="Loading overview analytics" />
      ) : (
        <>

      <div className="grid grid-cols-2 gap-px border-b border-[var(--border-hairline)] bg-[var(--border-hairline)] sm:grid-cols-3 xl:grid-cols-6">
        <div className={`bg-[var(--bg-surface)] ${kpiStripCellCls}`}>
          <div className="flex items-center justify-between gap-2 text-[12.5px] text-[var(--ink-secondary)]">
            <span>Merged PRs</span>
            <button
              type="button"
              onClick={() => setPrScope(prScope === "all" ? "reviewed" : "all")}
              className="text-[11.5px] font-medium text-[var(--accent-ink)] hover:underline"
            >
              {prScope === "all" ? "All org" : "Reviewed"}
            </button>
          </div>
          <p className="tabular mt-1.5 text-[24px] font-semibold tracking-[-0.025em]">
            {loading ? "…" : formatInt(prScope === "all" ? s?.merged_prs_all : s?.merged_prs_reviewed)}
          </p>
          <div className="mt-1">
            <Delta
              value={
                prScope === "all"
                  ? (s?.merged_prs_all_delta_pct ?? null)
                  : (s?.merged_prs_reviewed_delta_pct ?? null)
              }
            />
          </div>
        </div>

        <div className={`bg-[var(--bg-surface)] ${kpiStripCellCls}`}>
          <div className="text-[12.5px] text-[var(--ink-secondary)]">Review runs</div>
          <p className="tabular mt-1.5 text-[24px] font-semibold tracking-[-0.025em]">
            {loading ? "…" : formatInt(s?.total_reviews)}
          </p>
          <div className="mt-1">
            <Delta value={s?.total_reviews_delta_pct ?? null} />
          </div>
        </div>

        <div className={`bg-[var(--bg-surface)] ${kpiStripCellCls}`}>
          <div className="text-[12.5px] text-[var(--ink-secondary)]">Average merge time</div>
          <p className="tabular mt-1.5 text-[24px] font-semibold tracking-[-0.025em]">
            {loading ? "…" : formatHours(s?.avg_merge_time_hours)}
          </p>
          <div className="mt-1">
            <Delta value={s?.avg_merge_time_delta_pct ?? null} invert />
          </div>
        </div>

        <div className={`bg-[var(--bg-surface)] ${kpiStripCellCls}`}>
          <div className="flex items-center justify-between text-[12.5px] text-[var(--ink-secondary)]">
            <span>Bugs caught</span>
            {s && s.bugs_caught_repos > 0 && (
              <span className="text-[11.5px] text-[var(--ink-muted)]">
                {s.bugs_caught_repos} repos
              </span>
            )}
          </div>
          <p className="tabular mt-1.5 text-[24px] font-semibold tracking-[-0.025em]">
            {loading ? "…" : formatInt(s?.bugs_caught)}
          </p>
          <div className="mt-1">
            <Delta value={s?.bugs_caught_delta_pct ?? null} />
          </div>
        </div>

        <div className={`bg-[var(--bg-surface)] ${kpiStripCellCls}`}>
          <div className="text-[12.5px] text-[var(--ink-secondary)]">Addressed rate</div>
          <p className="tabular mt-1.5 text-[24px] font-semibold tracking-[-0.025em]">
            {loading ? "…" : formatPct(s?.addressed_rate_pct)}
          </p>
          <div className="mt-1">
            <Delta value={s?.addressed_rate_delta_pct ?? null} />
          </div>
        </div>

        <div className={`bg-[var(--bg-surface)] ${kpiStripCellCls}`}>
          <div className="flex items-center justify-between gap-2 text-[12.5px] text-[var(--ink-secondary)]">
            <span className="inline-flex items-center gap-1.5">
              <span
                className="h-1.5 w-1.5 rounded-full"
                style={{ backgroundColor: isCliActiveBackend || cliOnlyReviews ? "#fe661a" : "#0f766e" }}
              />
              {isCliActiveBackend || cliOnlyReviews ? "CLI plan quota" : "Bisect API spend"}
            </span>
            <Link
              href={isCliActiveBackend || cliOnlyReviews ? "/analytics/usage?view=cli" : "/analytics/usage?view=reviews"}
              className="text-[11.5px] font-medium text-[var(--accent-ink)] hover:underline"
            >
              Details
            </Link>
          </div>
          {isCliActiveBackend || cliOnlyReviews ? (
            <>
              <p className="tabular mt-1.5 text-[24px] font-semibold tracking-[-0.025em] text-[var(--accent-ink)]">
                {loading
                  ? "…"
                  : cliKpiHeadlinePct != null
                    ? formatQuotaPct(cliKpiHeadlinePct, "% wk")
                    : "0% wk"}
              </p>
              <div className="mt-1 space-y-0.5 text-[11.5px]">
                <div className="tabular text-[var(--ink-muted)]">
                  {data?.cli_quota_live?.weekly
                    ? cliPriorWeeksRuns > 0
                      ? `${formatQuotaPct(data.cli_quota_live.weekly.remaining_pct)} left · ${formatInt(cliCurWeekRuns)} this wk (${formatInt(s?.cli_runs ?? 0)} in range)`
                      : `${formatQuotaPct(data.cli_quota_live.weekly.remaining_pct)} live left · ${formatInt(s?.cli_runs ?? 0)} CLI`
                    : `${formatInt(s?.cli_runs ?? 0)} CLI runs`}
                </div>
                {(s?.api_runs ?? 0) > 0 && s?.total_cost_usd != null && (
                  <div className="tabular text-[#0f766e]">
                    + {formatUsdCompact(s.total_cost_usd)} API ({formatInt(s.api_runs)} runs)
                  </div>
                )}
              </div>
            </>
          ) : (
            <>
              <p className="tabular mt-1.5 text-[24px] font-semibold tracking-[-0.025em]">
                {loading ? "…" : formatUsdCompact(s?.total_cost_usd)}
              </p>
              <div className="mt-1">
                {s?.total_cost_delta_pct != null ? (
                  <div className="space-y-0.5">
                    <Delta value={s.total_cost_delta_pct} invert />
                    {agyEnabled && (s.cli_runs ?? 0) > 0 && (
                      <div className="tabular text-[11.5px] text-[var(--accent-ink)]">
                        + {s.cli_weekly_usage_pct != null ? formatQuotaPct(s.cli_weekly_usage_pct, "% wk") : `${s.cli_runs} CLI`} CLI
                      </div>
                    )}
                  </div>
                ) : (
                  <span className="tabular text-[12px] text-[var(--ink-muted)]">
                    {s?.avg_cost_per_run_usd != null
                      ? `${formatUsdCompact(s.avg_cost_per_run_usd)}/run${
                          agyEnabled && (s.cli_runs ?? 0) > 0 && s.cli_weekly_usage_pct != null
                            ? ` · +${formatQuotaPct(s.cli_weekly_usage_pct, "% wk")} CLI`
                            : s.kb_cost_usd > 0
                              ? ` · +${formatUsdCompact(s.kb_cost_usd)} KB`
                              : ""
                        }`
                      : s && s.kb_cost_usd > 0
                        ? `${formatUsdCompact(s.kb_cost_usd)} KB sep.`
                        : "No Bisect runs"}
                  </span>
                )}
              </div>
            </>
          )}
        </div>
      </div>

      {isEmpty && (
        <div className="border-b border-[var(--border-hairline)] bg-[var(--bg-canvas)] px-6 py-10">
          <p className="text-[14px] font-medium text-[var(--ink-primary)]">
            No pull requests or reviews match this window yet.
          </p>
          <p className="mt-1 max-w-xl text-[13px] text-[var(--ink-secondary)]">
            Widen the time range filter above, or enable repositories in{" "}
            <Link href="/settings" className="font-medium text-[var(--accent-ink)] hover:underline">
              Settings
            </Link>{" "}
            to begin syncing pull requests and automated code reviews.
          </p>
        </div>
      )}

      <div className="divide-y divide-[var(--border-hairline)]">
        <ChartBand
          title="Reviews"
          headline={reviewHeadline}
          control={
            <Select
              size="sm"
              aria-label="Reviews chart metric"
              value={reviewMetric}
              onChange={(e) => setReviewMetric(e.target.value as ReviewMetric)}
            >
              <option value="prs_reviewed">PRs reviewed</option>
              <option value="total_reviews">Total reviews</option>
              <option value="avg_reviews_per_pr">Avg reviews per PR</option>
              <option value="median_comments_per_pr">Median comments per PR</option>
              <option value="mean_comments_per_pr">Mean comments per PR</option>
            </Select>
          }
          sidebar={
            reviewMetric.includes("comments") ? (
              <RankedList
                heading="PRs with most comments"
                emptyText="No review comments recorded."
                rows={(data?.leaderboards.prs_with_most_comments || []).map((r) => ({
                  label: `${shortRepo(r.repository)} #${r.pr_number}`,
                  value: formatInt(r.comments),
                  ratio: r.comments / maxPrComments,
                  href: githubPrUrl(r.repository, r.pr_number, r.pr_url),
                }))}
              />
            ) : (
              <RankedList
                heading="Top repositories by reviews"
                emptyText="No completed reviews in range."
                rows={(data?.leaderboards.top_repos_by_reviews || []).map((r) => ({
                  label: shortRepo(r.repository),
                  value: formatInt(r.reviews),
                  ratio: r.reviews / maxReviews,
                }))}
              />
            )
          }
        >
          <ResponsiveContainer width="100%" height="100%">
            <BarChart data={data?.series.reviews || []} margin={{ top: 6, right: 8, left: -18, bottom: 0 }}>
              <CartesianGrid vertical={false} stroke="#eceff3" />
              <XAxis dataKey="bucket" tickFormatter={formatBucketLabel} tick={{ fontSize: 11, fill: "#667085" }} axisLine={false} tickLine={false} />
              <YAxis tick={{ fontSize: 11, fill: "#667085" }} axisLine={false} tickLine={false} allowDecimals={reviewMetric.includes("avg") || reviewMetric.includes("comments")} />
              <Tooltip labelFormatter={(v) => formatBucketLabel(String(v))} contentStyle={{ borderRadius: 6, border: "1px solid #d0d5dd", fontSize: 12 }} />
              <Bar dataKey={reviewMetric} fill="#0f766e" radius={[3, 3, 0, 0]} maxBarSize={28} />
            </BarChart>
          </ResponsiveContainer>
        </ChartBand>

        <ChartBand
          title="Bugs caught"
          headline={`${formatInt(bugTotal)} findings`}
          control={
            <div className="flex items-center gap-3">
              <Select
                size="sm"
                aria-label="Severity filter"
                value={bugMetric}
                onChange={(e) => setBugMetric(e.target.value as BugMetric)}
              >
                <option value="all">All severities</option>
                <option value="P0">P0 only</option>
                <option value="P1">P1 only</option>
                <option value="P2">P2 only</option>
                <option value="security">Security only</option>
              </Select>
              <Link href="/analytics/bugs" className="text-[12px] font-medium text-[var(--accent-ink)] hover:underline">
                View table
              </Link>
            </div>
          }
          sidebar={
            <RankedList
              heading="Repositories with most bugs"
              emptyText="No findings recorded in range."
              rows={(data?.leaderboards.top_repos_by_bugs || []).map((r) => ({
                label: shortRepo(r.repository),
                value: formatInt(r.bugs),
                ratio: r.bugs / maxBugs,
              }))}
            />
          }
        >
          <ResponsiveContainer width="100%" height="100%">
            <BarChart data={data?.series.bugs || []} margin={{ top: 6, right: 8, left: -18, bottom: 0 }}>
              <CartesianGrid vertical={false} stroke="#eceff3" />
              <XAxis dataKey="bucket" tickFormatter={formatBucketLabel} tick={{ fontSize: 11, fill: "#667085" }} axisLine={false} tickLine={false} />
              <YAxis tick={{ fontSize: 11, fill: "#667085" }} axisLine={false} tickLine={false} allowDecimals={false} />
              <Tooltip labelFormatter={(v) => formatBucketLabel(String(v))} contentStyle={{ borderRadius: 6, border: "1px solid #d0d5dd", fontSize: 12 }} />
              {bugMetric === "all" && <Bar dataKey="P0" stackId="sev" fill="#b42318" maxBarSize={28} />}
              {bugMetric === "all" && <Bar dataKey="P1" stackId="sev" fill="#d97706" maxBarSize={28} />}
              {bugMetric === "all" && (
                <Bar dataKey="P2" stackId="sev" fill="#64748b" radius={[3, 3, 0, 0]} maxBarSize={28} />
              )}
              {bugMetric !== "all" && (
                <Bar
                  dataKey={bugMetric}
                  fill={bugMetric === "P0" || bugMetric === "security" ? "#b42318" : bugMetric === "P1" ? "#d97706" : "#64748b"}
                  radius={[3, 3, 0, 0]}
                  maxBarSize={28}
                />
              )}
            </BarChart>
          </ResponsiveContainer>
        </ChartBand>

        <ChartBand
          title={activeUsageView === "cli" ? "Antigravity CLI plan quota" : "Bisect Gemini API spend"}
          headline={
            activeUsageView === "cli"
              ? s?.cli_weekly_usage_pct != null
                ? formatQuotaPct(s.cli_weekly_usage_pct, "% wk")
                : (s?.cli_runs ?? 0) > 0
                  ? "CLI plan"
                  : "0% wk"
              : formatUsdCompact(
                  s
                    ? s.total_cost_usd != null
                      ? s.total_cost_usd + (s.kb_cost_usd || 0)
                      : s.kb_cost_usd > 0
                        ? s.kb_cost_usd
                        : null
                    : null
                )
          }
          control={
            <div className="flex flex-wrap items-center gap-3 text-[12px]">
              {hasCliActivity && (
                <SegmentedControl
                  ariaLabel="Toggle between CLI plan quota and Gemini API spend"
                  value={activeUsageView}
                  onChange={setUsageView}
                  options={[
                    { value: "cli", label: "CLI quota (%)", count: s?.cli_runs ?? 0 },
                    { value: "api", label: "API spend ($)", count: s?.api_runs ?? 0 },
                  ]}
                />
              )}
              {activeUsageView === "cli" && data?.cli_quota_live?.weekly && (
                <span className="tabular text-[var(--ink-muted)]">
                  Live: {formatQuotaPct(data.cli_quota_live.weekly.remaining_pct)} wk left
                  {data.cli_quota_live.five_hour
                    ? ` · ${formatQuotaPct(data.cli_quota_live.five_hour.remaining_pct)} 5h left`
                    : ""}
                </span>
              )}
              {activeUsageView === "api" && s && (s.api_runs || s.kb_cost_usd > 0) ? (
                <span className="tabular text-[var(--ink-muted)]">
                  {(s.api_runs ?? 0) > 0 && `${formatUsdCompact(s.total_cost_usd ?? 0)} reviews`}
                  {(s.api_runs ?? 0) > 0 && s.kb_cost_usd > 0 ? " · " : ""}
                  {s.kb_cost_usd > 0 && `${formatUsdCompact(s.kb_cost_usd)} KB`}
                </span>
              ) : null}
              <Link
                href={activeUsageView === "cli" ? "/analytics/usage?view=cli" : "/analytics/usage?view=reviews"}
                className="font-medium text-[var(--accent-ink)] hover:underline"
              >
                Usage &amp; budget
              </Link>
            </div>
          }
          sidebar={
            <RankedList
              heading={activeUsageView === "cli" ? "Top PRs by CLI quota" : "Top PRs by API spend"}
              emptyText={
                activeUsageView === "cli"
                  ? "No Antigravity CLI reviews in range."
                  : "No API-billed Bisect runs in range."
              }
              rows={activeUsagePrs.map((p) => {
                const value =
                  activeUsageView === "cli"
                    ? p.cli_weekly_usage_pct != null
                      ? formatQuotaPct(p.cli_weekly_usage_pct, "% wk")
                      : "CLI plan"
                    : formatUsdCompact(p.cost_usd);
                const metricVal =
                  activeUsageView === "cli"
                    ? (p.cli_weekly_usage_pct ?? p.equivalent_api_usd ?? 0)
                    : p.cost_usd;
                const rounds = activeUsageView === "cli" ? (p.cli_rounds ?? p.rounds) : (p.api_rounds ?? p.rounds);
                return {
                  label: `${shortRepo(p.repository)} #${p.pr_number}`,
                  value,
                  ratio: metricVal / maxPrUsage,
                  sub: `${rounds} ${rounds === 1 ? "round" : "rounds"}${p.pr_title ? ` · ${p.pr_title}` : ""}`,
                  href: githubPrUrl(p.repository, p.pr_number, p.pr_url),
                };
              })}
            />
          }
        >
          <ResponsiveContainer width="100%" height="100%">
            <BarChart data={trimmedCostSeries} margin={{ top: 6, right: 8, left: -12, bottom: 0 }}>
              <CartesianGrid vertical={false} stroke="#eceff3" />
              <XAxis dataKey="bucket" tickFormatter={formatBucketLabel} tick={{ fontSize: 11, fill: "#667085" }} axisLine={false} tickLine={false} />
              <YAxis
                tick={{ fontSize: 11, fill: "#667085" }}
                axisLine={false}
                tickLine={false}
                tickFormatter={(v) => (activeUsageView === "cli" ? `${v}%` : `$${v}`)}
              />
              <Tooltip
                labelFormatter={(v) => formatBucketLabel(String(v))}
                formatter={(v) =>
                  activeUsageView === "cli" ? formatQuotaPct(Number(v), "% wk") : formatUsdCompact(Number(v))
                }
                contentStyle={{ borderRadius: 6, border: "1px solid #d0d5dd", fontSize: 12 }}
              />
              {activeUsageView === "cli" ? (
                <Bar
                  dataKey="cli_weekly_usage_pct"
                  name="CLI weekly quota"
                  fill="#fe661a"
                  radius={[3, 3, 0, 0]}
                  maxBarSize={32}
                />
              ) : (
                <>
                  <Bar dataKey="review_cost_usd" name="API reviews" stackId="usd" fill="#0f766e" maxBarSize={32} />
                  <Bar dataKey="kb_cost_usd" name="KB generation" stackId="usd" fill="#2b5b84" radius={[3, 3, 0, 0]} maxBarSize={32} />
                </>
              )}
            </BarChart>
          </ResponsiveContainer>
        </ChartBand>

        <ChartBand
          title="Time to merge"
          headline={
            mergeMetric === "median_hours"
              ? formatHours(s?.median_merge_time_hours)
              : formatHours(s?.avg_merge_time_hours)
          }
          control={
            <Select
              size="sm"
              aria-label="Merge time aggregation"
              value={mergeMetric}
              onChange={(e) => setMergeMetric(e.target.value as MergeMetric)}
            >
              <option value="mean_hours">Mean</option>
              <option value="median_hours">Median</option>
              <option value="p90_hours">90th percentile</option>
            </Select>
          }
          sidebar={
            <RankedList
              heading="Longest average merge time"
              emptyText="No merged PRs in range."
              rows={(data?.leaderboards.top_repos_by_merge_time || []).map((r) => ({
                label: shortRepo(r.repository),
                value: formatHours(mergeMetric === "median_hours" ? r.median_hours : r.mean_hours),
                ratio: r.mean_hours / maxMerge,
                sub: `${r.merged_prs} merged`,
              }))}
            />
          }
        >
          <ResponsiveContainer width="100%" height="100%">
            <LineChart data={data?.series.merge_time || []} margin={{ top: 6, right: 8, left: -14, bottom: 0 }}>
              <CartesianGrid vertical={false} stroke="#eceff3" />
              <XAxis dataKey="bucket" tickFormatter={formatBucketLabel} tick={{ fontSize: 11, fill: "#667085" }} axisLine={false} tickLine={false} />
              <YAxis tick={{ fontSize: 11, fill: "#667085" }} axisLine={false} tickLine={false} tickFormatter={(v) => `${v}h`} />
              <Tooltip
                labelFormatter={(v) => formatBucketLabel(String(v))}
                formatter={(v) => [formatHours(Number(v)), "Merge time"]}
                contentStyle={{ borderRadius: 6, border: "1px solid #d0d5dd", fontSize: 12 }}
              />
              <Line type="monotone" dataKey={mergeMetric} stroke="#1d4ed8" strokeWidth={2} dot={false} />
            </LineChart>
          </ResponsiveContainer>
        </ChartBand>

        <ChartBand
          title="Top contributors"
          headline={`${formatInt(s?.merged_prs_all)} merged PRs`}
          control={
            <Link href="/analytics/users" className="text-[12px] font-medium text-[var(--accent-ink)] hover:underline">
              All GitHub users
            </Link>
          }
          sidebar={
            <div className="border-t border-[var(--border-hairline)] p-5 lg:border-l lg:border-t-0">
              <h3 className="mb-3 text-[12.5px] font-medium text-[var(--ink-secondary)]">
                Merged PRs by author
              </h3>
              {(data?.leaderboards.top_contributors || []).length === 0 ? (
                <p className="py-6 text-[12.5px] text-[var(--ink-muted)]">No merged PRs in range.</p>
              ) : (
                <ul className="space-y-1.5">
                  {(data?.leaderboards.top_contributors || []).slice(0, 8).map((c, idx) => {
                    const open = expandedAuthor === c.login;
                    return (
                      <Fragment key={c.login}>
                        <li>
                          <button
                            type="button"
                            onClick={() => setExpandedAuthor(open ? null : c.login)}
                            className="flex w-full items-center justify-between rounded px-1.5 py-1 text-left text-[13px] hover:bg-[var(--bg-hover)]"
                          >
                            <span className="flex min-w-0 items-center gap-2">
                              {open ? (
                                <ChevronDown className="h-3.5 w-3.5 shrink-0 text-[var(--ink-muted)]" />
                              ) : (
                                <ChevronRight className="h-3.5 w-3.5 shrink-0 text-[var(--ink-muted)]" />
                              )}
                              <span
                                className="h-2 w-2 shrink-0 rounded-full"
                                style={{ backgroundColor: AUTHOR_COLORS[Math.min(idx, AUTHOR_COLORS.length - 1)] }}
                              />
                              <span className="truncate font-medium text-[var(--ink-primary)]">
                                {c.login}
                              </span>
                            </span>
                            <span className="tabular text-[var(--ink-secondary)]">{c.merged_prs}</span>
                          </button>
                          {open && (
                            <ul className="ml-7 mt-1 space-y-0.5 pb-1 text-[12px] text-[var(--ink-muted)]">
                              {c.repositories.slice(0, 5).map((r) => (
                                <li key={r.repository} className="flex justify-between">
                                  <span className="truncate">{shortRepo(r.repository)}</span>
                                  <span className="tabular">{r.merged_prs}</span>
                                </li>
                              ))}
                            </ul>
                          )}
                        </li>
                      </Fragment>
                    );
                  })}
                </ul>
              )}
            </div>
          }
        >
          <ResponsiveContainer width="100%" height="100%">
            <BarChart data={contributorSeries} margin={{ top: 6, right: 8, left: -18, bottom: 0 }}>
              <CartesianGrid vertical={false} stroke="#eceff3" />
              <XAxis dataKey="bucket" tickFormatter={formatBucketLabel} tick={{ fontSize: 11, fill: "#667085" }} axisLine={false} tickLine={false} />
              <YAxis tick={{ fontSize: 11, fill: "#667085" }} axisLine={false} tickLine={false} allowDecimals={false} />
              <Tooltip labelFormatter={(v) => formatBucketLabel(String(v))} contentStyle={{ borderRadius: 6, border: "1px solid #d0d5dd", fontSize: 12 }} />
              {topAuthors.map((author, i) => (
                <Bar key={author} dataKey={author} stackId="c" fill={AUTHOR_COLORS[i]} maxBarSize={28} />
              ))}
              <Bar dataKey="Other" stackId="c" fill={AUTHOR_COLORS[5]} radius={[3, 3, 0, 0]} maxBarSize={28} />
            </BarChart>
          </ResponsiveContainer>
        </ChartBand>

        <ChartBand
          title="Addressed rate"
          headline={formatPct(s?.addressed_rate_pct)}
          control={
            s && s.dismissed_count > 0 ? (
              <span className="text-[12px] text-[var(--ink-muted)]">
                {s.dismissed_count} dismissed with pushback
              </span>
            ) : null
          }
          sidebar={
            <RankedList
              heading="Repositories by addressed rate"
              emptyText="No graded findings yet."
              rows={(data?.leaderboards.top_repos_by_addressed_rate || []).map((r) => ({
                label: shortRepo(r.repository),
                value: formatPct(r.rate_pct),
                ratio: r.rate_pct / 100,
                sub: `${r.addressed} of ${r.total} addressed`,
              }))}
            />
          }
        >
          <ResponsiveContainer width="100%" height="100%">
            <AreaChart data={data?.series.addressed_rate || []} margin={{ top: 6, right: 8, left: -14, bottom: 0 }}>
              <CartesianGrid vertical={false} stroke="#eceff3" />
              <XAxis dataKey="bucket" tickFormatter={formatBucketLabel} tick={{ fontSize: 11, fill: "#667085" }} axisLine={false} tickLine={false} />
              <YAxis domain={[0, 100]} tick={{ fontSize: 11, fill: "#667085" }} axisLine={false} tickLine={false} tickFormatter={(v) => `${v}%`} />
              <Tooltip
                labelFormatter={(v) => formatBucketLabel(String(v))}
                formatter={(v) => [`${v}%`, "Addressed"]}
                contentStyle={{ borderRadius: 6, border: "1px solid #d0d5dd", fontSize: 12 }}
              />
              {s?.addressed_rate_pct !== null && s?.addressed_rate_pct !== undefined && (
                <ReferenceLine y={s.addressed_rate_pct} stroke="#0f766e" strokeDasharray="4 4" />
              )}
              <Area type="monotone" dataKey="rate_pct" stroke="#0f766e" fill="#e6f4f1" strokeWidth={2} />
            </AreaChart>
          </ResponsiveContainer>
        </ChartBand>

        <ChartBand
          title="Reply outcomes and comment ratings"
          headline={`${formatInt(
            Object.values(data?.feedback.reply_dispositions || {}).reduce((a, b) => a + b, 0)
          )} replies`}
          control={
            <span className="tabular text-[12px] text-[var(--ink-muted)]">
              {data ? `+${data.feedback.total_upvotes} / -${data.feedback.total_downvotes} emoji reactions` : ""}
            </span>
          }
          sidebar={
            <RankedList
              heading="Most upvoted comments"
              emptyText="No emoji upvotes recorded yet."
              rows={(data?.leaderboards.most_upvoted_comments || []).map((c) => ({
                label: c.title,
                value: `+${c.upvotes}`,
                ratio: 1,
                sub: `${shortRepo(c.repository)} #${c.pr_number}`,
                href: safeGithubUrl(c.url) || githubPrUrl(c.repository, c.pr_number, c.pr_url),
              }))}
            />
          }
        >
          <ResponsiveContainer width="100%" height="100%">
            <BarChart data={dispositionData} margin={{ top: 6, right: 8, left: -18, bottom: 0 }}>
              <CartesianGrid vertical={false} stroke="#eceff3" />
              <XAxis dataKey="label" tick={{ fontSize: 11.5, fill: "#475467" }} axisLine={false} tickLine={false} />
              <YAxis tick={{ fontSize: 11, fill: "#667085" }} axisLine={false} tickLine={false} allowDecimals={false} />
              <Tooltip contentStyle={{ borderRadius: 6, border: "1px solid #d0d5dd", fontSize: 12 }} />
              <Bar dataKey="count" fill="#344054" radius={[3, 3, 0, 0]} maxBarSize={38} />
            </BarChart>
          </ResponsiveContainer>
        </ChartBand>
      </div>
        </>
      )}
    </div>
  );
}
