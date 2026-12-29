"use client";

import { ArrowUpDown, ArrowUpRight, ExternalLink, Users, X } from "lucide-react";
import Link from "next/link";
import { type ReactNode, useEffect, useMemo, useRef, useState } from "react";

import { useAuth } from "@/components/auth-context";
import { CostMixBar } from "@/components/cost-mix-bar";
import { FilterBar } from "@/components/filter-bar";
import { DashboardSkeleton, RevalidatingPill } from "@/components/loading";
import { formatLocalDateTimeFull, formatRelativeTime } from "@/lib/time";
import { SeverityBadge, StatusBadge } from "@/components/severity-badge";
import {
  buttonSecondaryCls,
  EmptyState,
  ErrorBanner,
  kpiStripCellCls,
  Pagination,
  SearchInput,
  SegmentedControl,
  Select,
  Switch,
  TableSectionHeader,
  tableHeaderRowCls,
  tableRowHoverCls,
  toolbarCls,
} from "@/components/ui";
import {
  ApiError,
  apiFetch,
  apiFetchCached,
  DEFAULT_FILTERS,
  filtersToSearchParams,
  formatHours,
  formatInt,
  formatPct,
  formatQuotaPct,
  formatTokens,
  formatUsdCompact,
  getCachedApiEntry,
  githubPrUrl,
  githubUserUrl,
  invalidateApiCache,
  isAbortError,
  safeGithubUrl,
  semanticFilterCacheKey,
  shortRepo,
} from "@/lib/api";
import type {
  FilterState,
  FindingItem,
  FindingsResponse,
  McpStatusFilter,
  OrgRoleFilter,
  ParsedAgyQuotaSnapshot,
  PeriodPreset,
  ReviewerBackend,
  UserStats,
} from "@/lib/types";

type SortKey =
  | "prs_merged"
  | "prs_opened"
  | "churn"
  | "avg_merge_time_hours"
  | "human_reviews_given"
  | "bot_runs_on_authored_prs"
  | "local_prereviews"
  | "mcp_connected"
  | "findings_received"
  | "addressed_rate_pct"
  | "cli_weekly_usage_pct"
  | "cost_usd";

type UsersApiResponse = {
  backend?: ReviewerBackend;
  cli_quota_live?: ParsedAgyQuotaSnapshot | null;
  total: number;
  items: UserStats[];
};

const PERIOD_SHORT_LABEL: Record<PeriodPreset, string> = {
  "24h": "24h",
  "7d": "7d",
  month: "MTD",
  "30d": "30d",
  "90d": "90d",
  "180d": "180d",
  all: "All time",
};

const LINES_PERIOD_TOOLTIP: Record<PeriodPreset, string> = {
  "24h": "Lines added and deleted across PRs merged in the last 24 hours",
  "7d": "Lines added and deleted across PRs merged in the last 7 days",
  month: "Lines added and deleted across PRs merged this month",
  "30d": "Lines added and deleted across PRs merged in the last 30 days",
  "90d": "Lines added and deleted across PRs merged in the last 90 days",
  "180d": "Lines added and deleted across PRs merged in the last 180 days",
  all: "Lines added and deleted across PRs merged over all time (last 3 years)",
};

export default function GitHubUsersPage() {
  const { canEditSettings, agyEnabled, refreshAuth } = useAuth();
  const initialCached = getCachedApiEntry<UsersApiResponse>(
    semanticFilterCacheKey("/api/analytics/users", DEFAULT_FILTERS)
  );
  const [filters, setFilters] = useState<FilterState>(DEFAULT_FILTERS);
  const [loadedPreset, setLoadedPreset] = useState<PeriodPreset>(DEFAULT_FILTERS.preset);
  const [users, setUsers] = useState<UserStats[]>(() => initialCached?.data.items ?? []);
  const [backend, setBackend] = useState<ReviewerBackend | null>(
    () => initialCached?.data.backend ?? null
  );
  const [cliQuotaLive, setCliQuotaLive] = useState<ParsedAgyQuotaSnapshot | null>(
    () => initialCached?.data.cli_quota_live ?? null
  );
  const [loading, setLoading] = useState(() => !initialCached);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [reloadSeq, setReloadSeq] = useState(0);
  const lastReloadSeqRef = useRef(0);
  const [revalidating, setRevalidating] = useState(false);
  const [query, setQuery] = useState("");
  const [roleFilter, setRoleFilter] = useState<OrgRoleFilter>("all");
  const [mcpFilter, setMcpFilter] = useState<McpStatusFilter>("all");
  const [sortKey, setSortKey] = useState<SortKey>("prs_merged");
  const [sortDesc, setSortDesc] = useState(true);
  const [page, setPage] = useState(1);
  const [pageSize, setPageSize] = useState(25);
  const [selected, setSelected] = useState<UserStats | null>(null);
  const [recentFindings, setRecentFindings] = useState<FindingItem[]>([]);
  const [recentFindingsTotal, setRecentFindingsTotal] = useState(0);
  const [findingsLoading, setFindingsLoading] = useState(false);
  const [pausedAuthors, setPausedAuthors] = useState<Set<string>>(() => {
    const cachedPaused = getCachedApiEntry<{ authors: string[] }>("/api/settings/paused-users");
    return new Set((cachedPaused?.data.authors || []).map((s) => s.toLowerCase()));
  });
  const [pausedLoaded, setPausedLoaded] = useState(() =>
    Boolean(getCachedApiEntry<{ authors: string[] }>("/api/settings/paused-users"))
  );
  const [pausedLoadError, setPausedLoadError] = useState(false);
  const [savingPauseLogin, setSavingPauseLogin] = useState<string | null>(null);
  const [pauseError, setPauseError] = useState<string | null>(null);

  useEffect(() => {
    let active = true;
    apiFetchCached<{ authors: string[] }>(
      "/api/settings/paused-users",
      "/api/settings/paused-users",
      { freshMs: 60_000 }
    )
      .then((res) => {
        if (!active) return;
        setPausedAuthors(new Set((res.authors || []).map((s) => s.toLowerCase())));
        setPausedLoaded(true);
        setPausedLoadError(false);
      })
      .catch(() => {
        if (!active) return;
        setPausedLoaded(false);
        setPausedLoadError(true);
        setPauseError("Could not load paused developers list; auto-review toggles are locked until reload.");
      });
    return () => {
      active = false;
    };
  }, []);

  const toggleUserReviews = async (login: string, enableReviews: boolean) => {
    if (!canEditSettings || !pausedLoaded || pausedLoadError || savingPauseLogin) return;
    const norm = login.trim().toLowerCase();
    setSavingPauseLogin(norm);
    setPauseError(null);
    const nextSet = new Set(pausedAuthors);
    if (enableReviews) nextSet.delete(norm);
    else nextSet.add(norm);
    try {
      const res = await apiFetch<{ authors: string[] }>("/api/settings/paused-users", {
        method: "PUT",
        body: JSON.stringify({ authors: Array.from(nextSet).sort() }),
      });
      invalidateApiCache("/api/settings/paused-users");
      setPausedAuthors(new Set((res.authors || []).map((s) => s.toLowerCase())));
    } catch (err) {
      if (err instanceof ApiError && err.status === 403) {
        void refreshAuth({ force: true });
      }
      setPauseError(
        err instanceof ApiError ? err.message : "Failed to update developer auto-review status."
      );
    } finally {
      setSavingPauseLogin(null);
    }
  };

  useEffect(() => {
    let active = true;
    const forceReload = reloadSeq !== lastReloadSeqRef.current;
    lastReloadSeqRef.current = reloadSeq;
    const cacheKey = semanticFilterCacheKey("/api/analytics/users", filters);
    const cached = forceReload ? null : getCachedApiEntry<UsersApiResponse>(cacheKey);
    setLoadError(null);
    if (cached) {
      setUsers(cached.data.items);
      setLoadedPreset(filters.preset);
      setBackend(cached.data.backend ?? null);
      setCliQuotaLive(cached.data.cli_quota_live ?? null);
      setLoading(false);
      if (cached.fresh) {
        setRevalidating(false);
        return () => {
          active = false;
        };
      }
      setRevalidating(true);
    } else {
      setLoading((prev) => prev || users.length === 0);
      setRevalidating(users.length > 0);
    }
    const qs = filtersToSearchParams(filters).toString();
    apiFetchCached<UsersApiResponse>(cacheKey, `/api/analytics/users?${qs}`, {
      force: forceReload,
    })
      .then((res) => {
        if (!active) return;
        setUsers(res.items);
        setLoadedPreset(filters.preset);
        setBackend(res.backend ?? null);
        setCliQuotaLive(res.cli_quota_live ?? null);
        setLoading(false);
        setRevalidating(false);
      })
      .catch((err: unknown) => {
        if (!active) return;
        setLoadError(err instanceof Error ? err.message : "Failed to load GitHub users.");
        setLoading(false);
        setRevalidating(false);
      });
    return () => {
      active = false;
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [filters, reloadSeq]);

  useEffect(() => {
    if (!selected) {
      setRecentFindings([]);
      setRecentFindingsTotal(0);
      setFindingsLoading(false);
      return;
    }
    const ctrl = new AbortController();
    setRecentFindings([]);
    setRecentFindingsTotal(0);
    setFindingsLoading(true);
    const qs = filtersToSearchParams(
      { ...filters, author: selected.login, excludeBots: false },
      { limit: 20, offset: 0 }
    ).toString();
    apiFetch<FindingsResponse>(`/api/analytics/findings?${qs}`, { signal: ctrl.signal })
      .then((res) => {
        if (ctrl.signal.aborted) return;
        setRecentFindings(res.items || []);
        setRecentFindingsTotal(res.total ?? (res.items || []).length);
        setFindingsLoading(false);
      })
      .catch((err) => {
        if (isAbortError(err) || ctrl.signal.aborted) return;
        setRecentFindings([]);
        setRecentFindingsTotal(0);
        setFindingsLoading(false);
      });
    return () => ctrl.abort();
  }, [selected, filters]);

  const { adminCount, memberCount, externalCount, mcpConnectedCount } = useMemo(() => {
    let admins = 0;
    let members = 0;
    let external = 0;
    let mcpConnected = 0;
    for (const u of users) {
      if (!u.is_org_member) external += 1;
      else if (u.org_role === "admin") admins += 1;
      else members += 1;
      if (u.mcp_connected) mcpConnected += 1;
    }
    return {
      adminCount: admins,
      memberCount: members,
      externalCount: external,
      mcpConnectedCount: mcpConnected,
    };
  }, [users]);

  const roleFiltered = useMemo(() => {
    return users.filter((u) => {
      if (roleFilter === "admin" && !(u.is_org_member && u.org_role === "admin")) return false;
      if (roleFilter === "member" && !(u.is_org_member && u.org_role !== "admin")) return false;
      if (roleFilter === "external" && u.is_org_member) return false;
      if (mcpFilter === "connected" && !u.mcp_connected) return false;
      if (mcpFilter === "unconnected" && u.mcp_connected) return false;
      return true;
    });
  }, [users, roleFilter, mcpFilter]);

  const roleTabs: Array<{ value: OrgRoleFilter; label: string; count: number }> = [
    { value: "all", label: "All", count: users.length },
    { value: "admin", label: "Admins", count: adminCount },
    { value: "member", label: "Members", count: memberCount },
    { value: "external", label: "External", count: externalCount },
  ];

  const sorted = useMemo(() => {
    const q = query.trim().toLowerCase();
    const list = q
      ? roleFiltered.filter(
          (u) =>
            u.login.toLowerCase().includes(q) ||
            (u.name || "").toLowerCase().includes(q) ||
            u.repositories.some((r) => r.repository.toLowerCase().includes(q))
        )
      : [...roleFiltered];

    const val = (u: UserStats): number => {
      if (sortKey === "churn") return u.additions + u.deletions;
      if (sortKey === "mcp_connected") return u.mcp_connected ? 2 : u.mcp_has_active_token ? 1 : 0;
      if (sortKey === "local_prereviews") return u.local_prereviews ?? 0;
      if (sortKey === "cli_weekly_usage_pct") {
        if (!(u.cli_runs_attributed ?? 0)) return -1;
        return u.cli_weekly_usage_pct ?? u.cli_equivalent_api_usd ?? 0;
      }
      if (sortKey === "cost_usd") {
        if (u.cost_usd === null) return -1;
        return u.cost_usd;
      }
      return u[sortKey] ?? -1;
    };
    list.sort((a, b) => (sortDesc ? val(b) - val(a) : val(a) - val(b)));
    return list;
  }, [roleFiltered, query, sortKey, sortDesc]);

  const toggleSort = (key: SortKey) => {
    setPage(1);
    if (sortKey === key) setSortDesc(!sortDesc);
    else {
      setSortKey(key);
      setSortDesc(true);
    }
  };

  useEffect(() => {
    setPage(1);
  }, [filters, query, roleFilter, mcpFilter, pageSize]);

  const totalPages = Math.max(1, Math.ceil(sorted.length / pageSize));
  const safePage = Math.min(page, totalPages);
  const pagedUsers = useMemo(
    () => sorted.slice((safePage - 1) * pageSize, safePage * pageSize),
    [sorted, safePage, pageSize]
  );

  const totals = useMemo(() => {
    const agg = roleFiltered.reduce(
      (acc, u) => ({
        merged: acc.merged + u.prs_merged,
        reviews: acc.reviews + u.human_reviews_given,
        findings: acc.findings + u.findings_received,
        cost: acc.cost + (u.cost_usd ?? 0),
        hasCost: acc.hasCost || u.cost_usd !== null,
        apiRuns: acc.apiRuns + (u.api_runs_attributed ?? 0),
        cliWeeklyPct: acc.cliWeeklyPct + (u.cli_weekly_usage_pct ?? 0),
        hasCliPct: acc.hasCliPct || u.cli_weekly_usage_pct != null,
        cliRuns: acc.cliRuns + (u.cli_runs_attributed ?? 0),
        cliEquivUsd: acc.cliEquivUsd + (u.cli_equivalent_api_usd ?? 0),
      }),
      {
        merged: 0,
        reviews: 0,
        findings: 0,
        cost: 0,
        hasCost: false,
        apiRuns: 0,
        cliWeeklyPct: 0,
        hasCliPct: false,
        cliRuns: 0,
        cliEquivUsd: 0,
      }
    );
    return {
      ...agg,
      cost: agg.hasCost ? agg.cost : null,
      cliWeeklyPct: agg.hasCliPct ? agg.cliWeeklyPct : null,
    };
  }, [roleFiltered]);

  const isCliMode = agyEnabled && backend === "agy";
  const showDualBilling = agyEnabled && (isCliMode || totals.cliRuns > 0);

  const countLabel =
    roleFilter === "admin"
      ? "Org admins"
      : roleFilter === "member"
        ? "Org members"
        : roleFilter === "external"
          ? "External contributors"
          : "Active contributors";

  const activePreset = users.length > 0 ? loadedPreset : filters.preset;
  const periodShort = PERIOD_SHORT_LABEL[activePreset];

  const thBtn = (label: ReactNode, key: SortKey) => (
    <button
      type="button"
      onClick={() => toggleSort(key)}
      className={`inline-flex cursor-pointer items-center gap-1 uppercase tracking-[0.02em] transition-colors hover:text-[var(--ink-primary)] ${
        sortKey === key ? "text-[var(--ink-primary)]" : ""
      }`}
    >
      {label}
      <ArrowUpDown className="h-3 w-3 shrink-0 opacity-60" />
    </button>
  );

  return (
    <div>
      <FilterBar
        title="GitHub users"
        titleBadge={revalidating ? <RevalidatingPill /> : undefined}
        subtitle="Shipping velocity, peer reviews, automated findings, and review usage across every organization repo"
        filters={filters}
        onChange={setFilters}
        showAuthor={false}
        exportDataset="users"
        exportExtra={{
          ...(roleFilter !== "all" ? { role: roleFilter } : {}),
          ...(mcpFilter !== "all" ? { mcp: mcpFilter } : {}),
        }}
      />

      {loadError && users.length > 0 && (
        <ErrorBanner
          title="Could not refresh GitHub users"
          message={loadError}
          onRetry={() => setReloadSeq((n) => n + 1)}
          onDismiss={() => setLoadError(null)}
        />
      )}

      <div
        className={`grid grid-cols-2 border-b border-[var(--border-hairline)] bg-[var(--bg-surface)] ${
          showDualBilling ? "sm:grid-cols-5" : "sm:grid-cols-4"
        }`}
      >
        <div className={`border-r border-[var(--border-hairline)] ${kpiStripCellCls}`}>
          <div className="text-[12.5px] text-[var(--ink-secondary)]">{countLabel}</div>
          <div className="tabular mt-1 text-[24px] font-semibold tracking-[-0.025em]">
            {formatInt(roleFiltered.length)}
          </div>
        </div>
        <div className={`border-[var(--border-hairline)] sm:border-r ${kpiStripCellCls}`}>
          <div className="text-[12.5px] text-[var(--ink-secondary)]">Merged PRs</div>
          <div className="tabular mt-1 text-[24px] font-semibold tracking-[-0.025em]">
            {formatInt(totals.merged)}
          </div>
        </div>
        <div className={`border-r border-t border-[var(--border-hairline)] sm:border-t-0 ${kpiStripCellCls}`}>
          <div className="text-[12.5px] text-[var(--ink-secondary)]">Peer reviews submitted</div>
          <div className="tabular mt-1 text-[24px] font-semibold tracking-[-0.025em]">
            {formatInt(totals.reviews)}
          </div>
        </div>
        {showDualBilling && (
          <div
            className={`border-t border-[var(--border-hairline)] sm:border-r sm:border-t-0 ${kpiStripCellCls} ${
              isCliMode ? "" : "sm:order-5 sm:border-r-0"
            }`}
          >
            <div className="flex items-center justify-between gap-1.5 text-[12.5px] text-[var(--ink-secondary)]">
              <span className="inline-flex items-center gap-1.5">
                <span className="h-1.5 w-1.5 rounded-full bg-[var(--accent)]" />
                CLI plan usage
              </span>
              {cliQuotaLive?.weekly && (
                <span className="tabular text-[11px] text-[var(--ink-muted)]">
                  {formatQuotaPct(cliQuotaLive.weekly.remaining_pct)} left
                </span>
              )}
            </div>
            <div className="tabular mt-1 text-[24px] font-semibold tracking-[-0.025em] text-[var(--accent-ink)]">
              {totals.cliWeeklyPct !== null
                ? formatQuotaPct(totals.cliWeeklyPct, "% wk")
                : totals.cliRuns > 0
                  ? "CLI plan"
                  : "0% wk"}
            </div>
            <div className="tabular mt-0.5 text-[11.5px] text-[var(--ink-muted)]">
              {totals.cliRuns > 0
                ? `${formatInt(totals.cliRuns)} CLI ${totals.cliRuns === 1 ? "run" : "runs"}${
                    totals.cliEquivUsd > 0 ? ` · ~${formatUsdCompact(totals.cliEquivUsd)} equiv` : ""
                  }`
                : "No CLI runs in window"}
            </div>
          </div>
        )}
        <div
          className={`border-t border-[var(--border-hairline)] sm:border-t-0 ${kpiStripCellCls} ${
            showDualBilling && !isCliMode ? "sm:order-4 sm:border-r" : ""
          }`}
        >
          <div className="inline-flex items-center gap-1.5 text-[12.5px] text-[var(--ink-secondary)]">
            <span className="h-1.5 w-1.5 rounded-full bg-[#0f766e]" />
            Gemini API spend
          </div>
          <div className="tabular mt-1 text-[24px] font-semibold tracking-[-0.025em]">
            {totals.cost !== null ? formatUsdCompact(totals.cost) : "$0"}
          </div>
          <div className="tabular mt-0.5 text-[11.5px] text-[var(--ink-muted)]">
            {totals.apiRuns > 0
              ? `${formatInt(totals.apiRuns)} API ${totals.apiRuns === 1 ? "run" : "runs"}`
              : "No billed API runs"}
          </div>
        </div>
      </div>

      <TableSectionHeader
        title="Organization contributors"
        count={!loading || users.length > 0 ? sorted.length : undefined}
        description="Click any contributor row to inspect PR metrics, token cost mix, repositories, and recent findings."
        actions={
          <SegmentedControl
            ariaLabel="Filter users by GitHub organization role"
            value={roleFilter}
            options={roleTabs}
            onChange={setRoleFilter}
          />
        }
      />

      <div className={toolbarCls}>
        <div className="flex flex-wrap items-center gap-2.5">
          <SearchInput
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="Filter by username or repository"
            wrapperClassName="w-72 sm:w-80"
          />
          <Select
            aria-label="Filter users by MCP connection status"
            value={mcpFilter}
            wrapperClassName="w-[156px]"
            onChange={(e) => setMcpFilter(e.target.value as McpStatusFilter)}
          >
            <option value="all">All MCP status</option>
            <option value="connected">MCP connected</option>
            <option value="unconnected">Not connected</option>
          </Select>
        </div>
        <span className="tabular text-[12px] text-[var(--ink-muted)]">
          {adminCount} {adminCount === 1 ? "admin" : "admins"} · {memberCount}{" "}
          {memberCount === 1 ? "member" : "members"}
          {externalCount > 0 ? ` · ${externalCount} external` : ""} · {mcpConnectedCount} MCP connected
        </span>
      </div>

      {pauseError && (
        <ErrorBanner
          message={pauseError}
          onDismiss={() => setPauseError(null)}
        />
      )}

      {loading && users.length === 0 ? (
        <DashboardSkeleton variant="table" label="Loading GitHub users" />
      ) : loadError && users.length === 0 ? (
        <div className="p-6">
          <ErrorBanner
            variant="card"
            title="Could not load GitHub users"
            message={loadError}
            onRetry={() => setReloadSeq((n) => n + 1)}
          />
        </div>
      ) : sorted.length === 0 ? (
        <div className="bg-[var(--bg-surface)]">
          <EmptyState
            icon={<Users className="h-4 w-4" />}
            title={
              users.length > 0
                ? "No GitHub users match the current filter"
                : "No GitHub user activity found for this period"
            }
            description={
              users.length > 0
                ? "Try clearing the search query or switching organization role and MCP filters."
                : "Widen the date range or repository scope above to see contributor activity."
            }
            action={
              users.length > 0 ? (
                <button
                  type="button"
                  onClick={() => {
                    setQuery("");
                    setRoleFilter("all");
                    setMcpFilter("all");
                  }}
                  className={buttonSecondaryCls}
                >
                  Reset filters
                </button>
              ) : undefined
            }
          />
        </div>
      ) : (
      <div className="overflow-x-auto bg-[var(--bg-surface)]">
        <table className="w-full border-collapse text-left text-[13px]">
          <thead>
            <tr className={tableHeaderRowCls}>
              <th className="py-2.5 pl-6 pr-3">User</th>
              <th className="px-3 py-2.5 text-center">Auto-reviews</th>
              <th className="px-3 py-2.5 text-right">{thBtn("Merged", "prs_merged")}</th>
              <th className="px-3 py-2.5 text-right">{thBtn("Opened", "prs_opened")}</th>
              <th
                className="whitespace-nowrap px-3 py-2.5 text-right"
                title={LINES_PERIOD_TOOLTIP[activePreset]}
              >
                {thBtn(
                  <span>
                    Lines{" "}
                    <span className="normal-case font-medium tracking-normal opacity-80">
                      ({periodShort})
                    </span>
                  </span>,
                  "churn"
                )}
              </th>
              <th className="px-3 py-2.5 text-right">{thBtn("Avg merge", "avg_merge_time_hours")}</th>
              <th className="px-3 py-2.5 text-right">{thBtn("Peer reviews", "human_reviews_given")}</th>
              <th className="px-3 py-2.5 text-right">{thBtn("Bot runs", "bot_runs_on_authored_prs")}</th>
              <th className="px-3 py-2.5">{thBtn("MCP", "mcp_connected")}</th>
              <th className="px-3 py-2.5 text-right">{thBtn("Pre-reviews", "local_prereviews")}</th>
              <th className="px-3 py-2.5 text-right">{thBtn("Findings", "findings_received")}</th>
              <th className="px-3 py-2.5 text-right">{thBtn("Addressed", "addressed_rate_pct")}</th>
              {showDualBilling ? (
                isCliMode ? (
                  <>
                    <th className="px-3 py-2.5 text-right">{thBtn("CLI quota", "cli_weekly_usage_pct")}</th>
                    <th className="py-2.5 pl-3 pr-6 text-right">{thBtn("API spend", "cost_usd")}</th>
                  </>
                ) : (
                  <>
                    <th className="px-3 py-2.5 text-right">{thBtn("API spend", "cost_usd")}</th>
                    <th className="py-2.5 pl-3 pr-6 text-right">{thBtn("CLI quota", "cli_weekly_usage_pct")}</th>
                  </>
                )
              ) : (
                <th className="py-2.5 pl-3 pr-6 text-right">{thBtn("API spend", "cost_usd")}</th>
              )}
            </tr>
          </thead>
          <tbody className="divide-y divide-[var(--border-hairline)]">
            {pagedUsers.map((u) => {
              const normLogin = u.login.toLowerCase();
              const isPaused = pausedAuthors.has(normLogin);
              return (
              <tr
                key={u.login}
                onClick={() => setSelected(u)}
                className={`cursor-pointer ${tableRowHoverCls}`}
              >
                <td className="whitespace-nowrap py-3 pl-6 pr-3">
                  <div className="flex items-center gap-2.5">
                    {u.avatar_url ? (
                      // eslint-disable-next-line @next/next/no-img-element
                      <img
                        src={u.avatar_url}
                        alt=""
                        className="h-6 w-6 rounded-full border border-[var(--border-hairline)]"
                      />
                    ) : (
                      <span className="flex h-6 w-6 items-center justify-center rounded-full bg-[var(--bg-subtle)] text-[11px] font-semibold text-[var(--ink-secondary)]">
                        {u.login.slice(0, 1).toUpperCase()}
                      </span>
                    )}
                    <div>
                      <div className="flex items-center gap-1.5 font-medium text-[var(--ink-primary)]">
                        <span>{u.login}</span>
                        {isPaused && (
                          <span className="rounded bg-[var(--p1-soft)] px-1.5 py-0.5 text-[10px] font-medium text-[var(--p1)]">
                            Paused
                          </span>
                        )}
                        {u.is_org_member && u.org_role === "admin" ? (
                          <span className="rounded bg-[var(--accent-soft)] px-1.5 py-0.5 text-[10.5px] font-medium text-[var(--accent-ink)]">
                            Admin
                          </span>
                        ) : u.is_bisect_admin ? (
                          <span className="rounded border border-[var(--border-strong)] bg-[var(--bg-subtle)] px-1.5 py-0.5 text-[10.5px] font-medium text-[var(--ink-secondary)]">
                            Team admin
                          </span>
                        ) : null}
                      </div>
                      {u.repositories.length > 0 && (
                        <div className="text-[11.5px] text-[var(--ink-muted)]">
                          {u.repositories
                            .slice(0, 2)
                            .map((r) => shortRepo(r.repository))
                            .join(", ")}
                          {u.repositories.length > 2 ? ` +${u.repositories.length - 2}` : ""}
                        </div>
                      )}
                    </div>
                  </div>
                </td>
                <td
                  className="whitespace-nowrap px-3 py-3 text-center"
                  onClick={(e) => e.stopPropagation()}
                >
                  <div
                    className="inline-flex items-center justify-center"
                    title={
                      !canEditSettings
                        ? isPaused
                          ? "Auto-reviews paused for this developer (admin-only control)"
                          : "Auto-reviews enabled (admin-only control)"
                        : isPaused
                          ? `Resume automatic Bisect reviews for @${u.login}`
                          : `Pause automatic Bisect reviews for @${u.login}`
                    }
                  >
                    <Switch
                      ariaLabel={`Automatic reviews for ${u.login}`}
                      checked={!isPaused}
                      disabled={
                        !canEditSettings ||
                        !pausedLoaded ||
                        pausedLoadError ||
                        savingPauseLogin === normLogin
                      }
                      onChange={(next) => void toggleUserReviews(u.login, next)}
                    />
                  </div>
                </td>
                <td className="tabular px-3 py-3 text-right font-semibold">{formatInt(u.prs_merged)}</td>
                <td className="tabular px-3 py-3 text-right text-[var(--ink-secondary)]">
                  {formatInt(u.prs_opened)}
                </td>
                <td className="tabular whitespace-nowrap px-3 py-3 text-right text-[12px]">
                  <span className="text-[var(--positive)]">+{formatInt(u.additions)}</span>{" "}
                  <span className="text-[var(--negative)]">-{formatInt(u.deletions)}</span>
                </td>
                <td className="tabular px-3 py-3 text-right text-[var(--ink-secondary)]">
                  {formatHours(u.avg_merge_time_hours)}
                </td>
                <td className="tabular px-3 py-3 text-right text-[var(--ink-secondary)]">
                  {formatInt(u.human_reviews_given)}
                </td>
                <td className="tabular px-3 py-3 text-right text-[var(--ink-secondary)]">
                  {formatInt(u.bot_runs_on_authored_prs)}
                </td>
                <td className="whitespace-nowrap px-3 py-3 text-[12px]">
                  {u.mcp_connected ? (
                    <div
                      title={
                        u.mcp_last_seen_at
                          ? `Last seen ${formatLocalDateTimeFull(u.mcp_last_seen_at)}`
                          : undefined
                      }
                    >
                      <div className="inline-flex items-center gap-1.5 font-medium text-emerald-700">
                        <span className="h-1.5 w-1.5 rounded-full bg-emerald-500" />
                        Connected
                      </div>
                      <div className="pl-3 text-[11px] text-[var(--ink-muted)]">
                        {formatRelativeTime(u.mcp_last_seen_at)}
                      </div>
                    </div>
                  ) : u.mcp_has_active_token ? (
                    <span className="inline-flex items-center gap-1.5 text-[var(--ink-secondary)]">
                      <span className="h-1.5 w-1.5 rounded-full bg-amber-500" />
                      Token ready
                    </span>
                  ) : (
                    <span className="text-[var(--ink-muted)]">—</span>
                  )}
                </td>
                <td className="tabular px-3 py-3 text-right text-[var(--ink-secondary)]">
                  {u.local_prereviews ? (
                    <span className="font-medium text-[var(--ink-primary)]">
                      {formatInt(u.local_prereviews)}
                    </span>
                  ) : (
                    <span className="text-[var(--ink-muted)]">0</span>
                  )}
                </td>
                <td className="tabular px-3 py-3 text-right">
                  {u.findings_received > 0 ? (
                    <span>
                      {u.findings_received}
                      {u.findings_p0 + u.findings_p1 > 0 && (
                        <span className="ml-1 text-[11px] text-[var(--p1)]">
                          ({u.findings_p0 + u.findings_p1} P0/P1)
                        </span>
                      )}
                    </span>
                  ) : (
                    <span className="text-[var(--ink-muted)]">0</span>
                  )}
                </td>
                <td className="tabular px-3 py-3 text-right text-[var(--ink-secondary)]">
                  {formatPct(u.addressed_rate_pct)}
                </td>
                {showDualBilling ? (
                  isCliMode ? (
                    <>
                      <td className="tabular whitespace-nowrap px-3 py-3 text-right">
                        {(u.cli_runs_attributed ?? 0) > 0 ? (
                          <div
                            title={
                              u.cli_equivalent_api_usd
                                ? `~${formatUsdCompact(u.cli_equivalent_api_usd)} API-equiv ref`
                                : undefined
                            }
                          >
                            <div className="font-medium text-[var(--accent-ink)]">
                              {u.cli_weekly_usage_pct != null
                                ? formatQuotaPct(u.cli_weekly_usage_pct, "% wk")
                                : "CLI plan"}
                            </div>
                            <div className="text-[11px] text-[var(--ink-muted)]">
                              {formatInt(u.cli_runs_attributed)} CLI
                              {u.avg_cli_weekly_pct_per_run != null
                                ? ` · ${formatQuotaPct(u.avg_cli_weekly_pct_per_run, "%")}/run`
                                : ""}
                            </div>
                          </div>
                        ) : (
                          <span className="text-[var(--ink-muted)]">—</span>
                        )}
                      </td>
                      <td className="tabular whitespace-nowrap py-3 pl-3 pr-6 text-right text-[var(--ink-secondary)]">
                        {u.cost_usd !== null ? (
                          <div>
                            <div className="font-medium text-[var(--ink-primary)]">{formatUsdCompact(u.cost_usd)}</div>
                            <div className="text-[11px] text-[var(--ink-muted)]">
                              {formatInt(u.api_runs_attributed ?? 0)} API
                              {u.avg_cost_per_run_usd !== null
                                ? ` · ${formatUsdCompact(u.avg_cost_per_run_usd)}/run`
                                : ""}
                            </div>
                          </div>
                        ) : (
                          <span className="text-[var(--ink-muted)]">—</span>
                        )}
                      </td>
                    </>
                  ) : (
                    <>
                      <td className="tabular whitespace-nowrap px-3 py-3 text-right text-[var(--ink-secondary)]">
                        {u.cost_usd !== null ? (
                          <div>
                            <div className="font-medium text-[var(--ink-primary)]">{formatUsdCompact(u.cost_usd)}</div>
                            <div className="text-[11px] text-[var(--ink-muted)]">
                              {formatInt(u.api_runs_attributed ?? 0)} API
                              {u.avg_cost_per_run_usd !== null
                                ? ` · ${formatUsdCompact(u.avg_cost_per_run_usd)}/run`
                                : ""}
                            </div>
                          </div>
                        ) : (
                          <span className="text-[var(--ink-muted)]">—</span>
                        )}
                      </td>
                      <td className="tabular whitespace-nowrap py-3 pl-3 pr-6 text-right">
                        {(u.cli_runs_attributed ?? 0) > 0 ? (
                          <div
                            title={
                              u.cli_equivalent_api_usd
                                ? `~${formatUsdCompact(u.cli_equivalent_api_usd)} API-equiv ref`
                                : undefined
                            }
                          >
                            <div className="font-medium text-[var(--accent-ink)]">
                              {u.cli_weekly_usage_pct != null
                                ? formatQuotaPct(u.cli_weekly_usage_pct, "% wk")
                                : "CLI plan"}
                            </div>
                            <div className="text-[11px] text-[var(--ink-muted)]">
                              {formatInt(u.cli_runs_attributed)} CLI
                              {u.avg_cli_weekly_pct_per_run != null
                                ? ` · ${formatQuotaPct(u.avg_cli_weekly_pct_per_run, "%")}/run`
                                : ""}
                            </div>
                          </div>
                        ) : (
                          <span className="text-[var(--ink-muted)]">—</span>
                        )}
                      </td>
                    </>
                  )
                ) : (
                  <td className="tabular whitespace-nowrap py-3 pl-3 pr-6 text-right text-[var(--ink-secondary)]">
                    <div className="font-medium text-[var(--ink-primary)]">{formatUsdCompact(u.cost_usd)}</div>
                    {u.avg_cost_per_run_usd !== null && (
                      <div className="text-[11px] text-[var(--ink-muted)]">
                        {formatUsdCompact(u.avg_cost_per_run_usd)}/run
                      </div>
                    )}
                  </td>
                )}
              </tr>
              );
            })}
          </tbody>
        </table>
        {sorted.length > pageSize && (
          <Pagination
            page={safePage}
            pageSize={pageSize}
            total={sorted.length}
            pageSizeOptions={[25, 50, 100]}
            itemLabel="contributors"
            onPageChange={setPage}
            onPageSizeChange={(next) => {
              setPageSize(next);
              setPage(1);
            }}
          />
        )}
      </div>
      )}

      {selected && (
        <div className="fixed inset-0 z-50 flex justify-end">
          <button
            type="button"
            aria-label="Close contributor details"
            className="flex-1 bg-black/20"
            onClick={() => setSelected(null)}
          />
          <aside className="flex h-full w-full max-w-lg flex-col overflow-y-auto border-l border-[var(--border-hairline)] bg-[var(--bg-surface)]">
            <div className="sticky top-0 flex items-center justify-between border-b border-[var(--border-hairline)] bg-[var(--bg-surface)] px-6 py-4">
              <div className="flex items-center gap-3">
                {selected.avatar_url && (
                  // eslint-disable-next-line @next/next/no-img-element
                  <img
                    src={selected.avatar_url}
                    alt=""
                    className="h-9 w-9 rounded-full border border-[var(--border-hairline)]"
                  />
                )}
                <div>
                  <h2 className="text-[16px] font-semibold">
                    <a
                      href={githubUserUrl(selected.login)}
                      target="_blank"
                      rel="noreferrer"
                      className="inline-flex items-center gap-1 hover:text-[var(--accent-ink)] hover:underline"
                    >
                      {selected.login}
                      <ExternalLink className="h-3.5 w-3.5 text-[var(--ink-muted)]" />
                    </a>
                  </h2>
                  <p className="text-[12px] text-[var(--ink-muted)]">
                    {selected.is_bot
                      ? "Automated account"
                      : selected.is_org_member && selected.org_role === "admin"
                        ? "Organization admin"
                        : selected.is_bisect_admin
                          ? "Organization member · Team admin"
                          : selected.is_org_member
                            ? "Organization member"
                            : "External contributor"}
                  </p>
                </div>
              </div>
              <button
                type="button"
                onClick={() => setSelected(null)}
                className="rounded p-1.5 text-[var(--ink-secondary)] hover:bg-[var(--bg-hover)]"
                aria-label="Close"
              >
                <X className="h-4 w-4" />
              </button>
            </div>

            <div className="space-y-6 p-6 text-[13px]">
              <section className="grid grid-cols-3 gap-3 border-b border-[var(--border-hairline)] pb-5">
                {[
                  ["Merged PRs", formatInt(selected.prs_merged)],
                  ["Median size", `${formatInt(selected.median_pr_size)} lines`],
                  ["Median merge", formatHours(selected.median_merge_time_hours)],
                  ["Peer approvals", formatInt(selected.human_approvals_given)],
                  ["Inline comments", formatInt(selected.human_review_comments)],
                  ["Reverts / hotfixes", formatInt(selected.revert_or_hotfix_prs)],
                  ["Triggers sent", formatInt(selected.bot_reviews_triggered)],
                  ["Avg rounds to 5/5", selected.avg_rounds_to_5 ? selected.avg_rounds_to_5.toFixed(1) : "—"],
                  ["First-pass 5/5", formatInt(selected.first_pass_5_count)],
                  ["Addressed rate", formatPct(selected.addressed_rate_pct)],
                  ["Pushback rate", formatPct(selected.pushback_rate_pct)],
                  ["Cache hit", formatPct(selected.cache_hit_pct)],
                  [
                    "MCP status",
                    selected.mcp_connected
                      ? `Connected (${formatRelativeTime(selected.mcp_last_seen_at)})`
                      : selected.mcp_has_active_token
                        ? "Token ready"
                        : "Not connected",
                  ],
                  ["Local pre-reviews", formatInt(selected.local_prereviews ?? 0)],
                ].map(([label, val]) => (
                  <div key={label} className="rounded-md border border-[var(--border-hairline)] bg-[var(--bg-canvas)] px-3 py-2.5">
                    <div className="text-[11.5px] text-[var(--ink-muted)]">{label}</div>
                    <div className="tabular mt-0.5 text-[15px] font-semibold">{val}</div>
                  </div>
                ))}
              </section>

              <section className="space-y-3 border-b border-[var(--border-hairline)] pb-5">
                <h3 className="text-[12.5px] font-medium text-[var(--ink-secondary)]">
                  {agyEnabled ? "Plan quota vs Gemini API spend" : "Gemini API spend"}
                </h3>
                <div className={`grid grid-cols-1 gap-3 ${agyEnabled ? "sm:grid-cols-2" : ""}`}>
                  {agyEnabled && (
                    <div className="rounded-md border border-[var(--border-hairline)] bg-[var(--bg-canvas)] px-3.5 py-3">
                      <div className="inline-flex items-center gap-1.5 text-[11.5px] text-[var(--ink-muted)]">
                        <span className="h-1.5 w-1.5 rounded-full bg-[var(--accent)]" />
                        Antigravity CLI plan
                      </div>
                      <div className="tabular mt-1 text-[18px] font-semibold text-[var(--accent-ink)]">
                        {(selected.cli_runs_attributed ?? 0) > 0
                          ? selected.cli_weekly_usage_pct != null
                            ? formatQuotaPct(selected.cli_weekly_usage_pct, "% wk")
                            : "CLI plan"
                          : "0% wk"}
                      </div>
                      <div className="tabular mt-0.5 text-[11.5px] text-[var(--ink-muted)]">
                        {(selected.cli_runs_attributed ?? 0) > 0 ? (
                          <>
                            {formatInt(selected.cli_runs_attributed)} runs
                            {selected.avg_cli_weekly_pct_per_run != null
                              ? ` · ${formatQuotaPct(selected.avg_cli_weekly_pct_per_run, "% wk")}/run`
                              : ""}
                            {selected.cli_5h_usage_pct != null
                              ? ` · ${formatQuotaPct(selected.cli_5h_usage_pct, "% 5h")}`
                              : ""}
                            {selected.cli_equivalent_api_usd
                              ? ` · ~${formatUsdCompact(selected.cli_equivalent_api_usd)} equiv`
                              : ""}
                          </>
                        ) : (
                          "No CLI runs attributed"
                        )}
                      </div>
                    </div>
                  )}
                  <div className="rounded-md border border-[var(--border-hairline)] bg-[var(--bg-canvas)] px-3.5 py-3">
                    <div className="inline-flex items-center gap-1.5 text-[11.5px] text-[var(--ink-muted)]">
                      <span className="h-1.5 w-1.5 rounded-full bg-[#0f766e]" />
                      Gemini API billed
                    </div>
                    <div className="tabular mt-1 text-[18px] font-semibold text-[var(--ink-primary)]">
                      {selected.cost_usd !== null ? formatUsdCompact(selected.cost_usd) : "$0"}
                    </div>
                    <div className="tabular mt-0.5 text-[11.5px] text-[var(--ink-muted)]">
                      {(selected.api_runs_attributed ?? 0) > 0 ? (
                        <>
                          {formatInt(selected.api_runs_attributed)} runs
                          {selected.avg_cost_per_run_usd !== null
                            ? ` · ${formatUsdCompact(selected.avg_cost_per_run_usd)}/run`
                            : ""}
                          {selected.cache_savings_usd !== null && selected.cache_savings_usd > 0
                            ? ` · saved ${formatUsdCompact(selected.cache_savings_usd)}`
                            : ""}
                        </>
                      ) : (
                        "No billed API runs"
                      )}
                    </div>
                  </div>
                </div>
                {(selected.cost_usd !== null || (agyEnabled && (selected.cli_runs_attributed ?? 0) > 0)) && (
                  <CostMixBar
                    uncachedUsd={
                      (selected.uncached_input_cost_usd ?? 0) +
                      (agyEnabled ? (selected.cli_uncached_equiv_usd ?? 0) : 0)
                    }
                    cachedUsd={
                      (selected.cached_input_cost_usd ?? 0) +
                      (agyEnabled ? (selected.cli_cached_equiv_usd ?? 0) : 0)
                    }
                    outputUsd={
                      (selected.output_cost_usd ?? 0) +
                      (agyEnabled ? (selected.cli_output_equiv_usd ?? 0) : 0)
                    }
                    thinkingUsd={
                      (selected.thinking_cost_usd ?? 0) +
                      (agyEnabled ? (selected.cli_thinking_equiv_usd ?? 0) : 0)
                    }
                    compact
                  />
                )}
                <div className="tabular flex flex-wrap gap-x-5 gap-y-1 text-[11.5px] text-[var(--ink-muted)]">
                  <span>Uncached: {formatTokens(selected.uncached_prompt_tokens)}</span>
                  <span>Cached: {formatTokens(selected.cached_tokens)}</span>
                  <span>Output: {formatTokens(selected.output_tokens)}</span>
                  <span>Thinking: {formatTokens(selected.thinking_tokens)}</span>
                </div>
              </section>

              <section className="border-b border-[var(--border-hairline)] pb-5">
                <h3 className="mb-2.5 text-[12.5px] font-medium text-[var(--ink-secondary)]">
                  Repositories shipped to
                </h3>
                {selected.repositories.length === 0 ? (
                  <p className="text-[var(--ink-muted)]">No merged PRs in this period.</p>
                ) : (
                  <ul className="space-y-2">
                    {selected.repositories.map((r) => (
                      <li key={r.repository} className="flex items-center justify-between">
                        <span className="font-mono text-[12px]">{shortRepo(r.repository)}</span>
                        <span className="tabular font-medium">{r.merged_prs} merged</span>
                      </li>
                    ))}
                  </ul>
                )}
              </section>

              <section>
                <div className="mb-2.5 flex items-center justify-between gap-2">
                  <h3 className="text-[12.5px] font-medium text-[var(--ink-secondary)]">
                    Recent findings on authored PRs
                    {recentFindingsTotal > 0 ? ` (${formatInt(recentFindingsTotal)})` : ""}
                  </h3>
                  {recentFindingsTotal > 0 && (
                    <Link
                      href={`/analytics/bugs?author=${encodeURIComponent(selected.login)}${
                        filters.repo ? `&repo=${encodeURIComponent(filters.repo)}` : ""
                      }`}
                      className="inline-flex items-center gap-1 text-[11.5px] font-medium text-[var(--accent-ink)] hover:underline"
                    >
                      View all in Bugs caught
                      <ArrowUpRight className="h-3 w-3" />
                    </Link>
                  )}
                </div>
                {findingsLoading ? (
                  <p className="text-[var(--ink-muted)]">Loading recent findings…</p>
                ) : recentFindings.length === 0 ? (
                  <p className="text-[var(--ink-muted)]">No automated findings in this period.</p>
                ) : (
                  <ul className="space-y-3">
                    {recentFindings.map((f) => (
                      <li key={f.id} className="rounded-md border border-[var(--border-hairline)] p-3">
                        <div className="flex items-center justify-between gap-2">
                          <SeverityBadge severity={f.severity} security={f.is_security} />
                          <StatusBadge status={f.status} />
                        </div>
                        <div className="mt-1.5 font-medium text-[var(--ink-primary)]">{f.title}</div>
                        <div className="mt-1 flex items-center justify-between gap-2 text-[11.5px] text-[var(--ink-muted)]">
                          <span className="truncate font-mono">{f.path}</span>
                          <a
                            href={safeGithubUrl(f.url) || githubPrUrl(f.repository, f.pr_number, f.pr_url)}
                            target="_blank"
                            rel="noreferrer"
                            className="inline-flex shrink-0 items-center gap-1 text-[var(--accent-ink)] hover:underline"
                          >
                            {shortRepo(f.repository)} #{f.pr_number}
                            <ExternalLink className="h-3 w-3" />
                          </a>
                        </div>
                      </li>
                    ))}
                  </ul>
                )}
              </section>
            </div>
          </aside>
        </div>
      )}
    </div>
  );
}
