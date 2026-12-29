"use client";

import { ArrowUpRight, Bug, ChevronDown, ChevronRight, ExternalLink, RefreshCw, X } from "lucide-react";
import Link from "next/link";
import { Fragment, useCallback, useEffect, useRef, useState } from "react";

import { useAuth } from "@/components/auth-context";
import { FilterBar } from "@/components/filter-bar";
import { DashboardSkeleton } from "@/components/loading";
import { PrMergeStatusBadge, type PrInboxState } from "@/components/pulls-inbox-view";
import { SeverityBadge, StatusBadge } from "@/components/severity-badge";
import {
  buttonIconSmCls,
  buttonSecondaryCls,
  EmptyState,
  ErrorBanner,
  kpiStripCellCls,
  Pagination,
  SearchInput,
  SegmentedControl,
  Select,
  TableSectionHeader,
  tableHeaderRowCls,
  tableRowHoverCls,
  toolbarCls,
} from "@/components/ui";
import {
  apiFetch,
  apiFetchCached,
  DEFAULT_FILTERS,
  filtersToSearchParams,
  formatInt,
  getCachedApiEntry,
  githubPrUrl,
  isAbortError,
  safeGithubUrl,
  semanticFilterCacheKey,
  setCachedApiData,
  shortRepo,
} from "@/lib/api";
import { formatLocalDateTime, formatLocalDateTimeFull } from "@/lib/time";
import { useAdaptivePoll } from "@/lib/use-live-poll";
import type { FilterState, FindingsResponse } from "@/lib/types";

const DEFAULT_PAGE_SIZE = 25;
const PAGE_SIZE_OPTIONS = [10, 25, 50, 100];
const BUGS_POLL_INTERVAL_MS = 30_000;
const BUGS_IDLE_POLL_INTERVAL_MS = 90_000;

type FindingsSort = "newest" | "oldest" | "severity";

const BUG_TYPE_OPTIONS: Array<{ value: string; label: string }> = [
  { value: "", label: "All bugs" },
  { value: "P0", label: "P0 · Critical" },
  { value: "P1", label: "P1 · High" },
  { value: "P2", label: "P2 · Minor" },
  { value: "security", label: "Security bugs" },
];

const STATUS_OPTIONS: Array<{ value: string; label: string }> = [
  { value: "", label: "All statuses" },
  { value: "open", label: "Open" },
  { value: "addressed", label: "Addressed" },
  { value: "dismissed", label: "Dismissed" },
];

const SORT_OPTIONS: Array<{ value: FindingsSort; label: string }> = [
  { value: "newest", label: "Sort: Newest" },
  { value: "oldest", label: "Sort: Oldest" },
  { value: "severity", label: "Sort: Severity" },
];

function computeFindingsSig(res: FindingsResponse): string {
  const prc = res.pr_state_counts
    ? `${res.pr_state_counts.open}/${res.pr_state_counts.closed}/${res.pr_state_counts.all}`
    : "";
  const counts = `${res.total}:${res.security_count}:${res.severity_counts.P0}/${res.severity_counts.P1}/${res.severity_counts.P2}:${prc}`;
  const items = res.items
    .map(
      (i) =>
        `${i.id}:${i.status}:${i.status_reason ?? ""}:${i.resolved_by_pr_number ?? ""}:${i.resolved_by_commit_sha ?? ""}:${i.pr_merge_status?.code ?? ""}`
    )
    .join(",");
  return `${counts}|${items}`;
}

function formatResolutionSignal(reason: string | null | undefined): string {
  if (!reason) return "";
  const trimmed = reason.trim();
  if (trimmed === "fixed_before_merge" || trimmed.startsWith("fixed_before_merge")) {
    return "Fixed before merge";
  }
  if (trimmed === "fixed_in_followup_pr" || trimmed.startsWith("fixed_in_followup_pr")) {
    return "Fixed in follow-up PR";
  }
  if (trimmed === "cleared_on_rereview") return "Cleared on re-review";
  if (trimmed === "verified_resolved_in_thread") return "Verified in thread";
  if (trimmed === "author_fixed_reply") return "Author confirmed fixed";
  if (trimmed === "author_pushback_reply") return "Author pushback";
  if (trimmed === "diff_hunk_updated_before_merge") return "Diff updated before merge";
  if (trimmed === "thread_resolved") return "Thread resolved";
  if (trimmed === "net_upvoted") return "Upvoted";
  if (trimmed === "net_downvoted") return "Downvoted";
  if (trimmed.startsWith("retracted_by_bisect")) return "Retracted by Bisect";
  return trimmed;
}

export default function BugsCaughtPage() {
  const { auth, agyEnabled } = useAuth();
  const currentLogin = auth?.user?.login?.toLowerCase() || "";

  const initialCacheKey = semanticFilterCacheKey("/api/analytics/findings", DEFAULT_FILTERS, {
    limit: DEFAULT_PAGE_SIZE,
    offset: 0,
  });
  const hasInitialSearchParams =
    typeof window !== "undefined" && window.location.search.length > 1;
  const initialCached = hasInitialSearchParams
    ? null
    : getCachedApiEntry<FindingsResponse>(initialCacheKey);

  const [filters, setFilters] = useState<FilterState>(DEFAULT_FILTERS);
  const [prState, setPrState] = useState<PrInboxState>("all");
  const [severity, setSeverity] = useState<string>("");
  const [securityOnly, setSecurityOnly] = useState(false);
  const [status, setStatus] = useState<string>("");
  const [sort, setSort] = useState<FindingsSort>("newest");
  const [search, setSearch] = useState("");
  const [debouncedSearch, setDebouncedSearch] = useState("");
  const [page, setPage] = useState(1);
  const [pageSize, setPageSize] = useState(DEFAULT_PAGE_SIZE);
  const [urlReady, setUrlReady] = useState(false);

  const [expandedId, setExpandedId] = useState<number | null>(null);
  const [data, setData] = useState<FindingsResponse | null>(() => initialCached?.data ?? null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(() => !initialCached);
  const [liveEnabled, setLiveEnabled] = useState(true);
  const [refreshing, setRefreshing] = useState(false);
  const [lastUpdatedAt, setLastUpdatedAt] = useState<string | null>(null);
  const requestEpochRef = useRef(0);
  const nextReqIdRef = useRef(0);
  const latestAppliedReqIdRef = useRef(0);
  const lastDataSigRef = useRef(initialCached?.data ? computeFindingsSig(initialCached.data) : "");

  // Hydrate URL query parameters on mount (?pr_state=open&page=2&page_size=50&sort=severity...)
  useEffect(() => {
    if (typeof window === "undefined") {
      setUrlReady(true);
      return;
    }
    const sp = new URLSearchParams(window.location.search);
    const rawAuthor = (sp.get("author") || "").trim();
    const rawRepo = (sp.get("repo") || "").trim();
    if (rawAuthor || rawRepo) {
      setFilters((prev) => ({
        ...prev,
        ...(rawAuthor ? { author: rawAuthor, excludeBots: false } : {}),
        ...(rawRepo ? { repo: rawRepo } : {}),
      }));
    }
    const rawPrState = (sp.get("pr_state") || "").trim().toLowerCase();
    if (rawPrState === "open" || rawPrState === "closed" || rawPrState === "all") {
      setPrState(rawPrState);
    }
    const rawSev = (sp.get("severity") || "").trim().toUpperCase();
    if (rawSev === "P0" || rawSev === "P1" || rawSev === "P2") {
      setSeverity(rawSev);
    }
    if (sp.get("security") === "1" || sp.get("security") === "true") {
      setSecurityOnly(true);
    }
    const rawStatus = (sp.get("status") || "").trim().toLowerCase();
    if (rawStatus === "open" || rawStatus === "addressed" || rawStatus === "dismissed") {
      setStatus(rawStatus);
    }
    const rawSort = (sp.get("sort") || "").trim().toLowerCase();
    if (rawSort === "newest" || rawSort === "oldest" || rawSort === "severity") {
      setSort(rawSort);
    }
    const rawQ = sp.get("q");
    if (rawQ) {
      setSearch(rawQ);
      setDebouncedSearch(rawQ.trim());
    }
    const rawPage = Number(sp.get("page"));
    if (Number.isInteger(rawPage) && rawPage >= 1) setPage(rawPage);
    const rawPageSize = Number(sp.get("page_size"));
    if (PAGE_SIZE_OPTIONS.includes(rawPageSize)) setPageSize(rawPageSize);
    setUrlReady(true);
  }, []);

  // Debounce interactive search edits after mount hydration (preserving deep-linked ?q=&page=)
  useEffect(() => {
    if (!urlReady) return;
    const trimmed = search.trim();
    if (trimmed === debouncedSearch) return;
    const id = window.setTimeout(() => setDebouncedSearch(trimmed), 250);
    return () => window.clearTimeout(id);
  }, [urlReady, search, debouncedSearch]);

  // Reset to page 1 when filters/sort/pageSize change (after URL hydration)
  const prevFilterSigRef = useRef<string | null>(null);
  const filterSig = `${filters.preset}|${filters.repo}|${filters.team}|${filters.author}|${filters.source}|${filters.excludeBots}|${prState}|${severity}|${securityOnly}|${status}|${sort}|${debouncedSearch}|${pageSize}`;
  const isFilterPageResetPending =
    urlReady &&
    prevFilterSigRef.current !== null &&
    prevFilterSigRef.current !== filterSig &&
    page !== 1;
  useEffect(() => {
    if (!urlReady) return;
    if (prevFilterSigRef.current !== null && prevFilterSigRef.current !== filterSig) {
      setPage(1);
    }
    prevFilterSigRef.current = filterSig;
  }, [urlReady, filterSig]);

  // Keep URL query parameters cleanly synced
  useEffect(() => {
    if (!urlReady || typeof window === "undefined") return;
    const url = new URL(window.location.href);
    if (!filters.author) url.searchParams.delete("author");
    else url.searchParams.set("author", filters.author);
    if (!filters.repo) url.searchParams.delete("repo");
    else url.searchParams.set("repo", filters.repo);
    if (prState === "all") url.searchParams.delete("pr_state");
    else url.searchParams.set("pr_state", prState);
    if (!severity) url.searchParams.delete("severity");
    else url.searchParams.set("severity", severity);
    if (!securityOnly) url.searchParams.delete("security");
    else url.searchParams.set("security", "1");
    if (!status) url.searchParams.delete("status");
    else url.searchParams.set("status", status);
    if (sort === "newest") url.searchParams.delete("sort");
    else url.searchParams.set("sort", sort);
    if (!debouncedSearch) url.searchParams.delete("q");
    else url.searchParams.set("q", debouncedSearch);
    if (page <= 1) url.searchParams.delete("page");
    else url.searchParams.set("page", String(page));
    if (pageSize === DEFAULT_PAGE_SIZE) url.searchParams.delete("page_size");
    else url.searchParams.set("page_size", String(pageSize));
    window.history.replaceState(null, "", url.pathname + url.search);
  }, [
    urlReady,
    filters.author,
    filters.repo,
    prState,
    severity,
    securityOnly,
    status,
    sort,
    debouncedSearch,
    page,
    pageSize,
  ]);

  const offset = (page - 1) * pageSize;

  const fetchFindings = useCallback(
    async (mode: "initial" | "poll" | "manual", signal?: AbortSignal) => {
      if (!urlReady || isFilterPageResetPending) return;
      const epoch = mode === "initial" ? ++requestEpochRef.current : requestEpochRef.current;
      const reqId = ++nextReqIdRef.current;
      const extraParams = {
        severity: severity || undefined,
        security: securityOnly ? "true" : undefined,
        status: status || undefined,
        pr_state: prState !== "all" ? prState : undefined,
        sort: sort !== "newest" ? sort : undefined,
        search: debouncedSearch || undefined,
        limit: pageSize,
        offset,
      };
      const cacheKey = semanticFilterCacheKey("/api/analytics/findings", filters, extraParams);
      if (mode === "initial") {
        setError(null);
        const cached = getCachedApiEntry<FindingsResponse>(cacheKey);
        if (cached) {
          lastDataSigRef.current = computeFindingsSig(cached.data);
          setData(cached.data);
          setLoading(false);
          if (cached.fresh) {
            return;
          }
        } else {
          setLoading(true);
        }
        setRefreshing(false);
      }
      if (mode === "manual") {
        setError(null);
        setRefreshing(true);
      }
      const qs = filtersToSearchParams(filters, extraParams).toString();
      try {
        const res =
          mode === "initial"
            ? await apiFetchCached<FindingsResponse>(
                cacheKey,
                `/api/analytics/findings?${qs}`
              )
            : await apiFetch<FindingsResponse>(`/api/analytics/findings?${qs}`, {
                signal,
                timeoutMs: mode === "poll" ? 12_000 : 20_000,
              });
        if (
          signal?.aborted ||
          epoch !== requestEpochRef.current ||
          reqId < latestAppliedReqIdRef.current
        ) {
          return;
        }
        latestAppliedReqIdRef.current = reqId;
        setCachedApiData(cacheKey, res);
        setError(null);
        const nextSig = computeFindingsSig(res);
        if (nextSig !== lastDataSigRef.current || mode !== "poll") {
          lastDataSigRef.current = nextSig;
          setData(res);
        }
        if (res.total > 0) {
          const maxPage = Math.max(1, Math.ceil(res.total / pageSize));
          if (page > maxPage) {
            setPage(maxPage);
          }
        }
        setLastUpdatedAt(new Date().toISOString());
        setLoading(false);
      } catch (err) {
        if (isAbortError(err) || signal?.aborted || epoch !== requestEpochRef.current) return;
        if (mode !== "poll") {
          setError(err instanceof Error ? err.message : "Failed to load findings.");
        }
        setLoading(false);
      } finally {
        if (!signal?.aborted && mode === "manual") setRefreshing(false);
      }
    },
    [urlReady, isFilterPageResetPending, filters, prState, severity, securityOnly, status, sort, debouncedSearch, page, pageSize, offset]
  );

  useEffect(() => {
    if (!urlReady) return;
    const ctrl = new AbortController();
    void fetchFindings("initial", ctrl.signal);
    return () => ctrl.abort();
  }, [urlReady, fetchFindings]);

  const { isIdlePaused, wake } = useAdaptivePoll({
    enabled: liveEnabled && urlReady,
    intervalMs: BUGS_POLL_INTERVAL_MS,
    idleIntervalMs: BUGS_IDLE_POLL_INTERVAL_MS,
    minFocusGapMs: 8_000,
    onPoll: (signal) => fetchFindings("poll", signal),
  });

  const bugTypeValue = securityOnly ? "security" : severity;
  const handleBugTypeChange = (next: string) => {
    if (next === "security") {
      setSeverity("");
      setSecurityOnly(true);
    } else {
      setSecurityOnly(false);
      setSeverity(next);
    }
  };

  const hasSubFilters = Boolean(
    search.trim() || severity || securityOnly || status || prState !== "all" || sort !== "newest"
  );

  const clearSubFilters = () => {
    setSearch("");
    setDebouncedSearch("");
    setSeverity("");
    setSecurityOnly(false);
    setStatus("");
    setPrState("all");
    setSort("newest");
    setPage(1);
  };

  const cards = [
    {
      key: "all",
      label: "All findings",
      value: data?.total ?? 0,
      active: !severity && !securityOnly,
      onClick: () => {
        setSeverity("");
        setSecurityOnly(false);
      },
    },
    {
      key: "sec",
      label: "Security",
      value: data?.security_count ?? 0,
      active: securityOnly,
      onClick: () => {
        setSeverity("");
        setSecurityOnly(!securityOnly);
      },
    },
    {
      key: "P0",
      label: "P0 critical",
      value: data?.severity_counts.P0 ?? 0,
      active: severity === "P0",
      onClick: () => {
        setSecurityOnly(false);
        setSeverity(severity === "P0" ? "" : "P0");
      },
    },
    {
      key: "P1",
      label: "P1 high",
      value: data?.severity_counts.P1 ?? 0,
      active: severity === "P1",
      onClick: () => {
        setSecurityOnly(false);
        setSeverity(severity === "P1" ? "" : "P1");
      },
    },
    {
      key: "P2",
      label: "P2 minor",
      value: data?.severity_counts.P2 ?? 0,
      active: severity === "P2",
      onClick: () => {
        setSecurityOnly(false);
        setSeverity(severity === "P2" ? "" : "P2");
      },
    },
  ];

  const quickChips: Array<{
    key: string;
    label: string;
    active: boolean;
    hidden?: boolean;
    onClick: () => void;
  }> = [
    {
      key: "open-on-open",
      label: "open bugs on open PRs",
      active: prState === "open" && status === "open",
      onClick: () => {
        if (prState === "open" && status === "open") {
          setPrState("all");
          setStatus("");
        } else {
          setPrState("open");
          setStatus("open");
        }
      },
    },
    {
      key: "my-prs",
      label: "author is you",
      active: Boolean(currentLogin && filters.author.toLowerCase() === currentLogin),
      hidden: !currentLogin,
      onClick: () =>
        setFilters((prev) => ({
          ...prev,
          author: prev.author.toLowerCase() === currentLogin ? "" : currentLogin,
        })),
    },
    {
      key: "security",
      label: "security bugs",
      active: securityOnly,
      onClick: () => {
        setSeverity("");
        setSecurityOnly((v) => !v);
      },
    },
    {
      key: "critical",
      label: "P0 critical",
      active: severity === "P0",
      onClick: () => {
        setSecurityOnly(false);
        setSeverity((prev) => (prev === "P0" ? "" : "P0"));
      },
    },
    {
      key: "unaddressed",
      label: "unaddressed",
      active: status === "open" && prState !== "open",
      onClick: () => setStatus((prev) => (prev === "open" ? "" : "open")),
    },
  ];

  return (
    <div>
      <FilterBar
        title="Bugs caught"
        subtitle="Every automated finding flagged across pull requests"
        titleBadge={
          <div className="inline-flex items-center gap-1.5">
            <button
              type="button"
              onClick={() => {
                if (isIdlePaused) {
                  wake();
                } else {
                  setLiveEnabled((prev) => !prev);
                }
              }}
              title={
                !liveEnabled
                  ? "Auto-refresh paused — click to resume"
                  : isIdlePaused
                    ? "Paused after inactivity — click or interact to resume"
                    : `Auto-refreshing every 30s${lastUpdatedAt ? ` · last updated ${formatLocalDateTimeFull(lastUpdatedAt)}` : ""} (click to pause)`
              }
              className="inline-flex cursor-pointer items-center gap-1.5 rounded-full border border-[var(--border-hairline)] bg-[var(--bg-canvas)] px-2 py-0.5 text-[11px] font-medium text-[var(--ink-secondary)] hover:border-[var(--border-hover)]"
            >
              <span
                className={`h-1.5 w-1.5 rounded-full ${
                  liveEnabled && !isIdlePaused ? "bg-emerald-500" : "bg-[var(--border-hover)]"
                }`}
              />
              {!liveEnabled ? "Paused" : isIdlePaused ? "Idle · paused" : "Live"}
            </button>
            <button
              type="button"
              onClick={() => {
                wake();
                void fetchFindings("manual");
              }}
              disabled={refreshing}
              aria-label="Refresh findings"
              title="Refresh now"
              className={buttonIconSmCls}
            >
              <RefreshCw className={`h-3.5 w-3.5 ${refreshing ? "animate-spin" : ""}`} />
            </button>
          </div>
        }
        filters={filters}
        onChange={setFilters}
        exportDataset="findings"
        exportExtra={{
          ...(prState !== "all" ? { pr_state: prState } : {}),
          ...(severity ? { severity } : {}),
          ...(securityOnly ? { security: "true" } : {}),
          ...(status ? { status } : {}),
          ...(debouncedSearch ? { search: debouncedSearch } : {}),
        }}
      />

      {error && data && (
        <ErrorBanner
          title="Could not refresh findings"
          message={error}
          onRetry={() => {
            wake();
            void fetchFindings("manual");
          }}
          onDismiss={() => setError(null)}
        />
      )}

      <div className="grid grid-cols-2 border-b border-[var(--border-hairline)] bg-[var(--bg-surface)] sm:grid-cols-5">
        {cards.map((c, i) => (
          <button
            key={c.key}
            type="button"
            aria-pressed={c.active}
            onClick={c.onClick}
            className={`cursor-pointer ${kpiStripCellCls} text-left transition-colors ${
              i > 0 ? "border-l border-[var(--border-hairline)]" : ""
            } ${
              c.active
                ? "bg-[var(--accent-soft)]/55 shadow-[inset_0_-2px_0_0_var(--accent)]"
                : "hover:bg-[var(--bg-hover)]"
            }`}
          >
            <div className="text-[12.5px] text-[var(--ink-secondary)]">{c.label}</div>
            <div className="tabular mt-1 text-[24px] font-semibold tracking-[-0.025em]">
              {loading && !data ? "…" : formatInt(c.value)}
            </div>
          </button>
        ))}
      </div>

      <TableSectionHeader
        title="Review findings"
        count={data?.total}
        description="Click any finding row to inspect the full comment, verification notes, and resolution signal."
        actions={
          <SegmentedControl<PrInboxState>
            ariaLabel="Global PR state filter"
            value={prState}
            onChange={setPrState}
            options={[
              {
                value: "all",
                label: "All",
                count: data?.pr_state_counts?.all,
              },
              {
                value: "open",
                label: "Open PRs",
                count: data?.pr_state_counts?.open,
              },
              {
                value: "closed",
                label: "Closed PRs",
                count: data?.pr_state_counts?.closed,
              },
            ]}
          />
        }
      />

      {/* Bugs search, dropdown filters, and suggested quick-filter chips */}
      <div className={`${toolbarCls} flex-col items-stretch gap-2.5`}>
        <div className="flex min-w-0 flex-wrap items-center gap-2">
          <SearchInput
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Search bugs by text, file path, PR title, or author…"
            aria-label="Search bugs caught"
            wrapperClassName="min-w-[240px] flex-1 max-w-[400px]"
          />
          <Select
            aria-label="Filter by bug type"
            value={bugTypeValue}
            options={BUG_TYPE_OPTIONS}
            wrapperClassName="w-[144px]"
            onChange={(e) => handleBugTypeChange(e.target.value)}
          />
          <Select
            aria-label="Filter by finding status"
            value={status}
            options={STATUS_OPTIONS}
            wrapperClassName="w-[138px]"
            onChange={(e) => setStatus(e.target.value)}
          />
          <Select
            aria-label="Sort findings"
            value={sort}
            options={SORT_OPTIONS}
            wrapperClassName="w-[148px]"
            onChange={(e) => setSort(e.target.value as FindingsSort)}
          />
        </div>

        <div className="flex flex-wrap items-center gap-1.5 text-[11.5px]">
          <span className="mr-1 font-medium text-[var(--ink-muted)]">Suggested:</span>
          {quickChips
            .filter((c) => !c.hidden)
            .map((chip) => (
              <button
                key={chip.key}
                type="button"
                onClick={chip.onClick}
                className={`inline-flex cursor-pointer items-center gap-1 rounded-md border px-2 py-0.5 text-[11.5px] font-medium transition-colors ${
                  chip.active
                    ? "border-[var(--accent)] bg-[var(--accent-soft)] text-[var(--accent-ink)]"
                    : "border-[var(--border-hairline)] bg-[var(--bg-surface)] text-[var(--ink-secondary)] hover:border-[var(--border-hover)] hover:text-[var(--ink-primary)]"
                }`}
              >
                {chip.label}
              </button>
            ))}
          {hasSubFilters && (
            <button
              type="button"
              onClick={clearSubFilters}
              className="ml-1 inline-flex cursor-pointer items-center gap-1 rounded-md px-2 py-0.5 text-[11.5px] font-medium text-[var(--ink-muted)] hover:bg-[var(--bg-hover)] hover:text-[var(--ink-primary)]"
            >
              <X className="h-3 w-3" />
              Clear filters
            </button>
          )}
        </div>
      </div>

      {loading && !data ? (
        <DashboardSkeleton variant="table" label="Loading findings" />
      ) : error && !data ? (
        <div className="p-6">
          <ErrorBanner
            variant="card"
            title="Could not load findings"
            message={error}
            onRetry={() => {
              wake();
              void fetchFindings("manual");
            }}
          />
        </div>
      ) : !data || data.items.length === 0 ? (
        <div className="bg-[var(--bg-surface)]">
          <EmptyState
            icon={<Bug className="h-4 w-4" />}
            title="No findings match the active filters"
            description={
              hasSubFilters
                ? "Try clearing your search or status filters, or widen the date range above."
                : "No automated review findings were recorded for the selected time window and scope."
            }
            action={
              hasSubFilters ? (
                <button type="button" onClick={clearSubFilters} className={buttonSecondaryCls}>
                  Clear filters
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
              <th className="w-10 py-2.5 pl-6 pr-2" />
              <th className="px-3 py-2.5">Finding</th>
              <th className="px-3 py-2.5">Severity</th>
              <th className="px-3 py-2.5">Pull request</th>
              <th className="px-3 py-2.5">Author</th>
              {agyEnabled && <th className="px-3 py-2.5">Reviewer</th>}
              <th className="px-3 py-2.5">Status</th>
              <th className="py-2.5 pl-3 pr-6 text-right">Date</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-[var(--border-hairline)]">
            {data.items.map((item) => {
              const open = expandedId === item.id;
              return (
                <Fragment key={item.id}>
                  <tr
                    onClick={() => setExpandedId(open ? null : item.id)}
                    className={`cursor-pointer ${tableRowHoverCls}`}
                  >
                    <td className="py-3 pl-6 pr-2 text-[var(--ink-muted)]">
                      {open ? <ChevronDown className="h-4 w-4" /> : <ChevronRight className="h-4 w-4" />}
                    </td>
                    <td className="max-w-[420px] px-3 py-3">
                      <div
                        title={item.title}
                        className="truncate font-medium text-[var(--ink-primary)]"
                      >
                        {item.title}
                      </div>
                      {item.path && (
                        <div
                          title={`${item.path}${item.start_line ? `:${item.start_line}` : ""}`}
                          className="mt-0.5 truncate font-mono text-[11.5px] text-[var(--ink-muted)]"
                        >
                          {item.path}
                          {item.start_line ? `:${item.start_line}` : ""}
                        </div>
                      )}
                    </td>
                    <td className="whitespace-nowrap px-3 py-3">
                      <SeverityBadge severity={item.severity} security={item.is_security} />
                    </td>
                    <td className="whitespace-nowrap px-3 py-3 text-[var(--ink-secondary)]">
                      <div>
                        <a
                          href={safeGithubUrl(item.url) || githubPrUrl(item.repository, item.pr_number, item.pr_url)}
                          target="_blank"
                          rel="noreferrer"
                          onClick={(e) => e.stopPropagation()}
                          className="inline-flex items-center gap-1 font-medium text-[var(--accent-ink)] hover:underline"
                        >
                          {shortRepo(item.repository)} #{item.pr_number}
                          <ExternalLink className="h-3 w-3" />
                        </a>
                      </div>
                      {item.pr_merge_status && (
                        <div className="mt-0.5">
                          <PrMergeStatusBadge status={item.pr_merge_status} compact />
                        </div>
                      )}
                    </td>
                    <td className="whitespace-nowrap px-3 py-3 text-[var(--ink-secondary)]">
                      {item.pr_author}
                    </td>
                    {agyEnabled && (
                      <td className="whitespace-nowrap px-3 py-3 text-[var(--ink-muted)]">
                        {item.source === "greptile" ? "Greptile" : "bisect"}
                      </td>
                    )}
                    <td className="whitespace-nowrap px-3 py-3">
                      <div className="flex flex-col items-start gap-0.5">
                        <StatusBadge status={item.status} />
                        {item.status === "addressed" &&
                          item.status_reason &&
                          (item.status_reason.startsWith("fixed_before_merge") ||
                            item.status_reason.startsWith("fixed_in_followup_pr")) && (
                            <span className="inline-flex items-center gap-1 text-[11px] text-[var(--ink-muted)]">
                              <span>
                                {item.status_reason.startsWith("fixed_before_merge")
                                  ? "Before merge"
                                  : "Follow-up"}
                              </span>
                              {item.status_reason.startsWith("fixed_in_followup_pr") &&
                              item.resolved_by_pr_number ? (
                                <a
                                  href={
                                    safeGithubUrl(item.resolved_by_pr_url) ||
                                    githubPrUrl(item.repository, item.resolved_by_pr_number)
                                  }
                                  target="_blank"
                                  rel="noreferrer"
                                  onClick={(e) => e.stopPropagation()}
                                  className="font-mono text-[var(--accent-ink)] hover:underline"
                                >
                                  #{item.resolved_by_pr_number}
                                </a>
                              ) : item.resolved_by_commit_sha ? (
                                safeGithubUrl(item.resolved_by_commit_url) ? (
                                  <a
                                    href={safeGithubUrl(item.resolved_by_commit_url)}
                                    target="_blank"
                                    rel="noreferrer"
                                    onClick={(e) => e.stopPropagation()}
                                    className="font-mono text-[var(--accent-ink)] hover:underline"
                                  >
                                    {item.resolved_by_commit_sha.slice(0, 7)}
                                  </a>
                                ) : (
                                  <span className="font-mono">
                                    {item.resolved_by_commit_sha.slice(0, 7)}
                                  </span>
                                )
                              ) : null}
                            </span>
                          )}
                      </div>
                    </td>
                    <td
                      className="tabular whitespace-nowrap py-3 pl-3 pr-6 text-right text-[var(--ink-muted)]"
                      title={formatLocalDateTimeFull(item.created_at)}
                    >
                      {formatLocalDateTime(item.created_at)}
                    </td>
                  </tr>
                  {open && (
                    <tr className="bg-[var(--bg-canvas)]">
                      <td colSpan={agyEnabled ? 8 : 7} className="py-4 pl-12 pr-6">
                        <p className="max-w-3xl whitespace-pre-wrap text-[13px] leading-relaxed text-[#1d2939]">
                          {item.body}
                        </p>
                        {item.verification_note && (
                          <p className="mt-3 max-w-3xl border-l-2 border-[var(--accent)] pl-3 text-[12.5px] text-[var(--ink-secondary)]">
                            <span className="font-medium text-[var(--ink-primary)]">Verified: </span>
                            {item.verification_note}
                          </p>
                        )}
                        {item.resolution_note && (
                          <p className="mt-3 max-w-3xl border-l-2 border-[var(--positive)] pl-3 text-[12.5px] text-[var(--ink-secondary)]">
                            <span className="font-medium text-[var(--ink-primary)]">Resolved: </span>
                            {item.resolution_note}
                          </p>
                        )}
                        <div className="mt-2.5 flex flex-wrap items-center gap-4 text-[12px] text-[var(--ink-muted)]">
                          {item.kb_doc_path && <span>Knowledge doc: {item.kb_doc_path}</span>}
                          {item.status_reason && (
                            <span title={item.status_reason}>
                              Resolution signal: {formatResolutionSignal(item.status_reason)}
                            </span>
                          )}
                          {item.resolved_by_pr_number &&
                            item.status_reason?.startsWith("fixed_in_followup_pr") && (
                              <a
                                href={
                                  safeGithubUrl(item.resolved_by_pr_url) ||
                                  githubPrUrl(item.repository, item.resolved_by_pr_number)
                                }
                                target="_blank"
                                rel="noreferrer"
                                className="inline-flex items-center gap-1 text-[var(--accent-ink)] hover:underline"
                              >
                                Fixed in PR #{item.resolved_by_pr_number}
                                <ExternalLink className="h-3 w-3" />
                              </a>
                            )}
                          {item.resolved_by_commit_sha && (
                            safeGithubUrl(item.resolved_by_commit_url) ? (
                              <a
                                href={safeGithubUrl(item.resolved_by_commit_url)}
                                target="_blank"
                                rel="noreferrer"
                                className="inline-flex items-center gap-1 font-mono text-[var(--accent-ink)] hover:underline"
                              >
                                Commit {item.resolved_by_commit_sha.slice(0, 7)}
                                <ExternalLink className="h-3 w-3" />
                              </a>
                            ) : (
                              <span className="font-mono">
                                Commit {item.resolved_by_commit_sha.slice(0, 7)}
                              </span>
                            )
                          )}
                          {item.pr_title && (
                            <a
                              href={githubPrUrl(item.repository, item.pr_number, item.pr_url)}
                              target="_blank"
                              rel="noreferrer"
                              className="inline-flex items-center gap-1 text-[var(--accent-ink)] hover:underline"
                            >
                              PR: {item.pr_title}
                              <ExternalLink className="h-3 w-3" />
                            </a>
                          )}
                          {item.run_id && (
                            <Link
                              href={`/pulls?run=${item.run_id}`}
                              className="inline-flex items-center gap-1 font-medium text-[var(--accent-ink)] hover:underline"
                            >
                              Open in PR Cockpit
                              <ArrowUpRight className="h-3.5 w-3.5" />
                            </Link>
                          )}
                        </div>
                      </td>
                    </tr>
                  )}
                </Fragment>
              );
            })}
          </tbody>
        </table>
      </div>
      )}

      {data && data.total > 0 && (
        <Pagination
          page={page}
          pageSize={pageSize}
          total={data.total}
          pageSizeOptions={PAGE_SIZE_OPTIONS}
          disabled={loading}
          onPageChange={setPage}
          onPageSizeChange={(nextSize) => {
            setPageSize(nextSize);
            setPage(1);
          }}
        />
      )}
    </div>
  );
}
