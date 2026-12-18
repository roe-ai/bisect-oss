"use client";

import {
  AlertCircle,
  AlertTriangle,
  CheckCircle2,
  CircleDashed,
  Clock,
  ExternalLink,
  FastForward,
  GitMerge,
  GitPullRequest,
  GitPullRequestClosed,
  Loader2,
  RefreshCw,
  X,
  XCircle,
} from "lucide-react";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";

import { useAuth } from "@/components/auth-context";
import { DashboardSkeleton } from "@/components/loading";
import { ConfidencePill } from "@/components/severity-badge";
import {
  buttonIconSmCls,
  buttonSecondarySmCls,
  EmptyState,
  ErrorBanner,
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
  getCachedApiEntry,
  githubPrUrl,
  githubUserUrl,
  isAbortError,
  setCachedApiData,
  shortRepo,
} from "@/lib/api";
import { formatLocalDateTimeFull, formatRelativeTime } from "@/lib/time";
import type {
  ActiveReviewJob,
  PrMergeStatusInfo,
  PullInboxItem,
  PullsInboxResponse,
  ReviewerBackend,
  SourceFilter,
} from "@/lib/types";

export type PrInboxState = "open" | "closed" | "all";
type InboxSortOption = "activity" | "created" | "confidence" | "impact";

export function PrMergeStatusBadge({
  status,
  compact = false,
}: {
  status: PrMergeStatusInfo | null | undefined;
  compact?: boolean;
}) {
  if (!status) return null;
  const code = status.code;

  let icon = <GitPullRequest className="h-3.5 w-3.5 shrink-0" />;
  let textCls = "text-[var(--ink-secondary)]";
  let iconCls = "text-[var(--ink-muted)]";

  if (code === "ready_to_merge") {
    icon = <CheckCircle2 className="h-3.5 w-3.5 shrink-0" />;
    textCls = "font-medium text-[var(--positive)]";
    iconCls = "text-[var(--positive)]";
  } else if (code === "checks_blocking" || code === "conflicts" || code === "error") {
    icon = <XCircle className="h-3.5 w-3.5 shrink-0" />;
    textCls = "font-medium text-[var(--p0)]";
    iconCls = "text-[var(--p0)]";
  } else if (code === "review_outdated") {
    icon = <AlertTriangle className="h-3.5 w-3.5 shrink-0" />;
    textCls = "font-medium text-[var(--p1)]";
    iconCls = "text-[var(--p1)]";
  } else if (code === "checks_pending" || code === "reviewing") {
    icon = <Loader2 className="h-3.5 w-3.5 shrink-0 animate-spin" />;
    textCls = code === "reviewing" ? "font-medium text-[var(--accent-ink)]" : "font-medium text-[var(--p1)]";
    iconCls = code === "reviewing" ? "text-[var(--accent)]" : "text-[var(--p1)]";
  } else if (code === "changes_requested" || code === "blocked" || code === "behind") {
    icon = <AlertCircle className="h-3.5 w-3.5 shrink-0" />;
    textCls = "font-medium text-[var(--p1)]";
    iconCls = "text-[var(--p1)]";
  } else if (code === "draft") {
    icon = <CircleDashed className="h-3.5 w-3.5 shrink-0" />;
    textCls = "text-[var(--ink-muted)]";
    iconCls = "text-[var(--ink-muted)]";
  } else if (code === "not_reviewed") {
    icon = <FastForward className="h-3.5 w-3.5 shrink-0" />;
    textCls = "text-[var(--ink-muted)]";
    iconCls = "text-[var(--ink-muted)]";
  } else if (code === "merged") {
    icon = <GitMerge className="h-3.5 w-3.5 shrink-0" />;
    textCls = "font-medium text-[#6941c6]";
    iconCls = "text-[#7f56d9]";
  } else if (code === "closed") {
    icon = <GitPullRequestClosed className="h-3.5 w-3.5 shrink-0" />;
    textCls = "text-[var(--ink-muted)]";
    iconCls = "text-[var(--ink-muted)]";
  } else if (code === "checking") {
    icon = <Clock className="h-3.5 w-3.5 shrink-0" />;
    textCls = "text-[var(--ink-muted)]";
    iconCls = "text-[var(--ink-muted)]";
  }

  return (
    <span
      className={`inline-flex items-center gap-1.5 whitespace-nowrap ${
        compact ? "text-[11.5px]" : "text-[12.5px]"
      } ${textCls}`}
    >
      <span className={iconCls}>{icon}</span>
      <span>{status.label}</span>
    </span>
  );
}

export function ImpactSignalBadge({ impact }: { impact: string | null | undefined }) {
  const norm = (impact || "").toLowerCase();
  if (!norm || !["low", "medium", "high", "critical"].includes(norm)) return null;
  const bars = norm === "low" ? 1 : norm === "medium" ? 2 : norm === "high" ? 3 : 4;
  const activeColor =
    norm === "critical"
      ? "bg-[var(--p0)]"
      : norm === "high"
        ? "bg-[var(--p1)]"
        : norm === "medium"
          ? "bg-[var(--ink-secondary)]"
          : "bg-[var(--ink-muted)]";
  const label = norm.charAt(0).toUpperCase() + norm.slice(1);
  return (
    <span
      title={`Estimated PR impact: ${label}`}
      className="inline-flex items-center gap-1 text-[11.5px] font-medium text-[var(--ink-secondary)]"
    >
      <span className="inline-flex items-end gap-[1.5px]" aria-hidden="true">
        {[5, 8, 11, 14].map((h, i) => (
          <span
            key={h}
            style={{ height: `${h}px` }}
            className={`w-[2.5px] rounded-[1px] ${
              i < bars ? activeColor : "bg-[var(--border-strong)]"
            }`}
          />
        ))}
      </span>
      <span>{label}</span>
    </span>
  );
}

const MERGE_STATUS_OPTIONS: Array<{ value: string; label: string }> = [
  { value: "", label: "All merge statuses" },
  { value: "ready_to_merge", label: "Ready to merge" },
  { value: "checks_blocking", label: "Checks blocking" },
  { value: "checks_pending", label: "Checks running" },
  { value: "review_outdated", label: "Review outdated" },
  { value: "conflicts", label: "Merge conflicts" },
  { value: "changes_requested", label: "Changes requested" },
  { value: "blocked", label: "Blocked / review required" },
  { value: "draft", label: "Draft" },
  { value: "not_reviewed", label: "Not reviewed" },
  { value: "reviewing", label: "Reviewing" },
  { value: "findings", label: "Has findings" },
  { value: "clean", label: "Clean review" },
];

const IMPACT_OPTIONS: Array<{ value: string; label: string }> = [
  { value: "", label: "All impact" },
  { value: "low", label: "Low" },
  { value: "medium", label: "Medium" },
  { value: "high", label: "High" },
  { value: "critical", label: "Critical" },
  { value: "high,critical", label: "High or Critical" },
];

const CONFIDENCE_OPTIONS: Array<{ value: string; label: string }> = [
  { value: "", label: "Any confidence" },
  { value: "eq:5", label: "Confidence = 5/5" },
  { value: "gte:4", label: "Confidence ≥ 4/5" },
  { value: "lte:3", label: "Confidence ≤ 3/5" },
  { value: "lte:2", label: "Confidence ≤ 2/5" },
];

const SORT_OPTIONS: Array<{ value: InboxSortOption; label: string }> = [
  { value: "activity", label: "Sort: Recent activity" },
  { value: "created", label: "Sort: Newest opened" },
  { value: "impact", label: "Sort: Highest impact" },
  { value: "confidence", label: "Sort: Confidence" },
];

export interface PullsInboxViewProps {
  prState: PrInboxState;
  onPrStateChange: (next: PrInboxState) => void;
  source: SourceFilter;
  onOpenRun: (runId: number) => void;
  onRetriggerPr: (repository: string, prNumber: number) => Promise<void>;
  retriggeringPrKey: string | null;
  activeJobsByPr: Map<string, ActiveReviewJob>;
  refreshToken: number;
  onSyncMeta?: (meta: {
    stateCounts: { open: number; closed: number; all: number };
    activeJobs?: ActiveReviewJob[];
    activeCounts?: { running: number; queued: number };
    effectiveBackend?: ReviewerBackend;
    lastUpdatedAt: string;
  }) => void;
}

export function PullsInboxView({
  prState,
  onPrStateChange,
  source,
  onOpenRun,
  onRetriggerPr,
  retriggeringPrKey,
  activeJobsByPr,
  refreshToken,
  onSyncMeta,
}: PullsInboxViewProps) {
  const { auth, agyEnabled } = useAuth();
  const currentLogin = auth?.user?.login?.toLowerCase() || "";

  const [queryText, setQueryText] = useState("");
  const [debouncedQ, setDebouncedQ] = useState("");
  const [repoFilter, setRepoFilter] = useState("");
  const [authorFilter, setAuthorFilter] = useState("");
  const [reviewRequestedOnly, setReviewRequestedOnly] = useState(false);
  const [mergeStatusFilter, setMergeStatusFilter] = useState("");
  const [impactFilter, setImpactFilter] = useState("");
  const [confidenceFilter, setConfidenceFilter] = useState("");
  const [sort, setSort] = useState<InboxSortOption>("activity");
  const [page, setPage] = useState(1);
  const [pageSize, setPageSize] = useState(20);
  const [urlReady, setUrlReady] = useState(false);

  const [data, setData] = useState<PullsInboxResponse | null>(
    () =>
      getCachedApiEntry<PullsInboxResponse>(
        "/api/pulls/inbox|state=open|source=all|sort=activity|page=1|page_size=20"
      )?.data ?? null
  );
  const [loading, setLoading] = useState(
    () =>
      !getCachedApiEntry<PullsInboxResponse>(
        "/api/pulls/inbox|state=open|source=all|sort=activity|page=1|page_size=20"
      )
  );
  const [error, setError] = useState<string | null>(null);
  const ctrlRef = useRef<AbortController | null>(null);
  const reqIdRef = useRef(0);
  const lastRefreshTokenRef = useRef(refreshToken);

  // Hydrate pagination & filter params from URL on mount (supports /pulls?page=3&state=open etc.)
  useEffect(() => {
    if (typeof window === "undefined") {
      setUrlReady(true);
      return;
    }
    const sp = new URLSearchParams(window.location.search);
    const p = Number(sp.get("page"));
    if (Number.isInteger(p) && p >= 1) setPage(p);
    const ps = Number(sp.get("page_size"));
    if ([10, 20, 50, 100].includes(ps)) setPageSize(ps);
    const qParam = sp.get("q");
    if (qParam) {
      setQueryText(qParam);
      setDebouncedQ(qParam.trim());
    }
    const rParam = sp.get("repo");
    if (rParam) setRepoFilter(rParam);
    const aParam = sp.get("author");
    if (aParam) setAuthorFilter(aParam);
    const msParam = sp.get("status");
    if (msParam) setMergeStatusFilter(msParam);
    const impParam = sp.get("impact");
    if (impParam) setImpactFilter(impParam);
    const confParam = sp.get("confidence");
    if (confParam && ["eq:5", "gte:4", "lte:3", "lte:2"].includes(confParam)) {
      setConfidenceFilter(confParam);
    }
    const sortParam = (sp.get("sort") || "").trim().toLowerCase();
    if (sortParam === "activity" || sortParam === "created" || sortParam === "confidence" || sortParam === "impact") {
      setSort(sortParam);
    }
    const reqParam = sp.get("review_requested");
    if (reqParam === "1" || reqParam === "true") setReviewRequestedOnly(true);
    setUrlReady(true);
  }, []);

  // Debounce user-typed search edits after URL hydration completes (never delaying deep-linked ?q=)
  useEffect(() => {
    if (!urlReady) return;
    const trimmed = queryText.trim();
    if (trimmed === debouncedQ) return;
    const id = window.setTimeout(() => setDebouncedQ(trimmed), 250);
    return () => window.clearTimeout(id);
  }, [urlReady, queryText, debouncedQ]);

  // Reset to page 1 whenever filters change (after URL hydration)
  const prevFilterSigRef = useRef<string | null>(null);
  const filterSig = `${prState}|${source}|${debouncedQ}|${repoFilter}|${authorFilter}|${reviewRequestedOnly}|${mergeStatusFilter}|${impactFilter}|${confidenceFilter}|${sort}|${pageSize}`;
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

  // Keep URL query params cleanly in sync (?state=, ?page=, ?page_size=, ?q=, etc.)
  useEffect(() => {
    if (!urlReady || typeof window === "undefined") return;
    const url = new URL(window.location.href);
    if (prState === "open") url.searchParams.delete("state");
    else url.searchParams.set("state", prState);
    if (page <= 1) url.searchParams.delete("page");
    else url.searchParams.set("page", String(page));
    if (pageSize === 20) url.searchParams.delete("page_size");
    else url.searchParams.set("page_size", String(pageSize));
    if (debouncedQ) url.searchParams.set("q", debouncedQ);
    else url.searchParams.delete("q");
    if (repoFilter) url.searchParams.set("repo", repoFilter);
    else url.searchParams.delete("repo");
    if (authorFilter) url.searchParams.set("author", authorFilter);
    else url.searchParams.delete("author");
    if (mergeStatusFilter) url.searchParams.set("status", mergeStatusFilter);
    else url.searchParams.delete("status");
    if (impactFilter) url.searchParams.set("impact", impactFilter);
    else url.searchParams.delete("impact");
    if (confidenceFilter) url.searchParams.set("confidence", confidenceFilter);
    else url.searchParams.delete("confidence");
    if (sort === "activity") url.searchParams.delete("sort");
    else url.searchParams.set("sort", sort);
    if (reviewRequestedOnly) url.searchParams.set("review_requested", "1");
    else url.searchParams.delete("review_requested");
    window.history.replaceState(null, "", url.pathname + url.search);
  }, [
    urlReady,
    prState,
    page,
    pageSize,
    debouncedQ,
    repoFilter,
    authorFilter,
    mergeStatusFilter,
    impactFilter,
    confidenceFilter,
    sort,
    reviewRequestedOnly,
  ]);

  const loadInbox = useCallback(async (opts?: { force?: boolean }) => {
    if (!urlReady || isFilterPageResetPending) return;
    ctrlRef.current?.abort();
    const ctrl = new AbortController();
    ctrlRef.current = ctrl;
    const reqId = ++reqIdRef.current;
    const isDefaultQuery =
      prState === "open" &&
      source === "all" &&
      sort === "activity" &&
      page === 1 &&
      pageSize === 20 &&
      !debouncedQ &&
      !repoFilter &&
      !authorFilter &&
      !reviewRequestedOnly &&
      !mergeStatusFilter &&
      !impactFilter &&
      !confidenceFilter;
    const DEFAULT_INBOX_KEY =
      "/api/pulls/inbox|state=open|source=all|sort=activity|page=1|page_size=20";
    const hasWarmCache = isDefaultQuery && Boolean(getCachedApiEntry<PullsInboxResponse>(DEFAULT_INBOX_KEY));
    if (!opts?.force && !hasWarmCache) {
      setLoading(true);
    }
    setError(null);
    try {
      const sp = new URLSearchParams({
        state: prState,
        source,
        sort,
        page: String(page),
        page_size: String(pageSize),
      });
      if (debouncedQ) sp.set("q", debouncedQ);
      if (repoFilter) sp.append("repo", repoFilter);
      if (authorFilter) sp.append("author", authorFilter);
      if (reviewRequestedOnly) {
        sp.set("review_requested_for", currentLogin || "me");
      }
      if (mergeStatusFilter) sp.append("merge_status", mergeStatusFilter);
      if (impactFilter) {
        for (const part of impactFilter.split(",")) {
          if (part.trim()) sp.append("impact", part.trim());
        }
      }
      if (confidenceFilter && confidenceFilter.includes(":")) {
        const [op, val] = confidenceFilter.split(":", 2);
        sp.set("confidence_op", op);
        sp.set("confidence_val", val);
      }

      const res =
        isDefaultQuery && !opts?.force
          ? await apiFetchCached<PullsInboxResponse>(
              DEFAULT_INBOX_KEY,
              `/api/pulls/inbox?${sp.toString()}`
            )
          : await apiFetch<PullsInboxResponse>(`/api/pulls/inbox?${sp.toString()}`, {
              signal: ctrl.signal,
              timeoutMs: 20_000,
            });
      if (ctrl.signal.aborted || reqId !== reqIdRef.current) return;
      if (isDefaultQuery && opts?.force) {
        setCachedApiData(DEFAULT_INBOX_KEY, res);
      }
      setData(res);
      if (res.page !== page) {
        setPage(res.page);
      }
      if (res.state !== prState) {
        onPrStateChange(res.state);
      }
      onSyncMeta?.({
        stateCounts: res.state_counts,
        activeJobs: res.active_jobs,
        activeCounts: res.active_counts,
        effectiveBackend: res.effective_backend,
        lastUpdatedAt: new Date().toISOString(),
      });
    } catch (err) {
      if (isAbortError(err) || ctrl.signal.aborted || reqId !== reqIdRef.current) return;
      setError("Could not load pull requests.");
    } finally {
      if (ctrlRef.current === ctrl) ctrlRef.current = null;
      if (!ctrl.signal.aborted && reqId === reqIdRef.current) {
        setLoading(false);
      }
    }
  }, [
    urlReady,
    isFilterPageResetPending,
    prState,
    onPrStateChange,
    source,
    sort,
    page,
    pageSize,
    debouncedQ,
    repoFilter,
    authorFilter,
    reviewRequestedOnly,
    currentLogin,
    mergeStatusFilter,
    impactFilter,
    confidenceFilter,
    onSyncMeta,
  ]);

  useEffect(() => {
    const isLiveRefresh = refreshToken !== lastRefreshTokenRef.current;
    lastRefreshTokenRef.current = refreshToken;
    void loadInbox({ force: isLiveRefresh });
    return () => ctrlRef.current?.abort();
  }, [loadInbox, refreshToken]);

  const hasActiveFilters = Boolean(
    queryText.trim() ||
      repoFilter ||
      authorFilter ||
      reviewRequestedOnly ||
      mergeStatusFilter ||
      impactFilter ||
      confidenceFilter
  );

  const clearAllFilters = () => {
    setQueryText("");
    setDebouncedQ("");
    setRepoFilter("");
    setAuthorFilter("");
    setReviewRequestedOnly(false);
    setMergeStatusFilter("");
    setImpactFilter("");
    setConfidenceFilter("");
    setPage(1);
  };

  const repoOptions = useMemo(() => {
    const base = data?.repos || [];
    if (repoFilter && !base.includes(repoFilter)) return [repoFilter, ...base];
    return base;
  }, [data?.repos, repoFilter]);
  const authorOptions = useMemo(() => {
    const base = data?.authors || [];
    if (authorFilter && !base.includes(authorFilter)) return [authorFilter, ...base];
    return base;
  }, [data?.authors, authorFilter]);

  const quickChips: Array<{
    key: string;
    label: string;
    active: boolean;
    onClick: () => void;
    hidden?: boolean;
  }> = [
    {
      key: "author-me",
      label: "author is you",
      active: Boolean(currentLogin && authorFilter.toLowerCase() === currentLogin),
      hidden: !currentLogin,
      onClick: () =>
        setAuthorFilter((prev) => (prev.toLowerCase() === currentLogin ? "" : currentLogin)),
    },
    {
      key: "review-req",
      label: "review requested from you",
      active: reviewRequestedOnly,
      hidden: !currentLogin,
      onClick: () => setReviewRequestedOnly((v) => !v),
    },
    {
      key: "ready",
      label: "ready to merge",
      active: mergeStatusFilter === "ready_to_merge",
      hidden: prState === "closed",
      onClick: () =>
        setMergeStatusFilter((prev) => (prev === "ready_to_merge" ? "" : "ready_to_merge")),
    },
    {
      key: "blocking",
      label: "checks blocking",
      active: mergeStatusFilter === "checks_blocking",
      hidden: prState === "closed",
      onClick: () =>
        setMergeStatusFilter((prev) => (prev === "checks_blocking" ? "" : "checks_blocking")),
    },
    {
      key: "outdated",
      label: "review outdated",
      active: mergeStatusFilter === "review_outdated",
      hidden: prState === "closed",
      onClick: () =>
        setMergeStatusFilter((prev) => (prev === "review_outdated" ? "" : "review_outdated")),
    },
    {
      key: "high-impact",
      label: "impact is high or critical",
      active: impactFilter === "high,critical",
      onClick: () =>
        setImpactFilter((prev) => (prev === "high,critical" ? "" : "high,critical")),
    },
    {
      key: "toggle-state",
      label: prState === "closed" ? "state is open" : "state is closed",
      active: false,
      onClick: () => onPrStateChange(prState === "closed" ? "open" : "closed"),
    },
  ];

  const items: PullInboxItem[] = data?.items || [];
  const sectionTitle =
    prState === "open"
      ? "Open pull requests"
      : prState === "closed"
        ? "Closed pull requests"
        : "All pull requests";
  const stateTotal = data?.state_counts?.[prState];
  const sectionCount = data
    ? hasActiveFilters && typeof stateTotal === "number" && data.total !== stateTotal
      ? `${data.total.toLocaleString("en-US")} of ${stateTotal.toLocaleString("en-US")}`
      : data.total
    : undefined;

  return (
    <div>
      <TableSectionHeader
        surface="surface"
        title={sectionTitle}
        count={sectionCount}
        description="Merge readiness, GitHub check status, and latest Bisect review per PR"
        actions={
          <SegmentedControl<PrInboxState>
            ariaLabel="Global PR state"
            value={prState}
            onChange={onPrStateChange}
            options={[
              {
                value: "open",
                label: "Open",
                count: data?.state_counts?.open,
              },
              {
                value: "closed",
                label: "Closed",
                count: data?.state_counts?.closed,
              },
              {
                value: "all",
                label: "All",
                count: data?.state_counts?.all,
              },
            ]}
          />
        }
      />

      {/* Filter toolbar */}
      <div className={`${toolbarCls} flex-col items-stretch gap-2.5`}>
        <div className="flex w-full flex-wrap items-center gap-2">
          <SearchInput
            value={queryText}
            onChange={(e) => setQueryText(e.target.value)}
            placeholder="Filter PRs… e.g. author:alice repo:my-org/api status:outdated confidence:>=4"
            aria-label="Search or filter pull requests"
            wrapperClassName="min-w-[260px] flex-1 max-w-[440px]"
          />
          <Select
            aria-label="Filter by repository"
            value={repoFilter}
            wrapperClassName="w-[164px]"
            onChange={(e) => setRepoFilter(e.target.value)}
          >
            <option value="">All repositories</option>
            {repoOptions.map((r) => (
              <option key={r} value={r}>
                {shortRepo(r)}
              </option>
            ))}
          </Select>
          <Select
            aria-label="Filter by author"
            value={authorFilter}
            wrapperClassName="w-[144px]"
            onChange={(e) => setAuthorFilter(e.target.value)}
          >
            <option value="">All authors</option>
            {authorOptions.map((a) => (
              <option key={a} value={a}>
                @{a}
              </option>
            ))}
          </Select>
          <Select
            aria-label="Filter by merge status"
            value={mergeStatusFilter}
            options={MERGE_STATUS_OPTIONS}
            wrapperClassName="w-[172px]"
            onChange={(e) => setMergeStatusFilter(e.target.value)}
          />
          <Select
            aria-label="Filter by impact"
            value={impactFilter}
            options={IMPACT_OPTIONS}
            wrapperClassName="w-[140px]"
            onChange={(e) => setImpactFilter(e.target.value)}
          />
          <Select
            aria-label="Filter by confidence"
            value={confidenceFilter}
            options={CONFIDENCE_OPTIONS}
            wrapperClassName="w-[152px]"
            onChange={(e) => setConfidenceFilter(e.target.value)}
          />
          <Select
            aria-label="Sort pull requests"
            value={sort}
            options={SORT_OPTIONS}
            wrapperClassName="w-[180px]"
            onChange={(e) => setSort(e.target.value as InboxSortOption)}
          />
        </div>

        {/* Suggested quick-filter chips */}
        <div className="flex w-full flex-wrap items-center gap-1.5 text-[11.5px]">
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
          {hasActiveFilters && (
            <button
              type="button"
              onClick={clearAllFilters}
              className="ml-1 inline-flex cursor-pointer items-center gap-1 rounded-md px-2 py-0.5 text-[11.5px] font-medium text-[var(--ink-muted)] hover:bg-[var(--bg-hover)] hover:text-[var(--ink-primary)]"
            >
              <X className="h-3 w-3" />
              Clear filters
            </button>
          )}
        </div>
      </div>

      {error && (
        <ErrorBanner
          message={error}
          onRetry={() => void loadInbox({ force: true })}
          onDismiss={() => setError(null)}
        />
      )}

      {loading && !data ? (
        <DashboardSkeleton variant="table" label="Loading pull requests" />
      ) : (
        <div className="overflow-x-auto bg-[var(--bg-surface)]">
          <table className="w-full min-w-[980px] table-fixed border-collapse text-left text-[13px]">
            <thead>
              <tr className={tableHeaderRowCls}>
                <th className="py-2.5 pl-6 pr-3">Pull Request</th>
                <th className="w-[245px] px-3 py-2.5">Merge status</th>
                <th className="w-[155px] px-3 py-2.5">Review</th>
                <th className="w-[265px] py-2.5 pl-3 pr-6 text-right">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[var(--border-hairline)]">
              {items.length === 0 ? (
                <tr>
                  <td colSpan={4} className="p-0">
                    <EmptyState
                      icon={<GitPullRequest className="h-4 w-4" />}
                      title={`No ${prState === "all" ? "" : `${prState} `}pull requests match the current filters`}
                      description={
                        hasActiveFilters
                          ? "Try clearing one or more filters or switching between Open and Closed PRs."
                          : "Pull requests synced from GitHub appear here automatically."
                      }
                      action={
                        hasActiveFilters ? (
                          <button
                            type="button"
                            onClick={clearAllFilters}
                            className={buttonSecondarySmCls}
                          >
                            Clear filters
                          </button>
                        ) : undefined
                      }
                    />
                  </td>
                </tr>
              ) : (
                items.map((item) => {
                  const run = item.latest_run;
                  const key = `${item.repository}#${item.pr_number}`;
                  const liveJob = activeJobsByPr.get(key) || item.active_job;
                  const isBusy = retriggeringPrKey === key;
                  const canOpenCockpit = run !== null;
                  const ghHref = githubPrUrl(item.repository, item.pr_number, item.pr_url);
                  const effectiveMergeStatus: PrMergeStatusInfo =
                    liveJob && item.pr_state === "OPEN" && item.merge_status.code !== "reviewing"
                      ? {
                          ...item.merge_status,
                          code: "reviewing",
                          label: liveJob.status === "running" ? "Reviewing…" : "Review queued",
                          tone: "accent",
                        }
                      : item.merge_status;
                  const isReady = effectiveMergeStatus.code === "ready_to_merge";
                  const requestedForMe =
                    Boolean(currentLogin) &&
                    item.pr_state === "OPEN" &&
                    item.requested_reviewers.some((r) => r.toLowerCase() === currentLogin);

                  return (
                    <tr
                      key={item.pr_id}
                      onClick={() => {
                        if (run) onOpenRun(run.id);
                      }}
                      className={`${tableRowHoverCls} ${canOpenCockpit ? "cursor-pointer" : ""}`}
                    >
                      <td className="py-3 pl-6 pr-3">
                        <div className="min-w-0">
                          <div className="flex min-w-0 items-center gap-2">
                            {canOpenCockpit ? (
                              <span
                                title={item.pr_title}
                                className="min-w-0 truncate font-medium text-[var(--ink-primary)]"
                              >
                                {item.pr_title}
                              </span>
                            ) : (
                              <a
                                href={ghHref}
                                target="_blank"
                                rel="noopener noreferrer"
                                title={item.pr_title}
                                onClick={(e) => e.stopPropagation()}
                                className="min-w-0 truncate font-medium text-[var(--ink-primary)] hover:text-[var(--accent-ink)] hover:underline"
                              >
                                {item.pr_title}
                              </a>
                            )}
                            {item.open_findings_count > 0 && (
                              <span className="tabular inline-flex shrink-0 items-center rounded-full bg-[var(--p1-soft)] px-2 py-0.5 text-[10.5px] font-semibold text-[var(--p1)] ring-1 ring-[#fedf89]">
                                {item.open_findings_count} open{" "}
                                {item.open_findings_count === 1 ? "finding" : "findings"}
                              </span>
                            )}
                            {requestedForMe && (
                              <span className="inline-flex shrink-0 items-center rounded-full bg-[var(--accent-soft)] px-2 py-0.5 text-[10.5px] font-semibold text-[var(--accent-ink)]">
                                Review requested
                              </span>
                            )}
                          </div>
                          <div className="mt-1 flex min-w-0 flex-wrap items-center gap-x-2 gap-y-0.5 text-[11.5px] text-[var(--ink-muted)]">
                              <a
                                href={ghHref}
                                target="_blank"
                                rel="noopener noreferrer"
                                onClick={(e) => e.stopPropagation()}
                                className="font-mono font-medium text-[var(--ink-secondary)] hover:text-[var(--accent-ink)] hover:underline"
                              >
                                #{item.pr_number}
                              </a>
                              <span>·</span>
                              <span className="font-mono text-[var(--ink-secondary)]">
                                {shortRepo(item.repository)}
                              </span>
                              <span>·</span>
                              <a
                                href={githubUserUrl(item.pr_author)}
                                target="_blank"
                                rel="noopener noreferrer"
                                onClick={(e) => e.stopPropagation()}
                                className="hover:text-[var(--ink-primary)] hover:underline"
                              >
                                {item.pr_author}
                              </a>
                              <span>·</span>
                              <span
                                className="tabular"
                                title={formatLocalDateTimeFull(item.updated_at)}
                              >
                                {formatRelativeTime(item.updated_at)}
                              </span>
                              {run?.impact_level && (
                                <>
                                  <span>·</span>
                                  <ImpactSignalBadge impact={run.impact_level} />
                                </>
                              )}
                              {(item.additions > 0 || item.deletions > 0) && (
                                <>
                                  <span>·</span>
                                  <span className="tabular font-mono text-[11px]">
                                    <span className="text-[var(--positive)]">+{item.additions}</span>{" "}
                                    <span className="text-[var(--p0)]">-{item.deletions}</span>
                                  </span>
                                </>
                              )}
                          </div>
                        </div>
                      </td>

                      <td className="px-3 py-3 align-middle">
                        <div className="flex flex-wrap items-center gap-2">
                          <PrMergeStatusBadge status={effectiveMergeStatus} />
                          {run && run.confidence_score !== null && item.pr_state === "OPEN" && (
                            <ConfidencePill score={run.confidence_score} />
                          )}
                          {run && run.confidence_score !== null && item.pr_state !== "OPEN" && (
                            <span className="tabular font-mono text-[11px] text-[var(--ink-muted)]">
                              {run.confidence_score}/5
                            </span>
                          )}
                        </div>
                      </td>

                      <td className="px-3 py-3 align-middle">
                        {liveJob ? (
                          <span className="inline-flex items-center gap-1.5 rounded-full bg-[var(--accent-soft)] px-2 py-0.5 text-[11px] font-medium text-[var(--accent-ink)]">
                            <Loader2 className="h-3 w-3 animate-spin" />
                            {liveJob.status === "running" ? "Reviewing…" : "Queued"}
                          </span>
                        ) : run ? (
                          <div className="space-y-0.5">
                            <div className="flex flex-wrap items-center gap-1.5">
                              {(agyEnabled || run.source === "bisect") && (
                                <span
                                  className={`inline-flex rounded px-1.5 py-0.5 text-[10.5px] font-semibold ${
                                    run.source === "bisect"
                                      ? "bg-[var(--accent-soft)] text-[var(--accent-ink)]"
                                      : "bg-[var(--bg-subtle)] text-[var(--ink-secondary)]"
                                  }`}
                                >
                                  {run.source}
                                </span>
                              )}
                              <span className="tabular font-mono text-[11px] text-[var(--ink-muted)]">
                                r{run.round_number}
                                {run.thinking_level ? ` · ${run.thinking_level}` : ""}
                              </span>
                              {run.local_prereview_id && (
                                <span
                                  title={`Local pre-review #${run.local_prereview_id} by @${run.local_prereview_by || "author"}`}
                                  className="rounded bg-[#ecfdf3] px-1.5 py-0.5 text-[10px] font-medium text-[var(--positive)]"
                                >
                                  local
                                </span>
                              )}
                            </div>
                          </div>
                        ) : (
                          <span className="text-[12px] text-[var(--ink-muted)]">—</span>
                        )}
                      </td>

                      <td className="whitespace-nowrap py-3 pl-3 pr-6 text-right align-middle">
                        <div
                          className="inline-flex items-center justify-end gap-1.5"
                          onClick={(e) => e.stopPropagation()}
                        >
                          {isReady && (
                            <a
                              href={ghHref}
                              target="_blank"
                              rel="noopener noreferrer"
                              className="inline-flex h-7 items-center gap-1 rounded-md border border-[#abefc6] bg-[#ecfdf3] px-2.5 text-[11.5px] font-medium text-[var(--positive)] transition-colors hover:bg-[#dcfae6]"
                            >
                              Merge on GitHub
                              <ExternalLink className="h-3 w-3" />
                            </a>
                          )}
                          {item.pr_state === "OPEN" && !liveJob && (
                            <button
                              type="button"
                              disabled={isBusy}
                              onClick={() => void onRetriggerPr(item.repository, item.pr_number)}
                              className={buttonSecondarySmCls}
                              title={run ? "Queue a fresh Bisect review on the latest commit" : "Run Bisect review on this PR"}
                            >
                              <RefreshCw className={`h-3 w-3 ${isBusy ? "animate-spin" : ""}`} />
                              {isBusy
                                ? "Queueing…"
                                : run
                                  ? item.merge_status.is_outdated
                                    ? "Update review"
                                    : "Re-review"
                                  : "Review"}
                            </button>
                          )}
                          {!isReady && (
                            <a
                              href={ghHref}
                              target="_blank"
                              rel="noopener noreferrer"
                              title="Open pull request on GitHub"
                              aria-label={`Open #${item.pr_number} on GitHub`}
                              className={buttonIconSmCls}
                            >
                              <ExternalLink className="h-3.5 w-3.5" />
                            </a>
                          )}
                        </div>
                      </td>
                    </tr>
                  );
                })
              )}
            </tbody>
          </table>
        </div>
      )}

      {data && data.total > 0 && (
        <Pagination
          page={data.page}
          pageSize={pageSize}
          total={data.total}
          pageSizeOptions={[10, 20, 50, 100]}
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
