"use client";

import {
  ArrowUpRight,
  CheckCircle2,
  ChevronDown,
  ChevronRight,
  ExternalLink,
  GitPullRequest,
  Layers,
  RefreshCw,
  Sparkles,
  Tag,
} from "lucide-react";
import Link from "next/link";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";

import { DashboardSkeleton } from "@/components/loading";
import {
  buttonSecondaryCls,
  EmptyState,
  ErrorBanner,
  PageContainer,
  PageHeader,
  PageTabs,
  Pagination,
  SearchInput,
  SectionCard,
  Select,
  StatusPill,
  TableSectionHeader,
  tableHeaderRowCls,
  tableRowHoverCls,
  toolbarCls,
  type PageTabItem,
} from "@/components/ui";
import {
  ApiError,
  apiFetch,
  apiFetchCached,
  getCachedApiEntry,
  githubUserUrl,
  invalidateApiCache,
  isAbortError,
  prefetchRouteData,
  safeGithubUrl,
} from "@/lib/api";
import { formatLocalDateTime } from "@/lib/time";
import type {
  ChangelogCategory,
  ChangelogEntryItem,
  ChangelogHighlightItem,
  ChangelogLinkItem,
  ChangelogPayload,
  ChangelogReleaseItem,
} from "@/lib/types";

type ViewMode = "versions" | "prs";
const VALID_VIEW_MODES: ReadonlySet<string> = new Set(["versions", "prs"]);
type CategoryFilter = "all" | ChangelogCategory;

const CATEGORY_META: Record<
  ChangelogCategory,
  { label: string; badgeCls: string }
> = {
  feature: {
    label: "Feature",
    badgeCls: "bg-[var(--accent-soft)] text-[var(--accent-ink)] ring-1 ring-[#fed7aa]",
  },
  security: {
    label: "Security",
    badgeCls: "bg-[var(--p0-soft)] text-[var(--p0)] ring-1 ring-[#fecdca]",
  },
  ui: {
    label: "UI",
    badgeCls: "bg-[#f4f3ff] text-[#5925dc] ring-1 ring-[#d9d6fe]",
  },
  mcp: {
    label: "MCP",
    badgeCls: "bg-[#f0fdf9] text-[#0f766e] ring-1 ring-[#99f6e4]",
  },
  perf: {
    label: "Performance",
    badgeCls: "bg-[#eff8ff] text-[#175cd3] ring-1 ring-[#b2ddff]",
  },
  infra: {
    label: "Infra",
    badgeCls: "bg-[var(--bg-subtle)] text-[var(--ink-secondary)] ring-1 ring-[var(--border-hairline)]",
  },
  fix: {
    label: "Fix",
    badgeCls: "bg-[var(--p1-soft)] text-[var(--p1)] ring-1 ring-[#fedf89]",
  },
};

const CATEGORY_OPTIONS: Array<{ value: CategoryFilter; label: string }> = [
  { value: "all", label: "All categories" },
  { value: "feature", label: "Features" },
  { value: "ui", label: "UI & Dashboard" },
  { value: "security", label: "Security" },
  { value: "mcp", label: "MCP" },
  { value: "perf", label: "Performance" },
  { value: "infra", label: "Infra & CI" },
  { value: "fix", label: "Fixes" },
];

function safeInternalHref(raw: string | null | undefined): string | null {
  if (typeof raw !== "string") return null;
  const trimmed = raw.trim();
  if (!trimmed.startsWith("/") || trimmed.startsWith("//")) return null;
  return trimmed;
}

function FeatureLinkChips({ links }: { links?: ChangelogLinkItem[] }) {
  if (!links || links.length === 0) return null;
  const valid = links
    .map((l) => ({ label: l.label, href: safeInternalHref(l.href) }))
    .filter((l): l is { label: string; href: string } => Boolean(l.href && l.label));
  if (valid.length === 0) return null;
  return (
    <span className="inline-flex flex-wrap items-center gap-1.5">
      {valid.map((link) => (
        <Link
          key={link.href}
          href={link.href}
          onMouseEnter={() => prefetchRouteData(link.href.split("?")[0])}
          onFocus={() => prefetchRouteData(link.href.split("?")[0])}
          className="inline-flex items-center gap-0.5 rounded-md border border-[var(--border-hairline)] bg-[var(--bg-surface)] px-1.5 py-0.5 text-[11px] font-medium text-[var(--accent-ink)] shadow-[var(--shadow-control)] transition-colors hover:border-[var(--accent)] hover:bg-[var(--accent-soft)]"
        >
          <span>{link.label}</span>
          <ArrowUpRight className="h-3 w-3 shrink-0" />
        </Link>
      ))}
    </span>
  );
}

function CategoryBadge({ category }: { category: ChangelogCategory }) {
  const meta = CATEGORY_META[category] || CATEGORY_META.feature;
  return (
    <span
      className={`inline-flex items-center rounded-full px-2 py-0.5 text-[10.5px] font-semibold tracking-[0.01em] ${meta.badgeCls}`}
    >
      {meta.label}
    </span>
  );
}

function PrPillLink({
  prNumber,
  url,
}: {
  prNumber: number | null;
  url: string;
}) {
  const safeHref = safeGithubUrl(url);
  if (prNumber === null) {
    return (
      <span className="inline-flex items-center rounded bg-[var(--bg-subtle)] px-1.5 py-0.5 font-mono text-[11px] font-medium text-[var(--ink-muted)]">
        init
      </span>
    );
  }
  if (!safeHref) {
    return (
      <span className="inline-flex items-center rounded bg-[var(--bg-subtle)] px-1.5 py-0.5 font-mono text-[11px] font-medium text-[var(--ink-secondary)]">
        #{prNumber}
      </span>
    );
  }
  return (
    <a
      href={safeHref}
      target="_blank"
      rel="noopener noreferrer"
      className="inline-flex items-center gap-1 rounded bg-[var(--bg-subtle)] px-1.5 py-0.5 font-mono text-[11px] font-semibold text-[var(--ink-primary)] transition-colors hover:bg-[var(--accent-soft)] hover:text-[var(--accent-ink)]"
    >
      <GitPullRequest className="h-3 w-3 shrink-0 text-[var(--ink-muted)]" />
      #{prNumber}
    </a>
  );
}

function entryMatches(entry: ChangelogEntryItem, query: string, category: CategoryFilter): boolean {
  if (category !== "all" && entry.category !== category) {
    return false;
  }
  if (!query) return true;
  const prText = entry.pr_number !== null ? `#${entry.pr_number} ${entry.pr_number}` : "init";
  const hay = `${prText} ${entry.title} ${entry.summary} ${entry.author} ${entry.category} ${entry.date}`.toLowerCase();
  return hay.includes(query);
}

interface FlatPrRow extends ChangelogEntryItem {
  version: string;
  isUnreleased: boolean;
}

export default function ChangelogPage() {
  const initialCached = getCachedApiEntry<ChangelogPayload>("/api/changelog");
  const [data, setData] = useState<ChangelogPayload | null>(() => initialCached?.data ?? null);
  const [loading, setLoading] = useState(() => !initialCached);
  const [syncing, setSyncing] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<{ kind: "success" | "error"; text: string } | null>(null);

  const [viewMode, setViewMode] = useState<ViewMode>("versions");
  const [category, setCategory] = useState<CategoryFilter>("all");
  const [search, setSearch] = useState("");
  const [prsPage, setPrsPage] = useState(1);
  const [prsPageSize, setPrsPageSize] = useState(25);
  const [collapsedReleases, setCollapsedReleases] = useState<Record<string, boolean>>({});
  const ctrlRef = useRef<AbortController | null>(null);
  const hasDataRef = useRef(Boolean(initialCached));

  const load = useCallback(async (opts?: { forceRefresh?: boolean }) => {
    ctrlRef.current?.abort();
    const ctrl = new AbortController();
    ctrlRef.current = ctrl;
    if (opts?.forceRefresh) {
      setSyncing(true);
      setNotice(null);
      invalidateApiCache("/api/changelog");
    } else if (!hasDataRef.current) {
      setLoading(true);
    }
    setError(null);
    try {
      const res = opts?.forceRefresh
        ? await apiFetch<ChangelogPayload>("/api/changelog?refresh=true", {
            signal: ctrl.signal,
          })
        : await apiFetchCached<ChangelogPayload>("/api/changelog", "/api/changelog", {
            freshMs: 60_000,
          });
      if (ctrl.signal.aborted) return;
      hasDataRef.current = true;
      setData(res);
      if (opts?.forceRefresh) {
        if (res.live_sync.error) {
          setNotice({ kind: "error", text: res.live_sync.error });
        } else {
          setNotice({
            kind: "success",
            text:
              res.unreleased.items.length > 0
                ? `Synced ${res.unreleased.items.length} post-release PR${res.unreleased.items.length === 1 ? "" : "s"}`
                : "Up to date with GitHub",
          });
        }
      }
    } catch (err) {
      if (isAbortError(err)) return;
      const msg = err instanceof ApiError ? err.detail : "Could not load changelog.";
      if (opts?.forceRefresh) {
        setNotice({ kind: "error", text: msg });
      } else {
        setError(msg);
      }
    } finally {
      if (ctrlRef.current === ctrl) {
        setLoading(false);
        setSyncing(false);
      }
    }
  }, []);

  const selectViewMode = useCallback((next: ViewMode) => {
    setViewMode(next);
    if (typeof window !== "undefined") {
      const url = new URL(window.location.href);
      if (next === "versions") {
        url.searchParams.delete("tab");
      } else {
        url.searchParams.set("tab", next);
      }
      window.history.replaceState(null, "", url.pathname + url.search + url.hash);
    }
  }, []);

  useEffect(() => {
    const paramTab = new URLSearchParams(window.location.search).get("tab");
    if (paramTab && VALID_VIEW_MODES.has(paramTab)) {
      setViewMode(paramTab as ViewMode);
    }
    void load();
    return () => ctrlRef.current?.abort();
  }, [load]);

  const normQuery = search.trim().toLowerCase();
  const isFiltering = normQuery.length > 0 || category !== "all";

  const filteredUnreleased = useMemo(() => {
    if (!data) return [];
    return data.unreleased.items.filter((item) => entryMatches(item, normQuery, category));
  }, [data, normQuery, category]);

  const filteredReleases = useMemo<
    Array<{ release: ChangelogReleaseItem; entries: ChangelogEntryItem[] }>
  >(() => {
    if (!data) return [];
    const out: Array<{ release: ChangelogReleaseItem; entries: ChangelogEntryItem[] }> = [];
    for (const rel of data.releases) {
      const matchingEntries = rel.entries.filter((e) => entryMatches(e, normQuery, category));
      const releaseMetaMatches =
        category === "all" &&
        normQuery.length > 0 &&
        (`v${rel.version} ${rel.version} ${rel.title} ${rel.summary} ${rel.highlights.join(" ")}`
          .toLowerCase()
          .includes(normQuery));
      if (matchingEntries.length > 0) {
        out.push({ release: rel, entries: matchingEntries });
      } else if (releaseMetaMatches) {
        out.push({ release: rel, entries: rel.entries });
      }
    }
    return out;
  }, [data, normQuery, category]);

  const flatPrRows = useMemo<FlatPrRow[]>(() => {
    if (!data) return [];
    const rows: FlatPrRow[] = [];
    for (const item of filteredUnreleased) {
      rows.push({ ...item, version: "Latest", isUnreleased: true });
    }
    for (const { release, entries } of filteredReleases) {
      for (const entry of entries) {
        rows.push({ ...entry, version: `v${release.version}`, isUnreleased: false });
      }
    }
    return rows;
  }, [data, filteredUnreleased, filteredReleases]);

  useEffect(() => {
    setPrsPage(1);
  }, [normQuery, category, prsPageSize]);

  const prsTotalPages = Math.max(1, Math.ceil(flatPrRows.length / prsPageSize));
  const safePrsPage = Math.min(prsPage, prsTotalPages);
  const pagedPrRows = useMemo(
    () => flatPrRows.slice((safePrsPage - 1) * prsPageSize, safePrsPage * prsPageSize),
    [flatPrRows, safePrsPage, prsPageSize]
  );

  const toggleReleasePrs = (version: string) => {
    setCollapsedReleases((prev) => ({ ...prev, [version]: !prev[version] }));
  };

  const repoHref = safeGithubUrl(data?.repo_url);
  const versionTabCount = data
    ? filteredReleases.length + (filteredUnreleased.length > 0 ? 1 : 0)
    : undefined;

  const navTabs: Array<PageTabItem<ViewMode>> = [
    {
      value: "versions",
      label: "By version",
      icon: Layers,
      count: versionTabCount,
    },
    {
      value: "prs",
      label: "All PRs",
      icon: GitPullRequest,
      count: data ? flatPrRows.length : undefined,
    },
  ];

  const clearFilters = () => {
    setSearch("");
    setCategory("all");
  };

  const filterBar = (
    <div className={toolbarCls}>
      <div className="flex flex-wrap items-center gap-2.5">
        <SearchInput
          value={search}
          onChange={(e) => setSearch(e.target.value)}
          placeholder="Filter versions, #PR, or features…"
          aria-label="Search changelog"
          wrapperClassName="w-[240px]"
        />
        <Select
          aria-label="Filter by category"
          value={category}
          options={CATEGORY_OPTIONS}
          wrapperClassName="w-[152px]"
          onChange={(e) => setCategory(e.target.value as CategoryFilter)}
        />
        {isFiltering && (
          <button
            type="button"
            onClick={clearFilters}
            className="cursor-pointer px-1 text-[12px] font-medium text-[var(--accent-ink)] hover:underline"
          >
            Clear filters
          </button>
        )}
      </div>

      {data && (
        <div className="flex flex-wrap items-center gap-3 text-[12px] text-[var(--ink-muted)]">
          <span className="tabular">
            <strong className="font-semibold text-[var(--ink-primary)]">
              {data.total_releases}
            </strong>{" "}
            releases ·{" "}
            <strong className="font-semibold text-[var(--ink-primary)]">
              {data.total_prs}
            </strong>{" "}
            merged PRs
          </span>
          {data.live_sync.synced_at && (
            <span className="hidden sm:inline">
              · Synced {formatLocalDateTime(data.live_sync.synced_at)}
            </span>
          )}
        </div>
      )}
    </div>
  );

  return (
    <div className="min-h-full bg-[var(--bg-canvas)]">
      <PageHeader
        title="Changelog"
        titleBadge={
          data ? (
            <span className="inline-flex items-center gap-1 rounded-full bg-[var(--accent-soft)] px-2 py-0.5 font-mono text-[11px] font-semibold text-[var(--accent-ink)]">
              <Tag className="h-3 w-3" />v{data.current_version}
            </span>
          ) : undefined
        }
        subtitle={
          <>
            Versioned release history and merged pull requests for{" "}
            <span className="font-mono text-[var(--ink-secondary)]">
              {data?.repo || "this repository"}
            </span>
          </>
        }
        actions={
          <>
            {notice && <StatusPill kind={notice.kind}>{notice.text}</StatusPill>}
            <button
              type="button"
              onClick={() => void load({ forceRefresh: true })}
              disabled={syncing}
              className={buttonSecondaryCls}
              title="Check GitHub for newly merged PRs beyond the latest curated release"
            >
              <RefreshCw className={`h-3.5 w-3.5 ${syncing ? "animate-spin" : ""}`} />
              {syncing ? "Syncing…" : "Sync latest PRs"}
            </button>
            {repoHref && (
              <a
                href={`${repoHref}/pulls?q=is%3Apr+is%3Amerged`}
                target="_blank"
                rel="noopener noreferrer"
                className={buttonSecondaryCls}
              >
                <ExternalLink className="h-3.5 w-3.5" />
                GitHub PRs
              </a>
            )}
          </>
        }
        tabs={
          <PageTabs
            ariaLabel="Changelog views"
            value={viewMode}
            tabs={navTabs}
            onChange={selectViewMode}
          />
        }
      />

      {error && (
        <ErrorBanner
          message={error}
          onRetry={() => void load()}
          onDismiss={() => setError(null)}
        />
      )}

      {loading && !data ? (
        <DashboardSkeleton variant="table" label="Loading changelog" />
      ) : null}

      {data && viewMode === "versions" && (
        <>
          {filterBar}
          <PageContainer size="wide">
            <div className="grid gap-6 lg:grid-cols-[204px_minmax(0,1fr)]">
              {/* Sticky version jump rail */}
              <aside className="hidden lg:block">
                <div className="sticky top-[124px] max-h-[calc(100vh-140px)] space-y-1 overflow-y-auto">
                  <div className="px-2 pb-1.5 text-[11px] font-semibold uppercase tracking-[0.04em] text-[var(--ink-muted)]">
                    Releases
                  </div>
                  {filteredUnreleased.length > 0 && (
                    <a
                      href="#release-latest"
                      className="flex items-center justify-between rounded-md px-2.5 py-1.5 text-[12.5px] font-medium text-[var(--accent-ink)] transition-colors hover:bg-[var(--accent-soft)]"
                    >
                      <span className="inline-flex items-center gap-1.5">
                        <span className="h-1.5 w-1.5 rounded-full bg-emerald-500" />
                        Latest PRs
                      </span>
                      <span className="tabular font-mono text-[11px]">
                        {filteredUnreleased.length}
                      </span>
                    </a>
                  )}
                  {filteredReleases.map(({ release, entries }) => (
                    <a
                      key={release.version}
                      href={`#release-${release.version}`}
                      className="group flex items-center justify-between rounded-md px-2.5 py-1.5 text-[12.5px] text-[var(--ink-secondary)] transition-colors hover:bg-[var(--bg-surface)] hover:text-[var(--ink-primary)]"
                    >
                      <div className="min-w-0">
                        <span className="font-mono font-semibold text-[var(--ink-primary)] group-hover:text-[var(--accent-ink)]">
                          v{release.version}
                        </span>
                        <span className="ml-2 text-[11px] text-[var(--ink-muted)]">
                          {release.date.slice(5)}
                        </span>
                      </div>
                      <span className="tabular font-mono text-[11px] text-[var(--ink-muted)]">
                        {entries.length}
                      </span>
                    </a>
                  ))}
                </div>
              </aside>

              {/* Main release stream */}
              <div className="min-w-0 space-y-5">
                {filteredUnreleased.length > 0 && (
                  <div id="release-latest" className="scroll-mt-[128px]">
                    <SectionCard
                      className="border-[#fed7aa]"
                      icon={<Sparkles className="h-4 w-4 text-[var(--accent)]" />}
                      title="Latest merged PRs"
                      description={`Auto-synced from GitHub since v${data.current_version}`}
                      actions={
                        <span className="tabular font-mono text-[11.5px] text-[var(--ink-muted)]">
                          {filteredUnreleased.length} PR{filteredUnreleased.length === 1 ? "" : "s"}
                        </span>
                      }
                      bodyClassName="p-0"
                    >
                      <ul className="divide-y divide-[var(--border-hairline)]">
                        {filteredUnreleased.map((item) => (
                          <li
                            key={`live-${item.pr_number}`}
                            className="flex flex-wrap items-center justify-between gap-3 px-5 py-3 text-[13px] transition-colors hover:bg-[var(--bg-canvas)]/70"
                          >
                            <div className="flex min-w-0 flex-1 items-start gap-2.5">
                              <div className="mt-0.5 shrink-0">
                                <PrPillLink prNumber={item.pr_number} url={item.url} />
                              </div>
                              <div className="min-w-0">
                                <div className="flex flex-wrap items-center gap-2">
                                  <span className="font-medium text-[var(--ink-primary)]">
                                    {item.title}
                                  </span>
                                  <CategoryBadge category={item.category} />
                                  <FeatureLinkChips links={item.links} />
                                </div>
                              </div>
                            </div>
                            <div className="flex shrink-0 items-center gap-2.5 text-[11.5px] text-[var(--ink-muted)]">
                              <a
                                href={githubUserUrl(item.author)}
                                target="_blank"
                                rel="noopener noreferrer"
                                className="font-mono hover:text-[var(--ink-primary)] hover:underline"
                              >
                                @{item.author}
                              </a>
                              <span className="tabular">{item.date}</span>
                            </div>
                          </li>
                        ))}
                      </ul>
                    </SectionCard>
                  </div>
                )}

                {filteredReleases.length === 0 && filteredUnreleased.length === 0 ? (
                  <SectionCard bodyClassName="p-0">
                    <EmptyState
                      title="No changelog entries match your current filter"
                      description="Try clearing the search box or switching back to all categories."
                      action={
                        isFiltering ? (
                          <button
                            type="button"
                            onClick={clearFilters}
                            className={buttonSecondaryCls}
                          >
                            Clear filters
                          </button>
                        ) : undefined
                      }
                    />
                  </SectionCard>
                ) : (
                  filteredReleases.map(({ release, entries }, idx) => {
                    const isLatest = idx === 0 && !isFiltering;
                    const defaultCollapsed = !isFiltering && entries.length > 5;
                    const isCollapsed =
                      collapsedReleases[release.version] !== undefined
                        ? collapsedReleases[release.version]
                        : defaultCollapsed;
                    const highlightItems: ChangelogHighlightItem[] =
                      release.highlight_items && release.highlight_items.length > 0
                        ? release.highlight_items
                        : release.highlights.map((text) => ({ text, links: [] }));

                    return (
                      <article
                        key={release.version}
                        id={`release-${release.version}`}
                        className="scroll-mt-[128px]"
                      >
                        <SectionCard
                          title={release.title}
                          badge={
                            <>
                              <span
                                className={`inline-flex items-center rounded-md px-2 py-0.5 font-mono text-[11.5px] font-semibold ${
                                  isLatest
                                    ? "bg-[var(--accent-soft)] text-[var(--accent-ink)] ring-1 ring-[#fed7aa]"
                                    : "bg-[var(--bg-subtle)] text-[var(--ink-primary)] ring-1 ring-[var(--border-hairline)]"
                                }`}
                              >
                                v{release.version}
                              </span>
                              <span className="tabular text-[12px] font-medium text-[var(--ink-muted)]">
                                {release.date}
                              </span>
                              {isLatest && (
                                <span className="inline-flex items-center gap-1 rounded-full bg-[#ecfdf3] px-2 py-0.5 text-[10.5px] font-semibold text-[var(--positive)]">
                                  <span className="h-1.5 w-1.5 rounded-full bg-emerald-500" />
                                  Current
                                </span>
                              )}
                            </>
                          }
                          description={release.summary}
                          actions={
                            <div className="flex flex-wrap items-center gap-1.5">
                              {release.categories.map((cat) => (
                                <CategoryBadge key={cat} category={cat} />
                              ))}
                            </div>
                          }
                          bodyClassName="p-0"
                        >
                          {highlightItems.length > 0 && (
                            <div className="px-5 py-4">
                              <ul className="space-y-2 rounded-lg border border-[var(--border-hairline)] bg-[var(--bg-canvas)] px-4 py-3">
                                {highlightItems.map((h) => (
                                  <li
                                    key={h.text}
                                    className="flex flex-wrap items-center justify-between gap-x-3 gap-y-1 text-[12.5px] leading-snug text-[var(--ink-primary)]"
                                  >
                                    <span className="flex min-w-0 flex-1 items-start gap-2">
                                      <CheckCircle2 className="mt-0.5 h-3.5 w-3.5 shrink-0 text-[var(--positive)]" />
                                      <span>{h.text}</span>
                                    </span>
                                    <FeatureLinkChips links={h.links} />
                                  </li>
                                ))}
                              </ul>
                            </div>
                          )}

                          <div
                            className={`${
                              highlightItems.length > 0
                                ? "border-t border-[var(--border-hairline)]"
                                : ""
                            } bg-[var(--bg-canvas)]/60`}
                          >
                            <button
                              type="button"
                              onClick={() => toggleReleasePrs(release.version)}
                              className="flex w-full cursor-pointer items-center justify-between px-5 py-2.5 text-left text-[11.5px] font-semibold uppercase tracking-[0.03em] text-[var(--ink-muted)] transition-colors hover:text-[var(--ink-primary)]"
                              aria-expanded={!isCollapsed}
                            >
                              <span className="inline-flex items-center gap-1.5">
                                {isCollapsed ? (
                                  <ChevronRight className="h-3.5 w-3.5" />
                                ) : (
                                  <ChevronDown className="h-3.5 w-3.5" />
                                )}
                                Included changes ({entries.length})
                              </span>
                              <span className="font-normal normal-case tracking-normal text-[var(--ink-muted)]">
                                {isCollapsed ? "Expand PR list" : "Hide PR list"}
                              </span>
                            </button>

                            {!isCollapsed && (
                              <ul className="divide-y divide-[var(--border-hairline)] border-t border-[var(--border-hairline)] bg-[var(--bg-surface)]">
                                {entries.map((entry) => (
                                  <li
                                    key={`${release.version}-${entry.pr_number ?? "init"}`}
                                    className="flex flex-wrap items-start justify-between gap-3 px-5 py-2.5 text-[12.5px] transition-colors hover:bg-[var(--bg-canvas)]/70"
                                  >
                                    <div className="flex min-w-0 flex-1 items-start gap-2.5">
                                      <div className="mt-0.5 shrink-0">
                                        <PrPillLink prNumber={entry.pr_number} url={entry.url} />
                                      </div>
                                      <div className="min-w-0">
                                        <div className="flex flex-wrap items-center gap-2">
                                          <span className="font-medium text-[var(--ink-primary)]">
                                            {entry.title}
                                          </span>
                                          <CategoryBadge category={entry.category} />
                                          <FeatureLinkChips links={entry.links} />
                                        </div>
                                        <p className="mt-0.5 text-[12px] text-[var(--ink-muted)]">
                                          {entry.summary}
                                        </p>
                                      </div>
                                    </div>
                                    <div className="flex shrink-0 items-center gap-2.5 text-[11.5px] text-[var(--ink-muted)]">
                                      <a
                                        href={githubUserUrl(entry.author)}
                                        target="_blank"
                                        rel="noopener noreferrer"
                                        className="font-mono hover:text-[var(--ink-primary)] hover:underline"
                                      >
                                        @{entry.author}
                                      </a>
                                      <span className="tabular">{entry.date}</span>
                                    </div>
                                  </li>
                                ))}
                              </ul>
                            )}
                          </div>
                        </SectionCard>
                      </article>
                    );
                  })
                )}
              </div>
            </div>
          </PageContainer>
        </>
      )}

      {data && viewMode === "prs" && (
        <>
          <TableSectionHeader
            title="All merged pull requests"
            count={
              isFiltering
                ? `${flatPrRows.length} of ${data.total_prs}`
                : flatPrRows.length
            }
            description="Complete chronological log of released and post-release pull requests merged into main."
          />
          {filterBar}
          <div className="overflow-x-auto bg-[var(--bg-surface)]">
            <table className="w-full min-w-[760px] border-collapse text-left">
              <thead>
                <tr className={tableHeaderRowCls}>
                  <th className="w-[88px] py-2.5 pl-6 pr-3">PR</th>
                  <th className="w-[92px] px-3 py-2.5">Version</th>
                  <th className="w-[116px] px-3 py-2.5">Category</th>
                  <th className="px-3 py-2.5">Change</th>
                  <th className="w-[128px] px-3 py-2.5">Author</th>
                  <th className="w-[112px] py-2.5 pl-3 pr-6 text-right">Merged</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[var(--border-hairline)]">
                {flatPrRows.length === 0 ? (
                  <tr>
                    <td colSpan={6} className="p-0">
                      <EmptyState
                        title="No pull requests match your current filter"
                        description="Try clearing the search box or switching back to all categories."
                        action={
                          isFiltering ? (
                            <button
                              type="button"
                              onClick={clearFilters}
                              className={buttonSecondaryCls}
                            >
                              Clear filters
                            </button>
                          ) : undefined
                        }
                      />
                    </td>
                  </tr>
                ) : (
                  pagedPrRows.map((row) => (
                    <tr
                      key={`${row.version}-${row.pr_number ?? "init"}`}
                      className={tableRowHoverCls}
                    >
                      <td className="whitespace-nowrap py-2.5 pl-6 pr-3 align-top">
                        <PrPillLink prNumber={row.pr_number} url={row.url} />
                      </td>
                      <td className="whitespace-nowrap px-3 py-2.5 align-top">
                        <span
                          className={`inline-flex rounded px-1.5 py-0.5 font-mono text-[11px] font-semibold ${
                            row.isUnreleased
                              ? "bg-[var(--accent-soft)] text-[var(--accent-ink)]"
                              : "bg-[var(--bg-subtle)] text-[var(--ink-secondary)]"
                          }`}
                        >
                          {row.version}
                        </span>
                      </td>
                      <td className="whitespace-nowrap px-3 py-2.5 align-top">
                        <CategoryBadge category={row.category} />
                      </td>
                      <td className="px-3 py-2.5 align-top">
                        <div className="flex flex-wrap items-center gap-2">
                          <span className="text-[13px] font-medium text-[var(--ink-primary)]">
                            {row.title}
                          </span>
                          <FeatureLinkChips links={row.links} />
                        </div>
                        <div className="mt-0.5 text-[12px] text-[var(--ink-muted)]">
                          {row.summary}
                        </div>
                      </td>
                      <td className="whitespace-nowrap px-3 py-2.5 align-top font-mono text-[12px] text-[var(--ink-secondary)]">
                        <a
                          href={githubUserUrl(row.author)}
                          target="_blank"
                          rel="noopener noreferrer"
                          className="hover:text-[var(--ink-primary)] hover:underline"
                        >
                          @{row.author}
                        </a>
                      </td>
                      <td className="tabular whitespace-nowrap py-2.5 pl-3 pr-6 text-right align-top text-[12px] text-[var(--ink-muted)]">
                        {row.date}
                      </td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
            {flatPrRows.length > prsPageSize && (
              <Pagination
                page={safePrsPage}
                pageSize={prsPageSize}
                total={flatPrRows.length}
                pageSizeOptions={[25, 50, 100]}
                itemLabel="PRs"
                onPageChange={setPrsPage}
                onPageSizeChange={(next) => {
                  setPrsPageSize(next);
                  setPrsPage(1);
                }}
              />
            )}
          </div>
        </>
      )}
    </div>
  );
}
