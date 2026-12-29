"use client";

import {
  Check,
  Download,
  ExternalLink,
  FolderGit2,
  GitPullRequest,
  Link2,
  Play,
  Radar,
  RefreshCw,
  ShieldAlert,
  Terminal,
} from "lucide-react";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";

import {
  ActiveAuditRunsBanner,
  AttackSurfaceTab,
  AuditFindingDrawer,
  AuditFixPacksStrip,
  AuditReposTab,
  AutofixJobsTab,
  buildMcpPromptForBundle,
  buildMcpPromptForFinding,
  buildMcpPromptForSelection,
  type SelectedBundleFilter,
} from "@/components/audit-dashboard";
import { useAuth } from "@/components/auth-context";
import { DashboardSkeleton, RevalidatingPill } from "@/components/loading";
import {
  ReachabilityBadge,
  RestrictedBadge,
  SeverityBadge,
  StatusBadge,
  VerificationBadge,
} from "@/components/severity-badge";
import {
  buttonPrimaryCls,
  buttonPrimarySmCls,
  buttonSecondaryCls,
  buttonSecondarySmCls,
  Checkbox,
  EmptyState,
  ErrorBanner,
  kpiStripCellCls,
  PageHeader,
  PageTabs,
  Pagination,
  SearchInput,
  SegmentedControl,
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
  formatInt,
  getCachedApiEntry,
  isAbortError,
  safeGithubUrl,
  setCachedApiData,
  shortRepo,
} from "@/lib/api";
import {
  formatLocalDateTime,
  formatLocalDateTimeFull,
} from "@/lib/time";
import { useAdaptivePoll, useDebouncedValue } from "@/lib/use-live-poll";
import type {
  AttackSurfaceOverviewResponse,
  AuditAutofixJobItem,
  AuditCadence,
  AuditFindingItem,
  AuditFindingsResponse,
  AuditOverviewResponse,
  AuditRunItem,
  AutofixMode,
  DeepAuditMode,
} from "@/lib/types";

export type SecurityView = "findings" | "surface" | "autofix" | "repos";
type SecurityCategoryTab = "all" | "appsec" | "dep_vuln" | "dep_outdated" | "sast_secret";

const VALID_VIEWS: ReadonlySet<string> = new Set(["findings", "surface", "autofix", "repos"]);
const VALID_SEVERITIES: ReadonlySet<string> = new Set(["P0", "P1", "P2"]);
const VALID_REACHABILITIES: ReadonlySet<string> = new Set([
  "reachable",
  "needs_review",
  "unlikely",
  "dev_only",
]);
const VALID_VERIFICATIONS: ReadonlySet<string> = new Set([
  "reproduced_in_test",
  "code_verified",
  "static_only",
]);
const VALID_STATUSES: ReadonlySet<string> = new Set([
  "active",
  "open",
  "claimed",
  "in_pr",
  "snoozed",
  "resolved",
  "dismissed",
]);
const VALID_PAGE_SIZES: ReadonlySet<number> = new Set([10, 25, 50, 100]);
const DEFAULT_PAGE_SIZE = 25;

const VIEW_TO_PATH: Record<SecurityView, string> = {
  findings: "/security",
  surface: "/security/attack-surface",
  autofix: "/security/auto-prs",
  repos: "/security/repos",
};

function parseViewFromLocation(
  pathname: string,
  sp: URLSearchParams,
  fallback: SecurityView
): SecurityView {
  const normPath = pathname.replace(/\/+$/, "").toLowerCase();
  if (normPath === "/security/attack-surface" || normPath === "/security/surface") {
    return "surface";
  }
  if (normPath === "/security/auto-prs" || normPath === "/security/autofix") {
    return "autofix";
  }
  if (normPath === "/security/repos" || normPath === "/security/repositories") {
    return "repos";
  }
  if (normPath === "/security/findings") {
    return "findings";
  }
  const rawTab = (sp.get("tab") || sp.get("view") || "").trim().toLowerCase();
  if (rawTab === "attack-surface" || rawTab === "attack_surface" || rawTab === "surface") {
    return "surface";
  }
  if (rawTab === "auto-prs" || rawTab === "autofix") {
    return "autofix";
  }
  if (rawTab === "repos" || rawTab === "repositories") {
    return "repos";
  }
  if (rawTab === "findings") {
    return "findings";
  }
  if (rawTab && VALID_VIEWS.has(rawTab)) {
    return rawTab as SecurityView;
  }
  return fallback;
}

function parseCategoryParam(raw: string | null): SecurityCategoryTab {
  const v = (raw || "").trim().toLowerCase();
  if (v === "attack_surface" || v === "attack-surface" || v === "appsec") return "appsec";
  if (v === "dep_vuln" || v === "cves" || v === "cve") return "dep_vuln";
  if (v === "dep_outdated" || v === "outdated") return "dep_outdated";
  if (v === "sast_secret" || v === "sast") return "sast_secret";
  return "all";
}

function serializeCategoryParam(cat: SecurityCategoryTab): string | null {
  if (cat === "all") return null;
  if (cat === "appsec") return "attack_surface";
  return cat;
}

function buildSecurityUrl(state: {
  view: SecurityView;
  repo: string;
  category: SecurityCategoryTab;
  severity: string;
  reachability: string;
  verification: string;
  status: string;
  search: string;
  bundle: SelectedBundleFilter | null;
  pageSize: number;
  offset: number;
  findingId?: number | null;
}): string {
  const pathname = VIEW_TO_PATH[state.view] || "/security";
  const sp = new URLSearchParams();
  if (state.repo) sp.set("repo", state.repo);
  if (state.view === "findings") {
    const catVal = serializeCategoryParam(state.category);
    if (catVal) sp.set("category", catVal);
    if (state.severity) sp.set("severity", state.severity);
    if (state.reachability) sp.set("reachability", state.reachability);
    if (state.verification) sp.set("verification", state.verification);
    if (state.status && state.status !== "active") sp.set("status", state.status);
    if (state.search) sp.set("q", state.search);
    if (state.bundle?.key) {
      sp.set("bundle", state.bundle.key);
      if (state.bundle.repo && state.bundle.repo !== state.repo) {
        sp.set("bundle_repo", state.bundle.repo);
      }
    }
    if (state.pageSize !== DEFAULT_PAGE_SIZE) {
      sp.set("page_size", String(state.pageSize));
    }
    const pageNum = Math.floor(state.offset / state.pageSize) + 1;
    if (pageNum > 1) {
      sp.set("page", String(pageNum));
    }
    if (state.findingId && state.findingId > 0) {
      sp.set("finding", String(state.findingId));
    }
  }
  const qs = sp.toString();
  return qs ? `${pathname}?${qs}` : pathname;
}

export function SecurityAuditPage({
  initialView = "findings",
}: {
  initialView?: SecurityView;
}) {
  const { canEditSettings, refreshAuth } = useAuth();
  const [view, setView] = useState<SecurityView>(initialView);
  const [repoFilter, setRepoFilter] = useState("");
  const [categoryTab, setCategoryTab] = useState<SecurityCategoryTab>("all");
  const [severityFilter, setSeverityFilter] = useState("");
  const [reachFilter, setReachFilter] = useState("");
  const [verificationFilter, setVerificationFilter] = useState("");
  const [statusFilter, setStatusFilter] = useState("active");
  const [bundleFilter, setBundleFilter] = useState<SelectedBundleFilter | null>(null);
  const [search, setSearch] = useState("");
  const debouncedSearch = useDebouncedValue(search.trim(), 250);
  const [pageSize, setPageSize] = useState(DEFAULT_PAGE_SIZE);
  const [offset, setOffset] = useState(0);
  const [urlReady, setUrlReady] = useState(false);

  const hasInitialSearchParams =
    typeof window !== "undefined" && window.location.search.length > 1;
  const hasInitialRepoParam =
    hasInitialSearchParams &&
    Boolean(new URLSearchParams(window.location.search).get("repo")?.trim());

  const [overview, setOverview] = useState<AuditOverviewResponse | null>(() =>
    hasInitialRepoParam
      ? null
      : getCachedApiEntry<AuditOverviewResponse>("/api/audits/security/overview")?.data ?? null
  );
  const [loadingOverview, setLoadingOverview] = useState(
    () =>
      hasInitialRepoParam ||
      !getCachedApiEntry<AuditOverviewResponse>("/api/audits/security/overview")
  );
  const [findingsData, setFindingsData] = useState<AuditFindingsResponse | null>(() =>
    initialView !== "findings" || hasInitialSearchParams
      ? null
      : getCachedApiEntry<AuditFindingsResponse>(
          "/api/audits/security/findings|limit=25|offset=0|status=active"
        )?.data ?? null
  );
  const [loading, setLoading] = useState(
    () =>
      initialView === "findings" &&
      (hasInitialSearchParams ||
        !getCachedApiEntry<AuditFindingsResponse>(
          "/api/audits/security/findings|limit=25|offset=0|status=active"
        ))
  );
  const [selectedFinding, setSelectedFinding] = useState<AuditFindingItem | null>(null);
  const [surfaceData, setSurfaceData] = useState<AttackSurfaceOverviewResponse | null>(() =>
    hasInitialRepoParam
      ? null
      : getCachedApiEntry<AttackSurfaceOverviewResponse>("/api/audits/security/attack-surface")
          ?.data ?? null
  );
  const [loadingSurface, setLoadingSurface] = useState(false);
  const [exportingSarif, setExportingSarif] = useState(false);
  const [selectedIds, setSelectedIds] = useState<Set<number>>(new Set());
  const [scanningRepoId, setScanningRepoId] = useState<number | null>(null);
  const [savingRepoIds, setSavingRepoIds] = useState<Set<number>>(new Set());
  const [autofixKey, setAutofixKey] = useState<string | null>(null);
  const [busyJobId, setBusyJobId] = useState<number | null>(null);
  const [notice, setNotice] = useState<{ kind: "success" | "error"; text: string } | null>(null);
  const [overviewError, setOverviewError] = useState<string | null>(null);
  const [findingsError, setFindingsError] = useState<string | null>(null);
  const [copiedBundle, setCopiedBundle] = useState<string | null>(null);
  const [copiedRowId, setCopiedRowId] = useState<number | null>(null);
  const [copiedBatch, setCopiedBatch] = useState(false);
  const [copiedLink, setCopiedLink] = useState(false);

  const overviewReqIdRef = useRef(0);
  const findingsReqIdRef = useRef(0);
  const surfaceReqIdRef = useRef(0);
  const overviewCtrlRef = useRef<AbortController | null>(null);
  const findingsCtrlRef = useRef<AbortController | null>(null);
  const surfaceCtrlRef = useRef<AbortController | null>(null);
  const mutationEpochRef = useRef(0);
  const savingRepoIdsRef = useRef<Set<number>>(new Set());
  const overviewRef = useRef<AuditOverviewResponse | null>(null);
  overviewRef.current = overview;
  const lastSyncedViewRef = useRef<SecurityView>(initialView);
  const pendingSearchHydrationRef = useRef<string | null>(null);
  const pendingFindingIdRef = useRef<number | null>(null);

  const setRepoSaving = useCallback((id: number, active: boolean) => {
    const nextRef = new Set(savingRepoIdsRef.current);
    if (active) nextRef.add(id);
    else nextRef.delete(id);
    savingRepoIdsRef.current = nextRef;
    setSavingRepoIds(nextRef);
  }, []);

  const selectView = useCallback((next: SecurityView) => {
    setView(next);
  }, []);

  const selectRepo = useCallback((nextRepo: string) => {
    setRepoFilter(nextRepo);
    setBundleFilter(null);
  }, []);

  const applyLocationState = useCallback(() => {
    if (typeof window === "undefined") return;
    const sp = new URLSearchParams(window.location.search);
    const nextView = parseViewFromLocation(window.location.pathname, sp, initialView);
    const nextRepo = (sp.get("repo") || "").trim();
    const nextCategory = parseCategoryParam(sp.get("category"));
    const rawSev = (sp.get("severity") || "").trim().toUpperCase();
    const nextSeverity = VALID_SEVERITIES.has(rawSev) ? rawSev : "";
    const rawReach = (sp.get("reachability") || "").trim().toLowerCase();
    const nextReach = VALID_REACHABILITIES.has(rawReach) ? rawReach : "";
    const rawVer = (sp.get("verification") || sp.get("verification_status") || "")
      .trim()
      .toLowerCase();
    const nextVer = VALID_VERIFICATIONS.has(rawVer) ? rawVer : "";
    const rawStatus = (sp.get("status") || "active").trim().toLowerCase();
    const nextStatus = VALID_STATUSES.has(rawStatus) ? rawStatus : "active";
    const nextSearch = (sp.get("q") || sp.get("search") || "").trim();
    const rawBundleKey = (sp.get("bundle") || sp.get("bundle_key") || "").trim();
    const rawBundleRepo = (sp.get("bundle_repo") || "").trim();
    const nextBundle: SelectedBundleFilter | null = rawBundleKey
      ? { key: rawBundleKey, repo: rawBundleRepo || nextRepo }
      : null;
    const rawPageSize = Number(sp.get("page_size") || DEFAULT_PAGE_SIZE);
    const nextPageSize = VALID_PAGE_SIZES.has(rawPageSize) ? rawPageSize : DEFAULT_PAGE_SIZE;
    const rawPage = Number(sp.get("page") || 1);
    const nextPage = Number.isFinite(rawPage) && rawPage >= 1 ? Math.floor(rawPage) : 1;
    const nextOffset = (nextPage - 1) * nextPageSize;
    const rawFindingId = Number(sp.get("finding") || 0);
    pendingFindingIdRef.current =
      Number.isInteger(rawFindingId) && rawFindingId > 0 ? rawFindingId : null;
    if (pendingFindingIdRef.current === null) {
      setSelectedFinding(null);
    }

    prevFilterSigRef.current = `${nextRepo}|${nextCategory}|${nextSeverity}|${nextReach}|${nextVer}|${nextStatus}|${nextBundle?.repo ?? ""}:${nextBundle?.key ?? ""}|${nextSearch}|${nextPageSize}`;
    pendingSearchHydrationRef.current = nextSearch || null;
    lastSyncedViewRef.current = nextView;

    setView(nextView);
    if (nextView !== "findings") {
      setLoading(false);
    }
    setRepoFilter(nextRepo);
    setCategoryTab(nextCategory);
    setSeverityFilter(nextSeverity);
    setReachFilter(nextReach);
    setVerificationFilter(nextVer);
    setStatusFilter(nextStatus);
    setBundleFilter(nextBundle);
    setSearch(nextSearch);
    setPageSize(nextPageSize);
    setOffset(nextOffset);
  }, [initialView]);

  useEffect(() => {
    applyLocationState();
    setUrlReady(true);
    void refreshAuth();

    const onPopState = () => {
      applyLocationState();
    };
    window.addEventListener("popstate", onPopState);
    return () => {
      window.removeEventListener("popstate", onPopState);
      overviewCtrlRef.current?.abort();
      findingsCtrlRef.current?.abort();
      surfaceCtrlRef.current?.abort();
    };
  }, [applyLocationState, refreshAuth]);

  const handleForbidden = useCallback(
    (err: unknown) => {
      if (err instanceof ApiError && err.status === 403) {
        void refreshAuth({ force: true });
      }
    },
    [refreshAuth]
  );

  const loadOverview = useCallback(
    async (opts?: { silent?: boolean; signal?: AbortSignal; force?: boolean }) => {
      const startEpoch = mutationEpochRef.current;
      let ctrl: AbortController | null = null;
      if (!opts?.signal) {
        overviewCtrlRef.current?.abort();
        ctrl = new AbortController();
        overviewCtrlRef.current = ctrl;
      }
      const effectiveSignal = opts?.signal ?? ctrl!.signal;
      const reqId = ++overviewReqIdRef.current;
      const isDefaultOverview = !repoFilter;
      const cachedOv = isDefaultOverview
        ? getCachedApiEntry<AuditOverviewResponse>("/api/audits/security/overview")
        : null;
      if (!opts?.silent && (opts?.force || !cachedOv)) setLoadingOverview(true);
      if (!opts?.silent) setOverviewError(null);
      try {
        const qs = repoFilter ? `?repo=${encodeURIComponent(repoFilter)}` : "";
        const res =
          isDefaultOverview && !opts?.silent && !opts?.signal && !opts?.force
            ? await apiFetchCached<AuditOverviewResponse>(
                "/api/audits/security/overview",
                "/api/audits/security/overview",
                { freshMs: 30_000 }
              )
            : await apiFetch<AuditOverviewResponse>(`/api/audits/security/overview${qs}`, {
                signal: effectiveSignal,
                timeoutMs: opts?.silent ? 12_000 : 20_000,
              });
        if (effectiveSignal.aborted || reqId !== overviewReqIdRef.current) return;
        if (opts?.silent && startEpoch !== mutationEpochRef.current) return;
        if (isDefaultOverview && (opts?.silent || opts?.signal || opts?.force)) {
          setCachedApiData("/api/audits/security/overview", res);
        }
        setOverview(res);
        setOverviewError(null);
      } catch (err) {
        if (isAbortError(err) || effectiveSignal.aborted) return;
        if (!opts?.silent) {
          setOverviewError(
            err instanceof ApiError ? err.detail : "Could not load security audit overview."
          );
        }
      } finally {
        if (ctrl && overviewCtrlRef.current === ctrl) {
          overviewCtrlRef.current = null;
        }
        if (!effectiveSignal.aborted && reqId === overviewReqIdRef.current && !opts?.silent) {
          setLoadingOverview(false);
        }
      }
    },
    [repoFilter]
  );

  const loadFindings = useCallback(
    async (opts?: { silent?: boolean; signal?: AbortSignal; force?: boolean }) => {
      const startEpoch = mutationEpochRef.current;
      let ctrl: AbortController | null = null;
      if (!opts?.signal) {
        findingsCtrlRef.current?.abort();
        ctrl = new AbortController();
        findingsCtrlRef.current = ctrl;
      }
      const effectiveSignal = opts?.signal ?? ctrl!.signal;
      const reqId = ++findingsReqIdRef.current;
      const isDefaultFindings =
        !repoFilter &&
        categoryTab === "all" &&
        !severityFilter &&
        !reachFilter &&
        !verificationFilter &&
        statusFilter === "active" &&
        !bundleFilter &&
        !debouncedSearch &&
        offset === 0 &&
        pageSize === DEFAULT_PAGE_SIZE;
      const DEFAULT_FINDINGS_KEY =
        "/api/audits/security/findings|limit=25|offset=0|status=active";
      const cachedFindings = isDefaultFindings
        ? getCachedApiEntry<AuditFindingsResponse>(DEFAULT_FINDINGS_KEY)
        : null;
      if (!opts?.silent && (opts?.force || !cachedFindings)) setLoading(true);
      if (!opts?.silent) setFindingsError(null);
      try {
        const sp = new URLSearchParams({
          limit: String(pageSize),
          offset: String(offset),
          status: statusFilter,
        });
        const effectiveRepo = repoFilter || bundleFilter?.repo || "";
        if (effectiveRepo) sp.set("repo", effectiveRepo);
        if (severityFilter) sp.set("severity", severityFilter);
        if (reachFilter) sp.set("reachability", reachFilter);
        if (verificationFilter) sp.set("verification_status", verificationFilter);
        if (bundleFilter) sp.set("bundle_key", bundleFilter.key);
        if (debouncedSearch) sp.set("search", debouncedSearch);
        if (categoryTab === "sast_secret") {
          sp.set("category", "sast,secret,ci_security");
        } else if (categoryTab !== "all") {
          sp.set("category", categoryTab);
        }
        const res =
          isDefaultFindings && !opts?.silent && !opts?.signal && !opts?.force
            ? await apiFetchCached<AuditFindingsResponse>(
                DEFAULT_FINDINGS_KEY,
                `/api/audits/security/findings?${sp.toString()}`,
                { freshMs: 30_000 }
              )
            : await apiFetch<AuditFindingsResponse>(
                `/api/audits/security/findings?${sp.toString()}`,
                {
                  signal: effectiveSignal,
                  timeoutMs: opts?.silent ? 12_000 : 20_000,
                }
              );
        if (effectiveSignal.aborted || reqId !== findingsReqIdRef.current) return;
        if (opts?.silent && startEpoch !== mutationEpochRef.current) return;
        if (isDefaultFindings && (opts?.silent || opts?.signal || opts?.force)) {
          setCachedApiData(DEFAULT_FINDINGS_KEY, res);
        }
        setFindingsData(res);
        setFindingsError(null);
        const pendingFid = pendingFindingIdRef.current;
        if (pendingFid !== null) {
          const hit = res.items.find((item) => item.id === pendingFid) ?? null;
          pendingFindingIdRef.current = null;
          if (hit) {
            setSelectedFinding(hit);
          }
        } else {
          setSelectedFinding((prev) =>
            prev ? res.items.find((item) => item.id === prev.id) ?? prev : null
          );
        }
      } catch (err) {
        if (isAbortError(err) || effectiveSignal.aborted || reqId !== findingsReqIdRef.current) return;
        if (!opts?.silent) {
          setFindingsError(
            err instanceof ApiError ? err.detail : "Could not load security findings."
          );
        }
      } finally {
        if (ctrl && findingsCtrlRef.current === ctrl) {
          findingsCtrlRef.current = null;
        }
        if (!effectiveSignal.aborted && reqId === findingsReqIdRef.current && !opts?.silent) {
          setLoading(false);
        }
      }
    },
    [repoFilter, categoryTab, severityFilter, reachFilter, verificationFilter, statusFilter, bundleFilter, debouncedSearch, offset, pageSize]
  );

  const loadAttackSurface = useCallback(
    async (opts?: { force?: boolean; silent?: boolean; signal?: AbortSignal }) => {
      let ctrl: AbortController | null = null;
      if (!opts?.signal) {
        surfaceCtrlRef.current?.abort();
        ctrl = new AbortController();
        surfaceCtrlRef.current = ctrl;
      }
      const effectiveSignal = opts?.signal ?? ctrl!.signal;
      const reqId = ++surfaceReqIdRef.current;
      if (!opts?.silent) setLoadingSurface(true);
      try {
        const qs = repoFilter ? `?repo=${encodeURIComponent(repoFilter)}` : "";
        const res =
          !repoFilter && !opts?.force && !opts?.silent && !opts?.signal
            ? await apiFetchCached<AttackSurfaceOverviewResponse>(
                "/api/audits/security/attack-surface",
                "/api/audits/security/attack-surface",
                { freshMs: 30_000 }
              )
            : await apiFetch<AttackSurfaceOverviewResponse>(
                `/api/audits/security/attack-surface${qs}`,
                {
                  signal: effectiveSignal,
                  timeoutMs: opts?.silent ? 12_000 : 20_000,
                }
              );
        if (effectiveSignal.aborted || reqId !== surfaceReqIdRef.current) return;
        if (!repoFilter) {
          setCachedApiData("/api/audits/security/attack-surface", res);
        }
        setSurfaceData(res);
      } catch (err) {
        if (isAbortError(err) || effectiveSignal.aborted || reqId !== surfaceReqIdRef.current) return;
        if (!opts?.silent) {
          setNotice({
            kind: "error",
            text:
              err instanceof ApiError
                ? err.detail
                : "Could not load attack-surface inventory.",
          });
        }
      } finally {
        if (ctrl && surfaceCtrlRef.current === ctrl) {
          surfaceCtrlRef.current = null;
        }
        if (!effectiveSignal.aborted && reqId === surfaceReqIdRef.current && !opts?.silent) {
          setLoadingSurface(false);
        }
      }
    },
    [repoFilter]
  );

  const prevFilterSigRef = useRef<string | null>(null);
  const isSearchHydrating =
    pendingSearchHydrationRef.current !== null &&
    search.trim() === pendingSearchHydrationRef.current &&
    debouncedSearch !== pendingSearchHydrationRef.current;
  const filterSig = `${repoFilter}|${categoryTab}|${severityFilter}|${reachFilter}|${verificationFilter}|${statusFilter}|${bundleFilter?.repo ?? ""}:${bundleFilter?.key ?? ""}|${debouncedSearch}|${pageSize}`;
  const isFilterOffsetResetPending =
    urlReady &&
    !isSearchHydrating &&
    prevFilterSigRef.current !== null &&
    prevFilterSigRef.current !== filterSig &&
    offset !== 0;

  useEffect(() => {
    if (
      pendingSearchHydrationRef.current !== null &&
      (debouncedSearch === pendingSearchHydrationRef.current ||
        search.trim() !== pendingSearchHydrationRef.current)
    ) {
      pendingSearchHydrationRef.current = null;
    }
  }, [search, debouncedSearch]);

  useEffect(() => {
    if (!urlReady || isSearchHydrating) return;
    if (prevFilterSigRef.current !== null && prevFilterSigRef.current !== filterSig) {
      setOffset(0);
      setSelectedIds(new Set());
    }
    prevFilterSigRef.current = filterSig;
  }, [urlReady, isSearchHydrating, filterSig]);

  // Normalize short ?repo=roe-main URL params to canonical owner/name once overview loads.
  useEffect(() => {
    if (!repoFilter || repoFilter.includes("/") || !overview) return;
    const allRepos =
      overview.all_repositories && overview.all_repositories.length > 0
        ? overview.all_repositories
        : overview.repositories || [];
    const want = repoFilter.toLowerCase();
    const match = allRepos.find(
      (r) =>
        r.full_name.toLowerCase() === want || shortRepo(r.full_name).toLowerCase() === want
    );
    if (match && match.full_name !== repoFilter) {
      const nextBundle =
        bundleFilter && bundleFilter.repo.toLowerCase() === want
          ? { ...bundleFilter, repo: match.full_name }
          : bundleFilter;
      const effectiveSearch = pendingSearchHydrationRef.current ?? debouncedSearch;
      prevFilterSigRef.current = `${match.full_name}|${categoryTab}|${severityFilter}|${reachFilter}|${verificationFilter}|${statusFilter}|${nextBundle?.repo ?? ""}:${nextBundle?.key ?? ""}|${effectiveSearch}|${pageSize}`;
      if (nextBundle !== bundleFilter) {
        setBundleFilter(nextBundle);
      }
      setRepoFilter(match.full_name);
    }
  }, [
    repoFilter,
    overview,
    bundleFilter,
    categoryTab,
    severityFilter,
    reachFilter,
    verificationFilter,
    statusFilter,
    debouncedSearch,
    pageSize,
  ]);

  // Keep browser URL path & query parameters synchronized with active tab + all filters.
  useEffect(() => {
    if (!urlReady || isSearchHydrating || typeof window === "undefined") return;
    if (search.trim() !== debouncedSearch) return;
    const nextRelative = buildSecurityUrl({
      view,
      repo: repoFilter,
      category: categoryTab,
      severity: severityFilter,
      reachability: reachFilter,
      verification: verificationFilter,
      status: statusFilter,
      search: debouncedSearch,
      bundle: bundleFilter,
      pageSize,
      offset,
      findingId: selectedFinding?.id ?? pendingFindingIdRef.current,
    });
    const currentRelative = window.location.pathname + window.location.search;
    if (nextRelative !== currentRelative) {
      const targetUrl = nextRelative + window.location.hash;
      if (lastSyncedViewRef.current !== view) {
        window.history.pushState(null, "", targetUrl);
      } else {
        window.history.replaceState(null, "", targetUrl);
      }
    }
    lastSyncedViewRef.current = view;
  }, [
    urlReady,
    isSearchHydrating,
    view,
    repoFilter,
    categoryTab,
    severityFilter,
    reachFilter,
    verificationFilter,
    statusFilter,
    search,
    debouncedSearch,
    bundleFilter,
    pageSize,
    offset,
    selectedFinding,
  ]);

  useEffect(() => {
    setSelectedIds(new Set());
  }, [offset]);

  useEffect(() => {
    if (!urlReady) return;
    void loadOverview();
  }, [urlReady, loadOverview]);

  useEffect(() => {
    if (!urlReady || view !== "findings" || isSearchHydrating || isFilterOffsetResetPending) return;
    void loadFindings();
  }, [urlReady, view, isSearchHydrating, isFilterOffsetResetPending, loadFindings]);

  useEffect(() => {
    if (!urlReady || view !== "surface") return;
    void loadAttackSurface();
  }, [urlReady, view, loadAttackSurface]);

  const activeRuns = useMemo(() => {
    const byId = new Map<number, AuditRunItem>();
    for (const r of overview?.repositories || []) {
      const lr = r.latest_run;
      if (lr && (lr.status === "queued" || lr.status === "running")) {
        byId.set(lr.id, lr);
      }
    }
    for (const r of overview?.recent_runs || []) {
      if (r.status === "queued" || r.status === "running") {
        byId.set(r.id, r);
      }
    }
    return Array.from(byId.values()).sort((a, b) => {
      if (a.status !== b.status) return a.status === "running" ? -1 : 1;
      return b.id - a.id;
    });
  }, [overview]);

  const activeRunsByRepoId = useMemo(() => {
    const map = new Map<number, AuditRunItem>();
    for (const run of activeRuns) {
      if (!map.has(run.repo_id)) map.set(run.repo_id, run);
    }
    return map;
  }, [activeRuns]);

  const hasActiveRun = activeRuns.length > 0;
  const prevHasActiveRunRef = useRef(false);

  useEffect(() => {
    if (prevHasActiveRunRef.current && !hasActiveRun && urlReady) {
      if (view === "findings") {
        void loadFindings({ force: true });
      } else if (view === "surface") {
        void loadAttackSurface({ force: true });
      }
    }
    prevHasActiveRunRef.current = hasActiveRun;
  }, [hasActiveRun, urlReady, view, loadFindings, loadAttackSurface]);

  const hasActiveAutofix = useMemo(
    () =>
      (overview?.autofix_jobs || []).some(
        (j) => j.status === "queued" || j.status === "running" || j.status === "awaiting_gates"
      ),
    [overview]
  );

  useAdaptivePoll({
    enabled: urlReady && (hasActiveRun || hasActiveAutofix),
    paused:
      savingRepoIds.size > 0 ||
      scanningRepoId !== null ||
      autofixKey !== null ||
      busyJobId !== null,
    intervalMs: hasActiveRun ? 5_000 : 15_000,
    idleIntervalMs: 30_000,
    minFocusGapMs: 3_000,
    onPoll: async (signal) => {
      if (view === "findings") {
        await Promise.all([
          loadOverview({ silent: true, signal }),
          loadFindings({ silent: true, signal }),
        ]);
      } else {
        await loadOverview({ silent: true, signal });
      }
    },
  });

  const repoAutofixMode = useMemo(() => {
    const map = new Map<string, AutofixMode>();
    for (const r of overview?.repositories || []) {
      map.set(r.full_name, r.autofix_mode || "manual");
    }
    return map;
  }, [overview]);

  const triggerScan = async (
    repoId: number,
    fullName: string,
    scanMode: "auto" | "standard" | "deep" = "auto"
  ) => {
    if (!canEditSettings) return;
    mutationEpochRef.current += 1;
    setScanningRepoId(repoId);
    setNotice(null);
    try {
      const res = await apiFetch<{ status: string }>("/api/audits/security/scan", {
        method: "POST",
        body: JSON.stringify({ repo_id: repoId, scan_mode: scanMode }),
      });
      const label = scanMode === "deep" ? "attack-surface scan" : "security scan";
      setNotice({
        kind: "success",
        text:
          res.status === "already_queued"
            ? `Security scan already queued for ${shortRepo(fullName)}`
            : `Queued ${label} for ${shortRepo(fullName)}`,
      });
      await loadOverview({ force: true });
      if (view === "surface") {
        void loadAttackSurface({ force: true });
      }
    } catch (err) {
      handleForbidden(err);
      setNotice({
        kind: "error",
        text: err instanceof ApiError ? err.detail : "Could not queue security scan.",
      });
    } finally {
      setScanningRepoId(null);
    }
  };

  const triggerDeepScan = async (repoId: number, fullName: string) => {
    await triggerScan(repoId, fullName, "deep");
  };

  const exportSarif = async () => {
    if (!canEditSettings || exportingSarif) return;
    setExportingSarif(true);
    setNotice(null);
    try {
      const sp = new URLSearchParams({ status: statusFilter || "active" });
      if (repoFilter) sp.set("repo", repoFilter);
      const sarif = await apiFetch<Record<string, unknown>>(
        `/api/audits/security/sarif?${sp.toString()}`
      );
      const blob = new Blob([JSON.stringify(sarif, null, 2)], {
        type: "application/sarif+json",
      });
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = repoFilter
        ? `bisect-security-${shortRepo(repoFilter).replace(/[^a-z0-9._-]+/gi, "-")}.sarif.json`
        : "bisect-security.sarif.json";
      document.body.appendChild(a);
      a.click();
      a.remove();
      URL.revokeObjectURL(url);
      setNotice({ kind: "success", text: "Downloaded SARIF 2.1.0 security report" });
    } catch (err) {
      handleForbidden(err);
      setNotice({
        kind: "error",
        text: err instanceof ApiError ? err.detail : "Could not export SARIF report.",
      });
    } finally {
      setExportingSarif(false);
    }
  };

  const updateRepoCadence = useCallback(
    async (repoId: number, cadence: AuditCadence) => {
      if (!canEditSettings) return;
      mutationEpochRef.current += 1;
      setRepoSaving(repoId, true);
      setNotice(null);
      const previousCadence = overviewRef.current?.repositories.find(
        (r) => r.id === repoId
      )?.cadence;
      setOverview((prev) => {
        if (!prev) return prev;
        const nextRepos = prev.repositories.map((r) =>
          r.id === repoId ? { ...r, cadence } : r
        );
        return {
          ...prev,
          repositories: nextRepos,
          kpis: {
            ...prev.kpis,
            enabled_repos: nextRepos.filter((r) => r.cadence !== "off").length,
          },
        };
      });
      try {
        const res = await apiFetch<{ security_audit_cadence?: AuditCadence }>(
          `/api/settings/repos/${repoId}`,
          {
            method: "PATCH",
            body: JSON.stringify({ security_audit_cadence: cadence }),
          }
        );
        const appliedCadence = res.security_audit_cadence ?? cadence;
        setOverview((prev) => {
          if (!prev) return prev;
          const nextRepos = prev.repositories.map((r) =>
            r.id === repoId ? { ...r, cadence: appliedCadence } : r
          );
          return {
            ...prev,
            repositories: nextRepos,
            kpis: {
              ...prev.kpis,
              enabled_repos: nextRepos.filter((r) => r.cadence !== "off").length,
            },
          };
        });
        setNotice({ kind: "success", text: `Updated security schedule to ${appliedCadence}` });
      } catch (err) {
        handleForbidden(err);
        if (previousCadence !== undefined) {
          const rollbackCadence = previousCadence;
          setOverview((prev) => {
            if (!prev) return prev;
            const nextRepos = prev.repositories.map((r) =>
              r.id === repoId ? { ...r, cadence: rollbackCadence } : r
            );
            return {
              ...prev,
              repositories: nextRepos,
              kpis: {
                ...prev.kpis,
                enabled_repos: nextRepos.filter((r) => r.cadence !== "off").length,
              },
            };
          });
        }
        if (savingRepoIdsRef.current.size <= 1) {
          await loadOverview({ silent: true });
        }
        setNotice({
          kind: "error",
          text: err instanceof ApiError ? err.detail : "Could not update schedule.",
        });
      } finally {
        setRepoSaving(repoId, false);
      }
    },
    [canEditSettings, handleForbidden, loadOverview, setRepoSaving]
  );

  const updateRepoAutofixMode = useCallback(
    async (repoId: number, mode: AutofixMode) => {
      if (!canEditSettings) return;
      mutationEpochRef.current += 1;
      setRepoSaving(repoId, true);
      setNotice(null);
      const previousMode = overviewRef.current?.repositories.find(
        (r) => r.id === repoId
      )?.autofix_mode;
      setOverview((prev) =>
        prev
          ? {
              ...prev,
              repositories: prev.repositories.map((r) =>
                r.id === repoId ? { ...r, autofix_mode: mode } : r
              ),
            }
          : prev
      );
      try {
        const res = await apiFetch<{ security_autofix_mode?: AutofixMode }>(
          `/api/settings/repos/${repoId}`,
          {
            method: "PATCH",
            body: JSON.stringify({ security_autofix_mode: mode }),
          }
        );
        const appliedMode = res.security_autofix_mode ?? mode;
        setOverview((prev) =>
          prev
            ? {
                ...prev,
                repositories: prev.repositories.map((r) =>
                  r.id === repoId ? { ...r, autofix_mode: appliedMode } : r
                ),
              }
            : prev
        );
        setNotice({ kind: "success", text: `Updated security Auto-PR mode to ${appliedMode}` });
      } catch (err) {
        handleForbidden(err);
        if (previousMode !== undefined) {
          const rollbackMode = previousMode;
          setOverview((prev) =>
            prev
              ? {
                  ...prev,
                  repositories: prev.repositories.map((r) =>
                    r.id === repoId ? { ...r, autofix_mode: rollbackMode } : r
                  ),
                }
              : prev
          );
        }
        if (savingRepoIdsRef.current.size <= 1) {
          await loadOverview({ silent: true });
        }
        setNotice({
          kind: "error",
          text: err instanceof ApiError ? err.detail : "Could not update Auto-PR mode.",
        });
      } finally {
        setRepoSaving(repoId, false);
      }
    },
    [canEditSettings, handleForbidden, loadOverview, setRepoSaving]
  );

  const updateRepoDeepAuditMode = useCallback(
    async (repoId: number, mode: DeepAuditMode) => {
      if (!canEditSettings) return;
      mutationEpochRef.current += 1;
      setRepoSaving(repoId, true);
      setNotice(null);
      const previousMode = overviewRef.current?.repositories.find(
        (r) => r.id === repoId
      )?.deep_audit_mode;
      setOverview((prev) =>
        prev
          ? {
              ...prev,
              repositories: prev.repositories.map((r) =>
                r.id === repoId ? { ...r, deep_audit_mode: mode } : r
              ),
            }
          : prev
      );
      try {
        const res = await apiFetch<{ security_deep_audit_mode?: DeepAuditMode }>(
          `/api/settings/repos/${repoId}`,
          {
            method: "PATCH",
            body: JSON.stringify({ security_deep_audit_mode: mode }),
          }
        );
        const applied = res.security_deep_audit_mode ?? mode;
        setOverview((prev) =>
          prev
            ? {
                ...prev,
                repositories: prev.repositories.map((r) =>
                  r.id === repoId ? { ...r, deep_audit_mode: applied } : r
                ),
              }
            : prev
        );
        setNotice({ kind: "success", text: `Updated Attack Surface scan mode to ${applied}` });
      } catch (err) {
        handleForbidden(err);
        if (previousMode !== undefined) {
          setOverview((prev) =>
            prev
              ? {
                  ...prev,
                  repositories: prev.repositories.map((r) =>
                    r.id === repoId ? { ...r, deep_audit_mode: previousMode } : r
                  ),
                }
              : prev
          );
        }
        setNotice({
          kind: "error",
          text: err instanceof ApiError ? err.detail : "Could not update Attack Surface scan mode.",
        });
      } finally {
        setRepoSaving(repoId, false);
      }
    },
    [canEditSettings, handleForbidden, setRepoSaving]
  );

  const updateRepoSandboxVerify = useCallback(
    async (repoId: number, enabled: boolean) => {
      if (!canEditSettings) return;
      mutationEpochRef.current += 1;
      setRepoSaving(repoId, true);
      setNotice(null);
      const previous = overviewRef.current?.repositories.find(
        (r) => r.id === repoId
      )?.sandbox_verify;
      setOverview((prev) =>
        prev
          ? {
              ...prev,
              repositories: prev.repositories.map((r) =>
                r.id === repoId ? { ...r, sandbox_verify: enabled } : r
              ),
            }
          : prev
      );
      try {
        const res = await apiFetch<{ security_sandbox_verify?: boolean }>(
          `/api/settings/repos/${repoId}`,
          {
            method: "PATCH",
            body: JSON.stringify({ security_sandbox_verify: enabled }),
          }
        );
        const applied = res.security_sandbox_verify ?? enabled;
        setOverview((prev) =>
          prev
            ? {
                ...prev,
                repositories: prev.repositories.map((r) =>
                  r.id === repoId ? { ...r, sandbox_verify: applied } : r
                ),
              }
            : prev
        );
        setNotice({
          kind: "success",
          text: applied ? "Enabled isolated sandbox verification" : "Disabled sandbox verification",
        });
      } catch (err) {
        handleForbidden(err);
        if (previous !== undefined) {
          setOverview((prev) =>
            prev
              ? {
                  ...prev,
                  repositories: prev.repositories.map((r) =>
                    r.id === repoId ? { ...r, sandbox_verify: previous } : r
                  ),
                }
              : prev
          );
        }
        setNotice({
          kind: "error",
          text: err instanceof ApiError ? err.detail : "Could not update sandbox setting.",
        });
      } finally {
        setRepoSaving(repoId, false);
      }
    },
    [canEditSettings, handleForbidden, setRepoSaving]
  );

  const triggerAutofix = async (opts: {
    key: string;
    findingIds?: number[];
    bundleKey?: string;
    repo?: string;
    label: string;
  }) => {
    mutationEpochRef.current += 1;
    setAutofixKey(opts.key);
    setNotice(null);
    try {
      const res = await apiFetch<{ status: string; job: AuditAutofixJobItem }>(
        "/api/audits/security/autofix",
        {
          method: "POST",
          body: JSON.stringify({
            finding_ids: opts.findingIds,
            bundle_key: opts.bundleKey,
            repo: opts.repo,
          }),
        }
      );
      setSelectedIds(new Set());
      setNotice({
        kind: "success",
        text:
          res.status === "already_active"
            ? `Auto-PR #${res.job.id} is already active for ${opts.label}`
            : `Queued Auto-PR #${res.job.id} for ${opts.label} — check the Auto-PRs tab for live progress`,
      });
      await Promise.all([loadOverview({ force: true }), loadFindings({ force: true })]);
    } catch (err) {
      setNotice({
        kind: "error",
        text: err instanceof ApiError ? err.detail : "Could not start Auto-PR.",
      });
    } finally {
      setAutofixKey(null);
    }
  };

  const retryAutofixJob = async (jobId: number) => {
    mutationEpochRef.current += 1;
    setBusyJobId(jobId);
    setNotice(null);
    try {
      await apiFetch(`/api/audits/autofix/${jobId}/retry`, { method: "POST" });
      setNotice({ kind: "success", text: `Re-queued Auto-PR #${jobId} for another repair round` });
      await loadOverview({ force: true });
    } catch (err) {
      setNotice({
        kind: "error",
        text: err instanceof ApiError ? err.detail : "Could not retry Auto-PR.",
      });
    } finally {
      setBusyJobId(null);
    }
  };

  const cancelAutofixJob = async (jobId: number) => {
    mutationEpochRef.current += 1;
    setBusyJobId(jobId);
    setNotice(null);
    try {
      await apiFetch(`/api/audits/autofix/${jobId}/cancel`, { method: "POST" });
      setNotice({ kind: "success", text: `Cancelled Auto-PR #${jobId}` });
      await Promise.all([loadOverview({ force: true }), loadFindings({ force: true })]);
    } catch (err) {
      setNotice({
        kind: "error",
        text: err instanceof ApiError ? err.detail : "Could not cancel Auto-PR.",
      });
    } finally {
      setBusyJobId(null);
    }
  };

  const mutateFinding = async (
    findingId: number,
    payload: { resolution: string; reason?: string; snooze_days?: number }
  ) => {
    mutationEpochRef.current += 1;
    setNotice(null);
    try {
      const res = await apiFetch<{ finding: AuditFindingItem }>(
        `/api/audits/findings/${findingId}`,
        {
          method: "PATCH",
          body: JSON.stringify(payload),
        }
      );
      setSelectedFinding(res.finding);
      setNotice({ kind: "success", text: `Finding #${findingId} marked ${res.finding.status}` });
      await Promise.all([loadOverview({ force: true }), loadFindings({ force: true })]);
    } catch (err) {
      setNotice({
        kind: "error",
        text: err instanceof ApiError ? err.detail : "Could not update finding.",
      });
    }
  };

  const copyBundlePrompt = async (repo: string, bundleKey: string, ids: number[]) => {
    const prompt = buildMcpPromptForBundle("security", repo, bundleKey, ids);
    const key = `${repo}::${bundleKey}`;
    try {
      await navigator.clipboard.writeText(prompt);
      setCopiedBundle(key);
      window.setTimeout(() => setCopiedBundle((prev) => (prev === key ? null : prev)), 2000);
    } catch {
      // Ignore clipboard failure.
    }
  };

  const copyRowPrompt = async (item: AuditFindingItem) => {
    const prompt = buildMcpPromptForFinding(item);
    try {
      await navigator.clipboard.writeText(prompt);
      setCopiedRowId(item.id);
      window.setTimeout(() => setCopiedRowId((prev) => (prev === item.id ? null : prev)), 2000);
    } catch {
      // Ignore clipboard failure.
    }
  };

  const items = useMemo(() => findingsData?.items || [], [findingsData]);
  const selectableItems = useMemo(
    () =>
      items.filter(
        (item) => (item.status === "open" || item.status === "claimed") && !item.redacted
      ),
    [items]
  );
  const selectedItems = useMemo(
    () => selectableItems.filter((item) => selectedIds.has(item.id)),
    [selectableItems, selectedIds]
  );
  const selectedRepos = useMemo(
    () => Array.from(new Set(selectedItems.map((i) => i.repository))),
    [selectedItems]
  );
  const singleSelectedRepo = selectedRepos.length === 1 ? selectedRepos[0] : null;
  const canBatchAutoPr =
    Boolean(singleSelectedRepo) &&
    (repoAutofixMode.get(singleSelectedRepo!) || "manual") !== "off";

  const allVisibleSelected =
    selectableItems.length > 0 && selectedItems.length === selectableItems.length;
  const someVisibleSelected = selectedItems.length > 0 && !allVisibleSelected;

  const toggleAllVisible = (checked: boolean) => {
    setSelectedIds(() => {
      if (!checked) return new Set();
      return new Set(selectableItems.map((i) => i.id));
    });
  };

  const toggleOne = (id: number, checked: boolean) => {
    setSelectedIds((prev) => {
      const next = new Set(prev);
      if (checked) next.add(id);
      else next.delete(id);
      return next;
    });
  };

  const copyBatchPrompt = async () => {
    if (!singleSelectedRepo || selectedItems.length === 0) return;
    const prompt = buildMcpPromptForSelection(
      "security",
      singleSelectedRepo,
      selectedItems.map((i) => i.id)
    );
    try {
      await navigator.clipboard.writeText(prompt);
      setCopiedBatch(true);
      window.setTimeout(() => setCopiedBatch(false), 2000);
    } catch {
      // Ignore clipboard failure.
    }
  };

  const copyShareLink = async () => {
    if (typeof window === "undefined") return;
    const relative = buildSecurityUrl({
      view,
      repo: repoFilter,
      category: categoryTab,
      severity: severityFilter,
      reachability: reachFilter,
      verification: verificationFilter,
      status: statusFilter,
      search: search.trim(),
      bundle: bundleFilter,
      pageSize,
      offset,
      findingId: selectedFinding?.id ?? null,
    });
    const fullUrl = `${window.location.origin}${relative}`;
    try {
      await navigator.clipboard.writeText(fullUrl);
      setCopiedLink(true);
      window.setTimeout(() => setCopiedLink(false), 2000);
    } catch {
      // Ignore clipboard failure.
    }
  };

  const selectedRepoObj = useMemo(
    () => (overview?.repositories || []).find((r) => r.full_name === repoFilter) || null,
    [overview, repoFilter]
  );

  const kpis = overview?.kpis || {};
  const autofixAttentionCount =
    Number(kpis.autofix_active_count || 0) + Number(kpis.autofix_ready_count || 0);

  const cards = [
    {
      key: "p0",
      label: "Open P0 critical",
      value: Number(kpis.open_p0 || 0),
      accent: Number(kpis.open_p0 || 0) > 0 ? "text-[var(--p0)]" : "text-[var(--ink-primary)]",
      active: severityFilter === "P0",
      onClick: () => {
        selectView("findings");
        setSeverityFilter(severityFilter === "P0" ? "" : "P0");
      },
    },
    {
      key: "p1",
      label: "Open P1 high",
      value: Number(kpis.open_p1 || 0),
      accent: Number(kpis.open_p1 || 0) > 0 ? "text-[var(--p1)]" : "text-[var(--ink-primary)]",
      active: severityFilter === "P1",
      onClick: () => {
        selectView("findings");
        setSeverityFilter(severityFilter === "P1" ? "" : "P1");
      },
    },
    {
      key: "appsec",
      label: "Attack surface",
      value: Number(kpis.appsec_count || 0),
      accent: Number(kpis.appsec_count || 0) > 0 ? "text-[var(--p0)]" : "text-[var(--ink-primary)]",
      active: categoryTab === "appsec",
      onClick: () => {
        selectView("findings");
        setCategoryTab(categoryTab === "appsec" ? "all" : "appsec");
      },
    },
    {
      key: "reachable",
      label: "Confirmed reachable",
      value: Number(kpis.reachable_count || 0),
      accent: Number(kpis.reachable_count || 0) > 0 ? "text-[var(--p0)]" : "text-[var(--ink-primary)]",
      active: reachFilter === "reachable",
      onClick: () => {
        selectView("findings");
        setReachFilter(reachFilter === "reachable" ? "" : "reachable");
      },
    },
    {
      key: "resolved",
      label: "Resolved (30d)",
      value: Number(kpis.resolved_30d || 0),
      accent: "text-[var(--positive)]",
      active: statusFilter === "resolved",
      onClick: () => {
        selectView("findings");
        setStatusFilter(statusFilter === "resolved" ? "active" : "resolved");
      },
    },
  ];

  const navTabs: Array<PageTabItem<SecurityView>> = [
    {
      value: "findings",
      label: "Findings",
      icon: ShieldAlert,
      count: overview ? Number(kpis.open_total || 0) : undefined,
    },
    {
      value: "surface",
      label: "Attack Surface",
      icon: Radar,
      count: overview ? Number(kpis.appsec_count || 0) : undefined,
      highlightDot: hasActiveRun ? "accent" : undefined,
    },
    {
      value: "autofix",
      label: "Auto-PRs",
      icon: GitPullRequest,
      count: overview ? autofixAttentionCount : undefined,
      highlightDot: hasActiveAutofix
        ? "accent"
        : Number(kpis.autofix_ready_count || 0) > 0
          ? "positive"
          : undefined,
    },
    {
      value: "repos",
      label: "Repositories",
      icon: FolderGit2,
      count: overview ? Number(kpis.enabled_repos || 0) : undefined,
    },
  ];

  const hasActiveFilters = Boolean(
    severityFilter ||
      reachFilter ||
      verificationFilter ||
      bundleFilter ||
      categoryTab !== "all" ||
      statusFilter !== "active" ||
      search.trim()
  );
  const clearFilters = useCallback(() => {
    setCategoryTab("all");
    setSeverityFilter("");
    setReachFilter("");
    setVerificationFilter("");
    setStatusFilter("active");
    setBundleFilter(null);
    setSearch("");
  }, []);

  const hasBundles = (overview?.bundles || []).length > 0;

  return (
    <div className="min-h-full bg-[var(--bg-canvas)]">
      <PageHeader
        title="Security"
        subtitle="Vulnerabilities, SAST, and secrets — fix via verified Auto-PR or local coding agent"
        actions={
          <>
            {notice && <StatusPill kind={notice.kind}>{notice.text}</StatusPill>}
            {((view === "findings" && loading) ||
              (view === "surface" && loadingSurface) ||
              loadingOverview) &&
              overview && <RevalidatingPill label="Syncing" />}
            <Select
              aria-label="Filter security findings by repository"
              value={repoFilter}
              wrapperClassName="w-[210px]"
              onChange={(e) => selectRepo(e.target.value)}
            >
              <option value="">All repositories</option>
              {(overview?.all_repositories && overview.all_repositories.length > 0
                ? overview.all_repositories
                : overview?.repositories || []
              ).map((r) => {
                const posture = overview?.repositories.find((p) => p.full_name === r.full_name);
                return (
                  <option key={r.id} value={r.full_name}>
                    {shortRepo(r.full_name)} {posture && posture.open_total > 0 ? `(${posture.open_total})` : ""}
                  </option>
                );
              })}
            </Select>

            <button
              type="button"
              onClick={() => void copyShareLink()}
              title="Copy shareable link to this tab and active filters"
              className={buttonSecondaryCls}
            >
              {copiedLink ? (
                <Check className="h-3.5 w-3.5 text-[var(--positive)]" />
              ) : (
                <Link2 className="h-3.5 w-3.5" />
              )}
              {copiedLink ? "Link copied" : "Copy link"}
            </button>

            {canEditSettings && selectedRepoObj ? (
              <button
                type="button"
                disabled={scanningRepoId === selectedRepoObj.id}
                onClick={() => void triggerScan(selectedRepoObj.id, selectedRepoObj.full_name)}
                className={buttonPrimaryCls}
              >
                {scanningRepoId === selectedRepoObj.id ? (
                  <RefreshCw className="h-3.5 w-3.5 animate-spin" />
                ) : (
                  <Play className="h-3.5 w-3.5" />
                )}
                Run scan
              </button>
            ) : canEditSettings && view !== "repos" ? (
              <button
                type="button"
                onClick={() => selectView("repos")}
                className={buttonSecondaryCls}
              >
                <Play className="h-3.5 w-3.5" />
                Scan a repo
              </button>
            ) : null}
          </>
        }
        tabs={
          <PageTabs
            ariaLabel="Security sections"
            value={view}
            tabs={navTabs}
            onChange={selectView}
          />
        }
      />

      {overviewError && (
        <ErrorBanner
          message={overviewError}
          onRetry={() => void loadOverview({ force: true })}
          onDismiss={() => setOverviewError(null)}
        />
      )}

      {/* KPI Strip */}
      <div className="grid grid-cols-2 divide-x divide-y divide-[var(--border-hairline)] border-b border-[var(--border-hairline)] bg-[var(--bg-surface)] sm:grid-cols-5 sm:divide-y-0">
        {cards.map((card) => (
          <button
            key={card.key}
            type="button"
            aria-pressed={card.active}
            onClick={card.onClick}
            className={`group relative cursor-pointer ${kpiStripCellCls} text-left transition-colors hover:bg-[var(--bg-hover)] ${
              card.active
                ? "bg-[var(--accent-soft)]/30 shadow-[inset_0_-2px_0_0_var(--accent)]"
                : "hover:shadow-[inset_0_-2px_0_0_var(--border-strong)]"
            }`}
          >
            <div className="flex items-center justify-between gap-2">
              <span className="text-[11.5px] font-medium text-[var(--ink-muted)]">{card.label}</span>
              <span
                className={`text-[10.5px] font-medium transition-colors ${
                  card.active
                    ? "text-[var(--accent-ink)]"
                    : "text-[var(--ink-muted)] opacity-0 group-hover:opacity-100"
                }`}
              >
                {card.active ? "Filtered" : "Filter"}
              </span>
            </div>
            {!overview && loadingOverview ? (
              <div className="roe-skeleton mt-2 h-7 w-14 rounded" />
            ) : (
              <div className={`tabular mt-1 text-[24px] font-semibold tracking-[-0.025em] ${card.accent}`}>
                {formatInt(card.value)}
              </div>
            )}
          </button>
        ))}
      </div>

      <ActiveAuditRunsBanner
        kind="security"
        runs={activeRuns}
        refreshing={loadingOverview}
        onRefresh={async () => {
          await loadOverview({ force: true });
          if (view === "surface") await loadAttackSurface({ force: true });
          else if (view === "findings") await loadFindings({ force: true });
        }}
        onSelectRepo={(fullName) => selectRepo(fullName)}
      />

      {view === "surface" && (
        <AttackSurfaceTab
          data={surfaceData}
          loading={loadingSurface}
          canEdit={canEditSettings}
          scanningRepoId={scanningRepoId}
          activeRunsByRepoId={activeRunsByRepoId}
          onDeepScan={triggerDeepScan}
          onRefresh={() => loadAttackSurface({ force: true })}
          onViewAllSurfaceFindings={() => {
            setRepoFilter("");
            setCategoryTab("appsec");
            setStatusFilter("active");
            setSeverityFilter("");
            setReachFilter("");
            setVerificationFilter("");
            setSearch("");
            setBundleFilter(null);
            setOffset(0);
            setView("findings");
          }}
          onSelectRepoFindings={(fullName) => {
            setRepoFilter(fullName);
            setCategoryTab("appsec");
            setStatusFilter("active");
            setSeverityFilter("");
            setReachFilter("");
            setVerificationFilter("");
            setSearch("");
            setBundleFilter(null);
            setOffset(0);
            setView("findings");
          }}
        />
      )}

      {view === "autofix" && (
        <AutofixJobsTab
          jobs={overview?.autofix_jobs || []}
          busyJobId={busyJobId}
          onRetry={retryAutofixJob}
          onCancel={cancelAutofixJob}
          onRefresh={() => loadOverview({ force: true })}
          onGoToFindings={() => selectView("findings")}
          loading={loadingOverview}
        />
      )}

      {view === "repos" && (
        <AuditReposTab
          kind="security"
          repos={overview?.repositories || []}
          canEdit={canEditSettings}
          loading={loadingOverview}
          scanningRepoId={scanningRepoId}
          savingRepoIds={savingRepoIds}
          onScan={triggerScan}
          onDeepScan={triggerDeepScan}
          onCadenceChange={updateRepoCadence}
          onDeepAuditModeChange={updateRepoDeepAuditMode}
          onSandboxVerifyChange={updateRepoSandboxVerify}
          onAutofixModeChange={updateRepoAutofixMode}
          onSelectRepoFindings={(fullName) => {
            setRepoFilter(fullName);
            setBundleFilter(null);
            setView("findings");
          }}
        />
      )}

      {view === "findings" && (
        <>
          <AuditFixPacksStrip
            kind="security"
            bundles={overview?.bundles || []}
            bundleFilter={bundleFilter}
            repoAutofixMode={repoAutofixMode}
            autofixKey={autofixKey}
            copiedBundle={copiedBundle}
            onToggleFilter={setBundleFilter}
            onCopyPrompt={copyBundlePrompt}
            onTriggerAutofix={triggerAutofix}
          />

          <TableSectionHeader
            surface={hasBundles ? "surface" : "canvas"}
            title="Security findings"
            count={findingsData?.total}
            badge={
              bundleFilter ? (
                <span className="inline-flex items-center gap-1 rounded-full bg-[var(--accent-soft)] px-2 py-0.5 font-mono text-[11px] font-medium text-[var(--accent-ink)]">
                  Pack: {bundleFilter.key}
                  <button
                    type="button"
                    onClick={() => setBundleFilter(null)}
                    aria-label="Clear pack filter"
                    className="ml-0.5 cursor-pointer hover:underline"
                  >
                    ×
                  </button>
                </span>
              ) : undefined
            }
            description="Click Auto-PR to let Bisect open a verified PR, Prompt to fix locally with Antigravity or Claude Code, or select any row for upgrade commands."
            actions={
              <div className="flex items-center gap-2">
                {canEditSettings && (
                  <button
                    type="button"
                    onClick={() => void exportSarif()}
                    disabled={exportingSarif}
                    title="Export active findings in SARIF 2.1.0 format (org admins only)"
                    className={buttonSecondaryCls}
                  >
                    <Download className="h-3.5 w-3.5" />
                    {exportingSarif ? "Exporting…" : "Export SARIF"}
                  </button>
                )}
                <button
                  type="button"
                  onClick={() =>
                    void Promise.all([
                      loadOverview({ force: true }),
                      loadFindings({ force: true }),
                    ])
                  }
                  disabled={loading}
                  className={buttonSecondaryCls}
                >
                  <RefreshCw className={`h-3.5 w-3.5 ${loading ? "animate-spin" : ""}`} />
                  Refresh
                </button>
              </div>
            }
          />

          {/* Filter Toolbar */}
          <div className={toolbarCls}>
            <div className="flex flex-wrap items-center gap-2.5">
              <SearchInput
                value={search}
                onChange={(e) => setSearch(e.target.value)}
                placeholder="Search CVE, package, path, or repo…"
                wrapperClassName="w-60 sm:w-68"
              />
              <SegmentedControl
                ariaLabel="Filter security findings by category"
                value={categoryTab}
                options={[
                  { value: "all", label: "All" },
                  { value: "appsec", label: "Attack surface", count: Number(kpis.appsec_count || 0) },
                  { value: "dep_vuln", label: "CVEs", count: Number(kpis.vuln_count || 0) },
                  { value: "dep_outdated", label: "Outdated", count: Number(kpis.outdated_major_count || 0) },
                  {
                    value: "sast_secret",
                    label: "SAST & Secrets",
                    count: Number(kpis.sast_count || 0) + Number(kpis.secret_and_ci_count || 0),
                  },
                ]}
                onChange={setCategoryTab}
              />
              {categoryTab === "appsec" && (
                <button
                  type="button"
                  onClick={() => selectView("surface")}
                  className="inline-flex cursor-pointer items-center gap-1 rounded px-1.5 py-1 text-[12px] font-medium text-[var(--accent-ink)] hover:bg-[var(--accent-soft)]/50 hover:underline"
                >
                  <Radar className="h-3.5 w-3.5" />
                  Attack surface map →
                </button>
              )}
            </div>

            <div className="flex flex-wrap items-center gap-2">
              <Select
                size="md"
                aria-label="Filter by verification proof"
                value={verificationFilter}
                wrapperClassName="w-[154px]"
                onChange={(e) => setVerificationFilter(e.target.value)}
              >
                <option value="">All verification</option>
                <option value="reproduced_in_test">Reproduced in test</option>
                <option value="code_verified">Code-verified</option>
                <option value="static_only">Static only</option>
              </Select>
              <Select
                size="md"
                aria-label="Filter by reachability"
                value={reachFilter}
                wrapperClassName="w-[148px]"
                onChange={(e) => setReachFilter(e.target.value)}
              >
                <option value="">All reachability</option>
                <option value="reachable">Reachable</option>
                <option value="needs_review">Needs review</option>
                <option value="unlikely">Unlikely</option>
                <option value="dev_only">Dev only</option>
              </Select>
              <Select
                size="md"
                aria-label="Filter by status"
                value={statusFilter}
                wrapperClassName="w-[126px]"
                onChange={(e) => setStatusFilter(e.target.value)}
              >
                <option value="active">Active</option>
                <option value="open">Open</option>
                <option value="claimed">Claimed</option>
                <option value="in_pr">In PR</option>
                <option value="snoozed">Snoozed</option>
                <option value="resolved">Resolved</option>
                <option value="dismissed">Dismissed</option>
              </Select>
              {hasActiveFilters && (
                <button
                  type="button"
                  onClick={clearFilters}
                  className="cursor-pointer px-1 text-[12px] font-medium text-[var(--accent-ink)] hover:underline"
                >
                  Clear filters
                </button>
              )}
            </div>
          </div>

          {findingsError && (
            <ErrorBanner
              message={findingsError}
              onRetry={() => void loadFindings({ force: true })}
              onDismiss={() => setFindingsError(null)}
            />
          )}

          {/* Batch Fix Selection Bar */}
          {selectedItems.length > 0 && (
            <div className="flex flex-wrap items-center justify-between gap-3 border-b border-[var(--accent)]/25 bg-[var(--accent-soft)]/60 px-6 py-2.5">
              <div className="flex flex-wrap items-center gap-2.5 text-[12.5px]">
                <span className="tabular rounded-full bg-[var(--accent)] px-2.5 py-0.5 text-[11.5px] font-semibold text-white">
                  {selectedItems.length} selected
                </span>
                {singleSelectedRepo ? (
                  <span className="text-[var(--ink-secondary)]">
                    Fix together in{" "}
                    <code className="font-mono text-[12px] text-[var(--ink-primary)]">
                      {shortRepo(singleSelectedRepo)}
                    </code>
                    {selectedItems.length > 15 && (
                      <span className="ml-1.5 text-[11.5px] text-[var(--ink-muted)]">
                        (Auto-PR includes up to 15 findings per PR)
                      </span>
                    )}
                  </span>
                ) : (
                  <span className="text-[var(--p1)]">
                    Select issues from a single repository to combine them into one PR or prompt.
                  </span>
                )}
              </div>
              <div className="flex flex-wrap items-center gap-2">
                {singleSelectedRepo && (
                  <>
                    <button
                      type="button"
                      disabled={!canBatchAutoPr || autofixKey === "batch"}
                      title={
                        canBatchAutoPr
                          ? "Open one verified Auto-PR for selected findings (up to 15 per PR)"
                          : "Auto-PR is turned off for this repository; enable it in Repositories"
                      }
                      onClick={() => {
                        const batchIds = selectedItems.slice(0, 15).map((i) => i.id);
                        void triggerAutofix({
                          key: "batch",
                          findingIds: batchIds,
                          repo: singleSelectedRepo,
                          label: `${batchIds.length} findings in ${shortRepo(singleSelectedRepo)}`,
                        });
                      }}
                      className={buttonPrimaryCls}
                    >
                      {autofixKey === "batch" ? (
                        <RefreshCw className="h-3.5 w-3.5 animate-spin" />
                      ) : (
                        <GitPullRequest className="h-3.5 w-3.5" />
                      )}
                      {autofixKey === "batch"
                        ? "Queueing…"
                        : selectedItems.length > 15
                          ? "Open Auto-PR (first 15)"
                          : `Open Auto-PR (${selectedItems.length})`}
                    </button>
                    <button
                      type="button"
                      onClick={() => void copyBatchPrompt()}
                      className={buttonSecondaryCls}
                    >
                      {copiedBatch ? (
                        <Check className="h-3.5 w-3.5 text-[var(--positive)]" />
                      ) : (
                        <Terminal className="h-3.5 w-3.5" />
                      )}
                      {copiedBatch
                        ? "Copied prompt"
                        : selectedItems.length > 20
                          ? "Copy agent prompt (first 20)"
                          : "Copy agent prompt"}
                    </button>
                  </>
                )}
                <button
                  type="button"
                  onClick={() => setSelectedIds(new Set())}
                  className={buttonSecondaryCls}
                >
                  Clear
                </button>
              </div>
            </div>
          )}

          {/* Findings Table */}
          {loading && !findingsData ? (
            <DashboardSkeleton variant="table" label="Loading security findings" />
          ) : (
            <div className="overflow-x-auto bg-[var(--bg-surface)]">
              <table className="w-full border-collapse text-left text-[13px]">
                <thead>
                  <tr className={tableHeaderRowCls}>
                    <th className="w-10 py-2.5 pl-6 pr-2">
                      <Checkbox
                        checked={allVisibleSelected}
                        indeterminate={someVisibleSelected}
                        disabled={selectableItems.length === 0}
                        ariaLabel="Select all open findings on this page"
                        onChange={toggleAllVisible}
                      />
                    </th>
                    <th className="px-3 py-2.5">Severity</th>
                    <th className="px-3 py-2.5">Repository</th>
                    <th className="px-3 py-2.5">Finding / Package</th>
                    <th className="px-3 py-2.5">Version</th>
                    <th className="px-3 py-2.5">Proof / Reachability</th>
                    <th className="px-3 py-2.5">Status</th>
                    <th className="py-2.5 pl-3 pr-6 text-right">How to fix</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[var(--border-hairline)]">
                  {items.map((item) => {
                    const isRedacted = Boolean(item.redacted);
                    const isFixable =
                      !isRedacted && (item.status === "open" || item.status === "claimed");
                    const canAutoPr =
                      isFixable &&
                      (repoAutofixMode.get(item.repository) || "manual") !== "off" &&
                      (item.sensitivity !== "restricted" || canEditSettings);
                    const rowBusy = autofixKey === `finding:${item.id}`;
                    const isSelected = selectedIds.has(item.id);
                    const safePrUrl = safeGithubUrl(item.linked_pr_url);

                    return (
                      <tr
                        key={item.id}
                        onClick={() => setSelectedFinding(item)}
                        className={`${tableRowHoverCls} cursor-pointer ${
                          isSelected ? "bg-[var(--accent-soft)]/35" : ""
                        }`}
                      >
                        <td
                          className="py-3 pl-6 pr-2"
                          onClick={(e) => e.stopPropagation()}
                        >
                          <Checkbox
                            checked={isSelected}
                            disabled={!isFixable}
                            ariaLabel={`Select finding #${item.id}`}
                            onChange={(checked) => toggleOne(item.id, checked)}
                          />
                        </td>
                        <td className="whitespace-nowrap px-3 py-3">
                          <div className="flex flex-wrap items-center gap-1">
                            <SeverityBadge severity={item.severity} />
                            {item.sensitivity === "restricted" && <RestrictedBadge />}
                          </div>
                        </td>
                        <td className="whitespace-nowrap px-3 py-3 font-mono text-[12px] text-[var(--ink-secondary)]">
                          {shortRepo(item.repository)}
                        </td>
                        <td className="max-w-[400px] px-3 py-3">
                          <div className="truncate font-medium text-[var(--ink-primary)]" title={item.title}>
                            {item.title}
                          </div>
                          <div className="mt-0.5 flex flex-wrap items-center gap-1.5 text-[11.5px] text-[var(--ink-muted)]">
                            {item.asvs_id && (
                              <span className="rounded border border-[var(--border-hairline)] bg-[var(--bg-subtle)] px-1.5 py-0.2 font-mono text-[10.5px] text-[var(--ink-secondary)]">
                                ASVS {item.asvs_id}
                              </span>
                            )}
                            {item.ecosystem && (
                              <span className="rounded bg-[var(--bg-subtle)] px-1.5 py-0.2 font-mono text-[10.5px] text-[var(--ink-secondary)]">
                                {item.ecosystem}
                              </span>
                            )}
                            <span className="rounded bg-[var(--bg-subtle)] px-1.5 py-0.2 text-[10.5px]">
                              {item.source}
                            </span>
                            {item.path && (
                              <span className="truncate font-mono text-[11px]">
                                {item.path}
                                {item.start_line ? `:${item.start_line}` : ""}
                              </span>
                            )}
                          </div>
                        </td>
                        <td className="whitespace-nowrap px-3 py-3 font-mono text-[11.5px]">
                          {item.current_version ? (
                            <>
                              <span className="text-[var(--ink-muted)]">{item.current_version}</span>
                              {item.target_version && (
                                <>
                                  {" → "}
                                  <span className="font-semibold text-[var(--positive)]">
                                    {item.target_version}
                                  </span>
                                </>
                              )}
                            </>
                          ) : (
                            <span className="text-[var(--ink-muted)]">—</span>
                          )}
                        </td>
                        <td className="whitespace-nowrap px-3 py-3">
                          <div className="flex flex-wrap items-center gap-1">
                            <VerificationBadge status={item.verification_status} />
                            <ReachabilityBadge reachability={item.reachability} />
                          </div>
                        </td>
                        <td className="whitespace-nowrap px-3 py-3">
                          <div className="flex items-center gap-1.5">
                            <StatusBadge status={item.status} />
                            {item.claimed_by && item.status === "claimed" && (
                              <span className="font-mono text-[11px] text-[var(--ink-muted)]">
                                @{item.claimed_by}
                              </span>
                            )}
                          </div>
                          <div
                            className="tabular mt-0.5 text-[11px] text-[var(--ink-muted)]"
                            title={formatLocalDateTimeFull(item.last_seen_at)}
                          >
                            {formatLocalDateTime(item.last_seen_at)}
                          </div>
                        </td>
                        <td
                          className="whitespace-nowrap py-2.5 pl-3 pr-6 text-right"
                          onClick={(e) => e.stopPropagation()}
                        >
                          <div className="inline-flex items-center justify-end gap-1.5">
                            {item.status === "in_pr" && item.linked_pr_number && safePrUrl ? (
                              <a
                                href={safePrUrl}
                                target="_blank"
                                rel="noreferrer"
                                className="inline-flex h-7 items-center gap-1 rounded-md border border-[#abefc6] bg-[#ecfdf3] px-2.5 text-[11.5px] font-medium text-[#067647] transition-colors hover:bg-emerald-100"
                              >
                                View PR #{item.linked_pr_number}
                                <ExternalLink className="h-3 w-3" />
                              </a>
                            ) : isFixable ? (
                              <>
                                {canAutoPr && (
                                  <button
                                    type="button"
                                    disabled={rowBusy}
                                    onClick={() =>
                                      void triggerAutofix({
                                        key: `finding:${item.id}`,
                                        findingIds: [item.id],
                                        repo: item.repository,
                                        label: `#${item.id}`,
                                      })
                                    }
                                    title="Let Bisect open a verified Draft PR (CI + Bisect 5/5)"
                                    className={buttonPrimarySmCls}
                                  >
                                    {rowBusy ? (
                                      <RefreshCw className="h-3 w-3 animate-spin" />
                                    ) : (
                                      <GitPullRequest className="h-3 w-3" />
                                    )}
                                    {rowBusy ? "Queueing…" : "Auto-PR"}
                                  </button>
                                )}
                                <button
                                  type="button"
                                  onClick={() => void copyRowPrompt(item)}
                                  title="Copy MCP prompt to fix locally with Antigravity, Claude Code, or Cursor"
                                  className={buttonSecondarySmCls}
                                >
                                  {copiedRowId === item.id ? (
                                    <>
                                      <Check className="h-3 w-3 text-[var(--positive)]" />
                                      Copied
                                    </>
                                  ) : (
                                    <>
                                      <Terminal className="h-3 w-3" />
                                      Prompt
                                    </>
                                  )}
                                </button>
                              </>
                            ) : (
                              <button
                                type="button"
                                onClick={() => setSelectedFinding(item)}
                                className="cursor-pointer text-[12px] font-medium text-[var(--ink-secondary)] hover:text-[var(--ink-primary)] hover:underline"
                              >
                                Details
                              </button>
                            )}
                          </div>
                        </td>
                      </tr>
                    );
                  })}
                  {!loading && items.length === 0 && (
                    <tr>
                      <td colSpan={8} className="p-0">
                        <EmptyState
                          title="No security findings match the current filter"
                          description="Enable daily or weekly Security scans in the Repositories tab to run a scan now, or adjust your active filters."
                          action={
                            <>
                              {hasActiveFilters && (
                                <button
                                  type="button"
                                  onClick={clearFilters}
                                  className={buttonSecondaryCls}
                                >
                                  Clear filters
                                </button>
                              )}
                              <button
                                type="button"
                                onClick={() => selectView("repos")}
                                className={buttonPrimaryCls}
                              >
                                Open Repositories
                              </button>
                            </>
                          }
                        />
                      </td>
                    </tr>
                  )}
                </tbody>
              </table>
            </div>
          )}

          {findingsData && findingsData.total > 0 && (
            <Pagination
              page={Math.floor(offset / pageSize) + 1}
              pageSize={pageSize}
              total={findingsData.total}
              pageSizeOptions={[10, 25, 50, 100]}
              disabled={loading}
              onPageChange={(nextPage) => setOffset((nextPage - 1) * pageSize)}
              onPageSizeChange={(nextSize) => {
                setPageSize(nextSize);
                setOffset(0);
              }}
            />
          )}
        </>
      )}

      {selectedFinding && (
        <AuditFindingDrawer
          key={selectedFinding.id}
          finding={selectedFinding}
          autofixMode={repoAutofixMode.get(selectedFinding.repository) || "manual"}
          autofixBusy={autofixKey === `finding:${selectedFinding.id}`}
          canEditRepo={canEditSettings}
          onClose={() => setSelectedFinding(null)}
          onMutate={mutateFinding}
          onOpenReposTab={() => selectView("repos")}
          onTriggerAutofix={async (f) => {
            await triggerAutofix({
              key: `finding:${f.id}`,
              findingIds: [f.id],
              repo: f.repository,
              label: `#${f.id}`,
            });
          }}
        />
      )}
    </div>
  );
}
