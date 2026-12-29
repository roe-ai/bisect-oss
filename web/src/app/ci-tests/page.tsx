"use client";

import {
  Activity,
  Check,
  ExternalLink,
  FolderGit2,
  GitPullRequest,
  ListChecks,
  Play,
  RefreshCw,
  ShieldCheck,
  Terminal,
} from "lucide-react";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";

import {
  ActiveAuditRunsBanner,
  AuditFindingDrawer,
  AuditFixPacksStrip,
  AuditReposTab,
  AutofixJobsTab,
  buildMcpPromptForBundle,
  buildMcpPromptForFinding,
  buildMcpPromptForSelection,
  formatDurationSeconds,
  type SelectedBundleFilter,
} from "@/components/audit-dashboard";
import { useAuth } from "@/components/auth-context";
import { DashboardSkeleton, RevalidatingPill } from "@/components/loading";
import {
  ActionBadge,
  RiskBadge,
  StatusBadge,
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
  githubCommitUrl,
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
  AuditAutofixJobItem,
  AuditCadence,
  AuditFindingItem,
  AuditFindingsResponse,
  AuditOverviewResponse,
  AutofixMode,
} from "@/lib/types";

type CiTestView = "recommendations" | "autofix" | "workflows" | "repos";
type CiTestCategoryTab = "all" | "legacy" | "mock_theater" | "redundant_test" | "slow_skipped" | "ci";

const VALID_VIEWS: ReadonlySet<string> = new Set([
  "recommendations",
  "autofix",
  "workflows",
  "repos",
]);
const DEFAULT_PAGE_SIZE = 25;

const CATEGORY_LABELS: Record<string, string> = {
  legacy_test: "Legacy feature",
  dead_code_test: "Dead prod code",
  mock_theater: "Mock theater",
  redundant_test: "Redundant bloat",
  slow_test: "Slow test",
  skipped_test: "Skipped graveyard",
  ci_workflow: "CI workflow",
  flaky_ci: "Flaky CI job",
};

export default function CiTestsAuditPage() {
  const { canEditSettings, refreshAuth } = useAuth();
  const [view, setView] = useState<CiTestView>("recommendations");
  const [repoFilter, setRepoFilter] = useState("");
  const [categoryTab, setCategoryTab] = useState<CiTestCategoryTab>("all");
  const [actionFilter, setActionFilter] = useState("");
  const [riskFilter, setRiskFilter] = useState("");
  const [statusFilter, setStatusFilter] = useState("active");
  const [bundleFilter, setBundleFilter] = useState<SelectedBundleFilter | null>(null);
  const [search, setSearch] = useState("");
  const debouncedSearch = useDebouncedValue(search.trim(), 250);
  const [pageSize, setPageSize] = useState(DEFAULT_PAGE_SIZE);
  const [offset, setOffset] = useState(0);
  const [urlReady, setUrlReady] = useState(false);

  const [overview, setOverview] = useState<AuditOverviewResponse | null>(
    () => getCachedApiEntry<AuditOverviewResponse>("/api/audits/ci_tests/overview")?.data ?? null
  );
  const [loadingOverview, setLoadingOverview] = useState(
    () => !getCachedApiEntry<AuditOverviewResponse>("/api/audits/ci_tests/overview")
  );
  const [findingsData, setFindingsData] = useState<AuditFindingsResponse | null>(
    () =>
      getCachedApiEntry<AuditFindingsResponse>(
        "/api/audits/ci_tests/findings|limit=25|offset=0|status=active"
      )?.data ?? null
  );
  const [loading, setLoading] = useState(
    () =>
      !getCachedApiEntry<AuditFindingsResponse>(
        "/api/audits/ci_tests/findings|limit=25|offset=0|status=active"
      )
  );
  const [selectedFinding, setSelectedFinding] = useState<AuditFindingItem | null>(null);
  const [selectedIds, setSelectedIds] = useState<Set<number>>(new Set());
  const [scanningRepoId, setScanningRepoId] = useState<number | null>(null);
  const [savingRepoIds, setSavingRepoIds] = useState<Set<number>>(new Set());
  const [autofixKey, setAutofixKey] = useState<string | null>(null);
  const [busyJobId, setBusyJobId] = useState<number | null>(null);
  const [copiedBundle, setCopiedBundle] = useState<string | null>(null);
  const [copiedRowId, setCopiedRowId] = useState<number | null>(null);
  const [copiedBatch, setCopiedBatch] = useState(false);
  const [notice, setNotice] = useState<{ kind: "success" | "error"; text: string } | null>(null);
  const [overviewError, setOverviewError] = useState<string | null>(null);
  const [findingsError, setFindingsError] = useState<string | null>(null);

  const overviewReqIdRef = useRef(0);
  const findingsReqIdRef = useRef(0);
  const overviewCtrlRef = useRef<AbortController | null>(null);
  const findingsCtrlRef = useRef<AbortController | null>(null);
  const mutationEpochRef = useRef(0);
  const savingRepoIdsRef = useRef<Set<number>>(new Set());
  const overviewRef = useRef<AuditOverviewResponse | null>(null);
  overviewRef.current = overview;

  const setRepoSaving = useCallback((id: number, active: boolean) => {
    const nextRef = new Set(savingRepoIdsRef.current);
    if (active) nextRef.add(id);
    else nextRef.delete(id);
    savingRepoIdsRef.current = nextRef;
    setSavingRepoIds(nextRef);
  }, []);

  const syncUrl = useCallback((nextView: CiTestView, nextRepo: string) => {
    if (typeof window === "undefined") return;
    const url = new URL(window.location.href);
    if (nextView === "recommendations") url.searchParams.delete("tab");
    else url.searchParams.set("tab", nextView);
    if (!nextRepo) url.searchParams.delete("repo");
    else url.searchParams.set("repo", nextRepo);
    window.history.replaceState(null, "", url.pathname + url.search + url.hash);
  }, []);

  const selectView = useCallback(
    (next: CiTestView) => {
      setView(next);
      syncUrl(next, repoFilter);
    },
    [repoFilter, syncUrl]
  );

  const selectRepo = useCallback(
    (nextRepo: string) => {
      setRepoFilter(nextRepo);
      setBundleFilter(null);
      syncUrl(view, nextRepo);
    },
    [view, syncUrl]
  );

  useEffect(() => {
    const sp = new URLSearchParams(window.location.search);
    const paramTab = sp.get("tab");
    if (paramTab && VALID_VIEWS.has(paramTab)) {
      setView(paramTab as CiTestView);
    }
    const paramRepo = sp.get("repo");
    if (paramRepo) {
      setRepoFilter(paramRepo);
    }
    setUrlReady(true);
    void refreshAuth();
    return () => {
      overviewCtrlRef.current?.abort();
      findingsCtrlRef.current?.abort();
    };
  }, [refreshAuth]);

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
        ? getCachedApiEntry<AuditOverviewResponse>("/api/audits/ci_tests/overview")
        : null;
      if (!opts?.silent && (opts?.force || !cachedOv)) setLoadingOverview(true);
      if (!opts?.silent) setOverviewError(null);
      try {
        const qs = repoFilter ? `?repo=${encodeURIComponent(repoFilter)}` : "";
        const res =
          isDefaultOverview && !opts?.silent && !opts?.signal && !opts?.force
            ? await apiFetchCached<AuditOverviewResponse>(
                "/api/audits/ci_tests/overview",
                "/api/audits/ci_tests/overview",
                { freshMs: 30_000 }
              )
            : await apiFetch<AuditOverviewResponse>(`/api/audits/ci_tests/overview${qs}`, {
                signal: effectiveSignal,
                timeoutMs: opts?.silent ? 12_000 : 20_000,
              });
        if (effectiveSignal.aborted || reqId !== overviewReqIdRef.current) return;
        if (opts?.silent && startEpoch !== mutationEpochRef.current) return;
        if (isDefaultOverview && (opts?.silent || opts?.signal || opts?.force)) {
          setCachedApiData("/api/audits/ci_tests/overview", res);
        }
        setOverview(res);
        setOverviewError(null);
      } catch (err) {
        if (isAbortError(err) || effectiveSignal.aborted) return;
        if (!opts?.silent) {
          setOverviewError(
            err instanceof ApiError ? err.detail : "Could not load CI/CD & Tests overview."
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
        !actionFilter &&
        !riskFilter &&
        statusFilter === "active" &&
        !bundleFilter &&
        !debouncedSearch &&
        offset === 0 &&
        pageSize === DEFAULT_PAGE_SIZE;
      const DEFAULT_FINDINGS_KEY =
        "/api/audits/ci_tests/findings|limit=25|offset=0|status=active";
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
        if (actionFilter) sp.set("action_type", actionFilter);
        if (riskFilter) sp.set("risk_level", riskFilter);
        if (bundleFilter) sp.set("bundle_key", bundleFilter.key);
        if (debouncedSearch) sp.set("search", debouncedSearch);
        if (categoryTab === "legacy") {
          sp.set("category", "legacy_test,dead_code_test");
        } else if (categoryTab === "slow_skipped") {
          sp.set("category", "slow_test,skipped_test");
        } else if (categoryTab === "ci") {
          sp.set("category", "ci_workflow,flaky_ci");
        } else if (categoryTab !== "all") {
          sp.set("category", categoryTab);
        }
        const res =
          isDefaultFindings && !opts?.silent && !opts?.signal && !opts?.force
            ? await apiFetchCached<AuditFindingsResponse>(
                DEFAULT_FINDINGS_KEY,
                `/api/audits/ci_tests/findings?${sp.toString()}`,
                { freshMs: 30_000 }
              )
            : await apiFetch<AuditFindingsResponse>(
                `/api/audits/ci_tests/findings?${sp.toString()}`,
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
        setSelectedFinding((prev) =>
          prev ? res.items.find((item) => item.id === prev.id) ?? prev : null
        );
      } catch (err) {
        if (isAbortError(err) || effectiveSignal.aborted || reqId !== findingsReqIdRef.current) return;
        if (!opts?.silent) {
          setFindingsError(
            err instanceof ApiError ? err.detail : "Could not load CI & test recommendations."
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
    [repoFilter, categoryTab, actionFilter, riskFilter, statusFilter, bundleFilter, debouncedSearch, offset, pageSize]
  );

  const prevFilterSigRef = useRef<string | null>(null);
  const filterSig = `${repoFilter}|${categoryTab}|${actionFilter}|${riskFilter}|${statusFilter}|${bundleFilter?.repo ?? ""}:${bundleFilter?.key ?? ""}|${debouncedSearch}|${pageSize}`;
  const isFilterOffsetResetPending =
    urlReady &&
    prevFilterSigRef.current !== null &&
    prevFilterSigRef.current !== filterSig &&
    offset !== 0;

  useEffect(() => {
    if (!urlReady) return;
    if (prevFilterSigRef.current !== null && prevFilterSigRef.current !== filterSig) {
      setOffset(0);
      setSelectedIds(new Set());
    }
    prevFilterSigRef.current = filterSig;
  }, [urlReady, filterSig]);

  useEffect(() => {
    setSelectedIds(new Set());
  }, [offset]);

  useEffect(() => {
    if (!urlReady) return;
    void loadOverview();
  }, [urlReady, loadOverview]);

  useEffect(() => {
    if (!urlReady || view !== "recommendations" || isFilterOffsetResetPending) return;
    void loadFindings();
  }, [urlReady, view, isFilterOffsetResetPending, loadFindings]);

  const activeRuns = useMemo(() => {
    const byId = new Map<number, NonNullable<AuditOverviewResponse["recent_runs"]>[number]>();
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

  const hasActiveRun = activeRuns.length > 0;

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
      if (view === "recommendations") {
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

  const triggerScan = async (repoId: number, fullName: string) => {
    if (!canEditSettings) return;
    mutationEpochRef.current += 1;
    setScanningRepoId(repoId);
    setNotice(null);
    try {
      const res = await apiFetch<{ status: string }>("/api/audits/ci_tests/scan", {
        method: "POST",
        body: JSON.stringify({ repo_id: repoId }),
      });
      setNotice({
        kind: "success",
        text:
          res.status === "already_queued"
            ? `CI/Test scan already queued for ${shortRepo(fullName)}`
            : `Queued CI/Test scan for ${shortRepo(fullName)}`,
      });
      await loadOverview({ force: true });
    } catch (err) {
      handleForbidden(err);
      setNotice({
        kind: "error",
        text: err instanceof ApiError ? err.detail : "Could not queue CI/Test scan.",
      });
    } finally {
      setScanningRepoId(null);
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
        const res = await apiFetch<{ test_audit_cadence?: AuditCadence }>(
          `/api/settings/repos/${repoId}`,
          {
            method: "PATCH",
            body: JSON.stringify({ test_audit_cadence: cadence }),
          }
        );
        const appliedCadence = res.test_audit_cadence ?? cadence;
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
        setNotice({ kind: "success", text: `Updated CI/Test schedule to ${appliedCadence}` });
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
        const res = await apiFetch<{ test_autofix_mode?: AutofixMode }>(
          `/api/settings/repos/${repoId}`,
          {
            method: "PATCH",
            body: JSON.stringify({ test_autofix_mode: mode }),
          }
        );
        const appliedMode = res.test_autofix_mode ?? mode;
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
        setNotice({ kind: "success", text: `Updated CI/Test Auto-PR mode to ${appliedMode}` });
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
        "/api/audits/ci_tests/autofix",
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
      await Promise.all([loadOverview(), loadFindings()]);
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
      await loadOverview();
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
      await Promise.all([loadOverview(), loadFindings()]);
    } catch (err) {
      setNotice({
        kind: "error",
        text: err instanceof ApiError ? err.detail : "Could not cancel Auto-PR.",
      });
    } finally {
      setBusyJobId(null);
    }
  };

  const copyBundlePrompt = async (repo: string, bundleKey: string, ids: number[]) => {
    const prompt = buildMcpPromptForBundle("ci_tests", repo, bundleKey, ids);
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
      setNotice({ kind: "success", text: `Recommendation #${findingId} marked ${res.finding.status}` });
      await Promise.all([loadOverview(), loadFindings()]);
    } catch (err) {
      setNotice({
        kind: "error",
        text: err instanceof ApiError ? err.detail : "Could not update recommendation.",
      });
    }
  };

  const items = useMemo(() => findingsData?.items || [], [findingsData]);
  const selectableItems = useMemo(
    () => items.filter((item) => item.status === "open" || item.status === "claimed"),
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
      "ci_tests",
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

  const selectedRepoObj = useMemo(
    () => (overview?.repositories || []).find((r) => r.full_name === repoFilter) || null,
    [overview, repoFilter]
  );

  const kpis = overview?.kpis || {};
  const testRatio = Number(kpis.test_to_code_ratio || 0);
  const totalTestCases = Number(kpis.test_cases || 0);
  const estPrunable = Number(kpis.est_prunable_tests || 0);
  const estSavedSec = Number(kpis.est_time_saved_seconds || 0);
  const ciP95 =
    kpis.ci_p95_seconds !== null && kpis.ci_p95_seconds !== undefined
      ? Number(kpis.ci_p95_seconds)
      : null;
  const flakyJobs = Number(kpis.ci_flaky_jobs || 0);
  const autofixAttentionCount =
    Number(kpis.autofix_active_count || 0) + Number(kpis.autofix_ready_count || 0);

  const navTabs: Array<PageTabItem<CiTestView>> = [
    {
      value: "recommendations",
      label: "Recommendations",
      icon: ListChecks,
      count: overview ? Number(kpis.open_total || 0) : undefined,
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
      value: "workflows",
      label: "Workflows & trends",
      icon: Activity,
      count: overview ? (overview.workflows || []).length : undefined,
    },
    {
      value: "repos",
      label: "Repositories",
      icon: FolderGit2,
      count: overview ? Number(kpis.enabled_repos || 0) : undefined,
    },
  ];

  const hasActiveFilters = Boolean(
    actionFilter || riskFilter || bundleFilter || categoryTab !== "all" || search.trim()
  );
  const hasBundles = (overview?.bundles || []).length > 0;

  return (
    <div className="min-h-full bg-[var(--bg-canvas)]">
      <PageHeader
        title="CI/CD & Tests"
        subtitle="Test bloat, mock theater, and slow or flaky workflows — fix via verified Auto-PR or local coding agent"
        actions={
          <>
            {notice && <StatusPill kind={notice.kind}>{notice.text}</StatusPill>}
            {(loading || loadingOverview) && overview && <RevalidatingPill label="Syncing" />}
            <Select
              aria-label="Filter CI and test findings by repository"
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
            ariaLabel="CI/CD and Tests sections"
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
        <div className={kpiStripCellCls}>
          <div className="text-[11.5px] font-medium text-[var(--ink-muted)]">Test / Code ratio</div>
          {!overview && loadingOverview ? (
            <div className="roe-skeleton mt-2 h-7 w-16 rounded" />
          ) : (
            <div
              className={`tabular mt-1 text-[24px] font-semibold tracking-[-0.025em] ${
                testRatio >= 1.5 ? "text-[var(--p1)]" : "text-[var(--ink-primary)]"
              }`}
            >
              {testRatio > 0 ? `${testRatio.toFixed(2)}x` : "—"}
            </div>
          )}
        </div>
        <div className={kpiStripCellCls}>
          <div className="text-[11.5px] font-medium text-[var(--ink-muted)]">Total test cases</div>
          {!overview && loadingOverview ? (
            <div className="roe-skeleton mt-2 h-7 w-16 rounded" />
          ) : (
            <div className="tabular mt-1 text-[24px] font-semibold tracking-[-0.025em] text-[var(--ink-primary)]">
              {formatInt(totalTestCases)}
            </div>
          )}
        </div>
        <button
          type="button"
          aria-pressed={actionFilter === "remove"}
          title="Filter recommendations to removable tests"
          onClick={() => {
            selectView("recommendations");
            setActionFilter(actionFilter === "remove" ? "" : "remove");
          }}
          className={`group relative cursor-pointer ${kpiStripCellCls} text-left transition-colors hover:bg-[var(--bg-hover)] ${
            actionFilter === "remove"
              ? "bg-[var(--accent-soft)]/30 shadow-[inset_0_-2px_0_0_var(--accent)]"
              : "hover:shadow-[inset_0_-2px_0_0_var(--border-strong)]"
          }`}
        >
          <div className="flex items-center justify-between gap-2">
            <span className="text-[11.5px] font-medium text-[var(--ink-muted)]">
              Prunable / consolidatable
            </span>
            <span
              className={`text-[10.5px] font-medium transition-colors ${
                actionFilter === "remove"
                  ? "text-[var(--accent-ink)]"
                  : "text-[var(--ink-muted)] group-hover:text-[var(--accent-ink)]"
              }`}
            >
              {actionFilter === "remove" ? "Filtered" : "Filter"}
            </span>
          </div>
          {!overview && loadingOverview ? (
            <div className="roe-skeleton mt-2 h-7 w-14 rounded" />
          ) : (
            <div className="tabular mt-1 text-[24px] font-semibold tracking-[-0.025em] text-[var(--accent-ink)]">
              {estPrunable > 0 ? `~${formatInt(estPrunable)}` : "0"}
            </div>
          )}
        </button>
        <button
          type="button"
          aria-pressed={view === "workflows"}
          title="Open Workflows & trends telemetry"
          onClick={() => selectView("workflows")}
          className={`group relative cursor-pointer ${kpiStripCellCls} text-left transition-colors hover:bg-[var(--bg-hover)] ${
            view === "workflows"
              ? "bg-[var(--accent-soft)]/30 shadow-[inset_0_-2px_0_0_var(--accent)]"
              : "hover:shadow-[inset_0_-2px_0_0_var(--border-strong)]"
          }`}
        >
          <div className="flex items-center justify-between gap-2">
            <span className="text-[11.5px] font-medium text-[var(--ink-muted)]">
              CI P95 · Flaky jobs
            </span>
            <span
              className={`text-[10.5px] font-medium transition-colors ${
                view === "workflows"
                  ? "text-[var(--accent-ink)]"
                  : "text-[var(--ink-muted)] group-hover:text-[var(--accent-ink)]"
              }`}
            >
              {view === "workflows" ? "Viewing" : "View →"}
            </span>
          </div>
          {!overview && loadingOverview ? (
            <div className="roe-skeleton mt-2 h-7 w-20 rounded" />
          ) : (
            <div className="tabular mt-1 text-[24px] font-semibold tracking-[-0.025em] text-[var(--ink-primary)]">
              {formatDurationSeconds(ciP95)}
              {flakyJobs > 0 && (
                <span className="ml-2 text-[13px] font-medium text-[var(--p1)]">{flakyJobs} flaky</span>
              )}
            </div>
          )}
        </button>
        <div className={kpiStripCellCls}>
          <div className="text-[11.5px] font-medium text-[var(--ink-muted)]">Est. CI time saved</div>
          {!overview && loadingOverview ? (
            <div className="roe-skeleton mt-2 h-7 w-16 rounded" />
          ) : (
            <div className="tabular mt-1 text-[24px] font-semibold tracking-[-0.025em] text-[var(--positive)]">
              {estSavedSec > 0 ? formatDurationSeconds(estSavedSec) : "—"}
            </div>
          )}
        </div>
      </div>

      <ActiveAuditRunsBanner
        kind="ci_tests"
        runs={activeRuns}
        refreshing={loadingOverview}
        onRefresh={async () => {
          await loadOverview({ force: true });
          if (view === "recommendations") await loadFindings({ force: true });
        }}
        onSelectRepo={(fullName) => selectRepo(fullName)}
      />

      {view === "autofix" && (
        <AutofixJobsTab
          jobs={overview?.autofix_jobs || []}
          busyJobId={busyJobId}
          onRetry={retryAutofixJob}
          onCancel={cancelAutofixJob}
          onRefresh={() => loadOverview({ force: true })}
          onGoToFindings={() => selectView("recommendations")}
          loading={loadingOverview}
        />
      )}

      {view === "repos" && (
        <AuditReposTab
          kind="ci_tests"
          repos={overview?.repositories || []}
          canEdit={canEditSettings}
          loading={loadingOverview}
          scanningRepoId={scanningRepoId}
          savingRepoIds={savingRepoIds}
          onScan={triggerScan}
          onCadenceChange={updateRepoCadence}
          onAutofixModeChange={updateRepoAutofixMode}
          onSelectRepoFindings={(fullName) => {
            setRepoFilter(fullName);
            setBundleFilter(null);
            setView("recommendations");
            syncUrl("recommendations", fullName);
          }}
        />
      )}

      {view === "workflows" && (
        <div className="divide-y divide-[var(--border-hairline)]">
          {/* GitHub Actions Workflows Table */}
          <section className="bg-[var(--bg-surface)]">
            <TableSectionHeader
              title="GitHub Actions workflow telemetry"
              count={(overview?.workflows || []).length}
              description="Measured across recent completed runs; flaky counts reflect the exact same commit SHA failing and passing on re-run"
              actions={
                <span className="tabular text-[12px] text-[var(--ink-muted)]">
                  {Number(kpis.ci_weekly_minutes || 0).toFixed(1)} min/wk tracked
                </span>
              }
            />
            {loadingOverview && !overview ? (
              <DashboardSkeleton variant="table" label="Loading workflow telemetry" />
            ) : (
              <div className="overflow-x-auto">
                <table className="w-full border-collapse text-left text-[13px]">
                  <thead>
                    <tr className={tableHeaderRowCls}>
                      <th className="py-2.5 pl-6 pr-3">Workflow</th>
                      <th className="px-3 py-2.5">Repository</th>
                      <th className="px-3 py-2.5 text-right">Runs</th>
                      <th className="px-3 py-2.5 text-right">P50</th>
                      <th className="px-3 py-2.5 text-right">P95</th>
                      <th className="px-3 py-2.5 text-right">Weekly min</th>
                      <th className="px-3 py-2.5 text-right">Fail rate</th>
                      <th className="py-2.5 pl-3 pr-6 text-right">Flaky SHAs</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[var(--border-hairline)]">
                    {(overview?.workflows || []).map((wf, idx) => (
                      <tr key={`${wf.repository}-${wf.name}-${idx}`} className={tableRowHoverCls}>
                        <td className="py-3 pl-6 pr-3">
                          <div className="font-medium text-[var(--ink-primary)]">{wf.name}</div>
                          {wf.path && (
                            <div className="font-mono text-[11px] text-[var(--ink-muted)]">{wf.path}</div>
                          )}
                        </td>
                        <td className="whitespace-nowrap px-3 py-3 font-mono text-[12px] text-[var(--ink-secondary)]">
                          {shortRepo(wf.repository)}
                        </td>
                        <td className="tabular whitespace-nowrap px-3 py-3 text-right">{wf.runs}</td>
                        <td className="tabular whitespace-nowrap px-3 py-3 text-right text-[var(--ink-secondary)]">
                          {formatDurationSeconds(wf.p50_seconds)}
                        </td>
                        <td className="tabular whitespace-nowrap px-3 py-3 text-right font-medium text-[var(--ink-primary)]">
                          {formatDurationSeconds(wf.p95_seconds)}
                        </td>
                        <td className="tabular whitespace-nowrap px-3 py-3 text-right text-[var(--ink-secondary)]">
                          {wf.weekly_minutes.toFixed(1)}m
                        </td>
                        <td className="tabular whitespace-nowrap px-3 py-3 text-right">
                          <span
                            className={
                              wf.failure_rate_pct >= 25
                                ? "font-medium text-[var(--p0)]"
                                : "text-[var(--ink-secondary)]"
                            }
                          >
                            {wf.failure_rate_pct.toFixed(1)}%
                          </span>
                        </td>
                        <td className="tabular whitespace-nowrap py-3 pl-3 pr-6 text-right">
                          <span
                            className={
                              wf.flaky_shas > 0 ? "font-semibold text-[var(--p1)]" : "text-[var(--ink-muted)]"
                            }
                          >
                            {wf.flaky_shas}
                          </span>
                        </td>
                      </tr>
                    ))}
                    {(overview?.workflows || []).length === 0 && (
                      <tr>
                        <td colSpan={8} className="p-0">
                          <EmptyState
                            title="No GitHub Actions telemetry recorded yet"
                            description="Run a CI/Test scan on a repository with Actions read permissions to track workflow latency and flakiness."
                            action={
                              <button
                                type="button"
                                onClick={() => selectView("repos")}
                                className={buttonSecondaryCls}
                              >
                                Open Repositories
                              </button>
                            }
                          />
                        </td>
                      </tr>
                    )}
                  </tbody>
                </table>
              </div>
            )}
          </section>

          {/* Test Suite Bloat Trend Table */}
          <section className="bg-[var(--bg-surface)]">
            <TableSectionHeader
              title="Test suite growth & ratio history"
              count={(overview?.trends || []).length}
              description="Track test count, test-to-code ratio, and estimated prunable tests across weekly snapshots"
            />
            {loadingOverview && !overview ? (
              <DashboardSkeleton variant="table" label="Loading snapshot history" />
            ) : (
              <div className="overflow-x-auto">
                <table className="w-full border-collapse text-left text-[13px]">
                  <thead>
                    <tr className={tableHeaderRowCls}>
                      <th className="py-2.5 pl-6 pr-3">Snapshot</th>
                      <th className="px-3 py-2.5">Repository</th>
                      <th className="px-3 py-2.5">Commit</th>
                      <th className="px-3 py-2.5 text-right">Test cases</th>
                      <th className="px-3 py-2.5 text-right">Test / Prod LOC</th>
                      <th className="px-3 py-2.5 text-right">Ratio</th>
                      <th className="py-2.5 pl-3 pr-6 text-right">Prunable est.</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[var(--border-hairline)]">
                    {(overview?.trends || [])
                      .slice()
                      .reverse()
                      .map((pt) => (
                        <tr key={pt.run_id} className={tableRowHoverCls}>
                          <td
                            className="tabular whitespace-nowrap py-3 pl-6 pr-3 text-[12px] text-[var(--ink-muted)]"
                            title={formatLocalDateTimeFull(pt.completed_at)}
                          >
                            {formatLocalDateTime(pt.completed_at)}
                          </td>
                          <td className="whitespace-nowrap px-3 py-3 font-mono text-[12px] text-[var(--ink-secondary)]">
                            {shortRepo(pt.repository)}
                          </td>
                          <td className="whitespace-nowrap px-3 py-3 font-mono text-[11.5px] text-[var(--ink-muted)]">
                            {pt.commit_sha ? (
                              <a
                                href={githubCommitUrl(pt.repository, pt.commit_sha)}
                                target="_blank"
                                rel="noreferrer"
                                className="hover:text-[var(--accent-ink)] hover:underline"
                              >
                                {pt.commit_sha.slice(0, 7)}
                              </a>
                            ) : (
                              "—"
                            )}
                          </td>
                          <td className="tabular whitespace-nowrap px-3 py-3 text-right font-medium text-[var(--ink-primary)]">
                            {formatInt(pt.test_cases)}
                          </td>
                          <td className="tabular whitespace-nowrap px-3 py-3 text-right text-[var(--ink-secondary)]">
                            {formatInt(pt.test_loc)} / {formatInt(pt.prod_loc)}
                          </td>
                          <td className="tabular whitespace-nowrap px-3 py-3 text-right">
                            <span
                              className={
                                pt.test_to_code_ratio >= 1.5
                                  ? "font-semibold text-[var(--p1)]"
                                  : "text-[var(--ink-primary)]"
                              }
                            >
                              {pt.test_to_code_ratio.toFixed(2)}x
                            </span>
                          </td>
                          <td className="tabular whitespace-nowrap py-3 pl-3 pr-6 text-right text-[var(--positive)]">
                            {pt.estimated_prunable_tests > 0 ? `-${formatInt(pt.estimated_prunable_tests)}` : "0"}
                          </td>
                        </tr>
                      ))}
                    {(overview?.trends || []).length === 0 && (
                      <tr>
                        <td colSpan={7} className="p-0">
                          <EmptyState
                            compact
                            title="No completed CI/Test snapshots yet"
                            description="Completed scans will record test count and ratio snapshots here."
                          />
                        </td>
                      </tr>
                    )}
                  </tbody>
                </table>
              </div>
            )}
          </section>
        </div>
      )}

      {view === "recommendations" && (
        <>
          <AuditFixPacksStrip
            kind="ci_tests"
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
            title="CI & test recommendations"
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
            description="Click Auto-PR to let Bisect open a verified PR, Prompt to clean up locally with Antigravity or Claude Code, or select any row for evidence and patch sketches."
            actions={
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
            }
          />

          {/* Filter Toolbar */}
          <div className={toolbarCls}>
            <div className="flex flex-wrap items-center gap-2.5">
              <SearchInput
                value={search}
                onChange={(e) => setSearch(e.target.value)}
                placeholder="Search test file, workflow, or symbol…"
                wrapperClassName="w-60 sm:w-68"
              />
              <Select
                size="md"
                aria-label="Filter recommendations by category"
                value={categoryTab}
                wrapperClassName="w-[158px]"
                onChange={(e) => setCategoryTab(e.target.value as CiTestCategoryTab)}
              >
                <option value="all">All categories</option>
                <option value="legacy">Legacy &amp; Dead</option>
                <option value="mock_theater">Mock theater</option>
                <option value="redundant_test">Redundant</option>
                <option value="slow_skipped">Slow &amp; Skipped</option>
                <option value="ci">CI Workflows</option>
              </Select>
              <SegmentedControl
                ariaLabel="Filter CI and test recommendations by risk level"
                value={riskFilter}
                options={[
                  { value: "", label: "All risk" },
                  { value: "low", label: "Low" },
                  { value: "medium", label: "Medium" },
                  { value: "high", label: "High" },
                ]}
                onChange={setRiskFilter}
              />
            </div>

            <div className="flex flex-wrap items-center gap-2">
              <Select
                size="md"
                aria-label="Filter by recommended action"
                value={actionFilter}
                wrapperClassName="w-[136px]"
                onChange={(e) => setActionFilter(e.target.value)}
              >
                <option value="">All actions</option>
                <option value="remove">Remove</option>
                <option value="consolidate">Consolidate</option>
                <option value="rewrite">Rewrite</option>
                <option value="speed_up">Speed up</option>
                <option value="optimize_ci">Optimize CI</option>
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
                  onClick={() => {
                    setCategoryTab("all");
                    setActionFilter("");
                    setRiskFilter("");
                    setBundleFilter(null);
                    setSearch("");
                  }}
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
                    Clean up together in{" "}
                    <code className="font-mono text-[12px] text-[var(--ink-primary)]">
                      {shortRepo(singleSelectedRepo)}
                    </code>
                    {selectedItems.length > 15 && (
                      <span className="ml-1.5 text-[11.5px] text-[var(--ink-muted)]">
                        (Auto-PR includes up to 15 items per PR)
                      </span>
                    )}
                  </span>
                ) : (
                  <span className="text-[var(--p1)]">
                    Select recommendations from a single repository to combine them into one PR or prompt.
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
                          ? "Open one verified Auto-PR for selected recommendations (up to 15 per PR)"
                          : "Auto-PR is turned off for this repository; enable it in Repositories"
                      }
                      onClick={() => {
                        const batchIds = selectedItems.slice(0, 15).map((i) => i.id);
                        void triggerAutofix({
                          key: "batch",
                          findingIds: batchIds,
                          repo: singleSelectedRepo,
                          label: `${batchIds.length} items in ${shortRepo(singleSelectedRepo)}`,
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

          {/* Recommendations Table */}
          {loading && !findingsData ? (
            <DashboardSkeleton variant="table" label="Loading CI & test recommendations" />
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
                        ariaLabel="Select all open recommendations on this page"
                        onChange={toggleAllVisible}
                      />
                    </th>
                    <th className="px-3 py-2.5">Action / Risk</th>
                    <th className="px-3 py-2.5">Repository</th>
                    <th className="px-3 py-2.5">Recommendation &amp; Target</th>
                    <th className="px-3 py-2.5">Category</th>
                    <th className="px-3 py-2.5 text-right">Est. impact</th>
                    <th className="px-3 py-2.5">Status</th>
                    <th className="py-2.5 pl-3 pr-6 text-right">How to fix</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[var(--border-hairline)]">
                  {items.map((item) => {
                    const estTests = Number(item.remediation?.est_tests_removed || 0);
                    const estSec = Number(item.remediation?.est_time_saved_seconds || 0);
                    const revertChecked = Boolean(item.evidence?.revert_safety_checked);
                    const isFixable = item.status === "open" || item.status === "claimed";
                    const canAutoPr =
                      isFixable && (repoAutofixMode.get(item.repository) || "manual") !== "off";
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
                            ariaLabel={`Select recommendation #${item.id}`}
                            onChange={(checked) => toggleOne(item.id, checked)}
                          />
                        </td>
                        <td className="whitespace-nowrap px-3 py-3">
                          <div className="flex items-center gap-1.5">
                            <ActionBadge action={item.action_type} />
                            <RiskBadge risk={item.risk_level} />
                          </div>
                        </td>
                        <td className="whitespace-nowrap px-3 py-3 font-mono text-[12px] text-[var(--ink-secondary)]">
                          {shortRepo(item.repository)}
                        </td>
                        <td className="max-w-[400px] px-3 py-3">
                          <div className="flex items-center gap-1.5">
                            <span className="truncate font-medium text-[var(--ink-primary)]" title={item.title}>
                              {item.title}
                            </span>
                            {revertChecked && (
                              <span title="Revert-dossier safety shield checked">
                                <ShieldCheck className="h-3.5 w-3.5 shrink-0 text-[var(--positive)]" />
                              </span>
                            )}
                          </div>
                          {item.path && (
                            <div className="mt-0.5 truncate font-mono text-[11px] text-[var(--ink-muted)]">
                              {item.path}
                              {item.start_line ? `:${item.start_line}` : ""}
                            </div>
                          )}
                        </td>
                        <td className="whitespace-nowrap px-3 py-3 text-[12px] text-[var(--ink-secondary)]">
                          {CATEGORY_LABELS[item.category] || item.category}
                        </td>
                        <td className="tabular whitespace-nowrap px-3 py-3 text-right text-[12px]">
                          {estTests > 0 || estSec > 0 ? (
                            <span>
                              {estTests > 0 && (
                                <span className="font-medium text-[var(--positive)]">-{estTests} tests</span>
                              )}
                              {estTests > 0 && estSec > 0 && (
                                <span className="text-[var(--ink-muted)]"> · </span>
                              )}
                              {estSec > 0 && (
                                <span className="text-[var(--ink-secondary)]">
                                  {formatDurationSeconds(estSec)}
                                </span>
                              )}
                            </span>
                          ) : (
                            <span className="text-[var(--ink-muted)]">—</span>
                          )}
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
                                  title="Copy MCP prompt to clean up locally with Antigravity, Claude Code, or Cursor"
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
                          title="No CI/Test recommendations match the current filter"
                          description="Enable weekly CI/Test scans in the Repositories tab to run a scan now, or adjust your active filters."
                          action={
                            <>
                              {hasActiveFilters && (
                                <button
                                  type="button"
                                  onClick={() => {
                                    setCategoryTab("all");
                                    setActionFilter("");
                                    setRiskFilter("");
                                    setBundleFilter(null);
                                    setSearch("");
                                  }}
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
