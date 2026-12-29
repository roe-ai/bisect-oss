"use client";

import {
  AlertTriangle,
  ArrowUpRight,
  Check,
  CheckCircle2,
  Clock,
  Copy,
  ExternalLink,
  GitPullRequest,
  History,
  Loader2,
  RefreshCw,
  Wrench,
  X,
} from "lucide-react";
import Link from "next/link";
import { memo, useCallback, useEffect, useMemo, useRef, useState } from "react";

import { useAuth } from "@/components/auth-context";
import { CostMixBar } from "@/components/cost-mix-bar";
import { DashboardSkeleton } from "@/components/loading";
import { MermaidBlock } from "@/components/mermaid-block";
import {
  AssessedRisksCard,
  CodeTourPanel,
  DiffViewerPanel,
  PrAgentChatPanel,
  PrLiveStrip,
} from "@/components/pr-cockpit-tabs";
import { PullsInboxView, type PrInboxState } from "@/components/pulls-inbox-view";
import { ReviewFirehoseDeck } from "@/components/review-firehose-deck";
import {
  formatLocalDateTime,
  formatLocalDateTimeFull,
  parseTimestamp,
} from "@/lib/time";
import { AutoMergeActionBadge } from "@/components/settings-tabs";
import { ConfidencePill, SeverityBadge, StatusBadge } from "@/components/severity-badge";
import {
  ariaSortValue,
  buttonIconSmCls,
  buttonSecondaryCls,
  buttonSecondarySmCls,
  EmptyState,
  ErrorBanner,
  PageHeader,
  PageTabs,
  Pagination,
  SearchInput,
  SegmentedControl,
  Select,
  SortHeaderButton,
  TableSectionHeader,
  tableHeaderRowCompactCls,
  tableRowHoverCls,
  toolbarCls,
  type SortDirection,
} from "@/components/ui";
import {
  apiFetch,
  apiFetchCached,
  formatPct,
  formatQuotaPct,
  formatTokens,
  formatUsdCompact,
  getCachedApiEntry,
  githubCommitUrl,
  githubPrUrl,
  githubUserUrl,
  isAbortError,
  safeGithubUrl,
  setCachedApiData,
  shortRepo,
} from "@/lib/api";
import { useDocumentVisible, useIdlePause } from "@/lib/use-live-poll";
import type {
  ActiveReviewJob,
  PrLiveState,
  PullsInboxResponse,
  PullsSnapshotResponse,
  ReviewerBackend,
  ReviewRunDetail,
  ReviewRunSummary,
  ReviewRunTurnTrace,
  SourceFilter,
} from "@/lib/types";

function formatElapsedDuration(iso: string | null | undefined, nowMs: number): string {
  const dt = parseTimestamp(iso);
  if (!dt) return "—";
  const sec = Math.max(0, Math.floor((nowMs - dt.getTime()) / 1000));
  if (sec < 60) return `${sec}s`;
  const mins = Math.floor(sec / 60);
  const remSec = sec % 60;
  if (mins < 60) return `${mins}m ${String(remSec).padStart(2, "0")}s`;
  const hrs = Math.floor(mins / 60);
  const remMin = mins % 60;
  return `${hrs}h ${remMin}m`;
}

function formatCountdown(iso: string | null | undefined, nowMs: number): string | null {
  const dt = parseTimestamp(iso);
  if (!dt) return null;
  const sec = Math.ceil((dt.getTime() - nowMs) / 1000);
  if (sec <= 0) return null;
  if (sec < 60) return `${sec}s`;
  return `${Math.floor(sec / 60)}m ${sec % 60}s`;
}

function formatCliUsageMethod(method: string | null | undefined): string | null {
  if (!method) return null;
  if (method === "measured_isolated") return "direct measurement";
  if (method === "measured_raw") return "measured delta";
  if (method === "calibrated") return "calibrated";
  if (method === "zero_tokens") return "0 tokens";
  if (method.startsWith("estimated_")) return "calibrated from active window";
  return method.replace(/_/g, " ");
}

function cliRunTooltip(r: {
  cli_weekly_usage_pct?: number | null;
  cli_5h_usage_pct?: number | null;
  cost_usd?: number;
  cli_usage_method?: string | null;
}): string {
  const parts: string[] = [];
  if (r.cli_weekly_usage_pct != null) {
    parts.push(`${formatQuotaPct(r.cli_weekly_usage_pct)} of weekly CLI limit`);
  } else {
    parts.push("Included in Antigravity CLI plan");
  }
  if (r.cli_5h_usage_pct != null) {
    parts.push(`${formatQuotaPct(r.cli_5h_usage_pct)} of 5h limit`);
  }
  if (r.cost_usd && r.cost_usd > 0) {
    parts.push(`~${formatUsdCompact(r.cost_usd)} API-equiv ref (not billed to Gemini API)`);
  }
  const m = formatCliUsageMethod(r.cli_usage_method);
  if (m) parts.push(m);
  return parts.join(" · ");
}

function formatTriggerLabel(triggerType: string): string {
  if (triggerType === "retrigger") return "Retrigger";
  if (triggerType === "mention") return "@mention";
  if (triggerType === "pr_opened") return "PR opened";
  if (triggerType === "synchronize") return "New push";
  if (triggerType === "thread_reply") return "Thread reply";
  if (triggerType === "teach_rule") return "Teach rule";
  if (triggerType === "fix_pr") return "@bisect fix";
  if (triggerType === "fix_ci") return "@bisect fix-ci";
  if (triggerType === "ci_diagnosis") return "CI forensics";
  if (triggerType === "preview_smoke") return "Preview smoke";
  return triggerType;
}

function prKey(repository: string, prNumber: number): string {
  return `${repository}#${prNumber}`;
}

function extractTurnTraces(traces: ReviewRunDetail["traces"]): ReviewRunTurnTrace[] {
  if (!traces) return [];
  const raw = Array.isArray(traces) ? traces : traces.turns;
  if (!Array.isArray(raw)) return [];
  return raw.filter(
    (item): item is ReviewRunTurnTrace =>
      typeof item === "object" && item !== null && typeof (item as ReviewRunTurnTrace).turn === "number"
  );
}

function readableError(err: unknown): string {
  if (!(err instanceof Error)) return "Request failed.";
  try {
    const parsed = JSON.parse(err.message) as { detail?: unknown };
    if (typeof parsed.detail === "string" && parsed.detail.trim()) return parsed.detail;
  } catch {
    // Plain-text error body.
  }
  return err.message || "Request failed.";
}

const DEFAULT_RUNS_PAGE_SIZE = 25;
const RUNS_PAGE_SIZE_OPTIONS = [10, 25, 50, 100];

type RunsSortBy =
  | "started_at"
  | "pr"
  | "confidence_score"
  | "round_number"
  | "findings_count"
  | "pr_author"
  | "reviewer"
  | "effort"
  | "cache_hit_pct"
  | "latency_ms"
  | "cost";

const VALID_RUNS_SORTS: ReadonlySet<string> = new Set([
  "started_at",
  "pr",
  "confidence_score",
  "round_number",
  "findings_count",
  "pr_author",
  "reviewer",
  "effort",
  "cache_hit_pct",
  "latency_ms",
  "cost",
]);

function defaultRunsSortDir(key: RunsSortBy): SortDirection {
  return key === "pr" || key === "pr_author" || key === "reviewer" ? "asc" : "desc";
}
const PULLS_IDLE_PAUSE_MS = 20 * 60_000;
const PULLS_ACTIVE_JOB_IDLE_PAUSE_MS = 60 * 60_000;
const SSE_RECONNECT_BASE_MS = 3_000;
const SSE_RECONNECT_MAX_MS = 30_000;
const SSE_FALLBACK_POLL_MS = 20_000;
const SSE_AUTH_PROBE_COOLDOWN_MS = 30_000;

function computePullsSnapshotSig(res: PullsSnapshotResponse): string {
  const itemsSig = (res.items || [])
    .map(
      (r) =>
        `${r.id}:${r.status}:${r.confidence_score ?? ""}:${r.findings_count}:${r.round_number}:${r.latency_ms ?? ""}`
    )
    .join(",");
  const jobsSig = (res.active_jobs || [])
    .map(
      (j) =>
        `${j.id}:${j.status}:${j.attempts}:${j.locked_at ?? ""}:${j.next_attempt_at ?? ""}:${j.error_message ?? ""}`
    )
    .join(",");
  return `${res.effective_backend ?? ""}|${res.total ?? 0}|${res.active_counts?.running ?? 0}/${res.active_counts?.queued ?? 0}|${jobsSig}|${itemsSig}`;
}

/** Isolated 1-second ticker so active-job clocks never re-render the full pulls table. */
function useLiveSecondTick(active: boolean): number {
  const visible = useDocumentVisible();
  const [nowMs, setNowMs] = useState(() => Date.now());
  useEffect(() => {
    if (!active || !visible) return;
    setNowMs(Date.now());
    const id = window.setInterval(() => setNowMs(Date.now()), 1000);
    return () => window.clearInterval(id);
  }, [active, visible]);
  return nowMs;
}

const ActiveJobElapsed = memo(function ActiveJobElapsed({ job }: { job: ActiveReviewJob }) {
  const nowMs = useLiveSecondTick(true);
  const isRunning = job.status === "running";
  const retryCountdown = !isRunning ? formatCountdown(job.next_attempt_at, nowMs) : null;
  if (isRunning) {
    return <>{formatElapsedDuration(job.locked_at || job.created_at, nowMs)}</>;
  }
  if (retryCountdown) {
    return <>Retry in {retryCountdown}</>;
  }
  return <>Waiting {formatElapsedDuration(job.created_at, nowMs)}</>;
});

const DetailActiveJobBanner = memo(function DetailActiveJobBanner({
  job,
}: {
  job: ActiveReviewJob;
}) {
  const nowMs = useLiveSecondTick(true);
  return (
    <div className="flex items-center gap-2 rounded-md border border-[#fed7aa] bg-[var(--accent-soft)] px-3.5 py-2.5 text-[12.5px] text-[var(--accent-ink)]">
      {job.status === "running" ? (
        <Loader2 className="h-3.5 w-3.5 shrink-0 animate-spin" />
      ) : (
        <Clock className="h-3.5 w-3.5 shrink-0" />
      )}
      <span>
        {job.status === "running"
          ? `Re-review job #${job.id} is running (${formatElapsedDuration(
              job.locked_at || job.created_at,
              nowMs
            )} elapsed) — results will stream in automatically.`
          : `Re-review job #${job.id} is queued (${formatElapsedDuration(
              job.created_at,
              nowMs
            )} waiting) — it will start as soon as a worker is free.`}
      </span>
    </div>
  );
});

export default function CodeReviewsPage() {
  const { agyEnabled, activeOrg } = useAuth();
  const [viewMode, setViewMode] = useState<"inbox" | "runs">("inbox");
  const [prState, setPrState] = useState<PrInboxState>("open");
  const [inboxRefreshToken, setInboxRefreshToken] = useState(0);
  const [inboxManualRefreshToken, setInboxManualRefreshToken] = useState(0);
  const [source, setSource] = useState<SourceFilter>("all");
  const [repo, setRepo] = useState("");
  const [debouncedRepo, setDebouncedRepo] = useState("");
  const [prFilter, setPrFilter] = useState<number | null>(null);
  const [runsSort, setRunsSort] = useState<{ key: RunsSortBy; dir: SortDirection }>({
    key: "started_at",
    dir: "desc",
  });
  const runsSortBy = runsSort.key;
  const runsSortDir = runsSort.dir;
  const [runsPage, setRunsPage] = useState<number>(1);
  const [runsPageSize, setRunsPageSize] = useState<number>(DEFAULT_RUNS_PAGE_SIZE);
  const [runsTotal, setRunsTotal] = useState<number>(0);
  const [runsTotalLoaded, setRunsTotalLoaded] = useState(false);
  const [allRunsTotal, setAllRunsTotal] = useState<number | null>(
    () =>
      getCachedApiEntry<PullsInboxResponse>(
        "/api/pulls/inbox|state=open|source=all|sort=activity|page=1|page_size=20"
      )?.data?.runs_total ??
      getCachedApiEntry<PullsSnapshotResponse>(
        `/api/pulls|limit=${DEFAULT_RUNS_PAGE_SIZE}|offset=0|source=all`
      )?.data?.total ??
      null
  );
  const [inboxStateCounts, setInboxStateCounts] = useState<{
    open: number;
    closed: number;
    all: number;
  } | null>(
    () =>
      getCachedApiEntry<PullsInboxResponse>(
        "/api/pulls/inbox|state=open|source=all|sort=activity|page=1|page_size=20"
      )?.data?.state_counts ?? null
  );
  const [runsError, setRunsError] = useState<string | null>(null);
  const [urlReady, setUrlReady] = useState(false);
  const pendingRoundRef = useRef<number | null>(null);
  const pendingAutoOpenRef = useRef(false);
  const [runs, setRuns] = useState<ReviewRunSummary[]>([]);
  const [firehoseRuns, setFirehoseRuns] = useState<ReviewRunSummary[]>(
    () =>
      getCachedApiEntry<PullsInboxResponse>(
        "/api/pulls/inbox|state=open|source=all|sort=activity|page=1|page_size=20"
      )?.data?.recent_runs ?? []
  );
  const [activeJobs, setActiveJobs] = useState<ActiveReviewJob[]>(
    () =>
      getCachedApiEntry<PullsInboxResponse>(
        "/api/pulls/inbox|state=open|source=all|sort=activity|page=1|page_size=20"
      )?.data?.active_jobs ?? []
  );
  const [activeCounts, setActiveCounts] = useState<{ running: number; queued: number }>(
    () =>
      getCachedApiEntry<PullsInboxResponse>(
        "/api/pulls/inbox|state=open|source=all|sort=activity|page=1|page_size=20"
      )?.data?.active_counts ?? { running: 0, queued: 0 }
  );
  const [effectiveBackend, setEffectiveBackend] = useState<ReviewerBackend | null>(null);
  const [streamState, setStreamState] = useState<"connecting" | "live" | "reconnecting">("connecting");
  const [liveEnabled, setLiveEnabled] = useState(true);
  const [refreshing, setRefreshing] = useState(false);
  const [lastUpdatedAt, setLastUpdatedAt] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const [detail, setDetail] = useState<ReviewRunDetail | null>(null);
  const [detailRunId, setDetailRunId] = useState<number | null>(null);
  const [detailLoading, setDetailLoading] = useState(false);
  const [detailError, setDetailError] = useState<string | null>(null);
  const [traceExpanded, setTraceExpanded] = useState(false);
  const [cockpitTab, setCockpitTab] = useState<"overview" | "tour" | "diff" | "chat">("overview");
  const [liveState, setLiveState] = useState<PrLiveState | null>(null);
  const [liveLoading, setLiveLoading] = useState(false);
  const [selectedDiffFile, setSelectedDiffFile] = useState<string | null>(null);
  const [copiedPromptKey, setCopiedPromptKey] = useState<string | null>(null);

  const copyPromptText = useCallback((key: string, text: string) => {
    if (!text) return;
    navigator.clipboard?.writeText(text).then(() => {
      setCopiedPromptKey(key);
      window.setTimeout(() => {
        setCopiedPromptKey((prev) => (prev === key ? null : prev));
      }, 2000);
    }).catch(() => {});
  }, []);
  const [retriggering, setRetriggering] = useState(false);
  const [retriggeringPrKey, setRetriggeringPrKey] = useState<string | null>(null);
  const [rowRetriggerError, setRowRetriggerError] = useState<string | null>(null);
  const [retriggerMsg, setRetriggerMsg] = useState<{ kind: "ok" | "err"; text: string } | null>(null);

  const visible = useDocumentVisible();
  const { isIdle, markActive } = useIdlePause(
    activeJobs.length > 0 && streamState === "live"
      ? PULLS_ACTIVE_JOB_IDLE_PAUSE_MS
      : PULLS_IDLE_PAUSE_MS,
    liveEnabled
  );
  const isIdlePaused = liveEnabled && isIdle;
  const detailCtrlRef = useRef<AbortController | null>(null);
  const lastSnapSigRef = useRef<string>("");
  const lastLoadedQsRef = useRef<string>("");
  const hadConnectedEverRef = useRef<boolean>(false);

  const syncRunQueryParam = useCallback((id: number | null) => {
    if (typeof window === "undefined") return;
    const url = new URL(window.location.href);
    if (id === null) url.searchParams.delete("run");
    else url.searchParams.set("run", String(id));
    window.history.replaceState(null, "", url.pathname + url.search);
  }, []);

  const clearPrFilter = () => {
    setPrFilter(null);
    pendingAutoOpenRef.current = false;
    pendingRoundRef.current = null;
    if (typeof window !== "undefined") {
      const url = new URL(window.location.href);
      url.searchParams.delete("pr");
      url.searchParams.delete("round");
      window.history.replaceState(null, "", url.pathname + url.search);
    }
  };

  const openRun = useCallback(
    (id: number, updateUrl = true) => {
      detailCtrlRef.current?.abort();
      const ctrl = new AbortController();
      detailCtrlRef.current = ctrl;
      setDetailRunId(id);
      setDetailLoading(true);
      setDetailError(null);
      setTraceExpanded(false);
      setRetriggerMsg(null);
      setCockpitTab("overview");
      setSelectedDiffFile(null);
      setLiveState(null);
      setLiveLoading(true);
      if (updateUrl) syncRunQueryParam(id);

      // Fire detail and live GitHub state in parallel (eliminates serial waterfall on drawer open).
      apiFetch<ReviewRunDetail>(`/api/pulls/${id}`, { signal: ctrl.signal })
        .then((res) => {
          if (ctrl.signal.aborted) return;
          setDetail(res);
          setDetailLoading(false);
        })
        .catch((err) => {
          if (isAbortError(err) || ctrl.signal.aborted) return;
          setDetail(null);
          setDetailError(readableError(err));
          setDetailLoading(false);
        });

      apiFetch<PrLiveState>(`/api/pulls/${id}/live`, {
        signal: ctrl.signal,
        timeoutMs: 15_000,
      })
        .then((res) => {
          if (!ctrl.signal.aborted) setLiveState(res);
        })
        .catch((err) => {
          if (isAbortError(err) || ctrl.signal.aborted) return;
          setLiveState({ available: false, checks: [], files: [] });
        })
        .finally(() => {
          if (!ctrl.signal.aborted) setLiveLoading(false);
        });
    },
    [syncRunQueryParam]
  );

  const closeRun = useCallback(() => {
    detailCtrlRef.current?.abort();
    detailCtrlRef.current = null;
    setDetail(null);
    setDetailRunId(null);
    setDetailLoading(false);
    setDetailError(null);
    setTraceExpanded(false);
    setLiveState(null);
    setLiveLoading(false);
    setSelectedDiffFile(null);
    setRetriggerMsg(null);
    syncRunQueryParam(null);
  }, [syncRunQueryParam]);

  useEffect(() => {
    if (detailRunId === null && !detail) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") closeRun();
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [detailRunId, detail, closeRun]);

  useEffect(() => {
    return () => {
      detailCtrlRef.current?.abort();
    };
  }, []);

  const refreshSnapshotRef = useRef<(() => void) | null>(null);
  const authProbeInFlightRef = useRef(false);
  const streamStateRef = useRef<"connecting" | "live" | "reconnecting">("connecting");

  const updateStreamState = useCallback((next: "connecting" | "live" | "reconnecting") => {
    streamStateRef.current = next;
    setStreamState(next);
  }, []);

  const handleRetrigger = async () => {
    if (!detail || retriggering) return;
    setRetriggering(true);
    setRetriggerMsg(null);
    try {
      const res = await apiFetch<{ status: string; job_id: number; head_sha: string }>("/api/pulls/retrigger", {
        method: "POST",
        body: JSON.stringify({ repo: detail.repository, pr_number: detail.pr_number }),
      });
      setRetriggerMsg({
        kind: "ok",
        text:
          res.status === "already_queued"
            ? `Review already queued or running (job #${res.job_id} on ${res.head_sha.slice(0, 7)}).`
            : `Queued re-review job #${res.job_id} on ${res.head_sha.slice(0, 7)}.`,
      });
      markActive();
      refreshSnapshotRef.current?.();
      setInboxRefreshToken((t) => t + 1);
    } catch (err: unknown) {
      setRetriggerMsg({ kind: "err", text: readableError(err) });
    } finally {
      setRetriggering(false);
    }
  };

  const handleRowRetrigger = async (repository: string, prNumber: number) => {
    const key = prKey(repository, prNumber);
    if (retriggeringPrKey === key) return;
    setRetriggeringPrKey(key);
    setRowRetriggerError(null);
    try {
      await apiFetch<{ status: string; job_id: number; head_sha: string }>("/api/pulls/retrigger", {
        method: "POST",
        body: JSON.stringify({ repo: repository, pr_number: prNumber }),
      });
      markActive();
      refreshSnapshotRef.current?.();
      setInboxRefreshToken((t) => t + 1);
    } catch (err: unknown) {
      setRowRetriggerError(`${shortRepo(repository)} #${prNumber}: ${readableError(err)}`);
    } finally {
      setRetriggeringPrKey(null);
    }
  };

  const handleSyncInboxMeta = useCallback(
    (meta: {
      stateCounts: { open: number; closed: number; all: number };
      activeJobs?: ActiveReviewJob[];
      activeCounts?: { running: number; queued: number };
      recentRuns?: ReviewRunSummary[];
      runsTotal?: number;
      effectiveBackend?: ReviewerBackend;
      lastUpdatedAt: string;
    }) => {
      if (meta.stateCounts) setInboxStateCounts(meta.stateCounts);
      if (Array.isArray(meta.activeJobs)) setActiveJobs(meta.activeJobs);
      if (meta.activeCounts) setActiveCounts(meta.activeCounts);
      if (Array.isArray(meta.recentRuns)) setFirehoseRuns(meta.recentRuns);
      if (typeof meta.runsTotal === "number") setAllRunsTotal(meta.runsTotal);
      if (meta.effectiveBackend) setEffectiveBackend(meta.effectiveBackend);
      setLastUpdatedAt(meta.lastUpdatedAt);
      setRefreshing(false);
    },
    []
  );

  const handleInboxRefreshSettled = useCallback(() => {
    setRefreshing(false);
  }, []);

  const handleViewModeChange = (next: "inbox" | "runs") => {
    if (next === viewMode) return;
    setViewMode(next);
    setRunsError(null);
    if (typeof window !== "undefined") {
      const url = new URL(window.location.href);
      url.searchParams.delete("page");
      url.searchParams.delete("page_size");
      url.searchParams.delete("sort");
      url.searchParams.delete("sort_dir");
      if (next === "runs") {
        url.searchParams.set("view", "runs");
      } else {
        url.searchParams.delete("view");
        url.searchParams.delete("repo");
        url.searchParams.delete("pr");
        url.searchParams.delete("round");
      }
      window.history.replaceState(null, "", url.pathname + url.search);
    }
    if (next === "runs") {
      setRunsPage(1);
      setRunsSort({ key: "started_at", dir: "desc" });
    }
  };

  const toggleRunsSort = useCallback((key: RunsSortBy) => {
    setRunsSort((prev) =>
      prev.key === key
        ? { key, dir: prev.dir === "desc" ? "asc" : "desc" }
        : { key, dir: defaultRunsSortDir(key) }
    );
  }, []);

  useEffect(() => {
    const sp = new URLSearchParams(window.location.search);
    const rawView = (sp.get("view") || "").trim().toLowerCase();
    const rawState = (sp.get("state") || "").trim().toLowerCase();
    const rawRepo = (sp.get("repo") || "").trim();
    const rawPr = Number(sp.get("pr"));
    const rawRound = Number(sp.get("round"));
    const rawRun = Number(sp.get("run"));
    const rawPage = Number(sp.get("page"));
    const rawPageSize = Number(sp.get("page_size"));
    const rawSort = (sp.get("sort") || "").trim().toLowerCase();
    const rawSortDir = (sp.get("sort_dir") || "").trim().toLowerCase();

    const startInRuns =
      rawView === "runs" ||
      (Number.isInteger(rawPr) && rawPr > 0 && rawView !== "inbox");
    if (startInRuns) {
      setViewMode("runs");
      if (Number.isInteger(rawPage) && rawPage >= 1) setRunsPage(rawPage);
      if (RUNS_PAGE_SIZE_OPTIONS.includes(rawPageSize)) setRunsPageSize(rawPageSize);
      const hydratedKey: RunsSortBy = VALID_RUNS_SORTS.has(rawSort)
        ? (rawSort as RunsSortBy)
        : "started_at";
      const hydratedDir: SortDirection =
        rawSortDir === "asc" || rawSortDir === "desc"
          ? rawSortDir
          : defaultRunsSortDir(hydratedKey);
      if (hydratedKey !== "started_at" || hydratedDir !== "desc") {
        setRunsSort({ key: hydratedKey, dir: hydratedDir });
      }
    }
    if (rawState === "open" || rawState === "closed" || rawState === "all") {
      setPrState(rawState);
    }
    if (rawRepo) {
      setRepo(rawRepo);
      setDebouncedRepo(rawRepo);
    }
    if (Number.isInteger(rawPr) && rawPr > 0) {
      setPrFilter(rawPr);
      if (!(Number.isInteger(rawRun) && rawRun > 0)) {
        pendingAutoOpenRef.current = true;
        pendingRoundRef.current = Number.isInteger(rawRound) && rawRound > 0 ? rawRound : null;
      }
    }
    if (Number.isInteger(rawRun) && rawRun > 0) {
      openRun(rawRun, false);
    }
    setUrlReady(true);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  // Debounce user-typed repo edits in Review runs view after URL hydration completes
  useEffect(() => {
    if (!urlReady) return;
    const trimmed = repo.trim();
    if (trimmed === debouncedRepo) return;
    const id = window.setTimeout(() => setDebouncedRepo(trimmed), 250);
    return () => window.clearTimeout(id);
  }, [urlReady, repo, debouncedRepo]);

  // Reset runsPage when runs-view filters change (after initial URL hydration).
  const prevRunsFilterSigRef = useRef<string | null>(null);
  const runsFilterSig = `${source}|${debouncedRepo}|${prFilter ?? ""}|${runsSortBy}|${runsSortDir}|${runsPageSize}`;
  const isRunsPageResetPending =
    urlReady &&
    viewMode === "runs" &&
    prevRunsFilterSigRef.current !== null &&
    prevRunsFilterSigRef.current !== runsFilterSig &&
    runsPage !== 1;
  useEffect(() => {
    if (!urlReady) return;
    if (prevRunsFilterSigRef.current !== null && prevRunsFilterSigRef.current !== runsFilterSig) {
      setRunsPage(1);
    }
    prevRunsFilterSigRef.current = runsFilterSig;
  }, [urlReady, runsFilterSig]);

  // Keep ?view=runs, ?repo=, ?page=, ?page_size= in sync while viewing Review runs.
  useEffect(() => {
    if (!urlReady || viewMode !== "runs" || typeof window === "undefined") return;
    const url = new URL(window.location.href);
    url.searchParams.set("view", "runs");
    if (debouncedRepo) url.searchParams.set("repo", debouncedRepo);
    else url.searchParams.delete("repo");
    if (runsPage <= 1) url.searchParams.delete("page");
    else url.searchParams.set("page", String(runsPage));
    if (runsPageSize === DEFAULT_RUNS_PAGE_SIZE) url.searchParams.delete("page_size");
    else url.searchParams.set("page_size", String(runsPageSize));
    if (runsSortBy === "started_at" && runsSortDir === "desc") {
      url.searchParams.delete("sort");
      url.searchParams.delete("sort_dir");
    } else {
      url.searchParams.set("sort", runsSortBy);
      if (runsSortDir === defaultRunsSortDir(runsSortBy)) url.searchParams.delete("sort_dir");
      else url.searchParams.set("sort_dir", runsSortDir);
    }
    window.history.replaceState(null, "", url.pathname + url.search);
  }, [urlReady, viewMode, debouncedRepo, runsPage, runsPageSize, runsSortBy, runsSortDir]);

  const viewModeRef = useRef(viewMode);
  viewModeRef.current = viewMode;
  const onLiveEventRef = useRef<(() => void) | null>(null);

  // Lane 1: Direct Review runs data fetcher (runs ONLY on the Review runs tab; never waits for SSE).
  useEffect(() => {
    if (!urlReady || viewMode !== "runs" || isRunsPageResetPending) return;
    let cancelled = false;
    const runsOffset = (runsPage - 1) * runsPageSize;
    const isDefaultPullsQuery =
      source === "all" &&
      !debouncedRepo &&
      prFilter === null &&
      runsSortBy === "started_at" &&
      runsSortDir === "desc" &&
      runsPage === 1 &&
      runsPageSize === DEFAULT_RUNS_PAGE_SIZE;
    const defaultPullsKey = `/api/pulls|limit=${DEFAULT_RUNS_PAGE_SIZE}|offset=0|source=all`;
    const initialSnapEntry = isDefaultPullsQuery
      ? getCachedApiEntry<PullsSnapshotResponse>(defaultPullsKey)
      : null;
    const initialSnap = initialSnapEntry?.data ?? null;
    const initialSnapFresh = Boolean(initialSnapEntry?.fresh);

    const sp = new URLSearchParams({
      source,
      limit: String(runsPageSize),
      offset: String(runsOffset),
    });
    if (debouncedRepo) sp.set("repo", debouncedRepo);
    if (prFilter !== null) sp.set("pr", String(prFilter));
    if (runsSortBy !== "started_at") sp.set("sort_by", runsSortBy);
    if (runsSortBy !== "started_at" || runsSortDir !== "desc") sp.set("sort_dir", runsSortDir);
    const qs = sp.toString();
    const queryChanged = lastLoadedQsRef.current !== qs;
    if (queryChanged) {
      lastSnapSigRef.current = "";
    }

    let inFlightCtrl: AbortController | null = null;
    let pendingRefresh = false;

    const applySnapshot = (
      res: PullsSnapshotResponse,
      opts?: { fromCache?: boolean; skipCacheWrite?: boolean }
    ) => {
      if (cancelled) return;
      const fromCache = Boolean(opts?.fromCache);
      if (!fromCache) setRunsError(null);
      lastLoadedQsRef.current = qs;
      if (!fromCache && !opts?.skipCacheWrite && isDefaultPullsQuery) {
        setCachedApiData(defaultPullsKey, res);
      }
      const nextSig = computePullsSnapshotSig(res);
      if (nextSig !== lastSnapSigRef.current) {
        lastSnapSigRef.current = nextSig;
        const nextTotal = res.total ?? (res.items || []).length;
        setRuns(res.items || []);
        setRunsTotal(nextTotal);
        setRunsTotalLoaded(true);
        if (!debouncedRepo && prFilter === null && typeof res.total === "number") {
          setAllRunsTotal(res.total);
        }
        if (
          runsPage === 1 &&
          !debouncedRepo &&
          prFilter === null &&
          runsSortBy === "started_at" &&
          runsSortDir === "desc"
        ) {
          setFirehoseRuns((res.items || []).slice(0, 12));
        }
        if (nextTotal > 0) {
          const maxPage = Math.max(1, Math.ceil(nextTotal / runsPageSize));
          if (runsPage > maxPage) {
            setRunsPage(maxPage);
          }
        }
        if (Array.isArray(res.active_jobs)) {
          setActiveJobs(res.active_jobs);
        }
        if (res.active_counts) {
          setActiveCounts(res.active_counts);
        } else if (Array.isArray(res.active_jobs)) {
          setActiveCounts({
            running: res.active_jobs.filter((j) => j.status === "running").length,
            queued: res.active_jobs.filter((j) => j.status === "queued").length,
          });
        }
        if (res.effective_backend) {
          setEffectiveBackend(res.effective_backend);
        }
      }
      setLastUpdatedAt(new Date().toISOString());
      setLoading(false);
      if (pendingAutoOpenRef.current && (res.items || []).length > 0) {
        pendingAutoOpenRef.current = false;
        const targetRound = pendingRoundRef.current;
        pendingRoundRef.current = null;
        const match =
          (targetRound !== null
            ? res.items.find((r) => r.source === "bisect" && r.round_number === targetRound)
            : undefined) ||
          res.items.find((r) => r.source === "bisect") ||
          res.items[0];
        if (match) openRun(match.id, true);
      }
    };

    const fetchOnce = (manual = false, useCache = false) => {
      if (inFlightCtrl && !manual) {
        pendingRefresh = true;
        return;
      }
      if (manual && inFlightCtrl) {
        inFlightCtrl.abort();
      }
      const ctrl = new AbortController();
      inFlightCtrl = ctrl;
      if (manual) {
        setRefreshing(true);
        setRunsError(null);
      }
      const viaCached = !manual && useCache && isDefaultPullsQuery;
      const req = viaCached
        ? apiFetchCached<PullsSnapshotResponse>(defaultPullsKey, `/api/pulls?${qs}`)
        : apiFetch<PullsSnapshotResponse>(`/api/pulls?${qs}`, {
            signal: ctrl.signal,
            timeoutMs: 15_000,
          });
      req
        .then((res) => {
          if (!ctrl.signal.aborted) applySnapshot(res, { skipCacheWrite: viaCached });
        })
        .catch((err) => {
          if (isAbortError(err) || ctrl.signal.aborted) return;
          if (!cancelled) {
            setRunsError(`Could not load review runs: ${readableError(err)}`);
            setLoading(false);
          }
        })
        .finally(() => {
          if (inFlightCtrl === ctrl) inFlightCtrl = null;
          if (!cancelled && manual) setRefreshing(false);
          if (!cancelled && pendingRefresh) {
            pendingRefresh = false;
            fetchOnce(false, false);
          }
        });
    };

    refreshSnapshotRef.current = () => {
      markActive();
      fetchOnce(true, false);
    };
    onLiveEventRef.current = () => fetchOnce(false, false);

    if (initialSnap) {
      applySnapshot(initialSnap, { fromCache: true });
    } else if (queryChanged) {
      setRunsError(null);
      setLoading(true);
    }
    setRefreshing(false);
    if (!initialSnapFresh) {
      fetchOnce(false, true);
    }

    return () => {
      cancelled = true;
      refreshSnapshotRef.current = null;
      onLiveEventRef.current = null;
      inFlightCtrl?.abort();
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [urlReady, viewMode, isRunsPageResetPending, source, debouncedRepo, prFilter, runsSortBy, runsSortDir, runsPage, runsPageSize]);

  // Lane 2: Persistent org-scoped live SSE event stream (never torn down on tab/filter/page changes).
  // Manages explicit exponential-backoff reconnects so HTTP 429/502/503 responses (which put
  // native EventSource into a permanent CLOSED state) and sleep/Wi-Fi drops always self-heal.
  useEffect(() => {
    const streamActive = liveEnabled && visible && !isIdlePaused;
    if (!streamActive) {
      return;
    }

    let cancelled = false;
    let stoppedForAuth = false;
    let es: EventSource | null = null;
    let reconnectTimer: number | null = null;
    let fallbackTimer: number | null = null;
    let eventRefreshTimer: number | null = null;
    let probeCtrl: AbortController | null = null;
    let reconnectAttempt = 0;
    let lastAuthProbeAt = 0;
    let hasConnectedInSession = false;
    let hadDisconnect = false;
    let lastSseSnapSig = "";

    const clearReconnectTimer = () => {
      if (reconnectTimer !== null) {
        window.clearTimeout(reconnectTimer);
        reconnectTimer = null;
      }
    };
    const clearFallbackTimer = () => {
      if (fallbackTimer !== null) {
        window.clearTimeout(fallbackTimer);
        fallbackTimer = null;
      }
    };
    const clearEventRefreshTimer = () => {
      if (eventRefreshTimer !== null) {
        window.clearTimeout(eventRefreshTimer);
        eventRefreshTimer = null;
      }
    };
    const closeStream = () => {
      if (es) {
        es.onopen = null;
        es.onerror = null;
        es.close();
        es = null;
      }
    };

    const triggerActiveViewRefresh = () => {
      if (cancelled || stoppedForAuth || document.visibilityState !== "visible") return;
      if (viewModeRef.current === "inbox") {
        setInboxRefreshToken((t) => t + 1);
      } else {
        onLiveEventRef.current?.();
      }
    };

    const scheduleEventRefresh = () => {
      if (cancelled || stoppedForAuth) return;
      clearEventRefreshTimer();
      eventRefreshTimer = window.setTimeout(() => {
        eventRefreshTimer = null;
        triggerActiveViewRefresh();
      }, 300);
    };

    const scheduleFallbackPoll = () => {
      clearFallbackTimer();
      if (cancelled || stoppedForAuth || streamStateRef.current === "live") return;
      fallbackTimer = window.setTimeout(() => {
        fallbackTimer = null;
        if (cancelled || stoppedForAuth || streamStateRef.current === "live") return;
        if (document.visibilityState === "visible") {
          triggerActiveViewRefresh();
        }
        scheduleFallbackPoll();
      }, SSE_FALLBACK_POLL_MS);
    };

    const maybeProbeAuth = () => {
      const now = Date.now();
      if (
        authProbeInFlightRef.current ||
        now - lastAuthProbeAt < SSE_AUTH_PROBE_COOLDOWN_MS
      ) {
        return;
      }
      lastAuthProbeAt = now;
      authProbeInFlightRef.current = true;
      probeCtrl?.abort();
      const currentProbe = new AbortController();
      probeCtrl = currentProbe;
      const probeTimer = window.setTimeout(() => currentProbe.abort(), 8_000);
      fetch("/api/auth/me", {
        credentials: "same-origin",
        cache: "no-store",
        signal: currentProbe.signal,
      })
        .then((r) => (r.ok ? r.json() : null))
        .then((auth: { auth_required?: boolean; authenticated?: boolean } | null) => {
          if (
            !cancelled &&
            auth?.auth_required &&
            !auth?.authenticated &&
            !window.location.pathname.startsWith("/login")
          ) {
            stoppedForAuth = true;
            closeStream();
            clearReconnectTimer();
            clearFallbackTimer();
            const next = encodeURIComponent(window.location.pathname + window.location.search);
            window.location.replace(`/login?next=${next}`);
          }
        })
        .catch(() => {
          // Network/deploy hiccup — backoff reconnect + fallback poll will keep updating.
        })
        .finally(() => {
          window.clearTimeout(probeTimer);
          if (probeCtrl === currentProbe) probeCtrl = null;
          authProbeInFlightRef.current = false;
        });
    };

    const scheduleReconnect = (immediate = false) => {
      clearReconnectTimer();
      if (cancelled || stoppedForAuth) return;
      const baseDelay = immediate
        ? 500
        : Math.min(SSE_RECONNECT_MAX_MS, SSE_RECONNECT_BASE_MS * 2 ** Math.min(reconnectAttempt, 4));
      const jitter = immediate ? 0 : Math.floor(Math.random() * 1_000);
      reconnectAttempt += 1;
      reconnectTimer = window.setTimeout(() => {
        reconnectTimer = null;
        if (!cancelled && !stoppedForAuth && document.visibilityState === "visible") {
          connectStream();
        }
      }, baseDelay + jitter);
    };

    const connectStream = () => {
      if (cancelled || stoppedForAuth) return;
      closeStream();
      clearReconnectTimer();
      if (typeof window === "undefined" || typeof EventSource === "undefined") {
        updateStreamState("reconnecting");
        scheduleFallbackPoll();
        return;
      }
      const streamSp = new URLSearchParams({ limit: "12", offset: "0" });
      if (activeOrg?.id) {
        streamSp.set("org_id", String(activeOrg.id));
      }
      const nextEs = new EventSource(`/api/pulls/stream?${streamSp.toString()}`, {
        withCredentials: true,
      });
      es = nextEs;

      nextEs.onopen = () => {
        if (cancelled || es !== nextEs) return;
        reconnectAttempt = 0;
        clearReconnectTimer();
        clearFallbackTimer();
        updateStreamState("live");
      };
      nextEs.addEventListener("connected", () => {
        if (cancelled || es !== nextEs) return;
        const isReconnect = hadConnectedEverRef.current || hasConnectedInSession || hadDisconnect;
        hadConnectedEverRef.current = true;
        hasConnectedInSession = true;
        hadDisconnect = false;
        reconnectAttempt = 0;
        clearReconnectTimer();
        clearFallbackTimer();
        updateStreamState("live");
        if (isReconnect) {
          // Reconcile missed updates after returning from idle/hidden or recovering from a drop.
          scheduleEventRefresh();
        }
      });
      const onCoordinatorJobEvent = () => {
        if (cancelled || es !== nextEs) return;
        reconnectAttempt = 0;
        updateStreamState("live");
        clearFallbackTimer();
        scheduleEventRefresh();
      };
      for (const evtName of [
        "job.queued",
        "review_job.started",
        "review_job.completed",
        "review_job.failed",
      ] as const) {
        nextEs.addEventListener(evtName, onCoordinatorJobEvent);
      }
      nextEs.addEventListener("snapshot", (event) => {
        if (cancelled || es !== nextEs) return;
        try {
          const parsed = JSON.parse((event as MessageEvent<string>).data) as PullsSnapshotResponse;
          reconnectAttempt = 0;
          updateStreamState("live");
          clearFallbackTimer();
          if (Array.isArray(parsed.active_jobs)) setActiveJobs(parsed.active_jobs);
          if (parsed.active_counts) setActiveCounts(parsed.active_counts);
          if (parsed.effective_backend) setEffectiveBackend(parsed.effective_backend);
          if (Array.isArray(parsed.items)) {
            setFirehoseRuns(parsed.items.slice(0, 12));
            if (typeof parsed.total === "number") setAllRunsTotal(parsed.total);
          }
          const nextSig = computePullsSnapshotSig(parsed);
          if ((hadConnectedEverRef.current || hasConnectedInSession) && nextSig !== lastSseSnapSig) {
            lastSseSnapSig = nextSig;
            scheduleEventRefresh();
          } else {
            lastSseSnapSig = nextSig;
          }
          hadConnectedEverRef.current = true;
          hasConnectedInSession = true;
        } catch {
          // Ignore malformed SSE payloads and wait for the next snapshot.
        }
      });
      nextEs.addEventListener("auth_expired", () => {
        stoppedForAuth = true;
        closeStream();
        clearReconnectTimer();
        clearFallbackTimer();
        if (!cancelled && !window.location.pathname.startsWith("/login")) {
          const next = encodeURIComponent(window.location.pathname + window.location.search);
          window.location.replace(`/login?next=${next}`);
        }
      });
      nextEs.onerror = () => {
        if (cancelled || stoppedForAuth || es !== nextEs) return;
        // Explicitly close and drive reconnect with exponential backoff so permanent CLOSED
        // states (429/502/503) self-heal cleanly and flaky networks don't hammer every 3s.
        closeStream();
        hadDisconnect = true;
        updateStreamState("reconnecting");
        scheduleFallbackPoll();
        scheduleReconnect(false);
        maybeProbeAuth();
      };
    };

    const onOnline = () => {
      if (cancelled || stoppedForAuth || document.visibilityState !== "visible") return;
      // Always recycle the EventSource on `online` because the browser often fires `online`
      // before an existing half-open SSE socket emits `onerror` after sleep or a Wi-Fi switch.
      reconnectAttempt = 0;
      hadDisconnect = true;
      scheduleReconnect(true);
      scheduleEventRefresh();
    };

    updateStreamState("connecting");
    connectStream();
    window.addEventListener("online", onOnline);

    return () => {
      cancelled = true;
      window.removeEventListener("online", onOnline);
      clearReconnectTimer();
      clearEventRefreshTimer();
      clearFallbackTimer();
      probeCtrl?.abort();
      closeStream();
    };
  }, [liveEnabled, visible, isIdlePaused, activeOrg?.id, updateStreamState]);

  const activeJobByPr = useMemo(() => {
    const map = new Map<string, ActiveReviewJob>();
    for (const job of activeJobs) {
      const key = prKey(job.repository, job.pr_number);
      const existing = map.get(key);
      if (!existing || (existing.status !== "running" && job.status === "running")) {
        map.set(key, job);
      }
    }
    return map;
  }, [activeJobs]);

  const activeJobForDetail = detail
    ? activeJobByPr.get(prKey(detail.repository, detail.pr_number)) || null
    : null;

  const bisectSummary = useMemo(() => {
    const list = runs.filter((r) => r.source === "bisect");
    if (list.length === 0) return null;
    let apiCount = 0;
    let apiCost = 0;
    let cliCount = 0;
    let cliWeeklyPct = 0;
    let cliPctCount = 0;
    let prompt = 0;
    let cached = 0;
    let turns = 0;
    let caps = 0;
    for (const r of list) {
      if (agyEnabled && r.is_cli_plan) {
        cliCount += 1;
        if (r.cli_weekly_usage_pct != null) {
          cliWeeklyPct += r.cli_weekly_usage_pct;
          cliPctCount += 1;
        }
      } else {
        apiCount += 1;
        apiCost += r.cost_usd || 0;
      }
      prompt += r.prompt_tokens || 0;
      cached += r.cached_tokens || 0;
      turns += r.turns_used || 0;
      if (r.budget_exhausted) caps += 1;
    }
    return {
      count: list.length,
      apiCount,
      apiCost,
      avgApiCost: apiCount > 0 ? apiCost / apiCount : null,
      cliCount,
      cliWeeklyPct: cliPctCount > 0 ? cliWeeklyPct : null,
      avgCliWeeklyPct: cliPctCount > 0 ? cliWeeklyPct / cliPctCount : null,
      cachePct: prompt > 0 ? (cached / prompt) * 100 : null,
      avgTurns: turns / list.length,
      caps,
    };
  }, [agyEnabled, runs]);

  const turns = useMemo(() => (detail ? extractTurnTraces(detail.traces) : []), [detail]);
  const totalActiveJobs = activeJobs.length || activeCounts.running + activeCounts.queued;
  const hasRunsFilters = Boolean(repo.trim() || prFilter !== null);
  const runsTabCount =
    allRunsTotal ?? (runsTotalLoaded ? runsTotal : undefined);
  const runsSectionCount = runsTotalLoaded
    ? hasRunsFilters &&
      allRunsTotal !== null &&
      allRunsTotal >= runsTotal &&
      runsTotal !== allRunsTotal
      ? `${runsTotal.toLocaleString("en-US")} of ${allRunsTotal.toLocaleString("en-US")}`
      : runsTotal
    : (allRunsTotal ?? undefined);

  const clearRunsFilters = () => {
    setRepo("");
    setDebouncedRepo("");
    if (prFilter !== null) clearPrFilter();
  };

  return (
    <div>
      <PageHeader
        title="Code reviews"
        subtitle={
          agyEnabled
            ? "Merge readiness, live review activity, and review history across bisect and Greptile"
            : "Merge readiness, live review activity, and automated review history"
        }
        titleBadge={
          <>
            <button
              type="button"
              onClick={() => {
                if (isIdlePaused) {
                  markActive();
                } else {
                  setLiveEnabled((prev) => !prev);
                }
              }}
              title={
                !liveEnabled
                  ? "Live updates paused — click to resume"
                  : isIdlePaused
                    ? "Paused after 20m of inactivity — click or interact to resume"
                    : streamState === "live"
                      ? `Live SSE stream active${lastUpdatedAt ? ` · last updated ${formatLocalDateTimeFull(lastUpdatedAt)}` : ""} (click to pause)`
                      : `Auto-polling every 20s while stream reconnects${lastUpdatedAt ? ` · last updated ${formatLocalDateTimeFull(lastUpdatedAt)}` : ""} (click to pause)`
              }
              className="inline-flex cursor-pointer items-center gap-1.5 rounded-full border border-[var(--border-hairline)] bg-[var(--bg-canvas)] px-2.5 py-0.5 text-[11px] font-medium text-[var(--ink-secondary)] transition-colors hover:border-[var(--border-hover)]"
            >
              <span
                className={`h-1.5 w-1.5 rounded-full ${
                  !liveEnabled || isIdlePaused
                    ? "bg-[var(--border-hover)]"
                    : streamState === "live"
                      ? "bg-emerald-500"
                      : "animate-pulse bg-emerald-500"
                }`}
              />
              {!liveEnabled
                ? "Paused"
                : isIdlePaused
                  ? "Idle · paused"
                  : streamState === "live"
                    ? "Live"
                    : "Live · polling"}
            </button>
            <button
              type="button"
              onClick={() => {
                markActive();
                if (viewMode === "inbox") {
                  setRefreshing(true);
                  setInboxManualRefreshToken((t) => t + 1);
                } else {
                  refreshSnapshotRef.current?.();
                }
              }}
              disabled={refreshing}
              aria-label="Refresh code reviews"
              title="Refresh now (syncs live GitHub check status)"
              className={buttonIconSmCls}
            >
              <RefreshCw className={`h-3.5 w-3.5 ${refreshing ? "animate-spin" : ""}`} />
            </button>
          </>
        }
        actions={
          agyEnabled ? (
            <Select
              aria-label="Reviewer source"
              value={source}
              onChange={(e) => {
                setSource(e.target.value as SourceFilter);
                setAllRunsTotal(null);
                setRunsTotalLoaded(false);
                setInboxStateCounts(null);
              }}
            >
              <option value="all">All reviewers</option>
              <option value="bisect">bisect</option>
              <option value="greptile">Greptile</option>
            </Select>
          ) : undefined
        }
        tabs={
          <PageTabs<"inbox" | "runs">
            ariaLabel="Code reviews views"
            value={viewMode}
            onChange={handleViewModeChange}
            tabs={[
              {
                value: "inbox",
                label: "Pull requests",
                icon: GitPullRequest,
                count: inboxStateCounts ? inboxStateCounts[prState] : undefined,
              },
              {
                value: "runs",
                label: "Review runs",
                icon: History,
                count: runsTabCount,
                highlightDot: totalActiveJobs > 0 ? "accent" : undefined,
              },
            ]}
          />
        }
      />

      {rowRetriggerError && (
        <ErrorBanner
          message={`Could not retrigger ${rowRetriggerError}`}
          onDismiss={() => setRowRetriggerError(null)}
        />
      )}

      {viewMode === "inbox" ? (
        <>
          <ReviewFirehoseDeck
            activeJobs={activeJobs}
            activeCounts={activeCounts}
            recentRuns={firehoseRuns}
            streamLive={liveEnabled && !isIdlePaused && streamState === "live"}
            onOpenRun={openRun}
            onViewAllRuns={() => handleViewModeChange("runs")}
          />
          <PullsInboxView
            prState={prState}
            onPrStateChange={setPrState}
            source={source}
            onOpenRun={openRun}
            onRetriggerPr={handleRowRetrigger}
            retriggeringPrKey={retriggeringPrKey}
            activeJobsByPr={activeJobByPr}
            refreshToken={inboxRefreshToken}
            manualRefreshToken={inboxManualRefreshToken}
            onSyncMeta={handleSyncInboxMeta}
            onRefreshSettled={handleInboxRefreshSettled}
          />
        </>
      ) : (
        <>
          {activeJobs.length > 0 && (
            <section className="border-b border-[var(--border-hairline)] bg-[var(--bg-surface)]">
              <TableSectionHeader
                surface="canvas"
                title={
                  <span className="inline-flex items-center gap-2">
                    <span
                      className="h-1.5 w-1.5 animate-pulse rounded-full bg-[var(--accent)]"
                      aria-hidden="true"
                    />
                    Active review queue
                  </span>
                }
                count={totalActiveJobs}
                badge={
                  <span className="tabular text-[12px] text-[var(--ink-secondary)]">
                    {activeCounts.running > 0 && (
                      <strong className="font-semibold text-[var(--accent-ink)]">
                        {activeCounts.running} running
                      </strong>
                    )}
                    {activeCounts.running > 0 && activeCounts.queued > 0 && " · "}
                    {activeCounts.queued > 0 && (
                      <span>
                        <strong className="font-semibold text-[var(--ink-primary)]">
                          {activeCounts.queued}
                        </strong>{" "}
                        queued
                      </span>
                    )}
                  </span>
                }
                description="Pull requests currently queued or actively being reviewed by Bisect workers"
                actions={
                  agyEnabled && effectiveBackend ? (
                    <span className="rounded bg-[var(--bg-subtle)] px-2 py-0.5 font-mono text-[11px] text-[var(--ink-secondary)]">
                      backend: {effectiveBackend}
                    </span>
                  ) : undefined
                }
              />
              <div className="max-h-72 overflow-x-auto overflow-y-auto">
                <table className="w-full border-collapse text-left text-[12.5px]">
                  <thead>
                    <tr className={tableHeaderRowCompactCls}>
                      <th className="whitespace-nowrap py-2 pl-6 pr-3">Pull request</th>
                      <th className="whitespace-nowrap px-3 py-2">Status</th>
                      <th className="whitespace-nowrap px-3 py-2">Trigger</th>
                      <th className="whitespace-nowrap px-3 py-2">Commit</th>
                      <th className="whitespace-nowrap px-3 py-2">Job</th>
                      <th className="whitespace-nowrap py-2 pl-3 pr-6 text-right">Elapsed</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[var(--border-hairline)]">
                    {activeJobs.map((job) => {
                      const isRunning = job.status === "running";
                      return (
                        <tr key={job.id} className={tableRowHoverCls}>
                          <td className="max-w-[340px] py-2.5 pl-6 pr-3">
                            <a
                              href={githubPrUrl(job.repository, job.pr_number, job.pr_url)}
                              target="_blank"
                              rel="noreferrer"
                              className="inline-flex items-center gap-1 whitespace-nowrap font-medium text-[var(--ink-primary)] hover:text-[var(--accent-ink)] hover:underline"
                            >
                              {shortRepo(job.repository)} #{job.pr_number}
                              <ExternalLink className="h-3 w-3 shrink-0 text-[var(--ink-muted)]" />
                            </a>
                            {job.pr_title && (
                              <div className="truncate text-[11.5px] text-[var(--ink-muted)]" title={job.pr_title}>
                                {job.pr_title}
                              </div>
                            )}
                          </td>
                          <td className="px-3 py-2.5">
                            <div className="flex flex-wrap items-center gap-1.5">
                              <span className="inline-flex items-center gap-1">
                                {isRunning ? (
                                  <Loader2 className="h-3 w-3 animate-spin text-[var(--accent-ink)]" />
                                ) : (
                                  <Clock className="h-3 w-3 text-[var(--p1)]" />
                                )}
                                <StatusBadge status={job.status} />
                              </span>
                              {job.attempts > (isRunning ? 1 : 0) && (
                                <span className="tabular rounded bg-[var(--p1-soft)] px-1.5 py-0.5 text-[10.5px] font-medium text-[var(--p1)]">
                                  {isRunning
                                    ? `Attempt ${job.attempts}/${job.max_attempts}`
                                    : `Retrying (${job.attempts}/${job.max_attempts})`}
                                </span>
                              )}
                              {job.shadow_mode && (
                                <span className="rounded bg-[var(--bg-subtle)] px-1.5 py-0.5 text-[10.5px] text-[var(--ink-secondary)]">
                                  shadow
                                </span>
                              )}
                            </div>
                            {job.error_message && (
                              <div
                                className="mt-1 max-w-[360px] truncate text-[11px] text-[var(--p0)]"
                                title={job.error_message}
                              >
                                Last error: {job.error_message}
                              </div>
                            )}
                          </td>
                          <td className="whitespace-nowrap px-3 py-2.5 text-[var(--ink-secondary)]">
                            <span>{formatTriggerLabel(job.trigger_type)}</span>
                            {job.triggered_by && (
                              <span className="text-[var(--ink-muted)]"> · @{job.triggered_by}</span>
                            )}
                          </td>
                          <td className="whitespace-nowrap px-3 py-2.5 font-mono text-[11.5px] text-[var(--ink-muted)]">
                            {job.head_sha ? (
                              <a
                                href={githubCommitUrl(job.repository, job.head_sha)}
                                target="_blank"
                                rel="noreferrer"
                                className="hover:text-[var(--accent-ink)] hover:underline"
                              >
                                {job.head_sha.slice(0, 7)}
                              </a>
                            ) : (
                              "—"
                            )}
                          </td>
                          <td className="tabular whitespace-nowrap px-3 py-2.5 font-mono text-[11.5px] text-[var(--ink-muted)]">
                            #{job.id}
                          </td>
                          <td
                            className="tabular whitespace-nowrap py-2.5 pl-3 pr-6 text-right text-[var(--ink-secondary)]"
                            title={formatLocalDateTimeFull(
                              isRunning ? job.locked_at || job.created_at : job.created_at
                            )}
                          >
                            <ActiveJobElapsed job={job} />
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            </section>
          )}

          <TableSectionHeader
            surface="canvas"
            title={prFilter !== null ? `Review runs · PR #${prFilter}` : "Review runs"}
            count={runsSectionCount}
            description={
              agyEnabled
                ? "Every individual review round, confidence score, cache hit rate, latency, and cost across bisect and Greptile"
                : "Every individual review round, confidence score, cache hit rate, latency, and cost"
            }
            actions={
              <Link href="/analytics/usage" className={buttonSecondarySmCls}>
                Full spend report
                <ArrowUpRight className="h-3.5 w-3.5" />
              </Link>
            }
          />

          <div className={toolbarCls}>
            <div className="flex flex-wrap items-center gap-2">
              <SearchInput
                value={repo}
                onChange={(e) => setRepo(e.target.value)}
                placeholder="Filter repo (e.g. my-org/api)"
                aria-label="Filter review runs by repository"
                wrapperClassName="w-64"
              />
              {prFilter !== null && (
                <button
                  type="button"
                  onClick={clearPrFilter}
                  className="inline-flex h-8 cursor-pointer items-center gap-1 rounded-md border border-[var(--border-strong)] bg-[var(--accent-soft)] px-2.5 text-[12px] font-medium text-[var(--accent-ink)] shadow-[var(--shadow-control)] transition-opacity hover:opacity-90"
                >
                  PR #{prFilter}
                  <X className="h-3 w-3" />
                </button>
              )}
              {hasRunsFilters && (
                <button
                  type="button"
                  onClick={clearRunsFilters}
                  className="inline-flex h-8 cursor-pointer items-center gap-1 rounded-md px-2 text-[12px] font-medium text-[var(--ink-muted)] transition-colors hover:bg-[var(--bg-hover)] hover:text-[var(--ink-primary)]"
                >
                  <X className="h-3 w-3" />
                  Clear filters
                </button>
              )}
            </div>
          </div>

          {bisectSummary && (
            <div className="tabular flex flex-wrap items-center justify-between gap-3 border-b border-[var(--border-hairline)] bg-[var(--bg-canvas)] px-6 py-2 text-[12px] text-[var(--ink-secondary)]">
              <div className="flex flex-wrap items-center gap-x-5 gap-y-1">
                <span>
                  Shown Bisect runs:{" "}
                  <strong className="font-semibold text-[var(--ink-primary)]">{bisectSummary.count}</strong>
                </span>
                {agyEnabled && bisectSummary.cliCount > 0 && (
                  <span>
                    CLI quota ({bisectSummary.cliCount}):{" "}
                    <strong className="font-semibold text-[var(--accent-ink)]">
                      {bisectSummary.cliWeeklyPct != null
                        ? formatQuotaPct(bisectSummary.cliWeeklyPct, "% wk")
                        : "CLI plan"}
                    </strong>
                    {bisectSummary.avgCliWeeklyPct != null && (
                      <span className="text-[var(--ink-muted)]">
                        {" "}
                        (avg {formatQuotaPct(bisectSummary.avgCliWeeklyPct, "% wk")})
                      </span>
                    )}
                  </span>
                )}
                {bisectSummary.apiCount > 0 && (
                  <>
                    <span>
                      API spend{agyEnabled && bisectSummary.cliCount > 0 ? ` (${bisectSummary.apiCount})` : ""}:{" "}
                      <strong className="font-semibold text-[var(--ink-primary)]">
                        {formatUsdCompact(bisectSummary.apiCost)}
                      </strong>
                    </span>
                    <span>
                      {agyEnabled ? "Avg / API run:" : "Avg / run:"}{" "}
                      <strong className="font-semibold text-[var(--ink-primary)]">
                        {formatUsdCompact(bisectSummary.avgApiCost)}
                      </strong>
                    </span>
                  </>
                )}
                <span>
                  Cache hit:{" "}
                  <strong
                    className={`font-semibold ${
                      bisectSummary.cachePct !== null && bisectSummary.cachePct < 75
                        ? "text-[var(--p1)]"
                        : "text-[var(--ink-primary)]"
                    }`}
                  >
                    {formatPct(bisectSummary.cachePct)}
                  </strong>
                </span>
                <span>
                  Avg turns:{" "}
                  <strong className="font-semibold text-[var(--ink-primary)]">
                    {bisectSummary.avgTurns.toFixed(1)}
                  </strong>
                </span>
                {bisectSummary.caps > 0 && (
                  <span className="inline-flex items-center gap-1 font-medium text-[var(--p1)]">
                    <AlertTriangle className="h-3 w-3" />
                    {bisectSummary.caps} cap {bisectSummary.caps === 1 ? "hit" : "hits"}
                  </span>
                )}
              </div>
            </div>
          )}

          {runsError && (
            <ErrorBanner
              message={runsError}
              onRetry={() => refreshSnapshotRef.current?.()}
              onDismiss={() => setRunsError(null)}
            />
          )}

          {loading && runs.length === 0 ? (
            <DashboardSkeleton variant="table" label="Loading review runs" />
          ) : (
            <div className="overflow-x-auto bg-[var(--bg-surface)]">
              <table className="w-full border-collapse text-left text-[12.5px]">
                <thead>
                  <tr className={tableHeaderRowCompactCls}>
                    <th
                      aria-sort={ariaSortValue(runsSortBy === "pr", runsSortDir)}
                      className="whitespace-nowrap py-2.5 pl-6 pr-1.5 xl:pr-2.5"
                    >
                      <SortHeaderButton
                        label="Pull request"
                        active={runsSortBy === "pr"}
                        direction={runsSortDir}
                        onClick={() => toggleRunsSort("pr")}
                      />
                    </th>
                    <th
                      aria-sort={ariaSortValue(runsSortBy === "confidence_score", runsSortDir)}
                      className="whitespace-nowrap px-1.5 py-2.5 xl:px-2.5"
                    >
                      <SortHeaderButton
                        label="Score"
                        active={runsSortBy === "confidence_score"}
                        direction={runsSortDir}
                        onClick={() => toggleRunsSort("confidence_score")}
                      />
                    </th>
                    <th
                      aria-sort={ariaSortValue(runsSortBy === "round_number", runsSortDir)}
                      className="whitespace-nowrap px-1.5 py-2.5 xl:px-2.5"
                    >
                      <SortHeaderButton
                        label="Round"
                        active={runsSortBy === "round_number"}
                        direction={runsSortDir}
                        onClick={() => toggleRunsSort("round_number")}
                      />
                    </th>
                    <th
                      aria-sort={ariaSortValue(runsSortBy === "findings_count", runsSortDir)}
                      className="whitespace-nowrap px-1.5 py-2.5 xl:px-2.5"
                    >
                      <SortHeaderButton
                        label="Findings"
                        active={runsSortBy === "findings_count"}
                        direction={runsSortDir}
                        onClick={() => toggleRunsSort("findings_count")}
                      />
                    </th>
                    <th
                      aria-sort={ariaSortValue(runsSortBy === "pr_author", runsSortDir)}
                      className="whitespace-nowrap px-1.5 py-2.5 xl:px-2.5"
                    >
                      <SortHeaderButton
                        label="Author"
                        active={runsSortBy === "pr_author"}
                        direction={runsSortDir}
                        onClick={() => toggleRunsSort("pr_author")}
                      />
                    </th>
                    <th
                      aria-sort={ariaSortValue(runsSortBy === "reviewer", runsSortDir)}
                      className="whitespace-nowrap px-1.5 py-2.5 xl:px-2.5"
                    >
                      <SortHeaderButton
                        label="Reviewer"
                        active={runsSortBy === "reviewer"}
                        direction={runsSortDir}
                        onClick={() => toggleRunsSort("reviewer")}
                      />
                    </th>
                    <th
                      aria-sort={ariaSortValue(runsSortBy === "effort", runsSortDir)}
                      className="whitespace-nowrap px-1.5 py-2.5 xl:px-2.5"
                    >
                      <SortHeaderButton
                        label="Effort"
                        active={runsSortBy === "effort"}
                        direction={runsSortDir}
                        onClick={() => toggleRunsSort("effort")}
                      />
                    </th>
                    <th className="whitespace-nowrap px-1.5 py-2.5 xl:px-2.5">Commit</th>
                    <th
                      aria-sort={ariaSortValue(runsSortBy === "cache_hit_pct", runsSortDir)}
                      className="whitespace-nowrap px-1.5 py-2.5 text-right xl:px-2.5"
                    >
                      <SortHeaderButton
                        label="Cache %"
                        active={runsSortBy === "cache_hit_pct"}
                        direction={runsSortDir}
                        onClick={() => toggleRunsSort("cache_hit_pct")}
                      />
                    </th>
                    <th
                      aria-sort={ariaSortValue(runsSortBy === "latency_ms", runsSortDir)}
                      className="whitespace-nowrap px-1.5 py-2.5 text-right xl:px-2.5"
                    >
                      <SortHeaderButton
                        label="Duration"
                        active={runsSortBy === "latency_ms"}
                        direction={runsSortDir}
                        onClick={() => toggleRunsSort("latency_ms")}
                      />
                    </th>
                    <th
                      aria-sort={ariaSortValue(runsSortBy === "cost", runsSortDir)}
                      className="whitespace-nowrap px-1.5 py-2.5 text-right xl:px-2.5"
                    >
                      <SortHeaderButton
                        label={agyEnabled ? "Cost / Usage" : "Cost"}
                        active={runsSortBy === "cost"}
                        direction={runsSortDir}
                        onClick={() => toggleRunsSort("cost")}
                      />
                    </th>
                    <th
                      aria-sort={ariaSortValue(runsSortBy === "started_at", runsSortDir)}
                      className="whitespace-nowrap py-2.5 pl-1.5 pr-6 text-right xl:pl-2.5"
                    >
                      <SortHeaderButton
                        label="When"
                        active={runsSortBy === "started_at"}
                        direction={runsSortDir}
                        onClick={() => toggleRunsSort("started_at")}
                      />
                    </th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[var(--border-hairline)]">
                  {runs.length === 0 ? (
                    <tr>
                      <td colSpan={12} className="p-0">
                        <EmptyState
                          icon={<History className="h-4 w-4" />}
                          title={
                            hasRunsFilters
                              ? "No review runs match the current filters"
                              : "No review runs stored yet"
                          }
                          description={
                            hasRunsFilters ? (
                              "Try clearing the repository or PR filter to see all review runs."
                            ) : agyEnabled ? (
                              <>
                                Run{" "}
                                <code className="rounded bg-[var(--bg-subtle)] px-1 py-0.5 font-mono text-[11.5px]">
                                  roe-bisect backfill-greptile
                                </code>{" "}
                                or trigger a review to populate runs here.
                              </>
                            ) : (
                              "Open a pull request or trigger a review to see review runs here."
                            )
                          }
                          action={
                            hasRunsFilters ? (
                              <button
                                type="button"
                                onClick={clearRunsFilters}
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
                    runs.map((r) => {
                      const hasReviewerBadges = Boolean(
                        (agyEnabled && r.source === "bisect" && r.fallback_from_backend) ||
                          (r.source === "bisect" && r.local_prereview_by) ||
                          r.shadow_mode ||
                          r.status !== "completed"
                      );
                      return (
                      <tr
                        key={r.id}
                        onClick={() => openRun(r.id)}
                        className={`cursor-pointer ${tableRowHoverCls}`}
                      >
                        <td className="max-w-[175px] py-2.5 pl-6 pr-1.5 xl:max-w-[240px] xl:pr-2.5 2xl:max-w-[310px]">
                          <a
                            href={githubPrUrl(r.repository, r.pr_number, r.pr_url)}
                            target="_blank"
                            rel="noreferrer"
                            title={`${r.repository} #${r.pr_number}`}
                            onClick={(e) => e.stopPropagation()}
                            className="inline-flex max-w-full items-center gap-1 font-medium text-[var(--ink-primary)] hover:text-[var(--accent-ink)] hover:underline"
                          >
                            <span className="truncate">
                              {shortRepo(r.repository)} #{r.pr_number}
                            </span>
                            <ExternalLink className="h-3 w-3 shrink-0 text-[var(--ink-muted)]" />
                          </a>
                          {r.pr_title && (
                            <div className="truncate text-[11.5px] text-[var(--ink-muted)]" title={r.pr_title}>
                              {r.pr_title}
                            </div>
                          )}
                        </td>
                        <td className="whitespace-nowrap px-1.5 py-2.5 xl:px-2.5">
                          <ConfidencePill score={r.confidence_score} />
                        </td>
                        <td className="tabular whitespace-nowrap px-1.5 py-2.5 text-[var(--ink-secondary)] xl:px-2.5">
                          #{r.round_number}
                        </td>
                        <td className="tabular whitespace-nowrap px-1.5 py-2.5 xl:px-2.5">
                          {r.findings_count}
                        </td>
                        <td className="max-w-[92px] px-1.5 py-2.5 text-[var(--ink-secondary)] xl:max-w-[128px] xl:px-2.5">
                          {r.pr_author ? (
                            <a
                              href={githubUserUrl(r.pr_author)}
                              target="_blank"
                              rel="noreferrer"
                              title={r.pr_author}
                              onClick={(e) => e.stopPropagation()}
                              className="block truncate hover:underline"
                            >
                              {r.pr_author}
                            </a>
                          ) : (
                            "—"
                          )}
                        </td>
                        <td className="px-1.5 py-2.5 text-[var(--ink-secondary)] xl:px-2.5">
                          <div className="whitespace-nowrap">
                            {agyEnabled
                              ? r.source === "greptile"
                                ? "Greptile"
                                : `bisect (${r.backend})`
                              : "bisect"}
                          </div>
                          {hasReviewerBadges && (
                            <div className="mt-1 flex flex-wrap items-center gap-1 whitespace-nowrap">
                              {agyEnabled && r.source === "bisect" && r.fallback_from_backend && (
                                <span
                                  title={`Completed via ${r.backend} backup after ${r.fallback_from_backend} failed${r.fallback_reason ? `: ${r.fallback_reason}` : ""}`}
                                  className="rounded border border-[#fedf89] bg-[var(--p1-soft)] px-1.5 py-0.5 text-[10.5px] font-medium text-[var(--p1)]"
                                >
                                  API backup
                                </span>
                              )}
                              {r.source === "bisect" && r.local_prereview_by && (
                                <span
                                  title={`Local pre-review by @${r.local_prereview_by}`}
                                  className="inline-flex items-center gap-1 rounded bg-emerald-50 px-1.5 py-0.5 text-[10.5px] font-medium text-emerald-700"
                                >
                                  <CheckCircle2 className="h-3 w-3" />
                                  pre-reviewed
                                </span>
                              )}
                              {r.shadow_mode && (
                                <span className="rounded bg-[var(--bg-subtle)] px-1.5 py-0.5 text-[10.5px] text-[var(--ink-secondary)]">
                                  shadow
                                </span>
                              )}
                              {r.status !== "completed" && <StatusBadge status={r.status} />}
                              {r.status === "failed" && (() => {
                                const active = activeJobByPr.get(prKey(r.repository, r.pr_number));
                                if (active) {
                                  return (
                                    <span className="inline-flex items-center gap-1 rounded border border-[#fed7aa] bg-[var(--accent-soft)] px-1.5 py-0.5 text-[10.5px] font-medium text-[var(--accent-ink)]">
                                      {active.status === "running" && <Loader2 className="h-2.5 w-2.5 animate-spin" />}
                                      {active.status === "running" ? `Running #${active.id}` : `Queued #${active.id}`}
                                    </span>
                                  );
                                }
                                const key = prKey(r.repository, r.pr_number);
                                const busy = retriggeringPrKey === key;
                                return (
                                  <button
                                    type="button"
                                    disabled={busy}
                                    onClick={(e) => {
                                      e.stopPropagation();
                                      void handleRowRetrigger(r.repository, r.pr_number);
                                    }}
                                    className={buttonSecondarySmCls}
                                  >
                                    <RefreshCw className={`h-3 w-3 ${busy ? "animate-spin" : ""}`} />
                                    {busy ? "Queueing…" : "Retry"}
                                  </button>
                                );
                              })()}
                            </div>
                          )}
                        </td>
                        <td
                          title={r.effort_reason || undefined}
                          className="tabular whitespace-nowrap px-1.5 py-2.5 font-mono text-[11.5px] text-[var(--ink-muted)] xl:px-2.5"
                        >
                          {r.source === "bisect"
                            ? `${r.thinking_level || "—"}${r.effort_reason?.includes("local_prereview_stepdown") ? "↓" : ""}${r.turns_used > 0 ? ` · ${r.turns_used}t` : ""}`
                            : "—"}
                        </td>
                        <td className="whitespace-nowrap px-1.5 py-2.5 font-mono text-[11.5px] text-[var(--ink-muted)] xl:px-2.5">
                          {r.head_sha ? (
                            <a
                              href={githubCommitUrl(r.repository, r.head_sha)}
                              target="_blank"
                              rel="noreferrer"
                              onClick={(e) => e.stopPropagation()}
                              className="hover:text-[var(--accent-ink)] hover:underline"
                            >
                              {r.head_sha.slice(0, 7)}
                            </a>
                          ) : (
                            "—"
                          )}
                        </td>
                        <td
                          className={`tabular whitespace-nowrap px-1.5 py-2.5 text-right xl:px-2.5 ${
                            r.cache_hit_pct !== null && r.cache_hit_pct < 75
                              ? "text-[var(--p1)]"
                              : "text-[var(--ink-secondary)]"
                          }`}
                        >
                          {r.source === "bisect" ? formatPct(r.cache_hit_pct) : "—"}
                        </td>
                        <td className="tabular whitespace-nowrap px-1.5 py-2.5 text-right text-[var(--ink-secondary)] xl:px-2.5">
                          {r.latency_ms != null ? `${Math.round(r.latency_ms / 1000)}s` : "—"}
                        </td>
                        <td
                          className="tabular whitespace-nowrap px-1.5 py-2.5 text-right font-medium text-[var(--ink-primary)] xl:px-2.5"
                          title={agyEnabled && r.source === "bisect" && r.is_cli_plan ? cliRunTooltip(r) : undefined}
                        >
                          {r.source !== "bisect" ? (
                            "—"
                          ) : agyEnabled && r.is_cli_plan ? (
                            r.cli_weekly_usage_pct != null ? (
                              <span className="text-[var(--accent-ink)]">
                                {formatQuotaPct(r.cli_weekly_usage_pct, "% wk")}
                              </span>
                            ) : (
                              <span className="font-normal text-[var(--ink-secondary)]">CLI plan</span>
                            )
                          ) : (
                            formatUsdCompact(r.cost_usd)
                          )}
                          {r.budget_exhausted && (
                            <span className="ml-1.5 rounded bg-[var(--p1-soft)] px-1 py-0.5 text-[10px] font-medium text-[var(--p1)]">
                              cap
                            </span>
                          )}
                        </td>
                        <td
                          className="tabular whitespace-nowrap py-2.5 pl-1.5 pr-6 text-right text-[12px] text-[var(--ink-muted)] xl:pl-2.5"
                          title={formatLocalDateTimeFull(r.started_at)}
                        >
                          {formatLocalDateTime(r.started_at)}
                        </td>
                      </tr>
                    );
                    })
                  )}
                </tbody>
              </table>
            </div>
          )}

          {runsTotal > 0 && (
            <Pagination
              page={runsPage}
              pageSize={runsPageSize}
              total={runsTotal}
              pageSizeOptions={RUNS_PAGE_SIZE_OPTIONS}
              disabled={loading}
              onPageChange={setRunsPage}
              onPageSizeChange={(nextSize) => {
                setRunsPageSize(nextSize);
                setRunsPage(1);
              }}
            />
          )}
        </>
      )}

      {(detail || detailLoading || detailError) && (
        <div className="fixed inset-0 z-50 flex justify-end">
          <button type="button" aria-label="Close" className="flex-1 bg-black/20" onClick={closeRun} />
          <aside className="h-full w-full max-w-3xl overflow-y-auto border-l border-[var(--border-hairline)] bg-[var(--bg-surface)]">
            {!detail ? (
              <div className="p-6">
                <div className="mb-4 flex items-center justify-between border-b border-[var(--border-hairline)] pb-3">
                  <h2 className="text-[15px] font-semibold text-[var(--ink-primary)]">
                    {detailRunId ? `Review run #${detailRunId}` : "Review details"}
                  </h2>
                  <button
                    type="button"
                    onClick={closeRun}
                    className="shrink-0 rounded p-1.5 hover:bg-[var(--bg-hover)]"
                    aria-label="Close panel"
                  >
                    <X className="h-4 w-4" />
                  </button>
                </div>
                {detailError ? (
                  <ErrorBanner
                    variant="card"
                    title="Could not load review run"
                    message={detailError}
                    onRetry={detailRunId ? () => openRun(detailRunId, false) : undefined}
                  />
                ) : (
                  <div className="flex items-center justify-center gap-2 py-16 text-[13px] text-[var(--ink-muted)]">
                    <Loader2 className="h-4 w-4 animate-spin" />
                    Loading review details…
                  </div>
                )}
              </div>
            ) : (
            <>
            <div className="sticky top-0 z-10 border-b border-[var(--border-hairline)] bg-[var(--bg-surface)] px-6 py-4">
              <div className="flex items-start justify-between gap-3">
              <div className="flex min-w-0 items-start gap-3">
                <div className="mt-0.5 shrink-0">
                  <ConfidencePill score={detail.confidence_score} />
                </div>
                <div className="min-w-0">
                  <h2 className="text-[15.5px] font-semibold">
                    <a
                      href={githubPrUrl(detail.repository, detail.pr_number, detail.pr_url)}
                      target="_blank"
                      rel="noreferrer"
                      className="inline-flex items-center gap-1.5 text-[var(--ink-primary)] hover:text-[var(--accent-ink)] hover:underline"
                    >
                      <span>
                        {detail.repository} #{detail.pr_number}
                      </span>
                      <ExternalLink className="h-3.5 w-3.5 shrink-0 text-[var(--ink-muted)]" />
                    </a>{" "}
                    <span className="font-normal text-[var(--ink-muted)]">(round {detail.round_number})</span>
                  </h2>
                  {detail.pr_title && (
                    <p className="mt-0.5 truncate text-[13px] text-[var(--ink-secondary)]" title={detail.pr_title}>
                      {detail.pr_title}
                    </p>
                  )}
                  <p className="mt-0.5 font-mono text-[11.5px] text-[var(--ink-muted)]">
                    {detail.model}
                    {detail.thinking_level ? ` · ${detail.thinking_level}` : ""}
                    {detail.head_sha && (
                      <>
                        {" · "}
                        <a
                          href={githubCommitUrl(detail.repository, detail.head_sha)}
                          target="_blank"
                          rel="noreferrer"
                          className="hover:text-[var(--accent-ink)] hover:underline"
                        >
                          {detail.head_sha.slice(0, 10)}
                        </a>
                      </>
                    )}
                    {detail.triggered_by ? ` · triggered by ${detail.triggered_by}` : ""}
                    {detail.started_at ? ` · ${formatLocalDateTime(detail.started_at, { includeTz: true })}` : ""}
                  </p>
                </div>
              </div>
              <button
                type="button"
                onClick={closeRun}
                className="shrink-0 rounded p-1.5 hover:bg-[var(--bg-hover)]"
                aria-label="Close panel"
              >
                <X className="h-4 w-4" />
              </button>
              </div>
              <div className="mt-3 flex items-center justify-between gap-2">
                <SegmentedControl
                  ariaLabel="PR review cockpit sections"
                  value={cockpitTab}
                  onChange={setCockpitTab}
                  options={[
                    { value: "overview", label: "Overview" },
                    {
                      value: "tour",
                      label: "Code Tour",
                      count:
                        detail.code_tour && detail.code_tour.length > 0
                          ? detail.code_tour.length
                          : undefined,
                    },
                    {
                      value: "diff",
                      label: "Diff",
                      count: liveState?.files?.length ? liveState.files.length : undefined,
                    },
                    { value: "chat", label: "Agent Chat" },
                  ]}
                />
              </div>
            </div>

            <div className="space-y-6 p-6 text-[13px]">
              {cockpitTab === "tour" && (
                <CodeTourPanel
                  detail={detail}
                  live={liveState}
                  onSelectFile={(fname) => {
                    setSelectedDiffFile(fname);
                    setCockpitTab("diff");
                  }}
                />
              )}

              {cockpitTab === "diff" && (
                <DiffViewerPanel
                  detail={detail}
                  live={liveState}
                  loading={liveLoading}
                  selectedFile={selectedDiffFile}
                  onSelectFile={setSelectedDiffFile}
                />
              )}

              <div className={cockpitTab === "chat" ? "" : "hidden"}>
                <PrAgentChatPanel
                  runId={detail.id}
                  onSelectFile={(fname) => {
                    setSelectedDiffFile(fname);
                    setCockpitTab("diff");
                  }}
                />
              </div>

              {cockpitTab === "overview" && (
              <>
              <div className="flex flex-wrap items-center gap-2.5 text-[12px] text-[var(--ink-secondary)]">
                <StatusBadge status={detail.status} />
                {detail.local_prereview_by && (
                  <span className="inline-flex items-center gap-1 rounded bg-emerald-50 px-2 py-0.5 text-[11px] font-medium text-emerald-700">
                    <CheckCircle2 className="h-3 w-3" /> Pre-reviewed by @{detail.local_prereview_by}
                  </span>
                )}
                {detail.shadow_mode && (
                  <span className="rounded bg-[var(--bg-subtle)] px-2 py-0.5 text-[11px] font-medium text-[var(--ink-secondary)]">
                    Shadow run
                  </span>
                )}
                {detail.budget_exhausted && (
                  <span className="inline-flex items-center gap-1 rounded bg-[var(--p1-soft)] px-2 py-0.5 text-[11px] font-medium text-[var(--p1)]">
                    <AlertTriangle className="h-3 w-3" /> Per-run cost cap reached
                  </span>
                )}
                {detail.latency_ms != null && (
                  <span className="tabular">Duration {Math.round(detail.latency_ms / 1000)}s</span>
                )}
                {detail.turns_used > 0 && <span className="tabular">{detail.turns_used} turns</span>}
                {detail.effort_reason && (
                  <span className="rounded bg-[var(--bg-subtle)] px-2 py-0.5 font-mono text-[10.5px] text-[var(--ink-muted)]">
                    {detail.effort_reason}
                  </span>
                )}
                <div className="ml-auto flex items-center gap-3">
                  <button
                    type="button"
                    onClick={handleRetrigger}
                    disabled={retriggering || activeJobForDetail !== null}
                    className={buttonSecondarySmCls}
                  >
                    {activeJobForDetail?.status === "running" ? (
                      <Loader2 className="h-3 w-3 animate-spin text-[var(--accent-ink)]" />
                    ) : (
                      <RefreshCw className={`h-3 w-3 ${retriggering ? "animate-spin" : ""}`} />
                    )}
                    {retriggering
                      ? "Queueing…"
                      : activeJobForDetail
                        ? activeJobForDetail.status === "running"
                          ? `Running #${activeJobForDetail.id}`
                          : `Queued #${activeJobForDetail.id}`
                        : "Retrigger"}
                  </button>
                  <a
                    href={githubPrUrl(detail.repository, detail.pr_number, detail.pr_url)}
                    target="_blank"
                    rel="noreferrer"
                    className="inline-flex items-center gap-1 font-medium text-[var(--accent-ink)] hover:underline"
                  >
                    Open PR on GitHub <ExternalLink className="h-3 w-3" />
                  </a>
                </div>
              </div>

              {activeJobForDetail && <DetailActiveJobBanner job={activeJobForDetail} />}

              <PrLiveStrip live={liveState} loading={liveLoading} />

              <AssessedRisksCard risks={detail.assessed_risks || []} />

              {agyEnabled && detail.fallback_from_backend && (
                <div className="rounded-md border border-[#fedf89] bg-[var(--p1-soft)] px-3.5 py-2.5 text-[12.5px] text-[var(--p1)]">
                  <span className="font-semibold">API backup used.</span> Antigravity CLI (
                  <code className="font-mono">{detail.fallback_from_backend}</code>) failed on this run, so Bisect
                  automatically completed it via <code className="font-mono">{detail.backend}</code>
                  {detail.fallback_reason ? `: ${detail.fallback_reason}` : "."}
                </div>
              )}

              {retriggerMsg && (
                <div
                  className={`rounded-md border px-3.5 py-2.5 text-[12.5px] ${
                    retriggerMsg.kind === "ok"
                      ? "border-emerald-200 bg-emerald-50 text-emerald-900"
                      : "border-[#fecdca] bg-[var(--p0-soft)] text-[var(--p0)]"
                  }`}
                >
                  {retriggerMsg.text}
                </div>
              )}

              {detail.error_message && (
                <div className="rounded-md border border-[#fecdca] bg-[var(--p0-soft)] px-3.5 py-2.5 text-[12.5px] text-[var(--p0)]">
                  {detail.error_message}
                </div>
              )}

              {detail.local_prereview && (
                <section
                  className={`rounded-md border p-4 ${
                    detail.local_prereview.qualifies_for_light_review
                      ? "border-emerald-200 bg-emerald-50/40"
                      : "border-[var(--border-hairline)] bg-[var(--bg-canvas)]"
                  }`}
                >
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div
                      className={`inline-flex items-center gap-1.5 text-[12px] font-semibold ${
                        detail.local_prereview.qualifies_for_light_review
                          ? "text-emerald-900"
                          : "text-[var(--ink-primary)]"
                      }`}
                    >
                      <CheckCircle2
                        className={`h-3.5 w-3.5 ${
                          detail.local_prereview.qualifies_for_light_review
                            ? "text-emerald-700"
                            : "text-[var(--ink-muted)]"
                        }`}
                      />
                      Local pre-review receipt #{detail.local_prereview.id}
                      {!detail.local_prereview.qualifies_for_light_review && (
                        <span className="rounded bg-[var(--bg-subtle)] px-1.5 py-0.5 text-[10.5px] font-medium text-[var(--ink-secondary)]">
                          no step-down
                        </span>
                      )}
                    </div>
                    <span
                      className={`font-mono text-[11px] ${
                        detail.local_prereview.qualifies_for_light_review
                          ? "text-emerald-800"
                          : "text-[var(--ink-muted)]"
                      }`}
                    >
                      {detail.local_prereview.local_confidence_score}/5 ·{" "}
                      {detail.local_prereview.client_name}
                      {detail.local_prereview.model_name ? ` (${detail.local_prereview.model_name})` : ""}
                    </span>
                  </div>
                  <div className="mt-2 flex flex-wrap items-center gap-x-4 gap-y-1 text-[11.5px] text-[var(--ink-secondary)]">
                    <span>
                      Reviewer{" "}
                      <a
                        href={githubUserUrl(detail.local_prereview.reviewer_login)}
                        target="_blank"
                        rel="noreferrer"
                        className="font-medium text-[var(--ink-primary)] hover:underline"
                      >
                        @{detail.local_prereview.reviewer_login}
                      </a>
                    </span>
                    <span className="font-mono">
                      Lenses{" "}
                      {detail.local_prereview.lenses_completed.length > 0
                        ? detail.local_prereview.lenses_completed.join("·")
                        : "none"}
                    </span>
                    <span>
                      {detail.local_prereview.files_reviewed.length} file
                      {detail.local_prereview.files_reviewed.length === 1 ? "" : "s"} reviewed
                    </span>
                    {detail.local_prereview.kb_docs_read.length > 0 && (
                      <span>
                        {detail.local_prereview.kb_docs_read.length} KB doc
                        {detail.local_prereview.kb_docs_read.length === 1 ? "" : "s"} read
                      </span>
                    )}
                    <span>
                      Verifier {detail.local_prereview.verifier_completed ? "passed" : "skipped"}
                    </span>
                    {detail.local_prereview.remaining_findings.length > 0 && (
                      <span className="text-[var(--p1)]">
                        {detail.local_prereview.remaining_findings.length} open finding
                        {detail.local_prereview.remaining_findings.length === 1 ? "" : "s"} noted
                      </span>
                    )}
                  </div>
                  {detail.local_prereview.issues_found_and_fixed.length > 0 && (
                    <details className="mt-2.5 border-t border-emerald-200/70 pt-2 text-[12px]">
                      <summary className="cursor-pointer font-medium text-emerald-900">
                        {detail.local_prereview.issues_found_and_fixed.length} issue
                        {detail.local_prereview.issues_found_and_fixed.length === 1 ? "" : "s"} fixed
                        locally before GitHub review
                      </summary>
                      <ul className="mt-1.5 space-y-1 pl-4 text-[11.5px] text-[var(--ink-secondary)] list-disc">
                        {detail.local_prereview.issues_found_and_fixed.map((item, idx) => (
                          <li key={`${item.path}-${item.title}-${idx}`}>
                            <span className="font-mono font-medium text-[var(--ink-primary)]">
                              [{item.severity}]
                            </span>{" "}
                            <span className="font-medium text-[var(--ink-primary)]">{item.title}</span>
                            {item.path && (
                              <span className="font-mono text-[var(--ink-muted)]"> ({item.path})</span>
                            )}
                            {item.resolution ? ` — ${item.resolution}` : ""}
                          </li>
                        ))}
                      </ul>
                    </details>
                  )}
                </section>
              )}

              {detail.auto_merge_events && detail.auto_merge_events.length > 0 && (
                <section className="rounded-md border border-[var(--border-hairline)] bg-[var(--bg-canvas)] p-3.5">
                  <div className="mb-2 flex items-center justify-between gap-2">
                    <span className="text-[12px] font-semibold text-[var(--ink-primary)]">
                      Auto-merge decisions
                    </span>
                    <Link
                      href="/settings?tab=automerge"
                      className="text-[11.5px] font-medium text-[var(--accent-ink)] hover:underline"
                    >
                      View all
                    </Link>
                  </div>
                  <ul className="space-y-2">
                    {detail.auto_merge_events.map((ev) => (
                      <li
                        key={ev.id}
                        className="rounded border border-[var(--border-hairline)] bg-[var(--bg-surface)] px-3 py-2 text-[12px]"
                      >
                        <div className="flex flex-wrap items-center justify-between gap-2">
                          <AutoMergeActionBadge action={ev.action} />
                          <span
                            className="tabular text-[11px] text-[var(--ink-muted)]"
                            title={formatLocalDateTimeFull(ev.created_at)}
                          >
                            {formatLocalDateTime(ev.created_at)}
                          </span>
                        </div>
                        {ev.reasons.length === 0 ? (
                          <div className="mt-1 text-[11.5px] text-[var(--ink-muted)]">
                            All guardrails passed.
                          </div>
                        ) : (
                          <div className="mt-1.5 flex flex-wrap gap-1.5">
                            {ev.reasons.map((reason, idx) => (
                              <span
                                key={`${ev.id}-${idx}`}
                                className="rounded border border-[var(--border-hairline)] bg-[var(--bg-canvas)] px-1.5 py-0.5 font-mono text-[11px] text-[var(--ink-secondary)]"
                              >
                                {reason}
                              </span>
                            ))}
                          </div>
                        )}
                      </li>
                    ))}
                  </ul>
                </section>
              )}

              {detail.source === "bisect" && detail.cost_breakdown && (
                <section className="rounded-md border border-[var(--border-hairline)] bg-[var(--bg-canvas)] p-4">
                  {agyEnabled && detail.is_cli_plan ? (
                    <>
                      <div className="mb-3 flex flex-wrap items-baseline justify-between gap-2">
                        <div>
                          <div className="flex flex-wrap items-center gap-2 text-[11.5px] font-medium text-[var(--ink-secondary)]">
                            <span>Antigravity CLI plan usage</span>
                            <span className="rounded bg-[var(--accent-soft)] px-1.5 py-0.5 text-[10.5px] font-medium text-[var(--accent-ink)]">
                              CLI quota · not billed to API
                            </span>
                          </div>
                          <div className="tabular mt-0.5 flex flex-wrap items-baseline gap-2">
                            <span className="text-[20px] font-semibold tracking-[-0.02em] text-[var(--accent-ink)]">
                              {detail.cli_weekly_usage_pct != null
                                ? formatQuotaPct(detail.cli_weekly_usage_pct)
                                : "CLI plan"}
                            </span>
                            {detail.cli_weekly_usage_pct != null && (
                              <span className="text-[12px] text-[var(--ink-secondary)]">
                                of weekly limit
                              </span>
                            )}
                            {detail.cli_5h_usage_pct != null && (
                              <span className="text-[12px] text-[var(--ink-muted)]">
                                · <strong className="font-medium text-[var(--ink-primary)]">{formatQuotaPct(detail.cli_5h_usage_pct)}</strong> of 5h limit
                              </span>
                            )}
                          </div>
                        </div>
                        <div className="tabular text-right text-[12px] text-[var(--ink-secondary)]">
                          <div>
                            Cache hit{" "}
                            <strong
                              className={
                                detail.cache_hit_pct !== null && detail.cache_hit_pct < 75
                                  ? "text-[var(--p1)]"
                                  : "text-[var(--ink-primary)]"
                              }
                            >
                              {formatPct(detail.cache_hit_pct)}
                            </strong>
                          </div>
                          {detail.cost_usd > 0 && (
                            <div className="text-[11.5px] text-[var(--ink-muted)]">
                              API-equiv ref: {formatUsdCompact(detail.cost_usd)}
                            </div>
                          )}
                        </div>
                      </div>
                      {(detail.cli_quota_before?.weekly || detail.cli_usage_method) && (
                        <div className="tabular mb-3 flex flex-wrap items-center justify-between gap-2 rounded border border-[var(--border-hairline)] bg-[var(--bg-surface)] px-2.5 py-1.5 text-[11px] text-[var(--ink-muted)]">
                          {detail.cli_quota_before?.weekly && detail.cli_quota_after?.weekly ? (
                            <span>
                              Weekly remaining:{" "}
                              <strong className="font-medium text-[var(--ink-secondary)]">
                                {formatQuotaPct(detail.cli_quota_before.weekly.remaining_pct)} →{" "}
                                {formatQuotaPct(detail.cli_quota_after.weekly.remaining_pct)}
                              </strong>
                              {detail.cli_quota_before.five_hour && detail.cli_quota_after.five_hour && (
                                <>
                                  {" · "}5h remaining:{" "}
                                  <strong className="font-medium text-[var(--ink-secondary)]">
                                    {formatQuotaPct(detail.cli_quota_before.five_hour.remaining_pct)} →{" "}
                                    {formatQuotaPct(detail.cli_quota_after.five_hour.remaining_pct)}
                                  </strong>
                                </>
                              )}
                            </span>
                          ) : (
                            <span>Quota share scales proportionally with token weight</span>
                          )}
                          {formatCliUsageMethod(detail.cli_usage_method) && (
                            <span className="font-mono text-[10.5px]">
                              {formatCliUsageMethod(detail.cli_usage_method)}
                            </span>
                          )}
                        </div>
                      )}
                      <CostMixBar
                        uncachedUsd={detail.cost_breakdown.uncached_input_usd}
                        cachedUsd={detail.cost_breakdown.cached_input_usd}
                        outputUsd={detail.cost_breakdown.output_usd}
                        thinkingUsd={detail.cost_breakdown.thinking_usd}
                        compact
                      />
                      {(() => {
                        const totW = detail.cost_breakdown.total_usd || 0;
                        const share = (part: number) =>
                          totW > 0 ? `${Math.round((part / totW) * 100)}% weight` : "—";
                        return (
                          <div className="mt-3 grid grid-cols-2 gap-2 border-t border-[var(--border-hairline)] pt-3 text-[11.5px] sm:grid-cols-4">
                            <div>
                              <div className="text-[var(--ink-muted)]">Uncached prompt</div>
                              <div className="tabular font-medium text-[var(--ink-primary)]">
                                {formatTokens(detail.uncached_prompt_tokens)}
                              </div>
                              <div className="tabular text-[var(--ink-muted)]">
                                {share(detail.cost_breakdown.uncached_input_usd)}
                              </div>
                            </div>
                            <div>
                              <div className="text-[var(--ink-muted)]">Cached prompt</div>
                              <div className="tabular font-medium text-[var(--ink-primary)]">
                                {formatTokens(detail.cached_tokens)}
                              </div>
                              <div className="tabular text-[var(--ink-muted)]">
                                {share(detail.cost_breakdown.cached_input_usd)}
                              </div>
                            </div>
                            <div>
                              <div className="text-[var(--ink-muted)]">Output</div>
                              <div className="tabular font-medium text-[var(--ink-primary)]">
                                {formatTokens(detail.output_tokens)}
                              </div>
                              <div className="tabular text-[var(--ink-muted)]">
                                {share(detail.cost_breakdown.output_usd)}
                              </div>
                            </div>
                            <div>
                              <div className="text-[var(--ink-muted)]">Thinking</div>
                              <div className="tabular font-medium text-[var(--ink-primary)]">
                                {formatTokens(detail.thinking_tokens)}
                              </div>
                              <div className="tabular text-[var(--ink-muted)]">
                                {share(detail.cost_breakdown.thinking_usd)}
                              </div>
                            </div>
                          </div>
                        );
                      })()}
                    </>
                  ) : (
                    <>
                      <div className="mb-3 flex flex-wrap items-baseline justify-between gap-2">
                        <div>
                          <div className="text-[11.5px] font-medium text-[var(--ink-secondary)]">
                            Gemini API cost breakdown
                          </div>
                          <div className="tabular mt-0.5 text-[20px] font-semibold tracking-[-0.02em] text-[var(--ink-primary)]">
                            {formatUsdCompact(detail.cost_usd)}
                          </div>
                        </div>
                        <div className="tabular text-right text-[12px] text-[var(--ink-secondary)]">
                          <div>
                            Cache hit{" "}
                            <strong
                              className={
                                detail.cache_hit_pct !== null && detail.cache_hit_pct < 75
                                  ? "text-[var(--p1)]"
                                  : "text-[var(--ink-primary)]"
                              }
                            >
                              {formatPct(detail.cache_hit_pct)}
                            </strong>
                          </div>
                          {detail.cost_breakdown.cache_savings_usd > 0 && (
                            <div className="text-[11.5px] text-[var(--positive)]">
                              Saved {formatUsdCompact(detail.cost_breakdown.cache_savings_usd)} via cache
                            </div>
                          )}
                        </div>
                      </div>
                      <CostMixBar
                        uncachedUsd={detail.cost_breakdown.uncached_input_usd}
                        cachedUsd={detail.cost_breakdown.cached_input_usd}
                        outputUsd={detail.cost_breakdown.output_usd}
                        thinkingUsd={detail.cost_breakdown.thinking_usd}
                        compact
                      />
                      <div className="mt-3 grid grid-cols-2 gap-2 border-t border-[var(--border-hairline)] pt-3 text-[11.5px] sm:grid-cols-4">
                        <div>
                          <div className="text-[var(--ink-muted)]">Uncached prompt</div>
                          <div className="tabular font-medium text-[var(--ink-primary)]">
                            {formatTokens(detail.uncached_prompt_tokens)}
                          </div>
                          <div className="tabular text-[var(--ink-muted)]">
                            {formatUsdCompact(detail.cost_breakdown.uncached_input_usd)}
                          </div>
                        </div>
                        <div>
                          <div className="text-[var(--ink-muted)]">Cached prompt</div>
                          <div className="tabular font-medium text-[var(--ink-primary)]">
                            {formatTokens(detail.cached_tokens)}
                          </div>
                          <div className="tabular text-[var(--ink-muted)]">
                            {formatUsdCompact(detail.cost_breakdown.cached_input_usd)}
                          </div>
                        </div>
                        <div>
                          <div className="text-[var(--ink-muted)]">Output</div>
                          <div className="tabular font-medium text-[var(--ink-primary)]">
                            {formatTokens(detail.output_tokens)}
                          </div>
                          <div className="tabular text-[var(--ink-muted)]">
                            {formatUsdCompact(detail.cost_breakdown.output_usd)}
                          </div>
                        </div>
                        <div>
                          <div className="text-[var(--ink-muted)]">Thinking</div>
                          <div className="tabular font-medium text-[var(--ink-primary)]">
                            {formatTokens(detail.thinking_tokens)}
                          </div>
                          <div className="tabular text-[var(--ink-muted)]">
                            {formatUsdCompact(detail.cost_breakdown.thinking_usd)}
                          </div>
                        </div>
                      </div>
                    </>
                  )}
                </section>
              )}

              {detail.trigger_hint && (
                <div className="rounded-md border border-[var(--border-hairline)] bg-[var(--bg-canvas)] p-3">
                  <div className="text-[11.5px] font-medium text-[var(--ink-secondary)]">Trigger context</div>
                  <p className="mt-1 whitespace-pre-wrap text-[12.5px]">{detail.trigger_hint}</p>
                </div>
              )}

              {detail.mermaid_diagram && (
                <div>
                  <h3 className="mb-1 text-[12.5px] font-medium text-[var(--ink-secondary)]">Sequence diagram</h3>
                  <MermaidBlock code={detail.mermaid_diagram} />
                </div>
              )}

              {detail.ci_failures && detail.ci_failures.length > 0 && (
                <section className="space-y-2.5 rounded-md border border-[var(--border-hairline)] bg-[var(--bg-canvas)] p-3.5">
                  <div className="flex items-center justify-between gap-2">
                    <div className="flex items-center gap-1.5 text-[12.5px] font-semibold text-[var(--ink-primary)]">
                      <Wrench className="h-3.5 w-3.5 text-[var(--p1)]" />
                      CI Failure Forensics ({detail.ci_failures.length})
                    </div>
                    <span className="font-mono text-[11px] text-[var(--ink-muted)]">@bisect fix-ci</span>
                  </div>
                  <div className="space-y-2">
                    {detail.ci_failures.map((cf) => {
                      const wfUrl = safeGithubUrl(cf.workflow_url);
                      const badgeCls =
                        cf.classification === "regression"
                          ? "bg-[var(--p0-soft)] text-[var(--p0)]"
                          : cf.classification === "known_flake"
                            ? "bg-[var(--p1-soft)] text-[var(--p1)]"
                            : "bg-[var(--bg-subtle)] text-[var(--ink-secondary)]";
                      const badgeText =
                        cf.classification === "regression"
                          ? "PR regression"
                          : cf.classification === "known_flake"
                            ? "Known flake"
                            : cf.classification === "infra"
                              ? "CI infra"
                              : "CI failure";
                      return (
                        <div
                          key={cf.id}
                          className="rounded-md border border-[var(--border-hairline)] bg-[var(--bg-surface)] p-3 text-[12px]"
                        >
                          <div className="flex flex-wrap items-center justify-between gap-2">
                            <div className="flex items-center gap-2">
                              <span className={`rounded px-1.5 py-0.5 text-[10.5px] font-semibold ${badgeCls}`}>
                                {badgeText}
                              </span>
                              {wfUrl ? (
                                <a
                                  href={wfUrl}
                                  target="_blank"
                                  rel="noreferrer"
                                  className="font-medium text-[var(--ink-primary)] hover:text-[var(--accent-ink)] hover:underline"
                                >
                                  {cf.workflow_name}
                                </a>
                              ) : (
                                <span className="font-medium text-[var(--ink-primary)]">
                                  {cf.workflow_name}
                                </span>
                              )}
                            </div>
                            <span className="font-mono text-[11px] text-[var(--ink-muted)]">
                              {cf.head_sha.slice(0, 7)}
                            </span>
                          </div>
                          {cf.root_cause_summary && (
                            <p className="mt-1.5 leading-relaxed text-[var(--ink-secondary)]">
                              {cf.root_cause_summary}
                            </p>
                          )}
                          {cf.matched_flakes && cf.matched_flakes.length > 0 && (
                            <div className="mt-1.5 text-[11.5px] text-[var(--ink-muted)]">
                              Matched flaky audit:{" "}
                              {cf.matched_flakes.map((m) => m.title).filter(Boolean).join(", ")}
                            </div>
                          )}
                        </div>
                      );
                    })}
                  </div>
                </section>
              )}

              <div>
                <div className="mb-2.5 flex flex-wrap items-center justify-between gap-2">
                  <h3 className="text-[12.5px] font-medium text-[var(--ink-secondary)]">
                    Findings ({detail.findings.length})
                  </h3>
                  {detail.fix_all_prompt && (
                    <button
                      type="button"
                      onClick={() => copyPromptText("fix-all", detail.fix_all_prompt || "")}
                      className={buttonSecondaryCls}
                    >
                      {copiedPromptKey === "fix-all" ? (
                        <>
                          <Check className="h-3.5 w-3.5 text-emerald-600" />
                          Copied AI prompt
                        </>
                      ) : (
                        <>
                          <Copy className="h-3.5 w-3.5" />
                          Copy AI fix prompt
                        </>
                      )}
                    </button>
                  )}
                </div>
                {detail.findings.length === 0 ? (
                  <p className="text-[var(--ink-muted)]">No inline findings were filed on this round.</p>
                ) : (
                  <ul className="space-y-3">
                    {detail.findings.map((f) => {
                      const commentUrl = safeGithubUrl(f.url);
                      const promptKey = `finding-${f.id}`;
                      return (
                        <li key={f.id} className="rounded-md border border-[var(--border-hairline)] p-4">
                          <div className="flex items-center justify-between gap-2">
                            <SeverityBadge severity={f.severity} security={f.is_security} />
                            <div className="flex items-center gap-2">
                              {f.agent_prompt && (
                                <button
                                  type="button"
                                  onClick={() => copyPromptText(promptKey, f.agent_prompt || "")}
                                  className={buttonSecondarySmCls}
                                >
                                  {copiedPromptKey === promptKey ? (
                                    <>
                                      <Check className="h-3 w-3 text-emerald-600" />
                                      Copied
                                    </>
                                  ) : (
                                    <>
                                      <Copy className="h-3 w-3" />
                                      Copy AI prompt
                                    </>
                                  )}
                                </button>
                              )}
                              <StatusBadge status={f.status} />
                            </div>
                          </div>
                          <div className="mt-2 font-semibold">{f.title}</div>
                          <div className="mt-0.5 flex items-center justify-between font-mono text-[11.5px] text-[var(--ink-muted)]">
                            <span>
                              {f.path}
                              {f.start_line ? `:${f.start_line}` : ""}
                            </span>
                            {commentUrl && (
                              <a
                                href={commentUrl}
                                target="_blank"
                                rel="noreferrer"
                                className="inline-flex items-center gap-1 font-sans text-[var(--accent-ink)] hover:underline"
                              >
                                GitHub <ExternalLink className="h-3 w-3" />
                              </a>
                            )}
                          </div>
                          <p className="mt-2 whitespace-pre-wrap text-[12.5px] leading-relaxed text-[#1d2939]">
                            {f.body}
                          </p>
                          {f.verification_note && (
                            <p className="mt-2 border-l-2 border-[var(--accent)] pl-2.5 text-[12px] text-[var(--ink-secondary)]">
                              Verified: {f.verification_note}
                            </p>
                          )}
                        </li>
                      );
                    })}
                  </ul>
                )}
              </div>

              {turns.length > 0 && (
                <details
                  open={turns.length <= 10}
                  className="rounded-md border border-[var(--border-hairline)] bg-[var(--bg-surface)]"
                >
                  <summary className="cursor-pointer bg-[var(--bg-canvas)] px-3.5 py-2.5 text-[12.5px] font-medium text-[var(--ink-secondary)]">
                    {agyEnabled && detail.is_cli_plan ? "Per-turn token & quota trace" : "Per-turn token & spend trace"} (
                    {turns.length} {turns.length === 1 ? "turn" : "turns"})
                  </summary>
                  <div className="max-h-72 overflow-auto border-t border-[var(--border-hairline)]">
                    <table className="w-full border-collapse text-left text-[11.5px]">
                      <thead>
                        <tr className={tableHeaderRowCompactCls}>
                          <th className="px-3 py-1.5">Turn</th>
                          <th className="px-2 py-1.5">Tools</th>
                          <th className="px-2 py-1.5 text-right">Prompt</th>
                          <th className="px-2 py-1.5 text-right">Cache %</th>
                          <th className="px-2 py-1.5 text-right">Out + think</th>
                          <th className="px-2 py-1.5 text-right">Step</th>
                          <th className="px-3 py-1.5 text-right">Total</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-[var(--border-hairline)]">
                        {turns.map((tr, i) => {
                          const p = tr.prompt_tokens ?? 0;
                          const c = tr.cached_tokens ?? 0;
                          const outThink = (tr.output_tokens ?? 0) + (tr.thinking_tokens ?? 0);
                          const cum = tr.cumulative_cost_usd;
                          const prevCum = i > 0 ? (turns[i - 1].cumulative_cost_usd ?? 0) : 0;
                          const step = cum !== undefined ? Math.max(0, cum - prevCum) : undefined;
                          const showCliTrace = agyEnabled && detail.is_cli_plan;
                          const cliScale =
                            showCliTrace &&
                            detail.cli_weekly_usage_pct != null &&
                            detail.cost_usd > 0
                              ? detail.cli_weekly_usage_pct / detail.cost_usd
                              : null;
                          const tools = (tr.tool_calls || [])
                            .map((tc) => tc.name || "")
                            .filter(Boolean)
                            .join(", ");
                          return (
                            <tr key={tr.turn} className={tableRowHoverCls}>
                              <td className="tabular px-3 py-1.5 text-[var(--ink-muted)]">{tr.turn}</td>
                              <td className="max-w-[180px] truncate px-2 py-1.5 font-mono text-[11px] text-[var(--ink-secondary)]" title={tools}>
                                {tools || "final"}
                              </td>
                              <td className="tabular px-2 py-1.5 text-right">{formatTokens(p)}</td>
                              <td className="tabular px-2 py-1.5 text-right text-[var(--ink-muted)]">
                                {p > 0 ? formatPct((c / p) * 100) : "—"}
                              </td>
                              <td className="tabular px-2 py-1.5 text-right text-[var(--ink-muted)]">
                                {formatTokens(outThink)}
                              </td>
                              <td className="tabular px-2 py-1.5 text-right text-[var(--ink-secondary)]">
                                {showCliTrace
                                  ? cliScale !== null && step !== undefined
                                    ? formatQuotaPct(step * cliScale, "% wk")
                                    : "—"
                                  : formatUsdCompact(step)}
                              </td>
                              <td className="tabular px-3 py-1.5 text-right font-medium">
                                {showCliTrace
                                  ? cliScale !== null && cum !== undefined
                                    ? formatQuotaPct(cum * cliScale, "% wk")
                                    : "—"
                                  : formatUsdCompact(cum)}
                              </td>
                            </tr>
                          );
                        })}
                      </tbody>
                    </table>
                  </div>
                </details>
              )}

              {Boolean(detail.traces) && (
                <details
                  className="rounded-md border border-[var(--border-hairline)] bg-[var(--bg-canvas)] p-3"
                  onToggle={(e) => setTraceExpanded((e.currentTarget as HTMLDetailsElement).open)}
                >
                  <summary className="cursor-pointer text-[12.5px] font-medium text-[var(--ink-secondary)]">
                    Raw agent trace JSON
                  </summary>
                  {traceExpanded && (
                    <pre className="mt-2 max-h-80 overflow-auto font-mono text-[11px] text-[var(--ink-secondary)]">
                      {JSON.stringify(detail.traces, null, 2)}
                    </pre>
                  )}
                </details>
              )}
              </>
              )}
            </div>
            </>
            )}
          </aside>
        </div>
      )}
    </div>
  );
}
