"use client";

import {
  AlertTriangle,
  ArrowRight,
  ArrowUpRight,
  CheckCircle2,
  ChevronDown,
  Clock,
  Loader2,
  XCircle,
} from "lucide-react";
import { memo, useCallback, useEffect, useMemo, useRef, useState } from "react";

import { useAuth } from "@/components/auth-context";
import { SegmentedControl } from "@/components/ui";
import { githubPrUrl, shortRepo } from "@/lib/api";
import { formatLocalDateTimeFull, formatRelativeTime, parseTimestamp } from "@/lib/time";
import { useDocumentVisible } from "@/lib/use-live-poll";
import type { ActiveReviewJob, ReviewRunSummary } from "@/lib/types";

type FirehoseFilter = "all" | "active" | "flagged" | "clean";

type FirehoseEntry =
  | { kind: "job"; key: string; job: ActiveReviewJob }
  | { kind: "run"; key: string; run: ReviewRunSummary };

const CARD_HEIGHT = 82;
const CARD_GAP = 10;
const STACK_PEEK = 7;
const MAX_DECK_CARDS = 3;
const MAX_POOL_ITEMS = 12;

function formatElapsedCompact(iso: string | null | undefined, nowMs: number): string {
  const dt = parseTimestamp(iso);
  if (!dt) return "0s";
  const sec = Math.max(0, Math.floor((nowMs - dt.getTime()) / 1000));
  if (sec < 60) return `${sec}s`;
  const mins = Math.floor(sec / 60);
  const remSec = sec % 60;
  if (mins < 60) return `${mins}m ${String(remSec).padStart(2, "0")}s`;
  return `${Math.floor(mins / 60)}h ${mins % 60}m`;
}

function formatTriggerShort(triggerType: string): string {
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
  return triggerType.replace(/_/g, " ");
}

function runLandedAtIso(run: ReviewRunSummary): string {
  const started = parseTimestamp(run.started_at);
  if (!started) return run.started_at;
  if (typeof run.latency_ms === "number" && run.latency_ms > 0) {
    return new Date(started.getTime() + run.latency_ms).toISOString();
  }
  return started.toISOString();
}

function formatRunLatency(latencyMs: number | null | undefined): string | null {
  if (latencyMs == null || latencyMs <= 0) return null;
  const sec = Math.round(latencyMs / 1000);
  if (sec < 60) return `${sec}s`;
  const m = Math.floor(sec / 60);
  const s = sec % 60;
  return s > 0 ? `${m}m ${s}s` : `${m}m`;
}

function isRunFlagged(run: ReviewRunSummary): boolean {
  return run.status === "failed" || run.findings_count > 0;
}

function isRunClean5(run: ReviewRunSummary): boolean {
  return run.status === "completed" && run.confidence_score === 5 && run.findings_count === 0;
}

/** Isolated 1-second ticker so active-job clocks never re-render the parent page. */
const FirehoseJobClock = memo(function FirehoseJobClock({ job }: { job: ActiveReviewJob }) {
  const visible = useDocumentVisible();
  const [nowMs, setNowMs] = useState(() => Date.now());
  useEffect(() => {
    if (!visible) return;
    setNowMs(Date.now());
    const id = window.setInterval(() => setNowMs(Date.now()), 1000);
    return () => window.clearInterval(id);
  }, [visible]);

  const isRunning = job.status === "running";
  return (
    <span
      className={`tabular inline-flex items-center gap-1 text-[12px] font-semibold ${
        isRunning ? "text-[var(--accent-ink)]" : "text-[var(--p1)]"
      }`}
    >
      {isRunning ? (
        <Loader2 className="h-3 w-3 animate-spin" />
      ) : (
        <Clock className="h-3 w-3" />
      )}
      {isRunning
        ? formatElapsedCompact(job.locked_at || job.created_at, nowMs)
        : `Wait ${formatElapsedCompact(job.created_at, nowMs)}`}
    </span>
  );
});

/** Lightweight 15-second relative timestamp so "28s ago" / "2m ago" stays fresh. */
const RelativeTimeTick = memo(function RelativeTimeTick({ iso }: { iso: string }) {
  const visible = useDocumentVisible();
  const [, setTick] = useState(0);
  useEffect(() => {
    if (!visible) return;
    const id = window.setInterval(() => setTick((t) => t + 1), 15_000);
    return () => window.clearInterval(id);
  }, [visible]);

  return (
    <span className="tabular text-[11px] text-[var(--ink-muted)]" title={formatLocalDateTimeFull(iso)}>
      {formatRelativeTime(iso)}
    </span>
  );
});

export interface ReviewFirehoseDeckProps {
  activeJobs: ActiveReviewJob[];
  activeCounts: { running: number; queued: number };
  recentRuns: ReviewRunSummary[];
  streamLive: boolean;
  onOpenRun: (runId: number) => void;
  onViewAllRuns: () => void;
}

export function ReviewFirehoseDeck({
  activeJobs,
  activeCounts,
  recentRuns,
  streamLive,
  onOpenRun,
  onViewAllRuns,
}: ReviewFirehoseDeckProps) {
  const { agyEnabled } = useAuth();
  const [filter, setFilter] = useState<FirehoseFilter>("all");
  const [hovered, setHovered] = useState(false);
  const [focused, setFocused] = useState(false);
  const [pinned, setPinned] = useState(false);
  const [freshKey, setFreshKey] = useState<string | null>(null);

  const leaveTimerRef = useRef<number | null>(null);
  const freshTimerRef = useRef<number | null>(null);
  const prevTopKeyRef = useRef<string | null>(null);

  useEffect(() => {
    return () => {
      if (leaveTimerRef.current !== null) window.clearTimeout(leaveTimerRef.current);
      if (freshTimerRef.current !== null) window.clearTimeout(freshTimerRef.current);
    };
  }, []);

  const pool: FirehoseEntry[] = useMemo(() => {
    const entries: FirehoseEntry[] = [];
    for (const job of activeJobs) {
      entries.push({ kind: "job", key: `job:${job.id}`, job });
    }
    for (const run of recentRuns) {
      if (entries.length >= MAX_POOL_ITEMS) break;
      entries.push({ kind: "run", key: `run:${run.id}`, run });
    }
    return entries.slice(0, MAX_POOL_ITEMS);
  }, [activeJobs, recentRuns]);

  const counts = useMemo(() => {
    let active = 0;
    let flagged = 0;
    let clean = 0;
    for (const entry of pool) {
      if (entry.kind === "job") {
        active += 1;
      } else {
        if (isRunFlagged(entry.run)) flagged += 1;
        if (isRunClean5(entry.run)) clean += 1;
      }
    }
    return { all: pool.length, active, flagged, clean };
  }, [pool]);

  const filteredPool = useMemo(() => {
    if (filter === "all") return pool;
    if (filter === "active") return pool.filter((e) => e.kind === "job");
    if (filter === "flagged") return pool.filter((e) => e.kind === "run" && isRunFlagged(e.run));
    return pool.filter((e) => e.kind === "run" && isRunClean5(e.run));
  }, [pool, filter]);

  const cards = useMemo(() => filteredPool.slice(0, MAX_DECK_CARDS), [filteredPool]);

  // Subtle highlight flash when a brand-new event arrives at the top of the firehose
  const topKey = pool[0]?.key ?? null;
  useEffect(() => {
    if (!topKey) return;
    if (prevTopKeyRef.current !== null && prevTopKeyRef.current !== topKey) {
      setFreshKey(topKey);
      if (freshTimerRef.current !== null) window.clearTimeout(freshTimerRef.current);
      freshTimerRef.current = window.setTimeout(() => {
        freshTimerRef.current = null;
        setFreshKey(null);
      }, 2200);
    }
    prevTopKeyRef.current = topKey;
  }, [topKey]);

  const handleMouseEnter = useCallback(() => {
    if (leaveTimerRef.current !== null) {
      window.clearTimeout(leaveTimerRef.current);
      leaveTimerRef.current = null;
    }
    setHovered(true);
  }, []);

  const handleMouseLeave = useCallback(() => {
    if (leaveTimerRef.current !== null) window.clearTimeout(leaveTimerRef.current);
    leaveTimerRef.current = window.setTimeout(() => {
      leaveTimerRef.current = null;
      setHovered(false);
    }, 140);
  }, []);

  if (pool.length === 0) {
    return null;
  }

  const cardCount = cards.length;
  const canExpand = cardCount > 1;
  const expanded = canExpand && (hovered || focused || pinned);
  const deckHeight =
    cardCount === 0
      ? 68
      : expanded
        ? cardCount * CARD_HEIGHT + (cardCount - 1) * CARD_GAP
        : CARD_HEIGHT + (cardCount - 1) * STACK_PEEK;

  const totalActiveCount = activeCounts.running + activeCounts.queued;
  const extraActiveCount = Math.max(0, totalActiveCount - MAX_DECK_CARDS);

  return (
    <section
      aria-label="Live review firehose"
      className="border-b border-[var(--border-hairline)] bg-[var(--bg-canvas)] px-6 py-3.5"
    >
      {/* Firehose header bar — live indicator + segmented filter rail + view all runs link */}
      <div className="mb-2.5 flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2">
          <span className="relative flex h-2 w-2 shrink-0">
            {(streamLive || totalActiveCount > 0) && (
              <span
                className={`absolute inline-flex h-full w-full animate-ping rounded-full opacity-60 ${
                  totalActiveCount > 0 ? "bg-[var(--accent)]" : "bg-emerald-500"
                }`}
              />
            )}
            <span
              className={`relative inline-flex h-2 w-2 rounded-full ${
                totalActiveCount > 0
                  ? "bg-[var(--accent)]"
                  : streamLive
                    ? "bg-emerald-500"
                    : "bg-[var(--border-hover)]"
              }`}
            />
          </span>
          <span className="text-[12px] font-semibold tracking-[-0.01em] text-[var(--ink-primary)]">
            {totalActiveCount > 0 ? "Reviewing live" : "Reviewed just now"}
          </span>
          {totalActiveCount > 0 && (
            <span className="tabular rounded-full border border-[#fed7aa] bg-[var(--accent-soft)] px-2 py-0.5 text-[10.5px] font-semibold text-[var(--accent-ink)]">
              {activeCounts.running > 0 ? `${activeCounts.running} running` : ""}
              {activeCounts.running > 0 && activeCounts.queued > 0 ? " · " : ""}
              {activeCounts.queued > 0 ? `${activeCounts.queued} queued` : ""}
            </span>
          )}
          {extraActiveCount > 0 && (
            <button
              type="button"
              onClick={onViewAllRuns}
              className="cursor-pointer text-[11px] font-medium text-[var(--accent-ink)] hover:underline"
            >
              +{extraActiveCount} more in queue
            </button>
          )}
        </div>

        {/* Center segmented filter rail */}
        <SegmentedControl<FirehoseFilter>
          ariaLabel="Filter live review firehose"
          value={filter}
          onChange={setFilter}
          options={[
            { value: "all", label: "All", count: counts.all },
            {
              value: "active",
              label: "Reviewing",
              count: counts.active,
              indicator: (
                <span className="h-1.5 w-1.5 shrink-0 rounded-full bg-[var(--accent)]" aria-hidden="true" />
              ),
            },
            {
              value: "flagged",
              label: "Flagged",
              count: counts.flagged,
              indicator: (
                <span className="h-1.5 w-1.5 shrink-0 rounded-full bg-[var(--p0)]" aria-hidden="true" />
              ),
            },
            {
              value: "clean",
              label: "Clean 5/5",
              count: counts.clean,
              indicator: (
                <span className="h-1.5 w-1.5 shrink-0 rounded-full bg-[var(--positive)]" aria-hidden="true" />
              ),
            },
          ]}
        />

        <div className="flex items-center gap-3">
          {canExpand && (
            <button
              type="button"
              onClick={() => {
                if (expanded) {
                  setPinned(false);
                  setHovered(false);
                  setFocused(false);
                } else {
                  setPinned(true);
                }
              }}
              aria-expanded={expanded}
              className="inline-flex cursor-pointer items-center gap-1 text-[11.5px] font-medium text-[var(--ink-muted)] transition-colors hover:text-[var(--ink-primary)]"
            >
              <span>{expanded ? "Collapse" : `Show ${cardCount}`}</span>
              <ChevronDown
                className={`h-3.5 w-3.5 transition-transform duration-200 ${
                  expanded ? "rotate-180" : ""
                }`}
              />
            </button>
          )}
          <button
            type="button"
            onClick={onViewAllRuns}
            className="inline-flex cursor-pointer items-center gap-1 text-[12px] font-medium text-[var(--ink-secondary)] transition-colors hover:text-[var(--accent-ink)]"
          >
            <span>All review runs</span>
            <ArrowRight className="h-3.5 w-3.5" />
          </button>
        </div>
      </div>

      {/* Stacked 3-card firehose deck — peeks 2 cards underneath, fans smoothly to 3 on hover */}
      <div
        onMouseEnter={handleMouseEnter}
        onMouseLeave={handleMouseLeave}
        onFocusCapture={() => {
          if (leaveTimerRef.current !== null) {
            window.clearTimeout(leaveTimerRef.current);
            leaveTimerRef.current = null;
          }
          setFocused(true);
        }}
        onBlurCapture={(e) => {
          if (!e.currentTarget.contains(e.relatedTarget as Node | null)) {
            setFocused(false);
          }
        }}
        style={{ height: `${deckHeight}px` }}
        className="relative isolate transition-[height] duration-300 ease-[cubic-bezier(0.22,1,0.36,1)] motion-reduce:transition-none"
      >
        {cardCount === 0 ? (
          <div className="flex h-[68px] items-center justify-between rounded-xl border border-dashed border-[var(--border-strong)] bg-[var(--bg-surface)]/80 px-4 text-[12.5px] text-[var(--ink-muted)]">
            <span>
              No{" "}
              {filter === "active"
                ? "active reviews running right now."
                : filter === "flagged"
                  ? "flagged reviews in the latest firehose window."
                  : "5/5 clean reviews in the latest firehose window."}
            </span>
            <button
              type="button"
              onClick={() => setFilter("all")}
              className="cursor-pointer text-[12px] font-medium text-[var(--accent-ink)] hover:underline"
            >
              Show all
            </button>
          </div>
        ) : (
          cards.map((entry, idx) => {
            const isFront = idx === 0;
            const translateY = expanded ? idx * (CARD_HEIGHT + CARD_GAP) : idx * STACK_PEEK;
            const scale = expanded ? 1 : 1 - idx * 0.014;
            const opacity = expanded ? 1 : idx === 0 ? 1 : idx === 1 ? 0.92 : 0.78;
            const isFresh = entry.key === freshKey;

            if (entry.kind === "job") {
              const { job } = entry;
              const isRunning = job.status === "running";
              const ghHref = githubPrUrl(job.repository, job.pr_number, job.pr_url);
              const title = job.pr_title || `${shortRepo(job.repository)} #${job.pr_number}`;

              return (
                <div
                  key={entry.key}
                  style={{
                    height: `${CARD_HEIGHT}px`,
                    transform: `translateY(${translateY}px) scale(${scale})`,
                    transformOrigin: "top center",
                    opacity,
                    zIndex: MAX_DECK_CARDS - idx,
                    pointerEvents: expanded || isFront ? "auto" : "none",
                  }}
                  className={`absolute inset-x-0 top-0 flex items-center gap-3.5 rounded-xl border bg-[var(--bg-surface)] px-4 py-2.5 transition-[transform,opacity,box-shadow,border-color] duration-300 ease-[cubic-bezier(0.22,1,0.36,1)] motion-reduce:transition-none ${
                    isFresh
                      ? "border-[var(--accent)]/60 shadow-[0_4px_12px_rgba(254,102,26,0.10)] ring-2 ring-[var(--accent)]/15"
                      : isRunning
                        ? "border-[#fed7aa] shadow-[0_1px_3px_rgba(16,24,40,0.05)] hover:border-[var(--accent)]/70"
                        : "border-[var(--border-hairline)] shadow-[0_1px_3px_rgba(16,24,40,0.05)] hover:border-[var(--border-hover)]"
                  }`}
                >
                  {/* Left status tile */}
                  <div
                    className={`flex h-11 w-11 shrink-0 items-center justify-center rounded-lg border ${
                      isRunning
                        ? "border-[#fed7aa] bg-[var(--accent-soft)] text-[var(--accent-ink)]"
                        : "border-[#fedf89] bg-[var(--p1-soft)] text-[var(--p1)]"
                    }`}
                  >
                    {isRunning ? (
                      <Loader2 className="h-5 w-5 animate-spin" />
                    ) : (
                      <Clock className="h-5 w-5" />
                    )}
                  </div>

                  {/* Middle PR info */}
                  <div className="min-w-0 flex-1">
                    <div className="flex min-w-0 items-center gap-1.5">
                      <span className="shrink-0 rounded bg-[var(--bg-subtle)] px-1.5 py-0.5 font-mono text-[10.5px] font-medium text-[var(--ink-secondary)]">
                        {shortRepo(job.repository)}
                      </span>
                      <span
                        className={`truncate text-[11.5px] font-semibold ${
                          isRunning ? "text-[var(--accent-ink)]" : "text-[var(--p1)]"
                        }`}
                      >
                        {isRunning ? "Reviewing live" : "Queued for review"}
                      </span>
                      {job.attempts > (isRunning ? 1 : 0) && (
                        <span className="tabular shrink-0 rounded bg-[var(--p1-soft)] px-1.5 py-0.5 text-[10px] font-medium text-[var(--p1)]">
                          {isRunning
                            ? `Attempt ${job.attempts}/${job.max_attempts}`
                            : `Retry ${job.attempts}/${job.max_attempts}`}
                        </span>
                      )}
                      {job.shadow_mode && (
                        <span className="shrink-0 rounded bg-[var(--bg-subtle)] px-1.5 py-0.5 text-[10px] text-[var(--ink-muted)]">
                          shadow
                        </span>
                      )}
                    </div>
                    <a
                      href={ghHref}
                      target="_blank"
                      rel="noopener noreferrer"
                      title={title}
                      className="mt-0.5 block truncate text-[13px] font-semibold tracking-[-0.01em] text-[var(--ink-primary)] hover:text-[var(--accent-ink)] hover:underline"
                    >
                      {title}
                    </a>
                    <div className="mt-0.5 flex min-w-0 items-center gap-1.5 overflow-hidden whitespace-nowrap text-[11.5px] text-[var(--ink-muted)]">
                      {job.pr_author && <span className="truncate">@{job.pr_author}</span>}
                      {job.pr_author && <span>·</span>}
                      <span className="font-mono text-[var(--ink-secondary)]">#{job.pr_number}</span>
                      <span>·</span>
                      <span className="truncate">{formatTriggerShort(job.trigger_type)}</span>
                      {job.head_sha && (
                        <>
                          <span>·</span>
                          <span className="font-mono text-[11px]">{job.head_sha.slice(0, 7)}</span>
                        </>
                      )}
                      <span>·</span>
                      <a
                        href={ghHref}
                        target="_blank"
                        rel="noopener noreferrer"
                        className="inline-flex shrink-0 items-center gap-0.5 font-medium text-[var(--accent-ink)] hover:underline"
                      >
                        PR
                        <ArrowUpRight className="h-3 w-3" />
                      </a>
                    </div>
                  </div>

                  {/* Right live status rail */}
                  <div className="flex shrink-0 flex-col items-end justify-between self-stretch py-0.5 text-right">
                    <FirehoseJobClock job={job} />
                    <div className="flex items-center gap-1.5">
                      <span className="rounded bg-[var(--bg-subtle)] px-1.5 py-0.5 font-mono text-[10.5px] text-[var(--ink-secondary)]">
                        job #{job.id}
                      </span>
                    </div>
                  </div>
                </div>
              );
            }

            const { run } = entry;
            const ghHref = githubPrUrl(run.repository, run.pr_number, run.pr_url);
            const title = run.pr_title || `${shortRepo(run.repository)} #${run.pr_number}`;
            const landedIso = runLandedAtIso(run);
            const latencyText = formatRunLatency(run.latency_ms);
            const failed = run.status === "failed";
            const score = run.confidence_score;
            const isClean = isRunClean5(run);

            let tileCls = "border-[var(--border-hairline)] bg-[var(--bg-canvas)] text-[var(--ink-secondary)]";
            let headlineCls = "text-[var(--ink-secondary)]";
            let headline = "Review completed";
            let scoreCls = "text-[var(--ink-primary)]";

            if (failed) {
              tileCls = "border-[#fecdca] bg-[var(--p0-soft)] text-[var(--p0)]";
              headlineCls = "text-[var(--p0)]";
              headline = "Review failed";
              scoreCls = "text-[var(--p0)]";
            } else if (run.findings_count > 0) {
              const severe = score !== null && score <= 2;
              tileCls = severe
                ? "border-[#fecdca] bg-[var(--p0-soft)] text-[var(--p0)]"
                : "border-[#fedf89] bg-[var(--p1-soft)] text-[var(--p1)]";
              headlineCls = severe ? "text-[var(--p0)]" : "text-[var(--p1)]";
              headline = `${run.findings_count} ${run.findings_count === 1 ? "finding" : "findings"} caught`;
              scoreCls = severe ? "text-[var(--p0)]" : "text-[var(--p1)]";
            } else if (isClean) {
              tileCls = "border-[#abefc6] bg-[#ecfdf3] text-[var(--positive)]";
              headlineCls = "text-[var(--positive)]";
              headline = "Clean pass";
              scoreCls = "text-[var(--positive)]";
            } else if (score !== null && score <= 3) {
              tileCls = "border-[#fedf89] bg-[var(--p1-soft)] text-[var(--p1)]";
              headlineCls = "text-[var(--p1)]";
              headline = "Needs review";
              scoreCls = "text-[var(--p1)]";
            }

            return (
              <div
                key={entry.key}
                role="button"
                tabIndex={expanded || isFront ? 0 : -1}
                onClick={() => onOpenRun(run.id)}
                onKeyDown={(e) => {
                  if (e.target !== e.currentTarget) return;
                  if (e.key === "Enter" || e.key === " ") {
                    e.preventDefault();
                    onOpenRun(run.id);
                  }
                }}
                style={{
                  height: `${CARD_HEIGHT}px`,
                  transform: `translateY(${translateY}px) scale(${scale})`,
                  transformOrigin: "top center",
                  opacity,
                  zIndex: MAX_DECK_CARDS - idx,
                  pointerEvents: expanded || isFront ? "auto" : "none",
                }}
                className={`absolute inset-x-0 top-0 flex cursor-pointer items-center gap-3.5 rounded-xl border bg-[var(--bg-surface)] px-4 py-2.5 text-left transition-[transform,opacity,box-shadow,border-color] duration-300 ease-[cubic-bezier(0.22,1,0.36,1)] hover:border-[var(--border-hover)] hover:shadow-[0_4px_12px_rgba(16,24,40,0.06)] focus:border-[var(--accent)] focus:outline-none focus:ring-2 focus:ring-[var(--accent)]/20 motion-reduce:transition-none ${
                  isFresh
                    ? "border-[var(--accent)]/60 shadow-[0_4px_12px_rgba(254,102,26,0.10)] ring-2 ring-[var(--accent)]/15"
                    : "border-[var(--border-hairline)] shadow-[0_1px_3px_rgba(16,24,40,0.05)]"
                }`}
              >
                {/* Left score / status tile */}
                <div
                  className={`flex h-11 w-11 shrink-0 flex-col items-center justify-center rounded-lg border ${tileCls}`}
                >
                  {failed ? (
                    <XCircle className="h-5 w-5" />
                  ) : score !== null ? (
                    <span className="tabular text-[13px] font-bold leading-none">
                      {score}
                      <span className="text-[10px] font-medium opacity-65">/5</span>
                    </span>
                  ) : run.findings_count > 0 ? (
                    <AlertTriangle className="h-4 w-4" />
                  ) : (
                    <CheckCircle2 className="h-4 w-4" />
                  )}
                </div>

                {/* Middle PR info */}
                <div className="min-w-0 flex-1">
                  <div className="flex min-w-0 items-center gap-1.5">
                    <span className="shrink-0 rounded bg-[var(--bg-subtle)] px-1.5 py-0.5 font-mono text-[10.5px] font-medium text-[var(--ink-secondary)]">
                      {shortRepo(run.repository)}
                    </span>
                    <span className={`truncate text-[11.5px] font-semibold ${headlineCls}`}>
                      {headline}
                    </span>
                    {run.round_number > 1 && (
                      <span className="tabular shrink-0 font-mono text-[10.5px] text-[var(--ink-muted)]">
                        r{run.round_number}
                      </span>
                    )}
                    {run.source === "bisect" && (run.local_prereview_by || run.local_prereview_id) && (
                      <span
                        title={
                          run.local_prereview_by
                            ? `Local pre-review by @${run.local_prereview_by}`
                            : `Local pre-review #${run.local_prereview_id}`
                        }
                        className="inline-flex shrink-0 items-center gap-1 rounded-full border border-[#abefc6] bg-[#ecfdf3] px-1.5 py-0.5 text-[10px] font-semibold text-[var(--positive)]"
                      >
                        <CheckCircle2 className="h-2.5 w-2.5" />
                        Pre-reviewed
                      </span>
                    )}
                    {agyEnabled && run.source === "bisect" && run.fallback_from_backend && (
                      <span
                        title={`Completed via ${run.backend} backup after ${run.fallback_from_backend} failed${run.fallback_reason ? `: ${run.fallback_reason}` : ""}`}
                        className="shrink-0 rounded border border-[#fedf89] bg-[var(--p1-soft)] px-1.5 py-0.5 text-[10px] font-medium text-[var(--p1)]"
                      >
                        API backup
                      </span>
                    )}
                    {run.shadow_mode && (
                      <span className="shrink-0 rounded bg-[var(--bg-subtle)] px-1.5 py-0.5 text-[10px] text-[var(--ink-muted)]">
                        shadow
                      </span>
                    )}
                  </div>
                  <div
                    title={title}
                    className="mt-0.5 truncate text-[13px] font-semibold tracking-[-0.01em] text-[var(--ink-primary)]"
                  >
                    {title}
                  </div>
                  <div className="mt-0.5 flex min-w-0 items-center gap-1.5 overflow-hidden whitespace-nowrap text-[11.5px] text-[var(--ink-muted)]">
                    {run.pr_author && <span className="truncate">@{run.pr_author}</span>}
                    {run.pr_author && <span>·</span>}
                    <span className="font-mono text-[var(--ink-secondary)]">#{run.pr_number}</span>
                    {run.thinking_level && (
                      <>
                        <span>·</span>
                        <span
                          title={run.effort_reason || undefined}
                          className="font-mono text-[11px]"
                        >
                          {run.thinking_level}
                          {run.effort_reason?.includes("local_prereview_stepdown") ? "↓" : ""}
                          {run.turns_used > 0 ? ` · ${run.turns_used}t` : ""}
                        </span>
                      </>
                    )}
                    {latencyText && (
                      <>
                        <span>·</span>
                        <span className="tabular">{latencyText}</span>
                      </>
                    )}
                    <span>·</span>
                    <a
                      href={ghHref}
                      target="_blank"
                      rel="noopener noreferrer"
                      onClick={(e) => e.stopPropagation()}
                      className="inline-flex shrink-0 items-center gap-0.5 font-medium text-[var(--accent-ink)] hover:underline"
                    >
                      PR
                      <ArrowUpRight className="h-3 w-3" />
                    </a>
                  </div>
                </div>

                {/* Right verdict + source + timestamp rail */}
                <div className="flex shrink-0 flex-col items-end justify-between self-stretch py-0.5 text-right">
                  {failed ? (
                    <span className="text-[12px] font-semibold text-[var(--p0)]">Failed</span>
                  ) : score !== null ? (
                    <span className={`tabular text-[13px] font-semibold ${scoreCls}`}>
                      {score}
                      <span className="font-normal text-[var(--ink-muted)]">/5</span>
                    </span>
                  ) : (
                    <span className="text-[11.5px] text-[var(--ink-muted)]">—</span>
                  )}
                  <div className="flex items-center gap-1.5">
                    {agyEnabled && (
                      <span className="rounded bg-[var(--bg-subtle)] px-1.5 py-0.5 text-[10.5px] font-medium text-[var(--ink-secondary)]">
                        {run.source === "greptile" ? "Greptile" : "bisect"}
                      </span>
                    )}
                    <RelativeTimeTick iso={landedIso} />
                  </div>
                </div>
              </div>
            );
          })
        )}
      </div>
    </section>
  );
}
