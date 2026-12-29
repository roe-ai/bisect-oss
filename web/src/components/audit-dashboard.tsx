"use client";

import {
  AlertTriangle,
  ArrowRight,
  Check,
  ChevronDown,
  Clock,
  Copy,
  ExternalLink,
  GitPullRequest,
  Lock,
  Package,
  Play,
  Radar,
  RefreshCw,
  RotateCcw,
  ShieldCheck,
  Terminal,
  X,
} from "lucide-react";
import Link from "next/link";
import { memo, useDeferredValue, useEffect, useMemo, useState } from "react";

import { useAuth } from "@/components/auth-context";
import { DashboardSkeleton } from "@/components/loading";
import {
  ActionBadge,
  ConfidencePill,
  ReachabilityBadge,
  RestrictedBadge,
  RiskBadge,
  SeverityBadge,
  StatusBadge,
  VerificationBadge,
} from "@/components/severity-badge";
import {
  buttonPrimaryCls,
  buttonPrimarySmCls,
  buttonSecondaryCls,
  buttonSecondarySmCls,
  EmptyState,
  inputLgCls,
  kpiStripCellCls,
  Pagination,
  ReadOnlyPill,
  SearchInput,
  SegmentedControl,
  Select,
  Switch,
  TableSectionHeader,
  tableHeaderRowCls,
  tableRowHoverCls,
} from "@/components/ui";
import { formatUsdCompact, githubCommitUrl, safeGithubUrl, shortRepo } from "@/lib/api";
import {
  formatLocalDateTime,
  formatLocalDateTimeFull,
  formatRelativeTime,
  parseTimestamp,
} from "@/lib/time";
import type {
  AttackSurfaceOverviewResponse,
  AuditAutofixJobItem,
  AuditBundleItem,
  AuditCadence,
  AuditFindingItem,
  AuditKind,
  AuditRepoPosture,
  AuditRunItem,
  AutofixMode,
  DeepAuditMode,
} from "@/lib/types";

export const AUDIT_CADENCE_OPTIONS: Array<{ value: AuditCadence; label: string }> = [
  { value: "off", label: "Off" },
  { value: "daily", label: "Daily" },
  { value: "weekly", label: "Weekly" },
];

export const DEEP_AUDIT_MODE_OPTIONS: Array<{ value: DeepAuditMode; label: string }> = [
  { value: "off", label: "Off" },
  { value: "surface_delta", label: "Surface delta" },
  { value: "weekly_full", label: "Weekly full" },
];

export const AUTOFIX_MODE_OPTIONS: Array<{ value: AutofixMode; label: string }> = [
  { value: "off", label: "Off" },
  { value: "manual", label: "Manual" },
  { value: "auto", label: "Auto" },
];

export function formatDurationSeconds(seconds: number | null | undefined): string {
  if (seconds === null || seconds === undefined || Number.isNaN(seconds)) return "—";
  if (seconds < 60) return `${Math.round(seconds)}s`;
  const mins = Math.floor(seconds / 60);
  const rem = Math.round(seconds % 60);
  if (mins < 60) return rem > 0 ? `${mins}m ${rem}s` : `${mins}m`;
  const hrs = Math.floor(mins / 60);
  return `${hrs}h ${mins % 60}m`;
}

export function buildMcpPromptForFinding(finding: AuditFindingItem): string {
  const short = shortRepo(finding.repository);
  if (finding.audit_kind === "security") {
    return `Use the Bisect MCP \`bisect_fix_security\` workflow on \`${short}\` for security finding #${finding.id} (${finding.title}): call \`claim_security_finding(finding_ids=[${finding.id}])\`, apply the upgrade/patch locally, run the repo's tests to verify everything passes, run \`bisect_local_review\`, open a PR, and call \`resolve_security_finding\`.`;
  }
  return `Use the Bisect MCP \`bisect_clean_tests\` workflow on \`${short}\` for CI/Test finding #${finding.id} (${finding.title}): call \`claim_test_health_finding(finding_ids=[${finding.id}])\`, benchmark test count & runtime before/after locally, safely apply the cleanup/optimization, verify tests pass, run \`bisect_local_review\`, open a PR, and call \`resolve_test_health_finding\`.`;
}

export function buildMcpPromptForBundle(
  kind: AuditKind,
  repository: string,
  bundleKey: string,
  findingIds: number[]
): string {
  const short = shortRepo(repository);
  const idsList = findingIds.slice(0, 20).join(", ");
  if (kind === "security") {
    return `Use the Bisect MCP \`bisect_fix_security\` workflow on \`${short}\` for Fix Pack \`${bundleKey}\`: call \`claim_security_finding(finding_ids=[${idsList}])\`, upgrade/patch all bundled items locally, run tests to verify compatibility, run \`bisect_local_review\`, open a PR, and call \`resolve_security_finding\`.`;
  }
  return `Use the Bisect MCP \`bisect_clean_tests\` workflow on \`${short}\` for cleanup batch \`${bundleKey}\`: call \`claim_test_health_finding(finding_ids=[${idsList}])\`, benchmark baseline tests, apply safe cleanups locally, re-run tests to measure speedup, open a PR, and call \`resolve_test_health_finding\`.`;
}

export function buildMcpPromptForSelection(
  kind: AuditKind,
  repository: string,
  findingIds: number[]
): string {
  const short = shortRepo(repository);
  const idsList = findingIds.slice(0, 20).join(", ");
  if (kind === "security") {
    return `Use the Bisect MCP \`bisect_fix_security\` workflow on \`${short}\` for findings [${idsList}]: call \`claim_security_finding(finding_ids=[${idsList}])\`, apply the upgrades/patches locally, run tests to verify compatibility, run \`bisect_local_review\`, open a PR, and call \`resolve_security_finding\`.`;
  }
  return `Use the Bisect MCP \`bisect_clean_tests\` workflow on \`${short}\` for CI/Test findings [${idsList}]: call \`claim_test_health_finding(finding_ids=[${idsList}])\`, benchmark baseline tests, apply the cleanups safely locally, re-run tests to verify speedup, open a PR, and call \`resolve_test_health_finding\`.`;
}

function CopySnippetBlock({
  label,
  content,
}: {
  label: string;
  content: string;
}) {
  const [copied, setCopied] = useState(false);

  const handleCopy = async () => {
    try {
      await navigator.clipboard.writeText(content);
      setCopied(true);
      window.setTimeout(() => setCopied(false), 2000);
    } catch {
      // Clipboard may be unavailable on non-HTTPS origins.
    }
  };

  return (
    <div className="rounded-md border border-[var(--border-hairline)] bg-[var(--bg-canvas)]">
      <div className="flex items-center justify-between border-b border-[var(--border-hairline)] px-3 py-1.5">
        <span className="text-[11.5px] font-medium text-[var(--ink-secondary)]">{label}</span>
        <button
          type="button"
          onClick={() => void handleCopy()}
          className="inline-flex cursor-pointer items-center gap-1 rounded px-1.5 py-0.5 text-[11px] font-medium text-[var(--ink-secondary)] transition-colors hover:bg-[var(--bg-hover)] hover:text-[var(--ink-primary)]"
        >
          {copied ? (
            <>
              <Check className="h-3 w-3 text-[var(--positive)]" />
              Copied
            </>
          ) : (
            <>
              <Copy className="h-3 w-3" />
              Copy
            </>
          )}
        </button>
      </div>
      <pre className="overflow-x-auto p-3 font-mono text-[11.5px] leading-relaxed text-[var(--ink-primary)]">
        {content}
      </pre>
    </div>
  );
}

export interface ParsedAuditRunProgress {
  scanMode: string;
  isDeep: boolean;
  stage: string | null;
  detail: string;
  completedSteps: number | null;
  totalSteps: number | null;
  playbooksCompleted: number | null;
  playbooksTotal: number | null;
  findingsSoFar: number | null;
  filesScanned: number | null;
  pct: number | null;
}

export function extractAuditRunProgress(
  run: AuditRunItem,
  kind: AuditKind = "security"
): ParsedAuditRunProgress {
  const m = (run.metrics || {}) as Record<string, unknown>;
  const reqMode = typeof m.requested_scan_mode === "string" ? m.requested_scan_mode : "auto";
  const isDeep = kind === "security" && reqMode === "deep";
  const prog =
    m.progress && typeof m.progress === "object"
      ? (m.progress as Record<string, unknown>)
      : null;
  const stage = typeof prog?.stage === "string" ? prog.stage : null;
  const completedSteps =
    typeof prog?.completed_steps === "number" ? prog.completed_steps : null;
  const totalSteps =
    typeof prog?.total_steps === "number" && prog.total_steps > 0 ? prog.total_steps : null;
  const playbooksCompleted =
    typeof prog?.playbooks_completed === "number" ? prog.playbooks_completed : null;
  const playbooksTotal =
    typeof prog?.playbooks_total === "number" && prog.playbooks_total > 0
      ? prog.playbooks_total
      : null;
  const findingsSoFar =
    typeof prog?.findings_so_far === "number" ? prog.findings_so_far : null;
  const filesScanned = typeof prog?.files_scanned === "number" ? prog.files_scanned : null;

  let detail = typeof prog?.detail === "string" ? prog.detail.trim() : "";
  if (!detail) {
    if (run.status === "queued") {
      detail = isDeep
        ? "Queued for worker — waiting to start deep attack-surface scan…"
        : "Queued for worker pickup…";
    } else if (isDeep) {
      detail = "Mapping attack surface & running white-box OWASP ASVS 5.0 playbooks…";
    } else if (kind === "security") {
      detail = "Running dependency, SAST, secret & IaC scanners…";
    } else {
      detail = "Scanning test suites & GitHub Actions workflows…";
    }
  }

  let pct: number | null = null;
  if (completedSteps !== null && totalSteps !== null) {
    pct = Math.max(6, Math.min(95, Math.round((completedSteps / totalSteps) * 100)));
  }

  return {
    scanMode: reqMode,
    isDeep,
    stage,
    detail,
    completedSteps,
    totalSteps,
    playbooksCompleted,
    playbooksTotal,
    findingsSoFar,
    filesScanned,
    pct,
  };
}

export function ActiveAuditRunsBanner({
  kind,
  runs,
  refreshing = false,
  onRefresh,
  onSelectRepo,
}: {
  kind: AuditKind;
  runs: AuditRunItem[];
  refreshing?: boolean;
  onRefresh?: () => Promise<void>;
  onSelectRepo?: (repoFullName: string) => void;
}) {
  const [nowMs, setNowMs] = useState<number>(() => Date.now());

  useEffect(() => {
    if (runs.length === 0) return;
    setNowMs(Date.now());
    const id = window.setInterval(() => setNowMs(Date.now()), 1_000);
    return () => window.clearInterval(id);
  }, [runs.length]);

  if (runs.length === 0) return null;

  const runningCount = runs.filter((r) => r.status === "running").length;
  const queuedCount = runs.filter((r) => r.status === "queued").length;
  const titleLabel =
    kind === "security"
      ? `${runs.length} security ${runs.length === 1 ? "scan" : "scans"} in progress`
      : `${runs.length} CI/Test ${runs.length === 1 ? "scan" : "scans"} in progress`;

  return (
    <section
      aria-label="Active scans"
      className="border-b border-[var(--accent)]/25 bg-[var(--accent-soft)]/35 px-6 py-3"
    >
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex flex-wrap items-center gap-2 text-[12.5px]">
          <span className="relative flex h-2 w-2">
            <span className="absolute inline-flex h-full w-full animate-ping rounded-full bg-[var(--accent)] opacity-60" />
            <span className="relative inline-flex h-2 w-2 rounded-full bg-[var(--accent)]" />
          </span>
          <span className="font-semibold text-[var(--ink-primary)]">{titleLabel}</span>
          <span className="tabular text-[11.5px] text-[var(--ink-secondary)]">
            {runningCount > 0 ? `${runningCount} running` : ""}
            {runningCount > 0 && queuedCount > 0 ? " · " : ""}
            {queuedCount > 0 ? `${queuedCount} queued` : ""}
          </span>
          <span className="text-[11.5px] text-[var(--ink-muted)]">· Auto-refreshing every 5s</span>
        </div>
        {onRefresh && (
          <button
            type="button"
            disabled={refreshing}
            onClick={() => void onRefresh()}
            className={buttonSecondarySmCls}
          >
            <RefreshCw className={`h-3 w-3 ${refreshing ? "animate-spin" : ""}`} />
            Refresh
          </button>
        )}
      </div>

      <div className="mt-2.5 grid gap-2 sm:grid-cols-2 lg:grid-cols-3">
        {runs.map((run) => {
          const prog = extractAuditRunProgress(run, kind);
          const anchorTs = parseTimestamp(run.started_at || run.created_at);
          const elapsedSec = anchorTs ? Math.max(0, Math.floor((nowMs - anchorTs.getTime()) / 1000)) : null;

          return (
            <div
              key={run.id}
              className="flex flex-col justify-between gap-2 rounded-lg border border-[var(--border-hairline)] bg-[var(--bg-surface)] px-3.5 py-2.5 shadow-[var(--shadow-control)]"
            >
              <div className="flex items-start justify-between gap-2">
                <div className="min-w-0">
                  <div className="flex flex-wrap items-center gap-1.5">
                    {onSelectRepo && run.repository ? (
                      <button
                        type="button"
                        onClick={() => onSelectRepo(run.repository)}
                        className="cursor-pointer truncate font-mono text-[12.5px] font-semibold text-[var(--ink-primary)] hover:text-[var(--accent-ink)] hover:underline"
                      >
                        {shortRepo(run.repository)}
                      </button>
                    ) : (
                      <span className="truncate font-mono text-[12.5px] font-semibold text-[var(--ink-primary)]">
                        {shortRepo(run.repository || `repo-${run.repo_id}`)}
                      </span>
                    )}
                    {prog.isDeep && (
                      <span className="inline-flex items-center gap-1 rounded border border-[var(--accent)]/30 bg-[var(--accent-soft)] px-1.5 py-0.5 text-[10px] font-semibold uppercase tracking-[0.03em] text-[var(--accent-ink)]">
                        <Radar className="h-2.5 w-2.5" />
                        Attack surface
                      </span>
                    )}
                    {run.commit_sha && run.repository && (
                      <a
                        href={githubCommitUrl(run.repository, run.commit_sha)}
                        target="_blank"
                        rel="noreferrer"
                        className="font-mono text-[10.5px] text-[var(--ink-muted)] hover:text-[var(--accent-ink)] hover:underline"
                      >
                        {run.commit_sha.slice(0, 7)}
                      </a>
                    )}
                  </div>
                  <div className="mt-1 truncate text-[11.5px] text-[var(--ink-secondary)]" title={prog.detail}>
                    {prog.detail}
                  </div>
                </div>
                <div className="flex shrink-0 flex-col items-end gap-1">
                  <StatusBadge status={run.status} />
                  {elapsedSec !== null && (
                    <span className="tabular inline-flex items-center gap-1 text-[10.5px] text-[var(--ink-muted)]">
                      <Clock className="h-2.5 w-2.5" />
                      {formatDurationSeconds(elapsedSec)}
                    </span>
                  )}
                </div>
              </div>

              <div className="space-y-1">
                <div className="h-1.5 w-full overflow-hidden rounded-full bg-[var(--bg-subtle)]">
                  {prog.pct !== null ? (
                    <div
                      className="h-full rounded-full bg-[var(--accent)] transition-all duration-500"
                      style={{ width: `${prog.pct}%` }}
                    />
                  ) : (
                    <div
                      className={`h-full rounded-full bg-[var(--accent)]/75 ${
                        run.status === "running" ? "w-2/5 animate-pulse" : "w-1/6 animate-pulse"
                      }`}
                    />
                  )}
                </div>
                <div className="flex flex-wrap items-center justify-between gap-2 text-[10.5px] text-[var(--ink-muted)]">
                  <span className="tabular">
                    Run #{run.id}
                    {prog.playbooksTotal !== null && prog.playbooksCompleted !== null
                      ? ` · Playbooks ${prog.playbooksCompleted}/${prog.playbooksTotal}`
                      : prog.completedSteps !== null && prog.totalSteps !== null
                        ? ` · Step ${prog.completedSteps}/${prog.totalSteps}`
                        : ""}
                    {prog.filesScanned !== null && prog.filesScanned > 0
                      ? ` · ${prog.filesScanned.toLocaleString()} files`
                      : ""}
                  </span>
                  {prog.findingsSoFar !== null && prog.findingsSoFar > 0 && (
                    <span className="tabular font-medium text-[var(--p1)]">
                      {prog.findingsSoFar} verified so far
                    </span>
                  )}
                </div>
              </div>
            </div>
          );
        })}
      </div>
    </section>
  );
}

export interface SelectedBundleFilter {
  repo: string;
  key: string;
}

export function AuditFixPacksStrip({
  kind,
  bundles,
  bundleFilter,
  repoAutofixMode,
  autofixKey,
  copiedBundle,
  onToggleFilter,
  onCopyPrompt,
  onTriggerAutofix,
}: {
  kind: AuditKind;
  bundles: AuditBundleItem[];
  bundleFilter: SelectedBundleFilter | null;
  repoAutofixMode: Map<string, AutofixMode>;
  autofixKey: string | null;
  copiedBundle: string | null;
  onToggleFilter: (next: SelectedBundleFilter | null) => void;
  onCopyPrompt: (repo: string, bundleKey: string, ids: number[]) => Promise<void>;
  onTriggerAutofix: (opts: {
    key: string;
    findingIds: number[];
    bundleKey: string;
    repo: string;
    label: string;
  }) => Promise<void>;
}) {
  const [showAll, setShowAll] = useState(false);
  const { activeCapabilities } = useAuth();
  const autofixPermitted =
    !activeCapabilities?.permissions_known || Boolean(activeCapabilities.autofix_prs);

  if (bundles.length === 0) return null;

  const visibleBundles = showAll ? bundles : bundles.slice(0, 3);
  const title = kind === "security" ? "Batch Fix Packs" : "Batch Cleanup Packs";
  const subtitle =
    kind === "security"
      ? "Related issues grouped into one PR. Let Bisect open a verified Auto-PR, or copy an agent prompt to fix locally."
      : "Related test & CI cleanups grouped together. Open one verified Auto-PR, or copy a prompt for your local coding agent.";

  return (
    <section className="border-b border-[var(--border-hairline)] bg-[var(--bg-canvas)] px-6 py-3.5">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex flex-wrap items-center gap-2">
          <Package className="h-3.5 w-3.5 text-[var(--accent)]" />
          <span className="text-[12.5px] font-semibold text-[var(--ink-primary)]">{title}</span>
          <span className="text-[12px] text-[var(--ink-muted)]">{subtitle}</span>
        </div>
        <div className="flex items-center gap-2.5">
          {bundleFilter && (
            <button
              type="button"
              onClick={() => onToggleFilter(null)}
              className="cursor-pointer text-[12px] font-medium text-[var(--accent-ink)] hover:underline"
            >
              Show all findings
            </button>
          )}
          {bundles.length > 3 && (
            <button
              type="button"
              onClick={() => setShowAll((v) => !v)}
              className="cursor-pointer text-[12px] font-medium text-[var(--ink-secondary)] hover:text-[var(--ink-primary)] hover:underline"
            >
              {showAll ? "Show fewer" : `Show all (${bundles.length})`}
            </button>
          )}
        </div>
      </div>

      <div className="mt-2.5 grid gap-2.5 sm:grid-cols-2 lg:grid-cols-3">
        {visibleBundles.map((b) => {
          const key = `${b.repository}::${b.bundle_key}`;
          const active =
            bundleFilter?.repo === b.repository && bundleFilter?.key === b.bundle_key;
          const canAutoPr =
            autofixPermitted && (repoAutofixMode.get(b.repository) || "manual") !== "off";
          const isBusy = autofixKey === `bundle:${key}`;
          const isCopied = copiedBundle === key;

          return (
            <div
              key={key}
              className={`flex flex-col justify-between gap-2.5 rounded-lg border p-3 transition-colors ${
                active
                  ? "border-[var(--accent)] bg-[var(--accent-soft)]/35 ring-1 ring-[var(--accent)]/25"
                  : "border-[var(--border-hairline)] bg-[var(--bg-surface)] hover:border-[var(--border-strong)]"
              }`}
            >
              <div className="flex items-start justify-between gap-2">
                <button
                  type="button"
                  onClick={() =>
                    onToggleFilter(active ? null : { repo: b.repository, key: b.bundle_key })
                  }
                  className="min-w-0 cursor-pointer text-left"
                  title={active ? "Click to clear pack filter" : "Click to filter table to this pack"}
                >
                  <div className="truncate font-mono text-[12px] font-semibold text-[var(--ink-primary)] hover:text-[var(--accent-ink)]">
                    {b.bundle_key}
                  </div>
                  <div className="mt-0.5 truncate font-mono text-[11px] text-[var(--ink-muted)]">
                    {shortRepo(b.repository)}
                  </div>
                </button>
                <div className="flex shrink-0 items-center gap-1">
                  {b.p0 > 0 && (
                    <span className="tabular rounded border border-[#fecdca] bg-[var(--p0-soft)] px-1.5 py-0.5 font-mono text-[10.5px] font-medium text-[var(--p0)]">
                      {b.p0} P0
                    </span>
                  )}
                  {b.p1 > 0 && (
                    <span className="tabular rounded border border-[#fedf89] bg-[var(--p1-soft)] px-1.5 py-0.5 font-mono text-[10.5px] font-medium text-[var(--p1)]">
                      {b.p1} P1
                    </span>
                  )}
                  <span className="tabular rounded bg-[var(--bg-subtle)] px-1.5 py-0.5 text-[10.5px] font-medium text-[var(--ink-secondary)]">
                    {b.count} {b.count === 1 ? "item" : "items"}
                  </span>
                </div>
              </div>

              <div className="flex flex-wrap items-center gap-1.5">
                {canAutoPr && (
                  <button
                    type="button"
                    disabled={isBusy}
                    onClick={() =>
                      void onTriggerAutofix({
                        key: `bundle:${key}`,
                        findingIds: b.finding_ids,
                        bundleKey: b.bundle_key,
                        repo: b.repository,
                        label: `${shortRepo(b.repository)}/${b.bundle_key}`,
                      })
                    }
                    title="Let Bisect open a verified Draft PR for all items in this pack"
                    className={buttonPrimarySmCls}
                  >
                    {isBusy ? (
                      <RefreshCw className="h-3 w-3 animate-spin" />
                    ) : (
                      <GitPullRequest className="h-3 w-3" />
                    )}
                    {isBusy ? "Queueing…" : "Open Auto-PR"}
                  </button>
                )}
                <button
                  type="button"
                  onClick={() => void onCopyPrompt(b.repository, b.bundle_key, b.finding_ids)}
                  title="Copy MCP prompt to fix this pack with your local coding agent"
                  className={buttonSecondarySmCls}
                >
                  {isCopied ? (
                    <>
                      <Check className="h-3 w-3 text-[var(--positive)]" />
                      Copied prompt
                    </>
                  ) : (
                    <>
                      <Terminal className="h-3 w-3" />
                      Copy agent prompt
                    </>
                  )}
                </button>
              </div>
            </div>
          );
        })}
      </div>
    </section>
  );
}

export function AuditFindingDrawer({
  finding,
  autofixMode = "manual",
  autofixBusy = false,
  canEditRepo = false,
  onClose,
  onMutate,
  onTriggerAutofix,
  onOpenReposTab,
}: {
  finding: AuditFindingItem;
  autofixMode?: AutofixMode;
  autofixBusy?: boolean;
  canEditRepo?: boolean;
  onClose: () => void;
  onMutate: (
    findingId: number,
    payload: { resolution: string; reason?: string; snooze_days?: number }
  ) => Promise<void>;
  onTriggerAutofix?: (finding: AuditFindingItem) => Promise<void>;
  onOpenReposTab?: () => void;
}) {
  const [copied, setCopied] = useState(false);
  const [showPromptPreview, setShowPromptPreview] = useState(false);
  const [reason, setReason] = useState("");
  const [busy, setBusy] = useState(false);
  const { activeCapabilities } = useAuth();
  const autofixPermitted =
    !activeCapabilities?.permissions_known || Boolean(activeCapabilities.autofix_prs);

  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") onClose();
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [onClose]);

  const evidence = finding.evidence || {};
  const remediation = finding.remediation || {};
  const callSites = Array.isArray(evidence.call_sites) ? (evidence.call_sites as string[]) : [];
  const deadProdFiles = Array.isArray(evidence.dead_only_prod_files)
    ? (evidence.dead_only_prod_files as string[])
    : [];
  const deadProdSymbols = Array.isArray(remediation.dead_prod_symbols)
    ? (remediation.dead_prod_symbols as string[])
    : Array.isArray(evidence.dead_prod_symbols)
      ? (evidence.dead_prod_symbols as string[])
      : [];
  const kbDocRefs = Array.isArray(evidence.kb_doc_refs) ? (evidence.kb_doc_refs as string[]) : [];
  const upgradeCmds = Array.isArray(remediation.upgrade_commands)
    ? (remediation.upgrade_commands as string[])
    : [];
  const verifyCmds = Array.isArray(remediation.verify_commands)
    ? (remediation.verify_commands as string[])
    : [];
  const breakingNotes =
    typeof remediation.breaking_change_notes === "string" ? remediation.breaking_change_notes : "";
  const patchSketch = typeof remediation.patch_sketch === "string" ? remediation.patch_sketch : "";
  const regressionTestCode =
    typeof remediation.regression_test_code === "string" ? remediation.regression_test_code : "";
  const regressionTestPath =
    typeof remediation.regression_test_path === "string" ? remediation.regression_test_path : "";
  const callChain = Array.isArray(evidence.call_chain) ? (evidence.call_chain as string[]) : [];
  const entryPoint = typeof evidence.entry_point === "string" ? evidence.entry_point : "";
  const prereqPrivilege =
    typeof evidence.prerequisite_privilege === "string" ? evidence.prerequisite_privilege : "";
  const sandboxVerify =
    evidence.sandbox_verify && typeof evidence.sandbox_verify === "object"
      ? (evidence.sandbox_verify as Record<string, unknown>)
      : null;
  const isRedacted = Boolean(finding.redacted);
  const revertSafetyNote =
    typeof evidence.revert_safety_note === "string" ? evidence.revert_safety_note : "";
  const dependabotUrl = safeGithubUrl(
    typeof evidence.dependabot_url === "string"
      ? evidence.dependabot_url
      : typeof evidence.alert_url === "string"
        ? evidence.alert_url
        : null
  );
  const safeLinkedPrUrl = safeGithubUrl(finding.linked_pr_url);
  const mcpPrompt = buildMcpPromptForFinding(finding);

  const copyPrompt = async () => {
    try {
      await navigator.clipboard.writeText(mcpPrompt);
      setCopied(true);
      window.setTimeout(() => setCopied(false), 2000);
    } catch {
      // Clipboard may be unavailable on non-HTTPS origins.
    }
  };

  const runAction = async (resolution: string, snoozeDays?: number) => {
    setBusy(true);
    try {
      await onMutate(finding.id, {
        resolution,
        reason: reason.trim() || undefined,
        snooze_days: snoozeDays,
      });
      setReason("");
    } finally {
      setBusy(false);
    }
  };

  const isActive =
    finding.status === "open" || finding.status === "claimed" || finding.status === "in_pr";
  const canStartAutoPr =
    Boolean(onTriggerAutofix) && (finding.status === "open" || finding.status === "claimed");

  return (
    <div className="fixed inset-0 z-50 flex justify-end">
      <button
        type="button"
        aria-label="Close finding details"
        className="flex-1 bg-black/20"
        onClick={onClose}
      />
      <aside className="flex h-full w-full max-w-xl flex-col border-l border-[var(--border-hairline)] bg-[var(--bg-surface)]">
        <div className="flex items-start justify-between gap-3 border-b border-[var(--border-hairline)] px-6 py-4">
          <div className="min-w-0 space-y-1.5">
            <div className="flex flex-wrap items-center gap-1.5">
              <SeverityBadge severity={finding.severity} />
              <ActionBadge action={finding.action_type} />
              {finding.audit_kind === "security" ? (
                <ReachabilityBadge reachability={finding.reachability} />
              ) : (
                <RiskBadge risk={finding.risk_level} />
              )}
              <VerificationBadge status={finding.verification_status} />
              {finding.sensitivity === "restricted" && <RestrictedBadge />}
              {finding.asvs_id && (
                <span className="rounded border border-[var(--border-hairline)] bg-[var(--bg-subtle)] px-1.5 py-0.5 font-mono text-[10.5px] font-medium text-[var(--ink-secondary)]">
                  ASVS {finding.asvs_id}
                </span>
              )}
              <StatusBadge status={finding.status} />
            </div>
            <h2 className="text-[15px] font-semibold leading-snug text-[var(--ink-primary)]">
              {finding.title}
            </h2>
            <div className="flex flex-wrap items-center gap-2 font-mono text-[11.5px] text-[var(--ink-muted)]">
              <span>{shortRepo(finding.repository)}</span>
              {finding.path && (
                <>
                  <span>·</span>
                  <span className="truncate">
                    {finding.path}
                    {finding.start_line ? `:${finding.start_line}` : ""}
                  </span>
                </>
              )}
            </div>
          </div>
          <button
            type="button"
            onClick={onClose}
            className="rounded p-1.5 text-[var(--ink-muted)] hover:bg-[var(--bg-hover)] hover:text-[var(--ink-primary)]"
            aria-label="Close"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        <div className="flex-1 space-y-6 overflow-y-auto p-6 text-[13px]">
          {isRedacted ? (
            <div className="flex items-start gap-3 rounded-lg border border-[#fecdca] bg-[var(--p0-soft)] p-4 text-[12.5px] text-[var(--p0)]">
              <Lock className="mt-0.5 h-4 w-4 shrink-0" />
              <div>
                <div className="font-semibold">Restricted security finding (Admin access required)</div>
                <p className="mt-1 leading-relaxed text-[var(--ink-secondary)]">
                  {finding.summary}
                </p>
              </div>
            </div>
          ) : (
            <>
          {/* Section 1: Unified "How to fix this" panel */}
          <section className="space-y-3">
            <div className="flex items-center justify-between gap-2">
              <h3 className="text-[13px] font-semibold text-[var(--ink-primary)]">
                How to fix this
              </h3>
              <Link
                href="/mcp"
                className="text-[11.5px] font-medium text-[var(--accent-ink)] hover:underline"
              >
                Connect MCP agent
              </Link>
            </div>

            {finding.status === "in_pr" && finding.linked_pr_number && safeLinkedPrUrl && (
              <div className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-[#abefc6] bg-[#ecfdf3] p-3.5">
                <div className="text-[12.5px] text-[#067647]">
                  <div className="font-semibold">Fix PR #{finding.linked_pr_number} is in progress</div>
                  <div className="mt-0.5 text-[12px] text-[#067647]/90">
                    Review checks and merge on GitHub to resolve this finding.
                  </div>
                </div>
                <a
                  href={safeLinkedPrUrl}
                  target="_blank"
                  rel="noreferrer"
                  className={buttonPrimaryCls}
                >
                  Open PR #{finding.linked_pr_number}
                  <ExternalLink className="h-3.5 w-3.5" />
                </a>
              </div>
            )}

            <div className="grid gap-2.5 sm:grid-cols-2">
              {/* Path 1: Automated PR */}
              {canStartAutoPr && (
                <div className="flex flex-col justify-between gap-3 rounded-lg border border-[var(--border-strong)] bg-[var(--bg-canvas)] p-3.5">
                  <div>
                    <div className="flex items-center gap-1.5 text-[12.5px] font-semibold text-[var(--ink-primary)]">
                      <GitPullRequest className="h-3.5 w-3.5 text-[var(--accent)]" />
                      Let Bisect open a PR
                    </div>
                    <p className="mt-1 text-[11.5px] leading-relaxed text-[var(--ink-secondary)]">
                      {!autofixPermitted
                        ? "This workspace uses read-only code permissions (Contents: Read). Use the local MCP agent prompt to fix locally, or grant Contents: Write on a self-hosted GitHub App."
                        : autofixMode === "off"
                          ? "Auto-PR is currently turned off for this repository."
                          : "Patches in a sandbox, runs GitHub CI + Bisect 5/5 review, and opens a PR for you to merge."}
                    </p>
                  </div>
                  {!autofixPermitted ? (
                    <span className="text-[11.5px] font-medium text-[var(--ink-muted)]">
                      Read-only mode · Auto-PR unavailable
                    </span>
                  ) : autofixMode === "off" ? (
                    onOpenReposTab && canEditRepo ? (
                      <button
                        type="button"
                        onClick={() => {
                          onClose();
                          onOpenReposTab();
                        }}
                        className={buttonSecondaryCls}
                      >
                        Enable in Repositories
                        <ArrowRight className="h-3.5 w-3.5" />
                      </button>
                    ) : (
                      <span className="text-[11.5px] text-[var(--ink-muted)]">
                        Ask an admin to enable Auto-PR in Repositories.
                      </span>
                    )
                  ) : (
                    <button
                      type="button"
                      disabled={autofixBusy}
                      onClick={() => void onTriggerAutofix?.(finding)}
                      className={buttonPrimaryCls}
                    >
                      {autofixBusy ? (
                        <RefreshCw className="h-3.5 w-3.5 animate-spin" />
                      ) : (
                        <GitPullRequest className="h-3.5 w-3.5" />
                      )}
                      {autofixBusy ? "Queueing PR…" : "Open Auto-PR"}
                    </button>
                  )}
                </div>
              )}

              {/* Path 2: Local coding agent via MCP */}
              <div
                className={`flex flex-col justify-between gap-3 rounded-lg border border-[var(--accent)]/30 bg-[var(--accent-soft)]/45 p-3.5 ${
                  canStartAutoPr ? "" : "sm:col-span-2"
                }`}
              >
                <div>
                  <div className="flex items-center gap-1.5 text-[12.5px] font-semibold text-[var(--ink-primary)]">
                    <Terminal className="h-3.5 w-3.5 text-[var(--accent-ink)]" />
                    Fix locally with your agent
                  </div>
                  <p className="mt-1 text-[11.5px] leading-relaxed text-[var(--ink-secondary)]">
                    Paste into Antigravity, Claude Code, or Cursor to claim #{finding.id}, apply changes,
                    verify tests locally, and open a PR.
                  </p>
                </div>
                <div className="flex flex-wrap items-center gap-2">
                  <button
                    type="button"
                    onClick={() => void copyPrompt()}
                    className={canStartAutoPr && autofixMode !== "off" ? buttonSecondaryCls : buttonPrimaryCls}
                  >
                    {copied ? <Check className="h-3.5 w-3.5" /> : <Copy className="h-3.5 w-3.5" />}
                    {copied ? "Copied prompt" : "Copy agent prompt"}
                  </button>
                  <button
                    type="button"
                    aria-expanded={showPromptPreview}
                    onClick={() => setShowPromptPreview((v) => !v)}
                    className="inline-flex cursor-pointer items-center gap-0.5 text-[11.5px] font-medium text-[var(--ink-secondary)] hover:text-[var(--ink-primary)]"
                  >
                    {showPromptPreview ? "Hide" : "Preview"}
                    <ChevronDown
                      className={`h-3 w-3 transition-transform ${showPromptPreview ? "rotate-180" : ""}`}
                    />
                  </button>
                </div>
              </div>
            </div>

            {showPromptPreview && (
              <pre className="overflow-x-auto whitespace-pre-wrap rounded-md border border-[var(--border-hairline)] bg-[var(--bg-canvas)] p-3 font-mono text-[11px] leading-relaxed text-[var(--ink-secondary)]">
                {mcpPrompt}
              </pre>
            )}

            {/* Path 3: Direct manual commands (1-click copy) */}
            {(upgradeCmds.length > 0 || verifyCmds.length > 0) && (
              <div className="space-y-2.5 pt-1">
                {upgradeCmds.length > 0 && (
                  <CopySnippetBlock label="Upgrade command" content={upgradeCmds.join("\n")} />
                )}
                {verifyCmds.length > 0 && (
                  <CopySnippetBlock label="Verify locally" content={verifyCmds.join("\n")} />
                )}
              </div>
            )}
          </section>

          {/* Claim / PR / Resolution status */}
          {(finding.claimed_by ||
            finding.linked_pr_number ||
            (finding.snooze_until && finding.status === "snoozed") ||
            finding.resolution_note) && (
            <div className="space-y-1.5 rounded-md border border-[var(--border-hairline)] bg-[var(--bg-canvas)] px-3.5 py-2.5 text-[12px]">
              {finding.claimed_by && (
                <div>
                  <span className="text-[var(--ink-muted)]">Claimed by </span>
                  <span className="font-mono font-medium text-[var(--ink-primary)]">
                    @{finding.claimed_by}
                  </span>
                  {finding.claimed_at && (
                    <span
                      className="text-[var(--ink-muted)]"
                      title={formatLocalDateTimeFull(finding.claimed_at)}
                    >
                      {" "}· {formatRelativeTime(finding.claimed_at)}
                    </span>
                  )}
                </div>
              )}
              {finding.linked_pr_number && (
                <div>
                  <span className="text-[var(--ink-muted)]">Linked PR: </span>
                  {safeLinkedPrUrl ? (
                    <a
                      href={safeLinkedPrUrl}
                      target="_blank"
                      rel="noreferrer"
                      className="inline-flex items-center gap-1 font-mono font-medium text-[var(--accent-ink)] hover:underline"
                    >
                      #{finding.linked_pr_number}
                      <ExternalLink className="h-3 w-3" />
                    </a>
                  ) : (
                    <span className="font-mono">#{finding.linked_pr_number}</span>
                  )}
                </div>
              )}
              {finding.snooze_until && finding.status === "snoozed" && (
                <div className="text-[var(--ink-secondary)]">
                  Snoozed until <span className="font-mono">{finding.snooze_until.slice(0, 10)}</span>
                </div>
              )}
              {finding.resolution_note && (
                <div className="text-[var(--ink-secondary)]">{finding.resolution_note}</div>
              )}
            </div>
          )}

          {/* Section 2: What was found */}
          <section className="space-y-3 border-t border-[var(--border-hairline)] pt-5">
            <h3 className="text-[13px] font-semibold text-[var(--ink-primary)]">What was found</h3>
            <p className="whitespace-pre-wrap leading-relaxed text-[var(--ink-secondary)]">
              {finding.summary || "No additional details recorded."}
            </p>

            {/* Dependency / Advisory metadata */}
            {(finding.package_name || finding.advisory_ids.length > 0 || dependabotUrl) && (
              <div className="space-y-2.5 rounded-md border border-[var(--border-hairline)] bg-[var(--bg-canvas)] p-3.5 text-[12px]">
                {finding.package_name && (
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div>
                      <span className="text-[var(--ink-muted)]">Package: </span>
                      <span className="font-mono font-medium text-[var(--ink-primary)]">
                        {finding.package_name}
                      </span>
                      {finding.ecosystem && (
                        <span className="ml-1.5 rounded bg-[var(--bg-subtle)] px-1.5 py-0.5 text-[10.5px] text-[var(--ink-secondary)]">
                          {finding.ecosystem}
                        </span>
                      )}
                    </div>
                    <div className="font-mono text-[11.5px]">
                      <span className="text-[var(--ink-muted)]">{finding.current_version || "?"}</span>
                      {finding.target_version && (
                        <>
                          {" → "}
                          <span className="font-semibold text-[var(--positive)]">
                            {finding.target_version}
                          </span>
                        </>
                      )}
                    </div>
                  </div>
                )}
                {finding.advisory_ids.length > 0 && (
                  <div className="flex flex-wrap items-center gap-1.5">
                    {finding.advisory_ids.map((id) => (
                      <span
                        key={id}
                        className="rounded border border-[var(--border-hairline)] bg-[var(--bg-surface)] px-1.5 py-0.5 font-mono text-[11px] text-[var(--ink-secondary)]"
                      >
                        {id}
                      </span>
                    ))}
                    {dependabotUrl && (
                      <a
                        href={dependabotUrl}
                        target="_blank"
                        rel="noreferrer"
                        className="inline-flex items-center gap-1 text-[11.5px] font-medium text-[var(--accent-ink)] hover:underline"
                      >
                        GitHub Alert
                        <ExternalLink className="h-3 w-3" />
                      </a>
                    )}
                  </div>
                )}
                {finding.bundle_key && (
                  <div className="text-[11.5px] text-[var(--ink-muted)]">
                    Fix pack: <code className="font-mono text-[var(--ink-secondary)]">{finding.bundle_key}</code>
                  </div>
                )}
              </div>
            )}

            {/* AppSec Trust-Boundary Trace & Sandbox Oracle */}
            {(entryPoint || prereqPrivilege || callChain.length > 0 || sandboxVerify) && (
              <div className="space-y-2.5 rounded-md border border-[var(--border-hairline)] bg-[var(--bg-canvas)] p-3.5 text-[12px]">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <span className="font-medium text-[var(--ink-primary)]">
                    Trust-boundary trace
                  </span>
                  {prereqPrivilege && (
                    <span className="rounded border border-[var(--border-hairline)] bg-[var(--bg-surface)] px-1.5 py-0.5 font-mono text-[11px] text-[var(--ink-secondary)]">
                      Privilege: {prereqPrivilege}
                    </span>
                  )}
                </div>
                {entryPoint && (
                  <div>
                    <span className="text-[var(--ink-muted)]">Entry point: </span>
                    <code className="font-mono text-[11.5px] text-[var(--ink-primary)]">
                      {entryPoint}
                    </code>
                  </div>
                )}
                {callChain.length > 0 && (
                  <ol className="space-y-1 pl-4 text-[11.5px] text-[var(--ink-secondary)] list-decimal">
                    {callChain.map((hop, idx) => (
                      <li key={`${hop}-${idx}`} className="font-mono text-[11px] text-[var(--ink-primary)]">
                        {hop}
                      </li>
                    ))}
                  </ol>
                )}
                {sandboxVerify && (
                  <div className="rounded border border-[var(--border-hairline)] bg-[var(--bg-surface)] px-2.5 py-2 text-[11.5px]">
                    <span className="font-medium text-[var(--ink-primary)]">
                      Sandbox oracle:{" "}
                    </span>
                    <span className="font-mono text-[var(--ink-secondary)]">
                      {String(sandboxVerify.outcome || "unknown")}
                    </span>
                    {sandboxVerify.command ? (
                      <span className="ml-2 font-mono text-[11px] text-[var(--ink-muted)]">
                        ({String(sandboxVerify.command)})
                      </span>
                    ) : null}
                  </div>
                )}
              </div>
            )}

            {/* Reachability call sites */}
            {callSites.length > 0 && (
              <div>
                <div className="mb-1.5 text-[12px] font-medium text-[var(--ink-primary)]">
                  Observed call sites
                </div>
                <ul className="space-y-1">
                  {callSites.map((site) => (
                    <li
                      key={site}
                      className="rounded border border-[var(--border-hairline)] bg-[var(--bg-canvas)] px-2.5 py-1 font-mono text-[11.5px] text-[var(--ink-primary)]"
                    >
                      {site}
                    </li>
                  ))}
                </ul>
              </div>
            )}

            {/* Revert-dossier safety shield (CI/Tests) */}
            {revertSafetyNote && (
              <div className="flex items-start gap-2 rounded-md border border-[#abefc6] bg-[#ecfdf3] px-3.5 py-2.5 text-[12px] text-[#067647]">
                <ShieldCheck className="mt-0.5 h-4 w-4 shrink-0" />
                <div>
                  <div className="font-semibold">Revert-dossier safety check passed</div>
                  <div className="mt-0.5 text-[#067647]/90">{revertSafetyNote}</div>
                </div>
              </div>
            )}

            {/* Test forensics / Dead prod code */}
            {(deadProdFiles.length > 0 ||
              deadProdSymbols.length > 0 ||
              evidence.mock_calls !== undefined) && (
              <div className="space-y-2 rounded-md border border-[var(--border-hairline)] bg-[var(--bg-canvas)] p-3.5 text-[12px]">
                <div className="text-[12px] font-medium text-[var(--ink-primary)]">
                  Test &amp; code evidence
                </div>
                <div className="grid grid-cols-2 gap-2 tabular">
                  {evidence.test_cases !== undefined && (
                    <div>
                      <span className="text-[var(--ink-muted)]">Tests in file: </span>
                      <strong className="font-semibold">{String(evidence.test_cases)}</strong>
                    </div>
                  )}
                  {evidence.mock_calls !== undefined && (
                    <div>
                      <span className="text-[var(--ink-muted)]">Mocks / asserts: </span>
                      <strong className="font-semibold">
                        {String(evidence.mock_calls)} / {String(evidence.real_assertions ?? 0)}
                      </strong>
                    </div>
                  )}
                  {remediation.est_tests_removed !== undefined && (
                    <div>
                      <span className="text-[var(--ink-muted)]">Est. tests pruned: </span>
                      <strong className="font-semibold text-[var(--positive)]">
                        -{String(remediation.est_tests_removed)}
                      </strong>
                    </div>
                  )}
                  {remediation.est_time_saved_seconds !== undefined && (
                    <div>
                      <span className="text-[var(--ink-muted)]">Est. CI saved: </span>
                      <strong className="font-semibold text-[var(--positive)]">
                        {formatDurationSeconds(Number(remediation.est_time_saved_seconds))}
                      </strong>
                    </div>
                  )}
                </div>
                {deadProdFiles.length > 0 && (
                  <div>
                    <div className="text-[11px] font-medium text-[var(--ink-muted)]">
                      Prod modules referenced only by tests:
                    </div>
                    <div className="mt-1 flex flex-wrap gap-1">
                      {deadProdFiles.map((df) => (
                        <code
                          key={df}
                          className="rounded border border-[var(--border-hairline)] bg-[var(--bg-surface)] px-1.5 py-0.5 font-mono text-[11px]"
                        >
                          {df}
                        </code>
                      ))}
                    </div>
                  </div>
                )}
                {deadProdSymbols.length > 0 && (
                  <div>
                    <div className="text-[11px] font-medium text-[var(--ink-muted)]">
                      Candidate dead prod symbols:
                    </div>
                    <div className="mt-1 flex flex-wrap gap-1">
                      {deadProdSymbols.map((sym) => (
                        <code
                          key={sym}
                          className="rounded border border-[var(--border-hairline)] bg-[var(--bg-surface)] px-1.5 py-0.5 font-mono text-[11px]"
                        >
                          {sym}
                        </code>
                      ))}
                    </div>
                  </div>
                )}
                {kbDocRefs.length > 0 && (
                  <div className="text-[11px] text-[var(--ink-muted)]">
                    KB docs: <span className="font-mono">{kbDocRefs.join(", ")}</span>
                  </div>
                )}
              </div>
            )}
          </section>

          {/* Section 3: Breaking changes, suggested patch & defensive regression test */}
          {(breakingNotes || patchSketch || regressionTestCode) && (
            <section className="space-y-3 border-t border-[var(--border-hairline)] pt-5">
              <h3 className="text-[13px] font-semibold text-[var(--ink-primary)]">
                Implementation notes
              </h3>
              {breakingNotes && (
                <div className="flex items-start gap-2 rounded-md border border-[#fedf89] bg-[var(--p1-soft)] px-3.5 py-2.5 text-[12.5px] text-[var(--ink-primary)]">
                  <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-[var(--p1)]" />
                  <div>
                    <div className="text-[12px] font-semibold text-[var(--p1)]">Breaking-change note</div>
                    <p className="mt-0.5 leading-relaxed">{breakingNotes}</p>
                  </div>
                </div>
              )}
              {patchSketch && (
                <CopySnippetBlock label="Suggested patch sketch" content={patchSketch} />
              )}
              {regressionTestCode && (
                <CopySnippetBlock
                  label={
                    regressionTestPath
                      ? `Defensive regression test (${regressionTestPath})`
                      : "Defensive regression test"
                  }
                  content={regressionTestCode}
                />
              )}
            </section>
          )}

          {/* Section 4: Triage note */}
          <section className="border-t border-[var(--border-hairline)] pt-5">
            <label
              htmlFor="triage-note"
              className="mb-1.5 block text-[12.5px] font-medium text-[var(--ink-primary)]"
            >
              Triage note (optional)
            </label>
            <input
              id="triage-note"
              type="text"
              value={reason}
              onChange={(e) => setReason(e.target.value)}
              placeholder="e.g. Waiting for Django 5.2 upgrade, or Intentional regression test…"
              className={`w-full ${inputLgCls}`}
            />
          </section>
            </>
          )}
        </div>

        {!isRedacted && (
        <div className="flex flex-wrap items-center justify-between gap-2 border-t border-[var(--border-hairline)] bg-[var(--bg-canvas)] px-6 py-3.5">
          <div className="flex flex-wrap items-center gap-2">
            {isActive ? (
              <>
                <button
                  type="button"
                  disabled={busy}
                  onClick={() => void runAction("snoozed", 30)}
                  className={buttonSecondaryCls}
                >
                  <Clock className="h-3.5 w-3.5" />
                  Snooze 30d
                </button>
                <button
                  type="button"
                  disabled={busy}
                  onClick={() => void runAction("dismissed")}
                  className={buttonSecondaryCls}
                >
                  Dismiss
                </button>
                {(finding.status === "claimed" || finding.status === "in_pr") && (
                  <button
                    type="button"
                    disabled={busy}
                    onClick={() => void runAction("unclaim")}
                    className={buttonSecondaryCls}
                  >
                    {finding.status === "in_pr" ? "Reopen" : "Unclaim"}
                  </button>
                )}
              </>
            ) : (
              <button
                type="button"
                disabled={busy}
                onClick={() => void runAction("open")}
                className={buttonSecondaryCls}
              >
                Reopen finding
              </button>
            )}
          </div>
          {isActive && (
            <button
              type="button"
              disabled={busy}
              onClick={() => void runAction("resolved")}
              className={buttonPrimaryCls}
            >
              Mark resolved
            </button>
          )}
        </div>
        )}
      </aside>
    </div>
  );
}

const AUDIT_REPOS_PAGE_SIZE = 25;

const AuditRepoRow = memo(function AuditRepoRow({
  r,
  kind,
  canEdit,
  autofixPermitted,
  isSaving,
  isScanning,
  onScan,
  onDeepScan,
  onCadenceChange,
  onDeepAuditModeChange,
  onSandboxVerifyChange,
  onAutofixModeChange,
  onSelectRepoFindings,
}: {
  r: AuditRepoPosture;
  kind: AuditKind;
  canEdit: boolean;
  autofixPermitted: boolean;
  isSaving: boolean;
  isScanning: boolean;
  onScan: (repoId: number, fullName: string) => Promise<void>;
  onDeepScan?: (repoId: number, fullName: string) => Promise<void>;
  onCadenceChange: (repoId: number, cadence: AuditCadence) => Promise<void>;
  onDeepAuditModeChange?: (repoId: number, mode: DeepAuditMode) => Promise<void>;
  onSandboxVerifyChange?: (repoId: number, enabled: boolean) => Promise<void>;
  onAutofixModeChange: (repoId: number, mode: AutofixMode) => Promise<void>;
  onSelectRepoFindings?: (repoFullName: string) => void;
}) {
  const run = r.latest_run;
  const activeRun = run?.status === "queued" || run?.status === "running";
  const metrics = r.latest_metrics || {};
  const controlsDisabled = !canEdit || isSaving;

  return (
    <tr className={`${tableRowHoverCls} ${isSaving ? "bg-[var(--accent-soft)]/35" : ""}`}>
      <td className="whitespace-nowrap py-3 pl-6 pr-3 font-mono text-[12.5px] font-medium text-[var(--ink-primary)]">
        {shortRepo(r.full_name)}
      </td>
      <td className="whitespace-nowrap px-3 py-2.5">
        <Select
          size="sm"
          aria-label={`Audit schedule for ${r.full_name}`}
          value={r.cadence}
          options={AUDIT_CADENCE_OPTIONS}
          muted={r.cadence === "off"}
          disabled={controlsDisabled}
          wrapperClassName="w-[104px]"
          onChange={(e) => void onCadenceChange(r.id, e.target.value as AuditCadence)}
        />
      </td>
      {kind === "security" && onDeepAuditModeChange && (
        <td className="whitespace-nowrap px-3 py-2.5">
          <div className="flex items-center gap-2">
            <Select
              size="sm"
              aria-label={`Attack Surface scan mode for ${r.full_name}`}
              value={r.deep_audit_mode || "off"}
              options={DEEP_AUDIT_MODE_OPTIONS}
              muted={(r.deep_audit_mode || "off") === "off"}
              disabled={controlsDisabled}
              wrapperClassName="w-[122px]"
              onChange={(e) =>
                void onDeepAuditModeChange(r.id, e.target.value as DeepAuditMode)
              }
            />
            {onSandboxVerifyChange && (
              <Switch
                checked={Boolean(r.sandbox_verify)}
                disabled={controlsDisabled || (r.deep_audit_mode || "off") === "off"}
                ariaLabel={`Sandbox behavioral verification for ${r.full_name}`}
                onChange={(checked) => void onSandboxVerifyChange(r.id, checked)}
              />
            )}
          </div>
        </td>
      )}
      <td className="whitespace-nowrap px-3 py-2.5">
        <Select
          size="sm"
          aria-label={`Auto-PR mode for ${r.full_name}`}
          value={autofixPermitted ? r.autofix_mode || "manual" : "off"}
          options={AUTOFIX_MODE_OPTIONS}
          muted={!autofixPermitted || (r.autofix_mode || "manual") === "off"}
          disabled={controlsDisabled || !autofixPermitted}
          title={
            !autofixPermitted
              ? "Read-only GitHub App permissions (Contents: Read). Grant Contents: Write to enable Auto-PRs."
              : undefined
          }
          wrapperClassName="w-[100px]"
          onChange={(e) => void onAutofixModeChange(r.id, e.target.value as AutofixMode)}
        />
      </td>
      <td className="tabular whitespace-nowrap px-3 py-3 text-right font-medium text-[var(--ink-primary)]">
        {onSelectRepoFindings && r.open_total > 0 ? (
          <button
            type="button"
            onClick={() => onSelectRepoFindings(r.full_name)}
            className="cursor-pointer font-semibold text-[var(--accent-ink)] hover:underline"
            title={`View ${r.open_total} open items for ${shortRepo(r.full_name)}`}
          >
            {r.open_total}
          </button>
        ) : (
          <span>{r.open_total}</span>
        )}
        {r.claimed_count + r.in_pr_count > 0 && (
          <span className="ml-1 text-[11px] font-normal text-[var(--ink-muted)]">
            ({r.claimed_count + r.in_pr_count} active)
          </span>
        )}
      </td>
      {kind === "security" ? (
        <>
          <td className="tabular whitespace-nowrap px-3 py-3 text-right">
            <span className={r.open_p0 > 0 ? "font-semibold text-[var(--p0)]" : "text-[var(--ink-muted)]"}>
              {r.open_p0}
            </span>
            <span className="text-[var(--ink-muted)]"> / </span>
            <span className={r.open_p1 > 0 ? "font-semibold text-[var(--p1)]" : "text-[var(--ink-muted)]"}>
              {r.open_p1}
            </span>
          </td>
          <td className="tabular whitespace-nowrap px-3 py-3 text-right text-[var(--ink-secondary)]">
            {r.outdated_count}
          </td>
        </>
      ) : (
        <>
          <td className="tabular whitespace-nowrap px-3 py-3 text-right text-[var(--ink-secondary)]">
            {metrics.test_cases !== undefined ? (
              <>
                <span>{String(metrics.test_cases)}</span>
                <span className="ml-1.5 text-[11px] text-[var(--ink-muted)]">
                  ({String(metrics.test_to_code_ratio ?? 0)}x)
                </span>
              </>
            ) : (
              "—"
            )}
          </td>
          <td className="tabular whitespace-nowrap px-3 py-3 text-right text-[var(--ink-secondary)]">
            {r.est_prunable_tests > 0 || r.est_time_saved_seconds > 0 ? (
              <>
                <span className="font-medium text-[var(--positive)]">-{r.est_prunable_tests}</span>
                <span className="ml-1.5 text-[11px] text-[var(--ink-muted)]">
                  · {formatDurationSeconds(r.est_time_saved_seconds)}
                </span>
              </>
            ) : (
              "—"
            )}
          </td>
        </>
      )}
      <td className="max-w-[260px] px-3 py-3 text-[12px]">
        {run ? (
          <div>
            <div className="flex items-center gap-2 whitespace-nowrap">
              <StatusBadge status={run.status} />
              <span
                className="tabular text-[var(--ink-muted)]"
                title={formatLocalDateTimeFull(run.completed_at || run.created_at)}
              >
                {formatLocalDateTime(run.completed_at || run.created_at)}
              </span>
              {run.commit_sha && (
                <a
                  href={githubCommitUrl(r.full_name, run.commit_sha)}
                  target="_blank"
                  rel="noreferrer"
                  className="font-mono text-[11px] text-[var(--ink-muted)] hover:text-[var(--accent-ink)] hover:underline"
                >
                  {run.commit_sha.slice(0, 7)}
                </a>
              )}
            </div>
            {activeRun && (
              <div
                className="mt-1 truncate text-[11px] text-[var(--accent-ink)]"
                title={extractAuditRunProgress(run, kind).detail}
              >
                {extractAuditRunProgress(run, kind).detail}
              </div>
            )}
            {run.status === "failed" && run.error_message && (
              <div
                className="mt-1 truncate text-[11px] text-[var(--p0)]"
                title={run.error_message}
              >
                {run.error_message}
              </div>
            )}
          </div>
        ) : (
          <span className="text-[var(--ink-muted)]">Never scanned</span>
        )}
      </td>
      <td className="whitespace-nowrap py-2.5 pl-3 pr-6 text-right">
        {canEdit ? (
          <div className="inline-flex items-center justify-end gap-1.5">
            <button
              type="button"
              disabled={activeRun || isScanning}
              onClick={() => void onScan(r.id, r.full_name)}
              className={buttonSecondarySmCls}
            >
              {activeRun || isScanning ? (
                <RefreshCw className="h-3 w-3 animate-spin" />
              ) : (
                <Play className="h-3 w-3" />
              )}
              {activeRun ? (run.status === "running" ? "Running…" : "Queued…") : "Scan now"}
            </button>
            {kind === "security" && onDeepScan && (
              <button
                type="button"
                disabled={activeRun || isScanning}
                onClick={() => void onDeepScan(r.id, r.full_name)}
                title="Run white-box OWASP ASVS 5.0 self-pentest audit across all playbooks"
                className={buttonPrimarySmCls}
              >
                <Radar className="h-3 w-3" />
                Deep audit
              </button>
            )}
          </div>
        ) : (
          <span className="text-[11.5px] text-[var(--ink-muted)]">Admins only</span>
        )}
      </td>
    </tr>
  );
});

export function AuditReposTab({
  kind,
  repos,
  canEdit,
  loading = false,
  scanningRepoId,
  savingRepoIds,
  onScan,
  onDeepScan,
  onCadenceChange,
  onDeepAuditModeChange,
  onSandboxVerifyChange,
  onAutofixModeChange,
  onSelectRepoFindings,
}: {
  kind: AuditKind;
  repos: AuditRepoPosture[];
  canEdit: boolean;
  loading?: boolean;
  scanningRepoId: number | null;
  savingRepoIds?: ReadonlySet<number>;
  onScan: (repoId: number, fullName: string) => Promise<void>;
  onDeepScan?: (repoId: number, fullName: string) => Promise<void>;
  onCadenceChange: (repoId: number, cadence: AuditCadence) => Promise<void>;
  onDeepAuditModeChange?: (repoId: number, mode: DeepAuditMode) => Promise<void>;
  onSandboxVerifyChange?: (repoId: number, enabled: boolean) => Promise<void>;
  onAutofixModeChange: (repoId: number, mode: AutofixMode) => Promise<void>;
  onSelectRepoFindings?: (repoFullName: string) => void;
}) {
  const [query, setQuery] = useState("");
  const deferredQuery = useDeferredValue(query);
  const [page, setPage] = useState(1);
  const [pageSize, setPageSize] = useState(AUDIT_REPOS_PAGE_SIZE);
  const { activeCapabilities } = useAuth();
  const autofixPermitted =
    !activeCapabilities?.permissions_known || Boolean(activeCapabilities.autofix_prs);

  const filtered = useMemo(() => {
    const q = deferredQuery.trim().toLowerCase();
    if (!q) return repos;
    return repos.filter((r) => r.full_name.toLowerCase().includes(q));
  }, [repos, deferredQuery]);

  useEffect(() => {
    setPage(1);
  }, [deferredQuery, pageSize]);

  const totalPages = Math.max(1, Math.ceil(filtered.length / pageSize));
  const clampedPage = Math.min(page, totalPages);
  const pageStart = (clampedPage - 1) * pageSize;
  const visibleRepos = useMemo(
    () => filtered.slice(pageStart, pageStart + pageSize),
    [filtered, pageStart, pageSize]
  );

  return (
    <div className="bg-[var(--bg-surface)]">
      <TableSectionHeader
        title={
          kind === "security"
            ? "Security scan & Auto-PR settings"
            : "CI/Test scan & Auto-PR settings"
        }
        count={query.trim() ? `${filtered.length} of ${repos.length}` : repos.length}
        description={
          <>
            <strong className="font-medium text-[var(--ink-secondary)]">Schedule</strong> sets
            automatic scans ·{" "}
            <strong className="font-medium text-[var(--ink-secondary)]">Auto-PR</strong> controls
            whether <span className="font-medium">Manual</span> (click to open) or{" "}
            <span className="font-medium">Auto</span> (opens verified Draft PRs after scans) is
            enabled.
          </>
        }
        actions={
          <>
            {repos.length > 10 && (
              <SearchInput
                size="md"
                value={query}
                onChange={(e) => setQuery(e.target.value)}
                placeholder={`Search ${repos.length} repos…`}
                wrapperClassName="w-56"
              />
            )}
            {!canEdit && <ReadOnlyPill label="View only · Admins can edit schedules" />}
          </>
        }
      />

      {loading && repos.length === 0 ? (
        <DashboardSkeleton variant="table" label="Loading repositories" />
      ) : (
        <div className="overflow-x-auto">
          <table className="w-full border-collapse text-left text-[13px]">
            <thead>
              <tr className={tableHeaderRowCls}>
                <th className="py-2.5 pl-6 pr-3">Repository</th>
                <th className="px-3 py-2.5">Scan schedule</th>
                {kind === "security" && onDeepAuditModeChange && (
                  <th className="px-3 py-2.5">Attack Surface / Sandbox</th>
                )}
                <th className="px-3 py-2.5">Auto-PR mode</th>
                <th className="px-3 py-2.5 text-right">Open</th>
                {kind === "security" ? (
                  <>
                    <th className="px-3 py-2.5 text-right">P0 / P1</th>
                    <th className="px-3 py-2.5 text-right">Major outdated</th>
                  </>
                ) : (
                  <>
                    <th className="px-3 py-2.5 text-right">Tests / Ratio</th>
                    <th className="px-3 py-2.5 text-right">Prunable / Saved</th>
                  </>
                )}
                <th className="px-3 py-2.5">Last scan</th>
                <th className="py-2.5 pl-3 pr-6 text-right">Action</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[var(--border-hairline)]">
              {visibleRepos.map((r) => (
                <AuditRepoRow
                  key={r.id}
                  r={r}
                  kind={kind}
                  canEdit={canEdit}
                  autofixPermitted={autofixPermitted}
                  isSaving={Boolean(savingRepoIds?.has(r.id))}
                  isScanning={scanningRepoId === r.id}
                  onScan={onScan}
                  onDeepScan={onDeepScan}
                  onCadenceChange={onCadenceChange}
                  onDeepAuditModeChange={onDeepAuditModeChange}
                  onSandboxVerifyChange={onSandboxVerifyChange}
                  onAutofixModeChange={onAutofixModeChange}
                  onSelectRepoFindings={onSelectRepoFindings}
                />
              ))}
              {filtered.length === 0 && (
                <tr>
                  <td colSpan={kind === "security" && onDeepAuditModeChange ? 9 : 8} className="p-0">
                    <EmptyState
                      title={
                        repos.length === 0
                          ? "No repositories synced yet"
                          : "No repositories match your search"
                      }
                      description={
                        repos.length === 0
                          ? "Sync your GitHub organization in Settings to configure audit schedules."
                          : "Try clearing or shortening your repository filter."
                      }
                    />
                  </td>
                </tr>
              )}
            </tbody>
          </table>
          {filtered.length > 0 && (
            <Pagination
              page={clampedPage}
              pageSize={pageSize}
              total={filtered.length}
              pageSizeOptions={[10, 25, 50, 100]}
              onPageChange={setPage}
              onPageSizeChange={(nextSize) => {
                setPageSize(nextSize);
                setPage(1);
              }}
            />
          )}
        </div>
      )}
    </div>
  );
}

type AutofixStatusFilter = "all" | "ready" | "active" | "attention" | "done";

export function AutofixJobsTab({
  jobs,
  busyJobId,
  onRetry,
  onCancel,
  onRefresh,
  onGoToFindings,
  loading = false,
}: {
  jobs: AuditAutofixJobItem[];
  busyJobId: number | null;
  onRetry: (jobId: number) => Promise<void>;
  onCancel: (jobId: number) => Promise<void>;
  onRefresh: () => Promise<void>;
  onGoToFindings?: () => void;
  loading?: boolean;
}) {
  const [statusFilter, setStatusFilter] = useState<AutofixStatusFilter>("all");
  const [page, setPage] = useState(1);
  const [pageSize, setPageSize] = useState(15);

  const counts = useMemo(() => {
    let ready = 0;
    let active = 0;
    let attention = 0;
    let done = 0;
    for (const j of jobs) {
      if (j.status === "ready_for_review") ready++;
      else if (j.status === "queued" || j.status === "running" || j.status === "awaiting_gates") active++;
      else if (j.status === "needs_human" || j.status === "failed") attention++;
      else done++;
    }
    return { ready, active, attention, done };
  }, [jobs]);

  const filteredJobs = useMemo(() => {
    return jobs.filter((j) => {
      if (statusFilter === "ready") return j.status === "ready_for_review";
      if (statusFilter === "active")
        return j.status === "queued" || j.status === "running" || j.status === "awaiting_gates";
      if (statusFilter === "attention") return j.status === "needs_human" || j.status === "failed";
      if (statusFilter === "done")
        return j.status === "merged" || j.status === "closed" || j.status === "handed_off";
      return true;
    });
  }, [jobs, statusFilter]);

  useEffect(() => {
    setPage(1);
  }, [statusFilter, pageSize]);

  const totalPages = Math.max(1, Math.ceil(filteredJobs.length / pageSize));
  const safePage = Math.min(page, totalPages);
  const pagedJobs = useMemo(
    () => filteredJobs.slice((safePage - 1) * pageSize, safePage * pageSize),
    [filteredJobs, safePage, pageSize]
  );

  return (
    <div className="bg-[var(--bg-surface)]">
      <TableSectionHeader
        title="Automated Fix PRs"
        count={filteredJobs.length}
        description={
          <span className="inline-flex flex-wrap items-center gap-1.5">
            <span className="font-medium text-[var(--ink-secondary)]">1. Draft PR opened</span>
            <ArrowRight className="h-3 w-3" />
            <span className="font-medium text-[var(--ink-secondary)]">
              2. CI + Bisect 5/5 verified
            </span>
            <ArrowRight className="h-3 w-3" />
            <span className="font-medium text-[var(--positive)]">3. Ready for human merge</span>
            <span>(never auto-merged)</span>
          </span>
        }
        actions={
          <>
            <SegmentedControl
              ariaLabel="Filter Auto-PR jobs by status"
              value={statusFilter}
              options={[
                { value: "all", label: "All", count: jobs.length },
                { value: "ready", label: "Ready to merge", count: counts.ready },
                { value: "active", label: "In progress", count: counts.active },
                { value: "attention", label: "Needs attention", count: counts.attention },
                { value: "done", label: "Closed / merged", count: counts.done },
              ]}
              onChange={setStatusFilter}
            />
            <button
              type="button"
              disabled={loading}
              onClick={() => void onRefresh()}
              className={buttonSecondaryCls}
            >
              <RefreshCw className={`h-3.5 w-3.5 ${loading ? "animate-spin" : ""}`} />
              Refresh
            </button>
          </>
        }
      />

      {loading && jobs.length === 0 ? (
        <DashboardSkeleton variant="table" label="Loading Auto-PR jobs" />
      ) : (
        <div className="overflow-x-auto">
          <table className="w-full border-collapse text-left text-[13px]">
            <thead>
              <tr className={tableHeaderRowCls}>
                <th className="py-2.5 pl-6 pr-3">Status</th>
                <th className="px-3 py-2.5">Pull request &amp; fix</th>
                <th className="px-3 py-2.5 text-right">Round / Cost</th>
                <th className="px-3 py-2.5">GitHub CI</th>
                <th className="px-3 py-2.5">Bisect gate</th>
                <th className="px-3 py-2.5 text-right">Updated</th>
                <th className="py-2.5 pl-3 pr-6 text-right">Next step</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[var(--border-hairline)]">
              {pagedJobs.map((job) => {
                const isRedacted = Boolean(job.redacted);
                const safePrUrl = isRedacted ? null : safeGithubUrl(job.pr_url);
                const canRetry =
                  !isRedacted &&
                  (job.status === "needs_human" || job.status === "failed") &&
                  job.iteration < 6;
                const canCancel =
                  !isRedacted &&
                  (job.status === "queued" ||
                    job.status === "awaiting_gates" ||
                    job.status === "needs_human");
                const ciPassedCount = job.ci_checks.filter(
                  (c) =>
                    c.status === "completed" &&
                    (c.conclusion === "success" ||
                      c.conclusion === "neutral" ||
                      c.conclusion === "skipped")
                ).length;
                const failedCiChecks = job.ci_checks
                  .filter(
                    (c) =>
                      c.status === "completed" &&
                      c.conclusion &&
                      c.conclusion !== "success" &&
                      c.conclusion !== "neutral" &&
                      c.conclusion !== "skipped"
                  )
                  .map((c) => c.name)
                  .filter(Boolean);
                const isBusy = busyJobId === job.id;

                return (
                  <tr key={job.id} className={tableRowHoverCls}>
                    <td className="whitespace-nowrap py-3 pl-6 pr-3">
                      <div className="flex flex-wrap items-center gap-1.5">
                        <StatusBadge status={job.status} />
                        {job.pr_number !== null && job.is_draft && (
                          <span className="rounded border border-[var(--border-hairline)] bg-[var(--bg-subtle)] px-1.5 py-0.5 text-[10.5px] font-medium text-[var(--ink-secondary)]">
                            Draft
                          </span>
                        )}
                      </div>
                      <div className="mt-0.5 text-[11px] text-[var(--ink-muted)]">
                        {job.trigger_type === "scheduled" ? "Scheduled auto" : `by @${job.requested_by}`}
                      </div>
                    </td>

                    <td className="max-w-[420px] px-3 py-3">
                      <div className="flex flex-wrap items-center gap-1.5">
                        <span className="font-mono text-[12px] text-[var(--ink-secondary)]">
                          {shortRepo(job.repository)}
                        </span>
                        {job.pr_number !== null && safePrUrl ? (
                          <a
                            href={safePrUrl}
                            target="_blank"
                            rel="noreferrer"
                            className="inline-flex items-center gap-0.5 font-mono text-[12px] font-semibold text-[var(--accent-ink)] hover:underline"
                          >
                            #{job.pr_number}
                            <ExternalLink className="h-3 w-3" />
                          </a>
                        ) : job.branch_name ? (
                          <span className="font-mono text-[11px] text-[var(--ink-muted)]">
                            {job.branch_name}
                          </span>
                        ) : null}
                        {job.finding_ids.length > 0 && (
                          <span className="rounded bg-[var(--bg-subtle)] px-1.5 py-0.5 text-[10.5px] text-[var(--ink-secondary)]">
                            {job.finding_ids.length}{" "}
                            {job.finding_ids.length === 1 ? "finding" : "findings"}
                          </span>
                        )}
                      </div>
                      <div
                        className="mt-0.5 truncate font-medium text-[var(--ink-primary)]"
                        title={job.title}
                      >
                        {job.title}
                      </div>
                      {job.error_message && (
                        <div
                          className="mt-1 truncate text-[11.5px] text-[var(--p0)]"
                          title={job.error_message}
                        >
                          {job.error_message}
                        </div>
                      )}
                      {failedCiChecks.length > 0 && (
                        <div className="mt-1 truncate text-[11px] text-[var(--p0)]">
                          Failed CI: {failedCiChecks.slice(0, 3).join(", ")}
                          {failedCiChecks.length > 3 ? ` +${failedCiChecks.length - 3}` : ""}
                        </div>
                      )}
                    </td>

                    <td className="tabular whitespace-nowrap px-3 py-3 text-right text-[12px]">
                      <div className="font-medium text-[var(--ink-primary)]">
                        {job.iteration}/{job.max_iterations}
                      </div>
                      <div className="text-[11px] text-[var(--ink-muted)]">
                        {job.cost_usd > 0 ? formatUsdCompact(job.cost_usd) : "—"}
                      </div>
                    </td>

                    <td className="whitespace-nowrap px-3 py-3">
                      <div className="flex items-center gap-1.5">
                        <StatusBadge status={job.ci_status} />
                        {job.ci_checks.length > 0 && (
                          <span className="tabular text-[11px] text-[var(--ink-muted)]">
                            {ciPassedCount}/{job.ci_checks.length}
                          </span>
                        )}
                      </div>
                    </td>

                    <td className="whitespace-nowrap px-3 py-3">
                      <div className="flex items-center gap-1.5">
                        {job.bisect_score !== null ? (
                          <ConfidencePill score={job.bisect_score} />
                        ) : (
                          <StatusBadge status={job.bisect_status} />
                        )}
                        {job.bisect_review_run_id !== null && (
                          <Link
                            href={`/pulls?run=${job.bisect_review_run_id}`}
                            className="text-[11px] font-medium text-[var(--accent-ink)] hover:underline"
                          >
                            Run #{job.bisect_review_run_id}
                          </Link>
                        )}
                      </div>
                    </td>

                    <td
                      className="tabular whitespace-nowrap px-3 py-3 text-right text-[12px] text-[var(--ink-muted)]"
                      title={formatLocalDateTimeFull(job.updated_at || job.created_at)}
                    >
                      {formatLocalDateTime(job.updated_at || job.created_at)}
                    </td>

                    <td className="whitespace-nowrap py-2.5 pl-3 pr-6 text-right">
                      <div className="inline-flex items-center gap-1.5">
                        {job.status === "ready_for_review" && safePrUrl && (
                          <a
                            href={safePrUrl}
                            target="_blank"
                            rel="noreferrer"
                            className={buttonPrimarySmCls}
                          >
                            Review &amp; merge
                            <ExternalLink className="h-3 w-3" />
                          </a>
                        )}
                        {canRetry && (
                          <button
                            type="button"
                            disabled={isBusy}
                            onClick={() => void onRetry(job.id)}
                            className={buttonSecondarySmCls}
                          >
                            <RotateCcw className={`h-3 w-3 ${isBusy ? "animate-spin" : ""}`} />
                            Retry
                          </button>
                        )}
                        {job.status !== "ready_for_review" && safePrUrl && (
                          <a
                            href={safePrUrl}
                            target="_blank"
                            rel="noreferrer"
                            className={buttonSecondarySmCls}
                          >
                            {job.is_draft ? "Draft PR" : "View PR"}
                            <ExternalLink className="h-3 w-3" />
                          </a>
                        )}
                        {canCancel && (
                          <button
                            type="button"
                            disabled={isBusy}
                            onClick={() => void onCancel(job.id)}
                            className={buttonSecondarySmCls}
                          >
                            Cancel
                          </button>
                        )}
                      </div>
                    </td>
                  </tr>
                );
              })}
              {filteredJobs.length === 0 && (
                <tr>
                  <td colSpan={7} className="p-0">
                    <EmptyState
                      title={
                        jobs.length === 0
                          ? "No Auto-PRs opened yet"
                          : "No Auto-PRs in this status"
                      }
                      description={
                        jobs.length === 0 ? (
                          <>
                            Click{" "}
                            <strong className="font-medium text-[var(--ink-secondary)]">
                              Auto-PR
                            </strong>{" "}
                            on any open finding or Fix Pack to let Bisect open and verify a Draft PR
                            for you.
                          </>
                        ) : (
                          "Try switching the status filter above to view other Auto-PRs."
                        )
                      }
                      action={
                        jobs.length === 0 && onGoToFindings ? (
                          <button
                            type="button"
                            onClick={onGoToFindings}
                            className={buttonSecondaryCls}
                          >
                            Browse open issues
                          </button>
                        ) : undefined
                      }
                    />
                  </td>
                </tr>
              )}
            </tbody>
          </table>
          {filteredJobs.length > pageSize && (
            <Pagination
              page={safePage}
              pageSize={pageSize}
              total={filteredJobs.length}
              pageSizeOptions={[15, 25, 50]}
              itemLabel="Auto-PRs"
              onPageChange={setPage}
              onPageSizeChange={(next) => {
                setPageSize(next);
                setPage(1);
              }}
            />
          )}
        </div>
      )}
    </div>
  );
}

const PLAYBOOK_LABELS: Record<string, string> = {
  authz_idor: "AuthZ & Tenant Isolation",
  auth_sso: "AuthN, SSO & Sessions",
  ssrf_proxy: "SSRF & Reverse Proxies",
  query_sandbox: "Query Engines & Sandboxes",
  data_exposure: "Secret & Credential Exposure",
  iac_misconfig: "IaC, Cloud & Auth Config",
};

export function AttackSurfaceTab({
  data,
  loading = false,
  canEdit,
  scanningRepoId,
  activeRunsByRepoId,
  onDeepScan,
  onRefresh,
  onSelectRepoFindings,
  onViewAllSurfaceFindings,
}: {
  data: AttackSurfaceOverviewResponse | null;
  loading?: boolean;
  canEdit: boolean;
  scanningRepoId: number | null;
  activeRunsByRepoId?: ReadonlyMap<number, AuditRunItem>;
  onDeepScan: (repoId: number, fullName: string) => Promise<void>;
  onRefresh: () => Promise<void>;
  onSelectRepoFindings?: (repoFullName: string) => void;
  onViewAllSurfaceFindings?: () => void;
}) {
  const [query, setQuery] = useState("");
  const [expandedRepoId, setExpandedRepoId] = useState<number | null>(null);
  const deferredQuery = useDeferredValue(query);

  const repos = data?.repositories || [];
  const filtered = useMemo(() => {
    const q = deferredQuery.trim().toLowerCase();
    if (!q) return repos;
    return repos.filter((r) => r.repository.toLowerCase().includes(q));
  }, [repos, deferredQuery]);

  const totals = data?.totals;
  const totalSurfaceFindings = Number(totals?.appsec_open || 0);

  return (
    <div className="bg-[var(--bg-surface)]">
      <TableSectionHeader
        title="Attack Surface"
        count={query.trim() ? `${filtered.length} of ${repos.length}` : repos.length}
        description="Deterministic route, auth, tenant-sink, SSRF, secret, and IaC cartography powering white-box attack-surface audits. Click any repo's findings badge to inspect its Attack Surface findings."
        actions={
          <>
            {onViewAllSurfaceFindings && totalSurfaceFindings > 0 && (
              <button
                type="button"
                onClick={onViewAllSurfaceFindings}
                className={buttonSecondaryCls}
              >
                View {totalSurfaceFindings} {totalSurfaceFindings === 1 ? "finding" : "findings"}
                <ArrowRight className="h-3.5 w-3.5" />
              </button>
            )}
            {repos.length > 6 && (
              <SearchInput
                size="md"
                value={query}
                onChange={(e) => setQuery(e.target.value)}
                placeholder="Filter repositories…"
                wrapperClassName="w-52"
              />
            )}
            <button
              type="button"
              disabled={loading}
              onClick={() => void onRefresh()}
              className={buttonSecondaryCls}
            >
              <RefreshCw className={`h-3.5 w-3.5 ${loading ? "animate-spin" : ""}`} />
              Refresh
            </button>
          </>
        }
      />

      {totals && (
        <div className="grid grid-cols-2 divide-x divide-y divide-[var(--border-hairline)] border-b border-[var(--border-hairline)] bg-[var(--bg-subtle)]/40 sm:grid-cols-6 sm:divide-y-0">
          {onViewAllSurfaceFindings ? (
            <button
              type="button"
              onClick={onViewAllSurfaceFindings}
              className={`group ${kpiStripCellCls} cursor-pointer text-left transition-colors hover:bg-[var(--bg-hover)]`}
              title="Open Findings tab filtered to Attack surface findings"
            >
              <div className="flex items-center justify-between gap-2 text-[11px] font-medium text-[var(--ink-muted)]">
                <span>Attack surface findings</span>
                <span className="text-[10.5px] text-[var(--accent-ink)] opacity-80 group-hover:opacity-100">
                  View →
                </span>
              </div>
              <div
                className={`tabular mt-0.5 text-[20px] font-semibold tracking-[-0.02em] ${
                  totalSurfaceFindings > 0 ? "text-[var(--p0)]" : "text-[var(--ink-primary)]"
                }`}
              >
                {totalSurfaceFindings.toLocaleString()}
              </div>
            </button>
          ) : (
            <div className={kpiStripCellCls}>
              <div className="text-[11px] font-medium text-[var(--ink-muted)]">Attack surface findings</div>
              <div
                className={`tabular mt-0.5 text-[20px] font-semibold tracking-[-0.02em] ${
                  totalSurfaceFindings > 0 ? "text-[var(--p0)]" : "text-[var(--ink-primary)]"
                }`}
              >
                {totalSurfaceFindings.toLocaleString()}
              </div>
            </div>
          )}
          {[
            { label: "Routes mapped", value: totals.routes },
            {
              label: "Unauth / public routes",
              value: totals.unauthenticated_routes,
              warn: totals.unauthenticated_routes > 0,
            },
            { label: "Tenant & query sinks", value: totals.tenant_sinks },
            { label: "SSRF / proxy sinks", value: totals.ssrf_sinks },
            {
              label: "Auth, IaC & exposure",
              value: totals.auth_flows + totals.iac_risks + totals.data_exposure_sinks,
            },
          ].map((stat) => (
            <div key={stat.label} className={kpiStripCellCls}>
              <div className="text-[11px] font-medium text-[var(--ink-muted)]">{stat.label}</div>
              <div
                className={`tabular mt-0.5 text-[20px] font-semibold tracking-[-0.02em] ${
                  stat.warn ? "text-[var(--p1)]" : "text-[var(--ink-primary)]"
                }`}
              >
                {stat.value.toLocaleString()}
              </div>
            </div>
          ))}
        </div>
      )}

      {loading && !data ? (
        <DashboardSkeleton variant="table" label="Loading attack surface inventory" />
      ) : (
        <div className="overflow-x-auto">
          <table className="w-full border-collapse text-left text-[13px]">
            <thead>
              <tr className={tableHeaderRowCls}>
                <th className="py-2.5 pl-6 pr-3">Repository</th>
                <th className="px-3 py-2.5">Findings</th>
                <th className="px-3 py-2.5">Scanners</th>
                <th className="px-3 py-2.5 text-right">Routes</th>
                <th className="px-3 py-2.5 text-right">Unauth</th>
                <th className="px-3 py-2.5 text-right">SSRF / Proxy</th>
                <th className="px-3 py-2.5 text-right">Tenant / Query</th>
                <th className="px-3 py-2.5 text-right">Auth / IaC</th>
                <th className="px-3 py-2.5">Deep Scan</th>
                <th className="py-2.5 pl-3 pr-6 text-right">Action</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[var(--border-hairline)]">
              {filtered.map((repo) => {
                const counts = repo.counts || {};
                const unauth = Number(counts.unauthenticated_routes || 0);
                const ssrf = Number(counts.ssrf_sinks || 0);
                const tenant = Number(counts.tenant_sinks || 0);
                const authIac =
                  Number(counts.auth_flows || 0) +
                  Number(counts.iac_risks || 0) +
                  Number(counts.data_exposure_sinks || 0);
                const isExpanded = expandedRepoId === repo.repo_id;
                const isScanning = scanningRepoId === repo.repo_id;
                const activeRun = activeRunsByRepoId?.get(repo.repo_id) || null;
                const canExpand =
                  Boolean(data?.admin_view) &&
                  (Object.keys(repo.samples_by_playbook || {}).length > 0 ||
                    Boolean(repo.repo_security_spec));

                return (
                  <FragmentRow
                    key={repo.repo_id}
                    repo={repo}
                    counts={counts}
                    unauth={unauth}
                    ssrf={ssrf}
                    tenant={tenant}
                    authIac={authIac}
                    isExpanded={isExpanded}
                    isScanning={isScanning}
                    activeRun={activeRun}
                    canEdit={canEdit}
                    canExpand={canExpand}
                    onToggleExpand={() =>
                      setExpandedRepoId((prev) => (prev === repo.repo_id ? null : repo.repo_id))
                    }
                    onDeepScan={onDeepScan}
                    onSelectRepoFindings={onSelectRepoFindings}
                  />
                );
              })}
              {filtered.length === 0 && (
                <tr>
                  <td colSpan={10} className="p-0">
                    <EmptyState
                      title={
                        repos.length === 0
                          ? "No repositories mapped yet"
                          : "No matching repositories"
                      }
                      description="Run a security scan on any repository to map its Attack Surface and run deep attack-surface playbooks."
                    />
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}

function FragmentRow({
  repo,
  counts,
  unauth,
  ssrf,
  tenant,
  authIac,
  isExpanded,
  isScanning,
  activeRun,
  canEdit,
  canExpand,
  onToggleExpand,
  onDeepScan,
  onSelectRepoFindings,
}: {
  repo: AttackSurfaceOverviewResponse["repositories"][number];
  counts: Record<string, number>;
  unauth: number;
  ssrf: number;
  tenant: number;
  authIac: number;
  isExpanded: boolean;
  isScanning: boolean;
  activeRun: AuditRunItem | null;
  canEdit: boolean;
  canExpand: boolean;
  onToggleExpand: () => void;
  onDeepScan: (repoId: number, fullName: string) => Promise<void>;
  onSelectRepoFindings?: (repoFullName: string) => void;
}) {
  const activeProg = activeRun ? extractAuditRunProgress(activeRun, "security") : null;
  const deepRunPlaybooks = Array.isArray(repo.deep_audit?.playbooks_run)
    ? (repo.deep_audit?.playbooks_run as string[])
    : [];
  const deepSkippedPlaybooks = Array.isArray(repo.deep_audit?.playbooks_skipped_unchanged)
    ? (repo.deep_audit?.playbooks_skipped_unchanged as string[])
    : [];
  const deepFindingsCount =
    typeof repo.deep_audit?.findings_discovered === "number"
      ? repo.deep_audit.findings_discovered
      : null;
  const openSurfaceFindings = Number(repo.appsec_open || 0);
  const openP0 = Number(repo.appsec_p0 || 0);
  const openP1 = Number(repo.appsec_p1 || 0);

  return (
    <>
      <tr className={tableRowHoverCls}>
        <td className="py-3 pl-6 pr-3">
          <div className="flex items-center gap-2">
            {canExpand && (
              <button
                type="button"
                onClick={onToggleExpand}
                aria-label={isExpanded ? "Collapse surface samples" : "Expand surface samples"}
                className="cursor-pointer rounded p-0.5 text-[var(--ink-muted)] hover:bg-[var(--bg-subtle)] hover:text-[var(--ink-primary)]"
              >
                <ChevronDown
                  className={`h-3.5 w-3.5 transition-transform ${isExpanded ? "" : "-rotate-90"}`}
                />
              </button>
            )}
            <div>
              {onSelectRepoFindings ? (
                <button
                  type="button"
                  onClick={() => onSelectRepoFindings(repo.repository)}
                  className="cursor-pointer text-left font-mono text-[12.5px] font-medium text-[var(--ink-primary)] hover:text-[var(--accent-ink)] hover:underline"
                  title="View Attack Surface findings for this repository"
                >
                  {shortRepo(repo.repository)}
                </button>
              ) : (
                <span className="font-mono text-[12.5px] font-medium text-[var(--ink-primary)]">
                  {shortRepo(repo.repository)}
                </span>
              )}
              <div className="mt-0.5 flex flex-wrap items-center gap-1.5 text-[11px] text-[var(--ink-muted)]">
                <span>{repo.files_scanned.toLocaleString()} files</span>
                {repo.commit_sha && (
                  <a
                    href={githubCommitUrl(repo.repository, repo.commit_sha)}
                    target="_blank"
                    rel="noreferrer"
                    className="font-mono hover:text-[var(--accent-ink)] hover:underline"
                  >
                    {repo.commit_sha.slice(0, 7)}
                  </a>
                )}
                {repo.scanned_at && (
                  <span title={formatLocalDateTimeFull(repo.scanned_at)}>
                    · {formatRelativeTime(repo.scanned_at)}
                  </span>
                )}
              </div>
            </div>
          </div>
        </td>
        <td className="whitespace-nowrap px-3 py-3">
          {openSurfaceFindings > 0 ? (
            onSelectRepoFindings ? (
              <button
                type="button"
                onClick={() => onSelectRepoFindings(repo.repository)}
                className={`tabular inline-flex cursor-pointer items-center gap-1.5 rounded-md border px-2 py-1 text-[11.5px] font-medium transition-colors ${
                  openP0 > 0
                    ? "border-[#fecdca] bg-[var(--p0-soft)] text-[var(--p0)] hover:border-[var(--p0)]"
                    : openP1 > 0
                      ? "border-[#fedf89] bg-[var(--p1-soft)] text-[var(--p1)] hover:border-[var(--p1)]"
                      : "border-[var(--border-strong)] bg-[var(--bg-subtle)] text-[var(--ink-primary)] hover:border-[var(--accent)]"
                }`}
                title={`View ${openSurfaceFindings} Attack Surface finding(s) for ${shortRepo(repo.repository)}`}
              >
                <span>
                  {openSurfaceFindings} open
                  {openP0 > 0 ? ` · ${openP0} P0` : openP1 > 0 ? ` · ${openP1} P1` : ""}
                </span>
                <ArrowRight className="h-3 w-3" />
              </button>
            ) : (
              <span className="tabular font-medium text-[var(--p1)]">
                {openSurfaceFindings} open
              </span>
            )
          ) : (
            <span className="tabular text-[12px] text-[var(--ink-muted)]">0</span>
          )}
        </td>
        <td className="whitespace-nowrap px-3 py-3 text-[11px]">
          <div className="flex flex-wrap items-center gap-1">
            {repo.sast_engine && (
              <span className="rounded border border-[var(--border-hairline)] bg-[var(--bg-subtle)] px-1.5 py-0.5 font-mono text-[10.5px] text-[var(--ink-secondary)]">
                {repo.sast_engine}
              </span>
            )}
            {repo.gitleaks_status === "ok" && (
              <span className="rounded border border-[#abefc6] bg-[#ecfdf3] px-1.5 py-0.5 text-[10.5px] text-[#067647]">
                gitleaks
              </span>
            )}
            {repo.trivy_status === "ok" && (
              <span className="rounded border border-[#abefc6] bg-[#ecfdf3] px-1.5 py-0.5 text-[10.5px] text-[#067647]">
                trivy
              </span>
            )}
            {!repo.sast_engine && repo.files_scanned === 0 && (
              <span className="text-[var(--ink-muted)]">Not scanned</span>
            )}
          </div>
        </td>
        <td className="tabular whitespace-nowrap px-3 py-3 text-right text-[var(--ink-secondary)]">
          {Number(counts.routes || 0)}
        </td>
        <td className="tabular whitespace-nowrap px-3 py-3 text-right">
          <span className={unauth > 0 ? "font-semibold text-[var(--p1)]" : "text-[var(--ink-muted)]"}>
            {unauth}
          </span>
        </td>
        <td className="tabular whitespace-nowrap px-3 py-3 text-right text-[var(--ink-secondary)]">
          {ssrf}
        </td>
        <td className="tabular whitespace-nowrap px-3 py-3 text-right text-[var(--ink-secondary)]">
          {tenant}
        </td>
        <td className="tabular whitespace-nowrap px-3 py-3 text-right text-[var(--ink-secondary)]">
          {authIac}
        </td>
        <td className="max-w-[240px] px-3 py-3 text-[11.5px]">
          <div className="flex flex-wrap items-center gap-1.5">
            <span className="rounded border border-[var(--border-hairline)] bg-[var(--bg-subtle)] px-1.5 py-0.5 font-mono text-[10.5px] text-[var(--ink-secondary)]">
              {repo.deep_audit_mode}
            </span>
            {repo.sandbox_verify && (
              <span className="rounded border border-[#c7d7fe] bg-[#eef4ff] px-1.5 py-0.5 text-[10.5px] font-medium text-[#3538cd]">
                sandbox
              </span>
            )}
            {activeRun && <StatusBadge status={activeRun.status} />}
          </div>
          {activeProg ? (
            <div
              className="mt-1 truncate text-[11px] text-[var(--accent-ink)]"
              title={activeProg.detail}
            >
              {activeProg.detail}
            </div>
          ) : (
            (deepRunPlaybooks.length > 0 || deepSkippedPlaybooks.length > 0) && (
              <div className="mt-0.5 text-[11px] text-[var(--ink-muted)]">
                {deepRunPlaybooks.length} run · {deepSkippedPlaybooks.length} cached
                {deepFindingsCount !== null && deepFindingsCount > 0 && (
                  onSelectRepoFindings ? (
                    <>
                      {" · "}
                      <button
                        type="button"
                        onClick={() => onSelectRepoFindings(repo.repository)}
                        className="cursor-pointer font-medium text-[var(--accent-ink)] hover:underline"
                      >
                        {deepFindingsCount} found →
                      </button>
                    </>
                  ) : (
                    ` · ${deepFindingsCount} found`
                  )
                )}
              </div>
            )
          )}
        </td>
        <td className="whitespace-nowrap py-2.5 pl-3 pr-6 text-right">
          {canEdit ? (
            <button
              type="button"
              disabled={isScanning || Boolean(activeRun)}
              onClick={() => void onDeepScan(repo.repo_id, repo.repository)}
              className={buttonPrimarySmCls}
            >
              {isScanning || activeRun ? (
                <RefreshCw className="h-3 w-3 animate-spin" />
              ) : (
                <Radar className="h-3 w-3" />
              )}
              {isScanning
                ? "Queueing…"
                : activeRun
                  ? activeRun.status === "running"
                    ? "Running…"
                    : "Queued…"
                  : "Deep audit"}
            </button>
          ) : (
            <span className="text-[11.5px] text-[var(--ink-muted)]">Admins only</span>
          )}
        </td>
      </tr>
      {isExpanded && canExpand && (
        <tr className="bg-[var(--bg-subtle)]/35">
          <td colSpan={10} className="px-6 py-4">
            {openSurfaceFindings > 0 && onSelectRepoFindings && (
              <div className="mb-3 flex flex-wrap items-center justify-between gap-2 rounded-lg border border-[var(--border-hairline)] bg-[var(--bg-surface)] px-3.5 py-2.5 text-[12px]">
                <span className="text-[var(--ink-secondary)]">
                  <strong className="font-semibold text-[var(--ink-primary)]">
                    {openSurfaceFindings} open Attack Surface {openSurfaceFindings === 1 ? "finding" : "findings"}
                  </strong>{" "}
                  in <code className="font-mono text-[11.5px]">{shortRepo(repo.repository)}</code>
                  {openP0 > 0 || openP1 > 0
                    ? ` (${[openP0 > 0 ? `${openP0} P0` : "", openP1 > 0 ? `${openP1} P1` : ""].filter(Boolean).join(", ")})`
                    : ""}
                </span>
                <button
                  type="button"
                  onClick={() => onSelectRepoFindings(repo.repository)}
                  className={buttonSecondarySmCls}
                >
                  Inspect findings
                  <ArrowRight className="h-3 w-3" />
                </button>
              </div>
            )}
            <div className="grid gap-4 lg:grid-cols-2">
              {repo.repo_security_spec && (
                <div className="rounded-lg border border-[var(--border-hairline)] bg-[var(--bg-surface)] p-3.5">
                  <div className="text-[11px] font-semibold uppercase tracking-[0.04em] text-[var(--ink-muted)]">
                    Inferred Security Spec (IRIS)
                  </div>
                  <div className="mt-2 space-y-1.5 text-[12px] text-[var(--ink-secondary)]">
                    {typeof repo.repo_security_spec.framework_summary === "string" &&
                      repo.repo_security_spec.framework_summary.trim() !== "" && (
                        <div>
                          <span className="font-medium text-[var(--ink-primary)]">Stack: </span>
                          {repo.repo_security_spec.framework_summary}
                        </div>
                      )}
                    {Array.isArray(repo.repo_security_spec.tenant_scope_helpers) &&
                      repo.repo_security_spec.tenant_scope_helpers.length > 0 && (
                        <div>
                          <span className="font-medium text-[var(--ink-primary)]">Tenant scoping: </span>
                          {(repo.repo_security_spec.tenant_scope_helpers as string[]).join(", ")}
                        </div>
                      )}
                    {Array.isArray(repo.repo_security_spec.auth_decorators) &&
                      repo.repo_security_spec.auth_decorators.length > 0 && (
                        <div>
                          <span className="font-medium text-[var(--ink-primary)]">Auth guards: </span>
                          {(repo.repo_security_spec.auth_decorators as string[]).slice(0, 8).join(", ")}
                        </div>
                      )}
                    {Array.isArray(repo.repo_security_spec.ssrf_guards) &&
                      repo.repo_security_spec.ssrf_guards.length > 0 && (
                        <div>
                          <span className="font-medium text-[var(--ink-primary)]">SSRF guards: </span>
                          {(repo.repo_security_spec.ssrf_guards as string[]).join(", ")}
                        </div>
                      )}
                    {Array.isArray(repo.repo_security_spec.query_sanitizers) &&
                      repo.repo_security_spec.query_sanitizers.length > 0 && (
                        <div>
                          <span className="font-medium text-[var(--ink-primary)]">Query sanitizers: </span>
                          {(repo.repo_security_spec.query_sanitizers as string[]).join(", ")}
                        </div>
                      )}
                  </div>
                </div>
              )}

              <div className="rounded-lg border border-[var(--border-hairline)] bg-[var(--bg-surface)] p-3.5">
                <div className="text-[11px] font-semibold uppercase tracking-[0.04em] text-[var(--ink-muted)]">
                  Mapped Surface Samples by Playbook
                </div>
                <div className="mt-2 space-y-2.5 text-[12px]">
                  {Object.entries(repo.samples_by_playbook || {}).map(([pb, samples]) => (
                    <div key={pb}>
                      <div className="flex items-center justify-between gap-2">
                        <span className="font-medium text-[var(--ink-primary)]">
                          {PLAYBOOK_LABELS[pb] || pb}
                        </span>
                        {repo.playbook_hashes[pb] && (
                          <span className="font-mono text-[10.5px] text-[var(--ink-muted)]">
                            #{repo.playbook_hashes[pb].slice(0, 8)}
                          </span>
                        )}
                      </div>
                      <ul className="mt-1 space-y-0.5 text-[11.5px] text-[var(--ink-secondary)]">
                        {samples.slice(0, 4).map((s, idx) => (
                          <li key={idx} className="truncate font-mono">
                            {s.path}
                            {s.line ? `:${s.line}` : ""}
                            {s.route_path ? ` (${s.route_path})` : s.symbol ? ` · ${s.symbol}` : ""}
                          </li>
                        ))}
                      </ul>
                    </div>
                  ))}
                  {Object.keys(repo.samples_by_playbook || {}).length === 0 && (
                    <p className="text-[var(--ink-muted)]">No surface samples recorded yet.</p>
                  )}
                </div>
              </div>
            </div>
          </td>
        </tr>
      )}
    </>
  );
}
