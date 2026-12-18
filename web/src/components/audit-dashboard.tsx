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
  Package,
  Play,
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
  RiskBadge,
  SeverityBadge,
  StatusBadge,
} from "@/components/severity-badge";
import {
  buttonPrimaryCls,
  buttonPrimarySmCls,
  buttonSecondaryCls,
  buttonSecondarySmCls,
  EmptyState,
  inputLgCls,
  Pagination,
  ReadOnlyPill,
  SearchInput,
  SegmentedControl,
  Select,
  TableSectionHeader,
  tableHeaderRowCls,
  tableRowHoverCls,
} from "@/components/ui";
import { formatUsdCompact, githubCommitUrl, safeGithubUrl, shortRepo } from "@/lib/api";
import {
  formatLocalDateTime,
  formatLocalDateTimeFull,
  formatRelativeTime,
} from "@/lib/time";
import type {
  AuditAutofixJobItem,
  AuditBundleItem,
  AuditCadence,
  AuditFindingItem,
  AuditKind,
  AuditRepoPosture,
  AutofixMode,
} from "@/lib/types";

export const AUDIT_CADENCE_OPTIONS: Array<{ value: AuditCadence; label: string }> = [
  { value: "off", label: "Off" },
  { value: "daily", label: "Daily" },
  { value: "weekly", label: "Weekly" },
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

          {/* Section 3: Breaking changes & suggested patch */}
          {(breakingNotes || patchSketch) && (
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
        </div>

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
  onCadenceChange,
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
  onCadenceChange: (repoId: number, cadence: AuditCadence) => Promise<void>;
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
  onCadenceChange,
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
  onCadenceChange: (repoId: number, cadence: AuditCadence) => Promise<void>;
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
                  onCadenceChange={onCadenceChange}
                  onAutofixModeChange={onAutofixModeChange}
                  onSelectRepoFindings={onSelectRepoFindings}
                />
              ))}
              {filtered.length === 0 && (
                <tr>
                  <td colSpan={8} className="p-0">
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
              {filteredJobs.map((job) => {
                const safePrUrl = safeGithubUrl(job.pr_url);
                const canRetry =
                  (job.status === "needs_human" || job.status === "failed") && job.iteration < 6;
                const canCancel =
                  job.status === "queued" ||
                  job.status === "awaiting_gates" ||
                  job.status === "needs_human";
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
        </div>
      )}
    </div>
  );
}
