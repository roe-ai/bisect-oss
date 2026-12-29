"use client";

import {
  ArrowDown,
  ArrowUp,
  Bell,
  Cpu,
  CreditCard,
  FolderGit2,
  Gauge,
  GitMerge,
  Globe,
  History,
  Link2,
  Plus,
  RefreshCw,
  Shield,
  SlidersHorizontal,
  Trash2,
  X,
} from "lucide-react";
import { memo, useCallback, useDeferredValue, useEffect, useMemo, useRef, useState } from "react";

import { useAuth } from "@/components/auth-context";
import { BillingTab } from "@/components/billing-tab";
import { DomainTab } from "@/components/domain-tab";
import { DashboardSkeleton } from "@/components/loading";
import {
  AUDIT_CADENCE_OPTIONS,
  AuditLogTab,
  AUTOFIX_MODE_OPTIONS,
  AutoMergeLogTab,
  EFFORT_OPTIONS,
  KB_TIER_OPTIONS,
  KbRefreshConfirmModal,
  LinearIntegrationsTab,
  MERGE_METHOD_OPTIONS,
  ModelsAndApiTab,
  normalizeKbTier,
  NotificationsTab,
  RepoDefaultsDrawer,
  ReviewerBackendTab,
  SENSITIVE_PATH_PRESET,
  splitList,
  TRIGGER_OPTIONS,
} from "@/components/settings-tabs";
import {
  ariaSortValue,
  buttonIconCls,
  buttonIconSmCls,
  buttonPrimaryCls,
  buttonSecondaryCls,
  Checkbox,
  controlFocusCls,
  EmptyState,
  ErrorBanner,
  inputCls,
  PageHeader,
  PageTabs,
  Pagination,
  ReadOnlyPill,
  SearchInput,
  SegmentedControl,
  Select,
  SortHeaderButton,
  StatusPill,
  Switch,
  tableHeaderRowCls,
  tableRowHoverCls,
  TableSectionHeader,
  textareaCls,
  toolbarCls,
  type SortDirection,
} from "@/components/ui";
import {
  ApiError,
  apiFetch,
  apiFetchCached,
  formatUsdCompact,
  getCachedApiEntry,
  isAbortError,
  setCachedApiData,
  shortRepo,
} from "@/lib/api";
import {
  formatLocalDailyHour,
  formatLocalDateTimeFull,
  formatRelativeTime,
  parseTimestamp,
} from "@/lib/time";
import { useAdaptivePoll } from "@/lib/use-live-poll";
import type {
  AuditCadence,
  AutofixMode,
  KbRefreshJob,
  KbSpendSummary,
  KbTier,
  MergeMethodSetting,
  RepoDefaults,
  RepoRoutingRule,
  RepoSetting,
  RepoSummarySettings,
} from "@/lib/types";

type SettingsSection =
  | "repos"
  | "reviewer"
  | "billing"
  | "domain"
  | "integrations"
  | "notifications"
  | "automerge"
  | "audit";
type RepoFilterTab = "all" | "reviews" | "kb";
type RepoColumnView = "reviews" | "kb" | "all";
type TriBool = "" | "true" | "false";
type RepoSortKey =
  | "activity"
  | "pushed_at"
  | "last_reviewed_at"
  | "name"
  | "reviews_enabled"
  | "trigger_mode"
  | "review_drafts"
  | "thinking_level"
  | "auto_approve_on_5"
  | "auto_merge_enabled"
  | "merge_method"
  | "kb_enabled"
  | "security_audit_cadence"
  | "test_audit_cadence"
  | "guards_count";
type RepoActivityDisplayMode = "activity" | "pushed_at" | "last_reviewed_at";

const REPO_SORT_OPTIONS: Array<{ value: RepoSortKey; label: string }> = [
  { value: "activity", label: "Sort: Last pushed / reviewed" },
  { value: "pushed_at", label: "Sort: Last pushed" },
  { value: "last_reviewed_at", label: "Sort: Last reviewed" },
  { value: "name", label: "Sort: Repository name" },
  { value: "reviews_enabled", label: "Sort: Reviews enabled" },
  { value: "trigger_mode", label: "Sort: Trigger mode" },
  { value: "review_drafts", label: "Sort: Review drafts" },
  { value: "thinking_level", label: "Sort: Reasoning effort" },
  { value: "auto_approve_on_5", label: "Sort: Approve 5/5" },
  { value: "auto_merge_enabled", label: "Sort: Auto-merge 5/5" },
  { value: "merge_method", label: "Sort: Merge method" },
  { value: "kb_enabled", label: "Sort: Knowledge base" },
  { value: "security_audit_cadence", label: "Sort: Security audit" },
  { value: "test_audit_cadence", label: "Sort: CI / Test audit" },
  { value: "guards_count", label: "Sort: Guards" },
];

const EFFORT_RANK: Record<string, number> = {
  auto: 1,
  low: 2,
  medium: 3,
  high: 4,
  xhigh: 5,
};

const KB_TIER_RANK: Record<string, number> = {
  micro: 1,
  standard: 2,
  monorepo: 3,
  full: 3,
};

const AUDIT_CADENCE_RANK: Record<string, number> = {
  off: 0,
  weekly: 1,
  daily: 2,
};

const AUTOFIX_MODE_RANK: Record<string, number> = {
  off: 0,
  manual: 1,
  auto: 2,
};

function defaultRepoSortDir(key: RepoSortKey): SortDirection {
  return key === "name" || key === "merge_method" ? "asc" : "desc";
}

function repoTimestampMs(iso: string | null | undefined): number | null {
  const dt = parseTimestamp(iso);
  return dt ? dt.getTime() : null;
}

function repoGuardCount(r: RepoSetting): number {
  return (
    (r.require_human_paths?.length || 0) +
    (r.auto_merge_opt_in_label ? 1 : 0) +
    (r.auto_approve_admins_only ? 1 : 0)
  );
}

interface RepoActivityInfo {
  activityIso: string | null;
  activityMs: number | null;
  kind: "Reviewed" | "Pushed" | null;
  pushedMs: number | null;
  reviewedMs: number | null;
}

function repoActivityInfo(r: RepoSetting): RepoActivityInfo {
  const pushedMs = repoTimestampMs(r.pushed_at);
  const reviewedMs = repoTimestampMs(r.last_reviewed_at);
  const explicitActMs = repoTimestampMs(r.last_activity_at);
  let activityMs: number | null = null;
  let activityIso: string | null = null;
  let kind: "Reviewed" | "Pushed" | null = null;
  if (pushedMs !== null && reviewedMs !== null) {
    if (reviewedMs >= pushedMs) {
      activityMs = reviewedMs;
      activityIso = r.last_reviewed_at ?? r.last_activity_at ?? null;
      kind = "Reviewed";
    } else {
      activityMs = pushedMs;
      activityIso = r.pushed_at ?? r.last_activity_at ?? null;
      kind = "Pushed";
    }
  } else if (reviewedMs !== null) {
    activityMs = reviewedMs;
    activityIso = r.last_reviewed_at ?? null;
    kind = "Reviewed";
  } else if (pushedMs !== null) {
    activityMs = pushedMs;
    activityIso = r.pushed_at ?? null;
    kind = "Pushed";
  } else if (explicitActMs !== null) {
    activityMs = explicitActMs;
    activityIso = r.last_activity_at ?? null;
  }
  return { activityIso, activityMs, kind, pushedMs, reviewedMs };
}

function compareNullableNum(
  a: number | null,
  b: number | null,
  dir: SortDirection
): number {
  if (a === null && b === null) return 0;
  if (a === null) return 1;
  if (b === null) return -1;
  return dir === "asc" ? a - b : b - a;
}

function compareRepoRows(
  a: RepoSetting,
  b: RepoSetting,
  sortKey: RepoSortKey,
  sortDir: SortDirection,
  activityById: ReadonlyMap<number, RepoActivityInfo>
): number {
  const dirMult = sortDir === "asc" ? 1 : -1;
  const actA = activityById.get(a.id) ?? repoActivityInfo(a);
  const actB = activityById.get(b.id) ?? repoActivityInfo(b);
  let cmp = 0;

  switch (sortKey) {
    case "activity":
      cmp = compareNullableNum(actA.activityMs, actB.activityMs, sortDir);
      break;
    case "pushed_at":
      cmp = compareNullableNum(actA.pushedMs, actB.pushedMs, sortDir);
      break;
    case "last_reviewed_at":
      cmp = compareNullableNum(actA.reviewedMs, actB.reviewedMs, sortDir);
      break;
    case "name":
      cmp =
        shortRepo(a.full_name)
          .toLowerCase()
          .localeCompare(shortRepo(b.full_name).toLowerCase()) * dirMult;
      break;
    case "reviews_enabled":
      cmp = ((a.reviews_enabled ? 1 : 0) - (b.reviews_enabled ? 1 : 0)) * dirMult;
      break;
    case "trigger_mode":
      cmp =
        ((a.trigger_mode === "push" ? 1 : 0) - (b.trigger_mode === "push" ? 1 : 0)) * dirMult;
      break;
    case "review_drafts":
      cmp = ((a.review_drafts ? 1 : 0) - (b.review_drafts ? 1 : 0)) * dirMult;
      break;
    case "thinking_level":
      cmp =
        ((EFFORT_RANK[a.thinking_level] ?? 0) - (EFFORT_RANK[b.thinking_level] ?? 0)) * dirMult;
      break;
    case "auto_approve_on_5":
      cmp =
        ((a.auto_approve_on_5 || a.auto_merge_enabled ? 1 : 0) -
          (b.auto_approve_on_5 || b.auto_merge_enabled ? 1 : 0)) *
        dirMult;
      break;
    case "auto_merge_enabled":
      cmp = ((a.auto_merge_enabled ? 1 : 0) - (b.auto_merge_enabled ? 1 : 0)) * dirMult;
      break;
    case "merge_method":
      cmp = a.merge_method.localeCompare(b.merge_method) * dirMult;
      break;
    case "kb_enabled": {
      const rankA =
        (a.kb_enabled ? 20 : 0) +
        (a.kb_indexed ? 10 : 0) +
        (KB_TIER_RANK[normalizeKbTier(a.kb_tier)] ?? 0);
      const rankB =
        (b.kb_enabled ? 20 : 0) +
        (b.kb_indexed ? 10 : 0) +
        (KB_TIER_RANK[normalizeKbTier(b.kb_tier)] ?? 0);
      cmp = (rankA - rankB) * dirMult;
      break;
    }
    case "security_audit_cadence": {
      const rankA =
        (AUDIT_CADENCE_RANK[a.security_audit_cadence || "off"] ?? 0) * 10 +
        (AUTOFIX_MODE_RANK[a.security_autofix_mode || "manual"] ?? 0);
      const rankB =
        (AUDIT_CADENCE_RANK[b.security_audit_cadence || "off"] ?? 0) * 10 +
        (AUTOFIX_MODE_RANK[b.security_autofix_mode || "manual"] ?? 0);
      cmp = (rankA - rankB) * dirMult;
      break;
    }
    case "test_audit_cadence": {
      const rankA =
        (AUDIT_CADENCE_RANK[a.test_audit_cadence || "off"] ?? 0) * 10 +
        (AUTOFIX_MODE_RANK[a.test_autofix_mode || "manual"] ?? 0);
      const rankB =
        (AUDIT_CADENCE_RANK[b.test_audit_cadence || "off"] ?? 0) * 10 +
        (AUTOFIX_MODE_RANK[b.test_autofix_mode || "manual"] ?? 0);
      cmp = (rankA - rankB) * dirMult;
      break;
    }
    case "guards_count":
      cmp = (repoGuardCount(a) - repoGuardCount(b)) * dirMult;
      break;
  }

  if (cmp !== 0) return cmp;
  if (sortKey !== "activity") {
    const actTie = compareNullableNum(actA.activityMs, actB.activityMs, "desc");
    if (actTie !== 0) return actTie;
  }
  const shortCmp = shortRepo(a.full_name)
    .toLowerCase()
    .localeCompare(shortRepo(b.full_name).toLowerCase());
  if (shortCmp !== 0) return shortCmp;
  return a.full_name.toLowerCase().localeCompare(b.full_name.toLowerCase());
}

const VALID_SECTIONS: ReadonlySet<string> = new Set([
  "repos",
  "reviewer",
  "billing",
  "domain",
  "integrations",
  "notifications",
  "automerge",
  "audit",
]);

const DEFAULT_SUMMARY_DRAFT: RepoSummarySettings = {
  include_diagram: true,
  include_findings_table: true,
  collapsible_summary: false,
  collapsible_diagram: false,
  update_pr_description: false,
  comment_header: "",
};

interface BulkDraft {
  kb_enabled: TriBool;
  kb_tier: "" | KbTier;
  security_audit_cadence: "" | AuditCadence;
  test_audit_cadence: "" | AuditCadence;
  security_autofix_mode: "" | AutofixMode;
  test_autofix_mode: "" | AutofixMode;
  reviews_enabled: TriBool;
  trigger_mode: "" | RepoSetting["trigger_mode"];
  review_drafts: TriBool;
  thinking_level: "" | RepoSetting["thinking_level"];
  auto_approve_on_5: TriBool;
  auto_approve_admins_only: TriBool;
  auto_merge_enabled: TriBool;
  merge_method: "" | MergeMethodSetting;
}

const EMPTY_BULK_DRAFT: BulkDraft = {
  kb_enabled: "",
  kb_tier: "",
  security_audit_cadence: "",
  test_audit_cadence: "",
  security_autofix_mode: "",
  test_autofix_mode: "",
  reviews_enabled: "",
  trigger_mode: "",
  review_drafts: "",
  thinking_level: "",
  auto_approve_on_5: "",
  auto_approve_admins_only: "",
  auto_merge_enabled: "",
  merge_method: "",
};

const TRI_BOOL_OPTIONS: Array<{ value: TriBool; label: string }> = [
  { value: "", label: "No change" },
  { value: "true", label: "On" },
  { value: "false", label: "Off" },
];

const COLUMN_VIEW_OPTIONS: Array<{ value: RepoColumnView; label: string }> = [
  { value: "reviews", label: "Reviews & merge" },
  { value: "kb", label: "KB & audits" },
  { value: "all", label: "All columns" },
];

function buildBulkPatch(draft: BulkDraft): Partial<RepoSetting> {
  const patch: Partial<RepoSetting> = {};
  if (draft.kb_enabled !== "") patch.kb_enabled = draft.kb_enabled === "true";
  if (draft.kb_tier !== "") patch.kb_tier = draft.kb_tier;
  if (draft.security_audit_cadence !== "") patch.security_audit_cadence = draft.security_audit_cadence;
  if (draft.test_audit_cadence !== "") patch.test_audit_cadence = draft.test_audit_cadence;
  if (draft.security_autofix_mode !== "") patch.security_autofix_mode = draft.security_autofix_mode;
  if (draft.test_autofix_mode !== "") patch.test_autofix_mode = draft.test_autofix_mode;
  if (draft.reviews_enabled !== "") patch.reviews_enabled = draft.reviews_enabled === "true";
  if (draft.trigger_mode !== "") patch.trigger_mode = draft.trigger_mode;
  if (draft.review_drafts !== "") patch.review_drafts = draft.review_drafts === "true";
  if (draft.thinking_level !== "") patch.thinking_level = draft.thinking_level;
  if (draft.auto_approve_on_5 !== "") patch.auto_approve_on_5 = draft.auto_approve_on_5 === "true";
  if (draft.auto_approve_admins_only !== "")
    patch.auto_approve_admins_only = draft.auto_approve_admins_only === "true";
  if (draft.auto_merge_enabled !== "") patch.auto_merge_enabled = draft.auto_merge_enabled === "true";
  if (draft.merge_method !== "") patch.merge_method = draft.merge_method;
  return patch;
}

const REPOS_PAGE_SIZE = 25;

interface ScheduleDisplay {
  local: string;
  utc: string;
  isUtc: boolean;
}

interface RepoSettingsRowProps {
  r: RepoSetting;
  canEditSettings: boolean;
  autofixPermitted: boolean;
  isSaving: boolean;
  isSelected: boolean;
  colView: RepoColumnView;
  activityDisplayMode: RepoActivityDisplayMode;
  showReviewCols: boolean;
  showKbCols: boolean;
  kbSchedule: ScheduleDisplay;
  auditSchedule: ScheduleDisplay;
  adminOnlyTitle: string;
  onToggleOne: (id: number, checked: boolean) => void;
  onSetColView: (next: RepoColumnView) => void;
  onUpdateRepo: (id: number, patch: Partial<RepoSetting>) => Promise<boolean>;
  onSyncRepoGate: (r: RepoSetting) => Promise<void>;
  onOpenGuards: (r: RepoSetting) => void;
  onOpenKbRefresh: (r: RepoSetting) => void;
}

const RepoSettingsRow = memo(function RepoSettingsRow({
  r,
  canEditSettings,
  autofixPermitted,
  isSaving,
  isSelected,
  colView,
  activityDisplayMode,
  showReviewCols,
  showKbCols,
  kbSchedule,
  auditSchedule,
  adminOnlyTitle,
  onToggleOne,
  onSetColView,
  onUpdateRepo,
  onSyncRepoGate,
  onOpenGuards,
  onOpenKbRefresh,
}: RepoSettingsRowProps) {
  const guardCount = repoGuardCount(r);
  const actInfo = repoActivityInfo(r);
  const displayIso =
    activityDisplayMode === "pushed_at"
      ? (r.pushed_at ?? null)
      : activityDisplayMode === "last_reviewed_at"
        ? (r.last_reviewed_at ?? null)
        : actInfo.activityIso;
  const displayKind =
    activityDisplayMode === "pushed_at"
      ? r.pushed_at
        ? "Pushed"
        : null
      : activityDisplayMode === "last_reviewed_at"
        ? r.last_reviewed_at
          ? "Reviewed"
          : null
        : actInfo.kind;
  const activityTooltipParts: string[] = [];
  if (r.pushed_at) activityTooltipParts.push(`Last pushed: ${formatLocalDateTimeFull(r.pushed_at)}`);
  if (r.last_reviewed_at) {
    activityTooltipParts.push(`Last reviewed: ${formatLocalDateTimeFull(r.last_reviewed_at)}`);
  }
  const activityTooltip =
    activityTooltipParts.length > 0
      ? activityTooltipParts.join(" · ")
      : "No push or review activity recorded yet";
  const tierValue = normalizeKbTier(r.kb_tier);
  const job = r.latest_kb_job;
  const jobActive = job?.status === "queued" || job?.status === "running";
  const kbStatus = jobActive
    ? {
        label:
          job.status === "running"
            ? `Running manual ${job.mode}…`
            : `Queued manual ${job.mode}…`,
        dot: "bg-[var(--accent)] animate-pulse",
        text: "text-[var(--accent-ink)]",
        title: `Requested by @${job.requested_by}`,
      }
    : job?.status === "failed"
      ? {
          label: "Last manual refresh failed",
          dot: "bg-[var(--p0)]",
          text: "text-[var(--p0)]",
          title: job.error_message || "Manual KB refresh failed",
        }
      : r.kb_enabled
        ? r.kb_indexed
          ? {
              label: `Indexed · daily ${kbSchedule.local}`,
              dot: "bg-emerald-500",
              text: "text-[var(--ink-muted)]",
              title:
                job?.status === "completed" && job.cost_usd != null
                  ? `Daily at ${kbSchedule.local}${kbSchedule.isUtc ? "" : ` (${kbSchedule.utc})`} · Last manual run: ${job.docs_written ?? 0} doc(s) · ${formatUsdCompact(job.cost_usd)}`
                  : `Daily at ${kbSchedule.local}${kbSchedule.isUtc ? "" : ` (${kbSchedule.utc})`}`,
            }
          : {
              label: `Queued · ${kbSchedule.local} build`,
              dot: "bg-amber-500",
              text: "text-amber-700",
              title: `Scheduled at ${kbSchedule.local}${kbSchedule.isUtc ? "" : ` (${kbSchedule.utc})`}`,
            }
        : r.kb_indexed
          ? {
              label: "Indexed · updates paused",
              dot: "bg-[var(--border-hover)]",
              text: "text-[var(--ink-muted)]",
              title: undefined,
            }
          : null;
  const controlsDisabled = !canEditSettings || isSaving;
  const hasSecAudit = (r.security_audit_cadence || "off") !== "off";
  const hasTestAudit = (r.test_audit_cadence || "off") !== "off";
  const isStrictGated =
    r.reviews_enabled &&
    (r.trigger_mode === "push" || r.auto_merge_enabled || Boolean(r.auto_approve_on_5));

  return (
    <tr
      className={[
        tableRowHoverCls,
        isSaving || isSelected ? "bg-[var(--accent-soft)]/40" : "",
      ].join(" ")}
    >
      {canEditSettings && (
        <td className="py-3 pl-6 pr-2">
          <Checkbox
            checked={isSelected}
            ariaLabel={`Select ${r.full_name}`}
            onChange={(checked) => onToggleOne(r.id, checked)}
          />
        </td>
      )}
      <td className={`whitespace-nowrap py-3 ${canEditSettings ? "px-3" : "pl-6 pr-3"}`}>
        <div className="font-mono text-[12.5px] font-medium text-[var(--ink-primary)]">
          {shortRepo(r.full_name)}
        </div>
        {showReviewCols && (isStrictGated || r.github_gate_sync_error) && (
          <div className="mt-1 flex flex-wrap items-center gap-1">
            {r.github_gate_sync_error ? (
              <button
                type="button"
                disabled={!canEditSettings || isSaving}
                onClick={() => void onSyncRepoGate(r)}
                title={`${r.github_gate_sync_error}${canEditSettings ? " — Click to retry GitHub ruleset sync" : ""}`}
                className="inline-flex cursor-pointer items-center gap-1 rounded bg-[var(--p1-soft)] px-1.5 py-0.5 text-[10px] font-medium text-[var(--p1)] hover:opacity-85 disabled:cursor-default"
              >
                <span className="h-1.5 w-1.5 rounded-full bg-[var(--p1)]" />
                5/5 gate sync failed{canEditSettings ? " · retry" : ""}
              </button>
            ) : !r.github_ruleset_id && canEditSettings ? (
              <button
                type="button"
                disabled={isSaving}
                onClick={() => void onSyncRepoGate(r)}
                title="Strict 5/5 check is active (< 5/5 fails Bisect Review). Click to create the Bisect 5/5 Gate ruleset on GitHub."
                className="inline-flex cursor-pointer items-center gap-1 rounded bg-[var(--bg-subtle)] px-1.5 py-0.5 text-[10px] font-medium text-[var(--ink-secondary)] hover:bg-[var(--bg-hover)] hover:text-[var(--ink-primary)] disabled:cursor-default"
              >
                <span className="h-1.5 w-1.5 rounded-full bg-amber-500" />
                5/5 gate · sync
              </button>
            ) : (
              <span
                title={
                  r.github_ruleset_id
                    ? `Strict 5/5 enforced via GitHub ruleset #${r.github_ruleset_id} (Bisect 5/5 Gate)`
                    : "Strict 5/5 check active (< 5/5 fails Bisect Review)"
                }
                className="inline-flex items-center gap-1 rounded bg-[var(--bg-subtle)] px-1.5 py-0.5 text-[10px] font-medium text-[var(--ink-secondary)]"
              >
                <span
                  className={`h-1.5 w-1.5 rounded-full ${
                    r.github_ruleset_id ? "bg-emerald-500" : "bg-[var(--border-hover)]"
                  }`}
                />
                5/5 gate{r.github_ruleset_id ? " · synced" : ""}
              </span>
            )}
          </div>
        )}
        {colView === "reviews" && (r.kb_enabled || hasSecAudit || hasTestAudit) && (
          <div className="mt-1 flex items-center gap-1">
            {r.kb_enabled && (
              <button
                type="button"
                onClick={() => onSetColView("kb")}
                title="Click to configure KB & audits"
                className="inline-flex cursor-pointer items-center gap-1 rounded bg-[var(--bg-subtle)] px-1.5 py-0.5 text-[10px] font-medium text-[var(--ink-secondary)] hover:bg-[var(--bg-hover)] hover:text-[var(--ink-primary)]"
              >
                <span
                  className={`h-1.5 w-1.5 rounded-full ${r.kb_indexed ? "bg-emerald-500" : "bg-amber-500"}`}
                />
                KB
              </button>
            )}
            {hasSecAudit && (
              <button
                type="button"
                onClick={() => onSetColView("kb")}
                title={`Security audit: ${r.security_audit_cadence} — click to configure`}
                className="cursor-pointer rounded bg-[var(--bg-subtle)] px-1.5 py-0.5 text-[10px] font-medium text-[var(--ink-secondary)] hover:bg-[var(--bg-hover)] hover:text-[var(--ink-primary)]"
              >
                Sec · {r.security_audit_cadence}
              </button>
            )}
            {hasTestAudit && (
              <button
                type="button"
                onClick={() => onSetColView("kb")}
                title={`CI/Test audit: ${r.test_audit_cadence} — click to configure`}
                className="cursor-pointer rounded bg-[var(--bg-subtle)] px-1.5 py-0.5 text-[10px] font-medium text-[var(--ink-secondary)] hover:bg-[var(--bg-hover)] hover:text-[var(--ink-primary)]"
              >
                CI · {r.test_audit_cadence}
              </button>
            )}
          </div>
        )}
        {colView === "kb" && (
          <div className="mt-1 flex items-center gap-1">
            <button
              type="button"
              onClick={() => onSetColView("reviews")}
              title="Click to configure PR reviews & auto-merge"
              className="inline-flex cursor-pointer items-center gap-1 rounded bg-[var(--bg-subtle)] px-1.5 py-0.5 text-[10px] font-medium text-[var(--ink-secondary)] hover:bg-[var(--bg-hover)] hover:text-[var(--ink-primary)]"
            >
              <span
                className={`h-1.5 w-1.5 rounded-full ${r.reviews_enabled ? "bg-emerald-500" : "bg-[var(--border-hover)]"}`}
              />
              {r.reviews_enabled ? `Reviews · ${r.trigger_mode}` : "Reviews off"}
            </button>
          </div>
        )}
      </td>

      <td
        className="whitespace-nowrap px-3 py-3"
        title={activityTooltip}
      >
        {displayIso ? (
          <div>
            <div className="tabular text-[12px] font-medium text-[var(--ink-primary)]">
              {formatRelativeTime(displayIso, "—")}
            </div>
            {displayKind && (
              <div className="text-[10.5px] text-[var(--ink-muted)]">{displayKind}</div>
            )}
          </div>
        ) : (
          <span className="text-[12px] text-[var(--ink-muted)]">—</span>
        )}
      </td>

      {showReviewCols && (
        <>
          <td className="px-3 py-3 text-center">
            <Switch
              checked={r.reviews_enabled}
              disabled={controlsDisabled}
              title={!canEditSettings ? adminOnlyTitle : undefined}
              ariaLabel={`Enable reviews for ${r.full_name}`}
              onChange={(checked) => void onUpdateRepo(r.id, { reviews_enabled: checked })}
            />
          </td>
          <td className="whitespace-nowrap px-3 py-2.5">
            <Select
              aria-label={`Trigger mode for ${r.full_name}`}
              value={r.trigger_mode}
              options={TRIGGER_OPTIONS}
              muted={!r.reviews_enabled}
              disabled={controlsDisabled}
              title={!canEditSettings ? adminOnlyTitle : undefined}
              wrapperClassName="w-[132px]"
              onChange={(e) =>
                void onUpdateRepo(r.id, {
                  trigger_mode: e.target.value as RepoSetting["trigger_mode"],
                })
              }
            />
          </td>
          <td className="px-3 py-3 text-center">
            <Switch
              checked={r.review_drafts}
              disabled={controlsDisabled}
              title={!canEditSettings ? adminOnlyTitle : undefined}
              ariaLabel={`Review drafts for ${r.full_name}`}
              onChange={(checked) => void onUpdateRepo(r.id, { review_drafts: checked })}
            />
          </td>
          <td className="whitespace-nowrap px-3 py-2.5">
            <Select
              aria-label={`Reasoning effort for ${r.full_name}`}
              value={r.thinking_level}
              options={EFFORT_OPTIONS}
              muted={!r.reviews_enabled}
              disabled={controlsDisabled}
              title={!canEditSettings ? adminOnlyTitle : undefined}
              wrapperClassName="w-[136px]"
              onChange={(e) =>
                void onUpdateRepo(r.id, {
                  thinking_level: e.target.value as RepoSetting["thinking_level"],
                })
              }
            />
          </td>
          <td className="px-3 py-3 text-center">
            <div className="inline-flex flex-col items-center">
              <Switch
                checked={Boolean(r.auto_approve_on_5 || r.auto_merge_enabled)}
                disabled={controlsDisabled}
                title={
                  !canEditSettings
                    ? adminOnlyTitle
                    : r.auto_approve_admins_only
                      ? "Strict 5/5 (Repo admins only): posts a GitHub approval on a clean 5/5 only for repository admin PR authors so they can merge manually"
                      : "Strict 5/5: posts a GitHub approval on a clean 5/5 passing all guards so engineers can merge manually"
                }
                ariaLabel={`Enable 5/5 approval for ${r.full_name}`}
                onChange={(checked) =>
                  void onUpdateRepo(
                    r.id,
                    checked
                      ? { auto_approve_on_5: true }
                      : {
                          auto_approve_on_5: false,
                          ...(r.auto_merge_enabled ? { auto_merge_enabled: false } : {}),
                        }
                  )
                }
              />
              {Boolean(r.auto_approve_on_5 || r.auto_merge_enabled) &&
                Boolean(r.auto_approve_admins_only) && (
                  <span className="mt-1 text-[10px] font-medium leading-none text-[var(--ink-muted)]">
                    Admins only
                  </span>
                )}
            </div>
          </td>
          <td className="px-3 py-3 text-center">
            <Switch
              checked={r.auto_merge_enabled}
              disabled={controlsDisabled}
              title={
                !canEditSettings
                  ? adminOnlyTitle
                  : "Strict 5/5: auto-approves and enables GitHub auto-merge on a clean 5/5 passing all guards"
              }
              ariaLabel={`Enable 5/5 auto-merge for ${r.full_name}`}
              onChange={(checked) =>
                void onUpdateRepo(
                  r.id,
                  checked
                    ? { auto_merge_enabled: true, auto_approve_on_5: true }
                    : { auto_merge_enabled: false }
                )
              }
            />
          </td>
          <td className="whitespace-nowrap px-3 py-2.5">
            <Select
              aria-label={`Merge method for ${r.full_name}`}
              value={r.merge_method}
              options={MERGE_METHOD_OPTIONS}
              muted={!r.auto_merge_enabled}
              disabled={controlsDisabled}
              wrapperClassName="w-[136px]"
              title={
                !canEditSettings
                  ? adminOnlyTitle
                  : "Auto lets Bisect pick Squash, Merge commit, or Rebase based on PR commits (restricted to methods enabled in GitHub)"
              }
              onChange={(e) =>
                void onUpdateRepo(r.id, { merge_method: e.target.value as MergeMethodSetting })
              }
            />
          </td>
        </>
      )}

      {showKbCols && (
        <>
          <td className="whitespace-nowrap px-3 py-2.5">
            <div className="flex items-center gap-2">
              <Switch
                checked={r.kb_enabled}
                disabled={controlsDisabled}
                ariaLabel={`Enable KB maintenance for ${r.full_name}`}
                title={
                  !canEditSettings
                    ? adminOnlyTitle
                    : r.kb_enabled
                      ? `Daily KB refresh enabled (${kbSchedule.local})`
                      : "Enable initial generation & daily KB maintenance"
                }
                onChange={(checked) => void onUpdateRepo(r.id, { kb_enabled: checked })}
              />
              <Select
                aria-label={`KB tier for ${r.full_name}`}
                value={tierValue}
                options={KB_TIER_OPTIONS}
                muted={!r.kb_enabled}
                disabled={controlsDisabled}
                wrapperClassName="w-[140px]"
                title={
                  !canEditSettings
                    ? adminOnlyTitle
                    : "Target subsystem granularity used on initial KB generation or full rebuild"
                }
                onChange={(e) => void onUpdateRepo(r.id, { kb_tier: e.target.value as KbTier })}
              />
              {canEditSettings && (
                <button
                  type="button"
                  disabled={jobActive}
                  onClick={() => onOpenKbRefresh(r)}
                  aria-label={`${r.kb_indexed ? "Refresh" : "Build"} KB now for ${r.full_name}`}
                  title={
                    jobActive
                      ? `KB ${job.mode} is already ${job.status}`
                      : r.kb_indexed
                        ? "Trigger incremental KB refresh or full rebuild"
                        : "Trigger initial KB build"
                  }
                  className={buttonIconCls}
                >
                  <RefreshCw className={`h-3.5 w-3.5 ${jobActive ? "animate-spin" : ""}`} />
                </button>
              )}
            </div>
            {kbStatus && (
              <div
                title={kbStatus.title}
                className={`mt-1 flex items-center gap-1.5 pl-[42px] text-[11px] ${kbStatus.text}`}
              >
                <span className={`h-1.5 w-1.5 rounded-full ${kbStatus.dot}`} />
                {kbStatus.label}
              </div>
            )}
          </td>
          <td className="whitespace-nowrap px-3 py-2.5">
            <div className="flex items-center gap-2">
              <Select
                aria-label={`Security audit cadence for ${r.full_name}`}
                value={r.security_audit_cadence || "off"}
                options={AUDIT_CADENCE_OPTIONS}
                muted={(r.security_audit_cadence || "off") === "off"}
                disabled={controlsDisabled}
                title={
                  !canEditSettings
                    ? adminOnlyTitle
                    : `Scheduled Security audit cadence (${auditSchedule.local})`
                }
                wrapperClassName="w-[100px]"
                onChange={(e) =>
                  void onUpdateRepo(r.id, {
                    security_audit_cadence: e.target.value as AuditCadence,
                  })
                }
              />
              <div className="flex items-center gap-1">
                <span className="text-[11px] text-[var(--ink-muted)]">Auto-PR</span>
                <Select
                  size="sm"
                  aria-label={`Security Auto-PR mode for ${r.full_name}`}
                  value={autofixPermitted ? r.security_autofix_mode || "manual" : "off"}
                  options={AUTOFIX_MODE_OPTIONS}
                  muted={!autofixPermitted || (r.security_autofix_mode || "manual") === "off"}
                  disabled={controlsDisabled || !autofixPermitted}
                  title={
                    !autofixPermitted
                      ? "Read-only GitHub App permissions (Contents: Read). Grant Contents: Read & Write to enable Auto-PRs."
                      : !canEditSettings
                        ? adminOnlyTitle
                        : "Security Auto-PR mode (Off / Manual button / Auto after scan)"
                  }
                  wrapperClassName="w-[88px]"
                  onChange={(e) =>
                    void onUpdateRepo(r.id, {
                      security_autofix_mode: e.target.value as AutofixMode,
                    })
                  }
                />
              </div>
            </div>
          </td>
          <td className={`whitespace-nowrap py-2.5 ${showReviewCols ? "px-3" : "pl-3 pr-6"}`}>
            <div className="flex items-center gap-2">
              <Select
                aria-label={`CI/Test audit cadence for ${r.full_name}`}
                value={r.test_audit_cadence || "off"}
                options={AUDIT_CADENCE_OPTIONS}
                muted={(r.test_audit_cadence || "off") === "off"}
                disabled={controlsDisabled}
                title={
                  !canEditSettings
                    ? adminOnlyTitle
                    : `Scheduled CI/CD & Test review cadence (${auditSchedule.local})`
                }
                wrapperClassName="w-[100px]"
                onChange={(e) =>
                  void onUpdateRepo(r.id, {
                    test_audit_cadence: e.target.value as AuditCadence,
                  })
                }
              />
              <div className="flex items-center gap-1">
                <span className="text-[11px] text-[var(--ink-muted)]">Auto-PR</span>
                <Select
                  size="sm"
                  aria-label={`CI/Test Auto-PR mode for ${r.full_name}`}
                  value={autofixPermitted ? r.test_autofix_mode || "manual" : "off"}
                  options={AUTOFIX_MODE_OPTIONS}
                  muted={!autofixPermitted || (r.test_autofix_mode || "manual") === "off"}
                  disabled={controlsDisabled || !autofixPermitted}
                  title={
                    !autofixPermitted
                      ? "Read-only GitHub App permissions (Contents: Read). Grant Contents: Read & Write to enable Auto-PRs."
                      : !canEditSettings
                        ? adminOnlyTitle
                        : "CI/Test Auto-PR mode (Off / Manual button / Auto after scan)"
                  }
                  wrapperClassName="w-[88px]"
                  onChange={(e) =>
                    void onUpdateRepo(r.id, {
                      test_autofix_mode: e.target.value as AutofixMode,
                    })
                  }
                />
              </div>
            </div>
          </td>
        </>
      )}

      {showReviewCols && (
        <td className="whitespace-nowrap py-2.5 pl-3 pr-6 text-right">
          <button type="button" onClick={() => onOpenGuards(r)} className={buttonSecondaryCls}>
            <Shield className="h-3.5 w-3.5" />
            {canEditSettings ? "Edit" : "View"}
            {guardCount > 0 && (
              <span className="tabular rounded-full bg-[var(--accent-soft)] px-1.5 text-[10.5px] font-semibold text-[var(--accent-ink)]">
                {guardCount}
              </span>
            )}
          </button>
        </td>
      )}
    </tr>
  );
});

export default function SettingsPage() {
  const {
    auth,
    canEditSettings,
    agyEnabled,
    billingEnabled,
    activeCapabilities,
    deploymentMode,
    refreshAuth,
  } = useAuth();
  const isSaas = deploymentMode === "saas";
  const showUsageTab = isSaas || !agyEnabled;
  const autofixPermitted =
    !activeCapabilities?.permissions_known || Boolean(activeCapabilities.autofix_prs);
  const [section, setSection] = useState<SettingsSection>("repos");
  const [sectionReady, setSectionReady] = useState(false);
  const userSelectedSectionRef = useRef(false);
  const [mounted, setMounted] = useState(false);
  useEffect(() => {
    setMounted(true);
  }, []);
  const kbSchedule = useMemo(
    () => (mounted ? formatLocalDailyHour(6) : { local: "06:00 UTC", utc: "06:00 UTC", isUtc: true }),
    [mounted]
  );
  const auditSchedule = useMemo(
    () => (mounted ? formatLocalDailyHour(7) : { local: "07:00 UTC", utc: "07:00 UTC", isUtc: true }),
    [mounted]
  );

  const [repos, setRepos] = useState<RepoSetting[]>(
    () =>
      getCachedApiEntry<{ kb_spend_summary?: KbSpendSummary; items: RepoSetting[] }>(
        "/api/settings/repos"
      )?.data.items ?? []
  );
  const [loadingRepos, setLoadingRepos] = useState(
    () =>
      !getCachedApiEntry<{ kb_spend_summary?: KbSpendSummary; items: RepoSetting[] }>(
        "/api/settings/repos"
      )
  );
  const [reposError, setReposError] = useState<string | null>(null);
  const [kbSpend, setKbSpend] = useState<KbSpendSummary | null>(
    () =>
      getCachedApiEntry<{ kb_spend_summary?: KbSpendSummary; items: RepoSetting[] }>(
        "/api/settings/repos"
      )?.data.kb_spend_summary ?? null
  );
  const [query, setQuery] = useState("");
  const deferredQuery = useDeferredValue(query);
  const [tab, setTab] = useState<RepoFilterTab>("all");
  const [colView, setColView] = useState<RepoColumnView>("reviews");
  const [sortState, setSortState] = useState<{ key: RepoSortKey; dir: SortDirection }>({
    key: "activity",
    dir: "desc",
  });
  const sortKey = sortState.key;
  const sortDir = sortState.dir;
  const [repoPage, setRepoPage] = useState(1);
  const [repoPageSize, setRepoPageSize] = useState(REPOS_PAGE_SIZE);
  const [savingIds, setSavingIds] = useState<Set<number>>(new Set());
  const [notice, setNotice] = useState<{ kind: "success" | "error"; text: string } | null>(null);
  const [editing, setEditing] = useState<RepoSetting | null>(null);
  const [draftAdminsOnly, setDraftAdminsOnly] = useState(false);
  const [draftPaths, setDraftPaths] = useState("");
  const [draftOptIn, setDraftOptIn] = useState("");
  const [draftOptOut, setDraftOptOut] = useState("");
  const [draftExcluded, setDraftExcluded] = useState("");
  const [draftStrictness, setDraftStrictness] = useState<"low" | "medium" | "high">("medium");
  const [draftSwarm, setDraftSwarm] = useState<"off" | "auto" | "always">("off");
  const [draftMaxImpact, setDraftMaxImpact] = useState<"low" | "medium" | "high" | "critical">("critical");
  const [draftAllowedBranches, setDraftAllowedBranches] = useState("");
  const [draftCiForensics, setDraftCiForensics] = useState(false);
  const [draftRuntimeVerify, setDraftRuntimeVerify] = useState(false);
  const [draftPreviewHosts, setDraftPreviewHosts] = useState("");
  const [draftAutoRequestReviewers, setDraftAutoRequestReviewers] = useState(false);
  const [draftSummary, setDraftSummary] = useState<RepoSummarySettings>(DEFAULT_SUMMARY_DRAFT);
  const [draftRoutingRules, setDraftRoutingRules] = useState<RepoRoutingRule[]>([]);

  const [selectedIds, setSelectedIds] = useState<Set<number>>(new Set());
  const [bulkDraft, setBulkDraft] = useState<BulkDraft>(EMPTY_BULK_DRAFT);
  const [bulkSaving, setBulkSaving] = useState(false);

  const [defaultsOpen, setDefaultsOpen] = useState(false);
  const [repoDefaults, setRepoDefaults] = useState<RepoDefaults | null>(null);
  const [savingDefaults, setSavingDefaults] = useState(false);

  const [kbRefreshRepo, setKbRefreshRepo] = useState<RepoSetting | null>(null);
  const [kbRefreshing, setKbRefreshing] = useState(false);
  const [syncingOrg, setSyncingOrg] = useState(false);
  const [auditRefreshKey, setAuditRefreshKey] = useState(0);
  const mutationEpochRef = useRef(0);
  const reposCtrlRef = useRef<AbortController | null>(null);
  const savingIdsRef = useRef<Set<number>>(new Set());
  const reposRef = useRef<RepoSetting[]>(repos);
  reposRef.current = repos;

  const setRepoSaving = useCallback((id: number, active: boolean) => {
    const next = new Set(savingIdsRef.current);
    if (active) next.add(id);
    else next.delete(id);
    savingIdsRef.current = next;
    setSavingIds(next);
  }, []);

  const selectSection = useCallback((next: SettingsSection) => {
    userSelectedSectionRef.current = true;
    setSection(next);
    setNotice(null);
    if (typeof window !== "undefined") {
      const url = new URL(window.location.href);
      if (next === "repos") {
        url.searchParams.delete("tab");
      } else {
        url.searchParams.set("tab", next);
      }
      window.history.replaceState(null, "", url.pathname + url.search + url.hash);
    }
  }, []);

  const loadRepos = useCallback(
    async (opts?: { signal?: AbortSignal; silent?: boolean; includeKbCosts?: boolean }) => {
      const includeKbCosts = opts?.includeKbCosts ?? true;
      const endpoint = includeKbCosts
        ? "/api/settings/repos"
        : "/api/settings/repos?include_kb_costs=false";
      const startEpoch = mutationEpochRef.current;
      let ctrl: AbortController | null = null;
      const signal = opts?.signal;
      if (!signal) {
        reposCtrlRef.current?.abort();
        ctrl = new AbortController();
        reposCtrlRef.current = ctrl;
      }
      const effectiveSignal = signal ?? ctrl!.signal;
      try {
        const res =
          !opts?.silent && !opts?.signal
            ? await apiFetchCached<{ kb_spend_summary?: KbSpendSummary; items: RepoSetting[] }>(
                endpoint,
                endpoint,
                { freshMs: 30_000 }
              )
            : await apiFetch<{ kb_spend_summary?: KbSpendSummary; items: RepoSetting[] }>(endpoint, {
                signal: effectiveSignal,
                timeoutMs: opts?.silent ? 12_000 : 20_000,
              });
        if (effectiveSignal.aborted) return;
        // Drop stale background poll responses if an admin edit occurred while the poll was in flight.
        if (opts?.silent && startEpoch !== mutationEpochRef.current) return;
        if (opts?.silent || opts?.signal) {
          setCachedApiData(endpoint, res);
        }
        setRepos(res.items);
        setReposError(null);
        if (res.kb_spend_summary) {
          setKbSpend(res.kb_spend_summary);
        }
      } catch (err) {
        if (isAbortError(err) || effectiveSignal.aborted) return;
        if (!opts?.silent && reposRef.current.length === 0) {
          setReposError(
            err instanceof ApiError ? err.detail : "Could not load repositories from the server."
          );
        }
      } finally {
        if (ctrl && reposCtrlRef.current === ctrl) {
          reposCtrlRef.current = null;
        }
        if (!effectiveSignal.aborted) {
          setLoadingRepos(false);
        }
      }
    },
    []
  );

  useEffect(() => {
    void refreshAuth();
  }, [refreshAuth]);

  useEffect(() => {
    if (!userSelectedSectionRef.current) {
      const param = new URLSearchParams(window.location.search).get("tab");
      if (
        param &&
        VALID_SECTIONS.has(param) &&
        (param !== "billing" || showUsageTab) &&
        (param !== "domain" || isSaas)
      ) {
        setSection(param as SettingsSection);
      }
    }
    setSectionReady(true);
  }, [isSaas, showUsageTab]);

  useEffect(() => {
    if (!sectionReady) return;
    if (section === "repos") {
      void loadRepos({ includeKbCosts: true });
    } else if (section === "automerge" && reposRef.current.length === 0) {
      void loadRepos({ includeKbCosts: false });
    }
    return () => {
      reposCtrlRef.current?.abort();
    };
  }, [sectionReady, section, loadRepos]);

  useEffect(() => {
    if ((section === "billing" && !showUsageTab) || (section === "domain" && !isSaas)) {
      setSection("repos");
    }
  }, [isSaas, showUsageTab, section]);

  useEffect(() => {
    setRepoPage(1);
  }, [deferredQuery, tab, repoPageSize, sortKey, sortDir]);

  useEffect(() => {
    if (!canEditSettings) {
      setSelectedIds(new Set());
      setKbRefreshRepo(null);
    }
  }, [canEditSettings]);

  useEffect(() => {
    if (!editing) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") setEditing(null);
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [editing]);

  const hasActiveKbJob = useMemo(
    () =>
      repos.some(
        (r) => r.latest_kb_job?.status === "queued" || r.latest_kb_job?.status === "running"
      ),
    [repos]
  );

  useAdaptivePoll({
    enabled: hasActiveKbJob && section === "repos",
    paused: savingIds.size > 0 || bulkSaving,
    intervalMs: 15_000,
    idleIntervalMs: 45_000,
    minFocusGapMs: 5_000,
    onPoll: (signal) => loadRepos({ signal, silent: true }),
  });

  const handleForbidden = useCallback(
    (err: unknown) => {
      if (err instanceof ApiError && err.status === 403) {
        setEditing(null);
        setDefaultsOpen(false);
        setKbRefreshRepo(null);
        void refreshAuth({ force: true });
      }
    },
    [refreshAuth]
  );

  const updateRepo = useCallback(
    async (id: number, patch: Partial<RepoSetting>): Promise<boolean> => {
      if (!canEditSettings) return false;
      mutationEpochRef.current += 1;
      setRepoSaving(id, true);
      setNotice(null);
      const previousRow = reposRef.current.find((r) => r.id === id) ?? null;
      setRepos((prev) =>
        prev.map((r) => (r.id === id ? { ...r, ...patch } : r))
      );
      try {
        const res = await apiFetch<{
          full_name: string;
          kb_enabled?: boolean;
          kb_tier?: KbTier;
          security_audit_cadence?: AuditCadence;
          test_audit_cadence?: AuditCadence;
          security_autofix_mode?: AutofixMode;
          test_autofix_mode?: AutofixMode;
          reviews_enabled?: boolean;
          trigger_mode?: RepoSetting["trigger_mode"];
          auto_merge_enabled?: boolean;
          auto_approve_on_5?: boolean;
          auto_approve_admins_only?: boolean;
          strict_5_gated?: boolean;
          github_ruleset_id?: number | null;
          github_gate_sync_error?: string | null;
          github_gate_sync?: { ok: boolean; error?: string | null } | null;
          merge_method?: MergeMethodSetting;
          runtime_verify_enabled?: boolean;
          preview_smoke_hosts?: string[];
          auto_request_reviewers?: boolean;
        }>(`/api/settings/repos/${id}`, {
          method: "PATCH",
          body: JSON.stringify(patch),
        });
        setRepos((prev) =>
          prev.map((r) =>
            r.id === id
              ? {
                  ...r,
                  ...(typeof res.kb_enabled === "boolean" ? { kb_enabled: res.kb_enabled } : {}),
                  ...(res.kb_tier ? { kb_tier: res.kb_tier } : {}),
                  ...(res.security_audit_cadence
                    ? { security_audit_cadence: res.security_audit_cadence }
                    : {}),
                  ...(res.test_audit_cadence ? { test_audit_cadence: res.test_audit_cadence } : {}),
                  ...(res.security_autofix_mode
                    ? { security_autofix_mode: res.security_autofix_mode }
                    : {}),
                  ...(res.test_autofix_mode ? { test_autofix_mode: res.test_autofix_mode } : {}),
                  ...(typeof res.reviews_enabled === "boolean"
                    ? { reviews_enabled: res.reviews_enabled }
                    : {}),
                  ...(res.trigger_mode ? { trigger_mode: res.trigger_mode } : {}),
                  ...(typeof res.auto_merge_enabled === "boolean"
                    ? { auto_merge_enabled: res.auto_merge_enabled }
                    : {}),
                  ...(typeof res.auto_approve_on_5 === "boolean"
                    ? { auto_approve_on_5: res.auto_approve_on_5 }
                    : {}),
                  ...(typeof res.auto_approve_admins_only === "boolean"
                    ? { auto_approve_admins_only: res.auto_approve_admins_only }
                    : {}),
                  ...(typeof res.strict_5_gated === "boolean"
                    ? { strict_5_gated: res.strict_5_gated }
                    : {}),
                  ...("github_ruleset_id" in res ? { github_ruleset_id: res.github_ruleset_id } : {}),
                  ...("github_gate_sync_error" in res
                    ? { github_gate_sync_error: res.github_gate_sync_error }
                    : {}),
                  ...(res.merge_method ? { merge_method: res.merge_method } : {}),
                  ...(typeof res.runtime_verify_enabled === "boolean"
                    ? { runtime_verify_enabled: res.runtime_verify_enabled }
                    : {}),
                  ...(Array.isArray(res.preview_smoke_hosts)
                    ? { preview_smoke_hosts: res.preview_smoke_hosts }
                    : {}),
                  ...(typeof res.auto_request_reviewers === "boolean"
                    ? { auto_request_reviewers: res.auto_request_reviewers }
                    : {}),
                }
              : r
          )
        );
        setAuditRefreshKey((k) => k + 1);
        if (res.github_gate_sync && !res.github_gate_sync.ok) {
          setNotice({
            kind: "error",
            text: `Saved ${shortRepo(res.full_name)}, but GitHub ruleset sync failed: ${res.github_gate_sync.error || "check app permissions"}`,
          });
        } else {
          setNotice({ kind: "success", text: `Saved ${shortRepo(res.full_name)}` });
        }
        return true;
      } catch (err) {
        handleForbidden(err);
        if (previousRow) {
          const restored = previousRow;
          setRepos((prev) => prev.map((r) => (r.id === id ? restored : r)));
        }
        if (savingIdsRef.current.size <= 1) {
          await loadRepos({ silent: true });
        }
        setNotice({
          kind: "error",
          text: err instanceof ApiError ? err.detail : "Could not save repository update.",
        });
        return false;
      } finally {
        setRepoSaving(id, false);
      }
    },
    [canEditSettings, handleForbidden, loadRepos, setRepoSaving]
  );

  const syncRepoGate = useCallback(
    async (r: RepoSetting) => {
      if (!canEditSettings || savingIdsRef.current.has(r.id)) return;
      mutationEpochRef.current += 1;
      setRepoSaving(r.id, true);
      setNotice(null);
      try {
        const res = await apiFetch<{
          full_name: string;
          strict_5_gated: boolean;
          github_ruleset_id: number | null;
          github_gate_sync_error: string | null;
          github_gate_sync: { ok: boolean; error?: string | null } | null;
        }>(`/api/settings/repos/${r.id}/sync-gate`, { method: "POST" });
        setRepos((prev) =>
          prev.map((item) =>
            item.id === r.id
              ? {
                  ...item,
                  strict_5_gated: res.strict_5_gated,
                  github_ruleset_id: res.github_ruleset_id,
                  github_gate_sync_error: res.github_gate_sync_error,
                }
              : item
          )
        );
        setAuditRefreshKey((k) => k + 1);
        if (res.github_gate_sync && !res.github_gate_sync.ok) {
          setNotice({
            kind: "error",
            text: `${shortRepo(res.full_name)}: ${res.github_gate_sync.error || "GitHub ruleset sync failed"}`,
          });
        } else {
          setNotice({
            kind: "success",
            text: `Synced GitHub 5/5 gate for ${shortRepo(res.full_name)}`,
          });
        }
      } catch (err) {
        handleForbidden(err);
        setNotice({
          kind: "error",
          text: err instanceof ApiError ? err.detail : "Could not sync GitHub 5/5 gate.",
        });
      } finally {
        setRepoSaving(r.id, false);
      }
    },
    [canEditSettings, handleForbidden, setRepoSaving]
  );

  const applyBulk = async () => {
    if (!canEditSettings || selectedIds.size === 0) return;
    const patch = buildBulkPatch(bulkDraft);
    if (Object.keys(patch).length === 0) {
      setNotice({ kind: "error", text: "Choose at least one setting field to apply." });
      return;
    }
    mutationEpochRef.current += 1;
    setBulkSaving(true);
    setNotice(null);
    try {
      const res = await apiFetch<{
        matched: number;
        updated: number;
        github_gate_warnings?: string[];
      }>("/api/settings/repos/bulk", {
        method: "PATCH",
        body: JSON.stringify({ repo_ids: Array.from(selectedIds), patch }),
      });
      await loadRepos();
      setSelectedIds(new Set());
      setBulkDraft(EMPTY_BULK_DRAFT);
      setAuditRefreshKey((k) => k + 1);
      const warnCount = res.github_gate_warnings?.length || 0;
      if (warnCount > 0) {
        setNotice({
          kind: "error",
          text: `Updated ${res.updated} ${res.updated === 1 ? "repo" : "repos"}, but GitHub ruleset sync failed on ${warnCount} (check row badges)`,
        });
      } else {
        setNotice({
          kind: "success",
          text:
            res.updated === 0
              ? "Selected repositories already matched those settings"
              : `Updated ${res.updated} ${res.updated === 1 ? "repository" : "repositories"}`,
        });
      }
    } catch (err) {
      handleForbidden(err);
      setNotice({
        kind: "error",
        text: err instanceof ApiError ? err.detail : "Bulk update failed.",
      });
    } finally {
      setBulkSaving(false);
    }
  };

  const openDefaults = async () => {
    setNotice(null);
    try {
      const data = await apiFetch<RepoDefaults>("/api/settings/defaults");
      setRepoDefaults(data);
      setDefaultsOpen(true);
    } catch (err) {
      setNotice({
        kind: "error",
        text: err instanceof ApiError ? err.detail : "Could not load repository defaults.",
      });
    }
  };

  const saveDefaults = async (next: RepoDefaults) => {
    if (!canEditSettings) return;
    setSavingDefaults(true);
    setNotice(null);
    try {
      const saved = await apiFetch<RepoDefaults>("/api/settings/defaults", {
        method: "PUT",
        body: JSON.stringify(next),
      });
      setRepoDefaults(saved);
      setDefaultsOpen(false);
      setAuditRefreshKey((k) => k + 1);
      setNotice({ kind: "success", text: "Saved new repository defaults" });
    } catch (err) {
      handleForbidden(err);
      setNotice({
        kind: "error",
        text: err instanceof ApiError ? err.detail : "Could not save repository defaults.",
      });
    } finally {
      setSavingDefaults(false);
    }
  };

  const confirmKbRefresh = async (mode: "incremental" | "full") => {
    if (!canEditSettings || !kbRefreshRepo) return;
    setKbRefreshing(true);
    setNotice(null);
    try {
      const res = await apiFetch<{ status: "queued" | "already_queued"; job: KbRefreshJob }>(
        `/api/settings/repos/${kbRefreshRepo.id}/kb-refresh`,
        {
          method: "POST",
          body: JSON.stringify({ mode }),
        }
      );
      setRepos((prev) =>
        prev.map((r) => (r.id === kbRefreshRepo.id ? { ...r, latest_kb_job: res.job } : r))
      );
      setAuditRefreshKey((k) => k + 1);
      setNotice({
        kind: "success",
        text:
          res.status === "already_queued"
            ? `KB job already ${res.job.status} for ${shortRepo(kbRefreshRepo.full_name)}`
            : `Queued KB ${res.job.mode === "full" ? "full rebuild" : "refresh"} for ${shortRepo(kbRefreshRepo.full_name)}`,
      });
      setKbRefreshRepo(null);
    } catch (err) {
      handleForbidden(err);
      setNotice({
        kind: "error",
        text: err instanceof ApiError ? err.detail : "Could not queue KB refresh.",
      });
    } finally {
      setKbRefreshing(false);
    }
  };

  const handleSyncOrg = async () => {
    if (!canEditSettings || syncingOrg) return;
    setSyncingOrg(true);
    setNotice(null);
    try {
      const res = await apiFetch<{
        members_synced: number;
        teams_synced: number;
        admins_count: number;
      }>("/api/settings/sync-org", { method: "POST" });
      await refreshAuth({ force: true });
      setAuditRefreshKey((k) => k + 1);
      setNotice({
        kind: "success",
        text: `Synced ${res.members_synced} members (${res.admins_count} admins) and ${res.teams_synced} teams`,
      });
    } catch (err) {
      handleForbidden(err);
      setNotice({
        kind: "error",
        text: err instanceof ApiError ? err.detail : "Could not sync GitHub organization.",
      });
    } finally {
      setSyncingOrg(false);
    }
  };

  const openGuards = useCallback((r: RepoSetting) => {
    setEditing(r);
    setDraftAdminsOnly(Boolean(r.auto_approve_admins_only));
    setDraftPaths((r.require_human_paths || []).join("\n"));
    setDraftOptIn(r.auto_merge_opt_in_label || "");
    setDraftOptOut((r.opt_out_labels || []).join(", "));
    setDraftExcluded((r.excluded_authors || []).join(", "));
    setDraftStrictness(r.strictness_level || "medium");
    setDraftSwarm(r.swarm_mode || "off");
    setDraftMaxImpact(r.auto_merge_max_impact || "critical");
    setDraftAllowedBranches((r.auto_merge_branches || []).join(", "));
    setDraftCiForensics(Boolean(r.ci_forensics_enabled));
    setDraftRuntimeVerify(Boolean(r.runtime_verify_enabled));
    setDraftPreviewHosts((r.preview_smoke_hosts || []).join(", "));
    setDraftAutoRequestReviewers(Boolean(r.auto_request_reviewers));
    setDraftSummary({ ...DEFAULT_SUMMARY_DRAFT, ...(r.summary_settings || {}) });
    setDraftRoutingRules((r.routing_rules || []).map((rule) => ({ ...rule })));
  }, []);

  const applySensitivePreset = () => {
    const existing = splitList(draftPaths);
    const merged = Array.from(new Set([...existing, ...SENSITIVE_PATH_PRESET]));
    setDraftPaths(merged.join("\n"));
  };

  const saveGuards = async () => {
    if (!editing || !canEditSettings) return;
    const patch: Partial<RepoSetting> = {
      auto_approve_admins_only: draftAdminsOnly,
      require_human_paths: splitList(draftPaths),
      auto_merge_opt_in_label: draftOptIn.trim() || null,
      opt_out_labels: splitList(draftOptOut),
      excluded_authors: splitList(draftExcluded),
      strictness_level: draftStrictness,
      swarm_mode: draftSwarm,
      auto_merge_max_impact: draftMaxImpact,
      auto_merge_branches: splitList(draftAllowedBranches),
      ci_forensics_enabled: draftCiForensics,
      runtime_verify_enabled: draftRuntimeVerify,
      preview_smoke_hosts: splitList(draftPreviewHosts),
      auto_request_reviewers: draftAutoRequestReviewers,
      summary_settings: draftSummary,
      routing_rules: draftRoutingRules.filter((r) => r.value.trim().length > 0),
    };
    const ok = await updateRepo(editing.id, patch);
    if (ok) {
      setEditing(null);
    }
  };

  const reviewCount = useMemo(() => repos.filter((r) => r.reviews_enabled).length, [repos]);
  const kbCount = useMemo(() => repos.filter((r) => r.kb_enabled).length, [repos]);
  const autoApproveCount = useMemo(
    () => repos.filter((r) => Boolean(r.auto_approve_on_5 || r.auto_merge_enabled)).length,
    [repos]
  );
  const autoMergeCount = useMemo(() => repos.filter((r) => r.auto_merge_enabled).length, [repos]);

  const activityByRepoId = useMemo(() => {
    const map = new Map<number, RepoActivityInfo>();
    for (const r of repos) {
      map.set(r.id, repoActivityInfo(r));
    }
    return map;
  }, [repos]);

  const filtered = useMemo(() => {
    const q = deferredQuery.trim().toLowerCase();
    const list = repos.filter((r) => {
      if (tab === "reviews" && !r.reviews_enabled) return false;
      if (tab === "kb" && !r.kb_enabled) return false;
      if (q && !r.full_name.toLowerCase().includes(q)) return false;
      return true;
    });
    list.sort((a, b) => compareRepoRows(a, b, sortKey, sortDir, activityByRepoId));
    return list;
  }, [repos, deferredQuery, tab, sortKey, sortDir, activityByRepoId]);

  const toggleSort = useCallback((key: RepoSortKey) => {
    setSortState((prev) =>
      prev.key === key
        ? { key, dir: prev.dir === "desc" ? "asc" : "desc" }
        : { key, dir: defaultRepoSortDir(key) }
    );
  }, []);

  const activitySortKey: RepoActivityDisplayMode =
    sortKey === "pushed_at"
      ? "pushed_at"
      : sortKey === "last_reviewed_at"
        ? "last_reviewed_at"
        : "activity";
  const isActivityColSorted =
    sortKey === "activity" || sortKey === "pushed_at" || sortKey === "last_reviewed_at";
  const activityColLabel =
    sortKey === "pushed_at"
      ? "Last pushed"
      : sortKey === "last_reviewed_at"
        ? "Last reviewed"
        : "Last active";

  const totalPages = Math.max(1, Math.ceil(filtered.length / repoPageSize));
  const clampedPage = Math.min(Math.max(1, repoPage), totalPages);
  const pageStart = (clampedPage - 1) * repoPageSize;
  const visibleRepos = useMemo(
    () => filtered.slice(pageStart, pageStart + repoPageSize),
    [filtered, pageStart, repoPageSize]
  );

  const selectedVisibleCount = useMemo(
    () => visibleRepos.reduce((acc, r) => acc + (selectedIds.has(r.id) ? 1 : 0), 0),
    [visibleRepos, selectedIds]
  );
  const allVisibleSelected = visibleRepos.length > 0 && selectedVisibleCount === visibleRepos.length;
  const someVisibleSelected = selectedVisibleCount > 0 && !allVisibleSelected;
  const bulkFieldCount = useMemo(() => Object.keys(buildBulkPatch(bulkDraft)).length, [bulkDraft]);

  const toggleAllVisible = useCallback(
    (checked: boolean) => {
      setSelectedIds((prev) => {
        const next = new Set(prev);
        for (const r of visibleRepos) {
          if (checked) next.add(r.id);
          else next.delete(r.id);
        }
        return next;
      });
    },
    [visibleRepos]
  );

  const toggleOne = useCallback((id: number, checked: boolean) => {
    setSelectedIds((prev) => {
      const next = new Set(prev);
      if (checked) next.add(id);
      else next.delete(id);
      return next;
    });
  }, []);

  const filterTabs: Array<{ value: RepoFilterTab; label: string; count: number }> = [
    { value: "all", label: "All", count: repos.length },
    { value: "reviews", label: "Reviews on", count: reviewCount },
    { value: "kb", label: "KB managed", count: kbCount },
  ];

  const showReviewCols = colView === "reviews" || colView === "all";
  const showKbCols = colView === "kb" || colView === "all";
  const visibleColCount =
    (canEditSettings ? 1 : 0) +
    2 + // Repository + Last active
    (showReviewCols ? 8 : 0) +
    (showKbCols ? 3 : 0);

  const adminTeams = auth?.admin_teams || [];
  const readOnlyLabel =
    adminTeams.length > 0 ? "View only · Admins can edit" : "View only · Org admins can edit";
  const adminOnlyTitle =
    adminTeams.length > 0
      ? `Only GitHub organization owners or members of ${adminTeams.join(", ")} can edit settings`
      : "Only GitHub organization owners can edit settings";

  const navTabs: Array<{
    value: SettingsSection;
    label: string;
    icon: typeof FolderGit2;
    count?: number;
  }> = [
    { value: "repos", label: "Repositories", icon: FolderGit2, count: repos.length > 0 ? repos.length : undefined },
    { value: "reviewer", label: agyEnabled ? "Reviewer" : "Models & API", icon: Cpu },
    ...(showUsageTab
      ? [
          {
            value: "billing" as const,
            label: isSaas && billingEnabled ? "Billing" : "Usage & Limits",
            icon: isSaas && billingEnabled ? CreditCard : Gauge,
          },
        ]
      : []),
    ...(isSaas ? [{ value: "domain" as const, label: "Domain", icon: Globe }] : []),
    { value: "integrations", label: "Integrations", icon: Link2 },
    { value: "notifications", label: "Notifications", icon: Bell },
    { value: "automerge", label: "Auto-merge log", icon: GitMerge },
    { value: "audit", label: "Audit log", icon: History },
  ];

  return (
    <div className="min-h-full bg-[var(--bg-canvas)]">
      <PageHeader
        title="Settings"
        subtitle={
          agyEnabled
            ? "Configure repositories, reviewer, Slack alerts, and review activity logs"
            : isSaas
              ? billingEnabled
                ? "Configure repositories, models & API, billing, custom domain, Slack alerts, and review activity logs"
                : "Configure repositories, models & API, usage & permissions, custom domain, Slack alerts, and review activity logs"
              : "Configure repositories, models & API, Slack alerts, and review activity logs"
        }
        actions={
          <>
            {notice && <StatusPill kind={notice.kind}>{notice.text}</StatusPill>}
            {canEditSettings ? (
              <button
                type="button"
                onClick={() => void handleSyncOrg()}
                disabled={syncingOrg}
                title="Refresh GitHub organization members, owner roles, and team memberships now"
                className={buttonSecondaryCls}
              >
                <RefreshCw className={`h-3.5 w-3.5 ${syncingOrg ? "animate-spin" : ""}`} />
                {syncingOrg ? "Syncing…" : "Sync org"}
              </button>
            ) : (
              <ReadOnlyPill label={readOnlyLabel} title={adminOnlyTitle} />
            )}
          </>
        }
        tabs={
          <PageTabs
            ariaLabel="Settings sections"
            value={section}
            tabs={navTabs}
            onChange={selectSection}
          />
        }
      />

      {section === "reviewer" &&
        (agyEnabled ? (
          <ReviewerBackendTab
            canEdit={canEditSettings}
            onNotice={setNotice}
            onMutated={() => {
              setAuditRefreshKey((k) => k + 1);
            }}
            onForbidden={handleForbidden}
          />
        ) : (
          <ModelsAndApiTab
            canEdit={canEditSettings}
            onNotice={setNotice}
            onMutated={() => {
              setAuditRefreshKey((k) => k + 1);
            }}
            onForbidden={handleForbidden}
          />
        ))}

      {section === "billing" && showUsageTab && (
        <BillingTab
          canEdit={canEditSettings}
          onNotice={setNotice}
          onForbidden={handleForbidden}
          onOpenModelsTab={() => selectSection("reviewer")}
        />
      )}

      {section === "domain" && isSaas && (
        <DomainTab
          canEdit={canEditSettings}
          onNotice={setNotice}
          onMutated={() => setAuditRefreshKey((k) => k + 1)}
          onForbidden={handleForbidden}
        />
      )}

      {section === "integrations" && (
        <LinearIntegrationsTab
          canEdit={canEditSettings}
          onNotice={setNotice}
          onMutated={() => setAuditRefreshKey((k) => k + 1)}
          onForbidden={handleForbidden}
        />
      )}

      {section === "notifications" && (
        <NotificationsTab
          canEdit={canEditSettings}
          onNotice={setNotice}
          onMutated={() => setAuditRefreshKey((k) => k + 1)}
          onForbidden={handleForbidden}
        />
      )}

      {section === "automerge" && <AutoMergeLogTab repos={repos} />}

      {section === "audit" && <AuditLogTab refreshKey={auditRefreshKey} />}

      {section === "repos" && (
        <>
          <TableSectionHeader
            title="Repositories"
            count={repos.length > 0 ? repos.length : undefined}
            description="Configure per-repository PR review triggers, reasoning effort, strict 5/5 approval & auto-merge, knowledge base, and scheduled audits."
            actions={
              <button type="button" onClick={() => void openDefaults()} className={buttonSecondaryCls}>
                <SlidersHorizontal className="h-3.5 w-3.5" />
                New repo defaults
              </button>
            }
          />

          {reposError && (
            <ErrorBanner
              variant="banner"
              message={reposError}
              onRetry={() => void loadRepos()}
              onDismiss={() => setReposError(null)}
            />
          )}

          <div className={toolbarCls}>
            <div className="flex flex-wrap items-center gap-2.5">
              <SearchInput
                value={query}
                onChange={(e) => setQuery(e.target.value)}
                placeholder={`Search ${repos.length} repositories…`}
                wrapperClassName="w-64 sm:w-72"
              />

              <SegmentedControl
                ariaLabel="Filter repositories"
                value={tab}
                options={filterTabs}
                onChange={setTab}
              />

              <div className="flex items-center gap-1.5">
                <Select
                  aria-label="Sort repositories"
                  value={sortKey}
                  options={REPO_SORT_OPTIONS}
                  wrapperClassName="w-[210px]"
                  onChange={(e) => {
                    const nextKey = e.target.value as RepoSortKey;
                    setSortState({ key: nextKey, dir: defaultRepoSortDir(nextKey) });
                  }}
                />
                <button
                  type="button"
                  onClick={() =>
                    setSortState((prev) => ({
                      ...prev,
                      dir: prev.dir === "desc" ? "asc" : "desc",
                    }))
                  }
                  aria-label={
                    sortDir === "desc"
                      ? "Sort descending — click to switch to ascending"
                      : "Sort ascending — click to switch to descending"
                  }
                  title={
                    sortDir === "desc"
                      ? "Sorted descending — click for ascending"
                      : "Sorted ascending — click for descending"
                  }
                  className={buttonIconCls}
                >
                  {sortDir === "desc" ? (
                    <ArrowDown className="h-3.5 w-3.5" />
                  ) : (
                    <ArrowUp className="h-3.5 w-3.5" />
                  )}
                </button>
              </div>
            </div>

            <div className="flex flex-wrap items-center gap-3">
              <span className="tabular hidden text-[12px] text-[var(--ink-muted)] xl:inline">
                {reviewCount} reviews · {kbCount} KB · {autoApproveCount} approve · {autoMergeCount} auto-merge
              </span>
              <SegmentedControl
                ariaLabel="Repository table columns"
                value={colView}
                options={COLUMN_VIEW_OPTIONS}
                onChange={setColView}
              />
            </div>
          </div>

          {canEditSettings && selectedIds.size > 0 && (
            <div className="space-y-3 border-b border-[var(--accent)]/25 bg-[var(--accent-soft)]/60 px-6 py-3.5">
              <div className="flex flex-wrap items-center justify-between gap-3">
                <div className="flex items-center gap-2.5">
                  <span className="tabular rounded-full bg-[var(--accent)] px-2.5 py-0.5 text-[11.5px] font-semibold text-white">
                    {selectedIds.size} selected
                  </span>
                  <span className="text-[12px] text-[var(--ink-secondary)]">
                    Set any fields below to bulk-update; untouched fields remain unchanged.
                  </span>
                </div>
                <div className="flex items-center gap-2">
                  <button
                    type="button"
                    onClick={() => {
                      setSelectedIds(new Set());
                      setBulkDraft(EMPTY_BULK_DRAFT);
                    }}
                    className={buttonSecondaryCls}
                  >
                    Clear
                  </button>
                  <button
                    type="button"
                    disabled={bulkSaving || bulkFieldCount === 0}
                    onClick={() => void applyBulk()}
                    className={buttonPrimaryCls}
                  >
                    {bulkSaving
                      ? "Applying…"
                      : `Apply ${bulkFieldCount > 0 ? `${bulkFieldCount} ${bulkFieldCount === 1 ? "field" : "fields"}` : "changes"} to ${selectedIds.size} ${selectedIds.size === 1 ? "repo" : "repos"}`}
                  </button>
                </div>
              </div>

              <div className="grid gap-3 lg:grid-cols-2">
                <div className="rounded-md border border-[var(--border-hairline)] bg-[var(--bg-surface)]/90 px-3 py-2.5">
                  <div className="mb-2 text-[11px] font-semibold text-[var(--ink-muted)]">
                    PR reviews &amp; merge
                  </div>
                  <div className="flex flex-wrap items-end gap-2">
                    <label className="text-[11px] text-[var(--ink-secondary)]">
                      <span className="mb-1 block font-medium">Reviews</span>
                      <Select
                        size="sm"
                        aria-label="Bulk set reviews enabled"
                        value={bulkDraft.reviews_enabled}
                        options={TRI_BOOL_OPTIONS}
                        wrapperClassName="w-[96px]"
                        onChange={(e) =>
                          setBulkDraft((d) => ({ ...d, reviews_enabled: e.target.value as TriBool }))
                        }
                      />
                    </label>
                    <label className="text-[11px] text-[var(--ink-secondary)]">
                      <span className="mb-1 block font-medium">Trigger</span>
                      <Select
                        size="sm"
                        aria-label="Bulk set trigger mode"
                        value={bulkDraft.trigger_mode}
                        wrapperClassName="w-[122px]"
                        onChange={(e) =>
                          setBulkDraft((d) => ({
                            ...d,
                            trigger_mode: e.target.value as "" | RepoSetting["trigger_mode"],
                          }))
                        }
                      >
                        <option value="">No change</option>
                        {TRIGGER_OPTIONS.map((o) => (
                          <option key={o.value} value={o.value}>
                            {o.label}
                          </option>
                        ))}
                      </Select>
                    </label>
                    <label className="text-[11px] text-[var(--ink-secondary)]">
                      <span className="mb-1 block font-medium">Drafts</span>
                      <Select
                        size="sm"
                        aria-label="Bulk set review drafts"
                        value={bulkDraft.review_drafts}
                        options={TRI_BOOL_OPTIONS}
                        wrapperClassName="w-[96px]"
                        onChange={(e) =>
                          setBulkDraft((d) => ({ ...d, review_drafts: e.target.value as TriBool }))
                        }
                      />
                    </label>
                    <label className="text-[11px] text-[var(--ink-secondary)]">
                      <span className="mb-1 block font-medium">Effort</span>
                      <Select
                        size="sm"
                        aria-label="Bulk set reasoning effort"
                        value={bulkDraft.thinking_level}
                        wrapperClassName="w-[122px]"
                        onChange={(e) =>
                          setBulkDraft((d) => ({
                            ...d,
                            thinking_level: e.target.value as "" | RepoSetting["thinking_level"],
                          }))
                        }
                      >
                        <option value="">No change</option>
                        {EFFORT_OPTIONS.map((o) => (
                          <option key={o.value} value={o.value}>
                            {o.label}
                          </option>
                        ))}
                      </Select>
                    </label>
                    <label className="text-[11px] text-[var(--ink-secondary)]">
                      <span className="mb-1 block font-medium">Approve 5/5</span>
                      <Select
                        size="sm"
                        aria-label="Bulk set approve on 5/5"
                        value={bulkDraft.auto_approve_on_5}
                        options={TRI_BOOL_OPTIONS}
                        wrapperClassName="w-[96px]"
                        onChange={(e) =>
                          setBulkDraft((d) => ({ ...d, auto_approve_on_5: e.target.value as TriBool }))
                        }
                      />
                    </label>
                    <label className="text-[11px] text-[var(--ink-secondary)]">
                      <span className="mb-1 block font-medium">Admins only</span>
                      <Select
                        size="sm"
                        aria-label="Bulk set repo admins only for 5/5 approval"
                        value={bulkDraft.auto_approve_admins_only}
                        options={TRI_BOOL_OPTIONS}
                        wrapperClassName="w-[96px]"
                        onChange={(e) =>
                          setBulkDraft((d) => ({
                            ...d,
                            auto_approve_admins_only: e.target.value as TriBool,
                          }))
                        }
                      />
                    </label>
                    <label className="text-[11px] text-[var(--ink-secondary)]">
                      <span className="mb-1 block font-medium">Auto-merge 5/5</span>
                      <Select
                        size="sm"
                        aria-label="Bulk set auto-merge 5/5 enabled"
                        value={bulkDraft.auto_merge_enabled}
                        options={TRI_BOOL_OPTIONS}
                        wrapperClassName="w-[96px]"
                        onChange={(e) =>
                          setBulkDraft((d) => ({ ...d, auto_merge_enabled: e.target.value as TriBool }))
                        }
                      />
                    </label>
                    <label className="text-[11px] text-[var(--ink-secondary)]">
                      <span className="mb-1 block font-medium">Merge method</span>
                      <Select
                        size="sm"
                        aria-label="Bulk set merge method"
                        value={bulkDraft.merge_method}
                        wrapperClassName="w-[120px]"
                        onChange={(e) =>
                          setBulkDraft((d) => ({
                            ...d,
                            merge_method: e.target.value as "" | MergeMethodSetting,
                          }))
                        }
                      >
                        <option value="">No change</option>
                        {MERGE_METHOD_OPTIONS.map((o) => (
                          <option key={o.value} value={o.value}>
                            {o.label}
                          </option>
                        ))}
                      </Select>
                    </label>
                  </div>
                </div>

                <div className="rounded-md border border-[var(--border-hairline)] bg-[var(--bg-surface)]/90 px-3 py-2.5">
                  <div className="mb-2 text-[11px] font-semibold text-[var(--ink-muted)]">
                    Knowledge base &amp; scheduled audits
                  </div>
                  <div className="flex flex-wrap items-end gap-2">
                    <label className="text-[11px] text-[var(--ink-secondary)]">
                      <span className="mb-1 block font-medium">KB</span>
                      <Select
                        size="sm"
                        aria-label="Bulk set KB enabled"
                        value={bulkDraft.kb_enabled}
                        options={TRI_BOOL_OPTIONS}
                        wrapperClassName="w-[96px]"
                        onChange={(e) => setBulkDraft((d) => ({ ...d, kb_enabled: e.target.value as TriBool }))}
                      />
                    </label>
                    <label className="text-[11px] text-[var(--ink-secondary)]">
                      <span className="mb-1 block font-medium">KB tier</span>
                      <Select
                        size="sm"
                        aria-label="Bulk set KB tier"
                        value={bulkDraft.kb_tier}
                        wrapperClassName="w-[126px]"
                        onChange={(e) => setBulkDraft((d) => ({ ...d, kb_tier: e.target.value as "" | KbTier }))}
                      >
                        <option value="">No change</option>
                        {KB_TIER_OPTIONS.map((o) => (
                          <option key={o.value} value={o.value}>
                            {o.label}
                          </option>
                        ))}
                      </Select>
                    </label>
                    <label className="text-[11px] text-[var(--ink-secondary)]">
                      <span className="mb-1 block font-medium">Security</span>
                      <Select
                        size="sm"
                        aria-label="Bulk set security audit schedule"
                        value={bulkDraft.security_audit_cadence}
                        wrapperClassName="w-[100px]"
                        onChange={(e) =>
                          setBulkDraft((d) => ({
                            ...d,
                            security_audit_cadence: e.target.value as "" | AuditCadence,
                          }))
                        }
                      >
                        <option value="">No change</option>
                        {AUDIT_CADENCE_OPTIONS.map((o) => (
                          <option key={o.value} value={o.value}>
                            {o.label}
                          </option>
                        ))}
                      </Select>
                    </label>
                    <label className="text-[11px] text-[var(--ink-secondary)]">
                      <span className="mb-1 block font-medium">Sec Auto-PR</span>
                      <Select
                        size="sm"
                        aria-label="Bulk set security Auto-PR mode"
                        value={bulkDraft.security_autofix_mode}
                        wrapperClassName="w-[100px]"
                        onChange={(e) =>
                          setBulkDraft((d) => ({
                            ...d,
                            security_autofix_mode: e.target.value as "" | AutofixMode,
                          }))
                        }
                      >
                        <option value="">No change</option>
                        {AUTOFIX_MODE_OPTIONS.map((o) => (
                          <option key={o.value} value={o.value}>
                            {o.label}
                          </option>
                        ))}
                      </Select>
                    </label>
                    <label className="text-[11px] text-[var(--ink-secondary)]">
                      <span className="mb-1 block font-medium">CI/Tests</span>
                      <Select
                        size="sm"
                        aria-label="Bulk set CI/Test audit schedule"
                        value={bulkDraft.test_audit_cadence}
                        wrapperClassName="w-[100px]"
                        onChange={(e) =>
                          setBulkDraft((d) => ({
                            ...d,
                            test_audit_cadence: e.target.value as "" | AuditCadence,
                          }))
                        }
                      >
                        <option value="">No change</option>
                        {AUDIT_CADENCE_OPTIONS.map((o) => (
                          <option key={o.value} value={o.value}>
                            {o.label}
                          </option>
                        ))}
                      </Select>
                    </label>
                    <label className="text-[11px] text-[var(--ink-secondary)]">
                      <span className="mb-1 block font-medium">CI Auto-PR</span>
                      <Select
                        size="sm"
                        aria-label="Bulk set CI/Test Auto-PR mode"
                        value={bulkDraft.test_autofix_mode}
                        wrapperClassName="w-[100px]"
                        onChange={(e) =>
                          setBulkDraft((d) => ({
                            ...d,
                            test_autofix_mode: e.target.value as "" | AutofixMode,
                          }))
                        }
                      >
                        <option value="">No change</option>
                        {AUTOFIX_MODE_OPTIONS.map((o) => (
                          <option key={o.value} value={o.value}>
                            {o.label}
                          </option>
                        ))}
                      </Select>
                    </label>
                  </div>
                </div>
              </div>
            </div>
          )}

          {loadingRepos && repos.length === 0 ? (
            <DashboardSkeleton variant="table" label="Loading repositories" />
          ) : (
            <div className="overflow-x-auto bg-[var(--bg-surface)]">
              <table className="w-full border-collapse text-left text-[13px]">
                <thead>
                  <tr className={tableHeaderRowCls}>
                    {canEditSettings && (
                      <th className="w-10 py-2.5 pl-6 pr-2">
                        <Checkbox
                          checked={allVisibleSelected}
                          indeterminate={someVisibleSelected}
                          ariaLabel="Select all visible repositories"
                          onChange={toggleAllVisible}
                        />
                      </th>
                    )}
                    <th
                      aria-sort={ariaSortValue(sortKey === "name", sortDir)}
                      className={canEditSettings ? "px-3 py-2.5" : "py-2.5 pl-6 pr-3"}
                    >
                      <SortHeaderButton
                        label="Repository"
                        active={sortKey === "name"}
                        direction={sortDir}
                        onClick={() => toggleSort("name")}
                      />
                    </th>
                    <th
                      aria-sort={ariaSortValue(isActivityColSorted, sortDir)}
                      className="whitespace-nowrap px-3 py-2.5"
                      title="Most recent git push or Bisect review activity"
                    >
                      <SortHeaderButton
                        label={activityColLabel}
                        active={isActivityColSorted}
                        direction={sortDir}
                        onClick={() => toggleSort(activitySortKey)}
                      />
                    </th>
                    {showReviewCols && (
                      <>
                        <th
                          aria-sort={ariaSortValue(sortKey === "reviews_enabled", sortDir)}
                          className="px-3 py-2.5 text-center"
                        >
                          <SortHeaderButton
                            label="Reviews"
                            active={sortKey === "reviews_enabled"}
                            direction={sortDir}
                            onClick={() => toggleSort("reviews_enabled")}
                          />
                        </th>
                        <th
                          aria-sort={ariaSortValue(sortKey === "trigger_mode", sortDir)}
                          className="px-3 py-2.5"
                        >
                          <SortHeaderButton
                            label="Trigger"
                            active={sortKey === "trigger_mode"}
                            direction={sortDir}
                            onClick={() => toggleSort("trigger_mode")}
                          />
                        </th>
                        <th
                          aria-sort={ariaSortValue(sortKey === "review_drafts", sortDir)}
                          className="px-3 py-2.5 text-center"
                        >
                          <SortHeaderButton
                            label="Drafts"
                            active={sortKey === "review_drafts"}
                            direction={sortDir}
                            onClick={() => toggleSort("review_drafts")}
                          />
                        </th>
                        <th
                          aria-sort={ariaSortValue(sortKey === "thinking_level", sortDir)}
                          className="px-3 py-2.5"
                        >
                          <SortHeaderButton
                            label="Effort"
                            active={sortKey === "thinking_level"}
                            direction={sortDir}
                            onClick={() => toggleSort("thinking_level")}
                          />
                        </th>
                        <th
                          aria-sort={ariaSortValue(sortKey === "auto_approve_on_5", sortDir)}
                          className="px-3 py-2.5 text-center"
                          title="Strict 5/5 required: posts a GitHub approval on a clean 5/5 passing all guards so engineers can merge manually (syncs the Bisect 5/5 Gate ruleset)"
                        >
                          <SortHeaderButton
                            label="Approve 5/5"
                            active={sortKey === "auto_approve_on_5"}
                            direction={sortDir}
                            onClick={() => toggleSort("auto_approve_on_5")}
                          />
                        </th>
                        <th
                          aria-sort={ariaSortValue(sortKey === "auto_merge_enabled", sortDir)}
                          className="px-3 py-2.5 text-center"
                          title="Strict 5/5 required: auto-approves, enables GitHub auto-merge, and syncs the Bisect 5/5 Gate ruleset"
                        >
                          <SortHeaderButton
                            label="Auto-merge 5/5"
                            active={sortKey === "auto_merge_enabled"}
                            direction={sortDir}
                            onClick={() => toggleSort("auto_merge_enabled")}
                          />
                        </th>
                        <th
                          aria-sort={ariaSortValue(sortKey === "merge_method", sortDir)}
                          className="px-3 py-2.5"
                        >
                          <SortHeaderButton
                            label="Merge method"
                            active={sortKey === "merge_method"}
                            direction={sortDir}
                            onClick={() => toggleSort("merge_method")}
                          />
                        </th>
                      </>
                    )}
                    {showKbCols && (
                      <>
                        <th
                          aria-sort={ariaSortValue(sortKey === "kb_enabled", sortDir)}
                          className="px-3 py-2.5"
                        >
                          <SortHeaderButton
                            label="Knowledge base"
                            active={sortKey === "kb_enabled"}
                            direction={sortDir}
                            onClick={() => toggleSort("kb_enabled")}
                          />
                        </th>
                        <th
                          aria-sort={ariaSortValue(sortKey === "security_audit_cadence", sortDir)}
                          className="px-3 py-2.5"
                        >
                          <SortHeaderButton
                            label="Security audit"
                            active={sortKey === "security_audit_cadence"}
                            direction={sortDir}
                            onClick={() => toggleSort("security_audit_cadence")}
                          />
                        </th>
                        <th
                          aria-sort={ariaSortValue(sortKey === "test_audit_cadence", sortDir)}
                          className={showReviewCols ? "px-3 py-2.5" : "py-2.5 pl-3 pr-6"}
                        >
                          <SortHeaderButton
                            label="CI / Test audit"
                            active={sortKey === "test_audit_cadence"}
                            direction={sortDir}
                            onClick={() => toggleSort("test_audit_cadence")}
                          />
                        </th>
                      </>
                    )}
                    {showReviewCols && (
                      <th
                        aria-sort={ariaSortValue(sortKey === "guards_count", sortDir)}
                        className="py-2.5 pl-3 pr-6 text-right"
                      >
                        <SortHeaderButton
                          label="Guards"
                          active={sortKey === "guards_count"}
                          direction={sortDir}
                          onClick={() => toggleSort("guards_count")}
                        />
                      </th>
                    )}
                  </tr>
                </thead>
                <tbody className="divide-y divide-[var(--border-hairline)]">
                  {visibleRepos.map((r) => (
                    <RepoSettingsRow
                      key={r.id}
                      r={r}
                      canEditSettings={canEditSettings}
                      autofixPermitted={autofixPermitted}
                      isSaving={savingIds.has(r.id)}
                      isSelected={selectedIds.has(r.id)}
                      colView={colView}
                      activityDisplayMode={activitySortKey}
                      showReviewCols={showReviewCols}
                      showKbCols={showKbCols}
                      kbSchedule={kbSchedule}
                      auditSchedule={auditSchedule}
                      adminOnlyTitle={adminOnlyTitle}
                      onToggleOne={toggleOne}
                      onSetColView={setColView}
                      onUpdateRepo={updateRepo}
                      onSyncRepoGate={syncRepoGate}
                      onOpenGuards={openGuards}
                      onOpenKbRefresh={setKbRefreshRepo}
                    />
                  ))}
                  {filtered.length === 0 && (
                    <tr>
                      <td colSpan={visibleColCount}>
                        <EmptyState compact title="No repositories match the current filter." />
                      </td>
                    </tr>
                  )}
                </tbody>
              </table>
              {filtered.length > 0 && (
                <Pagination
                  page={clampedPage}
                  pageSize={repoPageSize}
                  total={filtered.length}
                  pageSizeOptions={[10, 25, 50, 100]}
                  itemLabel="repositories"
                  onPageChange={setRepoPage}
                  onPageSizeChange={(nextSize) => {
                    setRepoPageSize(nextSize);
                    setRepoPage(1);
                  }}
                />
              )}
            </div>
          )}

          <div className="border-t border-[var(--border-hairline)] bg-[var(--bg-canvas)] px-6 py-3 text-[12px] text-[var(--ink-muted)]">
            {showKbCols && (
              <span>
                <strong className="font-medium text-[var(--ink-secondary)]">Knowledge base &amp; audits:</strong>{" "}
                Daily KB refreshes run at{" "}
                <span className="font-mono text-[11.5px]" title={kbSchedule.utc}>
                  {kbSchedule.local}
                </span>
                {!kbSchedule.isUtc && <span className="text-[11.5px]"> ({kbSchedule.utc})</span>};
                scheduled Security and CI/Test scans run at{" "}
                <span className="font-mono text-[11.5px]" title={auditSchedule.utc}>
                  {auditSchedule.local}
                </span>
                . Turning KB off pauses future updates without deleting existing snapshots.
                {showReviewCols ? " " : ""}
              </span>
            )}
            {showReviewCols && (
              <span>
                <strong className="font-medium text-[var(--ink-secondary)]">Strict 5/5, Approve &amp; Auto-merge:</strong>{" "}
                Enabling <span className="font-mono text-[11.5px]">Every push</span>,{" "}
                <span className="font-mono text-[11.5px]">Approve 5/5</span>, or{" "}
                <span className="font-mono text-[11.5px]">Auto-merge 5/5</span> syncs the{" "}
                <span className="font-mono text-[11.5px]">Bisect 5/5 Gate</span> ruleset (requiring a clean 5/5{" "}
                <span className="font-mono text-[11.5px]">Bisect Review</span> check).{" "}
                <span className="font-mono text-[11.5px]">Approve 5/5</span> posts a GitHub approval on a clean 5/5
                passing all guards so engineers can merge manually;{" "}
                <span className="font-mono text-[11.5px]">Auto-merge 5/5</span> also enables GitHub
                auto-merge (choosing <span className="font-mono text-[11.5px]">SQUASH</span>,{" "}
                <span className="font-mono text-[11.5px]">MERGE</span>, or{" "}
                <span className="font-mono text-[11.5px]">REBASE</span> from the PR&apos;s commits within GitHub-enabled
                methods) without bypassing required CI checks.
              </span>
            )}
          </div>
        </>
      )}

      {editing && (
        <div className="fixed inset-0 z-50 flex justify-end">
          <button
            type="button"
            aria-label="Close guardrails panel"
            className="flex-1 bg-black/20"
            onClick={() => setEditing(null)}
          />
          <aside className="flex h-full w-full max-w-lg flex-col border-l border-[var(--border-hairline)] bg-[var(--bg-surface)]">
            <div className="flex items-start justify-between gap-3 border-b border-[var(--border-hairline)] px-6 py-4">
              <div>
                <h2 className="text-[15.5px] font-semibold text-[var(--ink-primary)]">
                  Repository guardrails
                </h2>
                <p className="mt-0.5 font-mono text-[12px] text-[var(--ink-muted)]">
                  {editing.full_name}
                </p>
              </div>
              <button
                type="button"
                onClick={() => setEditing(null)}
                className="rounded p-1.5 text-[var(--ink-muted)] hover:bg-[var(--bg-hover)] hover:text-[var(--ink-primary)]"
                aria-label="Close"
              >
                <X className="h-4 w-4" />
              </button>
            </div>

            <div className="flex-1 space-y-6 overflow-y-auto p-6 text-[13px]">
              {!canEditSettings && (
                <div className="rounded-md border border-[var(--border-hairline)] bg-[var(--bg-subtle)] px-3.5 py-2 text-[12px] text-[var(--ink-secondary)]">
                  View only. Only Bisect admins
                  {auth?.org ? (
                    <>
                      {" "}of <code className="font-mono text-[11.5px]">{auth.org}</code>
                    </>
                  ) : null}{" "}
                  can update repository guardrails.
                </div>
              )}

              <section className="space-y-4">
                <div>
                  <h3 className="text-[13px] font-semibold text-[var(--ink-primary)]">
                    5/5 approval &amp; auto-merge safety gates
                  </h3>
                  <p className="mt-0.5 text-[12px] text-[var(--ink-muted)]">
                    <span className="font-medium text-[var(--ink-secondary)]">Approve 5/5</span> posts a GitHub approval
                    on a clean 5/5 passing these gates so engineers can merge manually;{" "}
                    <span className="font-medium text-[var(--ink-secondary)]">Auto-merge 5/5</span> also enables GitHub
                    auto-merge. Bisect dismisses its own prior{" "}
                    <code className="font-mono text-[11px]">bisect</code> approvals on new commits while keeping human
                    approvals intact. <span className="font-medium text-[var(--ink-secondary)]">Auto-merge 5/5</span>{" "}
                    requires <code className="font-mono text-[11px]">Contents: Read and write</code>{" "}
                    (plus <code className="font-mono text-[11px]">Administration: Read and write</code> to auto-sync the{" "}
                    <code className="font-mono text-[11px]">Bisect 5/5 Gate</code> ruleset).
                  </p>
                </div>

                <div className="flex items-center justify-between gap-3 rounded-md border border-[var(--border-hairline)] bg-[var(--bg-canvas)] px-3.5 py-2.5">
                  <div>
                    <div className="text-[12.5px] font-medium text-[var(--ink-primary)]">
                      Repo admins only
                    </div>
                    <p className="text-[11.5px] text-[var(--ink-muted)]">
                      Only post a 5/5 GitHub approval (or auto-merge) when the PR author is a verified GitHub repository admin. Non-admin PRs always require human review.
                    </p>
                  </div>
                  <Switch
                    ariaLabel="Restrict 5/5 approval to repository admins only"
                    checked={draftAdminsOnly}
                    disabled={!canEditSettings}
                    onChange={setDraftAdminsOnly}
                  />
                </div>

                <div>
                  <div className="mb-1.5 flex items-center justify-between">
                    <label htmlFor="guard-paths" className="text-[12.5px] font-medium text-[var(--ink-primary)]">
                      Paths requiring human approval
                    </label>
                    {canEditSettings && (
                      <button
                        type="button"
                        onClick={applySensitivePreset}
                        className="text-[11.5px] font-medium text-[var(--accent-ink)] hover:underline"
                      >
                        + Add common sensitive paths
                      </button>
                    )}
                  </div>
                  <textarea
                    id="guard-paths"
                    rows={5}
                    readOnly={!canEditSettings}
                    value={draftPaths}
                    onChange={(e) => setDraftPaths(e.target.value)}
                    placeholder={".github/workflows/**\n**/auth/**\n**/billing/**\nterraform/**"}
                    className={`w-full font-mono ${textareaCls} ${!canEditSettings ? "bg-[var(--bg-canvas)] text-[var(--ink-secondary)]" : ""}`}
                  />
                  <p className="mt-1 text-[11.5px] text-[var(--ink-muted)]">
                    One glob per line. Matching PRs are still reviewed, but require a human approval before merging.
                  </p>
                </div>

                <div className="grid gap-4 sm:grid-cols-2">
                  <div>
                    <label htmlFor="guard-opt-in" className="mb-1.5 block text-[12.5px] font-medium text-[var(--ink-primary)]">
                      Required opt-in label
                    </label>
                    <input
                      id="guard-opt-in"
                      type="text"
                      maxLength={64}
                      readOnly={!canEditSettings}
                      value={draftOptIn}
                      onChange={(e) => setDraftOptIn(e.target.value)}
                      placeholder={canEditSettings ? "Optional (e.g. bisect-automerge)" : "None"}
                      className={`w-full font-mono ${inputCls} ${!canEditSettings ? "bg-[var(--bg-canvas)] text-[var(--ink-secondary)]" : ""}`}
                    />
                    <p className="mt-1 text-[11.5px] text-[var(--ink-muted)]">
                      If set, only PRs with this label can be auto-approved or auto-merged on 5/5.
                    </p>
                  </div>

                  <div>
                    <label htmlFor="guard-opt-out" className="mb-1.5 block text-[12.5px] font-medium text-[var(--ink-primary)]">
                      Opt-out labels
                    </label>
                    <input
                      id="guard-opt-out"
                      type="text"
                      readOnly={!canEditSettings}
                      value={draftOptOut}
                      onChange={(e) => setDraftOptOut(e.target.value)}
                      placeholder="do-not-merge, wip, hold"
                      className={`w-full font-mono ${inputCls} ${!canEditSettings ? "bg-[var(--bg-canvas)] text-[var(--ink-secondary)]" : ""}`}
                    />
                    <p className="mt-1 text-[11.5px] text-[var(--ink-muted)]">
                      Comma-separated labels that always block auto-approval and auto-merge.
                    </p>
                  </div>
                </div>
              </section>

              <section className="space-y-3 border-t border-[var(--border-hairline)] pt-5">
                <div>
                  <h3 className="text-[13px] font-semibold text-[var(--ink-primary)]">
                    Auto-review exclusions
                  </h3>
                  <p className="mt-0.5 text-[12px] text-[var(--ink-muted)]">
                    Skip automatic reviews for specific GitHub accounts (standard bots are already skipped).
                  </p>
                </div>
                <div>
                  <label htmlFor="guard-excluded" className="mb-1.5 block text-[12.5px] font-medium text-[var(--ink-primary)]">
                    Excluded authors
                  </label>
                  <input
                    id="guard-excluded"
                    type="text"
                    readOnly={!canEditSettings}
                    value={draftExcluded}
                    onChange={(e) => setDraftExcluded(e.target.value)}
                    placeholder="dependabot[bot], renovate[bot]"
                    className={`w-full font-mono ${inputCls} ${!canEditSettings ? "bg-[var(--bg-canvas)] text-[var(--ink-secondary)]" : ""}`}
                  />
                  <p className="mt-1 text-[11.5px] text-[var(--ink-muted)]">
                    Applies when Trigger is set to Every push (excluded PRs are marked skipped so the 5/5 gate never blocks them).
                  </p>
                </div>
              </section>

              <section className="space-y-4 border-t border-[var(--border-hairline)] pt-5">
                <div>
                  <h3 className="text-[13px] font-semibold text-[var(--ink-primary)]">
                    Review strictness, swarm &amp; merge caps
                  </h3>
                  <p className="mt-0.5 text-[12px] text-[var(--ink-muted)]">
                    Control P2 noise tolerance, parallel specialist investigators, and impact/branch caps on auto-merge.
                  </p>
                </div>
                <div className="grid gap-4 sm:grid-cols-2">
                  <div>
                    <label htmlFor="guard-strictness" className="mb-1.5 block text-[12.5px] font-medium text-[var(--ink-primary)]">
                      Strictness level
                    </label>
                    <Select
                      id="guard-strictness"
                      value={draftStrictness}
                      disabled={!canEditSettings}
                      wrapperClassName="w-full"
                      onChange={(e) => setDraftStrictness(e.target.value as "low" | "medium" | "high")}
                    >
                      <option value="low">Low (P0/P1 only)</option>
                      <option value="medium">Medium (default)</option>
                      <option value="high">High (thorough P2)</option>
                    </Select>
                  </div>
                  <div>
                    <label htmlFor="guard-swarm" className="mb-1.5 block text-[12.5px] font-medium text-[var(--ink-primary)]">
                      Parallel swarm mode
                    </label>
                    <Select
                      id="guard-swarm"
                      value={draftSwarm}
                      disabled={!canEditSettings}
                      wrapperClassName="w-full"
                      onChange={(e) => setDraftSwarm(e.target.value as "off" | "auto" | "always")}
                    >
                      <option value="off">Off (default)</option>
                      <option value="auto">Auto (large / high-risk)</option>
                      <option value="always">Always</option>
                    </Select>
                  </div>
                  <div>
                    <label htmlFor="guard-max-impact" className="mb-1.5 block text-[12.5px] font-medium text-[var(--ink-primary)]">
                      Auto-merge impact cap
                    </label>
                    <Select
                      id="guard-max-impact"
                      value={draftMaxImpact}
                      disabled={!canEditSettings}
                      wrapperClassName="w-full"
                      onChange={(e) =>
                        setDraftMaxImpact(e.target.value as "low" | "medium" | "high" | "critical")
                      }
                    >
                      <option value="low">Low impact only</option>
                      <option value="medium">Up to medium</option>
                      <option value="high">Up to high</option>
                      <option value="critical">No cap (any impact)</option>
                    </Select>
                  </div>
                  <div>
                    <label htmlFor="guard-branches" className="mb-1.5 block text-[12.5px] font-medium text-[var(--ink-primary)]">
                      Allowed auto-merge branches
                    </label>
                    <input
                      id="guard-branches"
                      type="text"
                      readOnly={!canEditSettings}
                      value={draftAllowedBranches}
                      onChange={(e) => setDraftAllowedBranches(e.target.value)}
                      placeholder="Any (e.g. main, release/*)"
                      className={`w-full font-mono ${inputCls} ${!canEditSettings ? "bg-[var(--bg-canvas)] text-[var(--ink-secondary)]" : ""}`}
                    />
                  </div>
                </div>
                <div className="flex items-center justify-between gap-3 rounded-md border border-[var(--border-hairline)] bg-[var(--bg-canvas)] px-3.5 py-2.5">
                  <div>
                    <div className="text-[12.5px] font-medium text-[var(--ink-primary)]">
                      CI failure forensics (GitHub Actions)
                    </div>
                    <p className="text-[11.5px] text-[var(--ink-muted)]">
                      Automatically diagnose failed CI workflows on open PRs, correlate known flaky tests, and offer <span className="font-mono">@bisect fix-ci</span> remediation.
                    </p>
                  </div>
                  <Switch
                    ariaLabel="Enable CI failure forensics"
                    checked={draftCiForensics}
                    disabled={!canEditSettings}
                    onChange={setDraftCiForensics}
                  />
                </div>
                <div className="flex items-center justify-between gap-3 rounded-md border border-[var(--border-hairline)] bg-[var(--bg-canvas)] px-3.5 py-2.5">
                  <div>
                    <div className="text-[12.5px] font-medium text-[var(--ink-primary)]">
                      Worktree runtime verification
                    </div>
                    <p className="text-[11.5px] text-[var(--ink-muted)]">
                      Run fast secret-stripped syntax/lint/typecheck checks inside the ephemeral PR worktree and feed results into the review.
                    </p>
                  </div>
                  <Switch
                    ariaLabel="Enable worktree runtime verification"
                    checked={draftRuntimeVerify}
                    disabled={!canEditSettings}
                    onChange={setDraftRuntimeVerify}
                  />
                </div>
                <div className="flex items-center justify-between gap-3 rounded-md border border-[var(--border-hairline)] bg-[var(--bg-canvas)] px-3.5 py-2.5">
                  <div>
                    <div className="text-[12.5px] font-medium text-[var(--ink-primary)]">
                      Auto-request CODEOWNERS reviewers
                    </div>
                    <p className="text-[11.5px] text-[var(--ink-muted)]">
                      Automatically request matching CODEOWNERS or recent git-history reviewers on GitHub when a PR touches protected human-approval paths.
                    </p>
                  </div>
                  <Switch
                    ariaLabel="Enable auto-request CODEOWNERS reviewers"
                    checked={draftAutoRequestReviewers}
                    disabled={!canEditSettings}
                    onChange={setDraftAutoRequestReviewers}
                  />
                </div>
                <div>
                  <label htmlFor="guard-preview-hosts" className="mb-1.5 block text-[12.5px] font-medium text-[var(--ink-primary)]">
                    Preview deployment smoke-check hosts (optional)
                  </label>
                  <input
                    id="guard-preview-hosts"
                    type="text"
                    readOnly={!canEditSettings}
                    value={draftPreviewHosts}
                    onChange={(e) => setDraftPreviewHosts(e.target.value)}
                    placeholder="e.g. *.vercel.app, preview.example.com"
                    className={`w-full font-mono ${inputCls} ${!canEditSettings ? "bg-[var(--bg-canvas)] text-[var(--ink-secondary)]" : ""}`}
                  />
                  <p className="mt-1 text-[11.5px] text-[var(--ink-muted)]">
                    Strict HTTPS host allowlist (SSRF-guarded) for running HTTP smoke checks on GitHub <span className="font-mono">deployment_status</span> preview URLs.
                  </p>
                </div>
              </section>

              <section className="space-y-3 border-t border-[var(--border-hairline)] pt-5">
                <div>
                  <h3 className="text-[13px] font-semibold text-[var(--ink-primary)]">
                    PR summary format
                  </h3>
                  <p className="mt-0.5 text-[12px] text-[var(--ink-muted)]">
                    Customize what Bisect renders in top-level PR comments for this repository.
                  </p>
                </div>
                <div className="space-y-2">
                  {(
                    [
                      ["include_diagram", "Include Mermaid diagram"],
                      ["include_findings_table", "Include findings table"],
                      ["collapsible_summary", "Collapse summary inside <details>"],
                      ["collapsible_diagram", "Collapse diagram inside <details>"],
                      ["update_pr_description", "Append summary section to PR description"],
                    ] as const
                  ).map(([key, label]) => (
                    <div
                      key={key}
                      className="flex items-center justify-between rounded-md border border-[var(--border-hairline)] bg-[var(--bg-canvas)] px-3 py-2"
                    >
                      <span className="text-[12.5px] text-[var(--ink-primary)]">{label}</span>
                      <Switch
                        ariaLabel={label}
                        checked={draftSummary[key]}
                        disabled={!canEditSettings}
                        onChange={(checked) =>
                          setDraftSummary((prev) => ({ ...prev, [key]: checked }))
                        }
                      />
                    </div>
                  ))}
                </div>
                <div>
                  <label htmlFor="guard-header" className="mb-1.5 block text-[12.5px] font-medium text-[var(--ink-primary)]">
                    Custom comment header (optional Markdown)
                  </label>
                  <input
                    id="guard-header"
                    type="text"
                    readOnly={!canEditSettings}
                    value={draftSummary.comment_header}
                    onChange={(e) =>
                      setDraftSummary((prev) => ({ ...prev, comment_header: e.target.value }))
                    }
                    placeholder="Optional notice prepended to PR summary comments"
                    className={`w-full ${inputCls} ${!canEditSettings ? "bg-[var(--bg-canvas)] text-[var(--ink-secondary)]" : ""}`}
                  />
                </div>
              </section>

              <section className="space-y-3 border-t border-[var(--border-hairline)] pt-5">
                <div className="flex items-center justify-between gap-2">
                  <div>
                    <h3 className="text-[13px] font-semibold text-[var(--ink-primary)]">
                      Effort routing rules
                    </h3>
                    <p className="mt-0.5 text-[12px] text-[var(--ink-muted)]">
                      First matching rule sets reasoning effort when the repo is on Auto.
                    </p>
                  </div>
                  {canEditSettings && (
                    <button
                      type="button"
                      onClick={() =>
                        setDraftRoutingRules((prev) => [
                          ...prev,
                          { field: "path", operator: "matches", value: "", effort: "high" },
                        ])
                      }
                      className={buttonSecondaryCls}
                    >
                      <Plus className="h-3.5 w-3.5" />
                      Add rule
                    </button>
                  )}
                </div>
                {draftRoutingRules.length === 0 ? (
                  <p className="text-[12px] text-[var(--ink-muted)]">
                    No routing overrides configured; Auto effort uses default churn &amp; risk-path heuristics.
                  </p>
                ) : (
                  <div className="space-y-2">
                    {draftRoutingRules.map((rule, idx) => (
                      <div
                        key={idx}
                        className="grid grid-cols-[95px_95px_1fr_95px_auto] items-center gap-1.5"
                      >
                        <Select
                          size="sm"
                          aria-label={`Routing rule ${idx + 1} field`}
                          value={rule.field}
                          disabled={!canEditSettings}
                          onChange={(e) =>
                            setDraftRoutingRules((prev) =>
                              prev.map((item, i) =>
                                i === idx ? { ...item, field: e.target.value as RepoRoutingRule["field"] } : item
                              )
                            )
                          }
                        >
                          <option value="path">Path</option>
                          <option value="branch">Branch</option>
                          <option value="label">Label</option>
                          <option value="author">Author</option>
                        </Select>
                        <Select
                          size="sm"
                          aria-label={`Routing rule ${idx + 1} operator`}
                          value={rule.operator}
                          disabled={!canEditSettings}
                          onChange={(e) =>
                            setDraftRoutingRules((prev) =>
                              prev.map((item, i) =>
                                i === idx
                                  ? { ...item, operator: e.target.value as RepoRoutingRule["operator"] }
                                  : item
                              )
                            )
                          }
                        >
                          <option value="matches">matches</option>
                          <option value="equals">equals</option>
                          <option value="contains">contains</option>
                        </Select>
                        <input
                          type="text"
                          readOnly={!canEditSettings}
                          aria-label={`Routing rule ${idx + 1} pattern`}
                          value={rule.value}
                          placeholder="migrations/**"
                          onChange={(e) =>
                            setDraftRoutingRules((prev) =>
                              prev.map((item, i) => (i === idx ? { ...item, value: e.target.value } : item))
                            )
                          }
                          className={`h-7 w-full rounded-md border border-[var(--border-strong)] bg-[var(--bg-surface)] px-2 font-mono text-[11.5px] text-[var(--ink-primary)] shadow-[var(--shadow-control)] transition-colors hover:border-[var(--border-hover)] ${controlFocusCls}`}
                        />
                        <Select
                          size="sm"
                          aria-label={`Routing rule ${idx + 1} effort`}
                          value={rule.effort}
                          disabled={!canEditSettings}
                          onChange={(e) =>
                            setDraftRoutingRules((prev) =>
                              prev.map((item, i) =>
                                i === idx
                                  ? { ...item, effort: e.target.value as RepoRoutingRule["effort"] }
                                  : item
                              )
                            )
                          }
                        >
                          <option value="low">Low</option>
                          <option value="medium">Medium</option>
                          <option value="high">High</option>
                          <option value="xhigh">XHigh</option>
                        </Select>
                        {canEditSettings && (
                          <button
                            type="button"
                            aria-label={`Remove routing rule ${idx + 1}`}
                            onClick={() =>
                              setDraftRoutingRules((prev) => prev.filter((_, i) => i !== idx))
                            }
                            className={`${buttonIconSmCls} hover:border-[#fecdca] hover:bg-[var(--p0-soft)] hover:text-[var(--p0)]`}
                          >
                            <Trash2 className="h-3.5 w-3.5" />
                          </button>
                        )}
                      </div>
                    ))}
                  </div>
                )}
              </section>
            </div>

            <div className="flex items-center justify-end gap-2 border-t border-[var(--border-hairline)] px-6 py-3.5">
              <button type="button" onClick={() => setEditing(null)} className={buttonSecondaryCls}>
                {canEditSettings ? "Cancel" : "Close"}
              </button>
              {canEditSettings && (
                <button
                  type="button"
                  onClick={saveGuards}
                  disabled={savingIds.has(editing.id)}
                  className={buttonPrimaryCls}
                >
                  {savingIds.has(editing.id) ? "Saving…" : "Save guardrails"}
                </button>
              )}
            </div>
          </aside>
        </div>
      )}

      {defaultsOpen && repoDefaults && (
        <RepoDefaultsDrawer
          defaults={repoDefaults}
          canEdit={canEditSettings}
          saving={savingDefaults}
          orgLabel={auth?.org || "this organization"}
          onClose={() => setDefaultsOpen(false)}
          onSave={saveDefaults}
        />
      )}

      {canEditSettings && kbRefreshRepo && (
        <KbRefreshConfirmModal
          repo={kbRefreshRepo}
          todayKbUsd={kbSpend?.today_kb_utc_usd ?? null}
          mtdKbUsd={kbSpend?.mtd_kb_usd ?? null}
          defaultModel={kbSpend?.review_model || "gemini-4-neon"}
          effectiveBackend={kbSpend?.effective_backend}
          submitting={kbRefreshing}
          onClose={() => setKbRefreshRepo(null)}
          onConfirm={confirmKbRefresh}
        />
      )}
    </div>
  );
}
