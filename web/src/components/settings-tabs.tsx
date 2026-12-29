"use client";

import {
  AlertTriangle,
  ArrowUpRight,
  Bell,
  Check,
  CheckCircle2,
  ChevronDown,
  Cpu,
  ExternalLink,
  Eye,
  EyeOff,
  FlaskConical,
  KeyRound,
  Loader2,
  RefreshCw,
  Send,
  ShieldCheck,
  Terminal,
  Trash2,
  X,
} from "lucide-react";
import Link from "next/link";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";

import { useAuth } from "@/components/auth-context";
import { DashboardSkeleton, RoePageLoader } from "@/components/loading";
import { ProviderBadge } from "@/components/severity-badge";
import {
  buttonPrimaryCls,
  buttonSecondaryCls,
  EmptyState,
  ErrorBanner,
  inputCls,
  inputLgCls,
  PageContainer,
  Pagination,
  ReadOnlyPill,
  SearchInput,
  SectionCard,
  SegmentedControl,
  Select,
  StatusPill,
  Switch,
  tableHeaderRowCls,
  tableRowHoverCls,
  TableSectionHeader,
  textareaCls,
  toolbarCls,
} from "@/components/ui";
import {
  ApiError,
  apiFetch,
  formatUsd,
  formatUsdCompact,
  githubCommitUrl,
  githubPrUrl,
  inferLlmProvider,
  inferModelProvider,
  isAbortError,
  LLM_PROVIDER_META,
  LLM_PROVIDERS,
  normalizeLlmProvider,
  resolveProviderPresets,
  shortRepo,
} from "@/lib/api";
import { useDebouncedValue } from "@/lib/use-live-poll";
import {
  formatLocalDailyHour,
  formatLocalDateTime,
  formatLocalDateTimeFull,
  formatLocalWeeklySchedule,
  formatRelativeTime as formatRelativeTimeShared,
} from "@/lib/time";
import type {
  AdminAuditLogItem,
  AgyLoginState,
  AuditCadence,
  AutofixMode,
  AutoMergeEventItem,
  DeploymentMode,
  IncidentEventItem,
  IncidentSettingsInfo,
  KbTier,
  LinearSettingsInfo,
  LlmProvider,
  MergeMethodSetting,
  NotificationSetting,
  ProviderKeyTestResponse,
  ProviderKeyUpdateResponse,
  RepoDefaults,
  RepoSetting,
  ReviewerBackend,
  ReviewerBackendSetting,
} from "@/lib/types";

export const SENSITIVE_PATH_PRESET = [
  ".github/workflows/**",
  "**/auth/**",
  "**/billing/**",
  "**/migrations/**",
  "terraform/**",
];

export const KB_TIER_OPTIONS: Array<{ value: KbTier; label: string }> = [
  { value: "micro", label: "Micro (1 doc)" },
  { value: "standard", label: "Standard (3–8)" },
  { value: "monorepo", label: "Monorepo (15–30)" },
];

export const TRIGGER_OPTIONS: Array<{ value: RepoSetting["trigger_mode"]; label: string }> = [
  { value: "mention", label: "@mention only" },
  { value: "push", label: "Every push" },
];

export const EFFORT_OPTIONS: Array<{ value: RepoSetting["thinking_level"]; label: string }> = [
  { value: "auto", label: "Auto (dynamic)" },
  { value: "low", label: "Low" },
  { value: "medium", label: "Medium" },
  { value: "high", label: "High" },
  { value: "xhigh", label: "Extra high" },
];

export const MERGE_METHOD_OPTIONS: Array<{ value: MergeMethodSetting; label: string }> = [
  { value: "AUTO", label: "Auto (model)" },
  { value: "SQUASH", label: "Squash" },
  { value: "MERGE", label: "Merge commit" },
  { value: "REBASE", label: "Rebase" },
];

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

export function normalizeKbTier(raw: string | undefined): KbTier {
  const cleaned = (raw || "").trim().toLowerCase();
  if (cleaned === "micro") return "micro";
  if (cleaned === "monorepo" || cleaned === "full") return "monorepo";
  return "standard";
}

export function splitList(raw: string): string[] {
  return raw
    .split(/[\n,]/)
    .map((s) => s.trim())
    .filter(Boolean);
}

export function formatShortTimestamp(iso: string | null | undefined): string {
  return formatLocalDateTime(iso);
}

export function formatRelativeTime(iso: string | null | undefined): string {
  return formatRelativeTimeShared(iso);
}

export function AutoMergeActionBadge({ action }: { action: string }) {
  const norm = action.toLowerCase();
  const cls =
    norm === "enabled" || norm === "approved"
      ? "bg-emerald-50 text-emerald-700 ring-emerald-200"
      : norm === "error"
        ? "bg-[var(--p0-soft)] text-[var(--p0)] ring-[#fecdca]"
        : "bg-[var(--p1-soft)] text-[var(--p1)] ring-[#fedf89]";
  return (
    <span className={`inline-flex items-center rounded-full px-2 py-0.5 text-[11px] font-medium capitalize ring-1 ${cls}`}>
      {norm}
    </span>
  );
}

const AUDIT_ACTION_LABELS: Record<string, string> = {
  "repo_settings.updated": "Repo updated",
  "repo_settings.bulk_updated": "Bulk repo update",
  "repo_defaults.updated": "Defaults updated",
  "reviewer.backend_updated": "Review engine updated",
  "reviewer.backend_reset": "Review engine reset",
  "reviewer.models_updated": "Review models updated",
  "reviewer.models_reset": "Review models reset",
  "reviewer.provider_updated": "API provider updated",
  "reviewer.provider_reset": "API provider reset",
  "reviewer.agy_credential_installed": "CLI token installed",
  "reviewer.agy_login_started": "CLI sign-in started",
  "reviewer.agy_login_completed": "CLI sign-in completed",
  "reviewer.agy_login_failed": "CLI sign-in failed",
  "reviewer.agy_login_cancelled": "CLI sign-in cancelled",
  "rule.created": "Rule created",
  "rule.updated": "Rule updated",
  "rule.deleted": "Rule deleted",
  "kb.refresh_requested": "KB refresh queued",
  "kb.doc_updated": "KB doc edited",
  "audit.security_scan_requested": "Security scan queued",
  "audit.ci_tests_scan_requested": "CI/Test scan queued",
  "audit.security_autofix_requested": "Security Auto-PR queued",
  "audit.ci_tests_autofix_requested": "CI/Test Auto-PR queued",
  "audit.autofix_retried": "Auto-PR retried",
  "audit.autofix_cancelled": "Auto-PR cancelled",
  "notifications.updated": "Slack alerts updated",
  "notifications.webhook_cleared": "Slack webhook removed",
  "notifications.test_sent": "Slack test alert sent",
  "notifications.weekly_digest_sent": "Weekly PR digest sent",
  "settings.paused_users_updated": "Paused users updated",
  "integrations.incidents_updated": "Incident webhooks updated",
  "integrations.incidents_secret_cleared": "Incident webhook cleared",
  "org.synced": "Org synced",
};

const AUDIT_RESOURCE_OPTIONS: Array<{ value: string; label: string }> = [
  { value: "all", label: "All areas" },
  { value: "repo", label: "Repositories" },
  { value: "reviewer", label: "Review engine" },
  { value: "notifications", label: "Notifications" },
  { value: "repo_defaults", label: "New repo defaults" },
  { value: "rule", label: "Custom rules" },
  { value: "cluster", label: "Repo clusters" },
  { value: "integrations", label: "Integrations" },
  { value: "kb", label: "Knowledge base" },
  { value: "audit", label: "Scheduled audits" },
  { value: "autofix", label: "Auto-PRs" },
  { value: "org", label: "Organization" },
];

function formatAuditValue(val: unknown): string {
  if (val === null || val === undefined || val === "") return "none";
  if (typeof val === "boolean") return val ? "on" : "off";
  if (typeof val === "number") return String(val);
  if (typeof val === "string") return val.length > 64 ? `${val.slice(0, 61)}…` : val;
  if (Array.isArray(val)) {
    if (val.length === 0) return "[]";
    const preview = val.slice(0, 3).map((v) => String(v)).join(", ");
    return val.length > 3 ? `${preview} +${val.length - 3}` : preview;
  }
  const encoded = JSON.stringify(val);
  return encoded.length > 80 ? `${encoded.slice(0, 77)}…` : encoded;
}

function renderAuditDiff(item: AdminAuditLogItem) {
  const before = item.before || {};
  const after = item.after || {};
  if (item.action === "repo_settings.bulk_updated") {
    const patch = (after.patch as Record<string, unknown> | undefined) || {};
    const repos = (after.repositories as string[] | undefined) || [];
    const entries = Object.entries(patch);
    return (
      <div className="space-y-1 text-[12px]">
        <div className="flex flex-wrap gap-1.5">
          {entries.map(([k, v]) => (
            <span
              key={k}
              className="rounded border border-[var(--border-hairline)] bg-[var(--bg-canvas)] px-1.5 py-0.5 font-mono text-[11px] text-[var(--ink-secondary)]"
            >
              {k}: <strong className="font-medium text-[var(--ink-primary)]">{formatAuditValue(v)}</strong>
            </span>
          ))}
        </div>
        {repos.length > 0 && (
          <div className="text-[11px] text-[var(--ink-muted)]">
            {repos.slice(0, 4).map(shortRepo).join(", ")}
            {repos.length > 4 ? ` +${repos.length - 4} more` : ""}
          </div>
        )}
      </div>
    );
  }
  const keys = Array.from(new Set([...Object.keys(before), ...Object.keys(after)]));
  if (keys.length === 0) {
    return <span className="text-[12px] text-[var(--ink-muted)]">—</span>;
  }
  const hasBefore = Object.keys(before).length > 0;
  const hasAfter = Object.keys(after).length > 0;
  return (
    <div className="flex flex-wrap gap-1.5">
      {keys.slice(0, 8).map((k) => (
        <span
          key={k}
          className="rounded border border-[var(--border-hairline)] bg-[var(--bg-canvas)] px-1.5 py-0.5 font-mono text-[11px] text-[var(--ink-secondary)]"
        >
          {k}:{" "}
          {hasBefore && hasAfter ? (
            <>
              <span className="text-[var(--ink-muted)]">{formatAuditValue(before[k])}</span>
              {" → "}
              <strong className="font-medium text-[var(--ink-primary)]">{formatAuditValue(after[k])}</strong>
            </>
          ) : (
            <strong className="font-medium text-[var(--ink-primary)]">
              {formatAuditValue(hasAfter ? after[k] : before[k])}
            </strong>
          )}
        </span>
      ))}
      {keys.length > 8 && (
        <span className="text-[11px] text-[var(--ink-muted)]">+{keys.length - 8} fields</span>
      )}
    </div>
  );
}

export function AutoMergeLogTab({ repos }: { repos: RepoSetting[] }) {
  const [items, setItems] = useState<AutoMergeEventItem[]>([]);
  const [total, setTotal] = useState(0);
  const [page, setPage] = useState(1);
  const [pageSize, setPageSize] = useState(25);
  const [loading, setLoading] = useState(true);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [repoFilter, setRepoFilter] = useState("all");
  const [actionFilter, setActionFilter] = useState("all");
  const reqIdRef = useRef(0);
  const ctrlRef = useRef<AbortController | null>(null);

  const load = useCallback(
    async (targetPage: number, targetSize: number) => {
      ctrlRef.current?.abort();
      const ctrl = new AbortController();
      ctrlRef.current = ctrl;
      const reqId = ++reqIdRef.current;
      setLoading(true);
      setLoadError(null);
      try {
        const offset = Math.max(0, targetPage - 1) * targetSize;
        const sp = new URLSearchParams({ limit: String(targetSize), offset: String(offset) });
        if (repoFilter !== "all") sp.set("repo", repoFilter);
        if (actionFilter !== "all") sp.set("action", actionFilter);
        const res = await apiFetch<{
          total: number;
          has_more: boolean;
          items: AutoMergeEventItem[];
        }>(`/api/auto-merge/events?${sp.toString()}`, { signal: ctrl.signal });
        if (ctrl.signal.aborted || reqId !== reqIdRef.current) return;
        setItems(res.items);
        setTotal(res.total);
      } catch (err) {
        if (isAbortError(err) || ctrl.signal.aborted || reqId !== reqIdRef.current) return;
        setItems([]);
        setTotal(0);
        setLoadError(
          err instanceof ApiError
            ? err.detail
            : "Could not load auto-merge decisions from the server."
        );
      } finally {
        if (ctrlRef.current === ctrl) ctrlRef.current = null;
        if (!ctrl.signal.aborted && reqId === reqIdRef.current) {
          setLoading(false);
        }
      }
    },
    [repoFilter, actionFilter]
  );

  useEffect(() => {
    void load(page, pageSize);
    return () => {
      ctrlRef.current?.abort();
    };
  }, [load, page, pageSize]);

  return (
    <div>
      <TableSectionHeader
        title="Auto-merge log"
        count={total}
        description="Every 5/5 auto-merge evaluation, approval decision, and guardrail block reason."
        actions={
          <button
            type="button"
            onClick={() => void load(page, pageSize)}
            disabled={loading}
            className={buttonSecondaryCls}
          >
            <RefreshCw className={`h-3.5 w-3.5 ${loading ? "animate-spin" : ""}`} />
            Refresh
          </button>
        }
      />

      {loadError && (
        <ErrorBanner
          variant="banner"
          message={loadError}
          onRetry={() => void load(page, pageSize)}
          onDismiss={() => setLoadError(null)}
        />
      )}

      <div className={toolbarCls}>
        <div className="flex flex-wrap items-center gap-2.5">
          <Select
            aria-label="Filter auto-merge events by repository"
            value={repoFilter}
            wrapperClassName="w-[210px]"
            onChange={(e) => {
              setRepoFilter(e.target.value);
              setPage(1);
            }}
          >
            <option value="all">All repositories</option>
            {repos.map((r) => (
              <option key={r.id} value={r.full_name}>
                {shortRepo(r.full_name)}
              </option>
            ))}
          </Select>

          <SegmentedControl
            ariaLabel="Filter auto-merge events by outcome"
            value={actionFilter}
            options={[
              { value: "all", label: "All" },
              { value: "enabled", label: "Enabled" },
              { value: "approved", label: "Approved" },
              { value: "blocked", label: "Blocked" },
              { value: "error", label: "Error" },
            ]}
            onChange={(next) => {
              setActionFilter(next);
              setPage(1);
            }}
          />
        </div>

        <span className="tabular text-[12px] text-[var(--ink-muted)]">
          {total.toLocaleString("en-US")} {total === 1 ? "decision" : "decisions"}
        </span>
      </div>

      {loading && items.length === 0 ? (
        <DashboardSkeleton variant="table" label="Loading auto-merge log" />
      ) : (
        <div className="overflow-x-auto bg-[var(--bg-surface)]">
          <table className="w-full border-collapse text-left text-[13px]">
            <thead>
              <tr className={tableHeaderRowCls}>
                <th className="py-2.5 pl-6 pr-3">When</th>
                <th className="px-3 py-2.5">Pull request</th>
                <th className="px-3 py-2.5">Commit</th>
                <th className="px-3 py-2.5">Decision</th>
                <th className="py-2.5 pl-3 pr-6">Reasons</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[var(--border-hairline)]">
              {items.map((ev) => (
                <tr key={ev.id} className={tableRowHoverCls}>
                  <td
                    className="tabular whitespace-nowrap py-3 pl-6 pr-3 text-[12px] text-[var(--ink-muted)]"
                    title={formatLocalDateTimeFull(ev.created_at)}
                  >
                    {formatLocalDateTime(ev.created_at)}
                  </td>
                  <td className="max-w-[320px] px-3 py-3">
                    <a
                      href={githubPrUrl(ev.repository, ev.pr_number, ev.pr_url)}
                      target="_blank"
                      rel="noreferrer"
                      className="inline-flex items-center gap-1 whitespace-nowrap font-medium text-[var(--ink-primary)] hover:text-[var(--accent-ink)] hover:underline"
                    >
                      <span className="font-mono text-[12px]">{shortRepo(ev.repository)}</span> #{ev.pr_number}
                      <ExternalLink className="h-3 w-3 text-[var(--ink-muted)]" />
                    </a>
                    {ev.pr_title && (
                      <div className="truncate text-[11.5px] text-[var(--ink-muted)]" title={ev.pr_title}>
                        {ev.pr_title}
                      </div>
                    )}
                  </td>
                  <td className="whitespace-nowrap px-3 py-3 font-mono text-[11.5px] text-[var(--ink-muted)]">
                    <a
                      href={githubCommitUrl(ev.repository, ev.head_sha)}
                      target="_blank"
                      rel="noreferrer"
                      className="hover:text-[var(--accent-ink)] hover:underline"
                    >
                      {ev.head_sha.slice(0, 7)}
                    </a>
                  </td>
                  <td className="whitespace-nowrap px-3 py-3">
                    <AutoMergeActionBadge action={ev.action} />
                  </td>
                  <td className="py-3 pl-3 pr-6">
                    {ev.reasons.length === 0 ? (
                      <span className="text-[12px] text-[var(--ink-muted)]">All guardrails passed</span>
                    ) : (
                      <div className="flex flex-wrap gap-1.5">
                        {ev.reasons.map((reason, idx) => (
                          <span
                            key={`${ev.id}-${idx}`}
                            className="rounded border border-[var(--border-hairline)] bg-[var(--bg-canvas)] px-2 py-0.5 font-mono text-[11px] text-[var(--ink-secondary)]"
                          >
                            {reason}
                          </span>
                        ))}
                      </div>
                    )}
                  </td>
                </tr>
              ))}
              {!loading && items.length === 0 && (
                <tr>
                  <td colSpan={5}>
                    <EmptyState
                      title="No auto-merge decisions yet"
                      description="Decisions appear here whenever Bisect evaluates a 5/5 PR on a repository with Approve 5/5 or Auto-merge 5/5 enabled."
                    />
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      )}

      {total > 0 && (
        <Pagination
          page={page}
          pageSize={pageSize}
          total={total}
          pageSizeOptions={[10, 25, 50, 100]}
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

export function AuditLogTab({ refreshKey }: { refreshKey: number }) {
  const [items, setItems] = useState<AdminAuditLogItem[]>([]);
  const [total, setTotal] = useState(0);
  const [page, setPage] = useState(1);
  const [pageSize, setPageSize] = useState(25);
  const [loading, setLoading] = useState(true);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [resourceType, setResourceType] = useState("all");
  const [search, setSearch] = useState("");
  const debouncedSearch = useDebouncedValue(search.trim(), 250);
  const prevDebouncedSearchRef = useRef(debouncedSearch);
  const reqIdRef = useRef(0);
  const ctrlRef = useRef<AbortController | null>(null);

  const load = useCallback(
    async (targetPage: number, targetSize: number) => {
      ctrlRef.current?.abort();
      const ctrl = new AbortController();
      ctrlRef.current = ctrl;
      const reqId = ++reqIdRef.current;
      setLoading(true);
      setLoadError(null);
      try {
        const offset = Math.max(0, targetPage - 1) * targetSize;
        const sp = new URLSearchParams({ limit: String(targetSize), offset: String(offset) });
        if (resourceType !== "all") sp.set("resource_type", resourceType);
        if (debouncedSearch) sp.set("search", debouncedSearch);
        const res = await apiFetch<{
          total: number;
          has_more: boolean;
          items: AdminAuditLogItem[];
        }>(`/api/settings/audit?${sp.toString()}`, { signal: ctrl.signal });
        if (ctrl.signal.aborted || reqId !== reqIdRef.current) return;
        setItems(res.items);
        setTotal(res.total);
      } catch (err) {
        if (isAbortError(err) || ctrl.signal.aborted || reqId !== reqIdRef.current) return;
        setItems([]);
        setTotal(0);
        setLoadError(
          err instanceof ApiError
            ? err.detail
            : "Could not load the admin audit log from the server."
        );
      } finally {
        if (ctrlRef.current === ctrl) ctrlRef.current = null;
        if (!ctrl.signal.aborted && reqId === reqIdRef.current) {
          setLoading(false);
        }
      }
    },
    [resourceType, debouncedSearch]
  );

  useEffect(() => {
    if (prevDebouncedSearchRef.current !== debouncedSearch) {
      prevDebouncedSearchRef.current = debouncedSearch;
      if (page !== 1) {
        setPage(1);
        return;
      }
    }
    void load(page, pageSize);
    return () => {
      ctrlRef.current?.abort();
    };
  }, [load, page, pageSize, refreshKey, debouncedSearch]);

  return (
    <div>
      <TableSectionHeader
        title="Admin audit log"
        count={total}
        description="Chronological record of repository, reviewer, notification, integration, and custom rule changes."
        actions={
          <button
            type="button"
            onClick={() => void load(page, pageSize)}
            disabled={loading}
            className={buttonSecondaryCls}
          >
            <RefreshCw className={`h-3.5 w-3.5 ${loading ? "animate-spin" : ""}`} />
            Refresh
          </button>
        }
      />

      {loadError && (
        <ErrorBanner
          variant="banner"
          message={loadError}
          onRetry={() => void load(page, pageSize)}
          onDismiss={() => setLoadError(null)}
        />
      )}

      <div className={toolbarCls}>
        <div className="flex flex-wrap items-center gap-2.5">
          <SearchInput
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Search actor, repo, or rule…"
            wrapperClassName="w-64 sm:w-72"
          />
          <Select
            aria-label="Filter audit log by area"
            value={resourceType}
            options={AUDIT_RESOURCE_OPTIONS}
            wrapperClassName="w-[180px]"
            onChange={(e) => {
              setResourceType(e.target.value);
              setPage(1);
            }}
          />
        </div>

        <span className="tabular text-[12px] text-[var(--ink-muted)]">
          {total.toLocaleString("en-US")} {total === 1 ? "entry" : "entries"}
        </span>
      </div>

      {loading && items.length === 0 ? (
        <DashboardSkeleton variant="table" label="Loading audit log" />
      ) : (
        <div className="overflow-x-auto bg-[var(--bg-surface)]">
          <table className="w-full border-collapse text-left text-[13px]">
            <thead>
              <tr className={tableHeaderRowCls}>
                <th className="py-2.5 pl-6 pr-3">When</th>
                <th className="px-3 py-2.5">Actor</th>
                <th className="px-3 py-2.5">Action</th>
                <th className="px-3 py-2.5">Target</th>
                <th className="py-2.5 pl-3 pr-6">Changes</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[var(--border-hairline)]">
              {items.map((item) => (
                <tr key={item.id} className={tableRowHoverCls}>
                  <td
                    className="tabular whitespace-nowrap py-3 pl-6 pr-3 text-[12px] text-[var(--ink-muted)]"
                    title={formatLocalDateTimeFull(item.created_at)}
                  >
                    {formatLocalDateTime(item.created_at)}
                  </td>
                  <td className="whitespace-nowrap px-3 py-3 font-mono text-[12px] text-[var(--ink-primary)]">
                    @{item.actor_login}
                  </td>
                  <td className="whitespace-nowrap px-3 py-3">
                    <span className="rounded bg-[var(--bg-subtle)] px-2 py-0.5 text-[11px] font-medium text-[var(--ink-secondary)]">
                      {AUDIT_ACTION_LABELS[item.action] || item.action}
                    </span>
                  </td>
                  <td
                    className="max-w-[240px] truncate px-3 py-3 font-mono text-[12px] text-[var(--ink-secondary)]"
                    title={item.resource_label || undefined}
                  >
                    {item.resource_type === "repo" || item.resource_type === "kb"
                      ? shortRepo(item.resource_label || "")
                      : item.resource_label || item.resource_id || "—"}
                  </td>
                  <td className="py-3 pl-3 pr-6">{renderAuditDiff(item)}</td>
                </tr>
              ))}
              {!loading && items.length === 0 && (
                <tr>
                  <td colSpan={5}>
                    <EmptyState
                      title="No matching admin changes"
                      description="Changes to repositories, review engine, Slack notifications, and custom rules are logged here."
                    />
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      )}

      {total > 0 && (
        <Pagination
          page={page}
          pageSize={pageSize}
          total={total}
          pageSizeOptions={[10, 25, 50, 100]}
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

export function RepoDefaultsDrawer({
  defaults,
  canEdit,
  saving,
  orgLabel,
  onClose,
  onSave,
}: {
  defaults: RepoDefaults;
  canEdit: boolean;
  saving: boolean;
  orgLabel: string;
  onClose: () => void;
  onSave: (next: RepoDefaults) => Promise<void>;
}) {
  const [draft, setDraft] = useState<RepoDefaults>(defaults);
  const [pathsText, setPathsText] = useState(defaults.require_human_paths.join("\n"));
  const [optOutText, setOptOutText] = useState(defaults.opt_out_labels.join(", "));
  const [excludedText, setExcludedText] = useState(defaults.excluded_authors.join(", "));

  useEffect(() => {
    setDraft(defaults);
    setPathsText(defaults.require_human_paths.join("\n"));
    setOptOutText(defaults.opt_out_labels.join(", "));
    setExcludedText(defaults.excluded_authors.join(", "));
  }, [defaults]);

  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") onClose();
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [onClose]);

  const readOnlyCls = !canEdit ? "bg-[var(--bg-canvas)] text-[var(--ink-secondary)]" : "";

  const handleSubmit = async () => {
    if (!canEdit) return;
    await onSave({
      ...draft,
      auto_merge_opt_in_label: draft.auto_merge_opt_in_label?.trim() || null,
      require_human_paths: splitList(pathsText),
      opt_out_labels: splitList(optOutText),
      excluded_authors: splitList(excludedText),
    });
  };

  return (
    <div className="fixed inset-0 z-50 flex justify-end">
      <button
        type="button"
        aria-label="Close new repository defaults panel"
        className="flex-1 bg-black/20"
        onClick={onClose}
      />
      <aside className="flex h-full w-full max-w-lg flex-col border-l border-[var(--border-hairline)] bg-[var(--bg-surface)]">
        <div className="flex items-start justify-between gap-3 border-b border-[var(--border-hairline)] px-6 py-4">
          <div>
            <h2 className="text-[15.5px] font-semibold text-[var(--ink-primary)]">
              New repository defaults
            </h2>
            <p className="mt-0.5 text-[12px] text-[var(--ink-muted)]">
              Applied automatically when new repos sync from GitHub. Existing repositories are unchanged.
            </p>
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
          {!canEdit && (
            <div className="rounded-md border border-[var(--border-hairline)] bg-[var(--bg-subtle)] px-3.5 py-2 text-[12px] text-[var(--ink-secondary)]">
              View only. Only Bisect admins for <code className="font-mono text-[11.5px]">{orgLabel}</code> can update repository defaults.
            </div>
          )}

          {/* Section 1: PR reviews */}
          <section className="space-y-3">
            <div>
              <h3 className="text-[13px] font-semibold text-[var(--ink-primary)]">PR reviews</h3>
              <p className="text-[11.5px] text-[var(--ink-muted)]">
                Controls when Bisect reviews pull requests and how much reasoning effort it uses.
              </p>
            </div>
            <div className="grid grid-cols-2 gap-3">
              <div className="flex h-8 items-center justify-between rounded-md border border-[var(--border-hairline)] bg-[var(--bg-canvas)] px-3">
                <span className="text-[12.5px] font-medium text-[var(--ink-primary)]">Reviews on</span>
                <Switch
                  ariaLabel="Default reviews enabled"
                  checked={draft.reviews_enabled}
                  disabled={!canEdit}
                  onChange={(checked) => setDraft((d) => ({ ...d, reviews_enabled: checked }))}
                />
              </div>
              <div className="flex h-8 items-center justify-between rounded-md border border-[var(--border-hairline)] bg-[var(--bg-canvas)] px-3">
                <span className="text-[12.5px] font-medium text-[var(--ink-primary)]">Review drafts</span>
                <Switch
                  ariaLabel="Default review drafts"
                  checked={draft.review_drafts}
                  disabled={!canEdit}
                  onChange={(checked) => setDraft((d) => ({ ...d, review_drafts: checked }))}
                />
              </div>
            </div>
            <div className="grid grid-cols-2 gap-3">
              <div>
                <label htmlFor="def-trigger" className="mb-1.5 block text-[12px] font-medium text-[var(--ink-primary)]">
                  Trigger
                </label>
                <Select
                  id="def-trigger"
                  value={draft.trigger_mode}
                  options={TRIGGER_OPTIONS}
                  muted={!draft.reviews_enabled}
                  disabled={!canEdit}
                  wrapperClassName="w-full"
                  onChange={(e) =>
                    setDraft((d) => ({ ...d, trigger_mode: e.target.value as RepoDefaults["trigger_mode"] }))
                  }
                />
              </div>
              <div>
                <label htmlFor="def-effort" className="mb-1.5 block text-[12px] font-medium text-[var(--ink-primary)]">
                  Reasoning effort
                </label>
                <Select
                  id="def-effort"
                  value={draft.thinking_level}
                  options={EFFORT_OPTIONS}
                  muted={!draft.reviews_enabled}
                  disabled={!canEdit}
                  wrapperClassName="w-full"
                  onChange={(e) =>
                    setDraft((d) => ({
                      ...d,
                      thinking_level: e.target.value as RepoDefaults["thinking_level"],
                    }))
                  }
                />
              </div>
            </div>
          </section>

          {/* Section 2: 5/5 approval & auto-merge */}
          <section className="space-y-3 border-t border-[var(--border-hairline)] pt-5">
            <div>
              <h3 className="text-[13px] font-semibold text-[var(--ink-primary)]">
                5/5 approval &amp; auto-merge
              </h3>
              <p className="text-[11.5px] text-[var(--ink-muted)]">
                Strict 5/5 approval, merge method, and safety gates. Turning on Every push, Approve on 5/5, or Auto-merge 5/5 enforces a strict 5/5 Bisect Review gate.
              </p>
            </div>
            <div className="space-y-2.5">
              <div className="flex items-center justify-between gap-3 rounded-md border border-[var(--border-hairline)] bg-[var(--bg-canvas)] px-3 py-2.5">
                <div className="min-w-0">
                  <div className="text-[12.5px] font-medium text-[var(--ink-primary)]">Approve on 5/5</div>
                  <p className="text-[11px] text-[var(--ink-muted)]">
                    Posts a GitHub approval on a clean 5/5 passing all guards so engineers can merge manually.
                  </p>
                </div>
                <Switch
                  ariaLabel="Default approve on 5/5 enabled"
                  checked={Boolean(draft.auto_approve_on_5 || draft.auto_merge_enabled)}
                  disabled={!canEdit}
                  onChange={(checked) =>
                    setDraft((d) => ({
                      ...d,
                      auto_approve_on_5: checked,
                      ...(checked ? {} : { auto_merge_enabled: false }),
                    }))
                  }
                />
              </div>
              <div className="flex items-center justify-between gap-3 rounded-md border border-[var(--border-hairline)] bg-[var(--bg-canvas)] px-3 py-2.5">
                <div className="min-w-0">
                  <div className="text-[12.5px] font-medium text-[var(--ink-primary)]">
                    Repo admins only
                  </div>
                  <p className="text-[11px] text-[var(--ink-muted)]">
                    Restrict 5/5 approvals (and auto-merge) to PRs authored by GitHub repository admins; non-admin PRs always require human review.
                  </p>
                </div>
                <Switch
                  ariaLabel="Default restrict 5/5 approval to repository admins only"
                  checked={Boolean(draft.auto_approve_admins_only)}
                  disabled={!canEdit}
                  onChange={(checked) =>
                    setDraft((d) => ({
                      ...d,
                      auto_approve_admins_only: checked,
                    }))
                  }
                />
              </div>
              <div className="flex items-center justify-between gap-3 rounded-md border border-[var(--border-hairline)] bg-[var(--bg-canvas)] px-3 py-2.5">
                <div className="min-w-0">
                  <div className="text-[12.5px] font-medium text-[var(--ink-primary)]">Auto-merge 5/5</div>
                  <p className="text-[11px] text-[var(--ink-muted)]">
                    Auto-approves and enables GitHub auto-merge on a clean 5/5 passing all guards.
                  </p>
                </div>
                <Switch
                  ariaLabel="Default auto-merge 5/5 enabled"
                  checked={draft.auto_merge_enabled}
                  disabled={!canEdit}
                  onChange={(checked) =>
                    setDraft((d) => ({
                      ...d,
                      auto_merge_enabled: checked,
                      auto_approve_on_5: checked
                        ? true
                        : Boolean(d.auto_approve_on_5 || d.auto_merge_enabled),
                    }))
                  }
                />
              </div>
            </div>
            <div>
              <label htmlFor="def-merge-method" className="mb-1.5 block text-[12px] font-medium text-[var(--ink-primary)]">
                Merge method
              </label>
              <Select
                id="def-merge-method"
                value={draft.merge_method}
                options={MERGE_METHOD_OPTIONS}
                muted={!draft.auto_merge_enabled}
                disabled={!canEdit}
                wrapperClassName="w-full"
                onChange={(e) =>
                  setDraft((d) => ({ ...d, merge_method: e.target.value as MergeMethodSetting }))
                }
              />
            </div>
            <div>
              <div className="mb-1.5 flex items-center justify-between">
                <label htmlFor="def-paths" className="text-[12px] font-medium text-[var(--ink-primary)]">
                  Paths requiring human approval
                </label>
                {canEdit && (
                  <button
                    type="button"
                    onClick={() => {
                      const merged = Array.from(new Set([...splitList(pathsText), ...SENSITIVE_PATH_PRESET]));
                      setPathsText(merged.join("\n"));
                    }}
                    className="text-[11.5px] font-medium text-[var(--accent-ink)] hover:underline"
                  >
                    + Add common sensitive paths
                  </button>
                )}
              </div>
              <textarea
                id="def-paths"
                rows={4}
                readOnly={!canEdit}
                value={pathsText}
                onChange={(e) => setPathsText(e.target.value)}
                placeholder={".github/workflows/**\n**/auth/**\n**/billing/**"}
                className={`w-full font-mono ${textareaCls} ${readOnlyCls}`}
              />
            </div>
            <div className="grid grid-cols-2 gap-3">
              <div>
                <label htmlFor="def-opt-in" className="mb-1.5 block text-[12px] font-medium text-[var(--ink-primary)]">
                  Required opt-in label
                </label>
                <input
                  id="def-opt-in"
                  type="text"
                  maxLength={64}
                  readOnly={!canEdit}
                  value={draft.auto_merge_opt_in_label || ""}
                  onChange={(e) => setDraft((d) => ({ ...d, auto_merge_opt_in_label: e.target.value }))}
                  placeholder={canEdit ? "Optional" : "None"}
                  className={`w-full font-mono ${inputCls} ${readOnlyCls}`}
                />
              </div>
              <div>
                <label htmlFor="def-opt-out" className="mb-1.5 block text-[12px] font-medium text-[var(--ink-primary)]">
                  Opt-out labels
                </label>
                <input
                  id="def-opt-out"
                  type="text"
                  readOnly={!canEdit}
                  value={optOutText}
                  onChange={(e) => setOptOutText(e.target.value)}
                  placeholder="do-not-merge, wip"
                  className={`w-full font-mono ${inputCls} ${readOnlyCls}`}
                />
              </div>
            </div>
            <div>
              <label htmlFor="def-excluded" className="mb-1.5 block text-[12px] font-medium text-[var(--ink-primary)]">
                Excluded authors (auto-review modes)
              </label>
              <textarea
                id="def-excluded"
                rows={2}
                readOnly={!canEdit}
                value={excludedText}
                onChange={(e) => setExcludedText(e.target.value)}
                placeholder="dependabot[bot], renovate[bot]"
                className={`w-full font-mono ${textareaCls} ${readOnlyCls}`}
              />
            </div>
          </section>

          {/* Section 3: Knowledge base */}
          <section className="space-y-3 border-t border-[var(--border-hairline)] pt-5">
            <div>
              <h3 className="text-[13px] font-semibold text-[var(--ink-primary)]">Knowledge base</h3>
              <p className="text-[11.5px] text-[var(--ink-muted)]">
                Automatic architecture maps refreshed daily to ground reviews in repo conventions.
              </p>
            </div>
            <div className="grid grid-cols-2 items-end gap-3">
              <div className="flex h-8 items-center justify-between rounded-md border border-[var(--border-hairline)] bg-[var(--bg-canvas)] px-3">
                <span className="text-[12.5px] font-medium text-[var(--ink-primary)]">KB managed</span>
                <Switch
                  ariaLabel="Default knowledge base enabled"
                  checked={draft.kb_enabled}
                  disabled={!canEdit}
                  onChange={(checked) => setDraft((d) => ({ ...d, kb_enabled: checked }))}
                />
              </div>
              <div>
                <label htmlFor="def-kb-tier" className="mb-1.5 block text-[12px] font-medium text-[var(--ink-primary)]">
                  KB tier
                </label>
                <Select
                  id="def-kb-tier"
                  value={normalizeKbTier(draft.kb_tier)}
                  options={KB_TIER_OPTIONS}
                  muted={!draft.kb_enabled}
                  disabled={!canEdit}
                  wrapperClassName="w-full"
                  onChange={(e) => setDraft((d) => ({ ...d, kb_tier: e.target.value as KbTier }))}
                />
              </div>
            </div>
          </section>

          {/* Section 4: Scheduled audits */}
          <section className="space-y-3 border-t border-[var(--border-hairline)] pt-5">
            <div>
              <h3 className="text-[13px] font-semibold text-[var(--ink-primary)]">Scheduled audits</h3>
              <p className="text-[11.5px] text-[var(--ink-muted)]">
                Background Security and CI/Test scans and whether Bisect opens fix PRs automatically.
              </p>
            </div>
            <div className="grid grid-cols-2 gap-3">
              <div>
                <label htmlFor="def-sec-audit" className="mb-1.5 block text-[12px] font-medium text-[var(--ink-primary)]">
                  Security schedule
                </label>
                <Select
                  id="def-sec-audit"
                  value={draft.security_audit_cadence || "off"}
                  options={AUDIT_CADENCE_OPTIONS}
                  muted={(draft.security_audit_cadence || "off") === "off"}
                  disabled={!canEdit}
                  wrapperClassName="w-full"
                  onChange={(e) =>
                    setDraft((d) => ({
                      ...d,
                      security_audit_cadence: e.target.value as AuditCadence,
                    }))
                  }
                />
              </div>
              <div>
                <label htmlFor="def-sec-autofix" className="mb-1.5 block text-[12px] font-medium text-[var(--ink-primary)]">
                  Security Auto-PR
                </label>
                <Select
                  id="def-sec-autofix"
                  value={draft.security_autofix_mode || "manual"}
                  options={AUTOFIX_MODE_OPTIONS}
                  muted={(draft.security_autofix_mode || "manual") === "off"}
                  disabled={!canEdit}
                  wrapperClassName="w-full"
                  onChange={(e) =>
                    setDraft((d) => ({
                      ...d,
                      security_autofix_mode: e.target.value as AutofixMode,
                    }))
                  }
                />
              </div>
              <div>
                <label htmlFor="def-test-audit" className="mb-1.5 block text-[12px] font-medium text-[var(--ink-primary)]">
                  CI/Test schedule
                </label>
                <Select
                  id="def-test-audit"
                  value={draft.test_audit_cadence || "off"}
                  options={AUDIT_CADENCE_OPTIONS}
                  muted={(draft.test_audit_cadence || "off") === "off"}
                  disabled={!canEdit}
                  wrapperClassName="w-full"
                  onChange={(e) =>
                    setDraft((d) => ({
                      ...d,
                      test_audit_cadence: e.target.value as AuditCadence,
                    }))
                  }
                />
              </div>
              <div>
                <label htmlFor="def-test-autofix" className="mb-1.5 block text-[12px] font-medium text-[var(--ink-primary)]">
                  CI/Test Auto-PR
                </label>
                <Select
                  id="def-test-autofix"
                  value={draft.test_autofix_mode || "manual"}
                  options={AUTOFIX_MODE_OPTIONS}
                  muted={(draft.test_autofix_mode || "manual") === "off"}
                  disabled={!canEdit}
                  wrapperClassName="w-full"
                  onChange={(e) =>
                    setDraft((d) => ({
                      ...d,
                      test_autofix_mode: e.target.value as AutofixMode,
                    }))
                  }
                />
              </div>
            </div>
          </section>
        </div>

        <div className="flex items-center justify-end gap-2 border-t border-[var(--border-hairline)] px-6 py-3.5">
          <button type="button" onClick={onClose} className={buttonSecondaryCls}>
            {canEdit ? "Cancel" : "Close"}
          </button>
          {canEdit && (
            <button type="button" disabled={saving} onClick={() => void handleSubmit()} className={buttonPrimaryCls}>
              {saving ? "Saving…" : "Save defaults"}
            </button>
          )}
        </div>
      </aside>
    </div>
  );
}

export function KbRefreshConfirmModal({
  repo,
  todayKbUsd,
  mtdKbUsd,
  defaultModel,
  effectiveBackend,
  submitting,
  onClose,
  onConfirm,
}: {
  repo: RepoSetting;
  todayKbUsd: number | null;
  mtdKbUsd: number | null;
  defaultModel: string;
  effectiveBackend?: ReviewerBackend;
  submitting: boolean;
  onClose: () => void;
  onConfirm: (mode: "incremental" | "full") => Promise<void>;
}) {
  const [mode, setMode] = useState<"incremental" | "full">(repo.kb_indexed ? "incremental" : "full");
  const tier = normalizeKbTier(repo.kb_tier);
  const est = repo.kb_cost_estimate;
  const modelName = est?.review_model || defaultModel || "gemini-4-neon";
  const isCliMode = effectiveBackend === "agy";
  const repoRefCost = mode === "full" ? est?.last_initial_cost_usd : est?.last_refresh_cost_usd;
  const tierRefCost = mode === "full" ? est?.avg_tier_initial_cost_usd : est?.avg_tier_refresh_cost_usd;

  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") onClose();
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [onClose]);

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center p-4">
      <button
        type="button"
        aria-label="Close KB refresh confirmation"
        className="fixed inset-0 bg-black/25"
        onClick={onClose}
      />
      <div
        role="dialog"
        aria-modal="true"
        aria-labelledby="kb-refresh-title"
        className="relative z-10 w-full max-w-md rounded-lg border border-[var(--border-hairline)] bg-[var(--bg-surface)] shadow-lg"
      >
        <div className="flex items-start justify-between border-b border-[var(--border-hairline)] px-5 py-4">
          <div>
            <h2 id="kb-refresh-title" className="text-[15px] font-semibold text-[var(--ink-primary)]">
              {repo.kb_indexed ? "Refresh knowledge base" : "Build knowledge base"}
            </h2>
            <p className="mt-0.5 font-mono text-[12px] text-[var(--ink-muted)]">
              {repo.full_name} · {tier} tier
            </p>
          </div>
          <button
            type="button"
            onClick={onClose}
            className="rounded p-1 text-[var(--ink-muted)] hover:bg-[var(--bg-hover)] hover:text-[var(--ink-primary)]"
            aria-label="Close"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        <div className="space-y-4 px-5 py-4 text-[13px]">
          {repo.kb_indexed ? (
            <div>
              <div className="mb-1.5 text-[12px] font-medium text-[var(--ink-primary)]">Refresh mode</div>
              <SegmentedControl
                ariaLabel="Knowledge base refresh mode"
                value={mode}
                options={[
                  { value: "incremental", label: "Incremental refresh" },
                  { value: "full", label: "Full rebuild" },
                ]}
                onChange={setMode}
              />
              <p className="mt-1.5 text-[11.5px] text-[var(--ink-muted)]">
                {mode === "incremental"
                  ? "Updates only domain docs whose files changed since the last indexed commit."
                  : "Re-partitions the repository and regenerates every domain doc from scratch using the current tier."}
              </p>
            </div>
          ) : (
            <p className="text-[12.5px] text-[var(--ink-secondary)]">
              This repository has no snapshot yet, so queuing a job will run a{" "}
              <strong className="font-medium text-[var(--ink-primary)]">full initial build</strong> using the{" "}
              <code className="font-mono text-[11.5px]">{tier}</code> tier.
            </p>
          )}

          {isCliMode ? (
            <div className="rounded-md border border-[var(--border-hairline)] bg-[var(--bg-canvas)] p-3.5 text-[12px] text-[var(--ink-secondary)]">
              <div className="flex items-start gap-2">
                <Terminal className="mt-0.5 h-4 w-4 shrink-0 text-[var(--ink-secondary)]" />
                <div className="space-y-1.5">
                  <div className="font-semibold text-[var(--ink-primary)]">Immediate CLI run notice</div>
                  <p>
                    Starts a manual KB {mode === "full" ? "full rebuild" : "refresh"} immediately outside the
                    daily{" "}
                    <span className="font-mono text-[11.5px]" title={formatLocalDailyHour(6).utc}>
                      {formatLocalDailyHour(6).local}
                    </span>{" "}
                    schedule.
                    {mode === "full"
                      ? " Full rebuilds rewrite all subsystem docs and consume noticeably more CLI quota than incremental refreshes."
                      : ""}
                  </p>
                  <div className="space-y-0.5 border-t border-[var(--border-hairline)] pt-1.5 text-[11.5px] text-[var(--ink-primary)]">
                    <div>
                      Runs via Antigravity CLI (<code className="font-mono text-[11.5px]">{modelName}</code>) — no API spend unless CLI failover triggers.
                    </div>
                    <div className="text-[var(--ink-secondary)]">
                      Target scope:{" "}
                      {tier === "micro"
                        ? "micro tier (1 doc)"
                        : tier === "monorepo"
                          ? "monorepo tier (15–30 docs)"
                          : "standard tier (3–8 docs)"}
                    </div>
                  </div>
                </div>
              </div>
            </div>
          ) : (
            <div className="rounded-md border border-[#fedf89] bg-[var(--p1-soft)] p-3.5 text-[12px] text-[var(--ink-secondary)]">
              <div className="flex items-start gap-2">
                <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-[var(--p1)]" />
                <div className="space-y-1.5">
                  <div className="font-semibold text-[var(--p1)]">Immediate run notice</div>
                  <p>
                    Starts a manual KB {mode === "full" ? "full rebuild" : "refresh"} on{" "}
                    <code className="font-mono text-[11.5px]">{modelName}</code> immediately outside the daily{" "}
                    <span className="font-mono text-[11.5px]" title={formatLocalDailyHour(6).utc}>
                      {formatLocalDailyHour(6).local}
                    </span>{" "}
                    schedule (not gated by the PR review budget cap).
                    {mode === "full"
                      ? " Full rebuilds rewrite all subsystem docs and consume noticeably more capacity than incremental refreshes."
                      : ""}
                  </p>
                  <div className="tabular space-y-0.5 border-t border-[#fedf89]/80 pt-1.5 text-[11.5px] text-[var(--ink-primary)]">
                    <div>
                      Reference ({mode}):{" "}
                      <strong>
                        {repoRefCost != null
                          ? `${formatUsdCompact(repoRefCost)} (last billed run for this repo)`
                          : tierRefCost != null
                            ? `${formatUsdCompact(tierRefCost)} (org avg for ${tier} tier)`
                            : tier === "micro"
                              ? "No prior billed runs (micro: 1 doc)"
                              : tier === "monorepo"
                                ? "No prior billed runs (monorepo: 15–30 docs)"
                                : "No prior billed runs (standard: 3–8 docs)"}
                      </strong>
                    </div>
                    {(todayKbUsd !== null || mtdKbUsd !== null) && (
                      <div className="text-[var(--ink-secondary)]">
                        Org KB API spend: {formatUsdCompact(todayKbUsd)} today · {formatUsdCompact(mtdKbUsd)} MTD
                      </div>
                    )}
                  </div>
                </div>
              </div>
            </div>
          )}

          {!repo.kb_enabled && (
            <p className="text-[11.5px] text-[var(--ink-muted)]">
              Daily KB refreshes are currently <strong className="font-medium text-[var(--ink-secondary)]">off</strong>{" "}
              for this repo. This queues a one-off job without enabling automatic updates.
            </p>
          )}
        </div>

        <div className="flex items-center justify-end gap-2 border-t border-[var(--border-hairline)] px-5 py-3.5">
          <button type="button" onClick={onClose} className={buttonSecondaryCls}>
            Cancel
          </button>
          <button
            type="button"
            disabled={submitting}
            onClick={() => void onConfirm(mode)}
            className={buttonPrimaryCls}
          >
            {submitting
              ? "Queuing…"
              : mode === "full"
                ? "Queue full rebuild"
                : "Queue refresh"}
          </button>
        </div>
      </div>
    </div>
  );
}

const CREDENTIAL_MODE_OPTIONS: Array<{ value: "login" | "paste"; label: string }> = [
  { value: "login", label: "Sign in with Google" },
  { value: "paste", label: "Paste token file" },
];

const AUTH_METHOD_LABELS: Record<string, string> = {
  google_oauth: "Google OAuth",
  gemini_api_key: "Gemini API key",
  adc: "Application Default Credentials",
};

function backendLabel(backend: ReviewerBackend): string {
  return backend === "agy" ? "Antigravity CLI" : "API Mode";
}

function apiErrorMessage(err: unknown, fallback: string): string {
  return err instanceof ApiError ? err.message : fallback;
}

function extractGoogleVerificationUrl(text: string | null | undefined): string | null {
  if (!text) return null;
  const match = text.match(/https:\/\/accounts\.google\.com\/\S+/);
  if (!match) return null;
  const url = match[0].replace(/[.,);"']+$/, "");
  return url.startsWith("https://accounts.google.com/") ? url : null;
}

function firstErrorLine(text: string): string {
  const first = text.split("\n")[0]?.trim() || text.trim();
  return first.length > 160 ? `${first.slice(0, 157)}…` : first;
}

export function ReviewerBackendTab({
  canEdit,
  onNotice,
  onMutated,
  onForbidden,
}: {
  canEdit: boolean;
  onNotice?: (notice: { kind: "success" | "error"; text: string } | null) => void;
  onMutated?: () => void;
  onForbidden?: (err: unknown) => void;
}) {
  const { deploymentMode } = useAuth();
  const [data, setData] = useState<ReviewerBackendSetting | null>(null);
  const [draft, setDraft] = useState<ReviewerBackend>("agy");
  const [loading, setLoading] = useState(true);
  const [saving, setSaving] = useState(false);
  const [resetting, setResetting] = useState(false);
  const [refreshing, setRefreshing] = useState(false);
  const [providerSyncEpoch, setProviderSyncEpoch] = useState(0);

  const [credMode, setCredMode] = useState<"login" | "paste">("login");
  const [showCredForm, setShowCredForm] = useState(false);
  const [login, setLogin] = useState<AgyLoginState | null>(null);
  const [loginCode, setLoginCode] = useState("");
  const [startingLogin, setStartingLogin] = useState(false);
  const [completingLogin, setCompletingLogin] = useState(false);
  const [credText, setCredText] = useState("");
  const [installingCred, setInstallingCred] = useState(false);
  const [credError, setCredError] = useState<string | null>(null);
  const reqIdRef = useRef(0);

  const load = useCallback(
    async (refresh = false) => {
      const reqId = ++reqIdRef.current;
      setLoading(true);
      try {
        const res = await apiFetch<ReviewerBackendSetting>(
          `/api/settings/reviewer${refresh ? "?refresh=true" : ""}`
        );
        if (reqId !== reqIdRef.current) return;
        setData(res);
        setDraft(res.effective_backend);
        setProviderSyncEpoch((n) => n + 1);
      } catch (err) {
        if (reqId !== reqIdRef.current) return;
        onNotice?.({
          kind: "error",
          text: apiErrorMessage(err, "Could not load reviewer settings."),
        });
      } finally {
        if (reqId === reqIdRef.current) {
          setLoading(false);
        }
      }
    },
    [onNotice]
  );

  const loadLogin = useCallback(async () => {
    if (!canEdit) {
      setLogin(null);
      setShowCredForm(false);
      return;
    }
    try {
      setLogin(await apiFetch<AgyLoginState>("/api/settings/reviewer/agy/login"));
    } catch {
      setLogin(null);
    }
  }, [canEdit]);

  useEffect(() => {
    void load();
  }, [load]);

  useEffect(() => {
    void loadLogin();
  }, [loadLogin]);

  const save = async () => {
    if (!canEdit) return;
    const reqId = ++reqIdRef.current;
    setSaving(true);
    try {
      const res = await apiFetch<ReviewerBackendSetting>("/api/settings/reviewer", {
        method: "PUT",
        body: JSON.stringify({ backend: draft }),
      });
      if (reqId === reqIdRef.current) {
        setData(res);
        setDraft(res.effective_backend);
      }
      onMutated?.();
      onNotice?.({
        kind: "success",
        text: `Switched to ${backendLabel(res.effective_backend)}.`,
      });
    } catch (err) {
      onForbidden?.(err);
      onNotice?.({
        kind: "error",
        text: apiErrorMessage(err, "Could not switch the review engine."),
      });
    } finally {
      setSaving(false);
    }
  };

  const reset = async () => {
    if (!canEdit) return;
    const reqId = ++reqIdRef.current;
    setResetting(true);
    try {
      const res = await apiFetch<ReviewerBackendSetting>("/api/settings/reviewer", {
        method: "DELETE",
      });
      if (reqId === reqIdRef.current) {
        setData(res);
        setDraft(res.effective_backend);
        setProviderSyncEpoch((n) => n + 1);
      }
      onMutated?.();
      onNotice?.({
        kind: "success",
        text: `Reset to server default (${backendLabel(res.effective_backend)}).`,
      });
    } catch (err) {
      onForbidden?.(err);
      onNotice?.({
        kind: "error",
        text: apiErrorMessage(err, "Could not reset the review engine."),
      });
    } finally {
      setResetting(false);
    }
  };

  const refreshStatus = async () => {
    setRefreshing(true);
    try {
      await load(true);
      await loadLogin();
    } finally {
      setRefreshing(false);
    }
  };

  const startLogin = async () => {
    if (!canEdit) return;
    setStartingLogin(true);
    setCredError(null);
    try {
      const res = await apiFetch<AgyLoginState>("/api/settings/reviewer/agy/login/start", {
        method: "POST",
      });
      setLogin(res);
      onMutated?.();
      if (res.active) {
        onNotice?.({
          kind: "success",
          text: "Google sign-in link ready. Open it and paste the code below.",
        });
      }
    } catch (err) {
      onForbidden?.(err);
      onNotice?.({
        kind: "error",
        text: apiErrorMessage(err, "Could not start Google sign-in."),
      });
    } finally {
      setStartingLogin(false);
    }
  };

  const completeLogin = async () => {
    if (!canEdit) return;
    const reqId = ++reqIdRef.current;
    setCompletingLogin(true);
    setCredError(null);
    try {
      const res = await apiFetch<{ completed: boolean; reviewer: ReviewerBackendSetting }>(
        "/api/settings/reviewer/agy/login/complete",
        { method: "POST", body: JSON.stringify({ code: loginCode.trim() }) }
      );
      if (reqId === reqIdRef.current) {
        setData(res.reviewer);
        setDraft(res.reviewer.effective_backend);
      }
      setLogin({ active: false, url: null, started_at: null, expires_at: null });
      setLoginCode("");
      setShowCredForm(false);
      onMutated?.();
      onNotice?.({ kind: "success", text: "Google account connected and verified." });
    } catch (err) {
      onForbidden?.(err);
      const msg = apiErrorMessage(err, "Could not complete Google sign-in.");
      setCredError(msg);
      onNotice?.({
        kind: "error",
        text: firstErrorLine(msg),
      });
      await loadLogin();
    } finally {
      setCompletingLogin(false);
    }
  };

  const cancelLogin = async () => {
    if (!canEdit) return;
    try {
      setLogin(
        await apiFetch<AgyLoginState>("/api/settings/reviewer/agy/login/cancel", { method: "POST" })
      );
      setLoginCode("");
      onMutated?.();
      onNotice?.({ kind: "success", text: "Sign-in cancelled." });
    } catch (err) {
      onForbidden?.(err);
      onNotice?.({
        kind: "error",
        text: apiErrorMessage(err, "Could not cancel sign-in."),
      });
    }
  };

  const installCredential = async () => {
    if (!canEdit) return;
    const reqId = ++reqIdRef.current;
    setInstallingCred(true);
    setCredError(null);
    try {
      const res = await apiFetch<ReviewerBackendSetting>("/api/settings/reviewer/agy/credential", {
        method: "PUT",
        body: JSON.stringify({ credential: credText }),
      });
      if (reqId === reqIdRef.current) {
        setData(res);
      }
      setCredText("");
      setShowCredForm(false);
      onMutated?.();
      onNotice?.({ kind: "success", text: "CLI token verified and installed." });
    } catch (err) {
      onForbidden?.(err);
      const msg = apiErrorMessage(err, "The token was rejected.");
      setCredError(msg);
      onNotice?.({
        kind: "error",
        text: firstErrorLine(msg),
      });
    } finally {
      setInstallingCred(false);
    }
  };

  if (loading && !data) {
    return <RoePageLoader label="Loading reviewer settings" />;
  }

  if (!data || !data.agy) {
    return (
      <PageContainer size="md">
        <ErrorBanner
          variant="card"
          title="Reviewer settings are unavailable"
          message="Could not fetch the active review engine or CLI credential status from the server."
          onRetry={() => void load()}
        />
      </PageContainer>
    );
  }

  const agy = data.agy;
  const cred = data.credential;
  const authMethod = agy.auth_method ? AUTH_METHOD_LABELS[agy.auth_method] || agy.auth_method : null;
  const dirty = draft !== data.effective_backend;
  const agyIneligible = Boolean(agy.available && agy.signed_in && agy.eligible === false);
  const agyReady = Boolean(agy.available && agy.signed_in && agy.eligible !== false);
  const blockSaveAgy = draft === "agy" && !agyReady;
  const verificationUrl =
    agy.verification_url && agy.verification_url.startsWith("https://accounts.google.com/")
      ? agy.verification_url
      : null;
  const quotaPayload = agy.quota?.data ?? agy.quota?.raw ?? agy.quota?.error ?? null;
  const credFormVisible =
    canEdit && (showCredForm || !agyReady || Boolean(login?.active) || Boolean(credError));

  const agyBadge =
    data.effective_backend === "agy"
      ? agyReady
        ? { label: "Active", cls: "bg-emerald-50 text-emerald-700 ring-emerald-200" }
        : { label: "Active · Needs attention", cls: "bg-[var(--p0-soft)] text-[var(--p0)] ring-[#fecdca]" }
      : agyReady
        ? { label: "Ready", cls: "bg-emerald-50 text-emerald-700 ring-emerald-200" }
        : !agy.available
          ? { label: "Not installed", cls: "bg-[var(--p0-soft)] text-[var(--p0)] ring-[#fecdca]" }
          : agyIneligible
            ? { label: "Verification needed", cls: "bg-[var(--p0-soft)] text-[var(--p0)] ring-[#fecdca]" }
            : { label: "Sign-in needed", cls: "bg-[var(--p1-soft)] text-[var(--p1)] ring-[#fedf89]" };

  const apiBadge =
    data.effective_backend === "gemini-api"
      ? { label: "Active", cls: "bg-emerald-50 text-emerald-700 ring-emerald-200" }
      : data.fallback_to_api_available
        ? { label: "Standby backup", cls: "bg-[var(--bg-subtle)] text-[var(--ink-secondary)] ring-[var(--border-hairline)]" }
        : { label: "Available", cls: "bg-[var(--bg-subtle)] text-[var(--ink-secondary)] ring-[var(--border-hairline)]" };

  return (
    <PageContainer size="md">
      {/* Card 1: Review engine chooser */}
      <SectionCard
        title="Choose how Bisect runs AI workloads"
        description="Pick your active execution mode below. Switching takes effect immediately across PR reviews, KB generation, Security & CI/CD audits, Autofix, and PR chat."
        actions={!canEdit ? <ReadOnlyPill label="View only · Admins can switch engines" /> : undefined}
      >
            <div className="grid gap-3.5 sm:grid-cols-2" role="radiogroup" aria-label="Review engine">
              {/* Option A: Antigravity CLI */}
              <button
                type="button"
                role="radio"
                aria-checked={draft === "agy"}
                disabled={!canEdit}
                onClick={() => canEdit && setDraft("agy")}
                className={[
                  "group flex flex-col justify-between rounded-lg border p-4 text-left transition-colors",
                  "focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[var(--accent)]",
                  canEdit ? "cursor-pointer" : "cursor-default",
                  draft === "agy"
                    ? "border-[var(--accent)] bg-[var(--accent-soft)]/35 ring-1 ring-[var(--accent)]/25"
                    : "border-[var(--border-strong)] bg-[var(--bg-surface)] enabled:hover:border-[var(--border-hover)] enabled:hover:bg-[var(--bg-canvas)]/50",
                ].join(" ")}
              >
                <div>
                  <div className="flex items-start justify-between gap-2">
                    <div className="flex items-center gap-2.5">
                      <span
                        aria-hidden="true"
                        className={[
                          "flex h-4 w-4 shrink-0 items-center justify-center rounded-full border transition-colors",
                          draft === "agy"
                            ? "border-[var(--accent)] bg-[var(--accent)] text-white"
                            : "border-[var(--border-strong)] bg-[var(--bg-surface)]",
                        ].join(" ")}
                      >
                        {draft === "agy" && <Check className="h-2.5 w-2.5" strokeWidth={3} />}
                      </span>
                      <div className="flex items-center gap-1.5">
                        <Terminal className="h-4 w-4 text-[var(--ink-secondary)]" />
                        <span className="text-[13.5px] font-semibold text-[var(--ink-primary)]">
                          Antigravity CLI
                        </span>
                      </div>
                    </div>
                    <span
                      className={`inline-flex shrink-0 items-center rounded-full px-2 py-0.5 text-[11px] font-medium ring-1 ${agyBadge.cls}`}
                    >
                      {agyBadge.label}
                    </span>
                  </div>

                  <p className="mt-2 pl-[26px] text-[12.5px] leading-relaxed text-[var(--ink-secondary)]">
                    Routes PR reviews, KB generation, Security &amp; CI/CD audits, Autofix, and PR chat
                    through your flat Antigravity CLI subscription quota.
                  </p>
                </div>

                <ul className="mt-3.5 space-y-1.5 border-t border-[var(--border-hairline)]/80 pl-[26px] pt-3 text-[12px]">
                  <li className="flex items-center gap-1.5">
                    {agyReady ? (
                      <>
                        <CheckCircle2 className="h-3.5 w-3.5 shrink-0 text-emerald-600" />
                        <span className="truncate text-[var(--ink-secondary)]">
                          {agy.email ? `Connected as ${agy.email}` : "Google account connected"}
                        </span>
                      </>
                    ) : (
                      <>
                        <AlertTriangle className="h-3.5 w-3.5 shrink-0 text-[var(--p0)]" />
                        <span className="text-[var(--p0)]">
                          {!agy.available
                            ? "CLI binary not installed on server"
                            : agyIneligible
                              ? "Account needs Google verification below"
                              : "Connect a Google account below to enable"}
                        </span>
                      </>
                    )}
                  </li>
                  <li className="flex items-center gap-1.5">
                    {data.fallback_to_api_available ? (
                      <>
                        <ShieldCheck className="h-3.5 w-3.5 shrink-0 text-emerald-600" />
                        <span className="text-[var(--ink-secondary)]">
                          Automatic API failover on CLI errors
                        </span>
                      </>
                    ) : data.agy_fallback_to_api === false ? (
                      <>
                        <ShieldCheck className="h-3.5 w-3.5 shrink-0 text-[var(--ink-muted)]" />
                        <span className="text-[var(--ink-secondary)]">
                          API failover disabled — all workloads stay on CLI
                        </span>
                      </>
                    ) : (
                      <>
                        <AlertTriangle className="h-3.5 w-3.5 shrink-0 text-amber-600" />
                        <span className="text-[var(--p1)]">
                          No backup API key configured for automatic failover
                        </span>
                      </>
                    )}
                  </li>
                </ul>
              </button>

              {/* Option B: API Mode */}
              <button
                type="button"
                role="radio"
                aria-checked={draft === "gemini-api"}
                disabled={!canEdit}
                onClick={() => canEdit && setDraft("gemini-api")}
                className={[
                  "group flex flex-col justify-between rounded-lg border p-4 text-left transition-colors",
                  "focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[var(--accent)]",
                  canEdit ? "cursor-pointer" : "cursor-default",
                  draft === "gemini-api"
                    ? "border-[var(--accent)] bg-[var(--accent-soft)]/35 ring-1 ring-[var(--accent)]/25"
                    : "border-[var(--border-strong)] bg-[var(--bg-surface)] enabled:hover:border-[var(--border-hover)] enabled:hover:bg-[var(--bg-canvas)]/50",
                ].join(" ")}
              >
                <div>
                  <div className="flex items-start justify-between gap-2">
                    <div className="flex items-center gap-2.5">
                      <span
                        aria-hidden="true"
                        className={[
                          "flex h-4 w-4 shrink-0 items-center justify-center rounded-full border transition-colors",
                          draft === "gemini-api"
                            ? "border-[var(--accent)] bg-[var(--accent)] text-white"
                            : "border-[var(--border-strong)] bg-[var(--bg-surface)]",
                        ].join(" ")}
                      >
                        {draft === "gemini-api" && <Check className="h-2.5 w-2.5" strokeWidth={3} />}
                      </span>
                      <div className="flex items-center gap-1.5">
                        <Cpu className="h-4 w-4 text-[var(--ink-secondary)]" />
                        <span className="text-[13.5px] font-semibold text-[var(--ink-primary)]">
                          API Mode
                        </span>
                      </div>
                    </div>
                    <span
                      className={`inline-flex shrink-0 items-center rounded-full px-2 py-0.5 text-[11px] font-medium ring-1 ${apiBadge.cls}`}
                    >
                      {apiBadge.label}
                    </span>
                  </div>

                  <p className="mt-2 pl-[26px] text-[12.5px] leading-relaxed text-[var(--ink-secondary)]">
                    Routes all PR reviews, KB generation, Security &amp; CI/CD audits, Autofix, and PR chat
                    strictly through your configured LLM API provider (Gemini, Claude, or OpenAI).
                  </p>
                </div>

                <ul className="mt-3.5 space-y-1.5 border-t border-[var(--border-hairline)]/80 pl-[26px] pt-3 text-[12px] text-[var(--ink-secondary)]">
                  <li className="flex items-center gap-1.5">
                    <CheckCircle2 className="h-3.5 w-3.5 shrink-0 text-emerald-600" />
                    <span>Direct API execution — no CLI login or token maintenance</span>
                  </li>
                  <li className="flex items-center gap-1.5">
                    <ShieldCheck className="h-3.5 w-3.5 shrink-0 text-[var(--ink-muted)]" />
                    <span>Enforces daily &amp; monthly USD spend caps</span>
                  </li>
                </ul>
              </button>
            </div>

            {/* Contextual confirmation or quiet status footer */}
            {dirty && canEdit ? (
              blockSaveAgy ? (
                <div className="flex flex-wrap items-center justify-between gap-3 rounded-md border border-[#fecdca] bg-[var(--p0-soft)] px-4 py-3 text-[12px] text-[var(--p0)]">
                  <div className="flex items-start gap-2">
                    <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0" />
                    <div>
                      <span className="font-semibold">Finish CLI setup before switching.</span>{" "}
                      {!agy.available
                        ? "Install the `agy` binary on the server first."
                        : !agy.signed_in
                          ? "Sign in with a Google account in the section below first."
                          : "Complete Google account verification below before switching to Antigravity CLI."}
                    </div>
                  </div>
                  <button
                    type="button"
                    onClick={() => setDraft(data.effective_backend)}
                    className={buttonSecondaryCls}
                  >
                    Cancel
                  </button>
                </div>
              ) : (
                <div className="flex flex-wrap items-center justify-between gap-3 rounded-md border border-[var(--accent)]/35 bg-[var(--accent-soft)]/50 px-4 py-3">
                  <div className="text-[12.5px] text-[var(--ink-primary)]">
                    Ready to switch new runs to{" "}
                    <strong className="font-semibold">{backendLabel(draft)}</strong>.
                    {draft === "agy" && data.fallback_to_api_available
                      ? " Your configured API provider stays ready as an automatic same-run backup."
                      : ""}
                  </div>
                  <div className="flex items-center gap-2">
                    <button
                      type="button"
                      onClick={() => setDraft(data.effective_backend)}
                      disabled={saving}
                      className={buttonSecondaryCls}
                    >
                      Cancel
                    </button>
                    <button
                      type="button"
                      onClick={() => void save()}
                      disabled={saving}
                      className={buttonPrimaryCls}
                    >
                      {saving ? "Switching…" : `Switch to ${backendLabel(draft)}`}
                    </button>
                  </div>
                </div>
              )
            ) : (
              <div className="flex flex-wrap items-center justify-between gap-3 pt-1 text-[12px] text-[var(--ink-muted)]">
                <div className="flex flex-wrap items-center gap-x-2 gap-y-1">
                  <span title={`BISECT_BACKEND=${data.default_backend}`}>
                    Server default:{" "}
                    <strong className="font-medium text-[var(--ink-secondary)]">
                      {backendLabel(data.default_backend)}
                    </strong>
                  </span>
                  <span aria-hidden="true">·</span>
                  <span>
                    {data.override
                      ? `Overridden by @${data.override.updated_by || "unknown"} ${formatRelativeTime(data.override.updated_at)}`
                      : "Following server default"}
                  </span>
                  <span aria-hidden="true">·</span>
                  <Link
                    href="/analytics/usage"
                    className="inline-flex items-center gap-0.5 font-medium text-[var(--accent-ink)] hover:underline"
                  >
                    View usage &amp; quota
                    <ArrowUpRight className="h-3 w-3" />
                  </Link>
                </div>
                {data.override && canEdit && (
                  <button
                    type="button"
                    onClick={() => void reset()}
                    disabled={resetting}
                    className={buttonSecondaryCls}
                  >
                    {resetting ? "Resetting…" : "Reset to server default"}
                  </button>
                )}
              </div>
            )}

            {draft === "agy" && data.auth_scope === "personal" && (
              <div className="flex items-start gap-2 rounded-md border border-[#fecdca] bg-[var(--p0-soft)] px-3.5 py-2.5 text-[12px] text-[var(--p0)]">
                <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0" />
                <span>
                  <strong className="font-semibold">Personal seat scope:</strong> While Antigravity CLI is
                  active, only{" "}
                  {data.allowed_triggers.length
                    ? data.allowed_triggers.map((loginName) => `@${loginName}`).join(", ")
                    : "configured trigger logins"}{" "}
                  can start reviews; everyone else is skipped.
                </span>
              </div>
            )}
        </SectionCard>

        {/* Card 2: Antigravity CLI account */}
        <SectionCard
          title="Antigravity CLI account"
          badge={
            agyReady ? (
              <span className="inline-flex items-center gap-1.5 rounded-full bg-emerald-50 px-2.5 py-0.5 text-[11px] font-medium text-emerald-700 ring-1 ring-emerald-200">
                <span className="h-1.5 w-1.5 rounded-full bg-emerald-500" />
                Connected
              </span>
            ) : agyIneligible ? (
              <span className="inline-flex items-center gap-1.5 rounded-full bg-[var(--p0-soft)] px-2.5 py-0.5 text-[11px] font-medium text-[var(--p0)] ring-1 ring-[#fecdca]">
                <span className="h-1.5 w-1.5 rounded-full bg-[var(--p0)]" />
                Verification required
              </span>
            ) : !agy.available ? (
              <span className="inline-flex items-center gap-1.5 rounded-full bg-[var(--p0-soft)] px-2.5 py-0.5 text-[11px] font-medium text-[var(--p0)] ring-1 ring-[#fecdca]">
                Not installed
              </span>
            ) : (
              <span className="inline-flex items-center gap-1.5 rounded-full bg-[var(--p1-soft)] px-2.5 py-0.5 text-[11px] font-medium text-[var(--p1)] ring-1 ring-[#fedf89]">
                <span className="h-1.5 w-1.5 rounded-full bg-amber-500" />
                Not connected
              </span>
            )
          }
          description="Dedicated Google account holding your Antigravity subscription. Avoid reusing a personal seat that you sign into elsewhere."
          actions={
            <>
              {agy.available && agy.version && (
                <span className="rounded-md bg-[var(--bg-subtle)] px-2 py-1 font-mono text-[11px] text-[var(--ink-muted)]">
                  agy {agy.version}
                </span>
              )}
              <button
                type="button"
                onClick={() => void refreshStatus()}
                disabled={refreshing}
                className={buttonSecondaryCls}
              >
                <RefreshCw className={`h-3.5 w-3.5 ${refreshing ? "animate-spin" : ""}`} />
                Refresh status
              </button>
            </>
          }
        >
            {/* Compact connected account strip */}
            <div className="flex flex-wrap items-center justify-between gap-4 rounded-md border border-[var(--border-hairline)] bg-[var(--bg-canvas)] px-4 py-3">
              <div className="flex flex-wrap items-center gap-x-6 gap-y-2 text-[12.5px]">
                <div>
                  <div className="text-[11px] font-medium text-[var(--ink-muted)]">Account</div>
                  <div className="mt-0.5 font-medium text-[var(--ink-primary)]">
                    {!agy.available
                      ? "CLI unavailable"
                      : agy.signed_in
                        ? agy.email || "Signed in"
                        : "No account connected"}
                  </div>
                </div>
                <div>
                  <div className="text-[11px] font-medium text-[var(--ink-muted)]">Authentication</div>
                  <div className="mt-0.5 text-[var(--ink-secondary)]">
                    {!agy.available || !agy.signed_in
                      ? "—"
                      : agyIneligible
                        ? `${authMethod || "Google OAuth"} · Ineligible`
                        : `${authMethod || "Google OAuth"} · Verified`}
                  </div>
                </div>
                <div
                  title={
                    cred?.path
                      ? `Stored at ${cred.path} (mode 0600)${cred.updated_at ? ` · ${formatLocalDateTimeFull(cred.updated_at)}` : ""}`
                      : undefined
                  }
                >
                  <div className="text-[11px] font-medium text-[var(--ink-muted)]">Server token</div>
                  <div className="mt-0.5 text-[var(--ink-secondary)]">
                    {cred?.installed
                      ? `Installed · updated ${formatRelativeTime(cred.updated_at)}`
                      : "Not installed"}
                  </div>
                </div>
              </div>

              {canEdit && agyReady && !login?.active && (
                <button
                  type="button"
                  onClick={() => setShowCredForm((v) => !v)}
                  className={buttonSecondaryCls}
                >
                  <KeyRound className="h-3.5 w-3.5" />
                  {showCredForm ? "Hide sign-in options" : "Switch account"}
                </button>
              )}
            </div>

            {agy.available && !agy.signed_in && (
              <div className="flex items-start gap-2 rounded-md border border-[#fecdca] bg-[var(--p0-soft)] px-3.5 py-2.5 text-[12px] text-[var(--p0)]">
                <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0" />
                <span>
                  No active Google session{agy.error ? ` (${agy.error})` : ""}.{" "}
                  {data.fallback_to_api_available
                    ? "Runs on Antigravity CLI will automatically fall back to your configured API provider until you sign in below."
                    : "Sign in below so Bisect can run workloads on Antigravity CLI."}
                </span>
              </div>
            )}

            {agyIneligible && (
              <div className="rounded-md border border-[#fecdca] bg-[var(--p0-soft)] p-3.5 text-[12px] text-[var(--p0)]">
                <div className="flex items-start gap-2">
                  <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0" />
                  <div className="min-w-0 flex-1">
                    <div className="font-semibold">
                      Google verification needed{agy.email ? ` for ${agy.email}` : ""}
                    </div>
                    <p className="mt-1 whitespace-pre-wrap break-words text-[11.5px]">
                      {agy.eligibility_error ||
                        "Google rejected this account during quota verification."}
                    </p>
                    {verificationUrl && (
                      <div className="mt-2.5 flex flex-wrap items-center gap-2.5">
                        <a
                          href={verificationUrl}
                          target="_blank"
                          rel="noreferrer"
                          className="inline-flex h-8 items-center gap-1.5 rounded-md bg-[var(--p0)] px-3 text-[12px] font-medium text-white transition-opacity hover:opacity-90"
                        >
                          Verify account in Google
                          <ExternalLink className="h-3.5 w-3.5" />
                        </a>
                        <span className="text-[11.5px] text-[var(--ink-secondary)]">
                          Finish verification in Google, then click <strong>Refresh status</strong>.
                        </span>
                      </div>
                    )}
                  </div>
                </div>
              </div>
            )}

            {credError &&
              (() => {
                const errVerifyUrl = extractGoogleVerificationUrl(credError);
                return (
                  <div className="rounded-md border border-[#fecdca] bg-[var(--p0-soft)] p-3.5 text-[12px] text-[var(--p0)]">
                    <div className="flex items-start justify-between gap-2">
                      <span className="font-semibold">Could not verify credential</span>
                      <button
                        type="button"
                        onClick={() => setCredError(null)}
                        className="text-[11.5px] font-medium underline hover:opacity-80"
                      >
                        Dismiss
                      </button>
                    </div>
                    <p className="mt-1 whitespace-pre-wrap break-words text-[11.5px]">{credError}</p>
                    {errVerifyUrl && (
                      <div className="mt-2.5">
                        <a
                          href={errVerifyUrl}
                          target="_blank"
                          rel="noreferrer"
                          className="inline-flex h-8 items-center gap-1.5 rounded-md bg-[var(--p0)] px-3 text-[12px] font-medium text-white transition-opacity hover:opacity-90"
                        >
                          Verify account in Google
                          <ExternalLink className="h-3.5 w-3.5" />
                        </a>
                      </div>
                    )}
                  </div>
                );
              })()}

            {canEdit ? (
              credFormVisible && (
                <div className="rounded-md border border-[var(--border-hairline)] bg-[var(--bg-canvas)]/60 p-4">
                  <div className="flex flex-wrap items-center justify-between gap-3">
                    <div className="text-[13px] font-semibold text-[var(--ink-primary)]">
                      {agyReady ? "Switch connected account" : "Connect a Google account"}
                    </div>
                    <SegmentedControl
                      ariaLabel="Credential install method"
                      value={credMode}
                      options={CREDENTIAL_MODE_OPTIONS}
                      onChange={(value) => setCredMode(value)}
                    />
                  </div>

                  {credMode === "login" ? (
                    <div className="mt-4">
                      {login?.active && login.url ? (
                        <div className="space-y-4">
                          <div className="rounded-md border border-[var(--border-hairline)] bg-[var(--bg-surface)] p-3.5">
                            <div className="text-[12px] font-semibold text-[var(--ink-primary)]">
                              Step 1. Sign in with your dedicated Google account
                            </div>
                            <p className="mt-0.5 text-[12px] text-[var(--ink-muted)]">
                              Open the sign-in link, approve access, then copy the authorization code or
                              final callback URL shown by Google.
                            </p>
                            <div className="mt-2.5 flex flex-wrap items-center gap-2">
                              <a
                                href={login.url}
                                target="_blank"
                                rel="noreferrer"
                                className={buttonSecondaryCls}
                              >
                                Open Google sign-in
                                <ExternalLink className="h-3.5 w-3.5" />
                              </a>
                              <span className="text-[11.5px] text-[var(--ink-muted)]">
                                Link expires {formatShortTimestamp(login.expires_at)}
                              </span>
                            </div>
                            <div className="mt-2 truncate font-mono text-[11px] text-[var(--ink-muted)]" title={login.url}>
                              {login.url}
                            </div>
                          </div>

                          <div className="rounded-md border border-[var(--border-hairline)] bg-[var(--bg-surface)] p-3.5">
                            <label
                              htmlFor="agy-login-code"
                              className="block text-[12px] font-semibold text-[var(--ink-primary)]"
                            >
                              Step 2. Paste the authorization code or callback URL
                            </label>
                            <input
                              id="agy-login-code"
                              type="text"
                              value={loginCode}
                              onChange={(e) => setLoginCode(e.target.value)}
                              placeholder="4/0A… or http://localhost:…/?code=…"
                              spellCheck={false}
                              className={`mt-2 w-full font-mono ${inputLgCls}`}
                            />
                            <div className="mt-3 flex flex-wrap items-center gap-2">
                              <button
                                type="button"
                                onClick={() => void completeLogin()}
                                disabled={completingLogin || !loginCode.trim()}
                                className={buttonPrimaryCls}
                              >
                                {completingLogin ? "Verifying…" : "Verify & connect"}
                              </button>
                              <button
                                type="button"
                                onClick={() => void cancelLogin()}
                                className={buttonSecondaryCls}
                              >
                                Cancel
                              </button>
                            </div>
                          </div>
                        </div>
                      ) : (
                        <div>
                          <p className="max-w-2xl text-[12.5px] text-[var(--ink-secondary)]">
                            Generates a one-time Google sign-in link on the server. Your current setup stays
                            untouched until the code is verified.
                          </p>
                          <button
                            type="button"
                            onClick={() => void startLogin()}
                            disabled={startingLogin}
                            className={`mt-3 ${buttonPrimaryCls}`}
                          >
                            {startingLogin ? "Generating link…" : "Generate Google sign-in link"}
                          </button>
                        </div>
                      )}
                    </div>
                  ) : (
                    <div className="mt-4">
                      <p className="max-w-2xl text-[12.5px] text-[var(--ink-secondary)]">
                        Paste the JSON contents of <code className="font-mono text-[11.5px]">antigravity-oauth-token</code>{" "}
                        from an already signed-in machine. Bisect verifies the token before replacing the live
                        credential.
                      </p>
                      <textarea
                        value={credText}
                        onChange={(e) => setCredText(e.target.value)}
                        rows={4}
                        spellCheck={false}
                        placeholder={'{"token":"…","auth_method":"consumer","id_token_email":"…"}'}
                        className={`mt-2.5 w-full font-mono ${textareaCls}`}
                      />
                      <button
                        type="button"
                        onClick={() => void installCredential()}
                        disabled={installingCred || !credText.trim()}
                        className={`mt-2.5 ${buttonPrimaryCls}`}
                      >
                        {installingCred ? "Verifying…" : "Verify & install token"}
                      </button>
                    </div>
                  )}
                </div>
              )
            ) : (
              <div>
                <ReadOnlyPill label="View only · Only admins can connect or replace CLI accounts" />
              </div>
            )}

            {quotaPayload !== null && (
              <details className="group rounded-md border border-[var(--border-hairline)] bg-[var(--bg-canvas)]">
                <summary className="flex cursor-pointer list-none items-center justify-between px-3.5 py-2.5 text-[12px] font-medium text-[var(--ink-secondary)] hover:text-[var(--ink-primary)]">
                  <span>Inspect raw CLI quota response</span>
                  <ChevronDown className="h-3.5 w-3.5 text-[var(--ink-muted)] transition-transform group-open:rotate-180" />
                </summary>
                <pre className="max-h-56 overflow-auto whitespace-pre-wrap break-words border-t border-[var(--border-hairline)] px-3.5 py-3 font-mono text-[11.5px] text-[var(--ink-muted)]">
                  {typeof quotaPayload === "string"
                    ? quotaPayload
                    : JSON.stringify(quotaPayload, null, 2)}
                </pre>
              </details>
            )}
        </SectionCard>

        {/* Card 3: Multi-provider API model selection (for API mode & automatic failover) */}
        <ApiProviderSelectorCard
          data={data}
          canEdit={canEdit}
          deploymentMode={deploymentMode}
          syncEpoch={providerSyncEpoch}
          onDataChange={setData}
          onNotice={onNotice}
          onMutated={onMutated}
          onForbidden={onForbidden}
          allowResetToDefaults={false}
          title="API provider & models"
          description="Select the BYOK API provider and models used when running in API mode or automatic failover from Antigravity CLI."
        />
    </PageContainer>
  );
}

const MODEL_ID_PATTERN = /^[A-Za-z0-9][A-Za-z0-9._:/-]{0,63}$/;
const MAX_MODEL_ID_LENGTH = 64;
const CUSTOM_MODEL_OPTION = "__custom__";

const BYOK_KEY_PLACEHOLDERS: Record<LlmProvider, string> = {
  gemini: "AIza…",
  anthropic: "sk-ant-…",
  openai: "sk-…",
};

function resolveSavedProvider(data: ReviewerBackendSetting): LlmProvider {
  if (data.provider) return normalizeLlmProvider(data.provider);
  return inferLlmProvider(data.review_model || data.fast_model, "gemini");
}

function resolveConfiguredProviders(
  data: ReviewerBackendSetting,
  savedProvider: LlmProvider
): Record<LlmProvider, boolean> {
  return {
    gemini:
      data.configured_providers?.gemini ??
      (savedProvider === "gemini" ? Boolean(data.api_key_configured) : false),
    anthropic:
      data.configured_providers?.anthropic ??
      (savedProvider === "anthropic" ? Boolean(data.api_key_configured) : false),
    openai:
      data.configured_providers?.openai ??
      (savedProvider === "openai" ? Boolean(data.api_key_configured) : false),
  };
}

export interface ApiProviderSelectorCardProps {
  data: ReviewerBackendSetting;
  canEdit: boolean;
  deploymentMode: DeploymentMode;
  syncEpoch?: number;
  onDataChange: (next: ReviewerBackendSetting) => void;
  onNotice?: (notice: { kind: "success" | "error"; text: string } | null) => void;
  onMutated?: () => void;
  onForbidden?: (err: unknown) => void;
  onRefresh?: () => Promise<void>;
  refreshing?: boolean;
  allowResetToDefaults?: boolean;
  showProviderCards?: boolean;
  title?: string;
  description?: string;
}

export function ApiProviderSelectorCard({
  data,
  canEdit,
  deploymentMode,
  syncEpoch = 0,
  onDataChange,
  onNotice,
  onMutated,
  onForbidden,
  onRefresh,
  refreshing = false,
  allowResetToDefaults = true,
  showProviderCards = false,
  title = "API provider & models",
  description = "Choose your frontier LLM provider and models for PR reviews, knowledge base synthesis, and scheduled audits.",
}: ApiProviderSelectorCardProps) {
  const presets = useMemo(
    () => resolveProviderPresets(data.available_models),
    [data.available_models]
  );
  const savedProvider = useMemo(() => resolveSavedProvider(data), [data]);
  const configuredProviders = useMemo(
    () => resolveConfiguredProviders(data, savedProvider),
    [data, savedProvider]
  );

  const savedReview = (data.review_model || "").trim();
  const savedFast = (data.fast_model || "").trim();

  const [selectedProvider, setSelectedProvider] = useState<LlmProvider>(savedProvider);
  const [reviewModel, setReviewModel] = useState<string>(
    () => savedReview || presets[savedProvider].review[0] || ""
  );
  const [fastModel, setFastModel] = useState<string>(
    () => savedFast || presets[savedProvider].fast[0] || ""
  );
  const [reviewCustomMode, setReviewCustomMode] = useState<boolean>(
    () => Boolean(savedReview && !presets[savedProvider].review.includes(savedReview))
  );
  const [fastCustomMode, setFastCustomMode] = useState<boolean>(
    () => Boolean(savedFast && !presets[savedProvider].fast.includes(savedFast))
  );
  const [saving, setSaving] = useState(false);
  const [resettingDefaults, setResettingDefaults] = useState(false);
  const [validationError, setValidationError] = useState<string | null>(null);
  const [inlineSavedText, setInlineSavedText] = useState<string | null>(null);
  const savedBannerTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);

  // Per-provider encrypted BYOK API key management state
  const [keyDraft, setKeyDraft] = useState("");
  const [showKeyDraft, setShowKeyDraft] = useState(false);
  const [savingKey, setSavingKey] = useState(false);
  const [testingKey, setTestingKey] = useState(false);
  const [removingKey, setRemovingKey] = useState(false);
  const [keyTestResult, setKeyTestResult] = useState<ProviderKeyTestResponse | null>(null);

  const syncFromSettings = useCallback((next: ReviewerBackendSetting) => {
    const nextPresets = resolveProviderPresets(next.available_models);
    const nextProvider = resolveSavedProvider(next);
    const nextReview = (next.review_model || "").trim() || nextPresets[nextProvider].review[0] || "";
    const nextFast = (next.fast_model || "").trim() || nextPresets[nextProvider].fast[0] || "";
    setSelectedProvider(nextProvider);
    setReviewModel(nextReview);
    setFastModel(nextFast);
    setReviewCustomMode(Boolean(nextReview && !nextPresets[nextProvider].review.includes(nextReview)));
    setFastCustomMode(Boolean(nextFast && !nextPresets[nextProvider].fast.includes(nextFast)));
    setValidationError(null);
    setKeyDraft("");
    setShowKeyDraft(false);
    setKeyTestResult(null);
  }, []);

  const prevSyncEpochRef = useRef(syncEpoch);
  useEffect(() => {
    if (prevSyncEpochRef.current !== syncEpoch) {
      prevSyncEpochRef.current = syncEpoch;
      syncFromSettings(data);
    }
  }, [syncEpoch, data, syncFromSettings]);

  useEffect(() => {
    return () => {
      if (savedBannerTimerRef.current !== null) {
        clearTimeout(savedBannerTimerRef.current);
      }
    };
  }, []);

  const showInlineSaved = useCallback((text: string) => {
    setInlineSavedText(text);
    if (savedBannerTimerRef.current !== null) {
      clearTimeout(savedBannerTimerRef.current);
    }
    savedBannerTimerRef.current = setTimeout(() => {
      setInlineSavedText(null);
      savedBannerTimerRef.current = null;
    }, 4500);
  }, []);

  const handleSelectProvider = (nextProvider: LlmProvider) => {
    if (!canEdit || saving || resettingDefaults || savingKey || testingKey || removingKey) return;
    setSelectedProvider(nextProvider);
    setValidationError(null);
    setInlineSavedText(null);
    setKeyDraft("");
    setShowKeyDraft(false);
    setKeyTestResult(null);
    const nextPresets = presets[nextProvider];
    if (nextProvider === savedProvider) {
      const targetReview = savedReview || nextPresets.review[0] || "";
      const targetFast = savedFast || nextPresets.fast[0] || "";
      setReviewModel(targetReview);
      setFastModel(targetFast);
      setReviewCustomMode(Boolean(targetReview && !nextPresets.review.includes(targetReview)));
      setFastCustomMode(Boolean(targetFast && !nextPresets.fast.includes(targetFast)));
      return;
    }
    if (!reviewModel.trim() || inferModelProvider(reviewModel) !== nextProvider) {
      setReviewModel(nextPresets.review[0] || "");
      setReviewCustomMode(false);
    }
    if (!fastModel.trim() || inferModelProvider(fastModel) !== nextProvider) {
      setFastModel(nextPresets.fast[0] || "");
      setFastCustomMode(false);
    }
  };

  const trimmedReview = reviewModel.trim();
  const trimmedFast = fastModel.trim();
  const activeReviewPresets = presets[selectedProvider].review;
  const activeFastPresets = presets[selectedProvider].fast;
  const isReviewCustom =
    reviewCustomMode || (trimmedReview.length > 0 && !activeReviewPresets.includes(trimmedReview));
  const isFastCustom =
    fastCustomMode || (trimmedFast.length > 0 && !activeFastPresets.includes(trimmedFast));

  const effectiveSavedReview = savedReview || presets[savedProvider].review[0] || "";
  const effectiveSavedFast = savedFast || presets[savedProvider].fast[0] || "";
  const hasChanges =
    selectedProvider !== savedProvider ||
    trimmedReview !== effectiveSavedReview ||
    trimmedFast !== effectiveSavedFast;

  const selectedMeta = LLM_PROVIDER_META[selectedProvider];
  const selectedKeyConfigured = configuredProviders[selectedProvider];
  const savedKeyConfigured = configuredProviders[savedProvider];
  const selectedKeyPreview =
    data.provider_key_previews?.[selectedProvider]?.trim() || null;
  const keyBusy = savingKey || testingKey || removingKey;
  const isSaas = deploymentMode === "saas";

  const providerSegmentOptions = useMemo(
    () =>
      LLM_PROVIDERS.map((providerId) => {
        const meta = LLM_PROVIDER_META[providerId];
        const configured = configuredProviders[providerId];
        return {
          value: providerId,
          label: meta.label,
          title: configured
            ? `${meta.label} — API key configured`
            : `${meta.label} — API key not configured`,
          indicator: (
            <span
              className={`h-1.5 w-1.5 shrink-0 rounded-full ${
                configured ? "bg-emerald-500" : "bg-amber-500"
              }`}
              aria-hidden="true"
            />
          ),
          badge: (
            <span
              className={`rounded-full px-1.5 py-[1px] text-[10px] font-medium leading-tight ${
                configured
                  ? "bg-emerald-50 text-emerald-700 ring-1 ring-emerald-200/80"
                  : "bg-[var(--bg-canvas)] text-[var(--ink-muted)] ring-1 ring-[var(--border-hairline)]"
              }`}
            >
              {configured ? "Key ready" : "No key"}
            </span>
          ),
        };
      }),
    [configuredProviders]
  );

  const reviewSelectOptions = useMemo(
    () => [
      ...activeReviewPresets.map((id, idx) => ({
        value: id,
        label: idx === 0 ? `${id} (Recommended)` : id,
      })),
      { value: CUSTOM_MODEL_OPTION, label: "Custom model ID…" },
    ],
    [activeReviewPresets]
  );

  const fastSelectOptions = useMemo(
    () => [
      ...activeFastPresets.map((id, idx) => ({
        value: id,
        label: idx === 0 ? `${id} (Recommended)` : id,
      })),
      { value: CUSTOM_MODEL_OPTION, label: "Custom model ID…" },
    ],
    [activeFastPresets]
  );

  const handleSave = async () => {
    if (!canEdit || saving || resettingDefaults) return;
    if (!trimmedReview || !trimmedFast) {
      setValidationError("Both review model and fast / triage model identifiers are required.");
      return;
    }
    const candidates = [trimmedReview, trimmedFast];
    if (candidates.some((val) => val.length > MAX_MODEL_ID_LENGTH)) {
      setValidationError(`Model identifiers must be ${MAX_MODEL_ID_LENGTH} characters or fewer.`);
      return;
    }
    if (
      candidates.some(
        (val) =>
          !MODEL_ID_PATTERN.test(val) || val.includes("..") || val.includes("//")
      )
    ) {
      setValidationError(
        "Model identifiers must start with a letter or number, use only letters, numbers, and . _ : / - characters, and not contain '..' or '//'."
      );
      return;
    }

    const prevData = data;
    const optimisticData: ReviewerBackendSetting = {
      ...data,
      provider: selectedProvider,
      review_model: trimmedReview,
      fast_model: trimmedFast,
      api_key_configured: configuredProviders[selectedProvider],
    };

    setValidationError(null);
    setSaving(true);
    onDataChange(optimisticData);

    try {
      const res = await apiFetch<ReviewerBackendSetting>("/api/settings/reviewer", {
        method: "PUT",
        body: JSON.stringify({
          provider: selectedProvider,
          review_model: trimmedReview,
          fast_model: trimmedFast,
        }),
      });
      const reconciled: ReviewerBackendSetting = {
        ...res,
        provider: res.provider ?? selectedProvider,
        review_model: res.review_model ?? trimmedReview,
        fast_model: res.fast_model ?? trimmedFast,
      };
      onDataChange(reconciled);
      syncFromSettings(reconciled);
      const savedMeta = LLM_PROVIDER_META[resolveSavedProvider(reconciled)];
      showInlineSaved(`Saved ${savedMeta.shortLabel}`);
      onNotice?.({
        kind: "success",
        text: `Saved ${savedMeta.label} (${reconciled.review_model} · ${reconciled.fast_model}).`,
      });
      onMutated?.();
    } catch (err) {
      onDataChange(prevData);
      if (err instanceof ApiError && err.status === 403) {
        onForbidden?.(err);
      }
      onNotice?.({
        kind: "error",
        text: apiErrorMessage(err, "Could not save provider and model settings."),
      });
    } finally {
      setSaving(false);
    }
  };

  const handleResetDraft = () => {
    syncFromSettings(data);
    setInlineSavedText(null);
  };

  const handleSaveProviderKey = async () => {
    const trimmed = keyDraft.trim();
    if (!canEdit || !trimmed || keyBusy || saving || resettingDefaults) return;
    setSavingKey(true);
    setKeyTestResult(null);
    try {
      const res = await apiFetch<ProviderKeyUpdateResponse>("/api/settings/provider-key", {
        method: "PUT",
        body: JSON.stringify({
          provider: selectedProvider,
          api_key: trimmed,
        }),
      });
      const nextConfigured = {
        ...configuredProviders,
        [selectedProvider]: res.configured,
      };
      const nextPreviews = {
        ...(data.provider_key_previews || {}),
        [selectedProvider]: res.masked_preview ?? selectedKeyPreview,
      };
      onDataChange({
        ...data,
        configured_providers: nextConfigured,
        provider_key_previews: nextPreviews,
        api_key_configured:
          selectedProvider === savedProvider ? res.configured : data.api_key_configured,
        fallback_to_api_available:
          data.agy_fallback_to_api === false
            ? false
            : Object.values(nextConfigured).some(Boolean),
      });
      setKeyDraft("");
      setShowKeyDraft(false);
      showInlineSaved(`${selectedMeta.shortLabel} key saved`);
      onNotice?.({
        kind: "success",
        text: `Saved encrypted ${selectedMeta.label} API key${
          res.masked_preview ? ` (${res.masked_preview})` : ""
        }.`,
      });
      onMutated?.();
    } catch (err) {
      if (err instanceof ApiError && err.status === 403) {
        onForbidden?.(err);
      }
      onNotice?.({
        kind: "error",
        text: apiErrorMessage(err, `Could not save ${selectedMeta.label} API key.`),
      });
    } finally {
      setSavingKey(false);
    }
  };

  const handleTestProviderKey = async () => {
    const trimmed = keyDraft.trim();
    if (!canEdit || keyBusy || (!trimmed && !selectedKeyConfigured)) return;
    setTestingKey(true);
    setKeyTestResult(null);
    try {
      const res = await apiFetch<ProviderKeyTestResponse>("/api/settings/provider-key/test", {
        method: "POST",
        skipCacheInvalidation: true,
        body: JSON.stringify({
          provider: selectedProvider,
          ...(trimmed ? { api_key: trimmed } : {}),
        }),
      });
      setKeyTestResult(res);
    } catch (err) {
      if (err instanceof ApiError && err.status === 403) {
        onForbidden?.(err);
      }
      setKeyTestResult({
        ok: false,
        detail: apiErrorMessage(err, `Could not test ${selectedMeta.label} API key.`),
      });
    } finally {
      setTestingKey(false);
    }
  };

  const handleRemoveProviderKey = async () => {
    if (!canEdit || keyBusy || saving || resettingDefaults) return;
    setRemovingKey(true);
    setKeyTestResult(null);
    try {
      const res = await apiFetch<ProviderKeyUpdateResponse>(
        `/api/settings/provider-key/${encodeURIComponent(selectedProvider)}`,
        {
          method: "DELETE",
        }
      );
      const nextConfigured = {
        ...configuredProviders,
        [selectedProvider]: res.configured,
      };
      const nextPreviews = {
        ...(data.provider_key_previews || {}),
        [selectedProvider]: null,
      };
      onDataChange({
        ...data,
        configured_providers: nextConfigured,
        provider_key_previews: nextPreviews,
        api_key_configured:
          selectedProvider === savedProvider ? res.configured : data.api_key_configured,
        fallback_to_api_available:
          data.agy_fallback_to_api === false
            ? false
            : Object.values(nextConfigured).some(Boolean),
      });
      setKeyDraft("");
      setShowKeyDraft(false);
      showInlineSaved(`${selectedMeta.shortLabel} key removed`);
      onNotice?.({
        kind: "success",
        text: `Removed stored ${selectedMeta.label} API key.`,
      });
      onMutated?.();
      if (onRefresh) {
        void onRefresh();
      }
    } catch (err) {
      if (err instanceof ApiError && err.status === 403) {
        onForbidden?.(err);
      }
      onNotice?.({
        kind: "error",
        text: apiErrorMessage(err, `Could not remove ${selectedMeta.label} API key.`),
      });
    } finally {
      setRemovingKey(false);
    }
  };

  const handleResetDefaults = async () => {
    if (!canEdit || !allowResetToDefaults || saving || resettingDefaults) return;
    setResettingDefaults(true);
    setValidationError(null);
    setInlineSavedText(null);
    try {
      const res = await apiFetch<ReviewerBackendSetting>("/api/settings/reviewer", {
        method: "DELETE",
      });
      onDataChange(res);
      syncFromSettings(res);
      showInlineSaved("Restored defaults");
      onNotice?.({
        kind: "success",
        text: "Reset provider and models to deployment defaults.",
      });
      onMutated?.();
    } catch (err) {
      if (err instanceof ApiError && err.status === 403) {
        onForbidden?.(err);
      }
      onNotice?.({
        kind: "error",
        text: apiErrorMessage(err, "Could not reset provider and model settings."),
      });
    } finally {
      setResettingDefaults(false);
    }
  };

  return (
    <>
      <SectionCard
        icon={<KeyRound className="h-4 w-4 text-[var(--accent)]" />}
        title={title}
        badge={
          <>
            <ProviderBadge provider={savedProvider} />
            <span
              className={`inline-flex items-center gap-1.5 rounded-full px-2 py-0.5 text-[11px] font-medium ${
                savedKeyConfigured
                  ? "bg-emerald-50 text-emerald-700"
                  : "bg-[var(--p1-soft)] text-[var(--p1)]"
              }`}
            >
              <span
                className={`h-1.5 w-1.5 rounded-full ${
                  savedKeyConfigured ? "bg-emerald-500" : "bg-amber-500"
                }`}
              />
              {savedKeyConfigured ? "Key configured" : "Key required"}
            </span>
          </>
        }
        description={description}
        actions={
          !canEdit || onRefresh ? (
            <>
              {!canEdit && <ReadOnlyPill label="View only · Org admins can edit" />}
              {onRefresh && (
                <button
                  type="button"
                  disabled={refreshing || saving}
                  onClick={() => void onRefresh()}
                  className={buttonSecondaryCls}
                >
                  <RefreshCw className={`h-3.5 w-3.5 ${refreshing ? "animate-spin" : ""}`} />
                  {refreshing ? "Refreshing…" : "Refresh"}
                </button>
              )}
            </>
          ) : undefined
        }
      >
        {/* Provider SegmentedControl */}
          <div className="space-y-2">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <span className="text-[12.5px] font-medium text-[var(--ink-primary)]">
                LLM provider
              </span>
              <span className="inline-flex items-center gap-1 rounded-full bg-[var(--bg-subtle)] px-2 py-0.5 text-[11px] font-medium text-[var(--ink-secondary)]">
                <ShieldCheck className="h-3 w-3 text-[var(--ink-muted)]" />
                Direct BYOK · 0% AI markup
              </span>
            </div>
            <SegmentedControl
              ariaLabel="Select LLM provider"
              value={selectedProvider}
              options={providerSegmentOptions}
              disabled={!canEdit || saving || resettingDefaults}
              className="h-auto flex-wrap gap-0.5"
              onChange={handleSelectProvider}
            />
          </div>

          {/* Selected provider inline encrypted BYOK API key management */}
          <div
            className={`rounded-md border px-4 py-3.5 text-[12.5px] ${
              selectedKeyConfigured
                ? "border-emerald-200/80 bg-emerald-50/35"
                : "border-[#fedf89] bg-[var(--p1-soft)]"
            }`}
          >
            <div className="flex flex-wrap items-start justify-between gap-3">
              <div className="flex items-start gap-2.5">
                {selectedKeyConfigured ? (
                  <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0 text-emerald-600" />
                ) : (
                  <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-[var(--p1)]" />
                )}
                <div>
                  <div className="font-medium text-[var(--ink-primary)]">
                    {selectedMeta.apiLabel} ·{" "}
                    <span className={selectedKeyConfigured ? "text-emerald-700" : "text-[var(--p1)]"}>
                      {selectedKeyConfigured ? "Configured" : "Not configured"}
                    </span>
                  </div>
                  <div className="mt-0.5 text-[11.5px] text-[var(--ink-secondary)]">
                    {selectedKeyPreview ? (
                      <>
                        Encrypted org key stored in database (
                        <code className="font-mono text-[11px] text-[var(--ink-primary)]">
                          {selectedKeyPreview}
                        </code>
                        ). Paste a new key below to rotate it anytime.
                      </>
                    ) : selectedKeyConfigured ? (
                      isSaas ? (
                        "API key is connected for your organization and ready for automated review runs."
                      ) : (
                        <>
                          Detected via <code className="font-mono text-[11px]">{selectedMeta.envVar}</code> in your
                          deployment environment. You can override it with an encrypted key below.
                        </>
                      )
                    ) : isSaas ? (
                      `Paste your ${selectedMeta.label} API key below to enable encrypted BYOK review runs.`
                    ) : (
                      <>
                        Paste your {selectedMeta.label} API key below (encrypted in Postgres) or set{" "}
                        <code className="font-mono text-[11px]">{selectedMeta.envVar}</code> in your server environment.
                      </>
                    )}
                  </div>
                </div>
              </div>
              <span className="shrink-0 rounded bg-[var(--bg-surface)] px-2 py-0.5 font-mono text-[11px] text-[var(--ink-secondary)] ring-1 ring-[var(--border-hairline)]">
                {selectedKeyPreview
                  ? selectedKeyPreview
                  : isSaas
                    ? selectedMeta.shortLabel
                    : selectedMeta.envVar}
              </span>
            </div>

            {canEdit && (
              <div className="mt-3 border-t border-[var(--border-hairline)]/70 pt-3">
                <div className="flex flex-wrap items-center gap-2">
                  <div className="relative min-w-[220px] flex-1">
                    <input
                      id={`provider-key-input-${selectedProvider}`}
                      type={showKeyDraft ? "text" : "password"}
                      autoComplete="off"
                      spellCheck={false}
                      disabled={keyBusy || saving || resettingDefaults}
                      value={keyDraft}
                      onChange={(e) => {
                        setKeyDraft(e.target.value);
                        if (keyTestResult) setKeyTestResult(null);
                      }}
                      placeholder={
                        selectedKeyPreview
                          ? "Paste new key to rotate…"
                          : BYOK_KEY_PLACEHOLDERS[selectedProvider]
                      }
                      aria-label={`${selectedMeta.label} API key`}
                      className={`w-full pr-8 font-mono ${inputCls}`}
                    />
                    <button
                      type="button"
                      disabled={keyBusy}
                      onClick={() => setShowKeyDraft((v) => !v)}
                      aria-label={showKeyDraft ? "Hide API key" : "Show API key"}
                      className="absolute right-1.5 top-1/2 -translate-y-1/2 rounded p-1 text-[var(--ink-muted)] hover:text-[var(--ink-primary)]"
                    >
                      {showKeyDraft ? (
                        <EyeOff className="h-3.5 w-3.5" />
                      ) : (
                        <Eye className="h-3.5 w-3.5" />
                      )}
                    </button>
                  </div>

                  <button
                    type="button"
                    disabled={keyBusy || saving || resettingDefaults || !keyDraft.trim()}
                    onClick={() => void handleSaveProviderKey()}
                    className={buttonPrimaryCls}
                  >
                    {savingKey ? (
                      <>
                        <Loader2 className="h-3.5 w-3.5 animate-spin" />
                        Saving…
                      </>
                    ) : selectedKeyPreview ? (
                      "Rotate key"
                    ) : (
                      "Save key"
                    )}
                  </button>

                  <button
                    type="button"
                    disabled={keyBusy || (!keyDraft.trim() && !selectedKeyConfigured)}
                    onClick={() => void handleTestProviderKey()}
                    className={buttonSecondaryCls}
                  >
                    {testingKey ? (
                      <>
                        <Loader2 className="h-3.5 w-3.5 animate-spin" />
                        Testing…
                      </>
                    ) : (
                      <>
                        <FlaskConical className="h-3.5 w-3.5" />
                        Test key
                      </>
                    )}
                  </button>

                  {(selectedKeyPreview || (isSaas && selectedKeyConfigured)) && (
                    <button
                      type="button"
                      disabled={keyBusy || saving || resettingDefaults}
                      onClick={() => void handleRemoveProviderKey()}
                      className={`${buttonSecondaryCls} hover:border-[#fecdca] hover:bg-[var(--p0-soft)] hover:text-[var(--p0)]`}
                    >
                      {removingKey ? (
                        <>
                          <Loader2 className="h-3.5 w-3.5 animate-spin" />
                          Removing…
                        </>
                      ) : (
                        <>
                          <Trash2 className="h-3.5 w-3.5" />
                          Remove key
                        </>
                      )}
                    </button>
                  )}
                </div>

                {keyTestResult && (
                  <div
                    role={keyTestResult.ok ? "status" : "alert"}
                    className={`mt-2.5 flex items-start gap-2 rounded-md border px-3 py-2 text-[12px] ${
                      keyTestResult.ok
                        ? "border-emerald-200 bg-emerald-50/70 text-emerald-800"
                        : "border-[#fecdca] bg-[var(--p0-soft)] text-[var(--p0)]"
                    }`}
                  >
                    {keyTestResult.ok ? (
                      <CheckCircle2 className="mt-0.5 h-3.5 w-3.5 shrink-0 text-emerald-600" />
                    ) : (
                      <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0" />
                    )}
                    <span>{keyTestResult.detail}</span>
                  </div>
                )}
              </div>
            )}
          </div>

          {/* Smart model preset selectors + custom ID fallback */}
          <div className="grid gap-4 sm:grid-cols-2">
            <div>
              <div className="mb-1.5 flex items-center justify-between gap-2">
                <label
                  htmlFor="settings-review-model-preset"
                  className="text-[12.5px] font-medium text-[var(--ink-primary)]"
                >
                  Review model
                </label>
                <span className="text-[11px] text-[var(--ink-muted)]">Primary reasoning</span>
              </div>
              <Select
                id="settings-review-model-preset"
                size="lg"
                aria-label="Review model preset"
                value={isReviewCustom ? CUSTOM_MODEL_OPTION : reviewModel}
                options={reviewSelectOptions}
                disabled={!canEdit || saving || resettingDefaults}
                wrapperClassName="w-full"
                className="font-mono text-[12px]"
                onChange={(e) => {
                  const nextVal = e.target.value;
                  setValidationError(null);
                  setInlineSavedText(null);
                  if (nextVal === CUSTOM_MODEL_OPTION) {
                    setReviewCustomMode(true);
                  } else {
                    setReviewCustomMode(false);
                    setReviewModel(nextVal);
                  }
                }}
              />
              {isReviewCustom && (
                <input
                  id="settings-review-model"
                  type="text"
                  aria-label="Custom review model identifier"
                  readOnly={!canEdit}
                  value={reviewModel}
                  onChange={(e) => {
                    setReviewModel(e.target.value);
                    if (validationError) setValidationError(null);
                    if (inlineSavedText) setInlineSavedText(null);
                  }}
                  placeholder={`e.g. ${activeReviewPresets[0] || "gemini-4-neon"}`}
                  maxLength={MAX_MODEL_ID_LENGTH}
                  className={`mt-2 w-full font-mono text-[12.5px] ${inputLgCls} ${
                    !canEdit ? "bg-[var(--bg-canvas)] text-[var(--ink-secondary)]" : ""
                  }`}
                />
              )}
              <p className="mt-1.5 text-[11.5px] text-[var(--ink-muted)]">
                Primary reasoning model for PR reviews, security scans, and CI/test audits.
              </p>
            </div>

            <div>
              <div className="mb-1.5 flex items-center justify-between gap-2">
                <label
                  htmlFor="settings-fast-model-preset"
                  className="text-[12.5px] font-medium text-[var(--ink-primary)]"
                >
                  Fast / triage model
                </label>
                <span className="text-[11px] text-[var(--ink-muted)]">Low-latency passes</span>
              </div>
              <Select
                id="settings-fast-model-preset"
                size="lg"
                aria-label="Fast / triage model preset"
                value={isFastCustom ? CUSTOM_MODEL_OPTION : fastModel}
                options={fastSelectOptions}
                disabled={!canEdit || saving || resettingDefaults}
                wrapperClassName="w-full"
                className="font-mono text-[12px]"
                onChange={(e) => {
                  const nextVal = e.target.value;
                  setValidationError(null);
                  setInlineSavedText(null);
                  if (nextVal === CUSTOM_MODEL_OPTION) {
                    setFastCustomMode(true);
                  } else {
                    setFastCustomMode(false);
                    setFastModel(nextVal);
                  }
                }}
              />
              {isFastCustom && (
                <input
                  id="settings-fast-model"
                  type="text"
                  aria-label="Custom fast model identifier"
                  readOnly={!canEdit}
                  value={fastModel}
                  onChange={(e) => {
                    setFastModel(e.target.value);
                    if (validationError) setValidationError(null);
                    if (inlineSavedText) setInlineSavedText(null);
                  }}
                  placeholder={`e.g. ${activeFastPresets[0] || "gemini-4-hydrogen"}`}
                  maxLength={MAX_MODEL_ID_LENGTH}
                  className={`mt-2 w-full font-mono text-[12.5px] ${inputLgCls} ${
                    !canEdit ? "bg-[var(--bg-canvas)] text-[var(--ink-secondary)]" : ""
                  }`}
                />
              )}
              <p className="mt-1.5 text-[11.5px] text-[var(--ink-muted)]">
                Fast model for quick triage, classification, thread replies, and lightweight checks.
              </p>
            </div>
          </div>

          {validationError && (
            <div className="rounded-md border border-[#fecdca] bg-[var(--p0-soft)] px-3.5 py-2 text-[12px] text-[var(--p0)]">
              {validationError}
            </div>
          )}

          {canEdit && (
            <div className="flex flex-wrap items-center justify-between gap-3 border-t border-[var(--border-hairline)] pt-4">
              <div className="flex flex-wrap items-center gap-2">
                <button
                  type="button"
                  disabled={saving || resettingDefaults || !hasChanges}
                  onClick={() => void handleSave()}
                  className={buttonPrimaryCls}
                >
                  {saving ? "Saving…" : "Save provider & models"}
                </button>
                <button
                  type="button"
                  disabled={saving || resettingDefaults || !hasChanges}
                  onClick={handleResetDraft}
                  className={buttonSecondaryCls}
                >
                  Reset
                </button>
                {inlineSavedText && !hasChanges && (
                  <StatusPill kind="success">{inlineSavedText}</StatusPill>
                )}
              </div>

              {allowResetToDefaults && !hasChanges && (
                <button
                  type="button"
                  disabled={saving || resettingDefaults}
                  onClick={() => void handleResetDefaults()}
                  className={buttonSecondaryCls}
                >
                  {resettingDefaults ? "Resetting…" : "Reset to defaults"}
                </button>
              )}
            </div>
          )}
      </SectionCard>

      {showProviderCards && (
        <SectionCard
          title="Provider BYOK key status"
          description={
            isSaas
              ? "Bring your own frontier LLM API keys across Google Gemini, Anthropic Claude, and OpenAI with 0% AI markup."
              : "Check which provider API keys are detected in your server environment. Click any provider to configure its models above."
          }
          actions={
            <span className="inline-flex items-center gap-1 rounded-full bg-[var(--bg-subtle)] px-2 py-0.5 text-[11px] font-medium text-[var(--ink-secondary)]">
              <ShieldCheck className="h-3 w-3 text-[var(--ink-muted)]" />
              {LLM_PROVIDERS.filter((p) => configuredProviders[p]).length} of {LLM_PROVIDERS.length} ready
            </span>
          }
          bodyClassName="p-5"
        >
          <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
            {LLM_PROVIDERS.map((providerId) => {
              const meta = LLM_PROVIDER_META[providerId];
              const configured = configuredProviders[providerId];
              const isSaved = savedProvider === providerId;
              const isSelected = selectedProvider === providerId;
              const providerPresets = presets[providerId];
              const sampleModels = Array.from(
                new Set([providerPresets.review[0], providerPresets.fast[0]].filter(Boolean))
              );

              const cardCls = [
                "flex flex-col justify-between rounded-md border p-3.5 text-left transition-colors",
                isSelected
                  ? "border-[var(--accent)] bg-[var(--accent-soft)]/30 ring-1 ring-[var(--accent)]/20"
                  : configured
                    ? "border-emerald-200/80 bg-emerald-50/20"
                    : "border-[var(--border-hairline)] bg-[var(--bg-canvas)]",
                canEdit && !saving && !resettingDefaults
                  ? "cursor-pointer hover:border-[var(--border-hover)]"
                  : "cursor-default",
              ].join(" ");

              const providerPreview =
                data.provider_key_previews?.[providerId]?.trim() || null;

              const cardContent = (
                <>
                  <div>
                    <div className="flex items-center justify-between gap-2">
                      <span className="text-[13px] font-semibold text-[var(--ink-primary)]">
                        {meta.label}
                      </span>
                      <span
                        className={`inline-flex shrink-0 items-center gap-1 rounded-full px-2 py-0.5 text-[10.5px] font-medium ${
                          configured
                            ? "bg-emerald-50 text-emerald-700 ring-1 ring-emerald-200/80"
                            : "bg-[var(--p1-soft)] text-[var(--p1)] ring-1 ring-[#fedf89]"
                        }`}
                      >
                        <span
                          className={`h-1.5 w-1.5 rounded-full ${
                            configured ? "bg-emerald-500" : "bg-amber-500"
                          }`}
                        />
                        {configured ? "Configured" : "Not configured"}
                      </span>
                    </div>

                    <div className="mt-1.5 flex flex-wrap items-center gap-1.5">
                      {isSaved && (
                        <span className="rounded bg-[var(--bg-surface)] px-1.5 py-0.5 text-[10px] font-medium text-[var(--ink-primary)] ring-1 ring-[var(--border-strong)]">
                          Active
                        </span>
                      )}
                      {isSelected && !isSaved && (
                        <span className="rounded bg-[var(--accent-soft)] px-1.5 py-0.5 text-[10px] font-medium text-[var(--accent-ink)] ring-1 ring-[#fed7aa]">
                          Draft selection
                        </span>
                      )}
                      {sampleModels.map((modelId) => (
                        <span
                          key={modelId}
                          className="rounded bg-[var(--bg-surface)] px-1.5 py-0.5 font-mono text-[10px] text-[var(--ink-muted)] ring-1 ring-[var(--border-hairline)]"
                        >
                          {modelId}
                        </span>
                      ))}
                    </div>

                    <p className="mt-2 text-[11.5px] leading-relaxed text-[var(--ink-secondary)]">
                      {providerPreview
                        ? `Encrypted org key stored (${providerPreview}). Select above to test or rotate.`
                        : isSaas
                          ? configured
                            ? "Connected for your organization and ready for automated PR reviews."
                            : `Select ${meta.shortLabel} above to enter your encrypted BYOK API key.`
                          : configured
                            ? `Key detected via ${meta.envVar} in your deployment environment.`
                            : `Select above to save an encrypted key or set ${meta.envVar} in your server environment.`}
                    </p>
                  </div>

                  <div className="mt-3 flex items-center justify-between border-t border-[var(--border-hairline)]/80 pt-2 text-[11px] text-[var(--ink-muted)]">
                    {providerPreview ? (
                      <code className="font-mono text-[10.5px] text-[var(--ink-secondary)]">
                        {providerPreview}
                      </code>
                    ) : isSaas ? (
                      <span>Encrypted org BYOK</span>
                    ) : (
                      <code className="font-mono text-[10.5px] text-[var(--ink-secondary)]">
                        {meta.envVar}
                      </code>
                    )}
                    {canEdit && (
                      <span className="font-medium text-[var(--accent-ink)]">
                        {isSelected ? "Selected" : "Configure"}
                      </span>
                    )}
                  </div>
                </>
              );

              return canEdit ? (
                <button
                  key={providerId}
                  type="button"
                  disabled={saving || resettingDefaults}
                  onClick={() => handleSelectProvider(providerId)}
                  className={cardCls}
                >
                  {cardContent}
                </button>
              ) : (
                <div key={providerId} className={cardCls}>
                  {cardContent}
                </div>
              );
            })}
          </div>
        </SectionCard>
      )}
    </>
  );
}

export function ModelsAndApiTab({
  canEdit,
  onNotice,
  onMutated,
  onForbidden,
}: {
  canEdit: boolean;
  onNotice?: (notice: { kind: "success" | "error"; text: string } | null) => void;
  onMutated?: () => void;
  onForbidden?: (err: unknown) => void;
}) {
  const { deploymentMode } = useAuth();
  const [data, setData] = useState<ReviewerBackendSetting | null>(null);
  const [loading, setLoading] = useState(true);
  const [refreshing, setRefreshing] = useState(false);
  const [syncEpoch, setSyncEpoch] = useState(0);
  const reqIdRef = useRef(0);

  const load = useCallback(async () => {
    const reqId = ++reqIdRef.current;
    setLoading(true);
    try {
      const res = await apiFetch<ReviewerBackendSetting>("/api/settings/reviewer");
      if (reqId !== reqIdRef.current) return;
      setData(res);
      setSyncEpoch((n) => n + 1);
    } catch (err) {
      if (reqId !== reqIdRef.current) return;
      onNotice?.({
        kind: "error",
        text: apiErrorMessage(err, "Could not load model and API settings."),
      });
    } finally {
      if (reqId === reqIdRef.current) {
        setLoading(false);
      }
    }
  }, [onNotice]);

  useEffect(() => {
    void load();
  }, [load]);

  const handleRefresh = async () => {
    const reqId = ++reqIdRef.current;
    setRefreshing(true);
    try {
      const res = await apiFetch<ReviewerBackendSetting>("/api/settings/reviewer");
      if (reqId !== reqIdRef.current) return;
      setData(res);
      setSyncEpoch((n) => n + 1);
    } catch (err) {
      if (reqId !== reqIdRef.current) return;
      onNotice?.({
        kind: "error",
        text: apiErrorMessage(err, "Could not refresh model and API settings."),
      });
    } finally {
      if (reqId === reqIdRef.current) {
        setRefreshing(false);
      }
    }
  };

  if (loading && !data) {
    return <RoePageLoader label="Loading model and API settings" />;
  }

  if (!data) {
    return (
      <PageContainer size="md">
        <ErrorBanner
          variant="card"
          title="Model and API settings are unavailable"
          message="Verify the API server is reachable and try refreshing."
          onRetry={() => void load()}
        />
      </PageContainer>
    );
  }

  const isSaas = deploymentMode === "saas";

  return (
    <PageContainer size="md">
      <ApiProviderSelectorCard
        data={data}
        canEdit={canEdit}
        deploymentMode={deploymentMode}
        syncEpoch={syncEpoch}
        onDataChange={setData}
        onNotice={onNotice}
        onMutated={onMutated}
        onForbidden={onForbidden}
        onRefresh={handleRefresh}
        refreshing={refreshing}
        allowResetToDefaults={true}
        showProviderCards={true}
      />

      <SectionCard
        title="API spend guardrails (UTC)"
        description="Active cost limits enforced before starting new automated PR review runs."
        actions={
          <Link
            href="/analytics/usage"
            className="inline-flex items-center gap-1 text-[12px] font-medium text-[var(--accent-ink)] hover:underline"
          >
            Usage &amp; budget
            <ArrowUpRight className="h-3.5 w-3.5" />
          </Link>
        }
        bodyClassName="p-0"
        footer={
          isSaas ? (
            "Enforced org-wide across automated API PR reviews. New runs pause automatically when daily or monthly caps are reached."
          ) : (
            <>
              Configured via server budget guardrails (
              <code className="font-mono">BISECT_DAILY_BUDGET_USD</code>,{" "}
              <code className="font-mono">BISECT_MONTHLY_BUDGET_USD</code>,{" "}
              <code className="font-mono">BISECT_MAX_COST_USD_PER_RUN</code>).
            </>
          )
        }
      >
        <div className="grid grid-cols-1 gap-px bg-[var(--border-hairline)] sm:grid-cols-3">
          <div className="bg-[var(--bg-surface)] px-5 py-4">
            <div className="text-[12px] text-[var(--ink-secondary)]">Daily budget (UTC)</div>
            <div className="tabular mt-1 text-[22px] font-semibold tracking-[-0.02em] text-[var(--ink-primary)]">
              {data.daily_budget_usd != null ? formatUsd(data.daily_budget_usd, 2) : "—"}
            </div>
            <div className="mt-0.5 text-[11.5px] text-[var(--ink-muted)]">
              24-hour org-wide API review cap
            </div>
          </div>
          <div className="bg-[var(--bg-surface)] px-5 py-4">
            <div className="text-[12px] text-[var(--ink-secondary)]">Monthly budget (UTC)</div>
            <div className="tabular mt-1 text-[22px] font-semibold tracking-[-0.02em] text-[var(--ink-primary)]">
              {data.monthly_budget_usd != null ? formatUsd(data.monthly_budget_usd, 2) : "—"}
            </div>
            <div className="mt-0.5 text-[11.5px] text-[var(--ink-muted)]">
              Calendar-month API review cap
            </div>
          </div>
          <div className="bg-[var(--bg-surface)] px-5 py-4">
            <div className="text-[12px] text-[var(--ink-secondary)]">Max cost per run</div>
            <div className="tabular mt-1 text-[22px] font-semibold tracking-[-0.02em] text-[var(--ink-primary)]">
              {data.max_cost_usd_per_run != null ? formatUsd(data.max_cost_usd_per_run, 2) : "—"}
            </div>
            <div className="mt-0.5 text-[11.5px] text-[var(--ink-muted)]">
              Hard ceiling per PR review round
            </div>
          </div>
        </div>
      </SectionCard>
    </PageContainer>
  );
}

export function NotificationsTab({
  canEdit,
  onNotice,
  onMutated,
  onForbidden,
}: {
  canEdit: boolean;
  onNotice: (n: { kind: "success" | "error"; text: string } | null) => void;
  onMutated?: () => void;
  onForbidden?: (err: unknown) => void;
}) {
  const [data, setData] = useState<NotificationSetting | null>(null);
  const [loading, setLoading] = useState(true);
  const [webhookInput, setWebhookInput] = useState("");
  const [editingWebhook, setEditingWebhook] = useState(false);
  const [guideOpen, setGuideOpen] = useState<boolean | null>(null);
  const [saving, setSaving] = useState(false);
  const [removing, setRemoving] = useState(false);
  const [testing, setTesting] = useState(false);
  const [sendingDigest, setSendingDigest] = useState(false);
  const [testFeedback, setTestFeedback] = useState<{ kind: "success" | "error"; text: string } | null>(
    null
  );

  const load = useCallback(async () => {
    setLoading(true);
    try {
      const res = await apiFetch<NotificationSetting>("/api/settings/notifications");
      setData(res);
    } catch (err) {
      onNotice({
        kind: "error",
        text: err instanceof ApiError ? err.message : "Failed to load notification settings",
      });
    } finally {
      setLoading(false);
    }
  }, [onNotice]);

  useEffect(() => {
    void load();
  }, [load]);

  const toggleEnabled = async (next: boolean) => {
    if (!canEdit || !data) return;
    setSaving(true);
    try {
      const res = await apiFetch<NotificationSetting>("/api/settings/notifications", {
        method: "PUT",
        body: JSON.stringify({ enabled: next }),
      });
      setData(res);
      onNotice({
        kind: "success",
        text: next ? "Slack alerts enabled" : "Slack alerts paused",
      });
      onMutated?.();
    } catch (err) {
      onForbidden?.(err);
      onNotice({
        kind: "error",
        text: err instanceof ApiError ? err.message : "Failed to update alert toggle",
      });
    } finally {
      setSaving(false);
    }
  };

  const toggleWeeklyDigest = async (next: boolean) => {
    if (!canEdit || !data) return;
    setSaving(true);
    try {
      const res = await apiFetch<NotificationSetting>("/api/settings/notifications", {
        method: "PUT",
        body: JSON.stringify({ weekly_digest_enabled: next }),
      });
      setData(res);
      onNotice({
        kind: "success",
        text: next ? "Weekly PR review digest enabled" : "Weekly PR review digest disabled",
      });
      onMutated?.();
    } catch (err) {
      onForbidden?.(err);
      onNotice({
        kind: "error",
        text: err instanceof ApiError ? err.message : "Failed to update weekly digest toggle",
      });
    } finally {
      setSaving(false);
    }
  };

  const sendWeeklyDigestNow = async () => {
    if (!canEdit) return;
    setSendingDigest(true);
    setTestFeedback(null);
    try {
      const res = await apiFetch<{
        sent: boolean;
        stats?: { merged_prs?: number; review_runs?: number; findings_total?: number };
      }>("/api/settings/notifications/send-digest", { method: "POST" });
      const summary = res.stats
        ? `Weekly PR digest sent (${res.stats.merged_prs ?? 0} merged PRs, ${res.stats.review_runs ?? 0} reviews, ${res.stats.findings_total ?? 0} findings).`
        : "Weekly PR review digest posted to Slack.";
      setTestFeedback({ kind: "success", text: summary });
      onNotice({ kind: "success", text: "Weekly PR review digest sent to Slack" });
      onMutated?.();
    } catch (err) {
      onForbidden?.(err);
      const msg = err instanceof ApiError ? err.message : "Failed to send weekly PR digest";
      setTestFeedback({ kind: "error", text: msg });
      onNotice({ kind: "error", text: msg });
    } finally {
      setSendingDigest(false);
    }
  };

  const saveWebhook = async () => {
    if (!canEdit || !webhookInput.trim()) return;
    setSaving(true);
    setTestFeedback(null);
    try {
      const res = await apiFetch<NotificationSetting>("/api/settings/notifications", {
        method: "PUT",
        body: JSON.stringify({ webhook_url: webhookInput.trim(), enabled: true }),
      });
      setData(res);
      setWebhookInput("");
      setEditingWebhook(false);
      onNotice({ kind: "success", text: "Slack webhook saved and enabled" });
      onMutated?.();
    } catch (err) {
      onForbidden?.(err);
      onNotice({
        kind: "error",
        text: err instanceof ApiError ? err.message : "Invalid Slack webhook URL",
      });
    } finally {
      setSaving(false);
    }
  };

  const removeSavedWebhook = async () => {
    if (!canEdit) return;
    setRemoving(true);
    setTestFeedback(null);
    try {
      const res = await apiFetch<NotificationSetting>("/api/settings/notifications/webhook", {
        method: "DELETE",
      });
      setData(res);
      setEditingWebhook(false);
      onNotice({ kind: "success", text: "Saved Slack webhook removed" });
      onMutated?.();
    } catch (err) {
      onForbidden?.(err);
      onNotice({
        kind: "error",
        text: err instanceof ApiError ? err.message : "Failed to remove saved webhook",
      });
    } finally {
      setRemoving(false);
    }
  };

  const sendTestAlert = async () => {
    if (!canEdit) return;
    setTesting(true);
    setTestFeedback(null);
    try {
      const payload = webhookInput.trim() ? { webhook_url: webhookInput.trim() } : {};
      const res = await apiFetch<{ ok: boolean; delivery_method: string; detail: string }>(
        "/api/settings/notifications/test",
        {
          method: "POST",
          skipCacheInvalidation: true,
          body: JSON.stringify(payload),
        }
      );
      setTestFeedback({ kind: "success", text: res.detail });
      onNotice({ kind: "success", text: "Test alert sent to Slack" });
      onMutated?.();
    } catch (err) {
      onForbidden?.(err);
      const msg = err instanceof ApiError ? err.message : "Failed to send test Slack alert";
      setTestFeedback({ kind: "error", text: msg });
      onNotice({ kind: "error", text: msg });
    } finally {
      setTesting(false);
    }
  };

  if (loading && !data) {
    return <RoePageLoader label="Loading notification settings" />;
  }

  if (!data) {
    return (
      <PageContainer size="md">
        <ErrorBanner
          variant="card"
          title="Notification settings are unavailable"
          message="Could not load Slack notification settings from the server."
          onRetry={() => void load()}
        />
      </PageContainer>
    );
  }

  const weekly = formatLocalWeeklySchedule(data.audit_weekday_utc, data.audit_hour_utc);
  const configured = data.effective_source !== "none";
  const statusBadge = !configured
    ? { label: "Not configured", cls: "bg-[var(--bg-subtle)] text-[var(--ink-secondary)] ring-[var(--border-hairline)]", dot: "bg-[var(--border-hover)]" }
    : data.enabled
      ? { label: "Active", cls: "bg-emerald-50 text-emerald-700 ring-emerald-200", dot: "bg-emerald-500" }
      : { label: "Paused", cls: "bg-[var(--p1-soft)] text-[var(--p1)] ring-[#fedf89]", dot: "bg-amber-500" };

  const sourceLabel =
    data.effective_source === "settings_webhook"
      ? "Saved webhook"
      : data.effective_source === "env_webhook"
        ? "Server environment webhook"
        : data.effective_source === "env_bot"
          ? `Slack Bot (${data.bot_channel || "channel"})`
          : "None configured";

  const busy = saving || removing || testing || sendingDigest;
  const canTest = canEdit && (Boolean(webhookInput.trim()) || configured);
  const showWebhookEditor = canEdit && (!configured || data.decrypt_error || editingWebhook);
  const isGuideOpen = guideOpen ?? !configured;

  return (
    <PageContainer size="md">
      <SectionCard
        icon={<Bell className="h-4 w-4 text-[var(--ink-secondary)]" />}
        title="OnCall Slack alerts & weekly digest"
        badge={
          <span
            className={`inline-flex items-center gap-1.5 rounded-full px-2.5 py-0.5 text-[11px] font-medium ring-1 ${statusBadge.cls}`}
          >
            <span className={`h-1.5 w-1.5 rounded-full ${statusBadge.dot}`} />
            {statusBadge.label}
          </span>
        }
        description={
          <>
            Posts immediate alerts when daily Security scans discover new P0/P1 findings, plus a{" "}
            {weekly.weekday} health digest at{" "}
            <span className="font-medium text-[var(--ink-secondary)]" title={weekly.utc}>
              {weekly.time}
            </span>{" "}
            covering open Security and CI/Test items.
          </>
        }
        actions={
          <div className="flex items-center gap-2.5">
            <span className="text-[12px] font-medium text-[var(--ink-secondary)]">
              {data.enabled ? "Alerts on" : "Paused"}
            </span>
            <Switch
              checked={data.enabled}
              disabled={!canEdit || busy}
              ariaLabel="Enable OnCall Slack alerts"
              onChange={(v) => void toggleEnabled(v)}
            />
          </div>
        }
      >
            <div className="grid gap-4 rounded-md border border-[var(--border-hairline)] bg-[var(--bg-canvas)] px-4 py-3 text-[12.5px] sm:grid-cols-3">
              <div>
                <div className="text-[11px] font-medium text-[var(--ink-muted)]">Destination</div>
                <div className="mt-0.5 break-all font-mono text-[12px] text-[var(--ink-primary)]">
                  {data.webhook_masked
                    ? data.webhook_masked
                    : data.bot_configured
                      ? `Slack Bot → ${data.bot_channel}`
                      : "None configured"}
                </div>
                <div className="mt-0.5 text-[11px] text-[var(--ink-muted)]">{sourceLabel}</div>
              </div>
              <div>
                <div className="text-[11px] font-medium text-[var(--ink-muted)]">Delivery schedule</div>
                <div className="mt-0.5 text-[var(--ink-primary)]" title={weekly.utc}>
                  Instant new P0/P1
                </div>
                <div className="mt-0.5 text-[11.5px] text-[var(--ink-muted)]" title={weekly.utc}>
                  Digest every {weekly.weekday} at {weekly.time}
                </div>
              </div>
              <div>
                <div className="text-[11px] font-medium text-[var(--ink-muted)]">Last updated</div>
                <div
                  className="mt-0.5 text-[var(--ink-primary)]"
                  title={formatLocalDateTimeFull(data.updated_at)}
                >
                  {data.updated_at
                    ? `${formatRelativeTime(data.updated_at)}${data.updated_by ? ` by @${data.updated_by}` : ""}`
                    : data.env_webhook_configured || data.bot_configured
                      ? "Server environment"
                      : "Never"}
                </div>
              </div>
            </div>

            <div className="flex flex-wrap items-center justify-between gap-3 rounded-md border border-[var(--border-hairline)] bg-[var(--bg-canvas)] px-4 py-3">
              <div className="min-w-0 max-w-xl">
                <div className="text-[12.5px] font-semibold text-[var(--ink-primary)]">
                  Weekly PR review digest
                </div>
                <p className="mt-0.5 text-[11.5px] text-[var(--ink-muted)]">
                  Sends an opt-in 7-day PR review summary (rounds, 5/5 pass rate, P0/P1 findings caught, and top repos) every Monday to your Slack channel.
                </p>
              </div>
              <div className="flex items-center gap-3">
                {canEdit && configured && (
                  <button
                    type="button"
                    disabled={busy}
                    onClick={() => void sendWeeklyDigestNow()}
                    className={buttonSecondaryCls}
                  >
                    <Send className="h-3.5 w-3.5" />
                    {sendingDigest ? "Sending…" : "Send digest now"}
                  </button>
                )}
                <Switch
                  checked={Boolean(data.weekly_digest_enabled)}
                  disabled={!canEdit || busy}
                  ariaLabel="Enable weekly PR review digest"
                  onChange={(v) => void toggleWeeklyDigest(v)}
                />
              </div>
            </div>

            {data.decrypt_error && (
              <div className="flex items-start gap-2 rounded-md border border-[#fecdca] bg-[var(--p0-soft)] px-3.5 py-2.5 text-[12px] text-[var(--p0)]">
                <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0" />
                <span>
                  The saved Slack webhook could not be decrypted (for example after rotating{" "}
                  <code className="font-mono text-[11.5px]">BISECT_SESSION_SECRET</code>). Paste a
                  fresh webhook URL below to restore delivery.
                </span>
              </div>
            )}

            {canEdit ? (
              showWebhookEditor ? (
                <div className="rounded-md border border-[var(--border-hairline)] bg-[var(--bg-canvas)]/60 p-4 space-y-3">
                  <div>
                    <label
                      htmlFor="slack-webhook-input"
                      className="block text-[12.5px] font-semibold text-[var(--ink-primary)]"
                    >
                      {data.has_saved_webhook
                        ? "Replace Slack Incoming Webhook URL"
                        : "Connect a Slack Incoming Webhook URL"}
                    </label>
                    <p className="mt-0.5 text-[12px] text-[var(--ink-muted)]">
                      Supports <code className="font-mono text-[11.5px]">https://hooks.slack.com/services/…</code>{" "}
                      or Slack Workflow <code className="font-mono text-[11.5px]">/triggers/…</code> URLs.
                      Stored encrypted at rest and never shown again.
                    </p>
                    <input
                      id="slack-webhook-input"
                      type="password"
                      autoComplete="off"
                      spellCheck={false}
                      value={webhookInput}
                      onChange={(e) => setWebhookInput(e.target.value)}
                      placeholder="https://hooks.slack.com/services/T…/B…/…"
                      className={`mt-2 w-full font-mono ${inputLgCls}`}
                    />
                  </div>

                  <div className="flex flex-wrap items-center gap-2">
                    <button
                      type="button"
                      disabled={busy || !webhookInput.trim()}
                      onClick={() => void saveWebhook()}
                      className={buttonPrimaryCls}
                    >
                      {saving
                        ? "Saving…"
                        : data.has_saved_webhook
                          ? "Save new webhook"
                          : "Save & enable alerts"}
                    </button>
                    <button
                      type="button"
                      disabled={busy || !canTest}
                      onClick={() => void sendTestAlert()}
                      className={buttonSecondaryCls}
                    >
                      <Send className="h-3.5 w-3.5" />
                      {testing
                        ? "Sending…"
                        : webhookInput.trim()
                          ? "Test pasted URL"
                          : "Send test alert"}
                    </button>
                    {editingWebhook && configured && (
                      <button
                        type="button"
                        disabled={busy}
                        onClick={() => {
                          setEditingWebhook(false);
                          setWebhookInput("");
                        }}
                        className={buttonSecondaryCls}
                      >
                        Cancel
                      </button>
                    )}
                  </div>
                </div>
              ) : (
                <div className="flex flex-wrap items-center gap-2">
                  <button
                    type="button"
                    disabled={busy || !canTest}
                    onClick={() => void sendTestAlert()}
                    className={buttonPrimaryCls}
                  >
                    <Send className="h-3.5 w-3.5" />
                    {testing ? "Sending…" : "Send test alert"}
                  </button>
                  <button
                    type="button"
                    disabled={busy}
                    onClick={() => setEditingWebhook(true)}
                    className={buttonSecondaryCls}
                  >
                    {data.has_saved_webhook ? "Replace webhook" : "Override with custom webhook"}
                  </button>
                  {data.has_saved_webhook && (
                    <button
                      type="button"
                      disabled={busy}
                      onClick={() => void removeSavedWebhook()}
                      className={`${buttonSecondaryCls} enabled:hover:border-[#fecdca] enabled:hover:bg-[var(--p0-soft)] enabled:hover:text-[var(--p0)]`}
                    >
                      <Trash2 className="h-3.5 w-3.5" />
                      {removing ? "Removing…" : "Remove webhook"}
                    </button>
                  )}
                </div>
              )
            ) : (
              <div>
                <ReadOnlyPill label="View only · Only org admins can edit notification settings" />
              </div>
            )}

            {testFeedback && (
              <div
                role={testFeedback.kind === "error" ? "alert" : "status"}
                className={`rounded-md border px-3.5 py-2.5 text-[12px] ${
                  testFeedback.kind === "success"
                    ? "border-emerald-200 bg-emerald-50 text-emerald-800"
                    : "border-[#fecdca] bg-[var(--p0-soft)] text-[var(--p0)]"
                }`}
              >
                {testFeedback.text}
              </div>
            )}
        </SectionCard>

        <SectionCard bodyClassName="p-0">
          <button
            type="button"
            aria-expanded={isGuideOpen}
            onClick={() => setGuideOpen(!isGuideOpen)}
            className="flex w-full cursor-pointer items-center justify-between px-5 py-3.5 text-left text-[13px] font-semibold text-[var(--ink-primary)] transition-colors hover:bg-[var(--bg-canvas)]/50"
          >
            <span>How to create a Slack Incoming Webhook</span>
            <ChevronDown
              className={`h-4 w-4 text-[var(--ink-muted)] transition-transform ${
                isGuideOpen ? "rotate-180" : ""
              }`}
            />
          </button>
          {isGuideOpen && (
            <ol className="list-decimal space-y-2 border-t border-[var(--border-hairline)] px-10 py-4 text-[12.5px] leading-relaxed text-[var(--ink-secondary)]">
              <li>
                Open{" "}
                <a
                  href="https://api.slack.com/apps"
                  target="_blank"
                  rel="noreferrer"
                  className="inline-flex items-center gap-0.5 font-medium text-[var(--accent-ink)] hover:underline"
                >
                  api.slack.com/apps
                  <ExternalLink className="h-3 w-3" />
                </a>{" "}
                and click{" "}
                <strong className="font-medium text-[var(--ink-primary)]">
                  Create New App → From scratch
                </strong>
                .
              </li>
              <li>
                In the left sidebar, open{" "}
                <strong className="font-medium text-[var(--ink-primary)]">Incoming Webhooks</strong>,
                turn it on, and click{" "}
                <strong className="font-medium text-[var(--ink-primary)]">
                  Add New Webhook to Workspace
                </strong>
                .
              </li>
              <li>
                Pick your OnCall channel, authorize the app, paste the{" "}
                <code className="font-mono text-[11.5px]">https://hooks.slack.com/services/…</code> URL
                above, and click{" "}
                <strong className="font-medium text-[var(--ink-primary)]">Send test alert</strong>.
              </li>
            </ol>
          )}
        </SectionCard>
    </PageContainer>
  );
}

export function LinearIntegrationsTab({
  canEdit,
  onNotice,
  onMutated,
  onForbidden,
}: {
  canEdit: boolean;
  onNotice: (n: { kind: "success" | "error"; text: string } | null) => void;
  onMutated: () => void;
  onForbidden: (err: unknown) => void;
}) {
  const [info, setInfo] = useState<LinearSettingsInfo | null>(null);
  const [loading, setLoading] = useState(true);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [enabled, setEnabled] = useState(false);
  const [apiKeyInput, setApiKeyInput] = useState("");
  const [prefixesInput, setPrefixesInput] = useState("");
  const [saving, setSaving] = useState(false);
  const [testing, setTesting] = useState(false);
  const [clearing, setClearing] = useState(false);
  const [testResult, setTestResult] = useState<string | null>(null);
  const [incInfo, setIncInfo] = useState<IncidentSettingsInfo | null>(null);
  const [recentIncidents, setRecentIncidents] = useState<IncidentEventItem[]>([]);
  const [sentrySecretInput, setSentrySecretInput] = useState("");
  const [datadogSecretInput, setDatadogSecretInput] = useState("");
  const [savingIncidents, setSavingIncidents] = useState(false);

  const load = useCallback(async () => {
    setLoading(true);
    setLoadError(null);
    try {
      const [data, inc, incList] = await Promise.all([
        apiFetch<LinearSettingsInfo>("/api/settings/integrations/linear"),
        apiFetch<IncidentSettingsInfo>("/api/settings/integrations/incidents").catch(() => null),
        apiFetch<{ items: IncidentEventItem[] }>("/api/incidents?limit=10").catch(() => ({ items: [] })),
      ]);
      setInfo(data);
      setEnabled(data.enabled);
      setPrefixesInput((data.team_prefixes || []).join(", "));
      setIncInfo(inc);
      setRecentIncidents(incList.items || []);
    } catch (err) {
      setInfo(null);
      setLoadError(
        err instanceof ApiError
          ? err.detail
          : "Could not load integration settings from the server."
      );
    } finally {
      setLoading(false);
    }
  }, []);

  const handleSaveIncidents = async () => {
    if (!canEdit || savingIncidents) return;
    const payload: Record<string, string> = {};
    if (sentrySecretInput.trim()) payload.sentry_secret = sentrySecretInput.trim();
    if (datadogSecretInput.trim()) payload.datadog_secret = datadogSecretInput.trim();
    if (Object.keys(payload).length === 0) return;
    setSavingIncidents(true);
    onNotice(null);
    try {
      const updated = await apiFetch<IncidentSettingsInfo>("/api/settings/integrations/incidents", {
        method: "PUT",
        body: JSON.stringify(payload),
      });
      setIncInfo(updated);
      setSentrySecretInput("");
      setDatadogSecretInput("");
      onNotice({ kind: "success", text: "Incident webhook secret(s) saved" });
      onMutated();
    } catch (err) {
      onForbidden(err);
      onNotice({
        kind: "error",
        text: err instanceof ApiError ? err.detail : "Could not save incident webhook secrets.",
      });
    } finally {
      setSavingIncidents(false);
    }
  };

  const handleClearIncidentSecret = async (provider: "sentry" | "datadog") => {
    if (!canEdit || savingIncidents) return;
    setSavingIncidents(true);
    onNotice(null);
    try {
      const updated = await apiFetch<IncidentSettingsInfo>(
        `/api/settings/integrations/incidents/${provider}`,
        { method: "DELETE" }
      );
      setIncInfo(updated);
      onNotice({ kind: "success", text: `Cleared saved ${provider} webhook secret` });
      onMutated();
    } catch (err) {
      onForbidden(err);
      onNotice({
        kind: "error",
        text: err instanceof ApiError ? err.detail : `Could not clear ${provider} secret.`,
      });
    } finally {
      setSavingIncidents(false);
    }
  };

  useEffect(() => {
    void load();
  }, [load]);

  const handleSave = async () => {
    if (!canEdit || saving) return;
    setSaving(true);
    setTestResult(null);
    onNotice(null);
    try {
      const payload: Record<string, unknown> = {
        enabled,
        team_prefixes: splitList(prefixesInput).map((p) => p.toUpperCase()),
      };
      if (apiKeyInput.trim()) {
        payload.api_key = apiKeyInput.trim();
      }
      const data = await apiFetch<LinearSettingsInfo>("/api/settings/integrations/linear", {
        method: "PUT",
        body: JSON.stringify(payload),
      });
      setInfo(data);
      setApiKeyInput("");
      setPrefixesInput((data.team_prefixes || []).join(", "));
      onNotice({ kind: "success", text: "Linear integration saved" });
      onMutated();
    } catch (err) {
      onForbidden(err);
      onNotice({
        kind: "error",
        text: err instanceof ApiError ? err.detail : "Could not save Linear integration.",
      });
    } finally {
      setSaving(false);
    }
  };

  const handleTest = async () => {
    if (!canEdit || testing) return;
    setTesting(true);
    setTestResult(null);
    onNotice(null);
    try {
      const res = await apiFetch<{ ok: boolean; viewer_name: string; organization: string }>(
        "/api/settings/integrations/linear/test",
        {
          method: "POST",
          body: JSON.stringify(apiKeyInput.trim() ? { api_key: apiKeyInput.trim() } : {}),
        }
      );
      const label = res.organization
        ? `Connected as ${res.viewer_name} (${res.organization})`
        : `Connected as ${res.viewer_name}`;
      setTestResult(label);
      onNotice({ kind: "success", text: label });
    } catch (err) {
      onForbidden(err);
      onNotice({
        kind: "error",
        text: err instanceof ApiError ? err.detail : "Linear connection test failed.",
      });
    } finally {
      setTesting(false);
    }
  };

  const handleClearKey = async () => {
    if (!canEdit || clearing) return;
    setClearing(true);
    onNotice(null);
    try {
      const data = await apiFetch<LinearSettingsInfo>("/api/settings/integrations/linear/key", {
        method: "DELETE",
      });
      setInfo(data);
      setApiKeyInput("");
      onNotice({ kind: "success", text: "Saved Linear API key removed" });
      onMutated();
    } catch (err) {
      onForbidden(err);
      onNotice({
        kind: "error",
        text: err instanceof ApiError ? err.detail : "Could not remove Linear API key.",
      });
    } finally {
      setClearing(false);
    }
  };

  if (loading && !info) {
    return <RoePageLoader label="Loading integration settings" />;
  }

  if (!info && loadError) {
    return (
      <PageContainer size="md">
        <ErrorBanner
          variant="card"
          title="Integration settings are unavailable"
          message={loadError}
          onRetry={() => void load()}
        />
      </PageContainer>
    );
  }

  return (
    <PageContainer size="md">
      <SectionCard
        title="Linear issue context"
        badge={
          <span
            className={`inline-flex items-center gap-1.5 rounded-full px-2 py-0.5 text-[11px] font-medium ${
              info?.configured && enabled
                ? "bg-emerald-50 text-emerald-700"
                : "bg-[var(--bg-subtle)] text-[var(--ink-muted)]"
            }`}
          >
            <span
              className={`h-1.5 w-1.5 rounded-full ${
                info?.configured && enabled ? "bg-emerald-500" : "bg-[var(--border-hover)]"
              }`}
            />
            {info?.configured && enabled
              ? "Active"
              : info?.configured
                ? "Paused"
                : "Not connected"}
          </span>
        }
        description={
          <>
            Automatically extract Linear ticket IDs (e.g.{" "}
            <span className="font-mono">ENG-123</span>) from PR branches, titles, and descriptions
            so Bisect verifies acceptance criteria and edge cases during reviews.
          </>
        }
        actions={
          <div className="flex items-center gap-2.5">
            {!canEdit && <ReadOnlyPill />}
            <Switch
              ariaLabel="Enable Linear ticket context"
              checked={enabled}
              disabled={!canEdit || saving}
              onChange={(checked) => setEnabled(checked)}
            />
          </div>
        }
      >
        {info?.decrypt_error && (
          <div className="rounded-md border border-[#fecdca] bg-[var(--p0-soft)] px-3.5 py-2.5 text-[12px] text-[var(--p0)]">
            Stored Linear API key could not be decrypted (session secret may have rotated). Enter a new key below to re-encrypt it.
          </div>
        )}

        <div>
          <label htmlFor="linear-api-key" className="mb-1.5 block text-[12.5px] font-medium text-[var(--ink-primary)]">
            Linear personal or service API key
          </label>
          <input
            id="linear-api-key"
            type="password"
            autoComplete="off"
            readOnly={!canEdit}
            value={apiKeyInput}
            onChange={(e) => setApiKeyInput(e.target.value)}
            placeholder={
              info?.api_key_masked
                ? `Saved (${info.api_key_masked}) — paste to replace`
                : "lin_api_..."
            }
            className={`w-full font-mono text-[12.5px] ${inputLgCls}`}
          />
          <p className="mt-1 text-[11.5px] text-[var(--ink-muted)]">
            Stored encrypted at rest (Fernet derived from <code className="font-mono">BISECT_SESSION_SECRET</code>).{" "}
            {info?.effective_source === "env" && (
              <span>Currently using <code className="font-mono">BISECT_LINEAR_API_KEY</code> from environment.</span>
            )}
          </p>
        </div>

        <div>
          <label htmlFor="linear-prefixes" className="mb-1.5 block text-[12.5px] font-medium text-[var(--ink-primary)]">
            Allowed team prefixes (optional)
          </label>
          <input
            id="linear-prefixes"
            type="text"
            readOnly={!canEdit}
            value={prefixesInput}
            onChange={(e) => setPrefixesInput(e.target.value)}
            placeholder="ENG, CORE (leave blank to match any Linear team prefix)"
            className={`w-full font-mono text-[12.5px] ${inputLgCls}`}
          />
          <p className="mt-1 text-[11.5px] text-[var(--ink-muted)]">
            Restricts ticket lookups to specific Linear team keys so unrelated hyphenated tokens are ignored.
          </p>
        </div>

        {testResult && (
          <div className="rounded-md border border-emerald-200 bg-emerald-50 px-3.5 py-2 text-[12px] text-emerald-800">
            {testResult}
          </div>
        )}

        {canEdit && (
          <div className="flex flex-wrap items-center gap-2 pt-1">
            <button
              type="button"
              disabled={saving}
              onClick={() => void handleSave()}
              className={buttonPrimaryCls}
            >
              {saving ? "Saving…" : "Save Linear settings"}
            </button>
            <button
              type="button"
              disabled={testing || (!info?.configured && !apiKeyInput.trim())}
              onClick={() => void handleTest()}
              className={buttonSecondaryCls}
            >
              {testing ? "Testing…" : "Test connection"}
            </button>
            {info?.has_saved_key && (
              <button
                type="button"
                disabled={clearing}
                onClick={() => void handleClearKey()}
                className={buttonSecondaryCls}
              >
                {clearing ? "Removing…" : "Remove saved key"}
              </button>
            )}
          </div>
        )}
      </SectionCard>

      <SectionCard
        title="Production incidents → Knowledge Base dossiers"
        description={
          <>
            Ingest HMAC-verified Sentry and Datadog incident webhooks to correlate stack traces with
            merged PRs and automatically write{" "}
            <code className="font-mono">reverts/incident-*.md</code> dossiers into your knowledge
            base.
          </>
        }
        actions={!canEdit ? <ReadOnlyPill /> : undefined}
      >
        <div className="grid gap-4 sm:grid-cols-2">
          {(
            [
              {
                key: "sentry" as const,
                label: "Sentry webhook secret",
                header: "Sentry-Hook-Signature",
                val: sentrySecretInput,
                setVal: setSentrySecretInput,
                meta: incInfo?.sentry,
              },
              {
                key: "datadog" as const,
                label: "Datadog webhook secret",
                header: "X-Datadog-Signature",
                val: datadogSecretInput,
                setVal: setDatadogSecretInput,
                meta: incInfo?.datadog,
              },
            ] as const
          ).map((item) => (
            <div
              key={item.key}
              className="space-y-2 rounded-md border border-[var(--border-hairline)] bg-[var(--bg-canvas)] p-3.5"
            >
              <div className="flex items-center justify-between gap-2">
                <span className="text-[12.5px] font-semibold text-[var(--ink-primary)]">
                  {item.label}
                </span>
                <span
                  className={`rounded-full px-2 py-0.5 text-[10.5px] font-medium ${
                    item.meta?.configured
                      ? "bg-emerald-50 text-emerald-700"
                      : "bg-[var(--bg-subtle)] text-[var(--ink-muted)]"
                  }`}
                >
                  {item.meta?.configured ? `Active (${item.meta.effective_source})` : "Not configured"}
                </span>
              </div>
              <div className="break-all rounded bg-[var(--bg-surface)] px-2 py-1 font-mono text-[11px] text-[var(--ink-secondary)]">
                POST {item.meta?.webhook_url || `/webhooks/incidents/${item.key}`}
              </div>
              <input
                type="password"
                autoComplete="off"
                readOnly={!canEdit}
                aria-label={item.label}
                value={item.val}
                onChange={(e) => item.setVal(e.target.value)}
                placeholder={
                  item.meta?.secret_masked
                    ? `Saved (${item.meta.secret_masked}) — paste to rotate`
                    : `HMAC secret (${item.header})`
                }
                className={`w-full font-mono text-[12px] ${inputLgCls}`}
              />
              {canEdit && item.meta?.has_saved_secret && (
                <button
                  type="button"
                  disabled={savingIncidents}
                  onClick={() => void handleClearIncidentSecret(item.key)}
                  className={buttonSecondaryCls}
                >
                  Remove saved secret
                </button>
              )}
            </div>
          ))}
        </div>

        {canEdit && (
          <div className="flex items-center gap-2">
            <button
              type="button"
              disabled={savingIncidents || (!sentrySecretInput.trim() && !datadogSecretInput.trim())}
              onClick={() => void handleSaveIncidents()}
              className={buttonPrimaryCls}
            >
              {savingIncidents ? "Saving…" : "Save incident secrets"}
            </button>
          </div>
        )}

        {recentIncidents.length > 0 && (
          <div className="space-y-2 border-t border-[var(--border-hairline)] pt-4">
            <div className="text-[12px] font-semibold text-[var(--ink-secondary)]">
              Recent ingested incidents ({recentIncidents.length})
            </div>
            <ul className="divide-y divide-[var(--border-hairline)] rounded-md border border-[var(--border-hairline)] bg-[var(--bg-canvas)] text-[12px]">
              {recentIncidents.map((ev) => (
                <li key={ev.id} className="flex flex-wrap items-center justify-between gap-2 px-3 py-2">
                  <div className="min-w-0">
                    <span className="mr-1.5 rounded bg-[var(--bg-subtle)] px-1.5 py-0.5 font-mono text-[10.5px] uppercase text-[var(--ink-secondary)]">
                      {ev.provider}
                    </span>
                    <span className="font-medium text-[var(--ink-primary)]">{ev.title}</span>
                    {ev.kb_doc_path && (
                      <div className="mt-0.5 font-mono text-[11px] text-[var(--ink-muted)]">
                        {ev.repository ? `${shortRepo(ev.repository)} · ` : ""}
                        {ev.kb_doc_path}
                      </div>
                    )}
                  </div>
                  <span className="text-[11px] text-[var(--ink-muted)]">
                    {ev.matched_pr_number ? `PR #${ev.matched_pr_number}` : ev.status}
                  </span>
                </li>
              ))}
            </ul>
          </div>
        )}
      </SectionCard>

      <SectionCard
        title={
          <>
            Interactive Slack bot (<code className="font-mono text-[13px]">@bisect</code>)
          </>
        }
        description="Ask architecture questions grounded in your knowledge base or check PR review status directly in Slack threads."
        bodyClassName="p-5"
      >
        <p className="text-[12.5px] leading-relaxed text-[var(--ink-secondary)]">
          Point a Slack Events API subscription (<code className="font-mono">app_mention</code>) to{" "}
          <code className="font-mono">/webhooks/slack/events</code> and configure{" "}
          <code className="font-mono">BISECT_SLACK_SIGNING_SECRET</code> +{" "}
          <code className="font-mono">BISECT_SLACK_BOT_TOKEN</code> on your server so engineers can
          mention <code className="font-mono">@bisect</code> in Slack channels.
        </p>
      </SectionCard>
    </PageContainer>
  );
}
