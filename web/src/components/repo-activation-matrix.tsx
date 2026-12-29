"use client";

import { ExternalLink, FolderGit2, RefreshCw, Sparkles } from "lucide-react";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";

import { DashboardSkeleton } from "@/components/loading";
import {
  buttonSecondaryCls,
  EmptyState,
  ErrorBanner,
  SearchInput,
  StatusPill,
  Switch,
  tableHeaderRowCls,
  tableRowHoverCls,
} from "@/components/ui";
import { ApiError, apiFetch, isAbortError, safeGithubUrl, shortRepo } from "@/lib/api";
import type { AuditCadence, RepoSetting } from "@/lib/types";

export interface RepoActivationMatrixProps {
  /** Optional controlled repo list; when omitted the component fetches `/api/settings/repos`. */
  repos?: RepoSetting[];
  /** Called whenever repo rows are fetched or updated. */
  onReposChange?: (repos: RepoSetting[]) => void;
  /** Optional extra headers (for example `X-Bisect-Setup-Token` during first-boot `/setup`). */
  requestHeaders?: Record<string, string>;
  /** Whether toggle controls are interactive. Defaults to `true`. */
  canEdit?: boolean;
  /** Optional GitHub App install URL shown in the empty state when no repositories are synced yet. */
  installUrl?: string | null;
}

const RECOMMENDED_DEFAULTS: Partial<RepoSetting> = {
  reviews_enabled: true,
  kb_enabled: true,
  security_audit_cadence: "weekly",
  test_audit_cadence: "weekly",
};

function hasAuditEnabled(cadence: AuditCadence | null | undefined): boolean {
  return (cadence || "off") !== "off";
}

function hasAllRecommendedEnabled(repo: RepoSetting): boolean {
  return (
    repo.reviews_enabled &&
    repo.kb_enabled &&
    hasAuditEnabled(repo.security_audit_cadence) &&
    hasAuditEnabled(repo.test_audit_cadence)
  );
}

export function RepoActivationMatrix({
  repos: controlledRepos,
  onReposChange,
  requestHeaders,
  canEdit = true,
  installUrl,
}: RepoActivationMatrixProps) {
  const isControlled = controlledRepos !== undefined;
  const [internalRepos, setInternalRepos] = useState<RepoSetting[]>(controlledRepos ?? []);
  const repos = isControlled ? controlledRepos : internalRepos;

  const [loading, setLoading] = useState(!isControlled);
  const [refreshing, setRefreshing] = useState(false);
  const [query, setQuery] = useState("");
  const [savingIds, setSavingIds] = useState<Set<number>>(new Set());
  const [applyingDefaults, setApplyingDefaults] = useState(false);
  const [notice, setNotice] = useState<{ kind: "success" | "error"; text: string } | null>(null);
  const [loadError, setLoadError] = useState<string | null>(null);

  const reposRef = useRef<RepoSetting[]>(repos);
  reposRef.current = repos;
  const abortRef = useRef<AbortController | null>(null);
  const headersKey = JSON.stringify(requestHeaders ?? {});

  const commitRepos = useCallback(
    (updater: (prev: RepoSetting[]) => RepoSetting[]) => {
      const next = updater(reposRef.current);
      reposRef.current = next;
      if (!isControlled) {
        setInternalRepos(next);
      }
      onReposChange?.(next);
    },
    [isControlled, onReposChange]
  );

  const loadRepos = useCallback(
    async (opts?: { silent?: boolean }) => {
      abortRef.current?.abort();
      const ctrl = new AbortController();
      abortRef.current = ctrl;
      if (opts?.silent) {
        setRefreshing(true);
      } else {
        setLoading(true);
      }
      setLoadError(null);
      try {
        const res = await apiFetch<{ items: RepoSetting[] }>(
          "/api/settings/repos?include_kb_costs=false",
          {
            signal: ctrl.signal,
            headers: requestHeaders,
          }
        );
        if (ctrl.signal.aborted) return;
        const items = Array.isArray(res.items) ? res.items : [];
        reposRef.current = items;
        if (!isControlled) {
          setInternalRepos(items);
        }
        onReposChange?.(items);
      } catch (err) {
        if (isAbortError(err) || ctrl.signal.aborted) return;
        setLoadError(
          err instanceof ApiError
            ? err.detail
            : "Could not load repositories from the server."
        );
      } finally {
        if (abortRef.current === ctrl) {
          abortRef.current = null;
        }
        if (!ctrl.signal.aborted) {
          setLoading(false);
          setRefreshing(false);
        }
      }
    },
    // eslint-disable-next-line react-hooks/exhaustive-deps
    [headersKey, isControlled, onReposChange]
  );

  useEffect(() => {
    if (isControlled) {
      setLoading(false);
      return;
    }
    void loadRepos();
    return () => {
      abortRef.current?.abort();
    };
  }, [isControlled, loadRepos]);

  const setRepoSaving = useCallback((id: number, active: boolean) => {
    setSavingIds((prev) => {
      const next = new Set(prev);
      if (active) next.add(id);
      else next.delete(id);
      return next;
    });
  }, []);

  const patchRepo = useCallback(
    async (id: number, patch: Partial<RepoSetting>): Promise<boolean> => {
      if (!canEdit) return false;
      const previous = reposRef.current.find((r) => r.id === id) ?? null;
      setRepoSaving(id, true);
      setNotice(null);
      commitRepos((prev) => prev.map((r) => (r.id === id ? { ...r, ...patch } : r)));

      try {
        const res = await apiFetch<Partial<RepoSetting>>(`/api/settings/repos/${id}`, {
          method: "PATCH",
          headers: requestHeaders,
          body: JSON.stringify(patch),
        });
        commitRepos((prev) =>
          prev.map((r) =>
            r.id === id
              ? {
                  ...r,
                  ...(typeof res.reviews_enabled === "boolean"
                    ? { reviews_enabled: res.reviews_enabled }
                    : {}),
                  ...(typeof res.kb_enabled === "boolean"
                    ? { kb_enabled: res.kb_enabled }
                    : {}),
                  ...(res.security_audit_cadence
                    ? { security_audit_cadence: res.security_audit_cadence }
                    : {}),
                  ...(res.test_audit_cadence
                    ? { test_audit_cadence: res.test_audit_cadence }
                    : {}),
                }
              : r
          )
        );
        return true;
      } catch (err) {
        if (previous) {
          commitRepos((prev) => prev.map((r) => (r.id === id ? previous : r)));
        }
        setNotice({
          kind: "error",
          text:
            err instanceof ApiError
              ? err.detail
              : "Could not update repository setting.",
        });
        return false;
      } finally {
        setRepoSaving(id, false);
      }
    },
    [canEdit, commitRepos, requestHeaders, setRepoSaving]
  );

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    if (!q) return repos;
    return repos.filter(
      (r) =>
        r.full_name.toLowerCase().includes(q) ||
        shortRepo(r.full_name).toLowerCase().includes(q)
    );
  }, [repos, query]);

  const counts = useMemo(() => {
    let reviews = 0;
    let kb = 0;
    let security = 0;
    let ci = 0;
    for (const r of repos) {
      if (r.reviews_enabled) reviews += 1;
      if (r.kb_enabled) kb += 1;
      if (hasAuditEnabled(r.security_audit_cadence)) security += 1;
      if (hasAuditEnabled(r.test_audit_cadence)) ci += 1;
    }
    return { reviews, kb, security, ci };
  }, [repos]);

  const targetForDefaults = useMemo(
    () => filtered.filter((r) => !hasAllRecommendedEnabled(r)),
    [filtered]
  );

  const handleEnableRecommendedDefaults = async () => {
    if (!canEdit || applyingDefaults || targetForDefaults.length === 0) return;
    setApplyingDefaults(true);
    setNotice(null);
    let updated = 0;
    let failed = 0;
    const batchSize = 500;

    try {
      for (let i = 0; i < targetForDefaults.length; i += batchSize) {
        const batch = targetForDefaults.slice(i, i + batchSize);
        const batchIds = batch.map((r) => r.id);
        const batchIdSet = new Set(batchIds);
        try {
          const res = await apiFetch<{
            matched: number;
            updated: number;
            github_gate_warnings?: string[];
          }>("/api/settings/repos/bulk", {
            method: "PATCH",
            headers: requestHeaders,
            body: JSON.stringify({
              repo_ids: batchIds,
              patch: RECOMMENDED_DEFAULTS,
            }),
          });
          updated += res.updated || batchIds.length;
          commitRepos((prev) =>
            prev.map((r) => (batchIdSet.has(r.id) ? { ...r, ...RECOMMENDED_DEFAULTS } : r))
          );
        } catch {
          failed += batchIds.length;
        }
      }
      if (failed === 0 && updated > 0) {
        setNotice({
          kind: "success",
          text: `Enabled recommended defaults on ${updated} ${updated === 1 ? "repository" : "repositories"}.`,
        });
      } else if (updated > 0 && failed > 0) {
        setNotice({
          kind: "error",
          text: `Updated ${updated} repos, but ${failed} could not be saved.`,
        });
      } else if (failed > 0) {
        setNotice({
          kind: "error",
          text: "Could not apply recommended defaults.",
        });
      }
    } finally {
      setApplyingDefaults(false);
    }
  };

  const safeInstallUrl = safeGithubUrl(installUrl);

  return (
    <div className="overflow-hidden rounded-lg border border-[var(--border-hairline)] bg-[var(--bg-surface)]">
      {/* Toolbar */}
      <div className="flex flex-wrap items-center justify-between gap-3 border-b border-[var(--border-hairline)] bg-[var(--bg-canvas)] px-5 py-3">
        <div className="flex min-w-0 flex-1 flex-wrap items-center gap-3">
          <SearchInput
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="Filter repositories…"
            aria-label="Filter repositories"
            wrapperClassName="w-full max-w-xs"
          />
          <span className="tabular text-[12px] text-[var(--ink-muted)]">
            {repos.length} {repos.length === 1 ? "repo" : "repos"} ·{" "}
            <span className="text-[var(--ink-secondary)]">{counts.reviews} PR reviews</span> ·{" "}
            <span className="text-[var(--ink-secondary)]">{counts.kb} KB</span>
          </span>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          {notice && <StatusPill kind={notice.kind}>{notice.text}</StatusPill>}
          {!isControlled && (
            <button
              type="button"
              disabled={refreshing || loading}
              onClick={() => void loadRepos({ silent: true })}
              className={buttonSecondaryCls}
            >
              <RefreshCw className={`h-3.5 w-3.5 ${refreshing ? "animate-spin" : ""}`} />
              Refresh
            </button>
          )}
          {canEdit && repos.length > 0 && (
            <button
              type="button"
              disabled={applyingDefaults || targetForDefaults.length === 0}
              onClick={() => void handleEnableRecommendedDefaults()}
              className={buttonSecondaryCls}
              title="Enable PR Reviews, Knowledge Base, weekly Security Audits, and weekly CI/CD & Test audits"
            >
              <Sparkles className="h-3.5 w-3.5 text-[var(--accent)]" />
              {applyingDefaults
                ? "Enabling…"
                : targetForDefaults.length === 0
                  ? "Defaults enabled"
                  : "Enable recommended defaults"}
            </button>
          )}
        </div>
      </div>

      {/* Body */}
      {loading ? (
        <DashboardSkeleton variant="table" label="Loading repositories" />
      ) : loadError ? (
        <ErrorBanner
          title="Could not load repositories"
          message={loadError}
          onRetry={!isControlled ? () => void loadRepos() : undefined}
        />
      ) : repos.length === 0 ? (
        <EmptyState
          compact
          icon={<FolderGit2 className="h-4 w-4" />}
          title="No repositories synced yet"
          description="Install the GitHub App on one or more repositories, then click Refresh to pull them in."
          action={
            <>
              {safeInstallUrl && (
                <a
                  href={safeInstallUrl}
                  target="_blank"
                  rel="noopener noreferrer"
                  className={buttonSecondaryCls}
                >
                  Manage GitHub App repos
                  <ExternalLink className="h-3.5 w-3.5" />
                </a>
              )}
              {!isControlled && (
                <button
                  type="button"
                  disabled={refreshing}
                  onClick={() => void loadRepos({ silent: true })}
                  className={buttonSecondaryCls}
                >
                  <RefreshCw className={`h-3.5 w-3.5 ${refreshing ? "animate-spin" : ""}`} />
                  Refresh repositories
                </button>
              )}
            </>
          }
        />
      ) : filtered.length === 0 ? (
        <EmptyState
          compact
          title="No matching repositories"
          description={
            <>
              No repositories match <span className="font-mono text-[var(--ink-secondary)]">{query}</span>.
            </>
          }
          action={
            <button
              type="button"
              onClick={() => setQuery("")}
              className={buttonSecondaryCls}
            >
              Clear search
            </button>
          }
        />
      ) : (
        <div className="overflow-x-auto bg-[var(--bg-surface)]">
          <table className="w-full border-collapse text-left">
            <thead>
              <tr className={tableHeaderRowCls}>
                <th className="py-2.5 pl-5 pr-3">Repository</th>
                <th className="px-3 py-2.5 text-center">PR Reviews</th>
                <th className="px-3 py-2.5 text-center">Knowledge Base</th>
                <th className="px-3 py-2.5 text-center">Security Audits</th>
                <th className="py-2.5 pl-3 pr-5 text-center">CI/CD &amp; Tests</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[var(--border-hairline)] text-[13px]">
              {filtered.map((repo) => {
                const busy = savingIds.has(repo.id) || applyingDefaults;
                const disabled = !canEdit || busy;
                const secEnabled = hasAuditEnabled(repo.security_audit_cadence);
                const ciEnabled = hasAuditEnabled(repo.test_audit_cadence);
                return (
                  <tr key={repo.id} className={tableRowHoverCls}>
                    <td className="py-2.5 pl-5 pr-3">
                      <div className="font-mono text-[12.5px] font-medium text-[var(--ink-primary)]">
                        {shortRepo(repo.full_name)}
                      </div>
                      <div className="font-mono text-[11px] text-[var(--ink-muted)]">
                        {repo.full_name}
                      </div>
                    </td>
                    <td className="px-3 py-2.5 text-center">
                      <div className="inline-flex items-center justify-center">
                        <Switch
                          checked={repo.reviews_enabled}
                          disabled={disabled}
                          ariaLabel={`Toggle PR Reviews for ${repo.full_name}`}
                          onChange={(checked) =>
                            void patchRepo(repo.id, { reviews_enabled: checked })
                          }
                        />
                      </div>
                    </td>
                    <td className="px-3 py-2.5 text-center">
                      <div className="inline-flex items-center justify-center">
                        <Switch
                          checked={repo.kb_enabled}
                          disabled={disabled}
                          ariaLabel={`Toggle Knowledge Base for ${repo.full_name}`}
                          onChange={(checked) =>
                            void patchRepo(repo.id, { kb_enabled: checked })
                          }
                        />
                      </div>
                    </td>
                    <td className="px-3 py-2.5 text-center">
                      <div className="inline-flex items-center justify-center">
                        <Switch
                          checked={secEnabled}
                          disabled={disabled}
                          ariaLabel={`Toggle Security Audits for ${repo.full_name}`}
                          title={
                            secEnabled
                              ? `Cadence: ${repo.security_audit_cadence}`
                              : "Enable weekly security audits"
                          }
                          onChange={(checked) =>
                            void patchRepo(repo.id, {
                              security_audit_cadence: checked ? "weekly" : "off",
                            })
                          }
                        />
                      </div>
                    </td>
                    <td className="py-2.5 pl-3 pr-5 text-center">
                      <div className="inline-flex items-center justify-center">
                        <Switch
                          checked={ciEnabled}
                          disabled={disabled}
                          ariaLabel={`Toggle CI/CD & Tests for ${repo.full_name}`}
                          title={
                            ciEnabled
                              ? `Cadence: ${repo.test_audit_cadence}`
                              : "Enable weekly CI/CD & test audits"
                          }
                          onChange={(checked) =>
                            void patchRepo(repo.id, {
                              test_audit_cadence: checked ? "weekly" : "off",
                            })
                          }
                        />
                      </div>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}
