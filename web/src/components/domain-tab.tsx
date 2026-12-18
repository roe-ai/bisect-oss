"use client";

import {
  Check,
  CheckCircle2,
  Copy,
  ExternalLink,
  Globe,
  Info,
  Loader2,
  RefreshCw,
  ShieldCheck,
  Terminal,
  Trash2,
} from "lucide-react";
import { useCallback, useEffect, useRef, useState } from "react";

import { useAuth } from "@/components/auth-context";
import { RoePageLoader } from "@/components/loading";
import {
  buttonDangerCls,
  buttonPrimaryLgCls,
  buttonSecondaryCls,
  ErrorBanner,
  inputLgCls,
  PageContainer,
  ReadOnlyPill,
  SectionCard,
  StatusPill,
  tableHeaderRowCls,
  tableRowHoverCls,
  type StatusPillKind,
} from "@/components/ui";
import {
  ApiError,
  deleteCustomDomain,
  getCustomDomainSummary,
  isAbortError,
  safeExternalHttpsUrl,
  setCustomDomain,
  verifyCustomDomain,
} from "@/lib/api";
import { formatRelativeTime } from "@/lib/time";
import type { CustomDomainStatus, CustomDomainSummaryResponse } from "@/lib/types";

export interface DomainTabProps {
  canEdit: boolean;
  onNotice?: (notice: { kind: "success" | "error"; text: string } | null) => void;
  onMutated?: () => void;
  onForbidden?: (err: unknown) => void;
}

function resolveDomainStatusBadge(status: CustomDomainStatus | null): {
  kind: StatusPillKind;
  label: string;
} {
  if (status === "active") {
    return { kind: "success", label: "Active · TLS verified" };
  }
  if (status === "pending_tls") {
    return { kind: "info", label: "Issuing TLS cert" };
  }
  if (status === "pending_dns") {
    return { kind: "warning", label: "Pending DNS" };
  }
  if (status === "failed") {
    return { kind: "error", label: "Verification failed" };
  }
  return { kind: "neutral", label: "Not configured" };
}

export function DomainTab({ canEdit, onNotice, onMutated, onForbidden }: DomainTabProps) {
  const { auth } = useAuth();
  const activeOrgId = auth?.active_org?.id ?? null;

  const [summary, setSummary] = useState<CustomDomainSummaryResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [draftDomain, setDraftDomain] = useState("");
  const [saving, setSaving] = useState(false);
  const [verifying, setVerifying] = useState(false);
  const [removing, setRemoving] = useState(false);
  const [confirmRemove, setConfirmRemove] = useState(false);
  const [copiedKey, setCopiedKey] = useState<string | null>(null);

  const loadCtrlRef = useRef<AbortController | null>(null);
  const copyTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);

  const loadSummary = useCallback(async (opts?: { silent?: boolean }) => {
    loadCtrlRef.current?.abort();
    const ctrl = new AbortController();
    loadCtrlRef.current = ctrl;
    if (!opts?.silent) {
      setLoading(true);
    }
    setLoadError(null);
    try {
      const data = await getCustomDomainSummary({ signal: ctrl.signal });
      if (ctrl.signal.aborted) return;
      setSummary(data);
      setDraftDomain(data.custom_domain ?? "");
      setConfirmRemove(false);
    } catch (err) {
      if (isAbortError(err)) return;
      setLoadError(
        err instanceof ApiError
          ? err.detail
          : err instanceof Error
            ? err.message
            : "Could not load custom domain settings."
      );
    } finally {
      if (!ctrl.signal.aborted) {
        setLoading(false);
      }
    }
  }, []);

  useEffect(() => {
    void loadSummary();
    return () => {
      loadCtrlRef.current?.abort();
      if (copyTimerRef.current) {
        clearTimeout(copyTimerRef.current);
      }
    };
  }, [loadSummary, activeOrgId]);

  const handleCopy = async (key: string, value: string) => {
    try {
      await navigator.clipboard.writeText(value);
      setCopiedKey(key);
      if (copyTimerRef.current) clearTimeout(copyTimerRef.current);
      copyTimerRef.current = setTimeout(() => setCopiedKey(null), 1800);
    } catch {
      onNotice?.({ kind: "error", text: "Clipboard copy failed." });
    }
  };

  const handleSave = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!canEdit || saving || verifying || removing) return;
    const cleaned = draftDomain.trim();
    if (!cleaned) {
      onNotice?.({ kind: "error", text: "Enter a hostname such as bisect.yourcompany.com." });
      return;
    }
    setSaving(true);
    onNotice?.(null);
    try {
      const updated = await setCustomDomain(cleaned);
      setSummary(updated);
      setDraftDomain(updated.custom_domain ?? "");
      setConfirmRemove(false);
      onNotice?.({
        kind: "success",
        text:
          updated.status === "active"
            ? `${updated.custom_domain} is active and serving traffic.`
            : `Registered ${updated.custom_domain}. Add the DNS records below to finish verification.`,
      });
      onMutated?.();
    } catch (err) {
      if (err instanceof ApiError && err.status === 403) {
        onForbidden?.(err);
      }
      onNotice?.({
        kind: "error",
        text:
          err instanceof ApiError
            ? err.detail
            : err instanceof Error
              ? err.message
              : "Could not save custom domain.",
      });
    } finally {
      setSaving(false);
    }
  };

  const handleVerify = async () => {
    if (!canEdit || !summary?.custom_domain || saving || verifying || removing) return;
    setVerifying(true);
    onNotice?.(null);
    try {
      const updated = await verifyCustomDomain();
      setSummary(updated);
      onNotice?.({
        kind: updated.status === "active" || updated.status === "pending_tls" ? "success" : "error",
        text:
          updated.status === "active"
            ? `${updated.custom_domain} verified and TLS certificate is active.`
            : updated.status === "pending_tls"
              ? "Domain ownership verified — Cloudflare is issuing your TLS certificate."
              : "DNS records are still propagating. Confirm all records below and check again in a minute.",
      });
    } catch (err) {
      if (err instanceof ApiError && err.status === 403) {
        onForbidden?.(err);
      }
      onNotice?.({
        kind: "error",
        text:
          err instanceof ApiError
            ? err.detail
            : err instanceof Error
              ? err.message
              : "Could not verify DNS status.",
      });
    } finally {
      setVerifying(false);
    }
  };

  const handleRemove = async () => {
    if (!canEdit || !summary?.custom_domain || saving || verifying || removing) return;
    setRemoving(true);
    onNotice?.(null);
    try {
      const removedName = summary.custom_domain;
      const updated = await deleteCustomDomain();
      setSummary(updated);
      setDraftDomain("");
      setConfirmRemove(false);
      onNotice?.({
        kind: "success",
        text: `Removed custom domain ${removedName}.`,
      });
      onMutated?.();
    } catch (err) {
      if (err instanceof ApiError && err.status === 403) {
        onForbidden?.(err);
      }
      onNotice?.({
        kind: "error",
        text:
          err instanceof ApiError
            ? err.detail
            : err instanceof Error
              ? err.message
              : "Could not remove custom domain.",
      });
    } finally {
      setRemoving(false);
    }
  };

  if (loading && !summary) {
    return <RoePageLoader label="Loading custom domain settings" />;
  }

  if (!summary) {
    return (
      <PageContainer size="md">
        <ErrorBanner
          variant="card"
          title="Custom domain settings are unavailable"
          message={loadError || "Verify the API server is reachable and try again."}
          onRetry={() => void loadSummary()}
        />
      </PageContainer>
    );
  }

  const badge = resolveDomainStatusBadge(summary.status);
  const busy = saving || verifying || removing;
  const formDisabled = !canEdit || !summary.cf_saas_configured || busy;
  const safeDashboardHref = safeExternalHttpsUrl(summary.dashboard_url);

  return (
    <PageContainer size="md">
      {!summary.cf_saas_configured && (
        <div
          role="status"
          className="flex items-start gap-2.5 rounded-lg border border-[#fedf89] bg-[var(--p1-soft)] px-4 py-3 text-[12.5px] text-[var(--p1)]"
        >
          <Info className="mt-0.5 h-4 w-4 shrink-0" />
          <div>
            <span className="font-semibold">Cloudflare for SaaS is not configured yet.</span> Set{" "}
            <code className="rounded bg-white/70 px-1 py-0.5 font-mono text-[11px]">
              BISECT_CF_SAAS_ZONE_ID
            </code>{" "}
            and{" "}
            <code className="rounded bg-white/70 px-1 py-0.5 font-mono text-[11px]">
              BISECT_CF_SAAS_API_TOKEN
            </code>{" "}
            on this instance to enable automated custom domain provisioning.
          </div>
        </div>
      )}

      {/* Card 1: Custom Domain Setup */}
      <SectionCard
        icon={<Globe className="h-4 w-4 text-[var(--accent)]" />}
        title="Custom Domain"
        badge={<StatusPill kind={badge.kind}>{badge.label}</StatusPill>}
        description="Serve your organization's Bisect dashboard and MCP server on a branded subdomain without moving your root DNS off Route 53, GoDaddy, or Namecheap."
        actions={
          <>
            {!canEdit && <ReadOnlyPill />}
            {summary.custom_domain && (
              <>
                <button
                  type="button"
                  onClick={() => void handleVerify()}
                  disabled={!canEdit || !summary.cf_saas_configured || busy}
                  className={buttonSecondaryCls}
                >
                  {verifying ? (
                    <Loader2 className="h-3.5 w-3.5 animate-spin" />
                  ) : (
                    <RefreshCw className="h-3.5 w-3.5" />
                  )}
                  {verifying ? "Checking…" : "Verify DNS"}
                </button>

                {canEdit &&
                  (confirmRemove ? (
                    <div className="inline-flex items-center gap-1.5">
                      <button
                        type="button"
                        onClick={() => void handleRemove()}
                        disabled={busy}
                        className={buttonDangerCls}
                      >
                        {removing ? (
                          <Loader2 className="h-3.5 w-3.5 animate-spin" />
                        ) : (
                          <Trash2 className="h-3.5 w-3.5" />
                        )}
                        {removing ? "Removing…" : "Confirm remove"}
                      </button>
                      <button
                        type="button"
                        onClick={() => setConfirmRemove(false)}
                        disabled={busy}
                        className={buttonSecondaryCls}
                      >
                        Cancel
                      </button>
                    </div>
                  ) : (
                    <button
                      type="button"
                      onClick={() => setConfirmRemove(true)}
                      disabled={busy}
                      className={buttonSecondaryCls}
                    >
                      <Trash2 className="h-3.5 w-3.5 text-[var(--ink-muted)]" />
                      Remove
                    </button>
                  ))}
              </>
            )}
          </>
        }
        bodyClassName="p-5"
      >
        <form onSubmit={(e) => void handleSave(e)}>
          <label
            htmlFor="bisect-custom-domain-input"
            className="block text-[12px] font-medium text-[var(--ink-primary)]"
          >
            Domain hostname
          </label>
          <div className="mt-1.5 flex flex-wrap items-center gap-2.5">
            <input
              id="bisect-custom-domain-input"
              type="text"
              inputMode="url"
              autoCapitalize="none"
              autoCorrect="off"
              spellCheck={false}
              placeholder="bisect.yourcompany.com"
              value={draftDomain}
              onChange={(e) => setDraftDomain(e.target.value)}
              disabled={formDisabled}
              className={`${inputLgCls} max-w-md flex-1 font-mono text-[12.5px]`}
            />
            <button
              type="submit"
              disabled={formDisabled || !draftDomain.trim()}
              className={buttonPrimaryLgCls}
            >
              {saving && <Loader2 className="h-3.5 w-3.5 animate-spin" />}
              {summary.custom_domain ? "Update domain" : "Connect domain"}
            </button>
          </div>
          <p className="mt-2 text-[11.5px] text-[var(--ink-muted)]">
            Recommended: use a dedicated subdomain such as{" "}
            <code className="rounded bg-[var(--bg-subtle)] px-1 py-0.5 font-mono text-[11px]">
              bisect.acme.com
            </code>
            . Included at no extra charge on hosted plans, with automatic HTTPS certificates via
            Cloudflare for SaaS.
            {summary.last_checked_at && (
              <>
                {" "}
                Last checked{" "}
                <span className="tabular font-medium text-[var(--ink-secondary)]">
                  {formatRelativeTime(summary.last_checked_at)}
                </span>
                .
              </>
            )}
          </p>
        </form>
      </SectionCard>

      {/* Card 2: Copyable DNS Records Table */}
      {summary.custom_domain && summary.dns_records.length > 0 && (
        <SectionCard
          title="DNS Records"
          description={
            <>
              Add these records in your DNS provider. Adding the ownership{" "}
              <code className="rounded bg-[var(--bg-subtle)] px-1 py-0.5 font-mono text-[11px]">
                TXT
              </code>{" "}
              and{" "}
              <code className="rounded bg-[var(--bg-subtle)] px-1 py-0.5 font-mono text-[11px]">
                _acme-challenge
              </code>{" "}
              records first pre-issues your TLS certificate for zero-downtime cutover.
            </>
          }
          actions={
            summary.status === "active" ? (
              <span className="inline-flex items-center gap-1.5 rounded-full border border-[#abefc6] bg-[#ecfdf3] px-2.5 py-0.5 text-[11px] font-medium text-[#067647]">
                <CheckCircle2 className="h-3.5 w-3.5" />
                Auto-renewing TLS active
              </span>
            ) : undefined
          }
          bodyClassName="p-0"
        >
          {summary.verification_errors.length > 0 && summary.status !== "active" && (
            <div
              role="alert"
              className="border-b border-[var(--border-hairline)] bg-[var(--p1-soft)] px-5 py-2.5 text-[12px] text-[var(--p1)]"
            >
              <span className="font-medium">Waiting on DNS:</span>{" "}
              {summary.verification_errors.join(" · ")}
            </div>
          )}

          <div className="overflow-x-auto bg-[var(--bg-surface)]">
            <table className="w-full border-collapse text-left">
              <thead>
                <tr className={tableHeaderRowCls}>
                  <th className="py-2.5 pl-5 pr-3">Purpose</th>
                  <th className="px-3 py-2.5">Type</th>
                  <th className="px-3 py-2.5">Host / Name</th>
                  <th className="px-3 py-2.5">Value / Target</th>
                  <th className="py-2.5 pl-3 pr-5 text-right">Status</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[var(--border-hairline)] text-[12.5px]">
                {summary.dns_records.map((rec, idx) => {
                  const nameKey = `name-${idx}`;
                  const valKey = `val-${idx}`;
                  return (
                    <tr key={`${rec.purpose}-${rec.name}-${idx}`} className={tableRowHoverCls}>
                      <td className="py-3 pl-5 pr-3 text-[var(--ink-primary)]">
                        <div className="font-medium">{rec.label}</div>
                      </td>
                      <td className="px-3 py-3">
                        <span className="inline-flex rounded bg-[var(--bg-subtle)] px-1.5 py-0.5 font-mono text-[11px] font-semibold text-[var(--ink-primary)]">
                          {rec.type}
                        </span>
                      </td>
                      <td className="px-3 py-3">
                        <div className="flex items-center gap-1.5">
                          <code className="max-w-[230px] truncate font-mono text-[11.5px] text-[var(--ink-primary)]">
                            {rec.name}
                          </code>
                          <button
                            type="button"
                            onClick={() => void handleCopy(nameKey, rec.name)}
                            aria-label={`Copy DNS name ${rec.name}`}
                            className="inline-flex h-6 w-6 shrink-0 cursor-pointer items-center justify-center rounded border border-transparent text-[var(--ink-muted)] transition-colors hover:border-[var(--border-hairline)] hover:bg-[var(--bg-hover)] hover:text-[var(--ink-primary)]"
                          >
                            {copiedKey === nameKey ? (
                              <Check className="h-3.5 w-3.5 text-emerald-600" />
                            ) : (
                              <Copy className="h-3.5 w-3.5" />
                            )}
                          </button>
                        </div>
                      </td>
                      <td className="px-3 py-3">
                        <div className="flex items-center gap-1.5">
                          <code className="max-w-[260px] truncate font-mono text-[11.5px] text-[var(--ink-secondary)]">
                            {rec.value}
                          </code>
                          <button
                            type="button"
                            onClick={() => void handleCopy(valKey, rec.value)}
                            aria-label={`Copy DNS value ${rec.value}`}
                            className="inline-flex h-6 w-6 shrink-0 cursor-pointer items-center justify-center rounded border border-transparent text-[var(--ink-muted)] transition-colors hover:border-[var(--border-hairline)] hover:bg-[var(--bg-hover)] hover:text-[var(--ink-primary)]"
                          >
                            {copiedKey === valKey ? (
                              <Check className="h-3.5 w-3.5 text-emerald-600" />
                            ) : (
                              <Copy className="h-3.5 w-3.5" />
                            )}
                          </button>
                        </div>
                      </td>
                      <td className="py-3 pl-3 pr-5 text-right whitespace-nowrap">
                        <span className="inline-flex items-center gap-1.5 text-[11.5px] font-medium text-[var(--ink-secondary)]">
                          <span
                            className={`h-1.5 w-1.5 rounded-full ${
                              rec.verified ? "bg-emerald-500" : "bg-amber-500"
                            }`}
                          />
                          {rec.verified ? "Verified" : "Pending"}
                        </span>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        </SectionCard>
      )}

      {/* Card 3: Active Endpoints & OAuth Note */}
      <SectionCard
        icon={<Terminal className="h-4 w-4 text-[var(--accent)]" />}
        title="Active Organization Endpoints"
        actions={
          <span className="inline-flex items-center gap-1 text-[11.5px] text-[var(--ink-muted)]">
            <ShieldCheck className="h-3.5 w-3.5 text-[#067647]" />
            GitHub App OAuth &amp; webhooks work automatically
          </span>
        }
        bodyClassName="p-5"
      >
        <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
          <div className="rounded-md border border-[var(--border-hairline)] bg-[var(--bg-canvas)] px-4 py-3">
            <div className="text-[11px] font-semibold uppercase tracking-[0.02em] text-[var(--ink-muted)]">
              Dashboard URL
            </div>
            <div className="mt-1.5 flex items-center justify-between gap-2">
              <code className="truncate font-mono text-[12.5px] text-[var(--ink-primary)]">
                {summary.dashboard_url || "—"}
              </code>
              {safeDashboardHref && (
                <a
                  href={safeDashboardHref}
                  target="_blank"
                  rel="noreferrer"
                  className={buttonSecondaryCls}
                >
                  Open
                  <ExternalLink className="h-3.5 w-3.5" />
                </a>
              )}
            </div>
          </div>

          <div className="rounded-md border border-[var(--border-hairline)] bg-[var(--bg-canvas)] px-4 py-3">
            <div className="text-[11px] font-semibold uppercase tracking-[0.02em] text-[var(--ink-muted)]">
              MCP Server URL
            </div>
            <div className="mt-1.5 flex items-center justify-between gap-2">
              <code className="truncate font-mono text-[12.5px] text-[var(--ink-primary)]">
                {summary.mcp_url || "—"}
              </code>
              {summary.mcp_url && (
                <button
                  type="button"
                  onClick={() => void handleCopy("mcp-url", summary.mcp_url)}
                  className={buttonSecondaryCls}
                >
                  {copiedKey === "mcp-url" ? (
                    <>
                      <Check className="h-3.5 w-3.5 text-emerald-600" />
                      Copied
                    </>
                  ) : (
                    <>
                      <Copy className="h-3.5 w-3.5" />
                      Copy
                    </>
                  )}
                </button>
              )}
            </div>
          </div>
        </div>
      </SectionCard>
    </PageContainer>
  );
}
