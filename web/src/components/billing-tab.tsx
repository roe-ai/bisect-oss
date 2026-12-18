"use client";

import {
  ArrowUpRight,
  Bot,
  CheckCircle2,
  Coins,
  CreditCard,
  ExternalLink,
  Gauge,
  Info,
  KeyRound,
  Loader2,
  Minus,
  Plus,
  RefreshCw,
  Save,
  ShieldCheck,
  Sparkles,
  Users,
  X,
} from "lucide-react";
import Link from "next/link";
import { useCallback, useEffect, useRef, useState } from "react";

import { useAuth } from "@/components/auth-context";
import { CapabilitiesMatrix } from "@/components/capabilities-matrix";
import { RoePageLoader } from "@/components/loading";
import {
  buttonPrimaryCls,
  buttonPrimaryLgCls,
  buttonSecondaryCls,
  buttonSecondaryLgCls,
  controlFocusCls,
  ErrorBanner,
  inputCls,
  inputLgCls,
  PageContainer,
  ReadOnlyPill,
  SectionCard,
  StatusPill,
  type StatusPillKind,
} from "@/components/ui";
import {
  ApiError,
  createBillingCheckout,
  createBillingPortal,
  formatInt,
  formatUsd,
  getBillingSummary,
  isAbortError,
  safeExternalHttpsUrl,
  safeGithubUrl,
  syncOrgPermissions,
  updateOrgSpendCaps,
} from "@/lib/api";
import type { BillingSummaryResponse } from "@/lib/types";

const SEAT_PRESETS = [5, 10, 25, 50] as const;
const MIN_SEATS = 1;
const MAX_SEATS = 500;
const DEFAULT_PRS_PER_SEAT = 20;

export interface BillingTabProps {
  canEdit: boolean;
  onNotice?: (notice: { kind: "success" | "error"; text: string } | null) => void;
  onForbidden?: (err: unknown) => void;
  onOpenModelsTab?: () => void;
}

function clampSeats(value: number): number {
  if (!Number.isFinite(value)) return 5;
  return Math.min(MAX_SEATS, Math.max(MIN_SEATS, Math.round(value)));
}

function formatPlanTier(tier: string): string {
  const norm = (tier || "").trim().toLowerCase();
  if (norm === "team") return "Team";
  if (norm === "free") return "Free";
  if (norm === "self_hosted") return "Self-hosted";
  if (!norm) return "Team";
  return norm.charAt(0).toUpperCase() + norm.slice(1);
}

function formatTrialEndDate(iso: string | null): string | null {
  if (!iso) return null;
  const parsed = new Date(iso);
  if (Number.isNaN(parsed.getTime())) return null;
  return parsed.toLocaleDateString("en-US", {
    month: "short",
    day: "numeric",
    year: "numeric",
  });
}

function resolveBillingStatusPill(
  status: string,
  trialDaysRemaining: number | null,
  trialExpired: boolean
): { kind: StatusPillKind; label: string } {
  const norm = (status || "").trim().toLowerCase();
  if (norm === "active") {
    return { kind: "success", label: "Active" };
  }
  if (norm === "trialing") {
    if (trialExpired) {
      return { kind: "error", label: "Trial expired" };
    }
    if (typeof trialDaysRemaining === "number") {
      const days = Math.max(0, Math.round(trialDaysRemaining));
      const suffix =
        days === 0 ? "ends today" : days === 1 ? "1 day left" : `${days} days left`;
      return {
        kind: days <= 3 ? "warning" : "info",
        label: `Trialing · ${suffix}`,
      };
    }
    return { kind: "info", label: "Trialing" };
  }
  if (norm === "past_due") {
    return { kind: "warning", label: "Past Due" };
  }
  if (norm === "canceled" || norm === "cancelled") {
    return { kind: "error", label: "Canceled" };
  }
  if (norm === "unpaid") {
    return { kind: "error", label: "Unpaid" };
  }
  return {
    kind: "neutral",
    label: norm ? norm.replace(/_/g, " ") : "Unknown",
  };
}

export function BillingTab({
  canEdit,
  onNotice,
  onForbidden,
  onOpenModelsTab,
}: BillingTabProps) {
  const { activeOrg, refreshAuth } = useAuth();
  const activeOrgId = activeOrg?.id ?? null;

  const [summary, setSummary] = useState<BillingSummaryResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [refreshing, setRefreshing] = useState(false);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [checkoutBanner, setCheckoutBanner] = useState<"success" | "canceled" | null>(null);
  const [selectedSeats, setSelectedSeats] = useState<number>(5);
  const [seatInputDraft, setSeatInputDraft] = useState<string>("5");
  const [checkoutBusy, setCheckoutBusy] = useState(false);
  const [portalBusy, setPortalBusy] = useState(false);
  const [dailyCapDraft, setDailyCapDraft] = useState<string>("");
  const [monthlyCapDraft, setMonthlyCapDraft] = useState<string>("");
  const [savingCaps, setSavingCaps] = useState(false);
  const [syncingPerms, setSyncingPerms] = useState(false);

  const seatsInitializedOrgRef = useRef<number | null>(null);
  const ctrlRef = useRef<AbortController | null>(null);
  const reqIdRef = useRef(0);

  const loadSummary = useCallback(async (opts?: { silent?: boolean }) => {
    ctrlRef.current?.abort();
    const ctrl = new AbortController();
    ctrlRef.current = ctrl;
    const reqId = ++reqIdRef.current;

    if (opts?.silent) {
      setRefreshing(true);
    } else {
      setLoading(true);
    }
    setLoadError(null);

    try {
      const data = await getBillingSummary({ signal: ctrl.signal });
      if (ctrl.signal.aborted || reqId !== reqIdRef.current) return;
      setSummary(data);

      if (seatsInitializedOrgRef.current !== data.org_id) {
        seatsInitializedOrgRef.current = data.org_id;
        const suggested = clampSeats(
          Math.max(1, data.paid_seats || 5, data.active_human_authors_30d || 0)
        );
        setSelectedSeats(suggested);
        setSeatInputDraft(String(suggested));
      }
      setDailyCapDraft(
        data.daily_spend_cap_usd != null && data.daily_spend_cap_usd > 0
          ? String(data.daily_spend_cap_usd)
          : ""
      );
      setMonthlyCapDraft(
        data.monthly_spend_cap_usd != null && data.monthly_spend_cap_usd > 0
          ? String(data.monthly_spend_cap_usd)
          : ""
      );
    } catch (err) {
      if (isAbortError(err) || ctrl.signal.aborted || reqId !== reqIdRef.current) return;
      const message =
        err instanceof ApiError
          ? err.detail
          : "Could not load billing summary from the server.";
      setLoadError(message);
    } finally {
      if (ctrlRef.current === ctrl) {
        ctrlRef.current = null;
      }
      if (!ctrl.signal.aborted && reqId === reqIdRef.current) {
        setLoading(false);
        setRefreshing(false);
      }
    }
  }, []);

  useEffect(() => {
    if (typeof window === "undefined") return;
    const url = new URL(window.location.href);
    const checkoutParam = url.searchParams.get("checkout");
    if (checkoutParam === "success" || checkoutParam === "canceled") {
      setCheckoutBanner(checkoutParam);
      url.searchParams.delete("checkout");
      window.history.replaceState(null, "", url.pathname + url.search + url.hash);
      if (checkoutParam === "success") {
        void refreshAuth({ force: true });
      }
    }
  }, [refreshAuth]);

  useEffect(() => {
    seatsInitializedOrgRef.current = null;
    void loadSummary();
    return () => {
      ctrlRef.current?.abort();
    };
  }, [activeOrgId, loadSummary]);

  const updateSeats = (next: number) => {
    const clamped = clampSeats(next);
    setSelectedSeats(clamped);
    setSeatInputDraft(String(clamped));
  };

  const handleStartCheckout = async () => {
    if (!summary || !summary.stripe_configured || !canEdit || checkoutBusy || portalBusy) return;
    const seats = clampSeats(selectedSeats);
    setCheckoutBusy(true);
    onNotice?.(null);
    try {
      const res = await createBillingCheckout({
        seats,
        success_url: "/settings?tab=billing&checkout=success",
        cancel_url: "/settings?tab=billing&checkout=canceled",
      });
      const safeUrl = safeExternalHttpsUrl(res.url);
      if (!safeUrl) {
        throw new Error("Billing server returned an invalid Stripe Checkout URL.");
      }
      window.location.assign(safeUrl);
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
              : "Could not start Stripe Checkout.",
      });
      setCheckoutBusy(false);
    }
  };

  const handleOpenPortal = async () => {
    if (
      !summary ||
      !summary.stripe_configured ||
      !summary.has_stripe_customer ||
      !canEdit ||
      checkoutBusy ||
      portalBusy
    ) {
      return;
    }
    setPortalBusy(true);
    onNotice?.(null);
    try {
      const res = await createBillingPortal({
        return_url: "/settings?tab=billing",
      });
      const safeUrl = safeExternalHttpsUrl(res.url);
      if (!safeUrl) {
        throw new Error("Billing server returned an invalid Stripe Customer Portal URL.");
      }
      window.location.assign(safeUrl);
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
              : "Could not open Stripe Customer Portal.",
      });
      setPortalBusy(false);
    }
  };

  const handleSaveSpendCaps = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!canEdit || savingCaps) return;
    const parseCap = (raw: string): number | null | "invalid" => {
      const cleaned = raw.trim();
      if (!cleaned) return null;
      const num = Number(cleaned);
      if (!Number.isFinite(num) || num < 0) return "invalid";
      return num > 0 ? num : null;
    };
    const nextDaily = parseCap(dailyCapDraft);
    const nextMonthly = parseCap(monthlyCapDraft);
    if (nextDaily === "invalid" || nextMonthly === "invalid") {
      onNotice?.({
        kind: "error",
        text: "Spend caps must be non-negative USD numbers (or left blank for no cap).",
      });
      return;
    }
    setSavingCaps(true);
    onNotice?.(null);
    try {
      const updated = await updateOrgSpendCaps({
        daily_spend_cap_usd: nextDaily,
        monthly_spend_cap_usd: nextMonthly,
      });
      setSummary((prev) =>
        prev
          ? {
              ...prev,
              daily_spend_cap_usd: updated.daily_spend_cap_usd,
              monthly_spend_cap_usd: updated.monthly_spend_cap_usd,
            }
          : prev
      );
      onNotice?.({ kind: "success", text: "Saved BYOK spend guardrails." });
    } catch (err) {
      if (err instanceof ApiError && err.status === 403) {
        onForbidden?.(err);
      }
      onNotice?.({
        kind: "error",
        text: err instanceof ApiError ? err.detail : "Could not save BYOK spend caps.",
      });
    } finally {
      setSavingCaps(false);
    }
  };

  const handleSyncPermissions = async () => {
    if (!canEdit || syncingPerms) return;
    setSyncingPerms(true);
    onNotice?.(null);
    try {
      const res = await syncOrgPermissions();
      setSummary((prev) =>
        prev
          ? {
              ...prev,
              installation_permissions: res.installation_permissions,
              installation_permissions_synced_at: res.synced_at,
              capabilities: res.capabilities,
            }
          : prev
      );
      await refreshAuth({ force: true });
      onNotice?.({
        kind: "success",
        text: res.synced
          ? "Refreshed GitHub App installation permissions."
          : "GitHub App installation ID is not linked yet.",
      });
    } catch (err) {
      if (err instanceof ApiError && err.status === 403) {
        onForbidden?.(err);
      }
      onNotice?.({
        kind: "error",
        text: err instanceof ApiError ? err.detail : "Could not refresh GitHub App permissions.",
      });
    } finally {
      setSyncingPerms(false);
    }
  };

  if (loading && !summary) {
    return <RoePageLoader label="Loading billing summary" />;
  }

  if (!summary) {
    return (
      <PageContainer size="md">
        <ErrorBanner
          variant="card"
          title="Billing summary is unavailable"
          message={loadError || "Verify the API server is reachable and try again."}
          onRetry={() => void loadSummary()}
        />
      </PageContainer>
    );
  }

  const pricePerSeat = Math.max(1, summary.price_per_seat_usd || 5);
  const currentMonthlyTotal = Math.max(0, summary.paid_seats) * pricePerSeat;
  const selectedMonthlyTotal = selectedSeats * pricePerSeat;
  const selectedPooledDailyPrs = selectedSeats * DEFAULT_PRS_PER_SEAT;
  const trialEndMs = summary.trial_ends_at ? new Date(summary.trial_ends_at).getTime() : NaN;
  const trialExpired = Number.isFinite(trialEndMs) && trialEndMs <= Date.now();
  const statusPill = resolveBillingStatusPill(
    summary.billing_status,
    summary.trial_days_remaining,
    trialExpired
  );
  const trialEndFormatted = formatTrialEndDate(summary.trial_ends_at);
  const isTrialing = summary.billing_status.toLowerCase() === "trialing";
  const isCanceled =
    summary.billing_status.toLowerCase() === "canceled" ||
    summary.billing_status.toLowerCase() === "cancelled";
  const isPastDue = summary.billing_status.toLowerCase() === "past_due";

  const prLimit = Math.max(0, summary.daily_pr_limit ?? 0);
  const prUsed = Math.max(0, summary.daily_pr_used ?? 0);
  const prPct =
    prLimit > 0 ? Math.min(100, Math.round((prUsed / prLimit) * 100)) : prUsed > 0 ? 100 : 0;
  const prBarCls =
    prLimit === 0 || prUsed >= prLimit
      ? "bg-[var(--p0)]"
      : prPct >= 80
        ? "bg-amber-500"
        : "bg-[#0f766e]";
  const isStandardPooledLimit =
    summary.daily_pr_limit === Math.max(1, summary.paid_seats) * DEFAULT_PRS_PER_SEAT;

  const showPortalPrimary =
    summary.has_stripe_customer && (summary.has_active_subscription || isPastDue);
  const showCheckoutForm = !showPortalPrimary;
  const checkoutDisabled =
    !summary.stripe_configured || !canEdit || checkoutBusy || portalBusy;
  const portalDisabled =
    !summary.stripe_configured ||
    !summary.has_stripe_customer ||
    !canEdit ||
    checkoutBusy ||
    portalBusy;

  const isFreeMode = !summary.billing_enabled || summary.deployment_mode === "self_hosted";
  const isSelfHosted = summary.deployment_mode === "self_hosted";
  const safeInstallUrl = safeGithubUrl(summary.install_app_url);

  if (isFreeMode) {
    return (
      <PageContainer size="md">
        {/* Free Forever / Self-Hosted Plan Overview */}
        <SectionCard
          icon={<Sparkles className="h-4 w-4 text-emerald-600" />}
          title={
            isSelfHosted
              ? "Self-Hosted · Bring Your Own API Key"
              : "Free Plan · Bring Your Own API Key"
          }
          badge={
            <StatusPill kind="success">
              {isSelfHosted ? "Self-hosted · Apache 2.0" : "Free forever"}
            </StatusPill>
          }
          description={
            <>
              Workspace{" "}
              <span className="font-mono text-[12px] text-[var(--ink-primary)]">
                {summary.org_login}
              </span>{" "}
              ({summary.account_type === "User" ? "Personal account" : "Organization"}) · $0
              platform fee · 0% LLM token markup.
            </>
          }
          actions={
            <>
              {!canEdit && <ReadOnlyPill label="View only · Workspace owners can edit guardrails" />}
              <button
                type="button"
                disabled={refreshing}
                onClick={() => void loadSummary({ silent: true })}
                className={buttonSecondaryCls}
              >
                <RefreshCw className={`h-3.5 w-3.5 ${refreshing ? "animate-spin" : ""}`} />
                Refresh
              </button>
            </>
          }
          bodyClassName="space-y-4 p-5"
        >
          <div className="flex flex-wrap items-baseline justify-between gap-4">
            <div>
              <div className="tabular text-[24px] font-semibold tracking-[-0.025em] text-[var(--ink-primary)]">
                $0
                <span className="text-[14px] font-normal text-[var(--ink-muted)]">
                  /month · unlimited contributors &amp; AI bots
                </span>
              </div>
              <p className="mt-1 text-[12.5px] text-[var(--ink-secondary)]">
                Bisect is completely free and open source (Apache-2.0). You only pay Google Gemini,
                Anthropic Claude, or OpenAI directly using your own encrypted API key.
              </p>
            </div>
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
          </div>
        </SectionCard>

        {/* Fair-Use Guardrail (Cloud) + Contributors */}
        <div className={`grid grid-cols-1 gap-6 ${isSelfHosted ? "" : "lg:grid-cols-2"}`}>
          {!isSelfHosted && (
            <SectionCard
              className="flex flex-col"
              bodyClassName="flex-1 p-5"
              icon={<Gauge className="h-4 w-4 text-[#0f766e]" />}
              title="Fair-Use Daily PR Guardrail"
              actions={
                <span className="tabular rounded-full bg-[var(--bg-subtle)] px-2 py-0.5 text-[11px] font-medium text-[var(--ink-secondary)]">
                  {prPct}% used today
                </span>
              }
              footer="Resets daily at 00:00 UTC. Protects shared free cloud compute from runaway CI loops."
            >
              <div className="flex items-baseline gap-2">
                <span className="tabular text-[24px] font-semibold tracking-[-0.025em] text-[var(--ink-primary)]">
                  {formatInt(prUsed)}
                </span>
                <span className="tabular text-[14px] text-[var(--ink-muted)]">
                  / {formatInt(prLimit)} PRs today (UTC)
                </span>
              </div>

              <div
                role="progressbar"
                aria-label="Fair-use daily PR allowance used today"
                aria-valuenow={prUsed}
                aria-valuemin={0}
                aria-valuemax={Math.max(1, prLimit)}
                className="mt-3 h-2 w-full overflow-hidden rounded-full bg-[var(--bg-subtle)]"
              >
                <div
                  className={`h-full rounded-full transition-all ${prBarCls}`}
                  style={{ width: `${prPct}%` }}
                />
              </div>

              <p className="mt-3 text-[12px] text-[var(--ink-secondary)]">
                Up to{" "}
                <span className="tabular font-medium text-[var(--ink-primary)]">
                  {formatInt(prLimit)} PR reviews/day
                </span>{" "}
                and{" "}
                <span className="tabular font-medium text-[var(--ink-primary)]">
                  {formatInt(summary.max_concurrent_jobs ?? 8)} concurrent reviews
                </span>{" "}
                per workspace on Bisect Cloud (unlimited when self-hosted).
              </p>
            </SectionCard>
          )}

          <SectionCard
            className="flex flex-col"
            bodyClassName="flex-1 p-5"
            icon={<Users className="h-4 w-4 text-[var(--accent)]" />}
            title="Activity Summary (30 Days)"
            footer="Personal accounts, teams of any size, and AI coding bots are always free."
          >
            <div className="flex items-baseline gap-2">
              <span className="tabular text-[24px] font-semibold tracking-[-0.025em] text-[var(--ink-primary)]">
                {formatInt(summary.active_human_authors_30d)}
              </span>
              <span className="tabular text-[13.5px] text-[var(--ink-muted)]">
                active human PR{" "}
                {summary.active_human_authors_30d === 1 ? "author" : "authors"} (30d)
              </span>
            </div>

            <div className="mt-3.5 inline-flex items-center gap-2 rounded-md border border-[#abefc6] bg-[#ecfdf3] px-3 py-1.5 text-[12px] font-medium text-[#067647]">
              <Bot className="h-3.5 w-3.5 shrink-0" />
              <span className="tabular">
                {formatInt(summary.bot_prs_reviewed_30d)} AI bot{" "}
                {summary.bot_prs_reviewed_30d === 1 ? "PR" : "PRs"} reviewed
              </span>
            </div>

            <p className="mt-3 text-[12px] text-[var(--ink-secondary)]">
              Dependabot, Renovate, Devin, Cursor, Codex, and all{" "}
              <code className="rounded bg-[var(--bg-subtle)] px-1 py-0.5 font-mono text-[11px]">
                [bot]
              </code>{" "}
              PRs are included alongside human contributors.
            </p>
          </SectionCard>
        </div>

        {/* BYOK Model Spend & Editable Guardrails */}
        <SectionCard
          icon={<Coins className="h-4 w-4 text-[var(--accent)]" />}
          title="BYOK Spend & Budget Caps"
          badge={
            <span className="inline-flex items-center gap-1 rounded-full border border-[#abefc6] bg-[#ecfdf3] px-2 py-0.5 text-[11px] font-medium text-[#067647]">
              <ShieldCheck className="h-3 w-3" />
              0% Bisect markup
            </span>
          }
          description="Set optional daily or monthly USD spend caps to automatically pause runs before exceeding your provider budget."
          actions={
            <>
              {onOpenModelsTab ? (
                <button
                  type="button"
                  onClick={onOpenModelsTab}
                  className={buttonSecondaryCls}
                >
                  <KeyRound className="h-3.5 w-3.5" />
                  Models &amp; API
                </button>
              ) : (
                <Link href="/settings?tab=reviewer" className={buttonSecondaryCls}>
                  <KeyRound className="h-3.5 w-3.5" />
                  Models &amp; API
                </Link>
              )}
              <Link href="/analytics/usage" className={buttonSecondaryCls}>
                Usage &amp; spend
                <ArrowUpRight className="h-3.5 w-3.5" />
              </Link>
            </>
          }
          bodyClassName="space-y-4 p-5"
        >
          <form onSubmit={(e) => void handleSaveSpendCaps(e)} className="space-y-4">
            <div className="grid grid-cols-1 gap-4 sm:grid-cols-3">
              <div className="rounded-md border border-[var(--border-hairline)] bg-[var(--bg-canvas)] px-4 py-3">
                <div className="text-[11px] font-semibold uppercase tracking-[0.02em] text-[var(--ink-muted)]">
                  30-day BYOK spend
                </div>
                <div className="tabular mt-1 text-[22px] font-semibold tracking-[-0.02em] text-[var(--ink-primary)]">
                  {formatUsd(summary.byok_spend_30d_usd)}
                </div>
                <div className="mt-0.5 text-[11.5px] text-[var(--ink-muted)]">
                  Billed directly by your provider
                </div>
              </div>

              <div className="rounded-md border border-[var(--border-hairline)] bg-[var(--bg-canvas)] px-4 py-3">
                <label
                  htmlFor="usage-daily-cap"
                  className="block text-[11px] font-semibold uppercase tracking-[0.02em] text-[var(--ink-muted)]"
                >
                  Daily cap (USD)
                </label>
                <input
                  id="usage-daily-cap"
                  type="number"
                  min={0}
                  step="0.5"
                  disabled={!canEdit || savingCaps}
                  value={dailyCapDraft}
                  onChange={(e) => setDailyCapDraft(e.target.value)}
                  placeholder="No cap"
                  className={`mt-1.5 w-full font-mono ${inputCls}`}
                />
              </div>

              <div className="rounded-md border border-[var(--border-hairline)] bg-[var(--bg-canvas)] px-4 py-3">
                <label
                  htmlFor="usage-monthly-cap"
                  className="block text-[11px] font-semibold uppercase tracking-[0.02em] text-[var(--ink-muted)]"
                >
                  Monthly cap (USD)
                </label>
                <input
                  id="usage-monthly-cap"
                  type="number"
                  min={0}
                  step="1"
                  disabled={!canEdit || savingCaps}
                  value={monthlyCapDraft}
                  onChange={(e) => setMonthlyCapDraft(e.target.value)}
                  placeholder="No cap"
                  className={`mt-1.5 w-full font-mono ${inputCls}`}
                />
              </div>
            </div>

            {canEdit && (
              <div className="flex items-center justify-end">
                <button type="submit" disabled={savingCaps} className={buttonPrimaryCls}>
                  {savingCaps ? (
                    <>
                      <Loader2 className="h-3.5 w-3.5 animate-spin" />
                      Saving…
                    </>
                  ) : (
                    <>
                      <Save className="h-3.5 w-3.5" />
                      Save spend caps
                    </>
                  )}
                </button>
              </div>
            )}
          </form>
        </SectionCard>

        {/* GitHub App Permissions & Capabilities */}
        <CapabilitiesMatrix
          capabilities={summary.capabilities}
          accountType={summary.account_type}
          canSync={canEdit}
          syncing={syncingPerms}
          onSync={() => void handleSyncPermissions()}
        />
      </PageContainer>
    );
  }

  return (
    <PageContainer size="md">
      {/* Checkout return confirmation / notice banner */}
      {checkoutBanner === "success" && (
        <div
          role="status"
          className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-emerald-200 bg-emerald-50/70 px-4 py-3 text-[13px] text-emerald-900"
        >
          <div className="flex items-start gap-2.5">
            <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0 text-emerald-600" />
            <div>
              <span className="font-semibold">Subscription updated.</span> Stripe is syncing
              your seat pack and pooled daily PR allowance.
            </div>
          </div>
          <div className="flex items-center gap-2">
            <button
              type="button"
              disabled={refreshing}
              onClick={() => void loadSummary({ silent: true })}
              className={buttonSecondaryCls}
            >
              <RefreshCw className={`h-3.5 w-3.5 ${refreshing ? "animate-spin" : ""}`} />
              Refresh
            </button>
            <button
              type="button"
              onClick={() => setCheckoutBanner(null)}
              aria-label="Dismiss checkout confirmation"
              className="rounded p-1 text-emerald-700 hover:bg-emerald-100"
            >
              <X className="h-3.5 w-3.5" />
            </button>
          </div>
        </div>
      )}

      {checkoutBanner === "canceled" && (
        <div
          role="status"
          className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-[#fedf89] bg-[var(--p1-soft)] px-4 py-3 text-[13px] text-[var(--ink-primary)]"
        >
          <div className="flex items-start gap-2.5">
            <Info className="mt-0.5 h-4 w-4 shrink-0 text-[var(--p1)]" />
            <span>
              Stripe Checkout was canceled — no charges were made. You can subscribe or
              adjust your seat pack anytime.
            </span>
          </div>
          <button
            type="button"
            onClick={() => setCheckoutBanner(null)}
            aria-label="Dismiss checkout notice"
            className="rounded p-1 text-[var(--ink-muted)] hover:bg-amber-100/70 hover:text-[var(--ink-primary)]"
          >
            <X className="h-3.5 w-3.5" />
          </button>
        </div>
      )}

      {/* Non-blocking Stripe configuration notice */}
      {!summary.stripe_configured && (
        <div
          role="status"
          className="flex items-start gap-2.5 rounded-lg border border-[var(--border-hairline)] bg-[var(--bg-subtle)] px-4 py-3 text-[12.5px] text-[var(--ink-secondary)]"
        >
          <Info className="mt-0.5 h-4 w-4 shrink-0 text-[var(--ink-muted)]" />
          <span>
            <strong className="font-semibold text-[var(--ink-primary)]">
              Stripe billing is not yet configured on this instance.
            </strong>{" "}
            Checkout and portal buttons are disabled until Stripe credentials are configured
            by the instance operator.
          </span>
        </div>
      )}

      {/* Gentle non-blocking seat nudge banner */}
      {summary.seat_nudge_active && (
        <div
          role="status"
          className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-[#fedf89] bg-[var(--p1-soft)] px-4 py-3 text-[12.5px] text-[var(--ink-primary)]"
        >
          <div className="flex items-start gap-2.5">
            <Users className="mt-0.5 h-4 w-4 shrink-0 text-[var(--p1)]" />
            <div>
              Your org had{" "}
              <strong className="tabular font-semibold">
                {formatInt(summary.active_human_authors_30d)}
              </strong>{" "}
              active human PR{" "}
              {summary.active_human_authors_30d === 1 ? "author" : "authors"} in the last 30
              days vs{" "}
              <strong className="tabular font-semibold">
                {formatInt(summary.paid_seats)}
              </strong>{" "}
              paid {summary.paid_seats === 1 ? "seat" : "seats"} — adjust your seat pack in
              Stripe anytime.{" "}
              <span className="text-[var(--ink-secondary)]">
                Reviews are never blocked by contributor count, and AI bots remain 100% free.
              </span>
            </div>
          </div>
          {summary.has_stripe_customer && summary.stripe_configured && canEdit && (
            <button
              type="button"
              disabled={portalDisabled}
              onClick={() => void handleOpenPortal()}
              className={buttonSecondaryCls}
            >
              Adjust seats in Stripe
              <ExternalLink className="h-3.5 w-3.5" />
            </button>
          )}
        </div>
      )}

      {/* Card 1: Plan & Status */}
      <SectionCard
        icon={<CreditCard className="h-4 w-4 text-[var(--accent)]" />}
        title={`${formatPlanTier(summary.plan_tier)} Plan`}
        badge={<StatusPill kind={statusPill.kind}>{statusPill.label}</StatusPill>}
        description={
          <>
            Organization{" "}
            <span className="font-mono text-[12px] text-[var(--ink-primary)]">
              {summary.org_login}
            </span>{" "}
            · Flat{" "}
            <span className="tabular font-medium text-[var(--ink-primary)]">
              ${pricePerSeat}/seat/mo
            </span>{" "}
            BYOK pricing with 0% LLM markup.
          </>
        }
        actions={
          <>
            {!canEdit && <ReadOnlyPill label="View only · Org admins can manage billing" />}
            <button
              type="button"
              disabled={refreshing}
              onClick={() => void loadSummary({ silent: true })}
              className={buttonSecondaryCls}
            >
              <RefreshCw className={`h-3.5 w-3.5 ${refreshing ? "animate-spin" : ""}`} />
              Refresh
            </button>
          </>
        }
        bodyClassName="space-y-5 p-5"
      >
        {/* Monthly Total & Trial Details */}
        <div className="grid gap-5 sm:grid-cols-[1fr_auto] sm:items-end">
          <div>
            <div className="text-[11.5px] font-semibold uppercase tracking-[0.02em] text-[var(--ink-muted)]">
              Current seat pack
            </div>
            <div className="mt-1 flex flex-wrap items-baseline gap-2.5">
              <span className="tabular text-[24px] font-semibold tracking-[-0.025em] text-[var(--ink-primary)]">
                {formatUsd(currentMonthlyTotal, 0)}
                <span className="text-[14px] font-normal text-[var(--ink-muted)]">/mo</span>
              </span>
              <span className="tabular text-[13px] text-[var(--ink-secondary)]">
                {formatInt(summary.paid_seats)}{" "}
                {summary.paid_seats === 1 ? "seat" : "seats"} × ${pricePerSeat}/mo
              </span>
            </div>
            <p className="mt-1.5 text-[12px] text-[var(--ink-muted)]">
              {isTrialing ? (
                trialExpired ? (
                  <>
                    Your 14-day free trial ended
                    {trialEndFormatted ? (
                      <>
                        {" "}
                        on{" "}
                        <span className="font-medium text-[var(--ink-secondary)]">
                          {trialEndFormatted}
                        </span>
                      </>
                    ) : null}
                    . Choose a seat pack below to resume automated PR reviews.
                  </>
                ) : (
                  <>
                    {trialEndFormatted ? (
                      <>
                        Free trial ends on{" "}
                        <span className="font-medium text-[var(--ink-secondary)]">
                          {trialEndFormatted}
                        </span>
                        .{" "}
                      </>
                    ) : null}
                    {!summary.has_stripe_customer
                      ? "No card required during your trial — start a subscription anytime below to avoid interruption."
                      : "Your Stripe billing profile is connected."}
                  </>
                )
              ) : isPastDue ? (
                "Your latest invoice payment failed. Update your payment method in Stripe to keep automated PR reviews active."
              ) : isCanceled ? (
                "Subscription is canceled. Choose a seat pack below to reactivate Team reviews."
              ) : (
                "Flat per-seat pricing with pooled daily PR allowance and unlimited free AI bot reviews."
              )}
            </p>
          </div>

          {showPortalPrimary && (
            <div className="flex flex-wrap items-center gap-2">
              <button
                type="button"
                disabled={portalDisabled}
                title={
                  !summary.stripe_configured
                    ? "Stripe billing is not configured on this instance"
                    : !canEdit
                      ? "Only organization admins can manage billing"
                      : "Update seat quantity, payment methods, and invoices in Stripe"
                }
                onClick={() => void handleOpenPortal()}
                className={buttonPrimaryLgCls}
              >
                {portalBusy ? (
                  <>
                    <Loader2 className="h-4 w-4 animate-spin" />
                    Opening Stripe…
                  </>
                ) : (
                  <>
                    Manage Seats &amp; Invoices in Stripe
                    <ExternalLink className="h-3.5 w-3.5" />
                  </>
                )}
              </button>
            </div>
          )}
        </div>

        {/* Subscription Checkout / Seat Selector (shown when no active/past-due Stripe subscription yet) */}
        {showCheckoutForm && (
          <div className="rounded-lg border border-[var(--border-hairline)] bg-[var(--bg-canvas)] p-4">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div>
                <div className="text-[13px] font-semibold text-[var(--ink-primary)]">
                  {isCanceled ? "Reactivate Team subscription" : "Start Team subscription"}
                </div>
                <p className="mt-0.5 text-[12px] text-[var(--ink-secondary)]">
                  Pick your team seat pack — you can scale seats up or down anytime in Stripe.
                </p>
              </div>
              <div className="flex flex-wrap items-center gap-1.5">
                {SEAT_PRESETS.map((preset) => {
                  const active = selectedSeats === preset;
                  return (
                    <button
                      key={preset}
                      type="button"
                      disabled={!canEdit || !summary.stripe_configured}
                      onClick={() => updateSeats(preset)}
                      className={`tabular cursor-pointer rounded-md border px-2 py-1 text-[11.5px] font-medium transition-colors disabled:cursor-not-allowed disabled:opacity-50 ${
                        active
                          ? "border-[var(--accent)] bg-[var(--accent-soft)] text-[var(--accent-ink)]"
                          : "border-[var(--border-strong)] bg-[var(--bg-surface)] text-[var(--ink-secondary)] hover:border-[var(--border-hover)] hover:text-[var(--ink-primary)]"
                      }`}
                    >
                      {preset} seats
                    </button>
                  );
                })}
              </div>
            </div>

            <div className="mt-4 flex flex-wrap items-center justify-between gap-4 border-t border-[var(--border-hairline)] pt-4">
              <div className="flex flex-wrap items-center gap-3">
                <div className="inline-flex items-center gap-1.5">
                  <button
                    type="button"
                    aria-label="Decrease seats"
                    disabled={
                      !canEdit || !summary.stripe_configured || selectedSeats <= MIN_SEATS
                    }
                    onClick={() => updateSeats(selectedSeats - 1)}
                    className={`inline-flex h-9 w-9 shrink-0 cursor-pointer items-center justify-center rounded-md border border-[var(--border-strong)] bg-[var(--bg-surface)] text-[var(--ink-secondary)] shadow-[var(--shadow-control)] transition-colors hover:border-[var(--border-hover)] hover:bg-[var(--bg-hover)] hover:text-[var(--ink-primary)] ${controlFocusCls} disabled:cursor-not-allowed disabled:opacity-45`}
                  >
                    <Minus className="h-3.5 w-3.5" />
                  </button>
                  <input
                    type="number"
                    min={MIN_SEATS}
                    max={MAX_SEATS}
                    step={1}
                    aria-label="Number of paid seats"
                    disabled={!canEdit || !summary.stripe_configured}
                    value={seatInputDraft}
                    onChange={(e) => {
                      const raw = e.target.value;
                      setSeatInputDraft(raw);
                      const parsed = Number(raw);
                      if (Number.isFinite(parsed) && parsed >= MIN_SEATS) {
                        setSelectedSeats(clampSeats(parsed));
                      }
                    }}
                    onBlur={() => setSeatInputDraft(String(selectedSeats))}
                    className={`tabular w-[76px] text-center font-medium ${inputLgCls}`}
                  />
                  <button
                    type="button"
                    aria-label="Increase seats"
                    disabled={
                      !canEdit || !summary.stripe_configured || selectedSeats >= MAX_SEATS
                    }
                    onClick={() => updateSeats(selectedSeats + 1)}
                    className={`inline-flex h-9 w-9 shrink-0 cursor-pointer items-center justify-center rounded-md border border-[var(--border-strong)] bg-[var(--bg-surface)] text-[var(--ink-secondary)] shadow-[var(--shadow-control)] transition-colors hover:border-[var(--border-hover)] hover:bg-[var(--bg-hover)] hover:text-[var(--ink-primary)] ${controlFocusCls} disabled:cursor-not-allowed disabled:opacity-45`}
                  >
                    <Plus className="h-3.5 w-3.5" />
                  </button>
                </div>

                <div className="text-[12.5px] text-[var(--ink-secondary)]">
                  <span className="tabular font-semibold text-[var(--ink-primary)]">
                    {formatUsd(selectedMonthlyTotal, 0)}/mo
                  </span>{" "}
                  ·{" "}
                  <span className="tabular font-medium text-[var(--ink-primary)]">
                    {formatInt(selectedPooledDailyPrs)} PRs/day
                  </span>{" "}
                  pooled
                </div>
              </div>

              <div className="flex flex-wrap items-center gap-2">
                {summary.has_stripe_customer && (
                  <button
                    type="button"
                    disabled={portalDisabled}
                    onClick={() => void handleOpenPortal()}
                    className={buttonSecondaryLgCls}
                  >
                    {portalBusy ? (
                      <>
                        <Loader2 className="h-4 w-4 animate-spin" />
                        Opening Stripe…
                      </>
                    ) : (
                      <>
                        Manage Seats &amp; Invoices in Stripe
                        <ExternalLink className="h-3.5 w-3.5" />
                      </>
                    )}
                  </button>
                )}
                <button
                  type="button"
                  disabled={checkoutDisabled}
                  title={
                    !summary.stripe_configured
                      ? "Stripe billing is not configured on this instance"
                      : !canEdit
                        ? "Only organization admins can subscribe"
                        : `Start Stripe Checkout for ${selectedSeats} seats`
                  }
                  onClick={() => void handleStartCheckout()}
                  className={buttonPrimaryLgCls}
                >
                  {checkoutBusy ? (
                    <>
                      <Loader2 className="h-4 w-4 animate-spin" />
                      Redirecting to Stripe…
                    </>
                  ) : (
                    <>
                      {isCanceled ? "Reactivate Subscription" : "Subscribe with Stripe"}
                      <ExternalLink className="h-3.5 w-3.5" />
                    </>
                  )}
                </button>
              </div>
            </div>

            {!canEdit && (
              <p className="mt-3 text-[11.5px] text-[var(--ink-muted)]">
                Only GitHub organization admins can start subscriptions or open the Stripe
                billing portal.
              </p>
            )}
          </div>
        )}

        {showPortalPrimary && !canEdit && (
          <p className="text-[11.5px] text-[var(--ink-muted)]">
            Only GitHub organization admins can modify seats or access Stripe invoices.
          </p>
        )}
      </SectionCard>

      {/* Cards 2 & 3: Pooled Daily PR Allowance + Active Contributors & Free AI Bots */}
      <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
        {/* Card 2: Pooled Daily PR Allowance */}
        <SectionCard
          className="flex flex-col"
          bodyClassName="flex-1 p-5"
          icon={<Gauge className="h-4 w-4 text-[#0f766e]" />}
          title="Pooled Daily PR Allowance"
          actions={
            <span className="tabular rounded-full bg-[var(--bg-subtle)] px-2 py-0.5 text-[11px] font-medium text-[var(--ink-secondary)]">
              {prPct}% used today
            </span>
          }
          footer="Allowance resets every day at 00:00 UTC. Quiet teammates automatically lend headroom to high-velocity engineers."
        >
          <div className="flex items-baseline gap-2">
            <span className="tabular text-[24px] font-semibold tracking-[-0.025em] text-[var(--ink-primary)]">
              {formatInt(prUsed)}
            </span>
            <span className="tabular text-[14px] text-[var(--ink-muted)]">
              / {formatInt(prLimit)} PRs today (UTC)
            </span>
          </div>

          <div
            role="progressbar"
            aria-label="Pooled daily PR allowance used today"
            aria-valuenow={prUsed}
            aria-valuemin={0}
            aria-valuemax={Math.max(1, prLimit)}
            className="mt-3 h-2 w-full overflow-hidden rounded-full bg-[var(--bg-subtle)]"
          >
            <div
              className={`h-full rounded-full transition-all ${prBarCls}`}
              style={{ width: `${prPct}%` }}
            />
          </div>

          <p className="mt-3 text-[12px] text-[var(--ink-secondary)]">
            {isStandardPooledLimit ? (
              <>
                <span className="tabular font-medium text-[var(--ink-primary)]">
                  {DEFAULT_PRS_PER_SEAT} PRs/day × {formatInt(Math.max(1, summary.paid_seats))}{" "}
                  paid {Math.max(1, summary.paid_seats) === 1 ? "seat" : "seats"}
                </span>{" "}
                pooled across the entire organization.
              </>
            ) : (
              <>
                Custom organization allowance of{" "}
                <span className="tabular font-medium text-[var(--ink-primary)]">
                  {formatInt(prLimit)} PRs/day
                </span>{" "}
                pooled across all repositories.
              </>
            )}
          </p>
        </SectionCard>

        {/* Card 3: Active Contributors & Free AI Bots */}
        <SectionCard
          className="flex flex-col"
          bodyClassName="flex-1 p-5"
          icon={<Users className="h-4 w-4 text-[var(--accent)]" />}
          title="Active Contributors & Free AI Bots"
          actions={
            summary.seat_nudge_active ? (
              <span className="rounded-full border border-[#fedf89] bg-[var(--p1-soft)] px-2 py-0.5 text-[11px] font-medium text-[var(--p1)]">
                Above seat pack
              </span>
            ) : (
              <span className="rounded-full border border-[#abefc6] bg-[#ecfdf3] px-2 py-0.5 text-[11px] font-medium text-[#067647]">
                Within seat pack
              </span>
            )
          }
          footer={
            summary.seat_nudge_active
              ? "Soft seat count: reviews continue uninterrupted. Adjust seats in Stripe whenever convenient."
              : "Only distinct human PR authors from the last 30 days are compared against your seat pack."
          }
        >
          <div className="flex items-baseline gap-2">
            <span className="tabular text-[24px] font-semibold tracking-[-0.025em] text-[var(--ink-primary)]">
              {formatInt(summary.active_human_authors_30d)}
            </span>
            <span className="tabular text-[13.5px] text-[var(--ink-muted)]">
              active human PR authors (30d) vs {formatInt(summary.paid_seats)} paid{" "}
              {summary.paid_seats === 1 ? "seat" : "seats"}
            </span>
          </div>

          {/* Dedicated Free AI Bots Highlight Badge */}
          <div className="mt-3.5 inline-flex items-center gap-2 rounded-md border border-[#abefc6] bg-[#ecfdf3] px-3 py-1.5 text-[12px] font-medium text-[#067647]">
            <Bot className="h-3.5 w-3.5 shrink-0" />
            <span className="tabular">
              {formatInt(summary.bot_prs_reviewed_30d)} AI bot{" "}
              {summary.bot_prs_reviewed_30d === 1 ? "PR" : "PRs"} reviewed free
            </span>
            <span className="rounded bg-white/80 px-1.5 py-0.5 text-[10.5px] font-semibold uppercase tracking-[0.02em] text-[#067647]">
              30d · $0
            </span>
          </div>

          <p className="mt-3 text-[12px] text-[var(--ink-secondary)]">
            Dependabot, Renovate, Devin, Cursor, Codex, and all GitHub{" "}
            <code className="rounded bg-[var(--bg-subtle)] px-1 py-0.5 font-mono text-[11px]">
              [bot]
            </code>{" "}
            PRs are 100% free and never count toward paid seats.
          </p>
        </SectionCard>
      </div>

      {/* Card 4: BYOK LLM API Spend */}
      <SectionCard
        icon={<Coins className="h-4 w-4 text-[var(--accent)]" />}
        title="BYOK Model Spend (Last 30 Days)"
        badge={
          <span className="inline-flex items-center gap-1 rounded-full border border-[#abefc6] bg-[#ecfdf3] px-2 py-0.5 text-[11px] font-medium text-[#067647]">
            <ShieldCheck className="h-3 w-3" />
            0% Bisect markup
          </span>
        }
        description="Estimated token spend billed directly by Google Gemini, Anthropic Claude, or OpenAI using your org's encrypted API key."
        actions={
          <>
            {onOpenModelsTab ? (
              <button
                type="button"
                onClick={onOpenModelsTab}
                className={buttonSecondaryCls}
              >
                <KeyRound className="h-3.5 w-3.5" />
                Models &amp; API
              </button>
            ) : (
              <Link href="/settings?tab=reviewer" className={buttonSecondaryCls}>
                <KeyRound className="h-3.5 w-3.5" />
                Models &amp; API
              </Link>
            )}
            <Link href="/analytics/usage" className={buttonSecondaryCls}>
              Usage &amp; spend
              <ArrowUpRight className="h-3.5 w-3.5" />
            </Link>
          </>
        }
        bodyClassName="p-5"
      >
        <div className="grid grid-cols-1 gap-4 sm:grid-cols-3">
          <div className="rounded-md border border-[var(--border-hairline)] bg-[var(--bg-canvas)] px-4 py-3">
            <div className="text-[11px] font-semibold uppercase tracking-[0.02em] text-[var(--ink-muted)]">
              30-day BYOK spend
            </div>
            <div className="tabular mt-1 text-[22px] font-semibold tracking-[-0.02em] text-[var(--ink-primary)]">
              {formatUsd(summary.byok_spend_30d_usd)}
            </div>
            <div className="mt-0.5 text-[11.5px] text-[var(--ink-muted)]">
              Paid directly to your LLM provider
            </div>
          </div>

          <div className="rounded-md border border-[var(--border-hairline)] bg-[var(--bg-canvas)] px-4 py-3">
            <div className="text-[11px] font-semibold uppercase tracking-[0.02em] text-[var(--ink-muted)]">
              Daily spend cap
            </div>
            <div className="tabular mt-1 text-[22px] font-semibold tracking-[-0.02em] text-[var(--ink-primary)]">
              {summary.daily_spend_cap_usd != null
                ? formatUsd(summary.daily_spend_cap_usd)
                : "No cap"}
            </div>
            <div className="mt-0.5 text-[11.5px] text-[var(--ink-muted)]">
              {summary.daily_spend_cap_usd != null
                ? "Daily automated review guardrail"
                : "Unlimited daily provider usage"}
            </div>
          </div>

          <div className="rounded-md border border-[var(--border-hairline)] bg-[var(--bg-canvas)] px-4 py-3">
            <div className="text-[11px] font-semibold uppercase tracking-[0.02em] text-[var(--ink-muted)]">
              Monthly spend cap
            </div>
            <div className="tabular mt-1 text-[22px] font-semibold tracking-[-0.02em] text-[var(--ink-primary)]">
              {summary.monthly_spend_cap_usd != null
                ? formatUsd(summary.monthly_spend_cap_usd)
                : "No cap"}
            </div>
            <div className="mt-0.5 text-[11.5px] text-[var(--ink-muted)]">
              {summary.monthly_spend_cap_usd != null
                ? "Monthly automated review guardrail"
                : "Unlimited monthly provider usage"}
            </div>
          </div>
        </div>
      </SectionCard>
    </PageContainer>
  );
}
