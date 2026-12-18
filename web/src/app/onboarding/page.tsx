"use client";

import {
  AlertCircle,
  ArrowLeft,
  ArrowRight,
  Bell,
  Bot,
  Building2,
  Check,
  CheckCircle2,
  Coins,
  ExternalLink,
  Eye,
  EyeOff,
  FlaskConical,
  FolderGit2,
  Gauge,
  KeyRound,
  Loader2,
  Plug,
  RefreshCw,
  Rocket,
  Scale,
  ShieldCheck,
  Sparkles,
  User,
} from "lucide-react";
import Link from "next/link";
import { useSearchParams } from "next/navigation";
import { Suspense, useCallback, useEffect, useMemo, useRef, useState } from "react";

import { useAuth } from "@/components/auth-context";
import { CapabilitiesMatrix, permissionTierLabel } from "@/components/capabilities-matrix";
import { RoePageLoader } from "@/components/loading";
import { RepoActivationMatrix } from "@/components/repo-activation-matrix";
import { RoeLogo } from "@/components/roe-logo";
import { ProviderBadge } from "@/components/severity-badge";
import {
  buttonPrimaryLgCls,
  buttonSecondaryCls,
  buttonSecondaryLgCls,
  inputLgCls,
  PageContainer,
  SectionCard,
  SegmentedControl,
  Select,
  StatusPill,
} from "@/components/ui";
import {
  ApiError,
  apiFetch,
  completeOnboarding,
  DEFAULT_PROVIDER_MODEL_PRESETS,
  formatInt,
  getBillingSummary,
  invalidateApiCache,
  isAbortError,
  LLM_PROVIDER_META,
  LLM_PROVIDERS,
  normalizeLlmProvider,
  resolveProviderPresets,
  safeGithubUrl,
  syncOrgPermissions,
  updateOrgSpendCaps,
} from "@/lib/api";
import type {
  BillingSummaryResponse,
  LlmProvider,
  OrgSummary,
  ProviderKeyTestResponse,
  ProviderKeyUpdateResponse,
  RepoSetting,
  ReviewerBackendSetting,
} from "@/lib/types";

type OnboardingStep = 1 | 2 | 3 | 4;

const CUSTOM_MODEL_OPTION = "__custom__";
const MODEL_ID_PATTERN = /^[A-Za-z0-9][A-Za-z0-9._:/-]{0,63}$/;
const MAX_MODEL_ID_LENGTH = 64;

const PROVIDER_KEY_PLACEHOLDERS: Record<LlmProvider, string> = {
  gemini: "AIza…",
  anthropic: "sk-ant-…",
  openai: "sk-…",
};

function parseStepParam(raw: string | null): OnboardingStep | null {
  const norm = (raw || "").trim().toLowerCase();
  if (norm === "1" || norm === "github" || norm === "org" || norm === "install") return 1;
  if (norm === "2" || norm === "provider" || norm === "llm" || norm === "key") return 2;
  if (norm === "3" || norm === "repos" || norm === "repositories") return 3;
  if (norm === "4" || norm === "ready" || norm === "done" || norm === "launch") return 4;
  return null;
}

function OnboardingWizardContent() {
  const params = useSearchParams();
  const stepParam = params.get("step");
  const installParam = params.get("install");

  const {
    auth,
    canEditSettings,
    agyEnabled,
    billingEnabled,
    deploymentMode,
    orgs,
    activeOrg,
    githubAppInstallUrl,
    switchingOrg,
    refreshAuth,
    switchOrg,
  } = useAuth();

  const isSaas = deploymentMode === "saas";
  const selectedOrg: OrgSummary | null = activeOrg ?? (orgs.length > 0 ? orgs[0] : null);
  const selectedOrgId = selectedOrg?.id ?? null;

  const requestedStep = parseStepParam(stepParam);
  const [step, setStep] = useState<OnboardingStep>(() =>
    requestedStep && selectedOrg ? requestedStep : 1
  );
  const pendingRequestedStepRef = useRef<OnboardingStep | null>(requestedStep);
  const lastStepParamRef = useRef<string | null>(stepParam);
  const refreshedForStepParamRef = useRef(false);

  // Step 1 state
  const [refreshingOrgs, setRefreshingOrgs] = useState(false);
  const [syncingPerms, setSyncingPerms] = useState(false);
  const [step1Error, setStep1Error] = useState<string | null>(null);
  const [step1Notice, setStep1Notice] = useState<string | null>(null);

  // Loaded org context
  const [reviewerData, setReviewerData] = useState<ReviewerBackendSetting | null>(null);
  const [billingSummary, setBillingSummary] = useState<BillingSummaryResponse | null>(null);
  const [loadingOrgData, setLoadingOrgData] = useState(false);

  // Step 2 BYOK + models + spend cap state
  const [provider, setProvider] = useState<LlmProvider>("gemini");
  const [apiKey, setApiKey] = useState("");
  const [showApiKey, setShowApiKey] = useState(false);
  const [reviewModel, setReviewModel] = useState(DEFAULT_PROVIDER_MODEL_PRESETS.gemini.review[0]);
  const [fastModel, setFastModel] = useState(DEFAULT_PROVIDER_MODEL_PRESETS.gemini.fast[0]);
  const [reviewCustomMode, setReviewCustomMode] = useState(false);
  const [fastCustomMode, setFastCustomMode] = useState(false);
  const [monthlyBudgetInput, setMonthlyBudgetInput] = useState("");
  const [testingKey, setTestingKey] = useState(false);
  const [testResult, setTestResult] = useState<ProviderKeyTestResponse | null>(null);
  const [savingKey, setSavingKey] = useState(false);
  const [step2Error, setStep2Error] = useState<string | null>(null);
  const [step2SavedNotice, setStep2SavedNotice] = useState<string | null>(null);

  // Step 3 repos & default trigger mode state
  const [syncedRepos, setSyncedRepos] = useState<RepoSetting[]>([]);
  const [defaultTriggerMode, setDefaultTriggerMode] = useState<"push" | "mention">("push");
  const [savingTriggerMode, setSavingTriggerMode] = useState(false);
  const [finishingOnboarding, setFinishingOnboarding] = useState(false);
  const [step3Error, setStep3Error] = useState<string | null>(null);

  const orgDataCtrlRef = useRef<AbortController | null>(null);

  const loadOrgContext = useCallback(async (orgId: number | null) => {
    orgDataCtrlRef.current?.abort();
    if (!orgId) {
      setReviewerData(null);
      setBillingSummary(null);
      setLoadingOrgData(false);
      return;
    }
    const ctrl = new AbortController();
    orgDataCtrlRef.current = ctrl;
    setLoadingOrgData(true);
    try {
      const [reviewerRes, billingRes, defaultsRes] = await Promise.all([
        apiFetch<ReviewerBackendSetting>("/api/settings/reviewer", {
          signal: ctrl.signal,
        }).catch((err) => {
          if (isAbortError(err)) throw err;
          return null;
        }),
        getBillingSummary({ signal: ctrl.signal }).catch((err) => {
          if (isAbortError(err)) throw err;
          return null;
        }),
        apiFetch<{ trigger_mode?: string }>("/api/settings/defaults", {
          signal: ctrl.signal,
        }).catch((err) => {
          if (isAbortError(err)) throw err;
          return null;
        }),
      ]);
      if (ctrl.signal.aborted) return;
      setReviewerData(reviewerRes);
      setBillingSummary(billingRes);

      if (defaultsRes?.trigger_mode === "mention" || defaultsRes?.trigger_mode === "push") {
        setDefaultTriggerMode(defaultsRes.trigger_mode);
      }

      if (billingRes?.monthly_spend_cap_usd != null && billingRes.monthly_spend_cap_usd > 0) {
        setMonthlyBudgetInput(String(billingRes.monthly_spend_cap_usd));
      } else {
        setMonthlyBudgetInput("");
      }

      if (reviewerRes) {
        const configured = reviewerRes.configured_providers;
        let nextProv: LlmProvider = "gemini";
        if (reviewerRes.provider) {
          nextProv = normalizeLlmProvider(reviewerRes.provider);
        } else if (configured && !configured.gemini && configured.anthropic) {
          nextProv = "anthropic";
        } else if (configured && !configured.gemini && configured.openai) {
          nextProv = "openai";
        }
        setProvider(nextProv);
        const presets = resolveProviderPresets(reviewerRes.available_models);
        const nextReview = reviewerRes.review_model || presets[nextProv].review[0];
        const nextFast = reviewerRes.fast_model || presets[nextProv].fast[0];
        setReviewModel(nextReview);
        setFastModel(nextFast);
        setReviewCustomMode(!presets[nextProv].review.includes(nextReview));
        setFastCustomMode(!presets[nextProv].fast.includes(nextFast));
      }
    } catch (err) {
      if (isAbortError(err) || ctrl.signal.aborted) return;
    } finally {
      if (orgDataCtrlRef.current === ctrl) {
        orgDataCtrlRef.current = null;
      }
      if (!ctrl.signal.aborted) {
        setLoadingOrgData(false);
      }
    }
  }, []);

  useEffect(() => {
    if (!isSaas) return;
    void loadOrgContext(selectedOrgId);
    return () => {
      orgDataCtrlRef.current?.abort();
    };
  }, [isSaas, selectedOrgId, loadOrgContext]);

  useEffect(() => {
    if (lastStepParamRef.current !== stepParam) {
      lastStepParamRef.current = stepParam;
      pendingRequestedStepRef.current = parseStepParam(stepParam);
    }
    if (!isSaas) return;
    if (orgs.length === 0) {
      if (step !== 1) {
        setStep(1);
      }
      if (
        pendingRequestedStepRef.current !== null &&
        pendingRequestedStepRef.current > 1 &&
        !refreshedForStepParamRef.current
      ) {
        refreshedForStepParamRef.current = true;
        void refreshAuth({ force: true });
      }
      return;
    }
    if (pendingRequestedStepRef.current !== null) {
      const targetStep = pendingRequestedStepRef.current;
      pendingRequestedStepRef.current = null;
      setStep(targetStep);
    }
  }, [isSaas, orgs.length, stepParam, step, refreshAuth]);

  // Auto-refresh workspaces when returning from GitHub's app install tab while on Step 1 with 0 workspaces.
  useEffect(() => {
    if (!isSaas || step !== 1 || orgs.length > 0) return;
    const onFocus = () => {
      void refreshAuth({ force: true });
    };
    window.addEventListener("focus", onFocus);
    return () => window.removeEventListener("focus", onFocus);
  }, [isSaas, step, orgs.length, refreshAuth]);

  useEffect(() => {
    if (orgs.length > 0 && step1Notice) {
      setStep1Notice(null);
    }
  }, [orgs.length, step1Notice]);

  const handleRefreshOrgs = async () => {
    const hadNoOrgs = orgs.length === 0;
    setRefreshingOrgs(true);
    setStep1Error(null);
    setStep1Notice(null);
    try {
      await refreshAuth({ force: true });
      if (hadNoOrgs) {
        setStep1Notice(
          "Checked connected GitHub workspaces. If your account or org still isn't listed, finish installing the GitHub App and click Refresh again."
        );
      }
    } catch (err) {
      setStep1Error(
        err instanceof ApiError
          ? err.detail
          : "Could not refresh connected GitHub workspaces."
      );
    } finally {
      setRefreshingOrgs(false);
    }
  };

  const handleSyncPermissions = async () => {
    if (!canEditSettings || syncingPerms) return;
    setSyncingPerms(true);
    setStep1Error(null);
    try {
      await syncOrgPermissions();
      await refreshAuth({ force: true });
      await loadOrgContext(selectedOrgId);
    } catch (err) {
      if (err instanceof ApiError && err.status === 403) {
        void refreshAuth({ force: true });
      }
      setStep1Error(
        err instanceof ApiError ? err.detail : "Could not refresh GitHub App permissions."
      );
    } finally {
      setSyncingPerms(false);
    }
  };

  const handleSelectOrg = async (org: OrgSummary) => {
    setStep1Error(null);
    setStep1Notice(null);
    if (activeOrg?.id === org.id) return;
    try {
      await switchOrg(org.id);
      setStep2SavedNotice(null);
      setTestResult(null);
      setStep2Error(null);
      setApiKey("");
    } catch (err) {
      setStep1Error(
        err instanceof ApiError
          ? err.detail
          : "Could not switch to the selected workspace."
      );
    }
  };

  const handleContinueFromStep1 = async () => {
    if (!selectedOrg) {
      setStep1Error(
        "Install the Bisect GitHub App on your personal account or organization first, then click Refresh workspaces."
      );
      return;
    }
    if (!activeOrg || activeOrg.id !== selectedOrg.id) {
      try {
        await switchOrg(selectedOrg.id);
      } catch (err) {
        setStep1Error(
          err instanceof ApiError
            ? err.detail
            : "Could not activate the selected workspace."
        );
        return;
      }
    }
    setStep1Error(null);
    setStep(2);
  };

  const configuredProviders = reviewerData?.configured_providers ?? {
    gemini: false,
    anthropic: false,
    openai: false,
  };
  const hasAnyConfiguredKey = Boolean(
    configuredProviders.gemini ||
      configuredProviders.anthropic ||
      configuredProviders.openai ||
      reviewerData?.api_key_configured
  );
  const selectedProviderConfigured = Boolean(configuredProviders[provider]);
  const selectedKeyPreview = reviewerData?.provider_key_previews?.[provider] ?? null;
  const selectedMeta = LLM_PROVIDER_META[provider];
  const allPresets = useMemo(
    () => resolveProviderPresets(reviewerData?.available_models),
    [reviewerData?.available_models]
  );
  const reviewPresets = allPresets[provider].review;
  const fastPresets = allPresets[provider].fast;

  const reviewSelectOptions = useMemo(
    () => [
      ...reviewPresets.map((id, idx) => ({
        value: id,
        label: idx === 0 ? `${id} (Recommended)` : id,
      })),
      { value: CUSTOM_MODEL_OPTION, label: "Custom model ID…" },
    ],
    [reviewPresets]
  );
  const fastSelectOptions = useMemo(
    () => [
      ...fastPresets.map((id, idx) => ({
        value: id,
        label: idx === 0 ? `${id} (Recommended)` : id,
      })),
      { value: CUSTOM_MODEL_OPTION, label: "Custom model ID…" },
    ],
    [fastPresets]
  );

  const handleSelectProvider = (nextProvider: LlmProvider) => {
    setProvider(nextProvider);
    setReviewModel(allPresets[nextProvider].review[0]);
    setFastModel(allPresets[nextProvider].fast[0]);
    setReviewCustomMode(false);
    setFastCustomMode(false);
    setApiKey("");
    setShowApiKey(false);
    setTestResult(null);
    setStep2Error(null);
    setStep2SavedNotice(null);
  };

  const handleTestKey = async () => {
    if (!canEditSettings) return;
    const trimmedKey = apiKey.trim();
    if (!trimmedKey && !selectedProviderConfigured) {
      setStep2Error(`Paste your ${selectedMeta.label} API key first.`);
      return;
    }
    setTestingKey(true);
    setStep2Error(null);
    setTestResult(null);
    try {
      const res = await apiFetch<ProviderKeyTestResponse>("/api/settings/provider-key/test", {
        method: "POST",
        body: JSON.stringify({
          provider,
          ...(trimmedKey ? { api_key: trimmedKey } : {}),
        }),
      });
      setTestResult(res);
    } catch (err) {
      if (err instanceof ApiError && err.status === 403) {
        void refreshAuth({ force: true });
      }
      setTestResult({
        ok: false,
        detail:
          err instanceof ApiError
            ? err.detail
            : `Could not verify the ${selectedMeta.label} API key right now.`,
      });
    } finally {
      setTestingKey(false);
    }
  };

  const handleSaveEncryptedKey = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!canEditSettings) return;
    const trimmedKey = apiKey.trim();
    const trimmedReview = reviewModel.trim();
    const trimmedFast = fastModel.trim();

    if (!trimmedKey && !selectedProviderConfigured) {
      setStep2Error(`Enter your ${selectedMeta.label} API key to save.`);
      return;
    }
    if (!trimmedReview || !trimmedFast) {
      setStep2Error("Both review model and fast / triage model identifiers are required.");
      return;
    }
    for (const candidate of [trimmedReview, trimmedFast]) {
      if (
        candidate.length > MAX_MODEL_ID_LENGTH ||
        !MODEL_ID_PATTERN.test(candidate) ||
        candidate.includes("..") ||
        candidate.includes("//")
      ) {
        setStep2Error(
          "Model identifiers must start with a letter or number and contain only letters, numbers, and . _ : / -."
        );
        return;
      }
    }

    let monthlyCap: number | null = null;
    if (monthlyBudgetInput.trim() !== "") {
      const parsed = Number(monthlyBudgetInput.trim());
      if (!Number.isFinite(parsed) || parsed < 0) {
        setStep2Error(
          "Monthly USD spend cap must be a non-negative number, or left blank for no cap."
        );
        return;
      }
      monthlyCap = parsed > 0 ? parsed : null;
    }

    setSavingKey(true);
    setStep2Error(null);
    setStep2SavedNotice(null);
    try {
      let keyRes: ProviderKeyUpdateResponse | null = null;
      if (trimmedKey) {
        keyRes = await apiFetch<ProviderKeyUpdateResponse>("/api/settings/provider-key", {
          method: "PUT",
          body: JSON.stringify({
            provider,
            api_key: trimmedKey,
          }),
        });
      }

      const [updatedReviewer, updatedCaps] = await Promise.all([
        apiFetch<ReviewerBackendSetting>("/api/settings/reviewer", {
          method: "PUT",
          body: JSON.stringify({
            provider,
            review_model: trimmedReview,
            fast_model: trimmedFast,
          }),
        }),
        updateOrgSpendCaps({ monthly_spend_cap_usd: monthlyCap }),
      ]);

      setReviewerData((prev) => {
        const base = updatedReviewer ?? prev;
        const prevConfigured = base?.configured_providers ?? {
          gemini: false,
          anthropic: false,
          openai: false,
        };
        const prevPreviews = base?.provider_key_previews ?? {};
        return {
          ...(base ?? {
            default_backend: "gemini-api",
            effective_backend: "gemini-api",
            override: null,
            auth_scope: "org",
            allowed_triggers: [],
            agy: null,
          }),
          provider,
          review_model: trimmedReview,
          fast_model: trimmedFast,
          api_key_configured: keyRes ? keyRes.configured : true,
          configured_providers: {
            ...prevConfigured,
            [provider]: keyRes ? keyRes.configured : true,
          },
          provider_key_previews: {
            ...prevPreviews,
            [provider]: keyRes?.masked_preview ?? prevPreviews[provider] ?? null,
          },
        };
      });

      setBillingSummary((prev) =>
        prev ? { ...prev, monthly_spend_cap_usd: updatedCaps.monthly_spend_cap_usd } : prev
      );

      setApiKey("");
      setShowApiKey(false);
      setTestResult(null);
      setStep2SavedNotice(
        keyRes
          ? `Saved encrypted ${selectedMeta.label} key${
              keyRes.masked_preview ? ` (${keyRes.masked_preview})` : ""
            } and model settings.`
          : `Updated ${selectedMeta.label} models and spend guardrail.`
      );
      setStep(3);
    } catch (err) {
      if (err instanceof ApiError && err.status === 403) {
        void refreshAuth({ force: true });
      }
      setStep2Error(
        err instanceof ApiError
          ? err.detail
          : "Could not save your provider settings. Please try again."
      );
    } finally {
      setSavingKey(false);
    }
  };

  const handleUpdateDefaultTrigger = async (mode: "push" | "mention") => {
    setDefaultTriggerMode(mode);
    if (!canEditSettings) return;
    setSavingTriggerMode(true);
    setStep3Error(null);
    try {
      await apiFetch("/api/settings/defaults", {
        method: "PUT",
        body: JSON.stringify({ trigger_mode: mode }),
      });
      // Also align already-enabled repos that user activated during onboarding
      const enabledIds = syncedRepos
        .filter((r) => r.reviews_enabled && r.trigger_mode !== mode)
        .map((r) => r.id);
      if (enabledIds.length > 0) {
        await apiFetch("/api/settings/repos/bulk", {
          method: "PATCH",
          body: JSON.stringify({
            repo_ids: enabledIds,
            patch: { trigger_mode: mode },
          }),
        });
        setSyncedRepos((prev) =>
          prev.map((r) => (enabledIds.includes(r.id) ? { ...r, trigger_mode: mode } : r))
        );
      }
    } catch (err) {
      if (err instanceof ApiError && err.status === 403) {
        void refreshAuth({ force: true });
      }
      setStep3Error(
        err instanceof ApiError ? err.detail : "Could not update default review trigger."
      );
    } finally {
      setSavingTriggerMode(false);
    }
  };

  const handleFinishStep3 = async () => {
    setStep3Error(null);
    if (canEditSettings) {
      setFinishingOnboarding(true);
      try {
        await completeOnboarding();
        await refreshAuth({ force: true });
      } catch (err) {
        if (err instanceof ApiError && err.status === 403) {
          void refreshAuth({ force: true });
        }
        setStep3Error(
          err instanceof ApiError ? err.detail : "Could not finalize workspace onboarding."
        );
        setFinishingOnboarding(false);
        return;
      } finally {
        setFinishingOnboarding(false);
      }
    }
    setStep(4);
  };

  const providerSegmentOptions = useMemo(
    () =>
      LLM_PROVIDERS.map((id) => {
        const meta = LLM_PROVIDER_META[id];
        const configured = Boolean(configuredProviders[id]);
        return {
          value: id,
          label: meta.label,
          indicator: (
            <span
              className={`h-1.5 w-1.5 shrink-0 rounded-full ${
                configured ? "bg-emerald-500" : "bg-[var(--border-hover)]"
              }`}
              aria-hidden="true"
            />
          ),
        };
      }),
    [configuredProviders]
  );

  const safeInstallUrl = safeGithubUrl(
    billingSummary?.install_app_url || githubAppInstallUrl
  );
  const activeCaps = billingSummary?.capabilities ?? selectedOrg?.capabilities ?? null;
  const pricePerSeat = Math.max(1, billingSummary?.price_per_seat_usd || 5);
  const trialDays = billingSummary?.trial_days_remaining;
  const isBillingActive = Boolean(billingEnabled || billingSummary?.billing_enabled);
  const enabledReviewsCount = syncedRepos.filter((r) => r.reviews_enabled).length;

  const stepsMeta: Array<{
    num: OnboardingStep;
    title: string;
    complete: boolean;
    disabled: boolean;
  }> = [
    {
      num: 1,
      title: "Connect GitHub",
      complete: orgs.length > 0,
      disabled: false,
    },
    {
      num: 2,
      title: "LLM API Key (BYOK)",
      complete: hasAnyConfiguredKey,
      disabled: orgs.length === 0,
    },
    {
      num: 3,
      title: "Repositories",
      complete: enabledReviewsCount > 0,
      disabled: orgs.length === 0,
    },
    {
      num: 4,
      title: "Ready to Review",
      complete: Boolean(selectedOrg?.setup_complete && hasAnyConfiguredKey),
      disabled: orgs.length === 0,
    },
  ];

  // Friendly self-hosted fallback banner when /onboarding is visited on a self_hosted instance.
  if (!isSaas) {
    return (
      <div className="min-h-screen bg-[var(--bg-canvas)] text-[var(--ink-primary)]">
        <header className="border-b border-[var(--border-hairline)] bg-[var(--bg-surface)]">
          <div className="mx-auto flex h-14 max-w-5xl items-center justify-between px-6">
            <div className="flex items-center gap-2.5 text-[16px] font-semibold tracking-[-0.02em] text-[var(--ink-primary)]">
              <RoeLogo className="h-[20px] w-auto shrink-0" />
              <span>bisect</span>
              <span className="rounded-full bg-[var(--bg-subtle)] px-2 py-0.5 text-[11px] font-medium text-[var(--ink-secondary)]">
                Self-hosted
              </span>
            </div>
            <Link href="/" className={buttonSecondaryCls}>
              Open dashboard
              <ArrowRight className="h-3.5 w-3.5" />
            </Link>
          </div>
        </header>

        <main>
          <PageContainer size="lg" align="center" className="py-12">
            <SectionCard
              className="mx-auto max-w-2xl"
              icon={<ShieldCheck className="h-4 w-4 text-[var(--accent-ink)]" />}
              title="This Bisect deployment is self-hosted"
              description="Cloud onboarding is only used on multi-workspace Bisect Cloud deployments."
            >
              <p className="text-[13px] leading-relaxed text-[var(--ink-secondary)]">
                Use the self-hosted setup wizard to configure your GitHub App and LLM API key, or
                head straight to your dashboard instead.
              </p>
              <div className="flex flex-wrap items-center gap-2.5 pt-1">
                {!agyEnabled && (
                  <Link href="/setup" className={buttonPrimaryLgCls}>
                    Open self-hosted setup
                    <ArrowRight className="h-4 w-4" />
                  </Link>
                )}
                <Link
                  href="/"
                  className={agyEnabled ? buttonPrimaryLgCls : buttonSecondaryLgCls}
                >
                  Open Bisect Dashboard
                  <ArrowRight className="h-4 w-4" />
                </Link>
              </div>
            </SectionCard>
          </PageContainer>
        </main>
      </div>
    );
  }

  return (
    <div className="min-h-screen bg-[var(--bg-canvas)] text-[var(--ink-primary)]">
      {/* Minimal top bar (sidebar chrome bypassed in AppShell) */}
      <header className="border-b border-[var(--border-hairline)] bg-[var(--bg-surface)]">
        <div className="mx-auto flex h-14 max-w-5xl items-center justify-between gap-3 px-6">
          <div className="flex items-center gap-2.5 text-[16px] font-semibold tracking-[-0.02em] text-[var(--ink-primary)]">
            <RoeLogo className="h-[20px] w-auto shrink-0" />
            <span>bisect</span>
            <span className="rounded-full bg-[var(--accent-soft)] px-2 py-0.5 text-[11px] font-medium text-[var(--accent-ink)]">
              {isBillingActive ? "Onboarding" : "Free · Onboarding"}
            </span>
          </div>

          <div className="flex items-center gap-3">
            {auth?.user && (
              <span className="hidden items-center gap-2 text-[12px] text-[var(--ink-secondary)] sm:inline-flex">
                {auth.user.avatar_url ? (
                  // eslint-disable-next-line @next/next/no-img-element
                  <img
                    src={auth.user.avatar_url}
                    alt={auth.user.login}
                    className="h-5 w-5 rounded-full border border-[var(--border-hairline)]"
                  />
                ) : null}
                <span className="font-mono text-[11.5px] text-[var(--ink-primary)]">
                  @{auth.user.login}
                </span>
              </span>
            )}
            {orgs.length > 0 && (
              <Link
                href="/"
                onClick={() => invalidateApiCache()}
                className={buttonSecondaryCls}
              >
                Open dashboard
                <ArrowRight className="h-3.5 w-3.5" />
              </Link>
            )}
          </div>
        </div>
      </header>

      <main>
        <PageContainer size="lg" align="center" className="sm:py-8">
          <div>
            <h1 className="text-[20px] font-semibold tracking-[-0.02em] text-[var(--ink-primary)]">
              Set up Bisect in minutes
            </h1>
            <p className="mt-1 text-[13px] text-[var(--ink-secondary)]">
              Connect your personal GitHub account or organization, add your Gemini, Claude, or
              OpenAI API key with 0% markup, and activate automated code reviews.
            </p>
          </div>

          {/* 4-step horizontal progress bar */}
          <nav aria-label="Onboarding progress" className="grid grid-cols-2 gap-2.5 sm:grid-cols-4">
            {stepsMeta.map((item) => {
              const active = step === item.num;
              return (
                <button
                  key={item.num}
                  type="button"
                  disabled={item.disabled}
                  onClick={() => setStep(item.num)}
                  className={`flex items-center gap-2.5 rounded-lg border px-3.5 py-3 text-left transition-colors ${
                    item.disabled
                      ? "cursor-not-allowed border-[var(--border-hairline)] bg-[var(--bg-surface)]/70 opacity-60"
                      : active
                        ? "cursor-pointer border-[var(--accent)] bg-[var(--bg-surface)] ring-1 ring-[var(--accent)]/20"
                        : item.complete
                          ? "cursor-pointer border-emerald-200/90 bg-[var(--bg-surface)] hover:border-[var(--border-hover)]"
                          : "cursor-pointer border-[var(--border-hairline)] bg-[var(--bg-surface)] hover:border-[var(--border-hover)]"
                  }`}
                >
                  <span
                    className={`tabular flex h-6 w-6 shrink-0 items-center justify-center rounded-full text-[12px] font-semibold ${
                      item.complete
                        ? "bg-emerald-600 text-white"
                        : active
                          ? "bg-[var(--accent)] text-white"
                          : "bg-[var(--bg-subtle)] text-[var(--ink-secondary)]"
                    }`}
                  >
                    {item.complete ? (
                      <Check className="h-3.5 w-3.5" strokeWidth={2.5} />
                    ) : (
                      item.num
                    )}
                  </span>
                  <div className="min-w-0">
                    <div className="text-[10.5px] font-medium uppercase tracking-[0.02em] text-[var(--ink-muted)]">
                      Step {item.num}
                    </div>
                    <div className="truncate text-[12.5px] font-semibold text-[var(--ink-primary)]">
                      {item.title}
                    </div>
                  </div>
                </button>
              );
            })}
          </nav>

          {/* STEP 1: Connect GitHub Personal Account or Organization */}
          {step === 1 && (
            <SectionCard
              icon={
                <svg
                  aria-hidden="true"
                  viewBox="0 0 16 16"
                  fill="currentColor"
                  className="h-4 w-4 text-[var(--ink-primary)]"
                >
                  <path d="M8 0C3.58 0 0 3.58 0 8c0 3.54 2.29 6.53 5.47 7.59.4.07.55-.17.55-.38 0-.19-.01-.82-.01-1.49-2.01.37-2.53-.49-2.69-.94-.09-.23-.48-.94-.82-1.13-.28-.15-.68-.52-.01-.53.63-.01 1.08.58 1.23.82.72 1.21 1.87.87 2.33.66.07-.52.28-.87.51-1.07-1.78-.2-3.64-.89-3.64-3.95 0-.87.31-1.59.82-2.15-.08-.2-.36-1.02.08-2.12 0 0 .67-.21 2.2.82.64-.18 1.32-.27 2-.27s1.36.09 2 .27c1.53-1.04 2.2-.82 2.2-.82.44 1.1.16 1.92.08 2.12.51.56.82 1.27.82 2.15 0 3.07-1.87 3.75-3.65 3.95.29.25.54.73.54 1.48 0 1.07-.01 1.93-.01 2.2 0 .21.15.46.55.38A8.01 8.01 0 0 0 16 8c0-4.42-3.58-8-8-8Z" />
                </svg>
              }
              title="Connect GitHub Account or Organization"
              description="Install the Bisect GitHub App on your personal account or any organization you administer — you choose which repositories to include on GitHub."
              actions={
                <button
                  type="button"
                  disabled={refreshingOrgs}
                  onClick={() => void handleRefreshOrgs()}
                  className={buttonSecondaryCls}
                >
                  <RefreshCw
                    className={`h-3.5 w-3.5 ${refreshingOrgs ? "animate-spin" : ""}`}
                  />
                  {refreshingOrgs ? "Refreshing…" : "Refresh workspaces"}
                </button>
              }
              bodyClassName="space-y-5 p-5"
            >
              {installParam === "requested" && (
                <div
                  role="status"
                  className="flex items-start gap-2.5 rounded-md border border-[#fedf89] bg-[var(--p1-soft)] px-3.5 py-2.5 text-[12.5px] text-[var(--ink-primary)]"
                >
                  <AlertCircle className="mt-0.5 h-4 w-4 shrink-0 text-[var(--p1)]" />
                  <div>
                    <strong className="font-semibold">
                      Organization owner approval requested.
                    </strong>{" "}
                    Once a GitHub owner approves the Bisect App installation, click{" "}
                    <strong>Refresh workspaces</strong> — or install Bisect on your personal
                    GitHub account right away to try it out.
                  </div>
                </div>
              )}

              {step1Error && (
                <div
                  role="alert"
                  className="flex items-start gap-2 rounded-md border border-[#fecdca] bg-[var(--p0-soft)] px-3.5 py-2.5 text-[12.5px] text-[var(--p0)]"
                >
                  <AlertCircle className="mt-0.5 h-4 w-4 shrink-0" />
                  <span>{step1Error}</span>
                </div>
              )}

              {step1Notice && (
                <div
                  role="status"
                  className="flex items-start gap-2 rounded-md border border-emerald-200 bg-emerald-50/60 px-3.5 py-2.5 text-[12.5px] text-emerald-800"
                >
                  <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0 text-emerald-600" />
                  <span>{step1Notice}</span>
                </div>
              )}

              {orgs.length === 0 ? (
                <div className="rounded-lg border border-[var(--border-hairline)] bg-[var(--bg-canvas)] p-6">
                  <div className="max-w-2xl">
                    <h3 className="text-[14px] font-semibold text-[var(--ink-primary)]">
                      Choose where to install Bisect on GitHub
                    </h3>
                    <p className="mt-1 text-[12.5px] leading-relaxed text-[var(--ink-secondary)]">
                      Click below to open GitHub&apos;s installation screen. You can install Bisect
                      on{" "}
                      <strong className="font-semibold text-[var(--ink-primary)]">
                        your personal GitHub account
                      </strong>{" "}
                      (no organization required) or{" "}
                      <strong className="font-semibold text-[var(--ink-primary)]">
                        any GitHub organization
                      </strong>
                      , and limit access to specific repositories.
                    </p>

                    <div className="mt-4 grid grid-cols-1 gap-2.5 sm:grid-cols-2">
                      <div className="rounded-md border border-[var(--border-hairline)] bg-[var(--bg-surface)] p-3 text-[12px]">
                        <div className="flex items-center gap-2 font-semibold text-[var(--ink-primary)]">
                          <User className="h-3.5 w-3.5 text-[var(--accent)]" />
                          Individual / Personal Account
                        </div>
                        <p className="mt-1 text-[var(--ink-secondary)]">
                          Pick your personal username on GitHub — you automatically get full owner
                          controls for your solo repositories.
                        </p>
                      </div>
                      <div className="rounded-md border border-[var(--border-hairline)] bg-[var(--bg-surface)] p-3 text-[12px]">
                        <div className="flex items-center gap-2 font-semibold text-[var(--ink-primary)]">
                          <Building2 className="h-3.5 w-3.5 text-[var(--accent)]" />
                          GitHub Organization
                        </div>
                        <p className="mt-1 text-[var(--ink-secondary)]">
                          Org owners manage API keys and repo settings; teammates sign in with
                          GitHub to view reviews, KB docs, and connect MCP.
                        </p>
                      </div>
                    </div>

                    <div className="mt-5 flex flex-wrap items-center gap-2.5">
                      {safeInstallUrl ? (
                        <a
                          href={safeInstallUrl}
                          className={buttonPrimaryLgCls}
                        >
                          Install Bisect GitHub App
                          <ExternalLink className="h-3.5 w-3.5" />
                        </a>
                      ) : (
                        <button
                          type="button"
                          disabled
                          title="GitHub App install URL is not configured on this server yet."
                          className={buttonPrimaryLgCls}
                        >
                          Install Bisect GitHub App
                          <ExternalLink className="h-3.5 w-3.5" />
                        </button>
                      )}

                      <button
                        type="button"
                        disabled={refreshingOrgs}
                        onClick={() => void handleRefreshOrgs()}
                        className={buttonSecondaryLgCls}
                      >
                        <RefreshCw
                          className={`h-3.5 w-3.5 ${refreshingOrgs ? "animate-spin" : ""}`}
                        />
                        {refreshingOrgs ? "Checking…" : "Refresh workspaces"}
                      </button>
                    </div>

                    {!safeInstallUrl && (
                      <p className="mt-3 text-[12px] text-[var(--p1)]">
                        The GitHub App installation URL is not configured on this server yet.
                        Contact your administrator or refresh once configured.
                      </p>
                    )}

                    <p className="mt-4 text-[11.5px] text-[var(--ink-muted)]">
                      Bisect Cloud uses read-only source permissions by default (Pull Requests,
                      Check Runs, and read-only Code). GitHub redirects you straight back to Step 2
                      after install.
                    </p>
                  </div>
                </div>
              ) : (
                <div className="space-y-5">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="text-[12.5px] font-medium text-[var(--ink-secondary)]">
                      Select the workspace to configure ({orgs.length}{" "}
                      {orgs.length === 1 ? "workspace" : "workspaces"} connected):
                    </div>
                    {safeInstallUrl && (
                      <a
                        href={safeInstallUrl}
                        target="_blank"
                        rel="noopener noreferrer"
                        className={buttonSecondaryCls}
                      >
                        Install on another account or org
                        <ExternalLink className="h-3.5 w-3.5" />
                      </a>
                    )}
                  </div>

                  <div
                    role="radiogroup"
                    aria-label="Connected GitHub workspaces"
                    className="grid grid-cols-1 gap-3 sm:grid-cols-2"
                  >
                    {orgs.map((org) => {
                      const isSelected = selectedOrg?.id === org.id;
                      const isPersonal = org.account_type === "User";
                      const isAdminRole = org.role.toLowerCase() === "admin";
                      const tier = permissionTierLabel(org.capabilities?.permission_tier);
                      return (
                        <button
                          key={org.id}
                          type="button"
                          role="radio"
                          aria-checked={isSelected}
                          disabled={switchingOrg}
                          onClick={() => void handleSelectOrg(org)}
                          className={`flex cursor-pointer items-center justify-between gap-3 rounded-lg border p-4 text-left transition-colors disabled:cursor-wait disabled:opacity-70 ${
                            isSelected
                              ? "border-[var(--accent)] bg-[var(--accent-soft)]/35 ring-1 ring-[var(--accent)]/20"
                              : "border-[var(--border-hairline)] bg-[var(--bg-surface)] hover:border-[var(--border-hover)] hover:bg-[var(--bg-canvas)]/60"
                          }`}
                        >
                          <div className="flex min-w-0 items-center gap-3">
                            <span className="flex h-9 w-9 shrink-0 items-center justify-center rounded-md bg-[var(--bg-subtle)] text-[var(--ink-secondary)]">
                              {isPersonal ? (
                                <User className="h-4 w-4" />
                              ) : (
                                <Building2 className="h-4 w-4" />
                              )}
                            </span>
                            <div className="min-w-0">
                              <div className="truncate font-mono text-[13.5px] font-semibold text-[var(--ink-primary)]">
                                {org.github_login}
                              </div>
                              <div className="mt-1 flex flex-wrap items-center gap-1.5 text-[11px]">
                                <span
                                  className={`rounded px-1.5 py-0.5 font-medium ${
                                    isAdminRole
                                      ? "bg-[var(--accent-soft)] text-[var(--accent-ink)]"
                                      : "bg-[var(--bg-subtle)] text-[var(--ink-secondary)]"
                                  }`}
                                >
                                  {isPersonal ? "Personal · Owner" : isAdminRole ? "Org Admin" : "Member"}
                                </span>
                                <span className="rounded bg-emerald-50 px-1.5 py-0.5 font-medium text-emerald-700">
                                  {isBillingActive
                                    ? org.billing_status === "trialing"
                                      ? "Free trial"
                                      : org.plan_tier || "Team"
                                    : "Free · BYOK"}
                                </span>
                                {org.capabilities?.permissions_known && (
                                  <span className="rounded bg-[var(--bg-subtle)] px-1.5 py-0.5 text-[var(--ink-secondary)]">
                                    {tier.label}
                                  </span>
                                )}
                                {org.installation_status !== "active" && (
                                  <span className="rounded bg-[var(--p1-soft)] px-1.5 py-0.5 capitalize text-[var(--p1)]">
                                    {org.installation_status}
                                  </span>
                                )}
                              </div>
                            </div>
                          </div>

                          <span
                            className={`flex h-5 w-5 shrink-0 items-center justify-center rounded-full border ${
                              isSelected
                                ? "border-[var(--accent)] bg-[var(--accent)] text-white"
                                : "border-[var(--border-strong)] bg-[var(--bg-surface)]"
                            }`}
                          >
                            {isSelected && <Check className="h-3 w-3" strokeWidth={2.75} />}
                          </span>
                        </button>
                      );
                    })}
                  </div>

                  {selectedOrg && (
                    <CapabilitiesMatrix
                      capabilities={activeCaps}
                      accountType={selectedOrg.account_type}
                      canSync={canEditSettings}
                      syncing={syncingPerms}
                      onSync={() => void handleSyncPermissions()}
                      compact
                    />
                  )}

                  {!canEditSettings && selectedOrg && (
                    <div className="rounded-md border border-[var(--border-hairline)] bg-[var(--bg-canvas)] px-3.5 py-2.5 text-[12px] text-[var(--ink-secondary)]">
                      You have <strong className="font-medium">Member</strong> access on{" "}
                      <span className="font-mono">{selectedOrg.github_login}</span>. An
                      organization admin is required to save BYOK API keys or toggle repository
                      settings.
                    </div>
                  )}

                  <div className="flex flex-wrap items-center justify-end gap-3 border-t border-[var(--border-hairline)] pt-4">
                    <button
                      type="button"
                      disabled={switchingOrg || !selectedOrg}
                      onClick={() => void handleContinueFromStep1()}
                      className={buttonPrimaryLgCls}
                    >
                      {switchingOrg ? (
                        <>
                          <Loader2 className="h-4 w-4 animate-spin" />
                          Activating workspace…
                        </>
                      ) : (
                        <>
                          Continue to LLM API Key
                          <ArrowRight className="h-4 w-4" />
                        </>
                      )}
                    </button>
                  </div>
                </div>
              )}
            </SectionCard>
          )}

          {/* STEP 2: Add LLM API Key (BYOK) + Models + Monthly Spend Cap */}
          {step === 2 && (
            <div className="grid grid-cols-1 gap-6 lg:grid-cols-[1.4fr_1fr] lg:items-start">
              <SectionCard
                icon={<KeyRound className="h-4 w-4 text-[var(--accent-ink)]" />}
                title="Add Your LLM API Key (BYOK)"
                badge={<ProviderBadge provider={provider} />}
                description={
                  <>
                    Connect Google Gemini, Anthropic Claude, or OpenAI (ChatGPT) for{" "}
                    <span className="font-mono text-[12px] text-[var(--ink-primary)]">
                      {selectedOrg?.github_login ?? "your workspace"}
                    </span>
                    .
                  </>
                }
                actions={
                  loadingOrgData ? (
                    <Loader2 className="h-4 w-4 animate-spin text-[var(--ink-muted)]" />
                  ) : undefined
                }
                bodyClassName="space-y-5 p-5"
              >
                {hasAnyConfiguredKey && (
                  <div className="flex flex-wrap items-center justify-between gap-3 rounded-md border border-emerald-200/90 bg-emerald-50/50 px-4 py-3 text-[12.5px]">
                    <div className="flex items-center gap-2 text-emerald-800">
                      <CheckCircle2 className="h-4 w-4 shrink-0 text-emerald-600" />
                      <span>
                        {step2SavedNotice ? (
                          step2SavedNotice
                        ) : selectedProviderConfigured ? (
                          <>
                            A {selectedMeta.label} key is saved
                            {selectedKeyPreview ? (
                              <>
                                {" "}
                                (
                                <code className="font-mono text-[11.5px]">
                                  {selectedKeyPreview}
                                </code>
                                )
                              </>
                            ) : null}
                            .
                          </>
                        ) : (
                          "An encrypted LLM API key is already configured for this workspace."
                        )}
                      </span>
                    </div>
                    <button
                      type="button"
                      onClick={() => setStep(3)}
                      className={buttonSecondaryCls}
                    >
                      Continue to repos
                      <ArrowRight className="h-3.5 w-3.5" />
                    </button>
                  </div>
                )}

                {!canEditSettings && (
                  <div className="rounded-md border border-[var(--border-hairline)] bg-[var(--bg-subtle)] px-3.5 py-2.5 text-[12px] text-[var(--ink-secondary)]">
                    View only. Only workspace owners / admins can test or save encrypted LLM API
                    keys.
                  </div>
                )}

                <form onSubmit={(e) => void handleSaveEncryptedKey(e)} className="space-y-5">
                  <div>
                    <span className="mb-1.5 block text-[12.5px] font-medium text-[var(--ink-primary)]">
                      LLM Provider
                    </span>
                    <SegmentedControl<LlmProvider>
                      ariaLabel="Select LLM provider"
                      value={provider}
                      options={providerSegmentOptions}
                      className="h-auto flex-wrap gap-0.5"
                      onChange={handleSelectProvider}
                    />
                    <div className="mt-1.5 flex flex-wrap items-center justify-between gap-2 text-[11.5px] text-[var(--ink-muted)]">
                      <span>{selectedMeta.summary}</span>
                      {selectedMeta.apiKeyUrl && (
                        <a
                          href={selectedMeta.apiKeyUrl}
                          target="_blank"
                          rel="noopener noreferrer"
                          className="inline-flex items-center gap-1 font-medium text-[var(--accent-ink)] hover:underline"
                        >
                          Get key from {selectedMeta.apiKeySourceLabel}
                          <ExternalLink className="h-3 w-3" />
                        </a>
                      )}
                    </div>
                  </div>

                  <div>
                    <label
                      htmlFor="onboarding-provider-api-key"
                      className="mb-1.5 block text-[12.5px] font-medium text-[var(--ink-primary)]"
                    >
                      {selectedMeta.apiLabel} key
                    </label>
                    <div className="flex flex-wrap items-center gap-2">
                      <div className="relative min-w-[220px] flex-1">
                        <input
                          id="onboarding-provider-api-key"
                          type={showApiKey ? "text" : "password"}
                          autoComplete="off"
                          spellCheck={false}
                          disabled={!canEditSettings || savingKey}
                          value={apiKey}
                          onChange={(e) => {
                            setApiKey(e.target.value);
                            if (step2Error) setStep2Error(null);
                            if (testResult) setTestResult(null);
                          }}
                          placeholder={
                            selectedProviderConfigured
                              ? "Leave blank to keep existing key, or paste new key to rotate…"
                              : PROVIDER_KEY_PLACEHOLDERS[provider]
                          }
                          className={`w-full pr-9 font-mono ${inputLgCls}`}
                        />
                        <button
                          type="button"
                          onClick={() => setShowApiKey((v) => !v)}
                          aria-label={showApiKey ? "Hide API key" : "Show API key"}
                          className="absolute right-2 top-1/2 -translate-y-1/2 rounded p-1 text-[var(--ink-muted)] hover:text-[var(--ink-primary)]"
                        >
                          {showApiKey ? (
                            <EyeOff className="h-4 w-4" />
                          ) : (
                            <Eye className="h-4 w-4" />
                          )}
                        </button>
                      </div>

                      <button
                        type="button"
                        disabled={
                          !canEditSettings ||
                          testingKey ||
                          savingKey ||
                          (!apiKey.trim() && !selectedProviderConfigured)
                        }
                        onClick={() => void handleTestKey()}
                        className={buttonSecondaryLgCls}
                      >
                        {testingKey ? (
                          <>
                            <Loader2 className="h-3.5 w-3.5 animate-spin" />
                            Testing…
                          </>
                        ) : (
                          <>
                            <FlaskConical className="h-3.5 w-3.5" />
                            Test Key
                          </>
                        )}
                      </button>
                    </div>

                    <p className="mt-1.5 text-[11.5px] text-[var(--ink-muted)]">
                      Note: Provider API keys are billed per token by Google, Anthropic, or OpenAI
                      and are separate from consumer ChatGPT Plus / Claude Pro subscriptions.
                    </p>

                    {testResult && (
                      <div
                        role={testResult.ok ? "status" : "alert"}
                        className={`mt-2.5 flex items-start gap-2 rounded-md border px-3 py-2 text-[12px] ${
                          testResult.ok
                            ? "border-emerald-200 bg-emerald-50/60 text-emerald-800"
                            : "border-[#fecdca] bg-[var(--p0-soft)] text-[var(--p0)]"
                        }`}
                      >
                        {testResult.ok ? (
                          <CheckCircle2 className="mt-0.5 h-3.5 w-3.5 shrink-0 text-emerald-600" />
                        ) : (
                          <AlertCircle className="mt-0.5 h-3.5 w-3.5 shrink-0" />
                        )}
                        <span>{testResult.detail}</span>
                      </div>
                    )}
                  </div>

                  {/* Model Selection & Monthly Spend Cap */}
                  <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
                    <div>
                      <label
                        htmlFor="onboarding-review-model"
                        className="mb-1.5 block text-[12.5px] font-medium text-[var(--ink-primary)]"
                      >
                        Primary review model
                      </label>
                      <Select
                        id="onboarding-review-model"
                        aria-label="Primary review model"
                        value={reviewCustomMode ? CUSTOM_MODEL_OPTION : reviewModel}
                        options={reviewSelectOptions}
                        disabled={!canEditSettings || savingKey}
                        onChange={(e) => {
                          if (e.target.value === CUSTOM_MODEL_OPTION) {
                            setReviewCustomMode(true);
                          } else {
                            setReviewCustomMode(false);
                            setReviewModel(e.target.value);
                          }
                        }}
                      />
                      {reviewCustomMode && (
                        <input
                          type="text"
                          value={reviewModel}
                          disabled={!canEditSettings || savingKey}
                          onChange={(e) => setReviewModel(e.target.value)}
                          placeholder="Custom model ID"
                          className={`mt-2 w-full font-mono ${inputLgCls}`}
                        />
                      )}
                    </div>

                    <div>
                      <label
                        htmlFor="onboarding-fast-model"
                        className="mb-1.5 block text-[12.5px] font-medium text-[var(--ink-primary)]"
                      >
                        Fast / triage model
                      </label>
                      <Select
                        id="onboarding-fast-model"
                        aria-label="Fast triage model"
                        value={fastCustomMode ? CUSTOM_MODEL_OPTION : fastModel}
                        options={fastSelectOptions}
                        disabled={!canEditSettings || savingKey}
                        onChange={(e) => {
                          if (e.target.value === CUSTOM_MODEL_OPTION) {
                            setFastCustomMode(true);
                          } else {
                            setFastCustomMode(false);
                            setFastModel(e.target.value);
                          }
                        }}
                      />
                      {fastCustomMode && (
                        <input
                          type="text"
                          value={fastModel}
                          disabled={!canEditSettings || savingKey}
                          onChange={(e) => setFastModel(e.target.value)}
                          placeholder="Custom fast model ID"
                          className={`mt-2 w-full font-mono ${inputLgCls}`}
                        />
                      )}
                    </div>
                  </div>

                  <div>
                    <label
                      htmlFor="onboarding-monthly-cap"
                      className="mb-1.5 block text-[12.5px] font-medium text-[var(--ink-primary)]"
                    >
                      Optional monthly API spend cap (USD)
                    </label>
                    <input
                      id="onboarding-monthly-cap"
                      type="number"
                      min={0}
                      step="1"
                      disabled={!canEditSettings || savingKey}
                      value={monthlyBudgetInput}
                      onChange={(e) => {
                        setMonthlyBudgetInput(e.target.value);
                        if (step2Error) setStep2Error(null);
                      }}
                      placeholder="e.g. 25 (leave blank for no cap)"
                      className={`w-full max-w-[260px] font-mono ${inputLgCls}`}
                    />
                    <p className="mt-1 text-[11.5px] text-[var(--ink-muted)]">
                      Bisect pauses automated runs if estimated monthly token spend hits your cap
                      so you never get a surprise API bill.
                    </p>
                  </div>

                  {step2Error && (
                    <div
                      role="alert"
                      className="rounded-md border border-[#fecdca] bg-[var(--p0-soft)] px-3.5 py-2 text-[12px] text-[var(--p0)]"
                    >
                      {step2Error}
                    </div>
                  )}

                  <div className="flex flex-wrap items-center justify-between gap-3 border-t border-[var(--border-hairline)] pt-4">
                    <button
                      type="button"
                      onClick={() => setStep(1)}
                      className={buttonSecondaryLgCls}
                    >
                      <ArrowLeft className="h-3.5 w-3.5" />
                      Back
                    </button>

                    <div className="flex flex-wrap items-center gap-2">
                      {hasAnyConfiguredKey && !apiKey.trim() && (
                        <button
                          type="button"
                          onClick={() => setStep(3)}
                          className={buttonSecondaryLgCls}
                        >
                          Skip to Repositories
                          <ArrowRight className="h-4 w-4" />
                        </button>
                      )}
                      <button
                        type="submit"
                        disabled={
                          !canEditSettings ||
                          savingKey ||
                          (!apiKey.trim() && !selectedProviderConfigured)
                        }
                        className={buttonPrimaryLgCls}
                      >
                        {savingKey ? (
                          <>
                            <Loader2 className="h-4 w-4 animate-spin" />
                            Saving…
                          </>
                        ) : (
                          <>
                            <ShieldCheck className="h-4 w-4" />
                            {apiKey.trim() ? "Save Encrypted Key & Continue" : "Save Settings & Continue"}
                          </>
                        )}
                      </button>
                    </div>
                  </div>
                </form>
              </SectionCard>

              {/* Right-hand BYOK & Free Callout */}
              <SectionCard
                icon={<Sparkles className="h-4 w-4 text-[var(--accent)]" />}
                title={isBillingActive ? "Transparent BYOK Pricing" : "100% Free & Open Source"}
                actions={
                  isBillingActive ? (
                    <StatusPill kind="info">
                      {typeof trialDays === "number"
                        ? `${Math.max(0, Math.round(trialDays))}d trial left`
                        : "14-day trial"}
                    </StatusPill>
                  ) : (
                    <StatusPill kind="success">Free forever</StatusPill>
                  )
                }
              >
                <div className="rounded-md border border-[var(--border-hairline)] bg-[var(--bg-canvas)] px-4 py-3">
                  {isBillingActive ? (
                    <>
                      <div className="tabular text-[22px] font-semibold tracking-[-0.025em] text-[var(--ink-primary)]">
                        ${pricePerSeat}
                        <span className="text-[13px] font-normal text-[var(--ink-muted)]">
                          /seat/month flat
                        </span>
                      </div>
                      <div className="mt-0.5 text-[12px] font-medium text-[var(--accent-ink)]">
                        14-day free trial · No card required
                      </div>
                    </>
                  ) : (
                    <>
                      <div className="tabular text-[22px] font-semibold tracking-[-0.025em] text-[var(--ink-primary)]">
                        $0
                        <span className="text-[13px] font-normal text-[var(--ink-muted)]">
                          {" "}
                          platform fee · forever
                        </span>
                      </div>
                      <div className="mt-0.5 text-[12px] font-medium text-emerald-700">
                        No seat fees · No credit card · Apache-2.0 OSS
                      </div>
                    </>
                  )}
                </div>

                <ul className="space-y-3 text-[12.5px] text-[var(--ink-secondary)]">
                  <li className="flex items-start gap-2.5">
                    <Coins className="mt-0.5 h-4 w-4 shrink-0 text-[var(--accent)]" />
                    <span>
                      <strong className="font-semibold text-[var(--ink-primary)]">
                        0% API markup
                      </strong>{" "}
                      — pay Google Gemini, Anthropic Claude, or OpenAI directly at raw token rates
                      (typical PR review costs ~$0.03–$0.15).
                    </span>
                  </li>
                  <li className="flex items-start gap-2.5">
                    <Gauge className="mt-0.5 h-4 w-4 shrink-0 text-[#0f766e]" />
                    <span>
                      <strong className="font-semibold text-[var(--ink-primary)]">
                        Generous fair-use guardrails
                      </strong>{" "}
                      — up to {formatInt(billingSummary?.daily_pr_limit ?? 1000)} PR reviews/day per workspace
                      with optional daily/monthly USD caps you control.
                    </span>
                  </li>
                  <li className="flex items-start gap-2.5">
                    <Bot className="mt-0.5 h-4 w-4 shrink-0 text-[#067647]" />
                    <span>
                      <strong className="font-semibold text-[var(--ink-primary)]">
                        Individuals, teams &amp; AI bots included
                      </strong>{" "}
                      — use on personal repos or multi-engineer orgs; Dependabot, Renovate, and AI
                      agent PRs are always included.
                    </span>
                  </li>
                  <li className="flex items-start gap-2.5">
                    <ShieldCheck className="mt-0.5 h-4 w-4 shrink-0 text-[var(--ink-muted)]" />
                    <span>
                      Keys are isolated per workspace and encrypted at rest using per-tenant HKDF +
                      MultiFernet keys.
                    </span>
                  </li>
                </ul>
              </SectionCard>
            </div>
          )}

          {/* STEP 3: Choose Repositories & Review Trigger */}
          {step === 3 && (
            <SectionCard
              icon={<FolderGit2 className="h-4 w-4 text-[var(--ink-primary)]" />}
              title="Choose Repositories & Review Mode"
              description={
                <>
                  Pick how Bisect triggers on pull requests and enable automated Reviews, Knowledge
                  Base Sync, Security Audits, and CI/CD Audits for{" "}
                  <span className="font-mono text-[12px] text-[var(--ink-primary)]">
                    {selectedOrg?.github_login ?? "your workspace"}
                  </span>
                  .
                </>
              }
              actions={
                hasAnyConfiguredKey ? (
                  <StatusPill kind="success">BYOK key ready</StatusPill>
                ) : undefined
              }
              bodyClassName="space-y-5 p-5"
            >
              {/* Trigger mode quick selector */}
              <div className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-[var(--border-hairline)] bg-[var(--bg-canvas)] px-4 py-3">
                <div>
                  <div className="text-[12.5px] font-semibold text-[var(--ink-primary)]">
                    Default PR review trigger
                  </div>
                  <p className="text-[12px] text-[var(--ink-secondary)]">
                    {defaultTriggerMode === "push"
                      ? "Automatically review every opened PR and new push on enabled repos."
                      : "Wait until someone comments @bisect on a pull request before reviewing."}
                  </p>
                </div>
                <SegmentedControl<"push" | "mention">
                  ariaLabel="Default PR review trigger mode"
                  value={defaultTriggerMode}
                  disabled={!canEditSettings || savingTriggerMode}
                  options={[
                    { value: "push", label: "Auto on every PR" },
                    { value: "mention", label: "@bisect mention only" },
                  ]}
                  onChange={(val) => void handleUpdateDefaultTrigger(val)}
                />
              </div>

              {activeCaps?.permissions_known && !activeCaps.autofix_prs && (
                <div className="rounded-md border border-[var(--border-hairline)] bg-[var(--bg-subtle)]/70 px-3.5 py-2.5 text-[12px] text-[var(--ink-secondary)]">
                  <strong className="font-medium text-[var(--ink-primary)]">
                    Read-only code permissions active:
                  </strong>{" "}
                  PR Reviews, Knowledge Base, MCP, and Security/CI Audits work automatically.
                  Write-capable features like Auto-PRs are disabled until{" "}
                  <code className="font-mono text-[11px]">Contents: Write</code> is granted (e.g.
                  on a self-hosted GitHub App).
                </div>
              )}

              {step3Error && (
                <div
                  role="alert"
                  className="rounded-md border border-[#fecdca] bg-[var(--p0-soft)] px-3.5 py-2 text-[12px] text-[var(--p0)]"
                >
                  {step3Error}
                </div>
              )}

              <RepoActivationMatrix
                key={selectedOrg?.id ?? "none"}
                canEdit={canEditSettings}
                installUrl={safeInstallUrl}
                onReposChange={setSyncedRepos}
              />

              <div className="flex flex-wrap items-center justify-between gap-3 border-t border-[var(--border-hairline)] pt-4">
                <button
                  type="button"
                  onClick={() => setStep(2)}
                  className={buttonSecondaryLgCls}
                >
                  <ArrowLeft className="h-3.5 w-3.5" />
                  Back
                </button>

                <div className="flex flex-wrap items-center gap-3">
                  {syncedRepos.length > 0 && (
                    <span className="tabular text-[12px] text-[var(--ink-muted)]">
                      {enabledReviewsCount} of {syncedRepos.length} enabled for PR reviews
                    </span>
                  )}
                  <button
                    type="button"
                    disabled={finishingOnboarding}
                    onClick={() => void handleFinishStep3()}
                    className={buttonPrimaryLgCls}
                  >
                    {finishingOnboarding ? (
                      <>
                        <Loader2 className="h-4 w-4 animate-spin" />
                        Finalizing…
                      </>
                    ) : (
                      <>
                        Finish Setup
                        <ArrowRight className="h-4 w-4" />
                      </>
                    )}
                  </button>
                </div>
              </div>
            </SectionCard>
          )}

          {/* STEP 4: Ready to Review & Optional Next Steps */}
          {step === 4 && (
            <SectionCard
              icon={<Rocket className="h-4 w-4 text-emerald-600" />}
              title="You’re ready to review PRs"
              badge={<StatusPill kind="success">Workspace live</StatusPill>}
              description={
                <>
                  Bisect is connected to{" "}
                  <span className="font-mono text-[12px] text-[var(--ink-primary)]">
                    {selectedOrg?.github_login ?? "your workspace"}
                  </span>{" "}
                  and ready for automated code reviews.
                </>
              }
              bodyClassName="space-y-5 p-5"
            >
              {/* Readiness summary tiles */}
              <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
                <div className="rounded-lg border border-[var(--border-hairline)] bg-[var(--bg-canvas)] p-3.5">
                  <div className="text-[11px] font-semibold uppercase tracking-[0.02em] text-[var(--ink-muted)]">
                    Workspace
                  </div>
                  <div className="mt-1 truncate font-mono text-[13.5px] font-semibold text-[var(--ink-primary)]">
                    {selectedOrg?.github_login ?? "—"}
                  </div>
                  <div className="mt-1 text-[11.5px] text-[var(--ink-secondary)]">
                    {selectedOrg?.account_type === "User" ? "Personal account" : "Organization"} ·{" "}
                    {permissionTierLabel(activeCaps?.permission_tier).label}
                  </div>
                </div>

                <div className="rounded-lg border border-[var(--border-hairline)] bg-[var(--bg-canvas)] p-3.5">
                  <div className="text-[11px] font-semibold uppercase tracking-[0.02em] text-[var(--ink-muted)]">
                    LLM Provider (BYOK)
                  </div>
                  <div className="mt-1 text-[13.5px] font-semibold text-[var(--ink-primary)]">
                    {selectedMeta.label}
                  </div>
                  <div className="mt-1 truncate font-mono text-[11.5px] text-[var(--ink-secondary)]">
                    {reviewModel}
                    {billingSummary?.monthly_spend_cap_usd
                      ? ` · $${billingSummary.monthly_spend_cap_usd}/mo cap`
                      : ""}
                  </div>
                </div>

                <div className="rounded-lg border border-[var(--border-hairline)] bg-[var(--bg-canvas)] p-3.5">
                  <div className="text-[11px] font-semibold uppercase tracking-[0.02em] text-[var(--ink-muted)]">
                    Active Repositories
                  </div>
                  <div className="tabular mt-1 text-[13.5px] font-semibold text-[var(--ink-primary)]">
                    {enabledReviewsCount} enabled for PR reviews
                  </div>
                  <div className="mt-1 text-[11.5px] text-[var(--ink-secondary)]">
                    Trigger: {defaultTriggerMode === "push" ? "Every push" : "@bisect mention"}
                  </div>
                </div>
              </div>

              {/* First review prompt */}
              <div className="rounded-lg border border-emerald-200/90 bg-emerald-50/45 p-4 text-[13px] text-[var(--ink-primary)]">
                <div className="font-semibold">Run your first review right now</div>
                <p className="mt-1 text-[12.5px] text-[var(--ink-secondary)]">
                  Open a new pull request on any enabled repository, or comment{" "}
                  <code className="rounded bg-[var(--bg-surface)] px-1.5 py-0.5 font-mono text-[12px] text-[var(--ink-primary)] ring-1 ring-[var(--border-hairline)]">
                    @bisect
                  </code>{" "}
                  on an existing open PR. Bisect will inspect the diff, cross-check your codebase
                  context, and post inline findings + a 5/5 confidence check.
                </p>
              </div>

              {/* Optional power-user next steps */}
              <div>
                <div className="mb-2.5 text-[12px] font-semibold uppercase tracking-[0.02em] text-[var(--ink-muted)]">
                  Optional next steps
                </div>
                <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
                  <Link
                    href="/mcp"
                    onClick={() => invalidateApiCache()}
                    className="group rounded-lg border border-[var(--border-hairline)] bg-[var(--bg-surface)] p-3.5 transition-colors hover:border-[var(--border-hover)]"
                  >
                    <div className="flex items-center gap-2 text-[13px] font-semibold text-[var(--ink-primary)] group-hover:text-[var(--accent-ink)]">
                      <Plug className="h-4 w-4 text-[var(--accent)]" />
                      Connect IDE MCP
                    </div>
                    <p className="mt-1 text-[12px] text-[var(--ink-secondary)]">
                      Query your Knowledge Base &amp; run local pre-push reviews inside Cursor,
                      Claude Code, Codex, or Antigravity.
                    </p>
                  </Link>

                  <Link
                    href="/rules"
                    onClick={() => invalidateApiCache()}
                    className="group rounded-lg border border-[var(--border-hairline)] bg-[var(--bg-surface)] p-3.5 transition-colors hover:border-[var(--border-hover)]"
                  >
                    <div className="flex items-center gap-2 text-[13px] font-semibold text-[var(--ink-primary)] group-hover:text-[var(--accent-ink)]">
                      <Scale className="h-4 w-4 text-[var(--accent)]" />
                      Add Custom Rules
                    </div>
                    <p className="mt-1 text-[12px] text-[var(--ink-secondary)]">
                      Teach Bisect team invariants, security rules, or path-scoped conventions —
                      or reply <code className="font-mono text-[11px]">@bisect remember</code> on a PR.
                    </p>
                  </Link>

                  <Link
                    href="/settings?tab=notifications"
                    onClick={() => invalidateApiCache()}
                    className="group rounded-lg border border-[var(--border-hairline)] bg-[var(--bg-surface)] p-3.5 transition-colors hover:border-[var(--border-hover)]"
                  >
                    <div className="flex items-center gap-2 text-[13px] font-semibold text-[var(--ink-primary)] group-hover:text-[var(--accent-ink)]">
                      <Bell className="h-4 w-4 text-[var(--accent)]" />
                      Slack &amp; Linear Alerts
                    </div>
                    <p className="mt-1 text-[12px] text-[var(--ink-secondary)]">
                      Get Slack alerts on P0 bugs, weekly digests, and ticket acceptance-criteria
                      verification via Linear.
                    </p>
                  </Link>
                </div>
              </div>

              <div className="flex flex-wrap items-center justify-between gap-3 border-t border-[var(--border-hairline)] pt-4">
                <button
                  type="button"
                  onClick={() => setStep(3)}
                  className={buttonSecondaryLgCls}
                >
                  <ArrowLeft className="h-3.5 w-3.5" />
                  Back to Repositories
                </button>
                <Link
                  href="/pulls"
                  onClick={() => invalidateApiCache()}
                  className={buttonPrimaryLgCls}
                >
                  Open Bisect Dashboard
                  <ArrowRight className="h-4 w-4" />
                </Link>
              </div>
            </SectionCard>
          )}
        </PageContainer>
      </main>
    </div>
  );
}

export default function OnboardingPage() {
  return (
    <Suspense fallback={<RoePageLoader fullScreen label="Loading onboarding" />}>
      <OnboardingWizardContent />
    </Suspense>
  );
}
