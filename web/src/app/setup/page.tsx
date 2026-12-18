"use client";

import {
  AlertCircle,
  ArrowLeft,
  ArrowRight,
  Building2,
  Check,
  CheckCircle2,
  ExternalLink,
  Eye,
  EyeOff,
  FlaskConical,
  FolderGit2,
  KeyRound,
  Loader2,
  Lock,
  RefreshCw,
  ShieldCheck,
  User,
} from "lucide-react";
import Link from "next/link";
import { useSearchParams } from "next/navigation";
import { Suspense, useCallback, useEffect, useMemo, useRef, useState } from "react";

import { RoePageLoader } from "@/components/loading";
import { RoeLogo } from "@/components/roe-logo";
import { RepoActivationMatrix } from "@/components/repo-activation-matrix";
import { ProviderBadge } from "@/components/severity-badge";
import {
  buttonPrimaryLgCls,
  buttonSecondaryCls,
  buttonSecondaryLgCls,
  ErrorBanner,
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
  DEFAULT_PROVIDER_MODEL_PRESETS,
  invalidateApiCache,
  LLM_PROVIDER_META,
  LLM_PROVIDERS,
  safeGithubUrl,
} from "@/lib/api";
import type {
  AuthState,
  LlmProvider,
  ManifestPayloadResponse,
  PermissionProfileKind,
  ProviderKeyTestResponse,
  RepoSetting,
  SetupProviderResponse,
  SetupStatus,
} from "@/lib/types";

type WizardStep = 1 | 2 | 3;
type AccountType = "Organization" | "User";

const PERMISSION_PROFILE_OPTIONS: Array<{
  value: PermissionProfileKind;
  title: string;
  badge: string;
  summary: string;
  perms: string;
}> = [
  {
    value: "read_only",
    title: "Read-Only Reviews",
    badge: "Recommended",
    summary: "PR reviews, inline comments, 5/5 Check Runs, Knowledge Base, MCP, and read-only Security & CI audits.",
    perms: "Contents: Read · Pull Requests: Write · Checks: Write · Actions: Read",
  },
  {
    value: "autofix",
    title: "Reviews + Auto-PRs",
    badge: "Write code",
    summary: "Everything in Read-Only plus @bisect fix / fix-ci, Security & CI Auto-PRs, and Dependabot/Secret/Code Scanning alerts.",
    perms: "Adds Contents: Read & Write · Security & Code Scanning Alerts: Read",
  },
  {
    value: "full",
    title: "Full Governance",
    badge: "Admin rulesets",
    summary: "Everything in Reviews + Auto-PRs plus automatic GitHub Bisect 5/5 Gate branch ruleset & auto-merge sync.",
    perms: "Adds Repository Administration: Read & Write",
  },
];

const SETUP_TOKEN_STORAGE_KEY = "bisect_setup_token";
const CUSTOM_MODEL_OPTION = "__custom__";
const MODEL_ID_PATTERN = /^[A-Za-z0-9][A-Za-z0-9._:/-]{0,63}$/;
const MAX_MODEL_ID_LENGTH = 64;

const PROVIDER_KEY_PLACEHOLDERS: Record<LlmProvider, string> = {
  gemini: "AIza…",
  anthropic: "sk-ant-…",
  openai: "sk-…",
};

const CALLBACK_ERROR_COPY: Record<string, string> = {
  invalid_state: "GitHub App manifest state expired or mismatched. Please start Step 1 again.",
  missing_code: "GitHub did not return an app manifest code. Please retry.",
  exchange_failed: "Could not exchange the GitHub App manifest code. Check server logs and retry.",
  already_configured: "A GitHub App is already configured for this Bisect server.",
};

function readStoredSetupToken(): string {
  if (typeof window === "undefined") return "";
  try {
    return window.sessionStorage.getItem(SETUP_TOKEN_STORAGE_KEY) || "";
  } catch {
    return "";
  }
}

function writeStoredSetupToken(token: string): void {
  if (typeof window === "undefined") return;
  try {
    if (token) {
      window.sessionStorage.setItem(SETUP_TOKEN_STORAGE_KEY, token);
    } else {
      window.sessionStorage.removeItem(SETUP_TOKEN_STORAGE_KEY);
    }
  } catch {
    // Ignore storage errors in restricted browsing contexts.
  }
}

function inferStepFromStatus(
  status: SetupStatus,
  stepParam: string | null
): WizardStep {
  if (stepParam === "github" || stepParam === "install") return 1;
  if (stepParam === "provider" || stepParam === "llm") return 2;
  if (stepParam === "repos" || stepParam === "repositories") return 3;
  if (!status.has_github_app || !status.has_installation) return 1;
  if (!status.has_llm_key) return 2;
  return 3;
}

function submitGithubManifestForm(actionUrl: string, manifestJson: string): void {
  const form = document.createElement("form");
  form.method = "POST";
  form.action = actionUrl;
  form.style.display = "none";
  const input = document.createElement("input");
  input.type = "hidden";
  input.name = "manifest";
  input.value = manifestJson;
  form.appendChild(input);
  document.body.appendChild(form);
  form.submit();
  form.remove();
}

function SetupWizardContent() {
  const params = useSearchParams();
  const stepParam = params.get("step");
  const errorParam = params.get("error");

  const [loading, setLoading] = useState(true);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [status, setStatus] = useState<SetupStatus | null>(null);
  const [auth, setAuth] = useState<AuthState | null>(null);

  // One-time setup token gate
  const [setupToken, setSetupToken] = useState<string>("");
  const [tokenDraft, setTokenDraft] = useState<string>("");
  const [tokenUnlocked, setTokenUnlocked] = useState<boolean>(false);
  const [unlocking, setUnlocking] = useState<boolean>(false);
  const [unlockError, setUnlockError] = useState<string | null>(null);
  const [showSetupToken, setShowSetupToken] = useState<boolean>(false);

  // Active wizard step
  const [step, setStep] = useState<WizardStep>(1);
  const initialStepSetRef = useRef(false);

  // Step 1: GitHub App Manifest & Installation
  const [accountType, setAccountType] = useState<AccountType>("Organization");
  const [permissionProfile, setPermissionProfile] =
    useState<PermissionProfileKind>("read_only");
  const [orgSlug, setOrgSlug] = useState("");
  const [publicUrl, setPublicUrl] = useState("");
  const [creatingApp, setCreatingApp] = useState(false);
  const [checkingInstall, setCheckingInstall] = useState(false);
  const [step1Error, setStep1Error] = useState<string | null>(null);

  // Step 2: BYOK LLM Provider
  const [provider, setProvider] = useState<LlmProvider>("gemini");
  const [apiKey, setApiKey] = useState("");
  const [showApiKey, setShowApiKey] = useState(false);
  const [reviewModel, setReviewModel] = useState(
    DEFAULT_PROVIDER_MODEL_PRESETS.gemini.review[0]
  );
  const [fastModel, setFastModel] = useState(
    DEFAULT_PROVIDER_MODEL_PRESETS.gemini.fast[0]
  );
  const [reviewCustomMode, setReviewCustomMode] = useState(false);
  const [fastCustomMode, setFastCustomMode] = useState(false);
  const [monthlyBudgetInput, setMonthlyBudgetInput] = useState("");
  const [testingKey, setTestingKey] = useState(false);
  const [testResult, setTestResult] = useState<ProviderKeyTestResponse | null>(null);
  const [savingProvider, setSavingProvider] = useState(false);
  const [step2Error, setStep2Error] = useState<string | null>(null);
  const [savedPreview, setSavedPreview] = useState<string | null>(null);

  // Step 3: Repos & Complete
  const [syncedRepos, setSyncedRepos] = useState<RepoSetting[]>([]);
  const [completing, setCompleting] = useState(false);
  const [step3Error, setStep3Error] = useState<string | null>(null);

  useEffect(() => {
    if (typeof window !== "undefined") {
      setPublicUrl((prev) => prev || window.location.origin);
    }
  }, []);

  const buildHeaders = useCallback(
    (tokenOverride?: string): Record<string, string> => {
      const effective = (tokenOverride ?? setupToken).trim();
      return effective ? { "X-Bisect-Setup-Token": effective } : {};
    },
    [setupToken]
  );

  const setupHeaders = useMemo(() => buildHeaders(), [buildHeaders]);

  const fetchSetupState = useCallback(
    async (opts?: { tokenOverride?: string; silent?: boolean }) => {
      if (!opts?.silent) {
        setLoading(true);
      }
      setLoadError(null);
      const tokenToUse = opts?.tokenOverride ?? setupToken;
      const headers = buildHeaders(tokenToUse);

      try {
        const [authRes, statusRes] = await Promise.all([
          fetch("/api/auth/me", { credentials: "same-origin", cache: "no-store" })
            .then((r) => (r.ok ? (r.json() as Promise<AuthState>) : null))
            .catch(() => null),
          apiFetch<SetupStatus>("/api/setup/status", { headers }),
        ]);

        setAuth(authRes);
        setStatus(statusRes);

        const isAdminSession = Boolean(
          authRes?.authenticated &&
            (authRes.is_admin || authRes.user?.role?.toLowerCase() === "admin")
        );
        if (!statusRes.requires_setup_token || isAdminSession) {
          setTokenUnlocked(true);
          setUnlockError(null);
        } else {
          setTokenUnlocked(false);
          if (tokenToUse.trim()) {
            writeStoredSetupToken("");
            setSetupToken("");
            setTokenDraft("");
            setUnlockError(
              "Setup token was rejected. Verify BISECT_SETUP_TOKEN from your installer output."
            );
          }
        }

        if (!initialStepSetRef.current) {
          initialStepSetRef.current = true;
          setStep(inferStepFromStatus(statusRes, stepParam));
        }

        // Pre-select an already configured provider if Gemini is unconfigured.
        if (
          !statusRes.configured_providers.gemini &&
          statusRes.configured_providers.anthropic
        ) {
          setProvider("anthropic");
          setReviewModel(DEFAULT_PROVIDER_MODEL_PRESETS.anthropic.review[0]);
          setFastModel(DEFAULT_PROVIDER_MODEL_PRESETS.anthropic.fast[0]);
        } else if (
          !statusRes.configured_providers.gemini &&
          statusRes.configured_providers.openai
        ) {
          setProvider("openai");
          setReviewModel(DEFAULT_PROVIDER_MODEL_PRESETS.openai.review[0]);
          setFastModel(DEFAULT_PROVIDER_MODEL_PRESETS.openai.fast[0]);
        }

        return statusRes;
      } catch (err) {
        if (err instanceof ApiError && (err.status === 401 || err.status === 403)) {
          setTokenUnlocked(false);
          if (tokenToUse.trim()) {
            writeStoredSetupToken("");
            setSetupToken("");
            setUnlockError(
              "Setup token was rejected. Verify BISECT_SETUP_TOKEN from your installer output."
            );
          }
          return null;
        }
        setLoadError(
          err instanceof ApiError
            ? err.detail
            : "Could not reach the Bisect API server. Verify the server is running and retry."
        );
        return null;
      } finally {
        if (!opts?.silent) {
          setLoading(false);
        }
      }
    },
    [buildHeaders, setupToken, stepParam]
  );

  useEffect(() => {
    const stored = readStoredSetupToken();
    if (stored) {
      setSetupToken(stored);
      setTokenDraft(stored);
    }
    void fetchSetupState({ tokenOverride: stored });
    // Run once on mount; fetchSetupState updates are triggered explicitly by user actions.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  // Re-check installation automatically when returning from GitHub's install tab.
  useEffect(() => {
    if (step !== 1 || !status?.has_github_app || status.has_installation) return;
    const onFocus = () => {
      void fetchSetupState({ silent: true });
    };
    window.addEventListener("focus", onFocus);
    return () => window.removeEventListener("focus", onFocus);
  }, [step, status?.has_github_app, status?.has_installation, fetchSetupState]);

  const handleAuthRejection = (err: unknown): boolean => {
    if (err instanceof ApiError && (err.status === 401 || err.status === 403)) {
      writeStoredSetupToken("");
      setSetupToken("");
      setTokenUnlocked(false);
      setUnlockError(
        err.detail || "Your setup token was rejected or expired. Re-enter BISECT_SETUP_TOKEN."
      );
      return true;
    }
    return false;
  };

  const handleUnlock = async (e: React.FormEvent) => {
    e.preventDefault();
    const trimmed = tokenDraft.trim();
    if (!trimmed) {
      setUnlockError("Enter the setup token printed by install.sh or set in BISECT_SETUP_TOKEN.");
      return;
    }
    setUnlocking(true);
    setUnlockError(null);
    try {
      const nextStatus = await apiFetch<SetupStatus>("/api/setup/status", {
        headers: { "X-Bisect-Setup-Token": trimmed },
      });
      setStatus(nextStatus);
      if (nextStatus.requires_setup_token) {
        writeStoredSetupToken("");
        setSetupToken("");
        setTokenUnlocked(false);
        setUnlockError(
          "Invalid setup token. Verify BISECT_SETUP_TOKEN from your installer output and try again."
        );
        return;
      }
      writeStoredSetupToken(trimmed);
      setSetupToken(trimmed);
      setTokenUnlocked(true);
      if (!initialStepSetRef.current) {
        initialStepSetRef.current = true;
        setStep(inferStepFromStatus(nextStatus, stepParam));
      }
    } catch (err) {
      setUnlockError(
        err instanceof ApiError
          ? err.detail
          : "Invalid setup token. Check BISECT_SETUP_TOKEN and try again."
      );
    } finally {
      setUnlocking(false);
    }
  };

  // Step 1 handlers
  const handleCreateGithubApp = async (e: React.FormEvent) => {
    e.preventDefault();
    setStep1Error(null);
    const trimmedUrl = publicUrl.trim().replace(/\/+$/, "");
    if (!/^https?:\/\/[^/\s]+/i.test(trimmedUrl)) {
      setStep1Error("Public URL must start with https:// or http:// (e.g. https://bisect.example.com).");
      return;
    }
    const trimmedOrg = orgSlug.trim();
    if (accountType === "Organization" && !trimmedOrg) {
      setStep1Error("Enter your GitHub organization slug, or switch to Personal account.");
      return;
    }
    if (trimmedOrg && !/^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})$/.test(trimmedOrg)) {
      setStep1Error("Organization slug should contain only letters, numbers, and hyphens.");
      return;
    }

    setCreatingApp(true);
    try {
      const payload = await apiFetch<ManifestPayloadResponse>(
        "/api/setup/github-manifest/payload",
        {
          method: "POST",
          headers: setupHeaders,
          body: JSON.stringify({
            account_type: accountType,
            permission_profile: permissionProfile,
            ...(accountType === "Organization" ? { org_slug: trimmedOrg } : {}),
            public_url: trimmedUrl,
          }),
        }
      );
      const safeAction = safeGithubUrl(payload.action_url);
      if (!safeAction) {
        throw new Error("Server returned a non-GitHub manifest action URL.");
      }
      submitGithubManifestForm(safeAction, payload.manifest_json);
    } catch (err) {
      if (handleAuthRejection(err)) return;
      setStep1Error(
        err instanceof ApiError
          ? err.detail
          : err instanceof Error
            ? err.message
            : "Could not build GitHub App manifest payload."
      );
      setCreatingApp(false);
    }
  };

  const handleCheckInstallation = async () => {
    setCheckingInstall(true);
    setStep1Error(null);
    try {
      const next = await fetchSetupState({ silent: true });
      if (next && !next.has_installation) {
        setStep1Error(
          "No active installation detected yet. Complete installation on GitHub and click Check installation again."
        );
      }
    } finally {
      setCheckingInstall(false);
    }
  };

  // Step 2 handlers
  const handleSelectProvider = (nextProvider: LlmProvider) => {
    setProvider(nextProvider);
    setReviewModel(DEFAULT_PROVIDER_MODEL_PRESETS[nextProvider].review[0]);
    setFastModel(DEFAULT_PROVIDER_MODEL_PRESETS[nextProvider].fast[0]);
    setReviewCustomMode(false);
    setFastCustomMode(false);
    setApiKey("");
    setShowApiKey(false);
    setTestResult(null);
    setStep2Error(null);
    setSavedPreview(null);
  };

  const reviewPresets = DEFAULT_PROVIDER_MODEL_PRESETS[provider].review;
  const fastPresets = DEFAULT_PROVIDER_MODEL_PRESETS[provider].fast;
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

  const handleTestKey = async () => {
    const trimmedKey = apiKey.trim();
    const providerAlreadyConfigured = Boolean(status?.configured_providers?.[provider]);
    if (!trimmedKey && !providerAlreadyConfigured) {
      setStep2Error(`Paste your ${LLM_PROVIDER_META[provider].label} API key first.`);
      return;
    }
    setTestingKey(true);
    setStep2Error(null);
    setTestResult(null);
    try {
      const res = await apiFetch<ProviderKeyTestResponse>("/api/settings/provider-key/test", {
        method: "POST",
        headers: setupHeaders,
        body: JSON.stringify({
          provider,
          ...(trimmedKey ? { api_key: trimmedKey } : {}),
        }),
      });
      setTestResult(res);
    } catch (err) {
      if (handleAuthRejection(err)) return;
      setTestResult({
        ok: false,
        detail:
          err instanceof ApiError
            ? err.detail
            : "Could not verify the API key right now.",
      });
    } finally {
      setTestingKey(false);
    }
  };

  const handleSaveProvider = async (e: React.FormEvent) => {
    e.preventDefault();
    setStep2Error(null);
    const trimmedKey = apiKey.trim();
    const trimmedReview = reviewModel.trim();
    const trimmedFast = fastModel.trim();

    if (!trimmedKey) {
      setStep2Error(`Enter your ${LLM_PROVIDER_META[provider].label} API key to save.`);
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

    let monthlyBudget: number | null = null;
    if (monthlyBudgetInput.trim() !== "") {
      const parsed = Number(monthlyBudgetInput.trim());
      if (!Number.isFinite(parsed) || parsed < 0) {
        setStep2Error("Monthly USD cap must be a non-negative number, or left blank for no cap.");
        return;
      }
      monthlyBudget = parsed;
    }

    setSavingProvider(true);
    try {
      const res = await apiFetch<SetupProviderResponse>("/api/setup/provider", {
        method: "PUT",
        headers: setupHeaders,
        body: JSON.stringify({
          provider,
          api_key: trimmedKey,
          review_model: trimmedReview,
          fast_model: trimmedFast,
          monthly_budget_usd: monthlyBudget,
        }),
      });
      setStatus((prev) =>
        prev
          ? {
              ...prev,
              has_llm_key: true,
              configured_providers: res.configured_providers ?? {
                ...prev.configured_providers,
                [provider]: true,
              },
            }
          : prev
      );
      setSavedPreview(res.masked_preview ?? null);
      setApiKey("");
      setTestResult(null);
      setStep(3);
    } catch (err) {
      if (handleAuthRejection(err)) return;
      setStep2Error(
        err instanceof ApiError
          ? err.detail
          : "Could not save provider API key. Check server encryption configuration and retry."
      );
    } finally {
      setSavingProvider(false);
    }
  };

  // Step 3 handler
  const handleFinishSetup = async () => {
    setCompleting(true);
    setStep3Error(null);
    try {
      await apiFetch<{ setup_complete: boolean }>("/api/setup/complete", {
        method: "POST",
        headers: setupHeaders,
        body: JSON.stringify({}),
      });
      writeStoredSetupToken("");
      invalidateApiCache();
      window.location.replace("/pulls");
    } catch (err) {
      if (handleAuthRejection(err)) return;
      setStep3Error(
        err instanceof ApiError
          ? err.detail
          : "Could not finalize setup. Verify GitHub App and LLM key are configured and retry."
      );
      setCompleting(false);
    }
  };

  const isAdminSession = Boolean(
    auth?.authenticated &&
      (auth.is_admin || auth.user?.role?.toLowerCase() === "admin")
  );
  const needsTokenGate =
    !loading &&
    !loadError &&
    !tokenUnlocked &&
    !isAdminSession &&
    (status === null || status.requires_setup_token);

  const callbackError = errorParam
    ? CALLBACK_ERROR_COPY[errorParam] || `GitHub setup returned an error: ${errorParam}`
    : null;
  const safeInstallUrl = safeGithubUrl(status?.github_app_install_url);
  const selectedMeta = LLM_PROVIDER_META[provider];

  const providerSegmentOptions = useMemo(
    () =>
      LLM_PROVIDERS.map((id) => {
        const meta = LLM_PROVIDER_META[id];
        const configured = Boolean(status?.configured_providers?.[id]);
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
    [status?.configured_providers]
  );

  const stepsMeta: Array<{ num: WizardStep; title: string; complete: boolean }> = [
    {
      num: 1,
      title: "Connect GitHub",
      complete: Boolean(status?.has_github_app && status?.has_installation),
    },
    {
      num: 2,
      title: "Connect LLM API Key",
      complete: Boolean(status?.has_llm_key),
    },
    {
      num: 3,
      title: "Enable Repositories",
      complete: Boolean(status?.setup_complete),
    },
  ];

  return (
    <div className="min-h-screen bg-[var(--bg-canvas)] text-[var(--ink-primary)]">
      {/* Minimal top bar */}
      <header className="border-b border-[var(--border-hairline)] bg-[var(--bg-surface)]">
        <div className="mx-auto flex h-14 max-w-5xl items-center justify-between px-6">
          <div className="flex items-center gap-2.5 text-[16px] font-semibold tracking-[-0.02em] text-[var(--ink-primary)]">
            <RoeLogo className="h-[20px] w-auto shrink-0" />
            <span>bisect</span>
            <span className="rounded-full bg-[var(--bg-subtle)] px-2 py-0.5 text-[11px] font-medium text-[var(--ink-secondary)]">
              First-run setup
            </span>
          </div>
          {status?.setup_complete && (
            <Link href="/pulls" className={buttonSecondaryCls}>
              Open dashboard
              <ArrowRight className="h-3.5 w-3.5" />
            </Link>
          )}
        </div>
      </header>

      <main>
        <PageContainer size="lg" align="center" className="sm:py-8">
        {loading ? (
          <RoePageLoader label="Checking deployment setup status" />
        ) : loadError ? (
          <ErrorBanner
            variant="card"
            title="Could not reach Bisect API"
            message={loadError}
            onRetry={() => void fetchSetupState()}
            className="mx-auto max-w-md"
          />
        ) : needsTokenGate ? (
          /* One-time Setup Token unlock card */
          <SectionCard
            className="mx-auto max-w-md"
            icon={<Lock className="h-4 w-4 text-[var(--accent-ink)]" />}
            title="Unlock first-run setup"
            description={
              <>
                Enter the one-time setup token printed by{" "}
                <code className="rounded bg-[var(--bg-subtle)] px-1 py-0.5 font-mono text-[11.5px]">
                  install.sh
                </code>{" "}
                (stored as{" "}
                <code className="rounded bg-[var(--bg-subtle)] px-1 py-0.5 font-mono text-[11.5px]">
                  BISECT_SETUP_TOKEN
                </code>
                ) to configure GitHub and your LLM API key.
              </>
            }
            footer={
              status?.has_github_app ? (
                <div className="text-center">
                  Already an org admin?{" "}
                  <Link href="/login?next=/setup" className="font-medium text-[var(--accent-ink)] hover:underline">
                    Sign in with GitHub
                  </Link>
                </div>
              ) : undefined
            }
          >
            <form onSubmit={(e) => void handleUnlock(e)} className="space-y-4">
              <div>
                <label
                  htmlFor="setup-token-input"
                  className="mb-1.5 block text-[12.5px] font-medium text-[var(--ink-primary)]"
                >
                  Setup token
                </label>
                <div className="relative">
                  <input
                    id="setup-token-input"
                    type={showSetupToken ? "text" : "password"}
                    autoComplete="off"
                    spellCheck={false}
                    value={tokenDraft}
                    onChange={(e) => {
                      setTokenDraft(e.target.value);
                      if (unlockError) setUnlockError(null);
                    }}
                    placeholder="Paste BISECT_SETUP_TOKEN…"
                    className={`w-full pr-9 font-mono ${inputLgCls}`}
                  />
                  <button
                    type="button"
                    onClick={() => setShowSetupToken((v) => !v)}
                    aria-label={showSetupToken ? "Hide setup token" : "Show setup token"}
                    className="absolute right-2 top-1/2 -translate-y-1/2 rounded p-1 text-[var(--ink-muted)] hover:text-[var(--ink-primary)]"
                  >
                    {showSetupToken ? (
                      <EyeOff className="h-4 w-4" />
                    ) : (
                      <Eye className="h-4 w-4" />
                    )}
                  </button>
                </div>
              </div>

              {unlockError && (
                <div
                  role="alert"
                  className="rounded-md border border-[#fecdca] bg-[var(--p0-soft)] px-3 py-2 text-[12px] text-[var(--p0)]"
                >
                  {unlockError}
                </div>
              )}

              <button
                type="submit"
                disabled={unlocking || !tokenDraft.trim()}
                className={`w-full ${buttonPrimaryLgCls}`}
              >
                {unlocking ? (
                  <>
                    <Loader2 className="h-4 w-4 animate-spin" />
                    Verifying…
                  </>
                ) : (
                  <>
                    Unlock setup wizard
                    <ArrowRight className="h-4 w-4" />
                  </>
                )}
              </button>
            </form>
          </SectionCard>
        ) : (
          <div className="space-y-6">
            {/* Wizard Heading + Stepper */}
            <div>
              <h1 className="text-[20px] font-semibold tracking-[-0.02em] text-[var(--ink-primary)]">
                Set up Bisect in 3 steps
              </h1>
              <p className="mt-1 text-[13px] text-[var(--ink-secondary)]">
                Create your dedicated GitHub App in one click, connect a frontier LLM API key, and choose which repositories to protect.
              </p>
            </div>

            {status?.setup_complete && (
              <div className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-emerald-200 bg-emerald-50/50 px-4 py-3 text-[13px]">
                <div className="flex items-center gap-2.5 text-emerald-800">
                  <CheckCircle2 className="h-4 w-4 shrink-0 text-emerald-600" />
                  <span>
                    <strong className="font-semibold">Setup is complete.</strong> You can review or update any step below, or head straight to your PR dashboard.
                  </span>
                </div>
                <Link href="/pulls" className={buttonSecondaryCls}>
                  Go to Code Reviews
                </Link>
              </div>
            )}

            {/* 3-step horizontal bar */}
            <nav aria-label="Setup progress" className="grid grid-cols-1 gap-2.5 sm:grid-cols-3">
              {stepsMeta.map((item) => {
                const active = step === item.num;
                return (
                  <button
                    key={item.num}
                    type="button"
                    onClick={() => setStep(item.num)}
                    className={`flex cursor-pointer items-center gap-3 rounded-lg border px-4 py-3 text-left transition-colors ${
                      active
                        ? "border-[var(--accent)] bg-[var(--bg-surface)] ring-1 ring-[var(--accent)]/20"
                        : item.complete
                          ? "border-emerald-200/90 bg-[var(--bg-surface)] hover:border-[var(--border-hover)]"
                          : "border-[var(--border-hairline)] bg-[var(--bg-surface)] hover:border-[var(--border-hover)]"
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
                      {item.complete ? <Check className="h-3.5 w-3.5" strokeWidth={2.5} /> : item.num}
                    </span>
                    <div className="min-w-0">
                      <div className="text-[11px] font-medium uppercase tracking-[0.02em] text-[var(--ink-muted)]">
                        Step {item.num}
                      </div>
                      <div className="truncate text-[13px] font-semibold text-[var(--ink-primary)]">
                        {item.title}
                      </div>
                    </div>
                  </button>
                );
              })}
            </nav>

            {/* STEP 1: Connect GitHub */}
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
                title="Connect GitHub (1-Click App Manifest)"
                description="GitHub generates your private key, OAuth credentials, and webhook secret automatically — encrypted directly into Postgres with zero manual PEM copy-paste."
                bodyClassName="space-y-5 p-5"
              >
                {(callbackError || step1Error) && (
                  <div
                    role="alert"
                    className="flex items-start gap-2 rounded-md border border-[#fecdca] bg-[var(--p0-soft)] px-3.5 py-2.5 text-[12.5px] text-[var(--p0)]"
                  >
                    <AlertCircle className="mt-0.5 h-4 w-4 shrink-0" />
                    <span>{step1Error || callbackError}</span>
                  </div>
                )}

                {!status?.has_github_app ? (
                  <form onSubmit={(e) => void handleCreateGithubApp(e)} className="space-y-5">
                    <div>
                      <span className="mb-1.5 block text-[12.5px] font-medium text-[var(--ink-primary)]">
                        GitHub account type
                      </span>
                      <SegmentedControl<AccountType>
                        ariaLabel="GitHub account type"
                        value={accountType}
                        onChange={(val) => {
                          setAccountType(val);
                          setStep1Error(null);
                        }}
                        options={[
                          {
                            value: "Organization",
                            label: "GitHub Organization",
                            indicator: <Building2 className="h-3.5 w-3.5 text-[var(--ink-muted)]" />,
                          },
                          {
                            value: "User",
                            label: "Personal Account",
                            indicator: <User className="h-3.5 w-3.5 text-[var(--ink-muted)]" />,
                          },
                        ]}
                      />
                    </div>

                    <div className="grid gap-4 sm:grid-cols-2">
                      {accountType === "Organization" && (
                        <div>
                          <label
                            htmlFor="setup-org-slug"
                            className="mb-1.5 block text-[12.5px] font-medium text-[var(--ink-primary)]"
                          >
                            Organization slug
                          </label>
                          <input
                            id="setup-org-slug"
                            type="text"
                            value={orgSlug}
                            onChange={(e) => {
                              setOrgSlug(e.target.value);
                              if (step1Error) setStep1Error(null);
                            }}
                            placeholder="acme-corp"
                            className={`w-full font-mono ${inputLgCls}`}
                          />
                          <p className="mt-1.5 text-[11.5px] text-[var(--ink-muted)]">
                            The handle from <code className="font-mono">github.com/&lt;org&gt;</code>. You must be an org owner to register the app.
                          </p>
                        </div>
                      )}

                      <div className={accountType === "User" ? "sm:col-span-2" : ""}>
                        <label
                          htmlFor="setup-public-url"
                          className="mb-1.5 block text-[12.5px] font-medium text-[var(--ink-primary)]"
                        >
                          Public server URL
                        </label>
                        <input
                          id="setup-public-url"
                          type="url"
                          value={publicUrl}
                          onChange={(e) => {
                            setPublicUrl(e.target.value);
                            if (step1Error) setStep1Error(null);
                          }}
                          placeholder="https://bisect.yourcompany.com"
                          className={`w-full font-mono ${inputLgCls}`}
                        />
                        <p className="mt-1.5 text-[11.5px] text-[var(--ink-muted)]">
                          GitHub will deliver webhooks to <code className="font-mono">/webhooks/github</code> and OAuth callbacks to this origin.
                        </p>
                      </div>
                    </div>

                    <div>
                      <span className="mb-1.5 block text-[12.5px] font-medium text-[var(--ink-primary)]">
                        GitHub App permission level
                      </span>
                      <div
                        role="radiogroup"
                        aria-label="GitHub App permission level"
                        className="grid grid-cols-1 gap-2.5 sm:grid-cols-3"
                      >
                        {PERMISSION_PROFILE_OPTIONS.map((opt) => {
                          const selected = permissionProfile === opt.value;
                          return (
                            <button
                              key={opt.value}
                              type="button"
                              role="radio"
                              aria-checked={selected}
                              onClick={() => setPermissionProfile(opt.value)}
                              className={`flex cursor-pointer flex-col justify-between rounded-lg border p-3 text-left transition-colors ${
                                selected
                                  ? "border-[var(--accent)] bg-[var(--accent-soft)]/35 ring-1 ring-[var(--accent)]/20"
                                  : "border-[var(--border-hairline)] bg-[var(--bg-surface)] hover:border-[var(--border-hover)]"
                              }`}
                            >
                              <div>
                                <div className="flex items-center justify-between gap-2">
                                  <span className="text-[12.5px] font-semibold text-[var(--ink-primary)]">
                                    {opt.title}
                                  </span>
                                  <span className="rounded bg-[var(--bg-subtle)] px-1.5 py-0.5 text-[10px] font-medium text-[var(--ink-secondary)]">
                                    {opt.badge}
                                  </span>
                                </div>
                                <p className="mt-1 text-[11.5px] leading-snug text-[var(--ink-secondary)]">
                                  {opt.summary}
                                </p>
                              </div>
                              <div className="mt-2 border-t border-[var(--border-hairline)] pt-1.5 font-mono text-[10px] text-[var(--ink-muted)]">
                                {opt.perms}
                              </div>
                            </button>
                          );
                        })}
                      </div>
                    </div>

                    <div className="rounded-md border border-[var(--border-hairline)] bg-[var(--bg-canvas)] px-4 py-3 text-[12px] text-[var(--ink-secondary)]">
                      <div className="font-medium text-[var(--ink-primary)]">
                        What happens when you click Create GitHub App
                      </div>
                      <ul className="mt-1.5 list-disc space-y-1 pl-4 text-[12px]">
                        <li>You will confirm the pre-filled app manifest on GitHub with the exact permissions chosen above.</li>
                        <li>GitHub redirects back here automatically and Bisect stores your encrypted PEM key, OAuth secret, and webhook secret.</li>
                      </ul>
                    </div>

                    <div className="flex flex-wrap items-center justify-between gap-3 border-t border-[var(--border-hairline)] pt-4">
                      <span className="inline-flex items-center gap-1.5 text-[12px] text-[var(--ink-muted)]">
                        <ShieldCheck className="h-3.5 w-3.5 text-[var(--accent)]" />
                        Credentials encrypted with HKDF + MultiFernet
                      </span>
                      <button
                        type="submit"
                        disabled={creatingApp}
                        className={buttonPrimaryLgCls}
                      >
                        {creatingApp ? (
                          <>
                            <Loader2 className="h-4 w-4 animate-spin" />
                            Redirecting to GitHub…
                          </>
                        ) : (
                          <>
                            Create GitHub App
                            <ExternalLink className="h-3.5 w-3.5" />
                          </>
                        )}
                      </button>
                    </div>
                  </form>
                ) : (
                  <div className="space-y-5">
                    {/* GitHub App Created Banner */}
                    <div className="flex flex-wrap items-center justify-between gap-3 rounded-md border border-emerald-200/90 bg-emerald-50/40 px-4 py-3">
                      <div className="flex items-center gap-2.5">
                        <CheckCircle2 className="h-4 w-4 shrink-0 text-emerald-600" />
                        <div className="text-[13px]">
                          <span className="font-semibold text-[var(--ink-primary)]">
                            GitHub App registered
                          </span>
                          {status.github_app_slug && (
                            <span className="ml-2 rounded bg-[var(--bg-surface)] px-1.5 py-0.5 font-mono text-[11.5px] text-[var(--ink-secondary)] ring-1 ring-[var(--border-hairline)]">
                              {status.github_app_slug}
                            </span>
                          )}
                        </div>
                      </div>
                      <StatusPill kind="success">Manifest synced</StatusPill>
                    </div>

                    {/* Installation Status Card */}
                    {status.has_installation ? (
                      <div className="flex flex-wrap items-center justify-between gap-3 rounded-md border border-emerald-200/90 bg-emerald-50/40 px-4 py-3.5">
                        <div className="flex items-start gap-2.5">
                          <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0 text-emerald-600" />
                          <div>
                            <div className="text-[13px] font-semibold text-[var(--ink-primary)]">
                              GitHub App installed and connected
                            </div>
                            <p className="mt-0.5 text-[12px] text-[var(--ink-secondary)]">
                              {status.repos_count > 0 ? (
                                <>
                                  <span className="tabular font-medium text-[var(--ink-primary)]">
                                    {status.repos_count}
                                  </span>{" "}
                                  {status.repos_count === 1 ? "repository" : "repositories"} discovered and ready to configure in Step 3.
                                </>
                              ) : (
                                "Installation webhook received. Repositories will appear in Step 3."
                              )}
                            </p>
                          </div>
                        </div>
                        {safeInstallUrl && (
                          <a
                            href={safeInstallUrl}
                            target="_blank"
                            rel="noopener noreferrer"
                            className={buttonSecondaryCls}
                          >
                            Manage installation
                            <ExternalLink className="h-3.5 w-3.5" />
                          </a>
                        )}
                      </div>
                    ) : (
                      <div className="rounded-md border border-[#fedf89] bg-[var(--p1-soft)] p-4">
                        <div className="text-[13.5px] font-semibold text-[var(--ink-primary)]">
                          Next: Install your GitHub App on your repositories
                        </div>
                        <p className="mt-1 text-[12.5px] text-[var(--ink-secondary)]">
                          Open GitHub to install the app on all repositories or selected repositories. Once installed, return here and click <strong>Check installation</strong>.
                        </p>
                        <div className="mt-4 flex flex-wrap items-center gap-2.5">
                          {safeInstallUrl ? (
                            <a
                              href={safeInstallUrl}
                              target="_blank"
                              rel="noopener noreferrer"
                              className={buttonPrimaryLgCls}
                            >
                              Install App on GitHub
                              <ExternalLink className="h-3.5 w-3.5" />
                            </a>
                          ) : (
                            <span className="text-[12px] text-[var(--p1)]">
                              Install URL unavailable — check your GitHub App settings on GitHub.
                            </span>
                          )}
                          <button
                            type="button"
                            disabled={checkingInstall}
                            onClick={() => void handleCheckInstallation()}
                            className={buttonSecondaryLgCls}
                          >
                            <RefreshCw
                              className={`h-3.5 w-3.5 ${checkingInstall ? "animate-spin" : ""}`}
                            />
                            {checkingInstall ? "Checking…" : "Check installation"}
                          </button>
                        </div>
                      </div>
                    )}

                    <div className="flex flex-wrap items-center justify-end gap-3 border-t border-[var(--border-hairline)] pt-4">
                      <button
                        type="button"
                        onClick={() => setStep(2)}
                        className={status.has_installation ? buttonPrimaryLgCls : buttonSecondaryLgCls}
                      >
                        {status.has_installation
                          ? "Continue to LLM API Key"
                          : "Continue to Step 2 anyway"}
                        <ArrowRight className="h-4 w-4" />
                      </button>
                    </div>
                  </div>
                )}
              </SectionCard>
            )}

            {/* STEP 2: Connect LLM API Key (BYOK) */}
            {step === 2 && (
              <SectionCard
                icon={<KeyRound className="h-4 w-4 text-[var(--accent-ink)]" />}
                title="Connect LLM API Key (BYOK)"
                badge={<ProviderBadge provider={provider} />}
                description="Bring your own Gemini, Claude, or OpenAI key. Keys are encrypted at rest and never billed with markup."
                bodyClassName="space-y-5 p-5"
              >
                {status?.has_llm_key && (
                  <div className="flex flex-wrap items-center justify-between gap-3 rounded-md border border-emerald-200/90 bg-emerald-50/40 px-4 py-3 text-[12.5px]">
                    <div className="flex items-center gap-2 text-emerald-800">
                      <CheckCircle2 className="h-4 w-4 shrink-0 text-emerald-600" />
                      <span>
                        An LLM API key is already configured
                        {savedPreview ? (
                          <>
                            {" "}
                            (<code className="font-mono text-[11.5px]">{savedPreview}</code>)
                          </>
                        ) : null}
                        . You can replace it below or continue to Step 3.
                      </span>
                    </div>
                    <button
                      type="button"
                      onClick={() => setStep(3)}
                      className={buttonSecondaryCls}
                    >
                      Keep existing &amp; continue
                      <ArrowRight className="h-3.5 w-3.5" />
                    </button>
                  </div>
                )}

                <form onSubmit={(e) => void handleSaveProvider(e)} className="space-y-5">
                  <div>
                    <span className="mb-1.5 block text-[12.5px] font-medium text-[var(--ink-primary)]">
                      LLM provider
                    </span>
                    <SegmentedControl<LlmProvider>
                      ariaLabel="Select LLM provider"
                      value={provider}
                      options={providerSegmentOptions}
                      className="h-auto flex-wrap gap-0.5"
                      onChange={handleSelectProvider}
                    />
                  </div>

                  {/* Masked API Key + Test button */}
                  <div>
                    <label
                      htmlFor="setup-provider-api-key"
                      className="mb-1.5 block text-[12.5px] font-medium text-[var(--ink-primary)]"
                    >
                      {selectedMeta.apiLabel} key
                    </label>
                    <div className="flex flex-wrap items-center gap-2">
                      <div className="relative min-w-[240px] flex-1">
                        <input
                          id="setup-provider-api-key"
                          type={showApiKey ? "text" : "password"}
                          autoComplete="off"
                          spellCheck={false}
                          value={apiKey}
                          onChange={(e) => {
                            setApiKey(e.target.value);
                            if (step2Error) setStep2Error(null);
                            if (testResult) setTestResult(null);
                          }}
                          placeholder={PROVIDER_KEY_PLACEHOLDERS[provider]}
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
                          testingKey ||
                          savingProvider ||
                          (!apiKey.trim() && !status?.configured_providers?.[provider])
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
                            Test key
                          </>
                        )}
                      </button>
                    </div>
                    {testResult && (
                      <div
                        role={testResult.ok ? "status" : "alert"}
                        className={`mt-2 flex items-start gap-2 rounded-md border px-3 py-2 text-[12px] ${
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

                  {/* Smart model presets */}
                  <div className="grid gap-4 sm:grid-cols-2">
                    <div>
                      <div className="mb-1.5 flex items-center justify-between">
                        <label
                          htmlFor="setup-review-model"
                          className="text-[12.5px] font-medium text-[var(--ink-primary)]"
                        >
                          Review model
                        </label>
                        <span className="text-[11px] text-[var(--ink-muted)]">Primary reasoning</span>
                      </div>
                      <Select
                        id="setup-review-model"
                        size="lg"
                        aria-label="Review model preset"
                        value={
                          reviewCustomMode || !reviewPresets.includes(reviewModel)
                            ? CUSTOM_MODEL_OPTION
                            : reviewModel
                        }
                        options={reviewSelectOptions}
                        wrapperClassName="w-full"
                        className="font-mono text-[12px]"
                        onChange={(e) => {
                          const v = e.target.value;
                          if (v === CUSTOM_MODEL_OPTION) {
                            setReviewCustomMode(true);
                          } else {
                            setReviewCustomMode(false);
                            setReviewModel(v);
                          }
                        }}
                      />
                      {(reviewCustomMode || !reviewPresets.includes(reviewModel)) && (
                        <input
                          type="text"
                          aria-label="Custom review model identifier"
                          value={reviewModel}
                          onChange={(e) => setReviewModel(e.target.value)}
                          placeholder={`e.g. ${reviewPresets[0]}`}
                          maxLength={MAX_MODEL_ID_LENGTH}
                          className={`mt-2 w-full font-mono ${inputLgCls}`}
                        />
                      )}
                    </div>

                    <div>
                      <div className="mb-1.5 flex items-center justify-between">
                        <label
                          htmlFor="setup-fast-model"
                          className="text-[12.5px] font-medium text-[var(--ink-primary)]"
                        >
                          Fast / triage model
                        </label>
                        <span className="text-[11px] text-[var(--ink-muted)]">Low-latency passes</span>
                      </div>
                      <Select
                        id="setup-fast-model"
                        size="lg"
                        aria-label="Fast model preset"
                        value={
                          fastCustomMode || !fastPresets.includes(fastModel)
                            ? CUSTOM_MODEL_OPTION
                            : fastModel
                        }
                        options={fastSelectOptions}
                        wrapperClassName="w-full"
                        className="font-mono text-[12px]"
                        onChange={(e) => {
                          const v = e.target.value;
                          if (v === CUSTOM_MODEL_OPTION) {
                            setFastCustomMode(true);
                          } else {
                            setFastCustomMode(false);
                            setFastModel(v);
                          }
                        }}
                      />
                      {(fastCustomMode || !fastPresets.includes(fastModel)) && (
                        <input
                          type="text"
                          aria-label="Custom fast model identifier"
                          value={fastModel}
                          onChange={(e) => setFastModel(e.target.value)}
                          placeholder={`e.g. ${fastPresets[0]}`}
                          maxLength={MAX_MODEL_ID_LENGTH}
                          className={`mt-2 w-full font-mono ${inputLgCls}`}
                        />
                      )}
                    </div>
                  </div>

                  {/* Optional Monthly Budget Cap */}
                  <div className="max-w-xs">
                    <label
                      htmlFor="setup-monthly-budget"
                      className="mb-1.5 block text-[12.5px] font-medium text-[var(--ink-primary)]"
                    >
                      Monthly spend cap (USD, optional)
                    </label>
                    <input
                      id="setup-monthly-budget"
                      type="number"
                      min="0"
                      step="1"
                      value={monthlyBudgetInput}
                      onChange={(e) => setMonthlyBudgetInput(e.target.value)}
                      placeholder="e.g. 50 (leave blank for unlimited)"
                      className={`tabular w-full ${inputLgCls}`}
                    />
                    <p className="mt-1 text-[11.5px] text-[var(--ink-muted)]">
                      Automated reviews pause if monthly LLM API spend reaches this threshold.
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
                    <button
                      type="submit"
                      disabled={savingProvider || !apiKey.trim()}
                      className={buttonPrimaryLgCls}
                    >
                      {savingProvider ? (
                        <>
                          <Loader2 className="h-4 w-4 animate-spin" />
                          Saving encrypted key…
                        </>
                      ) : (
                        <>
                          Save API key &amp; continue
                          <ArrowRight className="h-4 w-4" />
                        </>
                      )}
                    </button>
                  </div>
                </form>
              </SectionCard>
            )}

            {/* STEP 3: Enable Repositories */}
            {step === 3 && (
              <SectionCard
                icon={<FolderGit2 className="h-4 w-4 text-[var(--ink-primary)]" />}
                title="Enable Repositories"
                description="Choose which repositories receive automated PR Reviews, Knowledge Base synthesis, weekly Security Audits, and CI/CD & Test audits. You can fine-tune rules and schedules anytime in Settings."
              >
                <RepoActivationMatrix
                  requestHeaders={setupHeaders}
                  installUrl={status?.github_app_install_url}
                  onReposChange={setSyncedRepos}
                />

                {step3Error && (
                  <div
                    role="alert"
                    className="rounded-md border border-[#fecdca] bg-[var(--p0-soft)] px-3.5 py-2 text-[12px] text-[var(--p0)]"
                  >
                    {step3Error}
                  </div>
                )}

                <div className="flex flex-wrap items-center justify-between gap-3 border-t border-[var(--border-hairline)] pt-4">
                  <button
                    type="button"
                    disabled={completing}
                    onClick={() => setStep(2)}
                    className={buttonSecondaryLgCls}
                  >
                    <ArrowLeft className="h-3.5 w-3.5" />
                    Back
                  </button>
                  <div className="flex flex-wrap items-center gap-3">
                    {syncedRepos.length > 0 && (
                      <span className="tabular text-[12px] text-[var(--ink-muted)]">
                        {syncedRepos.filter((r) => r.reviews_enabled).length} of {syncedRepos.length} enabled for PR reviews
                      </span>
                    )}
                    <button
                      type="button"
                      disabled={completing}
                      onClick={() => void handleFinishSetup()}
                      className={buttonPrimaryLgCls}
                    >
                      {completing ? (
                        <>
                          <Loader2 className="h-4 w-4 animate-spin" />
                          Finishing setup…
                        </>
                      ) : (
                        <>
                          Finish setup
                          <Check className="h-4 w-4" />
                        </>
                      )}
                    </button>
                  </div>
                </div>
              </SectionCard>
            )}
          </div>
        )}
        </PageContainer>
      </main>
    </div>
  );
}

export default function SetupPage() {
  return (
    <Suspense fallback={<RoePageLoader fullScreen label="Loading setup" />}>
      <SetupWizardContent />
    </Suspense>
  );
}
