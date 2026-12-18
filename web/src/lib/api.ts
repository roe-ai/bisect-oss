import type {
  BillingCheckoutRequest,
  BillingCheckoutResponse,
  BillingPortalRequest,
  BillingPortalResponse,
  BillingSummaryResponse,
  CustomDomainSummaryResponse,
  FilterState,
  InstallationCapabilities,
  LlmProvider,
  PeriodPreset,
  ProviderModelPresets,
} from "./types";

export const DEFAULT_FILTERS: FilterState = {
  preset: "30d",
  repo: "",
  team: "",
  author: "",
  source: "all",
  excludeBots: true,
};

export function browserTimeZone(): string {
  try {
    return Intl.DateTimeFormat().resolvedOptions().timeZone || "UTC";
  } catch {
    return "UTC";
  }
}

export function computePresetRange(preset: PeriodPreset): { start: string; end: string } {
  // Align strictly ahead to the next 1-minute boundary so every user & tab within the same
  // minute shares identical query parameters (maximizing cache hits) while guaranteeing records
  // created at exact `:00.000` boundaries remain strictly `< end_time`.
  const alignedMs = (Math.floor(Date.now() / 60_000) + 1) * 60_000;
  const now = new Date(alignedMs);
  const end = now.toISOString();
  const startDate = new Date(now);
  if (preset === "24h") {
    startDate.setHours(startDate.getHours() - 24);
  } else if (preset === "7d") {
    startDate.setDate(startDate.getDate() - 7);
  } else if (preset === "month") {
    startDate.setDate(1);
    startDate.setHours(0, 0, 0, 0);
  } else if (preset === "30d") {
    startDate.setDate(startDate.getDate() - 30);
  } else if (preset === "90d") {
    startDate.setDate(startDate.getDate() - 90);
  } else if (preset === "180d") {
    startDate.setDate(startDate.getDate() - 180);
  } else {
    startDate.setFullYear(startDate.getFullYear() - 3);
  }
  return { start: startDate.toISOString(), end };
}

export function semanticFilterCacheKey(
  endpoint: string,
  filters: FilterState,
  extra?: Record<string, string | number | boolean | undefined | null>
): string {
  const parts = [
    endpoint,
    `p=${filters.preset}`,
    `r=${filters.repo}`,
    `t=${filters.team}`,
    `a=${filters.author}`,
    `s=${filters.source}`,
    `b=${filters.excludeBots ? 1 : 0}`,
  ];
  if (extra) {
    for (const k of Object.keys(extra).sort()) {
      const v = extra[k];
      if (v !== undefined && v !== null && v !== "") {
        parts.push(`${k}=${String(v)}`);
      }
    }
  }
  return parts.join("|");
}

export function filtersToSearchParams(
  filters: FilterState,
  extra?: Record<string, string | number | boolean | undefined | null>
): URLSearchParams {
  const { start, end } = computePresetRange(filters.preset);
  const sp = new URLSearchParams();
  sp.set("start_time", start);
  sp.set("end_time", end);
  sp.set("time_zone", browserTimeZone());
  sp.set("source", filters.source);
  sp.set("exclude_bots", String(filters.excludeBots));
  if (filters.repo) sp.set("repo", filters.repo);
  if (filters.team) sp.set("team", filters.team);
  if (filters.author) sp.set("author", filters.author);
  if (extra) {
    for (const [k, v] of Object.entries(extra)) {
      if (v !== undefined && v !== null && v !== "") {
        sp.set(k, String(v));
      }
    }
  }
  return sp;
}

export class ApiError extends Error {
  status: number;
  detail: string;

  constructor(status: number, detail: string) {
    super(detail);
    this.name = "ApiError";
    this.status = status;
    this.detail = detail;
  }
}

export interface ApiFetchInit extends RequestInit {
  /** Abort the request if it does not settle within this duration (ms). Pass 0 to disable. */
  timeoutMs?: number;
}

const DEFAULT_READ_TIMEOUT_MS = 20_000;
const DEFAULT_WRITE_TIMEOUT_MS = 35_000;

let activeOrgId: number | null = null;

export function getActiveOrgHeader(): number | null {
  return activeOrgId;
}

export function setActiveOrgHeader(orgId: number | null): void {
  const normalized =
    typeof orgId === "number" && Number.isFinite(orgId) && orgId > 0
      ? Math.trunc(orgId)
      : null;
  if (activeOrgId !== normalized) {
    const prev = activeOrgId;
    activeOrgId = normalized;
    // Initial hydration (null -> first org) should not wipe caches warmed on boot;
    // only invalidate when switching away from an already-bound org.
    if (prev !== null) {
      invalidateApiCache();
    }
  }
}

export function isAbortError(err: unknown): boolean {
  return (
    (err instanceof DOMException && err.name === "AbortError") ||
    (err instanceof Error && err.name === "AbortError")
  );
}

export async function apiFetch<T>(path: string, init?: ApiFetchInit): Promise<T> {
  const { timeoutMs, signal: callerSignal, ...fetchInit } = init || {};
  const method = (fetchInit.method || "GET").toUpperCase();
  const isRead = method === "GET" || method === "HEAD" || method === "OPTIONS";
  const effectiveTimeoutMs =
    timeoutMs !== undefined ? timeoutMs : isRead ? DEFAULT_READ_TIMEOUT_MS : DEFAULT_WRITE_TIMEOUT_MS;

  const ctrl = new AbortController();
  let timedOut = false;
  let timer: ReturnType<typeof setTimeout> | null = null;
  const onCallerAbort = () => ctrl.abort(callerSignal?.reason);

  if (callerSignal) {
    if (callerSignal.aborted) {
      ctrl.abort(callerSignal.reason);
    } else {
      callerSignal.addEventListener("abort", onCallerAbort, { once: true });
    }
  }
  if (effectiveTimeoutMs > 0) {
    timer = setTimeout(() => {
      timedOut = true;
      ctrl.abort();
    }, effectiveTimeoutMs);
  }

  try {
    const headers = new Headers(fetchInit.headers);
    if (!headers.has("Content-Type")) {
      headers.set("Content-Type", "application/json");
    }
    if (activeOrgId !== null && !headers.has("X-Bisect-Org")) {
      headers.set("X-Bisect-Org", String(activeOrgId));
    }

    const res = await fetch(path, {
      ...fetchInit,
      signal: ctrl.signal,
      credentials: "same-origin",
      headers,
      cache: "no-store",
    });
    if (
      res.status === 401 &&
      typeof window !== "undefined" &&
      !window.location.pathname.startsWith("/login") &&
      !window.location.pathname.startsWith("/signup") &&
      !window.location.pathname.startsWith("/setup")
    ) {
      const next = encodeURIComponent(window.location.pathname + window.location.search);
      window.location.replace(`/login?next=${next}`);
      throw new ApiError(401, "Authentication required");
    }
    if (!res.ok) {
      const text = await res.text().catch(() => "");
      let detail = text || `Request failed (${res.status})`;
      if (text) {
        try {
          const parsed = JSON.parse(text) as { detail?: unknown };
          if (typeof parsed.detail === "string" && parsed.detail.trim()) {
            detail = parsed.detail.trim();
          }
        } catch {
          // Keep raw body text when response is not JSON.
        }
      }
      throw new ApiError(res.status, detail);
    }
    if (!isRead) {
      invalidateApiCache();
    }
    return (await res.json()) as T;
  } catch (err) {
    if (timedOut) {
      throw new ApiError(408, "Request timed out — please try again.");
    }
    throw err;
  } finally {
    if (timer !== null) clearTimeout(timer);
    if (callerSignal) callerSignal.removeEventListener("abort", onCallerAbort);
  }
}

const API_CACHE_FRESH_MS = 20_000;
const API_CACHE_STALE_MAX_MS = 300_000;
const API_CACHE_MAX_ENTRIES = 64;

interface CacheEntry<T> {
  data: T;
  fetchedAt: number;
}

const clientApiCache = new Map<string, CacheEntry<unknown>>();
const clientInFlight = new Map<string, Promise<unknown>>();
const clientKeyGen = new Map<string, number>();
let clientCacheEpoch = 0;

function scopedCacheKey(key: string, orgId: number | null = activeOrgId): string {
  const prefix = `org:${orgId ?? "default"}|`;
  return key.startsWith("org:") ? key : `${prefix}${key}`;
}

function setScopedCachedApiData<T>(fullKey: string, data: T): void {
  clientApiCache.delete(fullKey);
  clientApiCache.set(fullKey, { data, fetchedAt: Date.now() });
  while (clientApiCache.size > API_CACHE_MAX_ENTRIES) {
    const oldest = clientApiCache.keys().next().value;
    if (oldest === undefined) break;
    clientApiCache.delete(oldest);
  }
}

export function getCachedApiEntry<T>(
  key: string,
  maxAgeMs = API_CACHE_STALE_MAX_MS
): { data: T; fresh: boolean } | null {
  const fullKey = scopedCacheKey(key);
  const hit = clientApiCache.get(fullKey);
  if (!hit) return null;
  const age = Date.now() - hit.fetchedAt;
  if (age > maxAgeMs) {
    clientApiCache.delete(fullKey);
    return null;
  }
  // Touch LRU order.
  clientApiCache.delete(fullKey);
  clientApiCache.set(fullKey, hit);
  return { data: hit.data as T, fresh: age < API_CACHE_FRESH_MS };
}

export function setCachedApiData<T>(key: string, data: T): void {
  setScopedCachedApiData(scopedCacheKey(key), data);
}

export function invalidateApiCache(prefix?: string): void {
  clientCacheEpoch += 1;
  if (!prefix) {
    clientApiCache.clear();
    clientInFlight.clear();
    clientKeyGen.clear();
    return;
  }
  const matches = (key: string): boolean =>
    key.startsWith(prefix) || key.replace(/^org:[^|]+\|/, "").startsWith(prefix);
  for (const key of Array.from(clientApiCache.keys())) {
    if (matches(key)) {
      clientApiCache.delete(key);
    }
  }
  for (const key of Array.from(clientInFlight.keys())) {
    if (matches(key)) {
      clientInFlight.delete(key);
      clientKeyGen.set(key, (clientKeyGen.get(key) ?? 0) + 1);
    }
  }
}

export function apiFetchCached<T>(
  cacheKey: string,
  path: string,
  options?: { force?: boolean; freshMs?: number }
): Promise<T> {
  const freshMs = options?.freshMs ?? API_CACHE_FRESH_MS;
  const startOrgId = activeOrgId;
  const fullKey = scopedCacheKey(cacheKey, startOrgId);
  if (!options?.force) {
    const hit = clientApiCache.get(fullKey);
    if (hit && Date.now() - hit.fetchedAt < freshMs) {
      return Promise.resolve(hit.data as T);
    }
    const existing = clientInFlight.get(fullKey);
    if (existing) {
      return existing as Promise<T>;
    }
  }
  const startEpoch = clientCacheEpoch;
  const gen = (clientKeyGen.get(fullKey) ?? 0) + 1;
  clientKeyGen.set(fullKey, gen);
  const req = apiFetch<T>(path)
    .then((data) => {
      if (
        clientCacheEpoch === startEpoch &&
        activeOrgId === startOrgId &&
        clientKeyGen.get(fullKey) === gen
      ) {
        setScopedCachedApiData(fullKey, data);
      }
      return data;
    })
    .finally(() => {
      if (clientInFlight.get(fullKey) === req) {
        clientInFlight.delete(fullKey);
      }
    });
  clientInFlight.set(fullKey, req);
  return req;
}

export function prefetchRouteData(href: string): void {
  if (typeof window === "undefined") return;
  const warmFilters = () => {
    void apiFetchCached("/api/analytics/filters", "/api/analytics/filters", {
      freshMs: 60_000,
    }).catch(() => {});
  };
  if (href === "/analytics") {
    warmFilters();
    const qs = filtersToSearchParams(DEFAULT_FILTERS).toString();
    const key = semanticFilterCacheKey("/api/analytics/overview", DEFAULT_FILTERS);
    void apiFetchCached(key, `/api/analytics/overview?${qs}`).catch(() => {});
  } else if (href === "/analytics/usage") {
    warmFilters();
    const usageFilters: FilterState = { ...DEFAULT_FILTERS, excludeBots: false };
    const qs = filtersToSearchParams(usageFilters).toString();
    const key = semanticFilterCacheKey("/api/analytics/usage", usageFilters);
    void apiFetchCached(key, `/api/analytics/usage?${qs}`).catch(() => {});
  } else if (href === "/analytics/users") {
    warmFilters();
    const qs = filtersToSearchParams(DEFAULT_FILTERS).toString();
    const key = semanticFilterCacheKey("/api/analytics/users", DEFAULT_FILTERS);
    void apiFetchCached(key, `/api/analytics/users?${qs}`).catch(() => {});
  } else if (href === "/analytics/bugs") {
    warmFilters();
    const qs = filtersToSearchParams(DEFAULT_FILTERS, { limit: 25, offset: 0 }).toString();
    const key = semanticFilterCacheKey("/api/analytics/findings", DEFAULT_FILTERS, {
      limit: 25,
      offset: 0,
    });
    void apiFetchCached(key, `/api/analytics/findings?${qs}`).catch(() => {});
  } else if (href === "/pulls") {
    const inboxKey = "/api/pulls/inbox|state=open|source=all|sort=activity|page=1|page_size=20";
    void apiFetchCached(
      inboxKey,
      "/api/pulls/inbox?state=open&source=all&sort=activity&page=1&page_size=20"
    ).catch(() => {});
    const firehoseKey = "/api/pulls|limit=12|offset=0|source=all";
    void apiFetchCached(firehoseKey, "/api/pulls?limit=12&offset=0&source=all").catch(() => {});
  } else if (href === "/security") {
    void apiFetchCached("/api/audits/security/overview", "/api/audits/security/overview", {
      freshMs: 30_000,
    }).catch(() => {});
    void apiFetchCached(
      "/api/audits/security/findings|limit=25|offset=0|status=active",
      "/api/audits/security/findings?limit=25&offset=0&status=active",
      { freshMs: 30_000 }
    ).catch(() => {});
  } else if (href === "/ci-tests") {
    void apiFetchCached("/api/audits/ci_tests/overview", "/api/audits/ci_tests/overview", {
      freshMs: 30_000,
    }).catch(() => {});
    void apiFetchCached(
      "/api/audits/ci_tests/findings|limit=25|offset=0|status=active",
      "/api/audits/ci_tests/findings?limit=25&offset=0&status=active",
      { freshMs: 30_000 }
    ).catch(() => {});
  } else if (href === "/kb") {
    void apiFetchCached("/api/kb/repos", "/api/kb/repos", { freshMs: 60_000 }).catch(() => {});
  } else if (href === "/rules") {
    void apiFetchCached("/api/rules", "/api/rules", { freshMs: 30_000 }).catch(() => {});
  } else if (href === "/settings") {
    void apiFetchCached("/api/settings/repos", "/api/settings/repos", { freshMs: 30_000 }).catch(
      () => {}
    );
  } else if (href === "/changelog") {
    void apiFetchCached("/api/changelog", "/api/changelog", { freshMs: 60_000 }).catch(() => {});
  }
}

export function shortRepo(fullName: string): string {
  const parts = fullName.split("/");
  return parts.length > 1 ? parts[1] : fullName;
}

export function formatInt(n: number | null | undefined): string {
  if (n === null || n === undefined) return "—";
  return Math.round(n).toLocaleString("en-US");
}

export function formatHours(hours: number | null | undefined): string {
  if (hours === null || hours === undefined) return "—";
  if (hours < 1) return `${Math.round(hours * 60)}m`;
  if (hours < 48) return `${hours.toFixed(1)}h`;
  return `${(hours / 24).toFixed(1)}d`;
}

export function formatUsd(usd: number | null | undefined, digits = 2): string {
  if (usd === null || usd === undefined) return "—";
  return `$${usd.toLocaleString("en-US", {
    minimumFractionDigits: digits,
    maximumFractionDigits: digits,
  })}`;
}

export function formatUsdCompact(usd: number | null | undefined): string {
  if (usd === null || usd === undefined) return "—";
  const abs = Math.abs(usd);
  if (abs > 0 && abs < 0.01) return formatUsd(usd, 4);
  if (abs > 0 && abs < 1) return formatUsd(usd, 3);
  return formatUsd(usd, 2);
}

export function safeGithubUrl(url: string | null | undefined): string | undefined {
  if (!url) return undefined;
  return url.startsWith("https://github.com/") ? url : undefined;
}

export function safeExternalHttpsUrl(url: string | null | undefined): string | undefined {
  if (!url) return undefined;
  try {
    const parsed = new URL(url);
    return parsed.protocol === "https:" ? parsed.toString() : undefined;
  } catch {
    return undefined;
  }
}

export function getBillingSummary(init?: ApiFetchInit): Promise<BillingSummaryResponse> {
  return apiFetch<BillingSummaryResponse>("/api/billing/summary", init);
}

export function createBillingCheckout(
  payload: BillingCheckoutRequest,
  init?: ApiFetchInit
): Promise<BillingCheckoutResponse> {
  return apiFetch<BillingCheckoutResponse>("/api/billing/checkout", {
    method: "POST",
    body: JSON.stringify(payload),
    ...init,
  });
}

export function createBillingPortal(
  payload?: BillingPortalRequest,
  init?: ApiFetchInit
): Promise<BillingPortalResponse> {
  return apiFetch<BillingPortalResponse>("/api/billing/portal", {
    method: "POST",
    body: JSON.stringify(payload ?? {}),
    ...init,
  });
}

export function getCustomDomainSummary(
  init?: ApiFetchInit
): Promise<CustomDomainSummaryResponse> {
  return apiFetch<CustomDomainSummaryResponse>("/api/settings/domain", init);
}

export function setCustomDomain(
  domain: string,
  init?: ApiFetchInit
): Promise<CustomDomainSummaryResponse> {
  return apiFetch<CustomDomainSummaryResponse>("/api/settings/domain", {
    method: "PUT",
    body: JSON.stringify({ domain }),
    ...init,
  });
}

export function verifyCustomDomain(
  init?: ApiFetchInit
): Promise<CustomDomainSummaryResponse> {
  return apiFetch<CustomDomainSummaryResponse>("/api/settings/domain/verify", {
    method: "POST",
    ...init,
  });
}

export function deleteCustomDomain(
  init?: ApiFetchInit
): Promise<CustomDomainSummaryResponse> {
  return apiFetch<CustomDomainSummaryResponse>("/api/settings/domain", {
    method: "DELETE",
    ...init,
  });
}

export function updateOrgSpendCaps(
  payload: {
    daily_spend_cap_usd?: number | null;
    monthly_spend_cap_usd?: number | null;
  },
  init?: ApiFetchInit
): Promise<{
  org_id: number;
  daily_spend_cap_usd: number | null;
  monthly_spend_cap_usd: number | null;
}> {
  return apiFetch("/api/settings/spend-caps", {
    method: "PUT",
    body: JSON.stringify(payload),
    ...init,
  });
}

export function syncOrgPermissions(init?: ApiFetchInit): Promise<{
  org_id: number;
  synced: boolean;
  installation_permissions: Record<string, string>;
  capabilities: InstallationCapabilities;
  synced_at: string | null;
}> {
  return apiFetch("/api/settings/org/sync-permissions", {
    method: "POST",
    body: JSON.stringify({}),
    ...init,
  });
}

export function completeOnboarding(init?: ApiFetchInit): Promise<{
  setup_complete: boolean;
  org_id: number;
  schedule_armed: boolean;
}> {
  return apiFetch("/api/onboarding/complete", {
    method: "POST",
    body: JSON.stringify({}),
    ...init,
  });
}

export function githubPrUrl(repository: string, prNumber: number, fallback?: string | null): string {
  const safe = safeGithubUrl(fallback);
  if (safe) return safe;
  return `https://github.com/${repository}/pull/${prNumber}`;
}

export function githubCommitUrl(repository: string, sha: string): string {
  return `https://github.com/${repository}/commit/${sha}`;
}

export function githubUserUrl(login: string): string {
  return `https://github.com/${encodeURIComponent(login)}`;
}

export function formatPct(pct: number | null | undefined): string {
  if (pct === null || pct === undefined) return "—";
  return `${pct.toFixed(1).replace(/\.0$/, "")}%`;
}

export function formatQuotaPct(pct: number | null | undefined, suffix = "%"): string {
  if (pct === null || pct === undefined || Number.isNaN(pct)) return "—";
  const abs = Math.abs(pct);
  if (abs === 0) return `0${suffix}`;
  if (abs < 0.01) return `<0.01${suffix}`;
  if (abs < 1) return `${pct.toFixed(2)}${suffix}`;
  if (abs < 100) return `${pct.toFixed(1).replace(/\.0$/, "")}${suffix}`;
  return `${Math.round(pct)}${suffix}`;
}

export function formatTokens(tokens: number): string {
  if (tokens >= 1_000_000) return `${(tokens / 1_000_000).toFixed(2)}M`;
  if (tokens >= 1_000) return `${(tokens / 1_000).toFixed(1)}k`;
  return String(tokens);
}

export function formatBucketLabel(bucket: string): string {
  if (bucket.includes("T")) {
    const d = new Date(bucket);
    return d.toLocaleTimeString("en-US", { hour: "numeric" });
  }
  const [y, m, day] = bucket.split("-").map(Number);
  if (!y || !m) return bucket;
  const d = new Date(Date.UTC(y, m - 1, day || 1));
  return d.toLocaleDateString("en-US", { month: "short", day: "numeric", timeZone: "UTC" });
}

export type LlmProviderKey = LlmProvider | "other";

export const LLM_PROVIDERS: readonly LlmProvider[] = ["gemini", "anthropic", "openai"] as const;

export const DEFAULT_PROVIDER_MODEL_PRESETS: ProviderModelPresets = {
  gemini: {
    review: ["gemini-4-neon", "gemini-4-carbon", "gemini-4-argon", "gemini-2.5-pro"],
    fast: ["gemini-4-hydrogen", "gemini-2.5-flash"],
  },
  anthropic: {
    review: ["claude-opus-5-5", "claude-sonnet-5-5", "claude-fable-5-2"],
    fast: ["claude-haiku-5-5", "claude-sonnet-5-5"],
  },
  openai: {
    review: ["gpt-6.3-astra", "gpt-6.2-sol", "gpt-6.1-terra"],
    fast: ["gpt-6-luna", "gpt-6.1-terra"],
  },
};

export interface LlmProviderMeta {
  id: LlmProviderKey;
  label: string;
  shortLabel: string;
  apiLabel: string;
  envVar: string;
  summary: string;
  apiKeyUrl?: string;
  apiKeySourceLabel?: string;
  accentColor: string;
  badgeCls: string;
  dotCls: string;
}

export const LLM_PROVIDER_META: Record<LlmProvider, LlmProviderMeta> = {
  gemini: {
    id: "gemini",
    label: "Google Gemini",
    shortLabel: "Gemini",
    apiLabel: "Google Gemini API",
    envVar: "GEMINI_API_KEY",
    summary: "Direct Gemini API key for PR reviews, knowledge base builds, and audits.",
    apiKeyUrl: "https://aistudio.google.com/apikey",
    apiKeySourceLabel: "Google AI Studio",
    accentColor: "#0284c7",
    badgeCls: "border-[#b9e6fe] bg-[#f0f9ff] text-[#026aa2]",
    dotCls: "bg-[#0284c7]",
  },
  anthropic: {
    id: "anthropic",
    label: "Anthropic Claude",
    shortLabel: "Claude",
    apiLabel: "Anthropic Claude API",
    envVar: "ANTHROPIC_API_KEY",
    summary: "Direct Anthropic API key for Claude 5.5 (Opus, Sonnet, Haiku) and Fable 5.2 review models.",
    apiKeyUrl: "https://console.anthropic.com/settings/keys",
    apiKeySourceLabel: "Anthropic Console",
    accentColor: "#c2410c",
    badgeCls: "border-[#fed7aa] bg-[#fff7ed] text-[#9a3412]",
    dotCls: "bg-[#ea580c]",
  },
  openai: {
    id: "openai",
    label: "OpenAI / ChatGPT",
    shortLabel: "OpenAI",
    apiLabel: "OpenAI API",
    envVar: "OPENAI_API_KEY",
    summary: "Direct OpenAI API key for GPT-6 (Astra, Sol, Terra, Luna) review and triage models.",
    apiKeyUrl: "https://platform.openai.com/api-keys",
    apiKeySourceLabel: "OpenAI Platform",
    accentColor: "#059669",
    badgeCls: "border-[#abefc6] bg-[#ecfdf3] text-[#067647]",
    dotCls: "bg-[#059669]",
  },
};

const OTHER_PROVIDER_META: LlmProviderMeta = {
  id: "other",
  label: "Other provider",
  shortLabel: "Other",
  apiLabel: "Custom LLM API",
  envVar: "",
  summary: "Custom OpenAI-compatible or self-hosted model endpoint.",
  accentColor: "#667085",
  badgeCls: "border-[var(--border-hairline)] bg-[var(--bg-subtle)] text-[var(--ink-secondary)]",
  dotCls: "bg-[var(--ink-muted)]",
};

export function normalizeLlmProvider(raw: string | null | undefined): LlmProvider {
  const cleaned = (raw || "").trim().toLowerCase();
  if (cleaned === "anthropic" || cleaned === "claude") return "anthropic";
  if (cleaned === "openai" || cleaned === "chatgpt") return "openai";
  return "gemini";
}

export function inferModelProvider(
  model: string | null | undefined,
  explicitProvider?: string | null
): LlmProviderKey {
  if (explicitProvider) {
    const cleaned = explicitProvider.trim().toLowerCase();
    if (cleaned === "gemini" || cleaned === "google") return "gemini";
    if (cleaned === "anthropic" || cleaned === "claude") return "anthropic";
    if (cleaned === "openai" || cleaned === "chatgpt") return "openai";
  }
  const normalized = (model || "")
    .trim()
    .replace(/^models\//i, "")
    .toLowerCase();
  if (!normalized) return "other";
  if (normalized.startsWith("anthropic/")) return "anthropic";
  if (normalized.startsWith("openai/")) return "openai";
  if (normalized.startsWith("google/")) return "gemini";
  if (normalized.startsWith("claude")) return "anthropic";
  if (
    normalized.startsWith("gpt-") ||
    normalized.startsWith("gpt4") ||
    normalized.startsWith("gpt5") ||
    normalized.startsWith("gpt6") ||
    normalized.startsWith("chatgpt") ||
    /^o[134](?:$|[._:-])/.test(normalized)
  ) {
    return "openai";
  }
  if (normalized.startsWith("gemini")) return "gemini";
  return "other";
}

export function inferLlmProvider(
  model: string | null | undefined,
  fallback: LlmProvider = "gemini"
): LlmProvider {
  const inferred = inferModelProvider(model);
  return inferred === "other" ? fallback : inferred;
}

export function getLlmProviderMeta(provider: LlmProviderKey): LlmProviderMeta {
  if (provider === "other") return OTHER_PROVIDER_META;
  return LLM_PROVIDER_META[provider];
}

export function formatModelLabel(model: string | null | undefined): string {
  const cleaned = (model || "").trim().replace(/^models\//i, "");
  return cleaned || "—";
}

export function resolveProviderPresets(
  available?: Partial<ProviderModelPresets> | null
): ProviderModelPresets {
  const pick = (provider: LlmProvider, kind: "review" | "fast"): string[] => {
    const list = available?.[provider]?.[kind];
    if (Array.isArray(list) && list.length > 0) {
      return list.filter((item): item is string => typeof item === "string" && item.trim().length > 0);
    }
    return DEFAULT_PROVIDER_MODEL_PRESETS[provider][kind];
  };
  return {
    gemini: { review: pick("gemini", "review"), fast: pick("gemini", "fast") },
    anthropic: { review: pick("anthropic", "review"), fast: pick("anthropic", "fast") },
    openai: { review: pick("openai", "review"), fast: pick("openai", "fast") },
  };
}
