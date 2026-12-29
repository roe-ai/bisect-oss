import { Container, type OutboundHandler, type StopParams } from "@cloudflare/containers";
import { handleD1BridgeRequest } from "./d1-bridge";
import {
  INTERNAL_ORG_ROUTE_RE,
  handleInternalEnqueueJob,
  handleInternalOrgRoute,
  handleInternalPublishEvent,
  handleInternalSandboxVerify,
  verifyInternalAuth,
} from "./internal-handlers";
import type { BisectCloudEnv } from "./types";

export const DEFAULT_D1_DATABASE_URL = "d1+http://d1.bisect.internal/query";
export const DEFAULT_COORDINATOR_URL = "http://coordinator.bisect.internal";
export const DEFAULT_SANDBOX_RUNNER_URL = "http://sandbox.bisect.internal";
export const DEFAULT_MERMAID_VALIDATOR_URL = "http://web.bisect.internal/internal/validate-mermaid";
export const WEB_PRIMARY_SLOT = "web-primary";
export const CONTAINER_ENV_FINGERPRINT_KEY = "__BISECT_CONTAINER_ENV_FINGERPRINT_V2";

/**
 * Computes a deterministic SHA-256 hex digest over sorted container env var pairs.
 * Used to detect Worker env/secret updates on long-lived named Durable Object containers
 * (such as `api-router`), which otherwise retain their pre-deploy `startConfig.env` across
 * container image rollouts until `sleepAfter` expires.
 */
export async function computeEnvVarsFingerprint(
  envVars: Record<string, string>,
): Promise<string> {
  const entries = Object.keys(envVars)
    .sort()
    .map((key) => [key, envVars[key] ?? ""]);
  const bytes = new TextEncoder().encode(JSON.stringify(entries));
  const digest = await crypto.subtle.digest("SHA-256", bytes);
  return Array.from(new Uint8Array(digest))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

export interface EnvSyncStorage {
  get<T = unknown>(key: string): Promise<T | undefined>;
  put<T = unknown>(key: string, value: T): Promise<void>;
}

/**
 * Restarts a running Cloudflare Container once whenever its resolved `envVars` change across
 * Worker deploys so updated vars/secrets take effect immediately on continuously warm slots.
 */
export async function syncContainerEnvVars(params: {
  storage: EnvSyncStorage;
  isRunning: () => boolean;
  destroy: () => Promise<void>;
  envVars: Record<string, string>;
  containerName: string;
  stopWaitTimeoutMs?: number;
  stopPollIntervalMs?: number;
}): Promise<{ restarted: boolean; fingerprint: string }> {
  const fingerprint = await computeEnvVarsFingerprint(params.envVars);
  const stored = await params.storage.get<string>(CONTAINER_ENV_FINGERPRINT_KEY);
  if (stored === fingerprint) {
    return { restarted: false, fingerprint };
  }

  const runningBefore = params.isRunning();
  let restarted = false;
  let runningAfterDestroy = runningBefore;
  if (runningBefore) {
    await params.destroy();
    restarted = true;
    const deadline = Date.now() + (params.stopWaitTimeoutMs ?? 5_000);
    const pollMs = Math.max(10, params.stopPollIntervalMs ?? 50);
    while (params.isRunning() && Date.now() < deadline) {
      await new Promise((resolve) => setTimeout(resolve, pollMs));
    }
    runningAfterDestroy = params.isRunning();
  }

  console.log(
    JSON.stringify({
      message: "bisect_container_env_sync",
      container: params.containerName,
      runningBefore,
      runningAfterDestroy,
      restarted,
      freeDailyPrLimit: params.envVars.BISECT_SAAS_FREE_DAILY_PR_LIMIT ?? null,
      previousFingerprint: stored ? stored.slice(0, 12) : null,
      nextFingerprint: fingerprint.slice(0, 12),
    }),
  );

  if (runningAfterDestroy) {
    throw new Error(
      `${params.containerName} remained running after destroy() during envVars sync`,
    );
  }

  await params.storage.put(CONTAINER_ENV_FINGERPRINT_KEY, fingerprint);
  return { restarted, fingerprint };
}

const FORWARDED_SECRET_AND_CONFIG_KEYS = [
  "DATABASE_URL",
  "BISECT_INTERNAL_DISPATCH_SECRET",
  "BISECT_ENCRYPTION_KEYS",
  "BISECT_SESSION_SECRET",
  "BISECT_SETUP_TOKEN",
  "BISECT_BILLING_ENABLED",
  "BISECT_SAAS_FREE_DAILY_PR_LIMIT",
  "GITHUB_WEBHOOK_SECRET",
  "GITHUB_APP_ID",
  "GITHUB_APP_SLUG",
  "GITHUB_APP_PRIVATE_KEY_PEM",
  "GITHUB_OAUTH_CLIENT_ID",
  "GITHUB_OAUTH_CLIENT_SECRET",
  "BISECT_STRIPE_SECRET_KEY",
  "BISECT_STRIPE_WEBHOOK_SECRET",
  "BISECT_STRIPE_TEAM_PRICE_ID",
  "BISECT_CF_SAAS_ZONE_ID",
  "BISECT_CF_SAAS_API_TOKEN",
  "BISECT_CF_SAAS_FALLBACK_ORIGIN",
  "BISECT_R2_ENDPOINT_URL",
  "BISECT_R2_BUCKET",
  "BISECT_R2_ACCESS_KEY_ID",
  "BISECT_R2_SECRET_ACCESS_KEY",
  "BISECT_CLOUDFLARE_COORDINATOR_URL",
  "BISECT_SANDBOX_RUNNER_URL",
  "BISECT_MERMAID_VALIDATOR_URL",
  "BISECT_PUBLIC_URL",
  "BISECT_DOMAIN",
  "CORS_ORIGINS",
  "BISECT_TRUSTED_PROXY_CIDRS",
  "BISECT_TRUSTED_PROXY_HOPS",
  "BISECT_SLACK_ORG_ID",
  "BISECT_BACKEND",
  "BISECT_AUTH_SCOPE",
  "BISECT_SPECIALIST_GRACE_SECONDS",
  "BISECT_WORKER_MAX_RUNTIME_MINUTES",
  "BISECT_REVIEW_MODEL",
  "BISECT_FAST_MODEL",
  "BISECT_JUDGE_MODEL",
  "BISECT_ADMIN_TEAMS",
  "BISECT_ALLOWED_TRIGGERS",
  "BISECT_EXCLUDED_AUTHORS",
  "BISECT_BOT_HANDLE",
  "BISECT_DEFAULT_THINKING_LEVEL",
  "BISECT_ENABLE_SEMGREP",
  "BISECT_ENABLE_SPECIALIST_PASS",
  "BISECT_DAILY_BUDGET_USD",
  "BISECT_MONTHLY_BUDGET_USD",
  "BISECT_MAX_COST_USD_PER_RUN",
  "GITHUB_ORG",
  "GITHUB_APP_INSTALLATION_ID",
  "GITHUB_TOKEN",
  "GEMINI_API_KEY",
  "ANTHROPIC_API_KEY",
  "OPENAI_API_KEY",
  "BISECT_SLACK_WEBHOOK_URL",
  "BISECT_ONCALL_SLACK_WEBHOOK_URL",
] as const;

const SAAS_PUBLIC_CONTAINER_STRIPPED_KEYS = new Set<string>([
  "BISECT_BACKEND",
  "GITHUB_APP_INSTALLATION_ID",
  "GITHUB_TOKEN",
  "GEMINI_API_KEY",
  "ANTHROPIC_API_KEY",
  "OPENAI_API_KEY",
  "BISECT_SLACK_WEBHOOK_URL",
  "BISECT_ONCALL_SLACK_WEBHOOK_URL",
]);

/**
 * Builds the runtime environment map injected into `BisectApiContainer`.
 *
 * Security & architecture invariants:
 * - In `saas` mode, `BISECT_ENABLE_AGY` is unconditionally `"false"`, `BISECT_BACKEND` is
 *   forced to `"gemini-api"`, host LLM/Slack/GitHub tokens are stripped, and
 *   `BISECT_SAAS_DISABLE_LOCAL_AUTOFIX_SHELL` is unconditionally `"true"`.
 * - `DATABASE_URL` defaults to `d1+http://d1.bisect.internal/query` (intercepted in-process
 *   by `@cloudflare/containers` `outboundByHost` -> native `env.DB` D1 binding) whenever
 *   an external Postgres `DATABASE_URL` secret is not explicitly provided.
 * - Coordinator, sandbox, and Mermaid validator URLs default to in-process `*.bisect.internal`
 *   virtual hosts intercepted via `outboundByHost` with zero public internet hop.
 */
export function buildApiContainerEnvVars(env: Partial<BisectCloudEnv>): Record<string, string> {
  const deploymentMode = env.BISECT_DEPLOYMENT_MODE?.trim() || "saas";
  const isSelfHosted = deploymentMode === "self_hosted";
  const disableLocalAutofixShell = isSelfHosted
    ? env.BISECT_SAAS_DISABLE_LOCAL_AUTOFIX_SHELL?.trim().toLowerCase() === "false"
      ? "false"
      : "true"
    : "true";

  const vars: Record<string, string> = {
    BISECT_DEPLOYMENT_MODE: deploymentMode,
    BISECT_BILLING_ENABLED:
      env.BISECT_BILLING_ENABLED?.trim().toLowerCase() === "true" ? "true" : "false",
    BISECT_ENABLE_AGY: "false",
    BISECT_SAAS_DISABLE_LOCAL_AUTOFIX_SHELL: disableLocalAutofixShell,
    BISECT_REQUIRE_AUTH: "true",
    BISECT_COOKIE_SECURE: "true",
    BISECT_SAAS_DAILY_PRS_PER_SEAT: env.SAAS_DAILY_PRS_PER_SEAT?.trim() || "20",
    BISECT_SAAS_FREE_DAILY_PR_LIMIT: env.BISECT_SAAS_FREE_DAILY_PR_LIMIT?.trim() || "1000",
    BISECT_SAAS_MAX_CONCURRENT_JOBS_PER_ORG:
      env.SAAS_MAX_CONCURRENT_JOBS_PER_ORG?.trim() || "8",
  };
  if (!isSelfHosted) {
    vars.BISECT_BACKEND = "gemini-api";
  }

  for (const key of FORWARDED_SECRET_AND_CONFIG_KEYS) {
    if (!isSelfHosted && SAAS_PUBLIC_CONTAINER_STRIPPED_KEYS.has(key)) {
      continue;
    }
    const val = env[key];
    if (typeof val === "string" && val.trim().length > 0) {
      vars[key] = val.trim();
    }
  }

  if (!vars.DATABASE_URL) {
    vars.DATABASE_URL = DEFAULT_D1_DATABASE_URL;
  }
  if (!vars.BISECT_CLOUDFLARE_COORDINATOR_URL) {
    vars.BISECT_CLOUDFLARE_COORDINATOR_URL = DEFAULT_COORDINATOR_URL;
  }
  if (!vars.BISECT_SANDBOX_RUNNER_URL) {
    vars.BISECT_SANDBOX_RUNNER_URL = DEFAULT_SANDBOX_RUNNER_URL;
  }
  if (!vars.BISECT_MERMAID_VALIDATOR_URL && (env.BISECT_WEB_CONTAINER || !env.WEB_ORIGIN?.trim())) {
    vars.BISECT_MERMAID_VALIDATOR_URL = DEFAULT_MERMAID_VALIDATOR_URL;
  }

  return vars;
}


/**
 * Deterministically selects a multiplexed worker container slot for a job.
 * On retry (`attemptOffset > 0`), shifts across slots so saturated containers spill cleanly.
 */
export function selectWorkerSlot(
  jobId: number,
  poolSize: number,
  attemptOffset: number = 0,
): string {
  const safePool = Math.max(1, Math.trunc(poolSize));
  const index = (Math.abs(Math.trunc(jobId)) + Math.max(0, Math.trunc(attemptOffset))) % safePool;
  return `worker-${index}`;
}

async function handleD1Outbound(req: Request, env: BisectCloudEnv): Promise<Response> {
  if (!(await verifyInternalAuth(req, env, { requireSecret: false }))) {
    return Response.json(
      { ok: false, error: "Unauthorized", code: "UNAUTHORIZED" },
      { status: 401 },
    );
  }
  return handleD1BridgeRequest(req, env);
}

async function handleCoordinatorOutbound(req: Request, env: BisectCloudEnv): Promise<Response> {
  const url = new URL(req.url);
  if (url.pathname === "/internal/events/publish") {
    if (req.method !== "POST") {
      return Response.json({ error: "Method not allowed" }, { status: 405 });
    }
    return handleInternalPublishEvent(req, env, { requireSecret: false });
  }
  if (url.pathname === "/internal/jobs/enqueue") {
    if (req.method !== "POST") {
      return Response.json({ error: "Method not allowed" }, { status: 405 });
    }
    return handleInternalEnqueueJob(req, env, { requireSecret: false });
  }
  const orgMatch = INTERNAL_ORG_ROUTE_RE.exec(url.pathname);
  if (orgMatch) {
    const orgId = Number.parseInt(orgMatch[1]!, 10);
    const action = orgMatch[2] as "schedule" | "quota";
    return handleInternalOrgRoute(req, orgId, action, url, env, { requireSecret: false });
  }
  return Response.json({ error: "Not found" }, { status: 404 });
}

async function handleSandboxOutbound(req: Request, env: BisectCloudEnv): Promise<Response> {
  const url = new URL(req.url);
  if (url.pathname !== "/internal/sandbox/verify") {
    return Response.json({ error: "Not found" }, { status: 404 });
  }
  if (req.method !== "POST") {
    return Response.json({ error: "Method not allowed" }, { status: 405 });
  }
  return handleInternalSandboxVerify(req, env, { requireSecret: false });
}

export function buildWebContainerEnvVars(env: Partial<BisectCloudEnv>): Record<string, string> {
  const vars: Record<string, string> = {
    NODE_ENV: "production",
    PORT: "3000",
    HOSTNAME: "0.0.0.0",
  };
  const internalSecret = env.BISECT_INTERNAL_DISPATCH_SECRET?.trim();
  if (internalSecret) {
    vars.BISECT_INTERNAL_DISPATCH_SECRET = internalSecret;
  }
  return vars;
}

async function handleWebOutbound(req: Request, env: BisectCloudEnv): Promise<Response> {
  const url = new URL(req.url);
  if (url.pathname !== "/internal/validate-mermaid") {
    return Response.json({ error: "Not found" }, { status: 404 });
  }
  if (req.method !== "POST") {
    return Response.json({ error: "Method not allowed" }, { status: 405 });
  }
  if (!(await verifyInternalAuth(req, env, { requireSecret: false }))) {
    return Response.json({ error: "Unauthorized" }, { status: 401 });
  }
  if (!env.BISECT_WEB_CONTAINER) {
    return Response.json({ error: "BISECT_WEB_CONTAINER is not configured" }, { status: 503 });
  }
  const webContainer = env.BISECT_WEB_CONTAINER.getByName(WEB_PRIMARY_SLOT);
  const headers = new Headers(req.headers);
  const internalSecret = env.BISECT_INTERNAL_DISPATCH_SECRET?.trim();
  if (internalSecret) {
    headers.set("X-Bisect-Internal-Secret", internalSecret);
  } else {
    headers.delete("X-Bisect-Internal-Secret");
  }
  const init: RequestInit & { duplex?: "half" } = {
    method: "POST",
    headers,
    redirect: "manual",
  };
  if (req.body !== null) {
    init.body = req.body;
    init.duplex = "half";
  }
  return webContainer.fetch(new Request(`http://bisect-web${url.pathname}${url.search}`, init));
}

/**
 * Cloudflare Container Durable Object hosting the unmodified Python `bisect-api` image
 * on `standard-2` (1 vCPU / 6 GiB RAM) multiplexing 10-25 concurrent asyncio PR reviews
 * per container and scaling to zero after 2 minutes idle.
 */
export class BisectApiContainer extends Container<BisectCloudEnv> {
  // Register via the inherited static setter (NOT a class field) so `@cloudflare/containers`'s
  // internal `outboundByHostRegistry` receives the handlers and `ContainerProxy` dispatches them.
  static {
    const handlers: Record<string, OutboundHandler<BisectCloudEnv>> = {
      "d1.bisect.internal": (req, env) => handleD1Outbound(req, env),
      "coordinator.bisect.internal": (req, env) => handleCoordinatorOutbound(req, env),
      "sandbox.bisect.internal": (req, env) => handleSandboxOutbound(req, env),
      "web.bisect.internal": (req, env) => handleWebOutbound(req, env),
    };
    BisectApiContainer.outboundByHost = handlers as unknown as Record<string, OutboundHandler>;
  }

  override defaultPort = 8000;
  override sleepAfter = "30m";
  override enableInternet = true;
  override pingEndpoint = "localhost/healthz";
  // Run pure FastAPI uvicorn regardless of whether the image was built from `oss` (serve-all)
  // or `prod` targets, so Cloudflare Queues & DO Alarms own scheduling with 0 idle DB QPS.
  override entrypoint = [
    "uvicorn",
    "roe_bisect.server.app:app",
    "--host",
    "0.0.0.0",
    "--port",
    "8000",
    "--no-proxy-headers",
  ];

  private envSynced = false;
  private envSyncPromise: Promise<void> | null = null;

  constructor(
    ctx: ConstructorParameters<typeof Container<BisectCloudEnv>>[0],
    env: BisectCloudEnv,
  ) {
    super(ctx, env);
    this.envVars = buildApiContainerEnvVars(env);
  }

  private async ensureEnvVarsSynced(): Promise<void> {
    if (this.envSynced) return;
    if (!this.envSyncPromise) {
      this.envSyncPromise = (async () => {
        if (this.envSynced) return;
        await syncContainerEnvVars({
          storage: this.ctx.storage,
          isRunning: () => Boolean(this.ctx.container?.running),
          destroy: () => this.destroy(),
          envVars: this.envVars ?? {},
          containerName: "bisect_api_container",
        });
        this.envSynced = true;
      })().finally(() => {
        this.envSyncPromise = null;
      });
    }
    await this.envSyncPromise;
  }

  override async fetch(request: Request): Promise<Response> {
    await this.ensureEnvVarsSynced();
    return await super.fetch(request);
  }

  override onStart(): void {
    console.log(
      JSON.stringify({
        message: "bisect_api_container_started",
        port: this.defaultPort,
        sleepAfter: this.sleepAfter,
      }),
    );
  }

  override onStop(params: StopParams): void {
    console.log(
      JSON.stringify({
        message: "bisect_api_container_stopped",
        exitCode: params.exitCode,
        reason: params.reason,
      }),
    );
  }

  override onError(error: unknown): void {
    console.error(
      JSON.stringify({
        message: "bisect_api_container_error",
        error: error instanceof Error ? error.message : String(error),
      }),
    );
  }
}


/**
 * Cloudflare Container Durable Object hosting the standalone Next.js `web` dashboard
 * (`../web/Dockerfile`) on `basic` (1/4 vCPU / 1 GiB RAM) with zero outbound internet
 * access, scaling to zero after 5 minutes idle.
 */
export class BisectWebContainer extends Container<BisectCloudEnv> {
  override defaultPort = 3000;
  override sleepAfter = "30m";
  override enableInternet = false;
  override pingEndpoint = "localhost/login";

  private envSynced = false;
  private envSyncPromise: Promise<void> | null = null;

  constructor(
    ctx: ConstructorParameters<typeof Container<BisectCloudEnv>>[0],
    env: BisectCloudEnv,
  ) {
    super(ctx, env);
    this.envVars = buildWebContainerEnvVars(env);
  }

  private async ensureEnvVarsSynced(): Promise<void> {
    if (this.envSynced) return;
    if (!this.envSyncPromise) {
      this.envSyncPromise = (async () => {
        if (this.envSynced) return;
        await syncContainerEnvVars({
          storage: this.ctx.storage,
          isRunning: () => Boolean(this.ctx.container?.running),
          destroy: () => this.destroy(),
          envVars: this.envVars ?? {},
          containerName: "bisect_web_container",
        });
        this.envSynced = true;
      })().finally(() => {
        this.envSyncPromise = null;
      });
    }
    await this.envSyncPromise;
  }

  override async fetch(request: Request): Promise<Response> {
    await this.ensureEnvVarsSynced();
    return await super.fetch(request);
  }

  override onStart(): void {
    console.log(
      JSON.stringify({
        message: "bisect_web_container_started",
        port: this.defaultPort,
        sleepAfter: this.sleepAfter,
      }),
    );
  }

  override onStop(params: StopParams): void {
    console.log(
      JSON.stringify({
        message: "bisect_web_container_stopped",
        exitCode: params.exitCode,
        reason: params.reason,
      }),
    );
  }

  override onError(error: unknown): void {
    console.error(
      JSON.stringify({
        message: "bisect_web_container_error",
        error: error instanceof Error ? error.message : String(error),
      }),
    );
  }
}
