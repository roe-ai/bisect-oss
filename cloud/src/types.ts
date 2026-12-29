import type { Sandbox } from "./sandbox-runner";
import type { BisectApiContainer, BisectWebContainer } from "./container";
import type { OrgCoordinator } from "./org-coordinator";

export type ScheduledMaintenanceKind =
  | "kb_refresh"
  | "security_audit"
  | "test_audit"
  | "reconcile";

export type BisectJobType = "review" | "kb_refresh" | "audit" | "autofix";

export interface GitHubWebhookQueueMessage {
  type: "github_webhook";
  event: string;
  deliveryId: string | null;
  signature: string | null;
  rawBody?: string;
  rawBodyR2Key?: string;
  contentType: string;
  receivedAt: string;
}

export interface RunJobQueueMessage {
  type: "run_job";
  jobType: BisectJobType;
  jobId: number;
  orgId?: number | null;
  enqueuedAt: string;
}

export interface ScheduledMaintenanceQueueMessage {
  type: "scheduled_maintenance";
  orgId: number;
  kind: ScheduledMaintenanceKind;
  scheduledFor: string;
}

export type BisectQueueMessage =
  | GitHubWebhookQueueMessage
  | RunJobQueueMessage
  | ScheduledMaintenanceQueueMessage;

export interface OrgEventPayload {
  orgId: number;
  eventType: string;
  payload: Record<string, unknown>;
  timestamp: string;
}

export interface QuotaCheckRequest {
  limit: number;
  increment?: number;
  nowMs?: number;
}

export interface QuotaCheckResponse {
  allowed: boolean;
  used: number;
  limit: number;
  day_utc: string;
  resets_at: string;
}

export interface ConcurrencyAcquireRequest {
  jobId: string;
  maxConcurrent: number;
  staleTtlMs?: number;
  nowMs?: number;
}

export interface ConcurrencyAcquireResponse {
  acquired: boolean;
  active: number;
  limit: number;
  jobId: string;
}

export interface ConcurrencyReleaseRequest {
  jobId: string;
}

export interface ScheduleConfigRequest {
  orgId: number;
  enabled: boolean;
  intervalMinutes?: number;
  kinds?: ScheduledMaintenanceKind[];
}

export interface ScheduleConfigResponse {
  orgId: number;
  enabled: boolean;
  intervalMinutes: number;
  kinds: ScheduledMaintenanceKind[];
  nextAlarmAt: string | null;
}

export interface SandboxVerifyRequest {
  jobId: string | number;
  cloneUrl?: string;
  cloneToken?: string;
  r2MirrorKey?: string;
  baseRef?: string;
  patchDiff?: string;
  commands: string[];
  timeoutSeconds?: number;
  workDir?: string;
  subdir?: string;
}

export interface SandboxVerifyResult {
  ok: boolean;
  exitCode: number;
  stdout: string;
  stderr: string;
  durationMs: number;
  commandsRun: number;
  error?: string;
}

export interface AuthMeOrgSummary {
  id: number;
  github_login: string;
  role?: string;
}

export interface AuthMeResponse {
  auth_required?: boolean;
  authenticated?: boolean;
  active_org?: AuthMeOrgSummary | null;
  orgs?: AuthMeOrgSummary[];
}

/**
 * Runtime Worker environment bindings, vars, and secrets.
 * Bindings match `wrangler.jsonc`; secret strings are populated at deploy time
 * via `wrangler secret put <NAME>` and are intentionally optional at the type level
 * so handlers fail closed when an expected secret is absent.
 */
export interface BisectCloudEnv {
  // Durable Objects & Containers
  ORG_COORDINATOR: DurableObjectNamespace<OrgCoordinator>;
  BISECT_API_CONTAINER: DurableObjectNamespace<BisectApiContainer>;
  BISECT_WEB_CONTAINER?: DurableObjectNamespace<BisectWebContainer>;
  SANDBOX: DurableObjectNamespace<Sandbox>;

  // Database, Queues & Storage
  DB?: D1Database;
  JOB_QUEUE: Queue<BisectQueueMessage>;
  MIRROR_R2?: R2Bucket;
  HYPERDRIVE?: Hyperdrive;
  CF_VERSION_METADATA?: { id: string; tag?: string; timestamp?: string };

  // Non-secret vars (`wrangler.jsonc` -> `vars`)
  WEB_ORIGIN?: string;
  BISECT_DEPLOYMENT_MODE: string;
  BISECT_BILLING_ENABLED?: string;
  BISECT_SAAS_FREE_DAILY_PR_LIMIT?: string;
  SAAS_DAILY_PRS_PER_SEAT: string;
  SAAS_MAX_CONCURRENT_JOBS_PER_ORG: string;
  CONTAINER_POOL_SIZE: string;
  BISECT_CLOUDFLARE_COORDINATOR_URL?: string;
  BISECT_SANDBOX_RUNNER_URL?: string;
  BISECT_MERMAID_VALIDATOR_URL?: string;
  BISECT_PUBLIC_URL?: string;
  BISECT_DOMAIN?: string;
  BISECT_CF_SAAS_ZONE_ID?: string;
  BISECT_CF_SAAS_FALLBACK_ORIGIN?: string;
  CORS_ORIGINS?: string;
  BISECT_BACKEND?: string;
  BISECT_AUTH_SCOPE?: string;
  BISECT_SPECIALIST_GRACE_SECONDS?: string;
  BISECT_WORKER_MAX_RUNTIME_MINUTES?: string;
  BISECT_REVIEW_MODEL?: string;
  BISECT_FAST_MODEL?: string;
  BISECT_JUDGE_MODEL?: string;
  BISECT_ADMIN_TEAMS?: string;
  BISECT_ALLOWED_TRIGGERS?: string;
  BISECT_EXCLUDED_AUTHORS?: string;
  BISECT_BOT_HANDLE?: string;
  BISECT_DEFAULT_THINKING_LEVEL?: string;
  BISECT_ENABLE_SEMGREP?: string;
  BISECT_ENABLE_SPECIALIST_PASS?: string;
  BISECT_SAAS_DISABLE_LOCAL_AUTOFIX_SHELL?: string;
  BISECT_DAILY_BUDGET_USD?: string;
  BISECT_MONTHLY_BUDGET_USD?: string;
  BISECT_MAX_COST_USD_PER_RUN?: string;
  GITHUB_ORG?: string;
  GITHUB_APP_INSTALLATION_ID?: string;

  // Secrets (`wrangler secret put`)
  BISECT_INTERNAL_DISPATCH_SECRET?: string;
  BISECT_SETUP_TOKEN?: string;
  GITHUB_WEBHOOK_SECRET?: string;
  BISECT_STRIPE_SECRET_KEY?: string;
  BISECT_STRIPE_WEBHOOK_SECRET?: string;
  BISECT_STRIPE_TEAM_PRICE_ID?: string;
  BISECT_CF_SAAS_API_TOKEN?: string;
  DATABASE_URL?: string;
  BISECT_ENCRYPTION_KEYS?: string;
  BISECT_SESSION_SECRET?: string;
  GITHUB_APP_ID?: string;
  GITHUB_APP_SLUG?: string;
  GITHUB_APP_PRIVATE_KEY_PEM?: string;
  GITHUB_OAUTH_CLIENT_ID?: string;
  GITHUB_OAUTH_CLIENT_SECRET?: string;
  GITHUB_TOKEN?: string;
  GEMINI_API_KEY?: string;
  ANTHROPIC_API_KEY?: string;
  OPENAI_API_KEY?: string;
  BISECT_SLACK_WEBHOOK_URL?: string;
  BISECT_ONCALL_SLACK_WEBHOOK_URL?: string;
  BISECT_SLACK_ORG_ID?: string;
  BISECT_TRUSTED_PROXY_CIDRS?: string;
  BISECT_TRUSTED_PROXY_HOPS?: string;
  BISECT_R2_ENDPOINT_URL?: string;
  BISECT_R2_BUCKET?: string;
  BISECT_R2_ACCESS_KEY_ID?: string;
  BISECT_R2_SECRET_ACCESS_KEY?: string;
}

export function parsePositiveInt(raw: string | undefined, fallback: number): number {
  if (!raw) return fallback;
  const parsed = Number.parseInt(raw.trim(), 10);
  return Number.isFinite(parsed) && parsed > 0 ? parsed : fallback;
}
