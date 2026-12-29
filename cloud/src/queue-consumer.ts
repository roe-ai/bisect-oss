import {
  WEB_PRIMARY_SLOT,
  selectWorkerSlot,
} from "./container";
import {
  parsePositiveInt,
  type BisectCloudEnv,
  type BisectJobType,
  type BisectQueueMessage,
  type GitHubWebhookQueueMessage,
  type RunJobQueueMessage,
  type ScheduledMaintenanceKind,
  type ScheduledMaintenanceQueueMessage,
} from "./types";

const API_ROUTER_SLOT = "api-router";
const MAX_BACKOFF_SECONDS = 120;
export const MAX_QUEUE_BATCH_SIZE = 100;
const SAFE_WEBHOOK_R2_KEY_RE = /^webhooks\/[A-Za-z0-9._-]{1,160}$/;

/**
 * Validates that an R2 webhook payload key is strictly scoped under `webhooks/`
 * with no path traversal segments.
 */
export function isSafeWebhookR2Key(key: string): boolean {
  return (
    key.startsWith("webhooks/") &&
    !key.includes("..") &&
    !key.includes("\\") &&
    SAFE_WEBHOOK_R2_KEY_RE.test(key)
  );
}

/**
 * Sends Cloudflare Queue messages in chunks of at most `chunkSize` (hard cap 100/batch)
 * so large scheduled or webhook fan-outs never fail the 100-message per-batch limit.
 */
export async function sendQueueBatches<T>(
  queue: Pick<Queue<T>, "sendBatch">,
  messages: ReadonlyArray<MessageSendRequest<T>>,
  chunkSize: number = MAX_QUEUE_BATCH_SIZE,
): Promise<void> {
  if (messages.length === 0) return;
  const safeChunkSize = Math.max(1, Math.min(MAX_QUEUE_BATCH_SIZE, Math.trunc(chunkSize)));
  for (let i = 0; i < messages.length; i += safeChunkSize) {
    await queue.sendBatch(messages.slice(i, i + safeChunkSize));
  }
}

export interface DispatchTargetJob {
  jobType: BisectJobType;
  jobId: number;
}

/**
 * Exponential retry backoff in seconds for transient container / upstream failures.
 */
export function computeBackoffSeconds(attempts: number): number {
  const safeAttempt = Math.max(1, Math.trunc(attempts));
  return Math.min(MAX_BACKOFF_SECONDS, 5 * 2 ** (safeAttempt - 1));
}

function maintenanceKindToJobType(kind: ScheduledMaintenanceKind): BisectJobType {
  if (kind === "kb_refresh") return "kb_refresh";
  if (kind === "security_audit" || kind === "test_audit") return "audit";
  return "review";
}

function isValidJobType(raw: unknown): raw is BisectJobType {
  return raw === "review" || raw === "kb_refresh" || raw === "audit" || raw === "autofix";
}

export interface ParsedJobRunOutcome {
  ok: boolean;
  status?: string;
  error?: string;
  recycleContainer?: boolean;
  recycleReason?: string;
}

/**
 * Parses either a plain JSON response or an `application/x-ndjson` heartbeat stream from
 * `POST /internal/jobs/run`. Heartbeat frames keep Cloudflare `container.fetch()` alive past
 * 100s during long-running PR reviews, KB refreshes, security audits, and autofix jobs.
 */
export async function parseJobRunResponse(res: Response): Promise<ParsedJobRunOutcome> {
  const contentType = (res.headers.get("Content-Type") ?? "").toLowerCase();
  if (!contentType.includes("application/x-ndjson")) {
    const data = (await res.json().catch(() => null)) as {
      status?: unknown;
      recycle_container?: unknown;
      recycle_reason?: unknown;
    } | null;
    const outcome: ParsedJobRunOutcome = {
      ok: true,
      status: typeof data?.status === "string" ? data.status : undefined,
    };
    if (data?.recycle_container === true) {
      outcome.recycleContainer = true;
      if (typeof data.recycle_reason === "string" && data.recycle_reason) {
        outcome.recycleReason = data.recycle_reason;
      }
    }
    return outcome;
  }

  const text = await res.text();
  let lastResult: Record<string, unknown> | null = null;
  let lastError: string | null = null;
  let recycleContainer = false;
  let recycleReason: string | undefined;
  for (const rawLine of text.split("\n")) {
    const line = rawLine.trim();
    if (!line) continue;
    try {
      const frame = JSON.parse(line) as Record<string, unknown>;
      if (frame.recycle_container === true) {
        recycleContainer = true;
        if (typeof frame.recycle_reason === "string" && frame.recycle_reason) {
          recycleReason = frame.recycle_reason;
        }
      }
      if (frame.type === "result") {
        lastResult = frame;
      } else if (frame.type === "error") {
        lastError =
          typeof frame.detail === "string" && frame.detail
            ? frame.detail
            : "Streaming job execution failed";
      }
    } catch {
      // Ignore partial/non-JSON heartbeat fragments.
    }
  }

  const recycleFields = recycleContainer
    ? { recycleContainer: true, ...(recycleReason ? { recycleReason } : {}) }
    : {};
  if (lastError) {
    return { ok: false, error: lastError, ...recycleFields };
  }
  if (!lastResult) {
    return {
      ok: false,
      error: "NDJSON job stream closed before emitting final result",
      ...recycleFields,
    };
  }
  return {
    ok: true,
    status: typeof lastResult.status === "string" ? lastResult.status : undefined,
    ...recycleFields,
  };
}

async function recycleContainerBestEffort(
  container: { destroy?: () => Promise<void> },
  meta: { slot: string; jobType: BisectJobType; jobId: number; reason?: string },
): Promise<boolean> {
  if (typeof container.destroy !== "function") {
    return false;
  }
  try {
    await container.destroy();
    console.warn(
      JSON.stringify({
        message: "run_job_container_recycled",
        slot: meta.slot,
        jobType: meta.jobType,
        jobId: meta.jobId,
        reason: meta.reason ?? "location_unsupported",
      }),
    );
    return true;
  } catch (err) {
    console.error(
      JSON.stringify({
        message: "run_job_container_recycle_failed",
        slot: meta.slot,
        jobType: meta.jobType,
        jobId: meta.jobId,
        reason: meta.reason ?? "location_unsupported",
        error: err instanceof Error ? err.message : String(err),
      }),
    );
    return false;
  }
}

/**
 * Extracts newly queued job IDs and org_id from `POST /webhooks/github` JSON responses.
 * Supports both Phase 3A's `enqueued_job_ids` array and legacy single `job_id` responses.
 */
export function extractWebhookDispatchPlan(body: unknown): {
  orgId: number | null;
  jobs: DispatchTargetJob[];
} {
  if (!body || typeof body !== "object" || Array.isArray(body)) {
    return { orgId: null, jobs: [] };
  }
  const obj = body as Record<string, unknown>;
  const rawOrgId = obj.org_id;
  const orgId =
    typeof rawOrgId === "number" && Number.isInteger(rawOrgId) && rawOrgId > 0
      ? rawOrgId
      : null;

  const jobs: DispatchTargetJob[] = [];
  const seen = new Set<string>();
  const addJob = (jobType: BisectJobType, jobId: number) => {
    const key = `${jobType}:${jobId}`;
    if (!seen.has(key)) {
      seen.add(key);
      jobs.push({ jobType, jobId });
    }
  };

  if (Array.isArray(obj.enqueued_job_ids)) {
    for (const item of obj.enqueued_job_ids) {
      if (typeof item === "number" && Number.isInteger(item) && item > 0) {
        addJob("review", item);
      } else if (item && typeof item === "object") {
        const rec = item as Record<string, unknown>;
        const id = Number(rec.job_id ?? rec.jobId);
        const rawType = rec.job_type ?? rec.jobType ?? "review";
        if (Number.isInteger(id) && id > 0 && isValidJobType(rawType)) {
          addJob(rawType, id);
        }
      }
    }
  } else if (
    obj.status === "queued" &&
    typeof obj.job_id === "number" &&
    Number.isInteger(obj.job_id) &&
    obj.job_id > 0
  ) {
    addJob("review", obj.job_id);
  }

  return { orgId, jobs };
}

/**
 * Extracts enqueued job targets from `POST /internal/jobs/enqueue-scheduled` responses.
 * Prefers typed `enqueued_jobs` when present (falling back to `enqueued_job_ids` mapped via `kind`),
 * and always includes `reclaimed_review_job_ids` as `jobType: "review"`, deduplicating by `(jobType, jobId)`.
 */
export function extractScheduledDispatchJobs(
  body: unknown,
  kind: ScheduledMaintenanceKind,
): DispatchTargetJob[] {
  if (!body || typeof body !== "object" || Array.isArray(body)) {
    return [];
  }
  const obj = body as Record<string, unknown>;
  const defaultType = maintenanceKindToJobType(kind);
  const out: DispatchTargetJob[] = [];
  const seen = new Set<string>();

  const addJob = (jobType: BisectJobType, jobId: number) => {
    if (!Number.isInteger(jobId) || jobId <= 0) return;
    const key = `${jobType}:${jobId}`;
    if (!seen.has(key)) {
      seen.add(key);
      out.push({ jobType, jobId });
    }
  };

  const addList = (rawList: unknown, fallbackType: BisectJobType) => {
    if (!Array.isArray(rawList)) return;
    for (const item of rawList) {
      if (typeof item === "number") {
        addJob(fallbackType, item);
      } else if (item && typeof item === "object") {
        const rec = item as Record<string, unknown>;
        const rawId = rec.job_id ?? rec.jobId;
        const id =
          typeof rawId === "number"
            ? rawId
            : typeof rawId === "string" && /^\d+$/.test(rawId.trim())
              ? Number(rawId.trim())
              : Number.NaN;
        const rawType = rec.job_type ?? rec.jobType ?? fallbackType;
        if (isValidJobType(rawType)) {
          addJob(rawType, id);
        }
      }
    }
  };

  if (Array.isArray(obj.enqueued_jobs)) {
    addList(obj.enqueued_jobs, defaultType);
  } else {
    addList(obj.enqueued_job_ids, defaultType);
  }
  addList(obj.reclaimed_review_job_ids, "review");

  return out;
}

async function handleGitHubWebhookMessage(
  message: Message<GitHubWebhookQueueMessage>,
  env: BisectCloudEnv,
): Promise<void> {
  const payload = message.body;

  let rawBody: string;
  let r2KeyToCleanup: string | null = null;
  if (typeof payload.rawBodyR2Key === "string" && payload.rawBodyR2Key.length > 0) {
    if (!isSafeWebhookR2Key(payload.rawBodyR2Key)) {
      console.warn(
        JSON.stringify({
          message: "webhook_invalid_r2_key_acked",
          key: payload.rawBodyR2Key,
          event: payload.event,
          deliveryId: payload.deliveryId,
        }),
      );
      message.ack();
      return;
    }
    if (!env.MIRROR_R2 || typeof env.MIRROR_R2.get !== "function") {
      console.error(
        JSON.stringify({
          message: "webhook_r2_binding_unavailable",
          key: payload.rawBodyR2Key,
          event: payload.event,
          deliveryId: payload.deliveryId,
        }),
      );
      message.retry({ delaySeconds: computeBackoffSeconds(message.attempts) });
      return;
    }
    const r2Obj = await env.MIRROR_R2.get(payload.rawBodyR2Key);
    if (!r2Obj) {
      console.warn(
        JSON.stringify({
          message: "webhook_r2_payload_missing_acked",
          key: payload.rawBodyR2Key,
          event: payload.event,
          deliveryId: payload.deliveryId,
        }),
      );
      message.ack();
      return;
    }
    rawBody = await r2Obj.text();
    r2KeyToCleanup = payload.rawBodyR2Key;
  } else if (typeof payload.rawBody === "string") {
    rawBody = payload.rawBody;
  } else {
    console.warn(
      JSON.stringify({
        message: "webhook_missing_payload_acked",
        event: payload.event,
        deliveryId: payload.deliveryId,
      }),
    );
    message.ack();
    return;
  }

  const container = env.BISECT_API_CONTAINER.getByName(API_ROUTER_SLOT);

  const headers = new Headers({
    "Content-Type": payload.contentType || "application/json",
    "X-GitHub-Event": payload.event,
  });
  if (payload.deliveryId) {
    headers.set("X-GitHub-Delivery", payload.deliveryId);
  }
  if (payload.signature) {
    headers.set("X-Hub-Signature-256", payload.signature);
  }

  const response = await container.fetch(
    new Request("http://bisect-api/webhooks/github", {
      method: "POST",
      headers,
      body: rawBody,
    }),
  );

  if (response.status >= 500 || response.status === 429) {
    console.error(
      JSON.stringify({
        message: "webhook_container_transient_error",
        status: response.status,
        event: payload.event,
        deliveryId: payload.deliveryId,
        attempts: message.attempts,
      }),
    );
    message.retry({ delaySeconds: computeBackoffSeconds(message.attempts) });
    return;
  }

  if (response.status >= 400) {
    console.warn(
      JSON.stringify({
        message: "webhook_container_terminal_4xx",
        status: response.status,
        event: payload.event,
        deliveryId: payload.deliveryId,
      }),
    );
    message.ack();
    return;
  }

  let parsed: unknown = null;
  try {
    parsed = await response.json();
  } catch {
    parsed = null;
  }

  const { orgId, jobs } = extractWebhookDispatchPlan(parsed);
  if (jobs.length > 0) {
    const enqueuedAt = new Date().toISOString();
    await sendQueueBatches(
      env.JOB_QUEUE,
      jobs.map((job) => ({
        body: {
          type: "run_job" as const,
          jobType: job.jobType,
          jobId: job.jobId,
          orgId,
          enqueuedAt,
        },
      })),
    );
  }

  if (orgId !== null && jobs.length > 0) {
    // Best-effort UI notification; never fail webhook ack if coordinator fan-out throws.
    try {
      const coordinator = env.ORG_COORDINATOR.getByName(`org:${orgId}`);
      await coordinator.fetch(
        new Request("http://org-coordinator/internal/events/publish", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            orgId,
            eventType: "job.queued",
            payload: {
              event: payload.event,
              delivery_id: payload.deliveryId,
              job_ids: jobs.map((j) => j.jobId),
            },
            timestamp: new Date().toISOString(),
          }),
        }),
      );
    } catch {
      // Non-fatal.
    }
  }

  // Only remove offloaded R2 payload after processing & downstream job enqueue succeeded,
  // so transient container/queue retries can still read the payload.
  if (r2KeyToCleanup && env.MIRROR_R2 && typeof env.MIRROR_R2.delete === "function") {
    try {
      await env.MIRROR_R2.delete(r2KeyToCleanup);
    } catch (deleteErr) {
      console.warn(
        JSON.stringify({
          message: "webhook_r2_cleanup_failed",
          key: r2KeyToCleanup,
          error: deleteErr instanceof Error ? deleteErr.message : String(deleteErr),
        }),
      );
    }
  }

  message.ack();
}

async function handleRunJobMessage(
  message: Message<RunJobQueueMessage>,
  env: BisectCloudEnv,
): Promise<void> {
  const payload = message.body;
  const internalSecret = env.BISECT_INTERNAL_DISPATCH_SECRET?.trim() ?? "";
  if (!internalSecret) {
    console.error(
      JSON.stringify({
        message: "missing_internal_dispatch_secret",
        jobType: payload.jobType,
        jobId: payload.jobId,
      }),
    );
    message.retry({ delaySeconds: 30 });
    return;
  }

  const poolSize = parsePositiveInt(env.CONTAINER_POOL_SIZE, 4);
  const maxConcurrent = parsePositiveInt(env.SAAS_MAX_CONCURRENT_JOBS_PER_ORG, 8);
  const jobKey = `${payload.jobType}:${payload.jobId}`;
  const hasOrg =
    typeof payload.orgId === "number" && Number.isInteger(payload.orgId) && payload.orgId > 0;
  const coordinator = hasOrg
    ? env.ORG_COORDINATOR.getByName(`org:${payload.orgId}`)
    : null;

  let slotAcquired = false;
  if (coordinator) {
    const acquireRes = await coordinator.fetch(
      new Request("http://org-coordinator/internal/concurrency/acquire", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          jobId: jobKey,
          maxConcurrent,
        }),
      }),
    );
    if (acquireRes.status === 429) {
      console.log(
        JSON.stringify({
          message: "org_concurrency_limit_reached",
          orgId: payload.orgId,
          jobKey,
          maxConcurrent,
        }),
      );
      message.retry({ delaySeconds: Math.min(60, 10 * Math.max(1, message.attempts)) });
      return;
    }
    if (!acquireRes.ok) {
      message.retry({ delaySeconds: computeBackoffSeconds(message.attempts) });
      return;
    }
    slotAcquired = true;
  }

  try {
    const slotPrefix = "";
    const attemptOffset = Math.max(0, message.attempts - 1);
    const candidateSlots = [
      `${slotPrefix}${selectWorkerSlot(payload.jobId, poolSize, attemptOffset)}`,
      // Spillover slot if the first container is saturated (429/503).
      poolSize > 1
        ? `${slotPrefix}${selectWorkerSlot(payload.jobId, poolSize, attemptOffset + 1)}`
        : `${slotPrefix}worker-burst-${Math.abs(payload.jobId) % 2}`,
    ];
    const targetNamespace = env.BISECT_API_CONTAINER;

    let lastStatus = 503;
    for (let i = 0; i < candidateSlots.length; i++) {
      const slot = candidateSlots[i]!;
      const container = targetNamespace.getByName(slot);
      const res = await container.fetch(
        new Request("http://bisect-api/internal/jobs/run", {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            Accept: "application/x-ndjson, application/json",
            "X-Bisect-Internal-Secret": internalSecret,
          },
          body: JSON.stringify({
            job_type: payload.jobType,
            job_id: payload.jobId,
          }),
        }),
      );

      lastStatus = res.status;

      if (res.ok) {
        const outcome = await parseJobRunResponse(res);
        if (outcome.recycleContainer) {
          await recycleContainerBestEffort(container, {
            slot,
            jobType: payload.jobType,
            jobId: payload.jobId,
            reason: outcome.recycleReason,
          });
          if (outcome.status === "requeued" && i === 0 && candidateSlots.length > 1) {
            console.warn(
              JSON.stringify({
                message: "run_job_geo_block_spillover",
                fromSlot: slot,
                toSlot: candidateSlots[1],
                jobType: payload.jobType,
                jobId: payload.jobId,
                reason: outcome.recycleReason ?? "location_unsupported",
              }),
            );
            continue;
          }
          if (!outcome.ok || outcome.status === "requeued") {
            message.retry({ delaySeconds: 2 });
            return;
          }
          message.ack();
          return;
        }
        if (!outcome.ok) {
          console.error(
            JSON.stringify({
              message: "run_job_stream_error",
              jobType: payload.jobType,
              jobId: payload.jobId,
              slot,
              error: outcome.error,
              attempts: message.attempts,
            }),
          );
          message.retry({ delaySeconds: computeBackoffSeconds(message.attempts) });
          return;
        }
        if (outcome.status === "requeued") {
          console.warn(
            JSON.stringify({
              message: "run_job_requeued_for_retry",
              jobType: payload.jobType,
              jobId: payload.jobId,
              slot,
              attempts: message.attempts,
            }),
          );
          message.retry({ delaySeconds: computeBackoffSeconds(message.attempts) });
          return;
        }
        message.ack();
        return;
      }

      // Terminal states: job deleted (404), conflict/superseded (409), invalid payload (400/422).
      if (res.status === 400 || res.status === 404 || res.status === 409 || res.status === 422) {
        console.warn(
          JSON.stringify({
            message: "run_job_terminal_status",
            status: res.status,
            jobType: payload.jobType,
            jobId: payload.jobId,
            slot,
          }),
        );
        message.ack();
        return;
      }

      // Saturation on first slot: spill over to second container slot immediately.
      if ((res.status === 429 || res.status === 503) && i === 0) {
        console.warn(
          JSON.stringify({
            message: "run_job_container_spillover",
            status: res.status,
            fromSlot: slot,
            toSlot: candidateSlots[1],
            jobId: payload.jobId,
          }),
        );
        continue;
      }

      break;
    }

    console.error(
      JSON.stringify({
        message: "run_job_retrying",
        status: lastStatus,
        jobType: payload.jobType,
        jobId: payload.jobId,
        attempts: message.attempts,
      }),
    );
    message.retry({ delaySeconds: computeBackoffSeconds(message.attempts) });
  } finally {
    if (slotAcquired && coordinator) {
      try {
        await coordinator.fetch(
          new Request("http://org-coordinator/internal/concurrency/release", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ jobId: jobKey }),
          }),
        );
      } catch (releaseErr) {
        console.error(
          JSON.stringify({
            message: "org_concurrency_release_failed",
            orgId: payload.orgId,
            jobKey,
            error: releaseErr instanceof Error ? releaseErr.message : String(releaseErr),
          }),
        );
      }
    }
  }
}

async function handleScheduledMaintenanceMessage(
  message: Message<ScheduledMaintenanceQueueMessage>,
  env: BisectCloudEnv,
): Promise<void> {
  const payload = message.body;
  const internalSecret = env.BISECT_INTERNAL_DISPATCH_SECRET?.trim() ?? "";
  if (!internalSecret) {
    message.retry({ delaySeconds: 30 });
    return;
  }

  const container = env.BISECT_API_CONTAINER.getByName(API_ROUTER_SLOT);
  const res = await container.fetch(
    new Request("http://bisect-api/internal/jobs/enqueue-scheduled", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-Bisect-Internal-Secret": internalSecret,
      },
      body: JSON.stringify({
        org_id: payload.orgId,
        kind: payload.kind,
      }),
    }),
  );

  if (res.status >= 500 || res.status === 429) {
    message.retry({ delaySeconds: computeBackoffSeconds(message.attempts) });
    return;
  }

  if (res.status >= 400) {
    console.warn(
      JSON.stringify({
        message: "scheduled_maintenance_terminal_4xx",
        status: res.status,
        orgId: payload.orgId,
        kind: payload.kind,
      }),
    );
    message.ack();
    return;
  }

  let body: unknown = null;
  try {
    body = await res.json();
  } catch {
    body = null;
  }

  const jobs = extractScheduledDispatchJobs(body, payload.kind);
  if (jobs.length > 0) {
    const enqueuedAt = new Date().toISOString();
    await sendQueueBatches(
      env.JOB_QUEUE,
      jobs.map((job) => ({
        body: {
          type: "run_job" as const,
          jobType: job.jobType,
          jobId: job.jobId,
          orgId: payload.orgId,
          enqueuedAt,
        },
      })),
    );
  }

  message.ack();
}

async function processQueueMessage(
  message: Message<BisectQueueMessage>,
  env: BisectCloudEnv,
): Promise<void> {
  try {
    const body = message.body;
    if (!body || typeof body !== "object" || !("type" in body)) {
      console.warn(JSON.stringify({ message: "unknown_queue_message_acked" }));
      message.ack();
      return;
    }

    switch (body.type) {
      case "github_webhook":
        await handleGitHubWebhookMessage(
          message as Message<GitHubWebhookQueueMessage>,
          env,
        );
        return;
      case "run_job":
        await handleRunJobMessage(message as Message<RunJobQueueMessage>, env);
        return;
      case "scheduled_maintenance":
        await handleScheduledMaintenanceMessage(
          message as Message<ScheduledMaintenanceQueueMessage>,
          env,
        );
        return;
      default:
        console.warn(
          JSON.stringify({
            message: "unsupported_queue_message_type",
            type: String((body as { type?: unknown }).type),
          }),
        );
        message.ack();
    }
  } catch (error) {
    console.error(
      JSON.stringify({
        message: "queue_message_exception",
        attempts: message.attempts,
        error: error instanceof Error ? error.message : String(error),
      }),
    );
    message.retry({ delaySeconds: computeBackoffSeconds(message.attempts) });
  }
}

/**
 * Cloudflare Queues batch consumer for `bisect-jobs`.
 * Uses explicit per-message `ack()` / `retry()` outcomes so one transient failure
 * never replays already-completed messages in the same batch.
 */
export async function handleQueueBatch(
  batch: MessageBatch<BisectQueueMessage>,
  env: BisectCloudEnv,
): Promise<void> {
  await Promise.all(batch.messages.map((msg) => processQueueMessage(msg, env)));
}

/**
 * Cloudflare Cron Trigger handler (`scheduled`) for periodic maintenance:
 * invokes `POST /internal/jobs/cron-tick` on `BisectApiContainer` and fans out
 * any returned queued jobs (`review`, `kb_refresh`, `audit`, `autofix`) onto `JOB_QUEUE`.
 */
export async function handleScheduledCronTick(env: BisectCloudEnv): Promise<{
  ok: boolean;
  dispatched: number;
  status?: number;
}> {
  const internalSecret = env.BISECT_INTERNAL_DISPATCH_SECRET?.trim() ?? "";
  if (!internalSecret) {
    console.error(JSON.stringify({ message: "cron_tick_missing_internal_secret" }));
    return { ok: false, dispatched: 0 };
  }

  const container = env.BISECT_API_CONTAINER.getByName(API_ROUTER_SLOT);

  // Best-effort keep-warm pings for primary interactive containers so the 15-minute cron
  // keeps `web-primary` and `agy-router` warm alongside `api-router` (sleepAfter = 30m).
  const keepWarmTasks: Promise<unknown>[] = [];
  if (env.BISECT_WEB_CONTAINER) {
    keepWarmTasks.push(
      env.BISECT_WEB_CONTAINER.getByName(WEB_PRIMARY_SLOT)
        .fetch(new Request("http://bisect-web/login", { method: "HEAD" }))
        .then((r) => r.body?.cancel?.())
        .catch(() => undefined),
    );
  }

  const res = await container.fetch(
    new Request("http://bisect-api/internal/jobs/cron-tick", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Accept: "application/x-ndjson, application/json",
        "X-Bisect-Internal-Secret": internalSecret,
      },
      body: "{}",
    }),
  );
  if (keepWarmTasks.length > 0) {
    await Promise.allSettled(keepWarmTasks);
  }

  if (!res.ok) {
    console.error(
      JSON.stringify({
        message: "cron_tick_upstream_failed",
        status: res.status,
      }),
    );
    return { ok: false, dispatched: 0, status: res.status };
  }

  let body: Record<string, unknown> | null = null;
  const contentType = (res.headers.get("Content-Type") ?? "").toLowerCase();
  if (contentType.includes("application/x-ndjson")) {
    const text = await res.text();
    for (const rawLine of text.split("\n")) {
      const line = rawLine.trim();
      if (!line) continue;
      try {
        const frame = JSON.parse(line) as Record<string, unknown>;
        if (frame.type === "result") {
          body = frame;
        } else if (frame.type === "error") {
          console.error(
            JSON.stringify({
              message: "cron_tick_stream_error",
              detail: typeof frame.detail === "string" ? frame.detail : "unknown",
            }),
          );
          return { ok: false, dispatched: 0, status: 500 };
        }
      } catch {
        // Ignore partial heartbeat fragments.
      }
    }
    if (!body) {
      return { ok: false, dispatched: 0, status: 502 };
    }
  } else {
    body = (await res.json().catch(() => null)) as Record<string, unknown> | null;
  }
  const rawJobs = Array.isArray(body?.enqueued_jobs) ? body.enqueued_jobs : [];
  const toSend: MessageSendRequest<BisectQueueMessage>[] = [];
  const seen = new Set<string>();
  const enqueuedAt = new Date().toISOString();

  for (const item of rawJobs) {
    if (!item || typeof item !== "object") continue;
    const rec = item as Record<string, unknown>;
    const rawType = rec.job_type ?? rec.jobType;
    const jobId = Number(rec.job_id ?? rec.jobId);
    const rawOrgId = rec.org_id ?? rec.orgId;
    const parsedOrg =
      rawOrgId !== undefined && rawOrgId !== null && rawOrgId !== "" ? Number(rawOrgId) : null;
    const orgId =
      parsedOrg !== null && Number.isInteger(parsedOrg) && parsedOrg > 0 ? parsedOrg : null;

    if (!isValidJobType(rawType) || !Number.isInteger(jobId) || jobId < 1) continue;
    const key = `${rawType}:${jobId}`;
    if (seen.has(key)) continue;
    seen.add(key);

    toSend.push({
      body: {
        type: "run_job",
        jobType: rawType,
        jobId,
        orgId,
        enqueuedAt,
      },
    });
  }

  if (toSend.length > 0 && env.JOB_QUEUE && typeof env.JOB_QUEUE.sendBatch === "function") {
    await sendQueueBatches(env.JOB_QUEUE, toSend);
  }

  console.log(
    JSON.stringify({
      message: "cron_tick_completed",
      dispatched: toSend.length,
    }),
  );
  return { ok: true, dispatched: toSend.length, status: res.status };
}
