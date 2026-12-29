import { describe, expect, it, vi } from "vitest";
import { buildApiContainerEnvVars, selectWorkerSlot } from "../src/container";
import { extractScheduledDispatchJobs, handleQueueBatch } from "../src/queue-consumer";
import type { BisectCloudEnv, BisectQueueMessage } from "../src/types";

interface MockMessage<T extends BisectQueueMessage> {
  id: string;
  timestamp: Date;
  body: T;
  attempts: number;
  ack: ReturnType<typeof vi.fn>;
  retry: ReturnType<typeof vi.fn>;
}

function makeMessage<T extends BisectQueueMessage>(
  body: T,
  attempts: number = 1,
): MockMessage<T> {
  return {
    id: crypto.randomUUID(),
    timestamp: new Date(),
    body,
    attempts,
    ack: vi.fn(),
    retry: vi.fn(),
  };
}

function makeBatch<T extends BisectQueueMessage>(
  messages: Array<MockMessage<T>>,
): MessageBatch<BisectQueueMessage> {
  return {
    queue: "bisect-jobs",
    messages: messages as unknown as Message<BisectQueueMessage>[],
    metadata: {
      metrics: {
        backlogCount: messages.length,
        backlogBytes: 0,
        oldestMessageTimestamp: new Date(),
      },
    },
    ackAll: vi.fn(),
    retryAll: vi.fn(),
  } as unknown as MessageBatch<BisectQueueMessage>;
}

describe("queue-consumer & container helpers", () => {
  it("dispatches github_webhook -> container -> enqueues run_job & publishes live event", async () => {
    const queuedBatches: Array<Array<{ body: BisectQueueMessage }>> = [];
    const coordinatorCalls: Array<{ name: string; path: string; body: unknown }> = [];
    const containerCalls: Array<{ slot: string; path: string; headers: Headers }> = [];

    const env = {
      BISECT_INTERNAL_DISPATCH_SECRET: "internal-secret",
      CONTAINER_POOL_SIZE: "4",
      SAAS_MAX_CONCURRENT_JOBS_PER_ORG: "8",
      JOB_QUEUE: {
        send: vi.fn(),
        sendBatch: vi.fn(async (items: Iterable<{ body: BisectQueueMessage }>) => {
          queuedBatches.push(Array.from(items));
        }),
      },
      BISECT_API_CONTAINER: {
        getByName: vi.fn((slot: string) => ({
          fetch: vi.fn(async (req: Request) => {
            containerCalls.push({ slot, path: new URL(req.url).pathname, headers: req.headers });
            return Response.json({
              status: "queued",
              org_id: 42,
              enqueued_job_ids: [101, 102],
            });
          }),
        })),
      },
      ORG_COORDINATOR: {
        getByName: vi.fn((name: string) => ({
          fetch: vi.fn(async (req: Request) => {
            coordinatorCalls.push({
              name,
              path: new URL(req.url).pathname,
              body: await req.json(),
            });
            return Response.json({ deliveredWebSockets: 1, deliveredSse: 0 });
          }),
        })),
      },
    } as unknown as BisectCloudEnv;

    const msg = makeMessage({
      type: "github_webhook",
      event: "pull_request",
      deliveryId: "deliv-1",
      signature: "sha256=abc",
      rawBody: '{"action":"opened"}',
      contentType: "application/json",
      receivedAt: "2026-12-15T12:00:00.000Z",
    });

    await handleQueueBatch(makeBatch([msg]), env);

    expect(msg.ack).toHaveBeenCalledTimes(1);
    expect(msg.retry).not.toHaveBeenCalled();
    expect(containerCalls).toHaveLength(1);
    expect(containerCalls[0]!.slot).toBe("api-router");
    expect(containerCalls[0]!.path).toBe("/webhooks/github");
    expect(containerCalls[0]!.headers.get("X-GitHub-Event")).toBe("pull_request");

    expect(queuedBatches).toHaveLength(1);
    expect(queuedBatches[0]!.map((m) => m.body)).toEqual([
      expect.objectContaining({ type: "run_job", jobType: "review", jobId: 101, orgId: 42 }),
      expect.objectContaining({ type: "run_job", jobType: "review", jobId: 102, orgId: 42 }),
    ]);

    expect(coordinatorCalls).toEqual([
      expect.objectContaining({
        name: "org:42",
        path: "/internal/events/publish",
      }),
    ]);
  });

  it("handles run_job concurrency acquire/release, 503 spillover, terminal 409 ack, and 503 retry", async () => {
    const events: string[] = [];
    const slotResponses: Record<string, number[]> = {
      "worker-1": [503, 503],
      "worker-2": [200, 503],
      "worker-3": [409],
    };

    const env = {
      BISECT_INTERNAL_DISPATCH_SECRET: "internal-secret",
      CONTAINER_POOL_SIZE: "4",
      SAAS_MAX_CONCURRENT_JOBS_PER_ORG: "8",
      JOB_QUEUE: { send: vi.fn(), sendBatch: vi.fn() },
      ORG_COORDINATOR: {
        getByName: vi.fn((name: string) => ({
          fetch: vi.fn(async (req: Request) => {
            const path = new URL(req.url).pathname;
            const payload = (await req.json()) as { jobId: string };
            events.push(`${name}:${path}:${payload.jobId}`);
            return Response.json({ acquired: true, released: true });
          }),
        })),
      },
      BISECT_API_CONTAINER: {
        getByName: vi.fn((slot: string) => ({
          fetch: vi.fn(async (req: Request) => {
            expect(req.headers.get("X-Bisect-Internal-Secret")).toBe("internal-secret");
            const queue = slotResponses[slot] ?? [500];
            const status = queue.shift() ?? 500;
            events.push(`container:${slot}:${status}`);
            return Response.json({ status }, { status });
          }),
        })),
      },
    } as unknown as BisectCloudEnv;

    // Job 1 hits worker-1 (503) -> spills over to worker-2 (200) -> ack + release
    const msgSpillover = makeMessage({
      type: "run_job",
      jobType: "review",
      jobId: 1,
      orgId: 10,
      enqueuedAt: "2026-12-15T12:00:00.000Z",
    });
    await handleQueueBatch(makeBatch([msgSpillover]), env);
    expect(msgSpillover.ack).toHaveBeenCalledTimes(1);
    expect(msgSpillover.retry).not.toHaveBeenCalled();
    expect(events).toEqual([
      "org:10:/internal/concurrency/acquire:review:1",
      "container:worker-1:503",
      "container:worker-2:200",
      "org:10:/internal/concurrency/release:review:1",
    ]);

    // Job 4 on attempt 2 rotates to worker-1 (503) -> worker-2 (503) -> retry with backoff + release
    const msgRetry = makeMessage(
      {
        type: "run_job",
        jobType: "review",
        jobId: 4,
        orgId: 10,
        enqueuedAt: "2026-12-15T12:00:00.000Z",
      },
      2,
    );
    await handleQueueBatch(makeBatch([msgRetry]), env);
    expect(msgRetry.ack).not.toHaveBeenCalled();
    expect(msgRetry.retry).toHaveBeenCalledWith({ delaySeconds: 10 });

    // Job 3 returns terminal 409 Conflict -> ack cleanly (not retried) + release
    const msgConflict = makeMessage({
      type: "run_job",
      jobType: "review",
      jobId: 3,
      orgId: 10,
      enqueuedAt: "2026-12-15T12:00:00.000Z",
    });
    await handleQueueBatch(makeBatch([msgConflict]), env);
    expect(msgConflict.ack).toHaveBeenCalledTimes(1);
    expect(msgConflict.retry).not.toHaveBeenCalled();
  });

  it("retries run_job with backoff and releases org concurrency when /internal/jobs/run returns 200 { status: 'requeued' }", async () => {
    const coordinatorEvents: string[] = [];
    const env = {
      BISECT_INTERNAL_DISPATCH_SECRET: "internal-secret",
      CONTAINER_POOL_SIZE: "4",
      SAAS_MAX_CONCURRENT_JOBS_PER_ORG: "8",
      JOB_QUEUE: { send: vi.fn(), sendBatch: vi.fn() },
      ORG_COORDINATOR: {
        getByName: vi.fn((name: string) => ({
          fetch: vi.fn(async (req: Request) => {
            const path = new URL(req.url).pathname;
            const body = (await req.json()) as { jobId: string };
            coordinatorEvents.push(`${name}:${path}:${body.jobId}`);
            return Response.json({ acquired: true, released: true });
          }),
        })),
      },
      BISECT_API_CONTAINER: {
        getByName: vi.fn(() => ({
          fetch: vi.fn(async () =>
            Response.json(
              { status: "requeued", job_type: "review", job_id: 77 },
              { status: 200 },
            ),
          ),
        })),
      },
    } as unknown as BisectCloudEnv;

    const msg = makeMessage(
      {
        type: "run_job",
        jobType: "review",
        jobId: 77,
        orgId: 42,
        enqueuedAt: "2026-12-15T12:00:00.000Z",
      },
      2,
    );
    await handleQueueBatch(makeBatch([msg]), env);

    expect(msg.ack).not.toHaveBeenCalled();
    expect(msg.retry).toHaveBeenCalledWith({ delaySeconds: 10 });
    expect(coordinatorEvents).toEqual([
      "org:42:/internal/concurrency/acquire:review:77",
      "org:42:/internal/concurrency/release:review:77",
    ]);
  });

  it("retries run_job without waking a container when OrgCoordinator denies concurrency (429)", async () => {
    const containerGet = vi.fn();
    const env = {
      BISECT_INTERNAL_DISPATCH_SECRET: "internal-secret",
      CONTAINER_POOL_SIZE: "4",
      SAAS_MAX_CONCURRENT_JOBS_PER_ORG: "8",
      JOB_QUEUE: { send: vi.fn(), sendBatch: vi.fn() },
      ORG_COORDINATOR: {
        getByName: vi.fn(() => ({
          fetch: vi.fn(async () => Response.json({ acquired: false }, { status: 429 })),
        })),
      },
      BISECT_API_CONTAINER: { getByName: containerGet },
    } as unknown as BisectCloudEnv;

    const msg = makeMessage({
      type: "run_job",
      jobType: "review",
      jobId: 99,
      orgId: 5,
      enqueuedAt: "2026-12-15T12:00:00.000Z",
    });
    await handleQueueBatch(makeBatch([msg]), env);

    expect(containerGet).not.toHaveBeenCalled();
    expect(msg.retry).toHaveBeenCalledWith({ delaySeconds: 10 });
    expect(msg.ack).not.toHaveBeenCalled();
  });

  it("dispatches scheduled_maintenance and fans out returned job IDs onto JOB_QUEUE", async () => {
    const sent: Array<{ body: BisectQueueMessage }> = [];
    const env = {
      BISECT_INTERNAL_DISPATCH_SECRET: "internal-secret",
      JOB_QUEUE: {
        send: vi.fn(),
        sendBatch: vi.fn(async (items: Iterable<{ body: BisectQueueMessage }>) => {
          sent.push(...Array.from(items));
        }),
      },
      BISECT_API_CONTAINER: {
        getByName: vi.fn(() => ({
          fetch: vi.fn(async (req: Request) => {
            expect(new URL(req.url).pathname).toBe("/internal/jobs/enqueue-scheduled");
            expect(await req.json()).toEqual({ org_id: 12, kind: "security_audit" });
            return Response.json({ enqueued_job_ids: [501, 502] });
          }),
        })),
      },
    } as unknown as BisectCloudEnv;

    const msg = makeMessage({
      type: "scheduled_maintenance",
      orgId: 12,
      kind: "security_audit",
      scheduledFor: "2026-12-15T07:12:00.000Z",
    });
    await handleQueueBatch(makeBatch([msg]), env);

    expect(msg.ack).toHaveBeenCalledTimes(1);
    expect(sent.map((m) => m.body)).toEqual([
      expect.objectContaining({ type: "run_job", jobType: "audit", jobId: 501, orgId: 12 }),
      expect.objectContaining({ type: "run_job", jobType: "audit", jobId: 502, orgId: 12 }),
    ]);
  });

  it("dispatches both scheduled kb_refresh jobs and reclaimed review jobs with exact jobType", async () => {
    const sent: Array<{ body: BisectQueueMessage }> = [];
    const responses = [
      // 1) Typed enqueued_jobs + reclaimed_review_job_ids (including colliding numeric ID 101 across tables)
      {
        org_id: 21,
        kind: "kb_refresh",
        enqueued_job_ids: [101],
        reclaimed_review_job_ids: [101, 202],
        enqueued_jobs: [
          { job_type: "kb_refresh", job_id: 101 },
          { job_type: "review", job_id: 101 },
          { job_type: "review", job_id: 202 },
        ],
        reclaimed_stale_jobs: 3,
      },
      // 2) Backward-compatible response without enqueued_jobs: enqueued_job_ids + reclaimed_review_job_ids
      {
        org_id: 21,
        kind: "kb_refresh",
        enqueued_job_ids: [301],
        reclaimed_review_job_ids: [401],
      },
    ];

    const env = {
      BISECT_INTERNAL_DISPATCH_SECRET: "internal-secret",
      JOB_QUEUE: {
        send: vi.fn(),
        sendBatch: vi.fn(async (items: Iterable<{ body: BisectQueueMessage }>) => {
          sent.push(...Array.from(items));
        }),
      },
      BISECT_API_CONTAINER: {
        getByName: vi.fn(() => ({
          fetch: vi.fn(async () => Response.json(responses.shift() ?? {})),
        })),
      },
    } as unknown as BisectCloudEnv;

    const msgTyped = makeMessage({
      type: "scheduled_maintenance",
      orgId: 21,
      kind: "kb_refresh",
      scheduledFor: "2026-12-15T07:12:00.000Z",
    });
    await handleQueueBatch(makeBatch([msgTyped]), env);
    expect(msgTyped.ack).toHaveBeenCalledTimes(1);
    expect(msgTyped.retry).not.toHaveBeenCalled();

    const msgFallback = makeMessage({
      type: "scheduled_maintenance",
      orgId: 21,
      kind: "kb_refresh",
      scheduledFor: "2026-12-15T07:20:00.000Z",
    });
    await handleQueueBatch(makeBatch([msgFallback]), env);
    expect(msgFallback.ack).toHaveBeenCalledTimes(1);
    expect(msgFallback.retry).not.toHaveBeenCalled();

    expect(sent.map((m) => m.body)).toEqual([
      expect.objectContaining({ type: "run_job", jobType: "kb_refresh", jobId: 101, orgId: 21 }),
      expect.objectContaining({ type: "run_job", jobType: "review", jobId: 101, orgId: 21 }),
      expect.objectContaining({ type: "run_job", jobType: "review", jobId: 202, orgId: 21 }),
      expect.objectContaining({ type: "run_job", jobType: "kb_refresh", jobId: 301, orgId: 21 }),
      expect.objectContaining({ type: "run_job", jobType: "review", jobId: 401, orgId: 21 }),
    ]);

    // Sanity-check deduplication and rejection of malformed entries.
    expect(
      extractScheduledDispatchJobs(
        {
          enqueued_jobs: [
            { job_type: "review", job_id: 9 },
            { job_type: "review", job_id: 9 },
            { job_type: "review", job_id: true },
            { job_type: "invalid_type", job_id: 10 },
          ],
          reclaimed_review_job_ids: [9, 11],
        },
        "reconcile",
      ),
    ).toEqual([
      { jobType: "review", jobId: 9 },
      { jobType: "review", jobId: 11 },
    ]);
  });

  it("enforces SaaS security flags, defaults internal service mesh URLs, and forwards GITHUB_APP_PRIVATE_KEY_PEM", () => {
    const samplePem = "-----BEGIN RSA PRIVATE KEY-----\nMIIEFAKEKEY\n-----END RSA PRIVATE KEY-----";
    const containerEnv = buildApiContainerEnvVars({
      BISECT_DEPLOYMENT_MODE: "saas",
      DATABASE_URL: "postgresql+psycopg://user:pass@pg.example.com/bisect",
      BISECT_INTERNAL_DISPATCH_SECRET: "sec",
      BISECT_STRIPE_SECRET_KEY: "sk_test_123",
      GITHUB_APP_ID: "12345",
      GITHUB_APP_PRIVATE_KEY_PEM: `${samplePem}\n`,
      BISECT_CLOUDFLARE_COORDINATOR_URL: "",
    });
    expect(containerEnv.BISECT_ENABLE_AGY).toBe("false");
    expect(containerEnv.BISECT_SAAS_DISABLE_LOCAL_AUTOFIX_SHELL).toBe("true");
    expect(containerEnv.DATABASE_URL).toBe("postgresql+psycopg://user:pass@pg.example.com/bisect");
    expect(containerEnv.BISECT_STRIPE_SECRET_KEY).toBe("sk_test_123");
    expect(containerEnv.GITHUB_APP_ID).toBe("12345");
    expect(containerEnv.GITHUB_APP_PRIVATE_KEY_PEM).toBe(samplePem);
    expect(containerEnv.BISECT_CLOUDFLARE_COORDINATOR_URL).toBe("http://coordinator.bisect.internal");
    expect(containerEnv.BISECT_SANDBOX_RUNNER_URL).toBe("http://sandbox.bisect.internal");
    expect(containerEnv.BISECT_MERMAID_VALIDATOR_URL).toBe(
      "http://web.bisect.internal/internal/validate-mermaid",
    );

    // Default 100% Cloudflare D1 mode when DATABASE_URL is unset
    const d1DefaultEnv = buildApiContainerEnvVars({
      BISECT_DEPLOYMENT_MODE: "saas",
      WEB_ORIGIN: "",
    });
    expect(d1DefaultEnv.DATABASE_URL).toBe("d1+http://d1.bisect.internal/query");
    expect(d1DefaultEnv.BISECT_CLOUDFLARE_COORDINATOR_URL).toBe(
      "http://coordinator.bisect.internal",
    );
    expect(d1DefaultEnv.BISECT_SANDBOX_RUNNER_URL).toBe("http://sandbox.bisect.internal");
    expect(d1DefaultEnv.BISECT_MERMAID_VALIDATOR_URL).toBe(
      "http://web.bisect.internal/internal/validate-mermaid",
    );

    expect(selectWorkerSlot(5, 4, 0)).toBe("worker-1");
    expect(selectWorkerSlot(5, 4, 1)).toBe("worker-2");
    expect(selectWorkerSlot(5, 4, 2)).toBe("worker-3");
  });

  it("chunks scheduled_maintenance and github_webhook sendBatch calls into <=100 message slices", async () => {
    const scheduledBatchSizes: number[] = [];
    const scheduledSentIds: number[] = [];
    const webhookBatchSizes: number[] = [];

    const allScheduledIds = Array.from({ length: 235 }, (_, idx) => idx + 1);
    const allWebhookIds = Array.from({ length: 125 }, (_, idx) => idx + 1000);

    const envScheduled = {
      BISECT_INTERNAL_DISPATCH_SECRET: "internal-secret",
      JOB_QUEUE: {
        send: vi.fn(),
        sendBatch: vi.fn(async (items: Iterable<{ body: BisectQueueMessage }>) => {
          const arr = Array.from(items);
          expect(arr.length).toBeLessThanOrEqual(100);
          scheduledBatchSizes.push(arr.length);
          for (const item of arr) {
            if (item.body.type === "run_job") {
              scheduledSentIds.push(item.body.jobId);
            }
          }
        }),
      },
      BISECT_API_CONTAINER: {
        getByName: vi.fn(() => ({
          fetch: vi.fn(async () => Response.json({ enqueued_job_ids: allScheduledIds })),
        })),
      },
    } as unknown as BisectCloudEnv;

    const schedMsg = makeMessage({
      type: "scheduled_maintenance",
      orgId: 77,
      kind: "reconcile",
      scheduledFor: "2026-12-15T07:12:00.000Z",
    });
    await handleQueueBatch(makeBatch([schedMsg]), envScheduled);
    expect(schedMsg.ack).toHaveBeenCalledTimes(1);
    expect(scheduledBatchSizes).toEqual([100, 100, 35]);
    expect(scheduledSentIds).toEqual(allScheduledIds);

    const envWebhook = {
      BISECT_INTERNAL_DISPATCH_SECRET: "internal-secret",
      JOB_QUEUE: {
        send: vi.fn(),
        sendBatch: vi.fn(async (items: Iterable<{ body: BisectQueueMessage }>) => {
          const arr = Array.from(items);
          expect(arr.length).toBeLessThanOrEqual(100);
          webhookBatchSizes.push(arr.length);
        }),
      },
      BISECT_API_CONTAINER: {
        getByName: vi.fn(() => ({
          fetch: vi.fn(async () => Response.json({ org_id: 77, enqueued_job_ids: allWebhookIds })),
        })),
      },
      ORG_COORDINATOR: {
        getByName: vi.fn(() => ({
          fetch: vi.fn(async () => Response.json({ deliveredWebSockets: 0, deliveredSse: 0 })),
        })),
      },
    } as unknown as BisectCloudEnv;

    const whMsg = makeMessage({
      type: "github_webhook",
      event: "push",
      deliveryId: "deliv-fanout",
      signature: "sha256=abc",
      rawBody: '{"ref":"refs/heads/main"}',
      contentType: "application/json",
      receivedAt: "2026-12-15T12:00:00.000Z",
    });
    await handleQueueBatch(makeBatch([whMsg]), envWebhook);
    expect(whMsg.ack).toHaveBeenCalledTimes(1);
    expect(webhookBatchSizes).toEqual([100, 25]);
  });

  it("hydrates R2-offloaded github_webhook payloads, preserves R2 key on 503 retry, and deletes only after success", async () => {
    const r2Store = new Map<string, string>([
      ["webhooks/deliv-large-1700000000.json", JSON.stringify({ action: "opened", big: "x".repeat(120_000) })],
    ]);
    const deletedKeys: string[] = [];
    const receivedBodies: string[] = [];
    const containerStatuses = [503, 200];

    const env = {
      BISECT_INTERNAL_DISPATCH_SECRET: "internal-secret",
      JOB_QUEUE: {
        send: vi.fn(),
        sendBatch: vi.fn(async () => undefined),
      },
      MIRROR_R2: {
        get: vi.fn(async (key: string) => {
          const val = r2Store.get(key);
          if (val === undefined) return null;
          return { text: async () => val };
        }),
        delete: vi.fn(async (key: string) => {
          deletedKeys.push(key);
          r2Store.delete(key);
        }),
      },
      BISECT_API_CONTAINER: {
        getByName: vi.fn(() => ({
          fetch: vi.fn(async (req: Request) => {
            receivedBodies.push(await req.text());
            const status = containerStatuses.shift() ?? 200;
            if (status >= 500) {
              return Response.json({ error: "busy" }, { status });
            }
            return Response.json({ status: "queued", org_id: 9, enqueued_job_ids: [301] });
          }),
        })),
      },
      ORG_COORDINATOR: {
        getByName: vi.fn(() => ({
          fetch: vi.fn(async () => Response.json({ deliveredWebSockets: 0, deliveredSse: 0 })),
        })),
      },
    } as unknown as BisectCloudEnv;

    const r2Payload = {
      type: "github_webhook" as const,
      event: "pull_request",
      deliveryId: "deliv-large",
      signature: "sha256=sig",
      rawBodyR2Key: "webhooks/deliv-large-1700000000.json",
      contentType: "application/json",
      receivedAt: "2026-12-15T12:00:00.000Z",
    };

    // Attempt 1: container returns 503 -> message retried AND R2 object preserved!
    const attempt1 = makeMessage(r2Payload, 1);
    await handleQueueBatch(makeBatch([attempt1]), env);
    expect(attempt1.retry).toHaveBeenCalledWith({ delaySeconds: 5 });
    expect(attempt1.ack).not.toHaveBeenCalled();
    expect(deletedKeys).toEqual([]);
    expect(r2Store.has("webhooks/deliv-large-1700000000.json")).toBe(true);

    // Attempt 2: container returns 200 -> acked AND R2 object deleted!
    const attempt2 = makeMessage(r2Payload, 2);
    await handleQueueBatch(makeBatch([attempt2]), env);
    expect(attempt2.ack).toHaveBeenCalledTimes(1);
    expect(attempt2.retry).not.toHaveBeenCalled();
    expect(deletedKeys).toEqual(["webhooks/deliv-large-1700000000.json"]);
    expect(r2Store.size).toBe(0);
    expect(receivedBodies).toHaveLength(2);
    expect(receivedBodies[1]!.length).toBeGreaterThan(120_000);

    // Missing R2 object acks cleanly without infinite retry; traversal key is also rejected & acked.
    const missingMsg = makeMessage({
      ...r2Payload,
      rawBodyR2Key: "webhooks/does-not-exist-123.json",
    });
    const traversalMsg = makeMessage({
      ...r2Payload,
      rawBodyR2Key: "webhooks/../mirrors/1/2.bundle.gz",
    });
    await handleQueueBatch(makeBatch([missingMsg, traversalMsg]), env);
    expect(missingMsg.ack).toHaveBeenCalledTimes(1);
    expect(missingMsg.retry).not.toHaveBeenCalled();
    expect(traversalMsg.ack).toHaveBeenCalledTimes(1);
    expect(traversalMsg.retry).not.toHaveBeenCalled();
  });

  it("destroys a geo-blocked container and immediately spills over to the next slot on recycle_container", async () => {
    const events: string[] = [];
    const destroyedSlots: string[] = [];
    const slotFetches: Record<string, () => Promise<Response>> = {
      "worker-1": async () =>
        new Response(
          [
            JSON.stringify({ type: "started", job_type: "review", job_id: 1 }),
            JSON.stringify({
              type: "result",
              status: "requeued",
              job_type: "review",
              job_id: 1,
              recycle_container: true,
              recycle_reason: "location_unsupported",
            }),
          ].join("\n") + "\n",
          { status: 200, headers: { "Content-Type": "application/x-ndjson" } },
        ),
      "worker-2": async () =>
        new Response(
          [
            JSON.stringify({ type: "started", job_type: "review", job_id: 1 }),
            JSON.stringify({
              type: "result",
              status: "completed",
              job_type: "review",
              job_id: 1,
            }),
          ].join("\n") + "\n",
          { status: 200, headers: { "Content-Type": "application/x-ndjson" } },
        ),
    };

    const env = {
      BISECT_INTERNAL_DISPATCH_SECRET: "internal-secret",
      CONTAINER_POOL_SIZE: "4",
      SAAS_MAX_CONCURRENT_JOBS_PER_ORG: "8",
      JOB_QUEUE: { send: vi.fn(), sendBatch: vi.fn() },
      ORG_COORDINATOR: {
        getByName: vi.fn(() => ({
          fetch: vi.fn(async () => Response.json({ acquired: true, released: true })),
        })),
      },
      BISECT_API_CONTAINER: {
        getByName: vi.fn((slot: string) => ({
          fetch: vi.fn(async () => {
            events.push(`fetch:${slot}`);
            return await (slotFetches[slot]?.() ?? Response.json({ status: "failed" }));
          }),
          destroy: vi.fn(async () => {
            destroyedSlots.push(slot);
            events.push(`destroy:${slot}`);
          }),
        })),
      },
    } as unknown as BisectCloudEnv;

    const msg = makeMessage({
      type: "run_job",
      jobType: "review",
      jobId: 1,
      orgId: 10,
      enqueuedAt: "2026-12-21T16:00:00.000Z",
    });
    await handleQueueBatch(makeBatch([msg]), env);

    expect(msg.ack).toHaveBeenCalledTimes(1);
    expect(msg.retry).not.toHaveBeenCalled();
    expect(destroyedSlots).toEqual(["worker-1"]);
    expect(events).toEqual(["fetch:worker-1", "destroy:worker-1", "fetch:worker-2"]);

    // When both candidate slots are geo-blocked, both are destroyed and the message retries fast (2s).
    const bothDestroyed: string[] = [];
    const envBothBlocked = {
      ...env,
      BISECT_API_CONTAINER: {
        getByName: vi.fn((slot: string) => ({
          fetch: vi.fn(async () =>
            Response.json({
              status: "requeued",
              recycle_container: true,
              recycle_reason: "location_unsupported",
            }),
          ),
          destroy: vi.fn(async () => {
            bothDestroyed.push(slot);
          }),
        })),
      },
    } as unknown as BisectCloudEnv;

    const msgBoth = makeMessage({
      type: "run_job",
      jobType: "review",
      jobId: 2,
      orgId: 10,
      enqueuedAt: "2026-12-21T16:00:00.000Z",
    });
    await handleQueueBatch(makeBatch([msgBoth]), envBothBlocked);
    expect(bothDestroyed).toEqual(["worker-2", "worker-3"]);
    expect(msgBoth.ack).not.toHaveBeenCalled();
    expect(msgBoth.retry).toHaveBeenCalledWith({ delaySeconds: 2 });
  });
});
