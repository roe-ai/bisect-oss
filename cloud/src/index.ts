import { ContainerProxy } from "@cloudflare/containers";
import { Sandbox } from "@cloudflare/sandbox";
import {
  BisectApiContainer,
  BisectWebContainer,
  WEB_PRIMARY_SLOT,
} from "./container";
import { verifyGitHubWebhookSignature, verifyInternalSecret } from "./crypto";
import { handleD1BridgeRequest } from "./d1-bridge";
import {
  INTERNAL_ORG_ROUTE_RE,
  handleInternalEnqueueJob,
  handleInternalOrgRoute,
  handleInternalPublishEvent,
  handleInternalSandboxVerify,
} from "./internal-handlers";
import { OrgCoordinator } from "./org-coordinator";
import {
  extractWebhookDispatchPlan,
  handleQueueBatch,
  handleScheduledCronTick,
  sendQueueBatches,
} from "./queue-consumer";
import {
  parsePositiveInt,
  type AuthMeResponse,
  type BisectCloudEnv,
  type BisectQueueMessage,
} from "./types";

export {
  BisectApiContainer,
  BisectWebContainer,
  ContainerProxy,
  OrgCoordinator,
  Sandbox,
};

const API_ROUTER_SLOT = "api-router";
const MAX_GITHUB_WEBHOOK_BYTES = 10 * 1024 * 1024; // 10 MiB hard cap
export const MAX_INLINE_QUEUE_WEBHOOK_BYTES = 96 * 1024; // 96 KiB safe cap under CF Queues 128 KB limit

function buildWebhookR2Key(
  deliveryId: string | null,
  timestampMs: number = Date.now(),
): string {
  const sanitized = (deliveryId ?? "")
    .trim()
    .replace(/[^A-Za-z0-9_-]/g, "-")
    .replace(/-+/g, "-")
    .replace(/^-+|-+$/g, "")
    .slice(0, 64);
  const idPart = sanitized || crypto.randomUUID();
  return `webhooks/${idPart}-${timestampMs}.json`;
}

async function readBoundedBytes(
  request: Request,
  maxBytes: number,
): Promise<{ ok: true; bytes: Uint8Array } | { ok: false; status: number; error: string }> {
  const contentLengthHeader = request.headers.get("Content-Length");
  if (contentLengthHeader) {
    const declared = Number.parseInt(contentLengthHeader, 10);
    if (Number.isFinite(declared) && declared > maxBytes) {
      return { ok: false, status: 413, error: "Payload too large" };
    }
  }

  if (!request.body) {
    return { ok: true, bytes: new Uint8Array(0) };
  }

  const reader = request.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      if (value) {
        total += value.byteLength;
        if (total > maxBytes) {
          await reader.cancel();
          return { ok: false, status: 413, error: "Payload too large" };
        }
        chunks.push(value);
      }
    }
  } finally {
    reader.releaseLock();
  }

  const combined = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    combined.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return { ok: true, bytes: combined };
}

function isApiContainerPath(pathname: string): boolean {
  return (
    pathname === "/webhooks/stripe" ||
    pathname.startsWith("/webhooks/incidents/") ||
    pathname.startsWith("/webhooks/slack/") ||
    pathname === "/api" ||
    pathname.startsWith("/api/")
  );
}

function sanitizeProxyHeaders(source: Headers, incomingUrl: URL): Headers {
  const headers = new Headers(source);
  // Never allow external clients to smuggle the internal dispatch secret upstream.
  headers.delete("X-Bisect-Internal-Secret");
  // Always overwrite forwarding headers from the edge request URL so clients cannot spoof them.
  headers.set("X-Forwarded-Host", incomingUrl.host);
  headers.set("X-Forwarded-Proto", incomingUrl.protocol.replace(/:$/, ""));
  return headers;
}

async function handleHealthz(url: URL, env: BisectCloudEnv): Promise<Response> {
  const basePayload: Record<string, unknown> = {
    status: "ok",
    service: "bisect-cloud",
    deployment_mode: env.BISECT_DEPLOYMENT_MODE || "saas",
    container_pool_size: parsePositiveInt(env.CONTAINER_POOL_SIZE, 4),
    d1Bound: Boolean(env.DB),
    webContainerBound: Boolean(env.BISECT_WEB_CONTAINER),
    r2Bound: Boolean(env.MIRROR_R2),
    bindings: {
      org_coordinator: Boolean(env.ORG_COORDINATOR),
      api_container: Boolean(env.BISECT_API_CONTAINER),
      web_container: Boolean(env.BISECT_WEB_CONTAINER),
      d1: Boolean(env.DB),
      sandbox: Boolean(env.SANDBOX),
      job_queue: Boolean(env.JOB_QUEUE),
      mirror_r2: Boolean(env.MIRROR_R2),
      hyperdrive: Boolean(env.HYPERDRIVE),
    },
  };

  if (url.searchParams.get("deep") === "1") {
    try {
      const container = env.BISECT_API_CONTAINER.getByName(API_ROUTER_SLOT);
      const res = await container.fetch(new Request("http://bisect-api/healthz"));
      const apiBody = res.ok ? await res.json().catch(() => null) : null;
      basePayload.api_container = { ok: res.ok, status: res.status, body: apiBody };
      if (!res.ok) {
        basePayload.status = "degraded";
        return Response.json(basePayload, { status: 503 });
      }
    } catch (error) {
      basePayload.status = "degraded";
      basePayload.api_container = {
        ok: false,
        error: error instanceof Error ? error.message : String(error),
      };
      return Response.json(basePayload, { status: 503 });
    }
  }

  return Response.json(basePayload);
}

async function handleGitHubWebhookEdge(
  request: Request,
  env: BisectCloudEnv,
): Promise<Response> {
  const webhookSecret = env.GITHUB_WEBHOOK_SECRET?.trim();
  const isSelfHosted = env.BISECT_DEPLOYMENT_MODE?.trim() === "self_hosted";

  const event = (request.headers.get("X-GitHub-Event") ?? "").trim();
  if (!event) {
    return Response.json({ error: "Missing X-GitHub-Event header" }, { status: 400 });
  }

  const read = await readBoundedBytes(request, MAX_GITHUB_WEBHOOK_BYTES);
  if (!read.ok) {
    return Response.json({ error: read.error }, { status: read.status });
  }

  const signature = request.headers.get("X-Hub-Signature-256");
  const deliveryId = (request.headers.get("X-GitHub-Delivery") ?? "").trim() || null;
  const contentType = request.headers.get("Content-Type") || "application/json";
  const rawBody = new TextDecoder().decode(read.bytes);

  if (!webhookSecret) {
    // In self-hosted 1-click Manifest setups, the GitHub App webhook secret is stored encrypted
    // inside D1 (`platform_github_app`). Forward directly so BisectApiContainer verifies HMAC
    // against the DB-stored secret and returns jobs to dispatch onto `JOB_QUEUE`.
    if (isSelfHosted) {
      if (!signature) {
        return Response.json({ error: "Missing webhook signature" }, { status: 401 });
      }
      const container = env.BISECT_API_CONTAINER.getByName(API_ROUTER_SLOT);
      const forwardHeaders = new Headers({
        "Content-Type": contentType,
        "X-GitHub-Event": event,
        "X-Hub-Signature-256": signature,
      });
      if (deliveryId) {
        forwardHeaders.set("X-GitHub-Delivery", deliveryId);
      }
      const directRes = await container.fetch(
        new Request("http://bisect-api/webhooks/github", {
          method: "POST",
          headers: forwardHeaders,
          body: rawBody,
        }),
      );
      if (directRes.ok && env.JOB_QUEUE && typeof env.JOB_QUEUE.sendBatch === "function") {
        const parsed = await directRes.clone().json().catch(() => null);
        const { orgId, jobs } = extractWebhookDispatchPlan(parsed);
        if (jobs.length > 0) {
          const enqueuedAt = new Date().toISOString();
          try {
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
          } catch (err) {
            console.error(
              JSON.stringify({
                message: "selfhost_webhook_queue_dispatch_failed",
                orgId,
                jobCount: jobs.length,
                error: err instanceof Error ? err.message : String(err),
              }),
            );
          }
        }
      }
      return directRes;
    }
    return Response.json(
      { error: "GitHub webhook secret is not configured" },
      { status: 503 },
    );
  }

  const valid = await verifyGitHubWebhookSignature(read.bytes, signature, webhookSecret);
  if (!valid) {
    return Response.json({ error: "Invalid webhook signature" }, { status: 401 });
  }

  const receivedAt = new Date().toISOString();
  const rawBodyBytes = Math.max(
    read.bytes.byteLength,
    new TextEncoder().encode(rawBody).byteLength,
  );

  if (rawBodyBytes > MAX_INLINE_QUEUE_WEBHOOK_BYTES) {
    if (env.MIRROR_R2 && typeof env.MIRROR_R2.put === "function") {
      const rawBodyR2Key = buildWebhookR2Key(deliveryId);
      await env.MIRROR_R2.put(rawBodyR2Key, rawBody, {
        httpMetadata: { contentType },
      });
      try {
        await env.JOB_QUEUE.send({
          type: "github_webhook",
          event,
          deliveryId,
          signature,
          rawBodyR2Key,
          contentType,
          receivedAt,
        });
      } catch (err) {
        if (typeof env.MIRROR_R2.delete === "function") {
          await env.MIRROR_R2.delete(rawBodyR2Key).catch(() => undefined);
        }
        throw err;
      }

      return Response.json(
        {
          status: "accepted",
          queued: true,
          offloaded: true,
          event,
          delivery_id: deliveryId,
        },
        { status: 202 },
      );
    }

    // Fallback when MIRROR_R2 is unavailable: forward directly to BISECT_API_CONTAINER /webhooks/github.
    const container = env.BISECT_API_CONTAINER.getByName(API_ROUTER_SLOT);
    const forwardHeaders = new Headers({
      "Content-Type": contentType,
      "X-GitHub-Event": event,
    });
    if (deliveryId) {
      forwardHeaders.set("X-GitHub-Delivery", deliveryId);
    }
    if (signature) {
      forwardHeaders.set("X-Hub-Signature-256", signature);
    }
    const directRes = await container.fetch(
      new Request("http://bisect-api/webhooks/github", {
        method: "POST",
        headers: forwardHeaders,
        body: rawBody,
      }),
    );
    if (directRes.ok && env.JOB_QUEUE && typeof env.JOB_QUEUE.sendBatch === "function") {
      const parsed = await directRes.clone().json().catch(() => null);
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
    }
    return directRes;
  }

  await env.JOB_QUEUE.send({
    type: "github_webhook",
    event,
    deliveryId,
    signature,
    rawBody,
    contentType,
    receivedAt,
  });

  return Response.json(
    {
      status: "accepted",
      queued: true,
      event,
      delivery_id: deliveryId,
    },
    { status: 202 },
  );
}

/**
 * Authenticates the caller via `bisect-api` `/api/auth/me` and resolves an authorized org ID
 * so cross-org WebSocket/SSE stream eavesdropping is impossible.
 */
async function resolveAuthorizedStreamOrgId(
  request: Request,
  url: URL,
  env: BisectCloudEnv,
): Promise<{ ok: true; orgId: number } | { ok: false; status: number; error: string }> {
  const authHeaders = new Headers();
  const cookie = request.headers.get("Cookie");
  if (cookie) authHeaders.set("Cookie", cookie);
  const authorization = request.headers.get("Authorization");
  if (authorization) authHeaders.set("Authorization", authorization);
  const activeOrgHeader = request.headers.get("X-Bisect-Org");
  if (activeOrgHeader) authHeaders.set("X-Bisect-Org", activeOrgHeader);
  const userAgent = request.headers.get("User-Agent");
  if (userAgent) authHeaders.set("User-Agent", userAgent);

  const container = env.BISECT_API_CONTAINER.getByName(API_ROUTER_SLOT);
  const authRes = await container.fetch(
    new Request("http://bisect-api/api/auth/me", {
      method: "GET",
      headers: authHeaders,
    }),
  );

  if (authRes.status === 401 || authRes.status === 403) {
    return { ok: false, status: authRes.status, error: "Authentication required" };
  }
  if (!authRes.ok) {
    return { ok: false, status: 502, error: "Auth upstream unavailable" };
  }

  let authData: AuthMeResponse;
  try {
    authData = (await authRes.json()) as AuthMeResponse;
  } catch {
    return { ok: false, status: 502, error: "Invalid auth upstream response" };
  }

  if (authData.auth_required !== false && !authData.authenticated) {
    return { ok: false, status: 401, error: "Authentication required" };
  }

  const authorizedOrgs = Array.isArray(authData.orgs) ? authData.orgs : [];
  const requestedOrgParam = (
    url.searchParams.get("org_id") ??
    activeOrgHeader ??
    ""
  ).trim();

  if (requestedOrgParam) {
    const requestedNumeric = Number.parseInt(requestedOrgParam, 10);
    const match = authorizedOrgs.find((org) => {
      if (Number.isInteger(requestedNumeric) && String(requestedNumeric) === requestedOrgParam) {
        return org.id === requestedNumeric;
      }
      return org.github_login.toLowerCase() === requestedOrgParam.toLowerCase();
    });
    if (!match) {
      return { ok: false, status: 403, error: "Not authorized for requested organization" };
    }
    return { ok: true, orgId: match.id };
  }

  const activeId = authData.active_org?.id ?? authorizedOrgs[0]?.id;
  if (typeof activeId !== "number" || !Number.isInteger(activeId) || activeId < 1) {
    return { ok: false, status: 403, error: "No authorized organization found" };
  }
  return { ok: true, orgId: activeId };
}

async function handleOrgStream(
  request: Request,
  url: URL,
  env: BisectCloudEnv,
): Promise<Response> {
  const auth = await resolveAuthorizedStreamOrgId(request, url, env);
  if (!auth.ok) {
    return Response.json({ error: auth.error }, { status: auth.status });
  }

  const coordinator = env.ORG_COORDINATOR.getByName(`org:${auth.orgId}`);
  const isWebSocket =
    url.pathname === "/api/events/ws" ||
    request.headers.get("Upgrade")?.toLowerCase() === "websocket";

  const targetUrl = isWebSocket ? "http://org-coordinator/ws" : "http://org-coordinator/sse";
  const forwardHeaders = new Headers(request.headers);
  forwardHeaders.delete("X-Bisect-Internal-Secret");
  forwardHeaders.set("X-Bisect-Org-Tag", `org:${auth.orgId}`);

  return coordinator.fetch(
    new Request(targetUrl, {
      method: "GET",
      headers: forwardHeaders,
    }),
  );
}

async function handleInternalD1Route(
  request: Request,
  env: BisectCloudEnv,
): Promise<Response> {
  if (!(await verifyInternalSecret(request, env.BISECT_INTERNAL_DISPATCH_SECRET))) {
    return Response.json(
      { ok: false, error: "Unauthorized", code: "UNAUTHORIZED" },
      { status: 401 },
    );
  }
  return handleD1BridgeRequest(request, env);
}

function buildForwardedRequest(
  targetUrl: string,
  request: Request,
  headers: Headers,
): Request {
  const hasBody =
    request.method !== "GET" && request.method !== "HEAD" && request.body !== null;
  const init: RequestInit & { duplex?: "half" } = {
    method: request.method,
    headers,
    redirect: "manual",
  };
  if (hasBody) {
    init.body = request.body;
    init.duplex = "half";
  }
  return new Request(targetUrl, init);
}

async function proxyToApiContainer(
  request: Request,
  url: URL,
  env: BisectCloudEnv,
): Promise<Response> {
  const container = env.BISECT_API_CONTAINER.getByName(API_ROUTER_SLOT);
  const targetUrl = new URL(`${url.pathname}${url.search}`, "http://bisect-api");
  const headers = sanitizeProxyHeaders(request.headers, url);
  return container.fetch(buildForwardedRequest(targetUrl.toString(), request, headers));
}

async function proxyToWebOrigin(
  request: Request,
  url: URL,
  env: BisectCloudEnv,
): Promise<Response> {
  const origin = env.WEB_ORIGIN?.trim();
  if (origin) {
    const upstreamUrl = new URL(`${url.pathname}${url.search}`, origin);
    const headers = sanitizeProxyHeaders(request.headers, url);
    headers.set("Host", upstreamUrl.host);
    return fetch(buildForwardedRequest(upstreamUrl.toString(), request, headers));
  }

  if (env.BISECT_WEB_CONTAINER) {
    const container = env.BISECT_WEB_CONTAINER.getByName(WEB_PRIMARY_SLOT);
    const targetUrl = new URL(`${url.pathname}${url.search}`, "http://bisect-web");
    const headers = sanitizeProxyHeaders(request.headers, url);
    return container.fetch(buildForwardedRequest(targetUrl.toString(), request, headers));
  }

  return Response.json(
    { error: "Neither WEB_ORIGIN nor BISECT_WEB_CONTAINER is configured" },
    { status: 503 },
  );
}

export default {
  async fetch(
    request: Request,
    env: BisectCloudEnv,
    _ctx: ExecutionContext,
  ): Promise<Response> {
    const url = new URL(request.url);
    const { pathname } = url;

    try {
      // 1. Edge liveness probe
      if (request.method === "GET" && pathname === "/healthz") {
        return await handleHealthz(url, env);
      }

      // 2. GitHub webhook receiver: edge HMAC verification (<2ms) -> Queue -> 202 Accepted
      if (request.method === "POST" && pathname === "/webhooks/github") {
        return await handleGitHubWebhookEdge(request, env);
      }

      // 3. Authenticated live event streams -> per-org hibernated OrgCoordinator DO (0 Postgres QPS)
      if (
        request.method === "GET" &&
        (pathname === "/api/pulls/stream" || pathname === "/api/events/ws")
      ) {
        return await handleOrgStream(request, url, env);
      }

      // 4. Internal Worker endpoints (strictly authenticated by X-Bisect-Internal-Secret)
      if (pathname === "/internal/d1/query" || pathname === "/internal/d1/batch") {
        return await handleInternalD1Route(request, env);
      }
      if (pathname === "/internal/events/publish" && request.method === "POST") {
        return await handleInternalPublishEvent(request, env);
      }
      if (pathname === "/internal/jobs/enqueue" && request.method === "POST") {
        return await handleInternalEnqueueJob(request, env);
      }
      if (pathname === "/internal/sandbox/verify" && request.method === "POST") {
        return await handleInternalSandboxVerify(request, env);
      }
      const orgMatch = INTERNAL_ORG_ROUTE_RE.exec(pathname);
      if (orgMatch) {
        const orgId = Number.parseInt(orgMatch[1]!, 10);
        const action = orgMatch[2] as "schedule" | "quota";
        return await handleInternalOrgRoute(request, orgId, action, url, env);
      }
      if (pathname === "/internal" || pathname.startsWith("/internal/")) {
        return Response.json({ error: "Not found" }, { status: 404 });
      }

      // 5. Stripe/incident/Slack webhooks and API routes (including /api/mcp) -> BisectApiContainer
      if (isApiContainerPath(pathname)) {
        return await proxyToApiContainer(request, url, env);
      }

      // 6. All other routes -> Next.js dashboard frontend (WEB_ORIGIN override or BisectWebContainer)
      return await proxyToWebOrigin(request, url, env);
    } catch (error) {
      console.error(
        JSON.stringify({
          message: "edge_router_unhandled_error",
          method: request.method,
          path: pathname,
          error: error instanceof Error ? error.message : String(error),
        }),
      );
      return Response.json({ error: "Internal server error" }, { status: 500 });
    }
  },

  async queue(
    batch: MessageBatch<BisectQueueMessage>,
    env: BisectCloudEnv,
    _ctx: ExecutionContext,
  ): Promise<void> {
    await handleQueueBatch(batch, env);
  },

  async scheduled(
    _controller: ScheduledController,
    env: BisectCloudEnv,
    _ctx: ExecutionContext,
  ): Promise<void> {
    await handleScheduledCronTick(env);
  },
} satisfies ExportedHandler<BisectCloudEnv, BisectQueueMessage>;
