import { ContainerProxy } from "@cloudflare/containers";
import { Sandbox } from "./sandbox-runner";
import {
  BisectApiContainer,
  BisectWebContainer,
  WEB_PRIMARY_SLOT,
} from "./container";
import {
  verifyGitHubWebhookSignature,
  verifyInternalSecret,
  verifySignedSessionCookie,
} from "./crypto";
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
      if (directRes.ok) {
        const lowerEvent = event.toLowerCase();
        if (
          lowerEvent === "organization" ||
          lowerEvent === "membership" ||
          lowerEvent === "installation"
        ) {
          clearVerifiedStreamAuthCache();
        }
      }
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
  const lowerEvent = event.toLowerCase();
  if (
    lowerEvent === "organization" ||
    lowerEvent === "membership" ||
    lowerEvent === "installation"
  ) {
    clearVerifiedStreamAuthCache();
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

const EDGE_CACHEABLE_HTML_ROUTES = new Set([
  "/analytics",
  "/analytics/bugs",
  "/analytics/users",
  "/analytics/usage",
  "/pulls",
  "/security",
  "/security/findings",
  "/security/attack-surface",
  "/security/auto-prs",
  "/security/repos",
  "/ci-tests",
  "/kb",
  "/rules",
  "/settings",
  "/evals",
  "/mcp",
  "/changelog",
  "/login",
  "/signup",
  "/setup",
  "/onboarding",
  "/retrigger",
]);

const HTML_CLIENT_VARY =
  "RSC, Next-Router-State-Tree, Next-Router-Prefetch, Next-Router-Segment-Prefetch, Accept-Encoding";

function isEdgeCacheableHtmlRequest(
  request: Request,
  url: URL,
  env: BisectCloudEnv,
): { versionId: string } | null {
  if (request.method !== "GET" && request.method !== "HEAD") {
    return null;
  }
  if (!EDGE_CACHEABLE_HTML_ROUTES.has(url.pathname)) {
    return null;
  }
  // Worker-version-keyed HTML caching is only safe when the Next.js container
  // deploys atomically with the Worker (BISECT_WEB_CONTAINER); an externally
  // deployed WEB_ORIGIN can rotate /_next/static chunk hashes without changing
  // CF_VERSION_METADATA.id.
  if (env.WEB_ORIGIN?.trim() || !env.BISECT_WEB_CONTAINER) {
    return null;
  }
  const versionId = env.CF_VERSION_METADATA?.id?.trim();
  if (!versionId) {
    return null;
  }
  if (
    request.headers.has("RSC") ||
    request.headers.has("Next-Router-State-Tree") ||
    request.headers.has("Next-Router-Prefetch") ||
    request.headers.has("Next-Router-Segment-Prefetch") ||
    request.headers.has("Next-Action") ||
    url.searchParams.has("_rsc")
  ) {
    return null;
  }
  const accept = (request.headers.get("Accept") ?? "").toLowerCase();
  if (accept.includes("text/x-component") && !accept.includes("text/html")) {
    return null;
  }
  return { versionId };
}

function isEdgeCacheableStaticPath(
  pathname: string,
): { cacheControl: string; immutable: boolean } | null {
  if (pathname.startsWith("/_next/static/") && !pathname.includes("..")) {
    return { cacheControl: "public, max-age=31536000, immutable", immutable: true };
  }
  if (
    pathname === "/favicon.ico" ||
    pathname === "/icon.svg" ||
    pathname === "/robots.txt" ||
    pathname === "/manifest.webmanifest"
  ) {
    return { cacheControl: "public, max-age=3600", immutable: false };
  }
  return null;
}

const STREAM_AUTH_LIVE_TTL_MS = 60_000;
const STREAM_AUTH_CACHE_MAX_ENTRIES = 512;
const verifiedStreamAuthCache = new Map<string, number>();

export function clearVerifiedStreamAuthCache(): void {
  verifiedStreamAuthCache.clear();
}

function recordVerifiedStreamAuth(login: string, orgId: number, nowMs: number = Date.now()): void {
  const key = `${login.trim().toLowerCase()}:${orgId}`;
  verifiedStreamAuthCache.delete(key);
  verifiedStreamAuthCache.set(key, nowMs + STREAM_AUTH_LIVE_TTL_MS);
  while (verifiedStreamAuthCache.size > STREAM_AUTH_CACHE_MAX_ENTRIES) {
    const oldest = verifiedStreamAuthCache.keys().next().value;
    if (oldest === undefined) break;
    verifiedStreamAuthCache.delete(oldest);
  }
}

function hasFreshVerifiedStreamAuth(login: string, orgId: number, nowMs: number = Date.now()): boolean {
  const key = `${login.trim().toLowerCase()}:${orgId}`;
  const exp = verifiedStreamAuthCache.get(key);
  if (exp === undefined) return false;
  if (exp <= nowMs) {
    verifiedStreamAuthCache.delete(key);
    return false;
  }
  return true;
}

function evictVerifiedStreamAuthForLogin(login: string): void {
  const prefix = `${login.trim().toLowerCase()}:`;
  for (const key of Array.from(verifiedStreamAuthCache.keys())) {
    if (key.startsWith(prefix)) {
      verifiedStreamAuthCache.delete(key);
    }
  }
}

function parsePositiveIntHeader(raw: string | null): number | null {
  if (!raw) return null;
  const trimmed = raw.trim();
  if (!/^\d+$/.test(trimmed)) return null;
  const parsed = Number.parseInt(trimmed, 10);
  return Number.isSafeInteger(parsed) && parsed > 0 ? parsed : null;
}

/**
 * Fast edge stream auth for browser cookie sessions: verifies the signed `bisect_session`
 * cookie and active D1 `org_memberships` in 1 D1 query (<15ms), ONLY when live GitHub org
 * membership was verified within the last 60s (matching `ORG_ROLE_CACHE_TTL_SECONDS` in
 * `auth.py`). Requires `installation_status = 'active'` (and `u.is_org_member = 1` in
 * `self_hosted` mode). Returns `null` on any miss/expiry/ambiguity so callers fall back
 * transparently to `/api/auth/me` for live verification.
 */
async function tryResolveStreamOrgAtEdge(
  request: Request,
  url: URL,
  env: BisectCloudEnv,
): Promise<number | null> {
  if (request.headers.get("Authorization")) {
    return null;
  }
  if ((env.BISECT_AUTH_SCOPE ?? "").trim().toLowerCase() === "personal") {
    return null;
  }
  if (!env.DB || !env.BISECT_SESSION_SECRET) {
    return null;
  }
  const session = await verifySignedSessionCookie(
    request.headers.get("Cookie"),
    env.BISECT_SESSION_SECRET,
  );
  if (!session) {
    return null;
  }

  const requestedOrgParam = (
    url.searchParams.get("org_id") ??
    request.headers.get("X-Bisect-Org") ??
    ""
  ).trim();
  const isSelfHosted =
    (env.BISECT_DEPLOYMENT_MODE ?? "").trim().toLowerCase() !== "saas";
  const selfHostedMemberGuard = isSelfHosted ? " AND u.is_org_member = 1" : "";

  try {
    let row: { id?: number | null } | null = null;
    const loginLower = session.login.toLowerCase();
    if (requestedOrgParam) {
      if (/^\d+$/.test(requestedOrgParam)) {
        const parsedId = Number.parseInt(requestedOrgParam, 10);
        if (!Number.isSafeInteger(parsedId) || parsedId < 1) {
          return null;
        }
        if (!hasFreshVerifiedStreamAuth(loginLower, parsedId)) {
          return null;
        }
        row = await env.DB.prepare(
          `SELECT o.id FROM organizations o JOIN org_memberships m ON m.org_id = o.id JOIN github_users u ON u.id = m.user_id WHERE o.id = ? AND lower(u.login) = ? AND coalesce(lower(o.installation_status), 'active') = 'active'${selfHostedMemberGuard} LIMIT 1`,
        )
          .bind(parsedId, loginLower)
          .first<{ id?: number | null }>();
      } else {
        row = await env.DB.prepare(
          `SELECT o.id FROM organizations o JOIN org_memberships m ON m.org_id = o.id JOIN github_users u ON u.id = m.user_id WHERE lower(o.github_login) = ? AND lower(u.login) = ? AND coalesce(lower(o.installation_status), 'active') = 'active'${selfHostedMemberGuard} LIMIT 1`,
        )
          .bind(requestedOrgParam.toLowerCase(), loginLower)
          .first<{ id?: number | null }>();
      }
    } else if (session.activeOrgId !== null) {
      if (!hasFreshVerifiedStreamAuth(loginLower, session.activeOrgId)) {
        return null;
      }
      row = await env.DB.prepare(
        `SELECT o.id FROM organizations o JOIN org_memberships m ON m.org_id = o.id JOIN github_users u ON u.id = m.user_id WHERE o.id = ? AND lower(u.login) = ? AND coalesce(lower(o.installation_status), 'active') = 'active'${selfHostedMemberGuard} LIMIT 1`,
      )
        .bind(session.activeOrgId, loginLower)
        .first<{ id?: number | null }>();
    } else if (session.orgLogin) {
      row = await env.DB.prepare(
        `SELECT o.id FROM organizations o JOIN org_memberships m ON m.org_id = o.id JOIN github_users u ON u.id = m.user_id WHERE lower(o.github_login) = ? AND lower(u.login) = ? AND coalesce(lower(o.installation_status), 'active') = 'active'${selfHostedMemberGuard} LIMIT 1`,
      )
        .bind(session.orgLogin.toLowerCase(), loginLower)
        .first<{ id?: number | null }>();
    }
    if (
      row &&
      typeof row.id === "number" &&
      Number.isInteger(row.id) &&
      row.id > 0 &&
      hasFreshVerifiedStreamAuth(loginLower, row.id)
    ) {
      return row.id;
    }
  } catch {
    return null;
  }
  return null;
}

/**
 * Authenticates the caller via fast edge cookie+D1 check (with full fallback to `bisect-api`
 * `/api/auth/me`) and resolves an authorized org ID so cross-org WebSocket/SSE stream
 * eavesdropping is impossible.
 */
async function resolveAuthorizedStreamOrgId(
  request: Request,
  url: URL,
  env: BisectCloudEnv,
): Promise<{ ok: true; orgId: number } | { ok: false; status: number; error: string }> {
  const edgeOrgId = await tryResolveStreamOrgAtEdge(request, url, env);
  if (edgeOrgId !== null) {
    return { ok: true, orgId: edgeOrgId };
  }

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

  const recordIfCookieVerified = async (resolvedOrgId: number): Promise<void> => {
    if (
      authData.authenticated === true &&
      !authorization &&
      cookie &&
      env.BISECT_SESSION_SECRET
    ) {
      const verifiedCookie = await verifySignedSessionCookie(cookie, env.BISECT_SESSION_SECRET);
      if (verifiedCookie) {
        recordVerifiedStreamAuth(verifiedCookie.login, resolvedOrgId);
      }
    }
  };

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
    await recordIfCookieVerified(match.id);
    return { ok: true, orgId: match.id };
  }

  const activeId = authData.active_org?.id ?? authorizedOrgs[0]?.id;
  if (typeof activeId !== "number" || !Number.isInteger(activeId) || activeId < 1) {
    return { ok: false, status: 403, error: "No authorized organization found" };
  }
  await recordIfCookieVerified(activeId);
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

function isUnsafeProxyPath(pathname: string): boolean {
  return !pathname.startsWith("/") || pathname.startsWith("//") || pathname.startsWith("/\\");
}

function buildSafeUpstreamUrl(
  baseOrigin: string,
  pathname: string,
  search: string,
): URL | null {
  if (isUnsafeProxyPath(pathname)) {
    return null;
  }
  let base: URL;
  try {
    base = new URL(baseOrigin);
  } catch {
    return null;
  }
  const target = new URL(base.origin);
  target.pathname = pathname;
  target.search = search;
  if (target.origin !== base.origin) {
    return null;
  }
  return target;
}

async function proxyToApiContainer(
  request: Request,
  url: URL,
  env: BisectCloudEnv,
): Promise<Response> {
  const container = env.BISECT_API_CONTAINER.getByName(API_ROUTER_SLOT);
  const targetUrl = buildSafeUpstreamUrl("http://bisect-api", url.pathname, url.search);
  if (!targetUrl) {
    return Response.json({ error: "Invalid request path" }, { status: 400 });
  }
  const headers = sanitizeProxyHeaders(request.headers, url);
  const res = await container.fetch(buildForwardedRequest(targetUrl.toString(), request, headers));

  if (env.BISECT_SESSION_SECRET && !request.headers.get("Authorization")) {
    const cookieHeader = request.headers.get("Cookie");
    if (cookieHeader) {
      if (url.pathname === "/api/auth/logout" || res.status === 401 || res.status === 403) {
        const verifiedCookie = await verifySignedSessionCookie(
          cookieHeader,
          env.BISECT_SESSION_SECRET,
        );
        if (verifiedCookie) {
          evictVerifiedStreamAuthForLogin(verifiedCookie.login);
        }
      } else if (url.pathname === "/api/auth/me" && request.method === "GET" && res.status === 200) {
        const resolvedOrgId = parsePositiveIntHeader(res.headers.get("X-Bisect-Resolved-Org"));
        if (resolvedOrgId !== null) {
          const verifiedCookie = await verifySignedSessionCookie(
            cookieHeader,
            env.BISECT_SESSION_SECRET,
          );
          if (verifiedCookie) {
            recordVerifiedStreamAuth(verifiedCookie.login, resolvedOrgId);
          }
        }
      }
    }
  }
  return res;
}

async function proxyToWebOrigin(
  request: Request,
  url: URL,
  env: BisectCloudEnv,
  ctx?: ExecutionContext,
): Promise<Response> {
  if (isUnsafeProxyPath(url.pathname)) {
    return Response.json({ error: "Invalid request path" }, { status: 400 });
  }
  const staticSpec =
    request.method === "GET" || request.method === "HEAD"
      ? isEdgeCacheableStaticPath(url.pathname)
      : null;
  const htmlSpec = staticSpec === null ? isEdgeCacheableHtmlRequest(request, url, env) : null;
  const isCacheable = staticSpec !== null || htmlSpec !== null;
  const edgeCache =
    isCacheable && typeof caches !== "undefined"
      ? (caches as unknown as { default?: Cache }).default
      : undefined;
  const cacheUrl =
    edgeCache !== undefined
      ? buildSafeUpstreamUrl(
          url.origin,
          url.pathname,
          htmlSpec !== null ? `?__bisect_v=${encodeURIComponent(htmlSpec.versionId)}` : url.search,
        )
      : null;
  const cacheKey = cacheUrl ? new Request(cacheUrl.toString(), { method: "GET" }) : null;

  if (edgeCache && cacheKey) {
    try {
      const hit = await edgeCache.match(cacheKey);
      if (hit) {
        if (htmlSpec !== null) {
          const hitHeaders = new Headers(hit.headers);
          hitHeaders.set("Cache-Control", "public, max-age=0, must-revalidate");
          hitHeaders.set("Vary", HTML_CLIENT_VARY);
          hitHeaders.set("X-Bisect-Edge-Html-Cache", "HIT");
          if (request.method === "HEAD") {
            void hit.body?.cancel();
            return new Response(null, {
              status: hit.status,
              statusText: hit.statusText,
              headers: hitHeaders,
            });
          }
          return new Response(hit.body, {
            status: hit.status,
            statusText: hit.statusText,
            headers: hitHeaders,
          });
        }
        if (request.method === "HEAD") {
          void hit.body?.cancel();
          return new Response(null, { status: hit.status, headers: hit.headers });
        }
        return hit;
      }
    } catch {
      // Fall through to origin on cache API error.
    }
  }

  const fetchUpstream = async (): Promise<Response> => {
    const headers = sanitizeProxyHeaders(request.headers, url);
    if (isCacheable) {
      // Never leak auth cookies/tokens into public immutable static assets or static HTML shells.
      headers.delete("Cookie");
      headers.delete("Authorization");
    }
    const upstreamSearch = htmlSpec !== null ? "" : url.search;
    const origin = env.WEB_ORIGIN?.trim();
    if (origin) {
      const upstreamUrl = buildSafeUpstreamUrl(origin, url.pathname, upstreamSearch);
      if (!upstreamUrl) {
        return Response.json({ error: "Invalid request path" }, { status: 400 });
      }
      headers.set("Host", upstreamUrl.host);
      return fetch(buildForwardedRequest(upstreamUrl.toString(), request, headers));
    }

    if (env.BISECT_WEB_CONTAINER) {
      const container = env.BISECT_WEB_CONTAINER.getByName(WEB_PRIMARY_SLOT);
      const targetUrl = buildSafeUpstreamUrl("http://bisect-web", url.pathname, upstreamSearch);
      if (!targetUrl) {
        return Response.json({ error: "Invalid request path" }, { status: 400 });
      }
      return container.fetch(buildForwardedRequest(targetUrl.toString(), request, headers));
    }

    return Response.json(
      { error: "Neither WEB_ORIGIN nor BISECT_WEB_CONTAINER is configured" },
      { status: 503 },
    );
  };

  const upstream = await fetchUpstream();
  if (
    staticSpec !== null &&
    edgeCache &&
    cacheKey &&
    request.method === "GET" &&
    upstream.status === 200
  ) {
    const outHeaders = new Headers(upstream.headers);
    outHeaders.delete("Set-Cookie");
    const existingCc = (outHeaders.get("Cache-Control") ?? "").toLowerCase();
    if (
      staticSpec.immutable ||
      !existingCc ||
      existingCc.includes("no-store") ||
      existingCc.includes("private") ||
      existingCc.includes("max-age=0")
    ) {
      outHeaders.set("Cache-Control", staticSpec.cacheControl);
    }
    const existingVary = (outHeaders.get("Vary") ?? "").toLowerCase();
    if (existingVary.includes("*") || existingVary.includes("cookie")) {
      outHeaders.set("Vary", "Accept-Encoding");
    }
    const cacheableRes = new Response(upstream.body, {
      status: upstream.status,
      statusText: upstream.statusText,
      headers: outHeaders,
    });
    const toStore = cacheableRes.clone();
    const putPromise = edgeCache.put(cacheKey, toStore).catch(() => undefined);
    if (ctx && typeof ctx.waitUntil === "function") {
      ctx.waitUntil(putPromise);
    } else {
      await putPromise;
    }
    return cacheableRes;
  }

  if (
    htmlSpec !== null &&
    edgeCache &&
    cacheKey &&
    request.method === "GET" &&
    upstream.status === 200 &&
    (upstream.headers.get("Content-Type") ?? "").toLowerCase().includes("text/html")
  ) {
    const storeHeaders = new Headers(upstream.headers);
    storeHeaders.delete("Set-Cookie");
    storeHeaders.set(
      "Cache-Control",
      "public, max-age=0, s-maxage=3600, stale-while-revalidate=86400",
    );
    storeHeaders.set("Vary", "Accept-Encoding");
    const toStore = new Response(upstream.body, {
      status: upstream.status,
      statusText: upstream.statusText,
      headers: storeHeaders,
    });
    const clientResBody = toStore.clone().body;
    const putPromise = edgeCache.put(cacheKey, toStore).catch(() => undefined);
    if (ctx && typeof ctx.waitUntil === "function") {
      ctx.waitUntil(putPromise);
    } else {
      await putPromise;
    }
    const clientHeaders = new Headers(storeHeaders);
    clientHeaders.set("Cache-Control", "public, max-age=0, must-revalidate");
    clientHeaders.set("Vary", HTML_CLIENT_VARY);
    clientHeaders.set("X-Bisect-Edge-Html-Cache", "MISS");
    return new Response(clientResBody, {
      status: upstream.status,
      statusText: upstream.statusText,
      headers: clientHeaders,
    });
  }

  return upstream;
}

export default {
  async fetch(
    request: Request,
    env: BisectCloudEnv,
    ctx: ExecutionContext,
  ): Promise<Response> {
    const url = new URL(request.url);
    const { pathname } = url;

    if (isUnsafeProxyPath(pathname)) {
      return Response.json({ error: "Invalid request path" }, { status: 400 });
    }

    try {
      // 1. Edge liveness probe (supports both GET and HEAD)
      if ((request.method === "GET" || request.method === "HEAD") && pathname === "/healthz") {
        const res = await handleHealthz(url, env);
        if (request.method === "HEAD") {
          return new Response(null, { status: res.status, headers: res.headers });
        }
        return res;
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
      return await proxyToWebOrigin(request, url, env, ctx);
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
