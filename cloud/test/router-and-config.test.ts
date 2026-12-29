import fs from "node:fs";
import { fileURLToPath } from "node:url";
import { afterEach, describe, expect, it, vi } from "vitest";
import {
  CONTAINER_ENV_FINGERPRINT_KEY,
  buildApiContainerEnvVars,
  computeEnvVarsFingerprint,
  syncContainerEnvVars,
} from "../src/container";
import { computeGitHubSignature } from "../src/crypto";
import worker, {
  BisectApiContainer,
  BisectWebContainer,
  ContainerProxy,
} from "../src/index";
import type { BisectCloudEnv, BisectQueueMessage } from "../src/types";
import { createMockD1Database } from "./helpers/mock-d1";

function stripJsoncComments(raw: string): string {
  let out = "";
  let inString = false;
  let escaped = false;
  let inLineComment = false;
  let inBlockComment = false;

  for (let i = 0; i < raw.length; i++) {
    const ch = raw[i]!;
    const next = raw[i + 1] ?? "";

    if (inLineComment) {
      if (ch === "\n") {
        inLineComment = false;
        out += ch;
      }
      continue;
    }
    if (inBlockComment) {
      if (ch === "*" && next === "/") {
        inBlockComment = false;
        i += 1;
      }
      continue;
    }
    if (inString) {
      out += ch;
      if (escaped) {
        escaped = false;
      } else if (ch === "\\") {
        escaped = true;
      } else if (ch === '"') {
        inString = false;
      }
      continue;
    }
    if (ch === '"') {
      inString = true;
      out += ch;
      continue;
    }
    if (ch === "/" && next === "/") {
      inLineComment = true;
      i += 1;
      continue;
    }
    if (ch === "/" && next === "*") {
      inBlockComment = true;
      i += 1;
      continue;
    }
    out += ch;
  }
  return out;
}

const dummyCtx = {
  waitUntil: vi.fn(),
  passThroughOnException: vi.fn(),
} as unknown as ExecutionContext;

afterEach(() => {
  vi.unstubAllGlobals();
});

describe("edge router (src/index.ts)", () => {
  it("verifies GitHub HMAC at the edge, rejects invalid signatures with 401, and enqueues valid webhooks as 202", async () => {
    const queued: BisectQueueMessage[] = [];
    const containerGet = vi.fn();
    const env = {
      GITHUB_WEBHOOK_SECRET: "gh_edge_secret",
      BISECT_DEPLOYMENT_MODE: "saas",
      CONTAINER_POOL_SIZE: "4",
      JOB_QUEUE: {
        send: vi.fn(async (msg: BisectQueueMessage) => {
          queued.push(msg);
        }),
      },
      BISECT_API_CONTAINER: { getByName: containerGet },
    } as unknown as BisectCloudEnv;

    const body = JSON.stringify({ action: "opened", pull_request: { number: 7 } });

    // Invalid signature -> 401 immediately, zero queue writes, zero container wakes.
    const badRes = await worker.fetch(
      new Request("https://cloud.bisect.example.com/webhooks/github", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-GitHub-Event": "pull_request",
          "X-Hub-Signature-256": "sha256=" + "0".repeat(64),
        },
        body,
      }),
      env,
      dummyCtx,
    );
    expect(badRes.status).toBe(401);
    expect(queued).toHaveLength(0);
    expect(containerGet).not.toHaveBeenCalled();

    // Valid signature -> 202 Accepted + enqueued onto JOB_QUEUE.
    const sig = await computeGitHubSignature(body, "gh_edge_secret");
    const okRes = await worker.fetch(
      new Request("https://cloud.bisect.example.com/webhooks/github", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-GitHub-Event": "pull_request",
          "X-GitHub-Delivery": "deliv-edge-1",
          "X-Hub-Signature-256": sig,
        },
        body,
      }),
      env,
      dummyCtx,
    );
    expect(okRes.status).toBe(202);
    expect(await okRes.json()).toEqual({
      status: "accepted",
      queued: true,
      event: "pull_request",
      delivery_id: "deliv-edge-1",
    });
    expect(queued).toHaveLength(1);
    expect(queued[0]).toMatchObject({
      type: "github_webhook",
      event: "pull_request",
      deliveryId: "deliv-edge-1",
      rawBody: body,
    });
    expect(containerGet).not.toHaveBeenCalled();
  });

  it("fails closed with 503 on /webhooks/github when GITHUB_WEBHOOK_SECRET is unset or blank", async () => {
    const queued: BisectQueueMessage[] = [];
    const containerGet = vi.fn();
    const baseEnv = {
      BISECT_DEPLOYMENT_MODE: "saas",
      CONTAINER_POOL_SIZE: "4",
      JOB_QUEUE: {
        send: vi.fn(async (msg: BisectQueueMessage) => {
          queued.push(msg);
        }),
      },
      BISECT_API_CONTAINER: { getByName: containerGet },
    } as unknown as BisectCloudEnv;

    const unsetRes = await worker.fetch(
      new Request("https://cloud.bisect.example.com/webhooks/github", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-GitHub-Event": "pull_request",
        },
        body: JSON.stringify({ action: "opened" }),
      }),
      baseEnv,
      dummyCtx,
    );
    expect(unsetRes.status).toBe(503);
    expect(await unsetRes.json()).toEqual({
      error: "GitHub webhook secret is not configured",
    });

    const blankRes = await worker.fetch(
      new Request("https://cloud.bisect.example.com/webhooks/github", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-GitHub-Event": "pull_request",
        },
        body: JSON.stringify({ action: "opened" }),
      }),
      { ...baseEnv, GITHUB_WEBHOOK_SECRET: "   " } as unknown as BisectCloudEnv,
      dummyCtx,
    );
    expect(blankRes.status).toBe(503);
    expect(await blankRes.json()).toEqual({
      error: "GitHub webhook secret is not configured",
    });
    expect(queued).toHaveLength(0);
    expect(containerGet).not.toHaveBeenCalled();
  });

  it("blocks unauthenticated and cross-org /api/pulls/stream requests and routes authorized callers to OrgCoordinator", async () => {
    const coordinatorCalls: Array<{ name: string; url: string }> = [];
    const authPayload = {
      auth_required: true,
      authenticated: true,
      active_org: { id: 42, github_login: "acme" },
      orgs: [{ id: 42, github_login: "acme", role: "admin" }],
    };

    const env = {
      BISECT_API_CONTAINER: {
        getByName: vi.fn(() => ({
          fetch: vi.fn(async (req: Request) => {
            if (!req.headers.get("Cookie")) {
              return Response.json({ auth_required: true, authenticated: false, orgs: [] });
            }
            return Response.json(authPayload);
          }),
        })),
      },
      ORG_COORDINATOR: {
        getByName: vi.fn((name: string) => ({
          fetch: vi.fn(async (req: Request) => {
            coordinatorCalls.push({ name, url: req.url });
            return new Response("ok", { status: 200 });
          }),
        })),
      },
    } as unknown as BisectCloudEnv;

    // Unauthenticated -> 401
    const unauth = await worker.fetch(
      new Request("https://cloud.bisect.example.com/api/pulls/stream"),
      env,
      dummyCtx,
    );
    expect(unauth.status).toBe(401);

    // Cross-org eavesdropping attempt (?org_id=999) -> 403 Forbidden
    const crossOrg = await worker.fetch(
      new Request("https://cloud.bisect.example.com/api/pulls/stream?org_id=999", {
        headers: { Cookie: "bisect_session=valid" },
      }),
      env,
      dummyCtx,
    );
    expect(crossOrg.status).toBe(403);
    expect(coordinatorCalls).toHaveLength(0);

    // Authorized org -> routed directly to org:42 coordinator
    const okStream = await worker.fetch(
      new Request("https://cloud.bisect.example.com/api/pulls/stream", {
        headers: { Cookie: "bisect_session=valid" },
      }),
      env,
      dummyCtx,
    );
    expect(okStream.status).toBe(200);
    expect(coordinatorCalls).toEqual([
      { name: "org:42", url: "http://org-coordinator/sse" },
    ]);
  });

  it("routes Next.js /mcp dashboard page to BisectWebContainer while keeping /api/mcp on BisectApiContainer", async () => {
    const apiUrls: string[] = [];
    const webUrls: string[] = [];
    const env = {
      BISECT_API_CONTAINER: {
        getByName: vi.fn(() => ({
          fetch: vi.fn(async (req: Request) => {
            apiUrls.push(req.url);
            return Response.json({ jsonrpc: "2.0", result: { ok: true } });
          }),
        })),
      },
      BISECT_WEB_CONTAINER: {
        getByName: vi.fn(() => ({
          fetch: vi.fn(async (req: Request) => {
            webUrls.push(req.url);
            return new Response("<html>MCP Setup Page</html>", {
              status: 200,
              headers: { "Content-Type": "text/html; charset=utf-8" },
            });
          }),
        })),
      },
    } as unknown as BisectCloudEnv;

    const pageRes = await worker.fetch(
      new Request("https://bisect.example.com/mcp", { method: "GET" }),
      env,
      dummyCtx,
    );
    expect(pageRes.status).toBe(200);
    expect(await pageRes.text()).toContain("MCP Setup Page");
    expect(webUrls).toEqual(["http://bisect-web/mcp"]);
    expect(apiUrls).toHaveLength(0);

    const mcpRes = await worker.fetch(
      new Request("https://bisect.example.com/api/mcp", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list" }),
      }),
      env,
      dummyCtx,
    );
    expect(mcpRes.status).toBe(200);
    expect(apiUrls).toEqual(["http://bisect-api/api/mcp"]);
  });

  it("protects /internal/* routes, strips smuggled secrets, and overwrites spoofed X-Forwarded-* headers", async () => {
    const proxiedHeaders: Headers[] = [];
    const env = {
      BISECT_INTERNAL_DISPATCH_SECRET: "real-secret",
      WEB_ORIGIN: "https://bisect-web.example.com",
      SAAS_DAILY_PRS_PER_SEAT: "20",
      BISECT_API_CONTAINER: {
        getByName: vi.fn(() => ({
          fetch: vi.fn(async (req: Request) => {
            proxiedHeaders.push(req.headers);
            return Response.json({ ok: true });
          }),
        })),
      },
      ORG_COORDINATOR: {
        getByName: vi.fn(() => ({
          fetch: vi.fn(async () => Response.json({ allowed: true, used: 1, limit: 100 })),
        })),
      },
    } as unknown as BisectCloudEnv;

    // Missing internal secret -> 401
    const denied = await worker.fetch(
      new Request("https://cloud.bisect.example.com/internal/org/42/quota", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ paid_seats: 5 }),
      }),
      env,
      dummyCtx,
    );
    expect(denied.status).toBe(401);

    // Valid internal secret -> 200
    const allowed = await worker.fetch(
      new Request("https://cloud.bisect.example.com/internal/org/42/quota", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-Bisect-Internal-Secret": "real-secret",
        },
        body: JSON.stringify({ paid_seats: 5 }),
      }),
      env,
      dummyCtx,
    );
    expect(allowed.status).toBe(200);

    // Unknown /internal/* path returns 404 (never proxied to container or web origin)
    const unknownInternal = await worker.fetch(
      new Request("https://cloud.bisect.example.com/internal/jobs/run", { method: "POST" }),
      env,
      dummyCtx,
    );
    expect(unknownInternal.status).toBe(404);

    // Public /api/* & /webhooks/stripe strip X-Bisect-Internal-Secret and overwrite spoofed X-Forwarded-*
    const apiRes = await worker.fetch(
      new Request("https://cloud.bisect.example.com/webhooks/stripe", {
        method: "POST",
        headers: {
          "X-Bisect-Internal-Secret": "spoofed",
          "X-Forwarded-Host": "evil.attacker.example",
          "X-Forwarded-Proto": "http",
        },
        body: "{}",
      }),
      env,
      dummyCtx,
    );
    expect(apiRes.status).toBe(200);
    expect(proxiedHeaders[0]!.get("X-Bisect-Internal-Secret")).toBeNull();
    expect(proxiedHeaders[0]!.get("X-Forwarded-Host")).toBe("cloud.bisect.example.com");
    expect(proxiedHeaders[0]!.get("X-Forwarded-Proto")).toBe("https");

    // Non-API path proxies to WEB_ORIGIN and overwrites spoofed X-Forwarded-* headers
    const fetchSpy = vi.fn(async (req: Request) => {
      expect(req.url).toBe("https://bisect-web.example.com/onboarding?step=1");
      expect(req.headers.get("X-Bisect-Internal-Secret")).toBeNull();
      expect(req.headers.get("X-Forwarded-Host")).toBe("cloud.bisect.example.com");
      expect(req.headers.get("X-Forwarded-Proto")).toBe("https");
      return new Response("<html>onboarding</html>", { status: 200 });
    });
    vi.stubGlobal("fetch", fetchSpy);

    const webRes = await worker.fetch(
      new Request("https://cloud.bisect.example.com/onboarding?step=1", {
        headers: {
          "X-Bisect-Internal-Secret": "spoofed",
          "X-Forwarded-Host": "phishing.example",
          "X-Forwarded-Proto": "http",
        },
      }),
      env,
      dummyCtx,
    );
    expect(webRes.status).toBe(200);
    expect(fetchSpy).toHaveBeenCalledTimes(1);
  });

  it("serves /healthz, enforces auth on /internal/sandbox/verify (including subdir alias) and /internal/events/publish, and rejects oversized webhooks", async () => {
    const env = {
      BISECT_INTERNAL_DISPATCH_SECRET: "real-secret",
      GITHUB_WEBHOOK_SECRET: "gh_edge_secret",
      BISECT_DEPLOYMENT_MODE: "saas",
      CONTAINER_POOL_SIZE: "4",
      ORG_COORDINATOR: {
        getByName: vi.fn(() => ({
          fetch: vi.fn(async () => Response.json({ deliveredWebSockets: 2, deliveredSse: 0 })),
        })),
      },
      BISECT_API_CONTAINER: { getByName: vi.fn() },
      SANDBOX: { getByName: vi.fn() },
      JOB_QUEUE: { send: vi.fn() },
      MIRROR_R2: { get: vi.fn() },
    } as unknown as BisectCloudEnv;

    const healthRes = await worker.fetch(
      new Request("https://cloud.bisect.example.com/healthz"),
      env,
      dummyCtx,
    );
    expect(healthRes.status).toBe(200);
    expect(await healthRes.json()).toMatchObject({
      status: "ok",
      service: "bisect-cloud",
      deployment_mode: "saas",
      container_pool_size: 4,
      d1Bound: false,
      webContainerBound: false,
      r2Bound: true,
    });

    // Oversized Content-Length on /webhooks/github rejected with 413
    const hugeRes = await worker.fetch(
      new Request("https://cloud.bisect.example.com/webhooks/github", {
        method: "POST",
        headers: {
          "X-GitHub-Event": "push",
          "Content-Length": String(20 * 1024 * 1024),
        },
        body: "{}",
      }),
      env,
      dummyCtx,
    );
    expect(hugeRes.status).toBe(413);

    // /internal/sandbox/verify requires X-Bisect-Internal-Secret and rejects unsafe commands with 400
    const sandboxUnauth = await worker.fetch(
      new Request("https://cloud.bisect.example.com/internal/sandbox/verify", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ job_id: 1, clone_url: "https://github.com/a/b", commands: ["pytest"] }),
      }),
      env,
      dummyCtx,
    );
    expect(sandboxUnauth.status).toBe(401);

    const sandboxBadCmd = await worker.fetch(
      new Request("https://cloud.bisect.example.com/internal/sandbox/verify", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-Bisect-Internal-Secret": "real-secret",
        },
        body: JSON.stringify({
          job_id: 1,
          clone_url: "https://github.com/a/b",
          command: "bash -c id",
        }),
      }),
      env,
      dummyCtx,
    );
    expect(sandboxBadCmd.status).toBe(400);

    // /internal/sandbox/verify parses `subdir` as workDir (traversal rejected as Invalid workDir.)
    const sandboxBadSubdir = await worker.fetch(
      new Request("https://cloud.bisect.example.com/internal/sandbox/verify", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-Bisect-Internal-Secret": "real-secret",
        },
        body: JSON.stringify({
          job_id: 1,
          clone_url: "https://github.com/a/b",
          commands: ["pytest"],
          subdir: "../escape",
        }),
      }),
      env,
      dummyCtx,
    );
    expect(sandboxBadSubdir.status).toBe(400);
    expect(await sandboxBadSubdir.json()).toMatchObject({
      ok: false,
      error: "Invalid workDir.",
    });

    // /internal/events/publish routes authenticated event to OrgCoordinator
    const publishOk = await worker.fetch(
      new Request("https://cloud.bisect.example.com/internal/events/publish", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-Bisect-Internal-Secret": "real-secret",
        },
        body: JSON.stringify({ org_id: 42, event_type: "job.completed", payload: { job_id: 9 } }),
      }),
      env,
      dummyCtx,
    );
    expect(publishOk.status).toBe(200);
    expect(await publishOk.json()).toEqual({ deliveredWebSockets: 2, deliveredSse: 0 });
  });

  it("offloads >96 KB GitHub webhooks to MIRROR_R2 without inlining rawBody, and falls back to container when MIRROR_R2 is absent", async () => {
    const r2Stored = new Map<string, string>();
    const queued: BisectQueueMessage[] = [];
    const directContainerBodies: string[] = [];

    const largeBody = JSON.stringify({
      action: "synchronize",
      commits: [{ message: "a".repeat(110 * 1024) }],
    });
    const sig = await computeGitHubSignature(largeBody, "gh_edge_secret");

    // 1) With MIRROR_R2 available: offloads payload to webhooks/{sanitized}-{ts}.json and enqueues key only.
    const envWithR2 = {
      GITHUB_WEBHOOK_SECRET: "gh_edge_secret",
      BISECT_DEPLOYMENT_MODE: "saas",
      CONTAINER_POOL_SIZE: "4",
      MIRROR_R2: {
        put: vi.fn(async (key: string, value: string) => {
          r2Stored.set(key, value);
        }),
        delete: vi.fn(async (key: string) => {
          r2Stored.delete(key);
        }),
      },
      JOB_QUEUE: {
        send: vi.fn(async (msg: BisectQueueMessage) => {
          queued.push(msg);
        }),
      },
      BISECT_API_CONTAINER: { getByName: vi.fn() },
    } as unknown as BisectCloudEnv;

    const r2Res = await worker.fetch(
      new Request("https://cloud.bisect.example.com/webhooks/github", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-GitHub-Event": "push",
          "X-GitHub-Delivery": "../evil/deliv_99",
          "X-Hub-Signature-256": sig,
        },
        body: largeBody,
      }),
      envWithR2,
      dummyCtx,
    );
    expect(r2Res.status).toBe(202);
    expect(await r2Res.json()).toEqual({
      status: "accepted",
      queued: true,
      offloaded: true,
      event: "push",
      delivery_id: "../evil/deliv_99",
    });
    expect(queued).toHaveLength(1);
    const msg = queued[0]!;
    expect(msg.type).toBe("github_webhook");
    if (msg.type === "github_webhook") {
      expect(msg.rawBody).toBeUndefined();
      expect(msg.rawBodyR2Key).toMatch(/^webhooks\/evil-deliv_99-\d+\.json$/);
      expect(msg.rawBodyR2Key).not.toContain("..");
      expect(r2Stored.get(msg.rawBodyR2Key!)).toBe(largeBody);
    }

    // 2) Without MIRROR_R2: falls back to forwarding directly to BISECT_API_CONTAINER /webhooks/github.
    const queuedFallbackJobs: Array<{ body: BisectQueueMessage }> = [];
    const envNoR2 = {
      GITHUB_WEBHOOK_SECRET: "gh_edge_secret",
      BISECT_DEPLOYMENT_MODE: "saas",
      CONTAINER_POOL_SIZE: "4",
      JOB_QUEUE: {
        send: vi.fn(),
        sendBatch: vi.fn(async (items: Iterable<{ body: BisectQueueMessage }>) => {
          queuedFallbackJobs.push(...Array.from(items));
        }),
      },
      BISECT_API_CONTAINER: {
        getByName: vi.fn(() => ({
          fetch: vi.fn(async (req: Request) => {
            expect(new URL(req.url).pathname).toBe("/webhooks/github");
            expect(req.headers.get("X-GitHub-Event")).toBe("push");
            directContainerBodies.push(await req.text());
            return Response.json({ status: "queued", org_id: 5, enqueued_job_ids: [801] });
          }),
        })),
      },
    } as unknown as BisectCloudEnv;

    const fbRes = await worker.fetch(
      new Request("https://cloud.bisect.example.com/webhooks/github", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-GitHub-Event": "push",
          "X-Hub-Signature-256": sig,
        },
        body: largeBody,
      }),
      envNoR2,
      dummyCtx,
    );
    expect(fbRes.status).toBe(200);
    expect(directContainerBodies).toEqual([largeBody]);
    expect(queuedFallbackJobs.map((j) => j.body)).toEqual([
      expect.objectContaining({ type: "run_job", jobType: "review", jobId: 801, orgId: 5 }),
    ]);
  });

  it("exports ContainerProxy & BisectWebContainer and routes UI traffic to BISECT_WEB_CONTAINER when WEB_ORIGIN is empty", async () => {
    expect(typeof ContainerProxy).toBe("function");
    expect(typeof BisectWebContainer).toBe("function");

    // Verify BisectWebContainer defaults (port 3000, sleepAfter 30m, enableInternet false, pingEndpoint localhost/login)
    const mockWebDoCtx = {
      id: { toString: () => "web-primary" },
      container: { running: false },
      storage: {
        get: vi.fn(async () => undefined),
        put: vi.fn(async () => undefined),
        setAlarm: vi.fn(async () => undefined),
        getAlarm: vi.fn(async () => null),
        kv: { get: vi.fn(() => undefined), put: vi.fn() },
        sql: { exec: vi.fn(() => []) },
      },
      blockConcurrencyWhile: vi.fn(async (fn: () => Promise<void>) => fn()),
    } as unknown as ConstructorParameters<typeof BisectWebContainer>[0];
    const webContainerInstance = new BisectWebContainer(mockWebDoCtx, {} as BisectCloudEnv);
    expect(webContainerInstance.defaultPort).toBe(3000);
    expect(webContainerInstance.sleepAfter).toBe("30m");
    expect(webContainerInstance.enableInternet).toBe(false);
    expect(webContainerInstance.pingEndpoint).toBe("localhost/login");
    expect(webContainerInstance.envVars).toEqual({
      NODE_ENV: "production",
      PORT: "3000",
      HOSTNAME: "0.0.0.0",
    });
    expect(BisectWebContainer.outboundByHost).toBeUndefined();

    const webCalls: Array<{ slot: string; url: string; headers: Headers }> = [];
    const { d1 } = createMockD1Database();
    const env = {
      WEB_ORIGIN: "",
      BISECT_DEPLOYMENT_MODE: "saas",
      CONTAINER_POOL_SIZE: "4",
      DB: d1,
      BISECT_WEB_CONTAINER: {
        getByName: vi.fn((slot: string) => ({
          fetch: vi.fn(async (req: Request) => {
            webCalls.push({ slot, url: req.url, headers: req.headers });
            return new Response("<html>bisect-web</html>", {
              status: 200,
              headers: { "Content-Type": "text/html" },
            });
          }),
        })),
      },
      BISECT_API_CONTAINER: { getByName: vi.fn() },
    } as unknown as BisectCloudEnv;

    // /healthz reports d1Bound: true, webContainerBound: true, r2Bound: false
    const healthRes = await worker.fetch(
      new Request("https://cloud.bisect.example.com/healthz"),
      env,
      dummyCtx,
    );
    expect(healthRes.status).toBe(200);
    expect(await healthRes.json()).toMatchObject({
      d1Bound: true,
      webContainerBound: true,
      r2Bound: false,
      bindings: {
        d1: true,
        web_container: true,
        mirror_r2: false,
      },
    });

    // Non-API route defaults to BISECT_WEB_CONTAINER ("web-primary") preserving path, query, cookies & sanitizing headers
    const uiRes = await worker.fetch(
      new Request("https://cloud.bisect.example.com/pulls?state=open", {
        headers: {
          Cookie: "bisect_session=abc",
          "X-Bisect-Internal-Secret": "spoofed",
          "X-Forwarded-Host": "evil.example",
          "X-Forwarded-Proto": "http",
        },
      }),
      env,
      dummyCtx,
    );
    expect(uiRes.status).toBe(200);
    expect(await uiRes.text()).toBe("<html>bisect-web</html>");
    expect(webCalls).toHaveLength(1);
    expect(webCalls[0]!.slot).toBe("web-primary");
    expect(webCalls[0]!.url).toBe("http://bisect-web/pulls?state=open");
    expect(webCalls[0]!.headers.get("Cookie")).toBe("bisect_session=abc");
    expect(webCalls[0]!.headers.get("X-Bisect-Internal-Secret")).toBeNull();
    expect(webCalls[0]!.headers.get("X-Forwarded-Host")).toBe("cloud.bisect.example.com");
    expect(webCalls[0]!.headers.get("X-Forwarded-Proto")).toBe("https");

    // External callers cannot reach /internal/validate-mermaid on BisectWebContainer (blocked with 404)
    const internalWebRes = await worker.fetch(
      new Request("https://cloud.bisect.example.com/internal/validate-mermaid", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ diagrams: ["flowchart LR\nA-->B"] }),
      }),
      env,
      dummyCtx,
    );
    expect(internalWebRes.status).toBe(404);
    expect(webCalls).toHaveLength(1);

    // Fails closed with 503 if neither WEB_ORIGIN nor BISECT_WEB_CONTAINER is configured
    const unconfiguredRes = await worker.fetch(
      new Request("https://cloud.bisect.example.com/login"),
      { WEB_ORIGIN: "" } as unknown as BisectCloudEnv,
      dummyCtx,
    );
    expect(unconfiguredRes.status).toBe(503);
  });

  it("enforces X-Bisect-Internal-Secret on /internal/d1/query and /internal/d1/batch", async () => {
    const { d1 } = createMockD1Database();
    const env = {
      BISECT_INTERNAL_DISPATCH_SECRET: "d1-secret",
      DB: d1,
    } as unknown as BisectCloudEnv;

    // Missing secret -> 401
    const noSecret = await worker.fetch(
      new Request("https://cloud.bisect.example.com/internal/d1/query", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ sql: "SELECT 1 AS n" }),
      }),
      env,
      dummyCtx,
    );
    expect(noSecret.status).toBe(401);

    // Wrong secret -> 401
    const wrongSecret = await worker.fetch(
      new Request("https://cloud.bisect.example.com/internal/d1/batch", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-Bisect-Internal-Secret": "wrong",
        },
        body: JSON.stringify({ statements: [{ sql: "SELECT 1 AS n" }] }),
      }),
      env,
      dummyCtx,
    );
    expect(wrongSecret.status).toBe(401);

    // Unconfigured secret fails closed -> 401
    const unsetSecret = await worker.fetch(
      new Request("https://cloud.bisect.example.com/internal/d1/query", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-Bisect-Internal-Secret": "d1-secret",
        },
        body: JSON.stringify({ sql: "SELECT 1 AS n" }),
      }),
      { DB: d1 } as unknown as BisectCloudEnv,
      dummyCtx,
    );
    expect(unsetSecret.status).toBe(401);

    // Valid secret -> 200 executing against env.DB
    const okRes = await worker.fetch(
      new Request("https://cloud.bisect.example.com/internal/d1/query", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-Bisect-Internal-Secret": "d1-secret",
        },
        body: JSON.stringify({ sql: "SELECT 42 AS answer" }),
      }),
      env,
      dummyCtx,
    );
    expect(okRes.status).toBe(200);
    expect(await okRes.json()).toEqual({
      ok: true,
      columns: ["answer"],
      rows: [[42]],
      returnsRows: true,
      meta: { changes: 0, lastRowId: null },
    });
  });

  it("intercepts d1, coordinator, sandbox, and web internal hosts via BisectApiContainer.outboundByHost and ContainerProxy", async () => {
    const outbound = BisectApiContainer.outboundByHost;
    expect(outbound).toBeDefined();
    expect(Object.keys(outbound ?? {}).sort()).toEqual([
      "coordinator.bisect.internal",
      "d1.bisect.internal",
      "sandbox.bisect.internal",
      "web.bisect.internal",
    ]);

    const { d1 } = createMockD1Database();
    const coordinatorCalls: Array<{ name: string; url: string; body: unknown }> = [];
    const webContainerCalls: Array<{
      slot: string;
      url: string;
      body: string;
      internalSecret: string | null;
    }> = [];

    const env = {
      BISECT_INTERNAL_DISPATCH_SECRET: "mesh-secret",
      DB: d1,
      ORG_COORDINATOR: {
        getByName: vi.fn((name: string) => ({
          fetch: vi.fn(async (req: Request) => {
            coordinatorCalls.push({
              name,
              url: req.url,
              body: req.method === "POST" ? await req.json() : null,
            });
            return Response.json({ deliveredWebSockets: 1, deliveredSse: 0 });
          }),
        })),
      },
      BISECT_WEB_CONTAINER: {
        getByName: vi.fn((slot: string) => ({
          fetch: vi.fn(async (req: Request) => {
            webContainerCalls.push({
              slot,
              url: req.url,
              body: await req.text(),
              internalSecret: req.headers.get("X-Bisect-Internal-Secret"),
            });
            return Response.json({ results: [{ ok: true }] });
          }),
        })),
      },
    } as unknown as BisectCloudEnv;

    // Exercise REAL ContainerProxy.fetch() to prove static outboundByHost registered in @cloudflare/containers's registry
    const proxyCtx = {
      waitUntil: vi.fn(),
      passThroughOnException: vi.fn(),
      props: {
        className: "BisectApiContainer",
        containerId: "api-router",
        enableInternet: true,
        interceptAll: false,
      },
    } as unknown as ExecutionContext<{
      className: string;
      containerId: string;
      enableInternet: boolean;
      interceptAll: boolean;
    }>;
    const proxy = new ContainerProxy(proxyCtx, env as unknown as Cloudflare.Env);

    // 1. d1.bisect.internal enforces X-Bisect-Internal-Secret when configured and executes D1 queries
    const d1Denied = await proxy.fetch(
      new Request("http://d1.bisect.internal/query", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ sql: "SELECT 1" }),
      }),
    );
    expect(d1Denied.status).toBe(401);

    const d1Ok = await proxy.fetch(
      new Request("http://d1.bisect.internal/query", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-Bisect-Internal-Secret": "mesh-secret",
        },
        body: JSON.stringify({ sql: "SELECT 7 AS lucky" }),
      }),
    );
    expect(d1Ok.status).toBe(200);
    expect(await d1Ok.json()).toMatchObject({
      ok: true,
      columns: ["lucky"],
      rows: [[7]],
      returnsRows: true,
    });

    // 2. coordinator.bisect.internal routes /internal/events/publish and /internal/org/:id/quota
    const coordRes = await proxy.fetch(
      new Request("http://coordinator.bisect.internal/internal/events/publish", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-Bisect-Internal-Secret": "mesh-secret",
        },
        body: JSON.stringify({ org_id: 9, event_type: "review.done", payload: { id: 3 } }),
      }),
    );
    expect(coordRes.status).toBe(200);
    expect(coordinatorCalls).toEqual([
      expect.objectContaining({
        name: "org:9",
        url: "http://org-coordinator/internal/events/publish",
      }),
    ]);

    const orgQuotaRes = await proxy.fetch(
      new Request("http://coordinator.bisect.internal/internal/org/9/quota?limit=40", {
        method: "GET",
        headers: { "X-Bisect-Internal-Secret": "mesh-secret" },
      }),
    );
    expect(orgQuotaRes.status).toBe(200);
    expect(coordinatorCalls[1]).toMatchObject({
      name: "org:9",
      url: "http://org-coordinator/internal/quota/status?limit=40",
    });

    // 3. sandbox.bisect.internal routes POST /internal/sandbox/verify (rejecting unsafe commands with 400)
    const sandboxRes = await proxy.fetch(
      new Request("http://sandbox.bisect.internal/internal/sandbox/verify", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-Bisect-Internal-Secret": "mesh-secret",
        },
        body: JSON.stringify({
          jobId: "1",
          cloneUrl: "https://github.com/acme/repo.git",
          commands: ["bash -c id"],
        }),
      }),
    );
    expect(sandboxRes.status).toBe(400);
    expect(await sandboxRes.json()).toMatchObject({ ok: false, exitCode: 2 });

    // 4. web.bisect.internal enforces X-Bisect-Internal-Secret and forwards it to BISECT_WEB_CONTAINER ("web-primary")
    const mermaidDenied = await proxy.fetch(
      new Request("http://web.bisect.internal/internal/validate-mermaid", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ diagrams: ["flowchart LR\nA-->B"] }),
      }),
    );
    expect(mermaidDenied.status).toBe(401);

    const mermaidRes = await proxy.fetch(
      new Request("http://web.bisect.internal/internal/validate-mermaid", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-Bisect-Internal-Secret": "mesh-secret",
        },
        body: JSON.stringify({ diagrams: ["flowchart LR\nA-->B"] }),
      }),
    );
    expect(mermaidRes.status).toBe(200);
    expect(await mermaidRes.json()).toEqual({ results: [{ ok: true }] });
    expect(webContainerCalls).toEqual([
      {
        slot: "web-primary",
        url: "http://bisect-web/internal/validate-mermaid",
        body: JSON.stringify({ diagrams: ["flowchart LR\nA-->B"] }),
        internalSecret: "mesh-secret",
      },
    ]);
  });
});

describe("wrangler.jsonc structural sanity", () => {
  it("declares valid Cloudflare bindings, SQLite DO migrations, containers, queues, R2, observability, and zero committed secrets", () => {
    const configPath = fileURLToPath(new URL("../wrangler.jsonc", import.meta.url).href);
    const raw = fs.readFileSync(configPath, "utf8");
    const cfg = JSON.parse(stripJsoncComments(raw)) as Record<string, unknown>;

    expect(cfg.name).toBe("bisect-cloud");
    expect(cfg.main).toBe("src/index.ts");
    expect(cfg.compatibility_flags).toContain("nodejs_compat");

    const obs = cfg.observability as {
      enabled: boolean;
      logs: { enabled: boolean };
      traces: { enabled: boolean };
    };
    expect(obs.enabled).toBe(true);
    expect(obs.logs.enabled).toBe(true);
    expect(obs.traces.enabled).toBe(true);

    const d1Databases = cfg.d1_databases as Array<Record<string, unknown>>;
    expect(d1Databases).toEqual(
      expect.arrayContaining([
        expect.objectContaining({
          binding: "DB",
          database_name: "bisect-db",
          migrations_dir: "migrations",
        }),
      ]),
    );

    const containers = cfg.containers as Array<Record<string, unknown>>;
    expect(containers).toHaveLength(3);
    expect(containers).toEqual(
      expect.arrayContaining([
        expect.objectContaining({
          class_name: "BisectApiContainer",
          image: "../api/Dockerfile",
          instance_type: "standard-2",
        }),
        expect.objectContaining({
          class_name: "BisectWebContainer",
          image: "../web/Dockerfile",
          image_build_context: "../web",
          instance_type: "basic",
          max_instances: 5,
        }),
        expect.objectContaining({
          class_name: "Sandbox",
          image: "./Dockerfile.sandbox",
        }),
      ]),
    );

    const doBindings = (cfg.durable_objects as { bindings: Array<Record<string, string>> }).bindings;
    expect(doBindings).toEqual(
      expect.arrayContaining([
        { name: "ORG_COORDINATOR", class_name: "OrgCoordinator" },
        { name: "BISECT_API_CONTAINER", class_name: "BisectApiContainer" },
        { name: "BISECT_WEB_CONTAINER", class_name: "BisectWebContainer" },
        { name: "SANDBOX", class_name: "Sandbox" },
      ]),
    );

    const migrations = cfg.migrations as Array<{ tag: string; new_sqlite_classes: string[] }>;
    expect(migrations).toEqual(
      expect.arrayContaining([
        expect.objectContaining({
          tag: "v1",
          new_sqlite_classes: expect.arrayContaining([
            "OrgCoordinator",
            "BisectApiContainer",
            "Sandbox",
          ]),
        }),
        expect.objectContaining({
          tag: "v2",
          new_sqlite_classes: expect.arrayContaining(["BisectWebContainer"]),
        }),
      ]),
    );

    const queues = cfg.queues as {
      producers: Array<Record<string, unknown>>;
      consumers: Array<Record<string, unknown>>;
    };
    expect(queues.producers).toEqual(
      expect.arrayContaining([{ binding: "JOB_QUEUE", queue: "bisect-jobs" }]),
    );
    expect(queues.consumers).toEqual(
      expect.arrayContaining([
        expect.objectContaining({
          queue: "bisect-jobs",
          max_batch_size: 10,
          max_batch_timeout: 5,
          max_retries: 3,
          dead_letter_queue: "bisect-jobs-dlq",
        }),
      ]),
    );

    const r2 = cfg.r2_buckets as Array<Record<string, string>>;
    expect(r2).toEqual(
      expect.arrayContaining([{ binding: "MIRROR_R2", bucket_name: "bisect-artifacts" }]),
    );

    const vars = cfg.vars as Record<string, string>;
    expect(vars.WEB_ORIGIN).toBe("");
    expect(vars.BISECT_DEPLOYMENT_MODE).toBe("saas");
    expect(vars.BISECT_BILLING_ENABLED).toBe("false");
    expect(vars.BISECT_SAAS_FREE_DAILY_PR_LIMIT).toBe("1000");
    expect(vars.SAAS_DAILY_PRS_PER_SEAT).toBe("20");
    expect(vars.SAAS_MAX_CONCURRENT_JOBS_PER_ORG).toBe("8");
    expect(vars.CONTAINER_POOL_SIZE).toBe("4");

    // Ensure no secret keys leaked into vars.
    for (const forbidden of [
      "BISECT_INTERNAL_DISPATCH_SECRET",
      "GITHUB_WEBHOOK_SECRET",
      "GITHUB_APP_PRIVATE_KEY_PEM",
      "BISECT_STRIPE_SECRET_KEY",
      "BISECT_STRIPE_WEBHOOK_SECRET",
      "DATABASE_URL",
      "BISECT_ENCRYPTION_KEYS",
      "BISECT_SESSION_SECRET",
    ]) {
      expect(forbidden in vars).toBe(false);
    }
  });

  it("validates wrangler.selfhost.jsonc defaults to free self_hosted API-only mode with zero secrets", () => {
    const selfhostPath = fileURLToPath(new URL("../wrangler.selfhost.jsonc", import.meta.url).href);
    const raw = fs.readFileSync(selfhostPath, "utf8");
    const cfg = JSON.parse(stripJsoncComments(raw)) as Record<string, unknown>;
    const vars = cfg.vars as Record<string, string>;
    expect(vars.BISECT_DEPLOYMENT_MODE).toBe("self_hosted");
    expect(vars.BISECT_BILLING_ENABLED).toBe("false");
    expect(vars.BISECT_BACKEND).toBe("gemini-api");

    const containers = cfg.containers as Array<Record<string, unknown>>;
    const apiContainer = containers.find((c) => c.class_name === "BisectApiContainer");
    expect(apiContainer).toBeDefined();
  });

  it("forwards self_hosted GitHub webhooks directly to BisectApiContainer when webhook secret lives in D1", async () => {
    const forwardedUrls: string[] = [];
    const sentBatches: unknown[] = [];

    const env = {
      BISECT_DEPLOYMENT_MODE: "self_hosted",
      GITHUB_WEBHOOK_SECRET: undefined,
      CONTAINER_POOL_SIZE: "2",
      BISECT_API_CONTAINER: {
        getByName: () => ({
          fetch: async (req: Request) => {
            forwardedUrls.push(req.url);
            return Response.json({ status: "ok", org_id: 3, enqueued_job_ids: [42] });
          },
        }),
      },
      JOB_QUEUE: {
        send: async () => undefined,
        sendBatch: async (msgs: unknown[]) => {
          sentBatches.push(...msgs);
        },
      },
    } as unknown as BisectCloudEnv;

    const req = new Request("https://bisect.example.com/webhooks/github", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-GitHub-Event": "pull_request",
        "X-GitHub-Delivery": "deliv-selfhost-1",
        "X-Hub-Signature-256": "sha256=deadbeef",
      },
      body: JSON.stringify({ action: "opened" }),
    });

    const res = await worker.fetch(req, env, {} as ExecutionContext);
    expect(res.status).toBe(200);
    expect(forwardedUrls).toEqual(["http://bisect-api/webhooks/github"]);
    expect(sentBatches).toHaveLength(1);
    expect(sentBatches[0]).toMatchObject({
      body: { type: "run_job", jobType: "review", jobId: 42, orgId: 3 },
    });

    // Missing X-Hub-Signature-256 fast-fails with 401 at the edge without waking the container.
    forwardedUrls.length = 0;
    const unsignedReq = new Request("https://bisect.example.com/webhooks/github", {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-GitHub-Event": "pull_request" },
      body: JSON.stringify({ action: "opened" }),
    });
    const unsignedRes = await worker.fetch(unsignedReq, env, {} as ExecutionContext);
    expect(unsignedRes.status).toBe(401);
    expect(forwardedUrls).toHaveLength(0);
  });

  it("defaults BISECT_BILLING_ENABLED=false and forwards BISECT_SETUP_TOKEN and GITHUB_APP_SLUG in buildApiContainerEnvVars", () => {
    const defaultEnvVars = buildApiContainerEnvVars({
      BISECT_DEPLOYMENT_MODE: "saas",
    });
    expect(defaultEnvVars.BISECT_SAAS_FREE_DAILY_PR_LIMIT).toBe("1000");

    const envVars = buildApiContainerEnvVars({
      BISECT_DEPLOYMENT_MODE: "self_hosted",
      BISECT_SETUP_TOKEN: "setup-secret-123",
      BISECT_SAAS_FREE_DAILY_PR_LIMIT: "150",
      GITHUB_APP_SLUG: "bisect-cloud",
    });
    expect(envVars.BISECT_BILLING_ENABLED).toBe("false");
    expect(envVars.BISECT_SETUP_TOKEN).toBe("setup-secret-123");
    expect(envVars.BISECT_SAAS_FREE_DAILY_PR_LIMIT).toBe("150");
    expect(envVars.GITHUB_APP_SLUG).toBe("bisect-cloud");
  });

  it("falls back to BISECT_SAAS_FREE_DAILY_PR_LIMIT (default 1000) on /internal/org/:id/quota when billing is disabled", async () => {
    const coordinatorPayloads: Array<Record<string, unknown>> = [];
    const env = {
      BISECT_INTERNAL_DISPATCH_SECRET: "real-secret",
      BISECT_BILLING_ENABLED: "false",
      SAAS_DAILY_PRS_PER_SEAT: "20",
      ORG_COORDINATOR: {
        getByName: vi.fn(() => ({
          fetch: vi.fn(async (req: Request) => {
            coordinatorPayloads.push((await req.json()) as Record<string, unknown>);
            return Response.json({ allowed: true, used: 1, limit: 1000 });
          }),
        })),
      },
    } as unknown as BisectCloudEnv;

    const res = await worker.fetch(
      new Request("https://cloud.bisect.example.com/internal/org/42/quota", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-Bisect-Internal-Secret": "real-secret",
        },
        body: JSON.stringify({}),
      }),
      env,
      {} as ExecutionContext,
    );
    expect(res.status).toBe(200);
    expect(coordinatorPayloads).toEqual([{ limit: 1000, increment: 1, nowMs: undefined }]);
  });

  it("restarts running containers once when envVars fingerprint changes and retries on destroy failure", async () => {
    const store = new Map<string, unknown>();
    const storage = {
      get: async <T = unknown>(key: string) => store.get(key) as T | undefined,
      put: async <T = unknown>(key: string, value: T) => {
        store.set(key, value);
      },
    };

    // Fingerprint is key-order invariant and sensitive to value changes.
    const fpA = await computeEnvVarsFingerprint({ B: "2", A: "1" });
    const fpB = await computeEnvVarsFingerprint({ A: "1", B: "2" });
    const fpC = await computeEnvVarsFingerprint({ A: "1", B: "3" });
    expect(fpA).toBe(fpB);
    expect(fpA).not.toBe(fpC);

    // 1. Running container with no stored fingerprint restarts once and persists digest.
    let running = true;
    const destroy = vi.fn(async () => {
      running = false;
    });
    const first = await syncContainerEnvVars({
      storage,
      isRunning: () => running,
      destroy,
      envVars: { BISECT_SAAS_FREE_DAILY_PR_LIMIT: "1000" },
      containerName: "bisect_api_container",
    });
    expect(first.restarted).toBe(true);
    expect(destroy).toHaveBeenCalledTimes(1);
    expect(store.get(CONTAINER_ENV_FINGERPRINT_KEY)).toBe(first.fingerprint);

    // 2. Subsequent call with unchanged envVars is a no-op even if container is running again.
    running = true;
    const second = await syncContainerEnvVars({
      storage,
      isRunning: () => running,
      destroy,
      envVars: { BISECT_SAAS_FREE_DAILY_PR_LIMIT: "1000" },
      containerName: "bisect_api_container",
    });
    expect(second.restarted).toBe(false);
    expect(destroy).toHaveBeenCalledTimes(1);

    // 3. Failed destroy does NOT persist the new fingerprint so the next call retries.
    const failingDestroy = vi.fn(async () => {
      throw new Error("transient destroy error");
    });
    await expect(
      syncContainerEnvVars({
        storage,
        isRunning: () => true,
        destroy: failingDestroy,
        envVars: { BISECT_SAAS_FREE_DAILY_PR_LIMIT: "2000" },
        containerName: "bisect_api_container",
      }),
    ).rejects.toThrow("transient destroy error");
    expect(store.get(CONTAINER_ENV_FINGERPRINT_KEY)).toBe(first.fingerprint);

    // 4. Stopped container records the new fingerprint without calling destroy.
    const idleDestroy = vi.fn(async () => undefined);
    const fourth = await syncContainerEnvVars({
      storage,
      isRunning: () => false,
      destroy: idleDestroy,
      envVars: { BISECT_SAAS_FREE_DAILY_PR_LIMIT: "2000" },
      containerName: "bisect_api_container",
    });
    expect(fourth.restarted).toBe(false);
    expect(idleDestroy).not.toHaveBeenCalled();
    expect(store.get(CONTAINER_ENV_FINGERPRINT_KEY)).toBe(fourth.fingerprint);

    // 5. Delayed stop after destroy() polls until isRunning() flips false before persisting.
    let remainingRunningChecks = 2;
    const delayedDestroy = vi.fn(async () => undefined);
    const fifth = await syncContainerEnvVars({
      storage,
      isRunning: () => {
        if (remainingRunningChecks > 0) {
          remainingRunningChecks -= 1;
          return true;
        }
        return false;
      },
      destroy: delayedDestroy,
      envVars: { BISECT_SAAS_FREE_DAILY_PR_LIMIT: "3000" },
      containerName: "bisect_api_container",
      stopWaitTimeoutMs: 500,
      stopPollIntervalMs: 10,
    });
    expect(fifth.restarted).toBe(true);
    expect(delayedDestroy).toHaveBeenCalledTimes(1);
    expect(store.get(CONTAINER_ENV_FINGERPRINT_KEY)).toBe(fifth.fingerprint);

    // 6. If container stays running past stopWaitTimeoutMs, throw and keep prior fingerprint.
    const stuckDestroy = vi.fn(async () => undefined);
    await expect(
      syncContainerEnvVars({
        storage,
        isRunning: () => true,
        destroy: stuckDestroy,
        envVars: { BISECT_SAAS_FREE_DAILY_PR_LIMIT: "4000" },
        containerName: "bisect_api_container",
        stopWaitTimeoutMs: 30,
        stopPollIntervalMs: 10,
      }),
    ).rejects.toThrow("remained running after destroy()");
    expect(store.get(CONTAINER_ENV_FINGERPRINT_KEY)).toBe(fifth.fingerprint);
  });

  it("supports HEAD /healthz, edge-caches immutable /_next/static/* assets with cookies stripped, and authenticates /api/pulls/stream at edge via signed cookie + D1", async () => {
    const { d1 } = createMockD1Database();

    // 1. HEAD /healthz returns 200 with empty body (not 500)
    const headHealthEnv = {
      BISECT_DEPLOYMENT_MODE: "saas",
      CONTAINER_POOL_SIZE: "4",
      DB: d1,
      BISECT_API_CONTAINER: { getByName: vi.fn() },
    } as unknown as BisectCloudEnv;
    const headRes = await worker.fetch(
      new Request("https://bisect.example.com/healthz", { method: "HEAD" }),
      headHealthEnv,
      {} as ExecutionContext,
    );
    expect(headRes.status).toBe(200);
    expect(await headRes.text()).toBe("");

    // 2. caches.default edge caching on /_next/static/* strips Cookie/Authorization & serves HIT without container call
    const cacheMap = new Map<string, Response>();
    const fakeCache = {
      match: vi.fn(async (req: Request) => {
        const hit = cacheMap.get(req.url);
        return hit ? hit.clone() : undefined;
      }),
      put: vi.fn(async (req: Request, res: Response) => {
        cacheMap.set(req.url, res.clone());
      }),
    };
    const origCaches = (globalThis as unknown as { caches?: unknown }).caches;
    (globalThis as unknown as { caches: unknown }).caches = { default: fakeCache };

    const seenWebHeaders: Headers[] = [];
    const webEnv = {
      WEB_ORIGIN: "",
      BISECT_DEPLOYMENT_MODE: "saas",
      CONTAINER_POOL_SIZE: "4",
      DB: d1,
      BISECT_WEB_CONTAINER: {
        getByName: vi.fn(() => ({
          fetch: vi.fn(async (req: Request) => {
            seenWebHeaders.push(new Headers(req.headers));
            return new Response("console.log('chunk');", {
              status: 200,
              headers: {
                "Content-Type": "application/javascript",
                "Set-Cookie": "should_not_cache=1",
                "Cache-Control": "public, max-age=0",
              },
            });
          }),
        })),
      },
    } as unknown as BisectCloudEnv;
    const waitUntilPromises: Array<Promise<unknown>> = [];
    const ctx = {
      waitUntil: (p: Promise<unknown>) => {
        waitUntilPromises.push(p);
      },
    } as unknown as ExecutionContext;

    try {
      const staticUrl = "https://bisect.example.com/_next/static/chunks/main-abc123.js";
      const r1 = await worker.fetch(
        new Request(staticUrl, {
          headers: { Cookie: "bisect_session=secret", Authorization: "Bearer tok" },
        }),
        webEnv,
        ctx,
      );
      await Promise.all(waitUntilPromises);
      expect(r1.status).toBe(200);
      expect(r1.headers.get("Cache-Control")).toBe("public, max-age=31536000, immutable");
      expect(r1.headers.get("Set-Cookie")).toBeNull();
      expect(seenWebHeaders).toHaveLength(1);
      expect(seenWebHeaders[0]!.get("Cookie")).toBeNull();
      expect(seenWebHeaders[0]!.get("Authorization")).toBeNull();

      // Second request hits edge cache with zero container invocations.
      const r2 = await worker.fetch(new Request(staticUrl), webEnv, ctx);
      expect(r2.status).toBe(200);
      expect(await r2.text()).toBe("console.log('chunk');");
      expect(seenWebHeaders).toHaveLength(1);
    } finally {
      (globalThis as unknown as { caches?: unknown }).caches = origCaches;
    }

    // 3. Fast edge cookie + D1 auth for /api/pulls/stream requires a fresh (<60s) live
    //    /api/auth/me verification first (preventing removed org members from bypassing revocation),
    //    then serves subsequent stream connects from D1 without extra /api/auth/me calls,
    //    and evicts immediately on /api/auth/logout.
    const secret = "edge-stream-test-secret-0123456789";
    const payloadJson = JSON.stringify({
      login: "alice",
      active_org_id: 7,
      exp: Math.floor(Date.now() / 1000) + 3600,
    });
    const encoded = Buffer.from(payloadJson, "utf8").toString("base64url");
    const hmacKey = await crypto.subtle.importKey(
      "raw",
      new TextEncoder().encode(secret),
      { name: "HMAC", hash: "SHA-256" },
      false,
      ["sign"],
    );
    const sigBytes = new Uint8Array(
      await crypto.subtle.sign("HMAC", hmacKey, new TextEncoder().encode(encoded)),
    );
    const sig = Buffer.from(sigBytes).toString("base64url");
    const signedCookie = `bisect_session=${encoded}.${sig}`;

    const seenStreamSql: string[] = [];
    const apiContainerFetch = vi.fn(async (req: Request) => {
      const p = new URL(req.url).pathname;
      if (p === "/api/auth/me") {
        return new Response(
          JSON.stringify({
            auth_required: true,
            authenticated: true,
            active_org: { id: 7, github_login: "acme" },
            orgs: [{ id: 7, github_login: "acme" }],
          }),
          {
            status: 200,
            headers: {
              "Content-Type": "application/json",
              "X-Bisect-Resolved-Org": "7",
            },
          },
        );
      }
      if (p === "/api/auth/logout") {
        return Response.json({ ok: true });
      }
      return new Response("unexpected", { status: 500 });
    });
    const coordinatorSlots: string[] = [];
    const streamDb = {
      prepare: vi.fn((sql: string) => {
        seenStreamSql.push(sql);
        return {
          bind: vi.fn((orgId: number, login: string) => ({
            first: vi.fn(async () => (orgId === 7 && login === "alice" ? { id: 7 } : null)),
          })),
        };
      }),
    } as unknown as D1Database;

    const streamEnv = {
      BISECT_DEPLOYMENT_MODE: "saas",
      BISECT_SESSION_SECRET: secret,
      CONTAINER_POOL_SIZE: "4",
      DB: streamDb,
      BISECT_API_CONTAINER: { getByName: vi.fn(() => ({ fetch: apiContainerFetch })) },
      ORG_COORDINATOR: {
        getByName: vi.fn((slot: string) => {
          coordinatorSlots.push(slot);
          return {
            fetch: vi.fn(async () => new Response("data: ok\n\n", { status: 200 })),
          };
        }),
      },
    } as unknown as BisectCloudEnv;

    // 3a. Cold isolate (no recent /api/auth/me): falls back to /api/auth/me for live GitHub check.
    const streamResCold = await worker.fetch(
      new Request("https://bisect.example.com/api/pulls/stream", {
        headers: { Cookie: signedCookie },
      }),
      streamEnv,
      {} as ExecutionContext,
    );
    expect(streamResCold.status).toBe(200);
    expect(coordinatorSlots).toEqual(["org:7"]);
    expect(apiContainerFetch).toHaveBeenCalledTimes(1);

    // 3b. Subsequent stream connect within 60s hits edge D1 fast-path with 0 extra /api/auth/me calls
    //     and requires `installation_status = 'active'`.
    const streamResWarm = await worker.fetch(
      new Request("https://bisect.example.com/api/pulls/stream", {
        headers: { Cookie: signedCookie },
      }),
      streamEnv,
      {} as ExecutionContext,
    );
    expect(streamResWarm.status).toBe(200);
    expect(coordinatorSlots).toEqual(["org:7", "org:7"]);
    expect(apiContainerFetch).toHaveBeenCalledTimes(1);
    expect(seenStreamSql.some((s) => s.includes("= 'active'"))).toBe(true);

    // 3c. Logout evicts edge verification cache -> next stream connect must re-verify via /api/auth/me.
    await worker.fetch(
      new Request("https://bisect.example.com/api/auth/logout", {
        method: "POST",
        headers: { Cookie: signedCookie },
      }),
      streamEnv,
      {} as ExecutionContext,
    );
    expect(apiContainerFetch).toHaveBeenCalledTimes(2);
    const streamResPostLogout = await worker.fetch(
      new Request("https://bisect.example.com/api/pulls/stream", {
        headers: { Cookie: signedCookie },
      }),
      streamEnv,
      {} as ExecutionContext,
    );
    expect(streamResPostLogout.status).toBe(200);
    expect(apiContainerFetch).toHaveBeenCalledTimes(3);

    // 3d. Self-hosted mode also requires `u.is_org_member = 1` in edge D1 SQL.
    seenStreamSql.length = 0;
    const selfHostedStreamRes = await worker.fetch(
      new Request("https://bisect.example.com/api/pulls/stream", {
        headers: { Cookie: signedCookie },
      }),
      { ...streamEnv, BISECT_DEPLOYMENT_MODE: "self_hosted" } as unknown as BisectCloudEnv,
      {} as ExecutionContext,
    );
    expect(selfHostedStreamRes.status).toBe(200);
    expect(seenStreamSql.some((s) => s.includes("u.is_org_member = 1"))).toBe(true);
  });

  it("edge-caches static Next.js HTML shells keyed by CF_VERSION_METADATA.id and strictly bypasses RSC requests", async () => {
    const cacheMap = new Map<string, Response>();
    const fakeCache = {
      match: vi.fn(async (req: Request) => {
        const hit = cacheMap.get(req.url);
        return hit ? hit.clone() : undefined;
      }),
      put: vi.fn(async (req: Request, res: Response) => {
        cacheMap.set(req.url, res.clone());
      }),
    };
    const origCaches = (globalThis as unknown as { caches?: unknown }).caches;
    (globalThis as unknown as { caches: unknown }).caches = { default: fakeCache };

    const seenWebRequests: Array<{ url: string; headers: Headers }> = [];
    const makeWebEnv = (versionId: string) =>
      ({
        WEB_ORIGIN: "",
        BISECT_DEPLOYMENT_MODE: "saas",
        CONTAINER_POOL_SIZE: "4",
        CF_VERSION_METADATA: { id: versionId },
        BISECT_WEB_CONTAINER: {
          getByName: vi.fn(() => ({
            fetch: vi.fn(async (req: Request) => {
              seenWebRequests.push({ url: req.url, headers: new Headers(req.headers) });
              if (req.headers.has("RSC") || new URL(req.url).searchParams.has("_rsc")) {
                return new Response("0:[\"$\",\"div\",null,{}]\n", {
                  status: 200,
                  headers: { "Content-Type": "text/x-component" },
                });
              }
              return new Response(`<html><body>Analytics ${versionId}</body></html>`, {
                status: 200,
                headers: {
                  "Content-Type": "text/html; charset=utf-8",
                  "Set-Cookie": "leak_me=1",
                  "Cache-Control": "private, no-cache",
                  Vary: "RSC, Next-Router-State-Tree",
                },
              });
            }),
          })),
        },
      }) as unknown as BisectCloudEnv;

    const waitUntilPromises: Array<Promise<unknown>> = [];
    const ctx = {
      waitUntil: (p: Promise<unknown>) => {
        waitUntilPromises.push(p);
      },
    } as unknown as ExecutionContext;

    try {
      const envV1 = makeWebEnv("ver-1");

      // 1. First HTML request misses edge cache, strips Cookie/Authorization & query params, stores in caches.default.
      const r1 = await worker.fetch(
        new Request("https://bisect.example.com/analytics?days=30&repo=bisect", {
          headers: {
            Accept: "text/html,application/xhtml+xml",
            Cookie: "bisect_session=secret",
            Authorization: "Bearer secret-token",
          },
        }),
        envV1,
        ctx,
      );
      await Promise.all(waitUntilPromises);
      expect(r1.status).toBe(200);
      expect(r1.headers.get("X-Bisect-Edge-Html-Cache")).toBe("MISS");
      expect(r1.headers.get("Cache-Control")).toBe("public, max-age=0, must-revalidate");
      expect(r1.headers.get("Set-Cookie")).toBeNull();
      expect(r1.headers.get("Vary")).toContain("RSC");
      expect(await r1.text()).toContain("Analytics ver-1");
      expect(seenWebRequests).toHaveLength(1);
      expect(seenWebRequests[0]!.url).toBe("http://bisect-web/analytics");
      expect(seenWebRequests[0]!.headers.get("Cookie")).toBeNull();
      expect(seenWebRequests[0]!.headers.get("Authorization")).toBeNull();

      // 2. Repeat HTML request with different query string hits edge cache with zero container call.
      const r2 = await worker.fetch(
        new Request("https://bisect.example.com/analytics?days=7", {
          headers: { Accept: "text/html" },
        }),
        envV1,
        ctx,
      );
      expect(r2.status).toBe(200);
      expect(r2.headers.get("X-Bisect-Edge-Html-Cache")).toBe("HIT");
      expect(r2.headers.get("Cache-Control")).toBe("public, max-age=0, must-revalidate");
      expect(await r2.text()).toContain("Analytics ver-1");
      expect(seenWebRequests).toHaveLength(1);

      // 3. RSC navigation requests (RSC header or _rsc param) NEVER hit or poison the HTML cache.
      const rsc1 = await worker.fetch(
        new Request("https://bisect.example.com/analytics?_rsc=abc123", {
          headers: { RSC: "1", Accept: "text/x-component", Cookie: "bisect_session=secret" },
        }),
        envV1,
        ctx,
      );
      expect(rsc1.status).toBe(200);
      expect(rsc1.headers.get("X-Bisect-Edge-Html-Cache")).toBeNull();
      expect(rsc1.headers.get("Content-Type")).toBe("text/x-component");
      expect(seenWebRequests).toHaveLength(2);
      expect(seenWebRequests[1]!.url).toBe("http://bisect-web/analytics?_rsc=abc123");

      // 4. Deploy version bump (ver-2) automatically busts edge cache and fetches fresh HTML.
      const r3 = await worker.fetch(
        new Request("https://bisect.example.com/analytics", {
          headers: { Accept: "text/html" },
        }),
        makeWebEnv("ver-2"),
        ctx,
      );
      await Promise.all(waitUntilPromises);
      expect(r3.status).toBe(200);
      expect(r3.headers.get("X-Bisect-Edge-Html-Cache")).toBe("MISS");
      expect(await r3.text()).toContain("Analytics ver-2");
      expect(seenWebRequests).toHaveLength(3);

      // 5. External WEB_ORIGIN bypasses Worker-version-keyed HTML caching so external deploys never serve stale chunk hashes.
      const origFetch = globalThis.fetch;
      const extFetch = vi.fn(async () =>
        new Response("<html><body>External Origin</body></html>", {
          status: 200,
          headers: { "Content-Type": "text/html; charset=utf-8" },
        }),
      );
      globalThis.fetch = extFetch as unknown as typeof fetch;
      try {
        const extRes = await worker.fetch(
          new Request("https://bisect.example.com/analytics", {
            headers: { Accept: "text/html" },
          }),
          {
            ...makeWebEnv("ver-2"),
            WEB_ORIGIN: "https://web.external.example.com",
          } as unknown as BisectCloudEnv,
          ctx,
        );
        expect(extRes.status).toBe(200);
        expect(extRes.headers.get("X-Bisect-Edge-Html-Cache")).toBeNull();
        expect(await extRes.text()).toContain("External Origin");
        expect(extFetch).toHaveBeenCalledTimes(1);
      } finally {
        globalThis.fetch = origFetch;
      }
    } finally {
      (globalThis as unknown as { caches?: unknown }).caches = origCaches;
    }
  });

  it("blocks protocol-relative SSRF / open-proxy paths when WEB_ORIGIN or BISECT_WEB_CONTAINER is configured", async () => {
    const origFetch = globalThis.fetch;
    const fetchSpy = vi.fn(async () => new Response("upstream", { status: 200 }));
    const webContainerFetch = vi.fn(async () => new Response("web-container", { status: 200 }));
    globalThis.fetch = fetchSpy as unknown as typeof fetch;

    try {
      const extEnv = {
        WEB_ORIGIN: "https://web.internal.example",
        BISECT_DEPLOYMENT_MODE: "saas",
        CONTAINER_POOL_SIZE: "4",
      } as unknown as BisectCloudEnv;

      const containerEnv = {
        WEB_ORIGIN: "",
        BISECT_DEPLOYMENT_MODE: "saas",
        CONTAINER_POOL_SIZE: "4",
        BISECT_WEB_CONTAINER: {
          getByName: vi.fn(() => ({ fetch: webContainerFetch })),
        },
      } as unknown as BisectCloudEnv;

      for (const maliciousUrl of [
        "https://cloud.bisect.example.com//169.254.169.254/latest/meta-data/",
        "https://cloud.bisect.example.com///evil.example.com/steal",
        "https://cloud.bisect.example.com/\\evil.example.com/steal",
        "https://cloud.bisect.example.com//internal/validate-mermaid",
      ]) {
        const resExt = await worker.fetch(new Request(maliciousUrl), extEnv, dummyCtx);
        expect([400, 404]).toContain(resExt.status);

        const resContainer = await worker.fetch(
          new Request(maliciousUrl),
          containerEnv,
          dummyCtx,
        );
        expect([400, 404]).toContain(resContainer.status);
      }

      expect(fetchSpy).not.toHaveBeenCalled();
      expect(webContainerFetch).not.toHaveBeenCalled();
    } finally {
      globalThis.fetch = origFetch;
    }
  });
});
