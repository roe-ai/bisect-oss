import { verifyInternalSecret } from "./crypto";
import { runSandboxVerification } from "./sandbox-runner";
import {
  parsePositiveInt,
  type BisectCloudEnv,
  type BisectJobType,
  type SandboxVerifyRequest,
} from "./types";

const VALID_ENQUEUE_JOB_TYPES = new Set<BisectJobType>([
  "review",
  "kb_refresh",
  "audit",
  "autofix",
]);

export const INTERNAL_ORG_ROUTE_RE = /^\/internal\/org\/(\d+)\/(schedule|quota)$/;

export interface InternalAuthOptions {
  /**
   * When `true` (default for external Worker routes), fails closed with `401`
   * even if `BISECT_INTERNAL_DISPATCH_SECRET` is unset.
   * When `false` (for in-process container `outboundByHost` loopback), verifies
   * the secret whenever `BISECT_INTERNAL_DISPATCH_SECRET` is configured.
   */
  requireSecret?: boolean;
}

export async function verifyInternalAuth(
  request: Request,
  env: BisectCloudEnv,
  options?: InternalAuthOptions,
): Promise<boolean> {
  const requireSecret = options?.requireSecret ?? true;
  const configuredSecret = env.BISECT_INTERNAL_DISPATCH_SECRET?.trim() ?? "";
  if (!requireSecret && !configuredSecret) {
    return true;
  }
  return verifyInternalSecret(request, env.BISECT_INTERNAL_DISPATCH_SECRET);
}

export async function handleInternalPublishEvent(
  request: Request,
  env: BisectCloudEnv,
  authOptions?: InternalAuthOptions,
): Promise<Response> {
  if (!(await verifyInternalAuth(request, env, authOptions))) {
    return Response.json({ error: "Unauthorized" }, { status: 401 });
  }

  let body: Record<string, unknown>;
  try {
    const parsed: unknown = await request.json();
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
      return Response.json({ error: "Invalid JSON payload" }, { status: 400 });
    }
    body = parsed as Record<string, unknown>;
  } catch {
    return Response.json({ error: "Invalid JSON payload" }, { status: 400 });
  }

  const orgId = Number(body.orgId ?? body.org_id);
  if (!Number.isInteger(orgId) || orgId < 1) {
    return Response.json({ error: "Invalid orgId" }, { status: 400 });
  }

  const coordinator = env.ORG_COORDINATOR.getByName(`org:${orgId}`);
  return coordinator.fetch(
    new Request("http://org-coordinator/internal/events/publish", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        orgId,
        eventType: body.eventType ?? body.event_type ?? "update",
        payload: body.payload ?? {},
        timestamp: body.timestamp ?? new Date().toISOString(),
      }),
    }),
  );
}

export async function handleInternalSandboxVerify(
  request: Request,
  env: BisectCloudEnv,
  authOptions?: InternalAuthOptions,
): Promise<Response> {
  if (!(await verifyInternalAuth(request, env, authOptions))) {
    return Response.json({ error: "Unauthorized" }, { status: 401 });
  }

  let body: Record<string, unknown>;
  try {
    const parsed: unknown = await request.json();
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
      return Response.json({ error: "Invalid JSON payload" }, { status: 400 });
    }
    body = parsed as Record<string, unknown>;
  } catch {
    return Response.json({ error: "Invalid JSON payload" }, { status: 400 });
  }

  const rawCommands = body.commands ?? (typeof body.command === "string" ? [body.command] : []);
  const sandboxReq: SandboxVerifyRequest = {
    jobId: (body.jobId ?? body.job_id ?? "") as string | number,
    cloneUrl: (body.cloneUrl ?? body.clone_url) as string | undefined,
    cloneToken: (body.cloneToken ?? body.clone_token) as string | undefined,
    r2MirrorKey: (body.r2MirrorKey ?? body.r2_mirror_key) as string | undefined,
    baseRef: (body.baseRef ?? body.base_ref) as string | undefined,
    patchDiff: (body.patchDiff ?? body.patch_diff) as string | undefined,
    commands: Array.isArray(rawCommands) ? (rawCommands as string[]) : [],
    timeoutSeconds:
      body.timeoutSeconds !== undefined || body.timeout_seconds !== undefined
        ? Number(body.timeoutSeconds ?? body.timeout_seconds)
        : undefined,
    workDir: (body.workDir ?? body.work_dir ?? body.subdir) as string | undefined,
  };

  const result = await runSandboxVerification(sandboxReq, env);
  const status = !result.ok && result.exitCode === 2 ? 400 : 200;
  return Response.json(result, { status });
}

export async function handleInternalOrgRoute(
  request: Request,
  orgId: number,
  action: "schedule" | "quota",
  url: URL,
  env: BisectCloudEnv,
  authOptions?: InternalAuthOptions,
): Promise<Response> {
  if (!(await verifyInternalAuth(request, env, authOptions))) {
    return Response.json({ error: "Unauthorized" }, { status: 401 });
  }

  const coordinator = env.ORG_COORDINATOR.getByName(`org:${orgId}`);

  if (action === "quota" && request.method === "GET") {
    const limit = url.searchParams.get("limit") ?? "";
    const qs = limit ? `?limit=${encodeURIComponent(limit)}` : "";
    return coordinator.fetch(new Request(`http://org-coordinator/internal/quota/status${qs}`));
  }

  if (request.method !== "POST") {
    return Response.json({ error: "Method not allowed" }, { status: 405 });
  }

  let body: Record<string, unknown>;
  try {
    const parsed: unknown = await request.json();
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
      return Response.json({ error: "Invalid JSON payload" }, { status: 400 });
    }
    body = parsed as Record<string, unknown>;
  } catch {
    return Response.json({ error: "Invalid JSON payload" }, { status: 400 });
  }

  if (action === "schedule") {
    return coordinator.fetch(
      new Request("http://org-coordinator/internal/schedule", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ ...body, orgId }),
      }),
    );
  }

  // Quota check-and-increment: accept explicit `limit`, derive from `paid_seats`/`paidSeats`,
  // or fall back to the free-mode fair-use daily PR cap when billing is disabled.
  const billingEnabled = env.BISECT_BILLING_ENABLED?.trim().toLowerCase() === "true";
  const perSeat = parsePositiveInt(env.SAAS_DAILY_PRS_PER_SEAT, 20);
  const freeDailyLimit = parsePositiveInt(env.BISECT_SAAS_FREE_DAILY_PR_LIMIT, 1000);
  const rawSeats = body.paidSeats ?? body.paid_seats;
  const resolvedLimit =
    body.limit !== undefined
      ? Number(body.limit)
      : rawSeats !== undefined
        ? Math.max(1, Number(rawSeats)) * perSeat
        : billingEnabled
          ? perSeat
          : freeDailyLimit;

  return coordinator.fetch(
    new Request("http://org-coordinator/internal/quota/check-and-increment", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        limit: resolvedLimit,
        increment: body.increment === undefined ? 1 : Number(body.increment),
        nowMs: body.nowMs,
      }),
    }),
  );
}

export async function handleInternalEnqueueJob(
  request: Request,
  env: BisectCloudEnv,
  authOptions?: InternalAuthOptions,
): Promise<Response> {
  if (!(await verifyInternalAuth(request, env, authOptions))) {
    return Response.json({ error: "Unauthorized" }, { status: 401 });
  }

  let body: Record<string, unknown>;
  try {
    const parsed: unknown = await request.json();
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
      return Response.json({ error: "Invalid JSON payload" }, { status: 400 });
    }
    body = parsed as Record<string, unknown>;
  } catch {
    return Response.json({ error: "Invalid JSON payload" }, { status: 400 });
  }

  const rawType = String(body.jobType ?? body.job_type ?? "").trim().toLowerCase();
  if (!VALID_ENQUEUE_JOB_TYPES.has(rawType as BisectJobType)) {
    return Response.json({ error: "Invalid job_type" }, { status: 400 });
  }
  const jobId = Number(body.jobId ?? body.job_id);
  if (!Number.isInteger(jobId) || jobId < 1) {
    return Response.json({ error: "Invalid job_id" }, { status: 400 });
  }
  const rawOrgId = body.orgId ?? body.org_id;
  const parsedOrgId =
    rawOrgId !== undefined && rawOrgId !== null && rawOrgId !== "" ? Number(rawOrgId) : null;
  const orgId =
    parsedOrgId !== null && Number.isInteger(parsedOrgId) && parsedOrgId > 0 ? parsedOrgId : null;

  if (!env.JOB_QUEUE || typeof env.JOB_QUEUE.send !== "function") {
    return Response.json({ error: "JOB_QUEUE binding unavailable" }, { status: 503 });
  }

  const enqueuedAt = new Date().toISOString();
  await env.JOB_QUEUE.send({
    type: "run_job",
    jobType: rawType as BisectJobType,
    jobId,
    orgId,
    enqueuedAt,
  });

  return Response.json(
    {
      queued: true,
      job_type: rawType,
      job_id: jobId,
      org_id: orgId,
      enqueued_at: enqueuedAt,
    },
    { status: 202 },
  );
}
