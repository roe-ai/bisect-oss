import { DurableObject } from "cloudflare:workers";
import { sendQueueBatches } from "./queue-consumer";
import type {
  BisectCloudEnv,
  ConcurrencyAcquireRequest,
  ConcurrencyAcquireResponse,
  OrgEventPayload,
  QuotaCheckRequest,
  QuotaCheckResponse,
  ScheduleConfigRequest,
  ScheduleConfigResponse,
  ScheduledMaintenanceKind,
} from "./types";

export const DEFAULT_STALE_JOB_TTL_MS = 25 * 60 * 1000;
export const DEFAULT_SCHEDULE_INTERVAL_MINUTES = 60;
export const DEFAULT_SCHEDULE_KINDS: ScheduledMaintenanceKind[] = [
  "reconcile",
  "kb_refresh",
  "security_audit",
  "test_audit",
];

const VALID_MAINTENANCE_KINDS = new Set<ScheduledMaintenanceKind>([
  "kb_refresh",
  "security_audit",
  "test_audit",
  "reconcile",
]);

const textEncoder = new TextEncoder();

interface SseClient {
  controller: ReadableStreamDefaultController<Uint8Array>;
  connectedAtMs: number;
}

interface QuotaRow extends Record<string, SqlStorageValue> {
  count: number;
}

interface CountRow extends Record<string, SqlStorageValue> {
  cnt: number;
}

interface ExistsRow extends Record<string, SqlStorageValue> {
  job_id: string;
}

interface ScheduleRow extends Record<string, SqlStorageValue> {
  org_id: number;
  enabled: number;
  interval_minutes: number;
  kinds_json: string;
  last_fired_at: number | null;
}

export function formatUtcDay(nowMs: number): string {
  const date = new Date(nowMs);
  const year = date.getUTCFullYear();
  const month = String(date.getUTCMonth() + 1).padStart(2, "0");
  const day = String(date.getUTCDate()).padStart(2, "0");
  return `${year}-${month}-${day}`;
}

export function nextUtcMidnightIso(nowMs: number): string {
  const date = new Date(nowMs);
  const next = Date.UTC(
    date.getUTCFullYear(),
    date.getUTCMonth(),
    date.getUTCDate() + 1,
    0,
    0,
    0,
    0,
  );
  return new Date(next).toISOString();
}

/**
 * Computes the next staggered UTC alarm timestamp for an org using deterministic
 * minute jitter (`abs(orgId) % 45`) so maintenance alarms never thundering-herd Postgres.
 */
export function computeNextOrgAlarmMs(
  orgId: number,
  nowMs: number,
  intervalMinutes: number = DEFAULT_SCHEDULE_INTERVAL_MINUTES,
): number {
  const safeIntervalMin = Math.max(5, Math.min(24 * 60, Math.trunc(intervalMinutes)));
  const intervalMs = safeIntervalMin * 60_000;
  const jitterMinutes = Math.abs(Math.trunc(orgId)) % 45;
  const effectiveJitterMs =
    (safeIntervalMin >= 60 ? jitterMinutes : jitterMinutes % safeIntervalMin) * 60_000;

  const bucketStart = Math.floor(nowMs / intervalMs) * intervalMs;
  let candidate = bucketStart + effectiveJitterMs;
  // Always schedule strictly in the future (at least 60s ahead) to avoid tight re-fire loops.
  while (candidate <= nowMs + 60_000) {
    candidate += intervalMs;
  }
  return candidate;
}

function sanitizeKinds(raw: unknown): ScheduledMaintenanceKind[] {
  if (!Array.isArray(raw)) {
    return [...DEFAULT_SCHEDULE_KINDS];
  }
  const filtered = raw.filter(
    (item): item is ScheduledMaintenanceKind =>
      typeof item === "string" &&
      VALID_MAINTENANCE_KINDS.has(item as ScheduledMaintenanceKind),
  );
  return filtered.length > 0 ? Array.from(new Set(filtered)) : [...DEFAULT_SCHEDULE_KINDS];
}

/**
 * Per-organization SQLite-backed Durable Object (`org:<orgId>`).
 *
 * Responsibilities:
 * 1. Hibernated WebSocket & lightweight SSE live event fan-out (0 Postgres QPS while idle).
 * 2. Atomic pooled daily PR quota (`20 * paid_seats` per UTC day).
 * 3. In-flight org concurrency guard with stale-entry reaping (default 25m TTL).
 * 4. Staggered per-org Alarms (`orgId % 45` minute jitter) replacing `scheduler.py`.
 */
const SSE_KEEPALIVE_INTERVAL_MS = 25_000;
const MAX_SSE_CLIENTS = 200;
const MAX_SSE_BACKLOG_CHUNKS = 4;
const MAX_SSE_CLIENT_AGE_MS = 4 * 60 * 60 * 1000;
const SSE_KEEPALIVE_CHUNK = textEncoder.encode(": keepalive\n\n");

export class OrgCoordinator extends DurableObject<BisectCloudEnv> {
  private readonly sseClients = new Set<SseClient>();
  private sseKeepaliveTimer: ReturnType<typeof setInterval> | null = null;

  constructor(ctx: DurableObjectState, env: BisectCloudEnv) {
    super(ctx, env);
    ctx.blockConcurrencyWhile(async () => {
      this.ctx.storage.sql.exec(`
        CREATE TABLE IF NOT EXISTS daily_quota (
          day_utc TEXT PRIMARY KEY,
          count INTEGER NOT NULL
        );
        CREATE TABLE IF NOT EXISTS inflight_jobs (
          job_id TEXT PRIMARY KEY,
          started_at INTEGER NOT NULL
        );
        CREATE TABLE IF NOT EXISTS schedule_config (
          id INTEGER PRIMARY KEY CHECK (id = 1),
          org_id INTEGER NOT NULL,
          enabled INTEGER NOT NULL DEFAULT 1,
          interval_minutes INTEGER NOT NULL DEFAULT 60,
          kinds_json TEXT NOT NULL,
          last_fired_at INTEGER
        );
      `);
    });

    // Auto-respond to WebSocket ping frames without waking a hibernated DO.
    if (
      typeof this.ctx.setWebSocketAutoResponse === "function" &&
      typeof WebSocketRequestResponsePair !== "undefined"
    ) {
      this.ctx.setWebSocketAutoResponse(new WebSocketRequestResponsePair("ping", "pong"));
    }
  }

  override async fetch(request: Request): Promise<Response> {
    const url = new URL(request.url);
    const { pathname } = url;

    if (request.method === "GET" && pathname === "/ws") {
      return this.handleWebSocketUpgrade(request);
    }

    if (request.method === "GET" && pathname === "/sse") {
      return this.handleSseStream(request);
    }

    if (request.method === "POST" && pathname === "/internal/events/publish") {
      const body = await this.parseJsonObject(request);
      if (!body) {
        return Response.json({ error: "Invalid JSON body" }, { status: 400 });
      }
      const orgId = Number(body.orgId ?? body.org_id ?? 0);
      const eventType = String(body.eventType ?? body.event_type ?? "update").trim() || "update";
      const payload =
        body.payload && typeof body.payload === "object" && !Array.isArray(body.payload)
          ? (body.payload as Record<string, unknown>)
          : {};
      const timestamp =
        typeof body.timestamp === "string" && body.timestamp
          ? body.timestamp
          : new Date().toISOString();
      const result = this.publishEvent({ orgId, eventType, payload, timestamp });
      return Response.json(result);
    }

    if (request.method === "POST" && pathname === "/internal/quota/check-and-increment") {
      const body = await this.parseJsonObject(request);
      if (!body) {
        return Response.json({ error: "Invalid JSON body" }, { status: 400 });
      }
      const limit = Number(body.limit);
      const increment = body.increment === undefined ? 1 : Number(body.increment);
      const nowMs = body.nowMs === undefined ? Date.now() : Number(body.nowMs);
      if (!Number.isFinite(limit) || limit < 0 || !Number.isFinite(increment) || increment < 0) {
        return Response.json({ error: "Invalid quota parameters" }, { status: 400 });
      }
      const res = this.checkAndIncrementQuota({
        limit: Math.trunc(limit),
        increment: Math.trunc(increment),
        nowMs: Number.isFinite(nowMs) ? nowMs : Date.now(),
      });
      return Response.json(res, { status: res.allowed ? 200 : 429 });
    }

    if (request.method === "GET" && pathname === "/internal/quota/status") {
      const limitParam = Number(url.searchParams.get("limit") ?? "0");
      const nowParam = url.searchParams.get("nowMs");
      const nowMs = nowParam ? Number(nowParam) : Date.now();
      const res = this.checkAndIncrementQuota({
        limit: Number.isFinite(limitParam) && limitParam >= 0 ? Math.trunc(limitParam) : 0,
        increment: 0,
        nowMs: Number.isFinite(nowMs) ? nowMs : Date.now(),
      });
      return Response.json(res);
    }

    if (request.method === "POST" && pathname === "/internal/concurrency/acquire") {
      const body = await this.parseJsonObject(request);
      if (!body) {
        return Response.json({ error: "Invalid JSON body" }, { status: 400 });
      }
      const jobId = String(body.jobId ?? body.job_id ?? "").trim();
      const maxConcurrent = Number(body.maxConcurrent ?? body.max_concurrent ?? 8);
      const staleTtlMs =
        body.staleTtlMs === undefined && body.stale_ttl_ms === undefined
          ? DEFAULT_STALE_JOB_TTL_MS
          : Number(body.staleTtlMs ?? body.stale_ttl_ms);
      const nowMs = body.nowMs === undefined ? Date.now() : Number(body.nowMs);
      if (!jobId || !Number.isFinite(maxConcurrent) || maxConcurrent < 1) {
        return Response.json({ error: "Invalid concurrency parameters" }, { status: 400 });
      }
      const res = this.acquireConcurrency({
        jobId,
        maxConcurrent: Math.trunc(maxConcurrent),
        staleTtlMs: Number.isFinite(staleTtlMs) && staleTtlMs > 0 ? staleTtlMs : DEFAULT_STALE_JOB_TTL_MS,
        nowMs: Number.isFinite(nowMs) ? nowMs : Date.now(),
      });
      return Response.json(res, { status: res.acquired ? 200 : 429 });
    }

    if (request.method === "POST" && pathname === "/internal/concurrency/release") {
      const body = await this.parseJsonObject(request);
      if (!body) {
        return Response.json({ error: "Invalid JSON body" }, { status: 400 });
      }
      const jobId = String(body.jobId ?? body.job_id ?? "").trim();
      if (!jobId) {
        return Response.json({ error: "Missing jobId" }, { status: 400 });
      }
      const active = this.releaseConcurrency(jobId);
      return Response.json({ released: true, jobId, active });
    }

    if (request.method === "POST" && pathname === "/internal/schedule") {
      const body = await this.parseJsonObject(request);
      if (!body) {
        return Response.json({ error: "Invalid JSON body" }, { status: 400 });
      }
      const orgId = Number(body.orgId ?? body.org_id);
      if (!Number.isInteger(orgId) || orgId < 1) {
        return Response.json({ error: "Invalid orgId" }, { status: 400 });
      }
      const enabled = body.enabled !== false;
      const intervalMinutes = Number(
        body.intervalMinutes ?? body.interval_minutes ?? DEFAULT_SCHEDULE_INTERVAL_MINUTES,
      );
      const kinds = sanitizeKinds(body.kinds);
      const result = await this.configureSchedule({
        orgId,
        enabled,
        intervalMinutes: Number.isFinite(intervalMinutes)
          ? intervalMinutes
          : DEFAULT_SCHEDULE_INTERVAL_MINUTES,
        kinds,
      });
      return Response.json(result);
    }

    return Response.json({ error: "Not found" }, { status: 404 });
  }

  /**
   * Atomically checks and increments the org's pooled UTC daily PR count.
   * All SQLite calls execute synchronously without interleaving awaits.
   */
  checkAndIncrementQuota(req: QuotaCheckRequest): QuotaCheckResponse {
    const nowMs = req.nowMs ?? Date.now();
    const limit = Math.max(0, Math.trunc(req.limit));
    const increment = req.increment === undefined ? 1 : Math.max(0, Math.trunc(req.increment));
    const dayUtc = formatUtcDay(nowMs);
    const resetsAt = nextUtcMidnightIso(nowMs);

    // Opportunistically prune rows older than 7 UTC days.
    const cutoffDay = formatUtcDay(nowMs - 7 * 24 * 60 * 60 * 1000);
    this.ctx.storage.sql.exec("DELETE FROM daily_quota WHERE day_utc < ?", cutoffDay);

    const rows = this.ctx.storage.sql
      .exec<QuotaRow>("SELECT count FROM daily_quota WHERE day_utc = ?", dayUtc)
      .toArray();
    const current = rows[0]?.count ?? 0;

    if (increment === 0) {
      return {
        allowed: current < limit,
        used: current,
        limit,
        day_utc: dayUtc,
        resets_at: resetsAt,
      };
    }

    if (current + increment > limit) {
      return {
        allowed: false,
        used: current,
        limit,
        day_utc: dayUtc,
        resets_at: resetsAt,
      };
    }

    this.ctx.storage.sql.exec(
      `INSERT INTO daily_quota (day_utc, count) VALUES (?, ?)
       ON CONFLICT(day_utc) DO UPDATE SET count = count + excluded.count`,
      dayUtc,
      increment,
    );

    return {
      allowed: true,
      used: current + increment,
      limit,
      day_utc: dayUtc,
      resets_at: resetsAt,
    };
  }

  /**
   * Enforces per-org max concurrent in-flight jobs with stale-entry reaping and idempotency.
   */
  acquireConcurrency(req: ConcurrencyAcquireRequest): ConcurrencyAcquireResponse {
    const nowMs = req.nowMs ?? Date.now();
    const staleTtlMs = req.staleTtlMs ?? DEFAULT_STALE_JOB_TTL_MS;
    const limit = Math.max(1, Math.trunc(req.maxConcurrent));

    this.ctx.storage.sql.exec(
      "DELETE FROM inflight_jobs WHERE started_at < ?",
      nowMs - staleTtlMs,
    );

    const existing = this.ctx.storage.sql
      .exec<ExistsRow>("SELECT job_id FROM inflight_jobs WHERE job_id = ?", req.jobId)
      .toArray();

    const activeRow = this.ctx.storage.sql
      .exec<CountRow>("SELECT COUNT(*) AS cnt FROM inflight_jobs")
      .one();
    const active = Number(activeRow.cnt);

    if (existing.length > 0) {
      this.ctx.storage.sql.exec(
        "UPDATE inflight_jobs SET started_at = ? WHERE job_id = ?",
        nowMs,
        req.jobId,
      );
      return { acquired: true, active, limit, jobId: req.jobId };
    }

    if (active >= limit) {
      return { acquired: false, active, limit, jobId: req.jobId };
    }

    this.ctx.storage.sql.exec(
      "INSERT INTO inflight_jobs (job_id, started_at) VALUES (?, ?)",
      req.jobId,
      nowMs,
    );

    return { acquired: true, active: active + 1, limit, jobId: req.jobId };
  }

  releaseConcurrency(jobId: string): number {
    this.ctx.storage.sql.exec("DELETE FROM inflight_jobs WHERE job_id = ?", jobId);
    const activeRow = this.ctx.storage.sql
      .exec<CountRow>("SELECT COUNT(*) AS cnt FROM inflight_jobs")
      .one();
    return Number(activeRow.cnt);
  }

  /**
   * Broadcasts an event to all hibernated WebSocket clients and active SSE streams for this org.
   * On `member_removed` / `auth_revoked`, broadcasts `auth_expired` and immediately disconnects
   * all active streams/sockets so revoked members must re-authenticate.
   */
  publishEvent(event: OrgEventPayload): { deliveredWebSockets: number; deliveredSse: number } {
    const isAuthRevocation =
      event.eventType === "member_removed" || event.eventType === "auth_revoked";

    if (isAuthRevocation) {
      const revokedPayload: Record<string, unknown> = {
        reason: "membership_revoked",
        ...event.payload,
      };
      const frame = JSON.stringify({
        type: "auth_expired",
        org_id: event.orgId,
        reason: revokedPayload.reason,
        payload: revokedPayload,
        timestamp: event.timestamp,
      });

      let deliveredWebSockets = 0;
      const sockets = this.ctx.getWebSockets();
      for (const ws of sockets) {
        try {
          ws.send(frame);
          deliveredWebSockets += 1;
        } catch {
          // Proceed to close below even if send failed.
        }
        try {
          ws.close(4401, "membership_revoked");
        } catch {
          // Ignore already-closed sockets.
        }
      }

      let deliveredSse = 0;
      if (this.sseClients.size > 0) {
        const chunk = textEncoder.encode(`event: auth_expired\ndata: ${frame}\n\n`);
        for (const client of Array.from(this.sseClients)) {
          this.sseClients.delete(client);
          try {
            client.controller.enqueue(chunk);
            deliveredSse += 1;
          } catch {
            // Stream may already be errored/closed.
          }
          try {
            client.controller.close();
          } catch {
            // Stream already closed.
          }
        }
        this.maybeStopSseKeepalive();
      }

      return { deliveredWebSockets, deliveredSse };
    }

    const frame = JSON.stringify({
      type: event.eventType,
      org_id: event.orgId,
      payload: event.payload,
      timestamp: event.timestamp,
    });

    let deliveredWebSockets = 0;
    const sockets = this.ctx.getWebSockets();
    for (const ws of sockets) {
      try {
        ws.send(frame);
        deliveredWebSockets += 1;
      } catch {
        try {
          ws.close(1011, "Send failed");
        } catch {
          // Ignore already-closed sockets.
        }
      }
    }

    let deliveredSse = 0;
    if (this.sseClients.size > 0) {
      this.pruneStaleSseClients();
      const safeEventName = event.eventType.replace(/[\r\n]/g, "_");
      const chunk = textEncoder.encode(`event: ${safeEventName}\ndata: ${frame}\n\n`);
      for (const client of Array.from(this.sseClients)) {
        try {
          client.controller.enqueue(chunk);
          deliveredSse += 1;
        } catch {
          this.sseClients.delete(client);
        }
      }
      this.maybeStopSseKeepalive();
    }

    return { deliveredWebSockets, deliveredSse };
  }

  async configureSchedule(
    req: ScheduleConfigRequest,
    nowMs: number = Date.now(),
  ): Promise<ScheduleConfigResponse> {
    const intervalMinutes = Math.max(
      5,
      Math.min(24 * 60, Math.trunc(req.intervalMinutes ?? DEFAULT_SCHEDULE_INTERVAL_MINUTES)),
    );
    const kinds = sanitizeKinds(req.kinds);

    this.ctx.storage.sql.exec(
      `INSERT INTO schedule_config (id, org_id, enabled, interval_minutes, kinds_json)
       VALUES (1, ?, ?, ?, ?)
       ON CONFLICT(id) DO UPDATE SET
         org_id = excluded.org_id,
         enabled = excluded.enabled,
         interval_minutes = excluded.interval_minutes,
         kinds_json = excluded.kinds_json`,
      req.orgId,
      req.enabled ? 1 : 0,
      intervalMinutes,
      JSON.stringify(kinds),
    );

    if (!req.enabled) {
      await this.ctx.storage.deleteAlarm();
      return {
        orgId: req.orgId,
        enabled: false,
        intervalMinutes,
        kinds,
        nextAlarmAt: null,
      };
    }

    const nextAlarmMs = computeNextOrgAlarmMs(req.orgId, nowMs, intervalMinutes);
    await this.ctx.storage.setAlarm(nextAlarmMs);
    return {
      orgId: req.orgId,
      enabled: true,
      intervalMinutes,
      kinds,
      nextAlarmAt: new Date(nextAlarmMs).toISOString(),
    };
  }

  override async alarm(): Promise<void> {
    const rows = this.ctx.storage.sql
      .exec<ScheduleRow>(
        "SELECT org_id, enabled, interval_minutes, kinds_json, last_fired_at FROM schedule_config WHERE id = 1",
      )
      .toArray();
    const cfg = rows[0];
    if (!cfg || cfg.enabled !== 1) {
      return;
    }

    let kinds: ScheduledMaintenanceKind[];
    try {
      kinds = sanitizeKinds(JSON.parse(cfg.kinds_json));
    } catch {
      kinds = [...DEFAULT_SCHEDULE_KINDS];
    }

    const nowMs = Date.now();
    const scheduledFor = new Date(nowMs).toISOString();

    await sendQueueBatches(
      this.env.JOB_QUEUE,
      kinds.map((kind) => ({
        body: {
          type: "scheduled_maintenance" as const,
          orgId: cfg.org_id,
          kind,
          scheduledFor,
        },
      })),
    );

    this.ctx.storage.sql.exec(
      "UPDATE schedule_config SET last_fired_at = ? WHERE id = 1",
      nowMs,
    );

    const nextAlarmMs = computeNextOrgAlarmMs(cfg.org_id, nowMs, cfg.interval_minutes);
    await this.ctx.storage.setAlarm(nextAlarmMs);
  }

  override async webSocketMessage(
    ws: WebSocket,
    message: string | ArrayBuffer,
  ): Promise<void> {
    if (typeof message !== "string") {
      return;
    }
    const trimmed = message.trim();
    if (trimmed === "ping") {
      ws.send("pong");
      return;
    }
    try {
      const parsed = JSON.parse(trimmed) as { type?: string };
      if (parsed && parsed.type === "ping") {
        ws.send(JSON.stringify({ type: "pong", timestamp: new Date().toISOString() }));
      }
    } catch {
      // Ignore malformed client messages safely.
    }
  }

  override async webSocketClose(
    ws: WebSocket,
    code: number,
    reason: string,
  ): Promise<void> {
    try {
      ws.close(code, reason);
    } catch {
      // Already closed.
    }
  }

  override async webSocketError(ws: WebSocket): Promise<void> {
    try {
      ws.close(1011, "WebSocket error");
    } catch {
      // Already closed.
    }
  }

  private handleWebSocketUpgrade(request: Request): Response {
    const upgradeHeader = request.headers.get("Upgrade");
    if (!upgradeHeader || upgradeHeader.toLowerCase() !== "websocket") {
      return Response.json(
        { error: "Expected Upgrade: websocket header" },
        { status: 426 },
      );
    }
    const pair = new WebSocketPair();
    const client = pair[0];
    const server = pair[1];
    const tag = request.headers.get("X-Bisect-Org-Tag") ?? "org-stream";
    this.ctx.acceptWebSocket(server, [tag]);
    return new Response(null, { status: 101, webSocket: client });
  }

  private pruneStaleSseClients(nowMs: number = Date.now()): void {
    for (const client of Array.from(this.sseClients)) {
      const backpressured =
        client.controller.desiredSize !== null &&
        client.controller.desiredSize <= -MAX_SSE_BACKLOG_CHUNKS;
      const expired = nowMs - client.connectedAtMs >= MAX_SSE_CLIENT_AGE_MS;
      if (backpressured || expired) {
        this.sseClients.delete(client);
        try {
          client.controller.close();
        } catch {
          // Stream already closed.
        }
      }
    }
    this.maybeStopSseKeepalive();
  }

  private ensureSseKeepalive(): void {
    if (this.sseKeepaliveTimer !== null || this.sseClients.size === 0) {
      return;
    }
    this.sseKeepaliveTimer = setInterval(() => {
      if (this.sseClients.size === 0) {
        this.maybeStopSseKeepalive();
        return;
      }
      this.pruneStaleSseClients();
      for (const client of Array.from(this.sseClients)) {
        try {
          client.controller.enqueue(SSE_KEEPALIVE_CHUNK);
        } catch {
          this.sseClients.delete(client);
        }
      }
      this.maybeStopSseKeepalive();
    }, SSE_KEEPALIVE_INTERVAL_MS);
    if (
      this.sseKeepaliveTimer &&
      typeof this.sseKeepaliveTimer === "object" &&
      "unref" in this.sseKeepaliveTimer &&
      typeof (this.sseKeepaliveTimer as { unref?: () => void }).unref === "function"
    ) {
      (this.sseKeepaliveTimer as { unref: () => void }).unref();
    }
  }

  private maybeStopSseKeepalive(): void {
    if (this.sseClients.size === 0 && this.sseKeepaliveTimer !== null) {
      clearInterval(this.sseKeepaliveTimer);
      this.sseKeepaliveTimer = null;
    }
  }

  private handleSseStream(request: Request): Response {
    if (request.signal.aborted) {
      return new Response(null, { status: 499 });
    }
    if (this.sseClients.size >= MAX_SSE_CLIENTS) {
      this.pruneStaleSseClients();
    }
    if (this.sseClients.size >= MAX_SSE_CLIENTS) {
      return Response.json(
        { error: "Too many concurrent event stream connections for this workspace." },
        { status: 429 },
      );
    }
    let registeredClient: SseClient | null = null;
    let onAbort: (() => void) | null = null;
    const cleanup = () => {
      if (onAbort) {
        request.signal.removeEventListener("abort", onAbort);
        onAbort = null;
      }
      if (registeredClient) {
        this.sseClients.delete(registeredClient);
        registeredClient = null;
      }
      this.maybeStopSseKeepalive();
    };
    const stream = new ReadableStream<Uint8Array>({
      start: (controller) => {
        if (request.signal.aborted) {
          try {
            controller.close();
          } catch {
            // Stream already closed.
          }
          return;
        }
        const initFrame = `retry: 5000\n\nevent: connected\ndata: ${JSON.stringify({
          status: "connected",
          timestamp: new Date().toISOString(),
        })}\n\n`;
        try {
          controller.enqueue(textEncoder.encode(initFrame));
        } catch {
          cleanup();
          return;
        }
        registeredClient = { controller, connectedAtMs: Date.now() };
        this.sseClients.add(registeredClient);
        this.ensureSseKeepalive();
        onAbort = () => {
          cleanup();
          try {
            controller.close();
          } catch {
            // Stream already closed.
          }
        };
        request.signal.addEventListener("abort", onAbort, { once: true });
      },
      cancel: () => {
        cleanup();
      },
    });

    return new Response(stream, {
      status: 200,
      headers: {
        "Content-Type": "text/event-stream; charset=utf-8",
        "Cache-Control": "no-cache, no-transform",
        Connection: "keep-alive",
      },
    });
  }

  private async parseJsonObject(request: Request): Promise<Record<string, unknown> | null> {
    try {
      const parsed: unknown = await request.json();
      if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
        return parsed as Record<string, unknown>;
      }
      return null;
    } catch {
      return null;
    }
  }
}
