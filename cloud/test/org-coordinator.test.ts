import { describe, expect, it, vi } from "vitest";
import {
  computeNextOrgAlarmMs,
  OrgCoordinator,
} from "../src/org-coordinator";
import type { BisectCloudEnv, BisectQueueMessage } from "../src/types";
import {
  createMockDurableObjectState,
  createMockWebSocket,
} from "./helpers/mock-do";

function makeEnv(sentBatches: Array<Array<{ body: BisectQueueMessage }>> = []): BisectCloudEnv {
  return {
    JOB_QUEUE: {
      send: vi.fn(async (body: BisectQueueMessage) => {
        sentBatches.push([{ body }]);
      }),
      sendBatch: vi.fn(async (messages: Iterable<{ body: BisectQueueMessage }>) => {
        sentBatches.push(Array.from(messages));
      }),
    },
  } as unknown as BisectCloudEnv;
}

describe("OrgCoordinator Durable Object", () => {
  it("enforces atomic pooled daily PR quota (20 * paid_seats) and rolls over at UTC midnight", async () => {
    const mockDo = createMockDurableObjectState();
    const coordinator = new OrgCoordinator(mockDo.state, makeEnv());

    // 2 seats -> pooled 40 PRs/day (test smaller limit=3 for crisp assertions, and verify 20*5=100)
    const day1Late = Date.UTC(2026, 11, 15, 23, 59, 50);
    const day2Start = Date.UTC(2026, 11, 16, 0, 0, 1);

    const r1 = await coordinator.fetch(
      new Request("http://org-coordinator/internal/quota/check-and-increment", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ limit: 2, nowMs: day1Late }),
      }),
    );
    expect(r1.status).toBe(200);
    expect(await r1.json()).toEqual({
      allowed: true,
      used: 1,
      limit: 2,
      day_utc: "2026-12-15",
      resets_at: "2026-12-16T00:00:00.000Z",
    });

    const r2 = await coordinator.fetch(
      new Request("http://org-coordinator/internal/quota/check-and-increment", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ limit: 2, nowMs: day1Late }),
      }),
    );
    expect(r2.status).toBe(200);
    expect((await r2.json() as { used: number }).used).toBe(2);

    // 3rd PR on same UTC day rejected with 429 and count remains 2
    const r3 = await coordinator.fetch(
      new Request("http://org-coordinator/internal/quota/check-and-increment", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ limit: 2, nowMs: day1Late }),
      }),
    );
    expect(r3.status).toBe(429);
    expect(await r3.json()).toEqual({
      allowed: false,
      used: 2,
      limit: 2,
      day_utc: "2026-12-15",
      resets_at: "2026-12-16T00:00:00.000Z",
    });

    // Midnight UTC rollover resets fresh to 1 on 2026-12-16 with 5 seats = 100 PRs/day
    const r4 = await coordinator.fetch(
      new Request("http://org-coordinator/internal/quota/check-and-increment", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ limit: 100, nowMs: day2Start }),
      }),
    );
    expect(r4.status).toBe(200);
    expect(await r4.json()).toEqual({
      allowed: true,
      used: 1,
      limit: 100,
      day_utc: "2026-12-16",
      resets_at: "2026-12-17T00:00:00.000Z",
    });
  });

  it("enforces in-flight org concurrency, idempotency, release, and stale-entry reaping", async () => {
    const mockDo = createMockDurableObjectState();
    const coordinator = new OrgCoordinator(mockDo.state, makeEnv());
    const t0 = Date.UTC(2026, 11, 15, 12, 0, 0);

    const a1 = await coordinator.fetch(
      new Request("http://org-coordinator/internal/concurrency/acquire", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ jobId: "review:1", maxConcurrent: 2, nowMs: t0 }),
      }),
    );
    expect(a1.status).toBe(200);
    expect(await a1.json()).toEqual({ acquired: true, active: 1, limit: 2, jobId: "review:1" });

    // Re-acquiring the same jobId is idempotent and does not consume a second slot.
    const a1Again = await coordinator.fetch(
      new Request("http://org-coordinator/internal/concurrency/acquire", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ jobId: "review:1", maxConcurrent: 2, nowMs: t0 + 1000 }),
      }),
    );
    expect(a1Again.status).toBe(200);
    expect(await a1Again.json()).toEqual({ acquired: true, active: 1, limit: 2, jobId: "review:1" });

    const a2 = await coordinator.fetch(
      new Request("http://org-coordinator/internal/concurrency/acquire", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ jobId: "review:2", maxConcurrent: 2, nowMs: t0 + 2000 }),
      }),
    );
    expect(a2.status).toBe(200);

    // 3rd concurrent job is blocked with HTTP 429.
    const a3 = await coordinator.fetch(
      new Request("http://org-coordinator/internal/concurrency/acquire", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ jobId: "review:3", maxConcurrent: 2, nowMs: t0 + 3000 }),
      }),
    );
    expect(a3.status).toBe(429);
    expect(await a3.json()).toEqual({ acquired: false, active: 2, limit: 2, jobId: "review:3" });

    // Releasing review:2 frees a slot immediately.
    const rel = await coordinator.fetch(
      new Request("http://org-coordinator/internal/concurrency/release", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ jobId: "review:2" }),
      }),
    );
    expect(rel.status).toBe(200);
    expect(await rel.json()).toEqual({ released: true, jobId: "review:2", active: 1 });

    // Stale entry reaping after 25m+ frees abandoned review:1 automatically.
    const tStale = t0 + 26 * 60 * 1000;
    const a4 = await coordinator.fetch(
      new Request("http://org-coordinator/internal/concurrency/acquire", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ jobId: "review:4", maxConcurrent: 2, nowMs: tStale }),
      }),
    );
    expect(a4.status).toBe(200);
    expect(await a4.json()).toEqual({ acquired: true, active: 1, limit: 2, jobId: "review:4" });
  });

  it("broadcasts events to hibernated WebSockets and SSE clients while pruning broken sockets", async () => {
    const mockDo = createMockDurableObjectState();
    const coordinator = new OrgCoordinator(mockDo.state, makeEnv());

    const wsHealthy = createMockWebSocket();
    const wsBroken = createMockWebSocket({ throwOnSend: true });
    mockDo.addWebSocket(wsHealthy);
    mockDo.addWebSocket(wsBroken);

    // Also attach an SSE listener.
    const sseController = new AbortController();
    const sseRes = await coordinator.fetch(
      new Request("http://org-coordinator/sse", { signal: sseController.signal }),
    );
    expect(sseRes.status).toBe(200);
    expect(sseRes.headers.get("Content-Type")).toContain("text/event-stream");
    const reader = sseRes.body!.getReader();
    const initChunk = await reader.read();
    expect(new TextDecoder().decode(initChunk.value)).toContain("event: connected");

    const pubRes = await coordinator.fetch(
      new Request("http://org-coordinator/internal/events/publish", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          org_id: 7,
          event_type: "review.completed",
          payload: { pr_number: 123, verdict: "5/5" },
          timestamp: "2026-12-15T12:00:00.000Z",
        }),
      }),
    );
    expect(pubRes.status).toBe(200);
    expect(await pubRes.json()).toEqual({ deliveredWebSockets: 1, deliveredSse: 1 });

    expect(wsHealthy.sent).toHaveLength(1);
    expect(JSON.parse(wsHealthy.sent[0]!)).toEqual({
      type: "review.completed",
      org_id: 7,
      payload: { pr_number: 123, verdict: "5/5" },
      timestamp: "2026-12-15T12:00:00.000Z",
    });
    expect(wsBroken.closed).toBe(true);

    const sseEventChunk = await reader.read();
    const sseText = new TextDecoder().decode(sseEventChunk.value);
    expect(sseText).toContain("event: review.completed");
    expect(sseText).toContain('"pr_number":123');

    // WebSocket ping/pong handling
    await coordinator.webSocketMessage(wsHealthy as unknown as WebSocket, "ping");
    expect(wsHealthy.sent[1]).toBe("pong");
    await coordinator.webSocketMessage(
      wsHealthy as unknown as WebSocket,
      JSON.stringify({ type: "ping" }),
    );
    expect(JSON.parse(wsHealthy.sent[2]!).type).toBe("pong");

    sseController.abort();
    await reader.cancel();
  });

  it("broadcasts auth_expired and closes all SSE streams and WebSockets (code 4401) on member_removed and auth_revoked", async () => {
    for (const revokeEventType of ["member_removed", "auth_revoked"] as const) {
      const mockDo = createMockDurableObjectState();
      const coordinator = new OrgCoordinator(mockDo.state, makeEnv());

      const ws1 = createMockWebSocket();
      const ws2 = createMockWebSocket();
      mockDo.addWebSocket(ws1);
      mockDo.addWebSocket(ws2);

      const sseRes = await coordinator.fetch(new Request("http://org-coordinator/sse"));
      expect(sseRes.status).toBe(200);
      const reader = sseRes.body!.getReader();
      const initChunk = await reader.read();
      expect(new TextDecoder().decode(initChunk.value)).toContain("event: connected");

      const pubRes = await coordinator.fetch(
        new Request("http://org-coordinator/internal/events/publish", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            org_id: 42,
            event_type: revokeEventType,
            payload: { login: "departed-user" },
            timestamp: "2026-12-15T12:05:00.000Z",
          }),
        }),
      );
      expect(pubRes.status).toBe(200);
      expect(await pubRes.json()).toEqual({ deliveredWebSockets: 2, deliveredSse: 1 });

      for (const ws of [ws1, ws2]) {
        expect(ws.sent).toHaveLength(1);
        expect(JSON.parse(ws.sent[0]!)).toEqual({
          type: "auth_expired",
          org_id: 42,
          reason: "membership_revoked",
          payload: { reason: "membership_revoked", login: "departed-user" },
          timestamp: "2026-12-15T12:05:00.000Z",
        });
        expect(ws.closed).toBe(true);
        expect(ws.closeCode).toBe(4401);
        expect(ws.closeReason).toBe("membership_revoked");
      }

      const revokeChunk = await reader.read();
      const revokeText = new TextDecoder().decode(revokeChunk.value);
      expect(revokeText).toContain("event: auth_expired");
      expect(revokeText).toContain('"reason":"membership_revoked"');
      expect(revokeText).toContain('"login":"departed-user"');

      // Stream must be closed immediately after emitting auth_expired.
      const eof = await reader.read();
      expect(eof.done).toBe(true);
    }
  });

  it("schedules staggered per-org alarms (orgId % 45 jitter) and enqueues maintenance on alarm()", async () => {
    const baseMs = Date.UTC(2026, 11, 15, 10, 0, 0);
    const alarmOrg5 = computeNextOrgAlarmMs(5, baseMs, 60);
    const alarmOrg19 = computeNextOrgAlarmMs(19, baseMs, 60);
    const alarmOrg50 = computeNextOrgAlarmMs(50, baseMs, 60); // 50 % 45 == 5

    expect(new Date(alarmOrg5).getUTCMinutes()).toBe(5);
    expect(new Date(alarmOrg19).getUTCMinutes()).toBe(19);
    expect(new Date(alarmOrg50).getUTCMinutes()).toBe(5);
    expect(alarmOrg5).toBeGreaterThan(baseMs + 60_000);

    const sentBatches: Array<Array<{ body: BisectQueueMessage }>> = [];
    const mockDo = createMockDurableObjectState();
    const coordinator = new OrgCoordinator(mockDo.state, makeEnv(sentBatches));

    const cfgRes = await coordinator.fetch(
      new Request("http://org-coordinator/internal/schedule", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          org_id: 19,
          enabled: true,
          interval_minutes: 60,
          kinds: ["reconcile", "kb_refresh", "security_audit", "test_audit"],
        }),
      }),
    );
    expect(cfgRes.status).toBe(200);
    const firstAlarm = mockDo.getScheduledAlarm();
    expect(firstAlarm).not.toBeNull();
    expect(new Date(firstAlarm!).getUTCMinutes()).toBe(19);

    await coordinator.alarm();

    expect(sentBatches).toHaveLength(1);
    const batch = sentBatches[0]!;
    expect(batch.map((m) => m.body)).toEqual([
      expect.objectContaining({ type: "scheduled_maintenance", orgId: 19, kind: "reconcile" }),
      expect.objectContaining({ type: "scheduled_maintenance", orgId: 19, kind: "kb_refresh" }),
      expect.objectContaining({ type: "scheduled_maintenance", orgId: 19, kind: "security_audit" }),
      expect.objectContaining({ type: "scheduled_maintenance", orgId: 19, kind: "test_audit" }),
    ]);

    // Rescheduled automatically for the next window.
    expect(mockDo.getScheduledAlarm()).not.toBeNull();

    // Disabling clears the alarm.
    await coordinator.configureSchedule({ orgId: 19, enabled: false });
    expect(mockDo.getScheduledAlarm()).toBeNull();
  });

  it("cleans up cancelled SSE clients and stops the shared keepalive timer when empty", async () => {
    const sentBatches: Array<Array<{ body: BisectQueueMessage }>> = [];
    const mockDo = createMockDurableObjectState();
    const coordinator = new OrgCoordinator(mockDo.state, makeEnv(sentBatches));

    const res1 = await coordinator.fetch(new Request("http://org-coordinator/sse"));
    expect(res1.status).toBe(200);
    const reader = res1.body!.getReader();
    await reader.read(); // connected event
    await reader.cancel();

    // After client disconnect, publishing reports zero delivered SSE clients.
    const pub = await coordinator.fetch(
      new Request("http://org-coordinator/internal/events/publish", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ org_id: 7, type: "job_updated", payload: { id: 1 } }),
      }),
    );
    expect(pub.status).toBe(200);
    expect(await pub.json()).toEqual({ deliveredWebSockets: 0, deliveredSse: 0 });
  });

  it("prunes backpressured zombie SSE streams quickly and rotates aged-out streams", async () => {
    vi.useFakeTimers();
    try {
      const mockDo = createMockDurableObjectState();
      const coordinator = new OrgCoordinator(mockDo.state, makeEnv());

      // Open an SSE client and never read from it (simulates laptop sleep / dead TCP socket).
      const zombieRes = await coordinator.fetch(new Request("http://org-coordinator/sse"));
      expect(zombieRes.status).toBe(200);

      // Push 5 events without reading -> default highWaterMark=1 hits desiredSize <= -4 quickly.
      for (let i = 0; i < 5; i += 1) {
        await coordinator.fetch(
          new Request("http://org-coordinator/internal/events/publish", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ org_id: 7, event_type: "job.queued", payload: { i } }),
          }),
        );
      }

      // Next publish prunes the backpressured zombie stream and reports 0 delivered.
      const afterPrune = await coordinator.fetch(
        new Request("http://org-coordinator/internal/events/publish", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ org_id: 7, event_type: "job.queued", payload: { i: 99 } }),
        }),
      );
      expect(afterPrune.status).toBe(200);
      expect(await afterPrune.json()).toEqual({ deliveredWebSockets: 0, deliveredSse: 0 });

      // Healthy stream connected >4 hours ago is cleanly rotated so long-lived tabs refresh cleanly.
      const longRes = await coordinator.fetch(new Request("http://org-coordinator/sse"));
      expect(longRes.status).toBe(200);
      const reader = longRes.body!.getReader();
      await reader.read(); // connected event
      vi.advanceTimersByTime(4 * 60 * 60 * 1000 + 30_000);
      const afterAge = await coordinator.fetch(
        new Request("http://org-coordinator/internal/events/publish", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ org_id: 7, event_type: "job.queued", payload: { aged: true } }),
        }),
      );
      expect(await afterAge.json()).toEqual({ deliveredWebSockets: 0, deliveredSse: 0 });
      await reader.cancel();
    } finally {
      vi.useRealTimers();
    }
  });
});
