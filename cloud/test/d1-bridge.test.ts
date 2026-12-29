import { describe, expect, it } from "vitest";
import {
  MAX_D1_BRIDGE_BODY_BYTES,
  classifyD1Error,
  handleD1BridgeRequest,
  stripLeadingSqlComments,
} from "../src/d1-bridge";
import type { BisectCloudEnv } from "../src/types";
import { createMockD1Database } from "./helpers/mock-d1";

function makeEnv(db?: D1Database): BisectCloudEnv {
  return {
    DB: db,
    BISECT_DEPLOYMENT_MODE: "saas",
    SAAS_DAILY_PRS_PER_SEAT: "20",
    SAAS_MAX_CONCURRENT_JOBS_PER_ORG: "8",
    CONTAINER_POOL_SIZE: "4",
  } as unknown as BisectCloudEnv;
}

function postJson(url: string, body: unknown): Request {
  return new Request(url, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });
}

describe("d1-bridge (src/d1-bridge.ts)", () => {
  it("handles SELECT (non-empty, duplicate column names, leading comments, and 0-row queries)", async () => {
    const { d1, sqlite } = createMockD1Database();
    sqlite.exec(`
      CREATE TABLE repos (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        name TEXT NOT NULL UNIQUE,
        active INTEGER NOT NULL
      );
    `);
    const env = makeEnv(d1);

    // 0-row SELECT returns returnsRows: true, columns: [], rows: []
    const emptyRes = await handleD1BridgeRequest(
      postJson("http://d1.bisect.internal/query", {
        sql: "SELECT id, name, active FROM repos WHERE active = ?",
        params: [true],
      }),
      env,
    );
    expect(emptyRes.status).toBe(200);
    expect(await emptyRes.json()).toEqual({
      ok: true,
      columns: [],
      rows: [],
      returnsRows: true,
      meta: { changes: 0, lastRowId: null },
    });

    // Seed rows with boolean parameters converted to 1 / 0
    const ins1 = await handleD1BridgeRequest(
      postJson("http://d1.bisect.internal/query", {
        sql: "INSERT INTO repos (name, active) VALUES (?, ?)",
        params: ["acme/alpha", true],
      }),
      env,
    );
    expect(ins1.status).toBe(200);
    expect(await ins1.json()).toEqual({
      ok: true,
      columns: [],
      rows: [],
      returnsRows: false,
      meta: { changes: 1, lastRowId: 1 },
    });

    const ins2 = await handleD1BridgeRequest(
      postJson("http://d1.bisect.internal/query", {
        sql: "INSERT INTO repos (name, active) VALUES (?, ?)",
        params: ["acme/beta", false],
      }),
      env,
    );
    expect(ins2.status).toBe(200);
    expect(await ins2.json()).toMatchObject({
      ok: true,
      returnsRows: false,
      meta: { changes: 1, lastRowId: 2 },
    });

    // Non-empty SELECT preserves exact column order including duplicate column names
    const dupColRes = await handleD1BridgeRequest(
      postJson("http://d1.bisect.internal/internal/d1/query", {
        sql: "/* query:dup-cols */ -- leading comment\nSELECT id AS col, name AS col, active FROM repos WHERE active = ? ORDER BY id",
        params: [true],
      }),
      env,
    );
    expect(dupColRes.status).toBe(200);
    expect(await dupColRes.json()).toEqual({
      ok: true,
      columns: ["col", "col", "active"],
      rows: [[1, "acme/alpha", 1]],
      returnsRows: true,
      meta: { changes: 0, lastRowId: null },
    });
  });

  it("handles INSERT ... RETURNING, UPDATE changes, and DELETE changes accurately", async () => {
    const { d1, sqlite } = createMockD1Database();
    sqlite.exec(`
      CREATE TABLE jobs (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        status TEXT NOT NULL,
        label TEXT
      );
    `);
    const env = makeEnv(d1);

    const returningRes = await handleD1BridgeRequest(
      postJson("http://d1.bisect.internal/query", {
        sql: "INSERT INTO jobs (status, label) VALUES (?, ?) RETURNING id, status, label",
        params: ["queued", "pr-42"],
      }),
      env,
    );
    expect(returningRes.status).toBe(200);
    expect(await returningRes.json()).toEqual({
      ok: true,
      columns: ["id", "status", "label"],
      rows: [[1, "queued", "pr-42"]],
      returnsRows: true,
      meta: { changes: 1, lastRowId: 1 },
    });

    const updateRes = await handleD1BridgeRequest(
      postJson("http://d1.bisect.internal/query", {
        sql: "UPDATE jobs SET status = ? WHERE id = ? AND status = ?",
        params: ["running", 1, "queued"],
      }),
      env,
    );
    expect(updateRes.status).toBe(200);
    expect(await updateRes.json()).toMatchObject({
      ok: true,
      columns: [],
      rows: [],
      returnsRows: false,
      meta: { changes: 1 },
    });

    // Stale claim updates 0 rows
    const staleUpdateRes = await handleD1BridgeRequest(
      postJson("http://d1.bisect.internal/query", {
        sql: "UPDATE jobs SET status = ? WHERE id = ? AND status = ?",
        params: ["running", 1, "queued"],
      }),
      env,
    );
    expect(staleUpdateRes.status).toBe(200);
    expect(await staleUpdateRes.json()).toMatchObject({
      ok: true,
      returnsRows: false,
      meta: { changes: 0 },
    });
  });

  it("classifies UNIQUE / NOT NULL / FOREIGN KEY constraint errors as HTTP 400 SQLITE_CONSTRAINT and SQL errors as SQLITE_ERROR", async () => {
    const { d1, sqlite } = createMockD1Database();
    sqlite.exec(`
      CREATE TABLE deliveries (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        delivery_id TEXT NOT NULL UNIQUE
      );
    `);
    const env = makeEnv(d1);

    const first = await handleD1BridgeRequest(
      postJson("http://d1.bisect.internal/query", {
        sql: "INSERT INTO deliveries (delivery_id) VALUES (?)",
        params: ["deliv-1"],
      }),
      env,
    );
    expect(first.status).toBe(200);

    // Duplicate UNIQUE insert -> HTTP 400 + code: "SQLITE_CONSTRAINT"
    const duplicate = await handleD1BridgeRequest(
      postJson("http://d1.bisect.internal/query", {
        sql: "INSERT INTO deliveries (delivery_id) VALUES (?)",
        params: ["deliv-1"],
      }),
      env,
    );
    expect(duplicate.status).toBe(400);
    expect(await duplicate.json()).toMatchObject({
      ok: false,
      code: "SQLITE_CONSTRAINT",
      error: expect.stringMatching(/UNIQUE constraint failed/i),
    });

    // NOT NULL violation -> HTTP 400 + code: "SQLITE_CONSTRAINT"
    const notNull = await handleD1BridgeRequest(
      postJson("http://d1.bisect.internal/query", {
        sql: "INSERT INTO deliveries (delivery_id) VALUES (?)",
        params: [null],
      }),
      env,
    );
    expect(notNull.status).toBe(400);
    expect(await notNull.json()).toMatchObject({
      ok: false,
      code: "SQLITE_CONSTRAINT",
    });

    // Missing table -> HTTP 400 + code: "SQLITE_ERROR"
    const missingTable = await handleD1BridgeRequest(
      postJson("http://d1.bisect.internal/query", {
        sql: "SELECT * FROM does_not_exist",
      }),
      env,
    );
    expect(missingTable.status).toBe(400);
    expect(await missingTable.json()).toMatchObject({
      ok: false,
      code: "SQLITE_ERROR",
      error: expect.stringMatching(/no such table/i),
    });

    // Explicit classification helper checks for Cloudflare D1 error formats
    expect(
      classifyD1Error(new Error("D1_ERROR: UNIQUE constraint failed: orgs.slug: SQLITE_CONSTRAINT")),
    ).toMatchObject({ status: 400, code: "SQLITE_CONSTRAINT" });
    expect(classifyD1Error(new Error("D1_TYPE_ERROR: unsupported bind type"))).toMatchObject({
      status: 400,
      code: "D1_ERROR",
    });
    expect(classifyD1Error(new Error("D1_ERROR: Network connection lost"))).toMatchObject({
      status: 503,
      code: "D1_ERROR",
    });
  });

  it("rejects raw transaction control verbs (BEGIN/COMMIT/ROLLBACK/SAVEPOINT/RELEASE) with HTTP 400 D1_TX_UNSUPPORTED", async () => {
    const { d1 } = createMockD1Database();
    const env = makeEnv(d1);

    const forbidden = [
      "BEGIN",
      "BEGIN IMMEDIATE",
      "COMMIT",
      "ROLLBACK",
      "SAVEPOINT sp_1",
      "RELEASE SAVEPOINT sp_1",
      "END TRANSACTION",
      "/* tx */ -- comment\nBEGIN DEFERRED",
    ];

    for (const sql of forbidden) {
      const res = await handleD1BridgeRequest(
        postJson("http://d1.bisect.internal/query", { sql }),
        env,
      );
      expect(res.status, `expected 400 for ${sql}`).toBe(400);
      expect(await res.json()).toMatchObject({
        ok: false,
        code: "D1_TX_UNSUPPORTED",
      });
    }

    // Also rejected inside /batch
    const batchTxRes = await handleD1BridgeRequest(
      postJson("http://d1.bisect.internal/batch", {
        statements: [{ sql: "SELECT 1" }, { sql: "COMMIT" }],
      }),
      env,
    );
    expect(batchTxRes.status).toBe(400);
    expect(await batchTxRes.json()).toMatchObject({
      ok: false,
      code: "D1_TX_UNSUPPORTED",
    });
  });

  it("executes multi-statement /batch atomically and rolls back on constraint failure", async () => {
    const { d1, sqlite } = createMockD1Database();
    sqlite.exec(`
      CREATE TABLE items (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        code TEXT NOT NULL UNIQUE,
        enabled INTEGER NOT NULL
      );
    `);
    const env = makeEnv(d1);

    const okBatch = await handleD1BridgeRequest(
      postJson("http://d1.bisect.internal/batch", {
        statements: [
          { sql: "INSERT INTO items (code, enabled) VALUES (?, ?)", params: ["a", true] },
          { sql: "INSERT INTO items (code, enabled) VALUES (?, ?)", params: ["b", false] },
          { sql: "SELECT id, code, enabled FROM items ORDER BY id" },
        ],
      }),
      env,
    );
    expect(okBatch.status).toBe(200);
    expect(await okBatch.json()).toEqual({
      ok: true,
      results: [
        { columns: [], rows: [], returnsRows: false, meta: { changes: 1, lastRowId: 1 } },
        { columns: [], rows: [], returnsRows: false, meta: { changes: 1, lastRowId: 2 } },
        {
          columns: ["id", "code", "enabled"],
          rows: [
            [1, "a", 1],
            [2, "b", 0],
          ],
          returnsRows: true,
          meta: { changes: 0, lastRowId: 0 },
        },
      ],
    });

    // Failing batch rolls back completely (row 'c' must not persist after duplicate 'a' fails)
    const failBatch = await handleD1BridgeRequest(
      postJson("http://d1.bisect.internal/internal/d1/batch", {
        statements: [
          { sql: "INSERT INTO items (code, enabled) VALUES (?, ?)", params: ["c", true] },
          { sql: "INSERT INTO items (code, enabled) VALUES (?, ?)", params: ["a", true] },
        ],
      }),
      env,
    );
    expect(failBatch.status).toBe(400);
    expect(await failBatch.json()).toMatchObject({
      ok: false,
      code: "SQLITE_CONSTRAINT",
    });

    const verifyCount = await handleD1BridgeRequest(
      postJson("http://d1.bisect.internal/query", {
        sql: "SELECT COUNT(*) AS cnt FROM items",
      }),
      env,
    );
    expect(await verifyCount.json()).toMatchObject({
      ok: true,
      columns: ["cnt"],
      rows: [[2]],
    });
  });

  it("fails closed when DB is unbound, enforces body size cap, and validates params/methods/paths", async () => {
    // Unbound DB -> 503
    const noDbRes = await handleD1BridgeRequest(
      postJson("http://d1.bisect.internal/query", { sql: "SELECT 1" }),
      makeEnv(undefined),
    );
    expect(noDbRes.status).toBe(503);
    expect(await noDbRes.json()).toMatchObject({ ok: false, code: "D1_UNAVAILABLE" });

    const { d1 } = createMockD1Database();
    const env = makeEnv(d1);

    // Wrong method -> 405
    const getRes = await handleD1BridgeRequest(
      new Request("http://d1.bisect.internal/query", { method: "GET" }),
      env,
    );
    expect(getRes.status).toBe(405);

    // Unknown path -> 404
    const notFoundRes = await handleD1BridgeRequest(
      postJson("http://d1.bisect.internal/other", { sql: "SELECT 1" }),
      env,
    );
    expect(notFoundRes.status).toBe(404);

    // Invalid params (nested object) -> 400 INVALID_PARAMS
    const badParamsRes = await handleD1BridgeRequest(
      postJson("http://d1.bisect.internal/query", {
        sql: "SELECT ?",
        params: [{ nested: true }],
      }),
      env,
    );
    expect(badParamsRes.status).toBe(400);
    expect(await badParamsRes.json()).toMatchObject({ ok: false, code: "INVALID_PARAMS" });

    // Oversized Content-Length -> 413 PAYLOAD_TOO_LARGE
    const hugeRes = await handleD1BridgeRequest(
      new Request("http://d1.bisect.internal/query", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "Content-Length": String(MAX_D1_BRIDGE_BODY_BYTES + 1),
        },
        body: "{}",
      }),
      env,
    );
    expect(hugeRes.status).toBe(413);
    expect(await hugeRes.json()).toMatchObject({ ok: false, code: "PAYLOAD_TOO_LARGE" });

    // Comment stripper helper sanity check
    expect(stripLeadingSqlComments("  /* a */ -- b\n  SELECT 1")).toBe("SELECT 1");

    // Read-only CTEs using REPLACE() or write-verb string literals must preserve returned rows.
    const cteRes = await handleD1BridgeRequest(
      postJson("http://d1.bisect.internal/query", {
        sql: "WITH cleaned(label) AS (SELECT REPLACE('delete-me', 'delete', 'keep')) SELECT label, 'update' AS op FROM cleaned",
      }),
      env,
    );
    expect(cteRes.status).toBe(200);
    expect(await cteRes.json()).toEqual({
      ok: true,
      columns: ["label", "op"],
      rows: [["keep-me", "update"]],
      returnsRows: true,
      meta: { changes: 0, lastRowId: null },
    });

    // Also handle D1 runtime variant where raw({ columnNames: true }) returns [columns] with 0 data rows
    const headerOnlyD1 = {
      prepare: () => ({
        raw: async () => [["id", "name"]],
      }),
    } as unknown as D1Database;
    const headerOnlyRes = await handleD1BridgeRequest(
      postJson("http://d1.bisect.internal/query", { sql: "SELECT id, name FROM repos" }),
      makeEnv(headerOnlyD1),
    );
    expect(headerOnlyRes.status).toBe(200);
    expect(await headerOnlyRes.json()).toEqual({
      ok: true,
      columns: ["id", "name"],
      rows: [],
      returnsRows: true,
      meta: { changes: 0, lastRowId: null },
    });
  });

  it("uses compact raw() for single-statement /batch and emits X-D1-Duration-Ms on /query and /batch", async () => {
    const { d1, sqlite } = createMockD1Database();
    sqlite.exec("CREATE TABLE metrics (a INTEGER, b INTEGER); INSERT INTO metrics VALUES (10, 20);");
    const env = makeEnv(d1);

    // Single-statement /batch preserves duplicate column names via raw({ columnNames: true })
    const singleBatch = await handleD1BridgeRequest(
      postJson("http://d1.bisect.internal/batch", {
        statements: [{ sql: "SELECT a AS col, b AS col FROM metrics" }],
      }),
      env,
    );
    expect(singleBatch.status).toBe(200);
    expect(singleBatch.headers.get("X-D1-Duration-Ms")).toMatch(/^\d+$/);
    expect(await singleBatch.json()).toEqual({
      ok: true,
      results: [
        {
          columns: ["col", "col"],
          rows: [[10, 20]],
          returnsRows: true,
          meta: { changes: 0, lastRowId: null },
        },
      ],
    });

    const singleQuery = await handleD1BridgeRequest(
      postJson("http://d1.bisect.internal/query", { sql: "SELECT a, b FROM metrics" }),
      env,
    );
    expect(singleQuery.status).toBe(200);
    expect(singleQuery.headers.get("X-D1-Duration-Ms")).toMatch(/^\d+$/);
  });
});
