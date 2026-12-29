import type { BisectCloudEnv } from "./types";

export const MAX_D1_BRIDGE_BODY_BYTES = 2 * 1024 * 1024; // 2 MiB hard cap

export type D1BindPrimitive = null | number | string;

export interface D1QueryMeta {
  changes: number;
  lastRowId: number | null;
}

export interface D1QueryResultPayload {
  columns: string[];
  rows: unknown[][];
  returnsRows: boolean;
  meta: D1QueryMeta;
}

interface ParsedStatement {
  sql: string;
  normalizedSql: string;
  params: D1BindPrimitive[];
  isPureRead: boolean;
  hasReturning: boolean;
  returnsRows: boolean;
}

const TX_CONTROL_RE = /^(?:BEGIN|COMMIT|ROLLBACK|SAVEPOINT|RELEASE)\b|^END(?:\s+TRANSACTION)?(?:\s*;)?$/i;
const PURE_READ_RE = /^(?:SELECT|VALUES|PRAGMA|EXPLAIN)\b/i;
const WITH_PREFIX_RE = /^WITH\b/i;
const HAS_RETURNING_RE = /\bRETURNING\b/i;
const TOP_LEVEL_DML_VERBS = new Set(["INSERT", "UPDATE", "DELETE", "REPLACE"]);
const TOP_LEVEL_READ_VERBS = new Set(["SELECT", "VALUES"]);

/**
 * Inspects the top-level SQL statement verb following a `WITH [RECURSIVE] ...` CTE list,
 * ignoring CTE bodies (`(...)`), string literals, quoted identifiers, and comments.
 * Returns `true` when the main statement is a pure read (`SELECT`/`VALUES`) and `false`
 * for writeable CTEs (`INSERT`/`UPDATE`/`DELETE`/`REPLACE`).
 */
export function isPureReadWithCte(normalizedSql: string): boolean {
  const len = normalizedSql.length;
  let pos = 0;
  let depth = 0;
  let sawCteBody = false;

  while (pos < len) {
    const ch = normalizedSql[pos]!;
    if (/\s/.test(ch)) {
      pos += 1;
      continue;
    }
    if (ch === "-" && normalizedSql[pos + 1] === "-") {
      pos += 2;
      while (pos < len && normalizedSql[pos] !== "\n") pos += 1;
      continue;
    }
    if (ch === "/" && normalizedSql[pos + 1] === "*") {
      const end = normalizedSql.indexOf("*/", pos + 2);
      if (end === -1) return false;
      pos = end + 2;
      continue;
    }
    if (ch === "'" || ch === "\"" || ch === "`") {
      pos += 1;
      while (pos < len) {
        if (normalizedSql[pos] === ch) {
          pos += 1;
          if (normalizedSql[pos] === ch) {
            pos += 1;
            continue;
          }
          break;
        }
        pos += 1;
      }
      continue;
    }
    if (ch === "[") {
      const end = normalizedSql.indexOf("]", pos + 1);
      if (end === -1) return false;
      pos = end + 1;
      continue;
    }
    if (ch === "," && depth === 0) {
      sawCteBody = false;
      pos += 1;
      continue;
    }
    if (ch === "(") {
      depth += 1;
      pos += 1;
      continue;
    }
    if (ch === ")") {
      if (depth > 0) {
        depth -= 1;
        if (depth === 0) {
          sawCteBody = true;
        }
      }
      pos += 1;
      continue;
    }
    if (depth === 0 && /[A-Za-z_]/.test(ch)) {
      const start = pos;
      while (pos < len && /[A-Za-z0-9_$]/.test(normalizedSql[pos]!)) pos += 1;
      const word = normalizedSql.slice(start, pos).toUpperCase();
      if (sawCteBody) {
        if (TOP_LEVEL_READ_VERBS.has(word)) return true;
        if (TOP_LEVEL_DML_VERBS.has(word)) return false;
      }
      continue;
    }
    pos += 1;
  }

  return true;
}

const SQLITE_CONSTRAINT_RE =
  /SQLITE_CONSTRAINT|UNIQUE constraint failed|FOREIGN KEY constraint failed|NOT NULL constraint failed|CHECK constraint failed|PRIMARY KEY constraint failed|constraint failed/i;
const SQLITE_ERROR_RE =
  /SQLITE_ERROR|SQLITE_MISMATCH|SQLITE_RANGE|SQLITE_TOOBIG|no such table|no such column|no such index|no such function|syntax error|has no column named|already exists|cannot start a transaction|cannot commit|cannot rollback|wrong number of arguments|datatype mismatch|incomplete input|too many SQL variables|misuse|not authorized/i;
const D1_TRANSIENT_RE =
  /overloaded|network connection lost|timed out|timeout|unavailable|SQLITE_BUSY|SQLITE_LOCKED|internal error/i;
const D1_CLIENT_ERROR_RE = /\bD1_(?:ERROR|TYPE_ERROR|COLUMN_NOTFOUND|EXEC_ERROR)\b|\bSQLITE_/i;

/**
 * Strips leading whitespace, `-- ...` line comments, and `/* ... *\/` block comments
 * so statement verb detection (`SELECT`/`WITH`/`PRAGMA`/`EXPLAIN`/`BEGIN`/etc.) is accurate
 * even when queries include comment prefixes.
 */
export function stripLeadingSqlComments(sql: string): string {
  let pos = 0;
  const len = sql.length;

  while (pos < len) {
    // Skip whitespace
    while (pos < len && /\s/.test(sql[pos]!)) {
      pos += 1;
    }
    // Line comment: -- ... \n
    if (pos + 1 < len && sql[pos] === "-" && sql[pos + 1] === "-") {
      pos += 2;
      while (pos < len && sql[pos] !== "\n") {
        pos += 1;
      }
      continue;
    }
    // Block comment: /* ... */
    if (pos + 1 < len && sql[pos] === "/" && sql[pos + 1] === "*") {
      const end = sql.indexOf("*/", pos + 2);
      if (end === -1) {
        return "";
      }
      pos = end + 2;
      continue;
    }
    break;
  }

  return sql.slice(pos).trim();
}

function normalizeCellValue(value: unknown): unknown {
  if (typeof value === "bigint") {
    return Number(value);
  }
  if (value instanceof Uint8Array) {
    return Array.from(value);
  }
  if (value instanceof ArrayBuffer) {
    return Array.from(new Uint8Array(value));
  }
  return value === undefined ? null : value;
}

function normalizeLastRowId(raw: unknown): number | null {
  if (raw === null || raw === undefined) {
    return null;
  }
  if (typeof raw === "bigint") {
    return Number(raw);
  }
  if (typeof raw === "number" && Number.isFinite(raw)) {
    return raw;
  }
  return null;
}

function normalizeChanges(raw: unknown): number {
  if (typeof raw === "bigint") {
    return Number(raw);
  }
  if (typeof raw === "number" && Number.isFinite(raw)) {
    return raw;
  }
  return 0;
}

async function readBoundedText(
  request: Request,
  maxBytes: number,
): Promise<{ ok: true; text: string } | { ok: false; status: number; error: string; code: string }> {
  const contentLengthHeader = request.headers.get("Content-Length");
  if (contentLengthHeader) {
    const declared = Number.parseInt(contentLengthHeader, 10);
    if (Number.isFinite(declared) && declared > maxBytes) {
      return {
        ok: false,
        status: 413,
        error: `Request body exceeds maximum size of ${maxBytes} bytes`,
        code: "PAYLOAD_TOO_LARGE",
      };
    }
  }

  if (!request.body) {
    return { ok: true, text: "" };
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
          return {
            ok: false,
            status: 413,
            error: `Request body exceeds maximum size of ${maxBytes} bytes`,
            code: "PAYLOAD_TOO_LARGE",
          };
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
  return { ok: true, text: new TextDecoder().decode(combined) };
}

function validateAndParseStatement(
  raw: unknown,
): { ok: true; statement: ParsedStatement } | { ok: false; status: number; error: string; code: string } {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
    return {
      ok: false,
      status: 400,
      error: "Statement must be a JSON object with a non-empty 'sql' string",
      code: "INVALID_REQUEST",
    };
  }

  const record = raw as Record<string, unknown>;
  if (typeof record.sql !== "string" || record.sql.trim().length === 0) {
    return {
      ok: false,
      status: 400,
      error: "Field 'sql' must be a non-empty string",
      code: "INVALID_REQUEST",
    };
  }

  const sql = record.sql;
  const normalizedSql = stripLeadingSqlComments(sql);
  if (!normalizedSql) {
    return {
      ok: false,
      status: 400,
      error: "Field 'sql' must contain an executable SQL statement",
      code: "INVALID_REQUEST",
    };
  }

  if (TX_CONTROL_RE.test(normalizedSql)) {
    return {
      ok: false,
      status: 400,
      error: "Raw SQL transaction statements (BEGIN/COMMIT/ROLLBACK/SAVEPOINT/RELEASE) are not supported on Cloudflare D1; use /batch for atomic multi-statement writes",
      code: "D1_TX_UNSUPPORTED",
    };
  }

  const rawParams = record.params;
  const params: D1BindPrimitive[] = [];
  if (rawParams !== undefined) {
    if (!Array.isArray(rawParams)) {
      return {
        ok: false,
        status: 400,
        error: "Field 'params' must be an array of JSON primitives",
        code: "INVALID_PARAMS",
      };
    }
    for (let i = 0; i < rawParams.length; i++) {
      const value = rawParams[i];
      if (value === null) {
        params.push(null);
      } else if (typeof value === "boolean") {
        params.push(value ? 1 : 0);
      } else if (typeof value === "number") {
        if (!Number.isFinite(value)) {
          return {
            ok: false,
            status: 400,
            error: `Parameter at index ${i} must be a finite number`,
            code: "INVALID_PARAMS",
          };
        }
        params.push(value);
      } else if (typeof value === "string") {
        params.push(value);
      } else {
        return {
          ok: false,
          status: 400,
          error: `Parameter at index ${i} must be a JSON primitive (null, boolean, number, or string)`,
          code: "INVALID_PARAMS",
        };
      }
    }
  }

  const isPureRead =
    PURE_READ_RE.test(normalizedSql) ||
    (WITH_PREFIX_RE.test(normalizedSql) && isPureReadWithCte(normalizedSql));
  const hasReturning = !isPureRead && HAS_RETURNING_RE.test(normalizedSql);
  const returnsRows = isPureRead || hasReturning;

  return {
    ok: true,
    statement: {
      sql,
      normalizedSql,
      params,
      isPureRead,
      hasReturning,
      returnsRows,
    },
  };
}

function extractErrorMessage(error: unknown): string {
  if (error instanceof Error) {
    const causeMsg =
      error.cause instanceof Error
        ? error.cause.message
        : typeof error.cause === "string"
          ? error.cause
          : "";
    if (causeMsg && !error.message.includes(causeMsg)) {
      return `${error.message}: ${causeMsg}`;
    }
    return error.message;
  }
  return String(error);
}

/**
 * Classifies D1 / SQLite errors into structured wire error codes and HTTP statuses
 * so SQLAlchemy's D1 dialect maps constraint violations directly to `IntegrityError`.
 */
export function classifyD1Error(error: unknown): {
  status: number;
  code: "SQLITE_CONSTRAINT" | "SQLITE_ERROR" | "D1_ERROR";
  error: string;
} {
  const message = extractErrorMessage(error);

  if (SQLITE_CONSTRAINT_RE.test(message)) {
    return { status: 400, code: "SQLITE_CONSTRAINT", error: message };
  }
  if (SQLITE_ERROR_RE.test(message)) {
    return { status: 400, code: "SQLITE_ERROR", error: message };
  }
  if (D1_TRANSIENT_RE.test(message)) {
    return { status: 503, code: "D1_ERROR", error: message };
  }
  if (D1_CLIENT_ERROR_RE.test(message)) {
    return { status: 400, code: "D1_ERROR", error: message };
  }

  return { status: 500, code: "D1_ERROR", error: message };
}

function formatD1AllResult(
  res: D1Result<Record<string, unknown>>,
  returnsRows: boolean,
): D1QueryResultPayload {
  const rawResults = Array.isArray(res.results) ? res.results : [];
  const effectiveReturnsRows = returnsRows || rawResults.length > 0;
  let columns: string[] = [];
  let rows: unknown[][] = [];

  if (effectiveReturnsRows && rawResults.length > 0) {
    const firstRow = rawResults[0]!;
    columns = Object.keys(firstRow);
    const numCols = columns.length;
    const numRows = rawResults.length;
    rows = new Array<unknown[]>(numRows);
    for (let r = 0; r < numRows; r++) {
      const src = rawResults[r]!;
      const dst = new Array<unknown>(numCols);
      for (let c = 0; c < numCols; c++) {
        dst[c] = normalizeCellValue(src[columns[c]!]);
      }
      rows[r] = dst;
    }
  }

  return {
    columns,
    rows,
    returnsRows: effectiveReturnsRows,
    meta: {
      changes: normalizeChanges(res.meta?.changes),
      lastRowId: normalizeLastRowId(res.meta?.last_row_id),
    },
  };
}

function prepareBoundStatement(db: D1Database, stmt: ParsedStatement): D1PreparedStatement {
  const prepared = db.prepare(stmt.sql);
  return stmt.params.length > 0 ? prepared.bind(...stmt.params) : prepared;
}

async function executeSingleQuery(
  db: D1Database,
  stmt: ParsedStatement,
): Promise<D1QueryResultPayload> {
  const bound = prepareBoundStatement(db, stmt);

  if (stmt.isPureRead && !stmt.hasReturning) {
    const rawResult = await bound.raw<unknown[]>({ columnNames: true });
    if (!Array.isArray(rawResult) || rawResult.length === 0) {
      return {
        columns: [],
        rows: [],
        returnsRows: true,
        meta: { changes: 0, lastRowId: null },
      };
    }
    const columns = rawResult[0]!.map((col) => String(col));
    const rows = rawResult
      .slice(1)
      .map((row) => (Array.isArray(row) ? row.map(normalizeCellValue) : []));
    return {
      columns,
      rows,
      returnsRows: true,
      meta: { changes: 0, lastRowId: null },
    };
  }

  const allRes = await bound.all<Record<string, unknown>>();
  if ((allRes as { success?: boolean; error?: string }).success === false) {
    throw new Error(
      (allRes as { error?: string }).error || "D1_ERROR: statement execution failed",
    );
  }
  return formatD1AllResult(allRes, stmt.returnsRows);
}

async function executeBatch(
  db: D1Database,
  statements: ParsedStatement[],
): Promise<D1QueryResultPayload[]> {
  if (statements.length === 0) {
    return [];
  }

  // Single-statement batches use the compact `.raw({ columnNames: true })` path for
  // pure reads (preserving duplicate column names and avoiding JS object allocations).
  // Multi-statement batches always run through `db.batch()` so all statements share a
  // single Worker->D1 RPC round-trip and an atomic point-in-time SQLite snapshot.
  if (statements.length === 1) {
    return [await executeSingleQuery(db, statements[0]!)];
  }

  const prepared = statements.map((stmt) => prepareBoundStatement(db, stmt));
  const rawResults = await db.batch<Record<string, unknown>>(prepared);

  return rawResults.map((res, idx) => {
    if ((res as { success?: boolean; error?: string }).success === false) {
      throw new Error(
        (res as { error?: string }).error || `D1_ERROR: batch statement ${idx} failed`,
      );
    }
    const stmt = statements[idx]!;
    return formatD1AllResult(res, stmt.returnsRows);
  });
}

/**
 * Handles HTTP bridge requests (`POST /query`, `POST /batch`, and their `/internal/d1/*`
 * equivalents) translating SQLAlchemy D1 dialect HTTP requests into native `env.DB` calls.
 *
 * Caller authentication (`X-Bisect-Internal-Secret`) is enforced by the entrypoint
 * (external Worker route or `BisectApiContainer.outboundByHost["d1.bisect.internal"]`).
 */
export async function handleD1BridgeRequest(
  request: Request,
  env: BisectCloudEnv,
): Promise<Response> {
  const url = new URL(request.url);
  const { pathname } = url;

  const isQueryPath = pathname === "/query" || pathname === "/internal/d1/query";
  const isBatchPath = pathname === "/batch" || pathname === "/internal/d1/batch";

  if (!isQueryPath && !isBatchPath) {
    return Response.json({ ok: false, error: "Not found", code: "NOT_FOUND" }, { status: 404 });
  }

  if (request.method !== "POST") {
    return Response.json(
      { ok: false, error: "Method not allowed", code: "METHOD_NOT_ALLOWED" },
      { status: 405 },
    );
  }

  if (!env.DB) {
    return Response.json(
      { ok: false, error: "D1 database binding (DB) is not configured", code: "D1_UNAVAILABLE" },
      { status: 503 },
    );
  }

  const bodyRead = await readBoundedText(request, MAX_D1_BRIDGE_BODY_BYTES);
  if (!bodyRead.ok) {
    return Response.json(
      { ok: false, error: bodyRead.error, code: bodyRead.code },
      { status: bodyRead.status },
    );
  }

  let parsedBody: unknown;
  try {
    parsedBody = JSON.parse(bodyRead.text);
  } catch {
    return Response.json(
      { ok: false, error: "Invalid JSON payload", code: "INVALID_JSON" },
      { status: 400 },
    );
  }

  if (isQueryPath) {
    const validated = validateAndParseStatement(parsedBody);
    if (!validated.ok) {
      return Response.json(
        { ok: false, error: validated.error, code: validated.code },
        { status: validated.status },
      );
    }

    try {
      const startedAt = Date.now();
      const result = await executeSingleQuery(env.DB, validated.statement);
      const durationMs = Math.max(0, Date.now() - startedAt);
      return Response.json(
        {
          ok: true,
          columns: result.columns,
          rows: result.rows,
          returnsRows: result.returnsRows,
          meta: result.meta,
        },
        { headers: { "X-D1-Duration-Ms": String(durationMs) } },
      );
    } catch (error) {
      const classified = classifyD1Error(error);
      return Response.json(
        { ok: false, error: classified.error, code: classified.code },
        { status: classified.status },
      );
    }
  }

  // Batch path
  if (!parsedBody || typeof parsedBody !== "object" || Array.isArray(parsedBody)) {
    return Response.json(
      { ok: false, error: "Batch body must be a JSON object with a 'statements' array", code: "INVALID_REQUEST" },
      { status: 400 },
    );
  }

  const rawStatements = (parsedBody as Record<string, unknown>).statements;
  if (!Array.isArray(rawStatements)) {
    return Response.json(
      { ok: false, error: "Field 'statements' must be an array", code: "INVALID_REQUEST" },
      { status: 400 },
    );
  }

  const parsedStatements: ParsedStatement[] = [];
  for (let i = 0; i < rawStatements.length; i++) {
    const validated = validateAndParseStatement(rawStatements[i]);
    if (!validated.ok) {
      return Response.json(
        {
          ok: false,
          error: `Statement ${i}: ${validated.error}`,
          code: validated.code,
        },
        { status: validated.status },
      );
    }
    parsedStatements.push(validated.statement);
  }

  try {
    const startedAt = Date.now();
    const results = await executeBatch(env.DB, parsedStatements);
    const durationMs = Math.max(0, Date.now() - startedAt);
    return Response.json(
      { ok: true, results },
      { headers: { "X-D1-Duration-Ms": String(durationMs) } },
    );
  } catch (error) {
    const classified = classifyD1Error(error);
    return Response.json(
      { ok: false, error: classified.error, code: classified.code },
      { status: classified.status },
    );
  }
}
