import { DatabaseSync, type SQLInputValue } from "node:sqlite";

interface BoundD1Statement extends D1PreparedStatement {
  readonly __sql: string;
  readonly __params: SQLInputValue[];
  readonly __executeAll: () => D1Result<Record<string, unknown>>;
}

function isReadWithoutReturning(sql: string): boolean {
  const trimmed = sql.trim();
  return /^(?:SELECT|WITH|PRAGMA|EXPLAIN)\b/i.test(trimmed) && !/\bRETURNING\b/i.test(trimmed);
}

function hasReturningClause(sql: string): boolean {
  return /\bRETURNING\b/i.test(sql);
}

/**
 * Real in-memory `node:sqlite`-backed mock of Cloudflare D1's `D1Database`
 * (`prepare`, `bind`, `raw({ columnNames: true })`, `all`, `run`, `first`, `batch`).
 */
export function createMockD1Database(existingDb?: DatabaseSync): {
  d1: D1Database;
  sqlite: DatabaseSync;
} {
  const sqlite = existingDb ?? new DatabaseSync(":memory:");
  sqlite.exec("PRAGMA foreign_keys = ON;");

  const makeStatement = (sql: string, params: SQLInputValue[]): BoundD1Statement => {
    const executeAll = (): D1Result<Record<string, unknown>> => {
      const stmt = sqlite.prepare(sql);
      const isRead = isReadWithoutReturning(sql);
      const returnsRows = isRead || hasReturningClause(sql);

      if (returnsRows) {
        const rawRows = stmt.all(...params) as Array<Record<string, unknown>>;
        const results = rawRows.map((row) => ({ ...row }));
        let changes = 0;
        let lastRowId = 0;
        if (!isRead) {
          const metaRow = sqlite
            .prepare("SELECT changes() AS changes, last_insert_rowid() AS last_row_id")
            .get() as { changes?: number | bigint; last_row_id?: number | bigint } | undefined;
          changes = Number(metaRow?.changes ?? 0);
          lastRowId = Number(metaRow?.last_row_id ?? 0);
        }
        return {
          success: true,
          results,
          meta: {
            duration: 0,
            size_after: 0,
            rows_read: results.length,
            rows_written: changes,
            last_row_id: lastRowId,
            changed_db: changes > 0,
            changes,
          },
        };
      }

      const info = stmt.run(...params);
      const changes = Number(info.changes);
      const lastRowId = Number(info.lastInsertRowid);
      return {
        success: true,
        results: [],
        meta: {
          duration: 0,
          size_after: 0,
          rows_read: 0,
          rows_written: changes,
          last_row_id: lastRowId,
          changed_db: changes > 0,
          changes,
        },
      };
    };

    const statement: BoundD1Statement = {
      __sql: sql,
      __params: params,
      __executeAll: executeAll,
      bind(...values: unknown[]): D1PreparedStatement {
        return makeStatement(sql, values as SQLInputValue[]);
      },
      async all<T = Record<string, unknown>>(): Promise<D1Result<T>> {
        return executeAll() as D1Result<T>;
      },
      async run<T = Record<string, unknown>>(): Promise<D1Result<T>> {
        return executeAll() as D1Result<T>;
      },
      async first<T = unknown>(colName?: string): Promise<T | null> {
        const res = executeAll();
        const firstRow = res.results[0];
        if (!firstRow) return null;
        if (colName !== undefined) {
          return (firstRow[colName] ?? null) as T | null;
        }
        return firstRow as unknown as T;
      },
      async raw<T = unknown[]>(options?: { columnNames?: boolean }): Promise<T[]> {
        const stmt = sqlite.prepare(sql);
        const colNames = stmt.columns().map((c) => c.name);
        stmt.setReturnArrays(true);
        const rows = stmt.all(...params) as unknown as unknown[][];
        if (options?.columnNames) {
          // Matches real Cloudflare D1: returns [] when 0 rows match, or [colNames, ...rows].
          if (rows.length === 0) {
            return [] as T[];
          }
          return [colNames, ...rows] as unknown as T[];
        }
        return rows as unknown as T[];
      },
    } as BoundD1Statement;

    return statement;
  };

  const d1 = {
    prepare(query: string): D1PreparedStatement {
      return makeStatement(query, []);
    },
    async batch<T = unknown>(statements: D1PreparedStatement[]): Promise<D1Result<T>[]> {
      sqlite.exec("BEGIN");
      try {
        const results: D1Result<T>[] = [];
        for (const stmt of statements) {
          const bound = stmt as BoundD1Statement;
          results.push(bound.__executeAll() as D1Result<T>);
        }
        sqlite.exec("COMMIT");
        return results;
      } catch (error) {
        sqlite.exec("ROLLBACK");
        throw error;
      }
    },
    async exec(query: string): Promise<D1ExecResult> {
      sqlite.exec(query);
      return { count: 1, duration: 0 };
    },
  } as unknown as D1Database;

  return { d1, sqlite };
}
