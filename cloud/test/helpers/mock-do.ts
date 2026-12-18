import { DatabaseSync, type SQLInputValue } from "node:sqlite";

export interface MockWebSocket {
  sent: string[];
  closed: boolean;
  closeCode?: number;
  closeReason?: string;
  throwOnSend?: boolean;
  send(data: string | ArrayBuffer): void;
  close(code?: number, reason?: string): void;
}

export function createMockWebSocket(options?: { throwOnSend?: boolean }): MockWebSocket {
  const ws: MockWebSocket = {
    sent: [],
    closed: false,
    throwOnSend: options?.throwOnSend ?? false,
    send(data: string | ArrayBuffer) {
      if (ws.throwOnSend) {
        throw new Error("Socket broken");
      }
      ws.sent.push(typeof data === "string" ? data : new TextDecoder().decode(data));
    },
    close(code?: number, reason?: string) {
      ws.closed = true;
      ws.closeCode = code;
      ws.closeReason = reason;
    },
  };
  return ws;
}

export interface MockDurableObjectContext {
  state: DurableObjectState;
  db: DatabaseSync;
  sockets: MockWebSocket[];
  getScheduledAlarm(): number | null;
  addWebSocket(ws: MockWebSocket): void;
}

/**
 * Real in-memory SQLite-backed DurableObjectState harness using Node's built-in `node:sqlite`.
 */
export function createMockDurableObjectState(): MockDurableObjectContext {
  const db = new DatabaseSync(":memory:");
  const sockets: MockWebSocket[] = [];
  let alarmTimestamp: number | null = null;

  const sql = {
    exec<T extends Record<string, SqlStorageValue>>(
      query: string,
      ...bindings: unknown[]
    ): SqlStorageCursor<T> {
      const trimmed = query.trim();
      // Support multi-statement DDL blocks (e.g. constructor schema initialization).
      if (bindings.length === 0 && trimmed.includes(";") && /^CREATE\s+TABLE/i.test(trimmed)) {
        db.exec(trimmed);
        return {
          toArray: () => [],
          one: () => {
            throw new Error("No rows returned");
          },
        } as unknown as SqlStorageCursor<T>;
      }

      const stmt = db.prepare(trimmed);
      const sqlBindings = bindings as SQLInputValue[];
      if (/^(SELECT|PRAGMA|WITH)\b/i.test(trimmed) || /\bRETURNING\b/i.test(trimmed)) {
        const rows = stmt.all(...sqlBindings) as T[];
        return {
          toArray: () => rows,
          one: () => {
            const first = rows[0];
            if (!first) throw new Error("Expected one row, got none");
            return first;
          },
        } as unknown as SqlStorageCursor<T>;
      }

      stmt.run(...sqlBindings);
      return {
        toArray: () => [],
        one: () => {
          throw new Error("No rows returned");
        },
      } as unknown as SqlStorageCursor<T>;
    },
  };

  const storage = {
    sql,
    async setAlarm(scheduledTime: number | Date): Promise<void> {
      alarmTimestamp =
        scheduledTime instanceof Date ? scheduledTime.getTime() : scheduledTime;
    },
    async getAlarm(): Promise<number | null> {
      return alarmTimestamp;
    },
    async deleteAlarm(): Promise<void> {
      alarmTimestamp = null;
    },
  };

  const state = {
    storage,
    blockConcurrencyWhile<T>(fn: () => Promise<T>): Promise<T> {
      return fn();
    },
    acceptWebSocket(ws: WebSocket): void {
      sockets.push(ws as unknown as MockWebSocket);
    },
    getWebSockets(): WebSocket[] {
      return sockets.filter((s) => !s.closed) as unknown as WebSocket[];
    },
    setWebSocketAutoResponse(): void {
      // No-op in unit tests.
    },
  } as unknown as DurableObjectState;

  return {
    state,
    db,
    sockets,
    getScheduledAlarm: () => alarmTimestamp,
    addWebSocket: (ws) => sockets.push(ws),
  };
}
