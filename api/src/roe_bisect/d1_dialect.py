"""Cloudflare D1 HTTP/HTTPS DBAPI 2.0 driver and SQLAlchemy 2.x dialect.

Connects SQLAlchemy to the Cloudflare Worker D1 bridge (``cloud/src/d1-bridge.ts``) via either:
- ``d1+http://d1.bisect.internal/query`` (in-process ``outboundByHost`` interception on
  Cloudflare Containers -> native ``env.DB`` D1 binding), or
- ``d1+https://<worker>/internal/d1/query`` (authenticated with ``X-Bisect-Internal-Secret``).

The dialect subclasses SQLAlchemy's ``SQLiteDialect`` with ``name = "sqlite"`` so all SQLite SQL
compilation (``JsonType``, ``DateTime``, ``Boolean``, ``RETURNING``, partial ``sqlite_where``
indexes, and Bisect's ``dialect.name == "postgresql"`` guards) behaves identically to SQLite while
disabling interactive SQL transaction control statements that Cloudflare D1 forbids.
"""

from __future__ import annotations

import base64
import itertools
import json
import math
import os
import re
import sys
import threading
import time
from collections import deque
from collections.abc import Iterable, Sequence
from contextvars import ContextVar, Token
from datetime import date, datetime
from decimal import Decimal
from typing import Any
from urllib.parse import urlsplit, urlunsplit
from weakref import WeakKeyDictionary

import httpx
from sqlalchemy.dialects import registry
from sqlalchemy.dialects.sqlite.base import SQLiteDialect
from sqlalchemy.engine.interfaces import DBAPIConnection, ExecutionContext, IsolationLevel
from sqlalchemy.engine.url import URL

# ---------------------------------------------------------------------------
# PEP 249 DBAPI 2.0 module attributes & exception hierarchy
# ---------------------------------------------------------------------------

apilevel = "2.0"
threadsafety = 1
paramstyle = "qmark"
sqlite_version_info: tuple[int, int, int] = (3, 45, 0)

DEFAULT_TIMEOUT_SECONDS = 30.0
DEFAULT_MAX_RETRIES = 2
DEFAULT_BATCH_CHUNK_SIZE = 100
D1_SAFE_MAX_BOUND_PARAMS = 90  # Cloudflare D1 hard cap is 100 bound params per statement
D1_SAFE_MAX_SQL_BYTES = 90_000  # Cloudflare D1 hard cap is 100,000 bytes per statement
_RETRYABLE_STATUS_CODES = frozenset({502, 503, 504})
_RETRY_BACKOFF_SECONDS = (0.05, 0.15, 0.35)

# Per-request D1 telemetry accumulator: [rtts, bridge_ms, d1_ms, response_bytes]
_D1_REQUEST_TIMING: ContextVar[list[float] | None] = ContextVar(
    "d1_request_timing", default=None
)


def start_d1_request_timing() -> tuple[Token[list[float] | None], list[float]]:
    """Begin accumulating D1 RTT count, latency, and response bytes for the active request."""
    stats = [0.0, 0.0, 0.0, 0.0]
    token = _D1_REQUEST_TIMING.set(stats)
    return token, stats


def reset_d1_request_timing(token: Token[list[float] | None]) -> None:
    """Restore the previous D1 request telemetry context."""
    _D1_REQUEST_TIMING.reset(token)


class Warning(Exception):  # noqa: A001 — PEP 249 standard name
    """DBAPI 2.0 warning."""


class Error(Exception):
    """Base class for all DBAPI 2.0 errors."""


class InterfaceError(Error):
    """Raised for errors related to the database interface rather than the database itself."""


class DatabaseError(Error):
    """Raised for errors related to the database."""


class DataError(DatabaseError):
    """Raised for errors due to problems with processed data (e.g. non-finite floats)."""


class OperationalError(DatabaseError):
    """Raised for errors related to database/bridge operation (HTTP failures, timeouts, SQL errors)."""


class IntegrityError(DatabaseError):
    """Raised when relational integrity is affected (UNIQUE, FOREIGN KEY, NOT NULL, CHECK)."""


class InternalError(DatabaseError):
    """Raised when the database encounters an internal error."""


class ProgrammingError(DatabaseError):
    """Raised for programming errors (e.g. operating on a closed cursor/connection)."""


class NotSupportedError(DatabaseError):
    """Raised when an unsupported database API is invoked."""


# ---------------------------------------------------------------------------
# SQL classification, parameter serialization & error mapping helpers
# ---------------------------------------------------------------------------

_LEADING_COMMENT_RE = re.compile(
    r"^(?:\s+|--[^\n]*(?:\n|$)|/\*.*?\*/)+",
    re.DOTALL,
)

_TX_CONTROL_RE = re.compile(
    r"^(?:"
    r"BEGIN(?:\s+(?:DEFERRED|IMMEDIATE|EXCLUSIVE))?(?:\s+TRANSACTION)?|"
    r"COMMIT(?:\s+TRANSACTION)?|"
    r"END(?:\s+TRANSACTION)?|"
    r"ROLLBACK(?:\s+TRANSACTION)?(?:\s+TO(?:\s+SAVEPOINT)?\s+\S+)?|"
    r"SAVEPOINT\s+\S+|"
    r"RELEASE(?:\s+SAVEPOINT)?\s+\S+"
    r")\s*;?\s*$",
    re.IGNORECASE,
)

_PURE_READ_START_RE = re.compile(r"^(?:SELECT|EXPLAIN|VALUES)\b", re.IGNORECASE)
_WITH_START_RE = re.compile(r"^WITH\b", re.IGNORECASE)
_PRAGMA_START_RE = re.compile(r"^PRAGMA\b", re.IGNORECASE)
_MUTATING_KEYWORD_RE = re.compile(
    r"\b(?:INSERT|UPDATE|DELETE|REPLACE|CREATE|DROP|ALTER)\b",
    re.IGNORECASE,
)

_INTEGRITY_ERROR_MARKERS = (
    "unique constraint failed",
    "foreign key constraint failed",
    "not null constraint failed",
    "check constraint failed",
    "primary key constraint failed",
    "sqlite_constraint",
)


def _strip_leading_sql_comments(sql: str) -> str:
    """Strip leading whitespace and SQL comments (``--`` / ``/* ... */``)."""
    return _LEADING_COMMENT_RE.sub("", sql or "").strip()


def _is_tx_control_sql(sql: str) -> bool:
    """Return True if *sql* is a raw SQLite transaction/savepoint control verb."""
    cleaned = _strip_leading_sql_comments(sql)
    if not cleaned:
        return False
    return bool(_TX_CONTROL_RE.match(cleaned))


def _is_idempotent_read_sql(sql: str) -> bool:
    """Return True iff *sql* is safely retryable on transient 502/503/504 or read errors."""
    cleaned = _strip_leading_sql_comments(sql)
    if not cleaned:
        return False
    if _PURE_READ_START_RE.match(cleaned):
        return True
    if _WITH_START_RE.match(cleaned):
        return not _MUTATING_KEYWORD_RE.search(cleaned)
    if _PRAGMA_START_RE.match(cleaned):
        return "=" not in cleaned
    return False


def _derive_batch_endpoint(endpoint: str) -> str:
    """Derive the ``/batch`` endpoint from a ``/query`` endpoint URL."""
    parts = urlsplit(endpoint)
    path = parts.path or ""
    if path.endswith("/query"):
        batch_path = path[: -len("/query")] + "/batch"
    elif path.endswith("/query/"):
        batch_path = path[: -len("/query/")] + "/batch"
    else:
        batch_path = path.rstrip("/") + "/batch"
    return urlunsplit((parts.scheme, parts.netloc, batch_path, parts.query, ""))


def _endpoint_origin(endpoint: str) -> str:
    """Return ``scheme://netloc`` for shared HTTP client pooling (secret-free)."""
    parts = urlsplit(endpoint)
    return f"{parts.scheme}://{parts.netloc}"


def _scrub_secret(message: str, secret: str | None) -> str:
    """Remove any accidental occurrence of the bridge secret from exception text."""
    if not secret:
        return message
    return message.replace(secret, "[REDACTED]")


def _serialize_param(value: Any) -> Any:
    """Convert a Python DBAPI parameter into a JSON-serializable Cloudflare D1 binding."""
    if value is None:
        return None
    if isinstance(value, bool):
        return 1 if value else 0
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        if not math.isfinite(value):
            raise DataError("Non-finite float parameter cannot be sent to Cloudflare D1.")
        return value
    if isinstance(value, str):
        return value
    if isinstance(value, Decimal):
        as_float = float(value)
        if not math.isfinite(as_float):
            raise DataError("Non-finite Decimal parameter cannot be sent to Cloudflare D1.")
        return as_float
    if isinstance(value, datetime):
        return value.isoformat()
    if isinstance(value, date):
        return value.isoformat()
    if isinstance(value, (bytes, bytearray, memoryview)):
        raw = bytes(value)
        try:
            return raw.decode("utf-8")
        except UnicodeDecodeError:
            return base64.b64encode(raw).decode("ascii")
    if isinstance(value, (dict, list)):
        return json.dumps(value)
    raise ProgrammingError(f"Unsupported Cloudflare D1 parameter type: {type(value).__name__}")


def _sql_literal_for_d1(value: Any) -> str | None:
    """Render a safe scalar D1 parameter as an inline SQLite literal, or `None` to keep bound."""
    if value is None:
        return "NULL"
    if isinstance(value, bool):
        return "1" if value else "0"
    if isinstance(value, int):
        return str(value)
    if isinstance(value, float):
        return repr(value) if math.isfinite(value) else None
    if isinstance(value, str):
        if "\x00" in value or len(value.encode("utf-8")) > 256:
            return None
        return "'" + value.replace("'", "''") + "'"
    return None


def _compact_params_for_d1(
    sql: str,
    params: list[Any],
    *,
    max_params: int = D1_SAFE_MAX_BOUND_PARAMS,
    max_sql_bytes: int = D1_SAFE_MAX_SQL_BYTES,
) -> tuple[str, list[Any]]:
    """Inline excess scalar `?` parameters when a query exceeds Cloudflare D1's 100-param cap.

    Normal queries (<= `max_params`) are returned untouched. When `len(params) > max_params`,
    walks `sql` with a SQLite-aware scanner (ignoring quoted strings, quoted identifiers, and
    `--`/`/* */` comments) and replaces eligible `?` placeholders with SQLite literals until
    remaining bound parameters are <= `max_params` while keeping SQL length <= `max_sql_bytes`.
    """
    if len(params) <= max_params:
        return sql, params

    # Locate every unquoted `?` placeholder in `sql`.
    placeholder_positions: list[int] = []
    pos = 0
    length = len(sql)
    while pos < length:
        ch = sql[pos]
        if ch == "-" and pos + 1 < length and sql[pos + 1] == "-":
            pos += 2
            while pos < length and sql[pos] != "\n":
                pos += 1
            continue
        if ch == "/" and pos + 1 < length and sql[pos + 1] == "*":
            end = sql.find("*/", pos + 2)
            if end == -1:
                return sql, params
            pos = end + 2
            continue
        if ch in ("'", '"', "`"):
            pos += 1
            while pos < length:
                if sql[pos] == ch:
                    pos += 1
                    if pos < length and sql[pos] == ch:
                        pos += 1
                        continue
                    break
                pos += 1
            continue
        if ch == "[":
            end = sql.find("]", pos + 1)
            if end == -1:
                return sql, params
            pos = end + 1
            continue
        if ch == "?":
            placeholder_positions.append(pos)
        pos += 1

    if len(placeholder_positions) != len(params):
        return sql, params

    need_to_inline = len(params) - max_params
    inlined_map: dict[int, str] = {}
    est_bytes = len(sql.encode("utf-8"))

    # Pass 1: inline numeric/null literals first (most compact, e.g. IN (1, 2, 3, ...)).
    for idx, val in enumerate(params):
        if len(inlined_map) >= need_to_inline:
            break
        if isinstance(val, str):
            continue
        lit = _sql_literal_for_d1(val)
        if lit is None:
            continue
        delta = len(lit.encode("utf-8")) - 1
        if est_bytes + delta > max_sql_bytes:
            break
        inlined_map[idx] = lit
        est_bytes += delta

    # Pass 2: if still above max_params, inline short properly-quoted strings.
    if len(inlined_map) < need_to_inline:
        for idx, val in enumerate(params):
            if len(inlined_map) >= need_to_inline:
                break
            if idx in inlined_map or not isinstance(val, str):
                continue
            lit = _sql_literal_for_d1(val)
            if lit is None:
                continue
            delta = len(lit.encode("utf-8")) - 1
            if est_bytes + delta > max_sql_bytes:
                break
            inlined_map[idx] = lit
            est_bytes += delta

    if not inlined_map:
        return sql, params

    parts: list[str] = []
    remaining_params: list[Any] = []
    last = 0
    for idx, p_pos in enumerate(placeholder_positions):
        parts.append(sql[last:p_pos])
        if idx in inlined_map:
            parts.append(inlined_map[idx])
        else:
            parts.append("?")
            remaining_params.append(params[idx])
        last = p_pos + 1
    parts.append(sql[last:])
    return "".join(parts), remaining_params


def _normalize_params(parameters: Any) -> list[Any]:
    """Normalize DBAPI ``qmark`` parameters to a JSON-serializable list."""
    if parameters is None:
        return []
    if isinstance(parameters, dict):
        if not parameters:
            return []
        raise ProgrammingError(
            "D1 DBAPI uses 'qmark' positional parameters; mapping parameters are not supported."
        )
    if isinstance(parameters, (str, bytes, bytearray)):
        raise ProgrammingError("D1 parameters must be a sequence of bind values, not a scalar string.")
    if isinstance(parameters, Sequence):
        return [_serialize_param(v) for v in parameters]
    if isinstance(parameters, Iterable):
        return [_serialize_param(v) for v in parameters]
    raise ProgrammingError(f"Unsupported D1 parameters container: {type(parameters).__name__}")


def _raise_d1_error(
    *,
    status_code: int,
    payload: dict[str, Any] | None,
    fallback_text: str,
    secret: str | None,
) -> None:
    """Translate a D1 HTTP bridge error response into the matching PEP 249 exception."""
    if status_code in (401, 403):
        raise OperationalError(f"D1 bridge authentication failed (HTTP {status_code}).")

    err_code = ""
    err_msg = ""
    if isinstance(payload, dict):
        err_code = str(payload.get("code") or "").strip().upper()
        err_msg = str(payload.get("error") or "").strip()

    if not err_msg:
        snippet = (fallback_text or "").strip()[:300]
        err_msg = snippet or f"D1 bridge request failed (HTTP {status_code})."

    safe_msg = _scrub_secret(err_msg, secret)
    lower_msg = safe_msg.lower()

    if err_code.startswith("SQLITE_CONSTRAINT") or any(
        marker in lower_msg for marker in _INTEGRITY_ERROR_MARKERS
    ):
        raise IntegrityError(safe_msg)

    if err_code in {
        "D1_TX_UNSUPPORTED",
        "BAD_REQUEST",
        "INVALID_REQUEST",
        "INVALID_PARAMS",
        "INVALID_JSON",
    }:
        raise ProgrammingError(safe_msg)

    if err_code:
        raise OperationalError(f"{err_code}: {safe_msg}")
    raise OperationalError(safe_msg)


# ---------------------------------------------------------------------------
# Thread-safe shared httpx.Client pool
# ---------------------------------------------------------------------------

_client_pool_lock = threading.Lock()
_shared_clients: dict[tuple[str, float], httpx.Client] = {}
_transport_clients: WeakKeyDictionary[httpx.BaseTransport, dict[float, httpx.Client]] = (
    WeakKeyDictionary()
)


def _create_http_client(
    *,
    timeout: float,
    transport: httpx.BaseTransport | None = None,
) -> httpx.Client:
    """Construct a keep-alive ``httpx.Client`` configured for D1 bridge traffic."""
    kwargs: dict[str, Any] = {
        "timeout": httpx.Timeout(timeout, connect=min(10.0, timeout)),
        "follow_redirects": False,
    }
    if transport is not None:
        kwargs["transport"] = transport
    else:
        kwargs["limits"] = httpx.Limits(
            max_connections=100,
            max_keepalive_connections=20,
            keepalive_expiry=30.0,
        )
    return httpx.Client(**kwargs)


def _get_shared_client(
    *,
    endpoint: str,
    timeout: float,
    client: httpx.Client | None = None,
    transport: httpx.BaseTransport | None = None,
) -> httpx.Client:
    """Return a reusable, thread-safe ``httpx.Client`` for *endpoint*."""
    if client is not None:
        return client
    if transport is not None:
        with _client_pool_lock:
            try:
                by_timeout = _transport_clients.get(transport)
                if by_timeout is None:
                    by_timeout = {}
                    _transport_clients[transport] = by_timeout
                cached = by_timeout.get(timeout)
                if cached is None or cached.is_closed:
                    cached = _create_http_client(timeout=timeout, transport=transport)
                    by_timeout[timeout] = cached
                return cached
            except TypeError:
                # Slotted custom transport without __weakref__; create an unpooled client.
                return _create_http_client(timeout=timeout, transport=transport)

    pool_key = (_endpoint_origin(endpoint), timeout)
    with _client_pool_lock:
        cached = _shared_clients.get(pool_key)
        if cached is None or cached.is_closed:
            cached = _create_http_client(timeout=timeout)
            _shared_clients[pool_key] = cached
        return cached


def close_d1_clients() -> None:
    """Close and clear all pooled D1 HTTP clients (useful for process shutdown or tests)."""
    with _client_pool_lock:
        clients = list(_shared_clients.values())
        _shared_clients.clear()
        for by_timeout in list(_transport_clients.values()):
            clients.extend(by_timeout.values())
        _transport_clients.clear()
    for client in clients:
        try:
            client.close()
        except Exception:
            pass


# ---------------------------------------------------------------------------
# DBAPI 2.0 Cursor & Connection
# ---------------------------------------------------------------------------


class D1Cursor:
    """PEP 249 cursor backed by the Cloudflare D1 HTTP JSON bridge."""

    def __init__(self, connection: D1Connection) -> None:
        self._connection = connection
        self._closed = False
        self.arraysize: int = 1
        self.description: tuple[tuple[str, None, None, None, None, None, None], ...] | None = None
        self.rowcount: int = -1
        self.lastrowid: int | None = None
        self._rows: list[tuple[Any, ...]] = []
        self._row_idx: int = 0

    def _ensure_open(self) -> None:
        if self._closed or self._connection._closed:
            raise ProgrammingError("Cannot operate on a closed D1 cursor or connection.")

    def _reset_result(self) -> None:
        self.description = None
        self.rowcount = -1
        self.lastrowid = None
        self._rows = []
        self._row_idx = 0

    def _apply_query_result(self, result: dict[str, Any], *, is_pure_read: bool) -> None:
        returns_rows = bool(result.get("returnsRows"))
        columns = result.get("columns") or []
        rows = result.get("rows") or []
        meta = result.get("meta") if isinstance(result.get("meta"), dict) else {}

        changes = meta.get("changes")
        last_row_id = meta.get("lastRowId")
        if last_row_id is None and "last_row_id" in meta:
            last_row_id = meta.get("last_row_id")

        self.lastrowid = int(last_row_id) if last_row_id is not None else None

        if returns_rows:
            self._rows = [tuple(row) for row in rows]
            self._row_idx = 0
            if columns:
                self.description = tuple(
                    (str(col), None, None, None, None, None, None) for col in columns
                )
            else:
                # Non-None empty description preserves row-returning semantics on 0-row queries.
                # D1HTTPDialect.do_execute further enriches this from compiled column metadata.
                self.description = ()
            if not is_pure_read and changes is not None:
                self.rowcount = int(changes)
            else:
                self.rowcount = -1
        else:
            self._rows = []
            self._row_idx = 0
            self.description = None
            self.rowcount = int(changes) if changes is not None else -1

    def execute(self, operation: str, parameters: Any = None) -> D1Cursor:
        self._ensure_open()
        self._reset_result()

        if not isinstance(operation, str) or not operation.strip():
            raise ProgrammingError("SQL operation must be a non-empty string.")

        # Cloudflare D1 auto-commits every statement and rejects interactive tx control SQL.
        if _is_tx_control_sql(operation):
            return self

        bound_params = _normalize_params(parameters)
        exec_sql, bound_params = _compact_params_for_d1(operation, bound_params)
        is_read = _is_idempotent_read_sql(exec_sql)

        capture = self._connection._capture_batch
        if capture is not None:
            if not is_read:
                raise ProgrammingError(
                    "execute_read_batch only accepts read-only SELECT/WITH statements."
                )
            capture.append((exec_sql, bound_params))
            self._rows = []
            self._row_idx = 0
            self.description = ()
            self.rowcount = -1
            return self

        prefetched = self._connection._prefetched_batch
        if prefetched:
            cached_sql, cached_params, cached_payload = prefetched[0]
            if cached_sql == exec_sql and cached_params == bound_params:
                prefetched.popleft()
                self._apply_query_result(cached_payload, is_pure_read=is_read)
                return self

        payload = self._connection._post_json(
            self._connection._endpoint,
            {"sql": exec_sql, "params": bound_params},
            idempotent_read=is_read,
        )
        self._apply_query_result(payload, is_pure_read=is_read)
        return self

    def executemany(self, operation: str, seq_of_parameters: Iterable[Any]) -> D1Cursor:
        self._ensure_open()
        self._reset_result()

        if not isinstance(operation, str) or not operation.strip():
            raise ProgrammingError("SQL operation must be a non-empty string.")

        if _is_tx_control_sql(operation):
            return self

        param_lists = [_normalize_params(p) for p in seq_of_parameters]
        if not param_lists:
            self.rowcount = 0
            return self

        is_read = _is_idempotent_read_sql(operation)
        total_changes = 0
        saw_changes = False
        last_row_id: int | None = None
        chunk_size = self._connection._batch_chunk_size

        for start in range(0, len(param_lists), chunk_size):
            chunk = param_lists[start : start + chunk_size]
            statements = [{"sql": operation, "params": params} for params in chunk]
            payload = self._connection._post_json(
                self._connection._batch_endpoint,
                {"statements": statements},
                idempotent_read=is_read,
            )
            results = payload.get("results")
            if not isinstance(results, list) or len(results) != len(chunk):
                raise OperationalError("D1 batch bridge returned malformed results array.")
            for item in results:
                if not isinstance(item, dict):
                    raise OperationalError("D1 batch bridge returned non-object statement result.")
                meta = item.get("meta") if isinstance(item.get("meta"), dict) else {}
                changes = meta.get("changes")
                if changes is not None:
                    total_changes += int(changes)
                    saw_changes = True
                item_last_id = meta.get("lastRowId")
                if item_last_id is None and "last_row_id" in meta:
                    item_last_id = meta.get("last_row_id")
                if item_last_id is not None:
                    last_row_id = int(item_last_id)

        self.description = None
        self.rowcount = total_changes if saw_changes else -1
        self.lastrowid = last_row_id
        return self

    def fetchone(self) -> tuple[Any, ...] | None:
        self._ensure_open()
        if self._row_idx >= len(self._rows):
            return None
        row = self._rows[self._row_idx]
        self._row_idx += 1
        return row

    def fetchmany(self, size: int | None = None) -> list[tuple[Any, ...]]:
        self._ensure_open()
        count = self.arraysize if size is None else max(0, int(size))
        if count == 0 or self._row_idx >= len(self._rows):
            return []
        end = self._row_idx + count
        batch = self._rows[self._row_idx : end]
        self._row_idx = min(end, len(self._rows))
        return batch

    def fetchall(self) -> list[tuple[Any, ...]]:
        self._ensure_open()
        if self._row_idx >= len(self._rows):
            return []
        remaining = self._rows[self._row_idx :]
        self._row_idx = len(self._rows)
        return remaining

    def setinputsizes(self, sizes: Any) -> None:
        return None

    def setoutputsize(self, size: Any, column: Any = None) -> None:
        return None

    def close(self) -> None:
        self._closed = True
        self._rows = []
        self._row_idx = 0

    def __iter__(self) -> D1Cursor:
        return self

    def __next__(self) -> tuple[Any, ...]:
        row = self.fetchone()
        if row is None:
            raise StopIteration
        return row

    def __enter__(self) -> D1Cursor:
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()


class D1Connection:
    """PEP 249 connection backed by a shared pooled ``httpx.Client``."""

    def __init__(
        self,
        *,
        endpoint: str,
        secret: str | None = None,
        timeout: float = DEFAULT_TIMEOUT_SECONDS,
        max_retries: int = DEFAULT_MAX_RETRIES,
        batch_chunk_size: int = DEFAULT_BATCH_CHUNK_SIZE,
        client: httpx.Client | None = None,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        if not endpoint:
            raise InterfaceError("D1 endpoint URL must be non-empty.")
        self._endpoint = endpoint
        self._batch_endpoint = _derive_batch_endpoint(endpoint)
        self._secret = secret or None
        self._timeout = max(0.1, float(timeout))
        self._max_retries = max(0, int(max_retries))
        self._batch_chunk_size = max(1, int(batch_chunk_size))
        self._client = _get_shared_client(
            endpoint=self._endpoint,
            timeout=self._timeout,
            client=client,
            transport=transport,
        )
        self._closed = False
        self._capture_batch: list[tuple[str, list[Any]]] | None = None
        self._prefetched_batch: deque[tuple[str, list[Any], dict[str, Any]]] | None = None

    def _execute_read_batch_raw(
        self, statements: Sequence[tuple[str, list[Any]]]
    ) -> list[dict[str, Any]]:
        """Execute multiple pure-read SQL statements via ``POST /batch`` in chunked round-trips."""
        if not statements:
            return []
        all_results: list[dict[str, Any]] = []
        chunk_size = self._batch_chunk_size
        for start in range(0, len(statements), chunk_size):
            chunk = statements[start : start + chunk_size]
            body = {
                "statements": [{"sql": sql, "params": params} for sql, params in chunk]
            }
            payload = self._post_json(
                self._batch_endpoint,
                body,
                idempotent_read=True,
            )
            results = payload.get("results")
            if not isinstance(results, list) or len(results) != len(chunk):
                raise OperationalError("D1 batch bridge returned malformed results array.")
            for item in results:
                if not isinstance(item, dict):
                    raise OperationalError(
                        "D1 batch bridge returned non-object statement result."
                    )
                all_results.append(item)
        return all_results

    def _headers(self) -> dict[str, str]:
        headers = {
            "Content-Type": "application/json",
            "Accept": "application/json",
        }
        if self._secret:
            headers["X-Bisect-Internal-Secret"] = self._secret
        return headers

    def _post_json(
        self,
        url: str,
        body: dict[str, Any],
        *,
        idempotent_read: bool,
    ) -> dict[str, Any]:
        headers = self._headers()
        attempts = self._max_retries + 1

        for attempt in range(attempts):
            has_retry = attempt < attempts - 1
            t0 = time.perf_counter()
            try:
                response = self._client.post(url, json=body, headers=headers)
            except (httpx.ConnectError, httpx.ConnectTimeout) as exc:
                # Request was never transmitted; safe to retry even for writes.
                if has_retry:
                    time.sleep(_RETRY_BACKOFF_SECONDS[min(attempt, len(_RETRY_BACKOFF_SECONDS) - 1)])
                    continue
                safe_detail = _scrub_secret(str(exc), self._secret)
                raise OperationalError(f"D1 bridge connection failed: {safe_detail}") from exc
            except (httpx.RemoteProtocolError, httpx.ReadError, httpx.ReadTimeout) as exc:
                # Server may have received the request; retry only for idempotent reads.
                if has_retry and idempotent_read:
                    time.sleep(_RETRY_BACKOFF_SECONDS[min(attempt, len(_RETRY_BACKOFF_SECONDS) - 1)])
                    continue
                safe_detail = _scrub_secret(str(exc), self._secret)
                raise OperationalError(f"D1 bridge transport error: {safe_detail}") from exc
            except httpx.HTTPError as exc:
                safe_detail = _scrub_secret(str(exc), self._secret)
                raise OperationalError(f"D1 bridge HTTP error: {safe_detail}") from exc

            stats = _D1_REQUEST_TIMING.get()
            if stats is not None:
                stats[0] += 1.0
                stats[1] += (time.perf_counter() - t0) * 1000.0
                raw_d1_ms = response.headers.get("X-D1-Duration-Ms")
                if raw_d1_ms:
                    try:
                        stats[2] += float(raw_d1_ms)
                    except ValueError:
                        pass
                stats[3] += float(len(response.content))

            if response.status_code in _RETRYABLE_STATUS_CODES and has_retry and idempotent_read:
                time.sleep(_RETRY_BACKOFF_SECONDS[min(attempt, len(_RETRY_BACKOFF_SECONDS) - 1)])
                continue

            payload: dict[str, Any] | None = None
            try:
                parsed = response.json()
                if isinstance(parsed, dict):
                    payload = parsed
            except ValueError:
                payload = None

            if response.status_code != 200 or payload is None or payload.get("ok") is not True:
                if response.status_code == 200 and payload is None:
                    raise OperationalError("D1 bridge returned invalid JSON response.")
                _raise_d1_error(
                    status_code=response.status_code,
                    payload=payload,
                    fallback_text=response.text,
                    secret=self._secret,
                )

            assert payload is not None
            return payload

        raise OperationalError("D1 bridge request exhausted retries.")

    def cursor(self) -> D1Cursor:
        if self._closed:
            raise ProgrammingError("Cannot create cursor on a closed D1 connection.")
        return D1Cursor(self)

    def commit(self) -> None:
        if self._closed:
            raise ProgrammingError("Cannot commit a closed D1 connection.")
        # D1 auto-commits every statement.
        return None

    def rollback(self) -> None:
        if self._closed:
            raise ProgrammingError("Cannot rollback a closed D1 connection.")
        # D1 does not support interactive multi-statement transactions.
        return None

    def close(self) -> None:
        self._closed = True

    def __enter__(self) -> D1Connection:
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()

    def __repr__(self) -> str:
        return f"D1Connection(endpoint={self._endpoint!r}, closed={self._closed})"


def connect(
    endpoint: str,
    *,
    secret: str | None = None,
    timeout: float = DEFAULT_TIMEOUT_SECONDS,
    max_retries: int = DEFAULT_MAX_RETRIES,
    batch_chunk_size: int = DEFAULT_BATCH_CHUNK_SIZE,
    client: httpx.Client | None = None,
    transport: httpx.BaseTransport | None = None,
) -> D1Connection:
    """Open a PEP 249 connection to a Cloudflare D1 HTTP bridge endpoint."""
    return D1Connection(
        endpoint=endpoint,
        secret=secret,
        timeout=timeout,
        max_retries=max_retries,
        batch_chunk_size=batch_chunk_size,
        client=client,
        transport=transport,
    )


# ---------------------------------------------------------------------------
# SQLAlchemy 2.x D1HTTPDialect & D1HTTPSDialect
# ---------------------------------------------------------------------------


class D1HTTPDialect(SQLiteDialect):
    """SQLAlchemy dialect targeting Cloudflare D1 over HTTP (``d1+http://...``)."""

    # Keep ``name = "sqlite"`` so SQLite SQL compilation, JsonType, DateTime, Boolean,
    # RETURNING, and every ``dialect.name == "postgresql"`` guard take the SQLite branch.
    name = "sqlite"
    driver = "d1_http"
    _d1_scheme = "http"

    paramstyle = "qmark"
    supports_statement_cache = True
    supports_sane_rowcount = True
    supports_sane_multi_rowcount = False
    supports_native_boolean = False

    # Cloudflare D1 enforces a hard ceiling of 100 bound parameters per SQL statement.
    insertmanyvalues_max_parameters = 95
    insertmanyvalues_page_size = 50

    @classmethod
    def import_dbapi(cls) -> Any:
        return sys.modules[__name__]

    def create_connect_args(self, url: URL) -> tuple[list[Any], dict[str, Any]]:
        host = (url.host or "").strip()
        if not host:
            raise InterfaceError(
                f"Invalid D1 database URL (missing host): {url.render_as_string(hide_password=True)}"
            )
        if ":" in host and not (host.startswith("[") and host.endswith("]")):
            formatted_host = f"[{host}]"
        else:
            formatted_host = host

        netloc = f"{formatted_host}:{url.port}" if url.port is not None else formatted_host
        raw_path = (url.database or "").strip()
        path = "/" + raw_path.lstrip("/") if raw_path else "/query"
        endpoint = f"{self._d1_scheme}://{netloc}{path}"

        # Prefer URL password when explicitly provided; otherwise fall back to internal dispatch secret.
        # The secret is never embedded in the reconstructed HTTP endpoint URL.
        url_password = (url.password or "").strip()
        env_secret = os.environ.get("BISECT_INTERNAL_DISPATCH_SECRET", "").strip()
        secret = url_password or env_secret or None

        connect_kwargs: dict[str, Any] = {
            "endpoint": endpoint,
            "secret": secret,
        }

        if "timeout" in url.query:
            raw_timeout = url.query["timeout"]
            if isinstance(raw_timeout, Sequence) and not isinstance(raw_timeout, str):
                raw_timeout = raw_timeout[0]
            try:
                parsed_timeout = float(raw_timeout)
            except (TypeError, ValueError) as exc:
                raise InterfaceError("Invalid numeric 'timeout' query parameter in D1 URL.") from exc
            if not math.isfinite(parsed_timeout) or parsed_timeout <= 0:
                raise InterfaceError("D1 URL 'timeout' query parameter must be a positive finite number.")
            connect_kwargs["timeout"] = parsed_timeout

        if "max_retries" in url.query:
            raw_retries = url.query["max_retries"]
            if isinstance(raw_retries, Sequence) and not isinstance(raw_retries, str):
                raw_retries = raw_retries[0]
            try:
                connect_kwargs["max_retries"] = max(0, int(raw_retries))
            except (TypeError, ValueError) as exc:
                raise InterfaceError(
                    "Invalid integer 'max_retries' query parameter in D1 URL."
                ) from exc

        return [], connect_kwargs

    def _get_server_version_info(self, connection: Any) -> tuple[int, int, int]:
        # Cloudflare D1 runs modern SQLite (>= 3.45); avoid an extra startup HTTP round-trip.
        return sqlite_version_info

    def get_isolation_level(self, dbapi_connection: DBAPIConnection) -> IsolationLevel:
        # Avoid executing ``PRAGMA read_uncommitted`` on first connect.
        return "SERIALIZABLE"

    def get_default_isolation_level(self, dbapi_connection: DBAPIConnection) -> IsolationLevel:
        return "SERIALIZABLE"

    def set_isolation_level(
        self, dbapi_connection: DBAPIConnection, level: IsolationLevel
    ) -> None:
        return None

    def on_connect(self) -> None:
        return None

    # D1 forbids BEGIN / COMMIT / ROLLBACK / SAVEPOINT / RELEASE SQL statements.
    def do_begin(self, dbapi_connection: DBAPIConnection) -> None:
        return None

    def do_commit(self, dbapi_connection: DBAPIConnection) -> None:
        return None

    def do_rollback(self, dbapi_connection: DBAPIConnection) -> None:
        return None

    def do_savepoint(self, connection: Any, name: str) -> None:
        return None

    def do_rollback_to_savepoint(self, connection: Any, name: str) -> None:
        return None

    def do_release_savepoint(self, connection: Any, name: str) -> None:
        return None

    @staticmethod
    def _populate_empty_description(
        cursor: Any,
        context: ExecutionContext | None,
    ) -> None:
        # Cloudflare D1's ``stmt.raw({ columnNames: true })`` and ``stmt.all()`` return no
        # column names when 0 rows match. Populate ``cursor.description`` from SQLAlchemy's
        # compiled result-column metadata so ORM loaders (``db.scalars(select(Model)).all()``,
        # ``db.get(...)``, and 0-row ``RETURNING``) resolve column keys cleanly without error.
        if cursor.description == ():
            result_struct = (
                getattr(context, "result_column_struct", None)
                if context is not None
                else None
            )
            result_columns = result_struct[0] if result_struct else None
            if result_columns:
                cursor.description = tuple(
                    (str(entry[0]), None, None, None, None, None, None)
                    for entry in result_columns
                )
            else:
                # Untyped ``text("SELECT ...")`` queries returning 0 rows have no compiled
                # column struct; supply a 1-column placeholder so ``.scalars().all()`` returns
                # ``[]`` cleanly instead of raising ``IndexError``.
                cursor.description = (("col_0", None, None, None, None, None, None),)

    def do_execute(
        self,
        cursor: Any,
        statement: str,
        parameters: Any,
        context: ExecutionContext | None = None,
    ) -> None:
        cursor.execute(statement, parameters)
        self._populate_empty_description(cursor, context)

    def do_execute_no_params(
        self,
        cursor: Any,
        statement: str,
        context: ExecutionContext | None = None,
    ) -> None:
        cursor.execute(statement)
        self._populate_empty_description(cursor, context)

    def do_executemany(
        self,
        cursor: Any,
        statement: str,
        parameters: Any,
        context: ExecutionContext | None = None,
    ) -> None:
        cursor.executemany(statement, parameters)

    def is_disconnect(self, e: Exception, connection: Any, cursor: Any) -> bool:
        return False


class D1HTTPSDialect(D1HTTPDialect):
    """SQLAlchemy dialect targeting Cloudflare D1 over HTTPS (``d1+https://...``)."""

    driver = "d1_https"
    _d1_scheme = "https"
    supports_statement_cache = True


def register_d1_dialects() -> None:
    """Register ``d1+http://`` and ``d1+https://`` URL schemes with SQLAlchemy."""
    registry.register("d1.http", "roe_bisect.d1_dialect", "D1HTTPDialect")
    registry.register("d1.https", "roe_bisect.d1_dialect", "D1HTTPSDialect")


register_d1_dialects()


# ---------------------------------------------------------------------------
# Engine cache scoping & multi-statement D1 read batching
# ---------------------------------------------------------------------------

_engine_scope_lock = threading.Lock()
_engine_scope_seq = itertools.count(1)


def db_cache_scope_for_engine(engine: Any) -> int:
    """Return a globally unique integer scope ID attached to a SQLAlchemy Engine.

    Prevents process-local caches from ever colliding across distinct test engines
    even if Python reuses memory addresses after garbage collection.
    """
    info = getattr(engine, "info", None)
    if isinstance(info, dict):
        scope = info.get("_bisect_cache_scope")
        if scope is not None:
            return int(scope)
        with _engine_scope_lock:
            scope = info.get("_bisect_cache_scope")
            if scope is None:
                scope = next(_engine_scope_seq)
                info["_bisect_cache_scope"] = scope
            return int(scope)
    return id(engine)


def db_cache_scope(session: Any) -> int:
    """Return the unique cache scope ID for a SQLAlchemy Session or Connection."""
    bind = session.get_bind() if hasattr(session, "get_bind") else session
    engine = getattr(bind, "engine", bind)
    return db_cache_scope_for_engine(engine)


def is_d1_session(session: Any) -> bool:
    """Return True when *session* is bound to a Cloudflare D1 HTTP/HTTPS engine."""
    bind = session.get_bind() if hasattr(session, "get_bind") else session
    driver = getattr(getattr(bind, "dialect", None), "driver", "")
    return driver in ("d1_http", "d1_https")


def execute_read_batch(session: Any, statements: Sequence[Any]) -> list[Any]:
    """Execute multiple independent read-only SQLAlchemy statements in ONE D1 ``/batch`` RTT.

    On Cloudflare D1 (`d1+http://` / `d1+https://`), compiles all statements via SQLAlchemy's
    native compiler (preserving ORM loaders, ``IN (...)`` postcompile expansion, ``DateTime`` /
    ``JSON`` / ``Boolean`` bind/result processors, and parameter compaction), dispatches them in
    one ``POST /batch`` HTTP call, and replays the results through ``session.execute(...)`` so
    every returned SQLAlchemy ``Result`` behaves identically to calling ``session.execute``
    individually. On local SQLite and PostgreSQL, falls back cleanly to sequential execution.
    """
    if not statements:
        return []
    if len(statements) == 1 or not is_d1_session(session):
        return [session.execute(stmt) for stmt in statements]

    # Flush any pending ORM mutations before capturing read-only SQL so capture mode never
    # intercepts an autoflush INSERT/UPDATE.
    if getattr(session, "autoflush", False) and (
        getattr(session, "new", None)
        or getattr(session, "dirty", None)
        or getattr(session, "deleted", None)
    ):
        session.flush()

    raw_conn = session.connection().connection.dbapi_connection
    if not isinstance(raw_conn, D1Connection):
        return [session.execute(stmt) for stmt in statements]

    # Avoid re-entrant batching if already inside a capture/replay scope.
    if raw_conn._capture_batch is not None or raw_conn._prefetched_batch is not None:
        return [session.execute(stmt) for stmt in statements]

    captured: list[tuple[str, list[Any]]] = []
    raw_conn._capture_batch = captured
    try:
        with session.no_autoflush:
            for stmt in statements:
                res = session.execute(stmt)
                res.close()
    finally:
        raw_conn._capture_batch = None

    if not captured:
        return [session.execute(stmt) for stmt in statements]

    raw_results = raw_conn._execute_read_batch_raw(captured)
    prefetched: deque[tuple[str, list[Any], dict[str, Any]]] = deque(
        (sql, params, payload)
        for (sql, params), payload in zip(captured, raw_results, strict=True)
    )
    raw_conn._prefetched_batch = prefetched
    try:
        return [session.execute(stmt) for stmt in statements]
    finally:
        raw_conn._prefetched_batch = None
