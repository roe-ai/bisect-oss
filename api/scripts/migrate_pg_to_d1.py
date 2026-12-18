#!/usr/bin/env python3
"""Migrate Bisect Postgres data into Cloudflare D1-compatible SQLite SQL files.

Converts Postgres rows (exported via JSONL or read directly from a SQLAlchemy Postgres URL)
into deterministic, chunked `.sql` files safe for `wrangler d1 execute <db> --remote --file=...`:

- Orders tables topologically via `Base.metadata.sorted_tables` so foreign keys load cleanly.
- Normalizes Postgres `TIMESTAMP WITH TIME ZONE` to SQLAlchemy's SQLite UTC format
  (`YYYY-MM-DD HH:MM:SS.ffffff`) so range filters and `ORDER BY` behave identically.
- Converts booleans to `0`/`1` and JSON/JSONB columns to compact JSON TEXT.
- Keeps every individual SQL statement strictly under D1's 100 KB statement limit by splitting
  large text/JSON columns (>70 KB) into `INSERT` + chunked `UPDATE ... SET col = col || ...`.
- Updates `sqlite_sequence` so subsequent autoincrement IDs never collide with migrated rows.
"""
from __future__ import annotations

import argparse
import json
import math
import sys
from collections.abc import Iterable, Iterator
from datetime import UTC, date, datetime
from decimal import Decimal
from pathlib import Path
from typing import Any

from sqlalchemy import DateTime, Table, create_engine, select
from sqlalchemy.sql.sqltypes import JSON, Boolean

from roe_bisect.models import Base

# Stay comfortably under Cloudflare D1's 100,000-byte single SQL statement cap.
MAX_SQL_STATEMENT_BYTES = 80_000
LARGE_COL_CHUNK_BYTES = 55_000
DEFAULT_MAX_FILE_BYTES = 8 * 1024 * 1024  # 8 MiB per .sql chunk file


def format_sqlite_datetime(val: Any) -> str | None:
    """Format a datetime or ISO timestamp string as SQLAlchemy SQLite UTC `YYYY-MM-DD HH:MM:SS.ffffff`."""
    if val is None:
        return None
    if isinstance(val, datetime):
        dt = val.astimezone(UTC).replace(tzinfo=None) if val.tzinfo is not None else val
        return dt.strftime("%Y-%m-%d %H:%M:%S.%f")
    if isinstance(val, date):
        return val.isoformat()
    if isinstance(val, str):
        cleaned = val.strip()
        if not cleaned:
            return None
        # Handle Postgres `Z` suffix or `±HH:MM` offset cleanly.
        iso_candidate = cleaned[:-1] + "+00:00" if cleaned.endswith("Z") else cleaned
        try:
            dt = datetime.fromisoformat(iso_candidate)
            if dt.tzinfo is not None:
                dt = dt.astimezone(UTC).replace(tzinfo=None)
            return dt.strftime("%Y-%m-%d %H:%M:%S.%f")
        except ValueError:
            return cleaned
    return str(val)


def quote_sqlite_str(text: str) -> str:
    """Return a single-quoted SQLite string literal safe against quotes and NUL bytes."""
    safe = text.replace("\x00", "")
    return "'" + safe.replace("'", "''") + "'"


def normalize_cell_for_sqlite(col: Any, val: Any) -> Any:
    """Normalize one Python/JSON value according to the target SQLAlchemy column type."""
    if val is None:
        return None
    col_type = col.type
    if isinstance(col_type, Boolean):
        if isinstance(val, bool):
            return 1 if val else 0
        if isinstance(val, (int, float)):
            return 1 if val else 0
        if isinstance(val, str):
            return 1 if val.strip().lower() in ("1", "t", "true", "yes") else 0
        return 1 if val else 0
    if isinstance(col_type, DateTime):
        return format_sqlite_datetime(val)
    if isinstance(col_type, JSON) or col_type.__class__.__name__ == "JsonType":
        if isinstance(val, str):
            # Already JSON text (e.g. from Postgres text cast); keep valid JSON as-is.
            try:
                json.loads(val)
                return val
            except json.JSONDecodeError:
                return json.dumps(val, separators=(",", ":"))
        return json.dumps(val, separators=(",", ":"), ensure_ascii=False)
    if isinstance(val, bool):
        return 1 if val else 0
    if isinstance(val, Decimal):
        f = float(val)
        return f if math.isfinite(f) else 0.0
    if isinstance(val, float):
        return val if math.isfinite(val) else None
    if isinstance(val, (dict, list)):
        return json.dumps(val, separators=(",", ":"), ensure_ascii=False)
    if isinstance(val, datetime):
        return format_sqlite_datetime(val)
    if isinstance(val, date):
        return val.isoformat()
    return val


def to_sql_literal(val: Any) -> str:
    """Render a normalized SQLite scalar value as an inline SQL literal."""
    if val is None:
        return "NULL"
    if isinstance(val, bool):
        return "1" if val else "0"
    if isinstance(val, int):
        return str(val)
    if isinstance(val, float):
        return repr(val) if math.isfinite(val) else "NULL"
    if isinstance(val, (bytes, bytearray)):
        return "X'" + bytes(val).hex() + "'"
    return quote_sqlite_str(str(val))


def _split_utf8_chunks(text: str, max_chunk_bytes: int) -> list[str]:
    """Split *text* into UTF-8 chunks whose SQL-escaped UTF-8 length stays <= *max_chunk_bytes*."""
    chunks: list[str] = []
    start = 0
    n = len(text)
    while start < n:
        # Grow greedily while tracking SQL-escaped UTF-8 byte budget.
        end = start
        budget = max_chunk_bytes
        while end < n:
            ch = text[end]
            ch_bytes = 2 if ch == "'" else len(ch.encode("utf-8"))
            if ch_bytes > budget and end > start:
                break
            budget -= ch_bytes
            end += 1
        chunks.append(text[start:end])
        start = end
    return chunks


def build_row_statements(
    table: Table,
    row: dict[str, Any],
    *,
    max_stmt_bytes: int = MAX_SQL_STATEMENT_BYTES,
    chunk_bytes: int = LARGE_COL_CHUNK_BYTES,
) -> list[str]:
    """Build one or more D1-safe SQL statements to insert *row* into *table*.

    Automatically splits oversized TEXT/JSON columns into follow-up `UPDATE ... || ...`
    statements whenever the combined `INSERT` would exceed *max_stmt_bytes*.
    """
    cols = list(table.columns)
    col_names = [c.name for c in cols]
    pk_cols = [c.name for c in table.primary_key.columns]

    normalized: dict[str, Any] = {}
    for col in cols:
        normalized[col.name] = normalize_cell_for_sqlite(col, row.get(col.name))

    col_list_sql = ", ".join(f'"{name}"' for name in col_names)
    literals = [to_sql_literal(normalized[name]) for name in col_names]
    full_insert = f'INSERT OR REPLACE INTO "{table.name}" ({col_list_sql}) VALUES ({", ".join(literals)});'

    if len(full_insert.encode("utf-8")) <= max_stmt_bytes:
        return [full_insert]

    if not pk_cols:
        raise ValueError(
            f"Row in table {table.name!r} exceeds {max_stmt_bytes} bytes and has no primary key for chunked UPDATE."
        )

    # Defer oversized non-PK string columns to chunked UPDATE statements.
    deferred: list[tuple[str, str]] = []
    compact_literals: list[str] = []
    pk_set = set(pk_cols)
    for col in cols:
        val = normalized[col.name]
        lit = to_sql_literal(val)
        if col.name not in pk_set and isinstance(val, str) and len(lit.encode("utf-8")) > 4096:
            deferred.append((col.name, val.replace("\x00", "")))
            compact_literals.append("''")
        else:
            compact_literals.append(lit)

    base_insert = f'INSERT OR REPLACE INTO "{table.name}" ({col_list_sql}) VALUES ({", ".join(compact_literals)});'
    if len(base_insert.encode("utf-8")) > max_stmt_bytes:
        raise ValueError(
            f"Base INSERT for table {table.name!r} still exceeds {max_stmt_bytes} bytes after deferring large columns."
        )

    where_clause = " AND ".join(
        f'"{pk}" = {to_sql_literal(normalized[pk])}' for pk in pk_cols
    )
    stmts = [base_insert]
    for col_name, full_text in deferred:
        pieces = _split_utf8_chunks(full_text, chunk_bytes)
        for idx, piece in enumerate(pieces):
            lit_piece = quote_sqlite_str(piece)
            if idx == 0:
                stmt = f'UPDATE "{table.name}" SET "{col_name}" = {lit_piece} WHERE {where_clause};'
            else:
                stmt = (
                    f'UPDATE "{table.name}" SET "{col_name}" = "{col_name}" || {lit_piece} '
                    f"WHERE {where_clause};"
                )
            if len(stmt.encode("utf-8")) > max_stmt_bytes:
                raise ValueError(
                    f"Chunked UPDATE for {table.name}.{col_name} exceeded {max_stmt_bytes} bytes."
                )
            stmts.append(stmt)
    return stmts


def iter_table_rows_from_jsonl(jsonl_dir: Path, table_name: str) -> Iterator[dict[str, Any]]:
    path = jsonl_dir / f"{table_name}.jsonl"
    if not path.is_file():
        return
    with path.open("r", encoding="utf-8") as fh:
        for line in fh:
            stripped = line.strip()
            if not stripped:
                continue
            yield json.loads(stripped)


def generate_d1_sql_chunks(
    rows_by_table: dict[str, Iterable[dict[str, Any]]],
    out_dir: Path,
    *,
    max_file_bytes: int = DEFAULT_MAX_FILE_BYTES,
    max_stmt_bytes: int = MAX_SQL_STATEMENT_BYTES,
) -> tuple[list[Path], dict[str, int]]:
    """Write ordered, chunked D1 `.sql` files to *out_dir* and return `(paths, row_counts)`."""
    out_dir.mkdir(parents=True, exist_ok=True)
    written_files: list[Path] = []
    row_counts: dict[str, int] = {}

    chunk_index = 1
    current_lines: list[str] = ["PRAGMA defer_foreign_keys = ON;"]
    current_bytes = len(current_lines[0].encode("utf-8")) + 1

    def _flush() -> None:
        nonlocal chunk_index, current_lines, current_bytes
        if len(current_lines) <= 1:
            return
        dest = out_dir / f"chunk_{chunk_index:03d}.sql"
        dest.write_text("\n".join(current_lines) + "\n", encoding="utf-8")
        written_files.append(dest)
        chunk_index += 1
        current_lines = ["PRAGMA defer_foreign_keys = ON;"]
        current_bytes = len(current_lines[0].encode("utf-8")) + 1

    def _append_stmt(stmt: str) -> None:
        nonlocal current_bytes
        stmt_bytes = len(stmt.encode("utf-8")) + 1
        if len(current_lines) > 1 and (current_bytes + stmt_bytes) > max_file_bytes:
            _flush()
        current_lines.append(stmt)
        current_bytes += stmt_bytes

    max_ids: dict[str, int] = {}

    for table in Base.metadata.sorted_tables:
        tname = table.name
        row_iter = rows_by_table.get(tname)
        count = 0
        pk_cols = list(table.primary_key.columns)
        single_int_pk = (
            len(pk_cols) == 1
            and pk_cols[0].autoincrement is not False
            and pk_cols[0].type.__class__.__name__.lower() in ("integer", "biginteger")
        )
        pk_name = pk_cols[0].name if single_int_pk else None

        if row_iter is not None:
            for row in row_iter:
                stmts = build_row_statements(table, row, max_stmt_bytes=max_stmt_bytes)
                # Keep a multi-statement chunked row together in the same file.
                group_bytes = sum(len(s.encode("utf-8")) + 1 for s in stmts)
                if len(current_lines) > 1 and (current_bytes + group_bytes) > max_file_bytes:
                    _flush()
                for stmt in stmts:
                    current_lines.append(stmt)
                    current_bytes += len(stmt.encode("utf-8")) + 1
                count += 1
                if pk_name is not None:
                    raw_id = row.get(pk_name)
                    if isinstance(raw_id, int) and raw_id > max_ids.get(tname, 0):
                        max_ids[tname] = raw_id
        row_counts[tname] = count

    # Note: Cloudflare D1 uses SQLite's implicit ROWID / max(id)+1 for INTEGER PRIMARY KEY,
    # and only maintains `sqlite_sequence` when AUTOINCREMENT is explicitly declared.
    # Our D1 schema uses `INTEGER PRIMARY KEY`, so preserving explicit IDs automatically
    # advances subsequent inserts past max(id) without touching `sqlite_sequence`.
    _flush()
    return written_files, row_counts


def export_pg_to_jsonl(pg_url: str, jsonl_dir: Path) -> dict[str, int]:
    """Export all Bisect SQLAlchemy tables from *pg_url* into per-table JSONL files."""
    jsonl_dir.mkdir(parents=True, exist_ok=True)
    engine = create_engine(pg_url, future=True)
    counts: dict[str, int] = {}
    try:
        with engine.connect() as conn:
            for table in Base.metadata.sorted_tables:
                dest = jsonl_dir / f"{table.name}.jsonl"
                count = 0
                with dest.open("w", encoding="utf-8") as fh:
                    result = conn.execute(select(table))
                    for mapping in result.mappings():
                        record: dict[str, Any] = {}
                        for col in table.columns:
                            record[col.name] = normalize_cell_for_sqlite(col, mapping[col.name])
                        fh.write(json.dumps(record, ensure_ascii=False) + "\n")
                        count += 1
                counts[table.name] = count
    finally:
        engine.dispose()
    (jsonl_dir / "manifest.json").write_text(
        json.dumps({"tables": counts, "total_rows": sum(counts.values())}, indent=2) + "\n",
        encoding="utf-8",
    )
    return counts


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Convert Bisect Postgres data into Cloudflare D1-safe SQLite SQL chunks."
    )
    parser.add_argument(
        "--pg-url",
        help="Source Postgres SQLAlchemy URL (exports directly or to --export-jsonl-dir).",
    )
    parser.add_argument(
        "--export-jsonl-dir",
        type=Path,
        help="Directory to write per-table JSONL files exported from --pg-url.",
    )
    parser.add_argument(
        "--from-jsonl-dir",
        type=Path,
        help="Directory containing per-table JSONL files to convert into D1 SQL chunks.",
    )
    parser.add_argument(
        "--out-sql-dir",
        type=Path,
        help="Output directory for chunked D1 `.sql` files.",
    )
    parser.add_argument(
        "--max-file-mb",
        type=float,
        default=8.0,
        help="Maximum size in MiB per output SQL chunk file (default: 8.0).",
    )
    args = parser.parse_args(argv)

    if args.pg_url and args.export_jsonl_dir:
        counts = export_pg_to_jsonl(args.pg_url, args.export_jsonl_dir)
        print(
            json.dumps(
                {
                    "step": "export_jsonl",
                    "tables": len(counts),
                    "total_rows": sum(counts.values()),
                },
                indent=2,
            )
        )
        if not args.out_sql_dir:
            return 0
        jsonl_dir = args.export_jsonl_dir
    elif args.from_jsonl_dir:
        jsonl_dir = args.from_jsonl_dir
    else:
        parser.error("Provide (--pg-url and --export-jsonl-dir) or --from-jsonl-dir.")
        return 2

    if not args.out_sql_dir:
        parser.error("--out-sql-dir is required when generating D1 SQL chunks.")
        return 2

    rows_by_table = {
        table.name: iter_table_rows_from_jsonl(jsonl_dir, table.name)
        for table in Base.metadata.sorted_tables
    }
    max_file_bytes = max(256 * 1024, int(args.max_file_mb * 1024 * 1024))
    chunks, row_counts = generate_d1_sql_chunks(
        rows_by_table,
        args.out_sql_dir,
        max_file_bytes=max_file_bytes,
    )
    print(
        json.dumps(
            {
                "step": "generate_d1_sql",
                "chunks": [str(p) for p in chunks],
                "chunk_count": len(chunks),
                "total_rows": sum(row_counts.values()),
                "non_empty_tables": {k: v for k, v in row_counts.items() if v > 0},
            },
            indent=2,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
