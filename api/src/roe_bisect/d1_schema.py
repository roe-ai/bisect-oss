"""Deterministic Cloudflare D1 (SQLite) DDL generator compiled from ``Base.metadata``."""

from __future__ import annotations

from sqlalchemy.dialects.sqlite.base import SQLiteDialect
from sqlalchemy.schema import CreateIndex, CreateTable

from roe_bisect.models import Base

_HEADER = (
    "-- Cloudflare D1 (SQLite) schema generated from roe_bisect.models.Base.metadata.\n"
    "-- Regenerate with: bisect export-d1-schema --output cloud/migrations/0001_bisect_schema.sql\n"
    "-- Idempotent DDL (CREATE TABLE/INDEX IF NOT EXISTS); omits BEGIN/COMMIT and PRAGMA.\n"
)


def generate_d1_schema_sql() -> str:
    """Compile all ``Base.metadata`` tables and indexes into deterministic D1 migration SQL.

    Uses SQLAlchemy's ``SQLiteDialect`` compiler with ``if_not_exists=True`` over
    ``Base.metadata.sorted_tables`` (topologically ordered by foreign keys) and
    lexicographically sorted indexes per table. Emits no ``BEGIN``/``COMMIT`` or
    ``PRAGMA`` statements so the output applies cleanly via ``wrangler d1 migrations apply``.
    """
    dialect = SQLiteDialect()
    statements: list[str] = []

    for table in Base.metadata.sorted_tables:
        table_ddl = str(CreateTable(table, if_not_exists=True).compile(dialect=dialect)).strip()
        statements.append(f"{table_ddl};")

        for index in sorted(table.indexes, key=lambda idx: (idx.name or "", str(idx))):
            index_ddl = str(
                CreateIndex(index, if_not_exists=True).compile(dialect=dialect)
            ).strip()
            statements.append(f"{index_ddl};")

    body = "\n\n".join(statements)
    return f"{_HEADER}\n{body}\n"
