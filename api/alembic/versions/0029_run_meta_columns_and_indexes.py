"""Promote hot BotReviewRun trace_json metadata columns and add composite read indexes.

Revision ID: 0029_run_meta_columns_and_indexes
Revises: 0028_perf_indexes
Create Date: 2026-12-20
"""
from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0029_run_meta_columns_and_indexes"
down_revision: str | None = "0028_perf_indexes"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_RUN_META_COLUMNS: tuple[tuple[str, sa.types.TypeEngine[object]], ...] = (
    ("billing_mode", sa.String(32)),
    ("cli_weekly_usage_pct", sa.Float()),
    ("cli_5h_usage_pct", sa.Float()),
    ("cli_usage_method", sa.String(32)),
    ("fallback_from_backend", sa.String(32)),
    ("fallback_reason", sa.String(255)),
    ("effort_reason", sa.String(255)),
    ("local_prereview_id", sa.Integer()),
    ("local_prereview_by", sa.String(128)),
)

_INDEXES: tuple[tuple[str, str, tuple[str, ...]], ...] = (
    ("ix_pr_repo_author", "pull_requests", ("repo_id", "author_login")),
    (
        "ix_bot_runs_repo_source_started",
        "bot_review_runs",
        ("repo_id", "source", "started_at", "id"),
    ),
    ("ix_bot_runs_repo_pr_author", "bot_review_runs", ("repo_id", "pr_author_login")),
    (
        "ix_bot_findings_repo_source_created",
        "bot_findings",
        ("repo_id", "source", "created_at_github"),
    ),
)

_SQLITE_BACKFILL_SQL = """
UPDATE bot_review_runs
SET
    billing_mode = COALESCE(
        billing_mode,
        CASE
            WHEN json_type(trace_json, '$.billing_mode') = 'text'
            THEN SUBSTR(NULLIF(TRIM(json_extract(trace_json, '$.billing_mode')), ''), 1, 32)
            ELSE NULL
        END
    ),
    cli_weekly_usage_pct = COALESCE(
        cli_weekly_usage_pct,
        CASE
            WHEN json_type(trace_json, '$.cli_weekly_usage_pct') IN ('integer', 'real')
            THEN CAST(json_extract(trace_json, '$.cli_weekly_usage_pct') AS REAL)
            WHEN json_type(trace_json, '$.cli_weekly_usage_pct') = 'text'
                 AND TRIM(json_extract(trace_json, '$.cli_weekly_usage_pct')) GLOB '[0-9]*'
                 AND TRIM(json_extract(trace_json, '$.cli_weekly_usage_pct')) NOT GLOB '*[^0-9.]*'
            THEN CAST(TRIM(json_extract(trace_json, '$.cli_weekly_usage_pct')) AS REAL)
            ELSE NULL
        END
    ),
    cli_5h_usage_pct = COALESCE(
        cli_5h_usage_pct,
        CASE
            WHEN json_type(trace_json, '$.cli_5h_usage_pct') IN ('integer', 'real')
            THEN CAST(json_extract(trace_json, '$.cli_5h_usage_pct') AS REAL)
            WHEN json_type(trace_json, '$.cli_5h_usage_pct') = 'text'
                 AND TRIM(json_extract(trace_json, '$.cli_5h_usage_pct')) GLOB '[0-9]*'
                 AND TRIM(json_extract(trace_json, '$.cli_5h_usage_pct')) NOT GLOB '*[^0-9.]*'
            THEN CAST(TRIM(json_extract(trace_json, '$.cli_5h_usage_pct')) AS REAL)
            ELSE NULL
        END
    ),
    cli_usage_method = COALESCE(
        cli_usage_method,
        CASE
            WHEN json_type(trace_json, '$.cli_usage_method') = 'text'
            THEN SUBSTR(NULLIF(TRIM(json_extract(trace_json, '$.cli_usage_method')), ''), 1, 32)
            ELSE NULL
        END
    ),
    fallback_from_backend = COALESCE(
        fallback_from_backend,
        CASE
            WHEN json_type(trace_json, '$.fallback_from_backend') = 'text'
            THEN SUBSTR(NULLIF(TRIM(json_extract(trace_json, '$.fallback_from_backend')), ''), 1, 32)
            ELSE NULL
        END
    ),
    fallback_reason = COALESCE(
        fallback_reason,
        CASE
            WHEN json_type(trace_json, '$.fallback_reason') = 'text'
            THEN SUBSTR(NULLIF(TRIM(json_extract(trace_json, '$.fallback_reason')), ''), 1, 255)
            ELSE NULL
        END
    ),
    effort_reason = COALESCE(
        effort_reason,
        CASE
            WHEN json_type(trace_json, '$.effort_reason') = 'text'
            THEN SUBSTR(NULLIF(TRIM(json_extract(trace_json, '$.effort_reason')), ''), 1, 255)
            ELSE NULL
        END
    ),
    local_prereview_id = COALESCE(
        local_prereview_id,
        CASE
            WHEN json_type(trace_json, '$.local_prereview_id') = 'integer'
            THEN CAST(json_extract(trace_json, '$.local_prereview_id') AS INTEGER)
            WHEN json_type(trace_json, '$.local_prereview_id') = 'text'
                 AND TRIM(json_extract(trace_json, '$.local_prereview_id')) GLOB '[0-9]*'
                 AND TRIM(json_extract(trace_json, '$.local_prereview_id')) NOT GLOB '*[^0-9]*'
            THEN CAST(TRIM(json_extract(trace_json, '$.local_prereview_id')) AS INTEGER)
            ELSE NULL
        END
    ),
    local_prereview_by = COALESCE(
        local_prereview_by,
        CASE
            WHEN json_type(trace_json, '$.local_prereview_by') = 'text'
            THEN SUBSTR(NULLIF(TRIM(json_extract(trace_json, '$.local_prereview_by')), ''), 1, 128)
            ELSE NULL
        END
    )
WHERE trace_json IS NOT NULL
  AND json_valid(trace_json)
  AND json_type(trace_json) = 'object'
"""

_POSTGRES_BACKFILL_SQL = """
UPDATE bot_review_runs
SET
    billing_mode = COALESCE(
        billing_mode,
        LEFT(NULLIF(BTRIM(trace_json->>'billing_mode'), ''), 32)
    ),
    cli_weekly_usage_pct = COALESCE(
        cli_weekly_usage_pct,
        CASE
            WHEN (trace_json->>'cli_weekly_usage_pct') ~ '^-?[0-9]+(\\.[0-9]+)?$'
            THEN (trace_json->>'cli_weekly_usage_pct')::double precision
            ELSE NULL
        END
    ),
    cli_5h_usage_pct = COALESCE(
        cli_5h_usage_pct,
        CASE
            WHEN (trace_json->>'cli_5h_usage_pct') ~ '^-?[0-9]+(\\.[0-9]+)?$'
            THEN (trace_json->>'cli_5h_usage_pct')::double precision
            ELSE NULL
        END
    ),
    cli_usage_method = COALESCE(
        cli_usage_method,
        LEFT(NULLIF(BTRIM(trace_json->>'cli_usage_method'), ''), 32)
    ),
    fallback_from_backend = COALESCE(
        fallback_from_backend,
        LEFT(NULLIF(BTRIM(trace_json->>'fallback_from_backend'), ''), 32)
    ),
    fallback_reason = COALESCE(
        fallback_reason,
        LEFT(NULLIF(BTRIM(trace_json->>'fallback_reason'), ''), 255)
    ),
    effort_reason = COALESCE(
        effort_reason,
        LEFT(NULLIF(BTRIM(trace_json->>'effort_reason'), ''), 255)
    ),
    local_prereview_id = COALESCE(
        local_prereview_id,
        CASE
            WHEN (trace_json->>'local_prereview_id') ~ '^[0-9]+$'
            THEN (trace_json->>'local_prereview_id')::integer
            ELSE NULL
        END
    ),
    local_prereview_by = COALESCE(
        local_prereview_by,
        LEFT(NULLIF(BTRIM(trace_json->>'local_prereview_by'), ''), 128)
    )
WHERE trace_json IS NOT NULL
  AND jsonb_typeof(trace_json::jsonb) = 'object'
"""


def upgrade() -> None:
    ctx = op.get_context()
    as_sql = bool(ctx.as_sql)
    bind = op.get_bind()
    dialect_name = bind.dialect.name

    existing_tables: set[str] = set()
    existing_run_cols: set[str] = set()
    existing_by_table: dict[str, set[str]] = {}
    if not as_sql:
        insp = sa.inspect(bind)
        existing_tables = set(insp.get_table_names())
        if "bot_review_runs" in existing_tables:
            existing_run_cols = {c["name"] for c in insp.get_columns("bot_review_runs")}
        for table in {t for _, t, _ in _INDEXES}:
            if table not in existing_tables:
                continue
            try:
                existing_by_table[table] = {ix["name"] for ix in insp.get_indexes(table)}
            except Exception:
                existing_by_table[table] = set()

    if as_sql or "bot_review_runs" in existing_tables:
        for col_name, col_type in _RUN_META_COLUMNS:
            if not as_sql and col_name in existing_run_cols:
                continue
            op.add_column("bot_review_runs", sa.Column(col_name, col_type, nullable=True))

        if dialect_name == "postgresql":
            op.execute(sa.text(_POSTGRES_BACKFILL_SQL))
        else:
            op.execute(sa.text(_SQLITE_BACKFILL_SQL))

    for name, table, cols in _INDEXES:
        if not as_sql:
            if table not in existing_tables:
                continue
            if name in existing_by_table.get(table, set()):
                continue
        op.create_index(name, table, list(cols), unique=False, if_not_exists=True)


def downgrade() -> None:
    ctx = op.get_context()
    as_sql = bool(ctx.as_sql)
    bind = op.get_bind()
    is_sqlite = bind.dialect.name == "sqlite"

    existing_tables: set[str] = set()
    existing_run_cols: set[str] = set()
    existing_by_table: dict[str, set[str]] = {}
    if not as_sql:
        insp = sa.inspect(bind)
        existing_tables = set(insp.get_table_names())
        if "bot_review_runs" in existing_tables:
            existing_run_cols = {c["name"] for c in insp.get_columns("bot_review_runs")}
        for table in {t for _, t, _ in _INDEXES}:
            if table not in existing_tables:
                continue
            try:
                existing_by_table[table] = {ix["name"] for ix in insp.get_indexes(table)}
            except Exception:
                existing_by_table[table] = set()

    for name, table, _ in reversed(_INDEXES):
        if not as_sql:
            if table not in existing_tables:
                continue
            if name in existing_by_table.get(table, set()):
                op.drop_index(name, table_name=table, if_exists=True)
        else:
            op.drop_index(name, table_name=table, if_exists=True)

    if as_sql or "bot_review_runs" in existing_tables:
        cols_to_drop = [
            name
            for name, _ in reversed(_RUN_META_COLUMNS)
            if as_sql or name in existing_run_cols
        ]
        if cols_to_drop:
            if is_sqlite and not as_sql:
                with op.batch_alter_table("bot_review_runs") as batch_op:
                    for name in cols_to_drop:
                        batch_op.drop_column(name)
            else:
                for name in cols_to_drop:
                    op.drop_column("bot_review_runs", name)
