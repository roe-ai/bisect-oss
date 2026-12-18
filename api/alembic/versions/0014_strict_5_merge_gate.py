"""Simplify merge gate settings: drop 'opened' trigger mode, fold auto-approve into auto-merge, and track GitHub ruleset sync.

Revision ID: 0014_strict_5_merge_gate
Revises: 0013_analytics_perf_indexes
Create Date: 2026-12-12
"""
from __future__ import annotations

import json
from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects.postgresql import JSONB

revision: str = "0014_strict_5_merge_gate"
down_revision: str | None = "0013_analytics_perf_indexes"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column("repos", sa.Column("github_ruleset_id", sa.BigInteger(), nullable=True))
    op.add_column("repos", sa.Column("github_gate_sync_error", sa.Text(), nullable=True))

    op.execute(sa.text("UPDATE repos SET trigger_mode = 'push' WHERE trigger_mode = 'opened'"))
    op.execute(
        sa.text(
            "UPDATE repos SET auto_approve_on_5 = auto_merge_enabled "
            "WHERE auto_approve_on_5 <> auto_merge_enabled"
        )
    )

    if not op.get_context().as_sql:
        conn = op.get_bind()
        row = conn.execute(
            sa.text("SELECT value_json FROM app_settings WHERE key = :k"),
            {"k": "repo_defaults_v1"},
        ).fetchone()
        if row is not None and row[0] is not None:
            raw = row[0]
            if isinstance(raw, str):
                try:
                    parsed = json.loads(raw)
                except ValueError:
                    parsed = None
            elif isinstance(raw, dict):
                parsed = dict(raw)
            else:
                parsed = None
            if isinstance(parsed, dict):
                changed = False
                if parsed.get("trigger_mode") == "opened":
                    parsed["trigger_mode"] = "push"
                    changed = True
                auto_merge = bool(parsed.get("auto_merge_enabled", False))
                if parsed.get("auto_approve_on_5") != auto_merge:
                    parsed["auto_approve_on_5"] = auto_merge
                    changed = True
                if changed:
                    stmt = sa.text(
                        "UPDATE app_settings SET value_json = :v WHERE key = :k"
                    ).bindparams(
                        sa.bindparam("v", type_=sa.JSON().with_variant(JSONB(), "postgresql"))
                    )
                    conn.execute(stmt, {"k": "repo_defaults_v1", "v": parsed})


def downgrade() -> None:
    op.drop_column("repos", "github_gate_sync_error")
    op.drop_column("repos", "github_ruleset_id")
