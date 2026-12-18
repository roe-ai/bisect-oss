"""Add append-only llm_usage_events micro-USD metering ledger table.

Revision ID: 0023_llm_usage_events
Revises: 0022_api_default_backend
Create Date: 2026-12-15
"""
from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0023_llm_usage_events"
down_revision: str | None = "0022_api_default_backend"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "llm_usage_events",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("repo_id", sa.Integer(), nullable=True),
        sa.Column("feature_kind", sa.String(length=48), nullable=False),
        sa.Column("job_ref_id", sa.String(length=128), nullable=True),
        sa.Column("provider", sa.String(length=24), nullable=False, server_default="gemini"),
        sa.Column("model", sa.String(length=120), nullable=False),
        sa.Column("key_source", sa.String(length=16), nullable=False, server_default="byok"),
        sa.Column("prompt_tokens", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("cached_tokens", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("output_tokens", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("thinking_tokens", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("raw_cost_micro_usd", sa.BigInteger(), nullable=False, server_default="0"),
        sa.Column("pricing_known", sa.Boolean(), nullable=False, server_default=sa.true()),
        sa.Column(
            "rate_table_version", sa.String(length=32), nullable=False, server_default="2026-12"
        ),
        sa.Column("status", sa.String(length=24), nullable=False, server_default="ok"),
        sa.Column("latency_ms", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("idempotency_key", sa.String(length=160), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.func.now(),
        ),
        sa.ForeignKeyConstraint(["repo_id"], ["repos.id"], ondelete="SET NULL"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("idempotency_key", name="uq_llm_usage_events_idempotency_key"),
    )
    op.create_index("ix_llm_usage_events_repo_id", "llm_usage_events", ["repo_id"])
    op.create_index("ix_llm_usage_events_feature_kind", "llm_usage_events", ["feature_kind"])
    op.create_index("ix_llm_usage_events_created_at", "llm_usage_events", ["created_at"])
    op.create_index(
        "ix_llm_usage_events_feature_created",
        "llm_usage_events",
        ["feature_kind", "created_at"],
    )
    op.create_index(
        "ix_llm_usage_events_provider_created",
        "llm_usage_events",
        ["provider", "created_at"],
    )
    op.create_index(
        "ix_llm_usage_events_repo_created",
        "llm_usage_events",
        ["repo_id", "created_at"],
    )


def downgrade() -> None:
    op.drop_index("ix_llm_usage_events_repo_created", table_name="llm_usage_events")
    op.drop_index("ix_llm_usage_events_provider_created", table_name="llm_usage_events")
    op.drop_index("ix_llm_usage_events_feature_created", table_name="llm_usage_events")
    op.drop_index("ix_llm_usage_events_created_at", table_name="llm_usage_events")
    op.drop_index("ix_llm_usage_events_feature_kind", table_name="llm_usage_events")
    op.drop_index("ix_llm_usage_events_repo_id", table_name="llm_usage_events")
    op.drop_table("llm_usage_events")
