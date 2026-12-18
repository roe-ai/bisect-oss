"""Add Stripe webhook deduplication table, R2 trace key, and org daily PR limit override.

Revision ID: 0025_billing_and_r2
Revises: 0024_multi_org_core
Create Date: 2026-12-16
"""
from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0025_billing_and_r2"
down_revision: str | None = "0024_multi_org_core"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    bind = op.get_bind()
    is_sqlite = bind.dialect.name == "sqlite"

    op.create_table(
        "stripe_webhook_events",
        sa.Column("event_id", sa.String(length=128), nullable=False),
        sa.Column("event_type", sa.String(length=128), nullable=False, server_default=""),
        sa.Column(
            "received_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.func.now(),
        ),
        sa.PrimaryKeyConstraint("event_id"),
    )
    op.create_index(
        "ix_stripe_webhook_events_received_at",
        "stripe_webhook_events",
        ["received_at"],
    )

    if is_sqlite:
        with op.batch_alter_table("bot_review_runs") as batch_op:
            batch_op.add_column(sa.Column("trace_r2_key", sa.String(length=512), nullable=True))
        with op.batch_alter_table("organizations") as batch_op:
            batch_op.add_column(sa.Column("daily_pr_limit_override", sa.Integer(), nullable=True))
    else:
        op.add_column(
            "bot_review_runs", sa.Column("trace_r2_key", sa.String(length=512), nullable=True)
        )
        op.add_column(
            "organizations", sa.Column("daily_pr_limit_override", sa.Integer(), nullable=True)
        )


def downgrade() -> None:
    bind = op.get_bind()
    is_sqlite = bind.dialect.name == "sqlite"

    if is_sqlite:
        with op.batch_alter_table("organizations") as batch_op:
            batch_op.drop_column("daily_pr_limit_override")
        with op.batch_alter_table("bot_review_runs") as batch_op:
            batch_op.drop_column("trace_r2_key")
    else:
        op.drop_column("organizations", "daily_pr_limit_override")
        op.drop_column("bot_review_runs", "trace_r2_key")

    op.drop_index("ix_stripe_webhook_events_received_at", table_name="stripe_webhook_events")
    op.drop_table("stripe_webhook_events")
