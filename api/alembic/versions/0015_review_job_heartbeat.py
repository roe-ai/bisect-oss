"""Add heartbeat_at column to review_jobs for live worker liveness tracking.

Revision ID: 0015_review_job_heartbeat
Revises: 0014_strict_5_merge_gate
Create Date: 2026-12-13
"""
from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

revision: str = "0015_review_job_heartbeat"
down_revision: str | None = "0014_strict_5_merge_gate"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column(
        "review_jobs",
        sa.Column("heartbeat_at", sa.DateTime(timezone=True), nullable=True),
    )


def downgrade() -> None:
    op.drop_column("review_jobs", "heartbeat_at")
