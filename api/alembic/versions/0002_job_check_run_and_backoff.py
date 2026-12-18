"""Add check_run_id and next_attempt_at columns to review_jobs.

Revision ID: 0002_job_check_run_and_backoff
Revises: 0001_initial_schema
Create Date: 2026-12-10
"""
from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0002_job_check_run_and_backoff"
down_revision: str | None = "0001_initial_schema"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column("review_jobs", sa.Column("check_run_id", sa.BigInteger(), nullable=True))
    op.add_column(
        "review_jobs",
        sa.Column("next_attempt_at", sa.DateTime(timezone=True), nullable=True),
    )


def downgrade() -> None:
    op.drop_column("review_jobs", "next_attempt_at")
    op.drop_column("review_jobs", "check_run_id")
