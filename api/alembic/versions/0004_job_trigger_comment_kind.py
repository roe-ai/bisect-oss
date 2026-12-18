"""Add trigger_comment_kind column to review_jobs.

Revision ID: 0004_job_trigger_comment_kind
Revises: 0003_auto_merge_opt_in_label
Create Date: 2026-12-10
"""
from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

revision: str = "0004_job_trigger_comment_kind"
down_revision: str | None = "0003_auto_merge_opt_in_label"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column(
        "review_jobs",
        sa.Column("trigger_comment_kind", sa.String(length=16), nullable=True),
    )


def downgrade() -> None:
    op.drop_column("review_jobs", "trigger_comment_kind")
