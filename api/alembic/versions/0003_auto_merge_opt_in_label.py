"""Add auto_merge_opt_in_label column to repos.

Revision ID: 0003_auto_merge_opt_in_label
Revises: 0002_job_check_run_and_backoff
Create Date: 2026-12-10
"""
from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0003_auto_merge_opt_in_label"
down_revision: str | None = "0002_job_check_run_and_backoff"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column(
        "repos",
        sa.Column("auto_merge_opt_in_label", sa.String(length=64), nullable=True),
    )


def downgrade() -> None:
    op.drop_column("repos", "auto_merge_opt_in_label")
