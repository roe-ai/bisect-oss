"""Default bot_review_runs.backend server_default to gemini-api.

Revision ID: 0022_api_default_backend
Revises: 0021_finding_reconciliation
Create Date: 2026-12-15
"""
from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0022_api_default_backend"
down_revision: str | None = "0021_finding_reconciliation"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    with op.batch_alter_table("bot_review_runs") as batch_op:
        batch_op.alter_column(
            "backend",
            existing_type=sa.String(length=24),
            existing_nullable=False,
            server_default="gemini-api",
        )


def downgrade() -> None:
    with op.batch_alter_table("bot_review_runs") as batch_op:
        batch_op.alter_column(
            "backend",
            existing_type=sa.String(length=24),
            existing_nullable=False,
            server_default="agy",
        )
