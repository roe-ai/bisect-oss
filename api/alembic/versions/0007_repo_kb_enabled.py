"""Add kb_enabled column to repos and enable existing indexed repositories.

Revision ID: 0007_repo_kb_enabled
Revises: 0006_mcp_tokens
Create Date: 2026-12-11
"""
from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0007_repo_kb_enabled"
down_revision: str | None = "0006_mcp_tokens"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column(
        "repos",
        sa.Column("kb_enabled", sa.Boolean(), nullable=False, server_default=sa.false()),
    )
    op.execute(
        sa.text(
            "UPDATE repos SET kb_enabled = TRUE "
            "WHERE id IN (SELECT DISTINCT repo_id FROM kb_snapshots WHERE is_current = TRUE)"
        )
    )


def downgrade() -> None:
    op.drop_column("repos", "kb_enabled")
