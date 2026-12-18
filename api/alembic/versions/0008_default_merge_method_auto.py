"""Default repos.merge_method to AUTO and update existing rows.

Revision ID: 0008_default_merge_method_auto
Revises: 0007_repo_kb_enabled
Create Date: 2026-12-11
"""
from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0008_default_merge_method_auto"
down_revision: str | None = "0007_repo_kb_enabled"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.alter_column(
        "repos",
        "merge_method",
        existing_type=sa.String(length=16),
        existing_nullable=False,
        server_default="AUTO",
    )
    op.execute(sa.text("UPDATE repos SET merge_method = 'AUTO'"))


def downgrade() -> None:
    op.alter_column(
        "repos",
        "merge_method",
        existing_type=sa.String(length=16),
        existing_nullable=False,
        server_default="SQUASH",
    )
