"""Add org_role column to github_users for GitHub organization privilege tracking.

Revision ID: 0009_github_user_org_role
Revises: 0008_default_merge_method_auto
Create Date: 2026-12-11
"""
from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0009_github_user_org_role"
down_revision: str | None = "0008_default_merge_method_auto"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column(
        "github_users",
        sa.Column("org_role", sa.String(length=16), nullable=True),
    )
    op.create_index("ix_github_users_org_role", "github_users", ["org_role"], unique=False)
    op.execute(
        sa.text(
            "UPDATE github_users SET org_role = 'member' "
            "WHERE is_org_member IS TRUE AND org_role IS NULL"
        )
    )


def downgrade() -> None:
    op.drop_index("ix_github_users_org_role", table_name="github_users")
    op.drop_column("github_users", "org_role")
