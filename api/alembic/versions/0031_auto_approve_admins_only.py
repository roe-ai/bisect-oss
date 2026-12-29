"""Add auto_approve_admins_only on repos and commit_push_provenance table.

Revision ID: 0031_auto_approve_admins_only
Revises: 0030_security_pentest_suite
Create Date: 2026-12-28
"""
from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0031_auto_approve_admins_only"
down_revision: str | None = "0030_security_pentest_suite"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def _has_table(table: str) -> bool:
    bind = op.get_bind()
    insp = sa.inspect(bind)
    return table in insp.get_table_names()


def _has_column(table: str, column: str) -> bool:
    bind = op.get_bind()
    insp = sa.inspect(bind)
    if table not in insp.get_table_names():
        return False
    return any(c["name"] == column for c in insp.get_columns(table))


def _has_index(table: str, index_name: str) -> bool:
    bind = op.get_bind()
    insp = sa.inspect(bind)
    if table not in insp.get_table_names():
        return False
    return any(ix["name"] == index_name for ix in insp.get_indexes(table))


def upgrade() -> None:
    if _has_table("repos") and not _has_column("repos", "auto_approve_admins_only"):
        op.add_column(
            "repos",
            sa.Column(
                "auto_approve_admins_only",
                sa.Boolean(),
                nullable=False,
                server_default=sa.false(),
            ),
        )
    if not _has_table("commit_push_provenance"):
        op.create_table(
            "commit_push_provenance",
            sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
            sa.Column("repo_id", sa.Integer(), nullable=False),
            sa.Column("commit_sha", sa.String(length=64), nullable=False),
            sa.Column("pushed_by", sa.String(length=128), nullable=False),
            sa.Column(
                "created_at",
                sa.DateTime(timezone=True),
                nullable=False,
                server_default=sa.func.now(),
            ),
            sa.ForeignKeyConstraint(["repo_id"], ["repos.id"], ondelete="CASCADE"),
            sa.PrimaryKeyConstraint("id"),
            sa.UniqueConstraint(
                "repo_id", "commit_sha", "pushed_by", name="uq_commit_push_repo_sha_actor"
            ),
        )
    if _has_table("commit_push_provenance") and not _has_index(
        "commit_push_provenance", "ix_commit_push_repo_sha"
    ):
        op.create_index(
            "ix_commit_push_repo_sha",
            "commit_push_provenance",
            ["repo_id", "commit_sha"],
        )


def downgrade() -> None:
    if _has_index("commit_push_provenance", "ix_commit_push_repo_sha"):
        op.drop_index("ix_commit_push_repo_sha", table_name="commit_push_provenance")
    if _has_table("commit_push_provenance"):
        op.drop_table("commit_push_provenance")
    if _has_column("repos", "auto_approve_admins_only"):
        op.drop_column("repos", "auto_approve_admins_only")
