"""Add local_prereviews table for Bisect MCP pre-review receipts.

Revision ID: 0005_local_prereviews
Revises: 0004_job_trigger_comment_kind
Create Date: 2026-12-10
"""
from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from alembic import op

JSON_TYPE = sa.JSON().with_variant(postgresql.JSONB(), "postgresql")

revision: str = "0005_local_prereviews"
down_revision: str | None = "0004_job_trigger_comment_kind"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "local_prereviews",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("repo_id", sa.Integer(), nullable=False),
        sa.Column("pr_number", sa.Integer(), nullable=True),
        sa.Column("branch", sa.String(length=256), nullable=False, server_default=""),
        sa.Column("base_sha", sa.String(length=64), nullable=True),
        sa.Column("head_sha", sa.String(length=64), nullable=False),
        sa.Column("tree_sha", sa.String(length=64), nullable=True),
        sa.Column("reviewer_login", sa.String(length=128), nullable=False),
        sa.Column("client_name", sa.String(length=64), nullable=False, server_default="mcp"),
        sa.Column("model_name", sa.String(length=128), nullable=True),
        sa.Column("lenses_completed", JSON_TYPE, nullable=False),
        sa.Column("verifier_completed", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("prechecks_run", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("precheck_warnings_count", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("files_reviewed", JSON_TYPE, nullable=False),
        sa.Column("kb_docs_read", JSON_TYPE, nullable=False),
        sa.Column("issues_found_and_fixed", JSON_TYPE, nullable=False),
        sa.Column("remaining_findings", JSON_TYPE, nullable=False),
        sa.Column("local_confidence_score", sa.Integer(), nullable=False, server_default="4"),
        sa.Column("notes", sa.Text(), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.ForeignKeyConstraint(["repo_id"], ["repos.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_local_prereviews_repo_id", "local_prereviews", ["repo_id"], unique=False)
    op.create_index(
        "ix_local_prereviews_reviewer_login", "local_prereviews", ["reviewer_login"], unique=False
    )
    op.create_index(
        "ix_local_prereviews_repo_sha", "local_prereviews", ["repo_id", "head_sha"], unique=False
    )
    op.create_index(
        "ix_local_prereviews_repo_pr", "local_prereviews", ["repo_id", "pr_number"], unique=False
    )


def downgrade() -> None:
    op.drop_index("ix_local_prereviews_repo_pr", table_name="local_prereviews")
    op.drop_index("ix_local_prereviews_repo_sha", table_name="local_prereviews")
    op.drop_index("ix_local_prereviews_reviewer_login", table_name="local_prereviews")
    op.drop_index("ix_local_prereviews_repo_id", table_name="local_prereviews")
    op.drop_table("local_prereviews")
