"""Add per-repo CI forensics toggle and deduplicated CI failure analyses table.

Revision ID: 0018_pr_autofix_and_ci
Revises: 0017_clusters_and_controls
Create Date: 2026-12-14
"""
from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from alembic import op

revision: str = "0018_pr_autofix_and_ci"
down_revision: str | None = "0017_clusters_and_controls"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_JSON_TYPE = sa.JSON().with_variant(postgresql.JSONB(), "postgresql")


def upgrade() -> None:
    op.add_column(
        "repos",
        sa.Column(
            "ci_forensics_enabled", sa.Boolean(), nullable=False, server_default=sa.false()
        ),
    )
    op.create_table(
        "ci_failure_analyses",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("repo_id", sa.Integer(), nullable=False),
        sa.Column("pull_request_id", sa.Integer(), nullable=True),
        sa.Column("pr_number", sa.Integer(), nullable=False),
        sa.Column("workflow_run_id", sa.BigInteger(), nullable=False),
        sa.Column("workflow_name", sa.String(length=255), nullable=False, server_default=""),
        sa.Column("workflow_url", sa.String(length=512), nullable=True),
        sa.Column("head_sha", sa.String(length=64), nullable=False, server_default=""),
        sa.Column("status", sa.String(length=32), nullable=False, server_default="queued"),
        sa.Column("classification", sa.String(length=32), nullable=False, server_default="unknown"),
        sa.Column("failing_jobs_json", _JSON_TYPE, nullable=False, server_default=sa.text("'[]'")),
        sa.Column("matched_flakes_json", _JSON_TYPE, nullable=False, server_default=sa.text("'[]'")),
        sa.Column("root_cause_summary", sa.Text(), nullable=True),
        sa.Column("suggested_fix", sa.Text(), nullable=True),
        sa.Column("github_comment_id", sa.BigInteger(), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.ForeignKeyConstraint(["repo_id"], ["repos.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["pull_request_id"], ["pull_requests.id"], ondelete="SET NULL"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("repo_id", "workflow_run_id", name="uq_ci_failure_repo_run"),
    )
    op.create_index("ix_ci_failure_analyses_repo_id", "ci_failure_analyses", ["repo_id"])
    op.create_index(
        "ix_ci_failure_analyses_pull_request_id", "ci_failure_analyses", ["pull_request_id"]
    )
    op.create_index("ix_ci_failure_repo_pr", "ci_failure_analyses", ["repo_id", "pr_number"])


def downgrade() -> None:
    op.drop_index("ix_ci_failure_repo_pr", table_name="ci_failure_analyses")
    op.drop_index("ix_ci_failure_analyses_pull_request_id", table_name="ci_failure_analyses")
    op.drop_index("ix_ci_failure_analyses_repo_id", table_name="ci_failure_analyses")
    op.drop_table("ci_failure_analyses")
    op.drop_column("repos", "ci_forensics_enabled")
