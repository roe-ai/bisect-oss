"""Add post-merge finding reconciliation metadata and deduplication index.

Revision ID: 0021_finding_reconciliation
Revises: 0020_pr_github_merge_context
Create Date: 2026-12-14
"""
from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

revision: str = "0021_finding_reconciliation"
down_revision: str | None = "0020_pr_github_merge_context"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column("bot_findings", sa.Column("resolved_by_pr_number", sa.Integer(), nullable=True))
    op.add_column(
        "bot_findings", sa.Column("resolved_by_commit_sha", sa.String(length=64), nullable=True)
    )
    op.add_column("bot_findings", sa.Column("resolution_note", sa.Text(), nullable=True))
    op.add_column(
        "bot_findings", sa.Column("reconciled_at", sa.DateTime(timezone=True), nullable=True)
    )
    op.add_column(
        "bot_findings", sa.Column("last_reconciled_sha", sa.String(length=64), nullable=True)
    )
    op.create_index(
        "ix_bot_findings_repo_source_status",
        "bot_findings",
        ["repo_id", "source", "status"],
    )
    op.create_index(
        "uq_review_jobs_reconcile_repo_sha",
        "review_jobs",
        ["repo_id", "head_sha"],
        unique=True,
        sqlite_where=sa.text(
            "trigger_type = 'reconcile_merged_pr' AND status IN ('queued', 'running', 'completed')"
        ),
        postgresql_where=sa.text(
            "trigger_type = 'reconcile_merged_pr' AND status IN ('queued', 'running', 'completed')"
        ),
    )


def downgrade() -> None:
    op.drop_index("uq_review_jobs_reconcile_repo_sha", table_name="review_jobs")
    op.drop_index("ix_bot_findings_repo_source_status", table_name="bot_findings")
    op.drop_column("bot_findings", "last_reconciled_sha")
    op.drop_column("bot_findings", "reconciled_at")
    op.drop_column("bot_findings", "resolution_note")
    op.drop_column("bot_findings", "resolved_by_commit_sha")
    op.drop_column("bot_findings", "resolved_by_pr_number")
