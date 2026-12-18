"""Add GitHub mergeability, check counts, review decision, and requested reviewers to pull_requests.

Revision ID: 0020_pr_github_merge_context
Revises: 0019_runtime_incidents_slack
Create Date: 2026-12-14
"""
from __future__ import annotations

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "0020_pr_github_merge_context"
down_revision = "0019_runtime_incidents_slack"
branch_labels = None
depends_on = None

_JSON_TYPE = sa.JSON().with_variant(postgresql.JSONB(), "postgresql")


def upgrade() -> None:
    op.add_column("pull_requests", sa.Column("mergeable", sa.String(length=24), nullable=True))
    op.add_column(
        "pull_requests", sa.Column("merge_state_status", sa.String(length=32), nullable=True)
    )
    op.add_column(
        "pull_requests", sa.Column("review_decision", sa.String(length=32), nullable=True)
    )
    op.add_column("pull_requests", sa.Column("checks_state", sa.String(length=24), nullable=True))
    op.add_column(
        "pull_requests",
        sa.Column(
            "checks_blocking_count",
            sa.Integer(),
            nullable=False,
            server_default="0",
        ),
    )
    op.add_column(
        "pull_requests",
        sa.Column(
            "checks_pending_count",
            sa.Integer(),
            nullable=False,
            server_default="0",
        ),
    )
    op.add_column(
        "pull_requests",
        sa.Column(
            "requested_reviewers",
            _JSON_TYPE,
            nullable=False,
            server_default=sa.text("'[]'"),
        ),
    )
    op.add_column(
        "pull_requests",
        sa.Column("github_context_synced_at", sa.DateTime(timezone=True), nullable=True),
    )
    op.create_index(
        "ix_pr_state_updated",
        "pull_requests",
        ["state", "updated_at_github"],
        unique=False,
    )


def downgrade() -> None:
    op.drop_index("ix_pr_state_updated", table_name="pull_requests")
    op.drop_column("pull_requests", "github_context_synced_at")
    op.drop_column("pull_requests", "requested_reviewers")
    op.drop_column("pull_requests", "checks_pending_count")
    op.drop_column("pull_requests", "checks_blocking_count")
    op.drop_column("pull_requests", "checks_state")
    op.drop_column("pull_requests", "review_decision")
    op.drop_column("pull_requests", "merge_state_status")
    op.drop_column("pull_requests", "mergeable")
