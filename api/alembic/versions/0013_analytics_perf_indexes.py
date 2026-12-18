"""Add composite performance indexes for analytics, CLI quota windowing, and PR queue queries.

Revision ID: 0013_analytics_perf_indexes
Revises: 0012_audit_autofix
Create Date: 2026-12-12
"""
from __future__ import annotations

from collections.abc import Sequence

from alembic import op

revision: str = "0013_analytics_perf_indexes"
down_revision: str | None = "0012_audit_autofix"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_index("ix_pr_repo_merged", "pull_requests", ["repo_id", "merged_at"])
    op.create_index("ix_pr_repo_created", "pull_requests", ["repo_id", "created_at_github"])
    op.create_index("ix_human_reviews_repo_submitted", "human_reviews", ["repo_id", "submitted_at"])
    op.create_index(
        "ix_human_comments_repo_created", "human_review_comments", ["repo_id", "created_at_github"]
    )
    op.create_index(
        "ix_review_jobs_repo_pr_status", "review_jobs", ["repo_id", "pr_number", "status"]
    )
    op.create_index(
        "ix_bot_runs_cli_window",
        "bot_review_runs",
        ["source", "backend", "status", "completed_at"],
    )
    op.create_index(
        "ix_bot_runs_repo_status_started",
        "bot_review_runs",
        ["repo_id", "status", "started_at"],
    )
    op.create_index(
        "ix_local_prereviews_repo_created", "local_prereviews", ["repo_id", "created_at"]
    )
    op.create_index(
        "ix_finding_replies_finding_bot", "finding_replies", ["finding_id", "author_is_bot"]
    )
    op.create_index("ix_kb_snapshots_repo_created", "kb_snapshots", ["repo_id", "created_at"])
    op.create_index("ix_kb_snapshots_created", "kb_snapshots", ["created_at"])


def downgrade() -> None:
    op.drop_index("ix_kb_snapshots_created", table_name="kb_snapshots")
    op.drop_index("ix_kb_snapshots_repo_created", table_name="kb_snapshots")
    op.drop_index("ix_finding_replies_finding_bot", table_name="finding_replies")
    op.drop_index("ix_local_prereviews_repo_created", table_name="local_prereviews")
    op.drop_index("ix_bot_runs_repo_status_started", table_name="bot_review_runs")
    op.drop_index("ix_bot_runs_cli_window", table_name="bot_review_runs")
    op.drop_index("ix_review_jobs_repo_pr_status", table_name="review_jobs")
    op.drop_index("ix_human_comments_repo_created", table_name="human_review_comments")
    op.drop_index("ix_human_reviews_repo_submitted", table_name="human_reviews")
    op.drop_index("ix_pr_repo_created", table_name="pull_requests")
    op.drop_index("ix_pr_repo_merged", table_name="pull_requests")
