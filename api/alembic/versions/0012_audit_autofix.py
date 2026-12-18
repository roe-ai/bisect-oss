"""Add audit autofix mode columns on repos and audit_autofix_jobs table.

Revision ID: 0012_audit_autofix
Revises: 0011_repo_audits
Create Date: 2026-12-11
"""
from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from alembic import op

revision: str = "0012_audit_autofix"
down_revision: str | None = "0011_repo_audits"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_JSON_TYPE = sa.JSON().with_variant(postgresql.JSONB(), "postgresql")


def upgrade() -> None:
    op.add_column(
        "repos",
        sa.Column(
            "security_autofix_mode",
            sa.String(length=16),
            nullable=False,
            server_default="manual",
        ),
    )
    op.add_column(
        "repos",
        sa.Column(
            "test_autofix_mode",
            sa.String(length=16),
            nullable=False,
            server_default="manual",
        ),
    )

    op.create_table(
        "audit_autofix_jobs",
        sa.Column("id", sa.Integer(), primary_key=True, autoincrement=True),
        sa.Column(
            "repo_id",
            sa.Integer(),
            sa.ForeignKey("repos.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("audit_kind", sa.String(length=24), nullable=False),
        sa.Column("trigger_type", sa.String(length=24), nullable=False, server_default="manual"),
        sa.Column("requested_by", sa.String(length=128), nullable=False, server_default="scheduler"),
        sa.Column("status", sa.String(length=24), nullable=False, server_default="queued"),
        sa.Column("finding_ids_json", _JSON_TYPE, nullable=False, server_default=sa.text("'[]'")),
        sa.Column("bundle_key", sa.String(length=128), nullable=True),
        sa.Column("title", sa.String(length=512), nullable=False, server_default=""),
        sa.Column("branch_name", sa.String(length=255), nullable=True),
        sa.Column("base_branch", sa.String(length=128), nullable=False, server_default="main"),
        sa.Column("base_sha", sa.String(length=64), nullable=True),
        sa.Column("head_sha", sa.String(length=64), nullable=True),
        sa.Column("pr_number", sa.Integer(), nullable=True),
        sa.Column("pr_node_id", sa.String(length=128), nullable=True),
        sa.Column("pr_url", sa.String(length=512), nullable=True),
        sa.Column("is_draft", sa.Boolean(), nullable=False, server_default=sa.true()),
        sa.Column("iteration", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("max_iterations", sa.Integer(), nullable=False, server_default="3"),
        sa.Column("ci_status", sa.String(length=24), nullable=False, server_default="pending"),
        sa.Column("bisect_status", sa.String(length=24), nullable=False, server_default="pending"),
        sa.Column("bisect_score", sa.Integer(), nullable=True),
        sa.Column("bisect_review_run_id", sa.Integer(), nullable=True),
        sa.Column("local_checks_passed", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("local_checks_json", _JSON_TYPE, nullable=False, server_default=sa.text("'[]'")),
        sa.Column("ci_checks_json", _JSON_TYPE, nullable=False, server_default=sa.text("'[]'")),
        sa.Column("last_feedback", sa.Text(), nullable=True),
        sa.Column("summary_markdown", sa.Text(), nullable=True),
        sa.Column("error_message", sa.Text(), nullable=True),
        sa.Column("model", sa.String(length=64), nullable=True),
        sa.Column("backend", sa.String(length=24), nullable=True),
        sa.Column("prompt_tokens", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("cached_tokens", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("output_tokens", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("thinking_tokens", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("cost_usd", sa.Float(), nullable=False, server_default="0"),
        sa.Column("locked_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_pushed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("next_poll_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("started_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("completed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.func.now(),
        ),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.func.now(),
        ),
    )
    op.create_index("ix_audit_autofix_jobs_repo_status", "audit_autofix_jobs", ["repo_id", "status"])
    op.create_index("ix_audit_autofix_jobs_status_poll", "audit_autofix_jobs", ["status", "next_poll_at"])
    op.create_index("ix_audit_autofix_jobs_repo_pr", "audit_autofix_jobs", ["repo_id", "pr_number"])
    op.create_index("ix_audit_autofix_jobs_kind_created", "audit_autofix_jobs", ["audit_kind", "created_at"])


def downgrade() -> None:
    op.drop_index("ix_audit_autofix_jobs_kind_created", table_name="audit_autofix_jobs")
    op.drop_index("ix_audit_autofix_jobs_repo_pr", table_name="audit_autofix_jobs")
    op.drop_index("ix_audit_autofix_jobs_status_poll", table_name="audit_autofix_jobs")
    op.drop_index("ix_audit_autofix_jobs_repo_status", table_name="audit_autofix_jobs")
    op.drop_table("audit_autofix_jobs")
    op.drop_column("repos", "test_autofix_mode")
    op.drop_column("repos", "security_autofix_mode")
