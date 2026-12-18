"""Add admin_audit_logs and kb_refresh_jobs tables.

Revision ID: 0010_audit_log_and_kb_jobs
Revises: 0009_github_user_org_role
Create Date: 2026-12-11
"""
from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from alembic import op

revision: str = "0010_audit_log_and_kb_jobs"
down_revision: str | None = "0009_github_user_org_role"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_JSON_TYPE = sa.JSON().with_variant(postgresql.JSONB(), "postgresql")


def upgrade() -> None:
    op.create_table(
        "admin_audit_logs",
        sa.Column("id", sa.Integer(), primary_key=True, autoincrement=True),
        sa.Column("actor_login", sa.String(length=128), nullable=False),
        sa.Column("action", sa.String(length=48), nullable=False),
        sa.Column("resource_type", sa.String(length=32), nullable=False),
        sa.Column("resource_id", sa.String(length=128), nullable=True),
        sa.Column("resource_label", sa.String(length=255), nullable=True),
        sa.Column("before_json", _JSON_TYPE, nullable=True),
        sa.Column("after_json", _JSON_TYPE, nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.func.now(),
        ),
    )
    op.create_index("ix_admin_audit_logs_actor_login", "admin_audit_logs", ["actor_login"])
    op.create_index("ix_admin_audit_logs_action", "admin_audit_logs", ["action"])
    op.create_index("ix_admin_audit_logs_resource_type", "admin_audit_logs", ["resource_type"])
    op.create_index("ix_admin_audit_logs_created_at", "admin_audit_logs", ["created_at"])
    op.create_index(
        "ix_admin_audit_logs_resource_created",
        "admin_audit_logs",
        ["resource_type", "created_at"],
    )

    op.create_table(
        "kb_refresh_jobs",
        sa.Column("id", sa.Integer(), primary_key=True, autoincrement=True),
        sa.Column(
            "repo_id",
            sa.Integer(),
            sa.ForeignKey("repos.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("mode", sa.String(length=16), nullable=False, server_default="incremental"),
        sa.Column("status", sa.String(length=24), nullable=False, server_default="queued"),
        sa.Column("requested_by", sa.String(length=128), nullable=False, server_default="local"),
        sa.Column("commit_sha", sa.String(length=64), nullable=True),
        sa.Column("docs_written", sa.Integer(), nullable=True),
        sa.Column("cost_usd", sa.Float(), nullable=True),
        sa.Column("error_message", sa.Text(), nullable=True),
        sa.Column("started_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("completed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.func.now(),
        ),
    )
    op.create_index("ix_kb_refresh_jobs_repo_id", "kb_refresh_jobs", ["repo_id"])
    op.create_index("ix_kb_refresh_jobs_status_created", "kb_refresh_jobs", ["status", "created_at"])
    op.create_index("ix_kb_refresh_jobs_repo_created", "kb_refresh_jobs", ["repo_id", "created_at"])
    op.create_index(
        "uq_kb_refresh_jobs_active_repo",
        "kb_refresh_jobs",
        ["repo_id"],
        unique=True,
        sqlite_where=sa.text("status IN ('queued', 'running')"),
        postgresql_where=sa.text("status IN ('queued', 'running')"),
    )


def downgrade() -> None:
    op.drop_index("uq_kb_refresh_jobs_active_repo", table_name="kb_refresh_jobs")
    op.drop_index("ix_kb_refresh_jobs_repo_created", table_name="kb_refresh_jobs")
    op.drop_index("ix_kb_refresh_jobs_status_created", table_name="kb_refresh_jobs")
    op.drop_index("ix_kb_refresh_jobs_repo_id", table_name="kb_refresh_jobs")
    op.drop_table("kb_refresh_jobs")

    op.drop_index("ix_admin_audit_logs_resource_created", table_name="admin_audit_logs")
    op.drop_index("ix_admin_audit_logs_created_at", table_name="admin_audit_logs")
    op.drop_index("ix_admin_audit_logs_resource_type", table_name="admin_audit_logs")
    op.drop_index("ix_admin_audit_logs_action", table_name="admin_audit_logs")
    op.drop_index("ix_admin_audit_logs_actor_login", table_name="admin_audit_logs")
    op.drop_table("admin_audit_logs")
