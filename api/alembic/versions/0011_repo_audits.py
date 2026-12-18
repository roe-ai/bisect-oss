"""Add repo audit cadence columns, repo_audit_runs, and repo_audit_findings tables.

Revision ID: 0011_repo_audits
Revises: 0010_audit_log_and_kb_jobs
Create Date: 2026-12-11
"""
from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from alembic import op

revision: str = "0011_repo_audits"
down_revision: str | None = "0010_audit_log_and_kb_jobs"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_JSON_TYPE = sa.JSON().with_variant(postgresql.JSONB(), "postgresql")


def upgrade() -> None:
    op.add_column(
        "repos",
        sa.Column(
            "security_audit_cadence",
            sa.String(length=16),
            nullable=False,
            server_default="off",
        ),
    )
    op.add_column(
        "repos",
        sa.Column(
            "test_audit_cadence",
            sa.String(length=16),
            nullable=False,
            server_default="off",
        ),
    )

    op.create_table(
        "repo_audit_runs",
        sa.Column("id", sa.Integer(), primary_key=True, autoincrement=True),
        sa.Column(
            "repo_id",
            sa.Integer(),
            sa.ForeignKey("repos.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("audit_kind", sa.String(length=24), nullable=False),
        sa.Column("trigger_type", sa.String(length=24), nullable=False, server_default="scheduled"),
        sa.Column("requested_by", sa.String(length=128), nullable=False, server_default="scheduler"),
        sa.Column("status", sa.String(length=24), nullable=False, server_default="queued"),
        sa.Column("commit_sha", sa.String(length=64), nullable=True),
        sa.Column("summary_markdown", sa.Text(), nullable=True),
        sa.Column("metrics_json", _JSON_TYPE, nullable=False, server_default=sa.text("'{}'")),
        sa.Column("model", sa.String(length=64), nullable=True),
        sa.Column("backend", sa.String(length=24), nullable=True),
        sa.Column("prompt_tokens", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("cached_tokens", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("output_tokens", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("thinking_tokens", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("cost_usd", sa.Float(), nullable=False, server_default="0"),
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
    op.create_index("ix_repo_audit_runs_repo_id", "repo_audit_runs", ["repo_id"])
    op.create_index("ix_repo_audit_runs_audit_kind", "repo_audit_runs", ["audit_kind"])
    op.create_index(
        "ix_repo_audit_runs_status_created", "repo_audit_runs", ["status", "created_at"]
    )
    op.create_index(
        "ix_repo_audit_runs_repo_kind_created",
        "repo_audit_runs",
        ["repo_id", "audit_kind", "created_at"],
    )
    op.create_index(
        "uq_repo_audit_runs_active",
        "repo_audit_runs",
        ["repo_id", "audit_kind"],
        unique=True,
        sqlite_where=sa.text("status IN ('queued', 'running')"),
        postgresql_where=sa.text("status IN ('queued', 'running')"),
    )

    op.create_table(
        "repo_audit_findings",
        sa.Column("id", sa.Integer(), primary_key=True, autoincrement=True),
        sa.Column(
            "repo_id",
            sa.Integer(),
            sa.ForeignKey("repos.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("audit_kind", sa.String(length=24), nullable=False),
        sa.Column("fingerprint", sa.String(length=64), nullable=False),
        sa.Column("category", sa.String(length=32), nullable=False),
        sa.Column("action_type", sa.String(length=24), nullable=False, server_default="patch"),
        sa.Column("severity", sa.String(length=8), nullable=False, server_default="P2"),
        sa.Column("risk_level", sa.String(length=16), nullable=False, server_default="medium"),
        sa.Column("reachability", sa.String(length=24), nullable=True),
        sa.Column("source", sa.String(length=32), nullable=False, server_default="static"),
        sa.Column("title", sa.String(length=512), nullable=False),
        sa.Column("summary", sa.Text(), nullable=False, server_default=""),
        sa.Column("path", sa.String(length=512), nullable=False, server_default=""),
        sa.Column("start_line", sa.Integer(), nullable=True),
        sa.Column("end_line", sa.Integer(), nullable=True),
        sa.Column("package_name", sa.String(length=255), nullable=True),
        sa.Column("ecosystem", sa.String(length=32), nullable=True),
        sa.Column("current_version", sa.String(length=128), nullable=True),
        sa.Column("target_version", sa.String(length=128), nullable=True),
        sa.Column("bundle_key", sa.String(length=128), nullable=True),
        sa.Column("advisory_ids_json", _JSON_TYPE, nullable=False, server_default=sa.text("'[]'")),
        sa.Column("evidence_json", _JSON_TYPE, nullable=False, server_default=sa.text("'{}'")),
        sa.Column("remediation_json", _JSON_TYPE, nullable=False, server_default=sa.text("'{}'")),
        sa.Column("status", sa.String(length=24), nullable=False, server_default="open"),
        sa.Column("claimed_by", sa.String(length=128), nullable=True),
        sa.Column("claimed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("linked_pr_number", sa.Integer(), nullable=True),
        sa.Column("linked_head_sha", sa.String(length=64), nullable=True),
        sa.Column("snooze_until", sa.DateTime(timezone=True), nullable=True),
        sa.Column("resolution_note", sa.Text(), nullable=True),
        sa.Column(
            "first_seen_run_id",
            sa.Integer(),
            sa.ForeignKey("repo_audit_runs.id", ondelete="SET NULL"),
            nullable=True,
        ),
        sa.Column(
            "last_seen_run_id",
            sa.Integer(),
            sa.ForeignKey("repo_audit_runs.id", ondelete="SET NULL"),
            nullable=True,
        ),
        sa.Column(
            "first_seen_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.func.now(),
        ),
        sa.Column(
            "last_seen_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.func.now(),
        ),
        sa.Column("resolved_at", sa.DateTime(timezone=True), nullable=True),
        sa.UniqueConstraint("repo_id", "audit_kind", "fingerprint", name="uq_repo_audit_finding_fp"),
    )
    op.create_index("ix_repo_audit_findings_repo_id", "repo_audit_findings", ["repo_id"])
    op.create_index("ix_repo_audit_findings_audit_kind", "repo_audit_findings", ["audit_kind"])
    op.create_index("ix_repo_audit_findings_fingerprint", "repo_audit_findings", ["fingerprint"])
    op.create_index("ix_repo_audit_findings_category", "repo_audit_findings", ["category"])
    op.create_index("ix_repo_audit_findings_severity", "repo_audit_findings", ["severity"])
    op.create_index("ix_repo_audit_findings_reachability", "repo_audit_findings", ["reachability"])
    op.create_index("ix_repo_audit_findings_bundle_key", "repo_audit_findings", ["bundle_key"])
    op.create_index("ix_repo_audit_findings_status", "repo_audit_findings", ["status"])
    op.create_index("ix_repo_audit_findings_claimed_by", "repo_audit_findings", ["claimed_by"])
    op.create_index(
        "ix_repo_audit_findings_kind_status",
        "repo_audit_findings",
        ["audit_kind", "status", "severity"],
    )
    op.create_index(
        "ix_repo_audit_findings_repo_kind_status",
        "repo_audit_findings",
        ["repo_id", "audit_kind", "status"],
    )


def downgrade() -> None:
    op.drop_index("ix_repo_audit_findings_repo_kind_status", table_name="repo_audit_findings")
    op.drop_index("ix_repo_audit_findings_kind_status", table_name="repo_audit_findings")
    op.drop_index("ix_repo_audit_findings_claimed_by", table_name="repo_audit_findings")
    op.drop_index("ix_repo_audit_findings_status", table_name="repo_audit_findings")
    op.drop_index("ix_repo_audit_findings_bundle_key", table_name="repo_audit_findings")
    op.drop_index("ix_repo_audit_findings_reachability", table_name="repo_audit_findings")
    op.drop_index("ix_repo_audit_findings_severity", table_name="repo_audit_findings")
    op.drop_index("ix_repo_audit_findings_category", table_name="repo_audit_findings")
    op.drop_index("ix_repo_audit_findings_fingerprint", table_name="repo_audit_findings")
    op.drop_index("ix_repo_audit_findings_audit_kind", table_name="repo_audit_findings")
    op.drop_index("ix_repo_audit_findings_repo_id", table_name="repo_audit_findings")
    op.drop_table("repo_audit_findings")

    op.drop_index("uq_repo_audit_runs_active", table_name="repo_audit_runs")
    op.drop_index("ix_repo_audit_runs_repo_kind_created", table_name="repo_audit_runs")
    op.drop_index("ix_repo_audit_runs_status_created", table_name="repo_audit_runs")
    op.drop_index("ix_repo_audit_runs_audit_kind", table_name="repo_audit_runs")
    op.drop_index("ix_repo_audit_runs_repo_id", table_name="repo_audit_runs")
    op.drop_table("repo_audit_runs")

    op.drop_column("repos", "test_audit_cadence")
    op.drop_column("repos", "security_audit_cadence")
