"""Add runtime verify, preview smoke hosts, auto reviewer routing, and incident events.

Revision ID: 0019_runtime_incidents_slack
Revises: 0018_pr_autofix_and_ci
Create Date: 2026-12-14
"""
from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from alembic import op

revision: str = "0019_runtime_incidents_slack"
down_revision: str | None = "0018_pr_autofix_and_ci"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_JSON_TYPE = sa.JSON().with_variant(postgresql.JSONB(), "postgresql")


def upgrade() -> None:
    op.add_column(
        "repos",
        sa.Column(
            "runtime_verify_enabled", sa.Boolean(), nullable=False, server_default=sa.false()
        ),
    )
    op.add_column(
        "repos",
        sa.Column(
            "preview_smoke_hosts", _JSON_TYPE, nullable=False, server_default=sa.text("'[]'")
        ),
    )
    op.add_column(
        "repos",
        sa.Column(
            "auto_request_reviewers", sa.Boolean(), nullable=False, server_default=sa.false()
        ),
    )
    op.create_table(
        "incident_events",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("provider", sa.String(length=32), nullable=False),
        sa.Column("external_event_id", sa.String(length=255), nullable=False),
        sa.Column("repo_id", sa.Integer(), nullable=True),
        sa.Column("title", sa.String(length=512), nullable=False),
        sa.Column("culprit", sa.String(length=512), nullable=True),
        sa.Column("environment", sa.String(length=64), nullable=True),
        sa.Column("release_sha", sa.String(length=64), nullable=True),
        sa.Column("stack_files", _JSON_TYPE, nullable=False, server_default=sa.text("'[]'")),
        sa.Column("matched_pr_number", sa.Integer(), nullable=True),
        sa.Column("kb_doc_path", sa.String(length=512), nullable=True),
        sa.Column("status", sa.String(length=32), nullable=False, server_default="recorded"),
        sa.Column(
            "created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()
        ),
        sa.ForeignKeyConstraint(["repo_id"], ["repos.id"], ondelete="SET NULL"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("provider", "external_event_id", name="uq_incident_provider_ext"),
    )
    op.create_index("ix_incident_events_repo_id", "incident_events", ["repo_id"])
    op.create_index("ix_incident_events_repo_created", "incident_events", ["repo_id", "created_at"])


def downgrade() -> None:
    op.drop_index("ix_incident_events_repo_created", table_name="incident_events")
    op.drop_index("ix_incident_events_repo_id", table_name="incident_events")
    op.drop_table("incident_events")
    op.drop_column("repos", "auto_request_reviewers")
    op.drop_column("repos", "preview_smoke_hosts")
    op.drop_column("repos", "runtime_verify_enabled")
