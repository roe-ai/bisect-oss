"""Add file_globs/provenance on rules and parent_comment_id/effort_override on review_jobs.

Revision ID: 0016_scoped_rules_and_threads
Revises: 0015_review_job_heartbeat
Create Date: 2026-12-14
"""
from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from alembic import op

revision: str = "0016_scoped_rules_and_threads"
down_revision: str | None = "0015_review_job_heartbeat"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_JSON_TYPE = sa.JSON().with_variant(postgresql.JSONB(), "postgresql")


def upgrade() -> None:
    op.add_column(
        "rules",
        sa.Column("file_globs", _JSON_TYPE, nullable=False, server_default=sa.text("'[]'")),
    )
    op.add_column(
        "rules",
        sa.Column("source_url", sa.String(length=512), nullable=True),
    )
    op.add_column(
        "rules",
        sa.Column("created_by", sa.String(length=128), nullable=True),
    )
    op.add_column(
        "review_jobs",
        sa.Column("parent_comment_id", sa.BigInteger(), nullable=True),
    )
    op.add_column(
        "review_jobs",
        sa.Column("effort_override", sa.String(length=16), nullable=True),
    )


def downgrade() -> None:
    op.drop_column("review_jobs", "effort_override")
    op.drop_column("review_jobs", "parent_comment_id")
    op.drop_column("rules", "created_by")
    op.drop_column("rules", "source_url")
    op.drop_column("rules", "file_globs")
