"""Add repo clusters and granular per-repo review & auto-merge controls.

Revision ID: 0017_clusters_and_controls
Revises: 0016_scoped_rules_and_threads
Create Date: 2026-12-14
"""
from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from alembic import op

revision: str = "0017_clusters_and_controls"
down_revision: str | None = "0016_scoped_rules_and_threads"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_JSON_TYPE = sa.JSON().with_variant(postgresql.JSONB(), "postgresql")


def upgrade() -> None:
    op.add_column(
        "repos",
        sa.Column("strictness_level", sa.String(length=16), nullable=False, server_default="medium"),
    )
    op.add_column(
        "repos",
        sa.Column("swarm_mode", sa.String(length=16), nullable=False, server_default="off"),
    )
    op.add_column(
        "repos",
        sa.Column("summary_settings", _JSON_TYPE, nullable=False, server_default=sa.text("'{}'")),
    )
    op.add_column(
        "repos",
        sa.Column("routing_rules", _JSON_TYPE, nullable=False, server_default=sa.text("'[]'")),
    )
    op.add_column(
        "repos",
        sa.Column(
            "auto_merge_max_impact", sa.String(length=16), nullable=False, server_default="critical"
        ),
    )
    op.add_column(
        "repos",
        sa.Column(
            "auto_merge_branches", _JSON_TYPE, nullable=False, server_default=sa.text("'[]'")
        ),
    )

    op.create_table(
        "repo_clusters",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("name", sa.String(length=128), nullable=False),
        sa.Column("description", sa.Text(), nullable=True),
        sa.Column("auto_suggested", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("created_by", sa.String(length=128), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_repo_clusters_name", "repo_clusters", ["name"], unique=True)

    op.create_table(
        "repo_cluster_members",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("cluster_id", sa.Integer(), nullable=False),
        sa.Column("repo_id", sa.Integer(), nullable=False),
        sa.ForeignKeyConstraint(["cluster_id"], ["repo_clusters.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["repo_id"], ["repos.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("cluster_id", "repo_id", name="uq_cluster_repo"),
    )
    op.create_index("ix_repo_cluster_members_cluster_id", "repo_cluster_members", ["cluster_id"])
    op.create_index("ix_repo_cluster_members_repo_id", "repo_cluster_members", ["repo_id"])


def downgrade() -> None:
    op.drop_index("ix_repo_cluster_members_repo_id", table_name="repo_cluster_members")
    op.drop_index("ix_repo_cluster_members_cluster_id", table_name="repo_cluster_members")
    op.drop_table("repo_cluster_members")
    op.drop_index("ix_repo_clusters_name", table_name="repo_clusters")
    op.drop_table("repo_clusters")
    op.drop_column("repos", "auto_merge_branches")
    op.drop_column("repos", "auto_merge_max_impact")
    op.drop_column("repos", "routing_rules")
    op.drop_column("repos", "summary_settings")
    op.drop_column("repos", "swarm_mode")
    op.drop_column("repos", "strictness_level")
