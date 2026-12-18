"""Add mcp_tokens and mcp_setup_codes tables for self-serve MCP onboarding.

Revision ID: 0006_mcp_tokens
Revises: 0005_local_prereviews
Create Date: 2026-12-10
"""
from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

revision: str = "0006_mcp_tokens"
down_revision: str | None = "0005_local_prereviews"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "mcp_tokens",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("user_login", sa.String(length=128), nullable=False),
        sa.Column("user_role", sa.String(length=32), nullable=False, server_default="member"),
        sa.Column("label", sa.String(length=128), nullable=False, server_default="MCP token"),
        sa.Column("token_prefix", sa.String(length=20), nullable=False),
        sa.Column("token_hash", sa.String(length=64), nullable=False),
        sa.Column("last_transport", sa.String(length=32), nullable=True),
        sa.Column("last_tool", sa.String(length=64), nullable=True),
        sa.Column("last_seen_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column(
            "org_verified_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_mcp_tokens_user_login", "mcp_tokens", ["user_login"], unique=False)
    op.create_index("ix_mcp_tokens_token_hash", "mcp_tokens", ["token_hash"], unique=True)
    op.create_index(
        "ix_mcp_tokens_user_revoked", "mcp_tokens", ["user_login", "revoked_at"], unique=False
    )

    op.create_table(
        "mcp_setup_codes",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("user_login", sa.String(length=128), nullable=False),
        sa.Column("user_role", sa.String(length=32), nullable=False, server_default="member"),
        sa.Column(
            "label", sa.String(length=128), nullable=False, server_default="Local stdio MCP"
        ),
        sa.Column("ttl_days", sa.Integer(), nullable=False, server_default="90"),
        sa.Column("code_hash", sa.String(length=64), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("consumed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index(
        "ix_mcp_setup_codes_user_login", "mcp_setup_codes", ["user_login"], unique=False
    )
    op.create_index(
        "ix_mcp_setup_codes_code_hash", "mcp_setup_codes", ["code_hash"], unique=True
    )


def downgrade() -> None:
    op.drop_index("ix_mcp_setup_codes_code_hash", table_name="mcp_setup_codes")
    op.drop_index("ix_mcp_setup_codes_user_login", table_name="mcp_setup_codes")
    op.drop_table("mcp_setup_codes")
    op.drop_index("ix_mcp_tokens_user_revoked", table_name="mcp_tokens")
    op.drop_index("ix_mcp_tokens_token_hash", table_name="mcp_tokens")
    op.drop_index("ix_mcp_tokens_user_login", table_name="mcp_tokens")
    op.drop_table("mcp_tokens")
