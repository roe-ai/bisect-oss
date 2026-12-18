"""Add Cloudflare for SaaS custom domain columns on organizations and auth_handoff_nonces table.

Revision ID: 0026_custom_domains
Revises: 0025_billing_and_r2
Create Date: 2026-12-16
"""
from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0026_custom_domains"
down_revision: str | None = "0025_billing_and_r2"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_ORG_COLUMNS: list[tuple[str, sa.types.TypeEngine[object]]] = [
    ("custom_domain", sa.String(length=253)),
    ("cf_custom_hostname_id", sa.String(length=128)),
    ("custom_domain_status", sa.String(length=32)),
    ("custom_domain_verification_json", sa.Text()),
    ("custom_domain_verified_at", sa.DateTime(timezone=True)),
]


def upgrade() -> None:
    ctx = op.get_context()
    as_sql = bool(ctx.as_sql)
    bind = op.get_bind()
    is_sqlite = bind.dialect.name == "sqlite"

    if as_sql:
        existing_tables: set[str] = set()
        nonce_indexes: set[str] = set()
        existing_org_cols: set[str] = set()
        org_indexes: set[str] = set()
        org_uniques: set[str] = set()
    else:
        insp = sa.inspect(bind)
        existing_tables = set(insp.get_table_names())
        existing_org_cols = {c["name"] for c in insp.get_columns("organizations")}
        nonce_indexes = (
            {idx["name"] for idx in insp.get_indexes("auth_handoff_nonces")}
            if "auth_handoff_nonces" in existing_tables
            else set()
        )
        org_indexes = {idx["name"] for idx in insp.get_indexes("organizations")}
        org_uniques = {uc["name"] for uc in insp.get_unique_constraints("organizations")}

    if "auth_handoff_nonces" not in existing_tables:
        op.create_table(
            "auth_handoff_nonces",
            sa.Column("nonce", sa.String(length=128), nullable=False),
            sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
            sa.PrimaryKeyConstraint("nonce"),
        )
    if "ix_auth_handoff_nonces_expires_at" not in nonce_indexes:
        op.create_index(
            "ix_auth_handoff_nonces_expires_at",
            "auth_handoff_nonces",
            ["expires_at"],
        )

    missing_cols = [
        (name, col_type) for name, col_type in _ORG_COLUMNS if name not in existing_org_cols
    ]

    if missing_cols:
        if is_sqlite and not as_sql:
            with op.batch_alter_table("organizations") as batch_op:
                for name, col_type in missing_cols:
                    batch_op.add_column(sa.Column(name, col_type, nullable=True))
        else:
            for name, col_type in missing_cols:
                op.add_column("organizations", sa.Column(name, col_type, nullable=True))

    if not as_sql:
        refreshed_insp = sa.inspect(bind)
        org_indexes = {idx["name"] for idx in refreshed_insp.get_indexes("organizations")}
        org_uniques = {uc["name"] for uc in refreshed_insp.get_unique_constraints("organizations")}

    if is_sqlite:
        if "uq_organizations_custom_domain" not in org_indexes:
            op.create_index(
                "uq_organizations_custom_domain",
                "organizations",
                ["custom_domain"],
                unique=True,
            )
        if "uq_organizations_cf_custom_hostname_id" not in org_indexes:
            op.create_index(
                "uq_organizations_cf_custom_hostname_id",
                "organizations",
                ["cf_custom_hostname_id"],
                unique=True,
            )
    else:
        if "uq_organizations_custom_domain" not in org_uniques:
            op.create_unique_constraint(
                "uq_organizations_custom_domain", "organizations", ["custom_domain"]
            )
        if "uq_organizations_cf_custom_hostname_id" not in org_uniques:
            op.create_unique_constraint(
                "uq_organizations_cf_custom_hostname_id",
                "organizations",
                ["cf_custom_hostname_id"],
            )


def downgrade() -> None:
    ctx = op.get_context()
    as_sql = bool(ctx.as_sql)
    bind = op.get_bind()
    is_sqlite = bind.dialect.name == "sqlite"

    if as_sql:
        existing_org_cols = {name for name, _ in _ORG_COLUMNS}
        org_indexes = {
            "uq_organizations_custom_domain",
            "uq_organizations_cf_custom_hostname_id",
        }
        org_uniques = set(org_indexes)
        existing_tables = {"auth_handoff_nonces"}
        nonce_indexes = {"ix_auth_handoff_nonces_expires_at"}
    else:
        insp = sa.inspect(bind)
        existing_org_cols = {c["name"] for c in insp.get_columns("organizations")}
        org_indexes = {idx["name"] for idx in insp.get_indexes("organizations")}
        org_uniques = {uc["name"] for uc in insp.get_unique_constraints("organizations")}
        existing_tables = set(insp.get_table_names())
        nonce_indexes = (
            {idx["name"] for idx in insp.get_indexes("auth_handoff_nonces")}
            if "auth_handoff_nonces" in existing_tables
            else set()
        )

    cols_to_drop = [name for name, _ in reversed(_ORG_COLUMNS) if name in existing_org_cols]
    if is_sqlite:
        if "uq_organizations_cf_custom_hostname_id" in org_indexes:
            op.drop_index("uq_organizations_cf_custom_hostname_id", table_name="organizations")
        if "uq_organizations_custom_domain" in org_indexes:
            op.drop_index("uq_organizations_custom_domain", table_name="organizations")
        if cols_to_drop:
            if as_sql:
                for name in cols_to_drop:
                    op.drop_column("organizations", name)
            else:
                with op.batch_alter_table("organizations") as batch_op:
                    for name in cols_to_drop:
                        batch_op.drop_column(name)
    else:
        if "uq_organizations_cf_custom_hostname_id" in org_uniques:
            op.drop_constraint(
                "uq_organizations_cf_custom_hostname_id", "organizations", type_="unique"
            )
        if "uq_organizations_custom_domain" in org_uniques:
            op.drop_constraint(
                "uq_organizations_custom_domain", "organizations", type_="unique"
            )
        for name in cols_to_drop:
            op.drop_column("organizations", name)

    if "auth_handoff_nonces" in existing_tables:
        if "ix_auth_handoff_nonces_expires_at" in nonce_indexes:
            op.drop_index("ix_auth_handoff_nonces_expires_at", table_name="auth_handoff_nonces")
        op.drop_table("auth_handoff_nonces")
