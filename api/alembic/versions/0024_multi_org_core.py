"""Add multi-org core tables, platform GitHub App store, webhook dedup, and nullable org_id columns.

Revision ID: 0024_multi_org_core
Revises: 0023_llm_usage_events
Create Date: 2026-12-16
"""
from __future__ import annotations

import os
from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects.postgresql import JSONB

revision: str = "0024_multi_org_core"
down_revision: str | None = "0023_llm_usage_events"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_JSON_TYPE = sa.JSON().with_variant(JSONB(), "postgresql")

_ORG_SCOPED_TABLES: tuple[str, ...] = (
    "repos",
    "github_teams",
    "rules",
    "mcp_tokens",
    "mcp_setup_codes",
    "admin_audit_logs",
    "repo_clusters",
    "incident_events",
    "llm_usage_events",
)


def _add_org_id_column(table_name: str, *, is_sqlite: bool) -> None:
    fk_name = f"fk_{table_name}_org_id"
    ix_name = f"ix_{table_name}_org_id"
    if is_sqlite:
        with op.batch_alter_table(table_name) as batch_op:
            batch_op.add_column(sa.Column("org_id", sa.Integer(), nullable=True))
            batch_op.create_foreign_key(
                fk_name, "organizations", ["org_id"], ["id"], ondelete="SET NULL"
            )
            batch_op.create_index(ix_name, ["org_id"])
    else:
        op.add_column(table_name, sa.Column("org_id", sa.Integer(), nullable=True))
        op.create_foreign_key(
            fk_name, table_name, "organizations", ["org_id"], ["id"], ondelete="SET NULL"
        )
        op.create_index(ix_name, table_name, ["org_id"])


def _drop_org_id_column(table_name: str, *, is_sqlite: bool) -> None:
    fk_name = f"fk_{table_name}_org_id"
    ix_name = f"ix_{table_name}_org_id"
    if is_sqlite:
        with op.batch_alter_table(table_name) as batch_op:
            batch_op.drop_index(ix_name)
            batch_op.drop_constraint(fk_name, type_="foreignkey")
            batch_op.drop_column("org_id")
    else:
        op.drop_index(ix_name, table_name=table_name)
        op.drop_constraint(fk_name, table_name, type_="foreignkey")
        op.drop_column(table_name, "org_id")


def _backfill_default_org(bind: sa.Connection) -> None:
    """Idempotently seed a default org and backfill `org_id` when pre-existing rows are present."""
    has_existing_data = False
    for tbl in _ORG_SCOPED_TABLES:
        count = bind.execute(sa.text(f"SELECT COUNT(*) FROM {tbl} WHERE org_id IS NULL")).scalar()
        if count and int(count) > 0:
            has_existing_data = True
            break

    if not has_existing_data:
        return

    inferred_login: str | None = None
    first_full_name = bind.execute(
        sa.text("SELECT full_name FROM repos WHERE full_name LIKE '%/%' ORDER BY id ASC LIMIT 1")
    ).scalar()
    if isinstance(first_full_name, str) and "/" in first_full_name:
        prefix = first_full_name.split("/", 1)[0].strip()
        if prefix:
            inferred_login = prefix

    if not inferred_login:
        env_org = (os.environ.get("GITHUB_ORG") or "").strip()
        inferred_login = env_org or "roe-ai"

    org_id = bind.execute(
        sa.text("SELECT id FROM organizations WHERE LOWER(github_login) = LOWER(:login) LIMIT 1"),
        {"login": inferred_login},
    ).scalar()

    if org_id is None:
        orgs_tbl = sa.table(
            "organizations",
            sa.column("github_login", sa.String),
            sa.column("account_type", sa.String),
            sa.column("installation_status", sa.String),
            sa.column("plan_tier", sa.String),
            sa.column("paid_seats", sa.Integer),
            sa.column("billing_status", sa.String),
            sa.column("setup_complete", sa.Boolean),
        )
        bind.execute(
            orgs_tbl.insert().values(
                github_login=inferred_login,
                account_type="Organization",
                installation_status="active",
                plan_tier="self_hosted",
                paid_seats=5,
                billing_status="active",
                setup_complete=True,
            )
        )
        org_id = bind.execute(
            sa.text(
                "SELECT id FROM organizations WHERE LOWER(github_login) = LOWER(:login) LIMIT 1"
            ),
            {"login": inferred_login},
        ).scalar()

    if org_id is None:
        return

    for tbl in _ORG_SCOPED_TABLES:
        bind.execute(
            sa.text(f"UPDATE {tbl} SET org_id = :org_id WHERE org_id IS NULL"),
            {"org_id": int(org_id)},
        )

    # Idempotently seed org_memberships for any pre-existing org members in github_users.
    members = bind.execute(
        sa.text(
            "SELECT id, org_role FROM github_users "
            "WHERE is_org_member = :is_member "
            "AND id NOT IN (SELECT user_id FROM org_memberships WHERE org_id = :org_id)"
        ),
        {"is_member": True, "org_id": int(org_id)},
    ).all()
    if members:
        mem_tbl = sa.table(
            "org_memberships",
            sa.column("org_id", sa.Integer),
            sa.column("user_id", sa.Integer),
            sa.column("role", sa.String),
        )
        for user_id, raw_role in members:
            role = "admin" if str(raw_role or "").strip().lower() == "admin" else "member"
            bind.execute(
                mem_tbl.insert().values(
                    org_id=int(org_id),
                    user_id=int(user_id),
                    role=role,
                )
            )


def upgrade() -> None:
    bind = op.get_bind()
    is_sqlite = bind.dialect.name == "sqlite"

    op.create_table(
        "organizations",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("github_account_id", sa.BigInteger(), nullable=True),
        sa.Column("github_login", sa.String(length=128), nullable=False),
        sa.Column(
            "account_type",
            sa.String(length=32),
            nullable=False,
            server_default="Organization",
        ),
        sa.Column("installation_id", sa.BigInteger(), nullable=True),
        sa.Column(
            "installation_status",
            sa.String(length=32),
            nullable=False,
            server_default="active",
        ),
        sa.Column(
            "plan_tier",
            sa.String(length=32),
            nullable=False,
            server_default="self_hosted",
        ),
        sa.Column("paid_seats", sa.Integer(), nullable=False, server_default="5"),
        sa.Column(
            "billing_status",
            sa.String(length=32),
            nullable=False,
            server_default="active",
        ),
        sa.Column("trial_ends_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("stripe_customer_id", sa.String(length=128), nullable=True),
        sa.Column("stripe_subscription_id", sa.String(length=128), nullable=True),
        sa.Column("daily_spend_cap_usd", sa.Float(), nullable=True),
        sa.Column("monthly_spend_cap_usd", sa.Float(), nullable=True),
        sa.Column("slack_team_id", sa.String(length=64), nullable=True),
        sa.Column(
            "setup_complete",
            sa.Boolean(),
            nullable=False,
            server_default=sa.false(),
        ),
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
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("github_account_id", name="uq_organizations_github_account_id"),
        sa.UniqueConstraint("github_login", name="uq_organizations_github_login"),
        sa.UniqueConstraint("installation_id", name="uq_organizations_installation_id"),
        sa.UniqueConstraint("stripe_customer_id", name="uq_organizations_stripe_customer_id"),
        sa.UniqueConstraint(
            "stripe_subscription_id", name="uq_organizations_stripe_subscription_id"
        ),
        sa.UniqueConstraint("slack_team_id", name="uq_organizations_slack_team_id"),
    )
    op.create_index("ix_organizations_github_login", "organizations", ["github_login"])

    op.create_table(
        "org_memberships",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("org_id", sa.Integer(), nullable=False),
        sa.Column("user_id", sa.Integer(), nullable=False),
        sa.Column("role", sa.String(length=32), nullable=False, server_default="member"),
        sa.Column(
            "synced_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.func.now(),
        ),
        sa.ForeignKeyConstraint(["org_id"], ["organizations.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["user_id"], ["github_users.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("org_id", "user_id", name="uq_org_membership_org_user"),
    )
    op.create_index("ix_org_memberships_org_id", "org_memberships", ["org_id"])
    op.create_index("ix_org_memberships_user_id", "org_memberships", ["user_id"])

    op.create_table(
        "org_secrets",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("org_id", sa.Integer(), nullable=False),
        sa.Column("secret_kind", sa.String(length=64), nullable=False),
        sa.Column("ciphertext", sa.Text(), nullable=False),
        sa.Column("key_version", sa.String(length=32), nullable=False, server_default="v1"),
        sa.Column("masked_preview", sa.String(length=32), nullable=True),
        sa.Column("updated_by", sa.String(length=128), nullable=True),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.func.now(),
        ),
        sa.ForeignKeyConstraint(["org_id"], ["organizations.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("org_id", "secret_kind", name="uq_org_secret_org_kind"),
    )
    op.create_index("ix_org_secrets_org_id", "org_secrets", ["org_id"])

    op.create_table(
        "org_settings",
        sa.Column("org_id", sa.Integer(), nullable=False),
        sa.Column("key", sa.String(length=128), nullable=False),
        sa.Column("value_json", _JSON_TYPE, nullable=False),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.func.now(),
        ),
        sa.ForeignKeyConstraint(["org_id"], ["organizations.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("org_id", "key"),
    )

    op.create_table(
        "platform_github_app",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("app_id", sa.BigInteger(), nullable=False),
        sa.Column("app_slug", sa.String(length=128), nullable=False),
        sa.Column("client_id", sa.String(length=128), nullable=False),
        sa.Column("client_secret_ciphertext", sa.Text(), nullable=False),
        sa.Column("pem_ciphertext", sa.Text(), nullable=False),
        sa.Column("webhook_secret_ciphertext", sa.Text(), nullable=False),
        sa.Column("html_url", sa.String(length=256), nullable=True),
        sa.Column("key_version", sa.String(length=32), nullable=False, server_default="v1"),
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
        sa.PrimaryKeyConstraint("id"),
    )

    op.create_table(
        "webhook_deliveries",
        sa.Column("delivery_id", sa.String(length=128), nullable=False),
        sa.Column("event_type", sa.String(length=64), nullable=False, server_default=""),
        sa.Column(
            "received_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.func.now(),
        ),
        sa.PrimaryKeyConstraint("delivery_id"),
    )
    op.create_index("ix_webhook_deliveries_received_at", "webhook_deliveries", ["received_at"])

    for tbl in _ORG_SCOPED_TABLES:
        _add_org_id_column(tbl, is_sqlite=is_sqlite)

    if is_sqlite:
        slug_uq_name: str | None = None
        has_org_slug_uq = False
        if not op.get_context().as_sql:
            insp = sa.inspect(bind)
            for uc in insp.get_unique_constraints("github_teams"):
                cols = list(uc.get("column_names") or [])
                if cols == ["slug"]:
                    slug_uq_name = uc.get("name") or "uq_github_teams_slug"
                elif cols == ["org_id", "slug"] or uc.get("name") == "uq_github_team_org_slug":
                    has_org_slug_uq = True
        with op.batch_alter_table(
            "github_teams",
            naming_convention={"uq": "uq_%(table_name)s_%(column_0_name)s"},
        ) as batch_op:
            if slug_uq_name is not None:
                batch_op.drop_constraint(slug_uq_name, type_="unique")
            if not has_org_slug_uq:
                batch_op.create_unique_constraint("uq_github_team_org_slug", ["org_id", "slug"])
    else:
        op.execute("ALTER TABLE github_teams DROP CONSTRAINT IF EXISTS github_teams_slug_key")
        op.create_unique_constraint("uq_github_team_org_slug", "github_teams", ["org_id", "slug"])

    if is_sqlite:
        cluster_name_uq_name: str | None = None
        has_org_cluster_name_uq = False
        has_ix_cluster_name = False
        ix_cluster_name_is_unique = True
        has_null_org_cluster_ix = False
        if not op.get_context().as_sql:
            insp = sa.inspect(bind)
            for uc in insp.get_unique_constraints("repo_clusters"):
                cols = list(uc.get("column_names") or [])
                if cols == ["name"]:
                    cluster_name_uq_name = uc.get("name") or "uq_repo_clusters_name"
                elif (
                    cols == ["org_id", "name"]
                    or uc.get("name") == "uq_repo_cluster_org_name"
                ):
                    has_org_cluster_name_uq = True
            for ix in insp.get_indexes("repo_clusters"):
                ix_name = ix.get("name")
                if ix_name == "ix_repo_clusters_name":
                    has_ix_cluster_name = True
                    ix_cluster_name_is_unique = bool(ix.get("unique"))
                elif ix_name == "uq_repo_cluster_null_org_name":
                    has_null_org_cluster_ix = True
        else:
            has_ix_cluster_name = True
            ix_cluster_name_is_unique = True
        if has_ix_cluster_name and ix_cluster_name_is_unique:
            op.drop_index("ix_repo_clusters_name", table_name="repo_clusters")
            has_ix_cluster_name = False
        with op.batch_alter_table(
            "repo_clusters",
            naming_convention={"uq": "uq_%(table_name)s_%(column_0_name)s"},
        ) as batch_op:
            if cluster_name_uq_name is not None:
                batch_op.drop_constraint(cluster_name_uq_name, type_="unique")
            if not has_org_cluster_name_uq:
                batch_op.create_unique_constraint(
                    "uq_repo_cluster_org_name", ["org_id", "name"]
                )
        if not has_ix_cluster_name:
            op.create_index("ix_repo_clusters_name", "repo_clusters", ["name"], unique=False)
        if not has_null_org_cluster_ix:
            op.create_index(
                "uq_repo_cluster_null_org_name",
                "repo_clusters",
                ["name"],
                unique=True,
                sqlite_where=sa.text("org_id IS NULL"),
                postgresql_where=sa.text("org_id IS NULL"),
            )
    else:
        op.execute("ALTER TABLE repo_clusters DROP CONSTRAINT IF EXISTS repo_clusters_name_key")
        op.execute("DROP INDEX IF EXISTS ix_repo_clusters_name")
        op.create_index("ix_repo_clusters_name", "repo_clusters", ["name"], unique=False)
        op.create_unique_constraint("uq_repo_cluster_org_name", "repo_clusters", ["org_id", "name"])
        op.create_index(
            "uq_repo_cluster_null_org_name",
            "repo_clusters",
            ["name"],
            unique=True,
            sqlite_where=sa.text("org_id IS NULL"),
            postgresql_where=sa.text("org_id IS NULL"),
        )

    if not op.get_context().as_sql:
        _backfill_default_org(bind)


def downgrade() -> None:
    bind = op.get_bind()
    is_sqlite = bind.dialect.name == "sqlite"

    if is_sqlite:
        has_org_slug_uq = True
        has_slug_uq = False
        if not op.get_context().as_sql:
            insp = sa.inspect(bind)
            ucs = insp.get_unique_constraints("github_teams")
            has_org_slug_uq = any(
                uc.get("name") == "uq_github_team_org_slug"
                or list(uc.get("column_names") or []) == ["org_id", "slug"]
                for uc in ucs
            )
            has_slug_uq = any(list(uc.get("column_names") or []) == ["slug"] for uc in ucs)
        with op.batch_alter_table("github_teams") as batch_op:
            if has_org_slug_uq:
                batch_op.drop_constraint("uq_github_team_org_slug", type_="unique")
            if not has_slug_uq:
                batch_op.create_unique_constraint("uq_github_teams_slug", ["slug"])
    else:
        op.drop_constraint("uq_github_team_org_slug", "github_teams", type_="unique")
        op.create_unique_constraint("github_teams_slug_key", "github_teams", ["slug"])

    if is_sqlite:
        has_null_org_cluster_ix = True
        has_org_cluster_name_uq = True
        has_ix_cluster_name = True
        if not op.get_context().as_sql:
            insp = sa.inspect(bind)
            ixs = insp.get_indexes("repo_clusters")
            has_null_org_cluster_ix = any(
                ix.get("name") == "uq_repo_cluster_null_org_name" for ix in ixs
            )
            has_ix_cluster_name = any(
                ix.get("name") == "ix_repo_clusters_name" for ix in ixs
            )
            ucs = insp.get_unique_constraints("repo_clusters")
            has_org_cluster_name_uq = any(
                uc.get("name") == "uq_repo_cluster_org_name"
                or list(uc.get("column_names") or []) == ["org_id", "name"]
                for uc in ucs
            )
        if has_null_org_cluster_ix:
            op.drop_index("uq_repo_cluster_null_org_name", table_name="repo_clusters")
        if has_ix_cluster_name:
            op.drop_index("ix_repo_clusters_name", table_name="repo_clusters")
        if has_org_cluster_name_uq:
            with op.batch_alter_table("repo_clusters") as batch_op:
                batch_op.drop_constraint("uq_repo_cluster_org_name", type_="unique")
        op.create_index("ix_repo_clusters_name", "repo_clusters", ["name"], unique=True)
    else:
        op.drop_index("uq_repo_cluster_null_org_name", table_name="repo_clusters")
        op.drop_constraint("uq_repo_cluster_org_name", "repo_clusters", type_="unique")
        op.execute("DROP INDEX IF EXISTS ix_repo_clusters_name")
        op.create_index("ix_repo_clusters_name", "repo_clusters", ["name"], unique=True)

    for tbl in reversed(_ORG_SCOPED_TABLES):
        _drop_org_id_column(tbl, is_sqlite=is_sqlite)

    op.drop_index("ix_webhook_deliveries_received_at", table_name="webhook_deliveries")
    op.drop_table("webhook_deliveries")
    op.drop_table("platform_github_app")
    op.drop_table("org_settings")
    op.drop_index("ix_org_secrets_org_id", table_name="org_secrets")
    op.drop_table("org_secrets")
    op.drop_index("ix_org_memberships_user_id", table_name="org_memberships")
    op.drop_index("ix_org_memberships_org_id", table_name="org_memberships")
    op.drop_table("org_memberships")
    op.drop_index("ix_organizations_github_login", table_name="organizations")
    op.drop_table("organizations")
