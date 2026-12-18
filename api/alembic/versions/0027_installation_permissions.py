"""Add GitHub App installation permissions columns on organizations.

Revision ID: 0027_installation_permissions
Revises: 0026_custom_domains
Create Date: 2026-12-18
"""
from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects.postgresql import JSONB

revision: str = "0027_installation_permissions"
down_revision: str | None = "0026_custom_domains"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def _json_type() -> sa.types.TypeEngine[object]:
    return sa.JSON().with_variant(JSONB(), "postgresql")


def upgrade() -> None:
    ctx = op.get_context()
    as_sql = bool(ctx.as_sql)
    bind = op.get_bind()
    is_sqlite = bind.dialect.name == "sqlite"

    if as_sql:
        existing_cols: set[str] = set()
    else:
        insp = sa.inspect(bind)
        existing_cols = {c["name"] for c in insp.get_columns("organizations")}

    missing: list[tuple[str, sa.types.TypeEngine[object]]] = []
    if "installation_permissions" not in existing_cols:
        missing.append(("installation_permissions", _json_type()))
    if "installation_permissions_synced_at" not in existing_cols:
        missing.append(("installation_permissions_synced_at", sa.DateTime(timezone=True)))

    if not missing:
        return

    if is_sqlite and not as_sql:
        with op.batch_alter_table("organizations") as batch_op:
            for name, col_type in missing:
                batch_op.add_column(sa.Column(name, col_type, nullable=True))
    else:
        for name, col_type in missing:
            op.add_column("organizations", sa.Column(name, col_type, nullable=True))


def downgrade() -> None:
    ctx = op.get_context()
    as_sql = bool(ctx.as_sql)
    bind = op.get_bind()
    is_sqlite = bind.dialect.name == "sqlite"

    if as_sql:
        existing_cols = {"installation_permissions", "installation_permissions_synced_at"}
    else:
        insp = sa.inspect(bind)
        existing_cols = {c["name"] for c in insp.get_columns("organizations")}

    cols_to_drop = [
        name
        for name in ("installation_permissions_synced_at", "installation_permissions")
        if name in existing_cols
    ]
    if not cols_to_drop:
        return

    if is_sqlite and not as_sql:
        with op.batch_alter_table("organizations") as batch_op:
            for name in cols_to_drop:
                batch_op.drop_column(name)
    else:
        for name in cols_to_drop:
            op.drop_column("organizations", name)
