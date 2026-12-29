"""Backfill legacy single-org Slack notification settings into org_settings.

Revision ID: 0032_org_notification_settings
Revises: 0031_auto_approve_admins_only
Create Date: 2026-12-29
"""
from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0032_org_notification_settings"
down_revision: str | None = "0031_auto_approve_admins_only"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def _has_table(table: str) -> bool:
    bind = op.get_bind()
    insp = sa.inspect(bind)
    return table in insp.get_table_names()


def upgrade() -> None:
    if op.get_context().as_sql:
        return
    if not (
        _has_table("app_settings")
        and _has_table("org_settings")
        and _has_table("organizations")
    ):
        return
    bind = op.get_bind()
    org_ids = [
        int(row[0])
        for row in bind.execute(sa.text("SELECT id FROM organizations ORDER BY id ASC")).fetchall()
    ]
    # Only backfill single-org deployments so a global legacy setting can never leak across tenants.
    if len(org_ids) != 1:
        return
    org_id = org_ids[0]
    existing_org = bind.execute(
        sa.text(
            "SELECT 1 FROM org_settings WHERE org_id = :org_id AND key = 'notification_settings_v1'"
        ),
        {"org_id": org_id},
    ).fetchone()
    if existing_org is not None:
        return
    bind.execute(
        sa.text(
            "INSERT INTO org_settings (org_id, key, value_json, updated_at) "
            "SELECT :org_id, key, value_json, updated_at "
            "FROM app_settings "
            "WHERE key = 'notification_settings_v1'"
        ),
        {"org_id": org_id},
    )


def downgrade() -> None:
    # Data backfill is non-destructive and leaves app_settings intact; no schema rollback required.
    pass
