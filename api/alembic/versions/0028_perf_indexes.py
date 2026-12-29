"""Add composite performance indexes for Cloudflare D1 and PostgreSQL read paths.

Revision ID: 0028_perf_indexes
Revises: 0027_installation_permissions
Create Date: 2026-12-18
"""
from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0028_perf_indexes"
down_revision: str | None = "0027_installation_permissions"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_INDEXES: tuple[tuple[str, str, tuple[str, ...]], ...] = (
    ("ix_repos_org_archived_full_name", "repos", ("org_id", "is_archived", "full_name")),
    ("ix_repos_name", "repos", ("name",)),
    ("ix_pr_repo_state_updated", "pull_requests", ("repo_id", "state", "updated_at_github")),
    ("ix_pr_repo_state_created", "pull_requests", ("repo_id", "state", "created_at_github")),
    ("ix_pr_repo_updated", "pull_requests", ("repo_id", "updated_at_github")),
    ("ix_bot_runs_repo_pr_started", "bot_review_runs", ("repo_id", "pr_number", "started_at", "id")),
    ("ix_bot_runs_started_id", "bot_review_runs", ("started_at", "id")),
    ("ix_bot_runs_source_backend_completed", "bot_review_runs", ("source", "backend", "completed_at")),
    ("ix_mcp_tokens_org_revoked_expires", "mcp_tokens", ("org_id", "revoked_at", "expires_at")),
    ("ix_bot_findings_reconciled_at", "bot_findings", ("reconciled_at",)),
    ("ix_bot_findings_repo_pr_status", "bot_findings", ("repo_id", "pr_number", "status")),
    ("ix_bot_findings_rule_status", "bot_findings", ("rule_id", "status")),
    ("ix_auto_merge_events_run_id", "auto_merge_events", ("run_id",)),
    ("ix_auto_merge_events_repo_created", "auto_merge_events", ("repo_id", "created_at")),
    ("ix_kb_snapshots_repo_current", "kb_snapshots", ("repo_id", "is_current")),
    ("ix_kb_snapshots_is_current", "kb_snapshots", ("is_current",)),
    ("ix_kb_docs_snapshot_section", "kb_docs", ("snapshot_id", "section")),
    ("ix_eval_cases_repo_full_name", "eval_cases", ("repo_full_name",)),
    ("ix_eval_runs_created_at", "eval_runs", ("created_at",)),
    ("ix_admin_audit_logs_org_created", "admin_audit_logs", ("org_id", "created_at")),
    ("ix_repo_audit_runs_kind_created", "repo_audit_runs", ("audit_kind", "created_at")),
    ("ix_repo_audit_runs_repo_created", "repo_audit_runs", ("repo_id", "created_at")),
    (
        "ix_repo_audit_findings_kind_status_resolved",
        "repo_audit_findings",
        ("audit_kind", "status", "resolved_at"),
    ),
    ("ix_audit_autofix_jobs_repo_created", "audit_autofix_jobs", ("repo_id", "created_at")),
    ("ix_incident_events_org_created", "incident_events", ("org_id", "created_at")),
    ("ix_llm_usage_events_org_created", "llm_usage_events", ("org_id", "created_at")),
)


def upgrade() -> None:
    ctx = op.get_context()
    as_sql = bool(ctx.as_sql)
    bind = op.get_bind()
    existing_tables: set[str] = set()
    existing_by_table: dict[str, set[str]] = {}
    if not as_sql:
        insp = sa.inspect(bind)
        existing_tables = set(insp.get_table_names())
        for table in {t for _, t, _ in _INDEXES}:
            if table not in existing_tables:
                continue
            try:
                existing_by_table[table] = {ix["name"] for ix in insp.get_indexes(table)}
            except Exception:
                existing_by_table[table] = set()

    for name, table, cols in _INDEXES:
        if not as_sql:
            if table not in existing_tables:
                continue
            if name in existing_by_table.get(table, set()):
                continue
        op.create_index(name, table, list(cols), unique=False, if_not_exists=True)


def downgrade() -> None:
    ctx = op.get_context()
    as_sql = bool(ctx.as_sql)
    bind = op.get_bind()
    existing_tables: set[str] = set()
    existing_by_table: dict[str, set[str]] = {}
    if not as_sql:
        insp = sa.inspect(bind)
        existing_tables = set(insp.get_table_names())
        for table in {t for _, t, _ in _INDEXES}:
            if table not in existing_tables:
                continue
            try:
                existing_by_table[table] = {ix["name"] for ix in insp.get_indexes(table)}
            except Exception:
                existing_by_table[table] = set()

    for name, table, _ in reversed(_INDEXES):
        if not as_sql:
            if table not in existing_tables:
                continue
            if name not in existing_by_table.get(table, set()):
                continue
        op.drop_index(name, table_name=table, if_exists=True)
