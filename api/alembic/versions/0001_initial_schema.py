"""Initial bisect schema.

Revision ID: 0001_initial_schema
Revises:
Create Date: 2026-12-10
"""
from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0001_initial_schema"
down_revision: str | None = None
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

JSON_COL = sa.JSON().with_variant(postgresql.JSONB(astext_type=sa.Text()), "postgresql")


def upgrade() -> None:
    op.create_table(
        "repos",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("github_id", sa.BigInteger(), nullable=True),
        sa.Column("full_name", sa.String(length=255), nullable=False),
        sa.Column("name", sa.String(length=128), nullable=False),
        sa.Column("default_branch", sa.String(length=128), nullable=False, server_default="main"),
        sa.Column("is_private", sa.Boolean(), nullable=False, server_default=sa.text("true")),
        sa.Column("is_archived", sa.Boolean(), nullable=False, server_default=sa.text("false")),
        sa.Column("is_fork", sa.Boolean(), nullable=False, server_default=sa.text("false")),
        sa.Column("tracked_file_count", sa.Integer(), nullable=True),
        sa.Column("kb_tier", sa.String(length=24), nullable=False, server_default="standard"),
        sa.Column("reviews_enabled", sa.Boolean(), nullable=False, server_default=sa.text("false")),
        sa.Column("trigger_mode", sa.String(length=24), nullable=False, server_default="mention"),
        sa.Column("review_drafts", sa.Boolean(), nullable=False, server_default=sa.text("false")),
        sa.Column("thinking_level", sa.String(length=16), nullable=False, server_default="medium"),
        sa.Column(
            "auto_merge_enabled", sa.Boolean(), nullable=False, server_default=sa.text("false")
        ),
        sa.Column(
            "auto_approve_on_5", sa.Boolean(), nullable=False, server_default=sa.text("false")
        ),
        sa.Column("merge_method", sa.String(length=16), nullable=False, server_default="SQUASH"),
        sa.Column("excluded_authors", JSON_COL, nullable=False),
        sa.Column("opt_out_labels", JSON_COL, nullable=False),
        sa.Column("require_human_paths", JSON_COL, nullable=False),
        sa.Column("pushed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_synced_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column(
            "created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()
        ),
        sa.Column(
            "updated_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()
        ),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("github_id"),
        sa.UniqueConstraint("full_name"),
    )
    op.create_index("ix_repos_full_name", "repos", ["full_name"])

    op.create_table(
        "github_users",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("github_id", sa.BigInteger(), nullable=True),
        sa.Column("login", sa.String(length=128), nullable=False),
        sa.Column("name", sa.String(length=255), nullable=True),
        sa.Column("avatar_url", sa.String(length=512), nullable=True),
        sa.Column("is_bot", sa.Boolean(), nullable=False, server_default=sa.text("false")),
        sa.Column("is_org_member", sa.Boolean(), nullable=False, server_default=sa.text("false")),
        sa.Column(
            "created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()
        ),
        sa.Column(
            "updated_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()
        ),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("github_id"),
        sa.UniqueConstraint("login"),
    )
    op.create_index("ix_github_users_login", "github_users", ["login"])
    op.create_index("ix_github_users_is_bot", "github_users", ["is_bot"])

    op.create_table(
        "github_teams",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("github_id", sa.BigInteger(), nullable=True),
        sa.Column("slug", sa.String(length=128), nullable=False),
        sa.Column("name", sa.String(length=255), nullable=False),
        sa.Column("description", sa.Text(), nullable=True),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("github_id"),
        sa.UniqueConstraint("slug"),
    )
    op.create_index("ix_github_teams_slug", "github_teams", ["slug"])

    op.create_table(
        "team_memberships",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("team_id", sa.Integer(), nullable=False),
        sa.Column("user_id", sa.Integer(), nullable=False),
        sa.ForeignKeyConstraint(["team_id"], ["github_teams.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["user_id"], ["github_users.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("team_id", "user_id", name="uq_team_user"),
    )
    op.create_index("ix_team_memberships_team_id", "team_memberships", ["team_id"])
    op.create_index("ix_team_memberships_user_id", "team_memberships", ["user_id"])

    op.create_table(
        "pull_requests",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("github_id", sa.BigInteger(), nullable=True),
        sa.Column("node_id", sa.String(length=128), nullable=True),
        sa.Column("repo_id", sa.Integer(), nullable=False),
        sa.Column("number", sa.Integer(), nullable=False),
        sa.Column("title", sa.Text(), nullable=False),
        sa.Column("body", sa.Text(), nullable=True),
        sa.Column("state", sa.String(length=24), nullable=False, server_default="OPEN"),
        sa.Column("is_draft", sa.Boolean(), nullable=False, server_default=sa.text("false")),
        sa.Column("is_fork", sa.Boolean(), nullable=False, server_default=sa.text("false")),
        sa.Column(
            "is_revert_or_hotfix", sa.Boolean(), nullable=False, server_default=sa.text("false")
        ),
        sa.Column("author_login", sa.String(length=128), nullable=False),
        sa.Column("author_is_bot", sa.Boolean(), nullable=False, server_default=sa.text("false")),
        sa.Column("base_ref", sa.String(length=255), nullable=False, server_default="main"),
        sa.Column("head_ref", sa.String(length=255), nullable=False, server_default=""),
        sa.Column("base_sha", sa.String(length=64), nullable=True),
        sa.Column("head_sha", sa.String(length=64), nullable=True),
        sa.Column("merge_commit_sha", sa.String(length=64), nullable=True),
        sa.Column("additions", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("deletions", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("changed_files", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("commits_count", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("labels", JSON_COL, nullable=False),
        sa.Column("url", sa.String(length=512), nullable=False, server_default=""),
        sa.Column("created_at_github", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at_github", sa.DateTime(timezone=True), nullable=False),
        sa.Column("first_human_review_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("merged_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("closed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("merge_time_seconds", sa.Integer(), nullable=True),
        sa.ForeignKeyConstraint(["repo_id"], ["repos.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("github_id"),
        sa.UniqueConstraint("repo_id", "number", name="uq_repo_pr_number"),
    )
    op.create_index("ix_pull_requests_repo_id", "pull_requests", ["repo_id"])
    op.create_index("ix_pull_requests_author_login", "pull_requests", ["author_login"])
    op.create_index("ix_pr_merged_at", "pull_requests", ["merged_at"])
    op.create_index("ix_pr_created_at_github", "pull_requests", ["created_at_github"])
    op.create_index("ix_pr_repo_state", "pull_requests", ["repo_id", "state"])

    op.create_table(
        "human_reviews",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("github_id", sa.BigInteger(), nullable=False),
        sa.Column("pull_request_id", sa.Integer(), nullable=False),
        sa.Column("repo_id", sa.Integer(), nullable=False),
        sa.Column("author_login", sa.String(length=128), nullable=False),
        sa.Column("author_is_bot", sa.Boolean(), nullable=False, server_default=sa.text("false")),
        sa.Column("state", sa.String(length=32), nullable=False),
        sa.Column("commit_sha", sa.String(length=64), nullable=True),
        sa.Column("comments_count", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("submitted_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["pull_request_id"], ["pull_requests.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["repo_id"], ["repos.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("github_id"),
    )
    op.create_index("ix_human_reviews_pull_request_id", "human_reviews", ["pull_request_id"])
    op.create_index("ix_human_reviews_repo_id", "human_reviews", ["repo_id"])
    op.create_index("ix_human_reviews_author_login", "human_reviews", ["author_login"])
    op.create_index(
        "ix_human_reviews_author_submitted", "human_reviews", ["author_login", "submitted_at"]
    )

    op.create_table(
        "human_review_comments",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("github_id", sa.BigInteger(), nullable=False),
        sa.Column("pull_request_id", sa.Integer(), nullable=False),
        sa.Column("repo_id", sa.Integer(), nullable=False),
        sa.Column("author_login", sa.String(length=128), nullable=False),
        sa.Column("path", sa.String(length=512), nullable=False, server_default=""),
        sa.Column("created_at_github", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["pull_request_id"], ["pull_requests.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["repo_id"], ["repos.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("github_id"),
    )
    op.create_index(
        "ix_human_review_comments_pull_request_id", "human_review_comments", ["pull_request_id"]
    )
    op.create_index("ix_human_review_comments_repo_id", "human_review_comments", ["repo_id"])
    op.create_index(
        "ix_human_review_comments_author_login", "human_review_comments", ["author_login"]
    )

    op.create_table(
        "review_jobs",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("repo_id", sa.Integer(), nullable=False),
        sa.Column("pr_number", sa.Integer(), nullable=False),
        sa.Column("trigger_type", sa.String(length=32), nullable=False, server_default="mention"),
        sa.Column("trigger_comment_id", sa.BigInteger(), nullable=True),
        sa.Column("triggered_by", sa.String(length=128), nullable=True),
        sa.Column("trigger_hint", sa.Text(), nullable=True),
        sa.Column("head_sha", sa.String(length=64), nullable=False),
        sa.Column("shadow_mode", sa.Boolean(), nullable=False, server_default=sa.text("false")),
        sa.Column("status", sa.String(length=24), nullable=False, server_default="queued"),
        sa.Column("attempts", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("error_message", sa.Text(), nullable=True),
        sa.Column("locked_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("completed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column(
            "created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()
        ),
        sa.ForeignKeyConstraint(["repo_id"], ["repos.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint(
            "repo_id", "pr_number", "trigger_comment_id", name="uq_job_trigger_comment"
        ),
    )
    op.create_index("ix_review_jobs_repo_id", "review_jobs", ["repo_id"])
    op.create_index("ix_review_jobs_status_created", "review_jobs", ["status", "created_at"])

    op.create_table(
        "rules",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("repo_id", sa.Integer(), nullable=True),
        sa.Column("scope", sa.String(length=24), nullable=False, server_default="repository"),
        sa.Column("kind", sa.String(length=32), nullable=False, server_default="custom"),
        sa.Column("title", sa.String(length=255), nullable=False),
        sa.Column("body", sa.Text(), nullable=False),
        sa.Column("source_path", sa.String(length=512), nullable=True),
        sa.Column("enabled", sa.Boolean(), nullable=False, server_default=sa.text("true")),
        sa.Column(
            "created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()
        ),
        sa.Column(
            "updated_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()
        ),
        sa.ForeignKeyConstraint(["repo_id"], ["repos.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_rules_repo_id", "rules", ["repo_id"])

    op.create_table(
        "bot_review_runs",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("source", sa.String(length=24), nullable=False, server_default="bisect"),
        sa.Column("external_id", sa.String(length=128), nullable=True),
        sa.Column("repo_id", sa.Integer(), nullable=False),
        sa.Column("pull_request_id", sa.Integer(), nullable=True),
        sa.Column("pr_number", sa.Integer(), nullable=False),
        sa.Column("pr_author_login", sa.String(length=128), nullable=False, server_default=""),
        sa.Column("triggered_by", sa.String(length=128), nullable=True),
        sa.Column("trigger_comment_id", sa.BigInteger(), nullable=True),
        sa.Column("trigger_hint", sa.Text(), nullable=True),
        sa.Column("round_number", sa.Integer(), nullable=False, server_default="1"),
        sa.Column("base_sha", sa.String(length=64), nullable=True),
        sa.Column("head_sha", sa.String(length=64), nullable=True),
        sa.Column("prev_reviewed_sha", sa.String(length=64), nullable=True),
        sa.Column("shadow_mode", sa.Boolean(), nullable=False, server_default=sa.text("false")),
        sa.Column("status", sa.String(length=24), nullable=False, server_default="completed"),
        sa.Column("confidence_score", sa.Integer(), nullable=True),
        sa.Column("impact_level", sa.String(length=24), nullable=True),
        sa.Column("summary_markdown", sa.Text(), nullable=True),
        sa.Column("mermaid_diagram", sa.Text(), nullable=True),
        sa.Column("summary_comment_id", sa.BigInteger(), nullable=True),
        sa.Column("backend", sa.String(length=24), nullable=False, server_default="agy"),
        sa.Column("conversation_id", sa.String(length=128), nullable=True),
        sa.Column("model", sa.String(length=64), nullable=False, server_default="gemini-4-neon"),
        sa.Column("thinking_level", sa.String(length=16), nullable=True),
        sa.Column("turns_used", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("prompt_tokens", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("cached_tokens", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("output_tokens", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("thinking_tokens", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("cost_usd", sa.Float(), nullable=False, server_default="0"),
        sa.Column("latency_ms", sa.Integer(), nullable=True),
        sa.Column(
            "budget_exhausted", sa.Boolean(), nullable=False, server_default=sa.text("false")
        ),
        sa.Column(
            "verifier_completed", sa.Boolean(), nullable=False, server_default=sa.text("false")
        ),
        sa.Column(
            "injection_detected", sa.Boolean(), nullable=False, server_default=sa.text("false")
        ),
        sa.Column("error_message", sa.Text(), nullable=True),
        sa.Column("trace_json", JSON_COL, nullable=True),
        sa.Column(
            "started_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()
        ),
        sa.Column("completed_at", sa.DateTime(timezone=True), nullable=True),
        sa.ForeignKeyConstraint(["pull_request_id"], ["pull_requests.id"], ondelete="SET NULL"),
        sa.ForeignKeyConstraint(["repo_id"], ["repos.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("source", "external_id", name="uq_bot_run_source_external"),
    )
    op.create_index("ix_bot_review_runs_source", "bot_review_runs", ["source"])
    op.create_index("ix_bot_review_runs_repo_id", "bot_review_runs", ["repo_id"])
    op.create_index("ix_bot_review_runs_pull_request_id", "bot_review_runs", ["pull_request_id"])
    op.create_index("ix_bot_review_runs_pr_number", "bot_review_runs", ["pr_number"])
    op.create_index("ix_bot_review_runs_pr_author_login", "bot_review_runs", ["pr_author_login"])
    op.create_index("ix_bot_review_runs_triggered_by", "bot_review_runs", ["triggered_by"])
    op.create_index("ix_bot_review_runs_conversation_id", "bot_review_runs", ["conversation_id"])
    op.create_index("ix_bot_runs_repo_started", "bot_review_runs", ["repo_id", "started_at"])
    op.create_index("ix_bot_runs_source_started", "bot_review_runs", ["source", "started_at"])

    op.create_table(
        "bot_findings",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("source", sa.String(length=24), nullable=False, server_default="bisect"),
        sa.Column("external_id", sa.String(length=128), nullable=True),
        sa.Column("run_id", sa.Integer(), nullable=False),
        sa.Column("repo_id", sa.Integer(), nullable=False),
        sa.Column("pull_request_id", sa.Integer(), nullable=True),
        sa.Column("pr_number", sa.Integer(), nullable=False),
        sa.Column("pr_author_login", sa.String(length=128), nullable=False, server_default=""),
        sa.Column("rule_id", sa.Integer(), nullable=True),
        sa.Column("kb_doc_path", sa.String(length=512), nullable=True),
        sa.Column("fingerprint", sa.String(length=64), nullable=False),
        sa.Column("path", sa.String(length=512), nullable=False, server_default=""),
        sa.Column("start_line", sa.Integer(), nullable=True),
        sa.Column("end_line", sa.Integer(), nullable=True),
        sa.Column("severity", sa.String(length=8), nullable=False, server_default="P2"),
        sa.Column("is_security", sa.Boolean(), nullable=False, server_default=sa.text("false")),
        sa.Column("title", sa.String(length=512), nullable=False),
        sa.Column("body", sa.Text(), nullable=False),
        sa.Column("verification_note", sa.Text(), nullable=True),
        sa.Column("suggested_fix", sa.Text(), nullable=True),
        sa.Column("status", sa.String(length=24), nullable=False, server_default="open"),
        sa.Column("status_reason", sa.String(length=255), nullable=True),
        sa.Column("thread_resolved", sa.Boolean(), nullable=False, server_default=sa.text("false")),
        sa.Column(
            "line_anchor_valid", sa.Boolean(), nullable=False, server_default=sa.text("true")
        ),
        sa.Column("github_comment_id", sa.BigInteger(), nullable=True),
        sa.Column("github_thread_id", sa.String(length=128), nullable=True),
        sa.Column("url", sa.String(length=512), nullable=False, server_default=""),
        sa.Column("upvotes", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("downvotes", sa.Integer(), nullable=False, server_default="0"),
        sa.Column(
            "created_at_github",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.func.now(),
        ),
        sa.ForeignKeyConstraint(["pull_request_id"], ["pull_requests.id"], ondelete="SET NULL"),
        sa.ForeignKeyConstraint(["repo_id"], ["repos.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["rule_id"], ["rules.id"], ondelete="SET NULL"),
        sa.ForeignKeyConstraint(["run_id"], ["bot_review_runs.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("source", "external_id", name="uq_bot_finding_source_external"),
    )
    op.create_index("ix_bot_findings_source", "bot_findings", ["source"])
    op.create_index("ix_bot_findings_run_id", "bot_findings", ["run_id"])
    op.create_index("ix_bot_findings_repo_id", "bot_findings", ["repo_id"])
    op.create_index("ix_bot_findings_pull_request_id", "bot_findings", ["pull_request_id"])
    op.create_index("ix_bot_findings_pr_number", "bot_findings", ["pr_number"])
    op.create_index("ix_bot_findings_pr_author_login", "bot_findings", ["pr_author_login"])
    op.create_index("ix_bot_findings_rule_id", "bot_findings", ["rule_id"])
    op.create_index("ix_bot_findings_fingerprint", "bot_findings", ["fingerprint"])
    op.create_index("ix_bot_findings_is_security", "bot_findings", ["is_security"])
    op.create_index("ix_bot_findings_github_comment_id", "bot_findings", ["github_comment_id"])
    op.create_index(
        "ix_bot_findings_repo_created", "bot_findings", ["repo_id", "created_at_github"]
    )
    op.create_index(
        "ix_bot_findings_severity_status", "bot_findings", ["severity", "status"]
    )

    op.create_table(
        "finding_replies",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("github_comment_id", sa.BigInteger(), nullable=True),
        sa.Column("finding_id", sa.Integer(), nullable=False),
        sa.Column("author_login", sa.String(length=128), nullable=False),
        sa.Column("author_is_bot", sa.Boolean(), nullable=False, server_default=sa.text("false")),
        sa.Column("body", sa.Text(), nullable=False),
        sa.Column("disposition", sa.String(length=24), nullable=False, server_default="other"),
        sa.Column(
            "created_at_github",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.func.now(),
        ),
        sa.ForeignKeyConstraint(["finding_id"], ["bot_findings.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("github_comment_id"),
    )
    op.create_index("ix_finding_replies_finding_id", "finding_replies", ["finding_id"])
    op.create_index("ix_finding_replies_author_login", "finding_replies", ["author_login"])

    op.create_table(
        "auto_merge_events",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("repo_id", sa.Integer(), nullable=False),
        sa.Column("pr_number", sa.Integer(), nullable=False),
        sa.Column("run_id", sa.Integer(), nullable=True),
        sa.Column("head_sha", sa.String(length=64), nullable=False),
        sa.Column("action", sa.String(length=32), nullable=False),
        sa.Column("reasons", JSON_COL, nullable=False),
        sa.Column(
            "created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()
        ),
        sa.ForeignKeyConstraint(["repo_id"], ["repos.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["run_id"], ["bot_review_runs.id"], ondelete="SET NULL"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_auto_merge_events_repo_id", "auto_merge_events", ["repo_id"])
    op.create_index("ix_auto_merge_events_pr_number", "auto_merge_events", ["pr_number"])

    op.create_table(
        "kb_snapshots",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("repo_id", sa.Integer(), nullable=False),
        sa.Column("version_id", sa.String(length=128), nullable=False),
        sa.Column("commit_sha", sa.String(length=64), nullable=False),
        sa.Column("is_current", sa.Boolean(), nullable=False, server_default=sa.text("true")),
        sa.Column("manifest_json", JSON_COL, nullable=False),
        sa.Column("prompt_tokens", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("cached_tokens", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("output_tokens", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("thinking_tokens", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("cost_usd", sa.Float(), nullable=False, server_default="0"),
        sa.Column(
            "created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()
        ),
        sa.ForeignKeyConstraint(["repo_id"], ["repos.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("repo_id", "version_id", name="uq_kb_repo_version"),
    )
    op.create_index("ix_kb_snapshots_repo_id", "kb_snapshots", ["repo_id"])

    op.create_table(
        "kb_docs",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("snapshot_id", sa.Integer(), nullable=False),
        sa.Column("repo_id", sa.Integer(), nullable=False),
        sa.Column("section", sa.String(length=24), nullable=False, server_default="docs"),
        sa.Column("path", sa.String(length=512), nullable=False),
        sa.Column("title", sa.String(length=255), nullable=False),
        sa.Column("globs", JSON_COL, nullable=False),
        sa.Column("content", sa.Text(), nullable=False),
        sa.Column("character_count", sa.Integer(), nullable=False, server_default="0"),
        sa.Column(
            "updated_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()
        ),
        sa.ForeignKeyConstraint(["repo_id"], ["repos.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["snapshot_id"], ["kb_snapshots.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("snapshot_id", "path", name="uq_kb_snapshot_path"),
    )
    op.create_index("ix_kb_docs_snapshot_id", "kb_docs", ["snapshot_id"])
    op.create_index("ix_kb_docs_repo_id", "kb_docs", ["repo_id"])
    op.create_index("ix_kb_docs_section", "kb_docs", ["section"])

    op.create_table(
        "eval_cases",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("dataset_name", sa.String(length=128), nullable=False),
        sa.Column("bucket", sa.String(length=32), nullable=False),
        sa.Column("repo_full_name", sa.String(length=255), nullable=False),
        sa.Column("pr_number", sa.Integer(), nullable=False),
        sa.Column("pr_title", sa.Text(), nullable=False),
        sa.Column("pr_body", sa.Text(), nullable=True),
        sa.Column("base_sha", sa.String(length=64), nullable=False),
        sa.Column("head_sha", sa.String(length=64), nullable=False),
        sa.Column("prev_reviewed_sha", sa.String(length=64), nullable=True),
        sa.Column("trigger_hint", sa.Text(), nullable=True),
        sa.Column("prior_threads_json", JSON_COL, nullable=False),
        sa.Column("greptile_baseline_json", JSON_COL, nullable=False),
        sa.Column("ground_truth_json", JSON_COL, nullable=False),
        sa.Column("reviewed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column(
            "created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()
        ),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint(
            "dataset_name", "repo_full_name", "pr_number", "head_sha", name="uq_eval_case"
        ),
    )
    op.create_index("ix_eval_cases_dataset_name", "eval_cases", ["dataset_name"])
    op.create_index("ix_eval_cases_bucket", "eval_cases", ["bucket"])

    op.create_table(
        "eval_runs",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("experiment_name", sa.String(length=128), nullable=False),
        sa.Column("ablation", sa.String(length=24), nullable=False, server_default="A1"),
        sa.Column("case_id", sa.Integer(), nullable=False),
        sa.Column("model", sa.String(length=64), nullable=False, server_default="gemini-4-neon"),
        sa.Column("thinking_level", sa.String(length=16), nullable=False, server_default="medium"),
        sa.Column("kb_version_id", sa.String(length=128), nullable=True),
        sa.Column("confidence_score", sa.Integer(), nullable=True),
        sa.Column("findings_json", JSON_COL, nullable=False),
        sa.Column("summary_markdown", sa.Text(), nullable=True),
        sa.Column("valid_anchor_rate", sa.Float(), nullable=False, server_default="1"),
        sa.Column("prompt_tokens", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("cached_tokens", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("output_tokens", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("thinking_tokens", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("cost_usd", sa.Float(), nullable=False, server_default="0"),
        sa.Column("latency_ms", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("judge_model", sa.String(length=64), nullable=True),
        sa.Column("judge_result_json", JSON_COL, nullable=True),
        sa.Column("judge_cost_usd", sa.Float(), nullable=False, server_default="0"),
        sa.Column("recall_score", sa.Float(), nullable=True),
        sa.Column("false_positive_hits", sa.Integer(), nullable=True),
        sa.Column(
            "created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()
        ),
        sa.ForeignKeyConstraint(["case_id"], ["eval_cases.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_eval_runs_experiment_name", "eval_runs", ["experiment_name"])
    op.create_index("ix_eval_runs_case_id", "eval_runs", ["case_id"])

    op.create_table(
        "eval_votes",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("eval_run_id", sa.Integer(), nullable=False),
        sa.Column("voter_login", sa.String(length=128), nullable=False),
        sa.Column("bisect_side", sa.String(length=1), nullable=False),
        sa.Column("winner", sa.String(length=16), nullable=False),
        sa.Column("finding_ratings_json", JSON_COL, nullable=False),
        sa.Column("notes", sa.Text(), nullable=True),
        sa.Column(
            "created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()
        ),
        sa.ForeignKeyConstraint(["eval_run_id"], ["eval_runs.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("eval_run_id", "voter_login", name="uq_eval_run_voter"),
    )
    op.create_index("ix_eval_votes_eval_run_id", "eval_votes", ["eval_run_id"])

    op.create_table(
        "app_settings",
        sa.Column("key", sa.String(length=128), nullable=False),
        sa.Column("value_json", JSON_COL, nullable=False),
        sa.Column(
            "updated_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()
        ),
        sa.PrimaryKeyConstraint("key"),
    )


def downgrade() -> None:
    for table in (
        "app_settings",
        "eval_votes",
        "eval_runs",
        "eval_cases",
        "kb_docs",
        "kb_snapshots",
        "auto_merge_events",
        "finding_replies",
        "bot_findings",
        "bot_review_runs",
        "rules",
        "review_jobs",
        "human_review_comments",
        "human_reviews",
        "pull_requests",
        "team_memberships",
        "github_teams",
        "github_users",
        "repos",
    ):
        op.drop_table(table)
