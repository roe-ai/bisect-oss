from __future__ import annotations

import math
from datetime import datetime
from typing import Any

from sqlalchemy import (
    JSON,
    BigInteger,
    Boolean,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
    event,
    false,
    func,
    text,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship

JsonType = JSON().with_variant(JSONB(), "postgresql")


class Base(DeclarativeBase):
    pass


class Organization(Base):
    """Multi-tenant GitHub Organization or Personal User account backed by a GitHub App installation."""

    __tablename__ = "organizations"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    github_account_id: Mapped[int | None] = mapped_column(BigInteger, unique=True, nullable=True)
    github_login: Mapped[str] = mapped_column(String(128), unique=True, nullable=False, index=True)
    account_type: Mapped[str] = mapped_column(
        String(32), nullable=False, default="Organization", server_default="Organization"
    )
    installation_id: Mapped[int | None] = mapped_column(BigInteger, unique=True, nullable=True)
    installation_status: Mapped[str] = mapped_column(
        String(32), nullable=False, default="active", server_default="active"
    )
    installation_permissions: Mapped[dict[str, str] | None] = mapped_column(
        JsonType, nullable=True
    )
    installation_permissions_synced_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    plan_tier: Mapped[str] = mapped_column(
        String(32), nullable=False, default="self_hosted", server_default="self_hosted"
    )
    paid_seats: Mapped[int] = mapped_column(Integer, nullable=False, default=5, server_default="5")
    billing_status: Mapped[str] = mapped_column(
        String(32), nullable=False, default="active", server_default="active"
    )
    trial_ends_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    stripe_customer_id: Mapped[str | None] = mapped_column(String(128), unique=True, nullable=True)
    stripe_subscription_id: Mapped[str | None] = mapped_column(
        String(128), unique=True, nullable=True
    )
    daily_pr_limit_override: Mapped[int | None] = mapped_column(Integer, nullable=True)
    daily_spend_cap_usd: Mapped[float | None] = mapped_column(Float, nullable=True)
    monthly_spend_cap_usd: Mapped[float | None] = mapped_column(Float, nullable=True)
    slack_team_id: Mapped[str | None] = mapped_column(String(64), unique=True, nullable=True)
    custom_domain: Mapped[str | None] = mapped_column(String(253), unique=True, nullable=True)
    cf_custom_hostname_id: Mapped[str | None] = mapped_column(
        String(128), unique=True, nullable=True
    )
    custom_domain_status: Mapped[str | None] = mapped_column(String(32), nullable=True)
    custom_domain_verification_json: Mapped[str | None] = mapped_column(Text, nullable=True)
    custom_domain_verified_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    setup_complete: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False, server_default=text("false")
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now(), onupdate=func.now()
    )


class OrgMembership(Base):
    """Per-organization user membership and role (`admin` | `member`)."""

    __tablename__ = "org_memberships"
    __table_args__ = (UniqueConstraint("org_id", "user_id", name="uq_org_membership_org_user"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    org_id: Mapped[int] = mapped_column(
        ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True
    )
    user_id: Mapped[int] = mapped_column(
        ForeignKey("github_users.id", ondelete="CASCADE"), nullable=False, index=True
    )
    role: Mapped[str] = mapped_column(
        String(32), nullable=False, default="member", server_default="member"
    )
    synced_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )


class OrgSecret(Base):
    """Domain-separated HKDF-encrypted per-org secret (BYOK LLM keys, integration tokens)."""

    __tablename__ = "org_secrets"
    __table_args__ = (UniqueConstraint("org_id", "secret_kind", name="uq_org_secret_org_kind"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    org_id: Mapped[int] = mapped_column(
        ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True
    )
    secret_kind: Mapped[str] = mapped_column(String(64), nullable=False)
    ciphertext: Mapped[str] = mapped_column(Text, nullable=False)
    key_version: Mapped[str] = mapped_column(
        String(32), nullable=False, default="v1", server_default="v1"
    )
    masked_preview: Mapped[str | None] = mapped_column(String(32), nullable=True)
    updated_by: Mapped[str | None] = mapped_column(String(128), nullable=True)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now(), onupdate=func.now()
    )


class OrgSetting(Base):
    """Per-organization JSON configuration overrides."""

    __tablename__ = "org_settings"

    org_id: Mapped[int] = mapped_column(
        ForeignKey("organizations.id", ondelete="CASCADE"), primary_key=True
    )
    key: Mapped[str] = mapped_column(String(128), primary_key=True)
    value_json: Mapped[dict[str, Any]] = mapped_column(JsonType, nullable=False, default=dict)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now(), onupdate=func.now()
    )


class PlatformGitHubApp(Base):
    """Singleton (id=1) encrypted GitHub App configuration provisioned via 1-click Manifest flow."""

    __tablename__ = "platform_github_app"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, default=1)
    app_id: Mapped[int] = mapped_column(BigInteger, nullable=False)
    app_slug: Mapped[str] = mapped_column(String(128), nullable=False)
    client_id: Mapped[str] = mapped_column(String(128), nullable=False)
    client_secret_ciphertext: Mapped[str] = mapped_column(Text, nullable=False)
    pem_ciphertext: Mapped[str] = mapped_column(Text, nullable=False)
    webhook_secret_ciphertext: Mapped[str] = mapped_column(Text, nullable=False)
    html_url: Mapped[str | None] = mapped_column(String(256), nullable=True)
    key_version: Mapped[str] = mapped_column(
        String(32), nullable=False, default="v1", server_default="v1"
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now(), onupdate=func.now()
    )


class WebhookDelivery(Base):
    """Deduplication ledger keyed by GitHub's `X-GitHub-Delivery` UUID header."""

    __tablename__ = "webhook_deliveries"

    delivery_id: Mapped[str] = mapped_column(String(128), primary_key=True)
    event_type: Mapped[str] = mapped_column(String(64), nullable=False, default="")
    received_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now(), index=True
    )


class StripeWebhookEvent(Base):
    """Deduplication ledger keyed by Stripe webhook event ID (`evt_...`)."""

    __tablename__ = "stripe_webhook_events"

    event_id: Mapped[str] = mapped_column(String(128), primary_key=True)
    event_type: Mapped[str] = mapped_column(String(128), nullable=False, default="")
    received_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now(), index=True
    )


class Repo(Base):
    __tablename__ = "repos"
    __table_args__ = (
        Index("ix_repos_org_archived_full_name", "org_id", "is_archived", "full_name"),
        Index("ix_repos_name", "name"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    org_id: Mapped[int | None] = mapped_column(
        ForeignKey("organizations.id", ondelete="SET NULL"), nullable=True, index=True
    )
    github_id: Mapped[int | None] = mapped_column(BigInteger, unique=True, nullable=True)
    full_name: Mapped[str] = mapped_column(String(255), unique=True, nullable=False, index=True)
    name: Mapped[str] = mapped_column(String(128), nullable=False)
    default_branch: Mapped[str] = mapped_column(String(128), nullable=False, default="main")
    is_private: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    is_archived: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    is_fork: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    tracked_file_count: Mapped[int | None] = mapped_column(Integer, nullable=True)
    kb_enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    kb_tier: Mapped[str] = mapped_column(String(24), nullable=False, default="standard")
    security_audit_cadence: Mapped[str] = mapped_column(String(16), nullable=False, default="off")
    security_deep_audit_mode: Mapped[str] = mapped_column(
        String(24), nullable=False, default="off", server_default="off"
    )
    security_sandbox_verify: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False, server_default=false()
    )
    test_audit_cadence: Mapped[str] = mapped_column(String(16), nullable=False, default="off")
    security_autofix_mode: Mapped[str] = mapped_column(String(16), nullable=False, default="manual")
    test_autofix_mode: Mapped[str] = mapped_column(String(16), nullable=False, default="manual")
    reviews_enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    trigger_mode: Mapped[str] = mapped_column(String(24), nullable=False, default="mention")
    review_drafts: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    thinking_level: Mapped[str] = mapped_column(String(16), nullable=False, default="auto")
    auto_merge_enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    auto_approve_on_5: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    auto_approve_admins_only: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False, server_default=false()
    )
    merge_method: Mapped[str] = mapped_column(String(16), nullable=False, default="AUTO")
    excluded_authors: Mapped[list[str]] = mapped_column(JsonType, nullable=False, default=list)
    opt_out_labels: Mapped[list[str]] = mapped_column(
        JsonType, nullable=False, default=lambda: ["do-not-merge", "wip", "hold"]
    )
    auto_merge_opt_in_label: Mapped[str | None] = mapped_column(
        String(64), nullable=True, default=None
    )
    require_human_paths: Mapped[list[str]] = mapped_column(JsonType, nullable=False, default=list)
    strictness_level: Mapped[str] = mapped_column(String(16), nullable=False, default="medium")
    swarm_mode: Mapped[str] = mapped_column(String(16), nullable=False, default="off")
    summary_settings: Mapped[dict[str, Any]] = mapped_column(JsonType, nullable=False, default=dict)
    routing_rules: Mapped[list[dict[str, Any]]] = mapped_column(
        JsonType, nullable=False, default=list
    )
    auto_merge_max_impact: Mapped[str] = mapped_column(
        String(16), nullable=False, default="critical"
    )
    auto_merge_branches: Mapped[list[str]] = mapped_column(JsonType, nullable=False, default=list)
    ci_forensics_enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    runtime_verify_enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    preview_smoke_hosts: Mapped[list[str]] = mapped_column(JsonType, nullable=False, default=list)
    auto_request_reviewers: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    github_ruleset_id: Mapped[int | None] = mapped_column(BigInteger, nullable=True, default=None)
    github_gate_sync_error: Mapped[str | None] = mapped_column(Text, nullable=True, default=None)
    pushed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_synced_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now(), onupdate=func.now()
    )


class GitHubUser(Base):
    __tablename__ = "github_users"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    github_id: Mapped[int | None] = mapped_column(BigInteger, unique=True, nullable=True)
    login: Mapped[str] = mapped_column(String(128), unique=True, nullable=False, index=True)
    name: Mapped[str | None] = mapped_column(String(255), nullable=True)
    avatar_url: Mapped[str | None] = mapped_column(String(512), nullable=True)
    is_bot: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False, index=True)
    is_org_member: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    org_role: Mapped[str | None] = mapped_column(String(16), nullable=True, index=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now(), onupdate=func.now()
    )


class GitHubTeam(Base):
    __tablename__ = "github_teams"
    __table_args__ = (UniqueConstraint("org_id", "slug", name="uq_github_team_org_slug"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    org_id: Mapped[int | None] = mapped_column(
        ForeignKey("organizations.id", ondelete="SET NULL"), nullable=True, index=True
    )
    github_id: Mapped[int | None] = mapped_column(BigInteger, unique=True, nullable=True)
    slug: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    name: Mapped[str] = mapped_column(String(255), nullable=False)
    description: Mapped[str | None] = mapped_column(Text, nullable=True)


class TeamMembership(Base):
    __tablename__ = "team_memberships"
    __table_args__ = (UniqueConstraint("team_id", "user_id", name="uq_team_user"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    team_id: Mapped[int] = mapped_column(
        ForeignKey("github_teams.id", ondelete="CASCADE"), nullable=False, index=True
    )
    user_id: Mapped[int] = mapped_column(
        ForeignKey("github_users.id", ondelete="CASCADE"), nullable=False, index=True
    )


class PullRequest(Base):
    __tablename__ = "pull_requests"
    __table_args__ = (
        UniqueConstraint("repo_id", "number", name="uq_repo_pr_number"),
        Index("ix_pr_merged_at", "merged_at"),
        Index("ix_pr_created_at_github", "created_at_github"),
        Index("ix_pr_repo_state", "repo_id", "state"),
        Index("ix_pr_repo_merged", "repo_id", "merged_at"),
        Index("ix_pr_repo_created", "repo_id", "created_at_github"),
        Index("ix_pr_state_updated", "state", "updated_at_github"),
        Index("ix_pr_repo_state_updated", "repo_id", "state", "updated_at_github"),
        Index("ix_pr_repo_state_created", "repo_id", "state", "created_at_github"),
        Index("ix_pr_repo_updated", "repo_id", "updated_at_github"),
        Index("ix_pr_repo_author", "repo_id", "author_login"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    github_id: Mapped[int | None] = mapped_column(BigInteger, unique=True, nullable=True)
    node_id: Mapped[str | None] = mapped_column(String(128), nullable=True)
    repo_id: Mapped[int] = mapped_column(
        ForeignKey("repos.id", ondelete="CASCADE"), nullable=False, index=True
    )
    number: Mapped[int] = mapped_column(Integer, nullable=False)
    title: Mapped[str] = mapped_column(Text, nullable=False)
    body: Mapped[str | None] = mapped_column(Text, nullable=True)
    state: Mapped[str] = mapped_column(String(24), nullable=False, default="OPEN")
    is_draft: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    is_fork: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    is_revert_or_hotfix: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    author_login: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    author_is_bot: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    base_ref: Mapped[str] = mapped_column(String(255), nullable=False, default="main")
    head_ref: Mapped[str] = mapped_column(String(255), nullable=False, default="")
    base_sha: Mapped[str | None] = mapped_column(String(64), nullable=True)
    head_sha: Mapped[str | None] = mapped_column(String(64), nullable=True)
    merge_commit_sha: Mapped[str | None] = mapped_column(String(64), nullable=True)
    additions: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    deletions: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    changed_files: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    commits_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    labels: Mapped[list[str]] = mapped_column(JsonType, nullable=False, default=list)
    url: Mapped[str] = mapped_column(String(512), nullable=False, default="")
    created_at_github: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    updated_at_github: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    first_human_review_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    merged_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    closed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    merge_time_seconds: Mapped[int | None] = mapped_column(Integer, nullable=True)
    mergeable: Mapped[str | None] = mapped_column(String(24), nullable=True)
    merge_state_status: Mapped[str | None] = mapped_column(String(32), nullable=True)
    review_decision: Mapped[str | None] = mapped_column(String(32), nullable=True)
    checks_state: Mapped[str | None] = mapped_column(String(24), nullable=True)
    checks_blocking_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    checks_pending_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    requested_reviewers: Mapped[list[str]] = mapped_column(JsonType, nullable=False, default=list)
    github_context_synced_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )

    repo: Mapped[Repo] = relationship()


class CommitPushProvenance(Base):
    __tablename__ = "commit_push_provenance"
    __table_args__ = (
        UniqueConstraint("repo_id", "commit_sha", "pushed_by", name="uq_commit_push_repo_sha_actor"),
        Index("ix_commit_push_repo_sha", "repo_id", "commit_sha"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    repo_id: Mapped[int] = mapped_column(
        ForeignKey("repos.id", ondelete="CASCADE"), nullable=False
    )
    commit_sha: Mapped[str] = mapped_column(String(64), nullable=False)
    pushed_by: Mapped[str] = mapped_column(String(128), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )


class HumanReview(Base):
    __tablename__ = "human_reviews"
    __table_args__ = (
        Index("ix_human_reviews_author_submitted", "author_login", "submitted_at"),
        Index("ix_human_reviews_repo_submitted", "repo_id", "submitted_at"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    github_id: Mapped[int] = mapped_column(BigInteger, unique=True, nullable=False)
    pull_request_id: Mapped[int] = mapped_column(
        ForeignKey("pull_requests.id", ondelete="CASCADE"), nullable=False, index=True
    )
    repo_id: Mapped[int] = mapped_column(
        ForeignKey("repos.id", ondelete="CASCADE"), nullable=False, index=True
    )
    author_login: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    author_is_bot: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    state: Mapped[str] = mapped_column(String(32), nullable=False)
    commit_sha: Mapped[str | None] = mapped_column(String(64), nullable=True)
    comments_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    submitted_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)


class HumanReviewComment(Base):
    __tablename__ = "human_review_comments"
    __table_args__ = (
        Index("ix_human_comments_repo_created", "repo_id", "created_at_github"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    github_id: Mapped[int] = mapped_column(BigInteger, unique=True, nullable=False)
    pull_request_id: Mapped[int] = mapped_column(
        ForeignKey("pull_requests.id", ondelete="CASCADE"), nullable=False, index=True
    )
    repo_id: Mapped[int] = mapped_column(
        ForeignKey("repos.id", ondelete="CASCADE"), nullable=False, index=True
    )
    author_login: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    path: Mapped[str] = mapped_column(String(512), nullable=False, default="")
    created_at_github: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)


class ReviewJob(Base):
    __tablename__ = "review_jobs"
    __table_args__ = (
        UniqueConstraint(
            "repo_id", "pr_number", "trigger_comment_id", name="uq_job_trigger_comment"
        ),
        Index("ix_review_jobs_status_created", "status", "created_at"),
        Index("ix_review_jobs_repo_pr_status", "repo_id", "pr_number", "status"),
        Index(
            "uq_review_jobs_reconcile_repo_sha",
            "repo_id",
            "head_sha",
            unique=True,
            sqlite_where=text(
                "trigger_type = 'reconcile_merged_pr' AND status IN ('queued', 'running', 'completed')"
            ),
            postgresql_where=text(
                "trigger_type = 'reconcile_merged_pr' AND status IN ('queued', 'running', 'completed')"
            ),
        ),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    repo_id: Mapped[int] = mapped_column(
        ForeignKey("repos.id", ondelete="CASCADE"), nullable=False, index=True
    )
    pr_number: Mapped[int] = mapped_column(Integer, nullable=False)
    trigger_type: Mapped[str] = mapped_column(String(32), nullable=False, default="mention")
    trigger_comment_id: Mapped[int | None] = mapped_column(BigInteger, nullable=True)
    trigger_comment_kind: Mapped[str | None] = mapped_column(String(16), nullable=True)
    parent_comment_id: Mapped[int | None] = mapped_column(BigInteger, nullable=True)
    triggered_by: Mapped[str | None] = mapped_column(String(128), nullable=True)
    trigger_hint: Mapped[str | None] = mapped_column(Text, nullable=True)
    effort_override: Mapped[str | None] = mapped_column(String(16), nullable=True)
    head_sha: Mapped[str] = mapped_column(String(64), nullable=False)
    shadow_mode: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    status: Mapped[str] = mapped_column(String(24), nullable=False, default="queued")
    attempts: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    check_run_id: Mapped[int | None] = mapped_column(BigInteger, nullable=True)
    next_attempt_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    error_message: Mapped[str | None] = mapped_column(Text, nullable=True)
    locked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    heartbeat_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )


class BotReviewRun(Base):
    __tablename__ = "bot_review_runs"
    __table_args__ = (
        UniqueConstraint("source", "external_id", name="uq_bot_run_source_external"),
        Index("ix_bot_runs_repo_started", "repo_id", "started_at"),
        Index("ix_bot_runs_source_started", "source", "started_at"),
        Index("ix_bot_runs_cli_window", "source", "backend", "status", "completed_at"),
        Index("ix_bot_runs_repo_status_started", "repo_id", "status", "started_at"),
        Index("ix_bot_runs_repo_pr_started", "repo_id", "pr_number", "started_at", "id"),
        Index("ix_bot_runs_started_id", "started_at", "id"),
        Index("ix_bot_runs_source_backend_completed", "source", "backend", "completed_at"),
        Index("ix_bot_runs_repo_source_started", "repo_id", "source", "started_at", "id"),
        Index("ix_bot_runs_repo_pr_author", "repo_id", "pr_author_login"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    source: Mapped[str] = mapped_column(String(24), nullable=False, default="bisect", index=True)
    external_id: Mapped[str | None] = mapped_column(String(128), nullable=True)
    repo_id: Mapped[int] = mapped_column(
        ForeignKey("repos.id", ondelete="CASCADE"), nullable=False, index=True
    )
    pull_request_id: Mapped[int | None] = mapped_column(
        ForeignKey("pull_requests.id", ondelete="SET NULL"), nullable=True, index=True
    )
    pr_number: Mapped[int] = mapped_column(Integer, nullable=False, index=True)
    pr_author_login: Mapped[str] = mapped_column(String(128), nullable=False, default="", index=True)
    triggered_by: Mapped[str | None] = mapped_column(String(128), nullable=True, index=True)
    trigger_comment_id: Mapped[int | None] = mapped_column(BigInteger, nullable=True)
    trigger_hint: Mapped[str | None] = mapped_column(Text, nullable=True)
    round_number: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    base_sha: Mapped[str | None] = mapped_column(String(64), nullable=True)
    head_sha: Mapped[str | None] = mapped_column(String(64), nullable=True)
    prev_reviewed_sha: Mapped[str | None] = mapped_column(String(64), nullable=True)
    shadow_mode: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    status: Mapped[str] = mapped_column(String(24), nullable=False, default="completed")
    confidence_score: Mapped[int | None] = mapped_column(Integer, nullable=True)
    impact_level: Mapped[str | None] = mapped_column(String(24), nullable=True)
    summary_markdown: Mapped[str | None] = mapped_column(Text, nullable=True)
    mermaid_diagram: Mapped[str | None] = mapped_column(Text, nullable=True)
    summary_comment_id: Mapped[int | None] = mapped_column(BigInteger, nullable=True)
    backend: Mapped[str] = mapped_column(String(24), nullable=False, default="gemini-api")
    conversation_id: Mapped[str | None] = mapped_column(String(128), nullable=True, index=True)
    model: Mapped[str] = mapped_column(String(64), nullable=False, default="gemini-4-neon")
    thinking_level: Mapped[str | None] = mapped_column(String(16), nullable=True)
    turns_used: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    prompt_tokens: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    cached_tokens: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    output_tokens: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    thinking_tokens: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    cost_usd: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    latency_ms: Mapped[int | None] = mapped_column(Integer, nullable=True)
    budget_exhausted: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    verifier_completed: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    injection_detected: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    error_message: Mapped[str | None] = mapped_column(Text, nullable=True)
    trace_json: Mapped[dict[str, Any] | None] = mapped_column(JsonType, nullable=True)
    trace_r2_key: Mapped[str | None] = mapped_column(String(512), nullable=True)
    billing_mode: Mapped[str | None] = mapped_column(String(32), nullable=True)
    cli_weekly_usage_pct: Mapped[float | None] = mapped_column(Float, nullable=True)
    cli_5h_usage_pct: Mapped[float | None] = mapped_column(Float, nullable=True)
    cli_usage_method: Mapped[str | None] = mapped_column(String(32), nullable=True)
    fallback_from_backend: Mapped[str | None] = mapped_column(String(32), nullable=True)
    fallback_reason: Mapped[str | None] = mapped_column(String(255), nullable=True)
    effort_reason: Mapped[str | None] = mapped_column(String(255), nullable=True)
    local_prereview_id: Mapped[int | None] = mapped_column(Integer, nullable=True)
    local_prereview_by: Mapped[str | None] = mapped_column(String(128), nullable=True)
    started_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    findings: Mapped[list[BotFinding]] = relationship(
        back_populates="run", cascade="all, delete-orphan"
    )


def _trace_str(trace: dict[str, Any], key: str, max_len: int) -> str | None:
    raw = trace.get(key)
    if raw is None or isinstance(raw, (bool, dict, list)):
        return None
    text_val = str(raw).strip()
    return text_val[:max_len] if text_val else None


def _trace_float(trace: dict[str, Any], key: str) -> float | None:
    raw = trace.get(key)
    if raw is None or isinstance(raw, (bool, dict, list)):
        return None
    try:
        val = float(raw)
    except (TypeError, ValueError):
        return None
    return val if math.isfinite(val) else None


def _trace_int(trace: dict[str, Any], key: str) -> int | None:
    raw = trace.get(key)
    if raw is None or isinstance(raw, (bool, dict, list)):
        return None
    try:
        if isinstance(raw, str):
            raw = raw.strip()
            if not raw:
                return None
        return int(raw)
    except (TypeError, ValueError):
        return None


def sync_bot_review_run_trace_columns(
    target: BotReviewRun, *, clear_missing: bool = False
) -> None:
    """Keep promoted scalar metadata columns in sync with `BotReviewRun.trace_json`.

    Hot list/analytics queries project these scalar columns directly so SQLite/D1
    never has to read multi-KB `trace_json` overflow pages.
    """
    trace = target.trace_json
    is_dict = isinstance(trace, dict)
    if not is_dict and not clear_missing:
        return
    trace_map: dict[str, Any] = trace if is_dict else {}
    state = None
    if clear_missing:
        try:
            from sqlalchemy import inspect as sa_inspect

            state = sa_inspect(target)
        except Exception:
            state = None

    def _should_set(attr_name: str) -> bool:
        if attr_name in trace_map:
            return True
        if not clear_missing:
            return False
        if state is not None:
            attr = state.attrs.get(attr_name)
            if attr is not None and attr.history.has_changes():
                return False
        return True

    if _should_set("billing_mode"):
        target.billing_mode = _trace_str(trace_map, "billing_mode", 32)
    if _should_set("cli_weekly_usage_pct"):
        target.cli_weekly_usage_pct = _trace_float(trace_map, "cli_weekly_usage_pct")
    if _should_set("cli_5h_usage_pct"):
        target.cli_5h_usage_pct = _trace_float(trace_map, "cli_5h_usage_pct")
    if _should_set("cli_usage_method"):
        target.cli_usage_method = _trace_str(trace_map, "cli_usage_method", 32)
    if _should_set("fallback_from_backend"):
        target.fallback_from_backend = _trace_str(trace_map, "fallback_from_backend", 32)
    if _should_set("fallback_reason"):
        target.fallback_reason = _trace_str(trace_map, "fallback_reason", 255)
    if _should_set("effort_reason"):
        target.effort_reason = _trace_str(trace_map, "effort_reason", 255)
    if _should_set("local_prereview_id"):
        target.local_prereview_id = _trace_int(trace_map, "local_prereview_id")
    if _should_set("local_prereview_by"):
        target.local_prereview_by = _trace_str(trace_map, "local_prereview_by", 128)


@event.listens_for(BotReviewRun, "before_insert")
def _bot_review_run_before_insert(_mapper: Any, _connection: Any, target: BotReviewRun) -> None:
    sync_bot_review_run_trace_columns(target, clear_missing=False)


@event.listens_for(BotReviewRun, "before_update")
def _bot_review_run_before_update(_mapper: Any, _connection: Any, target: BotReviewRun) -> None:
    trace_changed = False
    try:
        from sqlalchemy import inspect as sa_inspect

        trace_changed = bool(sa_inspect(target).attrs.trace_json.history.has_changes())
    except Exception:
        trace_changed = False
    sync_bot_review_run_trace_columns(target, clear_missing=trace_changed)


class LocalPrereview(Base):
    """Structured local 4-lens pre-review receipt submitted via the Bisect MCP."""

    __tablename__ = "local_prereviews"
    __table_args__ = (
        Index("ix_local_prereviews_repo_sha", "repo_id", "head_sha"),
        Index("ix_local_prereviews_repo_pr", "repo_id", "pr_number"),
        Index("ix_local_prereviews_repo_created", "repo_id", "created_at"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    repo_id: Mapped[int] = mapped_column(
        ForeignKey("repos.id", ondelete="CASCADE"), nullable=False, index=True
    )
    pr_number: Mapped[int | None] = mapped_column(Integer, nullable=True)
    branch: Mapped[str] = mapped_column(String(256), nullable=False, default="")
    base_sha: Mapped[str | None] = mapped_column(String(64), nullable=True)
    head_sha: Mapped[str] = mapped_column(String(64), nullable=False)
    tree_sha: Mapped[str | None] = mapped_column(String(64), nullable=True)
    reviewer_login: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    client_name: Mapped[str] = mapped_column(String(64), nullable=False, default="mcp")
    model_name: Mapped[str | None] = mapped_column(String(128), nullable=True)
    lenses_completed: Mapped[list[str]] = mapped_column(JsonType, nullable=False, default=list)
    verifier_completed: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    prechecks_run: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    precheck_warnings_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    files_reviewed: Mapped[list[str]] = mapped_column(JsonType, nullable=False, default=list)
    kb_docs_read: Mapped[list[str]] = mapped_column(JsonType, nullable=False, default=list)
    issues_found_and_fixed: Mapped[list[dict[str, Any]]] = mapped_column(
        JsonType, nullable=False, default=list
    )
    remaining_findings: Mapped[list[dict[str, Any]]] = mapped_column(
        JsonType, nullable=False, default=list
    )
    local_confidence_score: Mapped[int] = mapped_column(Integer, nullable=False, default=4)
    notes: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )


class McpToken(Base):
    """SHA-256-hashed personal MCP Bearer token with live connection telemetry and revocation."""

    __tablename__ = "mcp_tokens"
    __table_args__ = (
        Index("ix_mcp_tokens_user_revoked", "user_login", "revoked_at"),
        Index("ix_mcp_tokens_org_revoked_expires", "org_id", "revoked_at", "expires_at"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    org_id: Mapped[int | None] = mapped_column(
        ForeignKey("organizations.id", ondelete="SET NULL"), nullable=True, index=True
    )
    user_login: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    user_role: Mapped[str] = mapped_column(String(32), nullable=False, default="member")
    label: Mapped[str] = mapped_column(String(128), nullable=False, default="MCP token")
    token_prefix: Mapped[str] = mapped_column(String(20), nullable=False)
    token_hash: Mapped[str] = mapped_column(String(64), nullable=False, unique=True, index=True)
    last_transport: Mapped[str | None] = mapped_column(String(32), nullable=True)
    last_tool: Mapped[str | None] = mapped_column(String(64), nullable=True)
    last_seen_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    org_verified_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )


class McpSetupCode(Base):
    """Single-use, short-lived handoff code exchanged by `roe-bisect mcp-login --code`."""

    __tablename__ = "mcp_setup_codes"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    org_id: Mapped[int | None] = mapped_column(
        ForeignKey("organizations.id", ondelete="SET NULL"), nullable=True, index=True
    )
    user_login: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    user_role: Mapped[str] = mapped_column(String(32), nullable=False, default="member")
    label: Mapped[str] = mapped_column(String(128), nullable=False, default="Local stdio MCP")
    ttl_days: Mapped[int] = mapped_column(Integer, nullable=False, default=90)
    code_hash: Mapped[str] = mapped_column(String(64), nullable=False, unique=True, index=True)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    consumed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )


class Rule(Base):
    __tablename__ = "rules"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    org_id: Mapped[int | None] = mapped_column(
        ForeignKey("organizations.id", ondelete="SET NULL"), nullable=True, index=True
    )
    repo_id: Mapped[int | None] = mapped_column(
        ForeignKey("repos.id", ondelete="CASCADE"), nullable=True, index=True
    )
    scope: Mapped[str] = mapped_column(String(24), nullable=False, default="repository")
    kind: Mapped[str] = mapped_column(String(32), nullable=False, default="custom")
    title: Mapped[str] = mapped_column(String(255), nullable=False)
    body: Mapped[str] = mapped_column(Text, nullable=False)
    file_globs: Mapped[list[str]] = mapped_column(JsonType, nullable=False, default=list)
    source_path: Mapped[str | None] = mapped_column(String(512), nullable=True)
    source_url: Mapped[str | None] = mapped_column(String(512), nullable=True)
    created_by: Mapped[str | None] = mapped_column(String(128), nullable=True)
    enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now(), onupdate=func.now()
    )


class BotFinding(Base):
    __tablename__ = "bot_findings"
    __table_args__ = (
        UniqueConstraint("source", "external_id", name="uq_bot_finding_source_external"),
        Index("ix_bot_findings_repo_created", "repo_id", "created_at_github"),
        Index("ix_bot_findings_severity_status", "severity", "status"),
        Index("ix_bot_findings_repo_source_status", "repo_id", "source", "status"),
        Index("ix_bot_findings_reconciled_at", "reconciled_at"),
        Index("ix_bot_findings_repo_pr_status", "repo_id", "pr_number", "status"),
        Index("ix_bot_findings_rule_status", "rule_id", "status"),
        Index("ix_bot_findings_repo_source_created", "repo_id", "source", "created_at_github"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    source: Mapped[str] = mapped_column(String(24), nullable=False, default="bisect", index=True)
    external_id: Mapped[str | None] = mapped_column(String(128), nullable=True)
    run_id: Mapped[int] = mapped_column(
        ForeignKey("bot_review_runs.id", ondelete="CASCADE"), nullable=False, index=True
    )
    repo_id: Mapped[int] = mapped_column(
        ForeignKey("repos.id", ondelete="CASCADE"), nullable=False, index=True
    )
    pull_request_id: Mapped[int | None] = mapped_column(
        ForeignKey("pull_requests.id", ondelete="SET NULL"), nullable=True, index=True
    )
    pr_number: Mapped[int] = mapped_column(Integer, nullable=False, index=True)
    pr_author_login: Mapped[str] = mapped_column(String(128), nullable=False, default="", index=True)
    rule_id: Mapped[int | None] = mapped_column(
        ForeignKey("rules.id", ondelete="SET NULL"), nullable=True, index=True
    )
    kb_doc_path: Mapped[str | None] = mapped_column(String(512), nullable=True)
    fingerprint: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    path: Mapped[str] = mapped_column(String(512), nullable=False, default="")
    start_line: Mapped[int | None] = mapped_column(Integer, nullable=True)
    end_line: Mapped[int | None] = mapped_column(Integer, nullable=True)
    severity: Mapped[str] = mapped_column(String(8), nullable=False, default="P2")
    is_security: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False, index=True)
    title: Mapped[str] = mapped_column(String(512), nullable=False)
    body: Mapped[str] = mapped_column(Text, nullable=False)
    verification_note: Mapped[str | None] = mapped_column(Text, nullable=True)
    suggested_fix: Mapped[str | None] = mapped_column(Text, nullable=True)
    status: Mapped[str] = mapped_column(String(24), nullable=False, default="open")
    status_reason: Mapped[str | None] = mapped_column(String(255), nullable=True)
    resolved_by_pr_number: Mapped[int | None] = mapped_column(Integer, nullable=True)
    resolved_by_commit_sha: Mapped[str | None] = mapped_column(String(64), nullable=True)
    resolution_note: Mapped[str | None] = mapped_column(Text, nullable=True)
    reconciled_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_reconciled_sha: Mapped[str | None] = mapped_column(String(64), nullable=True)
    thread_resolved: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    line_anchor_valid: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    github_comment_id: Mapped[int | None] = mapped_column(BigInteger, nullable=True, index=True)
    github_thread_id: Mapped[str | None] = mapped_column(String(128), nullable=True)
    url: Mapped[str] = mapped_column(String(512), nullable=False, default="")
    upvotes: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    downvotes: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    created_at_github: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )

    run: Mapped[BotReviewRun] = relationship(back_populates="findings")
    replies: Mapped[list[FindingReply]] = relationship(
        back_populates="finding", cascade="all, delete-orphan"
    )


class FindingReply(Base):
    __tablename__ = "finding_replies"
    __table_args__ = (Index("ix_finding_replies_finding_bot", "finding_id", "author_is_bot"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    github_comment_id: Mapped[int | None] = mapped_column(BigInteger, unique=True, nullable=True)
    finding_id: Mapped[int] = mapped_column(
        ForeignKey("bot_findings.id", ondelete="CASCADE"), nullable=False, index=True
    )
    author_login: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    author_is_bot: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    body: Mapped[str] = mapped_column(Text, nullable=False)
    disposition: Mapped[str] = mapped_column(String(24), nullable=False, default="other")
    created_at_github: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )

    finding: Mapped[BotFinding] = relationship(back_populates="replies")


class AutoMergeEvent(Base):
    __tablename__ = "auto_merge_events"
    __table_args__ = (
        Index("ix_auto_merge_events_run_id", "run_id"),
        Index("ix_auto_merge_events_repo_created", "repo_id", "created_at"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    repo_id: Mapped[int] = mapped_column(
        ForeignKey("repos.id", ondelete="CASCADE"), nullable=False, index=True
    )
    pr_number: Mapped[int] = mapped_column(Integer, nullable=False, index=True)
    run_id: Mapped[int | None] = mapped_column(
        ForeignKey("bot_review_runs.id", ondelete="SET NULL"), nullable=True
    )
    head_sha: Mapped[str] = mapped_column(String(64), nullable=False)
    action: Mapped[str] = mapped_column(String(32), nullable=False)
    reasons: Mapped[list[str]] = mapped_column(JsonType, nullable=False, default=list)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )


class KbSnapshot(Base):
    __tablename__ = "kb_snapshots"
    __table_args__ = (
        UniqueConstraint("repo_id", "version_id", name="uq_kb_repo_version"),
        Index("ix_kb_snapshots_repo_created", "repo_id", "created_at"),
        Index("ix_kb_snapshots_created", "created_at"),
        Index("ix_kb_snapshots_repo_current", "repo_id", "is_current"),
        Index("ix_kb_snapshots_is_current", "is_current"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    repo_id: Mapped[int] = mapped_column(
        ForeignKey("repos.id", ondelete="CASCADE"), nullable=False, index=True
    )
    version_id: Mapped[str] = mapped_column(String(128), nullable=False)
    commit_sha: Mapped[str] = mapped_column(String(64), nullable=False)
    is_current: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    manifest_json: Mapped[dict[str, Any]] = mapped_column(JsonType, nullable=False, default=dict)
    prompt_tokens: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    cached_tokens: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    output_tokens: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    thinking_tokens: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    cost_usd: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )


class KbDoc(Base):
    __tablename__ = "kb_docs"
    __table_args__ = (
        UniqueConstraint("snapshot_id", "path", name="uq_kb_snapshot_path"),
        Index("ix_kb_docs_snapshot_section", "snapshot_id", "section"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    snapshot_id: Mapped[int] = mapped_column(
        ForeignKey("kb_snapshots.id", ondelete="CASCADE"), nullable=False, index=True
    )
    repo_id: Mapped[int] = mapped_column(
        ForeignKey("repos.id", ondelete="CASCADE"), nullable=False, index=True
    )
    section: Mapped[str] = mapped_column(String(24), nullable=False, default="docs", index=True)
    path: Mapped[str] = mapped_column(String(512), nullable=False)
    title: Mapped[str] = mapped_column(String(255), nullable=False)
    globs: Mapped[list[str]] = mapped_column(JsonType, nullable=False, default=list)
    content: Mapped[str] = mapped_column(Text, nullable=False)
    character_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )


class EvalCase(Base):
    __tablename__ = "eval_cases"
    __table_args__ = (
        UniqueConstraint(
            "dataset_name", "repo_full_name", "pr_number", "head_sha", name="uq_eval_case"
        ),
        Index("ix_eval_cases_repo_full_name", "repo_full_name"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    dataset_name: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    bucket: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    repo_full_name: Mapped[str] = mapped_column(String(255), nullable=False)
    pr_number: Mapped[int] = mapped_column(Integer, nullable=False)
    pr_title: Mapped[str] = mapped_column(Text, nullable=False)
    pr_body: Mapped[str | None] = mapped_column(Text, nullable=True)
    base_sha: Mapped[str] = mapped_column(String(64), nullable=False)
    head_sha: Mapped[str] = mapped_column(String(64), nullable=False)
    prev_reviewed_sha: Mapped[str | None] = mapped_column(String(64), nullable=True)
    trigger_hint: Mapped[str | None] = mapped_column(Text, nullable=True)
    prior_threads_json: Mapped[list[dict[str, Any]]] = mapped_column(
        JsonType, nullable=False, default=list
    )
    greptile_baseline_json: Mapped[dict[str, Any]] = mapped_column(
        JsonType, nullable=False, default=dict
    )
    ground_truth_json: Mapped[list[dict[str, Any]]] = mapped_column(
        JsonType, nullable=False, default=list
    )
    reviewed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )


class EvalRun(Base):
    __tablename__ = "eval_runs"
    __table_args__ = (Index("ix_eval_runs_created_at", "created_at"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    experiment_name: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    ablation: Mapped[str] = mapped_column(String(24), nullable=False, default="A1")
    case_id: Mapped[int] = mapped_column(
        ForeignKey("eval_cases.id", ondelete="CASCADE"), nullable=False, index=True
    )
    model: Mapped[str] = mapped_column(String(64), nullable=False, default="gemini-4-neon")
    thinking_level: Mapped[str] = mapped_column(String(16), nullable=False, default="medium")
    kb_version_id: Mapped[str | None] = mapped_column(String(128), nullable=True)
    confidence_score: Mapped[int | None] = mapped_column(Integer, nullable=True)
    findings_json: Mapped[list[dict[str, Any]]] = mapped_column(
        JsonType, nullable=False, default=list
    )
    summary_markdown: Mapped[str | None] = mapped_column(Text, nullable=True)
    valid_anchor_rate: Mapped[float] = mapped_column(Float, nullable=False, default=1.0)
    prompt_tokens: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    cached_tokens: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    output_tokens: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    thinking_tokens: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    cost_usd: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    latency_ms: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    judge_model: Mapped[str | None] = mapped_column(String(64), nullable=True)
    judge_result_json: Mapped[dict[str, Any] | None] = mapped_column(JsonType, nullable=True)
    judge_cost_usd: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    recall_score: Mapped[float | None] = mapped_column(Float, nullable=True)
    false_positive_hits: Mapped[int | None] = mapped_column(Integer, nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )


class EvalVote(Base):
    __tablename__ = "eval_votes"
    __table_args__ = (
        UniqueConstraint("eval_run_id", "voter_login", name="uq_eval_run_voter"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    eval_run_id: Mapped[int] = mapped_column(
        ForeignKey("eval_runs.id", ondelete="CASCADE"), nullable=False, index=True
    )
    voter_login: Mapped[str] = mapped_column(String(128), nullable=False)
    bisect_side: Mapped[str] = mapped_column(String(1), nullable=False)  # "A" or "B"
    winner: Mapped[str] = mapped_column(String(16), nullable=False)  # "bisect" | "greptile" | "tie"
    finding_ratings_json: Mapped[list[dict[str, Any]]] = mapped_column(
        JsonType, nullable=False, default=list
    )
    notes: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )


class AppSetting(Base):
    __tablename__ = "app_settings"

    key: Mapped[str] = mapped_column(String(128), primary_key=True)
    value_json: Mapped[dict[str, Any]] = mapped_column(JsonType, nullable=False, default=dict)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now(), onupdate=func.now()
    )


class AdminAuditLog(Base):
    """Immutable record of admin-initiated settings, rule, KB refresh, and org sync actions."""

    __tablename__ = "admin_audit_logs"
    __table_args__ = (
        Index("ix_admin_audit_logs_resource_created", "resource_type", "created_at"),
        Index("ix_admin_audit_logs_org_created", "org_id", "created_at"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    org_id: Mapped[int | None] = mapped_column(
        ForeignKey("organizations.id", ondelete="SET NULL"), nullable=True, index=True
    )
    actor_login: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    action: Mapped[str] = mapped_column(String(48), nullable=False, index=True)
    resource_type: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    resource_id: Mapped[str | None] = mapped_column(String(128), nullable=True)
    resource_label: Mapped[str | None] = mapped_column(String(255), nullable=True)
    before_json: Mapped[dict[str, Any] | None] = mapped_column(JsonType, nullable=True)
    after_json: Mapped[dict[str, Any] | None] = mapped_column(JsonType, nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now(), index=True
    )


class KbRefreshJob(Base):
    """Admin-requested on-demand KB refresh or full rebuild processed by the scheduler."""

    __tablename__ = "kb_refresh_jobs"
    __table_args__ = (
        Index("ix_kb_refresh_jobs_status_created", "status", "created_at"),
        Index("ix_kb_refresh_jobs_repo_created", "repo_id", "created_at"),
        Index(
            "uq_kb_refresh_jobs_active_repo",
            "repo_id",
            unique=True,
            sqlite_where=text("status IN ('queued', 'running')"),
            postgresql_where=text("status IN ('queued', 'running')"),
        ),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    repo_id: Mapped[int] = mapped_column(
        ForeignKey("repos.id", ondelete="CASCADE"), nullable=False, index=True
    )
    mode: Mapped[str] = mapped_column(String(16), nullable=False, default="incremental")
    status: Mapped[str] = mapped_column(String(24), nullable=False, default="queued")
    requested_by: Mapped[str] = mapped_column(String(128), nullable=False, default="local")
    commit_sha: Mapped[str | None] = mapped_column(String(64), nullable=True)
    docs_written: Mapped[int | None] = mapped_column(Integer, nullable=True)
    cost_usd: Mapped[float | None] = mapped_column(Float, nullable=True)
    error_message: Mapped[str | None] = mapped_column(Text, nullable=True)
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )


class RepoAuditRun(Base):
    """Scheduled or manual repository security or CI/test health audit run."""

    __tablename__ = "repo_audit_runs"
    __table_args__ = (
        Index("ix_repo_audit_runs_status_created", "status", "created_at"),
        Index("ix_repo_audit_runs_repo_kind_created", "repo_id", "audit_kind", "created_at"),
        Index("ix_repo_audit_runs_kind_created", "audit_kind", "created_at"),
        Index("ix_repo_audit_runs_repo_created", "repo_id", "created_at"),
        Index(
            "uq_repo_audit_runs_active",
            "repo_id",
            "audit_kind",
            unique=True,
            sqlite_where=text("status IN ('queued', 'running')"),
            postgresql_where=text("status IN ('queued', 'running')"),
        ),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    repo_id: Mapped[int] = mapped_column(
        ForeignKey("repos.id", ondelete="CASCADE"), nullable=False, index=True
    )
    audit_kind: Mapped[str] = mapped_column(String(24), nullable=False, index=True)
    trigger_type: Mapped[str] = mapped_column(String(24), nullable=False, default="scheduled")
    requested_by: Mapped[str] = mapped_column(String(128), nullable=False, default="scheduler")
    status: Mapped[str] = mapped_column(String(24), nullable=False, default="queued")
    commit_sha: Mapped[str | None] = mapped_column(String(64), nullable=True)
    summary_markdown: Mapped[str | None] = mapped_column(Text, nullable=True)
    metrics_json: Mapped[dict[str, Any]] = mapped_column(JsonType, nullable=False, default=dict)
    model: Mapped[str | None] = mapped_column(String(64), nullable=True)
    backend: Mapped[str | None] = mapped_column(String(24), nullable=True)
    prompt_tokens: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    cached_tokens: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    output_tokens: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    thinking_tokens: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    cost_usd: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    error_message: Mapped[str | None] = mapped_column(Text, nullable=True)
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )


class RepoAuditFinding(Base):
    """Persistent, deduplicated security or CI/test health finding tracked across audit runs."""

    __tablename__ = "repo_audit_findings"
    __table_args__ = (
        UniqueConstraint("repo_id", "audit_kind", "fingerprint", name="uq_repo_audit_finding_fp"),
        Index("ix_repo_audit_findings_kind_status", "audit_kind", "status", "severity"),
        Index("ix_repo_audit_findings_repo_kind_status", "repo_id", "audit_kind", "status"),
        Index(
            "ix_repo_audit_findings_kind_status_resolved",
            "audit_kind",
            "status",
            "resolved_at",
        ),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    repo_id: Mapped[int] = mapped_column(
        ForeignKey("repos.id", ondelete="CASCADE"), nullable=False, index=True
    )
    audit_kind: Mapped[str] = mapped_column(String(24), nullable=False, index=True)
    fingerprint: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    category: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    action_type: Mapped[str] = mapped_column(String(24), nullable=False, default="patch")
    severity: Mapped[str] = mapped_column(String(8), nullable=False, default="P2", index=True)
    risk_level: Mapped[str] = mapped_column(String(16), nullable=False, default="medium")
    reachability: Mapped[str | None] = mapped_column(String(24), nullable=True, index=True)
    sensitivity: Mapped[str] = mapped_column(
        String(16), nullable=False, default="standard", server_default="standard", index=True
    )
    verification_status: Mapped[str | None] = mapped_column(
        String(24), nullable=True, index=True
    )
    asvs_id: Mapped[str | None] = mapped_column(String(32), nullable=True)
    source: Mapped[str] = mapped_column(String(32), nullable=False, default="static")
    title: Mapped[str] = mapped_column(String(512), nullable=False)
    summary: Mapped[str] = mapped_column(Text, nullable=False, default="")
    path: Mapped[str] = mapped_column(String(512), nullable=False, default="")
    start_line: Mapped[int | None] = mapped_column(Integer, nullable=True)
    end_line: Mapped[int | None] = mapped_column(Integer, nullable=True)
    package_name: Mapped[str | None] = mapped_column(String(255), nullable=True)
    ecosystem: Mapped[str | None] = mapped_column(String(32), nullable=True)
    current_version: Mapped[str | None] = mapped_column(String(128), nullable=True)
    target_version: Mapped[str | None] = mapped_column(String(128), nullable=True)
    bundle_key: Mapped[str | None] = mapped_column(String(128), nullable=True, index=True)
    advisory_ids_json: Mapped[list[str]] = mapped_column(JsonType, nullable=False, default=list)
    evidence_json: Mapped[dict[str, Any]] = mapped_column(JsonType, nullable=False, default=dict)
    remediation_json: Mapped[dict[str, Any]] = mapped_column(JsonType, nullable=False, default=dict)
    status: Mapped[str] = mapped_column(String(24), nullable=False, default="open", index=True)
    claimed_by: Mapped[str | None] = mapped_column(String(128), nullable=True, index=True)
    claimed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    linked_pr_number: Mapped[int | None] = mapped_column(Integer, nullable=True)
    linked_head_sha: Mapped[str | None] = mapped_column(String(64), nullable=True)
    snooze_until: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    resolution_note: Mapped[str | None] = mapped_column(Text, nullable=True)
    first_seen_run_id: Mapped[int | None] = mapped_column(
        ForeignKey("repo_audit_runs.id", ondelete="SET NULL"), nullable=True
    )
    last_seen_run_id: Mapped[int | None] = mapped_column(
        ForeignKey("repo_audit_runs.id", ondelete="SET NULL"), nullable=True
    )
    first_seen_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    last_seen_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    resolved_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class AuditAutofixJob(Base):
    """Durable Auto-PR remediation job with Draft PR -> CI + Bisect 5/5 self-heal gate."""

    __tablename__ = "audit_autofix_jobs"
    __table_args__ = (
        Index("ix_audit_autofix_jobs_repo_status", "repo_id", "status"),
        Index("ix_audit_autofix_jobs_status_poll", "status", "next_poll_at"),
        Index("ix_audit_autofix_jobs_repo_pr", "repo_id", "pr_number"),
        Index("ix_audit_autofix_jobs_kind_created", "audit_kind", "created_at"),
        Index("ix_audit_autofix_jobs_repo_created", "repo_id", "created_at"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    repo_id: Mapped[int] = mapped_column(
        ForeignKey("repos.id", ondelete="CASCADE"), nullable=False, index=True
    )
    audit_kind: Mapped[str] = mapped_column(String(24), nullable=False, index=True)
    trigger_type: Mapped[str] = mapped_column(String(24), nullable=False, default="manual")
    requested_by: Mapped[str] = mapped_column(String(128), nullable=False, default="scheduler")
    status: Mapped[str] = mapped_column(String(24), nullable=False, default="queued", index=True)
    finding_ids_json: Mapped[list[int]] = mapped_column(JsonType, nullable=False, default=list)
    bundle_key: Mapped[str | None] = mapped_column(String(128), nullable=True)
    title: Mapped[str] = mapped_column(String(512), nullable=False, default="")
    branch_name: Mapped[str | None] = mapped_column(String(255), nullable=True)
    base_branch: Mapped[str] = mapped_column(String(128), nullable=False, default="main")
    base_sha: Mapped[str | None] = mapped_column(String(64), nullable=True)
    head_sha: Mapped[str | None] = mapped_column(String(64), nullable=True)
    pr_number: Mapped[int | None] = mapped_column(Integer, nullable=True)
    pr_node_id: Mapped[str | None] = mapped_column(String(128), nullable=True)
    pr_url: Mapped[str | None] = mapped_column(String(512), nullable=True)
    is_draft: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    iteration: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    max_iterations: Mapped[int] = mapped_column(Integer, nullable=False, default=3)
    ci_status: Mapped[str] = mapped_column(String(24), nullable=False, default="pending")
    bisect_status: Mapped[str] = mapped_column(String(24), nullable=False, default="pending")
    bisect_score: Mapped[int | None] = mapped_column(Integer, nullable=True)
    bisect_review_run_id: Mapped[int | None] = mapped_column(Integer, nullable=True)
    local_checks_passed: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    local_checks_json: Mapped[list[dict[str, Any]]] = mapped_column(
        JsonType, nullable=False, default=list
    )
    ci_checks_json: Mapped[list[dict[str, Any]]] = mapped_column(
        JsonType, nullable=False, default=list
    )
    last_feedback: Mapped[str | None] = mapped_column(Text, nullable=True)
    summary_markdown: Mapped[str | None] = mapped_column(Text, nullable=True)
    error_message: Mapped[str | None] = mapped_column(Text, nullable=True)
    model: Mapped[str | None] = mapped_column(String(64), nullable=True)
    backend: Mapped[str | None] = mapped_column(String(24), nullable=True)
    prompt_tokens: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    cached_tokens: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    output_tokens: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    thinking_tokens: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    cost_usd: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    locked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_pushed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    next_poll_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now(), onupdate=func.now()
    )


class RepoCluster(Base):
    """Named group of interdependent repositories sharing cross-repo KB context during reviews."""

    __tablename__ = "repo_clusters"
    __table_args__ = (
        UniqueConstraint("org_id", "name", name="uq_repo_cluster_org_name"),
        Index(
            "uq_repo_cluster_null_org_name",
            "name",
            unique=True,
            sqlite_where=text("org_id IS NULL"),
            postgresql_where=text("org_id IS NULL"),
        ),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    org_id: Mapped[int | None] = mapped_column(
        ForeignKey("organizations.id", ondelete="SET NULL"), nullable=True, index=True
    )
    name: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    description: Mapped[str | None] = mapped_column(Text, nullable=True)
    auto_suggested: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    created_by: Mapped[str | None] = mapped_column(String(128), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now(), onupdate=func.now()
    )


class RepoClusterMember(Base):
    __tablename__ = "repo_cluster_members"
    __table_args__ = (UniqueConstraint("cluster_id", "repo_id", name="uq_cluster_repo"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    cluster_id: Mapped[int] = mapped_column(
        ForeignKey("repo_clusters.id", ondelete="CASCADE"), nullable=False, index=True
    )
    repo_id: Mapped[int] = mapped_column(
        ForeignKey("repos.id", ondelete="CASCADE"), nullable=False, index=True
    )


class CiFailureAnalysis(Base):
    """Deduplicated CI failure diagnosis per workflow run on an open pull request."""

    __tablename__ = "ci_failure_analyses"
    __table_args__ = (
        UniqueConstraint("repo_id", "workflow_run_id", name="uq_ci_failure_repo_run"),
        Index("ix_ci_failure_repo_pr", "repo_id", "pr_number"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    repo_id: Mapped[int] = mapped_column(
        ForeignKey("repos.id", ondelete="CASCADE"), nullable=False, index=True
    )
    pull_request_id: Mapped[int | None] = mapped_column(
        ForeignKey("pull_requests.id", ondelete="SET NULL"), nullable=True, index=True
    )
    pr_number: Mapped[int] = mapped_column(Integer, nullable=False)
    workflow_run_id: Mapped[int] = mapped_column(BigInteger, nullable=False)
    workflow_name: Mapped[str] = mapped_column(String(255), nullable=False, default="")
    workflow_url: Mapped[str | None] = mapped_column(String(512), nullable=True)
    head_sha: Mapped[str] = mapped_column(String(64), nullable=False, default="")
    status: Mapped[str] = mapped_column(String(32), nullable=False, default="queued")
    classification: Mapped[str] = mapped_column(String(32), nullable=False, default="unknown")
    failing_jobs_json: Mapped[list[dict[str, Any]]] = mapped_column(
        JsonType, nullable=False, default=list
    )
    matched_flakes_json: Mapped[list[dict[str, Any]]] = mapped_column(
        JsonType, nullable=False, default=list
    )
    root_cause_summary: Mapped[str | None] = mapped_column(Text, nullable=True)
    suggested_fix: Mapped[str | None] = mapped_column(Text, nullable=True)
    github_comment_id: Mapped[int | None] = mapped_column(BigInteger, nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now(), onupdate=func.now()
    )


class IncidentEvent(Base):
    """Deduplicated production incident ingested from Sentry or Datadog and linked to roe-kb."""

    __tablename__ = "incident_events"
    __table_args__ = (
        UniqueConstraint("provider", "external_event_id", name="uq_incident_provider_ext"),
        Index("ix_incident_events_repo_created", "repo_id", "created_at"),
        Index("ix_incident_events_org_created", "org_id", "created_at"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    org_id: Mapped[int | None] = mapped_column(
        ForeignKey("organizations.id", ondelete="SET NULL"), nullable=True, index=True
    )
    provider: Mapped[str] = mapped_column(String(32), nullable=False)
    external_event_id: Mapped[str] = mapped_column(String(255), nullable=False)
    repo_id: Mapped[int | None] = mapped_column(
        ForeignKey("repos.id", ondelete="SET NULL"), nullable=True, index=True
    )
    title: Mapped[str] = mapped_column(String(512), nullable=False)
    culprit: Mapped[str | None] = mapped_column(String(512), nullable=True)
    environment: Mapped[str | None] = mapped_column(String(64), nullable=True)
    release_sha: Mapped[str | None] = mapped_column(String(64), nullable=True)
    stack_files: Mapped[list[str]] = mapped_column(JsonType, nullable=False, default=list)
    matched_pr_number: Mapped[int | None] = mapped_column(Integer, nullable=True)
    kb_doc_path: Mapped[str | None] = mapped_column(String(512), nullable=True)
    status: Mapped[str] = mapped_column(String(32), nullable=False, default="recorded")
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )


class LlmUsageEvent(Base):
    """Append-only micro-USD metering ledger covering every LLM API call across all features."""

    __tablename__ = "llm_usage_events"
    __table_args__ = (
        Index("ix_llm_usage_events_feature_created", "feature_kind", "created_at"),
        Index("ix_llm_usage_events_provider_created", "provider", "created_at"),
        Index("ix_llm_usage_events_repo_created", "repo_id", "created_at"),
        Index("ix_llm_usage_events_org_created", "org_id", "created_at"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    org_id: Mapped[int | None] = mapped_column(
        ForeignKey("organizations.id", ondelete="SET NULL"), nullable=True, index=True
    )
    repo_id: Mapped[int | None] = mapped_column(
        ForeignKey("repos.id", ondelete="SET NULL"), nullable=True, index=True
    )
    feature_kind: Mapped[str] = mapped_column(String(48), nullable=False, index=True)
    job_ref_id: Mapped[str | None] = mapped_column(String(128), nullable=True)
    provider: Mapped[str] = mapped_column(String(24), nullable=False, default="gemini")
    model: Mapped[str] = mapped_column(String(120), nullable=False)
    key_source: Mapped[str] = mapped_column(
        String(16), nullable=False, default="byok", server_default="byok"
    )
    prompt_tokens: Mapped[int] = mapped_column(
        Integer, nullable=False, default=0, server_default="0"
    )
    cached_tokens: Mapped[int] = mapped_column(
        Integer, nullable=False, default=0, server_default="0"
    )
    output_tokens: Mapped[int] = mapped_column(
        Integer, nullable=False, default=0, server_default="0"
    )
    thinking_tokens: Mapped[int] = mapped_column(
        Integer, nullable=False, default=0, server_default="0"
    )
    raw_cost_micro_usd: Mapped[int] = mapped_column(
        BigInteger, nullable=False, default=0, server_default="0"
    )
    pricing_known: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=True, server_default=text("true")
    )
    rate_table_version: Mapped[str] = mapped_column(
        String(32), nullable=False, default="2026-12", server_default="2026-12"
    )
    status: Mapped[str] = mapped_column(
        String(24), nullable=False, default="ok", server_default="ok"
    )
    latency_ms: Mapped[int] = mapped_column(
        Integer, nullable=False, default=0, server_default="0"
    )
    idempotency_key: Mapped[str | None] = mapped_column(
        String(160), unique=True, nullable=True
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now(), index=True
    )


class AuthHandoffNonce(Base):
    """Consumed single-use OAuth cross-domain handoff nonces (replay protection across replicas)."""

    __tablename__ = "auth_handoff_nonces"

    nonce: Mapped[str] = mapped_column(String(128), primary_key=True)
    expires_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, index=True
    )
