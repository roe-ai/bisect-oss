"""FastAPI application exposing analytics, review history, blinded evals, and repo settings."""
from __future__ import annotations

import asyncio
import csv
import hashlib
import hmac
import io
import json
import logging
import math
import secrets
import threading
import time
from collections import OrderedDict
from collections.abc import AsyncIterator, Iterator
from concurrent.futures import ThreadPoolExecutor
from contextlib import asynccontextmanager, contextmanager
from datetime import UTC, datetime, timedelta
from typing import Any, Literal

import httpx
from fastapi import Depends, FastAPI, HTTPException, Query, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import (
    JSONResponse,
    PlainTextResponse,
    RedirectResponse,
    Response,
    StreamingResponse,
)
from pydantic import BaseModel, Field, field_validator
from sqlalchemy import Float, and_, cast, exists, func, or_, select
from sqlalchemy import case as sql_case
from sqlalchemy import update as sql_update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session, defer, sessionmaker
from starlette.concurrency import run_in_threadpool

try:
    from roe_bisect.agy_credentials import (
        CredentialError,
        cancel_login,
        complete_login,
        credential_file_status,
        install_credential_text,
        login_state,
        start_login,
    )
except ImportError:

    class CredentialError(RuntimeError):  # type: ignore[no-redef]
        pass

    def credential_file_status(*_args: Any, **_kwargs: Any) -> dict[str, Any]:  # type: ignore[misc]
        return {"installed": False}

    def install_credential_text(*_args: Any, **_kwargs: Any) -> dict[str, Any]:  # type: ignore[misc]
        raise CredentialError("CLI backend is not available in this open-source distribution.")

    def login_state(*_args: Any, **_kwargs: Any) -> dict[str, Any]:  # type: ignore[misc]
        return {"active": False}

    def start_login(*_args: Any, **_kwargs: Any) -> dict[str, Any]:  # type: ignore[misc]
        raise CredentialError("CLI backend is not available in this open-source distribution.")

    def complete_login(*_args: Any, **_kwargs: Any) -> dict[str, Any]:  # type: ignore[misc]
        raise CredentialError("CLI backend is not available in this open-source distribution.")

    def cancel_login(*_args: Any, **_kwargs: Any) -> dict[str, Any]:  # type: ignore[misc]
        return {"active": False}
from roe_bisect.audits import AUDIT_KIND_CI_TESTS, AUDIT_KIND_SECURITY, VALID_AUDIT_KINDS
from roe_bisect.audits.autofix import (
    AUTOFIX_BOT_ACTOR,
    OPEN_PR_AUTOFIX_STATUSES,
    autofix_job_has_restricted_findings,
    enqueue_autofix_job,
    process_autofix_job,
    reclaim_stale_autofix_jobs,
    restricted_autofix_job_ids,
    serialize_autofix_job,
)
from roe_bisect.audits.runner import deliver_oncall_slack_message, enqueue_audit_run
from roe_bisect.audits.service import (
    claim_audit_findings,
    export_security_sarif,
    get_attack_surface_overview,
    get_audit_overview,
    list_audit_findings,
    resolve_audit_findings,
    resolve_repo_row,
    serialize_audit_run,
)
from roe_bisect.backend_settings import (
    clear_backend_override,
    clear_model_overrides,
    effective_settings,
    is_org_agy_allowed,
    load_backend_override,
    load_model_overrides,
    load_provider_override,
    resolve_backend,
    resolve_model_and_provider_settings,
    resolve_models,
    resolve_provider,
    resolve_usage_context,
    save_backend_override,
    save_model_overrides,
    save_provider_override,
    validate_model_name,
)
from roe_bisect.backfill.github_org import sync_org_members_and_teams
from roe_bisect.billing_service import (
    StripeActiveSubscriptionConflictError,
    StripeBillingError,
    StripeNotConfiguredError,
    StripePayloadError,
    StripeSignatureError,
    check_org_saas_entitlement,
    create_checkout_session,
    create_portal_session,
    get_billing_summary,
    handle_stripe_webhook,
    is_stripe_configured,
)
from roe_bisect.changelog import CURRENT_VERSION, build_changelog_payload
from roe_bisect.clusters_service import (
    dismiss_cluster_suggestion,
    list_clusters_and_suggestions,
    upsert_cluster_members,
)
from roe_bisect.config import (
    VALID_LLM_PROVIDERS,
    Settings,
    check_trigger_authorized,
    get_settings,
)
from roe_bisect.custom_domain_service import (
    CustomDomainConflictError,
    CustomDomainNotConfiguredError,
    CustomDomainUpstreamError,
    CustomDomainValidationError,
    delete_org_custom_domain,
    get_org_domain_summary,
    refresh_org_custom_domain,
    set_org_custom_domain,
)
from roe_bisect.d1_dialect import (
    db_cache_scope,
    execute_read_batch,
    is_d1_session,
    reset_d1_request_timing,
    start_d1_request_timing,
)
from roe_bisect.db import get_db, get_session_factory
from roe_bisect.github_app import (
    clear_github_app_auth_cache,
    create_github_client,
    get_github_app_auth,
    has_configured_github_app,
    resolve_effective_webhook_secret,
    resolve_github_app_slug,
    resolve_org_installation_id,
)
from roe_bisect.github_gate import GateSyncResult, sync_repo_github_gate
from roe_bisect.incidents_service import (
    VALID_INCIDENT_PROVIDERS,
    clear_incident_secret,
    ingest_incident_event,
    resolve_incident_config,
    save_incident_settings,
    serialize_incident_settings,
    verify_incident_signature,
)
from roe_bisect.kb.mcp_server import RoeKbService
from roe_bisect.kb.pipeline import normalize_kb_tier
from roe_bisect.kb.taxonomy import (
    build_taxonomy_view,
    load_manifest_dict,
    normalize_kb_rel_path,
    resolve_doc_path,
)
from roe_bisect.linear_integration import (
    resolve_linear_config,
    save_linear_settings,
    serialize_linear_settings,
    test_linear_connection,
    validate_linear_api_key,
)
from roe_bisect.llm.metering import metering_session_scope
from roe_bisect.mcp_server import (
    TOOLS_MANIFEST,
    build_server_review_context,
    call_server_mcp_tool,
    dispatch_jsonrpc,
    query_local_prereviews,
    record_local_prereview,
    serialize_prereview,
)
from roe_bisect.models import (
    AdminAuditLog,
    AppSetting,
    AuditAutofixJob,
    AutoMergeEvent,
    BotFinding,
    BotReviewRun,
    CiFailureAnalysis,
    EvalCase,
    EvalRun,
    EvalVote,
    GitHubTeam,
    GitHubUser,
    IncidentEvent,
    KbDoc,
    KbRefreshJob,
    KbSnapshot,
    LocalPrereview,
    McpToken,
    Organization,
    OrgMembership,
    PullRequest,
    Repo,
    RepoAuditFinding,
    RepoAuditRun,
    RepoCluster,
    ReviewJob,
    Rule,
)
from roe_bisect.notification_settings import (
    clear_saved_webhook,
    effective_notification_settings,
    mask_slack_webhook_url,
    save_notification_settings,
    serialize_notification_settings,
    validate_slack_webhook_url,
)
from roe_bisect.org_service import (
    PROVIDER_SECRET_KINDS,
    CrossOrgRepoConflictError,
    PermissionProfileKind,
    build_github_app_manifest,
    delete_org_secret,
    derive_installation_capabilities,
    exchange_manifest_code,
    get_or_create_default_org,
    get_platform_github_app,
    get_user_org_membership,
    list_org_configured_providers,
    resolve_org_provider_api_key,
    save_platform_github_app,
    set_org_secret,
    update_org_installation_permissions,
    upsert_org_from_installation,
    upsert_org_membership,
    validate_public_url,
)
from roe_bisect.pricing import TokenUsage, compute_cost_breakdown
from roe_bisect.pulls_inbox import (
    ConfidenceOp,
    InboxSort,
    PrStateFilter,
    SortDir,
    finalize_inbox_batch2,
    prepare_inbox_batch1,
    process_inbox_batch1,
)
from roe_bisect.r2_storage import (
    configure_org_coordinator_schedule,
    dispatch_cloudflare_job,
    hydrate_trace_json,
    publish_coordinator_event,
)
from roe_bisect.repo_settings import (
    GITHUB_GATE_SETTING_FIELDS,
    apply_repo_settings_patch,
    diff_dicts,
    is_repo_strict_5_gated,
    load_paused_authors,
    load_repo_defaults,
    normalize_trigger_mode,
    record_audit_log,
    sanitize_repo_settings_updates,
    sanitize_routing_rules,
    sanitize_summary_settings,
    save_paused_authors,
    save_repo_defaults,
)

try:
    from roe_bisect.reviewer.agy_cli import (
        agy_egress_health_scope,
        extract_agy_verification_url,
        get_agy_auth_status,
        get_agy_usage,
        is_agy_location_unsupported_error,
    )
except ImportError:

    @contextmanager
    def agy_egress_health_scope() -> Iterator[list[str]]:  # type: ignore[misc]
        yield []

    def is_agy_location_unsupported_error(_detail: str | None) -> bool:  # type: ignore[misc]
        return False

    def extract_agy_verification_url(*_args: Any, **_kwargs: Any) -> str | None:  # type: ignore[misc]
        return None

    def get_agy_auth_status(*_args: Any, **_kwargs: Any) -> dict[str, Any]:  # type: ignore[misc]
        return {
            "available": False,
            "signed_in": False,
            "eligible": False,
            "error": "CLI backend is not available in this open-source distribution.",
        }

    def get_agy_usage(*_args: Any, **_kwargs: Any) -> dict[str, Any]:  # type: ignore[misc]
        return {
            "available": False,
            "error": "CLI backend is not available in this open-source distribution.",
        }


try:
    from roe_bisect.reviewer.agy_quota import (
        extract_cli_usage_from_fields,
        extract_run_cli_usage,
        is_cli_plan_run,
        is_run_in_weekly_window,
        parse_agy_quota,
        resolve_cli_quota_calibration,
        resolve_live_weekly_window_start,
    )
except ImportError:

    def extract_cli_usage_from_fields(*_args: Any, **kwargs: Any) -> dict[str, Any]:  # type: ignore[misc]
        src = str(kwargs.get("source") or "bisect")
        return {
            "billing_mode": "external" if src != "bisect" else "api_payg",
            "is_cli_plan": False,
            "cli_weekly_usage_pct": None,
            "cli_5h_usage_pct": None,
            "cli_usage_method": None,
        }

    def extract_run_cli_usage(run: Any, *_args: Any, **_kwargs: Any) -> dict[str, Any]:  # type: ignore[misc]
        src = getattr(run, "source", "bisect")
        return {
            "billing_mode": "external" if src != "bisect" else "api_payg",
            "is_cli_plan": False,
            "cli_weekly_usage_pct": None,
            "cli_5h_usage_pct": None,
            "cli_usage_method": None,
        }

    def is_cli_plan_run(*_args: Any, **_kwargs: Any) -> bool:  # type: ignore[misc]
        return False

    def is_run_in_weekly_window(*_args: Any, **_kwargs: Any) -> bool:  # type: ignore[misc]
        return False

    def parse_agy_quota(*_args: Any, **_kwargs: Any) -> dict[str, Any] | None:  # type: ignore[misc]
        return None

    def resolve_cli_quota_calibration(*_args: Any, **_kwargs: Any) -> dict[str, Any] | None:  # type: ignore[misc]
        return None

    def resolve_live_weekly_window_start(*_args: Any, **_kwargs: Any) -> datetime | None:  # type: ignore[misc]
        return None
from roe_bisect.reviewer.formatter import (
    render_finding_agent_prompt,
    render_pr_fix_all_agent_prompt,
)
from roe_bisect.reviewer.pr_chat import answer_pr_question
from roe_bisect.rules_service import (
    discover_repo_instruction_files,
    list_kb_learnings,
    load_github_rule_creation_policy,
    load_rule_usage_counts,
    normalize_file_globs,
    save_github_rule_creation_policy,
    serialize_rule,
)
from roe_bisect.scheduler import (
    enqueue_kb_refresh_job,
    format_weekly_pr_digest,
    process_audit_run_by_id,
    process_kb_refresh_job,
    recover_stale_kb_refresh_jobs,
    run_cloudflare_cron_tick,
)
from roe_bisect.secrets_crypto import EncryptionKeyRequiredError
from roe_bisect.server.analytics import (
    AnalyticsFilters,
    _load_pr_meta,
    _parse_sql_dt,
    clear_analytics_repo_cache,
    get_analytics_overview,
    get_cached_org_repo_map,
    get_usage_analytics,
    github_commit_url,
    github_pr_url,
    list_analytics_findings,
    list_cost_runs_export,
    list_filter_options,
    list_kb_snapshots_export,
    list_user_analytics,
    resolve_range,
)
from roe_bisect.server.auth import (
    ACTIVE_ORG_HEADER,
    MCP_TOKEN_PREFIX,
    MUTATING_METHODS,
    PUBLIC_API_PATHS,
    RESOLVED_ORG_HEADER,
    SESSION_COOKIE,
    SETUP_STATE_COOKIE,
    SETUP_TOKEN_HEADER,
    STATE_TTL_SECONDS,
    _is_personal_account_owner,
    _upsert_gh_user_record,
    admin_actor_login,
    auth_config_error,
    authenticate_persisted_mcp_token,
    bind_user_to_org,
    build_auth_router,
    check_org_membership_role_for_org,
    clear_org_role_cache,
    effective_admin_teams_for_org,
    extract_bearer_token,
    get_cookie_session_user,
    get_session_user,
    is_allowed_origin,
    is_canonical_allowed_origin,
    is_instance_setup_complete,
    is_multi_org_strict,
    is_request_org_admin,
    is_valid_setup_token_request,
    mcp_headers_from_request,
    org_id_filter_clause,
    require_org_admin,
    resolve_effective_org_user,
    resolve_effective_org_user_with_meta,
    resolve_request_org,
    resolve_request_org_id,
    serialize_mcp_token,
    sign_payload,
    touch_mcp_token,
    verify_signed_payload,
)
from roe_bisect.server.webhooks import (
    KB_DIRTY_REPOS_KEY,
    NON_REVIEW_TRIGGER_TYPES,
    enqueue_reconcile_merged_pr_job,
    enqueue_review_job,
    handle_github_webhook,
    upsert_repo_from_payload,
    verify_github_signature,
)
from roe_bisect.slack_bot import (
    extract_slack_team_id,
    handle_slack_app_mention,
    resolve_slack_event_binding,
    verify_slack_signature,
)
from roe_bisect.worker import process_review_job, reclaim_stale_job_ids

_DEFAULT_RESOLVE_EFFECTIVE_ORG_USER = resolve_effective_org_user

PROVIDER_MODEL_PRESETS: dict[str, dict[str, list[str]]] = {
    "gemini": {
        "review": ["gemini-4-neon", "gemini-2.5-pro", "gemini-4-hydrogen"],
        "fast": ["gemini-4-hydrogen", "gemini-2.5-flash"],
    },
    "anthropic": {
        "review": ["claude-opus-5-5", "claude-sonnet-5-5", "claude-fable-5-2"],
        "fast": ["claude-haiku-5-5", "claude-sonnet-5-5"],
    },
    "openai": {
        "review": ["gpt-6.3-astra", "gpt-6.2-sol", "gpt-6.1-terra"],
        "fast": ["gpt-6-luna", "gpt-6.1-terra"],
    },
}


class RepoSettingsPatch(BaseModel):
    kb_enabled: bool | None = None
    kb_tier: Literal["micro", "standard", "monorepo", "full"] | None = None
    security_audit_cadence: Literal["off", "daily", "weekly"] | None = None
    security_deep_audit_mode: Literal["off", "surface_delta", "weekly_full"] | None = None
    security_sandbox_verify: bool | None = None
    test_audit_cadence: Literal["off", "daily", "weekly"] | None = None
    security_autofix_mode: Literal["off", "manual", "auto"] | None = None
    test_autofix_mode: Literal["off", "manual", "auto"] | None = None
    reviews_enabled: bool | None = None
    trigger_mode: Literal["mention", "push"] | None = None
    review_drafts: bool | None = None
    thinking_level: Literal["auto", "low", "medium", "high", "xhigh"] | None = None
    strictness_level: Literal["low", "medium", "high"] | None = None
    swarm_mode: Literal["off", "auto", "always"] | None = None
    summary_settings: dict[str, Any] | None = None
    routing_rules: list[dict[str, Any]] | None = None
    auto_merge_enabled: bool | None = None
    auto_approve_on_5: bool | None = None
    auto_approve_admins_only: bool | None = None
    auto_merge_max_impact: Literal["low", "medium", "high", "critical"] | None = None
    auto_merge_branches: list[str] | None = None
    ci_forensics_enabled: bool | None = None
    runtime_verify_enabled: bool | None = None
    preview_smoke_hosts: list[str] | None = None
    auto_request_reviewers: bool | None = None
    merge_method: Literal["AUTO", "SQUASH", "MERGE", "REBASE"] | None = None
    excluded_authors: list[str] | None = None
    auto_merge_opt_in_label: str | None = None
    opt_out_labels: list[str] | None = None
    require_human_paths: list[str] | None = None


class BulkRepoSettingsPatch(BaseModel):
    repo_ids: list[int] = Field(min_length=1, max_length=500)
    patch: RepoSettingsPatch


class KbRefreshRequest(BaseModel):
    mode: Literal["incremental", "full"] = "incremental"


class AuditScanRequest(BaseModel):
    repo_id: int | None = Field(default=None, ge=1)
    repo: str | None = Field(default=None, max_length=256)
    scan_mode: Literal["auto", "standard", "deep"] = "auto"


class AuditClaimRequest(BaseModel):
    finding_ids: list[int] | None = Field(default=None, max_length=20)
    bundle_key: str | None = Field(default=None, max_length=128)
    repo: str | None = Field(default=None, max_length=256)


class AuditAutofixRequest(BaseModel):
    repo_id: int | None = Field(default=None, ge=1)
    repo: str | None = Field(default=None, max_length=256)
    finding_ids: list[int] | None = Field(default=None, max_length=15)
    bundle_key: str | None = Field(default=None, max_length=128)


class AuditResolveRequest(BaseModel):
    finding_ids: list[int] = Field(min_length=1, max_length=50)
    resolution: Literal["in_pr", "fixed", "applied", "resolved", "snoozed", "dismissed", "open", "unclaim"]
    pr_number: int | None = Field(default=None, ge=1)
    head_sha: str | None = Field(default=None, max_length=64)
    reason: str | None = Field(default=None, max_length=1000)
    snooze_days: int = Field(default=30, ge=1, le=365)
    tests_removed: int | None = Field(default=None, ge=0)
    duration_before_s: float | None = Field(default=None, ge=0.0)
    duration_after_s: float | None = Field(default=None, ge=0.0)


class AuditFindingPatchRequest(BaseModel):
    resolution: Literal["in_pr", "fixed", "applied", "resolved", "snoozed", "dismissed", "open", "unclaim"]
    pr_number: int | None = Field(default=None, ge=1)
    reason: str | None = Field(default=None, max_length=1000)
    snooze_days: int = Field(default=30, ge=1, le=365)


class ReviewerBackendPatch(BaseModel):
    backend: Literal["agy", "gemini-api"] | None = None
    provider: Literal["gemini", "anthropic", "openai"] | None = None
    review_model: str | None = Field(default=None, max_length=64)
    fast_model: str | None = Field(default=None, max_length=64)

    @field_validator("review_model")
    @classmethod
    def _validate_review_model(cls, value: str | None) -> str | None:
        if value is None:
            return None
        return validate_model_name(value, field_name="review_model")

    @field_validator("fast_model")
    @classmethod
    def _validate_fast_model(cls, value: str | None) -> str | None:
        if value is None:
            return None
        return validate_model_name(value, field_name="fast_model")


class InternalJobRunRequest(BaseModel):
    job_type: Literal["review", "kb_refresh", "audit", "autofix"]
    job_id: int = Field(ge=1)


class InternalEnqueueScheduledRequest(BaseModel):
    org_id: int = Field(ge=1)
    kind: Literal["kb_refresh", "security_audit", "test_audit", "reconcile"]


class BillingCheckoutRequest(BaseModel):
    seats: int = Field(default=5, ge=1, le=10_000)
    success_url: str | None = Field(default=None, max_length=1024)
    cancel_url: str | None = Field(default=None, max_length=1024)


class BillingPortalRequest(BaseModel):
    return_url: str | None = Field(default=None, max_length=1024)


class CustomDomainUpdateRequest(BaseModel):
    domain: str = Field(min_length=3, max_length=255)


class GithubManifestPayloadRequest(BaseModel):
    org_slug: str | None = Field(default=None, max_length=128)
    account_type: Literal["Organization", "User"] = "Organization"
    permission_profile: PermissionProfileKind = "read_only"
    public_url: str | None = Field(default=None, max_length=512)


class OrgSpendCapsPatch(BaseModel):
    daily_spend_cap_usd: float | None = Field(default=None, ge=0.0, le=1_000_000.0)
    monthly_spend_cap_usd: float | None = Field(default=None, ge=0.0, le=1_000_000.0)


class SetupProviderRequest(BaseModel):
    provider: Literal["gemini", "anthropic", "openai"]
    api_key: str = Field(min_length=1, max_length=512)
    review_model: str | None = Field(default=None, max_length=64)
    fast_model: str | None = Field(default=None, max_length=64)
    monthly_budget_usd: float | None = Field(default=None, ge=0.0, le=1_000_000.0)

    @field_validator("review_model")
    @classmethod
    def _validate_setup_review_model(cls, value: str | None) -> str | None:
        if value is None or not value.strip():
            return None
        return validate_model_name(value, field_name="review_model")

    @field_validator("fast_model")
    @classmethod
    def _validate_setup_fast_model(cls, value: str | None) -> str | None:
        if value is None or not value.strip():
            return None
        return validate_model_name(value, field_name="fast_model")


class ProviderKeyPutRequest(BaseModel):
    provider: Literal["gemini", "anthropic", "openai"]
    api_key: str = Field(min_length=1, max_length=512)


class ProviderKeyTestRequest(BaseModel):
    provider: Literal["gemini", "anthropic", "openai"]
    api_key: str | None = Field(default=None, max_length=512)


class AgyCredentialPayload(BaseModel):
    credential: str = Field(min_length=1, max_length=8192)


class AgyLoginCodePayload(BaseModel):
    code: str = Field(min_length=1, max_length=4096)


class NotificationSettingsPatch(BaseModel):
    enabled: bool | None = None
    weekly_digest_enabled: bool | None = None
    webhook_url: str | None = Field(default=None, max_length=512)


class NotificationTestRequest(BaseModel):
    webhook_url: str | None = Field(default=None, max_length=512)


class PausedUsersPatch(BaseModel):
    authors: list[str] = Field(default_factory=list, max_length=200)


class PrChatRequest(BaseModel):
    question: str = Field(min_length=1, max_length=2000)
    history: list[dict[str, str]] = Field(default_factory=list, max_length=12)


class KbDocUpdateRequest(BaseModel):
    path: str = Field(min_length=1, max_length=512)
    content: str = Field(min_length=1, max_length=200_000)
    title: str | None = Field(default=None, max_length=255)


class LinearSettingsPatch(BaseModel):
    enabled: bool | None = None
    api_key: str | None = Field(default=None, max_length=256)
    team_prefixes: list[str] | None = Field(default=None, max_length=20)


class LinearTestRequest(BaseModel):
    api_key: str | None = Field(default=None, max_length=256)


class IncidentSettingsPatch(BaseModel):
    sentry_secret: str | None = Field(default=None, max_length=256)
    datadog_secret: str | None = Field(default=None, max_length=256)


class RepoClusterCreateRequest(BaseModel):
    name: str = Field(min_length=1, max_length=128)
    description: str | None = Field(default=None, max_length=1000)
    repo_ids: list[int] = Field(min_length=2, max_length=30)
    auto_suggested: bool = False


class RepoClusterPatchRequest(BaseModel):
    name: str | None = Field(default=None, min_length=1, max_length=128)
    description: str | None = Field(default=None, max_length=1000)
    repo_ids: list[int] | None = Field(default=None, min_length=2, max_length=30)


class ClusterSuggestionDismissRequest(BaseModel):
    key: str = Field(min_length=1, max_length=128)


class BlindVoteRequest(BaseModel):
    eval_run_id: int
    voter_login: str = Field(..., min_length=1, max_length=128)
    picked_side: Literal["A", "B", "tie"]
    finding_ratings: list[dict[str, Any]] = Field(default_factory=list, max_length=100)
    notes: str | None = Field(default=None, max_length=2000)


class RuleCreateRequest(BaseModel):
    repo_id: int | None = None
    repo: str | None = Field(default=None, max_length=256)
    scope: Literal["organization", "repository"] = "repository"
    kind: Literal["custom", "taught", "promoted"] = "custom"
    title: str = Field(..., min_length=1, max_length=255)
    body: str = Field(..., min_length=1, max_length=4000)
    file_globs: list[str] = Field(default_factory=list, max_length=30)
    enabled: bool = True


class RulePatchRequest(BaseModel):
    repo_id: int | None = None
    repo: str | None = Field(default=None, max_length=256)
    scope: Literal["organization", "repository"] | None = None
    title: str | None = Field(default=None, max_length=255)
    body: str | None = Field(default=None, max_length=4000)
    file_globs: list[str] | None = Field(default=None, max_length=30)
    enabled: bool | None = None


class RuleSettingsPatchRequest(BaseModel):
    github_rule_creation_policy: Literal["admins", "org_members"]


_org_sync_lock = threading.Lock()


def _escape_like(raw: str) -> str:
    return raw.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


def _serialize_kb_refresh_job(job: KbRefreshJob) -> dict[str, Any]:
    return {
        "id": job.id,
        "repo_id": job.repo_id,
        "mode": job.mode,
        "status": job.status,
        "requested_by": job.requested_by,
        "commit_sha": job.commit_sha,
        "docs_written": job.docs_written,
        "cost_usd": round(float(job.cost_usd), 4) if job.cost_usd is not None else None,
        "error_message": job.error_message,
        "started_at": job.started_at.isoformat() if job.started_at else None,
        "completed_at": job.completed_at.isoformat() if job.completed_at else None,
        "created_at": job.created_at.isoformat(),
    }


def _serialize_audit_log(row: AdminAuditLog) -> dict[str, Any]:
    return {
        "id": row.id,
        "actor_login": row.actor_login,
        "action": row.action,
        "resource_type": row.resource_type,
        "resource_id": row.resource_id,
        "resource_label": row.resource_label,
        "before": row.before_json,
        "after": row.after_json,
        "created_at": row.created_at.isoformat(),
    }


logger = logging.getLogger(__name__)

_AGY_CACHE_LOCK = threading.Lock()
_AGY_CACHE_GEN = 0
_AGY_STATUS_CACHE: dict[str, tuple[float, dict[str, Any]]] = {}
_AGY_STATUS_REFRESHING: set[str] = set()
_AGY_QUOTA_CACHE: dict[str, tuple[float, dict[str, Any]]] = {}
_AGY_QUOTA_REFRESHING: set[str] = set()
_AGY_STATUS_CACHE_TTL_SECONDS = 60.0
_AGY_QUOTA_STALE_MAX_SECONDS = 900.0
_ANALYTICS_CACHE_TTL_SECONDS = 45.0
_ANALYTICS_CACHE_MAX_ENTRIES = 128
_ANALYTICS_CACHE_CONTROL = "private, max-age=10, stale-while-revalidate=30"

_NO_ANALYTICS_INVALIDATE_EXACT_PATHS = frozenset(
    {
        "/api/auth/active-org",
        "/api/auth/mcp-codes",
        "/api/auth/token",
        "/api/auth/logout",
        "/api/settings/provider-key/test",
        "/api/settings/notifications/test",
        "/api/settings/integrations/linear/test",
    }
)


def _should_invalidate_analytics_for_path(path: str) -> bool:
    if path in _NO_ANALYTICS_INVALIDATE_EXACT_PATHS:
        return False
    if path.startswith("/api/pulls/") and path.endswith("/chat"):
        return False
    return True


class _AnalyticsCache:
    """Thread-safe bounded LRU+TTL cache keyed by query params + PK DB watermark."""

    def __init__(
        self,
        *,
        max_entries: int = _ANALYTICS_CACHE_MAX_ENTRIES,
        ttl_seconds: float = _ANALYTICS_CACHE_TTL_SECONDS,
    ) -> None:
        self._max_entries = max_entries
        self._ttl_seconds = ttl_seconds
        self._lock = threading.Lock()
        self._entries: OrderedDict[tuple[Any, ...], tuple[float, dict[str, Any]]] = OrderedDict()
        self._entry_org: dict[tuple[Any, ...], int | None] = {}
        self._global_epoch = 0
        self._org_epochs: dict[int | None, int] = {}

    def _epoch_for_locked(self, org_id: int | None) -> tuple[int, int]:
        return (self._global_epoch, self._org_epochs.get(org_id, 0))

    @property
    def epoch(self) -> int:
        with self._lock:
            return self._global_epoch

    def epoch_for(self, org_id: int | None) -> tuple[int, int]:
        with self._lock:
            return self._epoch_for_locked(org_id)

    def invalidate(self, *, org_id: int | None = None) -> None:
        _clear_watermark_cache()
        with self._lock:
            if org_id is None:
                self._global_epoch += 1
                self._org_epochs.clear()
                self._entries.clear()
                self._entry_org.clear()
                return
            self._org_epochs[org_id] = self._org_epochs.get(org_id, 0) + 1
            self._org_epochs[None] = self._org_epochs.get(None, 0) + 1
            drop_keys = [
                k for k, entry_org in self._entry_org.items() if entry_org is None or entry_org == org_id
            ]
            for k in drop_keys:
                self._entries.pop(k, None)
                self._entry_org.pop(k, None)

    def get(self, key: tuple[Any, ...]) -> dict[str, Any] | None:
        now = time.monotonic()
        with self._lock:
            hit = self._entries.get(key)
            if hit is None:
                return None
            ts, payload = hit
            if now - ts >= self._ttl_seconds:
                self._entries.pop(key, None)
                self._entry_org.pop(key, None)
                return None
            self._entries.move_to_end(key)
            return payload

    def set(
        self,
        key: tuple[Any, ...],
        payload: dict[str, Any],
        *,
        expected_epoch: int | tuple[int, int] | None = None,
        org_id: int | None = None,
    ) -> None:
        now = time.monotonic()
        with self._lock:
            if expected_epoch is not None:
                if isinstance(expected_epoch, tuple):
                    if self._epoch_for_locked(org_id) != expected_epoch:
                        return
                elif self._global_epoch != expected_epoch:
                    return
            self._entries[key] = (now, payload)
            self._entry_org[key] = org_id
            self._entries.move_to_end(key)
            while len(self._entries) > self._max_entries:
                evicted_key, _ = self._entries.popitem(last=False)
                self._entry_org.pop(evicted_key, None)


# Short 3s D1-only watermark coalescing cache so warm analytics cache hits and parallel
# page prefetches don't pay a 120ms D1 HTTP round-trip just to re-read identical PK maxes.
# Cleared immediately on any write via `_AnalyticsCache.invalidate()`.
_WATERMARK_CACHE_TTL_SECONDS = 3.0
_WATERMARK_CACHE_LOCK = threading.Lock()
_WATERMARK_CACHE: dict[tuple[int, str], tuple[float, tuple[Any, ...]]] = {}


def _clear_watermark_cache() -> None:
    with _WATERMARK_CACHE_LOCK:
        _WATERMARK_CACHE.clear()


def _analytics_db_watermark(db: Session) -> tuple[Any, ...]:
    """Single O(log N) PK watermark so cache auto-invalidates across worker/scheduler containers."""
    use_cache = is_d1_session(db)
    cache_key: tuple[int, str] | None = None
    now_mono = time.monotonic()
    if use_cache:
        cache_key = (db_cache_scope(db), "analytics")
        with _WATERMARK_CACHE_LOCK:
            hit = _WATERMARK_CACHE.get(cache_key)
            if hit is not None and hit[0] > now_mono:
                return hit[1]
    row = db.execute(
        select(
            select(func.max(BotReviewRun.id)).scalar_subquery(),
            select(func.max(BotFinding.id)).scalar_subquery(),
            select(func.max(BotFinding.reconciled_at)).scalar_subquery(),
            select(func.max(PullRequest.id)).scalar_subquery(),
            select(func.max(KbSnapshot.id)).scalar_subquery(),
            select(func.max(LocalPrereview.id)).scalar_subquery(),
            select(func.max(RepoAuditRun.id)).scalar_subquery(),
            select(func.max(AuditAutofixJob.id)).scalar_subquery(),
        )
    ).one()
    val = tuple(row)
    if cache_key is not None:
        with _WATERMARK_CACHE_LOCK:
            if len(_WATERMARK_CACHE) > 64:
                _WATERMARK_CACHE.clear()
            _WATERMARK_CACHE[cache_key] = (now_mono + _WATERMARK_CACHE_TTL_SECONDS, val)
    return val


def _filters_db_watermark(db: Session) -> tuple[Any, ...]:
    use_cache = is_d1_session(db)
    cache_key: tuple[int, str] | None = None
    now_mono = time.monotonic()
    if use_cache:
        cache_key = (db_cache_scope(db), "filters")
        with _WATERMARK_CACHE_LOCK:
            hit = _WATERMARK_CACHE.get(cache_key)
            if hit is not None and hit[0] > now_mono:
                return hit[1]
    row = db.execute(
        select(
            select(func.max(Repo.id)).scalar_subquery(),
            select(func.max(GitHubUser.id)).scalar_subquery(),
            select(func.max(GitHubTeam.id)).scalar_subquery(),
            select(func.count(Repo.id)).scalar_subquery(),
        )
    ).one()
    val = tuple(row)
    if cache_key is not None:
        with _WATERMARK_CACHE_LOCK:
            if len(_WATERMARK_CACHE) > 64:
                _WATERMARK_CACHE.clear()
            _WATERMARK_CACHE[cache_key] = (now_mono + _WATERMARK_CACHE_TTL_SECONDS, val)
    return val


def _inbox_db_watermark(db: Session) -> tuple[Any, ...]:
    """O(log N) index watermark for `/api/pulls/inbox` server caching (3s coalesced on D1)."""
    use_cache = is_d1_session(db)
    cache_key: tuple[int, str] | None = None
    now_mono = time.monotonic()
    if use_cache:
        cache_key = (db_cache_scope(db), "inbox")
        with _WATERMARK_CACHE_LOCK:
            hit = _WATERMARK_CACHE.get(cache_key)
            if hit is not None and hit[0] > now_mono:
                return hit[1]
    row = db.execute(
        select(
            select(func.max(PullRequest.id)).scalar_subquery(),
            select(func.max(PullRequest.updated_at_github))
            .where(PullRequest.state == "OPEN")
            .scalar_subquery(),
            select(func.max(PullRequest.github_context_synced_at))
            .where(PullRequest.state == "OPEN")
            .scalar_subquery(),
            select(func.count(PullRequest.id))
            .where(PullRequest.state == "OPEN")
            .scalar_subquery(),
            select(func.max(BotReviewRun.id)).scalar_subquery(),
            select(func.max(BotReviewRun.completed_at)).scalar_subquery(),
            select(func.max(BotFinding.id)).scalar_subquery(),
            select(func.max(BotFinding.reconciled_at)).scalar_subquery(),
            select(func.max(ReviewJob.id)).scalar_subquery(),
            select(func.count(ReviewJob.id))
            .where(ReviewJob.status == "running")
            .scalar_subquery(),
            select(func.count(ReviewJob.id))
            .where(ReviewJob.status == "queued")
            .scalar_subquery(),
            select(func.max(Repo.id)).scalar_subquery(),
        )
    ).one()
    val = tuple(row)
    if cache_key is not None:
        with _WATERMARK_CACHE_LOCK:
            if len(_WATERMARK_CACHE) > 64:
                _WATERMARK_CACHE.clear()
            _WATERMARK_CACHE[cache_key] = (now_mono + _WATERMARK_CACHE_TTL_SECONDS, val)
    return val


def _clear_agy_caches() -> None:
    global _AGY_CACHE_GEN
    with _AGY_CACHE_LOCK:
        _AGY_CACHE_GEN += 1
        _AGY_STATUS_CACHE.clear()
        _AGY_STATUS_REFRESHING.clear()
        _AGY_QUOTA_CACHE.clear()
        _AGY_QUOTA_REFRESHING.clear()


def _stamp_quota_captured_at(quota: dict[str, Any]) -> dict[str, Any]:
    if isinstance(quota, dict) and not quota.get("captured_at"):
        return {**quota, "captured_at": datetime.now(UTC).isoformat()}
    return quota


def _refresh_agy_quota_in_background(agy_bin: str) -> None:
    """Single-flight background refresh so stale-while-revalidate never blocks HTTP responses."""
    with _AGY_CACHE_LOCK:
        if agy_bin in _AGY_QUOTA_REFRESHING:
            return
        _AGY_QUOTA_REFRESHING.add(agy_bin)
        start_gen = _AGY_CACHE_GEN

    def _run() -> None:
        try:
            quota = _stamp_quota_captured_at(get_agy_usage(agy_bin, timeout=10.0))
            with _AGY_CACHE_LOCK:
                if _AGY_CACHE_GEN == start_gen:
                    _AGY_QUOTA_CACHE[agy_bin] = (time.monotonic(), quota)
        except Exception:
            logger.debug("Background agy usage refresh failed for %s", agy_bin, exc_info=True)
        finally:
            with _AGY_CACHE_LOCK:
                _AGY_QUOTA_REFRESHING.discard(agy_bin)

    try:
        threading.Thread(
            target=_run,
            name=f"agy-quota-refresh-{agy_bin}",
            daemon=True,
        ).start()
    except Exception:
        with _AGY_CACHE_LOCK:
            _AGY_QUOTA_REFRESHING.discard(agy_bin)


def _agy_quota_cached(
    agy_bin: str,
    *,
    refresh: bool = False,
    allow_cold_sync: bool = True,
) -> dict[str, Any] | None:
    """Stale-while-revalidate cached `agy usage --json` so dashboard endpoints never stall ~2s."""
    now = time.monotonic()
    if not refresh:
        with _AGY_CACHE_LOCK:
            cached_q = _AGY_QUOTA_CACHE.get(agy_bin)
            if cached_q is not None:
                age = now - cached_q[0]
                if age < _AGY_STATUS_CACHE_TTL_SECONDS:
                    return cached_q[1]
                if age < _AGY_QUOTA_STALE_MAX_SECONDS:
                    stale_val = cached_q[1]
                else:
                    stale_val = None
            else:
                stale_val = None
            if stale_val is None:
                cached_s = _AGY_STATUS_CACHE.get(agy_bin)
                if (
                    cached_s is not None
                    and now - cached_s[0] < _AGY_STATUS_CACHE_TTL_SECONDS
                    and isinstance(cached_s[1].get("quota"), dict)
                ):
                    return cached_s[1]["quota"]
        if stale_val is not None:
            _refresh_agy_quota_in_background(agy_bin)
            return stale_val
        if not allow_cold_sync:
            _refresh_agy_quota_in_background(agy_bin)
            return None
    quota = _stamp_quota_captured_at(get_agy_usage(agy_bin, timeout=10.0))
    with _AGY_CACHE_LOCK:
        _AGY_QUOTA_CACHE[agy_bin] = (time.monotonic(), quota)
    return quota


def _live_parsed_agy_quota(
    agy_bin: str,
    *,
    refresh: bool = False,
    allow_cold_sync: bool = True,
) -> tuple[dict[str, Any] | None, dict[str, Any] | None]:
    raw = _agy_quota_cached(agy_bin, refresh=refresh, allow_cold_sync=allow_cold_sync)
    return raw, parse_agy_quota(raw) if raw is not None else None

_PULLS_SSE_POLL_SECONDS = 2.0
_PULLS_SSE_IDLE_MULTIPLIER = 3.0
_PULLS_SSE_HEARTBEAT_SECONDS = 15.0
_PULLS_SSE_AUTH_RECHECK_SECONDS = 60.0
_PULLS_SSE_MAX_DURATION_SECONDS = 3600.0
_PULLS_SSE_MAX_CONCURRENT = 100


def _fetch_and_store_agy_status(
    agy_bin: str, *, expected_gen: int | None = None
) -> dict[str, Any]:
    status = dict(get_agy_auth_status(agy_bin))
    if status.get("signed_in"):
        quota = _stamp_quota_captured_at(get_agy_usage(agy_bin))
        eligible = bool(quota.get("available"))
        eligibility_error = (
            None
            if eligible
            else str(quota.get("error") or "Account failed Antigravity eligibility check.")
        )
        verification_url = (
            None
            if eligible
            else (quota.get("verification_url") or extract_agy_verification_url(eligibility_error))
        )
        status = {
            **status,
            "quota": quota,
            "eligible": eligible,
            "eligibility_error": eligibility_error,
            "verification_url": verification_url,
        }
        with _AGY_CACHE_LOCK:
            if expected_gen is None or _AGY_CACHE_GEN == expected_gen:
                _AGY_QUOTA_CACHE[agy_bin] = (time.monotonic(), quota)
    else:
        status = {
            **status,
            "eligible": False,
            "eligibility_error": None,
            "verification_url": None,
        }
    with _AGY_CACHE_LOCK:
        if expected_gen is None or _AGY_CACHE_GEN == expected_gen:
            _AGY_STATUS_CACHE[agy_bin] = (time.monotonic(), status)
    return status


def _refresh_agy_status_in_background(agy_bin: str) -> None:
    with _AGY_CACHE_LOCK:
        if agy_bin in _AGY_STATUS_REFRESHING:
            return
        _AGY_STATUS_REFRESHING.add(agy_bin)
        start_gen = _AGY_CACHE_GEN

    def _run() -> None:
        try:
            _fetch_and_store_agy_status(agy_bin, expected_gen=start_gen)
        except Exception:
            logger.debug("Background agy status refresh failed for %s", agy_bin, exc_info=True)
        finally:
            with _AGY_CACHE_LOCK:
                _AGY_STATUS_REFRESHING.discard(agy_bin)

    try:
        threading.Thread(
            target=_run,
            name=f"agy-status-refresh-{agy_bin}",
            daemon=True,
        ).start()
    except Exception:
        with _AGY_CACHE_LOCK:
            _AGY_STATUS_REFRESHING.discard(agy_bin)


def _agy_status_cached(agy_bin: str, *, refresh: bool = False) -> dict[str, Any]:
    """Auth status + live eligibility/quota for the settings card, with stale-while-revalidate."""
    now = time.monotonic()
    if not refresh:
        stale_val: dict[str, Any] | None = None
        with _AGY_CACHE_LOCK:
            cached = _AGY_STATUS_CACHE.get(agy_bin)
            if cached is not None:
                age = now - cached[0]
                if age < _AGY_STATUS_CACHE_TTL_SECONDS:
                    return cached[1]
                if age < _AGY_QUOTA_STALE_MAX_SECONDS:
                    stale_val = cached[1]
        if stale_val is not None:
            _refresh_agy_status_in_background(agy_bin)
            return stale_val
    return _fetch_and_store_agy_status(agy_bin)


_GLOBAL_SETTING_MULTI_ORG_DETAIL = (
    "This global integration/setting is disabled in multi-org/SaaS mode until per-org storage is configured."
)


def _require_agy_enabled_for_org(
    db: Session,
    settings: Settings,
    *,
    org_id: int | None = None,
) -> None:
    if not is_org_agy_allowed(db, settings, org_id=org_id, require_local_runtime=True):
        raise HTTPException(
            status_code=404, detail="CLI backend is disabled for this organization"
        )


def _require_single_org_global_setting(db: Session, settings: Settings) -> None:
    """Block mutations/tests/digests on global `AppSetting` rows in multi-org or SaaS mode."""
    if is_multi_org_strict(db, settings):
        raise HTTPException(status_code=403, detail=_GLOBAL_SETTING_MULTI_ORG_DETAIL)


def _unconfigured_linear_settings_payload() -> dict[str, Any]:
    return {
        "enabled": False,
        "configured": False,
        "api_key_masked": None,
        "has_saved_key": False,
        "env_key_configured": False,
        "effective_source": "none",
        "team_prefixes": [],
        "decrypt_error": False,
        "updated_by": None,
        "updated_at": None,
    }


def _unconfigured_incident_settings_payload(settings: Settings) -> dict[str, Any]:
    base = (settings.public_url or "").rstrip("/")

    def _empty(name: str) -> dict[str, Any]:
        return {
            "configured": False,
            "has_saved_secret": False,
            "secret_masked": None,
            "env_configured": False,
            "effective_source": "none",
            "decrypt_error": False,
            "webhook_url": f"{base}/webhooks/incidents/{name}" if base else f"/webhooks/incidents/{name}",
        }

    return {
        "sentry": _empty("sentry"),
        "datadog": _empty("datadog"),
        "updated_by": None,
        "updated_at": None,
    }


def _unconfigured_notification_settings_payload(settings: Settings) -> dict[str, Any]:
    return {
        "enabled": False,
        "weekly_digest_enabled": False,
        "webhook_configured": False,
        "webhook_masked": None,
        "has_saved_webhook": False,
        "env_webhook_configured": False,
        "bot_configured": False,
        "bot_channel": None,
        "effective_source": "none",
        "decrypt_error": False,
        "audit_hour_utc": settings.audit_hour_utc,
        "audit_weekday_utc": settings.audit_weekday_utc,
        "updated_by": None,
        "updated_at": None,
    }


def _configured_providers(settings: Settings) -> dict[str, bool]:
    return {
        "gemini": bool((settings.gemini_api_key or "").strip()),
        "anthropic": bool((settings.anthropic_api_key or "").strip()),
        "openai": bool((settings.openai_api_key or "").strip()),
    }


def _resolve_internal_dispatch_secret(settings: Settings) -> str:
    return (settings.internal_dispatch_secret or "").strip()


def validate_provider_api_key_format(provider: str, api_key: str) -> tuple[bool, str]:
    """Validate basic key structure before attempting a live provider probe."""
    cleaned = (api_key or "").strip()
    if len(cleaned) < 10 or any(ch.isspace() for ch in cleaned):
        return False, "API key looks malformed (expected a single token of at least 10 characters)."
    norm = provider.strip().lower()
    if norm == "anthropic" and not cleaned.startswith("sk-ant-"):
        return False, "Anthropic API keys normally start with 'sk-ant-'."
    if norm == "openai" and not cleaned.startswith("sk-"):
        return False, "OpenAI API keys normally start with 'sk-'."
    if norm == "gemini" and len(cleaned) < 16:
        return False, "Gemini API key appears too short."
    return True, "Format valid"


def test_provider_api_key(
    provider: str,
    api_key: str,
    *,
    openai_base_url: str = "",
    timeout: float = 6.0,
) -> tuple[bool, str]:
    """Validate format and run a lightweight read-only models probe against the LLM provider."""
    norm = (provider or "").strip().lower()
    if norm not in VALID_LLM_PROVIDERS:
        return False, f"Unsupported provider: {provider!r}."
    ok_fmt, fmt_msg = validate_provider_api_key_format(norm, api_key)
    if not ok_fmt:
        return False, fmt_msg
    cleaned = api_key.strip()
    try:
        with httpx.Client(timeout=timeout) as client:
            if norm == "gemini":
                resp = client.get(
                    "https://generativelanguage.googleapis.com/v1beta/models",
                    params={"pageSize": 1},
                    headers={"x-goog-api-key": cleaned},
                )
            elif norm == "anthropic":
                resp = client.get(
                    "https://api.anthropic.com/v1/models",
                    params={"limit": 1},
                    headers={"x-api-key": cleaned, "anthropic-version": "2023-06-01"},
                )
            else:
                base = (openai_base_url or "https://api.openai.com/v1").strip().rstrip("/")
                resp = client.get(
                    f"{base}/models",
                    headers={"Authorization": f"Bearer {cleaned}"},
                )
        if resp.status_code == 200:
            return True, f"{norm.capitalize()} API key verified."
        if resp.status_code in (401, 403):
            return False, f"{norm.capitalize()} rejected the API key (HTTP {resp.status_code})."
        return False, f"{norm.capitalize()} returned unexpected HTTP {resp.status_code}."
    except httpx.HTTPError as exc:
        return False, f"Could not reach {norm.capitalize()} API: {type(exc).__name__}."


def _reviewer_backend_payload(
    db: Session,
    settings: Settings,
    *,
    refresh_agy: bool = False,
    org_id: int | None = None,
) -> dict[str, Any]:
    strict = is_multi_org_strict(db, settings)
    allow_app_fallback = not strict
    org_row = db.get(Organization, org_id) if org_id is not None else None
    org_agy_allowed = is_org_agy_allowed(
        db, settings, org=org_row, org_id=org_id, require_local_runtime=False
    )
    org_agy_local = is_org_agy_allowed(
        db, settings, org=org_row, org_id=org_id, require_local_runtime=True
    )
    override = (
        load_backend_override(db, org_id=org_id, allow_app_fallback=True)
        if org_agy_allowed
        else None
    )
    if not org_agy_local:
        effective_backend = "gemini-api"
    elif override is not None:
        effective_backend = override["backend"]
    else:
        effective_backend = settings.backend
    (
        effective_provider,
        effective_review_model,
        effective_fast_model,
        model_override,
    ) = resolve_model_and_provider_settings(
        db, settings, org_id=org_id, allow_app_fallback=allow_app_fallback
    )
    provider_state = list_org_configured_providers(db, settings, org_id=org_id)
    configured = provider_state["configured_providers"]
    previews = provider_state["provider_key_previews"]
    daily_budget = (
        float(org_row.daily_spend_cap_usd)
        if org_row is not None and org_row.daily_spend_cap_usd is not None
        else settings.daily_budget_usd
    )
    monthly_budget = (
        float(org_row.monthly_spend_cap_usd)
        if org_row is not None and org_row.monthly_spend_cap_usd is not None
        else settings.monthly_budget_usd
    )
    payload: dict[str, Any] = {
        "agy_enabled": org_agy_allowed,
        "provider": effective_provider,
        "configured_providers": configured,
        "provider_key_previews": previews,
        "available_models": PROVIDER_MODEL_PRESETS,
        "review_model": effective_review_model,
        "fast_model": effective_fast_model,
        "default_review_model": settings.review_model,
        "default_fast_model": settings.fast_model,
        "model_override": model_override,
        "api_key_configured": bool(configured.get(effective_provider, False)),
        "daily_budget_usd": daily_budget,
        "monthly_budget_usd": monthly_budget,
        "max_cost_usd_per_run": settings.max_cost_usd_per_run,
        "default_backend": settings.backend if org_agy_allowed else "gemini-api",
        "effective_backend": effective_backend,
        "override": override if org_agy_allowed else None,
        "auth_scope": settings.auth_scope,
        "allowed_triggers": sorted(settings.allowed_trigger_set),
        "agy_fallback_to_api": bool(settings.agy_fallback_to_api),
        "fallback_to_api_available": bool(
            org_agy_allowed and settings.agy_fallback_to_api and any(configured.values())
        ),
    }
    if org_agy_local:
        payload["credential"] = credential_file_status()
        payload["agy"] = _agy_status_cached(settings.agy_bin, refresh=refresh_agy)
    else:
        payload["credential"] = None
        payload["agy"] = None
    return payload


def _serialize_auto_merge_event(
    row: AutoMergeEvent, repo_name: str, pr_title: str = "", pr_url: str = ""
) -> dict[str, Any]:
    return {
        "id": row.id,
        "repo_id": row.repo_id,
        "repository": repo_name,
        "pr_number": row.pr_number,
        "pr_title": pr_title,
        "pr_url": github_pr_url(repo_name, row.pr_number, pr_url or None),
        "run_id": row.run_id,
        "head_sha": row.head_sha,
        "action": row.action,
        "reasons": list(row.reasons or []),
        "created_at": row.created_at.isoformat(),
    }


def _clear_dirty_repos(db: Session, repo_full_names: list[str]) -> None:
    if not repo_full_names:
        return
    dirty_row = db.get(AppSetting, KB_DIRTY_REPOS_KEY)
    if dirty_row is None or not isinstance(dirty_row.value_json, dict):
        return
    updated_dirty = dict(dirty_row.value_json)
    changed = False
    for name in repo_full_names:
        if updated_dirty.pop(name, None) is not None:
            changed = True
    if changed:
        dirty_row.value_json = updated_dirty


def _rule_snapshot(rule: Rule, repo_name: str | None) -> dict[str, Any]:
    return {
        "scope": rule.scope,
        "kind": rule.kind,
        "repo_id": rule.repo_id,
        "repository": repo_name if rule.repo_id else "All repositories",
        "title": rule.title,
        "body": rule.body,
        "file_globs": normalize_file_globs(rule.file_globs),
        "enabled": bool(rule.enabled),
    }


def _build_kb_cost_context(
    db: Session,
    repos: list[Repo],
    review_model: str,
    *,
    effective_backend: str = "gemini-api",
    all_org_repos: list[tuple[int, str]] | None = None,
) -> tuple[dict[int, dict[str, Any]], dict[str, Any]]:
    now_utc = datetime.now(UTC)
    day_start = now_utc.replace(hour=0, minute=0, second=0, microsecond=0)
    month_start = day_start.replace(day=1)
    page_repo_ids = {r.id for r in repos}
    scope_pairs = (
        all_org_repos
        if all_org_repos is not None
        else [(r.id, str(r.kb_tier or "standard")) for r in repos]
    )
    scope_repo_ids = {int(rid) for rid, _ in scope_pairs}
    tier_by_repo = {int(rid): normalize_kb_tier(tier) for rid, tier in scope_pairs}
    for r in repos:
        tier_by_repo.setdefault(r.id, normalize_kb_tier(r.kb_tier))

    today_kb = 0.0
    mtd_kb = 0.0
    last_snap: dict[int, tuple[Any, str | None]] = {}
    last_initial: dict[int, float] = {}
    last_refresh: dict[int, float] = {}
    tier_initial_sum: dict[str, float] = {}
    tier_initial_cnt: dict[str, int] = {}
    tier_refresh_sum: dict[str, float] = {}
    tier_refresh_cnt: dict[str, int] = {}

    if scope_repo_ids:
        # Chunk repo IDs (<=40 per batch) so every query — including refresh queries that bind both
        # repo_ids and per-chunk earliest snapshot IDs (<=81 params) — stays safely below Cloudflare D1's
        # 100-bind-parameter SQL limit regardless of org size.
        # Batch Phase 1 (spend, earliest billed, latest snapshot) in ONE D1 /batch round-trip,
        # and Phase 2 (latest refresh + tier refresh averages) in ONE D1 /batch round-trip.
        scope_ids_sorted = sorted(scope_repo_ids)
        scope_chunks = [scope_ids_sorted[i : i + 40] for i in range(0, len(scope_ids_sorted), 40)]
        page_ids_sorted = sorted(page_repo_ids)
        page_chunks = [page_ids_sorted[i : i + 80] for i in range(0, len(page_ids_sorted), 80)]

        p1_stmts: list[Any] = []
        spend_idxs: list[int] = []
        init_idxs: list[tuple[list[int], int]] = []
        latest_idxs: list[int] = []

        for chunk_ids in scope_chunks:
            spend_idxs.append(len(p1_stmts))
            p1_stmts.append(
                select(
                    func.coalesce(
                        func.sum(
                            sql_case(
                                (KbSnapshot.created_at >= day_start, KbSnapshot.cost_usd),
                                else_=0.0,
                            )
                        ),
                        0.0,
                    ),
                    func.coalesce(func.sum(KbSnapshot.cost_usd), 0.0),
                ).where(
                    KbSnapshot.repo_id.in_(chunk_ids),
                    KbSnapshot.created_at >= month_start,
                )
            )
            rn_initial = (
                func.row_number()
                .over(
                    partition_by=KbSnapshot.repo_id,
                    order_by=(KbSnapshot.created_at.asc(), KbSnapshot.id.asc()),
                )
                .label("rn")
            )
            initial_subq = (
                select(
                    KbSnapshot.id.label("id"),
                    KbSnapshot.repo_id.label("repo_id"),
                    KbSnapshot.cost_usd.label("cost_usd"),
                    rn_initial,
                )
                .where(KbSnapshot.repo_id.in_(chunk_ids), KbSnapshot.cost_usd > 0)
                .subquery()
            )
            init_idxs.append((chunk_ids, len(p1_stmts)))
            p1_stmts.append(
                select(initial_subq.c.id, initial_subq.c.repo_id, initial_subq.c.cost_usd).where(
                    initial_subq.c.rn == 1
                )
            )

        for page_chunk in page_chunks:
            rn_latest = (
                func.row_number()
                .over(
                    partition_by=KbSnapshot.repo_id,
                    order_by=(KbSnapshot.created_at.desc(), KbSnapshot.id.desc()),
                )
                .label("rn")
            )
            latest_subq = (
                select(
                    KbSnapshot.repo_id.label("repo_id"),
                    KbSnapshot.created_at.label("created_at"),
                    KbSnapshot.commit_sha.label("commit_sha"),
                    rn_latest,
                )
                .where(KbSnapshot.repo_id.in_(page_chunk))
                .subquery()
            )
            latest_idxs.append(len(p1_stmts))
            p1_stmts.append(
                select(
                    latest_subq.c.repo_id, latest_subq.c.created_at, latest_subq.c.commit_sha
                ).where(latest_subq.c.rn == 1)
            )

        p1_res = execute_read_batch(db, p1_stmts)
        for idx in spend_idxs:
            spend_row = p1_res[idx].first()
            if spend_row is not None:
                today_kb += float(spend_row[0] or 0.0)
                mtd_kb += float(spend_row[1] or 0.0)

        p2_stmts: list[Any] = []
        ref_latest_idxs: list[int] = []
        ref_tier_idxs: list[int] = []

        for chunk_ids, idx in init_idxs:
            chunk_earliest_ids: list[int] = []
            for sid, rid, cost_raw in p1_res[idx].all():
                chunk_earliest_ids.append(int(sid))
                rid_i = int(rid)
                cost_val = float(cost_raw or 0.0)
                if rid_i in page_repo_ids:
                    last_initial[rid_i] = cost_val
                tier = tier_by_repo.get(rid_i, "standard")
                tier_initial_sum[tier] = tier_initial_sum.get(tier, 0.0) + cost_val
                tier_initial_cnt[tier] = tier_initial_cnt.get(tier, 0) + 1

            if chunk_earliest_ids:
                chunk_page_ids = [rid for rid in chunk_ids if rid in page_repo_ids]
                if chunk_page_ids:
                    rn_ref = (
                        func.row_number()
                        .over(
                            partition_by=KbSnapshot.repo_id,
                            order_by=(KbSnapshot.created_at.desc(), KbSnapshot.id.desc()),
                        )
                        .label("rn")
                    )
                    ref_subq = (
                        select(
                            KbSnapshot.repo_id.label("repo_id"),
                            KbSnapshot.cost_usd.label("cost_usd"),
                            rn_ref,
                        )
                        .where(
                            KbSnapshot.repo_id.in_(chunk_page_ids),
                            KbSnapshot.cost_usd > 0,
                            KbSnapshot.id.not_in(chunk_earliest_ids),
                        )
                        .subquery()
                    )
                    ref_latest_idxs.append(len(p2_stmts))
                    p2_stmts.append(
                        select(ref_subq.c.repo_id, ref_subq.c.cost_usd).where(ref_subq.c.rn == 1)
                    )
                ref_tier_idxs.append(len(p2_stmts))
                p2_stmts.append(
                    select(
                        KbSnapshot.repo_id,
                        func.coalesce(func.sum(KbSnapshot.cost_usd), 0.0),
                        func.count(KbSnapshot.id),
                    )
                    .where(
                        KbSnapshot.repo_id.in_(chunk_ids),
                        KbSnapshot.cost_usd > 0,
                        KbSnapshot.id.not_in(chunk_earliest_ids),
                    )
                    .group_by(KbSnapshot.repo_id)
                )

        for idx in latest_idxs:
            for rid, created_at, sha in p1_res[idx].all():
                last_snap[int(rid)] = (created_at, sha)

        if p2_stmts:
            p2_res = execute_read_batch(db, p2_stmts)
            for idx in ref_latest_idxs:
                for rid, cost_raw in p2_res[idx].all():
                    last_refresh[int(rid)] = float(cost_raw or 0.0)
            for idx in ref_tier_idxs:
                for rid, cost_sum, cnt_val in p2_res[idx].all():
                    tier = tier_by_repo.get(int(rid), "standard")
                    tier_refresh_sum[tier] = tier_refresh_sum.get(tier, 0.0) + float(cost_sum or 0.0)
                    tier_refresh_cnt[tier] = tier_refresh_cnt.get(tier, 0) + int(cnt_val or 0)

    def _avg(total_sum: float, count: int) -> float | None:
        return round(total_sum / count, 4) if count > 0 else None

    per_repo: dict[int, dict[str, Any]] = {}
    for r in repos:
        tier = tier_by_repo[r.id]
        latest = last_snap.get(r.id)
        per_repo[r.id] = {
            "review_model": review_model,
            "last_initial_cost_usd": round(last_initial[r.id], 4) if r.id in last_initial else None,
            "last_refresh_cost_usd": round(last_refresh[r.id], 4) if r.id in last_refresh else None,
            "avg_tier_initial_cost_usd": _avg(
                tier_initial_sum.get(tier, 0.0), tier_initial_cnt.get(tier, 0)
            ),
            "avg_tier_refresh_cost_usd": _avg(
                tier_refresh_sum.get(tier, 0.0), tier_refresh_cnt.get(tier, 0)
            ),
            "last_snapshot_at": latest[0].isoformat() if latest and latest[0] else None,
            "last_snapshot_sha": latest[1] if latest else None,
        }
    summary = {
        "review_model": review_model,
        "effective_backend": effective_backend,
        "today_kb_utc_usd": round(today_kb, 4),
        "mtd_kb_usd": round(mtd_kb, 4),
    }
    return per_repo, summary


class RetriggerRequest(BaseModel):
    repo: str = Field(min_length=1, max_length=256)
    pr_number: int = Field(ge=1)
    hint: str | None = Field(default=None, max_length=2000)
    effort_override: Literal["low", "medium", "high", "xhigh"] | None = None


class ReviewContextRequest(BaseModel):
    repo: str = Field(min_length=1, max_length=256)
    changed_files: list[str] = Field(default_factory=list, max_length=500)
    lines_added: int = Field(default=0, ge=0)
    lines_deleted: int = Field(default=0, ge=0)
    pr_number: int | None = Field(default=None, ge=1)
    head_sha: str | None = Field(default=None, max_length=64)
    include_index: bool = True


class LocalPrereviewCreateRequest(BaseModel):
    repo: str = Field(min_length=1, max_length=256)
    pr_number: int | None = Field(default=None, ge=1)
    branch: str = Field(default="", max_length=256)
    base_sha: str | None = Field(default=None, max_length=64)
    head_sha: str = Field(min_length=7, max_length=64)
    tree_sha: str | None = Field(default=None, max_length=64)
    reviewer_login: str | None = Field(default=None, max_length=128)
    client_name: str = Field(default="mcp", max_length=64)
    model_name: str | None = Field(default=None, max_length=128)
    lenses_completed: list[str] = Field(default_factory=list, max_length=8)
    verifier_completed: bool = False
    prechecks_run: bool = False
    precheck_warnings_count: int = Field(default=0, ge=0)
    files_reviewed: list[str] = Field(default_factory=list, max_length=400)
    kb_docs_read: list[str] = Field(default_factory=list, max_length=100)
    issues_found_and_fixed: list[dict[str, Any]] = Field(default_factory=list, max_length=50)
    remaining_findings: list[dict[str, Any]] = Field(default_factory=list, max_length=50)
    local_confidence_score: int = Field(ge=1, le=5)
    notes: str | None = Field(default=None, max_length=4000)


def _build_filters(
    start_time: datetime | None,
    end_time: datetime | None,
    time_zone: str,
    granularity: str,
    team: list[str] | None,
    repo: list[str] | None,
    author: list[str] | None,
    exclude_bots: bool,
    source: str,
    *,
    org_id: int | None = None,
    strict_multi_org: bool = False,
) -> AnalyticsFilters:
    try:
        s_utc, e_utc, _, gran = resolve_range(start_time, end_time, time_zone, granularity)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return AnalyticsFilters(
        start_time=s_utc,
        end_time=e_utc,
        time_zone=time_zone,
        granularity=gran,
        team_names=team,
        repository_names=repo,
        author_logins=author,
        exclude_bots=exclude_bots,
        source=source,
        org_id=org_id,
        strict_multi_org=strict_multi_org,
    )


def _sanitize_csv_cell(value: Any) -> Any:
    if not isinstance(value, str) or not value:
        return value
    if value[0] in ("\t", "\r", "\n"):
        return "'" + value
    stripped = value.lstrip(" \t\r\n")
    if not stripped:
        return value
    first = stripped[0]
    if first in ("=", "+", "@"):
        return "'" + value
    if first == "-":
        try:
            num = float(stripped)
            if math.isfinite(num):
                return value
        except ValueError:
            pass
        return "'" + value
    return value


def _extract_trace_prereview_meta(trace_json: Any) -> tuple[str | None, int | None, str | None]:
    """Read routing reason and linked local pre-review fields safely across legacy trace shapes."""
    if not isinstance(trace_json, dict):
        return None, None, None
    raw_reason = trace_json.get("effort_reason")
    effort_reason = str(raw_reason).strip() if isinstance(raw_reason, str) and raw_reason.strip() else None
    raw_id = trace_json.get("local_prereview_id")
    prereview_id: int | None = None
    if isinstance(raw_id, int) and not isinstance(raw_id, bool) and raw_id > 0:
        prereview_id = raw_id
    raw_by = trace_json.get("local_prereview_by")
    prereview_by = str(raw_by).strip() if isinstance(raw_by, str) and raw_by.strip() else None
    return effort_reason, prereview_id, prereview_by


def _extract_trace_fallback_meta(trace_json: Any) -> tuple[str | None, str | None]:
    """Read CLI->API fallback provenance recorded in `BotReviewRun.trace_json`."""
    if not isinstance(trace_json, dict):
        return None, None
    raw_from = trace_json.get("fallback_from_backend")
    fallback_from = str(raw_from).strip() if isinstance(raw_from, str) and raw_from.strip() else None
    raw_reason = trace_json.get("fallback_reason")
    fallback_reason = (
        str(raw_reason).strip() if isinstance(raw_reason, str) and raw_reason.strip() else None
    )
    return fallback_from, fallback_reason


def _build_active_review_jobs_queries(
    db: Session,
    settings: Settings,
    *,
    repo: str | None = None,
    pr: int | None = None,
    limit: int = 100,
    org_id: int | None = None,
) -> tuple[Any, Any]:
    """Return `(rows_stmt, overflow_counts_stmt)` for active queued/running `ReviewJob` rows."""
    repo_clean = (repo or "").strip() or None
    base_where: list[Any] = [ReviewJob.status.in_(("queued", "running"))]
    org_clause = org_id_filter_clause(Repo.org_id, org_id, db, settings)
    if org_clause is not None:
        base_where.append(org_clause)
    if repo_clean:
        base_where.append((Repo.full_name == repo_clean) | (Repo.name == repo_clean))
    if pr is not None:
        base_where.append(ReviewJob.pr_number == pr)

    status_order = sql_case((ReviewJob.status == "running", 0), else_=1)
    rows_stmt = (
        select(ReviewJob, Repo.full_name)
        .join(Repo, Repo.id == ReviewJob.repo_id)
        .options(defer(ReviewJob.trigger_hint))
        .where(*base_where)
        .order_by(status_order, ReviewJob.locked_at.asc(), ReviewJob.created_at.asc(), ReviewJob.id.asc())
        .limit(limit)
    )
    counts_stmt = (
        select(ReviewJob.status, func.count(ReviewJob.id))
        .join(Repo, Repo.id == ReviewJob.repo_id)
        .where(*base_where)
        .group_by(ReviewJob.status)
    )
    return rows_stmt, counts_stmt


def _build_active_jobs_pr_meta_stmts(
    missing_pairs: list[tuple[int, int]],
) -> list[Any]:
    stmts: list[Any] = []
    for i in range(0, len(missing_pairs), 40):
        chunk = missing_pairs[i : i + 40]
        rids = {rid for rid, _ in chunk}
        nums = {num for _, num in chunk}
        stmts.append(
            select(
                PullRequest.repo_id,
                PullRequest.number,
                PullRequest.title,
                PullRequest.url,
                PullRequest.author_login,
            ).where(PullRequest.repo_id.in_(rids), PullRequest.number.in_(nums))
        )
    return stmts


def _assemble_active_review_jobs(
    rows: list[Any],
    *,
    settings: Settings,
    counts: dict[str, int],
    pr_meta: dict[tuple[int, int], tuple[str, str, str]],
) -> tuple[list[dict[str, Any]], dict[str, int]]:
    items: list[dict[str, Any]] = []
    for j, repo_name in rows:
        title, url, author = pr_meta.get((j.repo_id, j.pr_number), ("", "", ""))
        items.append(
            {
                "id": j.id,
                "repository": repo_name,
                "pr_number": j.pr_number,
                "pr_title": title,
                "pr_url": github_pr_url(repo_name, j.pr_number, url or None),
                "pr_author": author,
                "trigger_type": j.trigger_type,
                "triggered_by": j.triggered_by,
                "head_sha": j.head_sha,
                "shadow_mode": j.shadow_mode,
                "status": j.status,
                "attempts": j.attempts,
                "max_attempts": settings.worker_max_attempts,
                "error_message": j.error_message,
                "created_at": j.created_at.isoformat(),
                "locked_at": j.locked_at.isoformat() if j.locked_at else None,
                "heartbeat_at": j.heartbeat_at.isoformat() if j.heartbeat_at else None,
                "next_attempt_at": j.next_attempt_at.isoformat() if j.next_attempt_at else None,
            }
        )
    return items, counts


def _query_active_review_jobs(
    db: Session,
    settings: Settings,
    *,
    repo: str | None = None,
    pr: int | None = None,
    source: Literal["all", "bisect", "greptile"] = "all",
    limit: int = 100,
    org_id: int | None = None,
) -> tuple[list[dict[str, Any]], dict[str, int]]:
    """Return active queued/running `ReviewJob` rows (running first, then FIFO queued) + counts."""
    if source == "greptile":
        return [], {"running": 0, "queued": 0}
    rows_stmt, counts_stmt = _build_active_review_jobs_queries(
        db, settings, repo=repo, pr=pr, limit=limit, org_id=org_id
    )
    rows = list(db.execute(rows_stmt).all())
    if not rows:
        return [], {"running": 0, "queued": 0}

    counts = {"running": 0, "queued": 0}
    pairs = {(j.repo_id, j.pr_number) for j, _ in rows}
    pr_meta_stmts = _build_active_jobs_pr_meta_stmts(sorted(pairs))
    need_overflow_counts = len(rows) >= limit

    b2_stmts: list[Any] = []
    idx_overflow = None
    if need_overflow_counts:
        idx_overflow = len(b2_stmts)
        b2_stmts.append(counts_stmt)
    else:
        for j, _ in rows:
            if j.status in counts:
                counts[j.status] += 1
    meta_start = len(b2_stmts)
    b2_stmts.extend(pr_meta_stmts)

    pr_meta: dict[tuple[int, int], tuple[str, str, str]] = {}
    if b2_stmts:
        b2_res = execute_read_batch(db, b2_stmts)
        if idx_overflow is not None:
            for st, cnt in b2_res[idx_overflow].all():
                if st in counts:
                    counts[st] = int(cnt or 0)
        for res_meta in b2_res[meta_start:]:
            for rid, num, title, url, author in res_meta.all():
                if (rid, num) in pairs:
                    pr_meta[(rid, num)] = (title or "", url or "", author or "")

    return _assemble_active_review_jobs(rows, settings=settings, counts=counts, pr_meta=pr_meta)


def _parse_pos_int_opt(raw: Any) -> int | None:
    if raw is None or isinstance(raw, bool):
        return None
    try:
        v = int(str(raw).strip())
        return v if v > 0 else None
    except (TypeError, ValueError):
        return None


def _clean_opt_text(raw: Any) -> str | None:
    if raw is None:
        return None
    s = str(raw).strip()
    return s or None


def _list_pr_files_bounded(
    gh: Any, owner: str, name: str, pr_number: int, *, max_pages: int = 1
) -> list[dict[str, Any]]:
    """Call `list_pull_request_files` bounded to `max_pages` while tolerating 3-arg test fakes."""
    try:
        return list(gh.list_pull_request_files(owner, name, pr_number, max_pages=max_pages))
    except TypeError:
        return list(gh.list_pull_request_files(owner, name, pr_number))


PullsRunsSortBy = Literal[
    "started_at",
    "pr",
    "confidence_score",
    "round_number",
    "findings_count",
    "pr_author",
    "reviewer",
    "effort",
    "cache_hit_pct",
    "latency_ms",
    "cost",
]


def _build_pulls_items_queries(
    db: Session,
    *,
    repo: str | None = None,
    pr: int | None = None,
    source: Literal["all", "bisect", "greptile"] = "all",
    sort_by: PullsRunsSortBy = "started_at",
    sort_dir: SortDir = "desc",
    limit: int = 30,
    offset: int = 0,
    org_id: int | None = None,
    settings: Settings | None = None,
) -> tuple[Any, Any]:
    """Return `(rows_stmt, count_stmt)` for scalar-projected `BotReviewRun` listings."""
    repo_clean = (repo or "").strip() or None
    stmt = (
        select(
            BotReviewRun.id.label("id"),
            BotReviewRun.source.label("source"),
            BotReviewRun.backend.label("backend"),
            BotReviewRun.repo_id.label("repo_id"),
            BotReviewRun.pull_request_id.label("pull_request_id"),
            BotReviewRun.pr_number.label("pr_number"),
            BotReviewRun.pr_author_login.label("pr_author_login"),
            BotReviewRun.triggered_by.label("triggered_by"),
            BotReviewRun.round_number.label("round_number"),
            BotReviewRun.head_sha.label("head_sha"),
            BotReviewRun.shadow_mode.label("shadow_mode"),
            BotReviewRun.status.label("status"),
            BotReviewRun.confidence_score.label("confidence_score"),
            BotReviewRun.impact_level.label("impact_level"),
            BotReviewRun.model.label("model"),
            BotReviewRun.thinking_level.label("thinking_level"),
            BotReviewRun.turns_used.label("turns_used"),
            BotReviewRun.prompt_tokens.label("prompt_tokens"),
            BotReviewRun.cached_tokens.label("cached_tokens"),
            BotReviewRun.output_tokens.label("output_tokens"),
            BotReviewRun.thinking_tokens.label("thinking_tokens"),
            BotReviewRun.budget_exhausted.label("budget_exhausted"),
            BotReviewRun.cost_usd.label("cost_usd"),
            BotReviewRun.latency_ms.label("latency_ms"),
            BotReviewRun.started_at.label("started_at"),
            BotReviewRun.completed_at.label("completed_at"),
            BotReviewRun.effort_reason.label("effort_reason"),
            BotReviewRun.local_prereview_id.label("local_prereview_id"),
            BotReviewRun.local_prereview_by.label("local_prereview_by"),
            BotReviewRun.fallback_from_backend.label("fallback_from_backend"),
            BotReviewRun.fallback_reason.label("fallback_reason"),
            BotReviewRun.billing_mode.label("billing_mode"),
            BotReviewRun.cli_weekly_usage_pct.label("cli_weekly_usage_pct"),
            BotReviewRun.cli_5h_usage_pct.label("cli_5h_usage_pct"),
            BotReviewRun.cli_usage_method.label("cli_usage_method"),
            Repo.full_name.label("repo_full_name"),
        )
        .join(Repo, Repo.id == BotReviewRun.repo_id)
    )
    where_clauses: list[Any] = []
    if settings is not None:
        org_clause = org_id_filter_clause(Repo.org_id, org_id, db, settings)
        if org_clause is not None:
            where_clauses.append(org_clause)
    elif org_id is not None:
        where_clauses.append(Repo.org_id == org_id)
    if repo_clean:
        where_clauses.append((Repo.full_name == repo_clean) | (Repo.name == repo_clean))
    if pr is not None:
        where_clauses.append(BotReviewRun.pr_number == pr)
    if source != "all":
        where_clauses.append(BotReviewRun.source == source)
    if where_clauses:
        stmt = stmt.where(*where_clauses)
    is_desc = sort_dir == "desc"
    tie_break = (BotReviewRun.started_at.desc(), BotReviewRun.id.desc())
    if sort_by == "pr":
        order_by_cols: tuple[Any, ...] = (
            (
                func.lower(Repo.full_name).desc(),
                BotReviewRun.pr_number.desc(),
                BotReviewRun.round_number.desc(),
                BotReviewRun.id.desc(),
            )
            if is_desc
            else (
                func.lower(Repo.full_name).asc(),
                BotReviewRun.pr_number.asc(),
                BotReviewRun.round_number.asc(),
                BotReviewRun.id.asc(),
            )
        )
    elif sort_by == "confidence_score":
        order_by_cols = (
            sql_case((BotReviewRun.confidence_score.is_(None), 1), else_=0).asc(),
            BotReviewRun.confidence_score.desc() if is_desc else BotReviewRun.confidence_score.asc(),
            *tie_break,
        )
    elif sort_by == "round_number":
        order_by_cols = (
            BotReviewRun.round_number.desc() if is_desc else BotReviewRun.round_number.asc(),
            *tie_break,
        )
    elif sort_by == "findings_count":
        findings_cnt_sq = (
            select(func.count(BotFinding.id))
            .where(BotFinding.run_id == BotReviewRun.id)
            .correlate(BotReviewRun)
            .scalar_subquery()
        )
        order_by_cols = (
            findings_cnt_sq.desc() if is_desc else findings_cnt_sq.asc(),
            *tie_break,
        )
    elif sort_by == "pr_author":
        empty_author = sql_case(
            (or_(BotReviewRun.pr_author_login.is_(None), BotReviewRun.pr_author_login == ""), 1),
            else_=0,
        )
        order_by_cols = (
            empty_author.asc(),
            (
                func.lower(BotReviewRun.pr_author_login).desc()
                if is_desc
                else func.lower(BotReviewRun.pr_author_login).asc()
            ),
            *tie_break,
        )
    elif sort_by == "reviewer":
        order_by_cols = (
            (
                func.lower(BotReviewRun.source).desc(),
                func.lower(BotReviewRun.backend).desc(),
                *tie_break,
            )
            if is_desc
            else (
                func.lower(BotReviewRun.source).asc(),
                func.lower(BotReviewRun.backend).asc(),
                *tie_break,
            )
        )
    elif sort_by == "effort":
        effort_rank = sql_case(
            (func.lower(BotReviewRun.thinking_level) == "xhigh", 5),
            (func.lower(BotReviewRun.thinking_level) == "high", 4),
            (func.lower(BotReviewRun.thinking_level) == "medium", 3),
            (func.lower(BotReviewRun.thinking_level) == "low", 2),
            (func.lower(BotReviewRun.thinking_level) == "auto", 1),
            else_=None,
        )
        has_effort = sql_case(
            (and_(BotReviewRun.source == "bisect", effort_rank.is_not(None)), 0),
            else_=1,
        )
        order_by_cols = (
            has_effort.asc(),
            effort_rank.desc() if is_desc else effort_rank.asc(),
            BotReviewRun.turns_used.desc() if is_desc else BotReviewRun.turns_used.asc(),
            *tie_break,
        )
    elif sort_by == "cache_hit_pct":
        has_cache = sql_case(
            (and_(BotReviewRun.source == "bisect", BotReviewRun.prompt_tokens > 0), 0),
            else_=1,
        )
        safe_prompt = sql_case(
            (BotReviewRun.prompt_tokens > 0, BotReviewRun.prompt_tokens),
            else_=1,
        )
        cache_ratio = cast(BotReviewRun.cached_tokens, Float) / cast(safe_prompt, Float)
        order_by_cols = (
            has_cache.asc(),
            cache_ratio.desc() if is_desc else cache_ratio.asc(),
            *tie_break,
        )
    elif sort_by == "latency_ms":
        order_by_cols = (
            sql_case((BotReviewRun.latency_ms.is_(None), 1), else_=0).asc(),
            BotReviewRun.latency_ms.desc() if is_desc else BotReviewRun.latency_ms.asc(),
            *tie_break,
        )
    elif sort_by == "cost":
        is_bisect = sql_case((BotReviewRun.source == "bisect", 0), else_=1)
        has_cli_pct = sql_case((BotReviewRun.cli_weekly_usage_pct.is_(None), 1), else_=0)
        order_by_cols = (
            is_bisect.asc(),
            BotReviewRun.cost_usd.desc() if is_desc else BotReviewRun.cost_usd.asc(),
            has_cli_pct.asc(),
            (
                BotReviewRun.cli_weekly_usage_pct.desc()
                if is_desc
                else BotReviewRun.cli_weekly_usage_pct.asc()
            ),
            *tie_break,
        )
    else:
        order_by_cols = (
            (BotReviewRun.started_at.desc(), BotReviewRun.id.desc())
            if is_desc
            else (BotReviewRun.started_at.asc(), BotReviewRun.id.asc())
        )
    stmt = stmt.order_by(*order_by_cols).offset(offset).limit(limit)
    cnt_stmt = select(func.count(BotReviewRun.id)).join(Repo, Repo.id == BotReviewRun.repo_id)
    if where_clauses:
        cnt_stmt = cnt_stmt.where(*where_clauses)
    return stmt, cnt_stmt


def _build_pulls_items_hydration_stmts(
    rows: list[Any],
    *,
    known_pr_by_id: dict[int, tuple[str, str]] | None = None,
    known_pr_by_pair: dict[tuple[int, int], tuple[str, str]] | None = None,
) -> tuple[list[Any], int, int]:
    """Build finding-count + PR-meta hydration statements for run rows."""
    run_ids = [int(r["id"]) for r in rows]
    run_id_chunks = [run_ids[i : i + 80] for i in range(0, len(run_ids), 80)]
    meta_stmts: list[Any] = [
        select(BotFinding.run_id, func.count(BotFinding.id))
        .where(BotFinding.run_id.in_(r_chunk))
        .group_by(BotFinding.run_id)
        for r_chunk in run_id_chunks
    ]
    n_count_stmts = len(meta_stmts)
    have_ids = set(known_pr_by_id.keys()) if known_pr_by_id else set()
    have_pairs = set(known_pr_by_pair.keys()) if known_pr_by_pair else set()

    pr_ids_needed = {
        int(r["pull_request_id"])
        for r in rows
        if r["pull_request_id"] is not None
        and int(r["pull_request_id"]) not in have_ids
        and (int(r["repo_id"]), int(r["pr_number"])) not in have_pairs
    }
    for i in range(0, len(pr_ids_needed), 80):
        chunk = list(pr_ids_needed)[i : i + 80]
        meta_stmts.append(
            select(
                PullRequest.id,
                PullRequest.repo_id,
                PullRequest.number,
                PullRequest.title,
                PullRequest.url,
            ).where(PullRequest.id.in_(chunk))
        )
    n_pr_id_stmts = len(meta_stmts) - n_count_stmts

    # Also batch any runs with NULL pull_request_id directly into Batch 2 so no 3rd RTT occurs.
    null_id_pairs = sorted(
        {
            (int(r["repo_id"]), int(r["pr_number"]))
            for r in rows
            if r["pull_request_id"] is None
            and (int(r["repo_id"]), int(r["pr_number"])) not in have_pairs
        }
    )
    for i in range(0, len(null_id_pairs), 40):
        pair_chunk = null_id_pairs[i : i + 40]
        rids = {rid for rid, _ in pair_chunk}
        nums = {num for _, num in pair_chunk}
        meta_stmts.append(
            select(
                PullRequest.id,
                PullRequest.repo_id,
                PullRequest.number,
                PullRequest.title,
                PullRequest.url,
            ).where(PullRequest.repo_id.in_(rids), PullRequest.number.in_(nums))
        )
    return meta_stmts, n_count_stmts, n_pr_id_stmts


def _assemble_pulls_items_rows(
    db: Session,
    rows: list[Any],
    meta_res: list[Any],
    n_count_stmts: int,
    *,
    agy_bin: str | None = None,
    known_pr_by_id: dict[int, tuple[str, str]] | None = None,
    known_pr_by_pair: dict[tuple[int, int], tuple[str, str]] | None = None,
) -> list[dict[str, Any]]:
    if not rows:
        return []
    cli_cal: dict[str, Any] | None = None
    weekly_window_start: datetime | None = None
    has_cli_rows = any(
        is_cli_plan_run(
            r["backend"],
            billing_mode=_clean_opt_text(r["billing_mode"]),
            source=str(r["source"]),
        )
        for r in rows
    )
    if has_cli_rows:
        parsed_live: dict[str, Any] | None = None
        if agy_bin:
            _, parsed_live = _live_parsed_agy_quota(agy_bin, allow_cold_sync=False)
        cli_cal = resolve_cli_quota_calibration(db, live_quota=parsed_live)
        weekly_window_start = resolve_live_weekly_window_start(parsed_live)

    counts: dict[int, int] = {}
    for res_cnt in meta_res[:n_count_stmts]:
        for run_id_k, cnt_v in res_cnt.all():
            counts[int(run_id_k)] = int(cnt_v or 0)
    pr_by_id: dict[int, tuple[str, str]] = dict(known_pr_by_id or {})
    pr_by_pair: dict[tuple[int, int], tuple[str, str]] = dict(known_pr_by_pair or {})
    repo_pr_pairs = {(int(r["repo_id"]), int(r["pr_number"])) for r in rows}
    for res_pr in meta_res[n_count_stmts:]:
        for pid, rid_pr, num_pr, title_pr, url_pr in res_pr.all():
            pr_by_id[int(pid)] = (title_pr or "", url_pr or "")
            pr_by_pair[(int(rid_pr), int(num_pr))] = (title_pr or "", url_pr or "")
    missing_pairs = repo_pr_pairs - set(pr_by_pair.keys())
    if missing_pairs:
        extra_by_id, extra_by_pair = _load_pr_meta(db, repo_pr_pairs=missing_pairs)
        pr_by_id.update(extra_by_id)
        pr_by_pair.update(extra_by_pair)

    items: list[dict[str, Any]] = []
    for r in rows:
        rid = int(r["id"])
        repo_name = str(r["repo_full_name"])
        pr_id_val = int(r["pull_request_id"]) if r["pull_request_id"] is not None else -1
        meta = pr_by_id.get(pr_id_val) or pr_by_pair.get(
            (int(r["repo_id"]), int(r["pr_number"])), ("", "")
        )
        prompt_tok = int(r["prompt_tokens"] or 0)
        cached_tok = int(r["cached_tokens"] or 0)
        cache_pct = round((cached_tok / prompt_tok) * 100.0, 1) if prompt_tok > 0 else None
        effort_reason = _clean_opt_text(r["effort_reason"])
        prereview_id = _parse_pos_int_opt(r["local_prereview_id"])
        prereview_by = _clean_opt_text(r["local_prereview_by"])
        fallback_from = _clean_opt_text(r["fallback_from_backend"])
        fallback_reason = _clean_opt_text(r["fallback_reason"])
        started_val = r["started_at"]
        completed_val = r["completed_at"]
        in_cur_week = (
            is_run_in_weekly_window(started_val, completed_val, weekly_window_start)
            if weekly_window_start is not None
            else None
        )
        cli = extract_cli_usage_from_fields(
            source=str(r["source"]),
            backend=r["backend"],
            cost_usd=float(r["cost_usd"] or 0.0),
            billing_mode=_clean_opt_text(r["billing_mode"]),
            stored_weekly_pct=r["cli_weekly_usage_pct"],
            stored_5h_pct=r["cli_5h_usage_pct"],
            stored_method=_clean_opt_text(r["cli_usage_method"]),
            calibration=cli_cal,
            in_current_weekly_window=in_cur_week,
        )
        items.append(
            {
                "id": rid,
                "source": r["source"],
                "backend": r["backend"],
                "billing_mode": cli["billing_mode"],
                "is_cli_plan": cli["is_cli_plan"],
                "cli_weekly_usage_pct": (
                    round(cli["cli_weekly_usage_pct"], 2)
                    if cli["cli_weekly_usage_pct"] is not None
                    else None
                ),
                "cli_5h_usage_pct": (
                    round(cli["cli_5h_usage_pct"], 2)
                    if cli["cli_5h_usage_pct"] is not None
                    else None
                ),
                "cli_usage_method": cli["cli_usage_method"],
                "fallback_from_backend": fallback_from,
                "fallback_reason": fallback_reason,
                "shadow_mode": bool(r["shadow_mode"]),
                "repository": repo_name,
                "pr_number": int(r["pr_number"]),
                "pr_title": meta[0],
                "pr_url": github_pr_url(repo_name, int(r["pr_number"]), meta[1]),
                "pr_author": r["pr_author_login"],
                "triggered_by": r["triggered_by"],
                "round_number": int(r["round_number"] or 1),
                "head_sha": r["head_sha"],
                "status": r["status"],
                "confidence_score": r["confidence_score"],
                "impact_level": r["impact_level"],
                "findings_count": int(counts.get(rid, 0) or 0),
                "model": r["model"],
                "thinking_level": r["thinking_level"],
                "effort_reason": effort_reason,
                "local_prereview_id": prereview_id,
                "local_prereview_by": prereview_by,
                "turns_used": int(r["turns_used"] or 0),
                "prompt_tokens": prompt_tok,
                "cached_tokens": cached_tok,
                "output_tokens": int(r["output_tokens"] or 0),
                "thinking_tokens": int(r["thinking_tokens"] or 0),
                "cache_hit_pct": cache_pct,
                "budget_exhausted": bool(r["budget_exhausted"]),
                "cost_usd": float(r["cost_usd"] or 0.0),
                "latency_ms": r["latency_ms"],
                "started_at": (
                    started_val.isoformat() if hasattr(started_val, "isoformat") else str(started_val)
                ),
            }
        )
    return items


def _query_pulls_items(
    db: Session,
    *,
    agy_bin: str | None = None,
    repo: str | None = None,
    pr: int | None = None,
    source: Literal["all", "bisect", "greptile"] = "all",
    sort_by: PullsRunsSortBy = "started_at",
    sort_dir: SortDir = "desc",
    limit: int = 30,
    offset: int = 0,
    org_id: int | None = None,
    settings: Settings | None = None,
    total_out: list[int] | None = None,
) -> list[dict[str, Any]]:
    stmt, cnt_stmt = _build_pulls_items_queries(
        db,
        repo=repo,
        pr=pr,
        source=source,
        sort_by=sort_by,
        sort_dir=sort_dir,
        limit=limit,
        offset=offset,
        org_id=org_id,
        settings=settings,
    )
    if total_out is not None:
        r_rows, r_cnt = execute_read_batch(db, [stmt, cnt_stmt])
        rows = list(r_rows.mappings().all())
        total_out.append(int(r_cnt.scalar() or 0))
    else:
        rows = list(db.execute(stmt).mappings().all())
    if not rows:
        return []
    meta_stmts, n_count_stmts, _ = _build_pulls_items_hydration_stmts(rows)
    meta_res = execute_read_batch(db, meta_stmts)
    return _assemble_pulls_items_rows(
        db, rows, meta_res, n_count_stmts, agy_bin=agy_bin
    )


def _pulls_stream_fingerprint(
    db: Session,
    settings: Settings,
    *,
    repo: str | None = None,
    pr: int | None = None,
    source: Literal["all", "bisect", "greptile"] = "all",
    org_id: int | None = None,
) -> tuple[Any, ...]:
    """Cheap change-detection signature across active `review_jobs`, `bot_review_runs`, and backend."""
    repo_clean = (repo or "").strip() or None
    org_clause = org_id_filter_clause(Repo.org_id, org_id, db, settings)
    jobs_sig: tuple[Any, ...] = ()
    if source != "greptile":
        j_stmt = (
            select(
                ReviewJob.id,
                ReviewJob.status,
                ReviewJob.attempts,
                ReviewJob.locked_at,
                ReviewJob.next_attempt_at,
                ReviewJob.error_message,
            )
            .join(Repo, Repo.id == ReviewJob.repo_id)
            .where(ReviewJob.status.in_(("queued", "running")))
        )
        if org_clause is not None:
            j_stmt = j_stmt.where(org_clause)
        if repo_clean:
            j_stmt = j_stmt.where((Repo.full_name == repo_clean) | (Repo.name == repo_clean))
        if pr is not None:
            j_stmt = j_stmt.where(ReviewJob.pr_number == pr)
        j_rows = db.execute(j_stmt.order_by(ReviewJob.id.asc())).all()
        jobs_sig = tuple(
            (
                jid,
                st,
                att,
                lk.isoformat() if lk else None,
                nxt.isoformat() if nxt else None,
                (err or "")[:120],
            )
            for jid, st, att, lk, nxt, err in j_rows
        )

    r_stmt = select(
        func.count(BotReviewRun.id),
        func.max(BotReviewRun.id),
        func.max(BotReviewRun.completed_at),
        func.max(BotReviewRun.started_at),
    ).join(Repo, Repo.id == BotReviewRun.repo_id)
    if org_clause is not None:
        r_stmt = r_stmt.where(org_clause)
    if repo_clean:
        r_stmt = r_stmt.where((Repo.full_name == repo_clean) | (Repo.name == repo_clean))
    if pr is not None:
        r_stmt = r_stmt.where(BotReviewRun.pr_number == pr)
    if source != "all":
        r_stmt = r_stmt.where(BotReviewRun.source == source)
    r_cnt, r_max_id, r_max_comp, r_max_start = db.execute(r_stmt).one()
    eff_backend = resolve_backend(db, settings, org_id=org_id)
    return (
        jobs_sig,
        int(r_cnt or 0),
        int(r_max_id or 0),
        r_max_comp.isoformat() if r_max_comp else None,
        r_max_start.isoformat() if r_max_start else None,
        eff_backend,
    )


def _build_pulls_snapshot(
    db: Session,
    settings: Settings,
    *,
    repo: str | None = None,
    pr: int | None = None,
    source: Literal["all", "bisect", "greptile"] = "all",
    sort_by: PullsRunsSortBy = "started_at",
    sort_dir: SortDir = "desc",
    limit: int = 60,
    offset: int = 0,
    org_id: int | None = None,
    include_total: bool = True,
    include_active_jobs: bool = True,
) -> dict[str, Any]:
    if include_active_jobs:
        active_jobs, active_counts = _query_active_review_jobs(
            db, settings, repo=repo, pr=pr, source=source, org_id=org_id
        )
    else:
        active_jobs, active_counts = [], {"running": 0, "queued": 0}
    org_agy_local = is_org_agy_allowed(
        db, settings, org_id=org_id, require_local_runtime=True
    )
    total_box: list[int] | None = [] if include_total else None
    items = _query_pulls_items(
        db,
        agy_bin=settings.agy_bin if org_agy_local else None,
        repo=repo,
        pr=pr,
        source=source,
        sort_by=sort_by,
        sort_dir=sort_dir,
        limit=limit,
        offset=offset,
        org_id=org_id,
        settings=settings,
        total_out=total_box,
    )
    if not include_total:
        total = offset + len(items)
        has_more = len(items) >= limit
    elif offset == 0 and len(items) < limit:
        total = len(items)
        has_more = False
    else:
        total = total_box[0] if total_box else (offset + len(items))
        has_more = offset + len(items) < total
    return {
        "items": items,
        "total": total,
        "limit": limit,
        "offset": offset,
        "has_more": has_more,
        "active_jobs": active_jobs,
        "active_counts": active_counts,
        "effective_backend": resolve_backend(db, settings, org_id=org_id),
        "server_time": datetime.now(UTC).isoformat(),
    }


def _bisect_side_for(eval_run_id: int, voter_login: str) -> Literal["A", "B"]:
    digest = hashlib.sha256(f"{eval_run_id}:{voter_login.lower()}".encode()).digest()
    return "A" if (digest[0] % 2 == 0) else "B"


def create_app(settings_override: Settings | None = None) -> FastAPI:
    settings = settings_override or get_settings()

    analytics_cache = _AnalyticsCache()

    @asynccontextmanager
    async def _lifespan(application: FastAPI) -> AsyncIterator[None]:
        shutdown_ev = asyncio.Event()
        application.state.shutdown_event = shutdown_ev
        application.state.analytics_cache = analytics_cache
        # Warm CLI quota cache asynchronously on real server startup so the first visitor
        # never pays the ~2s `agy usage --json` subprocess startup stall.
        if settings_override is None and (settings.backend == "agy" or settings.agy_runtime_enabled):
            _refresh_agy_quota_in_background(settings.agy_bin)
        try:
            yield
        finally:
            shutdown_ev.set()

    app = FastAPI(title="bisect API", version="0.2.0", lifespan=_lifespan)
    app.state.analytics_cache = analytics_cache
    active_sse_clients = 0
    _ephemeral_setup_secret = secrets.token_urlsafe(32)

    def _setup_cookie_secret() -> str:
        return (
            (settings.session_secret or "").strip()
            or (settings.setup_token or "").strip()
            or (settings.encryption_keys or "").strip()
            or _ephemeral_setup_secret
        )

    def _require_setup_access(request: Request, db: Session) -> str:
        """Authorize BYOVM `/setup` mutations via `X-Bisect-Setup-Token` (while !setup_complete) or org admin."""
        if settings.deployment_mode != "self_hosted":
            raise HTTPException(
                status_code=403,
                detail="Instance setup endpoints are only available in self-hosted mode.",
            )
        if is_valid_setup_token_request(request, settings, db):
            return "setup"
        setup_done = is_instance_setup_complete(db, settings)
        if settings.auth_enabled:
            actor_user = require_org_admin(request, settings, db=db)
            return admin_actor_login(actor_user)
        if settings.setup_token and not setup_done:
            raise HTTPException(
                status_code=401,
                detail="Valid X-Bisect-Setup-Token header is required to complete initial setup.",
            )
        return "local"

    def _repo_belongs_to_org(db: Session, repo: Repo | None, org_id: int | None) -> bool:
        if repo is None:
            return False
        if not is_multi_org_strict(db, settings):
            return True
        return org_id is not None and repo.org_id == org_id

    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origin_list,
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
        expose_headers=[RESOLVED_ORG_HEADER, "Server-Timing"],
    )

    @app.middleware("http")
    async def invalidate_analytics_on_write(request: Request, call_next: Any) -> Any:
        resp = await call_next(request)
        if (
            request.method in MUTATING_METHODS
            and 200 <= resp.status_code < 400
            and _should_invalidate_analytics_for_path(request.url.path)
        ):
            scoped_org_id = getattr(request.state, "verified_org_id", None)
            analytics_cache.invalidate(
                org_id=scoped_org_id if isinstance(scoped_org_id, int) else None
            )
            clear_analytics_repo_cache()
        return resp

    def _finalize_api_response(
        request: Request,
        resp: Any,
        req_t0: float,
        d1_stats: list[float],
    ) -> Any:
        resolved_org_id = getattr(request.state, "resolved_org_id", None)
        if isinstance(resolved_org_id, int) and resolved_org_id > 0:
            resp.headers[RESOLVED_ORG_HEADER] = str(resolved_org_id)
        total_ms = (time.perf_counter() - req_t0) * 1000.0
        parts = [f"total;dur={total_ms:.1f}"]
        rtts = int(d1_stats[0])
        if rtts > 0:
            parts.append(f"db;dur={d1_stats[1]:.1f}")
            parts.append(f'rtts;desc="{rtts}"')
            parts.append(f"d1;dur={d1_stats[2]:.1f}")
            parts.append(f'bytes;desc="{int(d1_stats[3])}"')
        resp.headers["Server-Timing"] = ", ".join(parts)
        return resp

    @app.middleware("http")
    async def require_org_session(request: Request, call_next: Any) -> Any:
        request.state.user = None
        request.state.mcp_token_id = None
        request.state.verified_org_id = None
        request.state.verified_org_header = None
        request.state.verified_org_login = None
        request.state.resolved_org_id = None
        path = request.url.path
        if request.method == "OPTIONS" or not path.startswith("/api/"):
            return await call_next(request)

        req_t0 = time.perf_counter()
        d1_tok, d1_stats = start_d1_request_timing()
        try:
            if not settings.auth_enabled:
                return _finalize_api_response(request, await call_next(request), req_t0, d1_stats)
            if request.method in MUTATING_METHODS:
                origin_allowed = is_canonical_allowed_origin(request, settings)
                if not origin_allowed and settings.deployment_mode == "saas":
                    db_dep = app.dependency_overrides.get(get_db, get_db)
                    origin_allowed = await run_in_threadpool(
                        lambda: is_allowed_origin(request, settings, db_factory=db_dep)
                    )
                if not origin_allowed:
                    return _finalize_api_response(
                        request,
                        JSONResponse({"detail": "Cross-origin request rejected."}, status_code=403),
                        req_t0,
                        d1_stats,
                    )
            if path in PUBLIC_API_PATHS:
                return _finalize_api_response(request, await call_next(request), req_t0, d1_stats)

            # Allow one-time BYOVM `X-Bisect-Setup-Token` during initial setup (before setup_complete).
            if (
                settings.deployment_mode == "self_hosted"
                and settings.setup_token
                and request.headers.get(SETUP_TOKEN_HEADER)
            ):
                def _check_setup_tok() -> bool:
                    db_dep = app.dependency_overrides.get(get_db, get_db)
                    db_gen = db_dep()
                    try:
                        auth_db = next(db_gen)
                        return is_valid_setup_token_request(request, settings, auth_db)
                    finally:
                        db_gen.close()

                if await run_in_threadpool(_check_setup_tok):
                    request.state.user = {
                        "login": "setup",
                        "role": "admin",
                        "is_admin": True,
                        "admin_reason": "setup_token",
                        "org": settings.github_org,
                    }
                    return _finalize_api_response(
                        request, await call_next(request), req_t0, d1_stats
                    )

            def _check_auth_cfg() -> str | None:
                if settings.github_oauth_client_id and settings.github_oauth_client_secret:
                    return auth_config_error(settings)
                db_dep = app.dependency_overrides.get(get_db, get_db)
                db_gen = db_dep()
                try:
                    auth_db = next(db_gen)
                    return auth_config_error(settings, db=auth_db)
                finally:
                    db_gen.close()

            err = await run_in_threadpool(_check_auth_cfg)
            if err is not None:
                return _finalize_api_response(
                    request, JSONResponse({"detail": err}, status_code=503), req_t0, d1_stats
                )
            bearer = extract_bearer_token(request)
            raw_org_header = (request.headers.get(ACTIVE_ORG_HEADER) or "").strip()
            user: dict[str, Any] | None = None
            if bearer and bearer.startswith(MCP_TOKEN_PREFIX):
                transport, tool_name = mcp_headers_from_request(request)
                if transport is None and path == "/api/mcp":
                    transport = "streamable-http"

                def _verify_mcp_bearer() -> tuple[dict[str, Any], int] | None:
                    db_dep = app.dependency_overrides.get(get_db, get_db)
                    db_gen = db_dep()
                    try:
                        auth_db = next(db_gen)
                        return authenticate_persisted_mcp_token(
                            auth_db, settings, bearer, transport=transport, tool_name=tool_name
                        )
                    finally:
                        db_gen.close()

                auth_hit = await run_in_threadpool(_verify_mcp_bearer)
                if auth_hit is not None:
                    user, token_id = auth_hit
                    request.state.mcp_token_id = token_id
            else:
                raw_user = get_session_user(request, settings)
                if raw_user is not None:
                    def _verify_session_membership() -> tuple[
                        dict[str, Any] | None, tuple[int, str, str] | None
                    ]:
                        needs_db = bool(
                            settings.admin_team_set
                            or settings.deployment_mode == "saas"
                            or raw_user.get("active_org_id") is not None
                            or raw_user.get("account_type") == "User"
                        )
                        use_meta_fast_path = (
                            resolve_effective_org_user is _DEFAULT_RESOLVE_EFFECTIVE_ORG_USER
                        )
                        if not needs_db:
                            if use_meta_fast_path:
                                return resolve_effective_org_user_with_meta(
                                    settings, raw_user, use_cache=True, header_org=raw_org_header
                                )
                            return (
                                resolve_effective_org_user(settings, raw_user, use_cache=True),
                                None,
                            )
                        db_dep = app.dependency_overrides.get(get_db, get_db)
                        db_gen = db_dep()
                        try:
                            auth_db = next(db_gen)
                            if use_meta_fast_path:
                                return resolve_effective_org_user_with_meta(
                                    settings,
                                    raw_user,
                                    use_cache=True,
                                    db=auth_db,
                                    header_org=raw_org_header,
                                )
                            return (
                                resolve_effective_org_user(
                                    settings, raw_user, use_cache=True, db=auth_db
                                ),
                                None,
                            )
                        finally:
                            db_gen.close()

                    user, verified_org_meta = await run_in_threadpool(_verify_session_membership)
                    if verified_org_meta is not None:
                        request.state.verified_org_id = verified_org_meta[0]
                        request.state.verified_org_login = verified_org_meta[1]
                        request.state.verified_org_header = verified_org_meta[2]
                    if user is None:
                        denied_org = str(raw_user.get("org") or settings.github_org)
                        denied = JSONResponse(
                            {
                                "detail": (
                                    f"Active membership in GitHub organization '{denied_org}' "
                                    "is required."
                                )
                            },
                            status_code=401,
                        )
                        if bearer is None:
                            denied.delete_cookie(SESSION_COOKIE, path="/")
                        return _finalize_api_response(request, denied, req_t0, d1_stats)
            if user is None:
                return _finalize_api_response(
                    request,
                    JSONResponse({"detail": "Authentication required."}, status_code=401),
                    req_t0,
                    d1_stats,
                )
            request.state.user = user
            return _finalize_api_response(request, await call_next(request), req_t0, d1_stats)
        finally:
            reset_d1_request_timing(d1_tok)

    app.include_router(build_auth_router(settings))

    # -----------------------------------------------------------------------
    # BYOVM 1-Click GitHub App Manifest & First-Run Setup Wizard endpoints
    # -----------------------------------------------------------------------

    @app.get("/api/setup/status")
    def get_setup_status(request: Request, db: Session = Depends(get_db)) -> dict[str, Any]:
        setup_complete = is_instance_setup_complete(db, settings)
        db_app = get_platform_github_app(db)
        has_app = bool(settings.has_github_app or db_app is not None)
        env_slug = (settings.github_app_slug or "").strip()
        slug = (
            env_slug
            if (env_slug and all(ch.isascii() and (ch.isalnum() or ch == "-") for ch in env_slug))
            else (
                db_app.app_slug.strip()
                if db_app is not None and db_app.app_slug
                else resolve_github_app_slug(settings, db=None, allow_network=False)
            )
        )
        install_url = f"https://github.com/apps/{slug}/installations/new" if slug else None
        strict_multi = is_multi_org_strict(db, settings)
        has_admin_cookie = False
        caller_org: Organization | None = None
        if settings.auth_enabled:
            cookie_user = get_cookie_session_user(request, settings)
            if cookie_user is not None:
                eff = resolve_effective_org_user(settings, cookie_user, use_cache=True, db=db)
                if eff is not None:
                    has_admin_cookie = eff.get("is_admin") is True
                    eff_org_id = eff.get("active_org_id")
                    if eff_org_id is not None:
                        try:
                            caller_org = db.get(Organization, int(eff_org_id))
                        except (TypeError, ValueError):
                            caller_org = None
                    if caller_org is None and eff.get("org"):
                        caller_org = db.scalar(
                            select(Organization).where(
                                func.lower(Organization.github_login) == str(eff["org"]).lower()
                            )
                        )
        has_setup_tok = is_valid_setup_token_request(request, settings, db)
        is_privileged = (not settings.auth_enabled) or has_admin_cookie or has_setup_tok

        if strict_multi:
            # In multi-org / SaaS mode, scope strictly to the caller's verified org (never Tenant #1).
            org = (
                caller_org
                if has_admin_cookie
                else (resolve_request_org(request, db, settings) if not settings.auth_enabled else None)
            )
            has_installation = bool(
                (
                    org is not None
                    and org.installation_id is not None
                    and org.installation_status == "active"
                )
                or (
                    not setup_complete
                    and db.scalar(
                        select(Organization.id)
                        .where(
                            Organization.installation_id.is_not(None),
                            Organization.installation_status == "active",
                        )
                        .limit(1)
                    )
                    is not None
                )
                or settings.github_app_installation_id is not None
                or settings.github_token
            )
        else:
            org = caller_org or db.scalar(
                select(Organization)
                .order_by(Organization.installation_id.is_(None).asc(), Organization.id.asc())
                .limit(1)
            )
            has_installation = bool(
                (org is not None and org.installation_id is not None and org.installation_status == "active")
                or settings.github_app_installation_id is not None
                or settings.github_token
            )

        # Avoid leaking configured LLM providers or repo counts to unauthenticated or cross-org callers once setup is complete.
        if setup_complete and (not is_privileged or (strict_multi and org is None)):
            configured: dict[str, bool] = {}
            has_llm_key = True
            repos_count = 0
        else:
            provider_state = list_org_configured_providers(
                db, settings, org_id=org.id if org is not None else None
            )
            configured = provider_state["configured_providers"]
            has_llm_key = bool(
                is_org_agy_allowed(db, settings, org=org, require_local_runtime=False)
                or any(configured.values())
            )
            repo_stmt = select(func.count(Repo.id)).where(Repo.is_archived.is_(False))
            if org is not None:
                clause = org_id_filter_clause(Repo.org_id, org.id, db, settings)
                if clause is not None:
                    repo_stmt = repo_stmt.where(clause)
            repos_count = int(db.scalar(repo_stmt) or 0)

        requires_setup_token = bool(
            not setup_complete
            and settings.deployment_mode == "self_hosted"
            and bool((settings.setup_token or "").strip())
            and not has_setup_tok
            and not has_admin_cookie
        )
        return {
            "setup_complete": setup_complete,
            "has_github_app": has_app,
            "github_app_slug": slug,
            "github_app_install_url": install_url,
            "has_installation": has_installation,
            "has_llm_key": has_llm_key,
            "configured_providers": configured,
            "repos_count": repos_count,
            "requires_setup_token": requires_setup_token,
        }

    @app.post("/api/setup/github-manifest/payload")
    def create_github_manifest_payload(
        body: GithubManifestPayloadRequest,
        request: Request,
        db: Session = Depends(get_db),
    ) -> JSONResponse:
        _require_setup_access(request, db)
        if is_instance_setup_complete(db, settings) and get_platform_github_app(db) is not None:
            raise HTTPException(
                status_code=403,
                detail="Platform GitHub App is already configured and cannot be overwritten after setup is complete.",
            )
        raw_url = (body.public_url or "").strip() or settings.public_url
        try:
            validated_url = validate_public_url(raw_url)
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc

        nonce = secrets.token_urlsafe(24)
        built = build_github_app_manifest(
            validated_url,
            org_slug=body.org_slug,
            account_type=body.account_type,
            permission_profile=body.permission_profile,
            state=nonce,
        )
        state_val = sign_payload(
            {
                "nonce": nonce,
                "org_slug": (body.org_slug or "").strip() or None,
                "account_type": body.account_type,
                "exp": int(time.time()) + STATE_TTL_SECONDS,
            },
            _setup_cookie_secret(),
        )
        resp = JSONResponse(
            {
                "action_url": built["action_url"],
                "manifest_json": built["manifest_json"],
            }
        )
        resp.set_cookie(
            key=SETUP_STATE_COOKIE,
            value=state_val,
            max_age=STATE_TTL_SECONDS,
            httponly=True,
            secure=settings.cookie_secure,
            samesite="lax",
            path="/api/setup",
        )
        return resp

    @app.get("/api/setup/github-manifest/callback", response_model=None)
    def github_manifest_callback(
        request: Request,
        code: str | None = None,
        state: str | None = None,
        db: Session = Depends(get_db),
    ) -> RedirectResponse:
        if settings.deployment_mode != "self_hosted":
            raise HTTPException(
                status_code=403,
                detail="Instance setup endpoints are only available in self-hosted mode.",
            )
        if is_instance_setup_complete(db, settings) and get_platform_github_app(db) is not None:
            raise HTTPException(
                status_code=403,
                detail="Platform GitHub App is already configured and cannot be overwritten after setup is complete.",
            )

        def _setup_error_redirect(reason: str, *, clear_cookie: bool = False) -> RedirectResponse:
            err_resp = RedirectResponse(url=f"/setup?error={reason}", status_code=302)
            if clear_cookie:
                err_resp.delete_cookie(SETUP_STATE_COOKIE, path="/api/setup")
            return err_resp

        state_data = verify_signed_payload(
            request.cookies.get(SETUP_STATE_COOKIE), _setup_cookie_secret()
        )
        if (
            not code
            or not state
            or not state_data
            or not hmac.compare_digest(str(state_data.get("nonce") or ""), state)
        ):
            return _setup_error_redirect("invalid_state", clear_cookie=False)
        try:
            conversion = exchange_manifest_code(code)
            save_platform_github_app(db, settings, conversion)
            clear_github_app_auth_cache()
            db.commit()
        except EncryptionKeyRequiredError:
            db.rollback()
            return _setup_error_redirect("encryption_key_required", clear_cookie=False)
        except (ValueError, httpx.HTTPError) as exc:
            logger.warning("GitHub App manifest conversion failed: %s", exc)
            db.rollback()
            return _setup_error_redirect("manifest_conversion_failed", clear_cookie=True)

        resp = RedirectResponse(url="/setup?step=install", status_code=302)
        resp.delete_cookie(SETUP_STATE_COOKIE, path="/api/setup")
        return resp

    @app.get("/api/setup/github-install/callback", response_model=None)
    def github_install_callback(
        request: Request,
        installation_id: int | None = None,
        setup_action: str | None = None,
        db: Session = Depends(get_db),
    ) -> RedirectResponse:
        """GitHub App post-install redirect (`setup_url`)."""
        norm_action = (setup_action or "").strip().lower()
        if norm_action == "request":
            target_url = (
                "/onboarding?step=1&install=requested"
                if settings.deployment_mode == "saas"
                else "/setup?step=install&install=requested"
            )
            return RedirectResponse(url=target_url, status_code=302)

        updated_session_token: str | None = None
        installed_org_id: int | None = None
        if installation_id is not None and has_configured_github_app(settings, db=db):
            try:
                auth = get_github_app_auth(settings, db=db)
                # Release DB transaction before outbound GitHub API I/O.
                db.rollback()
                with httpx.Client(timeout=10.0) as client:
                    inst_resp = client.get(
                        f"https://api.github.com/app/installations/{int(installation_id)}",
                        headers=auth._app_headers(),
                    )
                if inst_resp.status_code == 200:
                    inst_data = inst_resp.json()
                    acct = inst_data.get("account") or {}
                    acct_login = str(acct.get("login") or "").strip()
                    if acct_login:
                        inst_status = (
                            "suspended" if inst_data.get("suspended_at") else "active"
                        )
                        installed_org = upsert_org_from_installation(
                            db,
                            github_account_id=(
                                int(acct["id"]) if acct.get("id") is not None else None
                            ),
                            github_login=acct_login,
                            account_type=str(acct.get("type") or "Organization"),
                            installation_id=int(installation_id),
                            status=inst_status,
                            permissions=inst_data.get("permissions"),
                            settings=settings,
                        )
                        db.commit()
                        installed_org_id = installed_org.id
                        installed_account_id = installed_org.github_account_id
                        installed_login = installed_org.github_login
                        installed_account_type = installed_org.account_type
                        installed_status = installed_org.installation_status

                        # Best-effort initial repository sync so Step 3 is populated immediately
                        # even if GitHub's `installation.created` webhook arrives slightly later.
                        raw_repos: list[dict[str, Any]] = []
                        try:
                            with create_github_client(
                                settings, installation_id=int(installation_id), db=db, timeout=8.0
                            ) as gh:
                                db.rollback()
                                repos_resp = gh.rest_get(
                                    "installation/repositories",
                                    params={"per_page": 100},
                                )
                                candidate_repos = (
                                    repos_resp.get("repositories")
                                    if isinstance(repos_resp, dict)
                                    else []
                                )
                                raw_repos = [
                                    r_data
                                    for r_data in (candidate_repos or [])
                                    if isinstance(r_data, dict) and r_data.get("full_name")
                                ]
                        except Exception as repo_exc:
                            logger.debug(
                                "Initial repo sync in install callback skipped for %s: %s",
                                installation_id,
                                repo_exc,
                            )

                        if raw_repos:
                            for r_data in raw_repos:
                                try:
                                    upsert_repo_from_payload(
                                        db, r_data, org_id=installed_org_id, settings=settings
                                    )
                                except CrossOrgRepoConflictError as conflict_exc:
                                    logger.warning(
                                        "Skipping cross-org conflicting repo %s during install callback for %s: %s",
                                        r_data.get("full_name"),
                                        installed_login,
                                        conflict_exc,
                                    )
                            db.commit()

                        # Bind the signed-in browser user to the newly installed workspace ONLY
                        # after live-verifying ownership (personal account) or active org membership.
                        cookie_user = get_cookie_session_user(request, settings)
                        if (
                            cookie_user is not None
                            and settings.session_secret
                            and installed_status != "uninstalled"
                        ):
                            login = str(cookie_user["login"])
                            user_gh_id = cookie_user.get("github_user_id")
                            verified_role: str | None = None
                            if installed_account_type == "User":
                                if _is_personal_account_owner(
                                    user_login=login,
                                    org_login=installed_login,
                                    user_github_id=(
                                        int(user_gh_id)
                                        if isinstance(user_gh_id, int)
                                        else None
                                    ),
                                    org_github_account_id=installed_account_id,
                                ):
                                    verified_role = "admin"
                            else:
                                db.rollback()
                                live = check_org_membership_role_for_org(
                                    settings,
                                    login,
                                    org_login=installed_login,
                                    account_type="Organization",
                                    installation_id=int(installation_id),
                                    db=db,
                                )
                                if live is not None and live[0]:
                                    verified_role = live[1] or "member"

                            if verified_role is not None:
                                gh_user = _upsert_gh_user_record(
                                    db,
                                    {
                                        "id": (
                                            int(user_gh_id)
                                            if isinstance(user_gh_id, int)
                                            else None
                                        ),
                                        "login": login,
                                        "name": cookie_user.get("name"),
                                        "avatar_url": cookie_user.get("avatar_url"),
                                    },
                                )
                                upsert_org_membership(
                                    db,
                                    org_id=installed_org_id,
                                    user_id=gh_user.id,
                                    role=verified_role,
                                )
                                db.commit()
                                ttl_seconds = max(300, settings.session_ttl_hours * 3600)
                                updated_session_token = sign_payload(
                                    {
                                        "login": login,
                                        "github_user_id": user_gh_id,
                                        "name": cookie_user.get("name"),
                                        "avatar_url": cookie_user.get("avatar_url"),
                                        "role": verified_role,
                                        "org": installed_login,
                                        "active_org_id": installed_org_id,
                                        "account_type": installed_account_type,
                                        "multi_org": True,
                                        "exp": int(time.time()) + ttl_seconds,
                                    },
                                    settings.session_secret,
                                )

                        configure_org_coordinator_schedule(installed_org_id, settings)
            except Exception as exc:
                logger.warning("Post-install callback lookup failed for %s: %s", installation_id, exc)
                db.rollback()
        if settings.deployment_mode == "saas":
            onboarding_step = 3 if norm_action == "update" else 2
            resp = RedirectResponse(url=f"/onboarding?step={onboarding_step}", status_code=302)
        else:
            next_step = "provider" if norm_action != "update" else "repos"
            resp = RedirectResponse(url=f"/setup?step={next_step}", status_code=302)

        if updated_session_token is not None:
            ttl_seconds = max(300, settings.session_ttl_hours * 3600)
            resp.set_cookie(
                key=SESSION_COOKIE,
                value=updated_session_token,
                max_age=ttl_seconds,
                httponly=True,
                secure=settings.cookie_secure,
                samesite="lax",
                path="/",
            )
        return resp

    @app.put("/api/setup/provider")
    def setup_configure_provider(
        body: SetupProviderRequest,
        request: Request,
        db: Session = Depends(get_db),
    ) -> dict[str, Any]:
        actor = _require_setup_access(request, db)
        org = resolve_request_org(request, db, settings)
        if org is None:
            org = get_or_create_default_org(db, settings)
        secret_kind = PROVIDER_SECRET_KINDS[body.provider]
        try:
            secret_row = set_org_secret(
                db,
                settings,
                org_id=org.id,
                secret_kind=secret_kind,
                plaintext=body.api_key,
                updated_by=actor,
            )
        except EncryptionKeyRequiredError as exc:
            raise HTTPException(status_code=503, detail=str(exc)) from exc
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc

        save_provider_override(db, body.provider, actor, org_id=org.id)
        if body.review_model is not None or body.fast_model is not None:
            save_model_overrides(
                db,
                review_model=body.review_model,
                fast_model=body.fast_model,
                provider=body.provider,
                actor=actor,
                org_id=org.id,
            )
        if not is_multi_org_strict(db, settings):
            save_provider_override(db, body.provider, actor)
            if body.review_model is not None or body.fast_model is not None:
                save_model_overrides(
                    db,
                    review_model=body.review_model,
                    fast_model=body.fast_model,
                    provider=body.provider,
                    actor=actor,
                )
        if body.monthly_budget_usd is not None:
            org.monthly_spend_cap_usd = float(body.monthly_budget_usd)
        db.commit()
        provider_state = list_org_configured_providers(db, settings, org_id=org.id)
        return {
            "ok": True,
            "provider": body.provider,
            "configured_providers": provider_state["configured_providers"],
            "masked_preview": secret_row.masked_preview,
        }

    @app.post("/api/setup/complete")
    def complete_setup_wizard(
        request: Request,
        db: Session = Depends(get_db),
    ) -> dict[str, Any]:
        _require_setup_access(request, db)
        org = resolve_request_org(request, db, settings)
        if org is None:
            org = get_or_create_default_org(db, settings)
        org.setup_complete = True
        db.commit()
        configure_org_coordinator_schedule(org.id, settings)
        return {"setup_complete": True, "org_id": org.id}

    @app.post("/api/onboarding/complete")
    def complete_onboarding_wizard(
        request: Request,
        db: Session = Depends(get_db),
    ) -> dict[str, Any]:
        """Finalize hosted cloud onboarding for the active org and arm scheduled maintenance."""
        actor = admin_actor_login(require_org_admin(request, settings, db=db))
        org = resolve_request_org(request, db, settings)
        if org is None:
            raise HTTPException(status_code=404, detail="No active workspace found.")
        was_complete = bool(org.setup_complete)
        org.setup_complete = True
        if not was_complete:
            record_audit_log(
                db,
                actor_login=actor,
                action="org.onboarding_completed",
                resource_type="org",
                resource_id=org.id,
                resource_label=org.github_login,
                before={"setup_complete": False},
                after={"setup_complete": True},
                org_id=org.id,
            )
        db.commit()
        schedule_armed = configure_org_coordinator_schedule(org.id, settings)
        return {
            "setup_complete": True,
            "org_id": org.id,
            "schedule_armed": schedule_armed,
        }

    @app.put("/api/settings/spend-caps")
    def update_org_spend_caps(
        body: OrgSpendCapsPatch,
        request: Request,
        db: Session = Depends(get_db),
    ) -> dict[str, Any]:
        """Update optional BYOK daily and monthly USD spend guardrails for the active workspace."""
        actor = admin_actor_login(require_org_admin(request, settings, db=db))
        org = resolve_request_org(request, db, settings)
        if org is None and settings.deployment_mode == "self_hosted":
            org = get_or_create_default_org(db, settings)
        if org is None:
            raise HTTPException(status_code=404, detail="No active workspace found.")
        before = {
            "daily_spend_cap_usd": org.daily_spend_cap_usd,
            "monthly_spend_cap_usd": org.monthly_spend_cap_usd,
        }
        if "daily_spend_cap_usd" in body.model_fields_set:
            org.daily_spend_cap_usd = (
                float(body.daily_spend_cap_usd)
                if body.daily_spend_cap_usd is not None and float(body.daily_spend_cap_usd) > 0
                else None
            )
        if "monthly_spend_cap_usd" in body.model_fields_set:
            org.monthly_spend_cap_usd = (
                float(body.monthly_spend_cap_usd)
                if body.monthly_spend_cap_usd is not None and float(body.monthly_spend_cap_usd) > 0
                else None
            )
        after = {
            "daily_spend_cap_usd": org.daily_spend_cap_usd,
            "monthly_spend_cap_usd": org.monthly_spend_cap_usd,
        }
        if before != after:
            record_audit_log(
                db,
                actor_login=actor,
                action="org.spend_caps_updated",
                resource_type="org",
                resource_id=org.id,
                resource_label=org.github_login,
                before=before,
                after=after,
                org_id=org.id,
            )
        db.commit()
        return {
            "org_id": org.id,
            "daily_spend_cap_usd": org.daily_spend_cap_usd,
            "monthly_spend_cap_usd": org.monthly_spend_cap_usd,
        }

    @app.post("/api/settings/org/sync-permissions")
    def sync_org_permissions_endpoint(
        request: Request,
        db: Session = Depends(get_db),
    ) -> dict[str, Any]:
        """Refresh the active workspace's GitHub App installation permissions from GitHub."""
        require_org_admin(request, settings, db=db)
        org = resolve_request_org(request, db, settings)
        if org is None and settings.deployment_mode == "self_hosted":
            org = get_or_create_default_org(db, settings)
        if org is None:
            raise HTTPException(status_code=404, detail="No active workspace found.")
        if org.installation_id is None or not has_configured_github_app(settings, db=db):
            caps = derive_installation_capabilities(org.installation_permissions)
            return {
                "org_id": org.id,
                "synced": False,
                "installation_permissions": org.installation_permissions or {},
                "capabilities": caps,
                "synced_at": (
                    org.installation_permissions_synced_at.isoformat()
                    if org.installation_permissions_synced_at
                    else None
                ),
            }
        org_id = org.id
        installation_id = int(org.installation_id)
        try:
            auth = get_github_app_auth(settings, db=db)
            # Release DB transaction before outbound GitHub API call.
            db.rollback()
            with httpx.Client(timeout=10.0) as client:
                inst_resp = client.get(
                    f"https://api.github.com/app/installations/{installation_id}",
                    headers=auth._app_headers(),
                )
                inst_resp.raise_for_status()
                inst_data = inst_resp.json()
        except httpx.HTTPStatusError as exc:
            logger.warning(
                "GitHub API returned HTTP %s while syncing installation %s permissions",
                exc.response.status_code,
                installation_id,
            )
            raise HTTPException(
                status_code=502,
                detail=(
                    f"GitHub returned HTTP {exc.response.status_code} while syncing "
                    "GitHub App installation permissions."
                ),
            ) from exc
        except Exception as exc:
            logger.warning(
                "Failed fetching GitHub App installation %s permissions: %s",
                installation_id,
                exc,
            )
            raise HTTPException(
                status_code=502,
                detail="Failed fetching GitHub App installation permissions from GitHub.",
            ) from exc

        org = db.get(Organization, org_id)
        if org is None:
            raise HTTPException(status_code=404, detail="No active workspace found.")
        update_org_installation_permissions(org, inst_data.get("permissions"))
        db.commit()
        caps = derive_installation_capabilities(org.installation_permissions)
        return {
            "org_id": org.id,
            "synced": True,
            "installation_permissions": org.installation_permissions or {},
            "capabilities": caps,
            "synced_at": (
                org.installation_permissions_synced_at.isoformat()
                if org.installation_permissions_synced_at
                else None
            ),
        }

    @app.get("/healthz")
    def healthz(db: Session = Depends(get_db)) -> dict[str, Any]:
        public_agy_enabled = bool(
            settings.agy_runtime_enabled and settings.deployment_mode != "saas"
        )
        try:
            effective_backend = (
                resolve_backend(db, settings, org_id=None)
                if settings.deployment_mode != "saas"
                else "gemini-api"
            )
            effective_review_model, effective_fast_model = resolve_models(db, settings)
            effective_provider = resolve_provider(db, settings)
        except Exception:  # database hiccups must not fail liveness; fall back to the env default
            effective_backend = settings.backend if public_agy_enabled else "gemini-api"
            effective_review_model = settings.review_model
            effective_fast_model = settings.fast_model
            effective_provider = settings.llm_provider
        if settings_override is None and settings.agy_runtime_enabled:
            with _AGY_CACHE_LOCK:
                cached_q = _AGY_QUOTA_CACHE.get(settings.agy_bin)
                needs_warm = (
                    cached_q is None
                    or (time.monotonic() - cached_q[0]) >= (_AGY_QUOTA_STALE_MAX_SECONDS / 2.0)
                )
            if needs_warm:
                _refresh_agy_quota_in_background(settings.agy_bin)
        return {
            "status": "ok",
            "version": CURRENT_VERSION,
            "backend": effective_backend,
            "default_backend": settings.backend if public_agy_enabled else "gemini-api",
            "provider": effective_provider,
            "auth_scope": settings.auth_scope,
            "auth_required": settings.auth_enabled,
            "review_model": effective_review_model,
            "fast_model": effective_fast_model,
            "agy_enabled": public_agy_enabled,
            "billing_enabled": settings.billing_enabled,
            "deployment_mode": settings.deployment_mode,
        }

    @app.get("/api/changelog")
    def get_changelog(refresh: bool = Query(default=False)) -> dict[str, Any]:
        return build_changelog_payload(settings, force_refresh=refresh)

    def _resolve_session_factory() -> sessionmaker[Session]:
        override = app.dependency_overrides.get(get_db)
        if override is None:
            return get_session_factory()
        db_gen = override()
        try:
            sess = next(db_gen)
            bind = sess.get_bind()
        finally:
            db_gen.close()
        return sessionmaker(bind=bind, autoflush=False, autocommit=False, expire_on_commit=False)

    @app.post("/webhooks/github")
    async def github_webhook(request: Request) -> dict[str, Any]:
        raw_body = await request.body()
        sig = request.headers.get("X-Hub-Signature-256")
        event = request.headers.get("X-GitHub-Event", "").strip()
        delivery_id = (request.headers.get("X-GitHub-Delivery") or "").strip() or None

        def _process_sync() -> dict[str, Any]:
            db_dep = app.dependency_overrides.get(get_db, get_db)
            db_gen = db_dep()
            db: Session | None = None
            try:
                db = next(db_gen)
                webhook_secret = resolve_effective_webhook_secret(settings, db=db)
                if not webhook_secret:
                    raise HTTPException(
                        status_code=503, detail="GITHUB_WEBHOOK_SECRET is not configured."
                    )
                if not verify_github_signature(raw_body, sig, webhook_secret):
                    raise HTTPException(status_code=401, detail="Invalid webhook signature.")
                if not event:
                    raise HTTPException(status_code=400, detail="Missing X-GitHub-Event header.")
                try:
                    payload = json.loads(raw_body.decode("utf-8"))
                except Exception as exc:
                    raise HTTPException(
                        status_code=400, detail="Invalid JSON webhook payload."
                    ) from exc
                if not isinstance(payload, dict):
                    raise HTTPException(
                        status_code=400, detail="Webhook payload must be a JSON object."
                    )

                inst_payload = payload.get("installation")
                inst_id = (
                    int(inst_payload["id"])
                    if isinstance(inst_payload, dict) and inst_payload.get("id") is not None
                    else None
                )
                repo_payload = payload.get("repository")
                webhook_repo_name = (
                    str(repo_payload.get("name") or repo_payload.get("full_name") or "").strip()
                    if isinstance(repo_payload, dict)
                    and event
                    not in (
                        "installation",
                        "installation_repositories",
                        "organization",
                        "member",
                        "membership",
                        "team",
                    )
                    else ""
                )
                webhook_repos = [webhook_repo_name] if webhook_repo_name else None
                gh_factory = (
                    (
                        lambda: create_github_client(
                            settings,
                            installation_id=inst_id,
                            repositories=webhook_repos,
                            db=db,
                            timeout=5.0,
                            max_retries=0,
                        )
                    )
                    if (has_configured_github_app(settings, db=db) or settings.github_token)
                    else None
                )
                result = handle_github_webhook(
                    db,
                    settings,
                    event,
                    payload,
                    gh_factory=gh_factory,
                    delivery_id=delivery_id,
                )
                db.commit()
                return result
            except Exception:
                if db is not None:
                    try:
                        db.rollback()
                    except Exception:
                        pass
                raise
            finally:
                db_gen.close()

        return await asyncio.to_thread(_process_sync)

    @app.post("/internal/jobs/run")
    async def internal_run_job(
        body: InternalJobRunRequest, request: Request
    ) -> Any:
        expected_secret = _resolve_internal_dispatch_secret(settings)
        if not expected_secret:
            raise HTTPException(status_code=404, detail="Internal job dispatch is disabled.")
        provided_secret = (request.headers.get("X-Bisect-Internal-Secret") or "").strip()
        if not provided_secret or not hmac.compare_digest(
            provided_secret.encode("utf-8"), expected_secret.encode("utf-8")
        ):
            raise HTTPException(status_code=401, detail="Invalid internal dispatch secret.")

        sf = _resolve_session_factory()

        def _claim_sync() -> dict[str, Any] | None:
            now = datetime.now(UTC)
            if body.job_type == "review":
                safe_stale_minutes = max(1, int(settings.worker_stale_lock_minutes))
                stale_cutoff = now - timedelta(minutes=safe_stale_minutes)
                max_runtime_cutoff = now - timedelta(
                    minutes=max(safe_stale_minutes, int(settings.worker_max_runtime_minutes))
                )
                max_attempts = max(1, int(settings.worker_max_attempts))
                with sf() as db:
                    job = db.get(ReviewJob, body.job_id)
                    if job is None:
                        raise HTTPException(status_code=404, detail="Review job not found.")
                    if job.status in ("completed", "failed", "superseded"):
                        return {
                            "status": job.status,
                            "job_type": "review",
                            "job_id": body.job_id,
                            "already_terminal": True,
                        }
                    stale_running_clause = and_(
                        ReviewJob.status == "running",
                        ReviewJob.locked_at.is_not(None),
                        or_(
                            func.coalesce(ReviewJob.heartbeat_at, ReviewJob.locked_at) < stale_cutoff,
                            ReviewJob.locked_at < max_runtime_cutoff,
                        ),
                    )
                    claimed = db.execute(
                        sql_update(ReviewJob)
                        .where(
                            ReviewJob.id == body.job_id,
                            or_(
                                ReviewJob.status == "queued",
                                and_(
                                    stale_running_clause,
                                    func.coalesce(ReviewJob.attempts, 0) < max_attempts,
                                ),
                            ),
                        )
                        .values(
                            status="running",
                            locked_at=now,
                            heartbeat_at=now,
                            next_attempt_at=None,
                            attempts=func.coalesce(ReviewJob.attempts, 0) + 1,
                        )
                    )
                    if claimed.rowcount != 1:
                        # If a stale running job already reached max_attempts, mark it
                        # failed atomically so its concurrency slot is freed cleanly.
                        expired = db.execute(
                            sql_update(ReviewJob)
                            .where(
                                ReviewJob.id == body.job_id,
                                stale_running_clause,
                                func.coalesce(ReviewJob.attempts, 0) >= max_attempts,
                            )
                            .values(
                                status="failed",
                                completed_at=now,
                                heartbeat_at=None,
                                next_attempt_at=None,
                                error_message="Worker lock expired after reaching max attempts.",
                            )
                        )
                        if expired.rowcount == 1:
                            db.commit()
                            return {
                                "status": "failed",
                                "job_type": "review",
                                "job_id": body.job_id,
                            }
                        db.rollback()
                        return {
                            "status": "already_claimed",
                            "job_type": "review",
                            "job_id": body.job_id,
                        }
                    db.commit()
                return None

            if body.job_type == "kb_refresh":
                with sf() as db:
                    kb_job = db.get(KbRefreshJob, body.job_id)
                    if kb_job is None:
                        raise HTTPException(status_code=404, detail="KB refresh job not found.")
                    if kb_job.status in ("completed", "failed"):
                        return {
                            "status": kb_job.status,
                            "job_type": "kb_refresh",
                            "job_id": body.job_id,
                            "already_terminal": True,
                        }
                    if kb_job.status != "queued":
                        return {
                            "status": "already_claimed",
                            "job_type": "kb_refresh",
                            "job_id": body.job_id,
                        }
                    claimed = db.execute(
                        sql_update(KbRefreshJob)
                        .where(KbRefreshJob.id == body.job_id, KbRefreshJob.status == "queued")
                        .values(status="running", started_at=now, error_message=None)
                    )
                    if claimed.rowcount != 1:
                        db.rollback()
                        return {
                            "status": "already_claimed",
                            "job_type": "kb_refresh",
                            "job_id": body.job_id,
                        }
                    db.commit()
                return None

            if body.job_type == "autofix":
                with sf() as db:
                    if reclaim_stale_autofix_jobs(db):
                        db.commit()
                    af_job = db.get(AuditAutofixJob, body.job_id)
                    if af_job is None:
                        raise HTTPException(status_code=404, detail="Autofix job not found.")
                    if af_job.status in ("merged", "closed", "failed", "needs_human", "ready_for_review"):
                        return {
                            "status": af_job.status,
                            "job_type": "autofix",
                            "job_id": body.job_id,
                            "already_terminal": True,
                        }
                    if af_job.status != "queued":
                        return {
                            "status": "already_claimed",
                            "job_type": "autofix",
                            "job_id": body.job_id,
                        }
                    claimed = db.execute(
                        sql_update(AuditAutofixJob)
                        .where(
                            AuditAutofixJob.id == body.job_id,
                            AuditAutofixJob.status == "queued",
                        )
                        .values(
                            status="running",
                            locked_at=now,
                            started_at=func.coalesce(AuditAutofixJob.started_at, now),
                            error_message=None,
                        )
                    )
                    if claimed.rowcount != 1:
                        db.rollback()
                        return {
                            "status": "already_claimed",
                            "job_type": "autofix",
                            "job_id": body.job_id,
                        }
                    db.commit()
                return None

            with sf() as db:
                audit_run = db.get(RepoAuditRun, body.job_id)
                if audit_run is None:
                    raise HTTPException(status_code=404, detail="Audit run not found.")
                if audit_run.status in ("completed", "failed"):
                    return {
                        "status": audit_run.status,
                        "job_type": "audit",
                        "job_id": body.job_id,
                        "already_terminal": True,
                    }
                if audit_run.status != "queued":
                    return {
                        "status": "already_claimed",
                        "job_type": "audit",
                        "job_id": body.job_id,
                    }
                claimed = db.execute(
                    sql_update(RepoAuditRun)
                    .where(RepoAuditRun.id == body.job_id, RepoAuditRun.status == "queued")
                    .values(status="running", started_at=now, error_message=None)
                )
                if claimed.rowcount != 1:
                    db.rollback()
                    return {
                        "status": "already_claimed",
                        "job_type": "audit",
                        "job_id": body.job_id,
                    }
                db.commit()
            return None

        def _execute_claimed_with_metering() -> dict[str, Any]:
            with metering_session_scope(sf), agy_egress_health_scope() as recycle_reasons:
                if body.job_type == "review":
                    final_status = process_review_job(sf, settings, body.job_id)
                    payload: dict[str, Any] = {
                        "status": final_status,
                        "job_type": "review",
                        "job_id": body.job_id,
                    }
                elif body.job_type == "kb_refresh":
                    res = process_kb_refresh_job(sf, settings, body.job_id)
                    payload = {
                        "status": str(res.get("status") or "completed"),
                        "job_type": "kb_refresh",
                        "job_id": body.job_id,
                        "result": res,
                    }
                elif body.job_type == "autofix":
                    final_status = process_autofix_job(sf, settings, body.job_id)
                    payload = {
                        "status": str(final_status or "completed"),
                        "job_type": "autofix",
                        "job_id": body.job_id,
                    }
                else:
                    res = process_audit_run_by_id(sf, settings, body.job_id)
                    payload = {
                        "status": str(res.get("status") or "completed"),
                        "job_type": "audit",
                        "job_id": body.job_id,
                        "result": res,
                    }
                if recycle_reasons:
                    payload["recycle_container"] = True
                    payload["recycle_reason"] = recycle_reasons[0]
                return payload

        immediate = await asyncio.to_thread(_claim_sync)
        if immediate is not None:
            return immediate

        accept_header = (request.headers.get("accept") or "").lower()
        if "application/x-ndjson" in accept_header:
            async def _ndjson_stream() -> AsyncIterator[bytes]:
                task = asyncio.create_task(asyncio.to_thread(_execute_claimed_with_metering))
                yield (
                    json.dumps(
                        {
                            "type": "started",
                            "job_type": body.job_type,
                            "job_id": body.job_id,
                        }
                    )
                    + "\n"
                ).encode("utf-8")
                while True:
                    done, _ = await asyncio.wait({task}, timeout=10.0)
                    if done:
                        break
                    yield (json.dumps({"type": "heartbeat"}) + "\n").encode("utf-8")
                try:
                    result = task.result()
                except Exception as exc:
                    logger.exception(
                        "Internal streaming job %s#%d failed", body.job_type, body.job_id
                    )
                    err_frame: dict[str, Any] = {
                        "type": "error",
                        "job_type": body.job_type,
                        "job_id": body.job_id,
                        "detail": str(exc)[:400],
                    }
                    if is_agy_location_unsupported_error(str(exc)):
                        err_frame["recycle_container"] = True
                        err_frame["recycle_reason"] = "location_unsupported"
                    yield (json.dumps(err_frame) + "\n").encode("utf-8")
                    return
                yield (json.dumps({"type": "result", **result}) + "\n").encode("utf-8")

            return StreamingResponse(_ndjson_stream(), media_type="application/x-ndjson")

        return await asyncio.to_thread(_execute_claimed_with_metering)

    @app.post("/internal/jobs/cron-tick")
    async def internal_cron_tick(request: Request) -> Any:
        expected_secret = _resolve_internal_dispatch_secret(settings)
        if not expected_secret:
            raise HTTPException(status_code=404, detail="Internal job dispatch is disabled.")
        provided_secret = (request.headers.get("X-Bisect-Internal-Secret") or "").strip()
        if not provided_secret or not hmac.compare_digest(
            provided_secret.encode("utf-8"), expected_secret.encode("utf-8")
        ):
            raise HTTPException(status_code=401, detail="Invalid internal dispatch secret.")

        sf = _resolve_session_factory()
        accept_header = (request.headers.get("accept") or "").lower()
        if "application/x-ndjson" in accept_header:
            async def _cron_ndjson_stream() -> AsyncIterator[bytes]:
                task = asyncio.create_task(asyncio.to_thread(run_cloudflare_cron_tick, sf, settings))
                yield (json.dumps({"type": "started"}) + "\n").encode("utf-8")
                while True:
                    done, _ = await asyncio.wait({task}, timeout=10.0)
                    if done:
                        break
                    yield (json.dumps({"type": "heartbeat"}) + "\n").encode("utf-8")
                try:
                    result = task.result()
                except Exception as exc:
                    logger.exception("Internal streaming cron-tick failed")
                    yield (
                        json.dumps({"type": "error", "detail": str(exc)[:400]}) + "\n"
                    ).encode("utf-8")
                    return
                yield (json.dumps({"type": "result", **result}) + "\n").encode("utf-8")

            return StreamingResponse(_cron_ndjson_stream(), media_type="application/x-ndjson")

        return await asyncio.to_thread(run_cloudflare_cron_tick, sf, settings)

    @app.post("/internal/jobs/enqueue-scheduled")
    async def internal_enqueue_scheduled(
        body: InternalEnqueueScheduledRequest,
        request: Request,
        db: Session = Depends(get_db),
    ) -> dict[str, Any]:
        expected_secret = _resolve_internal_dispatch_secret(settings)
        if not expected_secret:
            raise HTTPException(status_code=404, detail="Internal job dispatch is disabled.")
        provided_secret = (request.headers.get("X-Bisect-Internal-Secret") or "").strip()
        if not provided_secret or not hmac.compare_digest(
            provided_secret.encode("utf-8"), expected_secret.encode("utf-8")
        ):
            raise HTTPException(status_code=401, detail="Invalid internal dispatch secret.")

        org = db.get(Organization, body.org_id)
        if org is None:
            raise HTTPException(status_code=404, detail="Organization not found.")
        if (org.installation_status or "active") != "active":
            return {
                "org_id": org.id,
                "kind": body.kind,
                "enqueued_job_ids": [],
                "enqueued_jobs": [],
                "reclaimed_review_job_ids": [],
                "reclaimed_stale_jobs": 0,
                "skipped_reason": f"installation_{org.installation_status}",
            }

        entitled, deny_reason = check_org_saas_entitlement(
            db,
            org,
            settings,
            ignore_daily_pr_limit=True,
            ignore_concurrency_limit=True,
        )
        if not entitled:
            return {
                "org_id": org.id,
                "kind": body.kind,
                "enqueued_job_ids": [],
                "enqueued_jobs": [],
                "reclaimed_review_job_ids": [],
                "reclaimed_stale_jobs": 0,
                "skipped_reason": deny_reason,
            }

        now = datetime.now(UTC)
        max_scheduled_enqueues = 500
        # Sweep stale-locked SaaS ReviewJobs for this org on every scheduled tick so
        # crashed containers never leave orphaned running rows, leaked concurrency slots,
        # or stranded re-queued ReviewJobs (re-queued IDs are returned for Queue re-dispatch).
        reclaimed_review_job_ids, reclaimed_stale_jobs = reclaim_stale_job_ids(
            db,
            stale_lock_minutes=settings.worker_stale_lock_minutes,
            max_attempts=settings.worker_max_attempts,
            org_id=org.id,
            limit=max_scheduled_enqueues,
            max_runtime_minutes=settings.worker_max_runtime_minutes,
        )
        remaining_scheduled_budget = max(0, max_scheduled_enqueues - len(reclaimed_review_job_ids))
        enqueued_job_ids: list[int] = []
        if body.kind == "kb_refresh":
            recover_stale_kb_refresh_jobs(db)
            kb_cooldown = timedelta(hours=20)
            repos = db.scalars(
                select(Repo)
                .where(
                    Repo.org_id == org.id,
                    Repo.is_archived.is_(False),
                    Repo.kb_enabled.is_(True),
                )
                .order_by(Repo.id.asc())
            ).all()
            for repo in repos:
                if len(enqueued_job_ids) >= remaining_scheduled_budget:
                    break
                recent_kb = db.scalar(
                    select(KbRefreshJob)
                    .where(
                        KbRefreshJob.repo_id == repo.id,
                        KbRefreshJob.status.in_(("queued", "running", "completed")),
                    )
                    .order_by(
                        func.coalesce(
                            KbRefreshJob.completed_at,
                            KbRefreshJob.started_at,
                            KbRefreshJob.created_at,
                        ).desc(),
                        KbRefreshJob.id.desc(),
                    )
                    .limit(1)
                )
                is_due = True
                if recent_kb is not None:
                    if recent_kb.status in ("queued", "running"):
                        is_due = False
                    else:
                        ref_ts = (
                            recent_kb.completed_at
                            or recent_kb.started_at
                            or recent_kb.created_at
                        )
                        if ref_ts is not None:
                            ref_dt = (
                                ref_ts.astimezone(UTC)
                                if ref_ts.tzinfo is not None
                                else ref_ts.replace(tzinfo=UTC)
                            )
                            is_due = (now - ref_dt) >= kb_cooldown
                if is_due:
                    kb_job, created = enqueue_kb_refresh_job(
                        db, repo, mode="incremental", requested_by="scheduled"
                    )
                    if created:
                        enqueued_job_ids.append(kb_job.id)
        elif body.kind in ("security_audit", "test_audit"):
            audit_kind = (
                AUDIT_KIND_SECURITY if body.kind == "security_audit" else AUDIT_KIND_CI_TESTS
            )
            cadence_col = (
                Repo.security_audit_cadence
                if audit_kind == AUDIT_KIND_SECURITY
                else Repo.test_audit_cadence
            )
            repos = db.scalars(
                select(Repo)
                .where(
                    Repo.org_id == org.id,
                    Repo.is_archived.is_(False),
                    cadence_col.in_(("daily", "weekly")),
                )
                .order_by(Repo.id.asc())
            ).all()
            for repo in repos:
                if len(enqueued_job_ids) >= remaining_scheduled_budget:
                    break
                cadence = str(
                    repo.security_audit_cadence
                    if audit_kind == AUDIT_KIND_SECURITY
                    else repo.test_audit_cadence
                ).strip().lower()
                window = timedelta(hours=20) if cadence == "daily" else timedelta(days=6)
                last_completed = db.scalar(
                    select(RepoAuditRun.completed_at)
                    .where(
                        RepoAuditRun.repo_id == repo.id,
                        RepoAuditRun.audit_kind == audit_kind,
                        RepoAuditRun.status == "completed",
                        RepoAuditRun.completed_at.is_not(None),
                    )
                    .order_by(RepoAuditRun.completed_at.desc())
                    .limit(1)
                )
                is_due = True
                if last_completed is not None:
                    last_dt = (
                        last_completed.astimezone(UTC)
                        if last_completed.tzinfo is not None
                        else last_completed.replace(tzinfo=UTC)
                    )
                    is_due = (now - last_dt) >= window
                if is_due:
                    run_row, created = enqueue_audit_run(
                        db,
                        repo=repo,
                        audit_kind=audit_kind,
                        requested_by="scheduled",
                        trigger_type="scheduled",
                    )
                    if created:
                        enqueued_job_ids.append(run_row.id)
        else:
            # body.kind == "reconcile"
            lookback = now - timedelta(days=max(1, int(settings.finding_reconcile_lookback_days)))
            repos = db.scalars(
                select(Repo)
                .where(Repo.org_id == org.id, Repo.is_archived.is_(False))
                .order_by(Repo.id.asc())
            ).all()
            for repo in repos:
                if len(enqueued_job_ids) >= remaining_scheduled_budget:
                    break
                merged_prs = db.scalars(
                    select(PullRequest)
                    .where(
                        PullRequest.repo_id == repo.id,
                        PullRequest.state == "MERGED",
                        PullRequest.base_ref == repo.default_branch,
                        PullRequest.merged_at.is_not(None),
                        PullRequest.merged_at >= lookback,
                    )
                    .order_by(PullRequest.merged_at.desc())
                    .limit(25)
                ).all()
                for pr_row in merged_prs:
                    if len(enqueued_job_ids) >= remaining_scheduled_budget:
                        break
                    rec_job = enqueue_reconcile_merged_pr_job(
                        db, repo=repo, pr=pr_row, triggered_by="scheduled"
                    )
                    if rec_job is not None:
                        enqueued_job_ids.append(rec_job.id)

        scheduled_job_type = (
            "kb_refresh"
            if body.kind == "kb_refresh"
            else "audit"
            if body.kind in ("security_audit", "test_audit")
            else "review"
        )
        enqueued_jobs: list[dict[str, Any]] = []
        seen_enqueued: set[tuple[str, int]] = set()
        for jid in enqueued_job_ids:
            key = (scheduled_job_type, int(jid))
            if key not in seen_enqueued:
                seen_enqueued.add(key)
                enqueued_jobs.append({"job_type": scheduled_job_type, "job_id": int(jid)})
        for rid in reclaimed_review_job_ids:
            key = ("review", int(rid))
            if key not in seen_enqueued:
                seen_enqueued.add(key)
                enqueued_jobs.append({"job_type": "review", "job_id": int(rid)})

        db.commit()
        return {
            "org_id": org.id,
            "kind": body.kind,
            "enqueued_job_ids": enqueued_job_ids,
            "enqueued_jobs": enqueued_jobs,
            "reclaimed_review_job_ids": reclaimed_review_job_ids,
            "reclaimed_stale_jobs": reclaimed_stale_jobs,
        }

    # -----------------------------------------------------------------------
    # Stripe Billing ($5/seat/month BYOK) & Hosted SaaS Summary Endpoints
    # -----------------------------------------------------------------------

    @app.get("/api/billing/summary")
    def api_billing_summary(
        request: Request, db: Session = Depends(get_db)
    ) -> dict[str, Any]:
        org = resolve_request_org(request, db, settings)
        if org is None and settings.deployment_mode == "self_hosted":
            org = get_or_create_default_org(db, settings)
            db.commit()
        if org is None:
            raise HTTPException(status_code=404, detail="No active organization found.")
        return get_billing_summary(db, org, settings)

    @app.post("/api/billing/checkout")
    def api_billing_checkout(
        body: BillingCheckoutRequest,
        request: Request,
        db: Session = Depends(get_db),
    ) -> dict[str, str]:
        require_org_admin(request, settings, db=db)
        org = resolve_request_org(request, db, settings)
        if org is None:
            raise HTTPException(status_code=404, detail="No active organization found.")
        if settings.deployment_mode != "saas":
            raise HTTPException(
                status_code=400,
                detail="Stripe billing checkout is only enabled in hosted SaaS mode.",
            )
        if not settings.billing_enabled:
            raise HTTPException(
                status_code=400,
                detail="Bisect is running in free mode — paid billing checkout is disabled.",
            )
        if not is_stripe_configured(settings):
            raise HTTPException(
                status_code=400,
                detail="Stripe billing is not configured on this instance.",
            )
        # create_checkout_session extracts org fields, releases the DB transaction before
        # outbound Stripe HTTP I/O, and commits any newly created Stripe customer ID in its
        # own short transaction before creating the Checkout Session.
        try:
            res = create_checkout_session(
                db,
                org,
                seats=body.seats,
                success_url=body.success_url,
                cancel_url=body.cancel_url,
                settings=settings,
            )
        except StripeActiveSubscriptionConflictError as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc
        except StripeNotConfiguredError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        except StripeBillingError as exc:
            raise HTTPException(status_code=502, detail=str(exc)) from exc
        return res

    @app.post("/api/billing/portal")
    def api_billing_portal(
        body: BillingPortalRequest,
        request: Request,
        db: Session = Depends(get_db),
    ) -> dict[str, str]:
        require_org_admin(request, settings, db=db)
        org = resolve_request_org(request, db, settings)
        if org is None:
            raise HTTPException(status_code=404, detail="No active organization found.")
        if settings.deployment_mode != "saas":
            raise HTTPException(
                status_code=400,
                detail="Stripe billing portal is only enabled in hosted SaaS mode.",
            )
        if not settings.billing_enabled:
            raise HTTPException(
                status_code=400,
                detail="Bisect is running in free mode — Stripe billing portal is disabled.",
            )
        if not (settings.stripe_secret_key or "").strip():
            raise HTTPException(
                status_code=400,
                detail="Stripe billing is not configured on this instance.",
            )
        # create_portal_session extracts org.stripe_customer_id and releases the DB
        # transaction before making the outbound Stripe HTTP call.
        try:
            return create_portal_session(
                db,
                org,
                return_url=body.return_url,
                settings=settings,
            )
        except StripeNotConfiguredError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        except StripeBillingError as exc:
            raise HTTPException(status_code=502, detail=str(exc)) from exc

    # -----------------------------------------------------------------------
    # Cloudflare for SaaS Custom Domain Endpoints
    # -----------------------------------------------------------------------

    @app.get("/api/settings/domain")
    def api_get_custom_domain(
        request: Request, db: Session = Depends(get_db)
    ) -> dict[str, Any]:
        org = resolve_request_org(request, db, settings)
        if org is None and settings.deployment_mode == "self_hosted":
            org = get_or_create_default_org(db, settings)
            db.commit()
        if org is None:
            raise HTTPException(status_code=404, detail="No active organization found.")
        return get_org_domain_summary(org, settings)

    @app.put("/api/settings/domain")
    def api_set_custom_domain(
        body: CustomDomainUpdateRequest,
        request: Request,
        db: Session = Depends(get_db),
    ) -> dict[str, Any]:
        user = require_org_admin(request, settings, db=db)
        org = resolve_request_org(request, db, settings)
        if org is None:
            raise HTTPException(status_code=404, detail="No active organization found.")
        if settings.deployment_mode != "saas":
            raise HTTPException(
                status_code=400,
                detail="Custom domains are managed in hosted SaaS mode.",
            )
        actor = str((user or {}).get("login") or "admin")
        try:
            return set_org_custom_domain(
                db, org, body.domain, settings, actor_login=actor
            )
        except CustomDomainValidationError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        except CustomDomainNotConfiguredError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        except CustomDomainConflictError as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc
        except CustomDomainUpstreamError as exc:
            raise HTTPException(status_code=502, detail=str(exc)) from exc

    @app.post("/api/settings/domain/verify")
    def api_verify_custom_domain(
        request: Request, db: Session = Depends(get_db)
    ) -> dict[str, Any]:
        require_org_admin(request, settings, db=db)
        org = resolve_request_org(request, db, settings)
        if org is None:
            raise HTTPException(status_code=404, detail="No active organization found.")
        if settings.deployment_mode != "saas":
            raise HTTPException(
                status_code=400,
                detail="Custom domains are managed in hosted SaaS mode.",
            )
        try:
            return refresh_org_custom_domain(db, org, settings)
        except CustomDomainValidationError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        except CustomDomainNotConfiguredError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        except CustomDomainUpstreamError as exc:
            raise HTTPException(status_code=502, detail=str(exc)) from exc

    @app.delete("/api/settings/domain")
    def api_delete_custom_domain(
        request: Request, db: Session = Depends(get_db)
    ) -> dict[str, Any]:
        user = require_org_admin(request, settings, db=db)
        org = resolve_request_org(request, db, settings)
        if org is None:
            raise HTTPException(status_code=404, detail="No active organization found.")
        if settings.deployment_mode != "saas":
            raise HTTPException(
                status_code=400,
                detail="Custom domains are managed in hosted SaaS mode.",
            )
        actor = str((user or {}).get("login") or "admin")
        try:
            return delete_org_custom_domain(db, org, settings, actor_login=actor)
        except CustomDomainValidationError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        except CustomDomainNotConfiguredError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        except CustomDomainUpstreamError as exc:
            raise HTTPException(status_code=502, detail=str(exc)) from exc

    @app.post("/webhooks/stripe")
    async def stripe_webhook(request: Request) -> dict[str, Any]:
        raw_body = await request.body()
        sig_header = request.headers.get("Stripe-Signature") or ""

        def _process_stripe_sync() -> dict[str, Any]:
            db_dep = app.dependency_overrides.get(get_db, get_db)
            db_gen = db_dep()
            db: Session | None = None
            try:
                db = next(db_gen)
                result = handle_stripe_webhook(db, raw_body, sig_header, settings)
                db.commit()
                return result
            except StripeNotConfiguredError as exc:
                if db is not None:
                    db.rollback()
                raise HTTPException(status_code=503, detail=str(exc)) from exc
            except (StripeSignatureError, StripePayloadError) as exc:
                if db is not None:
                    db.rollback()
                raise HTTPException(status_code=400, detail=str(exc)) from exc
            except Exception:
                if db is not None:
                    try:
                        db.rollback()
                    except Exception:
                        pass
                raise
            finally:
                db_gen.close()

        return await asyncio.to_thread(_process_stripe_sync)

    @app.post("/webhooks/incidents/{provider}")
    async def incident_webhook(
        provider: str, request: Request, db: Session = Depends(get_db)
    ) -> dict[str, Any]:
        norm_provider = provider.strip().lower()
        if norm_provider not in VALID_INCIDENT_PROVIDERS:
            raise HTTPException(status_code=404, detail="Unsupported incident provider.")
        cfg = resolve_incident_config(db, settings)
        secret = cfg.sentry.secret if norm_provider == "sentry" else cfg.datadog.secret
        if not secret:
            raise HTTPException(
                status_code=503,
                detail=f"{norm_provider.capitalize()} webhook secret is not configured.",
            )
        raw_body = await request.body()
        sig_header = (
            request.headers.get("Sentry-Hook-Signature")
            if norm_provider == "sentry"
            else request.headers.get("X-Datadog-Signature")
        )
        if not verify_incident_signature(norm_provider, raw_body, sig_header, secret):
            raise HTTPException(status_code=401, detail="Invalid incident webhook signature.")
        try:
            payload = await request.json()
        except Exception as exc:
            raise HTTPException(status_code=400, detail="Invalid JSON incident payload.") from exc
        if not isinstance(payload, dict):
            raise HTTPException(status_code=400, detail="Incident payload must be a JSON object.")
        result = ingest_incident_event(db, settings, provider=norm_provider, payload=payload)
        db.commit()
        return result

    slack_event_dedupe_lock = threading.Lock()
    slack_seen_events: OrderedDict[str, float] = OrderedDict()
    slack_worker_sem = threading.Semaphore(4)

    @app.post("/webhooks/slack/events")
    async def slack_events_webhook(request: Request) -> dict[str, Any]:
        raw_body = await request.body()
        try:
            payload = json.loads(raw_body.decode("utf-8"))
        except Exception as exc:
            raise HTTPException(status_code=400, detail="Invalid JSON Slack payload.") from exc
        if not isinstance(payload, dict):
            raise HTTPException(status_code=400, detail="Slack payload must be a JSON object.")

        is_url_verification = payload.get("type") == "url_verification"
        slack_team_id = extract_slack_team_id(payload)
        db_dep = app.dependency_overrides.get(get_db, get_db)

        def _resolve_slack_binding() -> tuple[int | None, str | None, str | None, bool]:
            gen = db_dep()
            try:
                sess = next(gen)
                org_id_val, secret_val, reason_val = resolve_slack_event_binding(
                    sess,
                    settings,
                    team_id=slack_team_id,
                    allow_url_verification_fallback=is_url_verification,
                )
                strict_multi = is_multi_org_strict(sess, settings)
                return org_id_val, secret_val, reason_val, strict_multi
            finally:
                gen.close()

        bound_org_id, signing_secret, reject_reason, strict_multi = await run_in_threadpool(
            _resolve_slack_binding
        )
        if reject_reason is not None or not signing_secret:
            if reject_reason == "slack_signing_secret_unconfigured" or (
                reject_reason is None and not signing_secret
            ):
                raise HTTPException(
                    status_code=503, detail="BISECT_SLACK_SIGNING_SECRET is not configured."
                )
            raise HTTPException(
                status_code=403,
                detail="Slack workspace is not bound to an authorized Bisect organization.",
            )

        ts = request.headers.get("X-Slack-Request-Timestamp")
        sig = request.headers.get("X-Slack-Signature")
        if not verify_slack_signature(raw_body, ts, sig, signing_secret):
            raise HTTPException(status_code=401, detail="Invalid Slack signature.")
        if is_url_verification:
            return {"challenge": str(payload.get("challenge") or "")}
        if bound_org_id is None and strict_multi:
            raise HTTPException(
                status_code=403,
                detail="Slack workspace is not bound to an authorized Bisect organization.",
            )
        if request.headers.get("X-Slack-Retry-Num"):
            return {"ok": True, "ignored": "retry"}
        event_id = str(payload.get("event_id") or "").strip()
        if event_id:
            now_mono = time.monotonic()
            with slack_event_dedupe_lock:
                while slack_seen_events:
                    oldest_k, oldest_ts = next(iter(slack_seen_events.items()))
                    if now_mono - oldest_ts > 600.0 or len(slack_seen_events) >= 512:
                        slack_seen_events.pop(oldest_k, None)
                    else:
                        break
                if event_id in slack_seen_events:
                    return {"ok": True, "ignored": "duplicate"}
                slack_seen_events[event_id] = now_mono
        if payload.get("type") == "event_callback":
            event = payload.get("event")
            if not isinstance(event, dict):
                return {"ok": True, "ignored": "missing_event"}
            if event.get("bot_id") or event.get("subtype") == "bot_message":
                return {"ok": True, "ignored": "bot_message"}
            if event.get("type") == "app_mention":
                channel = str(event.get("channel") or "").strip()
                thread_ts = str(event.get("thread_ts") or event.get("ts") or "").strip()
                text = str(event.get("text") or "").strip()
                if channel and thread_ts:
                    if not slack_worker_sem.acquire(blocking=False):
                        return {"ok": True, "ignored": "busy"}
                    db_dep = app.dependency_overrides.get(get_db, get_db)

                    @contextmanager
                    def _session_ctx():
                        gen = db_dep()
                        try:
                            yield next(gen)
                        finally:
                            gen.close()

                    metering_sf = _resolve_session_factory()

                    def _bg_slack() -> None:
                        try:
                            with metering_session_scope(metering_sf):
                                handle_slack_app_mention(
                                    _session_ctx,
                                    settings,
                                    channel=channel,
                                    thread_ts=thread_ts,
                                    text=text,
                                    org_id=bound_org_id,
                                    team_id=slack_team_id,
                                )
                        except Exception:
                            logger.exception("Background Slack app_mention handler failed.")
                        finally:
                            slack_worker_sem.release()

                    try:
                        threading.Thread(
                            target=_bg_slack, name="bisect-slack-mention", daemon=True
                        ).start()
                    except Exception:
                        slack_worker_sem.release()
                        raise
                    return {"ok": True, "queued": True}
        return {"ok": True}

    @app.get("/api/jobs")
    def list_review_jobs(
        request: Request,
        status: str | None = None,
        limit: int = Query(default=50, ge=1, le=200),
        db: Session = Depends(get_db),
    ) -> dict[str, Any]:
        org_id = resolve_request_org_id(request, db, settings)
        stmt = select(ReviewJob, Repo.full_name).join(Repo, Repo.id == ReviewJob.repo_id)
        org_clause = org_id_filter_clause(Repo.org_id, org_id, db, settings)
        if org_clause is not None:
            stmt = stmt.where(org_clause)
        if status:
            stmt = stmt.where(ReviewJob.status == status)
        rows = db.execute(stmt.order_by(ReviewJob.created_at.desc(), ReviewJob.id.desc()).limit(limit)).all()
        return {
            "items": [
                {
                    "id": j.id,
                    "repository": repo_name,
                    "pr_number": j.pr_number,
                    "pr_url": github_pr_url(repo_name, j.pr_number),
                    "trigger_type": j.trigger_type,
                    "triggered_by": j.triggered_by,
                    "head_sha": j.head_sha,
                    "shadow_mode": j.shadow_mode,
                    "status": j.status,
                    "attempts": j.attempts,
                    "error_message": j.error_message,
                    "created_at": j.created_at.isoformat(),
                    "locked_at": j.locked_at.isoformat() if j.locked_at else None,
                    "completed_at": j.completed_at.isoformat() if j.completed_at else None,
                }
                for j, repo_name in rows
            ]
        }

    def _filter_cache_tuple(flt: AnalyticsFilters, *, explicit_range: bool) -> tuple[Any, ...]:
        end_key: Any = (
            flt.end_time.isoformat()
            if explicit_range
            else int(flt.end_time.timestamp() // 60)
        )
        return (
            flt.start_time.isoformat(),
            end_key,
            flt.time_zone,
            flt.granularity,
            tuple(sorted(flt.team_names)) if flt.team_names else (),
            tuple(sorted(flt.repository_names)) if flt.repository_names else (),
            tuple(sorted(flt.author_logins)) if flt.author_logins else (),
            flt.exclude_bots,
            flt.source,
        )

    @app.get("/api/analytics/filters")
    def analytics_filters(
        request: Request,
        response: Response,
        db: Session = Depends(get_db),
    ) -> dict[str, Any]:
        response.headers["Cache-Control"] = _ANALYTICS_CACHE_CONTROL
        org_id = resolve_request_org_id(request, db, settings)
        strict_multi = is_multi_org_strict(db, settings)
        epoch = analytics_cache.epoch_for(org_id)
        ckey = ("filters", epoch, org_id, strict_multi, _filters_db_watermark(db))
        cached = analytics_cache.get(ckey)
        if cached is not None:
            return cached
        payload = list_filter_options(db, org_id=org_id, strict_multi_org=strict_multi)
        analytics_cache.set(ckey, payload, expected_epoch=epoch, org_id=org_id)
        return payload

    @app.get("/api/analytics/overview")
    def analytics_overview(
        request: Request,
        response: Response,
        start_time: datetime | None = None,
        end_time: datetime | None = None,
        time_zone: str = "UTC",
        granularity: str = "auto",
        team: list[str] | None = Query(default=None),
        repo: list[str] | None = Query(default=None),
        author: list[str] | None = Query(default=None),
        exclude_bots: bool = True,
        source: Literal["all", "bisect", "greptile"] = "all",
        db: Session = Depends(get_db),
    ) -> dict[str, Any]:
        response.headers["Cache-Control"] = _ANALYTICS_CACHE_CONTROL
        org_id = resolve_request_org_id(request, db, settings)
        strict_multi = is_multi_org_strict(db, settings)
        flt = _build_filters(
            start_time,
            end_time,
            time_zone,
            granularity,
            team,
            repo,
            author,
            exclude_bots,
            source,
            org_id=org_id,
            strict_multi_org=strict_multi,
        )
        effective_backend = resolve_backend(db, settings, org_id=org_id)
        live_quota = (
            _live_parsed_agy_quota(settings.agy_bin, allow_cold_sync=False)[1]
            if effective_backend == "agy"
            else None
        )
        epoch = analytics_cache.epoch_for(org_id)
        ckey = (
            "overview",
            epoch,
            org_id,
            strict_multi,
            effective_backend,
            live_quota.get("captured_at") if isinstance(live_quota, dict) else None,
            _filter_cache_tuple(flt, explicit_range=start_time is not None),
            _analytics_db_watermark(db),
        )
        cached = analytics_cache.get(ckey)
        if cached is not None:
            return cached
        payload = get_analytics_overview(db, flt, live_agy_quota=live_quota)
        payload["backend"] = effective_backend
        payload["cli_quota_live"] = live_quota
        analytics_cache.set(ckey, payload, expected_epoch=epoch, org_id=org_id)
        return payload

    @app.get("/api/analytics/findings")
    def analytics_findings(
        request: Request,
        response: Response,
        start_time: datetime | None = None,
        end_time: datetime | None = None,
        time_zone: str = "UTC",
        team: list[str] | None = Query(default=None),
        repo: list[str] | None = Query(default=None),
        author: list[str] | None = Query(default=None),
        severity: list[str] | None = Query(default=None),
        status: list[str] | None = Query(default=None),
        pr_state: Literal["all", "open", "closed"] = "all",
        sort: Literal["newest", "oldest", "severity"] = "newest",
        security: bool = False,
        search: str | None = Query(default=None, max_length=200),
        exclude_bots: bool = True,
        source: Literal["all", "bisect", "greptile"] = "all",
        limit: int = Query(default=25, ge=1, le=100),
        offset: int = Query(default=0, ge=0, le=50_000),
        db: Session = Depends(get_db),
    ) -> dict[str, Any]:
        response.headers["Cache-Control"] = _ANALYTICS_CACHE_CONTROL
        org_id = resolve_request_org_id(request, db, settings)
        strict_multi = is_multi_org_strict(db, settings)
        flt = _build_filters(
            start_time,
            end_time,
            time_zone,
            "auto",
            team,
            repo,
            author,
            exclude_bots,
            source,
            org_id=org_id,
            strict_multi_org=strict_multi,
        )
        epoch = analytics_cache.epoch_for(org_id)
        ckey = (
            "findings",
            epoch,
            org_id,
            strict_multi,
            _filter_cache_tuple(flt, explicit_range=start_time is not None),
            tuple(sorted(severity)) if severity else (),
            security,
            tuple(sorted(status)) if status else (),
            pr_state,
            sort,
            (search or "").strip().lower(),
            limit,
            offset,
            _analytics_db_watermark(db),
        )
        cached = analytics_cache.get(ckey)
        if cached is not None:
            return cached
        payload = list_analytics_findings(
            db,
            flt,
            severities=severity,
            security_only=security,
            statuses=status,
            pr_state=pr_state,
            sort=sort,
            search=search,
            limit=limit,
            offset=offset,
        )
        analytics_cache.set(ckey, payload, expected_epoch=epoch, org_id=org_id)
        return payload

    @app.get("/api/analytics/users")
    def analytics_users(
        request: Request,
        response: Response,
        start_time: datetime | None = None,
        end_time: datetime | None = None,
        time_zone: str = "UTC",
        team: list[str] | None = Query(default=None),
        repo: list[str] | None = Query(default=None),
        role: Literal["all", "admin", "member", "external"] = "all",
        mcp: Literal["all", "connected", "unconnected"] = "all",
        exclude_bots: bool = True,
        source: Literal["all", "bisect", "greptile"] = "all",
        db: Session = Depends(get_db),
    ) -> dict[str, Any]:
        response.headers["Cache-Control"] = _ANALYTICS_CACHE_CONTROL
        org_id = resolve_request_org_id(request, db, settings)
        strict_multi = is_multi_org_strict(db, settings)
        flt = _build_filters(
            start_time,
            end_time,
            time_zone,
            "auto",
            team,
            repo,
            None,
            exclude_bots,
            source,
            org_id=org_id,
            strict_multi_org=strict_multi,
        )
        effective_backend = resolve_backend(db, settings, org_id=org_id)
        live_quota = (
            _live_parsed_agy_quota(settings.agy_bin, allow_cold_sync=False)[1]
            if effective_backend == "agy"
            else None
        )
        epoch = analytics_cache.epoch_for(org_id)
        ckey = (
            "users",
            epoch,
            org_id,
            strict_multi,
            effective_backend,
            live_quota.get("captured_at") if isinstance(live_quota, dict) else None,
            _filter_cache_tuple(flt, explicit_range=start_time is not None),
            role,
            mcp,
            _analytics_db_watermark(db),
        )
        cached = analytics_cache.get(ckey)
        if cached is not None:
            return cached
        users = list_user_analytics(
            db,
            flt,
            org_role=role,
            mcp_status=mcp,
            admin_teams=effective_admin_teams_for_org(db, settings, org_id=org_id),
            live_agy_quota=live_quota,
        )
        payload = {
            "backend": effective_backend,
            "cli_quota_live": live_quota,
            "total": len(users),
            "items": users,
        }
        analytics_cache.set(ckey, payload, expected_epoch=epoch, org_id=org_id)
        return payload

    @app.get("/api/analytics/users/{login}")
    def analytics_user_detail(
        login: str,
        request: Request,
        response: Response,
        start_time: datetime | None = None,
        end_time: datetime | None = None,
        time_zone: str = "UTC",
        team: list[str] | None = Query(default=None),
        repo: list[str] | None = Query(default=None),
        source: Literal["all", "bisect", "greptile"] = "all",
        db: Session = Depends(get_db),
    ) -> dict[str, Any]:
        response.headers["Cache-Control"] = _ANALYTICS_CACHE_CONTROL
        org_id = resolve_request_org_id(request, db, settings)
        strict_multi = is_multi_org_strict(db, settings)
        flt = _build_filters(
            start_time,
            end_time,
            time_zone,
            "auto",
            team,
            repo,
            [login],
            False,
            source,
            org_id=org_id,
            strict_multi_org=strict_multi,
        )
        effective_backend = resolve_backend(db, settings, org_id=org_id)
        live_quota = (
            _live_parsed_agy_quota(settings.agy_bin, allow_cold_sync=False)[1]
            if effective_backend == "agy"
            else None
        )
        epoch = analytics_cache.epoch_for(org_id)
        ckey = (
            "user_detail",
            epoch,
            org_id,
            strict_multi,
            effective_backend,
            live_quota.get("captured_at") if isinstance(live_quota, dict) else None,
            _filter_cache_tuple(flt, explicit_range=start_time is not None),
            _analytics_db_watermark(db),
        )
        cached = analytics_cache.get(ckey)
        if cached is not None:
            return cached
        rows = list_user_analytics(
            db,
            flt,
            admin_teams=effective_admin_teams_for_org(db, settings, org_id=org_id),
            live_agy_quota=live_quota,
        )
        if not rows:
            raise HTTPException(status_code=404, detail=f"No activity found for user {login!r}")
        recent_findings = list_analytics_findings(db, flt, limit=20, offset=0)["items"]
        payload = {"user": rows[0], "recent_findings": recent_findings}
        analytics_cache.set(ckey, payload, expected_epoch=epoch, org_id=org_id)
        return payload

    @app.get("/api/analytics/usage")
    def analytics_usage(
        request: Request,
        response: Response,
        start_time: datetime | None = None,
        end_time: datetime | None = None,
        time_zone: str = "UTC",
        granularity: str = "auto",
        team: list[str] | None = Query(default=None),
        repo: list[str] | None = Query(default=None),
        author: list[str] | None = Query(default=None),
        exclude_bots: bool = False,
        source: Literal["all", "bisect", "greptile"] = "all",
        include_agy_quota: bool = False,
        db: Session = Depends(get_db),
    ) -> dict[str, Any]:
        org_id = resolve_request_org_id(request, db, settings)
        strict_multi = is_multi_org_strict(db, settings)
        flt = _build_filters(
            start_time,
            end_time,
            time_zone,
            granularity,
            team,
            repo,
            author,
            exclude_bots,
            source,
            org_id=org_id,
            strict_multi_org=strict_multi,
        )
        usage_ctx = resolve_usage_context(db, settings, org_id=org_id)
        effective_backend = usage_ctx["backend"]
        eff_review_model = usage_ctx["review_model"]
        org_agy_local = bool(usage_ctx["org_agy_local"])
        daily_budget_usd = float(usage_ctx["daily_budget_usd"])
        monthly_budget_usd = float(usage_ctx["monthly_budget_usd"])
        raw_quota: dict[str, Any] | None = None
        parsed_quota: dict[str, Any] | None = None
        if org_agy_local and (include_agy_quota or effective_backend == "agy"):
            raw_quota, parsed_quota = _live_parsed_agy_quota(
                settings.agy_bin, refresh=include_agy_quota
            )
        epoch: tuple[int, int] | None = None
        if org_agy_local and include_agy_quota:
            response.headers["Cache-Control"] = "no-store"
            analytics_cache.invalidate(org_id=org_id)
            ckey = None
        else:
            response.headers["Cache-Control"] = _ANALYTICS_CACHE_CONTROL
            epoch = analytics_cache.epoch_for(org_id)
            ckey = (
                "usage",
                epoch,
                org_id,
                strict_multi,
                effective_backend,
                eff_review_model,
                daily_budget_usd,
                monthly_budget_usd,
                parsed_quota.get("captured_at") if isinstance(parsed_quota, dict) else None,
                _filter_cache_tuple(flt, explicit_range=start_time is not None),
                _analytics_db_watermark(db),
            )
            cached = analytics_cache.get(ckey)
            if cached is not None:
                return cached
        org_repo_ids: set[int] | None = None
        org_repo_names: set[str] | None = None
        if strict_multi:
            if org_id is not None:
                org_repo_map = get_cached_org_repo_map(
                    db, org_id=org_id, strict_multi_org=True
                )
                org_repo_ids = set(org_repo_map.keys())
                org_repo_names = {r.full_name.lower() for r in org_repo_map.values()}
            else:
                org_repo_ids = set()
                org_repo_names = set()
        payload = get_usage_analytics(
            db,
            flt,
            greptile_credit_usd=settings.greptile_credit_usd,
            daily_budget_usd=daily_budget_usd,
            monthly_budget_usd=monthly_budget_usd,
            max_cost_usd_per_run=settings.max_cost_usd_per_run,
            kb_refresh_enabled=settings.kb_refresh_enabled,
            kb_refresh_hour_utc=settings.kb_refresh_hour_utc,
            kb_model=eff_review_model,
            live_agy_quota=parsed_quota,
            org_repo_ids=org_repo_ids,
            org_repo_names=org_repo_names,
        )
        payload["backend"] = effective_backend
        payload["default_backend"] = settings.backend if org_agy_local else "gemini-api"
        payload["auth_scope"] = settings.auth_scope
        if raw_quota is not None:
            payload["agy_quota"] = raw_quota
        if ckey is not None:
            analytics_cache.set(ckey, payload, expected_epoch=epoch, org_id=org_id)
        return payload

    @app.get("/api/analytics/export", response_model=None)
    def analytics_export(
        request: Request,
        dataset: Literal["users", "findings", "runs", "kb"] = "users",
        fmt: Literal["csv", "json"] = "csv",
        start_time: datetime | None = None,
        end_time: datetime | None = None,
        time_zone: str = "UTC",
        team: list[str] | None = Query(default=None),
        repo: list[str] | None = Query(default=None),
        author: list[str] | None = Query(default=None),
        role: Literal["all", "admin", "member", "external"] = "all",
        mcp: Literal["all", "connected", "unconnected"] = "all",
        exclude_bots: bool = True,
        source: Literal["all", "bisect", "greptile"] = "all",
        pr_state: Literal["all", "open", "closed"] = "all",
        severity: list[str] | None = Query(default=None),
        security: bool = False,
        status: list[str] | None = Query(default=None),
        search: str | None = Query(default=None, max_length=200),
        db: Session = Depends(get_db),
    ) -> Any:
        org_id = resolve_request_org_id(request, db, settings)
        strict_multi = is_multi_org_strict(db, settings)
        flt = _build_filters(
            start_time,
            end_time,
            time_zone,
            "auto",
            team,
            repo,
            author,
            exclude_bots,
            source,
            org_id=org_id,
            strict_multi_org=strict_multi,
        )
        live_quota = (
            _live_parsed_agy_quota(settings.agy_bin, allow_cold_sync=False)[1]
            if resolve_backend(db, settings, org_id=org_id) == "agy"
            and dataset in ("users", "runs")
            else None
        )
        if dataset == "users":
            rows = list_user_analytics(
                db,
                flt,
                org_role=role,
                mcp_status=mcp,
                admin_teams=effective_admin_teams_for_org(db, settings, org_id=org_id),
                live_agy_quota=live_quota,
            )
        elif dataset == "runs":
            rows = list_cost_runs_export(db, flt, live_agy_quota=live_quota)
        elif dataset == "kb":
            eff_review_model, _ = resolve_models(db, settings, org_id=org_id)
            rows = list_kb_snapshots_export(db, flt, kb_model=eff_review_model)
        else:
            rows = list_analytics_findings(
                db,
                flt,
                severities=severity,
                security_only=security,
                statuses=status,
                pr_state=pr_state,
                search=search,
                limit=10_000,
                offset=0,
            )["items"]
        if fmt == "json":
            return {"dataset": dataset, "count": len(rows), "items": rows}
        buf = io.StringIO()
        if rows:
            flat_rows = [
                {
                    k: _sanitize_csv_cell(
                        v.get("label", "")
                        if k == "pr_merge_status" and isinstance(v, dict)
                        else v
                    )
                    for k, v in row.items()
                    if k != "repositories"
                }
                for row in rows
            ]
            fieldnames = list(flat_rows[0].keys())
            writer = csv.DictWriter(buf, fieldnames=fieldnames, extrasaction="ignore")
            writer.writeheader()
            writer.writerows(flat_rows)
        return PlainTextResponse(
            buf.getvalue(),
            media_type="text/csv",
            headers={"Content-Disposition": f'attachment; filename="bisect-{dataset}.csv"'},
        )

    @app.get("/api/pulls/inbox")
    def list_pulls_inbox(
        request: Request,
        state: PrStateFilter = "open",
        q: str | None = Query(default=None, max_length=500),
        repo: list[str] | None = Query(default=None),
        exclude_repo: list[str] | None = Query(default=None),
        author: list[str] | None = Query(default=None),
        exclude_author: list[str] | None = Query(default=None),
        review_requested_for: str | None = None,
        source: Literal["all", "bisect", "greptile"] = "all",
        merge_status: list[str] | None = Query(default=None),
        impact: list[str] | None = Query(default=None),
        confidence_op: ConfidenceOp | None = None,
        confidence_val: int | None = Query(default=None, ge=1, le=5),
        exclude_bots: bool = False,
        sort: InboxSort = "activity",
        sort_dir: SortDir = "desc",
        page: int = Query(default=1, ge=1, le=5_000),
        page_size: int = Query(default=20, ge=10, le=100),
        refresh_live: bool = False,
        include_facets: bool = True,
        include_recent_runs: bool = False,
        db: Session = Depends(get_db),
    ) -> dict[str, Any]:
        user = getattr(request.state, "user", None)
        current_login = str(user.get("login") or "").strip() if isinstance(user, dict) else None
        org_id = resolve_request_org_id(request, db, settings)
        strict_multi = is_multi_org_strict(db, settings)
        use_d1_cache = is_d1_session(db) and not refresh_live
        epoch: tuple[int, int] | None = None
        ckey: tuple[Any, ...] | None = None
        if use_d1_cache:
            epoch = analytics_cache.epoch_for(org_id)
            ckey = (
                "inbox",
                epoch,
                org_id,
                strict_multi,
                (current_login or "").lower(),
                state,
                q or "",
                tuple(repo or ()),
                tuple(exclude_repo or ()),
                tuple(author or ()),
                tuple(exclude_author or ()),
                review_requested_for or "",
                source,
                tuple(merge_status or ()),
                tuple(impact or ()),
                confidence_op,
                confidence_val,
                exclude_bots,
                sort,
                sort_dir,
                page,
                page_size,
                include_facets,
                include_recent_runs,
                _inbox_db_watermark(db),
            )
            cached = analytics_cache.get(ckey)
            if cached is not None:
                return {**cached, "server_time": datetime.now(UTC).isoformat()}

        single_repo = repo[0] if repo and len(repo) == 1 else None
        active_jobs_limit = 100

        # Batch 1 (1 D1 RTT): active review jobs + inbox state_counts/rows/facets + optional recent runs.
        plan = prepare_inbox_batch1(
            db,
            settings,
            state=state,
            q=q,
            repos=repo,
            exclude_repos=exclude_repo,
            authors=author,
            exclude_authors=exclude_author,
            review_requested_for=review_requested_for,
            current_user_login=current_login,
            source=source,
            merge_statuses=merge_status,
            impacts=impact,
            confidence_op=confidence_op,
            confidence_val=confidence_val,
            exclude_bots=exclude_bots,
            sort=sort,
            sort_dir=sort_dir,
            page=page,
            page_size=page_size,
            include_facets=include_facets,
            org_id=org_id,
        )

        b1_stmts: list[Any] = []
        idx_active_jobs: int | None = None
        active_overflow_counts_stmt: Any = None
        if source != "greptile":
            active_rows_stmt, active_overflow_counts_stmt = _build_active_review_jobs_queries(
                db,
                settings,
                repo=single_repo,
                pr=None,
                limit=active_jobs_limit,
                org_id=org_id,
            )
            idx_active_jobs = len(b1_stmts)
            b1_stmts.append(active_rows_stmt)

        inbox_b1_start = len(b1_stmts)
        b1_stmts.extend(plan.batch1_stmts)
        inbox_b1_end = len(b1_stmts)

        idx_recent_rows: int | None = None
        idx_recent_total: int | None = None
        if include_recent_runs:
            recent_stmt, recent_cnt_stmt = _build_pulls_items_queries(
                db,
                source=source,
                limit=12,
                offset=0,
                org_id=org_id,
                settings=settings,
            )
            idx_recent_rows = len(b1_stmts)
            b1_stmts.append(recent_stmt)
            idx_recent_total = len(b1_stmts)
            b1_stmts.append(recent_cnt_stmt)

        b1_res = execute_read_batch(db, b1_stmts)

        active_job_rows = (
            list(b1_res[idx_active_jobs].all()) if idx_active_jobs is not None else []
        )
        active_counts = {"running": 0, "queued": 0}
        need_active_overflow = (
            active_overflow_counts_stmt is not None and len(active_job_rows) >= active_jobs_limit
        )
        if not need_active_overflow:
            for j, _ in active_job_rows:
                if j.status in active_counts:
                    active_counts[j.status] += 1
        active_jobs_complete = not need_active_overflow

        stage = process_inbox_batch1(
            db,
            settings,
            plan,
            b1_res[inbox_b1_start:inbox_b1_end],
            refresh_live=refresh_live,
            include_active_jobs_in_hydration=not active_jobs_complete,
        )

        # Reuse PullRequest metadata already fetched in Batch 1 to skip redundant PR lookups in Batch 2.
        known_pr_by_id: dict[int, tuple[str, str]] = {}
        known_pr_by_pair: dict[tuple[int, int], tuple[str, str]] = {}
        known_active_pr_meta: dict[tuple[int, int], tuple[str, str, str]] = {}
        for pr_obj, _ in stage.rows_to_hydrate:
            t_str = pr_obj.title or ""
            u_str = pr_obj.url or ""
            a_str = pr_obj.author_login or ""
            known_pr_by_id[int(pr_obj.id)] = (t_str, u_str)
            known_pr_by_pair[(int(pr_obj.repo_id), int(pr_obj.number))] = (t_str, u_str)
            known_active_pr_meta[(int(pr_obj.repo_id), int(pr_obj.number))] = (t_str, u_str, a_str)

        recent_run_rows = (
            list(b1_res[idx_recent_rows].mappings().all())
            if idx_recent_rows is not None
            else []
        )
        recent_total_raw = (
            int(b1_res[idx_recent_total].scalar() or 0)
            if idx_recent_total is not None
            else 0
        )

        # Batch 2 (1 D1 RTT): active-job PR meta/overflow + inbox hydration + recent-run hydration.
        b2_stmts: list[Any] = []
        idx_b2_active_overflow: int | None = None
        if need_active_overflow and active_overflow_counts_stmt is not None:
            idx_b2_active_overflow = len(b2_stmts)
            b2_stmts.append(active_overflow_counts_stmt)

        active_job_pairs = {(j.repo_id, j.pr_number) for j, _ in active_job_rows}
        missing_active_pairs = sorted(active_job_pairs - set(known_active_pr_meta.keys()))
        b2_active_meta_start = len(b2_stmts)
        b2_stmts.extend(_build_active_jobs_pr_meta_stmts(missing_active_pairs))
        b2_active_meta_end = len(b2_stmts)

        b2_inbox_start = len(b2_stmts)
        b2_stmts.extend(stage.hydration_stmts)
        b2_inbox_end = len(b2_stmts)

        b2_recent_start = len(b2_stmts)
        recent_n_count_stmts = 0
        if include_recent_runs and recent_run_rows:
            recent_meta_stmts, recent_n_count_stmts, _ = _build_pulls_items_hydration_stmts(
                recent_run_rows,
                known_pr_by_id=known_pr_by_id,
                known_pr_by_pair=known_pr_by_pair,
            )
            b2_stmts.extend(recent_meta_stmts)
        b2_recent_end = len(b2_stmts)

        b2_res = execute_read_batch(db, b2_stmts) if b2_stmts else []

        if idx_b2_active_overflow is not None:
            for st, cnt in b2_res[idx_b2_active_overflow].all():
                if st in active_counts:
                    active_counts[st] = int(cnt or 0)
        for res_meta in b2_res[b2_active_meta_start:b2_active_meta_end]:
            for rid, num, title, url, author in res_meta.all():
                if (rid, num) in active_job_pairs:
                    known_active_pr_meta[(rid, num)] = (title or "", url or "", author or "")

        active_jobs, active_counts = _assemble_active_review_jobs(
            active_job_rows,
            settings=settings,
            counts=active_counts,
            pr_meta=known_active_pr_meta,
        )
        payload = finalize_inbox_batch2(
            db,
            settings,
            plan,
            stage,
            b2_res[b2_inbox_start:b2_inbox_end],
            preloaded_active_jobs=active_jobs if active_jobs_complete else None,
        )
        payload["active_jobs"] = active_jobs
        payload["active_counts"] = active_counts

        if include_recent_runs:
            org_agy_local = is_org_agy_allowed(
                db, settings, org_id=org_id, require_local_runtime=True
            )
            recent_runs = _assemble_pulls_items_rows(
                db,
                recent_run_rows,
                b2_res[b2_recent_start:b2_recent_end],
                recent_n_count_stmts,
                agy_bin=settings.agy_bin if org_agy_local else None,
                known_pr_by_id=known_pr_by_id,
                known_pr_by_pair=known_pr_by_pair,
            )
            runs_total = (
                len(recent_runs)
                if len(recent_runs) < 12
                else max(recent_total_raw, len(recent_runs))
            )
            payload["recent_runs"] = recent_runs
            payload["runs_total"] = runs_total

        payload["server_time"] = datetime.now(UTC).isoformat()
        if refresh_live:
            analytics_cache.invalidate(org_id=org_id)
        elif ckey is not None:
            analytics_cache.set(ckey, payload, expected_epoch=epoch, org_id=org_id)
        return payload

    @app.get("/api/pulls")
    def list_recent_reviews(
        request: Request,
        repo: str | None = None,
        pr: int | None = Query(default=None, ge=1),
        source: Literal["all", "bisect", "greptile"] = "all",
        sort_by: PullsRunsSortBy = "started_at",
        sort_dir: SortDir = "desc",
        limit: int = Query(default=30, ge=1, le=100),
        offset: int = Query(default=0, ge=0, le=50_000),
        include_total: bool = True,
        include_active_jobs: bool = True,
        db: Session = Depends(get_db),
    ) -> dict[str, Any]:
        org_id = resolve_request_org_id(request, db, settings)
        return _build_pulls_snapshot(
            db,
            settings,
            repo=repo,
            pr=pr,
            source=source,
            sort_by=sort_by,
            sort_dir=sort_dir,
            limit=limit,
            offset=offset,
            org_id=org_id,
            include_total=include_total,
            include_active_jobs=include_active_jobs,
        )

    @app.get("/api/pulls/stream")
    async def stream_pull_reviews(
        request: Request,
        repo: str | None = None,
        pr: int | None = Query(default=None, ge=1),
        source: Literal["all", "bisect", "greptile"] = "all",
        limit: int = Query(default=60, ge=1, le=100),
        offset: int = Query(default=0, ge=0),
    ) -> StreamingResponse:
        nonlocal active_sse_clients
        if active_sse_clients >= _PULLS_SSE_MAX_CONCURRENT:
            raise HTTPException(
                status_code=503,
                detail="Too many live review streams open; retry shortly.",
            )

        def _with_short_db(fn: Any) -> Any:
            db_dep = app.dependency_overrides.get(get_db, get_db)
            db_gen = db_dep()
            try:
                short_db = next(db_gen)
                return fn(short_db)
            finally:
                db_gen.close()

        def _init_stream_org(short_db: Session) -> tuple[int | None, bool]:
            resolved_org_id = resolve_request_org_id(request, short_db, settings)
            has_mem = False
            if resolved_org_id is not None:
                user_state = getattr(request.state, "user", None)
                login = (
                    str(user_state.get("login") or "").strip()
                    if isinstance(user_state, dict)
                    else ""
                )
                if login:
                    has_mem = (
                        get_user_org_membership(
                            short_db, user_login=login, org_id=resolved_org_id
                        )
                        is not None
                    )
            return resolved_org_id, has_mem

        stream_org_id, had_db_membership_at_start = await run_in_threadpool(
            lambda: _with_short_db(_init_stream_org)
        )

        def _verify_live_auth() -> bool:
            if not settings.auth_enabled:
                return True
            token_id = getattr(request.state, "mcp_token_id", None)
            if token_id is not None:
                def _check_token(short_db: Session) -> bool:
                    row = short_db.get(McpToken, token_id)
                    if row is None or row.revoked_at is not None:
                        return False
                    exp = row.expires_at
                    now_utc = datetime.now(UTC)
                    exp_utc = exp.replace(tzinfo=UTC) if exp.tzinfo is None else exp.astimezone(UTC)
                    if exp_utc <= now_utc:
                        return False
                    if stream_org_id is not None and (
                        had_db_membership_at_start or is_multi_org_strict(short_db, settings)
                    ):
                        if (
                            get_user_org_membership(
                                short_db, user_login=row.user_login, org_id=stream_org_id
                            )
                            is None
                        ):
                            return False
                    return True

                return bool(_with_short_db(_check_token))
            raw_user = get_session_user(request, settings)
            if raw_user is None:
                return False

            def _check_session(short_db: Session) -> bool:
                target_user = bind_user_to_org(
                    short_db,
                    settings,
                    raw_user,
                    stream_org_id,
                    require_membership=had_db_membership_at_start,
                )
                if target_user is None:
                    return False
                return (
                    resolve_effective_org_user(
                        settings, target_user, use_cache=True, db=short_db
                    )
                    is not None
                )

            return bool(_with_short_db(_check_session))

        def _load_fingerprint_and_snapshot(
            prev_fp: tuple[Any, ...] | None,
        ) -> tuple[tuple[Any, ...], dict[str, Any] | None]:
            def _query(short_db: Session) -> tuple[tuple[Any, ...], dict[str, Any] | None]:
                fp = _pulls_stream_fingerprint(
                    short_db, settings, repo=repo, pr=pr, source=source, org_id=stream_org_id
                )
                if prev_fp is not None and fp == prev_fp:
                    return fp, None
                snap = _build_pulls_snapshot(
                    short_db,
                    settings,
                    repo=repo,
                    pr=pr,
                    source=source,
                    limit=limit,
                    offset=offset,
                    org_id=stream_org_id,
                )
                return fp, snap

            return _with_short_db(_query)

        async def _wait_or_shutdown(timeout_s: float) -> bool:
            shutdown_ev: asyncio.Event | None = getattr(app.state, "shutdown_event", None)
            if shutdown_ev is None:
                await asyncio.sleep(timeout_s)
                return False
            if shutdown_ev.is_set():
                return True
            try:
                await asyncio.wait_for(shutdown_ev.wait(), timeout=timeout_s)
                return True
            except TimeoutError:
                return shutdown_ev.is_set()

        async def _event_stream() -> AsyncIterator[str]:
            nonlocal active_sse_clients
            if active_sse_clients >= _PULLS_SSE_MAX_CONCURRENT:
                return
            active_sse_clients += 1
            try:
                yield "retry: 3000\n\n"
                started = time.monotonic()
                last_emit = started
                last_auth_check = started
                last_fp: tuple[Any, ...] | None = None

                while True:
                    if await request.is_disconnected():
                        break
                    now = time.monotonic()
                    if now - started >= _PULLS_SSE_MAX_DURATION_SECONDS:
                        break
                    if (
                        settings.auth_enabled
                        and now - last_auth_check >= _PULLS_SSE_AUTH_RECHECK_SECONDS
                    ):
                        last_auth_check = now
                        try:
                            still_ok = await run_in_threadpool(_verify_live_auth)
                        except Exception:
                            logger.warning("Pulls SSE auth re-check failed; closing stream.", exc_info=True)
                            break
                        if not still_ok:
                            yield 'event: auth_expired\ndata: {"reason":"session_expired"}\n\n'
                            break

                    try:
                        fp, snap = await run_in_threadpool(_load_fingerprint_and_snapshot, last_fp)
                    except Exception:
                        logger.warning("Pulls SSE poll failed; keeping stream alive.", exc_info=True)
                        snap = None
                        fp = last_fp

                    if snap is not None:
                        last_fp = fp
                        last_emit = time.monotonic()
                        payload = json.dumps(snap, separators=(",", ":"))
                        yield f"event: snapshot\ndata: {payload}\n\n"
                    elif time.monotonic() - last_emit >= _PULLS_SSE_HEARTBEAT_SECONDS:
                        last_emit = time.monotonic()
                        yield ": keepalive\n\n"

                    has_active_jobs = bool(last_fp and last_fp[0])
                    sleep_s = (
                        _PULLS_SSE_POLL_SECONDS
                        if has_active_jobs
                        else _PULLS_SSE_POLL_SECONDS * _PULLS_SSE_IDLE_MULTIPLIER
                    )
                    if await _wait_or_shutdown(sleep_s):
                        break
            except asyncio.CancelledError:
                return
            finally:
                active_sse_clients = max(0, active_sse_clients - 1)

        return StreamingResponse(
            _event_stream(),
            media_type="text/event-stream",
            headers={
                "Cache-Control": "no-cache, no-transform",
                "Connection": "keep-alive",
                "X-Accel-Buffering": "no",
            },
        )

    def _eval_case_org_filter(db: Session, org_id: int | None) -> Any | None:
        """Return a SQLAlchemy clause restricting `EvalCase` to the active organization.

        - Multi-org / SaaS (`is_multi_org_strict`): requires an active `org_id` (403 if None)
          and matches only `EvalCase` rows whose `repo_full_name` belongs to `org_id`.
        - Single-org `self_hosted`: preserves legacy/synthetic eval cases while still excluding
          any case belonging to a repo explicitly owned by a different organization.
        """
        if is_multi_org_strict(db, settings):
            if org_id is None:
                raise HTTPException(
                    status_code=403,
                    detail="Active organization is required.",
                )
            return exists(
                select(1).where(
                    func.lower(Repo.full_name) == func.lower(EvalCase.repo_full_name),
                    Repo.org_id == org_id,
                )
            )
        if org_id is None:
            return None
        return ~exists(
            select(1).where(
                func.lower(Repo.full_name) == func.lower(EvalCase.repo_full_name),
                Repo.org_id.is_not(None),
                Repo.org_id != org_id,
            )
        )

    @app.get("/api/evals/vendors")
    def list_eval_vendors(request: Request, db: Session = Depends(get_db)) -> dict[str, Any]:
        """List supported PR review backtest vendors and auto-detected incumbents for this org."""
        from roe_bisect.backfill.vendors import detect_imported_vendors, list_vendor_specs

        org_id = resolve_request_org_id(request, db, settings)
        if is_multi_org_strict(db, settings) and org_id is None:
            raise HTTPException(status_code=403, detail="Active organization is required.")
        org_clause = org_id_filter_clause(Repo.org_id, org_id, db, settings)
        repo_filter = (
            and_(Repo.is_archived.is_(False), org_clause)
            if org_clause is not None
            else Repo.is_archived.is_(False)
        )
        detected = detect_imported_vendors(db, repo_filter=repo_filter)
        return {
            "supported": [spec.to_public_dict() for spec in list_vendor_specs()],
            "detected": detected,
        }

    @app.get("/api/evals/experiments")
    def list_eval_experiments(request: Request, db: Session = Depends(get_db)) -> dict[str, Any]:
        from roe_bisect.backfill.vendors import VENDOR_SPECS
        from roe_bisect.evals.report import DEFAULT_REVIEWS_PER_PR, resolve_baseline_vendor

        org_id = resolve_request_org_id(request, db, settings)
        eval_org_clause = _eval_case_org_filter(db, org_id)
        dialect_name = ""
        try:
            dialect_name = getattr(getattr(db.get_bind(), "dialect", None), "name", "") or ""
        except Exception:
            dialect_name = ""

        # Project scalar + JSON-key fields only — skips giant summary_markdown, pr_body,
        # prior_threads_json, ground_truth_json, and full findings_json arrays over D1.
        if dialect_name == "sqlite":
            findings_len_expr = sql_case(
                (
                    func.json_type(EvalRun.findings_json) == "array",
                    func.json_array_length(EvalRun.findings_json),
                ),
                else_=0,
            )
            stmt = (
                select(
                    EvalRun.experiment_name,
                    EvalRun.ablation,
                    EvalRun.model,
                    EvalRun.thinking_level,
                    EvalRun.recall_score,
                    EvalRun.false_positive_hits,
                    EvalRun.valid_anchor_rate,
                    EvalRun.prompt_tokens,
                    EvalRun.cached_tokens,
                    EvalRun.cost_usd,
                    EvalRun.latency_ms,
                    EvalRun.judge_cost_usd,
                    EvalRun.judge_result_json["extra_likely_real_bugs"].as_string(),
                    EvalRun.judge_result_json["candidate_vs_baseline"].as_string(),
                    findings_len_expr,
                    EvalCase.greptile_baseline_json["cost_usd"].as_string(),
                    EvalCase.greptile_baseline_json["latency_ms"].as_string(),
                    EvalCase.greptile_baseline_json["vendor"].as_string(),
                    EvalCase.greptile_baseline_json["vendor_label"].as_string(),
                    EvalCase.greptile_baseline_json["model"].as_string(),
                    EvalCase.greptile_baseline_json["total_rounds"].as_string(),
                    EvalRun.judge_result_json["_max_budget_usd"].as_string(),
                    EvalRun.judge_result_json["_budget_stopped"].as_string(),
                    EvalRun.judge_result_json["_budget_stop_reason"].as_string(),
                    EvalRun.judge_result_json["_cases_skipped_for_budget"].as_string(),
                )
                .join(EvalCase, EvalCase.id == EvalRun.case_id)
                .order_by(EvalRun.created_at.desc(), EvalRun.id.desc())
            )
        else:
            stmt = (
                select(
                    EvalRun.experiment_name,
                    EvalRun.ablation,
                    EvalRun.model,
                    EvalRun.thinking_level,
                    EvalRun.recall_score,
                    EvalRun.false_positive_hits,
                    EvalRun.valid_anchor_rate,
                    EvalRun.prompt_tokens,
                    EvalRun.cached_tokens,
                    EvalRun.cost_usd,
                    EvalRun.latency_ms,
                    EvalRun.judge_cost_usd,
                    EvalRun.judge_result_json,
                    EvalRun.findings_json,
                    EvalCase.greptile_baseline_json,
                )
                .join(EvalCase, EvalCase.id == EvalRun.case_id)
                .order_by(EvalRun.created_at.desc(), EvalRun.id.desc())
            )
        if eval_org_clause is not None:
            stmt = stmt.where(eval_org_clause)
        raw_rows = db.execute(stmt).all()

        default_greptile_cost = float(settings.greptile_credit_usd)
        grouped: dict[str, dict[str, Any]] = {}
        for row in raw_rows:
            exp_name = str(row[0])
            ablation = row[1]
            model_name = row[2]
            thinking_level = row[3]
            recall_score = row[4]
            fp_hits = int(row[5] or 0)
            anchor_rate = float(row[6] or 0.0)
            prompt_toks = int(row[7] or 0)
            cached_toks = int(row[8] or 0)
            cost_val = float(row[9] or 0.0)
            latency_val = int(row[10] or 0)
            judge_cost_val = float(row[11] or 0.0)
            if dialect_name == "sqlite":
                (
                    extra_bugs_raw,
                    verdict_raw,
                    f_len_raw,
                    g_cost_raw,
                    g_lat_raw,
                    v_raw,
                    v_label_raw,
                    b_model_raw,
                    rounds_raw,
                    max_bud_raw,
                    bud_stop_raw,
                    bud_reason_raw,
                    bud_skip_raw,
                ) = row[12:25]
                try:
                    extra_bugs = int(float(extra_bugs_raw)) if extra_bugs_raw is not None else 0
                except (TypeError, ValueError):
                    extra_bugs = 0
                verdict = str(verdict_raw) if verdict_raw is not None else None
                f_len = int(f_len_raw or 0)
                base_stub: dict[str, Any] = {
                    "vendor": v_raw,
                    "vendor_label": v_label_raw,
                    "model": b_model_raw,
                    "cost_usd": g_cost_raw,
                }
                v_id, v_label, g_cost = resolve_baseline_vendor(
                    base_stub, default_greptile_cost=default_greptile_cost
                )
                try:
                    g_lat_s = float(g_lat_raw) / 1000.0 if g_lat_raw is not None else None
                except (TypeError, ValueError):
                    g_lat_s = None
                try:
                    rounds_val = float(rounds_raw) if rounds_raw is not None else None
                except (TypeError, ValueError):
                    rounds_val = None
                try:
                    row_max_budget = float(max_bud_raw) if max_bud_raw is not None else None
                except (TypeError, ValueError):
                    row_max_budget = None
                row_budget_stopped = (
                    str(bud_stop_raw).strip().lower() in ("1", "true")
                    if bud_stop_raw is not None
                    else False
                )
                row_budget_reason = str(bud_reason_raw) if bud_reason_raw else None
                try:
                    row_budget_skipped = int(float(bud_skip_raw)) if bud_skip_raw is not None else 0
                except (TypeError, ValueError):
                    row_budget_skipped = 0
            else:
                judge_d = row[12] if isinstance(row[12], dict) else {}
                f_list = row[13] if isinstance(row[13], list) else []
                base_d = row[14] if isinstance(row[14], dict) else {}
                extra_bugs = int(judge_d.get("extra_likely_real_bugs") or 0)
                verdict = judge_d.get("candidate_vs_baseline")
                f_len = len(f_list)
                v_id, v_label, g_cost = resolve_baseline_vendor(
                    base_d, default_greptile_cost=default_greptile_cost
                )
                g_lat_raw = base_d.get("latency_ms")
                g_lat_s = float(g_lat_raw) / 1000.0 if g_lat_raw is not None else None
                rounds_raw = base_d.get("total_rounds")
                rounds_val = float(rounds_raw) if rounds_raw is not None else None
                row_max_budget = (
                    float(judge_d["_max_budget_usd"])
                    if judge_d.get("_max_budget_usd") is not None
                    else None
                )
                row_budget_stopped = bool(judge_d.get("_budget_stopped", False))
                row_budget_reason = judge_d.get("_budget_stop_reason")
                row_budget_skipped = int(judge_d.get("_cases_skipped_for_budget") or 0)

            agg = grouped.setdefault(
                exp_name,
                {
                    "experiment_name": exp_name,
                    "ablation": ablation,
                    "model": model_name,
                    "thinking_level": thinking_level,
                    "cases": 0,
                    "recall_sum": 0.0,
                    "recall_cnt": 0,
                    "fp_hits": 0,
                    "extra_real_bugs": 0,
                    "judge_wins": 0,
                    "judge_ties": 0,
                    "judge_losses": 0,
                    "findings_sum": 0,
                    "anchor_sum": 0.0,
                    "cache_sum": 0.0,
                    "cache_cnt": 0,
                    "cost_sum": 0.0,
                    "judge_cost_sum": 0.0,
                    "g_cost_sum": 0.0,
                    "lat_sum": 0.0,
                    "g_lat_sum": 0.0,
                    "g_lat_cnt": 0,
                    "rounds_sum": 0.0,
                    "rounds_cnt": 0,
                    "vendors": {},
                    "vendor_labels": {},
                    "budget_captured": False,
                    "max_budget_usd": None,
                    "budget_stopped": False,
                    "budget_stop_reason": None,
                    "cases_skipped_for_budget": 0,
                },
            )
            agg["cases"] += 1
            agg["vendors"][v_id] = agg["vendors"].get(v_id, 0) + 1
            agg["vendor_labels"][v_id] = v_label
            if not agg["budget_captured"]:
                agg["budget_captured"] = True
                agg["max_budget_usd"] = row_max_budget
                agg["budget_stopped"] = row_budget_stopped
                agg["budget_stop_reason"] = row_budget_reason
                agg["cases_skipped_for_budget"] = row_budget_skipped
            if recall_score is not None:
                agg["recall_sum"] += float(recall_score)
                agg["recall_cnt"] += 1
            agg["fp_hits"] += fp_hits
            agg["extra_real_bugs"] += extra_bugs
            if verdict == "candidate":
                agg["judge_wins"] += 1
            elif verdict == "tie":
                agg["judge_ties"] += 1
            elif verdict == "baseline":
                agg["judge_losses"] += 1
            agg["findings_sum"] += f_len
            agg["anchor_sum"] += anchor_rate
            if prompt_toks > 0:
                agg["cache_sum"] += (cached_toks / prompt_toks) * 100.0
                agg["cache_cnt"] += 1
            agg["cost_sum"] += cost_val
            agg["judge_cost_sum"] += judge_cost_val
            agg["g_cost_sum"] += g_cost
            agg["lat_sum"] += latency_val
            if g_lat_s is not None:
                agg["g_lat_sum"] += g_lat_s
                agg["g_lat_cnt"] += 1
            if rounds_val is not None and rounds_val > 0:
                agg["rounds_sum"] += rounds_val
                agg["rounds_cnt"] += 1

        items = []
        for agg in grouped.values():
            n = agg["cases"]
            vendor_map: dict[str, int] = agg["vendors"]
            if len(vendor_map) == 1:
                inc_vendor = next(iter(vendor_map.keys()))
                inc_label = agg["vendor_labels"][inc_vendor]
            elif len(vendor_map) > 1:
                inc_vendor = "mixed"
                ordered_v = sorted(vendor_map.keys(), key=lambda k: (-vendor_map[k], k))
                inc_label = " + ".join(agg["vendor_labels"][k] for k in ordered_v)
            else:
                inc_vendor = "greptile"
                inc_label = VENDOR_SPECS["greptile"].display_name

            avg_cost = agg["cost_sum"] / n if n > 0 else 0.0
            avg_inc_cost = agg["g_cost_sum"] / n if n > 0 else None
            avg_inc_lat = (
                round(agg["g_lat_sum"] / agg["g_lat_cnt"], 1) if agg["g_lat_cnt"] > 0 else None
            )
            avg_rounds = (
                agg["rounds_sum"] / agg["rounds_cnt"]
                if agg["rounds_cnt"] > 0
                else DEFAULT_REVIEWS_PER_PR
            )
            savings_per_pr = (
                round((avg_inc_cost - avg_cost) * avg_rounds, 2)
                if avg_inc_cost is not None
                else None
            )
            savings_pct = (
                round(((avg_inc_cost - avg_cost) / avg_inc_cost) * 100.0, 1)
                if avg_inc_cost is not None and avg_inc_cost > 0
                else None
            )
            total_review_cost = round(agg["cost_sum"], 4)
            total_judge_cost = round(agg["judge_cost_sum"], 4)
            total_spend = round(total_review_cost + total_judge_cost, 4)

            items.append(
                {
                    "experiment_name": agg["experiment_name"],
                    "ablation": agg["ablation"],
                    "model": agg["model"],
                    "thinking_level": agg["thinking_level"],
                    "incumbent_vendor": inc_vendor,
                    "incumbent_vendor_label": inc_label,
                    "cases": n,
                    "avg_recall": round(agg["recall_sum"] / agg["recall_cnt"], 4)
                    if agg["recall_cnt"] > 0
                    else None,
                    "false_positive_hits": agg["fp_hits"],
                    "extra_real_bugs": agg["extra_real_bugs"],
                    "judge_wins": agg["judge_wins"],
                    "judge_ties": agg["judge_ties"],
                    "judge_losses": agg["judge_losses"],
                    "avg_findings": round(agg["findings_sum"] / n, 2),
                    "avg_anchor_rate": round(agg["anchor_sum"] / n, 4),
                    "avg_cache_hit_pct": round(agg["cache_sum"] / agg["cache_cnt"], 1)
                    if agg["cache_cnt"] > 0
                    else None,
                    "avg_cost_usd": round(avg_cost, 4),
                    "total_cost_usd": total_review_cost,
                    "total_judge_cost_usd": total_judge_cost,
                    "total_spend_usd": total_spend,
                    "avg_greptile_cost_usd": round(avg_inc_cost, 4) if avg_inc_cost is not None else None,
                    "avg_incumbent_cost_usd": round(avg_inc_cost, 4) if avg_inc_cost is not None else None,
                    "avg_latency_s": round(agg["lat_sum"] / n / 1000.0, 2),
                    "avg_greptile_latency_s": avg_inc_lat,
                    "avg_incumbent_latency_s": avg_inc_lat,
                    "max_budget_usd": agg["max_budget_usd"],
                    "budget_stopped": agg["budget_stopped"],
                    "budget_stop_reason": agg["budget_stop_reason"],
                    "cases_skipped_for_budget": agg["cases_skipped_for_budget"],
                    "estimated_savings_per_pr_usd": savings_per_pr,
                    "estimated_savings_pct": savings_pct,
                }
            )
        return {"items": items}

    @app.get("/api/evals/experiments/{experiment_name}/report")
    def get_eval_experiment_report(
        experiment_name: str,
        request: Request,
        monthly_prs: int = Query(default=100, ge=1, le=100_000),
        team_size: int = Query(default=10, ge=1, le=50_000),
        reviews_per_pr: float | None = Query(default=None, gt=0.0, le=50.0),
        incumbent_pricing_model: Literal["auto", "per_review", "per_seat", "custom"] = "auto",
        incumbent_cost_per_review_usd: float | None = Query(default=None, ge=0.0, le=1000.0),
        incumbent_seat_usd_monthly: float | None = Query(default=None, ge=0.0, le=10_000.0),
        include_bisect_platform_fee: bool = True,
        include_markdown: bool = True,
        db: Session = Depends(get_db),
    ) -> dict[str, Any]:
        """Return end-of-run Bisect vs. incumbent quality, latency, budget, and ROI savings report."""
        from roe_bisect.evals.report import (
            RoiAssumptions,
            build_experiment_summary_report,
            render_backtest_report_markdown,
        )

        org_id = resolve_request_org_id(request, db, settings)
        eval_org_clause = _eval_case_org_filter(db, org_id)
        stmt = (
            select(EvalRun, EvalCase)
            .join(EvalCase, EvalCase.id == EvalRun.case_id)
            .options(
                defer(EvalRun.summary_markdown),
                defer(EvalCase.pr_body),
                defer(EvalCase.prior_threads_json),
            )
            .where(EvalRun.experiment_name == experiment_name)
            .order_by(EvalRun.id.asc())
        )
        if eval_org_clause is not None:
            stmt = stmt.where(eval_org_clause)
        rows = list(db.execute(stmt).all())
        if not rows:
            raise HTTPException(status_code=404, detail="Experiment not found")

        vote_stmt = (
            select(EvalVote)
            .join(EvalRun, EvalRun.id == EvalVote.eval_run_id)
            .join(EvalCase, EvalCase.id == EvalRun.case_id)
            .where(EvalRun.experiment_name == experiment_name)
        )
        if eval_org_clause is not None:
            vote_stmt = vote_stmt.where(eval_org_clause)
        votes = list(db.scalars(vote_stmt).all())
        report = build_experiment_summary_report(
            experiment_name=experiment_name,
            runs_with_cases=[(run, case) for run, case in rows],
            votes=votes,
            assumptions=RoiAssumptions(
                monthly_prs=monthly_prs,
                team_size=team_size,
                reviews_per_pr=reviews_per_pr,
                pricing_model=incumbent_pricing_model,
                incumbent_cost_per_review_usd=incumbent_cost_per_review_usd,
                incumbent_seat_usd_monthly=incumbent_seat_usd_monthly,
                include_bisect_platform_fee=include_bisect_platform_fee,
            ),
            backend=settings.backend,
            default_greptile_cost=float(settings.greptile_credit_usd),
        )
        payload = report.to_dict()
        if include_markdown:
            payload["markdown"] = render_backtest_report_markdown(report)
        return payload

    @app.get("/api/evals/experiments/{experiment_name}/cases")
    def list_eval_experiment_cases(
        experiment_name: str,
        request: Request,
        verdict: Literal["all", "candidate", "tie", "baseline"] = "all",
        limit: int | None = Query(default=None, ge=1, le=100),
        offset: int = Query(default=0, ge=0, le=50_000),
        db: Session = Depends(get_db),
    ) -> dict[str, Any]:
        """Return unblinded side-by-side Bisect vs. incumbent findings and judge rationale."""
        from roe_bisect.evals.report import resolve_baseline_vendor

        org_id = resolve_request_org_id(request, db, settings)
        eval_org_clause = _eval_case_org_filter(db, org_id)
        stmt = (
            select(EvalRun, EvalCase)
            .join(EvalCase, EvalCase.id == EvalRun.case_id)
            .options(
                defer(EvalCase.pr_body),
                defer(EvalCase.prior_threads_json),
            )
            .where(EvalRun.experiment_name == experiment_name)
        )
        if eval_org_clause is not None:
            stmt = stmt.where(eval_org_clause)
        if verdict != "all":
            stmt = stmt.where(EvalRun.judge_result_json["candidate_vs_baseline"].as_string() == verdict)
        total = int(
            db.scalar(select(func.count()).select_from(stmt.with_only_columns(EvalRun.id).subquery()))
            or 0
        )
        ordered_stmt = stmt.order_by(EvalCase.id.asc(), EvalRun.id.desc())
        if offset > 0:
            ordered_stmt = ordered_stmt.offset(offset)
        if limit is not None:
            ordered_stmt = ordered_stmt.limit(limit)
        rows = db.execute(ordered_stmt).all() if total > offset else []
        items = []
        for run, case in rows:
            baseline = case.greptile_baseline_json or {}
            judge = run.judge_result_json or {}
            v_id, v_label, inc_cost = resolve_baseline_vendor(
                baseline, default_greptile_cost=float(settings.greptile_credit_usd)
            )
            inc_lat = (
                round(float(baseline["latency_ms"]) / 1000.0, 1)
                if baseline.get("latency_ms") is not None
                else None
            )
            inc_findings = baseline.get("findings") or []
            inc_model = baseline.get("model") or ("greptile-base" if v_id == "greptile" else v_id)
            cache_pct = (
                round((run.cached_tokens / run.prompt_tokens) * 100.0, 1)
                if run.prompt_tokens > 0
                else None
            )
            items.append(
                {
                    "eval_run_id": run.id,
                    "case_id": case.id,
                    "bucket": case.bucket,
                    "repository": case.repo_full_name,
                    "pr_number": case.pr_number,
                    "pr_title": case.pr_title,
                    "pr_url": f"https://github.com/{case.repo_full_name}/pull/{case.pr_number}",
                    "head_sha": case.head_sha,
                    "trigger_hint": case.trigger_hint,
                    "incumbent_vendor": v_id,
                    "incumbent_vendor_label": v_label,
                    "incumbent_bot_login": baseline.get("bot_login"),
                    "confidence_score": run.confidence_score,
                    "greptile_confidence_score": baseline.get("confidence_score"),
                    "incumbent_confidence_score": baseline.get("confidence_score"),
                    "recall_score": run.recall_score,
                    "false_positive_hits": run.false_positive_hits,
                    "valid_anchor_rate": run.valid_anchor_rate,
                    "cache_hit_pct": cache_pct,
                    "cost_usd": run.cost_usd,
                    "judge_cost_usd": run.judge_cost_usd,
                    "latency_s": round(run.latency_ms / 1000.0, 1),
                    "greptile_cost_usd": inc_cost,
                    "incumbent_cost_usd": inc_cost,
                    "greptile_model": inc_model,
                    "incumbent_model": inc_model,
                    "greptile_total_rounds": baseline.get("total_rounds"),
                    "incumbent_total_rounds": baseline.get("total_rounds"),
                    "greptile_latency_s": inc_lat,
                    "incumbent_latency_s": inc_lat,
                    "model": run.model,
                    "thinking_level": run.thinking_level,
                    "kb_docs_loaded": judge.get("_kb_docs_loaded") or [],
                    "stacked_prs": judge.get("_stacked_prs") or [],
                    "dropped_findings": judge.get("_dropped_findings") or [],
                    "bisect_summary": run.summary_markdown,
                    "bisect_findings": run.findings_json or [],
                    "greptile_findings": inc_findings,
                    "incumbent_findings": inc_findings,
                    "ground_truth": case.ground_truth_json or [],
                    "judge_verdict": judge.get("candidate_vs_baseline"),
                    "judge_summary": judge.get("summary"),
                    "extra_likely_real_bugs": judge.get("extra_likely_real_bugs", 0),
                    "extra_likely_noise": judge.get("extra_likely_noise", 0),
                    "judge_matches": judge.get("matches") or [],
                }
            )
        return {
            "experiment_name": experiment_name,
            "total": total,
            "limit": limit if limit is not None else len(items),
            "offset": offset,
            "has_more": offset + len(items) < total,
            "items": items,
        }

    @app.get("/api/evals/blind/{experiment_name}")
    def get_blind_bakeoff(
        experiment_name: str,
        request: Request,
        voter_login: str = Query(..., min_length=1, max_length=128),
        limit: int | None = Query(default=None, ge=1, le=100),
        offset: int = Query(default=0, ge=0, le=50_000),
        db: Session = Depends(get_db),
    ) -> dict[str, Any]:
        """Return anonymized Review A vs. Review B pairs deterministically shuffled per voter."""
        org_id = resolve_request_org_id(request, db, settings)
        eval_org_clause = _eval_case_org_filter(db, org_id)
        session_user = getattr(request.state, "user", None)
        if session_user and session_user.get("login"):
            voter_login = str(session_user["login"])
        stmt = (
            select(EvalRun, EvalCase)
            .join(EvalCase, EvalCase.id == EvalRun.case_id)
            .options(
                defer(EvalRun.summary_markdown),
                defer(EvalRun.judge_result_json),
                defer(EvalCase.pr_body),
                defer(EvalCase.prior_threads_json),
                defer(EvalCase.ground_truth_json),
            )
            .where(EvalRun.experiment_name == experiment_name)
        )
        if eval_org_clause is not None:
            stmt = stmt.where(eval_org_clause)
        total = int(
            db.scalar(select(func.count()).select_from(stmt.with_only_columns(EvalRun.id).subquery()))
            or 0
        )
        ordered_stmt = stmt.order_by(EvalCase.id)
        if offset > 0:
            ordered_stmt = ordered_stmt.offset(offset)
        if limit is not None:
            ordered_stmt = ordered_stmt.limit(limit)
        rows = db.execute(ordered_stmt).all() if total > offset else []
        run_ids = [run.id for run, _ in rows]
        voted = (
            {
                v.eval_run_id: v
                for v in db.scalars(
                    select(EvalVote).where(
                        EvalVote.voter_login == voter_login,
                        EvalVote.eval_run_id.in_(run_ids),
                    )
                ).all()
            }
            if run_ids
            else {}
        )
        pairs = []
        for run, case in rows:
            side = _bisect_side_for(run.id, voter_login)
            from roe_bisect.evals.judge import sanitize_finding_for_judge

            bisect_clean = [
                {k: clean[k] for k in ("path", "start_line", "severity", "title", "body")}
                for i, f in enumerate(run.findings_json or [])
                if (clean := sanitize_finding_for_judge(f, index=i))
            ]
            baseline_clean = [
                {k: clean[k] for k in ("path", "start_line", "severity", "title", "body")}
                for i, f in enumerate((case.greptile_baseline_json or {}).get("findings") or [])
                if (clean := sanitize_finding_for_judge(f, index=i))
            ]
            review_a, review_b = (
                (bisect_clean, baseline_clean) if side == "A" else (baseline_clean, bisect_clean)
            )
            pairs.append(
                {
                    "eval_run_id": run.id,
                    "bucket": case.bucket,
                    "repository": case.repo_full_name,
                    "pr_number": case.pr_number,
                    "pr_title": case.pr_title,
                    "pr_url": github_pr_url(case.repo_full_name, case.pr_number),
                    "head_sha": case.head_sha,
                    "review_a": review_a,
                    "review_b": review_b,
                    "already_voted": run.id in voted,
                }
            )
        return {
            "experiment_name": experiment_name,
            "voter_login": voter_login,
            "total": total,
            "limit": limit if limit is not None else len(pairs),
            "offset": offset,
            "has_more": offset + len(pairs) < total,
            "items": pairs,
        }

    @app.post("/api/evals/votes")
    def submit_blind_vote(
        body: BlindVoteRequest, request: Request, db: Session = Depends(get_db)
    ) -> dict[str, Any]:
        org_id = resolve_request_org_id(request, db, settings)
        eval_org_clause = _eval_case_org_filter(db, org_id)
        run_stmt = (
            select(EvalRun, EvalCase)
            .join(EvalCase, EvalCase.id == EvalRun.case_id)
            .where(EvalRun.id == body.eval_run_id)
        )
        if eval_org_clause is not None:
            run_stmt = run_stmt.where(eval_org_clause)
        hit = db.execute(run_stmt).first()
        if hit is None:
            raise HTTPException(status_code=404, detail="EvalRun not found")
        run, case = hit
        session_user = getattr(request.state, "user", None)
        voter = str(session_user["login"]) if (session_user and session_user.get("login")) else body.voter_login
        side = _bisect_side_for(run.id, voter)
        base_vendor = str((case.greptile_baseline_json or {}).get("vendor") or "greptile").strip().lower()
        if not base_vendor or len(base_vendor) > 16:
            base_vendor = "baseline"
        winner = "tie" if body.picked_side == "tie" else ("bisect" if body.picked_side == side else base_vendor)
        existing = db.scalar(
            select(EvalVote).where(EvalVote.eval_run_id == run.id, EvalVote.voter_login == voter)
        )
        if existing is None:
            existing = EvalVote(
                eval_run_id=run.id,
                voter_login=voter,
                bisect_side=side,
                winner=winner,
                finding_ratings_json=body.finding_ratings,
                notes=body.notes,
            )
            db.add(existing)
        else:
            existing.winner = winner
            existing.finding_ratings_json = body.finding_ratings
            existing.notes = body.notes
        db.commit()
        return {"status": "saved", "eval_run_id": run.id, "recorded_winner_hidden": True}

    @app.get("/api/settings/repos")
    def list_repo_settings(
        request: Request,
        include_kb_costs: bool = True,
        search: str | None = Query(default=None, max_length=200),
        limit: int | None = Query(default=None, ge=1, le=200),
        offset: int = Query(default=0, ge=0, le=50_000),
        db: Session = Depends(get_db),
    ) -> dict[str, Any]:
        org_id = resolve_request_org_id(request, db, settings)
        repo_conds: list[Any] = [Repo.is_archived.is_(False)]
        org_clause = org_id_filter_clause(Repo.org_id, org_id, db, settings)
        if org_clause is not None:
            repo_conds.append(org_clause)
        if search and search.strip():
            escaped = (
                search.strip()
                .replace("\\", "\\\\")
                .replace("%", "\\%")
                .replace("_", "\\_")
            )
            repo_conds.append(Repo.full_name.ilike(f"%{escaped}%", escape="\\"))

        matching_repo_ids_sq = select(Repo.id).where(*repo_conds)
        last_rev_subq = (
            select(
                BotReviewRun.repo_id.label("repo_id"),
                func.max(BotReviewRun.started_at).label("last_reviewed_at"),
            )
            .where(BotReviewRun.repo_id.in_(matching_repo_ids_sq))
            .group_by(BotReviewRun.repo_id)
            .subquery()
        )
        last_rev_col = last_rev_subq.c.last_reviewed_at
        repo_stmt = (
            select(Repo, last_rev_col.label("last_reviewed_at"))
            .outerjoin(last_rev_subq, last_rev_subq.c.repo_id == Repo.id)
            .where(*repo_conds)
        )
        total: int | None = None
        last_reviewed_by_repo: dict[int, datetime] = {}
        pushed_by_repo: dict[int, datetime] = {}
        last_activity_by_repo: dict[int, datetime] = {}
        if limit is not None or offset > 0:
            is_pg = db.bind is not None and db.bind.dialect.name == "postgresql"
            pushed_cmp = (
                Repo.pushed_at
                if is_pg
                else func.substr(func.replace(Repo.pushed_at, "T", " "), 1, 19)
            )
            reviewed_cmp = (
                last_rev_col
                if is_pg
                else func.substr(func.replace(last_rev_col, "T", " "), 1, 19)
            )
            activity_cmp = sql_case(
                (Repo.pushed_at.is_(None), reviewed_cmp),
                (last_rev_col.is_(None), pushed_cmp),
                (pushed_cmp >= reviewed_cmp, pushed_cmp),
                else_=reviewed_cmp,
            )
            ordered_stmt = repo_stmt.order_by(
                sql_case(
                    (and_(Repo.pushed_at.is_(None), last_rev_col.is_(None)), 1),
                    else_=0,
                ).asc(),
                activity_cmp.desc(),
                func.lower(Repo.full_name).asc(),
            )
            if offset > 0:
                ordered_stmt = ordered_stmt.offset(offset)
            if limit is not None:
                ordered_stmt = ordered_stmt.limit(limit)
            cnt_stmt = select(func.count(Repo.id)).where(*repo_conds)
            r_cnt, r_repos = execute_read_batch(db, [cnt_stmt, ordered_stmt])
            total = int(r_cnt.scalar() or 0)
            raw_rows = list(r_repos.all()) if total > offset else []
            repos = []
            for r_obj, raw_rev_dt in raw_rows:
                repos.append(r_obj)
                pushed_dt = _parse_sql_dt(r_obj.pushed_at)
                rev_dt = _parse_sql_dt(raw_rev_dt)
                if pushed_dt is not None:
                    pushed_by_repo[r_obj.id] = pushed_dt
                if rev_dt is not None:
                    last_reviewed_by_repo[r_obj.id] = rev_dt
                act_dt = max(
                    (dt for dt in (pushed_dt, rev_dt) if dt is not None),
                    default=None,
                )
                if act_dt is not None:
                    last_activity_by_repo[r_obj.id] = act_dt
        else:
            raw_rows = list(db.execute(repo_stmt.order_by(func.lower(Repo.full_name).asc())).all())
            ranked: list[tuple[Repo, datetime | None]] = []
            for r_obj, raw_rev_dt in raw_rows:
                pushed_dt = _parse_sql_dt(r_obj.pushed_at)
                rev_dt = _parse_sql_dt(raw_rev_dt)
                if pushed_dt is not None:
                    pushed_by_repo[r_obj.id] = pushed_dt
                if rev_dt is not None:
                    last_reviewed_by_repo[r_obj.id] = rev_dt
                act_dt = max(
                    (dt for dt in (pushed_dt, rev_dt) if dt is not None),
                    default=None,
                )
                if act_dt is not None:
                    last_activity_by_repo[r_obj.id] = act_dt
                ranked.append((r_obj, act_dt))
            ranked.sort(
                key=lambda entry: (
                    0 if entry[1] is not None else 1,
                    -(entry[1].timestamp()) if entry[1] is not None else 0.0,
                    entry[0].full_name.lower(),
                )
            )
            repos = [entry[0] for entry in ranked]
            total = len(repos)
        repo_ids = [r.id for r in repos]
        indexed_ids: set[int] = set()
        latest_jobs: dict[int, KbRefreshJob] = {}
        cost_by_repo: dict[int, dict[str, Any]] = {}
        kb_spend_summary: dict[str, Any] | None = None
        all_org_repo_pairs: list[tuple[int, str]] | None = None

        aux_stmts: list[Any] = []
        idx_indexed_ranges: list[int] = []
        idx_job_ranges: list[int] = []
        idx_org_scope: int | None = None

        for i in range(0, len(repo_ids), 80):
            chunk_rids = repo_ids[i : i + 80]
            idx_indexed_ranges.append(len(aux_stmts))
            aux_stmts.append(
                select(KbSnapshot.repo_id).where(
                    KbSnapshot.is_current.is_(True), KbSnapshot.repo_id.in_(chunk_rids)
                )
            )
            if include_kb_costs:
                ranked_jobs = (
                    select(
                        KbRefreshJob.id.label("job_id"),
                        func.row_number()
                        .over(
                            partition_by=KbRefreshJob.repo_id,
                            order_by=(KbRefreshJob.created_at.desc(), KbRefreshJob.id.desc()),
                        )
                        .label("rn"),
                    )
                    .where(KbRefreshJob.repo_id.in_(chunk_rids))
                    .subquery()
                )
                idx_job_ranges.append(len(aux_stmts))
                aux_stmts.append(
                    select(KbRefreshJob)
                    .join(ranked_jobs, ranked_jobs.c.job_id == KbRefreshJob.id)
                    .where(ranked_jobs.c.rn == 1)
                )

        if include_kb_costs and (limit is not None or offset > 0 or (search and search.strip())):
            org_scope_stmt = select(Repo.id, Repo.kb_tier).where(Repo.is_archived.is_(False))
            if org_clause is not None:
                org_scope_stmt = org_scope_stmt.where(org_clause)
            idx_org_scope = len(aux_stmts)
            aux_stmts.append(org_scope_stmt)

        if aux_stmts:
            aux_res = execute_read_batch(db, aux_stmts)
            for idx in idx_indexed_ranges:
                indexed_ids.update(aux_res[idx].scalars().all())
            for idx in idx_job_ranges:
                for job in aux_res[idx].scalars().all():
                    latest_jobs[job.repo_id] = job
            if idx_org_scope is not None:
                all_org_repo_pairs = [
                    (int(rid), str(tier or "standard"))
                    for rid, tier in aux_res[idx_org_scope].all()
                ]

        if include_kb_costs:
            eff_review_model, _ = resolve_models(db, settings, org_id=org_id)
            eff_backend = resolve_backend(
                db, settings, org_id=org_id, require_local_runtime=False
            )
            cost_by_repo, kb_spend_summary = _build_kb_cost_context(
                db,
                repos,
                eff_review_model,
                effective_backend=eff_backend,
                all_org_repos=all_org_repo_pairs,
            )
        return {
            "total": total,
            "limit": limit if limit is not None else len(repos),
            "offset": offset,
            "has_more": offset + len(repos) < total,
            "kb_spend_summary": kb_spend_summary,
            "items": [
                {
                    "id": r.id,
                    "full_name": r.full_name,
                    "kb_enabled": r.kb_enabled,
                    "kb_indexed": r.id in indexed_ids,
                    "kb_tier": normalize_kb_tier(r.kb_tier),
                    "security_audit_cadence": str(r.security_audit_cadence or "off"),
                    "security_deep_audit_mode": str(
                        getattr(r, "security_deep_audit_mode", None) or "off"
                    ),
                    "security_sandbox_verify": bool(getattr(r, "security_sandbox_verify", False)),
                    "test_audit_cadence": str(r.test_audit_cadence or "off"),
                    "security_autofix_mode": str(r.security_autofix_mode or "manual"),
                    "test_autofix_mode": str(r.test_autofix_mode or "manual"),
                    "latest_kb_job": (
                        _serialize_kb_refresh_job(latest_jobs[r.id]) if r.id in latest_jobs else None
                    ),
                    "kb_cost_estimate": cost_by_repo.get(r.id),
                    "reviews_enabled": r.reviews_enabled,
                    "trigger_mode": normalize_trigger_mode(r.trigger_mode),
                    "review_drafts": r.review_drafts,
                    "thinking_level": r.thinking_level,
                    "strictness_level": str(getattr(r, "strictness_level", None) or "medium"),
                    "swarm_mode": str(getattr(r, "swarm_mode", None) or "off"),
                    "summary_settings": sanitize_summary_settings(getattr(r, "summary_settings", None)),
                    "routing_rules": sanitize_routing_rules(getattr(r, "routing_rules", None)),
                    "auto_merge_enabled": r.auto_merge_enabled,
                    "auto_approve_on_5": bool(r.auto_approve_on_5 or r.auto_merge_enabled),
                    "auto_approve_admins_only": bool(
                        getattr(r, "auto_approve_admins_only", False)
                    ),
                    "auto_merge_max_impact": str(
                        getattr(r, "auto_merge_max_impact", None) or "critical"
                    ),
                    "auto_merge_branches": list(getattr(r, "auto_merge_branches", None) or []),
                    "ci_forensics_enabled": bool(getattr(r, "ci_forensics_enabled", False)),
                    "runtime_verify_enabled": bool(getattr(r, "runtime_verify_enabled", False)),
                    "preview_smoke_hosts": list(getattr(r, "preview_smoke_hosts", None) or []),
                    "auto_request_reviewers": bool(getattr(r, "auto_request_reviewers", False)),
                    "strict_5_gated": is_repo_strict_5_gated(
                        reviews_enabled=r.reviews_enabled,
                        trigger_mode=r.trigger_mode,
                        auto_merge_enabled=r.auto_merge_enabled,
                        auto_approve_on_5=r.auto_approve_on_5,
                    ),
                    "github_ruleset_id": r.github_ruleset_id,
                    "github_gate_sync_error": r.github_gate_sync_error,
                    "merge_method": r.merge_method,
                    "excluded_authors": r.excluded_authors,
                    "auto_merge_opt_in_label": r.auto_merge_opt_in_label,
                    "opt_out_labels": r.opt_out_labels,
                    "require_human_paths": r.require_human_paths,
                    "pushed_at": (
                        pushed_by_repo[r.id].isoformat() if r.id in pushed_by_repo else None
                    ),
                    "last_reviewed_at": (
                        last_reviewed_by_repo[r.id].isoformat()
                        if r.id in last_reviewed_by_repo
                        else None
                    ),
                    "last_activity_at": (
                        last_activity_by_repo[r.id].isoformat()
                        if r.id in last_activity_by_repo
                        else None
                    ),
                    "last_synced_at": r.last_synced_at.isoformat() if r.last_synced_at else None,
                }
                for r in repos
            ],
        }

    def _open_app_github_client(
        db: Session,
        *,
        org_id: int | None = None,
        repo: Repo | None = None,
        installation_id: int | None = None,
        timeout: float | None = None,
        max_retries: int | None = None,
        repositories: list[str] | tuple[str, ...] | None = None,
    ) -> Any:
        inst_id = (
            installation_id
            if installation_id is not None
            else resolve_org_installation_id(db, org_id=org_id, repo=repo, settings=settings)
        )
        kwargs: dict[str, Any] = {}
        if timeout is not None:
            kwargs["timeout"] = timeout
        if max_retries is not None:
            kwargs["max_retries"] = max_retries
        if repositories:
            kwargs["repositories"] = list(repositories)
        if inst_id is not None or (
            not settings.has_github_app
            and not settings.github_token
            and has_configured_github_app(settings, db=db)
        ):
            kwargs["installation_id"] = inst_id
            kwargs["db"] = db
        try:
            return create_github_client(settings, **kwargs)
        except TypeError:
            if "repositories" in kwargs:
                kwargs.pop("repositories", None)
                return create_github_client(settings, **kwargs)
            raise

    def _sync_repos_github_gates(
        db: Session,
        snapshots: list[tuple[int, str, bool, str, bool, bool, int | None]],
    ) -> dict[int, GateSyncResult]:
        """Synchronize `Bisect 5/5 Gate` rulesets over GitHub HTTP outside open DB writes."""
        if not snapshots or not (
            has_configured_github_app(settings, db=db) or settings.github_token
        ):
            return {}
        db_app = get_platform_github_app(db)
        eff_app_id = settings.github_app_id or (str(db_app.app_id) if db_app is not None else None)
        resolved_snaps: list[
            tuple[int | None, tuple[int, str, bool, str, bool, bool, int | None]]
        ] = []
        for snap in snapshots:
            rid = snap[0]
            repo_row = db.get(Repo, rid)
            inst_id = resolve_org_installation_id(db, repo=repo_row, settings=settings)
            resolved_snaps.append((inst_id, snap))
        results: dict[int, GateSyncResult] = {}
        for inst_id, snap in resolved_snaps:
            rid, full_name, rev_on, trig, auto_m, auto_app, tracked_id = snap
            repo_short_name = full_name.rsplit("/", 1)[-1].strip() if full_name else ""
            try:
                gh = _open_app_github_client(
                    db,
                    installation_id=inst_id,
                    repositories=[repo_short_name] if repo_short_name else None,
                )
                if hasattr(gh, "set_request_policy"):
                    gh.set_request_policy(timeout=10.0, max_retries=0)
            except Exception as exc:
                err_msg = f"Could not authenticate to GitHub to sync ruleset: {str(exc)[:200]}"
                logger.warning("%s", err_msg)
                gated = is_repo_strict_5_gated(
                    reviews_enabled=rev_on,
                    trigger_mode=trig,
                    auto_merge_enabled=auto_m,
                    auto_approve_on_5=auto_app,
                )
                results[rid] = GateSyncResult(
                    ok=False,
                    gated=gated,
                    ruleset_action="error",
                    ruleset_id=tracked_id,
                    error=err_msg,
                )
            else:
                with gh:
                    results[rid] = sync_repo_github_gate(
                        gh,
                        full_name=full_name,
                        reviews_enabled=rev_on,
                        trigger_mode=trig,
                        auto_merge_enabled=auto_m,
                        auto_approve_on_5=auto_app,
                        tracked_ruleset_id=tracked_id,
                        app_id=eff_app_id,
                    )
        for rid, res in results.items():
            repo_row = db.get(Repo, rid)
            if repo_row is not None:
                repo_row.github_ruleset_id = res.ruleset_id
                repo_row.github_gate_sync_error = res.error
        db.commit()
        return results

    @app.patch("/api/settings/repos/bulk")
    def bulk_update_repo_settings(
        body: BulkRepoSettingsPatch,
        request: Request,
        db: Session = Depends(get_db),
    ) -> dict[str, Any]:
        actor = admin_actor_login(require_org_admin(request, settings, db=db))
        org_id = resolve_request_org_id(request, db, settings)
        cleaned_updates = sanitize_repo_settings_updates(body.patch.model_dump(exclude_unset=True))
        if not cleaned_updates:
            raise HTTPException(status_code=400, detail="Select at least one setting field to apply.")
        unique_ids = list(dict.fromkeys(body.repo_ids))
        repo_stmt = (
            select(Repo)
            .where(Repo.id.in_(unique_ids), Repo.is_archived.is_(False))
            .order_by(Repo.full_name.asc())
        )
        org_clause = org_id_filter_clause(Repo.org_id, org_id, db, settings)
        if org_clause is not None:
            repo_stmt = repo_stmt.where(org_clause)
        repos = db.scalars(repo_stmt).all()
        if not repos:
            raise HTTPException(status_code=404, detail="No matching repositories found.")
        updated_repos: list[Repo] = []
        gate_sync_snapshots: list[tuple[int, str, bool, str, bool, bool, int | None]] = []
        before_by_repo: dict[str, Any] = {}
        disable_kb_names: list[str] = []
        for repo in repos:
            changed_before, changed_after = apply_repo_settings_patch(repo, cleaned_updates)
            if cleaned_updates.get("kb_enabled") is False:
                disable_kb_names.append(repo.full_name)
            if changed_after:
                updated_repos.append(repo)
                before_by_repo[repo.full_name] = changed_before
                if any(k in changed_after for k in GITHUB_GATE_SETTING_FIELDS):
                    gate_sync_snapshots.append(
                        (
                            repo.id,
                            repo.full_name,
                            bool(repo.reviews_enabled),
                            normalize_trigger_mode(repo.trigger_mode),
                            bool(repo.auto_merge_enabled),
                            bool(repo.auto_approve_on_5),
                            repo.github_ruleset_id,
                        )
                    )
        _clear_dirty_repos(db, disable_kb_names)
        if updated_repos:
            record_audit_log(
                db,
                actor_login=actor,
                action="repo_settings.bulk_updated",
                resource_type="repo",
                resource_id=",".join(str(r.id) for r in updated_repos)[:128],
                resource_label=f"{len(updated_repos)} repositories",
                before=before_by_repo,
                after={
                    "patch": cleaned_updates,
                    "repositories": [r.full_name for r in updated_repos],
                },
                org_id=org_id,
            )
        db.commit()
        sync_results = _sync_repos_github_gates(db, gate_sync_snapshots)
        gate_warnings = [
            f"{full_name}: {sync_results[rid].error}"
            for rid, full_name, *_ in gate_sync_snapshots
            if rid in sync_results and not sync_results[rid].ok and sync_results[rid].error
        ]
        return {
            "status": "updated",
            "matched": len(repos),
            "updated": len(updated_repos),
            "updated_ids": [r.id for r in updated_repos],
            "github_gate_warnings": gate_warnings,
        }

    @app.patch("/api/settings/repos/{repo_id}")
    def update_repo_settings(
        repo_id: int,
        patch: RepoSettingsPatch,
        request: Request,
        db: Session = Depends(get_db),
    ) -> dict[str, Any]:
        actor = admin_actor_login(require_org_admin(request, settings, db=db))
        org_id = resolve_request_org_id(request, db, settings)
        repo = db.get(Repo, repo_id)
        if repo is None or not _repo_belongs_to_org(db, repo, org_id):
            raise HTTPException(status_code=404, detail="Repository not found")
        if repo.is_archived:
            raise HTTPException(status_code=400, detail="Archived repositories cannot be synced.")
        updates = patch.model_dump(exclude_unset=True)
        changed_before, changed_after = apply_repo_settings_patch(repo, updates)
        if updates.get("kb_enabled") is False:
            _clear_dirty_repos(db, [repo.full_name])
        if changed_after:
            record_audit_log(
                db,
                actor_login=actor,
                action="repo_settings.updated",
                resource_type="repo",
                resource_id=repo.id,
                resource_label=repo.full_name,
                before=changed_before,
                after=changed_after,
                org_id=repo.org_id if repo.org_id is not None else org_id,
            )
        should_sync_gate = (
            not repo.is_archived
            and any(k in changed_after for k in GITHUB_GATE_SETTING_FIELDS)
        )
        sync_snapshot = (
            repo.id,
            repo.full_name,
            bool(repo.reviews_enabled),
            normalize_trigger_mode(repo.trigger_mode),
            bool(repo.auto_merge_enabled),
            bool(repo.auto_approve_on_5),
            repo.github_ruleset_id,
        )
        db.commit()
        gate_sync_result: GateSyncResult | None = None
        if should_sync_gate:
            gate_sync_result = _sync_repos_github_gates(db, [sync_snapshot]).get(repo.id)
            db.refresh(repo)
        return {
            "status": "updated",
            "id": repo.id,
            "full_name": repo.full_name,
            "kb_enabled": repo.kb_enabled,
            "kb_tier": normalize_kb_tier(repo.kb_tier),
            "security_audit_cadence": str(repo.security_audit_cadence or "off"),
            "security_deep_audit_mode": str(
                getattr(repo, "security_deep_audit_mode", None) or "off"
            ),
            "security_sandbox_verify": bool(getattr(repo, "security_sandbox_verify", False)),
            "test_audit_cadence": str(repo.test_audit_cadence or "off"),
            "security_autofix_mode": str(repo.security_autofix_mode or "manual"),
            "test_autofix_mode": str(repo.test_autofix_mode or "manual"),
            "reviews_enabled": repo.reviews_enabled,
            "trigger_mode": normalize_trigger_mode(repo.trigger_mode),
            "auto_merge_enabled": repo.auto_merge_enabled,
            "auto_approve_on_5": bool(repo.auto_approve_on_5 or repo.auto_merge_enabled),
            "auto_approve_admins_only": bool(getattr(repo, "auto_approve_admins_only", False)),
            "strict_5_gated": is_repo_strict_5_gated(
                reviews_enabled=repo.reviews_enabled,
                trigger_mode=repo.trigger_mode,
                auto_merge_enabled=repo.auto_merge_enabled,
                auto_approve_on_5=repo.auto_approve_on_5,
            ),
            "github_ruleset_id": repo.github_ruleset_id,
            "github_gate_sync_error": repo.github_gate_sync_error,
            "github_gate_sync": gate_sync_result.to_dict() if gate_sync_result else None,
            "merge_method": repo.merge_method,
            "runtime_verify_enabled": bool(getattr(repo, "runtime_verify_enabled", False)),
            "preview_smoke_hosts": list(getattr(repo, "preview_smoke_hosts", None) or []),
            "auto_request_reviewers": bool(getattr(repo, "auto_request_reviewers", False)),
        }

    @app.post("/api/settings/repos/{repo_id}/sync-gate")
    def sync_repo_github_gate_endpoint(
        repo_id: int,
        request: Request,
        db: Session = Depends(get_db),
    ) -> dict[str, Any]:
        actor = admin_actor_login(require_org_admin(request, settings, db=db))
        org_id = resolve_request_org_id(request, db, settings)
        repo = db.get(Repo, repo_id)
        if repo is None or not _repo_belongs_to_org(db, repo, org_id):
            raise HTTPException(status_code=404, detail="Repository not found")
        if repo.is_archived:
            raise HTTPException(status_code=400, detail="Archived repositories cannot be synced.")
        if not (has_configured_github_app(settings, db=db) or settings.github_token):
            raise HTTPException(
                status_code=503,
                detail="GitHub credentials are not configured on this server.",
            )
        gate_org = (
            db.get(Organization, repo.org_id)
            if repo.org_id is not None
            else resolve_request_org(request, db, settings)
        )
        gate_caps = derive_installation_capabilities(
            gate_org.installation_permissions if gate_org is not None else None
        )
        if gate_caps["permissions_known"] and not gate_caps["branch_gate_sync"]:
            perm_err = (
                "GitHub App installation lacks Repository Administration: Read & Write permission. "
                "Add the required 'Bisect Review' check manually in GitHub branch protection, or "
                "grant Administration: Write on a self-hosted GitHub App."
            )
            repo.github_gate_sync_error = perm_err
            db.commit()
            return {
                "status": "warning",
                "id": repo.id,
                "full_name": repo.full_name,
                "strict_5_gated": is_repo_strict_5_gated(
                    reviews_enabled=repo.reviews_enabled,
                    trigger_mode=repo.trigger_mode,
                    auto_merge_enabled=repo.auto_merge_enabled,
                    auto_approve_on_5=repo.auto_approve_on_5,
                ),
                "github_ruleset_id": repo.github_ruleset_id,
                "github_gate_sync_error": perm_err,
                "github_gate_sync": {
                    "ok": False,
                    "gated": is_repo_strict_5_gated(
                        reviews_enabled=repo.reviews_enabled,
                        trigger_mode=repo.trigger_mode,
                        auto_merge_enabled=repo.auto_merge_enabled,
                        auto_approve_on_5=repo.auto_approve_on_5,
                    ),
                    "ruleset_action": "error",
                    "ruleset_id": repo.github_ruleset_id,
                    "allow_auto_merge_enabled": False,
                    "error": perm_err,
                },
            }
        snapshot = (
            repo.id,
            repo.full_name,
            bool(repo.reviews_enabled),
            normalize_trigger_mode(repo.trigger_mode),
            bool(repo.auto_merge_enabled),
            bool(repo.auto_approve_on_5),
            repo.github_ruleset_id,
        )
        res = _sync_repos_github_gates(db, [snapshot]).get(repo.id)
        db.refresh(repo)
        if res is not None and (res.ruleset_action != "noop" or res.allow_auto_merge_enabled):
            record_audit_log(
                db,
                actor_login=actor,
                action="repo_settings.github_gate_synced",
                resource_type="repo",
                resource_id=repo.id,
                resource_label=repo.full_name,
                after=res.to_dict(),
                org_id=repo.org_id if repo.org_id is not None else org_id,
            )
            db.commit()
        return {
            "status": "synced" if (res and res.ok) else "warning",
            "id": repo.id,
            "full_name": repo.full_name,
            "strict_5_gated": is_repo_strict_5_gated(
                reviews_enabled=repo.reviews_enabled,
                trigger_mode=repo.trigger_mode,
                auto_merge_enabled=repo.auto_merge_enabled,
                auto_approve_on_5=repo.auto_approve_on_5,
            ),
            "github_ruleset_id": repo.github_ruleset_id,
            "github_gate_sync_error": repo.github_gate_sync_error,
            "github_gate_sync": res.to_dict() if res else None,
        }

    @app.get("/api/settings/defaults")
    def get_repo_defaults(
        request: Request,
        db: Session = Depends(get_db),
    ) -> dict[str, Any]:
        active_org = resolve_request_org(request, db, settings)
        org_id = active_org.id if active_org is not None else None
        strict = is_multi_org_strict(db, settings)
        return load_repo_defaults(
            db,
            github_org=(active_org.github_login if active_org is not None else ("" if strict else None)),
            settings=(None if strict else settings),
            org_id=org_id,
            allow_app_fallback=(not strict),
        )

    @app.put("/api/settings/defaults")
    def update_repo_defaults(
        body: RepoSettingsPatch,
        request: Request,
        db: Session = Depends(get_db),
    ) -> dict[str, Any]:
        actor = admin_actor_login(require_org_admin(request, settings, db=db))
        active_org = resolve_request_org(request, db, settings)
        org_id = active_org.id if active_org is not None else None
        strict = is_multi_org_strict(db, settings)
        if strict and org_id is None:
            raise HTTPException(
                status_code=403,
                detail="An active organization is required to update repository defaults.",
            )
        updates = body.model_dump(exclude_unset=True)
        before, after = save_repo_defaults(
            db,
            updates,
            github_org=(active_org.github_login if active_org is not None else ("" if strict else None)),
            settings=(None if strict else settings),
            org_id=org_id,
            allow_app_fallback=(not strict),
        )
        changed_before, changed_after = diff_dicts(before, after)
        if changed_after:
            record_audit_log(
                db,
                actor_login=actor,
                action="repo_defaults.updated",
                resource_type="repo_defaults",
                resource_id="default",
                resource_label="New repository defaults",
                before=changed_before,
                after=changed_after,
                org_id=org_id,
            )
        db.commit()
        return after

    @app.get("/api/settings/reviewer")
    def get_reviewer_backend(
        request: Request, refresh: bool = False, db: Session = Depends(get_db)
    ) -> dict[str, Any]:
        org_id = resolve_request_org_id(request, db, settings)
        return _reviewer_backend_payload(db, settings, refresh_agy=refresh, org_id=org_id)

    @app.put("/api/settings/provider-key")
    def upsert_org_provider_key(
        body: ProviderKeyPutRequest,
        request: Request,
        db: Session = Depends(get_db),
    ) -> dict[str, Any]:
        actor = admin_actor_login(require_org_admin(request, settings, db=db))
        org = resolve_request_org(request, db, settings)
        if org is None:
            if settings.deployment_mode == "self_hosted":
                org = get_or_create_default_org(db, settings)
            else:
                raise HTTPException(
                    status_code=400, detail="Select an organization before saving a provider key."
                )
        secret_kind = PROVIDER_SECRET_KINDS[body.provider]
        try:
            row = set_org_secret(
                db,
                settings,
                org_id=org.id,
                secret_kind=secret_kind,
                plaintext=body.api_key,
                updated_by=actor,
            )
        except EncryptionKeyRequiredError as exc:
            raise HTTPException(status_code=503, detail=str(exc)) from exc
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc

        record_audit_log(
            db,
            actor_login=actor,
            action="provider_key.updated",
            resource_type="provider_key",
            resource_id=f"{org.id}:{body.provider}",
            resource_label=f"{org.github_login} · {body.provider}",
            after={"provider": body.provider, "masked_preview": row.masked_preview},
            org_id=org.id,
        )
        db.commit()
        return {
            "provider": body.provider,
            "configured": True,
            "masked_preview": row.masked_preview,
        }

    @app.delete("/api/settings/provider-key/{provider}")
    def delete_org_provider_key(
        provider: str,
        request: Request,
        db: Session = Depends(get_db),
    ) -> dict[str, Any]:
        actor = admin_actor_login(require_org_admin(request, settings, db=db))
        norm = (provider or "").strip().lower()
        if norm not in VALID_LLM_PROVIDERS:
            raise HTTPException(status_code=422, detail=f"Unsupported provider: {provider!r}")
        org = resolve_request_org(request, db, settings)
        if org is not None:
            deleted = delete_org_secret(
                db, org_id=org.id, secret_kind=PROVIDER_SECRET_KINDS[norm]  # type: ignore[index]
            )
            if deleted:
                record_audit_log(
                    db,
                    actor_login=actor,
                    action="provider_key.deleted",
                    resource_type="provider_key",
                    resource_id=f"{org.id}:{norm}",
                    resource_label=f"{org.github_login} · {norm}",
                    org_id=org.id,
                )
            db.commit()
        return {"provider": norm, "configured": False}

    @app.post("/api/settings/provider-key/test")
    def test_org_provider_key(
        body: ProviderKeyTestRequest,
        request: Request,
        db: Session = Depends(get_db),
    ) -> dict[str, Any]:
        require_org_admin(request, settings, db=db)
        org_id = resolve_request_org_id(request, db, settings)
        raw_key = (body.api_key or "").strip()
        if not raw_key:
            try:
                raw_key = (
                    resolve_org_provider_api_key(
                        db, settings, provider=body.provider, org_id=org_id
                    )
                    or ""
                )
            except EncryptionKeyRequiredError as exc:
                raise HTTPException(status_code=503, detail=str(exc)) from exc
        if not raw_key:
            return {
                "ok": False,
                "detail": f"No {body.provider} API key provided or stored for this organization.",
            }
        db.rollback()
        ok, detail = test_provider_api_key(
            body.provider,
            raw_key,
            openai_base_url=settings.openai_base_url,
        )
        return {"ok": ok, "detail": detail}

    @app.put("/api/settings/reviewer")
    def update_reviewer_backend(
        body: ReviewerBackendPatch,
        request: Request,
        db: Session = Depends(get_db),
    ) -> dict[str, Any]:
        actor = admin_actor_login(require_org_admin(request, settings, db=db))
        org_id = resolve_request_org_id(request, db, settings)
        strict = is_multi_org_strict(db, settings)
        if (
            body.backend is None
            and body.provider is None
            and body.review_model is None
            and body.fast_model is None
        ):
            raise HTTPException(
                status_code=400,
                detail="Provide at least one setting to update (backend, provider, review_model, or fast_model).",
            )
        org_agy_local = is_org_agy_allowed(
            db, settings, org_id=org_id, require_local_runtime=True
        )
        if body.backend == "agy" and not org_agy_local:
            raise HTTPException(
                status_code=400,
                detail="CLI backend is disabled for this organization",
            )
        if strict and org_id is None:
            raise HTTPException(
                status_code=403,
                detail="An active organization is required to update reviewer settings.",
            )
        if body.backend is not None:
            if strict and not org_agy_local:
                raise HTTPException(
                    status_code=403,
                    detail="Review backend override is only editable in single-org self-hosted mode or for CLI-allowlisted organizations.",
                )
            if body.backend == "agy":
                if not org_agy_local:
                    raise HTTPException(
                        status_code=400,
                        detail="CLI backend is disabled for this organization",
                    )
                agy_status = _agy_status_cached(settings.agy_bin, refresh=True)
                if not agy_status.get("available"):
                    raise HTTPException(
                        status_code=422,
                        detail=str(agy_status.get("error") or "Antigravity CLI is not installed."),
                    )
                if not agy_status.get("signed_in"):
                    raise HTTPException(
                        status_code=422,
                        detail="Antigravity CLI is not signed in. Install or verify a credential before switching.",
                    )
                if not agy_status.get("eligible"):
                    reason = agy_status.get("eligibility_error") or "account is not eligible for Antigravity"
                    raise HTTPException(
                        status_code=422,
                        detail=(
                            "Cannot switch to Antigravity CLI because the signed-in account failed "
                            f"eligibility/quota verification: {reason}"
                        ),
                    )
            before_override = load_backend_override(db, org_id=org_id, allow_app_fallback=True)
            before = {
                "backend": before_override["backend"] if before_override else settings.backend,
                "source": "override" if before_override else "deployment",
            }
            saved = save_backend_override(
                db,
                body.backend,
                actor,
                org_id=org_id,
                write_app_setting=not strict,
            )
            record_audit_log(
                db,
                actor_login=actor,
                action="reviewer.backend_updated",
                resource_type="reviewer",
                resource_id="review_backend",
                resource_label="Review backend",
                before=before,
                after={"backend": saved["backend"], "source": "override"},
                org_id=org_id,
            )
        before_review, before_fast = resolve_models(db, settings, org_id=org_id)
        before_provider = resolve_provider(db, settings, org_id=org_id)
        if body.review_model is not None or body.fast_model is not None:
            if strict:
                saved_models = save_model_overrides(
                    db,
                    review_model=body.review_model,
                    fast_model=body.fast_model,
                    actor=actor,
                    org_id=org_id,
                )
            else:
                saved_models = save_model_overrides(
                    db,
                    review_model=body.review_model,
                    fast_model=body.fast_model,
                    actor=actor,
                )
                if org_id is not None:
                    save_model_overrides(
                        db,
                        review_model=body.review_model,
                        fast_model=body.fast_model,
                        actor=actor,
                        org_id=org_id,
                    )
            after_review = saved_models.get("review_model") or settings.review_model
            after_fast = saved_models.get("fast_model") or settings.fast_model
            record_audit_log(
                db,
                actor_login=actor,
                action="reviewer.models_updated",
                resource_type="reviewer",
                resource_id="reviewer_models",
                resource_label="Reviewer models",
                before={"review_model": before_review, "fast_model": before_fast},
                after={"review_model": after_review, "fast_model": after_fast},
                org_id=org_id,
            )
        if body.provider is not None:
            if strict:
                saved_provider = save_provider_override(
                    db, body.provider, actor, org_id=org_id
                )
            else:
                saved_provider = save_provider_override(db, body.provider, actor)
                if org_id is not None:
                    save_provider_override(db, body.provider, actor, org_id=org_id)
            record_audit_log(
                db,
                actor_login=actor,
                action="reviewer.provider_updated",
                resource_type="reviewer",
                resource_id="reviewer_provider",
                resource_label="Reviewer provider",
                before={"provider": before_provider},
                after={"provider": saved_provider},
                org_id=org_id,
            )
        db.commit()
        return _reviewer_backend_payload(db, settings, org_id=org_id)

    @app.delete("/api/settings/reviewer")
    def reset_reviewer_backend(
        request: Request,
        db: Session = Depends(get_db),
    ) -> dict[str, Any]:
        actor = admin_actor_login(require_org_admin(request, settings, db=db))
        org_id = resolve_request_org_id(request, db, settings)
        strict = is_multi_org_strict(db, settings)
        if strict and org_id is None:
            raise HTTPException(
                status_code=403,
                detail="An active organization is required to reset reviewer settings.",
            )
        org_agy_local = is_org_agy_allowed(
            db, settings, org_id=org_id, require_local_runtime=True
        )
        before_override = (
            load_backend_override(db, org_id=org_id, allow_app_fallback=(not strict))
            if (not strict or org_agy_local)
            else None
        )
        before_models = load_model_overrides(
            db, org_id=org_id, allow_app_fallback=(not strict)
        )
        before_provider_override = load_provider_override(
            db, org_id=org_id, allow_app_fallback=(not strict)
        )
        changed = False
        if before_override is not None and (not strict or org_agy_local):
            clear_backend_override(db, org_id=org_id, clear_app_setting=(not strict))
            record_audit_log(
                db,
                actor_login=actor,
                action="reviewer.backend_reset",
                resource_type="reviewer",
                resource_id="review_backend",
                resource_label="Review backend",
                before={"backend": before_override["backend"], "source": "override"},
                after={"backend": settings.backend, "source": "deployment"},
                org_id=org_id,
            )
            changed = True
        if before_models is not None or before_provider_override is not None:
            if strict:
                clear_model_overrides(db, org_id=org_id)
            else:
                clear_model_overrides(db)
                if org_id is not None:
                    clear_model_overrides(db, org_id=org_id)
            if before_models is not None:
                record_audit_log(
                    db,
                    actor_login=actor,
                    action="reviewer.models_reset",
                    resource_type="reviewer",
                    resource_id="reviewer_models",
                    resource_label="Reviewer models",
                    before={
                        "review_model": before_models.get("review_model") or settings.review_model,
                        "fast_model": before_models.get("fast_model") or settings.fast_model,
                    },
                    after={
                        "review_model": settings.review_model,
                        "fast_model": settings.fast_model,
                    },
                    org_id=org_id,
                )
            if before_provider_override is not None:
                record_audit_log(
                    db,
                    actor_login=actor,
                    action="reviewer.provider_reset",
                    resource_type="reviewer",
                    resource_id="reviewer_provider",
                    resource_label="Reviewer provider",
                    before={"provider": before_provider_override},
                    after={"provider": settings.llm_provider},
                    org_id=org_id,
                )
            changed = True
        if changed:
            db.commit()
        return _reviewer_backend_payload(db, settings, org_id=org_id)

    @app.get("/api/settings/integrations/linear")
    def get_linear_settings(db: Session = Depends(get_db)) -> dict[str, Any]:
        if is_multi_org_strict(db, settings):
            return _unconfigured_linear_settings_payload()
        return serialize_linear_settings(db, settings)

    @app.put("/api/settings/integrations/linear")
    def update_linear_settings(
        body: LinearSettingsPatch,
        request: Request,
        db: Session = Depends(get_db),
    ) -> dict[str, Any]:
        actor = admin_actor_login(require_org_admin(request, settings, db=db))
        _require_single_org_global_setting(db, settings)
        org_id = resolve_request_org_id(request, db, settings)
        before = serialize_linear_settings(db, settings)
        try:
            save_linear_settings(
                db,
                settings,
                enabled=body.enabled,
                api_key=body.api_key,
                team_prefixes=body.team_prefixes,
                updated_by=actor,
            )
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        except RuntimeError as exc:
            raise HTTPException(status_code=500, detail=str(exc)) from exc
        after = serialize_linear_settings(db, settings)
        changed_before, changed_after = diff_dicts(before, after)
        if changed_before or changed_after:
            record_audit_log(
                db,
                actor_login=actor,
                action="integrations.linear_updated",
                resource_type="integrations",
                resource_id="linear",
                resource_label="Linear integration",
                before=changed_before,
                after=changed_after,
                org_id=org_id,
            )
        db.commit()
        return after

    @app.delete("/api/settings/integrations/linear/key")
    def delete_linear_api_key(
        request: Request,
        db: Session = Depends(get_db),
    ) -> dict[str, Any]:
        actor = admin_actor_login(require_org_admin(request, settings, db=db))
        _require_single_org_global_setting(db, settings)
        org_id = resolve_request_org_id(request, db, settings)
        before = serialize_linear_settings(db, settings)
        save_linear_settings(db, settings, clear_api_key=True, updated_by=actor)
        after = serialize_linear_settings(db, settings)
        changed_before, changed_after = diff_dicts(before, after)
        if changed_before or changed_after:
            record_audit_log(
                db,
                actor_login=actor,
                action="integrations.linear_key_cleared",
                resource_type="integrations",
                resource_id="linear",
                resource_label="Linear integration",
                before=changed_before,
                after=changed_after,
                org_id=org_id,
            )
        db.commit()
        return after

    @app.get("/api/settings/integrations/incidents")
    def get_incident_settings(db: Session = Depends(get_db)) -> dict[str, Any]:
        if is_multi_org_strict(db, settings):
            return _unconfigured_incident_settings_payload(settings)
        return serialize_incident_settings(db, settings)

    @app.put("/api/settings/integrations/incidents")
    def update_incident_settings(
        body: IncidentSettingsPatch,
        request: Request,
        db: Session = Depends(get_db),
    ) -> dict[str, Any]:
        actor = admin_actor_login(require_org_admin(request, settings, db=db))
        _require_single_org_global_setting(db, settings)
        org_id = resolve_request_org_id(request, db, settings)
        try:
            before, after = save_incident_settings(
                db,
                settings,
                actor=actor,
                sentry_secret=body.sentry_secret,
                datadog_secret=body.datadog_secret,
            )
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        except RuntimeError as exc:
            raise HTTPException(status_code=500, detail=str(exc)) from exc
        record_audit_log(
            db,
            actor_login=actor,
            action="integrations.incidents_updated",
            resource_type="integrations",
            resource_id="incidents",
            resource_label="Sentry & Datadog webhooks",
            before=before,
            after=after,
            org_id=org_id,
        )
        db.commit()
        return after

    @app.delete("/api/settings/integrations/incidents/{provider}")
    def delete_incident_secret(
        provider: str,
        request: Request,
        db: Session = Depends(get_db),
    ) -> dict[str, Any]:
        actor = admin_actor_login(require_org_admin(request, settings, db=db))
        _require_single_org_global_setting(db, settings)
        org_id = resolve_request_org_id(request, db, settings)
        norm = provider.strip().lower()
        if norm not in VALID_INCIDENT_PROVIDERS:
            raise HTTPException(status_code=404, detail="Unsupported incident provider.")
        before, after = clear_incident_secret(db, settings, provider=norm, actor=actor)
        record_audit_log(
            db,
            actor_login=actor,
            action="integrations.incidents_secret_cleared",
            resource_type="integrations",
            resource_id=norm,
            resource_label=f"{norm.capitalize()} webhook",
            before=before,
            after=after,
            org_id=org_id,
        )
        db.commit()
        return after

    @app.get("/api/incidents")
    def list_recent_incidents(
        request: Request,
        limit: int = Query(default=30, ge=1, le=100),
        offset: int = Query(default=0, ge=0, le=50_000),
        db: Session = Depends(get_db),
    ) -> dict[str, Any]:
        org_id = resolve_request_org_id(request, db, settings)
        stmt = (
            select(IncidentEvent, Repo.full_name)
            .outerjoin(Repo, Repo.id == IncidentEvent.repo_id)
        )
        if is_multi_org_strict(db, settings):
            if org_id is None:
                return {"total": 0, "limit": limit, "offset": offset, "has_more": False, "items": []}
            stmt = stmt.where(
                or_(
                    IncidentEvent.org_id == org_id,
                    and_(IncidentEvent.org_id.is_(None), Repo.org_id == org_id),
                )
            )
        elif org_id is not None:
            stmt = stmt.where(
                or_(
                    IncidentEvent.org_id == org_id,
                    IncidentEvent.org_id.is_(None),
                )
            )
        total = int(
            db.scalar(
                select(func.count()).select_from(
                    stmt.with_only_columns(IncidentEvent.id).subquery()
                )
            )
            or 0
        )
        rows = (
            db.execute(
                stmt.order_by(IncidentEvent.created_at.desc(), IncidentEvent.id.desc())
                .offset(offset)
                .limit(limit)
            ).all()
            if total > offset
            else []
        )
        items = [
            {
                "id": ev.id,
                "provider": ev.provider,
                "external_event_id": ev.external_event_id,
                "repository": rname,
                "title": ev.title,
                "culprit": ev.culprit,
                "environment": ev.environment,
                "release_sha": ev.release_sha,
                "stack_files": ev.stack_files or [],
                "matched_pr_number": ev.matched_pr_number,
                "kb_doc_path": ev.kb_doc_path,
                "status": ev.status,
                "created_at": ev.created_at.isoformat() if ev.created_at else None,
            }
            for ev, rname in rows
        ]
        return {
            "total": total,
            "limit": limit,
            "offset": offset,
            "has_more": offset + len(items) < total,
            "items": items,
        }

    @app.post("/api/settings/integrations/linear/test")
    def test_linear_integration(
        request: Request,
        body: LinearTestRequest | None = None,
        db: Session = Depends(get_db),
    ) -> dict[str, Any]:
        require_org_admin(request, settings, db=db)
        _require_single_org_global_setting(db, settings)
        raw_override = (body.api_key or "").strip() if body is not None else ""
        if raw_override:
            try:
                api_key = validate_linear_api_key(raw_override)
            except ValueError as exc:
                raise HTTPException(status_code=422, detail=str(exc)) from exc
        else:
            resolved = resolve_linear_config(db, settings)
            if not resolved.api_key:
                raise HTTPException(
                    status_code=422,
                    detail="No Linear API key is configured. Enter an API key first.",
                )
            api_key = resolved.api_key
        # Release any read transaction before outbound HTTP I/O.
        db.rollback()
        try:
            return test_linear_connection(api_key)
        except httpx.HTTPStatusError as exc:
            raise HTTPException(
                status_code=502,
                detail=f"Linear API returned HTTP {exc.response.status_code}. Check your API key.",
            ) from exc
        except Exception as exc:
            raise HTTPException(status_code=502, detail=f"Linear connection failed: {str(exc)[:200]}") from exc

    @app.get("/api/clusters")
    def list_repo_clusters(
        request: Request, db: Session = Depends(get_db)
    ) -> dict[str, Any]:
        org_id = resolve_request_org_id(request, db, settings)
        return list_clusters_and_suggestions(db, org_id=org_id, settings=settings)

    @app.post("/api/clusters")
    def create_repo_cluster(
        body: RepoClusterCreateRequest,
        request: Request,
        db: Session = Depends(get_db),
    ) -> dict[str, Any]:
        actor = admin_actor_login(require_org_admin(request, settings, db=db))
        org_id = resolve_request_org_id(request, db, settings)
        strict_multi = is_multi_org_strict(db, settings)
        if strict_multi and org_id is None:
            raise HTTPException(status_code=403, detail="Active organization is required.")
        clean_name = body.name.strip()[:128]
        if not clean_name:
            raise HTTPException(status_code=422, detail="Cluster name cannot be empty.")
        existing_stmt = select(RepoCluster).where(func.lower(RepoCluster.name) == clean_name.lower())
        cluster_org_clause = org_id_filter_clause(RepoCluster.org_id, org_id, db, settings)
        if cluster_org_clause is not None:
            existing_stmt = existing_stmt.where(cluster_org_clause)
        existing = db.scalar(existing_stmt)
        if existing is not None:
            raise HTTPException(status_code=409, detail=f"Cluster '{clean_name}' already exists.")
        if strict_multi and body.repo_ids:
            foreign_repo = db.scalar(
                select(Repo.id)
                .where(
                    Repo.id.in_([int(rid) for rid in body.repo_ids if int(rid) > 0]),
                    or_(Repo.org_id != org_id, Repo.org_id.is_(None)),
                )
                .limit(1)
            )
            if foreign_repo is not None:
                raise HTTPException(
                    status_code=404,
                    detail="One or more repositories were not found in the active organization.",
                )
        cluster = RepoCluster(
            org_id=org_id,
            name=clean_name,
            description=(body.description or "").strip()[:1000] or None,
            auto_suggested=body.auto_suggested,
            created_by=actor,
        )
        db.add(cluster)
        try:
            db.flush()
        except IntegrityError as exc:
            db.rollback()
            raise HTTPException(status_code=409, detail=f"Cluster '{clean_name}' already exists.") from exc
        saved_ids = upsert_cluster_members(
            db, cluster.id, body.repo_ids, org_id=org_id, settings=settings
        )
        if len(saved_ids) < 2:
            db.rollback()
            raise HTTPException(
                status_code=422, detail="Select at least 2 valid repositories for a cluster."
            )
        record_audit_log(
            db,
            actor_login=actor,
            action="cluster.created",
            resource_type="cluster",
            resource_id=cluster.id,
            resource_label=cluster.name,
            after={"name": cluster.name, "repo_ids": saved_ids},
            org_id=org_id,
        )
        try:
            db.commit()
        except IntegrityError as exc:
            db.rollback()
            raise HTTPException(status_code=409, detail=f"Cluster '{clean_name}' already exists.") from exc
        return {"id": cluster.id, "status": "created", "repo_ids": saved_ids}

    @app.patch("/api/clusters/{cluster_id}")
    def update_repo_cluster(
        cluster_id: int,
        body: RepoClusterPatchRequest,
        request: Request,
        db: Session = Depends(get_db),
    ) -> dict[str, Any]:
        actor = admin_actor_login(require_org_admin(request, settings, db=db))
        org_id = resolve_request_org_id(request, db, settings)
        strict_multi = is_multi_org_strict(db, settings)
        cluster = db.get(RepoCluster, cluster_id)
        if cluster is None or (strict_multi and (org_id is None or cluster.org_id != org_id)):
            raise HTTPException(status_code=404, detail="Cluster not found.")
        before = {"name": cluster.name, "description": cluster.description or ""}
        if body.name is not None:
            clean_name = body.name.strip()[:128]
            if not clean_name:
                raise HTTPException(status_code=422, detail="Cluster name cannot be empty.")
            dup_stmt = select(RepoCluster).where(
                func.lower(RepoCluster.name) == clean_name.lower(),
                RepoCluster.id != cluster.id,
            )
            cluster_org_clause = org_id_filter_clause(RepoCluster.org_id, org_id, db, settings)
            if cluster_org_clause is not None:
                dup_stmt = dup_stmt.where(cluster_org_clause)
            dup = db.scalar(dup_stmt)
            if dup is not None:
                raise HTTPException(status_code=409, detail=f"Cluster '{clean_name}' already exists.")
            cluster.name = clean_name
        if body.description is not None:
            cluster.description = body.description.strip()[:1000] or None
        saved_ids: list[int] | None = None
        if body.repo_ids is not None:
            if strict_multi and body.repo_ids:
                foreign_repo = db.scalar(
                    select(Repo.id)
                    .where(
                        Repo.id.in_([int(rid) for rid in body.repo_ids if int(rid) > 0]),
                        or_(Repo.org_id != org_id, Repo.org_id.is_(None)),
                    )
                    .limit(1)
                )
                if foreign_repo is not None:
                    db.rollback()
                    raise HTTPException(
                        status_code=404,
                        detail="One or more repositories were not found in the active organization.",
                    )
            saved_ids = upsert_cluster_members(
                db, cluster.id, body.repo_ids, org_id=org_id, settings=settings
            )
            if len(saved_ids) < 2:
                db.rollback()
                raise HTTPException(
                    status_code=422, detail="Select at least 2 valid repositories for a cluster."
                )
        after: dict[str, Any] = {"name": cluster.name, "description": cluster.description or ""}
        if saved_ids is not None:
            after["repo_ids"] = saved_ids
        record_audit_log(
            db,
            actor_login=actor,
            action="cluster.updated",
            resource_type="cluster",
            resource_id=cluster.id,
            resource_label=cluster.name,
            before=before,
            after=after,
            org_id=cluster.org_id if cluster.org_id is not None else org_id,
        )
        try:
            db.commit()
        except IntegrityError as exc:
            db.rollback()
            raise HTTPException(status_code=409, detail=f"Cluster '{cluster.name}' already exists.") from exc
        return {"id": cluster.id, "status": "updated"}

    @app.delete("/api/clusters/{cluster_id}")
    def delete_repo_cluster(
        cluster_id: int,
        request: Request,
        db: Session = Depends(get_db),
    ) -> dict[str, Any]:
        actor = admin_actor_login(require_org_admin(request, settings, db=db))
        org_id = resolve_request_org_id(request, db, settings)
        cluster = db.get(RepoCluster, cluster_id)
        if cluster is None or (
            is_multi_org_strict(db, settings) and (org_id is None or cluster.org_id != org_id)
        ):
            raise HTTPException(status_code=404, detail="Cluster not found.")
        cname = cluster.name
        c_org_id = cluster.org_id if cluster.org_id is not None else org_id
        db.delete(cluster)
        record_audit_log(
            db,
            actor_login=actor,
            action="cluster.deleted",
            resource_type="cluster",
            resource_id=cluster_id,
            resource_label=cname,
            before={"name": cname},
            org_id=c_org_id,
        )
        db.commit()
        return {"id": cluster_id, "status": "deleted"}

    @app.post("/api/clusters/suggestions/dismiss")
    def dismiss_suggested_cluster(
        body: ClusterSuggestionDismissRequest,
        request: Request,
        db: Session = Depends(get_db),
    ) -> dict[str, Any]:
        actor = admin_actor_login(require_org_admin(request, settings, db=db))
        org_id = resolve_request_org_id(request, db, settings)
        try:
            dismissed = dismiss_cluster_suggestion(
                db, body.key, actor=actor, org_id=org_id, settings=settings
            )
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        record_audit_log(
            db,
            actor_login=actor,
            action="cluster.suggestion_dismissed",
            resource_type="cluster",
            resource_id=body.key.strip().lower()[:128],
            resource_label=body.key.strip()[:128],
            after={"key": body.key.strip().lower()[:128]},
            org_id=org_id,
        )
        db.commit()
        return {"dismissed": dismissed}

    @app.get("/api/settings/notifications")
    def get_notification_settings(
        request: Request,
        db: Session = Depends(get_db),
    ) -> dict[str, Any]:
        org_id = resolve_request_org_id(request, db, settings)
        strict = is_multi_org_strict(db, settings)
        if strict and org_id is None:
            return _unconfigured_notification_settings_payload(settings)
        return serialize_notification_settings(
            db,
            settings,
            org_id=org_id,
            allow_app_fallback=(not strict),
            allow_env_fallback=(not strict),
        )

    @app.put("/api/settings/notifications")
    def update_notification_settings(
        body: NotificationSettingsPatch,
        request: Request,
        db: Session = Depends(get_db),
    ) -> dict[str, Any]:
        actor = admin_actor_login(require_org_admin(request, settings, db=db))
        org_id = resolve_request_org_id(request, db, settings)
        strict = is_multi_org_strict(db, settings)
        if strict and org_id is None:
            raise HTTPException(
                status_code=403,
                detail="An active organization is required to update Slack notification settings.",
            )
        try:
            before, after = save_notification_settings(
                db,
                settings,
                actor=actor,
                enabled=body.enabled,
                webhook_url=body.webhook_url,
                weekly_digest_enabled=body.weekly_digest_enabled,
                org_id=org_id,
                allow_app_fallback=(not strict),
                allow_env_fallback=(not strict),
            )
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        except RuntimeError as exc:
            raise HTTPException(status_code=500, detail=str(exc)) from exc
        changed_before, changed_after = diff_dicts(before, after)
        if changed_before or changed_after:
            record_audit_log(
                db,
                actor_login=actor,
                action="notifications.updated",
                resource_type="notifications",
                resource_id="oncall_slack",
                resource_label="OnCall Slack notifications",
                before=changed_before,
                after=changed_after,
                org_id=org_id,
            )
        db.commit()
        return serialize_notification_settings(
            db,
            settings,
            org_id=org_id,
            allow_app_fallback=(not strict),
            allow_env_fallback=(not strict),
        )

    @app.post("/api/settings/notifications/send-digest")
    def send_weekly_pr_digest_now(
        request: Request,
        db: Session = Depends(get_db),
    ) -> dict[str, Any]:
        actor = admin_actor_login(require_org_admin(request, settings, db=db))
        active_org = resolve_request_org(request, db, settings)
        org_id = active_org.id if active_org is not None else None
        strict = is_multi_org_strict(db, settings)
        if strict and org_id is None:
            raise HTTPException(
                status_code=403,
                detail="An active organization is required to send the weekly PR digest.",
            )
        eff = effective_notification_settings(
            db,
            settings,
            org_id=org_id,
            allow_app_fallback=(not strict),
            allow_env_fallback=(not strict),
        )
        if not (eff.oncall_slack_webhook_url or (eff.slack_bot_token and eff.oncall_slack_channel)):
            raise HTTPException(
                status_code=422,
                detail="No Slack webhook or bot channel is configured. Save a Slack webhook first.",
            )
        digest_text, stats = format_weekly_pr_digest(
            db,
            settings,
            org_id=org_id,
            org_login=active_org.github_login if active_org is not None else None,
        )
        db.rollback()
        send_cfg = eff.model_copy(update={"audit_slack_enabled": True})
        ok, method, detail = deliver_oncall_slack_message(
            send_cfg, digest_text, ignore_disabled=True
        )
        if not ok:
            status_code = 422 if method == "none" else 502
            raise HTTPException(
                status_code=status_code,
                detail=detail or "Could not deliver weekly PR digest to Slack.",
            )
        record_audit_log(
            db,
            actor_login=actor,
            action="notifications.weekly_digest_sent",
            resource_type="notifications",
            resource_id="weekly_pr_digest",
            resource_label="Weekly PR digest",
            after=stats,
            org_id=org_id,
        )
        db.commit()
        return {"sent": True, "stats": stats, "preview": digest_text}

    @app.get("/api/settings/paused-users")
    def get_paused_users(
        request: Request,
        db: Session = Depends(get_db),
    ) -> dict[str, Any]:
        org_id = resolve_request_org_id(request, db, settings)
        strict = is_multi_org_strict(db, settings)
        return {
            "authors": load_paused_authors(
                db, org_id=org_id, allow_app_fallback=(not strict)
            )
        }

    @app.put("/api/settings/paused-users")
    def update_paused_users(
        body: PausedUsersPatch,
        request: Request,
        db: Session = Depends(get_db),
    ) -> dict[str, Any]:
        actor = admin_actor_login(require_org_admin(request, settings, db=db))
        org_id = resolve_request_org_id(request, db, settings)
        strict = is_multi_org_strict(db, settings)
        if strict and org_id is None:
            raise HTTPException(
                status_code=403,
                detail="An active organization is required to update paused review authors.",
            )
        before, after = save_paused_authors(
            db,
            body.authors,
            actor=actor,
            org_id=org_id,
            allow_app_fallback=(not strict),
        )
        if before != after:
            record_audit_log(
                db,
                actor_login=actor,
                action="settings.paused_users_updated",
                resource_type="settings",
                resource_id="paused_users",
                resource_label="Paused review authors",
                before={"authors": before},
                after={"authors": after},
                org_id=org_id,
            )
        db.commit()
        return {"authors": after}

    @app.delete("/api/settings/notifications/webhook")
    def delete_notification_webhook(
        request: Request,
        db: Session = Depends(get_db),
    ) -> dict[str, Any]:
        actor = admin_actor_login(require_org_admin(request, settings, db=db))
        org_id = resolve_request_org_id(request, db, settings)
        strict = is_multi_org_strict(db, settings)
        if strict and org_id is None:
            raise HTTPException(
                status_code=403,
                detail="An active organization is required to remove the Slack webhook.",
            )
        before, after = clear_saved_webhook(
            db,
            settings,
            actor=actor,
            org_id=org_id,
            allow_app_fallback=(not strict),
            allow_env_fallback=(not strict),
        )
        changed_before, changed_after = diff_dicts(before, after)
        if changed_before or changed_after:
            record_audit_log(
                db,
                actor_login=actor,
                action="notifications.webhook_cleared",
                resource_type="notifications",
                resource_id="oncall_slack",
                resource_label="OnCall Slack notifications",
                before=changed_before,
                after=changed_after,
                org_id=org_id,
            )
        db.commit()
        return serialize_notification_settings(
            db,
            settings,
            org_id=org_id,
            allow_app_fallback=(not strict),
            allow_env_fallback=(not strict),
        )

    @app.post("/api/settings/notifications/test")
    def test_notification_delivery(
        request: Request,
        body: NotificationTestRequest | None = None,
        db: Session = Depends(get_db),
    ) -> dict[str, Any]:
        actor = admin_actor_login(require_org_admin(request, settings, db=db))
        org_id = resolve_request_org_id(request, db, settings)
        strict = is_multi_org_strict(db, settings)
        if strict and org_id is None:
            raise HTTPException(
                status_code=403,
                detail="An active organization is required to test Slack delivery.",
            )
        override_url: str | None = None
        raw_override = (body.webhook_url or "").strip() if body is not None else ""
        if raw_override:
            try:
                override_url = validate_slack_webhook_url(raw_override)
            except ValueError as exc:
                raise HTTPException(status_code=422, detail=str(exc)) from exc

        notif_settings = effective_notification_settings(
            db,
            settings,
            org_id=org_id,
            allow_app_fallback=(not strict),
            allow_env_fallback=(not strict),
        )
        db.rollback()
        base_url = settings.public_url.rstrip("/")
        test_msg = (
            f":white_check_mark: *Bisect OnCall Slack Test* — triggered by `@{actor}` from Settings.\n"
            f"Daily P0/P1 security alerts and Monday weekly health rollups will post to this channel.\n"
            f"<{base_url}/security|Open Security> · <{base_url}/ci-tests|Open CI/CD & Tests>"
        )
        ok, method, detail = deliver_oncall_slack_message(
            notif_settings,
            test_msg,
            override_webhook_url=override_url,
            ignore_disabled=True,
        )
        if not ok:
            status_code = 422 if method == "none" else 502
            raise HTTPException(status_code=status_code, detail=detail)

        record_audit_log(
            db,
            actor_login=actor,
            action="notifications.test_sent",
            resource_type="notifications",
            resource_id="oncall_slack",
            resource_label="OnCall Slack notifications",
            after={
                "delivery_method": method,
                "webhook_masked": mask_slack_webhook_url(
                    override_url
                    or notif_settings.oncall_slack_webhook_url
                    or notif_settings.slack_webhook_url
                )
                if method == "webhook"
                else None,
            },
            org_id=org_id,
        )
        db.commit()
        return {"ok": True, "delivery_method": method, "detail": detail}

    @app.put("/api/settings/reviewer/agy/credential")
    def install_reviewer_agy_credential(
        body: AgyCredentialPayload,
        request: Request,
        db: Session = Depends(get_db),
    ) -> dict[str, Any]:
        if not settings.agy_runtime_enabled:
            raise HTTPException(status_code=404, detail="CLI backend is disabled on this deployment")
        actor = admin_actor_login(require_org_admin(request, settings, db=db))
        org_id = resolve_request_org_id(request, db, settings)
        _require_agy_enabled_for_org(db, settings, org_id=org_id)
        try:
            result = install_credential_text(body.credential, agy_bin=settings.agy_bin)
        except CredentialError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        _clear_agy_caches()
        record_audit_log(
            db,
            actor_login=actor,
            action="reviewer.agy_credential_installed",
            resource_type="reviewer",
            resource_id="agy_credential",
            resource_label="Antigravity CLI credential",
            after={
                "installed": True,
                "auth_method": (result.get("agy") or {}).get("auth_method"),
            },
            org_id=org_id,
        )
        db.commit()
        return _reviewer_backend_payload(db, settings, org_id=org_id)

    @app.get("/api/settings/reviewer/agy/login")
    def get_reviewer_agy_login(
        request: Request,
        db: Session = Depends(get_db),
    ) -> dict[str, Any]:
        if not settings.agy_runtime_enabled:
            raise HTTPException(status_code=404, detail="CLI backend is disabled on this deployment")
        require_org_admin(request, settings, db=db)
        org_id = resolve_request_org_id(request, db, settings)
        _require_agy_enabled_for_org(db, settings, org_id=org_id)
        return login_state()

    @app.post("/api/settings/reviewer/agy/login/start")
    def start_reviewer_agy_login(
        request: Request,
        db: Session = Depends(get_db),
    ) -> dict[str, Any]:
        if not settings.agy_runtime_enabled:
            raise HTTPException(status_code=404, detail="CLI backend is disabled on this deployment")
        actor = admin_actor_login(require_org_admin(request, settings, db=db))
        org_id = resolve_request_org_id(request, db, settings)
        _require_agy_enabled_for_org(db, settings, org_id=org_id)
        try:
            state = start_login(settings.agy_bin)
        except CredentialError as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc
        record_audit_log(
            db,
            actor_login=actor,
            action="reviewer.agy_login_started",
            resource_type="reviewer",
            resource_id="agy_login",
            resource_label="Antigravity CLI browserless login",
            after={"active": state.get("active", False)},
            org_id=org_id,
        )
        db.commit()
        return state

    @app.post("/api/settings/reviewer/agy/login/complete")
    def complete_reviewer_agy_login(
        body: AgyLoginCodePayload,
        request: Request,
        db: Session = Depends(get_db),
    ) -> dict[str, Any]:
        if not settings.agy_runtime_enabled:
            raise HTTPException(status_code=404, detail="CLI backend is disabled on this deployment")
        actor = admin_actor_login(require_org_admin(request, settings, db=db))
        org_id = resolve_request_org_id(request, db, settings)
        _require_agy_enabled_for_org(db, settings, org_id=org_id)
        try:
            result = complete_login(body.code, agy_bin=settings.agy_bin)
        except CredentialError as exc:
            sanitized_err = str(exc).split("https://", 1)[0].strip()[:200] or "login_failed"
            record_audit_log(
                db,
                actor_login=actor,
                action="reviewer.agy_login_failed",
                resource_type="reviewer",
                resource_id="agy_login",
                resource_label="Antigravity CLI browserless login",
                after={"error": sanitized_err},
                org_id=org_id,
            )
            db.commit()
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        _clear_agy_caches()
        record_audit_log(
            db,
            actor_login=actor,
            action="reviewer.agy_login_completed",
            resource_type="reviewer",
            resource_id="agy_login",
            resource_label="Antigravity CLI browserless login",
            after={"auth_method": (result.get("agy") or {}).get("auth_method")},
            org_id=org_id,
        )
        db.commit()
        return {"completed": True, "reviewer": _reviewer_backend_payload(db, settings, org_id=org_id)}

    @app.post("/api/settings/reviewer/agy/login/cancel")
    def cancel_reviewer_agy_login(
        request: Request,
        db: Session = Depends(get_db),
    ) -> dict[str, Any]:
        if not settings.agy_runtime_enabled:
            raise HTTPException(status_code=404, detail="CLI backend is disabled on this deployment")
        actor = admin_actor_login(require_org_admin(request, settings, db=db))
        org_id = resolve_request_org_id(request, db, settings)
        _require_agy_enabled_for_org(db, settings, org_id=org_id)
        state = cancel_login()
        record_audit_log(
            db,
            actor_login=actor,
            action="reviewer.agy_login_cancelled",
            resource_type="reviewer",
            resource_id="agy_login",
            resource_label="Antigravity CLI browserless login",
            org_id=org_id,
        )
        db.commit()
        return state

    @app.post("/api/settings/repos/{repo_id}/kb-refresh")
    def request_manual_kb_refresh(
        repo_id: int,
        body: KbRefreshRequest,
        request: Request,
        db: Session = Depends(get_db),
    ) -> dict[str, Any]:
        actor = admin_actor_login(require_org_admin(request, settings, db=db))
        org_id = resolve_request_org_id(request, db, settings)
        repo = db.get(Repo, repo_id)
        if repo is None or "/" not in repo.full_name or not _repo_belongs_to_org(db, repo, org_id):
            raise HTTPException(status_code=404, detail="Repository not found.")
        if repo.is_archived:
            raise HTTPException(status_code=409, detail="Cannot refresh knowledge base for an archived repository.")
        recover_stale_kb_refresh_jobs(db)
        existing = db.scalar(
            select(KbRefreshJob)
            .where(KbRefreshJob.repo_id == repo.id, KbRefreshJob.status.in_(("queued", "running")))
            .order_by(KbRefreshJob.id.desc())
            .limit(1)
        )
        if existing is not None:
            return {"status": "already_queued", "job": _serialize_kb_refresh_job(existing)}
        has_snapshot = (
            db.scalar(
                select(KbSnapshot.id)
                .where(KbSnapshot.repo_id == repo.id, KbSnapshot.is_current.is_(True))
                .limit(1)
            )
            is not None
        )
        effective_mode = "full" if (body.mode == "full" or not has_snapshot) else "incremental"
        job = KbRefreshJob(
            repo_id=repo.id,
            mode=effective_mode,
            status="queued",
            requested_by=actor,
        )
        db.add(job)
        try:
            db.flush()
        except IntegrityError:
            db.rollback()
            winner = db.scalar(
                select(KbRefreshJob)
                .where(KbRefreshJob.repo_id == repo.id, KbRefreshJob.status.in_(("queued", "running")))
                .order_by(KbRefreshJob.id.desc())
                .limit(1)
            )
            if winner is None:
                raise HTTPException(status_code=409, detail="A KB refresh job is already active.") from None
            return {"status": "already_queued", "job": _serialize_kb_refresh_job(winner)}
        record_audit_log(
            db,
            actor_login=actor,
            action="kb.refresh_requested",
            resource_type="kb",
            resource_id=repo.id,
            resource_label=repo.full_name,
            after={
                "mode": effective_mode,
                "kb_tier": normalize_kb_tier(repo.kb_tier),
                "job_id": job.id,
            },
            org_id=repo.org_id if repo.org_id is not None else org_id,
        )
        db.commit()
        db.refresh(job)
        dispatch_cloudflare_job(
            "kb_refresh",
            job.id,
            repo.org_id if repo.org_id is not None else org_id,
            settings,
        )
        return {"status": "queued", "job": _serialize_kb_refresh_job(job)}

    @app.post("/api/settings/sync-org")
    def trigger_org_sync(
        request: Request,
        db: Session = Depends(get_db),
    ) -> dict[str, Any]:
        actor = admin_actor_login(require_org_admin(request, settings, db=db))
        active_org = resolve_request_org(request, db, settings)
        target_org_login = active_org.github_login if active_org is not None else settings.github_org
        org_id = active_org.id if active_org is not None else None
        if not (has_configured_github_app(settings, db=db) or settings.github_token):
            raise HTTPException(status_code=503, detail="GitHub credentials are not configured on the API server.")
        is_personal_account = (
            active_org is not None
            and str(active_org.account_type or "").strip().lower() == "user"
        )
        if is_personal_account:
            members_synced, teams_synced = 0, 0
        else:
            if not _org_sync_lock.acquire(blocking=False):
                raise HTTPException(
                    status_code=409, detail="An organization sync is already in progress."
                )
            try:
                with _open_app_github_client(
                    db,
                    org_id=org_id,
                    installation_id=active_org.installation_id if active_org is not None else None,
                ) as gh:
                    members_synced, teams_synced = sync_org_members_and_teams(
                        db, gh, target_org_login, {}, org_id=org_id, raise_on_error=True
                    )
            except Exception as exc:
                db.rollback()
                raise HTTPException(
                    status_code=502, detail=f"GitHub org sync failed: {str(exc)[:200]}"
                ) from exc
            finally:
                _org_sync_lock.release()
        clear_org_role_cache()
        if org_id is not None:
            admins_count = int(
                db.scalar(
                    select(func.count(OrgMembership.id)).where(
                        OrgMembership.org_id == org_id,
                        OrgMembership.role == "admin",
                    )
                )
                or 0
            )
            members_count = int(
                db.scalar(
                    select(func.count(OrgMembership.id)).where(
                        OrgMembership.org_id == org_id,
                        or_(OrgMembership.role != "admin", OrgMembership.role.is_(None)),
                    )
                )
                or 0
            )
        else:
            admins_count = int(
                db.scalar(
                    select(func.count(GitHubUser.id)).where(
                        GitHubUser.is_org_member.is_(True),
                        GitHubUser.org_role == "admin",
                    )
                )
                or 0
            )
            members_count = int(
                db.scalar(
                    select(func.count(GitHubUser.id)).where(
                        GitHubUser.is_org_member.is_(True),
                        or_(GitHubUser.org_role != "admin", GitHubUser.org_role.is_(None)),
                    )
                )
                or 0
            )
        summary = {
            "members_synced": members_synced,
            "teams_synced": teams_synced,
            "admins_count": admins_count,
            "members_count": members_count,
        }
        record_audit_log(
            db,
            actor_login=actor,
            action="org.synced",
            resource_type="org",
            resource_id=target_org_login,
            resource_label=target_org_login,
            after=summary,
            org_id=org_id,
        )
        db.commit()
        return {"status": "synced", "org": target_org_login, **summary}

    @app.get("/api/settings/audit")
    def list_admin_audit_logs(
        request: Request,
        resource_type: str | None = None,
        action: str | None = None,
        search: str | None = None,
        limit: int = Query(default=50, ge=1, le=200),
        offset: int = Query(default=0, ge=0),
        db: Session = Depends(get_db),
    ) -> dict[str, Any]:
        org_id = resolve_request_org_id(request, db, settings)
        stmt = select(AdminAuditLog)
        count_stmt = select(func.count(AdminAuditLog.id))
        org_clause = org_id_filter_clause(AdminAuditLog.org_id, org_id, db, settings)
        if org_clause is not None:
            stmt = stmt.where(org_clause)
            count_stmt = count_stmt.where(org_clause)
        if resource_type and resource_type != "all":
            stmt = stmt.where(AdminAuditLog.resource_type == resource_type)
            count_stmt = count_stmt.where(AdminAuditLog.resource_type == resource_type)
        if action and action != "all":
            stmt = stmt.where(AdminAuditLog.action == action)
            count_stmt = count_stmt.where(AdminAuditLog.action == action)
        if search and search.strip():
            pattern = f"%{_escape_like(search.strip())}%"
            cond = or_(
                AdminAuditLog.actor_login.ilike(pattern, escape="\\"),
                AdminAuditLog.resource_label.ilike(pattern, escape="\\"),
                AdminAuditLog.action.ilike(pattern, escape="\\"),
            )
            stmt = stmt.where(cond)
            count_stmt = count_stmt.where(cond)
        total = int(db.scalar(count_stmt) or 0)
        rows = db.scalars(
            stmt.order_by(AdminAuditLog.created_at.desc(), AdminAuditLog.id.desc())
            .offset(offset)
            .limit(limit)
        ).all()
        return {
            "total": total,
            "limit": limit,
            "offset": offset,
            "has_more": offset + len(rows) < total,
            "items": [_serialize_audit_log(r) for r in rows],
        }

    @app.get("/api/auto-merge/events")
    def list_auto_merge_events(
        request: Request,
        repo: str | None = None,
        action: str | None = None,
        pr: int | None = Query(default=None, ge=1),
        limit: int = Query(default=50, ge=1, le=200),
        offset: int = Query(default=0, ge=0, le=50_000),
        db: Session = Depends(get_db),
    ) -> dict[str, Any]:
        org_id = resolve_request_org_id(request, db, settings)
        stmt = (
            select(AutoMergeEvent, Repo.full_name, PullRequest.title, PullRequest.url)
            .join(Repo, Repo.id == AutoMergeEvent.repo_id)
            .outerjoin(
                PullRequest,
                and_(
                    PullRequest.repo_id == AutoMergeEvent.repo_id,
                    PullRequest.number == AutoMergeEvent.pr_number,
                ),
            )
        )
        count_stmt = select(func.count(AutoMergeEvent.id)).join(Repo, Repo.id == AutoMergeEvent.repo_id)
        org_clause = org_id_filter_clause(Repo.org_id, org_id, db, settings)
        if org_clause is not None:
            stmt = stmt.where(org_clause)
            count_stmt = count_stmt.where(org_clause)
        if repo and repo != "all":
            cond = (Repo.full_name == repo) | (Repo.name == repo)
            stmt = stmt.where(cond)
            count_stmt = count_stmt.where(cond)
        if action and action != "all":
            stmt = stmt.where(AutoMergeEvent.action == action)
            count_stmt = count_stmt.where(AutoMergeEvent.action == action)
        if pr is not None:
            stmt = stmt.where(AutoMergeEvent.pr_number == pr)
            count_stmt = count_stmt.where(AutoMergeEvent.pr_number == pr)
        total = int(db.scalar(count_stmt) or 0)
        rows = (
            db.execute(
                stmt.order_by(AutoMergeEvent.created_at.desc(), AutoMergeEvent.id.desc())
                .offset(offset)
                .limit(limit)
            ).all()
            if total > offset
            else []
        )
        return {
            "total": total,
            "limit": limit,
            "offset": offset,
            "has_more": offset + len(rows) < total,
            "items": [
                _serialize_auto_merge_event(
                    ev,
                    repo_name,
                    pr_title or "",
                    pr_url or "",
                )
                for ev, repo_name, pr_title, pr_url in rows
            ],
        }

    @app.post("/api/pulls/retrigger")
    def retrigger_pull_review(
        body: RetriggerRequest, request: Request, db: Session = Depends(get_db)
    ) -> dict[str, Any]:
        org_id = resolve_request_org_id(request, db, settings)
        repo_key = body.repo.strip()
        repo_stmt = select(Repo).where((Repo.full_name == repo_key) | (Repo.name == repo_key))
        org_clause = org_id_filter_clause(Repo.org_id, org_id, db, settings)
        if org_clause is not None:
            repo_stmt = repo_stmt.where(org_clause)
        repo_row = db.scalar(repo_stmt)
        if repo_row is None or "/" not in repo_row.full_name:
            raise HTTPException(status_code=404, detail="Repository not found.")
        if not repo_row.reviews_enabled:
            raise HTTPException(
                status_code=400, detail="Automated reviews are disabled for this repository."
            )
        owner, name = repo_row.full_name.split("/", 1)
        repo_id_val = repo_row.id
        repo_full_name = repo_row.full_name
        repo_org_id = repo_row.org_id if repo_row.org_id is not None else org_id
        repo_org = db.get(Organization, repo_row.org_id) if repo_row.org_id is not None else None
        repo_inst_id = repo_org.installation_id if repo_org is not None else None
        use_db_gh = repo_inst_id is not None or (
            not settings.has_github_app
            and not settings.github_token
            and has_configured_github_app(settings, db=db)
        )
        eff_backend = resolve_backend(db, settings, org_id=repo_org_id)
        # Release any open DB transaction before outbound GitHub HTTP I/O.
        db.rollback()
        try:
            if use_db_gh:
                try:
                    gh_ctx = create_github_client(
                        settings,
                        installation_id=repo_inst_id,
                        repositories=[name],
                        db=db,
                        timeout=10.0,
                        max_retries=1,
                    )
                except TypeError:
                    gh_ctx = create_github_client(
                        settings, installation_id=repo_inst_id, db=db
                    )
            else:
                try:
                    gh_ctx = create_github_client(
                        settings, repositories=[name], timeout=10.0, max_retries=1
                    )
                except TypeError:
                    gh_ctx = create_github_client(settings)
            if use_db_gh:
                db.rollback()
            with gh_ctx as gh:
                live_pr = gh.get_pull_request(owner, name, body.pr_number)
        except httpx.HTTPStatusError as exc:
            if exc.response.status_code == 404:
                raise HTTPException(status_code=404, detail="Pull request not found on GitHub.") from exc
            raise HTTPException(
                status_code=502,
                detail=f"GitHub API returned {exc.response.status_code} while loading PR.",
            ) from exc
        except httpx.HTTPError as exc:
            raise HTTPException(
                status_code=502, detail="Could not reach GitHub API while loading PR."
            ) from exc

        pr_state = str(live_pr.get("state") or "").lower()
        if pr_state != "open":
            raise HTTPException(status_code=409, detail="Only open pull requests can be retriggered.")
        head_sha = str((live_pr.get("head") or {}).get("sha") or "")
        if not head_sha:
            raise HTTPException(status_code=422, detail="Pull request head SHA is unavailable.")
        pr_author = str((live_pr.get("user") or {}).get("login") or "") or None
        session_user = getattr(request.state, "user", None)
        actor = str(session_user["login"]) if (session_user and session_user.get("login")) else None
        trigger_settings = (
            settings
            if eff_backend == settings.backend
            else settings.model_copy(update={"backend": eff_backend})
        )
        ok, reason = check_trigger_authorized(
            triggered_by=actor,
            pr_author=pr_author,
            settings=trigger_settings,
        )
        if not ok:
            raise HTTPException(status_code=403, detail=reason or "Not authorized to trigger reviews.")

        repo_row_fresh = db.get(Repo, repo_id_val)
        if repo_row_fresh is None:
            raise HTTPException(status_code=404, detail="Repository not found.")
        cleaned_hint = (body.hint or "").strip() or None
        job = enqueue_review_job(
            db,
            repo=repo_row_fresh,
            pr_number=body.pr_number,
            head_sha=head_sha,
            trigger_type="retrigger",
            triggered_by=actor,
            trigger_hint=cleaned_hint,
            effort_override=body.effort_override,
            shadow_mode=False,
        )
        if job is None:
            existing = db.scalar(
                select(ReviewJob)
                .where(
                    ReviewJob.repo_id == repo_id_val,
                    ReviewJob.pr_number == body.pr_number,
                    ReviewJob.head_sha == head_sha,
                    ReviewJob.shadow_mode.is_(False),
                    ReviewJob.trigger_type.notin_(tuple(NON_REVIEW_TRIGGER_TYPES)),
                    ReviewJob.status.in_(("queued", "running")),
                )
                .order_by(ReviewJob.id.desc())
                .limit(1)
            )
            if existing is None:
                raise HTTPException(status_code=422, detail="Could not enqueue review for head SHA.")
            return {
                "status": "already_queued",
                "job_id": existing.id,
                "repository": repo_full_name,
                "pr_number": body.pr_number,
                "head_sha": head_sha,
            }

        db.commit()
        dispatch_cloudflare_job("review", job.id, repo_org_id, settings)
        publish_coordinator_event(
            repo_org_id,
            "job.queued",
            {
                "job_id": job.id,
                "repository": repo_full_name,
                "pr_number": body.pr_number,
                "trigger_type": "retrigger",
            },
            settings,
        )
        return {
            "status": "queued",
            "job_id": job.id,
            "repository": repo_full_name,
            "pr_number": body.pr_number,
            "head_sha": head_sha,
        }

    @app.get("/api/pulls/{run_id}")
    def get_review_detail(
        run_id: int, request: Request, db: Session = Depends(get_db)
    ) -> dict[str, Any]:
        org_id = resolve_request_org_id(request, db, settings)
        run = db.get(BotReviewRun, run_id)
        if run is None:
            raise HTTPException(status_code=404, detail="Review run not found")
        repo = db.get(Repo, run.repo_id)
        if is_multi_org_strict(db, settings) and not _repo_belongs_to_org(db, repo, org_id):
            raise HTTPException(status_code=404, detail="Review run not found")
        repo_name = repo.full_name if repo else ""
        pr_meta_row = (
            db.execute(
                select(PullRequest.title, PullRequest.url).where(
                    PullRequest.id == run.pull_request_id
                )
            ).first()
            if run.pull_request_id is not None
            else db.execute(
                select(PullRequest.title, PullRequest.url).where(
                    PullRequest.repo_id == run.repo_id, PullRequest.number == run.pr_number
                )
            ).first()
        )
        pr_title_str = str(pr_meta_row[0] or "") if pr_meta_row else ""
        pr_url_str = str(pr_meta_row[1] or "") if pr_meta_row else ""
        findings = db.scalars(
            select(BotFinding).where(BotFinding.run_id == run.id).order_by(BotFinding.severity, BotFinding.id)
        ).all()
        usage = TokenUsage(
            prompt_tokens=run.prompt_tokens or 0,
            cached_tokens=run.cached_tokens or 0,
            output_tokens=run.output_tokens or 0,
            thinking_tokens=run.thinking_tokens or 0,
        )
        cache_pct = round(usage.cache_hit_rate * 100.0, 1) if usage.prompt_tokens > 0 else None
        expected_trace_org_id = (
            repo.org_id if (repo is not None and repo.org_id is not None) else org_id
        )
        resolved_trace = hydrate_trace_json(
            run.trace_json,
            run.trace_r2_key,
            settings,
            expected_org_id=expected_trace_org_id,
        )
        effort_reason, prereview_id, prereview_by = _extract_trace_prereview_meta(resolved_trace)
        fallback_from, fallback_reason = _extract_trace_fallback_meta(resolved_trace)
        cli_cal: dict[str, Any] | None = None
        weekly_window_start: datetime | None = None
        if is_cli_plan_run(run.backend, resolved_trace, source=run.source):
            org_agy_local = is_org_agy_allowed(
                db, settings, org_id=expected_trace_org_id, require_local_runtime=True
            )
            parsed_live = (
                _live_parsed_agy_quota(settings.agy_bin, allow_cold_sync=False)[1]
                if org_agy_local
                else None
            )
            cli_cal = resolve_cli_quota_calibration(db, live_quota=parsed_live)
            weekly_window_start = resolve_live_weekly_window_start(parsed_live)
        cli = extract_run_cli_usage(run, cli_cal, weekly_window_start=weekly_window_start)
        trace_dict = resolved_trace if isinstance(resolved_trace, dict) else {}
        prereview_payload: dict[str, Any] | None = None
        if prereview_id is not None:
            prereview_row = db.get(LocalPrereview, prereview_id)
            if prereview_row is not None and prereview_row.repo_id == run.repo_id:
                prereview_payload = serialize_prereview(prereview_row, repo_name)
                prereview_by = prereview_by or prereview_row.reviewer_login
            elif prereview_row is not None:
                prereview_id = None
                prereview_by = None
        am_rows = db.scalars(
            select(AutoMergeEvent)
            .where(AutoMergeEvent.run_id == run.id)
            .order_by(AutoMergeEvent.created_at.asc(), AutoMergeEvent.id.asc())
        ).all()
        ci_failure_rows = db.scalars(
            select(CiFailureAnalysis)
            .where(
                CiFailureAnalysis.repo_id == run.repo_id,
                CiFailureAnalysis.pr_number == run.pr_number,
                CiFailureAnalysis.status == "completed",
            )
            .order_by(CiFailureAnalysis.id.desc())
            .limit(5)
        ).all()
        serialized_ci_failures = [
            {
                "id": cf.id,
                "workflow_run_id": cf.workflow_run_id,
                "workflow_name": cf.workflow_name,
                "workflow_url": cf.workflow_url,
                "head_sha": cf.head_sha,
                "classification": cf.classification,
                "root_cause_summary": cf.root_cause_summary,
                "suggested_fix": cf.suggested_fix,
                "failing_jobs": cf.failing_jobs_json or [],
                "matched_flakes": cf.matched_flakes_json or [],
                "created_at": cf.created_at.isoformat() if cf.created_at else None,
            }
            for cf in ci_failure_rows
        ]
        serialized_findings = [
            {
                "id": f.id,
                "path": f.path,
                "start_line": f.start_line,
                "end_line": f.end_line,
                "severity": f.severity,
                "is_security": f.is_security,
                "title": f.title,
                "body": f.body,
                "verification_note": f.verification_note,
                "suggested_fix": f.suggested_fix,
                "kb_doc_path": f.kb_doc_path,
                "status": f.status,
                "status_reason": f.status_reason,
                "resolved_by_pr_number": f.resolved_by_pr_number,
                "resolved_by_pr_url": (
                    github_pr_url(repo_name, f.resolved_by_pr_number)
                    if f.resolved_by_pr_number is not None
                    else None
                ),
                "resolved_by_commit_sha": f.resolved_by_commit_sha,
                "resolved_by_commit_url": github_commit_url(repo_name, f.resolved_by_commit_sha),
                "resolution_note": f.resolution_note,
                "url": f.url,
                "agent_prompt": render_finding_agent_prompt(
                    path=f.path,
                    start_line=f.start_line,
                    end_line=f.end_line,
                    severity=f.severity,
                    title=f.title,
                    body=f.body,
                    suggested_fix=f.suggested_fix or "",
                    verification_note=f.verification_note or "",
                    repo_full_name=repo_name,
                    pr_number=run.pr_number,
                ),
            }
            for f in findings
        ]
        open_for_prompt = [f for f in serialized_findings if f["status"] == "open"] or serialized_findings
        fix_all_prompt = (
            render_pr_fix_all_agent_prompt(
                open_for_prompt,
                repo_full_name=repo_name,
                pr_number=run.pr_number,
                ci_failures=serialized_ci_failures,
            )
            if (open_for_prompt or serialized_ci_failures)
            else None
        )
        return {
            "id": run.id,
            "source": run.source,
            "backend": run.backend,
            "billing_mode": cli["billing_mode"],
            "is_cli_plan": cli["is_cli_plan"],
            "cli_weekly_usage_pct": (
                round(cli["cli_weekly_usage_pct"], 2)
                if cli["cli_weekly_usage_pct"] is not None
                else None
            ),
            "cli_5h_usage_pct": (
                round(cli["cli_5h_usage_pct"], 2)
                if cli["cli_5h_usage_pct"] is not None
                else None
            ),
            "cli_usage_method": cli["cli_usage_method"],
            "cli_quota_before": trace_dict.get("cli_quota_before"),
            "cli_quota_after": trace_dict.get("cli_quota_after"),
            "cli_quota_calibration": cli_cal if cli["is_cli_plan"] else None,
            "fallback_from_backend": fallback_from,
            "fallback_reason": fallback_reason,
            "shadow_mode": run.shadow_mode,
            "conversation_id": run.conversation_id,
            "repository": repo_name,
            "pr_number": run.pr_number,
            "pr_title": pr_title_str,
            "pr_url": github_pr_url(repo_name, run.pr_number, pr_url_str or None),
            "pr_author": run.pr_author_login,
            "triggered_by": run.triggered_by,
            "trigger_hint": run.trigger_hint,
            "round_number": run.round_number,
            "base_sha": run.base_sha,
            "head_sha": run.head_sha,
            "prev_reviewed_sha": run.prev_reviewed_sha,
            "status": run.status,
            "error_message": run.error_message,
            "confidence_score": run.confidence_score,
            "impact_level": run.impact_level,
            "summary_markdown": run.summary_markdown,
            "mermaid_diagram": run.mermaid_diagram,
            "model": run.model,
            "thinking_level": run.thinking_level,
            "effort_reason": effort_reason,
            "local_prereview_id": prereview_id,
            "local_prereview_by": prereview_by,
            "local_prereview": prereview_payload,
            "turns_used": run.turns_used,
            "prompt_tokens": usage.prompt_tokens,
            "uncached_prompt_tokens": usage.uncached_prompt_tokens,
            "cached_tokens": usage.cached_tokens,
            "output_tokens": usage.output_tokens,
            "thinking_tokens": usage.thinking_tokens,
            "cache_hit_pct": cache_pct,
            "cost_usd": run.cost_usd,
            "cost_breakdown": compute_cost_breakdown(run.model, usage).to_dict(digits=6)
            if run.source == "bisect"
            else None,
            "latency_ms": run.latency_ms,
            "budget_exhausted": run.budget_exhausted,
            "verifier_completed": run.verifier_completed,
            "injection_detected": run.injection_detected,
            "started_at": run.started_at.isoformat(),
            "completed_at": run.completed_at.isoformat() if run.completed_at else None,
            "traces": resolved_trace,
            "auto_merge_events": [
                _serialize_auto_merge_event(ev, repo_name, pr_title_str, pr_url_str)
                for ev in am_rows
            ],
            "assessed_risks": trace_dict.get("assessed_risks") or [],
            "code_tour": trace_dict.get("code_tour") or [],
            "runtime_verify": trace_dict.get("runtime_verify") or [],
            "suggested_reviewers": trace_dict.get("suggested_reviewers"),
            "ci_failures": serialized_ci_failures,
            "fix_all_prompt": fix_all_prompt,
            "findings": serialized_findings,
        }

    @app.get("/api/pulls/{run_id}/live")
    def get_review_live_github_state(
        run_id: int,
        request: Request,
        include_files: bool = True,
        db: Session = Depends(get_db),
    ) -> dict[str, Any]:
        """Fetch live GitHub mergeability, CI check runs, and PR file patches for the PR Cockpit."""
        org_id = resolve_request_org_id(request, db, settings)
        run_meta = db.execute(
            select(
                BotReviewRun.repo_id,
                BotReviewRun.pr_number,
                BotReviewRun.head_sha,
            ).where(BotReviewRun.id == run_id)
        ).first()
        if run_meta is None:
            raise HTTPException(status_code=404, detail="Review run not found")
        repo_id_val, pr_number, run_head_sha = (
            int(run_meta[0]),
            int(run_meta[1]),
            run_meta[2],
        )
        repo = db.get(Repo, repo_id_val)
        if repo is None or "/" not in repo.full_name or not _repo_belongs_to_org(db, repo, org_id):
            raise HTTPException(status_code=404, detail="Repository not found")
        repo_full_name = repo.full_name
        owner, name = repo_full_name.split("/", 1)
        repo_inst_id = resolve_org_installation_id(db, repo=repo, settings=settings)
        use_db_gh = repo_inst_id is not None or (
            not settings.has_github_app
            and not settings.github_token
            and has_configured_github_app(settings, db=db)
        )
        # Release any read transaction before outbound GitHub HTTP calls.
        db.rollback()
        try:
            try:
                gh_ctx = (
                    create_github_client(
                        settings,
                        installation_id=repo_inst_id,
                        repositories=[name],
                        db=db,
                        timeout=10.0,
                        max_retries=0,
                    )
                    if use_db_gh
                    else create_github_client(
                        settings, repositories=[name], timeout=10.0, max_retries=0
                    )
                )
            except TypeError:
                gh_ctx = (
                    create_github_client(
                        settings,
                        installation_id=repo_inst_id,
                        db=db,
                        timeout=10.0,
                        max_retries=0,
                    )
                    if use_db_gh
                    else create_github_client(settings, timeout=10.0, max_retries=0)
                )
            if use_db_gh:
                db.rollback()
            with gh_ctx as gh:
                pr_data = gh.get_pull_request(owner, name, pr_number)
                live_head_sha = str((pr_data.get("head") or {}).get("sha") or run_head_sha or "")

                def _fetch_checks() -> list[dict[str, Any]]:
                    if not live_head_sha:
                        return []
                    try:
                        return list(gh.get_commit_check_runs(owner, name, live_head_sha))
                    except Exception as exc:
                        logger.warning(
                            "Failed to fetch check runs for %s#%d@%s: %s",
                            repo_full_name,
                            pr_number,
                            live_head_sha[:7],
                            exc,
                        )
                        return []

                def _fetch_combined() -> dict[str, Any]:
                    if not live_head_sha:
                        return {}
                    try:
                        return dict(gh.get_commit_combined_status(owner, name, live_head_sha))
                    except Exception as exc:
                        logger.warning(
                            "Failed to fetch combined status for %s#%d@%s: %s",
                            repo_full_name,
                            pr_number,
                            live_head_sha[:7],
                            exc,
                        )
                        return {}

                def _fetch_files() -> list[dict[str, Any]]:
                    if not include_files:
                        return []
                    try:
                        return _list_pr_files_bounded(gh, owner, name, pr_number, max_pages=1)
                    except Exception as exc:
                        logger.warning(
                            "Failed to fetch PR files for %s#%d: %s",
                            repo_full_name,
                            pr_number,
                            exc,
                        )
                        return []

                with ThreadPoolExecutor(max_workers=3) as pool:
                    fut_checks = pool.submit(_fetch_checks)
                    fut_combined = pool.submit(_fetch_combined)
                    fut_files = pool.submit(_fetch_files)
                    raw_checks = fut_checks.result()
                    combined = fut_combined.result()
                    raw_files = fut_files.result()
        except Exception as exc:
            return {
                "available": False,
                "error": str(exc)[:300],
                "checks": [],
                "files": [],
            }

        raw_statuses = [st for st in (combined.get("statuses") or []) if isinstance(st, dict)]
        checks_total = len(raw_checks) + len(raw_statuses)
        checks: list[dict[str, Any]] = []
        for c in raw_checks[:40]:
            checks.append(
                {
                    "name": str(c.get("name") or "check"),
                    "status": str(c.get("status") or ""),
                    "conclusion": c.get("conclusion"),
                    "html_url": c.get("html_url") or c.get("details_url"),
                    "source": "check_run",
                }
            )
        for st in raw_statuses[:20]:
            checks.append(
                {
                    "name": str(st.get("context") or "status"),
                    "status": "completed",
                    "conclusion": str(st.get("state") or ""),
                    "html_url": st.get("target_url"),
                    "source": "commit_status",
                }
            )
        files: list[dict[str, Any]] = []
        for f in raw_files[:60]:
            if not isinstance(f, dict) or not f.get("filename"):
                continue
            patch_str = str(f.get("patch") or "")
            truncated = len(patch_str) > 16_000
            files.append(
                {
                    "filename": str(f["filename"]),
                    "status": str(f.get("status") or "modified"),
                    "additions": int(f.get("additions") or 0),
                    "deletions": int(f.get("deletions") or 0),
                    "patch": patch_str[:16_000],
                    "truncated": truncated,
                }
            )
        changed_files_count = int(pr_data.get("changed_files") or len(files))
        return {
            "available": True,
            "state": str(pr_data.get("state") or "").upper(),
            "merged": bool(pr_data.get("merged", False)),
            "draft": bool(pr_data.get("draft", False)),
            "mergeable": pr_data.get("mergeable"),
            "mergeable_state": str(pr_data.get("mergeable_state") or ""),
            "base_ref": str((pr_data.get("base") or {}).get("ref") or ""),
            "head_ref": str((pr_data.get("head") or {}).get("ref") or ""),
            "head_sha": live_head_sha,
            "additions": int(pr_data.get("additions") or 0),
            "deletions": int(pr_data.get("deletions") or 0),
            "changed_files_count": changed_files_count,
            "checks_total": checks_total,
            "files_truncated": include_files and changed_files_count > len(files),
            "checks": checks,
            "files": files,
        }

    @app.post("/api/pulls/{run_id}/chat")
    def chat_with_pr(
        run_id: int,
        body: PrChatRequest,
        request: Request,
        db: Session = Depends(get_db),
    ) -> dict[str, Any]:
        """Answer an engineer's follow-up question grounded in the PR diff, findings, and CI state."""
        org_id = resolve_request_org_id(request, db, settings)
        run = db.scalar(
            select(BotReviewRun)
            .where(BotReviewRun.id == run_id)
            .options(defer(BotReviewRun.trace_json), defer(BotReviewRun.mermaid_diagram))
        )
        if run is None:
            raise HTTPException(status_code=404, detail="Review run not found")
        repo = db.get(Repo, run.repo_id)
        if repo is None or "/" not in repo.full_name or not _repo_belongs_to_org(db, repo, org_id):
            raise HTTPException(status_code=404, detail="Repository not found")
        pr_title_val = (
            db.scalar(select(PullRequest.title).where(PullRequest.id == run.pull_request_id))
            if run.pull_request_id is not None
            else db.scalar(
                select(PullRequest.title).where(
                    PullRequest.repo_id == run.repo_id, PullRequest.number == run.pr_number
                )
            )
        )
        findings = db.scalars(
            select(BotFinding).where(BotFinding.run_id == run.id).order_by(BotFinding.severity, BotFinding.id)
        ).all()
        ci_rows = db.scalars(
            select(CiFailureAnalysis)
            .where(
                CiFailureAnalysis.repo_id == run.repo_id,
                CiFailureAnalysis.pr_number == run.pr_number,
                CiFailureAnalysis.status == "completed",
            )
            .order_by(CiFailureAnalysis.id.desc())
            .limit(5)
        ).all()
        effective_org_id = repo.org_id if repo.org_id is not None else org_id
        run_settings = effective_settings(db, settings, org_id=effective_org_id)
        if run_settings.backend != "agy":
            from roe_bisect.worker import check_org_spend_budget

            budget_ok, budget_reason = (
                check_org_spend_budget(db, run_settings, org_id=effective_org_id)
                if effective_org_id is not None
                else check_org_spend_budget(db, run_settings)
            )
            if not budget_ok:
                raise HTTPException(status_code=429, detail=budget_reason)

        repo_inst_id = resolve_org_installation_id(db, repo=repo, settings=settings)
        use_db_gh = repo_inst_id is not None or (
            not settings.has_github_app
            and not settings.github_token
            and has_configured_github_app(settings, db=db)
        )

        auth_user = getattr(request.state, "user", None)
        asker_login = (
            str(auth_user.get("login"))
            if isinstance(auth_user, dict) and auth_user.get("login")
            else "local"
        )
        repo_full_name = repo.full_name
        pr_number = run.pr_number
        pr_title = str(pr_title_val) if pr_title_val else f"PR #{run.pr_number}"
        head_sha = run.head_sha or ""
        summary_md = run.summary_markdown or ""
        findings_ctx = [
            {
                "path": f.path,
                "start_line": f.start_line,
                "severity": f.severity,
                "status": f.status,
                "title": f.title,
                "body": f.body,
            }
            for f in findings
        ]
        ci_ctx = [
            {
                "workflow_name": cf.workflow_name,
                "classification": cf.classification,
                "root_cause_summary": cf.root_cause_summary,
            }
            for cf in ci_rows
        ]
        # Release DB transaction before outbound GitHub & LLM I/O.
        metering_sf = (
            sessionmaker(
                bind=db.get_bind(), autoflush=False, autocommit=False, expire_on_commit=False
            )
            if app.dependency_overrides.get(get_db) is not None
            else get_session_factory()
        )
        db.rollback()

        file_patches: list[dict[str, Any]] = []
        owner, name = repo_full_name.split("/", 1)
        try:
            try:
                gh_ctx = (
                    create_github_client(
                        settings,
                        installation_id=repo_inst_id,
                        repositories=[name],
                        db=db,
                        timeout=10.0,
                        max_retries=0,
                    )
                    if use_db_gh
                    else create_github_client(
                        settings, repositories=[name], timeout=10.0, max_retries=0
                    )
                )
            except TypeError:
                gh_ctx = (
                    create_github_client(
                        settings,
                        installation_id=repo_inst_id,
                        db=db,
                        timeout=10.0,
                        max_retries=0,
                    )
                    if use_db_gh
                    else create_github_client(settings, timeout=10.0, max_retries=0)
                )
            if use_db_gh:
                db.rollback()
            with gh_ctx as gh:
                raw_files = _list_pr_files_bounded(gh, owner, name, pr_number, max_pages=1)
                for f in raw_files[:40]:
                    if isinstance(f, dict) and f.get("filename"):
                        file_patches.append(
                            {
                                "filename": str(f["filename"]),
                                "additions": int(f.get("additions") or 0),
                                "deletions": int(f.get("deletions") or 0),
                                "patch": str(f.get("patch") or "")[:4_000],
                            }
                        )
        except Exception as exc:
            logger.warning(
                "Failed to fetch PR file patches for chat on %s#%d: %s",
                repo_full_name,
                pr_number,
                exc,
            )

        try:
            with metering_session_scope(metering_sf):
                reply, _usage, cost, model = answer_pr_question(
                    run_settings,
                    repo_full_name=repo_full_name,
                    pr_number=pr_number,
                    pr_title=pr_title,
                    head_sha=head_sha,
                    summary_markdown=summary_md,
                    findings=findings_ctx,
                    ci_failures=ci_ctx,
                    file_patches=file_patches,
                    history=body.history,
                    question=body.question,
                    asker_login=asker_login,
                )
        except Exception as exc:
            raise HTTPException(
                status_code=502, detail=f"PR chat assistant failed: {str(exc)[:240]}"
            ) from exc
        return {
            "answer": reply.answer,
            "cited_files": reply.cited_files,
            "injection_detected": reply.injection_detected,
            "model": model,
            "cost_usd": round(cost, 6),
        }

    @app.get("/api/kb/repos")
    def list_kb_repos(request: Request, db: Session = Depends(get_db)) -> dict[str, Any]:
        org_id = resolve_request_org_id(request, db, settings)
        strict_multi = is_multi_org_strict(db, settings)
        snap_stmt = (
            select(
                KbSnapshot.id,
                KbSnapshot.version_id,
                KbSnapshot.commit_sha,
                KbSnapshot.created_at,
                Repo.name,
                Repo.full_name,
                Repo.kb_tier,
            )
            .join(Repo, Repo.id == KbSnapshot.repo_id)
            .where(KbSnapshot.is_current.is_(True))
            .order_by(Repo.full_name)
        )
        org_clause = org_id_filter_clause(Repo.org_id, org_id, db, settings)
        if org_clause is not None:
            snap_stmt = snap_stmt.where(org_clause)
        snaps = db.execute(snap_stmt).all()

        # Batch section counts for all current snapshots in 1 D1 /batch round-trip.
        counts_by_snap: dict[int, dict[str, int]] = {}
        snap_ids = [int(row[0]) for row in snaps]
        if snap_ids:
            count_stmts = [
                select(KbDoc.snapshot_id, KbDoc.section, func.count(KbDoc.id))
                .where(KbDoc.snapshot_id.in_(snap_ids[idx : idx + 80]))
                .group_by(KbDoc.snapshot_id, KbDoc.section)
                for idx in range(0, len(snap_ids), 80)
            ]
            for res_cnt in execute_read_batch(db, count_stmts):
                for sid, sec, cnt in res_cnt.all():
                    counts_by_snap.setdefault(int(sid), {})[str(sec)] = int(cnt or 0)

        items = []
        seen: set[str] = set()
        for snap_id, version_id, commit_sha, created_at, repo_slug, full_name, kb_tier in snaps:
            seen.add(repo_slug)
            items.append(
                {
                    "slug": repo_slug,
                    "full_name": full_name,
                    "tier": kb_tier,
                    "version_id": version_id,
                    "commit_sha": commit_sha,
                    "updated_at": created_at.isoformat() if created_at else None,
                    "counts": counts_by_snap.get(int(snap_id), {}),
                }
            )
        if not strict_multi:
            fs_svc = RoeKbService(settings.kb_dir, org=settings.github_org)
            for entry in fs_svc.list_knowledge_bases(limit=100)["repositories"]:
                if entry["namespaceId"] in seen:
                    continue
                listing = fs_svc.list_documents(entry["namespaceId"], limit=100)
                counts: dict[str, int] = {}
                for p in listing["documentPaths"]:
                    sec = "overview" if p == "index.md" else p.split("/", 1)[0]
                    counts[sec] = counts.get(sec, 0) + 1
                items.append(
                    {
                        "slug": entry["namespaceId"],
                        "full_name": entry["repoName"],
                        "tier": "standard",
                        "version_id": listing["sectionVersions"].get("docs"),
                        "commit_sha": None,
                        "updated_at": None,
                        "counts": counts,
                    }
                )
        return {"items": items}

    @app.get("/api/kb/{repo_name}/tree")
    def get_kb_tree(
        repo_name: str, request: Request, db: Session = Depends(get_db)
    ) -> dict[str, Any]:
        org_id = resolve_request_org_id(request, db, settings)
        strict_multi = is_multi_org_strict(db, settings)
        snap_stmt = (
            select(
                Repo.full_name,
                KbSnapshot.id,
                KbSnapshot.version_id,
                KbSnapshot.commit_sha,
                KbSnapshot.created_at,
                KbSnapshot.manifest_json,
            )
            .join(KbSnapshot, KbSnapshot.repo_id == Repo.id)
            .where(
                (Repo.name == repo_name) | (Repo.full_name == repo_name),
                KbSnapshot.is_current.is_(True),
            )
            .order_by(KbSnapshot.id.desc())
            .limit(1)
        )
        org_clause = org_id_filter_clause(Repo.org_id, org_id, db, settings)
        if org_clause is not None:
            snap_stmt = snap_stmt.where(org_clause)
        snap_row = db.execute(snap_stmt).first()
        if snap_row is not None:
            repo_full_name, snap_id, version_id, commit_sha, created_at, manifest_json = snap_row
            # Project metadata columns only — never transfer KbDoc.content for the tree!
            doc_rows = db.execute(
                select(
                    KbDoc.section,
                    KbDoc.path,
                    KbDoc.title,
                    KbDoc.globs,
                    KbDoc.character_count,
                )
                .where(KbDoc.snapshot_id == snap_id)
                .order_by(KbDoc.section, KbDoc.path)
            ).all()
            raw_items = [
                {
                    "section": d_section,
                    "path": d_path,
                    "title": d_title,
                    "globs": d_globs,
                    "character_count": d_chars,
                }
                for d_section, d_path, d_title, d_globs, d_chars in doc_rows
            ]
            categories, enriched_items = build_taxonomy_view(raw_items, manifest_json)
            return {
                "repository": str(repo_full_name),
                "version_id": version_id,
                "commit_sha": commit_sha,
                "updated_at": created_at.isoformat() if created_at else None,
                "categories": categories,
                "items": enriched_items,
            }
        if strict_multi:
            raise HTTPException(status_code=404, detail="Knowledge base not found")
        fs_svc = RoeKbService(settings.kb_dir, org=settings.github_org)
        try:
            slug, full_name, rdir = fs_svc._resolve_repo(repo_name)
            listing = fs_svc.list_documents(slug, limit=100)
        except ValueError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        manifest = load_manifest_dict(rdir)
        title_by_path = {
            str(d.get("path")): str(d.get("title"))
            for d in (manifest.get("domains") or [])
            if isinstance(d, dict) and d.get("path") and d.get("title")
        }
        globs_by_path = {
            str(d.get("path")): list(d.get("globs") or [])
            for d in (manifest.get("domains") or [])
            if isinstance(d, dict) and d.get("path")
        }
        raw_fs_items = [
            {
                "section": "overview" if p == "index.md" else p.split("/", 1)[0],
                "path": p,
                "title": "Repository overview"
                if p == "index.md"
                else title_by_path.get(
                    p, p.rsplit("/", 1)[-1].removesuffix(".md").replace("-", " ").capitalize()
                ),
                "globs": globs_by_path.get(p, []),
                "character_count": (rdir / p).stat().st_size if (rdir / p).is_file() else 0,
            }
            for p in listing["documentPaths"]
        ]
        categories, enriched_fs_items = build_taxonomy_view(raw_fs_items, manifest)
        return {
            "repository": full_name,
            "version_id": listing["sectionVersions"].get("docs"),
            "commit_sha": manifest.get("last_indexed_sha"),
            "updated_at": manifest.get("updated_at"),
            "categories": categories,
            "items": enriched_fs_items,
        }

    @app.put("/api/kb/{repo_name}/doc")
    def update_kb_doc(
        repo_name: str,
        body: KbDocUpdateRequest,
        request: Request,
        db: Session = Depends(get_db),
    ) -> dict[str, Any]:
        """Update a Knowledge Base Markdown document in-place (org admins only, audited)."""
        actor = admin_actor_login(require_org_admin(request, settings, db=db))
        org_id = resolve_request_org_id(request, db, settings)
        cleaned = normalize_kb_rel_path(body.path)
        if cleaned is None or not cleaned.endswith(".md"):
            raise HTTPException(status_code=422, detail="Invalid Knowledge Base document path.")
        repo_stmt = select(Repo).where((Repo.name == repo_name) | (Repo.full_name == repo_name))
        org_clause = org_id_filter_clause(Repo.org_id, org_id, db, settings)
        if org_clause is not None:
            repo_stmt = repo_stmt.where(org_clause)
        repo = db.scalar(repo_stmt)
        if repo is None:
            raise HTTPException(status_code=404, detail="Repository not found")
        snap = db.scalar(
            select(KbSnapshot).where(
                KbSnapshot.repo_id == repo.id, KbSnapshot.is_current.is_(True)
            )
        )
        if snap is None:
            raise HTTPException(status_code=404, detail="No active Knowledge Base snapshot found")
        available_paths = list(
            db.scalars(select(KbDoc.path).where(KbDoc.snapshot_id == snap.id)).all()
        )
        resolved_path = resolve_doc_path(cleaned, available_paths, snap.manifest_json)
        if resolved_path is None:
            raise HTTPException(status_code=404, detail="Knowledge base document not found")
        doc = db.scalar(
            select(KbDoc).where(KbDoc.snapshot_id == snap.id, KbDoc.path == resolved_path)
        )
        if doc is None:
            raise HTTPException(status_code=404, detail="Knowledge base document not found")

        new_content = body.content.replace("\r\n", "\n")
        if not new_content.strip():
            raise HTTPException(
                status_code=422, detail="Knowledge Base document content cannot be empty."
            )
        before_len = doc.character_count
        doc.content = new_content
        doc.character_count = len(new_content)
        if body.title is not None and body.title.strip():
            doc.title = body.title.strip()[:255]
        else:
            for line in new_content.splitlines():
                s = line.strip()
                if s.startswith("# "):
                    doc.title = s[2:].strip()[:255] or doc.title
                    break

        record_audit_log(
            db,
            actor_login=actor,
            action="kb.doc_updated",
            resource_type="kb",
            resource_id=f"{repo.name}:{doc.path}",
            resource_label=f"{repo.full_name} · {doc.path}",
            before={"character_count": before_len},
            after={"character_count": doc.character_count, "title": doc.title},
            org_id=repo.org_id if repo.org_id is not None else org_id,
        )
        db.commit()

        # Mirror edit to local roe-kb filesystem directory if present and strictly contained.
        mirrored_to_disk = False
        if settings.kb_dir.is_dir():
            kb_root = settings.kb_dir.resolve()
            cand_full = settings.kb_dir / repo.full_name
            cand_short = settings.kb_dir / repo.name
            raw_base = cand_full if cand_full.is_dir() else cand_short
            if raw_base.is_dir() and not raw_base.is_symlink():
                base_dir = raw_base.resolve()
                try:
                    base_dir.relative_to(kb_root)
                    raw_target = base_dir / doc.path
                    # Reject symlinks anywhere along the target path up to kb_root.
                    has_symlink = raw_target.is_symlink()
                    cur = raw_target.parent
                    while not has_symlink and cur != kb_root and cur != cur.parent:
                        if cur.is_symlink():
                            has_symlink = True
                            break
                        cur = cur.parent
                    target = raw_target.resolve()
                    target.relative_to(base_dir)
                    if not has_symlink and target.parent.is_dir():
                        target.write_text(new_content, encoding="utf-8")
                        mirrored_to_disk = True
                except ValueError:
                    pass

        return {
            "status": "updated",
            "repository": repo.full_name,
            "path": doc.path,
            "title": doc.title,
            "content": doc.content,
            "character_count": doc.character_count,
            "mirrored_to_disk": mirrored_to_disk,
        }

    @app.get("/api/kb/{repo_name}/doc")
    def get_kb_doc(
        repo_name: str,
        request: Request,
        path: str = Query("index.md"),
        db: Session = Depends(get_db),
    ) -> dict[str, Any]:
        org_id = resolve_request_org_id(request, db, settings)
        strict_multi = is_multi_org_strict(db, settings)
        cleaned = normalize_kb_rel_path(path)
        if cleaned is None:
            raise HTTPException(status_code=404, detail="Knowledge base document not found")
        # Single joined query fetches Repo + latest KbSnapshot (preferring is_current) + exact KbDoc
        # in 1 D1 round-trip instead of 3 serial queries on the happy path!
        joined_stmt = (
            select(
                Repo.full_name,
                KbSnapshot.id,
                KbSnapshot.commit_sha,
                KbSnapshot.manifest_json,
                KbDoc.path,
                KbDoc.section,
                KbDoc.title,
                KbDoc.globs,
                KbDoc.content,
                KbDoc.character_count,
                KbDoc.updated_at,
            )
            .join(KbSnapshot, KbSnapshot.repo_id == Repo.id)
            .outerjoin(
                KbDoc,
                (KbDoc.snapshot_id == KbSnapshot.id) & (KbDoc.path == cleaned),
            )
            .where((Repo.name == repo_name) | (Repo.full_name == repo_name))
            .order_by(KbSnapshot.is_current.desc(), KbSnapshot.id.desc())
            .limit(1)
        )
        org_clause = org_id_filter_clause(Repo.org_id, org_id, db, settings)
        if org_clause is not None:
            joined_stmt = joined_stmt.where(org_clause)
        joined_row = db.execute(joined_stmt).first()
        if joined_row is not None:
            (
                repo_full_name_raw,
                snap_id,
                commit_sha,
                raw_manifest,
                d_path,
                d_section,
                d_title,
                d_globs,
                d_content,
                d_chars,
                d_updated,
            ) = joined_row
            repo_full_name = str(repo_full_name_raw)
            manifest = raw_manifest if isinstance(raw_manifest, dict) else {}
            doc_row = (
                (d_path, d_section, d_title, d_globs, d_content, d_chars, d_updated)
                if d_path is not None
                else None
            )
            if doc_row is None and cleaned.startswith("docs/"):
                available_doc_paths = sorted(
                    str(p)
                    for p in db.scalars(
                        select(KbDoc.path).where(
                            KbDoc.snapshot_id == snap_id, KbDoc.path.like("docs/%")
                        )
                    ).all()
                    if p
                )
                canonical = resolve_doc_path(cleaned, available_doc_paths, manifest)
                if canonical:
                    doc_row = db.execute(
                        select(
                            KbDoc.path,
                            KbDoc.section,
                            KbDoc.title,
                            KbDoc.globs,
                            KbDoc.content,
                            KbDoc.character_count,
                            KbDoc.updated_at,
                        ).where(KbDoc.snapshot_id == snap_id, KbDoc.path == canonical)
                    ).first()
            if doc_row is None:
                raise HTTPException(status_code=404, detail="Knowledge base document not found")
            d_path, d_section, d_title, d_globs, d_content, d_chars, d_updated = doc_row
            norm_path = normalize_kb_rel_path(str(d_path)) or str(d_path)
            section = str(
                d_section or ("overview" if norm_path == "index.md" else norm_path.split("/", 1)[0])
            )
            glob_list = [str(g) for g in (d_globs or []) if isinstance(g, str) and g.strip()]
            text = str(d_content or "")
            char_count = int(d_chars if d_chars is not None else len(text))
            _, enriched = build_taxonomy_view(
                [
                    {
                        "section": section,
                        "path": norm_path,
                        "title": str(d_title or norm_path),
                        "globs": glob_list,
                        "character_count": char_count,
                    }
                ],
                manifest,
            )
            meta = enriched[0] if enriched else {}
            payload: dict[str, Any] = {
                "repository": repo_full_name,
                "commit_sha": commit_sha,
                "section": section,
                "path": norm_path,
                "title": str(d_title or norm_path),
                "category": meta.get("category"),
                "category_title": meta.get("category_title"),
                "summary": meta.get("summary") or "",
                "file_count": meta.get("file_count"),
                "globs": glob_list,
                "content": text,
                "character_count": char_count,
                "updated_at": d_updated.isoformat() if d_updated else None,
            }
            if norm_path != cleaned:
                payload["resolved_from"] = cleaned
            return payload
        if strict_multi:
            raise HTTPException(status_code=404, detail="Knowledge base document not found")
        fs_svc = RoeKbService(settings.kb_dir, org=settings.github_org)
        try:
            slug, _, rdir = fs_svc._resolve_repo(repo_name)
            res = fs_svc.get_document(slug, cleaned)
        except ValueError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        doc_d = res["document"]
        manifest = load_manifest_dict(rdir)
        canonical_path = str(doc_d["path"])
        globs: list[str] = []
        file_count: int | None = None
        manifest_title = ""
        for dom in manifest.get("domains") or []:
            if isinstance(dom, dict) and dom.get("path") == canonical_path:
                globs = list(dom.get("globs") or [])
                if isinstance(dom.get("file_count"), int) and not isinstance(dom.get("file_count"), bool):
                    file_count = dom["file_count"]
                manifest_title = str(dom.get("title") or "").strip()
                break
        heading_title = ""
        for line in str(doc_d["content"]).splitlines():
            if line.startswith("# "):
                heading_title = line[2:].strip()[:250]
                break
        section = "overview" if canonical_path == "index.md" else str(doc_d["section"])
        fs_payload: dict[str, Any] = {
            "repository": doc_d["repoName"],
            "commit_sha": manifest.get("last_indexed_sha"),
            "section": section,
            "path": canonical_path,
            "title": doc_d.get("title") or heading_title or manifest_title or canonical_path,
            "category": doc_d.get("category"),
            "category_title": doc_d.get("categoryTitle"),
            "summary": doc_d.get("summary") or "",
            "file_count": file_count,
            "globs": globs,
            "content": doc_d["content"],
            "character_count": doc_d["characterCount"],
            "updated_at": manifest.get("updated_at"),
        }
        if doc_d.get("resolvedFrom"):
            fs_payload["resolved_from"] = doc_d["resolvedFrom"]
        return fs_payload

    @app.get("/api/kb/{repo_name}/search")
    def search_kb_docs(
        repo_name: str,
        request: Request,
        q: str = Query(..., min_length=2, max_length=200),
        db: Session = Depends(get_db),
    ) -> dict[str, Any]:
        org_id = resolve_request_org_id(request, db, settings)
        strict_multi = is_multi_org_strict(db, settings)
        repo_stmt = select(Repo.id, Repo.full_name).where(
            (Repo.name == repo_name) | (Repo.full_name == repo_name)
        )
        org_clause = org_id_filter_clause(Repo.org_id, org_id, db, settings)
        if org_clause is not None:
            repo_stmt = repo_stmt.where(org_clause)
        repo_row = db.execute(repo_stmt).first()
        if repo_row is not None:
            repo_id_val = int(repo_row[0])
            snap_row = db.execute(
                select(KbSnapshot.id, KbSnapshot.manifest_json)
                .where(KbSnapshot.repo_id == repo_id_val, KbSnapshot.is_current.is_(True))
                .order_by(KbSnapshot.id.desc())
                .limit(1)
            ).first()
            if snap_row is None:
                snap_row = db.execute(
                    select(KbSnapshot.id, KbSnapshot.manifest_json)
                    .where(KbSnapshot.repo_id == repo_id_val)
                    .order_by(KbSnapshot.id.desc())
                    .limit(1)
                ).first()
            if snap_row is not None:
                snap_id, raw_manifest = snap_row
                manifest = raw_manifest if isinstance(raw_manifest, dict) else {}
                needle = q.strip().lower()
                if len(needle) < 2:
                    return {"query": q, "results": []}
                escaped = needle.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
                pattern = f"%{escaped}%"
                sec_order = sql_case(
                    (KbDoc.path == "index.md", 0),
                    (KbDoc.path.like("docs/%"), 1),
                    (KbDoc.path.like("reverts/%"), 2),
                    (KbDoc.path.like("learnings/%"), 3),
                    else_=4,
                )
                matched_rows = db.execute(
                    select(
                        KbDoc.path,
                        KbDoc.section,
                        KbDoc.title,
                        KbDoc.globs,
                        KbDoc.content,
                    )
                    .where(
                        KbDoc.snapshot_id == snap_id,
                        KbDoc.content.ilike(pattern, escape="\\"),
                    )
                    .order_by(sec_order.asc(), KbDoc.path.asc())
                    .limit(30)
                ).all()
                raw_results: list[dict[str, Any]] = []
                tax_inputs: list[dict[str, Any]] = []
                for d_path, d_section, d_title, d_globs, d_content in matched_rows:
                    rel = normalize_kb_rel_path(str(d_path))
                    if rel is None:
                        continue
                    matches: list[dict[str, Any]] = []
                    for idx, line in enumerate(str(d_content or "").splitlines(), start=1):
                        if needle in line.lower():
                            matches.append({"lineNumber": idx, "snippet": line[:320]})
                            if len(matches) >= 3:
                                break
                    if not matches:
                        continue
                    sec = str(
                        d_section or ("overview" if rel == "index.md" else rel.split("/", 1)[0])
                    )
                    title_str = str(d_title or rel)
                    raw_results.append(
                        {
                            "path": rel,
                            "section": sec,
                            "title": title_str,
                            "matches": matches,
                        }
                    )
                    tax_inputs.append(
                        {
                            "section": sec,
                            "path": rel,
                            "title": title_str,
                            "globs": list(d_globs or []),
                        }
                    )
                _, enriched = build_taxonomy_view(tax_inputs, manifest)
                meta_by_path = {str(item["path"]): item for item in enriched}
                results = []
                for item in raw_results:
                    meta = meta_by_path.get(item["path"], {})
                    results.append(
                        {
                            "path": item["path"],
                            "section": item["section"],
                            "title": item["title"],
                            "category": meta.get("category"),
                            "category_title": meta.get("category_title"),
                            "matches": item["matches"],
                        }
                    )
                return {"query": q, "results": results}
        if strict_multi:
            raise HTTPException(status_code=404, detail="Knowledge base not found")
        fs_svc = RoeKbService(settings.kb_dir, org=settings.github_org)
        try:
            slug, _, rdir = fs_svc._resolve_repo(repo_name)
            search_res = fs_svc.search(slug, q, limit=30)
        except ValueError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        manifest = load_manifest_dict(rdir)
        raw_hits = [
            {
                "section": "overview" if r["path"] == "index.md" else r["section"],
                "path": r["path"],
                "title": r["path"],
                "globs": [],
            }
            for r in (search_res.get("results") or [])
        ]
        _, enriched_hits = build_taxonomy_view(raw_hits, manifest)
        meta_by_path = {str(item["path"]): item for item in enriched_hits}
        for hit in search_res.get("results") or []:
            meta = meta_by_path.get(str(hit.get("path") or ""), {})
            hit["category"] = meta.get("category")
            hit["category_title"] = meta.get("category_title")
        return search_res

    def _resolve_rule_repo(
        db: Session,
        repo_id: int | None,
        repo_key: str | None,
        *,
        org_id: int | None = None,
    ) -> Repo | None:
        if repo_id is not None:
            hit = db.get(Repo, repo_id)
            return hit if _repo_belongs_to_org(db, hit, org_id) else None
        if repo_key and repo_key.strip():
            rk = repo_key.strip()
            stmt = select(Repo).where((Repo.full_name == rk) | (Repo.name == rk))
            org_clause = org_id_filter_clause(Repo.org_id, org_id, db, settings)
            if org_clause is not None:
                stmt = stmt.where(org_clause)
            return db.scalar(stmt)
        return None

    @app.get("/api/rules")
    def list_rules(request: Request, db: Session = Depends(get_db)) -> dict[str, Any]:
        org_id = resolve_request_org_id(request, db, settings)
        strict_multi = is_multi_org_strict(db, settings)
        rule_stmt = select(Rule).order_by(Rule.enabled.desc(), Rule.id)
        rule_org_clause = org_id_filter_clause(Rule.org_id, org_id, db, settings)
        if rule_org_clause is not None:
            rule_stmt = rule_stmt.where(rule_org_clause)
        repo_stmt = (
            select(Repo.id, Repo.full_name, Repo.is_archived)
            .order_by(Repo.full_name.asc())
        )
        repo_org_clause = org_id_filter_clause(Repo.org_id, org_id, db, settings)
        if repo_org_clause is not None:
            repo_stmt = repo_stmt.where(repo_org_clause)
        indexed_stmt = (
            select(KbSnapshot.repo_id)
            .join(Repo, Repo.id == KbSnapshot.repo_id)
            .where(KbSnapshot.is_current.is_(True), Repo.is_archived.is_(False))
        )
        if repo_org_clause is not None:
            indexed_stmt = indexed_stmt.where(repo_org_clause)
        r_rules, r_repos, r_indexed = execute_read_batch(
            db, [rule_stmt, repo_stmt, indexed_stmt]
        )
        rules = r_rules.scalars().all()
        repo_rows = r_repos.all()
        indexed_repo_ids: set[int] = {int(rid) for rid in r_indexed.scalars().all()}
        repo_names = {int(rid): str(fname) for rid, fname, _arch in repo_rows}
        repositories = [
            {
                "id": int(rid),
                "full_name": str(fname),
                "kb_indexed": int(rid) in indexed_repo_ids,
            }
            for rid, fname, arch in repo_rows
            if not arch
        ]
        totals, addressed = load_rule_usage_counts(db, [r.id for r in rules])
        items = [
            serialize_rule(
                r,
                repo_full_name=repo_names.get(r.repo_id) if r.repo_id else None,
                uses=totals.get(r.id, 0),
                addressed=addressed.get(r.id, 0),
            )
            for r in rules
        ]
        inst_files = discover_repo_instruction_files(
            db, settings, org_id=org_id, org_clause=repo_org_clause
        )
        learnings = list_kb_learnings(db, org_clause=repo_org_clause)
        return {
            "items": items,
            "repositories": repositories,
            "repo_instruction_files": inst_files,
            "learnings": learnings,
            "github_rule_creation_policy": load_github_rule_creation_policy(
                db, org_id=org_id, allow_app_fallback=(not strict_multi)
            ),
        }

    @app.put("/api/rules/settings")
    def update_rule_settings(
        body: RuleSettingsPatchRequest,
        request: Request,
        db: Session = Depends(get_db),
    ) -> dict[str, Any]:
        actor = admin_actor_login(require_org_admin(request, settings, db=db))
        org_id = resolve_request_org_id(request, db, settings)
        strict = is_multi_org_strict(db, settings)
        if strict and org_id is None:
            raise HTTPException(
                status_code=403,
                detail="An active organization is required to update rule settings.",
            )
        prev = load_github_rule_creation_policy(
            db, org_id=org_id, allow_app_fallback=(not strict)
        )
        saved = save_github_rule_creation_policy(
            db,
            body.github_rule_creation_policy,
            updated_by=actor,
            org_id=org_id,
            allow_app_fallback=(not strict),
        )
        if saved != prev:
            record_audit_log(
                db,
                actor_login=actor,
                action="rule.policy_updated",
                resource_type="rule",
                resource_id="github_rule_creation_policy",
                resource_label="GitHub @bisect remember policy",
                before={"github_rule_creation_policy": prev},
                after={"github_rule_creation_policy": saved},
                org_id=org_id,
            )
        db.commit()
        return {"github_rule_creation_policy": saved}

    @app.post("/api/rules")
    def create_rule(
        body: RuleCreateRequest,
        request: Request,
        db: Session = Depends(get_db),
    ) -> dict[str, Any]:
        actor = admin_actor_login(require_org_admin(request, settings, db=db))
        org_id = resolve_request_org_id(request, db, settings)
        clean_title = body.title.strip()[:255]
        clean_body = body.body.strip()
        if not clean_title or not clean_body:
            raise HTTPException(status_code=422, detail="Rule title and body cannot be empty.")
        repo_id: int | None = None
        repo_name: str | None = None
        if body.scope == "repository":
            if body.repo_id is None and not (body.repo and body.repo.strip()):
                raise HTTPException(status_code=422, detail="Select a repository for repository-scoped rules.")
            repo = _resolve_rule_repo(db, body.repo_id, body.repo, org_id=org_id)
            if repo is None:
                raise HTTPException(status_code=404, detail="Repository not found.")
            repo_id = repo.id
            repo_name = repo.full_name
        globs = normalize_file_globs(body.file_globs)
        rule = Rule(
            org_id=org_id,
            repo_id=repo_id,
            scope=body.scope,
            kind=body.kind,
            title=clean_title,
            body=clean_body,
            file_globs=globs,
            created_by=actor,
            enabled=body.enabled,
        )
        db.add(rule)
        db.flush()
        record_audit_log(
            db,
            actor_login=actor,
            action="rule.created",
            resource_type="rule",
            resource_id=rule.id,
            resource_label=rule.title,
            after=_rule_snapshot(rule, repo_name),
            org_id=org_id,
        )
        db.commit()
        db.refresh(rule)
        return {
            "id": rule.id,
            "status": "created",
            "rule": serialize_rule(rule, repo_full_name=repo_name),
        }

    @app.patch("/api/rules/{rule_id}")
    def patch_rule(
        rule_id: int,
        patch: RulePatchRequest,
        request: Request,
        db: Session = Depends(get_db),
    ) -> dict[str, Any]:
        actor = admin_actor_login(require_org_admin(request, settings, db=db))
        org_id = resolve_request_org_id(request, db, settings)
        rule = db.get(Rule, rule_id)
        if rule is None or (is_multi_org_strict(db, settings) and rule.org_id != org_id):
            raise HTTPException(status_code=404, detail="Rule not found")
        prev_repo = db.get(Repo, rule.repo_id) if rule.repo_id is not None else None
        before = _rule_snapshot(rule, prev_repo.full_name if prev_repo else None)
        updates = patch.model_dump(exclude_unset=True)
        if "title" in updates:
            clean_title = (updates["title"] or "").strip()[:255]
            if not clean_title:
                raise HTTPException(status_code=422, detail="Rule title cannot be empty.")
            rule.title = clean_title
        if "body" in updates:
            clean_body = (updates["body"] or "").strip()
            if not clean_body:
                raise HTTPException(status_code=422, detail="Rule body cannot be empty.")
            rule.body = clean_body
        if "file_globs" in updates:
            rule.file_globs = normalize_file_globs(updates["file_globs"])
        if "enabled" in updates and isinstance(updates["enabled"], bool):
            rule.enabled = updates["enabled"]
        next_scope = updates.get("scope") or rule.scope
        if next_scope == "organization":
            rule.scope = "organization"
            rule.repo_id = None
            next_repo_name: str | None = None
        else:
            candidate_repo_id = updates["repo_id"] if "repo_id" in updates else rule.repo_id
            candidate_repo_key = updates.get("repo")
            if candidate_repo_id is None and not candidate_repo_key:
                raise HTTPException(status_code=422, detail="Select a repository for repository-scoped rules.")
            next_repo = _resolve_rule_repo(db, candidate_repo_id, candidate_repo_key, org_id=org_id)
            if next_repo is None:
                raise HTTPException(status_code=404, detail="Repository not found.")
            rule.scope = "repository"
            rule.repo_id = next_repo.id
            next_repo_name = next_repo.full_name
        after = _rule_snapshot(rule, next_repo_name)
        changed_before, changed_after = diff_dicts(before, after)
        if changed_after:
            record_audit_log(
                db,
                actor_login=actor,
                action="rule.updated",
                resource_type="rule",
                resource_id=rule.id,
                resource_label=rule.title,
                before=changed_before,
                after=changed_after,
                org_id=rule.org_id if rule.org_id is not None else org_id,
            )
        db.commit()
        db.refresh(rule)
        return {
            "id": rule.id,
            "status": "updated",
            "rule": serialize_rule(rule, repo_full_name=next_repo_name),
        }

    @app.delete("/api/rules/{rule_id}")
    def delete_rule(
        rule_id: int,
        request: Request,
        db: Session = Depends(get_db),
    ) -> dict[str, Any]:
        actor = admin_actor_login(require_org_admin(request, settings, db=db))
        org_id = resolve_request_org_id(request, db, settings)
        rule = db.get(Rule, rule_id)
        if rule is None or (is_multi_org_strict(db, settings) and rule.org_id != org_id):
            raise HTTPException(status_code=404, detail="Rule not found")
        prev_repo = db.get(Repo, rule.repo_id) if rule.repo_id is not None else None
        before = _rule_snapshot(rule, prev_repo.full_name if prev_repo else None)
        title_label = rule.title
        r_org_id = rule.org_id if rule.org_id is not None else org_id
        db.delete(rule)
        record_audit_log(
            db,
            actor_login=actor,
            action="rule.deleted",
            resource_type="rule",
            resource_id=rule_id,
            resource_label=title_label,
            before=before,
            org_id=r_org_id,
        )
        db.commit()
        return {"id": rule_id, "status": "deleted"}

    def _validate_audit_kind(audit_kind: str) -> str:
        cleaned = audit_kind.strip().lower()
        if cleaned not in VALID_AUDIT_KINDS:
            raise HTTPException(
                status_code=404,
                detail=f"Unknown audit kind {audit_kind!r}. Expected 'security' or 'ci_tests'.",
            )
        return cleaned

    @app.get("/api/audits/{audit_kind}/overview")
    def audit_overview(
        audit_kind: str,
        request: Request,
        repo: str | None = None,
        db: Session = Depends(get_db),
    ) -> dict[str, Any]:
        kind = _validate_audit_kind(audit_kind)
        org_id = resolve_request_org_id(request, db, settings)
        caller_is_admin = is_request_org_admin(request, settings, db=db, org_id=org_id)
        return get_audit_overview(
            db,
            settings,
            audit_kind=kind,
            repo_key=repo,
            org_id=org_id,
            is_admin=caller_is_admin,
        )

    @app.get("/api/audits/security/attack-surface")
    def security_attack_surface(
        request: Request,
        repo: str | None = None,
        db: Session = Depends(get_db),
    ) -> dict[str, Any]:
        org_id = resolve_request_org_id(request, db, settings)
        caller_is_admin = is_request_org_admin(request, settings, db=db, org_id=org_id)
        return get_attack_surface_overview(
            db,
            settings,
            repo_key=repo,
            org_id=org_id,
            is_admin=caller_is_admin,
        )

    @app.get("/api/audits/security/sarif")
    def security_sarif_export(
        request: Request,
        repo: str | None = None,
        status: str = Query(default="active", max_length=24),
        db: Session = Depends(get_db),
    ) -> JSONResponse:
        actor = admin_actor_login(require_org_admin(request, settings, db=db))
        org_id = resolve_request_org_id(request, db, settings)
        sarif_doc = export_security_sarif(
            db,
            settings,
            repo_key=repo,
            status=status,
            org_id=org_id,
        )
        record_audit_log(
            db,
            actor_login=actor,
            action="audit.security_sarif_exported",
            resource_type="audit",
            resource_label=repo or "all",
            after={"status": status, "results_count": len(sarif_doc["runs"][0]["results"])},
            org_id=org_id,
        )
        db.commit()
        return JSONResponse(
            content=sarif_doc,
            media_type="application/sarif+json",
            headers={"Content-Disposition": 'attachment; filename="bisect-security.sarif.json"'},
        )

    @app.get("/api/audits/{audit_kind}/findings")
    def audit_findings_list(
        audit_kind: str,
        request: Request,
        repo: str | None = None,
        severity: str | None = None,
        category: str | None = None,
        action_type: str | None = None,
        risk_level: str | None = None,
        reachability: str | None = None,
        verification_status: str | None = None,
        asvs_id: str | None = None,
        sensitivity: str | None = None,
        status: str | None = None,
        bundle_key: str | None = None,
        search: str | None = Query(default=None, max_length=200),
        limit: int = Query(default=50, ge=1, le=200),
        offset: int = Query(default=0, ge=0, le=50_000),
        db: Session = Depends(get_db),
    ) -> dict[str, Any]:
        kind = _validate_audit_kind(audit_kind)
        org_id = resolve_request_org_id(request, db, settings)
        caller_is_admin = is_request_org_admin(request, settings, db=db, org_id=org_id)
        return list_audit_findings(
            db,
            audit_kind=kind,
            repo_key=repo,
            severity=severity,
            category=category,
            action_type=action_type,
            risk_level=risk_level,
            reachability=reachability,
            verification_status=verification_status,
            asvs_id=asvs_id,
            sensitivity=sensitivity,
            status=status,
            bundle_key=bundle_key,
            search=search,
            limit=limit,
            offset=offset,
            claim_ttl_hours=settings.audit_claim_ttl_hours,
            org_id=org_id,
            settings=settings,
            is_admin=caller_is_admin,
        )

    @app.get("/api/audits/{audit_kind}/runs")
    def audit_runs_list(
        audit_kind: str,
        request: Request,
        repo: str | None = None,
        limit: int = Query(default=30, ge=1, le=100),
        offset: int = Query(default=0, ge=0, le=50_000),
        db: Session = Depends(get_db),
    ) -> dict[str, Any]:
        kind = _validate_audit_kind(audit_kind)
        org_id = resolve_request_org_id(request, db, settings)
        caller_is_admin = is_request_org_admin(request, settings, db=db, org_id=org_id)
        stmt = (
            select(RepoAuditRun, Repo.full_name)
            .join(Repo, Repo.id == RepoAuditRun.repo_id)
            .where(RepoAuditRun.audit_kind == kind)
        )
        org_clause = org_id_filter_clause(Repo.org_id, org_id, db, settings)
        if org_clause is not None:
            stmt = stmt.where(org_clause)
        if repo:
            repo_row = resolve_repo_row(db, repo, org_id=org_id, settings=settings)
            if repo_row is None:
                return {"total": 0, "limit": limit, "offset": offset, "has_more": False, "items": []}
            stmt = stmt.where(RepoAuditRun.repo_id == repo_row.id)
        total = int(
            db.scalar(select(func.count()).select_from(stmt.with_only_columns(RepoAuditRun.id).subquery()))
            or 0
        )
        rows = (
            db.execute(
                stmt.options(defer(RepoAuditRun.summary_markdown))
                .order_by(RepoAuditRun.created_at.desc(), RepoAuditRun.id.desc())
                .offset(offset)
                .limit(limit)
            ).all()
            if total > offset
            else []
        )
        items = [
            serialize_audit_run(r, rname, compact=True, is_admin=caller_is_admin)
            for r, rname in rows
        ]
        return {
            "total": total,
            "limit": limit,
            "offset": offset,
            "has_more": offset + len(items) < total,
            "items": items,
        }

    @app.post("/api/audits/{audit_kind}/scan")
    def trigger_audit_scan(
        audit_kind: str,
        body: AuditScanRequest,
        request: Request,
        db: Session = Depends(get_db),
    ) -> dict[str, Any]:
        kind = _validate_audit_kind(audit_kind)
        actor = admin_actor_login(require_org_admin(request, settings, db=db))
        org_id = resolve_request_org_id(request, db, settings)
        repo_row: Repo | None = None
        if body.repo_id is not None:
            repo_row = db.get(Repo, body.repo_id)
        elif body.repo:
            repo_row = resolve_repo_row(db, body.repo, org_id=org_id, settings=settings)
        if (
            repo_row is None
            or "/" not in repo_row.full_name
            or not _repo_belongs_to_org(db, repo_row, org_id)
        ):
            raise HTTPException(status_code=404, detail="Repository not found.")
        if repo_row.is_archived:
            raise HTTPException(status_code=409, detail="Cannot scan an archived repository.")
        try:
            run, created = enqueue_audit_run(
                db,
                repo=repo_row,
                audit_kind=kind,
                requested_by=actor,
                trigger_type="manual",
                scan_mode=body.scan_mode,
            )
            if created:
                record_audit_log(
                    db,
                    actor_login=actor,
                    action=f"audit.{kind}_scan_requested",
                    resource_type="audit",
                    resource_id=repo_row.id,
                    resource_label=repo_row.full_name,
                    after={"audit_kind": kind, "run_id": run.id, "scan_mode": body.scan_mode},
                    org_id=repo_row.org_id if repo_row.org_id is not None else org_id,
                )
            db.commit()
            db.refresh(run)
        except IntegrityError:
            db.rollback()
            existing = db.scalar(
                select(RepoAuditRun)
                .where(
                    RepoAuditRun.repo_id == repo_row.id,
                    RepoAuditRun.audit_kind == kind,
                    RepoAuditRun.status.in_(("queued", "running")),
                )
                .order_by(RepoAuditRun.id.desc())
                .limit(1)
            )
            if existing is None:
                raise HTTPException(status_code=409, detail="An audit scan is already active.") from None
            return {"status": "already_queued", "run": serialize_audit_run(existing, repo_row.full_name)}
        if created:
            dispatch_cloudflare_job(
                "audit",
                run.id,
                repo_row.org_id if repo_row.org_id is not None else org_id,
                settings,
            )
        return {
            "status": "queued" if created else "already_queued",
            "run": serialize_audit_run(run, repo_row.full_name),
        }

    @app.post("/api/audits/{audit_kind}/claim")
    def claim_audit_items(
        audit_kind: str,
        body: AuditClaimRequest,
        request: Request,
        db: Session = Depends(get_db),
    ) -> dict[str, Any]:
        kind = _validate_audit_kind(audit_kind)
        org_id = resolve_request_org_id(request, db, settings)
        user = getattr(request.state, "user", None)
        actor = str(user["login"]) if (user and user.get("login")) else "local"
        caller_is_admin = is_request_org_admin(request, settings, db=db, org_id=org_id)
        try:
            return claim_audit_findings(
                db,
                settings,
                audit_kind=kind,
                actor_login=actor,
                finding_ids=body.finding_ids,
                bundle_key=body.bundle_key,
                repo_key=body.repo,
                org_id=org_id,
                is_admin=caller_is_admin,
            )
        except PermissionError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc
        except ValueError as exc:
            msg = str(exc)
            raise HTTPException(status_code=404 if "not found" in msg.lower() else 422, detail=msg) from exc

    @app.post("/api/audits/{audit_kind}/resolve")
    def resolve_audit_items(
        audit_kind: str,
        body: AuditResolveRequest,
        request: Request,
        db: Session = Depends(get_db),
    ) -> dict[str, Any]:
        kind = _validate_audit_kind(audit_kind)
        org_id = resolve_request_org_id(request, db, settings)
        user = getattr(request.state, "user", None)
        actor = str(user["login"]) if (user and user.get("login")) else "local"
        metrics_patch: dict[str, Any] | None = None
        if (
            body.tests_removed is not None
            or body.duration_before_s is not None
            or body.duration_after_s is not None
        ):
            metrics_patch = {}
            if body.tests_removed is not None:
                metrics_patch["tests_removed"] = body.tests_removed
            if body.duration_before_s is not None:
                metrics_patch["duration_before_s"] = body.duration_before_s
            if body.duration_after_s is not None:
                metrics_patch["duration_after_s"] = body.duration_after_s
        caller_is_admin = is_request_org_admin(request, settings, db=db, org_id=org_id)
        try:
            return resolve_audit_findings(
                db,
                audit_kind=kind,
                finding_ids=body.finding_ids,
                actor_login=actor,
                resolution=body.resolution,
                pr_number=body.pr_number,
                head_sha=body.head_sha,
                reason=body.reason,
                snooze_days=body.snooze_days,
                metrics_patch=metrics_patch,
                org_id=org_id,
                settings=settings,
                is_admin=caller_is_admin,
            )
        except PermissionError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc
        except ValueError as exc:
            msg = str(exc)
            raise HTTPException(status_code=404 if "not found" in msg.lower() else 422, detail=msg) from exc

    @app.patch("/api/audits/findings/{finding_id}")
    def patch_single_audit_finding(
        finding_id: int,
        body: AuditFindingPatchRequest,
        request: Request,
        db: Session = Depends(get_db),
    ) -> dict[str, Any]:
        org_id = resolve_request_org_id(request, db, settings)
        row = db.get(RepoAuditFinding, finding_id)
        if row is None:
            raise HTTPException(status_code=404, detail="Audit finding not found.")
        repo = db.get(Repo, row.repo_id)
        if not _repo_belongs_to_org(db, repo, org_id):
            raise HTTPException(status_code=404, detail="Audit finding not found.")
        user = getattr(request.state, "user", None)
        actor = str(user["login"]) if (user and user.get("login")) else "local"
        caller_is_admin = is_request_org_admin(request, settings, db=db, org_id=org_id)
        try:
            result = resolve_audit_findings(
                db,
                audit_kind=row.audit_kind,
                finding_ids=[finding_id],
                actor_login=actor,
                resolution=body.resolution,
                pr_number=body.pr_number,
                reason=body.reason,
                snooze_days=body.snooze_days,
                org_id=org_id,
                settings=settings,
                is_admin=caller_is_admin,
            )
        except PermissionError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc
        return {"finding": result["findings"][0]}

    @app.get("/api/audits/{audit_kind}/autofix")
    def list_audit_autofix(
        audit_kind: str,
        request: Request,
        repo: str | None = None,
        status: str | None = None,
        limit: int = Query(default=30, ge=1, le=100),
        offset: int = Query(default=0, ge=0, le=50_000),
        db: Session = Depends(get_db),
    ) -> dict[str, Any]:
        kind = _validate_audit_kind(audit_kind)
        org_id = resolve_request_org_id(request, db, settings)
        stmt = (
            select(AuditAutofixJob, Repo.full_name)
            .join(Repo, Repo.id == AuditAutofixJob.repo_id)
            .where(AuditAutofixJob.audit_kind == kind)
        )
        org_clause = org_id_filter_clause(Repo.org_id, org_id, db, settings)
        if org_clause is not None:
            stmt = stmt.where(org_clause)
        if repo:
            repo_row = resolve_repo_row(db, repo, org_id=org_id, settings=settings)
            if repo_row is None:
                return {"total": 0, "limit": limit, "offset": offset, "has_more": False, "items": []}
            stmt = stmt.where(AuditAutofixJob.repo_id == repo_row.id)
        if status:
            stmt = stmt.where(AuditAutofixJob.status == status.strip().lower())
        total = int(
            db.scalar(
                select(func.count()).select_from(
                    stmt.with_only_columns(AuditAutofixJob.id).subquery()
                )
            )
            or 0
        )
        rows = (
            db.execute(
                stmt.options(
                    defer(AuditAutofixJob.summary_markdown),
                    defer(AuditAutofixJob.last_feedback),
                )
                .order_by(AuditAutofixJob.created_at.desc(), AuditAutofixJob.id.desc())
                .offset(offset)
                .limit(limit)
            ).all()
            if total > offset
            else []
        )
        caller_is_admin = is_request_org_admin(request, settings, db=db, org_id=org_id)
        restricted_af_ids = (
            set() if caller_is_admin else restricted_autofix_job_ids(db, [j for j, _ in rows])
        )
        items = [
            serialize_autofix_job(j, rname, compact=True, redacted=(j.id in restricted_af_ids))
            for j, rname in rows
        ]
        return {
            "total": total,
            "limit": limit,
            "offset": offset,
            "has_more": offset + len(items) < total,
            "items": items,
        }

    @app.post("/api/audits/{audit_kind}/autofix")
    def trigger_audit_autofix(
        audit_kind: str,
        body: AuditAutofixRequest,
        request: Request,
        db: Session = Depends(get_db),
    ) -> dict[str, Any]:
        kind = _validate_audit_kind(audit_kind)
        org_id = resolve_request_org_id(request, db, settings)
        user = getattr(request.state, "user", None)
        actor = str(user["login"]) if (user and user.get("login")) else "local"

        repo_row: Repo | None = None
        if body.repo_id is not None:
            repo_row = db.get(Repo, body.repo_id)
        elif body.repo:
            repo_row = resolve_repo_row(db, body.repo, org_id=org_id, settings=settings)
        elif body.finding_ids:
            first_f = db.get(RepoAuditFinding, int(body.finding_ids[0]))
            if first_f is not None:
                repo_row = db.get(Repo, first_f.repo_id)
        if (
            repo_row is None
            or "/" not in repo_row.full_name
            or not _repo_belongs_to_org(db, repo_row, org_id)
        ):
            raise HTTPException(status_code=404, detail="Repository not found.")
        if repo_row.is_archived:
            raise HTTPException(status_code=409, detail="Cannot open Auto-PR on an archived repository.")
        autofix_org = (
            db.get(Organization, repo_row.org_id)
            if repo_row.org_id is not None
            else resolve_request_org(request, db, settings)
        )
        autofix_caps = derive_installation_capabilities(
            autofix_org.installation_permissions if autofix_org is not None else None
        )
        if autofix_caps["permissions_known"] and not autofix_caps["autofix_prs"]:
            raise HTTPException(
                status_code=403,
                detail=(
                    "Auto-PRs require GitHub Contents: Read & Write permission. "
                    "This workspace is connected in Read-Only mode (Contents: Read)."
                ),
            )

        caller_is_admin = is_request_org_admin(request, settings, db=db, org_id=org_id)
        try:
            job, created = enqueue_autofix_job(
                db,
                settings,
                repo=repo_row,
                audit_kind=kind,
                requested_by=actor,
                finding_ids=body.finding_ids,
                bundle_key=body.bundle_key,
                trigger_type="manual",
                is_admin=caller_is_admin,
            )
            if created:
                record_audit_log(
                    db,
                    actor_login=actor,
                    action=f"audit.{kind}_autofix_requested",
                    resource_type="autofix",
                    resource_id=job.id,
                    resource_label=repo_row.full_name,
                    after={
                        "audit_kind": kind,
                        "job_id": job.id,
                        "finding_ids": job.finding_ids_json,
                        "bundle_key": job.bundle_key,
                    },
                    org_id=repo_row.org_id if repo_row.org_id is not None else org_id,
                )
            db.commit()
            db.refresh(job)
        except PermissionError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        if created:
            dispatch_cloudflare_job(
                "autofix",
                job.id,
                repo_row.org_id if repo_row.org_id is not None else org_id,
                settings,
            )
        is_redacted = not caller_is_admin and autofix_job_has_restricted_findings(db, job)
        return {
            "status": "queued" if created else "already_active",
            "job": serialize_autofix_job(job, repo_row.full_name, redacted=is_redacted),
        }

    @app.get("/api/audits/autofix/{job_id}")
    def get_audit_autofix_detail(
        job_id: int,
        request: Request,
        db: Session = Depends(get_db),
    ) -> dict[str, Any]:
        org_id = resolve_request_org_id(request, db, settings)
        job = db.get(AuditAutofixJob, job_id)
        if job is None:
            raise HTTPException(status_code=404, detail="Auto-PR job not found.")
        repo = db.get(Repo, job.repo_id)
        if not _repo_belongs_to_org(db, repo, org_id):
            raise HTTPException(status_code=404, detail="Auto-PR job not found.")
        caller_is_admin = is_request_org_admin(request, settings, db=db, org_id=org_id)
        if not caller_is_admin and autofix_job_has_restricted_findings(db, job):
            raise HTTPException(
                status_code=403,
                detail="Only organization admins can inspect Auto-PR jobs for restricted security findings.",
            )
        return {"job": serialize_autofix_job(job, repo.full_name if repo else "")}

    @app.post("/api/audits/autofix/{job_id}/retry")
    def retry_audit_autofix(
        job_id: int,
        request: Request,
        db: Session = Depends(get_db),
    ) -> dict[str, Any]:
        org_id = resolve_request_org_id(request, db, settings)
        job = db.get(AuditAutofixJob, job_id)
        if job is None:
            raise HTTPException(status_code=404, detail="Auto-PR job not found.")
        repo = db.get(Repo, job.repo_id)
        if repo is None or not _repo_belongs_to_org(db, repo, org_id):
            raise HTTPException(status_code=404, detail="Auto-PR job not found.")
        if autofix_job_has_restricted_findings(db, job):
            if not is_request_org_admin(request, settings, db=db, org_id=org_id):
                raise HTTPException(
                    status_code=403,
                    detail="Only organization admins can retry Auto-PR jobs for restricted security findings.",
                )
            if not bool(getattr(repo, "is_private", True)):
                raise HTTPException(
                    status_code=422,
                    detail=(
                        "Auto-PRs for restricted security findings are blocked on public repositories "
                        "to prevent public vulnerability disclosure."
                    ),
                )
        retry_org = (
            db.get(Organization, repo.org_id)
            if repo.org_id is not None
            else resolve_request_org(request, db, settings)
        )
        retry_caps = derive_installation_capabilities(
            retry_org.installation_permissions if retry_org is not None else None
        )
        if retry_caps["permissions_known"] and not retry_caps["autofix_prs"]:
            raise HTTPException(
                status_code=403,
                detail=(
                    "Auto-PRs require GitHub Contents: Read & Write permission. "
                    "This workspace is connected in Read-Only mode (Contents: Read)."
                ),
            )
        if job.status not in ("needs_human", "failed"):
            raise HTTPException(
                status_code=409,
                detail=f"Cannot retry Auto-PR job in status '{job.status}'.",
            )
        if int(job.iteration or 0) >= 6:
            raise HTTPException(
                status_code=409,
                detail="Auto-PR job has reached the maximum retry cap (6 iterations). Open a new job or finish on GitHub.",
            )
        user = getattr(request.state, "user", None)
        actor = str(user["login"]) if (user and user.get("login")) else "local"
        repo_mode = (
            str(repo.security_autofix_mode or "manual")
            if job.audit_kind == "security"
            else str(repo.test_autofix_mode or "manual")
        ).lower()
        if repo_mode == "off":
            raise HTTPException(
                status_code=422,
                detail=f"Auto-PR is turned off for {repo.full_name}; enable Manual or Auto in Settings.",
            )
        open_other = int(
            db.scalar(
                select(func.count(AuditAutofixJob.id)).where(
                    AuditAutofixJob.repo_id == repo.id,
                    AuditAutofixJob.id != job.id,
                    AuditAutofixJob.status.in_(OPEN_PR_AUTOFIX_STATUSES),
                )
            )
            or 0
        )
        if open_other >= max(1, settings.autofix_max_open_per_repo):
            raise HTTPException(
                status_code=409,
                detail=(
                    f"{repo.full_name} already has {open_other} open Auto-PR(s) "
                    f"(limit {settings.autofix_max_open_per_repo})."
                ),
            )
        if job.pr_number is None and job.finding_ids_json:
            active_findings = list(
                db.scalars(
                    select(RepoAuditFinding)
                    .where(
                        RepoAuditFinding.id.in_([int(x) for x in job.finding_ids_json]),
                        RepoAuditFinding.status.in_(("open", "claimed")),
                    )
                    .order_by(RepoAuditFinding.id.asc())
                ).all()
            )
            if not active_findings:
                raise HTTPException(
                    status_code=409,
                    detail="All target findings for this Auto-PR have already been resolved, dismissed, or linked to another PR.",
                )
            now = datetime.now(UTC)
            job.finding_ids_json = [f.id for f in active_findings]
            for frow in active_findings:
                frow.status = "claimed"
                frow.claimed_by = AUTOFIX_BOT_ACTOR
                frow.claimed_at = now
        job.max_iterations = min(max(int(job.iteration or 0) + 1, int(job.max_iterations or 3)), 6)
        job.status = "queued"
        job.error_message = None
        job.completed_at = None
        job.next_poll_at = None
        record_audit_log(
            db,
            actor_login=actor,
            action="audit.autofix_retried",
            resource_type="autofix",
            resource_id=job.id,
            resource_label=repo.full_name,
            after={"job_id": job.id, "max_iterations": job.max_iterations},
            org_id=repo.org_id if repo.org_id is not None else org_id,
        )
        db.commit()
        db.refresh(job)
        dispatch_cloudflare_job(
            "autofix",
            job.id,
            repo.org_id if repo.org_id is not None else org_id,
            settings,
        )
        return {"status": "queued", "job": serialize_autofix_job(job, repo.full_name)}

    @app.post("/api/audits/autofix/{job_id}/cancel")
    def cancel_audit_autofix(
        job_id: int,
        request: Request,
        db: Session = Depends(get_db),
    ) -> dict[str, Any]:
        org_id = resolve_request_org_id(request, db, settings)
        job = db.get(AuditAutofixJob, job_id)
        if job is None:
            raise HTTPException(status_code=404, detail="Auto-PR job not found.")
        repo = db.get(Repo, job.repo_id)
        if not _repo_belongs_to_org(db, repo, org_id):
            raise HTTPException(status_code=404, detail="Auto-PR job not found.")
        if autofix_job_has_restricted_findings(db, job) and not is_request_org_admin(
            request, settings, db=db, org_id=org_id
        ):
            raise HTTPException(
                status_code=403,
                detail="Only organization admins can cancel Auto-PR jobs for restricted security findings.",
            )
        if job.status not in ("queued", "awaiting_gates", "needs_human"):
            raise HTTPException(
                status_code=409,
                detail=f"Cannot cancel Auto-PR job in status '{job.status}'.",
            )
        user = getattr(request.state, "user", None)
        actor = str(user["login"]) if (user and user.get("login")) else "local"
        now = datetime.now(UTC)
        job.status = "closed"
        job.completed_at = now
        job.next_poll_at = None
        job.error_message = f"Cancelled by @{actor}."
        if job.pr_number is None and job.finding_ids_json:
            for frow in db.scalars(
                select(RepoAuditFinding).where(
                    RepoAuditFinding.id.in_([int(x) for x in job.finding_ids_json])
                )
            ).all():
                if frow.status == "claimed" and frow.claimed_by == AUTOFIX_BOT_ACTOR:
                    frow.status = "open"
                    frow.claimed_by = None
                    frow.claimed_at = None
        record_audit_log(
            db,
            actor_login=actor,
            action="audit.autofix_cancelled",
            resource_type="autofix",
            resource_id=job.id,
            resource_label=repo.full_name if repo else str(job.repo_id),
            after={"job_id": job.id},
            org_id=(repo.org_id if repo is not None and repo.org_id is not None else org_id),
        )
        db.commit()
        db.refresh(job)
        return {"status": "closed", "job": serialize_autofix_job(job, repo.full_name if repo else "")}

    @app.post("/api/mcp/review-context")
    def mcp_review_context(
        body: ReviewContextRequest, request: Request, db: Session = Depends(get_db)
    ) -> dict[str, Any]:
        org_id = resolve_request_org_id(request, db, settings)
        return build_server_review_context(
            db,
            settings,
            repo_key=body.repo,
            changed_files=body.changed_files,
            lines_added=body.lines_added,
            lines_deleted=body.lines_deleted,
            pr_number=body.pr_number,
            head_sha=body.head_sha,
            include_index=body.include_index,
            org_id=org_id,
        )

    @app.post("/api/prereviews")
    def create_local_prereview(
        body: LocalPrereviewCreateRequest, request: Request, db: Session = Depends(get_db)
    ) -> dict[str, Any]:
        org_id = resolve_request_org_id(request, db, settings)
        try:
            return record_local_prereview(
                db,
                settings,
                user=getattr(request.state, "user", None),
                payload=body.model_dump(),
                org_id=org_id,
            )
        except ValueError as exc:
            msg = str(exc)
            status = 404 if "not found" in msg.lower() else 422
            raise HTTPException(status_code=status, detail=msg) from exc

    @app.get("/api/prereviews")
    def list_local_prereviews(
        request: Request,
        repo: str | None = None,
        pr_number: int | None = Query(default=None, ge=1),
        head_sha: str | None = None,
        reviewer: str | None = None,
        limit: int = Query(default=15, ge=1, le=50),
        db: Session = Depends(get_db),
    ) -> dict[str, Any]:
        org_id = resolve_request_org_id(request, db, settings)
        return query_local_prereviews(
            db,
            repo_key=repo,
            pr_number=pr_number,
            head_sha=head_sha,
            reviewer=reviewer,
            limit=limit,
            org_id=org_id,
            settings=settings,
        )

    @app.get("/api/mcp/status")
    def mcp_connection_status(
        request: Request,
        tokens_limit: int = Query(default=30, ge=1, le=100),
        tokens_offset: int = Query(default=0, ge=0, le=50_000),
        prereviews_limit: int = Query(default=10, ge=1, le=50),
        prereviews_offset: int = Query(default=0, ge=0, le=50_000),
        db: Session = Depends(get_db),
    ) -> dict[str, Any]:
        user = getattr(request.state, "user", None)
        login = str(user["login"]) if user and user.get("login") else None
        active_org = resolve_request_org(request, db, settings)
        org_id = active_org.id if active_org is not None else None
        active_org_login = (
            active_org.github_login if active_org is not None else settings.github_org
        )
        now = datetime.now(UTC)
        token_items: list[dict[str, Any]] = []
        tokens_total = 0
        active_token_count = 0
        last_seen_at: str | None = None
        last_transport: str | None = None
        last_tool: str | None = None
        connected = False
        prereview_count = 0
        recent_prereviews: list[dict[str, Any]] = []
        if login:
            tok_filters: list[Any] = [func.lower(McpToken.user_login) == login.lower()]
            tok_org_clause = org_id_filter_clause(McpToken.org_id, org_id, db, settings)
            if tok_org_clause is not None:
                tok_filters.append(tok_org_clause)
            tok_base = select(McpToken).where(*tok_filters)
            tok_stats = db.execute(
                select(
                    func.count(McpToken.id),
                    func.sum(
                        sql_case(
                            (
                                and_(
                                    McpToken.revoked_at.is_(None),
                                    McpToken.expires_at > now,
                                ),
                                1,
                            ),
                            else_=0,
                        )
                    ),
                ).where(*tok_filters)
            ).one()
            tokens_total = int(tok_stats[0] or 0)
            active_token_count = int(tok_stats[1] or 0)
            rows = (
                db.scalars(
                    tok_base.order_by(
                        McpToken.revoked_at.is_not(None).asc(), McpToken.created_at.desc()
                    )
                    .offset(tokens_offset)
                    .limit(tokens_limit)
                ).all()
                if tokens_total > tokens_offset
                else []
            )
            token_items = [serialize_mcp_token(r, now=now) for r in rows]
            if tokens_offset == 0 and tokens_total <= len(token_items):
                seen_active = [t for t in token_items if t["active"] and t["last_seen_at"]]
                if seen_active:
                    seen_active.sort(key=lambda t: str(t["last_seen_at"]), reverse=True)
                    latest = seen_active[0]
                    connected = True
                    last_seen_at = latest["last_seen_at"]
                    last_transport = latest["last_transport"]
                    last_tool = latest["last_tool"]
            elif active_token_count > 0:
                latest_seen_row = db.scalar(
                    tok_base.where(
                        McpToken.revoked_at.is_(None),
                        McpToken.expires_at > now,
                        McpToken.last_seen_at.is_not(None),
                    )
                    .order_by(McpToken.last_seen_at.desc())
                    .limit(1)
                )
                if latest_seen_row is not None:
                    latest_ser = serialize_mcp_token(latest_seen_row, now=now)
                    connected = True
                    last_seen_at = latest_ser["last_seen_at"]
                    last_transport = latest_ser["last_transport"]
                    last_tool = latest_ser["last_tool"]

            pr_cnt_stmt = (
                select(func.count(LocalPrereview.id))
                .join(Repo, Repo.id == LocalPrereview.repo_id)
                .where(func.lower(LocalPrereview.reviewer_login) == login.lower())
            )
            repo_org_clause = org_id_filter_clause(Repo.org_id, org_id, db, settings)
            if repo_org_clause is not None:
                pr_cnt_stmt = pr_cnt_stmt.where(repo_org_clause)
            prereview_count = int(db.scalar(pr_cnt_stmt) or 0)
            if prereview_count > prereviews_offset:
                recent_prereviews = query_local_prereviews(
                    db,
                    reviewer=login,
                    limit=prereviews_limit,
                    offset=prereviews_offset,
                    org_id=org_id,
                    settings=settings,
                )["items"]
        return {
            "auth_required": settings.auth_enabled,
            "org": active_org_login,
            "server_url": settings.public_url.rstrip("/"),
            "user": user,
            "connected": connected,
            "last_seen_at": last_seen_at,
            "last_transport": last_transport,
            "last_tool": last_tool,
            "tokens_total": tokens_total,
            "active_token_count": active_token_count,
            "tokens_limit": tokens_limit,
            "tokens_offset": tokens_offset,
            "tokens": token_items,
            "prereview_count": prereview_count,
            "prereviews_limit": prereviews_limit,
            "prereviews_offset": prereviews_offset,
            "recent_prereviews": recent_prereviews,
            "tools": [
                {
                    "name": t["name"],
                    "description": t["description"],
                    "read_only": bool((t.get("annotations") or {}).get("readOnlyHint")),
                }
                for t in TOOLS_MANIFEST
            ],
        }

    @app.delete("/api/mcp/tokens/{token_id}")
    def revoke_mcp_token(
        token_id: int, request: Request, db: Session = Depends(get_db)
    ) -> dict[str, Any]:
        if settings.auth_enabled:
            user = get_cookie_session_user(request, settings)
            if user is None:
                raise HTTPException(
                    status_code=403,
                    detail="Tokens can only be revoked from an interactive browser session.",
                )
        else:
            user = getattr(request.state, "user", None)
        org_id = resolve_request_org_id(request, db, settings)
        row = db.get(McpToken, token_id)
        if row is None:
            raise HTTPException(status_code=404, detail="Token not found.")
        if user is not None and row.user_login.lower() != str(user["login"]).lower():
            raise HTTPException(status_code=404, detail="Token not found.")
        if is_multi_org_strict(db, settings) and (org_id is None or row.org_id != org_id):
            raise HTTPException(status_code=404, detail="Token not found.")
        if row.revoked_at is None:
            row.revoked_at = datetime.now(UTC)
            db.commit()
        return {"id": row.id, "status": "revoked"}

    @app.post("/api/mcp", response_model=None)
    async def mcp_streamable_http(
        request: Request, db: Session = Depends(get_db)
    ) -> JSONResponse | Response:
        try:
            payload = await request.json()
        except Exception as exc:
            return JSONResponse(
                {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": f"Parse error: {exc}"}},
                status_code=400,
            )
        user = getattr(request.state, "user", None)
        token_id = getattr(request.state, "mcp_token_id", None)
        org_id = resolve_request_org_id(request, db, settings)

        def _exec(tool_name: str, tool_args: dict[str, Any]) -> dict[str, Any]:
            if token_id is not None:
                touch_mcp_token(db, int(token_id), transport="streamable-http", tool_name=tool_name)
            return call_server_mcp_tool(
                db, settings, user=user, name=tool_name, args=tool_args, org_id=org_id
            )

        if isinstance(payload, dict):
            def _handle_rpc() -> dict[str, Any] | None:
                if token_id is not None and payload.get("method") == "initialize":
                    touch_mcp_token(db, int(token_id), transport="streamable-http", tool_name="initialize")
                return dispatch_jsonrpc(payload, _exec)

            resp = await run_in_threadpool(_handle_rpc)
            return Response(status_code=202) if resp is None else JSONResponse(resp)
        return JSONResponse(
            {"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "Expected JSON-RPC object."}},
            status_code=400,
        )

    @app.get("/api/mcp")
    def mcp_streamable_http_get() -> Response:
        return Response(status_code=405, headers={"Allow": "POST, DELETE"})

    @app.delete("/api/mcp")
    def mcp_streamable_http_delete() -> Response:
        return Response(status_code=204)

    return app


app = create_app()
