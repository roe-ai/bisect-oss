from __future__ import annotations

import ipaddress
from functools import lru_cache
from pathlib import Path
from typing import Literal
from urllib.parse import urlsplit

from pydantic import Field, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

ThinkingLevel = Literal["low", "medium", "high", "xhigh"]
ThinkingMode = Literal["auto", "low", "medium", "high", "xhigh"]
BackendKind = Literal["agy", "gemini-api"]
LlmProviderKind = Literal["gemini", "anthropic", "openai"]
AuthScope = Literal["personal", "org"]
DeploymentMode = Literal["self_hosted", "saas"]

VALID_LLM_PROVIDERS: tuple[LlmProviderKind, ...] = ("gemini", "anthropic", "openai")

DEFAULT_REVIEW_MODEL_BY_PROVIDER: dict[LlmProviderKind, str] = {
    "gemini": "gemini-4-neon",
    "anthropic": "claude-opus-5-5",
    "openai": "gpt-6.3-astra",
}


def infer_provider_for_model(model: str, default: str = "gemini") -> LlmProviderKind:
    """Infer the LLM provider (`gemini` | `anthropic` | `openai`) from a model identifier."""
    fallback: LlmProviderKind = (
        default if default in VALID_LLM_PROVIDERS else "gemini"  # type: ignore[assignment]
    )
    cleaned = (model or "").strip().lower()
    if not cleaned:
        return fallback
    if cleaned.startswith("models/"):
        cleaned = cleaned.removeprefix("models/")
    if cleaned.startswith("anthropic/"):
        return "anthropic"
    if cleaned.startswith("openai/"):
        return "openai"
    if cleaned.startswith("google/"):
        return "gemini"
    if cleaned.startswith("claude"):
        return "anthropic"
    if cleaned.startswith(("gpt-", "o1", "o3", "o4", "chatgpt")):
        return "openai"
    if cleaned.startswith("gemini"):
        return "gemini"
    return fallback

DEFAULT_EXCLUDED_AUTHORS: tuple[str, ...] = (
    "dependabot[bot]",
    "renovate[bot]",
    "cursor[bot]",
    "github-actions[bot]",
    "pre-commit-ci[bot]",
    "allcontributors[bot]",
    "foam[bot]",
    "seer-by-sentry[bot]",
    "vercel[bot]",
)

ROE_AI_EXCLUDED_AUTHORS: tuple[str, ...] = (
    "roeai-release-bot[bot]",
    "roeai-terraform-release-bot[bot]",
)


def default_excluded_authors_for_org(
    github_org: str | None = None, extra_csv: str = ""
) -> tuple[str, ...]:
    """Return default excluded bot authors, adding Roe-specific bots only for `roe-ai` plus env overrides."""
    seen: set[str] = set()
    ordered: list[str] = []

    def _add(login: str) -> None:
        cleaned = login.strip().lstrip("@")
        if not cleaned:
            return
        key = cleaned.lower()
        if key not in seen:
            seen.add(key)
            ordered.append(cleaned)

    for author in DEFAULT_EXCLUDED_AUTHORS:
        _add(author)
    if (github_org or "").strip().lower() == "roe-ai":
        for author in ROE_AI_EXCLUDED_AUTHORS:
            _add(author)
    for token in (extra_csv or "").split(","):
        _add(token)
    return tuple(ordered)


# Kept high-signal rules migrated from Greptile Memory (pruned 18%-addressed spacing rule).
DEFAULT_ORG_RULES: dict[str, list[str]] = {
    "roe-ai/roe-main": [
        (
            "In backend Python code, place imports at module scope when the dependency is "
            "declared and no deferred-loading justification exists; do not use function-local "
            "imports defensively."
        ),
        (
            "For frontend components outside the `ui` directory, require new or changed "
            "components to live in their own feature folder with an `index.tsx` entry point "
            "and colocated tests. Do not flag pre-existing flat components under "
            "`src/components` unless they are being added or modified. In `pages/<domain>/`, "
            "sibling files sitting beside `index.tsx` inside their own feature folder are "
            "intentional—only flag components sitting loose at a `pages/<domain>/` root."
        ),
        (
            "Do not review or suggest changes to the legacy `backfill_legacy_cohort_summary` "
            "method in `roe-common/src/roe_common/fraud_strategy.py`."
        ),
    ]
}


def default_org_rules_for_repo(
    repo_full_name: str, *, github_org: str | None = None
) -> list[str]:
    """Return bundled org default rules, strictly gated so Roe-AI rules never leak to external orgs."""
    norm_repo = (repo_full_name or "").strip()
    if not norm_repo.lower().startswith("roe-ai/"):
        return []
    if github_org is not None and github_org.strip().lower() != "roe-ai":
        return []
    return list(DEFAULT_ORG_RULES.get(norm_repo, []))


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=(".env", "../.env"),
        env_file_encoding="utf-8",
        extra="ignore",
        populate_by_name=True,
    )

    # Database
    database_url: str = "postgresql+psycopg://bisect:bisect@localhost:5432/bisect"
    db_pool_size: int = Field(default=5, ge=1, alias="BISECT_DB_POOL_SIZE")
    db_max_overflow: int = Field(default=5, ge=0, alias="BISECT_DB_MAX_OVERFLOW")

    # Deployment mode & execution backend
    deployment_mode: DeploymentMode = Field(
        default="self_hosted", alias="BISECT_DEPLOYMENT_MODE"
    )
    enable_agy: bool = Field(default=False, alias="BISECT_ENABLE_AGY")
    # Optional per-org `agy` allowlist (comma-separated immutable GitHub org numeric IDs
    # and/or GitHub org logins). Required to enable `agy` in multi-tenant `saas` mode.
    agy_allowed_org_ids: str = Field(default="", alias="BISECT_AGY_ALLOWED_ORG_IDS")
    agy_allowed_orgs: str = Field(default="", alias="BISECT_AGY_ALLOWED_ORGS")
    # Set on the public `BisectApiContainer` (built without `agy`) when allowlisted orgs are
    # routed by the Cloudflare Worker edge router to a separate, isolated container pool.
    agy_routed_externally: bool = Field(default=False, alias="BISECT_AGY_ROUTED_EXTERNALLY")
    # Execution backend ("gemini-api" calls google-genai; "agy" invokes unmodified `agy -p` headless mode)
    backend: BackendKind = Field(default="gemini-api", alias="BISECT_BACKEND")
    auth_scope: AuthScope = Field(default="personal", alias="BISECT_AUTH_SCOPE")
    allowed_triggers: str = Field(default="", alias="BISECT_ALLOWED_TRIGGERS")
    excluded_authors: str = Field(default="", alias="BISECT_EXCLUDED_AUTHORS")

    # Antigravity CLI (`agy`) settings
    agy_bin: str = Field(default="agy", alias="BISECT_AGY_BIN")
    agy_mode: str = Field(default="plan", alias="BISECT_AGY_MODE")
    agy_sandbox: bool = Field(default=True, alias="BISECT_AGY_SANDBOX")
    # Outer wall-clock safety ceiling; live NDJSON progress watchdogs handle startup/stalls much faster.
    agy_timeout: str = Field(default="15m", alias="BISECT_AGY_TIMEOUT")
    agy_specialist_timeout: str = Field(default="10m", alias="BISECT_AGY_SPECIALIST_TIMEOUT")
    specialist_grace_seconds: float = Field(
        default=120.0, ge=0.0, alias="BISECT_SPECIALIST_GRACE_SECONDS"
    )
    agy_verifier_timeout: str = Field(default="3m", alias="BISECT_AGY_VERIFIER_TIMEOUT")
    agy_startup_timeout_seconds: float = Field(
        default=45.0, alias="BISECT_AGY_STARTUP_TIMEOUT_SECONDS"
    )
    agy_idle_timeout_seconds: float = Field(
        default=180.0, alias="BISECT_AGY_IDLE_TIMEOUT_SECONDS"
    )
    agy_enable_conversation_resume: bool = Field(
        default=False, alias="BISECT_AGY_ENABLE_CONVERSATION_RESUME"
    )
    agy_fallback_to_api: bool = Field(
        default=True, alias="BISECT_AGY_FALLBACK_TO_API"
    )

    # LLM API providers (Gemini, Anthropic Claude, OpenAI/ChatGPT)
    llm_provider: LlmProviderKind = Field(default="gemini", alias="BISECT_LLM_PROVIDER")
    gemini_api_key: str | None = Field(default=None, alias="GEMINI_API_KEY")
    anthropic_api_key: str = Field(default="", alias="ANTHROPIC_API_KEY")
    openai_api_key: str = Field(default="", alias="OPENAI_API_KEY")
    openai_base_url: str = Field(default="", alias="OPENAI_BASE_URL")
    review_model: str = Field(default="gemini-4-neon", alias="BISECT_REVIEW_MODEL")
    fast_model: str = Field(default="gemini-4-hydrogen", alias="BISECT_FAST_MODEL")
    judge_model: str = Field(default="gemini-4-neon", alias="BISECT_JUDGE_MODEL")
    default_thinking_level: ThinkingMode = Field(
        default="auto", alias="BISECT_DEFAULT_THINKING_LEVEL"
    )

    # Review limits & cost guardrails
    max_turns_initial: int = Field(default=16, alias="BISECT_MAX_TURNS_INITIAL")
    max_turns_large: int = Field(default=24, alias="BISECT_MAX_TURNS_LARGE")
    max_turns_incremental: int = Field(default=10, alias="BISECT_MAX_TURNS_INCREMENTAL")
    large_pr_line_threshold: int = Field(default=1000, alias="BISECT_LARGE_PR_LINES")
    max_cost_usd_per_run: float = Field(default=2.50, alias="BISECT_MAX_COST_USD_PER_RUN")
    daily_budget_usd: float = Field(default=60.0, alias="BISECT_DAILY_BUDGET_USD")
    monthly_budget_usd: float = Field(default=1200.0, alias="BISECT_MONTHLY_BUDGET_USD")
    greptile_credit_usd: float = Field(default=1.0, alias="BISECT_GREPTILE_CREDIT_USD")
    bot_handle: str = Field(default="roe-bisect,bisect", alias="BISECT_BOT_HANDLE")
    shadow_on_greptile: bool = Field(default=False, alias="BISECT_SHADOW_ON_GREPTILE")
    slack_webhook_url: str | None = Field(default=None, alias="BISECT_SLACK_WEBHOOK_URL")
    oncall_slack_webhook_url: str | None = Field(
        default=None, alias="BISECT_ONCALL_SLACK_WEBHOOK_URL"
    )
    slack_bot_token: str | None = Field(default=None, alias="BISECT_SLACK_BOT_TOKEN")
    slack_signing_secret: str | None = Field(default=None, alias="BISECT_SLACK_SIGNING_SECRET")
    slack_org_id: int | None = Field(default=None, alias="BISECT_SLACK_ORG_ID")
    sentry_webhook_secret: str | None = Field(default=None, alias="BISECT_SENTRY_WEBHOOK_SECRET")
    datadog_webhook_secret: str | None = Field(default=None, alias="BISECT_DATADOG_WEBHOOK_SECRET")
    oncall_slack_channel: str | None = Field(
        default=None, alias="BISECT_ONCALL_SLACK_CHANNEL"
    )
    audit_slack_enabled: bool = Field(default=True, alias="BISECT_AUDIT_SLACK_ENABLED")
    security_audit_enabled: bool = Field(default=True, alias="BISECT_SECURITY_AUDIT_ENABLED")
    test_audit_enabled: bool = Field(default=True, alias="BISECT_TEST_AUDIT_ENABLED")
    audit_hour_utc: int = Field(default=7, alias="BISECT_AUDIT_HOUR_UTC")
    audit_weekday_utc: int = Field(default=0, alias="BISECT_AUDIT_WEEKDAY_UTC")
    audit_claim_ttl_hours: int = Field(default=72, alias="BISECT_AUDIT_CLAIM_TTL_HOURS")
    autofix_enabled: bool = Field(default=True, alias="BISECT_AUTOFIX_ENABLED")
    autofix_max_iterations: int = Field(default=3, alias="BISECT_AUTOFIX_MAX_ITERATIONS")
    autofix_max_open_per_repo: int = Field(default=2, alias="BISECT_AUTOFIX_MAX_OPEN_PER_REPO")
    autofix_max_cost_usd: float = Field(default=2.50, alias="BISECT_AUTOFIX_MAX_COST_USD")
    autofix_ci_timeout_minutes: int = Field(default=30, alias="BISECT_AUTOFIX_CI_TIMEOUT_MINUTES")
    autofix_no_ci_grace_seconds: int = Field(default=90, alias="BISECT_AUTOFIX_NO_CI_GRACE_SECONDS")
    autofix_stale_lock_minutes: int = Field(default=25, alias="BISECT_AUTOFIX_STALE_LOCK_MINUTES")
    autofix_allow_workflow_edits: bool = Field(
        default=True, alias="BISECT_AUTOFIX_ALLOW_WORKFLOW_EDITS"
    )
    max_kb_prompt_chars: int = Field(default=180_000, alias="BISECT_MAX_KB_PROMPT_CHARS")
    enable_semgrep: bool = Field(default=True, alias="BISECT_ENABLE_SEMGREP")
    semgrep_bin: str = Field(default="semgrep", alias="BISECT_SEMGREP_BIN")
    opengrep_bin: str = Field(default="opengrep", alias="BISECT_OPENGREP_BIN")
    gitleaks_bin: str = Field(default="gitleaks", alias="BISECT_GITLEAKS_BIN")
    trivy_bin: str = Field(default="trivy", alias="BISECT_TRIVY_BIN")
    semgrep_configs: str = Field(default="", alias="BISECT_SEMGREP_CONFIGS")
    semgrep_timeout_seconds: float = Field(default=30.0, alias="BISECT_SEMGREP_TIMEOUT_SECONDS")
    security_deep_audit_enabled: bool = Field(
        default=True, alias="BISECT_SECURITY_DEEP_AUDIT_ENABLED"
    )
    security_deep_audit_max_cost_usd: float = Field(
        default=1.50, alias="BISECT_SECURITY_DEEP_AUDIT_MAX_COST_USD"
    )
    security_sandbox_verify_enabled: bool = Field(
        default=True, alias="BISECT_SECURITY_SANDBOX_VERIFY_ENABLED"
    )
    enable_specialist_pass: bool = Field(default=False, alias="BISECT_ENABLE_SPECIALIST_PASS")

    # Worker & scheduler cadence
    worker_concurrency: int = Field(default=16, ge=1, alias="BISECT_WORKER_CONCURRENCY")
    internal_dispatch_secret: str = Field(default="", alias="BISECT_INTERNAL_DISPATCH_SECRET")
    worker_poll_seconds: float = Field(default=3.0, alias="BISECT_WORKER_POLL_SECONDS")

    # Hosted Cloud billing (disabled by default — Bisect is 100% free & BYOK), guardrails, Cloudflare R2 & edge bridge
    billing_enabled: bool = Field(default=False, alias="BISECT_BILLING_ENABLED")
    stripe_secret_key: str = Field(default="", alias="BISECT_STRIPE_SECRET_KEY")
    stripe_webhook_secret: str = Field(default="", alias="BISECT_STRIPE_WEBHOOK_SECRET")
    stripe_team_price_id: str = Field(default="", alias="BISECT_STRIPE_TEAM_PRICE_ID")
    stripe_price_per_seat_usd: int = Field(
        default=5, ge=1, alias="BISECT_STRIPE_PRICE_PER_SEAT_USD"
    )
    saas_trial_days: int = Field(default=14, ge=0, alias="BISECT_SAAS_TRIAL_DAYS")
    saas_daily_prs_per_seat: int = Field(default=20, ge=1, alias="BISECT_SAAS_DAILY_PRS_PER_SEAT")
    saas_free_daily_pr_limit: int = Field(
        default=1000, ge=1, alias="BISECT_SAAS_FREE_DAILY_PR_LIMIT"
    )
    saas_max_concurrent_jobs_per_org: int = Field(
        default=8, ge=1, alias="BISECT_SAAS_MAX_CONCURRENT_JOBS_PER_ORG"
    )
    saas_disable_local_autofix_shell: bool = Field(
        default=True, alias="BISECT_SAAS_DISABLE_LOCAL_AUTOFIX_SHELL"
    )
    sandbox_runner_url: str = Field(default="", alias="BISECT_SANDBOX_RUNNER_URL")
    cloudflare_coordinator_url: str = Field(
        default="", alias="BISECT_CLOUDFLARE_COORDINATOR_URL"
    )
    r2_endpoint_url: str = Field(default="", alias="BISECT_R2_ENDPOINT_URL")
    r2_bucket: str = Field(default="", alias="BISECT_R2_BUCKET")
    r2_access_key_id: str = Field(default="", alias="BISECT_R2_ACCESS_KEY_ID")
    r2_secret_access_key: str = Field(default="", alias="BISECT_R2_SECRET_ACCESS_KEY")
    r2_trace_offload_min_bytes: int = Field(
        default=16384, ge=0, alias="BISECT_R2_TRACE_OFFLOAD_MIN_BYTES"
    )
    worker_stale_lock_minutes: int = Field(default=20, alias="BISECT_WORKER_STALE_LOCK_MINUTES")
    worker_max_runtime_minutes: int = Field(
        default=45, ge=5, alias="BISECT_WORKER_MAX_RUNTIME_MINUTES"
    )
    worker_max_attempts: int = Field(default=3, alias="BISECT_WORKER_MAX_ATTEMPTS")
    synchronize_debounce_seconds: int = Field(
        default=20, alias="BISECT_SYNCHRONIZE_DEBOUNCE_SECONDS"
    )
    reconcile_interval_minutes: int = Field(default=15, alias="BISECT_RECONCILE_INTERVAL_MINUTES")
    finding_reconcile_enabled: bool = Field(
        default=True, alias="BISECT_FINDING_RECONCILE_ENABLED"
    )
    finding_reconcile_max_per_merge: int = Field(
        default=15, alias="BISECT_FINDING_RECONCILE_MAX_PER_MERGE"
    )
    finding_reconcile_sweep_max: int = Field(
        default=25, alias="BISECT_FINDING_RECONCILE_SWEEP_MAX"
    )
    finding_reconcile_sweep_interval_hours: int = Field(
        default=6, alias="BISECT_FINDING_RECONCILE_SWEEP_INTERVAL_HOURS"
    )
    finding_reconcile_lookback_days: int = Field(
        default=90, alias="BISECT_FINDING_RECONCILE_LOOKBACK_DAYS"
    )
    finding_reconcile_resolve_threads: bool = Field(
        default=True, alias="BISECT_FINDING_RECONCILE_RESOLVE_THREADS"
    )
    kb_refresh_enabled: bool = Field(default=True, alias="BISECT_KB_REFRESH_ENABLED")
    kb_refresh_hour_utc: int = Field(default=6, alias="BISECT_KB_REFRESH_HOUR_UTC")
    learnings_pr_enabled: bool = Field(default=False, alias="BISECT_LEARNINGS_PR_ENABLED")
    learnings_weekday_utc: int = Field(default=0, alias="BISECT_LEARNINGS_WEEKDAY_UTC")
    kb_repo: str | None = Field(default=None, alias="BISECT_KB_REPO")

    # GitHub
    github_org: str = Field(default="roe-ai", alias="GITHUB_ORG")
    github_token: str | None = Field(default=None, alias="GITHUB_TOKEN")
    github_app_id: str | None = Field(default=None, alias="GITHUB_APP_ID")
    github_app_slug: str = Field(default="", alias="GITHUB_APP_SLUG")
    github_app_installation_id: int | None = Field(
        default=None, alias="GITHUB_APP_INSTALLATION_ID"
    )
    github_app_private_key_path: Path | None = Field(
        default=None, alias="GITHUB_APP_PRIVATE_KEY_PATH"
    )
    github_app_private_key_pem: str = Field(
        default="", alias="GITHUB_APP_PRIVATE_KEY_PEM"
    )
    github_webhook_secret: str | None = Field(default=None, alias="GITHUB_WEBHOOK_SECRET")
    github_oauth_client_id: str | None = Field(default=None, alias="GITHUB_OAUTH_CLIENT_ID")
    github_oauth_client_secret: str | None = Field(
        default=None, alias="GITHUB_OAUTH_CLIENT_SECRET"
    )

    # Dashboard session authentication & multi-org / BYOVM setup
    public_domain: str = Field(default="", alias="BISECT_DOMAIN")
    public_url: str = Field(default="http://localhost:3000", alias="BISECT_PUBLIC_URL")
    trusted_proxy_cidrs: str = Field(
        default="127.0.0.0/8,::1/128,10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,100.64.0.0/10,fc00::/7",
        alias="BISECT_TRUSTED_PROXY_CIDRS",
    )
    trusted_proxy_hops: int = Field(default=1, ge=1, le=10, alias="BISECT_TRUSTED_PROXY_HOPS")
    cf_saas_zone_id: str | None = Field(default=None, alias="BISECT_CF_SAAS_ZONE_ID")
    cf_saas_api_token: str | None = Field(default=None, alias="BISECT_CF_SAAS_API_TOKEN")
    cf_saas_fallback_origin: str = Field(
        default="", alias="BISECT_CF_SAAS_FALLBACK_ORIGIN"
    )
    require_auth: bool = Field(default=False, alias="BISECT_REQUIRE_AUTH")
    cookie_secure: bool = Field(default=False, alias="BISECT_COOKIE_SECURE")
    session_secret: str | None = Field(default=None, alias="BISECT_SESSION_SECRET")
    session_ttl_hours: int = Field(default=168, alias="BISECT_SESSION_TTL_HOURS")
    admin_teams: str = Field(default="", alias="BISECT_ADMIN_TEAMS")
    encryption_keys: str = Field(default="", alias="BISECT_ENCRYPTION_KEYS")
    setup_token: str = Field(default="", alias="BISECT_SETUP_TOKEN")

    # Optional Greptile org API key for direct v1 API backfill enrichment
    greptile_api_key: str | None = Field(default=None, alias="GREPTILE_API_KEY")
    # Optional Linear personal/service API key for ticket acceptance-criteria context in PR reviews
    linear_api_key: str | None = Field(default=None, alias="BISECT_LINEAR_API_KEY")

    # Local storage
    data_dir: Path = Field(default=Path(".data"), alias="BISECT_DATA_DIR")
    kb_dir: Path = Field(default=Path(".data/roe-kb"), alias="BISECT_KB_DIR")

    # HTTP server
    api_host: str = Field(default="0.0.0.0", alias="API_HOST")
    api_port: int = Field(default=8000, alias="API_PORT")
    cors_origins: str = Field(default="http://localhost:3000", alias="CORS_ORIGINS")

    @field_validator(
        "gemini_api_key",
        "slack_webhook_url",
        "oncall_slack_webhook_url",
        "slack_bot_token",
        "slack_signing_secret",
        "slack_org_id",
        "sentry_webhook_secret",
        "datadog_webhook_secret",
        "oncall_slack_channel",
        "kb_repo",
        "github_token",
        "github_app_id",
        "github_app_installation_id",
        "github_app_private_key_path",
        "github_webhook_secret",
        "github_oauth_client_id",
        "github_oauth_client_secret",
        "session_secret",
        "cf_saas_zone_id",
        "cf_saas_api_token",
        "greptile_api_key",
        "linear_api_key",
        mode="before",
    )
    @classmethod
    def _empty_str_to_none(cls, value: object) -> object:
        if isinstance(value, str) and not value.strip():
            return None
        return value

    @field_validator(
        "anthropic_api_key",
        "openai_api_key",
        "openai_base_url",
        "internal_dispatch_secret",
        "encryption_keys",
        "setup_token",
        "public_domain",
        "stripe_secret_key",
        "stripe_webhook_secret",
        "stripe_team_price_id",
        "sandbox_runner_url",
        "cloudflare_coordinator_url",
        "r2_endpoint_url",
        "r2_bucket",
        "r2_access_key_id",
        "r2_secret_access_key",
        "github_app_private_key_pem",
        "github_app_slug",
        "agy_allowed_org_ids",
        "agy_allowed_orgs",
        "trusted_proxy_cidrs",
        mode="before",
    )
    @classmethod
    def _none_to_empty_str(cls, value: object) -> object:
        if value is None:
            return ""
        if isinstance(value, str):
            return value.strip()
        return value

    @model_validator(mode="after")
    def _derive_urls_from_public_domain(self) -> Settings:
        raw_domain = (self.public_domain or "").strip()
        if not raw_domain:
            return self
        cleaned = (
            raw_domain.removeprefix("https://").removeprefix("http://").strip().rstrip("/")
        )
        if not cleaned:
            self.public_domain = ""
            return self
        self.public_domain = cleaned
        derived_origin = f"https://{cleaned}"
        if "public_url" not in self.model_fields_set:
            self.public_url = derived_origin
        if "cors_origins" not in self.model_fields_set:
            self.cors_origins = derived_origin
        return self

    @field_validator("database_url", mode="before")
    @classmethod
    def _normalize_postgres_driver_url(cls, value: object) -> object:
        if not isinstance(value, str):
            return value
        cleaned = value.strip()
        if cleaned.startswith("postgres://"):
            return "postgresql+psycopg://" + cleaned.removeprefix("postgres://")
        if cleaned.startswith("postgresql://"):
            return "postgresql+psycopg://" + cleaned.removeprefix("postgresql://")
        return cleaned

    @field_validator("openai_base_url")
    @classmethod
    def _validate_openai_base_url(cls, value: str) -> str:
        cleaned = (value or "").strip()
        if not cleaned:
            return ""
        parsed = urlsplit(cleaned)
        if parsed.scheme.lower() not in ("http", "https") or not parsed.hostname:
            raise ValueError(
                "OPENAI_BASE_URL must use http:// or https:// with a non-empty host."
            )
        return cleaned

    def resolve_api_key_for_provider(self, provider: LlmProviderKind | str) -> str | None:
        """Return the configured API key for `provider`, or None if unset."""
        norm = (provider or self.llm_provider or "gemini").strip().lower()
        if norm == "anthropic":
            key = (self.anthropic_api_key or "").strip()
            return key or None
        if norm == "openai":
            key = (self.openai_api_key or "").strip()
            return key or None
        key = (self.gemini_api_key or "").strip()
        return key or None

    def resolve_api_key_for_model(
        self, model: str | None = None, *, default_provider: LlmProviderKind | None = None
    ) -> str | None:
        """Infer provider from `model` (falling back to `default_provider` / `llm_provider`) and return its API key."""
        provider = infer_provider_for_model(
            model or self.review_model, default=default_provider or self.llm_provider
        )
        return self.resolve_api_key_for_provider(provider)

    def resolve_fast_model(self, fallback: str | None = None) -> str:
        """Return `fast_model` if its provider has an API key, else `fallback` / `review_model`."""
        fb = (fallback or self.review_model).strip()
        cand = (self.fast_model or "").strip()
        if not cand:
            return fb
        if self.resolve_api_key_for_model(cand):
            return cand
        if self.resolve_api_key_for_model(fb):
            return fb
        return cand

    @property
    def configured_providers(self) -> dict[LlmProviderKind, bool]:
        return {
            "gemini": bool((self.gemini_api_key or "").strip()),
            "anthropic": bool((self.anthropic_api_key or "").strip()),
            "openai": bool((self.openai_api_key or "").strip()),
        }

    @property
    def agy_allowed_org_id_set(self) -> frozenset[int]:
        ids: set[int] = set()
        for raw in (self.agy_allowed_org_ids or "").split(","):
            token = raw.strip()
            if token.isdigit():
                val = int(token)
                if val > 0:
                    ids.add(val)
        return frozenset(ids)

    @property
    def agy_allowed_org_login_set(self) -> frozenset[str]:
        return frozenset(
            u.strip().lower().lstrip("@")
            for u in (self.agy_allowed_orgs or "").split(",")
            if u.strip()
        )

    @property
    def has_agy_org_allowlist(self) -> bool:
        return bool(self.agy_allowed_org_id_set or self.agy_allowed_org_login_set)

    @property
    def agy_runtime_enabled(self) -> bool:
        """True only when THIS process is allowed to invoke `agy` and hydrate its credentials."""
        if self.deployment_mode == "saas":
            return bool(self.enable_agy and self.has_agy_org_allowlist)
        return bool(self.enable_agy or self.backend == "agy")

    @property
    def agy_enabled(self) -> bool:
        return bool(self.enable_agy or self.backend == "agy")

    @property
    def default_excluded_authors(self) -> tuple[str, ...]:
        return default_excluded_authors_for_org(self.github_org, self.excluded_authors)

    @property
    def has_encryption_keys(self) -> bool:
        return bool((self.encryption_keys or "").strip())

    @property
    def app_base_url(self) -> str:
        return self.public_url

    @property
    def stripe_configured(self) -> bool:
        return bool((self.stripe_secret_key or "").strip() and (self.stripe_team_price_id or "").strip())

    @property
    def normalized_github_app_private_key_pem(self) -> str:
        raw = (self.github_app_private_key_pem or "").strip()
        if not raw:
            return ""
        return raw.replace("\\n", "\n").strip()

    @property
    def has_github_app(self) -> bool:
        return bool(
            self.github_app_id
            and (self.github_app_private_key_path or self.normalized_github_app_private_key_pem)
        )

    @property
    def trusted_proxy_networks(
        self,
    ) -> tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...]:
        """Return validated CIDR networks trusted to supply X-Forwarded-* headers."""
        raw = (self.trusted_proxy_cidrs or "").strip()
        if not raw or raw.lower() in ("none", "false", "off"):
            return ()
        nets: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = []
        for token in raw.split(","):
            entry = token.strip()
            if not entry:
                continue
            try:
                net = ipaddress.ip_network(entry, strict=False)
            except ValueError:
                continue
            if net.prefixlen == 0:
                continue
            nets.append(net)
        return tuple(nets)

    @property
    def auth_enabled(self) -> bool:
        return self.require_auth or bool(
            self.github_oauth_client_id and self.github_oauth_client_secret
        )

    @property
    def mirrors_dir(self) -> Path:
        return self.data_dir / "mirrors"

    @property
    def worktrees_dir(self) -> Path:
        return self.data_dir / "worktrees"

    @property
    def cors_origin_list(self) -> list[str]:
        return [origin.strip() for origin in self.cors_origins.split(",") if origin.strip()]

    @property
    def allowed_trigger_set(self) -> set[str]:
        return {u.strip().lower().lstrip("@") for u in self.allowed_triggers.split(",") if u.strip()}

    @property
    def semgrep_config_list(self) -> list[str]:
        return [c.strip() for c in self.semgrep_configs.split(",") if c.strip()]

    @property
    def admin_team_set(self) -> frozenset[str]:
        slugs = (
            t.strip().strip("/").lower().lstrip("@").rsplit("/", 1)[-1]
            for t in self.admin_teams.split(",")
        )
        return frozenset(s for s in slugs if s)


def check_trigger_authorized(
    *, triggered_by: str | None, pr_author: str | None, settings: Settings
) -> tuple[bool, str | None]:
    """Enforce single-user scoping whenever `agy` is configured with `auth_scope='personal'`.

    Prevents accidentally pooling or sharing an individual Google AI Pro/Ultra seat across
    multiple GitHub users in violation of Antigravity Terms clause (c).
    """
    if settings.backend != "agy" or settings.auth_scope == "org":
        return True, None
    allow = settings.allowed_trigger_set
    if not allow:
        return (
            False,
            "BISECT_AUTH_SCOPE=personal requires BISECT_ALLOWED_TRIGGERS to list the account "
            "owner's GitHub login (or switch agy to modelProvider='gemini' / Gemini Enterprise "
            "and set BISECT_AUTH_SCOPE=org for multi-user CI).",
        )
    if len(allow) > 1:
        return (
            False,
            "BISECT_AUTH_SCOPE=personal permits only a single GitHub login in "
            "BISECT_ALLOWED_TRIGGERS. For multi-user org CI, back agy with GEMINI_API_KEY "
            "or Gemini Enterprise and set BISECT_AUTH_SCOPE=org.",
        )
    actor = (triggered_by or pr_author or "").strip().lower().lstrip("@")
    if not actor or actor not in allow:
        return (
            False,
            f"Trigger user '{actor or 'unknown'}' is outside single-user BISECT_ALLOWED_TRIGGERS "
            "for BISECT_AUTH_SCOPE=personal.",
        )
    return True, None


def resolve_api_key_for_provider(
    provider: LlmProviderKind | str,
    settings: Settings | None = None,
) -> str | None:
    """Resolve the API key for `provider` from `settings` (or global `get_settings()`)."""
    cfg = settings if settings is not None else get_settings()
    return cfg.resolve_api_key_for_provider(provider)


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    return Settings()
