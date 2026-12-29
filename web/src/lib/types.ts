export type SourceFilter = "all" | "bisect" | "greptile";
export type PeriodPreset = "24h" | "7d" | "month" | "30d" | "90d" | "180d" | "all";

export interface CostBreakdown {
  uncached_input_usd: number;
  cached_input_usd: number;
  output_usd: number;
  thinking_usd: number;
  total_usd: number;
  cache_savings_usd: number;
}

export interface FilterState {
  preset: PeriodPreset;
  repo: string;
  team: string;
  author: string;
  source: SourceFilter;
  excludeBots: boolean;
}

export type DeploymentMode = "self_hosted" | "saas";

export interface HealthInfo {
  status: string;
  version?: string;
  backend: "agy" | "gemini-api";
  provider?: LlmProvider;
  auth_scope: "personal" | "org";
  auth_required?: boolean;
  review_model: string;
  fast_model?: string;
  agy_enabled?: boolean;
  billing_enabled?: boolean;
  deployment_mode?: DeploymentMode;
}

export type HealthResponse = HealthInfo;

export type ReviewerBackend = "agy" | "gemini-api";

export type LlmProvider = "gemini" | "anthropic" | "openai";

export interface ProviderModelPresets {
  gemini: { review: string[]; fast: string[] };
  anthropic: { review: string[]; fast: string[] };
  openai: { review: string[]; fast: string[] };
}

export interface ConfiguredProviders {
  gemini: boolean;
  anthropic: boolean;
  openai: boolean;
}

export interface ProviderKeyPreviews {
  gemini?: string | null;
  anthropic?: string | null;
  openai?: string | null;
}

export interface ProviderKeyUpdateResponse {
  provider: LlmProvider;
  configured: boolean;
  masked_preview?: string | null;
}

export interface ProviderKeyTestResponse {
  ok: boolean;
  detail: string;
}

export type PermissionProfileKind = "read_only" | "autofix" | "full";

export interface InstallationCapabilities {
  permissions_known: boolean;
  permission_tier: "full" | "autofix" | "read_only" | "limited" | "unknown" | string;
  pr_reviews: boolean;
  check_runs: boolean;
  kb_sync: boolean;
  autofix_prs: boolean;
  auto_merge: boolean;
  branch_gate_sync: boolean;
  ci_telemetry: boolean;
  security_alerts: boolean;
  permissions: Record<string, string>;
}

export interface OrgSummary {
  id: number;
  github_login: string;
  account_type: string;
  role: string;
  installation_status: string;
  plan_tier: string;
  paid_seats: number;
  billing_status: string;
  setup_complete?: boolean;
  installation_permissions?: Record<string, string>;
  capabilities?: InstallationCapabilities;
}

export interface BillingSummaryResponse {
  deployment_mode: "saas" | "self_hosted";
  billing_enabled?: boolean;
  stripe_configured: boolean;
  org_id: number;
  org_login: string;
  account_type?: string;
  plan_tier: "free" | "team" | "self_hosted" | string;
  billing_status: "trialing" | "active" | "past_due" | "canceled" | string;
  paid_seats: number;
  price_per_seat_usd: number;
  trial_ends_at: string | null;
  trial_days_remaining: number | null;
  daily_pr_limit: number;
  daily_pr_used: number;
  max_concurrent_jobs?: number;
  active_human_authors_30d: number;
  bot_prs_reviewed_30d: number;
  seat_nudge_active: boolean;
  has_stripe_customer: boolean;
  has_active_subscription: boolean;
  byok_spend_30d_usd: number;
  daily_spend_cap_usd: number | null;
  monthly_spend_cap_usd: number | null;
  install_app_url: string | null;
  installation_permissions?: Record<string, string>;
  installation_permissions_synced_at?: string | null;
  capabilities?: InstallationCapabilities;
}

export interface BillingCheckoutRequest {
  seats: number;
  success_url?: string;
  cancel_url?: string;
}

export interface BillingCheckoutResponse {
  url: string;
  session_id: string;
}

export interface BillingPortalRequest {
  return_url?: string;
}

export interface BillingPortalResponse {
  url: string;
}

export type CustomDomainStatus = "pending_dns" | "pending_tls" | "active" | "failed";

export interface CustomDomainDnsRecord {
  purpose: "routing" | "ownership" | "tls_dcv" | string;
  label: string;
  type: "CNAME" | "TXT" | string;
  name: string;
  value: string;
  verified: boolean;
  required: boolean;
}

export interface CustomDomainSummaryResponse {
  deployment_mode: "saas" | "self_hosted";
  cf_saas_configured: boolean;
  fallback_origin: string;
  canonical_url: string;
  custom_domain: string | null;
  status: CustomDomainStatus | null;
  ssl_status: string | null;
  verification_errors: string[];
  dns_records: CustomDomainDnsRecord[];
  verified_at: string | null;
  last_checked_at: string | null;
  dashboard_url: string;
  mcp_url: string;
}

export interface SetupStatus {
  setup_complete: boolean;
  has_github_app: boolean;
  github_app_slug: string | null;
  github_app_install_url: string | null;
  has_installation: boolean;
  has_llm_key: boolean;
  configured_providers: ConfiguredProviders;
  repos_count: number;
  requires_setup_token: boolean;
}

export interface ManifestPayloadResponse {
  action_url: string;
  manifest_json: string;
}

export interface SetupProviderResponse {
  ok: boolean;
  configured_providers: ConfiguredProviders;
  masked_preview?: string | null;
}

export interface ParsedAgyQuotaBucket {
  id: string;
  name: string;
  window: string;
  remaining_fraction: number;
  remaining_pct: number;
  used_pct: number;
  reset_time: string | null;
}

export interface ParsedAgyQuotaSnapshot {
  captured_at: string;
  group_name: string;
  weekly: ParsedAgyQuotaBucket | null;
  five_hour: ParsedAgyQuotaBucket | null;
  groups?: Array<{
    name: string;
    weekly: ParsedAgyQuotaBucket | null;
    five_hour: ParsedAgyQuotaBucket | null;
  }>;
}

export interface CliQuotaCalibration {
  weekly_pct_per_usd: number | null;
  five_hour_pct_per_usd: number | null;
  source: string;
  sample_count: number;
  updated_at: string | null;
  weekly_capacity_usd_equiv: number | null;
  five_hour_capacity_usd_equiv: number | null;
  usd_per_weekly_pct: number | null;
}

export interface AgyQuotaInfo {
  available: boolean;
  data?: unknown;
  raw?: string;
  error?: string;
}

export interface AgyCredentialFile {
  installed: boolean;
  path: string;
  updated_at: string | null;
  size: number | null;
}

export interface AgyLoginState {
  active: boolean;
  url: string | null;
  started_at: string | null;
  expires_at: string | null;
}

export interface AgyAuthStatus {
  available: boolean;
  signed_in: boolean;
  auth_method: "google_oauth" | "gemini_api_key" | "adc" | null;
  email?: string | null;
  version: string | null;
  error?: string | null;
  eligible?: boolean;
  eligibility_error?: string | null;
  verification_url?: string | null;
  quota?: AgyQuotaInfo;
}

export interface ReviewerBackendSetting {
  default_backend: ReviewerBackend;
  effective_backend: ReviewerBackend;
  override: {
    backend: ReviewerBackend;
    updated_by?: string | null;
    updated_at?: string | null;
  } | null;
  auth_scope: "personal" | "org";
  allowed_triggers: string[];
  agy_fallback_to_api?: boolean;
  fallback_to_api_available?: boolean;
  credential?: AgyCredentialFile | null;
  agy: AgyAuthStatus | null;
  agy_enabled?: boolean;
  provider?: LlmProvider;
  review_model?: string;
  fast_model?: string;
  api_key_configured?: boolean;
  configured_providers?: ConfiguredProviders;
  provider_key_previews?: ProviderKeyPreviews;
  available_models?: ProviderModelPresets;
  daily_budget_usd?: number | null;
  monthly_budget_usd?: number | null;
  max_cost_usd_per_run?: number | null;
}

export type ReviewerBackendSettings = ReviewerBackendSetting;

export type OrgRole = "admin" | "member";
export type OrgRoleFilter = "all" | "admin" | "member" | "external";
export type McpStatusFilter = "all" | "connected" | "unconnected";

export interface AuthUser {
  login: string;
  name: string | null;
  avatar_url: string | null;
  role: string;
  is_admin?: boolean;
  admin_reason?: "org_owner" | "admin_team" | null;
  org: string;
}

export interface AuthState {
  auth_required: boolean;
  authenticated: boolean;
  misconfigured?: boolean;
  is_admin?: boolean;
  can_edit_settings?: boolean;
  admin_teams?: string[];
  org: string;
  user: AuthUser | null;
  agy_enabled?: boolean;
  billing_enabled?: boolean;
  deployment_mode?: DeploymentMode;
  setup_complete?: boolean;
  orgs?: OrgSummary[];
  active_org?: OrgSummary | null;
  github_app_install_url?: string | null;
}

export interface FilterOptions {
  repositories: Array<{
    id: number;
    full_name: string;
    name: string;
    reviews_enabled: boolean;
    auto_merge_enabled: boolean;
    kb_tier: string;
  }>;
  teams: Array<{ slug: string; name: string }>;
  authors: Array<{
    login: string;
    name: string | null;
    avatar_url: string | null;
    is_bot: boolean;
    is_org_member: boolean;
    org_role: OrgRole | null;
  }>;
}

export interface OverviewResponse {
  backend?: ReviewerBackend;
  cli_quota_live?: ParsedAgyQuotaSnapshot | null;
  range: {
    start_time: string;
    end_time: string;
    time_zone: string;
    granularity: string;
  };
  summary: {
    merged_prs_all: number;
    merged_prs_all_delta_pct: number | null;
    merged_prs_reviewed: number;
    merged_prs_reviewed_delta_pct: number | null;
    prs_reviewed: number;
    prs_reviewed_delta_pct: number | null;
    total_reviews: number;
    total_reviews_delta_pct: number | null;
    avg_merge_time_hours: number | null;
    median_merge_time_hours: number | null;
    avg_merge_time_delta_pct: number | null;
    bugs_caught: number;
    bugs_caught_repos: number;
    bugs_caught_delta_pct: number | null;
    addressed_rate_pct: number | null;
    addressed_rate_delta_pct: number | null;
    dismissed_count: number;
    bisect_runs: number;
    api_runs?: number;
    cli_runs?: number;
    total_cost_usd: number | null;
    prior_cost_usd: number | null;
    total_cost_delta_pct: number | null;
    cli_weekly_usage_pct?: number | null;
    cli_current_week_runs?: number;
    cli_current_week_usage_pct?: number | null;
    cli_prior_weeks_runs?: number;
    cli_prior_weeks_usage_pct?: number | null;
    prior_cli_weekly_usage_pct?: number | null;
    cli_weekly_usage_delta_pct?: number | null;
    avg_cli_weekly_pct_per_run?: number | null;
    cli_weekly_pct_per_pr?: number | null;
    cli_equivalent_api_usd?: number;
    kb_cost_usd: number;
    avg_cost_per_run_usd: number | null;
    cost_per_pr_usd: number | null;
    cache_hit_pct: number | null;
    cache_savings_usd: number | null;
    budget_exhausted_runs: number;
  };
  series: {
    reviews: Array<{
      bucket: string;
      total_reviews: number;
      prs_reviewed: number;
      avg_reviews_per_pr: number;
      median_comments_per_pr: number;
      mean_comments_per_pr: number;
    }>;
    bugs: Array<{
      bucket: string;
      P0: number;
      P1: number;
      P2: number;
      security: number;
      total: number;
    }>;
    merge_time: Array<{
      bucket: string;
      mean_hours: number;
      median_hours: number;
      p90_hours: number;
    }>;
    contributors: Array<{
      bucket: string;
      by_author: Record<string, number>;
    }>;
    addressed_rate: Array<{
      bucket: string;
      total: number;
      addressed: number;
      dismissed: number;
      rate_pct: number;
    }>;
    ratings: Array<{
      bucket: string;
      upvotes: number;
      downvotes: number;
    }>;
    cost: Array<{
      bucket: string;
      review_cost_usd: number;
      kb_cost_usd: number;
      total_cost_usd: number;
      bisect_runs: number;
      api_runs?: number;
      cli_runs?: number;
      cli_weekly_usage_pct?: number;
      avg_cost_per_run_usd: number | null;
    }>;
  };
  leaderboards: {
    top_repos_by_reviews: Array<{ repository: string; reviews: number }>;
    prs_with_most_comments: Array<{ repository: string; pr_number: number; pr_url: string; comments: number }>;
    top_prs_by_cost: Array<{
      repository: string;
      pr_number: number;
      pr_title: string;
      pr_url: string;
      rounds: number;
      api_rounds?: number;
      cli_rounds?: number;
      is_cli_only?: boolean;
      cost_usd: number;
      cli_weekly_usage_pct?: number | null;
      equivalent_api_usd?: number;
      latest_run_id: number;
    }>;
    top_prs_by_cli_quota?: Array<{
      repository: string;
      pr_number: number;
      pr_title: string;
      pr_url: string;
      rounds: number;
      api_rounds?: number;
      cli_rounds?: number;
      is_cli_only?: boolean;
      cost_usd: number;
      cli_weekly_usage_pct?: number | null;
      equivalent_api_usd?: number;
      latest_run_id: number;
    }>;
    top_prs_by_api_cost?: Array<{
      repository: string;
      pr_number: number;
      pr_title: string;
      pr_url: string;
      rounds: number;
      api_rounds?: number;
      cli_rounds?: number;
      is_cli_only?: boolean;
      cost_usd: number;
      cli_weekly_usage_pct?: number | null;
      equivalent_api_usd?: number;
      latest_run_id: number;
    }>;
    top_repos_by_bugs: Array<{ repository: string; bugs: number }>;
    top_repos_by_merge_time: Array<{
      repository: string;
      mean_hours: number;
      median_hours: number;
      merged_prs: number;
    }>;
    top_contributors: Array<{
      login: string;
      merged_prs: number;
      repositories: Array<{ repository: string; merged_prs: number }>;
    }>;
    top_repos_by_addressed_rate: Array<{
      repository: string;
      addressed: number;
      total: number;
      rate_pct: number;
    }>;
    most_upvoted_comments: Array<{
      id: number;
      repository: string;
      pr_number: number;
      pr_url: string;
      title: string;
      severity: string;
      upvotes: number;
      url: string;
    }>;
  };
  feedback: {
    total_upvotes: number;
    total_downvotes: number;
    reply_dispositions: Record<string, number>;
  };
}

export interface PrMergeStatusInfo {
  code:
    | "merged"
    | "closed"
    | "reviewing"
    | "draft"
    | "not_reviewed"
    | "error"
    | "review_outdated"
    | "conflicts"
    | "checks_blocking"
    | "checks_pending"
    | "changes_requested"
    | "blocked"
    | "behind"
    | "ready_to_merge"
    | "checking"
    | "open"
    | string;
  label: string;
  tone: "positive" | "warning" | "danger" | "purple" | "accent" | "muted" | string;
  is_outdated: boolean;
}

export interface FindingItem {
  id: number;
  run_id?: number | null;
  source: string;
  repository: string;
  pr_number: number;
  pr_title: string;
  pr_author: string;
  pr_state?: string | null;
  pr_is_draft?: boolean;
  pr_checks_blocking_count?: number;
  pr_merge_status?: PrMergeStatusInfo | null;
  path: string;
  start_line: number | null;
  end_line: number | null;
  severity: "P0" | "P1" | "P2";
  is_security: boolean;
  title: string;
  body: string;
  verification_note: string | null;
  kb_doc_path: string | null;
  status: "open" | "addressed" | "dismissed";
  status_reason: string | null;
  resolved_by_pr_number?: number | null;
  resolved_by_pr_url?: string | null;
  resolved_by_commit_sha?: string | null;
  resolved_by_commit_url?: string | null;
  resolution_note?: string | null;
  upvotes: number;
  downvotes: number;
  url: string;
  pr_url: string;
  created_at: string;
}

export interface FindingsResponse {
  total: number;
  severity_counts: { P0: number; P1: number; P2: number };
  security_count: number;
  pr_state_counts?: { all: number; open: number; closed: number };
  limit: number;
  offset: number;
  has_more: boolean;
  items: FindingItem[];
}

export interface UserStats {
  login: string;
  name: string | null;
  avatar_url: string | null;
  is_bot: boolean;
  is_org_member: boolean;
  org_role: OrgRole | null;
  is_bisect_admin?: boolean;
  mcp_has_active_token?: boolean;
  mcp_connected?: boolean;
  mcp_last_seen_at?: string | null;
  mcp_last_transport?: string | null;
  local_prereviews?: number;
  prs_opened: number;
  prs_merged: number;
  revert_or_hotfix_prs: number;
  additions: number;
  deletions: number;
  median_pr_size: number;
  avg_merge_time_hours: number | null;
  median_merge_time_hours: number | null;
  human_reviews_given: number;
  human_approvals_given: number;
  human_changes_requested: number;
  human_review_comments: number;
  bot_reviews_triggered: number;
  bot_runs_on_authored_prs: number;
  bisect_runs_attributed: number;
  api_runs_attributed?: number;
  cli_runs_attributed?: number;
  avg_rounds_to_5: number | null;
  first_pass_5_count: number;
  findings_received: number;
  findings_p0: number;
  findings_p1: number;
  findings_p2: number;
  findings_addressed: number;
  findings_dismissed: number;
  addressed_rate_pct: number | null;
  pushback_rate_pct: number | null;
  prompt_tokens: number;
  uncached_prompt_tokens: number;
  cached_tokens: number;
  output_tokens: number;
  thinking_tokens: number;
  cache_hit_pct: number | null;
  cost_usd: number | null;
  avg_cost_per_run_usd: number | null;
  cli_weekly_usage_pct?: number | null;
  cli_5h_usage_pct?: number | null;
  avg_cli_weekly_pct_per_run?: number | null;
  cli_equivalent_api_usd?: number | null;
  cli_uncached_equiv_usd?: number | null;
  cli_cached_equiv_usd?: number | null;
  cli_output_equiv_usd?: number | null;
  cli_thinking_equiv_usd?: number | null;
  cli_cache_savings_equiv_usd?: number | null;
  uncached_input_cost_usd: number | null;
  cached_input_cost_usd: number | null;
  output_cost_usd: number | null;
  thinking_cost_usd: number | null;
  cache_savings_usd: number | null;
  repositories: Array<{ repository: string; merged_prs: number }>;
}

export interface UsageTopPrRow {
  repository: string;
  pr_number: number;
  pr_title: string;
  pr_url: string;
  pr_author: string;
  rounds: number;
  api_rounds?: number;
  cli_rounds?: number;
  is_cli_only?: boolean;
  findings: number;
  latest_run_id: number;
  latest_confidence_score: number | null;
  budget_exhausted_count: number;
  thinking_levels: string[];
  cache_hit_pct: number | null;
  total_cost_usd: number;
  avg_cost_per_round_usd: number;
  cli_weekly_usage_pct?: number | null;
  cli_avg_weekly_pct_per_round?: number | null;
  cli_5h_usage_pct?: number | null;
  cli_equivalent_api_usd?: number;
  cache_savings_usd: number;
  last_run_at: string;
}

export interface UsageExpensiveRunRow {
  id: number;
  repository: string;
  pr_number: number;
  pr_title: string;
  pr_url: string;
  pr_author: string;
  triggered_by: string | null;
  round_number: number;
  status: string;
  shadow_mode: boolean;
  backend?: string;
  billing_mode?: string;
  is_cli_plan?: boolean;
  model: string;
  thinking_level: string | null;
  turns_used: number;
  budget_exhausted: boolean;
  confidence_score: number | null;
  findings_count: number;
  latency_ms: number | null;
  prompt_tokens: number;
  cached_tokens: number;
  output_tokens: number;
  thinking_tokens: number;
  cache_hit_pct: number | null;
  cost_usd: number;
  equivalent_api_usd?: number;
  cli_weekly_usage_pct?: number | null;
  cli_5h_usage_pct?: number | null;
  cli_usage_method?: string | null;
  cost_breakdown: CostBreakdown;
  started_at: string;
}

export interface UsageCliTimelineRun extends UsageExpensiveRunRow {
  label: string;
  latency_s: number | null;
}

export interface UsageResponse {
  backend: string;
  auth_scope: string;
  agy_quota?: { available: boolean; data?: unknown; raw?: string; error?: string };
  cli_quota?: {
    live: ParsedAgyQuotaSnapshot | null;
    calibration: CliQuotaCalibration | null;
    runway?: {
      est_weekly_runs_remaining: number | null;
      est_5h_runs_remaining: number | null;
      weekly_remaining_equiv_usd: number | null;
      five_hour_remaining_equiv_usd: number | null;
    };
    totals: {
      runs: number;
      active_runs?: number;
      completed_runs: number;
      shadow_runs: number;
      failed_runs: number;
      current_week_start?: string | null;
      current_week_runs?: number;
      current_week_usage_pct?: number | null;
      current_week_avg_pct_per_run?: number | null;
      current_week_equivalent_api_usd?: number;
      prior_weeks_runs?: number;
      prior_weeks_usage_pct?: number | null;
      prior_weeks_equivalent_api_usd?: number;
      prs_reviewed: number;
      findings_count: number;
      addressed_findings_count: number;
      weekly_usage_pct: number | null;
      five_hour_usage_pct: number | null;
      avg_weekly_pct_per_run: number | null;
      p50_weekly_pct_per_run: number | null;
      p90_weekly_pct_per_run: number | null;
      max_weekly_pct_per_run: number | null;
      weekly_pct_per_reviewed_pr: number | null;
      weekly_pct_per_finding: number | null;
      weekly_pct_per_addressed_finding: number | null;
      avg_5h_pct_per_run: number | null;
      equivalent_api_usd: number;
      completed_equivalent_api_usd: number;
      avg_turns_per_run: number | null;
      p50_latency_s: number | null;
      p90_latency_s: number | null;
      prompt_tokens: number;
      uncached_prompt_tokens: number;
      cached_tokens: number;
      output_tokens: number;
      thinking_tokens: number;
      uncached_input_equiv_usd: number;
      cached_input_equiv_usd: number;
      output_equiv_usd: number;
      thinking_equiv_usd: number;
      cache_savings_equiv_usd: number | null;
      cache_hit_pct: number | null;
    };
    run_timeline?: UsageCliTimelineRun[];
    top_prs: UsageTopPrRow[];
    top_runs: UsageExpensiveRunRow[];
  };
  budget: {
    as_of_utc: string;
    today_utc_usd: number;
    daily_budget_usd: number;
    daily_pct: number | null;
    mtd_utc_usd: number;
    monthly_budget_usd: number;
    monthly_pct: number | null;
    today_kb_utc_usd: number;
    mtd_kb_usd: number;
    mtd_eval_usd: number;
    mtd_audit_usd?: number;
    mtd_all_api_usd: number;
    rolling_7d_daily_avg_usd: number;
    active_days_mtd: number;
    remaining_days_in_month: number;
    daily_run_rate_usd: number | null;
    projected_month_review_usd: number | null;
    projected_month_total_usd: number | null;
    projection_basis: "mtd_pace" | "active_day_pace" | "no_runs";
    max_cost_usd_per_run: number;
  };
  kb: {
    totals: {
      snapshots: number;
      billed_snapshots: number;
      repos_indexed: number;
      cost_usd: number;
      prior_cost_usd: number | null;
      cost_delta_pct: number | null;
      avg_cost_per_billed_snapshot_usd: number | null;
      prompt_tokens: number;
      uncached_prompt_tokens: number;
      cached_tokens: number;
      output_tokens: number;
      thinking_tokens: number;
      uncached_input_cost_usd: number;
      cached_input_cost_usd: number;
      output_cost_usd: number;
      thinking_cost_usd: number;
      cache_savings_usd: number | null;
      cache_hit_pct: number | null;
      today_utc_usd: number;
      mtd_utc_usd: number;
    };
    schedule: {
      enabled: boolean;
      cadence: "daily" | "manual";
      hour_utc: number;
      model: string;
      mode: string;
      last_refresh_date: string | null;
      last_refresh_at: string | null;
      next_refresh_utc: string | null;
      indexed_repos: string[];
      pending_dirty_repos: string[];
      gated_by_review_budget: boolean;
    };
    by_repository: Array<{
      repository: string;
      snapshots: number;
      billed_snapshots: number;
      domain_count: number;
      latest_commit_sha: string;
      latest_commit_url: string;
      latest_created_at: string;
      prompt_tokens: number;
      uncached_prompt_tokens: number;
      cached_tokens: number;
      output_tokens: number;
      thinking_tokens: number;
      cache_hit_pct: number | null;
      cost_usd: number;
    }>;
    snapshots: Array<{
      id: number;
      repository: string;
      kind: "initial" | "refresh" | "import";
      is_current: boolean;
      tier: string;
      domain_count: number;
      version_id: string;
      commit_sha: string;
      commit_url: string;
      prompt_tokens: number;
      uncached_prompt_tokens: number;
      cached_tokens: number;
      output_tokens: number;
      thinking_tokens: number;
      cache_hit_pct: number | null;
      cost_usd: number;
      cost_breakdown: CostBreakdown;
      created_at: string;
    }>;
  };
  totals: {
    runs: number;
    bisect_runs: number;
    api_completed_runs?: number;
    billed_bisect_runs: number;
    cli_bisect_runs?: number;
    cli_active_runs?: number;
    api_failover_runs?: number;
    api_avg_turns_per_run?: number | null;
    api_p50_latency_s?: number | null;
    api_p90_latency_s?: number | null;
    api_cache_hit_pct?: number | null;
    shadow_runs: number;
    failed_runs: number;
    kb_snapshots: number;
    kb_billed_snapshots: number;
    eval_runs: number;
    reference_review_cost_usd: number | null;
    billed_review_cost_usd: number | null;
    shadow_review_cost_usd: number;
    failed_review_cost_usd: number;
    kb_cost_usd: number;
    eval_review_cost_usd: number;
    eval_judge_cost_usd: number;
    eval_cost_usd: number;
    audit_runs?: number;
    audit_cost_usd?: number;
    total_api_spend_usd: number | null;
    prior_review_cost_usd: number | null;
    review_cost_delta_pct: number | null;
    avg_cost_per_run_usd: number | null;
    p50_cost_per_run_usd: number | null;
    p90_cost_per_run_usd: number | null;
    max_cost_per_run_usd: number | null;
    prs_reviewed_by_bisect: number;
    api_prs_reviewed_by_bisect?: number;
    cost_per_reviewed_pr_usd: number | null;
    findings_count: number;
    api_findings_count?: number;
    addressed_findings_count: number;
    cost_per_finding_usd: number | null;
    cost_per_addressed_finding_usd: number | null;
    budget_exhausted_runs: number;
    avg_turns_per_run: number | null;
    prompt_tokens: number;
    uncached_prompt_tokens: number;
    cached_tokens: number;
    output_tokens: number;
    thinking_tokens: number;
    uncached_input_cost_usd: number;
    cached_input_cost_usd: number;
    output_cost_usd: number;
    thinking_cost_usd: number;
    cache_savings_usd: number | null;
    estimated_savings_vs_greptile_usd: number | null;
    greptile_credit_usd: number;
    cache_hit_pct: number | null;
    p50_latency_s: number | null;
    p90_latency_s: number | null;
  };
  series: Array<{
    bucket: string;
    runs: number;
    bisect_runs: number;
    api_runs?: number;
    cli_runs?: number;
    cli_active_runs?: number;
    review_cost_usd: number;
    shadow_and_failed_cost_usd: number;
    cli_weekly_usage_pct?: number;
    cli_cumulative_weekly_usage_pct?: number;
    cli_avg_weekly_pct_per_run?: number | null;
    cli_5h_usage_pct?: number;
    cli_equivalent_api_usd?: number;
    cli_cache_hit_pct?: number | null;
    kb_cost_usd: number;
    kb_snapshots: number;
    eval_cost_usd: number;
    audit_cost_usd?: number;
    total_cost_usd: number;
    cumulative_cost_usd: number;
    review_cumulative_cost_usd: number;
    kb_cumulative_cost_usd: number;
    avg_cost_per_run_usd: number | null;
    uncached_input_cost_usd: number;
    cached_input_cost_usd: number;
    output_cost_usd: number;
    thinking_cost_usd: number;
    cache_savings_usd: number;
    greptile_equivalent_usd: number;
    cache_hit_pct: number | null;
  }>;
  by_repository: Array<{
    repository: string;
    runs: number;
    bisect_runs: number;
    api_runs?: number;
    cli_runs?: number;
    cli_active_runs?: number;
    prs_reviewed: number;
    cli_prs_reviewed?: number;
    findings: number;
    budget_exhausted_runs: number;
    prompt_tokens: number;
    uncached_prompt_tokens: number;
    cached_tokens: number;
    output_tokens: number;
    thinking_tokens: number;
    cost_usd: number | null;
    kb_cost_usd: number;
    total_cost_usd: number | null;
    avg_cost_per_run_usd: number | null;
    cost_per_pr_usd: number | null;
    cli_weekly_usage_pct?: number | null;
    cli_avg_weekly_pct_per_run?: number | null;
    cli_weekly_pct_per_pr?: number | null;
    cli_5h_usage_pct?: number | null;
    cli_equivalent_api_usd?: number;
    uncached_input_cost_usd: number | null;
    cached_input_cost_usd: number | null;
    output_cost_usd: number | null;
    thinking_cost_usd: number | null;
    cache_savings_usd: number | null;
    cache_hit_pct: number | null;
    cli_cache_hit_pct?: number | null;
  }>;
  by_user: Array<{
    login: string;
    runs: number;
    bisect_runs: number;
    api_runs?: number;
    cli_runs?: number;
    cli_active_runs?: number;
    cost_usd: number | null;
    avg_cost_per_run_usd: number | null;
    cli_weekly_usage_pct?: number | null;
    cli_avg_weekly_pct_per_run?: number | null;
    cli_5h_usage_pct?: number | null;
    cli_equivalent_api_usd?: number;
    prompt_tokens: number;
    cached_tokens: number;
    output_tokens: number;
    thinking_tokens: number;
    cache_hit_pct: number | null;
    cli_cache_hit_pct?: number | null;
    cache_savings_usd: number | null;
  }>;
  by_effort: Array<{
    thinking_level: string;
    runs: number;
    api_runs?: number;
    cli_runs?: number;
    cli_active_runs?: number;
    avg_turns: number;
    api_avg_turns?: number | null;
    cli_avg_turns?: number | null;
    avg_latency_s: number | null;
    api_avg_latency_s?: number | null;
    cli_avg_latency_s?: number | null;
    cache_hit_pct: number | null;
    api_cache_hit_pct?: number | null;
    cli_cache_hit_pct?: number | null;
    cost_usd: number;
    avg_cost_per_run_usd: number;
    p90_cost_per_run_usd: number | null;
    cli_weekly_usage_pct?: number | null;
    cli_avg_weekly_pct_per_run?: number | null;
    cli_p90_weekly_pct_per_run?: number | null;
    cli_5h_usage_pct?: number | null;
    cli_equivalent_api_usd?: number;
    cache_savings_usd: number;
    budget_exhausted_runs: number;
  }>;
  by_model: Array<{
    model: string;
    provider?: LlmProvider | string;
    runs: number;
    api_runs?: number;
    cli_runs?: number;
    cli_active_runs?: number;
    prompt_tokens: number;
    cached_tokens: number;
    output_tokens: number;
    thinking_tokens: number;
    cache_hit_pct: number | null;
    cli_cache_hit_pct?: number | null;
    cost_usd: number;
    avg_cost_per_run_usd: number;
    cli_weekly_usage_pct?: number | null;
    cli_avg_weekly_pct_per_run?: number | null;
    cli_5h_usage_pct?: number | null;
    cli_equivalent_api_usd?: number;
    cache_savings_usd: number;
  }>;
  top_prs: UsageTopPrRow[];
  expensive_runs: UsageExpensiveRunRow[];
  rates: Record<string, { input_usd: number; cached_input_usd: number; output_usd: number }>;
}

export interface LocalPrereviewReceipt {
  id: number;
  repository: string;
  pr_number: number | null;
  branch: string;
  base_sha: string | null;
  head_sha: string;
  tree_sha: string | null;
  reviewer_login: string;
  client_name: string;
  model_name: string | null;
  lenses_completed: string[];
  verifier_completed: boolean;
  prechecks_run: boolean;
  precheck_warnings_count: number;
  files_reviewed: string[];
  kb_docs_read: string[];
  issues_found_and_fixed: Array<{
    path: string;
    severity: string;
    title: string;
    resolution: string;
  }>;
  remaining_findings: Array<{
    path: string;
    start_line: number | null;
    severity: string;
    title: string;
    reason: string;
  }>;
  local_confidence_score: number;
  notes: string | null;
  qualifies_for_light_review: boolean;
  stepdown_blockers: string[];
  created_at: string | null;
}

export interface McpTokenItem {
  id: number;
  label: string;
  token_prefix: string;
  last_transport: string | null;
  last_tool: string | null;
  last_seen_at: string | null;
  org_verified_at: string | null;
  expires_at: string;
  revoked_at: string | null;
  created_at: string | null;
  active: boolean;
}

export interface McpToolSummary {
  name: string;
  description: string;
  read_only: boolean;
}

export interface McpStatusResponse {
  auth_required: boolean;
  org: string;
  server_url: string;
  user: {
    login: string;
    name: string | null;
    avatar_url: string | null;
    role: string;
    org: string;
  } | null;
  connected: boolean;
  last_seen_at: string | null;
  last_transport: string | null;
  last_tool: string | null;
  tokens_total?: number;
  active_token_count?: number;
  tokens_limit?: number;
  tokens_offset?: number;
  tokens: McpTokenItem[];
  prereview_count: number;
  prereviews_limit?: number;
  prereviews_offset?: number;
  recent_prereviews: LocalPrereviewReceipt[];
  tools: McpToolSummary[];
}

export interface ActiveReviewJob {
  id: number;
  repository: string;
  pr_number: number;
  pr_title: string;
  pr_url: string;
  pr_author: string;
  trigger_type: string;
  triggered_by: string | null;
  head_sha: string;
  shadow_mode: boolean;
  status: "queued" | "running" | string;
  attempts: number;
  max_attempts: number;
  error_message: string | null;
  created_at: string;
  locked_at: string | null;
  next_attempt_at: string | null;
}

export interface PullsSnapshotResponse {
  items: ReviewRunSummary[];
  total?: number;
  limit?: number;
  offset?: number;
  has_more?: boolean;
  active_jobs?: ActiveReviewJob[];
  active_counts?: { running: number; queued: number };
  effective_backend?: ReviewerBackend;
  server_time?: string;
}

export interface PullInboxLatestRun {
  id: number;
  source: string;
  backend: string;
  round_number: number;
  head_sha: string | null;
  status: string;
  confidence_score: number | null;
  impact_level: string | null;
  findings_count: number;
  open_findings_count: number;
  model: string | null;
  thinking_level: string | null;
  effort_reason: string | null;
  local_prereview_id: number | null;
  local_prereview_by: string | null;
  cost_usd: number;
  latency_ms: number | null;
  started_at: string;
}

export interface PullInboxItem {
  pr_id: number;
  repository: string;
  pr_number: number;
  pr_title: string;
  pr_url: string;
  pr_author: string;
  author_is_bot: boolean;
  pr_state: string;
  is_draft: boolean;
  base_ref: string;
  head_ref: string;
  head_sha: string | null;
  additions: number;
  deletions: number;
  changed_files: number;
  labels: string[];
  requested_reviewers: string[];
  open_findings_count: number;
  created_at: string;
  updated_at: string;
  merged_at: string | null;
  closed_at: string | null;
  merge_status: PrMergeStatusInfo;
  mergeable: string | null;
  merge_state_status: string | null;
  review_decision: string | null;
  checks_state: string | null;
  checks_blocking_count: number;
  checks_pending_count: number;
  github_context_synced_at: string | null;
  active_job: {
    id: number;
    status: string;
    trigger_type: string;
    created_at: string;
    locked_at: string | null;
  } | null;
  latest_run: PullInboxLatestRun | null;
}

export interface PullsInboxResponse {
  items: PullInboxItem[];
  total: number;
  page: number;
  page_size: number;
  total_pages: number;
  truncated?: boolean;
  state: "open" | "closed" | "all";
  state_counts: { open: number; closed: number; all: number };
  repos: string[];
  authors: string[];
  active_jobs?: ActiveReviewJob[];
  active_counts?: { running: number; queued: number };
  recent_runs?: ReviewRunSummary[];
  runs_total?: number;
  effective_backend?: ReviewerBackend;
  server_time?: string;
}

export interface ReviewRunSummary {
  id: number;
  source: string;
  backend: string;
  billing_mode?: string;
  is_cli_plan?: boolean;
  cli_weekly_usage_pct?: number | null;
  cli_5h_usage_pct?: number | null;
  cli_usage_method?: string | null;
  fallback_from_backend?: string | null;
  fallback_reason?: string | null;
  shadow_mode: boolean;
  repository: string;
  pr_number: number;
  pr_title: string;
  pr_url: string;
  pr_author: string;
  triggered_by: string | null;
  round_number: number;
  head_sha: string | null;
  status: string;
  confidence_score: number | null;
  impact_level: string | null;
  findings_count: number;
  model: string;
  thinking_level: string | null;
  effort_reason?: string | null;
  local_prereview_id?: number | null;
  local_prereview_by?: string | null;
  turns_used: number;
  prompt_tokens: number;
  cached_tokens: number;
  output_tokens: number;
  thinking_tokens: number;
  cache_hit_pct: number | null;
  budget_exhausted: boolean;
  cost_usd: number;
  latency_ms: number | null;
  started_at: string;
}

export interface ReviewRunTurnTrace {
  turn: number;
  tool_calls?: Array<{ name?: string; args?: Record<string, unknown> }>;
  prompt_tokens?: number;
  cached_tokens?: number;
  output_tokens?: number;
  thinking_tokens?: number;
  cumulative_cost_usd?: number;
}

export interface AssessedRiskItem {
  question: string;
  verdict: "safe" | "concern" | "needs_verification";
  evidence: string;
}

export interface CodeTourStepItem {
  title: string;
  severity: "high" | "medium" | "low";
  summary: string;
  files: string[];
}

export interface PrLiveCheckItem {
  name: string;
  status: string;
  conclusion: string | null;
  html_url: string | null;
  source: string;
}

export interface PrLiveFileItem {
  filename: string;
  status: string;
  additions: number;
  deletions: number;
  patch: string;
  truncated?: boolean;
}

export interface PrLiveState {
  available: boolean;
  error?: string;
  state?: string;
  merged?: boolean;
  draft?: boolean;
  mergeable?: boolean | null;
  mergeable_state?: string;
  base_ref?: string;
  head_ref?: string;
  head_sha?: string;
  additions?: number;
  deletions?: number;
  changed_files_count?: number;
  checks_total?: number;
  files_truncated?: boolean;
  checks: PrLiveCheckItem[];
  files: PrLiveFileItem[];
}

export interface CiFailureAnalysisItem {
  id: number;
  workflow_run_id: number;
  workflow_name: string;
  workflow_url: string | null;
  head_sha: string;
  classification: "regression" | "known_flake" | "infra" | "unknown";
  root_cause_summary: string | null;
  suggested_fix: string | null;
  failing_jobs: Array<{
    id?: number;
    name?: string;
    conclusion?: string;
    failed_step?: string;
    html_url?: string | null;
  }>;
  matched_flakes: Array<{
    finding_id?: number;
    title?: string;
    path?: string;
    category?: string;
    matched_on?: string[];
  }>;
  created_at?: string | null;
}

export interface ReviewRunDetail extends ReviewRunSummary {
  conversation_id: string | null;
  trigger_hint: string | null;
  base_sha: string | null;
  prev_reviewed_sha: string | null;
  error_message: string | null;
  summary_markdown: string | null;
  mermaid_diagram: string | null;
  uncached_prompt_tokens: number;
  cost_breakdown: CostBreakdown | null;
  cli_quota_before?: ParsedAgyQuotaSnapshot | null;
  cli_quota_after?: ParsedAgyQuotaSnapshot | null;
  cli_quota_calibration?: CliQuotaCalibration | null;
  verifier_completed: boolean;
  injection_detected: boolean;
  local_prereview?: LocalPrereviewReceipt | null;
  completed_at?: string | null;
  traces: { turns?: ReviewRunTurnTrace[]; [key: string]: unknown } | ReviewRunTurnTrace[] | null;
  auto_merge_events?: AutoMergeEventItem[];
  assessed_risks?: AssessedRiskItem[];
  code_tour?: CodeTourStepItem[];
  ci_failures?: CiFailureAnalysisItem[];
  fix_all_prompt?: string | null;
  findings: Array<{
    id: number;
    path: string;
    start_line: number | null;
    end_line: number | null;
    severity: "P0" | "P1" | "P2";
    is_security: boolean;
    title: string;
    body: string;
    verification_note: string | null;
    suggested_fix: string | null;
    kb_doc_path: string | null;
    status: "open" | "addressed" | "dismissed";
    status_reason?: string | null;
    resolved_by_pr_number?: number | null;
    resolved_by_pr_url?: string | null;
    resolved_by_commit_sha?: string | null;
    resolved_by_commit_url?: string | null;
    resolution_note?: string | null;
    url: string;
    agent_prompt?: string | null;
  }>;
}

export interface KbRepoItem {
  slug: string;
  full_name: string;
  tier: string;
  version_id: string | null;
  commit_sha: string | null;
  updated_at: string | null;
  counts: Record<string, number>;
}

export interface KbCategoryItem {
  slug: string;
  title: string;
  summary: string;
  order: number;
  doc_count: number;
  file_count?: number;
}

export interface KbTreeItem {
  section: string;
  path: string;
  title: string;
  globs: string[];
  character_count: number;
  category?: string | null;
  category_title?: string | null;
  summary?: string;
  file_count?: number | null;
  order?: number;
}

export interface KbTreeResponse {
  repository: string;
  version_id: string | null;
  commit_sha: string | null;
  updated_at: string | null;
  categories?: KbCategoryItem[];
  items: KbTreeItem[];
}

export interface KbDocPayload {
  repository: string;
  commit_sha: string | null;
  section: string;
  path: string;
  title: string;
  category?: string | null;
  category_title?: string | null;
  summary?: string;
  file_count?: number | null;
  globs: string[];
  content: string;
  character_count: number;
  updated_at: string | null;
  resolved_from?: string | null;
}

export interface KbSearchHit {
  path: string;
  section: string;
  title?: string;
  category?: string | null;
  category_title?: string | null;
  matches: Array<{ lineNumber: number; snippet: string }>;
}

export interface RuleItem {
  id: number;
  repo_id: number | null;
  repository: string;
  scope: string;
  kind: string;
  title: string;
  body: string;
  file_globs: string[];
  source_path: string | null;
  source_url: string | null;
  created_by: string | null;
  enabled: boolean;
  uses: number;
  addressed_rate_pct: number | null;
  updated_at: string | null;
}

export interface RepoInstructionFileItem {
  repo_id: number;
  repository: string;
  path: string;
  kind: string;
  default_branch: string;
  github_url: string;
}

export interface KbLearningEntry {
  category: "pushback" | "confirmed" | string;
  text: string;
}

export interface KbLearningDocItem {
  repo_id: number;
  repository: string;
  path: string;
  title: string;
  updated_at: string | null;
  entries: KbLearningEntry[];
}

export interface RulesRepoOption {
  id: number;
  full_name: string;
  kb_indexed: boolean;
}

export interface RulesListResponse {
  items: RuleItem[];
  repositories?: RulesRepoOption[];
  repo_instruction_files?: RepoInstructionFileItem[];
  learnings?: KbLearningDocItem[];
  github_rule_creation_policy?: "admins" | "org_members";
}

export interface EvalVendorSpec {
  id: string;
  display_name: string;
  known_logins: string[];
  pricing_model: "per_review" | "per_seat" | "hybrid" | string;
  default_cost_per_review_usd: number;
  default_seat_usd_monthly: number | null;
  pricing_notes: string;
}

export interface EvalDetectedVendor {
  vendor: string;
  display_name: string;
  runs: number;
  prs: number;
  findings: number;
  pricing_model: string;
  default_cost_per_review_usd: number;
  default_seat_usd_monthly: number | null;
}

export interface EvalVendorsResponse {
  supported: EvalVendorSpec[];
  detected: EvalDetectedVendor[];
}

export interface EvalExperiment {
  experiment_name: string;
  ablation: string;
  model: string;
  thinking_level: string;
  incumbent_vendor?: string;
  incumbent_vendor_label?: string;
  cases: number;
  avg_recall: number | null;
  false_positive_hits: number;
  extra_real_bugs?: number;
  judge_wins?: number;
  judge_ties?: number;
  judge_losses?: number;
  avg_findings: number;
  avg_anchor_rate: number;
  avg_cache_hit_pct?: number | null;
  avg_cost_usd: number;
  total_cost_usd?: number;
  total_judge_cost_usd?: number;
  total_spend_usd?: number;
  avg_greptile_cost_usd?: number | null;
  avg_incumbent_cost_usd?: number | null;
  avg_latency_s: number;
  avg_greptile_latency_s?: number | null;
  avg_incumbent_latency_s?: number | null;
  max_budget_usd?: number | null;
  budget_stopped?: boolean;
  budget_stop_reason?: string | null;
  cases_skipped_for_budget?: number;
  estimated_savings_per_pr_usd?: number | null;
  estimated_savings_pct?: number | null;
}

export interface EvalExperimentReport {
  experiment_name: string;
  dataset_name: string | null;
  ablation: string;
  backend: string;
  model: string;
  incumbent_vendor: string;
  incumbent_vendor_label: string;
  vendors_breakdown: Record<string, number>;
  execution: {
    cases_planned: number;
    cases_run: number;
    cases_failed: number;
    cases_skipped_for_budget: number;
    max_budget_usd: number | null;
    budget_stopped: boolean;
    budget_stop_reason: string | null;
    total_review_cost_usd: number;
    total_judge_cost_usd: number;
    total_spend_usd: number;
    budget_remaining_usd: number | null;
    budget_utilization_pct: number | null;
  };
  quality: {
    bisect: {
      total_findings: number;
      avg_findings_per_pr: number;
      severity_counts: { P0: number; P1: number; P2: number };
      security_findings: number;
      avg_confidence_score: number | null;
      avg_recall: number | null;
      matched_ground_truth_bugs: number;
      total_ground_truth_bugs: number;
      false_positive_hits: number;
      extra_likely_real_bugs: number;
      extra_likely_noise: number;
      estimated_precision_pct: number | null;
      avg_valid_anchor_rate: number;
      avg_cache_hit_pct: number | null;
    };
    incumbent: {
      vendor: string;
      vendor_label: string;
      total_findings: number;
      avg_findings_per_pr: number;
      severity_counts: { P0: number; P1: number; P2: number };
      security_findings: number;
      avg_confidence_score: number | null;
      addressed_findings: number;
      dismissed_findings: number;
      historical_addressed_rate_pct: number | null;
    };
    head_to_head: {
      judged_cases: number;
      judge_wins: number;
      judge_ties: number;
      judge_losses: number;
      judge_win_rate_pct: number | null;
      judge_non_loss_rate_pct: number | null;
      blind_votes_total: number;
      blind_votes_bisect: number;
      blind_votes_incumbent: number;
      blind_votes_tie: number;
    };
  };
  latency: {
    bisect_avg_s: number;
    bisect_p50_s: number;
    bisect_p90_s: number;
    incumbent_avg_s: number | null;
    incumbent_p50_s: number | null;
    incumbent_p90_s: number | null;
    delta_avg_s: number | null;
    speedup_factor: number | null;
  };
  roi: {
    assumptions: {
      monthly_prs: number;
      team_size: number;
      reviews_per_pr: number;
      observed_reviews_per_pr: number | null;
      pricing_model: "per_review" | "per_seat" | "custom" | string;
      incumbent_cost_per_review_usd: number;
      incumbent_seat_usd_monthly: number | null;
      include_bisect_platform_fee: boolean;
      bisect_platform_fee_monthly_usd: number;
      pricing_notes: string;
    };
    per_review: {
      bisect_ai_usd: number;
      incumbent_usd: number;
      savings_usd: number;
      savings_pct: number | null;
    };
    per_pr: {
      bisect_ai_usd: number;
      bisect_total_usd: number;
      incumbent_usd: number;
      savings_usd: number;
      savings_pct: number | null;
    };
    monthly: {
      bisect_ai_usd: number;
      bisect_platform_fee_usd: number;
      bisect_total_usd: number;
      incumbent_usd: number;
      savings_usd: number;
      savings_pct: number | null;
      self_hosted_savings_usd: number;
    };
    annual: {
      bisect_total_usd: number;
      incumbent_usd: number;
      savings_usd: number;
      savings_pct: number | null;
      self_hosted_savings_usd: number;
    };
  };
  by_bucket: Array<{
    bucket: string;
    cases: number;
    avg_recall: number | null;
    judge_wins: number;
    judge_ties: number;
    judge_losses: number;
    bisect_findings: number;
    incumbent_findings: number;
    avg_bisect_cost_usd: number;
    avg_incumbent_cost_usd: number;
  }>;
  markdown?: string;
}

export interface EvalComparisonCase {
  eval_run_id: number;
  case_id: number;
  bucket: string;
  repository: string;
  pr_number: number;
  pr_title: string;
  pr_url: string;
  head_sha: string;
  trigger_hint: string | null;
  incumbent_vendor?: string;
  incumbent_vendor_label?: string;
  incumbent_bot_login?: string | null;
  confidence_score: number | null;
  greptile_confidence_score: number | null;
  incumbent_confidence_score?: number | null;
  recall_score: number | null;
  false_positive_hits: number | null;
  valid_anchor_rate: number;
  cache_hit_pct: number | null;
  cost_usd: number;
  judge_cost_usd: number;
  latency_s: number;
  greptile_cost_usd?: number | null;
  incumbent_cost_usd?: number | null;
  greptile_model?: string | null;
  incumbent_model?: string | null;
  greptile_total_rounds?: number | null;
  incumbent_total_rounds?: number | null;
  greptile_latency_s?: number | null;
  incumbent_latency_s?: number | null;
  model: string;
  thinking_level: string;
  kb_docs_loaded: string[];
  stacked_prs: Array<{ number: number; relation: string; title: string; head_sha?: string | null }>;
  dropped_findings: Array<{ finding: { path?: string; title?: string; severity?: string }; drop_reason: string }>;
  bisect_summary: string | null;
  bisect_findings: Array<{
    path: string;
    start_line: number | null;
    end_line?: number | null;
    severity: string;
    title: string;
    body: string;
    verification_note?: string;
    suggested_fix?: string;
    kb_doc_path?: string | null;
  }>;
  greptile_findings: Array<{
    path: string;
    start_line: number | null;
    end_line?: number | null;
    severity: string;
    title: string;
    body: string;
    status?: string;
    is_resolved?: boolean;
    replies?: Array<{ author?: string; body?: string; disposition?: string }>;
  }>;
  incumbent_findings?: EvalComparisonCase["greptile_findings"];
  ground_truth: Array<{ kind?: string; path?: string; title?: string; severity?: string }>;
  judge_verdict: "candidate" | "tie" | "baseline" | null;
  judge_summary: string | null;
  extra_likely_real_bugs: number;
  extra_likely_noise: number;
  judge_matches: Array<{
    ground_truth_index: number;
    matched: boolean;
    rationale: string;
  }>;
}

export interface BlindPair {
  eval_run_id: number;
  bucket: string;
  repository: string;
  pr_number: number;
  pr_title: string;
  pr_url: string;
  head_sha: string;
  review_a: Array<{ path: string; start_line: number | null; severity: string; title: string; body: string }>;
  review_b: Array<{ path: string; start_line: number | null; severity: string; title: string; body: string }>;
  already_voted: boolean;
}

export type KbTier = "micro" | "standard" | "monorepo";
export type AuditCadence = "off" | "daily" | "weekly";
export type AutofixMode = "off" | "manual" | "auto";
export type DeepAuditMode = "off" | "surface_delta" | "weekly_full";
export type AuditKind = "security" | "ci_tests";
export type FindingSensitivity = "standard" | "restricted";
export type VerificationStatus = "static_only" | "code_verified" | "reproduced_in_test" | "refuted";
export type MergeMethodSetting = "AUTO" | "SQUASH" | "MERGE" | "REBASE";

export interface KbRefreshJob {
  id: number;
  repo_id: number;
  mode: "incremental" | "full";
  status: "queued" | "running" | "completed" | "failed";
  requested_by: string;
  commit_sha: string | null;
  docs_written: number | null;
  cost_usd: number | null;
  error_message: string | null;
  started_at: string | null;
  completed_at: string | null;
  created_at: string;
}

export interface KbCostEstimate {
  review_model: string;
  last_initial_cost_usd: number | null;
  last_refresh_cost_usd: number | null;
  avg_tier_initial_cost_usd: number | null;
  avg_tier_refresh_cost_usd: number | null;
  last_snapshot_at: string | null;
  last_snapshot_sha: string | null;
}

export interface KbSpendSummary {
  review_model: string;
  effective_backend?: ReviewerBackend;
  today_kb_utc_usd: number;
  mtd_kb_usd: number;
}

export interface RepoSummarySettings {
  include_diagram: boolean;
  include_findings_table: boolean;
  collapsible_summary: boolean;
  collapsible_diagram: boolean;
  update_pr_description: boolean;
  comment_header: string;
}

export interface RepoRoutingRule {
  field: "path" | "branch" | "label" | "author";
  operator: "matches" | "equals" | "contains";
  value: string;
  effort: "low" | "medium" | "high" | "xhigh";
}

export interface RepoClusterRepo {
  id: number;
  name: string;
  full_name: string;
  kb_enabled: boolean;
}

export interface RepoClusterItem {
  id: number;
  name: string;
  description: string;
  auto_suggested: boolean;
  created_by: string | null;
  repo_ids: number[];
  repos: RepoClusterRepo[];
  updated_at: string | null;
}

export interface RepoClusterSuggestion {
  key: string;
  name: string;
  description: string;
  repo_ids: number[];
  repos: RepoClusterRepo[];
}

export interface LinearSettingsInfo {
  enabled: boolean;
  configured: boolean;
  api_key_masked: string | null;
  has_saved_key: boolean;
  env_key_configured: boolean;
  effective_source: "settings" | "env" | "none";
  team_prefixes: string[];
  decrypt_error: boolean;
  updated_by: string | null;
  updated_at: string | null;
}

export interface RepoSetting {
  id: number;
  full_name: string;
  kb_enabled: boolean;
  kb_indexed: boolean;
  kb_tier: KbTier | "full";
  security_audit_cadence: AuditCadence;
  test_audit_cadence: AuditCadence;
  security_autofix_mode: AutofixMode;
  test_autofix_mode: AutofixMode;
  security_deep_audit_mode?: DeepAuditMode;
  security_sandbox_verify?: boolean;
  latest_kb_job?: KbRefreshJob | null;
  kb_cost_estimate?: KbCostEstimate | null;
  reviews_enabled: boolean;
  trigger_mode: "mention" | "push";
  review_drafts: boolean;
  thinking_level: "auto" | "low" | "medium" | "high" | "xhigh";
  strictness_level?: "low" | "medium" | "high";
  swarm_mode?: "off" | "auto" | "always";
  summary_settings?: RepoSummarySettings;
  routing_rules?: RepoRoutingRule[];
  auto_merge_enabled: boolean;
  auto_approve_on_5: boolean;
  auto_approve_admins_only?: boolean;
  auto_merge_max_impact?: "low" | "medium" | "high" | "critical";
  auto_merge_branches?: string[];
  ci_forensics_enabled?: boolean;
  runtime_verify_enabled?: boolean;
  preview_smoke_hosts?: string[];
  auto_request_reviewers?: boolean;
  strict_5_gated?: boolean;
  github_ruleset_id?: number | null;
  github_gate_sync_error?: string | null;
  merge_method: MergeMethodSetting;
  excluded_authors: string[];
  auto_merge_opt_in_label: string | null;
  opt_out_labels: string[];
  require_human_paths: string[];
  pushed_at?: string | null;
  last_reviewed_at?: string | null;
  last_activity_at?: string | null;
  last_synced_at: string | null;
}

export interface RepoDefaults {
  kb_enabled: boolean;
  kb_tier: KbTier;
  security_audit_cadence: AuditCadence;
  test_audit_cadence: AuditCadence;
  security_autofix_mode: AutofixMode;
  test_autofix_mode: AutofixMode;
  security_deep_audit_mode?: DeepAuditMode;
  security_sandbox_verify?: boolean;
  reviews_enabled: boolean;
  trigger_mode: "mention" | "push";
  review_drafts: boolean;
  thinking_level: "auto" | "low" | "medium" | "high" | "xhigh";
  strictness_level?: "low" | "medium" | "high";
  swarm_mode?: "off" | "auto" | "always";
  summary_settings?: RepoSummarySettings;
  routing_rules?: RepoRoutingRule[];
  auto_merge_enabled: boolean;
  auto_approve_on_5: boolean;
  auto_approve_admins_only?: boolean;
  auto_merge_max_impact?: "low" | "medium" | "high" | "critical";
  auto_merge_branches?: string[];
  ci_forensics_enabled?: boolean;
  runtime_verify_enabled?: boolean;
  preview_smoke_hosts?: string[];
  auto_request_reviewers?: boolean;
  merge_method: MergeMethodSetting;
  excluded_authors: string[];
  auto_merge_opt_in_label: string | null;
  opt_out_labels: string[];
  require_human_paths: string[];
}

export interface AdminAuditLogItem {
  id: number;
  actor_login: string;
  action: string;
  resource_type: string;
  resource_id: string | null;
  resource_label: string | null;
  before: Record<string, unknown> | null;
  after: Record<string, unknown> | null;
  created_at: string;
}

export interface AutoMergeEventItem {
  id: number;
  repo_id: number;
  repository: string;
  pr_number: number;
  pr_title: string;
  pr_url: string;
  run_id: number | null;
  head_sha: string;
  action: string;
  reasons: string[];
  created_at: string;
}

export interface AuditRunItem {
  id: number;
  repo_id: number;
  repository: string;
  audit_kind: AuditKind;
  trigger_type: string;
  requested_by: string;
  status: "queued" | "running" | "completed" | "failed";
  commit_sha: string | null;
  summary_markdown: string | null;
  metrics: Record<string, unknown>;
  model: string | null;
  backend: string | null;
  prompt_tokens: number;
  cached_tokens: number;
  output_tokens: number;
  thinking_tokens: number;
  cost_usd: number;
  error_message: string | null;
  started_at: string | null;
  completed_at: string | null;
  created_at: string;
}

export interface AuditFindingItem {
  id: number;
  repo_id: number;
  repository: string;
  audit_kind: AuditKind;
  fingerprint: string;
  category: string;
  action_type: string;
  severity: "P0" | "P1" | "P2";
  risk_level: "low" | "medium" | "high";
  reachability: "reachable" | "needs_review" | "unlikely" | "dev_only" | null;
  sensitivity?: FindingSensitivity;
  verification_status?: VerificationStatus;
  asvs_id?: string | null;
  redacted?: boolean;
  source: string;
  title: string;
  summary: string;
  path: string;
  start_line: number | null;
  end_line: number | null;
  package_name: string | null;
  ecosystem: string | null;
  current_version: string | null;
  target_version: string | null;
  bundle_key: string | null;
  advisory_ids: string[];
  evidence: Record<string, unknown>;
  remediation: Record<string, unknown>;
  status: "open" | "claimed" | "in_pr" | "resolved" | "snoozed" | "dismissed";
  claimed_by: string | null;
  claimed_at: string | null;
  linked_pr_number: number | null;
  linked_pr_url: string | null;
  linked_head_sha: string | null;
  snooze_until: string | null;
  resolution_note: string | null;
  first_seen_at: string | null;
  last_seen_at: string | null;
  resolved_at: string | null;
}

export interface AuditBundleItem {
  repository: string;
  bundle_key: string;
  count: number;
  p0: number;
  p1: number;
  finding_ids: number[];
}

export interface AuditRepoPosture {
  id: number;
  full_name: string;
  cadence: AuditCadence;
  autofix_mode?: AutofixMode;
  deep_audit_mode?: DeepAuditMode;
  sandbox_verify?: boolean;
  open_total: number;
  open_p0: number;
  open_p1: number;
  open_p2: number;
  claimed_count: number;
  in_pr_count: number;
  outdated_count: number;
  vuln_count: number;
  appsec_count?: number;
  reproduced_count?: number;
  est_prunable_tests: number;
  est_time_saved_seconds: number;
  latest_run: AuditRunItem | null;
  latest_metrics: Record<string, unknown>;
  attack_surface_summary?: Record<string, unknown> | null;
}

export interface AttackSurfaceSample {
  kind?: string;
  path?: string;
  line?: number;
  symbol?: string;
  summary?: string;
  risk_signals?: string[];
  http_method?: string;
  route_path?: string;
  auth_markers?: string[];
}

export interface AttackSurfaceRepoItem {
  repo_id: number;
  repository: string;
  deep_audit_mode: DeepAuditMode;
  sandbox_verify: boolean;
  commit_sha: string | null;
  scanned_at: string | null;
  sast_engine: string | null;
  gitleaks_status: string | null;
  trivy_status: string | null;
  files_scanned: number;
  overall_hash: string | null;
  counts: Record<string, number>;
  playbook_hashes: Record<string, string>;
  deep_audit: Record<string, unknown> | null;
  sandbox_verify_stats: Record<string, unknown> | null;
  appsec_open?: number;
  appsec_p0?: number;
  appsec_p1?: number;
  appsec_p2?: number;
  samples_by_playbook?: Record<string, AttackSurfaceSample[]>;
  repo_security_spec?: Record<string, unknown> | null;
}

export interface AttackSurfaceOverviewResponse {
  totals: {
    files_scanned: number;
    routes: number;
    unauthenticated_routes: number;
    ssrf_sinks: number;
    tenant_sinks: number;
    auth_flows: number;
    data_exposure_sinks: number;
    iac_risks: number;
    appsec_open?: number;
  };
  repositories: AttackSurfaceRepoItem[];
  admin_view: boolean;
}

export interface AuditWorkflowMetric {
  repository: string;
  name: string;
  path: string;
  runs: number;
  failures: number;
  failure_rate_pct: number;
  flaky_shas: number;
  p50_seconds: number | null;
  p95_seconds: number | null;
  weekly_minutes: number;
  slowest_jobs?: Array<{
    name: string;
    p50_seconds: number | null;
    p95_seconds: number | null;
    runs: number;
    failures: number;
  }>;
}

export interface AuditTrendPoint {
  run_id: number;
  repository: string;
  commit_sha: string | null;
  completed_at: string;
  cost_usd: number;
  open_findings: number;
  open_p0: number;
  open_p1: number;
  test_cases: number;
  test_loc: number;
  prod_loc: number;
  test_to_code_ratio: number;
  ci_p95_seconds: number | null;
  estimated_prunable_tests: number;
}

export type AutofixJobStatus =
  | "queued"
  | "running"
  | "awaiting_gates"
  | "ready_for_review"
  | "needs_human"
  | "handed_off"
  | "merged"
  | "closed"
  | "failed";

export interface AuditAutofixJobItem {
  id: number;
  repo_id: number;
  repository: string;
  audit_kind: AuditKind;
  trigger_type: string;
  requested_by: string;
  status: AutofixJobStatus;
  finding_ids: number[];
  bundle_key: string | null;
  title: string;
  branch_name: string | null;
  base_branch: string;
  base_sha: string | null;
  head_sha: string | null;
  pr_number: number | null;
  pr_url: string | null;
  is_draft: boolean;
  iteration: number;
  max_iterations: number;
  ci_status: string;
  bisect_status: string;
  bisect_score: number | null;
  bisect_review_run_id: number | null;
  local_checks_passed: boolean;
  local_checks: Array<{
    command?: string;
    exit_code?: number;
    passed?: boolean;
    output_tail?: string;
  }>;
  ci_checks: Array<{
    name?: string;
    status?: string;
    conclusion?: string | null;
    html_url?: string | null;
    source?: string;
  }>;
  summary_markdown: string | null;
  error_message: string | null;
  model: string | null;
  backend: string | null;
  cost_usd: number;
  started_at: string | null;
  completed_at: string | null;
  created_at: string | null;
  updated_at: string | null;
  redacted?: boolean;
}

export interface AuditOverviewResponse {
  audit_kind: AuditKind;
  kpis: Record<string, number | null | undefined>;
  bundles: AuditBundleItem[];
  repositories: AuditRepoPosture[];
  all_repositories?: Array<{ id: number; full_name: string }>;
  workflows: AuditWorkflowMetric[];
  trends: AuditTrendPoint[];
  recent_runs: AuditRunItem[];
  autofix_jobs?: AuditAutofixJobItem[];
}

export interface AuditFindingsResponse {
  total: number;
  limit: number;
  offset: number;
  has_more: boolean;
  items: AuditFindingItem[];
}

export type NotificationSource = "settings_webhook" | "env_webhook" | "env_bot" | "none";

export interface NotificationSetting {
  enabled: boolean;
  weekly_digest_enabled?: boolean;
  webhook_configured: boolean;
  webhook_masked: string | null;
  has_saved_webhook: boolean;
  env_webhook_configured: boolean;
  bot_configured: boolean;
  bot_channel: string | null;
  effective_source: NotificationSource;
  decrypt_error: boolean;
  audit_hour_utc: number;
  audit_weekday_utc: number;
  updated_by: string | null;
  updated_at: string | null;
}

export interface IncidentProviderInfo {
  configured: boolean;
  has_saved_secret: boolean;
  secret_masked: string | null;
  env_configured: boolean;
  effective_source: "settings" | "env" | "none";
  decrypt_error: boolean;
  webhook_url: string;
}

export interface IncidentSettingsInfo {
  sentry: IncidentProviderInfo;
  datadog: IncidentProviderInfo;
  updated_by: string | null;
  updated_at: string | null;
}

export interface IncidentEventItem {
  id: number;
  provider: "sentry" | "datadog" | string;
  external_event_id: string;
  repository: string | null;
  title: string;
  culprit: string | null;
  environment: string | null;
  release_sha: string | null;
  stack_files: string[];
  matched_pr_number: number | null;
  kb_doc_path: string | null;
  status: string;
  created_at: string | null;
}

export type ChangelogCategory =
  | "feature"
  | "security"
  | "ui"
  | "mcp"
  | "infra"
  | "perf"
  | "fix";

export interface ChangelogLinkItem {
  label: string;
  href: string;
}

export interface ChangelogHighlightItem {
  text: string;
  links?: ChangelogLinkItem[];
}

export interface ChangelogEntryItem {
  pr_number: number | null;
  title: string;
  summary: string;
  category: ChangelogCategory;
  date: string;
  merged_at?: string;
  author: string;
  url: string;
  links?: ChangelogLinkItem[];
}

export interface ChangelogReleaseItem {
  version: string;
  date: string;
  title: string;
  summary: string;
  highlights: string[];
  highlight_items?: ChangelogHighlightItem[];
  categories: ChangelogCategory[];
  pr_count: number;
  entries: ChangelogEntryItem[];
}

export interface ChangelogPayload {
  repo: string;
  repo_url: string;
  current_version: string;
  total_releases: number;
  total_prs: number;
  unreleased: {
    title: string;
    items: ChangelogEntryItem[];
  };
  releases: ChangelogReleaseItem[];
  live_sync: {
    enabled: boolean;
    synced_at: string | null;
    error: string | null;
  };
}
