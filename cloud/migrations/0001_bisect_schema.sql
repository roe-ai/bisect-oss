-- Cloudflare D1 (SQLite) schema generated from roe_bisect.models.Base.metadata.
-- Regenerate with: bisect export-d1-schema --output cloud/migrations/0001_bisect_schema.sql
-- Idempotent DDL (CREATE TABLE/INDEX IF NOT EXISTS); omits BEGIN/COMMIT and PRAGMA.

CREATE TABLE IF NOT EXISTS app_settings (
	"key" VARCHAR(128) NOT NULL, 
	value_json JSON NOT NULL, 
	updated_at DATETIME DEFAULT CURRENT_TIMESTAMP NOT NULL, 
	PRIMARY KEY ("key")
);

CREATE TABLE IF NOT EXISTS eval_cases (
	id INTEGER NOT NULL, 
	dataset_name VARCHAR(128) NOT NULL, 
	bucket VARCHAR(32) NOT NULL, 
	repo_full_name VARCHAR(255) NOT NULL, 
	pr_number INTEGER NOT NULL, 
	pr_title TEXT NOT NULL, 
	pr_body TEXT, 
	base_sha VARCHAR(64) NOT NULL, 
	head_sha VARCHAR(64) NOT NULL, 
	prev_reviewed_sha VARCHAR(64), 
	trigger_hint TEXT, 
	prior_threads_json JSON NOT NULL, 
	greptile_baseline_json JSON NOT NULL, 
	ground_truth_json JSON NOT NULL, 
	reviewed_at DATETIME, 
	created_at DATETIME DEFAULT CURRENT_TIMESTAMP NOT NULL, 
	PRIMARY KEY (id), 
	CONSTRAINT uq_eval_case UNIQUE (dataset_name, repo_full_name, pr_number, head_sha)
);

CREATE INDEX IF NOT EXISTS ix_eval_cases_bucket ON eval_cases (bucket);

CREATE INDEX IF NOT EXISTS ix_eval_cases_dataset_name ON eval_cases (dataset_name);

CREATE TABLE IF NOT EXISTS github_users (
	id INTEGER NOT NULL, 
	github_id BIGINT, 
	login VARCHAR(128) NOT NULL, 
	name VARCHAR(255), 
	avatar_url VARCHAR(512), 
	is_bot BOOLEAN NOT NULL, 
	is_org_member BOOLEAN NOT NULL, 
	org_role VARCHAR(16), 
	created_at DATETIME DEFAULT CURRENT_TIMESTAMP NOT NULL, 
	updated_at DATETIME DEFAULT CURRENT_TIMESTAMP NOT NULL, 
	PRIMARY KEY (id), 
	UNIQUE (github_id)
);

CREATE INDEX IF NOT EXISTS ix_github_users_is_bot ON github_users (is_bot);

CREATE UNIQUE INDEX IF NOT EXISTS ix_github_users_login ON github_users (login);

CREATE INDEX IF NOT EXISTS ix_github_users_org_role ON github_users (org_role);

CREATE TABLE IF NOT EXISTS organizations (
	id INTEGER NOT NULL, 
	github_account_id BIGINT, 
	github_login VARCHAR(128) NOT NULL, 
	account_type VARCHAR(32) DEFAULT 'Organization' NOT NULL, 
	installation_id BIGINT, 
	installation_status VARCHAR(32) DEFAULT 'active' NOT NULL, 
	plan_tier VARCHAR(32) DEFAULT 'self_hosted' NOT NULL, 
	paid_seats INTEGER DEFAULT '5' NOT NULL, 
	billing_status VARCHAR(32) DEFAULT 'active' NOT NULL, 
	trial_ends_at DATETIME, 
	stripe_customer_id VARCHAR(128), 
	stripe_subscription_id VARCHAR(128), 
	daily_pr_limit_override INTEGER, 
	daily_spend_cap_usd FLOAT, 
	monthly_spend_cap_usd FLOAT, 
	slack_team_id VARCHAR(64), 
	setup_complete BOOLEAN DEFAULT false NOT NULL, 
	created_at DATETIME DEFAULT CURRENT_TIMESTAMP NOT NULL, 
	updated_at DATETIME DEFAULT CURRENT_TIMESTAMP NOT NULL, 
	PRIMARY KEY (id), 
	UNIQUE (github_account_id), 
	UNIQUE (installation_id), 
	UNIQUE (stripe_customer_id), 
	UNIQUE (stripe_subscription_id), 
	UNIQUE (slack_team_id)
);

CREATE UNIQUE INDEX IF NOT EXISTS ix_organizations_github_login ON organizations (github_login);

CREATE TABLE IF NOT EXISTS platform_github_app (
	id INTEGER NOT NULL, 
	app_id BIGINT NOT NULL, 
	app_slug VARCHAR(128) NOT NULL, 
	client_id VARCHAR(128) NOT NULL, 
	client_secret_ciphertext TEXT NOT NULL, 
	pem_ciphertext TEXT NOT NULL, 
	webhook_secret_ciphertext TEXT NOT NULL, 
	html_url VARCHAR(256), 
	key_version VARCHAR(32) DEFAULT 'v1' NOT NULL, 
	created_at DATETIME DEFAULT CURRENT_TIMESTAMP NOT NULL, 
	updated_at DATETIME DEFAULT CURRENT_TIMESTAMP NOT NULL, 
	PRIMARY KEY (id)
);

CREATE TABLE IF NOT EXISTS stripe_webhook_events (
	event_id VARCHAR(128) NOT NULL, 
	event_type VARCHAR(128) NOT NULL, 
	received_at DATETIME DEFAULT CURRENT_TIMESTAMP NOT NULL, 
	PRIMARY KEY (event_id)
);

CREATE INDEX IF NOT EXISTS ix_stripe_webhook_events_received_at ON stripe_webhook_events (received_at);

CREATE TABLE IF NOT EXISTS webhook_deliveries (
	delivery_id VARCHAR(128) NOT NULL, 
	event_type VARCHAR(64) NOT NULL, 
	received_at DATETIME DEFAULT CURRENT_TIMESTAMP NOT NULL, 
	PRIMARY KEY (delivery_id)
);

CREATE INDEX IF NOT EXISTS ix_webhook_deliveries_received_at ON webhook_deliveries (received_at);

CREATE TABLE IF NOT EXISTS admin_audit_logs (
	id INTEGER NOT NULL, 
	org_id INTEGER, 
	actor_login VARCHAR(128) NOT NULL, 
	action VARCHAR(48) NOT NULL, 
	resource_type VARCHAR(32) NOT NULL, 
	resource_id VARCHAR(128), 
	resource_label VARCHAR(255), 
	before_json JSON, 
	after_json JSON, 
	created_at DATETIME DEFAULT CURRENT_TIMESTAMP NOT NULL, 
	PRIMARY KEY (id), 
	FOREIGN KEY(org_id) REFERENCES organizations (id) ON DELETE SET NULL
);

CREATE INDEX IF NOT EXISTS ix_admin_audit_logs_action ON admin_audit_logs (action);

CREATE INDEX IF NOT EXISTS ix_admin_audit_logs_actor_login ON admin_audit_logs (actor_login);

CREATE INDEX IF NOT EXISTS ix_admin_audit_logs_created_at ON admin_audit_logs (created_at);

CREATE INDEX IF NOT EXISTS ix_admin_audit_logs_org_id ON admin_audit_logs (org_id);

CREATE INDEX IF NOT EXISTS ix_admin_audit_logs_resource_created ON admin_audit_logs (resource_type, created_at);

CREATE INDEX IF NOT EXISTS ix_admin_audit_logs_resource_type ON admin_audit_logs (resource_type);

CREATE TABLE IF NOT EXISTS eval_runs (
	id INTEGER NOT NULL, 
	experiment_name VARCHAR(128) NOT NULL, 
	ablation VARCHAR(24) NOT NULL, 
	case_id INTEGER NOT NULL, 
	model VARCHAR(64) NOT NULL, 
	thinking_level VARCHAR(16) NOT NULL, 
	kb_version_id VARCHAR(128), 
	confidence_score INTEGER, 
	findings_json JSON NOT NULL, 
	summary_markdown TEXT, 
	valid_anchor_rate FLOAT NOT NULL, 
	prompt_tokens INTEGER NOT NULL, 
	cached_tokens INTEGER NOT NULL, 
	output_tokens INTEGER NOT NULL, 
	thinking_tokens INTEGER NOT NULL, 
	cost_usd FLOAT NOT NULL, 
	latency_ms INTEGER NOT NULL, 
	judge_model VARCHAR(64), 
	judge_result_json JSON, 
	judge_cost_usd FLOAT NOT NULL, 
	recall_score FLOAT, 
	false_positive_hits INTEGER, 
	created_at DATETIME DEFAULT CURRENT_TIMESTAMP NOT NULL, 
	PRIMARY KEY (id), 
	FOREIGN KEY(case_id) REFERENCES eval_cases (id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS ix_eval_runs_case_id ON eval_runs (case_id);

CREATE INDEX IF NOT EXISTS ix_eval_runs_experiment_name ON eval_runs (experiment_name);

CREATE TABLE IF NOT EXISTS github_teams (
	id INTEGER NOT NULL, 
	org_id INTEGER, 
	github_id BIGINT, 
	slug VARCHAR(128) NOT NULL, 
	name VARCHAR(255) NOT NULL, 
	description TEXT, 
	PRIMARY KEY (id), 
	CONSTRAINT uq_github_team_org_slug UNIQUE (org_id, slug), 
	FOREIGN KEY(org_id) REFERENCES organizations (id) ON DELETE SET NULL, 
	UNIQUE (github_id)
);

CREATE INDEX IF NOT EXISTS ix_github_teams_org_id ON github_teams (org_id);

CREATE INDEX IF NOT EXISTS ix_github_teams_slug ON github_teams (slug);

CREATE TABLE IF NOT EXISTS mcp_setup_codes (
	id INTEGER NOT NULL, 
	org_id INTEGER, 
	user_login VARCHAR(128) NOT NULL, 
	user_role VARCHAR(32) NOT NULL, 
	label VARCHAR(128) NOT NULL, 
	ttl_days INTEGER NOT NULL, 
	code_hash VARCHAR(64) NOT NULL, 
	expires_at DATETIME NOT NULL, 
	consumed_at DATETIME, 
	created_at DATETIME DEFAULT CURRENT_TIMESTAMP NOT NULL, 
	PRIMARY KEY (id), 
	FOREIGN KEY(org_id) REFERENCES organizations (id) ON DELETE SET NULL
);

CREATE UNIQUE INDEX IF NOT EXISTS ix_mcp_setup_codes_code_hash ON mcp_setup_codes (code_hash);

CREATE INDEX IF NOT EXISTS ix_mcp_setup_codes_org_id ON mcp_setup_codes (org_id);

CREATE INDEX IF NOT EXISTS ix_mcp_setup_codes_user_login ON mcp_setup_codes (user_login);

CREATE TABLE IF NOT EXISTS mcp_tokens (
	id INTEGER NOT NULL, 
	org_id INTEGER, 
	user_login VARCHAR(128) NOT NULL, 
	user_role VARCHAR(32) NOT NULL, 
	label VARCHAR(128) NOT NULL, 
	token_prefix VARCHAR(20) NOT NULL, 
	token_hash VARCHAR(64) NOT NULL, 
	last_transport VARCHAR(32), 
	last_tool VARCHAR(64), 
	last_seen_at DATETIME, 
	org_verified_at DATETIME DEFAULT CURRENT_TIMESTAMP NOT NULL, 
	expires_at DATETIME NOT NULL, 
	revoked_at DATETIME, 
	created_at DATETIME DEFAULT CURRENT_TIMESTAMP NOT NULL, 
	PRIMARY KEY (id), 
	FOREIGN KEY(org_id) REFERENCES organizations (id) ON DELETE SET NULL
);

CREATE INDEX IF NOT EXISTS ix_mcp_tokens_org_id ON mcp_tokens (org_id);

CREATE UNIQUE INDEX IF NOT EXISTS ix_mcp_tokens_token_hash ON mcp_tokens (token_hash);

CREATE INDEX IF NOT EXISTS ix_mcp_tokens_user_login ON mcp_tokens (user_login);

CREATE INDEX IF NOT EXISTS ix_mcp_tokens_user_revoked ON mcp_tokens (user_login, revoked_at);

CREATE TABLE IF NOT EXISTS org_memberships (
	id INTEGER NOT NULL, 
	org_id INTEGER NOT NULL, 
	user_id INTEGER NOT NULL, 
	role VARCHAR(32) DEFAULT 'member' NOT NULL, 
	synced_at DATETIME DEFAULT CURRENT_TIMESTAMP NOT NULL, 
	PRIMARY KEY (id), 
	CONSTRAINT uq_org_membership_org_user UNIQUE (org_id, user_id), 
	FOREIGN KEY(org_id) REFERENCES organizations (id) ON DELETE CASCADE, 
	FOREIGN KEY(user_id) REFERENCES github_users (id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS ix_org_memberships_org_id ON org_memberships (org_id);

CREATE INDEX IF NOT EXISTS ix_org_memberships_user_id ON org_memberships (user_id);

CREATE TABLE IF NOT EXISTS org_secrets (
	id INTEGER NOT NULL, 
	org_id INTEGER NOT NULL, 
	secret_kind VARCHAR(64) NOT NULL, 
	ciphertext TEXT NOT NULL, 
	key_version VARCHAR(32) DEFAULT 'v1' NOT NULL, 
	masked_preview VARCHAR(32), 
	updated_by VARCHAR(128), 
	updated_at DATETIME DEFAULT CURRENT_TIMESTAMP NOT NULL, 
	PRIMARY KEY (id), 
	CONSTRAINT uq_org_secret_org_kind UNIQUE (org_id, secret_kind), 
	FOREIGN KEY(org_id) REFERENCES organizations (id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS ix_org_secrets_org_id ON org_secrets (org_id);

CREATE TABLE IF NOT EXISTS org_settings (
	org_id INTEGER NOT NULL, 
	"key" VARCHAR(128) NOT NULL, 
	value_json JSON NOT NULL, 
	updated_at DATETIME DEFAULT CURRENT_TIMESTAMP NOT NULL, 
	PRIMARY KEY (org_id, "key"), 
	FOREIGN KEY(org_id) REFERENCES organizations (id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS repo_clusters (
	id INTEGER NOT NULL, 
	org_id INTEGER, 
	name VARCHAR(128) NOT NULL, 
	description TEXT, 
	auto_suggested BOOLEAN NOT NULL, 
	created_by VARCHAR(128), 
	created_at DATETIME DEFAULT CURRENT_TIMESTAMP NOT NULL, 
	updated_at DATETIME DEFAULT CURRENT_TIMESTAMP NOT NULL, 
	PRIMARY KEY (id), 
	CONSTRAINT uq_repo_cluster_org_name UNIQUE (org_id, name), 
	FOREIGN KEY(org_id) REFERENCES organizations (id) ON DELETE SET NULL
);

CREATE INDEX IF NOT EXISTS ix_repo_clusters_name ON repo_clusters (name);

CREATE INDEX IF NOT EXISTS ix_repo_clusters_org_id ON repo_clusters (org_id);

CREATE UNIQUE INDEX IF NOT EXISTS uq_repo_cluster_null_org_name ON repo_clusters (name) WHERE org_id IS NULL;

CREATE TABLE IF NOT EXISTS repos (
	id INTEGER NOT NULL, 
	org_id INTEGER, 
	github_id BIGINT, 
	full_name VARCHAR(255) NOT NULL, 
	name VARCHAR(128) NOT NULL, 
	default_branch VARCHAR(128) NOT NULL, 
	is_private BOOLEAN NOT NULL, 
	is_archived BOOLEAN NOT NULL, 
	is_fork BOOLEAN NOT NULL, 
	tracked_file_count INTEGER, 
	kb_enabled BOOLEAN NOT NULL, 
	kb_tier VARCHAR(24) NOT NULL, 
	security_audit_cadence VARCHAR(16) NOT NULL, 
	test_audit_cadence VARCHAR(16) NOT NULL, 
	security_autofix_mode VARCHAR(16) NOT NULL, 
	test_autofix_mode VARCHAR(16) NOT NULL, 
	reviews_enabled BOOLEAN NOT NULL, 
	trigger_mode VARCHAR(24) NOT NULL, 
	review_drafts BOOLEAN NOT NULL, 
	thinking_level VARCHAR(16) NOT NULL, 
	auto_merge_enabled BOOLEAN NOT NULL, 
	auto_approve_on_5 BOOLEAN NOT NULL, 
	merge_method VARCHAR(16) NOT NULL, 
	excluded_authors JSON NOT NULL, 
	opt_out_labels JSON NOT NULL, 
	auto_merge_opt_in_label VARCHAR(64), 
	require_human_paths JSON NOT NULL, 
	strictness_level VARCHAR(16) NOT NULL, 
	swarm_mode VARCHAR(16) NOT NULL, 
	summary_settings JSON NOT NULL, 
	routing_rules JSON NOT NULL, 
	auto_merge_max_impact VARCHAR(16) NOT NULL, 
	auto_merge_branches JSON NOT NULL, 
	ci_forensics_enabled BOOLEAN NOT NULL, 
	runtime_verify_enabled BOOLEAN NOT NULL, 
	preview_smoke_hosts JSON NOT NULL, 
	auto_request_reviewers BOOLEAN NOT NULL, 
	github_ruleset_id BIGINT, 
	github_gate_sync_error TEXT, 
	pushed_at DATETIME, 
	last_synced_at DATETIME, 
	created_at DATETIME DEFAULT CURRENT_TIMESTAMP NOT NULL, 
	updated_at DATETIME DEFAULT CURRENT_TIMESTAMP NOT NULL, 
	PRIMARY KEY (id), 
	FOREIGN KEY(org_id) REFERENCES organizations (id) ON DELETE SET NULL, 
	UNIQUE (github_id)
);

CREATE UNIQUE INDEX IF NOT EXISTS ix_repos_full_name ON repos (full_name);

CREATE INDEX IF NOT EXISTS ix_repos_org_id ON repos (org_id);

CREATE TABLE IF NOT EXISTS audit_autofix_jobs (
	id INTEGER NOT NULL, 
	repo_id INTEGER NOT NULL, 
	audit_kind VARCHAR(24) NOT NULL, 
	trigger_type VARCHAR(24) NOT NULL, 
	requested_by VARCHAR(128) NOT NULL, 
	status VARCHAR(24) NOT NULL, 
	finding_ids_json JSON NOT NULL, 
	bundle_key VARCHAR(128), 
	title VARCHAR(512) NOT NULL, 
	branch_name VARCHAR(255), 
	base_branch VARCHAR(128) NOT NULL, 
	base_sha VARCHAR(64), 
	head_sha VARCHAR(64), 
	pr_number INTEGER, 
	pr_node_id VARCHAR(128), 
	pr_url VARCHAR(512), 
	is_draft BOOLEAN NOT NULL, 
	iteration INTEGER NOT NULL, 
	max_iterations INTEGER NOT NULL, 
	ci_status VARCHAR(24) NOT NULL, 
	bisect_status VARCHAR(24) NOT NULL, 
	bisect_score INTEGER, 
	bisect_review_run_id INTEGER, 
	local_checks_passed BOOLEAN NOT NULL, 
	local_checks_json JSON NOT NULL, 
	ci_checks_json JSON NOT NULL, 
	last_feedback TEXT, 
	summary_markdown TEXT, 
	error_message TEXT, 
	model VARCHAR(64), 
	backend VARCHAR(24), 
	prompt_tokens INTEGER NOT NULL, 
	cached_tokens INTEGER NOT NULL, 
	output_tokens INTEGER NOT NULL, 
	thinking_tokens INTEGER NOT NULL, 
	cost_usd FLOAT NOT NULL, 
	locked_at DATETIME, 
	last_pushed_at DATETIME, 
	next_poll_at DATETIME, 
	started_at DATETIME, 
	completed_at DATETIME, 
	created_at DATETIME DEFAULT CURRENT_TIMESTAMP NOT NULL, 
	updated_at DATETIME DEFAULT CURRENT_TIMESTAMP NOT NULL, 
	PRIMARY KEY (id), 
	FOREIGN KEY(repo_id) REFERENCES repos (id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS ix_audit_autofix_jobs_audit_kind ON audit_autofix_jobs (audit_kind);

CREATE INDEX IF NOT EXISTS ix_audit_autofix_jobs_kind_created ON audit_autofix_jobs (audit_kind, created_at);

CREATE INDEX IF NOT EXISTS ix_audit_autofix_jobs_repo_id ON audit_autofix_jobs (repo_id);

CREATE INDEX IF NOT EXISTS ix_audit_autofix_jobs_repo_pr ON audit_autofix_jobs (repo_id, pr_number);

CREATE INDEX IF NOT EXISTS ix_audit_autofix_jobs_repo_status ON audit_autofix_jobs (repo_id, status);

CREATE INDEX IF NOT EXISTS ix_audit_autofix_jobs_status ON audit_autofix_jobs (status);

CREATE INDEX IF NOT EXISTS ix_audit_autofix_jobs_status_poll ON audit_autofix_jobs (status, next_poll_at);

CREATE TABLE IF NOT EXISTS eval_votes (
	id INTEGER NOT NULL, 
	eval_run_id INTEGER NOT NULL, 
	voter_login VARCHAR(128) NOT NULL, 
	bisect_side VARCHAR(1) NOT NULL, 
	winner VARCHAR(16) NOT NULL, 
	finding_ratings_json JSON NOT NULL, 
	notes TEXT, 
	created_at DATETIME DEFAULT CURRENT_TIMESTAMP NOT NULL, 
	PRIMARY KEY (id), 
	CONSTRAINT uq_eval_run_voter UNIQUE (eval_run_id, voter_login), 
	FOREIGN KEY(eval_run_id) REFERENCES eval_runs (id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS ix_eval_votes_eval_run_id ON eval_votes (eval_run_id);

CREATE TABLE IF NOT EXISTS incident_events (
	id INTEGER NOT NULL, 
	org_id INTEGER, 
	provider VARCHAR(32) NOT NULL, 
	external_event_id VARCHAR(255) NOT NULL, 
	repo_id INTEGER, 
	title VARCHAR(512) NOT NULL, 
	culprit VARCHAR(512), 
	environment VARCHAR(64), 
	release_sha VARCHAR(64), 
	stack_files JSON NOT NULL, 
	matched_pr_number INTEGER, 
	kb_doc_path VARCHAR(512), 
	status VARCHAR(32) NOT NULL, 
	created_at DATETIME DEFAULT CURRENT_TIMESTAMP NOT NULL, 
	PRIMARY KEY (id), 
	CONSTRAINT uq_incident_provider_ext UNIQUE (provider, external_event_id), 
	FOREIGN KEY(org_id) REFERENCES organizations (id) ON DELETE SET NULL, 
	FOREIGN KEY(repo_id) REFERENCES repos (id) ON DELETE SET NULL
);

CREATE INDEX IF NOT EXISTS ix_incident_events_org_id ON incident_events (org_id);

CREATE INDEX IF NOT EXISTS ix_incident_events_repo_created ON incident_events (repo_id, created_at);

CREATE INDEX IF NOT EXISTS ix_incident_events_repo_id ON incident_events (repo_id);

CREATE TABLE IF NOT EXISTS kb_refresh_jobs (
	id INTEGER NOT NULL, 
	repo_id INTEGER NOT NULL, 
	mode VARCHAR(16) NOT NULL, 
	status VARCHAR(24) NOT NULL, 
	requested_by VARCHAR(128) NOT NULL, 
	commit_sha VARCHAR(64), 
	docs_written INTEGER, 
	cost_usd FLOAT, 
	error_message TEXT, 
	started_at DATETIME, 
	completed_at DATETIME, 
	created_at DATETIME DEFAULT CURRENT_TIMESTAMP NOT NULL, 
	PRIMARY KEY (id), 
	FOREIGN KEY(repo_id) REFERENCES repos (id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS ix_kb_refresh_jobs_repo_created ON kb_refresh_jobs (repo_id, created_at);

CREATE INDEX IF NOT EXISTS ix_kb_refresh_jobs_repo_id ON kb_refresh_jobs (repo_id);

CREATE INDEX IF NOT EXISTS ix_kb_refresh_jobs_status_created ON kb_refresh_jobs (status, created_at);

CREATE UNIQUE INDEX IF NOT EXISTS uq_kb_refresh_jobs_active_repo ON kb_refresh_jobs (repo_id) WHERE status IN ('queued', 'running');

CREATE TABLE IF NOT EXISTS kb_snapshots (
	id INTEGER NOT NULL, 
	repo_id INTEGER NOT NULL, 
	version_id VARCHAR(128) NOT NULL, 
	commit_sha VARCHAR(64) NOT NULL, 
	is_current BOOLEAN NOT NULL, 
	manifest_json JSON NOT NULL, 
	prompt_tokens INTEGER NOT NULL, 
	cached_tokens INTEGER NOT NULL, 
	output_tokens INTEGER NOT NULL, 
	thinking_tokens INTEGER NOT NULL, 
	cost_usd FLOAT NOT NULL, 
	created_at DATETIME DEFAULT CURRENT_TIMESTAMP NOT NULL, 
	PRIMARY KEY (id), 
	CONSTRAINT uq_kb_repo_version UNIQUE (repo_id, version_id), 
	FOREIGN KEY(repo_id) REFERENCES repos (id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS ix_kb_snapshots_created ON kb_snapshots (created_at);

CREATE INDEX IF NOT EXISTS ix_kb_snapshots_repo_created ON kb_snapshots (repo_id, created_at);

CREATE INDEX IF NOT EXISTS ix_kb_snapshots_repo_id ON kb_snapshots (repo_id);

CREATE TABLE IF NOT EXISTS llm_usage_events (
	id INTEGER NOT NULL, 
	org_id INTEGER, 
	repo_id INTEGER, 
	feature_kind VARCHAR(48) NOT NULL, 
	job_ref_id VARCHAR(128), 
	provider VARCHAR(24) NOT NULL, 
	model VARCHAR(120) NOT NULL, 
	key_source VARCHAR(16) DEFAULT 'byok' NOT NULL, 
	prompt_tokens INTEGER DEFAULT '0' NOT NULL, 
	cached_tokens INTEGER DEFAULT '0' NOT NULL, 
	output_tokens INTEGER DEFAULT '0' NOT NULL, 
	thinking_tokens INTEGER DEFAULT '0' NOT NULL, 
	raw_cost_micro_usd BIGINT DEFAULT '0' NOT NULL, 
	pricing_known BOOLEAN DEFAULT true NOT NULL, 
	rate_table_version VARCHAR(32) DEFAULT '2026-12' NOT NULL, 
	status VARCHAR(24) DEFAULT 'ok' NOT NULL, 
	latency_ms INTEGER DEFAULT '0' NOT NULL, 
	idempotency_key VARCHAR(160), 
	created_at DATETIME DEFAULT CURRENT_TIMESTAMP NOT NULL, 
	PRIMARY KEY (id), 
	FOREIGN KEY(org_id) REFERENCES organizations (id) ON DELETE SET NULL, 
	FOREIGN KEY(repo_id) REFERENCES repos (id) ON DELETE SET NULL, 
	UNIQUE (idempotency_key)
);

CREATE INDEX IF NOT EXISTS ix_llm_usage_events_created_at ON llm_usage_events (created_at);

CREATE INDEX IF NOT EXISTS ix_llm_usage_events_feature_created ON llm_usage_events (feature_kind, created_at);

CREATE INDEX IF NOT EXISTS ix_llm_usage_events_feature_kind ON llm_usage_events (feature_kind);

CREATE INDEX IF NOT EXISTS ix_llm_usage_events_org_id ON llm_usage_events (org_id);

CREATE INDEX IF NOT EXISTS ix_llm_usage_events_provider_created ON llm_usage_events (provider, created_at);

CREATE INDEX IF NOT EXISTS ix_llm_usage_events_repo_created ON llm_usage_events (repo_id, created_at);

CREATE INDEX IF NOT EXISTS ix_llm_usage_events_repo_id ON llm_usage_events (repo_id);

CREATE TABLE IF NOT EXISTS local_prereviews (
	id INTEGER NOT NULL, 
	repo_id INTEGER NOT NULL, 
	pr_number INTEGER, 
	branch VARCHAR(256) NOT NULL, 
	base_sha VARCHAR(64), 
	head_sha VARCHAR(64) NOT NULL, 
	tree_sha VARCHAR(64), 
	reviewer_login VARCHAR(128) NOT NULL, 
	client_name VARCHAR(64) NOT NULL, 
	model_name VARCHAR(128), 
	lenses_completed JSON NOT NULL, 
	verifier_completed BOOLEAN NOT NULL, 
	prechecks_run BOOLEAN NOT NULL, 
	precheck_warnings_count INTEGER NOT NULL, 
	files_reviewed JSON NOT NULL, 
	kb_docs_read JSON NOT NULL, 
	issues_found_and_fixed JSON NOT NULL, 
	remaining_findings JSON NOT NULL, 
	local_confidence_score INTEGER NOT NULL, 
	notes TEXT, 
	created_at DATETIME DEFAULT CURRENT_TIMESTAMP NOT NULL, 
	PRIMARY KEY (id), 
	FOREIGN KEY(repo_id) REFERENCES repos (id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS ix_local_prereviews_repo_created ON local_prereviews (repo_id, created_at);

CREATE INDEX IF NOT EXISTS ix_local_prereviews_repo_id ON local_prereviews (repo_id);

CREATE INDEX IF NOT EXISTS ix_local_prereviews_repo_pr ON local_prereviews (repo_id, pr_number);

CREATE INDEX IF NOT EXISTS ix_local_prereviews_repo_sha ON local_prereviews (repo_id, head_sha);

CREATE INDEX IF NOT EXISTS ix_local_prereviews_reviewer_login ON local_prereviews (reviewer_login);

CREATE TABLE IF NOT EXISTS pull_requests (
	id INTEGER NOT NULL, 
	github_id BIGINT, 
	node_id VARCHAR(128), 
	repo_id INTEGER NOT NULL, 
	number INTEGER NOT NULL, 
	title TEXT NOT NULL, 
	body TEXT, 
	state VARCHAR(24) NOT NULL, 
	is_draft BOOLEAN NOT NULL, 
	is_fork BOOLEAN NOT NULL, 
	is_revert_or_hotfix BOOLEAN NOT NULL, 
	author_login VARCHAR(128) NOT NULL, 
	author_is_bot BOOLEAN NOT NULL, 
	base_ref VARCHAR(255) NOT NULL, 
	head_ref VARCHAR(255) NOT NULL, 
	base_sha VARCHAR(64), 
	head_sha VARCHAR(64), 
	merge_commit_sha VARCHAR(64), 
	additions INTEGER NOT NULL, 
	deletions INTEGER NOT NULL, 
	changed_files INTEGER NOT NULL, 
	commits_count INTEGER NOT NULL, 
	labels JSON NOT NULL, 
	url VARCHAR(512) NOT NULL, 
	created_at_github DATETIME NOT NULL, 
	updated_at_github DATETIME NOT NULL, 
	first_human_review_at DATETIME, 
	merged_at DATETIME, 
	closed_at DATETIME, 
	merge_time_seconds INTEGER, 
	mergeable VARCHAR(24), 
	merge_state_status VARCHAR(32), 
	review_decision VARCHAR(32), 
	checks_state VARCHAR(24), 
	checks_blocking_count INTEGER NOT NULL, 
	checks_pending_count INTEGER NOT NULL, 
	requested_reviewers JSON NOT NULL, 
	github_context_synced_at DATETIME, 
	PRIMARY KEY (id), 
	CONSTRAINT uq_repo_pr_number UNIQUE (repo_id, number), 
	UNIQUE (github_id), 
	FOREIGN KEY(repo_id) REFERENCES repos (id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS ix_pr_created_at_github ON pull_requests (created_at_github);

CREATE INDEX IF NOT EXISTS ix_pr_merged_at ON pull_requests (merged_at);

CREATE INDEX IF NOT EXISTS ix_pr_repo_created ON pull_requests (repo_id, created_at_github);

CREATE INDEX IF NOT EXISTS ix_pr_repo_merged ON pull_requests (repo_id, merged_at);

CREATE INDEX IF NOT EXISTS ix_pr_repo_state ON pull_requests (repo_id, state);

CREATE INDEX IF NOT EXISTS ix_pr_state_updated ON pull_requests (state, updated_at_github);

CREATE INDEX IF NOT EXISTS ix_pull_requests_author_login ON pull_requests (author_login);

CREATE INDEX IF NOT EXISTS ix_pull_requests_repo_id ON pull_requests (repo_id);

CREATE TABLE IF NOT EXISTS repo_audit_runs (
	id INTEGER NOT NULL, 
	repo_id INTEGER NOT NULL, 
	audit_kind VARCHAR(24) NOT NULL, 
	trigger_type VARCHAR(24) NOT NULL, 
	requested_by VARCHAR(128) NOT NULL, 
	status VARCHAR(24) NOT NULL, 
	commit_sha VARCHAR(64), 
	summary_markdown TEXT, 
	metrics_json JSON NOT NULL, 
	model VARCHAR(64), 
	backend VARCHAR(24), 
	prompt_tokens INTEGER NOT NULL, 
	cached_tokens INTEGER NOT NULL, 
	output_tokens INTEGER NOT NULL, 
	thinking_tokens INTEGER NOT NULL, 
	cost_usd FLOAT NOT NULL, 
	error_message TEXT, 
	started_at DATETIME, 
	completed_at DATETIME, 
	created_at DATETIME DEFAULT CURRENT_TIMESTAMP NOT NULL, 
	PRIMARY KEY (id), 
	FOREIGN KEY(repo_id) REFERENCES repos (id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS ix_repo_audit_runs_audit_kind ON repo_audit_runs (audit_kind);

CREATE INDEX IF NOT EXISTS ix_repo_audit_runs_repo_id ON repo_audit_runs (repo_id);

CREATE INDEX IF NOT EXISTS ix_repo_audit_runs_repo_kind_created ON repo_audit_runs (repo_id, audit_kind, created_at);

CREATE INDEX IF NOT EXISTS ix_repo_audit_runs_status_created ON repo_audit_runs (status, created_at);

CREATE UNIQUE INDEX IF NOT EXISTS uq_repo_audit_runs_active ON repo_audit_runs (repo_id, audit_kind) WHERE status IN ('queued', 'running');

CREATE TABLE IF NOT EXISTS repo_cluster_members (
	id INTEGER NOT NULL, 
	cluster_id INTEGER NOT NULL, 
	repo_id INTEGER NOT NULL, 
	PRIMARY KEY (id), 
	CONSTRAINT uq_cluster_repo UNIQUE (cluster_id, repo_id), 
	FOREIGN KEY(cluster_id) REFERENCES repo_clusters (id) ON DELETE CASCADE, 
	FOREIGN KEY(repo_id) REFERENCES repos (id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS ix_repo_cluster_members_cluster_id ON repo_cluster_members (cluster_id);

CREATE INDEX IF NOT EXISTS ix_repo_cluster_members_repo_id ON repo_cluster_members (repo_id);

CREATE TABLE IF NOT EXISTS review_jobs (
	id INTEGER NOT NULL, 
	repo_id INTEGER NOT NULL, 
	pr_number INTEGER NOT NULL, 
	trigger_type VARCHAR(32) NOT NULL, 
	trigger_comment_id BIGINT, 
	trigger_comment_kind VARCHAR(16), 
	parent_comment_id BIGINT, 
	triggered_by VARCHAR(128), 
	trigger_hint TEXT, 
	effort_override VARCHAR(16), 
	head_sha VARCHAR(64) NOT NULL, 
	shadow_mode BOOLEAN NOT NULL, 
	status VARCHAR(24) NOT NULL, 
	attempts INTEGER NOT NULL, 
	check_run_id BIGINT, 
	next_attempt_at DATETIME, 
	error_message TEXT, 
	locked_at DATETIME, 
	heartbeat_at DATETIME, 
	completed_at DATETIME, 
	created_at DATETIME DEFAULT CURRENT_TIMESTAMP NOT NULL, 
	PRIMARY KEY (id), 
	CONSTRAINT uq_job_trigger_comment UNIQUE (repo_id, pr_number, trigger_comment_id), 
	FOREIGN KEY(repo_id) REFERENCES repos (id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS ix_review_jobs_repo_id ON review_jobs (repo_id);

CREATE INDEX IF NOT EXISTS ix_review_jobs_repo_pr_status ON review_jobs (repo_id, pr_number, status);

CREATE INDEX IF NOT EXISTS ix_review_jobs_status_created ON review_jobs (status, created_at);

CREATE UNIQUE INDEX IF NOT EXISTS uq_review_jobs_reconcile_repo_sha ON review_jobs (repo_id, head_sha) WHERE trigger_type = 'reconcile_merged_pr' AND status IN ('queued', 'running', 'completed');

CREATE TABLE IF NOT EXISTS rules (
	id INTEGER NOT NULL, 
	org_id INTEGER, 
	repo_id INTEGER, 
	scope VARCHAR(24) NOT NULL, 
	kind VARCHAR(32) NOT NULL, 
	title VARCHAR(255) NOT NULL, 
	body TEXT NOT NULL, 
	file_globs JSON NOT NULL, 
	source_path VARCHAR(512), 
	source_url VARCHAR(512), 
	created_by VARCHAR(128), 
	enabled BOOLEAN NOT NULL, 
	created_at DATETIME DEFAULT CURRENT_TIMESTAMP NOT NULL, 
	updated_at DATETIME DEFAULT CURRENT_TIMESTAMP NOT NULL, 
	PRIMARY KEY (id), 
	FOREIGN KEY(org_id) REFERENCES organizations (id) ON DELETE SET NULL, 
	FOREIGN KEY(repo_id) REFERENCES repos (id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS ix_rules_org_id ON rules (org_id);

CREATE INDEX IF NOT EXISTS ix_rules_repo_id ON rules (repo_id);

CREATE TABLE IF NOT EXISTS team_memberships (
	id INTEGER NOT NULL, 
	team_id INTEGER NOT NULL, 
	user_id INTEGER NOT NULL, 
	PRIMARY KEY (id), 
	CONSTRAINT uq_team_user UNIQUE (team_id, user_id), 
	FOREIGN KEY(team_id) REFERENCES github_teams (id) ON DELETE CASCADE, 
	FOREIGN KEY(user_id) REFERENCES github_users (id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS ix_team_memberships_team_id ON team_memberships (team_id);

CREATE INDEX IF NOT EXISTS ix_team_memberships_user_id ON team_memberships (user_id);

CREATE TABLE IF NOT EXISTS bot_review_runs (
	id INTEGER NOT NULL, 
	source VARCHAR(24) NOT NULL, 
	external_id VARCHAR(128), 
	repo_id INTEGER NOT NULL, 
	pull_request_id INTEGER, 
	pr_number INTEGER NOT NULL, 
	pr_author_login VARCHAR(128) NOT NULL, 
	triggered_by VARCHAR(128), 
	trigger_comment_id BIGINT, 
	trigger_hint TEXT, 
	round_number INTEGER NOT NULL, 
	base_sha VARCHAR(64), 
	head_sha VARCHAR(64), 
	prev_reviewed_sha VARCHAR(64), 
	shadow_mode BOOLEAN NOT NULL, 
	status VARCHAR(24) NOT NULL, 
	confidence_score INTEGER, 
	impact_level VARCHAR(24), 
	summary_markdown TEXT, 
	mermaid_diagram TEXT, 
	summary_comment_id BIGINT, 
	backend VARCHAR(24) NOT NULL, 
	conversation_id VARCHAR(128), 
	model VARCHAR(64) NOT NULL, 
	thinking_level VARCHAR(16), 
	turns_used INTEGER NOT NULL, 
	prompt_tokens INTEGER NOT NULL, 
	cached_tokens INTEGER NOT NULL, 
	output_tokens INTEGER NOT NULL, 
	thinking_tokens INTEGER NOT NULL, 
	cost_usd FLOAT NOT NULL, 
	latency_ms INTEGER, 
	budget_exhausted BOOLEAN NOT NULL, 
	verifier_completed BOOLEAN NOT NULL, 
	injection_detected BOOLEAN NOT NULL, 
	error_message TEXT, 
	trace_json JSON, 
	trace_r2_key VARCHAR(512), 
	started_at DATETIME DEFAULT CURRENT_TIMESTAMP NOT NULL, 
	completed_at DATETIME, 
	PRIMARY KEY (id), 
	CONSTRAINT uq_bot_run_source_external UNIQUE (source, external_id), 
	FOREIGN KEY(repo_id) REFERENCES repos (id) ON DELETE CASCADE, 
	FOREIGN KEY(pull_request_id) REFERENCES pull_requests (id) ON DELETE SET NULL
);

CREATE INDEX IF NOT EXISTS ix_bot_review_runs_conversation_id ON bot_review_runs (conversation_id);

CREATE INDEX IF NOT EXISTS ix_bot_review_runs_pr_author_login ON bot_review_runs (pr_author_login);

CREATE INDEX IF NOT EXISTS ix_bot_review_runs_pr_number ON bot_review_runs (pr_number);

CREATE INDEX IF NOT EXISTS ix_bot_review_runs_pull_request_id ON bot_review_runs (pull_request_id);

CREATE INDEX IF NOT EXISTS ix_bot_review_runs_repo_id ON bot_review_runs (repo_id);

CREATE INDEX IF NOT EXISTS ix_bot_review_runs_source ON bot_review_runs (source);

CREATE INDEX IF NOT EXISTS ix_bot_review_runs_triggered_by ON bot_review_runs (triggered_by);

CREATE INDEX IF NOT EXISTS ix_bot_runs_cli_window ON bot_review_runs (source, backend, status, completed_at);

CREATE INDEX IF NOT EXISTS ix_bot_runs_repo_started ON bot_review_runs (repo_id, started_at);

CREATE INDEX IF NOT EXISTS ix_bot_runs_repo_status_started ON bot_review_runs (repo_id, status, started_at);

CREATE INDEX IF NOT EXISTS ix_bot_runs_source_started ON bot_review_runs (source, started_at);

CREATE TABLE IF NOT EXISTS ci_failure_analyses (
	id INTEGER NOT NULL, 
	repo_id INTEGER NOT NULL, 
	pull_request_id INTEGER, 
	pr_number INTEGER NOT NULL, 
	workflow_run_id BIGINT NOT NULL, 
	workflow_name VARCHAR(255) NOT NULL, 
	workflow_url VARCHAR(512), 
	head_sha VARCHAR(64) NOT NULL, 
	status VARCHAR(32) NOT NULL, 
	classification VARCHAR(32) NOT NULL, 
	failing_jobs_json JSON NOT NULL, 
	matched_flakes_json JSON NOT NULL, 
	root_cause_summary TEXT, 
	suggested_fix TEXT, 
	github_comment_id BIGINT, 
	created_at DATETIME DEFAULT CURRENT_TIMESTAMP NOT NULL, 
	updated_at DATETIME DEFAULT CURRENT_TIMESTAMP NOT NULL, 
	PRIMARY KEY (id), 
	CONSTRAINT uq_ci_failure_repo_run UNIQUE (repo_id, workflow_run_id), 
	FOREIGN KEY(repo_id) REFERENCES repos (id) ON DELETE CASCADE, 
	FOREIGN KEY(pull_request_id) REFERENCES pull_requests (id) ON DELETE SET NULL
);

CREATE INDEX IF NOT EXISTS ix_ci_failure_analyses_pull_request_id ON ci_failure_analyses (pull_request_id);

CREATE INDEX IF NOT EXISTS ix_ci_failure_analyses_repo_id ON ci_failure_analyses (repo_id);

CREATE INDEX IF NOT EXISTS ix_ci_failure_repo_pr ON ci_failure_analyses (repo_id, pr_number);

CREATE TABLE IF NOT EXISTS human_review_comments (
	id INTEGER NOT NULL, 
	github_id BIGINT NOT NULL, 
	pull_request_id INTEGER NOT NULL, 
	repo_id INTEGER NOT NULL, 
	author_login VARCHAR(128) NOT NULL, 
	path VARCHAR(512) NOT NULL, 
	created_at_github DATETIME NOT NULL, 
	PRIMARY KEY (id), 
	UNIQUE (github_id), 
	FOREIGN KEY(pull_request_id) REFERENCES pull_requests (id) ON DELETE CASCADE, 
	FOREIGN KEY(repo_id) REFERENCES repos (id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS ix_human_comments_repo_created ON human_review_comments (repo_id, created_at_github);

CREATE INDEX IF NOT EXISTS ix_human_review_comments_author_login ON human_review_comments (author_login);

CREATE INDEX IF NOT EXISTS ix_human_review_comments_pull_request_id ON human_review_comments (pull_request_id);

CREATE INDEX IF NOT EXISTS ix_human_review_comments_repo_id ON human_review_comments (repo_id);

CREATE TABLE IF NOT EXISTS human_reviews (
	id INTEGER NOT NULL, 
	github_id BIGINT NOT NULL, 
	pull_request_id INTEGER NOT NULL, 
	repo_id INTEGER NOT NULL, 
	author_login VARCHAR(128) NOT NULL, 
	author_is_bot BOOLEAN NOT NULL, 
	state VARCHAR(32) NOT NULL, 
	commit_sha VARCHAR(64), 
	comments_count INTEGER NOT NULL, 
	submitted_at DATETIME NOT NULL, 
	PRIMARY KEY (id), 
	UNIQUE (github_id), 
	FOREIGN KEY(pull_request_id) REFERENCES pull_requests (id) ON DELETE CASCADE, 
	FOREIGN KEY(repo_id) REFERENCES repos (id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS ix_human_reviews_author_login ON human_reviews (author_login);

CREATE INDEX IF NOT EXISTS ix_human_reviews_author_submitted ON human_reviews (author_login, submitted_at);

CREATE INDEX IF NOT EXISTS ix_human_reviews_pull_request_id ON human_reviews (pull_request_id);

CREATE INDEX IF NOT EXISTS ix_human_reviews_repo_id ON human_reviews (repo_id);

CREATE INDEX IF NOT EXISTS ix_human_reviews_repo_submitted ON human_reviews (repo_id, submitted_at);

CREATE TABLE IF NOT EXISTS kb_docs (
	id INTEGER NOT NULL, 
	snapshot_id INTEGER NOT NULL, 
	repo_id INTEGER NOT NULL, 
	section VARCHAR(24) NOT NULL, 
	path VARCHAR(512) NOT NULL, 
	title VARCHAR(255) NOT NULL, 
	globs JSON NOT NULL, 
	content TEXT NOT NULL, 
	character_count INTEGER NOT NULL, 
	updated_at DATETIME DEFAULT CURRENT_TIMESTAMP NOT NULL, 
	PRIMARY KEY (id), 
	CONSTRAINT uq_kb_snapshot_path UNIQUE (snapshot_id, path), 
	FOREIGN KEY(snapshot_id) REFERENCES kb_snapshots (id) ON DELETE CASCADE, 
	FOREIGN KEY(repo_id) REFERENCES repos (id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS ix_kb_docs_repo_id ON kb_docs (repo_id);

CREATE INDEX IF NOT EXISTS ix_kb_docs_section ON kb_docs (section);

CREATE INDEX IF NOT EXISTS ix_kb_docs_snapshot_id ON kb_docs (snapshot_id);

CREATE TABLE IF NOT EXISTS repo_audit_findings (
	id INTEGER NOT NULL, 
	repo_id INTEGER NOT NULL, 
	audit_kind VARCHAR(24) NOT NULL, 
	fingerprint VARCHAR(64) NOT NULL, 
	category VARCHAR(32) NOT NULL, 
	action_type VARCHAR(24) NOT NULL, 
	severity VARCHAR(8) NOT NULL, 
	risk_level VARCHAR(16) NOT NULL, 
	reachability VARCHAR(24), 
	source VARCHAR(32) NOT NULL, 
	title VARCHAR(512) NOT NULL, 
	summary TEXT NOT NULL, 
	path VARCHAR(512) NOT NULL, 
	start_line INTEGER, 
	end_line INTEGER, 
	package_name VARCHAR(255), 
	ecosystem VARCHAR(32), 
	current_version VARCHAR(128), 
	target_version VARCHAR(128), 
	bundle_key VARCHAR(128), 
	advisory_ids_json JSON NOT NULL, 
	evidence_json JSON NOT NULL, 
	remediation_json JSON NOT NULL, 
	status VARCHAR(24) NOT NULL, 
	claimed_by VARCHAR(128), 
	claimed_at DATETIME, 
	linked_pr_number INTEGER, 
	linked_head_sha VARCHAR(64), 
	snooze_until DATETIME, 
	resolution_note TEXT, 
	first_seen_run_id INTEGER, 
	last_seen_run_id INTEGER, 
	first_seen_at DATETIME DEFAULT CURRENT_TIMESTAMP NOT NULL, 
	last_seen_at DATETIME DEFAULT CURRENT_TIMESTAMP NOT NULL, 
	resolved_at DATETIME, 
	PRIMARY KEY (id), 
	CONSTRAINT uq_repo_audit_finding_fp UNIQUE (repo_id, audit_kind, fingerprint), 
	FOREIGN KEY(repo_id) REFERENCES repos (id) ON DELETE CASCADE, 
	FOREIGN KEY(first_seen_run_id) REFERENCES repo_audit_runs (id) ON DELETE SET NULL, 
	FOREIGN KEY(last_seen_run_id) REFERENCES repo_audit_runs (id) ON DELETE SET NULL
);

CREATE INDEX IF NOT EXISTS ix_repo_audit_findings_audit_kind ON repo_audit_findings (audit_kind);

CREATE INDEX IF NOT EXISTS ix_repo_audit_findings_bundle_key ON repo_audit_findings (bundle_key);

CREATE INDEX IF NOT EXISTS ix_repo_audit_findings_category ON repo_audit_findings (category);

CREATE INDEX IF NOT EXISTS ix_repo_audit_findings_claimed_by ON repo_audit_findings (claimed_by);

CREATE INDEX IF NOT EXISTS ix_repo_audit_findings_fingerprint ON repo_audit_findings (fingerprint);

CREATE INDEX IF NOT EXISTS ix_repo_audit_findings_kind_status ON repo_audit_findings (audit_kind, status, severity);

CREATE INDEX IF NOT EXISTS ix_repo_audit_findings_reachability ON repo_audit_findings (reachability);

CREATE INDEX IF NOT EXISTS ix_repo_audit_findings_repo_id ON repo_audit_findings (repo_id);

CREATE INDEX IF NOT EXISTS ix_repo_audit_findings_repo_kind_status ON repo_audit_findings (repo_id, audit_kind, status);

CREATE INDEX IF NOT EXISTS ix_repo_audit_findings_severity ON repo_audit_findings (severity);

CREATE INDEX IF NOT EXISTS ix_repo_audit_findings_status ON repo_audit_findings (status);

CREATE TABLE IF NOT EXISTS auto_merge_events (
	id INTEGER NOT NULL, 
	repo_id INTEGER NOT NULL, 
	pr_number INTEGER NOT NULL, 
	run_id INTEGER, 
	head_sha VARCHAR(64) NOT NULL, 
	action VARCHAR(32) NOT NULL, 
	reasons JSON NOT NULL, 
	created_at DATETIME DEFAULT CURRENT_TIMESTAMP NOT NULL, 
	PRIMARY KEY (id), 
	FOREIGN KEY(repo_id) REFERENCES repos (id) ON DELETE CASCADE, 
	FOREIGN KEY(run_id) REFERENCES bot_review_runs (id) ON DELETE SET NULL
);

CREATE INDEX IF NOT EXISTS ix_auto_merge_events_pr_number ON auto_merge_events (pr_number);

CREATE INDEX IF NOT EXISTS ix_auto_merge_events_repo_id ON auto_merge_events (repo_id);

CREATE TABLE IF NOT EXISTS bot_findings (
	id INTEGER NOT NULL, 
	source VARCHAR(24) NOT NULL, 
	external_id VARCHAR(128), 
	run_id INTEGER NOT NULL, 
	repo_id INTEGER NOT NULL, 
	pull_request_id INTEGER, 
	pr_number INTEGER NOT NULL, 
	pr_author_login VARCHAR(128) NOT NULL, 
	rule_id INTEGER, 
	kb_doc_path VARCHAR(512), 
	fingerprint VARCHAR(64) NOT NULL, 
	path VARCHAR(512) NOT NULL, 
	start_line INTEGER, 
	end_line INTEGER, 
	severity VARCHAR(8) NOT NULL, 
	is_security BOOLEAN NOT NULL, 
	title VARCHAR(512) NOT NULL, 
	body TEXT NOT NULL, 
	verification_note TEXT, 
	suggested_fix TEXT, 
	status VARCHAR(24) NOT NULL, 
	status_reason VARCHAR(255), 
	resolved_by_pr_number INTEGER, 
	resolved_by_commit_sha VARCHAR(64), 
	resolution_note TEXT, 
	reconciled_at DATETIME, 
	last_reconciled_sha VARCHAR(64), 
	thread_resolved BOOLEAN NOT NULL, 
	line_anchor_valid BOOLEAN NOT NULL, 
	github_comment_id BIGINT, 
	github_thread_id VARCHAR(128), 
	url VARCHAR(512) NOT NULL, 
	upvotes INTEGER NOT NULL, 
	downvotes INTEGER NOT NULL, 
	created_at_github DATETIME DEFAULT CURRENT_TIMESTAMP NOT NULL, 
	PRIMARY KEY (id), 
	CONSTRAINT uq_bot_finding_source_external UNIQUE (source, external_id), 
	FOREIGN KEY(run_id) REFERENCES bot_review_runs (id) ON DELETE CASCADE, 
	FOREIGN KEY(repo_id) REFERENCES repos (id) ON DELETE CASCADE, 
	FOREIGN KEY(pull_request_id) REFERENCES pull_requests (id) ON DELETE SET NULL, 
	FOREIGN KEY(rule_id) REFERENCES rules (id) ON DELETE SET NULL
);

CREATE INDEX IF NOT EXISTS ix_bot_findings_fingerprint ON bot_findings (fingerprint);

CREATE INDEX IF NOT EXISTS ix_bot_findings_github_comment_id ON bot_findings (github_comment_id);

CREATE INDEX IF NOT EXISTS ix_bot_findings_is_security ON bot_findings (is_security);

CREATE INDEX IF NOT EXISTS ix_bot_findings_pr_author_login ON bot_findings (pr_author_login);

CREATE INDEX IF NOT EXISTS ix_bot_findings_pr_number ON bot_findings (pr_number);

CREATE INDEX IF NOT EXISTS ix_bot_findings_pull_request_id ON bot_findings (pull_request_id);

CREATE INDEX IF NOT EXISTS ix_bot_findings_repo_created ON bot_findings (repo_id, created_at_github);

CREATE INDEX IF NOT EXISTS ix_bot_findings_repo_id ON bot_findings (repo_id);

CREATE INDEX IF NOT EXISTS ix_bot_findings_repo_source_status ON bot_findings (repo_id, source, status);

CREATE INDEX IF NOT EXISTS ix_bot_findings_rule_id ON bot_findings (rule_id);

CREATE INDEX IF NOT EXISTS ix_bot_findings_run_id ON bot_findings (run_id);

CREATE INDEX IF NOT EXISTS ix_bot_findings_severity_status ON bot_findings (severity, status);

CREATE INDEX IF NOT EXISTS ix_bot_findings_source ON bot_findings (source);

CREATE TABLE IF NOT EXISTS finding_replies (
	id INTEGER NOT NULL, 
	github_comment_id BIGINT, 
	finding_id INTEGER NOT NULL, 
	author_login VARCHAR(128) NOT NULL, 
	author_is_bot BOOLEAN NOT NULL, 
	body TEXT NOT NULL, 
	disposition VARCHAR(24) NOT NULL, 
	created_at_github DATETIME DEFAULT CURRENT_TIMESTAMP NOT NULL, 
	PRIMARY KEY (id), 
	UNIQUE (github_comment_id), 
	FOREIGN KEY(finding_id) REFERENCES bot_findings (id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS ix_finding_replies_author_login ON finding_replies (author_login);

CREATE INDEX IF NOT EXISTS ix_finding_replies_finding_bot ON finding_replies (finding_id, author_is_bot);

CREATE INDEX IF NOT EXISTS ix_finding_replies_finding_id ON finding_replies (finding_id);
