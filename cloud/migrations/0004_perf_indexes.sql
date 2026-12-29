-- Incremental Cloudflare D1 migration: composite performance indexes across hot dashboard read paths.
-- Matches Alembic revision `0028_perf_indexes`.

CREATE INDEX IF NOT EXISTS ix_repos_org_archived_full_name ON repos (org_id, is_archived, full_name);
CREATE INDEX IF NOT EXISTS ix_repos_name ON repos (name);

CREATE INDEX IF NOT EXISTS ix_pr_repo_state_updated ON pull_requests (repo_id, state, updated_at_github);
CREATE INDEX IF NOT EXISTS ix_pr_repo_state_created ON pull_requests (repo_id, state, created_at_github);
CREATE INDEX IF NOT EXISTS ix_pr_repo_updated ON pull_requests (repo_id, updated_at_github);

CREATE INDEX IF NOT EXISTS ix_bot_runs_repo_pr_started ON bot_review_runs (repo_id, pr_number, started_at, id);
CREATE INDEX IF NOT EXISTS ix_bot_runs_started_id ON bot_review_runs (started_at, id);
CREATE INDEX IF NOT EXISTS ix_bot_runs_source_backend_completed ON bot_review_runs (source, backend, completed_at);

CREATE INDEX IF NOT EXISTS ix_mcp_tokens_org_revoked_expires ON mcp_tokens (org_id, revoked_at, expires_at);

CREATE INDEX IF NOT EXISTS ix_bot_findings_reconciled_at ON bot_findings (reconciled_at);
CREATE INDEX IF NOT EXISTS ix_bot_findings_repo_pr_status ON bot_findings (repo_id, pr_number, status);
CREATE INDEX IF NOT EXISTS ix_bot_findings_rule_status ON bot_findings (rule_id, status);

CREATE INDEX IF NOT EXISTS ix_auto_merge_events_run_id ON auto_merge_events (run_id);
CREATE INDEX IF NOT EXISTS ix_auto_merge_events_repo_created ON auto_merge_events (repo_id, created_at);

CREATE INDEX IF NOT EXISTS ix_kb_snapshots_repo_current ON kb_snapshots (repo_id, is_current);
CREATE INDEX IF NOT EXISTS ix_kb_snapshots_is_current ON kb_snapshots (is_current);
CREATE INDEX IF NOT EXISTS ix_kb_docs_snapshot_section ON kb_docs (snapshot_id, section);

CREATE INDEX IF NOT EXISTS ix_eval_cases_repo_full_name ON eval_cases (repo_full_name);
CREATE INDEX IF NOT EXISTS ix_eval_runs_created_at ON eval_runs (created_at);

CREATE INDEX IF NOT EXISTS ix_admin_audit_logs_org_created ON admin_audit_logs (org_id, created_at);
CREATE INDEX IF NOT EXISTS ix_repo_audit_runs_kind_created ON repo_audit_runs (audit_kind, created_at);
CREATE INDEX IF NOT EXISTS ix_repo_audit_runs_repo_created ON repo_audit_runs (repo_id, created_at);
CREATE INDEX IF NOT EXISTS ix_repo_audit_findings_kind_status_resolved ON repo_audit_findings (audit_kind, status, resolved_at);
CREATE INDEX IF NOT EXISTS ix_audit_autofix_jobs_repo_created ON audit_autofix_jobs (repo_id, created_at);

CREATE INDEX IF NOT EXISTS ix_incident_events_org_created ON incident_events (org_id, created_at);
CREATE INDEX IF NOT EXISTS ix_llm_usage_events_org_created ON llm_usage_events (org_id, created_at);
