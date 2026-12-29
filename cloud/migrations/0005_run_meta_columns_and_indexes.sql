-- Incremental Cloudflare D1 migration: promote hot BotReviewRun trace_json metadata columns
-- and add composite read indexes. Matches Alembic revision `0029_run_meta_columns_and_indexes`.

ALTER TABLE bot_review_runs ADD COLUMN billing_mode VARCHAR(32);
ALTER TABLE bot_review_runs ADD COLUMN cli_weekly_usage_pct FLOAT;
ALTER TABLE bot_review_runs ADD COLUMN cli_5h_usage_pct FLOAT;
ALTER TABLE bot_review_runs ADD COLUMN cli_usage_method VARCHAR(32);
ALTER TABLE bot_review_runs ADD COLUMN fallback_from_backend VARCHAR(32);
ALTER TABLE bot_review_runs ADD COLUMN fallback_reason VARCHAR(255);
ALTER TABLE bot_review_runs ADD COLUMN effort_reason VARCHAR(255);
ALTER TABLE bot_review_runs ADD COLUMN local_prereview_id INTEGER;
ALTER TABLE bot_review_runs ADD COLUMN local_prereview_by VARCHAR(128);

UPDATE bot_review_runs
SET
    billing_mode = COALESCE(
        billing_mode,
        CASE
            WHEN json_type(trace_json, '$.billing_mode') = 'text'
            THEN SUBSTR(NULLIF(TRIM(json_extract(trace_json, '$.billing_mode')), ''), 1, 32)
            ELSE NULL
        END
    ),
    cli_weekly_usage_pct = COALESCE(
        cli_weekly_usage_pct,
        CASE
            WHEN json_type(trace_json, '$.cli_weekly_usage_pct') IN ('integer', 'real')
            THEN CAST(json_extract(trace_json, '$.cli_weekly_usage_pct') AS REAL)
            WHEN json_type(trace_json, '$.cli_weekly_usage_pct') = 'text'
                 AND TRIM(json_extract(trace_json, '$.cli_weekly_usage_pct')) GLOB '[0-9]*'
                 AND TRIM(json_extract(trace_json, '$.cli_weekly_usage_pct')) NOT GLOB '*[^0-9.]*'
            THEN CAST(TRIM(json_extract(trace_json, '$.cli_weekly_usage_pct')) AS REAL)
            ELSE NULL
        END
    ),
    cli_5h_usage_pct = COALESCE(
        cli_5h_usage_pct,
        CASE
            WHEN json_type(trace_json, '$.cli_5h_usage_pct') IN ('integer', 'real')
            THEN CAST(json_extract(trace_json, '$.cli_5h_usage_pct') AS REAL)
            WHEN json_type(trace_json, '$.cli_5h_usage_pct') = 'text'
                 AND TRIM(json_extract(trace_json, '$.cli_5h_usage_pct')) GLOB '[0-9]*'
                 AND TRIM(json_extract(trace_json, '$.cli_5h_usage_pct')) NOT GLOB '*[^0-9.]*'
            THEN CAST(TRIM(json_extract(trace_json, '$.cli_5h_usage_pct')) AS REAL)
            ELSE NULL
        END
    ),
    cli_usage_method = COALESCE(
        cli_usage_method,
        CASE
            WHEN json_type(trace_json, '$.cli_usage_method') = 'text'
            THEN SUBSTR(NULLIF(TRIM(json_extract(trace_json, '$.cli_usage_method')), ''), 1, 32)
            ELSE NULL
        END
    ),
    fallback_from_backend = COALESCE(
        fallback_from_backend,
        CASE
            WHEN json_type(trace_json, '$.fallback_from_backend') = 'text'
            THEN SUBSTR(NULLIF(TRIM(json_extract(trace_json, '$.fallback_from_backend')), ''), 1, 32)
            ELSE NULL
        END
    ),
    fallback_reason = COALESCE(
        fallback_reason,
        CASE
            WHEN json_type(trace_json, '$.fallback_reason') = 'text'
            THEN SUBSTR(NULLIF(TRIM(json_extract(trace_json, '$.fallback_reason')), ''), 1, 255)
            ELSE NULL
        END
    ),
    effort_reason = COALESCE(
        effort_reason,
        CASE
            WHEN json_type(trace_json, '$.effort_reason') = 'text'
            THEN SUBSTR(NULLIF(TRIM(json_extract(trace_json, '$.effort_reason')), ''), 1, 255)
            ELSE NULL
        END
    ),
    local_prereview_id = COALESCE(
        local_prereview_id,
        CASE
            WHEN json_type(trace_json, '$.local_prereview_id') = 'integer'
            THEN CAST(json_extract(trace_json, '$.local_prereview_id') AS INTEGER)
            WHEN json_type(trace_json, '$.local_prereview_id') = 'text'
                 AND TRIM(json_extract(trace_json, '$.local_prereview_id')) GLOB '[0-9]*'
                 AND TRIM(json_extract(trace_json, '$.local_prereview_id')) NOT GLOB '*[^0-9]*'
            THEN CAST(TRIM(json_extract(trace_json, '$.local_prereview_id')) AS INTEGER)
            ELSE NULL
        END
    ),
    local_prereview_by = COALESCE(
        local_prereview_by,
        CASE
            WHEN json_type(trace_json, '$.local_prereview_by') = 'text'
            THEN SUBSTR(NULLIF(TRIM(json_extract(trace_json, '$.local_prereview_by')), ''), 1, 128)
            ELSE NULL
        END
    )
WHERE trace_json IS NOT NULL
  AND json_valid(trace_json)
  AND json_type(trace_json) = 'object';

CREATE INDEX IF NOT EXISTS ix_pr_repo_author ON pull_requests (repo_id, author_login);
CREATE INDEX IF NOT EXISTS ix_bot_runs_repo_source_started ON bot_review_runs (repo_id, source, started_at, id);
CREATE INDEX IF NOT EXISTS ix_bot_runs_repo_pr_author ON bot_review_runs (repo_id, pr_author_login);
CREATE INDEX IF NOT EXISTS ix_bot_findings_repo_source_created ON bot_findings (repo_id, source, created_at_github);
