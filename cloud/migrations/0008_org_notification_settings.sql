-- Incremental Cloudflare D1 migration: backfill legacy single-org Slack notification
-- settings from `app_settings` into `org_settings` so SaaS-mode org-scoped notifications
-- and Monday weekly digests preserve existing single-org configuration without ever
-- leaking global rows on multi-org databases.
-- Matches Alembic revision `0032_org_notification_settings`.

INSERT OR IGNORE INTO org_settings (org_id, key, value_json, updated_at)
SELECT o.id, a.key, a.value_json, a.updated_at
FROM app_settings a
JOIN organizations o ON (SELECT COUNT(*) FROM organizations) = 1
WHERE a.key = 'notification_settings_v1';
