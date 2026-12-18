-- Incremental Cloudflare D1 migration: GitHub App installation permissions snapshot on organizations.
-- Matches Alembic revision `0027_installation_permissions`.

ALTER TABLE organizations ADD COLUMN installation_permissions TEXT;
ALTER TABLE organizations ADD COLUMN installation_permissions_synced_at DATETIME;
