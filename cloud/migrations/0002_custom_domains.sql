-- Incremental Cloudflare D1 migration: Cloudflare for SaaS custom domains + OAuth handoff nonces.
-- Matches Alembic revision `0026_custom_domains`.

ALTER TABLE organizations ADD COLUMN custom_domain VARCHAR(253);
ALTER TABLE organizations ADD COLUMN cf_custom_hostname_id VARCHAR(128);
ALTER TABLE organizations ADD COLUMN custom_domain_status VARCHAR(32);
ALTER TABLE organizations ADD COLUMN custom_domain_verification_json TEXT;
ALTER TABLE organizations ADD COLUMN custom_domain_verified_at DATETIME;

CREATE UNIQUE INDEX IF NOT EXISTS uq_organizations_custom_domain
  ON organizations (custom_domain);
CREATE UNIQUE INDEX IF NOT EXISTS uq_organizations_cf_custom_hostname_id
  ON organizations (cf_custom_hostname_id);

CREATE TABLE IF NOT EXISTS auth_handoff_nonces (
  nonce VARCHAR(128) NOT NULL,
  expires_at DATETIME NOT NULL,
  PRIMARY KEY (nonce)
);

CREATE INDEX IF NOT EXISTS ix_auth_handoff_nonces_expires_at
  ON auth_handoff_nonces (expires_at);
