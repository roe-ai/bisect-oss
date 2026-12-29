-- Incremental Cloudflare D1 migration: restrict 5/5 approvals to GitHub repository admins
-- and record append-only authenticated GitHub webhook push provenance per commit SHA.
-- Matches Alembic revision `0031_auto_approve_admins_only`.

ALTER TABLE repos ADD COLUMN auto_approve_admins_only BOOLEAN NOT NULL DEFAULT 0;

CREATE TABLE IF NOT EXISTS commit_push_provenance (
	id INTEGER NOT NULL PRIMARY KEY AUTOINCREMENT,
	repo_id INTEGER NOT NULL,
	commit_sha VARCHAR(64) NOT NULL,
	pushed_by VARCHAR(128) NOT NULL,
	created_at DATETIME DEFAULT (CURRENT_TIMESTAMP) NOT NULL,
	CONSTRAINT uq_commit_push_repo_sha_actor UNIQUE (repo_id, commit_sha, pushed_by),
	FOREIGN KEY(repo_id) REFERENCES repos (id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS ix_commit_push_repo_sha ON commit_push_provenance (repo_id, commit_sha);
