DROP INDEX IF EXISTS idx_accounts_uuid;
DROP INDEX IF EXISTS idx_accounts_username_normalized;
CREATE INDEX IF NOT EXISTS idx_sessions_revoked ON sessions(revoked_at) WHERE revoked_at IS NOT NULL;
