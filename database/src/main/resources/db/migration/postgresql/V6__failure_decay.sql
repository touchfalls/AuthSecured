ALTER TABLE accounts ADD COLUMN IF NOT EXISTS last_failed_at_ms BIGINT;
UPDATE accounts SET last_failed_at_ms = (EXTRACT(EPOCH FROM updated_at) * 1000)::BIGINT
WHERE failed_login_attempts > 0 AND last_failed_at_ms IS NULL;
