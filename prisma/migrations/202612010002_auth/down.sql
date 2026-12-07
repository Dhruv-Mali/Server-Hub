DROP POLICY IF EXISTS tenant_isolation_user_sessions ON user_sessions;
DROP TABLE IF EXISTS user_sessions CASCADE;
ALTER TABLE users
  DROP COLUMN IF EXISTS totp_secret,
  DROP COLUMN IF EXISTS totp_enabled,
  DROP COLUMN IF EXISTS recovery_codes,
  DROP COLUMN IF EXISTS failed_login_count,
  DROP COLUMN IF EXISTS locked_until;
