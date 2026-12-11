ALTER TABLE server_poll_failures
  ADD COLUMN IF NOT EXISTS last_failure_reason TEXT;
