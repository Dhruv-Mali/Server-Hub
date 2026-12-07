ALTER TABLE servers
  ADD COLUMN IF NOT EXISTS username TEXT NOT NULL DEFAULT 'testuser',
  ADD COLUMN IF NOT EXISTS host_key_fingerprint TEXT,
  ADD COLUMN IF NOT EXISTS host_key_algorithm TEXT,
  ADD COLUMN IF NOT EXISTS host_key_confirmed BOOLEAN NOT NULL DEFAULT false,
  ADD COLUMN IF NOT EXISTS detected_os TEXT,
  ADD COLUMN IF NOT EXISTS detected_os_version TEXT,
  ADD COLUMN IF NOT EXISTS detected_kernel TEXT,
  ADD COLUMN IF NOT EXISTS detected_architecture TEXT,
  ADD COLUMN IF NOT EXISTS detected_hostname TEXT,
  ADD COLUMN IF NOT EXISTS last_tested_at TIMESTAMPTZ;

CREATE UNIQUE INDEX servers_tenant_host_key_idx
  ON servers (tenant_id, host_key_fingerprint)
  WHERE host_key_fingerprint IS NOT NULL;
