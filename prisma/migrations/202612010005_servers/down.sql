DROP INDEX IF EXISTS servers_tenant_host_key_idx;
ALTER TABLE servers
  DROP COLUMN IF EXISTS host_key_fingerprint,
  DROP COLUMN IF EXISTS host_key_algorithm,
  DROP COLUMN IF EXISTS host_key_confirmed,
  DROP COLUMN IF EXISTS detected_os,
  DROP COLUMN IF EXISTS detected_os_version,
  DROP COLUMN IF EXISTS detected_kernel,
  DROP COLUMN IF EXISTS detected_architecture,
  DROP COLUMN IF EXISTS detected_hostname,
  DROP COLUMN IF EXISTS last_tested_at;
