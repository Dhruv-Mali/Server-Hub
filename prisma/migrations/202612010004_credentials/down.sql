DROP POLICY IF EXISTS tenant_isolation_credential_assignments ON credential_assignments;
DROP TABLE IF EXISTS credential_assignments CASCADE;
ALTER TABLE credentials
  DROP CONSTRAINT IF EXISTS credentials_tenant_id_id_key,
  DROP COLUMN IF EXISTS key_version,
  DROP COLUMN IF EXISTS kms_provider,
  DROP COLUMN IF EXISTS kms_key_name,
  DROP COLUMN IF EXISTS encrypted_data_key,
  DROP COLUMN IF EXISTS data_key_nonce,
  DROP COLUMN IF EXISTS aad_context,
  DROP COLUMN IF EXISTS last_rotated_at;
DROP TABLE IF EXISTS kms_key_versions CASCADE;
