CREATE TABLE IF NOT EXISTS kms_key_versions (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  provider TEXT NOT NULL DEFAULT 'vault-transit',
  key_name TEXT NOT NULL,
  version INTEGER NOT NULL CHECK (version >= 1),
  status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active','retiring','retired')),
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (provider, key_name, version)
);

ALTER TABLE credentials
  ADD COLUMN IF NOT EXISTS key_version INTEGER NOT NULL DEFAULT 1,
  ADD COLUMN IF NOT EXISTS kms_provider TEXT NOT NULL DEFAULT 'vault-transit',
  ADD COLUMN IF NOT EXISTS kms_key_name TEXT NOT NULL DEFAULT 'serverhub-credentials',
  ADD COLUMN IF NOT EXISTS encrypted_data_key TEXT,
  ADD COLUMN IF NOT EXISTS data_key_nonce TEXT,
  ADD COLUMN IF NOT EXISTS aad_context TEXT,
  ADD COLUMN IF NOT EXISTS last_rotated_at TIMESTAMPTZ,
  ADD CONSTRAINT credentials_tenant_id_id_key UNIQUE (tenant_id, id);

CREATE TABLE credential_assignments (
  tenant_id UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  credential_id UUID NOT NULL REFERENCES credentials(id) ON DELETE CASCADE,
  server_id UUID NOT NULL REFERENCES servers(id) ON DELETE CASCADE,
  PRIMARY KEY (credential_id, server_id),
  FOREIGN KEY (tenant_id, credential_id) REFERENCES credentials(tenant_id, id) DEFERRABLE INITIALLY DEFERRED,
  FOREIGN KEY (tenant_id, server_id) REFERENCES servers(tenant_id, id) DEFERRABLE INITIALLY DEFERRED
);

CREATE INDEX credentials_tenant_key_idx ON credentials (tenant_id, kms_key_name, key_version);
CREATE INDEX credential_assignments_tenant_server_idx ON credential_assignments (tenant_id, server_id);
CREATE INDEX kms_key_versions_active_idx ON kms_key_versions (key_name, status, version DESC);

ALTER TABLE credential_assignments ENABLE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation_credential_assignments ON credential_assignments
  USING (tenant_id::text = current_setting('app.tenant_id', true))
  WITH CHECK (tenant_id::text = current_setting('app.tenant_id', true));
