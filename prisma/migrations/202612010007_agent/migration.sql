CREATE TABLE agent_ca (
  id INTEGER PRIMARY KEY DEFAULT 1 CHECK (id = 1),
  ca_cert_pem TEXT NOT NULL,
  ca_key_encrypted TEXT NOT NULL,
  server_cert_pem TEXT NOT NULL,
  server_key_encrypted TEXT NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE agent_enrollment_tokens (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  server_id UUID NOT NULL REFERENCES servers(id) ON DELETE CASCADE,
  token_hash TEXT NOT NULL UNIQUE,
  expires_at TIMESTAMPTZ NOT NULL,
  used_at TIMESTAMPTZ,
  created_by UUID REFERENCES users(id) ON DELETE SET NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  FOREIGN KEY (tenant_id, server_id) REFERENCES servers(tenant_id, id) DEFERRABLE INITIALLY DEFERRED
);

CREATE TABLE agent_certificates (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  server_id UUID NOT NULL REFERENCES servers(id) ON DELETE CASCADE,
  serial_number TEXT NOT NULL UNIQUE,
  fingerprint_sha256 TEXT NOT NULL UNIQUE,
  subject_cn TEXT NOT NULL,
  not_before TIMESTAMPTZ NOT NULL,
  not_after TIMESTAMPTZ NOT NULL,
  revoked_at TIMESTAMPTZ,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  FOREIGN KEY (tenant_id, server_id) REFERENCES servers(tenant_id, id) DEFERRABLE INITIALLY DEFERRED
);

CREATE TABLE server_agent_telemetry (
  tenant_id UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  server_id UUID NOT NULL REFERENCES servers(id) ON DELETE CASCADE,
  agent_version TEXT NOT NULL DEFAULT '',
  cpu_usage_percent DOUBLE PRECISION NOT NULL DEFAULT 0,
  cpu_user_percent DOUBLE PRECISION NOT NULL DEFAULT 0,
  cpu_system_percent DOUBLE PRECISION NOT NULL DEFAULT 0,
  cpu_iowait_percent DOUBLE PRECISION NOT NULL DEFAULT 0,
  cpu_cores INTEGER NOT NULL DEFAULT 0,
  swap_total_bytes BIGINT NOT NULL DEFAULT 0,
  swap_used_bytes BIGINT NOT NULL DEFAULT 0,
  swap_free_bytes BIGINT NOT NULL DEFAULT 0,
  mounts JSONB NOT NULL DEFAULT '[]',
  disk_io JSONB NOT NULL DEFAULT '[]',
  network JSONB NOT NULL DEFAULT '[]',
  processes JSONB NOT NULL DEFAULT '[]',
  listening_ports JSONB NOT NULL DEFAULT '[]',
  systemd_services JSONB NOT NULL DEFAULT '[]',
  ssh_sessions JSONB NOT NULL DEFAULT '[]',
  collected_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, server_id),
  FOREIGN KEY (tenant_id, server_id) REFERENCES servers(tenant_id, id) DEFERRABLE INITIALLY DEFERRED
);

ALTER TABLE servers
  ADD COLUMN IF NOT EXISTS agent_enrolled_at TIMESTAMPTZ,
  ADD COLUMN IF NOT EXISTS agent_last_seen_at TIMESTAMPTZ,
  ADD COLUMN IF NOT EXISTS agent_version TEXT;

CREATE INDEX agent_enrollment_tokens_server_idx ON agent_enrollment_tokens (tenant_id, server_id, expires_at DESC);
CREATE INDEX agent_certificates_server_idx ON agent_certificates (tenant_id, server_id, revoked_at, not_after DESC);
CREATE INDEX server_agent_telemetry_collected_idx ON server_agent_telemetry (collected_at DESC);

ALTER TABLE agent_enrollment_tokens ENABLE ROW LEVEL SECURITY;
ALTER TABLE agent_certificates ENABLE ROW LEVEL SECURITY;
ALTER TABLE server_agent_telemetry ENABLE ROW LEVEL SECURITY;

CREATE POLICY tenant_isolation_agent_enrollment_tokens ON agent_enrollment_tokens
  USING (tenant_id::text = current_setting('app.tenant_id', true))
  WITH CHECK (tenant_id::text = current_setting('app.tenant_id', true));

CREATE POLICY tenant_isolation_agent_certificates ON agent_certificates
  USING (tenant_id::text = current_setting('app.tenant_id', true))
  WITH CHECK (tenant_id::text = current_setting('app.tenant_id', true));

CREATE POLICY tenant_isolation_server_agent_telemetry ON server_agent_telemetry
  USING (tenant_id::text = current_setting('app.tenant_id', true))
  WITH CHECK (tenant_id::text = current_setting('app.tenant_id', true));
