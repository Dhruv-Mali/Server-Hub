INSERT INTO permissions (name, description)
VALUES ('server:terminal', 'Open interactive SSH terminal sessions')
ON CONFLICT (name) DO NOTHING;

INSERT INTO role_permissions (tenant_id, role_id, permission_id)
SELECT r.tenant_id, r.id, p.id
FROM roles r
CROSS JOIN permissions p
WHERE p.name = 'server:terminal'
  AND r.name IN ('Super Administrator', 'Administrator', 'Server Administrator', 'Operator')
ON CONFLICT (role_id, permission_id) DO NOTHING;

CREATE TABLE ssh_sessions (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  server_id UUID NOT NULL REFERENCES servers(id) ON DELETE CASCADE,
  user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'closed', 'idle_timeout', 'max_duration', 'error')),
  cols INTEGER NOT NULL DEFAULT 80 CHECK (cols > 0),
  rows INTEGER NOT NULL DEFAULT 24 CHECK (rows > 0),
  client_ip TEXT,
  bytes_in BIGINT NOT NULL DEFAULT 0 CHECK (bytes_in >= 0),
  bytes_out BIGINT NOT NULL DEFAULT 0 CHECK (bytes_out >= 0),
  started_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  last_activity_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  ended_at TIMESTAMPTZ,
  close_reason TEXT,
  FOREIGN KEY (tenant_id, server_id) REFERENCES servers(tenant_id, id) DEFERRABLE INITIALLY DEFERRED,
  FOREIGN KEY (tenant_id, user_id) REFERENCES users(tenant_id, id) DEFERRABLE INITIALLY DEFERRED
);

CREATE INDEX ssh_sessions_server_started_idx ON ssh_sessions (tenant_id, server_id, started_at DESC);
CREATE INDEX ssh_sessions_user_started_idx ON ssh_sessions (tenant_id, user_id, started_at DESC);

ALTER TABLE ssh_sessions ENABLE ROW LEVEL SECURITY;

CREATE POLICY tenant_isolation_ssh_sessions ON ssh_sessions
  USING (tenant_id::text = current_setting('app.tenant_id', true))
  WITH CHECK (tenant_id::text = current_setting('app.tenant_id', true));
