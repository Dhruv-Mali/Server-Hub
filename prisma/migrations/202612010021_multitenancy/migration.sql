ALTER TABLE users
  ADD COLUMN IF NOT EXISTS is_platform_admin BOOLEAN NOT NULL DEFAULT false;

-- Promote the initial seeded Super Administrator on default tenant to platform admin
UPDATE users u
SET is_platform_admin = true
FROM tenants t, user_roles ur, roles r
WHERE u.tenant_id = t.id
  AND t.slug = 'default'
  AND ur.user_id = u.id
  AND ur.role_id = r.id
  AND r.name = 'Super Administrator';

CREATE TABLE IF NOT EXISTS tenant_settings (
  tenant_id UUID PRIMARY KEY REFERENCES tenants(id) ON DELETE CASCADE,
  display_name TEXT NOT NULL DEFAULT '',
  timezone TEXT NOT NULL DEFAULT 'UTC',
  enforce_2fa BOOLEAN NOT NULL DEFAULT false,
  retention_days INTEGER NOT NULL DEFAULT 90 CHECK (retention_days >= 7 AND retention_days <= 3650),
  max_servers INTEGER NOT NULL DEFAULT 1000 CHECK (max_servers >= 1 AND max_servers <= 100000),
  allowed_ssh_auth_modes TEXT[] NOT NULL DEFAULT ARRAY['ssh_key', 'password'],
  custom_settings JSONB NOT NULL DEFAULT '{}',
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

INSERT INTO tenant_settings (tenant_id, display_name)
SELECT id, name FROM tenants
ON CONFLICT (tenant_id) DO NOTHING;

ALTER TABLE tenant_settings ENABLE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_isolation_tenant_settings ON tenant_settings;
CREATE POLICY tenant_isolation_tenant_settings ON tenant_settings
  USING (tenant_id::text = current_setting('app.tenant_id', true))
  WITH CHECK (tenant_id::text = current_setting('app.tenant_id', true));

-- Ensure inventory & session tables also enforce Row Level Security cleanly
ALTER TABLE server_groups ENABLE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_isolation_server_groups ON server_groups;
CREATE POLICY tenant_isolation_server_groups ON server_groups
  USING (tenant_id::text = current_setting('app.tenant_id', true))
  WITH CHECK (tenant_id::text = current_setting('app.tenant_id', true));

ALTER TABLE server_group_members ENABLE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_isolation_server_group_members ON server_group_members;
CREATE POLICY tenant_isolation_server_group_members ON server_group_members
  USING (tenant_id::text = current_setting('app.tenant_id', true))
  WITH CHECK (tenant_id::text = current_setting('app.tenant_id', true));

ALTER TABLE tags ENABLE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_isolation_tags ON tags;
CREATE POLICY tenant_isolation_tags ON tags
  USING (tenant_id::text = current_setting('app.tenant_id', true))
  WITH CHECK (tenant_id::text = current_setting('app.tenant_id', true));

ALTER TABLE server_tags ENABLE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_isolation_server_tags ON server_tags;
CREATE POLICY tenant_isolation_server_tags ON server_tags
  USING (tenant_id::text = current_setting('app.tenant_id', true))
  WITH CHECK (tenant_id::text = current_setting('app.tenant_id', true));
