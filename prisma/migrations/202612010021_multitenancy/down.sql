DROP POLICY IF EXISTS tenant_isolation_server_tags ON server_tags;
DROP POLICY IF EXISTS tenant_isolation_tags ON tags;
DROP POLICY IF EXISTS tenant_isolation_server_group_members ON server_group_members;
DROP POLICY IF EXISTS tenant_isolation_server_groups ON server_groups;
DROP POLICY IF EXISTS tenant_isolation_tenant_settings ON tenant_settings;
DROP TABLE IF EXISTS tenant_settings;
ALTER TABLE users DROP COLUMN IF EXISTS is_platform_admin;
