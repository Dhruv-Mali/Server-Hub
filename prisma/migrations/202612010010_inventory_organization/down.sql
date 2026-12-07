DROP POLICY IF EXISTS tenant_isolation_server_tags ON server_tags;
DROP POLICY IF EXISTS tenant_isolation_tags ON tags;
DROP POLICY IF EXISTS tenant_isolation_server_group_members ON server_group_members;
DROP POLICY IF EXISTS tenant_isolation_server_groups ON server_groups;

DROP TABLE IF EXISTS server_tags;
DROP TABLE IF EXISTS tags;
DROP TABLE IF EXISTS server_group_members;
DROP TABLE IF EXISTS server_groups;

ALTER TABLE servers
  DROP COLUMN IF EXISTS category,
  DROP COLUMN IF EXISTS environment,
  DROP COLUMN IF EXISTS project;
