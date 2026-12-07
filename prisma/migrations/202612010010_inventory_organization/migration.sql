ALTER TABLE servers
  ADD COLUMN IF NOT EXISTS project TEXT,
  ADD COLUMN IF NOT EXISTS environment TEXT,
  ADD COLUMN IF NOT EXISTS category TEXT;

CREATE TABLE server_groups (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  parent_id UUID REFERENCES server_groups(id) ON DELETE CASCADE,
  name TEXT NOT NULL,
  kind TEXT NOT NULL DEFAULT 'group' CHECK (kind IN ('group', 'project', 'category')),
  description TEXT,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, id),
  FOREIGN KEY (tenant_id, parent_id) REFERENCES server_groups(tenant_id, id) DEFERRABLE INITIALLY DEFERRED
);

CREATE UNIQUE INDEX server_groups_root_name_idx
  ON server_groups (tenant_id, lower(name))
  WHERE parent_id IS NULL;

CREATE UNIQUE INDEX server_groups_child_name_idx
  ON server_groups (tenant_id, parent_id, lower(name))
  WHERE parent_id IS NOT NULL;

CREATE TABLE server_group_members (
  tenant_id UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  group_id UUID NOT NULL REFERENCES server_groups(id) ON DELETE CASCADE,
  server_id UUID NOT NULL REFERENCES servers(id) ON DELETE CASCADE,
  PRIMARY KEY (group_id, server_id),
  FOREIGN KEY (tenant_id, group_id) REFERENCES server_groups(tenant_id, id) DEFERRABLE INITIALLY DEFERRED,
  FOREIGN KEY (tenant_id, server_id) REFERENCES servers(tenant_id, id) DEFERRABLE INITIALLY DEFERRED
);

CREATE TABLE tags (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  name TEXT NOT NULL,
  color TEXT NOT NULL DEFAULT '#315efb',
  is_system BOOLEAN NOT NULL DEFAULT false,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, id)
);

CREATE UNIQUE INDEX tags_tenant_lower_name_idx ON tags (tenant_id, lower(name));

CREATE TABLE server_tags (
  tenant_id UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  tag_id UUID NOT NULL REFERENCES tags(id) ON DELETE CASCADE,
  server_id UUID NOT NULL REFERENCES servers(id) ON DELETE CASCADE,
  PRIMARY KEY (tag_id, server_id),
  FOREIGN KEY (tenant_id, tag_id) REFERENCES tags(tenant_id, id) DEFERRABLE INITIALLY DEFERRED,
  FOREIGN KEY (tenant_id, server_id) REFERENCES servers(tenant_id, id) DEFERRABLE INITIALLY DEFERRED
);

CREATE INDEX servers_tenant_env_idx ON servers (tenant_id, environment);
CREATE INDEX servers_tenant_project_idx ON servers (tenant_id, project);
CREATE INDEX server_group_members_server_idx ON server_group_members (tenant_id, server_id);
CREATE INDEX server_tags_server_idx ON server_tags (tenant_id, server_id);

ALTER TABLE server_groups ENABLE ROW LEVEL SECURITY;
ALTER TABLE server_group_members ENABLE ROW LEVEL SECURITY;
ALTER TABLE tags ENABLE ROW LEVEL SECURITY;
ALTER TABLE server_tags ENABLE ROW LEVEL SECURITY;

CREATE POLICY tenant_isolation_server_groups ON server_groups
  USING (tenant_id::text = current_setting('app.tenant_id', true))
  WITH CHECK (tenant_id::text = current_setting('app.tenant_id', true));

CREATE POLICY tenant_isolation_server_group_members ON server_group_members
  USING (tenant_id::text = current_setting('app.tenant_id', true))
  WITH CHECK (tenant_id::text = current_setting('app.tenant_id', true));

CREATE POLICY tenant_isolation_tags ON tags
  USING (tenant_id::text = current_setting('app.tenant_id', true))
  WITH CHECK (tenant_id::text = current_setting('app.tenant_id', true));

CREATE POLICY tenant_isolation_server_tags ON server_tags
  USING (tenant_id::text = current_setting('app.tenant_id', true))
  WITH CHECK (tenant_id::text = current_setting('app.tenant_id', true));

INSERT INTO tags (tenant_id, name, color, is_system)
SELECT t.id, v.name, v.color, true
FROM tenants t
CROSS JOIN (
  VALUES
    ('Production', '#c93636'),
    ('Development', '#315efb'),
    ('Testing', '#e69f24'),
    ('Backup', '#16794b')
) AS v(name, color)
ON CONFLICT DO NOTHING;
