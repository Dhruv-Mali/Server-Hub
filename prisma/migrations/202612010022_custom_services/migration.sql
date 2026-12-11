CREATE TABLE IF NOT EXISTS server_custom_services (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  server_id UUID NOT NULL REFERENCES servers(id) ON DELETE CASCADE,
  name TEXT NOT NULL,
  service_type TEXT NOT NULL DEFAULT 'custom' CHECK (service_type IN ('tomcat', 'solr', 'script', 'initd', 'custom')),
  install_path TEXT NOT NULL DEFAULT '',
  start_command TEXT NOT NULL,
  stop_command TEXT NOT NULL,
  status_pattern TEXT NOT NULL,
  use_sudo BOOLEAN NOT NULL DEFAULT false,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, server_id, name),
  FOREIGN KEY (tenant_id, server_id) REFERENCES servers(tenant_id, id) DEFERRABLE INITIALLY DEFERRED
);

CREATE INDEX IF NOT EXISTS server_custom_services_server_idx
  ON server_custom_services (tenant_id, server_id, name);

ALTER TABLE server_custom_services ENABLE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_isolation_server_custom_services ON server_custom_services;
CREATE POLICY tenant_isolation_server_custom_services ON server_custom_services
  USING (tenant_id::text = current_setting('app.tenant_id', true))
  WITH CHECK (tenant_id::text = current_setting('app.tenant_id', true));
