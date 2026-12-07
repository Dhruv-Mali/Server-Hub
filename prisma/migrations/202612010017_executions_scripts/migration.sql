CREATE TABLE saved_scripts (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  name TEXT NOT NULL,
  description TEXT NOT NULL DEFAULT '',
  is_template BOOLEAN NOT NULL DEFAULT false,
  interpreter TEXT NOT NULL DEFAULT 'bash' CHECK (interpreter IN ('bash', 'sh', 'python3')),
  script_body TEXT NOT NULL,
  variables JSONB NOT NULL DEFAULT '[]',
  timeout_seconds INTEGER NOT NULL DEFAULT 120 CHECK (timeout_seconds >= 5 AND timeout_seconds <= 3600),
  created_by UUID REFERENCES users(id) ON DELETE SET NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE scheduled_commands (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  name TEXT NOT NULL,
  script_id UUID REFERENCES saved_scripts(id) ON DELETE CASCADE,
  command_body TEXT,
  interpreter TEXT NOT NULL DEFAULT 'bash' CHECK (interpreter IN ('bash', 'sh', 'python3')),
  variables JSONB NOT NULL DEFAULT '{}',
  server_ids UUID[] NOT NULL DEFAULT '{}',
  cron_expression TEXT NOT NULL,
  enabled BOOLEAN NOT NULL DEFAULT true,
  last_run_at TIMESTAMPTZ,
  next_run_at TIMESTAMPTZ,
  created_by UUID REFERENCES users(id) ON DELETE SET NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX scheduled_commands_due_idx ON scheduled_commands (enabled, next_run_at) WHERE enabled = true;

CREATE TABLE executions (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  script_id UUID REFERENCES saved_scripts(id) ON DELETE SET NULL,
  schedule_id UUID REFERENCES scheduled_commands(id) ON DELETE SET NULL,
  triggered_by UUID REFERENCES users(id) ON DELETE SET NULL,
  source_type TEXT NOT NULL CHECK (source_type IN ('saved_script', 'template', 'freeform', 'scheduled')),
  name TEXT NOT NULL,
  interpreter TEXT NOT NULL DEFAULT 'bash',
  rendered_script TEXT NOT NULL,
  variables JSONB NOT NULL DEFAULT '{}',
  status TEXT NOT NULL CHECK (status IN ('running', 'succeeded', 'partial_failed', 'failed')),
  started_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  finished_at TIMESTAMPTZ
);

CREATE INDEX executions_tenant_started_idx ON executions (tenant_id, started_at DESC);

CREATE TABLE execution_targets (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  execution_id UUID NOT NULL REFERENCES executions(id) ON DELETE CASCADE,
  server_id UUID NOT NULL REFERENCES servers(id) ON DELETE CASCADE,
  status TEXT NOT NULL CHECK (status IN ('pending', 'running', 'succeeded', 'failed')),
  exit_code INTEGER,
  stdout TEXT NOT NULL DEFAULT '',
  stderr TEXT NOT NULL DEFAULT '',
  error TEXT,
  started_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  finished_at TIMESTAMPTZ
);

CREATE INDEX execution_targets_exec_idx ON execution_targets (execution_id);
CREATE INDEX execution_targets_server_idx ON execution_targets (server_id, started_at DESC);

ALTER TABLE saved_scripts ENABLE ROW LEVEL SECURITY;
ALTER TABLE scheduled_commands ENABLE ROW LEVEL SECURITY;
ALTER TABLE executions ENABLE ROW LEVEL SECURITY;
ALTER TABLE execution_targets ENABLE ROW LEVEL SECURITY;

CREATE POLICY tenant_isolation_saved_scripts ON saved_scripts
  USING (tenant_id::text = current_setting('app.tenant_id', true))
  WITH CHECK (tenant_id::text = current_setting('app.tenant_id', true));

CREATE POLICY tenant_isolation_scheduled_commands ON scheduled_commands
  USING (tenant_id::text = current_setting('app.tenant_id', true))
  WITH CHECK (tenant_id::text = current_setting('app.tenant_id', true));

CREATE POLICY tenant_isolation_executions ON executions
  USING (tenant_id::text = current_setting('app.tenant_id', true))
  WITH CHECK (tenant_id::text = current_setting('app.tenant_id', true));

CREATE POLICY tenant_isolation_execution_targets ON execution_targets
  USING (tenant_id::text = current_setting('app.tenant_id', true))
  WITH CHECK (tenant_id::text = current_setting('app.tenant_id', true));

INSERT INTO permissions (name, description)
VALUES
  ('scripts.manage', 'Create and run saved scripts, templates, scheduled commands, and cron jobs'),
  ('scripts.execute_freeform', 'Execute arbitrary free-form scripts and custom cron commands')
ON CONFLICT (name) DO NOTHING;

INSERT INTO role_permissions (tenant_id, role_id, permission_id)
SELECT r.tenant_id, r.id, p.id
FROM roles r
CROSS JOIN permissions p
WHERE p.name = 'scripts.manage'
  AND r.name IN ('Super Administrator', 'Administrator', 'Server Administrator', 'Operator')
ON CONFLICT (role_id, permission_id) DO NOTHING;

INSERT INTO role_permissions (tenant_id, role_id, permission_id)
SELECT r.tenant_id, r.id, p.id
FROM roles r
CROSS JOIN permissions p
WHERE p.name = 'scripts.execute_freeform'
  AND r.name IN ('Super Administrator', 'Administrator', 'Server Administrator')
ON CONFLICT (role_id, permission_id) DO NOTHING;
