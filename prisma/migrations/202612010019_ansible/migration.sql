CREATE TABLE ansible_playbooks (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  name TEXT NOT NULL,
  description TEXT NOT NULL DEFAULT '',
  playbook_yaml TEXT NOT NULL,
  default_extra_vars JSONB NOT NULL DEFAULT '{}',
  tags TEXT[] NOT NULL DEFAULT '{}',
  created_by UUID REFERENCES users(id) ON DELETE SET NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX ansible_playbooks_tenant_idx ON ansible_playbooks (tenant_id, updated_at DESC);

CREATE TABLE ansible_approvals (
  id UUID PRIMARY KEY,
  tenant_id UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  playbook_id UUID NOT NULL REFERENCES ansible_playbooks(id) ON DELETE CASCADE,
  check_run_id UUID NOT NULL,
  approval_hash TEXT NOT NULL,
  target_server_ids UUID[] NOT NULL,
  expires_at TIMESTAMPTZ NOT NULL,
  used_at TIMESTAMPTZ,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE ansible_runs (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  playbook_id UUID REFERENCES ansible_playbooks(id) ON DELETE SET NULL,
  playbook_name TEXT NOT NULL,
  playbook_snapshot TEXT NOT NULL,
  created_by UUID REFERENCES users(id) ON DELETE SET NULL,
  mode TEXT NOT NULL CHECK (mode IN ('check', 'apply')),
  status TEXT NOT NULL CHECK (status IN ('pending', 'running', 'succeeded', 'failed')),
  server_ids UUID[] NOT NULL,
  inventory_summary JSONB NOT NULL DEFAULT '{}',
  extra_vars JSONB NOT NULL DEFAULT '{}',
  check_run_id UUID,
  approval_id UUID REFERENCES ansible_approvals(id) ON DELETE SET NULL,
  container_image TEXT NOT NULL,
  ephemeral_creds_cleaned BOOLEAN NOT NULL DEFAULT false,
  exit_code INTEGER,
  stdout TEXT NOT NULL DEFAULT '',
  stderr TEXT NOT NULL DEFAULT '',
  stats JSONB NOT NULL DEFAULT '{}',
  started_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  finished_at TIMESTAMPTZ
);

CREATE INDEX ansible_runs_tenant_started_idx ON ansible_runs (tenant_id, started_at DESC);
CREATE INDEX ansible_runs_playbook_idx ON ansible_runs (playbook_id, started_at DESC);

ALTER TABLE ansible_playbooks ENABLE ROW LEVEL SECURITY;
ALTER TABLE ansible_approvals ENABLE ROW LEVEL SECURITY;
ALTER TABLE ansible_runs ENABLE ROW LEVEL SECURITY;

CREATE POLICY tenant_isolation_ansible_playbooks ON ansible_playbooks
  USING (tenant_id::text = current_setting('app.tenant_id', true))
  WITH CHECK (tenant_id::text = current_setting('app.tenant_id', true));

CREATE POLICY tenant_isolation_ansible_approvals ON ansible_approvals
  USING (tenant_id::text = current_setting('app.tenant_id', true))
  WITH CHECK (tenant_id::text = current_setting('app.tenant_id', true));

CREATE POLICY tenant_isolation_ansible_runs ON ansible_runs
  USING (tenant_id::text = current_setting('app.tenant_id', true))
  WITH CHECK (tenant_id::text = current_setting('app.tenant_id', true));
