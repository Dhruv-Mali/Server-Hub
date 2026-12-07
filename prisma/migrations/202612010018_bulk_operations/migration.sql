CREATE TABLE bulk_approvals (
  id UUID PRIMARY KEY,
  tenant_id UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  operation_type TEXT NOT NULL CHECK (
    operation_type IN ('command', 'package_install', 'system_updates', 'service_restart')
  ),
  operation_hash TEXT NOT NULL,
  target_server_ids UUID[] NOT NULL,
  production_count INTEGER NOT NULL DEFAULT 0,
  preview_payload JSONB NOT NULL,
  expires_at TIMESTAMPTZ NOT NULL,
  used_at TIMESTAMPTZ,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX bulk_approvals_tenant_user_idx ON bulk_approvals (tenant_id, user_id, created_at DESC);

CREATE TABLE bulk_operations (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  approval_id UUID REFERENCES bulk_approvals(id) ON DELETE SET NULL,
  created_by UUID REFERENCES users(id) ON DELETE SET NULL,
  operation_type TEXT NOT NULL CHECK (
    operation_type IN ('command', 'package_install', 'system_updates', 'service_restart')
  ),
  summary TEXT NOT NULL,
  payload JSONB NOT NULL,
  concurrency INTEGER NOT NULL DEFAULT 5 CHECK (concurrency >= 1 AND concurrency <= 50),
  stop_on_failure BOOLEAN NOT NULL DEFAULT false,
  status TEXT NOT NULL CHECK (
    status IN ('queued', 'running', 'succeeded', 'partial_failed', 'failed', 'stopped_on_failure')
  ),
  total_targets INTEGER NOT NULL,
  production_targets INTEGER NOT NULL DEFAULT 0,
  started_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  finished_at TIMESTAMPTZ
);

CREATE INDEX bulk_operations_tenant_started_idx ON bulk_operations (tenant_id, started_at DESC);

CREATE TABLE bulk_operation_targets (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  bulk_operation_id UUID NOT NULL REFERENCES bulk_operations(id) ON DELETE CASCADE,
  server_id UUID NOT NULL REFERENCES servers(id) ON DELETE CASCADE,
  server_name TEXT NOT NULL,
  hostname TEXT NOT NULL,
  environment TEXT,
  is_production BOOLEAN NOT NULL DEFAULT false,
  bullmq_job_id TEXT NOT NULL,
  status TEXT NOT NULL CHECK (
    status IN ('queued', 'running', 'succeeded', 'failed', 'cancelled')
  ),
  exit_code INTEGER,
  stdout TEXT NOT NULL DEFAULT '',
  stderr TEXT NOT NULL DEFAULT '',
  error TEXT,
  started_at TIMESTAMPTZ,
  finished_at TIMESTAMPTZ
);

CREATE INDEX bulk_operation_targets_bulk_idx ON bulk_operation_targets (bulk_operation_id);
CREATE INDEX bulk_operation_targets_server_idx ON bulk_operation_targets (server_id);

ALTER TABLE bulk_approvals ENABLE ROW LEVEL SECURITY;
ALTER TABLE bulk_operations ENABLE ROW LEVEL SECURITY;
ALTER TABLE bulk_operation_targets ENABLE ROW LEVEL SECURITY;

CREATE POLICY tenant_isolation_bulk_approvals ON bulk_approvals
  USING (tenant_id::text = current_setting('app.tenant_id', true))
  WITH CHECK (tenant_id::text = current_setting('app.tenant_id', true));

CREATE POLICY tenant_isolation_bulk_operations ON bulk_operations
  USING (tenant_id::text = current_setting('app.tenant_id', true))
  WITH CHECK (tenant_id::text = current_setting('app.tenant_id', true));

CREATE POLICY tenant_isolation_bulk_operation_targets ON bulk_operation_targets
  USING (tenant_id::text = current_setting('app.tenant_id', true))
  WITH CHECK (tenant_id::text = current_setting('app.tenant_id', true));
