CREATE TABLE server_metrics_latest (
  tenant_id UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  server_id UUID NOT NULL REFERENCES servers(id) ON DELETE CASCADE,
  uptime_seconds BIGINT NOT NULL CHECK (uptime_seconds >= 0),
  load_1 DOUBLE PRECISION NOT NULL CHECK (load_1 >= 0),
  load_5 DOUBLE PRECISION NOT NULL CHECK (load_5 >= 0),
  load_15 DOUBLE PRECISION NOT NULL CHECK (load_15 >= 0),
  memory_total_bytes BIGINT NOT NULL CHECK (memory_total_bytes >= 0),
  memory_used_bytes BIGINT NOT NULL CHECK (memory_used_bytes >= 0),
  memory_available_bytes BIGINT NOT NULL CHECK (memory_available_bytes >= 0),
  disk_total_bytes BIGINT NOT NULL CHECK (disk_total_bytes >= 0),
  disk_used_bytes BIGINT NOT NULL CHECK (disk_used_bytes >= 0),
  disk_available_bytes BIGINT NOT NULL CHECK (disk_available_bytes >= 0),
  collected_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, server_id)
);

CREATE TABLE server_poll_failures (
  tenant_id UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  server_id UUID NOT NULL REFERENCES servers(id) ON DELETE CASCADE,
  consecutive_failures INTEGER NOT NULL DEFAULT 0 CHECK (consecutive_failures >= 0),
  last_failure_at TIMESTAMPTZ,
  last_success_at TIMESTAMPTZ,
  PRIMARY KEY (tenant_id, server_id)
);

CREATE INDEX server_metrics_collected_idx ON server_metrics_latest (collected_at DESC);
CREATE INDEX server_poll_failures_count_idx ON server_poll_failures (consecutive_failures DESC);

ALTER TABLE server_metrics_latest ENABLE ROW LEVEL SECURITY;
ALTER TABLE server_poll_failures ENABLE ROW LEVEL SECURITY;

CREATE POLICY tenant_isolation_server_metrics_latest ON server_metrics_latest
  USING (tenant_id::text = current_setting('app.tenant_id', true))
  WITH CHECK (tenant_id::text = current_setting('app.tenant_id', true));
CREATE POLICY tenant_isolation_server_poll_failures ON server_poll_failures
  USING (tenant_id::text = current_setting('app.tenant_id', true))
  WITH CHECK (tenant_id::text = current_setting('app.tenant_id', true));
