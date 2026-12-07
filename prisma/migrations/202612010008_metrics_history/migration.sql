CREATE TABLE server_metrics_history (
  id UUID NOT NULL DEFAULT gen_random_uuid(),
  tenant_id UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  server_id UUID NOT NULL REFERENCES servers(id) ON DELETE CASCADE,
  cpu_usage_percent DOUBLE PRECISION NOT NULL DEFAULT 0,
  memory_used_percent DOUBLE PRECISION NOT NULL DEFAULT 0,
  disk_used_percent DOUBLE PRECISION NOT NULL DEFAULT 0,
  load_1 DOUBLE PRECISION NOT NULL DEFAULT 0,
  network_rx_bytes_per_sec DOUBLE PRECISION NOT NULL DEFAULT 0,
  network_tx_bytes_per_sec DOUBLE PRECISION NOT NULL DEFAULT 0,
  disk_read_bytes_per_sec DOUBLE PRECISION NOT NULL DEFAULT 0,
  disk_write_bytes_per_sec DOUBLE PRECISION NOT NULL DEFAULT 0,
  collected_at TIMESTAMPTZ NOT NULL,
  PRIMARY KEY (id, collected_at),
  FOREIGN KEY (tenant_id, server_id) REFERENCES servers(tenant_id, id) DEFERRABLE INITIALLY DEFERRED
);

CREATE INDEX server_metrics_history_lookup_idx
  ON server_metrics_history (tenant_id, server_id, collected_at DESC);

ALTER TABLE server_metrics_history ENABLE ROW LEVEL SECURITY;

CREATE POLICY tenant_isolation_server_metrics_history ON server_metrics_history
  USING (tenant_id::text = current_setting('app.tenant_id', true))
  WITH CHECK (tenant_id::text = current_setting('app.tenant_id', true));
