DROP POLICY IF EXISTS tenant_isolation_server_poll_failures ON server_poll_failures;
DROP POLICY IF EXISTS tenant_isolation_server_metrics_latest ON server_metrics_latest;
DROP TABLE IF EXISTS server_poll_failures CASCADE;
DROP TABLE IF EXISTS server_metrics_latest CASCADE;
