DROP POLICY IF EXISTS tenant_isolation_server_agent_telemetry ON server_agent_telemetry;
DROP POLICY IF EXISTS tenant_isolation_agent_certificates ON agent_certificates;
DROP POLICY IF EXISTS tenant_isolation_agent_enrollment_tokens ON agent_enrollment_tokens;

ALTER TABLE servers
  DROP COLUMN IF EXISTS agent_version,
  DROP COLUMN IF EXISTS agent_last_seen_at,
  DROP COLUMN IF EXISTS agent_enrolled_at;

DROP TABLE IF EXISTS server_agent_telemetry;
DROP TABLE IF EXISTS agent_certificates;
DROP TABLE IF EXISTS agent_enrollment_tokens;
DROP TABLE IF EXISTS agent_ca;
