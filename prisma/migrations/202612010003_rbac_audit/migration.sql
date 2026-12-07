ALTER TABLE audit_logs
  ADD COLUMN IF NOT EXISTS previous_hash TEXT,
  ADD COLUMN IF NOT EXISTS entry_hash TEXT,
  ADD COLUMN IF NOT EXISTS sequence_no BIGINT;

CREATE UNIQUE INDEX audit_logs_tenant_sequence_idx ON audit_logs (tenant_id, sequence_no, created_at);
CREATE UNIQUE INDEX audit_logs_entry_hash_idx ON audit_logs (tenant_id, entry_hash, created_at) WHERE entry_hash IS NOT NULL;
