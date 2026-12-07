DROP INDEX IF EXISTS audit_logs_entry_hash_idx;
DROP INDEX IF EXISTS audit_logs_tenant_sequence_idx;
ALTER TABLE audit_logs DROP COLUMN IF EXISTS sequence_no, DROP COLUMN IF EXISTS entry_hash, DROP COLUMN IF EXISTS previous_hash;
