import crypto from 'node:crypto';
import type { Pool } from 'pg';

export interface AuditEntryInput {
  tenantId: string;
  actorId: string | null;
  action: string;
  resourceType: string;
  resourceId: string | null;
  metadata?: Record<string, unknown>;
}

export async function appendAuditLog(pool: Pool, entry: AuditEntryInput): Promise<void> {
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    await client.query("SELECT set_config('app.tenant_id', $1, true)", [entry.tenantId]);
    const previous = await client.query(
      `SELECT entry_hash FROM audit_logs WHERE tenant_id = $1 ORDER BY sequence_no DESC NULLS LAST, created_at DESC LIMIT 1`,
      [entry.tenantId],
    );
    const previousHash = String(previous.rows[0]?.entry_hash ?? 'GENESIS');
    const sequence = await client.query(
      `SELECT COALESCE(MAX(sequence_no), 0) + 1 AS sequence FROM audit_logs WHERE tenant_id = $1`,
      [entry.tenantId],
    );
    const sequenceNo = Number(sequence.rows[0]?.sequence ?? 1);
    const metadata = entry.metadata ?? {};

    // Match the exact hash formula verified by GET /audit-logs/verify.
    const method = entry.action.startsWith('GET ')
      ? 'GET'
      : entry.action.startsWith('POST ')
        ? 'POST'
        : entry.action.startsWith('PATCH ')
          ? 'PATCH'
          : entry.action.startsWith('DELETE ')
            ? 'DELETE'
            : 'OTHER';
    const url = entry.action.substring(entry.action.indexOf(' ') + 1);
    const payload = JSON.stringify({
      tenantId: entry.tenantId,
      actorId: entry.actorId,
      method,
      url,
      status: typeof metadata.status === 'number' ? metadata.status : 0,
      sequenceNo,
      previousHash,
    });
    const entryHash = crypto.createHash('sha256').update(payload).digest('hex');

    await client.query(
      `INSERT INTO audit_logs
       (tenant_id, actor_id, action, resource_type, resource_id, metadata, previous_hash, entry_hash, sequence_no)
       VALUES ($1, $2, $3, $4, $5, $6::jsonb, $7, $8, $9)`,
      [
        entry.tenantId,
        entry.actorId,
        entry.action,
        entry.resourceType,
        entry.resourceId,
        JSON.stringify(metadata),
        previousHash,
        entryHash,
        sequenceNo,
      ],
    );
    await client.query('COMMIT');
  } catch (error) {
    await client.query('ROLLBACK').catch(() => undefined);
    throw error;
  } finally {
    client.release();
  }
}
