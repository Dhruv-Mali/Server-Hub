import crypto from 'node:crypto';
import type { FastifyInstance } from 'fastify';
import type { Pool } from 'pg';
import { authenticateRequest } from '../auth/auth.js';

export function registerAuditInterceptor(app: FastifyInstance, pool: Pool) {
  app.addHook('onRequest', async (request) => {
    const urlPath = request.url.split('?')[0] ?? request.url;
    if (urlPath === '/health' || urlPath === '/ready') return;
    if (!request.serverAuth) {
      await authenticateRequest(request, pool).catch(() => undefined);
    }
  });

  app.addHook('onResponse', async (request, reply) => {
    const urlPath = request.url.split('?')[0] ?? request.url;
    if (urlPath === '/health' || urlPath === '/ready' || urlPath.startsWith('/auth/login')) return;
    const user = request.serverAuth;
    const tenantId = user?.tenantId;
    if (!tenantId) return;

    await pool.query('BEGIN');
    try {
      await pool.query("SELECT set_config('app.tenant_id',$1,true)", [tenantId]);
      const previous = await pool.query(
        `SELECT entry_hash FROM audit_logs WHERE tenant_id=$1 ORDER BY sequence_no DESC NULLS LAST, created_at DESC LIMIT 1`,
        [tenantId],
      );
      const previousHash = previous.rows[0]?.entry_hash ?? 'GENESIS';
      const sequence = await pool.query(
        `SELECT COALESCE(MAX(sequence_no),0)+1 AS sequence FROM audit_logs WHERE tenant_id=$1`,
        [tenantId],
      );
      const sequenceNo = Number(sequence.rows[0].sequence);
      const payload = JSON.stringify({
        tenantId,
        actorId: user?.id ?? null,
        method: request.method,
        url: urlPath,
        status: reply.statusCode,
        sequenceNo,
        previousHash,
      });
      const entryHash = crypto.createHash('sha256').update(payload).digest('hex');
      await pool.query(
        `INSERT INTO audit_logs
         (tenant_id,actor_id,action,resource_type,resource_id,metadata,previous_hash,entry_hash,sequence_no)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)`,
        [
          tenantId,
          user?.id ?? null,
          `${request.method} ${urlPath}`,
          'http_request',
          null,
          {
            status: reply.statusCode,
            ip: request.ip,
            userAgent: request.headers['user-agent'] ?? '',
          },
          previousHash,
          entryHash,
          sequenceNo,
        ],
      );
      await pool.query('COMMIT');
    } catch (error) {
      await pool.query('ROLLBACK');
      app.log.error(error, 'Failed to write audit entry');
    }
  });
}
