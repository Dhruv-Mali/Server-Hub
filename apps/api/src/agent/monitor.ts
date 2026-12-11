import type { Redis } from 'ioredis';
import type { Pool } from 'pg';
import { appendAuditLog } from '../audit/writer.js';

export interface OfflineMonitorOptions {
  pushIntervalSeconds: number;
  missedIntervals: number;
  onEvent?: (event: ServerOfflineEvent) => void;
}

export interface ServerOfflineEvent {
  type: 'server_offline';
  serverId: string;
  tenantId: string;
  status: 'offline';
  reason: 'missed_agent_intervals';
  missedIntervals: number;
  lastSeenAt: string | null;
  timestamp: string;
}

export async function checkMissedAgentHeartbeats(
  pool: Pool,
  redis: Pick<Redis, 'publish'> | null,
  options: OfflineMonitorOptions,
): Promise<ServerOfflineEvent[]> {
  const timeoutSeconds = options.pushIntervalSeconds * options.missedIntervals;
  const stale = await pool.query(
    `SELECT id, tenant_id, COALESCE(agent_last_seen_at, agent_enrolled_at) AS last_seen_at
     FROM servers
     WHERE agent_enrolled_at IS NOT NULL
       AND status = 'online'
       AND COALESCE(agent_last_seen_at, agent_enrolled_at) < now() - ($1 * interval '1 second')`,
    [timeoutSeconds],
  );

  const emitted: ServerOfflineEvent[] = [];
  for (const row of stale.rows as Array<{
    id: string;
    tenant_id: string;
    last_seen_at: string | Date | null;
  }>) {
    const serverId = String(row.id);
    const tenantId = String(row.tenant_id);
    const lastSeenAt = row.last_seen_at ? new Date(row.last_seen_at).toISOString() : null;
    const nowIso = new Date().toISOString();

    const client = await pool.connect();
    let updated = false;
    try {
      await client.query('BEGIN');
      await client.query('SELECT set_config($1, $2, true)', ['app.tenant_id', tenantId]);
      const res = await client.query(
        `UPDATE servers
         SET status = 'offline', updated_at = now()
         WHERE tenant_id = $1 AND id = $2 AND status = 'online'
         RETURNING id`,
        [tenantId, serverId],
      );
      if (res.rows[0]) {
        updated = true;
        await client.query(
          `INSERT INTO server_poll_failures (tenant_id, server_id, consecutive_failures, last_failure_at, last_failure_reason)
           VALUES ($1, $2, $3, now(), 'Agent missed heartbeat intervals')
           ON CONFLICT (tenant_id, server_id) DO UPDATE SET
            consecutive_failures = GREATEST(server_poll_failures.consecutive_failures, $3),
            last_failure_at = now(),
            last_failure_reason = 'Agent missed heartbeat intervals'`,
          [tenantId, serverId, options.missedIntervals],
        );
      }

      await client.query('COMMIT');
    } catch (error) {
      await client.query('ROLLBACK').catch(() => undefined);
      throw error;
    } finally {
      client.release();
    }

    if (updated) {
      await appendAuditLog(pool, {
        tenantId,
        actorId: null,
        action: 'agent.offline',
        resourceType: 'server',
        resourceId: serverId,
        metadata: {
          reason: 'missed_agent_intervals',
          missedIntervals: options.missedIntervals,
          lastSeenAt,
          status: 200,
        },
      }).catch(() => undefined);
      const event: ServerOfflineEvent = {
        type: 'server_offline',
        serverId,
        tenantId,
        status: 'offline',
        reason: 'missed_agent_intervals',
        missedIntervals: options.missedIntervals,
        lastSeenAt,
        timestamp: nowIso,
      };
      emitted.push(event);
      options.onEvent?.(event);
      if (redis) {
        await redis.publish(`metrics:${serverId}`, JSON.stringify(event)).catch(() => undefined);
      }
    }
  }

  return emitted;
}

export function startAgentOfflineMonitor(
  pool: Pool,
  redis: Pick<Redis, 'publish'> | null,
  options: OfflineMonitorOptions,
) {
  const intervalMs = Math.max(1000, options.pushIntervalSeconds * 1000);
  const timer = setInterval(() => {
    void checkMissedAgentHeartbeats(pool, redis, options).catch((error) => {
      console.warn('[agent-monitor] offline check failed:', error);
    });
  }, intervalMs);
  return () => clearInterval(timer);
}
