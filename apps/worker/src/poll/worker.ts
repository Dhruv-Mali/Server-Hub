import crypto from 'node:crypto';
import { Pool } from 'pg';
import { Queue, Worker } from 'bullmq';
import { Redis } from 'ioredis';
import { env } from '../env.js';
import { pollSsh, type WorkerCredential } from './ssh.js';
import { parseMetrics, SAFE_METRIC_COMMAND } from './metrics.js';

export async function startMetricsWorker() {
  const pool = new Pool({ connectionString: env.DATABASE_URL, max: 5 });
  const connection = new Redis(env.REDIS_PORT, env.REDIS_HOST, { maxRetriesPerRequest: null });
  const queue = new Queue('server-metrics-poll', { connection });

  await queue.upsertJobScheduler(
    'server-metrics-scheduler',
    { every: env.SSH_POLL_INTERVAL_SECONDS * 1000 },
    { name: 'schedule-server-polls', data: {} },
  );

  // Trigger an immediate poll cycle on startup without waiting a full interval.
  await queue.add(
    'schedule-server-polls',
    {},
    { jobId: `startup-poll-${Date.now()}`, removeOnComplete: 20, removeOnFail: 20 },
  );

  const worker = new Worker(
    'server-metrics-poll',
    async (job) => {
      if (job.name === 'schedule-server-polls') {
        await enqueueServerPolls(pool, queue);
        return;
      }
      if (job.name === 'poll-server') {
        await pollSingleServer(pool, connection, String(job.data.serverId));
      }
    },
    { connection, concurrency: 5 },
  );

  const close = async () => {
    await worker.close();
    await queue.close();
    await connection.quit();
    await pool.end();
  };

  return { close };
}

async function enqueueServerPolls(pool: Pool, queue: Queue) {
  const servers = await pool.query(
    `SELECT id FROM servers
     WHERE status <> 'maintenance'
       AND (agent_last_seen_at IS NULL OR agent_last_seen_at < now() - interval '30 seconds')`,
  );

  for (const server of servers.rows as Array<{ id: string }>) {
    const serverId = String(server.id);
    await queue.add(
      'poll-server',
      { serverId },
      {
        jobId: `poll:${serverId}:${Date.now()}`,
        removeOnComplete: 100,
        removeOnFail: 100,
      },
    );
  }
}

async function pollSingleServer(pool: Pool, redis: Redis, serverId: string) {
  const result = await pool.query(
    `SELECT s.id,s.tenant_id,s.hostname,s.port,s.username,s.status,s.host_key_fingerprint,
            c.id AS credential_id,c.encrypted_secret,c.encrypted_data_key,c.data_key_nonce,
            c.aad_context,c.key_version,c.type
     FROM servers s
     LEFT JOIN credential_assignments ca ON ca.tenant_id=s.tenant_id AND ca.server_id=s.id
     LEFT JOIN credentials c ON c.tenant_id=s.tenant_id AND c.id=ca.credential_id
     WHERE s.id=$1 LIMIT 1`,
    [serverId],
  );
  const server = result.rows[0] as Record<string, unknown> | undefined;
  if (!server || server.status === 'maintenance') return;

  if (!server.encrypted_secret || !server.encrypted_data_key || !server.data_key_nonce) {
    await recordFailure(pool, server, 'No credential assigned');
    return;
  }

  try {
    const credential = await decryptCredential(server);
    const stdout = await pollSsh(
      String(server.hostname),
      Number(server.port),
      String(server.username ?? 'testuser'),
      credential,
      typeof server.host_key_fingerprint === 'string' ? server.host_key_fingerprint : null,
      env.SSH_POLL_TIMEOUT_MS,
      SAFE_METRIC_COMMAND,
    );
    const metrics = parseMetrics(stdout);

    const client = await pool.connect();
    try {
      await client.query('BEGIN');
      await client.query('SELECT set_config($1,$2,true)', [
        'app.tenant_id',
        String(server.tenant_id),
      ]);
      await client.query(
        `INSERT INTO server_metrics_latest
         (tenant_id,server_id,uptime_seconds,load_1,load_5,load_15,
          memory_total_bytes,memory_used_bytes,memory_available_bytes,
          disk_total_bytes,disk_used_bytes,disk_available_bytes,collected_at)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,now())
         ON CONFLICT (tenant_id,server_id) DO UPDATE SET
          uptime_seconds=EXCLUDED.uptime_seconds,load_1=EXCLUDED.load_1,load_5=EXCLUDED.load_5,
          load_15=EXCLUDED.load_15,memory_total_bytes=EXCLUDED.memory_total_bytes,
          memory_used_bytes=EXCLUDED.memory_used_bytes,memory_available_bytes=EXCLUDED.memory_available_bytes,
          disk_total_bytes=EXCLUDED.disk_total_bytes,disk_used_bytes=EXCLUDED.disk_used_bytes,
          disk_available_bytes=EXCLUDED.disk_available_bytes,collected_at=now()`,
        [
          server.tenant_id,
          server.id,
          metrics.uptimeSeconds,
          metrics.load1,
          metrics.load5,
          metrics.load15,
          metrics.memoryTotalBytes,
          metrics.memoryUsedBytes,
          metrics.memoryAvailableBytes,
          metrics.diskTotalBytes,
          metrics.diskUsedBytes,
          metrics.diskAvailableBytes,
        ],
      );
      const memUsedPercent =
        metrics.memoryTotalBytes > 0
          ? Math.round((metrics.memoryUsedBytes / metrics.memoryTotalBytes) * 10000) / 100
          : 0;
      const diskUsedPercent =
        metrics.diskTotalBytes > 0
          ? Math.round((metrics.diskUsedBytes / metrics.diskTotalBytes) * 10000) / 100
          : 0;
      const collectedAt = new Date().toISOString();

      await client.query(
        `INSERT INTO server_metrics_history
         (tenant_id,server_id,cpu_usage_percent,memory_used_percent,disk_used_percent,load_1,
          network_rx_bytes_per_sec,network_tx_bytes_per_sec,disk_read_bytes_per_sec,disk_write_bytes_per_sec,collected_at)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)`,
        [
          server.tenant_id,
          server.id,
          metrics.cpuUsagePercent,
          memUsedPercent,
          diskUsedPercent,
          metrics.load1,
          metrics.networkRxBytesPerSec,
          metrics.networkTxBytesPerSec,
          metrics.diskReadBytesPerSec,
          metrics.diskWriteBytesPerSec,
          collectedAt,
        ],
      );
      await client.query(
        `INSERT INTO server_poll_failures(tenant_id,server_id,consecutive_failures,last_success_at,last_failure_reason)
         VALUES($1,$2,0,now(),NULL)
         ON CONFLICT(tenant_id,server_id) DO UPDATE SET
          consecutive_failures=0,
          last_success_at=now(),
          last_failure_reason=NULL,
          last_failure_at=server_poll_failures.last_failure_at`,
        [server.tenant_id, server.id],
      );
      await client.query(
        `UPDATE servers
         SET status='online',
             last_tested_at=now(),
             updated_at=now(),
             detected_os=COALESCE($3,detected_os),
             detected_os_version=COALESCE($4,detected_os_version),
             detected_kernel=COALESCE($5,detected_kernel),
             detected_architecture=COALESCE($6,detected_architecture),
             detected_hostname=COALESCE($7,detected_hostname)
         WHERE tenant_id=$1 AND id=$2`,
        [
          server.tenant_id,
          server.id,
          metrics.osInfo?.os ?? null,
          metrics.osInfo?.version ?? null,
          metrics.osInfo?.kernel ?? null,
          metrics.osInfo?.architecture ?? null,
          metrics.osInfo?.hostname ?? null,
        ],
      );
      await client.query('COMMIT');

      const channel = `metrics:${String(server.id)}`;
      if (server.status === 'offline') {
        await redis
          .publish(
            channel,
            JSON.stringify({
              type: 'server_online',
              serverId: String(server.id),
              tenantId: String(server.tenant_id),
              status: 'online',
              timestamp: collectedAt,
            }),
          )
          .catch(() => undefined);
      }
      await redis
        .publish(
          channel,
          JSON.stringify({
            type: 'metrics',
            source: 'ssh',
            serverId: String(server.id),
            tenantId: String(server.tenant_id),
            status: 'online',
            collectedAt,
            sample: {
              collectedAt,
              uptimeSeconds: metrics.uptimeSeconds,
              load: { load1: metrics.load1, load5: metrics.load5, load15: metrics.load15 },
              cpu: {
                usagePercent: metrics.cpuUsagePercent,
                userPercent: metrics.cpuUsagePercent,
                systemPercent: 0,
                iowaitPercent: 0,
                cores: metrics.cpuCores,
              },
              memory: {
                totalBytes: metrics.memoryTotalBytes,
                availableBytes: metrics.memoryAvailableBytes,
                usedBytes: metrics.memoryUsedBytes,
                usedPercent: memUsedPercent,
              },
              swap: { totalBytes: 0, usedBytes: 0, freeBytes: 0 },
              mounts: [
                {
                  mountpoint: '/',
                  device: '/',
                  fsType: 'ext4',
                  totalBytes: metrics.diskTotalBytes,
                  usedBytes: metrics.diskUsedBytes,
                  availableBytes: metrics.diskAvailableBytes,
                  usedPercent: diskUsedPercent,
                },
              ],
              diskIo: [
                {
                  device: 'total',
                  readsCompleted: 0,
                  writesCompleted: 0,
                  readBytes: 0,
                  writeBytes: 0,
                  readBytesPerSec: metrics.diskReadBytesPerSec,
                  writeBytesPerSec: metrics.diskWriteBytesPerSec,
                  readOpsPerSec: 0,
                  writeOpsPerSec: 0,
                },
              ],
              network: [
                {
                  interface: 'total',
                  operState: 'up',
                  rxBytes: 0,
                  txBytes: 0,
                  rxBytesPerSec: metrics.networkRxBytesPerSec,
                  txBytesPerSec: metrics.networkTxBytesPerSec,
                },
              ],
              processes: [],
              listeningPorts: [],
              systemdServices: [],
              sshSessions: [],
              os: metrics.osInfo
                ? {
                    os: metrics.osInfo.os ?? 'Unknown',
                    version: metrics.osInfo.version,
                    kernel: metrics.osInfo.kernel ?? '',
                    architecture: metrics.osInfo.architecture ?? '',
                    hostname: metrics.osInfo.hostname ?? '',
                  }
                : undefined,
            },
          }),
        )
        .catch(() => undefined);
    } catch (error) {
      await client.query('ROLLBACK').catch(() => undefined);
      throw error;
    } finally {
      client.release();
    }
  } catch (error) {
    const message = error instanceof Error ? error.message : 'Poll failed';
    console.warn(`[worker] poll failed for server ${serverId}: ${message}`);
    await recordFailure(pool, server, message);
  }
}

export async function recordFailure(
  pool: Pool,
  server: Record<string, unknown>,
  reason: string,
  offlineThreshold = env.SSH_OFFLINE_FAILURE_THRESHOLD,
) {
  const safeReason = (reason || 'Poll failed').trim().slice(0, 500) || 'Poll failed';
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    await client.query('SELECT set_config($1,$2,true)', [
      'app.tenant_id',
      String(server.tenant_id),
    ]);
    const failureResult = await client.query(
      `INSERT INTO server_poll_failures(tenant_id,server_id,consecutive_failures,last_failure_at,last_failure_reason)
       VALUES($1,$2,1,now(),$3)
       ON CONFLICT(tenant_id,server_id) DO UPDATE SET
        consecutive_failures=server_poll_failures.consecutive_failures+1,
        last_failure_at=now(),
        last_failure_reason=EXCLUDED.last_failure_reason
       RETURNING consecutive_failures`,
      [server.tenant_id, server.id, safeReason],
    );
    const consecutiveFailures = Number(failureResult.rows[0]?.consecutive_failures ?? 0);
    if (consecutiveFailures >= offlineThreshold) {
      await client.query(
        "UPDATE servers SET status='offline',updated_at=now() WHERE tenant_id=$1 AND id=$2 AND status<>'maintenance'",
        [server.tenant_id, server.id],
      );
    }
    await client.query('COMMIT');
    return consecutiveFailures;
  } catch (error) {
    await client.query('ROLLBACK').catch(() => undefined);
    throw error;
  } finally {
    client.release();
  }
}

async function decryptCredential(server: Record<string, unknown>): Promise<WorkerCredential> {
  const vaultAddress = env.VAULT_ADDR;
  const vaultToken = env.VAULT_TOKEN;
  const keyName = env.VAULT_TRANSIT_KEY;
  const wrapped = await fetch(`${vaultAddress}/v1/transit/decrypt/${encodeURIComponent(keyName)}`, {
    method: 'POST',
    headers: { 'X-Vault-Token': vaultToken, 'Content-Type': 'application/json' },
    body: JSON.stringify({ ciphertext: String(server.encrypted_data_key) }),
  });
  if (!wrapped.ok) throw new Error('Unable to unwrap credential');
  const wrappedBody = (await wrapped.json()) as { data?: { plaintext?: string } };
  if (!wrappedBody.data?.plaintext) throw new Error('Credential data key missing');
  const dataKey = Buffer.from(wrappedBody.data.plaintext, 'base64');

  const envelope = JSON.parse(String(server.encrypted_secret)) as {
    ciphertext: string;
    iv: string;
    tag: string;
  };
  const decipher = crypto.createDecipheriv(
    'aes-256-gcm',
    dataKey,
    Buffer.from(envelope.iv, 'base64'),
  );
  decipher.setAAD(
    Buffer.from(
      String(server.aad_context ?? `serverhub:${server.tenant_id}:${server.credential_id}`),
      'utf8',
    ),
  );
  decipher.setAuthTag(Buffer.from(envelope.tag, 'base64'));
  let plaintext: Buffer;
  try {
    plaintext = Buffer.concat([
      decipher.update(Buffer.from(envelope.ciphertext, 'base64')),
      decipher.final(),
    ]);
  } catch {
    dataKey.fill(0);
    throw new Error('Credential could not be decrypted');
  }
  dataKey.fill(0);
  const parsed = JSON.parse(plaintext.toString('utf8')) as WorkerCredential;
  plaintext.fill(0);
  return parsed;
}
