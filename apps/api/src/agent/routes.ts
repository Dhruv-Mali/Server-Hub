import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import path from 'node:path';
import type tls from 'node:tls';
import type { FastifyInstance, FastifyReply, FastifyRequest } from 'fastify';
import type { Redis } from 'ioredis';
import type { Pool } from 'pg';
import { z } from 'zod';
import { permissionsGuard, serverAccessGuard } from '../rbac/guard.js';
import {
  buildAgentPrometheusTimeSeries,
  type HistoryRange,
  type PrometheusClient,
} from '../metrics/prometheus.js';
import type { AgentPkiService } from './pki.js';

export interface AgentRouteOptions {
  agentMtlsPort: number;
  publicHost?: string;
  certTtlDays: number;
  enrollTtlMinutes: number;
  pushIntervalSeconds: number;
  artifactsDir?: string;
  installScriptPath?: string;
  prometheus?: PrometheusClient;
  redis?: Pick<Redis, 'publish'>;
  onSampleIngested?: (
    tenantId: string,
    serverId: string,
    sample: {
      cpu: { usagePercent: number };
      memory: { usedPercent: number };
      mounts?: Array<{ usedPercent: number }>;
      network?: Array<{ rxBytesPerSec: number; txBytesPerSec: number }>;
      systemdServices?: Array<{ activeState: string }>;
    },
  ) => Promise<void> | void;
}

export interface AgentAuthContext {
  tenantId: string;
  serverId: string;
  certId: string;
}

declare module 'fastify' {
  interface FastifyRequest {
    agentAuth?: AgentAuthContext;
  }
}

const osInfoSchema = z.object({
  os: z.string().min(1),
  version: z.string().nullable().optional(),
  kernel: z.string().min(1),
  architecture: z.string().min(1),
  hostname: z.string().min(1),
});

const sampleSchema = z.object({
  collectedAt: z.string().datetime(),
  os: osInfoSchema.optional(),
  uptimeSeconds: z.number().nonnegative(),
  load: z.object({
    load1: z.number().nonnegative(),
    load5: z.number().nonnegative(),
    load15: z.number().nonnegative(),
    runningProcs: z.number().int().nonnegative().optional(),
    totalProcs: z.number().int().nonnegative().optional(),
  }),
  cpu: z.object({
    usagePercent: z.number().min(0).max(100),
    userPercent: z.number().min(0).max(100),
    systemPercent: z.number().min(0).max(100),
    iowaitPercent: z.number().min(0).max(100),
    cores: z.number().int().nonnegative(),
  }),
  memory: z.object({
    totalBytes: z.number().nonnegative(),
    availableBytes: z.number().nonnegative(),
    usedBytes: z.number().nonnegative(),
    freeBytes: z.number().nonnegative(),
    cachedBytes: z.number().nonnegative().optional(),
    buffersBytes: z.number().nonnegative().optional(),
    usedPercent: z.number().min(0).max(100),
  }),
  swap: z.object({
    totalBytes: z.number().nonnegative(),
    usedBytes: z.number().nonnegative(),
    freeBytes: z.number().nonnegative(),
    usedPercent: z.number().min(0).max(100),
  }),
  mounts: z
    .array(
      z.object({
        device: z.string(),
        mountpoint: z.string(),
        fsType: z.string(),
        totalBytes: z.number().nonnegative(),
        usedBytes: z.number().nonnegative(),
        availableBytes: z.number().nonnegative(),
        usedPercent: z.number().min(0).max(100),
      }),
    )
    .default([]),
  diskIo: z
    .array(
      z.object({
        device: z.string(),
        readsCompleted: z.number().nonnegative(),
        writesCompleted: z.number().nonnegative(),
        readBytes: z.number().nonnegative(),
        writeBytes: z.number().nonnegative(),
        readBytesPerSec: z.number().nonnegative(),
        writeBytesPerSec: z.number().nonnegative(),
        readOpsPerSec: z.number().nonnegative(),
        writeOpsPerSec: z.number().nonnegative(),
      }),
    )
    .default([]),
  network: z
    .array(
      z.object({
        interface: z.string(),
        operState: z.string(),
        rxBytes: z.number().nonnegative(),
        txBytes: z.number().nonnegative(),
        rxPackets: z.number().nonnegative(),
        txPackets: z.number().nonnegative(),
        rxErrors: z.number().nonnegative(),
        txErrors: z.number().nonnegative(),
        rxDrops: z.number().nonnegative(),
        txDrops: z.number().nonnegative(),
        rxBytesPerSec: z.number().nonnegative(),
        txBytesPerSec: z.number().nonnegative(),
      }),
    )
    .default([]),
  processes: z
    .array(
      z.object({
        pid: z.number().int().positive(),
        ppid: z.number().int().nonnegative(),
        name: z.string(),
        state: z.string(),
        cmdline: z.string().optional(),
        cpuPercent: z.number().nonnegative(),
        memoryBytes: z.number().nonnegative(),
        memoryPercent: z.number().nonnegative(),
        threads: z.number().int().nonnegative(),
      }),
    )
    .default([]),
  listeningPorts: z
    .array(
      z.object({
        protocol: z.string(),
        localAddress: z.string(),
        localPort: z.number().int().min(0).max(65535),
        pid: z.number().int().positive().nullable().optional(),
        processName: z.string().nullable().optional(),
      }),
    )
    .default([]),
  systemdServices: z
    .array(
      z.object({
        name: z.string(),
        loadState: z.string(),
        activeState: z.string(),
        subState: z.string(),
        description: z.string().optional(),
        mainPid: z.number().int().nonnegative().optional(),
      }),
    )
    .default([]),
  sshSessions: z
    .array(
      z.object({
        username: z.string(),
        tty: z.string().optional(),
        remoteAddr: z.string().optional(),
        pid: z.number().int().positive(),
        startedAt: z.string().optional(),
      }),
    )
    .default([]),
});

export const agentIngestBatchSchema = z.object({
  agentVersion: z.string().min(1).default('0.1.0'),
  sentAt: z.string().datetime().optional(),
  samples: z.array(sampleSchema).min(1).max(200),
});

function sha256Hex(value: string): string {
  return crypto.createHash('sha256').update(value, 'utf8').digest('hex');
}

function resolveHostAndUrls(
  request: FastifyRequest,
  options: AgentRouteOptions,
  overrideApiUrl?: string,
  overrideIngestUrl?: string,
) {
  const rawHostHeader = request.headers.host ?? 'localhost:3001';
  const hostOnly = rawHostHeader.split(':')[0] || 'localhost';
  const targetHost = options.publicHost || hostOnly;
  const apiUrl = overrideApiUrl ?? `${request.protocol}://${rawHostHeader}`;
  const ingestUrl = overrideIngestUrl ?? `https://${targetHost}:${options.agentMtlsPort}`;
  return { apiUrl, ingestUrl };
}

export function mTlsAgentGuard(pool: Pool) {
  return async (request: FastifyRequest, reply: FastifyReply) => {
    const socket = request.raw.socket as tls.TLSSocket | undefined;
    if (!socket?.encrypted || !socket.authorized) {
      return reply.status(401).send({ error: 'Valid mTLS client certificate is required' });
    }
    const peer = socket.getPeerCertificate();
    const fingerprint = peer?.fingerprint256?.toUpperCase();
    if (!fingerprint) {
      return reply.status(401).send({ error: 'Client certificate fingerprint missing' });
    }
    const certResult = await pool.query(
      `SELECT ac.id AS cert_id, ac.tenant_id, ac.server_id
       FROM agent_certificates ac
       JOIN servers s ON s.id = ac.server_id AND s.tenant_id = ac.tenant_id
       WHERE ac.fingerprint_sha256 = $1
         AND ac.revoked_at IS NULL
         AND ac.not_after > now()
       LIMIT 1`,
      [fingerprint],
    );
    const cert = certResult.rows[0] as
      { cert_id: string; tenant_id: string; server_id: string } | undefined;
    if (!cert) {
      return reply
        .status(401)
        .send({ error: 'Client certificate is unknown, expired, or revoked' });
    }
    request.agentAuth = {
      certId: cert.cert_id,
      tenantId: cert.tenant_id,
      serverId: cert.server_id,
    };
  };
}

async function handleAgentEnroll(
  request: FastifyRequest,
  reply: FastifyReply,
  pool: Pool,
  pki: AgentPkiService,
  options: AgentRouteOptions,
) {
  const body = z
    .object({
      token: z.string().min(16),
      csrPem: z.string().min(32),
      agentVersion: z.string().optional(),
      os: osInfoSchema.optional(),
    })
    .parse(request.body);

  const tokenHash = sha256Hex(body.token);
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    const consumed = await client.query(
      `UPDATE agent_enrollment_tokens
       SET used_at = now()
       WHERE token_hash = $1
         AND used_at IS NULL
         AND expires_at > now()
       RETURNING tenant_id, server_id`,
      [tokenHash],
    );
    const record = consumed.rows[0] as { tenant_id: string; server_id: string } | undefined;
    if (!record) {
      await client.query('ROLLBACK');
      return reply
        .status(401)
        .send({ error: 'Invalid, expired, or already used enrollment token' });
    }

    await client.query('SELECT set_config($1, $2, true)', ['app.tenant_id', record.tenant_id]);

    let signed;
    try {
      signed = await pki.signClientCsr(
        body.csrPem,
        record.tenant_id,
        record.server_id,
        options.certTtlDays,
      );
    } catch (error) {
      await client.query('ROLLBACK');
      const message = error instanceof Error ? error.message : 'Invalid CSR';
      return reply.status(400).send({ error: message });
    }

    await client.query(
      `INSERT INTO agent_certificates
       (tenant_id, server_id, serial_number, fingerprint_sha256, subject_cn, not_before, not_after)
       VALUES ($1, $2, $3, $4, $5, $6, $7)`,
      [
        record.tenant_id,
        record.server_id,
        signed.serialNumber,
        signed.fingerprintSha256,
        signed.subjectCn,
        signed.notBefore.toISOString(),
        signed.notAfter.toISOString(),
      ],
    );

    await client.query(
      `UPDATE servers
       SET agent_enrolled_at = COALESCE(agent_enrolled_at, now()),
           agent_last_seen_at = now(),
           agent_version = COALESCE($3, agent_version),
           status = CASE WHEN status = 'maintenance' THEN status ELSE 'online' END,
           detected_os = COALESCE($4, detected_os),
           detected_os_version = COALESCE($5, detected_os_version),
           detected_kernel = COALESCE($6, detected_kernel),
           detected_architecture = COALESCE($7, detected_architecture),
           detected_hostname = COALESCE($8, detected_hostname),
           updated_at = now()
       WHERE tenant_id = $1 AND id = $2`,
      [
        record.tenant_id,
        record.server_id,
        body.agentVersion ?? null,
        body.os?.os ?? null,
        body.os?.version ?? null,
        body.os?.kernel ?? null,
        body.os?.architecture ?? null,
        body.os?.hostname ?? null,
      ],
    );

    await client.query('COMMIT');
    const { ingestUrl } = resolveHostAndUrls(request, options);
    return reply.status(201).send({
      serverId: record.server_id,
      tenantId: record.tenant_id,
      certificatePem: signed.certificatePem,
      caCertificatePem: signed.caCertificatePem,
      serialNumber: signed.serialNumber,
      expiresAt: signed.notAfter.toISOString(),
      ingestUrl,
      pushIntervalSeconds: options.pushIntervalSeconds,
    });
  } catch (error) {
    await client.query('ROLLBACK').catch(() => undefined);
    throw error;
  } finally {
    client.release();
  }
}

export function registerAgentControlPlaneRoutes(
  app: FastifyInstance,
  pool: Pool,
  pki: AgentPkiService,
  options: AgentRouteOptions,
) {
  const artifactsDir = options.artifactsDir ?? path.resolve(process.cwd(), '../../agent/dist');
  const installScriptPath =
    options.installScriptPath ?? path.resolve(process.cwd(), '../../scripts/install-agent.sh');

  app.post(
    '/servers/:id/agent/enroll',
    { preHandler: [permissionsGuard(pool, 'servers.write'), serverAccessGuard(pool)] },
    async (request, reply) => {
      const user = request.serverAuth;
      const params = z.object({ id: z.string().uuid() }).parse(request.params);
      const body = z
        .object({
          expiresInMinutes: z.coerce
            .number()
            .int()
            .min(5)
            .max(1440)
            .default(options.enrollTtlMinutes),
          apiUrl: z.string().url().optional(),
          ingestUrl: z.string().url().optional(),
        })
        .parse(request.body ?? {});

      const serverExists = await pool.query(
        'SELECT id FROM servers WHERE tenant_id = $1 AND id = $2',
        [user?.tenantId, params.id],
      );
      if (!serverExists.rows[0]) {
        return reply.status(404).send({ error: 'Server not found' });
      }

      const token = `shb_enroll_${crypto.randomBytes(24).toString('base64url')}`;
      const tokenHash = sha256Hex(token);
      const expiresAt = new Date(Date.now() + body.expiresInMinutes * 60_000);

      await pool.query(
        `INSERT INTO agent_enrollment_tokens (tenant_id, server_id, token_hash, expires_at, created_by)
         VALUES ($1, $2, $3, $4, $5)`,
        [user?.tenantId, params.id, tokenHash, expiresAt.toISOString(), user?.id ?? null],
      );

      const { apiUrl, ingestUrl } = resolveHostAndUrls(
        request,
        options,
        body.apiUrl,
        body.ingestUrl,
      );
      const installCommand = `curl -fsSL ${apiUrl}/agent/install.sh | sh -s -- --api-url ${apiUrl} --ingest-url ${ingestUrl} --token ${token}`;

      return reply.status(201).send({
        serverId: params.id,
        token,
        expiresAt: expiresAt.toISOString(),
        apiUrl,
        ingestUrl,
        installCommand,
      });
    },
  );

  app.get(
    '/servers/:id/agent/telemetry',
    { preHandler: [permissionsGuard(pool, 'servers.read'), serverAccessGuard(pool)] },
    async (request, reply) => {
      const user = request.serverAuth;
      const params = z.object({ id: z.string().uuid() }).parse(request.params);
      const row = await pool.query(
        `SELECT * FROM server_agent_telemetry WHERE tenant_id = $1 AND server_id = $2`,
        [user?.tenantId, params.id],
      );
      return reply.send(row.rows[0] ?? null);
    },
  );

  app.get(
    '/servers/:id/metrics/history',
    { preHandler: [permissionsGuard(pool, 'servers.read'), serverAccessGuard(pool)] },
    async (request, reply) => {
      const user = request.serverAuth;
      const params = z.object({ id: z.string().uuid() }).parse(request.params);
      const query = z
        .object({
          range: z.enum(['1h', '24h', '7d', '30d']).default('1h'),
        })
        .parse(request.query);

      if (!options.prometheus) {
        return reply.status(503).send({ error: 'Prometheus metrics client is not configured' });
      }
      const history = await options.prometheus.queryServerHistory(
        pool,
        user!.tenantId,
        params.id,
        query.range as HistoryRange,
      );
      return reply.send(history);
    },
  );

  app.get('/agent/ca.crt', async (_request, reply) => {
    const caPem = await pki.getCaCertificatePem();
    return reply.header('content-type', 'application/x-pem-file').send(caPem);
  });

  app.get('/agent/install.sh', async (_request, reply) => {
    try {
      const script = await fs.readFile(installScriptPath, 'utf8');
      return reply.header('content-type', 'text/x-shellscript; charset=utf-8').send(script);
    } catch {
      return reply.status(404).send({ error: 'install-agent.sh not found' });
    }
  });

  app.get('/agent/artifacts/:filename', async (request, reply) => {
    const params = z
      .object({ filename: z.string().regex(/^[a-zA-Z0-9._-]+$/) })
      .parse(request.params);
    const fullPath = path.resolve(artifactsDir, params.filename);
    if (!fullPath.startsWith(path.resolve(artifactsDir))) {
      return reply.status(400).send({ error: 'Invalid artifact path' });
    }
    try {
      const data = await fs.readFile(fullPath);
      return reply.header('content-type', 'application/octet-stream').send(data);
    } catch {
      return reply.status(404).send({ error: 'Artifact not found' });
    }
  });

  app.post('/agent/enroll', async (request, reply) =>
    handleAgentEnroll(request, reply, pool, pki, options),
  );
}

export function registerAgentIngestRoutes(
  agentApp: FastifyInstance,
  pool: Pool,
  pki: AgentPkiService,
  options: AgentRouteOptions,
) {
  agentApp.get('/agent/health', async () => ({ status: 'ok', mtls: true }));

  agentApp.get('/agent/ca.crt', async (_request, reply) => {
    const caPem = await pki.getCaCertificatePem();
    return reply.header('content-type', 'application/x-pem-file').send(caPem);
  });

  agentApp.post('/agent/enroll', async (request, reply) =>
    handleAgentEnroll(request, reply, pool, pki, options),
  );

  agentApp.post('/agent/renew', { preHandler: mTlsAgentGuard(pool) }, async (request, reply) => {
    const auth = request.agentAuth!;
    const body = z
      .object({
        csrPem: z.string().min(32),
        agentVersion: z.string().optional(),
      })
      .parse(request.body);

    let signed;
    try {
      signed = await pki.signClientCsr(
        body.csrPem,
        auth.tenantId,
        auth.serverId,
        options.certTtlDays,
      );
    } catch (error) {
      const message = error instanceof Error ? error.message : 'Invalid CSR';
      return reply.status(400).send({ error: message });
    }

    const client = await pool.connect();
    try {
      await client.query('BEGIN');
      await client.query('SELECT set_config($1, $2, true)', ['app.tenant_id', auth.tenantId]);
      await client.query(
        `INSERT INTO agent_certificates
           (tenant_id, server_id, serial_number, fingerprint_sha256, subject_cn, not_before, not_after)
           VALUES ($1, $2, $3, $4, $5, $6, $7)`,
        [
          auth.tenantId,
          auth.serverId,
          signed.serialNumber,
          signed.fingerprintSha256,
          signed.subjectCn,
          signed.notBefore.toISOString(),
          signed.notAfter.toISOString(),
        ],
      );
      // Keep previous cert valid briefly for in-flight requests, then mark superseded.
      await client.query(
        `UPDATE agent_certificates
           SET revoked_at = now() + interval '5 minutes'
           WHERE id = $1 AND revoked_at IS NULL`,
        [auth.certId],
      );
      if (body.agentVersion) {
        await client.query(
          `UPDATE servers SET agent_version = $3, updated_at = now() WHERE tenant_id = $1 AND id = $2`,
          [auth.tenantId, auth.serverId, body.agentVersion],
        );
      }
      await client.query('COMMIT');
    } catch (error) {
      await client.query('ROLLBACK').catch(() => undefined);
      throw error;
    } finally {
      client.release();
    }

    return reply.send({
      certificatePem: signed.certificatePem,
      caCertificatePem: signed.caCertificatePem,
      serialNumber: signed.serialNumber,
      expiresAt: signed.notAfter.toISOString(),
    });
  });

  agentApp.post('/agent/ingest', { preHandler: mTlsAgentGuard(pool) }, async (request, reply) => {
    const auth = request.agentAuth!;
    const batch = agentIngestBatchSchema.parse(request.body);
    const sorted = [...batch.samples].sort(
      (a, b) => new Date(a.collectedAt).getTime() - new Date(b.collectedAt).getTime(),
    );
    const latest = sorted[sorted.length - 1]!;

    const rootMount = latest.mounts.find((m) => m.mountpoint === '/') ?? latest.mounts[0] ?? null;
    const diskTotal = Math.round(rootMount?.totalBytes ?? 0);
    const diskUsed = Math.round(rootMount?.usedBytes ?? 0);
    const diskAvailable = Math.round(rootMount?.availableBytes ?? 0);

    const client = await pool.connect();
    let previousStatus: string | null = null;
    try {
      await client.query('BEGIN');
      await client.query('SELECT set_config($1, $2, true)', ['app.tenant_id', auth.tenantId]);

      const prevServer = await client.query(
        'SELECT status FROM servers WHERE tenant_id = $1 AND id = $2',
        [auth.tenantId, auth.serverId],
      );
      previousStatus = prevServer.rows[0]?.status ? String(prevServer.rows[0].status) : null;

      await client.query(
        `INSERT INTO server_metrics_latest
           (tenant_id, server_id, uptime_seconds, load_1, load_5, load_15,
            memory_total_bytes, memory_used_bytes, memory_available_bytes,
            disk_total_bytes, disk_used_bytes, disk_available_bytes, collected_at)
           VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)
           ON CONFLICT (tenant_id, server_id) DO UPDATE SET
            uptime_seconds = EXCLUDED.uptime_seconds,
            load_1 = EXCLUDED.load_1,
            load_5 = EXCLUDED.load_5,
            load_15 = EXCLUDED.load_15,
            memory_total_bytes = EXCLUDED.memory_total_bytes,
            memory_used_bytes = EXCLUDED.memory_used_bytes,
            memory_available_bytes = EXCLUDED.memory_available_bytes,
            disk_total_bytes = EXCLUDED.disk_total_bytes,
            disk_used_bytes = EXCLUDED.disk_used_bytes,
            disk_available_bytes = EXCLUDED.disk_available_bytes,
            collected_at = EXCLUDED.collected_at`,
        [
          auth.tenantId,
          auth.serverId,
          Math.round(latest.uptimeSeconds),
          latest.load.load1,
          latest.load.load5,
          latest.load.load15,
          Math.round(latest.memory.totalBytes),
          Math.round(latest.memory.usedBytes),
          Math.round(latest.memory.availableBytes),
          diskTotal,
          diskUsed,
          diskAvailable,
          latest.collectedAt,
        ],
      );

      for (const sample of sorted) {
        const sampleRoot =
          sample.mounts.find((m) => m.mountpoint === '/') ?? sample.mounts[0] ?? null;
        const totalNetRx = sample.network.reduce((acc, n) => acc + n.rxBytesPerSec, 0);
        const totalNetTx = sample.network.reduce((acc, n) => acc + n.txBytesPerSec, 0);
        const totalDiskRead = sample.diskIo.reduce((acc, d) => acc + d.readBytesPerSec, 0);
        const totalDiskWrite = sample.diskIo.reduce((acc, d) => acc + d.writeBytesPerSec, 0);
        await client.query(
          `INSERT INTO server_metrics_history
           (tenant_id, server_id, cpu_usage_percent, memory_used_percent, disk_used_percent,
            load_1, network_rx_bytes_per_sec, network_tx_bytes_per_sec,
            disk_read_bytes_per_sec, disk_write_bytes_per_sec, collected_at)
           VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)`,
          [
            auth.tenantId,
            auth.serverId,
            sample.cpu.usagePercent,
            sample.memory.usedPercent,
            sampleRoot?.usedPercent ?? 0,
            sample.load.load1,
            totalNetRx,
            totalNetTx,
            totalDiskRead,
            totalDiskWrite,
            sample.collectedAt,
          ],
        );
      }

      await client.query(
        `INSERT INTO server_agent_telemetry
           (tenant_id, server_id, agent_version, cpu_usage_percent, cpu_user_percent,
            cpu_system_percent, cpu_iowait_percent, cpu_cores,
            swap_total_bytes, swap_used_bytes, swap_free_bytes,
            mounts, disk_io, network, processes, listening_ports, systemd_services, ssh_sessions,
            collected_at)
           VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12::jsonb, $13::jsonb, $14::jsonb, $15::jsonb, $16::jsonb, $17::jsonb, $18::jsonb, $19)
           ON CONFLICT (tenant_id, server_id) DO UPDATE SET
            agent_version = EXCLUDED.agent_version,
            cpu_usage_percent = EXCLUDED.cpu_usage_percent,
            cpu_user_percent = EXCLUDED.cpu_user_percent,
            cpu_system_percent = EXCLUDED.cpu_system_percent,
            cpu_iowait_percent = EXCLUDED.cpu_iowait_percent,
            cpu_cores = EXCLUDED.cpu_cores,
            swap_total_bytes = EXCLUDED.swap_total_bytes,
            swap_used_bytes = EXCLUDED.swap_used_bytes,
            swap_free_bytes = EXCLUDED.swap_free_bytes,
            mounts = EXCLUDED.mounts,
            disk_io = EXCLUDED.disk_io,
            network = EXCLUDED.network,
            processes = EXCLUDED.processes,
            listening_ports = EXCLUDED.listening_ports,
            systemd_services = EXCLUDED.systemd_services,
            ssh_sessions = EXCLUDED.ssh_sessions,
            collected_at = EXCLUDED.collected_at`,
        [
          auth.tenantId,
          auth.serverId,
          batch.agentVersion,
          latest.cpu.usagePercent,
          latest.cpu.userPercent,
          latest.cpu.systemPercent,
          latest.cpu.iowaitPercent,
          latest.cpu.cores,
          Math.round(latest.swap.totalBytes),
          Math.round(latest.swap.usedBytes),
          Math.round(latest.swap.freeBytes),
          JSON.stringify(latest.mounts),
          JSON.stringify(latest.diskIo),
          JSON.stringify(latest.network),
          JSON.stringify(latest.processes),
          JSON.stringify(latest.listeningPorts),
          JSON.stringify(latest.systemdServices),
          JSON.stringify(latest.sshSessions),
          latest.collectedAt,
        ],
      );

      await client.query(
        `INSERT INTO server_poll_failures (tenant_id, server_id, consecutive_failures, last_success_at, last_failure_reason)
           VALUES ($1, $2, 0, now(), NULL)
           ON CONFLICT (tenant_id, server_id) DO UPDATE SET
            consecutive_failures = 0,
            last_success_at = now(),
            last_failure_reason = NULL,
            last_failure_at = server_poll_failures.last_failure_at`,
        [auth.tenantId, auth.serverId],
      );

      await client.query(
        `UPDATE servers
           SET status = CASE WHEN status = 'maintenance' THEN status ELSE 'online' END,
               last_tested_at = now(),
               agent_last_seen_at = now(),
               agent_version = $3,
               detected_os = COALESCE($4, detected_os),
               detected_os_version = COALESCE($5, detected_os_version),
               detected_kernel = COALESCE($6, detected_kernel),
               detected_architecture = COALESCE($7, detected_architecture),
               detected_hostname = COALESCE($8, detected_hostname),
               updated_at = now()
           WHERE tenant_id = $1 AND id = $2`,
        [
          auth.tenantId,
          auth.serverId,
          batch.agentVersion,
          latest.os?.os ?? null,
          latest.os?.version ?? null,
          latest.os?.kernel ?? null,
          latest.os?.architecture ?? null,
          latest.os?.hostname ?? null,
        ],
      );

      await client.query('COMMIT');
    } catch (error) {
      await client.query('ROLLBACK').catch(() => undefined);
      throw error;
    } finally {
      client.release();
    }

    if (options.prometheus) {
      const series = buildAgentPrometheusTimeSeries(auth.tenantId, auth.serverId, sorted);
      await options.prometheus.remoteWrite(series).catch((error) => {
        agentApp.log.warn(error, 'Prometheus remote write failed');
      });
    }

    if (options.redis) {
      const channel = `metrics:${auth.serverId}`;
      if (previousStatus === 'offline') {
        await options.redis
          .publish(
            channel,
            JSON.stringify({
              type: 'server_online',
              serverId: auth.serverId,
              tenantId: auth.tenantId,
              status: 'online',
              timestamp: new Date().toISOString(),
            }),
          )
          .catch(() => undefined);
      }
      await options.redis
        .publish(
          channel,
          JSON.stringify({
            type: 'metrics',
            serverId: auth.serverId,
            tenantId: auth.tenantId,
            status: previousStatus === 'maintenance' ? 'maintenance' : 'online',
            agentVersion: batch.agentVersion,
            collectedAt: latest.collectedAt,
            sample: latest,
          }),
        )
        .catch(() => undefined);
    }

    if (options.onSampleIngested) {
      await Promise.resolve(options.onSampleIngested(auth.tenantId, auth.serverId, latest)).catch(
        (error) => {
          agentApp.log.warn(error, 'Alert sample evaluation failed');
        },
      );
    }

    return reply.send({
      ok: true,
      accepted: batch.samples.length,
      serverTime: new Date().toISOString(),
    });
  });
}
