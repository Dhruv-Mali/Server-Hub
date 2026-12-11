import type { FastifyInstance } from 'fastify';
import type { Pool } from 'pg';
import { z } from 'zod';
import { permissionsGuard, serverAccessGuard } from '../rbac/guard.js';
import { PooledSshGateway, SshTypedError } from './ssh-gateway.js';
import type { CredentialPlaintext } from '../credentials/credentials.js';
import type { CredentialsService } from '../credentials/credentials.js';

export function registerServerRoutes(
  app: FastifyInstance,
  pool: Pool,
  ssh: PooledSshGateway,
  credentials: CredentialsService,
) {
  app.get(
    '/servers',
    { preHandler: permissionsGuard(pool, 'servers.read') },
    async (request, reply) => {
      const user = request.serverAuth;
      const query = z
        .object({
          search: z.string().optional(),
          status: z.enum(['unknown', 'online', 'offline', 'maintenance']).optional(),
          environment: z.string().optional(),
          project: z.string().optional(),
          category: z.string().optional(),
          groupId: z.string().uuid().optional(),
          tagId: z.string().uuid().optional(),
        })
        .parse(request.query);
      const rows = await pool.query(
        `WITH RECURSIVE selected_groups AS (
           SELECT id FROM server_groups WHERE tenant_id = $1 AND id = $7::uuid
           UNION ALL
           SELECT g.id FROM server_groups g JOIN selected_groups sg ON g.parent_id = sg.id WHERE g.tenant_id = $1
         )
         SELECT s.id, s.tenant_id, s.name, s.hostname, s.port, s.username, s.os, s.status,
                s.project, s.environment, s.category,
                s.host_key_fingerprint, s.host_key_algorithm, s.host_key_confirmed,
                s.detected_os, s.detected_os_version, s.detected_kernel, s.detected_architecture,
                s.detected_hostname, s.last_tested_at, s.agent_enrolled_at, s.agent_last_seen_at,
                s.agent_version, s.created_at, s.updated_at,
                COALESCE(
                  (SELECT jsonb_agg(jsonb_build_object('id', g.id, 'name', g.name, 'kind', g.kind) ORDER BY g.name)
                   FROM server_group_members gm
                   JOIN server_groups g ON g.id = gm.group_id AND g.tenant_id = gm.tenant_id
                   WHERE gm.tenant_id = s.tenant_id AND gm.server_id = s.id),
                  '[]'::jsonb
                ) AS groups,
                COALESCE(
                  (SELECT jsonb_agg(jsonb_build_object('id', t.id, 'name', t.name, 'color', t.color) ORDER BY t.name)
                   FROM server_tags st
                   JOIN tags t ON t.id = st.tag_id AND t.tenant_id = st.tenant_id
                   WHERE st.tenant_id = s.tenant_id AND st.server_id = s.id),
                  '[]'::jsonb
                ) AS tags
         FROM servers s
         WHERE s.tenant_id = $1
           AND ($2 = '' OR s.name ILIKE $2 OR s.hostname ILIKE $2 OR COALESCE(s.project,'') ILIKE $2 OR COALESCE(s.category,'') ILIKE $2)
           AND ($3::text IS NULL OR s.status = $3)
           AND ($4::text IS NULL OR lower(COALESCE(s.environment,'')) = lower($4))
           AND ($5::text IS NULL OR lower(COALESCE(s.project,'')) = lower($5))
           AND ($6::text IS NULL OR lower(COALESCE(s.category,'')) = lower($6))
           AND ($7::uuid IS NULL OR EXISTS(
             SELECT 1 FROM server_group_members gm
             WHERE gm.tenant_id = s.tenant_id AND gm.server_id = s.id AND gm.group_id IN (SELECT id FROM selected_groups)
           ))
           AND ($8::uuid IS NULL OR EXISTS(
             SELECT 1 FROM server_tags st
             WHERE st.tenant_id = s.tenant_id AND st.server_id = s.id AND st.tag_id = $8::uuid
           ))
         ORDER BY s.name`,
        [
          user?.tenantId,
          query.search ? `%${query.search}%` : '',
          query.status ?? null,
          query.environment || null,
          query.project || null,
          query.category || null,
          query.groupId ?? null,
          query.tagId ?? null,
        ],
      );
      return reply.send(rows.rows);
    },
  );

  app.post(
    '/servers',
    { preHandler: permissionsGuard(pool, 'servers.write') },
    async (request, reply) => {
      const user = request.serverAuth;
      const body = z
        .object({
          name: z.string().min(1),
          hostname: z.string().min(1),
          port: z.coerce.number().int().min(1).max(65535).default(22),
          os: z.string().optional(),
          status: z.enum(['unknown', 'online', 'offline', 'maintenance']).default('unknown'),
          username: z.string().min(1).default('testuser'),
          project: z.string().nullable().optional(),
          environment: z.string().nullable().optional(),
          category: z.string().nullable().optional(),
          groupIds: z.array(z.string().uuid()).optional(),
          tagIds: z.array(z.string().uuid()).optional(),
        })
        .parse(request.body);
      const row = await pool.query(
        `INSERT INTO servers(tenant_id,name,hostname,port,os,status,username,project,environment,category)
       VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10) RETURNING id,name,hostname,port,os,status,username,project,environment,category`,
        [
          user?.tenantId,
          body.name,
          body.hostname,
          body.port,
          body.os ?? null,
          body.status,
          body.username,
          body.project ?? null,
          body.environment ?? null,
          body.category ?? null,
        ],
      );
      const created = row.rows[0] as { id: string };
      for (const groupId of body.groupIds ?? []) {
        await pool.query(
          `INSERT INTO server_group_members(tenant_id,group_id,server_id) VALUES($1,$2,$3) ON CONFLICT DO NOTHING`,
          [user?.tenantId, groupId, created.id],
        );
      }
      for (const tagId of body.tagIds ?? []) {
        await pool.query(
          `INSERT INTO server_tags(tenant_id,tag_id,server_id) VALUES($1,$2,$3) ON CONFLICT DO NOTHING`,
          [user?.tenantId, tagId, created.id],
        );
      }
      return reply.status(201).send(created);
    },
  );

  app.get(
    '/servers/:id',
    { preHandler: [permissionsGuard(pool, 'servers.read'), serverAccessGuard(pool)] },
    async (request, reply) => {
      const user = request.serverAuth;
      const params = z.object({ id: z.string().uuid() }).parse(request.params);
      const row = await pool.query('SELECT * FROM servers WHERE tenant_id=$1 AND id=$2', [
        user?.tenantId,
        params.id,
      ]);
      return row.rows[0]
        ? reply.send(row.rows[0])
        : reply.status(404).send({ error: 'Server not found' });
    },
  );

  app.patch(
    '/servers/:id',
    { preHandler: [permissionsGuard(pool, 'servers.write'), serverAccessGuard(pool)] },
    async (request, reply) => {
      const user = request.serverAuth;
      const params = z.object({ id: z.string().uuid() }).parse(request.params);
      const body = z
        .object({
          name: z.string().min(1).optional(),
          hostname: z.string().min(1).optional(),
          port: z.coerce.number().int().min(1).max(65535).optional(),
          os: z.string().optional(),
          status: z.enum(['unknown', 'online', 'offline', 'maintenance']).optional(),
          username: z.string().min(1).optional(),
          project: z.string().nullable().optional(),
          environment: z.string().nullable().optional(),
          category: z.string().nullable().optional(),
        })
        .parse(request.body);
      const updated = await pool.query(
        `UPDATE servers SET name=COALESCE($3,name),hostname=COALESCE($4,hostname),port=COALESCE($5,port),
       os=COALESCE($6,os),status=COALESCE($7,status),username=COALESCE($8,username),
       project=CASE WHEN $9::boolean THEN $10 ELSE project END,
       environment=CASE WHEN $11::boolean THEN $12 ELSE environment END,
       category=CASE WHEN $13::boolean THEN $14 ELSE category END,
       updated_at=now()
       WHERE tenant_id=$1 AND id=$2
       RETURNING id,name,hostname,port,os,status,username,project,environment,category`,
        [
          user?.tenantId,
          params.id,
          body.name ?? null,
          body.hostname ?? null,
          body.port ?? null,
          body.os ?? null,
          body.status ?? null,
          body.username ?? null,
          body.project !== undefined,
          body.project ?? null,
          body.environment !== undefined,
          body.environment ?? null,
          body.category !== undefined,
          body.category ?? null,
        ],
      );
      return updated.rows[0]
        ? reply.send(updated.rows[0])
        : reply.status(404).send({ error: 'Server not found' });
    },
  );

  app.delete(
    '/servers/:id',
    { preHandler: [permissionsGuard(pool, 'servers.write'), serverAccessGuard(pool)] },
    async (request, reply) => {
      const user = request.serverAuth;
      const params = z.object({ id: z.string().uuid() }).parse(request.params);
      await pool.query('DELETE FROM servers WHERE tenant_id=$1 AND id=$2', [
        user?.tenantId,
        params.id,
      ]);
      return reply.send({ ok: true });
    },
  );

  app.post(
    '/servers/test-connection',
    { preHandler: permissionsGuard(pool, 'servers.execute') },
    async (request, reply) => {
      const body = z
        .object({
          serverId: z.string().uuid().optional(),
          hostname: z.string().min(1).optional(),
          port: z.coerce.number().int().min(1).max(65535).default(22),
          username: z.string().min(1).optional(),
          confirmFingerprint: z.string().optional(),
          auth: z
            .discriminatedUnion('type', [
              z.object({ type: z.literal('password'), password: z.string().min(1) }),
              z.object({
                type: z.literal('private_key'),
                privateKey: z.string().min(1),
                passphrase: z.string().optional(),
              }),
            ])
            .optional(),
          credentialId: z.string().uuid().optional(),
          timeoutMs: z.coerce.number().int().min(500).max(120000).optional(),
        })
        .parse(request.body);

      const user = request.serverAuth;
      let host = body.hostname;
      let port = body.port;
      let username = body.username;
      let pinnedFingerprint: string | null = null;

      if (body.serverId) {
        const serverAccess = await pool.query(
          `SELECT s.*, EXISTS(SELECT 1 FROM server_permissions sp WHERE sp.tenant_id=$1 AND sp.user_id=$2 AND sp.server_id=$3) AS direct_access,
         EXISTS(SELECT 1 FROM user_roles ur JOIN roles r ON r.id=ur.role_id WHERE ur.tenant_id=$1 AND ur.user_id=$2 AND r.name IN ('Super Administrator','Administrator','Server Administrator')) AS privileged
         FROM servers s WHERE s.tenant_id=$1 AND s.id=$3`,
          [user?.tenantId, user?.id, body.serverId],
        );
        const server = serverAccess.rows[0];
        if (!server) return reply.status(404).send({ error: 'Server not found' });
        if (!server.privileged && !server.direct_access)
          return reply.status(403).send({ error: 'No access to this server' });
        host = server.hostname;
        port = server.port;
        username = server.username ?? username;
        pinnedFingerprint = server.host_key_fingerprint;
      }

      if (!host || !username)
        return reply.status(400).send({ error: 'hostname and username are required' });

      let auth: CredentialPlaintext | undefined = body.auth;
      if (!auth && body.serverId) {
        await credentials.useCredential(body.serverId, async (credential) => {
          auth = credential;
          return undefined;
        });
      }
      if (!auth)
        return reply
          .status(400)
          .send({ error: 'password, private_key, or credentialId auth is required' });

      try {
        const result = await ssh.testConnection({
          hostname: host,
          port,
          username,
          auth,
          pinnedFingerprint,
          confirmedFingerprint: body.confirmFingerprint,
          timeoutMs: body.timeoutMs,
        });
        if (body.serverId) {
          if (result.status === 'connected') {
            await pool.query(
              `UPDATE servers SET host_key_fingerprint=$3,host_key_algorithm=$4,host_key_confirmed=true,
             detected_os=$5,detected_os_version=$6,detected_kernel=$7,detected_architecture=$8,
             detected_hostname=$9,status='online',last_tested_at=now(),updated_at=now()
             WHERE tenant_id=$1 AND id=$2`,
              [
                user?.tenantId,
                body.serverId,
                result.fingerprint,
                result.hostKeyAlgorithm,
                result.os?.os,
                result.os?.version,
                result.os?.kernel,
                result.os?.architecture,
                result.os?.hostname,
              ],
            );
          } else if (body.confirmFingerprint) {
            await pool.query(
              `UPDATE servers SET host_key_fingerprint=$3,host_key_algorithm=$4,host_key_confirmed=true,updated_at=now()
             WHERE tenant_id=$1 AND id=$2`,
              [user?.tenantId, body.serverId, result.fingerprint, result.hostKeyAlgorithm],
            );
          }
        }
        return reply.send(result);
      } catch (error) {
        if (error instanceof SshTypedError) {
          const status = error.code === 'auth_failed' ? 401 : 502;
          return reply.status(status).send({ code: error.code, message: error.message });
        }
        return reply.status(502).send({ code: 'unreachable', message: 'SSH host is unreachable' });
      }
    },
  );

  app.get(
    '/servers/:id/overview',
    { preHandler: [permissionsGuard(pool, 'servers.read'), serverAccessGuard(pool)] },
    async (request, reply) => {
      const user = request.serverAuth;
      const params = z.object({ id: z.string().uuid() }).parse(request.params);
      const server = await pool.query(
        `SELECT id,name,hostname,port,username,status,host_key_confirmed,host_key_fingerprint,host_key_algorithm,
              detected_os,detected_os_version,detected_kernel,detected_architecture,
              detected_hostname,last_tested_at,agent_enrolled_at,agent_last_seen_at,agent_version,
              created_at,updated_at
       FROM servers WHERE tenant_id=$1 AND id=$2`,
        [user?.tenantId, params.id],
      );
      if (!server.rows[0]) return reply.status(404).send({ error: 'Server not found' });

      const metrics = await pool.query(
        `SELECT uptime_seconds,load_1,load_5,load_15,memory_total_bytes,memory_used_bytes,
              memory_available_bytes,disk_total_bytes,disk_used_bytes,disk_available_bytes,collected_at
       FROM server_metrics_latest WHERE tenant_id=$1 AND server_id=$2`,
        [user?.tenantId, params.id],
      );
      const failures = await pool.query(
        `SELECT consecutive_failures,last_failure_at,last_success_at,last_failure_reason
       FROM server_poll_failures WHERE tenant_id=$1 AND server_id=$2`,
        [user?.tenantId, params.id],
      );
      const telemetryResult = await pool
        .query(
          `SELECT agent_version,cpu_usage_percent,cpu_user_percent,cpu_system_percent,cpu_iowait_percent,
                cpu_cores,swap_total_bytes,swap_used_bytes,swap_free_bytes,
                mounts,disk_io,network,processes,listening_ports,systemd_services,ssh_sessions,collected_at
         FROM server_agent_telemetry WHERE tenant_id=$1 AND server_id=$2`,
          [user?.tenantId, params.id],
        )
        .catch(() => ({ rows: [] as Record<string, unknown>[] }));
      const rawMetrics = metrics.rows[0];
      const normalizedMetrics = rawMetrics
        ? {
            uptime_seconds: Number(rawMetrics.uptime_seconds),
            load_1: Number(rawMetrics.load_1),
            load_5: Number(rawMetrics.load_5),
            load_15: Number(rawMetrics.load_15),
            memory_total_bytes: Number(rawMetrics.memory_total_bytes),
            memory_used_bytes: Number(rawMetrics.memory_used_bytes),
            memory_available_bytes: Number(rawMetrics.memory_available_bytes),
            disk_total_bytes: Number(rawMetrics.disk_total_bytes),
            disk_used_bytes: Number(rawMetrics.disk_used_bytes),
            disk_available_bytes: Number(rawMetrics.disk_available_bytes),
            collected_at: rawMetrics.collected_at,
          }
        : null;
      const rawTelemetry = telemetryResult.rows[0] as Record<string, unknown> | undefined;
      const agentTelemetry = rawTelemetry
        ? {
            ...rawTelemetry,
            cpu_usage_percent: Number(rawTelemetry.cpu_usage_percent),
            cpu_user_percent: Number(rawTelemetry.cpu_user_percent),
            cpu_system_percent: Number(rawTelemetry.cpu_system_percent),
            cpu_iowait_percent: Number(rawTelemetry.cpu_iowait_percent),
            cpu_cores: Number(rawTelemetry.cpu_cores),
            swap_total_bytes: Number(rawTelemetry.swap_total_bytes),
            swap_used_bytes: Number(rawTelemetry.swap_used_bytes),
            swap_free_bytes: Number(rawTelemetry.swap_free_bytes),
          }
        : null;
      const polling = failures.rows[0] ?? {
        consecutive_failures: 0,
        last_failure_at: null,
        last_success_at: null,
        last_failure_reason: null,
      };
      const lastSeenTimestamps = [
        normalizedMetrics?.collected_at,
        polling.last_success_at,
        server.rows[0].last_tested_at,
        server.rows[0].agent_last_seen_at,
      ]
        .filter(Boolean)
        .map((value) => new Date(value as string | Date).getTime())
        .filter((value) => Number.isFinite(value));
      const lastSeenAt = lastSeenTimestamps.length
        ? new Date(Math.max(...lastSeenTimestamps)).toISOString()
        : null;
      return reply.send({
        server: server.rows[0],
        metrics: normalizedMetrics,
        agentTelemetry,
        polling,
        lastSeenAt,
      });
    },
  );
}
