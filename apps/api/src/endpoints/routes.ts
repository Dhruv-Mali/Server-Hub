import type { FastifyInstance, FastifyReply } from 'fastify';
import type { Pool } from 'pg';
import { z } from 'zod';
import { appendAuditLog } from '../audit/writer.js';
import type { CredentialsService } from '../credentials/credentials.js';
import type { ServerConnectionInfo } from '../files/sftp.js';
import { permissionsGuard, serverAccessGuard } from '../rbac/guard.js';
import {
  createSshCommandRunner,
  defaultSshCommandRunner,
  type SshCommandRunner,
} from '../system/ssh.js';
import { CommandValidationError } from '../system/templates.js';
import {
  buildEndpointProbeCommand,
  parseEndpointProbeOutput,
  validateEndpointInput,
  type EndpointCheckType,
} from './service.js';

export interface EndpointRouteOptions {
  commandRunner?: SshCommandRunner;
}

async function loadServer(
  pool: Pool,
  tenantId: string,
  serverId: string,
): Promise<ServerConnectionInfo | null> {
  const row = await pool.query(
    `SELECT id, hostname, port, username, host_key_fingerprint
     FROM servers
     WHERE tenant_id = $1 AND id = $2
     LIMIT 1`,
    [tenantId, serverId],
  );
  return (row.rows[0] as ServerConnectionInfo | undefined) ?? null;
}

function handleEndpointError(error: unknown, reply: FastifyReply) {
  if (error instanceof CommandValidationError) {
    return reply.status(400).send({ error: error.message, code: error.code });
  }
  const err = error as Error & { statusCode?: number };
  const statusCode =
    typeof err?.statusCode === 'number' && err.statusCode >= 400 && err.statusCode < 600
      ? err.statusCode
      : 500;
  return reply.status(statusCode).send({ error: err?.message || 'Endpoint check failed' });
}

export function registerEndpointRoutes(
  app: FastifyInstance,
  pool: Pool,
  credentials: CredentialsService,
  options: EndpointRouteOptions = {},
) {
  const runCommand = createSshCommandRunner(
    credentials,
    options.commandRunner ?? defaultSshCommandRunner,
  );

  async function probeAndPersist(
    server: ServerConnectionInfo,
    tenantId: string,
    row: {
      id: string;
      check_type: EndpointCheckType;
      target: string;
      expected_status: number;
    },
  ) {
    const cmd = buildEndpointProbeCommand(row.check_type, row.target);
    let parsed;
    try {
      const res = await runCommand(server, cmd, 10_000);
      parsed = parseEndpointProbeOutput(
        row.check_type,
        row.expected_status,
        res.stdout,
        res.stderr,
      );
    } catch (err) {
      parsed = {
        status: 'down' as const,
        statusCode: null,
        latencyMs: null,
        error: err instanceof Error ? err.message : 'SSH check failed',
      };
    }

    const updated = await pool.query(
      `UPDATE server_endpoints
       SET last_status = $3,
           last_status_code = $4,
           last_latency_ms = $5,
           last_error = $6,
           last_checked_at = now(),
           updated_at = now()
       WHERE tenant_id = $1 AND id = $2
       RETURNING id, name, check_type, target, expected_status, last_status, last_status_code, last_latency_ms, last_error, last_checked_at`,
      [tenantId, row.id, parsed.status, parsed.statusCode, parsed.latencyMs, parsed.error],
    );
    return updated.rows[0] ?? null;
  }

  app.get(
    '/servers/:id/endpoints',
    { preHandler: [permissionsGuard(pool, 'servers.read'), serverAccessGuard(pool)] },
    async (request, reply) => {
      const user = request.serverAuth!;
      const params = z.object({ id: z.string().uuid() }).parse(request.params);
      const res = await pool.query(
        `SELECT id, name, check_type, target, expected_status, last_status, last_status_code, last_latency_ms, last_error, last_checked_at
         FROM server_endpoints
         WHERE tenant_id = $1 AND server_id = $2
         ORDER BY name ASC`,
        [user.tenantId, params.id],
      );
      return reply.send({ endpoints: res.rows });
    },
  );

  app.post(
    '/servers/:id/endpoints',
    { preHandler: [permissionsGuard(pool, 'services.manage'), serverAccessGuard(pool)] },
    async (request, reply) => {
      const user = request.serverAuth!;
      const params = z.object({ id: z.string().uuid() }).parse(request.params);
      const rawBody = z
        .object({
          name: z.string(),
          checkType: z.enum(['http', 'tcp']),
          target: z.string(),
          expectedStatus: z.union([z.number(), z.string()]).optional(),
        })
        .parse(request.body ?? {});

      let validated: ReturnType<typeof validateEndpointInput>;
      try {
        validated = validateEndpointInput(rawBody);
      } catch (error) {
        return handleEndpointError(error, reply);
      }

      const server = await loadServer(pool, user.tenantId, params.id);
      if (!server) return reply.status(404).send({ error: 'Server not found' });

      const inserted = await pool.query(
        `INSERT INTO server_endpoints (tenant_id, server_id, name, check_type, target, expected_status)
         VALUES ($1, $2, $3, $4, $5, $6)
         RETURNING id, name, check_type, target, expected_status`,
        [
          user.tenantId,
          params.id,
          validated.name,
          validated.checkType,
          validated.target,
          validated.expectedStatus,
        ],
      );
      const created = inserted.rows[0] as {
        id: string;
        check_type: EndpointCheckType;
        target: string;
        expected_status: number;
      };

      const checked = await probeAndPersist(server, user.tenantId, created);

      await appendAuditLog(pool, {
        tenantId: user.tenantId,
        actorId: user.id,
        action: 'endpoints.create',
        resourceType: 'server_endpoint',
        resourceId: `${params.id}:${created.id}`,
        metadata: {
          serverId: params.id,
          name: validated.name,
          checkType: validated.checkType,
          target: validated.target,
          status: 201,
        },
      }).catch(() => undefined);

      return reply.status(201).send(checked ?? created);
    },
  );

  app.post(
    '/servers/:id/endpoints/:endpointId/check',
    { preHandler: [permissionsGuard(pool, 'servers.read'), serverAccessGuard(pool)] },
    async (request, reply) => {
      const user = request.serverAuth!;
      const params = z
        .object({ id: z.string().uuid(), endpointId: z.string().uuid() })
        .parse(request.params);

      const server = await loadServer(pool, user.tenantId, params.id);
      if (!server) return reply.status(404).send({ error: 'Server not found' });

      const rowRes = await pool.query(
        `SELECT id, check_type, target, expected_status
         FROM server_endpoints
         WHERE tenant_id = $1 AND server_id = $2 AND id = $3
         LIMIT 1`,
        [user.tenantId, params.id, params.endpointId],
      );
      const row = rowRes.rows[0] as
        | {
            id: string;
            check_type: EndpointCheckType;
            target: string;
            expected_status: number;
          }
        | undefined;
      if (!row) return reply.status(404).send({ error: 'Endpoint check not found' });

      const updated = await probeAndPersist(server, user.tenantId, row);
      return reply.send(updated);
    },
  );

  app.delete(
    '/servers/:id/endpoints/:endpointId',
    { preHandler: [permissionsGuard(pool, 'services.manage'), serverAccessGuard(pool)] },
    async (request, reply) => {
      const user = request.serverAuth!;
      const params = z
        .object({ id: z.string().uuid(), endpointId: z.string().uuid() })
        .parse(request.params);

      const deleted = await pool.query(
        `DELETE FROM server_endpoints
         WHERE tenant_id = $1 AND server_id = $2 AND id = $3
         RETURNING id, name`,
        [user.tenantId, params.id, params.endpointId],
      );
      if (!deleted.rows[0]) return reply.status(404).send({ error: 'Endpoint check not found' });

      await appendAuditLog(pool, {
        tenantId: user.tenantId,
        actorId: user.id,
        action: 'endpoints.delete',
        resourceType: 'server_endpoint',
        resourceId: `${params.id}:${params.endpointId}`,
        metadata: { serverId: params.id, name: deleted.rows[0].name, status: 200 },
      }).catch(() => undefined);

      return reply.send({ ok: true });
    },
  );
}
