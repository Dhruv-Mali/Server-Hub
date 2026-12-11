import type { FastifyInstance, FastifyReply } from 'fastify';
import type { Pool } from 'pg';
import { z } from 'zod';
import { appendAuditLog } from '../audit/writer.js';
import type { CredentialsService } from '../credentials/credentials.js';
import type { ServerConnectionInfo } from '../files/sftp.js';
import { permissionsGuard, serverAccessGuard } from '../rbac/guard.js';
import { resolveSudoStdinProvider } from '../system/routes.js';
import {
  createSshCommandRunner,
  defaultSshCommandRunner,
  type SshCommandRunner,
} from '../system/ssh.js';
import { CommandValidationError } from '../system/templates.js';
import {
  buildContainerActionCommand,
  buildContainerListCommand,
  buildContainerLogsCommand,
  parseContainerListOutput,
} from './templates.js';

export interface ContainerRouteOptions {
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

function handleContainerError(error: unknown, reply: FastifyReply) {
  if (error instanceof CommandValidationError) {
    return reply.status(400).send({ error: error.message, code: error.code });
  }
  const err = error as Error & { statusCode?: number };
  const statusCode =
    typeof err?.statusCode === 'number' && err.statusCode >= 400 && err.statusCode < 600
      ? err.statusCode
      : 500;
  return reply.status(statusCode).send({ error: err?.message || 'Remote Docker command failed' });
}

export function registerContainerRoutes(
  app: FastifyInstance,
  pool: Pool,
  credentials: CredentialsService,
  options: ContainerRouteOptions = {},
) {
  const runCommand = createSshCommandRunner(
    credentials,
    options.commandRunner ?? defaultSshCommandRunner,
  );

  // List Docker containers (with optional sudo fallback if user is not in docker group)
  app.get(
    '/servers/:id/containers',
    { preHandler: [permissionsGuard(pool, 'servers.read'), serverAccessGuard(pool)] },
    async (request, reply) => {
      const user = request.serverAuth!;
      const params = z.object({ id: z.string().uuid() }).parse(request.params);
      const query = z
        .object({
          search: z.string().optional(),
          state: z.enum(['all', 'running', 'exited', 'paused']).default('all'),
        })
        .parse(request.query);

      const server = await loadServer(pool, user.tenantId, params.id);
      if (!server) return reply.status(404).send({ error: 'Server not found' });

      try {
        const res = await runCommand(server, buildContainerListCommand(), 20_000);
        const parsed = parseContainerListOutput(res.stdout, res.stderr, res.exitCode);
        const q = (query.search ?? '').trim().toLowerCase();
        const filtered = parsed.containers.filter((c) => {
          if (query.state !== 'all' && c.state !== query.state) return false;
          if (!q) return true;
          return (
            c.name.toLowerCase().includes(q) ||
            c.image.toLowerCase().includes(q) ||
            c.shortId.toLowerCase().includes(q) ||
            (c.composeProject ?? '').toLowerCase().includes(q)
          );
        });
        return reply.send({
          dockerAvailable: parsed.dockerAvailable,
          permissionDenied: parsed.permissionDenied,
          message: parsed.message,
          containers: filtered,
          total: parsed.containers.length,
          fetchedAt: new Date().toISOString(),
        });
      } catch (error) {
        return handleContainerError(error, reply);
      }
    },
  );

  // Start, stop, or restart a Docker container
  app.post(
    '/servers/:id/containers/:containerId/:action',
    { preHandler: [permissionsGuard(pool, 'services.manage'), serverAccessGuard(pool)] },
    async (request, reply) => {
      const user = request.serverAuth!;
      const params = z
        .object({ id: z.string().uuid(), containerId: z.string(), action: z.string() })
        .parse(request.params);
      const body = z
        .object({
          sudoPassword: z.string().min(1).max(512).optional(),
          useSshPasswordForSudo: z.boolean().optional(),
        })
        .parse(request.body ?? {});

      const wantsStdinSudo = Boolean(body.sudoPassword || body.useSshPasswordForSudo);
      let built: ReturnType<typeof buildContainerActionCommand>;
      try {
        built = buildContainerActionCommand(params.containerId, params.action, wantsStdinSudo);
      } catch (error) {
        return handleContainerError(error, reply);
      }

      const server = await loadServer(pool, user.tenantId, params.id);
      if (!server) return reply.status(404).send({ error: 'Server not found' });

      try {
        const stdinProvider = resolveSudoStdinProvider(
          body.sudoPassword,
          body.useSshPasswordForSudo,
        );
        const res = await runCommand(server, built.command, 30_000, undefined, stdinProvider);
        if (res.exitCode !== 0) {
          await appendAuditLog(pool, {
            tenantId: user.tenantId,
            actorId: user.id,
            action: `containers.${built.action}`,
            resourceType: 'docker_container',
            resourceId: `${params.id}:${built.containerId}`,
            metadata: {
              serverId: params.id,
              containerId: built.containerId,
              action: built.action,
              exitCode: res.exitCode,
              stderr: res.stderr.trim(),
              status: 502,
            },
          }).catch(() => undefined);

          return reply.status(502).send({
            error:
              res.stderr.trim() ||
              res.stdout.trim() ||
              `docker ${built.action} ${built.containerId} failed`,
            code: 'remote_command_failed',
            exitCode: res.exitCode,
          });
        }

        await appendAuditLog(pool, {
          tenantId: user.tenantId,
          actorId: user.id,
          action: `containers.${built.action}`,
          resourceType: 'docker_container',
          resourceId: `${params.id}:${built.containerId}`,
          metadata: {
            serverId: params.id,
            containerId: built.containerId,
            action: built.action,
            status: 200,
          },
        }).catch(() => undefined);

        return reply.send({
          ok: true,
          containerId: built.containerId,
          action: built.action,
          output: res.stdout.trim(),
        });
      } catch (error) {
        return handleContainerError(error, reply);
      }
    },
  );

  // Fetch recent container logs
  app.get(
    '/servers/:id/containers/:containerId/logs',
    { preHandler: [permissionsGuard(pool, 'servers.read'), serverAccessGuard(pool)] },
    async (request, reply) => {
      const user = request.serverAuth!;
      const params = z
        .object({ id: z.string().uuid(), containerId: z.string() })
        .parse(request.params);
      const query = z
        .object({
          lines: z.union([z.string(), z.number()]).optional(),
        })
        .parse(request.query);

      let built: ReturnType<typeof buildContainerLogsCommand>;
      try {
        built = buildContainerLogsCommand(params.containerId, query.lines);
      } catch (error) {
        return handleContainerError(error, reply);
      }

      const server = await loadServer(pool, user.tenantId, params.id);
      if (!server) return reply.status(404).send({ error: 'Server not found' });

      try {
        const res = await runCommand(server, built.command, 20_000);
        const rawLogs = (res.stdout || res.stderr).trimEnd();
        return reply.send({
          containerId: built.containerId,
          lines: built.lines,
          rawLogs,
          entries: rawLogs ? rawLogs.split(/\r?\n/) : [],
          exitCode: res.exitCode,
          fetchedAt: new Date().toISOString(),
        });
      } catch (error) {
        return handleContainerError(error, reply);
      }
    },
  );
}
