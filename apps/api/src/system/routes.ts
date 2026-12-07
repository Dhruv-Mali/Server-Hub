import type { FastifyInstance, FastifyReply } from 'fastify';
import type { Pool } from 'pg';
import { z } from 'zod';
import { appendAuditLog } from '../audit/writer.js';
import type { CredentialsService } from '../credentials/credentials.js';
import type { ServerConnectionInfo } from '../files/sftp.js';
import { permissionsGuard, serverAccessGuard } from '../rbac/guard.js';
import { createSshCommandRunner, defaultSshCommandRunner, type SshCommandRunner } from './ssh.js';
import {
  CommandValidationError,
  DESTRUCTIVE_SERVICE_ACTIONS,
  buildProcessKillCommand,
  buildProcessListCommand,
  buildServiceActionCommand,
  buildServiceListCommand,
  buildServiceLogsCommand,
  buildServiceStatusCommand,
  buildSystemLogsCommand,
  parseProcessListOutput,
  parseServiceListOutput,
  parseServiceStatusOutput,
  validateServiceAction,
  validateServiceName,
  type ServiceAction,
} from './templates.js';

export interface SystemRouteOptions {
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

function handleCommandError(error: unknown, reply: FastifyReply) {
  if (error instanceof CommandValidationError) {
    return reply.status(400).send({ error: error.message, code: error.code });
  }
  const err = error as Error & { statusCode?: number };
  const statusCode =
    typeof err?.statusCode === 'number' && err.statusCode >= 400 && err.statusCode < 600
      ? err.statusCode
      : 500;
  return reply.status(statusCode).send({ error: err?.message || 'Remote command failed' });
}

export function registerSystemRoutes(
  app: FastifyInstance,
  pool: Pool,
  credentials: CredentialsService,
  options: SystemRouteOptions = {},
) {
  const runCommand = createSshCommandRunner(
    credentials,
    options.commandRunner ?? defaultSshCommandRunner,
  );

  // List systemd services with state filtering and search
  app.get(
    '/servers/:id/services',
    { preHandler: [permissionsGuard(pool, 'servers.read'), serverAccessGuard(pool)] },
    async (request, reply) => {
      const user = request.serverAuth!;
      const params = z.object({ id: z.string().uuid() }).parse(request.params);
      const query = z
        .object({
          search: z.string().optional(),
          state: z.enum(['all', 'active', 'inactive', 'failed']).default('all'),
        })
        .parse(request.query);

      const server = await loadServer(pool, user.tenantId, params.id);
      if (!server) return reply.status(404).send({ error: 'Server not found' });

      try {
        const res = await runCommand(server, buildServiceListCommand());
        const parsed = parseServiceListOutput(res.stdout, res.stderr, res.exitCode);

        const q = (query.search ?? '').trim().toLowerCase();
        const filtered = parsed.services.filter((svc) => {
          if (query.state === 'active' && svc.activeState !== 'active') return false;
          if (query.state === 'inactive' && svc.activeState === 'active') return false;
          if (query.state === 'failed' && svc.activeState !== 'failed') return false;
          if (!q) return true;
          return (
            svc.unit.toLowerCase().includes(q) ||
            svc.name.toLowerCase().includes(q) ||
            svc.description.toLowerCase().includes(q)
          );
        });

        return reply.send({
          systemdAvailable: parsed.systemdAvailable,
          message: parsed.message,
          services: filtered,
          total: parsed.services.length,
          fetchedAt: new Date().toISOString(),
        });
      } catch (error) {
        return handleCommandError(error, reply);
      }
    },
  );

  // Detailed systemd unit status
  app.get(
    '/servers/:id/services/:name/status',
    { preHandler: [permissionsGuard(pool, 'servers.read'), serverAccessGuard(pool)] },
    async (request, reply) => {
      const user = request.serverAuth!;
      const params = z.object({ id: z.string().uuid(), name: z.string() }).parse(request.params);

      let built: ReturnType<typeof buildServiceStatusCommand>;
      try {
        built = buildServiceStatusCommand(params.name);
      } catch (error) {
        return handleCommandError(error, reply);
      }

      const server = await loadServer(pool, user.tenantId, params.id);
      if (!server) return reply.status(404).send({ error: 'Server not found' });

      try {
        const res = await runCommand(server, built.command);
        const status = parseServiceStatusOutput(built.service, res.stdout, res.stderr);
        return reply.send({
          ...status,
          exitCode: res.exitCode,
          fetchedAt: new Date().toISOString(),
        });
      } catch (error) {
        return handleCommandError(error, reply);
      }
    },
  );

  // System-wide logs (journalctl, dmesg, auth, syslog, package activity)
  app.get(
    '/servers/:id/logs',
    { preHandler: [permissionsGuard(pool, 'servers.read'), serverAccessGuard(pool)] },
    async (request, reply) => {
      const user = request.serverAuth!;
      const params = z.object({ id: z.string().uuid() }).parse(request.params);
      const query = z
        .object({
          source: z.string().optional(),
          unit: z.string().optional(),
          lines: z.union([z.string(), z.number()]).optional(),
          since: z.string().optional(),
          priority: z.string().optional(),
          search: z.string().optional(),
        })
        .parse(request.query);

      let built: ReturnType<typeof buildSystemLogsCommand>;
      try {
        built = buildSystemLogsCommand(query);
      } catch (error) {
        return handleCommandError(error, reply);
      }

      const server = await loadServer(pool, user.tenantId, params.id);
      if (!server) return reply.status(404).send({ error: 'Server not found' });

      try {
        const res = await runCommand(server, built.command);
        const rawLogs = (res.stdout || res.stderr).trimEnd();
        const entries = rawLogs ? rawLogs.split(/\r?\n/) : [];
        return reply.send({
          source: built.source,
          label: built.label,
          unit: built.unit?.unitName ?? null,
          lines: built.options.lines,
          search: built.search ?? null,
          entries,
          rawLogs,
          exitCode: res.exitCode,
          fetchedAt: new Date().toISOString(),
        });
      } catch (error) {
        return handleCommandError(error, reply);
      }
    },
  );

  // Systemd service logs via journalctl
  app.get(
    '/servers/:id/services/:name/logs',
    { preHandler: [permissionsGuard(pool, 'servers.read'), serverAccessGuard(pool)] },
    async (request, reply) => {
      const user = request.serverAuth!;
      const params = z.object({ id: z.string().uuid(), name: z.string() }).parse(request.params);
      const query = z
        .object({
          lines: z.union([z.string(), z.number()]).optional(),
          since: z.string().optional(),
          priority: z.string().optional(),
        })
        .parse(request.query);

      let built: ReturnType<typeof buildServiceLogsCommand>;
      try {
        built = buildServiceLogsCommand(params.name, query);
      } catch (error) {
        return handleCommandError(error, reply);
      }

      const server = await loadServer(pool, user.tenantId, params.id);
      if (!server) return reply.status(404).send({ error: 'Server not found' });

      try {
        const res = await runCommand(server, built.command);
        const rawLogs = (res.stdout || res.stderr).trimEnd();
        const entries = rawLogs ? rawLogs.split(/\r?\n/) : [];
        return reply.send({
          unit: built.service.unitName,
          name: built.service.baseName,
          isCritical: built.service.isCritical,
          lines: built.options.lines,
          entries,
          rawLogs,
          exitCode: res.exitCode,
          fetchedAt: new Date().toISOString(),
        });
      } catch (error) {
        return handleCommandError(error, reply);
      }
    },
  );

  // Perform service lifecycle action (start, stop, restart, enable, disable)
  app.post(
    '/servers/:id/services/:name/:action',
    { preHandler: [permissionsGuard(pool, 'services.manage'), serverAccessGuard(pool)] },
    async (request, reply) => {
      const user = request.serverAuth!;
      const params = z
        .object({ id: z.string().uuid(), name: z.string(), action: z.string() })
        .parse(request.params);
      const body = z
        .object({
          confirmCritical: z.boolean().optional(),
          confirmService: z.string().optional(),
        })
        .parse(request.body ?? {});

      let service: ReturnType<typeof validateServiceName>;
      let action: ServiceAction;
      let built: ReturnType<typeof buildServiceActionCommand>;
      try {
        service = validateServiceName(params.name);
        action = validateServiceAction(params.action);
        built = buildServiceActionCommand(action, params.name);
      } catch (error) {
        return handleCommandError(error, reply);
      }

      if (service.isCritical && DESTRUCTIVE_SERVICE_ACTIONS.includes(action)) {
        const typed = (body.confirmService ?? '').trim().toLowerCase();
        const matchesService =
          typed === service.baseName || typed === service.unitName.toLowerCase();
        if (!body.confirmCritical || !matchesService) {
          return reply.status(409).send({
            error: `Extra confirmation required before performing '${action}' on critical service '${service.unitName}'`,
            code: 'critical_service_confirmation_required',
            service: service.unitName,
            baseName: service.baseName,
            action,
          });
        }
      }

      const server = await loadServer(pool, user.tenantId, params.id);
      if (!server) return reply.status(404).send({ error: 'Server not found' });

      try {
        const actionRes = await runCommand(server, built.command);
        if (actionRes.exitCode !== 0) {
          await appendAuditLog(pool, {
            tenantId: user.tenantId,
            actorId: user.id,
            action: `services.${action}`,
            resourceType: 'systemd_service',
            resourceId: `${params.id}:${service.unitName}`,
            metadata: {
              serverId: params.id,
              unit: service.unitName,
              action,
              isCritical: service.isCritical,
              confirmedCritical: Boolean(body.confirmCritical),
              exitCode: actionRes.exitCode,
              stderr: actionRes.stderr.trim(),
              status: 502,
            },
          }).catch(() => undefined);

          return reply.status(502).send({
            error:
              actionRes.stderr.trim() || actionRes.stdout.trim() || `systemctl ${action} failed`,
            code: 'remote_command_failed',
            exitCode: actionRes.exitCode,
          });
        }

        const statusCmd = buildServiceStatusCommand(service.unitName);
        const statusRes = await runCommand(server, statusCmd.command).catch(() => null);
        const status = statusRes
          ? parseServiceStatusOutput(service, statusRes.stdout, statusRes.stderr)
          : null;

        await appendAuditLog(pool, {
          tenantId: user.tenantId,
          actorId: user.id,
          action: `services.${action}`,
          resourceType: 'systemd_service',
          resourceId: `${params.id}:${service.unitName}`,
          metadata: {
            serverId: params.id,
            unit: service.unitName,
            action,
            isCritical: service.isCritical,
            confirmedCritical: Boolean(body.confirmCritical),
            status: 200,
          },
        }).catch(() => undefined);

        return reply.send({
          ok: true,
          unit: service.unitName,
          action,
          isCritical: service.isCritical,
          output: actionRes.stdout.trim(),
          status,
        });
      } catch (error) {
        return handleCommandError(error, reply);
      }
    },
  );

  // List processes with search & server/client sorting support
  app.get(
    '/servers/:id/processes',
    { preHandler: [permissionsGuard(pool, 'servers.read'), serverAccessGuard(pool)] },
    async (request, reply) => {
      const user = request.serverAuth!;
      const params = z.object({ id: z.string().uuid() }).parse(request.params);
      const query = z
        .object({
          search: z.string().optional(),
          sort: z.enum(['pid', 'cpu', 'mem', 'user', 'command']).default('cpu'),
          order: z.enum(['asc', 'desc']).default('desc'),
          limit: z.coerce.number().int().min(10).max(500).default(200),
        })
        .parse(request.query);

      const server = await loadServer(pool, user.tenantId, params.id);
      if (!server) return reply.status(404).send({ error: 'Server not found' });

      try {
        const res = await runCommand(server, buildProcessListCommand());
        const parsed = parseProcessListOutput(res.stdout);

        const q = (query.search ?? '').trim().toLowerCase();
        const filtered = parsed.filter((proc) => {
          if (!q) return true;
          return (
            String(proc.pid).includes(q) ||
            proc.user.toLowerCase().includes(q) ||
            proc.command.toLowerCase().includes(q) ||
            proc.args.toLowerCase().includes(q)
          );
        });

        const dir = query.order === 'asc' ? 1 : -1;
        filtered.sort((a, b) => {
          switch (query.sort) {
            case 'pid':
              return (a.pid - b.pid) * dir;
            case 'mem':
              return (a.memPercent - b.memPercent || a.rssBytes - b.rssBytes) * dir;
            case 'user':
              return a.user.localeCompare(b.user) * dir;
            case 'command':
              return a.command.localeCompare(b.command) * dir;
            case 'cpu':
            default:
              return (a.cpuPercent - b.cpuPercent) * dir;
          }
        });

        return reply.send({
          processes: filtered.slice(0, query.limit),
          total: parsed.length,
          filteredTotal: filtered.length,
          fetchedAt: new Date().toISOString(),
        });
      } catch (error) {
        return handleCommandError(error, reply);
      }
    },
  );

  // Terminate a remote process with strict PID + signal validation and permission check
  app.post(
    '/servers/:id/processes/:pid/kill',
    { preHandler: [permissionsGuard(pool, 'processes.kill'), serverAccessGuard(pool)] },
    async (request, reply) => {
      const user = request.serverAuth!;
      const params = z.object({ id: z.string().uuid(), pid: z.string() }).parse(request.params);
      const body = z.object({ signal: z.string().optional() }).parse(request.body ?? {});

      let built: ReturnType<typeof buildProcessKillCommand>;
      try {
        built = buildProcessKillCommand(params.pid, body.signal);
      } catch (error) {
        return handleCommandError(error, reply);
      }

      const server = await loadServer(pool, user.tenantId, params.id);
      if (!server) return reply.status(404).send({ error: 'Server not found' });

      try {
        const res = await runCommand(server, built.command);
        if (res.exitCode !== 0) {
          await appendAuditLog(pool, {
            tenantId: user.tenantId,
            actorId: user.id,
            action: 'processes.kill',
            resourceType: 'process',
            resourceId: `${params.id}:${built.pid}`,
            metadata: {
              serverId: params.id,
              pid: built.pid,
              signal: built.signal,
              exitCode: res.exitCode,
              stderr: res.stderr.trim(),
              status: 502,
            },
          }).catch(() => undefined);

          return reply.status(502).send({
            error: res.stderr.trim() || `kill ${built.signal} ${built.pid} failed`,
            code: 'remote_command_failed',
            exitCode: res.exitCode,
          });
        }

        await appendAuditLog(pool, {
          tenantId: user.tenantId,
          actorId: user.id,
          action: 'processes.kill',
          resourceType: 'process',
          resourceId: `${params.id}:${built.pid}`,
          metadata: {
            serverId: params.id,
            pid: built.pid,
            signal: built.signal,
            status: 200,
          },
        }).catch(() => undefined);

        return reply.send({ ok: true, pid: built.pid, signal: built.signal });
      } catch (error) {
        return handleCommandError(error, reply);
      }
    },
  );
}
