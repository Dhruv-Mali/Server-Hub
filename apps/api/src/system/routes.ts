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
  buildCustomServiceActionCommand,
  buildCustomServiceDefinition,
  buildCustomServiceDiscoveryCommand,
  buildCustomServiceProbeCommand,
  buildProcessKillCommand,
  buildProcessListCommand,
  buildServiceActionCommand,
  buildServiceListCommand,
  buildServiceLogsCommand,
  buildServiceStatusCommand,
  buildSystemLogsCommand,
  parseCustomServiceDiscoveryOutput,
  parseCustomServiceProbeOutput,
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

export function resolveSudoStdinProvider(sudoPassword?: string, useSshPasswordForSudo?: boolean) {
  if (sudoPassword) {
    return `${sudoPassword}\n`;
  }
  if (useSshPasswordForSudo) {
    return (auth: { type: string; password?: string }) => {
      if (auth.type !== 'password' || !auth.password) {
        throw new CommandValidationError(
          'This server uses an SSH key; enter a sudo password manually.',
        );
      }
      return `${auth.password}\n`;
    };
  }
  return undefined;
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
          sudoPassword: z.string().min(1).max(512).optional(),
          useSshPasswordForSudo: z.boolean().optional(),
        })
        .parse(request.body ?? {});

      const wantsStdinSudo = Boolean(body.sudoPassword || body.useSshPasswordForSudo);

      let service: ReturnType<typeof validateServiceName>;
      let action: ServiceAction;
      let built: ReturnType<typeof buildServiceActionCommand>;
      try {
        service = validateServiceName(params.name);
        action = validateServiceAction(params.action);
        built = buildServiceActionCommand(action, params.name, wantsStdinSudo);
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
        const stdinProvider = resolveSudoStdinProvider(
          body.sudoPassword,
          body.useSshPasswordForSudo,
        );

        const actionRes = await runCommand(
          server,
          built.command,
          undefined,
          undefined,
          stdinProvider,
        );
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

  // List custom / path-based services for a server with live process probe status
  app.get(
    '/servers/:id/custom-services',
    { preHandler: [permissionsGuard(pool, 'servers.read'), serverAccessGuard(pool)] },
    async (request, reply) => {
      const user = request.serverAuth!;
      const params = z.object({ id: z.string().uuid() }).parse(request.params);

      const server = await loadServer(pool, user.tenantId, params.id);
      if (!server) return reply.status(404).send({ error: 'Server not found' });

      const rowsRes = await pool.query(
        `SELECT id, name, service_type, install_path, start_command, stop_command, status_pattern, use_sudo, created_at, updated_at
         FROM server_custom_services
         WHERE tenant_id = $1 AND server_id = $2
         ORDER BY name ASC`,
        [user.tenantId, params.id],
      );
      const rows = rowsRes.rows as Array<{
        id: string;
        name: string;
        service_type: string;
        install_path: string;
        start_command: string;
        stop_command: string;
        status_pattern: string;
        use_sudo: boolean;
        created_at: string;
        updated_at: string;
      }>;

      let statusMap = new Map<string, { running: boolean; pids: number[] }>();
      let probeAvailable = true;
      if (rows.length > 0) {
        try {
          const res = await runCommand(server, buildCustomServiceProbeCommand());
          statusMap = parseCustomServiceProbeOutput(
            res.stdout,
            rows.map((r) => ({ id: r.id, statusPattern: r.status_pattern })),
          );
        } catch {
          probeAvailable = false;
        }
      }

      return reply.send({
        probeAvailable,
        services: rows.map((r) => {
          const st = statusMap.get(r.id);
          return {
            id: r.id,
            name: r.name,
            serviceType: r.service_type,
            installPath: r.install_path,
            startCommand: r.start_command,
            stopCommand: r.stop_command,
            statusPattern: r.status_pattern,
            useSudo: r.use_sudo,
            running: probeAvailable ? Boolean(st?.running) : null,
            pids: st?.pids ?? [],
            updatedAt: r.updated_at,
          };
        }),
        fetchedAt: new Date().toISOString(),
      });
    },
  );

  // Auto-discover custom-installed Tomcat / Solr / init.d services on the target server
  app.post(
    '/servers/:id/custom-services/discover',
    { preHandler: [permissionsGuard(pool, 'servers.read'), serverAccessGuard(pool)] },
    async (request, reply) => {
      const user = request.serverAuth!;
      const params = z.object({ id: z.string().uuid() }).parse(request.params);

      const server = await loadServer(pool, user.tenantId, params.id);
      if (!server) return reply.status(404).send({ error: 'Server not found' });

      try {
        const res = await runCommand(server, buildCustomServiceDiscoveryCommand(), 20_000);
        const suggestions = parseCustomServiceDiscoveryOutput(res.stdout);
        return reply.send({ suggestions, fetchedAt: new Date().toISOString() });
      } catch (error) {
        return handleCommandError(error, reply);
      }
    },
  );

  // Register a custom path-based service on a server
  app.post(
    '/servers/:id/custom-services',
    { preHandler: [permissionsGuard(pool, 'services.manage'), serverAccessGuard(pool)] },
    async (request, reply) => {
      const user = request.serverAuth!;
      const params = z.object({ id: z.string().uuid() }).parse(request.params);
      const rawBody = z
        .object({
          name: z.string(),
          serviceType: z.string().optional(),
          installPath: z.string().optional(),
          startCommand: z.string().optional(),
          stopCommand: z.string().optional(),
          statusPattern: z.string().optional(),
          useSudo: z.boolean().optional(),
        })
        .parse(request.body ?? {});

      let def: ReturnType<typeof buildCustomServiceDefinition>;
      try {
        def = buildCustomServiceDefinition(rawBody);
      } catch (error) {
        return handleCommandError(error, reply);
      }

      const server = await loadServer(pool, user.tenantId, params.id);
      if (!server) return reply.status(404).send({ error: 'Server not found' });

      const inserted = await pool.query(
        `INSERT INTO server_custom_services
           (tenant_id, server_id, name, service_type, install_path, start_command, stop_command, status_pattern, use_sudo)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
         RETURNING id, name, service_type, install_path, start_command, stop_command, status_pattern, use_sudo, created_at, updated_at`,
        [
          user.tenantId,
          params.id,
          def.name,
          def.serviceType,
          def.installPath,
          def.startCommand,
          def.stopCommand,
          def.statusPattern,
          def.useSudo,
        ],
      );
      const row = inserted.rows[0] as Record<string, unknown>;

      await appendAuditLog(pool, {
        tenantId: user.tenantId,
        actorId: user.id,
        action: 'custom_services.create',
        resourceType: 'custom_service',
        resourceId: `${params.id}:${String(row.id)}`,
        metadata: {
          serverId: params.id,
          name: def.name,
          serviceType: def.serviceType,
          installPath: def.installPath,
          status: 201,
        },
      }).catch(() => undefined);

      return reply.status(201).send({
        id: row.id,
        name: row.name,
        serviceType: row.service_type,
        installPath: row.install_path,
        startCommand: row.start_command,
        stopCommand: row.stop_command,
        statusPattern: row.status_pattern,
        useSudo: row.use_sudo,
      });
    },
  );

  // Remove a custom service entry
  app.delete(
    '/servers/:id/custom-services/:customId',
    { preHandler: [permissionsGuard(pool, 'services.manage'), serverAccessGuard(pool)] },
    async (request, reply) => {
      const user = request.serverAuth!;
      const params = z
        .object({ id: z.string().uuid(), customId: z.string().uuid() })
        .parse(request.params);

      const deleted = await pool.query(
        `DELETE FROM server_custom_services
         WHERE tenant_id = $1 AND server_id = $2 AND id = $3
         RETURNING id, name`,
        [user.tenantId, params.id, params.customId],
      );
      if (!deleted.rows[0]) {
        return reply.status(404).send({ error: 'Custom service not found' });
      }

      await appendAuditLog(pool, {
        tenantId: user.tenantId,
        actorId: user.id,
        action: 'custom_services.delete',
        resourceType: 'custom_service',
        resourceId: `${params.id}:${params.customId}`,
        metadata: { serverId: params.id, name: deleted.rows[0].name, status: 200 },
      }).catch(() => undefined);

      return reply.send({ ok: true });
    },
  );

  // Start, stop, or restart a custom path-based service
  app.post(
    '/servers/:id/custom-services/:customId/:action',
    { preHandler: [permissionsGuard(pool, 'services.manage'), serverAccessGuard(pool)] },
    async (request, reply) => {
      const user = request.serverAuth!;
      const params = z
        .object({ id: z.string().uuid(), customId: z.string().uuid(), action: z.string() })
        .parse(request.params);
      const body = z
        .object({
          sudoPassword: z.string().min(1).max(512).optional(),
          useSshPasswordForSudo: z.boolean().optional(),
        })
        .parse(request.body ?? {});

      const svcRes = await pool.query(
        `SELECT id, name, service_type, install_path, start_command, stop_command, status_pattern, use_sudo
         FROM server_custom_services
         WHERE tenant_id = $1 AND server_id = $2 AND id = $3
         LIMIT 1`,
        [user.tenantId, params.id, params.customId],
      );
      const svc = svcRes.rows[0] as
        | {
            id: string;
            name: string;
            start_command: string;
            stop_command: string;
            status_pattern: string;
            use_sudo: boolean;
          }
        | undefined;
      if (!svc) return reply.status(404).send({ error: 'Custom service not found' });

      const wantsStdinSudo = Boolean(body.sudoPassword || body.useSshPasswordForSudo);
      let built: ReturnType<typeof buildCustomServiceActionCommand>;
      try {
        built = buildCustomServiceActionCommand(
          {
            startCommand: svc.start_command,
            stopCommand: svc.stop_command,
            useSudo: svc.use_sudo,
          },
          params.action,
          wantsStdinSudo,
        );
      } catch (error) {
        return handleCommandError(error, reply);
      }

      const server = await loadServer(pool, user.tenantId, params.id);
      if (!server) return reply.status(404).send({ error: 'Server not found' });

      try {
        const stdinProvider = svc.use_sudo
          ? resolveSudoStdinProvider(body.sudoPassword, body.useSshPasswordForSudo)
          : undefined;
        const actionRes = await runCommand(server, built.command, 30_000, undefined, stdinProvider);
        if (actionRes.exitCode !== 0) {
          await appendAuditLog(pool, {
            tenantId: user.tenantId,
            actorId: user.id,
            action: `custom_services.${built.action}`,
            resourceType: 'custom_service',
            resourceId: `${params.id}:${svc.id}`,
            metadata: {
              serverId: params.id,
              name: svc.name,
              action: built.action,
              exitCode: actionRes.exitCode,
              stderr: actionRes.stderr.trim(),
              status: 502,
            },
          }).catch(() => undefined);

          return reply.status(502).send({
            error:
              actionRes.stderr.trim() ||
              actionRes.stdout.trim() ||
              `Failed to ${built.action} ${svc.name}`,
            code: 'remote_command_failed',
            exitCode: actionRes.exitCode,
          });
        }

        await appendAuditLog(pool, {
          tenantId: user.tenantId,
          actorId: user.id,
          action: `custom_services.${built.action}`,
          resourceType: 'custom_service',
          resourceId: `${params.id}:${svc.id}`,
          metadata: {
            serverId: params.id,
            name: svc.name,
            action: built.action,
            status: 200,
          },
        }).catch(() => undefined);

        return reply.send({
          ok: true,
          id: svc.id,
          name: svc.name,
          action: built.action,
          output: (actionRes.stdout || actionRes.stderr).trim(),
        });
      } catch (error) {
        return handleCommandError(error, reply);
      }
    },
  );
}
