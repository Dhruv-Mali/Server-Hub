import crypto from 'node:crypto';
import type { FastifyInstance, FastifyReply, FastifyRequest } from 'fastify';
import type { Redis } from 'ioredis';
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
  DETECT_PACKAGE_MANAGER_COMMAND,
  POWER_STATUS_COMMAND,
  buildCheckUpdatesCommand,
  buildListInstalledCommand,
  buildListOutdatedCommand,
  buildNativeHistoryCommand,
  buildPackageExecuteCommand,
  buildPackagePreviewCommand,
  buildPowerExecuteCommand,
  inferPackageManagerFromOs,
  parseDetectedPackageManager,
  parseInstalledPackages,
  parseNativeHistory,
  parseOutdatedPackages,
  parsePackagePreviewOutput,
  validatePackageList,
  type ApprovedOperationAction,
  type PackageAction,
  type PackageManagerKind,
  type PackagePreviewPlan,
  type PowerAction,
} from './managers.js';
import type { JobStreamBus } from './ws.js';

export interface PackageRouteOptions {
  jobBus: JobStreamBus;
  redis?: Redis;
  commandRunner?: SshCommandRunner;
}

interface ServerWithOs extends ServerConnectionInfo {
  os?: string | null;
  detected_os?: string | null;
}

interface ApprovalRecord {
  tenantId: string;
  userId: string;
  serverId: string;
  action: ApprovedOperationAction;
  manager: PackageManagerKind | 'system';
  packages: string[];
  plan: PackagePreviewPlan;
  expiresAt: number;
}

async function loadServer(
  pool: Pool,
  tenantId: string,
  serverId: string,
): Promise<ServerWithOs | null> {
  const row = await pool.query(
    `SELECT id, hostname, port, username, host_key_fingerprint, os, detected_os
     FROM servers
     WHERE tenant_id = $1 AND id = $2
     LIMIT 1`,
    [tenantId, serverId],
  );
  return (row.rows[0] as ServerWithOs | undefined) ?? null;
}

function handlePackageError(error: unknown, reply: FastifyReply) {
  if (error instanceof CommandValidationError) {
    return reply.status(400).send({ error: error.message, code: error.code });
  }
  const err = error as Error & { statusCode?: number; code?: string };
  const statusCode =
    typeof err?.statusCode === 'number' && err.statusCode >= 400 && err.statusCode < 600
      ? err.statusCode
      : 500;
  return reply.status(statusCode).send({
    error: err?.message || 'Package operation failed',
    ...(err?.code ? { code: err.code } : {}),
  });
}

function parsePowerPreview(stdout: string, action: PowerAction): PackagePreviewPlan {
  const uptimeLine = /^UPTIME=(.*)$/m.exec(stdout)?.[1]?.trim() || 'unknown';
  const usersCount = Number(/^USERS=(\d+)/m.exec(stdout)?.[1] ?? '0');
  const warning =
    action === 'reboot'
      ? `Server will reboot immediately (${usersCount} active user session(s), uptime: ${uptimeLine}). Active SSH and agent connections will drop temporarily.`
      : `Server will power off completely (${usersCount} active user session(s), uptime: ${uptimeLine}). Manual console/hypervisor intervention will be required to power it back on.`;
  return {
    manager: 'system',
    action,
    targetPackages: [],
    toInstall: [],
    toUpgrade: [],
    toRemove: [],
    summary: {
      installCount: 0,
      upgradeCount: 0,
      removeCount: 0,
      summaryText: warning,
      rebootRecommended: false,
    },
    rawPreview: stdout.trim() || warning,
  };
}

export function registerPackageRoutes(
  app: FastifyInstance,
  pool: Pool,
  credentials: CredentialsService,
  options: PackageRouteOptions,
) {
  const runCommand = createSshCommandRunner(
    credentials,
    options.commandRunner ?? defaultSshCommandRunner,
  );
  const approvalStore = new Map<string, ApprovalRecord>();
  const activeExecutions = new Set<Promise<void>>();

  app.addHook('onClose', async () => {
    if (activeExecutions.size > 0) {
      await Promise.allSettled([...activeExecutions]);
    }
  });

  async function resolveManager(server: ServerWithOs): Promise<PackageManagerKind> {
    const inferred = inferPackageManagerFromOs(server.detected_os ?? server.os);
    if (inferred) return inferred;
    const probe = await runCommand(server, DETECT_PACKAGE_MANAGER_COMMAND);
    return parseDetectedPackageManager(probe.stdout);
  }

  function startTrackedSshJob(params: {
    tenantId: string;
    userId: string;
    server: ServerWithOs;
    type: string;
    command: string;
    payload: Record<string, unknown>;
    approvalSummary: Record<string, unknown> | null;
    auditActionPrefix: string;
  }) {
    const jobId = crypto.randomUUID();
    const startedAt = new Date().toISOString();

    const promise = (async () => {
      await pool.query(
        `INSERT INTO jobs (id, tenant_id, server_id, created_by, type, status, payload, approval_summary, output_log, started_at)
         VALUES ($1, $2, $3, $4, $5, 'running', $6::jsonb, $7::jsonb, '', now())`,
        [
          jobId,
          params.tenantId,
          params.server.id,
          params.userId,
          params.type,
          JSON.stringify(params.payload),
          params.approvalSummary ? JSON.stringify(params.approvalSummary) : null,
        ],
      );

      options.jobBus.publish({
        type: 'job_status',
        jobId,
        serverId: params.server.id,
        tenantId: params.tenantId,
        status: 'running',
        timestamp: startedAt,
      });

      const chunks: string[] = [];
      let totalChars = 0;
      const pushChunk = (stream: 'stdout' | 'stderr', text: string) => {
        if (totalChars < 1_000_000) {
          chunks.push(text);
          totalChars += text.length;
        }
        const event = {
          type: 'job_log' as const,
          jobId,
          serverId: params.server.id,
          tenantId: params.tenantId,
          stream,
          chunk: text,
          timestamp: new Date().toISOString(),
        };
        options.jobBus.publish(event);
        if (options.redis) {
          void options.redis.publish(`jobs:${jobId}`, JSON.stringify(event)).catch(() => undefined);
        }
      };

      const runPromise = runCommand(params.server, params.command, 600_000, pushChunk)
        .then(async (res) => {
          const finalStatus = res.exitCode === 0 ? 'succeeded' : 'failed';
          const outputLog = chunks.join('') || res.stdout || res.stderr;
          const resultPayload = {
            exitCode: res.exitCode,
            error:
              res.exitCode === 0 ? null : res.stderr.trim() || `Exited with code ${res.exitCode}`,
          };

          await pool.query(
            `UPDATE jobs
             SET status = $2, output_log = $3, result = $4::jsonb, finished_at = now(), updated_at = now()
             WHERE id = $1`,
            [jobId, finalStatus, outputLog, JSON.stringify(resultPayload)],
          );

          options.jobBus.publish({
            type: 'job_status',
            jobId,
            serverId: params.server.id,
            tenantId: params.tenantId,
            status: finalStatus,
            exitCode: res.exitCode,
            error: resultPayload.error ?? undefined,
            timestamp: new Date().toISOString(),
          });

          await appendAuditLog(pool, {
            tenantId: params.tenantId,
            actorId: params.userId,
            action: `${params.auditActionPrefix}.${finalStatus}`,
            resourceType: 'server_job',
            resourceId: jobId,
            metadata: {
              serverId: params.server.id,
              jobId,
              exitCode: res.exitCode,
              status: finalStatus === 'succeeded' ? 200 : 500,
            },
          }).catch(() => undefined);
        })
        .catch(async (err) => {
          const msg = err instanceof Error ? err.message : 'Job execution failed';
          const outputLog = `${chunks.join('')}\n${msg}`.trim();
          await pool.query(
            `UPDATE jobs
             SET status = 'failed', output_log = $2, result = $3::jsonb, finished_at = now(), updated_at = now()
             WHERE id = $1`,
            [jobId, outputLog, JSON.stringify({ error: msg })],
          );
          options.jobBus.publish({
            type: 'job_status',
            jobId,
            serverId: params.server.id,
            tenantId: params.tenantId,
            status: 'failed',
            error: msg,
            timestamp: new Date().toISOString(),
          });
        });

      const tracked = runPromise.finally(() => {
        activeExecutions.delete(tracked);
      });
      activeExecutions.add(tracked);
    })();

    return promise.then(() => ({ jobId, startedAt }));
  }

  // List installed & outdated packages for a server (APT or DNF/YUM unified)
  app.get(
    '/servers/:id/packages',
    { preHandler: [permissionsGuard(pool, 'servers.read'), serverAccessGuard(pool)] },
    async (request, reply) => {
      const user = request.serverAuth!;
      const params = z.object({ id: z.string().uuid() }).parse(request.params);
      const query = z
        .object({
          tab: z.enum(['all', 'installed', 'updates']).default('all'),
          search: z.string().optional(),
        })
        .parse(request.query);

      const server = await loadServer(pool, user.tenantId, params.id);
      if (!server) return reply.status(404).send({ error: 'Server not found' });

      try {
        const manager = await resolveManager(server);
        const searchLower = (query.search ?? '').trim().toLowerCase();

        const [installedRes, outdatedRes] = await Promise.all([
          query.tab === 'updates'
            ? Promise.resolve(null)
            : runCommand(server, buildListInstalledCommand(manager)),
          query.tab === 'installed'
            ? Promise.resolve(null)
            : runCommand(server, buildListOutdatedCommand(manager)),
        ]);

        const installed = installedRes
          ? parseInstalledPackages(manager, installedRes.stdout).filter(
              (pkg) =>
                !searchLower ||
                pkg.name.toLowerCase().includes(searchLower) ||
                pkg.summary.toLowerCase().includes(searchLower),
            )
          : [];

        const outdated = outdatedRes
          ? parseOutdatedPackages(manager, outdatedRes.stdout).filter(
              (pkg) =>
                !searchLower ||
                pkg.name.toLowerCase().includes(searchLower) ||
                pkg.repository.toLowerCase().includes(searchLower),
            )
          : [];

        return reply.send({
          manager,
          detectedOs: server.detected_os ?? server.os ?? null,
          installed,
          outdated,
          installedCount: installed.length,
          outdatedCount: outdated.length,
          fetchedAt: new Date().toISOString(),
        });
      } catch (error) {
        return handlePackageError(error, reply);
      }
    },
  );

  // Trigger metadata cache refresh as a streamed job (`apt-get update` / `dnf makecache`)
  app.post(
    '/servers/:id/packages/check-updates',
    { preHandler: [permissionsGuard(pool, 'packages.manage'), serverAccessGuard(pool)] },
    async (request, reply) => {
      const user = request.serverAuth!;
      const params = z.object({ id: z.string().uuid() }).parse(request.params);
      const server = await loadServer(pool, user.tenantId, params.id);
      if (!server) return reply.status(404).send({ error: 'Server not found' });

      try {
        const manager = await resolveManager(server);
        const { jobId, startedAt } = await startTrackedSshJob({
          tenantId: user.tenantId,
          userId: user.id,
          server,
          type: 'package.check_updates',
          command: buildCheckUpdatesCommand(manager),
          payload: { action: 'check_updates', manager },
          approvalSummary: null,
          auditActionPrefix: 'packages.check_updates',
        });

        return reply.status(202).send({
          jobId,
          status: 'running',
          manager,
          action: 'check_updates',
          startedAt,
        });
      } catch (error) {
        return handlePackageError(error, reply);
      }
    },
  );

  // Dry-run preview & single-use approval token generator
  app.post(
    '/servers/:id/packages/preview',
    { preHandler: [permissionsGuard(pool, 'servers.read'), serverAccessGuard(pool)] },
    async (request, reply) => {
      const user = request.serverAuth!;
      const params = z.object({ id: z.string().uuid() }).parse(request.params);
      const body = z
        .object({
          action: z.enum(['install', 'upgrade', 'upgrade_all', 'remove', 'reboot', 'shutdown']),
          packages: z.array(z.string()).optional(),
        })
        .parse(request.body);

      const server = await loadServer(pool, user.tenantId, params.id);
      if (!server) return reply.status(404).send({ error: 'Server not found' });

      try {
        let plan: PackagePreviewPlan;
        let targetPackages: string[] = [];
        let manager: PackageManagerKind | 'system' = 'system';

        if (body.action === 'reboot' || body.action === 'shutdown') {
          const powerRes = await runCommand(server, POWER_STATUS_COMMAND);
          plan = parsePowerPreview(powerRes.stdout, body.action);
        } else {
          targetPackages = validatePackageList(body.packages, body.action !== 'upgrade_all');
          manager = await resolveManager(server);
          const previewCmd = buildPackagePreviewCommand(manager, body.action, targetPackages);
          const previewRes = await runCommand(server, previewCmd, 30_000);
          const combined = `${previewRes.stdout}\n${previewRes.stderr}`;

          if (manager === 'apt' && previewRes.exitCode !== 0) {
            return reply.status(400).send({
              error:
                previewRes.stderr.trim() || previewRes.stdout.trim() || 'Package preview failed',
              code: 'preview_failed',
            });
          }
          if (
            (manager === 'dnf' || manager === 'yum') &&
            previewRes.exitCode !== 0 &&
            !combined.includes('Operation aborted') &&
            !combined.includes('Nothing to do')
          ) {
            return reply.status(400).send({
              error:
                previewRes.stderr.trim() || previewRes.stdout.trim() || 'Package preview failed',
              code: 'preview_failed',
            });
          }

          plan = parsePackagePreviewOutput(
            manager,
            body.action,
            targetPackages,
            previewRes.stdout,
            previewRes.stderr,
          );
        }

        const approvalToken = `appr_${crypto.randomBytes(24).toString('base64url')}`;
        const expiresAt = Date.now() + 10 * 60_000;
        approvalStore.set(approvalToken, {
          tenantId: user.tenantId,
          userId: user.id,
          serverId: server.id,
          action: body.action,
          manager,
          packages: targetPackages,
          plan,
          expiresAt,
        });

        return reply.send({
          approvalToken,
          expiresAt: new Date(expiresAt).toISOString(),
          plan,
        });
      } catch (error) {
        return handlePackageError(error, reply);
      }
    },
  );

  const handleApprovedExecution = async (
    request: FastifyRequest,
    reply: FastifyReply,
    forcedAction?: ApprovedOperationAction,
  ) => {
    const user = request.serverAuth!;
    const params = z.object({ id: z.string().uuid() }).parse(request.params);
    const body = z
      .object({
        action: z
          .enum(['install', 'upgrade', 'upgrade_all', 'remove', 'reboot', 'shutdown'])
          .optional(),
        packages: z.array(z.string()).optional(),
        approvalToken: z.string().optional(),
        approved: z.boolean().optional(),
      })
      .parse(request.body ?? {});

    const requestedAction = forcedAction ?? body.action;
    if (!requestedAction) {
      return reply.status(400).send({ error: 'action is required', code: 'invalid_input' });
    }

    // RBAC check per operation category
    const requiredPerm =
      requestedAction === 'reboot' || requestedAction === 'shutdown'
        ? 'servers.power'
        : 'packages.manage';
    const permCheck = await pool.query(
      `SELECT DISTINCT p.name
       FROM user_roles ur
       JOIN role_permissions rp ON rp.role_id = ur.role_id
       JOIN permissions p ON p.id = rp.permission_id
       WHERE ur.tenant_id = $1 AND ur.user_id = $2`,
      [user.tenantId, user.id],
    );
    const granted = new Set(permCheck.rows.map((r) => String(r.name)));
    if (!granted.has(requiredPerm)) {
      return reply.status(403).send({ error: 'Forbidden', required: [requiredPerm] });
    }

    // Explicit approval validation
    if (!body.approved || !body.approvalToken) {
      return reply.status(409).send({
        error:
          'Explicit user approval and a valid preview approvalToken are required before executing changes',
        code: 'approval_required',
      });
    }

    const record = approvalStore.get(body.approvalToken);
    if (
      !record ||
      record.expiresAt < Date.now() ||
      record.tenantId !== user.tenantId ||
      record.userId !== user.id ||
      record.serverId !== params.id ||
      record.action !== requestedAction
    ) {
      return reply.status(409).send({
        error: 'Invalid, expired, or mismatched approval token; run preview again',
        code: 'approval_required',
      });
    }

    if (body.packages) {
      const requestedPkgs = validatePackageList(body.packages, false);
      if (
        requestedPkgs.length !== record.packages.length ||
        requestedPkgs.some((p, idx) => p !== record.packages[idx])
      ) {
        return reply.status(409).send({
          error: 'Target packages changed since approval preview; generate a new preview',
          code: 'approval_required',
        });
      }
    }

    approvalStore.delete(body.approvalToken);

    const server = await loadServer(pool, user.tenantId, params.id);
    if (!server) return reply.status(404).send({ error: 'Server not found' });

    const command =
      requestedAction === 'reboot' || requestedAction === 'shutdown'
        ? buildPowerExecuteCommand(requestedAction)
        : buildPackageExecuteCommand(
            record.manager as PackageManagerKind,
            requestedAction as PackageAction,
            record.packages,
          );

    const jobType =
      requestedAction === 'reboot' || requestedAction === 'shutdown'
        ? `power.${requestedAction}`
        : `package.${requestedAction}`;

    await appendAuditLog(pool, {
      tenantId: user.tenantId,
      actorId: user.id,
      action: `${jobType}.approved`,
      resourceType: 'server',
      resourceId: server.id,
      metadata: {
        serverId: server.id,
        action: requestedAction,
        manager: record.manager,
        packages: record.packages,
        summary: record.plan.summary,
        status: 202,
      },
    }).catch(() => undefined);

    const { jobId, startedAt } = await startTrackedSshJob({
      tenantId: user.tenantId,
      userId: user.id,
      server,
      type: jobType,
      command,
      payload: {
        action: requestedAction,
        manager: record.manager,
        packages: record.packages,
      },
      approvalSummary: record.plan as unknown as Record<string, unknown>,
      auditActionPrefix: jobType,
    });

    return reply.status(202).send({
      jobId,
      status: 'running',
      action: requestedAction,
      manager: record.manager,
      approvalSummary: record.plan.summary,
      startedAt,
    });
  };

  app.post(
    '/servers/:id/packages/execute',
    { preHandler: [permissionsGuard(pool, 'jobs.write'), serverAccessGuard(pool)] },
    (request, reply) => handleApprovedExecution(request, reply),
  );

  app.post(
    '/servers/:id/packages/install',
    { preHandler: [permissionsGuard(pool, 'packages.manage'), serverAccessGuard(pool)] },
    (request, reply) => handleApprovedExecution(request, reply, 'install'),
  );

  app.post(
    '/servers/:id/packages/remove',
    { preHandler: [permissionsGuard(pool, 'packages.manage'), serverAccessGuard(pool)] },
    (request, reply) => handleApprovedExecution(request, reply, 'remove'),
  );

  app.post(
    '/servers/:id/packages/upgrade',
    { preHandler: [permissionsGuard(pool, 'packages.manage'), serverAccessGuard(pool)] },
    (request, reply) => {
      const b = (request.body ?? {}) as { packages?: string[]; action?: ApprovedOperationAction };
      const inferred: ApprovedOperationAction =
        b.action ?? (b.packages && b.packages.length > 0 ? 'upgrade' : 'upgrade_all');
      return handleApprovedExecution(request, reply, inferred);
    },
  );

  app.post(
    '/servers/:id/power',
    { preHandler: [permissionsGuard(pool, 'servers.power'), serverAccessGuard(pool)] },
    (request, reply) => handleApprovedExecution(request, reply),
  );

  // History of package and power jobs + optional native host history
  app.get(
    '/servers/:id/packages/jobs',
    {
      preHandler: [permissionsGuard(pool, ['servers.read', 'jobs.read']), serverAccessGuard(pool)],
    },
    async (request, reply) => {
      const user = request.serverAuth!;
      const params = z.object({ id: z.string().uuid() }).parse(request.params);
      const query = z
        .object({ includeNative: z.enum(['true', 'false']).default('false') })
        .parse(request.query);

      const server = await loadServer(pool, user.tenantId, params.id);
      if (!server) return reply.status(404).send({ error: 'Server not found' });

      const rows = await pool.query(
        `SELECT id, type, status, payload, approval_summary, output_log, result, started_at, finished_at, created_at
         FROM jobs
         WHERE tenant_id = $1 AND server_id = $2 AND (type LIKE 'package.%' OR type LIKE 'power.%')
         ORDER BY created_at DESC
         LIMIT 50`,
        [user.tenantId, params.id],
      );

      let nativeHistory: ReturnType<typeof parseNativeHistory> = [];
      if (query.includeNative === 'true') {
        try {
          const manager = await resolveManager(server);
          const histRes = await runCommand(server, buildNativeHistoryCommand(manager), 15_000);
          nativeHistory = parseNativeHistory(manager, histRes.stdout);
        } catch {
          nativeHistory = [];
        }
      }

      return reply.send({ jobs: rows.rows, nativeHistory });
    },
  );

  app.get(
    '/servers/:id/packages/jobs/:jobId',
    {
      preHandler: [permissionsGuard(pool, ['servers.read', 'jobs.read']), serverAccessGuard(pool)],
    },
    async (request, reply) => {
      const user = request.serverAuth!;
      const params = z
        .object({ id: z.string().uuid(), jobId: z.string().uuid() })
        .parse(request.params);

      const row = await pool.query(
        `SELECT id, server_id, type, status, payload, approval_summary, output_log, result, started_at, finished_at, created_at
         FROM jobs
         WHERE tenant_id = $1 AND server_id = $2 AND id = $3
         LIMIT 1`,
        [user.tenantId, params.id, params.jobId],
      );
      if (!row.rows[0]) return reply.status(404).send({ error: 'Job not found' });
      return reply.send(row.rows[0]);
    },
  );
}
