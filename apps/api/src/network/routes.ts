import crypto from 'node:crypto';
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
  INSPECT_FIREWALL_COMMAND,
  LockoutProtectionError,
  buildFirewallMutationCommands,
  evaluateLockoutRisk,
  parseFirewallInspection,
  validateFirewallRuleInput,
  type FirewallState,
} from './firewall.js';
import { NETWORK_SNAPSHOT_COMMAND, parseNetworkSnapshot } from './network.js';

export interface NetworkRouteOptions {
  commandRunner?: SshCommandRunner;
  defaultConfirmTtlSeconds?: number;
}

interface PendingFirewallChange {
  changeId: string;
  tenantId: string;
  userId: string;
  server: ServerConnectionInfo;
  operation: 'add' | 'modify' | 'remove';
  backend: string;
  confirmCommand: string;
  revertCommand: string;
  warnings: string[];
  expiresAt: number;
  ttlSeconds: number;
  status: 'pending_confirmation' | 'confirmed' | 'reverted' | 'auto_reverted';
  timer: ReturnType<typeof setTimeout> | null;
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

function handleNetworkError(error: unknown, reply: FastifyReply) {
  if (error instanceof CommandValidationError) {
    return reply.status(400).send({ error: error.message, code: error.code });
  }
  if (error instanceof LockoutProtectionError) {
    return reply.status(409).send({
      error: error.message,
      code: error.code,
      ...error.details,
    });
  }
  const err = error as Error & { statusCode?: number; code?: string };
  const statusCode =
    typeof err?.statusCode === 'number' && err.statusCode >= 400 && err.statusCode < 600
      ? err.statusCode
      : 500;
  return reply.status(statusCode).send({
    error: err?.message || 'Network or firewall command failed',
    ...(err?.code ? { code: err.code } : {}),
  });
}

const ruleBodySchema = z.object({
  action: z.enum(['allow', 'deny', 'reject', 'drop']),
  direction: z.enum(['in', 'out']).default('in'),
  protocol: z.enum(['tcp', 'udp', 'any', 'icmp']).default('tcp'),
  port: z.union([z.string(), z.number(), z.null()]).optional(),
  source: z.string().nullable().optional(),
  destination: z.string().nullable().optional(),
  zone: z.string().nullable().optional(),
  comment: z.string().nullable().optional(),
  confirmTtlSeconds: z.coerce.number().min(0.1).max(300).optional(),
});

export function registerNetworkAndFirewallRoutes(
  app: FastifyInstance,
  pool: Pool,
  credentials: CredentialsService,
  options: NetworkRouteOptions = {},
) {
  const runCommand = createSshCommandRunner(
    credentials,
    options.commandRunner ?? defaultSshCommandRunner,
  );
  const pendingByServer = new Map<string, PendingFirewallChange>();
  const lastOutcomeByServer = new Map<
    string,
    { changeId: string; status: string; timestamp: string }
  >();

  app.addHook('onClose', async () => {
    for (const pending of pendingByServer.values()) {
      if (pending.timer) {
        clearTimeout(pending.timer);
        pending.timer = null;
      }
    }
    pendingByServer.clear();
  });

  async function inspectFirewall(server: ServerConnectionInfo): Promise<FirewallState> {
    const res = await runCommand(server, INSPECT_FIREWALL_COMMAND, 20_000);
    return parseFirewallInspection(res.stdout, server.port);
  }

  async function executeRevert(pending: PendingFirewallChange, auto: boolean) {
    if (pending.timer) {
      clearTimeout(pending.timer);
      pending.timer = null;
    }
    pendingByServer.delete(pending.server.id);
    pending.status = auto ? 'auto_reverted' : 'reverted';
    lastOutcomeByServer.set(pending.server.id, {
      changeId: pending.changeId,
      status: pending.status,
      timestamp: new Date().toISOString(),
    });

    await runCommand(pending.server, pending.revertCommand, 20_000).catch(() => undefined);
    await appendAuditLog(pool, {
      tenantId: pending.tenantId,
      actorId: pending.userId,
      action: auto ? 'firewall.auto_reverted' : 'firewall.reverted',
      resourceType: 'firewall',
      resourceId: `${pending.server.id}:${pending.changeId}`,
      metadata: {
        serverId: pending.server.id,
        changeId: pending.changeId,
        backend: pending.backend,
        operation: pending.operation,
        status: 200,
      },
    }).catch(() => undefined);
  }

  function serializePending(serverId: string) {
    const active = pendingByServer.get(serverId);
    if (!active) return null;
    return {
      changeId: active.changeId,
      operation: active.operation,
      backend: active.backend,
      warnings: active.warnings,
      status: active.status,
      ttlSeconds: active.ttlSeconds,
      expiresAt: new Date(active.expiresAt).toISOString(),
      remainingSeconds: Math.max(0, Math.ceil((active.expiresAt - Date.now()) / 1000)),
    };
  }

  // Network views: interfaces, IPs, routes, DNS, listening ports, active connections, traffic
  app.get(
    '/servers/:id/network',
    { preHandler: [permissionsGuard(pool, 'servers.read'), serverAccessGuard(pool)] },
    async (request, reply) => {
      const user = request.serverAuth!;
      const params = z.object({ id: z.string().uuid() }).parse(request.params);
      const server = await loadServer(pool, user.tenantId, params.id);
      if (!server) return reply.status(404).send({ error: 'Server not found' });

      try {
        const res = await runCommand(server, NETWORK_SNAPSHOT_COMMAND, 20_000);
        return reply.send(parseNetworkSnapshot(res.stdout));
      } catch (error) {
        return handleNetworkError(error, reply);
      }
    },
  );

  // Unified firewall state view
  app.get(
    '/servers/:id/firewall',
    { preHandler: [permissionsGuard(pool, 'servers.read'), serverAccessGuard(pool)] },
    async (request, reply) => {
      const user = request.serverAuth!;
      const params = z.object({ id: z.string().uuid() }).parse(request.params);
      const server = await loadServer(pool, user.tenantId, params.id);
      if (!server) return reply.status(404).send({ error: 'Server not found' });

      try {
        const state = await inspectFirewall(server);
        return reply.send({
          ...state,
          pendingChange: serializePending(server.id),
          lastOutcome: lastOutcomeByServer.get(server.id) ?? null,
        });
      } catch (error) {
        return handleNetworkError(error, reply);
      }
    },
  );

  async function applyProtectedChange(params: {
    server: ServerConnectionInfo;
    tenantId: string;
    userId: string;
    operation: 'add' | 'modify' | 'remove';
    validatedRule?: ReturnType<typeof validateFirewallRuleInput>;
    ruleId?: string;
    ttlSeconds: number;
  }) {
    if (pendingByServer.has(params.server.id)) {
      throw Object.assign(
        new Error('A firewall change is already awaiting confirmation; confirm or revert it first'),
        { statusCode: 409, code: 'pending_change_active' },
      );
    }

    const state = await inspectFirewall(params.server);
    if (state.backend === 'none') {
      throw Object.assign(new Error('No supported firewall (ufw, firewalld, iptables) detected'), {
        statusCode: 400,
        code: 'firewall_unavailable',
      });
    }

    const existingRule = params.ruleId
      ? state.rules.find((r) => r.id === params.ruleId)
      : undefined;
    if ((params.operation === 'modify' || params.operation === 'remove') && !existingRule) {
      throw Object.assign(new Error(`Firewall rule "${params.ruleId}" was not found`), {
        statusCode: 404,
      });
    }

    const { warnings } = evaluateLockoutRisk(
      params.operation,
      state,
      params.validatedRule,
      params.ruleId,
    );

    const changeId = crypto.randomUUID();
    const { applyCommand, confirmCommand, revertCommand } = buildFirewallMutationCommands({
      backend: state.backend,
      operation: params.operation,
      changeId,
      ttlSeconds: params.ttlSeconds,
      zone: existingRule?.zone ?? params.validatedRule?.zone ?? state.activeZone,
      rule: params.validatedRule,
      existingRule,
    });

    const applyRes = await runCommand(params.server, applyCommand, 20_000);
    if (applyRes.exitCode !== 0) {
      throw Object.assign(
        new Error(applyRes.stderr.trim() || applyRes.stdout.trim() || 'Firewall update failed'),
        { statusCode: 502 },
      );
    }

    const ttlMs = Math.max(100, Math.round(params.ttlSeconds * 1000));
    const pending: PendingFirewallChange = {
      changeId,
      tenantId: params.tenantId,
      userId: params.userId,
      server: params.server,
      operation: params.operation,
      backend: state.backend,
      confirmCommand,
      revertCommand,
      warnings,
      ttlSeconds: params.ttlSeconds,
      expiresAt: Date.now() + ttlMs,
      status: 'pending_confirmation',
      timer: null,
    };

    pending.timer = setTimeout(() => {
      void executeRevert(pending, true);
    }, ttlMs);
    pendingByServer.set(params.server.id, pending);

    await appendAuditLog(pool, {
      tenantId: params.tenantId,
      actorId: params.userId,
      action: `firewall.rule.${params.operation}.pending`,
      resourceType: 'firewall',
      resourceId: `${params.server.id}:${changeId}`,
      metadata: {
        serverId: params.server.id,
        changeId,
        backend: state.backend,
        operation: params.operation,
        rule: params.validatedRule ?? existingRule ?? null,
        warnings,
        ttlSeconds: params.ttlSeconds,
        status: 202,
      },
    }).catch(() => undefined);

    const refreshed = await inspectFirewall(params.server).catch(() => state);
    return {
      firewall: refreshed,
      pendingChange: serializePending(params.server.id),
      warnings,
    };
  }

  // Add firewall rule
  app.post(
    '/servers/:id/firewall/rules',
    { preHandler: [permissionsGuard(pool, 'firewall.manage'), serverAccessGuard(pool)] },
    async (request, reply) => {
      const user = request.serverAuth!;
      const params = z.object({ id: z.string().uuid() }).parse(request.params);
      const body = ruleBodySchema.parse(request.body);
      const server = await loadServer(pool, user.tenantId, params.id);
      if (!server) return reply.status(404).send({ error: 'Server not found' });

      try {
        const validatedRule = validateFirewallRuleInput(body);
        const result = await applyProtectedChange({
          server,
          tenantId: user.tenantId,
          userId: user.id,
          operation: 'add',
          validatedRule,
          ttlSeconds: body.confirmTtlSeconds ?? options.defaultConfirmTtlSeconds ?? 30,
        });
        return reply.status(202).send(result);
      } catch (error) {
        return handleNetworkError(error, reply);
      }
    },
  );

  // Modify firewall rule
  app.patch(
    '/servers/:id/firewall/rules/:ruleId',
    { preHandler: [permissionsGuard(pool, 'firewall.manage'), serverAccessGuard(pool)] },
    async (request, reply) => {
      const user = request.serverAuth!;
      const params = z
        .object({ id: z.string().uuid(), ruleId: z.string().min(1) })
        .parse(request.params);
      const body = ruleBodySchema.parse(request.body);
      const server = await loadServer(pool, user.tenantId, params.id);
      if (!server) return reply.status(404).send({ error: 'Server not found' });

      try {
        const validatedRule = validateFirewallRuleInput(body);
        const result = await applyProtectedChange({
          server,
          tenantId: user.tenantId,
          userId: user.id,
          operation: 'modify',
          validatedRule,
          ruleId: params.ruleId,
          ttlSeconds: body.confirmTtlSeconds ?? options.defaultConfirmTtlSeconds ?? 30,
        });
        return reply.status(202).send(result);
      } catch (error) {
        return handleNetworkError(error, reply);
      }
    },
  );

  // Remove firewall rule
  app.delete(
    '/servers/:id/firewall/rules/:ruleId',
    { preHandler: [permissionsGuard(pool, 'firewall.manage'), serverAccessGuard(pool)] },
    async (request, reply) => {
      const user = request.serverAuth!;
      const params = z
        .object({ id: z.string().uuid(), ruleId: z.string().min(1) })
        .parse(request.params);
      const query = z
        .object({ confirmTtlSeconds: z.coerce.number().min(0.1).max(300).optional() })
        .parse(request.query);
      const server = await loadServer(pool, user.tenantId, params.id);
      if (!server) return reply.status(404).send({ error: 'Server not found' });

      try {
        const result = await applyProtectedChange({
          server,
          tenantId: user.tenantId,
          userId: user.id,
          operation: 'remove',
          ruleId: params.ruleId,
          ttlSeconds: query.confirmTtlSeconds ?? options.defaultConfirmTtlSeconds ?? 30,
        });
        return reply.status(202).send(result);
      } catch (error) {
        return handleNetworkError(error, reply);
      }
    },
  );

  // Confirm pending change (cancels auto-revert timer & persists change)
  app.post(
    '/servers/:id/firewall/confirm',
    { preHandler: [permissionsGuard(pool, 'firewall.manage'), serverAccessGuard(pool)] },
    async (request, reply) => {
      const user = request.serverAuth!;
      const params = z.object({ id: z.string().uuid() }).parse(request.params);
      const body = z.object({ changeId: z.string().uuid().optional() }).parse(request.body ?? {});

      const pending = pendingByServer.get(params.id);
      if (!pending) {
        const last = lastOutcomeByServer.get(params.id);
        return reply.status(409).send({
          error:
            last?.status === 'auto_reverted'
              ? 'Confirmation window expired and firewall rules were automatically reverted'
              : 'No pending firewall change to confirm',
          code: last?.status === 'auto_reverted' ? 'already_reverted' : 'no_pending_change',
        });
      }
      if (body.changeId && body.changeId !== pending.changeId) {
        return reply.status(409).send({ error: 'Change ID mismatch', code: 'change_mismatch' });
      }

      if (pending.timer) {
        clearTimeout(pending.timer);
        pending.timer = null;
      }
      pendingByServer.delete(params.id);
      pending.status = 'confirmed';
      lastOutcomeByServer.set(params.id, {
        changeId: pending.changeId,
        status: 'confirmed',
        timestamp: new Date().toISOString(),
      });

      try {
        const res = await runCommand(pending.server, pending.confirmCommand, 20_000);
        if (res.exitCode !== 0) {
          throw Object.assign(new Error(res.stderr.trim() || 'Confirm command failed'), {
            statusCode: 502,
          });
        }

        await appendAuditLog(pool, {
          tenantId: user.tenantId,
          actorId: user.id,
          action: 'firewall.confirmed',
          resourceType: 'firewall',
          resourceId: `${params.id}:${pending.changeId}`,
          metadata: {
            serverId: params.id,
            changeId: pending.changeId,
            backend: pending.backend,
            operation: pending.operation,
            status: 200,
          },
        }).catch(() => undefined);

        const firewall = await inspectFirewall(pending.server);
        return reply.send({
          ok: true,
          status: 'confirmed',
          changeId: pending.changeId,
          firewall,
        });
      } catch (error) {
        return handleNetworkError(error, reply);
      }
    },
  );

  // Manual revert before timer fires
  app.post(
    '/servers/:id/firewall/revert',
    { preHandler: [permissionsGuard(pool, 'firewall.manage'), serverAccessGuard(pool)] },
    async (request, reply) => {
      const params = z.object({ id: z.string().uuid() }).parse(request.params);
      const pending = pendingByServer.get(params.id);
      if (!pending) {
        return reply.status(409).send({ error: 'No pending firewall change to revert' });
      }
      await executeRevert(pending, false);
      const firewall = await inspectFirewall(pending.server);
      return reply.send({ ok: true, status: 'reverted', changeId: pending.changeId, firewall });
    },
  );
}
