import crypto from 'node:crypto';
import type { ConnectionOptions } from 'bullmq';
import type { FastifyInstance, FastifyReply } from 'fastify';
import type { Pool } from 'pg';
import { z } from 'zod';
import { appendAuditLog } from '../audit/writer.js';
import type { CredentialsService } from '../credentials/credentials.js';
import { env } from '../env.js';
import { permissionsGuard } from '../rbac/guard.js';
import {
  createSshCommandRunner,
  defaultSshCommandRunner,
  type SshCommandRunner,
} from '../system/ssh.js';
import { CommandValidationError } from '../system/templates.js';
import {
  computeBulkOperationHash,
  signBulkApprovalToken,
  verifyBulkApprovalToken,
} from './approval.js';
import {
  BulkExecutionEngine,
  getUserPermissionsSet,
  prepareBulkOperation,
  resolveBulkTargets,
} from './service.js';
import { BulkStreamBus } from './ws.js';

export interface BulkRouteOptions {
  bus?: BulkStreamBus;
  redisConnection?: ConnectionOptions;
  commandRunner?: SshCommandRunner;
  approvalSecret?: string;
}

const bulkPreviewSchema = z.object({
  operationType: z.enum(['command', 'package_install', 'system_updates', 'service_restart']),
  serverIds: z.array(z.string().uuid()).optional(),
  groupIds: z.array(z.string().uuid()).optional(),
  tagIds: z.array(z.string().uuid()).optional(),
  environments: z.array(z.string()).optional(),
  command: z.string().optional(),
  interpreter: z.enum(['bash', 'sh', 'python3']).optional(),
  scriptId: z.string().uuid().optional(),
  variables: z.record(z.string(), z.unknown()).optional(),
  packages: z.array(z.string()).optional(),
  serviceName: z.string().optional(),
  timeoutSeconds: z.coerce.number().int().min(10).max(3600).optional(),
});

const bulkExecuteSchema = bulkPreviewSchema.extend({
  approvalToken: z.string().min(1).optional(),
  approved: z.boolean().optional(),
  concurrency: z.coerce.number().int().min(1).max(50).default(5),
  stopOnFailure: z.boolean().default(false),
});

function handleBulkError(error: unknown, reply: FastifyReply) {
  if (error instanceof CommandValidationError) {
    return reply.status(400).send({ error: error.message, code: error.code });
  }
  const err = error as Error & { statusCode?: number; code?: string };
  const statusCode =
    typeof err?.statusCode === 'number' && err.statusCode >= 400 && err.statusCode < 600
      ? err.statusCode
      : 500;
  return reply.status(statusCode).send({
    error: err?.message || 'Bulk operation failed',
    ...(err?.code ? { code: err.code } : {}),
  });
}

export function registerBulkRoutes(
  app: FastifyInstance,
  pool: Pool,
  credentials: CredentialsService,
  options: BulkRouteOptions = {},
) {
  const bus = options.bus ?? new BulkStreamBus();
  const approvalSecret = options.approvalSecret ?? env.JWT_ACCESS_SECRET;
  const runCommand = createSshCommandRunner(
    credentials,
    options.commandRunner ?? defaultSshCommandRunner,
  );
  const engine = new BulkExecutionEngine(pool, runCommand, bus, {
    redisConnection: options.redisConnection,
  });

  app.post(
    '/bulk/preview',
    { preHandler: permissionsGuard(pool, 'servers.read') },
    async (request, reply) => {
      const user = request.serverAuth!;
      const body = bulkPreviewSchema.parse(request.body ?? {});

      try {
        const granted = await getUserPermissionsSet(pool, user.tenantId, user.id);
        const prepared = await prepareBulkOperation(pool, user.tenantId, granted, body);
        const targetRes = await resolveBulkTargets(pool, user.tenantId, user.id, {
          serverIds: body.serverIds,
          groupIds: body.groupIds,
          tagIds: body.tagIds,
          environments: body.environments,
        });
        if (!targetRes.ok) {
          return reply
            .status(targetRes.status)
            .send({ error: targetRes.error, code: targetRes.code });
        }

        const targets = targetRes.targets;
        const targetServerIds = targets.map((t) => t.id);
        const productionTargets = targets.filter((t) => t.isProduction);
        const warnings = [...prepared.warnings];
        if (productionTargets.length > 0) {
          warnings.unshift(
            `CRITICAL: ${productionTargets.length} Production server(s) will be affected (${productionTargets.map((p) => p.name).join(', ')}).`,
          );
        }

        const operationHash = computeBulkOperationHash(prepared.canonicalSpec, targetServerIds);
        const approvalId = crypto.randomUUID();
        const expiresAtMs = Date.now() + 10 * 60_000;
        const expiresAt = new Date(expiresAtMs).toISOString();

        const previewPayload = {
          operationType: body.operationType,
          summary: prepared.summary,
          canonicalSpec: prepared.canonicalSpec,
          targetServerIds,
          impact: {
            totalServers: targets.length,
            productionCount: productionTargets.length,
            nonProductionCount: targets.length - productionTargets.length,
            productionServers: productionTargets.map((t) => ({
              id: t.id,
              name: t.name,
              hostname: t.hostname,
              environment: t.environment,
            })),
            isCriticalService: prepared.isCriticalService,
            requiresElevatedCaution: productionTargets.length > 0 || prepared.isCriticalService,
            warnings,
          },
        };

        await pool.query(
          `INSERT INTO bulk_approvals
           (id, tenant_id, user_id, operation_type, operation_hash, target_server_ids, production_count, preview_payload, expires_at)
           VALUES ($1, $2, $3, $4, $5, $6::uuid[], $7, $8::jsonb, $9)`,
          [
            approvalId,
            user.tenantId,
            user.id,
            body.operationType,
            operationHash,
            targetServerIds,
            productionTargets.length,
            JSON.stringify(previewPayload),
            expiresAt,
          ],
        );

        const approvalToken = signBulkApprovalToken(
          {
            jti: approvalId,
            tenantId: user.tenantId,
            userId: user.id,
            operationHash,
            targetServerIds,
            exp: expiresAtMs,
          },
          approvalSecret,
        );

        await appendAuditLog(pool, {
          tenantId: user.tenantId,
          actorId: user.id,
          action: 'bulk.operation.preview',
          resourceType: 'bulk_approval',
          resourceId: approvalId,
          metadata: {
            operationType: body.operationType,
            targetCount: targets.length,
            productionCount: productionTargets.length,
            status: 200,
          },
        }).catch(() => undefined);

        return reply.send({
          approvalId,
          approvalToken,
          expiresAt,
          operationType: body.operationType,
          summary: prepared.summary,
          canonicalSpec: prepared.canonicalSpec,
          targetServerIds,
          targets: targets.map((t) => ({
            id: t.id,
            name: t.name,
            hostname: t.hostname,
            status: t.status,
            environment: t.environment,
            os: t.detected_os ?? t.os,
            tags: t.tags,
            groups: t.groups,
            isProduction: t.isProduction,
          })),
          impact: previewPayload.impact,
        });
      } catch (error) {
        return handleBulkError(error, reply);
      }
    },
  );

  app.post(
    '/bulk/execute',
    { preHandler: permissionsGuard(pool, 'servers.read') },
    async (request, reply) => {
      const user = request.serverAuth!;
      const body = bulkExecuteSchema.parse(request.body ?? {});

      if (!body.approvalToken || body.approved === false) {
        return reply.status(409).send({
          error: 'Explicit confirmation and a signed bulk approvalToken are required',
          code: 'approval_required',
        });
      }

      try {
        const granted = await getUserPermissionsSet(pool, user.tenantId, user.id);
        const prepared = await prepareBulkOperation(pool, user.tenantId, granted, body);
        const targetRes = await resolveBulkTargets(pool, user.tenantId, user.id, {
          serverIds: body.serverIds,
          groupIds: body.groupIds,
          tagIds: body.tagIds,
          environments: body.environments,
        });
        if (!targetRes.ok) {
          return reply
            .status(targetRes.status)
            .send({ error: targetRes.error, code: targetRes.code });
        }

        const targets = targetRes.targets;
        const targetServerIds = targets.map((t) => t.id);
        const operationHash = computeBulkOperationHash(prepared.canonicalSpec, targetServerIds);

        const verified = verifyBulkApprovalToken(
          body.approvalToken,
          {
            tenantId: user.tenantId,
            userId: user.id,
            operationHash,
            targetServerIds,
          },
          approvalSecret,
        );
        if (!verified.ok) {
          return reply.status(409).send({ error: verified.error, code: verified.code });
        }

        // Atomically consume single-use approval token in database
        const consumed = await pool.query(
          `UPDATE bulk_approvals
           SET used_at = now()
           WHERE id = $1 AND tenant_id = $2 AND user_id = $3 AND used_at IS NULL AND expires_at > now()
           RETURNING id, operation_hash, target_server_ids`,
          [verified.claims.jti, user.tenantId, user.id],
        );
        if (!consumed.rows[0]) {
          return reply.status(409).send({
            error: 'Bulk approval token was already used, expired, or does not exist',
            code: 'approval_already_used',
          });
        }

        const bulkId = crypto.randomUUID();
        const productionCount = targets.filter((t) => t.isProduction).length;
        const insertedRun = await pool.query(
          `INSERT INTO bulk_operations
           (id, tenant_id, approval_id, created_by, operation_type, summary, payload, concurrency, stop_on_failure, status, total_targets, production_targets)
           VALUES ($1, $2, $3, $4, $5, $6, $7::jsonb, $8, $9, 'queued', $10, $11)
           RETURNING *`,
          [
            bulkId,
            user.tenantId,
            verified.claims.jti,
            user.id,
            body.operationType,
            prepared.summary,
            JSON.stringify(prepared.canonicalSpec),
            body.concurrency,
            body.stopOnFailure,
            targets.length,
            productionCount,
          ],
        );

        const insertedTargets: Array<{
          id: string;
          server_id: string;
          server_name: string;
          hostname: string;
          environment: string | null;
          is_production: boolean;
          bullmq_job_id: string;
          status: string;
        }> = [];

        const enqueueTargets: Array<{
          targetId: string;
          bullmqJobId: string;
          server: (typeof targets)[number];
        }> = [];

        for (const srv of targets) {
          const targetId = crypto.randomUUID();
          const bullmqJobId = `bulk:${bulkId}:${srv.id}`;
          const tRes = await pool.query(
            `INSERT INTO bulk_operation_targets
             (id, tenant_id, bulk_operation_id, server_id, server_name, hostname, environment, is_production, bullmq_job_id, status)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, 'queued')
             RETURNING id, server_id, server_name, hostname, environment, is_production, bullmq_job_id, status`,
            [
              targetId,
              user.tenantId,
              bulkId,
              srv.id,
              srv.name,
              srv.hostname,
              srv.environment,
              srv.isProduction,
              bullmqJobId,
            ],
          );
          insertedTargets.push(tRes.rows[0] as (typeof insertedTargets)[number]);
          enqueueTargets.push({ targetId, bullmqJobId, server: srv });
        }

        await engine.enqueueBulkRun({
          bulkId,
          tenantId: user.tenantId,
          actorId: user.id,
          operationType: body.operationType,
          summary: prepared.summary,
          concurrency: body.concurrency,
          stopOnFailure: body.stopOnFailure,
          spec: prepared.canonicalSpec,
          targets: enqueueTargets,
        });

        await appendAuditLog(pool, {
          tenantId: user.tenantId,
          actorId: user.id,
          action: 'bulk.operation.execute',
          resourceType: 'bulk_operation',
          resourceId: bulkId,
          metadata: {
            operationType: body.operationType,
            targetCount: targets.length,
            productionCount,
            concurrency: body.concurrency,
            stopOnFailure: body.stopOnFailure,
            queueDriver: engine.usingBullMq ? 'bullmq' : 'in-memory',
            status: 202,
          },
        }).catch(() => undefined);

        return reply.status(202).send({
          bulkOperation: insertedRun.rows[0],
          targets: insertedTargets,
          queueDriver: engine.usingBullMq ? 'bullmq' : 'in-memory',
        });
      } catch (error) {
        return handleBulkError(error, reply);
      }
    },
  );

  app.get(
    '/bulk',
    { preHandler: permissionsGuard(pool, ['servers.read', 'jobs.read']) },
    async (request, reply) => {
      const user = request.serverAuth!;
      const rows = await pool.query(
        `SELECT bo.id, bo.operation_type, bo.summary, bo.concurrency, bo.stop_on_failure,
                bo.status, bo.total_targets, bo.production_targets, bo.started_at, bo.finished_at,
                COUNT(bt.id) FILTER (WHERE bt.status = 'succeeded')::int AS succeeded_count,
                COUNT(bt.id) FILTER (WHERE bt.status = 'failed')::int AS failed_count,
                COUNT(bt.id) FILTER (WHERE bt.status = 'cancelled')::int AS cancelled_count,
                COUNT(bt.id) FILTER (WHERE bt.status = 'running')::int AS running_count,
                COUNT(bt.id) FILTER (WHERE bt.status = 'queued')::int AS queued_count
         FROM bulk_operations bo
         LEFT JOIN bulk_operation_targets bt ON bt.bulk_operation_id = bo.id
         WHERE bo.tenant_id = $1
         GROUP BY bo.id
         ORDER BY bo.started_at DESC
         LIMIT 50`,
        [user.tenantId],
      );
      return reply.send(rows.rows);
    },
  );

  app.get(
    '/bulk/:id',
    { preHandler: permissionsGuard(pool, ['servers.read', 'jobs.read']) },
    async (request, reply) => {
      const user = request.serverAuth!;
      const params = z.object({ id: z.string().uuid() }).parse(request.params);
      const runRes = await pool.query(
        `SELECT * FROM bulk_operations WHERE tenant_id = $1 AND id = $2 LIMIT 1`,
        [user.tenantId, params.id],
      );
      if (!runRes.rows[0]) {
        return reply.status(404).send({ error: 'Bulk operation not found' });
      }
      const targetsRes = await pool.query(
        `SELECT * FROM bulk_operation_targets
         WHERE tenant_id = $1 AND bulk_operation_id = $2
         ORDER BY is_production DESC, server_name ASC`,
        [user.tenantId, params.id],
      );
      return reply.send({ bulkOperation: runRes.rows[0], targets: targetsRes.rows });
    },
  );

  return { bus, engine };
}
