import crypto from 'node:crypto';
import type { FastifyInstance, FastifyReply } from 'fastify';
import type { Pool } from 'pg';
import { z } from 'zod';
import { appendAuditLog } from '../audit/writer.js';
import { resolveBulkTargets } from '../bulk/service.js';
import type { CredentialsService } from '../credentials/credentials.js';
import { env } from '../env.js';
import { permissionsGuard } from '../rbac/guard.js';
import { CommandValidationError } from '../system/templates.js';
import {
  buildDynamicInventory,
  parsePlayRecap,
  validateAnsibleTagList,
  validatePlaybookYaml,
} from './inventory.js';
import { runPlaybookInIsolatedContainer, type ContainerExecutor } from './runner.js';
import { AnsibleStreamBus } from './ws.js';

export interface AnsibleRouteOptions {
  bus?: AnsibleStreamBus;
  containerExecutor?: ContainerExecutor;
  approvalSecret?: string;
  runnerImage?: string;
  dockerNetwork?: string;
}

interface AnsibleApprovalClaims {
  jti: string;
  tenantId: string;
  userId: string;
  playbookId: string;
  checkRunId: string;
  approvalHash: string;
  targetServerIds: string[];
  exp: number;
}

function stableJson(value: unknown): string {
  if (value === null || typeof value !== 'object') return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map((v) => stableJson(v)).join(',')}]`;
  const obj = value as Record<string, unknown>;
  return `{${Object.keys(obj)
    .sort()
    .filter((k) => obj[k] !== undefined)
    .map((k) => `${JSON.stringify(k)}:${stableJson(obj[k])}`)
    .join(',')}}`;
}

function computeAnsibleApprovalHash(params: {
  playbookId: string;
  playbookYaml: string;
  targetServerIds: string[];
  extraVars: Record<string, unknown>;
  tags: string[];
}): string {
  const canonical = stableJson({
    playbookId: params.playbookId,
    playbookYaml: params.playbookYaml,
    targetServerIds: [...new Set(params.targetServerIds)].sort(),
    extraVars: params.extraVars,
    tags: [...params.tags].sort(),
  });
  return crypto.createHash('sha256').update(canonical, 'utf8').digest('hex');
}

function signAnsibleApprovalToken(claims: AnsibleApprovalClaims, secret: string): string {
  const payloadB64 = Buffer.from(JSON.stringify(claims), 'utf8').toString('base64url');
  const sig = crypto.createHmac('sha256', secret).update(payloadB64, 'utf8').digest('base64url');
  return `ans_appr.${payloadB64}.${sig}`;
}

function verifyAnsibleApprovalToken(
  token: string,
  expected: {
    tenantId: string;
    userId: string;
    playbookId: string;
    checkRunId: string;
    approvalHash: string;
    targetServerIds: string[];
  },
  secret: string,
): { ok: true; claims: AnsibleApprovalClaims } | { ok: false; code: string; error: string } {
  const parts = token.split('.');
  if (parts.length !== 3 || parts[0] !== 'ans_appr' || !parts[1] || !parts[2]) {
    return {
      ok: false,
      code: 'invalid_approval_token',
      error: 'Malformed Ansible approval token',
    };
  }
  const expectedSig = crypto
    .createHmac('sha256', secret)
    .update(parts[1], 'utf8')
    .digest('base64url');
  const a = Buffer.from(parts[2], 'utf8');
  const b = Buffer.from(expectedSig, 'utf8');
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) {
    return {
      ok: false,
      code: 'invalid_approval_token',
      error: 'Invalid Ansible approval signature',
    };
  }

  let claims: AnsibleApprovalClaims;
  try {
    claims = JSON.parse(
      Buffer.from(parts[1], 'base64url').toString('utf8'),
    ) as AnsibleApprovalClaims;
  } catch {
    return {
      ok: false,
      code: 'invalid_approval_token',
      error: 'Unreadable Ansible approval payload',
    };
  }

  if (Date.now() > claims.exp) {
    return {
      ok: false,
      code: 'expired_approval_token',
      error: 'Ansible check approval expired; run check mode again',
    };
  }
  if (
    claims.tenantId !== expected.tenantId ||
    claims.userId !== expected.userId ||
    claims.playbookId !== expected.playbookId ||
    claims.checkRunId !== expected.checkRunId
  ) {
    return {
      ok: false,
      code: 'approval_context_mismatch',
      error: 'Approval token does not match the current playbook, check run, or user',
    };
  }
  const claimedTargets = [...new Set(claims.targetServerIds)].sort();
  const reqTargets = [...new Set(expected.targetServerIds)].sort();
  if (
    claimedTargets.length !== reqTargets.length ||
    claimedTargets.some((id, idx) => id !== reqTargets[idx]) ||
    claims.approvalHash !== expected.approvalHash
  ) {
    return {
      ok: false,
      code: 'approval_target_mismatch',
      error:
        'Targets, variables, or playbook changed since check mode dry run; run check mode again',
    };
  }

  return { ok: true, claims };
}

function handleAnsibleError(error: unknown, reply: FastifyReply) {
  if (error instanceof CommandValidationError) {
    return reply.status(400).send({ error: error.message, code: error.code });
  }
  const err = error as Error & { statusCode?: number; code?: string };
  const statusCode =
    typeof err?.statusCode === 'number' && err.statusCode >= 400 && err.statusCode < 600
      ? err.statusCode
      : 500;
  return reply.status(statusCode).send({
    error: err?.message || 'Ansible operation failed',
    ...(err?.code ? { code: err.code } : {}),
  });
}

export function registerAnsibleRoutes(
  app: FastifyInstance,
  pool: Pool,
  credentials: CredentialsService,
  options: AnsibleRouteOptions = {},
) {
  const bus = options.bus ?? new AnsibleStreamBus();
  const approvalSecret = options.approvalSecret ?? env.JWT_ACCESS_SECRET;
  const runnerImage = options.runnerImage ?? env.ANSIBLE_RUNNER_IMAGE;
  const dockerNetwork = options.dockerNetwork ?? env.ANSIBLE_DOCKER_NETWORK;

  // Playbooks CRUD
  app.get(
    '/ansible/playbooks',
    { preHandler: permissionsGuard(pool, 'servers.read') },
    async (request, reply) => {
      const user = request.serverAuth!;
      const rows = await pool.query(
        `SELECT id, name, description, playbook_yaml, default_extra_vars, tags,
                created_by, created_at, updated_at
         FROM ansible_playbooks
         WHERE tenant_id = $1
         ORDER BY updated_at DESC, name ASC`,
        [user.tenantId],
      );
      return reply.send(rows.rows);
    },
  );

  app.post(
    '/ansible/playbooks',
    { preHandler: permissionsGuard(pool, 'scripts.manage') },
    async (request, reply) => {
      const user = request.serverAuth!;
      const body = z
        .object({
          name: z.string().min(1).max(120),
          description: z.string().max(500).default(''),
          playbookYaml: z.string().min(1),
          defaultExtraVars: z.record(z.string(), z.unknown()).default({}),
          tags: z.array(z.string()).default([]),
        })
        .parse(request.body ?? {});

      let validYaml: string;
      let validTags: string[];
      try {
        validYaml = validatePlaybookYaml(body.playbookYaml);
        validTags = validateAnsibleTagList(body.tags);
      } catch (error) {
        return handleAnsibleError(error, reply);
      }

      const id = crypto.randomUUID();
      const inserted = await pool.query(
        `INSERT INTO ansible_playbooks
         (id, tenant_id, name, description, playbook_yaml, default_extra_vars, tags, created_by)
         VALUES ($1, $2, $3, $4, $5, $6::jsonb, $7::text[], $8)
         RETURNING *`,
        [
          id,
          user.tenantId,
          body.name,
          body.description,
          validYaml,
          JSON.stringify(body.defaultExtraVars),
          validTags,
          user.id,
        ],
      );

      await appendAuditLog(pool, {
        tenantId: user.tenantId,
        actorId: user.id,
        action: 'ansible.playbook.create',
        resourceType: 'ansible_playbook',
        resourceId: id,
        metadata: { name: body.name, status: 201 },
      }).catch(() => undefined);

      return reply.status(201).send(inserted.rows[0]);
    },
  );

  app.patch(
    '/ansible/playbooks/:id',
    { preHandler: permissionsGuard(pool, 'scripts.manage') },
    async (request, reply) => {
      const user = request.serverAuth!;
      const params = z.object({ id: z.string().uuid() }).parse(request.params);
      const body = z
        .object({
          name: z.string().min(1).max(120).optional(),
          description: z.string().max(500).optional(),
          playbookYaml: z.string().min(1).optional(),
          defaultExtraVars: z.record(z.string(), z.unknown()).optional(),
          tags: z.array(z.string()).optional(),
        })
        .parse(request.body ?? {});

      let validYaml: string | null = null;
      let validTags: string[] | null = null;
      try {
        if (body.playbookYaml !== undefined) validYaml = validatePlaybookYaml(body.playbookYaml);
        if (body.tags !== undefined) validTags = validateAnsibleTagList(body.tags);
      } catch (error) {
        return handleAnsibleError(error, reply);
      }

      const updated = await pool.query(
        `UPDATE ansible_playbooks
         SET name = COALESCE($3, name),
             description = COALESCE($4, description),
             playbook_yaml = COALESCE($5, playbook_yaml),
             default_extra_vars = COALESCE($6::jsonb, default_extra_vars),
             tags = COALESCE($7::text[], tags),
             updated_at = now()
         WHERE tenant_id = $1 AND id = $2
         RETURNING *`,
        [
          user.tenantId,
          params.id,
          body.name ?? null,
          body.description ?? null,
          validYaml,
          body.defaultExtraVars ? JSON.stringify(body.defaultExtraVars) : null,
          validTags,
        ],
      );
      if (!updated.rows[0]) return reply.status(404).send({ error: 'Playbook not found' });
      return reply.send(updated.rows[0]);
    },
  );

  app.delete(
    '/ansible/playbooks/:id',
    { preHandler: permissionsGuard(pool, 'scripts.manage') },
    async (request, reply) => {
      const user = request.serverAuth!;
      const params = z.object({ id: z.string().uuid() }).parse(request.params);
      await pool.query(`DELETE FROM ansible_playbooks WHERE tenant_id = $1 AND id = $2`, [
        user.tenantId,
        params.id,
      ]);
      return reply.send({ ok: true });
    },
  );

  // Dynamic Inventory Generator / Preview (credentials excluded)
  app.post(
    '/ansible/inventory/preview',
    { preHandler: permissionsGuard(pool, 'servers.read') },
    async (request, reply) => {
      const user = request.serverAuth!;
      const body = z
        .object({
          serverIds: z.array(z.string().uuid()).optional(),
          groupIds: z.array(z.string().uuid()).optional(),
          tagIds: z.array(z.string().uuid()).optional(),
          environments: z.array(z.string()).optional(),
        })
        .parse(request.body ?? {});

      const targetRes = await resolveBulkTargets(pool, user.tenantId, user.id, body);
      if (!targetRes.ok) {
        return reply
          .status(targetRes.status)
          .send({ error: targetRes.error, code: targetRes.code });
      }

      const { runtimeInventory, sanitizedSummary } = buildDynamicInventory(targetRes.targets);
      return reply.send({
        targetServerIds: targetRes.targets.map((t) => t.id),
        inventory: runtimeInventory,
        summary: sanitizedSummary,
      });
    },
  );

  // Run playbook in isolated container with ephemeral credentials
  // mode='check' runs dry-run (--check --diff) and issues approvalToken for mode='apply'
  app.post(
    '/ansible/playbooks/:id/run',
    { preHandler: permissionsGuard(pool, 'scripts.manage') },
    async (request, reply) => {
      const user = request.serverAuth!;
      const params = z.object({ id: z.string().uuid() }).parse(request.params);
      const body = z
        .object({
          mode: z.enum(['check', 'apply']).default('check'),
          serverIds: z.array(z.string().uuid()).optional(),
          groupIds: z.array(z.string().uuid()).optional(),
          tagIds: z.array(z.string().uuid()).optional(),
          environments: z.array(z.string()).optional(),
          extraVars: z.record(z.string(), z.unknown()).optional(),
          tags: z.array(z.string()).default([]),
          checkRunId: z.string().uuid().optional(),
          approvalToken: z.string().optional(),
          approved: z.boolean().optional(),
          timeoutSeconds: z.coerce.number().int().min(10).max(3600).default(300),
        })
        .parse(request.body ?? {});

      const pbRes = await pool.query(
        `SELECT * FROM ansible_playbooks WHERE tenant_id = $1 AND id = $2 LIMIT 1`,
        [user.tenantId, params.id],
      );
      const playbook = pbRes.rows[0] as
        | {
            id: string;
            name: string;
            playbook_yaml: string;
            default_extra_vars: Record<string, unknown>;
          }
        | undefined;
      if (!playbook) return reply.status(404).send({ error: 'Playbook not found' });

      let validTags: string[];
      try {
        validTags = validateAnsibleTagList(body.tags);
      } catch (error) {
        return handleAnsibleError(error, reply);
      }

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
      const effectiveExtraVars = {
        ...(playbook.default_extra_vars ?? {}),
        ...(body.extraVars ?? {}),
      };
      const approvalHash = computeAnsibleApprovalHash({
        playbookId: playbook.id,
        playbookYaml: playbook.playbook_yaml,
        targetServerIds,
        extraVars: effectiveExtraVars,
        tags: validTags,
      });

      let approvalId: string | null = null;
      if (body.mode === 'apply') {
        if (!body.approved || !body.approvalToken || !body.checkRunId) {
          return reply.status(409).send({
            error:
              'Applying an Ansible playbook requires running check mode (dry run) first and confirming with a valid approvalToken',
            code: 'approval_required',
          });
        }

        const verified = verifyAnsibleApprovalToken(
          body.approvalToken,
          {
            tenantId: user.tenantId,
            userId: user.id,
            playbookId: playbook.id,
            checkRunId: body.checkRunId,
            approvalHash,
            targetServerIds,
          },
          approvalSecret,
        );
        if (!verified.ok) {
          return reply.status(409).send({ error: verified.error, code: verified.code });
        }

        const checkRunRes = await pool.query(
          `SELECT id, status, mode FROM ansible_runs
           WHERE tenant_id = $1 AND id = $2 AND playbook_id = $3 AND mode = 'check' AND status = 'succeeded'
           LIMIT 1`,
          [user.tenantId, body.checkRunId, playbook.id],
        );
        if (!checkRunRes.rows[0]) {
          return reply.status(409).send({
            error: 'Referenced check mode dry run was not found or did not succeed',
            code: 'check_run_required',
          });
        }

        const consumed = await pool.query(
          `UPDATE ansible_approvals
           SET used_at = now()
           WHERE id = $1 AND tenant_id = $2 AND user_id = $3 AND used_at IS NULL AND expires_at > now()
           RETURNING id`,
          [verified.claims.jti, user.tenantId, user.id],
        );
        if (!consumed.rows[0]) {
          return reply.status(409).send({
            error: 'Ansible approval token was already used or has expired; run check mode again',
            code: 'approval_already_used',
          });
        }
        approvalId = verified.claims.jti;
      }

      const runId = crypto.randomUUID();
      const { sanitizedSummary } = buildDynamicInventory(targets);
      await pool.query(
        `INSERT INTO ansible_runs
         (id, tenant_id, playbook_id, playbook_name, playbook_snapshot, created_by, mode, status, server_ids, inventory_summary, extra_vars, check_run_id, approval_id, container_image)
         VALUES ($1, $2, $3, $4, $5, $6, $7, 'running', $8::uuid[], $9::jsonb, $10::jsonb, $11, $12, $13)`,
        [
          runId,
          user.tenantId,
          playbook.id,
          playbook.name,
          playbook.playbook_yaml,
          user.id,
          body.mode,
          targetServerIds,
          JSON.stringify(sanitizedSummary),
          JSON.stringify(effectiveExtraVars),
          body.checkRunId ?? null,
          approvalId,
          runnerImage,
        ],
      );

      bus.publish({
        type: 'ansible_status',
        runId,
        tenantId: user.tenantId,
        playbookId: playbook.id,
        mode: body.mode,
        status: 'running',
        exitCode: null,
        ephemeralCredsCleaned: false,
        finishedAt: null,
        timestamp: new Date().toISOString(),
      });

      try {
        const execResult = await runPlaybookInIsolatedContainer({
          credentials,
          targets,
          playbookYaml: playbook.playbook_yaml,
          mode: body.mode,
          extraVars: effectiveExtraVars,
          tags: validTags,
          runnerImage,
          dockerNetwork,
          timeoutMs: body.timeoutSeconds * 1000,
          containerExecutor: options.containerExecutor,
          onChunk: (stream, chunk) => {
            bus.publish({
              type: 'ansible_log',
              runId,
              tenantId: user.tenantId,
              mode: body.mode,
              stream,
              chunk,
              timestamp: new Date().toISOString(),
            });
          },
        });

        const stats = parsePlayRecap(execResult.stdout);
        const finalStatus: 'succeeded' | 'failed' =
          execResult.exitCode === 0 && stats.totals.failed === 0 && stats.totals.unreachable === 0
            ? 'succeeded'
            : 'failed';
        const finishedAt = new Date().toISOString();

        const updatedRun = await pool.query(
          `UPDATE ansible_runs
           SET status = $2,
               inventory_summary = $3::jsonb,
               ephemeral_creds_cleaned = $4,
               exit_code = $5,
               stdout = $6,
               stderr = $7,
               stats = $8::jsonb,
               finished_at = now()
           WHERE id = $1
           RETURNING *`,
          [
            runId,
            finalStatus,
            JSON.stringify(execResult.inventorySummary),
            execResult.ephemeralCredsCleaned,
            execResult.exitCode,
            execResult.stdout,
            execResult.stderr,
            JSON.stringify(stats),
          ],
        );

        let issuedApprovalToken: string | undefined;
        let approvalExpiresAt: string | undefined;

        if (body.mode === 'check' && finalStatus === 'succeeded') {
          const newApprovalId = crypto.randomUUID();
          const expMs = Date.now() + 15 * 60_000;
          approvalExpiresAt = new Date(expMs).toISOString();
          await pool.query(
            `INSERT INTO ansible_approvals
             (id, tenant_id, user_id, playbook_id, check_run_id, approval_hash, target_server_ids, expires_at)
             VALUES ($1, $2, $3, $4, $5, $6, $7::uuid[], $8)`,
            [
              newApprovalId,
              user.tenantId,
              user.id,
              playbook.id,
              runId,
              approvalHash,
              targetServerIds,
              approvalExpiresAt,
            ],
          );
          issuedApprovalToken = signAnsibleApprovalToken(
            {
              jti: newApprovalId,
              tenantId: user.tenantId,
              userId: user.id,
              playbookId: playbook.id,
              checkRunId: runId,
              approvalHash,
              targetServerIds,
              exp: expMs,
            },
            approvalSecret,
          );
        }

        bus.publish({
          type: 'ansible_status',
          runId,
          tenantId: user.tenantId,
          playbookId: playbook.id,
          mode: body.mode,
          status: finalStatus,
          exitCode: execResult.exitCode,
          ephemeralCredsCleaned: execResult.ephemeralCredsCleaned,
          stats,
          approvalToken: issuedApprovalToken,
          finishedAt,
          timestamp: finishedAt,
        });

        await appendAuditLog(pool, {
          tenantId: user.tenantId,
          actorId: user.id,
          action: body.mode === 'check' ? 'ansible.run.check' : 'ansible.run.apply',
          resourceType: 'ansible_run',
          resourceId: runId,
          metadata: {
            playbookId: playbook.id,
            mode: body.mode,
            targetCount: targets.length,
            finalStatus,
            ephemeralCredsCleaned: execResult.ephemeralCredsCleaned,
            status: finalStatus === 'succeeded' ? 200 : 500,
          },
        }).catch(() => undefined);

        return reply.status(201).send({
          run: updatedRun.rows[0],
          ...(issuedApprovalToken ? { approvalToken: issuedApprovalToken, approvalExpiresAt } : {}),
        });
      } catch (err) {
        const msg = err instanceof Error ? err.message : 'Ansible execution error';
        await pool.query(
          `UPDATE ansible_runs
           SET status = 'failed', stderr = $2, ephemeral_creds_cleaned = true, finished_at = now()
           WHERE id = $1`,
          [runId, msg],
        );
        bus.publish({
          type: 'ansible_status',
          runId,
          tenantId: user.tenantId,
          playbookId: playbook.id,
          mode: body.mode,
          status: 'failed',
          exitCode: null,
          ephemeralCredsCleaned: true,
          finishedAt: new Date().toISOString(),
          timestamp: new Date().toISOString(),
        });
        return handleAnsibleError(err, reply);
      }
    },
  );

  // Ansible Run History
  app.get(
    '/ansible/runs',
    { preHandler: permissionsGuard(pool, ['servers.read', 'jobs.read']) },
    async (request, reply) => {
      const user = request.serverAuth!;
      const query = z
        .object({
          playbookId: z.string().uuid().optional(),
          mode: z.enum(['check', 'apply']).optional(),
          status: z.enum(['pending', 'running', 'succeeded', 'failed']).optional(),
        })
        .parse(request.query);

      const rows = await pool.query(
        `SELECT id, playbook_id, playbook_name, mode, status, server_ids,
                ephemeral_creds_cleaned, exit_code, stats, check_run_id,
                container_image, started_at, finished_at
         FROM ansible_runs
         WHERE tenant_id = $1
           AND ($2::uuid IS NULL OR playbook_id = $2)
           AND ($3::text IS NULL OR mode = $3)
           AND ($4::text IS NULL OR status = $4)
         ORDER BY started_at DESC
         LIMIT 100`,
        [user.tenantId, query.playbookId ?? null, query.mode ?? null, query.status ?? null],
      );
      return reply.send(rows.rows);
    },
  );

  app.get(
    '/ansible/runs/:id',
    { preHandler: permissionsGuard(pool, ['servers.read', 'jobs.read']) },
    async (request, reply) => {
      const user = request.serverAuth!;
      const params = z.object({ id: z.string().uuid() }).parse(request.params);
      const res = await pool.query(
        `SELECT * FROM ansible_runs WHERE tenant_id = $1 AND id = $2 LIMIT 1`,
        [user.tenantId, params.id],
      );
      if (!res.rows[0]) return reply.status(404).send({ error: 'Ansible run not found' });
      return reply.send(res.rows[0]);
    },
  );

  return { bus };
}
