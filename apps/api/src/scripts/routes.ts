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
import { executeScriptAcrossTargets, runDueScheduledCommands } from './service.js';
import {
  computeNextCronRun,
  parseCrontabOutput,
  serializeCrontab,
  validateAndRenderTemplate,
  validateCronExpression,
  validateTemplateSchema,
  type TemplateVariableDef,
} from './validator.js';

export interface ScriptRouteOptions {
  commandRunner?: SshCommandRunner;
}

const variableDefSchema = z.object({
  name: z.string().min(1).max(64),
  label: z.string().max(120).optional(),
  type: z.enum(['string', 'number', 'identifier', 'path', 'boolean', 'enum']).default('string'),
  required: z.boolean().default(true),
  defaultValue: z.string().optional(),
  pattern: z.string().optional(),
  options: z.array(z.string()).optional(),
});

const interpreterEnum = z.enum(['bash', 'sh', 'python3']).default('bash');

function handleScriptError(error: unknown, reply: FastifyReply) {
  if (error instanceof CommandValidationError) {
    return reply.status(400).send({ error: error.message, code: error.code });
  }
  const err = error as Error & { statusCode?: number; code?: string };
  const statusCode =
    typeof err?.statusCode === 'number' && err.statusCode >= 400 && err.statusCode < 600
      ? err.statusCode
      : 500;
  return reply.status(statusCode).send({
    error: err?.message || 'Script operation failed',
    ...(err?.code ? { code: err.code } : {}),
  });
}

async function getUserPermissions(
  pool: Pool,
  tenantId: string,
  userId: string,
): Promise<Set<string>> {
  const res = await pool.query(
    `SELECT DISTINCT p.name
     FROM user_roles ur
     JOIN role_permissions rp ON rp.role_id = ur.role_id
     JOIN permissions p ON p.id = rp.permission_id
     WHERE ur.tenant_id = $1 AND ur.user_id = $2`,
    [tenantId, userId],
  );
  return new Set(res.rows.map((r) => String(r.name)));
}

async function isPrivilegedRole(pool: Pool, tenantId: string, userId: string): Promise<boolean> {
  const res = await pool.query(
    `SELECT EXISTS(
       SELECT 1 FROM user_roles ur JOIN roles r ON r.id = ur.role_id
       WHERE ur.tenant_id = $1 AND ur.user_id = $2
         AND r.name IN ('Super Administrator', 'Administrator', 'Server Administrator')
     ) AS allowed`,
    [tenantId, userId],
  );
  return Boolean(res.rows[0]?.allowed);
}

async function resolveAndAuthorizeTargets(
  pool: Pool,
  tenantId: string,
  userId: string,
  serverIds: string[],
): Promise<
  | { ok: true; servers: Array<ServerConnectionInfo & { name: string }> }
  | { ok: false; status: number; error: string }
> {
  const uniqueIds = [...new Set(serverIds)];
  const rowsRes = await pool.query(
    `SELECT id, name, hostname, port, username, host_key_fingerprint
     FROM servers
     WHERE tenant_id = $1 AND id = ANY($2::uuid[])`,
    [tenantId, uniqueIds],
  );
  const found = rowsRes.rows as Array<ServerConnectionInfo & { name: string }>;
  if (found.length !== uniqueIds.length) {
    return { ok: false, status: 404, error: 'One or more target servers were not found' };
  }

  const privileged = await isPrivilegedRole(pool, tenantId, userId);
  if (!privileged) {
    const perms = await pool.query(
      `SELECT server_id FROM server_permissions
       WHERE tenant_id = $1 AND user_id = $2 AND server_id = ANY($3::uuid[])`,
      [tenantId, userId, uniqueIds],
    );
    const allowedSet = new Set(perms.rows.map((r) => String(r.server_id)));
    if (uniqueIds.some((id) => !allowedSet.has(id))) {
      return { ok: false, status: 403, error: 'No access to one or more target servers' };
    }
  }

  return { ok: true, servers: found };
}

export function registerScriptRoutes(
  app: FastifyInstance,
  pool: Pool,
  credentials: CredentialsService,
  options: ScriptRouteOptions = {},
) {
  const runCommand = createSshCommandRunner(
    credentials,
    options.commandRunner ?? defaultSshCommandRunner,
  );

  // Saved Scripts & Script Templates CRUD
  app.get(
    '/scripts',
    { preHandler: permissionsGuard(pool, 'servers.read') },
    async (request, reply) => {
      const user = request.serverAuth!;
      const query = z
        .object({ type: z.enum(['all', 'script', 'template']).default('all') })
        .parse(request.query);

      const rows = await pool.query(
        `SELECT id, name, description, is_template, interpreter, script_body,
                variables, timeout_seconds, created_by, created_at, updated_at
         FROM saved_scripts
         WHERE tenant_id = $1
           AND ($2 = 'all' OR ($2 = 'template' AND is_template = true) OR ($2 = 'script' AND is_template = false))
         ORDER BY updated_at DESC, name ASC`,
        [user.tenantId, query.type],
      );
      return reply.send(rows.rows);
    },
  );

  app.post(
    '/scripts',
    { preHandler: permissionsGuard(pool, 'scripts.manage') },
    async (request, reply) => {
      const user = request.serverAuth!;
      const body = z
        .object({
          name: z.string().min(1).max(120),
          description: z.string().max(500).default(''),
          isTemplate: z.boolean().default(false),
          interpreter: interpreterEnum,
          scriptBody: z.string().min(1),
          variables: z.array(variableDefSchema).default([]),
          timeoutSeconds: z.coerce.number().int().min(5).max(3600).default(120),
        })
        .parse(request.body);

      try {
        if (body.isTemplate || /\{\{/.test(body.scriptBody)) {
          validateTemplateSchema(body.scriptBody, body.variables as TemplateVariableDef[]);
        }
      } catch (error) {
        return handleScriptError(error, reply);
      }

      const id = crypto.randomUUID();
      const inserted = await pool.query(
        `INSERT INTO saved_scripts
         (id, tenant_id, name, description, is_template, interpreter, script_body, variables, timeout_seconds, created_by)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8::jsonb, $9, $10)
         RETURNING *`,
        [
          id,
          user.tenantId,
          body.name,
          body.description,
          body.isTemplate,
          body.interpreter,
          body.scriptBody,
          JSON.stringify(body.variables),
          body.timeoutSeconds,
          user.id,
        ],
      );

      await appendAuditLog(pool, {
        tenantId: user.tenantId,
        actorId: user.id,
        action: body.isTemplate ? 'scripts.template.create' : 'scripts.saved.create',
        resourceType: 'saved_script',
        resourceId: id,
        metadata: { name: body.name, isTemplate: body.isTemplate, status: 201 },
      }).catch(() => undefined);

      return reply.status(201).send(inserted.rows[0]);
    },
  );

  app.patch(
    '/scripts/:id',
    { preHandler: permissionsGuard(pool, 'scripts.manage') },
    async (request, reply) => {
      const user = request.serverAuth!;
      const params = z.object({ id: z.string().uuid() }).parse(request.params);
      const body = z
        .object({
          name: z.string().min(1).max(120).optional(),
          description: z.string().max(500).optional(),
          interpreter: z.enum(['bash', 'sh', 'python3']).optional(),
          scriptBody: z.string().min(1).optional(),
          variables: z.array(variableDefSchema).optional(),
          timeoutSeconds: z.coerce.number().int().min(5).max(3600).optional(),
        })
        .parse(request.body ?? {});

      const currentRes = await pool.query(
        `SELECT * FROM saved_scripts WHERE tenant_id = $1 AND id = $2 LIMIT 1`,
        [user.tenantId, params.id],
      );
      const current = currentRes.rows[0] as
        { is_template: boolean; script_body: string; variables: TemplateVariableDef[] } | undefined;
      if (!current) return reply.status(404).send({ error: 'Script not found' });

      const nextBody = body.scriptBody ?? current.script_body;
      const nextVars = (body.variables as TemplateVariableDef[] | undefined) ?? current.variables;
      try {
        if (current.is_template || /\{\{/.test(nextBody)) {
          validateTemplateSchema(nextBody, nextVars);
        }
      } catch (error) {
        return handleScriptError(error, reply);
      }

      const updated = await pool.query(
        `UPDATE saved_scripts
         SET name = COALESCE($3, name),
             description = COALESCE($4, description),
             interpreter = COALESCE($5, interpreter),
             script_body = COALESCE($6, script_body),
             variables = COALESCE($7::jsonb, variables),
             timeout_seconds = COALESCE($8, timeout_seconds),
             updated_at = now()
         WHERE tenant_id = $1 AND id = $2
         RETURNING *`,
        [
          user.tenantId,
          params.id,
          body.name ?? null,
          body.description ?? null,
          body.interpreter ?? null,
          body.scriptBody ?? null,
          body.variables ? JSON.stringify(body.variables) : null,
          body.timeoutSeconds ?? null,
        ],
      );
      return reply.send(updated.rows[0]);
    },
  );

  app.delete(
    '/scripts/:id',
    { preHandler: permissionsGuard(pool, 'scripts.manage') },
    async (request, reply) => {
      const user = request.serverAuth!;
      const params = z.object({ id: z.string().uuid() }).parse(request.params);
      await pool.query(`DELETE FROM saved_scripts WHERE tenant_id = $1 AND id = $2`, [
        user.tenantId,
        params.id,
      ]);
      return reply.send({ ok: true });
    },
  );

  // Execute a saved script or validated template across one or more servers
  app.post(
    '/scripts/:id/run',
    { preHandler: permissionsGuard(pool, 'scripts.manage') },
    async (request, reply) => {
      const user = request.serverAuth!;
      const params = z.object({ id: z.string().uuid() }).parse(request.params);
      const body = z
        .object({
          serverIds: z.array(z.string().uuid()).min(1).max(100),
          variables: z.record(z.string(), z.unknown()).default({}),
        })
        .parse(request.body);

      const scriptRes = await pool.query(
        `SELECT * FROM saved_scripts WHERE tenant_id = $1 AND id = $2 LIMIT 1`,
        [user.tenantId, params.id],
      );
      const script = scriptRes.rows[0] as
        | {
            id: string;
            name: string;
            is_template: boolean;
            interpreter: 'bash' | 'sh' | 'python3';
            script_body: string;
            variables: TemplateVariableDef[];
            timeout_seconds: number;
          }
        | undefined;
      if (!script) return reply.status(404).send({ error: 'Script or template not found' });

      let renderedScript = script.script_body;
      let resolvedVariables: Record<string, string> = {};
      try {
        if (script.is_template || (script.variables && script.variables.length > 0)) {
          const out = validateAndRenderTemplate(
            script.script_body,
            script.variables ?? [],
            body.variables,
          );
          renderedScript = out.renderedScript;
          resolvedVariables = out.resolvedVariables;
        }
      } catch (error) {
        return handleScriptError(error, reply);
      }

      const authz = await resolveAndAuthorizeTargets(pool, user.tenantId, user.id, body.serverIds);
      if (!authz.ok) return reply.status(authz.status).send({ error: authz.error });

      const result = await executeScriptAcrossTargets(pool, runCommand, {
        tenantId: user.tenantId,
        actorId: user.id,
        scriptId: script.id,
        scheduleId: null,
        sourceType: script.is_template ? 'template' : 'saved_script',
        name: script.name,
        interpreter: script.interpreter,
        renderedScript,
        variables: resolvedVariables,
        timeoutSeconds: script.timeout_seconds,
        servers: authz.servers,
      });

      return reply.status(201).send(result);
    },
  );

  // Free-form ad-hoc script execution — strictly gated by `scripts.execute_freeform`
  app.post(
    '/scripts/execute-freeform',
    { preHandler: permissionsGuard(pool, 'scripts.execute_freeform') },
    async (request, reply) => {
      const user = request.serverAuth!;
      const body = z
        .object({
          name: z.string().min(1).max(120).default('Ad-hoc free-form execution'),
          interpreter: interpreterEnum,
          scriptBody: z.string().min(1),
          timeoutSeconds: z.coerce.number().int().min(5).max(3600).default(120),
          serverIds: z.array(z.string().uuid()).min(1).max(100),
        })
        .parse(request.body);

      const authz = await resolveAndAuthorizeTargets(pool, user.tenantId, user.id, body.serverIds);
      if (!authz.ok) return reply.status(authz.status).send({ error: authz.error });

      const result = await executeScriptAcrossTargets(pool, runCommand, {
        tenantId: user.tenantId,
        actorId: user.id,
        scriptId: null,
        scheduleId: null,
        sourceType: 'freeform',
        name: body.name,
        interpreter: body.interpreter,
        renderedScript: body.scriptBody,
        variables: {},
        timeoutSeconds: body.timeoutSeconds,
        servers: authz.servers,
      });

      return reply.status(201).send(result);
    },
  );

  // Platform Scheduled Commands CRUD & execution
  app.get(
    '/scripts/schedules',
    { preHandler: permissionsGuard(pool, 'servers.read') },
    async (request, reply) => {
      const user = request.serverAuth!;
      const rows = await pool.query(
        `SELECT sc.*, s.name AS script_name, s.is_template
         FROM scheduled_commands sc
         LEFT JOIN saved_scripts s ON s.id = sc.script_id AND s.tenant_id = sc.tenant_id
         WHERE sc.tenant_id = $1
         ORDER BY sc.created_at DESC`,
        [user.tenantId],
      );
      return reply.send(rows.rows);
    },
  );

  app.post(
    '/scripts/schedules',
    { preHandler: permissionsGuard(pool, 'scripts.manage') },
    async (request, reply) => {
      const user = request.serverAuth!;
      const body = z
        .object({
          name: z.string().min(1).max(120),
          scriptId: z.string().uuid().nullable().optional(),
          commandBody: z.string().optional(),
          interpreter: interpreterEnum,
          variables: z.record(z.string(), z.unknown()).default({}),
          serverIds: z.array(z.string().uuid()).min(1).max(100),
          cronExpression: z.string().min(1),
          enabled: z.boolean().default(true),
        })
        .parse(request.body);

      try {
        validateCronExpression(body.cronExpression);
      } catch (error) {
        return handleScriptError(error, reply);
      }

      if (!body.scriptId) {
        const perms = await getUserPermissions(pool, user.tenantId, user.id);
        if (!perms.has('scripts.execute_freeform')) {
          return reply.status(403).send({
            error: 'Scheduling free-form commands requires scripts.execute_freeform permission',
            required: ['scripts.execute_freeform'],
          });
        }
        if (!body.commandBody?.trim()) {
          return reply
            .status(400)
            .send({ error: 'Provide scriptId or commandBody', code: 'invalid_input' });
        }
      } else {
        const scriptRes = await pool.query(
          `SELECT * FROM saved_scripts WHERE tenant_id = $1 AND id = $2 LIMIT 1`,
          [user.tenantId, body.scriptId],
        );
        const script = scriptRes.rows[0] as
          | { is_template: boolean; script_body: string; variables: TemplateVariableDef[] }
          | undefined;
        if (!script) return reply.status(404).send({ error: 'Script or template not found' });

        try {
          if (script.is_template || (script.variables && script.variables.length > 0)) {
            validateAndRenderTemplate(script.script_body, script.variables ?? [], body.variables);
          }
        } catch (error) {
          return handleScriptError(error, reply);
        }
      }

      const authz = await resolveAndAuthorizeTargets(pool, user.tenantId, user.id, body.serverIds);
      if (!authz.ok) return reply.status(authz.status).send({ error: authz.error });

      const nextRunAt = computeNextCronRun(body.cronExpression, new Date());
      const id = crypto.randomUUID();
      const inserted = await pool.query(
        `INSERT INTO scheduled_commands
         (id, tenant_id, name, script_id, command_body, interpreter, variables, server_ids, cron_expression, enabled, next_run_at, created_by)
         VALUES ($1, $2, $3, $4, $5, $6, $7::jsonb, $8::uuid[], $9, $10, $11, $12)
         RETURNING *`,
        [
          id,
          user.tenantId,
          body.name,
          body.scriptId ?? null,
          body.commandBody ?? null,
          body.interpreter,
          JSON.stringify(body.variables),
          body.serverIds,
          body.cronExpression.trim(),
          body.enabled,
          nextRunAt.toISOString(),
          user.id,
        ],
      );

      await appendAuditLog(pool, {
        tenantId: user.tenantId,
        actorId: user.id,
        action: 'scripts.schedule.create',
        resourceType: 'scheduled_command',
        resourceId: id,
        metadata: { name: body.name, cron: body.cronExpression, status: 201 },
      }).catch(() => undefined);

      return reply.status(201).send(inserted.rows[0]);
    },
  );

  app.patch(
    '/scripts/schedules/:id',
    { preHandler: permissionsGuard(pool, 'scripts.manage') },
    async (request, reply) => {
      const user = request.serverAuth!;
      const params = z.object({ id: z.string().uuid() }).parse(request.params);
      const body = z
        .object({
          enabled: z.boolean().optional(),
          cronExpression: z.string().optional(),
        })
        .parse(request.body ?? {});

      if (body.cronExpression) {
        try {
          validateCronExpression(body.cronExpression);
        } catch (error) {
          return handleScriptError(error, reply);
        }
      }

      const nextRunAt = body.cronExpression
        ? computeNextCronRun(body.cronExpression, new Date()).toISOString()
        : null;

      const updated = await pool.query(
        `UPDATE scheduled_commands
         SET enabled = COALESCE($3, enabled),
             cron_expression = COALESCE($4, cron_expression),
             next_run_at = COALESCE($5, next_run_at),
             updated_at = now()
         WHERE tenant_id = $1 AND id = $2
         RETURNING *`,
        [user.tenantId, params.id, body.enabled ?? null, body.cronExpression ?? null, nextRunAt],
      );
      if (!updated.rows[0]) return reply.status(404).send({ error: 'Schedule not found' });
      return reply.send(updated.rows[0]);
    },
  );

  app.delete(
    '/scripts/schedules/:id',
    { preHandler: permissionsGuard(pool, 'scripts.manage') },
    async (request, reply) => {
      const user = request.serverAuth!;
      const params = z.object({ id: z.string().uuid() }).parse(request.params);
      await pool.query(`DELETE FROM scheduled_commands WHERE tenant_id = $1 AND id = $2`, [
        user.tenantId,
        params.id,
      ]);
      return reply.send({ ok: true });
    },
  );

  app.post(
    '/scripts/schedules/run-due',
    { preHandler: permissionsGuard(pool, 'scripts.manage') },
    async (_request, reply) => {
      const executedCount = await runDueScheduledCommands(pool, runCommand);
      return reply.send({ executedCount });
    },
  );

  // Run history (`executions` & `execution_targets`)
  app.get(
    '/executions',
    { preHandler: permissionsGuard(pool, 'servers.read') },
    async (request, reply) => {
      const user = request.serverAuth!;
      const query = z
        .object({
          serverId: z.string().uuid().optional(),
          scriptId: z.string().uuid().optional(),
          sourceType: z.enum(['saved_script', 'template', 'freeform', 'scheduled']).optional(),
          status: z.enum(['running', 'succeeded', 'partial_failed', 'failed']).optional(),
        })
        .parse(request.query);

      const privileged = await isPrivilegedRole(pool, user.tenantId, user.id);

      const rows = await pool.query(
        `SELECT e.id, e.script_id, e.schedule_id, e.triggered_by, e.source_type,
                e.name, e.interpreter, e.variables, e.status, e.started_at, e.finished_at,
                COUNT(et.id)::int AS target_count,
                COUNT(et.id) FILTER (WHERE et.status = 'succeeded')::int AS succeeded_count,
                COUNT(et.id) FILTER (WHERE et.status = 'failed')::int AS failed_count
         FROM executions e
         LEFT JOIN execution_targets et ON et.execution_id = e.id AND et.tenant_id = e.tenant_id
         WHERE e.tenant_id = $1
           AND ($2::uuid IS NULL OR EXISTS(
             SELECT 1 FROM execution_targets etf
             WHERE etf.execution_id = e.id AND etf.server_id = $2
           ))
           AND ($3::uuid IS NULL OR e.script_id = $3)
           AND ($4::text IS NULL OR e.source_type = $4)
           AND ($5::text IS NULL OR e.status = $5)
           AND ($6::boolean = true OR NOT EXISTS(
             SELECT 1 FROM execution_targets etp
             WHERE etp.execution_id = e.id AND NOT EXISTS(
               SELECT 1 FROM server_permissions sp
               WHERE sp.tenant_id = e.tenant_id AND sp.user_id = $7 AND sp.server_id = etp.server_id
             )
           ))
         GROUP BY e.id
         ORDER BY e.started_at DESC
         LIMIT 100`,
        [
          user.tenantId,
          query.serverId ?? null,
          query.scriptId ?? null,
          query.sourceType ?? null,
          query.status ?? null,
          privileged,
          user.id,
        ],
      );

      return reply.send(rows.rows);
    },
  );

  app.get(
    '/executions/:id',
    { preHandler: permissionsGuard(pool, 'servers.read') },
    async (request, reply) => {
      const user = request.serverAuth!;
      const params = z.object({ id: z.string().uuid() }).parse(request.params);

      const execRes = await pool.query(
        `SELECT * FROM executions WHERE tenant_id = $1 AND id = $2 LIMIT 1`,
        [user.tenantId, params.id],
      );
      if (!execRes.rows[0]) return reply.status(404).send({ error: 'Execution not found' });

      const targetsRes = await pool.query(
        `SELECT et.*, s.name AS server_name, s.hostname
         FROM execution_targets et
         LEFT JOIN servers s ON s.id = et.server_id AND s.tenant_id = et.tenant_id
         WHERE et.tenant_id = $1 AND et.execution_id = $2
         ORDER BY s.name ASC`,
        [user.tenantId, params.id],
      );

      return reply.send({ execution: execRes.rows[0], targets: targetsRes.rows });
    },
  );

  // Per-server Linux crontab management
  app.get(
    '/servers/:id/cron',
    { preHandler: [permissionsGuard(pool, 'servers.read'), serverAccessGuard(pool)] },
    async (request, reply) => {
      const user = request.serverAuth!;
      const params = z.object({ id: z.string().uuid() }).parse(request.params);
      const srvRes = await pool.query(
        `SELECT id, hostname, port, username, host_key_fingerprint
         FROM servers WHERE tenant_id = $1 AND id = $2 LIMIT 1`,
        [user.tenantId, params.id],
      );
      const server = srvRes.rows[0] as ServerConnectionInfo | undefined;
      if (!server) return reply.status(404).send({ error: 'Server not found' });

      try {
        const res = await runCommand(server, 'LANG=C crontab -l 2>/dev/null || true', 15_000);
        const parsed = parseCrontabOutput(res.stdout);
        return reply.send({ entries: parsed.entries, fetchedAt: new Date().toISOString() });
      } catch (error) {
        return handleScriptError(error, reply);
      }
    },
  );

  app.post(
    '/servers/:id/cron',
    { preHandler: [permissionsGuard(pool, 'scripts.manage'), serverAccessGuard(pool)] },
    async (request, reply) => {
      const user = request.serverAuth!;
      const params = z.object({ id: z.string().uuid() }).parse(request.params);
      const body = z
        .object({
          name: z.string().min(1).max(80),
          schedule: z.string().min(1),
          scriptId: z.string().uuid().optional(),
          variables: z.record(z.string(), z.unknown()).default({}),
          command: z.string().optional(),
          enabled: z.boolean().default(true),
        })
        .parse(request.body);

      try {
        validateCronExpression(body.schedule);
      } catch (error) {
        return handleScriptError(error, reply);
      }

      let resolvedCommand = '';
      if (body.scriptId) {
        const sRes = await pool.query(
          `SELECT * FROM saved_scripts WHERE tenant_id = $1 AND id = $2 LIMIT 1`,
          [user.tenantId, body.scriptId],
        );
        const script = sRes.rows[0] as
          | {
              is_template: boolean;
              interpreter: 'bash' | 'sh' | 'python3';
              script_body: string;
              variables: TemplateVariableDef[];
            }
          | undefined;
        if (!script) return reply.status(404).send({ error: 'Script or template not found' });
        let rendered = script.script_body;
        if (script.is_template || (script.variables && script.variables.length > 0)) {
          try {
            rendered = validateAndRenderTemplate(
              script.script_body,
              script.variables ?? [],
              body.variables,
            ).renderedScript;
          } catch (error) {
            return handleScriptError(error, reply);
          }
        }
        const b64 = Buffer.from(rendered, 'utf8').toString('base64');
        resolvedCommand =
          script.interpreter === 'python3'
            ? `echo '${b64}' | base64 -d | python3 -`
            : `echo '${b64}' | base64 -d | ${script.interpreter} -s`;
      } else {
        const perms = await getUserPermissions(pool, user.tenantId, user.id);
        if (!perms.has('scripts.execute_freeform')) {
          return reply.status(403).send({
            error: 'Creating raw cron commands requires scripts.execute_freeform permission',
            required: ['scripts.execute_freeform'],
          });
        }
        // eslint-disable-next-line no-control-regex
        if (!body.command?.trim() || /[\x00-\x1f\x7f\r\n]/.test(body.command)) {
          return reply.status(400).send({
            error: 'Cron command must be a valid single-line command',
            code: 'invalid_input',
          });
        }
        resolvedCommand = body.command.trim();
      }

      const srvRes = await pool.query(
        `SELECT id, hostname, port, username, host_key_fingerprint
         FROM servers WHERE tenant_id = $1 AND id = $2 LIMIT 1`,
        [user.tenantId, params.id],
      );
      const server = srvRes.rows[0] as ServerConnectionInfo | undefined;
      if (!server) return reply.status(404).send({ error: 'Server not found' });

      const currentRes = await runCommand(server, 'LANG=C crontab -l 2>/dev/null || true', 15_000);
      const parsed = parseCrontabOutput(currentRes.stdout);
      const cronId = `cron_${crypto.randomBytes(6).toString('hex')}`;
      const newEntry = {
        id: cronId,
        name: body.name,
        schedule: body.schedule.trim(),
        command: resolvedCommand,
        enabled: body.enabled,
        managed: true,
        rawLine: `${body.schedule.trim()} ${resolvedCommand}`,
      };
      const updatedEntries = [...parsed.entries, newEntry];
      const writeCmd = serializeCrontab(updatedEntries, parsed.preservedHeaderLines);
      const writeRes = await runCommand(server, writeCmd, 15_000);
      if (writeRes.exitCode !== 0) {
        return reply
          .status(502)
          .send({ error: writeRes.stderr.trim() || 'Failed to write remote crontab' });
      }

      await appendAuditLog(pool, {
        tenantId: user.tenantId,
        actorId: user.id,
        action: 'scripts.cron.create',
        resourceType: 'server_cron',
        resourceId: `${params.id}:${cronId}`,
        metadata: { serverId: params.id, cronId, schedule: body.schedule, status: 201 },
      }).catch(() => undefined);

      return reply.status(201).send({ entry: newEntry, entries: updatedEntries });
    },
  );

  app.patch(
    '/servers/:id/cron/:cronId',
    { preHandler: [permissionsGuard(pool, 'scripts.manage'), serverAccessGuard(pool)] },
    async (request, reply) => {
      const user = request.serverAuth!;
      const params = z
        .object({ id: z.string().uuid(), cronId: z.string().min(1) })
        .parse(request.params);
      const body = z.object({ enabled: z.boolean() }).parse(request.body);

      const srvRes = await pool.query(
        `SELECT id, hostname, port, username, host_key_fingerprint
         FROM servers WHERE tenant_id = $1 AND id = $2 LIMIT 1`,
        [user.tenantId, params.id],
      );
      const server = srvRes.rows[0] as ServerConnectionInfo | undefined;
      if (!server) return reply.status(404).send({ error: 'Server not found' });

      const currentRes = await runCommand(server, 'LANG=C crontab -l 2>/dev/null || true', 15_000);
      const parsed = parseCrontabOutput(currentRes.stdout);
      const target = parsed.entries.find((e) => e.id === params.cronId && e.managed);
      if (!target) return reply.status(404).send({ error: 'Managed cron entry not found' });

      target.enabled = body.enabled;
      const writeRes = await runCommand(
        server,
        serializeCrontab(parsed.entries, parsed.preservedHeaderLines),
        15_000,
      );
      if (writeRes.exitCode !== 0) {
        return reply
          .status(502)
          .send({ error: writeRes.stderr.trim() || 'Failed to update remote crontab' });
      }

      return reply.send({ entry: target, entries: parsed.entries });
    },
  );

  app.delete(
    '/servers/:id/cron/:cronId',
    { preHandler: [permissionsGuard(pool, 'scripts.manage'), serverAccessGuard(pool)] },
    async (request, reply) => {
      const user = request.serverAuth!;
      const params = z
        .object({ id: z.string().uuid(), cronId: z.string().min(1) })
        .parse(request.params);

      const srvRes = await pool.query(
        `SELECT id, hostname, port, username, host_key_fingerprint
         FROM servers WHERE tenant_id = $1 AND id = $2 LIMIT 1`,
        [user.tenantId, params.id],
      );
      const server = srvRes.rows[0] as ServerConnectionInfo | undefined;
      if (!server) return reply.status(404).send({ error: 'Server not found' });

      const currentRes = await runCommand(server, 'LANG=C crontab -l 2>/dev/null || true', 15_000);
      const parsed = parseCrontabOutput(currentRes.stdout);
      const remaining = parsed.entries.filter((e) => !(e.id === params.cronId && e.managed));
      if (remaining.length === parsed.entries.length) {
        return reply.status(404).send({ error: 'Managed cron entry not found' });
      }

      const writeRes = await runCommand(
        server,
        serializeCrontab(remaining, parsed.preservedHeaderLines),
        15_000,
      );
      if (writeRes.exitCode !== 0) {
        return reply
          .status(502)
          .send({ error: writeRes.stderr.trim() || 'Failed to delete remote cron entry' });
      }

      await appendAuditLog(pool, {
        tenantId: user.tenantId,
        actorId: user.id,
        action: 'scripts.cron.delete',
        resourceType: 'server_cron',
        resourceId: `${params.id}:${params.cronId}`,
        metadata: { serverId: params.id, cronId: params.cronId, status: 200 },
      }).catch(() => undefined);

      return reply.send({ ok: true, entries: remaining });
    },
  );
}
