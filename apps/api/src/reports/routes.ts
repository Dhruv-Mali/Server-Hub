import crypto from 'node:crypto';
import type { FastifyInstance, FastifyReply, FastifyRequest } from 'fastify';
import type { Pool } from 'pg';
import { z } from 'zod';
import { appendAuditLog } from '../audit/writer.js';
import { permissionsGuard } from '../rbac/guard.js';
import { computeNextCronRun, validateCronExpression } from '../scripts/validator.js';
import { CommandValidationError } from '../system/templates.js';
import { generateAndPersistReport, runDueReportSchedules, type ReportType } from './service.js';

async function checkAuditScopeIfNeeded(
  pool: Pool,
  request: FastifyRequest,
  reply: FastifyReply,
  reportType: ReportType,
): Promise<boolean> {
  if (reportType !== 'audit_activity') return true;
  const user = request.serverAuth!;
  if (Array.isArray(user.apiKeyScopes) && !user.apiKeyScopes.includes('audit.read')) {
    void reply.status(403).send({
      error: 'API key scope insufficient for audit_activity report',
      code: 'insufficient_scope',
      required: ['audit.read'],
    });
    return false;
  }
  const permRes = await pool.query(
    `SELECT DISTINCT p.name
     FROM user_roles ur
     JOIN role_permissions rp ON rp.role_id = ur.role_id
     JOIN permissions p ON p.id = rp.permission_id
     WHERE ur.tenant_id = $1 AND ur.user_id = $2`,
    [user.tenantId, user.id],
  );
  const perms = new Set(permRes.rows.map((r) => String(r.name)));
  if (!perms.has('audit.read')) {
    void reply.status(403).send({ error: 'Forbidden', required: ['audit.read'] });
    return false;
  }
  return true;
}

export function registerReportRoutes(app: FastifyInstance, pool: Pool) {
  // On-demand report generation returning JSON artifact metadata (or direct binary if format queried on /export)
  app.post(
    '/reports/generate',
    { preHandler: permissionsGuard(pool, 'servers.read') },
    async (request, reply) => {
      const user = request.serverAuth!;
      const body = z
        .object({
          reportType: z.enum(['fleet_health', 'security', 'patch_status', 'audit_activity']),
          format: z.enum(['pdf', 'csv']).default('pdf'),
          filters: z.record(z.string(), z.unknown()).default({}),
        })
        .parse(request.body ?? {});

      if (!(await checkAuditScopeIfNeeded(pool, request, reply, body.reportType))) return;

      const generated = await generateAndPersistReport(pool, {
        tenantId: user.tenantId,
        actorId: user.id,
        reportType: body.reportType,
        format: body.format,
        filters: body.filters,
      });

      await appendAuditLog(pool, {
        tenantId: user.tenantId,
        actorId: user.id,
        action: 'reports.generate',
        resourceType: 'report_artifact',
        resourceId: generated.id,
        metadata: {
          reportType: body.reportType,
          format: body.format,
          rowCount: generated.rowCount,
          byteSize: generated.byteSize,
          status: 201,
        },
      }).catch(() => undefined);

      return reply.status(201).send({
        id: generated.id,
        report_type: generated.reportType,
        format: generated.format,
        title: generated.title,
        filename: generated.filename,
        mime_type: generated.mimeType,
        row_count: generated.rowCount,
        byte_size: generated.byteSize,
        summary: generated.summary,
        created_at: generated.createdAt,
      });
    },
  );

  // Direct on-demand download endpoint (useful for browser & scoped API keys)
  app.get(
    '/reports/export',
    { preHandler: permissionsGuard(pool, 'servers.read') },
    async (request, reply) => {
      const user = request.serverAuth!;
      const query = z
        .object({
          type: z
            .enum(['fleet_health', 'security', 'patch_status', 'audit_activity'])
            .default('security'),
          format: z.enum(['pdf', 'csv']).default('pdf'),
        })
        .parse(request.query);

      if (!(await checkAuditScopeIfNeeded(pool, request, reply, query.type))) return;

      const generated = await generateAndPersistReport(pool, {
        tenantId: user.tenantId,
        actorId: user.id,
        reportType: query.type,
        format: query.format,
      });

      return reply
        .header('Content-Type', generated.mimeType)
        .header('Content-Disposition', `attachment; filename="${generated.filename}"`)
        .header('X-Report-Artifact-Id', generated.id)
        .send(generated.buffer);
    },
  );

  // List generated report artifacts
  app.get(
    '/reports',
    { preHandler: permissionsGuard(pool, 'servers.read') },
    async (request, reply) => {
      const user = request.serverAuth!;
      const rows = await pool.query(
        `SELECT id, schedule_id, report_type, format, title, filename, mime_type,
                row_count, byte_size, summary, created_at
         FROM report_artifacts
         WHERE tenant_id = $1
         ORDER BY created_at DESC
         LIMIT 100`,
        [user.tenantId],
      );
      return reply.send(rows.rows);
    },
  );

  // Download a previously generated report artifact
  app.get(
    '/reports/:id/download',
    { preHandler: permissionsGuard(pool, 'servers.read') },
    async (request, reply) => {
      const user = request.serverAuth!;
      const params = z.object({ id: z.string().uuid() }).parse(request.params);
      const res = await pool.query(
        `SELECT id, report_type, format, filename, mime_type, content_base64
         FROM report_artifacts
         WHERE tenant_id = $1 AND id = $2
         LIMIT 1`,
        [user.tenantId, params.id],
      );
      const row = res.rows[0] as
        | {
            id: string;
            report_type: ReportType;
            filename: string;
            mime_type: string;
            content_base64: string;
          }
        | undefined;
      if (!row) return reply.status(404).send({ error: 'Report not found' });

      if (!(await checkAuditScopeIfNeeded(pool, request, reply, row.report_type))) return;

      const buffer = Buffer.from(row.content_base64, 'base64');
      return reply
        .header('Content-Type', row.mime_type)
        .header('Content-Disposition', `attachment; filename="${row.filename}"`)
        .send(buffer);
    },
  );

  // Scheduled Reports CRUD & runner
  app.get(
    '/reports/schedules',
    { preHandler: permissionsGuard(pool, 'servers.read') },
    async (request, reply) => {
      const user = request.serverAuth!;
      const rows = await pool.query(
        `SELECT id, name, report_type, format, cron_expression, filters,
                enabled, last_run_at, next_run_at, created_at, updated_at
         FROM report_schedules
         WHERE tenant_id = $1
         ORDER BY created_at DESC`,
        [user.tenantId],
      );
      return reply.send(rows.rows);
    },
  );

  app.post(
    '/reports/schedules',
    { preHandler: permissionsGuard(pool, 'jobs.write') },
    async (request, reply) => {
      const user = request.serverAuth!;
      const body = z
        .object({
          name: z.string().min(1).max(120),
          reportType: z.enum(['fleet_health', 'security', 'patch_status', 'audit_activity']),
          format: z.enum(['pdf', 'csv']).default('pdf'),
          cronExpression: z.string().min(1),
          filters: z.record(z.string(), z.unknown()).default({}),
          enabled: z.boolean().default(true),
        })
        .parse(request.body ?? {});

      if (!(await checkAuditScopeIfNeeded(pool, request, reply, body.reportType))) return;

      try {
        validateCronExpression(body.cronExpression);
      } catch (err) {
        if (err instanceof CommandValidationError) {
          return reply.status(400).send({ error: err.message, code: err.code });
        }
        throw err;
      }

      const id = crypto.randomUUID();
      const nextRunAt = computeNextCronRun(body.cronExpression, new Date()).toISOString();
      const inserted = await pool.query(
        `INSERT INTO report_schedules
         (id, tenant_id, created_by, name, report_type, format, cron_expression, filters, enabled, next_run_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8::jsonb, $9, $10)
         RETURNING *`,
        [
          id,
          user.tenantId,
          user.id,
          body.name.trim(),
          body.reportType,
          body.format,
          body.cronExpression.trim(),
          JSON.stringify(body.filters),
          body.enabled,
          nextRunAt,
        ],
      );
      return reply.status(201).send(inserted.rows[0]);
    },
  );

  app.patch(
    '/reports/schedules/:id',
    { preHandler: permissionsGuard(pool, 'jobs.write') },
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
        } catch (err) {
          if (err instanceof CommandValidationError) {
            return reply.status(400).send({ error: err.message, code: err.code });
          }
          throw err;
        }
      }

      const nextRunAt = body.cronExpression
        ? computeNextCronRun(body.cronExpression, new Date()).toISOString()
        : null;

      const updated = await pool.query(
        `UPDATE report_schedules
         SET enabled = COALESCE($3, enabled),
             cron_expression = COALESCE($4, cron_expression),
             next_run_at = COALESCE($5, next_run_at),
             updated_at = now()
         WHERE tenant_id = $1 AND id = $2
         RETURNING *`,
        [user.tenantId, params.id, body.enabled ?? null, body.cronExpression ?? null, nextRunAt],
      );
      if (!updated.rows[0]) return reply.status(404).send({ error: 'Report schedule not found' });
      return reply.send(updated.rows[0]);
    },
  );

  app.delete(
    '/reports/schedules/:id',
    { preHandler: permissionsGuard(pool, 'jobs.write') },
    async (request, reply) => {
      const user = request.serverAuth!;
      const params = z.object({ id: z.string().uuid() }).parse(request.params);
      await pool.query(`DELETE FROM report_schedules WHERE tenant_id = $1 AND id = $2`, [
        user.tenantId,
        params.id,
      ]);
      return reply.send({ ok: true });
    },
  );

  app.post(
    '/reports/schedules/run-due',
    { preHandler: permissionsGuard(pool, 'jobs.write') },
    async (_request, reply) => {
      const generatedCount = await runDueReportSchedules(pool);
      return reply.send({ generatedCount });
    },
  );
}
