import crypto from 'node:crypto';
import type { FastifyInstance } from 'fastify';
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
import type { AnalyzedSecurityScan } from './scanner.js';
import {
  formatSecurityReport,
  runAndPersistSecurityScan,
  runDueScheduledScans,
  type ExportFindingRow,
} from './service.js';

export interface SecurityRouteOptions {
  commandRunner?: SshCommandRunner;
  onScanCompleted?: (
    tenantId: string,
    serverId: string,
    analysis: AnalyzedSecurityScan,
  ) => Promise<void> | void;
}

async function loadServer(
  pool: Pool,
  tenantId: string,
  serverId: string,
): Promise<(ServerConnectionInfo & { name?: string }) | null> {
  const row = await pool.query(
    `SELECT id, name, hostname, port, username, host_key_fingerprint
     FROM servers
     WHERE tenant_id = $1 AND id = $2
     LIMIT 1`,
    [tenantId, serverId],
  );
  return (row.rows[0] as (ServerConnectionInfo & { name?: string }) | undefined) ?? null;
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

export function registerSecurityRoutes(
  app: FastifyInstance,
  pool: Pool,
  credentials: CredentialsService,
  options: SecurityRouteOptions = {},
) {
  const runCommand = createSshCommandRunner(
    credentials,
    options.commandRunner ?? defaultSshCommandRunner,
  );

  // Run an on-demand security scan on a single server
  app.post(
    '/servers/:id/security/scan',
    { preHandler: [permissionsGuard(pool, 'security.scan'), serverAccessGuard(pool)] },
    async (request, reply) => {
      const user = request.serverAuth!;
      const params = z.object({ id: z.string().uuid() }).parse(request.params);
      const server = await loadServer(pool, user.tenantId, params.id);
      if (!server) return reply.status(404).send({ error: 'Server not found' });

      const result = await runAndPersistSecurityScan(pool, runCommand, {
        tenantId: user.tenantId,
        server,
        triggeredBy: user.id,
        triggerType: 'manual',
      });

      if (result.status === 'completed' && result.analysis && options.onScanCompleted) {
        await Promise.resolve(
          options.onScanCompleted(user.tenantId, server.id, result.analysis),
        ).catch(() => undefined);
      }

      if (result.status === 'failed') {
        return reply.status(502).send({
          scanId: result.scanId,
          status: 'failed',
          error: result.error || 'Security scan failed',
        });
      }

      const findings = await pool.query(
        `SELECT id, server_id, scan_id, rule_id, category, severity, title, description,
                remediation, evidence, status, first_seen_at, last_seen_at
         FROM security_findings
         WHERE tenant_id = $1 AND server_id = $2 AND status <> 'resolved'
         ORDER BY CASE severity
           WHEN 'Critical' THEN 1 WHEN 'High' THEN 2 WHEN 'Medium' THEN 3 WHEN 'Low' THEN 4 ELSE 5
         END, last_seen_at DESC`,
        [user.tenantId, params.id],
      );

      return reply.send({
        scanId: result.scanId,
        status: 'completed',
        summary: result.analysis!.summary,
        telemetry: result.analysis!.telemetry,
        findings: findings.rows,
      });
    },
  );

  // Latest per-server security state, telemetry, scan history, and findings
  app.get(
    '/servers/:id/security',
    { preHandler: [permissionsGuard(pool, 'servers.read'), serverAccessGuard(pool)] },
    async (request, reply) => {
      const user = request.serverAuth!;
      const params = z.object({ id: z.string().uuid() }).parse(request.params);
      const query = z
        .object({ includeResolved: z.enum(['true', 'false']).default('false') })
        .parse(request.query);

      const server = await loadServer(pool, user.tenantId, params.id);
      if (!server) return reply.status(404).send({ error: 'Server not found' });

      const scans = await pool.query(
        `SELECT id, trigger_type, status, summary, telemetry, error, started_at, completed_at
         FROM security_scans
         WHERE tenant_id = $1 AND server_id = $2
         ORDER BY started_at DESC
         LIMIT 15`,
        [user.tenantId, params.id],
      );

      const latest = scans.rows[0] ?? null;
      const findings = await pool.query(
        `SELECT id, server_id, scan_id, rule_id, category, severity, title, description,
                remediation, evidence, status, first_seen_at, last_seen_at
         FROM security_findings
         WHERE tenant_id = $1 AND server_id = $2
           AND ($3 = true OR status <> 'resolved')
         ORDER BY CASE severity
           WHEN 'Critical' THEN 1 WHEN 'High' THEN 2 WHEN 'Medium' THEN 3 WHEN 'Low' THEN 4 ELSE 5
         END, last_seen_at DESC`,
        [user.tenantId, params.id, query.includeResolved === 'true'],
      );

      return reply.send({
        server: { id: server.id, name: server.name, hostname: server.hostname },
        latestScan: latest,
        recentScans: scans.rows.map((s) => ({
          id: s.id,
          trigger_type: s.trigger_type,
          status: s.status,
          summary: s.summary,
          started_at: s.started_at,
          completed_at: s.completed_at,
          error: s.error,
        })),
        findings: findings.rows,
      });
    },
  );

  // Fleet-wide findings query across all permitted servers
  app.get(
    '/security/findings',
    { preHandler: permissionsGuard(pool, 'servers.read') },
    async (request, reply) => {
      const user = request.serverAuth!;
      const query = z
        .object({
          severity: z.enum(['Critical', 'High', 'Medium', 'Low', 'Informational']).optional(),
          status: z.enum(['open', 'acknowledged', 'resolved', 'all']).default('open'),
          category: z.string().optional(),
          serverId: z.string().uuid().optional(),
          search: z.string().optional(),
        })
        .parse(request.query);

      const privileged = await isPrivilegedRole(pool, user.tenantId, user.id);

      const rows = await pool.query(
        `SELECT f.id, f.server_id, s.name AS server_name, s.hostname, f.scan_id,
                f.rule_id, f.category, f.severity, f.title, f.description,
                f.remediation, f.evidence, f.status, f.first_seen_at, f.last_seen_at
         FROM security_findings f
         JOIN servers s ON s.id = f.server_id AND s.tenant_id = f.tenant_id
         WHERE f.tenant_id = $1
           AND ($2::boolean = true OR EXISTS(
             SELECT 1 FROM server_permissions sp
             WHERE sp.tenant_id = f.tenant_id AND sp.user_id = $3 AND sp.server_id = f.server_id
           ))
           AND ($4::text IS NULL OR f.severity = $4)
           AND ($5 = 'all' OR ($5 = 'open' AND f.status = 'open') OR ($5 <> 'all' AND f.status = $5))
           AND ($6::text IS NULL OR f.category = $6)
           AND ($7::uuid IS NULL OR f.server_id = $7)
           AND ($8 = '' OR f.title ILIKE $8 OR f.description ILIKE $8 OR f.remediation ILIKE $8 OR s.name ILIKE $8)
         ORDER BY CASE f.severity
           WHEN 'Critical' THEN 1 WHEN 'High' THEN 2 WHEN 'Medium' THEN 3 WHEN 'Low' THEN 4 ELSE 5
         END, f.last_seen_at DESC
         LIMIT 500`,
        [
          user.tenantId,
          privileged,
          user.id,
          query.severity ?? null,
          query.status,
          query.category || null,
          query.serverId ?? null,
          query.search ? `%${query.search}%` : '',
        ],
      );

      const items = rows.rows as ExportFindingRow[];
      const counts = {
        critical: items.filter((i) => i.severity === 'Critical').length,
        high: items.filter((i) => i.severity === 'High').length,
        medium: items.filter((i) => i.severity === 'Medium').length,
        low: items.filter((i) => i.severity === 'Low').length,
        informational: items.filter((i) => i.severity === 'Informational').length,
        total: items.length,
      };

      return reply.send({ counts, findings: items });
    },
  );

  // Trigger a fleet-wide scan across permitted servers
  app.post(
    '/security/scans/run-fleet',
    { preHandler: permissionsGuard(pool, 'security.scan') },
    async (request, reply) => {
      const user = request.serverAuth!;
      const privileged = await isPrivilegedRole(pool, user.tenantId, user.id);

      const servers = await pool.query(
        `SELECT id, name, hostname, port, username, host_key_fingerprint
         FROM servers
         WHERE tenant_id = $1 AND status <> 'maintenance'
           AND ($2::boolean = true OR EXISTS(
             SELECT 1 FROM server_permissions sp
             WHERE sp.tenant_id = servers.tenant_id AND sp.user_id = $3 AND sp.server_id = servers.id
           ))`,
        [user.tenantId, privileged, user.id],
      );

      const results: Array<{ serverId: string; status: string; scanId: string; error?: string }> =
        [];
      for (const srv of servers.rows as Array<ServerConnectionInfo & { name: string }>) {
        const res = await runAndPersistSecurityScan(pool, runCommand, {
          tenantId: user.tenantId,
          server: srv,
          triggeredBy: user.id,
          triggerType: 'manual',
        });
        results.push({
          serverId: srv.id,
          status: res.status,
          scanId: res.scanId,
          error: res.error,
        });
      }

      return reply.send({ scannedCount: results.length, results });
    },
  );

  // Update finding status (open, acknowledged, resolved)
  app.patch(
    '/security/findings/:findingId',
    { preHandler: permissionsGuard(pool, 'security.scan') },
    async (request, reply) => {
      const user = request.serverAuth!;
      const params = z.object({ findingId: z.string().uuid() }).parse(request.params);
      const body = z
        .object({ status: z.enum(['open', 'acknowledged', 'resolved']) })
        .parse(request.body);

      const updated = await pool.query(
        `UPDATE security_findings
         SET status = $3, last_seen_at = now()
         WHERE tenant_id = $1 AND id = $2
         RETURNING id, server_id, rule_id, status`,
        [user.tenantId, params.findingId, body.status],
      );
      if (!updated.rows[0]) return reply.status(404).send({ error: 'Finding not found' });

      await appendAuditLog(pool, {
        tenantId: user.tenantId,
        actorId: user.id,
        action: 'security.finding.status',
        resourceType: 'security_finding',
        resourceId: params.findingId,
        metadata: { status: 200, newStatus: body.status },
      }).catch(() => undefined);

      return reply.send(updated.rows[0]);
    },
  );

  // Export security report (fleet-wide or server-specific)
  app.get(
    '/security/reports/export',
    { preHandler: permissionsGuard(pool, 'servers.read') },
    async (request, reply) => {
      const user = request.serverAuth!;
      const query = z
        .object({
          format: z.enum(['json', 'csv', 'markdown']).default('csv'),
          serverId: z.string().uuid().optional(),
          severity: z.enum(['Critical', 'High', 'Medium', 'Low', 'Informational']).optional(),
          status: z.enum(['open', 'acknowledged', 'resolved', 'all']).default('open'),
        })
        .parse(request.query);

      const privileged = await isPrivilegedRole(pool, user.tenantId, user.id);

      const rows = await pool.query(
        `SELECT f.id, f.server_id, s.name AS server_name, s.hostname,
                f.rule_id, f.category, f.severity, f.title, f.description,
                f.remediation, f.status, f.last_seen_at
         FROM security_findings f
         JOIN servers s ON s.id = f.server_id AND s.tenant_id = f.tenant_id
         WHERE f.tenant_id = $1
           AND ($2::boolean = true OR EXISTS(
             SELECT 1 FROM server_permissions sp
             WHERE sp.tenant_id = f.tenant_id AND sp.user_id = $3 AND sp.server_id = f.server_id
           ))
           AND ($4::uuid IS NULL OR f.server_id = $4)
           AND ($5::text IS NULL OR f.severity = $5)
           AND ($6 = 'all' OR f.status = $6)
         ORDER BY CASE f.severity
           WHEN 'Critical' THEN 1 WHEN 'High' THEN 2 WHEN 'Medium' THEN 3 WHEN 'Low' THEN 4 ELSE 5
         END, s.name, f.last_seen_at DESC`,
        [
          user.tenantId,
          privileged,
          user.id,
          query.serverId ?? null,
          query.severity ?? null,
          query.status,
        ],
      );

      const report = formatSecurityReport(
        query.format,
        query.serverId
          ? `ServerHub Security Report (${query.serverId})`
          : 'ServerHub Fleet Security Report',
        rows.rows as ExportFindingRow[],
      );

      return reply
        .header('Content-Type', report.contentType)
        .header(
          'Content-Disposition',
          `attachment; filename="security-report-${new Date().toISOString().slice(0, 10)}.${report.extension}"`,
        )
        .send(report.body);
    },
  );

  // Scheduled security scan CRUD + manual due execution trigger
  app.get(
    '/security/schedules',
    { preHandler: permissionsGuard(pool, 'servers.read') },
    async (request, reply) => {
      const user = request.serverAuth!;
      const rows = await pool.query(
        `SELECT sc.id, sc.server_id, s.name AS server_name, sc.interval_minutes,
                sc.enabled, sc.last_run_at, sc.next_run_at, sc.created_at
         FROM security_scan_schedules sc
         LEFT JOIN servers s ON s.id = sc.server_id AND s.tenant_id = sc.tenant_id
         WHERE sc.tenant_id = $1
         ORDER BY sc.created_at DESC`,
        [user.tenantId],
      );
      return reply.send(rows.rows);
    },
  );

  app.post(
    '/security/schedules',
    { preHandler: permissionsGuard(pool, 'security.scan') },
    async (request, reply) => {
      const user = request.serverAuth!;
      const body = z
        .object({
          serverId: z.string().uuid().nullable().optional(),
          intervalMinutes: z.coerce.number().int().min(5).max(43200).default(360),
          enabled: z.boolean().default(true),
        })
        .parse(request.body ?? {});

      const id = crypto.randomUUID();
      const inserted = await pool.query(
        `INSERT INTO security_scan_schedules
         (id, tenant_id, server_id, interval_minutes, enabled, next_run_at, created_by)
         VALUES ($1, $2, $3, $4, $5, now() + make_interval(mins => $4), $6)
         RETURNING id, server_id, interval_minutes, enabled, last_run_at, next_run_at, created_at`,
        [id, user.tenantId, body.serverId ?? null, body.intervalMinutes, body.enabled, user.id],
      );

      await appendAuditLog(pool, {
        tenantId: user.tenantId,
        actorId: user.id,
        action: 'security.schedule.create',
        resourceType: 'security_scan_schedule',
        resourceId: id,
        metadata: {
          serverId: body.serverId ?? null,
          intervalMinutes: body.intervalMinutes,
          status: 201,
        },
      }).catch(() => undefined);

      return reply.status(201).send(inserted.rows[0]);
    },
  );

  app.patch(
    '/security/schedules/:id',
    { preHandler: permissionsGuard(pool, 'security.scan') },
    async (request, reply) => {
      const user = request.serverAuth!;
      const params = z.object({ id: z.string().uuid() }).parse(request.params);
      const body = z
        .object({
          enabled: z.boolean().optional(),
          intervalMinutes: z.coerce.number().int().min(5).max(43200).optional(),
        })
        .parse(request.body ?? {});

      const updated = await pool.query(
        `UPDATE security_scan_schedules
         SET enabled = COALESCE($3, enabled),
             interval_minutes = COALESCE($4, interval_minutes)
         WHERE tenant_id = $1 AND id = $2
         RETURNING id, server_id, interval_minutes, enabled, last_run_at, next_run_at`,
        [user.tenantId, params.id, body.enabled ?? null, body.intervalMinutes ?? null],
      );
      if (!updated.rows[0]) return reply.status(404).send({ error: 'Schedule not found' });
      return reply.send(updated.rows[0]);
    },
  );

  app.delete(
    '/security/schedules/:id',
    { preHandler: permissionsGuard(pool, 'security.scan') },
    async (request, reply) => {
      const user = request.serverAuth!;
      const params = z.object({ id: z.string().uuid() }).parse(request.params);
      await pool.query(`DELETE FROM security_scan_schedules WHERE tenant_id = $1 AND id = $2`, [
        user.tenantId,
        params.id,
      ]);
      return reply.send({ ok: true });
    },
  );

  app.post(
    '/security/schedules/run-due',
    { preHandler: permissionsGuard(pool, 'security.scan') },
    async (_request, reply) => {
      const scannedServers = await runDueScheduledScans(pool, runCommand);
      return reply.send({ scannedServers });
    },
  );
}
