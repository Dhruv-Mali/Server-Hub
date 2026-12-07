import crypto from 'node:crypto';
import type { Pool } from 'pg';
import { computeNextCronRun } from '../scripts/validator.js';
import { renderCsv, renderTabularPdf } from './pdf.js';

export type ReportType = 'fleet_health' | 'security' | 'patch_status' | 'audit_activity';
export type ReportFormat = 'pdf' | 'csv';

export interface GeneratedReportResult {
  id: string;
  reportType: ReportType;
  format: ReportFormat;
  title: string;
  filename: string;
  mimeType: string;
  rowCount: number;
  byteSize: number;
  summary: Record<string, unknown>;
  buffer: Buffer;
  createdAt: string;
}

function pct(used: number | null, total: number | null): string {
  if (!total || total <= 0 || used === null || used === undefined) return 'n/a';
  return `${((Number(used) / Number(total)) * 100).toFixed(1)}%`;
}

export async function generateAndPersistReport(
  pool: Pool,
  params: {
    tenantId: string;
    actorId: string | null;
    scheduleId?: string | null;
    reportType: ReportType;
    format: ReportFormat;
    filters?: Record<string, unknown>;
  },
): Promise<GeneratedReportResult> {
  const nowIso = new Date().toISOString();
  const stamp = nowIso.slice(0, 10);

  let title = '';
  let subtitle = '';
  let summaryPairs: Array<[string, string | number]> = [];
  let summaryJson: Record<string, unknown> = {};
  let pdfColumns: Array<{ header: string; widthChars: number }> = [];
  let csvHeaders: string[] = [];
  let rows: string[][] = [];

  if (params.reportType === 'fleet_health') {
    const res = await pool.query(
      `SELECT s.id, s.name, s.hostname, s.status, s.environment, COALESCE(s.detected_os, s.os) AS os,
              m.uptime_seconds, m.load_1, m.memory_used_bytes, m.memory_total_bytes,
              m.disk_used_bytes, m.disk_total_bytes, COALESCE(f.consecutive_failures, 0) AS failures
       FROM servers s
       LEFT JOIN server_metrics_latest m ON m.server_id = s.id AND m.tenant_id = s.tenant_id
       LEFT JOIN server_poll_failures f ON f.server_id = s.id AND f.tenant_id = s.tenant_id
       WHERE s.tenant_id = $1
       ORDER BY s.name ASC`,
      [params.tenantId],
    );
    const items = res.rows as Array<Record<string, unknown>>;
    const online = items.filter((r) => r.status === 'online').length;
    const offline = items.filter((r) => r.status === 'offline').length;
    title = 'ServerHub Fleet Health Report';
    subtitle = `Tenant server inventory, reachability, CPU load, memory & disk utilization`;
    summaryPairs = [
      ['Total Servers', items.length],
      ['Online', online],
      ['Offline', offline],
    ];
    summaryJson = { totalServers: items.length, online, offline };
    csvHeaders = [
      'Name',
      'Hostname',
      'Status',
      'Environment',
      'OS',
      'Load1',
      'MemoryUsed%',
      'DiskUsed%',
      'PollFailures',
    ];
    pdfColumns = [
      { header: 'Server', widthChars: 20 },
      { header: 'Host', widthChars: 16 },
      { header: 'Status', widthChars: 10 },
      { header: 'Env', widthChars: 12 },
      { header: 'OS', widthChars: 18 },
      { header: 'Load1', widthChars: 7 },
      { header: 'RAM%', widthChars: 7 },
      { header: 'Disk%', widthChars: 7 },
      { header: 'Fail', widthChars: 5 },
    ];
    rows = items.map((r) => [
      String(r.name ?? ''),
      String(r.hostname ?? ''),
      String(r.status ?? ''),
      String(r.environment ?? '-'),
      String(r.os ?? '-'),
      r.load_1 !== null && r.load_1 !== undefined ? Number(r.load_1).toFixed(2) : 'n/a',
      pct(
        r.memory_used_bytes !== null ? Number(r.memory_used_bytes) : null,
        r.memory_total_bytes !== null ? Number(r.memory_total_bytes) : null,
      ),
      pct(
        r.disk_used_bytes !== null ? Number(r.disk_used_bytes) : null,
        r.disk_total_bytes !== null ? Number(r.disk_total_bytes) : null,
      ),
      String(r.failures ?? 0),
    ]);
  } else if (params.reportType === 'security') {
    const res = await pool.query(
      `SELECT f.severity, f.status, f.category, f.title, f.remediation, f.last_seen_at,
              s.name AS server_name, s.hostname
       FROM security_findings f
       JOIN servers s ON s.id = f.server_id AND s.tenant_id = f.tenant_id
       WHERE f.tenant_id = $1
       ORDER BY CASE f.severity
         WHEN 'Critical' THEN 1 WHEN 'High' THEN 2 WHEN 'Medium' THEN 3 WHEN 'Low' THEN 4 ELSE 5
       END, f.last_seen_at DESC
       LIMIT 500`,
      [params.tenantId],
    );
    const items = res.rows as Array<Record<string, unknown>>;
    const openCount = items.filter((r) => r.status === 'open').length;
    const critical = items.filter((r) => r.severity === 'Critical' && r.status === 'open').length;
    const high = items.filter((r) => r.severity === 'High' && r.status === 'open').length;
    title = 'ServerHub Security Posture Report';
    subtitle = 'Hardening configuration checks, CVE findings, exposed ports, and remediation fixes';
    summaryPairs = [
      ['Findings', items.length],
      ['Open', openCount],
      ['Critical Open', critical],
      ['High Open', high],
    ];
    summaryJson = {
      totalFindings: items.length,
      open: openCount,
      criticalOpen: critical,
      highOpen: high,
    };
    csvHeaders = [
      'Server',
      'Hostname',
      'Severity',
      'Status',
      'Category',
      'Finding',
      'Remediation',
      'LastSeen',
    ];
    pdfColumns = [
      { header: 'Server', widthChars: 16 },
      { header: 'Severity', widthChars: 10 },
      { header: 'Status', widthChars: 10 },
      { header: 'Category', widthChars: 14 },
      { header: 'Finding', widthChars: 28 },
      { header: 'Remediation', widthChars: 28 },
    ];
    rows = items.map((r) =>
      params.format === 'csv'
        ? [
            String(r.server_name ?? ''),
            String(r.hostname ?? ''),
            String(r.severity ?? ''),
            String(r.status ?? ''),
            String(r.category ?? ''),
            String(r.title ?? ''),
            String(r.remediation ?? ''),
            String(r.last_seen_at ?? ''),
          ]
        : [
            String(r.server_name ?? ''),
            String(r.severity ?? ''),
            String(r.status ?? ''),
            String(r.category ?? ''),
            String(r.title ?? ''),
            String(r.remediation ?? ''),
          ],
    );
  } else if (params.reportType === 'patch_status') {
    const res = await pool.query(
      `SELECT s.name AS server_name, s.hostname, COALESCE(s.detected_os, s.os) AS os, s.status AS server_status,
              COUNT(f.id) FILTER (WHERE f.status = 'open' AND f.category IN ('pending_updates', 'cve_vulnerability'))::int AS security_updates,
              MAX(j.finished_at) AS last_patch_at
       FROM servers s
       LEFT JOIN security_findings f ON f.server_id = s.id AND f.tenant_id = s.tenant_id
       LEFT JOIN jobs j ON j.server_id = s.id AND j.tenant_id = s.tenant_id AND j.type LIKE 'package_%' AND j.status = 'succeeded'
       WHERE s.tenant_id = $1
       GROUP BY s.id
       ORDER BY security_updates DESC, s.name ASC`,
      [params.tenantId],
    );
    const items = res.rows as Array<Record<string, unknown>>;
    const needPatch = items.filter((r) => Number(r.security_updates ?? 0) > 0).length;
    title = 'ServerHub Patch & Vulnerability Status Report';
    subtitle =
      'Pending OS security updates, vulnerable packages, and latest successful patch timestamps';
    summaryPairs = [
      ['Managed Servers', items.length],
      ['Servers Needing Updates', needPatch],
    ];
    summaryJson = { totalServers: items.length, serversNeedingUpdates: needPatch };
    csvHeaders = [
      'Server',
      'Hostname',
      'OS',
      'Status',
      'OpenSecurityUpdateFindings',
      'LastSuccessfulPatchAt',
    ];
    pdfColumns = [
      { header: 'Server', widthChars: 22 },
      { header: 'Hostname', widthChars: 18 },
      { header: 'OS', widthChars: 22 },
      { header: 'Status', widthChars: 12 },
      { header: 'SecUpdates', widthChars: 12 },
      { header: 'LastPatchedAt', widthChars: 22 },
    ];
    rows = items.map((r) => [
      String(r.server_name ?? ''),
      String(r.hostname ?? ''),
      String(r.os ?? '-'),
      String(r.server_status ?? ''),
      String(r.security_updates ?? 0),
      r.last_patch_at ? String(r.last_patch_at).slice(0, 19) : 'Never',
    ]);
  } else {
    // audit_activity
    const res = await pool.query(
      `SELECT a.sequence_no, a.created_at, a.action, a.resource_type, a.resource_id,
              u.email AS actor_email, a.metadata->>'status' AS http_status
       FROM audit_logs a
       LEFT JOIN users u ON u.id = a.actor_id AND u.tenant_id = a.tenant_id
       WHERE a.tenant_id = $1
       ORDER BY a.created_at DESC
       LIMIT 500`,
      [params.tenantId],
    );
    const items = res.rows as Array<Record<string, unknown>>;
    title = 'ServerHub Audit Activity Report';
    subtitle = 'Tamper-evident authentication, administration, SSH, package, script & API activity';
    summaryPairs = [['Audit Events Included', items.length]];
    summaryJson = { eventCount: items.length };
    csvHeaders = ['Seq', 'Timestamp', 'Actor', 'Action', 'ResourceType', 'ResourceId', 'Status'];
    pdfColumns = [
      { header: 'Seq', widthChars: 7 },
      { header: 'Timestamp', widthChars: 20 },
      { header: 'Actor', widthChars: 24 },
      { header: 'Action', widthChars: 28 },
      { header: 'Resource', widthChars: 18 },
      { header: 'Code', widthChars: 6 },
    ];
    rows = items.map((r) =>
      params.format === 'csv'
        ? [
            String(r.sequence_no ?? ''),
            String(r.created_at ?? ''),
            String(r.actor_email ?? 'system'),
            String(r.action ?? ''),
            String(r.resource_type ?? ''),
            String(r.resource_id ?? ''),
            String(r.http_status ?? ''),
          ]
        : [
            String(r.sequence_no ?? ''),
            String(r.created_at ?? '').slice(0, 19),
            String(r.actor_email ?? 'system'),
            String(r.action ?? ''),
            String(r.resource_type ?? ''),
            String(r.http_status ?? '-'),
          ],
    );
  }

  const buffer =
    params.format === 'pdf'
      ? renderTabularPdf({
          title,
          subtitle,
          generatedAt: nowIso,
          summaryPairs,
          columns: pdfColumns,
          rows,
        })
      : renderCsv(csvHeaders, rows);

  const mimeType = params.format === 'pdf' ? 'application/pdf' : 'text/csv; charset=utf-8';
  const filename = `serverhub-${params.reportType}-${stamp}.${params.format}`;
  const id = crypto.randomUUID();

  await pool.query(
    `INSERT INTO report_artifacts
     (id, tenant_id, schedule_id, created_by, report_type, format, title, filename, mime_type, row_count, byte_size, summary, content_base64)
     VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12::jsonb, $13)`,
    [
      id,
      params.tenantId,
      params.scheduleId ?? null,
      params.actorId,
      params.reportType,
      params.format,
      title,
      filename,
      mimeType,
      rows.length,
      buffer.length,
      JSON.stringify(summaryJson),
      buffer.toString('base64'),
    ],
  );

  return {
    id,
    reportType: params.reportType,
    format: params.format,
    title,
    filename,
    mimeType,
    rowCount: rows.length,
    byteSize: buffer.length,
    summary: summaryJson,
    buffer,
    createdAt: nowIso,
  };
}

export async function runDueReportSchedules(pool: Pool): Promise<number> {
  const due = await pool.query(
    `SELECT id, tenant_id, created_by, report_type, format, cron_expression, filters
     FROM report_schedules
     WHERE enabled = true AND (next_run_at IS NULL OR next_run_at <= now())
     LIMIT 25`,
  );

  let count = 0;
  for (const row of due.rows as Array<{
    id: string;
    tenant_id: string;
    created_by: string | null;
    report_type: ReportType;
    format: ReportFormat;
    cron_expression: string;
    filters: Record<string, unknown>;
  }>) {
    await generateAndPersistReport(pool, {
      tenantId: row.tenant_id,
      actorId: row.created_by,
      scheduleId: row.id,
      reportType: row.report_type,
      format: row.format,
      filters: row.filters,
    });
    const nextRun = computeNextCronRun(row.cron_expression, new Date());
    await pool.query(
      `UPDATE report_schedules SET last_run_at = now(), next_run_at = $2, updated_at = now() WHERE id = $1`,
      [row.id, nextRun.toISOString()],
    );
    count += 1;
  }
  return count;
}

export function startReportScheduler(pool: Pool, pollMs = 60_000) {
  const timer = setInterval(() => {
    void runDueReportSchedules(pool).catch(() => undefined);
  }, pollMs);
  return () => clearInterval(timer);
}
