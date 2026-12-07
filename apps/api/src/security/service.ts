import crypto from 'node:crypto';
import type { Pool } from 'pg';
import { appendAuditLog } from '../audit/writer.js';
import type { ServerConnectionInfo } from '../files/sftp.js';
import type { SshExecResult, SshStreamChunkCallback } from '../system/ssh.js';
import {
  SECURITY_SCAN_COMMAND,
  analyzeSecurityProbe,
  type AnalyzedSecurityScan,
  type FindingSeverity,
} from './scanner.js';

export type ServerCommandExecFn = (
  server: ServerConnectionInfo,
  command: string,
  timeoutMs?: number,
  onChunk?: SshStreamChunkCallback,
) => Promise<SshExecResult>;

export interface ServerRowWithTenant extends ServerConnectionInfo {
  tenant_id: string;
  name?: string;
  os?: string | null;
  detected_os?: string | null;
}

export async function runAndPersistSecurityScan(
  pool: Pool,
  runCommand: ServerCommandExecFn,
  params: {
    tenantId: string;
    server: ServerConnectionInfo;
    triggeredBy: string | null;
    triggerType: 'manual' | 'scheduled';
  },
): Promise<{
  scanId: string;
  status: 'completed' | 'failed';
  analysis?: AnalyzedSecurityScan;
  error?: string;
}> {
  const scanId = crypto.randomUUID();
  await pool.query(
    `INSERT INTO security_scans (id, tenant_id, server_id, triggered_by, trigger_type, status)
     VALUES ($1, $2, $3, $4, $5, 'running')`,
    [scanId, params.tenantId, params.server.id, params.triggeredBy, params.triggerType],
  );

  try {
    const execRes = await runCommand(params.server, SECURITY_SCAN_COMMAND, 30_000);
    const analysis = analyzeSecurityProbe(execRes.stdout, params.server.port);

    await pool.query(
      `UPDATE security_scans
       SET status = 'completed', summary = $2::jsonb, telemetry = $3::jsonb, completed_at = now()
       WHERE id = $1`,
      [scanId, JSON.stringify(analysis.summary), JSON.stringify(analysis.telemetry)],
    );

    const activeRuleIds = new Set(analysis.findings.map((f) => f.ruleId));

    // Resolve findings that no longer apply
    const existingOpen = await pool.query(
      `SELECT id, rule_id FROM security_findings
       WHERE tenant_id = $1 AND server_id = $2 AND status <> 'resolved'`,
      [params.tenantId, params.server.id],
    );
    for (const row of existingOpen.rows as Array<{ id: string; rule_id: string }>) {
      if (!activeRuleIds.has(row.rule_id)) {
        await pool.query(
          `UPDATE security_findings SET status = 'resolved', last_seen_at = now() WHERE id = $1`,
          [row.id],
        );
      }
    }

    // Upsert active findings while keeping acknowledged state if already triaged
    for (const finding of analysis.findings) {
      const updated = await pool.query(
        `UPDATE security_findings
         SET scan_id = $3, severity = $4, title = $5, description = $6, remediation = $7,
             evidence = $8::jsonb, last_seen_at = now()
         WHERE tenant_id = $1 AND server_id = $2 AND rule_id = $9 AND status <> 'resolved'
         RETURNING id`,
        [
          params.tenantId,
          params.server.id,
          scanId,
          finding.severity,
          finding.title,
          finding.description,
          finding.remediation,
          JSON.stringify(finding.evidence),
          finding.ruleId,
        ],
      );
      if (updated.rows.length === 0) {
        await pool.query(
          `INSERT INTO security_findings
           (id, tenant_id, server_id, scan_id, rule_id, category, severity, title, description, remediation, evidence, status)
           VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11::jsonb, 'open')`,
          [
            crypto.randomUUID(),
            params.tenantId,
            params.server.id,
            scanId,
            finding.ruleId,
            finding.category,
            finding.severity,
            finding.title,
            finding.description,
            finding.remediation,
            JSON.stringify(finding.evidence),
          ],
        );
      }
    }

    await appendAuditLog(pool, {
      tenantId: params.tenantId,
      actorId: params.triggeredBy,
      action:
        params.triggerType === 'scheduled' ? 'security.scan.scheduled' : 'security.scan.completed',
      resourceType: 'server',
      resourceId: params.server.id,
      metadata: {
        serverId: params.server.id,
        scanId,
        summary: analysis.summary,
        status: 200,
      },
    }).catch(() => undefined);

    return { scanId, status: 'completed', analysis };
  } catch (err) {
    const message = err instanceof Error ? err.message : 'Security scan failed';
    await pool.query(
      `UPDATE security_scans SET status = 'failed', error = $2, completed_at = now() WHERE id = $1`,
      [scanId, message],
    );
    await appendAuditLog(pool, {
      tenantId: params.tenantId,
      actorId: params.triggeredBy,
      action: 'security.scan.failed',
      resourceType: 'server',
      resourceId: params.server.id,
      metadata: { serverId: params.server.id, scanId, error: message, status: 500 },
    }).catch(() => undefined);

    return { scanId, status: 'failed', error: message };
  }
}

export async function runDueScheduledScans(
  pool: Pool,
  runCommand: ServerCommandExecFn,
): Promise<number> {
  const due = await pool.query(
    `SELECT id, tenant_id, server_id, interval_minutes, created_by
     FROM security_scan_schedules
     WHERE enabled = true AND (next_run_at IS NULL OR next_run_at <= now())
     LIMIT 25`,
  );

  let scannedServers = 0;
  for (const sched of due.rows as Array<{
    id: string;
    tenant_id: string;
    server_id: string | null;
    interval_minutes: number;
    created_by: string | null;
  }>) {
    const targets = sched.server_id
      ? await pool.query(
          `SELECT id, tenant_id, hostname, port, username, host_key_fingerprint
           FROM servers
           WHERE tenant_id = $1 AND id = $2`,
          [sched.tenant_id, sched.server_id],
        )
      : await pool.query(
          `SELECT id, tenant_id, hostname, port, username, host_key_fingerprint
           FROM servers
           WHERE tenant_id = $1 AND status <> 'maintenance'`,
          [sched.tenant_id],
        );

    for (const srv of targets.rows as ServerRowWithTenant[]) {
      await runAndPersistSecurityScan(pool, runCommand, {
        tenantId: sched.tenant_id,
        server: srv,
        triggeredBy: sched.created_by,
        triggerType: 'scheduled',
      }).catch(() => undefined);
      scannedServers += 1;
    }

    await pool.query(
      `UPDATE security_scan_schedules
       SET last_run_at = now(),
           next_run_at = now() + make_interval(mins => $2)
       WHERE id = $1`,
      [sched.id, Number(sched.interval_minutes) || 360],
    );
  }

  return scannedServers;
}

export function startSecurityScanScheduler(
  pool: Pool,
  runCommand: ServerCommandExecFn,
  pollIntervalMs = 60_000,
) {
  const timer = setInterval(() => {
    void runDueScheduledScans(pool, runCommand).catch(() => undefined);
  }, pollIntervalMs);

  return () => clearInterval(timer);
}

export interface ExportFindingRow {
  id: string;
  server_id: string;
  server_name?: string;
  hostname?: string;
  rule_id: string;
  category: string;
  severity: FindingSeverity;
  title: string;
  description: string;
  remediation: string;
  status: string;
  last_seen_at: string;
}

function escapeCsvCell(value: string): string {
  if (/[",\n\r]/.test(value)) {
    return `"${value.replace(/"/g, '""')}"`;
  }
  return value;
}

export function formatSecurityReport(
  format: 'json' | 'csv' | 'markdown',
  title: string,
  findings: ExportFindingRow[],
): { contentType: string; extension: string; body: string } {
  if (format === 'json') {
    return {
      contentType: 'application/json; charset=utf-8',
      extension: 'json',
      body: JSON.stringify(
        {
          title,
          generatedAt: new Date().toISOString(),
          totalFindings: findings.length,
          findings,
        },
        null,
        2,
      ),
    };
  }

  if (format === 'csv') {
    const header = [
      'Finding ID',
      'Server',
      'Hostname',
      'Severity',
      'Category',
      'Status',
      'Rule ID',
      'Title',
      'Description',
      'Remediation',
      'Last Seen',
    ].join(',');
    const rows = findings.map((f) =>
      [
        f.id,
        f.server_name ?? f.server_id,
        f.hostname ?? '',
        f.severity,
        f.category,
        f.status,
        f.rule_id,
        f.title,
        f.description,
        f.remediation,
        f.last_seen_at,
      ]
        .map((v) => escapeCsvCell(String(v ?? '')))
        .join(','),
    );
    return {
      contentType: 'text/csv; charset=utf-8',
      extension: 'csv',
      body: [header, ...rows].join('\n'),
    };
  }

  const lines: string[] = [
    `# ${title}`,
    `Generated: ${new Date().toISOString()}`,
    `Total findings: ${findings.length}`,
    '',
  ];
  for (const f of findings) {
    lines.push(
      `## [${f.severity}] ${f.title}`,
      `- **Server**: ${f.server_name ?? f.server_id}${f.hostname ? ` (${f.hostname})` : ''}`,
      `- **Category**: \`${f.category}\` | **Rule**: \`${f.rule_id}\` | **Status**: ${f.status}`,
      `- **Details**: ${f.description}`,
      `- **Remediation**: ${f.remediation}`,
      '',
    );
  }
  return {
    contentType: 'text/markdown; charset=utf-8',
    extension: 'md',
    body: lines.join('\n'),
  };
}
