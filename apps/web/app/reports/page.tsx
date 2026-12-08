'use client';
import { useMutation, useQuery } from '@tanstack/react-query';
import { useState } from 'react';
import { API_BASE_URL, apiFetch } from '../../src/api';
import { usePermission, useAuth } from '../../src/usePermission';

type ReportType = 'fleet_health' | 'security' | 'patch_status' | 'audit_activity';
type ReportFormat = 'pdf' | 'csv';

interface ReportArtifactRow {
  id: string;
  schedule_id: string | null;
  report_type: ReportType;
  format: ReportFormat;
  title: string;
  filename: string;
  mime_type: string;
  row_count: number;
  byte_size: number;
  summary: Record<string, unknown>;
  created_at: string;
}

interface ReportScheduleRow {
  id: string;
  name: string;
  report_type: ReportType;
  format: ReportFormat;
  cron_expression: string;
  enabled: boolean;
  last_run_at: string | null;
  next_run_at: string | null;
}

const REPORT_LABELS: Record<ReportType, string> = {
  fleet_health: 'Fleet Health (Inventory, Load, RAM, Disk)',
  security: 'Security Posture (Findings & Remediation)',
  patch_status: 'Patch Status (Pending Updates & Patch History)',
  audit_activity: 'Audit Activity Log',
};

export default function ReportsPage() {
  const { loading: authLoading, authenticated } = useAuth();
  const canRead = usePermission()('servers.read');
  const canReadAudit = usePermission()('audit.read');
  const canSchedule = usePermission()('jobs.write');

  const [reportType, setReportType] = useState<ReportType>('security');
  const [format, setFormat] = useState<ReportFormat>('pdf');

  // Schedule form
  const [schedName, setSchedName] = useState('');
  const [schedType, setSchedType] = useState<ReportType>('security');
  const [schedFormat, setSchedFormat] = useState<ReportFormat>('pdf');
  const [schedCron, setSchedCron] = useState('0 7 * * 1');

  const [notice, setNotice] = useState('');
  const [errorMsg, setErrorMsg] = useState('');

  const artifactsQuery = useQuery({
    queryKey: ['report-artifacts'],
    enabled: canRead,
    queryFn: () => apiFetch<ReportArtifactRow[]>('/reports'),
  });

  const schedulesQuery = useQuery({
    queryKey: ['report-schedules'],
    enabled: canRead,
    queryFn: () => apiFetch<ReportScheduleRow[]>('/reports/schedules'),
  });

  const generateMutation = useMutation({
    mutationFn: () =>
      apiFetch<ReportArtifactRow>('/reports/generate', {
        method: 'POST',
        body: JSON.stringify({ reportType, format }),
      }),
    onSuccess: (created) => {
      setErrorMsg('');
      setNotice(
        `Generated "${created.title}" (${created.format.toUpperCase()}, ${created.row_count} rows, ${created.byte_size} bytes).`,
      );
      void artifactsQuery.refetch();
    },
    onError: (err: Error) => setErrorMsg(err.message),
  });

  const createScheduleMutation = useMutation({
    mutationFn: () =>
      apiFetch<ReportScheduleRow>('/reports/schedules', {
        method: 'POST',
        body: JSON.stringify({
          name: schedName.trim(),
          reportType: schedType,
          format: schedFormat,
          cronExpression: schedCron.trim(),
          enabled: true,
        }),
      }),
    onSuccess: (created) => {
      setErrorMsg('');
      setNotice(`Scheduled report "${created.name}" (${created.cron_expression}).`);
      setSchedName('');
      void schedulesQuery.refetch();
    },
    onError: (err: Error) => setErrorMsg(err.message),
  });

  const toggleScheduleMutation = useMutation({
    mutationFn: ({ id, enabled }: { id: string; enabled: boolean }) =>
      apiFetch(`/reports/schedules/${id}`, {
        method: 'PATCH',
        body: JSON.stringify({ enabled }),
      }),
    onSuccess: () => {
      void schedulesQuery.refetch();
    },
    onError: (err: Error) => setErrorMsg(err.message),
  });

  const deleteScheduleMutation = useMutation({
    mutationFn: (id: string) => apiFetch(`/reports/schedules/${id}`, { method: 'DELETE' }),
    onSuccess: () => {
      setNotice('Report schedule deleted.');
      void schedulesQuery.refetch();
    },
    onError: (err: Error) => setErrorMsg(err.message),
  });

  const runDueMutation = useMutation({
    mutationFn: () =>
      apiFetch<{ generatedCount: number }>('/reports/schedules/run-due', { method: 'POST' }),
    onSuccess: (res) => {
      setErrorMsg('');
      setNotice(`Generated ${res.generatedCount} scheduled report(s).`);
      void schedulesQuery.refetch();
      void artifactsQuery.refetch();
    },
    onError: (err: Error) => setErrorMsg(err.message),
  });

  if (authLoading) {
    return <div className="loading-state">Checking permissions...</div>;
  }

  if (!authenticated) {
    return null;
  }

  if (!canRead) {
    return (
      <section>
        <h1>Reports</h1>
        <div className="error-state">
          You lack permission (<code>servers.read</code>) to view reports. Ask an administrator to
          assign a role with <code>servers.read</code> access.
        </div>
      </section>
    );
  }

  const artifacts = artifactsQuery.data ?? [];
  const schedules = schedulesQuery.data ?? [];

  return (
    <section>
      <div className="page-heading" style={{ marginBottom: '0.85rem' }}>
        <div>
          <h1>Reports (PDF &amp; CSV)</h1>
          <p>
            Export instant PDF or CSV reports of server health, security posture, OS updates, or
            audit activity.
          </p>
        </div>
        <div className="actions">
          <a
            href={`${API_BASE_URL}/docs`}
            target="_blank"
            rel="noreferrer"
            className="btn-link secondary btn-sm"
          >
            OpenAPI Docs ↗
          </a>
        </div>
      </div>

      <div className="sub-guide-strip">
        <div className="sub-guide-step">
          <span className="sub-guide-num">1</span>
          <div>
            <strong>Choose Report &amp; Format</strong>
            <span>Pick Fleet Health, Security, Patches, or Audit in PDF or CSV.</span>
          </div>
        </div>
        <div className="sub-guide-step">
          <span className="sub-guide-num">2</span>
          <div>
            <strong>Download or Archive</strong>
            <span>Download immediately or save an artifact copy in ServerHub.</span>
          </div>
        </div>
        <div className="sub-guide-step">
          <span className="sub-guide-num">3</span>
          <div>
            <strong>Automate Delivery</strong>
            <span>Optional daily/weekly scheduled report runs below.</span>
          </div>
        </div>
      </div>

      {notice && <div className="success-state">{notice}</div>}
      {errorMsg && <div className="error-state">{errorMsg}</div>}

      {/* On-Demand Report Generator */}
      <div className="panel" style={{ marginBottom: 16 }}>
        <h2 style={{ marginTop: 0 }}>Generate On-Demand Report</h2>
        <div className="grid-2" style={{ gap: 12 }}>
          <label>
            Report Type
            <select
              value={reportType}
              onChange={(e) => setReportType(e.target.value as ReportType)}
            >
              <option value="fleet_health">{REPORT_LABELS.fleet_health}</option>
              <option value="security">{REPORT_LABELS.security}</option>
              <option value="patch_status">{REPORT_LABELS.patch_status}</option>
              {canReadAudit && (
                <option value="audit_activity">{REPORT_LABELS.audit_activity}</option>
              )}
            </select>
          </label>
          <label>
            Format
            <select value={format} onChange={(e) => setFormat(e.target.value as ReportFormat)}>
              <option value="pdf">PDF (.pdf)</option>
              <option value="csv">CSV (.csv)</option>
            </select>
          </label>
        </div>
        <div style={{ marginTop: 12, display: 'flex', gap: 10, flexWrap: 'wrap' }}>
          <button
            className="sub-btn-tint"
            disabled={generateMutation.isPending}
            onClick={() => generateMutation.mutate()}
          >
            {generateMutation.isPending ? 'Generating...' : 'Generate & Save Artifact'}
          </button>
          <a
            href={`${API_BASE_URL}/reports/export?type=${encodeURIComponent(reportType)}&format=${encodeURIComponent(format)}`}
            target="_blank"
            rel="noreferrer"
            className="btn-link secondary"
          >
            Direct Download ({format.toUpperCase()})
          </a>
        </div>
      </div>

      {/* Scheduled Reports */}
      <div className="panel" style={{ marginBottom: 16 }}>
        <div className="page-heading" style={{ marginBottom: 10 }}>
          <h2 style={{ margin: 0 }}>Scheduled Reports ({schedules.length})</h2>
          {canSchedule && (
            <button
              className="secondary"
              disabled={runDueMutation.isPending}
              onClick={() => runDueMutation.mutate()}
            >
              {runDueMutation.isPending ? 'Running...' : 'Run Due Schedules Now'}
            </button>
          )}
        </div>

        {canSchedule && (
          <div className="grid-2" style={{ gap: 12, marginBottom: 14 }}>
            <div>
              <label>Schedule Name</label>
              <input
                value={schedName}
                onChange={(e) => setSchedName(e.target.value)}
                placeholder="e.g. Weekly Monday Security PDF"
              />
            </div>
            <div style={{ display: 'flex', gap: 8 }}>
              <div style={{ flex: 1 }}>
                <label>Report Type</label>
                <select
                  value={schedType}
                  onChange={(e) => setSchedType(e.target.value as ReportType)}
                >
                  <option value="fleet_health">Fleet Health</option>
                  <option value="security">Security</option>
                  <option value="patch_status">Patch Status</option>
                  {canReadAudit && <option value="audit_activity">Audit Activity</option>}
                </select>
              </div>
              <div style={{ width: 100 }}>
                <label>Format</label>
                <select
                  value={schedFormat}
                  onChange={(e) => setSchedFormat(e.target.value as ReportFormat)}
                >
                  <option value="pdf">PDF</option>
                  <option value="csv">CSV</option>
                </select>
              </div>
              <div style={{ width: 150 }}>
                <label>Cron</label>
                <input value={schedCron} onChange={(e) => setSchedCron(e.target.value)} />
              </div>
            </div>
            <div>
              <button
                disabled={!schedName.trim() || createScheduleMutation.isPending}
                onClick={() => createScheduleMutation.mutate()}
              >
                {createScheduleMutation.isPending ? 'Saving...' : 'Create Report Schedule'}
              </button>
            </div>
          </div>
        )}

        <table>
          <thead>
            <tr>
              <th>Name</th>
              <th>Type</th>
              <th>Format</th>
              <th>Cron</th>
              <th>Next Run</th>
              <th>Status</th>
              <th>Actions</th>
            </tr>
          </thead>
          <tbody>
            {schedules.map((sch) => (
              <tr key={sch.id}>
                <td>
                  <strong>{sch.name}</strong>
                </td>
                <td>{sch.report_type}</td>
                <td>{sch.format.toUpperCase()}</td>
                <td>
                  <code>{sch.cron_expression}</code>
                </td>
                <td>{sch.next_run_at ? new Date(sch.next_run_at).toLocaleString() : '—'}</td>
                <td>{sch.enabled ? 'Enabled' : 'Paused'}</td>
                <td>
                  {canSchedule && (
                    <div className="actions">
                      <button
                        className="secondary"
                        onClick={() =>
                          toggleScheduleMutation.mutate({ id: sch.id, enabled: !sch.enabled })
                        }
                      >
                        {sch.enabled ? 'Pause' : 'Resume'}
                      </button>
                      <button
                        className="secondary"
                        onClick={() => deleteScheduleMutation.mutate(sch.id)}
                      >
                        Delete
                      </button>
                    </div>
                  )}
                </td>
              </tr>
            ))}
            {schedules.length === 0 && (
              <tr>
                <td colSpan={7} className="muted">
                  No scheduled reports configured.
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </div>

      {/* Stored Report Artifacts */}
      <div className="panel">
        <h2 style={{ marginTop: 0 }}>Generated Reports ({artifacts.length})</h2>
        <table>
          <thead>
            <tr>
              <th>Title</th>
              <th>Type</th>
              <th>Format</th>
              <th>Rows</th>
              <th>Size</th>
              <th>Created</th>
              <th>Download</th>
            </tr>
          </thead>
          <tbody>
            {artifacts.map((art) => (
              <tr key={art.id}>
                <td>
                  <strong>{art.title}</strong>
                  <div className="muted" style={{ fontSize: 12 }}>
                    <code>{art.filename}</code>
                  </div>
                </td>
                <td>{art.report_type}</td>
                <td>{art.format.toUpperCase()}</td>
                <td>{art.row_count}</td>
                <td>{(art.byte_size / 1024).toFixed(1)} KB</td>
                <td>{new Date(art.created_at).toLocaleString()}</td>
                <td>
                  <a
                    href={`${API_BASE_URL}/reports/${art.id}/download`}
                    target="_blank"
                    rel="noreferrer"
                    className="secondary"
                    style={{
                      display: 'inline-flex',
                      alignItems: 'center',
                      borderRadius: 6,
                      padding: '0.45rem 0.75rem',
                      textDecoration: 'none',
                    }}
                  >
                    Download {art.format.toUpperCase()}
                  </a>
                </td>
              </tr>
            ))}
            {artifacts.length === 0 && (
              <tr>
                <td colSpan={7} className="muted">
                  No generated reports yet.
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </div>
    </section>
  );
}
