'use client';
import { useMutation, useQuery } from '@tanstack/react-query';
import { useState } from 'react';
import { API_BASE_URL, apiFetch } from '../src/api';
import { usePermission } from '../src/usePermission';

type Severity = 'Critical' | 'High' | 'Medium' | 'Low' | 'Informational';

interface FindingRow {
  id: string;
  server_id: string;
  rule_id: string;
  category: string;
  severity: Severity;
  title: string;
  description: string;
  remediation: string;
  evidence: Record<string, unknown>;
  status: 'open' | 'acknowledged' | 'resolved';
  first_seen_at: string;
  last_seen_at: string;
}

interface SecurityTelemetry {
  failedLogins: Array<{ timestamp: string; user: string; sourceIp: string; raw: string }>;
  loginHistory: Array<{ user: string; tty: string; sourceHost: string; sessionInfo: string }>;
  activeSessions: Array<{
    user: string;
    tty: string;
    loginAt: string;
    idle: string;
    from: string;
  }>;
  suspiciousProcesses: Array<{
    pid: number;
    user: string;
    cpuPercent: number;
    command: string;
    args: string;
    reason: string;
  }>;
  exposedPorts: Array<{
    protocol: string;
    localAddress: string;
    localPort: number;
    process: string | null;
    pid: number | null;
    sensitiveService: string | null;
  }>;
  pendingSecurityUpdates: Array<{
    name: string;
    currentVersion: string | null;
    newVersion: string;
    repository: string;
  }>;
  pendingTotalUpdates: number;
  firewallStatus: {
    backend: string;
    enabled: boolean;
    defaultIncoming: string;
    defaultOutgoing: string;
  };
  configSnapshot: {
    permitRootLogin: string | null;
    passwordAuthentication: string | null;
    permitEmptyPasswords: string | null;
    x11Forwarding: string | null;
    maxAuthTries: number | null;
    aslr: number | null;
    ipForward: number | null;
    checkedFiles: Array<{ path: string; mode: string; owner: string; group: string }>;
  };
}

interface ServerSecurityResponse {
  server: { id: string; name: string; hostname: string };
  latestScan: {
    id: string;
    trigger_type: string;
    status: string;
    summary: {
      critical: number;
      high: number;
      medium: number;
      low: number;
      informational: number;
      totalFindings: number;
      failedLoginsCount: number;
      exposedPortsCount: number;
      suspiciousProcessesCount: number;
      pendingSecurityUpdatesCount: number;
      firewallEnabled: boolean;
    };
    telemetry: SecurityTelemetry;
    started_at: string;
    completed_at: string | null;
  } | null;
  findings: FindingRow[];
}

type SecuritySubTab = 'findings' | 'auth' | 'hardening';

const SEVERITY_COLOR: Record<Severity, string> = {
  Critical: '#c93636',
  High: '#e66c24',
  Medium: '#d4940a',
  Low: '#315efb',
  Informational: '#64748b',
};

export function ServerSecurityPanel({ serverId }: { serverId: string }) {
  const canRead = usePermission()('servers.read');
  const canScan = usePermission()('security.scan');

  const [subTab, setSubTab] = useState<SecuritySubTab>('findings');
  const [severityFilter, setSeverityFilter] = useState<string>('all');
  const [includeResolved, setIncludeResolved] = useState(false);
  const [notice, setNotice] = useState('');
  const [errorMsg, setErrorMsg] = useState('');

  const securityQuery = useQuery({
    queryKey: ['server-security', serverId, includeResolved],
    enabled: Boolean(canRead && serverId),
    queryFn: () =>
      apiFetch<ServerSecurityResponse>(
        `/servers/${serverId}/security?includeResolved=${includeResolved ? 'true' : 'false'}`,
      ),
  });

  const scanMutation = useMutation({
    mutationFn: () =>
      apiFetch<{ scanId: string; summary: { totalFindings: number } }>(
        `/servers/${serverId}/security/scan`,
        { method: 'POST', body: JSON.stringify({}) },
      ),
    onSuccess: (res) => {
      setErrorMsg('');
      setNotice(`Security scan completed: ${res.summary.totalFindings} active finding(s).`);
      void securityQuery.refetch();
    },
    onError: (err) => {
      setNotice('');
      setErrorMsg(err.message);
    },
  });

  const triageMutation = useMutation({
    mutationFn: (vars: { findingId: string; status: 'open' | 'acknowledged' | 'resolved' }) =>
      apiFetch(`/security/findings/${vars.findingId}`, {
        method: 'PATCH',
        body: JSON.stringify({ status: vars.status }),
      }),
    onSuccess: () => {
      void securityQuery.refetch();
    },
    onError: (err) => setErrorMsg(err.message),
  });

  const latest = securityQuery.data?.latestScan;
  const telemetry = latest?.telemetry;
  const findings = (securityQuery.data?.findings ?? []).filter(
    (f) => severityFilter === 'all' || f.severity === severityFilter,
  );

  return (
    <div>
      <div className="tab-toolbar" style={{ flexWrap: 'wrap', gap: '0.6rem' }}>
        <div className="actions" style={{ flexWrap: 'wrap' }}>
          {canScan && (
            <button
              type="button"
              disabled={scanMutation.isPending}
              onClick={() => scanMutation.mutate()}
            >
              {scanMutation.isPending ? 'Scanning host…' : 'Run Security Scan'}
            </button>
          )}
          <a
            className="secondary"
            href={`${API_BASE_URL}/security/reports/export?format=csv&serverId=${encodeURIComponent(serverId)}`}
            style={{
              display: 'inline-flex',
              alignItems: 'center',
              borderRadius: 8,
              padding: '0.55rem 0.85rem',
              textDecoration: 'none',
            }}
          >
            Export CSV
          </a>
          <a
            className="secondary"
            href={`${API_BASE_URL}/security/reports/export?format=markdown&serverId=${encodeURIComponent(serverId)}`}
            style={{
              display: 'inline-flex',
              alignItems: 'center',
              borderRadius: 8,
              padding: '0.55rem 0.85rem',
              textDecoration: 'none',
            }}
          >
            Export Markdown
          </a>
          <a
            className="secondary"
            href={`${API_BASE_URL}/security/reports/export?format=json&serverId=${encodeURIComponent(serverId)}`}
            style={{
              display: 'inline-flex',
              alignItems: 'center',
              borderRadius: 8,
              padding: '0.55rem 0.85rem',
              textDecoration: 'none',
            }}
          >
            Export JSON
          </a>
        </div>
        {latest?.completed_at && (
          <small style={{ color: 'var(--muted)' }}>
            Last scan: {new Date(latest.completed_at).toLocaleString()} ({latest.trigger_type})
          </small>
        )}
      </div>

      {notice && <div className="success-state">{notice}</div>}
      {errorMsg && <div className="error-state">{errorMsg}</div>}
      {securityQuery.isError && (
        <div className="error-state">{(securityQuery.error as Error).message}</div>
      )}

      {latest && (
        <div className="grid" style={{ marginBottom: '1rem' }}>
          <div className="panel" style={{ padding: '0.75rem 1rem' }}>
            <small>Critical / High</small>
            <div style={{ fontSize: '1.25rem', fontWeight: 700 }}>
              <span style={{ color: SEVERITY_COLOR.Critical }}>{latest.summary.critical}</span> /{' '}
              <span style={{ color: SEVERITY_COLOR.High }}>{latest.summary.high}</span>
            </div>
          </div>
          <div className="panel" style={{ padding: '0.75rem 1rem' }}>
            <small>Medium / Low / Info</small>
            <div style={{ fontSize: '1.25rem', fontWeight: 700 }}>
              {latest.summary.medium} / {latest.summary.low} / {latest.summary.informational}
            </div>
          </div>
          <div className="panel" style={{ padding: '0.75rem 1rem' }}>
            <small>Failed SSH Logins</small>
            <div style={{ fontSize: '1.25rem', fontWeight: 700 }}>
              {latest.summary.failedLoginsCount}
            </div>
          </div>
          <div className="panel" style={{ padding: '0.75rem 1rem' }}>
            <small>Security Updates / Firewall</small>
            <div style={{ fontSize: '1rem', fontWeight: 600 }}>
              {latest.summary.pendingSecurityUpdatesCount} patch(es) · FW:{' '}
              {latest.summary.firewallEnabled ? 'Active' : 'Inactive'}
            </div>
          </div>
        </div>
      )}

      {!latest && !securityQuery.isLoading && (
        <div className="panel" style={{ padding: '1rem', marginBottom: '1rem' }}>
          No security scan recorded for this server yet. Click <strong>Run Security Scan</strong> to
          inspect SSH configuration, failed logins, open ports, processes, firewall, and CVEs.
        </div>
      )}

      <div className="tab-bar" role="tablist" aria-label="Per-server security sections">
        <button
          type="button"
          role="tab"
          aria-selected={subTab === 'findings'}
          className={`tab-button ${subTab === 'findings' ? 'active' : ''}`}
          onClick={() => setSubTab('findings')}
        >
          Findings ({findings.length})
        </button>
        <button
          type="button"
          role="tab"
          aria-selected={subTab === 'auth'}
          className={`tab-button ${subTab === 'auth' ? 'active' : ''}`}
          onClick={() => setSubTab('auth')}
        >
          SSH Logins & Sessions ({telemetry?.failedLogins.length ?? 0})
        </button>
        <button
          type="button"
          role="tab"
          aria-selected={subTab === 'hardening'}
          className={`tab-button ${subTab === 'hardening' ? 'active' : ''}`}
          onClick={() => setSubTab('hardening')}
        >
          Hardening, Ports & Updates
        </button>
      </div>

      {subTab === 'findings' && (
        <div>
          <div className="tab-toolbar" style={{ flexWrap: 'wrap', gap: '0.5rem' }}>
            <select
              aria-label="Filter findings by severity"
              value={severityFilter}
              onChange={(e) => setSeverityFilter(e.target.value)}
            >
              <option value="all">All Severities</option>
              <option value="Critical">Critical</option>
              <option value="High">High</option>
              <option value="Medium">Medium</option>
              <option value="Low">Low</option>
              <option value="Informational">Informational</option>
            </select>
            <label style={{ display: 'inline-flex', alignItems: 'center', gap: '0.4rem' }}>
              <input
                type="checkbox"
                checked={includeResolved}
                onChange={(e) => setIncludeResolved(e.target.checked)}
              />
              Show resolved
            </label>
          </div>

          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Severity</th>
                  <th>Category / Rule</th>
                  <th>Finding</th>
                  <th>Remediation Recommendation</th>
                  <th>Status</th>
                  {canScan && <th>Actions</th>}
                </tr>
              </thead>
              <tbody>
                {findings.map((f) => (
                  <tr key={f.id}>
                    <td>
                      <span
                        style={{
                          padding: '0.15rem 0.5rem',
                          borderRadius: 999,
                          fontWeight: 600,
                          fontSize: '0.78rem',
                          border: `1px solid ${SEVERITY_COLOR[f.severity]}`,
                          color: SEVERITY_COLOR[f.severity],
                        }}
                      >
                        {f.severity}
                      </span>
                    </td>
                    <td>
                      <code>{f.category}</code>
                      <div>
                        <small style={{ color: 'var(--muted)' }}>{f.rule_id}</small>
                      </div>
                    </td>
                    <td>
                      <strong>{f.title}</strong>
                      <div>
                        <small style={{ color: 'var(--muted)' }}>{f.description}</small>
                      </div>
                    </td>
                    <td>
                      <small>{f.remediation}</small>
                    </td>
                    <td>{f.status}</td>
                    {canScan && (
                      <td>
                        <div className="actions" style={{ gap: '0.3rem' }}>
                          {f.status === 'open' && (
                            <button
                              type="button"
                              className="secondary"
                              onClick={() =>
                                triageMutation.mutate({ findingId: f.id, status: 'acknowledged' })
                              }
                            >
                              Acknowledge
                            </button>
                          )}
                          {f.status !== 'resolved' && (
                            <button
                              type="button"
                              className="secondary"
                              onClick={() =>
                                triageMutation.mutate({ findingId: f.id, status: 'resolved' })
                              }
                            >
                              Resolve
                            </button>
                          )}
                        </div>
                      </td>
                    )}
                  </tr>
                ))}
                {findings.length === 0 && (
                  <tr>
                    <td colSpan={canScan ? 6 : 5}>No findings matching current filter.</td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {subTab === 'auth' && (
        <div style={{ display: 'grid', gap: '1rem' }}>
          <h3 style={{ margin: 0 }}>Failed SSH Logins ({telemetry?.failedLogins.length ?? 0})</h3>
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Timestamp</th>
                  <th>Attempted User</th>
                  <th>Source IP</th>
                  <th>Log Excerpt</th>
                </tr>
              </thead>
              <tbody>
                {(telemetry?.failedLogins ?? []).slice(0, 50).map((item, idx) => (
                  <tr key={idx}>
                    <td>{item.timestamp || '—'}</td>
                    <td>
                      <code>{item.user}</code>
                    </td>
                    <td>
                      <code>{item.sourceIp}</code>
                    </td>
                    <td>
                      <small>{item.raw}</small>
                    </td>
                  </tr>
                ))}
                {(telemetry?.failedLogins.length ?? 0) === 0 && (
                  <tr>
                    <td colSpan={4}>No failed SSH logins observed.</td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>

          <h3 style={{ margin: 0 }}>Active Sessions ({telemetry?.activeSessions.length ?? 0})</h3>
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>User</th>
                  <th>TTY</th>
                  <th>From</th>
                  <th>Login Time</th>
                  <th>Idle</th>
                </tr>
              </thead>
              <tbody>
                {(telemetry?.activeSessions ?? []).map((s, idx) => (
                  <tr key={idx}>
                    <td>{s.user}</td>
                    <td>{s.tty}</td>
                    <td>
                      <code>{s.from}</code>
                    </td>
                    <td>{s.loginAt}</td>
                    <td>{s.idle}</td>
                  </tr>
                ))}
                {(telemetry?.activeSessions.length ?? 0) === 0 && (
                  <tr>
                    <td colSpan={5}>No active user sessions.</td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>

          <h3 style={{ margin: 0 }}>Login History ({telemetry?.loginHistory.length ?? 0})</h3>
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>User</th>
                  <th>TTY</th>
                  <th>Source Host</th>
                  <th>Session Window</th>
                </tr>
              </thead>
              <tbody>
                {(telemetry?.loginHistory ?? []).slice(0, 30).map((h, idx) => (
                  <tr key={idx}>
                    <td>{h.user}</td>
                    <td>{h.tty}</td>
                    <td>
                      <code>{h.sourceHost}</code>
                    </td>
                    <td>{h.sessionInfo}</td>
                  </tr>
                ))}
                {(telemetry?.loginHistory.length ?? 0) === 0 && (
                  <tr>
                    <td colSpan={4}>No login history recorded.</td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {subTab === 'hardening' && (
        <div style={{ display: 'grid', gap: '1rem' }}>
          <div className="panel" style={{ padding: '0.85rem 1rem' }}>
            <h3 style={{ marginTop: 0 }}>Linux & SSH Hardening Snapshot</h3>
            <div className="grid">
              <div>
                <small>PermitRootLogin</small>
                <div>
                  <code>{telemetry?.configSnapshot.permitRootLogin ?? 'unknown'}</code>
                </div>
              </div>
              <div>
                <small>PasswordAuthentication</small>
                <div>
                  <code>{telemetry?.configSnapshot.passwordAuthentication ?? 'unknown'}</code>
                </div>
              </div>
              <div>
                <small>PermitEmptyPasswords</small>
                <div>
                  <code>{telemetry?.configSnapshot.permitEmptyPasswords ?? 'unknown'}</code>
                </div>
              </div>
              <div>
                <small>ASLR (randomize_va_space)</small>
                <div>
                  <code>{telemetry?.configSnapshot.aslr ?? 'unknown'}</code>
                </div>
              </div>
            </div>
          </div>

          <h3 style={{ margin: 0 }}>
            Suspicious Processes ({telemetry?.suspiciousProcesses.length ?? 0})
          </h3>
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>PID</th>
                  <th>User</th>
                  <th>Command</th>
                  <th>Reason</th>
                </tr>
              </thead>
              <tbody>
                {(telemetry?.suspiciousProcesses ?? []).map((p) => (
                  <tr key={p.pid}>
                    <td>
                      <code>{p.pid}</code>
                    </td>
                    <td>{p.user}</td>
                    <td>
                      <code>{p.args}</code>
                    </td>
                    <td>{p.reason}</td>
                  </tr>
                ))}
                {(telemetry?.suspiciousProcesses.length ?? 0) === 0 && (
                  <tr>
                    <td colSpan={4}>No suspicious processes detected.</td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>

          <h3 style={{ margin: 0 }}>
            Exposed Listening Ports ({telemetry?.exposedPorts.length ?? 0})
          </h3>
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Protocol</th>
                  <th>Address</th>
                  <th>Port</th>
                  <th>Process</th>
                  <th>Risk Note</th>
                </tr>
              </thead>
              <tbody>
                {(telemetry?.exposedPorts ?? []).map((ep, idx) => (
                  <tr key={idx}>
                    <td>{ep.protocol}</td>
                    <td>
                      <code>{ep.localAddress}</code>
                    </td>
                    <td>{ep.localPort}</td>
                    <td>{ep.process ?? '—'}</td>
                    <td>{ep.sensitiveService ?? 'Exposed listener'}</td>
                  </tr>
                ))}
                {(telemetry?.exposedPorts.length ?? 0) === 0 && (
                  <tr>
                    <td colSpan={5}>No externally exposed listening ports found.</td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </div>
  );
}
