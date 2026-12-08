'use client';
import { useMutation, useQuery } from '@tanstack/react-query';
import Link from 'next/link';
import { useEffect, useState } from 'react';
import { API_BASE_URL, apiFetch } from '../../src/api';
import { useAuth, usePermission } from '../../src/usePermission';

type Severity = 'Critical' | 'High' | 'Medium' | 'Low' | 'Informational';

type FleetFinding = {
  id: string;
  server_id: string;
  server_name: string;
  hostname: string;
  rule_id: string;
  category: string;
  severity: Severity;
  title: string;
  description: string;
  remediation: string;
  status: 'open' | 'acknowledged' | 'resolved';
  last_seen_at: string;
};

type ScheduleRow = {
  id: string;
  server_id: string | null;
  server_name: string | null;
  interval_minutes: number;
  enabled: boolean;
  last_run_at: string | null;
  next_run_at: string | null;
};

type Session = {
  id: string;
  ip_address: string | null;
  user_agent: string | null;
  created_at: string;
  revoked_at: string | null;
};

const SEVERITY_COLOR: Record<Severity, string> = {
  Critical: 'var(--danger)',
  High: '#fb923c',
  Medium: 'var(--warning)',
  Low: 'var(--primary)',
  Informational: 'var(--muted)',
};

export default function SecurityPage() {
  const { user, refreshAuth } = useAuth();
  const canRead = usePermission()('servers.read');
  const canScan = usePermission()('security.scan');

  const [topTab, setTopTab] = useState<'fleet' | 'account'>('fleet');
  const [severityFilter, setSeverityFilter] = useState('');
  const [statusFilter, setStatusFilter] = useState<'open' | 'acknowledged' | 'resolved' | 'all'>(
    'open',
  );
  const [search, setSearch] = useState('');
  const [intervalMinutes, setIntervalMinutes] = useState('360');
  const [scheduleServerId, setScheduleServerId] = useState('');
  const [fleetNotice, setFleetNotice] = useState('');
  const [fleetError, setFleetError] = useState('');

  // Account 2FA & Auth Sessions state
  const [sessions, setSessions] = useState<Session[]>([]);
  const [setup, setSetup] = useState<{ secret: string; uri: string; qrDataUrl?: string } | null>(
    null,
  );
  const [code, setCode] = useState('');
  const [recovery, setRecovery] = useState<string[]>([]);
  const [accountMessage, setAccountMessage] = useState('');
  const [accountError, setAccountError] = useState('');

  const findingsQuery = useQuery({
    queryKey: ['fleet-security-findings', severityFilter, statusFilter, search],
    enabled: Boolean(canRead && topTab === 'fleet'),
    queryFn: () => {
      const qs = new URLSearchParams();
      if (severityFilter) qs.set('severity', severityFilter);
      qs.set('status', statusFilter);
      if (search.trim()) qs.set('search', search.trim());
      return apiFetch<{
        counts: {
          critical: number;
          high: number;
          medium: number;
          low: number;
          informational: number;
          total: number;
        };
        findings: FleetFinding[];
      }>(`/security/findings?${qs.toString()}`);
    },
  });

  const schedulesQuery = useQuery({
    queryKey: ['security-schedules'],
    enabled: Boolean(canRead && topTab === 'fleet'),
    queryFn: () => apiFetch<ScheduleRow[]>('/security/schedules'),
  });

  const serversQuery = useQuery({
    queryKey: ['servers-for-security-schedules'],
    enabled: Boolean(canRead && topTab === 'fleet'),
    queryFn: () => apiFetch<Array<{ id: string; name: string }>>('/servers'),
  });

  const runFleetScan = useMutation({
    mutationFn: () =>
      apiFetch<{ scannedCount: number }>('/security/scans/run-fleet', {
        method: 'POST',
        body: JSON.stringify({}),
      }),
    onSuccess: (res) => {
      setFleetError('');
      setFleetNotice(`Completed fleet security scan across ${res.scannedCount} server(s).`);
      void findingsQuery.refetch();
    },
    onError: (err) => {
      setFleetNotice('');
      setFleetError(err.message);
    },
  });

  const createSchedule = useMutation({
    mutationFn: () =>
      apiFetch('/security/schedules', {
        method: 'POST',
        body: JSON.stringify({
          serverId: scheduleServerId || null,
          intervalMinutes: Number(intervalMinutes) || 360,
          enabled: true,
        }),
      }),
    onSuccess: () => {
      setFleetError('');
      setFleetNotice('Scheduled security scan created.');
      void schedulesQuery.refetch();
    },
    onError: (err) => setFleetError(err.message),
  });

  const toggleSchedule = useMutation({
    mutationFn: (vars: { id: string; enabled: boolean }) =>
      apiFetch(`/security/schedules/${vars.id}`, {
        method: 'PATCH',
        body: JSON.stringify({ enabled: vars.enabled }),
      }),
    onSuccess: () => void schedulesQuery.refetch(),
  });

  const deleteSchedule = useMutation({
    mutationFn: (id: string) => apiFetch(`/security/schedules/${id}`, { method: 'DELETE' }),
    onSuccess: () => void schedulesQuery.refetch(),
  });

  const triageFinding = useMutation({
    mutationFn: (vars: { id: string; status: 'open' | 'acknowledged' | 'resolved' }) =>
      apiFetch(`/security/findings/${vars.id}`, {
        method: 'PATCH',
        body: JSON.stringify({ status: vars.status }),
      }),
    onSuccess: () => void findingsQuery.refetch(),
  });

  async function loadAccountSessions() {
    try {
      const data = await apiFetch<Session[]>('/auth/sessions');
      setSessions(data);
    } catch {
      // Ignore if signed out
    }
  }

  useEffect(() => {
    if (typeof window !== 'undefined') {
      const tab = new URLSearchParams(window.location.search).get('tab');
      if (tab === 'account') {
        setTopTab('account');
      }
    }
  }, []);

  useEffect(() => {
    if (topTab === 'account') {
      void loadAccountSessions();
    }
  }, [topTab]);

  async function setup2fa() {
    setAccountError('');
    setAccountMessage('');
    try {
      const data = await apiFetch<{ secret: string; uri: string; qrDataUrl?: string }>(
        '/auth/2fa/setup',
        {
          method: 'POST',
        },
      );
      setSetup(data);
      setCode('');
    } catch (err) {
      setAccountError(err instanceof Error ? err.message : 'Sign in to manage 2FA');
    }
  }

  async function enable2fa() {
    if (!setup) return;
    setAccountError('');
    setAccountMessage('');
    try {
      const d = await apiFetch<{ recoveryCodes: string[] }>('/auth/2fa/enable', {
        method: 'POST',
        body: JSON.stringify({ code: code.trim() }),
      });
      setRecovery(d.recoveryCodes);
      setSetup(null);
      setCode('');
      await refreshAuth();
      setAccountMessage('Two-factor authentication enabled for your account.');
    } catch (err) {
      setAccountError(err instanceof Error ? err.message : 'Unable to enable 2FA');
    }
  }

  async function disable2fa() {
    setAccountError('');
    setAccountMessage('');
    try {
      await apiFetch('/auth/2fa/disable', { method: 'POST' });
      setSetup(null);
      setRecovery([]);
      await refreshAuth();
      setAccountMessage('Two-factor authentication disabled.');
    } catch (err) {
      setAccountError(err instanceof Error ? err.message : 'Unable to disable 2FA');
    }
  }

  async function revoke(id: string) {
    try {
      await apiFetch(`/auth/sessions/${id}`, { method: 'DELETE' });
      await loadAccountSessions();
    } catch (err) {
      setAccountMessage(err instanceof Error ? err.message : 'Unable to revoke session');
    }
  }

  return (
    <section>
      <div className="page-heading" style={{ marginBottom: '0.85rem' }}>
        <div>
          <h1>Security &amp; Compliance Center</h1>
          <p>
            Scan Linux hosts for SSH/firewall/package risks, schedule checks, or set up Google
            Authenticator 2FA.
          </p>
        </div>
        {topTab === 'fleet' && canRead && (
          <div className="actions" style={{ flexWrap: 'wrap' }}>
            {canScan && (
              <button
                type="button"
                className="sub-btn-tint"
                disabled={runFleetScan.isPending}
                onClick={() => runFleetScan.mutate()}
              >
                {runFleetScan.isPending ? 'Scanning Fleet…' : 'Scan All Servers'}
              </button>
            )}
            <a
              className="btn-link secondary btn-sm"
              href={`${API_BASE_URL}/security/reports/export?format=csv&status=${statusFilter}${severityFilter ? `&severity=${encodeURIComponent(severityFilter)}` : ''}`}
            >
              Export CSV
            </a>
            <a
              className="btn-link secondary btn-sm"
              href={`${API_BASE_URL}/security/reports/export?format=markdown&status=${statusFilter}${severityFilter ? `&severity=${encodeURIComponent(severityFilter)}` : ''}`}
            >
              Export MD
            </a>
            <a
              className="btn-link secondary btn-sm"
              href={`${API_BASE_URL}/security/reports/export?format=json&status=${statusFilter}${severityFilter ? `&severity=${encodeURIComponent(severityFilter)}` : ''}`}
            >
              Export JSON
            </a>
          </div>
        )}
      </div>

      {topTab === 'fleet' && (
        <div className="sub-guide-strip">
          <div className="sub-guide-step">
            <span className="sub-guide-num">1</span>
            <div>
              <strong>Scan All Servers</strong>
              <span>Checks SSH config, firewall rules, open ports, and CVEs.</span>
            </div>
          </div>
          <div className="sub-guide-step">
            <span className="sub-guide-num">2</span>
            <div>
              <strong>Review &amp; Fix</strong>
              <span>Click any severity tile below to filter findings &amp; read steps.</span>
            </div>
          </div>
          <div className="sub-guide-step">
            <span className="sub-guide-num">3</span>
            <div>
              <strong>Schedule Auto-Scans</strong>
              <span>Run automatic periodic checks across your fleet.</span>
            </div>
          </div>
        </div>
      )}

      <div className="tab-bar" role="tablist" aria-label="Security module tabs">
        <button
          type="button"
          role="tab"
          aria-selected={topTab === 'fleet'}
          className={`tab-button ${topTab === 'fleet' ? 'active' : ''}`}
          onClick={() => setTopTab('fleet')}
        >
          Fleet Findings &amp; Scans ({findingsQuery.data?.counts.total ?? 0})
        </button>
        <button
          type="button"
          role="tab"
          aria-selected={topTab === 'account'}
          className={`tab-button ${topTab === 'account' ? 'active' : ''}`}
          onClick={() => setTopTab('account')}
        >
          Account 2FA &amp; Sessions
        </button>
      </div>

      {topTab === 'fleet' && (
        <div>
          {fleetNotice && <div className="success-state">{fleetNotice}</div>}
          {fleetError && <div className="error-state">{fleetError}</div>}

          {findingsQuery.data && (
            <div className="grid" style={{ marginBottom: '1rem' }}>
              {(
                [
                  ['Critical', findingsQuery.data.counts.critical],
                  ['High', findingsQuery.data.counts.high],
                  ['Medium', findingsQuery.data.counts.medium],
                  ['Low', findingsQuery.data.counts.low],
                  ['Informational', findingsQuery.data.counts.informational],
                ] as Array<[Severity, number]>
              ).map(([sev, count]) => {
                const selected = severityFilter === sev;
                return (
                  <button
                    key={sev}
                    type="button"
                    className="stat-card card-link"
                    style={{
                      textAlign: 'left',
                      borderColor: selected ? SEVERITY_COLOR[sev] : undefined,
                    }}
                    onClick={() => setSeverityFilter(selected ? '' : sev)}
                  >
                    <small>{sev}</small>
                    <strong style={{ color: SEVERITY_COLOR[sev] }}>{count}</strong>
                    <span className="muted" style={{ fontSize: '0.76rem' }}>
                      {selected ? 'Showing only this level (click to reset)' : 'Click to filter'}
                    </span>
                  </button>
                );
              })}
            </div>
          )}

          <div className="tab-toolbar" style={{ flexWrap: 'wrap', gap: '0.6rem' }}>
            <input
              aria-label="Search fleet findings"
              placeholder="Search findings, rules, servers, or remediations"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
            />
            <div className="actions">
              <select
                aria-label="Filter severity"
                value={severityFilter}
                onChange={(e) => setSeverityFilter(e.target.value)}
              >
                <option value="">All severities</option>
                <option value="Critical">Critical</option>
                <option value="High">High</option>
                <option value="Medium">Medium</option>
                <option value="Low">Low</option>
                <option value="Informational">Informational</option>
              </select>
              <select
                aria-label="Filter status"
                value={statusFilter}
                onChange={(e) =>
                  setStatusFilter(e.target.value as 'open' | 'acknowledged' | 'resolved' | 'all')
                }
              >
                <option value="open">Open</option>
                <option value="acknowledged">Acknowledged</option>
                <option value="resolved">Resolved</option>
                <option value="all">All statuses</option>
              </select>
            </div>
          </div>

          <div className="table-wrap" style={{ marginBottom: '1.25rem' }}>
            <table>
              <thead>
                <tr>
                  <th>Severity</th>
                  <th>Server</th>
                  <th>Finding</th>
                  <th>Remediation Recommendation</th>
                  <th>Status</th>
                  {canScan && <th>Actions</th>}
                </tr>
              </thead>
              <tbody>
                {(findingsQuery.data?.findings ?? []).map((f) => (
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
                      <Link href={`/servers/${f.server_id}/security`}>
                        <strong>{f.server_name}</strong>
                      </Link>
                      <div>
                        <small style={{ color: 'var(--muted)' }}>{f.hostname}</small>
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
                                triageFinding.mutate({ id: f.id, status: 'acknowledged' })
                              }
                            >
                              Acknowledge
                            </button>
                          )}
                          {f.status !== 'resolved' && (
                            <button
                              type="button"
                              className="secondary"
                              onClick={() => triageFinding.mutate({ id: f.id, status: 'resolved' })}
                            >
                              Resolve
                            </button>
                          )}
                        </div>
                      </td>
                    )}
                  </tr>
                ))}
                {!findingsQuery.isLoading && (findingsQuery.data?.findings.length ?? 0) === 0 && (
                  <tr>
                    <td colSpan={canScan ? 6 : 5}>No fleet findings match the current filter.</td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>

          <div className="panel" style={{ padding: '1rem' }}>
            <h2 style={{ marginTop: 0 }}>Scheduled Security Scans</h2>
            {canScan && (
              <div
                style={{
                  display: 'flex',
                  gap: '0.6rem',
                  flexWrap: 'wrap',
                  alignItems: 'center',
                  marginBottom: '0.85rem',
                }}
              >
                <select
                  aria-label="Target server for schedule"
                  value={scheduleServerId}
                  onChange={(e) => setScheduleServerId(e.target.value)}
                >
                  <option value="">All servers (Fleet-wide)</option>
                  {(serversQuery.data ?? []).map((s) => (
                    <option key={s.id} value={s.id}>
                      {s.name}
                    </option>
                  ))}
                </select>
                <select
                  aria-label="Scan interval"
                  value={intervalMinutes}
                  onChange={(e) => setIntervalMinutes(e.target.value)}
                >
                  <option value="30">Every 30 minutes</option>
                  <option value="60">Every 1 hour</option>
                  <option value="360">Every 6 hours</option>
                  <option value="1440">Every 24 hours</option>
                </select>
                <button
                  type="button"
                  disabled={createSchedule.isPending}
                  onClick={() => createSchedule.mutate()}
                >
                  + Add Schedule
                </button>
              </div>
            )}

            <div className="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th>Scope</th>
                    <th>Interval</th>
                    <th>Status</th>
                    <th>Last Run</th>
                    <th>Next Run</th>
                    {canScan && <th>Actions</th>}
                  </tr>
                </thead>
                <tbody>
                  {(schedulesQuery.data ?? []).map((sc) => (
                    <tr key={sc.id}>
                      <td>{sc.server_name ?? 'All Fleet Servers'}</td>
                      <td>{sc.interval_minutes} min</td>
                      <td>{sc.enabled ? 'Enabled' : 'Paused'}</td>
                      <td>
                        {sc.last_run_at ? new Date(sc.last_run_at).toLocaleString() : 'Never'}
                      </td>
                      <td>{sc.next_run_at ? new Date(sc.next_run_at).toLocaleString() : '—'}</td>
                      {canScan && (
                        <td>
                          <div className="actions" style={{ gap: '0.35rem' }}>
                            <button
                              type="button"
                              className="secondary"
                              onClick={() =>
                                toggleSchedule.mutate({ id: sc.id, enabled: !sc.enabled })
                              }
                            >
                              {sc.enabled ? 'Pause' : 'Resume'}
                            </button>
                            <button
                              type="button"
                              className="danger"
                              onClick={() => deleteSchedule.mutate(sc.id)}
                            >
                              Delete
                            </button>
                          </div>
                        </td>
                      )}
                    </tr>
                  ))}
                  {(schedulesQuery.data?.length ?? 0) === 0 && (
                    <tr>
                      <td colSpan={canScan ? 6 : 5}>No scan schedules configured.</td>
                    </tr>
                  )}
                </tbody>
              </table>
            </div>
          </div>
        </div>
      )}

      {topTab === 'account' && (
        <div className="panel" style={{ padding: '1rem' }}>
          <div
            style={{
              display: 'flex',
              alignItems: 'center',
              justifyContent: 'space-between',
              flexWrap: 'wrap',
              gap: '0.5rem',
              marginBottom: '0.75rem',
            }}
          >
            <h2 style={{ margin: 0 }}>Two-factor authentication (Google Authenticator / TOTP)</h2>
            <span className={`badge ${user?.totpEnabled ? 'ok' : ''}`}>
              {user?.totpEnabled ? 'Enabled' : 'Not enabled'}
            </span>
          </div>
          <p className="muted" style={{ marginTop: 0 }}>
            Protect your account ({user?.email ?? 'signed-in user'}) with a 6-digit code from Google
            Authenticator, Microsoft Authenticator, or Authy.
          </p>
          {accountMessage && <div className="success-state">{accountMessage}</div>}
          {accountError && <div className="error-state">{accountError}</div>}
          <div className="actions" style={{ marginBottom: '0.75rem' }}>
            <button type="button" onClick={setup2fa}>
              {user?.totpEnabled ? 'Reconfigure 2FA' : 'Set up Google Authenticator'}
            </button>
            {user?.totpEnabled && (
              <button type="button" className="danger" onClick={disable2fa}>
                Disable 2FA
              </button>
            )}
            <Link
              href="/change-password"
              className="secondary"
              style={{ padding: '0.55rem 0.9rem', borderRadius: 8, textDecoration: 'none' }}
            >
              Change password
            </Link>
          </div>
          {setup && (
            <div
              className="panel"
              style={{
                marginBottom: '1rem',
                display: 'flex',
                gap: '1.25rem',
                flexWrap: 'wrap',
                alignItems: 'flex-start',
              }}
            >
              {setup.qrDataUrl && (
                <div
                  style={{
                    background: '#ffffff',
                    padding: '0.6rem',
                    borderRadius: 10,
                    display: 'inline-block',
                  }}
                >
                  <img
                    src={setup.qrDataUrl}
                    alt="Scan this QR code in Google Authenticator"
                    width={200}
                    height={200}
                    style={{ display: 'block' }}
                  />
                </div>
              )}
              <div style={{ flex: '1 1 260px' }}>
                <ol style={{ marginTop: 0, paddingLeft: '1.2rem', lineHeight: 1.6 }}>
                  <li>
                    Open <strong>Google Authenticator</strong> on your phone and tap{' '}
                    <strong>+</strong> → <strong>Scan a QR code</strong>.
                  </li>
                  <li>
                    Or choose <strong>Enter a setup key</strong> with key:{' '}
                    <code>{setup.secret}</code>
                  </li>
                  <li>Enter the 6-digit code generated by the app below to activate 2FA.</li>
                </ol>
                <div className="actions" style={{ alignItems: 'center', marginTop: '0.75rem' }}>
                  <input
                    aria-label="TOTP code"
                    placeholder="Enter 6-digit code"
                    value={code}
                    onChange={(e) => setCode(e.target.value)}
                    style={{ maxWidth: 190 }}
                  />
                  <button type="button" onClick={enable2fa} disabled={code.trim().length < 6}>
                    Verify and enable
                  </button>
                </div>
              </div>
            </div>
          )}
          {recovery.length > 0 && (
            <div className="panel" style={{ marginBottom: '1rem' }}>
              <h3 style={{ marginTop: 0 }}>Save your recovery codes</h3>
              <p className="muted" style={{ marginTop: 0 }}>
                Each single-use code works if you lose access to Google Authenticator. Store them
                safely—they are shown once.
              </p>
              <ul style={{ columns: 2 }}>
                {recovery.map((c) => (
                  <li key={c}>
                    <code>{c}</code>
                  </li>
                ))}
              </ul>
            </div>
          )}
          <h3>Active Auth Sessions</h3>
          {sessions.map((s) => (
            <article key={s.id} style={{ marginBottom: '0.65rem' }}>
              <code>{s.id}</code>
              <p style={{ margin: '0.25rem 0' }}>
                {s.ip_address ?? 'Unknown IP'} · {s.user_agent ?? 'Unknown device'} ·{' '}
                {s.revoked_at ? 'Revoked' : 'Active'}
              </p>
              {!s.revoked_at && (
                <button type="button" className="secondary" onClick={() => void revoke(s.id)}>
                  Revoke
                </button>
              )}
            </article>
          ))}
        </div>
      )}
    </section>
  );
}
