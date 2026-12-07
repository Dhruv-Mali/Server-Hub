'use client';
import { useQuery } from '@tanstack/react-query';
import Link from 'next/link';
import { useEffect, useState } from 'react';
import { API_BASE_URL, apiFetch } from '../src/api';
import { useAuth } from '../src/usePermission';

type DashboardServer = {
  id: string;
  name: string;
  hostname: string;
  port: number;
  status: 'online' | 'offline' | 'unknown' | 'maintenance';
  environment: string | null;
};

type AlertsSummaryResponse = {
  counts: { firing: number; acknowledged: number; resolved: number; total: number };
};

type FindingsSummaryResponse = {
  counts: { critical: number; high: number; total: number };
};

export default function Home() {
  const { loading, authenticated, user, hasPermission } = useAuth();
  const [apiStatus, setApiStatus] = useState<'checking' | 'ok' | 'down'>('checking');

  const canReadServers = authenticated && hasPermission('servers.read');
  const canWriteServers = authenticated && hasPermission('servers.write');
  const canTerminal = authenticated && hasPermission('server:terminal');

  useEffect(() => {
    fetch(`${API_BASE_URL}/health`)
      .then((r) => setApiStatus(r.ok ? 'ok' : 'down'))
      .catch(() => setApiStatus('down'));
  }, []);

  const serversQuery = useQuery({
    queryKey: ['home-servers'],
    enabled: canReadServers,
    queryFn: () => apiFetch<DashboardServer[]>('/servers'),
  });

  const alertsQuery = useQuery({
    queryKey: ['home-alerts-summary'],
    enabled: canReadServers,
    queryFn: () => apiFetch<AlertsSummaryResponse>('/alerts?state=firing'),
  });

  const securityQuery = useQuery({
    queryKey: ['home-security-summary'],
    enabled: canReadServers,
    queryFn: () => apiFetch<FindingsSummaryResponse>('/security/findings?status=open'),
  });

  const servers = serversQuery.data ?? [];
  const onlineCount = servers.filter((s) => s.status === 'online').length;
  const offlineCount = servers.filter((s) => s.status === 'offline').length;
  const firingAlerts = alertsQuery.data?.counts.firing ?? 0;
  const openFindings = securityQuery.data?.counts.total ?? 0;

  return (
    <section>
      <div className="page-heading" style={{ marginBottom: '1.25rem', flexWrap: 'wrap' }}>
        <div>
          <h1>ServerHub Control Plane</h1>
          <p>
            Unified Linux fleet inventory, live telemetry, SSH terminal, security compliance,
            automation, and multi-tenant operations.
          </p>
        </div>
        <div className="actions" style={{ alignItems: 'center' }}>
          <span
            className={`badge ${apiStatus === 'ok' ? 'ok' : apiStatus === 'down' ? 'bad' : ''}`}
          >
            API:{' '}
            {apiStatus === 'checking' ? 'Checking...' : apiStatus === 'ok' ? 'Online' : 'Offline'}
          </span>
          {canWriteServers && (
            <Link href="/servers?add=1" className="btn-link primary">
              + Add server
            </Link>
          )}
        </div>
      </div>

      {!loading && !authenticated && (
        <div className="panel" style={{ marginBottom: '1.25rem' }}>
          <h2 style={{ marginTop: 0 }}>Sign in to get started</h2>
          <p className="muted">
            Sign in with your ServerHub account to manage Linux servers, SSH terminals, alerts,
            Ansible playbooks, and reports.
          </p>
          <Link href="/login" className="btn-link primary">
            Sign in →
          </Link>
        </div>
      )}

      {!loading && authenticated && user && (
        <>
          <div
            className="panel"
            style={{
              marginBottom: '1rem',
              background:
                'linear-gradient(135deg, color-mix(in srgb, var(--primary) 10%, var(--panel)), color-mix(in srgb, var(--accent) 6%, var(--panel)))',
              borderColor: 'color-mix(in srgb, var(--primary) 28%, var(--border))',
            }}
          >
            <div
              style={{
                display: 'flex',
                alignItems: 'center',
                justifyContent: 'space-between',
                flexWrap: 'wrap',
                gap: '0.75rem',
              }}
            >
              <div>
                <h2 style={{ margin: 0 }}>Welcome, {user.displayName ?? user.email}</h2>
                <p className="muted" style={{ margin: '0.35rem 0 0' }}>
                  Tenant: <strong>{user.tenantName ?? user.tenantSlug ?? user.tenantId}</strong> ·{' '}
                  2FA:{' '}
                  <strong style={{ color: user.totpEnabled ? 'var(--success)' : 'var(--muted)' }}>
                    {user.totpEnabled ? 'Enabled' : 'Not enabled'}
                  </strong>
                </p>
              </div>
              <div className="actions" style={{ flexWrap: 'wrap' }}>
                {canWriteServers && (
                  <Link href="/servers?add=1" className="btn-link primary btn-sm">
                    + Add Server
                  </Link>
                )}
                {canTerminal && (
                  <Link href="/terminal" className="btn-link secondary btn-sm">
                    Open SSH Terminal
                  </Link>
                )}
                {!user.totpEnabled && (
                  <Link href="/security?tab=account" className="btn-link secondary btn-sm">
                    Set up Google Authenticator
                  </Link>
                )}
              </div>
            </div>
          </div>

          {canReadServers && (
            <div className="grid" style={{ marginBottom: '1.25rem' }}>
              <div className="stat-card">
                <small>Total Servers</small>
                <strong>{servers.length}</strong>
                <Link href="/servers" style={{ fontSize: '0.85rem' }}>
                  View fleet →
                </Link>
              </div>
              <div className="stat-card">
                <small>Online Hosts</small>
                <strong style={{ color: 'var(--success)' }}>{onlineCount}</strong>
                <span className="muted" style={{ fontSize: '0.82rem' }}>
                  {offlineCount} offline
                </span>
              </div>
              <div className="stat-card">
                <small>Firing Alerts</small>
                <strong style={{ color: firingAlerts > 0 ? 'var(--danger)' : 'var(--success)' }}>
                  {firingAlerts}
                </strong>
                <Link href="/alerts" style={{ fontSize: '0.85rem' }}>
                  Open Alerts →
                </Link>
              </div>
              <div className="stat-card">
                <small>Open Security Findings</small>
                <strong style={{ color: openFindings > 0 ? 'var(--warning)' : 'var(--success)' }}>
                  {openFindings}
                </strong>
                <Link href="/security" style={{ fontSize: '0.85rem' }}>
                  Review Security →
                </Link>
              </div>
            </div>
          )}

          {canReadServers && servers.length > 0 && (
            <div className="panel" style={{ marginBottom: '1.25rem' }}>
              <div
                style={{
                  display: 'flex',
                  justifyContent: 'space-between',
                  alignItems: 'center',
                  marginBottom: '0.75rem',
                }}
              >
                <h2 style={{ margin: 0, fontSize: '1.1rem' }}>Quick Access — Your Servers</h2>
                <Link href="/servers" style={{ fontSize: '0.88rem' }}>
                  Manage all ({servers.length}) →
                </Link>
              </div>
              <div className="table-wrap">
                <table>
                  <thead>
                    <tr>
                      <th>Server</th>
                      <th>Host</th>
                      <th>Status</th>
                      <th>Direct Actions</th>
                    </tr>
                  </thead>
                  <tbody>
                    {servers.slice(0, 6).map((srv) => (
                      <tr key={srv.id}>
                        <td>
                          <Link href={`/servers/${srv.id}/overview`}>
                            <strong>{srv.name}</strong>
                          </Link>
                        </td>
                        <td>
                          <code>
                            {srv.hostname}:{srv.port}
                          </code>
                        </td>
                        <td>
                          <span className={`status ${srv.status}`}>
                            <i />
                            {srv.status}
                          </span>
                        </td>
                        <td className="actions">
                          <Link
                            href={`/servers/${srv.id}/overview`}
                            className="btn-link secondary btn-sm"
                          >
                            Metrics
                          </Link>
                          {canTerminal && (
                            <Link
                              href={`/terminal?serverId=${srv.id}`}
                              className="btn-link secondary btn-sm"
                            >
                              Terminal
                            </Link>
                          )}
                          <Link
                            href={`/servers/${srv.id}/files`}
                            className="btn-link secondary btn-sm"
                          >
                            Files
                          </Link>
                          <Link
                            href={`/servers/${srv.id}/services`}
                            className="btn-link secondary btn-sm"
                          >
                            Services
                          </Link>
                          <Link
                            href={`/servers/${srv.id}/packages`}
                            className="btn-link secondary btn-sm"
                          >
                            Packages
                          </Link>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          )}

          {canReadServers && servers.length === 0 && (
            <div className="panel" style={{ marginBottom: '1.25rem' }}>
              <h2 style={{ marginTop: 0, fontSize: '1.1rem' }}>Quick Start Guide</h2>
              <div className="grid">
                <div>
                  <strong>1. Add a Server</strong>
                  <p className="muted" style={{ margin: '0.25rem 0 0', fontSize: '0.88rem' }}>
                    Go to <Link href="/servers?add=1">Servers → Add server</Link>, enter your Linux
                    host IP &amp; SSH login, test connection, and save.
                  </p>
                </div>
                <div>
                  <strong>2. Connect &amp; Monitor</strong>
                  <p className="muted" style={{ margin: '0.25rem 0 0', fontSize: '0.88rem' }}>
                    Open any server for live CPU/RAM charts,{' '}
                    <Link href="/terminal">SSH Terminal</Link>, SFTP files, services, and firewall
                    control.
                  </p>
                </div>
                <div>
                  <strong>3. Automate Safely</strong>
                  <p className="muted" style={{ margin: '0.25rem 0 0', fontSize: '0.88rem' }}>
                    Use <Link href="/ansible">Ansible</Link> (Check → Apply),{' '}
                    <Link href="/bulk">Bulk Ops</Link>, or{' '}
                    <Link href="/scripts">Scripts &amp; Cron</Link> across hosts.
                  </p>
                </div>
                <div>
                  <strong>4. Secure &amp; Report</strong>
                  <p className="muted" style={{ margin: '0.25rem 0 0', fontSize: '0.88rem' }}>
                    Enable <Link href="/security?tab=account">Google Authenticator 2FA</Link>, set{' '}
                    <Link href="/alerts">Alerts</Link>, and export{' '}
                    <Link href="/reports">PDF/CSV Reports</Link>.
                  </p>
                </div>
              </div>
            </div>
          )}
        </>
      )}

      <div className="grid-3">
        <Link href="/servers" style={{ textDecoration: 'none', color: 'inherit' }}>
          <div className="panel card-link">
            <span className="badge info" style={{ marginBottom: '0.65rem' }}>
              Fleet Inventory
            </span>
            <h3 style={{ marginTop: 0 }}>Servers &amp; Fleet →</h3>
            <p className="muted" style={{ marginBottom: 0 }}>
              Add Linux hosts, inspect metrics, manage packages, firewall, files, and services.
            </p>
          </div>
        </Link>
        <Link href="/terminal" style={{ textDecoration: 'none', color: 'inherit' }}>
          <div className="panel card-link">
            <span className="badge ok" style={{ marginBottom: '0.65rem' }}>
              Remote Shell
            </span>
            <h3 style={{ marginTop: 0 }}>SSH Terminal →</h3>
            <p className="muted" style={{ marginBottom: 0 }}>
              Launch audited interactive multi-tab PTY SSH sessions directly from the browser.
            </p>
          </div>
        </Link>
        <Link href="/security" style={{ textDecoration: 'none', color: 'inherit' }}>
          <div className="panel card-link">
            <span className="badge warn" style={{ marginBottom: '0.65rem' }}>
              Hardening &amp; 2FA
            </span>
            <h3 style={{ marginTop: 0 }}>Security &amp; 2FA →</h3>
            <p className="muted" style={{ marginBottom: 0 }}>
              Review fleet findings, remediation guidance, and Google Authenticator 2FA.
            </p>
          </div>
        </Link>
        <Link href="/alerts" style={{ textDecoration: 'none', color: 'inherit' }}>
          <div className="panel card-link">
            <span className="badge bad" style={{ marginBottom: '0.65rem' }}>
              Observability
            </span>
            <h3 style={{ marginTop: 0 }}>Alerts &amp; Notifications →</h3>
            <p className="muted" style={{ marginBottom: 0 }}>
              Configure threshold rules, escalation policies, and Slack/Email/Webhook channels.
            </p>
          </div>
        </Link>
        <Link href="/ansible" style={{ textDecoration: 'none', color: 'inherit' }}>
          <div className="panel card-link">
            <span className="badge info" style={{ marginBottom: '0.65rem' }}>
              Automation
            </span>
            <h3 style={{ marginTop: 0 }}>Ansible &amp; Bulk Ops →</h3>
            <p className="muted" style={{ marginBottom: 0 }}>
              Run isolated Check → Apply playbooks, bulk updates, and scheduled scripts.
            </p>
          </div>
        </Link>
        <Link href="/reports" style={{ textDecoration: 'none', color: 'inherit' }}>
          <div className="panel card-link">
            <span className="badge" style={{ marginBottom: '0.65rem' }}>
              Compliance
            </span>
            <h3 style={{ marginTop: 0 }}>Reports &amp; Audit →</h3>
            <p className="muted" style={{ marginBottom: 0 }}>
              Export PDF/CSV posture reports, schedule summaries, and manage API keys.
            </p>
          </div>
        </Link>
      </div>
    </section>
  );
}
