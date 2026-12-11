'use client';
import { useQuery } from '@tanstack/react-query';
import Link from 'next/link';
import { useRouter } from 'next/navigation';
import { useEffect, useState } from 'react';
import { API_BASE_URL, apiFetch } from '../src/api';
import { isInteractiveClickTarget } from '../src/dom';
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
  const router = useRouter();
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
  const onlinePct = servers.length > 0 ? Math.round((onlineCount / servers.length) * 100) : 0;
  const firingAlerts = alertsQuery.data?.counts.firing ?? 0;
  const openFindings = securityQuery.data?.counts.total ?? 0;

  return (
    <section style={{ display: 'grid', gap: '1.1rem' }}>
      {/* Submarine-style Monitoring Header */}
      <div className="page-heading" style={{ flexWrap: 'wrap', gap: '0.85rem' }}>
        <div>
          <div style={{ display: 'flex', alignItems: 'center', gap: '0.6rem', flexWrap: 'wrap' }}>
            <h1 style={{ margin: 0 }}>
              {authenticated && user
                ? `Welcome, ${user.displayName ?? user.email}`
                : 'Fleet Monitoring'}
            </h1>
            <span
              className={`sub-live-pill ${apiStatus === 'down' ? 'off' : apiStatus === 'checking' ? 'warn' : ''}`}
            >
              ● {apiStatus === 'ok' ? 'API LIVE' : apiStatus === 'down' ? 'API DOWN' : 'CHECKING'}
            </span>
            {authenticated && user && (
              <span className={`badge ${user.totpEnabled ? 'ok' : ''}`}>
                2FA: {user.totpEnabled ? 'Enabled' : 'Off'}
              </span>
            )}
          </div>
          <p className="muted" style={{ margin: '0.25rem 0 0' }}>
            Live host health, SSH terminal access, logs, and automation across your fleet.
          </p>
        </div>

        <div className="actions">
          {!loading && !authenticated && (
            <Link href="/login" className="btn-link sub-btn-tint">
              Sign in →
            </Link>
          )}
          {authenticated && canWriteServers && (
            <Link href="/servers?add=1" className="btn-link sub-btn-tint">
              + Add node
            </Link>
          )}
          {authenticated && canTerminal && (
            <Link href="/terminal" className="btn-link sub-btn-amber">
              ⚡ Quick SSH
            </Link>
          )}
          {authenticated && user && !user.totpEnabled && (
            <Link href="/security?tab=account" className="btn-link secondary">
              Enable 2FA
            </Link>
          )}
        </div>
      </div>

      {/* 4 Crisp KPI Tiles */}
      {!loading && authenticated && canReadServers && (
        <div className="grid">
          <Link href="/servers" className="stat-card card-link" style={{ textDecoration: 'none' }}>
            <small>Total Nodes</small>
            <strong>{servers.length}</strong>
            <div className="usage-bar">
              <div className="usage-bar-fill cpu" style={{ width: '100%' }} />
            </div>
            <span className="muted" style={{ fontSize: '0.82rem' }}>
              Manage inventory →
            </span>
          </Link>

          <Link href="/servers" className="stat-card card-link" style={{ textDecoration: 'none' }}>
            <small>Online</small>
            <strong style={{ color: 'var(--success)' }}>
              {onlineCount} / {servers.length}
            </strong>
            <div className="usage-bar">
              <div className="usage-bar-fill mem" style={{ width: `${onlinePct}%` }} />
            </div>
            <span className="muted" style={{ fontSize: '0.82rem' }}>
              {offlineCount} offline
            </span>
          </Link>

          <Link href="/alerts" className="stat-card card-link" style={{ textDecoration: 'none' }}>
            <small>Firing Alerts</small>
            <strong style={{ color: firingAlerts > 0 ? 'var(--danger)' : 'var(--success)' }}>
              {firingAlerts}
            </strong>
            <div className="usage-bar">
              <div
                className={`usage-bar-fill ${firingAlerts > 0 ? 'danger' : 'disk'}`}
                style={{ width: firingAlerts > 0 ? '100%' : '15%' }}
              />
            </div>
            <span className="muted" style={{ fontSize: '0.82rem' }}>
              {firingAlerts > 0 ? 'Inspect alerts →' : 'All healthy →'}
            </span>
          </Link>

          <Link href="/security" className="stat-card card-link" style={{ textDecoration: 'none' }}>
            <small>Open Findings</small>
            <strong style={{ color: openFindings > 0 ? 'var(--warning)' : 'var(--success)' }}>
              {openFindings}
            </strong>
            <div className="usage-bar">
              <div
                className="usage-bar-fill load"
                style={{ width: openFindings > 0 ? '70%' : '15%' }}
              />
            </div>
            <span className="muted" style={{ fontSize: '0.82rem' }}>
              Security posture →
            </span>
          </Link>
        </div>
      )}

      {/* Submarine-style Monitoring Node Cards */}
      {!loading && authenticated && canReadServers && (
        <div>
          <div
            style={{
              display: 'flex',
              justifyContent: 'space-between',
              alignItems: 'center',
              flexWrap: 'wrap',
              gap: '0.75rem',
              marginBottom: '0.75rem',
            }}
          >
            <h2 style={{ margin: 0 }}>Fleet Nodes</h2>
            <Link href="/servers" className="btn-link secondary btn-sm">
              All Servers ({servers.length}) →
            </Link>
          </div>

          {servers.length === 0 ? (
            <div className="panel empty-state" style={{ padding: '2rem' }}>
              <p style={{ marginTop: 0 }}>No nodes registered yet.</p>
              {canWriteServers && (
                <Link href="/servers?add=1" className="btn-link sub-btn-tint">
                  + Add Your First Server
                </Link>
              )}
            </div>
          ) : (
            <div className="sub-server-grid">
              {servers.slice(0, 6).map((srv) => (
                <div
                  key={srv.id}
                  className="sub-monitor-card"
                  onClick={(e) => {
                    if (!isInteractiveClickTarget(e.target)) {
                      router.push(`/servers/${srv.id}/overview`);
                    }
                  }}
                >
                  <div
                    style={{
                      display: 'flex',
                      justifyContent: 'space-between',
                      alignItems: 'flex-start',
                      gap: '0.5rem',
                    }}
                  >
                    <div style={{ minWidth: 0 }}>
                      <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem' }}>
                        <Link
                          href={`/servers/${srv.id}/overview`}
                          style={{
                            textDecoration: 'none',
                            color: 'var(--text)',
                            fontWeight: 650,
                            fontSize: '0.98rem',
                          }}
                        >
                          {srv.name}
                        </Link>
                        <span
                          className={`sub-live-pill ${srv.status === 'offline' ? 'off' : srv.status !== 'online' ? 'warn' : ''}`}
                        >
                          {srv.status === 'online' ? '● LIVE' : `● ${srv.status.toUpperCase()}`}
                        </span>
                      </div>
                      <div className="sub-ssh-pill" style={{ marginTop: '0.25rem' }}>
                        <span>
                          {srv.hostname}:{srv.port}
                        </span>
                        {srv.environment && <span>· {srv.environment}</span>}
                      </div>
                    </div>
                  </div>

                  <div
                    className="actions"
                    style={{ paddingTop: '0.35rem', borderTop: '1px solid var(--border)' }}
                  >
                    <Link
                      href={`/servers/${srv.id}/overview`}
                      className="btn-link sub-btn-tint btn-sm"
                    >
                      Overview
                    </Link>
                    {canTerminal && (
                      <Link
                        href={`/terminal?serverId=${srv.id}`}
                        className="btn-link secondary btn-sm"
                      >
                        Terminal
                      </Link>
                    )}
                    <Link href={`/servers/${srv.id}/logs`} className="btn-link secondary btn-sm">
                      Logs
                    </Link>
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>
      )}

      {/* Compact Quick Shortcuts */}
      {!loading && authenticated && (
        <div className="panel">
          <div
            style={{
              display: 'flex',
              justifyContent: 'space-between',
              alignItems: 'center',
              flexWrap: 'wrap',
              gap: '0.75rem',
            }}
          >
            <div>
              <strong>Shortcuts</strong>
              <span className="muted" style={{ marginLeft: '0.6rem', fontSize: '0.84rem' }}>
                Press <code>Ctrl + K</code> anywhere to quick-jump to any server or tool
              </span>
            </div>
            <div className="actions">
              <Link href="/ansible" className="btn-link secondary btn-sm">
                Ansible
              </Link>
              <Link href="/bulk" className="btn-link secondary btn-sm">
                Bulk Ops
              </Link>
              <Link href="/scripts" className="btn-link secondary btn-sm">
                Scripts
              </Link>
              <Link href="/reports" className="btn-link secondary btn-sm">
                Reports
              </Link>
            </div>
          </div>
        </div>
      )}
    </section>
  );
}
