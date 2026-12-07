'use client';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import Link from 'next/link';
import { useParams } from 'next/navigation';
import { useEffect, useState } from 'react';
import { apiFetch } from '../../../../src/api';
import { formatBytes } from '../../../../src/format';
import { usePermission } from '../../../../src/usePermission';

type NetworkTab = 'interfaces' | 'routes' | 'sockets' | 'firewall';

type NetworkSnapshot = {
  interfaces: Array<{
    name: string;
    state: string;
    mtu: number;
    mac: string;
    addresses: Array<{ family: 'ipv4' | 'ipv6'; cidr: string; scope: string }>;
    rxBytes: number;
    rxPackets: number;
    rxErrors: number;
    rxDrops: number;
    txBytes: number;
    txPackets: number;
    txErrors: number;
    txDrops: number;
  }>;
  routes: Array<{
    family: 'ipv4' | 'ipv6';
    destination: string;
    via: string | null;
    dev: string | null;
    proto: string | null;
    metric: number | null;
    raw: string;
  }>;
  dns: {
    nameservers: string[];
    searchDomains: string[];
    options: string[];
  };
  listeningPorts: Array<{
    protocol: string;
    localAddress: string;
    localPort: number;
    process: string | null;
    pid: number | null;
  }>;
  activeConnections: Array<{
    protocol: string;
    state: string;
    localAddress: string;
    localPort: number;
    peerAddress: string;
    peerPort: number;
    process: string | null;
    pid: number | null;
  }>;
  fetchedAt: string;
};

type FirewallRule = {
  id: string;
  backend: 'ufw' | 'firewalld' | 'iptables';
  direction: 'in' | 'out';
  action: 'allow' | 'deny' | 'reject' | 'drop';
  protocol: 'tcp' | 'udp' | 'any' | 'icmp';
  port: string | null;
  source: string;
  destination: string | null;
  zone: string;
  comment: string | null;
  raw: string;
  protectsSsh: boolean;
};

type PendingChange = {
  changeId: string;
  operation: string;
  backend: string;
  warnings: string[];
  status: string;
  ttlSeconds: number;
  expiresAt: string;
  remainingSeconds: number;
};

type FirewallResponse = {
  backend: 'ufw' | 'firewalld' | 'iptables' | 'none';
  enabled: boolean;
  defaultIncoming: string;
  defaultOutgoing: string;
  activeZone: string;
  accessContext: {
    configuredSshPort: number;
    detectedSshPorts: number[];
    platformClientIp: string | null;
  };
  rules: FirewallRule[];
  pendingChange: PendingChange | null;
  lastOutcome: { changeId: string; status: string; timestamp: string } | null;
  fetchedAt: string;
};

type RuleFormState = {
  mode: 'add' | 'modify';
  ruleId?: string;
  action: 'allow' | 'deny' | 'reject' | 'drop';
  direction: 'in' | 'out';
  protocol: 'tcp' | 'udp' | 'any' | 'icmp';
  port: string;
  source: string;
  zone: string;
  comment: string;
  confirmTtlSeconds: string;
};

export default function ServerNetworkFirewallPage() {
  const params = useParams<{ id: string }>();
  const serverId = Array.isArray(params?.id) ? params.id[0] : params?.id;
  const canRead = usePermission()('servers.read');
  const canManageFw = usePermission()('firewall.manage');
  const canTerminal = usePermission()('server:terminal');
  const queryClient = useQueryClient();

  const [activeTab, setActiveTab] = useState<NetworkTab>('interfaces');
  const [refreshMs, setRefreshMs] = useState(5000);
  const [socketFilter, setSocketFilter] = useState('');
  const [ruleModal, setRuleModal] = useState<RuleFormState | null>(null);
  const [notice, setNotice] = useState('');
  const [actionError, setActionError] = useState('');
  const [warnings, setWarnings] = useState<string[]>([]);
  const [nowMs, setNowMs] = useState(() => Date.now());

  const networkQuery = useQuery({
    queryKey: ['server-network', serverId],
    enabled: Boolean(canRead && serverId),
    refetchInterval: refreshMs > 0 ? refreshMs : false,
    queryFn: () => apiFetch<NetworkSnapshot>(`/servers/${serverId}/network`),
  });

  const firewallQuery = useQuery({
    queryKey: ['server-firewall', serverId],
    enabled: Boolean(canRead && serverId),
    refetchInterval: refreshMs > 0 ? refreshMs : false,
    queryFn: () => apiFetch<FirewallResponse>(`/servers/${serverId}/firewall`),
  });

  const pendingChange = firewallQuery.data?.pendingChange ?? null;
  const pendingExpiresAtMs = pendingChange ? Date.parse(pendingChange.expiresAt) : null;

  useEffect(() => {
    if (!pendingExpiresAtMs) return;
    const timer = globalThis.setInterval(() => {
      const now = Date.now();
      setNowMs(now);
      if (now >= pendingExpiresAtMs + 500) {
        void queryClient.invalidateQueries({ queryKey: ['server-firewall', serverId] });
      }
    }, 1000);
    return () => globalThis.clearInterval(timer);
  }, [pendingExpiresAtMs, queryClient, serverId]);

  const mutateRule = useMutation({
    mutationFn: (form: RuleFormState) => {
      const payload = {
        action: form.action,
        direction: form.direction,
        protocol: form.protocol,
        port: form.port.trim() || null,
        source: form.source.trim() || 'any',
        zone: form.zone.trim() || undefined,
        comment: form.comment.trim() || null,
        confirmTtlSeconds: Number(form.confirmTtlSeconds) || 30,
      };
      if (form.mode === 'modify' && form.ruleId) {
        return apiFetch<{ pendingChange: PendingChange; warnings: string[] }>(
          `/servers/${serverId}/firewall/rules/${encodeURIComponent(form.ruleId)}`,
          { method: 'PATCH', body: JSON.stringify(payload) },
        );
      }
      return apiFetch<{ pendingChange: PendingChange; warnings: string[] }>(
        `/servers/${serverId}/firewall/rules`,
        { method: 'POST', body: JSON.stringify(payload) },
      );
    },
    onSuccess: (res) => {
      setRuleModal(null);
      setActionError('');
      setWarnings(res.warnings ?? []);
      setNotice('Firewall rule applied pending confirmation.');
      void firewallQuery.refetch();
    },
    onError: (err) => {
      setNotice('');
      setActionError(err.message);
    },
  });

  const removeMutation = useMutation({
    mutationFn: (ruleId: string) =>
      apiFetch<{ pendingChange: PendingChange; warnings: string[] }>(
        `/servers/${serverId}/firewall/rules/${encodeURIComponent(ruleId)}?confirmTtlSeconds=30`,
        { method: 'DELETE' },
      ),
    onSuccess: (res) => {
      setActionError('');
      setWarnings(res.warnings ?? []);
      setNotice('Firewall rule removed pending confirmation.');
      void firewallQuery.refetch();
    },
    onError: (err) => {
      setNotice('');
      setActionError(err.message);
    },
  });

  const confirmMutation = useMutation({
    mutationFn: () =>
      apiFetch<{ ok: boolean }>(`/servers/${serverId}/firewall/confirm`, {
        method: 'POST',
        body: JSON.stringify({ changeId: pendingChange?.changeId }),
      }),
    onSuccess: () => {
      setActionError('');
      setWarnings([]);
      setNotice('Firewall changes confirmed and committed.');
      void firewallQuery.refetch();
    },
    onError: (err) => {
      setActionError(err.message);
      void firewallQuery.refetch();
    },
  });

  const revertMutation = useMutation({
    mutationFn: () =>
      apiFetch<{ ok: boolean }>(`/servers/${serverId}/firewall/revert`, {
        method: 'POST',
        body: JSON.stringify({}),
      }),
    onSuccess: () => {
      setActionError('');
      setWarnings([]);
      setNotice('Firewall rules reverted to previous snapshot.');
      void firewallQuery.refetch();
    },
    onError: (err) => setActionError(err.message),
  });

  if (!serverId) return null;
  if (!canRead) {
    return (
      <section>
        <h1>Network & Firewall</h1>
        <div className="error-state">
          You lack permission to view network and firewall configuration.
        </div>
      </section>
    );
  }

  const remainingSec = pendingExpiresAtMs
    ? Math.max(0, Math.ceil((pendingExpiresAtMs - nowMs) / 1000))
    : 0;

  const q = socketFilter.trim().toLowerCase();
  const filteredPorts = (networkQuery.data?.listeningPorts ?? []).filter(
    (p) =>
      !q ||
      String(p.localPort).includes(q) ||
      p.localAddress.toLowerCase().includes(q) ||
      (p.process ?? '').toLowerCase().includes(q),
  );
  const filteredConnections = (networkQuery.data?.activeConnections ?? []).filter(
    (c) =>
      !q ||
      String(c.localPort).includes(q) ||
      String(c.peerPort).includes(q) ||
      c.peerAddress.toLowerCase().includes(q) ||
      (c.process ?? '').toLowerCase().includes(q),
  );

  return (
    <section>
      <div className="breadcrumb">
        <Link href={`/servers/${serverId}/overview`}>← Back to server overview</Link>
      </div>

      <div className="page-heading">
        <div>
          <h1>Network & Firewall</h1>
          <p>
            Interfaces, IP addresses, routing table, DNS, listening sockets, active connections, and
            UFW / firewalld / iptables rules with SSH lockout protection.
          </p>
        </div>
        <div className="actions" style={{ flexWrap: 'wrap' }}>
          <Link
            href={`/servers/${serverId}/overview`}
            className="secondary"
            style={{
              display: 'inline-flex',
              alignItems: 'center',
              borderRadius: 8,
              padding: '0.65rem 0.9rem',
              textDecoration: 'none',
            }}
          >
            Overview
          </Link>
          <Link
            href={`/servers/${serverId}/services`}
            className="secondary"
            style={{
              display: 'inline-flex',
              alignItems: 'center',
              borderRadius: 8,
              padding: '0.65rem 0.9rem',
              textDecoration: 'none',
            }}
          >
            Services
          </Link>
          <Link
            href={`/servers/${serverId}/packages`}
            className="secondary"
            style={{
              display: 'inline-flex',
              alignItems: 'center',
              borderRadius: 8,
              padding: '0.65rem 0.9rem',
              textDecoration: 'none',
            }}
          >
            Packages
          </Link>
          <Link
            href={`/servers/${serverId}/files`}
            className="secondary"
            style={{
              display: 'inline-flex',
              alignItems: 'center',
              borderRadius: 8,
              padding: '0.65rem 0.9rem',
              textDecoration: 'none',
            }}
          >
            Files
          </Link>
          <Link
            href={`/servers/${serverId}/security`}
            className="secondary"
            style={{
              display: 'inline-flex',
              alignItems: 'center',
              borderRadius: 8,
              padding: '0.65rem 0.9rem',
              textDecoration: 'none',
            }}
          >
            Security
          </Link>
          {canTerminal && (
            <Link
              href={`/terminal?serverId=${serverId}`}
              className="secondary"
              style={{
                display: 'inline-flex',
                alignItems: 'center',
                borderRadius: 8,
                padding: '0.65rem 0.9rem',
                textDecoration: 'none',
              }}
            >
              Terminal
            </Link>
          )}
          <select
            aria-label="Network live refresh interval"
            value={String(refreshMs)}
            onChange={(e) => setRefreshMs(Number(e.target.value))}
          >
            <option value="0">Auto-refresh: Off</option>
            <option value="3000">Auto-refresh: 3s</option>
            <option value="5000">Auto-refresh: 5s</option>
            <option value="10000">Auto-refresh: 10s</option>
          </select>
        </div>
      </div>

      {pendingChange && (
        <div
          className="panel"
          style={{
            padding: '0.9rem 1rem',
            marginBottom: '1rem',
            borderColor: 'var(--danger)',
          }}
        >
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
              <strong>Confirmation Required — Auto-revert in {remainingSec}s</strong>
              <p style={{ margin: '0.2rem 0 0', fontSize: '0.88rem' }}>
                Verify SSH and platform connectivity remain healthy, then confirm your{' '}
                <code>{pendingChange.operation}</code> change on{' '}
                <code>{pendingChange.backend.toUpperCase()}</code>. Otherwise previous rules restore
                automatically.
              </p>
            </div>
            {canManageFw && (
              <div className="actions">
                <button
                  type="button"
                  disabled={confirmMutation.isPending}
                  onClick={() => confirmMutation.mutate()}
                >
                  {confirmMutation.isPending ? 'Confirming…' : `Confirm Change (${remainingSec}s)`}
                </button>
                <button
                  type="button"
                  className="danger"
                  disabled={revertMutation.isPending}
                  onClick={() => revertMutation.mutate()}
                >
                  {revertMutation.isPending ? 'Reverting…' : 'Revert Now'}
                </button>
              </div>
            )}
          </div>
        </div>
      )}

      {!pendingChange && firewallQuery.data?.lastOutcome?.status === 'auto_reverted' && (
        <div className="error-state">
          Last firewall change timed out without confirmation and was automatically reverted to
          protect host connectivity.
        </div>
      )}

      {warnings.map((w, idx) => (
        <div key={idx} className="error-state">
          Warning: {w}
        </div>
      ))}
      {notice && <div className="success-state">{notice}</div>}
      {actionError && <div className="error-state">{actionError}</div>}
      {networkQuery.isError && (
        <div className="error-state">{(networkQuery.error as Error).message}</div>
      )}
      {firewallQuery.isError && (
        <div className="error-state">{(firewallQuery.error as Error).message}</div>
      )}

      <div className="tab-bar" role="tablist" aria-label="Network and firewall tabs">
        <button
          type="button"
          role="tab"
          aria-selected={activeTab === 'interfaces'}
          className={`tab-button ${activeTab === 'interfaces' ? 'active' : ''}`}
          onClick={() => setActiveTab('interfaces')}
        >
          Interfaces & Traffic ({networkQuery.data?.interfaces.length ?? 0})
        </button>
        <button
          type="button"
          role="tab"
          aria-selected={activeTab === 'routes'}
          className={`tab-button ${activeTab === 'routes' ? 'active' : ''}`}
          onClick={() => setActiveTab('routes')}
        >
          Routes & DNS ({networkQuery.data?.routes.length ?? 0})
        </button>
        <button
          type="button"
          role="tab"
          aria-selected={activeTab === 'sockets'}
          className={`tab-button ${activeTab === 'sockets' ? 'active' : ''}`}
          onClick={() => setActiveTab('sockets')}
        >
          Ports & Connections ({networkQuery.data?.listeningPorts.length ?? 0} /{' '}
          {networkQuery.data?.activeConnections.length ?? 0})
        </button>
        <button
          type="button"
          role="tab"
          aria-selected={activeTab === 'firewall'}
          className={`tab-button ${activeTab === 'firewall' ? 'active' : ''}`}
          onClick={() => setActiveTab('firewall')}
        >
          Firewall ({firewallQuery.data?.backend?.toUpperCase() ?? '—'} ·{' '}
          {firewallQuery.data?.rules.length ?? 0})
        </button>
      </div>

      {activeTab === 'interfaces' && (
        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Interface</th>
                <th>State</th>
                <th>MAC / MTU</th>
                <th>IP Addresses</th>
                <th>RX Traffic</th>
                <th>TX Traffic</th>
                <th>Errors / Drops</th>
              </tr>
            </thead>
            <tbody>
              {(networkQuery.data?.interfaces ?? []).map((iface) => (
                <tr key={iface.name}>
                  <td>
                    <code>{iface.name}</code>
                  </td>
                  <td>
                    <span
                      className={`status ${iface.state === 'UP' ? 'online' : iface.state === 'DOWN' ? 'offline' : 'unknown'}`}
                    >
                      <i />
                      {iface.state}
                    </span>
                  </td>
                  <td>
                    <code>{iface.mac || '—'}</code>
                    <div>
                      <small style={{ color: 'var(--muted)' }}>MTU {iface.mtu || '—'}</small>
                    </div>
                  </td>
                  <td>
                    {iface.addresses.length === 0
                      ? '—'
                      : iface.addresses.map((a) => (
                          <div key={`${a.family}-${a.cidr}`}>
                            <code>{a.cidr}</code>{' '}
                            <small style={{ color: 'var(--muted)' }}>({a.scope})</small>
                          </div>
                        ))}
                  </td>
                  <td>
                    {formatBytes(iface.rxBytes)}
                    <div>
                      <small style={{ color: 'var(--muted)' }}>{iface.rxPackets} pkts</small>
                    </div>
                  </td>
                  <td>
                    {formatBytes(iface.txBytes)}
                    <div>
                      <small style={{ color: 'var(--muted)' }}>{iface.txPackets} pkts</small>
                    </div>
                  </td>
                  <td>
                    {iface.rxErrors + iface.txErrors} err / {iface.rxDrops + iface.txDrops} drop
                  </td>
                </tr>
              ))}
              {!networkQuery.isLoading && (networkQuery.data?.interfaces.length ?? 0) === 0 && (
                <tr>
                  <td colSpan={7}>No network interfaces reported.</td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      )}

      {activeTab === 'routes' && (
        <div style={{ display: 'grid', gap: '1rem' }}>
          <div className="panel" style={{ padding: '0.85rem 1rem' }}>
            <h3 style={{ marginTop: 0 }}>DNS Resolvers (/etc/resolv.conf)</h3>
            <div className="grid">
              <div>
                <small>Nameservers</small>
                <div>
                  {(networkQuery.data?.dns.nameservers ?? []).length === 0
                    ? '—'
                    : networkQuery.data!.dns.nameservers.map((ns) => (
                        <code key={ns} style={{ marginRight: '0.5rem' }}>
                          {ns}
                        </code>
                      ))}
                </div>
              </div>
              <div>
                <small>Search Domains</small>
                <div>{(networkQuery.data?.dns.searchDomains ?? []).join(', ') || '—'}</div>
              </div>
              <div>
                <small>Options</small>
                <div>{(networkQuery.data?.dns.options ?? []).join(', ') || '—'}</div>
              </div>
            </div>
          </div>

          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Family</th>
                  <th>Destination</th>
                  <th>Gateway (via)</th>
                  <th>Device</th>
                  <th>Protocol</th>
                  <th>Metric</th>
                </tr>
              </thead>
              <tbody>
                {(networkQuery.data?.routes ?? []).map((r, idx) => (
                  <tr key={`${r.family}-${r.destination}-${idx}`}>
                    <td>{r.family.toUpperCase()}</td>
                    <td>
                      <code>{r.destination}</code>
                    </td>
                    <td>
                      <code>{r.via ?? 'direct'}</code>
                    </td>
                    <td>{r.dev ?? '—'}</td>
                    <td>{r.proto ?? '—'}</td>
                    <td>{r.metric ?? '—'}</td>
                  </tr>
                ))}
                {(networkQuery.data?.routes.length ?? 0) === 0 && (
                  <tr>
                    <td colSpan={6}>No routes reported.</td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {activeTab === 'sockets' && (
        <div style={{ display: 'grid', gap: '1rem' }}>
          <div className="tab-toolbar">
            <input
              aria-label="Filter ports and connections"
              placeholder="Filter by port, IP address, or process"
              value={socketFilter}
              onChange={(e) => setSocketFilter(e.target.value)}
            />
          </div>

          <h3 style={{ margin: '0.25rem 0' }}>Listening Ports ({filteredPorts.length})</h3>
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Protocol</th>
                  <th>Local Address</th>
                  <th>Port</th>
                  <th>PID</th>
                  <th>Process</th>
                </tr>
              </thead>
              <tbody>
                {filteredPorts.map((lp, idx) => (
                  <tr key={`${lp.protocol}-${lp.localAddress}-${lp.localPort}-${idx}`}>
                    <td>{lp.protocol}</td>
                    <td>
                      <code>{lp.localAddress}</code>
                    </td>
                    <td>{lp.localPort}</td>
                    <td>{lp.pid ?? '—'}</td>
                    <td>{lp.process ?? '—'}</td>
                  </tr>
                ))}
                {filteredPorts.length === 0 && (
                  <tr>
                    <td colSpan={5}>No listening ports match the filter.</td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>

          <h3 style={{ margin: '0.25rem 0' }}>Active Connections ({filteredConnections.length})</h3>
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Protocol</th>
                  <th>State</th>
                  <th>Local Endpoint</th>
                  <th>Peer Endpoint</th>
                  <th>PID / Process</th>
                </tr>
              </thead>
              <tbody>
                {filteredConnections.map((c, idx) => (
                  <tr
                    key={`${c.localAddress}:${c.localPort}-${c.peerAddress}:${c.peerPort}-${idx}`}
                  >
                    <td>{c.protocol}</td>
                    <td>{c.state}</td>
                    <td>
                      <code>
                        {c.localAddress}:{c.localPort}
                      </code>
                    </td>
                    <td>
                      <code>
                        {c.peerAddress}:{c.peerPort}
                      </code>
                    </td>
                    <td>{c.pid ? `${c.pid} (${c.process ?? '?'})` : (c.process ?? '—')}</td>
                  </tr>
                ))}
                {filteredConnections.length === 0 && (
                  <tr>
                    <td colSpan={5}>No active connections match the filter.</td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {activeTab === 'firewall' && (
        <div>
          {firewallQuery.data && (
            <div className="panel" style={{ padding: '0.85rem 1rem', marginBottom: '1rem' }}>
              <div
                style={{
                  display: 'flex',
                  justifyContent: 'space-between',
                  alignItems: 'center',
                  flexWrap: 'wrap',
                  gap: '0.75rem',
                }}
              >
                <div style={{ display: 'flex', gap: '1.25rem', flexWrap: 'wrap' }}>
                  <div>
                    <small>Backend</small>
                    <div>
                      <code>{firewallQuery.data.backend.toUpperCase()}</code> (
                      {firewallQuery.data.enabled ? 'active' : 'inactive'})
                    </div>
                  </div>
                  <div>
                    <small>Default Policy</small>
                    <div>
                      in: <strong>{firewallQuery.data.defaultIncoming}</strong> / out:{' '}
                      <strong>{firewallQuery.data.defaultOutgoing}</strong>
                    </div>
                  </div>
                  <div>
                    <small>Lockout-Protected SSH Ports</small>
                    <div>
                      <code>{firewallQuery.data.accessContext.detectedSshPorts.join(', ')}</code>
                      {firewallQuery.data.accessContext.platformClientIp && (
                        <> (from {firewallQuery.data.accessContext.platformClientIp})</>
                      )}
                    </div>
                  </div>
                </div>
                {canManageFw && firewallQuery.data.backend !== 'none' && (
                  <button
                    type="button"
                    disabled={Boolean(pendingChange)}
                    onClick={() => {
                      setActionError('');
                      setRuleModal({
                        mode: 'add',
                        action: 'allow',
                        direction: 'in',
                        protocol: 'tcp',
                        port: '443',
                        source: 'any',
                        zone: firewallQuery.data?.activeZone || 'public',
                        comment: '',
                        confirmTtlSeconds: '30',
                      });
                    }}
                  >
                    + Add Firewall Rule
                  </button>
                )}
              </div>
            </div>
          )}

          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>ID / Zone</th>
                  <th>Direction</th>
                  <th>Action</th>
                  <th>Proto / Port</th>
                  <th>Source</th>
                  <th>Details / Raw</th>
                  {canManageFw && <th>Actions</th>}
                </tr>
              </thead>
              <tbody>
                {(firewallQuery.data?.rules ?? []).map((rule) => (
                  <tr key={rule.id}>
                    <td>
                      <code>{rule.id}</code>
                      <div>
                        <small style={{ color: 'var(--muted)' }}>{rule.zone}</small>
                      </div>
                    </td>
                    <td>{rule.direction.toUpperCase()}</td>
                    <td>
                      <span className={`status ${rule.action === 'allow' ? 'online' : 'offline'}`}>
                        <i />
                        {rule.action.toUpperCase()}
                      </span>
                    </td>
                    <td>
                      <code>
                        {rule.protocol}
                        {rule.port ? `/${rule.port}` : ''}
                      </code>
                      {rule.protectsSsh && (
                        <div style={{ marginTop: '0.2rem' }}>
                          <small
                            style={{
                              color: 'var(--primary)',
                              fontWeight: 600,
                            }}
                          >
                            SSH Protected
                          </small>
                        </div>
                      )}
                    </td>
                    <td>
                      <code>{rule.source}</code>
                    </td>
                    <td style={{ maxWidth: 320, wordBreak: 'break-word' }}>
                      {rule.comment && <div>{rule.comment}</div>}
                      <small style={{ color: 'var(--muted)' }}>{rule.raw}</small>
                    </td>
                    {canManageFw && (
                      <td>
                        <div className="actions" style={{ gap: '0.35rem' }}>
                          <button
                            type="button"
                            className="secondary"
                            disabled={Boolean(pendingChange) || mutateRule.isPending}
                            onClick={() => {
                              setActionError('');
                              setRuleModal({
                                mode: 'modify',
                                ruleId: rule.id,
                                action: rule.action,
                                direction: rule.direction,
                                protocol: rule.protocol,
                                port: rule.port ?? '',
                                source: rule.source,
                                zone: rule.zone,
                                comment: rule.comment ?? '',
                                confirmTtlSeconds: '30',
                              });
                            }}
                          >
                            Modify
                          </button>
                          <button
                            type="button"
                            className="danger"
                            disabled={Boolean(pendingChange) || removeMutation.isPending}
                            onClick={() => {
                              setActionError('');
                              removeMutation.mutate(rule.id);
                            }}
                          >
                            Remove
                          </button>
                        </div>
                      </td>
                    )}
                  </tr>
                ))}
                {(firewallQuery.data?.rules.length ?? 0) === 0 && (
                  <tr>
                    <td colSpan={canManageFw ? 7 : 6}>No explicit firewall rules found.</td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {ruleModal && (
        <div className="dialog-backdrop" role="dialog" aria-modal="true">
          <div className="dialog">
            <h2 style={{ marginTop: 0 }}>
              {ruleModal.mode === 'add' ? 'Add Firewall Rule' : `Modify Rule (${ruleModal.ruleId})`}
            </h2>
            <div style={{ display: 'grid', gap: '0.65rem' }}>
              <label>
                Action
                <select
                  aria-label="Rule action"
                  value={ruleModal.action}
                  onChange={(e) =>
                    setRuleModal({
                      ...ruleModal,
                      action: e.target.value as RuleFormState['action'],
                    })
                  }
                >
                  <option value="allow">allow</option>
                  <option value="deny">deny</option>
                  <option value="reject">reject</option>
                  <option value="drop">drop</option>
                </select>
              </label>
              <label>
                Direction
                <select
                  aria-label="Rule direction"
                  value={ruleModal.direction}
                  onChange={(e) =>
                    setRuleModal({
                      ...ruleModal,
                      direction: e.target.value as RuleFormState['direction'],
                    })
                  }
                >
                  <option value="in">Inbound (in)</option>
                  <option value="out">Outbound (out)</option>
                </select>
              </label>
              <label>
                Protocol
                <select
                  aria-label="Rule protocol"
                  value={ruleModal.protocol}
                  onChange={(e) =>
                    setRuleModal({
                      ...ruleModal,
                      protocol: e.target.value as RuleFormState['protocol'],
                    })
                  }
                >
                  <option value="tcp">tcp</option>
                  <option value="udp">udp</option>
                  <option value="any">any</option>
                  <option value="icmp">icmp</option>
                </select>
              </label>
              <label>
                Port or Range (blank = any)
                <input
                  aria-label="Rule port"
                  placeholder="e.g. 443 or 8000:8080"
                  value={ruleModal.port}
                  onChange={(e) => setRuleModal({ ...ruleModal, port: e.target.value })}
                />
              </label>
              <label>
                Source IP / CIDR
                <input
                  aria-label="Rule source"
                  placeholder="any or 10.0.0.0/8"
                  value={ruleModal.source}
                  onChange={(e) => setRuleModal({ ...ruleModal, source: e.target.value })}
                />
              </label>
              <label>
                Auto-Revert Confirmation Window
                <select
                  aria-label="Auto-revert timeout"
                  value={ruleModal.confirmTtlSeconds}
                  onChange={(e) =>
                    setRuleModal({ ...ruleModal, confirmTtlSeconds: e.target.value })
                  }
                >
                  <option value="15">15 seconds</option>
                  <option value="30">30 seconds (Recommended)</option>
                  <option value="60">60 seconds</option>
                </select>
              </label>
              <label>
                Comment (optional)
                <input
                  aria-label="Rule comment"
                  value={ruleModal.comment}
                  onChange={(e) => setRuleModal({ ...ruleModal, comment: e.target.value })}
                />
              </label>
            </div>
            <div className="dialog-actions">
              <button type="button" className="secondary" onClick={() => setRuleModal(null)}>
                Cancel
              </button>
              <button
                type="button"
                disabled={mutateRule.isPending}
                onClick={() => mutateRule.mutate(ruleModal)}
              >
                {mutateRule.isPending ? 'Applying…' : 'Apply with Auto-Revert'}
              </button>
            </div>
          </div>
        </div>
      )}
    </section>
  );
}
