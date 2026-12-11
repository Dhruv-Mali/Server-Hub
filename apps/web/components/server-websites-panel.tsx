'use client';
import { useMutation, useQuery } from '@tanstack/react-query';
import { useState } from 'react';
import { apiFetch } from '../src/api';
import { usePermission } from '../src/usePermission';

type WebServerKind = 'nginx' | 'apache' | 'tomcat' | 'app-port';

interface HostedWebsiteItem {
  id: string;
  domain: string;
  aliases: string[];
  protocol: 'http' | 'https';
  port: number;
  url: string;
  webServer: WebServerKind;
  rootOrTarget: string;
  configFile: string | null;
  sslEnabled: boolean;
}

interface WebsitesResponse {
  websites: HostedWebsiteItem[];
  summary: {
    total: number;
    nginx: number;
    apache: number;
    tomcat: number;
    appPorts: number;
    ssl: number;
  };
  fetchedAt: string;
}

interface WebsiteProbeResult {
  url: string;
  reachable: boolean;
  statusCode: number | null;
  latencyMs: number | null;
  error: string | null;
}

const SERVER_KIND_LABELS: Record<WebServerKind, string> = {
  nginx: 'Nginx',
  apache: 'Apache',
  tomcat: 'Tomcat',
  'app-port': 'App Port',
};

export function ServerWebsitesPanel({ serverId }: { serverId: string }) {
  const canRead = usePermission()('servers.read');

  const [search, setSearch] = useState('');
  const [kindFilter, setKindFilter] = useState<'all' | WebServerKind>('all');
  const [probingId, setProbingId] = useState<string | null>(null);
  const [probeResults, setProbeResults] = useState<Record<string, WebsiteProbeResult>>({});
  const [probeError, setProbeError] = useState('');

  const websitesQuery = useQuery({
    queryKey: ['server-websites', serverId],
    enabled: Boolean(canRead && serverId),
    queryFn: () => apiFetch<WebsitesResponse>(`/servers/${serverId}/websites`),
  });

  const probeMutation = useMutation({
    mutationFn: async (vars: { id: string; url: string }) => {
      setProbingId(vars.id);
      const res = await apiFetch<WebsiteProbeResult>(`/servers/${serverId}/websites/probe`, {
        method: 'POST',
        body: JSON.stringify({ url: vars.url }),
      });
      return { id: vars.id, result: res };
    },
    onSuccess: ({ id, result }) => {
      setProbeError('');
      setProbeResults((prev) => ({ ...prev, [id]: result }));
      setProbingId(null);
    },
    onError: (err) => {
      setProbeError(err instanceof Error ? err.message : 'Failed to probe website URL.');
      setProbingId(null);
    },
  });

  const websites = websitesQuery.data?.websites ?? [];
  const summary = websitesQuery.data?.summary ?? {
    total: 0,
    nginx: 0,
    apache: 0,
    tomcat: 0,
    appPorts: 0,
    ssl: 0,
  };

  const filtered = websites.filter((site) => {
    if (kindFilter !== 'all' && site.webServer !== kindFilter) return false;
    const q = search.trim().toLowerCase();
    if (!q) return true;
    return (
      site.domain.toLowerCase().includes(q) ||
      site.url.toLowerCase().includes(q) ||
      site.aliases.some((alias) => alias.toLowerCase().includes(q)) ||
      site.rootOrTarget.toLowerCase().includes(q) ||
      (site.configFile ?? '').toLowerCase().includes(q) ||
      String(site.port).includes(q)
    );
  });

  return (
    <div>
      <div
        className="cards-grid"
        style={{
          display: 'grid',
          gridTemplateColumns: 'repeat(auto-fit, minmax(150px, 1fr))',
          gap: '0.75rem',
          marginBottom: '1rem',
        }}
      >
        <div className="card" style={{ padding: '0.85rem 1rem' }}>
          <div className="muted" style={{ fontSize: '0.78rem' }}>
            Total Sites &amp; Apps
          </div>
          <div style={{ fontSize: '1.45rem', fontWeight: 700 }}>{summary.total}</div>
        </div>
        <div className="card" style={{ padding: '0.85rem 1rem' }}>
          <div className="muted" style={{ fontSize: '0.78rem' }}>
            Nginx Sites
          </div>
          <div style={{ fontSize: '1.45rem', fontWeight: 700 }}>{summary.nginx}</div>
        </div>
        <div className="card" style={{ padding: '0.85rem 1rem' }}>
          <div className="muted" style={{ fontSize: '0.78rem' }}>
            Apache VirtualHosts
          </div>
          <div style={{ fontSize: '1.45rem', fontWeight: 700 }}>{summary.apache}</div>
        </div>
        <div className="card" style={{ padding: '0.85rem 1rem' }}>
          <div className="muted" style={{ fontSize: '0.78rem' }}>
            Tomcat Webapps
          </div>
          <div style={{ fontSize: '1.45rem', fontWeight: 700 }}>{summary.tomcat}</div>
        </div>
        <div className="card" style={{ padding: '0.85rem 1rem' }}>
          <div className="muted" style={{ fontSize: '0.78rem' }}>
            HTTPS / SSL
          </div>
          <div style={{ fontSize: '1.45rem', fontWeight: 700 }}>{summary.ssl}</div>
        </div>
      </div>

      <div className="tab-toolbar" style={{ flexWrap: 'wrap', gap: '0.6rem' }}>
        <input
          aria-label="Filter hosted websites"
          placeholder="Search domain, alias, port, proxy target, or config file"
          value={search}
          onChange={(e) => setSearch(e.target.value)}
        />
        <div className="actions" style={{ flexWrap: 'wrap' }}>
          {(['all', 'nginx', 'apache', 'tomcat', 'app-port'] as const).map((kind) => (
            <button
              key={kind}
              type="button"
              className={kindFilter === kind ? '' : 'secondary'}
              onClick={() => setKindFilter(kind)}
            >
              {kind === 'all' ? `All (${summary.total})` : SERVER_KIND_LABELS[kind]}
            </button>
          ))}
          <button
            type="button"
            className="secondary"
            disabled={websitesQuery.isFetching}
            onClick={() => void websitesQuery.refetch()}
          >
            {websitesQuery.isFetching ? 'Scanning…' : 'Scan Again'}
          </button>
        </div>
      </div>

      {websitesQuery.data?.fetchedAt && (
        <div className="muted" style={{ fontSize: '0.82rem', marginBottom: '0.75rem' }}>
          Showing {filtered.length} of {websites.length} hosted sites &amp; web listeners · Last
          scanned {new Date(websitesQuery.data.fetchedAt).toLocaleTimeString()}
        </div>
      )}

      {probeError && <div className="error-state">{probeError}</div>}
      {websitesQuery.isError && (
        <div className="error-state">
          {(websitesQuery.error as Error).message || 'Failed to detect hosted websites over SSH.'}
        </div>
      )}

      <div className="table-wrap">
        <table>
          <thead>
            <tr>
              <th>Website / URL</th>
              <th>Web Server</th>
              <th>Port</th>
              <th>Root / Proxy Target &amp; Config</th>
              <th>Live Check</th>
            </tr>
          </thead>
          <tbody>
            {filtered.map((site) => {
              const probe = probeResults[site.id];
              const isProbing = probingId === site.id && probeMutation.isPending;

              return (
                <tr key={site.id}>
                  <td>
                    <div
                      style={{
                        display: 'flex',
                        alignItems: 'center',
                        gap: '0.45rem',
                        flexWrap: 'wrap',
                      }}
                    >
                      <a
                        href={site.url}
                        target="_blank"
                        rel="noopener noreferrer"
                        style={{ fontWeight: 600 }}
                      >
                        {site.url}
                      </a>
                      {site.sslEnabled && <span className="badge">HTTPS</span>}
                    </div>
                    {site.aliases.length > 0 && (
                      <div style={{ marginTop: '0.2rem' }}>
                        <small className="muted">Aliases: {site.aliases.join(', ')}</small>
                      </div>
                    )}
                  </td>
                  <td>
                    <span className="badge">{SERVER_KIND_LABELS[site.webServer]}</span>
                  </td>
                  <td>
                    <code>
                      {site.protocol.toUpperCase()} :{site.port}
                    </code>
                  </td>
                  <td>
                    <div>
                      <code>{site.rootOrTarget}</code>
                    </div>
                    {site.configFile && (
                      <div style={{ marginTop: '0.2rem' }}>
                        <small className="muted">{site.configFile}</small>
                      </div>
                    )}
                  </td>
                  <td>
                    <div
                      className="actions"
                      style={{ gap: '0.45rem', flexWrap: 'wrap', alignItems: 'center' }}
                    >
                      <button
                        type="button"
                        className="secondary btn-sm"
                        disabled={isProbing}
                        onClick={() => probeMutation.mutate({ id: site.id, url: site.url })}
                      >
                        {isProbing ? 'Checking…' : 'Check Live'}
                      </button>
                      {probe && (
                        <span className={`status ${probe.reachable ? 'online' : 'offline'}`}>
                          <i />
                          {probe.reachable
                            ? `HTTP ${probe.statusCode ?? 'OK'}${probe.latencyMs !== null ? ` (${probe.latencyMs} ms)` : ''}`
                            : probe.error || 'Unreachable'}
                        </span>
                      )}
                    </div>
                  </td>
                </tr>
              );
            })}
            {websitesQuery.isLoading && (
              <tr>
                <td colSpan={5}>Scanning Nginx, Apache, Tomcat, and listening web ports…</td>
              </tr>
            )}
            {!websitesQuery.isLoading && filtered.length === 0 && (
              <tr>
                <td colSpan={5}>
                  No hosted websites or web listeners match the current filter on this server.
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </div>
    </div>
  );
}
