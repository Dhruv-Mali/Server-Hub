'use client';
import Link from 'next/link';
import { useMutation, useQuery } from '@tanstack/react-query';
import { useState } from 'react';
import { apiFetch } from '../src/api';
import { usePermission } from '../src/usePermission';

interface DockerContainerItem {
  id: string;
  shortId: string;
  name: string;
  image: string;
  state: string;
  status: string;
  ports: string;
  composeProject: string | null;
  composeService: string | null;
}

interface ContainersResponse {
  dockerAvailable: boolean;
  permissionDenied: boolean;
  message?: string;
  containers: DockerContainerItem[];
  total: number;
  fetchedAt: string;
}

interface ContainerLogsResponse {
  containerId: string;
  lines: number;
  rawLogs: string;
  entries: string[];
  fetchedAt: string;
}

type ContainerAction = 'start' | 'stop' | 'restart';

export function ServerContainersPanel({ serverId }: { serverId: string }) {
  const canRead = usePermission()('servers.read');
  const canManage = usePermission()('services.manage');

  const [search, setSearch] = useState('');
  const [stateFilter, setStateFilter] = useState<'all' | 'running' | 'exited' | 'paused'>('all');
  const [refreshMs, setRefreshMs] = useState<number>(5000);
  const [actionNotice, setActionNotice] = useState('');
  const [actionError, setActionError] = useState('');

  const [logsTarget, setLogsTarget] = useState<DockerContainerItem | null>(null);
  const [logLines, setLogLines] = useState('200');
  const [sudoPrompt, setSudoPrompt] = useState<{
    containerId: string;
    name: string;
    action: ContainerAction;
    error: string;
  } | null>(null);
  const [sudoPasswordInput, setSudoPasswordInput] = useState('');

  const containersQuery = useQuery({
    queryKey: ['server-containers', serverId],
    enabled: Boolean(canRead && serverId),
    refetchInterval: refreshMs > 0 ? refreshMs : false,
    queryFn: () => apiFetch<ContainersResponse>(`/servers/${serverId}/containers`),
  });

  const logsQuery = useQuery({
    queryKey: ['server-container-logs', serverId, logsTarget?.id ?? null, logLines],
    enabled: Boolean(canRead && serverId && logsTarget),
    refetchInterval: logsTarget ? 5000 : false,
    queryFn: () =>
      apiFetch<ContainerLogsResponse>(
        `/servers/${serverId}/containers/${encodeURIComponent(logsTarget!.id)}/logs?lines=${encodeURIComponent(logLines)}`,
      ),
  });

  const actionMutation = useMutation({
    mutationFn: (vars: {
      containerId: string;
      name: string;
      action: ContainerAction;
      sudoPassword?: string;
      useSshPasswordForSudo?: boolean;
    }) =>
      apiFetch<{ ok: boolean }>(
        `/servers/${serverId}/containers/${encodeURIComponent(vars.containerId)}/${vars.action}`,
        {
          method: 'POST',
          body: JSON.stringify({
            sudoPassword: vars.sudoPassword,
            useSshPasswordForSudo: vars.useSshPasswordForSudo,
          }),
        },
      ),
    onSuccess: (_data, vars) => {
      setActionError('');
      setActionNotice(`Executed "${vars.action}" on container ${vars.name}.`);
      setSudoPrompt(null);
      setSudoPasswordInput('');
      void containersQuery.refetch();
    },
    onError: (err, vars) => {
      setActionNotice('');
      const msg = err instanceof Error ? err.message : 'Container action failed';
      setActionError(msg);
      if (msg.toLowerCase().includes('sudo') && !vars.sudoPassword && !vars.useSshPasswordForSudo) {
        setSudoPasswordInput('');
        setSudoPrompt({
          containerId: vars.containerId,
          name: vars.name,
          action: vars.action,
          error: msg,
        });
      } else if (sudoPrompt) {
        setSudoPrompt((prev) => (prev ? { ...prev, error: msg } : prev));
      }
    },
  });

  if (!canRead) {
    return <div className="error-state">Permission required: servers.read</div>;
  }

  const all = containersQuery.data?.containers ?? [];
  const filtered = all.filter((c) => {
    if (stateFilter !== 'all' && c.state !== stateFilter) return false;
    const q = search.trim().toLowerCase();
    if (!q) return true;
    return (
      c.name.toLowerCase().includes(q) ||
      c.image.toLowerCase().includes(q) ||
      c.shortId.toLowerCase().includes(q) ||
      (c.composeProject ?? '').toLowerCase().includes(q)
    );
  });

  return (
    <div>
      <div className="tab-toolbar" style={{ flexWrap: 'wrap', gap: '0.6rem' }}>
        <input
          aria-label="Filter containers"
          placeholder="Search container name, image, or Compose stack"
          value={search}
          onChange={(e) => setSearch(e.target.value)}
        />
        <div className="actions" style={{ flexWrap: 'wrap' }}>
          {(['all', 'running', 'exited', 'paused'] as const).map((st) => (
            <button
              key={st}
              type="button"
              className={stateFilter === st ? '' : 'secondary'}
              onClick={() => setStateFilter(st)}
            >
              {st}
            </button>
          ))}
          <select
            aria-label="Container auto-refresh interval"
            value={String(refreshMs)}
            onChange={(e) => setRefreshMs(Number(e.target.value))}
          >
            <option value="0">Auto-refresh: Off</option>
            <option value="3000">Auto-refresh: 3s</option>
            <option value="5000">Auto-refresh: 5s</option>
            <option value="10000">Auto-refresh: 10s</option>
          </select>
          <button
            type="button"
            className="secondary"
            disabled={containersQuery.isFetching}
            onClick={() => void containersQuery.refetch()}
          >
            {containersQuery.isFetching ? 'Refreshing…' : 'Refresh'}
          </button>
        </div>
      </div>

      {actionNotice && <div className="success-state">{actionNotice}</div>}
      {actionError && <div className="error-state">{actionError}</div>}
      {containersQuery.isError && (
        <div className="error-state">
          {(containersQuery.error as Error).message || 'Failed to list Docker containers.'}
        </div>
      )}
      {containersQuery.data &&
        !containersQuery.data.dockerAvailable &&
        !containersQuery.data.permissionDenied &&
        containersQuery.data.message?.includes('not installed') && (
          <div className="empty-state" style={{ marginBottom: '1rem', textAlign: 'left' }}>
            <strong>Docker is not installed on this server.</strong> If this host runs services
            directly on Linux (such as Nginx, Tomcat, PostgreSQL, or systemd apps), manage them in{' '}
            <Link href={`/servers/${serverId}/services`}>Services &amp; Processes</Link> or view web
            apps in <Link href={`/servers/${serverId}/websites`}>Hosted Websites</Link>.
          </div>
        )}
      {containersQuery.data &&
        (containersQuery.data.permissionDenied ||
          (!containersQuery.data.dockerAvailable &&
            !containersQuery.data.message?.includes('not installed'))) && (
          <div className="error-state">
            {containersQuery.data.message || 'Docker is unavailable on this server.'}
          </div>
        )}

      <div className="table-wrap">
        <table>
          <thead>
            <tr>
              <th>Container</th>
              <th>Image</th>
              <th>State</th>
              <th>Ports / Stack</th>
              <th>Actions</th>
            </tr>
          </thead>
          <tbody>
            {filtered.map((c) => {
              const isRunning = c.state === 'running';
              return (
                <tr key={c.id}>
                  <td>
                    <strong>{c.name}</strong>
                    <div>
                      <small className="muted">
                        <code>{c.shortId}</code>
                      </small>
                    </div>
                  </td>
                  <td>
                    <code>{c.image}</code>
                  </td>
                  <td>
                    <span className={`status ${isRunning ? 'online' : 'offline'}`}>
                      <i />
                      {c.state}
                    </span>
                    <div>
                      <small className="muted">{c.status}</small>
                    </div>
                  </td>
                  <td>
                    {c.composeProject && (
                      <div style={{ marginBottom: '0.2rem' }}>
                        <span className="badge">
                          {c.composeProject}
                          {c.composeService ? ` / ${c.composeService}` : ''}
                        </span>
                      </div>
                    )}
                    <small className="muted">{c.ports || '—'}</small>
                  </td>
                  <td>
                    <div className="actions" style={{ gap: '0.35rem', flexWrap: 'wrap' }}>
                      <button
                        type="button"
                        className="secondary btn-sm"
                        onClick={() => setLogsTarget(c)}
                      >
                        Logs
                      </button>
                      {canManage && !isRunning && (
                        <button
                          type="button"
                          className="btn-sm"
                          disabled={actionMutation.isPending}
                          onClick={() =>
                            actionMutation.mutate({
                              containerId: c.id,
                              name: c.name,
                              action: 'start',
                            })
                          }
                        >
                          Start
                        </button>
                      )}
                      {canManage && (
                        <button
                          type="button"
                          className="secondary btn-sm"
                          disabled={actionMutation.isPending}
                          onClick={() =>
                            actionMutation.mutate({
                              containerId: c.id,
                              name: c.name,
                              action: 'restart',
                            })
                          }
                        >
                          Restart
                        </button>
                      )}
                      {canManage && isRunning && (
                        <button
                          type="button"
                          className="danger btn-sm"
                          disabled={actionMutation.isPending}
                          onClick={() =>
                            actionMutation.mutate({
                              containerId: c.id,
                              name: c.name,
                              action: 'stop',
                            })
                          }
                        >
                          Stop
                        </button>
                      )}
                    </div>
                  </td>
                </tr>
              );
            })}
            {!containersQuery.isLoading && filtered.length === 0 && (
              <tr>
                <td colSpan={5}>No Docker containers match the current filter.</td>
              </tr>
            )}
          </tbody>
        </table>
      </div>

      {logsTarget && (
        <div className="dialog-backdrop" role="dialog" aria-modal="true">
          <div className="dialog" style={{ maxWidth: 820, width: '94vw' }}>
            <div
              style={{
                display: 'flex',
                justifyContent: 'space-between',
                alignItems: 'center',
                gap: '0.75rem',
                flexWrap: 'wrap',
              }}
            >
              <h2 style={{ margin: 0 }}>Container Logs: {logsTarget.name}</h2>
              <div className="actions">
                <select
                  aria-label="Container log lines"
                  value={logLines}
                  onChange={(e) => setLogLines(e.target.value)}
                >
                  <option value="100">100 lines</option>
                  <option value="200">200 lines</option>
                  <option value="500">500 lines</option>
                  <option value="1000">1000 lines</option>
                </select>
                <button
                  type="button"
                  className="secondary btn-sm"
                  disabled={logsQuery.isFetching}
                  onClick={() => void logsQuery.refetch()}
                >
                  Refresh
                </button>
              </div>
            </div>
            <pre
              style={{
                maxHeight: 420,
                overflow: 'auto',
                padding: '0.75rem',
                borderRadius: 8,
                border: '1px solid var(--border)',
                fontSize: '0.78rem',
                whiteSpace: 'pre-wrap',
                marginTop: '0.75rem',
              }}
            >
              {logsQuery.isLoading
                ? 'Loading container logs…'
                : logsQuery.data?.rawLogs || '-- No log output returned --'}
            </pre>
            <div className="dialog-actions">
              <button type="button" className="secondary" onClick={() => setLogsTarget(null)}>
                Close
              </button>
            </div>
          </div>
        </div>
      )}

      {sudoPrompt && (
        <div className="dialog-backdrop" role="dialog" aria-modal="true">
          <div className="dialog" style={{ maxWidth: 500, width: '92vw' }}>
            <h2 style={{ marginTop: 0 }}>Sudo Password Required</h2>
            <p className="muted" style={{ marginTop: 0 }}>
              Running <code>docker {sudoPrompt.action}</code> on <strong>{sudoPrompt.name}</strong>{' '}
              requires <code>sudo</code> or membership in the Linux <code>docker</code> group.
            </p>
            {sudoPrompt.error && (
              <div className="error-state" style={{ marginBottom: '0.75rem' }}>
                {sudoPrompt.error}
              </div>
            )}
            <label>
              Sudo Password
              <input
                type="password"
                aria-label="Docker sudo password"
                placeholder="Enter Linux user sudo password"
                value={sudoPasswordInput}
                onChange={(e) => setSudoPasswordInput(e.target.value)}
              />
            </label>
            <div className="dialog-actions" style={{ flexWrap: 'wrap' }}>
              <button
                type="button"
                className="secondary"
                disabled={actionMutation.isPending}
                onClick={() => {
                  setSudoPrompt(null);
                  setSudoPasswordInput('');
                }}
              >
                Cancel
              </button>
              <button
                type="button"
                className="secondary"
                disabled={actionMutation.isPending}
                onClick={() =>
                  actionMutation.mutate({
                    containerId: sudoPrompt.containerId,
                    name: sudoPrompt.name,
                    action: sudoPrompt.action,
                    useSshPasswordForSudo: true,
                  })
                }
              >
                Use Saved SSH Password
              </button>
              <button
                type="button"
                disabled={!sudoPasswordInput || actionMutation.isPending}
                onClick={() =>
                  actionMutation.mutate({
                    containerId: sudoPrompt.containerId,
                    name: sudoPrompt.name,
                    action: sudoPrompt.action,
                    sudoPassword: sudoPasswordInput,
                  })
                }
              >
                {actionMutation.isPending ? 'Running…' : `Run ${sudoPrompt.action}`}
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
