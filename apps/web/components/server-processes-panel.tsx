'use client';
import { useMutation, useQuery } from '@tanstack/react-query';
import { useState } from 'react';
import { apiFetch } from '../src/api';
import { formatBytes } from '../src/format';
import { usePermission } from '../src/usePermission';

export interface RemoteProcessItem {
  pid: number;
  user: string;
  cpuPercent: number;
  memPercent: number;
  rssBytes: number;
  stat: string;
  command: string;
  args: string;
}

interface ProcessListResponse {
  processes: RemoteProcessItem[];
  total: number;
  filteredTotal: number;
  fetchedAt: string;
}

type SortField = 'pid' | 'cpu' | 'mem' | 'user' | 'command';
type KillSignal = 'SIGTERM' | 'SIGKILL' | 'SIGINT' | 'SIGHUP';

export function ServerProcessesPanel({ serverId }: { serverId: string }) {
  const canRead = usePermission()('servers.read');
  const canKill = usePermission()('processes.kill');

  const [search, setSearch] = useState('');
  const [sortField, setSortField] = useState<SortField>('cpu');
  const [sortOrder, setSortOrder] = useState<'asc' | 'desc'>('desc');
  const [refreshMs, setRefreshMs] = useState<number>(5000);
  const [actionNotice, setActionNotice] = useState('');
  const [actionError, setActionError] = useState('');

  const [killTarget, setKillTarget] = useState<RemoteProcessItem | null>(null);
  const [killSignal, setKillSignal] = useState<KillSignal>('SIGTERM');

  const processesQuery = useQuery({
    queryKey: ['server-processes', serverId],
    enabled: Boolean(canRead && serverId),
    refetchInterval: refreshMs > 0 ? refreshMs : false,
    queryFn: () => apiFetch<ProcessListResponse>(`/servers/${serverId}/processes?limit=500`),
  });

  const killMutation = useMutation({
    mutationFn: (vars: { pid: number; signal: KillSignal }) =>
      apiFetch<{ ok: boolean; pid: number; signal: string }>(
        `/servers/${serverId}/processes/${vars.pid}/kill`,
        {
          method: 'POST',
          body: JSON.stringify({ signal: vars.signal }),
        },
      ),
    onSuccess: (data) => {
      setActionError('');
      setActionNotice(`Sent ${data.signal} to PID ${data.pid}.`);
      setKillTarget(null);
      void processesQuery.refetch();
    },
    onError: (err) => {
      setActionNotice('');
      setActionError(err instanceof Error ? err.message : 'Failed to terminate process');
    },
  });

  function toggleSort(field: SortField) {
    if (sortField === field) {
      setSortOrder((prev) => (prev === 'asc' ? 'desc' : 'asc'));
    } else {
      setSortField(field);
      setSortOrder(field === 'user' || field === 'command' || field === 'pid' ? 'asc' : 'desc');
    }
  }

  const allProcesses = processesQuery.data?.processes ?? [];
  const q = search.trim().toLowerCase();
  const visibleProcesses = allProcesses
    .filter((proc) => {
      if (!q) return true;
      return (
        String(proc.pid).includes(q) ||
        proc.user.toLowerCase().includes(q) ||
        proc.command.toLowerCase().includes(q) ||
        proc.args.toLowerCase().includes(q)
      );
    })
    .sort((a, b) => {
      const dir = sortOrder === 'asc' ? 1 : -1;
      switch (sortField) {
        case 'pid':
          return (a.pid - b.pid) * dir;
        case 'mem':
          return (a.memPercent - b.memPercent || a.rssBytes - b.rssBytes) * dir;
        case 'user':
          return a.user.localeCompare(b.user) * dir;
        case 'command':
          return a.command.localeCompare(b.command) * dir;
        case 'cpu':
        default:
          return (a.cpuPercent - b.cpuPercent) * dir;
      }
    });

  const sortArrow = (field: SortField) =>
    sortField === field ? (sortOrder === 'asc' ? ' ↑' : ' ↓') : '';

  return (
    <div>
      <div className="tab-toolbar" style={{ flexWrap: 'wrap', gap: '0.6rem' }}>
        <input
          aria-label="Search processes"
          placeholder="Search by PID, user, or command"
          value={search}
          onChange={(e) => setSearch(e.target.value)}
        />
        <div className="actions" style={{ flexWrap: 'wrap' }}>
          <select
            aria-label="Processes live refresh interval"
            value={String(refreshMs)}
            onChange={(e) => setRefreshMs(Number(e.target.value))}
          >
            <option value="0">Auto-refresh: Off</option>
            <option value="3000">Auto-refresh: 3s</option>
            <option value="5000">Auto-refresh: 5s</option>
            <option value="10000">Auto-refresh: 10s</option>
            <option value="30000">Auto-refresh: 30s</option>
          </select>
          <button
            type="button"
            className="secondary"
            disabled={processesQuery.isFetching}
            onClick={() => void processesQuery.refetch()}
          >
            {processesQuery.isFetching ? 'Refreshing…' : 'Refresh'}
          </button>
        </div>
      </div>

      {processesQuery.data?.fetchedAt && (
        <p style={{ margin: '0 0 0.65rem', color: 'var(--muted)', fontSize: '0.82rem' }}>
          Showing {visibleProcesses.length} of {processesQuery.data.total} processes · Last updated{' '}
          {new Date(processesQuery.data.fetchedAt).toLocaleTimeString()}
        </p>
      )}

      {actionNotice && <div className="success-state">{actionNotice}</div>}
      {actionError && <div className="error-state">{actionError}</div>}
      {processesQuery.isError && (
        <div className="error-state">
          {(processesQuery.error as Error).message || 'Failed to load processes.'}
        </div>
      )}

      <div className="table-wrap">
        <table>
          <thead>
            <tr>
              <th>
                <button type="button" className="secondary" onClick={() => toggleSort('pid')}>
                  PID{sortArrow('pid')}
                </button>
              </th>
              <th>
                <button type="button" className="secondary" onClick={() => toggleSort('user')}>
                  User{sortArrow('user')}
                </button>
              </th>
              <th>
                <button type="button" className="secondary" onClick={() => toggleSort('cpu')}>
                  CPU %{sortArrow('cpu')}
                </button>
              </th>
              <th>
                <button type="button" className="secondary" onClick={() => toggleSort('mem')}>
                  RAM{sortArrow('mem')}
                </button>
              </th>
              <th>State</th>
              <th>
                <button type="button" className="secondary" onClick={() => toggleSort('command')}>
                  Command{sortArrow('command')}
                </button>
              </th>
              {canKill && <th>Actions</th>}
            </tr>
          </thead>
          <tbody>
            {visibleProcesses.map((proc) => (
              <tr key={proc.pid}>
                <td>
                  <code>{proc.pid}</code>
                </td>
                <td>{proc.user}</td>
                <td>{proc.cpuPercent.toFixed(1)}%</td>
                <td>
                  {formatBytes(proc.rssBytes)} ({proc.memPercent.toFixed(1)}%)
                </td>
                <td>{proc.stat}</td>
                <td style={{ maxWidth: 420, wordBreak: 'break-word' }}>
                  <strong>{proc.command}</strong>
                  {proc.args && proc.args !== proc.command && (
                    <div>
                      <small style={{ color: 'var(--muted)' }}>{proc.args}</small>
                    </div>
                  )}
                </td>
                {canKill && (
                  <td>
                    <button
                      type="button"
                      className="danger"
                      disabled={proc.pid <= 1 || killMutation.isPending}
                      title={proc.pid <= 1 ? 'PID 1 is protected' : `Terminate PID ${proc.pid}`}
                      onClick={() => {
                        setKillSignal('SIGTERM');
                        setKillTarget(proc);
                      }}
                    >
                      Terminate
                    </button>
                  </td>
                )}
              </tr>
            ))}
            {!processesQuery.isLoading && visibleProcesses.length === 0 && (
              <tr>
                <td colSpan={canKill ? 7 : 6}>No matching processes found.</td>
              </tr>
            )}
          </tbody>
        </table>
      </div>

      {killTarget && (
        <div className="dialog-backdrop" role="dialog" aria-modal="true">
          <div className="dialog confirm">
            <h2>Terminate Process</h2>
            <p>
              Send signal to PID <code>{killTarget.pid}</code> ({killTarget.user}:{' '}
              <strong>{killTarget.command}</strong>)?
            </p>
            <label>
              Signal
              <select
                aria-label="Termination signal"
                value={killSignal}
                onChange={(e) => setKillSignal(e.target.value as KillSignal)}
              >
                <option value="SIGTERM">SIGTERM (graceful stop)</option>
                <option value="SIGINT">SIGINT (interrupt)</option>
                <option value="SIGHUP">SIGHUP (reload / hangup)</option>
                <option value="SIGKILL">SIGKILL (force kill)</option>
              </select>
            </label>
            <div className="dialog-actions">
              <button type="button" className="secondary" onClick={() => setKillTarget(null)}>
                Cancel
              </button>
              <button
                type="button"
                className="danger"
                disabled={killMutation.isPending}
                onClick={() => killMutation.mutate({ pid: killTarget.pid, signal: killSignal })}
              >
                {killMutation.isPending ? 'Sending…' : `Send ${killSignal}`}
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
