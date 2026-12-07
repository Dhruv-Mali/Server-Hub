'use client';
import { useMutation, useQuery } from '@tanstack/react-query';
import { useState } from 'react';
import { apiFetch } from '../src/api';
import { usePermission } from '../src/usePermission';

interface HostCronEntry {
  id: string;
  name: string;
  schedule: string;
  command: string;
  enabled: boolean;
  managed: boolean;
  rawLine: string;
}

interface SavedScriptItem {
  id: string;
  name: string;
  is_template: boolean;
  variables: Array<{
    name: string;
    label?: string;
    type: string;
    defaultValue?: string;
  }>;
}

interface ExecutionSummary {
  id: string;
  name: string;
  source_type: string;
  status: string;
  started_at: string | null;
  created_at?: string;
}

export function ServerCronPanel({ serverId }: { serverId: string }) {
  const canRead = usePermission()('servers.read');
  const canManage = usePermission()('scripts.manage');
  const canFreeform = usePermission()('scripts.execute_freeform');

  const [name, setName] = useState('');
  const [schedule, setSchedule] = useState('0 * * * *');
  const [mode, setMode] = useState<'script' | 'command'>('script');
  const [scriptId, setScriptId] = useState('');
  const [vars, setVars] = useState<Record<string, string>>({});
  const [command, setCommand] = useState('');
  const [notice, setNotice] = useState('');
  const [errorMsg, setErrorMsg] = useState('');

  const cronQuery = useQuery({
    queryKey: ['server-cron', serverId],
    enabled: canRead,
    queryFn: () =>
      apiFetch<{ entries: HostCronEntry[]; fetchedAt: string }>(`/servers/${serverId}/cron`),
  });

  const scriptsQuery = useQuery({
    queryKey: ['cron-panel-scripts'],
    enabled: canRead && canManage,
    queryFn: () => apiFetch<SavedScriptItem[]>('/scripts'),
  });

  const executionsQuery = useQuery({
    queryKey: ['server-executions', serverId],
    enabled: canRead,
    queryFn: () => apiFetch<ExecutionSummary[]>(`/executions?serverId=${serverId}`),
  });

  const addCronMutation = useMutation({
    mutationFn: () =>
      apiFetch<{ entry: HostCronEntry; entries: HostCronEntry[] }>(`/servers/${serverId}/cron`, {
        method: 'POST',
        body: JSON.stringify({
          name: name.trim(),
          schedule: schedule.trim(),
          scriptId: mode === 'script' ? scriptId : undefined,
          variables: mode === 'script' ? vars : undefined,
          command: mode === 'command' ? command : undefined,
          enabled: true,
        }),
      }),
    onSuccess: (res) => {
      setErrorMsg('');
      setNotice(`Added cron job "${res.entry.name}" (${res.entry.schedule}).`);
      setName('');
      setCommand('');
      void cronQuery.refetch();
    },
    onError: (err: Error) => setErrorMsg(err.message),
  });

  const toggleCronMutation = useMutation({
    mutationFn: ({ cronId, enabled }: { cronId: string; enabled: boolean }) =>
      apiFetch(`/servers/${serverId}/cron/${cronId}`, {
        method: 'PATCH',
        body: JSON.stringify({ enabled }),
      }),
    onSuccess: () => {
      setErrorMsg('');
      void cronQuery.refetch();
    },
    onError: (err: Error) => setErrorMsg(err.message),
  });

  const deleteCronMutation = useMutation({
    mutationFn: (cronId: string) =>
      apiFetch(`/servers/${serverId}/cron/${cronId}`, { method: 'DELETE' }),
    onSuccess: () => {
      setErrorMsg('');
      setNotice('Cron job removed from server crontab.');
      void cronQuery.refetch();
    },
    onError: (err: Error) => setErrorMsg(err.message),
  });

  const entries = cronQuery.data?.entries ?? [];
  const scripts = scriptsQuery.data ?? [];
  const selectedScript = scripts.find((s) => s.id === scriptId) ?? null;
  const recentExecutions = executionsQuery.data ?? [];

  return (
    <div style={{ display: 'grid', gap: 16 }}>
      {notice && <div className="success-state">{notice}</div>}
      {errorMsg && <div className="error-state">{errorMsg}</div>}

      {canManage && (
        <div className="panel">
          <h3 style={{ marginTop: 0 }}>Add Host Cron Job</h3>
          <div className="grid-2" style={{ gap: 12 }}>
            <div>
              <label>Job Label</label>
              <input
                value={name}
                onChange={(e) => setName(e.target.value)}
                placeholder="e.g. Nightly log cleanup"
              />
            </div>
            <div>
              <label>Cron Schedule (5 fields)</label>
              <input
                value={schedule}
                onChange={(e) => setSchedule(e.target.value)}
                placeholder="0 2 * * *"
              />
            </div>
          </div>

          <div style={{ marginTop: 10, display: 'flex', gap: 12 }}>
            <label style={{ display: 'inline-flex', alignItems: 'center', gap: 6 }}>
              <input type="radio" checked={mode === 'script'} onChange={() => setMode('script')} />
              From Template / Saved Script
            </label>
            {canFreeform && (
              <label style={{ display: 'inline-flex', alignItems: 'center', gap: 6 }}>
                <input
                  type="radio"
                  checked={mode === 'command'}
                  onChange={() => setMode('command')}
                />
                Raw Shell Command
              </label>
            )}
          </div>

          {mode === 'script' ? (
            <div style={{ marginTop: 10 }}>
              <select
                value={scriptId}
                onChange={(e) => {
                  const id = e.target.value;
                  setScriptId(id);
                  const found = scripts.find((s) => s.id === id);
                  const defaults: Record<string, string> = {};
                  for (const v of found?.variables ?? []) {
                    defaults[v.name] = v.defaultValue ?? '';
                  }
                  setVars(defaults);
                }}
              >
                <option value="">Select script or template...</option>
                {scripts.map((s) => (
                  <option key={s.id} value={s.id}>
                    {s.name} ({s.is_template ? 'Template' : 'Script'})
                  </option>
                ))}
              </select>

              {selectedScript && (selectedScript.variables ?? []).length > 0 && (
                <div className="grid-2" style={{ gap: 10, marginTop: 10 }}>
                  {(selectedScript.variables ?? []).map((v) => (
                    <div key={v.name}>
                      <label>
                        {v.label ?? v.name} <code>({v.type})</code>
                      </label>
                      <input
                        value={vars[v.name] ?? ''}
                        onChange={(e) => setVars({ ...vars, [v.name]: e.target.value })}
                        placeholder={v.defaultValue ?? v.name}
                      />
                    </div>
                  ))}
                </div>
              )}
            </div>
          ) : (
            <div style={{ marginTop: 10 }}>
              <input
                value={command}
                onChange={(e) => setCommand(e.target.value)}
                placeholder="/usr/local/bin/cleanup.sh"
                style={{ fontFamily: 'monospace' }}
              />
            </div>
          )}

          <div style={{ marginTop: 12 }}>
            <button disabled={addCronMutation.isPending} onClick={() => addCronMutation.mutate()}>
              {addCronMutation.isPending ? 'Adding...' : 'Add Cron Entry'}
            </button>
          </div>
        </div>
      )}

      <div className="panel">
        <div
          style={{
            display: 'flex',
            justifyContent: 'space-between',
            alignItems: 'center',
            marginBottom: 10,
          }}
        >
          <h3 style={{ margin: 0 }}>Server Crontab ({entries.length})</h3>
          <button className="secondary" onClick={() => void cronQuery.refetch()}>
            Refresh
          </button>
        </div>

        {cronQuery.isError && (
          <div className="error-state">{(cronQuery.error as Error).message}</div>
        )}

        <table>
          <thead>
            <tr>
              <th>Label / Name</th>
              <th>Schedule</th>
              <th>Command</th>
              <th>Origin</th>
              <th>State</th>
              <th>Actions</th>
            </tr>
          </thead>
          <tbody>
            {entries.map((entry) => (
              <tr key={entry.id}>
                <td>
                  <strong>{entry.name}</strong>
                </td>
                <td>
                  <code>{entry.schedule}</code>
                </td>
                <td>
                  <code style={{ wordBreak: 'break-all' }}>{entry.command}</code>
                </td>
                <td>{entry.managed ? 'ServerHub' : 'Host'}</td>
                <td>{entry.enabled ? 'Enabled' : 'Disabled'}</td>
                <td>
                  <div className="actions">
                    {canManage && entry.managed && (
                      <>
                        <button
                          className="secondary"
                          onClick={() =>
                            toggleCronMutation.mutate({
                              cronId: entry.id,
                              enabled: !entry.enabled,
                            })
                          }
                        >
                          {entry.enabled ? 'Disable' : 'Enable'}
                        </button>
                        <button
                          className="secondary"
                          onClick={() => deleteCronMutation.mutate(entry.id)}
                        >
                          Delete
                        </button>
                      </>
                    )}
                  </div>
                </td>
              </tr>
            ))}
            {entries.length === 0 && !cronQuery.isLoading && (
              <tr>
                <td colSpan={6} className="muted">
                  No crontab entries found for this server user.
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </div>

      <div className="panel">
        <h3 style={{ marginTop: 0 }}>Recent Script & Scheduled Runs ({recentExecutions.length})</h3>
        <table>
          <thead>
            <tr>
              <th>Name</th>
              <th>Source</th>
              <th>Status</th>
              <th>Timestamp</th>
            </tr>
          </thead>
          <tbody>
            {recentExecutions.slice(0, 10).map((ex) => (
              <tr key={ex.id}>
                <td>{ex.name}</td>
                <td>{ex.source_type}</td>
                <td>{ex.status}</td>
                <td>
                  {ex.started_at || ex.created_at
                    ? new Date((ex.started_at ?? ex.created_at)!).toLocaleString()
                    : '—'}
                </td>
              </tr>
            ))}
            {recentExecutions.length === 0 && (
              <tr>
                <td colSpan={4} className="muted">
                  No script executions recorded for this server yet.
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </div>
    </div>
  );
}
