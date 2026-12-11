'use client';
import { useMutation, useQuery } from '@tanstack/react-query';
import { useState } from 'react';
import { apiFetch } from '../src/api';
import { usePermission } from '../src/usePermission';

interface EndpointRow {
  id: string;
  name: string;
  check_type: 'http' | 'tcp';
  target: string;
  expected_status: number;
  last_status: 'unknown' | 'up' | 'down';
  last_status_code: number | null;
  last_latency_ms: number | null;
  last_error: string | null;
  last_checked_at: string | null;
}

export function ServerEndpointsPanel({ serverId }: { serverId: string }) {
  const canRead = usePermission()('servers.read');
  const canManage = usePermission()('services.manage');

  const [name, setName] = useState('');
  const [checkType, setCheckType] = useState<'http' | 'tcp'>('http');
  const [target, setTarget] = useState('http://localhost:8080');
  const [expectedStatus, setExpectedStatus] = useState('200');
  const [errorMsg, setErrorMsg] = useState('');

  const endpointsQuery = useQuery({
    queryKey: ['server-endpoints', serverId],
    enabled: Boolean(canRead && serverId),
    queryFn: () => apiFetch<{ endpoints: EndpointRow[] }>(`/servers/${serverId}/endpoints`),
  });

  const createMutation = useMutation({
    mutationFn: () =>
      apiFetch<EndpointRow>(`/servers/${serverId}/endpoints`, {
        method: 'POST',
        body: JSON.stringify({
          name: name.trim(),
          checkType,
          target: target.trim(),
          expectedStatus: Number(expectedStatus) || 200,
        }),
      }),
    onSuccess: () => {
      setErrorMsg('');
      setName('');
      void endpointsQuery.refetch();
    },
    onError: (err) => {
      setErrorMsg(err instanceof Error ? err.message : 'Failed to create check');
    },
  });

  const checkMutation = useMutation({
    mutationFn: (endpointId: string) =>
      apiFetch<EndpointRow>(`/servers/${serverId}/endpoints/${endpointId}/check`, {
        method: 'POST',
        body: JSON.stringify({}),
      }),
    onSuccess: () => {
      setErrorMsg('');
      void endpointsQuery.refetch();
    },
    onError: (err) => {
      setErrorMsg(err instanceof Error ? err.message : 'Endpoint check failed');
    },
  });

  const deleteMutation = useMutation({
    mutationFn: (endpointId: string) =>
      apiFetch<{ ok: boolean }>(`/servers/${serverId}/endpoints/${endpointId}`, {
        method: 'DELETE',
      }),
    onSuccess: () => {
      setErrorMsg('');
      void endpointsQuery.refetch();
    },
    onError: (err) => {
      setErrorMsg(err instanceof Error ? err.message : 'Failed to remove check');
    },
  });

  if (!canRead) {
    return <div className="error-state">Permission required: servers.read</div>;
  }

  const rows = endpointsQuery.data?.endpoints ?? [];

  return (
    <div style={{ display: 'grid', gap: '0.85rem' }}>
      {canManage && (
        <form
          className="panel"
          onSubmit={(e) => {
            e.preventDefault();
            createMutation.mutate();
          }}
          style={{
            display: 'grid',
            gridTemplateColumns: 'repeat(auto-fit, minmax(170px, 1fr))',
            gap: '0.65rem',
            alignItems: 'end',
          }}
        >
          <label>
            Check Name
            <input
              placeholder="e.g. Tomcat 8080"
              value={name}
              onChange={(e) => setName(e.target.value)}
              required
            />
          </label>
          <label>
            Check Type
            <select
              value={checkType}
              onChange={(e) => {
                const next = e.target.value as 'http' | 'tcp';
                setCheckType(next);
                setTarget(next === 'http' ? 'http://localhost:8080' : '8080');
              }}
            >
              <option value="http">HTTP / HTTPS URL</option>
              <option value="tcp">TCP Port</option>
            </select>
          </label>
          <label>
            {checkType === 'http' ? 'URL on Server' : 'Port or host:port'}
            <input
              placeholder={checkType === 'http' ? 'http://localhost:8080' : '8080'}
              value={target}
              onChange={(e) => setTarget(e.target.value)}
              required
            />
          </label>
          {checkType === 'http' && (
            <label>
              Expected HTTP Status
              <input
                type="number"
                min={100}
                max={599}
                value={expectedStatus}
                onChange={(e) => setExpectedStatus(e.target.value)}
              />
            </label>
          )}
          <button
            type="submit"
            disabled={!name.trim() || !target.trim() || createMutation.isPending}
          >
            {createMutation.isPending ? 'Adding & Checking…' : '+ Add Health Check'}
          </button>
        </form>
      )}

      {errorMsg && <div className="error-state">{errorMsg}</div>}

      <div className="table-wrap">
        <table>
          <thead>
            <tr>
              <th>Name</th>
              <th>Type &amp; Target</th>
              <th>Status</th>
              <th>Last Check</th>
              <th>Actions</th>
            </tr>
          </thead>
          <tbody>
            {rows.map((ep) => {
              const isUp = ep.last_status === 'up';
              const isDown = ep.last_status === 'down';
              return (
                <tr key={ep.id}>
                  <td>
                    <strong>{ep.name}</strong>
                  </td>
                  <td>
                    <span className="badge" style={{ marginRight: '0.4rem' }}>
                      {ep.check_type.toUpperCase()}
                    </span>
                    <code>{ep.target}</code>
                  </td>
                  <td>
                    <span className={`status ${isUp ? 'online' : isDown ? 'offline' : 'unknown'}`}>
                      <i />
                      {ep.last_status.toUpperCase()}
                      {ep.last_status_code ? ` (${ep.last_status_code})` : ''}
                      {ep.last_latency_ms ? ` · ${ep.last_latency_ms} ms` : ''}
                    </span>
                    {ep.last_error && (
                      <div>
                        <small className="muted">{ep.last_error}</small>
                      </div>
                    )}
                  </td>
                  <td>
                    <small className="muted">
                      {ep.last_checked_at ? new Date(ep.last_checked_at).toLocaleString() : 'Never'}
                    </small>
                  </td>
                  <td>
                    <div className="actions" style={{ gap: '0.35rem' }}>
                      <button
                        type="button"
                        className="secondary btn-sm"
                        disabled={checkMutation.isPending}
                        onClick={() => checkMutation.mutate(ep.id)}
                      >
                        Check Now
                      </button>
                      {canManage && (
                        <button
                          type="button"
                          className="danger btn-sm"
                          disabled={deleteMutation.isPending}
                          onClick={() => deleteMutation.mutate(ep.id)}
                        >
                          Remove
                        </button>
                      )}
                    </div>
                  </td>
                </tr>
              );
            })}
            {!endpointsQuery.isLoading && rows.length === 0 && (
              <tr>
                <td colSpan={5}>
                  No HTTP/TCP endpoint checks yet. Add one above (for example{' '}
                  <code>http://localhost:8080</code> or port <code>8983</code>).
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </div>
    </div>
  );
}
