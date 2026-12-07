'use client';
import { useEffect, useState } from 'react';
import { API_BASE_URL, apiFetch } from '../../src/api';
import { formatTimestamp } from '../../src/format';
import { useAuth } from '../../src/usePermission';

type AuditRow = {
  id: string;
  action: string;
  resource_type: string;
  actor_id: string | null;
  created_at: string;
  entry_hash: string | null;
};

type VerifyResponse = {
  valid?: boolean;
  checked?: number;
  brokenAtSequence?: number | null;
  [key: string]: unknown;
};

export default function AuditLogsPage() {
  const { loading: authLoading, authenticated, hasPermission } = useAuth();
  const canRead = hasPermission('audit.read');

  const [rows, setRows] = useState<AuditRow[]>([]);
  const [search, setSearch] = useState('');
  const [loading, setLoading] = useState(false);
  const [errorMsg, setErrorMsg] = useState('');
  const [verification, setVerification] = useState<VerifyResponse | null>(null);

  async function load() {
    setLoading(true);
    setErrorMsg('');
    try {
      const data = await apiFetch<AuditRow[]>(
        `/audit-logs?search=${encodeURIComponent(search.trim())}`,
      );
      setRows(data);
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Failed to load audit logs');
    } finally {
      setLoading(false);
    }
  }

  async function verify() {
    setErrorMsg('');
    try {
      const res = await apiFetch<VerifyResponse>('/audit-logs/verify');
      setVerification(res);
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Failed to verify hash chain');
    }
  }

  async function exportLogs() {
    setErrorMsg('');
    try {
      const r = await fetch(
        `${API_BASE_URL}/audit-logs?search=${encodeURIComponent(search.trim())}&export=csv`,
        { credentials: 'include' },
      );
      if (!r.ok) {
        const body = (await r.json().catch(() => ({}))) as { error?: string };
        throw new Error(body.error ?? 'Failed to export CSV');
      }
      const blob = await r.blob();
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = 'audit-logs.csv';
      a.click();
      URL.revokeObjectURL(url);
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Export failed');
    }
  }

  useEffect(() => {
    if (canRead) void load();
  }, [canRead]);

  if (authLoading) return <div className="loading-state">Checking permissions...</div>;
  if (!authenticated) return null;
  if (!canRead) {
    return (
      <section>
        <h1>Audit Logs</h1>
        <div className="error-state">Permission required: audit.read</div>
      </section>
    );
  }

  return (
    <section>
      <div className="page-heading">
        <div>
          <h1>Immutable Audit Logs</h1>
          <p>Review tamper-evident hash-chained activity across all tenant operations.</p>
        </div>
        <div className="actions">
          <button className="secondary" onClick={() => void verify()}>
            Verify hash chain
          </button>
          <button onClick={() => void exportLogs()}>Export CSV</button>
        </div>
      </div>

      {errorMsg && <div className="error-state">{errorMsg}</div>}
      {verification && (
        <div
          className={verification.valid === false ? 'error-state' : 'success-state'}
          style={{ marginBottom: '0.85rem' }}
        >
          <strong>
            {verification.valid === false
              ? 'Audit chain verification failed'
              : 'Audit hash chain verified cleanly'}
          </strong>
          <pre style={{ margin: '0.4rem 0 0', fontSize: '0.82rem', overflowX: 'auto' }}>
            {JSON.stringify(verification, null, 2)}
          </pre>
        </div>
      )}

      <div className="toolbar">
        <input
          aria-label="Search audit logs"
          placeholder="Filter by action or resource..."
          value={search}
          onChange={(e) => setSearch(e.target.value)}
          onKeyDown={(e) => {
            if (e.key === 'Enter') void load();
          }}
        />
        <button className="secondary" onClick={() => void load()} disabled={loading}>
          {loading ? 'Filtering...' : 'Filter'}
        </button>
      </div>

      <div className="table-wrap">
        <table>
          <thead>
            <tr>
              <th>Time</th>
              <th>Action</th>
              <th>Resource</th>
              <th>Actor</th>
              <th>Entry Hash</th>
            </tr>
          </thead>
          <tbody>
            {rows.length === 0 ? (
              <tr>
                <td colSpan={5} className="empty-state">
                  {loading ? 'Loading audit entries...' : 'No audit log entries matched.'}
                </td>
              </tr>
            ) : (
              rows.map((r) => (
                <tr key={r.id}>
                  <td>{formatTimestamp(r.created_at)}</td>
                  <td>
                    <code>{r.action}</code>
                  </td>
                  <td>{r.resource_type}</td>
                  <td>{r.actor_id ?? 'system'}</td>
                  <td>
                    <code>{r.entry_hash ? `${r.entry_hash.slice(0, 14)}…` : '-'}</code>
                  </td>
                </tr>
              ))
            )}
          </tbody>
        </table>
      </div>
    </section>
  );
}
