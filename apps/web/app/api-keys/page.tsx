'use client';
import { useMutation, useQuery } from '@tanstack/react-query';
import { useState } from 'react';
import { API_BASE_URL, apiFetch } from '../../src/api';
import { usePermission } from '../../src/usePermission';

interface ApiKeyRow {
  id: string;
  name: string;
  key_prefix: string;
  scopes: string[];
  ip_allowlist: string[];
  expires_at: string | null;
  last_used_at: string | null;
  last_used_ip: string | null;
  revoked_at: string | null;
  created_at: string;
}

export default function ApiKeysPage() {
  const canManageKeys = usePermission()('servers.admin');

  const [name, setName] = useState('');
  const [selectedScopes, setSelectedScopes] = useState<string[]>(['servers.read']);
  const [ipAllowlistCsv, setIpAllowlistCsv] = useState('');
  const [expiresInDays, setExpiresInDays] = useState('90');
  const [revealedKey, setRevealedKey] = useState<string | null>(null);
  const [notice, setNotice] = useState('');
  const [errorMsg, setErrorMsg] = useState('');

  const keysQuery = useQuery({
    queryKey: ['api-keys'],
    enabled: canManageKeys,
    queryFn: () => apiFetch<{ availableScopes: string[]; keys: ApiKeyRow[] }>('/api-keys'),
  });

  const createMutation = useMutation({
    mutationFn: () =>
      apiFetch<{ apiKey: ApiKeyRow; plaintextKey: string }>('/api-keys', {
        method: 'POST',
        body: JSON.stringify({
          name: name.trim(),
          scopes: selectedScopes,
          ipAllowlist: ipAllowlistCsv
            .split(/[,\s]+/)
            .map((s) => s.trim())
            .filter(Boolean),
          expiresInDays: expiresInDays.trim() ? Number(expiresInDays) : undefined,
        }),
      }),
    onSuccess: (res) => {
      setErrorMsg('');
      setName('');
      setRevealedKey(res.plaintextKey);
      setNotice(`Created API key "${res.apiKey.name}". Copy it now — it will not be shown again.`);
      void keysQuery.refetch();
    },
    onError: (err: Error) => setErrorMsg(err.message),
  });

  const revokeMutation = useMutation({
    mutationFn: (id: string) =>
      apiFetch(`/api-keys/${id}/revoke`, { method: 'POST', body: JSON.stringify({}) }),
    onSuccess: () => {
      setErrorMsg('');
      setNotice('API key revoked immediately.');
      void keysQuery.refetch();
    },
    onError: (err: Error) => setErrorMsg(err.message),
  });

  const deleteMutation = useMutation({
    mutationFn: (id: string) => apiFetch(`/api-keys/${id}`, { method: 'DELETE' }),
    onSuccess: () => {
      setNotice('API key deleted.');
      void keysQuery.refetch();
    },
    onError: (err: Error) => setErrorMsg(err.message),
  });

  if (!canManageKeys) {
    return (
      <section>
        <h1>Scoped API Keys & OpenAPI Docs</h1>
        <div className="error-state">
          You lack the <code>servers.admin</code> permission required to manage scoped API keys.
        </div>
      </section>
    );
  }

  const availableScopes = keysQuery.data?.availableScopes ?? [];
  const keys = keysQuery.data?.keys ?? [];

  function toggleScope(scope: string) {
    setSelectedScopes((prev) =>
      prev.includes(scope) ? prev.filter((s) => s !== scope) : [...prev, scope],
    );
  }

  return (
    <section>
      <div className="page-heading">
        <div>
          <h1>Scoped API Keys & OpenAPI Docs</h1>
          <p>
            Issue least-privilege API keys stored as SHA-256 hashes only, with scopes, CIDR IP
            allowlists, expiry, last-used tracking, and instant revocation.
          </p>
        </div>
        <div className="actions">
          <a
            href={`${API_BASE_URL}/docs`}
            target="_blank"
            rel="noreferrer"
            className="secondary"
            style={{
              display: 'inline-flex',
              alignItems: 'center',
              borderRadius: 8,
              padding: '0.65rem 0.9rem',
              textDecoration: 'none',
            }}
          >
            Interactive API Docs ↗
          </a>
          <a
            href={`${API_BASE_URL}/openapi.json`}
            target="_blank"
            rel="noreferrer"
            className="secondary"
            style={{
              display: 'inline-flex',
              alignItems: 'center',
              borderRadius: 8,
              padding: '0.65rem 0.9rem',
              textDecoration: 'none',
            }}
          >
            openapi.json ↗
          </a>
        </div>
      </div>

      {notice && <div className="success-state">{notice}</div>}
      {errorMsg && <div className="error-state">{errorMsg}</div>}

      {revealedKey && (
        <div
          className="warning-state"
          style={{
            marginBottom: 16,
            color: 'var(--text)',
          }}
        >
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
            <strong>One-Time API Key Secret (shown once)</strong>
            <button className="secondary" onClick={() => setRevealedKey(null)}>
              Dismiss
            </button>
          </div>
          <p className="muted" style={{ margin: '6px 0' }}>
            Send via header <code>X-API-Key</code> or <code>Authorization: Bearer ...</code>. Only a
            hash is persisted on the server.
          </p>
          <div style={{ display: 'flex', gap: 8, alignItems: 'center' }}>
            <code
              style={{
                flex: 1,
                padding: 10,
                background: '#0f172a',
                color: '#f8fafc',
                borderRadius: 6,
                wordBreak: 'break-all',
              }}
            >
              {revealedKey}
            </code>
            <button
              type="button"
              onClick={() => void globalThis.navigator?.clipboard?.writeText(revealedKey)}
            >
              Copy
            </button>
          </div>
        </div>
      )}

      <div className="panel" style={{ marginBottom: 16 }}>
        <h2 style={{ marginTop: 0 }}>Create Scoped API Key</h2>
        <div className="grid-2" style={{ gap: 12 }}>
          <div>
            <label>Key Name</label>
            <input
              value={name}
              onChange={(e) => setName(e.target.value)}
              placeholder="e.g. CI Security Reporter"
            />
          </div>
          <div style={{ display: 'flex', gap: 10 }}>
            <div style={{ flex: 1 }}>
              <label>IP Allowlist (comma-separated IPs or CIDRs, optional)</label>
              <input
                value={ipAllowlistCsv}
                onChange={(e) => setIpAllowlistCsv(e.target.value)}
                placeholder="e.g. 10.0.0.0/8, 192.168.1.50"
              />
            </div>
            <div style={{ width: 130 }}>
              <label>Expires (days)</label>
              <input
                type="number"
                min={1}
                max={3650}
                value={expiresInDays}
                onChange={(e) => setExpiresInDays(e.target.value)}
              />
            </div>
          </div>
        </div>

        <div style={{ marginTop: 12 }}>
          <strong>Permission Scopes ({selectedScopes.length} selected)</strong>
          <div style={{ display: 'flex', flexWrap: 'wrap', gap: 8, marginTop: 8 }}>
            {availableScopes.map((sc) => (
              <label
                key={sc}
                style={{
                  display: 'inline-flex',
                  alignItems: 'center',
                  gap: 6,
                  padding: '0.3rem 0.6rem',
                  borderRadius: 6,
                  border: '1px solid var(--border)',
                  cursor: 'pointer',
                  background: selectedScopes.includes(sc) ? 'var(--bg-subtle)' : 'transparent',
                }}
              >
                <input
                  type="checkbox"
                  checked={selectedScopes.includes(sc)}
                  onChange={() => toggleScope(sc)}
                />
                <code>{sc}</code>
              </label>
            ))}
          </div>
        </div>

        <div style={{ marginTop: 14 }}>
          <button
            disabled={!name.trim() || selectedScopes.length === 0 || createMutation.isPending}
            onClick={() => createMutation.mutate()}
          >
            {createMutation.isPending ? 'Creating...' : 'Issue API Key'}
          </button>
        </div>
      </div>

      <div className="panel">
        <h2 style={{ marginTop: 0 }}>Issued API Keys ({keys.length})</h2>
        <table>
          <thead>
            <tr>
              <th>Name</th>
              <th>Prefix</th>
              <th>Scopes</th>
              <th>IP Allowlist</th>
              <th>Last Used</th>
              <th>Expires</th>
              <th>Status</th>
              <th>Actions</th>
            </tr>
          </thead>
          <tbody>
            {keys.map((k) => {
              const expired = Boolean(
                k.expires_at && new Date(k.expires_at).getTime() <= Date.now(),
              );
              const status = k.revoked_at ? 'Revoked' : expired ? 'Expired' : 'Active';
              return (
                <tr key={k.id}>
                  <td>
                    <strong>{k.name}</strong>
                  </td>
                  <td>
                    <code>{k.key_prefix}...</code>
                  </td>
                  <td>
                    <code>{k.scopes.join(', ')}</code>
                  </td>
                  <td>
                    {k.ip_allowlist.length > 0 ? (
                      <code>{k.ip_allowlist.join(', ')}</code>
                    ) : (
                      <span className="muted">Any</span>
                    )}
                  </td>
                  <td>
                    {k.last_used_at ? (
                      <>
                        {new Date(k.last_used_at).toLocaleString()}
                        {k.last_used_ip && (
                          <div className="muted" style={{ fontSize: 12 }}>
                            {k.last_used_ip}
                          </div>
                        )}
                      </>
                    ) : (
                      <span className="muted">Never</span>
                    )}
                  </td>
                  <td>{k.expires_at ? new Date(k.expires_at).toLocaleDateString() : 'Never'}</td>
                  <td>{status}</td>
                  <td>
                    <div className="actions">
                      {!k.revoked_at && (
                        <button className="secondary" onClick={() => revokeMutation.mutate(k.id)}>
                          Revoke
                        </button>
                      )}
                      <button className="secondary" onClick={() => deleteMutation.mutate(k.id)}>
                        Delete
                      </button>
                    </div>
                  </td>
                </tr>
              );
            })}
            {keys.length === 0 && (
              <tr>
                <td colSpan={8} className="muted">
                  No API keys created yet.
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </div>
    </section>
  );
}
