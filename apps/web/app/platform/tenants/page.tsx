'use client';
import { useMutation, useQuery } from '@tanstack/react-query';
import { useState } from 'react';
import { apiFetch } from '../../../src/api';

interface TenantListRow {
  id: string;
  name: string;
  slug: string;
  status: 'active' | 'suspended' | 'archived';
  timezone: string | null;
  max_servers: number | null;
  retention_days: number | null;
  user_count: number;
  server_count: number;
  created_at: string;
}

export default function PlatformTenantsPage() {
  const [name, setName] = useState('');
  const [slug, setSlug] = useState('');
  const [adminEmail, setAdminEmail] = useState('');
  const [adminDisplayName, setAdminDisplayName] = useState('Tenant Admin');
  const [adminPassword, setAdminPassword] = useState('');
  const [maxServers, setMaxServers] = useState('500');
  const [retentionDays, setRetentionDays] = useState('90');
  const [notice, setNotice] = useState('');
  const [errorMsg, setErrorMsg] = useState('');

  const tenantsQuery = useQuery({
    queryKey: ['platform-tenants'],
    queryFn: () => apiFetch<TenantListRow[]>('/platform/tenants'),
  });

  const createTenantMutation = useMutation({
    mutationFn: () =>
      apiFetch<{ tenant: TenantListRow; adminUser: { email: string } }>('/platform/tenants', {
        method: 'POST',
        body: JSON.stringify({
          name: name.trim(),
          slug: slug.trim().toLowerCase(),
          adminEmail: adminEmail.trim(),
          adminDisplayName: adminDisplayName.trim(),
          adminPassword,
          maxServers: Number(maxServers) || 500,
          retentionDays: Number(retentionDays) || 90,
        }),
      }),
    onSuccess: (res) => {
      setErrorMsg('');
      setNotice(
        `Created tenant "${res.tenant.name}" (${res.tenant.slug}) with initial Super Administrator ${res.adminUser.email}.`,
      );
      setName('');
      setSlug('');
      setAdminEmail('');
      setAdminPassword('');
      void tenantsQuery.refetch();
    },
    onError: (err: Error) => setErrorMsg(err.message),
  });

  const updateStatusMutation = useMutation({
    mutationFn: ({ id, status }: { id: string; status: 'active' | 'suspended' | 'archived' }) =>
      apiFetch(`/platform/tenants/${id}`, {
        method: 'PATCH',
        body: JSON.stringify({ status }),
      }),
    onSuccess: () => {
      setNotice('Updated tenant status.');
      void tenantsQuery.refetch();
    },
    onError: (err: Error) => setErrorMsg(err.message),
  });

  return (
    <section>
      <div className="page-heading">
        <div>
          <h1>Platform Administration — Tenants</h1>
          <p>
            Create and manage isolated multi-tenant organizations, provisioned RBAC roles, initial
            administrators, quotas, and tenant lifecycle states.
          </p>
        </div>
      </div>

      {notice && <div className="success-state">{notice}</div>}
      {errorMsg && <div className="error-state">{errorMsg}</div>}
      {tenantsQuery.isError && (
        <div className="error-state" style={{ marginBottom: 14 }}>
          {(tenantsQuery.error as Error).message}
        </div>
      )}

      <div className="panel" style={{ marginBottom: 16 }}>
        <h2 style={{ marginTop: 0 }}>Create New Tenant</h2>
        <div className="grid-2" style={{ gap: 12 }}>
          <div>
            <label>Tenant Name</label>
            <input
              value={name}
              onChange={(e) => setName(e.target.value)}
              placeholder="e.g. Acme Corp"
            />
          </div>
          <div>
            <label>Tenant Slug</label>
            <input
              value={slug}
              onChange={(e) => setSlug(e.target.value)}
              placeholder="e.g. acme-corp"
            />
          </div>
          <div>
            <label>Initial Admin Email</label>
            <input
              type="email"
              value={adminEmail}
              onChange={(e) => setAdminEmail(e.target.value)}
              placeholder="admin@acme.com"
            />
          </div>
          <div>
            <label>Initial Admin Display Name</label>
            <input value={adminDisplayName} onChange={(e) => setAdminDisplayName(e.target.value)} />
          </div>
          <div>
            <label>Initial Admin Password (min 10 chars)</label>
            <input
              type="password"
              value={adminPassword}
              onChange={(e) => setAdminPassword(e.target.value)}
            />
          </div>
          <div style={{ display: 'flex', gap: 10 }}>
            <div style={{ flex: 1 }}>
              <label>Max Servers</label>
              <input
                type="number"
                value={maxServers}
                onChange={(e) => setMaxServers(e.target.value)}
              />
            </div>
            <div style={{ flex: 1 }}>
              <label>Retention (days)</label>
              <input
                type="number"
                value={retentionDays}
                onChange={(e) => setRetentionDays(e.target.value)}
              />
            </div>
          </div>
        </div>
        <div style={{ marginTop: 14 }}>
          <button
            disabled={createTenantMutation.isPending}
            onClick={() => createTenantMutation.mutate()}
          >
            {createTenantMutation.isPending ? 'Provisioning...' : 'Create Tenant'}
          </button>
        </div>
      </div>

      <div className="panel">
        <h2 style={{ marginTop: 0 }}>Registered Tenants ({(tenantsQuery.data ?? []).length})</h2>
        <table>
          <thead>
            <tr>
              <th>Name</th>
              <th>Slug</th>
              <th>Users</th>
              <th>Servers (Quota)</th>
              <th>Status</th>
              <th>Created</th>
              <th>Lifecycle</th>
            </tr>
          </thead>
          <tbody>
            {(tenantsQuery.data ?? []).map((t) => (
              <tr key={t.id}>
                <td>
                  <strong>{t.name}</strong>
                </td>
                <td>
                  <code>{t.slug}</code>
                </td>
                <td>{t.user_count}</td>
                <td>
                  {t.server_count} / {t.max_servers ?? '∞'}
                </td>
                <td>{t.status}</td>
                <td>{new Date(t.created_at).toLocaleDateString()}</td>
                <td>
                  <div className="actions">
                    {t.status !== 'active' && (
                      <button
                        className="secondary"
                        onClick={() => updateStatusMutation.mutate({ id: t.id, status: 'active' })}
                      >
                        Activate
                      </button>
                    )}
                    {t.status === 'active' && (
                      <button
                        className="secondary"
                        onClick={() =>
                          updateStatusMutation.mutate({ id: t.id, status: 'suspended' })
                        }
                      >
                        Suspend
                      </button>
                    )}
                  </div>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </section>
  );
}
