'use client';
import { useMutation, useQuery } from '@tanstack/react-query';
import { useEffect, useState } from 'react';
import { apiFetch } from '../../src/api';
import { usePermission } from '../../src/usePermission';

interface TenantSettingsResponse {
  id: string;
  name: string;
  slug: string;
  status: string;
  display_name: string | null;
  timezone: string;
  enforce_2fa: boolean;
  retention_days: number;
  max_servers: number;
  allowed_ssh_auth_modes: string[];
  updated_at: string | null;
}

export default function TenantSettingsPage() {
  const canRead = usePermission()('servers.read');
  const canManageTenant = usePermission()('tenant.manage');

  const [name, setName] = useState('');
  const [displayName, setDisplayName] = useState('');
  const [timezone, setTimezone] = useState('UTC');
  const [enforce2fa, setEnforce2fa] = useState(false);
  const [retentionDays, setRetentionDays] = useState('90');
  const [maxServers, setMaxServers] = useState('1000');
  const [allowSshKey, setAllowSshKey] = useState(true);
  const [allowPassword, setAllowPassword] = useState(true);
  const [notice, setNotice] = useState('');
  const [errorMsg, setErrorMsg] = useState('');

  const settingsQuery = useQuery({
    queryKey: ['tenant-settings'],
    enabled: canRead,
    queryFn: () => apiFetch<TenantSettingsResponse>('/tenant/settings'),
  });

  useEffect(() => {
    const d = settingsQuery.data;
    if (!d) return;
    setName(d.name ?? '');
    setDisplayName(d.display_name ?? d.name ?? '');
    setTimezone(d.timezone ?? 'UTC');
    setEnforce2fa(Boolean(d.enforce_2fa));
    setRetentionDays(String(d.retention_days ?? 90));
    setMaxServers(String(d.max_servers ?? 1000));
    const modes = d.allowed_ssh_auth_modes ?? ['ssh_key', 'password'];
    setAllowSshKey(modes.includes('ssh_key'));
    setAllowPassword(modes.includes('password'));
  }, [settingsQuery.data]);

  const saveMutation = useMutation({
    mutationFn: () => {
      const allowedSshAuthModes: Array<'ssh_key' | 'password'> = [];
      if (allowSshKey) allowedSshAuthModes.push('ssh_key');
      if (allowPassword) allowedSshAuthModes.push('password');
      return apiFetch('/tenant/settings', {
        method: 'PATCH',
        body: JSON.stringify({
          name: name.trim(),
          displayName: displayName.trim(),
          timezone: timezone.trim(),
          enforce2fa,
          retentionDays: Number(retentionDays) || 90,
          maxServers: Number(maxServers) || 1000,
          allowedSshAuthModes,
        }),
      });
    },
    onSuccess: () => {
      setErrorMsg('');
      setNotice('Tenant settings saved cleanly.');
      void settingsQuery.refetch();
    },
    onError: (err: Error) => setErrorMsg(err.message),
  });

  if (!canRead) {
    return (
      <section>
        <h1>Tenant Settings</h1>
        <div className="error-state">You lack permission to view tenant settings.</div>
      </section>
    );
  }

  return (
    <section>
      <div className="page-heading">
        <div>
          <h1>Tenant Settings & Quotas</h1>
          <p>
            Configure organization-wide authentication policies, retention windows, server limits,
            and SSH defaults for your isolated tenant workspace.
          </p>
        </div>
      </div>

      {notice && <div className="success-state">{notice}</div>}
      {errorMsg && <div className="error-state">{errorMsg}</div>}

      {settingsQuery.data && (
        <div className="panel">
          <p className="muted" style={{ marginTop: 0 }}>
            Tenant ID: <code>{settingsQuery.data.id}</code> | Slug:{' '}
            <code>{settingsQuery.data.slug}</code> | Status:{' '}
            <strong>{settingsQuery.data.status}</strong>
          </p>

          <div className="grid-2" style={{ gap: 12 }}>
            <div>
              <label>Tenant Organization Name</label>
              <input
                disabled={!canManageTenant}
                value={name}
                onChange={(e) => setName(e.target.value)}
              />
            </div>
            <div>
              <label>Workspace Display Name</label>
              <input
                disabled={!canManageTenant}
                value={displayName}
                onChange={(e) => setDisplayName(e.target.value)}
              />
            </div>
            <div>
              <label>Default Timezone</label>
              <input
                disabled={!canManageTenant}
                value={timezone}
                onChange={(e) => setTimezone(e.target.value)}
              />
            </div>
            <div style={{ display: 'flex', gap: 10 }}>
              <div style={{ flex: 1 }}>
                <label>Audit Retention (days)</label>
                <input
                  type="number"
                  min={7}
                  max={3650}
                  disabled={!canManageTenant}
                  value={retentionDays}
                  onChange={(e) => setRetentionDays(e.target.value)}
                />
              </div>
              <div style={{ flex: 1 }}>
                <label>Max Servers Quota</label>
                <input
                  type="number"
                  min={1}
                  max={100000}
                  disabled={!canManageTenant}
                  value={maxServers}
                  onChange={(e) => setMaxServers(e.target.value)}
                />
              </div>
            </div>
          </div>

          <div style={{ marginTop: 12, display: 'grid', gap: 8 }}>
            <label style={{ display: 'inline-flex', alignItems: 'center', gap: 8 }}>
              <input
                type="checkbox"
                disabled={!canManageTenant}
                checked={enforce2fa}
                onChange={(e) => setEnforce2fa(e.target.checked)}
              />
              Enforce Two-Factor Authentication for all tenant users
            </label>
            <div style={{ display: 'flex', gap: 16 }}>
              <label style={{ display: 'inline-flex', alignItems: 'center', gap: 6 }}>
                <input
                  type="checkbox"
                  disabled={!canManageTenant}
                  checked={allowSshKey}
                  onChange={(e) => setAllowSshKey(e.target.checked)}
                />
                Allow SSH Key credentials
              </label>
              <label style={{ display: 'inline-flex', alignItems: 'center', gap: 6 }}>
                <input
                  type="checkbox"
                  disabled={!canManageTenant}
                  checked={allowPassword}
                  onChange={(e) => setAllowPassword(e.target.checked)}
                />
                Allow Password SSH credentials
              </label>
            </div>
          </div>

          {canManageTenant && (
            <div style={{ marginTop: 14 }}>
              <button disabled={saveMutation.isPending} onClick={() => saveMutation.mutate()}>
                {saveMutation.isPending ? 'Saving...' : 'Save Tenant Settings'}
              </button>
            </div>
          )}
        </div>
      )}
    </section>
  );
}
