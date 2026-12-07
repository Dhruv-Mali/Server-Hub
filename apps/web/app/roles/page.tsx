'use client';
import { PERMISSIONS, type Permission } from '@serverhub/shared';
import { useEffect, useState } from 'react';
import { apiFetch } from '../../src/api';
import { useAuth } from '../../src/usePermission';

type RoleRow = { id: string; name: string; is_system: boolean; permissions: string[] };

export default function RolesPage() {
  const { loading: authLoading, authenticated, hasPermission } = useAuth();
  const canRead = hasPermission('roles.read');
  const canWrite = hasPermission('roles.write');

  const [roles, setRoles] = useState<RoleRow[]>([]);
  const [loading, setLoading] = useState(false);
  const [saving, setSaving] = useState(false);
  const [errorMsg, setErrorMsg] = useState('');
  const [notice, setNotice] = useState('');

  // Create form state
  const [showCreate, setShowCreate] = useState(false);
  const [roleName, setRoleName] = useState('');
  const [selectedPerms, setSelectedPerms] = useState<string[]>(['servers.read']);

  // Edit role modal state
  const [editingRole, setEditingRole] = useState<RoleRow | null>(null);
  const [editName, setEditName] = useState('');
  const [editPerms, setEditPerms] = useState<string[]>([]);

  async function load() {
    setLoading(true);
    setErrorMsg('');
    try {
      const data = await apiFetch<RoleRow[]>('/roles');
      setRoles(data);
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Failed to load roles');
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    if (canRead) void load();
  }, [canRead]);

  async function handleCreate(e: React.FormEvent) {
    e.preventDefault();
    setSaving(true);
    setErrorMsg('');
    setNotice('');
    try {
      await apiFetch('/roles', {
        method: 'POST',
        body: JSON.stringify({
          name: roleName.trim(),
          permissionNames: selectedPerms,
        }),
      });
      setRoleName('');
      setSelectedPerms(['servers.read']);
      setShowCreate(false);
      setNotice('Custom role created.');
      await load();
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Failed to create role');
    } finally {
      setSaving(false);
    }
  }

  async function handleSaveEdit(e: React.FormEvent) {
    e.preventDefault();
    if (!editingRole) return;
    setSaving(true);
    setErrorMsg('');
    setNotice('');
    try {
      await apiFetch(`/roles/${editingRole.id}`, {
        method: 'PATCH',
        body: JSON.stringify({
          name: editName.trim(),
          permissionNames: editPerms,
        }),
      });
      setNotice(`Updated permissions for ${editName.trim()}.`);
      setEditingRole(null);
      await load();
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Failed to update role');
    } finally {
      setSaving(false);
    }
  }

  if (authLoading) return <div className="loading-state">Checking permissions...</div>;
  if (!authenticated) return null;
  if (!canRead) {
    return (
      <section>
        <h1>Roles & Permissions</h1>
        <div className="error-state">Permission required: roles.read</div>
      </section>
    );
  }

  return (
    <section>
      <div className="page-heading" style={{ marginBottom: '1rem' }}>
        <div>
          <h1>Roles & RBAC Matrix</h1>
          <p>Inspect built-in system roles and tailor custom permission bundles for your tenant.</p>
        </div>
        {canWrite && (
          <button onClick={() => setShowCreate((prev) => !prev)}>
            {showCreate ? 'Close form' : '+ Create custom role'}
          </button>
        )}
      </div>

      {notice && <div className="success-state">{notice}</div>}
      {errorMsg && <div className="error-state">{errorMsg}</div>}

      {showCreate && canWrite && (
        <form
          className="panel"
          style={{ marginBottom: '1rem' }}
          onSubmit={(e) => void handleCreate(e)}
        >
          <h2 style={{ marginTop: 0 }}>Create Custom Role</h2>
          <label style={{ maxWidth: 380, marginBottom: '0.85rem' }}>
            Role Name
            <input
              required
              placeholder="e.g. Security Auditor"
              value={roleName}
              onChange={(e) => setRoleName(e.target.value)}
            />
          </label>
          <div className="chip-row">
            {PERMISSIONS.map((perm: Permission) => {
              const checked = selectedPerms.includes(perm);
              return (
                <label
                  key={perm}
                  style={{
                    display: 'inline-flex',
                    alignItems: 'center',
                    gap: 6,
                    padding: '4px 10px',
                    border: '1px solid var(--border)',
                    borderRadius: 8,
                    cursor: 'pointer',
                  }}
                >
                  <input
                    type="checkbox"
                    checked={checked}
                    onChange={() =>
                      setSelectedPerms((prev) =>
                        checked ? prev.filter((p) => p !== perm) : [...prev, perm],
                      )
                    }
                  />
                  <code>{perm}</code>
                </label>
              );
            })}
          </div>
          <div className="actions" style={{ marginTop: '1rem' }}>
            <button type="submit" disabled={saving}>
              {saving ? 'Creating...' : 'Create role'}
            </button>
            <button type="button" className="secondary" onClick={() => setShowCreate(false)}>
              Cancel
            </button>
          </div>
        </form>
      )}

      <div className="grid">
        {loading && roles.length === 0 ? (
          <div className="panel loading-state">Loading roles...</div>
        ) : (
          roles.map((role) => (
            <article key={role.id} className="panel">
              <div
                style={{
                  display: 'flex',
                  justifyContent: 'space-between',
                  alignItems: 'center',
                  gap: 8,
                  marginBottom: '0.6rem',
                }}
              >
                <h2 style={{ margin: 0, fontSize: '1.08rem' }}>{role.name}</h2>
                <span className="badge">{role.is_system ? 'System' : 'Custom'}</span>
              </div>
              <div className="chip-row" style={{ marginBottom: '0.85rem' }}>
                {role.permissions.length === 0 ? (
                  <span className="muted">No permissions assigned</span>
                ) : (
                  role.permissions.map((perm) => (
                    <span key={perm} className="org-chip">
                      <code>{perm}</code>
                    </span>
                  ))
                )}
              </div>
              {canWrite && !role.is_system && (
                <button
                  className="secondary btn-sm"
                  onClick={() => {
                    setEditingRole(role);
                    setEditName(role.name);
                    setEditPerms(role.permissions);
                  }}
                >
                  Edit permissions
                </button>
              )}
            </article>
          ))
        )}
      </div>

      {editingRole && (
        <div className="dialog-backdrop">
          <form className="dialog" onSubmit={(e) => void handleSaveEdit(e)}>
            <div className="dialog-heading">
              <div>
                <h2>Edit Role</h2>
                <small>{editingRole.name}</small>
              </div>
              <button
                type="button"
                className="icon-button"
                onClick={() => setEditingRole(null)}
                aria-label="Close dialog"
              >
                ×
              </button>
            </div>
            <label style={{ marginBottom: '0.85rem' }}>
              Role Name
              <input required value={editName} onChange={(e) => setEditName(e.target.value)} />
            </label>
            <div className="chip-row" style={{ maxHeight: 280, overflowY: 'auto' }}>
              {PERMISSIONS.map((perm: Permission) => {
                const checked = editPerms.includes(perm);
                return (
                  <label
                    key={perm}
                    style={{
                      display: 'inline-flex',
                      alignItems: 'center',
                      gap: 6,
                      padding: '4px 10px',
                      border: '1px solid var(--border)',
                      borderRadius: 8,
                      cursor: 'pointer',
                    }}
                  >
                    <input
                      type="checkbox"
                      checked={checked}
                      onChange={() =>
                        setEditPerms((prev) =>
                          checked ? prev.filter((p) => p !== perm) : [...prev, perm],
                        )
                      }
                    />
                    <code>{perm}</code>
                  </label>
                );
              })}
            </div>
            <div className="dialog-actions">
              <button type="button" className="secondary" onClick={() => setEditingRole(null)}>
                Cancel
              </button>
              <button type="submit" disabled={saving}>
                {saving ? 'Saving...' : 'Save role'}
              </button>
            </div>
          </form>
        </div>
      )}
    </section>
  );
}
