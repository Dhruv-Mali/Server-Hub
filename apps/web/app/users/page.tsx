'use client';
import { useEffect, useState } from 'react';
import { apiFetch } from '../../src/api';
import { useAuth } from '../../src/usePermission';

type RoleOption = { id: string; name: string };

type UserRow = {
  id: string;
  email: string;
  display_name: string;
  is_active: boolean;
  created_at?: string;
  roles: RoleOption[];
};

export default function UsersPage() {
  const { loading: authLoading, authenticated, user, hasPermission } = useAuth();
  const canRead = hasPermission('users.read');
  const isSuperAdmin = user?.roles ? user.roles.includes('Super Administrator') : true;
  const canWrite = hasPermission('users.write') && isSuperAdmin;
  const canReadRoles = hasPermission('roles.read');

  const [rows, setRows] = useState<UserRow[]>([]);
  const [roles, setRoles] = useState<RoleOption[]>([]);
  const [search, setSearch] = useState('');
  const [loading, setLoading] = useState(false);
  const [errorMsg, setErrorMsg] = useState('');
  const [notice, setNotice] = useState('');

  // Create user modal / form state
  const [showCreate, setShowCreate] = useState(false);
  const [newEmail, setNewEmail] = useState('');
  const [newName, setNewName] = useState('');
  const [newPassword, setNewPassword] = useState('');
  const [newRoleIds, setNewRoleIds] = useState<string[]>([]);
  const [saving, setSaving] = useState(false);

  // Edit user roles state
  const [editingUser, setEditingUser] = useState<UserRow | null>(null);
  const [editName, setEditName] = useState('');
  const [editRoleIds, setEditRoleIds] = useState<string[]>([]);

  async function loadUsers() {
    setLoading(true);
    setErrorMsg('');
    try {
      const data = await apiFetch<UserRow[]>(`/users?search=${encodeURIComponent(search.trim())}`);
      setRows(data);
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Failed to load users');
    } finally {
      setLoading(false);
    }
  }

  async function loadRoles() {
    if (!canReadRoles) return;
    try {
      const data = await apiFetch<RoleOption[]>('/roles');
      setRoles(data);
    } catch {
      // Optional when user lacks roles.read
    }
  }

  useEffect(() => {
    if (canRead) {
      void loadUsers();
      void loadRoles();
    }
  }, [canRead, canReadRoles]);

  async function handleCreate(e: React.FormEvent) {
    e.preventDefault();
    setSaving(true);
    setErrorMsg('');
    setNotice('');
    try {
      await apiFetch('/users', {
        method: 'POST',
        body: JSON.stringify({
          email: newEmail.trim(),
          displayName: newName.trim(),
          password: newPassword,
          roleIds: newRoleIds,
        }),
      });
      setNewEmail('');
      setNewName('');
      setNewPassword('');
      setNewRoleIds([]);
      setShowCreate(false);
      setNotice('User created successfully.');
      await loadUsers();
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Unable to create user');
    } finally {
      setSaving(false);
    }
  }

  async function toggleActive(user: UserRow) {
    setErrorMsg('');
    setNotice('');
    try {
      await apiFetch(`/users/${user.id}`, {
        method: 'PATCH',
        body: JSON.stringify({ isActive: !user.is_active }),
      });
      setNotice(`${user.email} marked ${!user.is_active ? 'active' : 'disabled'}.`);
      await loadUsers();
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Failed to update user');
    }
  }

  async function saveEdit(e: React.FormEvent) {
    e.preventDefault();
    if (!editingUser) return;
    setSaving(true);
    setErrorMsg('');
    setNotice('');
    try {
      await apiFetch(`/users/${editingUser.id}`, {
        method: 'PATCH',
        body: JSON.stringify({
          displayName: editName.trim(),
          roleIds: editRoleIds,
        }),
      });
      setNotice(`Updated user ${editingUser.email}.`);
      setEditingUser(null);
      await loadUsers();
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Failed to save user changes');
    } finally {
      setSaving(false);
    }
  }

  if (authLoading) {
    return <div className="loading-state">Checking permissions...</div>;
  }

  if (authenticated && !canRead) {
    return (
      <section>
        <h1>Users</h1>
        <div className="error-state">Permission required: users.read</div>
      </section>
    );
  }

  if (!authenticated) {
    return null;
  }

  return (
    <section>
      <div className="page-heading">
        <div>
          <h1>Users & Role Assignments</h1>
          <p>Manage tenant operator accounts, activation state, and RBAC roles.</p>
        </div>
        {canWrite && (
          <button onClick={() => setShowCreate((prev) => !prev)}>
            {showCreate ? 'Close form' : '+ Create user'}
          </button>
        )}
      </div>

      {notice && <div className="success-state">{notice}</div>}
      {errorMsg && <div className="error-state">{errorMsg}</div>}

      {showCreate && canWrite && (
        <form
          className="panel"
          style={{ marginTop: '1rem' }}
          onSubmit={(e) => void handleCreate(e)}
        >
          <h2 style={{ marginTop: 0 }}>Create Tenant User</h2>
          <div className="grid-2">
            <label>
              Email
              <input
                type="email"
                required
                placeholder="operator@serverhub.local"
                value={newEmail}
                onChange={(e) => setNewEmail(e.target.value)}
              />
            </label>
            <label>
              Display Name
              <input
                type="text"
                required
                placeholder="Jane Operator"
                value={newName}
                onChange={(e) => setNewName(e.target.value)}
              />
            </label>
            <label>
              Initial Password (min 12 chars)
              <input
                type="password"
                required
                minLength={12}
                value={newPassword}
                onChange={(e) => setNewPassword(e.target.value)}
              />
            </label>
          </div>
          {roles.length > 0 && (
            <div style={{ marginTop: '0.85rem' }}>
              <span className="muted" style={{ fontSize: '0.9rem' }}>
                Assign Roles{' '}
                <span>(select at least one role so the user has access to pages and actions)</span>
              </span>
              <div className="chip-row" style={{ marginTop: '0.45rem' }}>
                {roles.map((r) => {
                  const checked = newRoleIds.includes(r.id);
                  return (
                    <label
                      key={r.id}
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
                          setNewRoleIds((prev) =>
                            checked ? prev.filter((id) => id !== r.id) : [...prev, r.id],
                          )
                        }
                      />
                      {r.name}
                    </label>
                  );
                })}
              </div>
            </div>
          )}
          <div className="actions" style={{ marginTop: '1rem' }}>
            <button type="submit" disabled={saving}>
              {saving ? 'Creating...' : 'Create user'}
            </button>
            <button type="button" className="secondary" onClick={() => setShowCreate(false)}>
              Cancel
            </button>
          </div>
        </form>
      )}

      <div className="toolbar">
        <input
          aria-label="Search users"
          placeholder="Search email or display name..."
          value={search}
          onChange={(e) => setSearch(e.target.value)}
          onKeyDown={(e) => {
            if (e.key === 'Enter') void loadUsers();
          }}
        />
        <button className="secondary" onClick={() => void loadUsers()} disabled={loading}>
          {loading ? 'Loading...' : 'Search'}
        </button>
      </div>

      <div className="table-wrap">
        <table>
          <thead>
            <tr>
              <th>Email</th>
              <th>Name</th>
              <th>Status</th>
              <th>Roles</th>
              {canWrite && <th>Actions</th>}
            </tr>
          </thead>
          <tbody>
            {rows.length === 0 ? (
              <tr>
                <td colSpan={canWrite ? 5 : 4} className="empty-state">
                  {loading ? 'Loading users...' : 'No matching users found.'}
                </td>
              </tr>
            ) : (
              rows.map((u) => (
                <tr key={u.id}>
                  <td>{u.email}</td>
                  <td>{u.display_name}</td>
                  <td>
                    <span className={`badge ${u.is_active ? 'ok' : 'bad'}`}>
                      {u.is_active ? 'Active' : 'Disabled'}
                    </span>
                  </td>
                  <td>{u.roles.length ? u.roles.map((r) => r.name).join(', ') : 'None'}</td>
                  {canWrite && (
                    <td>
                      <div className="actions">
                        <button
                          className="secondary btn-sm"
                          onClick={() => {
                            setEditingUser(u);
                            setEditName(u.display_name);
                            setEditRoleIds(u.roles.map((r) => r.id));
                          }}
                        >
                          Edit
                        </button>
                        <button
                          className={u.is_active ? 'danger btn-sm' : 'secondary btn-sm'}
                          onClick={() => void toggleActive(u)}
                        >
                          {u.is_active ? 'Disable' : 'Enable'}
                        </button>
                      </div>
                    </td>
                  )}
                </tr>
              ))
            )}
          </tbody>
        </table>
      </div>

      {editingUser && (
        <div className="dialog-backdrop">
          <form className="dialog" onSubmit={(e) => void saveEdit(e)}>
            <div className="dialog-heading">
              <div>
                <h2>Edit User</h2>
                <small>{editingUser.email}</small>
              </div>
              <button
                type="button"
                className="icon-button"
                onClick={() => setEditingUser(null)}
                aria-label="Close dialog"
              >
                ×
              </button>
            </div>
            <label style={{ marginBottom: '0.85rem' }}>
              Display Name
              <input required value={editName} onChange={(e) => setEditName(e.target.value)} />
            </label>
            {roles.length > 0 && (
              <div>
                <span className="muted" style={{ fontSize: '0.9rem' }}>
                  Assigned Roles
                </span>
                <div className="chip-row" style={{ marginTop: '0.5rem' }}>
                  {roles.map((r) => {
                    const checked = editRoleIds.includes(r.id);
                    return (
                      <label
                        key={r.id}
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
                            setEditRoleIds((prev) =>
                              checked ? prev.filter((id) => id !== r.id) : [...prev, r.id],
                            )
                          }
                        />
                        {r.name}
                      </label>
                    );
                  })}
                </div>
              </div>
            )}
            <div className="dialog-actions">
              <button type="button" className="secondary" onClick={() => setEditingUser(null)}>
                Cancel
              </button>
              <button type="submit" disabled={saving}>
                {saving ? 'Saving...' : 'Save changes'}
              </button>
            </div>
          </form>
        </div>
      )}
    </section>
  );
}
