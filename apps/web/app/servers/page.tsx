'use client';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import Link from 'next/link';
import { useRouter } from 'next/navigation';
import { useEffect, useMemo, useState, type DragEvent } from 'react';
import { ServerImportDialog } from '../../components/server-import-dialog';
import { apiFetch } from '../../src/api';
import { isInteractiveClickTarget } from '../../src/dom';
import { usePermission } from '../../src/usePermission';

type GroupItem = {
  id: string;
  name: string;
  kind: 'group' | 'project' | 'category';
  parent_id?: string | null;
  server_count?: number;
};

type TagItem = {
  id: string;
  name: string;
  color: string;
  is_system?: boolean;
  server_count?: number;
};

type ServerRow = {
  id: string;
  name: string;
  hostname: string;
  port: number;
  status: 'unknown' | 'online' | 'offline' | 'maintenance';
  project?: string | null;
  environment?: string | null;
  category?: string | null;
  groups?: GroupItem[];
  tags?: TagItem[];
  detected_os: string | null;
  detected_os_version: string | null;
  detected_hostname: string | null;
  host_key_confirmed: boolean;
  host_key_fingerprint: string | null;
  last_tested_at: string | null;
  username?: string;
};

type TestResult = {
  status: 'connected' | 'fingerprint_confirmation_required';
  fingerprint: string;
  hostKeyAlgorithm: string;
  pinned: boolean;
  os?: {
    os: string;
    version: string | null;
    kernel: string;
    architecture: string;
    hostname: string;
  };
};

type GroupTreeNode = GroupItem & { children: GroupTreeNode[] };

function buildGroupTree(flat: GroupItem[]): GroupTreeNode[] {
  const map = new Map<string, GroupTreeNode>();
  for (const g of flat) {
    map.set(g.id, { ...g, children: [] });
  }
  const roots: GroupTreeNode[] = [];
  for (const node of map.values()) {
    if (node.parent_id && map.has(node.parent_id)) {
      map.get(node.parent_id)!.children.push(node);
    } else {
      roots.push(node);
    }
  }
  return roots;
}

export default function ServersPage() {
  const router = useRouter();
  const queryClient = useQueryClient();
  const canRead = usePermission()('servers.read');
  const canWrite = usePermission()('servers.write');
  const canExecute = usePermission()('servers.execute');
  const canTerminal = usePermission()('server:terminal');

  const [search, setSearch] = useState('');
  const [status, setStatus] = useState('');
  const [environment, setEnvironment] = useState('');
  const [selectedGroupId, setSelectedGroupId] = useState('');
  const [selectedTagId, setSelectedTagId] = useState('');
  const [page, setPage] = useState(1);

  const [wizardOpen, setWizardOpen] = useState(false);
  const [importOpen, setImportOpen] = useState(false);
  const [editing, setEditing] = useState<ServerRow | null>(null);
  const [deleteTarget, setDeleteTarget] = useState<ServerRow | null>(null);
  const [deleteGroupTarget, setDeleteGroupTarget] = useState<GroupItem | null>(null);
  const [deleteTagTarget, setDeleteTagTarget] = useState<TagItem | null>(null);
  const [showGroupForm, setShowGroupForm] = useState(false);
  const [showTagForm, setShowTagForm] = useState(false);
  const [viewMode, setViewMode] = useState<'grid' | 'list'>('grid');
  const [importNotice, setImportNotice] = useState('');
  const [rowTestNotice, setRowTestNotice] = useState('');
  const [rowTestError, setRowTestError] = useState('');

  useEffect(() => {
    if (typeof window !== 'undefined' && canWrite) {
      const add = new URLSearchParams(window.location.search).get('add');
      if (add === '1') {
        setWizardOpen(true);
      }
    }
  }, [canWrite]);

  // Selection & bulk edit state
  const [selectedIds, setSelectedIds] = useState<string[]>([]);
  const [bulkEnv, setBulkEnv] = useState('');
  const [bulkAddTagId, setBulkAddTagId] = useState('');
  const [bulkRemoveTagId, setBulkRemoveTagId] = useState('');
  const [bulkAddGroupId, setBulkAddGroupId] = useState('');
  const [bulkRemoveGroupId, setBulkRemoveGroupId] = useState('');

  // Group / tag creation state
  const [newGroupName, setNewGroupName] = useState('');
  const [newGroupKind, setNewGroupKind] = useState<'group' | 'project' | 'category'>('group');
  const [newGroupParentId, setNewGroupParentId] = useState('');
  const [newTagName, setNewTagName] = useState('');
  const [dragOverGroupId, setDragOverGroupId] = useState<string | null>(null);
  const [collapsedGroups, setCollapsedGroups] = useState<Set<string>>(new Set());

  const serversQuery = useQuery({
    queryKey: ['servers', search, status, environment, selectedGroupId, selectedTagId, page],
    enabled: canRead,
    refetchInterval: 15_000,
    queryFn: () => {
      const qs = new globalThis.URLSearchParams();
      if (search) qs.set('search', search);
      if (status) qs.set('status', status);
      if (environment) qs.set('environment', environment);
      if (selectedGroupId) qs.set('groupId', selectedGroupId);
      if (selectedTagId) qs.set('tagId', selectedTagId);
      const q = qs.toString();
      return apiFetch<ServerRow[]>(`/servers${q ? `?${q}` : ''}`);
    },
  });

  const groupsQuery = useQuery({
    queryKey: ['server-groups'],
    enabled: canRead,
    queryFn: () => apiFetch<GroupItem[]>('/server-groups'),
  });

  const tagsQuery = useQuery({
    queryKey: ['tags'],
    enabled: canRead,
    queryFn: () => apiFetch<TagItem[]>('/tags'),
  });

  const groupTree = useMemo(() => buildGroupTree(groupsQuery.data ?? []), [groupsQuery.data]);

  const createGroupMutation = useMutation({
    mutationFn: () =>
      apiFetch<GroupItem>('/server-groups', {
        method: 'POST',
        body: JSON.stringify({
          name: newGroupName,
          kind: newGroupKind,
          parentId: newGroupParentId || null,
        }),
      }),
    onSuccess: () => {
      setNewGroupName('');
      setNewGroupParentId('');
      setShowGroupForm(false);
      void queryClient.invalidateQueries({ queryKey: ['server-groups'] });
    },
  });

  const deleteGroupMutation = useMutation({
    mutationFn: (groupId: string) => apiFetch(`/server-groups/${groupId}`, { method: 'DELETE' }),
    onSuccess: (_res, groupId) => {
      setDeleteGroupTarget(null);
      if (selectedGroupId === groupId) {
        setSelectedGroupId('');
        setPage(1);
      }
      void queryClient.invalidateQueries({ queryKey: ['server-groups'] });
      void queryClient.invalidateQueries({ queryKey: ['servers'] });
    },
  });

  const createTagMutation = useMutation({
    mutationFn: () =>
      apiFetch<TagItem>('/tags', {
        method: 'POST',
        body: JSON.stringify({ name: newTagName }),
      }),
    onSuccess: () => {
      setNewTagName('');
      setShowTagForm(false);
      void queryClient.invalidateQueries({ queryKey: ['tags'] });
    },
  });

  const deleteTagMutation = useMutation({
    mutationFn: (tagId: string) => apiFetch(`/tags/${tagId}`, { method: 'DELETE' }),
    onSuccess: (_res, tagId) => {
      setDeleteTagTarget(null);
      if (selectedTagId === tagId) {
        setSelectedTagId('');
        setPage(1);
      }
      void queryClient.invalidateQueries({ queryKey: ['tags'] });
      void queryClient.invalidateQueries({ queryKey: ['servers'] });
    },
  });

  const assignGroupMutation = useMutation({
    mutationFn: ({ groupId, serverIds }: { groupId: string; serverIds: string[] }) =>
      apiFetch(`/server-groups/${groupId}/servers`, {
        method: 'POST',
        body: JSON.stringify({ serverIds }),
      }),
    onSuccess: () => {
      void queryClient.invalidateQueries({ queryKey: ['servers'] });
      void queryClient.invalidateQueries({ queryKey: ['server-groups'] });
    },
  });

  const bulkUpdateMutation = useMutation({
    mutationFn: () =>
      apiFetch<{ ok: boolean; updatedCount: number }>('/servers/bulk-update', {
        method: 'POST',
        body: JSON.stringify({
          serverIds: selectedIds,
          environment: bulkEnv ? bulkEnv : undefined,
          addTagIds: bulkAddTagId ? [bulkAddTagId] : undefined,
          removeTagIds: bulkRemoveTagId ? [bulkRemoveTagId] : undefined,
          addGroupIds: bulkAddGroupId ? [bulkAddGroupId] : undefined,
          removeGroupIds: bulkRemoveGroupId ? [bulkRemoveGroupId] : undefined,
        }),
      }),
    onSuccess: () => {
      setBulkEnv('');
      setBulkAddTagId('');
      setBulkRemoveTagId('');
      setBulkAddGroupId('');
      setBulkRemoveGroupId('');
      setSelectedIds([]);
      void queryClient.invalidateQueries({ queryKey: ['servers'] });
      void queryClient.invalidateQueries({ queryKey: ['server-groups'] });
      void queryClient.invalidateQueries({ queryKey: ['tags'] });
    },
  });

  const saveMutation = useMutation({
    mutationFn: async (body: {
      name: string;
      hostname: string;
      port: number;
      username: string;
      environment?: string;
      project?: string;
      category?: string;
      confirmFingerprint?: string;
      auth:
        | { type: 'password'; password: string }
        | { type: 'private_key'; privateKey: string; passphrase?: string };
    }) => {
      const server = editing
        ? await apiFetch<ServerRow>(`/servers/${editing.id}`, {
            method: 'PATCH',
            body: JSON.stringify({
              name: body.name,
              hostname: body.hostname,
              port: body.port,
              username: body.username,
              environment: body.environment || null,
              project: body.project || null,
              category: body.category || null,
            }),
          })
        : await apiFetch<ServerRow>('/servers', {
            method: 'POST',
            body: JSON.stringify({
              name: body.name,
              hostname: body.hostname,
              port: body.port,
              username: body.username,
              environment: body.environment || null,
              project: body.project || null,
              category: body.category || null,
            }),
          });
      const credName = `${body.name} SSH`;
      const oldCredName = editing ? `${editing.name} SSH` : null;
      const existingCreds = await apiFetch<Array<{ id: string; name: string }>>(
        '/credentials',
      ).catch(() => []);
      const matchedCred =
        existingCreds.find((c) => c.name === credName) ??
        (oldCredName ? existingCreds.find((c) => c.name === oldCredName) : undefined);

      const credPayload =
        body.auth.type === 'password'
          ? {
              name: credName,
              type: 'password' as const,
              password: body.auth.password,
            }
          : {
              name: credName,
              type: 'private_key' as const,
              privateKey: body.auth.privateKey,
              passphrase: body.auth.passphrase,
            };

      const credential = matchedCred
        ? await apiFetch<{ id: string }>(`/credentials/${matchedCred.id}`, {
            method: 'PUT',
            body: JSON.stringify(credPayload),
          })
        : await apiFetch<{ id: string }>('/credentials', {
            method: 'POST',
            body: JSON.stringify(credPayload),
          });
      await apiFetch(`/credentials/${credential.id}/servers/${server.id}`, { method: 'PUT' });
      await apiFetch<TestResult>('/servers/test-connection', {
        method: 'POST',
        body: JSON.stringify({
          serverId: server.id,
          confirmFingerprint: body.confirmFingerprint,
        }),
      }).catch(() => undefined);
      return server;
    },
    onSuccess: () => {
      void queryClient.invalidateQueries({ queryKey: ['servers'] });
      closeWizard();
    },
  });

  const deleteMutation = useMutation({
    mutationFn: (id: string) => apiFetch(`/servers/${id}`, { method: 'DELETE' }),
    onSuccess: () => {
      setDeleteTarget(null);
      void queryClient.invalidateQueries({ queryKey: ['servers'] });
      void queryClient.invalidateQueries({ queryKey: ['server-groups'] });
      void queryClient.invalidateQueries({ queryKey: ['tags'] });
    },
  });

  function closeWizard() {
    setWizardOpen(false);
    setEditing(null);
  }

  if (!canRead) {
    return (
      <section>
        <h1>Servers</h1>
        <div className="error-state">Permission required: servers.read</div>
      </section>
    );
  }

  const rows = serversQuery.data ?? [];
  const pageSize = 15;
  const visible = rows.slice((page - 1) * pageSize, page * pageSize);
  const allVisibleSelected =
    visible.length > 0 && visible.every((srv) => selectedIds.includes(srv.id));

  const toggleSelect = (id: string) => {
    setSelectedIds((prev) =>
      prev.includes(id) ? prev.filter((item) => item !== id) : [...prev, id],
    );
  };

  const toggleSelectAllVisible = () => {
    if (allVisibleSelected) {
      const visSet = new Set(visible.map((s) => s.id));
      setSelectedIds((prev) => prev.filter((id) => !visSet.has(id)));
    } else {
      const merged = new Set([...selectedIds, ...visible.map((s) => s.id)]);
      setSelectedIds([...merged]);
    }
  };

  const handleRowDragStart = (event: DragEvent<HTMLElement>, serverId: string) => {
    const ids = selectedIds.includes(serverId) ? selectedIds : [serverId];
    event.dataTransfer.setData('application/x-serverhub-servers', JSON.stringify(ids));
    event.dataTransfer.effectAllowed = 'copyMove';
  };

  const handleGroupDrop = (event: DragEvent<HTMLDivElement>, groupId: string) => {
    event.preventDefault();
    setDragOverGroupId(null);
    const raw = event.dataTransfer.getData('application/x-serverhub-servers');
    if (!raw) return;
    try {
      const ids = JSON.parse(raw) as string[];
      if (Array.isArray(ids) && ids.length > 0) {
        assignGroupMutation.mutate({ groupId, serverIds: ids });
      }
    } catch {
      // Ignore invalid drag payload
    }
  };

  const renderTreeNodes = (nodes: GroupTreeNode[], depth = 0) =>
    nodes.map((node) => {
      const hasChildren = node.children.length > 0;
      const collapsed = collapsedGroups.has(node.id);
      const isSelected = selectedGroupId === node.id;
      const isDragOver = dragOverGroupId === node.id;
      return (
        <div key={node.id}>
          <div
            className={`tree-node ${isSelected ? 'active' : ''} ${isDragOver ? 'drag-over' : ''}`}
            style={{ paddingLeft: `${0.55 + depth * 0.9}rem` }}
            onDragOver={(e) => {
              if (!canWrite) return;
              e.preventDefault();
              setDragOverGroupId(node.id);
            }}
            onDragLeave={() => setDragOverGroupId(null)}
            onDrop={(e) => handleGroupDrop(e, node.id)}
          >
            {hasChildren ? (
              <button
                type="button"
                className="tree-toggle"
                onClick={() =>
                  setCollapsedGroups((prev) => {
                    const next = new Set(prev);
                    if (next.has(node.id)) next.delete(node.id);
                    else next.add(node.id);
                    return next;
                  })
                }
              >
                {collapsed ? '▸' : '▾'}
              </button>
            ) : (
              <span className="tree-spacer" />
            )}
            <button
              type="button"
              className="tree-label"
              onClick={() => {
                setSelectedGroupId(isSelected ? '' : node.id);
                setPage(1);
              }}
            >
              <span>{node.name}</span>
              <small>
                {node.kind} · {node.server_count ?? 0}
              </small>
            </button>
            {canWrite && selectedIds.length > 0 && (
              <button
                type="button"
                className="tree-assign"
                title={`Assign ${selectedIds.length} selected server(s) to ${node.name}`}
                onClick={() =>
                  assignGroupMutation.mutate({ groupId: node.id, serverIds: selectedIds })
                }
              >
                +
              </button>
            )}
            {canWrite && (
              <button
                type="button"
                className="tree-delete"
                title={`Delete group ${node.name}`}
                aria-label={`Delete group ${node.name}`}
                onClick={() => setDeleteGroupTarget(node)}
              >
                ×
              </button>
            )}
          </div>
          {hasChildren && !collapsed && renderTreeNodes(node.children, depth + 1)}
        </div>
      );
    });

  const folderTones = ['emerald', 'amber', 'violet', ''] as const;
  const allGroups = groupsQuery.data ?? [];

  function triggerRowTest(server: ServerRow) {
    setRowTestNotice('');
    setRowTestError('');
    void apiFetch<TestResult>('/servers/test-connection', {
      method: 'POST',
      body: JSON.stringify({ serverId: server.id }),
    })
      .then((res) => {
        if (res.status === 'connected') {
          setRowTestNotice(`Connected to ${server.name}${res.os?.os ? ` (${res.os.os})` : ''}.`);
        } else {
          setRowTestNotice(
            `${server.name}: host key confirmation required (${res.fingerprint}). Open Edit or Overview to confirm.`,
          );
        }
        return queryClient.invalidateQueries({ queryKey: ['servers'] });
      })
      .catch((err: unknown) => {
        setRowTestError(
          `${server.name}: ${err instanceof Error ? err.message : 'SSH test failed'}`,
        );
      });
  }

  return (
    <section style={{ display: 'grid', gap: '1rem' }}>
      {/* Submarine-style All servers top toolbar */}
      <div
        className="page-heading"
        style={{ flexWrap: 'wrap', gap: '0.75rem', alignItems: 'center' }}
      >
        <div style={{ display: 'flex', alignItems: 'center', gap: '0.6rem', flexWrap: 'wrap' }}>
          <span className="sub-icon-box" style={{ width: 32, height: 32, borderRadius: 8 }}>
            <svg
              width="16"
              height="16"
              viewBox="0 0 24 24"
              fill="none"
              stroke="currentColor"
              strokeWidth="2"
            >
              <rect x="3" y="4" width="18" height="7" rx="2" />
              <rect x="3" y="13" width="18" height="7" rx="2" />
            </svg>
          </span>
          <div>
            <h1 style={{ margin: 0, fontSize: '1.35rem' }}>
              {selectedGroupId
                ? (allGroups.find((g) => g.id === selectedGroupId)?.name ?? 'All servers')
                : 'All servers'}
            </h1>
          </div>
          {selectedGroupId && (
            <button
              type="button"
              className="secondary btn-sm"
              onClick={() => {
                setSelectedGroupId('');
                setPage(1);
              }}
            >
              ← All servers
            </button>
          )}
        </div>

        <div className="actions" style={{ flexWrap: 'wrap', gap: '0.5rem' }}>
          <input
            aria-label="Search servers"
            placeholder="Search servers..."
            value={search}
            onChange={(event) => {
              setSearch(event.target.value);
              setPage(1);
            }}
            style={{ width: 220 }}
          />
          <div className="sub-view-toggle" role="group" aria-label="View mode">
            <button
              type="button"
              className={`sub-view-btn ${viewMode === 'grid' ? 'active' : ''}`}
              onClick={() => setViewMode('grid')}
              title="Card Grid View"
            >
              Grid
            </button>
            <button
              type="button"
              className={`sub-view-btn ${viewMode === 'list' ? 'active' : ''}`}
              onClick={() => setViewMode('list')}
              title="Table List View"
            >
              List
            </button>
          </div>
          {canWrite && (
            <>
              <button
                type="button"
                className="sub-btn-tint btn-sm"
                onClick={() => setShowGroupForm((v) => !v)}
              >
                {showGroupForm ? 'Close folder' : '+ Add folder'}
              </button>
              <button
                type="button"
                className="sub-btn-amber btn-sm"
                onClick={() => setImportOpen(true)}
              >
                Import CSV
              </button>
              <button type="button" className="btn-sm" onClick={() => setWizardOpen(true)}>
                + Add server
              </button>
            </>
          )}
        </div>
      </div>

      {importNotice && <div className="success-state">{importNotice}</div>}
      {rowTestNotice && <div className="success-state">{rowTestNotice}</div>}
      {rowTestError && <div className="error-state">{rowTestError}</div>}

      {/* Collapsible Add Folder bar */}
      {canWrite && showGroupForm && (
        <form
          className="panel"
          style={{ display: 'flex', flexWrap: 'wrap', gap: '0.65rem', alignItems: 'center' }}
          onSubmit={(e) => {
            e.preventDefault();
            if (newGroupName.trim()) createGroupMutation.mutate();
          }}
        >
          <input
            aria-label="New group name"
            placeholder="Folder / group name (e.g. Production, Home lab)"
            value={newGroupName}
            onChange={(e) => setNewGroupName(e.target.value)}
            style={{ flex: '1 1 220px' }}
          />
          <select
            aria-label="New group kind"
            value={newGroupKind}
            onChange={(e) => setNewGroupKind(e.target.value as 'group' | 'project' | 'category')}
            style={{ width: 'auto', minWidth: 130 }}
          >
            <option value="group">Group</option>
            <option value="project">Project</option>
            <option value="category">Category</option>
          </select>
          <select
            aria-label="Parent group"
            value={newGroupParentId}
            onChange={(e) => setNewGroupParentId(e.target.value)}
            style={{ width: 'auto', minWidth: 160 }}
          >
            <option value="">Root folder</option>
            {allGroups.map((g) => (
              <option key={g.id} value={g.id}>
                Inside: {g.name}
              </option>
            ))}
          </select>
          <button type="submit" disabled={!newGroupName.trim() || createGroupMutation.isPending}>
            {createGroupMutation.isPending ? 'Creating...' : 'Create Folder'}
          </button>
        </form>
      )}

      {/* Submarine-style Folder Cards Row */}
      {allGroups.length > 0 && (
        <div className="sub-folder-grid">
          {allGroups.map((grp, idx) => {
            const active = selectedGroupId === grp.id;
            const tone = folderTones[idx % folderTones.length] ?? '';
            return (
              <div
                key={grp.id}
                className={`sub-folder-card ${active ? 'active' : ''} ${dragOverGroupId === grp.id ? 'drag-over' : ''}`}
                onClick={() => {
                  setSelectedGroupId(active ? '' : grp.id);
                  setPage(1);
                }}
                onDragOver={(e) => {
                  if (!canWrite) return;
                  e.preventDefault();
                  setDragOverGroupId(grp.id);
                }}
                onDragLeave={() => setDragOverGroupId(null)}
                onDrop={(e) => handleGroupDrop(e, grp.id)}
              >
                <div style={{ display: 'flex', alignItems: 'center', gap: '0.75rem', minWidth: 0 }}>
                  <span className={`sub-icon-box ${tone}`}>
                    <svg
                      width="18"
                      height="18"
                      viewBox="0 0 24 24"
                      fill="none"
                      stroke="currentColor"
                      strokeWidth="1.9"
                    >
                      <path d="M22 19a2 2 0 0 1-2 2H4a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h5l2 3h9a2 2 0 0 1 2 2z" />
                    </svg>
                  </span>
                  <div style={{ minWidth: 0 }}>
                    <div
                      style={{
                        fontWeight: 650,
                        fontSize: '0.94rem',
                        overflow: 'hidden',
                        textOverflow: 'ellipsis',
                        whiteSpace: 'nowrap',
                      }}
                    >
                      {grp.name}
                    </div>
                    <small className="muted" style={{ fontSize: '0.76rem' }}>
                      {grp.server_count ?? 0} server{(grp.server_count ?? 0) === 1 ? '' : 's'}
                    </small>
                  </div>
                </div>
                <div style={{ display: 'flex', alignItems: 'center', gap: '0.35rem' }}>
                  <span className="sub-count-pill">{grp.server_count ?? 0}</span>
                  {canWrite && (
                    <button
                      type="button"
                      className="tree-delete"
                      title={`Delete folder ${grp.name}`}
                      aria-label={`Delete group ${grp.name}`}
                      onClick={(e) => {
                        e.stopPropagation();
                        setDeleteGroupTarget(grp);
                      }}
                    >
                      ×
                    </button>
                  )}
                </div>
              </div>
            );
          })}
        </div>
      )}

      {/* Compact Filters & Tags Strip */}
      <div
        style={{
          display: 'flex',
          flexWrap: 'wrap',
          justifyContent: 'space-between',
          alignItems: 'center',
          gap: '0.65rem',
        }}
      >
        <div className="tag-cloud" style={{ alignItems: 'center' }}>
          {(tagsQuery.data ?? []).map((tag) => {
            const active = selectedTagId === tag.id;
            return (
              <span key={tag.id} className={`tag-pill-group ${active ? 'active' : ''}`}>
                <button
                  type="button"
                  className={`tag-pill ${active ? 'active' : ''}`}
                  onClick={() => {
                    setSelectedTagId(active ? '' : tag.id);
                    setPage(1);
                  }}
                >
                  <i style={{ background: tag.color }} />
                  {tag.name} ({tag.server_count ?? 0})
                </button>
                {canWrite && !tag.is_system && (
                  <button
                    type="button"
                    className="tag-delete-btn"
                    title={`Delete tag ${tag.name}`}
                    aria-label={`Delete tag ${tag.name}`}
                    onClick={() => setDeleteTagTarget(tag)}
                  >
                    ×
                  </button>
                )}
              </span>
            );
          })}
          {canWrite && !showTagForm && (
            <button
              type="button"
              className="secondary btn-sm"
              style={{ borderRadius: 999 }}
              onClick={() => setShowTagForm(true)}
            >
              + Tag
            </button>
          )}
          {canWrite && showTagForm && (
            <form
              style={{ display: 'inline-flex', gap: '0.35rem', alignItems: 'center' }}
              onSubmit={(e) => {
                e.preventDefault();
                if (newTagName.trim()) createTagMutation.mutate();
              }}
            >
              <input
                aria-label="New tag name"
                placeholder="Tag name"
                value={newTagName}
                onChange={(e) => setNewTagName(e.target.value)}
                style={{ width: 130, padding: '0.3rem 0.55rem', fontSize: '0.8rem' }}
              />
              <button
                type="submit"
                className="btn-sm"
                disabled={!newTagName.trim() || createTagMutation.isPending}
              >
                Add
              </button>
              <button
                type="button"
                className="secondary btn-sm"
                onClick={() => setShowTagForm(false)}
              >
                ×
              </button>
            </form>
          )}
        </div>

        <div className="actions">
          <select
            aria-label="Filter status"
            value={status}
            onChange={(event) => {
              setStatus(event.target.value);
              setPage(1);
            }}
            style={{ width: 'auto', minWidth: 135 }}
          >
            <option value="">All statuses</option>
            <option value="online">Online</option>
            <option value="offline">Offline</option>
            <option value="unknown">Unknown</option>
            <option value="maintenance">Maintenance</option>
          </select>
          <select
            aria-label="Filter environment"
            value={environment}
            onChange={(event) => {
              setEnvironment(event.target.value);
              setPage(1);
            }}
            style={{ width: 'auto', minWidth: 150 }}
          >
            <option value="">All environments</option>
            <option value="Production">Production</option>
            <option value="Development">Development</option>
            <option value="Testing">Testing</option>
            <option value="Backup">Backup</option>
          </select>
        </div>
      </div>

      {/* Collapsible nested tree when groups have sub-folders */}
      {groupTree.some((g) => g.children.length > 0) && (
        <div className="panel" style={{ padding: '0.75rem 1rem' }}>
          <div className="tree-list">{renderTreeNodes(groupTree)}</div>
        </div>
      )}

      <div>
        <div className="org-main">
          {canWrite && selectedIds.length > 0 && (
            <div className="bulk-bar">
              <strong>{selectedIds.length} selected</strong>
              <select
                aria-label="Bulk set environment"
                value={bulkEnv}
                onChange={(e) => setBulkEnv(e.target.value)}
              >
                <option value="">Environment (no change)</option>
                <option value="Production">Set: Production</option>
                <option value="Development">Set: Development</option>
                <option value="Testing">Set: Testing</option>
                <option value="Backup">Set: Backup</option>
              </select>
              <select
                aria-label="Bulk add tag"
                value={bulkAddTagId}
                onChange={(e) => setBulkAddTagId(e.target.value)}
              >
                <option value="">+ Add tag</option>
                {(tagsQuery.data ?? []).map((t) => (
                  <option key={t.id} value={t.id}>
                    + {t.name}
                  </option>
                ))}
              </select>
              <select
                aria-label="Bulk remove tag"
                value={bulkRemoveTagId}
                onChange={(e) => setBulkRemoveTagId(e.target.value)}
              >
                <option value="">- Remove tag</option>
                {(tagsQuery.data ?? []).map((t) => (
                  <option key={t.id} value={t.id}>
                    - {t.name}
                  </option>
                ))}
              </select>
              <select
                aria-label="Bulk add group"
                value={bulkAddGroupId}
                onChange={(e) => setBulkAddGroupId(e.target.value)}
              >
                <option value="">+ Add group</option>
                {(groupsQuery.data ?? []).map((g) => (
                  <option key={g.id} value={g.id}>
                    + {g.name}
                  </option>
                ))}
              </select>
              <select
                aria-label="Bulk remove group"
                value={bulkRemoveGroupId}
                onChange={(e) => setBulkRemoveGroupId(e.target.value)}
              >
                <option value="">- Remove group</option>
                {(groupsQuery.data ?? []).map((g) => (
                  <option key={g.id} value={g.id}>
                    - {g.name}
                  </option>
                ))}
              </select>
              <button
                type="button"
                disabled={bulkUpdateMutation.isPending}
                onClick={() => bulkUpdateMutation.mutate()}
              >
                {bulkUpdateMutation.isPending ? 'Applying…' : 'Apply bulk edit'}
              </button>
              <Link
                href={`/bulk?serverIds=${encodeURIComponent(selectedIds.join(','))}`}
                className="secondary"
                style={{
                  display: 'inline-flex',
                  alignItems: 'center',
                  borderRadius: 8,
                  padding: '0.55rem 0.85rem',
                  textDecoration: 'none',
                }}
              >
                Run Bulk Op →
              </Link>
              <button type="button" className="secondary" onClick={() => setSelectedIds([])}>
                Clear
              </button>
            </div>
          )}

          {serversQuery.isLoading && <div className="loading-state">Loading servers…</div>}
          {serversQuery.isError && (
            <div className="error-state">Unable to load servers: {serversQuery.error.message}</div>
          )}

          {!serversQuery.isLoading && !serversQuery.isError && viewMode === 'grid' && (
            <>
              <div className="sub-server-grid">
                {visible.map((server, idx) => {
                  const tone = folderTones[idx % folderTones.length] ?? '';
                  const selected = selectedIds.includes(server.id);
                  return (
                    <div
                      key={server.id}
                      className="sub-server-card"
                      draggable={canWrite}
                      onDragStart={(e) => handleRowDragStart(e, server.id)}
                      onClick={(e) => {
                        if (!isInteractiveClickTarget(e.target)) {
                          router.push(`/servers/${server.id}/overview`);
                        }
                      }}
                    >
                      <div
                        style={{
                          display: 'flex',
                          justifyContent: 'space-between',
                          alignItems: 'flex-start',
                          gap: '0.65rem',
                        }}
                      >
                        <div
                          style={{
                            display: 'flex',
                            alignItems: 'center',
                            gap: '0.72rem',
                            minWidth: 0,
                            flex: 1,
                          }}
                        >
                          <span
                            className={`sub-icon-box ${tone}`}
                            style={{
                              fontFamily: 'var(--font-mono)',
                              fontWeight: 700,
                              fontSize: '0.82rem',
                            }}
                          >
                            &gt;_
                          </span>
                          <div style={{ minWidth: 0, flex: 1 }}>
                            <Link
                              href={`/servers/${server.id}/overview`}
                              style={{
                                display: 'block',
                                textDecoration: 'none',
                                color: 'var(--text)',
                                fontWeight: 650,
                                fontSize: '0.96rem',
                                overflow: 'hidden',
                                textOverflow: 'ellipsis',
                                whiteSpace: 'nowrap',
                              }}
                            >
                              {server.name}
                            </Link>
                            <div className="sub-ssh-pill" style={{ marginTop: '0.2rem' }}>
                              <span className="sub-proto-tag">SSH</span>
                              <span>
                                {server.username ? `${server.username}@` : ''}
                                {server.hostname}:{server.port}
                              </span>
                            </div>
                          </div>
                        </div>

                        <div
                          style={{
                            display: 'flex',
                            alignItems: 'center',
                            gap: '0.45rem',
                            flexShrink: 0,
                          }}
                        >
                          <span
                            className={`sub-live-pill ${server.status === 'offline' ? 'off' : server.status !== 'online' ? 'warn' : ''}`}
                          >
                            ● {server.status}
                          </span>
                          {canWrite && (
                            <input
                              type="checkbox"
                              className="sub-card-check"
                              aria-label={`Select ${server.name}`}
                              checked={selected}
                              onChange={() => toggleSelect(server.id)}
                            />
                          )}
                        </div>
                      </div>

                      {(server.environment ||
                        (server.groups ?? []).length > 0 ||
                        (server.tags ?? []).length > 0) && (
                        <div className="chip-row">
                          {server.environment && (
                            <span className="badge">{server.environment}</span>
                          )}
                          {(server.groups ?? []).map((g) => (
                            <span key={g.id} className="org-chip">
                              {g.name}
                            </span>
                          ))}
                          {(server.tags ?? []).map((t) => (
                            <span key={t.id} className="org-chip tag">
                              <i style={{ background: t.color }} />
                              {t.name}
                            </span>
                          ))}
                        </div>
                      )}

                      <div
                        style={{
                          display: 'flex',
                          alignItems: 'center',
                          justifyContent: 'space-between',
                          gap: '0.45rem',
                          paddingTop: '0.55rem',
                          borderTop: '1px solid var(--border)',
                        }}
                      >
                        <div className="actions" style={{ flexWrap: 'wrap' }}>
                          <Link
                            href={`/servers/${server.id}/overview`}
                            className="btn-link sub-btn-tint btn-sm"
                          >
                            Open
                          </Link>
                          <Link
                            href={`/servers/${server.id}/services`}
                            className="btn-link secondary btn-sm"
                          >
                            Services
                          </Link>
                          {canTerminal && (
                            <Link
                              href={`/terminal?serverId=${server.id}`}
                              className="btn-link secondary btn-sm"
                            >
                              Terminal
                            </Link>
                          )}
                          <Link
                            href={`/servers/${server.id}/logs`}
                            className="btn-link secondary btn-sm"
                          >
                            Logs
                          </Link>
                        </div>
                        <div className="actions" style={{ flexWrap: 'nowrap' }}>
                          <select
                            aria-label={`More actions for ${server.name}`}
                            defaultValue=""
                            onChange={(e) => {
                              const val = e.target.value;
                              e.target.value = '';
                              if (!val) return;
                              if (val === 'action:test') {
                                triggerRowTest(server);
                              } else if (val === 'action:edit') {
                                setEditing(server);
                                setWizardOpen(true);
                              } else if (val === 'action:delete') {
                                setDeleteTarget(server);
                              } else {
                                router.push(val);
                              }
                            }}
                            style={{
                              width: 'auto',
                              padding: '0.32rem 0.55rem',
                              fontSize: '0.8rem',
                            }}
                          >
                            <option value="">More...</option>
                            {canExecute && <option value="action:test">Test SSH</option>}
                            {canWrite && <option value="action:edit">Edit Server</option>}
                            <option value={`/servers/${server.id}/files`}>Files (SFTP)</option>
                            <option value={`/servers/${server.id}/services`}>Services</option>
                            <option value={`/servers/${server.id}/websites`}>
                              Hosted Websites
                            </option>
                            <option value={`/servers/${server.id}/containers`}>
                              Docker Containers
                            </option>
                            <option value={`/servers/${server.id}/packages`}>Packages</option>
                            <option value={`/servers/${server.id}/network`}>
                              Network &amp; Firewall
                            </option>
                            <option value={`/servers/${server.id}/security`}>Security</option>
                            <option value={`/servers/${server.id}/cron`}>Cron Jobs</option>
                            {canWrite && <option value="action:delete">Delete Server</option>}
                          </select>
                        </div>
                      </div>
                    </div>
                  );
                })}
              </div>
              {visible.length === 0 && (
                <div className="empty-state">No servers match the current filters.</div>
              )}
              <div className="pagination">
                <button
                  className="secondary"
                  disabled={page === 1}
                  onClick={() => setPage(page - 1)}
                >
                  Previous
                </button>
                <span>Page {page}</span>
                <button
                  className="secondary"
                  disabled={page * pageSize >= rows.length}
                  onClick={() => setPage(page + 1)}
                >
                  Next
                </button>
              </div>
            </>
          )}

          {!serversQuery.isLoading && !serversQuery.isError && viewMode === 'list' && (
            <>
              <div className="table-wrap">
                <table>
                  <thead>
                    <tr>
                      {canWrite && (
                        <th style={{ width: 36 }}>
                          <input
                            type="checkbox"
                            aria-label="Select all visible servers"
                            checked={allVisibleSelected}
                            onChange={toggleSelectAllVisible}
                          />
                        </th>
                      )}
                      <th>Server</th>
                      <th>Host</th>
                      <th>Environment &amp; Organization</th>
                      <th>Status</th>
                      <th>Actions</th>
                    </tr>
                  </thead>
                  <tbody>
                    {visible.map((server) => (
                      <tr
                        key={server.id}
                        draggable={canWrite}
                        style={{ cursor: 'pointer' }}
                        onDragStart={(e) => handleRowDragStart(e, server.id)}
                        onClick={(e) => {
                          if (!isInteractiveClickTarget(e.target)) {
                            router.push(`/servers/${server.id}/overview`);
                          }
                        }}
                      >
                        {canWrite && (
                          <td>
                            <input
                              type="checkbox"
                              aria-label={`Select ${server.name}`}
                              checked={selectedIds.includes(server.id)}
                              onChange={() => toggleSelect(server.id)}
                            />
                          </td>
                        )}
                        <td>
                          <strong>
                            <Link href={`/servers/${server.id}/overview`}>{server.name}</Link>
                          </strong>
                          <small>
                            {server.detected_os
                              ? `${server.detected_os} ${server.detected_os_version ?? ''}`
                              : (server.detected_hostname ?? '—')}
                          </small>
                        </td>
                        <td>
                          <code>
                            {server.hostname}:{server.port}
                          </code>
                        </td>
                        <td style={{ whiteSpace: 'normal', minWidth: 180 }}>
                          <div className="chip-row">
                            {server.environment && (
                              <span className="badge">{server.environment}</span>
                            )}
                            {(server.groups ?? []).map((g) => (
                              <span key={g.id} className="org-chip">
                                {g.name}
                              </span>
                            ))}
                            {(server.tags ?? []).map((t) => (
                              <span key={t.id} className="org-chip tag">
                                <i style={{ background: t.color }} />
                                {t.name}
                              </span>
                            ))}
                            {!server.environment &&
                              !(server.groups ?? []).length &&
                              !(server.tags ?? []).length && <span className="muted">—</span>}
                          </div>
                        </td>
                        <td>
                          <span className={`status ${server.status}`}>
                            <i />
                            {server.status}
                          </span>
                        </td>
                        <td className="actions">
                          <Link
                            href={`/servers/${server.id}/overview`}
                            className="btn-link primary btn-sm"
                          >
                            Open
                          </Link>
                          {canTerminal && (
                            <Link
                              href={`/terminal?serverId=${server.id}`}
                              className="btn-link secondary btn-sm"
                            >
                              Terminal
                            </Link>
                          )}
                          <select
                            aria-label={`Manage ${server.name}`}
                            defaultValue=""
                            onChange={(e) => {
                              const dest = e.target.value;
                              e.target.value = '';
                              if (dest) router.push(dest);
                            }}
                            style={{
                              width: 'auto',
                              padding: '0.35rem 0.55rem',
                              fontSize: '0.84rem',
                            }}
                          >
                            <option value="">Manage...</option>
                            <option value={`/servers/${server.id}/logs`}>System Logs</option>
                            <option value={`/servers/${server.id}/files`}>Files (SFTP)</option>
                            <option value={`/servers/${server.id}/services`}>Services</option>
                            <option value={`/servers/${server.id}/websites`}>
                              Hosted Websites
                            </option>
                            <option value={`/servers/${server.id}/containers`}>
                              Docker Containers
                            </option>
                            <option value={`/servers/${server.id}/packages`}>Packages</option>
                            <option value={`/servers/${server.id}/network`}>
                              Network &amp; Firewall
                            </option>
                            <option value={`/servers/${server.id}/security`}>Security</option>
                            <option value={`/servers/${server.id}/cron`}>Cron Jobs</option>
                          </select>
                          {canExecute && (
                            <button
                              className="secondary btn-sm"
                              onClick={() => {
                                setRowTestNotice('');
                                setRowTestError('');
                                void apiFetch<TestResult>('/servers/test-connection', {
                                  method: 'POST',
                                  body: JSON.stringify({ serverId: server.id }),
                                })
                                  .then((res) => {
                                    if (res.status === 'connected') {
                                      setRowTestNotice(
                                        `Connected to ${server.name}${res.os?.os ? ` (${res.os.os})` : ''}.`,
                                      );
                                    } else {
                                      setRowTestNotice(
                                        `${server.name}: host key confirmation required (${res.fingerprint}). Open Edit or Overview to confirm.`,
                                      );
                                    }
                                    return queryClient.invalidateQueries({ queryKey: ['servers'] });
                                  })
                                  .catch((err: unknown) => {
                                    setRowTestError(
                                      `${server.name}: ${err instanceof Error ? err.message : 'SSH test failed'}`,
                                    );
                                  });
                              }}
                            >
                              Test
                            </button>
                          )}
                          {canWrite && (
                            <button
                              className="secondary btn-sm"
                              onClick={() => {
                                setEditing(server);
                                setWizardOpen(true);
                              }}
                            >
                              Edit
                            </button>
                          )}
                          {canWrite && (
                            <button
                              className="danger btn-sm"
                              onClick={() => setDeleteTarget(server)}
                            >
                              Delete
                            </button>
                          )}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
                {visible.length === 0 && (
                  <div className="empty-state">No servers match the current filters.</div>
                )}
              </div>
              <div className="pagination">
                <button
                  className="secondary"
                  disabled={page === 1}
                  onClick={() => setPage(page - 1)}
                >
                  Previous
                </button>
                <span>Page {page}</span>
                <button
                  className="secondary"
                  disabled={page * pageSize >= rows.length}
                  onClick={() => setPage(page + 1)}
                >
                  Next
                </button>
              </div>
            </>
          )}
        </div>
      </div>

      {wizardOpen && (
        <ServerWizard
          editing={editing}
          onClose={closeWizard}
          onSave={saveMutation.mutate}
          saving={saveMutation.isPending}
          error={saveMutation.error?.message}
          canExecute={canExecute}
        />
      )}
      {importOpen && (
        <ServerImportDialog
          onClose={() => setImportOpen(false)}
          onImported={({ importedCount, skippedCount }) => {
            setImportOpen(false);
            setImportNotice(
              `Imported ${importedCount} server${importedCount === 1 ? '' : 's'}${skippedCount > 0 ? ` (${skippedCount} skipped)` : ''}.`,
            );
            void queryClient.invalidateQueries({ queryKey: ['servers'] });
            void queryClient.invalidateQueries({ queryKey: ['server-groups'] });
            void queryClient.invalidateQueries({ queryKey: ['tags'] });
          }}
        />
      )}
      {deleteTarget && (
        <ConfirmDialog
          title="Delete server"
          message={`Delete ${deleteTarget.name}? This cannot be undone.`}
          busy={deleteMutation.isPending}
          onCancel={() => setDeleteTarget(null)}
          onConfirm={() => deleteMutation.mutate(deleteTarget.id)}
        />
      )}
      {deleteGroupTarget && (
        <ConfirmDialog
          title="Delete group"
          message={`Delete group "${deleteGroupTarget.name}"? Servers in this group will not be deleted.`}
          busy={deleteGroupMutation.isPending}
          onCancel={() => setDeleteGroupTarget(null)}
          onConfirm={() => deleteGroupMutation.mutate(deleteGroupTarget.id)}
        />
      )}
      {deleteTagTarget && (
        <ConfirmDialog
          title="Delete custom tag"
          message={`Delete tag "${deleteTagTarget.name}"? Servers with this tag will not be deleted.`}
          busy={deleteTagMutation.isPending}
          onCancel={() => setDeleteTagTarget(null)}
          onConfirm={() => deleteTagMutation.mutate(deleteTagTarget.id)}
        />
      )}
    </section>
  );
}

function ServerWizard({
  editing,
  onClose,
  onSave,
  saving,
  error,
  canExecute,
}: {
  editing: ServerRow | null;
  onClose: () => void;
  onSave: (body: {
    name: string;
    hostname: string;
    port: number;
    username: string;
    environment?: string;
    project?: string;
    category?: string;
    confirmFingerprint?: string;
    auth:
      | { type: 'password'; password: string }
      | { type: 'private_key'; privateKey: string; passphrase?: string };
  }) => void;
  saving: boolean;
  error?: string;
  canExecute: boolean;
}) {
  const [step, setStep] = useState(1);
  const [name, setName] = useState(editing?.name ?? '');
  const [hostname, setHostname] = useState(editing?.hostname ?? '');
  const [port, setPort] = useState(editing?.port ?? 22);
  const [envVal, setEnvVal] = useState(editing?.environment ?? '');
  const [project, setProject] = useState(editing?.project ?? '');
  const [category, setCategory] = useState(editing?.category ?? '');
  const [username, setUsername] = useState(editing?.username ?? 'ubuntu');
  const [authType, setAuthType] = useState<'password' | 'private_key'>('password');
  const [password, setPassword] = useState('');
  const [privateKey, setPrivateKey] = useState('');
  const [passphrase, setPassphrase] = useState('');
  const [testResult, setTestResult] = useState<TestResult | null>(null);
  const [testError, setTestError] = useState('');
  const [testing, setTesting] = useState(false);

  async function testConnection(confirmFingerprint?: string) {
    setTesting(true);
    setTestError('');
    try {
      const auth =
        authType === 'password'
          ? { type: 'password' as const, password }
          : { type: 'private_key' as const, privateKey, passphrase: passphrase || undefined };
      const result = await apiFetch<TestResult>('/servers/test-connection', {
        method: 'POST',
        body: JSON.stringify({
          hostname: hostname.trim(),
          port,
          username: username.trim(),
          auth,
          confirmFingerprint,
        }),
      });
      setTestResult(result);
    } catch (caught) {
      setTestError(caught instanceof Error ? caught.message : 'SSH test failed');
    } finally {
      setTesting(false);
    }
  }

  const detailsValid = name.trim() && hostname.trim() && port > 0;
  const authValid =
    Boolean(username.trim()) &&
    (authType === 'password' ? Boolean(password) : Boolean(privateKey.trim()));
  return (
    <div className="dialog-backdrop" role="dialog" aria-modal="true">
      <div className="dialog wizard">
        <div className="dialog-heading">
          <div>
            <small>Step {step} of 3</small>
            <h2>{editing ? 'Edit server' : 'Add server'}</h2>
          </div>
          <button className="icon-button" onClick={onClose} aria-label="Close">
            ×
          </button>
        </div>
        {step === 1 && (
          <div className="form-grid">
            <label>
              Name
              <input
                placeholder="e.g. Prod Web 01"
                value={name}
                onChange={(event) => setName(event.target.value)}
              />
            </label>
            <label>
              Hostname (IP or DNS, no http://)
              <input
                placeholder="e.g. 192.168.1.50 or 127.0.0.1"
                value={hostname}
                onChange={(event) => setHostname(event.target.value)}
              />
            </label>
            <label>
              Port
              <input
                type="number"
                min={1}
                max={65535}
                value={port}
                onChange={(event) => setPort(Number(event.target.value))}
              />
            </label>
            <label>
              Environment
              <select value={envVal} onChange={(event) => setEnvVal(event.target.value)}>
                <option value="">None</option>
                <option value="Production">Production</option>
                <option value="Development">Development</option>
                <option value="Testing">Testing</option>
                <option value="Backup">Backup</option>
              </select>
            </label>
            <label>
              Project
              <input value={project} onChange={(event) => setProject(event.target.value)} />
            </label>
            <label>
              Category
              <input value={category} onChange={(event) => setCategory(event.target.value)} />
            </label>
          </div>
        )}
        {step === 2 && (
          <div className="form-grid">
            <label>
              SSH username
              <input value={username} onChange={(event) => setUsername(event.target.value)} />
            </label>
            <label>
              Authentication
              <select
                value={authType}
                onChange={(event) => setAuthType(event.target.value as 'password' | 'private_key')}
              >
                <option value="password">Password</option>
                <option value="private_key">Private key</option>
              </select>
            </label>
            {authType === 'password' ? (
              <label>
                Password
                <input
                  type="password"
                  placeholder="Enter SSH password"
                  value={password}
                  onChange={(event) => setPassword(event.target.value)}
                />
              </label>
            ) : (
              <>
                <label>
                  Private key
                  <textarea
                    rows={6}
                    value={privateKey}
                    onChange={(event) => setPrivateKey(event.target.value)}
                  />
                </label>
                <label>
                  Passphrase (optional)
                  <input
                    type="password"
                    value={passphrase}
                    onChange={(event) => setPassphrase(event.target.value)}
                  />
                </label>
              </>
            )}
          </div>
        )}
        {step === 3 && (
          <div>
            <p>Confirm SSH connectivity and host identity before saving.</p>
            {canExecute ? (
              <button
                className="secondary"
                disabled={testing}
                onClick={() => void testConnection()}
              >
                {testing ? 'Testing…' : 'Test SSH connection'}
              </button>
            ) : (
              <div className="error-state">servers.execute permission required</div>
            )}
            <div className="test-result">
              {testError && (
                <div className="error-state">
                  {testError}
                  <div style={{ marginTop: '0.35rem', fontSize: '0.85rem', opacity: 0.9 }}>
                    Fix the host/port/credentials and re-test, or click Save server to register this
                    host and test/enroll later.
                  </div>
                </div>
              )}{' '}
              {testResult?.status === 'fingerprint_confirmation_required' && (
                <div className="fingerprint">
                  <strong>Confirm fingerprint</strong>
                  <code>{testResult.fingerprint}</code>
                  <button onClick={() => void testConnection(testResult.fingerprint)}>
                    Confirm and test
                  </button>
                </div>
              )}{' '}
              {testResult?.status === 'connected' && (
                <div className="success-state">
                  Connected · {testResult.os?.os} {testResult.os?.version ?? ''}
                  <br />
                  Host key: <code>{testResult.fingerprint}</code>
                </div>
              )}
            </div>
          </div>
        )}
        {error && <div className="error-state">{error}</div>}
        <div className="dialog-actions">
          <button className="secondary" onClick={step === 1 ? onClose : () => setStep(step - 1)}>
            {step === 1 ? 'Cancel' : 'Back'}
          </button>
          {step < 3 ? (
            <button disabled={step === 1 && !detailsValid} onClick={() => setStep(step + 1)}>
              Next
            </button>
          ) : (
            <button
              disabled={saving || !detailsValid || !authValid}
              onClick={() => {
                const auth =
                  authType === 'password'
                    ? { type: 'password' as const, password }
                    : {
                        type: 'private_key' as const,
                        privateKey,
                        passphrase: passphrase || undefined,
                      };
                onSave({
                  name: name.trim(),
                  hostname: hostname.trim(),
                  port,
                  username: username.trim(),
                  environment: envVal,
                  project: project.trim(),
                  category: category.trim(),
                  confirmFingerprint: testResult?.fingerprint,
                  auth,
                });
              }}
            >
              {saving ? 'Saving…' : 'Save server'}
            </button>
          )}
        </div>
      </div>
    </div>
  );
}

function ConfirmDialog({
  title,
  message,
  busy,
  onCancel,
  onConfirm,
}: {
  title: string;
  message: string;
  busy: boolean;
  onCancel: () => void;
  onConfirm: () => void;
}) {
  return (
    <div className="dialog-backdrop" role="dialog" aria-modal="true">
      <div className="dialog confirm">
        <h2>{title}</h2>
        <p>{message}</p>
        <div className="dialog-actions">
          <button className="secondary" onClick={onCancel}>
            Cancel
          </button>
          <button className="danger" disabled={busy} onClick={onConfirm}>
            {busy ? 'Deleting…' : 'Delete'}
          </button>
        </div>
      </div>
    </div>
  );
}
