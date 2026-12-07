'use client';
import { useMutation, useQuery } from '@tanstack/react-query';
import Link from 'next/link';
import { useParams } from 'next/navigation';
import { useCallback, useEffect, useState, type ChangeEvent, type DragEvent } from 'react';
import { API_BASE_URL, WS_BASE_URL, apiFetch } from '../../../../src/api';
import { formatBytes } from '../../../../src/format';
import { usePermission } from '../../../../src/usePermission';

type FileEntry = {
  name: string;
  path: string;
  type: 'directory' | 'file' | 'symlink' | 'other';
  size: number;
  permissions: string;
  modeOctal: string;
  owner: string;
  group: string;
  uid: number;
  gid: number;
  mtime: string;
};

type TransferItem = {
  transferId: string;
  filename: string;
  path: string;
  direction: 'upload' | 'download';
  status: 'running' | 'completed' | 'failed';
  bytesTransferred: number;
  totalBytes: number | null;
  percent: number | null;
  error?: string;
};

type EditorState = {
  path: string;
  content: string;
  originalContent: string;
  etag: string;
  mtime: number;
  permissions: string;
  conflict?: {
    currentEtag: string;
    currentMtime: number;
    currentContent: string;
  } | null;
};

type DeletePreview = {
  confirmToken: string;
  expiresAt: string;
  path: string;
  type: string;
  size: number;
};

function parentPosixPath(p: string): string {
  if (p === '/' || !p) return '/';
  const idx = p.lastIndexOf('/');
  return idx <= 0 ? '/' : p.slice(0, idx);
}

export default function ServerFilesPage() {
  const params = useParams<{ id: string }>();
  const serverId = Array.isArray(params?.id) ? params.id[0] : params?.id;
  const canRead = usePermission()('servers.read');
  const canWrite = usePermission()('files.write');
  const canDelete = usePermission()('files.delete');

  const [currentPath, setCurrentPath] = useState('/');
  const [pathInput, setPathInput] = useState('/');
  const [treeChildren, setTreeChildren] = useState<Record<string, FileEntry[]>>({});
  const [expandedDirs, setExpandedDirs] = useState<Set<string>>(() => new Set(['/']));
  const [transfers, setTransfers] = useState<Record<string, TransferItem>>({});
  const [editor, setEditor] = useState<EditorState | null>(null);
  const [editorError, setEditorError] = useState('');
  const [mkdirOpen, setMkdirOpen] = useState(false);
  const [newDirName, setNewDirName] = useState('');
  const [renameTarget, setRenameTarget] = useState<FileEntry | null>(null);
  const [renameValue, setRenameValue] = useState('');
  const [deletePreview, setDeletePreview] = useState<DeletePreview | null>(null);
  const [actionError, setActionError] = useState('');
  const [dragActive, setDragActive] = useState(false);

  const dirQuery = useQuery({
    queryKey: ['server-files', serverId, currentPath],
    enabled: Boolean(canRead && serverId),
    queryFn: async () => {
      const res = await apiFetch<{ path: string; entries: FileEntry[] }>(
        `/servers/${serverId}/files?path=${encodeURIComponent(currentPath)}`,
      );
      setTreeChildren((prev) => ({
        ...prev,
        [res.path]: res.entries.filter((e) => e.type === 'directory'),
      }));
      return res;
    },
  });

  useEffect(() => {
    setPathInput(currentPath);
  }, [currentPath]);

  useEffect(() => {
    if (!canRead || !serverId || typeof globalThis.WebSocket === 'undefined') return;
    let disposed = false;
    let ws: globalThis.WebSocket | null = null;
    let timer: ReturnType<typeof globalThis.setTimeout> | null = null;

    const connect = () => {
      if (disposed) return;
      ws = new globalThis.WebSocket(
        `${WS_BASE_URL}/ws/transfers?serverId=${encodeURIComponent(serverId)}`,
      );
      ws.onmessage = (event) => {
        try {
          const msg = JSON.parse(String(event.data)) as TransferItem & { type?: string };
          if (msg.type === 'transfer_progress') {
            setTransfers((prev) => ({
              ...prev,
              [msg.transferId]: {
                transferId: msg.transferId,
                filename: msg.filename,
                path: msg.path,
                direction: msg.direction,
                status: msg.status,
                bytesTransferred: msg.bytesTransferred,
                totalBytes: msg.totalBytes,
                percent: msg.percent,
                error: msg.error,
              },
            }));
          }
        } catch {
          // Ignore invalid JSON frames.
        }
      };
      ws.onclose = () => {
        if (!disposed) {
          timer = globalThis.setTimeout(connect, 2000);
        }
      };
    };
    connect();
    return () => {
      disposed = true;
      if (timer !== null) globalThis.clearTimeout(timer);
      ws?.close();
    };
  }, [canRead, serverId]);

  const navigateTo = useCallback((nextPath: string) => {
    setActionError('');
    setCurrentPath(nextPath || '/');
    setExpandedDirs((prev) => {
      const next = new Set(prev);
      const parts = nextPath.split('/').filter(Boolean);
      let acc = '';
      next.add('/');
      for (const p of parts) {
        acc += `/${p}`;
        next.add(acc);
      }
      return next;
    });
  }, []);

  const toggleTreeDir = async (dirPath: string) => {
    const next = new Set(expandedDirs);
    if (next.has(dirPath)) {
      next.delete(dirPath);
      setExpandedDirs(next);
      return;
    }
    next.add(dirPath);
    setExpandedDirs(next);
    if (!treeChildren[dirPath] && serverId) {
      const res = await apiFetch<{ path: string; entries: FileEntry[] }>(
        `/servers/${serverId}/files?path=${encodeURIComponent(dirPath)}`,
      ).catch(() => null);
      if (res) {
        setTreeChildren((prev) => ({
          ...prev,
          [dirPath]: res.entries.filter((e) => e.type === 'directory'),
        }));
      }
    }
  };

  const uploadFiles = async (fileList: globalThis.FileList | globalThis.File[]) => {
    const files = Array.from(fileList);
    if (files.length === 0 || !serverId) return;
    setActionError('');

    const batchId = `upl_${Date.now()}`;
    const form = new globalThis.FormData();
    files.forEach((f) => form.append('files', f, f.name));

    try {
      const response = await fetch(
        `${API_BASE_URL}/servers/${serverId}/files/upload?path=${encodeURIComponent(currentPath)}&transferId=${encodeURIComponent(batchId)}`,
        {
          method: 'POST',
          credentials: 'include',
          body: form,
        },
      );
      if (!response.ok) {
        const body = (await response.json().catch(() => ({}))) as { error?: string };
        throw new Error(body.error ?? `Upload failed (${response.status})`);
      }
      await dirQuery.refetch();
    } catch (err) {
      setActionError(err instanceof Error ? err.message : 'Upload failed');
    }
  };

  const handleFileInput = (e: ChangeEvent<globalThis.HTMLInputElement>) => {
    if (e.target.files) {
      void uploadFiles(e.target.files);
      e.target.value = '';
    }
  };

  const handleDropUpload = (e: DragEvent<HTMLDivElement>) => {
    e.preventDefault();
    setDragActive(false);
    if (canWrite && e.dataTransfer.files?.length) {
      void uploadFiles(e.dataTransfer.files);
    }
  };

  const openEditor = async (entry: FileEntry) => {
    if (!serverId) return;
    setEditorError('');
    try {
      const res = await apiFetch<{
        path: string;
        content: string;
        etag: string;
        mtime: number;
        permissions: string;
      }>(`/servers/${serverId}/files/content?path=${encodeURIComponent(entry.path)}`);
      setEditor({
        path: res.path,
        content: res.content,
        originalContent: res.content,
        etag: res.etag,
        mtime: res.mtime,
        permissions: res.permissions,
        conflict: null,
      });
    } catch (err) {
      setActionError(err instanceof Error ? err.message : 'Unable to open file');
    }
  };

  const saveEditor = async (force = false) => {
    if (!editor || !serverId) return;
    setEditorError('');
    const response = await fetch(`${API_BASE_URL}/servers/${serverId}/files/content`, {
      method: 'PUT',
      credentials: 'include',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        path: editor.path,
        content: editor.content,
        expectedEtag: editor.etag,
        expectedMtime: editor.mtime,
        force,
      }),
    });
    const body = (await response.json().catch(() => ({}))) as {
      error?: string;
      code?: string;
      etag?: string;
      mtime?: number;
      currentEtag?: string;
      currentMtime?: number;
      currentContent?: string;
    };
    if (response.status === 409 && body.code === 'conflict') {
      setEditor({
        ...editor,
        conflict: {
          currentEtag: body.currentEtag ?? '',
          currentMtime: body.currentMtime ?? 0,
          currentContent: body.currentContent ?? '',
        },
      });
      return;
    }
    if (!response.ok) {
      setEditorError(body.error ?? 'Save failed');
      return;
    }
    setEditor({
      ...editor,
      originalContent: editor.content,
      etag: body.etag ?? editor.etag,
      mtime: body.mtime ?? editor.mtime,
      conflict: null,
    });
    void dirQuery.refetch();
  };

  const mkdirMutation = useMutation({
    mutationFn: () =>
      apiFetch(`/servers/${serverId}/files/mkdir`, {
        method: 'POST',
        body: JSON.stringify({ parentPath: currentPath, name: newDirName }),
      }),
    onSuccess: () => {
      setMkdirOpen(false);
      setNewDirName('');
      void dirQuery.refetch();
    },
    onError: (err) => setActionError(err.message),
  });

  const renameMutation = useMutation({
    mutationFn: () =>
      apiFetch(`/servers/${serverId}/files/rename`, {
        method: 'POST',
        body: JSON.stringify({ path: renameTarget?.path, newName: renameValue }),
      }),
    onSuccess: () => {
      setRenameTarget(null);
      setRenameValue('');
      void dirQuery.refetch();
    },
    onError: (err) => setActionError(err.message),
  });

  const requestDeleteToken = async (entry: FileEntry) => {
    if (!serverId) return;
    setActionError('');
    try {
      const preview = await apiFetch<DeletePreview>(`/servers/${serverId}/files/delete-token`, {
        method: 'POST',
        body: JSON.stringify({ path: entry.path }),
      });
      setDeletePreview(preview);
    } catch (err) {
      setActionError(err instanceof Error ? err.message : 'Unable to prepare delete');
    }
  };

  const deleteMutation = useMutation({
    mutationFn: () =>
      apiFetch(`/servers/${serverId}/files`, {
        method: 'DELETE',
        body: JSON.stringify({
          path: deletePreview?.path,
          confirmToken: deletePreview?.confirmToken,
        }),
      }),
    onSuccess: () => {
      setDeletePreview(null);
      void dirQuery.refetch();
    },
    onError: (err) => setActionError(err.message),
  });

  const downloadFile = (entry: FileEntry) => {
    if (!serverId) return;
    const tid = `dl_${Date.now()}`;
    const url = `${API_BASE_URL}/servers/${serverId}/files/download?path=${encodeURIComponent(entry.path)}&transferId=${encodeURIComponent(tid)}`;
    const a = document.createElement('a');
    a.href = url;
    a.download = entry.name;
    a.click();
  };

  if (!canRead) {
    return (
      <section>
        <h1>Remote Files</h1>
        <div className="error-state">Permission required: servers.read</div>
      </section>
    );
  }

  const renderDirBranch = (dirPath: string, label: string, depth = 0) => {
    const isExpanded = expandedDirs.has(dirPath);
    const children = treeChildren[dirPath] ?? [];
    const isActive = currentPath === dirPath;
    return (
      <div key={dirPath}>
        <div
          className={`tree-node ${isActive ? 'active' : ''}`}
          style={{ paddingLeft: `${0.4 + depth * 0.8}rem` }}
        >
          <button type="button" className="tree-toggle" onClick={() => void toggleTreeDir(dirPath)}>
            {isExpanded ? '▾' : '▸'}
          </button>
          <button type="button" className="tree-label" onClick={() => navigateTo(dirPath)}>
            <span>{label}</span>
          </button>
        </div>
        {isExpanded && children.map((child) => renderDirBranch(child.path, child.name, depth + 1))}
      </div>
    );
  };

  const entries = dirQuery.data?.entries ?? [];
  const transferList = Object.values(transfers).slice(-6).reverse();
  const pathSegments = currentPath.split('/').filter(Boolean);

  return (
    <section>
      <div className="breadcrumb">
        <Link href={`/servers/${serverId}/overview`}>← Back to server overview</Link>
      </div>

      <div className="page-heading">
        <div>
          <h1>Remote Files (SFTP)</h1>
          <p>Browse, stream uploads/downloads, and edit configuration files</p>
        </div>
        <div className="actions">
          <button className="secondary" onClick={() => void dirQuery.refetch()}>
            Refresh
          </button>
          {canWrite && (
            <button className="secondary" onClick={() => setMkdirOpen(true)}>
              New folder
            </button>
          )}
          {canWrite && (
            <label
              style={{
                display: 'inline-flex',
                alignItems: 'center',
                background: 'var(--primary)',
                color: 'white',
                padding: '0.65rem 0.9rem',
                borderRadius: 8,
                cursor: 'pointer',
              }}
            >
              Upload files
              <input type="file" multiple style={{ display: 'none' }} onChange={handleFileInput} />
            </label>
          )}
        </div>
      </div>

      {actionError && <div className="error-state">{actionError}</div>}

      <div className="org-layout">
        <aside className="org-sidebar">
          <div className="org-panel">
            <div className="org-panel-header">
              <strong>Directory Tree</strong>
            </div>
            <div className="tree-list">{renderDirBranch('/', '/')}</div>
          </div>

          {transferList.length > 0 && (
            <div className="org-panel">
              <div className="org-panel-header">
                <strong>Transfers</strong>
              </div>
              <div style={{ display: 'grid', gap: '0.55rem' }}>
                {transferList.map((tr) => (
                  <div key={tr.transferId} style={{ fontSize: '0.82rem' }}>
                    <div style={{ display: 'flex', justifyContent: 'space-between' }}>
                      <strong>
                        {tr.direction === 'upload' ? '↑' : '↓'} {tr.filename}
                      </strong>
                      <span>
                        {tr.status === 'completed'
                          ? 'Done'
                          : tr.status === 'failed'
                            ? 'Failed'
                            : tr.percent != null
                              ? `${tr.percent}%`
                              : formatBytes(tr.bytesTransferred)}
                      </span>
                    </div>
                    <div className="usage-bar" style={{ marginTop: 4 }}>
                      <div
                        className={`usage-bar-fill ${tr.status === 'failed' ? 'danger' : ''}`}
                        style={{
                          width: `${tr.percent ?? (tr.status === 'completed' ? 100 : 40)}%`,
                        }}
                      />
                    </div>
                    {tr.error && <small style={{ color: 'var(--danger)' }}>{tr.error}</small>}
                  </div>
                ))}
              </div>
            </div>
          )}
        </aside>

        <div
          className="org-main"
          onDragOver={(e) => {
            if (!canWrite) return;
            e.preventDefault();
            setDragActive(true);
          }}
          onDragLeave={() => setDragActive(false)}
          onDrop={handleDropUpload}
        >
          <form
            className="tab-toolbar"
            onSubmit={(e) => {
              e.preventDefault();
              navigateTo(pathInput);
            }}
          >
            <div className="actions" style={{ flexWrap: 'wrap' }}>
              <button
                type="button"
                className="secondary"
                disabled={currentPath === '/'}
                onClick={() => navigateTo(parentPosixPath(currentPath))}
              >
                ↑ Up
              </button>
              <button type="button" className="secondary" onClick={() => navigateTo('/')}>
                /
              </button>
              {pathSegments.map((seg, i) => {
                const segPath = `/${pathSegments.slice(0, i + 1).join('/')}`;
                return (
                  <button
                    key={segPath}
                    type="button"
                    className="secondary"
                    onClick={() => navigateTo(segPath)}
                  >
                    {seg}
                  </button>
                );
              })}
            </div>
            <div className="actions">
              <input
                aria-label="Remote path"
                value={pathInput}
                onChange={(e) => setPathInput(e.target.value)}
                style={{ minWidth: 240 }}
              />
              <button type="submit" className="secondary">
                Go
              </button>
            </div>
          </form>

          {dragActive && (
            <div className="success-state" style={{ marginBottom: '0.75rem' }}>
              Drop files here to upload to <code>{currentPath}</code>
            </div>
          )}

          {dirQuery.isLoading && <div className="loading-state">Loading {currentPath}…</div>}
          {dirQuery.isError && (
            <div className="error-state">Unable to list directory: {dirQuery.error.message}</div>
          )}

          {!dirQuery.isLoading && !dirQuery.isError && (
            <div className="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th>Name</th>
                    <th>Permissions</th>
                    <th>Owner</th>
                    <th>Group</th>
                    <th>Size</th>
                    <th>Modified</th>
                    <th>Actions</th>
                  </tr>
                </thead>
                <tbody>
                  {entries.map((entry) => (
                    <tr key={entry.path}>
                      <td>
                        {entry.type === 'directory' ? (
                          <button
                            type="button"
                            className="tree-label"
                            style={{ fontWeight: 600 }}
                            onClick={() => navigateTo(entry.path)}
                          >
                            📁 {entry.name}
                          </button>
                        ) : (
                          <span>
                            {entry.type === 'symlink' ? '🔗' : '📄'} {entry.name}
                          </span>
                        )}
                      </td>
                      <td>
                        <code title={`Mode ${entry.modeOctal}`}>{entry.permissions}</code>
                      </td>
                      <td>{entry.owner}</td>
                      <td>{entry.group}</td>
                      <td>{entry.type === 'directory' ? '—' : formatBytes(entry.size)}</td>
                      <td>{new Date(entry.mtime).toLocaleString()}</td>
                      <td className="actions">
                        {entry.type === 'file' && (
                          <button
                            type="button"
                            className="secondary"
                            onClick={() => void openEditor(entry)}
                          >
                            Edit
                          </button>
                        )}
                        {entry.type === 'file' && (
                          <button
                            type="button"
                            className="secondary"
                            onClick={() => downloadFile(entry)}
                          >
                            Download
                          </button>
                        )}
                        {canWrite && (
                          <button
                            type="button"
                            className="secondary"
                            onClick={() => {
                              setRenameTarget(entry);
                              setRenameValue(entry.name);
                            }}
                          >
                            Rename
                          </button>
                        )}
                        {canDelete && (
                          <button
                            type="button"
                            className="danger"
                            onClick={() => void requestDeleteToken(entry)}
                          >
                            Delete
                          </button>
                        )}
                      </td>
                    </tr>
                  ))}
                  {entries.length === 0 && (
                    <tr>
                      <td colSpan={7}>Directory is empty.</td>
                    </tr>
                  )}
                </tbody>
              </table>
            </div>
          )}
        </div>
      </div>

      {editor && (
        <div className="dialog-backdrop" role="dialog" aria-modal="true">
          <div className="dialog import-dialog">
            <div className="dialog-heading">
              <div>
                <small>
                  {editor.permissions} ·{' '}
                  {editor.content !== editor.originalContent ? 'Unsaved changes' : 'Saved'}
                </small>
                <h2>{editor.path}</h2>
              </div>
              <button className="icon-button" onClick={() => setEditor(null)} aria-label="Close">
                ×
              </button>
            </div>

            {editor.conflict && (
              <div className="error-state">
                <strong>Save conflict detected:</strong> this file was modified on the server while
                you were editing it.
                <div className="actions" style={{ marginTop: '0.5rem' }}>
                  <button
                    type="button"
                    className="secondary"
                    onClick={() =>
                      setEditor({
                        ...editor,
                        content: editor.conflict!.currentContent,
                        originalContent: editor.conflict!.currentContent,
                        etag: editor.conflict!.currentEtag,
                        mtime: editor.conflict!.currentMtime,
                        conflict: null,
                      })
                    }
                  >
                    Reload remote version
                  </button>
                  <button type="button" className="danger" onClick={() => void saveEditor(true)}>
                    Overwrite remote file
                  </button>
                </div>
              </div>
            )}

            {editorError && <div className="error-state">{editorError}</div>}

            <textarea
              aria-label="File editor content"
              rows={20}
              value={editor.content}
              readOnly={!canWrite}
              onChange={(e) => setEditor({ ...editor, content: e.target.value })}
              style={{
                fontFamily: 'ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace',
                fontSize: '0.88rem',
              }}
            />

            <div className="dialog-actions">
              <button type="button" className="secondary" onClick={() => setEditor(null)}>
                Close
              </button>
              {canWrite && (
                <button type="button" onClick={() => void saveEditor(false)}>
                  Save file
                </button>
              )}
            </div>
          </div>
        </div>
      )}

      {mkdirOpen && (
        <div className="dialog-backdrop" role="dialog" aria-modal="true">
          <div className="dialog confirm">
            <h2>Create Folder</h2>
            <p>
              Parent: <code>{currentPath}</code>
            </p>
            <label>
              Folder name
              <input
                aria-label="Folder name"
                value={newDirName}
                onChange={(e) => setNewDirName(e.target.value)}
              />
            </label>
            <div className="dialog-actions">
              <button className="secondary" onClick={() => setMkdirOpen(false)}>
                Cancel
              </button>
              <button
                disabled={!newDirName.trim() || mkdirMutation.isPending}
                onClick={() => mkdirMutation.mutate()}
              >
                Create
              </button>
            </div>
          </div>
        </div>
      )}

      {renameTarget && (
        <div className="dialog-backdrop" role="dialog" aria-modal="true">
          <div className="dialog confirm">
            <h2>Rename</h2>
            <p>
              Current: <code>{renameTarget.path}</code>
            </p>
            <label>
              New name
              <input
                aria-label="New name"
                value={renameValue}
                onChange={(e) => setRenameValue(e.target.value)}
              />
            </label>
            <div className="dialog-actions">
              <button className="secondary" onClick={() => setRenameTarget(null)}>
                Cancel
              </button>
              <button
                disabled={!renameValue.trim() || renameMutation.isPending}
                onClick={() => renameMutation.mutate()}
              >
                Rename
              </button>
            </div>
          </div>
        </div>
      )}

      {deletePreview && (
        <div className="dialog-backdrop" role="dialog" aria-modal="true">
          <div className="dialog confirm">
            <h2>Confirm Delete</h2>
            <p>
              Permanently delete {deletePreview.type} <code>{deletePreview.path}</code> (
              {formatBytes(deletePreview.size)})?
            </p>
            <small style={{ color: 'var(--muted)' }}>
              Confirmation token: <code>{deletePreview.confirmToken.slice(0, 14)}…</code>
            </small>
            <div className="dialog-actions">
              <button className="secondary" onClick={() => setDeletePreview(null)}>
                Cancel
              </button>
              <button
                className="danger"
                disabled={deleteMutation.isPending}
                onClick={() => deleteMutation.mutate()}
              >
                {deleteMutation.isPending ? 'Deleting…' : 'Confirm Delete'}
              </button>
            </div>
          </div>
        </div>
      )}
    </section>
  );
}
