'use client';
import { useMutation, useQuery } from '@tanstack/react-query';
import { useEffect, useMemo, useRef, useState } from 'react';
import { WS_BASE_URL, apiFetch } from '../../src/api';
import { usePermission } from '../../src/usePermission';

interface PlaybookRow {
  id: string;
  name: string;
  description: string;
  playbook_yaml: string;
  default_extra_vars: Record<string, unknown>;
  tags: string[];
  updated_at: string;
}

interface ServerSummary {
  id: string;
  name: string;
  hostname: string;
  environment?: string | null;
  os?: string | null;
}

interface PlayRecapStats {
  hosts: Record<
    string,
    {
      ok: number;
      changed: number;
      unreachable: number;
      failed: number;
      skipped: number;
    }
  >;
  totals: {
    ok: number;
    changed: number;
    unreachable: number;
    failed: number;
    skipped: number;
  };
}

interface AnsibleRunRow {
  id: string;
  playbook_id: string | null;
  playbook_name: string;
  mode: 'check' | 'apply';
  status: 'pending' | 'running' | 'succeeded' | 'failed';
  server_ids: string[];
  ephemeral_creds_cleaned: boolean;
  exit_code: number | null;
  container_image: string;
  stdout?: string;
  stderr?: string;
  stats?: PlayRecapStats;
  inventory_summary?: {
    hostCount: number;
    groups: Record<string, string[]>;
  };
  check_run_id?: string | null;
  started_at: string;
  finished_at: string | null;
}

interface InventoryPreview {
  targetServerIds: string[];
  inventory: Record<string, unknown>;
  summary: {
    hostCount: number;
    groups: Record<string, string[]>;
  };
}

interface AnsibleWsEvent {
  type: 'connected' | 'ansible_log' | 'ansible_status';
  runId?: string;
  mode?: 'check' | 'apply';
  stream?: 'stdout' | 'stderr';
  chunk?: string;
  status?: 'pending' | 'running' | 'succeeded' | 'failed';
  ephemeralCredsCleaned?: boolean;
  approvalToken?: string;
  stats?: PlayRecapStats;
}

const SAMPLE_PLAYBOOK_YAML = `---
- name: Baseline ServerHub Health & Marker Playbook
  hosts: all
  become: true
  tasks:
    - name: Verify host connectivity with ping
      ansible.builtin.ping:

    - name: Gather minimal facts
      ansible.builtin.setup:
        gather_subset:
          - min

    - name: Ensure /etc/motd.d/serverhub banner is present
      ansible.builtin.copy:
        dest: /etc/motd.d/99-serverhub
        mode: '0644'
        content: "Managed by ServerHub Ansible ({{ banner_env | default('fleet') }})\\n"
`;

export default function AnsiblePage() {
  const canRead = usePermission()('servers.read');
  const canReadJobs = usePermission()('jobs.read');
  const canManage = usePermission()('scripts.manage');

  const [tab, setTab] = useState<'runner' | 'playbooks' | 'history'>('runner');
  const [notice, setNotice] = useState('');
  const [errorMsg, setErrorMsg] = useState('');

  // Playbook editor state
  const [editorOpen, setEditorOpen] = useState(false);
  const [editingId, setEditingId] = useState<string | null>(null);
  const [pbName, setPbName] = useState('');
  const [pbDesc, setPbDesc] = useState('');
  const [pbYaml, setPbYaml] = useState(SAMPLE_PLAYBOOK_YAML);
  const [pbTagsCsv, setPbTagsCsv] = useState('');

  // Run & inventory state
  const [selectedPlaybookId, setSelectedPlaybookId] = useState('');
  const [selectedServerIds, setSelectedServerIds] = useState<string[]>([]);
  const [envFilter, setEnvFilter] = useState('');
  const [extraVarsJson, setExtraVarsJson] = useState('{"banner_env": "verified"}');
  const [inventoryPreview, setInventoryPreview] = useState<InventoryPreview | null>(null);

  // Check -> Apply approval state
  const [pendingCheckRunId, setPendingCheckRunId] = useState<string | null>(null);
  const [approvalToken, setApprovalToken] = useState<string | null>(null);
  const [approvalConfirmed, setApprovalConfirmed] = useState(false);

  // Active run & streaming output
  const [activeRunId, setActiveRunId] = useState<string | null>(null);
  const [liveOutput, setLiveOutput] = useState('');
  const [liveStatus, setLiveStatus] = useState('');

  const serversQuery = useQuery({
    queryKey: ['ansible-servers'],
    enabled: canRead,
    queryFn: () => apiFetch<ServerSummary[]>('/servers'),
  });

  const playbooksQuery = useQuery({
    queryKey: ['ansible-playbooks'],
    enabled: canRead,
    queryFn: () => apiFetch<PlaybookRow[]>('/ansible/playbooks'),
  });

  const runsQuery = useQuery({
    queryKey: ['ansible-runs'],
    enabled: canRead && canReadJobs,
    queryFn: () => apiFetch<AnsibleRunRow[]>('/ansible/runs'),
  });

  const runDetailQuery = useQuery({
    queryKey: ['ansible-run-detail', activeRunId],
    enabled: Boolean(canRead && canReadJobs && activeRunId),
    queryFn: () => apiFetch<AnsibleRunRow>(`/ansible/runs/${activeRunId}`),
  });

  const runsRefetchRef = useRef(runsQuery.refetch);
  const detailRefetchRef = useRef(runDetailQuery.refetch);
  runsRefetchRef.current = runsQuery.refetch;
  detailRefetchRef.current = runDetailQuery.refetch;

  // Live /ws/ansible streaming
  useEffect(() => {
    if (!canRead || !canReadJobs) return;
    let closed = false;
    let socket: globalThis.WebSocket | null = null;
    let timer: ReturnType<typeof globalThis.setTimeout> | null = null;

    const connect = () => {
      if (closed) return;
      const ws = new globalThis.WebSocket(`${WS_BASE_URL}/ws/ansible`);
      socket = ws;

      ws.onmessage = (msg) => {
        try {
          const ev = JSON.parse(String(msg.data)) as AnsibleWsEvent;
          if (ev.type === 'ansible_log' && ev.chunk && ev.runId === activeRunId) {
            setLiveOutput((prev) => `${prev}${ev.chunk}`);
          } else if (ev.type === 'ansible_status' && ev.runId) {
            if (ev.runId === activeRunId && ev.status) {
              setLiveStatus(ev.status);
            }
            if (ev.status === 'succeeded' || ev.status === 'failed') {
              void runsRefetchRef.current();
              if (ev.runId === activeRunId) {
                void detailRefetchRef.current();
              }
            }
          }
        } catch {
          // ignore malformed messages
        }
      };

      ws.onclose = () => {
        if (!closed) {
          timer = globalThis.setTimeout(connect, 2500);
        }
      };
    };

    connect();
    return () => {
      closed = true;
      if (timer) globalThis.clearTimeout(timer);
      socket?.close();
    };
  }, [activeRunId, canRead, canReadJobs]);

  function parseExtraVars(): Record<string, unknown> {
    const trimmed = extraVarsJson.trim();
    if (!trimmed) return {};
    const parsed = JSON.parse(trimmed) as unknown;
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
      throw new Error('Extra variables must be a JSON object');
    }
    return parsed as Record<string, unknown>;
  }

  function clearApprovalState() {
    setPendingCheckRunId(null);
    setApprovalToken(null);
    setApprovalConfirmed(false);
  }

  const savePlaybookMutation = useMutation({
    mutationFn: () => {
      const tags = pbTagsCsv
        .split(',')
        .map((t) => t.trim())
        .filter(Boolean);
      const payload = {
        name: pbName.trim(),
        description: pbDesc.trim(),
        playbookYaml: pbYaml,
        tags,
      };
      if (editingId) {
        return apiFetch<PlaybookRow>(`/ansible/playbooks/${editingId}`, {
          method: 'PATCH',
          body: JSON.stringify(payload),
        });
      }
      return apiFetch<PlaybookRow>('/ansible/playbooks', {
        method: 'POST',
        body: JSON.stringify(payload),
      });
    },
    onSuccess: (saved) => {
      setErrorMsg('');
      setNotice(`Saved playbook "${saved.name}".`);
      setEditorOpen(false);
      setEditingId(null);
      setSelectedPlaybookId(saved.id);
      void playbooksQuery.refetch();
    },
    onError: (err: Error) => setErrorMsg(err.message),
  });

  const deletePlaybookMutation = useMutation({
    mutationFn: (id: string) => apiFetch(`/ansible/playbooks/${id}`, { method: 'DELETE' }),
    onSuccess: () => {
      setNotice('Playbook deleted.');
      void playbooksQuery.refetch();
    },
    onError: (err: Error) => setErrorMsg(err.message),
  });

  const previewInventoryMutation = useMutation({
    mutationFn: () =>
      apiFetch<InventoryPreview>('/ansible/inventory/preview', {
        method: 'POST',
        body: JSON.stringify({ serverIds: selectedServerIds }),
      }),
    onSuccess: (res) => {
      setErrorMsg('');
      setInventoryPreview(res);
    },
    onError: (err: Error) => setErrorMsg(err.message),
  });

  const runCheckMutation = useMutation({
    mutationFn: () => {
      const extraVars = parseExtraVars();
      setLiveOutput('');
      setLiveStatus('running');
      clearApprovalState();
      return apiFetch<{ run: AnsibleRunRow; approvalToken?: string }>(
        `/ansible/playbooks/${selectedPlaybookId}/run`,
        {
          method: 'POST',
          body: JSON.stringify({
            mode: 'check',
            serverIds: selectedServerIds,
            extraVars,
          }),
        },
      );
    },
    onSuccess: (res) => {
      const combinedOutput = [res.run.stdout, res.run.stderr].filter(Boolean).join('\n');
      setActiveRunId(res.run.id);
      setLiveStatus(res.run.status);
      setLiveOutput(combinedOutput);
      if (res.run.status === 'succeeded' && res.approvalToken) {
        setErrorMsg('');
        setPendingCheckRunId(res.run.id);
        setApprovalToken(res.approvalToken);
        setNotice(
          'Check mode (dry run) succeeded with ephemeral credentials removed. Review output and approve the real run below.',
        );
      } else if (res.run.status === 'failed') {
        setNotice('');
        setErrorMsg(
          `Check mode failed (ephemeral credentials cleaned: ${res.run.ephemeral_creds_cleaned ? 'yes' : 'no'}). See Execution Output below.`,
        );
      } else {
        setErrorMsg('');
        setNotice(
          `Check mode finished with status "${res.run.status}" (ephemeral credentials cleaned: ${res.run.ephemeral_creds_cleaned ? 'yes' : 'no'}).`,
        );
      }
      void runsQuery.refetch();
    },
    onError: (err: Error) => {
      setLiveStatus('failed');
      setErrorMsg(err.message);
    },
  });

  const runApplyMutation = useMutation({
    mutationFn: () => {
      if (!pendingCheckRunId || !approvalToken) {
        throw new Error('Run check mode first before applying');
      }
      const extraVars = parseExtraVars();
      setLiveOutput('');
      setLiveStatus('running');
      return apiFetch<{ run: AnsibleRunRow }>(`/ansible/playbooks/${selectedPlaybookId}/run`, {
        method: 'POST',
        body: JSON.stringify({
          mode: 'apply',
          serverIds: selectedServerIds,
          extraVars,
          checkRunId: pendingCheckRunId,
          approvalToken,
          approved: true,
        }),
      });
    },
    onSuccess: (res) => {
      const combinedOutput = [res.run.stdout, res.run.stderr].filter(Boolean).join('\n');
      clearApprovalState();
      setActiveRunId(res.run.id);
      setLiveStatus(res.run.status);
      setLiveOutput(combinedOutput);
      if (res.run.status === 'failed') {
        setNotice('');
        setErrorMsg(
          'Ansible apply run failed (ephemeral credentials wiped). See Execution Output below.',
        );
      } else {
        setErrorMsg('');
        setNotice(
          `Real Ansible apply run finished with status "${res.run.status}" and ephemeral credentials wiped from disk.`,
        );
      }
      void runsQuery.refetch();
    },
    onError: (err: Error) => {
      setLiveStatus('failed');
      setErrorMsg(err.message);
    },
  });

  const servers = serversQuery.data ?? [];
  const filteredServers = useMemo(() => {
    if (!envFilter) return servers;
    return servers.filter((s) => (s.environment ?? '').toLowerCase() === envFilter.toLowerCase());
  }, [servers, envFilter]);

  const playbooks = playbooksQuery.data ?? [];
  const runs = runsQuery.data ?? [];

  if (!canRead) {
    return (
      <section>
        <h1>Ansible Automation</h1>
        <div className="error-state">
          You lack the <code>servers.read</code> permission required to view Ansible automation.
        </div>
      </section>
    );
  }

  const displayedRun = runDetailQuery.data;

  return (
    <section>
      <div className="page-heading" style={{ marginBottom: '0.85rem' }}>
        <div>
          <h1>Ansible Playbooks &amp; Dynamic Inventory</h1>
          <p>
            Automate tasks across multiple servers safely using YAML playbooks and live inventory.
          </p>
        </div>
        <div className="actions">
          {canManage && (
            <button
              className="sub-btn-tint"
              onClick={() => {
                setErrorMsg('');
                setNotice('');
                setEditingId(null);
                setPbName('Baseline Fleet Setup');
                setPbDesc('Ping hosts and apply ServerHub banner');
                setPbYaml(SAMPLE_PLAYBOOK_YAML);
                setPbTagsCsv('baseline');
                setTab('playbooks');
                setEditorOpen(true);
              }}
            >
              + New Playbook
            </button>
          )}
        </div>
      </div>

      <div className="sub-guide-strip">
        <div className="sub-guide-step">
          <span className="sub-guide-num">1</span>
          <div>
            <strong>Pick Playbook &amp; Hosts</strong>
            <span>Choose a playbook and tick which servers to include.</span>
          </div>
        </div>
        <div className="sub-guide-step">
          <span className="sub-guide-num">2</span>
          <div>
            <strong>Run Dry Check (--check)</strong>
            <span>Test what would change without modifying any server.</span>
          </div>
        </div>
        <div className="sub-guide-step">
          <span className="sub-guide-num">3</span>
          <div>
            <strong>Approve &amp; Apply</strong>
            <span>Confirm to run for real in an isolated container.</span>
          </div>
        </div>
      </div>

      {notice && <div className="success-state">{notice}</div>}
      {errorMsg && <div className="error-state">{errorMsg}</div>}

      <div className="tabs" role="tablist" style={{ marginBottom: 16 }}>
        <button
          role="tab"
          aria-selected={tab === 'runner'}
          className={`tab-button ${tab === 'runner' ? 'active' : ''}`}
          onClick={() => setTab('runner')}
        >
          Run Playbook (Check → Apply)
        </button>
        <button
          role="tab"
          aria-selected={tab === 'playbooks'}
          className={`tab-button ${tab === 'playbooks' ? 'active' : ''}`}
          onClick={() => setTab('playbooks')}
        >
          Playbooks ({playbooks.length})
        </button>
        <button
          role="tab"
          aria-selected={tab === 'history'}
          className={`tab-button ${tab === 'history' ? 'active' : ''}`}
          onClick={() => setTab('history')}
        >
          Run History ({runs.length})
        </button>
      </div>

      {tab === 'playbooks' && (
        <div style={{ display: 'grid', gap: 16 }}>
          {editorOpen && canManage && (
            <div className="panel">
              <div className="page-heading" style={{ marginBottom: 10 }}>
                <h2 style={{ margin: 0 }}>{editingId ? 'Edit Playbook' : 'Create Playbook'}</h2>
                <button className="secondary" onClick={() => setEditorOpen(false)}>
                  Close
                </button>
              </div>
              <div className="grid-2" style={{ gap: 12 }}>
                <div>
                  <label>Playbook Name</label>
                  <input value={pbName} onChange={(e) => setPbName(e.target.value)} />
                </div>
                <div>
                  <label>Description</label>
                  <input value={pbDesc} onChange={(e) => setPbDesc(e.target.value)} />
                </div>
              </div>
              <div style={{ marginTop: 10 }}>
                <label>Tags (comma-separated)</label>
                <input value={pbTagsCsv} onChange={(e) => setPbTagsCsv(e.target.value)} />
              </div>
              <div style={{ marginTop: 10 }}>
                <label>Playbook YAML</label>
                <textarea
                  rows={12}
                  value={pbYaml}
                  onChange={(e) => setPbYaml(e.target.value)}
                  style={{ fontFamily: 'monospace', width: '100%' }}
                />
              </div>
              <div style={{ marginTop: 12, display: 'flex', gap: 8 }}>
                <button
                  disabled={savePlaybookMutation.isPending}
                  onClick={() => savePlaybookMutation.mutate()}
                >
                  {savePlaybookMutation.isPending ? 'Saving...' : 'Save Playbook'}
                </button>
                <button className="secondary" onClick={() => setEditorOpen(false)}>
                  Cancel
                </button>
              </div>
            </div>
          )}

          <div className="panel">
            <table>
              <thead>
                <tr>
                  <th>Name</th>
                  <th>Tags</th>
                  <th>Updated</th>
                  <th>Actions</th>
                </tr>
              </thead>
              <tbody>
                {playbooks.map((pb) => (
                  <tr key={pb.id}>
                    <td>
                      <strong>{pb.name}</strong>
                      {pb.description && (
                        <div className="muted" style={{ fontSize: 12 }}>
                          {pb.description}
                        </div>
                      )}
                    </td>
                    <td>{pb.tags.length > 0 ? pb.tags.join(', ') : '—'}</td>
                    <td>{new Date(pb.updated_at).toLocaleString()}</td>
                    <td>
                      <div className="actions">
                        <button
                          onClick={() => {
                            clearApprovalState();
                            setSelectedPlaybookId(pb.id);
                            setTab('runner');
                          }}
                        >
                          Select & Run
                        </button>
                        {canManage && (
                          <>
                            <button
                              className="secondary"
                              onClick={() => {
                                setEditingId(pb.id);
                                setPbName(pb.name);
                                setPbDesc(pb.description);
                                setPbYaml(pb.playbook_yaml);
                                setPbTagsCsv(pb.tags.join(', '));
                                setEditorOpen(true);
                              }}
                            >
                              Edit
                            </button>
                            <button
                              className="secondary"
                              onClick={() => deletePlaybookMutation.mutate(pb.id)}
                            >
                              Delete
                            </button>
                          </>
                        )}
                      </div>
                    </td>
                  </tr>
                ))}
                {playbooks.length === 0 && (
                  <tr>
                    <td colSpan={4} className="muted">
                      No playbooks stored yet. Create one using &ldquo;+ New Playbook&rdquo;.
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {tab === 'runner' && (
        <div style={{ display: 'grid', gap: 16 }}>
          <div className="panel">
            <h2 style={{ marginTop: 0 }}>Configure Run & Generate Dynamic Inventory</h2>
            <div className="grid-2" style={{ gap: 14 }}>
              <label>
                Playbook
                <select
                  value={selectedPlaybookId}
                  onChange={(e) => {
                    clearApprovalState();
                    setSelectedPlaybookId(e.target.value);
                  }}
                >
                  <option value="">Choose a playbook...</option>
                  {playbooks.map((pb) => (
                    <option key={pb.id} value={pb.id}>
                      {pb.name}
                    </option>
                  ))}
                </select>
              </label>
              <label>
                Extra Variables (JSON)
                <input
                  value={extraVarsJson}
                  onChange={(e) => {
                    clearApprovalState();
                    setExtraVarsJson(e.target.value);
                  }}
                  style={{ fontFamily: 'var(--font-mono)' }}
                />
              </label>
            </div>

            <div style={{ marginTop: 16 }}>
              <div
                style={{
                  display: 'flex',
                  justifyContent: 'space-between',
                  alignItems: 'center',
                  flexWrap: 'wrap',
                  gap: 10,
                  marginBottom: 10,
                }}
              >
                <strong>Target Inventory Servers ({selectedServerIds.length} selected)</strong>
                <div style={{ display: 'flex', alignItems: 'center', flexWrap: 'wrap', gap: 8 }}>
                  <select
                    value={envFilter}
                    onChange={(e) => setEnvFilter(e.target.value)}
                    style={{ width: 'auto', minWidth: 170 }}
                  >
                    <option value="">All Environments</option>
                    <option value="Production">Production</option>
                    <option value="Development">Development</option>
                    <option value="Testing">Testing</option>
                    <option value="Backup">Backup</option>
                  </select>
                  <button
                    type="button"
                    className="secondary"
                    onClick={() => {
                      clearApprovalState();
                      setSelectedServerIds(filteredServers.map((s) => s.id));
                    }}
                  >
                    Select Visible
                  </button>
                  <button
                    type="button"
                    className="secondary"
                    disabled={selectedServerIds.length === 0 || previewInventoryMutation.isPending}
                    onClick={() => previewInventoryMutation.mutate()}
                  >
                    Preview Dynamic Inventory
                  </button>
                </div>
              </div>

              <div style={{ display: 'flex', flexWrap: 'wrap', gap: 8 }}>
                {filteredServers.map((srv) => {
                  const checked = selectedServerIds.includes(srv.id);
                  return (
                    <label key={srv.id} className={`target-chip ${checked ? 'selected' : ''}`}>
                      <input
                        type="checkbox"
                        checked={checked}
                        onChange={() => {
                          clearApprovalState();
                          setSelectedServerIds((prev) =>
                            prev.includes(srv.id)
                              ? prev.filter((id) => id !== srv.id)
                              : [...prev, srv.id],
                          );
                        }}
                      />
                      <span>{srv.name}</span>
                      <span className="muted" style={{ fontSize: 12 }}>
                        ({srv.hostname})
                      </span>
                    </label>
                  );
                })}
              </div>
            </div>

            {inventoryPreview && (
              <div style={{ marginTop: 12 }}>
                <strong>
                  Dynamic Inventory Groups ({inventoryPreview.summary.hostCount} host(s))
                </strong>
                <pre
                  style={{
                    background: 'var(--bg-subtle)',
                    padding: 10,
                    borderRadius: 6,
                    overflowX: 'auto',
                    marginTop: 6,
                  }}
                >
                  {JSON.stringify(inventoryPreview.inventory, null, 2)}
                </pre>
              </div>
            )}

            <div style={{ marginTop: 14, display: 'flex', gap: 10, flexWrap: 'wrap' }}>
              {canManage && (
                <button
                  disabled={
                    !selectedPlaybookId ||
                    selectedServerIds.length === 0 ||
                    runCheckMutation.isPending ||
                    runApplyMutation.isPending
                  }
                  onClick={() => runCheckMutation.mutate()}
                >
                  {runCheckMutation.isPending
                    ? 'Running Check Mode (Dry Run)...'
                    : 'Step 1: Run Check Mode (--check)'}
                </button>
              )}
            </div>
          </div>

          {approvalToken && pendingCheckRunId && canManage && (
            <div className="panel" style={{ borderColor: 'var(--success)' }}>
              <h3 style={{ marginTop: 0 }}>Step 2: Approve & Run Playbook for Real</h3>
              <p>
                Check mode completed cleanly against {selectedServerIds.length} server(s). Confirm
                to execute the real playbook run inside an isolated container with ephemeral
                credentials.
              </p>
              <label style={{ display: 'inline-flex', alignItems: 'center', gap: 8 }}>
                <input
                  type="checkbox"
                  checked={approvalConfirmed}
                  onChange={(e) => setApprovalConfirmed(e.target.checked)}
                />
                I reviewed the dry-run output and approve applying these changes.
              </label>
              <div style={{ marginTop: 10 }}>
                <button
                  disabled={!approvalConfirmed || runApplyMutation.isPending}
                  onClick={() => runApplyMutation.mutate()}
                >
                  {runApplyMutation.isPending
                    ? 'Applying Playbook...'
                    : 'Step 2: Confirm & Execute Real Run'}
                </button>
              </div>
            </div>
          )}

          {(activeRunId || liveOutput) && (
            <div className="panel">
              <div className="page-heading" style={{ marginBottom: 8 }}>
                <div>
                  <h3 style={{ margin: 0 }}>
                    Execution Output{' '}
                    {(liveStatus || displayedRun?.status) && (
                      <span
                        className="badge"
                        data-status={liveStatus || displayedRun?.status || ''}
                        style={{ marginLeft: 8 }}
                      >
                        {liveStatus || displayedRun?.status}
                      </span>
                    )}
                  </h3>
                  {displayedRun && (
                    <p className="muted" style={{ margin: '4px 0 0' }}>
                      Mode: <code>{displayedRun.mode}</code> | Image:{' '}
                      <code>{displayedRun.container_image}</code> | Ephemeral credentials wiped:{' '}
                      <strong>{displayedRun.ephemeral_creds_cleaned ? 'Yes' : 'No'}</strong>
                    </p>
                  )}
                </div>
              </div>
              <pre
                style={{
                  background: '#090d16',
                  color: '#e2e8f0',
                  border: '1px solid var(--border)',
                  padding: 14,
                  borderRadius: 10,
                  overflowX: 'auto',
                  maxHeight: 380,
                }}
              >
                {liveOutput ||
                  [displayedRun?.stdout, displayedRun?.stderr].filter(Boolean).join('\n') ||
                  '(no output recorded)'}
              </pre>
            </div>
          )}
        </div>
      )}

      {tab === 'history' && (
        <div className="panel">
          <div
            style={{
              display: 'flex',
              justifyContent: 'space-between',
              alignItems: 'center',
              marginBottom: 10,
            }}
          >
            <h2 style={{ margin: 0 }}>Ansible Execution History</h2>
            <button className="secondary" onClick={() => void runsQuery.refetch()}>
              Refresh
            </button>
          </div>
          <table>
            <thead>
              <tr>
                <th>Playbook</th>
                <th>Mode</th>
                <th>Targets</th>
                <th>PLAY RECAP</th>
                <th>Creds Wiped</th>
                <th>Status</th>
                <th>Started</th>
                <th>Logs</th>
              </tr>
            </thead>
            <tbody>
              {runs.map((r) => (
                <tr key={r.id}>
                  <td>
                    <strong>{r.playbook_name}</strong>
                  </td>
                  <td>
                    <code>{r.mode}</code>
                  </td>
                  <td>{r.server_ids.length} host(s)</td>
                  <td>
                    {r.stats?.totals ? (
                      <code>
                        ok={r.stats.totals.ok} changed={r.stats.totals.changed} failed=
                        {r.stats.totals.failed}
                      </code>
                    ) : (
                      '—'
                    )}
                  </td>
                  <td>{r.ephemeral_creds_cleaned ? 'Yes' : 'No'}</td>
                  <td>
                    <span className="badge" data-status={r.status}>
                      {r.status}
                    </span>
                  </td>
                  <td>{new Date(r.started_at).toLocaleString()}</td>
                  <td>
                    <button
                      className="secondary"
                      onClick={() => {
                        setLiveOutput('');
                        setLiveStatus(r.status);
                        setActiveRunId(r.id);
                        setTab('runner');
                      }}
                    >
                      View Output
                    </button>
                  </td>
                </tr>
              ))}
              {runs.length === 0 && (
                <tr>
                  <td colSpan={8} className="muted">
                    No Ansible runs recorded yet.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      )}
    </section>
  );
}
