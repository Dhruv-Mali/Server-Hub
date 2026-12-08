'use client';
import { useMutation, useQuery } from '@tanstack/react-query';
import Link from 'next/link';
import { useEffect, useMemo, useRef, useState } from 'react';
import { WS_BASE_URL, apiFetch } from '../../src/api';
import { usePermission } from '../../src/usePermission';

type BulkOperationType = 'command' | 'package_install' | 'system_updates' | 'service_restart';
type BulkTargetStatus = 'queued' | 'running' | 'succeeded' | 'failed' | 'cancelled';

interface ServerSummary {
  id: string;
  name: string;
  hostname: string;
  status: string;
  environment?: string | null;
  os?: string | null;
  tags?: Array<{ id: string; name: string }>;
}

interface GroupItem {
  id: string;
  name: string;
  kind: string;
}

interface TagItem {
  id: string;
  name: string;
}

interface SavedScriptItem {
  id: string;
  name: string;
  is_template: boolean;
  interpreter: 'bash' | 'sh' | 'python3';
  variables: Array<{
    name: string;
    label?: string;
    type: string;
    defaultValue?: string;
  }>;
}

interface BulkPreviewTarget {
  id: string;
  name: string;
  hostname: string;
  status: string;
  environment: string | null;
  os: string | null;
  tags: string[];
  groups: string[];
  isProduction: boolean;
}

interface BulkPreviewResponse {
  approvalId: string;
  approvalToken: string;
  expiresAt: string;
  operationType: BulkOperationType;
  summary: string;
  targetServerIds: string[];
  targets: BulkPreviewTarget[];
  impact: {
    totalServers: number;
    productionCount: number;
    nonProductionCount: number;
    productionServers: Array<{
      id: string;
      name: string;
      hostname: string;
      environment: string | null;
    }>;
    isCriticalService: boolean;
    requiresElevatedCaution: boolean;
    warnings: string[];
  };
}

interface BulkTargetRow {
  id: string;
  server_id: string;
  server_name: string;
  hostname: string;
  environment: string | null;
  is_production: boolean;
  bullmq_job_id: string;
  status: BulkTargetStatus;
  exit_code: number | null;
  stdout: string;
  stderr: string;
  error: string | null;
  started_at: string | null;
  finished_at: string | null;
}

interface BulkRunSummary {
  id: string;
  operation_type: BulkOperationType;
  summary: string;
  concurrency: number;
  stop_on_failure: boolean;
  status: string;
  total_targets: number;
  production_targets: number;
  started_at: string;
  finished_at: string | null;
  succeeded_count?: number;
  failed_count?: number;
  cancelled_count?: number;
  running_count?: number;
  queued_count?: number;
}

interface BulkWsEvent {
  type: 'connected' | 'bulk_status' | 'bulk_target_status' | 'bulk_target_log';
  bulkId?: string;
  targetId?: string;
  serverId?: string;
  serverName?: string;
  status?: string;
  exitCode?: number | null;
  error?: string | null;
  stream?: 'stdout' | 'stderr';
  chunk?: string;
  counts?: {
    total: number;
    queued: number;
    running: number;
    succeeded: number;
    failed: number;
    cancelled: number;
  };
  finishedAt?: string | null;
}

export default function BulkOperationsPage() {
  const canRead = usePermission()('servers.read');
  const canReadJobs = usePermission()('jobs.read');
  const canScripts = usePermission()('scripts.manage');
  const canFreeform = usePermission()('scripts.execute_freeform');
  const canPackages = usePermission()('packages.manage');
  const canServices = usePermission()('services.manage');

  // Step 1: Configuration
  const [operationType, setOperationType] = useState<BulkOperationType>('command');
  const [commandMode, setCommandMode] = useState<'script' | 'raw'>('script');
  const [scriptId, setScriptId] = useState('');
  const [scriptVars, setScriptVars] = useState<Record<string, string>>({});
  const [rawCommand, setRawCommand] = useState('uptime && df -h /');
  const [interpreter, setInterpreter] = useState<'bash' | 'sh' | 'python3'>('bash');
  const [packagesCsv, setPackagesCsv] = useState('');
  const [updatePackagesCsv, setUpdatePackagesCsv] = useState('');
  const [serviceName, setServiceName] = useState('nginx');
  const [concurrency, setConcurrency] = useState('5');
  const [stopOnFailure, setStopOnFailure] = useState(false);

  // Target selector
  const [selectedServerIds, setSelectedServerIds] = useState<string[]>([]);
  const [envFilter, setEnvFilter] = useState('');
  const [groupFilter, setGroupFilter] = useState('');
  const [tagFilter, setTagFilter] = useState('');

  // Step 2: Preview & Single-use signed token approval
  const [preview, setPreview] = useState<BulkPreviewResponse | null>(null);
  const [confirmedProduction, setConfirmedProduction] = useState(false);

  // Step 3: Live Progress & History
  const [activeBulkId, setActiveBulkId] = useState<string | null>(null);
  const [liveStatus, setLiveStatus] = useState<string>('');
  const [liveCounts, setLiveCounts] = useState<BulkWsEvent['counts'] | null>(null);
  const [liveTargets, setLiveTargets] = useState<Record<string, Partial<BulkTargetRow>>>({});
  const [liveLogs, setLiveLogs] = useState<Record<string, string>>({});

  const [notice, setNotice] = useState('');
  const [errorMsg, setErrorMsg] = useState('');

  useEffect(() => {
    if (typeof globalThis.location === 'undefined') return;
    const qs = new globalThis.URLSearchParams(globalThis.location.search);
    const param = qs.get('serverIds');
    if (param) {
      const ids = param
        .split(',')
        .map((s) => s.trim())
        .filter(Boolean);
      if (ids.length > 0) setSelectedServerIds(ids);
    }
  }, []);

  const serversQuery = useQuery({
    queryKey: ['bulk-servers'],
    enabled: canRead,
    queryFn: () => apiFetch<ServerSummary[]>('/servers'),
  });

  const groupsQuery = useQuery({
    queryKey: ['bulk-groups'],
    enabled: canRead,
    queryFn: () => apiFetch<GroupItem[]>('/server-groups'),
  });

  const tagsQuery = useQuery({
    queryKey: ['bulk-tags'],
    enabled: canRead,
    queryFn: () => apiFetch<TagItem[]>('/tags'),
  });

  const scriptsQuery = useQuery({
    queryKey: ['bulk-scripts'],
    enabled: canRead,
    queryFn: () => apiFetch<SavedScriptItem[]>('/scripts'),
  });

  const historyQuery = useQuery({
    queryKey: ['bulk-history'],
    enabled: canRead && canReadJobs,
    queryFn: () => apiFetch<BulkRunSummary[]>('/bulk'),
  });

  const detailQuery = useQuery({
    queryKey: ['bulk-detail', activeBulkId],
    enabled: Boolean(canRead && canReadJobs && activeBulkId),
    queryFn: () =>
      apiFetch<{ bulkOperation: BulkRunSummary; targets: BulkTargetRow[] }>(
        `/bulk/${activeBulkId}`,
      ),
  });

  const detailRefetchRef = useRef(detailQuery.refetch);
  const historyRefetchRef = useRef(historyQuery.refetch);
  detailRefetchRef.current = detailQuery.refetch;
  historyRefetchRef.current = historyQuery.refetch;

  // Live /ws/bulk WebSocket stream
  useEffect(() => {
    if (!canRead || !canReadJobs || !activeBulkId) return;
    let closed = false;
    let socket: globalThis.WebSocket | null = null;
    let reconnectTimer: ReturnType<typeof globalThis.setTimeout> | null = null;

    const connect = () => {
      if (closed) return;
      const ws = new globalThis.WebSocket(
        `${WS_BASE_URL}/ws/bulk?bulkId=${encodeURIComponent(activeBulkId)}`,
      );
      socket = ws;

      ws.onmessage = (msg) => {
        try {
          const event = JSON.parse(String(msg.data)) as BulkWsEvent;
          if (event.bulkId !== activeBulkId) return;

          if (event.type === 'bulk_status') {
            if (event.status) setLiveStatus(event.status);
            if (event.counts) setLiveCounts(event.counts);
            if (
              event.status === 'succeeded' ||
              event.status === 'partial_failed' ||
              event.status === 'failed' ||
              event.status === 'stopped_on_failure'
            ) {
              void detailRefetchRef.current();
              void historyRefetchRef.current();
            }
          } else if (event.type === 'bulk_target_status' && event.targetId) {
            const tid = event.targetId;
            setLiveTargets((prev) => ({
              ...prev,
              [tid]: {
                ...prev[tid],
                status: event.status as BulkTargetStatus,
                exit_code: event.exitCode ?? null,
                error: event.error ?? null,
              },
            }));
          } else if (event.type === 'bulk_target_log' && event.targetId && event.chunk) {
            const tid = event.targetId;
            setLiveLogs((prev) => ({
              ...prev,
              [tid]: `${prev[tid] ?? ''}${event.chunk}`,
            }));
          }
        } catch {
          // ignore malformed messages
        }
      };

      ws.onclose = () => {
        if (!closed) {
          reconnectTimer = globalThis.setTimeout(connect, 2500);
        }
      };
    };

    connect();
    return () => {
      closed = true;
      if (reconnectTimer) globalThis.clearTimeout(reconnectTimer);
      socket?.close();
    };
  }, [activeBulkId, canRead, canReadJobs]);

  function buildOperationPayload() {
    const pkgList = packagesCsv
      .split(/[,\s]+/)
      .map((s) => s.trim())
      .filter(Boolean);
    const updList = updatePackagesCsv
      .split(/[,\s]+/)
      .map((s) => s.trim())
      .filter(Boolean);

    return {
      operationType,
      serverIds: selectedServerIds.length > 0 ? selectedServerIds : undefined,
      groupIds: selectedServerIds.length === 0 && groupFilter ? [groupFilter] : undefined,
      tagIds: selectedServerIds.length === 0 && tagFilter ? [tagFilter] : undefined,
      environments: selectedServerIds.length === 0 && envFilter ? [envFilter] : undefined,
      scriptId:
        operationType === 'command' && commandMode === 'script' ? scriptId || undefined : undefined,
      variables: operationType === 'command' && commandMode === 'script' ? scriptVars : undefined,
      command: operationType === 'command' && commandMode === 'raw' ? rawCommand : undefined,
      interpreter: operationType === 'command' && commandMode === 'raw' ? interpreter : undefined,
      packages:
        operationType === 'package_install'
          ? pkgList
          : operationType === 'system_updates'
            ? updList
            : undefined,
      serviceName: operationType === 'service_restart' ? serviceName.trim() : undefined,
    };
  }

  const previewMutation = useMutation({
    mutationFn: () =>
      apiFetch<BulkPreviewResponse>('/bulk/preview', {
        method: 'POST',
        body: JSON.stringify(buildOperationPayload()),
      }),
    onSuccess: (res) => {
      setErrorMsg('');
      setNotice('');
      setConfirmedProduction(false);
      setPreview(res);
    },
    onError: (err: Error) => {
      setPreview(null);
      setErrorMsg(err.message);
    },
  });

  const executeMutation = useMutation({
    mutationFn: () => {
      if (!preview) throw new Error('Run preview before executing');
      return apiFetch<{
        bulkOperation: BulkRunSummary;
        targets: BulkTargetRow[];
        queueDriver: string;
      }>('/bulk/execute', {
        method: 'POST',
        body: JSON.stringify({
          ...buildOperationPayload(),
          serverIds: preview.targetServerIds,
          approvalToken: preview.approvalToken,
          approved: true,
          concurrency: Number(concurrency) || 5,
          stopOnFailure,
        }),
      });
    },
    onSuccess: (res) => {
      setErrorMsg('');
      setNotice(
        `Bulk operation enqueued (${res.targets.length} target jobs, concurrency ${res.bulkOperation.concurrency}, queue: ${res.queueDriver}).`,
      );
      setPreview(null);
      setConfirmedProduction(false);
      setLiveLogs({});
      setLiveTargets({});
      setLiveStatus(res.bulkOperation.status);
      setLiveCounts({
        total: res.targets.length,
        queued: res.targets.length,
        running: 0,
        succeeded: 0,
        failed: 0,
        cancelled: 0,
      });
      setActiveBulkId(res.bulkOperation.id);
      void historyQuery.refetch();
    },
    onError: (err: Error) => {
      setErrorMsg(err.message);
    },
  });

  const servers = serversQuery.data ?? [];
  const filteredServers = useMemo(() => {
    return servers.filter((srv) => {
      if (envFilter && (srv.environment ?? '').toLowerCase() !== envFilter.toLowerCase()) {
        return false;
      }
      if (tagFilter && !(srv.tags ?? []).some((t) => t.id === tagFilter)) {
        return false;
      }
      return true;
    });
  }, [servers, envFilter, tagFilter]);

  const scripts = scriptsQuery.data ?? [];
  const selectedScript = scripts.find((s) => s.id === scriptId) ?? null;

  if (!canRead) {
    return (
      <section>
        <h1>Bulk Operations</h1>
        <div className="error-state">
          You lack the <code>servers.read</code> permission required to use bulk operations.
        </div>
      </section>
    );
  }

  function toggleServer(id: string) {
    setPreview(null);
    setSelectedServerIds((prev) =>
      prev.includes(id) ? prev.filter((x) => x !== id) : [...prev, id],
    );
  }

  const displayedTargets: BulkTargetRow[] = (detailQuery.data?.targets ?? []).map((t) => ({
    ...t,
    ...(liveTargets[t.id] ?? {}),
    stdout: liveLogs[t.id] ? `${t.stdout}${t.stdout ? '' : ''}` : t.stdout,
  }));

  const currentRun = detailQuery.data?.bulkOperation;
  const effectiveStatus = liveStatus || currentRun?.status || '';

  return (
    <section>
      <div className="page-heading" style={{ marginBottom: '0.85rem' }}>
        <div>
          <h1>Bulk Fleet Operations</h1>
          <p>
            Run commands, install packages, update OS packages, or restart services on multiple
            servers at once.
          </p>
        </div>
        <div className="actions">
          <Link href="/servers" className="btn-link secondary btn-sm">
            ← Back to Servers
          </Link>
        </div>
      </div>

      <div className="sub-guide-strip">
        <div className="sub-guide-step">
          <span className="sub-guide-num">1</span>
          <div>
            <strong>Pick Action &amp; Hosts</strong>
            <span>Choose what to run and tick your target servers.</span>
          </div>
        </div>
        <div className="sub-guide-step">
          <span className="sub-guide-num">2</span>
          <div>
            <strong>Preview Impact</strong>
            <span>Check Production warnings before anything changes.</span>
          </div>
        </div>
        <div className="sub-guide-step">
          <span className="sub-guide-num">3</span>
          <div>
            <strong>Execute &amp; Watch Live</strong>
            <span>Track per-server output and exit codes in real time.</span>
          </div>
        </div>
      </div>

      {notice && <div className="success-state">{notice}</div>}
      {errorMsg && <div className="error-state">{errorMsg}</div>}

      {/* Step 1: Configure Operation & Select Targets */}
      <div className="panel" style={{ marginBottom: 16 }}>
        <h2 style={{ marginTop: 0 }}>1. What do you want to run?</h2>

        <div className="sub-choice-grid" style={{ marginBottom: 14 }}>
          {(canScripts || canFreeform) && (
            <button
              type="button"
              className={`sub-choice-card ${operationType === 'command' ? 'active' : ''}`}
              onClick={() => {
                setPreview(null);
                setOperationType('command');
              }}
            >
              <strong>Run Script / Command</strong>
              <small>Execute a saved template or shell command</small>
            </button>
          )}
          {canPackages && (
            <button
              type="button"
              className={`sub-choice-card ${operationType === 'package_install' ? 'active' : ''}`}
              onClick={() => {
                setPreview(null);
                setOperationType('package_install');
              }}
            >
              <strong>Install Packages</strong>
              <small>Install APT or DNF packages across servers</small>
            </button>
          )}
          {canPackages && (
            <button
              type="button"
              className={`sub-choice-card ${operationType === 'system_updates' ? 'active' : ''}`}
              onClick={() => {
                setPreview(null);
                setOperationType('system_updates');
              }}
            >
              <strong>System Updates</strong>
              <small>Upgrade OS packages cleanly</small>
            </button>
          )}
          {canServices && (
            <button
              type="button"
              className={`sub-choice-card ${operationType === 'service_restart' ? 'active' : ''}`}
              onClick={() => {
                setPreview(null);
                setOperationType('service_restart');
              }}
            >
              <strong>Restart Service</strong>
              <small>Restart a systemd unit (e.g. nginx, docker)</small>
            </button>
          )}
        </div>

        <div style={{ display: 'flex', gap: 14, alignItems: 'center', flexWrap: 'wrap' }}>
          <label style={{ display: 'inline-flex', alignItems: 'center', gap: 8 }}>
            Max parallel servers:
            <input
              type="number"
              min={1}
              max={50}
              value={concurrency}
              onChange={(e) => setConcurrency(e.target.value)}
              style={{ width: 80 }}
            />
          </label>
          <label style={{ display: 'inline-flex', alignItems: 'center', gap: 8 }}>
            <input
              type="checkbox"
              checked={stopOnFailure}
              onChange={(e) => setStopOnFailure(e.target.checked)}
            />
            Stop on first failure
          </label>
        </div>

        {operationType === 'command' && (
          <div style={{ marginTop: 12 }}>
            <div style={{ display: 'flex', gap: 12, marginBottom: 8 }}>
              {canScripts && (
                <label style={{ display: 'inline-flex', alignItems: 'center', gap: 6 }}>
                  <input
                    type="radio"
                    checked={commandMode === 'script'}
                    onChange={() => {
                      setPreview(null);
                      setCommandMode('script');
                    }}
                  />
                  Saved Script / Template
                </label>
              )}
              {canFreeform && (
                <label style={{ display: 'inline-flex', alignItems: 'center', gap: 6 }}>
                  <input
                    type="radio"
                    checked={commandMode === 'raw'}
                    onChange={() => {
                      setPreview(null);
                      setCommandMode('raw');
                    }}
                  />
                  Free-form Command
                </label>
              )}
            </div>

            {commandMode === 'script' ? (
              <div>
                <select
                  value={scriptId}
                  onChange={(e) => {
                    const id = e.target.value;
                    setPreview(null);
                    setScriptId(id);
                    const found = scripts.find((s) => s.id === id);
                    const defaults: Record<string, string> = {};
                    for (const v of found?.variables ?? []) {
                      defaults[v.name] = v.defaultValue ?? '';
                    }
                    setScriptVars(defaults);
                  }}
                >
                  <option value="">Choose a saved script or template...</option>
                  {scripts.map((s) => (
                    <option key={s.id} value={s.id}>
                      {s.name} ({s.is_template ? 'Template' : 'Script'})
                    </option>
                  ))}
                </select>

                {selectedScript && (selectedScript.variables ?? []).length > 0 && (
                  <div className="grid-2" style={{ gap: 10, marginTop: 10 }}>
                    {(selectedScript.variables ?? []).map((v) => (
                      <div key={v.name}>
                        <label>
                          {v.label ?? v.name} <code>({v.type})</code>
                        </label>
                        <input
                          value={scriptVars[v.name] ?? ''}
                          onChange={(e) => {
                            setPreview(null);
                            setScriptVars({ ...scriptVars, [v.name]: e.target.value });
                          }}
                          placeholder={v.defaultValue ?? v.name}
                        />
                      </div>
                    ))}
                  </div>
                )}
              </div>
            ) : (
              <div>
                <div style={{ display: 'flex', gap: 8, marginBottom: 8 }}>
                  <select
                    value={interpreter}
                    onChange={(e) => {
                      setPreview(null);
                      setInterpreter(e.target.value as 'bash' | 'sh' | 'python3');
                    }}
                    style={{ width: 140 }}
                  >
                    <option value="bash">bash</option>
                    <option value="sh">sh</option>
                    <option value="python3">python3</option>
                  </select>
                </div>
                <textarea
                  rows={3}
                  value={rawCommand}
                  onChange={(e) => {
                    setPreview(null);
                    setRawCommand(e.target.value);
                  }}
                  style={{ fontFamily: 'monospace', width: '100%' }}
                />
              </div>
            )}
          </div>
        )}

        {operationType === 'package_install' && (
          <div style={{ marginTop: 12 }}>
            <label>Packages to Install (space or comma separated)</label>
            <input
              value={packagesCsv}
              onChange={(e) => {
                setPreview(null);
                setPackagesCsv(e.target.value);
              }}
              placeholder="e.g. htop, curl, jq"
            />
          </div>
        )}

        {operationType === 'system_updates' && (
          <div style={{ marginTop: 12 }}>
            <label>
              Specific Packages to Upgrade (optional — leave blank for full system upgrade)
            </label>
            <input
              value={updatePackagesCsv}
              onChange={(e) => {
                setPreview(null);
                setUpdatePackagesCsv(e.target.value);
              }}
              placeholder="Leave empty for all pending OS updates"
            />
          </div>
        )}

        {operationType === 'service_restart' && (
          <div style={{ marginTop: 12 }}>
            <label>Systemd Service Name</label>
            <input
              value={serviceName}
              onChange={(e) => {
                setPreview(null);
                setServiceName(e.target.value);
              }}
              placeholder="e.g. nginx, docker, sshd"
            />
          </div>
        )}

        <div style={{ marginTop: 14 }}>
          <div
            style={{
              display: 'flex',
              justifyContent: 'space-between',
              alignItems: 'center',
              flexWrap: 'wrap',
              gap: 8,
              marginBottom: 8,
            }}
          >
            <strong>Target Selection ({selectedServerIds.length} selected)</strong>
            <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap', alignItems: 'center' }}>
              <select
                value={envFilter}
                onChange={(e) => setEnvFilter(e.target.value)}
                style={{ width: 'auto', minWidth: 145 }}
              >
                <option value="">All Environments</option>
                <option value="Production">Production</option>
                <option value="Development">Development</option>
                <option value="Testing">Testing</option>
                <option value="Backup">Backup</option>
              </select>
              <select
                value={groupFilter}
                onChange={(e) => setGroupFilter(e.target.value)}
                style={{ width: 'auto', minWidth: 135 }}
              >
                <option value="">All Groups</option>
                {(groupsQuery.data ?? []).map((g) => (
                  <option key={g.id} value={g.id}>
                    {g.name}
                  </option>
                ))}
              </select>
              <select
                value={tagFilter}
                onChange={(e) => setTagFilter(e.target.value)}
                style={{ width: 'auto', minWidth: 125 }}
              >
                <option value="">All Tags</option>
                {(tagsQuery.data ?? []).map((t) => (
                  <option key={t.id} value={t.id}>
                    {t.name}
                  </option>
                ))}
              </select>
              <button
                type="button"
                className="secondary"
                onClick={() => {
                  setPreview(null);
                  setSelectedServerIds(filteredServers.map((s) => s.id));
                }}
              >
                Select Visible ({filteredServers.length})
              </button>
              <button
                type="button"
                className="secondary"
                onClick={() => {
                  setPreview(null);
                  setSelectedServerIds([]);
                }}
              >
                Clear
              </button>
            </div>
          </div>

          <div style={{ display: 'flex', flexWrap: 'wrap', gap: 8 }}>
            {filteredServers.map((srv) => {
              const checked = selectedServerIds.includes(srv.id);
              const isProd =
                (srv.environment ?? '').toLowerCase() === 'production' ||
                (srv.tags ?? []).some((t) => t.name.toLowerCase() === 'production');
              return (
                <label
                  key={srv.id}
                  className={`target-chip ${checked ? 'selected' : ''}`}
                  style={isProd ? { borderColor: 'var(--danger)' } : undefined}
                >
                  <input type="checkbox" checked={checked} onChange={() => toggleServer(srv.id)} />
                  <span>{srv.name}</span>
                  {isProd && <span className="badge bad">PROD</span>}
                </label>
              );
            })}
          </div>
        </div>

        <div style={{ marginTop: 14 }}>
          <button disabled={previewMutation.isPending} onClick={() => previewMutation.mutate()}>
            {previewMutation.isPending ? 'Generating Preview...' : 'Preview Targets & Impact'}
          </button>
        </div>
      </div>

      {/* Step 2: Impact Preview & Signed Confirmation */}
      {preview && (
        <div
          className="panel"
          style={{
            marginBottom: 16,
            borderColor: preview.impact.productionCount > 0 ? 'var(--danger)' : 'var(--accent)',
          }}
        >
          <h2 style={{ marginTop: 0 }}>2. Preview Impact & Confirm Execution</h2>
          <p>
            <strong>Action:</strong> {preview.summary} | <strong>Targets:</strong>{' '}
            {preview.impact.totalServers} server(s) | <strong>Production Servers:</strong>{' '}
            <span
              style={{
                color: preview.impact.productionCount > 0 ? 'var(--danger)' : 'var(--success)',
                fontWeight: 700,
              }}
            >
              {preview.impact.productionCount}
            </span>
          </p>

          {preview.impact.warnings.length > 0 && (
            <div className="error-state" style={{ marginBottom: 12 }}>
              {preview.impact.warnings.map((w, idx) => (
                <div key={idx} style={{ fontWeight: 600 }}>
                  ⚠ {w}
                </div>
              ))}
            </div>
          )}

          <table>
            <thead>
              <tr>
                <th>Server</th>
                <th>Hostname</th>
                <th>Environment</th>
                <th>Impact Tier</th>
                <th>OS</th>
              </tr>
            </thead>
            <tbody>
              {preview.targets.map((t) => (
                <tr
                  key={t.id}
                  style={t.isProduction ? { background: 'rgba(201, 54, 54, 0.08)' } : undefined}
                >
                  <td>
                    <strong>{t.name}</strong>
                  </td>
                  <td>
                    <code>{t.hostname}</code>
                  </td>
                  <td>{t.environment ?? '—'}</td>
                  <td>
                    {t.isProduction ? (
                      <span className="badge bad">PRODUCTION</span>
                    ) : (
                      <span>Standard</span>
                    )}
                  </td>
                  <td>{t.os ?? 'unknown'}</td>
                </tr>
              ))}
            </tbody>
          </table>

          <div style={{ marginTop: 14, display: 'grid', gap: 10 }}>
            <label style={{ display: 'inline-flex', alignItems: 'center', gap: 8 }}>
              <input
                type="checkbox"
                checked={confirmedProduction}
                onChange={(e) => setConfirmedProduction(e.target.checked)}
              />
              <span>
                I have reviewed all {preview.impact.totalServers} target server(s)
                {preview.impact.productionCount > 0
                  ? ` (including ${preview.impact.productionCount} Production server(s))`
                  : ''}{' '}
                and approve executing this operation with concurrency {concurrency}
                {stopOnFailure ? ' (stop-on-failure enabled)' : ''}.
              </span>
            </label>

            <div style={{ display: 'flex', gap: 8 }}>
              <button
                disabled={!confirmedProduction || executeMutation.isPending}
                onClick={() => executeMutation.mutate()}
              >
                {executeMutation.isPending
                  ? 'Enqueuing BullMQ Jobs...'
                  : 'Confirm & Enqueue Execution'}
              </button>
              <button type="button" className="secondary" onClick={() => setPreview(null)}>
                Cancel Preview
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Step 3: Live Per-Server Progress & Streaming Logs */}
      {activeBulkId && (
        <div className="panel" style={{ marginBottom: 16 }}>
          <div className="page-heading" style={{ marginBottom: 10 }}>
            <div>
              <h2 style={{ margin: 0 }}>
                3. Live Execution Progress{' '}
                {effectiveStatus && (
                  <span className="badge" data-status={effectiveStatus} style={{ marginLeft: 8 }}>
                    {effectiveStatus}
                  </span>
                )}
              </h2>
              {currentRun && (
                <p className="muted" style={{ margin: '4px 0 0' }}>
                  {currentRun.summary} | Concurrency: {currentRun.concurrency} | Stop on failure:{' '}
                  {currentRun.stop_on_failure ? 'Yes' : 'No'}
                </p>
              )}
            </div>
            <button className="secondary" onClick={() => void detailQuery.refetch()}>
              Refresh
            </button>
          </div>

          {liveCounts && (
            <div style={{ display: 'flex', gap: 14, flexWrap: 'wrap', marginBottom: 12 }}>
              <span>Total: {liveCounts.total}</span>
              <span>Succeeded: {liveCounts.succeeded}</span>
              <span>Running: {liveCounts.running}</span>
              <span>Queued: {liveCounts.queued}</span>
              <span>Failed: {liveCounts.failed}</span>
              <span>Cancelled: {liveCounts.cancelled}</span>
            </div>
          )}

          <div style={{ display: 'grid', gap: 10 }}>
            {displayedTargets.map((t) => {
              const streamed = liveLogs[t.id] ?? '';
              const combinedStdout = streamed || t.stdout;
              return (
                <div
                  key={t.id}
                  style={{
                    border: `1px solid ${t.is_production ? 'var(--danger)' : 'var(--border)'}`,
                    borderRadius: 10,
                    padding: 12,
                  }}
                >
                  <div
                    style={{
                      display: 'flex',
                      justifyContent: 'space-between',
                      alignItems: 'center',
                      marginBottom: 6,
                    }}
                  >
                    <div>
                      <strong>{t.server_name}</strong> <span className="muted">({t.hostname})</span>
                      {t.is_production && (
                        <span className="badge bad" style={{ marginLeft: 8 }}>
                          PRODUCTION
                        </span>
                      )}
                    </div>
                    <div style={{ display: 'flex', gap: 8, alignItems: 'center' }}>
                      <code style={{ fontSize: 12 }}>{t.bullmq_job_id}</code>
                      {t.exit_code !== null && <span className="muted">exit {t.exit_code}</span>}
                      <span className="badge" data-status={t.status}>
                        {t.status}
                      </span>
                    </div>
                  </div>
                  {t.error && (
                    <div className="error-state" style={{ marginBottom: 6 }}>
                      {t.error}
                    </div>
                  )}
                  {combinedStdout && (
                    <pre
                      style={{
                        background: 'var(--bg-subtle)',
                        padding: 8,
                        borderRadius: 6,
                        overflowX: 'auto',
                        margin: '4px 0',
                      }}
                    >
                      {combinedStdout}
                    </pre>
                  )}
                  {t.stderr && (
                    <pre className="error-state" style={{ overflowX: 'auto', margin: '4px 0' }}>
                      {t.stderr}
                    </pre>
                  )}
                </div>
              );
            })}
          </div>
        </div>
      )}

      {/* Historical Bulk Runs */}
      <div className="panel">
        <div
          style={{
            display: 'flex',
            justifyContent: 'space-between',
            alignItems: 'center',
            marginBottom: 10,
          }}
        >
          <h2 style={{ margin: 0 }}>Recent Bulk Runs</h2>
          <button className="secondary" onClick={() => void historyQuery.refetch()}>
            Refresh
          </button>
        </div>

        <table>
          <thead>
            <tr>
              <th>Summary</th>
              <th>Type</th>
              <th>Targets (Prod)</th>
              <th>Progress</th>
              <th>Status</th>
              <th>Started</th>
              <th>Inspect</th>
            </tr>
          </thead>
          <tbody>
            {(historyQuery.data ?? []).map((run) => (
              <tr key={run.id}>
                <td>
                  <strong>{run.summary}</strong>
                </td>
                <td>
                  <code>{run.operation_type}</code>
                </td>
                <td>
                  {run.total_targets} ({run.production_targets} prod)
                </td>
                <td>
                  {run.succeeded_count ?? 0} ok / {run.failed_count ?? 0} fail /{' '}
                  {run.cancelled_count ?? 0} cancelled
                </td>
                <td>
                  <span className="badge" data-status={run.status}>
                    {run.status}
                  </span>
                </td>
                <td>{new Date(run.started_at).toLocaleString()}</td>
                <td>
                  <button
                    className="secondary"
                    onClick={() => {
                      setLiveLogs({});
                      setLiveTargets({});
                      setLiveStatus('');
                      setLiveCounts(null);
                      setActiveBulkId(run.id);
                    }}
                  >
                    View Targets
                  </button>
                </td>
              </tr>
            ))}
            {(historyQuery.data ?? []).length === 0 && (
              <tr>
                <td colSpan={7} className="muted">
                  No bulk operations executed yet.
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </div>
    </section>
  );
}
