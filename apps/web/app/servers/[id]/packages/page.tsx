'use client';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import Link from 'next/link';
import { useParams } from 'next/navigation';
import { useEffect, useState } from 'react';
import { WS_BASE_URL, apiFetch } from '../../../../src/api';
import { usePermission } from '../../../../src/usePermission';

type InstalledPackage = {
  name: string;
  version: string;
  arch: string;
  summary: string;
};

type OutdatedPackage = {
  name: string;
  currentVersion: string | null;
  newVersion: string;
  arch: string;
  repository: string;
  security: boolean;
};

type PackagesResponse = {
  manager: 'apt' | 'dnf' | 'yum';
  detectedOs: string | null;
  installed: InstalledPackage[];
  outdated: OutdatedPackage[];
  installedCount: number;
  outdatedCount: number;
  fetchedAt: string;
};

type PackagePreviewPlan = {
  manager: 'apt' | 'dnf' | 'yum' | 'system';
  action: 'install' | 'upgrade' | 'upgrade_all' | 'remove' | 'reboot' | 'shutdown';
  targetPackages: string[];
  toInstall: Array<{ name: string; version?: string }>;
  toUpgrade: Array<{ name: string; currentVersion?: string; newVersion?: string }>;
  toRemove: Array<{ name: string; version?: string }>;
  summary: {
    installCount: number;
    upgradeCount: number;
    removeCount: number;
    summaryText: string;
    rebootRecommended: boolean;
  };
  rawPreview: string;
};

type PreviewResponse = {
  approvalToken: string;
  expiresAt: string;
  plan: PackagePreviewPlan;
};

type JobRecord = {
  id: string;
  type: string;
  status: 'pending' | 'running' | 'succeeded' | 'failed' | 'cancelled';
  payload: Record<string, unknown>;
  approval_summary: PackagePreviewPlan | null;
  output_log: string;
  result: { exitCode?: number; error?: string } | null;
  created_at: string;
  finished_at: string | null;
};

type NativeHistoryEntry = {
  timestamp: string;
  command: string;
  changes: string;
};

type PackageTab = 'updates' | 'installed' | 'history';

export default function ServerPackagesPage() {
  const params = useParams<{ id: string }>();
  const serverId = Array.isArray(params?.id) ? params.id[0] : params?.id;
  const canRead = usePermission()('servers.read');
  const canManagePackages = usePermission()('packages.manage');
  const canPower = usePermission()('servers.power');
  const canReadJobs = usePermission()('jobs.read');
  const canTerminal = usePermission()('server:terminal');
  const queryClient = useQueryClient();

  const [activeTab, setActiveTab] = useState<PackageTab>('updates');
  const [search, setSearch] = useState('');
  const [selectedUpdates, setSelectedUpdates] = useState<Set<string>>(() => new Set());
  const [installInput, setInstallInput] = useState('');
  const [previewData, setPreviewData] = useState<PreviewResponse | null>(null);
  const [approvalChecked, setApprovalChecked] = useState(false);
  const [activeJobId, setActiveJobId] = useState<string | null>(null);
  const [streamLogs, setStreamLogs] = useState<Record<string, string>>({});
  const [streamStatuses, setStreamStatuses] = useState<Record<string, string>>({});
  const [notice, setNotice] = useState('');
  const [actionError, setActionError] = useState('');

  const packagesQuery = useQuery({
    queryKey: ['server-packages', serverId],
    enabled: Boolean(canRead && serverId),
    queryFn: () => apiFetch<PackagesResponse>(`/servers/${serverId}/packages`),
  });

  const jobsQuery = useQuery({
    queryKey: ['server-package-jobs', serverId, activeTab === 'history'],
    enabled: Boolean(canRead && canReadJobs && serverId),
    queryFn: () =>
      apiFetch<{ jobs: JobRecord[]; nativeHistory: NativeHistoryEntry[] }>(
        `/servers/${serverId}/packages/jobs?includeNative=${activeTab === 'history' ? 'true' : 'false'}`,
      ),
  });

  // Live stream logs & status over /ws/jobs
  useEffect(() => {
    if (!canRead || !canReadJobs || !serverId) return;
    let closed = false;
    let socket: globalThis.WebSocket | null = null;
    let reconnectTimer: ReturnType<typeof globalThis.setTimeout> | null = null;

    const connect = () => {
      if (closed) return;
      const ws = new globalThis.WebSocket(
        `${WS_BASE_URL}/ws/jobs?serverId=${encodeURIComponent(serverId)}`,
      );
      socket = ws;

      ws.onmessage = (msg) => {
        try {
          const event = JSON.parse(String(msg.data)) as {
            type: string;
            jobId?: string;
            chunk?: string;
            status?: string;
          };
          if (event.type === 'job_log' && event.jobId && event.chunk) {
            const jid = event.jobId;
            const chunk = event.chunk;
            setStreamLogs((prev) => ({
              ...prev,
              [jid]: `${prev[jid] ?? ''}${chunk}`,
            }));
          } else if (event.type === 'job_status' && event.jobId && event.status) {
            const jid = event.jobId;
            const st = event.status;
            setStreamStatuses((prev) => ({ ...prev, [jid]: st }));
            if (st === 'succeeded' || st === 'failed') {
              void queryClient.invalidateQueries({ queryKey: ['server-packages', serverId] });
              void queryClient.invalidateQueries({ queryKey: ['server-package-jobs', serverId] });
            }
          }
        } catch {
          // ignore non-JSON messages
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
  }, [canRead, canReadJobs, serverId, queryClient]);

  const checkUpdatesMutation = useMutation({
    mutationFn: () =>
      apiFetch<{ jobId: string }>(`/servers/${serverId}/packages/check-updates`, {
        method: 'POST',
        body: JSON.stringify({}),
      }),
    onSuccess: (res) => {
      setActionError('');
      setNotice('Package metadata refresh job started.');
      setActiveJobId(res.jobId);
      setStreamStatuses((prev) => ({ ...prev, [res.jobId]: 'running' }));
      void jobsQuery.refetch();
    },
    onError: (err) => setActionError(err.message),
  });

  const previewMutation = useMutation({
    mutationFn: (vars: { action: PackagePreviewPlan['action']; packages?: string[] }) =>
      apiFetch<PreviewResponse>(`/servers/${serverId}/packages/preview`, {
        method: 'POST',
        body: JSON.stringify({ action: vars.action, packages: vars.packages }),
      }),
    onSuccess: (res) => {
      setActionError('');
      setApprovalChecked(false);
      setPreviewData(res);
    },
    onError: (err) => {
      setNotice('');
      setActionError(err.message);
    },
  });

  const executeMutation = useMutation({
    mutationFn: (vars: { approvalToken: string; action: PackagePreviewPlan['action'] }) =>
      apiFetch<{ jobId: string; status: string }>(`/servers/${serverId}/packages/execute`, {
        method: 'POST',
        body: JSON.stringify({
          action: vars.action,
          approvalToken: vars.approvalToken,
          approved: true,
        }),
      }),
    onSuccess: (res, vars) => {
      setPreviewData(null);
      setApprovalChecked(false);
      setSelectedUpdates(new Set());
      setActionError('');
      setNotice(`Approved ${vars.action} job started (${res.jobId.slice(0, 8)}…).`);
      setActiveJobId(res.jobId);
      setStreamLogs((prev) => ({ ...prev, [res.jobId]: prev[res.jobId] ?? '' }));
      setStreamStatuses((prev) => ({ ...prev, [res.jobId]: res.status }));
      void jobsQuery.refetch();
    },
    onError: (err) => {
      setActionError(err.message);
    },
  });

  if (!serverId) return null;
  if (!canRead) {
    return (
      <section>
        <h1>Package Management</h1>
        <div className="error-state">You lack permission to view server packages.</div>
      </section>
    );
  }

  const q = search.trim().toLowerCase();
  const outdated = (packagesQuery.data?.outdated ?? []).filter(
    (p) => !q || p.name.toLowerCase().includes(q) || p.repository.toLowerCase().includes(q),
  );
  const installed = (packagesQuery.data?.installed ?? []).filter(
    (p) => !q || p.name.toLowerCase().includes(q) || p.summary.toLowerCase().includes(q),
  );

  const selectedJobRecord = (jobsQuery.data?.jobs ?? []).find((j) => j.id === activeJobId);
  const consoleOutput = activeJobId
    ? streamLogs[activeJobId] || selectedJobRecord?.output_log || 'Waiting for job output…'
    : '';
  const consoleStatus = activeJobId
    ? streamStatuses[activeJobId] || selectedJobRecord?.status || 'running'
    : null;

  const parseInstallNames = () =>
    installInput
      .split(/[\s,]+/)
      .map((s) => s.trim())
      .filter(Boolean);

  return (
    <section>
      <div className="breadcrumb">
        <Link href={`/servers/${serverId}/overview`}>← Back to server overview</Link>
      </div>

      <div className="page-heading">
        <div>
          <h1>Packages & System Updates</h1>
          <p>
            Unified APT / DNF / YUM package management, dry-run change approval, live streamed job
            execution, and power controls.
            {packagesQuery.data && (
              <>
                {' '}
                Manager: <code>{packagesQuery.data.manager.toUpperCase()}</code>
                {packagesQuery.data.detectedOs ? ` (${packagesQuery.data.detectedOs})` : ''}
              </>
            )}
          </p>
        </div>
        <div className="actions" style={{ flexWrap: 'wrap' }}>
          <Link
            href={`/servers/${serverId}/overview`}
            className="secondary"
            style={{
              display: 'inline-flex',
              alignItems: 'center',
              borderRadius: 8,
              padding: '0.65rem 0.9rem',
              textDecoration: 'none',
            }}
          >
            Overview
          </Link>
          <Link
            href={`/servers/${serverId}/services`}
            className="secondary"
            style={{
              display: 'inline-flex',
              alignItems: 'center',
              borderRadius: 8,
              padding: '0.65rem 0.9rem',
              textDecoration: 'none',
            }}
          >
            Services
          </Link>
          <Link
            href={`/servers/${serverId}/files`}
            className="secondary"
            style={{
              display: 'inline-flex',
              alignItems: 'center',
              borderRadius: 8,
              padding: '0.65rem 0.9rem',
              textDecoration: 'none',
            }}
          >
            Files
          </Link>
          <Link
            href={`/servers/${serverId}/network`}
            className="secondary"
            style={{
              display: 'inline-flex',
              alignItems: 'center',
              borderRadius: 8,
              padding: '0.65rem 0.9rem',
              textDecoration: 'none',
            }}
          >
            Network
          </Link>
          {canTerminal && (
            <Link
              href={`/terminal?serverId=${serverId}`}
              className="secondary"
              style={{
                display: 'inline-flex',
                alignItems: 'center',
                borderRadius: 8,
                padding: '0.65rem 0.9rem',
                textDecoration: 'none',
              }}
            >
              Terminal
            </Link>
          )}
          {canManagePackages && (
            <button
              type="button"
              className="secondary"
              disabled={checkUpdatesMutation.isPending}
              onClick={() => checkUpdatesMutation.mutate()}
            >
              {checkUpdatesMutation.isPending ? 'Refreshing cache…' : 'Check Updates'}
            </button>
          )}
          {canManagePackages && (
            <button
              type="button"
              disabled={previewMutation.isPending || (packagesQuery.data?.outdatedCount ?? 0) === 0}
              onClick={() => previewMutation.mutate({ action: 'upgrade_all' })}
            >
              Review Upgrade All ({packagesQuery.data?.outdatedCount ?? 0})
            </button>
          )}
          {canPower && (
            <>
              <button
                type="button"
                className="danger"
                disabled={previewMutation.isPending}
                onClick={() => previewMutation.mutate({ action: 'reboot' })}
              >
                Reboot
              </button>
              <button
                type="button"
                className="danger"
                disabled={previewMutation.isPending}
                onClick={() => previewMutation.mutate({ action: 'shutdown' })}
              >
                Shutdown
              </button>
            </>
          )}
        </div>
      </div>

      {notice && <div className="success-state">{notice}</div>}
      {actionError && <div className="error-state">{actionError}</div>}
      {packagesQuery.isError && (
        <div className="error-state">{(packagesQuery.error as Error).message}</div>
      )}

      {canManagePackages && (
        <div className="panel" style={{ padding: '0.85rem 1rem', marginBottom: '1rem' }}>
          <div style={{ display: 'flex', gap: '0.6rem', flexWrap: 'wrap', alignItems: 'center' }}>
            <input
              aria-label="Packages to install"
              placeholder="Install packages (e.g. htop, curl, jq)"
              value={installInput}
              onChange={(e) => setInstallInput(e.target.value)}
              style={{ flex: '1 1 260px' }}
            />
            <button
              type="button"
              disabled={parseInstallNames().length === 0 || previewMutation.isPending}
              onClick={() =>
                previewMutation.mutate({
                  action: 'install',
                  packages: parseInstallNames(),
                })
              }
            >
              {previewMutation.isPending ? 'Preparing Preview…' : 'Review & Install'}
            </button>
          </div>
        </div>
      )}

      {activeJobId && (
        <div className="panel" style={{ padding: '0.85rem 1rem', marginBottom: '1rem' }}>
          <div
            style={{
              display: 'flex',
              justifyContent: 'space-between',
              alignItems: 'center',
              marginBottom: '0.5rem',
            }}
          >
            <div>
              <strong>Live Job Output</strong>{' '}
              <small style={{ color: 'var(--muted)' }}>({activeJobId.slice(0, 8)}…)</small>{' '}
              <span
                className={`status ${
                  consoleStatus === 'succeeded'
                    ? 'online'
                    : consoleStatus === 'failed'
                      ? 'offline'
                      : 'unknown'
                }`}
              >
                <i />
                {consoleStatus}
              </span>
            </div>
            <button type="button" className="secondary" onClick={() => setActiveJobId(null)}>
              Hide Console
            </button>
          </div>
          <pre
            style={{
              margin: 0,
              maxHeight: 260,
              overflow: 'auto',
              padding: '0.75rem',
              borderRadius: 8,
              border: '1px solid var(--border)',
              fontSize: '0.78rem',
              whiteSpace: 'pre-wrap',
            }}
          >
            {consoleOutput}
          </pre>
        </div>
      )}

      <div className="tab-bar" role="tablist" aria-label="Package management tabs">
        <button
          type="button"
          role="tab"
          aria-selected={activeTab === 'updates'}
          className={`tab-button ${activeTab === 'updates' ? 'active' : ''}`}
          onClick={() => setActiveTab('updates')}
        >
          Outdated ({packagesQuery.data?.outdatedCount ?? 0})
        </button>
        <button
          type="button"
          role="tab"
          aria-selected={activeTab === 'installed'}
          className={`tab-button ${activeTab === 'installed' ? 'active' : ''}`}
          onClick={() => setActiveTab('installed')}
        >
          Installed ({packagesQuery.data?.installedCount ?? 0})
        </button>
        <button
          type="button"
          role="tab"
          aria-selected={activeTab === 'history'}
          className={`tab-button ${activeTab === 'history' ? 'active' : ''}`}
          onClick={() => setActiveTab('history')}
        >
          History ({jobsQuery.data?.jobs.length ?? 0})
        </button>
      </div>

      {activeTab !== 'history' && (
        <div className="tab-toolbar" style={{ flexWrap: 'wrap', gap: '0.6rem' }}>
          <input
            aria-label="Filter packages"
            placeholder="Filter by package name, repository, or description"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
          />
          <div className="actions">
            {activeTab === 'updates' && canManagePackages && selectedUpdates.size > 0 && (
              <button
                type="button"
                disabled={previewMutation.isPending}
                onClick={() =>
                  previewMutation.mutate({
                    action: 'upgrade',
                    packages: [...selectedUpdates],
                  })
                }
              >
                Review Selected ({selectedUpdates.size})
              </button>
            )}
            <button
              type="button"
              className="secondary"
              disabled={packagesQuery.isFetching}
              onClick={() => void packagesQuery.refetch()}
            >
              {packagesQuery.isFetching ? 'Refreshing…' : 'Reload List'}
            </button>
          </div>
        </div>
      )}

      {activeTab === 'updates' && (
        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                {canManagePackages && <th>Select</th>}
                <th>Package</th>
                <th>Current Version</th>
                <th>Available Version</th>
                <th>Arch</th>
                <th>Repository</th>
                {canManagePackages && <th>Actions</th>}
              </tr>
            </thead>
            <tbody>
              {outdated.map((pkg) => {
                const checked = selectedUpdates.has(pkg.name);
                return (
                  <tr key={`${pkg.name}-${pkg.arch}`}>
                    {canManagePackages && (
                      <td>
                        <input
                          type="checkbox"
                          aria-label={`Select ${pkg.name}`}
                          checked={checked}
                          onChange={() => {
                            setSelectedUpdates((prev) => {
                              const next = new Set(prev);
                              if (next.has(pkg.name)) next.delete(pkg.name);
                              else next.add(pkg.name);
                              return next;
                            });
                          }}
                        />
                      </td>
                    )}
                    <td>
                      <strong>{pkg.name}</strong>
                      {pkg.security && (
                        <span
                          style={{
                            marginLeft: '0.4rem',
                            fontSize: '0.7rem',
                            padding: '0.1rem 0.4rem',
                            borderRadius: 999,
                            border: '1px solid var(--danger)',
                            color: 'var(--danger)',
                          }}
                        >
                          Security
                        </span>
                      )}
                    </td>
                    <td>
                      <code>{pkg.currentVersion ?? '—'}</code>
                    </td>
                    <td>
                      <code>{pkg.newVersion}</code>
                    </td>
                    <td>{pkg.arch}</td>
                    <td>{pkg.repository}</td>
                    {canManagePackages && (
                      <td>
                        <button
                          type="button"
                          className="secondary"
                          disabled={previewMutation.isPending}
                          onClick={() =>
                            previewMutation.mutate({ action: 'upgrade', packages: [pkg.name] })
                          }
                        >
                          Review Upgrade
                        </button>
                      </td>
                    )}
                  </tr>
                );
              })}
              {!packagesQuery.isLoading && outdated.length === 0 && (
                <tr>
                  <td colSpan={canManagePackages ? 7 : 5}>
                    All packages are up to date (or no updates match the filter).
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      )}

      {activeTab === 'installed' && (
        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Package</th>
                <th>Version</th>
                <th>Arch</th>
                <th>Summary</th>
                {canManagePackages && <th>Actions</th>}
              </tr>
            </thead>
            <tbody>
              {installed.slice(0, 300).map((pkg) => (
                <tr key={`${pkg.name}-${pkg.arch}`}>
                  <td>
                    <code>{pkg.name}</code>
                  </td>
                  <td>
                    <code>{pkg.version}</code>
                  </td>
                  <td>{pkg.arch}</td>
                  <td>{pkg.summary || '—'}</td>
                  {canManagePackages && (
                    <td>
                      <button
                        type="button"
                        className="danger"
                        disabled={previewMutation.isPending}
                        onClick={() =>
                          previewMutation.mutate({ action: 'remove', packages: [pkg.name] })
                        }
                      >
                        Review Remove
                      </button>
                    </td>
                  )}
                </tr>
              ))}
              {!packagesQuery.isLoading && installed.length === 0 && (
                <tr>
                  <td colSpan={canManagePackages ? 5 : 4}>
                    No installed packages match the filter.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      )}

      {activeTab === 'history' && (
        <div style={{ display: 'grid', gap: '1rem' }}>
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Time</th>
                  <th>Operation</th>
                  <th>Status</th>
                  <th>Summary</th>
                  <th>Output</th>
                </tr>
              </thead>
              <tbody>
                {(jobsQuery.data?.jobs ?? []).map((job) => (
                  <tr key={job.id}>
                    <td>{new Date(job.created_at).toLocaleString()}</td>
                    <td>
                      <code>{job.type}</code>
                    </td>
                    <td>
                      <span
                        className={`status ${
                          job.status === 'succeeded'
                            ? 'online'
                            : job.status === 'failed'
                              ? 'offline'
                              : 'unknown'
                        }`}
                      >
                        <i />
                        {job.status}
                      </span>
                    </td>
                    <td>{job.approval_summary?.summary?.summaryText || '—'}</td>
                    <td>
                      <button
                        type="button"
                        className="secondary"
                        onClick={() => setActiveJobId(job.id)}
                      >
                        View Output
                      </button>
                    </td>
                  </tr>
                ))}
                {(jobsQuery.data?.jobs.length ?? 0) === 0 && (
                  <tr>
                    <td colSpan={5}>No package or power jobs executed yet.</td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>

          {(jobsQuery.data?.nativeHistory.length ?? 0) > 0 && (
            <div className="panel" style={{ padding: '0.85rem 1rem' }}>
              <h3 style={{ marginTop: 0 }}>Host Package Manager History</h3>
              <div className="table-wrap">
                <table>
                  <thead>
                    <tr>
                      <th>Timestamp</th>
                      <th>Command</th>
                      <th>Changes</th>
                    </tr>
                  </thead>
                  <tbody>
                    {jobsQuery.data!.nativeHistory.map((item, idx) => (
                      <tr key={`${item.timestamp}-${idx}`}>
                        <td>{item.timestamp}</td>
                        <td>
                          <code>{item.command}</code>
                        </td>
                        <td>{item.changes || '—'}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          )}
        </div>
      )}

      {previewData && (
        <div className="dialog-backdrop" role="dialog" aria-modal="true">
          <div className="dialog" style={{ maxWidth: 820, width: '94vw' }}>
            <h2 style={{ marginTop: 0 }}>
              Review & Approve: {previewData.plan.action.replace('_', ' ').toUpperCase()}
            </h2>
            <p style={{ marginTop: 0 }}>
              Manager: <code>{previewData.plan.manager.toUpperCase()}</code> ·{' '}
              {previewData.plan.summary.summaryText}
            </p>

            {previewData.plan.summary.rebootRecommended && (
              <div className="error-state" style={{ marginBottom: '0.75rem' }}>
                Kernel or core init packages are included — a server reboot is recommended after
                applying these changes.
              </div>
            )}

            <div className="grid" style={{ marginBottom: '0.75rem' }}>
              <div>
                <small>Will Install</small>
                <div>
                  <strong>{previewData.plan.summary.installCount}</strong>
                </div>
              </div>
              <div>
                <small>Will Upgrade</small>
                <div>
                  <strong>{previewData.plan.summary.upgradeCount}</strong>
                </div>
              </div>
              <div>
                <small>Will Remove</small>
                <div>
                  <strong>{previewData.plan.summary.removeCount}</strong>
                </div>
              </div>
            </div>

            {(previewData.plan.toInstall.length > 0 ||
              previewData.plan.toUpgrade.length > 0 ||
              previewData.plan.toRemove.length > 0) && (
              <div className="table-wrap" style={{ maxHeight: 220, overflow: 'auto' }}>
                <table>
                  <thead>
                    <tr>
                      <th>Change</th>
                      <th>Package</th>
                      <th>Details</th>
                    </tr>
                  </thead>
                  <tbody>
                    {previewData.plan.toInstall.map((p) => (
                      <tr key={`inst-${p.name}`}>
                        <td>Install</td>
                        <td>
                          <code>{p.name}</code>
                        </td>
                        <td>{p.version ?? 'latest'}</td>
                      </tr>
                    ))}
                    {previewData.plan.toUpgrade.map((p) => (
                      <tr key={`upg-${p.name}`}>
                        <td>Upgrade</td>
                        <td>
                          <code>{p.name}</code>
                        </td>
                        <td>
                          {p.currentVersion ?? '?'} → {p.newVersion ?? 'latest'}
                        </td>
                      </tr>
                    ))}
                    {previewData.plan.toRemove.map((p) => (
                      <tr key={`rem-${p.name}`}>
                        <td style={{ color: 'var(--danger)' }}>Remove</td>
                        <td>
                          <code>{p.name}</code>
                        </td>
                        <td>{p.version ?? ''}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}

            <pre
              style={{
                marginTop: '0.75rem',
                maxHeight: 200,
                overflow: 'auto',
                padding: '0.65rem',
                borderRadius: 8,
                border: '1px solid var(--border)',
                fontSize: '0.76rem',
                whiteSpace: 'pre-wrap',
              }}
            >
              {previewData.plan.rawPreview || 'No dry-run output.'}
            </pre>

            <label
              style={{
                display: 'flex',
                alignItems: 'center',
                gap: '0.5rem',
                marginTop: '0.75rem',
              }}
            >
              <input
                type="checkbox"
                checked={approvalChecked}
                onChange={(e) => setApprovalChecked(e.target.checked)}
              />
              <span>
                I have reviewed all changes above and explicitly approve executing this operation.
              </span>
            </label>

            <div className="dialog-actions">
              <button
                type="button"
                className="secondary"
                onClick={() => {
                  setPreviewData(null);
                  setApprovalChecked(false);
                }}
              >
                Cancel
              </button>
              <button
                type="button"
                className={
                  previewData.plan.action === 'remove' ||
                  previewData.plan.action === 'reboot' ||
                  previewData.plan.action === 'shutdown'
                    ? 'danger'
                    : ''
                }
                disabled={!approvalChecked || executeMutation.isPending}
                onClick={() =>
                  executeMutation.mutate({
                    approvalToken: previewData.approvalToken,
                    action: previewData.plan.action,
                  })
                }
              >
                {executeMutation.isPending ? 'Starting Job…' : 'Approve & Execute'}
              </button>
            </div>
          </div>
        </div>
      )}
    </section>
  );
}
