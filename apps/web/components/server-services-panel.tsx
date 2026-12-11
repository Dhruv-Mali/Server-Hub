'use client';
import { useMutation, useQuery } from '@tanstack/react-query';
import { useState } from 'react';
import { apiFetch } from '../src/api';
import { usePermission } from '../src/usePermission';

export interface SystemdServiceItem {
  unit: string;
  name: string;
  loadState: string;
  activeState: string;
  subState: string;
  enabledState: string;
  description: string;
  isCritical: boolean;
}

interface ServicesListResponse {
  systemdAvailable: boolean;
  message?: string;
  services: SystemdServiceItem[];
  total: number;
  fetchedAt: string;
}

interface ServiceStatusResponse {
  unit: string;
  name: string;
  isCritical: boolean;
  loadedState: string;
  activeState: string;
  subState: string;
  enabledState: string;
  mainPid: number | null;
  memory: string | null;
  rawStatus: string;
  exitCode: number;
  fetchedAt: string;
}

interface ServiceLogsResponse {
  unit: string;
  name: string;
  isCritical: boolean;
  lines: number;
  entries: string[];
  rawLogs: string;
  fetchedAt: string;
}

type ServiceAction = 'start' | 'stop' | 'restart' | 'enable' | 'disable';
type CustomServiceType = 'tomcat' | 'solr' | 'initd' | 'script' | 'custom';
type CustomServiceAction = 'start' | 'stop' | 'restart';

interface CustomServiceItem {
  id: string;
  name: string;
  serviceType: CustomServiceType;
  installPath: string;
  startCommand: string;
  stopCommand: string;
  statusPattern: string;
  useSudo: boolean;
  running: boolean | null;
  pids: number[];
  updatedAt?: string;
}

interface DiscoveredCustomServiceItem {
  name: string;
  serviceType: CustomServiceType;
  installPath: string;
  startCommand: string;
  stopCommand: string;
  statusPattern: string;
  useSudo: boolean;
  running: boolean;
}

const DESTRUCTIVE_ACTIONS = new Set<ServiceAction>(['stop', 'restart', 'disable']);
const APP_SERVICE_PATTERN =
  /^(?:apache2?|httpd|nginx|tomcat\d*|catalina|solr\d*|jetty\d*|docker|containerd|postgresql(?:@.*)?|postgres|mysql|mysqld|mariadb|redis(?:-server)?|php[\d.]*-fpm|node|pm2.*|caddy|haproxy|traefik|varnish|supervisor|supervisord|memcached|mongod?|elasticsearch|opensearch|rabbitmq-server|grafana-server|prometheus|dspace.*)$/i;

function isDetectedAppService(svc: SystemdServiceItem): boolean {
  return svc.loadState !== 'not-found' && APP_SERVICE_PATTERN.test(svc.name);
}

export function ServerServicesPanel({ serverId }: { serverId: string }) {
  const canRead = usePermission()('servers.read');
  const canManage = usePermission()('services.manage');

  const [search, setSearch] = useState('');
  const [stateFilter, setStateFilter] = useState<'all' | 'apps' | 'active' | 'inactive' | 'failed'>(
    'all',
  );
  const [refreshMs, setRefreshMs] = useState<number>(5000);
  const [actionNotice, setActionNotice] = useState('');
  const [actionError, setActionError] = useState('');

  const [criticalPrompt, setCriticalPrompt] = useState<{
    service: SystemdServiceItem;
    action: ServiceAction;
  } | null>(null);
  const [criticalInput, setCriticalInput] = useState('');
  const [sudoPrompt, setSudoPrompt] = useState<{
    kind: 'systemd' | 'custom';
    unit: string;
    customId?: string;
    action: ServiceAction;
    confirmCritical?: boolean;
    confirmService?: string;
    error: string;
  } | null>(null);
  const [sudoPasswordInput, setSudoPasswordInput] = useState('');

  const [addCustomOpen, setAddCustomOpen] = useState(false);
  const [customName, setCustomName] = useState('');
  const [customType, setCustomType] = useState<CustomServiceType>('tomcat');
  const [customInstallPath, setCustomInstallPath] = useState('/opt/tomcat');
  const [customStartCmd, setCustomStartCmd] = useState('');
  const [customStopCmd, setCustomStopCmd] = useState('');
  const [customStatusPattern, setCustomStatusPattern] = useState('');
  const [customUseSudo, setCustomUseSudo] = useState(false);
  const [discoveredPaths, setDiscoveredPaths] = useState<DiscoveredCustomServiceItem[]>([]);
  const [discoverDone, setDiscoverDone] = useState(false);

  const [statusUnit, setStatusUnit] = useState<string | null>(null);
  const [logsTarget, setLogsTarget] = useState<SystemdServiceItem | null>(null);
  const [logLines, setLogLines] = useState('100');
  const [logPriority, setLogPriority] = useState('');
  const [logSince, setLogSince] = useState('');
  const [logsAutoRefresh, setLogsAutoRefresh] = useState(true);

  const servicesQuery = useQuery({
    queryKey: ['server-services', serverId],
    enabled: Boolean(canRead && serverId),
    refetchInterval: refreshMs > 0 ? refreshMs : false,
    queryFn: () => apiFetch<ServicesListResponse>(`/servers/${serverId}/services`),
  });

  const customServicesQuery = useQuery({
    queryKey: ['server-custom-services', serverId],
    enabled: Boolean(canRead && serverId),
    refetchInterval: refreshMs > 0 ? refreshMs : false,
    queryFn: () =>
      apiFetch<{ probeAvailable: boolean; services: CustomServiceItem[]; fetchedAt: string }>(
        `/servers/${serverId}/custom-services`,
      ),
  });

  const discoverPathsMutation = useMutation({
    mutationFn: () =>
      apiFetch<{ suggestions: DiscoveredCustomServiceItem[] }>(
        `/servers/${serverId}/custom-services/discover`,
        { method: 'POST', body: JSON.stringify({}) },
      ),
    onSuccess: (data) => {
      setActionError('');
      setDiscoveredPaths(data.suggestions ?? []);
      setDiscoverDone(true);
    },
    onError: (err) => {
      setActionError(err instanceof Error ? err.message : 'Failed to scan server paths');
    },
  });

  const addCustomServiceMutation = useMutation({
    mutationFn: (payload: {
      name: string;
      serviceType: CustomServiceType;
      installPath?: string;
      startCommand?: string;
      stopCommand?: string;
      statusPattern?: string;
      useSudo: boolean;
    }) =>
      apiFetch<CustomServiceItem>(`/servers/${serverId}/custom-services`, {
        method: 'POST',
        body: JSON.stringify(payload),
      }),
    onSuccess: (_data, vars) => {
      setActionError('');
      setActionNotice(`Added custom service "${vars.name}".`);
      setAddCustomOpen(false);
      setCustomName('');
      setCustomStartCmd('');
      setCustomStopCmd('');
      setCustomStatusPattern('');
      setDiscoveredPaths((prev) => prev.filter((item) => item.name !== vars.name));
      void customServicesQuery.refetch();
    },
    onError: (err) => {
      setActionError(err instanceof Error ? err.message : 'Failed to save custom service');
    },
  });

  const deleteCustomServiceMutation = useMutation({
    mutationFn: (customId: string) =>
      apiFetch<{ ok: boolean }>(`/servers/${serverId}/custom-services/${customId}`, {
        method: 'DELETE',
      }),
    onSuccess: () => {
      setActionError('');
      void customServicesQuery.refetch();
    },
    onError: (err) => {
      setActionError(err instanceof Error ? err.message : 'Failed to remove custom service');
    },
  });

  const customActionMutation = useMutation({
    mutationFn: (vars: {
      customId: string;
      name: string;
      action: CustomServiceAction;
      sudoPassword?: string;
      useSshPasswordForSudo?: boolean;
    }) =>
      apiFetch<{ ok: boolean; name: string; action: string; output?: string }>(
        `/servers/${serverId}/custom-services/${vars.customId}/${vars.action}`,
        {
          method: 'POST',
          body: JSON.stringify({
            sudoPassword: vars.sudoPassword,
            useSshPasswordForSudo: vars.useSshPasswordForSudo,
          }),
        },
      ),
    onSuccess: (_data, vars) => {
      setActionError('');
      setActionNotice(`Executed "${vars.action}" on ${vars.name}.`);
      setSudoPrompt(null);
      setSudoPasswordInput('');
      void customServicesQuery.refetch();
    },
    onError: (err, vars) => {
      setActionNotice('');
      const msg = err instanceof Error ? err.message : 'Custom service action failed';
      setActionError(msg);
      if (msg.toLowerCase().includes('sudo') && !vars.sudoPassword && !vars.useSshPasswordForSudo) {
        setSudoPasswordInput('');
        setSudoPrompt({
          kind: 'custom',
          customId: vars.customId,
          unit: vars.name,
          action: vars.action,
          error: msg,
        });
      } else if (sudoPrompt) {
        setSudoPrompt((prev) => (prev ? { ...prev, error: msg } : prev));
      }
    },
  });

  const statusQuery = useQuery({
    queryKey: ['server-service-status', serverId, statusUnit],
    enabled: Boolean(canRead && serverId && statusUnit),
    queryFn: () =>
      apiFetch<ServiceStatusResponse>(
        `/servers/${serverId}/services/${encodeURIComponent(statusUnit!)}/status`,
      ),
  });

  const logsQuery = useQuery({
    queryKey: [
      'server-service-logs',
      serverId,
      logsTarget?.unit ?? null,
      logLines,
      logPriority,
      logSince,
    ],
    enabled: Boolean(canRead && serverId && logsTarget),
    refetchInterval: logsTarget && logsAutoRefresh ? 5000 : false,
    queryFn: () => {
      const qs = new URLSearchParams();
      qs.set('lines', logLines || '100');
      if (logPriority) qs.set('priority', logPriority);
      if (logSince.trim()) qs.set('since', logSince.trim());
      return apiFetch<ServiceLogsResponse>(
        `/servers/${serverId}/services/${encodeURIComponent(logsTarget!.unit)}/logs?${qs.toString()}`,
      );
    },
  });

  const serviceMutation = useMutation({
    mutationFn: (vars: {
      unit: string;
      action: ServiceAction;
      confirmCritical?: boolean;
      confirmService?: string;
      sudoPassword?: string;
      useSshPasswordForSudo?: boolean;
    }) =>
      apiFetch<{ ok: boolean; unit: string; action: string }>(
        `/servers/${serverId}/services/${encodeURIComponent(vars.unit)}/${vars.action}`,
        {
          method: 'POST',
          body: JSON.stringify({
            confirmCritical: vars.confirmCritical,
            confirmService: vars.confirmService,
            sudoPassword: vars.sudoPassword,
            useSshPasswordForSudo: vars.useSshPasswordForSudo,
          }),
        },
      ),
    onSuccess: (_data, vars) => {
      setActionError('');
      setActionNotice(`Executed "${vars.action}" on ${vars.unit}.`);
      setCriticalPrompt(null);
      setCriticalInput('');
      setSudoPrompt(null);
      setSudoPasswordInput('');
      void servicesQuery.refetch();
      if (statusUnit === vars.unit) {
        void statusQuery.refetch();
      }
    },
    onError: (err, vars) => {
      setActionNotice('');
      const msg = err instanceof Error ? err.message : 'Service action failed';
      setActionError(msg);
      const isSudoFailure = msg.toLowerCase().includes('sudo');
      if (isSudoFailure && !vars.sudoPassword && !vars.useSshPasswordForSudo) {
        setCriticalPrompt(null);
        setSudoPasswordInput('');
        setSudoPrompt({
          kind: 'systemd',
          unit: vars.unit,
          action: vars.action,
          confirmCritical: vars.confirmCritical,
          confirmService: vars.confirmService,
          error: msg,
        });
      } else if (sudoPrompt) {
        setSudoPrompt((prev) => (prev ? { ...prev, error: msg } : prev));
      }
    },
  });

  function triggerAction(svc: SystemdServiceItem, action: ServiceAction) {
    setActionError('');
    setActionNotice('');
    if (svc.isCritical && DESTRUCTIVE_ACTIONS.has(action)) {
      setCriticalInput('');
      setCriticalPrompt({ service: svc, action });
      return;
    }
    serviceMutation.mutate({ unit: svc.unit, action });
  }

  const allServices = servicesQuery.data?.services ?? [];
  const detectedAppServices = allServices.filter(isDetectedAppService);
  const filteredServices = allServices.filter((svc) => {
    if (stateFilter === 'apps' && !isDetectedAppService(svc)) return false;
    if (stateFilter === 'active' && svc.activeState !== 'active') return false;
    if (stateFilter === 'inactive' && svc.activeState === 'active') return false;
    if (stateFilter === 'failed' && svc.activeState !== 'failed') return false;
    const q = search.trim().toLowerCase();
    if (!q) return true;
    return (
      svc.unit.toLowerCase().includes(q) ||
      svc.name.toLowerCase().includes(q) ||
      svc.description.toLowerCase().includes(q)
    );
  });

  const criticalConfirmed =
    criticalPrompt &&
    (criticalInput.trim().toLowerCase() === criticalPrompt.service.name.toLowerCase() ||
      criticalInput.trim().toLowerCase() === criticalPrompt.service.unit.toLowerCase());

  return (
    <div>
      <div className="tab-toolbar" style={{ flexWrap: 'wrap', gap: '0.6rem' }}>
        <input
          aria-label="Filter services"
          placeholder="Search service unit or description"
          value={search}
          onChange={(e) => setSearch(e.target.value)}
        />
        <div className="actions" style={{ flexWrap: 'wrap' }}>
          {(['all', 'apps', 'active', 'inactive', 'failed'] as const).map((st) => (
            <button
              key={st}
              type="button"
              className={stateFilter === st ? '' : 'secondary'}
              onClick={() => setStateFilter(st)}
            >
              {st === 'apps' ? `app services (${detectedAppServices.length})` : st}
            </button>
          ))}
          <select
            aria-label="Services live refresh interval"
            value={String(refreshMs)}
            onChange={(e) => setRefreshMs(Number(e.target.value))}
          >
            <option value="0">Auto-refresh: Off</option>
            <option value="3000">Auto-refresh: 3s</option>
            <option value="5000">Auto-refresh: 5s</option>
            <option value="10000">Auto-refresh: 10s</option>
            <option value="30000">Auto-refresh: 30s</option>
          </select>
          <button
            type="button"
            className="secondary"
            disabled={servicesQuery.isFetching}
            onClick={() => void servicesQuery.refetch()}
          >
            {servicesQuery.isFetching ? 'Refreshing…' : 'Refresh'}
          </button>
        </div>
      </div>

      {servicesQuery.data?.fetchedAt && (
        <p style={{ margin: '0 0 0.65rem', color: 'var(--muted)', fontSize: '0.82rem' }}>
          Showing {filteredServices.length} of {servicesQuery.data.total} services · Last updated{' '}
          {new Date(servicesQuery.data.fetchedAt).toLocaleTimeString()}
        </p>
      )}

      {actionNotice && <div className="success-state">{actionNotice}</div>}
      {actionError && (
        <div className="error-state" style={{ display: 'grid', gap: '0.35rem' }}>
          <div>{actionError}</div>
          {actionError.toLowerCase().includes('sudo') && (
            <div style={{ fontSize: '0.84rem', opacity: 0.92 }}>
              This SSH user needs passwordless <code>sudo</code> on the target server. Run as{' '}
              <code>root</code> (or a sudo admin) on the server:{' '}
              <code>
                echo &apos;&lt;ssh-user&gt; ALL=(ALL) NOPASSWD: ALL&apos; &gt;
                /etc/sudoers.d/serverhub &amp;&amp; chmod 0440 /etc/sudoers.d/serverhub
              </code>
              , or update this server&apos;s SSH user under <strong>Servers → Edit Server</strong>.
            </div>
          )}
        </div>
      )}

      {detectedAppServices.length > 0 && (
        <div className="panel" style={{ marginBottom: '0.85rem', display: 'grid', gap: '0.65rem' }}>
          <div
            style={{
              display: 'flex',
              justifyContent: 'space-between',
              alignItems: 'center',
              flexWrap: 'wrap',
              gap: '0.5rem',
            }}
          >
            <div>
              <strong>Detected Application Services ({detectedAppServices.length})</strong>
              <p className="muted" style={{ margin: '0.15rem 0 0', fontSize: '0.82rem' }}>
                Auto-discovered web, app, database, and runtime services on this server.
              </p>
            </div>
          </div>
          <div
            style={{
              display: 'grid',
              gridTemplateColumns: 'repeat(auto-fit, minmax(250px, 1fr))',
              gap: '0.65rem',
            }}
          >
            {detectedAppServices.map((svc) => {
              const isActive = svc.activeState === 'active';
              const isFailed = svc.activeState === 'failed';
              return (
                <div
                  key={`app-${svc.unit}`}
                  style={{
                    border: '1px solid var(--border)',
                    borderRadius: 10,
                    padding: '0.7rem 0.85rem',
                    background: 'color-mix(in srgb, var(--bg-subtle) 55%, var(--panel))',
                    display: 'grid',
                    gap: '0.5rem',
                  }}
                >
                  <div
                    style={{
                      display: 'flex',
                      justifyContent: 'space-between',
                      alignItems: 'center',
                      gap: '0.5rem',
                    }}
                  >
                    <strong style={{ fontSize: '0.92rem' }}>{svc.name}</strong>
                    <span
                      className={`status ${isActive ? 'online' : isFailed ? 'offline' : 'unknown'}`}
                    >
                      <i />
                      {svc.activeState}
                    </span>
                  </div>
                  <div className="actions" style={{ gap: '0.35rem', flexWrap: 'wrap' }}>
                    {canManage && !isActive && (
                      <button
                        type="button"
                        className="btn-sm"
                        disabled={serviceMutation.isPending}
                        onClick={() => triggerAction(svc, 'start')}
                      >
                        Start
                      </button>
                    )}
                    {canManage && isActive && (
                      <button
                        type="button"
                        className="danger btn-sm"
                        disabled={serviceMutation.isPending}
                        onClick={() => triggerAction(svc, 'stop')}
                      >
                        Stop
                      </button>
                    )}
                    {canManage && (
                      <button
                        type="button"
                        className="secondary btn-sm"
                        disabled={serviceMutation.isPending}
                        onClick={() => triggerAction(svc, 'restart')}
                      >
                        Restart
                      </button>
                    )}
                    <button
                      type="button"
                      className="secondary btn-sm"
                      onClick={() => setLogsTarget(svc)}
                    >
                      Logs
                    </button>
                  </div>
                </div>
              );
            })}
          </div>
        </div>
      )}
      {servicesQuery.isError && (
        <div className="error-state">
          {(servicesQuery.error as Error).message || 'Failed to load systemd services.'}
        </div>
      )}
      {servicesQuery.data && !servicesQuery.data.systemdAvailable && (
        <div className="error-state">
          systemd is not active on this target host:{' '}
          {servicesQuery.data.message || 'No systemd init detected.'}
        </div>
      )}

      <div className="panel" style={{ marginBottom: '0.85rem', display: 'grid', gap: '0.75rem' }}>
        <div
          style={{
            display: 'flex',
            justifyContent: 'space-between',
            alignItems: 'center',
            flexWrap: 'wrap',
            gap: '0.6rem',
          }}
        >
          <div>
            <strong>
              Custom &amp; Path-Based Services ({customServicesQuery.data?.services.length ?? 0})
            </strong>
            <p className="muted" style={{ margin: '0.15rem 0 0', fontSize: '0.82rem' }}>
              Turn ON / OFF apps installed in any custom Linux folder (e.g. <code>/opt/tomcat</code>
              , <code>/opt/solr</code>, or custom startup/shutdown scripts) without systemd.
            </p>
          </div>
          <div className="actions" style={{ gap: '0.45rem', flexWrap: 'wrap' }}>
            <button
              type="button"
              className="secondary btn-sm"
              disabled={discoverPathsMutation.isPending}
              onClick={() => discoverPathsMutation.mutate()}
            >
              {discoverPathsMutation.isPending ? 'Scanning Paths…' : 'Scan Server Paths'}
            </button>
            {canManage && (
              <button
                type="button"
                className="sub-btn-tint btn-sm"
                onClick={() => setAddCustomOpen(true)}
              >
                + Add Custom Path
              </button>
            )}
          </div>
        </div>

        {discoverDone && (
          <div
            style={{
              border: '1px solid var(--border)',
              borderRadius: 10,
              padding: '0.7rem 0.85rem',
              background: 'color-mix(in srgb, var(--bg-subtle) 45%, var(--panel))',
              display: 'grid',
              gap: '0.5rem',
            }}
          >
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
              <strong style={{ fontSize: '0.86rem' }}>
                Discovered Paths on Server ({discoveredPaths.length})
              </strong>
              <button
                type="button"
                className="secondary btn-sm"
                onClick={() => {
                  setDiscoverDone(false);
                  setDiscoveredPaths([]);
                }}
              >
                Hide
              </button>
            </div>
            {discoveredPaths.length === 0 ? (
              <span className="muted" style={{ fontSize: '0.82rem' }}>
                No extra Tomcat, Solr, or init.d paths auto-detected under /opt, /usr/local, /srv,
                /var, or home. Use <strong>+ Add Custom Path</strong> to register any folder.
              </span>
            ) : (
              <div style={{ display: 'grid', gap: '0.4rem' }}>
                {discoveredPaths.map((sug) => {
                  const alreadyAdded = (customServicesQuery.data?.services ?? []).some(
                    (s) => s.installPath === sug.installPath && s.serviceType === sug.serviceType,
                  );
                  return (
                    <div
                      key={`${sug.serviceType}:${sug.installPath}`}
                      style={{
                        display: 'flex',
                        justifyContent: 'space-between',
                        alignItems: 'center',
                        flexWrap: 'wrap',
                        gap: '0.5rem',
                        padding: '0.45rem 0.6rem',
                        borderRadius: 8,
                        border: '1px solid var(--border)',
                        background: 'var(--panel)',
                      }}
                    >
                      <div
                        style={{
                          display: 'flex',
                          alignItems: 'center',
                          gap: '0.5rem',
                          flexWrap: 'wrap',
                        }}
                      >
                        <strong>{sug.name}</strong>
                        <span className="badge">{sug.serviceType}</span>
                        <code>{sug.installPath}</code>
                        <span className={`status ${sug.running ? 'online' : 'unknown'}`}>
                          <i />
                          {sug.running ? 'Running' : 'Stopped'}
                        </span>
                      </div>
                      {canManage && (
                        <button
                          type="button"
                          className="btn-sm"
                          disabled={alreadyAdded || addCustomServiceMutation.isPending}
                          onClick={() => addCustomServiceMutation.mutate(sug)}
                        >
                          {alreadyAdded ? 'Added' : '+ Add Control'}
                        </button>
                      )}
                    </div>
                  );
                })}
              </div>
            )}
          </div>
        )}

        {(customServicesQuery.data?.services.length ?? 0) > 0 && (
          <div
            style={{
              display: 'grid',
              gridTemplateColumns: 'repeat(auto-fit, minmax(275px, 1fr))',
              gap: '0.65rem',
            }}
          >
            {(customServicesQuery.data?.services ?? []).map((cs) => {
              const isRunning = cs.running === true;
              const isBusy =
                customActionMutation.isPending || deleteCustomServiceMutation.isPending;
              return (
                <div
                  key={cs.id}
                  style={{
                    border: '1px solid var(--border)',
                    borderRadius: 10,
                    padding: '0.75rem 0.85rem',
                    background: 'color-mix(in srgb, var(--bg-subtle) 55%, var(--panel))',
                    display: 'grid',
                    gap: '0.5rem',
                  }}
                >
                  <div
                    style={{
                      display: 'flex',
                      justifyContent: 'space-between',
                      alignItems: 'center',
                      gap: '0.45rem',
                    }}
                  >
                    <div
                      style={{ display: 'flex', alignItems: 'center', gap: '0.45rem', minWidth: 0 }}
                    >
                      <strong style={{ fontSize: '0.92rem' }}>{cs.name}</strong>
                      <span className="badge">{cs.serviceType}</span>
                    </div>
                    <span className={`status ${isRunning ? 'online' : 'unknown'}`}>
                      <i />
                      {cs.running === null
                        ? 'Unknown'
                        : isRunning
                          ? `Running (${cs.pids.join(', ')})`
                          : 'Stopped'}
                    </span>
                  </div>
                  {cs.installPath && (
                    <code style={{ fontSize: '0.76rem', opacity: 0.85 }}>{cs.installPath}</code>
                  )}
                  <div className="actions" style={{ gap: '0.35rem', flexWrap: 'wrap' }}>
                    {canManage && !isRunning && (
                      <button
                        type="button"
                        className="btn-sm"
                        disabled={isBusy}
                        onClick={() =>
                          customActionMutation.mutate({
                            customId: cs.id,
                            name: cs.name,
                            action: 'start',
                          })
                        }
                      >
                        Start
                      </button>
                    )}
                    {canManage && isRunning && (
                      <button
                        type="button"
                        className="danger btn-sm"
                        disabled={isBusy}
                        onClick={() =>
                          customActionMutation.mutate({
                            customId: cs.id,
                            name: cs.name,
                            action: 'stop',
                          })
                        }
                      >
                        Stop
                      </button>
                    )}
                    {canManage && (
                      <button
                        type="button"
                        className="secondary btn-sm"
                        disabled={isBusy}
                        onClick={() =>
                          customActionMutation.mutate({
                            customId: cs.id,
                            name: cs.name,
                            action: 'restart',
                          })
                        }
                      >
                        Restart
                      </button>
                    )}
                    {canManage && (
                      <button
                        type="button"
                        className="secondary btn-sm"
                        aria-label={`Remove ${cs.name}`}
                        disabled={isBusy}
                        onClick={() => deleteCustomServiceMutation.mutate(cs.id)}
                      >
                        Remove
                      </button>
                    )}
                  </div>
                </div>
              );
            })}
          </div>
        )}
      </div>

      <div className="table-wrap">
        <table>
          <thead>
            <tr>
              <th>Service</th>
              <th>State</th>
              <th>Boot / Preset</th>
              <th>Description</th>
              <th>Actions</th>
            </tr>
          </thead>
          <tbody>
            {filteredServices.map((svc) => {
              const isActive = svc.activeState === 'active';
              const isFailed = svc.activeState === 'failed';
              const isEnabled = svc.enabledState === 'enabled';
              return (
                <tr key={svc.unit}>
                  <td>
                    <div style={{ display: 'flex', alignItems: 'center', gap: '0.4rem' }}>
                      <code>{svc.unit}</code>
                      {svc.isCritical && (
                        <span
                          style={{
                            fontSize: '0.7rem',
                            padding: '0.1rem 0.4rem',
                            borderRadius: 999,
                            border: '1px solid var(--danger)',
                            color: 'var(--danger)',
                            fontWeight: 600,
                          }}
                        >
                          Critical
                        </span>
                      )}
                    </div>
                  </td>
                  <td>
                    <span
                      className={`status ${isActive ? 'online' : isFailed ? 'offline' : 'unknown'}`}
                    >
                      <i />
                      {svc.activeState} ({svc.subState})
                    </span>
                  </td>
                  <td>{svc.enabledState}</td>
                  <td>{svc.description || '—'}</td>
                  <td>
                    <div className="actions" style={{ flexWrap: 'wrap', gap: '0.35rem' }}>
                      <button
                        type="button"
                        className="secondary"
                        onClick={() => setStatusUnit(svc.unit)}
                      >
                        Status
                      </button>
                      <button
                        type="button"
                        className="secondary"
                        onClick={() => setLogsTarget(svc)}
                      >
                        Logs
                      </button>
                      {canManage && (
                        <>
                          {!isActive && (
                            <button
                              type="button"
                              disabled={serviceMutation.isPending}
                              onClick={() => triggerAction(svc, 'start')}
                            >
                              Start
                            </button>
                          )}
                          <button
                            type="button"
                            className="secondary"
                            disabled={serviceMutation.isPending}
                            onClick={() => triggerAction(svc, 'restart')}
                          >
                            Restart
                          </button>
                          {isActive && (
                            <button
                              type="button"
                              className="danger"
                              disabled={serviceMutation.isPending}
                              onClick={() => triggerAction(svc, 'stop')}
                            >
                              Stop
                            </button>
                          )}
                          <button
                            type="button"
                            className="secondary"
                            disabled={serviceMutation.isPending}
                            onClick={() => triggerAction(svc, isEnabled ? 'disable' : 'enable')}
                          >
                            {isEnabled ? 'Disable' : 'Enable'}
                          </button>
                        </>
                      )}
                    </div>
                  </td>
                </tr>
              );
            })}
            {!servicesQuery.isLoading && filteredServices.length === 0 && (
              <tr>
                <td colSpan={5}>No systemd services match the current filter.</td>
              </tr>
            )}
          </tbody>
        </table>
      </div>

      {criticalPrompt && (
        <div className="dialog-backdrop" role="dialog" aria-modal="true">
          <div className="dialog confirm">
            <h2>Confirm Critical Service Action</h2>
            <p>
              <strong>{criticalPrompt.service.unit}</strong> is a protected critical system service.
              Running <strong>{criticalPrompt.action}</strong> may interrupt SSH access or essential
              host connectivity.
            </p>
            <label>
              Type <code>{criticalPrompt.service.name}</code> to confirm
              <input
                aria-label="Confirm critical service name"
                placeholder={criticalPrompt.service.name}
                value={criticalInput}
                onChange={(e) => setCriticalInput(e.target.value)}
              />
            </label>
            <div className="dialog-actions">
              <button
                type="button"
                className="secondary"
                onClick={() => {
                  setCriticalPrompt(null);
                  setCriticalInput('');
                }}
              >
                Cancel
              </button>
              <button
                type="button"
                className="danger"
                disabled={!criticalConfirmed || serviceMutation.isPending}
                onClick={() =>
                  serviceMutation.mutate({
                    unit: criticalPrompt.service.unit,
                    action: criticalPrompt.action,
                    confirmCritical: true,
                    confirmService: criticalInput.trim(),
                  })
                }
              >
                {serviceMutation.isPending ? 'Executing…' : `Confirm ${criticalPrompt.action}`}
              </button>
            </div>
          </div>
        </div>
      )}

      {statusUnit && (
        <div className="dialog-backdrop" role="dialog" aria-modal="true">
          <div className="dialog" style={{ maxWidth: 760, width: '92vw' }}>
            <div
              style={{
                display: 'flex',
                justifyContent: 'space-between',
                alignItems: 'center',
                gap: '0.75rem',
              }}
            >
              <h2 style={{ margin: 0 }}>Service Status: {statusUnit}</h2>
              <button
                type="button"
                className="secondary"
                disabled={statusQuery.isFetching}
                onClick={() => void statusQuery.refetch()}
              >
                {statusQuery.isFetching ? 'Refreshing…' : 'Refresh'}
              </button>
            </div>
            {statusQuery.isLoading && <p>Loading systemctl status…</p>}
            {statusQuery.isError && (
              <div className="error-state">{(statusQuery.error as Error).message}</div>
            )}
            {statusQuery.data && (
              <>
                <div className="grid" style={{ marginTop: '0.75rem' }}>
                  <div>
                    <small>Active</small>
                    <div>
                      <strong>
                        {statusQuery.data.activeState} ({statusQuery.data.subState})
                      </strong>
                    </div>
                  </div>
                  <div>
                    <small>Enabled</small>
                    <div>
                      <strong>{statusQuery.data.enabledState}</strong>
                    </div>
                  </div>
                  <div>
                    <small>Main PID</small>
                    <div>
                      <strong>{statusQuery.data.mainPid ?? '—'}</strong>
                    </div>
                  </div>
                  <div>
                    <small>Memory</small>
                    <div>
                      <strong>{statusQuery.data.memory ?? '—'}</strong>
                    </div>
                  </div>
                </div>
                <pre
                  style={{
                    marginTop: '0.75rem',
                    maxHeight: 340,
                    overflow: 'auto',
                    padding: '0.75rem',
                    borderRadius: 8,
                    border: '1px solid var(--border)',
                    fontSize: '0.8rem',
                    whiteSpace: 'pre-wrap',
                  }}
                >
                  {statusQuery.data.rawStatus || 'No output returned.'}
                </pre>
              </>
            )}
            <div className="dialog-actions">
              <button type="button" className="secondary" onClick={() => setStatusUnit(null)}>
                Close
              </button>
            </div>
          </div>
        </div>
      )}

      {logsTarget && (
        <div className="dialog-backdrop" role="dialog" aria-modal="true">
          <div className="dialog" style={{ maxWidth: 880, width: '94vw' }}>
            <h2 style={{ marginTop: 0 }}>journalctl Logs: {logsTarget.unit}</h2>
            <div className="tab-toolbar" style={{ flexWrap: 'wrap', gap: '0.5rem' }}>
              <select
                aria-label="Log line count"
                value={logLines}
                onChange={(e) => setLogLines(e.target.value)}
              >
                <option value="50">Last 50 lines</option>
                <option value="100">Last 100 lines</option>
                <option value="250">Last 250 lines</option>
                <option value="500">Last 500 lines</option>
              </select>
              <select
                aria-label="Log priority filter"
                value={logPriority}
                onChange={(e) => setLogPriority(e.target.value)}
              >
                <option value="">All priorities</option>
                <option value="err">err and higher</option>
                <option value="warning">warning and higher</option>
                <option value="notice">notice and higher</option>
                <option value="info">info and higher</option>
              </select>
              <select
                aria-label="Log since range"
                value={logSince}
                onChange={(e) => setLogSince(e.target.value)}
              >
                <option value="">Any time</option>
                <option value="15m">Since 15m</option>
                <option value="1h">Since 1h</option>
                <option value="24h">Since 24h</option>
                <option value="today">Today</option>
              </select>
              <button
                type="button"
                className={logsAutoRefresh ? '' : 'secondary'}
                onClick={() => setLogsAutoRefresh((v) => !v)}
              >
                Live tail: {logsAutoRefresh ? 'On' : 'Off'}
              </button>
              <button
                type="button"
                className="secondary"
                disabled={logsQuery.isFetching}
                onClick={() => void logsQuery.refetch()}
              >
                {logsQuery.isFetching ? 'Loading…' : 'Refresh'}
              </button>
            </div>
            {logsQuery.isError && (
              <div className="error-state">{(logsQuery.error as Error).message}</div>
            )}
            <pre
              style={{
                maxHeight: 400,
                overflow: 'auto',
                padding: '0.75rem',
                borderRadius: 8,
                border: '1px solid var(--border)',
                fontSize: '0.78rem',
                whiteSpace: 'pre-wrap',
                marginTop: '0.5rem',
              }}
            >
              {logsQuery.isLoading
                ? 'Loading journalctl output…'
                : logsQuery.data?.rawLogs || '-- No journal entries returned --'}
            </pre>
            <div className="dialog-actions">
              <button type="button" className="secondary" onClick={() => setLogsTarget(null)}>
                Close
              </button>
            </div>
          </div>
        </div>
      )}

      {addCustomOpen && (
        <div className="dialog-backdrop" role="dialog" aria-modal="true">
          <div className="dialog" style={{ maxWidth: 540, width: '94vw' }}>
            <h2 style={{ marginTop: 0 }}>Add Custom Path Service</h2>
            <p className="muted" style={{ marginTop: 0 }}>
              Register any service installed in a custom directory so you can start and stop it
              directly from ServerHub.
            </p>
            <div style={{ display: 'grid', gap: '0.75rem' }}>
              <label>
                Display Name
                <input
                  placeholder="e.g. DSpace Tomcat"
                  value={customName}
                  onChange={(e) => setCustomName(e.target.value)}
                />
              </label>
              <label>
                Service Type
                <select
                  value={customType}
                  onChange={(e) => setCustomType(e.target.value as CustomServiceType)}
                >
                  <option value="tomcat">Tomcat (bin/startup.sh &amp; bin/shutdown.sh)</option>
                  <option value="solr">Apache Solr (bin/solr start &amp; stop)</option>
                  <option value="initd">SysV init.d script (/etc/init.d/...)</option>
                  <option value="script">Custom Script / Start &amp; Stop Commands</option>
                </select>
              </label>
              {customType !== 'script' && customType !== 'custom' && (
                <label>
                  {customType === 'initd' ? 'init.d Script Path' : 'Install Folder Path'}
                  <input
                    placeholder={
                      customType === 'tomcat'
                        ? '/opt/tomcat'
                        : customType === 'solr'
                          ? '/opt/solr'
                          : '/etc/init.d/tomcat'
                    }
                    value={customInstallPath}
                    onChange={(e) => setCustomInstallPath(e.target.value)}
                  />
                </label>
              )}
              {(customType === 'script' || customType === 'custom') && (
                <>
                  <label>
                    Install / App Folder (optional, used to detect status)
                    <input
                      placeholder="/opt/myapp"
                      value={customInstallPath}
                      onChange={(e) => setCustomInstallPath(e.target.value)}
                    />
                  </label>
                  <label>
                    Start Command
                    <input
                      placeholder="/opt/myapp/bin/start.sh"
                      value={customStartCmd}
                      onChange={(e) => setCustomStartCmd(e.target.value)}
                    />
                  </label>
                  <label>
                    Stop Command
                    <input
                      placeholder="/opt/myapp/bin/stop.sh"
                      value={customStopCmd}
                      onChange={(e) => setCustomStopCmd(e.target.value)}
                    />
                  </label>
                </>
              )}
              <label>
                Process Match Text (optional, detects Running vs Stopped)
                <input
                  placeholder="Defaults to install folder path"
                  value={customStatusPattern}
                  onChange={(e) => setCustomStatusPattern(e.target.value)}
                />
              </label>
              <label style={{ display: 'flex', alignItems: 'center', gap: '0.5rem' }}>
                <input
                  type="checkbox"
                  checked={customUseSudo}
                  onChange={(e) => setCustomUseSudo(e.target.checked)}
                />
                <span>Run Start / Stop with sudo</span>
              </label>
            </div>
            <div className="dialog-actions">
              <button
                type="button"
                className="secondary"
                disabled={addCustomServiceMutation.isPending}
                onClick={() => setAddCustomOpen(false)}
              >
                Cancel
              </button>
              <button
                type="button"
                disabled={
                  !customName.trim() ||
                  (customType !== 'script' &&
                    customType !== 'custom' &&
                    !customInstallPath.trim()) ||
                  ((customType === 'script' || customType === 'custom') &&
                    (!customStartCmd.trim() || !customStopCmd.trim())) ||
                  addCustomServiceMutation.isPending
                }
                onClick={() =>
                  addCustomServiceMutation.mutate({
                    name: customName.trim(),
                    serviceType: customType,
                    installPath: customInstallPath.trim() || undefined,
                    startCommand:
                      customType === 'script' || customType === 'custom'
                        ? customStartCmd.trim()
                        : undefined,
                    stopCommand:
                      customType === 'script' || customType === 'custom'
                        ? customStopCmd.trim()
                        : undefined,
                    statusPattern: customStatusPattern.trim() || undefined,
                    useSudo: customUseSudo,
                  })
                }
              >
                {addCustomServiceMutation.isPending ? 'Saving…' : 'Save Service'}
              </button>
            </div>
          </div>
        </div>
      )}

      {sudoPrompt && (
        <div className="dialog-backdrop" role="dialog" aria-modal="true">
          <div className="dialog" style={{ maxWidth: 500, width: '92vw' }}>
            <h2 style={{ marginTop: 0 }}>Sudo Password Required</h2>
            <p className="muted" style={{ marginTop: 0 }}>
              Running <strong>{sudoPrompt.action}</strong> on <code>{sudoPrompt.unit}</code>{' '}
              requires elevated <code>sudo</code> privileges on this server.
            </p>
            {sudoPrompt.error && (
              <div className="error-state" style={{ marginBottom: '0.75rem' }}>
                {sudoPrompt.error}
              </div>
            )}
            <label>
              Sudo Password (used once via SSH, never stored)
              <input
                type="password"
                aria-label="Sudo password"
                placeholder="Enter Linux user sudo password"
                value={sudoPasswordInput}
                onChange={(e) => setSudoPasswordInput(e.target.value)}
              />
            </label>
            <div style={{ marginTop: '0.75rem', fontSize: '0.82rem' }} className="muted">
              Tip: To avoid entering a password in the future, run once as <code>root</code> on the
              server:{' '}
              <code>
                echo &apos;&lt;ssh-user&gt; ALL=(ALL) NOPASSWD: ALL&apos; &gt;
                /etc/sudoers.d/serverhub &amp;&amp; chmod 0440 /etc/sudoers.d/serverhub
              </code>
            </div>
            <div className="dialog-actions" style={{ flexWrap: 'wrap' }}>
              <button
                type="button"
                className="secondary"
                disabled={serviceMutation.isPending || customActionMutation.isPending}
                onClick={() => {
                  setSudoPrompt(null);
                  setSudoPasswordInput('');
                }}
              >
                Cancel
              </button>
              <button
                type="button"
                className="secondary"
                disabled={serviceMutation.isPending || customActionMutation.isPending}
                onClick={() => {
                  if (sudoPrompt.kind === 'custom' && sudoPrompt.customId) {
                    customActionMutation.mutate({
                      customId: sudoPrompt.customId,
                      name: sudoPrompt.unit,
                      action: sudoPrompt.action as CustomServiceAction,
                      useSshPasswordForSudo: true,
                    });
                    return;
                  }
                  serviceMutation.mutate({
                    unit: sudoPrompt.unit,
                    action: sudoPrompt.action,
                    confirmCritical: sudoPrompt.confirmCritical,
                    confirmService: sudoPrompt.confirmService,
                    useSshPasswordForSudo: true,
                  });
                }}
              >
                {serviceMutation.isPending || customActionMutation.isPending
                  ? 'Retrying…'
                  : 'Use Saved SSH Password'}
              </button>
              <button
                type="button"
                disabled={
                  !sudoPasswordInput || serviceMutation.isPending || customActionMutation.isPending
                }
                onClick={() => {
                  if (sudoPrompt.kind === 'custom' && sudoPrompt.customId) {
                    customActionMutation.mutate({
                      customId: sudoPrompt.customId,
                      name: sudoPrompt.unit,
                      action: sudoPrompt.action as CustomServiceAction,
                      sudoPassword: sudoPasswordInput,
                    });
                    return;
                  }
                  serviceMutation.mutate({
                    unit: sudoPrompt.unit,
                    action: sudoPrompt.action,
                    confirmCritical: sudoPrompt.confirmCritical,
                    confirmService: sudoPrompt.confirmService,
                    sudoPassword: sudoPasswordInput,
                  });
                }}
              >
                {serviceMutation.isPending || customActionMutation.isPending
                  ? 'Running…'
                  : `Run ${sudoPrompt.action}`}
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
