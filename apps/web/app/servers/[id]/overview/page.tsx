'use client';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import Link from 'next/link';
import { useParams } from 'next/navigation';
import { useCallback, useEffect, useMemo, useState } from 'react';
import { EChartsPanel, type EChartsOption } from '../../../../components/echarts-panel';
import { ServerProcessesPanel } from '../../../../components/server-processes-panel';
import { ServerServicesPanel } from '../../../../components/server-services-panel';
import { ServerSecurityPanel } from '../../../../components/server-security-panel';
import { ServerCronPanel } from '../../../../components/server-cron-panel';
import { ServerLogsPanel } from '../../../../components/server-logs-panel';
import { ServerContainersPanel } from '../../../../components/server-containers-panel';
import { ServerEndpointsPanel } from '../../../../components/server-endpoints-panel';
import { ServerWebsitesPanel } from '../../../../components/server-websites-panel';
import { apiFetch } from '../../../../src/api';
import {
  calcPercentage,
  formatBytes,
  formatBytesPerSec,
  formatDuration,
  formatRelativeTime,
  usageTone,
  type LiveAgentSample,
} from '../../../../src/format';
import { useMetricsWebSocket, type MetricsWsEvent } from '../../../../src/useMetricsWebSocket';
import { usePermission } from '../../../../src/usePermission';

type AgentTelemetry = {
  agent_version: string;
  cpu_usage_percent: number;
  cpu_user_percent: number;
  cpu_system_percent: number;
  cpu_iowait_percent: number;
  cpu_cores: number;
  swap_total_bytes: number;
  swap_used_bytes: number;
  swap_free_bytes: number;
  mounts: LiveAgentSample['mounts'];
  disk_io: LiveAgentSample['diskIo'];
  network: LiveAgentSample['network'];
  processes: LiveAgentSample['processes'];
  listening_ports: LiveAgentSample['listeningPorts'];
  systemd_services: LiveAgentSample['systemdServices'];
  ssh_sessions: LiveAgentSample['sshSessions'];
  collected_at: string;
};

type ServerOverviewResponse = {
  server: {
    id: string;
    name: string;
    hostname: string;
    port: number;
    username: string;
    status: 'unknown' | 'online' | 'offline' | 'maintenance';
    host_key_confirmed: boolean;
    host_key_fingerprint: string | null;
    host_key_algorithm: string | null;
    detected_os: string | null;
    detected_os_version: string | null;
    detected_kernel: string | null;
    detected_architecture: string | null;
    detected_hostname: string | null;
    last_tested_at: string | null;
    agent_enrolled_at?: string | null;
    agent_last_seen_at?: string | null;
    agent_version?: string | null;
    created_at?: string;
    updated_at: string;
  };
  metrics: {
    uptime_seconds: number | string;
    load_1: number | string;
    load_5: number | string;
    load_15: number | string;
    memory_total_bytes: number | string;
    memory_used_bytes: number | string;
    memory_available_bytes: number | string;
    disk_total_bytes: number | string;
    disk_used_bytes: number | string;
    disk_available_bytes: number | string;
    collected_at: string;
  } | null;
  agentTelemetry?: AgentTelemetry | null;
  polling: {
    consecutive_failures: number;
    last_failure_at: string | null;
    last_success_at: string | null;
    last_failure_reason?: string | null;
  };
  lastSeenAt: string | null;
};

type TestResult = {
  status: 'connected' | 'fingerprint_confirmation_required';
  fingerprint: string;
  hostKeyAlgorithm: string;
  pinned: boolean;
};

type EnrollCommandResponse = {
  token: string;
  expiresAt: string;
  installCommand: string;
};

type HistoryRange = '1h' | '24h' | '7d' | '30d';

type HistoryPoint = {
  timestamp: string;
  cpuUsagePercent: number;
  memoryUsedPercent: number;
  diskUsedPercent: number;
  load1: number;
  networkRxBytesPerSec: number;
  networkTxBytesPerSec: number;
  diskReadBytesPerSec: number;
  diskWriteBytesPerSec: number;
};

type MetricHistoryResponse = {
  serverId: string;
  range: HistoryRange;
  stepSeconds: number;
  source: 'prometheus' | 'postgres';
  points: HistoryPoint[];
};

type DetailTab =
  | 'processes'
  | 'ports'
  | 'ssh'
  | 'services'
  | 'websites'
  | 'containers'
  | 'endpoints'
  | 'logs'
  | 'security'
  | 'cron';

function formatAxisTime(iso: string, range: HistoryRange): string {
  const date = new Date(iso);
  if (range === '1h' || range === '24h') {
    return date.toLocaleTimeString([], {
      hour: '2-digit',
      minute: '2-digit',
      second: range === '1h' ? '2-digit' : undefined,
    });
  }
  return date.toLocaleDateString([], { month: 'short', day: 'numeric', hour: '2-digit' });
}

function sampleToHistoryPoint(sample: LiveAgentSample): HistoryPoint {
  const rootMount = sample.mounts.find((m) => m.mountpoint === '/') ?? sample.mounts[0] ?? null;
  return {
    timestamp: sample.collectedAt,
    cpuUsagePercent: sample.cpu.usagePercent,
    memoryUsedPercent: sample.memory.usedPercent,
    diskUsedPercent: rootMount?.usedPercent ?? 0,
    load1: sample.load.load1,
    networkRxBytesPerSec: sample.network.reduce((acc, n) => acc + n.rxBytesPerSec, 0),
    networkTxBytesPerSec: sample.network.reduce((acc, n) => acc + n.txBytesPerSec, 0),
    diskReadBytesPerSec: sample.diskIo.reduce((acc, d) => acc + d.readBytesPerSec, 0),
    diskWriteBytesPerSec: sample.diskIo.reduce((acc, d) => acc + d.writeBytesPerSec, 0),
  };
}

export default function ServerOverviewPage() {
  const params = useParams<{ id: string }>();
  const serverId = Array.isArray(params?.id) ? params.id[0] : params?.id;
  const queryClient = useQueryClient();
  const canRead = usePermission()('servers.read');
  const canWrite = usePermission()('servers.write');
  const canExecute = usePermission()('servers.execute');
  const canTerminal = usePermission()('server:terminal');

  const [nowMs, setNowMs] = useState(() => Date.now());
  const [pendingFingerprint, setPendingFingerprint] = useState<string | null>(null);
  const [enrollData, setEnrollData] = useState<EnrollCommandResponse | null>(null);
  const [historyRange, setHistoryRange] = useState<HistoryRange>('1h');
  const [livePoints, setLivePoints] = useState<HistoryPoint[]>([]);
  const [activeTab, setActiveTab] = useState<DetailTab>('processes');

  useEffect(() => {
    const timer = globalThis.setInterval(() => setNowMs(Date.now()), 5000);
    return () => globalThis.clearInterval(timer);
  }, []);

  const overviewQuery = useQuery({
    queryKey: ['server-overview', serverId],
    enabled: Boolean(canRead && serverId),
    staleTime: 0,
    refetchInterval: 30_000,
    queryFn: () => apiFetch<ServerOverviewResponse>(`/servers/${serverId}/overview`),
  });

  const historyQuery = useQuery({
    queryKey: ['server-metrics-history', serverId, historyRange],
    enabled: Boolean(canRead && serverId),
    staleTime: 10_000,
    refetchInterval: 60_000,
    queryFn: () =>
      apiFetch<MetricHistoryResponse>(`/servers/${serverId}/metrics/history?range=${historyRange}`),
  });

  useEffect(() => {
    setLivePoints([]);
  }, [serverId, historyRange]);

  const handleWsEvent = useCallback(
    (event: MetricsWsEvent) => {
      if (!serverId) return;
      if (event.type === 'metrics' && event.serverId === serverId) {
        const sample = event.sample;
        const rootMount =
          sample.mounts.find((m) => m.mountpoint === '/') ?? sample.mounts[0] ?? null;

        queryClient.setQueryData<ServerOverviewResponse>(['server-overview', serverId], (prev) => {
          if (!prev) return prev;
          return {
            ...prev,
            lastSeenAt: event.collectedAt,
            server: {
              ...prev.server,
              status: event.status,
              ...(event.source !== 'ssh'
                ? {
                    agent_enrolled_at: prev.server.agent_enrolled_at ?? event.collectedAt,
                    agent_last_seen_at: event.collectedAt,
                    agent_version: event.agentVersion ?? prev.server.agent_version,
                  }
                : {}),
              detected_os: sample.os?.os ?? prev.server.detected_os,
              detected_os_version: sample.os?.version ?? prev.server.detected_os_version,
              detected_kernel: sample.os?.kernel ?? prev.server.detected_kernel,
              detected_architecture: sample.os?.architecture ?? prev.server.detected_architecture,
              detected_hostname: sample.os?.hostname ?? prev.server.detected_hostname,
            },
            metrics: {
              uptime_seconds: sample.uptimeSeconds,
              load_1: sample.load.load1,
              load_5: sample.load.load5,
              load_15: sample.load.load15,
              memory_total_bytes: sample.memory.totalBytes,
              memory_used_bytes: sample.memory.usedBytes,
              memory_available_bytes: sample.memory.availableBytes,
              disk_total_bytes: rootMount?.totalBytes ?? prev.metrics?.disk_total_bytes ?? 0,
              disk_used_bytes: rootMount?.usedBytes ?? prev.metrics?.disk_used_bytes ?? 0,
              disk_available_bytes:
                rootMount?.availableBytes ?? prev.metrics?.disk_available_bytes ?? 0,
              collected_at: sample.collectedAt,
            },
            ...(event.source !== 'ssh'
              ? {
                  agentTelemetry: {
                    agent_version:
                      event.agentVersion ?? prev.agentTelemetry?.agent_version ?? '0.1.0',
                    cpu_usage_percent: sample.cpu.usagePercent,
                    cpu_user_percent: sample.cpu.userPercent,
                    cpu_system_percent: sample.cpu.systemPercent,
                    cpu_iowait_percent: sample.cpu.iowaitPercent,
                    cpu_cores: sample.cpu.cores,
                    swap_total_bytes: sample.swap.totalBytes,
                    swap_used_bytes: sample.swap.usedBytes,
                    swap_free_bytes: sample.swap.freeBytes,
                    mounts: sample.mounts,
                    disk_io: sample.diskIo,
                    network: sample.network,
                    processes: sample.processes,
                    listening_ports: sample.listeningPorts,
                    systemd_services: sample.systemdServices,
                    ssh_sessions: sample.sshSessions,
                    collected_at: sample.collectedAt,
                  },
                }
              : {}),
            polling: {
              ...prev.polling,
              consecutive_failures: 0,
              last_success_at: event.collectedAt,
            },
          };
        });

        const nextPoint = sampleToHistoryPoint(sample);
        setLivePoints((prev) => {
          const merged = [...prev, nextPoint];
          return merged.length > 720 ? merged.slice(merged.length - 720) : merged;
        });
      } else if (event.type === 'server_offline' && event.serverId === serverId) {
        queryClient.setQueryData<ServerOverviewResponse>(['server-overview', serverId], (prev) =>
          prev
            ? {
                ...prev,
                server: { ...prev.server, status: 'offline' },
                polling: {
                  ...prev.polling,
                  consecutive_failures: event.missedIntervals ?? prev.polling.consecutive_failures,
                  last_failure_at: event.timestamp,
                },
              }
            : prev,
        );
      } else if (event.type === 'server_online' && event.serverId === serverId) {
        queryClient.setQueryData<ServerOverviewResponse>(['server-overview', serverId], (prev) =>
          prev
            ? {
                ...prev,
                server: { ...prev.server, status: 'online' },
              }
            : prev,
        );
      }
    },
    [queryClient, serverId],
  );

  const ws = useMetricsWebSocket({
    serverId,
    enabled: Boolean(canRead && serverId),
    onEvent: handleWsEvent,
  });

  const testMutation = useMutation({
    mutationFn: (confirmFingerprint?: string) =>
      apiFetch<TestResult>('/servers/test-connection', {
        method: 'POST',
        body: JSON.stringify({ serverId, confirmFingerprint }),
      }),
    onSuccess: (result) => {
      if (result.status === 'fingerprint_confirmation_required') {
        setPendingFingerprint(result.fingerprint);
        return;
      }
      setPendingFingerprint(null);
      void queryClient.invalidateQueries({ queryKey: ['server-overview', serverId] });
      void queryClient.invalidateQueries({ queryKey: ['servers'] });
    },
  });

  const enrollMutation = useMutation({
    mutationFn: () =>
      apiFetch<EnrollCommandResponse>(`/servers/${serverId}/agent/enroll`, {
        method: 'POST',
        body: JSON.stringify({}),
      }),
    onSuccess: (result) => {
      setEnrollData(result);
    },
  });

  const chartPoints = useMemo(() => {
    const base = historyQuery.data?.points ?? [];
    if (livePoints.length === 0) return base;
    if (historyRange !== '1h' && base.length > 0) {
      return base;
    }
    const lastBaseTs = base.length > 0 ? new Date(base[base.length - 1]!.timestamp).getTime() : 0;
    const appended = livePoints.filter((p) => new Date(p.timestamp).getTime() > lastBaseTs);
    return [...base, ...appended];
  }, [historyQuery.data?.points, historyRange, livePoints]);

  const xLabels = useMemo(
    () => chartPoints.map((p) => formatAxisTime(p.timestamp, historyRange)),
    [chartPoints, historyRange],
  );

  const buildCpuLoadOption = useCallback(
    (theme: 'light' | 'dark'): EChartsOption => ({
      backgroundColor: 'transparent',
      tooltip: { trigger: 'axis' },
      legend: { data: ['CPU %', 'Load 1m'], bottom: 0 },
      grid: { top: 18, left: 46, right: 46, bottom: 40 },
      xAxis: { type: 'category', data: xLabels, boundaryGap: false },
      yAxis: [
        { type: 'value', name: '%', min: 0, max: 100 },
        { type: 'value', name: 'Load', min: 0 },
      ],
      series: [
        {
          name: 'CPU %',
          type: 'line',
          smooth: true,
          showSymbol: false,
          areaStyle: { opacity: 0.16 },
          itemStyle: { color: theme === 'dark' ? '#6d8cff' : '#315efb' },
          data: chartPoints.map((p) => p.cpuUsagePercent),
        },
        {
          name: 'Load 1m',
          type: 'line',
          yAxisIndex: 1,
          smooth: true,
          showSymbol: false,
          itemStyle: { color: '#e69f24' },
          data: chartPoints.map((p) => p.load1),
        },
      ],
    }),
    [chartPoints, xLabels],
  );

  const buildMemDiskOption = useCallback(
    (theme: 'light' | 'dark'): EChartsOption => ({
      backgroundColor: 'transparent',
      tooltip: { trigger: 'axis' },
      legend: { data: ['RAM %', 'Disk (/) %'], bottom: 0 },
      grid: { top: 18, left: 46, right: 20, bottom: 40 },
      xAxis: { type: 'category', data: xLabels, boundaryGap: false },
      yAxis: { type: 'value', name: '%', min: 0, max: 100 },
      series: [
        {
          name: 'RAM %',
          type: 'line',
          smooth: true,
          showSymbol: false,
          areaStyle: { opacity: 0.16 },
          itemStyle: { color: theme === 'dark' ? '#56c590' : '#16794b' },
          data: chartPoints.map((p) => p.memoryUsedPercent),
        },
        {
          name: 'Disk (/) %',
          type: 'line',
          smooth: true,
          showSymbol: false,
          itemStyle: { color: '#9f7aea' },
          data: chartPoints.map((p) => p.diskUsedPercent),
        },
      ],
    }),
    [chartPoints, xLabels],
  );

  const buildNetworkOption = useCallback(
    (theme: 'light' | 'dark'): EChartsOption => ({
      backgroundColor: 'transparent',
      tooltip: {
        trigger: 'axis',
        valueFormatter: (value) => formatBytesPerSec(Number(value)),
      },
      legend: { data: ['Download (RX)', 'Upload (TX)'], bottom: 0 },
      grid: { top: 18, left: 68, right: 20, bottom: 40 },
      xAxis: { type: 'category', data: xLabels, boundaryGap: false },
      yAxis: {
        type: 'value',
        min: 0,
        minInterval: 1,
        axisLabel: { formatter: (val: number) => formatBytesPerSec(val) },
      },
      series: [
        {
          name: 'Download (RX)',
          type: 'line',
          smooth: true,
          showSymbol: false,
          areaStyle: { opacity: 0.14 },
          itemStyle: { color: theme === 'dark' ? '#38bdf8' : '#0284c7' },
          data: chartPoints.map((p) => p.networkRxBytesPerSec),
        },
        {
          name: 'Upload (TX)',
          type: 'line',
          smooth: true,
          showSymbol: false,
          areaStyle: { opacity: 0.14 },
          itemStyle: { color: theme === 'dark' ? '#f472b6' : '#db2777' },
          data: chartPoints.map((p) => p.networkTxBytesPerSec),
        },
      ],
    }),
    [chartPoints, xLabels],
  );

  const buildDiskIoOption = useCallback(
    (theme: 'light' | 'dark'): EChartsOption => ({
      backgroundColor: 'transparent',
      tooltip: {
        trigger: 'axis',
        valueFormatter: (value) => formatBytesPerSec(Number(value)),
      },
      legend: { data: ['Disk Read', 'Disk Write'], bottom: 0 },
      grid: { top: 18, left: 68, right: 20, bottom: 40 },
      xAxis: { type: 'category', data: xLabels, boundaryGap: false },
      yAxis: {
        type: 'value',
        min: 0,
        minInterval: 1,
        axisLabel: { formatter: (val: number) => formatBytesPerSec(val) },
      },
      series: [
        {
          name: 'Disk Read',
          type: 'line',
          smooth: true,
          showSymbol: false,
          areaStyle: { opacity: 0.14 },
          itemStyle: { color: theme === 'dark' ? '#a78bfa' : '#7c3aed' },
          data: chartPoints.map((p) => p.diskReadBytesPerSec),
        },
        {
          name: 'Disk Write',
          type: 'line',
          smooth: true,
          showSymbol: false,
          areaStyle: { opacity: 0.14 },
          itemStyle: { color: '#f97316' },
          data: chartPoints.map((p) => p.diskWriteBytesPerSec),
        },
      ],
    }),
    [chartPoints, xLabels],
  );

  if (!canRead) {
    return (
      <section>
        <h1>Server Overview</h1>
        <div className="error-state">Permission required: servers.read</div>
      </section>
    );
  }

  if (overviewQuery.isLoading) {
    return (
      <section>
        <div className="breadcrumb">
          <Link href="/servers">← Back to servers</Link>
        </div>
        <div className="loading-state">Loading server overview…</div>
      </section>
    );
  }

  if (overviewQuery.isError) {
    return (
      <section>
        <div className="breadcrumb">
          <Link href="/servers">← Back to servers</Link>
        </div>
        <div className="error-state">
          Unable to load server overview: {overviewQuery.error.message}
        </div>
      </section>
    );
  }

  const data = overviewQuery.data;
  if (!data) return null;

  const { server, metrics, agentTelemetry, polling, lastSeenAt } = data;
  const uptimeSeconds = metrics ? Number(metrics.uptime_seconds) : 0;
  const load1 = metrics ? Number(metrics.load_1) : 0;
  const load5 = metrics ? Number(metrics.load_5) : 0;
  const load15 = metrics ? Number(metrics.load_15) : 0;
  const memTotal = metrics ? Number(metrics.memory_total_bytes) : 0;
  const memUsed = metrics ? Number(metrics.memory_used_bytes) : 0;
  const memAvailable = metrics ? Number(metrics.memory_available_bytes) : 0;
  const memPct = calcPercentage(memUsed, memTotal);
  const diskTotal = metrics ? Number(metrics.disk_total_bytes) : 0;
  const diskUsed = metrics ? Number(metrics.disk_used_bytes) : 0;
  const diskAvailable = metrics ? Number(metrics.disk_available_bytes) : 0;
  const diskPct = calcPercentage(diskUsed, diskTotal);

  const swapPct = agentTelemetry
    ? calcPercentage(agentTelemetry.swap_used_bytes, agentTelemetry.swap_total_bytes)
    : 0;
  const latestHistoryPoint = chartPoints[chartPoints.length - 1];
  const totalNetRxRate =
    agentTelemetry?.network.reduce((acc, n) => acc + n.rxBytesPerSec, 0) ??
    latestHistoryPoint?.networkRxBytesPerSec ??
    0;
  const totalNetTxRate =
    agentTelemetry?.network.reduce((acc, n) => acc + n.txBytesPerSec, 0) ??
    latestHistoryPoint?.networkTxBytesPerSec ??
    0;
  const totalNetBandwidth =
    agentTelemetry?.network.reduce((acc, n) => acc + n.rxBytes + n.txBytes, 0) ?? 0;
  const totalDiskReadRate =
    agentTelemetry?.disk_io.reduce((acc, d) => acc + d.readBytesPerSec, 0) ??
    latestHistoryPoint?.diskReadBytesPerSec ??
    0;
  const totalDiskWriteRate =
    agentTelemetry?.disk_io.reduce((acc, d) => acc + d.writeBytesPerSec, 0) ??
    latestHistoryPoint?.diskWriteBytesPerSec ??
    0;

  return (
    <section>
      <div className="breadcrumb">
        <Link href="/servers">← Back to servers</Link>
      </div>

      <div className="page-heading" style={{ flexWrap: 'wrap', marginBottom: '0.75rem' }}>
        <div>
          <div className="overview-title-row">
            <h1>{server.name}</h1>
            <span className={`status ${server.status}`}>
              <i />
              {server.status}
            </span>
            <span className={`ws-pill ${ws.state}`}>
              <i />
              {ws.state === 'connected'
                ? 'Live WebSocket'
                : ws.state === 'reconnecting'
                  ? `Reconnecting (#${ws.reconnectAttempt})…`
                  : ws.state === 'connecting'
                    ? 'Connecting…'
                    : 'Disconnected'}
            </span>
          </div>
          <p>
            <code>
              {server.username}@{server.hostname}:{server.port}
            </code>
            {' · '}
            {server.agent_enrolled_at
              ? `Agent v${server.agent_version ?? '0.1.0'} (5s mTLS)`
              : 'SSH polling'}
            {' · '}
            Last seen {formatRelativeTime(lastSeenAt, nowMs)}
          </p>
        </div>
        <div className="actions">
          <button
            className="secondary btn-sm"
            disabled={overviewQuery.isFetching || historyQuery.isFetching}
            onClick={() => {
              void overviewQuery.refetch();
              void historyQuery.refetch();
            }}
          >
            Refresh
          </button>
          {canWrite && (
            <button
              className="secondary btn-sm"
              disabled={enrollMutation.isPending}
              onClick={() => enrollMutation.mutate()}
            >
              {enrollMutation.isPending ? 'Generating…' : 'Enroll agent'}
            </button>
          )}
          {canExecute && (
            <button
              className="btn-sm"
              disabled={testMutation.isPending}
              onClick={() => testMutation.mutate(undefined)}
            >
              {testMutation.isPending ? 'Testing…' : 'Test connection'}
            </button>
          )}
        </div>
      </div>

      <nav className="tabs" aria-label="Server modules" style={{ marginBottom: '1rem' }}>
        <Link href={`/servers/${server.id}/overview`} className="btn-link primary btn-sm">
          Overview
        </Link>
        {canTerminal && (
          <Link href={`/terminal?serverId=${server.id}`} className="btn-link secondary btn-sm">
            Terminal
          </Link>
        )}
        <Link href={`/servers/${server.id}/logs`} className="btn-link secondary btn-sm">
          Logs
        </Link>
        <Link href={`/servers/${server.id}/files`} className="btn-link secondary btn-sm">
          Files
        </Link>
        <Link href={`/servers/${server.id}/services`} className="btn-link secondary btn-sm">
          Services
        </Link>
        <Link href={`/servers/${server.id}/websites`} className="btn-link secondary btn-sm">
          Websites
        </Link>
        <Link href={`/servers/${server.id}/containers`} className="btn-link secondary btn-sm">
          Containers
        </Link>
        <Link href={`/servers/${server.id}/packages`} className="btn-link secondary btn-sm">
          Packages
        </Link>
        <Link href={`/servers/${server.id}/network`} className="btn-link secondary btn-sm">
          Network &amp; Firewall
        </Link>
        <Link href={`/servers/${server.id}/security`} className="btn-link secondary btn-sm">
          Security
        </Link>
        <Link href={`/servers/${server.id}/cron`} className="btn-link secondary btn-sm">
          Cron Jobs
        </Link>
      </nav>

      {ws.lastError && ws.state !== 'connected' && (
        <div className="error-state">Realtime stream notice: {ws.lastError}</div>
      )}

      {enrollMutation.isError && (
        <div className="error-state">
          Failed to generate enrollment command: {enrollMutation.error.message}
        </div>
      )}

      {enrollData && (
        <div className="fingerprint-banner">
          <div>
            <strong>One-time agent install &amp; enrollment command</strong>
            <p>Expires {new Date(enrollData.expiresAt).toLocaleString()} · Run on target server:</p>
            <code style={{ display: 'block', marginTop: '0.5rem', wordBreak: 'break-all' }}>
              {enrollData.installCommand}
            </code>
          </div>
          <button className="secondary" onClick={() => setEnrollData(null)}>
            Dismiss
          </button>
        </div>
      )}

      {testMutation.isError && (
        <div className="error-state">Connection test failed: {testMutation.error.message}</div>
      )}

      {pendingFingerprint && (
        <div className="fingerprint-banner">
          <div>
            <strong>Host key confirmation required</strong>
            <p>
              Verify fingerprint: <code>{pendingFingerprint}</code>
            </p>
          </div>
          <button
            disabled={testMutation.isPending}
            onClick={() => testMutation.mutate(pendingFingerprint)}
          >
            Confirm &amp; connect
          </button>
        </div>
      )}

      {server.status === 'offline' && (
        <div className="error-state">
          Server marked offline after {polling.consecutive_failures} consecutive missed intervals /
          failed polls.
          {polling.last_failure_reason ? ` Reason: ${polling.last_failure_reason}.` : ''}
          {polling.last_failure_at
            ? ` Last failure: ${new Date(polling.last_failure_at).toLocaleString()}.`
            : ''}{' '}
          Check that the host is reachable on SSH and has valid credentials assigned (via{' '}
          <Link href="/servers">Servers → Edit Server</Link> or <strong>Test connection</strong>{' '}
          above).
        </div>
      )}

      <div className="server-meta">
        <div>
          <span>Operating system</span>
          <strong>
            {server.detected_os
              ? `${server.detected_os}${server.detected_os_version ? ` ${server.detected_os_version}` : ''}`
              : 'Not detected yet'}
          </strong>
          <small>{server.detected_hostname ?? server.hostname}</small>
        </div>
        <div>
          <span>Kernel &amp; Arch</span>
          <strong>{server.detected_kernel ?? '—'}</strong>
          <small>{server.detected_architecture ?? '—'}</small>
        </div>
        <div>
          <span>Last seen</span>
          <strong>{formatRelativeTime(lastSeenAt, nowMs)}</strong>
          <small>{lastSeenAt ? new Date(lastSeenAt).toLocaleString() : 'Never contacted'}</small>
        </div>
        <div>
          <span>Host key &amp; Agent</span>
          <strong>{server.host_key_confirmed ? 'Confirmed' : 'Unconfirmed'}</strong>
          <small>
            {server.agent_enrolled_at
              ? `mTLS agent v${server.agent_version ?? '0.1.0'}`
              : 'No agent enrolled'}
          </small>
        </div>
      </div>

      <h2 className="section-heading">Resource Overview</h2>
      {!metrics ? (
        <div className="table-wrap">
          <div className="empty-state">
            No metrics collected yet. Enroll the agent or wait for the 30-second SSH poll.
          </div>
        </div>
      ) : (
        <div className="metric-grid">
          <div className="metric-card">
            <span>CPU {agentTelemetry ? `(${agentTelemetry.cpu_cores} cores)` : ''}</span>
            <strong>
              {agentTelemetry ? `${agentTelemetry.cpu_usage_percent.toFixed(1)}%` : '—'}
            </strong>
            {agentTelemetry ? (
              <>
                <div className="usage-bar">
                  <div
                    className={`usage-bar-fill cpu ${usageTone(agentTelemetry.cpu_usage_percent)}`}
                    style={{ width: `${agentTelemetry.cpu_usage_percent}%` }}
                  />
                </div>
                <small>
                  user {agentTelemetry.cpu_user_percent.toFixed(1)}% · sys{' '}
                  {agentTelemetry.cpu_system_percent.toFixed(1)}% · iowait{' '}
                  {agentTelemetry.cpu_iowait_percent.toFixed(1)}%
                </small>
              </>
            ) : (
              <small>Enroll agent for live CPU breakdown</small>
            )}
          </div>

          <div className="metric-card">
            <span>RAM</span>
            <strong>
              {memPct.toFixed(1)}% ({formatBytes(memUsed)} / {formatBytes(memTotal)})
            </strong>
            <div className="usage-bar">
              <div
                className={`usage-bar-fill mem ${usageTone(memPct)}`}
                style={{ width: `${memPct}%` }}
              />
            </div>
            <small>{formatBytes(memAvailable)} available</small>
          </div>

          <div className="metric-card">
            <span>Swap</span>
            <strong>
              {agentTelemetry
                ? agentTelemetry.swap_total_bytes > 0
                  ? `${swapPct.toFixed(1)}% (${formatBytes(agentTelemetry.swap_used_bytes)} / ${formatBytes(agentTelemetry.swap_total_bytes)})`
                  : '0 B (not configured)'
                : '—'}
            </strong>
            {agentTelemetry && (
              <>
                <div className="usage-bar">
                  <div
                    className={`usage-bar-fill load ${usageTone(swapPct)}`}
                    style={{ width: `${swapPct}%` }}
                  />
                </div>
                <small>{formatBytes(agentTelemetry.swap_free_bytes)} free</small>
              </>
            )}
          </div>

          <div className="metric-card">
            <span>Disk (/)</span>
            <strong>
              {diskPct.toFixed(1)}% ({formatBytes(diskUsed)} / {formatBytes(diskTotal)})
            </strong>
            <div className="usage-bar">
              <div
                className={`usage-bar-fill disk ${usageTone(diskPct)}`}
                style={{ width: `${diskPct}%` }}
              />
            </div>
            <small>{formatBytes(diskAvailable)} available</small>
          </div>

          <div className="metric-card">
            <span>Uptime &amp; Load Average</span>
            <strong>{formatDuration(uptimeSeconds)}</strong>
            <small>
              Load: {load1.toFixed(2)} / {load5.toFixed(2)} / {load15.toFixed(2)}
            </small>
          </div>

          <div className="metric-card">
            <span>Network &amp; Disk I/O</span>
            <strong>
              ↓ {formatBytesPerSec(totalNetRxRate)} · ↑ {formatBytesPerSec(totalNetTxRate)}
            </strong>
            <small>
              Bandwidth: {formatBytes(totalNetBandwidth)} · Disk R/W:{' '}
              {formatBytesPerSec(totalDiskReadRate)} / {formatBytesPerSec(totalDiskWriteRate)}
            </small>
          </div>
        </div>
      )}

      <div className="page-heading" style={{ marginTop: '1.5rem' }}>
        <div>
          <h2 className="section-heading" style={{ margin: 0 }}>
            Live &amp; Historical Telemetry
          </h2>
          <p style={{ margin: '0.25rem 0 0' }}>
            Range: {historyRange} · Resolution: {historyQuery.data?.stepSeconds ?? 60}s · Source:{' '}
            {historyQuery.data?.source ?? 'prometheus'} ({chartPoints.length} points)
          </p>
        </div>
        <div className="actions">
          {(['1h', '24h', '7d', '30d'] as const).map((rangeOption) => (
            <button
              key={rangeOption}
              className={historyRange === rangeOption ? '' : 'secondary'}
              onClick={() => setHistoryRange(rangeOption)}
            >
              {rangeOption}
            </button>
          ))}
        </div>
      </div>

      {chartPoints.length === 0 && (
        <div className="panel" style={{ marginTop: '0.75rem' }}>
          <strong>Waiting for telemetry points…</strong>{' '}
          <span className="muted">
            SSH polling records a point every 30 seconds once connected (or click{' '}
            <strong>Enroll agent</strong> above for 5-second live CPU, network, and disk I/O
            streaming).
          </span>
        </div>
      )}

      <div className="chart-grid">
        <EChartsPanel
          title="CPU & Load Average"
          subtitle="Percent & 1m load"
          buildOption={buildCpuLoadOption}
        />
        <EChartsPanel
          title="RAM & Disk Usage"
          subtitle="Percent used"
          buildOption={buildMemDiskOption}
        />
        <EChartsPanel
          title="Network Upload & Download"
          subtitle="Throughput (B/s)"
          buildOption={buildNetworkOption}
        />
        <EChartsPanel
          title="Disk I/O Throughput"
          subtitle="Read & Write (B/s)"
          buildOption={buildDiskIoOption}
        />
      </div>

      {agentTelemetry && (
        <>
          <h2 className="section-heading">Disk per Partition</h2>
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Mountpoint</th>
                  <th>Device</th>
                  <th>Filesystem</th>
                  <th>Used / Total</th>
                  <th>Available</th>
                  <th>Usage</th>
                </tr>
              </thead>
              <tbody>
                {agentTelemetry.mounts.map((m) => (
                  <tr key={m.mountpoint}>
                    <td>
                      <code>{m.mountpoint}</code>
                    </td>
                    <td>{m.device}</td>
                    <td>{m.fsType}</td>
                    <td>
                      {formatBytes(m.usedBytes)} / {formatBytes(m.totalBytes)}
                    </td>
                    <td>{formatBytes(m.availableBytes)}</td>
                    <td style={{ minWidth: 130 }}>
                      <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem' }}>
                        <div className="usage-bar">
                          <div
                            className={`usage-bar-fill ${usageTone(m.usedPercent)}`}
                            style={{ width: `${m.usedPercent}%` }}
                          />
                        </div>
                        <span>{m.usedPercent.toFixed(1)}%</span>
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>

          <div className="chart-grid" style={{ marginTop: '1.25rem' }}>
            <div className="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th>Block Device</th>
                    <th>Read/s</th>
                    <th>Write/s</th>
                    <th>Total R/W</th>
                  </tr>
                </thead>
                <tbody>
                  {agentTelemetry.disk_io.length === 0 ? (
                    <tr>
                      <td colSpan={4}>No block devices reported.</td>
                    </tr>
                  ) : (
                    agentTelemetry.disk_io.map((d) => (
                      <tr key={d.device}>
                        <td>
                          <code>{d.device}</code>
                        </td>
                        <td>
                          {formatBytesPerSec(d.readBytesPerSec)} ({d.readOpsPerSec.toFixed(1)} iops)
                        </td>
                        <td>
                          {formatBytesPerSec(d.writeBytesPerSec)} ({d.writeOpsPerSec.toFixed(1)}{' '}
                          iops)
                        </td>
                        <td>
                          {formatBytes(d.readBytes)} / {formatBytes(d.writeBytes)}
                        </td>
                      </tr>
                    ))
                  )}
                </tbody>
              </table>
            </div>

            <div className="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th>Interface</th>
                    <th>State</th>
                    <th>Download / Upload</th>
                    <th>Total Bandwidth</th>
                  </tr>
                </thead>
                <tbody>
                  {agentTelemetry.network.length === 0 ? (
                    <tr>
                      <td colSpan={4}>No network interfaces reported.</td>
                    </tr>
                  ) : (
                    agentTelemetry.network.map((n) => (
                      <tr key={n.interface}>
                        <td>
                          <code>{n.interface}</code>
                        </td>
                        <td>{n.operState}</td>
                        <td>
                          ↓ {formatBytesPerSec(n.rxBytesPerSec)} · ↑{' '}
                          {formatBytesPerSec(n.txBytesPerSec)}
                        </td>
                        <td>
                          {formatBytes(n.rxBytes + n.txBytes)} ({formatBytes(n.rxBytes)} /{' '}
                          {formatBytes(n.txBytes)})
                        </td>
                      </tr>
                    ))
                  )}
                </tbody>
              </table>
            </div>
          </div>
        </>
      )}

      <div className="tab-bar" role="tablist" aria-label="Host inspection tabs">
        <button
          role="tab"
          aria-selected={activeTab === 'processes'}
          className={`tab-button ${activeTab === 'processes' ? 'active' : ''}`}
          onClick={() => setActiveTab('processes')}
        >
          Processes
        </button>
        <button
          role="tab"
          aria-selected={activeTab === 'logs'}
          className={`tab-button ${activeTab === 'logs' ? 'active' : ''}`}
          onClick={() => setActiveTab('logs')}
        >
          System Logs
        </button>
        <button
          role="tab"
          aria-selected={activeTab === 'services'}
          className={`tab-button ${activeTab === 'services' ? 'active' : ''}`}
          onClick={() => setActiveTab('services')}
        >
          Services
        </button>
        <button
          role="tab"
          aria-selected={activeTab === 'containers'}
          className={`tab-button ${activeTab === 'containers' ? 'active' : ''}`}
          onClick={() => setActiveTab('containers')}
        >
          Containers
        </button>
        <button
          role="tab"
          aria-selected={activeTab === 'websites'}
          className={`tab-button ${activeTab === 'websites' ? 'active' : ''}`}
          onClick={() => setActiveTab('websites')}
        >
          Websites
        </button>
        <button
          role="tab"
          aria-selected={activeTab === 'endpoints'}
          className={`tab-button ${activeTab === 'endpoints' ? 'active' : ''}`}
          onClick={() => setActiveTab('endpoints')}
        >
          Endpoint Checks
        </button>
        <button
          role="tab"
          aria-selected={activeTab === 'security'}
          className={`tab-button ${activeTab === 'security' ? 'active' : ''}`}
          onClick={() => setActiveTab('security')}
        >
          Security
        </button>
        <button
          role="tab"
          aria-selected={activeTab === 'cron'}
          className={`tab-button ${activeTab === 'cron' ? 'active' : ''}`}
          onClick={() => setActiveTab('cron')}
        >
          Cron Jobs
        </button>
        {agentTelemetry && (
          <>
            <button
              role="tab"
              aria-selected={activeTab === 'ports'}
              className={`tab-button ${activeTab === 'ports' ? 'active' : ''}`}
              onClick={() => setActiveTab('ports')}
            >
              Open Ports ({agentTelemetry.listening_ports.length})
            </button>
            <button
              role="tab"
              aria-selected={activeTab === 'ssh'}
              className={`tab-button ${activeTab === 'ssh' ? 'active' : ''}`}
              onClick={() => setActiveTab('ssh')}
            >
              SSH Sessions ({agentTelemetry.ssh_sessions.length})
            </button>
          </>
        )}
      </div>

      {activeTab === 'processes' && <ServerProcessesPanel serverId={server.id} />}

      {activeTab === 'ports' && agentTelemetry && (
        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Protocol</th>
                <th>Local Address</th>
                <th>Port</th>
                <th>PID</th>
                <th>Process</th>
              </tr>
            </thead>
            <tbody>
              {agentTelemetry.listening_ports.map((lp, idx) => (
                <tr key={`${lp.protocol}-${lp.localAddress}-${lp.localPort}-${idx}`}>
                  <td>{lp.protocol}</td>
                  <td>
                    <code>{lp.localAddress}</code>
                  </td>
                  <td>{lp.localPort}</td>
                  <td>{lp.pid ?? '—'}</td>
                  <td>{lp.processName || '—'}</td>
                </tr>
              ))}
              {agentTelemetry.listening_ports.length === 0 && (
                <tr>
                  <td colSpan={5}>No listening sockets detected.</td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      )}

      {activeTab === 'ssh' && agentTelemetry && (
        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>User</th>
                <th>TTY</th>
                <th>Remote Address</th>
                <th>PID</th>
                <th>Started</th>
              </tr>
            </thead>
            <tbody>
              {agentTelemetry.ssh_sessions.map((s) => (
                <tr key={s.pid}>
                  <td>{s.username}</td>
                  <td>{s.tty || '—'}</td>
                  <td>{s.remoteAddr || '—'}</td>
                  <td>{s.pid}</td>
                  <td>{s.startedAt ? new Date(s.startedAt).toLocaleString() : '—'}</td>
                </tr>
              ))}
              {agentTelemetry.ssh_sessions.length === 0 && (
                <tr>
                  <td colSpan={5}>No active SSH sessions.</td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      )}

      {activeTab === 'services' && <ServerServicesPanel serverId={server.id} />}

      {activeTab === 'websites' && <ServerWebsitesPanel serverId={server.id} />}

      {activeTab === 'containers' && <ServerContainersPanel serverId={server.id} />}

      {activeTab === 'endpoints' && <ServerEndpointsPanel serverId={server.id} />}

      {activeTab === 'logs' && <ServerLogsPanel serverId={server.id} />}

      {activeTab === 'security' && <ServerSecurityPanel serverId={server.id} />}

      {activeTab === 'cron' && <ServerCronPanel serverId={server.id} />}
    </section>
  );
}
