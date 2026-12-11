export type LiveAgentSample = {
  collectedAt: string;
  os?: {
    os: string;
    version?: string | null;
    kernel: string;
    architecture: string;
    hostname: string;
  };
  uptimeSeconds: number;
  load: {
    load1: number;
    load5: number;
    load15: number;
    runningProcs?: number;
    totalProcs?: number;
  };
  cpu: {
    usagePercent: number;
    userPercent: number;
    systemPercent: number;
    iowaitPercent: number;
    cores: number;
  };
  memory: {
    totalBytes: number;
    availableBytes: number;
    usedBytes: number;
    freeBytes: number;
    cachedBytes?: number;
    buffersBytes?: number;
    usedPercent: number;
  };
  swap: {
    totalBytes: number;
    usedBytes: number;
    freeBytes: number;
    usedPercent: number;
  };
  mounts: Array<{
    device: string;
    mountpoint: string;
    fsType: string;
    totalBytes: number;
    usedBytes: number;
    availableBytes: number;
    usedPercent: number;
  }>;
  diskIo: Array<{
    device: string;
    readsCompleted: number;
    writesCompleted: number;
    readBytes: number;
    writeBytes: number;
    readBytesPerSec: number;
    writeBytesPerSec: number;
    readOpsPerSec: number;
    writeOpsPerSec: number;
  }>;
  network: Array<{
    interface: string;
    operState: string;
    rxBytes: number;
    txBytes: number;
    rxPackets?: number;
    txPackets?: number;
    rxErrors?: number;
    txErrors?: number;
    rxDrops?: number;
    txDrops?: number;
    rxBytesPerSec: number;
    txBytesPerSec: number;
  }>;
  processes: Array<{
    pid: number;
    ppid: number;
    name: string;
    state: string;
    cmdline?: string;
    cpuPercent: number;
    memoryBytes: number;
    memoryPercent: number;
    threads: number;
  }>;
  listeningPorts: Array<{
    protocol: string;
    localAddress: string;
    localPort: number;
    pid?: number | null;
    processName?: string | null;
  }>;
  systemdServices: Array<{
    name: string;
    loadState: string;
    activeState: string;
    subState: string;
    description?: string;
    mainPid?: number;
  }>;
  sshSessions: Array<{
    username: string;
    tty?: string;
    remoteAddr?: string;
    pid: number;
    startedAt?: string;
  }>;
};

export function formatDuration(totalSeconds: number): string {
  if (!Number.isFinite(totalSeconds) || totalSeconds < 0) return '—';
  const seconds = Math.floor(totalSeconds);
  const days = Math.floor(seconds / 86400);
  const hours = Math.floor((seconds % 86400) / 3600);
  const minutes = Math.floor((seconds % 3600) / 60);
  const secs = seconds % 60;
  const parts: string[] = [];
  if (days > 0) parts.push(`${days}d`);
  if (hours > 0 || days > 0) parts.push(`${hours}h`);
  if (minutes > 0 || hours > 0 || days > 0) parts.push(`${minutes}m`);
  if (days === 0) parts.push(`${secs}s`);
  return parts.join(' ');
}

export function formatBytes(bytesValue: number): string {
  if (!Number.isFinite(bytesValue) || bytesValue < 0) return '—';
  if (bytesValue === 0) return '0 B';
  const units = ['B', 'KiB', 'MiB', 'GiB', 'TiB', 'PiB'];
  const exponent = Math.max(
    0,
    Math.min(Math.floor(Math.log(bytesValue) / Math.log(1024)), units.length - 1),
  );
  const value = bytesValue / 1024 ** exponent;
  const decimals = exponent === 0 ? (value < 1 ? 1 : 0) : value >= 100 ? 0 : 1;
  return `${value.toFixed(decimals)} ${units[exponent]}`;
}

export function formatBytesPerSec(bytesPerSec: number): string {
  if (!Number.isFinite(bytesPerSec) || bytesPerSec < 0) return '0 B/s';
  return `${formatBytes(bytesPerSec)}/s`;
}

export function formatRelativeTime(isoDate: string | null | undefined, nowMs: number): string {
  if (!isoDate) return 'Never';
  const targetMs = new Date(isoDate).getTime();
  if (!Number.isFinite(targetMs)) return 'Never';
  const diffSeconds = Math.max(0, Math.floor((nowMs - targetMs) / 1000));
  if (diffSeconds < 5) return 'Just now';
  if (diffSeconds < 60) return `${diffSeconds}s ago`;
  const diffMinutes = Math.floor(diffSeconds / 60);
  if (diffMinutes < 60) return `${diffMinutes}m ago`;
  const diffHours = Math.floor(diffMinutes / 60);
  if (diffHours < 24) return `${diffHours}h ago`;
  const diffDays = Math.floor(diffHours / 24);
  return `${diffDays}d ago`;
}

export function calcPercentage(used: number, total: number): number {
  if (!Number.isFinite(used) || !Number.isFinite(total) || total <= 0) return 0;
  return Math.min(100, Math.max(0, (used / total) * 100));
}

export function formatTimestamp(isoDate: string | null | undefined): string {
  if (!isoDate) return '—';
  const date = new Date(isoDate);
  if (Number.isNaN(date.getTime())) return '—';
  return date.toLocaleString();
}

export function usageTone(pct: number): 'ok' | 'warning' | 'danger' {
  if (pct >= 90) return 'danger';
  if (pct >= 75) return 'warning';
  return 'ok';
}
