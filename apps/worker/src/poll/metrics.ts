export interface DetectedOsInfo {
  os: string | null;
  version: string | null;
  kernel: string | null;
  architecture: string | null;
  hostname: string | null;
}

export interface ServerMetrics {
  uptimeSeconds: number;
  load1: number;
  load5: number;
  load15: number;
  cpuUsagePercent: number;
  cpuCores: number;
  memoryTotalBytes: number;
  memoryUsedBytes: number;
  memoryAvailableBytes: number;
  diskTotalBytes: number;
  diskUsedBytes: number;
  diskAvailableBytes: number;
  networkRxBytesPerSec: number;
  networkTxBytesPerSec: number;
  diskReadBytesPerSec: number;
  diskWriteBytesPerSec: number;
  osInfo?: DetectedOsInfo;
}

function parseOsRelease(text: string): { os: string; version: string | null } {
  const values = new Map<string, string>();
  for (const line of text.split('\n')) {
    const match = /^([^=]+)=(.*)$/.exec(line.trim());
    if (match?.[1] && match[2] !== undefined) {
      values.set(match[1], match[2].replace(/^['"]|['"]$/g, ''));
    }
  }
  const id = (values.get('ID') ?? '').toLowerCase();
  const idLike = (values.get('ID_LIKE') ?? '').toLowerCase();
  const name = values.get('NAME') ?? values.get('PRETTY_NAME') ?? '';
  let os = 'Unknown';
  if (id === 'ubuntu' || name.toLowerCase().includes('ubuntu')) os = 'Ubuntu';
  else if (id === 'debian' || name.toLowerCase().includes('debian')) os = 'Debian';
  else if (id === 'rocky' || name.toLowerCase().includes('rocky')) os = 'Rocky Linux';
  else if (id === 'almalinux' || name.toLowerCase().includes('alma')) os = 'AlmaLinux';
  else if (id === 'centos' || name.toLowerCase().includes('centos')) os = 'CentOS';
  else if (id === 'rhel' || name.toLowerCase().includes('red hat') || idLike.includes('rhel'))
    os = 'RHEL';
  return { os, version: values.get('VERSION_ID') ?? null };
}

export function parseMetrics(stdout: string): ServerMetrics {
  const [metricsSection, osReleaseSection] = stdout.split('---OS_RELEASE---\n');
  const lines = (metricsSection ?? '').split('\n');
  const get = (key: string) => {
    const line = lines.find((item) => item.startsWith(`${key}=`));
    return line?.slice(key.length + 1).trim() ?? '';
  };

  const uptimeSeconds = Number(get('UPTIME_SECONDS'));
  const load = (get('LOAD') || '0 0 0').split(/\s+/).map(Number);
  const load1 = load[0] ?? 0;
  const load5 = load[1] ?? 0;
  const load15 = load[2] ?? 0;
  const rawCpu = Number(get('CPU_USAGE_PERCENT'));
  const cpuUsagePercent =
    Number.isFinite(rawCpu) && rawCpu >= 0 ? Math.min(100, Math.round(rawCpu * 100) / 100) : 0;
  const rawCores = Number(get('CPU_CORES'));
  const cpuCores = Number.isFinite(rawCores) && rawCores > 0 ? Math.trunc(rawCores) : 1;
  const memoryTotalBytes = Number(get('MEM_TOTAL_KB')) * 1024;
  const memoryAvailableBytes = Number(get('MEM_AVAILABLE_KB')) * 1024;
  const memoryUsedBytes = Math.max(0, memoryTotalBytes - memoryAvailableBytes);
  const diskTotalBytes = Number(get('DISK_TOTAL_KB')) * 1024;
  const diskAvailableBytes = Number(get('DISK_AVAILABLE_KB')) * 1024;
  const diskUsedBytes = Math.max(0, diskTotalBytes - diskAvailableBytes);

  const nonNegRate = (key: string) => {
    const raw = Number(get(key));
    return Number.isFinite(raw) && raw >= 0 ? Math.round(raw * 100) / 100 : 0;
  };
  const networkRxBytesPerSec = nonNegRate('NET_RX_BPS');
  const networkTxBytesPerSec = nonNegRate('NET_TX_BPS');
  const diskReadBytesPerSec = nonNegRate('DISK_READ_BPS');
  const diskWriteBytesPerSec = nonNegRate('DISK_WRITE_BPS');

  if (!Number.isFinite(uptimeSeconds) || uptimeSeconds < 0)
    throw new Error('Invalid uptime response');
  if (![load1, load5, load15].every((value) => Number.isFinite(value) && value >= 0))
    throw new Error('Invalid load response');
  if (
    ![memoryTotalBytes, memoryAvailableBytes, diskTotalBytes, diskAvailableBytes].every(
      (value) => Number.isFinite(value) && value >= 0,
    )
  )
    throw new Error('Invalid usage response');

  const kernel = get('KERNEL') || null;
  const architecture = get('ARCH') || null;
  const hostname = get('HOSTNAME') || null;
  const parsedOs = osReleaseSection ? parseOsRelease(osReleaseSection) : null;

  const osInfo: DetectedOsInfo | undefined =
    kernel || architecture || hostname || parsedOs
      ? {
          os: parsedOs?.os ?? null,
          version: parsedOs?.version ?? null,
          kernel,
          architecture,
          hostname,
        }
      : undefined;

  return {
    uptimeSeconds,
    load1,
    load5,
    load15,
    cpuUsagePercent,
    cpuCores,
    memoryTotalBytes,
    memoryUsedBytes,
    memoryAvailableBytes,
    diskTotalBytes,
    diskUsedBytes,
    diskAvailableBytes,
    networkRxBytesPerSec,
    networkTxBytesPerSec,
    diskReadBytesPerSec,
    diskWriteBytesPerSec,
    osInfo,
  };
}

export const SAFE_METRIC_COMMAND = `set -eu
UPTIME_SECONDS=$(awk '{print int($1)}' /proc/uptime)
LOAD=$(awk '{print $1" "$2" "$3}' /proc/loadavg)
CPU_CORES=$(nproc 2>/dev/null || grep -c '^processor' /proc/cpuinfo 2>/dev/null || echo 1)
S1=$(awk '/^cpu / {idle=$5+$6; total=0; for(i=2;i<=NF;i++) total+=$i; print total" "idle}' /proc/stat)
N1=$(awk '/:/ && $1 !~ /^lo:/ {sub(/^[^:]*:/, ""); rx+=$1; tx+=$9} END {printf "%.0f %.0f\\n", rx+0, tx+0}' /proc/net/dev 2>/dev/null || echo "0 0")
D1=$(awk '$3 ~ /^([sxv]?d[a-z]+|hd[a-z]+|nvme[0-9]+n[0-9]+|mmcblk[0-9]+)$/ {r+=$6; w+=$10} END {printf "%.0f %.0f\\n", r+0, w+0}' /proc/diskstats 2>/dev/null || echo "0 0")
sleep 0.5
S2=$(awk '/^cpu / {idle=$5+$6; total=0; for(i=2;i<=NF;i++) total+=$i; print total" "idle}' /proc/stat)
N2=$(awk '/:/ && $1 !~ /^lo:/ {sub(/^[^:]*:/, ""); rx+=$1; tx+=$9} END {printf "%.0f %.0f\\n", rx+0, tx+0}' /proc/net/dev 2>/dev/null || echo "0 0")
D2=$(awk '$3 ~ /^([sxv]?d[a-z]+|hd[a-z]+|nvme[0-9]+n[0-9]+|mmcblk[0-9]+)$/ {r+=$6; w+=$10} END {printf "%.0f %.0f\\n", r+0, w+0}' /proc/diskstats 2>/dev/null || echo "0 0")
CPU_USAGE_PERCENT=$(awk -v s1="$S1" -v s2="$S2" 'BEGIN {split(s1,a," "); split(s2,b," "); dt=b[1]-a[1]; di=b[2]-a[2]; if (dt>0) printf "%.2f", ((dt-di)*100)/dt; else print "0"}')
NET_RX_BPS=$(awk -v n1="$N1" -v n2="$N2" 'BEGIN {split(n1,a," "); split(n2,b," "); d=b[1]-a[1]; printf "%.2f", (d>0 ? d/0.5 : 0)}')
NET_TX_BPS=$(awk -v n1="$N1" -v n2="$N2" 'BEGIN {split(n1,a," "); split(n2,b," "); d=b[2]-a[2]; printf "%.2f", (d>0 ? d/0.5 : 0)}')
DISK_READ_BPS=$(awk -v d1="$D1" -v d2="$D2" 'BEGIN {split(d1,a," "); split(d2,b," "); d=b[1]-a[1]; printf "%.2f", (d>0 ? (d*512)/0.5 : 0)}')
DISK_WRITE_BPS=$(awk -v d1="$D1" -v d2="$D2" 'BEGIN {split(d1,a," "); split(d2,b," "); d=b[2]-a[2]; printf "%.2f", (d>0 ? (d*512)/0.5 : 0)}')
MEM_TOTAL_KB=$(awk '/^MemTotal:/ {print $2}' /proc/meminfo)
MEM_AVAILABLE_KB=$(awk '/^MemAvailable:/ {print $2}' /proc/meminfo)
DISK_TOTAL_KB=$(df -Pk / | awk 'NR==2 {print $2}')
DISK_AVAILABLE_KB=$(df -Pk / | awk 'NR==2 {print $4}')
KERNEL=$(uname -r)
ARCH=$(uname -m)
HOST=$(uname -n)
printf 'UPTIME_SECONDS=%s\\nLOAD=%s\\nCPU_CORES=%s\\nCPU_USAGE_PERCENT=%s\\nMEM_TOTAL_KB=%s\\nMEM_AVAILABLE_KB=%s\\nDISK_TOTAL_KB=%s\\nDISK_AVAILABLE_KB=%s\\nNET_RX_BPS=%s\\nNET_TX_BPS=%s\\nDISK_READ_BPS=%s\\nDISK_WRITE_BPS=%s\\nKERNEL=%s\\nARCH=%s\\nHOSTNAME=%s\\n---OS_RELEASE---\\n' "$UPTIME_SECONDS" "$LOAD" "$CPU_CORES" "$CPU_USAGE_PERCENT" "$MEM_TOTAL_KB" "$MEM_AVAILABLE_KB" "$DISK_TOTAL_KB" "$DISK_AVAILABLE_KB" "$NET_RX_BPS" "$NET_TX_BPS" "$DISK_READ_BPS" "$DISK_WRITE_BPS" "$KERNEL" "$ARCH" "$HOST"
cat /etc/os-release 2>/dev/null || true`;
