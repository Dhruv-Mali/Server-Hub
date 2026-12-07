import snappy from 'snappyjs';
import type { Pool } from 'pg';

export interface PromLabel {
  name: string;
  value: string;
}

export interface PromSample {
  value: number;
  timestampMs: number;
}

export interface PromTimeSeries {
  labels: PromLabel[];
  samples: PromSample[];
}

export interface AgentSampleInput {
  collectedAt: string;
  uptimeSeconds: number;
  load: { load1: number; load5: number; load15: number };
  cpu: {
    usagePercent: number;
    userPercent: number;
    systemPercent: number;
    iowaitPercent: number;
  };
  memory: {
    totalBytes: number;
    availableBytes: number;
    usedBytes: number;
    usedPercent: number;
  };
  swap: {
    totalBytes: number;
    usedBytes: number;
  };
  mounts: Array<{
    mountpoint: string;
    totalBytes: number;
    usedBytes: number;
    usedPercent: number;
  }>;
  diskIo: Array<{
    device: string;
    readBytesPerSec: number;
    writeBytesPerSec: number;
  }>;
  network: Array<{
    interface: string;
    rxBytesPerSec: number;
    txBytesPerSec: number;
  }>;
}

export type HistoryRange = '1h' | '24h' | '7d' | '30d';

export interface MetricHistoryPoint {
  timestamp: string;
  cpuUsagePercent: number;
  memoryUsedPercent: number;
  diskUsedPercent: number;
  load1: number;
  networkRxBytesPerSec: number;
  networkTxBytesPerSec: number;
  diskReadBytesPerSec: number;
  diskWriteBytesPerSec: number;
}

function encodeVarint(value: number | bigint): Buffer {
  let v = typeof value === 'bigint' ? value : BigInt(Math.trunc(value));
  if (v < 0n) {
    v = BigInt.asUintN(64, v);
  }
  const bytes: number[] = [];
  while (v >= 0x80n) {
    bytes.push(Number(v & 0x7fn) | 0x80);
    v >>= 7n;
  }
  bytes.push(Number(v));
  return Buffer.from(bytes);
}

function encodeFieldBytes(fieldNumber: number, payload: Buffer): Buffer {
  const tag = (fieldNumber << 3) | 2;
  return Buffer.concat([encodeVarint(tag), encodeVarint(payload.length), payload]);
}

function encodeLabel(label: PromLabel): Buffer {
  return Buffer.concat([
    encodeFieldBytes(1, Buffer.from(label.name, 'utf8')),
    encodeFieldBytes(2, Buffer.from(label.value, 'utf8')),
  ]);
}

function encodeSample(sample: PromSample): Buffer {
  const valBuf = Buffer.alloc(9);
  valBuf[0] = (1 << 3) | 1; // field 1, wire type 1 (64-bit)
  valBuf.writeDoubleLE(sample.value, 1);
  const tsTag = encodeVarint((2 << 3) | 0); // field 2, wire type 0 (varint)
  const tsVal = encodeVarint(BigInt(Math.trunc(sample.timestampMs)));
  return Buffer.concat([valBuf, tsTag, tsVal]);
}

function encodeTimeSeries(series: PromTimeSeries): Buffer {
  const sortedLabels = [...series.labels].sort((a, b) =>
    a.name < b.name ? -1 : a.name > b.name ? 1 : 0,
  );
  const sortedSamples = [...series.samples].sort((a, b) => a.timestampMs - b.timestampMs);
  const parts: Buffer[] = [];
  for (const label of sortedLabels) {
    parts.push(encodeFieldBytes(1, encodeLabel(label)));
  }
  for (const sample of sortedSamples) {
    parts.push(encodeFieldBytes(2, encodeSample(sample)));
  }
  return Buffer.concat(parts);
}

export function encodePrometheusWriteRequest(seriesList: PromTimeSeries[]): Buffer {
  const chunks: Buffer[] = [];
  for (const ts of seriesList) {
    if (ts.samples.length === 0) continue;
    chunks.push(encodeFieldBytes(1, encodeTimeSeries(ts)));
  }
  return Buffer.concat(chunks);
}

export function encodeSnappyWriteRequest(seriesList: PromTimeSeries[]): Uint8Array {
  const raw = encodePrometheusWriteRequest(seriesList);
  return snappy.compress(raw);
}

export function buildAgentPrometheusTimeSeries(
  tenantId: string,
  serverId: string,
  samples: AgentSampleInput[],
): PromTimeSeries[] {
  const seriesMap = new Map<string, PromTimeSeries>();

  const addPoint = (
    metricName: string,
    extraLabels: PromLabel[],
    value: number,
    timestampMs: number,
  ) => {
    if (!Number.isFinite(value) || !Number.isFinite(timestampMs)) return;
    const labels: PromLabel[] = [
      { name: '__name__', value: metricName },
      { name: 'tenant_id', value: tenantId },
      { name: 'server_id', value: serverId },
      ...extraLabels,
    ];
    const key = labels
      .slice()
      .sort((a, b) => a.name.localeCompare(b.name))
      .map((l) => `${l.name}=${l.value}`)
      .join('|');
    let entry = seriesMap.get(key);
    if (!entry) {
      entry = { labels, samples: [] };
      seriesMap.set(key, entry);
    }
    entry.samples.push({ value, timestampMs });
  };

  for (const s of samples) {
    const ts = new Date(s.collectedAt).getTime();
    addPoint('serverhub_cpu_usage_percent', [], s.cpu.usagePercent, ts);
    addPoint('serverhub_cpu_user_percent', [], s.cpu.userPercent, ts);
    addPoint('serverhub_cpu_system_percent', [], s.cpu.systemPercent, ts);
    addPoint('serverhub_cpu_iowait_percent', [], s.cpu.iowaitPercent, ts);
    addPoint('serverhub_memory_used_bytes', [], s.memory.usedBytes, ts);
    addPoint('serverhub_memory_total_bytes', [], s.memory.totalBytes, ts);
    addPoint('serverhub_memory_available_bytes', [], s.memory.availableBytes, ts);
    addPoint('serverhub_memory_used_percent', [], s.memory.usedPercent, ts);
    addPoint('serverhub_swap_used_bytes', [], s.swap.usedBytes, ts);
    addPoint('serverhub_swap_total_bytes', [], s.swap.totalBytes, ts);
    addPoint('serverhub_load_1', [], s.load.load1, ts);
    addPoint('serverhub_load_5', [], s.load.load5, ts);
    addPoint('serverhub_load_15', [], s.load.load15, ts);
    addPoint('serverhub_uptime_seconds', [], s.uptimeSeconds, ts);

    for (const m of s.mounts) {
      const lbls = [{ name: 'mountpoint', value: m.mountpoint }];
      addPoint('serverhub_disk_used_bytes', lbls, m.usedBytes, ts);
      addPoint('serverhub_disk_total_bytes', lbls, m.totalBytes, ts);
      addPoint('serverhub_disk_used_percent', lbls, m.usedPercent, ts);
    }
    for (const d of s.diskIo) {
      const lbls = [{ name: 'device', value: d.device }];
      addPoint('serverhub_disk_read_bytes_per_sec', lbls, d.readBytesPerSec, ts);
      addPoint('serverhub_disk_write_bytes_per_sec', lbls, d.writeBytesPerSec, ts);
    }
    for (const n of s.network) {
      const lbls = [{ name: 'interface', value: n.interface }];
      addPoint('serverhub_network_rx_bytes_per_sec', lbls, n.rxBytesPerSec, ts);
      addPoint('serverhub_network_tx_bytes_per_sec', lbls, n.txBytesPerSec, ts);
    }
  }

  return [...seriesMap.values()];
}

export const HISTORY_RANGE_CONFIG: Record<
  HistoryRange,
  { durationSeconds: number; stepSeconds: number; rollupSuffix: string; window: string }
> = {
  '1h': { durationSeconds: 3600, stepSeconds: 60, rollupSuffix: 'avg_1m', window: '1m' },
  '24h': { durationSeconds: 86400, stepSeconds: 300, rollupSuffix: 'avg_5m', window: '5m' },
  '7d': { durationSeconds: 7 * 86400, stepSeconds: 3600, rollupSuffix: 'avg_1h', window: '1h' },
  '30d': { durationSeconds: 30 * 86400, stepSeconds: 3600, rollupSuffix: 'avg_1h', window: '1h' },
};

export class PrometheusClient {
  constructor(
    private readonly baseUrl: string,
    private readonly fetchImpl: typeof fetch = fetch,
  ) {}

  async remoteWrite(seriesList: PromTimeSeries[]): Promise<void> {
    if (seriesList.length === 0) return;
    const compressed = encodeSnappyWriteRequest(seriesList);
    const body = Buffer.from(compressed);
    const response = await this.fetchImpl(`${this.baseUrl.replace(/\/$/, '')}/api/v1/write`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/x-protobuf',
        'Content-Encoding': 'snappy',
        'X-Prometheus-Remote-Write-Version': '0.1.0',
      },
      body,
      signal: AbortSignal.timeout(3000),
    });
    if (!response.ok) {
      const text = await response.text().catch(() => '');
      throw new Error(`Prometheus remote write failed (${response.status}): ${text}`);
    }
  }

  private async queryRange(
    promql: string,
    startSec: number,
    endSec: number,
    stepSec: number,
  ): Promise<Array<[number, number]>> {
    const url = new URL(`${this.baseUrl.replace(/\/$/, '')}/api/v1/query_range`);
    url.searchParams.set('query', promql);
    url.searchParams.set('start', String(startSec));
    url.searchParams.set('end', String(endSec));
    url.searchParams.set('step', String(stepSec));

    const response = await this.fetchImpl(url.toString(), {
      signal: AbortSignal.timeout(3000),
    });
    if (!response.ok) {
      throw new Error(`Prometheus query_range failed (${response.status})`);
    }
    const json = (await response.json()) as {
      status: string;
      data?: { result?: Array<{ values?: Array<[number, string]> }> };
    };
    const values = json.data?.result?.[0]?.values ?? [];
    return values
      .map(([ts, val]) => [ts, Number(val)] as [number, number])
      .filter(([, val]) => Number.isFinite(val));
  }

  async queryServerHistory(
    pool: Pool,
    tenantId: string,
    serverId: string,
    range: HistoryRange,
    now = new Date(),
  ): Promise<{
    serverId: string;
    range: HistoryRange;
    stepSeconds: number;
    source: 'prometheus' | 'postgres';
    points: MetricHistoryPoint[];
  }> {
    const cfg = HISTORY_RANGE_CONFIG[range];
    const endSec = Math.floor(now.getTime() / 1000);
    const startSec = endSec - cfg.durationSeconds;

    // 1. Try Prometheus recording rules first, then raw PromQL average fallback.
    try {
      const selector = `tenant_id="${tenantId}",server_id="${serverId}"`;
      const metricSpecs: Array<{
        key: keyof Omit<MetricHistoryPoint, 'timestamp'>;
        recording: string;
        fallback: string;
      }> = [
        {
          key: 'cpuUsagePercent',
          recording: `serverhub:cpu_usage_percent:${cfg.rollupSuffix}{${selector}}`,
          fallback: `avg_over_time(serverhub_cpu_usage_percent{${selector}}[${cfg.window}])`,
        },
        {
          key: 'memoryUsedPercent',
          recording: `serverhub:memory_used_percent:${cfg.rollupSuffix}{${selector}}`,
          fallback: `avg_over_time(serverhub_memory_used_percent{${selector}}[${cfg.window}])`,
        },
        {
          key: 'diskUsedPercent',
          recording: `serverhub:disk_used_percent:${cfg.rollupSuffix}{${selector}}`,
          fallback: `avg_over_time(serverhub_disk_used_percent{${selector},mountpoint="/"}[${cfg.window}])`,
        },
        {
          key: 'load1',
          recording: `serverhub:load_1:${cfg.rollupSuffix}{${selector}}`,
          fallback: `avg_over_time(serverhub_load_1{${selector}}[${cfg.window}])`,
        },
        {
          key: 'networkRxBytesPerSec',
          recording: `serverhub:network_rx_bytes_per_sec:${cfg.rollupSuffix}{${selector}}`,
          fallback: `sum(avg_over_time(serverhub_network_rx_bytes_per_sec{${selector}}[${cfg.window}]))`,
        },
        {
          key: 'networkTxBytesPerSec',
          recording: `serverhub:network_tx_bytes_per_sec:${cfg.rollupSuffix}{${selector}}`,
          fallback: `sum(avg_over_time(serverhub_network_tx_bytes_per_sec{${selector}}[${cfg.window}]))`,
        },
        {
          key: 'diskReadBytesPerSec',
          recording: `serverhub:disk_read_bytes_per_sec:${cfg.rollupSuffix}{${selector}}`,
          fallback: `sum(avg_over_time(serverhub_disk_read_bytes_per_sec{${selector}}[${cfg.window}]))`,
        },
        {
          key: 'diskWriteBytesPerSec',
          recording: `serverhub:disk_write_bytes_per_sec:${cfg.rollupSuffix}{${selector}}`,
          fallback: `sum(avg_over_time(serverhub_disk_write_bytes_per_sec{${selector}}[${cfg.window}]))`,
        },
      ];

      const buckets = new Map<number, MetricHistoryPoint>();
      for (const spec of metricSpecs) {
        let series = await this.queryRange(spec.recording, startSec, endSec, cfg.stepSeconds);
        if (series.length === 0) {
          series = await this.queryRange(spec.fallback, startSec, endSec, cfg.stepSeconds);
        }
        for (const [tsSec, val] of series) {
          let pt = buckets.get(tsSec);
          if (!pt) {
            pt = {
              timestamp: new Date(tsSec * 1000).toISOString(),
              cpuUsagePercent: 0,
              memoryUsedPercent: 0,
              diskUsedPercent: 0,
              load1: 0,
              networkRxBytesPerSec: 0,
              networkTxBytesPerSec: 0,
              diskReadBytesPerSec: 0,
              diskWriteBytesPerSec: 0,
            };
            buckets.set(tsSec, pt);
          }
          pt[spec.key] = Math.round(val * 100) / 100;
        }
      }

      if (buckets.size > 0) {
        const points = [...buckets.entries()].sort((a, b) => a[0] - b[0]).map(([, pt]) => pt);
        return {
          serverId,
          range,
          stepSeconds: cfg.stepSeconds,
          source: 'prometheus',
          points,
        };
      }
    } catch {
      // Fallback cleanly to PostgreSQL history table when Prometheus is unavailable or empty.
    }

    const pgResult = await pool.query(
      `SELECT
         date_bin(($4 * interval '1 second'), collected_at, TIMESTAMPTZ '1970-01-01 00:00:00Z') AS bucket,
         AVG(cpu_usage_percent) AS cpu_usage_percent,
         AVG(memory_used_percent) AS memory_used_percent,
         AVG(disk_used_percent) AS disk_used_percent,
         AVG(load_1) AS load_1,
         AVG(network_rx_bytes_per_sec) AS network_rx_bytes_per_sec,
         AVG(network_tx_bytes_per_sec) AS network_tx_bytes_per_sec,
         AVG(disk_read_bytes_per_sec) AS disk_read_bytes_per_sec,
         AVG(disk_write_bytes_per_sec) AS disk_write_bytes_per_sec
       FROM server_metrics_history
       WHERE tenant_id = $1
         AND server_id = $2
         AND collected_at >= $3
       GROUP BY bucket
       ORDER BY bucket ASC`,
      [tenantId, serverId, new Date(startSec * 1000).toISOString(), cfg.stepSeconds],
    );

    const points: MetricHistoryPoint[] = pgResult.rows.map((r) => ({
      timestamp: new Date(r.bucket as string | Date).toISOString(),
      cpuUsagePercent: Math.round(Number(r.cpu_usage_percent) * 100) / 100,
      memoryUsedPercent: Math.round(Number(r.memory_used_percent) * 100) / 100,
      diskUsedPercent: Math.round(Number(r.disk_used_percent) * 100) / 100,
      load1: Math.round(Number(r.load_1) * 100) / 100,
      networkRxBytesPerSec: Math.round(Number(r.network_rx_bytes_per_sec) * 100) / 100,
      networkTxBytesPerSec: Math.round(Number(r.network_tx_bytes_per_sec) * 100) / 100,
      diskReadBytesPerSec: Math.round(Number(r.disk_read_bytes_per_sec) * 100) / 100,
      diskWriteBytesPerSec: Math.round(Number(r.disk_write_bytes_per_sec) * 100) / 100,
    }));

    return {
      serverId,
      range,
      stepSeconds: cfg.stepSeconds,
      source: 'postgres',
      points,
    };
  }
}
