import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import type { Pool } from 'pg';
import { parseMetrics, SAFE_METRIC_COMMAND } from '../poll/metrics.js';
import { recordFailure } from '../poll/worker.js';

describe('worker metrics parsing', () => {
  it('parses metrics and detected OS info from safe SSH output', () => {
    const sample = [
      'UPTIME_SECONDS=4321',
      'LOAD=0.25 0.18 0.12',
      'CPU_CORES=4',
      'CPU_USAGE_PERCENT=18.5',
      'MEM_TOTAL_KB=2048000',
      'MEM_AVAILABLE_KB=1024000',
      'DISK_TOTAL_KB=20971520',
      'DISK_AVAILABLE_KB=10485760',
      'NET_RX_BPS=12500.5',
      'NET_TX_BPS=4200',
      'DISK_READ_BPS=81920',
      'DISK_WRITE_BPS=16384',
      'KERNEL=6.8.0-45-generic',
      'ARCH=x86_64',
      'HOSTNAME=ubuntu-target',
      '---OS_RELEASE---',
      'NAME="Ubuntu"',
      'ID=ubuntu',
      'VERSION_ID="24.04"',
    ].join('\n');

    const parsed = parseMetrics(sample);
    assert.equal(parsed.uptimeSeconds, 4321);
    assert.equal(parsed.load1, 0.25);
    assert.equal(parsed.load5, 0.18);
    assert.equal(parsed.load15, 0.12);
    assert.equal(parsed.cpuCores, 4);
    assert.equal(parsed.cpuUsagePercent, 18.5);
    assert.equal(parsed.memoryTotalBytes, 2048000 * 1024);
    assert.equal(parsed.memoryAvailableBytes, 1024000 * 1024);
    assert.equal(parsed.memoryUsedBytes, 1024000 * 1024);
    assert.equal(parsed.diskTotalBytes, 20971520 * 1024);
    assert.equal(parsed.diskAvailableBytes, 10485760 * 1024);
    assert.equal(parsed.diskUsedBytes, 10485760 * 1024);
    assert.equal(parsed.networkRxBytesPerSec, 12500.5);
    assert.equal(parsed.networkTxBytesPerSec, 4200);
    assert.equal(parsed.diskReadBytesPerSec, 81920);
    assert.equal(parsed.diskWriteBytesPerSec, 16384);
    assert.deepEqual(parsed.osInfo, {
      os: 'Ubuntu',
      version: '24.04',
      kernel: '6.8.0-45-generic',
      architecture: 'x86_64',
      hostname: 'ubuntu-target',
    });
  });

  it('uses only safe read-only commands', () => {
    assert.match(SAFE_METRIC_COMMAND, /\/proc\/uptime/);
    assert.match(SAFE_METRIC_COMMAND, /\/proc\/loadavg/);
    assert.match(SAFE_METRIC_COMMAND, /\/proc\/meminfo/);
    assert.match(SAFE_METRIC_COMMAND, /df -Pk \//);
    assert.doesNotMatch(SAFE_METRIC_COMMAND, /\b(rm|mv|cp|chmod|chown|kill|reboot|shutdown)\b/);
  });

  it('rejects malformed uptime responses', () => {
    assert.throws(
      () =>
        parseMetrics(
          'UPTIME_SECONDS=invalid\nLOAD=0.1 0.1 0.1\nMEM_TOTAL_KB=100\nMEM_AVAILABLE_KB=50\nDISK_TOTAL_KB=100\nDISK_AVAILABLE_KB=50\n',
        ),
      /Invalid uptime response/,
    );
  });
});

describe('recordFailure offline threshold', () => {
  it('marks server offline once consecutive failures reach the threshold', async () => {
    let consecutive = 0;
    const executedSql: string[] = [];
    const executedParams: unknown[] = [];
    const fakeClient = {
      async query(sql: string, params: unknown[] = []) {
        executedSql.push(sql);
        if (sql.includes('INSERT INTO server_poll_failures')) {
          executedParams.push(params);
          consecutive += 1;
          return { rows: [{ consecutive_failures: consecutive }] };
        }
        return { rows: [] };
      },
      release() {},
    };
    const fakePool = {
      async connect() {
        return fakeClient;
      },
    } as unknown as Pool;

    const server = { id: 'srv-1', tenant_id: 'ten-1' };
    assert.equal(await recordFailure(fakePool, server, 'No credential assigned', 3), 1);
    assert.deepEqual(executedParams[0], ['ten-1', 'srv-1', 'No credential assigned']);
    assert.equal(
      executedSql.some((s) => s.includes("status='offline'")),
      false,
    );

    assert.equal(await recordFailure(fakePool, server, 'timeout', 3), 2);
    assert.equal(
      executedSql.some((s) => s.includes("status='offline'")),
      false,
    );

    assert.equal(await recordFailure(fakePool, server, 'timeout', 3), 3);
    assert.equal(
      executedSql.some((s) => s.includes("status='offline'")),
      true,
    );
  });
});
