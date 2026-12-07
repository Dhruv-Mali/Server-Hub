import crypto from 'node:crypto';
import EventEmitter from 'node:events';
import https from 'node:https';
import Fastify from 'fastify';
import type { Pool } from 'pg';
import snappy from 'snappyjs';
import { describe, expect, it } from 'vitest';
import { WebSocket } from 'ws';
import { DEFAULT_ROLE_MATRIX } from '@serverhub/shared';
import { checkMissedAgentHeartbeats } from '../agent/monitor.js';
import { AgentPkiService } from '../agent/pki.js';
import { registerAgentControlPlaneRoutes, registerAgentIngestRoutes } from '../agent/routes.js';
import { signAccessToken } from '../auth/auth.js';
import { PrometheusClient } from '../metrics/prometheus.js';
import { registerMetricsWebSocketGateway, type RedisSubscriberLike } from '../metrics/ws.js';

function createTestCsrPem(): { csrPem: string; privateKeyPem: string } {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
  const spkiDer = publicKey.export({ format: 'der', type: 'spki' }) as Buffer;
  const encodeLen = (n: number) => (n < 128 ? Buffer.from([n]) : Buffer.from([0x81, n]));
  const tlv = (tag: number, content: Buffer) =>
    Buffer.concat([Buffer.from([tag]), encodeLen(content.length), content]);
  const cnOid = Buffer.from([0x06, 0x03, 0x55, 0x04, 0x03]);
  const cnVal = tlv(0x0c, Buffer.from('test-agent', 'utf8'));
  const name = tlv(0x30, tlv(0x31, tlv(0x30, Buffer.concat([cnOid, cnVal]))));
  const version = Buffer.from([0x02, 0x01, 0x00]);
  const attrs = Buffer.from([0xa0, 0x00]);
  const reqInfo = tlv(0x30, Buffer.concat([version, name, spkiDer, attrs]));
  const sigAlg = Buffer.from([
    0x30, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02,
  ]);
  const sig = crypto.sign('sha256', reqInfo, privateKey);
  const sigBitString = tlv(0x03, Buffer.concat([Buffer.from([0x00]), sig]));
  const csrDer = tlv(0x30, Buffer.concat([reqInfo, sigAlg, sigBitString]));
  const lines = csrDer.toString('base64').match(/.{1,64}/g) ?? [];
  return {
    csrPem: `-----BEGIN CERTIFICATE REQUEST-----\n${lines.join('\n')}\n-----END CERTIFICATE REQUEST-----\n`,
    privateKeyPem: privateKey.export({ format: 'pem', type: 'pkcs8' }) as string,
  };
}

class InMemoryRedisPubSub extends EventEmitter implements RedisSubscriberLike {
  private readonly channels = new Set<string>();

  async publish(channel: string, message: string): Promise<number> {
    if (this.channels.has(channel)) {
      this.emit('message', channel, message);
      return 1;
    }
    return 0;
  }

  async subscribe(channel: string): Promise<number> {
    this.channels.add(channel);
    return this.channels.size;
  }

  async unsubscribe(channel: string): Promise<number> {
    this.channels.delete(channel);
    return this.channels.size;
  }

  async quit(): Promise<'OK'> {
    this.channels.clear();
    return 'OK';
  }
}

describe('Realtime metrics, Prometheus remote write, history, and offline detection', () => {
  it('routes live ingest over Prometheus remote write & Redis to authorized /ws/metrics clients while rejecting unauthorized ones', async () => {
    const tenantId = '00000000-0000-4000-8000-000000000010';
    const allowedServerId = '00000000-0000-4000-8000-000000000020';
    const forbiddenServerId = '00000000-0000-4000-8000-000000000021';
    const adminUserId = '00000000-0000-4000-8000-000000000001';
    const operatorUserId = '00000000-0000-4000-8000-000000000002';

    let caRow: Record<string, string> | null = null;
    const tokens = new Map<string, { tenantId: string; serverId: string; usedAt: string | null }>();
    const certs = new Map<
      string,
      { id: string; tenantId: string; serverId: string; revokedAt: string | null }
    >();
    const latestMetrics = new Map<string, Record<string, unknown>>();
    const historyRows: Array<Record<string, unknown>> = [];
    const serverStatuses = new Map<string, string>([
      [allowedServerId, 'online'],
      [forbiddenServerId, 'online'],
    ]);
    const auditActions: string[] = [];

    const remoteWritePayloads: Array<{ headers: Record<string, string>; rawProto: Buffer }> = [];
    const fakePromFetch: typeof fetch = async (input, init) => {
      const url = String(input);
      if (url.endsWith('/api/v1/write')) {
        const compressed = new Uint8Array(init?.body as Buffer);
        const rawProto = Buffer.from(snappy.uncompress(compressed));
        remoteWritePayloads.push({
          headers: (init?.headers as Record<string, string>) ?? {},
          rawProto,
        });
        return new Response(null, { status: 204 });
      }
      if (url.includes('/api/v1/query_range')) {
        const parsed = new URL(url);
        const query = parsed.searchParams.get('query') ?? '';
        const step = Number(parsed.searchParams.get('step') ?? '60');
        const start = Number(parsed.searchParams.get('start') ?? '0');
        const val = query.includes('cpu') ? '22.5' : query.includes('memory') ? '55.0' : '0.45';
        return new Response(
          JSON.stringify({
            status: 'success',
            data: {
              resultType: 'matrix',
              result: [
                {
                  metric: {},
                  values: [
                    [start, val],
                    [start + step, val],
                  ],
                },
              ],
            },
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } },
        );
      }
      return new Response('not found', { status: 404 });
    };

    const prometheus = new PrometheusClient('http://prometheus.test:9090', fakePromFetch);
    const pubsub = new InMemoryRedisPubSub();

    const fakeClient = {
      async query(sql: string, params: unknown[] = []) {
        if (sql.includes('SELECT status FROM servers')) {
          return { rows: [{ status: serverStatuses.get(String(params[1])) ?? 'online' }] };
        }
        if (sql.includes('UPDATE agent_enrollment_tokens')) {
          const entry = tokens.get(String(params[0]));
          if (!entry || entry.usedAt) return { rows: [] };
          entry.usedAt = new Date().toISOString();
          return { rows: [{ tenant_id: entry.tenantId, server_id: entry.serverId }] };
        }
        if (sql.includes('INSERT INTO agent_certificates')) {
          certs.set(String(params[3]), {
            id: crypto.randomUUID(),
            tenantId: String(params[0]),
            serverId: String(params[1]),
            revokedAt: null,
          });
          return { rows: [] };
        }
        if (sql.includes('INSERT INTO server_metrics_latest')) {
          latestMetrics.set(String(params[1]), {
            uptime_seconds: params[2],
            load_1: params[3],
            memory_used_bytes: params[7],
          });
          return { rows: [] };
        }
        if (sql.includes('INSERT INTO server_metrics_history')) {
          historyRows.push({
            serverId: params[1],
            cpuUsagePercent: params[2],
            collectedAt: params[10],
          });
          return { rows: [] };
        }
        if (sql.includes("SET status = 'offline'")) {
          serverStatuses.set(String(params[1]), 'offline');
          return { rows: [{ id: params[1] }] };
        }
        if (sql.includes('INSERT INTO audit_logs')) {
          auditActions.push('agent.offline');
          return { rows: [] };
        }
        return { rows: [] };
      },
      release() {},
    };

    const mockPool = {
      connect: async () => fakeClient,
      query: async (sql: string, params: unknown[] = []) => {
        if (sql.includes("ur.tenant_id = $1 AND ur.user_id = $2 AND p.name = 'servers.read'")) {
          return { rows: [{ '?column?': 1 }] };
        }
        if (sql.includes('SELECT DISTINCT p.name')) {
          const role = params[1] === adminUserId ? 'Super Administrator' : 'Operator';
          return { rows: DEFAULT_ROLE_MATRIX[role]!.map((name) => ({ name })) };
        }
        if (sql.includes('SELECT 1 FROM servers WHERE tenant_id = $1 AND id = $2')) {
          return { rows: serverStatuses.has(String(params[1])) ? [{ '?column?': 1 }] : [] };
        }
        if (sql.includes('SELECT id FROM servers WHERE tenant_id = $1 AND id = $2')) {
          return { rows: serverStatuses.has(String(params[1])) ? [{ id: params[1] }] : [] };
        }
        if (sql.includes('SELECT EXISTS(')) {
          const isPrivileged = params[1] === adminUserId;
          return { rows: [{ allowed: isPrivileged }] };
        }
        if (sql.includes('FROM server_permissions')) {
          const ok = params[1] === operatorUserId && params[2] === allowedServerId;
          return { rows: ok ? [{ '?column?': 1 }] : [] };
        }
        if (sql.includes('INSERT INTO agent_enrollment_tokens')) {
          tokens.set(String(params[2]), {
            tenantId: String(params[0]),
            serverId: String(params[1]),
            usedAt: null,
          });
          return { rows: [] };
        }
        if (sql.includes('SELECT ca_cert_pem')) {
          return { rows: caRow ? [caRow] : [] };
        }
        if (sql.includes('INSERT INTO agent_ca')) {
          caRow = {
            ca_cert_pem: String(params[0]),
            ca_key_encrypted: String(params[1]),
            server_cert_pem: String(params[2]),
            server_key_encrypted: String(params[3]),
          };
          return { rows: [] };
        }
        if (sql.includes('FROM agent_certificates ac')) {
          const found = certs.get(String(params[0]));
          if (!found || found.revokedAt) return { rows: [] };
          return {
            rows: [{ cert_id: found.id, tenant_id: found.tenantId, server_id: found.serverId }],
          };
        }
        if (sql.includes('WHERE agent_enrolled_at IS NOT NULL')) {
          return {
            rows: [
              {
                id: allowedServerId,
                tenant_id: tenantId,
                last_seen_at: new Date(Date.now() - 20_000).toISOString(),
              },
            ],
          };
        }
        return { rows: [] };
      },
    } as unknown as Pool;

    const pki = new AgentPkiService(mockPool, 'test-secret-material-at-least-32-chars');
    const caBundle = await pki.ensureInitialized();

    const controlApp = Fastify();
    controlApp.addHook('preHandler', async (request) => {
      request.serverAuth = { id: adminUserId, tenantId, email: 'admin@serverhub.local' };
    });
    registerAgentControlPlaneRoutes(controlApp, mockPool, pki, {
      agentMtlsPort: 3443,
      certTtlDays: 30,
      enrollTtlMinutes: 60,
      pushIntervalSeconds: 5,
      prometheus,
      redis: pubsub,
    });
    const wsGateway = registerMetricsWebSocketGateway(controlApp, mockPool, pubsub);
    await controlApp.listen({ host: '127.0.0.1', port: 0 });
    const controlPort = (controlApp.server.address() as { port: number }).port;

    const agentApp = Fastify({
      https: {
        key: caBundle.serverKeyPem,
        cert: caBundle.serverCertPem,
        ca: caBundle.caCertPem,
        requestCert: true,
        rejectUnauthorized: false,
      },
    });
    registerAgentIngestRoutes(agentApp, mockPool, pki, {
      agentMtlsPort: 3443,
      certTtlDays: 30,
      enrollTtlMinutes: 60,
      pushIntervalSeconds: 5,
      prometheus,
      redis: pubsub,
    });
    await agentApp.listen({ host: '127.0.0.1', port: 0 });
    const agentPort = (agentApp.server.address() as { port: number }).port;

    // 1. Enroll agent for allowedServerId.
    const enrollTokenRes = await controlApp.inject({
      method: 'POST',
      url: `/servers/${allowedServerId}/agent/enroll`,
      payload: {},
    });
    const { token } = enrollTokenRes.json();
    const { csrPem, privateKeyPem } = createTestCsrPem();
    const enrollRes = await controlApp.inject({
      method: 'POST',
      url: '/agent/enroll',
      payload: { token, csrPem, agentVersion: '0.1.0' },
    });
    const { certificatePem } = enrollRes.json();

    // 2. Connect an Operator WebSocket client (has access to allowedServerId, NOT forbiddenServerId).
    const operatorJwt = await signAccessToken({
      id: operatorUserId,
      tenantId,
      email: 'operator@serverhub.local',
    });

    // Reject unauthenticated WebSocket upgrade.
    const unauthWsStatus = await new Promise<number>((resolve) => {
      const ws = new WebSocket(`ws://127.0.0.1:${controlPort}/ws/metrics`);
      ws.on('unexpected-response', (_req, res) => resolve(res.statusCode ?? 0));
      ws.on('error', () => undefined);
    });
    expect(unauthWsStatus).toBe(401);

    // Reject unauthorized serverId on initial upgrade.
    const forbiddenUpgradeStatus = await new Promise<number>((resolve) => {
      const ws = new WebSocket(
        `ws://127.0.0.1:${controlPort}/ws/metrics?serverId=${forbiddenServerId}`,
        { headers: { Authorization: `Bearer ${operatorJwt}` } },
      );
      ws.on('unexpected-response', (_req, res) => resolve(res.statusCode ?? 0));
      ws.on('error', () => undefined);
    });
    expect(forbiddenUpgradeStatus).toBe(403);

    // Connect authorized WebSocket client, test forbidden dynamic subscribe + authorized subscribe.
    const wsMessages: Array<Record<string, unknown>> = [];
    const wsClient = await new Promise<WebSocket>((resolve, reject) => {
      const ws = new WebSocket(`ws://127.0.0.1:${controlPort}/ws/metrics`, {
        headers: { Cookie: `serverhub_access=${operatorJwt}` },
      });
      ws.on('open', () => resolve(ws));
      ws.on('error', reject);
      ws.on('message', (data) => wsMessages.push(JSON.parse(data.toString('utf8'))));
    });

    wsClient.send(JSON.stringify({ action: 'subscribe', serverId: forbiddenServerId }));
    wsClient.send(JSON.stringify({ action: 'subscribe', serverId: allowedServerId }));

    await new Promise((r) => setTimeout(r, 80));
    expect(wsMessages.some((m) => m.type === 'error' && m.code === 'forbidden')).toBe(true);
    expect(wsMessages.some((m) => m.type === 'subscribed' && m.serverId === allowedServerId)).toBe(
      true,
    );

    // 3. Push live batch over mTLS -> verify Prometheus remote write, DB upsert, and WebSocket delivery!
    const batchPayload = JSON.stringify({
      agentVersion: '0.1.0',
      sentAt: new Date().toISOString(),
      samples: [
        {
          collectedAt: new Date().toISOString(),
          uptimeSeconds: 500,
          load: { load1: 0.45, load5: 0.3, load15: 0.2 },
          cpu: {
            usagePercent: 22.5,
            userPercent: 15,
            systemPercent: 7,
            iowaitPercent: 0.5,
            cores: 2,
          },
          memory: {
            totalBytes: 2_000_000_000,
            availableBytes: 900_000_000,
            usedBytes: 1_100_000_000,
            freeBytes: 700_000_000,
            usedPercent: 55,
          },
          swap: { totalBytes: 500_000_000, usedBytes: 0, freeBytes: 500_000_000, usedPercent: 0 },
          mounts: [
            {
              device: '/dev/sda1',
              mountpoint: '/',
              fsType: 'ext4',
              totalBytes: 20_000_000_000,
              usedBytes: 5_000_000_000,
              availableBytes: 15_000_000_000,
              usedPercent: 25,
            },
          ],
          diskIo: [
            {
              device: 'sda',
              readsCompleted: 10,
              writesCompleted: 5,
              readBytes: 1024,
              writeBytes: 512,
              readBytesPerSec: 200,
              writeBytesPerSec: 100,
              readOpsPerSec: 2,
              writeOpsPerSec: 1,
            },
          ],
          network: [
            {
              interface: 'eth0',
              operState: 'up',
              rxBytes: 2048,
              txBytes: 1024,
              rxPackets: 10,
              txPackets: 8,
              rxErrors: 0,
              txErrors: 0,
              rxDrops: 0,
              txDrops: 0,
              rxBytesPerSec: 400,
              txBytesPerSec: 200,
            },
          ],
          processes: [],
          listeningPorts: [],
          systemdServices: [],
          sshSessions: [],
        },
      ],
    });

    const ingestStatus = await new Promise<number>((resolve, reject) => {
      const req = https.request(
        {
          hostname: '127.0.0.1',
          port: agentPort,
          path: '/agent/ingest',
          method: 'POST',
          ca: caBundle.caCertPem,
          cert: certificatePem,
          key: privateKeyPem,
          headers: {
            'Content-Type': 'application/json',
            'Content-Length': Buffer.byteLength(batchPayload),
          },
        },
        (res) => resolve(res.statusCode ?? 0),
      );
      req.on('error', reject);
      req.end(batchPayload);
    });
    expect(ingestStatus).toBe(200);

    await new Promise((r) => setTimeout(r, 80));
    expect(remoteWritePayloads.length).toBe(1);
    expect(remoteWritePayloads[0]!.headers['Content-Encoding']).toBe('snappy');
    expect(remoteWritePayloads[0]!.rawProto.toString('utf8')).toContain(
      'serverhub_cpu_usage_percent',
    );
    expect(latestMetrics.has(allowedServerId)).toBe(true);
    expect(historyRows.length).toBe(1);

    const liveMetricMsg = wsMessages.find(
      (m) => m.type === 'metrics' && m.serverId === allowedServerId,
    );
    expect(liveMetricMsg).toBeDefined();
    expect((liveMetricMsg?.sample as { cpu: { usagePercent: number } }).cpu.usagePercent).toBe(
      22.5,
    );

    // 4. Verify GET /servers/:id/metrics/history for 1h, 24h, 7d, 30d.
    for (const [range, expectedStep] of [
      ['1h', 60],
      ['24h', 300],
      ['7d', 3600],
      ['30d', 3600],
    ] as const) {
      const histRes = await controlApp.inject({
        method: 'GET',
        url: `/servers/${allowedServerId}/metrics/history?range=${range}`,
      });
      expect(histRes.statusCode).toBe(200);
      const body = histRes.json();
      expect(body.range).toBe(range);
      expect(body.stepSeconds).toBe(expectedStep);
      expect(body.source).toBe('prometheus');
      expect(body.points.length).toBeGreaterThan(0);
      expect(body.points[0].cpuUsagePercent).toBe(22.5);
    }

    // 5. Verify 3 missed intervals marks server offline and emits server_offline event to WebSocket!
    const offlineEvents = await checkMissedAgentHeartbeats(mockPool, pubsub, {
      pushIntervalSeconds: 5,
      missedIntervals: 3,
    });
    expect(offlineEvents.length).toBe(1);
    expect(serverStatuses.get(allowedServerId)).toBe('offline');
    expect(auditActions).toContain('agent.offline');

    await new Promise((r) => setTimeout(r, 80));
    const offlineWsMsg = wsMessages.find(
      (m) => m.type === 'server_offline' && m.serverId === allowedServerId,
    );
    expect(offlineWsMsg).toBeDefined();
    expect(offlineWsMsg?.missedIntervals).toBe(3);

    wsClient.close();
    await wsGateway.close();
    await agentApp.close();
    await controlApp.close();
  });
});
