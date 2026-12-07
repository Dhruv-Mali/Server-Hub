import crypto from 'node:crypto';
import http from 'node:http';
import Fastify from 'fastify';
import type { Pool } from 'pg';
import { describe, expect, it } from 'vitest';
import { WebSocket } from 'ws';
import { DEFAULT_ROLE_MATRIX } from '@serverhub/shared';
import { ChannelEncryptionService } from '../alerts/channels.js';
import { DEFAULT_ALERT_RULES, AlertEngine } from '../alerts/engine.js';
import { registerAlertRoutes } from '../alerts/routes.js';
import { AlertStreamBus, type AlertWsEvent, registerAlertsWebSocketGateway } from '../alerts/ws.js';
import { signAccessToken, verifyAccessToken } from '../auth/auth.js';
import type { KmsInterface } from '../credentials/kms.js';

function createFakeKms(): KmsInterface {
  const master = crypto.randomBytes(32);
  return {
    provider: 'vault-transit',
    keyName: 'test-key',
    async wrap(plain) {
      const iv = crypto.randomBytes(12);
      const cipher = crypto.createCipheriv('aes-256-gcm', master, iv);
      const ct = Buffer.concat([cipher.update(plain), cipher.final()]);
      const tag = cipher.getAuthTag();
      return {
        ciphertext: `vault:v1:${Buffer.concat([iv, tag, ct]).toString('base64')}`,
        keyVersion: 1,
      };
    },
    async unwrap(wrapped) {
      const raw = Buffer.from(wrapped.ciphertext.replace('vault:v1:', ''), 'base64');
      const iv = raw.subarray(0, 12);
      const tag = raw.subarray(12, 28);
      const ct = raw.subarray(28);
      const decipher = crypto.createDecipheriv('aes-256-gcm', master, iv);
      decipher.setAuthTag(tag);
      return Buffer.concat([decipher.update(ct), decipher.final()]);
    },
    async rotateKey() {
      return { keyName: 'test-key', keyVersion: 2 };
    },
  };
}

describe('Alert engine, encrypted notification channels, retries, escalation, and live /ws/alerts', () => {
  const tenantId = '00000000-0000-4000-8000-000000000010';
  const serverId = '00000000-0000-4000-8000-000000000021';
  const operatorId = '00000000-0000-4000-8000-000000000002';
  const readonlyId = '00000000-0000-4000-8000-000000000003';

  it('encrypts channel secrets, fires CPU > 90% alert to webhook with retries, streams /ws/alerts, escalates unacknowledged alerts, acknowledges, and resolves', async () => {
    const receivedWebhooks: Array<{
      headers: http.IncomingHttpHeaders;
      body: Record<string, unknown>;
    }> = [];
    let failFirstWebhook = true;

    const webhookServer = http.createServer((req, res) => {
      const chunks: Buffer[] = [];
      req.on('data', (c: Buffer) => chunks.push(c));
      req.on('end', () => {
        if (failFirstWebhook) {
          failFirstWebhook = false;
          res.writeHead(500);
          res.end('temporary error');
          return;
        }
        receivedWebhooks.push({
          headers: req.headers,
          body: JSON.parse(Buffer.concat(chunks).toString('utf8')) as Record<string, unknown>,
        });
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ ok: true }));
      });
    });
    await new Promise<void>((resolve) => webhookServer.listen(0, '127.0.0.1', resolve));
    const whAddr = webhookServer.address();
    if (!whAddr || typeof whAddr === 'string') throw new Error('Expected webhook TCP port');
    const webhookUrl = `http://127.0.0.1:${whAddr.port}/hook`;

    const slackCalls: string[] = [];
    const smtpCalls: string[] = [];

    const rules = new Map<string, Record<string, unknown>>();
    const channels = new Map<string, Record<string, unknown>>();
    const policies = new Map<string, Record<string, unknown>>();
    const alerts = new Map<string, Record<string, unknown>>();
    const history: Array<Record<string, unknown>> = [];
    const deliveries = new Map<string, Record<string, unknown>>();
    const auditLogs: Array<Record<string, unknown>> = [];

    const roleMap: Record<string, string[]> = {
      [operatorId]: [...(DEFAULT_ROLE_MATRIX.Operator ?? [])],
      [readonlyId]: [...(DEFAULT_ROLE_MATRIX['Read-only User'] ?? [])],
    };

    const fakeDbClient = {
      async query(sql: string, params: unknown[] = []) {
        if (sql.includes('SELECT entry_hash FROM audit_logs')) {
          const last = auditLogs[auditLogs.length - 1];
          return { rows: last ? [{ entry_hash: last.entry_hash }] : [] };
        }
        if (sql.includes('SELECT COALESCE(MAX(sequence_no), 0) + 1')) {
          return { rows: [{ sequence: auditLogs.length + 1 }] };
        }
        if (sql.includes('INSERT INTO audit_logs')) {
          auditLogs.push({ action: params[2], resource_id: params[4] });
          return { rows: [] };
        }
        return { rows: [] };
      },
      release() {},
    };

    const mockPool = {
      connect: async () => fakeDbClient,
      query: async (sql: string, params: unknown[] = []) => {
        if (sql.includes('SELECT DISTINCT p.name')) {
          const uid = String(params[1]);
          return { rows: (roleMap[uid] ?? []).map((name) => ({ name })) };
        }
        if (sql.includes("p.name = 'servers.read'")) {
          const uid = String(params[1]);
          return { rows: (roleMap[uid] ?? []).includes('servers.read') ? [{ '?column?': 1 }] : [] };
        }
        if (sql.includes('SELECT 1 FROM servers WHERE tenant_id = $1 AND id = $2')) {
          return { rows: params[1] === serverId ? [{ '?column?': 1 }] : [] };
        }
        if (sql.includes('SELECT EXISTS(')) {
          return { rows: [{ allowed: false }] };
        }
        if (sql.includes('FROM server_permissions')) {
          return { rows: params[2] === serverId ? [{ '?column?': 1 }] : [] };
        }
        if (sql.includes('SELECT name, hostname FROM servers')) {
          return { rows: [{ name: 'ubuntu-target', hostname: 'ubuntu-target' }] };
        }
        if (
          sql.includes(
            'SELECT metric_key FROM alert_rules WHERE tenant_id = $1 AND is_default = true',
          )
        ) {
          return {
            rows: [...rules.values()]
              .filter((r) => r.is_default)
              .map((r) => ({ metric_key: r.metric_key })),
          };
        }
        if (sql.includes('INSERT INTO alert_rules')) {
          const row = {
            id: String(params[0]),
            tenant_id: params[1],
            name: params[2],
            metric_key: params[3],
            operator: params[4],
            threshold: Number(params[5]),
            severity: params[6],
            enabled: sql.includes('true, true') ? true : Boolean(params[7]),
            is_default: sql.includes('true, true'),
            server_id: sql.includes('false') ? params[8] : null,
            channel_ids: sql.includes('false') ? (params[9] as string[]) : [],
            escalation_policy_id: sql.includes('false') ? params[10] : null,
            cooldown_seconds: 300,
            created_at: new Date().toISOString(),
          };
          rules.set(row.id, row);
          return { rows: [row] };
        }
        if (sql.includes('FROM alert_rules r')) {
          return { rows: [...rules.values()] };
        }
        if (
          sql.includes('FROM alert_rules') &&
          sql.includes('WHERE tenant_id = $1 AND enabled = true')
        ) {
          return { rows: [...rules.values()].filter((r) => r.enabled) };
        }
        if (sql.includes('SELECT escalation_policy_id FROM alert_rules')) {
          const r = rules.get(String(params[0]));
          return { rows: r ? [{ escalation_policy_id: r.escalation_policy_id }] : [] };
        }
        if (sql.includes('INSERT INTO notification_channels')) {
          const row = {
            id: String(params[0]),
            tenant_id: String(params[1]),
            name: String(params[2]),
            type: String(params[3]),
            enabled: Boolean(params[4]),
            public_config: JSON.parse(String(params[5])),
            encrypted_secret: String(params[6]),
            encrypted_data_key: String(params[7]),
            data_key_nonce: String(params[8]),
            aad_context: String(params[9]),
            key_version: Number(params[10]),
            created_at: new Date().toISOString(),
            updated_at: new Date().toISOString(),
          };
          channels.set(row.id, row);
          return {
            rows: [
              {
                id: row.id,
                name: row.name,
                type: row.type,
                enabled: row.enabled,
                public_config: row.public_config,
                created_at: row.created_at,
                updated_at: row.updated_at,
              },
            ],
          };
        }
        if (sql.includes('FROM notification_channels')) {
          if (sql.includes('AND id = $2')) {
            const c = channels.get(String(params[1]));
            return { rows: c ? [c] : [] };
          }
          if (sql.includes('AND enabled = true')) {
            return { rows: [...channels.values()].filter((c) => c.enabled) };
          }
          return {
            rows: [...channels.values()].map((c) => ({
              id: c.id,
              name: c.name,
              type: c.type,
              enabled: c.enabled,
              public_config: c.public_config,
              created_at: c.created_at,
              updated_at: c.updated_at,
            })),
          };
        }
        if (sql.includes('INSERT INTO escalation_policies')) {
          const row = {
            id: String(params[0]),
            tenant_id: params[1],
            name: params[2],
            enabled: Boolean(params[3]),
            steps: JSON.parse(String(params[4])),
            created_at: new Date().toISOString(),
          };
          policies.set(row.id, row);
          return { rows: [row] };
        }
        if (sql.includes('FROM escalation_policies')) {
          if (sql.includes('AND id = $2')) {
            const p = policies.get(String(params[1]));
            return { rows: p ? [p] : [] };
          }
          return { rows: [...policies.values()] };
        }
        if (sql.includes('FROM alerts') && sql.includes("state IN ('firing', 'acknowledged')")) {
          const fp = String(params[1]);
          const found = [...alerts.values()].find(
            (a) => a.fingerprint === fp && (a.state === 'firing' || a.state === 'acknowledged'),
          );
          return { rows: found ? [found] : [] };
        }
        if (sql.includes('INSERT INTO alerts')) {
          const row = {
            id: String(params[0]),
            tenant_id: params[1],
            rule_id: params[2],
            server_id: params[3],
            metric_key: params[4],
            fingerprint: params[5],
            severity: params[6],
            state: 'firing',
            title: params[7],
            message: params[8],
            current_value: params[9],
            threshold: params[10],
            escalation_step: 0,
            next_escalation_at: params[11],
            fired_at: new Date().toISOString(),
            acknowledged_at: null,
            resolved_at: null,
          };
          alerts.set(row.id, row);
          return { rows: [] };
        }
        if (sql.includes('INSERT INTO alert_history')) {
          const eventType = sql.includes("'fired'")
            ? 'fired'
            : sql.includes("'escalated'")
              ? 'escalated'
              : sql.includes("'acknowledged'")
                ? 'acknowledged'
                : 'resolved';
          const rawDetails = params[params.length - 1];
          const parsedDetails =
            typeof rawDetails === 'string' && rawDetails.startsWith('{')
              ? JSON.parse(rawDetails)
              : {};
          const row = {
            id: String(params[0]),
            alert_id: String(params[2]),
            event_type: eventType,
            actor_id: null,
            details: parsedDetails,
            created_at: new Date().toISOString(),
          };
          history.push(row);
          return { rows: [] };
        }
        if (sql.includes('INSERT INTO notification_deliveries')) {
          const d = {
            id: String(params[0]),
            alert_id: params[2],
            channel_id: params[3],
            channel_type: params[4],
            channel_name: params[5],
            event_type: params[6],
            status: 'pending',
            attempts: 0,
            max_attempts: Number(params[7]),
            last_error: null,
            response_status: null,
            created_at: new Date().toISOString(),
            delivered_at: null,
          };
          deliveries.set(d.id, d);
          return { rows: [] };
        }
        if (sql.includes('UPDATE notification_deliveries')) {
          const d = deliveries.get(String(params[0]));
          if (d) {
            if (sql.includes("SET status = 'delivered'")) {
              d.status = 'delivered';
              d.attempts = params[1];
              d.response_status = params[2];
              d.last_error = null;
              d.delivered_at = new Date().toISOString();
            } else {
              d.status = params[1];
              d.attempts = params[2];
              d.response_status = params[3];
              d.last_error = params[4];
            }
          }
          return { rows: [] };
        }
        if (sql.includes('FROM alerts') && sql.includes('next_escalation_at <= now()')) {
          const now = Date.now();
          return {
            rows: [...alerts.values()].filter(
              (a) =>
                a.state === 'firing' &&
                a.next_escalation_at &&
                Date.parse(String(a.next_escalation_at)) <= now,
            ),
          };
        }
        if (sql.includes('UPDATE alerts SET escalation_step = $2')) {
          const a = alerts.get(String(params[0]));
          if (a) {
            a.escalation_step = params[1];
            a.next_escalation_at = params[2];
          }
          return { rows: [] };
        }
        if (sql.includes("SET state = 'acknowledged'")) {
          const a = alerts.get(String(params[1]));
          if (!a || (a.state !== 'firing' && a.state !== 'acknowledged')) return { rows: [] };
          a.state = 'acknowledged';
          a.acknowledged_at = new Date().toISOString();
          a.acknowledged_by = params[2];
          a.ack_note = params[3];
          a.next_escalation_at = null;
          return { rows: [a] };
        }
        if (sql.includes("SET state = 'resolved'")) {
          const targetId = sql.includes('AND id = $2') ? String(params[1]) : String(params[0]);
          const a = alerts.get(targetId);
          if (!a || a.state === 'resolved') return { rows: [] };
          a.state = 'resolved';
          a.resolved_at = new Date().toISOString();
          a.next_escalation_at = null;
          return { rows: [a] };
        }
        if (sql.includes('FROM alerts a') && sql.includes('WHERE a.tenant_id = $1 AND a.id = $2')) {
          const a = alerts.get(String(params[1]));
          return { rows: a ? [{ ...a, server_name: 'ubuntu-target' }] : [] };
        }
        if (sql.includes('FROM alerts a')) {
          const st = String(params[1]);
          return {
            rows: [...alerts.values()]
              .filter((a) => st === 'all' || a.state === st)
              .map((a) => ({ ...a, server_name: 'ubuntu-target', hostname: 'ubuntu-target' })),
          };
        }
        if (sql.includes('FROM alert_history')) {
          return { rows: history.filter((h) => h.alert_id === String(params[1])) };
        }
        if (sql.includes('FROM notification_deliveries')) {
          return { rows: [...deliveries.values()].reverse() };
        }
        return { rows: [] };
      },
    } as unknown as Pool;

    const encryption = new ChannelEncryptionService(createFakeKms());
    const alertBus = new AlertStreamBus();

    // Custom dispatcher wrapper routing real local webhook HTTP, plus Slack & Email test capture
    const customFetch: typeof fetch = async (input, init) => {
      const url = String(input);
      if (url.includes('hooks.slack.test')) {
        slackCalls.push(String(init?.body ?? ''));
        return new Response('ok', { status: 200 });
      }
      return fetch(input, init);
    };

    const dispatchOpts = {
      httpFetch: customFetch,
      retryDelaysMs: [10, 10],
      smtpSender: async (cfg: { host: string }, subject: string) => {
        smtpCalls.push(`${cfg.host}:${subject}`);
        return { statusCode: 250, response: 'OK' };
      },
    };

    const engine = new AlertEngine(mockPool, encryption, alertBus, null, dispatchOpts);
    const app = Fastify();
    app.addHook('onRequest', async (request, reply) => {
      const auth = request.headers.authorization;
      if (!auth?.startsWith('Bearer ')) {
        return reply.status(401).send({ error: 'Unauthorized' });
      }
      const verified = await verifyAccessToken(auth.slice(7));
      request.serverAuth = {
        id: String(verified.payload.sub),
        tenantId: String(verified.payload.tenantId),
        email: String(verified.payload.email ?? ''),
      };
    });
    registerAlertRoutes(app, mockPool, engine, dispatchOpts);
    const wsGateway = registerAlertsWebSocketGateway(app, mockPool, alertBus);
    await app.listen({ port: 0, host: '127.0.0.1' });
    const addr = app.server.address();
    if (!addr || typeof addr === 'string') throw new Error('Expected API port');
    const baseUrl = `http://127.0.0.1:${addr.port}`;
    const wsBaseUrl = `ws://127.0.0.1:${addr.port}`;

    const opToken = await signAccessToken({ id: operatorId, tenantId, email: 'op@test.local' });
    const roToken = await signAccessToken({ id: readonlyId, tenantId, email: 'ro@test.local' });

    try {
      // 1. Default rules check (all 9 required default rules created)
      const rulesRes = await fetch(`${baseUrl}/alerts/rules`, {
        headers: { Authorization: `Bearer ${opToken}` },
      });
      expect(rulesRes.status).toBe(200);
      const rulesList = (await rulesRes.json()) as Array<{ metric_key: string; name: string }>;
      expect(rulesList.map((r) => r.metric_key)).toEqual(
        expect.arrayContaining(DEFAULT_ALERT_RULES.map((r) => r.metricKey)),
      );

      // 2. Connect /ws/alerts for live alert toasts
      const wsEvents: AlertWsEvent[] = [];
      const ws = new WebSocket(`${wsBaseUrl}/ws/alerts`, {
        headers: { Authorization: `Bearer ${opToken}` },
      });
      await new Promise<void>((resolve, reject) => {
        ws.on('open', () => resolve());
        ws.on('error', reject);
      });
      ws.on('message', (raw) => {
        const parsed = JSON.parse(raw.toString('utf8')) as AlertWsEvent & { type: string };
        if (parsed.type.startsWith('alert_')) wsEvents.push(parsed);
      });

      // 3. Create encrypted Webhook, Slack, Email channels & verify ciphertext in DB + Test button
      const whRes = await fetch(`${baseUrl}/alerts/channels`, {
        method: 'POST',
        headers: { Authorization: `Bearer ${opToken}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({
          name: 'Ops Webhook',
          config: { type: 'webhook', url: webhookUrl, secret: 'super-hmac-secret' },
        }),
      });
      expect(whRes.status).toBe(201);
      const whChannel = (await whRes.json()) as { id: string; encrypted_secret?: string };
      expect(whChannel.encrypted_secret).toBeUndefined();
      // Raw DB row contains encrypted secret (not plaintext)
      const storedRaw = channels.get(whChannel.id)!;
      expect(String(storedRaw.encrypted_secret)).not.toContain(webhookUrl);
      expect(String(storedRaw.encrypted_data_key)).toContain('vault:v1:');

      // Test channel triggers retry on 500 -> succeeds on attempt 2!
      const whTestRes = await fetch(`${baseUrl}/alerts/channels/${whChannel.id}/test`, {
        method: 'POST',
        headers: { Authorization: `Bearer ${opToken}` },
      });
      expect(whTestRes.status).toBe(200);
      const whTestJson = (await whTestRes.json()) as { status: string; attempts: number };
      expect(whTestJson).toMatchObject({ status: 'delivered', attempts: 2 });
      expect(receivedWebhooks[0]?.headers['x-serverhub-signature-256']).toMatch(/^sha256=/);

      // Email & Slack channels work & never leak credentials
      const slackCreate = await fetch(`${baseUrl}/alerts/channels`, {
        method: 'POST',
        headers: { Authorization: `Bearer ${opToken}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({
          name: 'Ops Slack',
          config: { type: 'slack', webhookUrl: 'https://hooks.slack.test/services/T/B/X' },
        }),
      });
      const slackId = ((await slackCreate.json()) as { id: string }).id;
      await fetch(`${baseUrl}/alerts/channels/${slackId}/test`, {
        method: 'POST',
        headers: { Authorization: `Bearer ${opToken}` },
      });
      expect(slackCalls).toHaveLength(1);

      const emailCreate = await fetch(`${baseUrl}/alerts/channels`, {
        method: 'POST',
        headers: { Authorization: `Bearer ${opToken}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({
          name: 'OnCall Email',
          config: {
            type: 'email',
            host: 'smtp.test.local',
            port: 587,
            from: 'alerts@serverhub.local',
            to: ['oncall@serverhub.local'],
            user: 'smtpuser',
            pass: 'smtppass',
          },
        }),
      });
      const emailId = ((await emailCreate.json()) as { id: string }).id;
      await fetch(`${baseUrl}/alerts/channels/${emailId}/test`, {
        method: 'POST',
        headers: { Authorization: `Bearer ${opToken}` },
      });
      expect(smtpCalls).toHaveLength(1);

      // 4. Create Escalation Policy (delaySeconds: 0 so escalation is due immediately when unacknowledged)
      const escRes = await fetch(`${baseUrl}/alerts/escalations`, {
        method: 'POST',
        headers: { Authorization: `Bearer ${opToken}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({
          name: 'Immediate On-Call Escalation',
          steps: [{ delaySeconds: 0, channelIds: [whChannel.id] }],
        }),
      });
      expect(escRes.status).toBe(201);

      // 5. Force high CPU (96.5%) -> fires alert, notifies webhook, streams /ws/alerts
      const evalHigh = await fetch(`${baseUrl}/servers/${serverId}/alerts/evaluate`, {
        method: 'POST',
        headers: { Authorization: `Bearer ${opToken}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({ metrics: { cpu_percent: 96.5 } }),
      });
      expect(evalHigh.status).toBe(200);
      const { firedIds } = (await evalHigh.json()) as { firedIds: string[] };
      expect(firedIds).toHaveLength(1);
      const alertId = firedIds[0]!;

      await new Promise((r) => setTimeout(r, 40));
      expect(wsEvents.some((e) => e.type === 'alert_fired' && e.alert.id === alertId)).toBe(true);
      expect(
        receivedWebhooks.some((w) => w.body.eventType === 'fired' && w.body.alertId === alertId),
      ).toBe(true);

      // 6. Leave unacknowledged -> run escalations -> escalates & notifies webhook again
      const escRun = await fetch(`${baseUrl}/alerts/escalations/run`, {
        method: 'POST',
        headers: { Authorization: `Bearer ${opToken}` },
      });
      expect(escRun.status).toBe(200);
      expect((await escRun.json()).escalatedCount).toBe(1);
      await new Promise((r) => setTimeout(r, 40));
      expect(wsEvents.some((e) => e.type === 'alert_escalated' && e.alert.id === alertId)).toBe(
        true,
      );
      expect(
        receivedWebhooks.some(
          (w) => w.body.eventType === 'escalated' && w.body.alertId === alertId,
        ),
      ).toBe(true);

      // 7. Acknowledge alert -> state becomes 'acknowledged', clears escalation schedule
      const ackRes = await fetch(`${baseUrl}/alerts/${alertId}/acknowledge`, {
        method: 'POST',
        headers: { Authorization: `Bearer ${opToken}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({ note: 'Investigating runaway worker' }),
      });
      expect(ackRes.status).toBe(200);
      expect((await ackRes.json()).state).toBe('acknowledged');

      // 8. CPU recovers (22.0%) -> transitions to resolved + full timeline history recorded
      await fetch(`${baseUrl}/servers/${serverId}/alerts/evaluate`, {
        method: 'POST',
        headers: { Authorization: `Bearer ${opToken}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({ metrics: { cpu_percent: 22.0 } }),
      });

      const detailRes = await fetch(`${baseUrl}/alerts/${alertId}`, {
        headers: { Authorization: `Bearer ${opToken}` },
      });
      const detail = (await detailRes.json()) as {
        alert: { state: string };
        history: Array<{ event_type: string }>;
      };
      expect(detail.alert.state).toBe('resolved');
      expect(detail.history.map((h) => h.event_type)).toEqual([
        'fired',
        'escalated',
        'acknowledged',
        'resolved',
      ]);

      // Delivery log recorded test, fired, escalated deliveries
      const delivRes = await fetch(`${baseUrl}/alerts/deliveries`, {
        headers: { Authorization: `Bearer ${opToken}` },
      });
      expect((await delivRes.json()).length).toBeGreaterThanOrEqual(4);

      // 9. RBAC: Read-only user can list alerts (200), denied 403 on mutations
      const roAlerts = await fetch(`${baseUrl}/alerts`, {
        headers: { Authorization: `Bearer ${roToken}` },
      });
      expect(roAlerts.status).toBe(200);

      const roAck = await fetch(`${baseUrl}/alerts/${alertId}/acknowledge`, {
        method: 'POST',
        headers: { Authorization: `Bearer ${roToken}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({}),
      });
      expect(roAck.status).toBe(403);

      ws.close();
    } finally {
      await wsGateway.close();
      await app.close();
      await new Promise<void>((resolve) => webhookServer.close(() => resolve()));
    }
  });
});
