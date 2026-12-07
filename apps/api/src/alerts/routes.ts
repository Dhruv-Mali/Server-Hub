import crypto from 'node:crypto';
import type { FastifyInstance } from 'fastify';
import type { Pool } from 'pg';
import { z } from 'zod';
import { appendAuditLog } from '../audit/writer.js';
import { permissionsGuard, serverAccessGuard } from '../rbac/guard.js';
import {
  buildPublicChannelConfig,
  deliverToChannel,
  type ChannelDispatcherOptions,
  type ChannelSecretConfig,
  type EncryptedChannelRow,
} from './channels.js';
import type { AlertEngine, MetricKey } from './engine.js';

const metricKeyEnum = z.enum([
  'cpu_percent',
  'ram_percent',
  'disk_percent',
  'server_offline',
  'network_bytes_per_sec',
  'failed_ssh_logins',
  'service_failed',
  'security_vulnerability',
  'critical_updates',
]);

const severityEnum = z.enum(['Critical', 'High', 'Medium', 'Low', 'Informational']);

const channelConfigSchema = z.discriminatedUnion('type', [
  z.object({
    type: z.literal('email'),
    host: z.string().min(1),
    port: z.coerce.number().int().min(1).max(65535),
    secure: z.boolean().optional(),
    user: z.string().optional(),
    pass: z.string().optional(),
    from: z.string().email(),
    to: z.array(z.string().email()).min(1),
  }),
  z.object({
    type: z.literal('telegram'),
    botToken: z.string().min(5),
    chatId: z.string().min(1),
  }),
  z.object({
    type: z.literal('slack'),
    webhookUrl: z.string().url(),
    channel: z.string().optional(),
  }),
  z.object({
    type: z.literal('whatsapp'),
    accessToken: z.string().min(5),
    phoneNumberId: z.string().min(1),
    recipient: z.string().min(3),
    apiUrl: z.string().url().optional(),
  }),
  z.object({
    type: z.literal('webhook'),
    url: z.string().url(),
    secret: z.string().optional(),
    headers: z.record(z.string(), z.string()).optional(),
  }),
]);

export function registerAlertRoutes(
  app: FastifyInstance,
  pool: Pool,
  engine: AlertEngine,
  dispatchOptions: ChannelDispatcherOptions = {},
) {
  // List alerts & summary counts
  app.get(
    '/alerts',
    { preHandler: permissionsGuard(pool, 'servers.read') },
    async (request, reply) => {
      const user = request.serverAuth!;
      const query = z
        .object({
          state: z.enum(['firing', 'acknowledged', 'resolved', 'all']).default('all'),
          severity: severityEnum.optional(),
          serverId: z.string().uuid().optional(),
        })
        .parse(request.query);

      const rows = await pool.query(
        `SELECT a.id, a.rule_id, a.server_id, s.name AS server_name, s.hostname,
                a.metric_key, a.severity, a.state, a.title, a.message,
                a.current_value, a.threshold, a.fired_at, a.acknowledged_at,
                a.acknowledged_by, a.ack_note, a.resolved_at,
                a.escalation_step, a.next_escalation_at, a.last_evaluated_at
         FROM alerts a
         LEFT JOIN servers s ON s.id = a.server_id AND s.tenant_id = a.tenant_id
         WHERE a.tenant_id = $1
           AND ($2 = 'all' OR a.state = $2)
           AND ($3::text IS NULL OR a.severity = $3)
           AND ($4::uuid IS NULL OR a.server_id = $4)
         ORDER BY CASE a.state WHEN 'firing' THEN 1 WHEN 'acknowledged' THEN 2 ELSE 3 END,
                  a.fired_at DESC
         LIMIT 250`,
        [user.tenantId, query.state, query.severity ?? null, query.serverId ?? null],
      );

      const items = rows.rows as Array<{ state: string; severity: string }>;
      return reply.send({
        counts: {
          firing: items.filter((i) => i.state === 'firing').length,
          acknowledged: items.filter((i) => i.state === 'acknowledged').length,
          resolved: items.filter((i) => i.state === 'resolved').length,
          total: items.length,
        },
        alerts: rows.rows,
      });
    },
  );

  // Alert details + timeline history
  app.get(
    '/alerts/:id',
    { preHandler: permissionsGuard(pool, 'servers.read') },
    async (request, reply) => {
      const user = request.serverAuth!;
      const params = z.object({ id: z.string().uuid() }).parse(request.params);

      const alertRes = await pool.query(
        `SELECT a.*, s.name AS server_name, s.hostname
         FROM alerts a
         LEFT JOIN servers s ON s.id = a.server_id AND s.tenant_id = a.tenant_id
         WHERE a.tenant_id = $1 AND a.id = $2
         LIMIT 1`,
        [user.tenantId, params.id],
      );
      if (!alertRes.rows[0]) return reply.status(404).send({ error: 'Alert not found' });

      const historyRes = await pool.query(
        `SELECT id, event_type, actor_id, details, created_at
         FROM alert_history
         WHERE tenant_id = $1 AND alert_id = $2
         ORDER BY created_at ASC`,
        [user.tenantId, params.id],
      );

      return reply.send({ alert: alertRes.rows[0], history: historyRes.rows });
    },
  );

  // Acknowledge / resolve alerts
  app.post(
    '/alerts/:id/acknowledge',
    { preHandler: permissionsGuard(pool, 'alerts.manage') },
    async (request, reply) => {
      const user = request.serverAuth!;
      const params = z.object({ id: z.string().uuid() }).parse(request.params);
      const body = z.object({ note: z.string().max(500).optional() }).parse(request.body ?? {});

      const updated = await engine.acknowledgeAlert(user.tenantId, params.id, user.id, body.note);
      if (!updated) return reply.status(404).send({ error: 'Active alert not found' });
      return reply.send(updated);
    },
  );

  app.post(
    '/alerts/:id/resolve',
    { preHandler: permissionsGuard(pool, 'alerts.manage') },
    async (request, reply) => {
      const user = request.serverAuth!;
      const params = z.object({ id: z.string().uuid() }).parse(request.params);
      const updated = await engine.resolveAlert(user.tenantId, params.id, user.id);
      if (!updated) return reply.status(404).send({ error: 'Unresolved alert not found' });
      return reply.send(updated);
    },
  );

  // Trigger manual threshold evaluation for a server or due escalations
  app.post(
    '/servers/:id/alerts/evaluate',
    { preHandler: [permissionsGuard(pool, 'alerts.manage'), serverAccessGuard(pool)] },
    async (request, reply) => {
      const user = request.serverAuth!;
      const params = z.object({ id: z.string().uuid() }).parse(request.params);
      const body = z
        .object({ metrics: z.record(z.string(), z.coerce.number()).default({}) })
        .parse(request.body ?? {});

      const res = await engine.evaluateMetrics(
        user.tenantId,
        params.id,
        body.metrics as Partial<Record<MetricKey, number>>,
      );
      return reply.send(res);
    },
  );

  app.post(
    '/alerts/escalations/run',
    { preHandler: permissionsGuard(pool, 'alerts.manage') },
    async (_request, reply) => {
      const escalatedCount = await engine.processDueEscalations();
      return reply.send({ escalatedCount });
    },
  );

  // Alert Rules CRUD (includes seeding the 9 defaults)
  app.get(
    '/alerts/rules',
    { preHandler: permissionsGuard(pool, 'servers.read') },
    async (request, reply) => {
      const user = request.serverAuth!;
      await engine.ensureDefaultRules(user.tenantId);
      const rows = await pool.query(
        `SELECT r.id, r.name, r.metric_key, r.operator, r.threshold, r.severity,
                r.enabled, r.is_default, r.server_id, s.name AS server_name,
                r.channel_ids, r.escalation_policy_id, r.cooldown_seconds, r.created_at
         FROM alert_rules r
         LEFT JOIN servers s ON s.id = r.server_id AND s.tenant_id = r.tenant_id
         WHERE r.tenant_id = $1
         ORDER BY r.is_default DESC, r.name ASC`,
        [user.tenantId],
      );
      return reply.send(rows.rows);
    },
  );

  app.post(
    '/alerts/rules',
    { preHandler: permissionsGuard(pool, 'alerts.manage') },
    async (request, reply) => {
      const user = request.serverAuth!;
      const body = z
        .object({
          name: z.string().min(1).max(120),
          metricKey: metricKeyEnum,
          operator: z.enum(['gt', 'gte', 'lt', 'lte', 'eq']).default('gt'),
          threshold: z.coerce.number(),
          severity: severityEnum.default('High'),
          enabled: z.boolean().default(true),
          serverId: z.string().uuid().nullable().optional(),
          channelIds: z.array(z.string().uuid()).default([]),
          escalationPolicyId: z.string().uuid().nullable().optional(),
          cooldownSeconds: z.coerce.number().int().min(0).max(86400).default(300),
        })
        .parse(request.body);

      const id = crypto.randomUUID();
      const inserted = await pool.query(
        `INSERT INTO alert_rules
         (id, tenant_id, name, metric_key, operator, threshold, severity, enabled, is_default, server_id, channel_ids, escalation_policy_id, cooldown_seconds)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, false, $9, $10::uuid[], $11, $12)
         RETURNING *`,
        [
          id,
          user.tenantId,
          body.name,
          body.metricKey,
          body.operator,
          body.threshold,
          body.severity,
          body.enabled,
          body.serverId ?? null,
          body.channelIds,
          body.escalationPolicyId ?? null,
          body.cooldownSeconds,
        ],
      );

      await appendAuditLog(pool, {
        tenantId: user.tenantId,
        actorId: user.id,
        action: 'alert.rule.create',
        resourceType: 'alert_rule',
        resourceId: id,
        metadata: {
          name: body.name,
          metricKey: body.metricKey,
          threshold: body.threshold,
          status: 201,
        },
      }).catch(() => undefined);

      return reply.status(201).send(inserted.rows[0]);
    },
  );

  app.patch(
    '/alerts/rules/:id',
    { preHandler: permissionsGuard(pool, 'alerts.manage') },
    async (request, reply) => {
      const user = request.serverAuth!;
      const params = z.object({ id: z.string().uuid() }).parse(request.params);
      const body = z
        .object({
          name: z.string().min(1).max(120).optional(),
          operator: z.enum(['gt', 'gte', 'lt', 'lte', 'eq']).optional(),
          threshold: z.coerce.number().optional(),
          severity: severityEnum.optional(),
          enabled: z.boolean().optional(),
          channelIds: z.array(z.string().uuid()).optional(),
          escalationPolicyId: z.string().uuid().nullable().optional(),
        })
        .parse(request.body ?? {});

      const updated = await pool.query(
        `UPDATE alert_rules
         SET name = COALESCE($3, name),
             operator = COALESCE($4, operator),
             threshold = COALESCE($5, threshold),
             severity = COALESCE($6, severity),
             enabled = COALESCE($7, enabled),
             channel_ids = COALESCE($8::uuid[], channel_ids),
             escalation_policy_id = CASE WHEN $9::boolean THEN $10 ELSE escalation_policy_id END,
             updated_at = now()
         WHERE tenant_id = $1 AND id = $2
         RETURNING *`,
        [
          user.tenantId,
          params.id,
          body.name ?? null,
          body.operator ?? null,
          body.threshold ?? null,
          body.severity ?? null,
          body.enabled ?? null,
          body.channelIds ?? null,
          body.escalationPolicyId !== undefined,
          body.escalationPolicyId ?? null,
        ],
      );
      if (!updated.rows[0]) return reply.status(404).send({ error: 'Rule not found' });
      return reply.send(updated.rows[0]);
    },
  );

  app.delete(
    '/alerts/rules/:id',
    { preHandler: permissionsGuard(pool, 'alerts.manage') },
    async (request, reply) => {
      const user = request.serverAuth!;
      const params = z.object({ id: z.string().uuid() }).parse(request.params);
      await pool.query(
        `DELETE FROM alert_rules WHERE tenant_id = $1 AND id = $2 AND is_default = false`,
        [user.tenantId, params.id],
      );
      return reply.send({ ok: true });
    },
  );

  // Encrypted Notification Channels CRUD + Test delivery
  app.get(
    '/alerts/channels',
    { preHandler: permissionsGuard(pool, 'servers.read') },
    async (request, reply) => {
      const user = request.serverAuth!;
      const rows = await pool.query(
        `SELECT id, name, type, enabled, public_config, created_at, updated_at
         FROM notification_channels
         WHERE tenant_id = $1
         ORDER BY created_at DESC`,
        [user.tenantId],
      );
      return reply.send(rows.rows);
    },
  );

  app.post(
    '/alerts/channels',
    { preHandler: permissionsGuard(pool, 'alerts.manage') },
    async (request, reply) => {
      const user = request.serverAuth!;
      const body = z
        .object({
          name: z.string().min(1).max(120),
          enabled: z.boolean().default(true),
          config: channelConfigSchema,
        })
        .parse(request.body);

      const channelId = crypto.randomUUID();
      const secretConfig = body.config as ChannelSecretConfig;
      const encrypted = await engine.encryption.encryptSecret(
        user.tenantId,
        channelId,
        secretConfig,
      );
      const publicConfig = buildPublicChannelConfig(secretConfig);

      const inserted = await pool.query(
        `INSERT INTO notification_channels
         (id, tenant_id, name, type, enabled, public_config, encrypted_secret, encrypted_data_key, data_key_nonce, aad_context, key_version)
         VALUES ($1, $2, $3, $4, $5, $6::jsonb, $7, $8, $9, $10, $11)
         RETURNING id, name, type, enabled, public_config, created_at, updated_at`,
        [
          channelId,
          user.tenantId,
          body.name,
          secretConfig.type,
          body.enabled,
          JSON.stringify(publicConfig),
          encrypted.encryptedSecret,
          encrypted.wrappedDataKey,
          encrypted.aesNonce,
          encrypted.aadContext,
          encrypted.keyVersion,
        ],
      );

      await appendAuditLog(pool, {
        tenantId: user.tenantId,
        actorId: user.id,
        action: 'alert.channel.create',
        resourceType: 'notification_channel',
        resourceId: channelId,
        metadata: { name: body.name, type: secretConfig.type, status: 201 },
      }).catch(() => undefined);

      return reply.status(201).send(inserted.rows[0]);
    },
  );

  app.patch(
    '/alerts/channels/:id',
    { preHandler: permissionsGuard(pool, 'alerts.manage') },
    async (request, reply) => {
      const user = request.serverAuth!;
      const params = z.object({ id: z.string().uuid() }).parse(request.params);
      const body = z
        .object({
          name: z.string().min(1).max(120).optional(),
          enabled: z.boolean().optional(),
          config: channelConfigSchema.optional(),
        })
        .parse(request.body ?? {});

      if (body.config) {
        const secretConfig = body.config as ChannelSecretConfig;
        const encrypted = await engine.encryption.encryptSecret(
          user.tenantId,
          params.id,
          secretConfig,
        );
        const publicConfig = buildPublicChannelConfig(secretConfig);
        const updated = await pool.query(
          `UPDATE notification_channels
           SET name = COALESCE($3, name),
               enabled = COALESCE($4, enabled),
               type = $5,
               public_config = $6::jsonb,
               encrypted_secret = $7,
               encrypted_data_key = $8,
               data_key_nonce = $9,
               aad_context = $10,
               key_version = $11,
               updated_at = now()
           WHERE tenant_id = $1 AND id = $2
           RETURNING id, name, type, enabled, public_config, created_at, updated_at`,
          [
            user.tenantId,
            params.id,
            body.name ?? null,
            body.enabled ?? null,
            secretConfig.type,
            JSON.stringify(publicConfig),
            encrypted.encryptedSecret,
            encrypted.wrappedDataKey,
            encrypted.aesNonce,
            encrypted.aadContext,
            encrypted.keyVersion,
          ],
        );
        if (!updated.rows[0]) return reply.status(404).send({ error: 'Channel not found' });
        return reply.send(updated.rows[0]);
      }

      const updated = await pool.query(
        `UPDATE notification_channels
         SET name = COALESCE($3, name),
             enabled = COALESCE($4, enabled),
             updated_at = now()
         WHERE tenant_id = $1 AND id = $2
         RETURNING id, name, type, enabled, public_config, created_at, updated_at`,
        [user.tenantId, params.id, body.name ?? null, body.enabled ?? null],
      );
      if (!updated.rows[0]) return reply.status(404).send({ error: 'Channel not found' });
      return reply.send(updated.rows[0]);
    },
  );

  app.delete(
    '/alerts/channels/:id',
    { preHandler: permissionsGuard(pool, 'alerts.manage') },
    async (request, reply) => {
      const user = request.serverAuth!;
      const params = z.object({ id: z.string().uuid() }).parse(request.params);
      await pool.query(`DELETE FROM notification_channels WHERE tenant_id = $1 AND id = $2`, [
        user.tenantId,
        params.id,
      ]);
      return reply.send({ ok: true });
    },
  );

  app.post(
    '/alerts/channels/:id/test',
    { preHandler: permissionsGuard(pool, 'alerts.manage') },
    async (request, reply) => {
      const user = request.serverAuth!;
      const params = z.object({ id: z.string().uuid() }).parse(request.params);
      const rowRes = await pool.query(
        `SELECT * FROM notification_channels WHERE tenant_id = $1 AND id = $2 LIMIT 1`,
        [user.tenantId, params.id],
      );
      const channel = rowRes.rows[0] as EncryptedChannelRow | undefined;
      if (!channel) return reply.status(404).send({ error: 'Channel not found' });

      const result = await deliverToChannel(
        pool,
        engine.encryption,
        channel,
        {
          eventType: 'test',
          alertId: null,
          tenantId: user.tenantId,
          serverId: null,
          serverName: 'ServerHub Control Plane',
          severity: 'Informational',
          state: 'firing',
          title: `Test notification (${channel.name})`,
          message: 'This is a test alert verification message from ServerHub.',
          timestamp: new Date().toISOString(),
        },
        dispatchOptions,
      );

      return reply.status(result.status === 'delivered' ? 200 : 502).send(result);
    },
  );

  // Escalation Policies CRUD
  app.get(
    '/alerts/escalations',
    { preHandler: permissionsGuard(pool, 'servers.read') },
    async (request, reply) => {
      const user = request.serverAuth!;
      const rows = await pool.query(
        `SELECT id, name, enabled, steps, created_at, updated_at
         FROM escalation_policies
         WHERE tenant_id = $1
         ORDER BY created_at DESC`,
        [user.tenantId],
      );
      return reply.send(rows.rows);
    },
  );

  app.post(
    '/alerts/escalations',
    { preHandler: permissionsGuard(pool, 'alerts.manage') },
    async (request, reply) => {
      const user = request.serverAuth!;
      const body = z
        .object({
          name: z.string().min(1).max(120),
          enabled: z.boolean().default(true),
          steps: z
            .array(
              z.object({
                delaySeconds: z.coerce.number().min(0).max(86400),
                channelIds: z.array(z.string().uuid()).default([]),
                repeatIntervalSeconds: z.coerce.number().min(1).max(86400).optional(),
              }),
            )
            .min(1),
        })
        .parse(request.body);

      const id = crypto.randomUUID();
      const inserted = await pool.query(
        `INSERT INTO escalation_policies (id, tenant_id, name, enabled, steps)
         VALUES ($1, $2, $3, $4, $5::jsonb)
         RETURNING *`,
        [id, user.tenantId, body.name, body.enabled, JSON.stringify(body.steps)],
      );
      return reply.status(201).send(inserted.rows[0]);
    },
  );

  app.delete(
    '/alerts/escalations/:id',
    { preHandler: permissionsGuard(pool, 'alerts.manage') },
    async (request, reply) => {
      const user = request.serverAuth!;
      const params = z.object({ id: z.string().uuid() }).parse(request.params);
      await pool.query(`DELETE FROM escalation_policies WHERE tenant_id = $1 AND id = $2`, [
        user.tenantId,
        params.id,
      ]);
      return reply.send({ ok: true });
    },
  );

  // Delivery Log
  app.get(
    '/alerts/deliveries',
    { preHandler: permissionsGuard(pool, 'servers.read') },
    async (request, reply) => {
      const user = request.serverAuth!;
      const rows = await pool.query(
        `SELECT id, alert_id, channel_id, channel_type, channel_name, event_type,
                status, attempts, max_attempts, last_error, response_status, created_at, delivered_at
         FROM notification_deliveries
         WHERE tenant_id = $1
         ORDER BY created_at DESC
         LIMIT 200`,
        [user.tenantId],
      );
      return reply.send(rows.rows);
    },
  );
}
