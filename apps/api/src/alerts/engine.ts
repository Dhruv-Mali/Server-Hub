import crypto from 'node:crypto';
import type { Redis } from 'ioredis';
import type { Pool } from 'pg';
import { appendAuditLog } from '../audit/writer.js';
import type { AnalyzedSecurityScan } from '../security/scanner.js';
import {
  ChannelEncryptionService,
  deliverToChannel,
  type ChannelDispatcherOptions,
  type EncryptedChannelRow,
} from './channels.js';
import type { AlertStreamBus } from './ws.js';

export type MetricKey =
  | 'cpu_percent'
  | 'ram_percent'
  | 'disk_percent'
  | 'server_offline'
  | 'network_bytes_per_sec'
  | 'failed_ssh_logins'
  | 'service_failed'
  | 'security_vulnerability'
  | 'critical_updates';

export type RuleOperator = 'gt' | 'gte' | 'lt' | 'lte' | 'eq';
export type AlertState = 'firing' | 'acknowledged' | 'resolved';
export type AlertSeverity = 'Critical' | 'High' | 'Medium' | 'Low' | 'Informational';

export interface EscalationStepConfig {
  delaySeconds: number;
  channelIds: string[];
  repeatIntervalSeconds?: number;
}

export interface DefaultRuleTemplate {
  name: string;
  metricKey: MetricKey;
  operator: RuleOperator;
  threshold: number;
  severity: AlertSeverity;
}

export const DEFAULT_ALERT_RULES: readonly DefaultRuleTemplate[] = [
  {
    name: 'CPU Usage > 90%',
    metricKey: 'cpu_percent',
    operator: 'gt',
    threshold: 90,
    severity: 'High',
  },
  {
    name: 'RAM Usage > 90%',
    metricKey: 'ram_percent',
    operator: 'gt',
    threshold: 90,
    severity: 'High',
  },
  {
    name: 'Disk Usage > 85%',
    metricKey: 'disk_percent',
    operator: 'gt',
    threshold: 85,
    severity: 'High',
  },
  {
    name: 'Server Offline',
    metricKey: 'server_offline',
    operator: 'eq',
    threshold: 1,
    severity: 'Critical',
  },
  {
    name: 'High Network Traffic (> 100 MB/s)',
    metricKey: 'network_bytes_per_sec',
    operator: 'gt',
    threshold: 104_857_600,
    severity: 'Medium',
  },
  {
    name: 'Failed SSH Logins Burst',
    metricKey: 'failed_ssh_logins',
    operator: 'gte',
    threshold: 5,
    severity: 'High',
  },
  {
    name: 'Systemd Service Failure',
    metricKey: 'service_failed',
    operator: 'gte',
    threshold: 1,
    severity: 'High',
  },
  {
    name: 'Security Vulnerabilities Detected',
    metricKey: 'security_vulnerability',
    operator: 'gte',
    threshold: 1,
    severity: 'Critical',
  },
  {
    name: 'Pending Critical Updates',
    metricKey: 'critical_updates',
    operator: 'gte',
    threshold: 1,
    severity: 'High',
  },
];

interface AlertRuleRow {
  id: string;
  tenant_id: string;
  name: string;
  metric_key: MetricKey;
  operator: RuleOperator;
  threshold: string | number;
  severity: AlertSeverity;
  enabled: boolean;
  is_default: boolean;
  server_id: string | null;
  channel_ids: string[] | null;
  escalation_policy_id: string | null;
  cooldown_seconds: number;
}

interface AlertRow {
  id: string;
  tenant_id: string;
  rule_id: string | null;
  server_id: string | null;
  metric_key: MetricKey;
  fingerprint: string;
  severity: AlertSeverity;
  state: AlertState;
  title: string;
  message: string;
  current_value: string | number | null;
  threshold: string | number | null;
  fired_at: string;
  escalation_step: number;
  next_escalation_at: string | null;
}

export function compareRuleCondition(
  value: number,
  operator: RuleOperator,
  threshold: number,
): boolean {
  switch (operator) {
    case 'gt':
      return value > threshold;
    case 'gte':
      return value >= threshold;
    case 'lt':
      return value < threshold;
    case 'lte':
      return value <= threshold;
    case 'eq':
      return value === threshold;
  }
}

export class AlertEngine {
  private readonly seededTenants = new Set<string>();

  constructor(
    private readonly pool: Pool,
    readonly encryption: ChannelEncryptionService,
    readonly bus: AlertStreamBus,
    private readonly redis?: Pick<Redis, 'publish'> | null,
    private readonly dispatchOptions: ChannelDispatcherOptions = {},
  ) {}

  async ensureDefaultRules(tenantId: string): Promise<void> {
    if (this.seededTenants.has(tenantId)) return;
    const existing = await this.pool.query(
      `SELECT metric_key FROM alert_rules WHERE tenant_id = $1 AND is_default = true`,
      [tenantId],
    );
    const have = new Set(existing.rows.map((r) => String(r.metric_key)));
    for (const def of DEFAULT_ALERT_RULES) {
      if (have.has(def.metricKey)) continue;
      await this.pool.query(
        `INSERT INTO alert_rules
         (id, tenant_id, name, metric_key, operator, threshold, severity, enabled, is_default)
         VALUES ($1, $2, $3, $4, $5, $6, $7, true, true)`,
        [
          crypto.randomUUID(),
          tenantId,
          def.name,
          def.metricKey,
          def.operator,
          def.threshold,
          def.severity,
        ],
      );
    }
    this.seededTenants.add(tenantId);
  }

  private async resolveTargetChannels(
    tenantId: string,
    explicitIds: string[] | null | undefined,
  ): Promise<EncryptedChannelRow[]> {
    const rows = await this.pool.query(
      `SELECT id, tenant_id, name, type, enabled, public_config, encrypted_secret,
              encrypted_data_key, data_key_nonce, aad_context, key_version
       FROM notification_channels
       WHERE tenant_id = $1 AND enabled = true`,
      [tenantId],
    );
    const all = rows.rows as EncryptedChannelRow[];
    if (explicitIds && explicitIds.length > 0) {
      const set = new Set(explicitIds);
      return all.filter((c) => set.has(c.id));
    }
    return all;
  }

  private async resolvePolicySteps(
    tenantId: string,
    policyId: string | null,
  ): Promise<EscalationStepConfig[]> {
    if (policyId) {
      const res = await this.pool.query(
        `SELECT steps, enabled FROM escalation_policies WHERE tenant_id = $1 AND id = $2 LIMIT 1`,
        [tenantId, policyId],
      );
      const row = res.rows[0] as { steps?: EscalationStepConfig[]; enabled?: boolean } | undefined;
      if (row?.enabled && Array.isArray(row.steps)) return row.steps;
      return [];
    }
    const def = await this.pool.query(
      `SELECT steps FROM escalation_policies WHERE tenant_id = $1 AND enabled = true ORDER BY created_at ASC LIMIT 1`,
      [tenantId],
    );
    const steps = def.rows[0]?.steps;
    return Array.isArray(steps) ? (steps as EscalationStepConfig[]) : [];
  }

  private async publishAlertEvent(
    type: 'alert_fired' | 'alert_acknowledged' | 'alert_escalated' | 'alert_resolved',
    tenantId: string,
    alert: {
      id: string;
      server_id: string | null;
      server_name?: string;
      metric_key: string;
      severity: string;
      state: AlertState;
      title: string;
      message: string;
      current_value: number | null;
      threshold: number | null;
      escalation_step?: number;
      fired_at?: string;
    },
  ) {
    const payload = {
      type,
      tenantId,
      alert,
      timestamp: new Date().toISOString(),
    };
    this.bus.publish(payload);
    if (this.redis) {
      await this.redis
        .publish(`alerts:${tenantId}`, JSON.stringify(payload))
        .catch(() => undefined);
    }
  }

  async evaluateMetrics(
    tenantId: string,
    serverId: string,
    metrics: Partial<Record<MetricKey, number>>,
    serverName?: string,
  ): Promise<{ firedIds: string[]; resolvedIds: string[] }> {
    await this.ensureDefaultRules(tenantId);

    const srvName =
      serverName ??
      (
        await this.pool.query(
          `SELECT name, hostname FROM servers WHERE tenant_id = $1 AND id = $2`,
          [tenantId, serverId],
        )
      ).rows[0]?.name ??
      serverId;

    const rulesRes = await this.pool.query(
      `SELECT id, tenant_id, name, metric_key, operator, threshold, severity, enabled,
              is_default, server_id, channel_ids, escalation_policy_id, cooldown_seconds
       FROM alert_rules
       WHERE tenant_id = $1 AND enabled = true AND (server_id IS NULL OR server_id = $2)`,
      [tenantId, serverId],
    );

    const firedIds: string[] = [];
    const resolvedIds: string[] = [];

    for (const rule of rulesRes.rows as AlertRuleRow[]) {
      const val = metrics[rule.metric_key];
      if (val === undefined || val === null || !Number.isFinite(val)) continue;

      const threshold = Number(rule.threshold);
      const breached = compareRuleCondition(val, rule.operator, threshold);
      const fingerprint = `${rule.id}:${serverId}`;

      const activeRes = await this.pool.query(
        `SELECT id, tenant_id, rule_id, server_id, metric_key, fingerprint, severity, state,
                title, message, current_value, threshold, fired_at, escalation_step, next_escalation_at
         FROM alerts
         WHERE tenant_id = $1 AND fingerprint = $2 AND state IN ('firing', 'acknowledged')
         LIMIT 1`,
        [tenantId, fingerprint],
      );
      const active = activeRes.rows[0] as AlertRow | undefined;

      if (breached) {
        if (!active) {
          const alertId = crypto.randomUUID();
          const steps = await this.resolvePolicySteps(tenantId, rule.escalation_policy_id);
          const firstDelay = steps[0]?.delaySeconds;
          const nextEscAt =
            typeof firstDelay === 'number' && firstDelay >= 0
              ? new Date(Date.now() + firstDelay * 1000).toISOString()
              : null;
          const title = `${rule.name} on ${srvName}`;
          const message = `${rule.metric_key} observed ${val} (${rule.operator} ${threshold})`;

          await this.pool.query(
            `INSERT INTO alerts
             (id, tenant_id, rule_id, server_id, metric_key, fingerprint, severity, state, title, message, current_value, threshold, escalation_step, next_escalation_at)
             VALUES ($1, $2, $3, $4, $5, $6, $7, 'firing', $8, $9, $10, $11, 0, $12)`,
            [
              alertId,
              tenantId,
              rule.id,
              serverId,
              rule.metric_key,
              fingerprint,
              rule.severity,
              title,
              message,
              val,
              threshold,
              nextEscAt,
            ],
          );

          await this.pool.query(
            `INSERT INTO alert_history (id, tenant_id, alert_id, event_type, actor_id, details)
             VALUES ($1, $2, $3, 'fired', NULL, $4::jsonb)`,
            [
              crypto.randomUUID(),
              tenantId,
              alertId,
              JSON.stringify({ value: val, threshold, operator: rule.operator }),
            ],
          );

          await appendAuditLog(poolSafe(this.pool), {
            tenantId,
            actorId: null,
            action: 'alert.fired',
            resourceType: 'alert',
            resourceId: alertId,
            metadata: {
              serverId,
              ruleId: rule.id,
              severity: rule.severity,
              value: val,
              status: 200,
            },
          }).catch(() => undefined);

          await this.publishAlertEvent('alert_fired', tenantId, {
            id: alertId,
            server_id: serverId,
            server_name: String(srvName),
            metric_key: rule.metric_key,
            severity: rule.severity,
            state: 'firing',
            title,
            message,
            current_value: val,
            threshold,
            escalation_step: 0,
            fired_at: new Date().toISOString(),
          });

          const channels = await this.resolveTargetChannels(tenantId, rule.channel_ids);
          for (const ch of channels) {
            await deliverToChannel(
              this.pool,
              this.encryption,
              ch,
              {
                eventType: 'fired',
                alertId,
                tenantId,
                serverId,
                serverName: String(srvName),
                severity: rule.severity,
                state: 'firing',
                title,
                message,
                timestamp: new Date().toISOString(),
              },
              this.dispatchOptions,
            );
          }

          firedIds.push(alertId);
        } else {
          await this.pool.query(
            `UPDATE alerts SET current_value = $2, last_evaluated_at = now() WHERE id = $1`,
            [active.id, val],
          );
        }
      } else if (active) {
        await this.pool.query(
          `UPDATE alerts
           SET state = 'resolved', current_value = $2, resolved_at = now(),
               next_escalation_at = NULL, last_evaluated_at = now()
           WHERE id = $1`,
          [active.id, val],
        );

        await this.pool.query(
          `INSERT INTO alert_history (id, tenant_id, alert_id, event_type, actor_id, details)
           VALUES ($1, $2, $3, 'resolved', NULL, $4::jsonb)`,
          [crypto.randomUUID(), tenantId, active.id, JSON.stringify({ value: val, threshold })],
        );

        await appendAuditLog(this.pool, {
          tenantId,
          actorId: null,
          action: 'alert.resolved',
          resourceType: 'alert',
          resourceId: active.id,
          metadata: { serverId, value: val, status: 200 },
        }).catch(() => undefined);

        await this.publishAlertEvent('alert_resolved', tenantId, {
          id: active.id,
          server_id: serverId,
          server_name: String(srvName),
          metric_key: rule.metric_key,
          severity: active.severity,
          state: 'resolved',
          title: active.title,
          message: `Resolved: ${rule.metric_key} returned to ${val}`,
          current_value: val,
          threshold,
        });

        resolvedIds.push(active.id);
      }
    }

    return { firedIds, resolvedIds };
  }

  async evaluateAgentSample(
    tenantId: string,
    serverId: string,
    sample: {
      cpu: { usagePercent: number };
      memory: { usedPercent: number };
      mounts?: Array<{ usedPercent: number }>;
      network?: Array<{ rxBytesPerSec: number; txBytesPerSec: number }>;
      systemdServices?: Array<{ activeState: string }>;
    },
  ) {
    const maxDisk =
      sample.mounts && sample.mounts.length > 0
        ? Math.max(...sample.mounts.map((m) => m.usedPercent))
        : 0;
    const netBytesPerSec = (sample.network ?? []).reduce(
      (sum, n) => sum + (n.rxBytesPerSec || 0) + (n.txBytesPerSec || 0),
      0,
    );
    const failedServices = (sample.systemdServices ?? []).filter(
      (s) => s.activeState === 'failed',
    ).length;

    return this.evaluateMetrics(tenantId, serverId, {
      cpu_percent: Number(sample.cpu.usagePercent.toFixed(2)),
      ram_percent: Number(sample.memory.usedPercent.toFixed(2)),
      disk_percent: Number(maxDisk.toFixed(2)),
      network_bytes_per_sec: Math.round(netBytesPerSec),
      service_failed: failedServices,
      server_offline: 0,
    });
  }

  async evaluateSecurityScan(tenantId: string, serverId: string, analysis: AnalyzedSecurityScan) {
    return this.evaluateMetrics(tenantId, serverId, {
      failed_ssh_logins: analysis.summary.failedLoginsCount,
      security_vulnerability: analysis.findings.filter(
        (f) => f.severity === 'Critical' || f.category === 'vulnerability',
      ).length,
      critical_updates: analysis.summary.pendingSecurityUpdatesCount,
    });
  }

  async acknowledgeAlert(
    tenantId: string,
    alertId: string,
    actorId: string,
    note?: string,
  ): Promise<AlertRow | null> {
    const res = await this.pool.query(
      `UPDATE alerts
       SET state = 'acknowledged', acknowledged_at = now(), acknowledged_by = $3,
           ack_note = COALESCE($4, ack_note), next_escalation_at = NULL
       WHERE tenant_id = $1 AND id = $2 AND state IN ('firing', 'acknowledged')
       RETURNING *`,
      [tenantId, alertId, actorId, note ?? null],
    );
    const row = res.rows[0] as AlertRow | undefined;
    if (!row) return null;

    await this.pool.query(
      `INSERT INTO alert_history (id, tenant_id, alert_id, event_type, actor_id, details)
       VALUES ($1, $2, $3, 'acknowledged', $4, $5::jsonb)`,
      [crypto.randomUUID(), tenantId, alertId, actorId, JSON.stringify({ note: note ?? null })],
    );

    await appendAuditLog(this.pool, {
      tenantId,
      actorId,
      action: 'alert.acknowledged',
      resourceType: 'alert',
      resourceId: alertId,
      metadata: { note: note ?? null, status: 200 },
    }).catch(() => undefined);

    await this.publishAlertEvent('alert_acknowledged', tenantId, {
      id: row.id,
      server_id: row.server_id,
      metric_key: row.metric_key,
      severity: row.severity,
      state: 'acknowledged',
      title: row.title,
      message: note ? `Acknowledged: ${note}` : 'Alert acknowledged',
      current_value: row.current_value !== null ? Number(row.current_value) : null,
      threshold: row.threshold !== null ? Number(row.threshold) : null,
    });

    return row;
  }

  async resolveAlert(tenantId: string, alertId: string, actorId: string): Promise<AlertRow | null> {
    const res = await this.pool.query(
      `UPDATE alerts
       SET state = 'resolved', resolved_at = now(), next_escalation_at = NULL
       WHERE tenant_id = $1 AND id = $2 AND state <> 'resolved'
       RETURNING *`,
      [tenantId, alertId],
    );
    const row = res.rows[0] as AlertRow | undefined;
    if (!row) return null;

    await this.pool.query(
      `INSERT INTO alert_history (id, tenant_id, alert_id, event_type, actor_id, details)
       VALUES ($1, $2, $3, 'resolved', $4, '{}'::jsonb)`,
      [crypto.randomUUID(), tenantId, alertId, actorId],
    );

    await appendAuditLog(this.pool, {
      tenantId,
      actorId,
      action: 'alert.resolved',
      resourceType: 'alert',
      resourceId: alertId,
      metadata: { manual: true, status: 200 },
    }).catch(() => undefined);

    await this.publishAlertEvent('alert_resolved', tenantId, {
      id: row.id,
      server_id: row.server_id,
      metric_key: row.metric_key,
      severity: row.severity,
      state: 'resolved',
      title: row.title,
      message: 'Manually resolved',
      current_value: row.current_value !== null ? Number(row.current_value) : null,
      threshold: row.threshold !== null ? Number(row.threshold) : null,
    });

    return row;
  }

  async processDueEscalations(): Promise<number> {
    const due = await this.pool.query(
      `SELECT id, tenant_id, rule_id, server_id, metric_key, severity, state,
              title, message, current_value, threshold, escalation_step, next_escalation_at
       FROM alerts
       WHERE state = 'firing' AND next_escalation_at IS NOT NULL AND next_escalation_at <= now()
       LIMIT 50`,
    );

    let escalatedCount = 0;
    for (const alert of due.rows as AlertRow[]) {
      let policyId: string | null = null;
      if (alert.rule_id) {
        const ruleRow = await this.pool.query(
          `SELECT escalation_policy_id FROM alert_rules WHERE id = $1 LIMIT 1`,
          [alert.rule_id],
        );
        policyId = (ruleRow.rows[0]?.escalation_policy_id as string | null) ?? null;
      }

      const steps = await this.resolvePolicySteps(alert.tenant_id, policyId);
      const stepIdx = alert.escalation_step ?? 0;
      const step = steps[stepIdx];
      if (!step) {
        await this.pool.query(`UPDATE alerts SET next_escalation_at = NULL WHERE id = $1`, [
          alert.id,
        ]);
        continue;
      }

      const nextStepIdx = stepIdx + 1;
      const nextStep = steps[nextStepIdx];
      const nextEscAt = nextStep
        ? new Date(Date.now() + Math.max(1, nextStep.delaySeconds) * 1000).toISOString()
        : step.repeatIntervalSeconds
          ? new Date(Date.now() + Math.max(1, step.repeatIntervalSeconds) * 1000).toISOString()
          : null;

      await this.pool.query(
        `UPDATE alerts SET escalation_step = $2, next_escalation_at = $3 WHERE id = $1`,
        [alert.id, nextStep ? nextStepIdx : stepIdx, nextEscAt],
      );

      await this.pool.query(
        `INSERT INTO alert_history (id, tenant_id, alert_id, event_type, actor_id, details)
         VALUES ($1, $2, $3, 'escalated', NULL, $4::jsonb)`,
        [
          crypto.randomUUID(),
          alert.tenant_id,
          alert.id,
          JSON.stringify({ step: nextStepIdx, channelIds: step.channelIds }),
        ],
      );

      await appendAuditLog(this.pool, {
        tenantId: alert.tenant_id,
        actorId: null,
        action: 'alert.escalated',
        resourceType: 'alert',
        resourceId: alert.id,
        metadata: { escalationStep: nextStepIdx, status: 200 },
      }).catch(() => undefined);

      await this.publishAlertEvent('alert_escalated', alert.tenant_id, {
        id: alert.id,
        server_id: alert.server_id,
        metric_key: alert.metric_key,
        severity: alert.severity,
        state: 'firing',
        title: `[ESCALATED L${nextStepIdx}] ${alert.title}`,
        message: alert.message,
        current_value: alert.current_value !== null ? Number(alert.current_value) : null,
        threshold: alert.threshold !== null ? Number(alert.threshold) : null,
        escalation_step: nextStepIdx,
      });

      const channels = await this.resolveTargetChannels(alert.tenant_id, step.channelIds);
      for (const ch of channels) {
        await deliverToChannel(
          this.pool,
          this.encryption,
          ch,
          {
            eventType: 'escalated',
            alertId: alert.id,
            tenantId: alert.tenant_id,
            serverId: alert.server_id,
            severity: alert.severity,
            state: 'firing',
            title: `[ESCALATED L${nextStepIdx}] ${alert.title}`,
            message: `${alert.message} (unacknowledged escalation step ${nextStepIdx})`,
            escalationStep: nextStepIdx,
            timestamp: new Date().toISOString(),
          },
          this.dispatchOptions,
        );
      }

      escalatedCount += 1;
    }

    return escalatedCount;
  }
}

function poolSafe(pool: Pool): Pool {
  return pool;
}

export function startAlertScheduler(engine: AlertEngine, intervalMs = 15_000) {
  const timer = setInterval(() => {
    void engine.processDueEscalations().catch(() => undefined);
  }, intervalMs);
  return () => clearInterval(timer);
}
