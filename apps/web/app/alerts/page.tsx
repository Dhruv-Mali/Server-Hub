'use client';
import { useMutation, useQuery } from '@tanstack/react-query';
import Link from 'next/link';
import { useState } from 'react';
import { apiFetch } from '../../src/api';
import { usePermission } from '../../src/usePermission';

type AlertRow = {
  id: string;
  rule_id: string | null;
  server_id: string | null;
  server_name: string | null;
  hostname: string | null;
  metric_key: string;
  severity: 'Critical' | 'High' | 'Medium' | 'Low' | 'Informational';
  state: 'firing' | 'acknowledged' | 'resolved';
  title: string;
  message: string;
  current_value: string | number | null;
  threshold: string | number | null;
  fired_at: string;
  acknowledged_at: string | null;
  ack_note: string | null;
  resolved_at: string | null;
  escalation_step: number;
  next_escalation_at: string | null;
};

type RuleRow = {
  id: string;
  name: string;
  metric_key: string;
  operator: 'gt' | 'gte' | 'lt' | 'lte' | 'eq';
  threshold: string | number;
  severity: string;
  enabled: boolean;
  is_default: boolean;
  server_id: string | null;
  server_name: string | null;
  escalation_policy_id: string | null;
};

type ChannelRow = {
  id: string;
  name: string;
  type: 'email' | 'telegram' | 'slack' | 'whatsapp' | 'webhook';
  enabled: boolean;
  public_config: Record<string, unknown>;
  created_at: string;
};

type EscalationRow = {
  id: string;
  name: string;
  enabled: boolean;
  steps: Array<{ delaySeconds: number; channelIds: string[]; repeatIntervalSeconds?: number }>;
};

type DeliveryRow = {
  id: string;
  channel_name: string;
  channel_type: string;
  event_type: string;
  status: string;
  attempts: number;
  max_attempts: number;
  response_status: number | null;
  last_error: string | null;
  created_at: string;
  delivered_at: string | null;
};

type AlertsTab = 'alerts' | 'rules' | 'channels' | 'escalations' | 'deliveries';

export default function AlertsPage() {
  const canRead = usePermission()('servers.read');
  const canManage = usePermission()('alerts.manage');

  const [tab, setTab] = useState<AlertsTab>('alerts');
  const [stateFilter, setStateFilter] = useState<'all' | 'firing' | 'acknowledged' | 'resolved'>(
    'all',
  );
  const [historyAlertId, setHistoryAlertId] = useState<string | null>(null);
  const [notice, setNotice] = useState('');
  const [errorMsg, setErrorMsg] = useState('');

  // Rule creator form
  const [ruleOpen, setRuleOpen] = useState(false);
  const [ruleName, setRuleName] = useState('');
  const [ruleMetric, setRuleMetric] = useState('cpu_percent');
  const [ruleOp, setRuleOp] = useState('gt');
  const [ruleThreshold, setRuleThreshold] = useState('90');
  const [ruleSeverity, setRuleSeverity] = useState('High');

  // Channel creator form
  const [channelOpen, setChannelOpen] = useState(false);
  const [chName, setChName] = useState('');
  const [chType, setChType] = useState<'webhook' | 'slack' | 'telegram' | 'email' | 'whatsapp'>(
    'webhook',
  );
  const [chUrl, setChUrl] = useState('');
  const [chSecret, setChSecret] = useState('');
  const [chBotToken, setChBotToken] = useState('');
  const [chChatId, setChChatId] = useState('');
  const [chEmailHost, setChEmailHost] = useState('');
  const [chEmailPort, setChEmailPort] = useState('587');
  const [chEmailFrom, setChEmailFrom] = useState('');
  const [chEmailTo, setChEmailTo] = useState('');
  const [chEmailUser, setChEmailUser] = useState('');
  const [chEmailPass, setChEmailPass] = useState('');
  const [chWaToken, setChWaToken] = useState('');
  const [chWaPhoneId, setChWaPhoneId] = useState('');
  const [chWaRecipient, setChWaRecipient] = useState('');

  // Escalation creator form
  const [escName, setEscName] = useState('');
  const [escDelaySec, setEscDelaySec] = useState('300');

  const alertsQuery = useQuery({
    queryKey: ['alerts-list', stateFilter],
    enabled: canRead,
    queryFn: () =>
      apiFetch<{
        counts: { firing: number; acknowledged: number; resolved: number; total: number };
        alerts: AlertRow[];
      }>(`/alerts?state=${stateFilter}`),
  });

  const historyQuery = useQuery({
    queryKey: ['alert-history', historyAlertId],
    enabled: Boolean(canRead && historyAlertId),
    queryFn: () =>
      apiFetch<{
        alert: AlertRow;
        history: Array<{
          id: string;
          event_type: string;
          created_at: string;
          details: Record<string, unknown>;
        }>;
      }>(`/alerts/${historyAlertId}`),
  });

  const rulesQuery = useQuery({
    queryKey: ['alert-rules'],
    enabled: canRead,
    queryFn: () => apiFetch<RuleRow[]>('/alerts/rules'),
  });

  const channelsQuery = useQuery({
    queryKey: ['alert-channels'],
    enabled: canRead,
    queryFn: () => apiFetch<ChannelRow[]>('/alerts/channels'),
  });

  const escalationsQuery = useQuery({
    queryKey: ['alert-escalations'],
    enabled: canRead,
    queryFn: () => apiFetch<EscalationRow[]>('/alerts/escalations'),
  });

  const deliveriesQuery = useQuery({
    queryKey: ['alert-deliveries'],
    enabled: canRead && tab === 'deliveries',
    queryFn: () => apiFetch<DeliveryRow[]>('/alerts/deliveries'),
  });

  const ackMutation = useMutation({
    mutationFn: (id: string) =>
      apiFetch(`/alerts/${id}/acknowledge`, {
        method: 'POST',
        body: JSON.stringify({ note: 'Acknowledged in console' }),
      }),
    onSuccess: () => {
      setErrorMsg('');
      setNotice('Alert acknowledged.');
      void alertsQuery.refetch();
    },
    onError: (err) => setErrorMsg(err.message),
  });

  const resolveMutation = useMutation({
    mutationFn: (id: string) =>
      apiFetch(`/alerts/${id}/resolve`, { method: 'POST', body: JSON.stringify({}) }),
    onSuccess: () => {
      setErrorMsg('');
      setNotice('Alert resolved.');
      void alertsQuery.refetch();
    },
    onError: (err) => setErrorMsg(err.message),
  });

  const toggleRuleMutation = useMutation({
    mutationFn: (vars: { id: string; enabled: boolean }) =>
      apiFetch(`/alerts/rules/${vars.id}`, {
        method: 'PATCH',
        body: JSON.stringify({ enabled: vars.enabled }),
      }),
    onSuccess: () => void rulesQuery.refetch(),
  });

  const createRuleMutation = useMutation({
    mutationFn: () =>
      apiFetch('/alerts/rules', {
        method: 'POST',
        body: JSON.stringify({
          name: ruleName,
          metricKey: ruleMetric,
          operator: ruleOp,
          threshold: Number(ruleThreshold),
          severity: ruleSeverity,
        }),
      }),
    onSuccess: () => {
      setRuleOpen(false);
      setRuleName('');
      setNotice('Alert rule created.');
      void rulesQuery.refetch();
    },
    onError: (err) => setErrorMsg(err.message),
  });

  const createChannelMutation = useMutation({
    mutationFn: () => {
      let config: Record<string, unknown>;
      if (chType === 'webhook') {
        config = { type: 'webhook', url: chUrl, ...(chSecret ? { secret: chSecret } : {}) };
      } else if (chType === 'slack') {
        config = { type: 'slack', webhookUrl: chUrl };
      } else if (chType === 'telegram') {
        config = { type: 'telegram', botToken: chBotToken, chatId: chChatId };
      } else if (chType === 'whatsapp') {
        config = {
          type: 'whatsapp',
          accessToken: chWaToken,
          phoneNumberId: chWaPhoneId,
          recipient: chWaRecipient,
        };
      } else {
        config = {
          type: 'email',
          host: chEmailHost,
          port: Number(chEmailPort) || 587,
          from: chEmailFrom,
          to: chEmailTo
            .split(',')
            .map((s) => s.trim())
            .filter(Boolean),
          ...(chEmailUser ? { user: chEmailUser, pass: chEmailPass } : {}),
        };
      }
      return apiFetch('/alerts/channels', {
        method: 'POST',
        body: JSON.stringify({ name: chName, config }),
      });
    },
    onSuccess: () => {
      setChannelOpen(false);
      setChName('');
      setNotice('Notification channel encrypted and saved.');
      void channelsQuery.refetch();
    },
    onError: (err) => setErrorMsg(err.message),
  });

  const testChannelMutation = useMutation({
    mutationFn: (id: string) =>
      apiFetch<{ status: string; attempts: number }>(`/alerts/channels/${id}/test`, {
        method: 'POST',
        body: JSON.stringify({}),
      }),
    onSuccess: (res) => {
      setErrorMsg('');
      setNotice(`Test notification ${res.status} (${res.attempts} attempt(s)).`);
      void deliveriesQuery.refetch();
    },
    onError: (err) => setErrorMsg(err.message),
  });

  const createEscalationMutation = useMutation({
    mutationFn: () =>
      apiFetch('/alerts/escalations', {
        method: 'POST',
        body: JSON.stringify({
          name: escName,
          steps: [
            {
              delaySeconds: Number(escDelaySec) || 300,
              channelIds: (channelsQuery.data ?? []).map((c) => c.id),
            },
          ],
        }),
      }),
    onSuccess: () => {
      setEscName('');
      setNotice('Escalation policy created.');
      void escalationsQuery.refetch();
    },
    onError: (err) => setErrorMsg(err.message),
  });

  if (!canRead) {
    return (
      <section>
        <h1>Alerts & Notifications</h1>
        <div className="error-state">You lack permission to view alerts.</div>
      </section>
    );
  }

  return (
    <section>
      <div className="page-heading" style={{ marginBottom: '0.85rem' }}>
        <div>
          <h1>Alerts &amp; Notifications</h1>
          <p>
            Get notified automatically when CPU, memory, disk, or security checks cross your limits.
          </p>
        </div>
        {canManage && (
          <div className="actions">
            <button type="button" className="secondary btn-sm" onClick={() => setRuleOpen(true)}>
              + New Rule
            </button>
            <button
              type="button"
              className="sub-btn-tint btn-sm"
              onClick={() => setChannelOpen(true)}
            >
              + Add Notification Channel
            </button>
          </div>
        )}
      </div>

      <div className="sub-guide-strip">
        <div className="sub-guide-step">
          <span className="sub-guide-num">1</span>
          <div>
            <strong>Add a Channel</strong>
            <span>Connect Slack, Email, Telegram, WhatsApp, or a Webhook.</span>
          </div>
        </div>
        <div className="sub-guide-step">
          <span className="sub-guide-num">2</span>
          <div>
            <strong>Enable Rules</strong>
            <span>Set thresholds like CPU &gt; 90% or host offline alerts.</span>
          </div>
        </div>
        <div className="sub-guide-step">
          <span className="sub-guide-num">3</span>
          <div>
            <strong>Triage &amp; Resolve</strong>
            <span>Acknowledge alerts you are working on and resolve once fixed.</span>
          </div>
        </div>
      </div>

      {notice && <div className="success-state">{notice}</div>}
      {errorMsg && <div className="error-state">{errorMsg}</div>}

      {alertsQuery.data && (
        <div className="grid" style={{ marginBottom: '1rem' }}>
          <button
            type="button"
            className="stat-card card-link"
            style={{ textAlign: 'left' }}
            onClick={() => {
              setTab('alerts');
              setStateFilter('firing');
            }}
          >
            <small>Firing Now</small>
            <strong
              style={{
                color: alertsQuery.data.counts.firing > 0 ? 'var(--danger)' : 'var(--success)',
              }}
            >
              {alertsQuery.data.counts.firing}
            </strong>
            <div className="usage-bar">
              <div
                className={`usage-bar-fill ${alertsQuery.data.counts.firing > 0 ? 'danger' : 'cpu'}`}
                style={{ width: alertsQuery.data.counts.firing > 0 ? '100%' : '15%' }}
              />
            </div>
          </button>
          <button
            type="button"
            className="stat-card card-link"
            style={{ textAlign: 'left' }}
            onClick={() => {
              setTab('alerts');
              setStateFilter('acknowledged');
            }}
          >
            <small>Acknowledged</small>
            <strong style={{ color: 'var(--warning)' }}>
              {alertsQuery.data.counts.acknowledged}
            </strong>
            <div className="usage-bar">
              <div className="usage-bar-fill disk" style={{ width: '50%' }} />
            </div>
          </button>
          <button
            type="button"
            className="stat-card card-link"
            style={{ textAlign: 'left' }}
            onClick={() => {
              setTab('alerts');
              setStateFilter('resolved');
            }}
          >
            <small>Resolved</small>
            <strong style={{ color: 'var(--success)' }}>{alertsQuery.data.counts.resolved}</strong>
            <div className="usage-bar">
              <div className="usage-bar-fill mem" style={{ width: '100%' }} />
            </div>
          </button>
        </div>
      )}

      <div className="tab-bar" role="tablist" aria-label="Alerts management tabs">
        {(
          [
            ['alerts', `Alerts (${alertsQuery.data?.counts.total ?? 0})`],
            ['rules', `Rules (${rulesQuery.data?.length ?? 0})`],
            ['channels', `Channels (${channelsQuery.data?.length ?? 0})`],
            ['escalations', `Escalations (${escalationsQuery.data?.length ?? 0})`],
            ['deliveries', 'Delivery Log'],
          ] as Array<[AlertsTab, string]>
        ).map(([key, label]) => (
          <button
            key={key}
            type="button"
            role="tab"
            aria-selected={tab === key}
            className={`tab-button ${tab === key ? 'active' : ''}`}
            onClick={() => setTab(key)}
          >
            {label}
          </button>
        ))}
      </div>

      {tab === 'alerts' && (
        <div>
          <div className="tab-toolbar">
            <div className="actions">
              {(['all', 'firing', 'acknowledged', 'resolved'] as const).map((s) => (
                <button
                  key={s}
                  type="button"
                  className={stateFilter === s ? '' : 'secondary'}
                  onClick={() => setStateFilter(s)}
                >
                  {s}
                </button>
              ))}
            </div>
          </div>
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>State</th>
                  <th>Severity</th>
                  <th>Server</th>
                  <th>Alert</th>
                  <th>Value / Threshold</th>
                  <th>Fired</th>
                  <th>Actions</th>
                </tr>
              </thead>
              <tbody>
                {(alertsQuery.data?.alerts ?? []).map((a) => (
                  <tr key={a.id}>
                    <td>
                      <span
                        className={`status ${
                          a.state === 'firing'
                            ? 'offline'
                            : a.state === 'acknowledged'
                              ? 'unknown'
                              : 'online'
                        }`}
                      >
                        <i />
                        {a.state}
                      </span>
                    </td>
                    <td>{a.severity}</td>
                    <td>
                      {a.server_id ? (
                        <Link href={`/servers/${a.server_id}/overview`}>
                          {a.server_name ?? a.hostname ?? a.server_id}
                        </Link>
                      ) : (
                        'Fleet'
                      )}
                    </td>
                    <td>
                      <strong>{a.title}</strong>
                      <div>
                        <small style={{ color: 'var(--muted)' }}>{a.message}</small>
                      </div>
                    </td>
                    <td>
                      <code>
                        {a.current_value ?? '—'} / {a.threshold ?? '—'}
                      </code>
                    </td>
                    <td>{new Date(a.fired_at).toLocaleString()}</td>
                    <td>
                      <div className="actions" style={{ gap: '0.3rem' }}>
                        <button
                          type="button"
                          className="secondary"
                          onClick={() => setHistoryAlertId(a.id)}
                        >
                          History
                        </button>
                        {canManage && a.state === 'firing' && (
                          <button
                            type="button"
                            className="secondary"
                            onClick={() => ackMutation.mutate(a.id)}
                          >
                            Acknowledge
                          </button>
                        )}
                        {canManage && a.state !== 'resolved' && (
                          <button type="button" onClick={() => resolveMutation.mutate(a.id)}>
                            Resolve
                          </button>
                        )}
                      </div>
                    </td>
                  </tr>
                ))}
                {(alertsQuery.data?.alerts.length ?? 0) === 0 && (
                  <tr>
                    <td colSpan={7}>No alerts match the selected state.</td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {tab === 'rules' && (
        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Rule Name</th>
                <th>Metric</th>
                <th>Condition</th>
                <th>Severity</th>
                <th>Status</th>
                {canManage && <th>Actions</th>}
              </tr>
            </thead>
            <tbody>
              {(rulesQuery.data ?? []).map((r) => (
                <tr key={r.id}>
                  <td>
                    <strong>{r.name}</strong>
                    {r.is_default && (
                      <small style={{ marginLeft: '0.4rem', color: 'var(--muted)' }}>
                        (Default)
                      </small>
                    )}
                  </td>
                  <td>
                    <code>{r.metric_key}</code>
                  </td>
                  <td>
                    <code>
                      {r.operator} {r.threshold}
                    </code>
                  </td>
                  <td>{r.severity}</td>
                  <td>{r.enabled ? 'Enabled' : 'Disabled'}</td>
                  {canManage && (
                    <td>
                      <button
                        type="button"
                        className="secondary"
                        onClick={() => toggleRuleMutation.mutate({ id: r.id, enabled: !r.enabled })}
                      >
                        {r.enabled ? 'Disable' : 'Enable'}
                      </button>
                    </td>
                  )}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      {tab === 'channels' && (
        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Name</th>
                <th>Type</th>
                <th>Configuration (Masked)</th>
                <th>Status</th>
                {canManage && <th>Actions</th>}
              </tr>
            </thead>
            <tbody>
              {(channelsQuery.data ?? []).map((ch) => (
                <tr key={ch.id}>
                  <td>
                    <strong>{ch.name}</strong>
                  </td>
                  <td>
                    <code>{ch.type}</code>
                  </td>
                  <td>
                    <small>{JSON.stringify(ch.public_config)}</small>
                  </td>
                  <td>{ch.enabled ? 'Enabled' : 'Disabled'}</td>
                  {canManage && (
                    <td>
                      <button
                        type="button"
                        className="secondary"
                        disabled={testChannelMutation.isPending}
                        onClick={() => testChannelMutation.mutate(ch.id)}
                      >
                        Send Test
                      </button>
                    </td>
                  )}
                </tr>
              ))}
              {(channelsQuery.data?.length ?? 0) === 0 && (
                <tr>
                  <td colSpan={canManage ? 5 : 4}>No notification channels configured.</td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      )}

      {tab === 'escalations' && (
        <div style={{ display: 'grid', gap: '1rem' }}>
          {canManage && (
            <div className="panel" style={{ padding: '0.9rem 1rem' }}>
              <div
                style={{ display: 'flex', gap: '0.6rem', flexWrap: 'wrap', alignItems: 'center' }}
              >
                <input
                  placeholder="Escalation policy name"
                  value={escName}
                  onChange={(e) => setEscName(e.target.value)}
                />
                <input
                  type="number"
                  placeholder="Delay seconds"
                  value={escDelaySec}
                  onChange={(e) => setEscDelaySec(e.target.value)}
                />
                <button
                  type="button"
                  disabled={!escName.trim() || createEscalationMutation.isPending}
                  onClick={() => createEscalationMutation.mutate()}
                >
                  + Add Escalation Policy
                </button>
              </div>
            </div>
          )}
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Policy Name</th>
                  <th>Steps</th>
                  <th>Enabled</th>
                </tr>
              </thead>
              <tbody>
                {(escalationsQuery.data ?? []).map((p) => (
                  <tr key={p.id}>
                    <td>{p.name}</td>
                    <td>
                      {p.steps.map((s, idx) => (
                        <div key={idx}>
                          Step {idx + 1}: escalate after {s.delaySeconds}s
                        </div>
                      ))}
                    </td>
                    <td>{p.enabled ? 'Yes' : 'No'}</td>
                  </tr>
                ))}
                {(escalationsQuery.data?.length ?? 0) === 0 && (
                  <tr>
                    <td colSpan={3}>No escalation policies created yet.</td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {tab === 'deliveries' && (
        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Time</th>
                <th>Channel</th>
                <th>Event</th>
                <th>Status</th>
                <th>Attempts</th>
                <th>HTTP / Error</th>
              </tr>
            </thead>
            <tbody>
              {(deliveriesQuery.data ?? []).map((d) => (
                <tr key={d.id}>
                  <td>{new Date(d.created_at).toLocaleString()}</td>
                  <td>
                    {d.channel_name} (<code>{d.channel_type}</code>)
                  </td>
                  <td>{d.event_type}</td>
                  <td>{d.status}</td>
                  <td>
                    {d.attempts}/{d.max_attempts}
                  </td>
                  <td>{d.last_error ?? d.response_status ?? 'OK'}</td>
                </tr>
              ))}
              {(deliveriesQuery.data?.length ?? 0) === 0 && (
                <tr>
                  <td colSpan={6}>No notification deliveries logged yet.</td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      )}

      {historyAlertId && historyQuery.data && (
        <div className="dialog-backdrop" role="dialog" aria-modal="true">
          <div className="dialog">
            <h2 style={{ marginTop: 0 }}>Alert History: {historyQuery.data.alert.title}</h2>
            <div className="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th>Time</th>
                    <th>Event</th>
                    <th>Details</th>
                  </tr>
                </thead>
                <tbody>
                  {historyQuery.data.history.map((h) => (
                    <tr key={h.id}>
                      <td>{new Date(h.created_at).toLocaleString()}</td>
                      <td>
                        <code>{h.event_type}</code>
                      </td>
                      <td>
                        <small>{JSON.stringify(h.details)}</small>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
            <div className="dialog-actions">
              <button type="button" className="secondary" onClick={() => setHistoryAlertId(null)}>
                Close
              </button>
            </div>
          </div>
        </div>
      )}

      {ruleOpen && (
        <div className="dialog-backdrop" role="dialog" aria-modal="true">
          <div className="dialog">
            <h2 style={{ marginTop: 0 }}>Create Alert Rule</h2>
            <div style={{ display: 'grid', gap: '0.6rem' }}>
              <input
                placeholder="Rule name"
                value={ruleName}
                onChange={(e) => setRuleName(e.target.value)}
              />
              <select value={ruleMetric} onChange={(e) => setRuleMetric(e.target.value)}>
                <option value="cpu_percent">CPU %</option>
                <option value="ram_percent">RAM %</option>
                <option value="disk_percent">Disk %</option>
                <option value="server_offline">Server Offline</option>
                <option value="network_bytes_per_sec">Network Bytes/s</option>
                <option value="failed_ssh_logins">Failed SSH Logins</option>
                <option value="service_failed">Failed Services</option>
                <option value="security_vulnerability">Security Vulnerabilities</option>
                <option value="critical_updates">Critical Updates</option>
              </select>
              <select value={ruleOp} onChange={(e) => setRuleOp(e.target.value)}>
                <option value="gt">&gt;</option>
                <option value="gte">&gt;=</option>
                <option value="lt">&lt;</option>
                <option value="lte">&lt;=</option>
                <option value="eq">=</option>
              </select>
              <input
                type="number"
                value={ruleThreshold}
                onChange={(e) => setRuleThreshold(e.target.value)}
              />
              <select value={ruleSeverity} onChange={(e) => setRuleSeverity(e.target.value)}>
                <option value="Critical">Critical</option>
                <option value="High">High</option>
                <option value="Medium">Medium</option>
                <option value="Low">Low</option>
                <option value="Informational">Informational</option>
              </select>
            </div>
            <div className="dialog-actions">
              <button type="button" className="secondary" onClick={() => setRuleOpen(false)}>
                Cancel
              </button>
              <button
                type="button"
                disabled={!ruleName.trim() || createRuleMutation.isPending}
                onClick={() => createRuleMutation.mutate()}
              >
                Save Rule
              </button>
            </div>
          </div>
        </div>
      )}

      {channelOpen && (
        <div className="dialog-backdrop" role="dialog" aria-modal="true">
          <div className="dialog">
            <h2 style={{ marginTop: 0 }}>Add Notification Channel (Encrypted)</h2>
            <div style={{ display: 'grid', gap: '0.6rem' }}>
              <input
                placeholder="Channel name"
                value={chName}
                onChange={(e) => setChName(e.target.value)}
              />
              <select value={chType} onChange={(e) => setChType(e.target.value as typeof chType)}>
                <option value="webhook">Webhook</option>
                <option value="slack">Slack</option>
                <option value="telegram">Telegram</option>
                <option value="whatsapp">WhatsApp</option>
                <option value="email">Email (SMTP)</option>
              </select>

              {(chType === 'webhook' || chType === 'slack') && (
                <>
                  <input
                    placeholder="Webhook URL (https://...)"
                    value={chUrl}
                    onChange={(e) => setChUrl(e.target.value)}
                  />
                  {chType === 'webhook' && (
                    <input
                      type="password"
                      placeholder="HMAC signing secret (optional)"
                      value={chSecret}
                      onChange={(e) => setChSecret(e.target.value)}
                    />
                  )}
                </>
              )}

              {chType === 'telegram' && (
                <>
                  <input
                    type="password"
                    placeholder="Bot Token"
                    value={chBotToken}
                    onChange={(e) => setChBotToken(e.target.value)}
                  />
                  <input
                    placeholder="Chat ID"
                    value={chChatId}
                    onChange={(e) => setChChatId(e.target.value)}
                  />
                </>
              )}

              {chType === 'whatsapp' && (
                <>
                  <input
                    type="password"
                    placeholder="Meta Access Token"
                    value={chWaToken}
                    onChange={(e) => setChWaToken(e.target.value)}
                  />
                  <input
                    placeholder="Phone Number ID"
                    value={chWaPhoneId}
                    onChange={(e) => setChWaPhoneId(e.target.value)}
                  />
                  <input
                    placeholder="Recipient Phone (+1...)"
                    value={chWaRecipient}
                    onChange={(e) => setChWaRecipient(e.target.value)}
                  />
                </>
              )}

              {chType === 'email' && (
                <>
                  <input
                    placeholder="SMTP Host"
                    value={chEmailHost}
                    onChange={(e) => setChEmailHost(e.target.value)}
                  />
                  <input
                    placeholder="SMTP Port (587)"
                    value={chEmailPort}
                    onChange={(e) => setChEmailPort(e.target.value)}
                  />
                  <input
                    placeholder="From Email"
                    value={chEmailFrom}
                    onChange={(e) => setChEmailFrom(e.target.value)}
                  />
                  <input
                    placeholder="To Emails (comma-separated)"
                    value={chEmailTo}
                    onChange={(e) => setChEmailTo(e.target.value)}
                  />
                  <input
                    placeholder="SMTP Username (optional)"
                    value={chEmailUser}
                    onChange={(e) => setChEmailUser(e.target.value)}
                  />
                  <input
                    type="password"
                    placeholder="SMTP Password (optional)"
                    value={chEmailPass}
                    onChange={(e) => setChEmailPass(e.target.value)}
                  />
                </>
              )}
            </div>
            <div className="dialog-actions">
              <button type="button" className="secondary" onClick={() => setChannelOpen(false)}>
                Cancel
              </button>
              <button
                type="button"
                disabled={!chName.trim() || createChannelMutation.isPending}
                onClick={() => createChannelMutation.mutate()}
              >
                Encrypt & Save Channel
              </button>
            </div>
          </div>
        </div>
      )}
    </section>
  );
}
