import crypto from 'node:crypto';
import net from 'node:net';
import tls from 'node:tls';
import type { Pool } from 'pg';
import type { KmsInterface } from '../credentials/kms.js';

export type ChannelType = 'email' | 'telegram' | 'slack' | 'whatsapp' | 'webhook';

export interface EmailChannelSecret {
  type: 'email';
  host: string;
  port: number;
  secure?: boolean;
  user?: string;
  pass?: string;
  from: string;
  to: string[];
}

export interface TelegramChannelSecret {
  type: 'telegram';
  botToken: string;
  chatId: string;
}

export interface SlackChannelSecret {
  type: 'slack';
  webhookUrl: string;
  channel?: string;
}

export interface WhatsAppChannelSecret {
  type: 'whatsapp';
  accessToken: string;
  phoneNumberId: string;
  recipient: string;
  apiUrl?: string;
}

export interface WebhookChannelSecret {
  type: 'webhook';
  url: string;
  secret?: string;
  headers?: Record<string, string>;
}

export type ChannelSecretConfig =
  | EmailChannelSecret
  | TelegramChannelSecret
  | SlackChannelSecret
  | WhatsAppChannelSecret
  | WebhookChannelSecret;

export interface EncryptedChannelRow {
  id: string;
  tenant_id: string;
  name: string;
  type: ChannelType;
  enabled: boolean;
  public_config: Record<string, unknown>;
  encrypted_secret: string;
  encrypted_data_key: string;
  data_key_nonce: string;
  aad_context: string;
  key_version: number;
}

export interface AlertDispatchPayload {
  eventType: 'fired' | 'escalated' | 'resolved' | 'test';
  alertId: string | null;
  tenantId: string;
  serverId: string | null;
  serverName?: string;
  severity: string;
  state: string;
  title: string;
  message: string;
  escalationStep?: number;
  timestamp: string;
}

export type SmtpSendFn = (
  cfg: EmailChannelSecret,
  subject: string,
  textBody: string,
) => Promise<{ statusCode: number; response: string }>;

export interface ChannelDispatcherOptions {
  httpFetch?: typeof fetch;
  smtpSender?: SmtpSendFn;
  retryDelaysMs?: number[];
  maxAttempts?: number;
}

export function buildPublicChannelConfig(secret: ChannelSecretConfig): Record<string, unknown> {
  switch (secret.type) {
    case 'email':
      return {
        host: secret.host,
        port: secret.port,
        secure: Boolean(secret.secure),
        from: secret.from,
        to: secret.to,
      };
    case 'telegram':
      return { chatId: secret.chatId, botTokenConfigured: Boolean(secret.botToken) };
    case 'slack': {
      let host = 'hooks.slack.com';
      try {
        host = new URL(secret.webhookUrl).host;
      } catch {
        // ignore invalid url until validation
      }
      return { host, channel: secret.channel ?? null };
    }
    case 'whatsapp':
      return { phoneNumberId: secret.phoneNumberId, recipient: secret.recipient };
    case 'webhook': {
      let host = '';
      try {
        host = new URL(secret.url).host;
      } catch {
        // ignore
      }
      return { host, hasSigningSecret: Boolean(secret.secret) };
    }
  }
}

export class ChannelEncryptionService {
  constructor(private readonly kms: KmsInterface) {}

  async encryptSecret(tenantId: string, channelId: string, secret: ChannelSecretConfig) {
    const dataKey = crypto.randomBytes(32);
    const iv = crypto.randomBytes(12);
    const aadContext = `serverhub:alert-channel:${tenantId}:${channelId}`;
    const cipher = crypto.createCipheriv('aes-256-gcm', dataKey, iv);
    cipher.setAAD(Buffer.from(aadContext, 'utf8'));
    const plain = Buffer.from(JSON.stringify(secret), 'utf8');
    const ciphertext = Buffer.concat([cipher.update(plain), cipher.final()]);
    const tag = cipher.getAuthTag();
    const wrapped = await this.kms.wrap(dataKey);
    dataKey.fill(0);
    plain.fill(0);

    return {
      encryptedSecret: JSON.stringify({
        ciphertext: ciphertext.toString('base64'),
        iv: iv.toString('base64'),
        tag: tag.toString('base64'),
      }),
      wrappedDataKey: wrapped.ciphertext,
      aesNonce: iv.toString('base64'),
      aadContext,
      keyVersion: wrapped.keyVersion,
    };
  }

  async decryptSecret(row: EncryptedChannelRow): Promise<ChannelSecretConfig> {
    const envelope = JSON.parse(row.encrypted_secret) as {
      ciphertext: string;
      iv: string;
      tag: string;
    };
    const dataKey = await this.kms.unwrap({
      ciphertext: row.encrypted_data_key,
      keyVersion: row.key_version,
    });
    try {
      const decipher = crypto.createDecipheriv(
        'aes-256-gcm',
        dataKey,
        Buffer.from(envelope.iv, 'base64'),
      );
      decipher.setAAD(Buffer.from(row.aad_context, 'utf8'));
      decipher.setAuthTag(Buffer.from(envelope.tag, 'base64'));
      const plain = Buffer.concat([
        decipher.update(Buffer.from(envelope.ciphertext, 'base64')),
        decipher.final(),
      ]);
      const parsed = JSON.parse(plain.toString('utf8')) as ChannelSecretConfig;
      plain.fill(0);
      return parsed;
    } finally {
      dataKey.fill(0);
    }
  }
}

// Lightweight RFC-5321 SMTP sender for Email alerts (with injection-free headers)
const defaultSmtpSender: SmtpSendFn = async (cfg, subject, textBody) => {
  const safeSubject = subject.replace(/[\r\n]/g, ' ');
  return new Promise((resolve, reject) => {
    const socket = cfg.secure
      ? tls.connect({ host: cfg.host, port: cfg.port, timeout: 10_000 })
      : net.connect({ host: cfg.host, port: cfg.port, timeout: 10_000 });

    let stage = 0;
    let buffer = '';
    const sendLine = (line: string) => {
      socket.write(`${line}\r\n`);
    };

    const fail = (err: Error) => {
      socket.destroy();
      reject(err);
    };

    socket.on('error', fail);
    socket.on('timeout', () => fail(new Error('SMTP connection timed out')));
    socket.on('data', (chunk) => {
      buffer += chunk.toString('utf8');
      const lines = buffer.split(/\r?\n/);
      buffer = lines.pop() ?? '';
      for (const line of lines) {
        if (!line || /^\d{3}-/.test(line)) continue;
        const code = Number(line.slice(0, 3));
        if (code >= 400) {
          fail(new Error(`SMTP error ${code}: ${line}`));
          return;
        }
        if (stage === 0) {
          stage = 1;
          sendLine('EHLO serverhub.local');
        } else if (stage === 1) {
          if (cfg.user && cfg.pass) {
            stage = 2;
            const auth = Buffer.from(`\0${cfg.user}\0${cfg.pass}`, 'utf8').toString('base64');
            sendLine(`AUTH PLAIN ${auth}`);
          } else {
            stage = 3;
            sendLine(`MAIL FROM:<${cfg.from}>`);
          }
        } else if (stage === 2) {
          stage = 3;
          sendLine(`MAIL FROM:<${cfg.from}>`);
        } else if (stage === 3) {
          stage = 4;
          sendLine(`RCPT TO:<${cfg.to[0]}>`);
        } else if (stage === 4) {
          stage = 5;
          sendLine('DATA');
        } else if (stage === 5) {
          stage = 6;
          const payload = [
            `From: ${cfg.from}`,
            `To: ${cfg.to.join(', ')}`,
            `Subject: ${safeSubject}`,
            'Content-Type: text/plain; charset=utf-8',
            '',
            textBody.replace(/^\./gm, '..'),
            '.',
          ].join('\r\n');
          socket.write(`${payload}\r\n`);
        } else if (stage === 6) {
          stage = 7;
          sendLine('QUIT');
          socket.end();
          resolve({ statusCode: code || 250, response: line });
        }
      }
    });
  });
};

export async function deliverToChannel(
  pool: Pool,
  encryption: ChannelEncryptionService,
  channel: EncryptedChannelRow,
  payload: AlertDispatchPayload,
  options: ChannelDispatcherOptions = {},
): Promise<{
  deliveryId: string;
  status: 'delivered' | 'failed';
  attempts: number;
  lastError: string | null;
}> {
  const deliveryId = crypto.randomUUID();
  const maxAttempts = options.maxAttempts ?? 3;
  const retryDelays = options.retryDelaysMs ?? [500, 1500];
  const httpFetch = options.httpFetch ?? fetch;
  const smtpSender = options.smtpSender ?? defaultSmtpSender;

  await pool.query(
    `INSERT INTO notification_deliveries
     (id, tenant_id, alert_id, channel_id, channel_type, channel_name, event_type, status, attempts, max_attempts, payload)
     VALUES ($1, $2, $3, $4, $5, $6, $7, 'pending', 0, $8, $9::jsonb)`,
    [
      deliveryId,
      channel.tenant_id,
      payload.alertId,
      channel.id,
      channel.type,
      channel.name,
      payload.eventType,
      maxAttempts,
      JSON.stringify(payload),
    ],
  );

  const secret = await encryption.decryptSecret(channel);
  let lastError: string | null = null;
  let lastStatus: number | null = null;

  for (let attempt = 1; attempt <= maxAttempts; attempt += 1) {
    try {
      if (secret.type === 'webhook') {
        const bodyStr = JSON.stringify(payload);
        const headers: Record<string, string> = {
          'Content-Type': 'application/json',
          'X-ServerHub-Event': payload.eventType,
          ...(secret.headers ?? {}),
        };
        if (secret.secret) {
          const sig = crypto.createHmac('sha256', secret.secret).update(bodyStr).digest('hex');
          headers['X-ServerHub-Signature-256'] = `sha256=${sig}`;
        }
        const res = await httpFetch(secret.url, {
          method: 'POST',
          headers,
          body: bodyStr,
          signal: AbortSignal.timeout(10_000),
        });
        lastStatus = res.status;
        if (!res.ok) throw new Error(`Webhook responded HTTP ${res.status}`);
      } else if (secret.type === 'slack') {
        const res = await httpFetch(secret.webhookUrl, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            ...(secret.channel ? { channel: secret.channel } : {}),
            text: `[${payload.severity}] ${payload.title} (${payload.state})`,
            blocks: [
              {
                type: 'section',
                text: {
                  type: 'mrkdwn',
                  text: `*[${payload.severity}] ${payload.title}*\nState: \`${payload.state}\` · Server: \`${payload.serverName ?? payload.serverId ?? 'fleet'}\`\n${payload.message}`,
                },
              },
            ],
          }),
          signal: AbortSignal.timeout(10_000),
        });
        lastStatus = res.status;
        if (!res.ok) throw new Error(`Slack webhook responded HTTP ${res.status}`);
      } else if (secret.type === 'telegram') {
        const res = await httpFetch(
          `https://api.telegram.org/bot${encodeURIComponent(secret.botToken)}/sendMessage`,
          {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({
              chat_id: secret.chatId,
              text: `[ServerHub ${payload.severity}] ${payload.title}\nServer: ${payload.serverName ?? payload.serverId ?? 'fleet'}\nState: ${payload.state}\n${payload.message}`,
            }),
            signal: AbortSignal.timeout(10_000),
          },
        );
        lastStatus = res.status;
        if (!res.ok) throw new Error(`Telegram API responded HTTP ${res.status}`);
      } else if (secret.type === 'whatsapp') {
        const endpoint =
          secret.apiUrl ||
          `https://graph.facebook.com/v21.0/${encodeURIComponent(secret.phoneNumberId)}/messages`;
        const res = await httpFetch(endpoint, {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            Authorization: `Bearer ${secret.accessToken}`,
          },
          body: JSON.stringify({
            messaging_product: 'whatsapp',
            to: secret.recipient,
            type: 'text',
            text: {
              body: `[ServerHub ${payload.severity}] ${payload.title} (${payload.state}): ${payload.message}`,
            },
          }),
          signal: AbortSignal.timeout(10_000),
        });
        lastStatus = res.status;
        if (!res.ok) throw new Error(`WhatsApp API responded HTTP ${res.status}`);
      } else if (secret.type === 'email') {
        const smtpRes = await smtpSender(
          secret,
          `[ServerHub ${payload.severity}] ${payload.title}`,
          `Server: ${payload.serverName ?? payload.serverId ?? 'fleet'}\nSeverity: ${payload.severity}\nState: ${payload.state}\nEvent: ${payload.eventType}\n\n${payload.message}\n\nTimestamp: ${payload.timestamp}`,
        );
        lastStatus = smtpRes.statusCode;
      }

      await pool.query(
        `UPDATE notification_deliveries
         SET status = 'delivered', attempts = $2, response_status = $3, last_error = NULL, delivered_at = now()
         WHERE id = $1`,
        [deliveryId, attempt, lastStatus],
      );
      return { deliveryId, status: 'delivered', attempts: attempt, lastError: null };
    } catch (err) {
      lastError = err instanceof Error ? err.message : 'Delivery attempt failed';
      const hasMore = attempt < maxAttempts;
      await pool.query(
        `UPDATE notification_deliveries
         SET status = $2, attempts = $3, response_status = $4, last_error = $5
         WHERE id = $1`,
        [deliveryId, hasMore ? 'retrying' : 'failed', attempt, lastStatus, lastError],
      );
      if (hasMore) {
        const delayMs = retryDelays[attempt - 1] ?? retryDelays[retryDelays.length - 1] ?? 1000;
        await new Promise((r) => setTimeout(r, delayMs));
      }
    }
  }

  return { deliveryId, status: 'failed', attempts: maxAttempts, lastError };
}
