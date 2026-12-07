import crypto from 'node:crypto';
import type { EventEmitter } from 'node:events';
import type { IncomingMessage } from 'node:http';
import type { Duplex } from 'node:stream';
import type { FastifyInstance } from 'fastify';
import type { Pool } from 'pg';
import { Client, type ConnectConfig } from 'ssh2';
import { WebSocket, WebSocketServer } from 'ws';
import { z } from 'zod';
import { appendAuditLog } from '../audit/writer.js';
import { verifyAccessToken } from '../auth/auth.js';
import type { CredentialsService } from '../credentials/credentials.js';
import { hasServerReadAccess } from '../metrics/ws.js';
import { permissionsGuard, serverAccessGuard } from '../rbac/guard.js';

export interface SshShellStream extends EventEmitter {
  stderr: EventEmitter;
  write(data: Buffer | string): boolean;
  setWindow(rows: number, cols: number, height: number, width: number): void;
  end(): void;
}

export interface SshClientLike extends EventEmitter {
  connect(config: ConnectConfig): void;
  shell(
    window: { term: string; cols: number; rows: number },
    callback: (error: Error | undefined, stream: SshShellStream) => void,
  ): void;
  end(): void;
}

export interface TerminalGatewayOptions {
  idleTimeoutMs: number;
  maxSessionMs: number;
  createSshClient?: () => SshClientLike;
}

const uuidSchema = z.string().uuid();

const terminalControlSchema = z.discriminatedUnion('type', [
  z.object({ type: z.literal('input'), data: z.string() }),
  z.object({
    type: z.literal('resize'),
    cols: z.coerce.number().int().min(10).max(500),
    rows: z.coerce.number().int().min(5).max(200),
  }),
  z.object({ type: z.literal('ping') }),
]);

function parseCookies(cookieHeader: string | undefined): Record<string, string> {
  const out: Record<string, string> = {};
  if (!cookieHeader) return out;
  for (const part of cookieHeader.split(';')) {
    const idx = part.indexOf('=');
    if (idx <= 0) continue;
    out[part.slice(0, idx).trim()] = decodeURIComponent(part.slice(idx + 1).trim());
  }
  return out;
}

function extractAccessToken(request: IncomingMessage): string | null {
  const auth = request.headers.authorization;
  if (auth && auth.toLowerCase().startsWith('bearer ')) {
    const token = auth.slice(7).trim();
    if (token) return token;
  }
  return parseCookies(request.headers.cookie).serverhub_access ?? null;
}

function rejectUpgrade(socket: Duplex, status: number, reason: string) {
  socket.write(`HTTP/1.1 ${status} ${reason}\r\nConnection: close\r\n\r\n`);
  socket.destroy();
}

export async function hasPermission(
  pool: Pool,
  tenantId: string,
  userId: string,
  permissionName: string,
): Promise<boolean> {
  const res = await pool.query(
    `SELECT 1
     FROM user_roles ur
     JOIN role_permissions rp ON rp.role_id = ur.role_id
     JOIN permissions p ON p.id = rp.permission_id
     WHERE ur.tenant_id = $1 AND ur.user_id = $2 AND p.name = $3
     LIMIT 1`,
    [tenantId, userId, permissionName],
  );
  return Boolean(res.rows[0]);
}

export function registerTerminalRoutes(
  app: FastifyInstance,
  pool: Pool,
  credentials: CredentialsService,
  options: TerminalGatewayOptions,
) {
  app.get(
    '/servers/:id/terminal/sessions',
    { preHandler: [permissionsGuard(pool, 'server:terminal'), serverAccessGuard(pool)] },
    async (request, reply) => {
      const user = request.serverAuth;
      const params = z.object({ id: z.string().uuid() }).parse(request.params);
      const rows = await pool.query(
        `SELECT s.id, s.server_id, s.user_id, u.email AS user_email, s.status, s.cols, s.rows,
                s.client_ip, s.bytes_in, s.bytes_out, s.started_at, s.last_activity_at,
                s.ended_at, s.close_reason
         FROM ssh_sessions s
         JOIN users u ON u.id = s.user_id
         WHERE s.tenant_id = $1 AND s.server_id = $2
         ORDER BY s.started_at DESC
         LIMIT 50`,
        [user?.tenantId, params.id],
      );
      return reply.send(rows.rows);
    },
  );

  const wss = new WebSocketServer({ noServer: true });
  const createSshClient =
    options.createSshClient ?? (() => new Client() as unknown as SshClientLike);

  app.server.on('upgrade', (request, socket, head) => {
    const url = new URL(request.url ?? '/', 'http://localhost');
    if (url.pathname !== '/ws/terminal') return;

    void (async () => {
      const token = extractAccessToken(request);
      if (!token) {
        rejectUpgrade(socket, 401, 'Unauthorized');
        return;
      }

      let userId: string;
      let tenantId: string;
      let userEmail: string;
      try {
        const verified = await verifyAccessToken(token);
        if (
          typeof verified.payload.sub !== 'string' ||
          typeof verified.payload.tenantId !== 'string'
        ) {
          rejectUpgrade(socket, 401, 'Unauthorized');
          return;
        }
        userId = verified.payload.sub;
        tenantId = verified.payload.tenantId;
        userEmail = String(verified.payload.email ?? '');
      } catch {
        rejectUpgrade(socket, 401, 'Unauthorized');
        return;
      }

      const serverId = url.searchParams.get('serverId') ?? '';
      if (!uuidSchema.safeParse(serverId).success) {
        rejectUpgrade(socket, 400, 'Bad Request');
        return;
      }

      const colsRaw = Number(url.searchParams.get('cols') ?? '80');
      const rowsRaw = Number(url.searchParams.get('rows') ?? '24');
      const initialCols = Number.isFinite(colsRaw)
        ? Math.min(500, Math.max(10, Math.trunc(colsRaw)))
        : 80;
      const initialRows = Number.isFinite(rowsRaw)
        ? Math.min(200, Math.max(5, Math.trunc(rowsRaw)))
        : 24;
      const clientIp = request.socket.remoteAddress ?? 'unknown';

      const canTerminal = await hasPermission(pool, tenantId, userId, 'server:terminal');
      if (!canTerminal) {
        await appendAuditLog(pool, {
          tenantId,
          actorId: userId,
          action: 'terminal.denied',
          resourceType: 'ssh_session',
          resourceId: serverId,
          metadata: { serverId, reason: 'missing_permission', ip: clientIp, status: 403 },
        }).catch(() => undefined);
        rejectUpgrade(socket, 403, 'Forbidden');
        return;
      }

      const canAccessServer = await hasServerReadAccess(pool, tenantId, userId, serverId);
      if (!canAccessServer) {
        await appendAuditLog(pool, {
          tenantId,
          actorId: userId,
          action: 'terminal.denied',
          resourceType: 'ssh_session',
          resourceId: serverId,
          metadata: { serverId, reason: 'no_server_access', ip: clientIp, status: 403 },
        }).catch(() => undefined);
        rejectUpgrade(socket, 403, 'Forbidden');
        return;
      }

      const serverResult = await pool.query(
        `SELECT id, name, hostname, port, username, host_key_fingerprint
         FROM servers
         WHERE tenant_id = $1 AND id = $2
         LIMIT 1`,
        [tenantId, serverId],
      );
      const server = serverResult.rows[0] as
        | {
            id: string;
            name: string;
            hostname: string;
            port: number;
            username: string;
            host_key_fingerprint: string | null;
          }
        | undefined;
      if (!server) {
        rejectUpgrade(socket, 404, 'Not Found');
        return;
      }

      wss.handleUpgrade(request, socket, head, (ws) => {
        void runTerminalSession({
          ws,
          pool,
          credentials,
          createSshClient,
          tenantId,
          userId,
          userEmail,
          server,
          initialCols,
          initialRows,
          clientIp,
          idleTimeoutMs: options.idleTimeoutMs,
          maxSessionMs: options.maxSessionMs,
        });
      });
    })().catch(() => {
      rejectUpgrade(socket, 500, 'Internal Server Error');
    });
  });

  return {
    close: async () => {
      for (const ws of wss.clients) {
        ws.terminate();
      }
      await new Promise<void>((resolve) => wss.close(() => resolve()));
    },
  };
}

async function runTerminalSession(params: {
  ws: WebSocket;
  pool: Pool;
  credentials: CredentialsService;
  createSshClient: () => SshClientLike;
  tenantId: string;
  userId: string;
  userEmail: string;
  server: {
    id: string;
    name: string;
    hostname: string;
    port: number;
    username: string;
    host_key_fingerprint: string | null;
  };
  initialCols: number;
  initialRows: number;
  clientIp: string;
  idleTimeoutMs: number;
  maxSessionMs: number;
}) {
  const { ws, pool, credentials, tenantId, userId, server, clientIp } = params;
  const sessionId = crypto.randomUUID();
  const startedAt = Date.now();
  let lastActivityAt = startedAt;
  let cols = params.initialCols;
  let rows = params.initialRows;
  let bytesIn = 0;
  let bytesOut = 0;
  let sessionRecorded = false;
  let finalized = false;
  let sshClient: SshClientLike | null = null;
  let sshStream: SshShellStream | null = null;
  let watchdog: ReturnType<typeof setInterval> | null = null;

  const sendControl = (payload: Record<string, unknown>) => {
    if (ws.readyState === WebSocket.OPEN) {
      ws.send(JSON.stringify(payload));
    }
  };

  const finalize = async (
    status: 'closed' | 'idle_timeout' | 'max_duration' | 'error',
    reason: string,
    wsCloseCode = 1000,
    message?: string,
  ) => {
    if (finalized) return;
    finalized = true;

    if (watchdog) {
      clearInterval(watchdog);
      watchdog = null;
    }

    if (message || status !== 'closed') {
      sendControl({
        type: 'status',
        status: status === 'error' ? 'error' : 'disconnected',
        reason,
        sessionId,
        message: message ?? reason,
      });
    }

    try {
      sshStream?.end();
    } catch {
      // Ignore close errors.
    }
    try {
      sshClient?.end();
    } catch {
      // Ignore close errors.
    }

    if (ws.readyState === WebSocket.OPEN || ws.readyState === WebSocket.CONNECTING) {
      ws.close(wsCloseCode, reason.slice(0, 120));
    }

    if (sessionRecorded) {
      const durationSeconds = Math.max(0, Math.round((Date.now() - startedAt) / 1000));
      const dbClient = await pool.connect().catch(() => null);
      if (dbClient) {
        try {
          await dbClient.query('BEGIN');
          await dbClient.query("SELECT set_config('app.tenant_id', $1, true)", [tenantId]);
          await dbClient.query(
            `UPDATE ssh_sessions
             SET status = $3,
                 cols = $4,
                 rows = $5,
                 bytes_in = $6,
                 bytes_out = $7,
                 last_activity_at = $8,
                 ended_at = now(),
                 close_reason = $9
             WHERE tenant_id = $1 AND id = $2`,
            [
              tenantId,
              sessionId,
              status,
              cols,
              rows,
              bytesIn,
              bytesOut,
              new Date(lastActivityAt).toISOString(),
              reason,
            ],
          );
          await dbClient.query('COMMIT');
        } catch {
          await dbClient.query('ROLLBACK').catch(() => undefined);
        } finally {
          dbClient.release();
        }
      }

      await appendAuditLog(pool, {
        tenantId,
        actorId: userId,
        action: 'terminal.close',
        resourceType: 'ssh_session',
        resourceId: sessionId,
        metadata: {
          serverId: server.id,
          hostname: server.hostname,
          reason,
          statusCode: status,
          durationSeconds,
          bytesIn,
          bytesOut,
          ip: clientIp,
          status: 200,
        },
      }).catch(() => undefined);
    }
  };

  sendControl({ type: 'status', status: 'connecting', sessionId });

  ws.on('close', () => {
    void finalize('closed', 'client_disconnected', 1000);
  });

  ws.on('error', () => {
    void finalize('error', 'websocket_error', 1011);
  });

  try {
    await credentials.useCredential(server.id, async (auth) => {
      const client = params.createSshClient();
      sshClient = client;

      await new Promise<void>((resolve, reject) => {
        let settled = false;

        client.on('keyboard-interactive', (_name, _instr, _lang, _prompts, finish) => {
          if (auth.type === 'password') finish([auth.password]);
          else finish([]);
        });

        client.on('ready', () => {
          if (settled) return;
          settled = true;
          resolve();
        });

        client.on('error', (err) => {
          if (!settled) {
            settled = true;
            reject(err);
          } else {
            void finalize('error', 'ssh_connection_dropped', 1011, 'SSH connection dropped');
          }
        });

        client.on('close', () => {
          if (!settled) {
            settled = true;
            reject(new Error('SSH connection closed before ready'));
          } else {
            void finalize('closed', 'ssh_connection_closed', 1000, 'SSH connection closed');
          }
        });

        const connectConfig: ConnectConfig = {
          host: server.hostname,
          port: server.port,
          username: server.username || 'testuser',
          readyTimeout: 10_000,
          hostVerifier: (key: Buffer) => {
            if (!server.host_key_fingerprint) return true;
            const digest = crypto
              .createHash('sha256')
              .update(key)
              .digest('base64')
              .replace(/=+$/, '');
            return server.host_key_fingerprint === `SHA256:${digest}`;
          },
        };
        if (auth.type === 'password') {
          connectConfig.password = auth.password;
        } else {
          connectConfig.privateKey = Buffer.from(auth.privateKey, 'utf8');
          if (auth.passphrase) connectConfig.passphrase = auth.passphrase;
        }
        client.connect(connectConfig);
      });
    });
  } catch (error) {
    const message = error instanceof Error ? error.message : 'Unable to establish SSH session';
    await appendAuditLog(pool, {
      tenantId,
      actorId: userId,
      action: 'terminal.error',
      resourceType: 'ssh_session',
      resourceId: sessionId,
      metadata: {
        serverId: server.id,
        hostname: server.hostname,
        error: message,
        ip: clientIp,
        status: 502,
      },
    }).catch(() => undefined);
    await finalize('error', 'ssh_connect_failed', 1011, message);
    return;
  }

  if (finalized || !sshClient) return;

  const activeClient: SshClientLike = sshClient;
  activeClient.shell({ term: 'xterm-256color', cols, rows }, (err, stream) => {
    if (err || !stream) {
      void finalize('error', 'pty_allocation_failed', 1011, err?.message ?? 'Failed to open PTY');
      return;
    }
    if (finalized) {
      stream.end();
      return;
    }

    sshStream = stream;

    void (async () => {
      const dbClient = await pool.connect();
      try {
        await dbClient.query('BEGIN');
        await dbClient.query("SELECT set_config('app.tenant_id', $1, true)", [tenantId]);
        await dbClient.query(
          `INSERT INTO ssh_sessions
           (id, tenant_id, server_id, user_id, status, cols, rows, client_ip, started_at, last_activity_at)
           VALUES ($1, $2, $3, $4, 'active', $5, $6, $7, now(), now())`,
          [sessionId, tenantId, server.id, userId, cols, rows, clientIp],
        );
        await dbClient.query('COMMIT');
        sessionRecorded = true;
      } catch {
        await dbClient.query('ROLLBACK').catch(() => undefined);
      } finally {
        dbClient.release();
      }

      await appendAuditLog(pool, {
        tenantId,
        actorId: userId,
        action: 'terminal.open',
        resourceType: 'ssh_session',
        resourceId: sessionId,
        metadata: {
          serverId: server.id,
          serverName: server.name,
          hostname: server.hostname,
          username: server.username,
          userEmail: params.userEmail,
          cols,
          rows,
          ip: clientIp,
          status: 200,
        },
      }).catch(() => undefined);

      sendControl({ type: 'status', status: 'connected', sessionId });
    })();

    const forwardOutput = (chunk: Buffer | string) => {
      const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk, 'utf8');
      bytesOut += buf.length;
      if (ws.readyState === WebSocket.OPEN) {
        ws.send(buf);
      }
    };

    stream.on('data', forwardOutput);
    stream.stderr.on('data', forwardOutput);
    stream.on('close', () => {
      void finalize('closed', 'shell_exited', 1000, 'Remote shell exited');
    });

    ws.on('message', (raw, isBinary) => {
      if (finalized || !sshStream) return;
      if (isBinary) {
        const buf = Buffer.isBuffer(raw) ? raw : Buffer.from(raw as ArrayBuffer);
        bytesIn += buf.length;
        lastActivityAt = Date.now();
        sshStream.write(buf);
        return;
      }

      const text = raw.toString('utf8');
      try {
        const parsed = terminalControlSchema.parse(JSON.parse(text));
        if (parsed.type === 'ping') {
          sendControl({ type: 'pong', ts: Date.now() });
          return;
        }
        if (parsed.type === 'input') {
          const buf = Buffer.from(parsed.data, 'utf8');
          bytesIn += buf.length;
          lastActivityAt = Date.now();
          sshStream.write(buf);
          return;
        }
        if (parsed.type === 'resize') {
          cols = parsed.cols;
          rows = parsed.rows;
          lastActivityAt = Date.now();
          sshStream.setWindow(rows, cols, 0, 0);
        }
      } catch {
        // Fallback: treat plain non-JSON text as raw terminal keystrokes.
        const buf = Buffer.from(text, 'utf8');
        bytesIn += buf.length;
        lastActivityAt = Date.now();
        sshStream.write(buf);
      }
    });

    const tickMs = Math.min(1000, Math.max(50, Math.floor(params.idleTimeoutMs / 4)));
    watchdog = setInterval(() => {
      const now = Date.now();
      if (now - startedAt >= params.maxSessionMs) {
        void finalize(
          'max_duration',
          'max_duration',
          4009,
          'Maximum session length reached; disconnecting.',
        );
        return;
      }
      if (now - lastActivityAt >= params.idleTimeoutMs) {
        void finalize('idle_timeout', 'idle_timeout', 4008, 'Session closed due to idle timeout.');
      }
    }, tickMs);
  });
}
