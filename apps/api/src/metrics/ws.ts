import type { IncomingMessage } from 'node:http';
import type { Duplex } from 'node:stream';
import type { FastifyInstance } from 'fastify';
import type { Pool } from 'pg';
import { WebSocket, WebSocketServer } from 'ws';
import { z } from 'zod';
import { verifyAccessToken } from '../auth/auth.js';

export interface RedisSubscriberLike {
  subscribe(channel: string): Promise<unknown>;
  unsubscribe(channel: string): Promise<unknown>;
  on(event: 'message', listener: (channel: string, message: string) => void): unknown;
  quit(): Promise<unknown>;
}

const uuidSchema = z.string().uuid();

const clientCommandSchema = z.discriminatedUnion('action', [
  z.object({
    action: z.literal('subscribe'),
    serverId: z.string().optional(),
    serverIds: z.array(z.string()).optional(),
  }),
  z.object({
    action: z.literal('unsubscribe'),
    serverId: z.string().optional(),
    serverIds: z.array(z.string()).optional(),
  }),
]);

function parseCookies(cookieHeader: string | undefined): Record<string, string> {
  const out: Record<string, string> = {};
  if (!cookieHeader) return out;
  for (const part of cookieHeader.split(';')) {
    const idx = part.indexOf('=');
    if (idx <= 0) continue;
    const key = part.slice(0, idx).trim();
    const val = decodeURIComponent(part.slice(idx + 1).trim());
    out[key] = val;
  }
  return out;
}

function extractAccessToken(request: IncomingMessage): string | null {
  const auth = request.headers.authorization;
  if (auth && auth.toLowerCase().startsWith('bearer ')) {
    const token = auth.slice(7).trim();
    if (token) return token;
  }
  const cookies = parseCookies(request.headers.cookie);
  return cookies.serverhub_access ?? null;
}

function rejectUpgrade(socket: Duplex, status: number, reason: string) {
  socket.write(`HTTP/1.1 ${status} ${reason}\r\nConnection: close\r\n\r\n`);
  socket.destroy();
}

export async function hasReadPermission(
  pool: Pool,
  tenantId: string,
  userId: string,
): Promise<boolean> {
  const result = await pool.query(
    `SELECT 1
     FROM user_roles ur
     JOIN role_permissions rp ON rp.role_id = ur.role_id
     JOIN permissions p ON p.id = rp.permission_id
     WHERE ur.tenant_id = $1 AND ur.user_id = $2 AND p.name = 'servers.read'
     LIMIT 1`,
    [tenantId, userId],
  );
  return Boolean(result.rows[0]);
}

export async function hasServerReadAccess(
  pool: Pool,
  tenantId: string,
  userId: string,
  serverId: string,
): Promise<boolean> {
  const serverRow = await pool.query(
    'SELECT 1 FROM servers WHERE tenant_id = $1 AND id = $2 LIMIT 1',
    [tenantId, serverId],
  );
  if (!serverRow.rows[0]) return false;

  const roleResult = await pool.query(
    `SELECT EXISTS(
       SELECT 1 FROM user_roles ur JOIN roles r ON r.id = ur.role_id
       WHERE ur.tenant_id = $1 AND ur.user_id = $2
         AND r.name IN ('Super Administrator','Administrator','Server Administrator')
     ) AS allowed`,
    [tenantId, userId],
  );
  if (roleResult.rows[0]?.allowed) return true;

  const access = await pool.query(
    `SELECT 1 FROM server_permissions
     WHERE tenant_id = $1 AND user_id = $2 AND server_id = $3
     LIMIT 1`,
    [tenantId, userId, serverId],
  );
  return Boolean(access.rows[0]);
}

export function registerMetricsWebSocketGateway(
  app: FastifyInstance,
  pool: Pool,
  subscriber: RedisSubscriberLike,
) {
  const wss = new WebSocketServer({ noServer: true });
  const channelSubscribers = new Map<string, Set<WebSocket>>();
  const socketChannels = new Map<WebSocket, Set<string>>();

  subscriber.on('message', (channel, message) => {
    const clients = channelSubscribers.get(channel);
    if (!clients) return;
    for (const ws of clients) {
      if (ws.readyState === WebSocket.OPEN) {
        ws.send(message);
      }
    }
  });

  async function addSubscription(ws: WebSocket, serverId: string) {
    const channel = `metrics:${serverId}`;
    let clients = channelSubscribers.get(channel);
    const isFirst = !clients || clients.size === 0;
    if (!clients) {
      clients = new Set();
      channelSubscribers.set(channel, clients);
    }
    clients.add(ws);

    let channels = socketChannels.get(ws);
    if (!channels) {
      channels = new Set();
      socketChannels.set(ws, channels);
    }
    channels.add(channel);

    if (isFirst) {
      await subscriber.subscribe(channel);
    }
  }

  async function removeSubscription(ws: WebSocket, channel: string) {
    const clients = channelSubscribers.get(channel);
    if (clients) {
      clients.delete(ws);
      if (clients.size === 0) {
        channelSubscribers.delete(channel);
        await subscriber.unsubscribe(channel).catch(() => undefined);
      }
    }
    socketChannels.get(ws)?.delete(channel);
  }

  async function cleanupSocket(ws: WebSocket) {
    const channels = socketChannels.get(ws);
    if (!channels) return;
    for (const channel of [...channels]) {
      await removeSubscription(ws, channel);
    }
    socketChannels.delete(ws);
  }

  app.server.on('upgrade', (request, socket, head) => {
    const url = new URL(request.url ?? '/', 'http://localhost');
    if (url.pathname !== '/ws/metrics') return;

    void (async () => {
      const token = extractAccessToken(request);
      if (!token) {
        rejectUpgrade(socket, 401, 'Unauthorized');
        return;
      }

      let userId: string;
      let tenantId: string;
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
      } catch {
        rejectUpgrade(socket, 401, 'Unauthorized');
        return;
      }

      const canRead = await hasReadPermission(pool, tenantId, userId);
      if (!canRead) {
        rejectUpgrade(socket, 403, 'Forbidden');
        return;
      }

      const requestedIds: string[] = [];
      const single = url.searchParams.get('serverId');
      const multiple = url.searchParams.get('serverIds');
      if (single) requestedIds.push(single);
      if (multiple) {
        for (const id of multiple.split(',')) {
          if (id.trim()) requestedIds.push(id.trim());
        }
      }

      for (const id of requestedIds) {
        if (!uuidSchema.safeParse(id).success) {
          rejectUpgrade(socket, 400, 'Bad Request');
          return;
        }
        const allowed = await hasServerReadAccess(pool, tenantId, userId, id);
        if (!allowed) {
          rejectUpgrade(socket, 403, 'Forbidden');
          return;
        }
      }

      wss.handleUpgrade(request, socket, head, (ws) => {
        void (async () => {
          for (const id of requestedIds) {
            await addSubscription(ws, id);
            if (ws.readyState === WebSocket.OPEN) {
              ws.send(JSON.stringify({ type: 'subscribed', serverId: id }));
            }
          }

          ws.on('message', (raw) => {
            void (async () => {
              let parsedJson: unknown;
              try {
                parsedJson = JSON.parse(raw.toString('utf8'));
              } catch {
                ws.send(
                  JSON.stringify({
                    type: 'error',
                    code: 'invalid_json',
                    message: 'Invalid JSON payload',
                  }),
                );
                return;
              }
              const parsed = clientCommandSchema.safeParse(parsedJson);
              if (!parsed.success) {
                ws.send(
                  JSON.stringify({
                    type: 'error',
                    code: 'invalid_command',
                    message: 'Expected subscribe or unsubscribe action',
                  }),
                );
                return;
              }

              const ids = [
                ...(parsed.data.serverId ? [parsed.data.serverId] : []),
                ...(parsed.data.serverIds ?? []),
              ];
              for (const serverId of ids) {
                if (!uuidSchema.safeParse(serverId).success) {
                  ws.send(
                    JSON.stringify({
                      type: 'error',
                      code: 'invalid_server_id',
                      serverId,
                      message: 'Invalid serverId',
                    }),
                  );
                  continue;
                }
                if (parsed.data.action === 'unsubscribe') {
                  await removeSubscription(ws, `metrics:${serverId}`);
                  ws.send(JSON.stringify({ type: 'unsubscribed', serverId }));
                  continue;
                }

                const allowed = await hasServerReadAccess(pool, tenantId, userId, serverId);
                if (!allowed) {
                  ws.send(
                    JSON.stringify({
                      type: 'error',
                      code: 'forbidden',
                      serverId,
                      message: 'No access to this server',
                    }),
                  );
                  continue;
                }
                await addSubscription(ws, serverId);
                ws.send(JSON.stringify({ type: 'subscribed', serverId }));
              }
            })();
          });

          ws.on('close', () => {
            void cleanupSocket(ws);
          });
        })();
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
      await subscriber.quit().catch(() => undefined);
    },
  };
}
