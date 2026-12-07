import EventEmitter from 'node:events';
import type { IncomingMessage } from 'node:http';
import type { Duplex } from 'node:stream';
import type { FastifyInstance } from 'fastify';
import type { Pool } from 'pg';
import { WebSocket, WebSocketServer } from 'ws';
import { z } from 'zod';
import { verifyAccessToken } from '../auth/auth.js';
import { hasReadPermission, hasServerReadAccess } from '../metrics/ws.js';

export interface TransferProgressEvent {
  type: 'transfer_progress';
  transferId: string;
  serverId: string;
  tenantId: string;
  direction: 'upload' | 'download';
  filename: string;
  path: string;
  status: 'running' | 'completed' | 'failed';
  bytesTransferred: number;
  totalBytes: number | null;
  percent: number | null;
  error?: string;
  timestamp: string;
}

export class TransferProgressBus extends EventEmitter {
  publish(event: TransferProgressEvent) {
    this.emit(`server:${event.serverId}`, event);
  }

  subscribe(serverId: string, listener: (event: TransferProgressEvent) => void): () => void {
    const channel = `server:${serverId}`;
    this.on(channel, listener);
    return () => this.off(channel, listener);
  }
}

const uuidSchema = z.string().uuid();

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

export function registerTransfersWebSocketGateway(
  app: FastifyInstance,
  pool: Pool,
  bus: TransferProgressBus,
) {
  const wss = new WebSocketServer({ noServer: true });

  app.server.on('upgrade', (request, socket, head) => {
    const url = new URL(request.url ?? '/', 'http://localhost');
    if (url.pathname !== '/ws/transfers') return;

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

      const initialServerId = url.searchParams.get('serverId');
      if (initialServerId) {
        if (!uuidSchema.safeParse(initialServerId).success) {
          rejectUpgrade(socket, 400, 'Bad Request');
          return;
        }
        const allowed = await hasServerReadAccess(pool, tenantId, userId, initialServerId);
        if (!allowed) {
          rejectUpgrade(socket, 403, 'Forbidden');
          return;
        }
      }

      wss.handleUpgrade(request, socket, head, (ws) => {
        const unsubs = new Map<string, () => void>();

        const attachServer = (serverId: string) => {
          if (unsubs.has(serverId)) return;
          const unsub = bus.subscribe(serverId, (event) => {
            if (event.tenantId === tenantId && ws.readyState === WebSocket.OPEN) {
              ws.send(JSON.stringify(event));
            }
          });
          unsubs.set(serverId, unsub);
          if (ws.readyState === WebSocket.OPEN) {
            ws.send(JSON.stringify({ type: 'subscribed', serverId }));
          }
        };

        if (initialServerId) {
          attachServer(initialServerId);
        }

        ws.on('message', (raw) => {
          void (async () => {
            let parsed: { action?: string; serverId?: string };
            try {
              parsed = JSON.parse(raw.toString('utf8')) as { action?: string; serverId?: string };
            } catch {
              return;
            }
            if (!parsed.serverId || !uuidSchema.safeParse(parsed.serverId).success) return;
            if (parsed.action === 'unsubscribe') {
              unsubs.get(parsed.serverId)?.();
              unsubs.delete(parsed.serverId);
              return;
            }
            if (parsed.action === 'subscribe') {
              const allowed = await hasServerReadAccess(pool, tenantId, userId, parsed.serverId);
              if (!allowed) {
                ws.send(
                  JSON.stringify({
                    type: 'error',
                    code: 'forbidden',
                    serverId: parsed.serverId,
                    message: 'No access to this server',
                  }),
                );
                return;
              }
              attachServer(parsed.serverId);
            }
          })();
        });

        ws.on('close', () => {
          for (const unsub of unsubs.values()) unsub();
          unsubs.clear();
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
