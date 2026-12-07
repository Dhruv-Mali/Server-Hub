import EventEmitter from 'node:events';
import type { IncomingMessage } from 'node:http';
import type { Duplex } from 'node:stream';
import type { FastifyInstance } from 'fastify';
import type { Pool } from 'pg';
import { WebSocket, WebSocketServer } from 'ws';
import { verifyAccessToken } from '../auth/auth.js';
import { hasReadPermission } from '../metrics/ws.js';

export interface AlertWsEvent {
  type: 'alert_fired' | 'alert_acknowledged' | 'alert_escalated' | 'alert_resolved';
  tenantId: string;
  alert: {
    id: string;
    server_id: string | null;
    server_name?: string;
    metric_key: string;
    severity: string;
    state: 'firing' | 'acknowledged' | 'resolved';
    title: string;
    message: string;
    current_value: number | null;
    threshold: number | null;
    escalation_step?: number;
    fired_at?: string;
  };
  timestamp: string;
}

export class AlertStreamBus extends EventEmitter {
  publish(event: AlertWsEvent) {
    this.emit(`tenant:${event.tenantId}`, event);
  }

  subscribeTenant(tenantId: string, listener: (event: AlertWsEvent) => void): () => void {
    const channel = `tenant:${tenantId}`;
    this.on(channel, listener);
    return () => this.off(channel, listener);
  }
}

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

export function registerAlertsWebSocketGateway(
  app: FastifyInstance,
  pool: Pool,
  bus: AlertStreamBus,
) {
  const wss = new WebSocketServer({ noServer: true });

  app.server.on('upgrade', (request, socket, head) => {
    const url = new URL(request.url ?? '/', 'http://localhost');
    if (url.pathname !== '/ws/alerts') return;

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

      wss.handleUpgrade(request, socket, head, (ws) => {
        const unsub = bus.subscribeTenant(tenantId, (event) => {
          if (ws.readyState === WebSocket.OPEN) {
            ws.send(JSON.stringify(event));
          }
        });
        if (ws.readyState === WebSocket.OPEN) {
          ws.send(JSON.stringify({ type: 'subscribed', tenantId }));
        }
        ws.on('close', () => unsub());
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
