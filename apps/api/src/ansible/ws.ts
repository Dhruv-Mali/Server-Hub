import EventEmitter from 'node:events';
import type { IncomingMessage } from 'node:http';
import type { Duplex } from 'node:stream';
import type { FastifyInstance } from 'fastify';
import type { Pool } from 'pg';
import { WebSocket, WebSocketServer } from 'ws';
import { z } from 'zod';
import { verifyAccessToken } from '../auth/auth.js';

export interface AnsibleLogEvent {
  type: 'ansible_log';
  runId: string;
  tenantId: string;
  mode: 'check' | 'apply';
  stream: 'stdout' | 'stderr';
  chunk: string;
  timestamp: string;
}

export interface AnsibleStatusEvent {
  type: 'ansible_status';
  runId: string;
  tenantId: string;
  playbookId: string | null;
  mode: 'check' | 'apply';
  status: 'pending' | 'running' | 'succeeded' | 'failed';
  exitCode: number | null;
  ephemeralCredsCleaned: boolean;
  stats?: PlayRecapStats;
  approvalToken?: string;
  finishedAt: string | null;
  timestamp: string;
}

export interface PlayRecapHostStats {
  ok: number;
  changed: number;
  unreachable: number;
  failed: number;
  skipped: number;
  rescued: number;
  ignored: number;
}

export interface PlayRecapStats {
  hosts: Record<string, PlayRecapHostStats>;
  totals: {
    ok: number;
    changed: number;
    unreachable: number;
    failed: number;
    skipped: number;
  };
}

export type AnsibleStreamEvent = AnsibleLogEvent | AnsibleStatusEvent;

export class AnsibleStreamBus extends EventEmitter {
  publish(event: AnsibleStreamEvent) {
    this.emit(`run:${event.runId}`, event);
    this.emit(`tenant:${event.tenantId}`, event);
  }

  subscribeRun(runId: string, listener: (event: AnsibleStreamEvent) => void): () => void {
    const channel = `run:${runId}`;
    this.on(channel, listener);
    return () => this.off(channel, listener);
  }

  subscribeTenant(tenantId: string, listener: (event: AnsibleStreamEvent) => void): () => void {
    const channel = `tenant:${tenantId}`;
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

async function hasAnsibleReadPermissions(
  pool: Pool,
  tenantId: string,
  userId: string,
): Promise<boolean> {
  const result = await pool.query(
    `SELECT DISTINCT p.name
     FROM user_roles ur
     JOIN role_permissions rp ON rp.role_id = ur.role_id
     JOIN permissions p ON p.id = rp.permission_id
     WHERE ur.tenant_id = $1 AND ur.user_id = $2`,
    [tenantId, userId],
  );
  const perms = new Set(result.rows.map((r) => String(r.name)));
  return perms.has('servers.read') && perms.has('jobs.read');
}

export function registerAnsibleWebSocketGateway(
  app: FastifyInstance,
  pool: Pool,
  bus: AnsibleStreamBus,
) {
  const wss = new WebSocketServer({ noServer: true });

  app.server.on('upgrade', (request, socket, head) => {
    const url = new URL(request.url ?? '/', 'http://localhost');
    if (url.pathname !== '/ws/ansible') return;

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

      const canRead = await hasAnsibleReadPermissions(pool, tenantId, userId);
      if (!canRead) {
        rejectUpgrade(socket, 403, 'Forbidden');
        return;
      }

      const runIdParam = url.searchParams.get('runId');
      let runIdFilter: string | null = null;
      if (runIdParam) {
        const parsed = uuidSchema.safeParse(runIdParam);
        if (!parsed.success) {
          rejectUpgrade(socket, 400, 'Bad Request');
          return;
        }
        const exists = await pool.query(
          `SELECT id FROM ansible_runs WHERE tenant_id = $1 AND id = $2 LIMIT 1`,
          [tenantId, parsed.data],
        );
        if (!exists.rows[0]) {
          rejectUpgrade(socket, 404, 'Not Found');
          return;
        }
        runIdFilter = parsed.data;
      }

      wss.handleUpgrade(request, socket, head, (ws) => {
        const unsubscribers: Array<() => void> = [];
        const sendEvent = (event: AnsibleStreamEvent) => {
          if (event.tenantId !== tenantId) return;
          if (ws.readyState === WebSocket.OPEN) {
            ws.send(JSON.stringify(event));
          }
        };

        if (runIdFilter) {
          unsubscribers.push(bus.subscribeRun(runIdFilter, sendEvent));
        } else {
          unsubscribers.push(bus.subscribeTenant(tenantId, sendEvent));
        }

        ws.send(
          JSON.stringify({
            type: 'connected',
            runId: runIdFilter,
            timestamp: new Date().toISOString(),
          }),
        );

        ws.on('close', () => {
          for (const unsub of unsubscribers) unsub();
        });
      });
    })();
  });

  return {
    close: async () => {
      await new Promise<void>((resolve) => wss.close(() => resolve()));
    },
  };
}
