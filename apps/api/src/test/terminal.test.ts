import crypto from 'node:crypto';
import EventEmitter from 'node:events';
import Fastify from 'fastify';
import type { Pool } from 'pg';
import { describe, expect, it } from 'vitest';
import { WebSocket } from 'ws';
import { signAccessToken } from '../auth/auth.js';
import type { CredentialPlaintext, CredentialsService } from '../credentials/credentials.js';
import { registerTerminalRoutes, type SshClientLike, type SshShellStream } from '../terminal/ws.js';

class FakeSshStream extends EventEmitter implements SshShellStream {
  stderr = new EventEmitter();
  written: Buffer[] = [];
  windows: Array<{ rows: number; cols: number }> = [];
  ended = false;

  write(data: Buffer | string): boolean {
    const buf = Buffer.isBuffer(data) ? data : Buffer.from(data, 'utf8');
    this.written.push(buf);
    // Echo back to verify bidirectional PTY stream.
    this.emit('data', buf);
    return true;
  }

  setWindow(rows: number, cols: number): void {
    this.windows.push({ rows, cols });
  }

  end(): void {
    if (!this.ended) {
      this.ended = true;
      this.emit('close');
    }
  }
}

class FakeSshClient extends EventEmitter implements SshClientLike {
  lastConnectConfig: Record<string, unknown> | null = null;
  lastWindow: { term: string; cols: number; rows: number } | null = null;
  stream = new FakeSshStream();

  connect(config: Record<string, unknown>): void {
    this.lastConnectConfig = config;
    queueMicrotask(() => this.emit('ready'));
  }

  shell(
    window: { term: string; cols: number; rows: number },
    callback: (error: Error | undefined, stream: SshShellStream) => void,
  ): void {
    this.lastWindow = window;
    callback(undefined, this.stream);
  }

  end(): void {
    this.stream.end();
  }
}

describe('/ws/terminal SSH PTY gateway', () => {
  const tenantId = '00000000-0000-4000-8000-000000000010';
  const server1Id = '00000000-0000-4000-8000-000000000021';
  const server2Id = '00000000-0000-4000-8000-000000000022';
  const deniedServerId = '00000000-0000-4000-8000-000000000023';
  const operatorId = '00000000-0000-4000-8000-000000000002';
  const readonlyId = '00000000-0000-4000-8000-000000000003';

  function createHarness(opts: { idleTimeoutMs: number; maxSessionMs: number }) {
    const sshSessions = new Map<string, Record<string, unknown>>();
    const auditLogs: Array<Record<string, unknown>> = [];
    const sshClients: FakeSshClient[] = [];

    const fakeDbClient = {
      async query(sql: string, params: unknown[] = []) {
        if (sql.includes('INSERT INTO ssh_sessions')) {
          sshSessions.set(String(params[0]), {
            id: params[0],
            tenant_id: params[1],
            server_id: params[2],
            user_id: params[3],
            status: 'active',
            cols: params[4],
            rows: params[5],
          });
          return { rows: [] };
        }
        if (sql.includes('UPDATE ssh_sessions')) {
          const existing = sshSessions.get(String(params[1])) ?? {};
          sshSessions.set(String(params[1]), {
            ...existing,
            status: params[2],
            cols: params[3],
            rows: params[4],
            bytes_in: params[5],
            bytes_out: params[6],
            close_reason: params[8],
          });
          return { rows: [] };
        }
        if (sql.includes('SELECT entry_hash FROM audit_logs')) {
          const last = auditLogs[auditLogs.length - 1];
          return { rows: last ? [{ entry_hash: last.entry_hash }] : [] };
        }
        if (sql.includes('SELECT COALESCE(MAX(sequence_no), 0) + 1')) {
          return { rows: [{ sequence: auditLogs.length + 1 }] };
        }
        if (sql.includes('INSERT INTO audit_logs')) {
          auditLogs.push({
            tenant_id: params[0],
            actor_id: params[1],
            action: params[2],
            resource_type: params[3],
            resource_id: params[4],
            metadata: JSON.parse(String(params[5])),
            previous_hash: params[6],
            entry_hash: params[7],
            sequence_no: params[8],
          });
          return { rows: [] };
        }
        return { rows: [] };
      },
      release() {},
    };

    const mockPool = {
      connect: async () => fakeDbClient,
      query: async (sql: string, params: unknown[] = []) => {
        if (sql.includes('AND p.name = $3')) {
          const userId = String(params[1]);
          return { rows: userId === operatorId ? [{ '?column?': 1 }] : [] };
        }
        if (sql.includes('SELECT 1 FROM servers WHERE tenant_id = $1 AND id = $2')) {
          return { rows: [{ '?column?': 1 }] };
        }
        if (sql.includes('SELECT EXISTS(')) {
          return { rows: [{ allowed: false }] };
        }
        if (sql.includes('FROM server_permissions')) {
          const serverId = String(params[2]);
          const allowed = serverId === server1Id || serverId === server2Id;
          return { rows: allowed ? [{ '?column?': 1 }] : [] };
        }
        if (sql.includes('SELECT id, name, hostname, port, username')) {
          const id = String(params[1]);
          return {
            rows: [
              {
                id,
                name: id === server1Id ? 'ubuntu-target' : 'rocky-target',
                hostname: id === server1Id ? 'ubuntu-target' : 'rocky-target',
                port: 22,
                username: 'testuser',
                host_key_fingerprint: null,
              },
            ],
          };
        }
        if (sql.includes('FROM ssh_sessions s')) {
          return { rows: [...sshSessions.values()] };
        }
        return { rows: [] };
      },
    } as unknown as Pool;

    const fakeCredentials = {
      useCredential: async <T>(_serverId: string, cb: (cred: CredentialPlaintext) => Promise<T>) =>
        cb({ type: 'password', password: 'super-secret-password' }),
    } as unknown as CredentialsService;

    const app = Fastify();
    const gateway = registerTerminalRoutes(app, mockPool, fakeCredentials, {
      idleTimeoutMs: opts.idleTimeoutMs,
      maxSessionMs: opts.maxSessionMs,
      createSshClient: () => {
        const c = new FakeSshClient();
        sshClients.push(c);
        return c;
      },
    });

    return { app, gateway, sshSessions, auditLogs, sshClients };
  }

  it('rejects unauthenticated, missing server:terminal permission, and missing server-level access', async () => {
    const h = createHarness({ idleTimeoutMs: 5000, maxSessionMs: 30000 });
    await h.app.listen({ host: '127.0.0.1', port: 0 });
    const port = (h.app.server.address() as { port: number }).port;

    const unauth = await new Promise<number>((resolve) => {
      const ws = new WebSocket(`ws://127.0.0.1:${port}/ws/terminal?serverId=${server1Id}`);
      ws.on('unexpected-response', (_req, res) => resolve(res.statusCode ?? 0));
      ws.on('error', () => undefined);
    });
    expect(unauth).toBe(401);

    const readonlyJwt = await signAccessToken({
      id: readonlyId,
      tenantId,
      email: 'readonly@serverhub.local',
    });
    const noPerm = await new Promise<number>((resolve) => {
      const ws = new WebSocket(`ws://127.0.0.1:${port}/ws/terminal?serverId=${server1Id}`, {
        headers: { Authorization: `Bearer ${readonlyJwt}` },
      });
      ws.on('unexpected-response', (_req, res) => resolve(res.statusCode ?? 0));
      ws.on('error', () => undefined);
    });
    expect(noPerm).toBe(403);

    const operatorJwt = await signAccessToken({
      id: operatorId,
      tenantId,
      email: 'op@serverhub.local',
    });
    const noServer = await new Promise<number>((resolve) => {
      const ws = new WebSocket(`ws://127.0.0.1:${port}/ws/terminal?serverId=${deniedServerId}`, {
        headers: { Authorization: `Bearer ${operatorJwt}` },
      });
      ws.on('unexpected-response', (_req, res) => resolve(res.statusCode ?? 0));
      ws.on('error', () => undefined);
    });
    expect(noServer).toBe(403);

    expect(h.auditLogs.filter((l) => l.action === 'terminal.denied').length).toBe(2);

    await h.gateway.close();
    await h.app.close();
  });

  it('opens concurrent PTY sessions on two servers, resizes, records ssh_sessions and audit logs without leaking credentials', async () => {
    const h = createHarness({ idleTimeoutMs: 5000, maxSessionMs: 30000 });
    await h.app.listen({ host: '127.0.0.1', port: 0 });
    const port = (h.app.server.address() as { port: number }).port;
    const operatorJwt = await signAccessToken({
      id: operatorId,
      tenantId,
      email: 'op@serverhub.local',
    });

    const connectTab = async (serverId: string) => {
      const controls: Array<Record<string, unknown>> = [];
      const outputs: string[] = [];
      const ws = await new Promise<WebSocket>((resolve, reject) => {
        const socket = new WebSocket(
          `ws://127.0.0.1:${port}/ws/terminal?serverId=${serverId}&cols=100&rows=32`,
          { headers: { Cookie: `serverhub_access=${operatorJwt}` } },
        );
        socket.binaryType = 'arraybuffer';
        socket.on('open', () => resolve(socket));
        socket.on('error', reject);
        socket.on('message', (data, isBinary) => {
          if (isBinary) {
            outputs.push(Buffer.from(data as ArrayBuffer).toString('utf8'));
          } else {
            controls.push(JSON.parse(data.toString('utf8')));
          }
        });
      });
      return { ws, controls, outputs };
    };

    const tab1 = await connectTab(server1Id);
    const tab2 = await connectTab(server2Id);
    await new Promise((r) => setTimeout(r, 80));

    expect(h.sshClients.length).toBe(2);
    expect(h.sshClients[0]!.lastWindow).toEqual({ term: 'xterm-256color', cols: 100, rows: 32 });
    expect(tab1.controls.some((c) => c.status === 'connected')).toBe(true);
    expect(tab2.controls.some((c) => c.status === 'connected')).toBe(true);

    tab1.ws.send(JSON.stringify({ type: 'input', data: 'top\n' }));
    tab1.ws.send(JSON.stringify({ type: 'resize', cols: 140, rows: 44 }));
    tab2.ws.send(JSON.stringify({ type: 'input', data: 'vim\n' }));
    await new Promise((r) => setTimeout(r, 80));

    expect(tab1.outputs.join('')).toContain('top\n');
    expect(tab2.outputs.join('')).toContain('vim\n');
    expect(h.sshClients[0]!.stream.windows).toContainEqual({ cols: 140, rows: 44 });

    tab1.ws.close(1000, 'done');
    tab2.ws.close(1000, 'done');
    await new Promise((r) => setTimeout(r, 80));

    expect(h.sshSessions.size).toBe(2);
    for (const sess of h.sshSessions.values()) {
      expect(sess.status).toBe('closed');
    }

    const openLogs = h.auditLogs.filter((l) => l.action === 'terminal.open');
    const closeLogs = h.auditLogs.filter((l) => l.action === 'terminal.close');
    expect(openLogs.length).toBe(2);
    expect(closeLogs.length).toBe(2);

    // Ensure server-side SSH password never appears in WS messages or audit logs.
    const serialized = JSON.stringify({
      t1: tab1.controls,
      t2: tab2.controls,
      logs: h.auditLogs,
    });
    expect(serialized).not.toContain('super-secret-password');

    // Verify hash chain integrity across audit logs.
    let prev = 'GENESIS';
    for (const row of h.auditLogs) {
      expect(row.previous_hash).toBe(prev);
      const expectedHash = crypto
        .createHash('sha256')
        .update(
          JSON.stringify({
            tenantId: row.tenant_id,
            actorId: row.actor_id,
            method: 'OTHER',
            url: row.action,
            status: (row.metadata as { status?: number }).status ?? 0,
            sequenceNo: row.sequence_no,
            previousHash: row.previous_hash,
          }),
        )
        .digest('hex');
      expect(row.entry_hash).toBe(expectedHash);
      prev = String(row.entry_hash);
    }

    await h.gateway.close();
    await h.app.close();
  });

  it('enforces idle timeout and maximum session length', async () => {
    const idleHarness = createHarness({ idleTimeoutMs: 120, maxSessionMs: 10000 });
    await idleHarness.app.listen({ host: '127.0.0.1', port: 0 });
    const idlePort = (idleHarness.app.server.address() as { port: number }).port;
    const jwt = await signAccessToken({
      id: operatorId,
      tenantId,
      email: 'op@serverhub.local',
    });

    const idleCloseCode = await new Promise<number>((resolve) => {
      const ws = new WebSocket(`ws://127.0.0.1:${idlePort}/ws/terminal?serverId=${server1Id}`, {
        headers: { Authorization: `Bearer ${jwt}` },
      });
      ws.on('close', (code) => resolve(code));
    });
    expect(idleCloseCode).toBe(4008);
    expect([...idleHarness.sshSessions.values()][0]?.status).toBe('idle_timeout');
    await idleHarness.gateway.close();
    await idleHarness.app.close();

    const maxHarness = createHarness({ idleTimeoutMs: 10000, maxSessionMs: 150 });
    await maxHarness.app.listen({ host: '127.0.0.1', port: 0 });
    const maxPort = (maxHarness.app.server.address() as { port: number }).port;

    const maxCloseCode = await new Promise<number>((resolve) => {
      const ws = new WebSocket(`ws://127.0.0.1:${maxPort}/ws/terminal?serverId=${server1Id}`, {
        headers: { Authorization: `Bearer ${jwt}` },
      });
      const keepActive = setInterval(() => {
        if (ws.readyState === WebSocket.OPEN) {
          ws.send(JSON.stringify({ type: 'input', data: 'a' }));
        }
      }, 30);
      ws.on('close', (code) => {
        clearInterval(keepActive);
        resolve(code);
      });
    });
    expect(maxCloseCode).toBe(4009);
    expect([...maxHarness.sshSessions.values()][0]?.status).toBe('max_duration');
    await maxHarness.gateway.close();
    await maxHarness.app.close();
  });
});
