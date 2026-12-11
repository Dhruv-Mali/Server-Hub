import Fastify from 'fastify';
import type { Pool } from 'pg';
import { describe, expect, it } from 'vitest';
import { DEFAULT_ROLE_MATRIX } from '@serverhub/shared';
import { signAccessToken, verifyAccessToken } from '../auth/auth.js';
import type { CredentialPlaintext, CredentialsService } from '../credentials/credentials.js';
import { registerEndpointRoutes } from '../endpoints/routes.js';
import { parseEndpointProbeOutput, validateEndpointInput } from '../endpoints/service.js';
import type { SshCommandRunner } from '../system/ssh.js';
import { CommandValidationError } from '../system/templates.js';

describe('HTTP and TCP endpoint health checks', () => {
  it('validates HTTP/TCP targets cleanly and blocks unsafe input', () => {
    expect(
      validateEndpointInput({
        name: 'Tomcat',
        checkType: 'http',
        target: 'http://localhost:8080',
        expectedStatus: 200,
      }),
    ).toMatchObject({ checkType: 'http', target: 'http://localhost:8080/', expectedStatus: 200 });

    expect(
      validateEndpointInput({
        name: 'Solr Port',
        checkType: 'tcp',
        target: '8983',
      }),
    ).toMatchObject({ checkType: 'tcp', target: '127.0.0.1:8983' });

    expect(() =>
      validateEndpointInput({ name: 'Bad', checkType: 'http', target: 'ftp://example.com' }),
    ).toThrow(CommandValidationError);
    expect(() =>
      validateEndpointInput({ name: 'Bad', checkType: 'tcp', target: '8080; id' }),
    ).toThrow(CommandValidationError);

    expect(parseEndpointProbeOutput('http', 200, 'CURL|0|200|0.014\n', '')).toEqual({
      status: 'up',
      statusCode: 200,
      latencyMs: 14,
      error: null,
    });
    expect(parseEndpointProbeOutput('http', 200, 'CURL|0|502|0.009\n', '')).toMatchObject({
      status: 'down',
      statusCode: 502,
    });
    expect(parseEndpointProbeOutput('tcp', 200, 'TCP|UP|3\n', '')).toEqual({
      status: 'up',
      statusCode: null,
      latencyMs: 3,
      error: null,
    });
  });

  it('creates, probes, lists, deletes endpoints and enforces RBAC + audit logs', async () => {
    const tenantId = '00000000-0000-4000-8000-000000000010';
    const serverId = '00000000-0000-4000-8000-000000000021';
    const operatorId = '00000000-0000-4000-8000-000000000002';
    const readonlyId = '00000000-0000-4000-8000-000000000003';
    const auditLogs: Array<Record<string, unknown>> = [];
    const store: Array<Record<string, unknown>> = [];

    const roleMap: Record<string, string[]> = {
      [operatorId]: [...(DEFAULT_ROLE_MATRIX.Operator ?? [])],
      [readonlyId]: [...(DEFAULT_ROLE_MATRIX['Read-only User'] ?? [])],
    };

    const fakeDbClient = {
      async query(sql: string, params: unknown[] = []) {
        if (sql.includes('SELECT entry_hash FROM audit_logs')) return { rows: [] };
        if (sql.includes('SELECT COALESCE(MAX(sequence_no), 0) + 1')) {
          return { rows: [{ sequence: auditLogs.length + 1 }] };
        }
        if (sql.includes('INSERT INTO audit_logs')) {
          auditLogs.push({ action: params[2] });
          return { rows: [] };
        }
        return { rows: [] };
      },
      release() {},
    };

    const mockPool = {
      connect: async () => fakeDbClient,
      query: async (sql: string, params: unknown[] = []) => {
        if (sql.includes('SELECT DISTINCT p.name')) {
          return { rows: (roleMap[String(params[1])] ?? []).map((name) => ({ name })) };
        }
        if (sql.includes('SELECT EXISTS(')) return { rows: [{ allowed: false }] };
        if (sql.includes('FROM server_permissions')) return { rows: [{ '?column?': 1 }] };
        if (sql.includes('SELECT id, hostname, port, username, host_key_fingerprint')) {
          return {
            rows: [
              {
                id: serverId,
                hostname: '10.0.0.109',
                port: 22,
                username: 'dspace',
                host_key_fingerprint: null,
              },
            ],
          };
        }
        if (sql.includes('INSERT INTO server_endpoints')) {
          const row = {
            id: '00000000-0000-4000-8000-000000000088',
            tenant_id: params[0],
            server_id: params[1],
            name: params[2],
            check_type: params[3],
            target: params[4],
            expected_status: params[5],
            last_status: 'unknown',
            last_status_code: null,
            last_latency_ms: null,
            last_error: null,
            last_checked_at: null,
          };
          store.push(row);
          return { rows: [row] };
        }
        if (sql.includes('UPDATE server_endpoints')) {
          const row = store.find((r) => r.id === params[1]);
          if (!row) return { rows: [] };
          row.last_status = params[2];
          row.last_status_code = params[3];
          row.last_latency_ms = params[4];
          row.last_error = params[5];
          row.last_checked_at = new Date().toISOString();
          return { rows: [row] };
        }
        if (sql.includes('FROM server_endpoints') && sql.includes('ORDER BY name ASC')) {
          return { rows: store };
        }
        if (sql.includes('FROM server_endpoints') && sql.includes('AND id = $3')) {
          const row = store.find((r) => r.id === params[2]);
          return { rows: row ? [row] : [] };
        }
        if (sql.includes('DELETE FROM server_endpoints')) {
          const idx = store.findIndex((r) => r.id === params[2]);
          if (idx === -1) return { rows: [] };
          const [removed] = store.splice(idx, 1);
          return { rows: [{ id: removed!.id, name: removed!.name }] };
        }
        return { rows: [] };
      },
    } as unknown as Pool;

    const fakeCredentials = {
      useCredential: async <T>(_sid: string, cb: (cred: CredentialPlaintext) => Promise<T>) =>
        cb({ type: 'password', password: 'pw' }),
    } as unknown as CredentialsService;

    const runner: SshCommandRunner = async () => ({
      exitCode: 0,
      stderr: '',
      stdout: 'CURL|0|200|0.012\n',
    });

    const app = Fastify();
    app.addHook('onRequest', async (request, reply) => {
      const auth = request.headers.authorization;
      if (!auth?.startsWith('Bearer ')) return reply.status(401).send({ error: 'Unauthorized' });
      const verified = await verifyAccessToken(auth.slice(7));
      request.serverAuth = {
        id: String(verified.payload.sub),
        tenantId: String(verified.payload.tenantId),
        email: String(verified.payload.email ?? ''),
      };
    });
    registerEndpointRoutes(app, mockPool, fakeCredentials, { commandRunner: runner });

    const opToken = await signAccessToken({ id: operatorId, tenantId, email: 'op@test.local' });
    const roToken = await signAccessToken({ id: readonlyId, tenantId, email: 'ro@test.local' });

    try {
      const roCreate = await app.inject({
        method: 'POST',
        url: `/servers/${serverId}/endpoints`,
        headers: { Authorization: `Bearer ${roToken}` },
        payload: { name: 'Web', checkType: 'http', target: 'http://localhost:8080' },
      });
      expect(roCreate.statusCode).toBe(403);

      const createRes = await app.inject({
        method: 'POST',
        url: `/servers/${serverId}/endpoints`,
        headers: { Authorization: `Bearer ${opToken}` },
        payload: { name: 'Tomcat Health', checkType: 'http', target: 'http://localhost:8080' },
      });
      expect(createRes.statusCode).toBe(201);
      expect(createRes.json()).toMatchObject({
        name: 'Tomcat Health',
        last_status: 'up',
        last_status_code: 200,
        last_latency_ms: 12,
      });

      const listRes = await app.inject({
        method: 'GET',
        url: `/servers/${serverId}/endpoints`,
        headers: { Authorization: `Bearer ${roToken}` },
      });
      expect(listRes.statusCode).toBe(200);
      expect(listRes.json().endpoints).toHaveLength(1);

      const endpointId = String(createRes.json().id);
      const checkRes = await app.inject({
        method: 'POST',
        url: `/servers/${serverId}/endpoints/${endpointId}/check`,
        headers: { Authorization: `Bearer ${roToken}` },
        payload: {},
      });
      expect(checkRes.statusCode).toBe(200);

      const delRes = await app.inject({
        method: 'DELETE',
        url: `/servers/${serverId}/endpoints/${endpointId}`,
        headers: { Authorization: `Bearer ${opToken}` },
      });
      expect(delRes.statusCode).toBe(200);
      expect(auditLogs.map((a) => a.action)).toEqual(['endpoints.create', 'endpoints.delete']);
    } finally {
      await app.close();
    }
  });
});
