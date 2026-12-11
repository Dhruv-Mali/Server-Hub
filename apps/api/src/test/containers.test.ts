import Fastify from 'fastify';
import type { Pool } from 'pg';
import { describe, expect, it } from 'vitest';
import { DEFAULT_ROLE_MATRIX } from '@serverhub/shared';
import { signAccessToken, verifyAccessToken } from '../auth/auth.js';
import type { CredentialPlaintext, CredentialsService } from '../credentials/credentials.js';
import { registerContainerRoutes } from '../containers/routes.js';
import {
  buildContainerActionCommand,
  buildContainerListCommand,
  parseContainerListOutput,
  validateContainerId,
} from '../containers/templates.js';
import type { SshCommandRunner } from '../system/ssh.js';
import { CommandValidationError } from '../system/templates.js';

describe('Docker & Compose container management', () => {
  it('validates container identifiers and handles non-docker / permission outputs', () => {
    expect(validateContainerId('dspace-web_1')).toBe('dspace-web_1');
    expect(() => validateContainerId('web; rm -rf /')).toThrow(CommandValidationError);
    expect(() => validateContainerId('../escape')).toThrow(CommandValidationError);
    expect(buildContainerListCommand()).toContain('/snap/bin');
    expect(buildContainerActionCommand('dspace-web_1', 'restart', false).command).not.toContain(
      'sudo -n LANG=C',
    );

    expect(parseContainerListOutput('DOCKER_NOT_INSTALLED\n', '', 0)).toMatchObject({
      dockerAvailable: false,
      containers: [],
    });

    expect(parseContainerListOutput('', 'sudo: a password is required', 1)).toMatchObject({
      dockerAvailable: true,
      permissionDenied: true,
    });
  });

  it('lists containers, fetches logs, enforces RBAC, runs start/stop/restart with sudo stdin, and records audit logs', async () => {
    const tenantId = '00000000-0000-4000-8000-000000000010';
    const serverId = '00000000-0000-4000-8000-000000000021';
    const operatorId = '00000000-0000-4000-8000-000000000002';
    const readonlyId = '00000000-0000-4000-8000-000000000003';
    const auditLogs: Array<Record<string, unknown>> = [];
    const executedCommands: string[] = [];
    const receivedStdin: string[] = [];
    let webState = 'running';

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
          auditLogs.push({ action: params[2], metadata: JSON.parse(String(params[5])) });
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
        return { rows: [] };
      },
    } as unknown as Pool;

    const fakeCredentials = {
      useCredential: async <T>(_sid: string, cb: (cred: CredentialPlaintext) => Promise<T>) =>
        cb({ type: 'password', password: 'ssh-password' }),
    } as unknown as CredentialsService;

    const runner: SshCommandRunner = async (_srv, _auth, cmd, _t, _c, stdinText) => {
      executedCommands.push(cmd);
      if (stdinText !== undefined) receivedStdin.push(stdinText);
      if (cmd.includes('docker ps -a')) {
        return {
          exitCode: 0,
          stderr: '',
          stdout: [
            `1234567890abcdef\tdspace-angular\tdspace/dspace-angular:latest\t${webState}\tUp 2 hours\t0.0.0.0:4000->4000/tcp\tdspace\tangular`,
            'abcdef1234567890\tsolr-prod\tsolr:9\texited\tExited (0) 1 hour ago\t\tdspace\tsolr',
          ].join('\n'),
        };
      }
      if (cmd.includes("docker stop 'dspace-angular'")) {
        webState = 'exited';
        return { exitCode: 0, stdout: 'dspace-angular\n', stderr: '' };
      }
      if (cmd.includes("docker logs --tail 50 --timestamps 'dspace-angular'")) {
        return { exitCode: 0, stdout: '2026-12-11T10:00:00Z Listening on :4000\n', stderr: '' };
      }
      return { exitCode: 1, stdout: '', stderr: 'unexpected command' };
    };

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
    registerContainerRoutes(app, mockPool, fakeCredentials, { commandRunner: runner });

    const opToken = await signAccessToken({ id: operatorId, tenantId, email: 'op@test.local' });
    const roToken = await signAccessToken({ id: readonlyId, tenantId, email: 'ro@test.local' });

    try {
      const listRes = await app.inject({
        method: 'GET',
        url: `/servers/${serverId}/containers`,
        headers: { Authorization: `Bearer ${roToken}` },
      });
      expect(listRes.statusCode).toBe(200);
      expect(listRes.json().containers).toHaveLength(2);
      expect(listRes.json().containers[0]).toMatchObject({
        name: 'dspace-angular',
        composeProject: 'dspace',
        composeService: 'angular',
      });

      const roStop = await app.inject({
        method: 'POST',
        url: `/servers/${serverId}/containers/dspace-angular/stop`,
        headers: { Authorization: `Bearer ${roToken}` },
        payload: {},
      });
      expect(roStop.statusCode).toBe(403);

      const stopRes = await app.inject({
        method: 'POST',
        url: `/servers/${serverId}/containers/dspace-angular/stop`,
        headers: { Authorization: `Bearer ${opToken}` },
        payload: { sudoPassword: 'custom-docker-pw' },
      });
      expect(stopRes.statusCode).toBe(200);
      expect(receivedStdin).toContain('custom-docker-pw\n');
      expect(JSON.stringify(executedCommands)).not.toContain('custom-docker-pw');
      expect(auditLogs.some((l) => l.action === 'containers.stop')).toBe(true);

      const logsRes = await app.inject({
        method: 'GET',
        url: `/servers/${serverId}/containers/dspace-angular/logs?lines=50`,
        headers: { Authorization: `Bearer ${roToken}` },
      });
      expect(logsRes.statusCode).toBe(200);
      expect(logsRes.json().rawLogs).toContain('Listening on :4000');
    } finally {
      await app.close();
    }
  });
});
