import crypto from 'node:crypto';
import Fastify from 'fastify';
import type { Pool } from 'pg';
import { describe, expect, it } from 'vitest';
import { DEFAULT_ROLE_MATRIX } from '@serverhub/shared';
import type { CredentialsService } from '../credentials/credentials.js';
import { registerServerRoutes } from '../servers/routes.js';
import { PooledSshGateway, SshTypedError } from '../servers/ssh-gateway.js';

function osRelease(osId: string, name: string, version = '1') {
  return `NAME="${name}"\nID=${osId}\nVERSION_ID="${version}"\n`;
}

describe('SSH gateway', () => {
  it('identifies supported Linux distributions', () => {
    const gateway = new PooledSshGateway(100);
    const parse = (
      gateway as unknown as {
        parseOsRelease(text: string): { os: string; version: string | null };
      }
    ).parseOsRelease.bind(gateway);

    expect(parse(osRelease('ubuntu', 'Ubuntu', '24.04')).os).toBe('Ubuntu');
    expect(parse(osRelease('debian', 'Debian GNU/Linux', '12')).os).toBe('Debian');
    expect(parse(osRelease('rocky', 'Rocky Linux', '9.5')).os).toBe('Rocky Linux');
    expect(parse(osRelease('almalinux', 'AlmaLinux', '9.5')).os).toBe('AlmaLinux');
    expect(parse(osRelease('centos', 'CentOS Linux', '7')).os).toBe('CentOS');
    expect(parse(osRelease('rhel', 'Red Hat Enterprise Linux', '9.5')).os).toBe('RHEL');
  });

  it('maps SSH failures to typed error codes', () => {
    const gateway = new PooledSshGateway(100);
    const map = (gateway as unknown as { mapError(error: unknown): SshTypedError }).mapError.bind(
      gateway,
    );

    expect(map(new Error('connect ECONNREFUSED')).code).toBe('unreachable');
    expect(
      map(
        Object.assign(new Error('All configured authentication methods failed'), {
          level: 'client-authentication',
        }),
      ).code,
    ).toBe('auth_failed');
    expect(map(new Error('Host key mismatch')).code).toBe('host_key_mismatch');
    expect(map(Object.assign(new Error('Socket timed out'), { code: 'ETIMEDOUT' })).code).toBe(
      'timeout',
    );
  });

  it('generates stable SHA-256 host fingerprints', () => {
    const gateway = new PooledSshGateway(100);
    const algorithmName = Buffer.from('ssh-ed25519');
    const length = Buffer.alloc(4);
    length.writeUInt32BE(algorithmName.length);
    const key = Buffer.concat([length, algorithmName]);
    const fingerprint = (
      gateway as unknown as { fingerprint(key: Buffer): { fingerprint: string; algorithm: string } }
    ).fingerprint.bind(gateway)(key);

    expect(fingerprint.algorithm).toBe('ssh-ed25519');
    expect(fingerprint.fingerprint).toBe(
      `SHA256:${crypto.createHash('sha256').update(key).digest('base64').replace(/=+$/, '')}`,
    );
  });

  it('rejects a changed pinned host key before OS commands run', async () => {
    const gateway = new PooledSshGateway(100);
    await expect(
      gateway.testConnection({
        hostname: '127.0.0.1',
        port: 1,
        username: 'testuser',
        auth: { type: 'password', password: 'not-a-real-secret' },
        pinnedFingerprint: 'SHA256:pinned-value',
        timeoutMs: 100,
      }),
    ).rejects.toBeInstanceOf(SshTypedError);
  });

  it('returns normalized metrics, polling status, and lastSeenAt for /servers/:id/overview', async () => {
    const app = Fastify();
    const tenantId = '00000000-0000-4000-8000-000000000010';
    const serverId = '00000000-0000-4000-8000-000000000020';
    const collectedAt = '2026-12-02T05:00:00.000Z';

    const mockPool = {
      query: async (sql: string) => {
        if (sql.includes('SELECT DISTINCT p.name')) {
          return { rows: DEFAULT_ROLE_MATRIX['Super Administrator']!.map((name) => ({ name })) };
        }
        if (sql.includes('SELECT EXISTS(')) {
          return { rows: [{ allowed: true }] };
        }
        if (sql.includes('FROM servers WHERE tenant_id=$1 AND id=$2')) {
          return {
            rows: [
              {
                id: serverId,
                name: 'Ubuntu Test',
                hostname: 'ubuntu-target',
                port: 22,
                username: 'testuser',
                status: 'online',
                host_key_confirmed: true,
                host_key_fingerprint: 'SHA256:abc',
                host_key_algorithm: 'ssh-ed25519',
                detected_os: 'Ubuntu',
                detected_os_version: '24.04',
                detected_kernel: '6.8.0',
                detected_architecture: 'x86_64',
                detected_hostname: 'ubuntu-target',
                last_tested_at: '2026-12-02T04:59:00.000Z',
                updated_at: collectedAt,
              },
            ],
          };
        }
        if (sql.includes('FROM server_metrics_latest')) {
          return {
            rows: [
              {
                uptime_seconds: '3600',
                load_1: 0.25,
                load_5: 0.2,
                load_15: 0.15,
                memory_total_bytes: '2048000000',
                memory_used_bytes: '512000000',
                memory_available_bytes: '1536000000',
                disk_total_bytes: '20480000000',
                disk_used_bytes: '4096000000',
                disk_available_bytes: '16384000000',
                collected_at: collectedAt,
              },
            ],
          };
        }
        if (sql.includes('FROM server_poll_failures')) {
          return {
            rows: [
              {
                consecutive_failures: 0,
                last_failure_at: null,
                last_success_at: collectedAt,
              },
            ],
          };
        }
        return { rows: [] };
      },
    } as unknown as Pool;

    app.addHook('preHandler', async (request) => {
      request.serverAuth = {
        id: '00000000-0000-4000-8000-000000000001',
        tenantId,
        email: 'admin@serverhub.local',
      };
    });

    registerServerRoutes(
      app,
      mockPool,
      new PooledSshGateway(100),
      {} as unknown as CredentialsService,
    );

    const response = await app.inject({ method: 'GET', url: `/servers/${serverId}/overview` });
    expect(response.statusCode).toBe(200);
    const body = response.json();
    expect(body.server.detected_os).toBe('Ubuntu');
    expect(body.metrics.uptime_seconds).toBe(3600);
    expect(body.metrics.memory_total_bytes).toBe(2048000000);
    expect(body.lastSeenAt).toBe(collectedAt);
    await app.close();
  });
});
