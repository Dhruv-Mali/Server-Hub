import Fastify from 'fastify';
import type { Pool } from 'pg';
import { describe, expect, it } from 'vitest';
import { DEFAULT_ROLE_MATRIX } from '@serverhub/shared';
import { signAccessToken, verifyAccessToken } from '../auth/auth.js';
import type { CredentialPlaintext, CredentialsService } from '../credentials/credentials.js';
import type { SshCommandRunner } from '../system/ssh.js';
import { CommandValidationError } from '../system/templates.js';
import { registerWebsiteRoutes } from '../websites/routes.js';
import {
  buildHostedWebsitesScanCommand,
  parseHostedWebsitesOutput,
  validateWebsiteProbeUrl,
} from '../websites/service.js';

describe('Hosted websites discovery (Nginx, Apache, Tomcat, web ports)', () => {
  it('parses Nginx, Apache, Tomcat webapps, and listening web ports cleanly', () => {
    const sampleOut = [
      '---NGINX---',
      '===FILE:/etc/nginx/sites-enabled/dspace.conf===',
      'server {',
      '  listen 443 ssl;',
      '  server_name repo.university.edu www.repo.university.edu;',
      '  location / {',
      '    proxy_pass http://localhost:4000;',
      '  }',
      '}',
      '---APACHE_VHOSTS---',
      'port 80 namevhost library.university.edu (/etc/apache2/sites-enabled/library.conf:1)',
      '---APACHE_FILES---',
      '===FILE:/etc/apache2/sites-enabled/library.conf===',
      '<VirtualHost *:80>',
      '  ServerName library.university.edu',
      '  ServerAlias lib.university.edu',
      '  DocumentRoot /var/www/library',
      '</VirtualHost>',
      '---TOMCAT---',
      '/usr/bin/java -Dcatalina.base=/opt/tomcat',
      '---TOMCAT_APPS---',
      '===TOMCAT_DIR:/opt/tomcat/webapps===',
      'ROOT',
      'server',
      '<Connector port="8080" protocol="HTTP/1.1" />',
      '---PORTS---',
      'LISTEN 0 511 0.0.0.0:8983 0.0.0.0:* users:(("java",pid=900,fd=12))',
      'LISTEN 0 511 10.0.0.109:4000 0.0.0.0:*',
    ].join('\n');

    expect(buildHostedWebsitesScanCommand()).not.toMatch(/LANG=C\s*\(/);

    const sites = parseHostedWebsitesOutput(sampleOut, '10.0.0.109');
    expect(sites.find((s) => s.webServer === 'nginx')).toMatchObject({
      domain: 'repo.university.edu',
      aliases: ['www.repo.university.edu'],
      sslEnabled: true,
      url: 'https://repo.university.edu',
      rootOrTarget: 'Proxy → http://localhost:4000',
    });
    expect(sites.find((s) => s.webServer === 'apache')).toMatchObject({
      domain: 'library.university.edu',
      aliases: ['lib.university.edu'],
      port: 80,
      rootOrTarget: '/var/www/library',
    });
    expect(sites.find((s) => s.webServer === 'tomcat')).toMatchObject({
      port: 8080,
      url: 'http://10.0.0.109:8080/server',
    });
    expect(sites.find((s) => s.webServer === 'app-port')).toMatchObject({
      port: 8983,
      rootOrTarget: 'Listening process: java',
    });
    expect(sites.find((s) => s.port === 4000)).toMatchObject({
      port: 4000,
      webServer: 'app-port',
      rootOrTarget: 'Listening process: web service',
    });

    expect(() => validateWebsiteProbeUrl('file:///etc/passwd')).toThrow(CommandValidationError);
  });

  it('serves /servers/:id/websites and /probe with RBAC enforcement', async () => {
    const tenantId = '00000000-0000-4000-8000-000000000010';
    const serverId = '00000000-0000-4000-8000-000000000021';
    const roId = '00000000-0000-4000-8000-000000000003';

    const mockPool = {
      query: async (sql: string, params: unknown[] = []) => {
        if (sql.includes('SELECT DISTINCT p.name')) {
          return {
            rows: (DEFAULT_ROLE_MATRIX['Read-only User'] ?? []).map((name) => ({ name })),
          };
        }
        if (sql.includes('SELECT EXISTS(')) return { rows: [{ allowed: false }] };
        if (sql.includes('FROM server_permissions')) {
          return { rows: String(params[2]) === serverId ? [{ '?column?': 1 }] : [] };
        }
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
        cb({ type: 'password', password: 'pw' }),
    } as unknown as CredentialsService;

    const runner: SshCommandRunner = async (_srv, _auth, cmd) => {
      if (cmd.includes('---NGINX---')) {
        return {
          exitCode: 0,
          stderr: '',
          stdout: [
            '---NGINX---',
            '===FILE:/etc/nginx/sites-enabled/site.conf===',
            'server { listen 80; server_name dspace.local; root /var/www/dspace; }',
            '---APACHE_VHOSTS---',
            '---APACHE_FILES---',
            '---TOMCAT---',
            '---TOMCAT_APPS---',
            '---PORTS---',
          ].join('\n'),
        };
      }
      return { exitCode: 0, stderr: '', stdout: 'HTTP|200|0.015\n' };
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
    registerWebsiteRoutes(app, mockPool, fakeCredentials, { commandRunner: runner });

    const roToken = await signAccessToken({ id: roId, tenantId, email: 'ro@test.local' });

    try {
      const res = await app.inject({
        method: 'GET',
        url: `/servers/${serverId}/websites`,
        headers: { Authorization: `Bearer ${roToken}` },
      });
      expect(res.statusCode).toBe(200);
      expect(res.json().summary.nginx).toBe(1);
      expect(res.json().websites[0].domain).toBe('dspace.local');

      const probeRes = await app.inject({
        method: 'POST',
        url: `/servers/${serverId}/websites/probe`,
        headers: { Authorization: `Bearer ${roToken}` },
        payload: { url: 'http://localhost:4000' },
      });
      expect(probeRes.statusCode).toBe(200);
      expect(probeRes.json()).toMatchObject({ reachable: true, statusCode: 200, latencyMs: 15 });
    } finally {
      await app.close();
    }
  });
});
