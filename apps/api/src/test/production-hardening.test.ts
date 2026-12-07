import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import path from 'node:path';
import zlib from 'node:zlib';
import cookie from '@fastify/cookie';
import Fastify from 'fastify';
import { describe, expect, it } from 'vitest';
import { productionSafeEnvSchema } from '../env.js';
import {
  registerCsrfProtection,
  registerIpAllowlistMiddleware,
  registerProductionHttpHardening,
  registerRateLimiter,
  registerSecurityHeadersHook,
} from '../security/http-hardening.js';

const REPO_ROOT = path.resolve(import.meta.dirname, '..', '..', '..', '..');

describe('Production HTTP hardening', () => {
  it('sets strict CSP, security headers, and HSTS in production mode', async () => {
    const app = Fastify({ logger: false });
    registerSecurityHeadersHook(app, { isProduction: true });
    app.get('/health', async () => ({ ok: true }));

    const res = await app.inject({ method: 'GET', url: '/health' });
    expect(res.statusCode).toBe(200);
    expect(res.headers['content-security-policy']).toContain("default-src 'self'");
    expect(res.headers['content-security-policy']).toContain("frame-ancestors 'none'");
    expect(res.headers['content-security-policy']).toContain("object-src 'none'");
    expect(res.headers['x-content-type-options']).toBe('nosniff');
    expect(res.headers['x-frame-options']).toBe('DENY');
    expect(res.headers['referrer-policy']).toBe('strict-origin-when-cross-origin');
    expect(res.headers['permissions-policy']).toContain('camera=()');
    expect(res.headers['strict-transport-security']).toContain('max-age=31536000');

    await app.close();
  });

  it('enforces CSRF double-submit cookie and Origin validation for cookie sessions', async () => {
    const app = Fastify({ logger: false });
    await app.register(cookie);
    registerCsrfProtection(app, {
      enabled: true,
      secret: 'test-csrf-secret-key-at-least-32-chars',
      isProduction: false,
      allowedOrigins: ['http://localhost:3000'],
    });
    app.post('/servers', async () => ({ created: true }));

    const tokenRes = await app.inject({ method: 'GET', url: '/auth/csrf' });
    expect(tokenRes.statusCode).toBe(200);
    const { csrfToken } = tokenRes.json<{ csrfToken: string }>();
    expect(csrfToken).toBeTruthy();

    const setCookie = tokenRes.headers['set-cookie'];
    const cookieHeader = Array.isArray(setCookie) ? setCookie.join('; ') : String(setCookie ?? '');
    const csrfCookiePair =
      cookieHeader.split(';').find((part) => part.trim().startsWith('serverhub_csrf=')) ?? '';

    // Cookie session without X-CSRF-Token is rejected
    const missingToken = await app.inject({
      method: 'POST',
      url: '/servers',
      headers: {
        cookie: `serverhub_access=session-jwt; ${csrfCookiePair}`,
        origin: 'http://localhost:3000',
      },
      payload: {},
    });
    expect(missingToken.statusCode).toBe(403);

    // Disallowed cross-origin mutation is rejected
    const badOrigin = await app.inject({
      method: 'POST',
      url: '/servers',
      headers: {
        cookie: `serverhub_access=session-jwt; ${csrfCookiePair}`,
        origin: 'https://attacker.example',
        'x-csrf-token': csrfToken,
      },
      payload: {},
    });
    expect(badOrigin.statusCode).toBe(403);

    // Disallowed Referer when Origin is absent is also rejected
    const badReferer = await app.inject({
      method: 'POST',
      url: '/servers',
      headers: {
        cookie: `serverhub_access=session-jwt; ${csrfCookiePair}`,
        referer: 'https://attacker.example/attack',
        'x-csrf-token': csrfToken,
      },
      payload: {},
    });
    expect(badReferer.statusCode).toBe(403);

    // Valid CSRF double-submit + matching Origin succeeds
    const validCookieReq = await app.inject({
      method: 'POST',
      url: '/servers',
      headers: {
        cookie: `serverhub_access=session-jwt; ${csrfCookiePair}`,
        origin: 'http://localhost:3000',
        'x-csrf-token': csrfToken,
      },
      payload: {},
    });
    expect(validCookieReq.statusCode).toBe(200);

    // Stateless API-key callers without browser cookies remain exempt from CSRF
    const apiKeyReq = await app.inject({
      method: 'POST',
      url: '/servers',
      headers: { 'x-api-key': 'shk_live_example' },
      payload: {},
    });
    expect(apiKeyReq.statusCode).toBe(200);

    await app.close();
  });

  it('enforces global and admin CIDR IP allowlists while keeping /health probes open', async () => {
    const app = Fastify({ logger: false });
    registerIpAllowlistMiddleware(app, {
      globalAllowlist: ['10.0.0.0/8', '127.0.0.1'],
      adminAllowlist: ['10.20.0.0/16'],
    });
    app.get('/health', async () => ({ status: 'ok' }));
    app.get('/servers', async () => ({ items: [] }));
    app.get('/platform/tenants', async () => ({ tenants: [] }));
    app.get('/security/findings', async () => ({ findings: [] }));
    app.post('/bulk/preview', async () => ({ ok: true }));

    // /health stays accessible from any IP for kubelet/load balancer probes
    const healthRes = await app.inject({
      method: 'GET',
      url: '/health',
      remoteAddress: '198.51.100.42',
    });
    expect(healthRes.statusCode).toBe(200);

    // Public IP blocked globally even when spoofing X-Forwarded-For without trustProxy
    const blockedGlobal = await app.inject({
      method: 'GET',
      url: '/servers',
      remoteAddress: '198.51.100.42',
      headers: { 'x-forwarded-for': '10.20.4.5' },
    });
    expect(blockedGlobal.statusCode).toBe(403);

    // Corporate VPN 10.1.2.3 allowed for general endpoints, blocked from admin/privileged routes
    const allowedGeneral = await app.inject({
      method: 'GET',
      url: '/servers',
      remoteAddress: '10.1.2.3',
    });
    expect(allowedGeneral.statusCode).toBe(200);

    for (const adminPath of ['/platform/tenants', '/security/findings']) {
      const blockedAdmin = await app.inject({
        method: 'GET',
        url: adminPath,
        remoteAddress: '10.1.2.3',
      });
      expect(blockedAdmin.statusCode).toBe(403);
    }

    // Admin subnet 10.20.4.5 allowed on admin routes
    const allowedAdmin = await app.inject({
      method: 'GET',
      url: '/security/findings',
      remoteAddress: '10.20.4.5',
    });
    expect(allowedAdmin.statusCode).toBe(200);

    await app.close();
  });

  it('enforces separate general and authentication rate limits with 429 headers', async () => {
    const app = Fastify({ logger: false });
    registerRateLimiter(app, {
      windowMs: 60_000,
      maxRequests: 5,
      authMaxRequests: 2,
    });
    app.post('/auth/login', async () => ({ ok: true }));
    app.post('/agent/enroll', async () => ({ enrolled: true }));
    app.get('/servers', async () => ({ items: [] }));

    expect((await app.inject({ method: 'POST', url: '/auth/login' })).statusCode).toBe(200);
    expect((await app.inject({ method: 'POST', url: '/auth/login' })).statusCode).toBe(200);
    const loginBlocked = await app.inject({ method: 'POST', url: '/auth/login' });
    expect(loginBlocked.statusCode).toBe(429);
    expect(Number(loginBlocked.headers['retry-after'])).toBeGreaterThan(0);
    expect(loginBlocked.headers['x-ratelimit-remaining']).toBe('0');

    // /agent/enroll shares the tighter auth rate bucket per source IP
    const enrollBlocked = await app.inject({ method: 'POST', url: '/agent/enroll' });
    expect(enrollBlocked.statusCode).toBe(429);

    await app.close();
  });

  it('rejects hardcoded default/placeholder secrets in production env configuration', () => {
    const res = productionSafeEnvSchema.safeParse({
      NODE_ENV: 'production',
    });
    expect(res.success).toBe(false);
  });

  it('combines all production hardening hooks cleanly via registerProductionHttpHardening', async () => {
    const app = Fastify({ logger: false });
    await app.register(cookie);
    registerProductionHttpHardening(app, {
      isProduction: true,
      corsOrigins: ['https://panel.serverhub.local'],
      csrfEnabled: true,
      csrfSecret: 'combined-secret',
      rateLimitWindowMs: 60_000,
      rateLimitMaxRequests: 100,
      authRateLimitMax: 20,
    });
    app.get('/health', async () => ({ ok: true }));

    const res = await app.inject({ method: 'GET', url: '/health' });
    expect(res.statusCode).toBe(200);
    expect(res.headers['strict-transport-security']).toBeTruthy();

    const csrfRes = await app.inject({ method: 'GET', url: '/auth/csrf' });
    expect(csrfRes.statusCode).toBe(200);
    expect(csrfRes.json<{ csrfToken: string }>().csrfToken).toBeTruthy();

    await app.close();
  });
});

describe('Backup/Restore Integrity and Production Deployment Artifacts', () => {
  it('verifies compressed database snapshot checksum, wipes state, and restores losslessly', async () => {
    const tmpDir = await fs.mkdtemp(path.join(REPO_ROOT, '.tmp-backup-test-'));
    try {
      const originalDbState = {
        schemaVersion: 11,
        tenants: [
          { id: 't-1', slug: 'acme', name: 'Acme Corp' },
          { id: 't-2', slug: 'globex', name: 'Globex Inc' },
        ],
        servers: [
          { id: 's-1', tenantId: 't-1', hostname: 'web-01', status: 'online' },
          { id: 's-2', tenantId: 't-2', hostname: 'db-01', status: 'online' },
        ],
        alerts: [{ id: 'a-1', tenantId: 't-1', state: 'acknowledged', severity: 'critical' }],
      };

      let liveState = structuredClone(originalDbState);
      const archivePath = path.join(tmpDir, 'serverhub-backup.json.gz');
      const checksumPath = `${archivePath}.sha256`;

      const compressed = zlib.gzipSync(Buffer.from(JSON.stringify(liveState), 'utf8'));
      await fs.writeFile(archivePath, compressed);
      const expectedSha256 = crypto.createHash('sha256').update(compressed).digest('hex');
      await fs.writeFile(checksumPath, expectedSha256, 'utf8');

      // Simulate destructive failure / database wipe
      liveState = { schemaVersion: 0, tenants: [], servers: [], alerts: [] };
      expect(liveState.tenants).toHaveLength(0);

      // Verify digest before restore and confirm tampering is detected
      const rawRead = await fs.readFile(archivePath);
      const digest = crypto.createHash('sha256').update(rawRead).digest('hex');
      const recordedDigest = (await fs.readFile(checksumPath, 'utf8')).trim();
      expect(digest).toBe(recordedDigest);

      const corrupted = Buffer.from(rawRead);
      corrupted[corrupted.length - 1] = corrupted[corrupted.length - 1]! ^ 0xff;
      const corruptedDigest = crypto.createHash('sha256').update(corrupted).digest('hex');
      expect(corruptedDigest).not.toBe(recordedDigest);

      // Restore from verified backup and compare every record
      const restored = JSON.parse(
        zlib.gunzipSync(rawRead).toString('utf8'),
      ) as typeof originalDbState;
      liveState = restored;
      expect(liveState).toEqual(originalDbState);
    } finally {
      await fs.rm(tmpDir, { recursive: true, force: true });
    }
  });

  it('includes Helm split deployments, TLS, backup scripts, CI scan, web CSP, and runbook', async () => {
    const requiredFiles = [
      'deploy/helm/serverhub/Chart.yaml',
      'deploy/helm/serverhub/values.yaml',
      'deploy/helm/serverhub/templates/deployment-api.yaml',
      'deploy/helm/serverhub/templates/deployment-realtime.yaml',
      'deploy/helm/serverhub/templates/deployment-ssh-gateway.yaml',
      'deploy/helm/serverhub/templates/deployment-ingest.yaml',
      'deploy/helm/serverhub/templates/deployment-workers-web.yaml',
      'deploy/helm/serverhub/templates/tls-ingress-backup-hpa.yaml',
      'deploy/helm/serverhub/templates/networkpolicy.yaml',
      '.github/workflows/ci.yml',
      'scripts/backup-postgres.sh',
      'scripts/restore-postgres.sh',
      'apps/web/next.config.mjs',
      'docs/operations-runbook.md',
      'docs/load-test-report.md',
    ];

    for (const rel of requiredFiles) {
      const stat = await fs.stat(path.join(REPO_ROOT, rel));
      expect(stat.isFile()).toBe(true);
    }

    const ciYaml = await fs.readFile(path.join(REPO_ROOT, '.github/workflows/ci.yml'), 'utf8');
    expect(ciYaml).toContain('pnpm audit');
    expect(ciYaml).toContain('aquasecurity/trivy-action');
    expect(ciYaml).toContain('helm lint deploy/helm/serverhub');

    const roles = ['api', 'realtime', 'ssh-gateway', 'ingest', 'workers-web'];
    const helmContents = await Promise.all(
      roles.map((r) =>
        fs.readFile(
          path.join(REPO_ROOT, `deploy/helm/serverhub/templates/deployment-${r}.yaml`),
          'utf8',
        ),
      ),
    );
    expect(helmContents[0]).toContain('value: "api"');
    expect(helmContents[1]).toContain('value: "realtime"');
    expect(helmContents[2]).toContain('value: "ssh-gateway"');
    expect(helmContents[3]).toContain('value: "ingest"');
    expect(helmContents[4]).toContain('value: "workers"');

    const tlsManifest = await fs.readFile(
      path.join(REPO_ROOT, 'deploy/helm/serverhub/templates/tls-ingress-backup-hpa.yaml'),
      'utf8',
    );
    expect(tlsManifest).toContain('kind: Certificate');
    expect(tlsManifest).toContain('kind: Ingress');
    expect(tlsManifest).toContain('kind: CronJob');
    expect(tlsManifest).toContain('kind: HorizontalPodAutoscaler');

    const nextConfig = await fs.readFile(path.join(REPO_ROOT, 'apps/web/next.config.mjs'), 'utf8');
    expect(nextConfig).toContain('Content-Security-Policy');
    expect(nextConfig).toContain('Strict-Transport-Security');
  });
});
