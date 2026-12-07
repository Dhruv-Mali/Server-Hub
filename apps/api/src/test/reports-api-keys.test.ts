import Fastify from 'fastify';
import type { Pool } from 'pg';
import { describe, expect, it } from 'vitest';
import { DEFAULT_ROLE_MATRIX } from '@serverhub/shared';
import { registerApiKeyAuthHook, registerApiKeyRoutes } from '../api-keys/routes.js';
import { hashApiKey, isIpAllowed } from '../api-keys/service.js';
import { signAccessToken, verifyAccessToken } from '../auth/auth.js';
import { registerOpenApiRoutes } from '../docs/openapi.js';
import { renderCsv, renderTabularPdf } from '../reports/pdf.js';
import { registerReportRoutes } from '../reports/routes.js';
import { registerScriptRoutes } from '../scripts/routes.js';
import type { CredentialsService } from '../credentials/credentials.js';

describe('Reports PDF/CSV generation, IP allowlist, scoped API keys, and OpenAPI docs', () => {
  it('renders valid multi-page PDF 1.4 documents and CSV output', () => {
    const rows = Array.from({ length: 42 }, (_, idx) => [
      `node-${idx + 1}`,
      idx % 2 === 0 ? 'High' : 'Low',
      'open',
      'ssh',
      `Sample finding #${idx + 1}`,
      'Disable PasswordAuthentication in sshd_config',
    ]);
    const pdf = renderTabularPdf({
      title: 'Security Posture Report',
      subtitle: 'Multi-page validation',
      generatedAt: '2026-12-03T10:00:00Z',
      summaryPairs: [
        ['Findings', 42],
        ['High', 21],
      ],
      columns: [
        { header: 'Server', widthChars: 12 },
        { header: 'Severity', widthChars: 8 },
        { header: 'Status', widthChars: 8 },
        { header: 'Cat', widthChars: 8 },
        { header: 'Title', widthChars: 24 },
        { header: 'Remediation', widthChars: 30 },
      ],
      rows,
    });

    const text = pdf.toString('latin1');
    expect(text.startsWith('%PDF-1.4\n')).toBe(true);
    expect(text.trimEnd().endsWith('%%EOF')).toBe(true);
    expect(text).toContain('/Count 2');
    expect(text).toContain('Security Posture Report');
    expect(text).toContain('Disable PasswordAuthenticat');

    const csv = renderCsv(['A', 'B'], [['hello, "world"', 123]]).toString('utf8');
    expect(csv).toContain('"A","B"');
    expect(csv).toContain('"hello, ""world""","123"');
  });

  it('validates IP allowlist exact addresses and CIDR blocks cleanly', () => {
    expect(isIpAllowed('127.0.0.1', [])).toBe(true);
    expect(isIpAllowed('::ffff:127.0.0.1', ['127.0.0.1'])).toBe(true);
    expect(isIpAllowed('10.20.30.40', ['10.20.0.0/16'])).toBe(true);
    expect(isIpAllowed('192.168.1.50', ['10.20.0.0/16'])).toBe(false);
    expect(isIpAllowed('::1', ['::1'])).toBe(true);
  });

  it('issues show-once hashed API keys, enforces scopes/IP/expiry/revocation, generates & downloads security PDF reports, runs scheduled reports, and publishes OpenAPI docs', async () => {
    const tenantId = '00000000-0000-4000-8000-000000000010';
    const adminId = '00000000-0000-4000-8000-000000000001';
    const ubuntuId = '00000000-0000-4000-8000-000000000021';

    const apiKeys = new Map<string, Record<string, unknown>>();
    const reportSchedules = new Map<string, Record<string, unknown>>();
    const reportArtifacts = new Map<string, Record<string, unknown>>();
    const savedScripts = new Map<string, Record<string, unknown>>();
    const auditLogs: Array<Record<string, unknown>> = [
      {
        sequence_no: 1,
        created_at: new Date().toISOString(),
        action: 'POST /security/scans',
        resource_type: 'security_scan',
        resource_id: ubuntuId,
        actor_email: 'admin@test.local',
        http_status: '200',
      },
    ];

    const rolePerms: Record<string, string[]> = {
      [adminId]: [...(DEFAULT_ROLE_MATRIX['Super Administrator'] ?? [])],
    };

    const mockPool = {
      query: async (sql: string, params: unknown[] = []) => {
        const s = sql.replace(/\s+/g, ' ').trim();

        if (s.includes('FROM user_roles ur') && s.includes('JOIN role_permissions rp')) {
          return { rows: (rolePerms[String(params[1])] ?? []).map((name) => ({ name })) };
        }

        // API Keys
        if (s.includes('FROM api_keys k') && s.includes('WHERE k.key_hash = $1')) {
          const found = [...apiKeys.values()].find((k) => k.key_hash === params[0]);
          if (!found) return { rows: [] };
          return {
            rows: [
              {
                ...found,
                email: 'admin@test.local',
                is_active: true,
              },
            ],
          };
        }
        if (s.startsWith('UPDATE api_keys SET last_used_at = now()')) {
          const k = apiKeys.get(String(params[0]));
          if (k) {
            k.last_used_at = new Date().toISOString();
            k.last_used_ip = params[1] ? String(params[1]) : null;
          }
          return { rows: [] };
        }
        if (s.startsWith('SELECT id, name, key_prefix, scopes') && s.includes('FROM api_keys')) {
          return {
            rows: [...apiKeys.values()].map(({ key_hash: _omit, ...rest }) => rest),
          };
        }
        if (s.startsWith('INSERT INTO api_keys')) {
          const [id, tId, uId, name, prefix, keyHash, scopes, ips, expiresAt] = params;
          const row = {
            id: String(id),
            tenant_id: String(tId),
            user_id: String(uId),
            name: String(name),
            key_prefix: String(prefix),
            key_hash: String(keyHash),
            scopes: scopes as string[],
            ip_allowlist: ips as string[],
            expires_at: expiresAt ? String(expiresAt) : null,
            last_used_at: null as string | null,
            last_used_ip: null as string | null,
            revoked_at: null as string | null,
            created_at: new Date().toISOString(),
          };
          apiKeys.set(row.id, row);
          const { key_hash: _omit, ...publicRow } = row;
          return { rows: [publicRow] };
        }
        if (s.startsWith('UPDATE api_keys SET revoked_at')) {
          const row = apiKeys.get(String(params[1]));
          if (!row) return { rows: [] };
          row.revoked_at = new Date().toISOString();
          const { key_hash: _omit, ...publicRow } = row;
          return { rows: [publicRow] };
        }
        if (s.startsWith('DELETE FROM api_keys')) {
          apiKeys.delete(String(params[1]));
          return { rows: [] };
        }

        // Report queries
        if (s.includes('FROM servers s LEFT JOIN server_metrics_latest')) {
          return {
            rows: [
              {
                id: ubuntuId,
                name: 'ubuntu-target',
                hostname: '10.0.1.11',
                status: 'online',
                environment: 'Production',
                os: 'Ubuntu 22.04',
                uptime_seconds: 86400,
                load_1: 0.42,
                memory_used_bytes: 512_000_000,
                memory_total_bytes: 2_048_000_000,
                disk_used_bytes: 10_000_000_000,
                disk_total_bytes: 50_000_000_000,
                failures: 0,
              },
            ],
          };
        }
        if (s.includes('FROM security_findings f JOIN servers s')) {
          return {
            rows: [
              {
                severity: 'High',
                status: 'open',
                category: 'ssh_config',
                title: 'SSH PermitRootLogin enabled',
                remediation: 'Set PermitRootLogin no in /etc/ssh/sshd_config',
                last_seen_at: new Date().toISOString(),
                server_name: 'ubuntu-target',
                hostname: '10.0.1.11',
              },
            ],
          };
        }
        if (s.includes('FROM servers s LEFT JOIN security_findings f')) {
          return {
            rows: [
              {
                server_name: 'ubuntu-target',
                hostname: '10.0.1.11',
                os: 'Ubuntu 22.04',
                server_status: 'online',
                security_updates: 2,
                last_patch_at: new Date().toISOString(),
              },
            ],
          };
        }
        if (s.includes('FROM audit_logs a LEFT JOIN users u')) {
          return { rows: auditLogs };
        }

        // Report artifacts & schedules
        if (s.startsWith('INSERT INTO report_artifacts')) {
          const [
            id,
            tId,
            schedId,
            createdBy,
            type,
            fmt,
            title,
            filename,
            mime,
            rowCount,
            byteSize,
            summaryJson,
            b64,
          ] = params;
          const row = {
            id: String(id),
            tenant_id: String(tId),
            schedule_id: schedId ? String(schedId) : null,
            created_by: createdBy ? String(createdBy) : null,
            report_type: String(type),
            format: String(fmt),
            title: String(title),
            filename: String(filename),
            mime_type: String(mime),
            row_count: Number(rowCount),
            byte_size: Number(byteSize),
            summary: JSON.parse(String(summaryJson ?? '{}')),
            content_base64: String(b64),
            created_at: new Date().toISOString(),
          };
          reportArtifacts.set(row.id, row);
          return { rows: [row] };
        }
        if (s.startsWith('SELECT id, schedule_id, report_type')) {
          return {
            rows: [...reportArtifacts.values()].map(({ content_base64: _omit, ...rest }) => rest),
          };
        }
        if (s.startsWith('SELECT id, report_type, format, filename, mime_type, content_base64')) {
          const row = reportArtifacts.get(String(params[1]));
          return { rows: row ? [row] : [] };
        }
        if (s.startsWith('INSERT INTO report_schedules')) {
          const [id, tId, createdBy, name, type, fmt, cron, filtersJson, enabled, nextRun] = params;
          const row = {
            id: String(id),
            tenant_id: String(tId),
            created_by: String(createdBy),
            name: String(name),
            report_type: String(type),
            format: String(fmt),
            cron_expression: String(cron),
            filters: JSON.parse(String(filtersJson ?? '{}')),
            enabled: Boolean(enabled),
            last_run_at: null as string | null,
            next_run_at: String(nextRun),
            created_at: new Date().toISOString(),
            updated_at: new Date().toISOString(),
          };
          reportSchedules.set(row.id, row);
          return { rows: [row] };
        }
        if (
          s.startsWith(
            'SELECT id, tenant_id, created_by, report_type, format, cron_expression, filters FROM report_schedules',
          )
        ) {
          const nowMs = Date.now();
          return {
            rows: [...reportSchedules.values()].filter(
              (r) =>
                r.enabled && (!r.next_run_at || new Date(String(r.next_run_at)).getTime() <= nowMs),
            ),
          };
        }
        if (s.startsWith('UPDATE report_schedules SET last_run_at')) {
          const r = reportSchedules.get(String(params[0]));
          if (r) {
            r.last_run_at = new Date().toISOString();
            r.next_run_at = String(params[1]);
          }
          return { rows: [] };
        }

        // Saved scripts check (to test out-of-scope rejection cleanly)
        if (s.includes('FROM saved_scripts')) {
          return { rows: [...savedScripts.values()] };
        }
        if (s.startsWith('INSERT INTO audit_logs')) {
          auditLogs.push({ sql: s, params });
          return { rows: [] };
        }

        throw new Error(`Unhandled SQL in reports-api-keys test mockPool: ${s}`);
      },
    } as unknown as Pool;

    const fakeCredentials = {} as unknown as CredentialsService;

    const app = Fastify();
    registerApiKeyAuthHook(app, mockPool);
    registerOpenApiRoutes(app);

    app.addHook('onRequest', async (request, reply) => {
      if (request.serverAuth) return;
      if (request.url.startsWith('/openapi.json') || request.url.startsWith('/docs')) return;
      const auth = request.headers.authorization;
      if (!auth?.startsWith('Bearer ')) {
        return reply.status(401).send({ error: 'Unauthorized' });
      }
      const verified = await verifyAccessToken(auth.slice(7));
      request.serverAuth = {
        id: String(verified.payload.sub),
        tenantId: String(verified.payload.tenantId),
        email: String(verified.payload.email ?? ''),
      };
    });

    registerApiKeyRoutes(app, mockPool);
    registerReportRoutes(app, mockPool);
    registerScriptRoutes(app, mockPool, fakeCredentials);

    await app.ready();

    try {
      const adminToken = await signAccessToken({
        id: adminId,
        tenantId,
        email: 'admin@test.local',
      });

      // 1. OpenAPI specification and interactive docs published
      const specRes = await app.inject({ method: 'GET', url: '/openapi.json' });
      expect(specRes.statusCode).toBe(200);
      const spec = specRes.json() as {
        openapi: string;
        paths: Record<string, unknown>;
        components: { securitySchemes: Record<string, unknown> };
      };
      expect(spec.openapi).toBe('3.1.0');
      expect(spec.paths['/reports/export']).toBeDefined();
      expect(spec.paths['/api-keys']).toBeDefined();
      expect(spec.components.securitySchemes.apiKeyHeader).toBeDefined();

      const docsRes = await app.inject({ method: 'GET', url: '/docs' });
      expect(docsRes.statusCode).toBe(200);
      expect(docsRes.headers['content-type']).toContain('text/html');
      expect(docsRes.body).toContain('/openapi.json');

      // 2. Admin creates a scoped API key limited strictly to `['servers.read']`
      const createKeyRes = await app.inject({
        method: 'POST',
        url: '/api-keys',
        headers: { authorization: `Bearer ${adminToken}` },
        payload: {
          name: 'CI Security PDF Reader',
          scopes: ['servers.read'],
          ipAllowlist: ['127.0.0.1', '10.0.0.0/8'],
          expiresInDays: 30,
        },
      });
      expect(createKeyRes.statusCode).toBe(201);
      const createdKeyPayload = createKeyRes.json() as {
        apiKey: { id: string; key_prefix: string; scopes: string[]; key_hash?: string };
        plaintextKey: string;
      };
      expect(createdKeyPayload.plaintextKey).toMatch(/^shk_/);
      expect(createdKeyPayload.apiKey.key_hash).toBeUndefined();

      // Stored DB record keeps ONLY SHA-256 hash, never plaintext
      const storedRecord = apiKeys.get(createdKeyPayload.apiKey.id)!;
      expect(storedRecord.key_hash).toBe(hashApiKey(createdKeyPayload.plaintextKey));
      expect(JSON.stringify(storedRecord)).not.toContain(createdKeyPayload.plaintextKey);

      // List endpoint also omits secret & hash
      const listKeysRes = await app.inject({
        method: 'GET',
        url: '/api-keys',
        headers: { authorization: `Bearer ${adminToken}` },
      });
      expect(listKeysRes.statusCode).toBe(200);
      expect(listKeysRes.body).not.toContain(createdKeyPayload.plaintextKey);
      expect(listKeysRes.body).not.toContain(String(storedRecord.key_hash));

      // 3. Permitted endpoint succeeds with scoped key: download Security PDF report!
      const pdfDownload = await app.inject({
        method: 'GET',
        url: '/reports/export?type=security&format=pdf',
        headers: { 'x-api-key': createdKeyPayload.plaintextKey },
      });
      expect(pdfDownload.statusCode).toBe(200);
      expect(pdfDownload.headers['content-type']).toContain('application/pdf');
      expect(pdfDownload.headers['content-disposition']).toContain('serverhub-security-');
      expect(pdfDownload.rawPayload.subarray(0, 8).toString('latin1')).toBe('%PDF-1.4');
      expect(pdfDownload.rawPayload.toString('latin1')).toContain('SSH PermitRootLogin enabled');

      // Last-used tracking updated
      expect(storedRecord.last_used_at).not.toBeNull();
      expect(storedRecord.last_used_ip).toBe('127.0.0.1');

      // Fleet health & patch status CSV exports also permitted by `servers.read`
      const patchCsv = await app.inject({
        method: 'GET',
        url: '/reports/export?type=patch_status&format=csv',
        headers: { authorization: `Bearer ${createdKeyPayload.plaintextKey}` },
      });
      expect(patchCsv.statusCode).toBe(200);
      expect(patchCsv.headers['content-type']).toContain('text/csv');
      expect(patchCsv.body).toContain('ubuntu-target');

      // 4. Out-of-scope endpoints MUST fail (403) when using `servers.read`-only key
      const deniedScriptWrite = await app.inject({
        method: 'POST',
        url: '/scripts',
        headers: { 'x-api-key': createdKeyPayload.plaintextKey },
        payload: {
          name: 'Disallowed',
          isTemplate: false,
          interpreter: 'bash',
          scriptBody: 'id',
        },
      });
      expect(deniedScriptWrite.statusCode).toBe(403);

      const deniedAuditExport = await app.inject({
        method: 'GET',
        url: '/reports/export?type=audit_activity&format=csv',
        headers: { 'x-api-key': createdKeyPayload.plaintextKey },
      });
      expect(deniedAuditExport.statusCode).toBe(403);

      const deniedKeyCreate = await app.inject({
        method: 'POST',
        url: '/api-keys',
        headers: { 'x-api-key': createdKeyPayload.plaintextKey },
        payload: { name: 'Escalation', scopes: ['servers.admin'] },
      });
      expect(deniedKeyCreate.statusCode).toBe(403);

      // 5. IP Allowlist enforcement: disallowed client IP rejected with 403
      const badIpRes = await app.inject({
        method: 'GET',
        url: '/reports',
        headers: {
          'x-api-key': createdKeyPayload.plaintextKey,
          'x-forwarded-for': '203.0.113.99',
        },
      });
      expect(badIpRes.statusCode).toBe(403);
      expect((badIpRes.json() as { code: string }).code).toBe('ip_not_allowed');

      // 6. Scheduled report + artifact download
      const createSched = await app.inject({
        method: 'POST',
        url: '/reports/schedules',
        headers: { authorization: `Bearer ${adminToken}` },
        payload: {
          name: 'Weekly Fleet Health CSV',
          reportType: 'fleet_health',
          format: 'csv',
          cronExpression: '0 8 * * 1',
        },
      });
      expect(createSched.statusCode).toBe(201);
      const schedId = (createSched.json() as { id: string }).id;
      reportSchedules.get(schedId)!.next_run_at = new Date(Date.now() - 60_000).toISOString();

      const runDueRes = await app.inject({
        method: 'POST',
        url: '/reports/schedules/run-due',
        headers: { authorization: `Bearer ${adminToken}` },
      });
      expect(runDueRes.statusCode).toBe(200);
      expect(runDueRes.json()).toEqual({ generatedCount: 1 });

      // 7. Revocation invalidates key immediately (401)
      const revokeRes = await app.inject({
        method: 'POST',
        url: `/api-keys/${createdKeyPayload.apiKey.id}/revoke`,
        headers: { authorization: `Bearer ${adminToken}` },
      });
      expect(revokeRes.statusCode).toBe(200);

      const afterRevoke = await app.inject({
        method: 'GET',
        url: '/reports',
        headers: { 'x-api-key': createdKeyPayload.plaintextKey },
      });
      expect(afterRevoke.statusCode).toBe(401);
      expect((afterRevoke.json() as { code: string }).code).toBe('api_key_revoked');

      // 8. Expired key also rejected (401)
      const expKeyRes = await app.inject({
        method: 'POST',
        url: '/api-keys',
        headers: { authorization: `Bearer ${adminToken}` },
        payload: { name: 'Expired Soon', scopes: ['servers.read'], expiresInDays: 1 },
      });
      const expPayload = expKeyRes.json() as { apiKey: { id: string }; plaintextKey: string };
      apiKeys.get(expPayload.apiKey.id)!.expires_at = new Date(Date.now() - 5000).toISOString();

      const expiredCall = await app.inject({
        method: 'GET',
        url: '/reports',
        headers: { 'x-api-key': expPayload.plaintextKey },
      });
      expect(expiredCall.statusCode).toBe(401);
      expect((expiredCall.json() as { code: string }).code).toBe('api_key_expired');
    } finally {
      await app.close();
    }
  });
});
