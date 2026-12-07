import type { FastifyInstance } from 'fastify';
import { PERMISSIONS } from '@serverhub/shared';

export function buildOpenApiSpec(serverUrl = 'http://localhost:3001') {
  return {
    openapi: '3.1.0',
    info: {
      title: 'ServerHub Control Plane API',
      version: '1.0.0',
      description:
        'Enterprise Linux fleet orchestration, telemetry, security auditing, alerting, bulk operations, Ansible automation, reporting, and scoped API key management.',
    },
    servers: [{ url: serverUrl, description: 'ServerHub API Server' }],
    tags: [
      { name: 'Auth', description: 'Authentication, 2FA, sessions, and tokens' },
      {
        name: 'Servers',
        description: 'Inventory, groups, tags, bulk import, and overview telemetry',
      },
      { name: 'Files & Terminal', description: 'SFTP file operations and WebSocket PTY sessions' },
      {
        name: 'System & Packages',
        description: 'systemd services, processes, APT/DNF/YUM packages, and power',
      },
      {
        name: 'Network & Security',
        description: 'Network interfaces, unified firewall, and compliance scans',
      },
      {
        name: 'Alerts',
        description:
          'Alert rules, acknowledgements, escalation policies, and notification channels',
      },
      {
        name: 'Scripts & Automation',
        description: 'Saved scripts, templates, schedules, cron, bulk operations, and Ansible',
      },
      {
        name: 'Reports',
        description: 'Fleet health, security, patch status, and audit PDF/CSV reports',
      },
      {
        name: 'API Keys',
        description: 'Scoped API keys with SHA-256 hashing, IP allowlist, expiry, and revocation',
      },
    ],
    components: {
      securitySchemes: {
        apiKeyHeader: {
          type: 'apiKey',
          in: 'header',
          name: 'X-API-Key',
          description: 'Scoped ServerHub API key (`shk_...`) subject to scopes and IP allowlist.',
        },
        bearerAuth: {
          type: 'http',
          scheme: 'bearer',
          description: 'JWT access token or scoped API key (`Bearer shk_...`).',
        },
        cookieAuth: {
          type: 'apiKey',
          in: 'cookie',
          name: 'serverhub_access',
        },
      },
      schemas: {
        Error: {
          type: 'object',
          properties: {
            error: { type: 'string' },
            code: { type: 'string' },
          },
        },
        ApiKeyRecord: {
          type: 'object',
          properties: {
            id: { type: 'string', format: 'uuid' },
            name: { type: 'string' },
            key_prefix: { type: 'string' },
            scopes: { type: 'array', items: { type: 'string', enum: [...PERMISSIONS] } },
            ip_allowlist: { type: 'array', items: { type: 'string' } },
            expires_at: { type: ['string', 'null'], format: 'date-time' },
            last_used_at: { type: ['string', 'null'], format: 'date-time' },
            last_used_ip: { type: ['string', 'null'] },
            revoked_at: { type: ['string', 'null'], format: 'date-time' },
            created_at: { type: 'string', format: 'date-time' },
          },
        },
        ReportArtifact: {
          type: 'object',
          properties: {
            id: { type: 'string', format: 'uuid' },
            report_type: {
              type: 'string',
              enum: ['fleet_health', 'security', 'patch_status', 'audit_activity'],
            },
            format: { type: 'string', enum: ['pdf', 'csv'] },
            title: { type: 'string' },
            filename: { type: 'string' },
            mime_type: { type: 'string' },
            row_count: { type: 'integer' },
            byte_size: { type: 'integer' },
            summary: { type: 'object' },
            created_at: { type: 'string', format: 'date-time' },
          },
        },
      },
    },
    security: [{ bearerAuth: [] }, { apiKeyHeader: [] }, { cookieAuth: [] }],
    paths: {
      '/health': {
        get: {
          tags: ['Auth'],
          summary: 'API health check',
          security: [],
          responses: { '200': { description: 'Healthy' } },
        },
      },
      '/ready': {
        get: {
          tags: ['Auth'],
          summary: 'Postgres and Redis readiness probe',
          security: [],
          responses: { '200': { description: 'Ready' }, '503': { description: 'Not ready' } },
        },
      },
      '/auth/login': {
        post: {
          tags: ['Auth'],
          summary: 'Authenticate user and issue JWT / 2FA challenge',
          security: [],
          responses: {
            '200': { description: 'Authenticated' },
            '401': { description: 'Invalid credentials' },
          },
        },
      },
      '/servers': {
        get: {
          tags: ['Servers'],
          summary: 'List servers in tenant (requires `servers.read`)',
          responses: {
            '200': { description: 'List of servers' },
            '403': { description: 'Forbidden' },
          },
        },
        post: {
          tags: ['Servers'],
          summary: 'Register managed server (requires `servers.write`)',
          responses: { '201': { description: 'Server created' } },
        },
      },
      '/servers/{id}/overview': {
        get: {
          tags: ['Servers'],
          summary: 'Get server live metrics and telemetry snapshot (requires `servers.read`)',
          parameters: [
            { name: 'id', in: 'path', required: true, schema: { type: 'string', format: 'uuid' } },
          ],
          responses: { '200': { description: 'Server overview metrics' } },
        },
      },
      '/security/findings': {
        get: {
          tags: ['Network & Security'],
          summary: 'List fleet-wide security findings (requires `servers.read`)',
          responses: { '200': { description: 'Security findings list' } },
        },
      },
      '/security/scans': {
        post: {
          tags: ['Network & Security'],
          summary: 'Trigger fleet security scan (requires `security.scan`)',
          responses: { '200': { description: 'Scan completed' } },
        },
      },
      '/alerts': {
        get: {
          tags: ['Alerts'],
          summary: 'List active and historical alerts (requires `servers.read`)',
          responses: { '200': { description: 'Alert records' } },
        },
      },
      '/scripts': {
        get: {
          tags: ['Scripts & Automation'],
          summary: 'List saved scripts and variable templates (requires `servers.read`)',
          responses: { '200': { description: 'Saved scripts' } },
        },
        post: {
          tags: ['Scripts & Automation'],
          summary: 'Create saved script or template (requires `scripts.manage`)',
          responses: { '201': { description: 'Script created' } },
        },
      },
      '/bulk/preview': {
        post: {
          tags: ['Scripts & Automation'],
          summary:
            'Preview bulk operation targets, production impact, and issue single-use approval token',
          responses: { '200': { description: 'Preview and approvalToken' } },
        },
      },
      '/bulk/execute': {
        post: {
          tags: ['Scripts & Automation'],
          summary: 'Execute approved bulk operation via per-server BullMQ jobs',
          responses: {
            '202': { description: 'Bulk execution queued' },
            '409': { description: 'Approval invalid or target mismatch' },
          },
        },
      },
      '/ansible/playbooks': {
        get: {
          tags: ['Scripts & Automation'],
          summary: 'List stored Ansible playbooks (requires `servers.read`)',
          responses: { '200': { description: 'Playbooks list' } },
        },
        post: {
          tags: ['Scripts & Automation'],
          summary: 'Store an Ansible playbook (requires `scripts.manage`)',
          responses: { '201': { description: 'Playbook stored' } },
        },
      },
      '/ansible/playbooks/{id}/run': {
        post: {
          tags: ['Scripts & Automation'],
          summary:
            'Run playbook inside isolated container with ephemeral credentials (check or approved apply)',
          parameters: [
            { name: 'id', in: 'path', required: true, schema: { type: 'string', format: 'uuid' } },
          ],
          responses: { '201': { description: 'Run completed and ephemeral credentials removed' } },
        },
      },
      '/reports/generate': {
        post: {
          tags: ['Reports'],
          summary:
            'Generate and store a PDF or CSV report on demand (`fleet_health`, `security`, `patch_status`, `audit_activity`)',
          requestBody: {
            required: true,
            content: {
              'application/json': {
                schema: {
                  type: 'object',
                  required: ['reportType', 'format'],
                  properties: {
                    reportType: {
                      type: 'string',
                      enum: ['fleet_health', 'security', 'patch_status', 'audit_activity'],
                    },
                    format: { type: 'string', enum: ['pdf', 'csv'] },
                  },
                },
              },
            },
          },
          responses: {
            '201': {
              description: 'Report artifact created',
              content: {
                'application/json': { schema: { $ref: '#/components/schemas/ReportArtifact' } },
              },
            },
          },
        },
      },
      '/reports/export': {
        get: {
          tags: ['Reports'],
          summary:
            'Generate and directly download PDF or CSV report bytes (requires `servers.read`, plus `audit.read` for `audit_activity`)',
          parameters: [
            {
              name: 'type',
              in: 'query',
              schema: {
                type: 'string',
                enum: ['fleet_health', 'security', 'patch_status', 'audit_activity'],
                default: 'security',
              },
            },
            {
              name: 'format',
              in: 'query',
              schema: { type: 'string', enum: ['pdf', 'csv'], default: 'pdf' },
            },
          ],
          responses: {
            '200': {
              description: 'PDF (`application/pdf`) or CSV (`text/csv`) report file',
            },
            '403': { description: 'Insufficient API key scope or RBAC permission' },
          },
        },
      },
      '/reports': {
        get: {
          tags: ['Reports'],
          summary: 'List generated report artifacts (requires `servers.read`)',
          responses: { '200': { description: 'Report artifacts metadata' } },
        },
      },
      '/reports/{id}/download': {
        get: {
          tags: ['Reports'],
          summary: 'Download a previously generated report artifact as PDF or CSV',
          parameters: [
            { name: 'id', in: 'path', required: true, schema: { type: 'string', format: 'uuid' } },
          ],
          responses: {
            '200': { description: 'Report file stream' },
            '404': { description: 'Not found' },
          },
        },
      },
      '/reports/schedules': {
        get: {
          tags: ['Reports'],
          summary: 'List recurring report schedules (requires `servers.read`)',
          responses: { '200': { description: 'Report schedules' } },
        },
        post: {
          tags: ['Reports'],
          summary: 'Create recurring scheduled report (requires `jobs.write`)',
          responses: { '201': { description: 'Schedule created' } },
        },
      },
      '/api-keys': {
        get: {
          tags: ['API Keys'],
          summary: 'List tenant API key metadata and available scopes (requires `servers.admin`)',
          responses: { '200': { description: 'API keys metadata (hashed secrets omitted)' } },
        },
        post: {
          tags: ['API Keys'],
          summary: 'Create scoped API key — plaintext key is shown once (requires `servers.admin`)',
          responses: { '201': { description: 'Created API key with one-time plaintextKey' } },
        },
      },
      '/api-keys/{id}/revoke': {
        post: {
          tags: ['API Keys'],
          summary: 'Revoke an active API key immediately (requires `servers.admin`)',
          parameters: [
            { name: 'id', in: 'path', required: true, schema: { type: 'string', format: 'uuid' } },
          ],
          responses: { '200': { description: 'API key revoked' } },
        },
      },
      '/openapi.json': {
        get: {
          tags: ['API Keys'],
          summary: 'Download OpenAPI 3.1.0 specification JSON',
          security: [],
          responses: { '200': { description: 'OpenAPI 3.1 JSON document' } },
        },
      },
    },
  };
}

function renderDocsHtml(specJsonUrl = '/openapi.json'): string {
  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>ServerHub OpenAPI Documentation</title>
  <style>
    :root { color-scheme: light dark; }
    body { font-family: system-ui, -apple-system, Segoe UI, Roboto, sans-serif; margin: 0; padding: 24px; background: #0f172a; color: #e2e8f0; }
    header { max-width: 1100px; margin: 0 auto 24px; display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 12px; border-bottom: 1px solid #334155; padding-bottom: 16px; }
    main { max-width: 1100px; margin: 0 auto; display: grid; gap: 16px; }
    .card { background: #1e293b; border: 1px solid #334155; border-radius: 10px; padding: 16px; }
    .endpoint { display: flex; gap: 10px; align-items: center; padding: 8px 10px; border-bottom: 1px solid #334155; }
    .endpoint:last-child { border-bottom: none; }
    .method { font-weight: 700; font-size: 12px; padding: 3px 8px; border-radius: 6px; text-transform: uppercase; min-width: 56px; text-align: center; }
    .GET { background: #064e3b; color: #6ee7b7; }
    .POST { background: #1e3a8a; color: #93c5fd; }
    .PATCH { background: #78350f; color: #fcd34d; }
    .DELETE { background: #7f1d1d; color: #fca5a5; }
    code { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; }
    input, button { padding: 8px 10px; border-radius: 6px; border: 1px solid #475569; background: #0f172a; color: #f8fafc; }
    button { background: #2563eb; border-color: #2563eb; cursor: pointer; font-weight: 600; }
    a { color: #60a5fa; }
    pre { background: #020617; padding: 12px; border-radius: 8px; overflow: auto; max-height: 280px; }
  </style>
</head>
<body>
  <header>
    <div>
      <h1 style="margin:0;">ServerHub OpenAPI 3.1 Reference</h1>
      <p style="margin:4px 0 0;color:#94a3b8;">Authenticate with cookie, JWT Bearer token, or scoped <code>X-API-Key</code>.</p>
    </div>
    <div>
      <a href="${specJsonUrl}" target="_blank" rel="noreferrer">Download /openapi.json</a>
    </div>
  </header>
  <main>
    <div class="card">
      <h2 style="margin-top:0;">Interactive API Key / Endpoint Tester</h2>
      <div style="display:flex;gap:8px;flex-wrap:wrap;">
        <input id="apiKeyInput" placeholder="Optional X-API-Key (shk_...)" style="flex:1;min-width:240px;" />
        <input id="pathInput" value="/servers" placeholder="/servers" style="flex:1;min-width:180px;" />
        <button id="tryBtn">Send GET Request</button>
      </div>
      <pre id="tryOutput" style="margin-top:12px;">Response output will appear here...</pre>
    </div>
    <div class="card">
      <h2 style="margin-top:0;">Endpoints</h2>
      <div id="endpoints">Loading OpenAPI specification...</div>
    </div>
  </main>
  <script>
    fetch('${specJsonUrl}')
      .then(r => r.json())
      .then(spec => {
        const root = document.getElementById('endpoints');
        root.innerHTML = '';
        Object.entries(spec.paths || {}).forEach(([p, methods]) => {
          Object.entries(methods).forEach(([m, info]) => {
            const row = document.createElement('div');
            row.className = 'endpoint';
            row.innerHTML = '<span class="method ' + m.toUpperCase() + '">' + m.toUpperCase() + '</span><code>' + p + '</code><span style="color:#94a3b8;">' + (info.summary || '') + '</span>';
            root.appendChild(row);
          });
        });
      });

    document.getElementById('tryBtn').addEventListener('click', async () => {
      const key = document.getElementById('apiKeyInput').value.trim();
      const target = document.getElementById('pathInput').value.trim() || '/health';
      const headers = {};
      if (key) headers['X-API-Key'] = key;
      const res = await fetch(target, { headers, credentials: 'include' });
      const text = await res.text();
      document.getElementById('tryOutput').textContent = 'HTTP ' + res.status + '\\n' + text;
    });
  </script>
</body>
</html>`;
}

export function registerOpenApiRoutes(app: FastifyInstance) {
  app.get('/openapi.json', async (request, reply) => {
    const host = request.headers.host || 'localhost:3001';
    const proto = request.protocol || 'http';
    return reply.send(buildOpenApiSpec(`${proto}://${host}`));
  });

  app.get('/docs', async (_request, reply) => {
    return reply
      .header('Content-Type', 'text/html; charset=utf-8')
      .send(renderDocsHtml('/openapi.json'));
  });
}
