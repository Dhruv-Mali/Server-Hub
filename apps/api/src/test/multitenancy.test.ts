import EventEmitter from 'node:events';
import crypto from 'node:crypto';
import Fastify from 'fastify';
import type { Pool, PoolClient, QueryResult } from 'pg';
import { describe, expect, it } from 'vitest';
import { WebSocket } from 'ws';
import { DEFAULT_ROLE_MATRIX } from '@serverhub/shared';
import { AlertStreamBus, registerAlertsWebSocketGateway } from '../alerts/ws.js';
import { AnsibleStreamBus, registerAnsibleWebSocketGateway } from '../ansible/ws.js';
import { signAccessToken, verifyAccessToken } from '../auth/auth.js';
import { BulkStreamBus, registerBulkWebSocketGateway } from '../bulk/ws.js';
import type { CredentialsService } from '../credentials/credentials.js';
import { registerFileRoutes } from '../files/routes.js';
import type { SftpSessionRunner } from '../files/sftp.js';
import { TransferProgressBus, registerTransfersWebSocketGateway } from '../files/ws.js';
import { registerManagementRoutes } from '../management/routes.js';
import { registerMetricsWebSocketGateway, type RedisSubscriberLike } from '../metrics/ws.js';
import { registerTenantAndPlatformRoutes } from '../tenancy/routes.js';
import { createTenantScopedPool, registerTenantContextHook } from '../tenancy/rls.js';

describe('Multi-tenancy: RLS per-request tenant context, platform admin, and cross-tenant isolation (data, files, WebSockets)', () => {
  const tenantAId = '00000000-0000-4000-8000-000000000010';
  const platformAdminId = '00000000-0000-4000-8000-000000000001';
  const serverAId = '00000000-0000-4000-8000-000000000021';
  const bulkAId = '00000000-0000-4000-8000-000000000031';
  const ansibleAId = '00000000-0000-4000-8000-000000000041';

  it('proves per-request PostgreSQL app.tenant_id RLS binding, platform admin tenant creation, and zero cross-tenant data, file, or WebSocket access', async () => {
    const tenants = new Map<string, Record<string, unknown>>([
      [
        tenantAId,
        {
          id: tenantAId,
          name: 'Default Tenant',
          slug: 'default',
          status: 'active',
          created_at: new Date().toISOString(),
          updated_at: new Date().toISOString(),
        },
      ],
    ]);

    const tenantSettings = new Map<string, Record<string, unknown>>([
      [
        tenantAId,
        {
          tenant_id: tenantAId,
          display_name: 'Default Tenant',
          timezone: 'UTC',
          enforce_2fa: false,
          retention_days: 90,
          max_servers: 1000,
          allowed_ssh_auth_modes: ['ssh_key', 'password'],
          custom_settings: {},
          updated_at: new Date().toISOString(),
        },
      ],
    ]);

    const users = new Map<string, Record<string, unknown>>([
      [
        platformAdminId,
        {
          id: platformAdminId,
          tenant_id: tenantAId,
          email: 'platform-admin@serverhub.local',
          password_hash: 'hash',
          display_name: 'Platform Admin',
          is_active: true,
          is_platform_admin: true,
          created_at: new Date().toISOString(),
        },
      ],
    ]);

    const roles = new Map<string, Record<string, unknown>>();
    const rolePermissions = new Map<string, Array<{ tenant_id: string; permission: string }>>();
    const userRoles: Array<{ tenant_id: string; user_id: string; role_id: string }> = [];

    // Seed Tenant A Super Administrator role for platformAdminId
    const superRoleAId = crypto.randomUUID();
    roles.set(superRoleAId, {
      id: superRoleAId,
      tenant_id: tenantAId,
      name: 'Super Administrator',
      is_system: true,
      created_at: new Date().toISOString(),
    });
    rolePermissions.set(
      superRoleAId,
      (DEFAULT_ROLE_MATRIX['Super Administrator'] ?? []).map((permission) => ({
        tenant_id: tenantAId,
        permission,
      })),
    );
    userRoles.push({ tenant_id: tenantAId, user_id: platformAdminId, role_id: superRoleAId });

    const servers = new Map<string, Record<string, unknown>>([
      [
        serverAId,
        {
          id: serverAId,
          tenant_id: tenantAId,
          name: 'tenant-a-prod-db',
          hostname: '10.10.1.50',
          port: 22,
          username: 'ubuntu',
          host_key_fingerprint: null,
          status: 'online',
        },
      ],
    ]);

    const bulkRuns = new Map<string, Record<string, unknown>>([
      [bulkAId, { id: bulkAId, tenant_id: tenantAId, summary: 'Tenant A bulk update' }],
    ]);

    const ansibleRuns = new Map<string, Record<string, unknown>>([
      [ansibleAId, { id: ansibleAId, tenant_id: tenantAId, playbook_name: 'Tenant A Playbook' }],
    ]);

    const rlsSetConfigCalls: Array<string | null> = [];

    const executeSqlWithRls = async (
      sql: string,
      params: unknown[] = [],
      activeRlsTenant: string | null,
    ): Promise<QueryResult> => {
      const s = sql.replace(/\s+/g, ' ').trim();
      const wrap = (rows: unknown[]): QueryResult => ({
        rows,
        rowCount: rows.length,
        command: 'SELECT',
        oid: 0,
        fields: [],
      });

      const rlsMatch = <T extends { tenant_id?: unknown }>(row: T): boolean => {
        if (!activeRlsTenant) return true;
        return String(row.tenant_id ?? '') === activeRlsTenant;
      };

      // Permission lookups (also strictly constrained by activeRlsTenant when set)
      if (s.includes('FROM user_roles ur') && s.includes('JOIN role_permissions rp')) {
        const [tId, uId] = params;
        const userRoleRows = userRoles.filter(
          (ur) => ur.tenant_id === tId && ur.user_id === uId && rlsMatch(ur),
        );
        const permNames = new Set<string>();
        for (const ur of userRoleRows) {
          for (const rp of rolePermissions.get(ur.role_id) ?? []) {
            permNames.add(rp.permission);
          }
        }
        return wrap([...permNames].map((name) => ({ name })));
      }
      if (s.includes('FROM user_roles ur JOIN roles r') && s.includes('EXISTS(')) {
        const [tId, uId] = params;
        const matches = userRoles.some((ur) => {
          if (ur.tenant_id !== tId || ur.user_id !== uId || !rlsMatch(ur)) return false;
          const r = roles.get(ur.role_id);
          return (
            r &&
            ['Super Administrator', 'Administrator', 'Server Administrator'].includes(
              String(r.name),
            )
          );
        });
        return wrap([{ allowed: matches }]);
      }

      if (s.includes('is_platform_admin') && s.includes('FROM users')) {
        const u = users.get(String(params[1]));
        return wrap(
          u && u.tenant_id === params[0] ? [{ is_platform_admin: u.is_platform_admin }] : [],
        );
      }

      // Platform tenant routes
      if (
        s.includes('FROM tenants t LEFT JOIN tenant_settings ts') &&
        s.includes('ORDER BY t.created_at')
      ) {
        const rows = [...tenants.values()].map((t) => {
          const ts = tenantSettings.get(String(t.id));
          return {
            ...t,
            timezone: ts?.timezone ?? 'UTC',
            max_servers: ts?.max_servers ?? 1000,
            retention_days: ts?.retention_days ?? 90,
            enforce_2fa: ts?.enforce_2fa ?? false,
            user_count: [...users.values()].filter((u) => u.tenant_id === t.id).length,
            server_count: [...servers.values()].filter((srv) => srv.tenant_id === t.id).length,
          };
        });
        return wrap(rows);
      }
      if (s.startsWith('SELECT id FROM tenants WHERE slug = $1')) {
        const found = [...tenants.values()].find((t) => t.slug === params[0]);
        return wrap(found ? [{ id: found.id }] : []);
      }
      if (s.startsWith('INSERT INTO tenants')) {
        const [id, name, slug] = params;
        const row = {
          id: String(id),
          name: String(name),
          slug: String(slug),
          status: 'active',
          created_at: new Date().toISOString(),
          updated_at: new Date().toISOString(),
        };
        tenants.set(row.id, row);
        return wrap([row]);
      }
      if (s.startsWith('UPDATE tenants SET name = COALESCE')) {
        const row = tenants.get(String(params[0]));
        if (!row) return wrap([]);
        if (params[1]) row.name = String(params[1]);
        if (params[2]) row.status = String(params[2]);
        row.updated_at = new Date().toISOString();
        return wrap([row]);
      }
      if (s.startsWith('UPDATE tenants SET name = $2')) {
        const row = tenants.get(String(params[0]));
        if (row && (!activeRlsTenant || row.id === activeRlsTenant)) {
          row.name = String(params[1]);
        }
        return wrap([]);
      }

      // Tenant settings
      if (s.includes('FROM tenants t LEFT JOIN tenant_settings ts WHERE t.id = $1')) {
        const t = tenants.get(String(params[0]));
        const ts = tenantSettings.get(String(params[0]));
        if (!t || (activeRlsTenant && t.id !== activeRlsTenant)) return wrap([]);
        return wrap([{ ...t, ...(ts ?? {}) }]);
      }
      if (s.startsWith('INSERT INTO tenant_settings')) {
        const [tId, displayName, tz, maxSrv, retDays] = params;
        if (!tenantSettings.has(String(tId))) {
          tenantSettings.set(String(tId), {
            tenant_id: String(tId),
            display_name: String(displayName ?? ''),
            timezone: String(tz ?? 'UTC'),
            enforce_2fa: false,
            retention_days: Number(retDays ?? 90),
            max_servers: Number(maxSrv ?? 1000),
            allowed_ssh_auth_modes: ['ssh_key', 'password'],
            custom_settings: {},
            updated_at: new Date().toISOString(),
          });
        }
        return wrap([]);
      }
      if (s.startsWith('UPDATE tenant_settings')) {
        const ts = tenantSettings.get(String(params[0]));
        if (!ts || (activeRlsTenant && ts.tenant_id !== activeRlsTenant)) return wrap([]);
        if (params[1] !== null && params[1] !== undefined) ts.display_name = String(params[1]);
        if (params[2] !== null && params[2] !== undefined) ts.timezone = String(params[2]);
        if (params[3] !== null && params[3] !== undefined) ts.enforce_2fa = Boolean(params[3]);
        if (params[4] !== null && params[4] !== undefined) ts.retention_days = Number(params[4]);
        if (params[5] !== null && params[5] !== undefined) ts.max_servers = Number(params[5]);
        ts.updated_at = new Date().toISOString();
        return wrap([ts]);
      }

      // Provisioning roles/users/tags during tenant creation
      if (s.startsWith('INSERT INTO roles')) {
        if (s.includes('VALUES ($1, $2, $3')) {
          const [id, tId, name] = params;
          const row = {
            id: String(id),
            tenant_id: String(tId),
            name: String(name),
            is_system: true,
            created_at: new Date().toISOString(),
          };
          roles.set(row.id, row);
          rolePermissions.set(row.id, []);
          return wrap([row]);
        }
        const [tId, name] = params;
        const id = crypto.randomUUID();
        const row = {
          id,
          tenant_id: String(tId),
          name: String(name),
          is_system: false,
          created_at: new Date().toISOString(),
        };
        roles.set(id, row);
        rolePermissions.set(id, []);
        return wrap([{ id }]);
      }
      if (s.startsWith('INSERT INTO role_permissions')) {
        const [tId, roleId, pName] = params;
        const arr = rolePermissions.get(String(roleId)) ?? [];
        arr.push({ tenant_id: String(tId), permission: String(pName) });
        rolePermissions.set(String(roleId), arr);
        return wrap([]);
      }
      if (s.startsWith('INSERT INTO users')) {
        const [id, tId, email, pwHash, displayName, isActive, isPlat] = params;
        const row = {
          id: String(id),
          tenant_id: String(tId),
          email: String(email),
          password_hash: String(pwHash),
          display_name: String(displayName),
          is_active: Boolean(isActive),
          is_platform_admin: Boolean(isPlat),
          created_at: new Date().toISOString(),
        };
        users.set(row.id, row);
        return wrap([row]);
      }
      if (s.startsWith('INSERT INTO user_roles')) {
        const [tId, userId, roleId] = params;
        userRoles.push({
          tenant_id: String(tId),
          user_id: String(userId),
          role_id: String(roleId),
        });
        return wrap([]);
      }
      if (s.startsWith('INSERT INTO tags')) {
        return wrap([]);
      }

      // Tenant-scoped reads/updates in management & guard endpoints
      if (s.includes('FROM users u LEFT JOIN user_roles ur')) {
        const tId = String(params[0]);
        return wrap([...users.values()].filter((u) => u.tenant_id === tId && rlsMatch(u)));
      }
      if (s.startsWith('UPDATE users SET')) {
        const tId = String(params[0]);
        const targetUid = String(params[1]);
        const u = users.get(targetUid);
        if (!u || u.tenant_id !== tId || !rlsMatch(u)) return wrap([]);
        return wrap([u]);
      }
      if (s.includes('FROM roles r LEFT JOIN role_permissions rp')) {
        const tId = String(params[0]);
        return wrap([...roles.values()].filter((r) => r.tenant_id === tId && rlsMatch(r)));
      }
      if (s.startsWith('UPDATE roles SET name=')) {
        const [tId, roleId, nextName] = params;
        const r = roles.get(String(roleId));
        if (!r || r.tenant_id !== tId || !rlsMatch(r)) return wrap([]);
        r.name = String(nextName);
        return wrap([r]);
      }
      if (s.startsWith('DELETE FROM role_permissions')) {
        return wrap([]);
      }
      if (
        s.includes('FROM servers WHERE tenant_id=$1 AND id=$2') ||
        s.includes('FROM servers WHERE tenant_id = $1 AND id = $2')
      ) {
        const srv = servers.get(String(params[1]));
        return wrap(srv && srv.tenant_id === params[0] && rlsMatch(srv) ? [srv] : []);
      }
      if (s.startsWith('SELECT id FROM bulk_operations WHERE tenant_id = $1 AND id = $2')) {
        const b = bulkRuns.get(String(params[1]));
        return wrap(b && b.tenant_id === params[0] && rlsMatch(b) ? [{ id: b.id }] : []);
      }
      if (s.startsWith('SELECT id FROM ansible_runs WHERE tenant_id = $1 AND id = $2')) {
        const a = ansibleRuns.get(String(params[1]));
        return wrap(a && a.tenant_id === params[0] && rlsMatch(a) ? [{ id: a.id }] : []);
      }
      if (s.startsWith('INSERT INTO audit_logs')) {
        return wrap([]);
      }

      return wrap([]);
    };

    // Simulated pg.Pool implementing connect() so createTenantScopedPool executes
    // real BEGIN + set_config('app.tenant_id', ..., true) + query + COMMIT per request!
    const rawPool = {
      connect: async () => {
        let txTenant: string | null = null;
        return {
          query: async (sql: string, params: unknown[] = []) => {
            const trimmed = sql.trim();
            if (trimmed === 'BEGIN' || trimmed === 'COMMIT' || trimmed === 'ROLLBACK') {
              if (trimmed !== 'BEGIN') txTenant = null;
              return { rows: [], rowCount: 0, command: trimmed, oid: 0, fields: [] };
            }
            if (trimmed.startsWith("SELECT set_config('app.tenant_id'")) {
              txTenant = String(params[0] ?? '');
              rlsSetConfigCalls.push(txTenant);
              return {
                rows: [{ set_config: txTenant }],
                rowCount: 1,
                command: 'SELECT',
                oid: 0,
                fields: [],
              };
            }
            return executeSqlWithRls(sql, params, txTenant);
          },
          release: () => undefined,
        } as unknown as PoolClient;
      },
      query: async (sql: string, params: unknown[] = []) => executeSqlWithRls(sql, params, null),
    } as unknown as Pool;

    const pool = createTenantScopedPool(rawPool);

    let sftpInvocations = 0;
    const fakeCredentials = {
      async useCredential() {
        throw new Error('Should not decrypt another tenant credential');
      },
    } as unknown as CredentialsService;

    const metricsSubscriber = new EventEmitter() as unknown as RedisSubscriberLike & {
      subscribe: (c: string) => Promise<void>;
      unsubscribe: (c: string) => Promise<void>;
      quit: () => Promise<void>;
    };
    metricsSubscriber.subscribe = async () => undefined;
    metricsSubscriber.unsubscribe = async () => undefined;
    metricsSubscriber.quit = async () => undefined;

    const transferBus = new TransferProgressBus();
    const alertBus = new AlertStreamBus();
    const bulkBus = new BulkStreamBus();
    const ansibleBus = new AnsibleStreamBus();

    const app = Fastify();
    registerTenantContextHook(app, pool);
    registerTenantAndPlatformRoutes(app, pool);
    registerManagementRoutes(app, pool);
    await registerFileRoutes(app, pool, fakeCredentials, {
      maxUploadBytes: 1024 * 1024,
      maxEditBytes: 512 * 1024,
      transferBus,
      sftpRunner: (async () => {
        sftpInvocations += 1;
        throw new Error('Should not invoke SFTP across tenants');
      }) as SftpSessionRunner,
    });

    const metricsGw = registerMetricsWebSocketGateway(app, pool, metricsSubscriber);
    const transfersGw = registerTransfersWebSocketGateway(app, pool, transferBus);
    const alertsGw = registerAlertsWebSocketGateway(app, pool, alertBus);
    const bulkGw = registerBulkWebSocketGateway(app, pool, bulkBus);
    const ansibleGw = registerAnsibleWebSocketGateway(app, pool, ansibleBus);

    // Override JWT verification via standard auth helper
    app.addHook('onRequest', async (request) => {
      const auth = request.headers.authorization;
      if (auth?.startsWith('Bearer ')) {
        const verified = await verifyAccessToken(auth.slice(7));
        request.serverAuth = {
          id: String(verified.payload.sub),
          tenantId: String(verified.payload.tenantId),
          email: String(verified.payload.email ?? ''),
        };
      }
    });

    await app.listen({ port: 0, host: '127.0.0.1' });
    const addr = app.server.address();
    if (!addr || typeof addr === 'string') throw new Error('Expected HTTP port');
    const baseUrl = `http://127.0.0.1:${addr.port}`;
    const wsUrl = `ws://127.0.0.1:${addr.port}`;

    try {
      const platformAdminToken = await signAccessToken({
        id: platformAdminId,
        tenantId: tenantAId,
        email: 'platform-admin@serverhub.local',
      });

      // 1. Platform Admin provisions Tenant B with its own Super Administrator user
      const createTenantB = await fetch(`${baseUrl}/platform/tenants`, {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${platformAdminToken}`,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          name: 'Beta Corp',
          slug: 'beta-corp',
          adminEmail: 'admin@beta.local',
          adminDisplayName: 'Beta Admin',
          adminPassword: 'StrongBetaPassword123!',
          timezone: 'Europe/Berlin',
          maxServers: 250,
        }),
      });
      expect(createTenantB.status).toBe(201);
      const createdB = (await createTenantB.json()) as {
        tenant: { id: string; slug: string };
        adminUser: { id: string; tenantId: string; email: string };
      };
      const tenantBId = createdB.tenant.id;
      const tenantBAdminId = createdB.adminUser.id;
      const tenantBToken = await signAccessToken({
        id: tenantBAdminId,
        tenantId: tenantBId,
        email: 'admin@beta.local',
      });

      // 2. Tenant B's Super Administrator CANNOT access platform admin routes (403)
      const nonPlatformAttempt = await fetch(`${baseUrl}/platform/tenants`, {
        headers: { Authorization: `Bearer ${tenantBToken}` },
      });
      expect(nonPlatformAttempt.status).toBe(403);

      // 3. Per-request PostgreSQL RLS app.tenant_id binding + tenant-scoped users, roles & settings
      const bUsersRes = await fetch(`${baseUrl}/users`, {
        headers: { Authorization: `Bearer ${tenantBToken}` },
      });
      expect(bUsersRes.status).toBe(200);
      const bUsers = (await bUsersRes.json()) as Array<{ id: string; tenant_id: string }>;
      expect(bUsers.map((u) => u.id)).toEqual([tenantBAdminId]);
      expect(rlsSetConfigCalls).toContain(tenantBId);

      // Tenant B updating a Tenant A role has no cross-tenant effect
      await fetch(`${baseUrl}/roles/${superRoleAId}`, {
        method: 'PATCH',
        headers: {
          Authorization: `Bearer ${tenantBToken}`,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ name: 'Hijacked' }),
      });
      expect(roles.get(superRoleAId)?.name).toBe('Super Administrator');

      // Tenant B updating settings modifies ONLY Tenant B's settings, leaving Tenant A untouched
      const patchSettingsB = await fetch(`${baseUrl}/tenant/settings`, {
        method: 'PATCH',
        headers: {
          Authorization: `Bearer ${tenantBToken}`,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ timezone: 'Asia/Tokyo', enforce2fa: true }),
      });
      expect(patchSettingsB.status).toBe(200);
      expect(tenantSettings.get(tenantBId)?.timezone).toBe('Asia/Tokyo');
      expect(tenantSettings.get(tenantAId)?.timezone).toBe('UTC');
      expect(tenantSettings.get(tenantAId)?.enforce_2fa).toBe(false);

      // 4. Tenant B's Super Administrator CANNOT read/download/edit Tenant A's files via SFTP
      const fileListAttempt = await fetch(`${baseUrl}/servers/${serverAId}/files/list?path=/etc`, {
        headers: { Authorization: `Bearer ${tenantBToken}` },
      });
      expect(fileListAttempt.status).toBe(404);

      const fileReadAttempt = await fetch(
        `${baseUrl}/servers/${serverAId}/files/content?path=/etc/passwd`,
        { headers: { Authorization: `Bearer ${tenantBToken}` } },
      );
      expect(fileReadAttempt.status).toBe(404);

      const fileWriteAttempt = await fetch(`${baseUrl}/servers/${serverAId}/files/content`, {
        method: 'PUT',
        headers: {
          Authorization: `Bearer ${tenantBToken}`,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ path: '/tmp/pwn', content: 'x' }),
      });
      expect(fileWriteAttempt.status).toBe(404);
      expect(sftpInvocations).toBe(0);

      // 5. Cross-tenant WebSocket stream isolation
      // 5a. /ws/metrics?serverId=<serverAId> upgrade rejected (403)
      await expect(
        new Promise<void>((resolve, reject) => {
          const ws = new WebSocket(`${wsUrl}/ws/metrics?serverId=${serverAId}`, {
            headers: { Authorization: `Bearer ${tenantBToken}` },
          });
          ws.on('unexpected-response', (_req, res) => {
            expect(res.statusCode).toBe(403);
            resolve();
          });
          ws.on('open', () => reject(new Error('Should not allow cross-tenant metrics WS')));
        }),
      ).resolves.toBeUndefined();

      // 5b. Unfiltered /ws/metrics rejects dynamic subscribe command for Tenant A server
      const metricsWs = new WebSocket(`${wsUrl}/ws/metrics`, {
        headers: { Authorization: `Bearer ${tenantBToken}` },
      });
      await new Promise<void>((resolve, reject) => {
        metricsWs.on('open', () => resolve());
        metricsWs.on('error', reject);
      });
      const metricsMsg = await new Promise<Record<string, unknown>>((resolve) => {
        metricsWs.on('message', (d) => resolve(JSON.parse(String(d)) as Record<string, unknown>));
        metricsWs.send(JSON.stringify({ action: 'subscribe', serverId: serverAId }));
      });
      expect(metricsMsg.type).toBe('error');
      expect(metricsMsg.code).toBe('forbidden');
      metricsWs.close();

      // 5c. /ws/transfers?serverId=<serverAId> upgrade rejected (403)
      await expect(
        new Promise<void>((resolve, reject) => {
          const ws = new WebSocket(`${wsUrl}/ws/transfers?serverId=${serverAId}`, {
            headers: { Authorization: `Bearer ${tenantBToken}` },
          });
          ws.on('unexpected-response', (_req, res) => {
            expect(res.statusCode).toBe(403);
            resolve();
          });
          ws.on('open', () => reject(new Error('Should not allow cross-tenant transfer WS')));
        }),
      ).resolves.toBeUndefined();

      // 5d. /ws/bulk?bulkId=<bulkAId> and /ws/ansible?runId=<ansibleAId> reject cross-tenant upgrade (404)
      await expect(
        new Promise<void>((resolve, reject) => {
          const ws = new WebSocket(`${wsUrl}/ws/bulk?bulkId=${bulkAId}`, {
            headers: { Authorization: `Bearer ${tenantBToken}` },
          });
          ws.on('unexpected-response', (_req, res) => {
            expect(res.statusCode).toBe(404);
            resolve();
          });
          ws.on('open', () => reject(new Error('Should not allow cross-tenant bulk WS')));
        }),
      ).resolves.toBeUndefined();

      await expect(
        new Promise<void>((resolve, reject) => {
          const ws = new WebSocket(`${wsUrl}/ws/ansible?runId=${ansibleAId}`, {
            headers: { Authorization: `Bearer ${tenantBToken}` },
          });
          ws.on('unexpected-response', (_req, res) => {
            expect(res.statusCode).toBe(404);
            resolve();
          });
          ws.on('open', () => reject(new Error('Should not allow cross-tenant ansible WS')));
        }),
      ).resolves.toBeUndefined();

      // 5e. /ws/alerts connected for Tenant B NEVER receives Tenant A alert events
      const bAlertsReceived: unknown[] = [];
      const bAlertWs = new WebSocket(`${wsUrl}/ws/alerts`, {
        headers: { Authorization: `Bearer ${tenantBToken}` },
      });
      await new Promise<void>((resolve, reject) => {
        bAlertWs.on('open', () => resolve());
        bAlertWs.on('error', reject);
      });
      bAlertWs.on('message', (d) => {
        const ev = JSON.parse(String(d)) as { type?: string };
        if (ev.type !== 'connected') bAlertsReceived.push(ev);
      });
      alertBus.publish({
        type: 'alert_fired',
        tenantId: tenantAId,
        alert: {
          id: crypto.randomUUID(),
          server_id: serverAId,
          metric_key: 'cpu_percent',
          severity: 'Critical',
          state: 'firing',
          title: 'Tenant A Secret Alert',
          message: 'Must not leak to Tenant B',
          current_value: 99,
          threshold: 90,
          fired_at: new Date().toISOString(),
        },
        timestamp: new Date().toISOString(),
      });
      await new Promise((r) => setTimeout(r, 40));
      bAlertWs.close();
      expect(bAlertsReceived).toHaveLength(0);
    } finally {
      await metricsGw.close();
      await transfersGw.close();
      await alertsGw.close();
      await bulkGw.close();
      await ansibleGw.close();
      await app.close();
    }
  });
});
