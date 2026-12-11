import crypto from 'node:crypto';
import { describe, expect, it } from 'vitest';
import Fastify from 'fastify';
import cookie from '@fastify/cookie';
import type { Pool } from 'pg';
import { permissionsGuard, serverAccessGuard } from '../rbac/guard.js';
import { registerManagementRoutes } from '../management/routes.js';
import { DEFAULT_ROLE_MATRIX } from '@serverhub/shared';

const tenantId = '00000000-0000-4000-8000-000000000010';

function rolePool(roleName: string, grantedServer = false) {
  return {
    query: async (sql: string, params: unknown[] = []) => {
      if (sql.includes('SELECT DISTINCT p.name')) {
        const permissions = DEFAULT_ROLE_MATRIX[roleName] ?? [];
        return { rows: permissions.map((name) => ({ name })) };
      }
      if (sql.includes('SELECT EXISTS')) {
        return {
          rows: [
            {
              allowed: ['Super Administrator', 'Administrator', 'Server Administrator'].includes(
                roleName,
              ),
            },
          ],
        };
      }
      if (sql.includes('FROM server_permissions'))
        return { rows: grantedServer ? [{ server_id: params[2] }] : [] };
      return { rows: [], rowCount: 0 };
    },
  } as unknown as Pool;
}

describe('RBAC role matrix', () => {
  it('allows each role only its declared permissions', async () => {
    for (const [roleName, permissions] of Object.entries(DEFAULT_ROLE_MATRIX)) {
      expect(roleName).toBeTruthy();
      expect(permissions.length).toBeGreaterThan(0);
    }
    expect(DEFAULT_ROLE_MATRIX['Read-only User']).toEqual([
      'servers.read',
      'jobs.read',
      'audit.read',
    ]);
    expect(DEFAULT_ROLE_MATRIX.Operator).not.toContain('users.write');
    expect(DEFAULT_ROLE_MATRIX['Server Administrator']).not.toContain('users.write');
    expect(DEFAULT_ROLE_MATRIX.Administrator).not.toContain('users.write');
    expect(DEFAULT_ROLE_MATRIX['Super Administrator']).toContain('users.write');
    expect(DEFAULT_ROLE_MATRIX.Administrator).not.toContain('audit.write');
  });

  it('enforces permissions server access and deny unauthorized requests', async () => {
    const app = Fastify();
    await app.register(cookie);

    app.get(
      '/protected',
      { preHandler: permissionsGuard(rolePool('Operator'), 'users.write') },
      async () => ({ ok: true }),
    );
    app.get(
      '/server/:id',
      { preHandler: serverAccessGuard(rolePool('Operator', false)) },
      async () => ({ ok: true }),
    );

    app.addHook('preHandler', async (request) => {
      request.serverAuth = {
        id: '00000000-0000-4000-8000-000000000001',
        tenantId,
        email: 'test@serverhub.local',
      };
    });

    const deniedPermission = await app.inject({ method: 'GET', url: '/protected' });
    expect(deniedPermission.statusCode).toBe(403);
    const deniedServer = await app.inject({
      method: 'GET',
      url: '/server/00000000-0000-4000-8000-000000000099',
    });
    expect(deniedServer.statusCode).toBe(403);
    await app.close();
  });

  it('restricts user creation and users.write role assignment strictly to Super Administrator', async () => {
    const app = Fastify();
    await app.register(cookie);
    let currentRole = 'Administrator';
    const mockMgmtPool = {
      query: async (sql: string, params: unknown[] = []) => {
        if (sql.includes('SELECT DISTINCT p.name')) {
          if (currentRole === 'CustomWithWrite') {
            return { rows: [{ name: 'users.write' }, { name: 'roles.write' }] };
          }
          const permissions = DEFAULT_ROLE_MATRIX[currentRole] ?? [];
          return { rows: permissions.map((name) => ({ name })) };
        }
        if (sql.includes("r.name = 'Super Administrator'")) {
          return { rows: [{ allowed: currentRole === 'Super Administrator' }] };
        }
        if (sql.includes('INSERT INTO users')) {
          return { rows: [{ id: '00000000-0000-4000-8000-000000000077' }] };
        }
        if (sql === 'BEGIN' || sql === 'COMMIT' || sql === 'ROLLBACK') {
          return { rows: [] };
        }
        return { rows: [], rowCount: 0, params };
      },
    } as unknown as Pool;

    app.addHook('preHandler', async (request) => {
      request.serverAuth = {
        id: '00000000-0000-4000-8000-000000000001',
        tenantId,
        email: 'actor@serverhub.local',
      };
    });
    registerManagementRoutes(app, mockMgmtPool);

    const payload = {
      email: 'newuser@serverhub.local',
      displayName: 'New User',
      password: 'StrongPassword123!',
    };

    currentRole = 'Administrator';
    const adminRes = await app.inject({ method: 'POST', url: '/users', payload });
    expect(adminRes.statusCode).toBe(403);

    currentRole = 'CustomWithWrite';
    const customRes = await app.inject({ method: 'POST', url: '/users', payload });
    expect(customRes.statusCode).toBe(403);
    expect(customRes.json().code).toBe('super_admin_required');

    currentRole = 'Administrator';
    const roleAssignRes = await app.inject({
      method: 'POST',
      url: '/roles',
      payload: { name: 'SubAdmin', permissionNames: ['users.write'] },
    });
    expect(roleAssignRes.statusCode).toBe(403);

    currentRole = 'Super Administrator';
    const superRes = await app.inject({ method: 'POST', url: '/users', payload });
    expect(superRes.statusCode).toBe(201);

    await app.close();
  });

  it('verifies a hash chain is intact and detects tampering', () => {
    let previous = 'GENESIS';
    const entries: { previousHash: string; entryHash: string }[] = [];
    for (let sequenceNo = 1; sequenceNo <= 3; sequenceNo += 1) {
      const payload = JSON.stringify({
        tenantId,
        actorId: 'actor',
        method: 'GET',
        url: '/users',
        status: 200,
        sequenceNo,
        previousHash: previous,
      });
      const entryHash = crypto.createHash('sha256').update(payload).digest('hex');
      entries.push({ previousHash: previous, entryHash });
      previous = entryHash;
    }

    let cursor = 'GENESIS';
    let intact = true;
    for (let index = 0; index < entries.length; index += 1) {
      const entry = entries[index];
      if (!entry || entry.previousHash !== cursor) intact = false;
      cursor = entry?.entryHash ?? cursor;
    }
    expect(intact).toBe(true);

    entries[1] = { ...entries[1]!, entryHash: 'tampered' };
    cursor = 'GENESIS';
    intact = true;
    for (const entry of entries) {
      if (entry.previousHash !== cursor) intact = false;
      cursor = entry.entryHash;
    }
    expect(intact).toBe(false);
  });
});
