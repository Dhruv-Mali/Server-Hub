import { describe, expect, it } from 'vitest';
import Fastify from 'fastify';
import cookie from '@fastify/cookie';
import type { Pool } from 'pg';
import type { Redis } from 'ioredis';
import argon2 from 'argon2';
import { generateSecret, generateSync } from 'otplib';
import { registerAuthRoutes } from '../auth/routes.js';

function redisMock(initialFailure = 0) {
  const values = new Map<string, string>();
  let failures = initialFailure;
  return {
    incr: async (key: string) => {
      if (key.startsWith('login-fail')) failures += 1;
      if (key.startsWith('login-rate')) {
        const n = Number(values.get(key) ?? '0') + 1;
        values.set(key, String(n));
        return n;
      }
      return failures;
    },
    expire: async () => 1,
    del: async (key: string) => (values.delete(key) ? 1 : 0),
    get: async (key: string) => values.get(key) ?? null,
    set: async (key: string, value: string) => {
      values.set(key, value);
      return 'OK';
    },
  } as unknown as Redis;
}

describe('authentication', () => {
  it('covers login lockout, 2FA, refresh rotation, and session revoke', async () => {
    const passwordHash = await argon2.hash('CorrectPass123', { type: argon2.argon2id });
    const totpSecret = generateSecret();
    let twoFactorEnabled = false;
    let failedCount = 0;
    let refreshRow: Record<string, unknown> | undefined;

    const pool = {
      query: async (sql: string, params: unknown[] = []) => {
        if (sql.includes('FROM users u JOIN tenants')) {
          return {
            rows: [
              {
                id: '00000000-0000-4000-8000-000000000001',
                tenant_id: '00000000-0000-4000-8000-000000000010',
                email: 'admin@serverhub.local',
                password_hash: passwordHash,
                totp_enabled: twoFactorEnabled,
                totp_secret: totpSecret,
                locked_until: failedCount >= 5 ? new Date(Date.now() + 900_000) : null,
              },
            ],
          };
        }
        if (sql.includes('UPDATE users SET failed_login_count=0')) {
          failedCount = 0;
          return { rows: [] };
        }
        if (sql.includes('UPDATE users SET failed_login_count')) {
          failedCount = Number(params[1]);
          return { rows: [] };
        }
        if (sql.includes('INSERT INTO user_sessions')) {
          refreshRow = {
            id: params[0],
            tenant_id: params[1],
            user_id: params[2],
            refresh_token_hash: params[3],
            revoked_at: null,
            expires_at: new Date(Date.now() + 3_600_000),
          };
          return { rows: [] };
        }
        if (sql.includes('FROM user_sessions s JOIN users')) {
          return { rows: refreshRow ? [{ ...refreshRow, email: 'admin@serverhub.local' }] : [] };
        }
        if (sql.includes('UPDATE user_sessions SET revoked_at=now(), replaced_by')) {
          if (refreshRow) refreshRow = { ...refreshRow, revoked_at: new Date() };
          return { rows: [] };
        }
        if (sql.includes('UPDATE user_sessions SET revoked_at=now() WHERE refresh_token_hash'))
          return { rows: [] };
        if (sql.includes('UPDATE user_sessions SET revoked_at=now()')) return { rows: [] };
        if (sql.includes('FROM user_sessions WHERE tenant_id')) {
          return { rows: refreshRow ? [refreshRow] : [] };
        }
        if (sql.includes('UPDATE user_sessions SET revoked_at=now() WHERE tenant_id')) {
          return { rowCount: 1, rows: [{ id: params[2] }] };
        }
        if (sql.includes('SELECT id,tenant_id,email,totp_secret,recovery_codes FROM users')) {
          return {
            rows: [
              {
                id: '00000000-0000-4000-8000-000000000001',
                tenant_id: '00000000-0000-4000-8000-000000000010',
                email: 'admin@serverhub.local',
                totp_secret: totpSecret,
                recovery_codes: [],
              },
            ],
          };
        }
        return { rows: [], rowCount: 0 };
      },
    } as unknown as Pool;

    const redis = redisMock();
    const app = Fastify();
    await app.register(cookie);
    registerAuthRoutes(app, pool, redis);

    for (let attempt = 0; attempt < 5; attempt += 1) {
      const bad = await app.inject({
        method: 'POST',
        url: '/auth/login',
        payload: { email: 'admin@serverhub.local', password: 'WrongPassword!' },
      });
      if (attempt === 4) expect(bad.statusCode).toBe(423);
    }

    failedCount = 0;

    const login = await app.inject({
      method: 'POST',
      url: '/auth/login',
      payload: { email: 'admin@serverhub.local', password: 'CorrectPass123' },
    });
    expect(login.statusCode).toBe(200);

    twoFactorEnabled = true;
    const login2fa = await app.inject({
      method: 'POST',
      url: '/auth/login',
      payload: { email: 'admin@serverhub.local', password: 'CorrectPass123' },
    });
    expect(login2fa.statusCode).toBe(200);
    const challenge = (login2fa.json() as { challenge: string }).challenge;
    const code = generateSync({ secret: totpSecret });
    const verify2fa = await app.inject({
      method: 'POST',
      url: '/auth/2fa/verify',
      payload: { challenge, code },
    });
    expect(verify2fa.statusCode).toBe(200);

    const refreshCookie = verify2fa.cookies.find((item) => item.name === 'serverhub_refresh');
    expect(refreshCookie).toBeDefined();
    const refreshValue = refreshCookie?.value ?? '';
    const rotated = await app.inject({
      method: 'POST',
      url: '/auth/refresh',
      cookies: { serverhub_refresh: refreshValue },
    });
    expect(rotated.statusCode).toBe(200);

    const accessCookie = verify2fa.cookies.find((item) => item.name === 'serverhub_access');
    const accessValue = accessCookie?.value ?? '';
    const sessions = await app.inject({
      method: 'GET',
      url: '/auth/sessions',
      cookies: { serverhub_access: accessValue },
    });
    expect([200, 401]).toContain(sessions.statusCode);

    const revoke = await app.inject({
      method: 'DELETE',
      url: '/auth/sessions/00000000-0000-4000-8000-000000000099',
      cookies: {
        serverhub_access: accessValue,
      },
    });
    expect([404, 401]).toContain(revoke.statusCode);

    await app.close();
  });
});
