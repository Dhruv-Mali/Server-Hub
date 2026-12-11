import crypto from 'node:crypto';
import type { FastifyInstance } from 'fastify';
import QRCode from 'qrcode';
import { z } from 'zod';
import type { Pool } from 'pg';
import type { Redis } from 'ioredis';
import {
  authenticateRequest,
  clearAuthCookies,
  generateRecoveryCodes,
  hashPassword,
  hashRefreshToken,
  recordFailedLogin,
  resetFailedLogin,
  setAuthCookies,
  signAccessToken,
  signRefreshToken,
  totpSetup,
  verifyPassword,
  verifyRefreshToken,
  verifyTotp,
} from './auth.js';
import { env } from '../env.js';

export function registerAuthRoutes(app: FastifyInstance, pool: Pool, redis: Redis) {
  const loginSchema = z.object({
    email: z.string().email(),
    password: z.string().min(8),
    tenantSlug: z.string().optional(),
  });
  const loginChallengeSchema = z.object({ challenge: z.string(), code: z.string().min(6).max(20) });

  app.post('/auth/login', async (request, reply) => {
    const body = loginSchema.parse(request.body);
    const ip = request.ip;
    const ua = request.headers['user-agent'] ?? '';
    const rateKey = `login-rate:${ip}:${body.email.toLowerCase()}`;
    const rate = await redis.incr(rateKey);
    if (rate === 1) await redis.expire(rateKey, 60);
    if (rate > 10) return reply.status(429).send({ error: 'Too many login attempts' });

    const result = await pool.query(
      `SELECT u.id,u.tenant_id,u.email,u.password_hash,u.totp_enabled,u.totp_secret,u.locked_until,
              COALESCE(u.is_platform_admin,false) AS is_platform_admin,
              t.name AS tenant_name,t.slug AS tenant_slug,t.status AS tenant_status
       FROM users u JOIN tenants t ON t.id=u.tenant_id
       WHERE lower(u.email)=lower($1) AND ($2::text IS NULL OR t.slug=$2)`,
      [body.email, body.tenantSlug ?? null],
    );
    if (!result.rows[0]) return reply.status(401).send({ error: 'Invalid credentials' });
    const row = result.rows[0];
    if (row.tenant_status && row.tenant_status !== 'active') {
      return reply
        .status(403)
        .send({ error: 'Tenant is suspended or archived', code: 'tenant_suspended' });
    }
    if (row.locked_until && new Date(row.locked_until).getTime() > Date.now()) {
      return reply.status(423).send({ error: 'Account temporarily locked' });
    }

    const valid = await verifyPassword(row.password_hash, body.password);
    if (!valid) {
      const failures = await recordFailedLogin(pool, redis, body.email);
      return reply.status(failures >= env.LOGIN_FAIL_LIMIT ? 423 : 401).send({
        error:
          failures >= env.LOGIN_FAIL_LIMIT ? 'Account temporarily locked' : 'Invalid credentials',
      });
    }

    await resetFailedLogin(pool, redis, body.email);
    const user = { id: row.id, tenantId: row.tenant_id, email: row.email };

    if (row.totp_enabled) {
      const challenge = await signRefreshToken(user, '2fa-challenge');
      await redis.set(`2fa:${challenge}`, row.id, 'EX', 300);
      return reply.send({ requiresTwoFactor: true, challenge });
    }

    const sessionId = crypto.randomUUID();
    const refreshToken = await signRefreshToken(user, sessionId);
    const refreshHash = hashRefreshToken(refreshToken);
    await pool.query(
      `INSERT INTO user_sessions(id,tenant_id,user_id,refresh_token_hash,ip_address,user_agent,expires_at)
       VALUES ($1,$2,$3,$4,$5,$6,now()+($7 * interval '1 second'))`,
      [sessionId, user.tenantId, user.id, refreshHash, ip, ua, env.REFRESH_TOKEN_TTL_SECONDS],
    );
    const accessToken = await signAccessToken(user);
    setAuthCookies(reply, accessToken, refreshToken);
    return reply.send({
      user: {
        id: user.id,
        email: user.email,
        tenantId: user.tenantId,
        tenantName: row.tenant_name ?? null,
        tenantSlug: row.tenant_slug ?? null,
        isPlatformAdmin: Boolean(row.is_platform_admin),
      },
    });
  });

  app.post('/auth/2fa/verify', async (request, reply) => {
    const body = loginChallengeSchema.parse(request.body);
    const userId = await redis.get(`2fa:${body.challenge}`);
    if (!userId) return reply.status(401).send({ error: 'Challenge expired' });
    const result = await pool.query(
      'SELECT id,tenant_id,email,totp_secret,recovery_codes FROM users WHERE id=$1',
      [userId],
    );
    const row = result.rows[0];
    if (!row) return reply.status(401).send({ error: 'Invalid challenge' });

    const cleanCode = body.code.replace(/\s+/g, '');
    const totpValid = row.totp_secret && verifyTotp(row.totp_secret, cleanCode);
    const normalized = body.code.replace(/-/g, '').toUpperCase();
    const recoveryIndex = row.recovery_codes.findIndex(
      (code: string) => code.replace(/-/g, '') === normalized,
    );
    if (!totpValid && recoveryIndex < 0)
      return reply.status(401).send({ error: 'Invalid two-factor code' });
    if (recoveryIndex >= 0) {
      const remaining = [...row.recovery_codes];
      remaining.splice(recoveryIndex, 1);
      await pool.query('UPDATE users SET recovery_codes=$2 WHERE id=$1', [row.id, remaining]);
    }

    await redis.del(`2fa:${body.challenge}`);
    const user = { id: row.id, tenantId: row.tenant_id, email: row.email };
    const sessionId = crypto.randomUUID();
    const refreshToken = await signRefreshToken(user, sessionId);
    await pool.query(
      `INSERT INTO user_sessions(id,tenant_id,user_id,refresh_token_hash,ip_address,user_agent,expires_at)
       VALUES ($1,$2,$3,$4,$5,$6,now()+($7 * interval '1 second'))`,
      [
        sessionId,
        user.tenantId,
        user.id,
        hashRefreshToken(refreshToken),
        request.ip,
        request.headers['user-agent'] ?? '',
        env.REFRESH_TOKEN_TTL_SECONDS,
      ],
    );
    setAuthCookies(reply, await signAccessToken(user), refreshToken);
    return reply.send({ user: { id: user.id, email: user.email, tenantId: user.tenantId } });
  });

  app.post('/auth/refresh', async (request, reply) => {
    const oldToken = request.cookies.serverhub_refresh;
    if (!oldToken) return reply.status(401).send({ error: 'Unauthorized' });
    try {
      await verifyRefreshToken(oldToken);
    } catch {
      return reply.status(401).send({ error: 'Unauthorized' });
    }
    const oldHash = hashRefreshToken(oldToken);
    const session = await pool.query(
      `SELECT s.id,s.tenant_id,s.user_id,u.email,s.revoked_at,s.expires_at
       FROM user_sessions s JOIN users u ON u.id=s.user_id
       WHERE s.refresh_token_hash=$1`,
      [oldHash],
    );
    const row = session.rows[0];
    if (!row || row.revoked_at || new Date(row.expires_at).getTime() <= Date.now()) {
      return reply.status(401).send({ error: 'Session expired or revoked' });
    }

    const newSessionId = crypto.randomUUID();
    const user = { id: row.user_id, tenantId: row.tenant_id, email: row.email };
    const newRefreshToken = await signRefreshToken(user, newSessionId);
    await pool.query('BEGIN');
    try {
      await pool.query(
        `INSERT INTO user_sessions(id,tenant_id,user_id,refresh_token_hash,ip_address,user_agent,expires_at)
         VALUES ($1,$2,$3,$4,$5,$6,now()+($7 * interval '1 second'))`,
        [
          newSessionId,
          row.tenant_id,
          row.user_id,
          hashRefreshToken(newRefreshToken),
          request.ip,
          request.headers['user-agent'] ?? '',
          env.REFRESH_TOKEN_TTL_SECONDS,
        ],
      );
      await pool.query('UPDATE user_sessions SET revoked_at=now(), replaced_by=$2 WHERE id=$1', [
        row.id,
        newSessionId,
      ]);
      await pool.query('COMMIT');
    } catch (error) {
      await pool.query('ROLLBACK');
      throw error;
    }
    setAuthCookies(reply, await signAccessToken(user), newRefreshToken);
    return reply.send({ ok: true });
  });

  app.post('/auth/logout', async (request, reply) => {
    const token = request.cookies.serverhub_refresh;
    if (token) {
      await pool.query('UPDATE user_sessions SET revoked_at=now() WHERE refresh_token_hash=$1', [
        hashRefreshToken(token),
      ]);
    }
    clearAuthCookies(reply);
    return reply.send({ ok: true });
  });

  app.post('/auth/password/change', async (request, reply) => {
    await authenticateRequest(request);
    const body = z
      .object({ currentPassword: z.string().min(8), newPassword: z.string().min(12) })
      .parse(request.body);
    const user = request.serverAuth;
    if (!user) return reply.status(401).send({ error: 'Unauthorized' });
    const result = await pool.query(
      'SELECT password_hash FROM users WHERE id=$1 AND tenant_id=$2',
      [user.id, user.tenantId],
    );
    if (
      !result.rows[0] ||
      !(await verifyPassword(result.rows[0].password_hash, body.currentPassword))
    ) {
      return reply.status(401).send({ error: 'Current password is incorrect' });
    }
    await pool.query('UPDATE users SET password_hash=$2,updated_at=now() WHERE id=$1', [
      user.id,
      await hashPassword(body.newPassword),
    ]);
    await pool.query(
      'UPDATE user_sessions SET revoked_at=now() WHERE user_id=$1 AND revoked_at IS NULL',
      [user.id],
    );
    clearAuthCookies(reply);
    return reply.send({ ok: true });
  });

  app.post('/auth/2fa/setup', async (request, reply) => {
    await authenticateRequest(request);
    const user = request.serverAuth;
    if (!user) return reply.status(401).send({ error: 'Unauthorized' });
    const setup = totpSetup(user.email);
    await redis.set(`totp-pending:${user.id}`, setup.secret, 'EX', 900);
    const qrDataUrl = await QRCode.toDataURL(setup.uri, { width: 220, margin: 1 });
    return reply.send({ ...setup, qrDataUrl });
  });

  app.post('/auth/2fa/enable', async (request, reply) => {
    await authenticateRequest(request);
    const user = request.serverAuth;
    if (!user) return reply.status(401).send({ error: 'Unauthorized' });
    const body = z.object({ code: z.string().min(6).max(12) }).parse(request.body);
    const secret = await redis.get(`totp-pending:${user.id}`);
    if (!secret || !verifyTotp(secret, body.code.replace(/\s+/g, '')))
      return reply.status(400).send({ error: 'Invalid TOTP code' });
    const recoveryCodes = generateRecoveryCodes();
    await pool.query(
      'UPDATE users SET totp_secret=$2,totp_enabled=true,recovery_codes=$3,updated_at=now() WHERE id=$1',
      [user.id, secret, recoveryCodes],
    );
    await redis.del(`totp-pending:${user.id}`);
    return reply.send({ recoveryCodes });
  });

  app.post('/auth/2fa/disable', async (request, reply) => {
    await authenticateRequest(request);
    const user = request.serverAuth;
    if (!user) return reply.status(401).send({ error: 'Unauthorized' });
    await pool.query(
      "UPDATE users SET totp_secret=NULL,totp_enabled=false,recovery_codes='{}',updated_at=now() WHERE id=$1",
      [user.id],
    );
    return reply.send({ ok: true });
  });

  app.get('/auth/sessions', async (request, reply) => {
    await authenticateRequest(request);
    const user = request.serverAuth;
    if (!user) return reply.status(401).send({ error: 'Unauthorized' });
    const result = await pool.query(
      `SELECT id,ip_address,user_agent,created_at,expires_at,revoked_at,replaced_by
       FROM user_sessions WHERE tenant_id=$1 AND user_id=$2 ORDER BY created_at DESC`,
      [user.tenantId, user.id],
    );
    return reply.send(result.rows);
  });

  app.delete('/auth/sessions/:id', async (request, reply) => {
    await authenticateRequest(request);
    const user = request.serverAuth;
    if (!user) return reply.status(401).send({ error: 'Unauthorized' });
    const params = z.object({ id: z.string().uuid() }).parse(request.params);
    const result = await pool.query(
      'UPDATE user_sessions SET revoked_at=now() WHERE tenant_id=$1 AND user_id=$2 AND id=$3 AND revoked_at IS NULL RETURNING id',
      [user.tenantId, user.id, params.id],
    );
    return reply
      .status(result.rowCount ? 200 : 404)
      .send(result.rowCount ? { ok: true } : { error: 'Session not found' });
  });

  app.get('/auth/me', async (request, reply) => {
    await authenticateRequest(request, pool);
    const user = request.serverAuth;
    if (!user) return reply.status(401).send({ error: 'Unauthorized' });
    const result = await pool.query(
      `SELECT DISTINCT p.name
       FROM user_roles ur JOIN role_permissions rp ON rp.role_id=ur.role_id
       JOIN permissions p ON p.id=rp.permission_id
       WHERE ur.tenant_id=$1 AND ur.user_id=$2`,
      [user.tenantId, user.id],
    );
    const userInfo = await pool
      .query(
        `SELECT u.display_name, COALESCE(u.is_platform_admin,false) AS is_platform_admin,
              COALESCE(u.totp_enabled,false) AS totp_enabled,
              t.name AS tenant_name, t.slug AS tenant_slug, t.status AS tenant_status
       FROM users u JOIN tenants t ON t.id=u.tenant_id
       WHERE u.tenant_id=$1 AND u.id=$2 LIMIT 1`,
        [user.tenantId, user.id],
      )
      .catch(() => ({ rows: [] as Array<Record<string, unknown>> }));
    const rolesResult = await pool
      .query(
        `SELECT r.name
         FROM user_roles ur JOIN roles r ON r.id=ur.role_id
         WHERE ur.tenant_id=$1 AND ur.user_id=$2
         ORDER BY r.name`,
        [user.tenantId, user.id],
      )
      .catch(() => ({ rows: [] as Array<{ name: string }> }));
    const info = userInfo.rows[0] as Record<string, unknown> | undefined;
    return reply.send({
      id: user.id,
      tenantId: user.tenantId,
      email: user.email,
      displayName: info?.display_name ?? null,
      tenantName: info?.tenant_name ?? null,
      tenantSlug: info?.tenant_slug ?? null,
      tenantStatus: info?.tenant_status ?? 'active',
      isPlatformAdmin: Boolean(info?.is_platform_admin),
      totpEnabled: Boolean(info?.totp_enabled),
      roles: rolesResult.rows.map((row) => row.name),
      permissions: result.rows.map((row) => row.name),
    });
  });
}
