import crypto from 'node:crypto';
import argon2 from 'argon2';
import { generateSecret, generateURI, verifySync } from 'otplib';
import { SignJWT, jwtVerify } from 'jose';
import type { JWTVerifyResult } from 'jose';
import type { FastifyReply, FastifyRequest } from 'fastify';
import type { Pool } from 'pg';
import type { Redis } from 'ioredis';
import { env } from '../env.js';
import { authenticateApiKey, extractApiKeyFromRequest } from '../api-keys/service.js';

export type AuthUser = {
  id: string;
  tenantId: string;
  email: string;
  apiKeyId?: string;
  apiKeyScopes?: string[];
};

declare module 'fastify' {
  interface FastifyRequest {
    serverAuth?: AuthUser;
  }
}

const accessKey = new TextEncoder().encode(env.JWT_ACCESS_SECRET);
const refreshKey = new TextEncoder().encode(env.JWT_REFRESH_SECRET);

export const hashRefreshToken = (token: string) =>
  crypto.createHash('sha256').update(token).digest('hex');

export async function signAccessToken(user: AuthUser) {
  return new SignJWT({ tenantId: user.tenantId, email: user.email })
    .setProtectedHeader({ alg: 'HS256', typ: 'JWT' })
    .setSubject(user.id)
    .setIssuer('serverhub')
    .setAudience('serverhub-api')
    .setIssuedAt()
    .setExpirationTime(`${env.ACCESS_TOKEN_TTL_SECONDS}s`)
    .sign(accessKey);
}

export async function signRefreshToken(user: AuthUser, sessionId: string) {
  return new SignJWT({ tenantId: user.tenantId, sid: sessionId })
    .setProtectedHeader({ alg: 'HS256', typ: 'JWT' })
    .setSubject(user.id)
    .setIssuer('serverhub')
    .setAudience('serverhub-api')
    .setIssuedAt()
    .setExpirationTime(`${env.REFRESH_TOKEN_TTL_SECONDS}s`)
    .sign(refreshKey);
}

export async function verifyAccessToken(token: string): Promise<JWTVerifyResult> {
  return jwtVerify(token, accessKey, { issuer: 'serverhub', audience: 'serverhub-api' });
}

export async function verifyRefreshToken(token: string): Promise<JWTVerifyResult> {
  return jwtVerify(token, refreshKey, { issuer: 'serverhub', audience: 'serverhub-api' });
}

export function setAuthCookies(reply: FastifyReply, accessToken: string, refreshToken: string) {
  const secure = env.NODE_ENV !== 'development';
  reply.setCookie('serverhub_access', accessToken, {
    httpOnly: true,
    secure,
    sameSite: 'lax',
    path: '/',
    maxAge: env.ACCESS_TOKEN_TTL_SECONDS,
  });
  reply.setCookie('serverhub_refresh', refreshToken, {
    httpOnly: true,
    secure,
    sameSite: 'lax',
    path: '/auth',
    maxAge: env.REFRESH_TOKEN_TTL_SECONDS,
  });
}

export function clearAuthCookies(reply: FastifyReply) {
  reply.clearCookie('serverhub_access', { path: '/', sameSite: 'lax' });
  reply.clearCookie('serverhub_refresh', { path: '/auth', sameSite: 'lax' });
}

export function requireUser(request: FastifyRequest): AuthUser {
  const token = request.cookies.serverhub_access;
  if (!token) throw Object.assign(new Error('Unauthorized'), { statusCode: 401 });
  return request.serverAuth ?? ({} as AuthUser);
}

export async function authenticateRequest(request: FastifyRequest, pool?: Pool) {
  if (pool && extractApiKeyFromRequest(request)) {
    const ok = await authenticateApiKey(request, pool);
    if (ok) return;
  }

  let token = request.cookies?.serverhub_access;
  if (!token) {
    const authHeader = request.headers.authorization;
    if (authHeader && authHeader.toLowerCase().startsWith('bearer ')) {
      const candidate = authHeader.slice(7).trim();
      if (candidate && !candidate.startsWith('shk_')) {
        token = candidate;
      }
    }
  }
  if (!token) throw Object.assign(new Error('Unauthorized'), { statusCode: 401 });
  const payload = await verifyAccessToken(token);
  const userId = payload.payload.sub;
  const tenantId = payload.payload.tenantId;
  if (typeof userId !== 'string' || typeof tenantId !== 'string') {
    throw Object.assign(new Error('Unauthorized'), { statusCode: 401 });
  }
  request.serverAuth = { id: userId, tenantId, email: String(payload.payload.email ?? '') };
}

export function generateRecoveryCodes(count = 10) {
  return Array.from(
    { length: count },
    () =>
      crypto
        .randomBytes(5)
        .toString('hex')
        .toUpperCase()
        .match(/.{1,5}/g)
        ?.join('-') ?? '',
  );
}

export function verifyTotp(secret: string, token: string) {
  return verifySync({ secret, token, epochTolerance: 1 }).valid;
}

export async function hashPassword(password: string) {
  return argon2.hash(password, { type: argon2.argon2id });
}

export async function verifyPassword(hash: string, password: string) {
  return argon2.verify(hash, password);
}

export function totpSetup(email: string) {
  const secret = generateSecret();
  return { secret, uri: generateURI({ secret, label: email, issuer: 'ServerHub' }) };
}

export async function recordFailedLogin(pool: Pool, redis: Redis, email: string) {
  const key = `login-fail:${email.toLowerCase()}`;
  const failures = await redis.incr(key);
  if (failures === 1) await redis.expire(key, env.LOGIN_LOCKOUT_SECONDS);
  await pool.query(
    `UPDATE users SET failed_login_count=$2::integer,
      locked_until=CASE WHEN $2::integer >= $3::integer THEN now() + ($4::integer * interval '1 second') ELSE locked_until END
     WHERE lower(email)=lower($1)`,
    [email, failures, env.LOGIN_FAIL_LIMIT, env.LOGIN_LOCKOUT_SECONDS],
  );
  return failures;
}

export async function resetFailedLogin(pool: Pool, redis: Redis, email: string) {
  await redis.del(`login-fail:${email.toLowerCase()}`);
  await pool.query(
    `UPDATE users SET failed_login_count=0, locked_until=NULL WHERE lower(email)=lower($1)`,
    [email],
  );
}
