import crypto from 'node:crypto';
import type { FastifyInstance, FastifyReply, FastifyRequest } from 'fastify';
import type { Redis } from 'ioredis';
import { isIpAllowed, normalizeClientIp } from '../api-keys/service.js';

export interface HttpHardeningOptions {
  isProduction?: boolean;
  corsOrigins?: string[];
  csrfEnabled?: boolean;
  csrfSecret?: string;
  globalIpAllowlist?: string[];
  adminIpAllowlist?: string[];
  rateLimitWindowMs?: number;
  rateLimitMaxRequests?: number;
  authRateLimitMax?: number;
  redis?: Pick<Redis, 'incr' | 'pexpire'>;
}

const DEFAULT_CSP = [
  "default-src 'self'",
  "base-uri 'self'",
  "form-action 'self'",
  "frame-ancestors 'none'",
  "object-src 'none'",
  "script-src 'self'",
  "style-src 'self' 'unsafe-inline'",
  "img-src 'self' data: blob:",
  "font-src 'self' data:",
  "connect-src 'self' ws: wss:",
].join('; ');

const MUTATING_METHODS = new Set(['POST', 'PUT', 'PATCH', 'DELETE']);
const CSRF_EXEMPT_PREFIXES = [
  '/auth/login',
  '/auth/2fa/verify',
  '/auth/refresh',
  '/agent/enroll',
  '/agent/ingest',
];

function parseIpList(raw?: string[]): string[] {
  return (raw ?? []).map((s) => s.trim()).filter(Boolean);
}

export function registerSecurityHeadersHook(
  app: FastifyInstance,
  options: { isProduction?: boolean; cspPolicy?: string } = {},
) {
  const csp = options.cspPolicy ?? DEFAULT_CSP;
  app.addHook('onSend', async (_request, reply, payload) => {
    reply.header('Content-Security-Policy', csp);
    reply.header('X-Content-Type-Options', 'nosniff');
    reply.header('X-Frame-Options', 'DENY');
    reply.header('Referrer-Policy', 'strict-origin-when-cross-origin');
    reply.header('Permissions-Policy', 'camera=(), microphone=(), geolocation=(), payment=()');
    reply.header('Cross-Origin-Opener-Policy', 'same-origin');
    reply.header('Cross-Origin-Resource-Policy', 'same-site');
    reply.header('X-DNS-Prefetch-Control', 'off');
    if (options.isProduction !== false) {
      reply.header('Strict-Transport-Security', 'max-age=31536000; includeSubDomains; preload');
    }
    return payload;
  });
}

function signCsrfValue(rawToken: string, secret: string): string {
  const sig = crypto.createHmac('sha256', secret).update(rawToken, 'utf8').digest('base64url');
  return `${rawToken}.${sig}`;
}

function verifySignedCsrfValue(value: string, secret: string): boolean {
  const parts = value.split('.');
  if (parts.length !== 2 || !parts[0] || !parts[1]) return false;
  const expected = signCsrfValue(parts[0], secret);
  const a = Buffer.from(value, 'utf8');
  const b = Buffer.from(expected, 'utf8');
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}

export function registerCsrfProtection(
  app: FastifyInstance,
  options: {
    enabled: boolean;
    secret: string;
    isProduction?: boolean;
    allowedOrigins?: string[];
  },
) {
  const allowedOriginSet = new Set(options.allowedOrigins ?? []);

  app.get('/auth/csrf', async (_request, reply) => {
    const raw = crypto.randomBytes(24).toString('base64url');
    const signed = signCsrfValue(raw, options.secret);
    reply.setCookie('serverhub_csrf', signed, {
      httpOnly: false,
      secure: Boolean(options.isProduction),
      sameSite: 'lax',
      path: '/',
      maxAge: 86_400,
    });
    return reply.send({ csrfToken: signed });
  });

  if (!options.enabled) return;

  app.addHook('onRequest', async (request, reply) => {
    if (!MUTATING_METHODS.has(request.method)) return;
    const urlPath = request.url.split('?')[0] ?? request.url;
    if (CSRF_EXEMPT_PREFIXES.some((p) => urlPath.startsWith(p))) return;

    // Requests authenticating strictly via stateless headers (`X-API-Key` or `Authorization: Bearer`)
    // without cookie session are not vulnerable to browser CSRF.
    const hasCookieSession = Boolean(request.cookies?.serverhub_access);
    const hasApiKeyOrBearer = Boolean(
      request.headers['x-api-key'] || request.headers.authorization?.startsWith('Bearer '),
    );
    if (!hasCookieSession && hasApiKeyOrBearer) return;

    const origin = request.headers.origin;
    let effectiveOrigin = origin;
    if (
      !effectiveOrigin &&
      typeof request.headers.referer === 'string' &&
      request.headers.referer
    ) {
      try {
        effectiveOrigin = new URL(request.headers.referer).origin;
      } catch {
        return reply.status(403).send({
          error: 'Cross-site request blocked: malformed Referer header',
          code: 'csrf_origin_denied',
        });
      }
    }
    if (effectiveOrigin && allowedOriginSet.size > 0 && !allowedOriginSet.has(effectiveOrigin)) {
      request.log.warn(
        { ip: normalizeClientIp(request.ip), origin: effectiveOrigin, path: urlPath },
        'Security block: CSRF origin denied',
      );
      return reply.status(403).send({
        error: `Cross-site request blocked: untrusted Origin "${effectiveOrigin}"`,
        code: 'csrf_origin_denied',
      });
    }

    const cookieToken = request.cookies?.serverhub_csrf;
    const headerTokenRaw = request.headers['x-csrf-token'];
    const headerToken = typeof headerTokenRaw === 'string' ? headerTokenRaw.trim() : '';

    if (
      !cookieToken ||
      !headerToken ||
      !verifySignedCsrfValue(cookieToken, options.secret) ||
      cookieToken.length !== headerToken.length ||
      !crypto.timingSafeEqual(Buffer.from(cookieToken, 'utf8'), Buffer.from(headerToken, 'utf8'))
    ) {
      request.log.warn(
        { ip: normalizeClientIp(request.ip), path: urlPath },
        'Security block: invalid or missing CSRF token',
      );
      return reply.status(403).send({
        error: 'CSRF verification failed: missing or mismatched X-CSRF-Token',
        code: 'csrf_invalid',
      });
    }
  });
}

const ADMIN_PATH_PREFIXES = [
  '/platform',
  '/api-keys',
  '/users',
  '/roles',
  '/tenant/settings',
  '/security',
  '/audit-logs',
  '/bulk',
  '/ansible',
];

export function registerIpAllowlistMiddleware(
  app: FastifyInstance,
  options: { globalAllowlist?: string[]; adminAllowlist?: string[] },
) {
  const globalList = parseIpList(options.globalAllowlist);
  const adminList = parseIpList(options.adminAllowlist);
  if (globalList.length === 0 && adminList.length === 0) return;

  app.addHook('onRequest', async (request, reply) => {
    const urlPath = request.url.split('?')[0] ?? request.url;
    if (urlPath === '/health' || urlPath === '/ready') return;

    // Always use Fastify's trustProxy-verified request.ip (never raw spoofable X-Forwarded-For)
    const clientIp = normalizeClientIp(request.ip);

    if (globalList.length > 0 && !isIpAllowed(clientIp, globalList)) {
      request.log.warn({ ip: clientIp, path: urlPath }, 'Security block: global IP allowlist');
      return reply.status(403).send({
        error: 'Access denied by IP allowlist',
        code: 'ip_not_allowed',
      });
    }

    if (
      adminList.length > 0 &&
      ADMIN_PATH_PREFIXES.some((prefix) => urlPath.startsWith(prefix)) &&
      !isIpAllowed(clientIp, adminList)
    ) {
      request.log.warn({ ip: clientIp, path: urlPath }, 'Security block: admin IP allowlist');
      return reply.status(403).send({
        error: 'Access denied for administrative routes by IP allowlist',
        code: 'admin_ip_not_allowed',
      });
    }
  });
}

export function registerRateLimiter(
  app: FastifyInstance,
  options: {
    windowMs: number;
    maxRequests: number;
    authMaxRequests: number;
    redis?: Pick<Redis, 'incr' | 'pexpire'>;
  },
) {
  const memoryBuckets = new Map<string, { count: number; resetAt: number }>();

  async function incrementBucket(
    key: string,
    windowMs: number,
  ): Promise<{ count: number; resetAt: number }> {
    if (options.redis) {
      try {
        const count = await options.redis.incr(key);
        if (count === 1) {
          await options.redis.pexpire(key, windowMs);
        }
        return { count, resetAt: Date.now() + windowMs };
      } catch {
        // Fallback cleanly to in-memory counter if Redis is briefly unavailable
      }
    }
    const now = Date.now();
    const existing = memoryBuckets.get(key);
    if (!existing || existing.resetAt <= now) {
      const fresh = { count: 1, resetAt: now + windowMs };
      memoryBuckets.set(key, fresh);
      return fresh;
    }
    existing.count += 1;
    return existing;
  }

  app.addHook('onRequest', async (request: FastifyRequest, reply: FastifyReply) => {
    const urlPath = request.url.split('?')[0] ?? request.url;
    if (urlPath === '/health' || urlPath === '/ready') return;

    const ip = normalizeClientIp(request.ip) || 'unknown';
    const isAuthRoute =
      (urlPath.startsWith('/auth/') && urlPath !== '/auth/csrf') || urlPath === '/agent/enroll';
    const limit = isAuthRoute ? options.authMaxRequests : options.maxRequests;
    const bucketKey = `rl:${isAuthRoute ? 'auth' : 'api'}:${ip}`;

    const { count, resetAt } = await incrementBucket(bucketKey, options.windowMs);
    const remaining = Math.max(0, limit - count);
    const resetSec = Math.ceil(resetAt / 1000);

    reply.header('X-RateLimit-Limit', String(limit));
    reply.header('X-RateLimit-Remaining', String(remaining));
    reply.header('X-RateLimit-Reset', String(resetSec));

    if (count > limit) {
      const retryAfterSec = Math.max(1, Math.ceil((resetAt - Date.now()) / 1000));
      reply.header('Retry-After', String(retryAfterSec));
      request.log.warn({ ip, path: urlPath, limit }, 'Security block: rate limit exceeded');
      return reply.status(429).send({
        error: 'Rate limit exceeded; retry shortly',
        code: 'rate_limit_exceeded',
        retryAfterSeconds: retryAfterSec,
      });
    }
  });
}

export function registerProductionHttpHardening(
  app: FastifyInstance,
  options: HttpHardeningOptions = {},
) {
  registerSecurityHeadersHook(app, { isProduction: options.isProduction });
  registerIpAllowlistMiddleware(app, {
    globalAllowlist: options.globalIpAllowlist,
    adminAllowlist: options.adminIpAllowlist,
  });
  registerRateLimiter(app, {
    windowMs: options.rateLimitWindowMs ?? 60_000,
    maxRequests: options.rateLimitMaxRequests ?? 300,
    authMaxRequests: options.authRateLimitMax ?? 30,
    redis: options.redis,
  });
  registerCsrfProtection(app, {
    enabled: options.csrfEnabled ?? Boolean(options.isProduction),
    secret: options.csrfSecret ?? 'serverhub-csrf-signing-secret',
    isProduction: options.isProduction,
    allowedOrigins: options.corsOrigins,
  });
}
