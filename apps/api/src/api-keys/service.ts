import crypto from 'node:crypto';
import net from 'node:net';
import type { FastifyRequest } from 'fastify';
import type { Pool } from 'pg';
import { PERMISSIONS, type Permission } from '@serverhub/shared';
import { CommandValidationError } from '../system/templates.js';

export function hashApiKey(plaintextKey: string): string {
  return crypto.createHash('sha256').update(plaintextKey, 'utf8').digest('hex');
}

export function generateApiKeyToken(): {
  plaintextKey: string;
  keyPrefix: string;
  keyHash: string;
} {
  const prefixId = crypto.randomBytes(6).toString('hex');
  const secretPart = crypto.randomBytes(24).toString('base64url');
  const keyPrefix = `shk_${prefixId}`;
  const plaintextKey = `${keyPrefix}_${secretPart}`;
  const keyHash = hashApiKey(plaintextKey);
  return { plaintextKey, keyPrefix, keyHash };
}

export function normalizeClientIp(rawIp: string | undefined | null): string {
  if (!rawIp) return '';
  let ip = rawIp.split(',')[0]!.trim();
  if (ip.startsWith('::ffff:')) {
    ip = ip.slice(7);
  }
  // Strip IPv4 :port if present
  const v4WithPort = /^(\d{1,3}(?:\.\d{1,3}){3}):\d+$/.exec(ip);
  if (v4WithPort?.[1]) {
    ip = v4WithPort[1];
  }
  return ip;
}

function ipv4ToInt(ip: string): number | null {
  if (net.isIPv4(ip) === false) return null;
  const parts = ip.split('.').map(Number);
  if (parts.length !== 4 || parts.some((p) => !Number.isInteger(p) || p < 0 || p > 255)) {
    return null;
  }
  return ((parts[0]! << 24) | (parts[1]! << 16) | (parts[2]! << 8) | parts[3]!) >>> 0;
}

export function validateAllowlistEntries(rawEntries: string[]): string[] {
  const out: string[] = [];
  for (const raw of rawEntries) {
    const entry = normalizeClientIp(raw);
    if (!entry) continue;
    if (entry.includes('/')) {
      const [addr, maskStr] = entry.split('/');
      const mask = Number(maskStr);
      if (addr && net.isIPv4(addr) && Number.isInteger(mask) && mask >= 0 && mask <= 32) {
        out.push(`${addr}/${mask}`);
        continue;
      }
      if (addr && net.isIPv6(addr) && Number.isInteger(mask) && mask >= 0 && mask <= 128) {
        out.push(`${addr}/${mask}`);
        continue;
      }
      throw new CommandValidationError(`Invalid CIDR entry in IP allowlist: "${raw}"`);
    }
    if (net.isIP(entry) === 0) {
      throw new CommandValidationError(`Invalid IP address in IP allowlist: "${raw}"`);
    }
    out.push(entry);
  }
  return [...new Set(out)];
}

export function isIpAllowed(rawClientIp: string | undefined | null, allowlist: string[]): boolean {
  if (!allowlist || allowlist.length === 0) return true;
  const clientIp = normalizeClientIp(rawClientIp);
  if (!clientIp) return false;

  const clientV4 = ipv4ToInt(clientIp);
  for (const entryRaw of allowlist) {
    const entry = normalizeClientIp(entryRaw);
    if (!entry) continue;
    if (!entry.includes('/')) {
      if (entry.toLowerCase() === clientIp.toLowerCase()) return true;
      continue;
    }

    const [netAddr, maskStr] = entry.split('/');
    const maskBits = Number(maskStr);
    if (clientV4 !== null && netAddr && net.isIPv4(netAddr) && Number.isInteger(maskBits)) {
      const netInt = ipv4ToInt(netAddr);
      if (netInt === null) continue;
      const mask = maskBits === 0 ? 0 : (~0 << (32 - maskBits)) >>> 0;
      if ((clientV4 & mask) === (netInt & mask)) return true;
    } else if (netAddr && entry.toLowerCase() === `${clientIp.toLowerCase()}/128`) {
      return true;
    }
  }
  return false;
}

const VALID_SCOPE_SET = new Set<string>(PERMISSIONS);

export function validateApiKeyScopes(rawScopes: string[]): Permission[] {
  const unique = [...new Set(rawScopes.map((s) => s.trim()).filter(Boolean))];
  if (unique.length === 0) {
    throw new CommandValidationError('API key must specify at least one permission scope');
  }
  for (const s of unique) {
    if (!VALID_SCOPE_SET.has(s)) {
      throw new CommandValidationError(`Unknown API key scope: "${s}"`);
    }
  }
  return unique as Permission[];
}

export function extractApiKeyFromRequest(request: FastifyRequest): string | null {
  const headerKey = request.headers['x-api-key'];
  if (typeof headerKey === 'string' && headerKey.trim()) {
    return headerKey.trim();
  }
  const auth = request.headers.authorization;
  if (typeof auth === 'string' && auth.toLowerCase().startsWith('bearer ')) {
    const token = auth.slice(7).trim();
    if (token.startsWith('shk_')) return token;
  }
  return null;
}

export function resolveRequestClientIp(request: FastifyRequest): string {
  const xff = request.headers['x-forwarded-for'];
  if (typeof xff === 'string' && xff.trim()) {
    return normalizeClientIp(xff);
  }
  return normalizeClientIp(request.ip);
}

export async function authenticateApiKey(request: FastifyRequest, pool: Pool): Promise<boolean> {
  const rawKey = extractApiKeyFromRequest(request);
  if (!rawKey) return false;

  const keyHash = hashApiKey(rawKey);
  const res = await pool.query(
    `SELECT k.id, k.tenant_id, k.user_id, k.scopes, k.ip_allowlist,
            k.expires_at, k.revoked_at, u.email, u.is_active
     FROM api_keys k
     JOIN users u ON u.id = k.user_id AND u.tenant_id = k.tenant_id
     WHERE k.key_hash = $1
     LIMIT 1`,
    [keyHash],
  );

  const row = res.rows[0] as
    | {
        id: string;
        tenant_id: string;
        user_id: string;
        scopes: string[];
        ip_allowlist: string[];
        expires_at: string | null;
        revoked_at: string | null;
        email: string;
        is_active: boolean;
      }
    | undefined;

  if (!row) {
    throw Object.assign(new Error('Invalid API key'), {
      statusCode: 401,
      code: 'invalid_api_key',
    });
  }
  if (!row.is_active) {
    throw Object.assign(new Error('API key owner account is disabled'), {
      statusCode: 401,
      code: 'user_inactive',
    });
  }
  if (row.revoked_at) {
    throw Object.assign(new Error('API key has been revoked'), {
      statusCode: 401,
      code: 'api_key_revoked',
    });
  }
  if (row.expires_at && new Date(row.expires_at).getTime() <= Date.now()) {
    throw Object.assign(new Error('API key has expired'), {
      statusCode: 401,
      code: 'api_key_expired',
    });
  }

  const clientIp = resolveRequestClientIp(request);
  if (!isIpAllowed(clientIp, row.ip_allowlist ?? [])) {
    throw Object.assign(
      new Error(`Client IP ${clientIp || 'unknown'} is not permitted by API key IP allowlist`),
      {
        statusCode: 403,
        code: 'ip_not_allowed',
      },
    );
  }

  await pool
    .query(`UPDATE api_keys SET last_used_at = now(), last_used_ip = $2 WHERE id = $1`, [
      row.id,
      clientIp || null,
    ])
    .catch(() => undefined);

  request.serverAuth = {
    id: row.user_id,
    tenantId: row.tenant_id,
    email: row.email,
    apiKeyId: row.id,
    apiKeyScopes: row.scopes ?? [],
  };

  return true;
}
