import crypto from 'node:crypto';
import type { FastifyInstance, FastifyReply } from 'fastify';
import type { Pool } from 'pg';
import { z } from 'zod';
import { PERMISSIONS } from '@serverhub/shared';
import { appendAuditLog } from '../audit/writer.js';
import { permissionsGuard } from '../rbac/guard.js';
import { CommandValidationError } from '../system/templates.js';
import {
  authenticateApiKey,
  extractApiKeyFromRequest,
  generateApiKeyToken,
  validateAllowlistEntries,
  validateApiKeyScopes,
} from './service.js';

function handleApiKeyError(error: unknown, reply: FastifyReply) {
  if (error instanceof CommandValidationError) {
    return reply.status(400).send({ error: error.message, code: error.code });
  }
  const err = error as Error & { statusCode?: number; code?: string };
  const statusCode =
    typeof err?.statusCode === 'number' && err.statusCode >= 400 && err.statusCode < 600
      ? err.statusCode
      : 500;
  return reply.status(statusCode).send({
    error: statusCode >= 500 ? 'Internal server error' : err?.message || 'API key operation failed',
    ...(err?.code && statusCode < 500 ? { code: err.code } : {}),
  });
}

export function registerApiKeyAuthHook(app: FastifyInstance, pool: Pool) {
  app.addHook('onRequest', async (request, reply) => {
    if (!extractApiKeyFromRequest(request)) return;
    try {
      await authenticateApiKey(request, pool);
    } catch (error) {
      return handleApiKeyError(error, reply);
    }
  });
}

export function registerApiKeyRoutes(app: FastifyInstance, pool: Pool) {
  app.get(
    '/api-keys',
    { preHandler: permissionsGuard(pool, 'servers.admin') },
    async (request, reply) => {
      const user = request.serverAuth!;
      const rows = await pool.query(
        `SELECT id, name, key_prefix, scopes, ip_allowlist, expires_at,
                last_used_at, last_used_ip, revoked_at, created_at
         FROM api_keys
         WHERE tenant_id = $1
         ORDER BY created_at DESC`,
        [user.tenantId],
      );
      return reply.send({
        availableScopes: PERMISSIONS,
        keys: rows.rows,
      });
    },
  );

  app.post(
    '/api-keys',
    { preHandler: permissionsGuard(pool, 'servers.admin') },
    async (request, reply) => {
      const user = request.serverAuth!;
      const body = z
        .object({
          name: z.string().min(1).max(120),
          scopes: z.array(z.string()).min(1),
          ipAllowlist: z.array(z.string()).default([]),
          expiresInDays: z.coerce.number().int().min(1).max(3650).optional(),
          expiresAt: z.string().datetime().optional(),
        })
        .parse(request.body ?? {});

      let validScopes: string[];
      let validIps: string[];
      try {
        validScopes = validateApiKeyScopes(body.scopes);
        validIps = validateAllowlistEntries(body.ipAllowlist);
      } catch (error) {
        return handleApiKeyError(error, reply);
      }

      // Prevent privilege escalation: requested scopes must be held by the creator
      const permRes = await pool.query(
        `SELECT DISTINCT p.name
         FROM user_roles ur
         JOIN role_permissions rp ON rp.role_id = ur.role_id
         JOIN permissions p ON p.id = rp.permission_id
         WHERE ur.tenant_id = $1 AND ur.user_id = $2`,
        [user.tenantId, user.id],
      );
      const granted = new Set(permRes.rows.map((r) => String(r.name)));
      const disallowed = validScopes.filter((s) => !granted.has(s));
      if (disallowed.length > 0) {
        return reply.status(403).send({
          error: `Cannot grant scopes exceeding your own permissions: ${disallowed.join(', ')}`,
          code: 'scope_exceeds_caller',
        });
      }

      const expiresAt = body.expiresAt
        ? new Date(body.expiresAt).toISOString()
        : body.expiresInDays
          ? new Date(Date.now() + body.expiresInDays * 86_400_000).toISOString()
          : null;

      const { plaintextKey, keyPrefix, keyHash } = generateApiKeyToken();
      const id = crypto.randomUUID();

      const inserted = await pool.query(
        `INSERT INTO api_keys
         (id, tenant_id, user_id, name, key_prefix, key_hash, scopes, ip_allowlist, expires_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7::text[], $8::text[], $9)
         RETURNING id, name, key_prefix, scopes, ip_allowlist, expires_at,
                   last_used_at, last_used_ip, revoked_at, created_at`,
        [
          id,
          user.tenantId,
          user.id,
          body.name.trim(),
          keyPrefix,
          keyHash,
          validScopes,
          validIps,
          expiresAt,
        ],
      );

      await appendAuditLog(pool, {
        tenantId: user.tenantId,
        actorId: user.id,
        action: 'api_keys.create',
        resourceType: 'api_key',
        resourceId: id,
        metadata: {
          name: body.name.trim(),
          keyPrefix,
          scopes: validScopes,
          ipAllowlistCount: validIps.length,
          status: 201,
        },
      }).catch(() => undefined);

      return reply.status(201).send({
        apiKey: inserted.rows[0],
        plaintextKey,
      });
    },
  );

  app.post(
    '/api-keys/:id/revoke',
    { preHandler: permissionsGuard(pool, 'servers.admin') },
    async (request, reply) => {
      const user = request.serverAuth!;
      const params = z.object({ id: z.string().uuid() }).parse(request.params);
      const updated = await pool.query(
        `UPDATE api_keys
         SET revoked_at = COALESCE(revoked_at, now())
         WHERE tenant_id = $1 AND id = $2
         RETURNING id, name, key_prefix, scopes, ip_allowlist, expires_at,
                   last_used_at, last_used_ip, revoked_at, created_at`,
        [user.tenantId, params.id],
      );
      if (!updated.rows[0]) {
        return reply.status(404).send({ error: 'API key not found' });
      }

      await appendAuditLog(pool, {
        tenantId: user.tenantId,
        actorId: user.id,
        action: 'api_keys.revoke',
        resourceType: 'api_key',
        resourceId: params.id,
        metadata: { status: 200 },
      }).catch(() => undefined);

      return reply.send(updated.rows[0]);
    },
  );

  app.delete(
    '/api-keys/:id',
    { preHandler: permissionsGuard(pool, 'servers.admin') },
    async (request, reply) => {
      const user = request.serverAuth!;
      const params = z.object({ id: z.string().uuid() }).parse(request.params);
      await pool.query(`DELETE FROM api_keys WHERE tenant_id = $1 AND id = $2`, [
        user.tenantId,
        params.id,
      ]);
      return reply.send({ ok: true });
    },
  );
}
