import type { FastifyRequest, FastifyReply } from 'fastify';
import type { Pool } from 'pg';
import type { Permission } from '@serverhub/shared';
import { authenticateRequest } from '../auth/auth.js';

export type PermissionRequirement = Permission | readonly Permission[];

export const REQUIRE_PERMISSION = Symbol('serverhub.require_permission');

export function RequirePermission(permission: PermissionRequirement) {
  return (_target: object, _propertyKey: string | symbol, descriptor: PropertyDescriptor) => {
    Object.defineProperty(descriptor.value, REQUIRE_PERMISSION, {
      value: permission,
      configurable: false,
    });
    return descriptor;
  };
}

export function getRequiredPermission(handler: (...args: unknown[]) => unknown) {
  return (handler as unknown as Record<PropertyKey, unknown>)[REQUIRE_PERMISSION] as
    PermissionRequirement | undefined;
}

export function permissionsGuard(pool: Pool, required: PermissionRequirement) {
  return async (request: FastifyRequest, reply: FastifyReply) => {
    if (!request.serverAuth) {
      try {
        await authenticateRequest(request, pool);
      } catch (err) {
        const authErr = err as Error & { statusCode?: number; code?: string };
        const status =
          typeof authErr?.statusCode === 'number' && authErr.statusCode >= 400
            ? authErr.statusCode
            : 401;
        return reply.status(status).send({
          error: authErr?.message || 'Unauthorized',
          ...(authErr?.code ? { code: authErr.code } : {}),
        });
      }
    }
    const user = request.serverAuth;
    if (!user) return reply.status(401).send({ error: 'Unauthorized' });
    const permissions = Array.isArray(required) ? required : [required];

    if (Array.isArray(user.apiKeyScopes)) {
      const apiScopeSet = new Set(user.apiKeyScopes);
      if (!permissions.every((permission) => apiScopeSet.has(permission))) {
        return reply.status(403).send({
          error: 'API key scope insufficient',
          code: 'insufficient_scope',
          required: permissions,
          grantedScopes: user.apiKeyScopes,
        });
      }
    }

    const result = await pool.query(
      `SELECT DISTINCT p.name
       FROM user_roles ur
       JOIN role_permissions rp ON rp.role_id=ur.role_id
       JOIN permissions p ON p.id=rp.permission_id
       WHERE ur.tenant_id=$1 AND ur.user_id=$2`,
      [user.tenantId, user.id],
    );
    const actual = new Set<string>(result.rows.map((row) => row.name));
    if (!permissions.every((permission) => actual.has(permission))) {
      return reply.status(403).send({ error: 'Forbidden', required: permissions });
    }
  };
}

export function serverAccessGuard(pool: Pool) {
  return async (request: FastifyRequest, reply: FastifyReply) => {
    if (!request.serverAuth) {
      try {
        await authenticateRequest(request, pool);
      } catch (err) {
        const authErr = err as Error & { statusCode?: number; code?: string };
        return reply
          .status(authErr?.statusCode ?? 401)
          .send({ error: authErr?.message || 'Unauthorized' });
      }
    }
    const user = request.serverAuth;
    if (!user) return reply.status(401).send({ error: 'Unauthorized' });
    const params = request.params as { serverId?: string; id?: string };
    const serverId = params.serverId ?? params.id;
    if (!serverId) return reply.status(400).send({ error: 'Server id is required' });

    const roleResult = await pool.query(
      `SELECT EXISTS(
         SELECT 1 FROM user_roles ur JOIN roles r ON r.id=ur.role_id
         WHERE ur.tenant_id=$1 AND ur.user_id=$2
           AND r.name IN ('Super Administrator','Administrator','Server Administrator')
       ) AS allowed`,
      [user.tenantId, user.id],
    );
    if (roleResult.rows[0]?.allowed) return;

    const access = await pool.query(
      `SELECT 1 FROM server_permissions
       WHERE tenant_id=$1 AND user_id=$2 AND server_id=$3`,
      [user.tenantId, user.id, serverId],
    );
    if (!access.rows[0]) return reply.status(403).send({ error: 'No access to this server' });
  };
}
