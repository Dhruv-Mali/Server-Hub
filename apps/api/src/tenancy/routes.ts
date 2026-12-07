import crypto from 'node:crypto';
import type { FastifyInstance, FastifyReply, FastifyRequest } from 'fastify';
import type { Pool } from 'pg';
import { z } from 'zod';
import { DEFAULT_ROLE_MATRIX } from '@serverhub/shared';
import { appendAuditLog } from '../audit/writer.js';
import { authenticateRequest, hashPassword } from '../auth/auth.js';
import { permissionsGuard } from '../rbac/guard.js';
import { runWithPlatformContext } from './rls.js';

function platformAdminGuard(pool: Pool) {
  return async (request: FastifyRequest, reply: FastifyReply) => {
    if (!request.serverAuth) {
      try {
        await authenticateRequest(request, pool);
      } catch (err) {
        const authErr = err as Error & { statusCode?: number; code?: string };
        return reply.status(authErr?.statusCode ?? 401).send({
          error: authErr?.message || 'Unauthorized',
          ...(authErr?.code ? { code: authErr.code } : {}),
        });
      }
    }
    const user = request.serverAuth;
    if (!user) return reply.status(401).send({ error: 'Unauthorized' });

    if (Array.isArray(user.apiKeyScopes)) {
      return reply.status(403).send({
        error: 'Scoped API keys cannot perform platform-level tenant administration',
        code: 'platform_admin_required',
      });
    }

    const res = await runWithPlatformContext(user.id, () =>
      pool.query(
        `SELECT COALESCE(is_platform_admin, false) AS is_platform_admin
         FROM users WHERE tenant_id = $1 AND id = $2 LIMIT 1`,
        [user.tenantId, user.id],
      ),
    );
    if (!res.rows[0]?.is_platform_admin) {
      return reply.status(403).send({
        error: 'Platform administrator privilege required',
        code: 'platform_admin_required',
      });
    }
  };
}

export function registerTenantAndPlatformRoutes(app: FastifyInstance, pool: Pool) {
  // Tenant-scoped settings for current tenant
  app.get(
    '/tenant/settings',
    { preHandler: permissionsGuard(pool, 'servers.read') },
    async (request, reply) => {
      const user = request.serverAuth!;
      const res = await pool.query(
        `SELECT t.id, t.name, t.slug, t.status, t.created_at,
                ts.display_name, ts.timezone, ts.enforce_2fa, ts.retention_days,
                ts.max_servers, ts.allowed_ssh_auth_modes, ts.custom_settings, ts.updated_at
         FROM tenants t
         LEFT JOIN tenant_settings ts ON ts.tenant_id = t.id
         WHERE t.id = $1
         LIMIT 1`,
        [user.tenantId],
      );
      if (!res.rows[0]) return reply.status(404).send({ error: 'Tenant not found' });
      return reply.send(res.rows[0]);
    },
  );

  app.patch(
    '/tenant/settings',
    { preHandler: permissionsGuard(pool, 'tenant.manage') },
    async (request, reply) => {
      const user = request.serverAuth!;
      const body = z
        .object({
          name: z.string().min(1).max(120).optional(),
          displayName: z.string().max(120).optional(),
          timezone: z.string().min(1).max(64).optional(),
          enforce2fa: z.boolean().optional(),
          retentionDays: z.coerce.number().int().min(7).max(3650).optional(),
          maxServers: z.coerce.number().int().min(1).max(100000).optional(),
          allowedSshAuthModes: z
            .array(z.enum(['ssh_key', 'password']))
            .min(1)
            .optional(),
          customSettings: z.record(z.string(), z.unknown()).optional(),
        })
        .parse(request.body ?? {});

      await pool.query('BEGIN');
      try {
        if (body.name) {
          await pool.query(`UPDATE tenants SET name = $2, updated_at = now() WHERE id = $1`, [
            user.tenantId,
            body.name.trim(),
          ]);
        }

        await pool.query(
          `INSERT INTO tenant_settings (tenant_id, display_name)
           VALUES ($1, COALESCE($2, ''))
           ON CONFLICT (tenant_id) DO NOTHING`,
          [user.tenantId, body.displayName ?? body.name ?? ''],
        );

        const updated = await pool.query(
          `UPDATE tenant_settings
           SET display_name = COALESCE($2, display_name),
               timezone = COALESCE($3, timezone),
               enforce_2fa = COALESCE($4, enforce_2fa),
               retention_days = COALESCE($5, retention_days),
               max_servers = COALESCE($6, max_servers),
               allowed_ssh_auth_modes = COALESCE($7::text[], allowed_ssh_auth_modes),
               custom_settings = COALESCE($8::jsonb, custom_settings),
               updated_at = now()
           WHERE tenant_id = $1
           RETURNING *`,
          [
            user.tenantId,
            body.displayName ?? null,
            body.timezone ?? null,
            body.enforce2fa ?? null,
            body.retentionDays ?? null,
            body.maxServers ?? null,
            body.allowedSshAuthModes ?? null,
            body.customSettings ? JSON.stringify(body.customSettings) : null,
          ],
        );

        await pool.query('COMMIT');
        await appendAuditLog(pool, {
          tenantId: user.tenantId,
          actorId: user.id,
          action: 'tenant.settings.update',
          resourceType: 'tenant_settings',
          resourceId: user.tenantId,
          metadata: { status: 200 },
        }).catch(() => undefined);

        return reply.send(updated.rows[0]);
      } catch (err) {
        await pool.query('ROLLBACK').catch(() => undefined);
        throw err;
      }
    },
  );

  // Platform-level administrator endpoints for multi-tenant management
  app.get('/platform/tenants', { preHandler: platformAdminGuard(pool) }, async (request, reply) => {
    const user = request.serverAuth!;
    return runWithPlatformContext(user.id, async () => {
      const rows = await pool.query(
        `SELECT t.id, t.name, t.slug, t.status, t.created_at, t.updated_at,
                  ts.timezone, ts.max_servers, ts.retention_days, ts.enforce_2fa,
                  (SELECT COUNT(*)::int FROM users u WHERE u.tenant_id = t.id) AS user_count,
                  (SELECT COUNT(*)::int FROM servers s WHERE s.tenant_id = t.id) AS server_count
           FROM tenants t
           LEFT JOIN tenant_settings ts ON ts.tenant_id = t.id
           ORDER BY t.created_at ASC`,
      );
      return reply.send(rows.rows);
    });
  });

  app.post(
    '/platform/tenants',
    { preHandler: platformAdminGuard(pool) },
    async (request, reply) => {
      const actor = request.serverAuth!;
      const body = z
        .object({
          name: z.string().min(2).max(120),
          slug: z
            .string()
            .regex(/^[a-z0-9][a-z0-9-]{1,48}$/, 'Slug must be lowercase alphanumeric/dashes'),
          adminEmail: z.string().email(),
          adminDisplayName: z.string().min(1).max(120).default('Tenant Administrator'),
          adminPassword: z.string().min(10),
          timezone: z.string().min(1).max(64).default('UTC'),
          maxServers: z.coerce.number().int().min(1).max(100000).default(1000),
          retentionDays: z.coerce.number().int().min(7).max(3650).default(90),
        })
        .parse(request.body ?? {});

      const passwordHash = await hashPassword(body.adminPassword);

      return runWithPlatformContext(actor.id, async () => {
        await pool.query('BEGIN');
        try {
          const existingSlug = await pool.query(`SELECT id FROM tenants WHERE slug = $1 LIMIT 1`, [
            body.slug,
          ]);
          if (existingSlug.rows[0]) {
            await pool.query('ROLLBACK');
            return reply.status(409).send({ error: `Tenant slug "${body.slug}" already exists` });
          }

          const tenantId = crypto.randomUUID();
          const tenantRes = await pool.query(
            `INSERT INTO tenants (id, name, slug, status)
             VALUES ($1, $2, $3, 'active')
             RETURNING id, name, slug, status, created_at`,
            [tenantId, body.name.trim(), body.slug],
          );

          await pool.query(
            `INSERT INTO tenant_settings (tenant_id, display_name, timezone, max_servers, retention_days)
             VALUES ($1, $2, $3, $4, $5)`,
            [tenantId, body.name.trim(), body.timezone, body.maxServers, body.retentionDays],
          );

          // Provision standard roles & permissions inside the new tenant
          let superAdminRoleId = '';
          for (const [roleName, permNames] of Object.entries(DEFAULT_ROLE_MATRIX)) {
            const roleId = crypto.randomUUID();
            await pool.query(
              `INSERT INTO roles (id, tenant_id, name, is_system) VALUES ($1, $2, $3, true)`,
              [roleId, tenantId, roleName],
            );
            if (roleName === 'Super Administrator') superAdminRoleId = roleId;
            for (const pName of permNames) {
              await pool.query(
                `INSERT INTO role_permissions (tenant_id, role_id, permission_id)
                 SELECT $1, $2, id FROM permissions WHERE name = $3
                 ON CONFLICT (role_id, permission_id) DO NOTHING`,
                [tenantId, roleId, pName],
              );
            }
          }

          // Provision initial tenant Super Administrator (is_platform_admin = false)
          const adminUserId = crypto.randomUUID();
          await pool.query(
            `INSERT INTO users (id, tenant_id, email, password_hash, display_name, is_active, is_platform_admin)
             VALUES ($1, $2, $3, $4, $5, true, false)`,
            [
              adminUserId,
              tenantId,
              body.adminEmail.toLowerCase(),
              passwordHash,
              body.adminDisplayName,
            ],
          );
          await pool.query(
            `INSERT INTO user_roles (tenant_id, user_id, role_id) VALUES ($1, $2, $3)`,
            [tenantId, adminUserId, superAdminRoleId],
          );

          // Default system tags for the new tenant
          for (const [tagName, color] of [
            ['Production', '#c93636'],
            ['Development', '#315efb'],
            ['Testing', '#e69f24'],
            ['Backup', '#16794b'],
          ]) {
            await pool.query(
              `INSERT INTO tags (id, tenant_id, name, color, is_system) VALUES ($1, $2, $3, $4, true) ON CONFLICT DO NOTHING`,
              [crypto.randomUUID(), tenantId, tagName, color],
            );
          }

          await pool.query('COMMIT');
          await appendAuditLog(pool, {
            tenantId: actor.tenantId,
            actorId: actor.id,
            action: 'platform.tenant.create',
            resourceType: 'tenant',
            resourceId: tenantId,
            metadata: { slug: body.slug, name: body.name, status: 201 },
          }).catch(() => undefined);

          return reply.status(201).send({
            tenant: tenantRes.rows[0],
            adminUser: {
              id: adminUserId,
              tenantId,
              email: body.adminEmail.toLowerCase(),
              displayName: body.adminDisplayName,
            },
          });
        } catch (err) {
          await pool.query('ROLLBACK').catch(() => undefined);
          throw err;
        }
      });
    },
  );

  app.patch(
    '/platform/tenants/:id',
    { preHandler: platformAdminGuard(pool) },
    async (request, reply) => {
      const actor = request.serverAuth!;
      const params = z.object({ id: z.string().uuid() }).parse(request.params);
      const body = z
        .object({
          name: z.string().min(2).max(120).optional(),
          status: z.enum(['active', 'suspended', 'archived']).optional(),
          maxServers: z.coerce.number().int().min(1).max(100000).optional(),
          retentionDays: z.coerce.number().int().min(7).max(3650).optional(),
        })
        .parse(request.body ?? {});

      return runWithPlatformContext(actor.id, async () => {
        const updated = await pool.query(
          `UPDATE tenants
           SET name = COALESCE($2, name),
               status = COALESCE($3, status),
               updated_at = now()
           WHERE id = $1
           RETURNING *`,
          [params.id, body.name ?? null, body.status ?? null],
        );
        if (!updated.rows[0]) return reply.status(404).send({ error: 'Tenant not found' });

        if (body.maxServers !== undefined || body.retentionDays !== undefined) {
          await pool.query(
            `UPDATE tenant_settings
             SET max_servers = COALESCE($2, max_servers),
                 retention_days = COALESCE($3, retention_days),
                 updated_at = now()
             WHERE tenant_id = $1`,
            [params.id, body.maxServers ?? null, body.retentionDays ?? null],
          );
        }
        return reply.send(updated.rows[0]);
      });
    },
  );
}
