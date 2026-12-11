import crypto from 'node:crypto';
import type { FastifyInstance, FastifyReply, FastifyRequest } from 'fastify';
import type { Pool } from 'pg';
import { z } from 'zod';
import { hashPassword } from '../auth/auth.js';
import { permissionsGuard } from '../rbac/guard.js';

function superAdminGuard(pool: Pool) {
  return async (request: FastifyRequest, reply: FastifyReply) => {
    const user = request.serverAuth;
    if (!user) return reply.status(401).send({ error: 'Unauthorized' });
    const res = await pool.query(
      `SELECT EXISTS(
         SELECT 1
         FROM user_roles ur
         JOIN roles r ON r.id = ur.role_id
         WHERE ur.tenant_id = $1 AND ur.user_id = $2 AND r.name = 'Super Administrator'
       ) AS allowed`,
      [user.tenantId, user.id],
    );
    if (!res.rows[0]?.allowed) {
      return reply.status(403).send({
        error: 'Only Super Administrators can create or manage users',
        code: 'super_admin_required',
      });
    }
  };
}

export function registerManagementRoutes(app: FastifyInstance, pool: Pool) {
  app.get(
    '/users',
    { preHandler: permissionsGuard(pool, 'users.read') },
    async (request, reply) => {
      const user = request.serverAuth;
      const query = z
        .object({
          search: z.string().optional(),
          active: z.enum(['true', 'false']).optional(),
          page: z.coerce.number().positive().default(1),
          limit: z.coerce.number().positive().max(100).default(25),
        })
        .parse(request.query);
      const offset = (query.page - 1) * query.limit;
      const rows = await pool.query(
        `SELECT u.id,u.email,u.display_name,u.is_active,u.created_at,
      COALESCE(jsonb_agg(DISTINCT jsonb_build_object('id',r.id,'name',r.name)) FILTER (WHERE r.id IS NOT NULL),'[]') AS roles
      FROM users u LEFT JOIN user_roles ur ON ur.user_id=u.id LEFT JOIN roles r ON r.id=ur.role_id
      WHERE u.tenant_id=$1 AND ($2='' OR u.email ILIKE $2 OR u.display_name ILIKE $2) AND ($3::boolean IS NULL OR u.is_active=$3)
      GROUP BY u.id ORDER BY u.created_at DESC LIMIT $4 OFFSET $5`,
        [
          user?.tenantId,
          query.search ? `%${query.search}%` : '',
          query.active ? query.active === 'true' : null,
          query.limit,
          offset,
        ],
      );
      return reply.send(rows.rows);
    },
  );

  app.post(
    '/users',
    { preHandler: [permissionsGuard(pool, 'users.write'), superAdminGuard(pool)] },
    async (request, reply) => {
      const user = request.serverAuth;
      const body = z
        .object({
          email: z.string().email(),
          displayName: z.string().min(1),
          password: z.string().min(12),
          roleIds: z.array(z.string().uuid()).default([]),
          isActive: z.boolean().default(true),
        })
        .parse(request.body);
      const passwordHash = await hashPassword(body.password);
      await pool.query('BEGIN');
      try {
        const created = await pool.query(
          `INSERT INTO users(tenant_id,email,password_hash,display_name,is_active) VALUES($1,$2,$3,$4,$5) RETURNING id`,
          [user?.tenantId, body.email, passwordHash, body.displayName, body.isActive],
        );
        for (const roleId of body.roleIds)
          await pool.query(
            `INSERT INTO user_roles(tenant_id,user_id,role_id) VALUES($1,$2,$3) ON CONFLICT DO NOTHING`,
            [user?.tenantId, created.rows[0].id, roleId],
          );
        await pool.query('COMMIT');
        return reply.status(201).send(created.rows[0]);
      } catch (error) {
        await pool.query('ROLLBACK');
        throw error;
      }
    },
  );

  app.patch(
    '/users/:id',
    { preHandler: [permissionsGuard(pool, 'users.write'), superAdminGuard(pool)] },
    async (request, reply) => {
      const user = request.serverAuth;
      const params = z.object({ id: z.string().uuid() }).parse(request.params);
      const body = z
        .object({
          displayName: z.string().min(1).optional(),
          isActive: z.boolean().optional(),
          roleIds: z.array(z.string().uuid()).optional(),
          password: z.string().min(12).optional(),
        })
        .parse(request.body);
      await pool.query('BEGIN');
      try {
        const fields: string[] = [];
        const values: (string | boolean)[] = [];
        let index = 1;
        if (body.displayName) {
          fields.push(`display_name=$${++index}`);
          values.push(body.displayName);
        }
        if (body.isActive !== undefined) {
          fields.push(`is_active=$${++index}`);
          values.push(body.isActive);
        }
        if (body.password) {
          fields.push(`password_hash=$${++index}`);
          values.push(await hashPassword(body.password));
        }
        if (fields.length) {
          await pool.query(
            `UPDATE users SET ${fields.join(',')},updated_at=now() WHERE tenant_id=$1 AND id=$${index + 1}`,
            [user?.tenantId, ...values, params.id],
          );
        }
        if (body.roleIds) {
          await pool.query('DELETE FROM user_roles WHERE tenant_id=$1 AND user_id=$2', [
            user?.tenantId,
            params.id,
          ]);
          for (const roleId of body.roleIds)
            await pool.query('INSERT INTO user_roles(tenant_id,user_id,role_id) VALUES($1,$2,$3)', [
              user?.tenantId,
              params.id,
              roleId,
            ]);
        }
        await pool.query('COMMIT');
        return reply.send({ ok: true });
      } catch (error) {
        await pool.query('ROLLBACK');
        throw error;
      }
    },
  );

  app.delete(
    '/users/:id',
    { preHandler: [permissionsGuard(pool, 'users.write'), superAdminGuard(pool)] },
    async (request, reply) => {
      const user = request.serverAuth;
      const params = z.object({ id: z.string().uuid() }).parse(request.params);
      await pool.query(
        'UPDATE users SET is_active=false,updated_at=now() WHERE tenant_id=$1 AND id=$2',
        [user?.tenantId, params.id],
      );
      return reply.send({ ok: true });
    },
  );

  app.get(
    '/permissions',
    { preHandler: permissionsGuard(pool, 'roles.read') },
    async (request, reply) => {
      const rows = await pool.query('SELECT id,name,description FROM permissions ORDER BY name');
      return reply.send(rows.rows);
    },
  );
  app.get(
    '/roles',
    { preHandler: permissionsGuard(pool, 'roles.read') },
    async (request, reply) => {
      const user = request.serverAuth;
      const rows = await pool.query(
        `SELECT r.id,r.name,r.is_system,COALESCE(jsonb_agg(DISTINCT p.name) FILTER(WHERE p.id IS NOT NULL),'[]') permissions FROM roles r LEFT JOIN role_permissions rp ON rp.role_id=r.id LEFT JOIN permissions p ON p.id=rp.permission_id WHERE r.tenant_id=$1 GROUP BY r.id ORDER BY r.name`,
        [user?.tenantId],
      );
      return reply.send(rows.rows);
    },
  );
  app.post(
    '/roles',
    { preHandler: permissionsGuard(pool, 'roles.write') },
    async (request, reply) => {
      const user = request.serverAuth;
      const body = z
        .object({ name: z.string().min(1), permissionNames: z.array(z.string()).default([]) })
        .parse(request.body);
      if (body.permissionNames.includes('users.write')) {
        return reply.status(403).send({
          error: 'Only the Super Administrator role may hold users.write permission',
          code: 'super_admin_required',
        });
      }
      await pool.query('BEGIN');
      try {
        const role = await pool.query(
          'INSERT INTO roles(tenant_id,name,is_system) VALUES($1,$2,false) RETURNING id',
          [user?.tenantId, body.name],
        );
        for (const name of body.permissionNames)
          await pool.query(
            `INSERT INTO role_permissions(tenant_id,role_id,permission_id) SELECT $1,$2,id FROM permissions WHERE name=$3 ON CONFLICT DO NOTHING`,
            [user?.tenantId, role.rows[0].id, name],
          );
        await pool.query('COMMIT');
        return reply.status(201).send(role.rows[0]);
      } catch (error) {
        await pool.query('ROLLBACK');
        throw error;
      }
    },
  );
  app.patch(
    '/roles/:id',
    { preHandler: permissionsGuard(pool, 'roles.write') },
    async (request, reply) => {
      const user = request.serverAuth;
      const params = z.object({ id: z.string().uuid() }).parse(request.params);
      const body = z
        .object({
          name: z.string().min(1).optional(),
          permissionNames: z.array(z.string()).optional(),
        })
        .parse(request.body);
      if (body.permissionNames?.includes('users.write')) {
        const targetRole = await pool.query(
          'SELECT name FROM roles WHERE tenant_id=$1 AND id=$2 LIMIT 1',
          [user?.tenantId, params.id],
        );
        if (targetRole.rows[0]?.name !== 'Super Administrator') {
          return reply.status(403).send({
            error: 'Only the Super Administrator role may hold users.write permission',
            code: 'super_admin_required',
          });
        }
      }
      await pool.query('BEGIN');
      try {
        if (body.name)
          await pool.query(
            'UPDATE roles SET name=$3,updated_at=now() WHERE tenant_id=$1 AND id=$2',
            [user?.tenantId, params.id, body.name],
          );
        if (body.permissionNames) {
          await pool.query('DELETE FROM role_permissions WHERE tenant_id=$1 AND role_id=$2', [
            user?.tenantId,
            params.id,
          ]);
          for (const name of body.permissionNames)
            await pool.query(
              `INSERT INTO role_permissions(tenant_id,role_id,permission_id) SELECT $1,$2,id FROM permissions WHERE name=$3`,
              [user?.tenantId, params.id, name],
            );
        }
        await pool.query('COMMIT');
        return reply.send({ ok: true });
      } catch (error) {
        await pool.query('ROLLBACK');
        throw error;
      }
    },
  );

  app.get(
    '/servers/:id/permissions',
    { preHandler: [permissionsGuard(pool, 'server_permissions.manage')] },
    async (request, reply) => {
      const user = request.serverAuth;
      const params = z.object({ id: z.string().uuid() }).parse(request.params);
      const rows = await pool.query(
        `SELECT sp.server_id,sp.user_id,sp.permissions,u.email FROM server_permissions sp JOIN users u ON u.id=sp.user_id WHERE sp.tenant_id=$1 AND sp.server_id=$2`,
        [user?.tenantId, params.id],
      );
      return reply.send(rows.rows);
    },
  );
  app.put(
    '/servers/:id/permissions',
    { preHandler: [permissionsGuard(pool, 'server_permissions.manage')] },
    async (request, reply) => {
      const user = request.serverAuth;
      const params = z.object({ id: z.string().uuid() }).parse(request.params);
      const body = z
        .object({ userId: z.string().uuid(), permissions: z.array(z.string()) })
        .parse(request.body);
      await pool.query(
        `INSERT INTO server_permissions(tenant_id,server_id,user_id,permissions) VALUES($1,$2,$3,$4) ON CONFLICT(server_id,user_id) DO UPDATE SET permissions=EXCLUDED.permissions`,
        [user?.tenantId, params.id, body.userId, body.permissions],
      );
      return reply.send({ ok: true });
    },
  );

  app.get(
    '/audit-logs',
    { preHandler: permissionsGuard(pool, 'audit.read') },
    async (request, reply) => {
      const user = request.serverAuth;
      const query = z
        .object({
          search: z.string().optional(),
          actor: z.string().uuid().optional(),
          from: z.string().datetime().optional(),
          to: z.string().datetime().optional(),
          export: z.enum(['csv', 'json']).optional(),
        })
        .parse(request.query);
      const values: [string, string?] = [
        user?.tenantId ?? '',
        query.search ? `%${query.search}%` : '',
      ];
      const rows = await pool.query(
        `SELECT id,tenant_id,actor_id,action,resource_type,resource_id,metadata,created_at,previous_hash,entry_hash,sequence_no FROM audit_logs WHERE tenant_id=$1 AND ($2='' OR action ILIKE $2 OR resource_type ILIKE $2) AND ($3::uuid IS NULL OR actor_id=$3) AND ($4::timestamptz IS NULL OR created_at>=CAST($4 AS timestamptz)) AND ($5::timestamptz IS NULL OR created_at<=CAST($5 AS timestamptz)) ORDER BY created_at DESC LIMIT 1000`,
        [values[0], values[1], query.actor ?? null, query.from ?? null, query.to ?? null],
      );
      if (query.export === 'csv') {
        reply.header('content-type', 'text/csv');
        return rows.rows
          .map((r) =>
            Object.values(r)
              .map((v) => `"${String(v).replaceAll('"', '""')}"`)
              .join(','),
          )
          .join('\n');
      }
      return reply.send(rows.rows);
    },
  );
  app.get(
    '/audit-logs/verify',
    { preHandler: permissionsGuard(pool, 'audit.read') },
    async (request, reply) => {
      const user = request.serverAuth;
      const rows = await pool.query(
        `SELECT sequence_no,tenant_id,actor_id,action,resource_type,resource_id,metadata,previous_hash,entry_hash,created_at FROM audit_logs WHERE tenant_id=$1 ORDER BY sequence_no ASC NULLS LAST,created_at ASC`,
        [user?.tenantId],
      );
      let previous = 'GENESIS';
      let intact = true;
      for (const row of rows.rows) {
        if (row.sequence_no != null) {
          const payload = JSON.stringify({
            tenantId: row.tenant_id,
            actorId: row.actor_id,
            method: row.action.startsWith('GET ')
              ? 'GET'
              : row.action.startsWith('POST ')
                ? 'POST'
                : row.action.startsWith('PATCH ')
                  ? 'PATCH'
                  : row.action.startsWith('DELETE ')
                    ? 'DELETE'
                    : 'OTHER',
            url: row.action.substring(row.action.indexOf(' ') + 1),
            status: row.metadata?.status ?? 0,
            sequenceNo: Number(row.sequence_no),
            previousHash: row.previous_hash,
          });
          const computed = crypto.createHash('sha256').update(payload).digest('hex');
          if (row.previous_hash !== previous || row.entry_hash !== computed) intact = false;
        }
        previous = row.entry_hash ?? previous;
      }
      return reply.send({
        tenantId: user?.tenantId,
        entries: rows.rows.length,
        intact,
        verifiedAt: new Date().toISOString(),
      });
    },
  );
}
