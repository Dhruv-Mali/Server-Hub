import type { FastifyInstance } from 'fastify';
import type { Pool } from 'pg';
import { z } from 'zod';
import { appendAuditLog } from '../audit/writer.js';
import { permissionsGuard } from '../rbac/guard.js';

export const DEFAULT_TAGS = [
  { name: 'Production', color: '#c93636' },
  { name: 'Development', color: '#315efb' },
  { name: 'Testing', color: '#e69f24' },
  { name: 'Backup', color: '#16794b' },
] as const;

export const ENVIRONMENTS = ['Production', 'Development', 'Testing', 'Backup'] as const;

export async function ensureDefaultTags(pool: Pool, tenantId: string) {
  for (const tag of DEFAULT_TAGS) {
    await pool.query(
      `INSERT INTO tags (tenant_id, name, color, is_system)
       VALUES ($1, $2, $3, true)
       ON CONFLICT DO NOTHING`,
      [tenantId, tag.name, tag.color],
    );
  }
}

export function registerOrganizationRoutes(app: FastifyInstance, pool: Pool) {
  app.get(
    '/server-groups',
    { preHandler: permissionsGuard(pool, 'servers.read') },
    async (request, reply) => {
      const user = request.serverAuth!;
      const rows = await pool.query(
        `SELECT g.id, g.tenant_id, g.parent_id, g.name, g.kind, g.description, g.created_at, g.updated_at,
                COUNT(m.server_id)::int AS server_count
         FROM server_groups g
         LEFT JOIN server_group_members m ON m.tenant_id = g.tenant_id AND m.group_id = g.id
         WHERE g.tenant_id = $1
         GROUP BY g.id
         ORDER BY g.kind ASC, g.name ASC`,
        [user.tenantId],
      );
      return reply.send(rows.rows);
    },
  );

  app.post(
    '/server-groups',
    { preHandler: permissionsGuard(pool, 'servers.write') },
    async (request, reply) => {
      const user = request.serverAuth!;
      const body = z
        .object({
          name: z.string().trim().min(1).max(100),
          parentId: z.string().uuid().nullable().optional(),
          kind: z.enum(['group', 'project', 'category']).default('group'),
          description: z.string().max(500).optional(),
        })
        .parse(request.body);

      if (body.parentId) {
        const parent = await pool.query(
          'SELECT id FROM server_groups WHERE tenant_id = $1 AND id = $2',
          [user.tenantId, body.parentId],
        );
        if (!parent.rows[0]) {
          return reply.status(404).send({ error: 'Parent group not found' });
        }
      }

      const created = await pool.query(
        `INSERT INTO server_groups (tenant_id, parent_id, name, kind, description)
         VALUES ($1, $2, $3, $4, $5)
         RETURNING id, tenant_id, parent_id, name, kind, description, created_at, updated_at`,
        [user.tenantId, body.parentId ?? null, body.name, body.kind, body.description ?? null],
      );
      return reply.status(201).send({ ...created.rows[0], server_count: 0 });
    },
  );

  app.patch(
    '/server-groups/:id',
    { preHandler: permissionsGuard(pool, 'servers.write') },
    async (request, reply) => {
      const user = request.serverAuth!;
      const params = z.object({ id: z.string().uuid() }).parse(request.params);
      const body = z
        .object({
          name: z.string().trim().min(1).max(100).optional(),
          parentId: z.string().uuid().nullable().optional(),
          kind: z.enum(['group', 'project', 'category']).optional(),
          description: z.string().max(500).nullable().optional(),
        })
        .parse(request.body);

      if (body.parentId !== undefined && body.parentId !== null) {
        if (body.parentId === params.id) {
          return reply.status(400).send({ error: 'Group cannot be its own parent' });
        }
        const cycle = await pool.query(
          `WITH RECURSIVE descendants AS (
             SELECT id FROM server_groups WHERE tenant_id = $1 AND id = $2
             UNION ALL
             SELECT g.id FROM server_groups g JOIN descendants d ON g.parent_id = d.id WHERE g.tenant_id = $1
           )
           SELECT 1 FROM descendants WHERE id = $3 LIMIT 1`,
          [user.tenantId, params.id, body.parentId],
        );
        if (cycle.rows[0]) {
          return reply.status(400).send({ error: 'Cannot move a group inside its own descendant' });
        }
      }

      const updated = await pool.query(
        `UPDATE server_groups
         SET name = COALESCE($3, name),
             parent_id = CASE WHEN $4::boolean THEN $5 ELSE parent_id END,
             kind = COALESCE($6, kind),
             description = COALESCE($7, description),
             updated_at = now()
         WHERE tenant_id = $1 AND id = $2
         RETURNING id, tenant_id, parent_id, name, kind, description, created_at, updated_at`,
        [
          user.tenantId,
          params.id,
          body.name ?? null,
          body.parentId !== undefined,
          body.parentId ?? null,
          body.kind ?? null,
          body.description ?? null,
        ],
      );
      return updated.rows[0]
        ? reply.send(updated.rows[0])
        : reply.status(404).send({ error: 'Group not found' });
    },
  );

  app.delete(
    '/server-groups/:id',
    { preHandler: permissionsGuard(pool, 'servers.write') },
    async (request, reply) => {
      const user = request.serverAuth!;
      const params = z.object({ id: z.string().uuid() }).parse(request.params);
      await pool.query('DELETE FROM server_groups WHERE tenant_id = $1 AND id = $2', [
        user.tenantId,
        params.id,
      ]);
      return reply.send({ ok: true });
    },
  );

  app.post(
    '/server-groups/:id/servers',
    { preHandler: permissionsGuard(pool, 'servers.write') },
    async (request, reply) => {
      const user = request.serverAuth!;
      const params = z.object({ id: z.string().uuid() }).parse(request.params);
      const body = z
        .object({
          serverIds: z.array(z.string().uuid()).min(1).max(500),
        })
        .parse(request.body);

      const groupExists = await pool.query(
        'SELECT id FROM server_groups WHERE tenant_id = $1 AND id = $2',
        [user.tenantId, params.id],
      );
      if (!groupExists.rows[0]) return reply.status(404).send({ error: 'Group not found' });

      const client = await pool.connect();
      try {
        await client.query('BEGIN');
        await client.query("SELECT set_config('app.tenant_id', $1, true)", [user.tenantId]);
        for (const serverId of body.serverIds) {
          await client.query(
            `INSERT INTO server_group_members (tenant_id, group_id, server_id)
             SELECT $1, $2, id FROM servers WHERE tenant_id = $1 AND id = $3
             ON CONFLICT (group_id, server_id) DO NOTHING`,
            [user.tenantId, params.id, serverId],
          );
        }
        await client.query('COMMIT');
      } catch (error) {
        await client.query('ROLLBACK').catch(() => undefined);
        throw error;
      } finally {
        client.release();
      }
      return reply.send({ ok: true, assigned: body.serverIds.length });
    },
  );

  app.delete(
    '/server-groups/:id/servers/:serverId',
    { preHandler: permissionsGuard(pool, 'servers.write') },
    async (request, reply) => {
      const user = request.serverAuth!;
      const params = z
        .object({ id: z.string().uuid(), serverId: z.string().uuid() })
        .parse(request.params);
      await pool.query(
        'DELETE FROM server_group_members WHERE tenant_id = $1 AND group_id = $2 AND server_id = $3',
        [user.tenantId, params.id, params.serverId],
      );
      return reply.send({ ok: true });
    },
  );

  app.get(
    '/tags',
    { preHandler: permissionsGuard(pool, 'servers.read') },
    async (request, reply) => {
      const user = request.serverAuth!;
      await ensureDefaultTags(pool, user.tenantId);
      const rows = await pool.query(
        `SELECT t.id, t.tenant_id, t.name, t.color, t.is_system, t.created_at,
                COUNT(st.server_id)::int AS server_count
         FROM tags t
         LEFT JOIN server_tags st ON st.tenant_id = t.tenant_id AND st.tag_id = t.id
         WHERE t.tenant_id = $1
         GROUP BY t.id
         ORDER BY t.is_system DESC, t.name ASC`,
        [user.tenantId],
      );
      return reply.send(rows.rows);
    },
  );

  app.post(
    '/tags',
    { preHandler: permissionsGuard(pool, 'servers.write') },
    async (request, reply) => {
      const user = request.serverAuth!;
      const body = z
        .object({
          name: z.string().trim().min(1).max(60),
          color: z
            .string()
            .regex(/^#[0-9a-fA-F]{6}$/)
            .default('#315efb'),
        })
        .parse(request.body);
      const created = await pool.query(
        `INSERT INTO tags (tenant_id, name, color, is_system)
         VALUES ($1, $2, $3, false)
         ON CONFLICT (tenant_id, lower(name)) DO UPDATE SET color = EXCLUDED.color
         RETURNING id, tenant_id, name, color, is_system, created_at`,
        [user.tenantId, body.name, body.color],
      );
      return reply.status(201).send({ ...created.rows[0], server_count: 0 });
    },
  );

  app.delete(
    '/tags/:id',
    { preHandler: permissionsGuard(pool, 'servers.write') },
    async (request, reply) => {
      const user = request.serverAuth!;
      const params = z.object({ id: z.string().uuid() }).parse(request.params);
      await pool.query('DELETE FROM tags WHERE tenant_id = $1 AND id = $2 AND is_system = false', [
        user.tenantId,
        params.id,
      ]);
      return reply.send({ ok: true });
    },
  );

  app.post(
    '/servers/bulk-update',
    { preHandler: permissionsGuard(pool, 'servers.write') },
    async (request, reply) => {
      const user = request.serverAuth!;
      const body = z
        .object({
          serverIds: z.array(z.string().uuid()).min(1).max(500),
          environment: z.string().trim().max(60).nullable().optional(),
          project: z.string().trim().max(100).nullable().optional(),
          category: z.string().trim().max(100).nullable().optional(),
          addGroupIds: z.array(z.string().uuid()).optional(),
          removeGroupIds: z.array(z.string().uuid()).optional(),
          setGroupIds: z.array(z.string().uuid()).optional(),
          addTagIds: z.array(z.string().uuid()).optional(),
          removeTagIds: z.array(z.string().uuid()).optional(),
          setTagIds: z.array(z.string().uuid()).optional(),
        })
        .parse(request.body);

      const client = await pool.connect();
      try {
        await client.query('BEGIN');
        await client.query("SELECT set_config('app.tenant_id', $1, true)", [user.tenantId]);

        for (const serverId of body.serverIds) {
          if (
            body.environment !== undefined ||
            body.project !== undefined ||
            body.category !== undefined
          ) {
            await client.query(
              `UPDATE servers
               SET environment = CASE WHEN $3::boolean THEN $4 ELSE environment END,
                   project = CASE WHEN $5::boolean THEN $6 ELSE project END,
                   category = CASE WHEN $7::boolean THEN $8 ELSE category END,
                   updated_at = now()
               WHERE tenant_id = $1 AND id = $2`,
              [
                user.tenantId,
                serverId,
                body.environment !== undefined,
                body.environment ?? null,
                body.project !== undefined,
                body.project ?? null,
                body.category !== undefined,
                body.category ?? null,
              ],
            );
          }

          if (body.setGroupIds !== undefined) {
            await client.query(
              'DELETE FROM server_group_members WHERE tenant_id = $1 AND server_id = $2',
              [user.tenantId, serverId],
            );
            for (const groupId of body.setGroupIds) {
              await client.query(
                `INSERT INTO server_group_members (tenant_id, group_id, server_id)
                 VALUES ($1, $2, $3) ON CONFLICT DO NOTHING`,
                [user.tenantId, groupId, serverId],
              );
            }
          } else {
            if (body.removeGroupIds?.length) {
              await client.query(
                'DELETE FROM server_group_members WHERE tenant_id = $1 AND server_id = $2 AND group_id = ANY($3::uuid[])',
                [user.tenantId, serverId, body.removeGroupIds],
              );
            }
            for (const groupId of body.addGroupIds ?? []) {
              await client.query(
                `INSERT INTO server_group_members (tenant_id, group_id, server_id)
                 VALUES ($1, $2, $3) ON CONFLICT DO NOTHING`,
                [user.tenantId, groupId, serverId],
              );
            }
          }

          if (body.setTagIds !== undefined) {
            await client.query('DELETE FROM server_tags WHERE tenant_id = $1 AND server_id = $2', [
              user.tenantId,
              serverId,
            ]);
            for (const tagId of body.setTagIds) {
              await client.query(
                `INSERT INTO server_tags (tenant_id, tag_id, server_id)
                 VALUES ($1, $2, $3) ON CONFLICT DO NOTHING`,
                [user.tenantId, tagId, serverId],
              );
            }
          } else {
            if (body.removeTagIds?.length) {
              await client.query(
                'DELETE FROM server_tags WHERE tenant_id = $1 AND server_id = $2 AND tag_id = ANY($3::uuid[])',
                [user.tenantId, serverId, body.removeTagIds],
              );
            }
            for (const tagId of body.addTagIds ?? []) {
              await client.query(
                `INSERT INTO server_tags (tenant_id, tag_id, server_id)
                 VALUES ($1, $2, $3) ON CONFLICT DO NOTHING`,
                [user.tenantId, tagId, serverId],
              );
            }
          }
        }

        await client.query('COMMIT');
      } catch (error) {
        await client.query('ROLLBACK').catch(() => undefined);
        throw error;
      } finally {
        client.release();
      }

      await appendAuditLog(pool, {
        tenantId: user.tenantId,
        actorId: user.id,
        action: 'servers.bulk_update',
        resourceType: 'server',
        resourceId: null,
        metadata: { count: body.serverIds.length, status: 200 },
      }).catch(() => undefined);

      return reply.send({ ok: true, updatedCount: body.serverIds.length });
    },
  );
}
