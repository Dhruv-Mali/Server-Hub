import { AsyncLocalStorage } from 'node:async_hooks';
import type { FastifyInstance } from 'fastify';
import type { Pool, PoolClient, QueryResult } from 'pg';
import { authenticateRequest } from '../auth/auth.js';

export interface TenantRequestContext {
  tenantId: string | null;
  userId: string | null;
  platformBypass?: boolean;
  txClient?: PoolClient;
}

const tenantContextStorage = new AsyncLocalStorage<TenantRequestContext>();

export function getCurrentTenantContext(): TenantRequestContext | undefined {
  return tenantContextStorage.getStore();
}

export function runWithTenantContext<T>(
  ctx: { tenantId: string; userId?: string | null },
  fn: () => T,
): T {
  return tenantContextStorage.run(
    { tenantId: ctx.tenantId, userId: ctx.userId ?? null, platformBypass: false },
    fn,
  );
}

export function runWithPlatformContext<T>(userId: string | null, fn: () => T): T {
  return tenantContextStorage.run({ tenantId: null, userId, platformBypass: true }, fn);
}

export function createTenantScopedPool(rawPool: Pool): Pool {
  const originalQuery = rawPool.query.bind(rawPool) as (
    sql: string,
    params?: unknown[],
  ) => Promise<QueryResult>;

  const hasConnect = typeof (rawPool as unknown as { connect?: unknown }).connect === 'function';

  const scopedQuery = async (sql: string, params?: unknown[]): Promise<QueryResult> => {
    const store = tenantContextStorage.getStore();
    if (!store || store.platformBypass || !store.tenantId) {
      return originalQuery(sql, params);
    }

    const trimmed = sql.trim().toUpperCase();

    // If caller runs without a real pg.Pool (e.g. unit test mock pool without .connect),
    // notify mock pool if desired or execute directly while carrying AsyncLocalStorage context.
    if (!hasConnect) {
      return originalQuery(sql, params);
    }

    // Handle explicit BEGIN / COMMIT / ROLLBACK issued directly on pool
    if (trimmed === 'BEGIN') {
      if (store.txClient) {
        return store.txClient.query(sql, params);
      }
      const client = await rawPool.connect();
      store.txClient = client;
      try {
        await client.query('BEGIN');
        await client.query(`SELECT set_config('app.tenant_id', $1, true)`, [store.tenantId]);
        return { command: 'BEGIN', rowCount: 0, oid: 0, fields: [], rows: [] };
      } catch (err) {
        await client.query('ROLLBACK').catch(() => undefined);
        client.release();
        store.txClient = undefined;
        throw err;
      }
    }

    if (trimmed === 'COMMIT' || trimmed === 'ROLLBACK') {
      if (!store.txClient) {
        return originalQuery(sql, params);
      }
      const client = store.txClient;
      store.txClient = undefined;
      try {
        return await client.query(sql, params);
      } finally {
        client.release();
      }
    }

    if (store.txClient) {
      return store.txClient.query(sql, params);
    }

    // Single query: execute inside a short transaction setting transaction-local `app.tenant_id`
    // so PostgreSQL Row Level Security enforces tenant isolation on every statement.
    const client = await rawPool.connect();
    try {
      await client.query('BEGIN');
      await client.query(`SELECT set_config('app.tenant_id', $1, true)`, [store.tenantId]);
      const result = await client.query(sql, params);
      await client.query('COMMIT');
      return result;
    } catch (err) {
      await client.query('ROLLBACK').catch(() => undefined);
      throw err;
    } finally {
      client.release();
    }
  };

  return new Proxy(rawPool, {
    get(target, prop, receiver) {
      if (prop === 'query') {
        return scopedQuery;
      }
      const val = Reflect.get(target, prop, receiver);
      return typeof val === 'function' ? val.bind(target) : val;
    },
  });
}

export function registerTenantContextHook(app: FastifyInstance, pool: Pool) {
  app.addHook('onRequest', (request, _reply, done) => {
    void (async () => {
      if (!request.serverAuth) {
        await authenticateRequest(request, pool).catch(() => undefined);
      }
      const user = request.serverAuth;
      if (user?.tenantId) {
        tenantContextStorage.run(
          { tenantId: user.tenantId, userId: user.id, platformBypass: false },
          () => done(),
        );
      } else {
        done();
      }
    })();
  });
}
