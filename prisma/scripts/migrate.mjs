import pg from 'pg';
import { existsSync } from 'node:fs';
import { readFile, readdir } from 'node:fs/promises';
import path from 'node:path';

if (existsSync('.env') && typeof process.loadEnvFile === 'function') {
  process.loadEnvFile('.env');
}

const direction = process.argv[2] ?? 'up';
const databaseUrl =
  process.env.DATABASE_URL ??
  'postgres://serverhub:serverhub-dev-password@localhost:5432/serverhub';
const client = new pg.Client({ connectionString: databaseUrl });
await client.connect();
await client.query(
  `CREATE TABLE IF NOT EXISTS schema_migrations (name text PRIMARY KEY, applied_at timestamptz NOT NULL DEFAULT now())`,
);

const migrationsDir = path.resolve('prisma/migrations');
const migrations = (await readdir(migrationsDir))
  .filter((name) => name !== 'migration_lock.toml')
  .sort();

if (direction === 'up') {
  for (const name of migrations) {
    const exists = await client.query('SELECT 1 FROM schema_migrations WHERE name = $1', [name]);
    if (exists.rowCount) continue;
    const sql = await readFile(path.join(migrationsDir, name, 'migration.sql'), 'utf8');
    await client.query('BEGIN');
    try {
      await client.query(sql);
      await client.query('INSERT INTO schema_migrations(name) VALUES ($1)', [name]);
      await client.query('COMMIT');
      console.log(`Applied ${name}`);
    } catch (error) {
      await client.query('ROLLBACK');
      throw error;
    }
  }
} else if (direction === 'down') {
  for (const name of [...migrations].reverse()) {
    const exists = await client.query('SELECT 1 FROM schema_migrations WHERE name = $1', [name]);
    if (!exists.rowCount) continue;
    const sqlPath = path.join(migrationsDir, name, 'down.sql');
    const sql = await readFile(sqlPath, 'utf8');
    await client.query('BEGIN');
    try {
      await client.query(sql);
      await client.query('DELETE FROM schema_migrations WHERE name = $1', [name]);
      await client.query('COMMIT');
      console.log(`Reverted ${name}`);
    } catch (error) {
      await client.query('ROLLBACK');
      throw error;
    }
  }
} else {
  throw new Error('Usage: migrate.mjs up|down');
}

await client.end();
