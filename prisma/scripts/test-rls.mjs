import { existsSync } from 'node:fs';
import pg from 'pg';

if (existsSync('.env') && typeof process.loadEnvFile === 'function') {
  process.loadEnvFile('.env');
}

const databaseUrl =
  process.env.DATABASE_URL ??
  'postgres://serverhub:serverhub-dev-password@localhost:5432/serverhub';

const admin = new pg.Client({ connectionString: databaseUrl });
await admin.connect();

const tenantA = (await admin.query("SELECT id FROM tenants WHERE slug='default'")).rows[0]?.id;
if (!tenantA) throw new Error('Run migrate up and seed first');
const tenantB = (
  await admin.query(
    `INSERT INTO tenants(name,slug) VALUES ('Tenant B','tenant-b') ON CONFLICT(slug) DO UPDATE SET name=EXCLUDED.name RETURNING id`,
  )
).rows[0].id;
await admin.query("SET app.tenant_id = ''");
const insertedA = await admin.query(
  "INSERT INTO audit_logs(tenant_id,action,resource_type,metadata) VALUES ($1,'test','seed','{}') RETURNING id",
  [tenantA],
);
const insertedB = await admin.query(
  "INSERT INTO audit_logs(tenant_id,action,resource_type,metadata) VALUES ($1,'test','seed','{}') RETURNING id",
  [tenantB],
);

await admin.query('SET ROLE serverhub_audit_writer');
await admin.query('SELECT set_config($1, $2, false)', ['app.tenant_id', tenantA]);
const reads = await admin.query('SELECT id, tenant_id FROM audit_logs');
const leakedOtherTenant = reads.rows.some((row) => row.tenant_id !== tenantA);
const sawTenantARow = reads.rows.some((row) => row.id === insertedA.rows[0].id);
const sawTenantBRow = reads.rows.some((row) => row.id === insertedB.rows[0].id);
if (!sawTenantARow || sawTenantBRow || leakedOtherTenant) {
  throw new Error(`RLS failed: expected only tenant A rows, got ${JSON.stringify(reads.rows)}`);
}

await admin.query('RESET ROLE');
await admin.query('DELETE FROM audit_logs WHERE id = ANY($1::uuid[])', [
  [insertedA.rows[0].id, insertedB.rows[0].id],
]);
await admin.query("DELETE FROM tenants WHERE slug='tenant-b'");
await admin.end();
console.log('RLS cross-tenant audit log read blocked: PASS');
