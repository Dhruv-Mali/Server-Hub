import { existsSync } from 'node:fs';
import pg from 'pg';
import argon2 from 'argon2';

if (existsSync('.env') && typeof process.loadEnvFile === 'function') {
  process.loadEnvFile('.env');
}

const databaseUrl =
  process.env.DATABASE_URL ??
  'postgres://serverhub:serverhub-dev-password@localhost:5432/serverhub';
const password = process.env.SUPER_ADMIN_PASSWORD ?? 'ChangeMe123!';
const email = process.env.SUPER_ADMIN_EMAIL ?? 'admin@serverhub.local';

const client = new pg.Client({ connectionString: databaseUrl });
await client.connect();
const passwordHash = await argon2.hash(password, { type: argon2.argon2id });

await client.query('BEGIN');
try {
  const tenant = await client.query(
    `INSERT INTO tenants(name, slug) VALUES ('Default Tenant', 'default')
     ON CONFLICT (slug) DO UPDATE SET name = EXCLUDED.name RETURNING id`,
  );
  const tenantId = tenant.rows[0].id;

  const permissionNames = [
    'users.read',
    'users.write',
    'roles.read',
    'roles.write',
    'servers.read',
    'servers.write',
    'servers.execute',
    'servers.admin',
    'jobs.read',
    'jobs.write',
    'audit.read',
    'audit.write',
    'tenant.manage',
    'credentials.read',
    'credentials.write',
    'ssh.connect',
    'server:terminal',
    'files.write',
    'files.delete',
    'services.manage',
    'processes.kill',
    'packages.manage',
    'servers.power',
    'firewall.manage',
    'security.scan',
    'alerts.manage',
    'scripts.manage',
    'scripts.execute_freeform',
    'server_permissions.manage',
  ];
  for (const name of permissionNames) {
    await client.query('INSERT INTO permissions(name) VALUES ($1) ON CONFLICT (name) DO NOTHING', [
      name,
    ]);
  }

  const roleMatrix = {
    'Super Administrator': permissionNames,
    Administrator: [
      'users.read',
      'users.write',
      'roles.read',
      'roles.write',
      'servers.read',
      'servers.write',
      'servers.execute',
      'servers.admin',
      'jobs.read',
      'jobs.write',
      'audit.read',
      'credentials.read',
      'credentials.write',
      'ssh.connect',
      'server:terminal',
      'files.write',
      'files.delete',
      'services.manage',
      'processes.kill',
      'packages.manage',
      'servers.power',
      'firewall.manage',
      'security.scan',
      'alerts.manage',
      'scripts.manage',
      'scripts.execute_freeform',
      'server_permissions.manage',
      'tenant.manage',
    ],
    'Server Administrator': [
      'servers.read',
      'servers.write',
      'servers.execute',
      'servers.admin',
      'jobs.read',
      'jobs.write',
      'credentials.read',
      'credentials.write',
      'ssh.connect',
      'server:terminal',
      'files.write',
      'files.delete',
      'services.manage',
      'processes.kill',
      'packages.manage',
      'servers.power',
      'firewall.manage',
      'security.scan',
      'alerts.manage',
      'scripts.manage',
      'scripts.execute_freeform',
      'server_permissions.manage',
      'audit.read',
    ],
    Operator: [
      'servers.read',
      'servers.execute',
      'jobs.read',
      'jobs.write',
      'ssh.connect',
      'server:terminal',
      'files.write',
      'files.delete',
      'services.manage',
      'processes.kill',
      'packages.manage',
      'servers.power',
      'firewall.manage',
      'security.scan',
      'alerts.manage',
      'scripts.manage',
      'credentials.read',
      'audit.read',
    ],
    'Read-only User': ['servers.read', 'jobs.read', 'audit.read'],
  };

  let superAdminRoleId;
  for (const [roleName, permissions] of Object.entries(roleMatrix)) {
    const role = await client.query(
      `INSERT INTO roles(tenant_id,name,is_system) VALUES ($1,$2,true)
       ON CONFLICT (tenant_id,name) DO UPDATE SET is_system = true RETURNING id`,
      [tenantId, roleName],
    );
    const roleId = role.rows[0].id;
    if (roleName === 'Super Administrator') superAdminRoleId = roleId;
    await client.query('DELETE FROM role_permissions WHERE tenant_id = $1 AND role_id = $2', [
      tenantId,
      roleId,
    ]);
    for (const permissionName of permissions) {
      await client.query(
        `INSERT INTO role_permissions(tenant_id,role_id,permission_id)
         SELECT $1,$2,id FROM permissions WHERE name=$3
         ON CONFLICT (role_id,permission_id) DO NOTHING`,
        [tenantId, roleId, permissionName],
      );
    }
  }

  const user = await client.query(
    `INSERT INTO users(tenant_id,email,password_hash,display_name,is_platform_admin)
     VALUES ($1,$2,$3,'Super Administrator',true)
     ON CONFLICT (tenant_id,email) DO UPDATE SET password_hash=EXCLUDED.password_hash,display_name=EXCLUDED.display_name,is_platform_admin=true
     RETURNING id`,
    [tenantId, email, passwordHash],
  );
  await client.query(
    `INSERT INTO tenant_settings(tenant_id,display_name) VALUES ($1,'Default Tenant') ON CONFLICT (tenant_id) DO NOTHING`,
    [tenantId],
  );
  await client.query(
    'INSERT INTO user_roles(tenant_id,user_id,role_id) VALUES ($1,$2,$3) ON CONFLICT (user_id,role_id) DO NOTHING',
    [tenantId, user.rows[0].id, superAdminRoleId],
  );

  for (const [tagName, color] of [
    ['Production', '#c93636'],
    ['Development', '#315efb'],
    ['Testing', '#e69f24'],
    ['Backup', '#16794b'],
  ]) {
    await client.query(
      `INSERT INTO tags(tenant_id,name,color,is_system) VALUES($1,$2,$3,true) ON CONFLICT DO NOTHING`,
      [tenantId, tagName, color],
    );
  }

  await client.query('COMMIT');
  console.log(`Seeded tenant ${tenantId}; Super Administrator ${email}`);
} catch (error) {
  await client.query('ROLLBACK');
  throw error;
}
await client.end();
