DROP POLICY IF EXISTS tenant_isolation_audit_logs ON audit_logs;
DROP POLICY IF EXISTS tenant_isolation_jobs ON jobs;
DROP POLICY IF EXISTS tenant_isolation_server_permissions ON server_permissions;
DROP POLICY IF EXISTS tenant_isolation_credentials ON credentials;
DROP POLICY IF EXISTS tenant_isolation_servers ON servers;
DROP POLICY IF EXISTS tenant_isolation_user_roles ON user_roles;
DROP POLICY IF EXISTS tenant_isolation_users ON users;
DROP POLICY IF EXISTS tenant_isolation_role_permissions ON role_permissions;
DROP POLICY IF EXISTS tenant_isolation_roles ON roles;
DROP POLICY IF EXISTS tenant_isolation_tenants ON tenants;

DROP TABLE IF EXISTS audit_logs CASCADE;
DROP TABLE IF EXISTS jobs CASCADE;
DROP TABLE IF EXISTS server_permissions CASCADE;
DROP TABLE IF EXISTS credentials CASCADE;
DROP TABLE IF EXISTS servers CASCADE;
DROP TABLE IF EXISTS user_roles CASCADE;
DROP TABLE IF EXISTS users CASCADE;
DROP TABLE IF EXISTS role_permissions CASCADE;
DROP TABLE IF EXISTS roles CASCADE;
DROP TABLE IF EXISTS permissions CASCADE;
DROP TABLE IF EXISTS tenants CASCADE;

DO $$ BEGIN
  DROP ROLE IF EXISTS serverhub_audit_writer;
EXCEPTION WHEN OTHERS THEN NULL; END $$;

DROP FUNCTION IF EXISTS create_audit_log_month_partition(DATE);
