DROP POLICY IF EXISTS tenant_isolation_ssh_sessions ON ssh_sessions;
DROP TABLE IF EXISTS ssh_sessions;
DELETE FROM role_permissions WHERE permission_id IN (SELECT id FROM permissions WHERE name = 'server:terminal');
DELETE FROM permissions WHERE name = 'server:terminal';
