DELETE FROM role_permissions
WHERE permission_id IN (SELECT id FROM permissions WHERE name IN ('scripts.manage', 'scripts.execute_freeform'));

DELETE FROM permissions WHERE name IN ('scripts.manage', 'scripts.execute_freeform');

DROP POLICY IF EXISTS tenant_isolation_execution_targets ON execution_targets;
DROP POLICY IF EXISTS tenant_isolation_executions ON executions;
DROP POLICY IF EXISTS tenant_isolation_scheduled_commands ON scheduled_commands;
DROP POLICY IF EXISTS tenant_isolation_saved_scripts ON saved_scripts;

DROP TABLE IF EXISTS execution_targets CASCADE;
DROP TABLE IF EXISTS executions CASCADE;
DROP TABLE IF EXISTS scheduled_commands CASCADE;
DROP TABLE IF EXISTS saved_scripts CASCADE;
