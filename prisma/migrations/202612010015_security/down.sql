DELETE FROM role_permissions
WHERE permission_id IN (SELECT id FROM permissions WHERE name = 'security.scan');

DELETE FROM permissions WHERE name = 'security.scan';

DROP POLICY IF EXISTS tenant_isolation_security_scan_schedules ON security_scan_schedules;
DROP POLICY IF EXISTS tenant_isolation_security_findings ON security_findings;
DROP POLICY IF EXISTS tenant_isolation_security_scans ON security_scans;

DROP TABLE IF EXISTS security_scan_schedules CASCADE;
DROP TABLE IF EXISTS security_findings CASCADE;
DROP TABLE IF EXISTS security_scans CASCADE;
