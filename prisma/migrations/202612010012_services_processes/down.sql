DELETE FROM role_permissions
WHERE permission_id IN (SELECT id FROM permissions WHERE name IN ('services.manage', 'processes.kill'));

DELETE FROM permissions WHERE name IN ('services.manage', 'processes.kill');
