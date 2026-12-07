DELETE FROM role_permissions
WHERE permission_id IN (SELECT id FROM permissions WHERE name = 'firewall.manage');

DELETE FROM permissions WHERE name = 'firewall.manage';
