DELETE FROM role_permissions WHERE permission_id IN (SELECT id FROM permissions WHERE name IN ('files.write', 'files.delete'));
DELETE FROM permissions WHERE name IN ('files.write', 'files.delete');
