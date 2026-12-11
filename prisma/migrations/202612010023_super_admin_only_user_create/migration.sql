DELETE FROM role_permissions rp
USING roles r, permissions p
WHERE rp.role_id = r.id
  AND rp.permission_id = p.id
  AND p.name = 'users.write'
  AND r.name <> 'Super Administrator';
