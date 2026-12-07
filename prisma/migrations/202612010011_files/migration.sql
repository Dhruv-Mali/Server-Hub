INSERT INTO permissions (name, description)
VALUES
  ('files.write', 'Upload, create folders, rename, and edit files over SFTP'),
  ('files.delete', 'Delete files and folders over SFTP')
ON CONFLICT (name) DO NOTHING;

INSERT INTO role_permissions (tenant_id, role_id, permission_id)
SELECT r.tenant_id, r.id, p.id
FROM roles r
CROSS JOIN permissions p
WHERE p.name IN ('files.write', 'files.delete')
  AND r.name IN ('Super Administrator', 'Administrator', 'Server Administrator', 'Operator')
ON CONFLICT (role_id, permission_id) DO NOTHING;
