INSERT INTO permissions (name, description)
VALUES
  ('services.manage', 'Start, stop, restart, enable, and disable systemd services'),
  ('processes.kill', 'Send signals to terminate remote processes')
ON CONFLICT (name) DO NOTHING;

INSERT INTO role_permissions (tenant_id, role_id, permission_id)
SELECT r.tenant_id, r.id, p.id
FROM roles r
CROSS JOIN permissions p
WHERE p.name IN ('services.manage', 'processes.kill')
  AND r.name IN ('Super Administrator', 'Administrator', 'Server Administrator', 'Operator')
ON CONFLICT (role_id, permission_id) DO NOTHING;
