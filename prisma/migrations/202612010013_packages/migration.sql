ALTER TABLE jobs
  ADD COLUMN IF NOT EXISTS output_log TEXT NOT NULL DEFAULT '',
  ADD COLUMN IF NOT EXISTS approval_summary JSONB,
  ADD COLUMN IF NOT EXISTS started_at TIMESTAMPTZ,
  ADD COLUMN IF NOT EXISTS finished_at TIMESTAMPTZ;

INSERT INTO permissions (name, description)
VALUES
  ('packages.manage', 'Check, preview, install, upgrade, and remove OS packages'),
  ('servers.power', 'Reboot or shut down managed servers with approval')
ON CONFLICT (name) DO NOTHING;

INSERT INTO role_permissions (tenant_id, role_id, permission_id)
SELECT r.tenant_id, r.id, p.id
FROM roles r
CROSS JOIN permissions p
WHERE p.name IN ('packages.manage', 'servers.power')
  AND r.name IN ('Super Administrator', 'Administrator', 'Server Administrator', 'Operator')
ON CONFLICT (role_id, permission_id) DO NOTHING;
