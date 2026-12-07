DELETE FROM role_permissions
WHERE permission_id IN (SELECT id FROM permissions WHERE name IN ('packages.manage', 'servers.power'));

DELETE FROM permissions WHERE name IN ('packages.manage', 'servers.power');

ALTER TABLE jobs
  DROP COLUMN IF EXISTS finished_at,
  DROP COLUMN IF EXISTS started_at,
  DROP COLUMN IF EXISTS approval_summary,
  DROP COLUMN IF EXISTS output_log;
