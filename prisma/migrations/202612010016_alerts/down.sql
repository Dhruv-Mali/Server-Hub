DELETE FROM role_permissions
WHERE permission_id IN (SELECT id FROM permissions WHERE name = 'alerts.manage');

DELETE FROM permissions WHERE name = 'alerts.manage';

DROP POLICY IF EXISTS tenant_isolation_notification_deliveries ON notification_deliveries;
DROP POLICY IF EXISTS tenant_isolation_alert_history ON alert_history;
DROP POLICY IF EXISTS tenant_isolation_alerts ON alerts;
DROP POLICY IF EXISTS tenant_isolation_alert_rules ON alert_rules;
DROP POLICY IF EXISTS tenant_isolation_notification_channels ON notification_channels;
DROP POLICY IF EXISTS tenant_isolation_escalation_policies ON escalation_policies;

DROP TABLE IF EXISTS notification_deliveries CASCADE;
DROP TABLE IF EXISTS alert_history CASCADE;
DROP TABLE IF EXISTS alerts CASCADE;
DROP TABLE IF EXISTS alert_rules CASCADE;
DROP TABLE IF EXISTS notification_channels CASCADE;
DROP TABLE IF EXISTS escalation_policies CASCADE;
