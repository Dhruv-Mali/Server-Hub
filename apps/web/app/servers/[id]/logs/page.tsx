'use client';
import Link from 'next/link';
import { useParams } from 'next/navigation';
import { ServerLogsPanel } from '../../../../components/server-logs-panel';
import { usePermission } from '../../../../src/usePermission';

export default function ServerLogsPage() {
  const params = useParams<{ id: string }>();
  const serverId = Array.isArray(params?.id) ? params.id[0] : params?.id;
  const canRead = usePermission()('servers.read');
  const canTerminal = usePermission()('server:terminal');

  if (!serverId) return null;

  if (!canRead) {
    return (
      <section>
        <h1>System Logs</h1>
        <div className="error-state">
          You lack the <code>servers.read</code> permission required to view host logs.
        </div>
      </section>
    );
  }

  return (
    <section>
      <div className="breadcrumb">
        <Link href={`/servers/${serverId}/overview`}>← Back to server overview</Link>
      </div>

      <div className="page-heading" style={{ marginBottom: '1rem' }}>
        <div>
          <h1>System &amp; Service Logs</h1>
          <p>
            Inspect <code>journalctl</code>, kernel ring buffer (<code>dmesg</code>),
            authentication, syslog, and package activity in real time.
          </p>
        </div>
        <div className="actions">
          <Link href={`/servers/${serverId}/overview`} className="btn-link secondary btn-sm">
            Overview
          </Link>
          <Link href={`/servers/${serverId}/services`} className="btn-link secondary btn-sm">
            Services
          </Link>
          <Link href={`/servers/${serverId}/files`} className="btn-link secondary btn-sm">
            Files
          </Link>
          {canTerminal && (
            <Link href={`/terminal?serverId=${serverId}`} className="btn-link secondary btn-sm">
              SSH Terminal
            </Link>
          )}
        </div>
      </div>

      <ServerLogsPanel serverId={serverId} />
    </section>
  );
}
