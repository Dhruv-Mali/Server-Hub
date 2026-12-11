'use client';
import Link from 'next/link';
import { useParams } from 'next/navigation';
import { ServerWebsitesPanel } from '../../../../components/server-websites-panel';
import { usePermission } from '../../../../src/usePermission';

export default function ServerWebsitesPage() {
  const params = useParams<{ id: string }>();
  const serverId = Array.isArray(params?.id) ? params.id[0] : params?.id;
  const canRead = usePermission()('servers.read');
  const canTerminal = usePermission()('server:terminal');

  if (!serverId) return null;

  if (!canRead) {
    return (
      <section>
        <h1>Hosted Websites</h1>
        <div className="error-state">
          You lack the <code>servers.read</code> permission required to inspect hosted websites.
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
          <h1>Hosted Websites &amp; Web Apps</h1>
          <p>
            Auto-discovered Nginx virtual hosts, Apache sites, Tomcat web applications, and
            listening web ports configured on this server.
          </p>
        </div>
        <div className="actions">
          <Link href={`/servers/${serverId}/overview`} className="btn-link secondary btn-sm">
            Overview
          </Link>
          <Link href={`/servers/${serverId}/services`} className="btn-link secondary btn-sm">
            Services
          </Link>
          <Link href={`/servers/${serverId}/containers`} className="btn-link secondary btn-sm">
            Containers
          </Link>
          <Link href={`/servers/${serverId}/logs`} className="btn-link secondary btn-sm">
            Logs
          </Link>
          {canTerminal && (
            <Link href={`/terminal?serverId=${serverId}`} className="btn-link secondary btn-sm">
              SSH Terminal
            </Link>
          )}
        </div>
      </div>

      <ServerWebsitesPanel serverId={serverId} />
    </section>
  );
}
