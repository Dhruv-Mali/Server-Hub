'use client';
import Link from 'next/link';
import { useParams } from 'next/navigation';
import { ServerCronPanel } from '../../../../components/server-cron-panel';
import { usePermission } from '../../../../src/usePermission';

export default function ServerCronPage() {
  const params = useParams<{ id: string }>();
  const serverId = Array.isArray(params?.id) ? params.id[0] : params?.id;
  const canRead = usePermission()('servers.read');

  if (!serverId) return null;
  if (!canRead) {
    return (
      <section>
        <h1>Cron Job Management</h1>
        <div className="error-state">You lack permission to view server cron jobs.</div>
      </section>
    );
  }

  return (
    <section>
      <div className="breadcrumb">
        <Link href={`/servers/${serverId}/overview`}>← Back to server overview</Link>
      </div>

      <div className="page-heading">
        <div>
          <h1>Cron Job Management</h1>
          <p>Manage host crontab entries and view script executions targeted at this server.</p>
        </div>
        <div className="actions" style={{ flexWrap: 'wrap' }}>
          <Link
            href={`/servers/${serverId}/overview`}
            className="secondary"
            style={{
              display: 'inline-flex',
              alignItems: 'center',
              borderRadius: 8,
              padding: '0.65rem 0.9rem',
              textDecoration: 'none',
            }}
          >
            Overview
          </Link>
          <Link
            href={`/servers/${serverId}/security`}
            className="secondary"
            style={{
              display: 'inline-flex',
              alignItems: 'center',
              borderRadius: 8,
              padding: '0.65rem 0.9rem',
              textDecoration: 'none',
            }}
          >
            Security
          </Link>
          <Link
            href="/scripts"
            className="secondary"
            style={{
              display: 'inline-flex',
              alignItems: 'center',
              borderRadius: 8,
              padding: '0.65rem 0.9rem',
              textDecoration: 'none',
            }}
          >
            Scripts & Schedules
          </Link>
        </div>
      </div>

      <ServerCronPanel serverId={serverId} />
    </section>
  );
}
