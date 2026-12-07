'use client';
import Link from 'next/link';
import { useParams } from 'next/navigation';
import { ServerSecurityPanel } from '../../../../components/server-security-panel';
import { usePermission } from '../../../../src/usePermission';

export default function ServerSecurityPage() {
  const params = useParams<{ id: string }>();
  const serverId = Array.isArray(params?.id) ? params.id[0] : params?.id;
  const canRead = usePermission()('servers.read');
  const canTerminal = usePermission()('server:terminal');

  if (!serverId) return null;
  if (!canRead) {
    return (
      <section>
        <h1>Security Audit & Hardening</h1>
        <div className="error-state">You lack permission to view server security findings.</div>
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
          <h1>Security Posture & Findings</h1>
          <p>
            SSH login monitoring, active sessions, process & port exposure checks, Linux config
            hardening, package CVE findings, and exportable audit reports.
          </p>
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
            href={`/servers/${serverId}/network`}
            className="secondary"
            style={{
              display: 'inline-flex',
              alignItems: 'center',
              borderRadius: 8,
              padding: '0.65rem 0.9rem',
              textDecoration: 'none',
            }}
          >
            Network
          </Link>
          <Link
            href={`/servers/${serverId}/packages`}
            className="secondary"
            style={{
              display: 'inline-flex',
              alignItems: 'center',
              borderRadius: 8,
              padding: '0.65rem 0.9rem',
              textDecoration: 'none',
            }}
          >
            Packages
          </Link>
          {canTerminal && (
            <Link
              href={`/terminal?serverId=${serverId}`}
              className="secondary"
              style={{
                display: 'inline-flex',
                alignItems: 'center',
                borderRadius: 8,
                padding: '0.65rem 0.9rem',
                textDecoration: 'none',
              }}
            >
              Terminal
            </Link>
          )}
        </div>
      </div>

      <ServerSecurityPanel serverId={serverId} />
    </section>
  );
}
