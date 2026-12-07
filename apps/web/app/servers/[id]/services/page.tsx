'use client';
import Link from 'next/link';
import { useParams, useSearchParams } from 'next/navigation';
import { Suspense, useState } from 'react';
import { ServerProcessesPanel } from '../../../../components/server-processes-panel';
import { ServerServicesPanel } from '../../../../components/server-services-panel';
import { usePermission } from '../../../../src/usePermission';

type SystemTab = 'services' | 'processes';

function ServerServicesContent() {
  const params = useParams<{ id: string }>();
  const searchParams = useSearchParams();
  const serverId = Array.isArray(params?.id) ? params.id[0] : params?.id;
  const canRead = usePermission()('servers.read');
  const canTerminal = usePermission()('server:terminal');

  const initialTab: SystemTab = searchParams.get('tab') === 'processes' ? 'processes' : 'services';
  const [activeTab, setActiveTab] = useState<SystemTab>(initialTab);

  if (!serverId) return null;
  if (!canRead) {
    return (
      <section>
        <h1>Services & Processes</h1>
        <div className="error-state">
          You lack permission to view server services and processes.
        </div>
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
          <h1>Services & Processes</h1>
          <p>
            Inspect systemd services, view <code>journalctl</code> logs, protect critical units, and
            monitor or terminate running processes.
          </p>
        </div>
        <div className="actions">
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
            href={`/servers/${serverId}/files`}
            className="secondary"
            style={{
              display: 'inline-flex',
              alignItems: 'center',
              borderRadius: 8,
              padding: '0.65rem 0.9rem',
              textDecoration: 'none',
            }}
          >
            Files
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

      <div className="tab-bar" role="tablist" aria-label="Services and processes tabs">
        <button
          type="button"
          role="tab"
          aria-selected={activeTab === 'services'}
          className={`tab-button ${activeTab === 'services' ? 'active' : ''}`}
          onClick={() => setActiveTab('services')}
        >
          Systemd Services
        </button>
        <button
          type="button"
          role="tab"
          aria-selected={activeTab === 'processes'}
          className={`tab-button ${activeTab === 'processes' ? 'active' : ''}`}
          onClick={() => setActiveTab('processes')}
        >
          Processes
        </button>
      </div>

      {activeTab === 'services' ? (
        <ServerServicesPanel serverId={serverId} />
      ) : (
        <ServerProcessesPanel serverId={serverId} />
      )}
    </section>
  );
}

export default function ServerServicesPage() {
  return (
    <Suspense fallback={<section>Loading services and processes…</section>}>
      <ServerServicesContent />
    </Suspense>
  );
}
