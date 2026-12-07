'use client';
import { useQuery } from '@tanstack/react-query';
import Link from 'next/link';
import { useSearchParams } from 'next/navigation';
import { Suspense, useCallback, useEffect, useRef, useState } from 'react';
import {
  TerminalPane,
  type TerminalConnectionStatus,
  type TerminalPaneHandle,
} from '../../components/terminal-pane';
import { apiFetch } from '../../src/api';
import { usePermission } from '../../src/usePermission';

type ServerRow = {
  id: string;
  name: string;
  hostname: string;
  port: number;
  status: string;
};

type TerminalTab = {
  tabId: string;
  serverId: string;
  label: string;
  status: TerminalConnectionStatus;
  detail?: string;
};

function TerminalWorkspaceInner() {
  const searchParams = useSearchParams();
  const initialServerId = searchParams.get('serverId');
  const canTerminal = usePermission()('server:terminal');

  const serversQuery = useQuery({
    queryKey: ['terminal-servers'],
    enabled: canTerminal,
    queryFn: () => apiFetch<ServerRow[]>('/servers'),
  });

  const [selectedServerId, setSelectedServerId] = useState<string>('');
  const [tabs, setTabs] = useState<TerminalTab[]>([]);
  const [activeTabId, setActiveTabId] = useState<string | null>(null);
  const paneRefs = useRef<Map<string, TerminalPaneHandle>>(new Map());
  const counterRef = useRef(0);
  const autoOpenedRef = useRef(false);

  const openTab = useCallback(
    (server: ServerRow) => {
      counterRef.current += 1;
      const tabId = `tab-${server.id}-${counterRef.current}`;
      const existingForServer = tabs.filter((t) => t.serverId === server.id).length + 1;
      const label = existingForServer > 1 ? `${server.name} #${existingForServer}` : server.name;
      setTabs((prev) => [...prev, { tabId, serverId: server.id, label, status: 'connecting' }]);
      setActiveTabId(tabId);
    },
    [tabs],
  );

  useEffect(() => {
    const servers = serversQuery.data ?? [];
    if (servers.length === 0) return;
    if (!selectedServerId) {
      const preferred =
        (initialServerId && servers.find((s) => s.id === initialServerId)) || servers[0]!;
      setSelectedServerId(preferred.id);
    }
    if (initialServerId && !autoOpenedRef.current) {
      const target = servers.find((s) => s.id === initialServerId);
      if (target) {
        autoOpenedRef.current = true;
        openTab(target);
      }
    }
  }, [initialServerId, openTab, selectedServerId, serversQuery.data]);

  const closeTab = (tabId: string) => {
    paneRefs.current.delete(tabId);
    setTabs((prev) => {
      const remaining = prev.filter((t) => t.tabId !== tabId);
      if (activeTabId === tabId) {
        setActiveTabId(remaining[remaining.length - 1]?.tabId ?? null);
      }
      return remaining;
    });
  };

  const handleStatusChange = useCallback(
    (tabId: string, status: TerminalConnectionStatus, detail?: string) => {
      setTabs((prev) =>
        prev.map((tab) => (tab.tabId === tabId ? { ...tab, status, detail } : tab)),
      );
    },
    [],
  );

  if (!canTerminal) {
    return (
      <section>
        <h1>SSH Terminal</h1>
        <div className="error-state">Permission required: server:terminal</div>
      </section>
    );
  }

  const servers = serversQuery.data ?? [];
  const activeTab = tabs.find((t) => t.tabId === activeTabId) ?? null;

  return (
    <section>
      <div className="page-heading">
        <div>
          <h1>SSH Terminal</h1>
          <p>Multi-tab interactive PTY sessions over server-side SSH credentials</p>
        </div>
        <div className="actions">
          <select
            aria-label="Select target server"
            value={selectedServerId}
            onChange={(e) => setSelectedServerId(e.target.value)}
            style={{ width: 'auto', minWidth: 220 }}
          >
            {servers.map((srv) => (
              <option key={srv.id} value={srv.id}>
                {srv.name} ({srv.hostname}:{srv.port})
              </option>
            ))}
          </select>
          <button
            disabled={!selectedServerId}
            onClick={() => {
              const target = servers.find((s) => s.id === selectedServerId);
              if (target) openTab(target);
            }}
          >
            + New Tab
          </button>
        </div>
      </div>

      {serversQuery.isLoading && <div className="loading-state">Loading servers…</div>}
      {serversQuery.isError && (
        <div className="error-state">Unable to load servers: {serversQuery.error.message}</div>
      )}

      <div className="terminal-tabs">
        {tabs.map((tab) => (
          <div
            key={tab.tabId}
            className={`terminal-tab ${tab.tabId === activeTabId ? 'active' : ''}`}
            onClick={() => setActiveTabId(tab.tabId)}
            role="tab"
            aria-selected={tab.tabId === activeTabId}
          >
            <i className={`term-dot ${tab.status}`} />
            <span>{tab.label}</span>
            <button
              className="terminal-tab-close"
              aria-label={`Close ${tab.label}`}
              onClick={(e) => {
                e.stopPropagation();
                closeTab(tab.tabId);
              }}
            >
              ×
            </button>
          </div>
        ))}
      </div>

      {activeTab ? (
        <div className="terminal-shell">
          <div className="terminal-toolbar">
            <div className="actions" style={{ alignItems: 'center' }}>
              <span
                className={`ws-pill ${activeTab.status === 'connected' ? 'connected' : activeTab.status === 'reconnecting' || activeTab.status === 'connecting' ? 'reconnecting' : ''}`}
              >
                <i />
                {activeTab.status}
                {activeTab.detail ? ` · ${activeTab.detail}` : ''}
              </span>
              <Link
                href={`/servers/${activeTab.serverId}/overview`}
                style={{ fontSize: '0.85rem' }}
              >
                Server overview
              </Link>
            </div>
            <div className="actions">
              <button
                className="secondary"
                onClick={() => void paneRefs.current.get(activeTab.tabId)?.copySelection()}
              >
                Copy
              </button>
              <button
                className="secondary"
                onClick={() => void paneRefs.current.get(activeTab.tabId)?.pasteClipboard()}
              >
                Paste
              </button>
              <button
                className="secondary"
                onClick={() => paneRefs.current.get(activeTab.tabId)?.clear()}
              >
                Clear
              </button>
              <button
                className="secondary"
                onClick={() => paneRefs.current.get(activeTab.tabId)?.reconnect()}
              >
                Reconnect
              </button>
            </div>
          </div>

          <div className="terminal-stage">
            {tabs.map((tab) => (
              <TerminalPane
                key={tab.tabId}
                tabId={tab.tabId}
                serverId={tab.serverId}
                isActive={tab.tabId === activeTabId}
                onStatusChange={handleStatusChange}
                ref={(handle) => {
                  if (handle) paneRefs.current.set(tab.tabId, handle);
                  else paneRefs.current.delete(tab.tabId);
                }}
              />
            ))}
          </div>
        </div>
      ) : (
        <div className="table-wrap" style={{ marginTop: '1rem' }}>
          <div className="empty-state">
            Select a server above and click <strong>+ New Tab</strong> to start an SSH terminal
            session. You can open multiple tabs across multiple servers simultaneously.
          </div>
        </div>
      )}
    </section>
  );
}

export default function TerminalPage() {
  return (
    <Suspense fallback={<div className="loading-state">Loading terminal workspace…</div>}>
      <TerminalWorkspaceInner />
    </Suspense>
  );
}
