'use client';
import { useQuery } from '@tanstack/react-query';
import { useRouter } from 'next/navigation';
import { useEffect, useMemo, useRef, useState } from 'react';
import { apiFetch } from '../src/api';
import { useAuth } from '../src/usePermission';

interface PaletteServer {
  id: string;
  name: string;
  hostname: string;
  port: number;
  status: 'online' | 'offline' | 'unknown' | 'maintenance';
  environment?: string | null;
}

interface PaletteEntry {
  id: string;
  group: 'Navigation' | 'Servers';
  title: string;
  subtitle: string;
  href: string;
  keywords: string;
  badge?: string;
}

const STATIC_PAGES: ReadonlyArray<Omit<PaletteEntry, 'group'>> = [
  {
    id: 'nav-home',
    title: 'Overview Dashboard',
    subtitle: 'Home fleet summary',
    href: '/',
    keywords: 'home dashboard overview',
  },
  {
    id: 'nav-servers',
    title: 'Servers & Fleet',
    subtitle: 'Inventory, groups, tags & import',
    href: '/servers',
    keywords: 'servers hosts inventory linux',
  },
  {
    id: 'nav-terminal',
    title: 'SSH Terminal',
    subtitle: 'Browser PTY SSH sessions',
    href: '/terminal',
    keywords: 'ssh terminal shell console pty',
  },
  {
    id: 'nav-bulk',
    title: 'Bulk Operations',
    subtitle: 'Execute across multiple hosts',
    href: '/bulk',
    keywords: 'bulk mass fleet command',
  },
  {
    id: 'nav-ansible',
    title: 'Ansible Playbooks',
    subtitle: 'Check -> Apply isolated runs',
    href: '/ansible',
    keywords: 'ansible playbook yaml inventory',
  },
  {
    id: 'nav-scripts',
    title: 'Scripts & Cron',
    subtitle: 'Templates and scheduled jobs',
    href: '/scripts',
    keywords: 'scripts cron schedule templates',
  },
  {
    id: 'nav-alerts',
    title: 'Alerts & Notifications',
    subtitle: 'Threshold rules & channels',
    href: '/alerts',
    keywords: 'alerts notifications slack webhook',
  },
  {
    id: 'nav-security',
    title: 'Security & 2FA',
    subtitle: 'Posture scans & Google Authenticator',
    href: '/security',
    keywords: 'security hardening 2fa totp scan',
  },
  {
    id: 'nav-reports',
    title: 'Reports & Exports',
    subtitle: 'PDF / CSV fleet reports',
    href: '/reports',
    keywords: 'reports pdf csv export compliance',
  },
  {
    id: 'nav-users',
    title: 'Users',
    subtitle: 'Manage tenant accounts',
    href: '/users',
    keywords: 'users accounts team',
  },
  {
    id: 'nav-roles',
    title: 'Roles & Permissions',
    subtitle: 'RBAC policy matrix',
    href: '/roles',
    keywords: 'roles rbac permissions',
  },
  {
    id: 'nav-audit',
    title: 'Audit Logs',
    subtitle: 'Tamper-evident event trail',
    href: '/audit-logs',
    keywords: 'audit logs compliance history',
  },
  {
    id: 'nav-api-keys',
    title: 'API Keys & OpenAPI Docs',
    subtitle: 'Scoped bearer tokens',
    href: '/api-keys',
    keywords: 'api keys tokens openapi swagger',
  },
  {
    id: 'nav-settings',
    title: 'Tenant Settings',
    subtitle: 'Policies and SSH defaults',
    href: '/settings',
    keywords: 'settings tenant config',
  },
  {
    id: 'nav-2fa',
    title: 'Google Authenticator 2FA Setup',
    subtitle: 'Enroll or manage MFA',
    href: '/security?tab=account',
    keywords: '2fa google authenticator totp',
  },
  {
    id: 'nav-password',
    title: 'Change Password',
    subtitle: 'Update account password',
    href: '/change-password',
    keywords: 'password security account',
  },
];

export function CommandPalette({
  open,
  onOpenChange,
}: {
  open: boolean;
  onOpenChange: (next: boolean) => void;
}) {
  const router = useRouter();
  const { authenticated, hasPermission } = useAuth();
  const canReadServers = authenticated && hasPermission('servers.read');
  const canTerminal = authenticated && hasPermission('server:terminal');

  const [query, setQuery] = useState('');
  const [activeIndex, setActiveIndex] = useState(0);
  const inputRef = useRef<HTMLInputElement | null>(null);

  const serversQuery = useQuery({
    queryKey: ['command-palette-servers'],
    enabled: open && canReadServers,
    staleTime: 30_000,
    queryFn: () => apiFetch<PaletteServer[]>('/servers'),
  });

  useEffect(() => {
    function onKeyDown(e: KeyboardEvent) {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault();
        onOpenChange(!open);
      } else if (e.key === 'Escape' && open) {
        e.preventDefault();
        onOpenChange(false);
      }
    }
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [open, onOpenChange]);

  useEffect(() => {
    if (open) {
      setQuery('');
      setActiveIndex(0);
      globalThis.setTimeout(() => inputRef.current?.focus(), 20);
    }
  }, [open]);

  const allEntries = useMemo<PaletteEntry[]>(() => {
    const serverEntries: PaletteEntry[] = [];
    for (const s of serversQuery.data ?? []) {
      const baseKeywords = `${s.name} ${s.hostname} ${s.environment ?? ''} ${s.status}`;
      serverEntries.push({
        id: `srv-overview-${s.id}`,
        group: 'Servers',
        title: `${s.name} — Overview & Metrics`,
        subtitle: `${s.hostname}:${s.port}${s.environment ? ` · ${s.environment}` : ''}`,
        href: `/servers/${s.id}/overview`,
        keywords: `${baseKeywords} overview metrics dashboard`,
        badge: s.status,
      });
      serverEntries.push({
        id: `srv-logs-${s.id}`,
        group: 'Servers',
        title: `${s.name} — System Logs`,
        subtitle: `${s.hostname} · journalctl / syslog / auth.log`,
        href: `/servers/${s.id}/logs`,
        keywords: `${baseKeywords} logs journalctl syslog dmesg auth`,
      });
      if (canTerminal) {
        serverEntries.push({
          id: `srv-term-${s.id}`,
          group: 'Servers',
          title: `${s.name} — SSH Terminal`,
          subtitle: `Open PTY SSH shell on ${s.hostname}`,
          href: `/terminal?serverId=${s.id}`,
          keywords: `${baseKeywords} ssh terminal console shell`,
        });
      }
      serverEntries.push({
        id: `srv-files-${s.id}`,
        group: 'Servers',
        title: `${s.name} — SFTP Files`,
        subtitle: `Browse and edit files on ${s.hostname}`,
        href: `/servers/${s.id}/files`,
        keywords: `${baseKeywords} files sftp upload download`,
      });
      serverEntries.push({
        id: `srv-services-${s.id}`,
        group: 'Servers',
        title: `${s.name} — Services & Processes`,
        subtitle: `Manage systemd units on ${s.hostname}`,
        href: `/servers/${s.id}/services`,
        keywords: `${baseKeywords} services systemd processes`,
      });
      serverEntries.push({
        id: `srv-websites-${s.id}`,
        group: 'Servers',
        title: `${s.name} — Hosted Websites`,
        subtitle: `View Nginx, Apache, Tomcat sites and ports on ${s.hostname}`,
        href: `/servers/${s.id}/websites`,
        keywords: `${baseKeywords} websites domains vhosts nginx apache tomcat`,
      });
      serverEntries.push({
        id: `srv-containers-${s.id}`,
        group: 'Servers',
        title: `${s.name} — Docker Containers`,
        subtitle: `Inspect and control containers on ${s.hostname}`,
        href: `/servers/${s.id}/containers`,
        keywords: `${baseKeywords} docker containers compose`,
      });
    }

    const navEntries: PaletteEntry[] = STATIC_PAGES.map((p) => ({
      ...p,
      group: 'Navigation',
    }));

    return [...serverEntries, ...navEntries];
  }, [canTerminal, serversQuery.data]);

  const filtered = useMemo(() => {
    const tokens = query.trim().toLowerCase().split(/\s+/).filter(Boolean);
    if (tokens.length === 0) {
      return allEntries.slice(0, 14);
    }
    return allEntries
      .filter((item) => {
        const hay = `${item.title} ${item.subtitle} ${item.keywords}`.toLowerCase();
        return tokens.every((t) => hay.includes(t));
      })
      .slice(0, 18);
  }, [allEntries, query]);

  useEffect(() => {
    setActiveIndex(0);
  }, [query]);

  if (!open) return null;

  function selectEntry(entry: PaletteEntry) {
    onOpenChange(false);
    router.push(entry.href);
  }

  function handleInputKeyDown(e: React.KeyboardEvent<HTMLInputElement>) {
    if (e.key === 'ArrowDown') {
      e.preventDefault();
      setActiveIndex((prev) => (filtered.length === 0 ? 0 : (prev + 1) % filtered.length));
    } else if (e.key === 'ArrowUp') {
      e.preventDefault();
      setActiveIndex((prev) =>
        filtered.length === 0 ? 0 : (prev - 1 + filtered.length) % filtered.length,
      );
    } else if (e.key === 'Enter' && filtered[activeIndex]) {
      e.preventDefault();
      selectEntry(filtered[activeIndex]);
    }
  }

  return (
    <div
      className="dialog-backdrop"
      role="dialog"
      aria-modal="true"
      aria-label="Quick command palette"
      onClick={(e) => {
        if (e.target === e.currentTarget) onOpenChange(false);
      }}
    >
      <div className="cmdk-dialog">
        <div className="cmdk-input-wrap">
          <input
            ref={inputRef}
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            onKeyDown={handleInputKeyDown}
            placeholder="Jump to server, logs, terminal, or page..."
            aria-label="Search commands and servers"
          />
          <kbd className="cmdk-kbd">Esc</kbd>
        </div>

        <div className="cmdk-list">
          {filtered.length === 0 ? (
            <div className="empty-state" style={{ padding: '1.5rem' }}>
              No pages or servers match &ldquo;{query}&rdquo;.
            </div>
          ) : (
            filtered.map((item, idx) => (
              <button
                key={item.id}
                type="button"
                className={`cmdk-item ${idx === activeIndex ? 'active' : ''}`}
                onMouseEnter={() => setActiveIndex(idx)}
                onClick={() => selectEntry(item)}
              >
                <div className="cmdk-item-main">
                  <strong>{item.title}</strong>
                  <small>{item.subtitle}</small>
                </div>
                <div className="cmdk-item-meta">
                  {item.badge && (
                    <span
                      className={`badge ${item.badge === 'online' ? 'ok' : item.badge === 'offline' ? 'bad' : ''}`}
                    >
                      {item.badge}
                    </span>
                  )}
                  <span className="badge">{item.group}</span>
                </div>
              </button>
            ))
          )}
        </div>
      </div>
    </div>
  );
}
