'use client';
import Link from 'next/link';
import { usePathname, useRouter } from 'next/navigation';
import { useEffect, useState, type ReactNode } from 'react';
import { logoutSession } from '../src/api';
import { useAuth } from '../src/usePermission';
import { AlertToastProvider } from './alert-toast-provider';
import { CommandPalette } from './command-palette';

const AUTH_ROUTES = new Set(['/login', '/2fa']);

function NavIcon({ href }: { href: string }) {
  const props = {
    width: 15,
    height: 15,
    viewBox: '0 0 24 24',
    fill: 'none',
    stroke: 'currentColor',
    strokeWidth: 1.9,
    strokeLinecap: 'round' as const,
    strokeLinejoin: 'round' as const,
    style: { flexShrink: 0, opacity: 0.9 },
  };
  if (href === '/') {
    return (
      <svg {...props}>
        <polyline points="22 12 18 12 15 21 9 3 6 12 2 12" />
      </svg>
    );
  }
  if (href === '/servers') {
    return (
      <svg {...props}>
        <rect x="3" y="4" width="18" height="7" rx="2" />
        <rect x="3" y="13" width="18" height="7" rx="2" />
        <line x1="7" y1="7.5" x2="7.01" y2="7.5" />
        <line x1="7" y1="16.5" x2="7.01" y2="16.5" />
      </svg>
    );
  }
  if (href === '/terminal') {
    return (
      <svg {...props}>
        <polyline points="4 17 10 11 4 5" />
        <line x1="12" y1="19" x2="20" y2="19" />
      </svg>
    );
  }
  if (href === '/bulk' || href === '/ansible' || href === '/scripts') {
    return (
      <svg {...props}>
        <polygon points="13 2 3 14 12 14 11 22 21 10 12 10 13 2" />
      </svg>
    );
  }
  if (href === '/alerts') {
    return (
      <svg {...props}>
        <path d="M18 8A6 6 0 0 0 6 8c0 7-3 9-3 9h18s-3-2-3-9" />
        <path d="M13.73 21a2 2 0 0 1-3.46 0" />
      </svg>
    );
  }
  if (href === '/security') {
    return (
      <svg {...props}>
        <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z" />
      </svg>
    );
  }
  if (href === '/reports' || href === '/audit-logs') {
    return (
      <svg {...props}>
        <path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z" />
        <polyline points="14 2 14 8 20 8" />
      </svg>
    );
  }
  if (href === '/api-keys') {
    return (
      <svg {...props}>
        <circle cx="7.5" cy="15.5" r="4.5" />
        <path d="m21 2-9.6 9.6" />
        <path d="m15.5 7.5 3 3L22 7l-3-3" />
      </svg>
    );
  }
  if (href === '/users' || href === '/roles' || href === '/platform/tenants') {
    return (
      <svg {...props}>
        <path d="M17 21v-2a4 4 0 0 0-4-4H5a4 4 0 0 0-4 4v2" />
        <circle cx="9" cy="7" r="4" />
      </svg>
    );
  }
  return (
    <svg {...props}>
      <circle cx="12" cy="12" r="3" />
      <path d="M19.4 15a1.65 1.65 0 0 0 .33 1.82l.06.06a2 2 0 0 1-2.83 2.83l-.06-.06a1.65 1.65 0 0 0-1.82-.33 1.65 1.65 0 0 0-1 1.51V21a2 2 0 0 1-4 0v-.09A1.65 1.65 0 0 0 9 19.4a1.65 1.65 0 0 0-1.82.33l-.06.06a2 2 0 0 1-2.83-2.83l.06-.06a1.65 1.65 0 0 0 .33-1.82 1.65 1.65 0 0 0-1.51-1H3a2 2 0 0 1 0-4h.09A1.65 1.65 0 0 0 4.6 9a1.65 1.65 0 0 0-.33-1.82l-.06-.06a2 2 0 0 1 2.83-2.83l.06.06a1.65 1.65 0 0 0 1.82.33H9a1.65 1.65 0 0 0 1-1.51V3a2 2 0 0 1 4 0v.09a1.65 1.65 0 0 0 1 1.51 1.65 1.65 0 0 0 1.82-.33l.06-.06a2 2 0 0 1 2.83 2.83l-.06.06a1.65 1.65 0 0 0-.33 1.82V9c.26.6.78 1 1.51 1H21a2 2 0 0 1 0 4h-.09c-.73 0-1.25.4-1.51 1z" />
    </svg>
  );
}

export function AppShell({ children }: { children: ReactNode }) {
  const pathname = usePathname();
  const router = useRouter();
  const { loading, authenticated, user, hasPermission, refreshAuth } = useAuth();
  const [dark, setDark] = useState(true);
  const [menuOpen, setMenuOpen] = useState(false);
  const [paletteOpen, setPaletteOpen] = useState(false);
  const isAuthPage = AUTH_ROUTES.has(pathname);

  useEffect(() => {
    if (
      typeof window !== 'undefined' &&
      window.location.hostname === '127.0.0.1' &&
      !process.env.NEXT_PUBLIC_API_URL
    ) {
      const target = new URL(window.location.href);
      target.hostname = 'localhost';
      window.location.replace(target.toString());
    }
  }, []);

  useEffect(() => {
    const saved = localStorage.getItem('serverhub-theme');
    const next = saved ? saved === 'dark' : true;
    setDark(next);
    document.documentElement.dataset.theme = next ? 'dark' : 'light';
  }, []);

  useEffect(() => {
    setMenuOpen(false);
  }, [pathname]);

  function toggleTheme() {
    const next = !dark;
    setDark(next);
    document.documentElement.dataset.theme = next ? 'dark' : 'light';
    localStorage.setItem('serverhub-theme', next ? 'dark' : 'light');
  }

  async function handleLogout() {
    await logoutSession();
    await refreshAuth();
    router.push('/login');
  }

  if (isAuthPage) {
    return (
      <div className="auth-shell">
        <div style={{ position: 'fixed', top: '1rem', right: '1rem' }}>
          <button className="theme-button" onClick={toggleTheme} aria-label="Toggle dark mode">
            {dark ? '☀ Light' : '☾ Dark'}
          </button>
        </div>
        {children}
      </div>
    );
  }

  const tenantBadge = user?.tenantName ?? user?.tenantSlug ?? null;
  const navGroups: ReadonlyArray<{
    title: string;
    items: ReadonlyArray<readonly [string, string]>;
  }> = [
    {
      title: 'Fleet & Access',
      items: [
        ['Overview', '/'],
        ['Servers', '/servers'],
        ['Terminal', '/terminal'],
      ],
    },
    {
      title: 'Automation & Monitoring',
      items: [
        ['Bulk Operations', '/bulk'],
        ['Ansible', '/ansible'],
        ['Scripts & Cron', '/scripts'],
        ['Alerts', '/alerts'],
        ['Security', '/security'],
        ['Reports', '/reports'],
      ],
    },
    {
      title: 'Administration',
      items: [
        ['Users', '/users'],
        ['Roles', '/roles'],
        ['Audit Logs', '/audit-logs'],
        ['API Keys', '/api-keys'],
        ['Tenant Settings', '/settings'],
        ...(user?.isPlatformAdmin ? ([['Platform Tenants', '/platform/tenants']] as const) : []),
      ],
    },
  ];

  return (
    <div className="app-shell">
      <div
        className={menuOpen ? 'sidebar-backdrop open' : 'sidebar-backdrop'}
        onClick={() => setMenuOpen(false)}
      />
      <aside className={menuOpen ? 'sidebar open' : 'sidebar'}>
        <Link className="brand" href="/">
          <span className="brand-mark" aria-hidden="true">
            <svg width="18" height="18" viewBox="0 0 24 24" fill="none">
              <rect
                x="3"
                y="4"
                width="18"
                height="6"
                rx="2"
                stroke="currentColor"
                strokeWidth="2"
              />
              <rect
                x="3"
                y="14"
                width="18"
                height="6"
                rx="2"
                stroke="currentColor"
                strokeWidth="2"
              />
              <circle cx="7" cy="7" r="1.2" fill="currentColor" />
              <circle cx="7" cy="17" r="1.2" fill="currentColor" />
            </svg>
          </span>
          <span className="brand-text">
            <strong>ServerHub</strong>
            <span>Control Plane</span>
          </span>
        </Link>
        {tenantBadge && (
          <div
            style={{
              display: 'flex',
              alignItems: 'center',
              justifyContent: 'space-between',
              gap: 8,
              fontSize: 12,
              padding: '7px 10px',
              margin: '0 0 12px',
              borderRadius: 9,
              border: '1px solid var(--border)',
              background: 'color-mix(in srgb, var(--bg-subtle) 75%, transparent)',
              color: 'var(--muted)',
            }}
          >
            <span>Workspace</span>
            <strong style={{ color: 'var(--text)' }}>{tenantBadge}</strong>
          </div>
        )}
        <nav>
          {navGroups.map((group) => (
            <div key={group.title} style={{ display: 'grid', gap: '0.2rem' }}>
              <div className="nav-section-title">{group.title}</div>
              {group.items.map(([label, href]) => {
                const active =
                  href === '/'
                    ? pathname === '/'
                    : pathname === href || pathname.startsWith(`${href}/`);
                return (
                  <Link
                    key={href}
                    href={href}
                    onClick={() => setMenuOpen(false)}
                    className={active ? 'nav-active' : ''}
                  >
                    <NavIcon href={href} />
                    <span>{label}</span>
                  </Link>
                );
              })}
            </div>
          ))}
        </nav>
      </aside>
      <div className="main-column">
        <header className="topbar">
          <button
            className="menu-button"
            aria-label="Toggle navigation"
            onClick={() => setMenuOpen(!menuOpen)}
          >
            ☰
          </button>
          <span className="topbar-title">Infrastructure Control Plane</span>
          <div className="topbar-actions">
            {!loading && authenticated && user ? (
              <>
                <button
                  type="button"
                  className="secondary btn-sm cmdk-trigger"
                  onClick={() => setPaletteOpen(true)}
                  aria-label="Open quick jump palette"
                >
                  <span>Quick Jump</span>
                  <kbd className="cmdk-kbd">Ctrl+K</kbd>
                </button>
                {hasPermission('servers.write') && (
                  <Link className="btn-link primary btn-sm" href="/servers?add=1">
                    + Add server
                  </Link>
                )}
                <span className="user-pill" title={user.email}>
                  {user.email}
                </span>
                <Link className="topbar-link" href="/security?tab=account">
                  2FA
                </Link>
                <Link className="topbar-link" href="/change-password">
                  Password
                </Link>
                <button
                  className="secondary btn-sm"
                  onClick={() => void handleLogout()}
                  aria-label="Sign out"
                >
                  Sign out
                </button>
              </>
            ) : !loading ? (
              <Link className="topbar-link" href="/login">
                Sign in
              </Link>
            ) : null}
            <button
              className="theme-button btn-sm"
              onClick={toggleTheme}
              aria-label="Toggle dark mode"
            >
              {dark ? '☀ Light' : '☾ Dark'}
            </button>
          </div>
        </header>
        <main className="page-content">
          {pathname !== '/' && pathname !== '/change-password' ? (
            loading ? (
              <div className="loading-state">Checking session...</div>
            ) : !authenticated ? (
              <div className="panel" style={{ marginBottom: '1rem' }}>
                <strong>Authentication required.</strong>{' '}
                <span className="muted">Sign in to access tenant resources and operations.</span>{' '}
                <Link href="/login" style={{ marginLeft: 8, fontWeight: 600 }}>
                  Go to Sign in →
                </Link>
              </div>
            ) : (
              children
            )
          ) : (
            children
          )}
        </main>
      </div>
      <AlertToastProvider />
      <CommandPalette open={paletteOpen} onOpenChange={setPaletteOpen} />
    </div>
  );
}
