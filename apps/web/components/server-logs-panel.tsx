'use client';
import { useQuery } from '@tanstack/react-query';
import { useMemo, useState } from 'react';
import { apiFetch } from '../src/api';
import { usePermission } from '../src/usePermission';

type LogSource = 'journal' | 'dmesg' | 'auth' | 'syslog' | 'dpkg';

interface SystemLogsResponse {
  source: LogSource;
  label: string;
  unit: string | null;
  lines: number;
  search: string | null;
  entries: string[];
  rawLogs: string;
  exitCode: number;
  fetchedAt: string;
}

const LOG_SOURCES: ReadonlyArray<{ value: LogSource; label: string }> = [
  { value: 'journal', label: 'System Journal (journalctl)' },
  { value: 'syslog', label: 'System Messages (/var/log/syslog)' },
  { value: 'auth', label: 'Authentication & SSH (/var/log/auth.log)' },
  { value: 'dmesg', label: 'Kernel Ring Buffer (dmesg)' },
  { value: 'dpkg', label: 'Package Activity (dpkg / dnf)' },
];

function classifyLineTone(line: string): 'err' | 'warn' | 'normal' {
  const lower = line.toLowerCase();
  if (/\b(error|err|crit|critical|emerg|alert|fatal|panic|failed|segfault)\b/.test(lower)) {
    return 'err';
  }
  if (/\b(warn|warning|deprecated|retry|timeout|refused|denied)\b/.test(lower)) {
    return 'warn';
  }
  return 'normal';
}

export function ServerLogsPanel({ serverId }: { serverId: string }) {
  const canRead = usePermission()('servers.read');

  const [source, setSource] = useState<LogSource>('journal');
  const [unit, setUnit] = useState('');
  const [priority, setPriority] = useState('');
  const [since, setSince] = useState('1h');
  const [lines, setLines] = useState('200');
  const [searchInput, setSearchInput] = useState('');
  const [appliedSearch, setAppliedSearch] = useState('');
  const [autoRefreshMs, setAutoRefreshMs] = useState<number>(0);
  const [copied, setCopied] = useState(false);

  const queryPath = useMemo(() => {
    const sp = new URLSearchParams();
    sp.set('source', source);
    sp.set('lines', lines);
    if (source === 'journal') {
      if (unit.trim()) sp.set('unit', unit.trim());
      if (priority) sp.set('priority', priority);
      if (since) sp.set('since', since);
    }
    if (appliedSearch.trim()) sp.set('search', appliedSearch.trim());
    return `/servers/${serverId}/logs?${sp.toString()}`;
  }, [appliedSearch, lines, priority, serverId, since, source, unit]);

  const logsQuery = useQuery({
    queryKey: ['server-system-logs', serverId, queryPath],
    enabled: Boolean(canRead && serverId),
    refetchInterval: autoRefreshMs > 0 ? autoRefreshMs : false,
    queryFn: () => apiFetch<SystemLogsResponse>(queryPath),
  });

  if (!canRead) {
    return (
      <div className="error-state">
        You lack the <code>servers.read</code> permission required to inspect host logs.
      </div>
    );
  }

  const entries = logsQuery.data?.entries ?? [];
  const rawLogs = logsQuery.data?.rawLogs ?? '';

  function handleCopy() {
    if (!rawLogs) return;
    void navigator.clipboard.writeText(rawLogs).then(() => {
      setCopied(true);
      globalThis.setTimeout(() => setCopied(false), 1800);
    });
  }

  function handleDownload() {
    if (!rawLogs) return;
    const blob = new Blob([rawLogs + '\n'], { type: 'text/plain;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `${serverId}-${source}.log`;
    a.click();
    URL.revokeObjectURL(url);
  }

  return (
    <div style={{ display: 'grid', gap: '0.85rem' }}>
      <div className="panel" style={{ display: 'grid', gap: '0.85rem' }}>
        <div
          style={{
            display: 'grid',
            gridTemplateColumns: 'repeat(auto-fit, minmax(170px, 1fr))',
            gap: '0.75rem',
            alignItems: 'end',
          }}
        >
          <label>
            Log Source
            <select
              value={source}
              onChange={(e) => setSource(e.target.value as LogSource)}
              aria-label="Log source"
            >
              {LOG_SOURCES.map((s) => (
                <option key={s.value} value={s.value}>
                  {s.label}
                </option>
              ))}
            </select>
          </label>

          {source === 'journal' && (
            <>
              <label>
                Service Unit (optional)
                <input
                  value={unit}
                  onChange={(e) => setUnit(e.target.value)}
                  placeholder="e.g. sshd, nginx, docker"
                  aria-label="Service unit filter"
                />
              </label>

              <label>
                Priority
                <select
                  value={priority}
                  onChange={(e) => setPriority(e.target.value)}
                  aria-label="Journal priority"
                >
                  <option value="">All levels</option>
                  <option value="emerg">emerg</option>
                  <option value="alert">alert</option>
                  <option value="crit">crit</option>
                  <option value="err">err &amp; above</option>
                  <option value="warning">warning &amp; above</option>
                  <option value="notice">notice &amp; above</option>
                  <option value="info">info &amp; above</option>
                  <option value="debug">debug</option>
                </select>
              </label>

              <label>
                Since
                <select
                  value={since}
                  onChange={(e) => setSince(e.target.value)}
                  aria-label="Journal since window"
                >
                  <option value="">Any time</option>
                  <option value="15m">Last 15 minutes</option>
                  <option value="1h">Last 1 hour</option>
                  <option value="6h">Last 6 hours</option>
                  <option value="24h">Last 24 hours</option>
                  <option value="today">Today</option>
                  <option value="yesterday">Since yesterday</option>
                </select>
              </label>
            </>
          )}

          <label>
            Tail Lines
            <select
              value={lines}
              onChange={(e) => setLines(e.target.value)}
              aria-label="Tail lines"
            >
              <option value="50">50 lines</option>
              <option value="100">100 lines</option>
              <option value="200">200 lines</option>
              <option value="500">500 lines</option>
              <option value="1000">1000 lines</option>
            </select>
          </label>

          <label>
            Live Auto-Refresh
            <select
              value={String(autoRefreshMs)}
              onChange={(e) => setAutoRefreshMs(Number(e.target.value))}
              aria-label="Auto refresh interval"
            >
              <option value="0">Manual</option>
              <option value="3000">Every 3s</option>
              <option value="5000">Every 5s</option>
              <option value="10000">Every 10s</option>
            </select>
          </label>
        </div>

        <form
          onSubmit={(e) => {
            e.preventDefault();
            setAppliedSearch(searchInput.trim());
          }}
          style={{ display: 'flex', flexWrap: 'wrap', gap: '0.6rem', alignItems: 'center' }}
        >
          <input
            value={searchInput}
            onChange={(e) => setSearchInput(e.target.value)}
            placeholder="Filter log lines (case-insensitive substring, e.g. error, sshd, timeout)..."
            aria-label="Keyword filter"
            style={{ flex: '1 1 260px' }}
          />
          <button type="submit" disabled={logsQuery.isFetching}>
            {logsQuery.isFetching ? 'Fetching...' : 'Apply Filter'}
          </button>
          {appliedSearch && (
            <button
              type="button"
              className="secondary"
              onClick={() => {
                setSearchInput('');
                setAppliedSearch('');
              }}
            >
              Clear
            </button>
          )}
          <button
            type="button"
            className="secondary"
            disabled={logsQuery.isFetching}
            onClick={() => void logsQuery.refetch()}
          >
            Refresh Now
          </button>
          <button type="button" className="secondary" disabled={!rawLogs} onClick={handleCopy}>
            {copied ? 'Copied!' : 'Copy'}
          </button>
          <button type="button" className="secondary" disabled={!rawLogs} onClick={handleDownload}>
            Download .log
          </button>
        </form>
      </div>

      {logsQuery.isError && (
        <div className="error-state">
          Failed to read host logs: {(logsQuery.error as Error).message}
        </div>
      )}

      <div className="panel" style={{ padding: 0, overflow: 'hidden' }}>
        <div
          style={{
            display: 'flex',
            justifyContent: 'space-between',
            alignItems: 'center',
            flexWrap: 'wrap',
            gap: '0.5rem',
            padding: '0.7rem 1rem',
            borderBottom: '1px solid var(--border)',
            background: 'color-mix(in srgb, var(--bg-subtle) 55%, var(--panel))',
          }}
        >
          <div style={{ display: 'flex', alignItems: 'center', gap: '0.6rem', flexWrap: 'wrap' }}>
            <strong>{logsQuery.data?.label ?? 'Log Output'}</strong>
            {logsQuery.data?.unit && <code>{logsQuery.data.unit}</code>}
            <span className="badge">{entries.length} line(s)</span>
            {autoRefreshMs > 0 && <span className="badge ok">Live ({autoRefreshMs / 1000}s)</span>}
          </div>
          <small className="muted">
            {logsQuery.data?.fetchedAt
              ? `Updated ${new Date(logsQuery.data.fetchedAt).toLocaleTimeString()}`
              : logsQuery.isLoading
                ? 'Loading logs via SSH...'
                : 'Ready'}
          </small>
        </div>

        <div className="log-viewer" role="log" aria-live="polite">
          {logsQuery.isLoading ? (
            <div className="muted">Connecting via SSH and reading remote logs...</div>
          ) : entries.length === 0 ? (
            <div className="muted">
              No matching log lines returned
              {appliedSearch ? ` for "${appliedSearch}"` : ''}.
            </div>
          ) : (
            entries.map((line, idx) => {
              const tone = classifyLineTone(line);
              return (
                <div key={idx} className={`log-line ${tone}`}>
                  <span className="log-lineno">{idx + 1}</span>
                  <span className="log-text">{line}</span>
                </div>
              );
            })
          )}
        </div>
      </div>
    </div>
  );
}
