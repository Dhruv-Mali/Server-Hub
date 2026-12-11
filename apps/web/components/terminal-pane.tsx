'use client';
import '@xterm/xterm/css/xterm.css';
import { useEffect, useImperativeHandle, useRef, type Ref } from 'react';
import { WS_BASE_URL } from '../src/api';

export type TerminalConnectionStatus =
  'connecting' | 'connected' | 'reconnecting' | 'disconnected' | 'error';

export type TerminalPaneHandle = {
  copySelection: () => Promise<void>;
  pasteClipboard: () => Promise<void>;
  reconnect: () => void;
  clear: () => void;
  focus: () => void;
};

type XTermInstance = import('@xterm/xterm').Terminal;
type FitAddonInstance = import('@xterm/addon-fit').FitAddon;

function terminalTheme(mode: 'light' | 'dark') {
  if (mode === 'dark') {
    return {
      background: '#0d111a',
      foreground: '#e6edf7',
      cursor: '#6d8cff',
      selectionBackground: 'rgba(109, 140, 255, 0.35)',
    };
  }
  return {
    background: '#111827',
    foreground: '#f3f4f6',
    cursor: '#60a5fa',
    selectionBackground: 'rgba(96, 165, 250, 0.35)',
  };
}

export function TerminalPane({
  tabId,
  serverId,
  isActive,
  onStatusChange,
  ref,
}: {
  tabId: string;
  serverId: string;
  isActive: boolean;
  onStatusChange: (tabId: string, status: TerminalConnectionStatus, detail?: string) => void;
  ref?: Ref<TerminalPaneHandle>;
}) {
  const hostRef = useRef<globalThis.HTMLDivElement | null>(null);
  const termRef = useRef<XTermInstance | null>(null);
  const fitRef = useRef<FitAddonInstance | null>(null);
  const wsRef = useRef<globalThis.WebSocket | null>(null);
  const reconnectFnRef = useRef<(() => void) | null>(null);
  const onStatusRef = useRef(onStatusChange);
  onStatusRef.current = onStatusChange;

  const sendInput = (data: string) => {
    const ws = wsRef.current;
    if (ws && ws.readyState === globalThis.WebSocket.OPEN) {
      ws.send(JSON.stringify({ type: 'input', data }));
    }
  };

  useImperativeHandle(ref, () => ({
    copySelection: async () => {
      const sel = termRef.current?.getSelection();
      if (sel && typeof globalThis.navigator?.clipboard?.writeText === 'function') {
        await globalThis.navigator.clipboard.writeText(sel);
      }
    },
    pasteClipboard: async () => {
      if (typeof globalThis.navigator?.clipboard?.readText === 'function') {
        const text = await globalThis.navigator.clipboard.readText();
        if (text) termRef.current?.paste(text);
        termRef.current?.focus();
      }
    },
    reconnect: () => {
      reconnectFnRef.current?.();
    },
    clear: () => {
      termRef.current?.clear();
      termRef.current?.focus();
    },
    focus: () => {
      termRef.current?.focus();
    },
  }));

  useEffect(() => {
    const container = hostRef.current;
    if (!container) return;

    let disposed = false;
    let reconnectTimer: ReturnType<typeof globalThis.setTimeout> | null = null;
    let attempt = 0;
    let term: XTermInstance | null = null;
    let fitAddon: FitAddonInstance | null = null;
    let resizeObserver: globalThis.ResizeObserver | null = null;
    let themeObserver: globalThis.MutationObserver | null = null;

    const sendResize = () => {
      if (!term || !fitAddon) return;
      try {
        fitAddon.fit();
      } catch {
        return;
      }
      const ws = wsRef.current;
      if (ws && ws.readyState === globalThis.WebSocket.OPEN) {
        ws.send(JSON.stringify({ type: 'resize', cols: term.cols, rows: term.rows }));
      }
    };

    const connectSocket = (manual = false) => {
      if (disposed || !term) return;
      if (manual) {
        if (reconnectTimer !== null) {
          globalThis.clearTimeout(reconnectTimer);
          reconnectTimer = null;
        }
        attempt = 0;
      }
      if (wsRef.current) {
        wsRef.current.onclose = null;
        wsRef.current.close();
      }

      const status: TerminalConnectionStatus = attempt === 0 ? 'connecting' : 'reconnecting';
      onStatusRef.current(tabId, status, attempt > 0 ? `Reconnect attempt ${attempt}` : undefined);

      const cols = term.cols || 80;
      const rows = term.rows || 24;
      const ws = new globalThis.WebSocket(
        `${WS_BASE_URL}/ws/terminal?serverId=${encodeURIComponent(serverId)}&cols=${cols}&rows=${rows}`,
      );
      ws.binaryType = 'arraybuffer';
      wsRef.current = ws;

      let terminalReason = '';

      ws.onopen = () => {
        if (disposed) {
          ws.close();
          return;
        }
        attempt = 0;
        sendResize();
      };

      ws.onmessage = (event) => {
        if (!term) return;
        if (event.data instanceof ArrayBuffer) {
          term.write(new Uint8Array(event.data));
          return;
        }
        if (typeof event.data === 'string') {
          try {
            const msg = JSON.parse(event.data) as {
              type?: string;
              status?: TerminalConnectionStatus;
              reason?: string;
              message?: string;
            };
            if (msg.type === 'status' && msg.status) {
              if (msg.reason) terminalReason = msg.reason;
              onStatusRef.current(tabId, msg.status, msg.message ?? msg.reason);
              if (msg.status === 'connected') {
                term.focus();
                sendResize();
              } else if (msg.message) {
                term.writeln(`\r\n\x1b[33m[ServerHub] ${msg.message}\x1b[0m`);
              }
            }
          } catch {
            term.write(event.data);
          }
        }
      };

      ws.onerror = () => {
        if (!disposed) {
          onStatusRef.current(tabId, 'error', 'WebSocket transport error');
        }
      };

      ws.onclose = (closeEvent) => {
        if (wsRef.current === ws) {
          wsRef.current = null;
        }
        if (disposed) return;

        const nonRetryReasons = new Set(['idle_timeout', 'max_duration', 'shell_exited']);
        const shouldNotRetry =
          closeEvent.code === 1000 ||
          closeEvent.code === 4008 ||
          closeEvent.code === 4009 ||
          nonRetryReasons.has(terminalReason);

        if (shouldNotRetry) {
          onStatusRef.current(tabId, 'disconnected', terminalReason || 'Session closed');
          return;
        }

        if (attempt >= 5) {
          onStatusRef.current(tabId, 'disconnected', 'Connection lost (max retries reached)');
          term?.writeln('\r\n\x1b[31m[ServerHub] Disconnected. Click Reconnect to retry.\x1b[0m');
          return;
        }

        attempt += 1;
        const delayMs = Math.min(15_000, 1000 * 2 ** (attempt - 1));
        onStatusRef.current(
          tabId,
          'reconnecting',
          `Dropped — reconnecting in ${Math.round(delayMs / 1000)}s…`,
        );
        reconnectTimer = globalThis.setTimeout(() => connectSocket(false), delayMs);
      };
    };

    reconnectFnRef.current = () => connectSocket(true);

    void (async () => {
      const [{ Terminal }, { FitAddon }] = await Promise.all([
        import('@xterm/xterm'),
        import('@xterm/addon-fit'),
      ]);
      if (disposed) return;

      const mode = document.documentElement.dataset.theme === 'dark' ? 'dark' : 'light';
      term = new Terminal({
        cursorBlink: true,
        fontSize: 14,
        fontFamily: 'ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace',
        scrollback: 5000,
        theme: terminalTheme(mode),
      });
      fitAddon = new FitAddon();
      term.loadAddon(fitAddon);
      term.open(container);
      fitAddon.fit();

      termRef.current = term;
      fitRef.current = fitAddon;

      term.attachCustomKeyEventHandler((ev) => {
        if (ev.type !== 'keydown') return true;
        const key = ev.key.toLowerCase();
        const hasSelection = Boolean(term?.hasSelection());
        const isExplicitCopy = ev.ctrlKey && ev.shiftKey && key === 'c';
        const isPlainCopyWithSelection =
          (ev.ctrlKey || ev.metaKey) && !ev.shiftKey && !ev.altKey && key === 'c' && hasSelection;
        if ((isExplicitCopy || isPlainCopyWithSelection) && hasSelection && term) {
          ev.preventDefault();
          void globalThis.navigator?.clipboard?.writeText(term.getSelection());
          term.clearSelection();
          return false;
        }
        // Let native browser paste handle Ctrl+V / Cmd+V once (avoids double-paste),
        // while handling Ctrl+Shift+V manually via term.paste() with preventDefault().
        if ((ev.ctrlKey || ev.metaKey) && !ev.altKey && key === 'v') {
          if (ev.shiftKey && typeof globalThis.navigator?.clipboard?.readText === 'function') {
            ev.preventDefault();
            void globalThis.navigator.clipboard.readText().then((txt) => {
              if (txt) term?.paste(txt);
            });
          }
          return false;
        }
        return true;
      });

      term.onData((data) => {
        sendInput(data);
      });

      resizeObserver = new globalThis.ResizeObserver(() => {
        sendResize();
      });
      resizeObserver.observe(container);

      themeObserver = new globalThis.MutationObserver(() => {
        if (!term) return;
        const nextMode = document.documentElement.dataset.theme === 'dark' ? 'dark' : 'light';
        term.options.theme = terminalTheme(nextMode);
      });
      themeObserver.observe(document.documentElement, {
        attributes: true,
        attributeFilter: ['data-theme'],
      });

      connectSocket(false);
    })();

    return () => {
      disposed = true;
      reconnectFnRef.current = null;
      if (reconnectTimer !== null) globalThis.clearTimeout(reconnectTimer);
      resizeObserver?.disconnect();
      themeObserver?.disconnect();
      if (wsRef.current) {
        wsRef.current.onclose = null;
        wsRef.current.close(1000, 'tab_closed');
        wsRef.current = null;
      }
      term?.dispose();
      termRef.current = null;
      fitRef.current = null;
    };
  }, [serverId, tabId]);

  useEffect(() => {
    if (!isActive) return;
    const fit = fitRef.current;
    const term = termRef.current;
    if (!fit || !term) return;
    const frame = globalThis.requestAnimationFrame(() => {
      try {
        fit.fit();
        const ws = wsRef.current;
        if (ws && ws.readyState === globalThis.WebSocket.OPEN) {
          ws.send(JSON.stringify({ type: 'resize', cols: term.cols, rows: term.rows }));
        }
        term.focus();
      } catch {
        // Ignore fit when hidden.
      }
    });
    return () => globalThis.cancelAnimationFrame(frame);
  }, [isActive]);

  return (
    <div
      ref={hostRef}
      className="terminal-canvas"
      style={{ display: isActive ? 'block' : 'none' }}
    />
  );
}
