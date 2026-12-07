'use client';
import { useQueryClient } from '@tanstack/react-query';
import Link from 'next/link';
import { useEffect, useState } from 'react';
import { WS_BASE_URL, apiFetch } from '../src/api';
import { usePermission } from '../src/usePermission';

type AlertToastItem = {
  id: string;
  eventType: string;
  severity: string;
  title: string;
  message: string;
  serverId: string | null;
};

export function AlertToastProvider() {
  const canRead = usePermission()('servers.read');
  const canManage = usePermission()('alerts.manage');
  const queryClient = useQueryClient();
  const [toasts, setToasts] = useState<AlertToastItem[]>([]);

  useEffect(() => {
    if (!canRead) return;
    let closed = false;
    let socket: globalThis.WebSocket | null = null;
    let reconnectTimer: ReturnType<typeof globalThis.setTimeout> | null = null;

    const connect = () => {
      if (closed) return;
      const ws = new globalThis.WebSocket(`${WS_BASE_URL}/ws/alerts`);
      socket = ws;

      ws.onmessage = (msg) => {
        try {
          const data = JSON.parse(String(msg.data)) as {
            type: string;
            alert?: {
              id: string;
              severity: string;
              title: string;
              message: string;
              server_id: string | null;
            };
          };
          if (!data.alert) return;
          void queryClient.invalidateQueries({ queryKey: ['alerts-list'] });

          if (data.type === 'alert_fired' || data.type === 'alert_escalated') {
            const toast: AlertToastItem = {
              id: data.alert.id,
              eventType: data.type,
              severity: data.alert.severity,
              title: data.alert.title,
              message: data.alert.message,
              serverId: data.alert.server_id,
            };
            setToasts((prev) => [toast, ...prev.filter((t) => t.id !== toast.id)].slice(0, 4));
            globalThis.setTimeout(() => {
              setToasts((prev) => prev.filter((t) => t.id !== toast.id));
            }, 10_000);
          } else if (data.type === 'alert_acknowledged' || data.type === 'alert_resolved') {
            const aid = data.alert.id;
            setToasts((prev) => prev.filter((t) => t.id !== aid));
          }
        } catch {
          // ignore malformed messages
        }
      };

      ws.onclose = () => {
        if (!closed) {
          reconnectTimer = globalThis.setTimeout(connect, 4000);
        }
      };
    };

    connect();
    return () => {
      closed = true;
      if (reconnectTimer) globalThis.clearTimeout(reconnectTimer);
      socket?.close();
    };
  }, [canRead, queryClient]);

  if (toasts.length === 0) return null;

  return (
    <div
      aria-live="polite"
      style={{
        position: 'fixed',
        right: '1rem',
        bottom: '1rem',
        zIndex: 60,
        display: 'grid',
        gap: '0.6rem',
        width: 'min(360px, 92vw)',
      }}
    >
      {toasts.map((t) => (
        <div
          key={`${t.id}-${t.eventType}`}
          className="panel"
          style={{
            padding: '0.8rem 0.95rem',
            borderLeft: '4px solid var(--danger)',
            boxShadow: '0 8px 24px rgba(0,0,0,0.2)',
          }}
        >
          <div style={{ display: 'flex', justifyContent: 'space-between', gap: '0.5rem' }}>
            <strong>
              [{t.severity}] {t.title}
            </strong>
            <button
              type="button"
              className="secondary"
              style={{ padding: '0.15rem 0.45rem' }}
              onClick={() => setToasts((prev) => prev.filter((x) => x.id !== t.id))}
            >
              ×
            </button>
          </div>
          <p style={{ margin: '0.3rem 0 0.55rem', fontSize: '0.84rem', color: 'var(--muted)' }}>
            {t.message}
          </p>
          <div className="actions" style={{ gap: '0.4rem' }}>
            {canManage && (
              <button
                type="button"
                className="secondary"
                onClick={() =>
                  void apiFetch(`/alerts/${t.id}/acknowledge`, {
                    method: 'POST',
                    body: JSON.stringify({ note: 'Acknowledged from live toast' }),
                  }).then(() => {
                    setToasts((prev) => prev.filter((x) => x.id !== t.id));
                    void queryClient.invalidateQueries({ queryKey: ['alerts-list'] });
                  })
                }
              >
                Acknowledge
              </button>
            )}
            <Link
              href="/alerts"
              className="secondary"
              style={{
                padding: '0.4rem 0.7rem',
                borderRadius: 6,
                textDecoration: 'none',
                fontSize: '0.85rem',
              }}
            >
              Open Alerts
            </Link>
          </div>
        </div>
      ))}
    </div>
  );
}
