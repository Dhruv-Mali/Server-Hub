'use client';
import { useEffect, useRef, useState } from 'react';
import { WS_BASE_URL } from './api';
import type { LiveAgentSample } from './format';

export type WsConnectionState = 'connecting' | 'connected' | 'reconnecting' | 'disconnected';

export type MetricsWsEvent =
  | {
      type: 'metrics';
      source?: 'agent' | 'ssh';
      serverId: string;
      tenantId: string;
      status: 'unknown' | 'online' | 'offline' | 'maintenance';
      agentVersion?: string;
      collectedAt: string;
      sample: LiveAgentSample;
    }
  | {
      type: 'server_offline';
      serverId: string;
      status: 'offline';
      missedIntervals?: number;
      timestamp: string;
    }
  | {
      type: 'server_online';
      serverId: string;
      status: 'online';
      timestamp: string;
    }
  | {
      type: 'subscribed' | 'unsubscribed';
      serverId: string;
    }
  | {
      type: 'error';
      code?: string;
      message?: string;
      serverId?: string;
    };

export function useMetricsWebSocket({
  serverId,
  enabled,
  onEvent,
}: {
  serverId: string | undefined;
  enabled: boolean;
  onEvent: (event: MetricsWsEvent) => void;
}) {
  const [state, setState] = useState<WsConnectionState>('disconnected');
  const [reconnectAttempt, setReconnectAttempt] = useState(0);
  const [lastError, setLastError] = useState<string | null>(null);
  const onEventRef = useRef(onEvent);
  onEventRef.current = onEvent;

  useEffect(() => {
    if (!enabled || !serverId || typeof globalThis.WebSocket === 'undefined') {
      setState('disconnected');
      return;
    }

    let disposed = false;
    let activeSocket: globalThis.WebSocket | null = null;
    let reconnectTimer: ReturnType<typeof globalThis.setTimeout> | null = null;
    let attempt = 0;

    function connect() {
      if (disposed) return;
      setState(attempt === 0 ? 'connecting' : 'reconnecting');

      const ws = new globalThis.WebSocket(`${WS_BASE_URL}/ws/metrics`);
      activeSocket = ws;

      ws.onopen = () => {
        if (disposed) {
          ws.close();
          return;
        }
        attempt = 0;
        setReconnectAttempt(0);
        setLastError(null);
        setState('connected');
        ws.send(JSON.stringify({ action: 'subscribe', serverId }));
      };

      ws.onmessage = (msgEvent) => {
        try {
          const parsed = JSON.parse(String(msgEvent.data)) as MetricsWsEvent;
          if (parsed.type === 'error') {
            setLastError(parsed.message ?? 'WebSocket subscription error');
          }
          onEventRef.current(parsed);
        } catch {
          // Ignore malformed JSON frames.
        }
      };

      ws.onerror = () => {
        if (!disposed) {
          setLastError('WebSocket connection error');
        }
      };

      ws.onclose = () => {
        activeSocket = null;
        if (disposed) {
          setState('disconnected');
          return;
        }
        attempt += 1;
        setReconnectAttempt(attempt);
        setState('reconnecting');
        const delayMs = Math.min(30_000, 1000 * 2 ** Math.min(attempt - 1, 5));
        reconnectTimer = globalThis.setTimeout(connect, delayMs);
      };
    }

    connect();

    return () => {
      disposed = true;
      if (reconnectTimer !== null) {
        globalThis.clearTimeout(reconnectTimer);
      }
      if (activeSocket) {
        activeSocket.close();
      }
      setState('disconnected');
    };
  }, [enabled, serverId]);

  return { state, reconnectAttempt, lastError };
}
