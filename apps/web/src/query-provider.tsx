'use client';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import type { ReactNode } from 'react';
import { useEffect, useState } from 'react';

export function QueryProvider({ children }: { children: ReactNode }) {
  const [client] = useState(
    () =>
      new QueryClient({
        defaultOptions: { queries: { staleTime: 15_000, retry: 1, refetchOnWindowFocus: false } },
      }),
  );

  useEffect(() => {
    const onExpired = () => {
      client.setQueryData(['auth-me'], null);
    };
    window.addEventListener('serverhub-session-expired', onExpired);
    return () => window.removeEventListener('serverhub-session-expired', onExpired);
  }, [client]);

  return <QueryClientProvider client={client}>{children}</QueryClientProvider>;
}
