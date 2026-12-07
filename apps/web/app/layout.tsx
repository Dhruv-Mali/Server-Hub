import type { ReactNode } from 'react';
import './globals.css';
import { QueryProvider } from '../src/query-provider';
import { AppShell } from '../components/app-shell';

export default function RootLayout({ children }: Readonly<{ children: ReactNode }>) {
  return (
    <html lang="en" suppressHydrationWarning>
      <body>
        <QueryProvider>
          <AppShell>{children}</AppShell>
        </QueryProvider>
      </body>
    </html>
  );
}
