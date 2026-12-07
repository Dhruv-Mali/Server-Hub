'use client';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import { useMemo } from 'react';
import { fetchAuthMe, type AuthMeResponse } from './api';

export function useAuth(): {
  loading: boolean;
  authenticated: boolean;
  user: AuthMeResponse | null;
  permissions: Set<string>;
  hasPermission: (permission: string) => boolean;
  refreshAuth: () => Promise<void>;
} {
  const queryClient = useQueryClient();
  const query = useQuery({
    queryKey: ['auth-me'],
    queryFn: fetchAuthMe,
    staleTime: 15_000,
    retry: false,
  });

  const permissions = useMemo(
    () => new Set<string>(query.data?.permissions ?? []),
    [query.data?.permissions],
  );

  return {
    loading: query.isLoading,
    authenticated: Boolean(query.data),
    user: query.data ?? null,
    permissions,
    hasPermission: (permission: string) => permissions.has(permission),
    refreshAuth: async () => {
      await queryClient.invalidateQueries({ queryKey: ['auth-me'] });
    },
  };
}

export function usePermission() {
  const { hasPermission } = useAuth();
  return hasPermission;
}
