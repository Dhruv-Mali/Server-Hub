/* global process */
export const API_BASE_URL = process.env.NEXT_PUBLIC_API_URL ?? 'http://localhost:3001';
export const WS_BASE_URL = API_BASE_URL.replace(/^http/i, 'ws');

export class ApiError extends Error {
  constructor(
    message: string,
    public readonly status: number,
    public readonly code?: string,
  ) {
    super(message);
  }
}

export interface AuthMeResponse {
  id: string;
  tenantId: string;
  email: string;
  displayName: string | null;
  tenantName: string | null;
  tenantSlug: string | null;
  tenantStatus: string;
  isPlatformAdmin: boolean;
  totpEnabled?: boolean;
  roles?: string[];
  permissions: string[];
}

const MUTATING_METHODS = new Set(['POST', 'PUT', 'PATCH', 'DELETE']);
const CSRF_EXEMPT_PATHS = new Set(['/auth/login', '/auth/2fa/verify', '/auth/refresh']);

function readCsrfCookie(): string | null {
  if (typeof document === 'undefined') return null;
  for (const part of document.cookie.split(';')) {
    const [k, ...rest] = part.trim().split('=');
    if (k === 'serverhub_csrf') {
      const value = rest.join('=').trim();
      return value ? decodeURIComponent(value) : null;
    }
  }
  return null;
}

async function ensureCsrfToken(): Promise<string | null> {
  const fromCookie = readCsrfCookie();
  if (fromCookie) return fromCookie;
  try {
    const res = await fetch(`${API_BASE_URL}/auth/csrf`, { credentials: 'include' });
    if (!res.ok) return null;
    const data = (await res.json()) as { csrfToken?: string };
    return data.csrfToken ?? readCsrfCookie();
  } catch {
    return null;
  }
}

let refreshInFlight: Promise<boolean> | null = null;

async function refreshSession(): Promise<boolean> {
  if (refreshInFlight) return refreshInFlight;
  refreshInFlight = (async () => {
    try {
      const res = await fetch(`${API_BASE_URL}/auth/refresh`, {
        method: 'POST',
        credentials: 'include',
      });
      return res.ok;
    } catch {
      return false;
    } finally {
      refreshInFlight = null;
    }
  })();
  return refreshInFlight;
}

export async function apiFetch<T>(path: string, init?: RequestInit): Promise<T> {
  const method = (init?.method ?? 'GET').toUpperCase();
  const urlPath = path.split('?')[0] ?? path;
  const headers: Record<string, string> = {
    ...(typeof init?.body === 'string' ? { 'Content-Type': 'application/json' } : {}),
    ...(init?.headers as Record<string, string> | undefined),
  };

  if (MUTATING_METHODS.has(method) && !CSRF_EXEMPT_PATHS.has(urlPath) && !headers['x-csrf-token']) {
    const csrf = await ensureCsrfToken();
    if (csrf) {
      headers['x-csrf-token'] = csrf;
    }
  }

  const executeFetch = () =>
    fetch(`${API_BASE_URL}${path}`, {
      ...init,
      method,
      credentials: 'include',
      headers,
    });

  let response: Response;
  try {
    response = await executeFetch();
    if (response.status === 401 && !urlPath.startsWith('/auth/')) {
      const refreshed = await refreshSession();
      if (refreshed) {
        response = await executeFetch();
      } else if (typeof window !== 'undefined') {
        window.dispatchEvent(new CustomEvent('serverhub-session-expired'));
      }
    }
  } catch {
    throw new ApiError(
      `Cannot reach ServerHub API at ${API_BASE_URL}. Confirm the backend API is running.`,
      0,
      'network_error',
    );
  }

  if (!response.ok) {
    const body = (await response.json().catch(() => ({ error: 'Request failed' }))) as {
      error?: string;
      message?: string;
      code?: string;
    };
    const msg =
      response.status === 401 &&
      (!body.error || body.error === 'Unauthorized') &&
      !urlPath.startsWith('/auth/')
        ? 'Session expired. Please sign in again.'
        : (body.message ?? body.error ?? 'Request failed');
    throw new ApiError(msg, response.status, body.code);
  }
  if (response.status === 204) return undefined as T;
  return response.json() as Promise<T>;
}

export async function fetchAuthMe(): Promise<AuthMeResponse | null> {
  try {
    let response = await fetch(`${API_BASE_URL}/auth/me`, { credentials: 'include' });
    if (response.status === 401 && (await refreshSession())) {
      response = await fetch(`${API_BASE_URL}/auth/me`, { credentials: 'include' });
    }
    if (!response.ok) return null;
    return (await response.json()) as AuthMeResponse;
  } catch {
    return null;
  }
}

export async function logoutSession(): Promise<void> {
  try {
    await apiFetch('/auth/logout', { method: 'POST', body: JSON.stringify({}) });
  } catch {
    // Best-effort cookie clear even if session already expired
  }
}
