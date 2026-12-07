'use client';
import Link from 'next/link';
import { useState } from 'react';
import { apiFetch } from '../../src/api';
import { useAuth } from '../../src/usePermission';

export default function LoginPage() {
  const { refreshAuth } = useAuth();
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [tenantSlug, setTenantSlug] = useState('');
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState('');

  async function submit(event: React.FormEvent) {
    event.preventDefault();
    setError('');
    setSubmitting(true);
    try {
      const data = await apiFetch<{
        requiresTwoFactor?: boolean;
        challenge?: string;
      }>('/auth/login', {
        method: 'POST',
        body: JSON.stringify({
          email: email.trim(),
          password,
          ...(tenantSlug.trim() ? { tenantSlug: tenantSlug.trim() } : {}),
        }),
      });
      if (data.requiresTwoFactor && data.challenge) {
        sessionStorage.setItem('serverhub_2fa_challenge', data.challenge);
        window.location.assign('/2fa');
        return;
      }
      await refreshAuth();
      window.location.assign('/servers');
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Login failed');
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <div className="panel auth-card">
      <h1 style={{ marginTop: 0, marginBottom: '0.35rem' }}>Sign in to ServerHub</h1>
      <p className="muted" style={{ marginTop: 0 }}>
        Access your tenant control plane using HTTP-only session cookies.
      </p>
      <form className="auth-form" onSubmit={(e) => void submit(e)}>
        <label>
          Tenant Slug (optional)
          <input
            type="text"
            placeholder="default"
            value={tenantSlug}
            onChange={(e) => setTenantSlug(e.target.value)}
            autoComplete="organization"
          />
        </label>
        <label>
          Email
          <input
            required
            type="email"
            placeholder="admin@serverhub.local"
            value={email}
            onChange={(e) => setEmail(e.target.value)}
            autoComplete="username"
          />
        </label>
        <label>
          Password
          <input
            required
            type="password"
            value={password}
            onChange={(e) => setPassword(e.target.value)}
            autoComplete="current-password"
          />
        </label>
        {error && (
          <div className="error-state" role="alert" style={{ margin: 0 }}>
            {error}
          </div>
        )}
        <button type="submit" disabled={submitting}>
          {submitting ? 'Signing in...' : 'Sign in'}
        </button>
      </form>
      <p className="muted" style={{ marginBottom: 0, marginTop: '1rem', fontSize: '0.85rem' }}>
        <Link href="/">← Back to overview</Link>
      </p>
    </div>
  );
}
