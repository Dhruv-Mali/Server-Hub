'use client';
import Link from 'next/link';
import { useState } from 'react';
import { apiFetch } from '../../src/api';
import { useAuth } from '../../src/usePermission';

export default function TwoFactorPage() {
  const { refreshAuth } = useAuth();
  const [code, setCode] = useState('');
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState('');

  async function submit(event: React.FormEvent) {
    event.preventDefault();
    const challenge = sessionStorage.getItem('serverhub_2fa_challenge');
    if (!challenge) {
      setError('Login challenge expired. Please sign in again.');
      return;
    }
    setError('');
    setSubmitting(true);
    try {
      await apiFetch('/auth/2fa/verify', {
        method: 'POST',
        body: JSON.stringify({ challenge, code: code.trim() }),
      });
      sessionStorage.removeItem('serverhub_2fa_challenge');
      await refreshAuth();
      window.location.assign('/servers');
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Verification failed');
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <div className="panel auth-card">
      <h1 style={{ marginTop: 0, marginBottom: '0.35rem' }}>Two-factor verification</h1>
      <p className="muted" style={{ marginTop: 0 }}>
        Enter your 6-digit authenticator code or a single-use recovery code.
      </p>
      <form className="auth-form" onSubmit={(e) => void submit(e)}>
        <label>
          Authenticator or recovery code
          <input
            required
            placeholder="123456"
            value={code}
            onChange={(e) => setCode(e.target.value)}
            autoComplete="one-time-code"
          />
        </label>
        {error && (
          <div className="error-state" role="alert" style={{ margin: 0 }}>
            {error}
          </div>
        )}
        <button type="submit" disabled={submitting}>
          {submitting ? 'Verifying...' : 'Verify & continue'}
        </button>
      </form>
      <p className="muted" style={{ marginBottom: 0, marginTop: '1rem', fontSize: '0.85rem' }}>
        <Link href="/login">← Return to Sign in</Link>
      </p>
    </div>
  );
}
