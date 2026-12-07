'use client';
import Link from 'next/link';
import { useState } from 'react';
import { apiFetch } from '../../src/api';
import { useAuth } from '../../src/usePermission';

export default function ChangePasswordPage() {
  const { refreshAuth } = useAuth();
  const [currentPassword, setCurrentPassword] = useState('');
  const [newPassword, setNewPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [submitting, setSubmitting] = useState(false);
  const [notice, setNotice] = useState('');
  const [error, setError] = useState('');

  async function submit(event: React.FormEvent) {
    event.preventDefault();
    setNotice('');
    setError('');
    if (newPassword !== confirmPassword) {
      setError('New password and confirmation do not match.');
      return;
    }
    setSubmitting(true);
    try {
      await apiFetch('/auth/password/change', {
        method: 'POST',
        body: JSON.stringify({ currentPassword, newPassword }),
      });
      setCurrentPassword('');
      setNewPassword('');
      setConfirmPassword('');
      setNotice('Password updated. Active sessions were rotated; sign in with your new password.');
      await refreshAuth();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to change password');
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <section style={{ maxWidth: 480 }}>
      <div className="page-heading" style={{ marginBottom: '1rem' }}>
        <div>
          <h1>Change Password</h1>
          <p>Minimum 12 characters. Changing your password invalidates older refresh sessions.</p>
        </div>
      </div>

      <div className="panel">
        <form className="auth-form" style={{ marginTop: 0 }} onSubmit={(e) => void submit(e)}>
          <label>
            Current password
            <input
              type="password"
              required
              value={currentPassword}
              onChange={(e) => setCurrentPassword(e.target.value)}
              autoComplete="current-password"
            />
          </label>
          <label>
            New password
            <input
              type="password"
              minLength={12}
              required
              value={newPassword}
              onChange={(e) => setNewPassword(e.target.value)}
              autoComplete="new-password"
            />
          </label>
          <label>
            Confirm new password
            <input
              type="password"
              minLength={12}
              required
              value={confirmPassword}
              onChange={(e) => setConfirmPassword(e.target.value)}
              autoComplete="new-password"
            />
          </label>
          {error && (
            <div className="error-state" role="alert" style={{ margin: 0 }}>
              {error}
            </div>
          )}
          {notice && (
            <div className="success-state" style={{ margin: 0 }}>
              {notice} <Link href="/login">Sign in →</Link>
            </div>
          )}
          <button type="submit" disabled={submitting}>
            {submitting ? 'Updating password...' : 'Change password'}
          </button>
        </form>
      </div>
    </section>
  );
}
