/**
 * Login page — handles both Sign In and Register modes.
 *
 * Uses AuthContext for auth operations so the rest of the app
 * automatically reacts to the authenticated state change.
 */
import React, { useEffect, useState } from 'react';
import { useAuth } from '../context/AuthContext';
import { authService } from '../services/api';

// ---------------------------------------------------------------------------
// Helper
// ---------------------------------------------------------------------------

function getErrorMessage(error: unknown): string {
  const detail = (error as { response?: { data?: { detail?: string } } })
    ?.response?.data?.detail;
  return detail ?? (error as Error)?.message ?? 'The request could not be completed.';
}

// ---------------------------------------------------------------------------
// Component
// ---------------------------------------------------------------------------

type Mode = 'login' | 'register';

export default function Login() {
  const { login, register } = useAuth();

  const [mode, setMode] = useState<Mode>('login');
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  // Registration is only offered when the server allows it (accounts are normally created by an administrator).
  const [canRegister, setCanRegister] = useState(false);

  useEffect(() => {
    authService
      .getConfig()
      .then((cfg) => setCanRegister(Boolean(cfg.self_registration)))
      .catch(() => setCanRegister(false));
  }, []);

  const handleSubmit = async (event: React.FormEvent) => {
    event.preventDefault();
    setBusy(true);
    setError('');

    try {
      if (mode === 'register') {
        await register(email, password);
      } else {
        await login(email, password);
      }
      // AuthContext sets the user — App.tsx will automatically redirect
    } catch (requestError) {
      setError(getErrorMessage(requestError));
    } finally {
      setBusy(false);
    }
  };

  const toggleMode = () => {
    setMode((current) => (current === 'login' ? 'register' : 'login'));
    setError('');
  };

  return (
    <main className="auth-screen">
      <form className="auth-panel" onSubmit={handleSubmit} noValidate>
        {/* Branding */}
        <div className="auth-mark" aria-hidden="true">IS</div>
        <p className="eyebrow">INSIDERSHIELD</p>
        <h1>
          {mode === 'login' ? 'Sign in to investigate' : 'Create an account'}
        </h1>
        <p className="auth-copy">
          Use your account to access risk analytics and session evidence.
        </p>

        {/* Email */}
        <label className="field-label" htmlFor="auth-email">
          Email
        </label>
        <input
          id="auth-email"
          type="email"
          autoComplete="email"
          required
          value={email}
          onChange={(e) => setEmail(e.target.value)}
        />

        {/* Password */}
        <label className="field-label" htmlFor="auth-password">
          Password
        </label>
        <input
          id="auth-password"
          type="password"
          autoComplete={mode === 'login' ? 'current-password' : 'new-password'}
          required
          minLength={8}
          value={password}
          onChange={(e) => setPassword(e.target.value)}
        />

        {/* Inline error */}
        {error && (
          <div className="inline-error" role="alert">
            {error}
          </div>
        )}

        {/* Submit */}
        <button
          className="primary-button auth-submit"
          type="submit"
          disabled={busy}
        >
          {busy
            ? 'Please wait…'
            : mode === 'login'
            ? 'Sign in'
            : 'Register and sign in'}
        </button>

        {/* Toggle mode (only when the server allows self-registration) */}
        {canRegister ? (
          <button className="text-button" type="button" onClick={toggleMode}>
            {mode === 'login'
              ? 'Need an account? Register'
              : 'Already registered? Sign in'}
          </button>
        ) : (
          <p className="auth-copy">Accounts are created by your administrator.</p>
        )}
      </form>
    </main>
  );
}
