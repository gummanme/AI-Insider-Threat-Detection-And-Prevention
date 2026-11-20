/**
 * AuthContext — Global authentication state for the application.
 *
 * Provides:
 *   - `user`        : The currently authenticated user profile (or null)
 *   - `isLoading`   : True while the initial session check is in progress
 *   - `login()`     : Authenticate with email + password, store tokens
 *   - `register()`  : Register a new account then auto-login
 *   - `logout()`    : Clear tokens and reset auth state
 *
 * Usage:
 *   Wrap your app root with <AuthProvider> and consume with useAuth().
 */
import React, {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useState,
} from 'react';
import { authService } from '../services/api';

// ---------------------------------------------------------------------------
// Types
// ---------------------------------------------------------------------------

export interface AuthUser {
  id: string;
  email: string;
  is_active: boolean;
  role?: {
    id: string;
    name: string;
    description?: string;
  } | null;
}

interface AuthContextValue {
  user: AuthUser | null;
  isLoading: boolean;
  login: (email: string, password: string) => Promise<void>;
  register: (email: string, password: string) => Promise<void>;
  logout: () => void;
}

// ---------------------------------------------------------------------------
// Context
// ---------------------------------------------------------------------------

const AuthContext = createContext<AuthContextValue | null>(null);

// ---------------------------------------------------------------------------
// Provider
// ---------------------------------------------------------------------------

export function AuthProvider({ children }: { children: React.ReactNode }) {
  const [user, setUser] = useState<AuthUser | null>(null);
  const [isLoading, setIsLoading] = useState<boolean>(
    // Only run the session check if a token already exists in storage
    Boolean(localStorage.getItem('access_token'))
  );

  // On mount: validate existing session by fetching /auth/me
  useEffect(() => {
    if (!localStorage.getItem('access_token')) {
      setIsLoading(false);
      return;
    }

    authService
      .getCurrentUser()
      .then((profile: AuthUser) => setUser(profile))
      .catch(() => {
        // Token is invalid or expired — clear storage
        authService.clearSession();
        setUser(null);
      })
      .finally(() => setIsLoading(false));
  }, []);

  // Listen for the session-expired event dispatched by the API interceptor
  useEffect(() => {
    const handleExpired = () => {
      authService.clearSession();
      setUser(null);
    };
    window.addEventListener('insidershield:session-expired', handleExpired);
    return () =>
      window.removeEventListener('insidershield:session-expired', handleExpired);
  }, []);

  const login = useCallback(async (email: string, password: string) => {
    const tokens = await authService.login(email, password);
    localStorage.setItem('access_token', tokens.access_token);
    localStorage.setItem('refresh_token', tokens.refresh_token);
    // Fetch the full user profile after storing tokens
    const profile: AuthUser = await authService.getCurrentUser();
    setUser(profile);
  }, []);

  const register = useCallback(async (email: string, password: string) => {
    // Register the account then immediately log in
    await authService.register(email, password);
    await login(email, password);
  }, [login]);

  const logout = useCallback(() => {
    authService.clearSession();
    setUser(null);
  }, []);

  return (
    <AuthContext.Provider value={{ user, isLoading, login, register, logout }}>
      {children}
    </AuthContext.Provider>
  );
}

// ---------------------------------------------------------------------------
// Hook
// ---------------------------------------------------------------------------

/**
 * Returns the current auth context value.
 * Must be used inside an <AuthProvider> tree.
 */
export function useAuth(): AuthContextValue {
  const ctx = useContext(AuthContext);
  if (!ctx) {
    throw new Error('useAuth() must be used within an <AuthProvider>');
  }
  return ctx;
}

export default AuthContext;
