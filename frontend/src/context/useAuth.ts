import { useContext } from 'react';
import AuthContext, { type AuthContextValue } from './auth-context';

/** Returns the current auth context value inside an AuthProvider tree. */
export function useAuth(): AuthContextValue {
  const context = useContext(AuthContext);
  if (!context) {
    throw new Error('useAuth() must be used within an <AuthProvider>');
  }
  return context;
}
