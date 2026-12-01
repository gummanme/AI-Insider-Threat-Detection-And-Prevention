import { createContext } from 'react';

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

export interface AuthContextValue {
  user: AuthUser | null;
  isLoading: boolean;
  login: (email: string, password: string) => Promise<void>;
  register: (email: string, password: string) => Promise<void>;
  logout: () => void;
}

const AuthContext = createContext<AuthContextValue | null>(null);

export default AuthContext;
