import React, { createContext, useContext, useState, useEffect } from 'react';
import { User, IndustryType } from '../types';
import { loginUser, registerUser, getProfile, logoutUser } from '../services/auth';

interface AuthContextType {
  user: User | null;
  token: string | null;
  isAuthenticated: boolean;
  loading: boolean;
  error: string | null;
  login: (email: string, password: string) => Promise<void>;
  register: (name: string, email: string, password: string, industry: IndustryType) => Promise<void>;
  logout: () => void;
  clearError: () => void;
}

const AuthContext = createContext<AuthContextType | undefined>(undefined);

const TOKEN_KEY = 'threatview_token';

export const AuthProvider: React.FC<{ children: React.ReactNode }> = ({ children }) => {
  const [user, setUser] = useState<User | null>(null);
  const [token, setToken] = useState<string | null>(localStorage.getItem(TOKEN_KEY));
  const [loading, setLoading] = useState<boolean>(true);
  const [error, setError] = useState<string | null>(null);

  // Initialize and verify authentication on app boot
  useEffect(() => {
    const initAuth = async () => {
      const storedToken = localStorage.getItem(TOKEN_KEY);
      if (storedToken) {
        try {
          const profile = await getProfile();
          setUser(profile);
          setToken(storedToken);
        } catch (err) {
          // Token expired or invalid
          localStorage.removeItem(TOKEN_KEY);
          setToken(null);
          setUser(null);
        }
      }
      setLoading(false);
    };

    initAuth();
  }, []);

  const login = async (email: string, password: string) => {
    setError(null);
    try {
      const data = await loginUser({ email, password });
      localStorage.setItem(TOKEN_KEY, data.access_token);
      setToken(data.access_token);
      setUser(data.user);
    } catch (err: any) {
      const msg = err.response?.data?.detail || 'Login failed. Please check your credentials.';
      setError(msg);
      throw new Error(msg);
    }
  };

  const register = async (name: string, email: string, password: string, industry: IndustryType) => {
    setError(null);
    try {
      const data = await registerUser({ name, email, password, industry });
      localStorage.setItem(TOKEN_KEY, data.access_token);
      setToken(data.access_token);
      setUser(data.user);
    } catch (err: any) {
      const msg = err.response?.data?.detail || 'Registration failed. Please verify form input.';
      setError(msg);
      throw new Error(msg);
    }
  };

  const logout = () => {
    const activeToken = localStorage.getItem(TOKEN_KEY);
    if (activeToken) {
      // Revoke JWT server-side via jti blacklist before clearing client state
      logoutUser().catch(() => {
        // Token may already be expired/revoked; still clear local session
      }).finally(() => {
        localStorage.removeItem(TOKEN_KEY);
      });
    } else {
      localStorage.removeItem(TOKEN_KEY);
    }
    setToken(null);
    setUser(null);
    setError(null);
  };

  const clearError = () => setError(null);

  return (
    <AuthContext.Provider
      value={{
        user,
        token,
        isAuthenticated: !!user && !!token,
        loading,
        error,
        login,
        register,
        logout,
        clearError,
      }}
    >
      {children}
    </AuthContext.Provider>
  );
};

export const useAuth = () => {
  const context = useContext(AuthContext);
  if (!context) {
    throw new Error('useAuth must be used within an AuthProvider');
  }
  return context;
};
