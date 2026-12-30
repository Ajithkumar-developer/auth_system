import React, { createContext, useCallback, useContext, useEffect, useState } from "react";
import {
  authApi,
  clearStoredTokens,
  getStoredTokens,
  registerSessionExpiredHandler,
  setStoredTokens,
} from "../api";

const AuthContext = createContext(null);

export function AuthProvider({ children }) {
  const [user, setUser] = useState(null);
  const [loading, setLoading] = useState(true);
  const [sessionId, setSessionId] = useState(() => getStoredTokens()?.session_id || null);

  const clearAuth = useCallback(() => {
    clearStoredTokens();
    setUser(null);
    setSessionId(null);
  }, []);

  const loadUser = useCallback(async () => {
    const tokens = getStoredTokens();
    if (!tokens?.access_token) {
      setUser(null);
      setSessionId(null);
      setLoading(false);
      return null;
    }
    try {
      const me = await authApi.getMe();
      setUser(me);
      setSessionId(getStoredTokens()?.session_id || null);
      return me;
    } catch {
      clearAuth();
      return null;
    } finally {
      setLoading(false);
    }
  }, [clearAuth]);

  useEffect(() => {
    registerSessionExpiredHandler(clearAuth);
    loadUser();
  }, [clearAuth, loadUser]);

  const applyTokensAndLoadUser = useCallback(
    async (tokens) => {
      setStoredTokens(tokens);
      setSessionId(tokens.session_id || null);
      const me = await authApi.getMe();
      setUser(me);
      return me;
    },
    []
  );

  const login = useCallback(
    async (email, password) => {
      const tokens = await authApi.login({ email, password });
      return applyTokensAndLoadUser(tokens);
    },
    [applyTokensAndLoadUser]
  );

  const logout = useCallback(async () => {
    const tokens = getStoredTokens();
    try {
      if (tokens?.access_token) {
        await authApi.logout(tokens.refresh_token);
      }
    } catch {
      // Clear local session regardless of network failure
    } finally {
      clearAuth();
    }
  }, [clearAuth]);

  const logoutAll = useCallback(async () => {
    try {
      await authApi.logoutAll();
    } finally {
      clearAuth();
    }
  }, [clearAuth]);

  const isAdmin = Boolean(
    user?.roles?.some((role) => role === "ADMIN" || role === "SUPER_ADMIN")
  );
  const isSuperAdmin = Boolean(user?.roles?.includes("SUPER_ADMIN"));

  return (
    <AuthContext.Provider
      value={{
        user,
        sessionId,
        loading,
        isAdmin,
        isSuperAdmin,
        login,
        logout,
        logoutAll,
        refreshUser: loadUser,
        applyTokensAndLoadUser,
        clearAuth,
      }}
    >
      {children}
    </AuthContext.Provider>
  );
}

export function useAuth() {
  const ctx = useContext(AuthContext);
  if (!ctx) throw new Error("useAuth must be used inside <AuthProvider>");
  return ctx;
}
