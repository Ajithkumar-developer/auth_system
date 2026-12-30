const API_BASE = (
  import.meta.env.VITE_API_BASE_URL || "http://localhost:8000/api/v1"
).replace(/\/+$/, "");

const STORAGE_KEY = "auth_system_tokens";

export class ApiError extends Error {
  constructor(message, { status = 500, errorCode = "error", details = {} } = {}) {
    super(message);
    this.name = "ApiError";
    this.status = status;
    this.errorCode = errorCode;
    this.details = details;
  }
}

export function getStoredTokens() {
  try {
    const raw = localStorage.getItem(STORAGE_KEY);
    return raw ? JSON.parse(raw) : null;
  } catch {
    return null;
  }
}

export function setStoredTokens(tokens) {
  if (!tokens) {
    localStorage.removeItem(STORAGE_KEY);
    return;
  }
  localStorage.setItem(
    STORAGE_KEY,
    JSON.stringify({
      access_token: tokens.access_token,
      refresh_token: tokens.refresh_token,
      session_id: tokens.session_id || null,
      expires_in: tokens.expires_in || null,
    })
  );
}

export function clearStoredTokens() {
  localStorage.removeItem(STORAGE_KEY);
}

// Single-flight mutex so concurrent 401 responses never trigger parallel refreshes
// (which would otherwise trip backend refresh-token reuse detection!).
let activeRefreshPromise = null;
let onSessionExpiredCallback = null;

export function registerSessionExpiredHandler(cb) {
  onSessionExpiredCallback = cb;
}

async function parseErrorResponse(resp) {
  try {
    const body = await resp.json();
    let msg = body.message || "Request failed.";
    if (body.details?.errors?.length) {
      msg = body.details.errors.map((e) => e.message).join(" ");
    }
    return new ApiError(msg, {
      status: resp.status,
      errorCode: body.error_code || "error",
      details: body.details || {},
    });
  } catch {
    return new ApiError(`Request failed (${resp.status})`, { status: resp.status });
  }
}

export async function refreshAccessToken() {
  if (activeRefreshPromise) {
    return activeRefreshPromise;
  }
  const current = getStoredTokens();
  if (!current?.refresh_token) {
    return null;
  }

  activeRefreshPromise = (async () => {
    try {
      const resp = await fetch(`${API_BASE}/auth/refresh`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ refresh_token: current.refresh_token }),
      });
      if (!resp.ok) {
        clearStoredTokens();
        if (onSessionExpiredCallback) onSessionExpiredCallback();
        return null;
      }
      const next = await resp.json();
      setStoredTokens(next);
      return next;
    } catch {
      return null;
    } finally {
      activeRefreshPromise = null;
    }
  })();

  return activeRefreshPromise;
}

export async function apiRequest(path, { method = "GET", body, auth = false, retry = true } = {}) {
  const headers = {};
  if (body !== undefined) {
    headers["Content-Type"] = "application/json";
  }

  if (auth) {
    const tokens = getStoredTokens();
    if (tokens?.access_token) {
      headers.Authorization = `Bearer ${tokens.access_token}`;
    }
  }

  let resp;
  try {
    resp = await fetch(`${API_BASE}${path}`, {
      method,
      headers,
      body: body !== undefined ? JSON.stringify(body) : undefined,
    });
  } catch {
    throw new ApiError(
      "Cannot reach the authentication API. Make sure FastAPI is running on http://localhost:8000.",
      { status: 0, errorCode: "network_error" }
    );
  }

  if (resp.status === 401 && auth && retry && getStoredTokens()?.refresh_token) {
    const refreshed = await refreshAccessToken();
    if (refreshed?.access_token) {
      return apiRequest(path, { method, body, auth, retry: false });
    }
  }

  if (!resp.ok) {
    throw await parseErrorResponse(resp);
  }

  if (resp.status === 204) return null;
  return resp.json();
}

export function buildOAuthLoginUrl(provider) {
  const redirectUri = `${window.location.origin}/oauth/callback`;
  const params = new URLSearchParams({
    redirect_uri: redirectUri,
    redirect: "true",
  });
  return `${API_BASE}/auth/oauth/${encodeURIComponent(provider)}/login?${params.toString()}`;
}

export const authApi = {
  register: (payload) => apiRequest("/auth/register", { method: "POST", body: payload }),
  login: (payload) => apiRequest("/auth/login", { method: "POST", body: payload }),
  logout: (refresh_token) =>
    apiRequest("/auth/logout", { method: "POST", body: { refresh_token }, auth: true, retry: false }),
  logoutAll: () => apiRequest("/auth/logout-all", { method: "POST", auth: true }),
  verifyEmail: (token) => apiRequest("/auth/verify-email", { method: "POST", body: { token } }),
  resendVerification: (email) =>
    apiRequest("/auth/resend-verification", { method: "POST", body: { email } }),
  forgotPassword: (email) =>
    apiRequest("/auth/forgot-password", { method: "POST", body: { email } }),
  resetPassword: (payload) =>
    apiRequest("/auth/reset-password", { method: "POST", body: payload }),
  reactivateRequest: (email) =>
    apiRequest("/auth/reactivate/request", { method: "POST", body: { email } }),
  reactivateConfirm: (token) =>
    apiRequest("/auth/reactivate/confirm", { method: "POST", body: { token } }),

  // OAuth 2.0 / OIDC
  listOAuthAccounts: () => apiRequest("/auth/oauth/accounts", { auth: true }),
  startOAuthLink: (provider) => {
    const redirectUri = `${window.location.origin}/oauth/callback`;
    return apiRequest(
      `/auth/oauth/${encodeURIComponent(provider)}/link?redirect_uri=${encodeURIComponent(redirectUri)}`,
      { method: "POST", auth: true }
    );
  },
  completeOAuthLinkCallback: (provider, code, state) => {
    const params = new URLSearchParams({ code, state, redirect: "false" });
    return apiRequest(`/auth/oauth/${encodeURIComponent(provider)}/callback?${params.toString()}`);
  },
  unlinkOAuth: (provider) =>
    apiRequest(`/auth/oauth/${encodeURIComponent(provider)}/unlink`, {
      method: "DELETE",
      auth: true,
    }),

  // User
  getMe: () => apiRequest("/users/me", { auth: true }),
  updateMe: (payload) => apiRequest("/users/me", { method: "PUT", body: payload, auth: true }),
  changePassword: (payload) =>
    apiRequest("/users/change-password", { method: "POST", body: payload, auth: true }),
  setPassword: (payload) =>
    apiRequest("/users/set-password", { method: "POST", body: payload, auth: true }),
  deleteMe: (payload) => apiRequest("/users/me", { method: "DELETE", body: payload, auth: true }),
  listSessions: () => apiRequest("/users/me/sessions", { auth: true }),
  revokeSession: (sessionId) =>
    apiRequest(`/users/me/sessions/${encodeURIComponent(sessionId)}`, {
      method: "DELETE",
      auth: true,
    }),

  // Admin
  adminListUsers: (params = {}) => {
    const qs = new URLSearchParams();
    Object.entries(params).forEach(([k, v]) => {
      if (v !== undefined && v !== null && v !== "") qs.set(k, String(v));
    });
    const suffix = qs.toString() ? `?${qs.toString()}` : "";
    return apiRequest(`/admin/users${suffix}`, { auth: true });
  },
  adminUpdateUser: (userId, payload) =>
    apiRequest(`/admin/users/${encodeURIComponent(userId)}`, {
      method: "PATCH",
      body: payload,
      auth: true,
    }),
  adminUpdateRole: (userId, roles) =>
    apiRequest(`/admin/users/${encodeURIComponent(userId)}/role`, {
      method: "PATCH",
      body: { roles },
      auth: true,
    }),
  adminDeleteUser: (userId, permanent = false) =>
    apiRequest(`/admin/users/${encodeURIComponent(userId)}?permanent=${permanent}`, {
      method: "DELETE",
      auth: true,
    }),
  adminAuditLogs: (params = {}) => {
    const qs = new URLSearchParams();
    Object.entries(params).forEach(([k, v]) => {
      if (v !== undefined && v !== null && v !== "") qs.set(k, String(v));
    });
    const suffix = qs.toString() ? `?${qs.toString()}` : "";
    return apiRequest(`/admin/audit-logs${suffix}`, { auth: true });
  },
};

export { API_BASE };
