import React from "react";
import { useAuth } from "../context/AuthContext";
import { ShieldIcon } from "./Feedback";

export function AuthShell({ title, subtitle, children, footer }) {
  return (
    <div className="auth-shell">
      <div className="auth-brand">
        <div className="brand-mark">
          <ShieldIcon size={20} />
        </div>
        <span>FastAPI Auth</span>
      </div>
      <div className="auth-card">
        <h1>{title}</h1>
        {subtitle && <p className="auth-subtitle">{subtitle}</p>}
        {children}
      </div>
      {footer && <div className="auth-footer">{footer}</div>}
    </div>
  );
}

export function AppShell({ path, navigate, children }) {
  const { user, isAdmin, logout } = useAuth();

  const handleLogout = async () => {
    await logout();
    navigate("/login");
  };

  return (
    <div className="app-shell">
      <header className="topbar">
        <div className="topbar-inner">
          <div className="topbar-left">
            <div className="auth-brand" style={{ marginBottom: 0 }}>
              <div className="brand-mark" style={{ width: 30, height: 30 }}>
                <ShieldIcon size={17} />
              </div>
              <span>FastAPI Auth</span>
            </div>
            <nav className="nav-links">
              <button
                type="button"
                className={`nav-link ${path === "/dashboard" ? "active" : ""}`}
                onClick={() => navigate("/dashboard")}
              >
                Dashboard
              </button>
              {isAdmin && (
                <button
                  type="button"
                  className={`nav-link ${path === "/admin" ? "active" : ""}`}
                  onClick={() => navigate("/admin")}
                >
                  Admin
                </button>
              )}
            </nav>
          </div>
          <div className="topbar-right">
            <span className="muted" style={{ fontSize: "0.86rem" }}>
              {user?.email}
            </span>
            {(user?.roles || []).map((r) => (
              <span
                key={r}
                className={`badge ${r === "SUPER_ADMIN" ? "badge-danger" : r === "ADMIN" ? "badge-primary" : "badge-neutral"}`}
              >
                {r}
              </span>
            ))}
            <button type="button" className="btn btn-secondary btn-sm" onClick={handleLogout}>
              Sign out
            </button>
          </div>
        </div>
      </header>
      <main className="container">{children}</main>
    </div>
  );
}
