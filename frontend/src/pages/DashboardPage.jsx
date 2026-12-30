import React, { useCallback, useEffect, useState } from "react";
import { authApi } from "../api";
import { Alert, PasswordInput, PasswordStrengthMeter, ProviderIcon } from "../components/Feedback";
import { AppShell } from "../components/Layout";
import { useAuth } from "../context/AuthContext";

const PROVIDERS = [
  { id: "google", label: "Google" },
  { id: "github", label: "GitHub" },
  { id: "microsoft", label: "Microsoft" },
];

function formatDate(iso) {
  if (!iso) return "—";
  try {
    return new Date(iso).toLocaleString();
  } catch {
    return iso;
  }
}

export default function DashboardPage({ navigate }) {
  const { user, refreshUser, logoutAll, clearAuth } = useAuth();
  const [name, setName] = useState(user?.name || "");
  const [profileMsg, setProfileMsg] = useState(null);
  const [profileErr, setProfileErr] = useState(null);

  const [currentPassword, setCurrentPassword] = useState("");
  const [newPassword, setNewPassword] = useState("");
  const [pwMsg, setPwMsg] = useState(null);
  const [pwErr, setPwErr] = useState(null);

  const [oauthAccounts, setOauthAccounts] = useState([]);
  const [oauthMsg, setOauthMsg] = useState(null);
  const [oauthErr, setOauthErr] = useState(null);

  const [sessions, setSessions] = useState([]);
  const [sessMsg, setSessMsg] = useState(null);
  const [sessErr, setSessErr] = useState(null);

  const [deactivateErr, setDeactivateErr] = useState(null);

  useEffect(() => {
    setName(user?.name || "");
  }, [user?.name]);

  useEffect(() => {
    const linked = new URLSearchParams(window.location.search).get("linked");
    if (linked) {
      setOauthMsg(`Successfully linked your ${linked} account.`);
      window.history.replaceState(null, "", window.location.pathname);
    }
  }, []);

  const loadData = useCallback(async () => {
    try {
      const [accounts, activeSessions] = await Promise.all([
        authApi.listOAuthAccounts(),
        authApi.listSessions(),
      ]);
      setOauthAccounts(accounts);
      setSessions(activeSessions);
    } catch (err) {
      setSessErr(err.message);
    }
  }, []);

  useEffect(() => {
    loadData();
  }, [loadData]);

  const handleUpdateProfile = async (e) => {
    e.preventDefault();
    setProfileMsg(null);
    setProfileErr(null);
    try {
      await authApi.updateMe({ name: name.trim() });
      await refreshUser();
      setProfileMsg("Profile updated.");
    } catch (err) {
      setProfileErr(err.message);
    }
  };

  const handleChangePassword = async (e) => {
    e.preventDefault();
    setPwMsg(null);
    setPwErr(null);
    try {
      const res = await authApi.changePassword({
        current_password: currentPassword,
        new_password: newPassword,
      });
      setPwMsg(`${res.message} Please sign in again.`);
      setCurrentPassword("");
      setNewPassword("");
      setTimeout(() => {
        clearAuth();
        navigate("/login");
      }, 1500);
    } catch (err) {
      setPwErr(err.message);
    }
  };

  const handleSetPassword = async (e) => {
    e.preventDefault();
    setPwMsg(null);
    setPwErr(null);
    try {
      const res = await authApi.setPassword({ new_password: newPassword });
      setPwMsg(res.message);
      setNewPassword("");
      await refreshUser();
    } catch (err) {
      setPwErr(err.message);
    }
  };

  const handleLinkOAuth = async (provider) => {
    setOauthErr(null);
    setOauthMsg(null);
    try {
      const res = await authApi.startOAuthLink(provider);
      window.location.href = res.authorization_url;
    } catch (err) {
      setOauthErr(err.message);
    }
  };

  const handleUnlinkOAuth = async (provider) => {
    if (!window.confirm(`Unlink your ${provider} account?`)) return;
    setOauthErr(null);
    setOauthMsg(null);
    try {
      const res = await authApi.unlinkOAuth(provider);
      setOauthMsg(res.message);
      loadData();
    } catch (err) {
      setOauthErr(err.message);
    }
  };

  const handleRevokeSession = async (sessionId, isCurrent) => {
    setSessErr(null);
    setSessMsg(null);
    try {
      await authApi.revokeSession(sessionId);
      if (isCurrent) {
        clearAuth();
        navigate("/login");
        return;
      }
      setSessMsg("Session revoked.");
      loadData();
    } catch (err) {
      setSessErr(err.message);
    }
  };

  const handleLogoutAll = async () => {
    if (!window.confirm("Sign out from all devices?")) return;
    await logoutAll();
    navigate("/login");
  };

  const handleDeactivate = async () => {
    if (
      !window.confirm(
        "Deactivate your account? All sessions will be revoked. You can reactivate later via email."
      )
    ) {
      return;
    }
    setDeactivateErr(null);
    try {
      await authApi.deleteMe({ permanent: false });
      clearAuth();
      navigate("/login");
    } catch (err) {
      setDeactivateErr(err.message);
    }
  };

  const linkedByProvider = Object.fromEntries(oauthAccounts.map((a) => [a.provider, a]));

  return (
    <AppShell path="/dashboard" navigate={navigate}>
      <div className="page-header">
        <div>
          <h1>Account Dashboard</h1>
          <p>Manage your profile, linked OAuth providers, password, and active device sessions.</p>
        </div>
        <button type="button" className="btn btn-secondary btn-sm" onClick={loadData}>
          Refresh data
        </button>
      </div>

      <div className="kv-grid">
        <div className="kv-box">
          <div className="kv-label">Email status</div>
          <div className="kv-value">
            <span className={`badge ${user?.is_verified ? "badge-success" : "badge-warning"}`}>
              {user?.is_verified ? "Verified" : "Unverified"}
            </span>
          </div>
        </div>
        <div className="kv-box">
          <div className="kv-label">Roles</div>
          <div className="kv-value row" style={{ gap: "0.35rem" }}>
            {(user?.roles || []).map((r) => (
              <span key={r} className="badge badge-primary">
                {r}
              </span>
            ))}
          </div>
        </div>
        <div className="kv-box">
          <div className="kv-label">Last sign-in</div>
          <div className="kv-value" style={{ fontSize: "0.85rem" }}>
            {formatDate(user?.last_login_at)}
          </div>
        </div>
        <div className="kv-box">
          <div className="kv-label">Active sessions</div>
          <div className="kv-value">{sessions.length}</div>
        </div>
      </div>

      <div className="grid-2">
        {/* Profile */}
        <section className="panel">
          <h2>Profile</h2>
          <p className="panel-desc">Update your display name. Email addresses are verified and immutable.</p>
          <Alert type="success">{profileMsg}</Alert>
          <Alert type="error">{profileErr}</Alert>
          <form onSubmit={handleUpdateProfile}>
            <div className="field">
              <label htmlFor="dash-name">Full name</label>
              <input
                id="dash-name"
                className="input"
                value={name}
                onChange={(e) => setName(e.target.value)}
                minLength={2}
                maxLength={120}
                required
              />
            </div>
            <div className="field">
              <label>Email</label>
              <input className="input" value={user?.email || ""} disabled />
            </div>
            <button type="submit" className="btn btn-primary btn-sm">
              Save profile
            </button>
          </form>
        </section>

        {/* Set or Change Password */}
        <section className="panel">
          {user?.has_password === false ? (
            <>
              <h2>Set a password</h2>
              <p className="panel-desc">
                Your account uses OAuth sign-in only. Add a password so you can also sign in with email and password.
              </p>
              <Alert type="success">{pwMsg}</Alert>
              <Alert type="error">{pwErr}</Alert>
              <form onSubmit={handleSetPassword}>
                <PasswordInput
                  id="sp-new"
                  label="New password"
                  value={newPassword}
                  onChange={(e) => setNewPassword(e.target.value)}
                  autoComplete="new-password"
                />
                <PasswordStrengthMeter password={newPassword} />
                <div style={{ marginTop: "1rem" }}>
                  <button type="submit" className="btn btn-primary btn-sm">
                    Set password
                  </button>
                </div>
              </form>
            </>
          ) : (
            <>
              <h2>Change password</h2>
              <p className="panel-desc">
                Changing your password revokes all active sessions across devices for safety.
              </p>
              <Alert type="success">{pwMsg}</Alert>
              <Alert type="error">{pwErr}</Alert>
              <form onSubmit={handleChangePassword}>
                <PasswordInput
                  id="cp-current"
                  label="Current password"
                  value={currentPassword}
                  onChange={(e) => setCurrentPassword(e.target.value)}
                  autoComplete="current-password"
                />
                <PasswordInput
                  id="cp-new"
                  label="New password"
                  value={newPassword}
                  onChange={(e) => setNewPassword(e.target.value)}
                  autoComplete="new-password"
                />
                <PasswordStrengthMeter password={newPassword} />
                <div style={{ marginTop: "1rem" }}>
                  <button type="submit" className="btn btn-primary btn-sm">
                    Update password
                  </button>
                </div>
              </form>
            </>
          )}
        </section>
      </div>

      <div className="stack" style={{ marginTop: "1.25rem" }}>
        {/* Connected OAuth Providers */}
        <section className="panel">
          <h2>Connected OAuth providers</h2>
          <p className="panel-desc">
            Explicitly link or unlink external sign-in identities. Provider tokens are never exposed to the browser.
          </p>
          <Alert type="success">{oauthMsg}</Alert>
          <Alert type="error">{oauthErr}</Alert>
          <div className="stack" style={{ gap: "0.7rem" }}>
            {PROVIDERS.map((p) => {
              const linked = linkedByProvider[p.id];
              return (
                <div key={p.id} className="list-item">
                  <div>
                    <div className="list-item-title">
                      <ProviderIcon provider={p.id} />
                      <span>{p.label}</span>
                      {linked ? (
                        <span className="badge badge-success">Connected</span>
                      ) : (
                        <span className="badge badge-neutral">Not connected</span>
                      )}
                    </div>
                    <div className="list-item-meta">
                      {linked
                        ? `${linked.email || "No email"} · linked ${formatDate(linked.created_at)}`
                        : `Connect your ${p.label} account for single sign-on.`}
                    </div>
                  </div>
                  {linked ? (
                    <button
                      type="button"
                      className="btn btn-danger btn-sm"
                      onClick={() => handleUnlinkOAuth(p.id)}
                    >
                      Unlink
                    </button>
                  ) : (
                    <button
                      type="button"
                      className="btn btn-secondary btn-sm"
                      onClick={() => handleLinkOAuth(p.id)}
                    >
                      Link {p.label}
                    </button>
                  )}
                </div>
              );
            })}
          </div>
        </section>

        {/* Active Sessions */}
        <section className="panel">
          <div className="row-between" style={{ marginBottom: "0.85rem" }}>
            <div>
              <h2>Active sessions</h2>
              <p className="panel-desc" style={{ marginBottom: 0 }}>
                Review and revoke devices signed into your account.
              </p>
            </div>
            <button type="button" className="btn btn-danger btn-sm" onClick={handleLogoutAll}>
              Sign out all devices
            </button>
          </div>
          <Alert type="success">{sessMsg}</Alert>
          <Alert type="error">{sessErr}</Alert>
          <div className="stack" style={{ gap: "0.65rem" }}>
            {sessions.length === 0 ? (
              <p className="muted" style={{ margin: 0 }}>No active sessions found.</p>
            ) : (
              sessions.map((s) => (
                <div key={s.id} className="list-item">
                  <div>
                    <div className="list-item-title">
                      <span>{s.device_name || "Unknown device"}</span>
                      {s.is_current && <span className="badge badge-primary">This device</span>}
                    </div>
                    <div className="list-item-meta">
                      IP: {s.ip_address || "unknown"} · Last used: {formatDate(s.last_used_at)}
                    </div>
                  </div>
                  <button
                    type="button"
                    className="btn btn-secondary btn-sm"
                    onClick={() => handleRevokeSession(s.id, s.is_current)}
                  >
                    Revoke
                  </button>
                </div>
              ))
            )}
          </div>
        </section>

        {/* Danger Zone */}
        <section className="panel panel-danger">
          <h2>Danger zone</h2>
          <p className="panel-desc">
            Deactivating your account signs you out everywhere. You can restore it later through email reactivation.
          </p>
          <Alert type="error">{deactivateErr}</Alert>
          <button type="button" className="btn btn-danger btn-sm" onClick={handleDeactivate}>
            Deactivate account
          </button>
        </section>
      </div>
    </AppShell>
  );
}
