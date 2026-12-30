import React, { useCallback, useEffect, useState } from "react";
import { authApi } from "../api";
import { Alert } from "../components/Feedback";
import { AppShell } from "../components/Layout";
import { useAuth } from "../context/AuthContext";

const ALL_ROLES = ["USER", "MODERATOR", "ADMIN", "SUPER_ADMIN"];

function formatDate(iso) {
  if (!iso) return "—";
  try {
    return new Date(iso).toLocaleString();
  } catch {
    return iso;
  }
}

export default function AdminPage({ navigate }) {
  const { user: currentUser, isSuperAdmin } = useAuth();
  const [tab, setTab] = useState("users");

  const [users, setUsers] = useState([]);
  const [search, setSearch] = useState("");
  const [roleFilter, setRoleFilter] = useState("");
  const [includeDeleted, setIncludeDeleted] = useState(false);

  const [logs, setLogs] = useState([]);
  const [eventFilter, setEventFilter] = useState("");

  const [msg, setMsg] = useState(null);
  const [err, setErr] = useState(null);

  const loadUsers = useCallback(async () => {
    setErr(null);
    try {
      const res = await authApi.adminListUsers({
        search: search.trim() || undefined,
        role: roleFilter || undefined,
        include_deleted: includeDeleted,
        page_size: 50,
      });
      setUsers(res.items || []);
    } catch (error) {
      setErr(error.message);
    }
  }, [search, roleFilter, includeDeleted]);

  const loadLogs = useCallback(async () => {
    setErr(null);
    try {
      const res = await authApi.adminAuditLogs({
        event_type: eventFilter.trim() || undefined,
        page_size: 50,
      });
      setLogs(res.items || []);
    } catch (error) {
      setErr(error.message);
    }
  }, [eventFilter]);

  useEffect(() => {
    if (tab === "users") loadUsers();
    else loadLogs();
  }, [tab, loadUsers, loadLogs]);

  const handleToggleActive = async (target) => {
    setMsg(null);
    setErr(null);
    try {
      await authApi.adminUpdateUser(target.id, { is_active: !target.is_active });
      setMsg(`Updated ${target.email} active status.`);
      loadUsers();
    } catch (error) {
      setErr(error.message);
    }
  };

  const handleUnlock = async (target) => {
    setMsg(null);
    setErr(null);
    try {
      await authApi.adminUpdateUser(target.id, { unlock_account: true });
      setMsg(`Unlocked ${target.email}.`);
      loadUsers();
    } catch (error) {
      setErr(error.message);
    }
  };

  const handleRoleChange = async (target, nextRole) => {
    setMsg(null);
    setErr(null);
    try {
      await authApi.adminUpdateRole(target.id, [nextRole]);
      setMsg(`Changed role for ${target.email} to ${nextRole}.`);
      loadUsers();
    } catch (error) {
      setErr(error.message);
    }
  };

  const handleDelete = async (target, permanent) => {
    const verb = permanent ? "PERMANENTLY delete" : "deactivate";
    if (!window.confirm(`${verb} ${target.email}?`)) return;
    setMsg(null);
    setErr(null);
    try {
      const res = await authApi.adminDeleteUser(target.id, permanent);
      setMsg(res.message);
      loadUsers();
    } catch (error) {
      setErr(error.message);
    }
  };

  return (
    <AppShell path="/admin" navigate={navigate}>
      <div className="page-header">
        <div>
          <h1>Admin Console</h1>
          <p>Manage user accounts, RBAC role assignments, and security audit logs.</p>
        </div>
      </div>

      <div className="tabs">
        <button
          type="button"
          className={`nav-link ${tab === "users" ? "active" : ""}`}
          onClick={() => setTab("users")}
        >
          Users ({users.length})
        </button>
        <button
          type="button"
          className={`nav-link ${tab === "logs" ? "active" : ""}`}
          onClick={() => setTab("logs")}
        >
          Audit logs
        </button>
      </div>

      <Alert type="success">{msg}</Alert>
      <Alert type="error">{err}</Alert>

      {tab === "users" ? (
        <section className="panel">
          <div className="row" style={{ marginBottom: "1rem" }}>
            <input
              className="input"
              style={{ maxWidth: 280 }}
              placeholder="Search name or email..."
              value={search}
              onChange={(e) => setSearch(e.target.value)}
            />
            <select
              className="select"
              style={{ maxWidth: 180 }}
              value={roleFilter}
              onChange={(e) => setRoleFilter(e.target.value)}
            >
              <option value="">All roles</option>
              {ALL_ROLES.map((r) => (
                <option key={r} value={r}>
                  {r}
                </option>
              ))}
            </select>
            <label className="row" style={{ fontSize: "0.85rem", color: "var(--text-muted)" }}>
              <input
                type="checkbox"
                checked={includeDeleted}
                onChange={(e) => setIncludeDeleted(e.target.checked)}
              />
              Include deactivated
            </label>
            <button type="button" className="btn btn-secondary btn-sm" onClick={loadUsers}>
              Search
            </button>
          </div>

          <div className="table-wrap">
            <table className="table">
              <thead>
                <tr>
                  <th>User</th>
                  <th>Status</th>
                  <th>Role</th>
                  <th>Last login</th>
                  <th>Actions</th>
                </tr>
              </thead>
              <tbody>
                {users.map((u) => {
                  const isSelf = u.id === currentUser?.id;
                  const primaryRole = u.roles?.[0] || "USER";
                  return (
                    <tr key={u.id}>
                      <td>
                        <div style={{ fontWeight: 600 }}>{u.name}</div>
                        <div className="muted" style={{ fontSize: "0.8rem" }}>{u.email}</div>
                      </td>
                      <td>
                        <div className="row" style={{ gap: "0.3rem" }}>
                          <span className={`badge ${u.is_active ? "badge-success" : "badge-danger"}`}>
                            {u.deleted_at ? "Deactivated" : u.is_active ? "Active" : "Suspended"}
                          </span>
                          {u.locked_until && <span className="badge badge-warning">Locked</span>}
                          {!u.is_verified && <span className="badge badge-neutral">Unverified</span>}
                        </div>
                      </td>
                      <td>
                        <select
                          className="select"
                          style={{ minWidth: 140, padding: "0.35rem 0.55rem", fontSize: "0.82rem" }}
                          value={primaryRole}
                          disabled={isSelf && primaryRole === "SUPER_ADMIN"}
                          onChange={(e) => handleRoleChange(u, e.target.value)}
                        >
                          {ALL_ROLES.filter(
                            (r) => r !== "SUPER_ADMIN" || isSuperAdmin || primaryRole === "SUPER_ADMIN"
                          ).map((r) => (
                            <option key={r} value={r}>
                              {r}
                            </option>
                          ))}
                        </select>
                      </td>
                      <td className="muted" style={{ fontSize: "0.8rem" }}>
                        {formatDate(u.last_login_at)}
                      </td>
                      <td>
                        <div className="row" style={{ gap: "0.35rem" }}>
                          {u.locked_until && (
                            <button
                              type="button"
                              className="btn btn-secondary btn-sm"
                              onClick={() => handleUnlock(u)}
                            >
                              Unlock
                            </button>
                          )}
                          {!isSelf && (
                            <>
                              <button
                                type="button"
                                className="btn btn-secondary btn-sm"
                                onClick={() => handleToggleActive(u)}
                              >
                                {u.is_active ? "Suspend" : "Enable"}
                              </button>
                              <button
                                type="button"
                                className="btn btn-danger btn-sm"
                                onClick={() => handleDelete(u, isSuperAdmin && Boolean(u.deleted_at))}
                              >
                                {isSuperAdmin && u.deleted_at ? "Delete" : "Deactivate"}
                              </button>
                            </>
                          )}
                        </div>
                      </td>
                    </tr>
                  );
                })}
                {users.length === 0 && (
                  <tr>
                    <td colSpan={5} className="muted">
                      No matching users found.
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
        </section>
      ) : (
        <section className="panel">
          <div className="row" style={{ marginBottom: "1rem" }}>
            <input
              className="input"
              style={{ maxWidth: 280 }}
              placeholder="Filter event_type (e.g. LOGIN_FAILED)"
              value={eventFilter}
              onChange={(e) => setEventFilter(e.target.value)}
            />
            <button type="button" className="btn btn-secondary btn-sm" onClick={loadLogs}>
              Refresh logs
            </button>
          </div>
          <div className="table-wrap">
            <table className="table">
              <thead>
                <tr>
                  <th>Time</th>
                  <th>Event</th>
                  <th>Status</th>
                  <th>Resource</th>
                  <th>IP</th>
                </tr>
              </thead>
              <tbody>
                {logs.map((log) => (
                  <tr key={log.id}>
                    <td className="muted" style={{ fontSize: "0.8rem", whiteSpace: "nowrap" }}>
                      {formatDate(log.created_at)}
                    </td>
                    <td className="mono">{log.event_type}</td>
                    <td>
                      <span
                        className={`badge ${log.status === "SUCCESS" ? "badge-success" : "badge-danger"}`}
                      >
                        {log.status}
                      </span>
                    </td>
                    <td className="mono muted">{log.resource || "—"}</td>
                    <td className="mono muted">{log.ip_address || "—"}</td>
                  </tr>
                ))}
                {logs.length === 0 && (
                  <tr>
                    <td colSpan={5} className="muted">
                      No audit events found.
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
        </section>
      )}
    </AppShell>
  );
}
