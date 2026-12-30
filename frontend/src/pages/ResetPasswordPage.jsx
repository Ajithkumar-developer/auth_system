import React, { useState } from "react";
import { authApi } from "../api";
import { Alert, PasswordInput, PasswordStrengthMeter } from "../components/Feedback";
import { AuthShell } from "../components/Layout";

export default function ResetPasswordPage({ navigate }) {
  const initialToken = new URLSearchParams(window.location.search).get("token") || "";
  const [token, setToken] = useState(initialToken);
  const [newPassword, setNewPassword] = useState("");
  const [submitting, setSubmitting] = useState(false);
  const [done, setDone] = useState(false);
  const [message, setMessage] = useState(null);
  const [error, setError] = useState(null);

  const handleSubmit = async (e) => {
    e.preventDefault();
    setSubmitting(true);
    setError(null);
    try {
      const res = await authApi.resetPassword({ token: token.trim(), new_password: newPassword });
      setMessage(res.message);
      setDone(true);
    } catch (err) {
      setError(err.message);
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <AuthShell
      title="Reset password"
      subtitle="Choose a new strong password. All active sessions will be revoked."
      footer={
        <a
          href="/login"
          onClick={(e) => {
            e.preventDefault();
            navigate("/login");
          }}
        >
          Back to sign in
        </a>
      }
    >
      <Alert type="success">{message}</Alert>
      <Alert type="error">{error}</Alert>

      {done ? (
        <button type="button" className="btn btn-primary btn-full" onClick={() => navigate("/login")}>
          Sign in with new password
        </button>
      ) : (
        <form onSubmit={handleSubmit}>
          <div className="field">
            <label htmlFor="rp-token">Reset token</label>
            <input
              id="rp-token"
              className="input mono"
              type="text"
              value={token}
              onChange={(e) => setToken(e.target.value)}
              placeholder="Paste token from email"
              required
            />
          </div>

          <PasswordInput
            id="rp-password"
            label="New password"
            value={newPassword}
            onChange={(e) => setNewPassword(e.target.value)}
            placeholder="Minimum 12 characters"
            autoComplete="new-password"
          />
          <PasswordStrengthMeter password={newPassword} />

          <div style={{ marginTop: "1.1rem" }}>
            <button type="submit" className="btn btn-primary btn-full" disabled={submitting}>
              {submitting ? "Updating password..." : "Reset password"}
            </button>
          </div>
        </form>
      )}
    </AuthShell>
  );
}
