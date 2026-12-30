import React, { useEffect, useRef, useState } from "react";
import { authApi } from "../api";
import { Alert } from "../components/Feedback";
import { AuthShell } from "../components/Layout";

export default function ReactivatePage({ navigate }) {
  const params = new URLSearchParams(window.location.search);
  const initialToken = params.get("token") || "";
  const initialEmail = params.get("email") || "";

  const [email, setEmail] = useState(initialEmail);
  const [token, setToken] = useState(initialToken);
  const [status, setStatus] = useState(initialToken ? "confirming" : "idle");
  const [message, setMessage] = useState(null);
  const [error, setError] = useState(null);
  const ranAuto = useRef(false);

  const confirm = async (rawToken) => {
    setStatus("confirming");
    setError(null);
    setMessage(null);
    try {
      const res = await authApi.reactivateConfirm(rawToken.trim());
      setStatus("done");
      setMessage(res.message);
    } catch (err) {
      setStatus("idle");
      setError(err.message);
    }
  };

  useEffect(() => {
    if (initialToken && !ranAuto.current) {
      ranAuto.current = true;
      confirm(initialToken);
    }
  }, [initialToken]);

  const handleRequest = async (e) => {
    e.preventDefault();
    setError(null);
    setMessage(null);
    try {
      const res = await authApi.reactivateRequest(email.trim());
      setMessage(res.message);
    } catch (err) {
      setError(err.message);
    }
  };

  return (
    <AuthShell
      title="Reactivate account"
      subtitle="Restore a previously deactivated account via email verification."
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
      {status === "confirming" && (
        <div className="row" style={{ marginBottom: "1rem" }}>
          <div className="spinner" />
          <span className="muted">Restoring your account...</span>
        </div>
      )}
      <Alert type="success">{message}</Alert>
      <Alert type="error">{error}</Alert>

      {status === "done" ? (
        <button type="button" className="btn btn-primary btn-full" onClick={() => navigate("/login")}>
          Sign in now
        </button>
      ) : (
        <>
          <form onSubmit={handleRequest}>
            <div className="field">
              <label htmlFor="ra-email">Deactivated account email</label>
              <input
                id="ra-email"
                className="input"
                type="email"
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                placeholder="you@example.com"
                required
              />
            </div>
            <button type="submit" className="btn btn-primary btn-full">
              Send reactivation link
            </button>
          </form>

          <div className="divider">have a token?</div>

          <form
            onSubmit={(e) => {
              e.preventDefault();
              if (token.trim()) confirm(token);
            }}
          >
            <div className="field">
              <label htmlFor="ra-token">Reactivation token</label>
              <input
                id="ra-token"
                className="input mono"
                type="text"
                value={token}
                onChange={(e) => setToken(e.target.value)}
                placeholder="Paste token from email"
                required
              />
            </div>
            <button type="submit" className="btn btn-secondary btn-full">
              Confirm reactivation
            </button>
          </form>
        </>
      )}
    </AuthShell>
  );
}
