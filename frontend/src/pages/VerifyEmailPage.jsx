import React, { useEffect, useRef, useState } from "react";
import { authApi } from "../api";
import { Alert } from "../components/Feedback";
import { AuthShell } from "../components/Layout";

export default function VerifyEmailPage({ navigate }) {
  const initialToken = new URLSearchParams(window.location.search).get("token") || "";
  const [token, setToken] = useState(initialToken);
  const [resendEmail, setResendEmail] = useState("");
  const [status, setStatus] = useState(initialToken ? "verifying" : "idle");
  const [message, setMessage] = useState(null);
  const [error, setError] = useState(null);
  const ranAuto = useRef(false);

  const verify = async (rawToken) => {
    setStatus("verifying");
    setError(null);
    setMessage(null);
    try {
      const res = await authApi.verifyEmail(rawToken.trim());
      setStatus("success");
      setMessage(res.message);
    } catch (err) {
      setStatus("error");
      setError(err.message);
    }
  };

  useEffect(() => {
    if (initialToken && !ranAuto.current) {
      ranAuto.current = true;
      verify(initialToken);
    }
  }, [initialToken]);

  const handleManual = (e) => {
    e.preventDefault();
    if (token.trim()) verify(token);
  };

  const handleResend = async (e) => {
    e.preventDefault();
    setError(null);
    setMessage(null);
    try {
      const res = await authApi.resendVerification(resendEmail.trim());
      setMessage(res.message);
    } catch (err) {
      setError(err.message);
    }
  };

  return (
    <AuthShell
      title="Email verification"
      subtitle="Confirm your email address to enable account sign-in."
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
      {status === "verifying" && (
        <div className="row" style={{ marginBottom: "1rem" }}>
          <div className="spinner" />
          <span className="muted">Verifying your token...</span>
        </div>
      )}
      <Alert type="success">{message}</Alert>
      <Alert type="error">{error}</Alert>

      {status === "success" ? (
        <button type="button" className="btn btn-primary btn-full" onClick={() => navigate("/login")}>
          Proceed to sign in
        </button>
      ) : (
        <>
          <form onSubmit={handleManual}>
            <div className="field">
              <label htmlFor="verify-token">Verification token</label>
              <input
                id="verify-token"
                className="input mono"
                type="text"
                value={token}
                onChange={(e) => setToken(e.target.value)}
                placeholder="Paste token from email"
                required
              />
            </div>
            <button type="submit" className="btn btn-primary btn-full" disabled={status === "verifying"}>
              Verify email
            </button>
          </form>

          <div className="divider">need a new link?</div>

          <form onSubmit={handleResend}>
            <div className="field">
              <label htmlFor="resend-email">Email address</label>
              <input
                id="resend-email"
                className="input"
                type="email"
                value={resendEmail}
                onChange={(e) => setResendEmail(e.target.value)}
                placeholder="you@example.com"
                required
              />
            </div>
            <button type="submit" className="btn btn-secondary btn-full">
              Resend verification email
            </button>
          </form>
        </>
      )}
    </AuthShell>
  );
}
