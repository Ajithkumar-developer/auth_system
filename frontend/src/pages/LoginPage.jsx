import React, { useState } from "react";
import { authApi, buildOAuthLoginUrl } from "../api";
import { Alert, PasswordInput, ProviderIcon } from "../components/Feedback";
import { AuthShell } from "../components/Layout";
import { useAuth } from "../context/AuthContext";

const OAUTH_PROVIDERS = [
  { id: "google", label: "Continue with Google" },
  { id: "github", label: "Continue with GitHub" },
  { id: "microsoft", label: "Continue with Microsoft" },
];

export default function LoginPage({ navigate }) {
  const { login } = useAuth();
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState(null);
  const [info, setInfo] = useState(null);
  const [needsVerify, setNeedsVerify] = useState(false);

  const handleSubmit = async (e) => {
    e.preventDefault();
    setError(null);
    setInfo(null);
    setNeedsVerify(false);
    setSubmitting(true);
    try {
      await login(email.trim(), password);
      navigate("/dashboard");
    } catch (err) {
      setError(err.message);
      if (err.errorCode === "email_not_verified") {
        setNeedsVerify(true);
      }
    } finally {
      setSubmitting(false);
    }
  };

  const handleResendVerification = async () => {
    setError(null);
    try {
      const res = await authApi.resendVerification(email.trim());
      setInfo(res.message);
      setNeedsVerify(false);
    } catch (err) {
      setError(err.message);
    }
  };

  return (
    <AuthShell
      title="Welcome back"
      subtitle="Sign in with your email and password or a connected identity provider."
      footer={
        <>
          Don&apos;t have an account?{" "}
          <a
            href="/register"
            onClick={(e) => {
              e.preventDefault();
              navigate("/register");
            }}
          >
            Create one
          </a>
          {" · "}
          <a
            href="/reactivate"
            onClick={(e) => {
              e.preventDefault();
              navigate("/reactivate");
            }}
          >
            Reactivate account
          </a>
        </>
      }
    >
      <Alert type="error">
        {error}
        {needsVerify && (
          <div style={{ marginTop: "0.5rem" }}>
            <button
              type="button"
              className="btn btn-secondary btn-sm"
              onClick={handleResendVerification}
            >
              Resend verification email
            </button>
          </div>
        )}
      </Alert>
      <Alert type="success">{info}</Alert>

      <form onSubmit={handleSubmit}>
        <div className="field">
          <label htmlFor="login-email">Email address</label>
          <input
            id="login-email"
            className="input"
            type="email"
            value={email}
            onChange={(e) => setEmail(e.target.value)}
            placeholder="you@example.com"
            autoComplete="email"
            required
          />
        </div>

        <PasswordInput
          id="login-password"
          label="Password"
          value={password}
          onChange={(e) => setPassword(e.target.value)}
          placeholder="••••••••••••"
          autoComplete="current-password"
        />

        <div className="auth-links-row">
          <span />
          <a
            href="/forgot-password"
            onClick={(e) => {
              e.preventDefault();
              navigate("/forgot-password");
            }}
          >
            Forgot password?
          </a>
        </div>

        <button type="submit" className="btn btn-primary btn-full" disabled={submitting}>
          {submitting ? "Signing in..." : "Sign in"}
        </button>
      </form>

      <div className="divider">or continue with</div>

      <div className="stack" style={{ gap: "0.55rem" }}>
        {OAUTH_PROVIDERS.map((p) => (
          <button
            key={p.id}
            type="button"
            className="btn btn-oauth"
            onClick={() => {
              window.location.href = buildOAuthLoginUrl(p.id);
            }}
          >
            <ProviderIcon provider={p.id} />
            <span>{p.label}</span>
          </button>
        ))}
      </div>
    </AuthShell>
  );
}
