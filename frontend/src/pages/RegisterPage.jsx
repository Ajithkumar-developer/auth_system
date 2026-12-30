import React, { useState } from "react";
import { authApi } from "../api";
import { Alert, PasswordInput, PasswordStrengthMeter } from "../components/Feedback";
import { AuthShell } from "../components/Layout";

export default function RegisterPage({ navigate }) {
  const [name, setName] = useState("");
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState(null);
  const [isDeactivated, setIsDeactivated] = useState(false);
  const [createdEmail, setCreatedEmail] = useState(null);

  const handleSubmit = async (e) => {
    e.preventDefault();
    setError(null);
    setIsDeactivated(false);
    setSubmitting(true);
    try {
      const user = await authApi.register({ name: name.trim(), email: email.trim(), password });
      setCreatedEmail(user.email);
    } catch (err) {
      setError(err.message);
      if (err.errorCode === "account_deactivated") {
        setIsDeactivated(true);
      }
    } finally {
      setSubmitting(false);
    }
  };

  if (createdEmail) {
    return (
      <AuthShell
        title="Check your email"
        subtitle="Your account has been created and a verification link is on its way."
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
        <Alert type="success">
          We sent a verification link to <strong>{createdEmail}</strong>. Open it to activate sign-in.
        </Alert>
        <button
          type="button"
          className="btn btn-primary btn-full"
          onClick={() => navigate(`/verify-email`)}
        >
          Enter verification token manually
        </button>
      </AuthShell>
    );
  }

  return (
    <AuthShell
      title="Create an account"
      subtitle="Register with a strong password. Email verification is required before signing in."
      footer={
        <>
          Already have an account?{" "}
          <a
            href="/login"
            onClick={(e) => {
              e.preventDefault();
              navigate("/login");
            }}
          >
            Sign in
          </a>
        </>
      }
    >
      <Alert type="error">
        {error}
        {isDeactivated && (
          <div style={{ marginTop: "0.5rem" }}>
            <button
              type="button"
              className="btn btn-secondary btn-sm"
              onClick={() => navigate(`/reactivate?email=${encodeURIComponent(email.trim())}`)}
            >
              Reactivate this account
            </button>
          </div>
        )}
      </Alert>

      <form onSubmit={handleSubmit}>
        <div className="field">
          <label htmlFor="reg-name">Full name</label>
          <input
            id="reg-name"
            className="input"
            type="text"
            value={name}
            onChange={(e) => setName(e.target.value)}
            placeholder="Jane Doe"
            minLength={2}
            maxLength={120}
            required
          />
        </div>

        <div className="field">
          <label htmlFor="reg-email">Email address</label>
          <input
            id="reg-email"
            className="input"
            type="email"
            value={email}
            onChange={(e) => setEmail(e.target.value)}
            placeholder="jane@example.com"
            autoComplete="email"
            required
          />
        </div>

        <PasswordInput
          id="reg-password"
          label="Password"
          value={password}
          onChange={(e) => setPassword(e.target.value)}
          placeholder="Minimum 12 characters"
          autoComplete="new-password"
        />
        <PasswordStrengthMeter password={password} />

        <div style={{ marginTop: "1.1rem" }}>
          <button type="submit" className="btn btn-primary btn-full" disabled={submitting}>
            {submitting ? "Creating account..." : "Create account"}
          </button>
        </div>
      </form>
    </AuthShell>
  );
}
