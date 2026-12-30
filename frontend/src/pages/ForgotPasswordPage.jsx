import React, { useState } from "react";
import { authApi } from "../api";
import { Alert } from "../components/Feedback";
import { AuthShell } from "../components/Layout";

export default function ForgotPasswordPage({ navigate }) {
  const [email, setEmail] = useState("");
  const [submitting, setSubmitting] = useState(false);
  const [message, setMessage] = useState(null);
  const [error, setError] = useState(null);

  const handleSubmit = async (e) => {
    e.preventDefault();
    setSubmitting(true);
    setError(null);
    setMessage(null);
    try {
      const res = await authApi.forgotPassword(email.trim());
      setMessage(res.message);
    } catch (err) {
      setError(err.message);
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <AuthShell
      title="Forgot password"
      subtitle="Enter your email address and we'll send you a single-use reset link."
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

      <form onSubmit={handleSubmit}>
        <div className="field">
          <label htmlFor="fp-email">Email address</label>
          <input
            id="fp-email"
            className="input"
            type="email"
            value={email}
            onChange={(e) => setEmail(e.target.value)}
            placeholder="you@example.com"
            required
          />
        </div>
        <button type="submit" className="btn btn-primary btn-full" disabled={submitting}>
          {submitting ? "Sending..." : "Send reset link"}
        </button>
      </form>
    </AuthShell>
  );
}
