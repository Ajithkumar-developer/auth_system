import React, { useEffect, useRef, useState } from "react";
import { Alert } from "../components/Feedback";
import { AuthShell } from "../components/Layout";
import { useAuth } from "../context/AuthContext";

export default function OAuthCallbackPage({ navigate }) {
  const { applyTokensAndLoadUser, refreshUser } = useAuth();
  const [error, setError] = useState(null);
  const handled = useRef(false);

  useEffect(() => {
    if (handled.current) return;
    handled.current = true;

    const processCallback = async () => {
      const hash = window.location.hash.startsWith("#") ? window.location.hash.slice(1) : "";
      const hashParams = new URLSearchParams(hash);
      const queryParams = new URLSearchParams(window.location.search);

      // Immediately strip fragment/query tokens from browser history & address bar
      window.history.replaceState(null, "", window.location.pathname);

      const accessToken = hashParams.get("access_token");
      const refreshToken = hashParams.get("refresh_token");
      const sessionId = hashParams.get("session_id");
      const expiresIn = hashParams.get("expires_in");

      if (accessToken && refreshToken) {
        try {
          await applyTokensAndLoadUser({
            access_token: accessToken,
            refresh_token: refreshToken,
            session_id: sessionId,
            expires_in: expiresIn ? Number(expiresIn) : null,
          });
          navigate("/dashboard");
          return;
        } catch (err) {
          setError(err.message || "Failed to load user profile after OAuth sign-in.");
          return;
        }
      }

      if (queryParams.get("linked") === "true") {
        await refreshUser();
        const provider = queryParams.get("provider") || "provider";
        navigate(`/dashboard?linked=${encodeURIComponent(provider)}`);
        return;
      }

      const oauthError = queryParams.get("error") || hashParams.get("error");
      if (oauthError) {
        setError(
          oauthError === "access_denied"
            ? "Sign-in was cancelled at the identity provider."
            : `Authentication failed (${oauthError}).`
        );
        return;
      }

      setError("Missing authentication tokens in OAuth callback response.");
    };

    processCallback();
  }, [applyTokensAndLoadUser, navigate, refreshUser]);

  return (
    <AuthShell
      title="Completing sign-in"
      subtitle="Validating your identity and starting a secure session."
    >
      {error ? (
        <>
          <Alert type="error">{error}</Alert>
          <button type="button" className="btn btn-primary btn-full" onClick={() => navigate("/login")}>
            Back to sign in
          </button>
        </>
      ) : (
        <div className="row" style={{ justifyContent: "center", padding: "1rem 0" }}>
          <div className="spinner" />
          <span className="muted">Almost ready...</span>
        </div>
      )}
    </AuthShell>
  );
}
