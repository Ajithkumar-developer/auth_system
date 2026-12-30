import React, { useCallback, useEffect, useState } from "react";
import { useAuth } from "./context/AuthContext";
import AdminPage from "./pages/AdminPage";
import DashboardPage from "./pages/DashboardPage";
import ForgotPasswordPage from "./pages/ForgotPasswordPage";
import LoginPage from "./pages/LoginPage";
import OAuthCallbackPage from "./pages/OAuthCallbackPage";
import ReactivatePage from "./pages/ReactivatePage";
import RegisterPage from "./pages/RegisterPage";
import ResetPasswordPage from "./pages/ResetPasswordPage";
import VerifyEmailPage from "./pages/VerifyEmailPage";

export default function App() {
  const { user, loading, isAdmin } = useAuth();
  const [path, setPath] = useState(() => window.location.pathname);

  const navigate = useCallback((to) => {
    window.history.pushState({}, "", to);
    const nextPath = to.split("?")[0].split("#")[0] || "/";
    setPath(nextPath);
  }, []);

  useEffect(() => {
    const onPopState = () => setPath(window.location.pathname);
    window.addEventListener("popstate", onPopState);
    return () => window.removeEventListener("popstate", onPopState);
  }, []);

  useEffect(() => {
    if (loading) return;
    if (path === "/") {
      navigate(user ? "/dashboard" : "/login");
    } else if ((path === "/dashboard" || path === "/admin") && !user) {
      navigate("/login");
    } else if (path === "/admin" && user && !isAdmin) {
      navigate("/dashboard");
    } else if ((path === "/login" || path === "/register") && user) {
      navigate("/dashboard");
    }
  }, [loading, path, user, isAdmin, navigate]);

  if (loading && path !== "/oauth/callback") {
    return (
      <div className="center-loading">
        <div className="spinner" />
        <span>Loading session...</span>
      </div>
    );
  }

  switch (path) {
    case "/login":
      return <LoginPage navigate={navigate} />;
    case "/register":
      return <RegisterPage navigate={navigate} />;
    case "/verify-email":
      return <VerifyEmailPage navigate={navigate} />;
    case "/forgot-password":
      return <ForgotPasswordPage navigate={navigate} />;
    case "/reset-password":
      return <ResetPasswordPage navigate={navigate} />;
    case "/reactivate":
      return <ReactivatePage navigate={navigate} />;
    case "/oauth/callback":
      return <OAuthCallbackPage navigate={navigate} />;
    case "/admin":
      return user && isAdmin ? <AdminPage navigate={navigate} /> : <LoginPage navigate={navigate} />;
    case "/dashboard":
      return user ? <DashboardPage navigate={navigate} /> : <LoginPage navigate={navigate} />;
    default:
      return user ? <DashboardPage navigate={navigate} /> : <LoginPage navigate={navigate} />;
  }
}
