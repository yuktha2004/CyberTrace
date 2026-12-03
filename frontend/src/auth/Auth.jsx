import { resilientFetch } from "../services/resilience";

import { useState } from "react";
import {
  ShieldCheck,
  Eye,
  EyeOff,
  ArrowUpRight,
  LockKeyhole,
} from "lucide-react";

import "./Auth.css";
import ThreatBackground from "./ThreatBackground";

import { API_URL } from "../config/api";

export default function Auth({ onLogin }) {
  const [mode, setMode] = useState("login");
  const [fullName, setFullName] = useState("");
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [showPassword, setShowPassword] = useState(false);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");

  async function handleSubmit(event) {
    event.preventDefault();
    setError("");
    setLoading(true);

    try {
      const isRegister = mode === "register";
      const endpoint = isRegister ? "register" : "login";

      const response = await resilientFetch(
        `${API_URL}/api/auth/${endpoint}`,
        {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
          },
          body: JSON.stringify(
            isRegister
              ? {
                  full_name: fullName.trim(),
                  email: email.trim(),
                  password,
                }
              : {
                  email: email.trim(),
                  password,
                }
          ),
        }
      );

      const data = await response.json().catch(() => ({}));

      if (!response.ok) {
        const detail = data.detail;

        throw new Error(
          Array.isArray(detail)
            ? detail.map((item) => item.msg).join(", ")
            : detail || "Authentication failed. Please try again."
        );
      }

      if (isRegister) {
        setMode("login");
        setPassword("");
        setError("");
        return;
      }

      if (!data.access_token) {
        throw new Error(
          "Login succeeded, but no access token was returned."
        );
      }

      if (typeof onLogin !== "function") {
        throw new Error("The login handler is not configured.");
      }

      onLogin(data.access_token, data.user);
    } catch (err) {
      setError(
        err.message || "Could not connect to CyberTrace."
      );
    } finally {
      setLoading(false);
    }
  }

  function changeMode(nextMode) {
    setMode(nextMode);
    setError("");
    setPassword("");
    setShowPassword(false);
  }

  return (
    <div className="auth-scene">
      <ThreatBackground />

      <div className="auth-map-glow" aria-hidden="true" />
      <div className="auth-grid" aria-hidden="true" />
      <div
        className="auth-orbit auth-orbit-one"
        aria-hidden="true"
      />
      <div
        className="auth-orbit auth-orbit-two"
        aria-hidden="true"
      />

      <header className="auth-brand">
        <div className="auth-brand-icon">
          <ShieldCheck size={25} />
        </div>

        <div>
          <div className="auth-brand-name">CYBERTRACE</div>
          <div className="auth-brand-subtitle">
            THREAT INTELLIGENCE PLATFORM
          </div>
        </div>
      </header>

      <main className="auth-layout">
        <section className="auth-intro">
          <div className="auth-overline">
            <span className="auth-live-dot" />
            GLOBAL THREAT MONITOR
          </div>

          <h1>
            See beyond
            <br />
            the <span>suspicious.</span>
          </h1>

          <p>
            Understand digital threats, investigate suspicious
            links, and make informed security decisions.
          </p>

          <div className="auth-status-list">
            <div>
              <span className="auth-status-marker" />
              URL THREAT ANALYSIS
            </div>

            <div>
              <span className="auth-status-marker gold" />
              THREAT CORRELATION
            </div>

            <div>
              <span className="auth-status-marker" />
              DIGITAL EVIDENCE
            </div>
          </div>
        </section>

        <section className="auth-panel">
          <div className="auth-panel-top">
            <div>
              <div className="auth-overline">
                SECURE ACCESS
                <span className="auth-divider"> / </span>
                01
              </div>

              <h2>
                {mode === "login"
                  ? "Welcome back."
                  : "Create access."}
              </h2>

              <p>
                {mode === "login"
                  ? "Sign in to your security workspace."
                  : "Register to enter the CyberTrace workspace."}
              </p>
            </div>

            <LockKeyhole
              className="auth-panel-lock"
              size={22}
            />
          </div>

          <div className="auth-mode-switch">
            <button
              type="button"
              className={mode === "login" ? "selected" : ""}
              aria-pressed={mode === "login"}
              onClick={() => changeMode("login")}
            >
              SIGN IN
            </button>

            <button
              type="button"
              className={mode === "register" ? "selected" : ""}
              aria-pressed={mode === "register"}
              onClick={() => changeMode("register")}
            >
              REGISTER
            </button>
          </div>

          <form
            className="auth-form"
            onSubmit={handleSubmit}
          >
            {mode === "register" && (
              <label className="auth-field">
                <span>FULL NAME</span>

                <input
                  type="text"
                  value={fullName}
                  onChange={(event) =>
                    setFullName(event.target.value)
                  }
                  placeholder="Your full name"
                  autoComplete="name"
                  minLength={2}
                  maxLength={100}
                  required
                />
              </label>
            )}

            <label className="auth-field">
              <span>EMAIL ADDRESS</span>

              <input
                type="email"
                value={email}
                onChange={(event) =>
                  setEmail(event.target.value)
                }
                placeholder="you@example.com"
                autoComplete="email"
                maxLength={255}
                required
              />
            </label>

            <label className="auth-field">
              <span>PASSWORD</span>

              <div className="auth-password-wrap">
                <input
                  type={showPassword ? "text" : "password"}
                  value={password}
                  onChange={(event) =>
                    setPassword(event.target.value)
                  }
                  placeholder={
                    mode === "register"
                      ? "At least 12 characters"
                      : "Enter your password"
                  }
                  autoComplete={
                    mode === "login"
                      ? "current-password"
                      : "new-password"
                  }
                  minLength={mode === "register" ? 12 : 1}
                  maxLength={128}
                  required
                />

                <button
                  type="button"
                  className="auth-eye-button"
                  aria-label={
                    showPassword
                      ? "Hide password"
                      : "Show password"
                  }
                  aria-pressed={showPassword}
                  onClick={() =>
                    setShowPassword((value) => !value)
                  }
                >
                  {showPassword ? (
                    <EyeOff size={18} />
                  ) : (
                    <Eye size={18} />
                  )}
                </button>
              </div>
            </label>

            {error && (
              <div className="auth-error" role="alert">
                {error}
              </div>
            )}

            <button
              className="auth-submit"
              type="submit"
              disabled={loading}
            >
              <span>
                {loading
                  ? "PLEASE WAIT..."
                  : mode === "login"
                    ? "AUTHENTICATE"
                    : "CREATE ACCOUNT"}
              </span>

              {!loading && <ArrowUpRight size={18} />}
            </button>
          </form>

          <div className="auth-panel-footer">
            <span className="auth-live-dot" />
            CONNECTION TO AUTHENTICATION SERVICE
          </div>
        </section>
      </main>

      <footer className="auth-footer">
        <span>CYBERTRACE © 2026</span>
        <span>BUILT FOR SAFER DIGITAL DECISIONS</span>
      </footer>
    </div>
  );
}
