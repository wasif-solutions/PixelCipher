import { useState, type FormEvent } from "react";
import { AlertTriangle, Lock, ShieldCheck, UserPlus } from "lucide-react";
import { api, ApiRequestError } from "../api/client";
import type { TokenResponse } from "../types/api";

interface AuthViewProps {
  onAuthenticated: (tokenRes: TokenResponse) => void;
}

function getPasswordStrengthHint(password: string): { label: string; colorClass: string } {
  if (password.length === 0) {
    return { label: "Minimum 10 characters required.", colorClass: "text-slate-400" };
  }
  if (password.length < 10) {
    return {
      label: `Too short (${password.length}/10 characters minimum).`,
      colorClass: "text-rose-300",
    };
  }
  let score = 0;
  if (/[a-z]/.test(password)) score += 1;
  if (/[A-Z]/.test(password)) score += 1;
  if (/[0-9]/.test(password)) score += 1;
  if (/[^A-Za-z0-9]/.test(password)) score += 1;
  if (password.length >= 14) score += 1;

  if (score >= 4) {
    return { label: "Strong password.", colorClass: "text-emerald-300" };
  }
  if (score >= 3) {
    return {
      label: "Good password — adding symbols or extra length increases strength.",
      colorClass: "text-sky-300",
    };
  }
  return {
    label: "Meets 10-character minimum; mix upper/lowercase, digits, and symbols.",
    colorClass: "text-amber-300",
  };
}

export function AuthView({ onAuthenticated }: AuthViewProps) {
  const [mode, setMode] = useState<"login" | "signup">("login");
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [confirmPassword, setConfirmPassword] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [info, setInfo] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);

  const strength = getPasswordStrengthHint(password);

  async function handleSubmit(e: FormEvent) {
    e.preventDefault();
    setError(null);
    setInfo(null);

    if (mode === "signup") {
      if (password.length < 10) {
        setError("Password must be at least 10 characters long.");
        return;
      }
      if (password !== confirmPassword) {
        setError("Password and confirmation do not match.");
        return;
      }
    }

    setLoading(true);
    try {
      if (mode === "signup") {
        await api.signup(username.trim(), password);
        const tokenRes = await api.login(username.trim(), password);
        onAuthenticated(tokenRes);
      } else {
        const tokenRes = await api.login(username.trim(), password);
        onAuthenticated(tokenRes);
      }
    } catch (err) {
      if (err instanceof ApiRequestError) {
        setError(err.message);
      } else {
        setError("Unable to reach the PixelCipher server.");
      }
    } finally {
      setLoading(false);
    }
  }

  return (
    <div className="flex min-h-screen flex-col items-center justify-center bg-slate-950 px-4 py-10">
      <div className="w-full max-w-md space-y-6">
        <div className="text-center">
          <div className="mx-auto mb-3 flex h-12 w-12 items-center justify-center rounded-xl bg-sky-500/20 text-sky-400 ring-1 ring-sky-500/40">
            <ShieldCheck className="h-7 w-7" aria-hidden="true" />
          </div>
          <h1 className="text-2xl font-bold tracking-tight text-white">PixelCipher</h1>
          <p className="mt-1 text-sm text-slate-300">
            AES-256-GCM Image Encryption &amp; Visual Cryptography Analyzer
          </p>
        </div>

        <div
          role="note"
          className="flex items-start gap-2.5 rounded-xl border border-amber-700/60 bg-amber-950/30 p-3.5 text-xs text-amber-200"
        >
          <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-amber-400" aria-hidden="true" />
          <span>
            Educational prototype — not a certified security product. Use only synthetic or
            non-sensitive sample images.
          </span>
        </div>

        <div className="rounded-2xl border border-slate-800 bg-slate-900 p-6 shadow-xl">
          <div className="mb-5 flex rounded-lg bg-slate-950 p-1">
            <button
              type="button"
              onClick={() => {
                setMode("login");
                setError(null);
              }}
              className={`flex-1 rounded-md py-2 text-sm font-medium transition ${
                mode === "login"
                  ? "bg-sky-600 text-white"
                  : "text-slate-300 hover:text-white"
              }`}
            >
              Log In
            </button>
            <button
              type="button"
              onClick={() => {
                setMode("signup");
                setError(null);
              }}
              className={`flex-1 rounded-md py-2 text-sm font-medium transition ${
                mode === "signup"
                  ? "bg-sky-600 text-white"
                  : "text-slate-300 hover:text-white"
              }`}
            >
              Sign Up
            </button>
          </div>

          <form onSubmit={handleSubmit} className="space-y-4">
            <div>
              <label htmlFor="auth-username" className="block text-sm font-medium text-slate-200">
                Username
              </label>
              <input
                id="auth-username"
                type="text"
                required
                autoComplete="username"
                value={username}
                onChange={(e) => setUsername(e.target.value)}
                placeholder="e.g., student_demo"
                className="mt-1.5 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-slate-100 placeholder-slate-500 focus:border-sky-500 focus:outline-none"
              />
            </div>

            <div>
              <label htmlFor="auth-password" className="block text-sm font-medium text-slate-200">
                Password
              </label>
              <input
                id="auth-password"
                type="password"
                required
                autoComplete={mode === "signup" ? "new-password" : "current-password"}
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                placeholder="At least 10 characters"
                className="mt-1.5 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-slate-100 placeholder-slate-500 focus:border-sky-500 focus:outline-none"
              />
              {mode === "signup" && (
                <p className={`mt-1.5 text-xs ${strength.colorClass}`}>{strength.label}</p>
              )}
            </div>

            {mode === "signup" && (
              <div>
                <label htmlFor="auth-confirm" className="block text-sm font-medium text-slate-200">
                  Confirm Password
                </label>
                <input
                  id="auth-confirm"
                  type="password"
                  required
                  autoComplete="new-password"
                  value={confirmPassword}
                  onChange={(e) => setConfirmPassword(e.target.value)}
                  placeholder="Re-enter your password"
                  className="mt-1.5 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-slate-100 placeholder-slate-500 focus:border-sky-500 focus:outline-none"
                />
              </div>
            )}

            {error && (
              <div
                role="alert"
                className="rounded-lg border border-rose-700/70 bg-rose-950/60 px-3 py-2 text-sm text-rose-200"
              >
                {error}
              </div>
            )}
            {info && (
              <div className="rounded-lg border border-emerald-700/70 bg-emerald-950/60 px-3 py-2 text-sm text-emerald-200">
                {info}
              </div>
            )}

            <button
              type="submit"
              disabled={loading}
              className="flex w-full items-center justify-center gap-2 rounded-lg bg-sky-600 px-4 py-2.5 text-sm font-semibold text-white transition hover:bg-sky-500 disabled:opacity-50"
            >
              {mode === "signup" ? (
                <>
                  <UserPlus className="h-4 w-4" aria-hidden="true" />
                  {loading ? "Creating Account..." : "Create Account & Log In"}
                </>
              ) : (
                <>
                  <Lock className="h-4 w-4" aria-hidden="true" />
                  {loading ? "Signing In..." : "Log In"}
                </>
              )}
            </button>
          </form>

          <p className="mt-4 text-center text-xs text-slate-400">
            {mode === "login" ? "Need an account?" : "Already registered?"}{" "}
            <button
              type="button"
              onClick={() => {
                setMode(mode === "login" ? "signup" : "login");
                setError(null);
              }}
              className="font-medium text-sky-400 underline hover:text-sky-300"
            >
              {mode === "login" ? "Sign up here" : "Log in here"}
            </button>
          </p>
        </div>
      </div>
    </div>
  );
}
