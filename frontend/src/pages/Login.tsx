import React, { useState } from "react";
import { Link, useNavigate } from "react-router-dom";
import { useAuthStore } from "../store/authStore";
import { login as loginApi, getCurrentUser } from "../api/auth";
import { getApiErrorMessage } from "../api/client";
import { Shield, AlertCircle, Loader2, Eye, EyeOff } from "lucide-react";

export default function Login() {
  const navigate = useNavigate();
  const setTokens = useAuthStore((state) => state.setTokens);
  const setUser = useAuthStore((state) => state.setUser);

  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [showPassword, setShowPassword] = useState(false);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);

    const trimmedEmail = email.trim();
    if (!trimmedEmail || !password.trim()) {
      setError("Please enter both email and password.");
      return;
    }

    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(trimmedEmail)) {
      setError("Please enter a valid email address.");
      return;
    }

    setLoading(true);

    try {
      const tokenData = await loginApi({ email: trimmedEmail, password });
      setTokens(tokenData.access_token, tokenData.refresh_token);

      const user = await getCurrentUser();
      setUser(user);

      navigate("/");
    } catch (err: unknown) {
      setError(
        getApiErrorMessage(err, "Authentication failed. Please verify your credentials.")
      );
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="flex min-h-screen items-center justify-center bg-[radial-gradient(ellipse_at_top,_#E4EAF7_0%,_#E9EDF3_55%,_#E8F0EE_100%)] p-4 text-[var(--text-primary)]">
      <div className="w-full max-w-sm space-y-6 rounded-xl border border-[var(--border)] bg-[var(--surface)] p-7 shadow-[var(--shadow-card-hover)]">
        {/* Branding */}
        <div className="text-center space-y-2">
          <div className="mx-auto flex h-11 w-11 items-center justify-center rounded-xl bg-[var(--surface-blue)] text-[var(--accent-blue)] border border-[#BFD3F5]">
            <Shield className="h-5 w-5" />
          </div>
          <h1 className="text-xl font-semibold tracking-tight text-[var(--brand-navy)]">
            Adaptive Cyber Defense
          </h1>
          <p className="text-xs text-[var(--text-secondary)]">
            Sign in to access the SOC monitoring portal
          </p>
        </div>

        {/* Error Banner */}
        {error && (
          <div
            role="alert"
            className="flex items-center gap-2.5 rounded-lg border border-[#F2B8BE] bg-[var(--surface-rose)] p-3 text-xs text-[#B92B36]"
          >
            <AlertCircle className="h-4 w-4 shrink-0" />
            <span>{error}</span>
          </div>
        )}

        {/* Login Form */}
        <form onSubmit={handleSubmit} noValidate className="space-y-4">
          <div>
            <label
              htmlFor="email"
              className="block text-[11px] font-medium uppercase tracking-wider text-[var(--text-secondary)] mb-1.5"
            >
              Email Address
            </label>
            <input
              id="email"
              type="email"
              autoComplete="email"
              required
              value={email}
              onChange={(e) => setEmail(e.target.value)}
              placeholder="soc_admin@defense.com"
              disabled={loading}
              className="w-full rounded-lg border border-[var(--border)] bg-[#F2F5FA] px-3.5 py-2 text-sm text-[var(--brand-navy)] placeholder-[#7E8CA4] focus:border-[var(--accent-blue)] focus:bg-[var(--surface)] focus:outline-none focus:ring-1 focus:ring-[var(--accent-blue)] disabled:opacity-50"
            />
          </div>

          <div>
            <label
              htmlFor="password"
              className="block text-[11px] font-medium uppercase tracking-wider text-[var(--text-secondary)] mb-1.5"
            >
              Password
            </label>
            <div className="relative">
              <input
                id="password"
                type={showPassword ? "text" : "password"}
                autoComplete="current-password"
                required
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                placeholder="Enter your password"
                disabled={loading}
                className="w-full rounded-lg border border-[var(--border)] bg-[#F2F5FA] px-3.5 py-2 pr-10 text-sm text-[var(--brand-navy)] placeholder-[#7E8CA4] focus:border-[var(--accent-blue)] focus:bg-[var(--surface)] focus:outline-none focus:ring-1 focus:ring-[var(--accent-blue)] disabled:opacity-50"
              />
              <button
                type="button"
                onClick={() => setShowPassword((prev) => !prev)}
                aria-label={showPassword ? "Hide password" : "Show password"}
                className="absolute right-3 top-1/2 -translate-y-1/2 text-[var(--text-secondary)] hover:text-[var(--brand-navy)]"
              >
                {showPassword ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
              </button>
            </div>
          </div>

          <button
            type="submit"
            disabled={loading}
            className="flex w-full items-center justify-center gap-2 rounded-lg bg-[var(--accent-blue)] px-4 py-2 text-sm font-medium text-white transition hover:bg-[var(--accent-blue-hover)] disabled:opacity-50"
          >
            {loading ? (
              <>
                <Loader2 className="h-4 w-4 animate-spin" />
                Authenticating...
              </>
            ) : (
              "Sign In"
            )}
          </button>
        </form>

        <div className="border-t border-[var(--border)] pt-4 text-center text-xs text-[var(--text-secondary)]">
          Don&apos;t have an account?{" "}
          <Link to="/register" className="font-medium text-[var(--accent-blue)] hover:underline">
            Create an account
          </Link>
        </div>
      </div>
    </div>
  );
}
