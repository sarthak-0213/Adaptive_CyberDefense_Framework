import React, { useState } from "react";
import { Link, useNavigate } from "react-router-dom";
import { register as registerApi } from "../api/auth";
import { getApiErrorMessage } from "../api/client";
import { Shield, AlertCircle, Loader2, Eye, EyeOff, CheckCircle2 } from "lucide-react";
import { toast } from "sonner";

export default function Register() {
  const navigate = useNavigate();

  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [confirmPassword, setConfirmPassword] = useState("");
  const [role, setRole] = useState<"user" | "analyst" | "admin">("analyst");
  const [showPassword, setShowPassword] = useState(false);
  const [showConfirmPassword, setShowConfirmPassword] = useState(false);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [success, setSuccess] = useState<string | null>(null);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setSuccess(null);

    const trimmedEmail = email.trim();
    if (!trimmedEmail || !password || !confirmPassword) {
      setError("All fields are required.");
      return;
    }

    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(trimmedEmail)) {
      setError("Please enter a valid email address.");
      return;
    }

    if (password.length < 6) {
      setError("Password must be at least 6 characters long.");
      return;
    }

    if (password !== confirmPassword) {
      setError("Passwords do not match.");
      return;
    }

    setLoading(true);
    try {
      await registerApi({
        email: trimmedEmail,
        password,
        role,
      });
      setSuccess("Account created successfully. Redirecting to sign in...");
      toast.success("Account registered successfully");
      setTimeout(() => navigate("/login"), 1200);
    } catch (err: unknown) {
      setError(getApiErrorMessage(err, "Registration failed. Please try again."));
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="flex min-h-screen items-center justify-center bg-[radial-gradient(ellipse_at_top,_#E4EAF7_0%,_#E9EDF3_55%,_#E8F0EE_100%)] p-4 text-[var(--text-primary)]">
      <div className="w-full max-w-sm space-y-6 rounded-xl border border-[var(--border)] bg-[var(--surface)] p-7 shadow-[var(--shadow-card-hover)]">
        {/* Branding */}
        <div className="text-center space-y-2">
          <div className="mx-auto flex h-11 w-11 items-center justify-center rounded-xl bg-[var(--surface-lavender)] text-[#5B52B8] border border-[#D4CEF0]">
            <Shield className="h-5 w-5" />
          </div>
          <h1 className="text-xl font-semibold tracking-tight text-[var(--brand-navy)]">
            Create SOC Account
          </h1>
          <p className="text-xs text-[var(--text-secondary)]">
            Register to access Adaptive Cyber Defense Framework
          </p>
        </div>

        {/* Status Banners */}
        {error && (
          <div
            role="alert"
            className="flex items-center gap-2.5 rounded-lg border border-[#F2B8BE] bg-[var(--surface-rose)] p-3 text-xs text-[#B92B36]"
          >
            <AlertCircle className="h-4 w-4 shrink-0" />
            <span>{error}</span>
          </div>
        )}

        {success && (
          <div
            role="status"
            className="flex items-center gap-2.5 rounded-lg border border-[#BFE0D4] bg-[var(--surface-sage)] p-3 text-xs text-[#236B4D]"
          >
            <CheckCircle2 className="h-4 w-4 shrink-0" />
            <span>{success}</span>
          </div>
        )}

        {/* Register Form */}
        <form onSubmit={handleSubmit} noValidate className="space-y-4">
          <div>
            <label
              htmlFor="reg-email"
              className="block text-[11px] font-medium uppercase tracking-wider text-[var(--text-secondary)] mb-1.5"
            >
              Email Address
            </label>
            <input
              id="reg-email"
              type="email"
              autoComplete="email"
              required
              value={email}
              onChange={(e) => setEmail(e.target.value)}
              placeholder="analyst@defense.com"
              disabled={loading}
              className="w-full rounded-lg border border-[var(--border)] bg-[#F2F5FA] px-3.5 py-2 text-sm text-[var(--brand-navy)] placeholder-[#7E8CA4] focus:border-[var(--accent-blue)] focus:bg-[var(--surface)] focus:outline-none focus:ring-1 focus:ring-[var(--accent-blue)] disabled:opacity-50"
            />
          </div>

          <div>
            <label
              htmlFor="reg-role"
              className="block text-[11px] font-medium uppercase tracking-wider text-[var(--text-secondary)] mb-1.5"
            >
              Role
            </label>
            <select
              id="reg-role"
              value={role}
              onChange={(e) => setRole(e.target.value as "user" | "analyst" | "admin")}
              disabled={loading}
              className="w-full rounded-lg border border-[var(--border)] bg-[#F2F5FA] px-3.5 py-2 text-sm text-[var(--brand-navy)] focus:border-[var(--accent-blue)] focus:bg-[var(--surface)] focus:outline-none focus:ring-1 focus:ring-[var(--accent-blue)] disabled:opacity-50"
            >
              <option value="analyst">Security Analyst</option>
              <option value="admin">SOC Administrator</option>
              <option value="user">Standard User</option>
            </select>
          </div>

          <div>
            <label
              htmlFor="reg-password"
              className="block text-[11px] font-medium uppercase tracking-wider text-[var(--text-secondary)] mb-1.5"
            >
              Password
            </label>
            <div className="relative">
              <input
                id="reg-password"
                type={showPassword ? "text" : "password"}
                autoComplete="new-password"
                required
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                placeholder="Minimum 6 characters"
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

          <div>
            <label
              htmlFor="reg-confirm-password"
              className="block text-[11px] font-medium uppercase tracking-wider text-[var(--text-secondary)] mb-1.5"
            >
              Confirm Password
            </label>
            <div className="relative">
              <input
                id="reg-confirm-password"
                type={showConfirmPassword ? "text" : "password"}
                autoComplete="new-password"
                required
                value={confirmPassword}
                onChange={(e) => setConfirmPassword(e.target.value)}
                placeholder="Re-enter password"
                disabled={loading}
                className="w-full rounded-lg border border-[var(--border)] bg-[#F2F5FA] px-3.5 py-2 pr-10 text-sm text-[var(--brand-navy)] placeholder-[#7E8CA4] focus:border-[var(--accent-blue)] focus:bg-[var(--surface)] focus:outline-none focus:ring-1 focus:ring-[var(--accent-blue)] disabled:opacity-50"
              />
              <button
                type="button"
                onClick={() => setShowConfirmPassword((prev) => !prev)}
                aria-label={showConfirmPassword ? "Hide confirm password" : "Show confirm password"}
                className="absolute right-3 top-1/2 -translate-y-1/2 text-[var(--text-secondary)] hover:text-[var(--brand-navy)]"
              >
                {showConfirmPassword ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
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
                Creating account...
              </>
            ) : (
              "Create Account"
            )}
          </button>
        </form>

        <div className="border-t border-[var(--border)] pt-4 text-center text-xs text-[var(--text-secondary)]">
          Already have an account?{" "}
          <Link to="/login" className="font-medium text-[var(--accent-blue)] hover:underline">
            Sign in
          </Link>
        </div>
      </div>
    </div>
  );
}
