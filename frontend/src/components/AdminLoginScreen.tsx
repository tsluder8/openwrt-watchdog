import { useState, type FormEvent } from "react";
import { ApiError, api } from "../api";

interface Props {
  notice?: string | null;
  onAuthenticated: () => void;
}

export function AdminLoginScreen({ notice, onAuthenticated }: Props) {
  const [token, setToken] = useState("");
  const [staySignedIn, setStaySignedIn] = useState(false);
  const [showToken, setShowToken] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    const trimmed = token.trim();
    if (!trimmed) {
      setError("Enter the admin token.");
      return;
    }

    setSubmitting(true);
    setError(null);
    try {
      const session = await api.login(trimmed, staySignedIn);
      if (session.authenticated) {
        setToken("");
        onAuthenticated();
      } else {
        setError("Authentication failed.");
      }
    } catch (err) {
      if (err instanceof ApiError) {
        setError(err.detail);
      } else {
        setError((err as Error).message || "Unable to sign in.");
      }
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="min-h-screen bg-[var(--bg)] text-[var(--fg)] flex items-center justify-center p-4">
      <div className="w-full max-w-md bg-[var(--card)] border border-[var(--border)] rounded-xl p-6 space-y-5 shadow-2xl">
        <div className="flex items-center gap-3">
          <img src="/icons/watchdog-192.png" alt="" className="w-10 h-10 shrink-0" />
          <div className="min-w-0">
            <h1 className="text-sm font-semibold tracking-tight">
              OpenWrt Watchdog
            </h1>
            <p className="text-xs text-[var(--muted)]">
              This dashboard requires sign-in.
            </p>
          </div>
        </div>

        {notice && !error && (
          <div className="px-3 py-2 rounded-md bg-[var(--warning)]/10 border border-[var(--warning)]/30 text-xs text-[var(--warning)]">
            {notice}
          </div>
        )}

        {error && (
          <div
            role="alert"
            className="px-3 py-2 rounded-md bg-[var(--error)]/10 border border-[var(--error)]/30 text-xs text-[var(--error)]"
          >
            {error}
          </div>
        )}

        <form onSubmit={handleSubmit} className="space-y-4">
          <label className="block space-y-1.5 text-xs">
            <span className="text-[var(--muted)]">
              Admin token
            </span>
            <div className="relative">
              <input
                type={showToken ? "text" : "password"}
                value={token}
                onChange={(e) => setToken(e.target.value)}
                autoComplete="current-password"
                autoFocus
                disabled={submitting}
                placeholder="Paste admin token"
                className="w-full px-3 py-2 pr-16 rounded-md bg-[var(--bg)] border border-[var(--border)] text-xs text-[var(--fg)] mono placeholder:text-[var(--muted)] focus:outline-none focus:border-[var(--primary)] disabled:opacity-60"
              />
              <button
                type="button"
                onClick={() => setShowToken((s) => !s)}
                className="absolute right-2 top-1/2 -translate-y-1/2 text-xs px-2 py-0.5 rounded text-[var(--muted)] hover:text-[var(--fg)] cursor-pointer"
              >
                {showToken ? "Hide" : "Show"}
              </button>
            </div>
          </label>

          <label className="flex items-start gap-2.5 text-xs cursor-pointer">
            <input
              type="checkbox"
              checked={staySignedIn}
              onChange={(e) => setStaySignedIn(e.target.checked)}
              disabled={submitting}
              className="mt-0.5 accent-[var(--primary)] cursor-pointer"
            />
            <span className="space-y-0.5">
              <span className="block">Stay signed in on this device</span>
              <span className="block text-[var(--muted)]">
                Lasts 30 days after you last use it, up to 180 days. Otherwise
                you are signed out after 12 hours.
              </span>
            </span>
          </label>

          <button
            type="submit"
            disabled={submitting}
            className="w-full text-xs px-4 py-2 rounded-md bg-[var(--primary)] text-[var(--primary-fg)] font-medium hover:opacity-90 disabled:opacity-50 transition cursor-pointer"
          >
            {submitting ? "Signing in..." : "Sign In"}
          </button>
        </form>

        <p className="text-xs text-[var(--muted)] leading-relaxed">
          To get the token, run this in the Watchdog folder on the computer
          running it. Add <code className="mono">--copy</code> to copy it
          instead of showing it.
          <code className="mono block mt-1.5 px-3 py-2 rounded-md bg-[var(--bg)] border border-[var(--border)] text-[var(--fg)] select-all break-all">
            ./scripts/show-admin-token.sh
          </code>
        </p>

        <p className="text-xs text-[var(--muted)] leading-relaxed">
          Your token is exchanged for an{" "}
          <code className="mono">HttpOnly</code> same-origin session cookie and
          is never stored in browser storage.
        </p>
      </div>
    </div>
  );
}
