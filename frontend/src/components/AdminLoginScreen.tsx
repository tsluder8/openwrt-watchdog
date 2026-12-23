import { useState, type FormEvent } from "react";
import { ApiError, api } from "../api";
import { SignInCard, StaySignedInOption } from "./SignInCard";

interface Props {
  notice?: string | null;
  onAuthenticated: () => void;
  onUseCode: () => void;
}

export function AdminLoginScreen({ notice, onAuthenticated, onUseCode }: Props) {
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
    <SignInCard subtitle="This dashboard requires sign-in." notice={notice} error={error}>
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

        <StaySignedInOption
          checked={staySignedIn}
          onChange={setStaySignedIn}
          disabled={submitting}
        />

        <button
          type="submit"
          disabled={submitting}
          className="w-full text-xs px-4 py-2 rounded-md bg-[var(--primary)] text-[var(--primary-fg)] font-medium hover:opacity-90 disabled:opacity-50 transition cursor-pointer"
        >
          {submitting ? "Signing in..." : "Sign In"}
        </button>
      </form>

      <div className="space-y-2 text-xs">
        <button
          type="button"
          onClick={onUseCode}
          disabled={submitting}
          className="w-full px-4 py-2 rounded-md bg-[var(--bg)] border border-[var(--border)] hover:border-[var(--primary)] disabled:opacity-50 transition cursor-pointer"
        >
          Use a code
        </button>
        <p className="text-[var(--muted)] leading-relaxed">
          No token here? On a device that is signed in, choose Settings → Add a
          device.
        </p>
      </div>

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
    </SignInCard>
  );
}
