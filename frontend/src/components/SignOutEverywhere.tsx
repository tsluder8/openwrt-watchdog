import { useState } from "react";
import { ApiError, api } from "../api";

interface Props {
  adminAuthEnabled: boolean;
  onSignedOut: () => void;
}

export function SignOutEverywhere({ adminAuthEnabled, onSignedOut }: Props) {
  const [confirming, setConfirming] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  if (!adminAuthEnabled) return null;

  const handleSignOut = async () => {
    setBusy(true);
    setError(null);
    try {
      await api.logoutEverywhere();
      onSignedOut();
    } catch (e) {
      // An expired session already brings up the sign-in page.
      if (e instanceof ApiError && e.status === 401) return;
      setError(`Could not sign out: ${(e as Error).message}`);
      setBusy(false);
    }
  };

  const buttonClass =
    "text-xs px-3 py-1.5 rounded-md bg-[var(--bg)] border border-[var(--border)] transition cursor-pointer disabled:opacity-50";

  return (
    <div className="space-y-3 pt-4 border-t border-[var(--border)]">
      <div className="space-y-1">
        <h4 className="text-xs font-semibold text-[var(--muted)] uppercase tracking-wider">
          Sign-in
        </h4>
        <p className="text-[11px] text-[var(--muted)]">
          Sign out every browser and phone, including this one, and cancel open
          device codes. You need the admin token to sign in again. Notifications keep working.
        </p>
      </div>
      {error && (
        <div role="alert" className="text-[11px] text-[var(--error)]">
          {error}
        </div>
      )}
      <div className="flex flex-wrap gap-2">
        <button
          type="button"
          disabled={busy}
          onClick={confirming ? handleSignOut : () => setConfirming(true)}
          className={`${buttonClass} text-[var(--error)] hover:border-[var(--error)]`}
        >
          {busy
            ? "Signing out..."
            : confirming
            ? "Yes, sign out everywhere"
            : "Sign out everywhere"}
        </button>
        {confirming && !busy && (
          <button
            type="button"
            onClick={() => setConfirming(false)}
            className={`${buttonClass} hover:border-[var(--primary)]`}
          >
            Keep signed in
          </button>
        )}
      </div>
    </div>
  );
}
