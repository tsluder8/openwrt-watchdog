import { useState, type FormEvent } from "react";
import { ApiError, api } from "../api";
import { formatCode, normalizeCode } from "../lib/pairing";
import { SignInCard, StaySignedInOption } from "./SignInCard";

interface Props {
  /** Code from the opened link, or null to have the user type one. */
  linkCode: string | null;
  host: string;
  onAuthenticated: () => void;
  onAlreadySignedIn: () => void;
  onBack: () => void;
}

const PRIMARY_BUTTON =
  "w-full text-xs px-4 py-2 rounded-md bg-[var(--primary)] text-[var(--primary-fg)] font-medium hover:opacity-90 disabled:opacity-50 transition cursor-pointer";

export function PairDeviceScreen({
  linkCode,
  host,
  onAuthenticated,
  onAlreadySignedIn,
  onBack,
}: Props) {
  // A link that did not work leaves the field to type another code.
  const [confirming, setConfirming] = useState(linkCode !== null);
  const [typed, setTyped] = useState("");
  const [staySignedIn, setStaySignedIn] = useState(true);
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    const code = confirming ? linkCode : normalizeCode(typed);
    if (!code) {
      setError("Enter the 8 letters and numbers shown on the other device.");
      return;
    }
    setSubmitting(true);
    setError(null);
    try {
      await api.redeemPairingCode(code, staySignedIn);
      onAuthenticated();
    } catch (err) {
      if (err instanceof ApiError && err.status === 409) {
        onAlreadySignedIn();
        return;
      }
      if (err instanceof ApiError) {
        setError(err.detail);
        if (err.status === 401 || err.status === 429) setConfirming(false);
      } else {
        setError((err as Error).message || "Unable to sign in.");
      }
      setSubmitting(false);
    }
  };

  return (
    <SignInCard
      subtitle={confirming ? "Sign in on this device?" : "Sign in with a code"}
      error={error}
    >
      <form onSubmit={handleSubmit} className="space-y-4 text-xs">
        {confirming && linkCode ? (
          <>
            <dl className="px-3 py-2 rounded-md bg-[var(--bg)] border border-[var(--border)] space-y-1">
              <div className="flex justify-between gap-3">
                <dt className="text-[var(--muted)]">Address</dt>
                <dd className="mono break-all text-right">{host}</dd>
              </div>
              <div className="flex justify-between gap-3">
                <dt className="text-[var(--muted)]">Code</dt>
                <dd className="mono">{formatCode(linkCode)}</dd>
              </div>
            </dl>
            <p className="leading-relaxed">
              Continue only if you just made this code yourself, and your other
              device shows the same one. If someone sent you this link, cancel.
            </p>
          </>
        ) : (
          <label className="block space-y-1.5">
            <span className="block text-[var(--muted)] leading-relaxed">
              On a device that is signed in, open Settings → Add a device. Type the
              code it shows:
            </span>
            <input
              type="text"
              value={typed}
              onChange={(e) => setTyped(e.target.value)}
              autoFocus
              autoComplete="one-time-code"
              autoCapitalize="characters"
              autoCorrect="off"
              spellCheck={false}
              maxLength={32}
              disabled={submitting}
              aria-label="Code"
              placeholder="XXXX-XXXX"
              className="w-full px-3 py-2 rounded-md bg-[var(--bg)] border border-[var(--border)] text-base text-center tracking-widest uppercase text-[var(--fg)] mono placeholder:text-[var(--muted)] focus:outline-none focus:border-[var(--primary)] disabled:opacity-60"
            />
          </label>
        )}

        <StaySignedInOption
          checked={staySignedIn}
          onChange={setStaySignedIn}
          disabled={submitting}
        />

        <div className="space-y-2">
          <button type="submit" disabled={submitting} className={PRIMARY_BUTTON}>
            {submitting ? "Signing in..." : "Sign In"}
          </button>
          <button
            type="button"
            onClick={onBack}
            disabled={submitting}
            className="w-full px-4 py-2 rounded-md bg-[var(--bg)] border border-[var(--border)] hover:border-[var(--primary)] disabled:opacity-50 transition cursor-pointer"
          >
            {confirming ? "Cancel" : "Use the admin token instead"}
          </button>
        </div>
      </form>
    </SignInCard>
  );
}

export function AlreadySignedIn({ onContinue }: { onContinue: () => void }) {
  return (
    <SignInCard subtitle="This browser is already signed in.">
      <p className="text-xs leading-relaxed">
        Nothing was changed, and the code was not used. To add another device, scan
        the code with that device. To use it here, sign out first.
      </p>
      <button type="button" onClick={onContinue} className={PRIMARY_BUTTON}>
        Open dashboard
      </button>
    </SignInCard>
  );
}
