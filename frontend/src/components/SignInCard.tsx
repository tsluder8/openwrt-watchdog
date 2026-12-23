import type { ReactNode } from "react";

interface CardProps {
  subtitle: string;
  notice?: string | null;
  error?: string | null;
  children: ReactNode;
}

/** Page layout shared by every way to sign in. */
export function SignInCard({ subtitle, notice, error, children }: CardProps) {
  return (
    <div className="min-h-screen bg-[var(--bg)] text-[var(--fg)] flex items-center justify-center p-4">
      <div className="w-full max-w-md bg-[var(--card)] border border-[var(--border)] rounded-xl p-6 space-y-5 shadow-2xl">
        <div className="flex items-center gap-3">
          <img src="/icons/watchdog-192.png" alt="" className="w-10 h-10 shrink-0" />
          <div className="min-w-0">
            <h1 className="text-sm font-semibold tracking-tight">
              OpenWrt Watchdog
            </h1>
            <p className="text-xs text-[var(--muted)]">{subtitle}</p>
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

        {children}
      </div>
    </div>
  );
}

interface StayProps {
  checked: boolean;
  onChange: (checked: boolean) => void;
  disabled: boolean;
}

export function StaySignedInOption({ checked, onChange, disabled }: StayProps) {
  return (
    <label className="flex items-start gap-2.5 text-xs cursor-pointer">
      <input
        type="checkbox"
        checked={checked}
        onChange={(e) => onChange(e.target.checked)}
        disabled={disabled}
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
  );
}
