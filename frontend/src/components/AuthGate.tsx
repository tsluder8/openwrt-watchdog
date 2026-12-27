import { AdminLoginScreen } from "./AdminLoginScreen";
import { AlreadySignedIn, PairDeviceScreen } from "./PairDeviceScreen";
import type { AuthState } from "../lib/dashboardMeta";

interface AuthGateProps {
  sessionError: string | null;
  authState: AuthState;
  adminAuthEnabled: boolean;
  authNotice: string | null;
  pairing: { code: string | null } | null;
  onRetrySession: () => void;
  onAuthenticated: () => void;
  onSetPairing: (next: { code: string | null } | null) => void;
}

export function AuthGate({
  sessionError,
  authState,
  adminAuthEnabled,
  authNotice,
  pairing,
  onRetrySession,
  onAuthenticated,
  onSetPairing,
}: AuthGateProps) {
  if (sessionError) {
    return (
      <div className="min-h-screen bg-[var(--bg)] text-[var(--fg)] flex items-center justify-center p-4">
        <div className="w-full max-w-md bg-[var(--card)] border border-[var(--border)] rounded-xl p-6 space-y-4">
          <h1 className="text-sm font-semibold">
            Unable to connect to Watchdog API
          </h1>
          <p className="text-xs text-[var(--muted)] mono break-words">
            {sessionError}
          </p>
          <button
            onClick={onRetrySession}
            className="text-xs px-3.5 py-1.5 rounded-md bg-[var(--primary)] text-[var(--primary-fg)] font-medium hover:opacity-90 transition cursor-pointer"
          >
            Retry
          </button>
        </div>
      </div>
    );
  }

  if (authState === "checking") {
    return (
      <div className="min-h-screen bg-[var(--bg)] text-[var(--muted)] flex items-center justify-center text-xs">
        Checking session...
      </div>
    );
  }

  if (authState === "unauthenticated") {
    return pairing ? (
      <PairDeviceScreen
        key={pairing.code}
        linkCode={pairing.code}
        host={window.location.host}
        onAuthenticated={onAuthenticated}
        onAlreadySignedIn={onRetrySession}
        onBack={() => onSetPairing(null)}
      />
    ) : (
      <AdminLoginScreen
        notice={authNotice}
        onAuthenticated={onAuthenticated}
        onUseCode={() => onSetPairing({ code: null })}
      />
    );
  }

  if (pairing?.code && adminAuthEnabled) {
    return <AlreadySignedIn onContinue={() => onSetPairing(null)} />;
  }

  return null;
}
