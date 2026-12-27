import { useCallback, useEffect, useRef, useState } from "react";
import { api, setUnauthorizedHandler } from "../api";
import { repairPush, type AuthState } from "../lib/dashboardMeta";
import { takePairingCode } from "../lib/pairing";

interface UseAuthSessionOptions {
  initialPairingCode?: string | null;
  onClearData: () => void;
  onApiError: (err: unknown, prefix: string) => void;
}

export function useAuthSession({
  initialPairingCode = null,
  onClearData,
  onApiError,
}: UseAuthSessionOptions) {
  const [authState, setAuthState] = useState<AuthState>("checking");
  const [adminAuthEnabled, setAdminAuthEnabled] = useState(false);
  const signedOutRef = useRef(false);
  const [authNotice, setAuthNotice] = useState<string | null>(null);
  const [sessionError, setSessionError] = useState<string | null>(null);
  // Signing in with a one-time code: from a link, or typed when `code` is null.
  const [pairing, setPairing] = useState<{ code: string | null } | null>(
    initialPairingCode ? { code: initialPairingCode } : null
  );

  const onClearDataRef = useRef(onClearData);
  onClearDataRef.current = onClearData;

  const checkSession = useCallback(async () => {
    setAuthState("checking");
    setSessionError(null);
    try {
      const session = await api.getAuthSession();
      setAdminAuthEnabled(session.admin_auth_enabled);
      if (session.authenticated) signedOutRef.current = false;
      setAuthState(session.authenticated ? "authenticated" : "unauthenticated");
    } catch (e) {
      setSessionError(
        e instanceof Error ? e.message : "Unable to reach Watchdog API"
      );
    }
  }, []);

  useEffect(() => {
    checkSession();
  }, [checkSession]);

  // A link opened in a tab that already shows Watchdog does not reload the page.
  useEffect(() => {
    const onHashChange = () => {
      const code = takePairingCode();
      if (code) setPairing({ code });
    };
    window.addEventListener("hashchange", onHashChange);
    return () => window.removeEventListener("hashchange", onHashChange);
  }, []);

  useEffect(() => {
    setUnauthorizedHandler(() => {
      // Requests still running at sign-out also fail; keep the "Signed out" notice.
      if (signedOutRef.current) return;
      onClearDataRef.current();
      setAdminAuthEnabled(true);
      setAuthNotice("Your admin session expired. Sign in again to continue.");
      setAuthState("unauthenticated");
    });
    return () => setUnauthorizedHandler(null);
  }, []);

  // Notifications stop if the browser replaced its subscription while signed out.
  useEffect(() => {
    if (authState === "authenticated") repairPush();
  }, [authState]);

  const handleAuthenticated = useCallback(() => {
    signedOutRef.current = false;
    setAuthNotice(null);
    setPairing(null);
    setAuthState("authenticated");
  }, []);

  const showSignedOut = useCallback((notice: string) => {
    signedOutRef.current = true;
    onClearDataRef.current();
    setAuthNotice(notice);
    setAuthState("unauthenticated");
  }, []);

  const handleLogout = useCallback(async () => {
    try {
      await api.logout();
    } catch (e) {
      // The session is still valid, so do not claim otherwise.
      onApiError(e, "Sign out failed");
      return;
    }
    showSignedOut("Signed out.");
  }, [onApiError, showSignedOut]);

  return {
    authState,
    adminAuthEnabled,
    authNotice,
    sessionError,
    pairing,
    setPairing,
    checkSession,
    handleAuthenticated,
    showSignedOut,
    handleLogout,
  };
}
