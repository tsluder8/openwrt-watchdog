const DISMISSED_KEY = "watchdog:open-access-notice-dismissed";

/** True when the page was opened on the Watchdog computer itself. */
export function isLocalHostname(hostname: string): boolean {
  const host = hostname.toLowerCase().replace(/^\[|\]$/g, "");
  return (
    host === "localhost" ||
    host.endsWith(".localhost") ||
    host === "::1" ||
    host === "0.0.0.0" ||
    /^127\.\d{1,3}\.\d{1,3}\.\d{1,3}$/.test(host)
  );
}

/** Warn only when other devices can open the dashboard and nobody has to sign in. */
export function shouldShowOpenAccessNotice(
  hostname: string,
  adminAuthEnabled: boolean,
  dismissed: boolean
): boolean {
  return !adminAuthEnabled && !dismissed && !isLocalHostname(hostname);
}

// Storage can throw when the browser blocks it; the notice then just comes back.
export function readNoticeDismissed(): boolean {
  try {
    return window.localStorage.getItem(DISMISSED_KEY) === "1";
  } catch {
    return false;
  }
}

export function saveNoticeDismissed(): void {
  try {
    window.localStorage.setItem(DISMISSED_KEY, "1");
  } catch {
    // Dismissed for this visit only.
  }
}
