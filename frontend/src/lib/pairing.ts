import { isLocalHostname } from "./openAccess.ts";

/** Same as in backend/app/pairing.py; leaves out look-alike characters. */
export const CODE_ALPHABET = "23456789ACDEFHJKMNPQRTVWXY";
export const CODE_LENGTH = 8;

const FRAGMENT = "#pair=";

/** Accept lower case, spaces, and dashes. Null if it cannot be a code. */
export function normalizeCode(raw: string): string | null {
  const code = raw.replace(/[\s\-\u2010-\u2015]/g, "").toUpperCase();
  const valid =
    code.length === CODE_LENGTH &&
    [...code].every((c) => CODE_ALPHABET.includes(c));
  return valid ? code : null;
}

/** ACDE2345 -> ACDE-2345 */
export function formatCode(code: string): string {
  return `${code.slice(0, 4)}-${code.slice(4)}`;
}

/** The code is in the fragment, which browsers never send to a server. */
export function buildPairingLink(origin: string, code: string): string {
  return `${origin}/${FRAGMENT}${code}`;
}

/**
 * Read the code from the address and remove it there and from this tab's history.
 * Only the page keeps it, until the user confirms.
 */
export function takePairingCode(
  location: Pick<Location, "hash" | "pathname" | "search"> = window.location,
  history: Pick<History, "state" | "replaceState"> = window.history
): string | null {
  if (!location.hash.startsWith(FRAGMENT)) return null;
  const code = normalizeCode(location.hash.slice(FRAGMENT.length));
  history.replaceState(history.state, "", location.pathname + location.search);
  return code;
}

/**
 * Addresses another device can use: the one this page was opened with or, if that
 * works only on this computer, the configured HTTPS ones.
 */
export function phoneAddresses(
  location: Pick<Location, "origin" | "hostname">,
  configured: string[]
): string[] {
  return isLocalHostname(location.hostname) ? configured : [location.origin];
}

export function formatCountdown(seconds: number): string {
  const left = Math.max(0, Math.ceil(seconds));
  return `${Math.floor(left / 60)}:${String(left % 60).padStart(2, "0")}`;
}
