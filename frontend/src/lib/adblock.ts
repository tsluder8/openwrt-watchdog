/**
 * Strict hostname pattern. Logged domains are attacker-influenced (any LAN
 * device can query any name), and commands built from them get pasted into a
 * root shell, so nothing outside this pattern may ever reach a command.
 */
export const VALID_DOMAIN_RE =
  /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/i;

/** Mirrors `LOCAL_DOMAIN_SUFFIXES` in `backend/app/domain_heuristics.py`. */
const LOCAL_TLDS = new Set([
  "arpa",
  "local",
  "lan",
  "localdomain",
  "home",
  "internal",
  "intranet",
  "corp",
  "invalid",
]);

/**
 * Router command that exempts `domain` from adblock-fast, or `null` when the
 * name is unsafe, an IP address, or local (never on a public blocklist).
 */
export function buildAdblockAllowCmd(domain: string): string | null {
  const clean = domain.trim().toLowerCase().replace(/\.+$/, "");
  if (clean.length > 253 || !VALID_DOMAIN_RE.test(clean)) return null;
  const tld = clean.slice(clean.lastIndexOf(".") + 1);
  if (/^\d+$/.test(tld) || LOCAL_TLDS.has(tld)) return null;
  return `service adblock-fast allow ${clean}`;
}
