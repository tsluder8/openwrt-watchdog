/** Owners of the default probe targets (`DEFAULT_WAN_PROBE_TARGETS` in the backend). */
const PROBE_NAMES: Record<string, string> = {
  "104.16.132.229": "Cloudflare",
  "151.101.1.69": "Fastly",
};

/** e.g. "Cloudflare" for a default target; custom targets keep their raw address. */
export function probeLabel(target: string): string {
  return PROBE_NAMES[target.replace(/:\d+$/, "")] ?? target;
}
