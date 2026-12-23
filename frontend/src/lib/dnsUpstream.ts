import type {
  DnsEncryption,
  RouterStatusPayload,
  UpstreamTransport,
} from "../api";
import { TONES } from "./adblockStatus.ts";

/** e.g. "Cloudflare (DoH)", "1.1.1.1 (unencrypted)", or the raw value if unknown. */
export function upstreamLabel(
  upstream: string,
  provider?: string | null,
  transport?: UpstreamTransport
): string {
  if (provider && transport === "doh") return `${provider} (DoH)`;
  if (upstream && transport === "plain") return `${upstream} (unencrypted)`;
  return upstream;
}

export interface EncryptionBadge {
  label: string;
  hint: string;
  /** Visible explanation (no hover on phones); empty when all is well. */
  reason: string;
  cls: string;
  /** e.g. "Cloudflare, Quad9"; empty when no DoH traffic was seen. */
  providers: string;
}

const STATES: Record<
  DnsEncryption["state"],
  { label: string; reason: string; cls: string }
> = {
  encrypted: { label: "Encrypted", reason: "", cls: TONES.success },
  mixed: {
    label: "Mixed",
    reason: "Some recent lookups did not go through the DoH proxy.",
    cls: TONES.warning,
  },
  unencrypted: {
    label: "Unencrypted",
    reason: "https-dns-proxy is installed, but recent lookups went out as plain DNS.",
    cls: TONES.error,
  },
  unknown: {
    label: "Unknown",
    reason: "Recent lookups went to a local resolver that is not a known DoH listener.",
    cls: TONES.muted,
  },
  no_data: {
    label: "No recent lookups",
    reason: "",
    cls: TONES.muted,
  },
};

/** Encrypted-DNS badge, or `null` when the router does not report https-dns-proxy. */
export function dnsEncryptionBadge(
  routerStatus: RouterStatusPayload | null | undefined
): EncryptionBadge | null {
  const enc = routerStatus?.dns_encryption;
  if (!enc) return null;
  if (routerStatus?.telemetry_stale) {
    const reason =
      "Router telemetry is more than 10 minutes old, so the current DoH setup is not known.";
    return { label: "Stale", hint: reason, reason, cls: TONES.warning, providers: "" };
  }
  const state = STATES[enc.state] ?? STATES.unknown;
  const counts = [
    `${enc.doh} over DoH`,
    enc.plain > 0 && `${enc.plain} unencrypted`,
    enc.unknown > 0 && `${enc.unknown} to other local resolvers`,
  ].filter(Boolean);
  return {
    ...state,
    providers: enc.providers.join(", "),
    hint:
      enc.state === "no_data"
        ? `No forwarded lookups in the last ${enc.window_minutes} minutes.`
        : `Most recent forwarded lookups (last ${enc.window_minutes} minutes): ${counts.join(", ")}.`,
  };
}
