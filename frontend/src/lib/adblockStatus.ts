import type { RouterStatusPayload } from "../api";

export type AdblockBadgeState =
  | "active"
  | "updating"
  | "problem"
  | "off"
  | "stale"
  | "unknown";

export interface AdblockBadge {
  state: AdblockBadgeState;
  /** Always shown next to the colour, so state never depends on colour alone. */
  label: string;
  hint: string;
  /** Visible explanation (no hover on phones); empty for the normal states. */
  reason: string;
  cls: string;
  /** e.g. "142,310 domains"; empty when the count is unknown or not meaningful. */
  domains: string;
  /** e.g. "List built 3h ago"; empty when unknown. */
  listAge: string;
}

export const TONES = {
  success:
    "bg-[var(--success)]/15 text-[var(--success)] border-[var(--success)]/30",
  warning:
    "bg-[var(--warning)]/15 text-[var(--warning)] border-[var(--warning)]/30",
  error: "bg-[var(--error)]/15 text-[var(--error)] border-[var(--error)]/30",
  muted: "bg-[var(--bg)] text-[var(--muted)] border-[var(--border)]",
};

const UPDATING_STATUSES = new Set([
  "starting",
  "restarting",
  "reloading",
  "downloading",
  "processing",
  "waiting",
]);

export function formatAge(iso: string | null, nowMs: number): string {
  const then = iso ? Date.parse(iso) : NaN;
  if (!Number.isFinite(then)) return "";
  const s = Math.max(0, Math.floor((nowMs - then) / 1000));
  if (s < 60) return "just now";
  if (s < 3600) return `${Math.floor(s / 60)}m ago`;
  if (s < 86400) return `${Math.floor(s / 3600)}h ago`;
  return `${Math.floor(s / 86400)}d ago`;
}

function deriveState(
  adblock: NonNullable<NonNullable<RouterStatusPayload["latest"]>["adblock"]>,
  telemetryStale: boolean
): Pick<AdblockBadge, "state" | "label" | "hint" | "cls"> {
  if (telemetryStale) {
    return {
      state: "stale",
      label: "Stale",
      hint: "Router telemetry is more than 10 minutes old, so the current adblock-fast state is not known.",
      cls: TONES.warning,
    };
  }
  if (adblock.enabled === false) {
    return {
      state: "off",
      label: "Off",
      hint: "adblock-fast is installed but disabled.",
      cls: TONES.muted,
    };
  }
  if (adblock.enabled === true) {
    if (UPDATING_STATUSES.has(adblock.status)) {
      return {
        state: "updating",
        label: "Updating",
        hint: `adblock-fast is ${adblock.status}.`,
        cls: TONES.warning,
      };
    }
    if (adblock.status === "fail" || adblock.status === "stopped") {
      return {
        state: "problem",
        label: "Problem",
        hint:
          adblock.status === "fail"
            ? "adblock-fast failed to start."
            : "adblock-fast is enabled but not running.",
        cls: TONES.error,
      };
    }
    if (adblock.status === "success" && adblock.entries === 0) {
      return {
        state: "problem",
        label: "Problem",
        hint: "adblock-fast is running but its block list is empty.",
        cls: TONES.error,
      };
    }
    if (adblock.status === "success" && adblock.entries != null) {
      return {
        state: "active",
        label: "Active",
        hint: "adblock-fast is running.",
        cls: TONES.success,
      };
    }
  }
  return {
    state: "unknown",
    label: "Unknown",
    hint: "The router did not report a recognised adblock-fast status.",
    cls: TONES.muted,
  };
}

/**
 * Badge for the latest router snapshot, or `null` when adblock-fast is not
 * installed or the router's shipper does not report it yet.
 */
export function adblockBadge(
  routerStatus: RouterStatusPayload | null | undefined,
  nowMs: number = Date.now()
): AdblockBadge | null {
  const adblock = routerStatus?.latest?.adblock;
  if (!adblock) return null;

  const base = deriveState(adblock, Boolean(routerStatus?.telemetry_stale));
  const age = formatAge(adblock.list_updated_at, nowMs);
  const details = [
    base.hint,
    adblock.version && `Version ${adblock.version}.`,
    adblock.dns && `Backend: ${adblock.dns}.`,
    age &&
      "List age is when the router last wrote its block list file; unpacking a saved list at boot or allowing a domain also resets it.",
  ];
  return {
    ...base,
    reason:
      base.state === "active" || base.state === "off" ? "" : base.hint,
    hint: details.filter(Boolean).join(" "),
    domains:
      adblock.entries != null && base.state !== "off"
        ? `${adblock.entries.toLocaleString("en-US")} ${
            adblock.entries === 1 ? "domain" : "domains"
          }`
        : "",
    listAge: age ? `List built ${age}` : "",
  };
}
