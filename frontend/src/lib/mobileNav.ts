import type { PaletteTabKey } from "./commandPalette";

export type MobilePrimaryTabKey = "overview" | "router" | "devices" | "alerts";
export type MobileOverflowTabKey = "topology" | "dns" | "context";
export type AlertBadgeTone = "none" | "warning" | "error";

export const MOBILE_PRIMARY_TABS: readonly MobilePrimaryTabKey[] = [
  "overview",
  "router",
  "devices",
  "alerts",
];

export const MOBILE_OVERFLOW_TABS: readonly MobileOverflowTabKey[] = [
  "topology",
  "dns",
  "context",
];

export const DESKTOP_RAIL_TABS: readonly PaletteTabKey[] = [
  "overview",
  "topology",
  "router",
  "devices",
  "dns",
  "alerts",
  "context",
];

export interface MobileTabMeta {
  key: PaletteTabKey;
  shortLabel: string;
  fullLabel: string;
  sheetDescription: string;
}

export const MOBILE_TAB_META: Record<PaletteTabKey, MobileTabMeta> = {
  overview: {
    key: "overview",
    shortLabel: "Overview",
    fullLabel: "Overview",
    sheetDescription: "Health score, WAN throughput & activity",
  },
  router: {
    key: "router",
    shortLabel: "Router",
    fullLabel: "Router & Wi-Fi",
    sheetDescription: "CPU load, RAM, SoC temp & Wi-Fi radios",
  },
  devices: {
    key: "devices",
    shortLabel: "Devices",
    fullLabel: "Devices",
    sheetDescription: "Online LAN & Wi-Fi client roster",
  },
  alerts: {
    key: "alerts",
    shortLabel: "Alerts",
    fullLabel: "Alerts",
    sheetDescription: "Suspicious & worth-a-look detections",
  },
  topology: {
    key: "topology",
    shortLabel: "Topology",
    fullLabel: "Topology",
    sheetDescription: "WAN, radios, switches & WireGuard tree",
  },
  dns: {
    key: "dns",
    shortLabel: "DNS",
    fullLabel: "DNS",
    sheetDescription: "Live query stream, timeline & analytics",
  },
  context: {
    key: "context",
    shortLabel: "Context",
    fullLabel: "Agent Context",
    sheetDescription: "NETWORK_CONTEXT.md for AI inspection",
  },
};

export function isOverflowTab(tab: PaletteTabKey): tab is MobileOverflowTabKey {
  return (MOBILE_OVERFLOW_TABS as readonly string[]).includes(tab);
}

export function getMoreButtonLabel(activeTab: PaletteTabKey): string {
  return isOverflowTab(activeTab) ? MOBILE_TAB_META[activeTab].shortLabel : "More";
}

export function formatAlertBadgeCount(count: number): string | null {
  if (!Number.isFinite(count) || count <= 0) return null;
  const rounded = Math.floor(count);
  if (rounded <= 0) return null;
  return rounded > 99 ? "99+" : String(rounded);
}

export function getAlertBadgeTone(opts: {
  activeAlertCount: number;
  recentInfraSuspiciousOpen?: number;
}): AlertBadgeTone {
  if (opts.activeAlertCount <= 0) return "none";
  if ((opts.recentInfraSuspiciousOpen ?? 0) > 0) return "error";
  return "warning";
}
