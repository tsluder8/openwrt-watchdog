import type { HealthStatus, Overview } from "../api";
import type { PaletteTabKey } from "./commandPalette";
import type { SseConnectionState } from "./sseClient";

export type TabKey = PaletteTabKey;
export type DnsSubTab = "stream" | "analytics";
export type RefreshInterval = 0 | 10 | 30;
export type AuthState = "checking" | "authenticated" | "unauthenticated";
export type AlertFilter = "all" | "suspicious" | "worth_a_look" | "acknowledged";
export type TimeRange = "1h" | "24h" | "7d";

export const LOG_PAGE_SIZE = 100;

export const TAB_SECTION_LABELS: Record<TabKey, string> = {
  overview: "Overview",
  topology: "Topology",
  router: "Router & Wi-Fi",
  devices: "Devices",
  dns: "DNS",
  alerts: "Alerts",
  context: "Agent Context",
};

export function repairPush(): void {
  import("./webpush")
    .then((m) => m.repairBrowserPush())
    .catch(() => undefined);
}

export function formatTs(ts: string | null | undefined): string {
  if (!ts) return "never";
  return ts.replace("T", " ").slice(0, 19);
}

export function formatDbSize(bytes: number | undefined): string {
  if (bytes == null) return "-";
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

export interface CollectorStatusMeta {
  collectorStatus: string;
  collectorDotClass: string;
  collectorTooltip: string;
}

export function getCollectorStatusMeta(
  health: HealthStatus | null,
  overview: Overview | null,
  sseState: SseConnectionState
): CollectorStatusMeta {
  const collectorStatus =
    health?.collector_status ?? overview?.collector_status ?? "idle";
  const collectorDotClass =
    collectorStatus === "live"
      ? "bg-[var(--success)]"
      : collectorStatus === "stale"
      ? "bg-[var(--warning)]"
      : "bg-[var(--muted)]";
  const sseStatusLabel =
    sseState === "open"
      ? "live (/api/stream)"
      : sseState === "connecting"
      ? "connecting"
      : sseState === "paused"
      ? "paused (background)"
      : "polling fallback";
  const collectorTooltip = [
    `Collector: ${collectorStatus}`,
    `Realtime updates: ${sseStatusLabel}`,
    `Last syslog: ${formatTs(health?.last_syslog_at ?? overview?.last_syslog_at)}`,
    `Last lease sync: ${formatTs(health?.last_lease_sync_at ?? overview?.last_lease_sync_at)}`,
    `Last telemetry: ${formatTs(health?.last_telemetry_at ?? overview?.last_telemetry_at)}`,
    ...(health?.plain_ingest_enabled === false
      ? []
      : [`Dropped UDP datagrams: ${health?.syslog_dropped_datagrams ?? 0}`]),
    `SQLite DB size: ${formatDbSize(health?.db_size_bytes ?? overview?.db_size_bytes)}`,
  ].join("\n");

  return {
    collectorStatus,
    collectorDotClass,
    collectorTooltip,
  };
}
