import type { Overview, RouterStatusPayload } from "../api";
import type { TabKey } from "../lib/dashboardMeta";
import {
  formatRateBps,
  formatUptimeBrief,
  type WanThroughputSummary,
} from "../lib/topology";

interface KpiStripProps {
  overview: Overview | null;
  routerStatus: RouterStatusPayload | null;
  wanSummary: WanThroughputSummary;
  activeAlertCount: number;
  wifiClientCount: number;
  wiredDeviceCount: number;
  onSelectTab: (tab: TabKey) => void;
}

export function KpiStrip({
  overview,
  routerStatus,
  wanSummary,
  activeAlertCount,
  wifiClientCount,
  wiredDeviceCount,
  onSelectTab,
}: KpiStripProps) {
  const latestSnap = routerStatus?.latest ?? null;
  const wanProbes = routerStatus?.wan_probes ?? null;

  return (
    <section className="grid grid-cols-2 lg:grid-cols-4 gap-3">
      <button
        type="button"
        onClick={() => onSelectTab("router")}
        className="text-left bg-[var(--card)] border border-[var(--border)] hover:border-[var(--primary)]/60 rounded-lg p-3.5 transition cursor-pointer"
      >
        <div className="flex items-center justify-between gap-2 text-xs text-[var(--muted)]">
          <span>WAN & Throughput</span>
          <span
            className={`inline-flex items-center gap-1 text-[11px] font-medium ${
              latestSnap?.wan_up === false
                ? "text-[var(--error)]"
                : latestSnap?.wan_up === true
                ? "text-[var(--success)]"
                : "text-[var(--muted)]"
            }`}
          >
            <span
              className={`w-1.5 h-1.5 rounded-full ${
                latestSnap?.wan_up === false
                  ? "bg-[var(--error)]"
                  : latestSnap?.wan_up === true
                  ? "bg-[var(--success)]"
                  : "bg-[var(--muted)]"
              }`}
            />
            {latestSnap?.wan_up === false
              ? "Down"
              : latestSnap?.wan_up === true
              ? "Up"
              : "—"}
          </span>
        </div>
        <div className="mt-1 flex items-baseline gap-2 flex-wrap mono tabular-nums">
          <span className="text-lg font-semibold text-[var(--primary)]">
            ↓ {formatRateBps(wanSummary.currentRxBps)}
          </span>
          <span className="text-xs text-[var(--success)]">
            ↑ {formatRateBps(wanSummary.currentTxBps)}
          </span>
        </div>
        <div className="mt-0.5 text-[11px] text-[var(--muted)] mono tabular-nums truncate">
          {wanProbes?.avg_latency_ms != null
            ? `${wanProbes.avg_latency_ms.toFixed(1)} ms RTT`
            : "No probe RTT"}
          {wanProbes?.overall_uptime_pct != null
            ? ` • ${wanProbes.overall_uptime_pct.toFixed(1)}% 24h`
            : ""}
        </div>
      </button>

      <button
        type="button"
        onClick={() => onSelectTab("router")}
        className="text-left bg-[var(--card)] border border-[var(--border)] hover:border-[var(--primary)]/60 rounded-lg p-3.5 transition cursor-pointer"
      >
        <div className="flex items-center justify-between gap-2 text-xs text-[var(--muted)]">
          <span>Router Vitals</span>
          <span className="mono text-[11px]">
            up {formatUptimeBrief(latestSnap?.uptime_seconds)}
          </span>
        </div>
        <div className="mt-1 flex items-baseline gap-2.5 flex-wrap mono tabular-nums">
          <span className="text-lg font-semibold">
            {latestSnap?.load_1m != null ? latestSnap.load_1m.toFixed(2) : "—"}
            <span className="text-xs font-normal text-[var(--muted)]">
              {" "}
              load
            </span>
          </span>
          <span className="text-xs text-[var(--fg)]">
            {latestSnap?.mem_used_pct != null
              ? `${Math.round(latestSnap.mem_used_pct)}% RAM`
              : "— RAM"}
          </span>
        </div>
        <div className="mt-0.5 text-[11px] text-[var(--muted)] mono tabular-nums">
          SoC{" "}
          <span
            className={
              latestSnap?.temp_c != null && latestSnap.temp_c >= 75
                ? "text-[var(--error)]"
                : latestSnap?.temp_c != null && latestSnap.temp_c >= 60
                ? "text-[var(--warning)]"
                : "text-[var(--fg)]"
            }
          >
            {latestSnap?.temp_c != null
              ? `${latestSnap.temp_c.toFixed(1)}°C`
              : "—"}
          </span>
          {" • "}
          {(routerStatus?.wifi_radios ?? []).length} radios
        </div>
      </button>

      <button
        type="button"
        onClick={() => onSelectTab("devices")}
        className="text-left bg-[var(--card)] border border-[var(--border)] hover:border-[var(--primary)]/60 rounded-lg p-3.5 transition cursor-pointer"
      >
        <div className="flex items-center justify-between gap-2 text-xs text-[var(--muted)]">
          <span>LAN & Wi-Fi Clients</span>
          <span className="text-[11px] text-[var(--primary)]">
            Topology →
          </span>
        </div>
        <div className="mt-1 flex items-baseline gap-2 flex-wrap">
          <span className="text-lg font-semibold mono tabular-nums">
            <span className="text-[var(--success)]">
              {overview?.online_device_count ?? 0}
            </span>
            <span className="text-[var(--muted)] text-sm">
              {" "}
              / {overview?.device_count ?? 0}
            </span>
          </span>
          <span className="text-xs text-[var(--muted)]">online</span>
        </div>
        <div className="mt-0.5 text-[11px] text-[var(--muted)] mono tabular-nums">
          {wifiClientCount} Wi-Fi • {wiredDeviceCount} wired
          {(routerStatus?.wireguard_peers ?? []).length > 0
            ? ` • ${routerStatus?.wireguard_peers.length} WG`
            : ""}
        </div>
      </button>

      <button
        type="button"
        onClick={() => onSelectTab("alerts")}
        className="text-left bg-[var(--card)] border border-[var(--border)] hover:border-[var(--primary)]/60 rounded-lg p-3.5 transition cursor-pointer"
      >
        <div className="flex items-center justify-between gap-2 text-xs text-[var(--muted)]">
          <span>Active Alerts ({overview?.active_alert_window_hours ?? 6}h)</span>
          <span className="mono text-[11px]">
            {overview?.open_alerts ?? 0} total
          </span>
        </div>
        <div className="mt-1 flex items-baseline gap-2 flex-wrap">
          <span className="text-lg font-semibold mono tabular-nums">
            {activeAlertCount}
          </span>
          <span
            className={`text-xs ${
              (overview?.recent_infra_suspicious_open ?? 0) > 0
                ? "text-[var(--error)]"
                : (overview?.recent_suspicious_open ?? 0) > 0
                ? "text-[var(--warning)]"
                : "text-[var(--success)]"
            }`}
          >
            {overview?.recent_suspicious_open ?? 0} suspicious
          </span>
        </div>
        <div className="mt-0.5 text-[11px] text-[var(--muted)] mono tabular-nums">
          DNS: {(overview?.queries_24h ?? 0).toLocaleString()} (24h) •{" "}
          {overview?.cache_hit_pct ?? 0}% cached
        </div>
      </button>
    </section>
  );
}
