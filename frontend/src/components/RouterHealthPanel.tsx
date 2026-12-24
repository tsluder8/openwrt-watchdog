import type {
  LogUploads,
  RouterEthPort,
  RouterReleaseStatus,
  RouterStatusPayload,
  WanExposure,
  WifiStatusPayload,
} from "../api";
import { adblockBadge } from "../lib/adblockStatus";
import { probeLabel } from "../lib/wanProbe";
import { RouterUploadsCard } from "./RouterUploadsCard";

interface Props {
  routerStatus: RouterStatusPayload | null;
  uploads: LogUploads | null;
  wifi: WifiStatusPayload | null;
  simulatorEnabled: boolean;
  busy: boolean;
  onSimulate: () => void;
  onSelectDevice: (mac: string) => void;
}

function formatUptime(seconds: number | null | undefined): string {
  if (seconds == null || seconds < 0) return "-";
  const d = Math.floor(seconds / 86400);
  const h = Math.floor((seconds % 86400) / 3600);
  const m = Math.floor((seconds % 3600) / 60);
  if (d > 0) return `${d}d ${h}h ${m}m`;
  if (h > 0) return `${h}h ${m}m`;
  return `${m}m`;
}

function formatRate(bps: number | null | undefined): string {
  if (bps == null || !Number.isFinite(bps)) return "-";
  if (bps >= 1_000_000_000) return `${(bps / 1_000_000_000).toFixed(2)} Gbps`;
  if (bps >= 1_000_000) return `${(bps / 1_000_000).toFixed(2)} Mbps`;
  if (bps >= 1_000) return `${(bps / 1_000).toFixed(1)} Kbps`;
  return `${Math.round(bps)} bps`;
}

function formatLinkSpeed(mbps: number | null | undefined): string {
  if (mbps == null || !Number.isFinite(mbps) || mbps <= 0) return "Speed N/A";
  if (mbps >= 1000) {
    const gbps = mbps / 1000;
    return `${Number.isInteger(gbps) ? gbps : gbps.toFixed(1)} Gbps`;
  }
  return `${Math.round(mbps)} Mbps`;
}

function formatPerMin(rate: number | null | undefined): string {
  if (rate == null || !Number.isFinite(rate)) return "";
  return `${rate >= 10 ? Math.round(rate) : rate.toFixed(1)}/m`;
}

function ethPortBadgeMeta(port: RouterEthPort): {
  label: string;
  cls: string;
  cardCls: string;
  dotCls: string;
  hintCls: string;
} {
  if (!port.link_up) {
    return {
      label: port.operstate ? port.operstate.toUpperCase() : "DOWN",
      cls: "bg-[var(--bg)] text-[var(--muted)] border-[var(--border)]",
      cardCls: "bg-[var(--bg)]/60 border-[var(--border)]",
      dotCls: "bg-[var(--muted)]/50",
      hintCls: "text-[var(--muted)]",
    };
  }
  if (port.degraded) {
    const isSevere =
      port.degraded_reasons.includes("half_duplex") ||
      (port.speed_mbps != null && port.speed_mbps <= 10);
    const speedPart = port.speed_mbps != null ? formatLinkSpeed(port.speed_mbps) : "";
    let label = "Degraded";
    if (port.degraded_reasons.includes("half_duplex")) {
      label = speedPart ? `${speedPart} · Half-duplex` : "Half-duplex";
    } else if (speedPart) {
      label = `Degraded · ${speedPart}`;
    }
    return isSevere
      ? {
          label,
          cls: "bg-[var(--error)]/15 text-[var(--error)] border-[var(--error)]/30",
          cardCls: "bg-[var(--error)]/5 border-[var(--error)]/40",
          dotCls: "bg-[var(--error)]",
          hintCls: "text-[var(--error)]",
        }
      : {
          label,
          cls: "bg-[var(--warning)]/15 text-[var(--warning)] border-[var(--warning)]/30",
          cardCls: "bg-[var(--warning)]/5 border-[var(--warning)]/40",
          dotCls: "bg-[var(--warning)]",
          hintCls: "text-[var(--warning)]",
        };
  }
  const speedLabel =
    port.speed_mbps != null
      ? `${formatLinkSpeed(port.speed_mbps)}${port.duplex === "full" ? " · Full" : ""}`
      : "UP";
  return {
    label: speedLabel,
    cls: "bg-[var(--success)]/15 text-[var(--success)] border-[var(--success)]/30",
    cardCls: "bg-[var(--bg)]/60 border-[var(--border)]",
    dotCls: "bg-[var(--success)]",
    hintCls: "text-[var(--muted)]",
  };
}

function formatBytes(bytes: number | null | undefined): string {
  if (bytes == null || !Number.isFinite(bytes)) return "-";
  if (bytes >= 1_099_511_627_776) return `${(bytes / 1_099_511_627_776).toFixed(2)} TB`;
  if (bytes >= 1_073_741_824) return `${(bytes / 1_073_741_824).toFixed(2)} GB`;
  if (bytes >= 1_048_576) return `${(bytes / 1_048_576).toFixed(1)} MB`;
  if (bytes >= 1_024) return `${(bytes / 1_024).toFixed(1)} KB`;
  return `${bytes} B`;
}

function formatHandshakeAge(epochSec: number): string {
  if (!epochSec || epochSec <= 0) return "Never";
  const nowSec = Math.floor(Date.now() / 1000);
  const diff = Math.max(0, nowSec - epochSec);
  if (diff < 60) return `${diff}s ago`;
  if (diff < 3600) return `${Math.floor(diff / 60)}m ago`;
  if (diff < 86400) return `${Math.floor(diff / 3600)}h ago`;
  return `${Math.floor(diff / 86400)}d ago`;
}

function formatAgeSeconds(seconds: number | null | undefined): string {
  if (seconds == null || seconds < 0) return "";
  if (seconds < 60) return `${seconds}s ago`;
  if (seconds < 3600) return `${Math.floor(seconds / 60)}m ago`;
  const h = Math.floor(seconds / 3600);
  const m = Math.floor((seconds % 3600) / 60);
  if (h < 24) return m > 0 ? `${h}h ${m}m ago` : `${h}h ago`;
  return `${Math.floor(h / 24)}d ago`;
}

function formatDuration(seconds: number | null | undefined): string {
  if (seconds == null || !Number.isFinite(seconds) || seconds < 0) return "-";
  const total = Math.round(seconds);
  if (total < 60) return `${total}s`;
  const h = Math.floor(total / 3600);
  const m = Math.floor((total % 3600) / 60);
  const s = total % 60;
  if (h > 0) return m > 0 ? `${h}h ${m}m` : `${h}h`;
  return s > 0 ? `${m}m ${s}s` : `${m}m`;
}

function formatOutageTimestamp(iso: string): string {
  return iso.replace("T", " ").slice(0, 19);
}

function computeOngoingDurationSeconds(startedAt: string): number | null {
  const startedMs = Date.parse(startedAt);
  if (!Number.isFinite(startedMs)) return null;
  return Math.max(0, Math.floor((Date.now() - startedMs) / 1000));
}

function signalMeta(dbm: number | null): { label: string; cls: string } {
  if (dbm == null) {
    return {
      label: "-",
      cls: "bg-[var(--bg)] text-[var(--muted)] border-[var(--border)]",
    };
  }
  if (dbm >= -60) {
    return {
      label: `${dbm} dBm · Good`,
      cls: "bg-[var(--success)]/15 text-[var(--success)] border-[var(--success)]/30",
    };
  }
  if (dbm >= -72) {
    return {
      label: `${dbm} dBm · Fair`,
      cls: "bg-[var(--warning)]/15 text-[var(--warning)] border-[var(--warning)]/30",
    };
  }
  return {
    label: `${dbm} dBm · Weak`,
    cls: "bg-[var(--error)]/15 text-[var(--error)] border-[var(--error)]/30",
  };
}

function wanExposureMeta(
  classification: WanExposure | undefined,
  label: string | undefined,
  hint: string | undefined
): { label: string; hint: string; cls: string; hintCls: string } {
  switch (classification) {
    case "public":
      return {
        label: label || "Public",
        hint:
          hint ||
          "Publicly routable IPv4 held by router; inbound WireGuard and port forwarding are supported.",
        cls: "bg-[var(--success)]/15 text-[var(--success)] border-[var(--success)]/30",
        hintCls: "text-[var(--muted)]",
      };
    case "cgnat":
      return {
        label: label || "CGNAT",
        hint:
          hint ||
          "Carrier-grade NAT (RFC 6598); inbound WireGuard and port forwarding are blocked.",
        cls: "bg-[var(--warning)]/15 text-[var(--warning)] border-[var(--warning)]/30",
        hintCls: "text-[var(--warning)]/90",
      };
    case "private":
      return {
        label: label || "Double-NAT",
        hint:
          hint ||
          "Private WAN IP (RFC 1918) behind another router; inbound WireGuard and port forwarding require upstream forwarding or bridge mode.",
        cls: "bg-[var(--warning)]/15 text-[var(--warning)] border-[var(--warning)]/30",
        hintCls: "text-[var(--warning)]/90",
      };
    default:
      return {
        label: label || "Unknown",
        hint:
          hint ||
          "WAN IPv4 is missing or non-routable; inbound reachability cannot be determined.",
        cls: "bg-[var(--bg)] text-[var(--muted)] border-[var(--border)]",
        hintCls: "text-[var(--muted)]",
      };
  }
}

function releaseStatusMeta(
  releaseStatus: RouterReleaseStatus | undefined
): { label: string; hint: string; cls: string } | null {
  if (!releaseStatus) return null;
  switch (releaseStatus.status) {
    case "supported":
      return {
        label: releaseStatus.label || "Supported",
        hint:
          releaseStatus.hint ||
          "OpenWrt release series is currently supported.",
        cls: releaseStatus.update_version
          ? "bg-[var(--warning)]/15 text-[var(--warning)] border-[var(--warning)]/30"
          : "bg-[var(--success)]/15 text-[var(--success)] border-[var(--success)]/30",
      };
    case "eol":
      return {
        label: releaseStatus.label || "EOL",
        hint:
          releaseStatus.hint ||
          "OpenWrt release series is end-of-life and no longer receives security updates.",
        cls: "bg-[var(--error)]/15 text-[var(--error)] border-[var(--error)]/30",
      };
    default:
      return {
        label: releaseStatus.label || "Unknown",
        hint:
          releaseStatus.hint ||
          "OpenWrt release support status could not be determined.",
        cls: "bg-[var(--bg)] text-[var(--muted)] border-[var(--border)]",
      };
  }
}

function wifiEventBadge(eventType: string): string {
  const lower = eventType.toLowerCase();
  if (lower.includes("fail") || lower.includes("reject") || lower.includes("deauth")) {
    return "bg-[var(--error)]/15 text-[var(--error)] border-[var(--error)]/30";
  }
  if (lower.includes("disassoc") || lower.includes("timeout")) {
    return "bg-[var(--warning)]/15 text-[var(--warning)] border-[var(--warning)]/30";
  }
  if (lower.includes("assoc") || lower.includes("connected") || lower.includes("auth")) {
    return "bg-[var(--success)]/15 text-[var(--success)] border-[var(--success)]/30";
  }
  return "bg-[var(--bg)] text-[var(--muted)] border-[var(--border)]";
}

export function RouterHealthPanel({
  routerStatus,
  uploads,
  wifi,
  simulatorEnabled,
  busy,
  onSimulate,
  onSelectDevice,
}: Props) {
  const latest = routerStatus?.latest ?? null;
  const hasTelemetry = Boolean(routerStatus?.has_telemetry && latest);
  const wanExposure = wanExposureMeta(
    latest?.wan_exposure,
    latest?.wan_exposure_label,
    latest?.wan_exposure_hint
  );
  const releasePill = releaseStatusMeta(routerStatus?.release_status);
  const adblock = adblockBadge(routerStatus);
  const wanProbes = routerStatus?.wan_probes ?? null;
  const wanOutages = routerStatus?.wan_outages ?? [];
  const wanOutages24hCount = routerStatus?.wan_outages_24h_count ?? 0;
  const activeOutage = wanOutages.find((o) => o.ended_at == null) ?? null;
  const wgPeers = routerStatus?.wireguard_peers ?? [];
  const wifiClients = wifi?.clients ?? [];
  const wifiEvents = wifi?.events ?? [];
  const wifiRadios = wifi?.radios ?? routerStatus?.wifi_radios ?? [];
  const wifiRoaming = wifi?.roaming_events ?? [];
  const ethPorts = routerStatus?.eth_ports ?? latest?.eth_ports ?? [];
  const ethPortByName = new Map(ethPorts.map((p) => [p.name, p]));
  const degradedEthPorts = ethPorts.filter((p) => p.degraded);
  const upEthPortsCount = ethPorts.filter((p) => p.link_up).length;
  const risingErrorIfaceCount = (latest?.interfaces ?? []).filter(
    (iface) => (iface.rx_errors_delta ?? 0) + (iface.tx_errors_delta ?? 0) > 0
  ).length;
  const risingDropIfaceCount = (latest?.interfaces ?? []).filter(
    (iface) => (iface.rx_drops_delta ?? 0) + (iface.tx_drops_delta ?? 0) > 0
  ).length;

  const memPct = latest?.mem_used_pct ?? null;
  const memBarColor =
    memPct != null && memPct >= 85
      ? "bg-[var(--error)]"
      : memPct != null && memPct >= 70
      ? "bg-[var(--warning)]"
      : "bg-[var(--success)]";

  const recentProbes = wanProbes?.recent ?? [];
  const maxLatency = Math.max(
    ...recentProbes.map((p) => (p.success && p.latency_ms != null ? p.latency_ms : 0)),
    20
  );

  return (
    <section className="space-y-4">
      {/* Router Vitals or Onboarding Hint */}
      {!hasTelemetry ? (
        <div className="bg-[var(--card)] border border-[var(--border)] rounded-lg p-5 space-y-3">
          <div className="flex flex-wrap items-start justify-between gap-3">
            <div className="space-y-1">
              <h2 className="text-sm font-semibold">No Router Telemetry Yet</h2>
              <p className="text-xs text-[var(--muted)] leading-relaxed max-w-2xl">
                Push OpenWrt system vitals, interface counters, passive Wi-Fi client stats, and
                WireGuard peer telemetry with the shipper script on your router:
              </p>
            </div>
            {simulatorEnabled && (
              <button
                disabled={busy}
                onClick={onSimulate}
                className="text-xs px-3 py-1.5 rounded-md bg-[var(--primary)] text-[var(--primary-fg)] font-medium hover:opacity-90 disabled:opacity-50 transition cursor-pointer shrink-0"
              >
                {busy ? "Simulating..." : "+ Simulate Traffic"}
              </button>
            )}
          </div>
          <pre className="p-3 rounded-md bg-[var(--bg)] border border-[var(--border)] mono text-xs text-[var(--fg)] overflow-x-auto">
            {`sh /root/openwrt-shipper.sh --push-all`}
          </pre>
          {uploads?.ports.plain_open === false && (
            <p className="text-xs text-[var(--muted)]">
              The plain ports are closed, so the router must use encrypted mode
              (<code className="mono">WATCHDOG_INGEST_MODE=encrypted</code>).
            </p>
          )}
          <p className="text-xs text-[var(--muted)]">
            ThinkPad-side WAN probe telemetry below continues running independently even before
            router telemetry is configured.
          </p>
        </div>
      ) : (
        <>
          {/* Router Vitals Cards */}
          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3">
            {/* Identity & Uptime */}
            <div className="bg-[var(--card)] border border-[var(--border)] rounded-lg p-3.5 space-y-1.5">
              <div className="flex items-center justify-between gap-2">
                <span className="text-xs text-[var(--muted)]">Router</span>
                {routerStatus?.telemetry_stale ? (
                  <span
                    title="Router telemetry snapshot is older than 10 minutes (ThinkPad may have been offline or cron shipper paused)"
                    className="mono text-[11px] px-1.5 py-0.5 rounded border bg-[var(--warning)]/15 text-[var(--warning)] border-[var(--warning)]/30"
                  >
                    Stale · {formatAgeSeconds(routerStatus.telemetry_age_seconds)}
                  </span>
                ) : (
                  <span className="mono text-[11px] text-[var(--muted)]">
                    {latest!.timestamp.replace("T", " ").slice(11, 19)}
                  </span>
                )}
              </div>
              <div className="text-sm font-semibold truncate">
                {latest!.router_name || "OpenWrt Router"}
              </div>
              <div className="flex items-center justify-between gap-2">
                <span
                  className="text-xs text-[var(--muted)] truncate"
                  title={latest!.openwrt_version || "OpenWrt"}
                >
                  {latest!.openwrt_version || "OpenWrt"}
                </span>
                {releasePill && (
                  <span
                    title={releasePill.hint}
                    className={`px-1.5 py-0.5 rounded-full text-[11px] font-medium border shrink-0 ${releasePill.cls}`}
                  >
                    {releasePill.label}
                  </span>
                )}
              </div>
              <div className="pt-1 text-xs flex items-center justify-between border-t border-[var(--border)]/60">
                <span className="text-[var(--muted)]">Uptime</span>
                <span className="mono tabular-nums font-medium">
                  {formatUptime(latest!.uptime_seconds)}
                </span>
              </div>
              {adblock && (
                <div
                  title={[adblock.domains, adblock.listAge, adblock.hint]
                    .filter(Boolean)
                    .join(" · ")}
                  className="text-xs flex items-center justify-between gap-2"
                >
                  <span className="text-[var(--muted)]">Ad blocking</span>
                  <span
                    className={`px-1.5 py-0.5 rounded-full text-[11px] font-medium border shrink-0 ${adblock.cls}`}
                  >
                    {adblock.label}
                  </span>
                </div>
              )}
            </div>

            {/* CPU Load & Temp */}
            <div className="bg-[var(--card)] border border-[var(--border)] rounded-lg p-3.5 space-y-1.5">
              <div className="flex items-center justify-between gap-2">
                <span className="text-xs text-[var(--muted)]">CPU Load (1 / 5 / 15m)</span>
                {latest!.temp_c != null && (
                  <span
                    className={`mono text-xs px-1.5 py-0.5 rounded border ${
                      latest!.temp_c >= 75
                        ? "bg-[var(--error)]/15 text-[var(--error)] border-[var(--error)]/30"
                        : latest!.temp_c >= 60
                        ? "bg-[var(--warning)]/15 text-[var(--warning)] border-[var(--warning)]/30"
                        : "bg-[var(--bg)] text-[var(--muted)] border-[var(--border)]"
                    }`}
                  >
                    {latest!.temp_c.toFixed(1)}°C
                  </span>
                )}
              </div>
              <div className="text-lg font-semibold mono tabular-nums">
                {latest!.load_1m != null ? latest!.load_1m.toFixed(2) : "-"}{" "}
                <span className="text-xs font-normal text-[var(--muted)]">
                  / {latest!.load_5m != null ? latest!.load_5m.toFixed(2) : "-"} /{" "}
                  {latest!.load_15m != null ? latest!.load_15m.toFixed(2) : "-"}
                </span>
              </div>
              {routerStatus && routerStatus.history_24h.length > 1 && (
                <div className="pt-1 flex items-end gap-0.5 h-6" title="24h 1m load history">
                  {routerStatus.history_24h.slice(-36).map((pt, idx) => {
                    const maxL = Math.max(
                      ...routerStatus.history_24h.map((h) => h.load_1m ?? 0),
                      1
                    );
                    const pct = Math.max(10, Math.round(((pt.load_1m ?? 0) / maxL) * 100));
                    return (
                      <div
                        key={idx}
                        className="flex-1 rounded-t-xs bg-[var(--primary)]/70"
                        style={{ height: `${pct}%` }}
                      />
                    );
                  })}
                </div>
              )}
            </div>

            {/* Memory */}
            <div className="bg-[var(--card)] border border-[var(--border)] rounded-lg p-3.5 space-y-2">
              <div className="flex items-center justify-between">
                <span className="text-xs text-[var(--muted)]">Memory Used</span>
                <span className="text-sm font-semibold mono tabular-nums">
                  {memPct != null ? `${memPct.toFixed(1)}%` : "-"}
                </span>
              </div>
              <div className="h-2 w-full rounded-full bg-[var(--bg)] border border-[var(--border)] overflow-hidden">
                <div
                  className={`h-full rounded-full transition-all ${memBarColor}`}
                  style={{ width: `${Math.min(100, Math.max(0, memPct ?? 0))}%` }}
                />
              </div>
              <div className="text-xs text-[var(--muted)] mono flex items-center justify-between">
                <span>
                  Avail:{" "}
                  {latest!.mem_available_kb != null
                    ? `${Math.round(latest!.mem_available_kb / 1024)} MB`
                    : "-"}
                </span>
                <span>
                  Total:{" "}
                  {latest!.mem_total_kb != null
                    ? `${Math.round(latest!.mem_total_kb / 1024)} MB`
                    : "-"}
                </span>
              </div>
            </div>

            {/* WAN Status */}
            <div className="bg-[var(--card)] border border-[var(--border)] rounded-lg p-3.5 space-y-1.5">
              <div className="flex items-center justify-between gap-2">
                <span className="text-xs text-[var(--muted)]">WAN Link</span>
                <span
                  className={`px-2 py-0.5 rounded-full text-xs font-medium border ${
                    latest!.wan_up === true
                      ? "bg-[var(--success)]/15 text-[var(--success)] border-[var(--success)]/30"
                      : latest!.wan_up === false
                      ? "bg-[var(--error)]/15 text-[var(--error)] border-[var(--error)]/30"
                      : "bg-[var(--bg)] text-[var(--muted)] border-[var(--border)]"
                  }`}
                >
                  {latest!.wan_up === true ? "UP" : latest!.wan_up === false ? "DOWN" : "UNKNOWN"}
                </span>
              </div>
              <div className="flex items-center justify-between gap-2">
                <span className="mono text-xs font-medium truncate">
                  {latest!.wan_ip || "No IP"}
                </span>
                <span
                  title={wanExposure.hint}
                  className={`px-1.5 py-0.5 rounded-full text-[11px] font-medium border shrink-0 ${wanExposure.cls}`}
                >
                  {wanExposure.label}
                </span>
              </div>
              <p className={`text-[11px] leading-snug ${wanExposure.hintCls}`}>
                {wanExposure.hint}
              </p>
              <div className="text-xs text-[var(--muted)] mono truncate">
                gw: {latest!.wan_gateway || "-"}
                {latest!.wan_proto ? ` • ${latest!.wan_proto}` : ""}
                {latest!.wan_device ? ` (${latest!.wan_device})` : ""}
              </div>
              <div className="pt-1 text-xs flex items-center justify-between border-t border-[var(--border)]/60">
                <span className="text-[var(--muted)]">WAN Uptime</span>
                <span className="mono tabular-nums">
                  {formatUptime(latest!.wan_uptime_seconds)}
                </span>
              </div>
            </div>
          </div>

          {/* Passive Ethernet Port Links */}
          {ethPorts.length > 0 && (
            <div className="bg-[var(--card)] border border-[var(--border)] rounded-lg overflow-hidden">
              <div className="px-4 py-3 border-b border-[var(--border)] flex flex-wrap items-center justify-between gap-2">
                <div className="flex items-center gap-2">
                  <h3 className="text-xs font-semibold">Ethernet Port Links</h3>
                  {degradedEthPorts.length > 0 && (
                    <span className="px-2 py-0.5 rounded-full text-[11px] font-medium border bg-[var(--warning)]/15 text-[var(--warning)] border-[var(--warning)]/30">
                      {degradedEthPorts.length}{" "}
                      {degradedEthPorts.length === 1 ? "degraded link" : "degraded links"}
                    </span>
                  )}
                </div>
                <span className="text-xs text-[var(--muted)] mono">
                  {upEthPortsCount}/{ethPorts.length} up
                </span>
              </div>
              <div className="p-3.5 grid grid-cols-1 sm:grid-cols-2 md:grid-cols-3 lg:grid-cols-5 gap-2.5">
                {ethPorts.map((port) => {
                  const meta = ethPortBadgeMeta(port);
                  return (
                    <div
                      key={port.name}
                      title={
                        port.degraded_reason ||
                        `${port.name}: ${port.operstate || "unknown"}${
                          port.speed_mbps != null ? ` · ${formatLinkSpeed(port.speed_mbps)}` : ""
                        }${port.duplex ? ` · ${port.duplex} duplex` : ""}`
                      }
                      className={`rounded-md border p-2.5 space-y-1.5 ${meta.cardCls}`}
                    >
                      <div className="flex items-center justify-between gap-2">
                        <div className="flex items-center gap-1.5 min-w-0">
                          <span className={`w-2 h-2 rounded-full shrink-0 ${meta.dotCls}`} />
                          <span className="mono text-xs font-semibold truncate">{port.name}</span>
                        </div>
                        <span className="mono text-[10px] uppercase text-[var(--muted)] shrink-0">
                          {port.link_up ? "UP" : port.operstate || "DOWN"}
                        </span>
                      </div>
                      <div className="flex flex-wrap items-center gap-1.5">
                        <span
                          className={`px-1.5 py-0.5 rounded-full text-[11px] font-medium mono border ${meta.cls}`}
                        >
                          {meta.label}
                        </span>
                      </div>
                      {port.degraded && port.degraded_reason ? (
                        <p className={`text-[11px] leading-snug ${meta.hintCls}`}>
                          {port.degraded_reason}
                        </p>
                      ) : port.link_up ? (
                        <p className="text-[11px] text-[var(--muted)] mono">
                          {port.speed_mbps != null
                            ? `${port.duplex && port.duplex !== "unknown" ? `${port.duplex} duplex` : "link active"}`
                            : "Speed not reported"}
                        </p>
                      ) : (
                        <p className="text-[11px] text-[var(--muted)]">No link detected</p>
                      )}
                    </div>
                  );
                })}
              </div>
            </div>
          )}

          {/* Interface Throughput Table */}
          {latest!.interfaces && latest!.interfaces.length > 0 && (
            <div className="bg-[var(--card)] border border-[var(--border)] rounded-lg overflow-hidden">
              <div className="px-4 py-3 border-b border-[var(--border)] flex flex-wrap items-center justify-between gap-2">
                <div className="flex flex-wrap items-center gap-2">
                  <h3 className="text-xs font-semibold">Interface Throughput &amp; Counters</h3>
                  {risingErrorIfaceCount > 0 && (
                    <span className="px-2 py-0.5 rounded-full text-[11px] font-medium border bg-[var(--error)]/15 text-[var(--error)] border-[var(--error)]/30">
                      Rising errors ({risingErrorIfaceCount})
                    </span>
                  )}
                  {risingDropIfaceCount > 0 && (
                    <span className="px-2 py-0.5 rounded-full text-[11px] font-medium border bg-[var(--warning)]/15 text-[var(--warning)] border-[var(--warning)]/30">
                      Rising drops ({risingDropIfaceCount})
                    </span>
                  )}
                </div>
                <span className="text-xs text-[var(--muted)] mono">
                  {latest!.interfaces.length} interfaces
                </span>
              </div>
              <div className="overflow-x-auto">
                <table className="w-full text-left border-collapse text-xs">
                  <thead>
                    <tr className="border-b border-[var(--border)] text-[var(--muted)]">
                      <th className="py-2 px-4 font-medium">Interface</th>
                      <th className="py-2 px-4 font-medium text-right">RX Rate</th>
                      <th className="py-2 px-4 font-medium text-right">TX Rate</th>
                      <th className="py-2 px-4 font-medium text-right">Total RX</th>
                      <th className="py-2 px-4 font-medium text-right">Total TX</th>
                      <th className="py-2 px-4 font-medium text-right">Errors / Drops</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[var(--border)]/60">
                    {latest!.interfaces.map((iface) => {
                      const cumErrors = (iface.rx_errors || 0) + (iface.tx_errors || 0);
                      const cumDrops = (iface.rx_drops || 0) + (iface.tx_drops || 0);
                      const errDelta =
                        iface.rx_errors_delta != null || iface.tx_errors_delta != null
                          ? (iface.rx_errors_delta ?? 0) + (iface.tx_errors_delta ?? 0)
                          : null;
                      const dropDelta =
                        iface.rx_drops_delta != null || iface.tx_drops_delta != null
                          ? (iface.rx_drops_delta ?? 0) + (iface.tx_drops_delta ?? 0)
                          : null;
                      const hasRisingErrors = errDelta != null && errDelta > 0;
                      const hasRisingDrops = dropDelta != null && dropDelta > 0;
                      const matchedPort = ethPortByName.get(iface.name);
                      const counterTooltip = [
                        `RX err: ${iface.rx_errors || 0}${iface.rx_errors_delta != null ? ` (+${iface.rx_errors_delta})` : ""}`,
                        `TX err: ${iface.tx_errors || 0}${iface.tx_errors_delta != null ? ` (+${iface.tx_errors_delta})` : ""}`,
                        `RX drop: ${iface.rx_drops || 0}${iface.rx_drops_delta != null ? ` (+${iface.rx_drops_delta})` : ""}`,
                        `TX drop: ${iface.tx_drops || 0}${iface.tx_drops_delta != null ? ` (+${iface.tx_drops_delta})` : ""}`,
                      ].join(" · ");
                      const rowCls = hasRisingErrors
                        ? "bg-[var(--error)]/5 hover:bg-[var(--error)]/10"
                        : hasRisingDrops
                        ? "bg-[var(--warning)]/5 hover:bg-[var(--warning)]/10"
                        : "hover:bg-[var(--bg)]/50";
                      return (
                        <tr key={iface.name} className={rowCls}>
                          <td className="py-2.5 px-4 mono font-medium">
                            <div className="flex flex-wrap items-center gap-1.5">
                              <span>{iface.name}</span>
                              {matchedPort?.degraded && (
                                <span
                                  title={matchedPort.degraded_reason}
                                  className={`px-1.5 py-0.5 rounded-full text-[10px] font-medium border ${
                                    ethPortBadgeMeta(matchedPort).cls
                                  }`}
                                >
                                  {ethPortBadgeMeta(matchedPort).label}
                                </span>
                              )}
                            </div>
                          </td>
                          <td className="py-2.5 px-4 text-right mono tabular-nums text-[var(--chart-cache)]">
                            {formatRate(iface.rx_bps)}
                          </td>
                          <td className="py-2.5 px-4 text-right mono tabular-nums text-[var(--chart-fwd)]">
                            {formatRate(iface.tx_bps)}
                          </td>
                          <td className="py-2.5 px-4 text-right mono tabular-nums text-[var(--muted)]">
                            {formatBytes(iface.rx_bytes)}
                          </td>
                          <td className="py-2.5 px-4 text-right mono tabular-nums text-[var(--muted)]">
                            {formatBytes(iface.tx_bytes)}
                          </td>
                          <td
                            title={counterTooltip}
                            className="py-2.5 px-4 text-right mono tabular-nums"
                          >
                            {(hasRisingErrors || hasRisingDrops) && (
                              <div className="flex flex-wrap justify-end gap-1 mb-0.5">
                                {hasRisingErrors && (
                                  <span className="px-1.5 py-0.5 rounded-full text-[10px] font-medium border bg-[var(--error)]/15 text-[var(--error)] border-[var(--error)]/30">
                                    +{errDelta} err
                                    {iface.errors_per_min != null && iface.errors_per_min > 0
                                      ? ` (${formatPerMin(iface.errors_per_min)})`
                                      : ""}
                                  </span>
                                )}
                                {hasRisingDrops && (
                                  <span className="px-1.5 py-0.5 rounded-full text-[10px] font-medium border bg-[var(--warning)]/15 text-[var(--warning)] border-[var(--warning)]/30">
                                    +{dropDelta} drop
                                    {iface.drops_per_min != null && iface.drops_per_min > 0
                                      ? ` (${formatPerMin(iface.drops_per_min)})`
                                      : ""}
                                  </span>
                                )}
                              </div>
                            )}
                            <div
                              className={
                                hasRisingErrors
                                  ? "text-[var(--error)] font-medium"
                                  : hasRisingDrops || cumErrors > 0
                                  ? "text-[var(--warning)]"
                                  : "text-[var(--muted)]"
                              }
                            >
                              {cumErrors} err / {cumDrops} drop
                            </div>
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            </div>
          )}
        </>
      )}

      {uploads && <RouterUploadsCard uploads={uploads} />}

      {/* WAN Availability & Latency (ThinkPad-side Probes) */}
      <div className="bg-[var(--card)] border border-[var(--border)] rounded-lg p-4 space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <h3 className="text-xs font-semibold">
              WAN Availability &amp; Latency (Host Probes, 24h)
            </h3>
            <p className="text-xs text-[var(--muted)]">
              Measured directly from the Watchdog collector host
            </p>
          </div>
          {wanProbes && wanProbes.overall_uptime_pct != null ? (
            <div className="flex flex-wrap items-center gap-2 text-xs">
              {activeOutage && (
                <span className="px-2 py-0.5 rounded-full font-medium border bg-[var(--error)]/15 text-[var(--error)] border-[var(--error)]/30">
                  Outage ongoing
                </span>
              )}
              <span
                className={`px-2 py-0.5 rounded-full font-medium mono tabular-nums border ${
                  wanOutages24hCount > 0
                    ? "bg-[var(--error)]/15 text-[var(--error)] border-[var(--error)]/30"
                    : "bg-[var(--bg)] text-[var(--muted)] border-[var(--border)]"
                }`}
              >
                {wanOutages24hCount} {wanOutages24hCount === 1 ? "outage" : "outages"} (24h)
              </span>
              <span
                className={`px-2 py-0.5 rounded-full font-medium mono tabular-nums border ${
                  wanProbes.overall_uptime_pct >= 99
                    ? "bg-[var(--success)]/15 text-[var(--success)] border-[var(--success)]/30"
                    : wanProbes.overall_uptime_pct >= 95
                    ? "bg-[var(--warning)]/15 text-[var(--warning)] border-[var(--warning)]/30"
                    : "bg-[var(--error)]/15 text-[var(--error)] border-[var(--error)]/30"
                }`}
              >
                {wanProbes.overall_uptime_pct.toFixed(2)}% uptime
              </span>
              <span className="mono tabular-nums text-[var(--muted)]">
                avg {wanProbes.avg_latency_ms != null ? `${wanProbes.avg_latency_ms} ms` : "-"}
              </span>
            </div>
          ) : wanOutages.length > 0 || wanOutages24hCount > 0 ? (
            <div className="flex flex-wrap items-center gap-2 text-xs">
              {activeOutage && (
                <span className="px-2 py-0.5 rounded-full font-medium border bg-[var(--error)]/15 text-[var(--error)] border-[var(--error)]/30">
                  Outage ongoing
                </span>
              )}
              <span
                className={`px-2 py-0.5 rounded-full font-medium mono tabular-nums border ${
                  wanOutages24hCount > 0
                    ? "bg-[var(--error)]/15 text-[var(--error)] border-[var(--error)]/30"
                    : "bg-[var(--bg)] text-[var(--muted)] border-[var(--border)]"
                }`}
              >
                {wanOutages24hCount} {wanOutages24hCount === 1 ? "outage" : "outages"} (24h)
              </span>
            </div>
          ) : (
            <span className="text-xs text-[var(--muted)]">No probe samples yet</span>
          )}
        </div>

        {wanProbes && wanProbes.targets.length > 0 && (
          <div className="flex flex-wrap items-center gap-2">
            {wanProbes.targets.map((t) => (
              <div
                key={t.target}
                title={t.target}
                className="inline-flex items-center gap-2 px-2.5 py-1 rounded-md bg-[var(--bg)] border border-[var(--border)] text-xs"
              >
                <span
                  className={`w-1.5 h-1.5 rounded-full ${
                    t.latest_success ? "bg-[var(--success)]" : "bg-[var(--error)]"
                  }`}
                />
                <span className="mono font-medium">{probeLabel(t.target)}</span>
                <span className="mono text-[var(--muted)]">
                  {t.uptime_pct.toFixed(1)}%
                </span>
                <span className="mono text-[var(--primary)]">
                  {t.latest_latency_ms != null
                    ? `${t.latest_latency_ms.toFixed(1)}ms`
                    : t.avg_latency_ms != null
                    ? `${t.avg_latency_ms.toFixed(1)}ms`
                    : "fail"}
                </span>
              </div>
            ))}
          </div>
        )}

        {recentProbes.length > 0 && (
          <div className="space-y-1">
            <div className="flex items-end gap-0.5 h-16 pt-1 px-1 rounded bg-[var(--bg)] border border-[var(--border)]">
              {recentProbes.map((sample, idx) => {
                const hPct = sample.success
                  ? Math.max(
                      12,
                      Math.round(((sample.latency_ms ?? 1) / maxLatency) * 100)
                    )
                  : 100;
                const tooltip = sample.success
                  ? `${sample.timestamp.replace("T", " ").slice(11, 19)} • ${probeLabel(sample.target)} • ${
                      sample.latency_ms != null ? `${sample.latency_ms.toFixed(1)} ms` : "OK"
                    }`
                  : `${sample.timestamp.replace("T", " ").slice(11, 19)} • ${probeLabel(sample.target)} • FAILED${
                      sample.error ? `: ${sample.error}` : ""
                    }`;
                return (
                  <div
                    key={sample.id ?? idx}
                    title={tooltip}
                    className={`flex-1 min-w-[3px] rounded-t-xs transition-opacity hover:opacity-80 ${
                      sample.success ? "bg-[var(--success)]" : "bg-[var(--error)]"
                    }`}
                    style={{ height: `${hPct}%` }}
                  />
                );
              })}
            </div>
            <div className="flex items-center justify-between text-[11px] text-[var(--muted)] mono">
              <span>{recentProbes[0]?.timestamp.replace("T", " ").slice(11, 19)}</span>
              <span>Recent {recentProbes.length} probes (peak {Math.round(maxLatency)} ms)</span>
              <span>
                {recentProbes[recentProbes.length - 1]?.timestamp.replace("T", " ").slice(11, 19)}
              </span>
            </div>
          </div>
        )}

        {wanOutages.length > 0 && (
          <div className="pt-2 border-t border-[var(--border)]/70 space-y-2">
            <div className="flex items-center justify-between">
              <h4 className="text-xs font-semibold">Recent WAN Outages</h4>
              <span className="text-[11px] text-[var(--muted)] mono">
                {wanOutages.length} recorded
              </span>
            </div>
            <div className="overflow-x-auto max-h-60 overflow-y-auto rounded-md border border-[var(--border)]">
              <table className="w-full text-left border-collapse text-xs">
                <thead>
                  <tr className="border-b border-[var(--border)] bg-[var(--bg)]/60 text-[var(--muted)]">
                    <th className="py-1.5 px-3 font-medium">Started (UTC)</th>
                    <th className="py-1.5 px-3 font-medium">Ended (UTC)</th>
                    <th className="py-1.5 px-3 font-medium text-right">Duration</th>
                    <th className="py-1.5 px-3 font-medium">Targets Down</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[var(--border)]/60">
                  {wanOutages.map((outage) => {
                    const isOngoing = outage.ended_at == null;
                    const ongoingSecs = isOngoing
                      ? computeOngoingDurationSeconds(outage.started_at)
                      : null;
                    return (
                      <tr
                        key={outage.id}
                        className={
                          isOngoing
                            ? "bg-[var(--error)]/5 hover:bg-[var(--error)]/10"
                            : "hover:bg-[var(--bg)]/50"
                        }
                      >
                        <td
                          className="py-2 px-3 mono whitespace-nowrap"
                          title={outage.started_at}
                        >
                          {formatOutageTimestamp(outage.started_at)}
                        </td>
                        <td
                          className="py-2 px-3 mono whitespace-nowrap"
                          title={outage.ended_at ?? "Ongoing outage"}
                        >
                          {isOngoing ? (
                            <span className="px-1.5 py-0.5 rounded-full text-[11px] font-medium border bg-[var(--error)]/15 text-[var(--error)] border-[var(--error)]/30">
                              Ongoing
                            </span>
                          ) : (
                            formatOutageTimestamp(outage.ended_at!)
                          )}
                        </td>
                        <td className="py-2 px-3 text-right mono tabular-nums whitespace-nowrap font-medium">
                          {isOngoing
                            ? ongoingSecs != null
                              ? `${formatDuration(ongoingSecs)}+`
                              : "Ongoing"
                            : formatDuration(outage.duration_s)}
                        </td>
                        <td className="py-2 px-3 mono text-[var(--muted)]">
                          {outage.targets_down.length > 0
                            ? outage.targets_down.join(", ")
                            : "-"}
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          </div>
        )}
      </div>

      {/* Passive Wi-Fi Radios Metadata */}
      {wifiRadios.length > 0 && (
        <div className="bg-[var(--card)] border border-[var(--border)] rounded-lg overflow-hidden">
          <div className="px-4 py-3 border-b border-[var(--border)] flex flex-wrap items-center justify-between gap-2">
            <h3 className="text-xs font-semibold">Wi-Fi Radios</h3>
            <span className="text-xs text-[var(--muted)] mono">
              {wifiRadios.length} {wifiRadios.length === 1 ? "radio" : "radios"}
            </span>
          </div>
          <div className="p-3.5 grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-2.5">
            {wifiRadios.map((radio) => {
              const bandCls = radio.band.includes("6")
                ? "bg-[var(--success)]/15 text-[var(--success)] border-[var(--success)]/30"
                : radio.band.includes("5")
                ? "bg-[var(--primary)]/15 text-[var(--primary)] border-[var(--primary)]/30"
                : "bg-[var(--warning)]/15 text-[var(--warning)] border-[var(--warning)]/30";
              return (
                <div
                  key={radio.iface}
                  className="rounded-md border border-[var(--border)] bg-[var(--bg)]/60 p-2.5 space-y-1.5 text-xs"
                >
                  <div className="flex items-center justify-between gap-2">
                    <div className="flex items-center gap-1.5 min-w-0">
                      <span className="mono font-semibold truncate">{radio.iface}</span>
                      {radio.band && (
                        <span
                          className={`px-1.5 py-0.5 rounded-full text-[10px] font-medium border shrink-0 ${bandCls}`}
                        >
                          {radio.band}
                        </span>
                      )}
                    </div>
                    <span className="mono text-[11px] text-[var(--muted)] shrink-0">
                      {radio.client_count}{" "}
                      {radio.client_count === 1 ? "client" : "clients"}
                    </span>
                  </div>
                  {radio.ssid && (
                    <div className="text-[11px] text-[var(--fg)] font-medium truncate">
                      {radio.ssid}
                    </div>
                  )}
                  <div className="flex flex-wrap items-center gap-1.5 text-[11px] mono text-[var(--muted)]">
                    {radio.channel != null && (
                      <span className="px-1.5 py-0.5 rounded bg-[var(--card)] border border-[var(--border)]">
                        Ch {radio.channel}
                        {radio.width ? ` · ${radio.width}` : ""}
                      </span>
                    )}
                    {radio.channel == null && radio.width && (
                      <span className="px-1.5 py-0.5 rounded bg-[var(--card)] border border-[var(--border)]">
                        {radio.width}
                      </span>
                    )}
                    {radio.noise_dbm != null && (
                      <span
                        title="Radio noise floor"
                        className="px-1.5 py-0.5 rounded bg-[var(--card)] border border-[var(--border)]"
                      >
                        Noise {radio.noise_dbm} dBm
                      </span>
                    )}
                    {radio.tx_power_dbm != null && (
                      <span
                        title="Radio transmit power"
                        className="px-1.5 py-0.5 rounded bg-[var(--card)] border border-[var(--border)]"
                      >
                        TX {radio.tx_power_dbm} dBm
                      </span>
                    )}
                  </div>
                </div>
              );
            })}
          </div>
        </div>
      )}

      {/* Passive Wi-Fi Clients & Recent hostapd Events */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
        {/* Wi-Fi Clients Table */}
        <div className="lg:col-span-2 bg-[var(--card)] border border-[var(--border)] rounded-lg overflow-hidden">
          <div className="px-4 py-3 border-b border-[var(--border)] flex items-center justify-between">
            <h3 className="text-xs font-semibold">Associated Wi-Fi Clients</h3>
            <span className="text-xs text-[var(--muted)] mono">{wifiClients.length} clients</span>
          </div>
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse text-xs">
              <thead>
                <tr className="border-b border-[var(--border)] text-[var(--muted)]">
                  <th className="py-2 px-3 font-medium">Device</th>
                  <th className="py-2 px-3 font-medium">SSID / Band</th>
                  <th className="py-2 px-3 font-medium">Signal</th>
                  <th className="py-2 px-3 font-medium text-right">TX / RX PHY</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[var(--border)]/60">
                {wifiClients.map((c) => {
                  const sig = signalMeta(c.signal_dbm);
                  return (
                    <tr
                      key={`${c.iface}-${c.mac}`}
                      onClick={() => onSelectDevice(c.mac)}
                      className="hover:bg-[var(--bg)]/60 transition cursor-pointer"
                    >
                      <td className="py-2.5 px-3">
                        <div className="font-medium text-[var(--primary)] hover:underline">
                          {c.device_name || c.mac}
                        </div>
                        <div className="mono text-[11px] text-[var(--muted)]">
                          {c.ip ? `${c.ip} • ` : ""}
                          {c.mac}
                        </div>
                      </td>
                      <td className="py-2.5 px-3">
                        <div className="font-medium">{c.ssid || c.iface || "-"}</div>
                        <div className="text-[11px] text-[var(--muted)] mono">
                          {c.band || "Wi-Fi"}
                          {c.iface ? ` • ${c.iface}` : ""}
                        </div>
                      </td>
                      <td className="py-2.5 px-3">
                        <span className={`px-2 py-0.5 rounded-full border mono text-[11px] ${sig.cls}`}>
                          {sig.label}
                        </span>
                      </td>
                      <td className="py-2.5 px-3 text-right mono tabular-nums text-[var(--muted)] whitespace-nowrap">
                        {c.tx_rate_mbps != null ? `${Math.round(c.tx_rate_mbps)}` : "-"} /{" "}
                        {c.rx_rate_mbps != null ? `${Math.round(c.rx_rate_mbps)}` : "-"} Mbps
                      </td>
                    </tr>
                  );
                })}
                {wifiClients.length === 0 && (
                  <tr>
                    <td colSpan={4} className="py-8 text-center text-[var(--muted)]">
                      No passive Wi-Fi client data reported yet.
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
          {wifiRoaming.length > 0 && (
            <div className="border-t border-[var(--border)] px-4 py-3 space-y-2">
              <div className="flex items-center justify-between gap-2">
                <h4 className="text-xs font-semibold">Recent Roaming Transitions</h4>
                <span className="text-[11px] text-[var(--muted)] mono">
                  {wifiRoaming.length}
                </span>
              </div>
              <div className="space-y-1.5 max-h-40 overflow-y-auto text-xs">
                {wifiRoaming.slice(0, 10).map((r) => (
                  <div
                    key={r.id}
                    className="flex items-center justify-between gap-2 px-2.5 py-1.5 rounded bg-[var(--bg)]/60 border border-[var(--border)]/70"
                  >
                    <div className="flex items-center gap-2 min-w-0">
                      <button
                        onClick={() => onSelectDevice(r.mac)}
                        className="text-[var(--primary)] hover:underline cursor-pointer truncate font-medium"
                      >
                        {r.device_name || r.mac}
                      </button>
                      <span className="mono text-[11px] text-[var(--muted)] truncate">
                        {r.detail || `${r.from_band || r.from_iface} → ${r.to_band || r.to_iface}`}
                      </span>
                    </div>
                    <span className="mono text-[11px] text-[var(--muted)] shrink-0">
                      {r.timestamp.replace("T", " ").slice(11, 19)}
                    </span>
                  </div>
                ))}
              </div>
            </div>
          )}
        </div>

        {/* hostapd Events Feed */}
        <div className="bg-[var(--card)] border border-[var(--border)] rounded-lg overflow-hidden flex flex-col">
          <div className="px-4 py-3 border-b border-[var(--border)] flex items-center justify-between">
            <h3 className="text-xs font-semibold">Recent hostapd Events</h3>
            <span className="text-xs text-[var(--muted)] mono">{wifiEvents.length}</span>
          </div>
          <div className="divide-y divide-[var(--border)]/60 max-h-96 overflow-y-auto">
            {wifiEvents.map((ev) => (
              <div key={ev.id} className="p-3 space-y-1 text-xs">
                <div className="flex items-center justify-between gap-2">
                  <span
                    className={`px-1.5 py-0.5 rounded border mono text-[11px] ${wifiEventBadge(
                      ev.event_type
                    )}`}
                  >
                    {ev.event_type}
                  </span>
                  <span className="mono text-[11px] text-[var(--muted)]">
                    {ev.timestamp.replace("T", " ").slice(11, 19)}
                  </span>
                </div>
                <div className="flex items-center justify-between gap-2">
                  {ev.mac ? (
                    <button
                      onClick={() => onSelectDevice(ev.mac)}
                      className="text-[var(--primary)] hover:underline cursor-pointer truncate font-medium"
                    >
                      {ev.device_name || ev.mac}
                    </button>
                  ) : (
                    <span className="text-[var(--muted)] truncate">{ev.device_name}</span>
                  )}
                  {ev.iface && (
                    <span className="mono text-[11px] text-[var(--muted)] shrink-0">
                      {ev.iface}
                    </span>
                  )}
                </div>
                {ev.detail && (
                  <div className="text-[11px] text-[var(--muted)] break-words">
                    {ev.detail}
                  </div>
                )}
              </div>
            ))}
            {wifiEvents.length === 0 && (
              <div className="p-8 text-center text-xs text-[var(--muted)]">
                No hostapd events captured yet.
              </div>
            )}
          </div>
        </div>
      </div>

      {/* WireGuard Peers Table (only when peers exist) */}
      {wgPeers.length > 0 && (
        <div className="bg-[var(--card)] border border-[var(--border)] rounded-lg overflow-hidden">
          <div className="px-4 py-3 border-b border-[var(--border)] flex flex-wrap items-center justify-between gap-2">
            <div>
              <h3 className="text-xs font-semibold">WireGuard Peers</h3>
              <p className="text-[11px] text-[var(--muted)]">
                Persisted{" "}
                <span className="text-[var(--chart-cache)]">RX</span> /{" "}
                <span className="text-[var(--chart-fwd)]">TX</span> transfer totals accumulate
                across router reboots and peer reloads
              </p>
            </div>
            <span className="text-xs text-[var(--muted)] mono">
              {wgPeers.length} {wgPeers.length === 1 ? "peer" : "peers"}
            </span>
          </div>
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse text-xs">
              <thead>
                <tr className="border-b border-[var(--border)] text-[var(--muted)]">
                  <th className="py-2 px-3 font-medium">Interface</th>
                  <th className="py-2 px-3 font-medium">Peer / Allowed IPs</th>
                  <th className="py-2 px-3 font-medium">Endpoint</th>
                  <th className="py-2 px-3 font-medium">Last Handshake</th>
                  <th
                    className="py-2 px-3 font-medium text-right whitespace-nowrap"
                    title="Persisted RX / TX bytes accumulated over the last 24 hours"
                  >
                    24h (RX / TX)
                  </th>
                  <th
                    className="py-2 px-3 font-medium text-right whitespace-nowrap"
                    title="Persisted RX / TX bytes accumulated over the last 7 days"
                  >
                    7d (RX / TX)
                  </th>
                  <th
                    className="py-2 px-3 font-medium text-right whitespace-nowrap"
                    title="Persisted RX / TX bytes accumulated over the last 30 days"
                  >
                    30d (RX / TX)
                  </th>
                  <th
                    className="py-2 px-3 font-medium text-right whitespace-nowrap"
                    title="Current router session counters since last reboot or peer reload"
                  >
                    Session
                  </th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[var(--border)]/60">
                {wgPeers.map((p) => (
                  <tr key={`${p.iface}-${p.peer_key}`} className="hover:bg-[var(--bg)]/50">
                    <td className="py-2.5 px-3 mono font-medium whitespace-nowrap">
                      {p.iface}
                    </td>
                    <td className="py-2.5 px-3">
                      <div className="mono text-[var(--fg)]" title={p.peer_key}>
                        {p.peer_key.length > 18
                          ? `${p.peer_key.slice(0, 10)}…${p.peer_key.slice(-6)}`
                          : p.peer_key}
                      </div>
                      {p.allowed_ips && (
                        <div className="mono text-[11px] text-[var(--muted)]">
                          {p.allowed_ips}
                        </div>
                      )}
                    </td>
                    <td className="py-2.5 px-3 mono whitespace-nowrap">
                      {p.endpoint || "-"}
                    </td>
                    <td className="py-2.5 px-3 mono whitespace-nowrap">
                      {formatHandshakeAge(p.latest_handshake)}
                    </td>
                    <td className="py-2.5 px-3 text-right mono tabular-nums whitespace-nowrap">
                      <span className="text-[var(--chart-cache)]">
                        {formatBytes(p.rx_24h ?? 0)}
                      </span>{" "}
                      /{" "}
                      <span className="text-[var(--chart-fwd)]">
                        {formatBytes(p.tx_24h ?? 0)}
                      </span>
                    </td>
                    <td className="py-2.5 px-3 text-right mono tabular-nums whitespace-nowrap">
                      <span className="text-[var(--chart-cache)]">
                        {formatBytes(p.rx_7d ?? 0)}
                      </span>{" "}
                      /{" "}
                      <span className="text-[var(--chart-fwd)]">
                        {formatBytes(p.tx_7d ?? 0)}
                      </span>
                    </td>
                    <td className="py-2.5 px-3 text-right mono tabular-nums whitespace-nowrap">
                      <span className="text-[var(--chart-cache)]">
                        {formatBytes(p.rx_30d ?? 0)}
                      </span>{" "}
                      /{" "}
                      <span className="text-[var(--chart-fwd)]">
                        {formatBytes(p.tx_30d ?? 0)}
                      </span>
                    </td>
                    <td
                      className="py-2.5 px-3 text-right mono tabular-nums whitespace-nowrap text-[var(--muted)]"
                      title="Current router session counter (resets on reboot or peer reload)"
                    >
                      {formatBytes(p.rx_bytes)} / {formatBytes(p.tx_bytes)}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </section>
  );
}
