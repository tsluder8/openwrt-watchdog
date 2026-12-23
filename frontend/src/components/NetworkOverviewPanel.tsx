import { useMemo, useState } from "react";
import type {
  DeviceSummary,
  Overview,
  RouterEthPort,
  RouterHistoryPoint,
  RouterStatusPayload,
  WifiStatusPayload,
} from "../api";
import { adblockBadge } from "../lib/adblockStatus";
import { dnsEncryptionBadge } from "../lib/dnsUpstream";
import { probeLabel } from "../lib/wanProbe";
import {
  computeWanThroughputSummary,
  formatBytesCompact,
  formatPortSpeed,
  formatRateBps,
  formatUptimeBrief,
} from "../lib/topology";
import { PopularServicesPanel } from "./PopularServicesPanel";

interface Props {
  overview: Overview | null;
  routerStatus: RouterStatusPayload | null;
  wifi: WifiStatusPayload | null;
  devices: DeviceSummary[];
  onNavigateTab: (
    tab: "topology" | "router" | "devices" | "dns" | "alerts"
  ) => void;
  onSelectDevice: (mac: string) => void;
}

function MiniSparkline({
  values,
  color,
  maxOverride,
}: {
  values: (number | null | undefined)[];
  color: string;
  maxOverride?: number;
}) {
  const nums = values.filter(
    (v): v is number => typeof v === "number" && Number.isFinite(v)
  );
  if (nums.length < 2) {
    return (
      <div className="h-8 flex items-center text-[11px] text-[var(--muted)]">
        Collecting history…
      </div>
    );
  }
  const minVal = Math.min(0, ...nums);
  const maxVal = Math.max(maxOverride ?? 0, ...nums, minVal + 1);
  const span = maxVal - minVal || 1;
  const width = 160;
  const height = 32;
  const pts = nums.map((v, i) => {
    const x = (i / (nums.length - 1)) * width;
    const y = height - 3 - ((v - minVal) / span) * (height - 6);
    return `${x.toFixed(1)},${y.toFixed(1)}`;
  });
  const area = `0,${height} ${pts.join(" ")} ${width},${height}`;

  return (
    <svg
      viewBox={`0 0 ${width} ${height}`}
      className="w-full h-8 overflow-visible"
      preserveAspectRatio="none"
      aria-hidden="true"
    >
      <polygon points={area} fill={color} fillOpacity="0.14" />
      <polyline
        points={pts.join(" ")}
        fill="none"
        stroke={color}
        strokeWidth="1.6"
        strokeLinejoin="round"
        strokeLinecap="round"
      />
    </svg>
  );
}

function WanThroughputChart({
  history,
  wanDevice,
}: {
  history: RouterHistoryPoint[];
  wanDevice: string;
}) {
  const [hoverIdx, setHoverIdx] = useState<number | null>(null);

  const points = useMemo(
    () =>
      history.filter(
        (p) =>
          (typeof p.wan_rx_bps === "number" && Number.isFinite(p.wan_rx_bps)) ||
          (typeof p.wan_tx_bps === "number" && Number.isFinite(p.wan_tx_bps))
      ),
    [history]
  );

  if (points.length < 2) {
    return (
      <div className="h-44 rounded-lg border border-dashed border-[var(--border)] bg-[var(--bg)]/50 flex flex-col items-center justify-center text-center px-4">
        <p className="text-xs text-[var(--muted)]">
          Waiting for at least 2 consecutive telemetry snapshots
          {wanDevice ? ` on ${wanDevice}` : ""} to chart 24h WAN throughput.
        </p>
      </div>
    );
  }

  const maxBps = Math.max(
    100_000, // floor at 100 Kbps for readable scaling when idle
    ...points.map((p) => Math.max(p.wan_rx_bps ?? 0, p.wan_tx_bps ?? 0))
  );

  const W = 560;
  const H = 160;
  const padTop = 10;
  const padBottom = 18;
  const usableH = H - padTop - padBottom;

  const toX = (idx: number) =>
    points.length === 1 ? W / 2 : (idx / (points.length - 1)) * W;
  const toY = (bps: number | null | undefined) => {
    const val = Math.max(0, bps ?? 0);
    return padTop + usableH - (val / maxBps) * usableH;
  };

  const rxCoords = points.map((p, i) => `${toX(i).toFixed(1)},${toY(p.wan_rx_bps).toFixed(1)}`);
  const txCoords = points.map((p, i) => `${toX(i).toFixed(1)},${toY(p.wan_tx_bps).toFixed(1)}`);
  const baseY = padTop + usableH;
  const rxArea = `0,${baseY} ${rxCoords.join(" ")} ${W},${baseY}`;
  const txArea = `0,${baseY} ${txCoords.join(" ")} ${W},${baseY}`;

  const activePoint = hoverIdx != null ? points[hoverIdx] : null;
  const activeX = hoverIdx != null ? toX(hoverIdx) : 0;

  const fmtTime = (iso: string) => {
    const d = new Date(iso);
    if (Number.isNaN(d.getTime())) return iso.slice(11, 16);
    return d.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });
  };

  return (
    <div className="space-y-1.5">
      <div className="relative">
        <svg
          viewBox={`0 0 ${W} ${H}`}
          className="w-full h-44 select-none"
          onMouseLeave={() => setHoverIdx(null)}
          onMouseMove={(e) => {
            const rect = e.currentTarget.getBoundingClientRect();
            const relX = Math.max(0, Math.min(1, (e.clientX - rect.left) / rect.width));
            setHoverIdx(Math.round(relX * (points.length - 1)));
          }}
        >
          {/* Horizontal grid lines */}
          {[0, 0.5, 1].map((frac) => {
            const y = padTop + usableH * (1 - frac);
            return (
              <g key={frac}>
                <line
                  x1={0}
                  y1={y}
                  x2={W}
                  y2={y}
                  stroke="var(--border)"
                  strokeDasharray={frac === 0 ? undefined : "3 3"}
                  strokeWidth="1"
                />
                {frac > 0 && (
                  <text
                    x={4}
                    y={y - 3}
                    fill="var(--muted)"
                    fontSize="9"
                    className="mono"
                  >
                    {formatRateBps(maxBps * frac)}
                  </text>
                )}
              </g>
            );
          })}

          {/* RX download area & line */}
          <polygon points={rxArea} fill="var(--primary)" fillOpacity="0.16" />
          <polyline
            points={rxCoords.join(" ")}
            fill="none"
            stroke="var(--primary)"
            strokeWidth="1.8"
            strokeLinejoin="round"
          />

          {/* TX upload area & line */}
          <polygon points={txArea} fill="var(--success)" fillOpacity="0.14" />
          <polyline
            points={txCoords.join(" ")}
            fill="none"
            stroke="var(--success)"
            strokeWidth="1.6"
            strokeLinejoin="round"
          />

          {/* Hover cursor */}
          {activePoint && (
            <g>
              <line
                x1={activeX}
                y1={padTop}
                x2={activeX}
                y2={baseY}
                stroke="var(--fg)"
                strokeOpacity="0.35"
                strokeDasharray="2 2"
              />
              <circle
                cx={activeX}
                cy={toY(activePoint.wan_rx_bps)}
                r="3.5"
                fill="var(--primary)"
                stroke="var(--card)"
                strokeWidth="1.5"
              />
              <circle
                cx={activeX}
                cy={toY(activePoint.wan_tx_bps)}
                r="3.5"
                fill="var(--success)"
                stroke="var(--card)"
                strokeWidth="1.5"
              />
            </g>
          )}

          {/* X-axis endpoints */}
          <text x={2} y={H - 3} fill="var(--muted)" fontSize="9" className="mono">
            {fmtTime(points[0].timestamp)}
          </text>
          <text
            x={W / 2}
            y={H - 3}
            textAnchor="middle"
            fill="var(--muted)"
            fontSize="9"
            className="mono"
          >
            {fmtTime(points[Math.floor(points.length / 2)].timestamp)}
          </text>
          <text
            x={W - 2}
            y={H - 3}
            textAnchor="end"
            fill="var(--muted)"
            fontSize="9"
            className="mono"
          >
            {fmtTime(points[points.length - 1].timestamp)}
          </text>
        </svg>

        {activePoint && (
          <div className="pointer-events-none absolute top-1 right-2 bg-[var(--bg)]/95 border border-[var(--border)] rounded-md px-2.5 py-1 text-[11px] mono shadow-md flex items-center gap-2.5">
            <span className="text-[var(--muted)]">{fmtTime(activePoint.timestamp)}</span>
            <span className="text-[var(--primary)]">
              ↓ {formatRateBps(activePoint.wan_rx_bps)}
            </span>
            <span className="text-[var(--success)]">
              ↑ {formatRateBps(activePoint.wan_tx_bps)}
            </span>
          </div>
        )}
      </div>
    </div>
  );
}

function VitalGauge({
  label,
  valueText,
  pct,
  tone,
  sparkValues,
  maxOverride,
}: {
  label: string;
  valueText: string;
  pct: number;
  tone: "ok" | "warn" | "danger";
  sparkValues: (number | null | undefined)[];
  maxOverride?: number;
}) {
  const color =
    tone === "danger"
      ? "var(--error)"
      : tone === "warn"
      ? "var(--warning)"
      : "var(--primary)";
  const clamped = Math.max(0, Math.min(100, pct));

  return (
    <div className="rounded-lg bg-[var(--bg)] border border-[var(--border)] p-3 space-y-2">
      <div className="flex items-baseline justify-between gap-2">
        <span className="text-xs text-[var(--muted)]">{label}</span>
        <span
          className={`text-sm font-semibold mono tabular-nums ${
            tone === "danger"
              ? "text-[var(--error)]"
              : tone === "warn"
              ? "text-[var(--warning)]"
              : "text-[var(--fg)]"
          }`}
        >
          {valueText}
        </span>
      </div>
      <div className="h-1.5 rounded-full bg-[var(--border)]/70 overflow-hidden">
        <div
          className="h-full rounded-full transition-all duration-300"
          style={{ width: `${clamped}%`, backgroundColor: color }}
        />
      </div>
      <MiniSparkline values={sparkValues} color={color} maxOverride={maxOverride} />
    </div>
  );
}

function PortTile({
  port,
  isWan,
}: {
  port: RouterEthPort;
  isWan: boolean;
}) {
  const speed = formatPortSpeed(port.speed_mbps);
  const borderCls = port.degraded
    ? "border-[var(--warning)]/60 bg-[var(--warning)]/10"
    : port.link_up
    ? isWan
      ? "border-[var(--primary)]/50 bg-[var(--primary)]/10"
      : "border-[var(--success)]/40 bg-[var(--success)]/10"
    : "border-[var(--border)] bg-[var(--bg)]/70 opacity-65";

  const dotCls = port.degraded
    ? "bg-[var(--warning)]"
    : port.link_up
    ? isWan
      ? "bg-[var(--primary)]"
      : "bg-[var(--success)]"
    : "bg-[var(--muted)]/50";

  return (
    <div
      title={
        port.degraded
          ? `${port.name}: ${port.degraded_reason}`
          : `${port.name}: ${port.link_up ? `${speed} ${port.duplex}` : "Link down"}`
      }
      className={`rounded-lg border px-2.5 py-2 flex flex-col justify-between gap-1.5 min-w-[76px] ${borderCls}`}
    >
      <div className="flex items-center justify-between gap-1">
        <span className="mono text-[11px] font-semibold text-[var(--fg)]">
          {port.name}
        </span>
        <span className={`w-2 h-2 rounded-full ${dotCls}`} />
      </div>
      <div className="flex items-center justify-between gap-1">
        <span className="mono text-[11px] font-medium text-[var(--fg)]">
          {port.link_up ? speed : "—"}
        </span>
        {isWan ? (
          <span className="text-[10px] px-1 py-0.2 rounded bg-[var(--primary)]/20 text-[var(--primary)] font-medium">
            WAN
          </span>
        ) : port.is_switch ? (
          <span className="text-[10px] px-1 py-0.2 rounded bg-[var(--warning)]/20 text-[var(--warning)] font-medium">
            SW·{port.wired_device_count}
          </span>
        ) : (port.wired_device_count ?? 0) > 0 ? (
          <span className="text-[10px] text-[var(--muted)] mono">
            {port.wired_device_count}d
          </span>
        ) : null}
      </div>
    </div>
  );
}

export function NetworkOverviewPanel({
  overview,
  routerStatus,
  wifi,
  devices,
  onNavigateTab,
  onSelectDevice,
}: Props) {
  const latest = routerStatus?.latest ?? null;
  const adblock = adblockBadge(routerStatus);
  const encryption = dnsEncryptionBadge(routerStatus);
  const history = routerStatus?.history_24h ?? [];
  const wanSummary = useMemo(
    () => computeWanThroughputSummary(routerStatus),
    [routerStatus]
  );

  const ethPorts = routerStatus?.eth_ports ?? latest?.eth_ports ?? [];
  const wanDevice = (latest?.wan_device || wanSummary.wanDevice || "").trim();
  const radios =
    wifi?.radios && wifi.radios.length > 0
      ? wifi.radios
      : routerStatus?.wifi_radios ?? [];
  const wifiClients = wifi?.clients ?? [];
  const wgPeers = routerStatus?.wireguard_peers ?? [];
  const probeSummary = routerStatus?.wan_probes ?? null;
  const recentLatencies = useMemo(
    () =>
      [...(probeSummary?.recent ?? [])]
        .reverse()
        .map((s) => (s.success ? s.latency_ms : null)),
    [probeSummary]
  );

  const signalBuckets = useMemo(() => {
    let strong = 0;
    let good = 0;
    let fair = 0;
    let weak = 0;
    for (const c of wifiClients) {
      if (c.signal_dbm == null) continue;
      if (c.signal_dbm >= -60) strong += 1;
      else if (c.signal_dbm >= -70) good += 1;
      else if (c.signal_dbm >= -79) fair += 1;
      else weak += 1;
    }
    return { strong, good, fair, weak, total: strong + good + fair + weak };
  }, [wifiClients]);

  const weakestClients = useMemo(
    () =>
      [...wifiClients]
        .filter((c) => c.signal_dbm != null)
        .sort((a, b) => (a.signal_dbm ?? 0) - (b.signal_dbm ?? 0))
        .slice(0, 3),
    [wifiClients]
  );

  const deviceSplit = useMemo(() => {
    let online = 0;
    let wifiCount = 0;
    let wiredCount = 0;
    let trusted = 0;
    for (const d of devices) {
      if (d.is_online) online += 1;
      if (d.trusted) trusted += 1;
      if (d.wifi_iface) wifiCount += 1;
      else if (d.wired_port) wiredCount += 1;
    }
    return {
      total: devices.length,
      online,
      wifiCount,
      wiredCount,
      otherCount: Math.max(0, devices.length - wifiCount - wiredCount),
      trusted,
    };
  }, [devices]);

  const nowEpochSec = Math.floor(Date.now() / 1000);
  const activeWgPeers = wgPeers.filter(
    (p) => p.latest_handshake > 0 && nowEpochSec - p.latest_handshake <= 300
  );
  const wgRx24h = wgPeers.reduce((sum, p) => sum + (p.rx_24h ?? 0), 0);
  const wgTx24h = wgPeers.reduce((sum, p) => sum + (p.tx_24h ?? 0), 0);

  const load1m = latest?.load_1m ?? null;
  const memPct = latest?.mem_used_pct ?? null;
  const tempC = latest?.temp_c ?? null;

  const recentActiveAlerts =
    (overview?.recent_suspicious_open ?? overview?.suspicious_open ?? 0) +
    (overview?.recent_worth_a_look_open ?? overview?.worth_a_look_open ?? 0);
  const staleUnacked = Math.max(
    0,
    (overview?.suspicious_open ?? 0) +
      (overview?.worth_a_look_open ?? 0) -
      recentActiveAlerts
  );

  return (
    <div className="space-y-4">
      {/* Row 1: WAN Throughput (24h) + WAN Reachability & Latency */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
        <section className="lg:col-span-2 bg-[var(--card)] border border-[var(--border)] rounded-lg p-4 space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2 flex-wrap">
              <h2 className="text-sm font-semibold">WAN Throughput (24h)</h2>
              {wanDevice && (
                <span className="mono text-[11px] px-2 py-0.5 rounded-full bg-[var(--bg)] border border-[var(--border)] text-[var(--muted)]">
                  {wanDevice}
                  {latest?.wan_proto ? ` · ${latest.wan_proto}` : ""}
                </span>
              )}
              {latest?.wan_exposure_label && (
                <span
                  title={latest.wan_exposure_hint || latest.wan_exposure_label}
                  className={`text-[11px] px-2 py-0.5 rounded-full border ${
                    latest.wan_exposure === "public"
                      ? "bg-[var(--success)]/12 text-[var(--success)] border-[var(--success)]/30"
                      : latest.wan_exposure === "cgnat" ||
                        latest.wan_exposure === "private"
                      ? "bg-[var(--warning)]/12 text-[var(--warning)] border-[var(--warning)]/30"
                      : "bg-[var(--bg)] text-[var(--muted)] border-[var(--border)]"
                  }`}
                >
                  {latest.wan_exposure_label}
                </span>
              )}
            </div>
            <div className="flex items-center gap-3 text-xs mono tabular-nums">
              <span className="text-[var(--primary)] font-semibold">
                ↓ {formatRateBps(wanSummary.currentRxBps)}
              </span>
              <span className="text-[var(--success)] font-semibold">
                ↑ {formatRateBps(wanSummary.currentTxBps)}
              </span>
            </div>
          </div>

          <WanThroughputChart history={history} wanDevice={wanDevice} />

          <div className="flex flex-wrap items-center justify-between gap-2 pt-1 border-t border-[var(--border)]/60 text-xs text-[var(--muted)]">
            <div className="flex flex-wrap items-center gap-4 mono tabular-nums text-[11px]">
              <span>
                Peak ↓{" "}
                <strong className="text-[var(--fg)]">
                  {formatRateBps(wanSummary.peakRxBps)}
                </strong>
              </span>
              <span>
                Peak ↑{" "}
                <strong className="text-[var(--fg)]">
                  {formatRateBps(wanSummary.peakTxBps)}
                </strong>
              </span>
              <span>
                Avg ↓{" "}
                <strong className="text-[var(--fg)]">
                  {formatRateBps(wanSummary.avgRxBps)}
                </strong>
              </span>
              {latest?.wan_ip && (
                <span>
                  IP <strong className="text-[var(--fg)]">{latest.wan_ip}</strong>
                </span>
              )}
            </div>
            <button
              type="button"
              onClick={() => onNavigateTab("router")}
              className="text-xs text-[var(--primary)] hover:underline cursor-pointer"
            >
              Interface details →
            </button>
          </div>
        </section>

        {/* WAN Probes & Latency */}
        <section className="bg-[var(--card)] border border-[var(--border)] rounded-lg p-4 flex flex-col justify-between gap-3">
          <div className="space-y-3">
            <div className="flex items-center justify-between gap-2">
              <h2 className="text-sm font-semibold">WAN Latency & Uptime</h2>
              <span
                className={`inline-flex items-center gap-1.5 text-[11px] font-medium px-2 py-0.5 rounded-full border ${
                  latest?.wan_up === false
                    ? "bg-[var(--error)]/15 text-[var(--error)] border-[var(--error)]/30"
                    : latest?.wan_up === true
                    ? "bg-[var(--success)]/15 text-[var(--success)] border-[var(--success)]/30"
                    : "bg-[var(--bg)] text-[var(--muted)] border-[var(--border)]"
                }`}
              >
                <span
                  className={`w-1.5 h-1.5 rounded-full ${
                    latest?.wan_up === false
                      ? "bg-[var(--error)]"
                      : latest?.wan_up === true
                      ? "bg-[var(--success)]"
                      : "bg-[var(--muted)]"
                  }`}
                />
                {latest?.wan_up === false
                  ? "WAN Down"
                  : latest?.wan_up === true
                  ? "WAN Up"
                  : "No Telemetry"}
              </span>
            </div>

            <div className="grid grid-cols-2 gap-2.5">
              <div className="rounded-lg bg-[var(--bg)] border border-[var(--border)] p-2.5">
                <div className="text-[11px] text-[var(--muted)]">24h Uptime</div>
                <div className="mt-0.5 text-lg font-semibold mono tabular-nums text-[var(--success)]">
                  {probeSummary?.overall_uptime_pct != null
                    ? `${probeSummary.overall_uptime_pct.toFixed(2)}%`
                    : "—"}
                </div>
              </div>
              <div className="rounded-lg bg-[var(--bg)] border border-[var(--border)] p-2.5">
                <div className="text-[11px] text-[var(--muted)]">Avg Latency</div>
                <div className="mt-0.5 text-lg font-semibold mono tabular-nums text-[var(--fg)]">
                  {probeSummary?.avg_latency_ms != null
                    ? `${probeSummary.avg_latency_ms.toFixed(1)} ms`
                    : "—"}
                </div>
              </div>
            </div>

            <div>
              <div className="flex items-center justify-between text-[11px] text-[var(--muted)] mb-1">
                <span>Recent probe RTT</span>
                <span className="mono">
                  {routerStatus?.wan_outages_24h_count ?? 0} outages (24h)
                </span>
              </div>
              <MiniSparkline values={recentLatencies} color="var(--success)" />
            </div>

            {probeSummary && probeSummary.targets.length > 0 && (
              <div className="space-y-1.5">
                {probeSummary.targets.map((t) => (
                  <div
                    key={t.target}
                    title={t.target}
                    className="flex items-center justify-between text-xs px-2.5 py-1.5 rounded-md bg-[var(--bg)] border border-[var(--border)]"
                  >
                    <span className="flex items-center gap-2 mono text-[11px]">
                      <span
                        className={`w-1.5 h-1.5 rounded-full ${
                          t.latest_success
                            ? "bg-[var(--success)]"
                            : "bg-[var(--error)]"
                        }`}
                      />
                      {probeLabel(t.target)}
                    </span>
                    <span className="mono text-[11px] text-[var(--muted)] tabular-nums">
                      {t.latest_success && t.latest_latency_ms != null
                        ? `${t.latest_latency_ms.toFixed(1)} ms`
                        : "FAIL"}{" "}
                      · {t.uptime_pct.toFixed(1)}%
                    </span>
                  </div>
                ))}
              </div>
            )}
          </div>

          <div className="flex items-center justify-between pt-2 border-t border-[var(--border)]/60 text-xs">
            <span className="text-[var(--muted)]">
              WAN up {formatUptimeBrief(latest?.wan_uptime_seconds)}
            </span>
            <button
              type="button"
              onClick={() => onNavigateTab("topology")}
              className="text-[var(--primary)] hover:underline cursor-pointer"
            >
              View topology →
            </button>
          </div>
        </section>
      </div>

      {routerStatus?.service_checks && (
        <PopularServicesPanel summary={routerStatus.service_checks} />
      )}

      {/* Row 2: Router Hardware Vitals + Physical Ethernet Ports */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        <section className="bg-[var(--card)] border border-[var(--border)] rounded-lg p-4 space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div>
              <h2 className="text-sm font-semibold">
                {latest?.router_name || "Router Hardware"}
              </h2>
              <p className="text-xs text-[var(--muted)]">
                {latest?.openwrt_version || "OpenWrt"} • Uptime{" "}
                <span className="mono text-[var(--fg)]">
                  {formatUptimeBrief(latest?.uptime_seconds)}
                </span>
              </p>
            </div>
            <button
              type="button"
              onClick={() => onNavigateTab("router")}
              className="text-xs text-[var(--primary)] hover:underline cursor-pointer"
            >
              Full router panel →
            </button>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-3 gap-2.5">
            <VitalGauge
              label="CPU Load (1m)"
              valueText={load1m != null ? load1m.toFixed(2) : "—"}
              pct={load1m != null ? Math.min(100, (load1m / 4) * 100) : 0}
              tone={
                load1m != null && load1m >= 4
                  ? "danger"
                  : load1m != null && load1m >= 2
                  ? "warn"
                  : "ok"
              }
              sparkValues={history.map((h) => h.load_1m)}
              maxOverride={2}
            />
            <VitalGauge
              label="Memory"
              valueText={memPct != null ? `${Math.round(memPct)}%` : "—"}
              pct={memPct ?? 0}
              tone={
                memPct != null && memPct >= 85
                  ? "danger"
                  : memPct != null && memPct >= 70
                  ? "warn"
                  : "ok"
              }
              sparkValues={history.map((h) => h.mem_used_pct)}
              maxOverride={100}
            />
            <VitalGauge
              label="SoC Temp"
              valueText={tempC != null ? `${tempC.toFixed(1)}°C` : "—"}
              pct={tempC != null ? Math.min(100, (tempC / 90) * 100) : 0}
              tone={
                tempC != null && tempC >= 75
                  ? "danger"
                  : tempC != null && tempC >= 60
                  ? "warn"
                  : "ok"
              }
              sparkValues={history.map((h) => h.temp_c)}
              maxOverride={85}
            />
          </div>
        </section>

        <section className="bg-[var(--card)] border border-[var(--border)] rounded-lg p-4 flex flex-col justify-between gap-3">
          <div className="space-y-3">
            <div className="flex items-center justify-between gap-2">
              <div>
                <h2 className="text-sm font-semibold">Physical Ethernet Ports</h2>
                <p className="text-xs text-[var(--muted)]">
                  Link speed, duplex, and bridge FDB switch detection
                </p>
              </div>
              <button
                type="button"
                onClick={() => onNavigateTab("topology")}
                className="text-xs text-[var(--primary)] hover:underline cursor-pointer"
              >
                Topology map →
              </button>
            </div>

            {ethPorts.length > 0 ? (
              <div className="grid grid-cols-2 sm:grid-cols-4 gap-2">
                {ethPorts.map((port) => (
                  <PortTile
                    key={port.name}
                    port={port}
                    isWan={Boolean(wanDevice && port.name === wanDevice)}
                  />
                ))}
              </div>
            ) : (
              <p className="text-xs text-[var(--muted)] py-4">
                No physical Ethernet port link states reported yet.
              </p>
            )}
          </div>

          <div className="flex flex-wrap items-center gap-3 pt-2 border-t border-[var(--border)]/60 text-[11px] text-[var(--muted)]">
            <span className="inline-flex items-center gap-1.5">
              <span className="w-2 h-2 rounded-full bg-[var(--primary)]" /> WAN
            </span>
            <span className="inline-flex items-center gap-1.5">
              <span className="w-2 h-2 rounded-full bg-[var(--success)]" /> Active LAN
            </span>
            <span className="inline-flex items-center gap-1.5">
              <span className="w-2 h-2 rounded-full bg-[var(--warning)]" /> Degraded / Switch
            </span>
            <span className="inline-flex items-center gap-1.5">
              <span className="w-2 h-2 rounded-full bg-[var(--muted)]/50" /> No link
            </span>
          </div>
        </section>
      </div>

      {/* Row 3: Wi-Fi Spectrum & Signal + WireGuard & Clients + Compact DNS & Alerts */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
        {/* Wi-Fi Radios & Signal Health */}
        <section className="bg-[var(--card)] border border-[var(--border)] rounded-lg p-4 flex flex-col justify-between gap-3">
          <div className="space-y-3">
            <div className="flex items-center justify-between gap-2">
              <h2 className="text-sm font-semibold">Wi-Fi Radios & Signal</h2>
              <span className="mono text-xs text-[var(--muted)]">
                {wifiClients.length} clients
              </span>
            </div>

            {radios.length > 0 ? (
              <div className="space-y-1.5">
                {radios.map((r) => (
                  <div
                    key={r.iface}
                    className="flex items-center justify-between gap-2 px-2.5 py-2 rounded-md bg-[var(--bg)] border border-[var(--border)] text-xs"
                  >
                    <div className="min-w-0">
                      <div className="font-medium text-[var(--fg)] truncate">
                        {r.band || r.iface}
                        {r.ssid ? ` · ${r.ssid}` : ""}
                      </div>
                      <div className="mono text-[11px] text-[var(--muted)]">
                        {r.iface}
                        {r.channel != null ? ` · Ch ${r.channel}` : ""}
                        {r.width ? ` · ${r.width}` : ""}
                        {r.noise_dbm != null ? ` · ${r.noise_dbm} dBm` : ""}
                      </div>
                    </div>
                    <span className="mono text-xs font-semibold px-2 py-0.5 rounded-full bg-[var(--card)] border border-[var(--border)] shrink-0">
                      {r.client_count}
                    </span>
                  </div>
                ))}
              </div>
            ) : (
              <p className="text-xs text-[var(--muted)]">No Wi-Fi radios reported.</p>
            )}

            {signalBuckets.total > 0 && (
              <div className="space-y-1.5">
                <div className="flex items-center justify-between text-[11px] text-[var(--muted)]">
                  <span>Signal quality</span>
                  <span className="mono">
                    {signalBuckets.strong + signalBuckets.good} strong/good ·{" "}
                    {signalBuckets.fair + signalBuckets.weak} fair/weak
                  </span>
                </div>
                <div className="h-2 rounded-full overflow-hidden flex bg-[var(--border)]">
                  {signalBuckets.strong > 0 && (
                    <div
                      style={{ width: `${(signalBuckets.strong / signalBuckets.total) * 100}%` }}
                      className="bg-[var(--success)]"
                      title={`Strong (>= -60 dBm): ${signalBuckets.strong}`}
                    />
                  )}
                  {signalBuckets.good > 0 && (
                    <div
                      style={{ width: `${(signalBuckets.good / signalBuckets.total) * 100}%` }}
                      className="bg-[var(--primary)]"
                      title={`Good (-61 to -70 dBm): ${signalBuckets.good}`}
                    />
                  )}
                  {signalBuckets.fair > 0 && (
                    <div
                      style={{ width: `${(signalBuckets.fair / signalBuckets.total) * 100}%` }}
                      className="bg-[var(--warning)]"
                      title={`Fair (-71 to -79 dBm): ${signalBuckets.fair}`}
                    />
                  )}
                  {signalBuckets.weak > 0 && (
                    <div
                      style={{ width: `${(signalBuckets.weak / signalBuckets.total) * 100}%` }}
                      className="bg-[var(--error)]"
                      title={`Weak (<= -80 dBm): ${signalBuckets.weak}`}
                    />
                  )}
                </div>
              </div>
            )}

            {weakestClients.length > 0 && (
              <div className="space-y-1">
                <div className="text-[11px] text-[var(--muted)]">Weakest signals</div>
                {weakestClients.map((c) => (
                  <button
                    key={c.mac}
                    type="button"
                    onClick={() => onSelectDevice(c.mac)}
                    className="w-full flex items-center justify-between text-xs px-2 py-1 rounded hover:bg-[var(--bg)] transition cursor-pointer text-left"
                  >
                    <span className="truncate text-[var(--fg)]">
                      {c.device_name || c.ip || c.mac}
                    </span>
                    <span
                      className={`mono text-[11px] shrink-0 ${
                        (c.signal_dbm ?? 0) <= -78
                          ? "text-[var(--error)]"
                          : (c.signal_dbm ?? 0) <= -70
                          ? "text-[var(--warning)]"
                          : "text-[var(--success)]"
                      }`}
                    >
                      {c.signal_dbm} dBm
                    </span>
                  </button>
                ))}
              </div>
            )}
          </div>

          <div className="pt-2 border-t border-[var(--border)]/60 flex justify-end">
            <button
              type="button"
              onClick={() => onNavigateTab("router")}
              className="text-xs text-[var(--primary)] hover:underline cursor-pointer"
            >
              Wi-Fi & roaming details →
            </button>
          </div>
        </section>

        {/* Clients & WireGuard */}
        <section className="bg-[var(--card)] border border-[var(--border)] rounded-lg p-4 flex flex-col justify-between gap-3">
          <div className="space-y-3">
            <div className="flex items-center justify-between gap-2">
              <h2 className="text-sm font-semibold">Clients & VPN</h2>
              <span className="mono text-xs text-[var(--success)]">
                {deviceSplit.online}/{deviceSplit.total} online
              </span>
            </div>

            <div className="grid grid-cols-3 gap-2">
              <div className="rounded-lg bg-[var(--bg)] border border-[var(--border)] p-2.5 text-center">
                <div className="text-base font-semibold mono tabular-nums text-[var(--primary)]">
                  {deviceSplit.wifiCount}
                </div>
                <div className="text-[11px] text-[var(--muted)]">Wi-Fi</div>
              </div>
              <div className="rounded-lg bg-[var(--bg)] border border-[var(--border)] p-2.5 text-center">
                <div className="text-base font-semibold mono tabular-nums text-[var(--success)]">
                  {deviceSplit.wiredCount}
                </div>
                <div className="text-[11px] text-[var(--muted)]">Wired</div>
              </div>
              <div className="rounded-lg bg-[var(--bg)] border border-[var(--border)] p-2.5 text-center">
                <div className="text-base font-semibold mono tabular-nums text-[var(--fg)]">
                  {deviceSplit.otherCount}
                </div>
                <div className="text-[11px] text-[var(--muted)]">LAN/ARP</div>
              </div>
            </div>

            <div className="rounded-lg bg-[var(--bg)] border border-[var(--border)] p-3 space-y-1.5">
              <div className="flex items-center justify-between text-xs">
                <span className="font-medium text-[var(--fg)]">WireGuard Tunnels</span>
                <span className="mono text-[11px] text-[var(--muted)]">
                  {activeWgPeers.length}/{wgPeers.length} active
                </span>
              </div>
              {wgPeers.length > 0 ? (
                <div className="text-[11px] text-[var(--muted)] mono flex items-center justify-between">
                  <span>24h ↓ {formatBytesCompact(wgRx24h)}</span>
                  <span>24h ↑ {formatBytesCompact(wgTx24h)}</span>
                </div>
              ) : (
                <p className="text-[11px] text-[var(--muted)]">
                  No WireGuard peers reported on router.
                </p>
              )}
            </div>

            <div className="flex items-center justify-between text-xs text-[var(--muted)] px-1">
              <span>
                Trusted:{" "}
                <strong className="text-[var(--fg)] mono">
                  {deviceSplit.trusted}/{deviceSplit.total}
                </strong>
              </span>
              <span>
                Random MACs:{" "}
                <strong className="text-[var(--warning)] mono">
                  {overview?.random_mac_count ?? 0}
                </strong>
              </span>
            </div>
          </div>

          <div className="pt-2 border-t border-[var(--border)]/60 flex items-center justify-between">
            <button
              type="button"
              onClick={() => onNavigateTab("topology")}
              className="text-xs text-[var(--muted)] hover:text-[var(--fg)] cursor-pointer"
            >
              Topology →
            </button>
            <button
              type="button"
              onClick={() => onNavigateTab("devices")}
              className="text-xs text-[var(--primary)] hover:underline cursor-pointer"
            >
              Device roster →
            </button>
          </div>
        </section>

        {/* Compact DNS & Alerts Summary (secondary module, NetPulse style) */}
        <section className="bg-[var(--card)] border border-[var(--border)] rounded-lg p-4 flex flex-col justify-between gap-3">
          <div className="space-y-3">
            <div className="flex items-center justify-between gap-2">
              <h2 className="text-sm font-semibold">DNS & Watchdog Summary</h2>
              <span className="text-[11px] px-2 py-0.5 rounded-full bg-[var(--bg)] border border-[var(--border)] text-[var(--muted)]">
                dnsmasq
              </span>
            </div>

            {adblock && (
              <div
                title={adblock.hint}
                className="rounded-lg bg-[var(--bg)] border border-[var(--border)] p-3 space-y-1"
              >
                <div className="flex items-center justify-between gap-2 text-xs">
                  <span className="text-[var(--muted)]">Ad blocking</span>
                  <span
                    className={`px-1.5 py-0.5 rounded-full text-[11px] font-medium border shrink-0 ${adblock.cls}`}
                  >
                    {adblock.label}
                  </span>
                </div>
                {(adblock.domains || adblock.listAge) && (
                  <div className="flex flex-wrap items-center justify-between gap-x-2 text-[11px] text-[var(--muted)]">
                    {adblock.domains && (
                      <span className="mono tabular-nums">{adblock.domains}</span>
                    )}
                    {adblock.listAge && <span>{adblock.listAge}</span>}
                  </div>
                )}
                {adblock.reason && (
                  <p className="text-[11px] text-[var(--muted)]">{adblock.reason}</p>
                )}
              </div>
            )}

            {encryption && (
              <div
                title={encryption.hint}
                className="rounded-lg bg-[var(--bg)] border border-[var(--border)] p-3 space-y-1"
              >
                <div className="flex items-center justify-between gap-2 text-xs">
                  <span className="text-[var(--muted)]">Upstream DNS</span>
                  <span
                    className={`px-1.5 py-0.5 rounded-full text-[11px] font-medium border shrink-0 ${encryption.cls}`}
                  >
                    {encryption.label}
                  </span>
                </div>
                {encryption.providers && (
                  <p className="text-[11px] text-[var(--muted)]">
                    {encryption.providers} (DoH)
                  </p>
                )}
                {encryption.reason && (
                  <p className="text-[11px] text-[var(--muted)]">{encryption.reason}</p>
                )}
              </div>
            )}

            <div className="grid grid-cols-2 gap-2">
              <div className="rounded-lg bg-[var(--bg)] border border-[var(--border)] p-2.5">
                <div className="text-[11px] text-[var(--muted)]">Queries (24h)</div>
                <div className="mt-0.5 text-base font-semibold mono tabular-nums">
                  {(overview?.queries_24h ?? 0).toLocaleString()}
                </div>
                <div className="text-[11px] text-[var(--success)] mono">
                  {overview?.cache_hit_pct ?? 0}% cached
                </div>
              </div>
              <div className="rounded-lg bg-[var(--bg)] border border-[var(--border)] p-2.5">
                <div className="text-[11px] text-[var(--muted)]">Filtered / Errors</div>
                <div className="mt-0.5 text-base font-semibold mono tabular-nums">
                  {overview?.blocked_pct ?? 0}%
                </div>
                <div className="text-[11px] text-[var(--muted)] mono">
                  {overview?.nxdomain_pct ?? 0}% NX · {overview?.servfail_24h ?? 0} SF
                </div>
              </div>
            </div>

            <div className="rounded-lg bg-[var(--bg)] border border-[var(--border)] p-3 space-y-1">
              <div className="flex items-center justify-between text-xs">
                <span className="text-[var(--muted)]">
                  Active alerts ({overview?.active_alert_window_hours ?? 6}h)
                </span>
                <span
                  className={`mono font-semibold ${
                    (overview?.recent_infra_suspicious_open ?? 0) > 0
                      ? "text-[var(--error)]"
                      : recentActiveAlerts > 0
                      ? "text-[var(--warning)]"
                      : "text-[var(--success)]"
                  }`}
                >
                  {recentActiveAlerts}
                </span>
              </div>
              <div className="flex items-center justify-between text-[11px] text-[var(--muted)]">
                <span>
                  {overview?.recent_suspicious_open ?? 0} suspicious ·{" "}
                  {overview?.recent_worth_a_look_open ?? 0} worth-a-look
                </span>
                {staleUnacked > 0 && (
                  <span className="mono">+{staleUnacked} older</span>
                )}
              </div>
            </div>
          </div>

          <div className="pt-2 border-t border-[var(--border)]/60 flex items-center justify-between">
            <button
              type="button"
              onClick={() => onNavigateTab("alerts")}
              className="text-xs text-[var(--muted)] hover:text-[var(--fg)] cursor-pointer"
            >
              Alerts ({overview?.open_alerts ?? 0}) →
            </button>
            <button
              type="button"
              onClick={() => onNavigateTab("dns")}
              className="text-xs text-[var(--primary)] hover:underline cursor-pointer"
            >
              Open DNS module →
            </button>
          </div>
        </section>
      </div>
    </div>
  );
}
