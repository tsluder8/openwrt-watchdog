import { useMemo, useState } from "react";
import type {
  DeviceSummary,
  RouterStatusPayload,
  WifiStatusPayload,
} from "../api";
import {
  buildNetworkTopology,
  formatBytesCompact,
  formatPortSpeed,
  formatRateBps,
  formatUptimeBrief,
  type TopologyBranchNode,
  type TopologyClientNode,
} from "../lib/topology";

interface Props {
  routerStatus: RouterStatusPayload | null;
  wifi: WifiStatusPayload | null;
  devices: DeviceSummary[];
  onSelectDevice: (mac: string) => void;
  onOpenRouter: () => void;
}

function signalToneClass(dbm: number | null): string {
  if (dbm == null) return "text-[var(--muted)]";
  if (dbm >= -62) return "text-[var(--success)]";
  if (dbm >= -74) return "text-[var(--warning)]";
  return "text-[var(--error)]";
}

function ClientNodeCard({
  client,
  dimmed,
  onSelect,
}: {
  client: TopologyClientNode;
  dimmed: boolean;
  onSelect: () => void;
}) {
  return (
    <button
      type="button"
      onClick={onSelect}
      title={`${client.name}${client.ip ? ` (${client.ip})` : ""}${
        client.vendor ? ` • ${client.vendor}` : ""
      } — Click for device details`}
      className={`w-full text-left px-2.5 py-2 rounded-md border transition cursor-pointer flex items-center justify-between gap-2 ${
        dimmed
          ? "opacity-30 border-[var(--border)]/50 bg-[var(--bg)]/40"
          : client.openAlerts > 0
          ? "border-[var(--warning)]/50 bg-[var(--warning)]/5 hover:border-[var(--warning)]"
          : "border-[var(--border)] bg-[var(--bg)] hover:border-[var(--primary)]/70"
      }`}
    >
      <div className="min-w-0 flex items-center gap-2">
        <span
          className={`w-1.5 h-1.5 rounded-full shrink-0 ${
            client.isOnline ? "bg-[var(--success)]" : "bg-[var(--muted)]/50"
          }`}
        />
        <div className="min-w-0">
          <div className="text-xs font-medium text-[var(--fg)] truncate">
            {client.name}
          </div>
          <div className="mono text-[10px] text-[var(--muted)] truncate">
            {client.ip || client.mac}
            {client.vendor && client.vendor !== "Unknown"
              ? ` · ${client.vendor}`
              : ""}
          </div>
        </div>
      </div>

      <div className="flex items-center gap-1.5 shrink-0">
        {client.openAlerts > 0 && (
          <span
            className="mono text-[10px] px-1.5 py-0.2 rounded-full bg-[var(--warning)]/20 text-[var(--warning)]"
            title={`${client.openAlerts} open alert(s)`}
          >
            !{client.openAlerts}
          </span>
        )}
        {client.signalDbm != null && (
          <span
            className={`mono text-[11px] tabular-nums ${signalToneClass(
              client.signalDbm
            )}`}
          >
            {client.signalDbm} dBm
          </span>
        )}
      </div>
    </button>
  );
}

function BranchCard({
  branch,
  searchQuery,
  hoveredBranchId,
  onHoverBranch,
  onSelectDevice,
}: {
  branch: TopologyBranchNode;
  searchQuery: string;
  hoveredBranchId: string | null;
  onHoverBranch: (id: string | null) => void;
  onSelectDevice: (mac: string) => void;
}) {
  const q = searchQuery.trim().toLowerCase();
  const isClientMatch = (c: TopologyClientNode) => {
    if (!q) return true;
    return (
      c.name.toLowerCase().includes(q) ||
      c.ip.toLowerCase().includes(q) ||
      c.mac.toLowerCase().includes(q) ||
      c.vendor.toLowerCase().includes(q) ||
      c.category.toLowerCase().includes(q)
    );
  };
  const branchMatches =
    !q ||
    branch.label.toLowerCase().includes(q) ||
    branch.sublabel.toLowerCase().includes(q) ||
    branch.clients.some(isClientMatch);

  const isDimmed =
    (hoveredBranchId != null && hoveredBranchId !== branch.id) ||
    !branchMatches;

  const accentBorder =
    branch.kind === "wifi_radio"
      ? "border-[var(--primary)]/40"
      : branch.kind === "wired_port"
      ? branch.degraded
        ? "border-[var(--warning)]/55"
        : "border-[var(--success)]/40"
      : "border-[var(--border)]";

  const badgeTone =
    branch.kind === "wifi_radio"
      ? "bg-[var(--primary)]/15 text-[var(--primary)] border-[var(--primary)]/30"
      : branch.kind === "wired_port"
      ? branch.degraded
        ? "bg-[var(--warning)]/15 text-[var(--warning)] border-[var(--warning)]/30"
        : "bg-[var(--success)]/15 text-[var(--success)] border-[var(--success)]/30"
      : "bg-[var(--bg)] text-[var(--muted)] border-[var(--border)]";

  return (
    <div
      onMouseEnter={() => onHoverBranch(branch.id)}
      onMouseLeave={() => onHoverBranch(null)}
      className={`rounded-xl bg-[var(--card)] border ${accentBorder} p-3.5 flex flex-col gap-3 transition ${
        isDimmed ? "opacity-45" : "opacity-100"
      }`}
    >
      {/* Access Node Header */}
      <div className="flex items-start justify-between gap-2">
        <div className="min-w-0">
          <div className="flex items-center gap-2 flex-wrap">
            <span className="text-xs font-semibold text-[var(--fg)]">
              {branch.kind === "wifi_radio"
                ? "📶"
                : branch.kind === "wired_port"
                ? "🔌"
                : "🌐"}{" "}
              {branch.label}
            </span>
          </div>
          <p className="text-[11px] text-[var(--muted)] mono truncate mt-0.5">
            {branch.sublabel}
          </p>
        </div>
        <span
          className={`mono text-[11px] px-2 py-0.5 rounded-full border shrink-0 ${badgeTone}`}
        >
          {branch.badge}
        </span>
      </div>

      {/* Intermediate Inferred Unmanaged Switch Node */}
      {branch.isSwitch && (
        <div className="flex flex-col items-center">
          <div className="w-px h-3 bg-[var(--warning)]/60" />
          <div className="px-2.5 py-1 rounded-md border border-[var(--warning)]/45 bg-[var(--warning)]/10 text-[11px] text-[var(--warning)] font-medium flex items-center gap-1.5">
            <span>⑂</span>
            <span>Inferred Unmanaged Switch ({branch.totalClientCount} hosts)</span>
          </div>
          <div className="w-px h-3 bg-[var(--warning)]/60" />
        </div>
      )}

      {/* Client Leaves */}
      {branch.clients.length > 0 ? (
        <div className="space-y-1.5">
          {branch.clients.map((client) => (
            <ClientNodeCard
              key={client.mac}
              client={client}
              dimmed={Boolean(q) && !isClientMatch(client)}
              onSelect={() => onSelectDevice(client.mac)}
            />
          ))}
        </div>
      ) : (
        <div className="rounded-md border border-dashed border-[var(--border)] px-3 py-3 text-center text-[11px] text-[var(--muted)]">
          No active clients on this{" "}
          {branch.kind === "wifi_radio" ? "radio" : "port"}
        </div>
      )}
    </div>
  );
}

export function NetworkTopologyPanel({
  routerStatus,
  wifi,
  devices,
  onSelectDevice,
  onOpenRouter,
}: Props) {
  const [onlineOnly, setOnlineOnly] = useState(true);
  const [searchQuery, setSearchQuery] = useState("");
  const [hoveredBranchId, setHoveredBranchId] = useState<string | null>(null);

  const model = useMemo(
    () =>
      buildNetworkTopology({
        routerStatus,
        wifi,
        devices,
        onlineOnly,
      }),
    [routerStatus, wifi, devices, onlineOnly]
  );

  const wanUp = model.wan.up;
  const branchCount = Math.max(1, model.branches.length);

  return (
    <div className="space-y-4">
      {/* Toolbar */}
      <section className="bg-[var(--card)] border border-[var(--border)] rounded-lg p-3.5 flex flex-wrap items-center justify-between gap-3">
        <div className="flex flex-wrap items-center gap-2">
          <h2 className="text-sm font-semibold">Network Topology</h2>
          <span className="text-[11px] px-2 py-0.5 rounded-full bg-[var(--bg)] border border-[var(--border)] text-[var(--muted)] mono">
            {model.stats.wifiRadioCount} radios · {model.stats.activeWiredPortCount} active ports
            {model.stats.inferredSwitchCount > 0
              ? ` · ${model.stats.inferredSwitchCount} switch`
              : ""}
          </span>
          <span className="text-[11px] px-2 py-0.5 rounded-full bg-[var(--success)]/12 border border-[var(--success)]/30 text-[var(--success)] mono">
            {model.stats.visibleClients} shown ({model.stats.onlineDevices}/
            {model.stats.totalDevices} online)
          </span>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <input
            type="search"
            value={searchQuery}
            onChange={(e) => setSearchQuery(e.target.value)}
            placeholder="Highlight client, IP, band, port…"
            className="text-xs px-2.5 py-1.5 rounded-md bg-[var(--bg)] border border-[var(--border)] focus:outline-none focus:border-[var(--primary)] w-52"
          />
          <div className="inline-flex rounded-md bg-[var(--bg)] border border-[var(--border)] text-xs overflow-hidden">
            <button
              type="button"
              onClick={() => setOnlineOnly(true)}
              className={`px-2.5 py-1.5 cursor-pointer transition ${
                onlineOnly
                  ? "bg-[var(--primary)]/15 text-[var(--fg)] font-medium"
                  : "text-[var(--muted)] hover:text-[var(--fg)]"
              }`}
            >
              Online only
            </button>
            <button
              type="button"
              onClick={() => setOnlineOnly(false)}
              className={`px-2.5 py-1.5 cursor-pointer transition ${
                !onlineOnly
                  ? "bg-[var(--primary)]/15 text-[var(--fg)] font-medium"
                  : "text-[var(--muted)] hover:text-[var(--fg)]"
              }`}
            >
              All ({model.stats.totalDevices})
            </button>
          </div>
        </div>
      </section>

      {/* Tier 1: Internet / WAN + Optional WireGuard */}
      <div className="flex flex-col items-center">
        <div className="w-full flex flex-wrap items-stretch justify-center gap-3">
          {/* WAN Node */}
          <div
            className={`w-full max-w-md rounded-xl border p-3.5 bg-[var(--card)] ${
              wanUp === false
                ? "border-[var(--error)]/60"
                : wanUp === true
                ? "border-[var(--primary)]/50"
                : "border-[var(--border)]"
            }`}
          >
            <div className="flex items-center justify-between gap-2">
              <div className="flex items-center gap-2">
                <span
                  className={`w-2.5 h-2.5 rounded-full ${
                    wanUp === false
                      ? "bg-[var(--error)]"
                      : wanUp === true
                      ? "bg-[var(--success)]"
                      : "bg-[var(--muted)]"
                  }`}
                />
                <span className="text-xs font-semibold">Internet / WAN</span>
                {model.wan.device && (
                  <span className="mono text-[11px] text-[var(--muted)]">
                    ({model.wan.device}
                    {model.wan.linkSpeedMbps
                      ? ` · ${formatPortSpeed(model.wan.linkSpeedMbps)}`
                      : ""}
                    )
                  </span>
                )}
              </div>
              {model.wan.exposureLabel && (
                <span className="text-[10px] px-2 py-0.5 rounded-full bg-[var(--bg)] border border-[var(--border)] text-[var(--muted)]">
                  {model.wan.exposureLabel}
                </span>
              )}
            </div>
            <div className="mt-2 flex flex-wrap items-center justify-between gap-2 text-xs mono tabular-nums">
              <span className="text-[var(--fg)]">
                {model.wan.ip || "No WAN IP"}
              </span>
              <span className="flex items-center gap-2.5">
                <span className="text-[var(--primary)]">
                  ↓ {formatRateBps(model.wan.rxBps)}
                </span>
                <span className="text-[var(--success)]">
                  ↑ {formatRateBps(model.wan.txBps)}
                </span>
              </span>
            </div>
            <div className="mt-1 flex items-center justify-between text-[11px] text-[var(--muted)] mono">
              <span>
                RTT:{" "}
                {model.wan.avgLatencyMs != null
                  ? `${model.wan.avgLatencyMs.toFixed(1)} ms`
                  : "—"}
              </span>
              <span>
                24h Uptime:{" "}
                {model.wan.uptimePct != null
                  ? `${model.wan.uptimePct.toFixed(2)}%`
                  : "—"}
              </span>
            </div>
          </div>

          {/* WireGuard Tunnels Node (when peers exist) */}
          {model.wireguard.peerCount > 0 && (
            <div className="w-full max-w-xs rounded-xl border border-[var(--primary)]/35 bg-[var(--card)] p-3.5">
              <div className="flex items-center justify-between gap-2">
                <span className="text-xs font-semibold">WireGuard VPN</span>
                <span className="mono text-[11px] px-2 py-0.5 rounded-full bg-[var(--success)]/15 text-[var(--success)] border border-[var(--success)]/30">
                  {model.wireguard.activePeerCount}/{model.wireguard.peerCount} active
                </span>
              </div>
              <div className="mt-2 flex items-center justify-between text-xs mono text-[var(--muted)]">
                <span>24h ↓ {formatBytesCompact(model.wireguard.rx24h)}</span>
                <span>24h ↑ {formatBytesCompact(model.wireguard.tx24h)}</span>
              </div>
            </div>
          )}
        </div>

        {/* SVG Trunk Connector: WAN -> Router */}
        <svg
          viewBox="0 0 200 32"
          className="w-48 h-8 shrink-0"
          aria-hidden="true"
        >
          <line
            x1="100"
            y1="0"
            x2="100"
            y2="32"
            stroke={wanUp === false ? "var(--error)" : "var(--primary)"}
            strokeWidth="2"
            strokeDasharray={wanUp === false ? "4 3" : undefined}
          />
          <circle
            cx="100"
            cy="16"
            r="3"
            fill={wanUp === false ? "var(--error)" : "var(--success)"}
          />
        </svg>

        {/* Tier 2: Core Router Hub */}
        <button
          type="button"
          onClick={onOpenRouter}
          className="w-full max-w-xl rounded-xl border border-[var(--primary)]/60 bg-[var(--card)] hover:border-[var(--primary)] p-4 text-left transition cursor-pointer shadow-sm"
        >
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div>
              <div className="flex items-center gap-2">
                <span className="text-sm font-semibold text-[var(--fg)]">
                  {model.router.name}
                </span>
                {model.router.version && (
                  <span className="mono text-[11px] px-2 py-0.5 rounded-full bg-[var(--bg)] border border-[var(--border)] text-[var(--muted)]">
                    {model.router.version}
                  </span>
                )}
              </div>
              <p className="text-[11px] text-[var(--muted)] mt-0.5">
                Core OpenWrt Gateway · Uptime{" "}
                <span className="mono text-[var(--fg)]">
                  {formatUptimeBrief(model.router.uptimeSeconds)}
                </span>{" "}
                · Click for hardware & Wi-Fi panel →
              </p>
            </div>
            <div className="flex items-center gap-2 mono text-xs tabular-nums">
              <span className="px-2 py-1 rounded bg-[var(--bg)] border border-[var(--border)]">
                CPU{" "}
                <strong className="text-[var(--fg)]">
                  {model.router.load1m != null
                    ? model.router.load1m.toFixed(2)
                    : "—"}
                </strong>
              </span>
              <span className="px-2 py-1 rounded bg-[var(--bg)] border border-[var(--border)]">
                RAM{" "}
                <strong className="text-[var(--fg)]">
                  {model.router.memUsedPct != null
                    ? `${Math.round(model.router.memUsedPct)}%`
                    : "—"}
                </strong>
              </span>
              <span className="px-2 py-1 rounded bg-[var(--bg)] border border-[var(--border)]">
                <strong className="text-[var(--fg)]">
                  {model.router.tempC != null
                    ? `${model.router.tempC.toFixed(1)}°C`
                    : "—"}
                </strong>
              </span>
            </div>
          </div>
        </button>

        {/* SVG Fan-Out Bus: Router -> Access Layer */}
        {model.branches.length > 0 && (
          <svg
            viewBox="0 0 600 32"
            className="w-full max-w-4xl h-8 hidden sm:block"
            preserveAspectRatio="none"
            aria-hidden="true"
          >
            <line
              x1="300"
              y1="0"
              x2="300"
              y2="16"
              stroke="var(--border)"
              strokeWidth="2"
            />
            {branchCount > 1 && (
              <line
                x1={600 / (branchCount * 2)}
                y1="16"
                x2={600 - 600 / (branchCount * 2)}
                y2="16"
                stroke="var(--border)"
                strokeWidth="2"
              />
            )}
            {model.branches.map((b, idx) => {
              const x =
                branchCount === 1
                  ? 300
                  : (idx + 0.5) * (600 / branchCount);
              const active = hoveredBranchId === b.id;
              return (
                <line
                  key={b.id}
                  x1={x}
                  y1="16"
                  x2={x}
                  y2="32"
                  stroke={
                    active
                      ? "var(--primary)"
                      : b.kind === "wifi_radio"
                      ? "var(--primary)"
                      : b.kind === "wired_port"
                      ? "var(--success)"
                      : "var(--border)"
                  }
                  strokeOpacity={
                    hoveredBranchId && !active ? 0.25 : 0.75
                  }
                  strokeWidth={active ? "2.5" : "1.8"}
                />
              );
            })}
          </svg>
        )}
      </div>

      {/* Tier 3 & 4: Access Nodes (Radios / Ports / Switches / LAN Bridge) -> Clients */}
      {model.branches.length > 0 ? (
        <div
          className={`grid grid-cols-1 gap-4 ${
            model.branches.length === 1
              ? "md:grid-cols-1 max-w-xl mx-auto"
              : model.branches.length === 2
              ? "md:grid-cols-2"
              : "md:grid-cols-2 xl:grid-cols-3"
          }`}
        >
          {model.branches.map((branch) => (
            <BranchCard
              key={branch.id}
              branch={branch}
              searchQuery={searchQuery}
              hoveredBranchId={hoveredBranchId}
              onHoverBranch={setHoveredBranchId}
              onSelectDevice={onSelectDevice}
            />
          ))}
        </div>
      ) : (
        <div className="bg-[var(--card)] border border-[var(--border)] rounded-lg p-8 text-center text-xs text-[var(--muted)]">
          No active topology nodes discovered yet. Wait for router telemetry and DHCP/ARP sync.
        </div>
      )}
    </div>
  );
}
