import type {
  DeviceSummary,
  RouterEthPort,
  RouterHistoryPoint,
  RouterInterfaceStats,
  RouterStatusPayload,
  WifiClient,
  WifiRadio,
  WifiStatusPayload,
  WireGuardPeer,
} from "../api";

export interface WanThroughputSummary {
  wanDevice: string;
  currentRxBps: number | null;
  currentTxBps: number | null;
  avgRxBps: number | null;
  avgTxBps: number | null;
  peakRxBps: number | null;
  peakTxBps: number | null;
  sampleCount: number;
}

export interface TopologyClientNode {
  mac: string;
  name: string;
  ip: string;
  vendor: string;
  category: string;
  isOnline: boolean;
  trusted: boolean;
  openAlerts: number;
  signalDbm: number | null;
  rxRateMbps: number | null;
  txRateMbps: number | null;
  connectionKind: "wifi" | "wired" | "lan";
}

export interface TopologyBranchNode {
  id: string;
  kind: "wifi_radio" | "wired_port" | "lan_bridge";
  label: string;
  sublabel: string;
  badge: string;
  tone: "ok" | "warn" | "muted";
  isSwitch: boolean;
  linkSpeedMbps: number | null;
  degraded: boolean;
  band: string;
  channel: number | null;
  width: string;
  noiseDbm: number | null;
  clients: TopologyClientNode[];
  totalClientCount: number;
}

export interface NetworkTopologyModel {
  wan: {
    up: boolean | null;
    ip: string;
    device: string;
    proto: string;
    exposure: string;
    exposureLabel: string;
    rxBps: number | null;
    txBps: number | null;
    uptimePct: number | null;
    avgLatencyMs: number | null;
    linkSpeedMbps: number | null;
  };
  router: {
    name: string;
    version: string;
    uptimeSeconds: number | null;
    load1m: number | null;
    memUsedPct: number | null;
    tempC: number | null;
    hasTelemetry: boolean;
  };
  wireguard: {
    peerCount: number;
    activePeerCount: number;
    rx24h: number;
    tx24h: number;
    peers: WireGuardPeer[];
  };
  branches: TopologyBranchNode[];
  stats: {
    totalDevices: number;
    onlineDevices: number;
    visibleClients: number;
    wifiRadioCount: number;
    activeWiredPortCount: number;
    inferredSwitchCount: number;
  };
}

export function formatRateBps(bps: number | null | undefined): string {
  if (bps == null || !Number.isFinite(bps) || bps < 0) return "—";
  if (bps < 1000) return `${Math.round(bps)} bps`;
  if (bps < 1_000_000) return `${(bps / 1000).toFixed(bps >= 100_000 ? 0 : 1)} Kbps`;
  if (bps < 1_000_000_000) {
    const mbps = bps / 1_000_000;
    return `${mbps.toFixed(mbps >= 100 ? 0 : mbps >= 10 ? 1 : 2)} Mbps`;
  }
  return `${(bps / 1_000_000_000).toFixed(2)} Gbps`;
}

export function formatBytesCompact(bytes: number | null | undefined): string {
  if (bytes == null || !Number.isFinite(bytes) || bytes < 0) return "—";
  if (bytes < 1024) return `${Math.round(bytes)} B`;
  if (bytes < 1024 ** 2) return `${(bytes / 1024).toFixed(1)} KB`;
  if (bytes < 1024 ** 3) return `${(bytes / 1024 ** 2).toFixed(1)} MB`;
  if (bytes < 1024 ** 4) return `${(bytes / 1024 ** 3).toFixed(2)} GB`;
  return `${(bytes / 1024 ** 4).toFixed(2)} TB`;
}

export function formatUptimeBrief(seconds: number | null | undefined): string {
  if (seconds == null || !Number.isFinite(seconds) || seconds < 0) return "—";
  const d = Math.floor(seconds / 86400);
  const h = Math.floor((seconds % 86400) / 3600);
  const m = Math.floor((seconds % 3600) / 60);
  if (d > 0) return `${d}d ${h}h`;
  if (h > 0) return `${h}h ${m}m`;
  return `${m}m`;
}

export function formatPortSpeed(speedMbps: number | null | undefined): string {
  if (speedMbps == null || !Number.isFinite(speedMbps) || speedMbps <= 0) {
    return "Down";
  }
  if (speedMbps >= 1000) {
    const g = speedMbps / 1000;
    return Number.isInteger(g) ? `${g}G` : `${g.toFixed(1)}G`;
  }
  return `${Math.round(speedMbps)}M`;
}

export function findWanInterface(
  routerStatus: RouterStatusPayload | null | undefined
): RouterInterfaceStats | null {
  const latest = routerStatus?.latest;
  if (!latest || !Array.isArray(latest.interfaces) || latest.interfaces.length === 0) {
    return null;
  }
  const wanDev = (latest.wan_device || "").trim();
  if (wanDev) {
    const exact = latest.interfaces.find((i) => i.name === wanDev);
    if (exact) return exact;
  }
  const byName = latest.interfaces.find(
    (i) => i.name === "wan" || i.name === "eth1" || i.name.startsWith("pppoe")
  );
  return byName ?? null;
}

export function computeWanThroughputSummary(
  routerStatus: RouterStatusPayload | null | undefined
): WanThroughputSummary {
  const wanIface = findWanInterface(routerStatus);
  const wanDevice =
    (routerStatus?.latest?.wan_device || "").trim() || wanIface?.name || "";
  const history: RouterHistoryPoint[] = routerStatus?.history_24h ?? [];

  const rxSamples: number[] = [];
  const txSamples: number[] = [];
  for (const pt of history) {
    if (typeof pt.wan_rx_bps === "number" && Number.isFinite(pt.wan_rx_bps)) {
      rxSamples.push(pt.wan_rx_bps);
    }
    if (typeof pt.wan_tx_bps === "number" && Number.isFinite(pt.wan_tx_bps)) {
      txSamples.push(pt.wan_tx_bps);
    }
  }

  const currentRxBps =
    typeof wanIface?.rx_bps === "number" && Number.isFinite(wanIface.rx_bps)
      ? wanIface.rx_bps
      : rxSamples.length > 0
      ? rxSamples[rxSamples.length - 1]
      : null;
  const currentTxBps =
    typeof wanIface?.tx_bps === "number" && Number.isFinite(wanIface.tx_bps)
      ? wanIface.tx_bps
      : txSamples.length > 0
      ? txSamples[txSamples.length - 1]
      : null;

  return {
    wanDevice,
    currentRxBps,
    currentTxBps,
    avgRxBps:
      rxSamples.length > 0
        ? rxSamples.reduce((a, b) => a + b, 0) / rxSamples.length
        : null,
    avgTxBps:
      txSamples.length > 0
        ? txSamples.reduce((a, b) => a + b, 0) / txSamples.length
        : null,
    peakRxBps: rxSamples.length > 0 ? Math.max(...rxSamples) : null,
    peakTxBps: txSamples.length > 0 ? Math.max(...txSamples) : null,
    sampleCount: Math.max(rxSamples.length, txSamples.length),
  };
}

function deviceLabel(device: DeviceSummary): string {
  return (
    device.custom_name?.trim() ||
    device.hostname?.trim() ||
    device.ip?.trim() ||
    device.mac
  );
}

function sortClients(clients: TopologyClientNode[]): TopologyClientNode[] {
  return [...clients].sort(
    (a, b) =>
      Number(b.isOnline) - Number(a.isOnline) ||
      b.openAlerts - a.openAlerts ||
      (b.signalDbm ?? -999) - (a.signalDbm ?? -999) ||
      a.name.localeCompare(b.name)
  );
}

function isWireGuardPeerActive(peer: WireGuardPeer, nowEpochSec: number): boolean {
  if (!peer.latest_handshake || peer.latest_handshake <= 0) return false;
  return nowEpochSec - peer.latest_handshake <= 300;
}

export function buildNetworkTopology(input: {
  routerStatus: RouterStatusPayload | null | undefined;
  wifi: WifiStatusPayload | null | undefined;
  devices: readonly DeviceSummary[];
  onlineOnly?: boolean;
  nowEpochSec?: number;
}): NetworkTopologyModel {
  const { routerStatus, wifi, devices } = input;
  const onlineOnly = input.onlineOnly ?? true;
  const nowEpochSec = input.nowEpochSec ?? Math.floor(Date.now() / 1000);

  const latest = routerStatus?.latest ?? null;
  const wanIface = findWanInterface(routerStatus);
  const wanDevice = (latest?.wan_device || "").trim() || wanIface?.name || "";
  const ethPorts: RouterEthPort[] =
    routerStatus?.eth_ports ?? latest?.eth_ports ?? [];
  const wanPort = wanDevice
    ? ethPorts.find((p) => p.name === wanDevice) ?? null
    : null;

  const radios: WifiRadio[] =
    wifi?.radios && wifi.radios.length > 0
      ? wifi.radios
      : routerStatus?.wifi_radios ?? [];
  const wifiClientByMac = new Map<string, WifiClient>();
  for (const wc of wifi?.clients ?? []) {
    wifiClientByMac.set(wc.mac.toLowerCase(), wc);
  }

  const radioMetaByIface = new Map<string, WifiRadio>();
  for (const r of radios) {
    radioMetaByIface.set(r.iface, r);
  }

  const wifiBuckets = new Map<string, TopologyClientNode[]>();
  const wiredBuckets = new Map<string, TopologyClientNode[]>();
  const lanBridgeClients: TopologyClientNode[] = [];

  for (const r of radios) {
    wifiBuckets.set(r.iface, []);
  }

  const visibleDevices = onlineOnly
    ? devices.filter((d) => d.is_online)
    : [...devices];

  for (const d of visibleDevices) {
    const macKey = d.mac.toLowerCase();
    const wc = wifiClientByMac.get(macKey);
    const wifiIface = (wc?.iface || d.wifi_iface || "").trim();
    const wiredPort = (d.wired_port || "").trim();

    if (wifiIface) {
      const node: TopologyClientNode = {
        mac: d.mac,
        name: deviceLabel(d),
        ip: d.ip || wc?.ip || "",
        vendor: d.vendor || wc?.vendor || "",
        category: d.category || wc?.category || "guest",
        isOnline: d.is_online,
        trusted: Boolean(d.trusted),
        openAlerts: d.open_alerts ?? 0,
        signalDbm: wc?.signal_dbm ?? d.wifi_signal ?? null,
        rxRateMbps: wc?.rx_rate_mbps ?? d.wifi_rx_rate_mbps ?? null,
        txRateMbps: wc?.tx_rate_mbps ?? d.wifi_tx_rate_mbps ?? null,
        connectionKind: "wifi",
      };
      const list = wifiBuckets.get(wifiIface);
      if (list) {
        list.push(node);
      } else {
        wifiBuckets.set(wifiIface, [node]);
      }
    } else if (wiredPort) {
      const node: TopologyClientNode = {
        mac: d.mac,
        name: deviceLabel(d),
        ip: d.ip || "",
        vendor: d.vendor || "",
        category: d.category || "guest",
        isOnline: d.is_online,
        trusted: Boolean(d.trusted),
        openAlerts: d.open_alerts ?? 0,
        signalDbm: null,
        rxRateMbps: null,
        txRateMbps: null,
        connectionKind: "wired",
      };
      const list = wiredBuckets.get(wiredPort);
      if (list) {
        list.push(node);
      } else {
        wiredBuckets.set(wiredPort, [node]);
      }
    } else {
      lanBridgeClients.push({
        mac: d.mac,
        name: deviceLabel(d),
        ip: d.ip || "",
        vendor: d.vendor || "",
        category: d.category || "guest",
        isOnline: d.is_online,
        trusted: Boolean(d.trusted),
        openAlerts: d.open_alerts ?? 0,
        signalDbm: d.wifi_signal ?? null,
        rxRateMbps: null,
        txRateMbps: null,
        connectionKind: "lan",
      });
    }
  }

  const branches: TopologyBranchNode[] = [];

  // 1. Wi-Fi Radio AP branches (band descending: 6 GHz -> 5 GHz -> 2.4 GHz)
  const radioEntries = Array.from(wifiBuckets.entries()).sort((a, b) => {
    const ra = radioMetaByIface.get(a[0]);
    const rb = radioMetaByIface.get(b[0]);
    const bandRank = (band: string) =>
      band.startsWith("6") ? 3 : band.startsWith("5") ? 2 : band.startsWith("2") ? 1 : 0;
    const diff = bandRank(rb?.band ?? "") - bandRank(ra?.band ?? "");
    if (diff !== 0) return diff;
    return b[1].length - a[1].length || a[0].localeCompare(b[0]);
  });

  for (const [iface, clients] of radioEntries) {
    const meta = radioMetaByIface.get(iface);
    const band = meta?.band || "Wi-Fi";
    const ssid = meta?.ssid || "";
    const chParts: string[] = [];
    if (meta?.channel != null) chParts.push(`Ch ${meta.channel}`);
    if (meta?.width) chParts.push(meta.width);
    if (meta?.noise_dbm != null) chParts.push(`${meta.noise_dbm} dBm noise`);
    const sublabel = [ssid, iface, ...chParts].filter(Boolean).join(" · ");
    const sorted = sortClients(clients);
    branches.push({
      id: `wifi:${iface}`,
      kind: "wifi_radio",
      label: `${band}${ssid ? ` · ${ssid}` : ""}`,
      sublabel: sublabel || iface,
      badge: `${sorted.length} ${sorted.length === 1 ? "client" : "clients"}`,
      tone: sorted.length > 0 ? "ok" : "muted",
      isSwitch: false,
      linkSpeedMbps: null,
      degraded: false,
      band,
      channel: meta?.channel ?? null,
      width: meta?.width ?? "",
      noiseDbm: meta?.noise_dbm ?? null,
      clients: sorted,
      totalClientCount: meta?.client_count ?? sorted.length,
    });
  }

  // 2. Wired Ethernet Port branches (exclude the WAN port; include active LAN ports or ports with wired devices)
  const ethPortByName = new Map<string, RouterEthPort>();
  for (const p of ethPorts) {
    ethPortByName.set(p.name, p);
  }
  const wiredPortNames = new Set<string>(wiredBuckets.keys());
  for (const p of ethPorts) {
    if (p.name === wanDevice) continue;
    if (p.link_up || (p.wired_device_count ?? 0) > 0) {
      wiredPortNames.add(p.name);
    }
  }

  let inferredSwitchCount = 0;
  let activeWiredPortCount = 0;
  for (const portName of Array.from(wiredPortNames).sort()) {
    const portMeta = ethPortByName.get(portName);
    const clients = sortClients(wiredBuckets.get(portName) ?? []);
    const isSwitch =
      Boolean(portMeta?.is_switch) ||
      (portMeta?.wired_device_count ?? 0) > 1 ||
      clients.length > 1;
    if (isSwitch) inferredSwitchCount += 1;
    if (portMeta?.link_up || clients.length > 0) activeWiredPortCount += 1;

    const speedLabel = portMeta
      ? formatPortSpeed(portMeta.speed_mbps)
      : "Wired";
    const subParts = [
      portMeta?.link_up ? `${speedLabel}${portMeta.duplex ? ` ${portMeta.duplex}` : ""}` : "Link state unknown",
    ];
    if (isSwitch) subParts.push("Inferred switch");
    if (portMeta?.degraded && portMeta.degraded_reason) {
      subParts.push(portMeta.degraded_reason);
    }

    branches.push({
      id: `wired:${portName}`,
      kind: "wired_port",
      label: portName,
      sublabel: subParts.join(" · "),
      badge: speedLabel,
      tone: portMeta?.degraded ? "warn" : portMeta?.link_up || clients.length > 0 ? "ok" : "muted",
      isSwitch,
      linkSpeedMbps: portMeta?.speed_mbps ?? null,
      degraded: Boolean(portMeta?.degraded),
      band: "",
      channel: null,
      width: "",
      noiseDbm: null,
      clients,
      totalClientCount: Math.max(clients.length, portMeta?.wired_device_count ?? 0),
    });
  }

  // 3. Remaining LAN / Bridge clients (seen via DHCP/ARP without explicit FDB port or Wi-Fi iface)
  if (lanBridgeClients.length > 0) {
    const sorted = sortClients(lanBridgeClients);
    branches.push({
      id: "lan:bridge",
      kind: "lan_bridge",
      label: "LAN Bridge (DHCP / ARP)",
      sublabel: "Clients seen on br-lan without active Wi-Fi or port FDB entry",
      badge: `${sorted.length} ${sorted.length === 1 ? "client" : "clients"}`,
      tone: "ok",
      isSwitch: false,
      linkSpeedMbps: null,
      degraded: false,
      band: "",
      channel: null,
      width: "",
      noiseDbm: null,
      clients: sorted,
      totalClientCount: sorted.length,
    });
  }

  const wgPeers = routerStatus?.wireguard_peers ?? [];
  const activeWgPeers = wgPeers.filter((p) => isWireGuardPeerActive(p, nowEpochSec));
  const wgRx24h = wgPeers.reduce((sum, p) => sum + (p.rx_24h ?? 0), 0);
  const wgTx24h = wgPeers.reduce((sum, p) => sum + (p.tx_24h ?? 0), 0);

  return {
    wan: {
      up: latest?.wan_up ?? null,
      ip: latest?.wan_ip ?? "",
      device: wanDevice,
      proto: latest?.wan_proto ?? "",
      exposure: latest?.wan_exposure ?? "unknown",
      exposureLabel: latest?.wan_exposure_label ?? "",
      rxBps: wanIface?.rx_bps ?? null,
      txBps: wanIface?.tx_bps ?? null,
      uptimePct: routerStatus?.wan_probes?.overall_uptime_pct ?? null,
      avgLatencyMs: routerStatus?.wan_probes?.avg_latency_ms ?? null,
      linkSpeedMbps: wanPort?.speed_mbps ?? null,
    },
    router: {
      name: latest?.router_name || "OpenWrt Router",
      version: latest?.openwrt_version || "",
      uptimeSeconds: latest?.uptime_seconds ?? null,
      load1m: latest?.load_1m ?? null,
      memUsedPct: latest?.mem_used_pct ?? null,
      tempC: latest?.temp_c ?? null,
      hasTelemetry: Boolean(routerStatus?.has_telemetry && latest),
    },
    wireguard: {
      peerCount: wgPeers.length,
      activePeerCount: activeWgPeers.length,
      rx24h: wgRx24h,
      tx24h: wgTx24h,
      peers: wgPeers,
    },
    branches,
    stats: {
      totalDevices: devices.length,
      onlineDevices: devices.filter((d) => d.is_online).length,
      visibleClients: visibleDevices.length,
      wifiRadioCount: radioEntries.length,
      activeWiredPortCount,
      inferredSwitchCount,
    },
  };
}
