import assert from "node:assert/strict";
import { describe, it } from "node:test";
import type {
  DeviceSummary,
  RouterStatusPayload,
  WifiStatusPayload,
} from "../src/api.ts";
import {
  buildNetworkTopology,
  computeWanThroughputSummary,
  formatBytesCompact,
  formatPortSpeed,
  formatRateBps,
  formatUptimeBrief,
} from "../src/lib/topology.ts";

function makeDevice(overrides: Partial<DeviceSummary> = {}): DeviceSummary {
  return {
    mac: "02:aa:bb:cc:dd:01",
    ip: "192.168.1.20",
    ipv6: "",
    hostname: "host-01",
    custom_name: "",
    vendor: "Example Labs",
    category: "personal",
    notes: "",
    can_sleep: 0,
    first_seen: "2026-01-01T00:00:00Z",
    last_seen: "2026-01-01T12:00:00Z",
    trusted: 1,
    is_online: true,
    lease_expires_at: "2026-01-02T00:00:00Z",
    wifi_iface: "",
    wifi_ssid: "",
    wifi_signal: null,
    wired_port: "",
    last_neighbor_at: "2026-01-01T12:00:00Z",
    discovery_source: "dhcp",
    queries_24h: 100,
    nxdomain_24h: 0,
    new_domains_24h: 1,
    open_alerts: 0,
    ...overrides,
  };
}

function makeRouterStatus(
  overrides: Partial<RouterStatusPayload> = {}
): RouterStatusPayload {
  return {
    has_telemetry: true,
    latest: {
      timestamp: "2026-01-01T12:00:00Z",
      router_name: "openwrt-lab",
      openwrt_version: "OpenWrt 24.10.0",
      uptime_seconds: 90000,
      load_1m: 0.42,
      load_5m: 0.35,
      load_15m: 0.3,
      mem_total_kb: 524288,
      mem_available_kb: 314572,
      mem_used_pct: 40,
      temp_c: 52.5,
      wan_up: true,
      wan_ip: "198.51.100.25",
      wan_exposure: "public",
      wan_exposure_label: "Public IPv4",
      wan_gateway: "198.51.100.1",
      wan_proto: "dhcp",
      wan_device: "eth1",
      wan_uptime_seconds: 90000,
      interfaces: [
        {
          name: "eth1",
          rx_bytes: 50_000_000,
          tx_bytes: 10_000_000,
          rx_packets: 1000,
          tx_packets: 800,
          rx_errors: 0,
          tx_errors: 0,
          rx_drops: 0,
          tx_drops: 0,
          rx_bps: 12_500_000,
          tx_bps: 1_500_000,
          rx_bytes_sec: 1_562_500,
          tx_bytes_sec: 187_500,
        },
      ],
      eth_ports: [],
    },
    eth_ports: [
      {
        name: "eth1",
        operstate: "up",
        speed_mbps: 2500,
        duplex: "full",
        carrier: true,
        link_up: true,
        previous_max_speed_mbps: 2500,
        degraded: false,
        degraded_reasons: [],
        degraded_reason: "",
        wired_device_count: 0,
        is_switch: false,
      },
      {
        name: "lan1",
        operstate: "up",
        speed_mbps: 1000,
        duplex: "full",
        carrier: true,
        link_up: true,
        previous_max_speed_mbps: 1000,
        degraded: false,
        degraded_reasons: [],
        degraded_reason: "",
        wired_device_count: 2,
        is_switch: true,
      },
      {
        name: "lan2",
        operstate: "down",
        speed_mbps: null,
        duplex: "",
        carrier: false,
        link_up: false,
        previous_max_speed_mbps: null,
        degraded: false,
        degraded_reasons: [],
        degraded_reason: "",
        wired_device_count: 0,
        is_switch: false,
      },
    ],
    wifi_radios: [
      {
        iface: "phy1-ap0",
        ssid: "LabNet",
        band: "5 GHz",
        channel: 36,
        frequency_mhz: 5180,
        width: "HE80",
        noise_dbm: -92,
        tx_power_dbm: 20,
        client_count: 1,
        updated_at: "2026-01-01T12:00:00Z",
      },
      {
        iface: "phy0-ap0",
        ssid: "LabNet",
        band: "2.4 GHz",
        channel: 6,
        frequency_mhz: 2437,
        width: "HE20",
        noise_dbm: -95,
        tx_power_dbm: 18,
        client_count: 0,
        updated_at: "2026-01-01T12:00:00Z",
      },
    ],
    history_24h: [
      {
        timestamp: "2026-01-01T11:00:00Z",
        load_1m: 0.3,
        load_5m: 0.3,
        mem_used_pct: 38,
        temp_c: 50,
        wan_up: true,
        wan_rx_bps: 4_000_000,
        wan_tx_bps: 500_000,
      },
      {
        timestamp: "2026-01-01T12:00:00Z",
        load_1m: 0.42,
        load_5m: 0.35,
        mem_used_pct: 40,
        temp_c: 52.5,
        wan_up: true,
        wan_rx_bps: 12_000_000,
        wan_tx_bps: 1_500_000,
      },
    ],
    wireguard_peers: [
      {
        iface: "wg0",
        peer_key: "syntheticPeerKey1234567890",
        endpoint: "203.0.113.5:51820",
        allowed_ips: "10.0.0.2/32",
        latest_handshake: 1767268750,
        rx_bytes: 1_000_000,
        tx_bytes: 500_000,
        updated_at: "2026-01-01T12:00:00Z",
        rx_24h: 2_000_000,
        tx_24h: 750_000,
      },
    ],
    wan_probes: {
      overall_uptime_pct: 99.9,
      avg_latency_ms: 18.4,
      targets: [],
      recent: [],
    },
    ...overrides,
  };
}

describe("topology formatters & WAN throughput summary", () => {
  it("formats bitrates, byte counts, port speeds, and uptimes cleanly", () => {
    assert.equal(formatRateBps(null), "—");
    assert.equal(formatRateBps(450), "450 bps");
    assert.equal(formatRateBps(250_000), "250 Kbps");
    assert.equal(formatRateBps(4_500_000), "4.50 Mbps");
    assert.equal(formatRateBps(1_250_000_000), "1.25 Gbps");

    assert.equal(formatBytesCompact(1024 * 1024 * 12), "12.0 MB");
    assert.equal(formatPortSpeed(2500), "2.5G");
    assert.equal(formatPortSpeed(1000), "1G");
    assert.equal(formatPortSpeed(100), "100M");
    assert.equal(formatPortSpeed(null), "Down");
    assert.equal(formatUptimeBrief(90000), "1d 1h");
    assert.equal(formatUptimeBrief(3900), "1h 5m");
  });

  it("computes live, average, and peak WAN throughput from routerStatus", () => {
    const summary = computeWanThroughputSummary(makeRouterStatus());
    assert.equal(summary.wanDevice, "eth1");
    assert.equal(summary.currentRxBps, 12_500_000);
    assert.equal(summary.currentTxBps, 1_500_000);
    assert.equal(summary.avgRxBps, 8_000_000);
    assert.equal(summary.avgTxBps, 1_000_000);
    assert.equal(summary.peakRxBps, 12_000_000);
    assert.equal(summary.peakTxBps, 1_500_000);
    assert.equal(summary.sampleCount, 2);
  });
});

describe("buildNetworkTopology", () => {
  const wifi: WifiStatusPayload = {
    clients: [
      {
        mac: "02:aa:bb:cc:dd:01",
        iface: "phy1-ap0",
        ssid: "LabNet",
        band: "5 GHz",
        signal_dbm: -55,
        rx_rate_mbps: 866,
        tx_rate_mbps: 780,
        updated_at: "2026-01-01T12:00:00Z",
        device_name: "Laptop",
        ip: "192.168.1.20",
        vendor: "Example Labs",
        category: "personal",
        trusted: true,
      },
    ],
    events: [],
  };

  const devices: DeviceSummary[] = [
    makeDevice({
      mac: "02:aa:bb:cc:dd:01",
      custom_name: "Laptop",
      wifi_iface: "phy1-ap0",
      wifi_signal: -55,
      is_online: true,
    }),
    makeDevice({
      mac: "02:aa:bb:cc:dd:02",
      ip: "192.168.1.30",
      custom_name: "NAS",
      wired_port: "lan1",
      is_online: true,
    }),
    makeDevice({
      mac: "02:aa:bb:cc:dd:03",
      ip: "192.168.1.31",
      custom_name: "Media Box",
      wired_port: "lan1",
      is_online: true,
    }),
    makeDevice({
      mac: "02:aa:bb:cc:dd:04",
      ip: "192.168.1.40",
      custom_name: "Bridge Sensor",
      is_online: true,
    }),
    makeDevice({
      mac: "02:aa:bb:cc:dd:05",
      ip: "192.168.1.99",
      custom_name: "Offline Phone",
      wifi_iface: "phy0-ap0",
      is_online: false,
    }),
  ];

  it("groups Wi-Fi radios, wired ports with inferred switches, and LAN bridge clients cleanly", () => {
    const model = buildNetworkTopology({
      routerStatus: makeRouterStatus(),
      wifi,
      devices,
      onlineOnly: true,
      nowEpochSec: 1767268800,
    });

    assert.equal(model.wan.up, true);
    assert.equal(model.wan.linkSpeedMbps, 2500);
    assert.equal(model.wireguard.peerCount, 1);
    assert.equal(model.wireguard.activePeerCount, 1);
    assert.equal(model.stats.onlineDevices, 4);
    assert.equal(model.stats.visibleClients, 4);
    assert.equal(model.stats.inferredSwitchCount, 1);

    // 5 GHz radio sorted before 2.4 GHz; WAN port eth1 excluded from LAN branches
    assert.equal(model.branches[0].id, "wifi:phy1-ap0");
    assert.equal(model.branches[0].clients.length, 1);
    assert.equal(model.branches[0].clients[0].signalDbm, -55);

    assert.equal(model.branches[1].id, "wifi:phy0-ap0");
    assert.equal(model.branches[1].clients.length, 0); // offline phone hidden

    const lan1 = model.branches.find((b) => b.id === "wired:lan1");
    assert.ok(lan1);
    assert.equal(lan1.isSwitch, true);
    assert.equal(lan1.clients.length, 2);

    // Down port lan2 with 0 clients is omitted, WAN port eth1 is excluded
    assert.equal(model.branches.some((b) => b.id === "wired:lan2"), false);
    assert.equal(model.branches.some((b) => b.id === "wired:eth1"), false);

    // Unmapped online device lands in LAN bridge bucket
    const bridge = model.branches.find((b) => b.id === "lan:bridge");
    assert.ok(bridge);
    assert.equal(bridge.clients.length, 1);
    assert.equal(bridge.clients[0].name, "Bridge Sensor");
  });

  it("includes offline clients when onlineOnly is false", () => {
    const model = buildNetworkTopology({
      routerStatus: makeRouterStatus(),
      wifi,
      devices,
      onlineOnly: false,
      nowEpochSec: 1767268800,
    });

    assert.equal(model.stats.visibleClients, 5);
    const radio24 = model.branches.find((b) => b.id === "wifi:phy0-ap0");
    assert.ok(radio24);
    assert.equal(radio24.clients.length, 1);
    assert.equal(radio24.clients[0].name, "Offline Phone");
    assert.equal(radio24.clients[0].isOnline, false);
  });
});
