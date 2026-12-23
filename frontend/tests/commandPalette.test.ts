import assert from "node:assert/strict";
import { describe, it } from "node:test";
import type { AlertItem, DeviceSummary } from "../src/api.ts";
import {
  alertSeverityToFilter,
  buildPaletteSearch,
  extractExplicitDnsQuery,
  looksLikeDomainQuery,
} from "../src/lib/commandPalette.ts";

function makeDevice(overrides: Partial<DeviceSummary> = {}): DeviceSummary {
  return {
    mac: "02:aa:bb:cc:dd:01",
    ip: "192.168.1.20",
    ipv6: "",
    hostname: "workstation-01",
    custom_name: "",
    vendor: "Example Labs",
    category: "workstation",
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
    queries_24h: 150,
    nxdomain_24h: 0,
    new_domains_24h: 2,
    open_alerts: 0,
    ...overrides,
  };
}

function makeAlert(overrides: Partial<AlertItem> = {}): AlertItem {
  return {
    id: 1,
    created_at: "2026-01-01T11:00:00Z",
    last_seen_at: "2026-01-01T12:00:00Z",
    hit_count: 1,
    severity: "worth_a_look",
    rule_id: "new_domain_burst",
    title: "New domain burst on workstation-01",
    summary: "Queried 18 new domains in 10m",
    client_mac: "02:aa:bb:cc:dd:01",
    client_ip: "192.168.1.20",
    evidence: { domain: "metrics.example.com" },
    status: "open",
    ...overrides,
  };
}

describe("commandPalette domain helpers", () => {
  it("extracts explicit dns/domain/log prefixes and strips URL schemes", () => {
    assert.equal(extractExplicitDnsQuery("dns:api.example.com"), "api.example.com");
    assert.equal(
      extractExplicitDnsQuery("domain: https://cdn.example.net/path?x=1"),
      "cdn.example.net"
    );
    assert.equal(extractExplicitDnsQuery("logs:tracker.example"), "tracker.example");
    assert.equal(extractExplicitDnsQuery("dns:"), null);
    assert.equal(extractExplicitDnsQuery("devices"), null);
  });

  it("identifies domain-like queries while excluding IPv4 and plain words", () => {
    assert.equal(looksLikeDomainQuery("example.com"), true);
    assert.equal(looksLikeDomainQuery("sub.api-1.example.org"), true);
    assert.equal(looksLikeDomainQuery("https://telemetry.example.com/v1"), true);
    assert.equal(looksLikeDomainQuery("192.168.1.50"), false);
    assert.equal(looksLikeDomainQuery("router"), false);
    assert.equal(looksLikeDomainQuery("two words.com"), false);
  });

  it("maps alert severities to Alerts tab filters", () => {
    assert.equal(alertSeverityToFilter("suspicious"), "suspicious");
    assert.equal(alertSeverityToFilter("worth_a_look"), "worth_a_look");
    assert.equal(alertSeverityToFilter("normal"), "all");
  });
});

describe("buildPaletteSearch", () => {
  const devices: DeviceSummary[] = [
    makeDevice({
      mac: "02:aa:bb:cc:dd:01",
      ip: "192.168.1.20",
      hostname: "nas-box",
      custom_name: "Home NAS",
      vendor: "Synology Synthetic",
      wired_port: "lan1",
      queries_24h: 420,
      is_online: true,
    }),
    makeDevice({
      mac: "02:aa:bb:cc:dd:02",
      ip: "192.168.1.45",
      hostname: "living-tv",
      custom_name: "Living Room TV",
      vendor: "Example Electronics",
      wifi_ssid: "LabWiFi-5G",
      queries_24h: 95,
      is_online: true,
      open_alerts: 1,
    }),
    makeDevice({
      mac: "02:aa:bb:cc:dd:03",
      ip: "192.168.1.99",
      hostname: "old-printer",
      custom_name: "",
      vendor: "Brother Synthetic",
      wired_port: "lan3",
      is_online: false,
      queries_24h: 5,
    }),
  ];

  const alerts: AlertItem[] = [
    makeAlert({
      id: 10,
      severity: "suspicious",
      rule_id: "dns_tunneling",
      title: "Possible DNS tunneling from Living Room TV",
      summary: "High TXT query volume",
      client_mac: "02:aa:bb:cc:dd:02",
      client_ip: "192.168.1.45",
      evidence: { domain: "tunnel.example.net" },
      status: "open",
    }),
    makeAlert({
      id: 11,
      severity: "worth_a_look",
      rule_id: "nxdomain_burst",
      title: "NXDOMAIN burst from Home NAS",
      summary: "Repeated NXDOMAIN responses",
      client_mac: "02:aa:bb:cc:dd:01",
      client_ip: "192.168.1.20",
      evidence: { domain: "missing.example.org" },
      status: "open",
    }),
    makeAlert({
      id: 12,
      severity: "suspicious",
      rule_id: "wan_outage",
      title: "Acknowledged WAN outage",
      summary: "Already resolved",
      client_mac: null,
      client_ip: null,
      evidence: {},
      status: "acknowledged",
    }),
  ];

  it("shows all navigation targets, top devices, and open alerts on empty query", () => {
    const res = buildPaletteSearch({
      query: "",
      devices,
      alerts,
      currentTab: "router",
    });

    assert.equal(res.dnsFilterPromoted, false);
    const navGroup = res.groups.find((g) => g.group === "Navigation");
    assert.ok(navGroup);
    assert.equal(navGroup.items.length, 8);
    const routerItem = navGroup.items.find((i) => i.id === "nav:router");
    assert.equal(routerItem?.badge, "current");
    assert.ok(navGroup.items.some((i) => i.id === "nav:overview"));
    assert.ok(navGroup.items.some((i) => i.id === "nav:topology"));
    assert.ok(navGroup.items.some((i) => i.id === "nav:dns"));

    const alertGroup = res.groups.find((g) => g.group === "Open Alerts");
    assert.ok(alertGroup);
    assert.equal(alertGroup.items.length, 2);
    // Suspicious alert is ranked above worth_a_look; acknowledged alert is excluded
    assert.equal(alertGroup.items[0].id, "alert:10");
    assert.equal(alertGroup.items[1].id, "alert:11");

    // No DNS filter item on empty query
    assert.equal(
      res.groups.some((g) => g.group === "DNS Filter"),
      false
    );
  });

  it("finds tabs and Settings by label or keyword", () => {
    const settingsRes = buildPaletteSearch({
      query: "webhook",
      devices,
      alerts,
    });
    assert.equal(settingsRes.items[0]?.action.kind, "settings");

    const routerRes = buildPaletteSearch({
      query: "wireguard",
      devices,
      alerts,
    });
    assert.deepEqual(routerRes.items[0]?.action, { kind: "tab", tab: "router" });
  });

  it("matches devices by custom name, hostname, IP, MAC (with/without colons), vendor, and wired port", () => {
    const byCustomName = buildPaletteSearch({
      query: "Home NAS",
      devices,
      alerts,
    });
    assert.deepEqual(
      byCustomName.groups.find((g) => g.group === "Devices")?.items[0]?.action,
      { kind: "device", mac: "02:aa:bb:cc:dd:01" }
    );

    const byIp = buildPaletteSearch({
      query: "192.168.1.45",
      devices,
      alerts,
    });
    assert.deepEqual(
      byIp.groups.find((g) => g.group === "Devices")?.items[0]?.action,
      { kind: "device", mac: "02:aa:bb:cc:dd:02" }
    );

    const byCompactMac = buildPaletteSearch({
      query: "02aabbccdd03",
      devices,
      alerts,
    });
    assert.deepEqual(
      byCompactMac.groups.find((g) => g.group === "Devices")?.items[0]?.action,
      { kind: "device", mac: "02:aa:bb:cc:dd:03" }
    );

    const byWiredPort = buildPaletteSearch({
      query: "lan1",
      devices,
      alerts,
    });
    assert.deepEqual(
      byWiredPort.groups.find((g) => g.group === "Devices")?.items[0]?.action,
      { kind: "device", mac: "02:aa:bb:cc:dd:01" }
    );

    const byVendorAndPort = buildPaletteSearch({
      query: "brother lan3",
      devices,
      alerts,
    });
    assert.deepEqual(
      byVendorAndPort.groups.find((g) => g.group === "Devices")?.items[0]?.action,
      { kind: "device", mac: "02:aa:bb:cc:dd:03" }
    );
  });

  it("jumps to open alerts with matching severity filter and excludes acknowledged alerts", () => {
    const res = buildPaletteSearch({
      query: "tunneling",
      devices,
      alerts,
    });
    const alertItems = res.groups.find((g) => g.group === "Open Alerts")?.items ?? [];
    assert.equal(alertItems.length, 1);
    assert.deepEqual(alertItems[0].action, {
      kind: "alert",
      alertId: 10,
      severity: "suspicious",
      filter: "suspicious",
      title: "Possible DNS tunneling from Living Room TV",
    });

    const ackedRes = buildPaletteSearch({
      query: "wan_outage",
      devices,
      alerts,
    });
    assert.equal(
      ackedRes.groups.find((g) => g.group === "Open Alerts"),
      undefined
    );
  });

  it("promotes DNS domain filter to the top for domain-like and explicit dns: queries", () => {
    const domainRes = buildPaletteSearch({
      query: "tunnel.example.net",
      devices,
      alerts,
    });
    assert.equal(domainRes.dnsFilterPromoted, true);
    assert.equal(domainRes.groups[0]?.group, "DNS Filter");
    assert.deepEqual(domainRes.items[0]?.action, {
      kind: "filter_dns_domain",
      domain: "tunnel.example.net",
    });
    // Still surfaces the matching open alert right below
    assert.equal(domainRes.groups[1]?.group, "Open Alerts");
    assert.equal(domainRes.groups[1]?.items[0]?.id, "alert:10");

    const explicitRes = buildPaletteSearch({
      query: "dns:api.example.com",
      devices,
      alerts,
    });
    assert.equal(explicitRes.dnsFilterPromoted, true);
    assert.deepEqual(explicitRes.items[0]?.action, {
      kind: "filter_dns_domain",
      domain: "api.example.com",
    });
  });

  it("includes a fallback DNS filter action for general non-empty search terms", () => {
    const res = buildPaletteSearch({
      query: "telemetry",
      devices,
      alerts,
    });
    assert.equal(res.dnsFilterPromoted, false);
    const dnsGroup = res.groups.find((g) => g.group === "DNS Filter");
    assert.ok(dnsGroup);
    assert.deepEqual(dnsGroup.items[0]?.action, {
      kind: "filter_dns_domain",
      domain: "telemetry",
    });
  });

  it("respects maxDevices and maxAlerts caps", () => {
    const manyDevices = Array.from({ length: 12 }, (_, idx) =>
      makeDevice({
        mac: `02:aa:bb:cc:dd:${idx.toString(16).padStart(2, "0")}`,
        ip: `192.168.1.${30 + idx}`,
        hostname: `sensor-${idx}`,
      })
    );
    const manyAlerts = Array.from({ length: 10 }, (_, idx) =>
      makeAlert({
        id: 100 + idx,
        title: `Sensor anomaly ${idx}`,
      })
    );

    const res = buildPaletteSearch({
      query: "sensor",
      devices: manyDevices,
      alerts: manyAlerts,
      maxDevices: 3,
      maxAlerts: 2,
    });

    assert.equal(
      res.groups.find((g) => g.group === "Devices")?.items.length,
      3
    );
    assert.equal(
      res.groups.find((g) => g.group === "Open Alerts")?.items.length,
      2
    );
  });
});
