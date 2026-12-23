import assert from "node:assert/strict";
import { describe, it } from "node:test";
import type { AlertItem } from "../src/api.ts";
import {
  countOpenAlertsBySeverity,
  countStaleOpenAlerts,
  findRuleIdForAlert,
  formatRuleLabel,
  groupAlertsByRule,
  severityRank,
  shouldDefaultToGrouped,
} from "../src/lib/alertGrouping.ts";

function makeAlert(overrides: Partial<AlertItem> = {}): AlertItem {
  return {
    id: 1,
    created_at: "2026-06-01T10:00:00Z",
    last_seen_at: "2026-06-01T12:00:00Z",
    hit_count: 1,
    severity: "worth_a_look",
    rule_id: "new_domain_burst",
    title: "New domain burst on workstation-01",
    summary: "Queried 18 new domains in 10m",
    client_mac: "02:aa:bb:cc:dd:01",
    client_ip: "192.168.1.20",
    evidence: {},
    status: "open",
    ...overrides,
  };
}

describe("formatRuleLabel & severityRank", () => {
  it("maps known backend rule IDs to human-friendly labels", () => {
    assert.equal(formatRuleLabel("wan_down"), "WAN Down");
    assert.equal(formatRuleLabel("suspicious_domain"), "Suspicious Domain");
    assert.equal(formatRuleLabel("new_domain_burst"), "New Domain Burst");
    assert.equal(formatRuleLabel("nxdomain_burst"), "NXDOMAIN Burst");
    assert.equal(formatRuleLabel("servfail_spike"), "SERVFAIL Spike");
    assert.equal(formatRuleLabel("doh_canary"), "DoH Canary");
    assert.equal(formatRuleLabel("wifi_auth_failure_burst"), "Wi-Fi Auth Failures");
    assert.equal(formatRuleLabel("weak_wifi_signal"), "Weak Wi-Fi Signal");
    assert.equal(formatRuleLabel("router_high_temp"), "Router High Temp");
    assert.equal(formatRuleLabel("router_high_memory"), "Router High Memory");
    assert.equal(formatRuleLabel("new_device"), "New Device");
  });

  it("formats unknown rule IDs cleanly with acronym casing", () => {
    assert.equal(formatRuleLabel("custom_dns_wan_check"), "Custom DNS WAN Check");
    assert.equal(formatRuleLabel("wg-ipv6-drop"), "WireGuard IPv6 Drop");
    assert.equal(formatRuleLabel("   "), "Unknown Rule");
  });

  it("ranks severities in descending urgency order", () => {
    assert.ok(severityRank("suspicious") > severityRank("worth_a_look"));
    assert.ok(severityRank("worth_a_look") > severityRank("normal"));
  });
});

describe("groupAlertsByRule", () => {
  it("returns an empty array for empty input", () => {
    assert.deepEqual(groupAlertsByRule([]), []);
  });

  it("groups alerts by rule_id and computes aggregates without mutating input", () => {
    const input: AlertItem[] = [
      makeAlert({
        id: 10,
        rule_id: "new_domain_burst",
        severity: "worth_a_look",
        hit_count: 3,
        last_seen_at: "2026-06-01T11:00:00Z",
        client_mac: "02:AA:BB:CC:DD:01",
      }),
      makeAlert({
        id: 11,
        rule_id: "new_domain_burst",
        severity: "suspicious",
        hit_count: 5,
        last_seen_at: "2026-06-01T12:30:00Z",
        client_mac: "02:aa:bb:cc:dd:01",
      }),
      makeAlert({
        id: 12,
        rule_id: "new_domain_burst",
        severity: "worth_a_look",
        hit_count: 2,
        last_seen_at: "2026-06-01T12:00:00Z",
        client_mac: "02:aa:bb:cc:dd:02",
        status: "acknowledged",
      }),
      makeAlert({
        id: 13,
        rule_id: "servfail_spike",
        severity: "worth_a_look",
        hit_count: 0, // falls back to 1
        last_seen_at: "2026-06-01T13:00:00Z",
        client_mac: null,
        client_ip: "upstream",
      }),
    ];
    const snapshot = JSON.stringify(input);

    const groups = groupAlertsByRule(input);
    assert.equal(JSON.stringify(input), snapshot);
    assert.equal(groups.length, 2);

    // Group 0: new_domain_burst escalated to suspicious -> sorted first despite older timestamp
    const burst = groups[0];
    assert.equal(burst.ruleId, "new_domain_burst");
    assert.equal(burst.label, "New Domain Burst");
    assert.equal(burst.highestSeverity, "suspicious");
    assert.equal(burst.alertCount, 3);
    assert.equal(burst.openCount, 2);
    assert.equal(burst.totalHits, 10);
    assert.equal(burst.latestSeenAt, "2026-06-01T12:30:00Z");
    assert.equal(burst.uniqueDevices, 2);
    // Alerts inside group sorted by severity desc, then last_seen_at desc
    assert.deepEqual(
      burst.alerts.map((a) => a.id),
      [11, 12, 10]
    );

    // Group 1: servfail_spike ("upstream" excluded from uniqueDevices)
    const servfail = groups[1];
    assert.equal(servfail.ruleId, "servfail_spike");
    assert.equal(servfail.label, "SERVFAIL Spike");
    assert.equal(servfail.highestSeverity, "worth_a_look");
    assert.equal(servfail.totalHits, 1);
    assert.equal(servfail.uniqueDevices, 0);
  });

  it("sorts groups by severity, then recency, then alert count, then hits", () => {
    const alerts: AlertItem[] = [
      // Normal, very recent
      makeAlert({
        id: 1,
        rule_id: "new_device",
        severity: "normal",
        last_seen_at: "2026-06-01T15:00:00Z",
      }),
      // Worth a look, older, 1 alert
      makeAlert({
        id: 2,
        rule_id: "weak_wifi_signal",
        severity: "worth_a_look",
        last_seen_at: "2026-06-01T12:00:00Z",
      }),
      // Worth a look, same timestamp as query_spike, 2 alerts -> wins tie-breaker
      makeAlert({
        id: 3,
        rule_id: "nxdomain_burst",
        severity: "worth_a_look",
        last_seen_at: "2026-06-01T13:00:00Z",
      }),
      makeAlert({
        id: 4,
        rule_id: "nxdomain_burst",
        severity: "worth_a_look",
        last_seen_at: "2026-06-01T12:30:00Z",
      }),
      // Worth a look, same latest timestamp as nxdomain_burst, 1 alert
      makeAlert({
        id: 5,
        rule_id: "query_spike",
        severity: "worth_a_look",
        last_seen_at: "2026-06-01T13:00:00Z",
      }),
      // Suspicious, oldest -> still first overall
      makeAlert({
        id: 6,
        rule_id: "dns_tunneling",
        severity: "suspicious",
        last_seen_at: "2026-06-01T09:00:00Z",
      }),
    ];

    const groups = groupAlertsByRule(alerts);
    assert.deepEqual(
      groups.map((g) => g.ruleId),
      [
        "dns_tunneling",
        "nxdomain_burst",
        "query_spike",
        "weak_wifi_signal",
        "new_device",
      ]
    );
  });
});

describe("triage view helpers", () => {
  it("defaults to grouped only for open views with duplicate rules", () => {
    const shared = [
      makeAlert({ id: 1, rule_id: "new_device", status: "open" }),
      makeAlert({ id: 2, rule_id: "new_device", status: "open" }),
    ];
    const distinct = [
      makeAlert({ id: 1, rule_id: "new_device", status: "open" }),
      makeAlert({ id: 2, rule_id: "query_spike", status: "open" }),
    ];
    const ackedShared = [
      makeAlert({ id: 1, rule_id: "new_device", status: "acknowledged" }),
      makeAlert({ id: 2, rule_id: "new_device", status: "acknowledged" }),
    ];

    assert.equal(shouldDefaultToGrouped(shared, "all"), true);
    assert.equal(shouldDefaultToGrouped(shared, "worth_a_look"), true);
    assert.equal(shouldDefaultToGrouped(shared, "suspicious"), true);
    assert.equal(shouldDefaultToGrouped(distinct, "all"), false);
    assert.equal(shouldDefaultToGrouped(ackedShared, "acknowledged"), false);
    assert.equal(shouldDefaultToGrouped(shared, "acknowledged"), false);
    assert.equal(shouldDefaultToGrouped([], "all"), false);
  });

  it("locates rule_id for a highlighted alert ID", () => {
    const alerts = [
      makeAlert({ id: 41, rule_id: "dns_tunneling" }),
      makeAlert({ id: 42, rule_id: "wan_down" }),
    ];
    assert.equal(findRuleIdForAlert(alerts, 42), "wan_down");
    assert.equal(findRuleIdForAlert(alerts, 999), null);
    assert.equal(findRuleIdForAlert(alerts, null), null);
    assert.equal(findRuleIdForAlert(alerts, undefined), null);
  });

  it("counts open alerts by severity and stale threshold accurately", () => {
    const nowMs = Date.parse("2026-06-01T18:00:00Z");
    const alerts = [
      // Open, worth_a_look, 7h old (stale for >6h)
      makeAlert({
        id: 1,
        severity: "worth_a_look",
        status: "open",
        last_seen_at: "2026-06-01T11:00:00Z",
      }),
      // Open, suspicious, 8h old (stale for >6h)
      makeAlert({
        id: 2,
        severity: "suspicious",
        status: "open",
        last_seen_at: "2026-06-01T10:00:00Z",
      }),
      // Open, worth_a_look, 2h old (fresh)
      makeAlert({
        id: 3,
        severity: "worth_a_look",
        status: "open",
        last_seen_at: "2026-06-01T16:00:00Z",
      }),
      // Open, worth_a_look, exactly 6h old (not strictly older than 6h)
      makeAlert({
        id: 4,
        severity: "worth_a_look",
        status: "open",
        last_seen_at: "2026-06-01T12:00:00Z",
      }),
      // Acknowledged, 12h old (excluded from both counts)
      makeAlert({
        id: 5,
        severity: "worth_a_look",
        status: "acknowledged",
        last_seen_at: "2026-06-01T06:00:00Z",
      }),
    ];

    assert.equal(countOpenAlertsBySeverity(alerts, "worth_a_look"), 3);
    assert.equal(countOpenAlertsBySeverity(alerts, "suspicious"), 1);
    assert.equal(countOpenAlertsBySeverity(alerts, "normal"), 0);

    assert.equal(countStaleOpenAlerts(alerts, 6, nowMs), 2);
    assert.equal(countStaleOpenAlerts(alerts, 1, nowMs), 4);
    assert.equal(countStaleOpenAlerts(alerts, 24, nowMs), 0);
    assert.equal(countStaleOpenAlerts(alerts, 0, nowMs), 0);
    assert.equal(countStaleOpenAlerts(alerts, -3, nowMs), 0);
  });
});
