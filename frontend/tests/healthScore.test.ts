import assert from "node:assert/strict";
import { describe, it } from "node:test";
import type {
  AlertItem,
  HealthStatus,
  Overview,
  RouterSnapshot,
  RouterStatusPayload,
  WanProbeTarget,
} from "../src/api.ts";
import {
  computeNetworkHealthScore,
  HEALTH_SCORE_THRESHOLDS,
  HEALTH_SCORE_WEIGHTS,
} from "../src/lib/healthScore.ts";

function makeOverview(overrides: Partial<Overview> = {}): Overview {
  return {
    device_count: 10,
    online_device_count: 8,
    random_mac_count: 0,
    queries_24h: 1200,
    unique_domains_24h: 220,
    cache_hit_pct: 42,
    blocked_pct: 8,
    nxdomain_pct: 2,
    servfail_24h: 0,
    open_alerts: 0,
    suspicious_open: 0,
    worth_a_look_open: 0,
    collector_status: "live",
    ...overrides,
  };
}

function makeHealth(overrides: Partial<HealthStatus> = {}): HealthStatus {
  return {
    status: "ok",
    syslog_port: 5514,
    ingest_port: 8080,
    retention_days: 14,
    ingest_auth_enabled: true,
    admin_auth_enabled: false,
    simulator_enabled: false,
    wan_probe_enabled: true,
    last_syslog_at: "2026-01-01T12:00:00Z",
    last_lease_sync_at: "2026-01-01T12:00:00Z",
    last_telemetry_at: "2026-01-01T12:00:00Z",
    collector_status: "live",
    syslog_dropped_datagrams: 0,
    db_size_bytes: 1024 * 1024,
    ...overrides,
  };
}

function makeSnapshot(overrides: Partial<RouterSnapshot> = {}): RouterSnapshot {
  return {
    timestamp: "2026-01-01T12:00:00Z",
    router_name: "openwrt-lab",
    openwrt_version: "OpenWrt 24.10",
    uptime_seconds: 86400,
    load_1m: 0.35,
    load_5m: 0.3,
    load_15m: 0.25,
    mem_total_kb: 524288,
    mem_available_kb: 314572,
    mem_used_pct: 40.0,
    temp_c: 48.0,
    wan_up: true,
    wan_ip: "198.51.100.10",
    wan_gateway: "198.51.100.1",
    wan_proto: "dhcp",
    wan_device: "eth1",
    wan_uptime_seconds: 86400,
    interfaces: [],
    ...overrides,
  };
}

function makeProbeTarget(
  overrides: Partial<WanProbeTarget> = {}
): WanProbeTarget {
  return {
    target: "1.1.1.1",
    uptime_pct: 100,
    avg_latency_ms: 12.4,
    latest_success: true,
    latest_latency_ms: 11.8,
    latest_timestamp: "2026-01-01T12:00:00Z",
    sample_count: 120,
    ...overrides,
  };
}

function makeRouterStatus(
  overrides: Partial<RouterStatusPayload> = {}
): RouterStatusPayload {
  return {
    has_telemetry: true,
    latest: makeSnapshot(),
    telemetry_age_seconds: 30,
    telemetry_stale: false,
    history_24h: [],
    wireguard_peers: [],
    wan_probes: {
      overall_uptime_pct: 100,
      avg_latency_ms: 12.1,
      targets: [
        makeProbeTarget({ target: "1.1.1.1" }),
        makeProbeTarget({ target: "9.9.9.9" }),
      ],
      recent: [],
    },
    ...overrides,
  };
}

function makeAlert(overrides: Partial<AlertItem> = {}): AlertItem {
  return {
    id: 1,
    created_at: "2026-01-01T11:55:00Z",
    last_seen_at: "2026-01-01T12:00:00Z",
    hit_count: 1,
    severity: "worth_a_look",
    rule_id: "new_device",
    title: "New device joined",
    summary: "Synthetic test alert",
    client_mac: "02:00:00:00:00:01",
    client_ip: "192.168.1.50",
    evidence: {},
    status: "open",
    ...overrides,
  };
}

describe("computeNetworkHealthScore", () => {
  it("returns 100 ok with no reasons for a healthy baseline", () => {
    const res = computeNetworkHealthScore({
      overview: makeOverview(),
      routerStatus: makeRouterStatus(),
      health: makeHealth(),
      alerts: [],
    });

    assert.equal(res.score, 100);
    assert.equal(res.tone, "ok");
    assert.equal(res.label, "Healthy");
    assert.equal(res.totalPenalty, 0);
    assert.equal(res.hasData, true);
    assert.deepEqual(res.reasons, []);
  });

  it("handles empty/initial loading inputs cleanly", () => {
    const res = computeNetworkHealthScore({});
    assert.equal(res.score, 100);
    assert.equal(res.tone, "ok");
    assert.equal(res.hasData, false);
    assert.deepEqual(res.reasons, []);
  });

  it("heavily penalizes WAN link down into danger and routes to router WAN", () => {
    const res = computeNetworkHealthScore({
      overview: makeOverview(),
      routerStatus: makeRouterStatus({
        latest: makeSnapshot({ wan_up: false, wan_device: "eth1" }),
      }),
      health: makeHealth(),
    });

    assert.equal(res.score, 100 - HEALTH_SCORE_WEIGHTS.wanDown);
    assert.equal(res.tone, "danger");
    assert.equal(res.label, "Critical");
    assert.equal(res.reasons.length, 1);
    assert.equal(res.reasons[0].id, "wan_down");
    assert.equal(res.reasons[0].tone, "danger");
    assert.deepEqual(res.reasons[0].target, { tab: "router", section: "wan" });
  });

  it("penalizes failing host-side WAN probes (all vs partial) and degraded 24h uptime", () => {
    const allDown = computeNetworkHealthScore({
      routerStatus: makeRouterStatus({
        wan_probes: {
          overall_uptime_pct: 80,
          avg_latency_ms: null,
          targets: [
            makeProbeTarget({ target: "1.1.1.1", latest_success: false }),
            makeProbeTarget({ target: "9.9.9.9", latest_success: false }),
          ],
          recent: [],
        },
      }),
    });
    assert.equal(allDown.score, 100 - HEALTH_SCORE_WEIGHTS.wanAllProbesFailing);
    assert.equal(allDown.tone, "danger");
    assert.equal(allDown.reasons[0].id, "wan_probes_down");
    assert.deepEqual(allDown.reasons[0].target, {
      tab: "router",
      section: "wan-probes",
    });

    const partialDown = computeNetworkHealthScore({
      routerStatus: makeRouterStatus({
        wan_probes: {
          overall_uptime_pct: 99.5,
          avg_latency_ms: 14,
          targets: [
            makeProbeTarget({ target: "1.1.1.1", latest_success: true }),
            makeProbeTarget({ target: "9.9.9.9", latest_success: false }),
          ],
          recent: [],
        },
      }),
    });
    assert.equal(
      partialDown.score,
      100 - HEALTH_SCORE_WEIGHTS.wanPartialProbesFailing
    );
    assert.equal(partialDown.tone, "warn");
    assert.equal(partialDown.reasons[0].id, "wan_probes_partial");

    const degradedUptime = computeNetworkHealthScore({
      routerStatus: makeRouterStatus({
        wan_probes: {
          overall_uptime_pct: 97.4,
          avg_latency_ms: 16,
          targets: [makeProbeTarget({ target: "1.1.1.1", latest_success: true })],
          recent: [],
        },
      }),
    });
    assert.equal(
      degradedUptime.score,
      100 - HEALTH_SCORE_WEIGHTS.wanUptimeWarn
    );
    assert.equal(degradedUptime.reasons[0].id, "wan_uptime_warn");

    const criticalUptime = computeNetworkHealthScore({
      routerStatus: makeRouterStatus({
        wan_probes: {
          overall_uptime_pct: 92.0,
          avg_latency_ms: 25,
          targets: [makeProbeTarget({ target: "1.1.1.1", latest_success: true })],
          recent: [],
        },
      }),
    });
    assert.equal(
      criticalUptime.score,
      100 - HEALTH_SCORE_WEIGHTS.wanUptimeCritical
    );
    assert.equal(criticalUptime.tone, "warn");
    assert.equal(criticalUptime.reasons[0].id, "wan_uptime_critical");
  });

  it("penalizes stale telemetry via telemetry_stale flag or age > 600s", () => {
    const byFlag = computeNetworkHealthScore({
      routerStatus: makeRouterStatus({
        telemetry_stale: true,
        telemetry_age_seconds: 900,
      }),
    });
    assert.equal(byFlag.score, 100 - HEALTH_SCORE_WEIGHTS.telemetryStale);
    assert.equal(byFlag.tone, "warn");
    assert.equal(byFlag.reasons[0].id, "telemetry_stale");
    assert.match(byFlag.reasons[0].label, /15m/);

    const byAge = computeNetworkHealthScore({
      routerStatus: makeRouterStatus({
        telemetry_stale: undefined,
        telemetry_age_seconds: HEALTH_SCORE_THRESHOLDS.telemetryStaleSeconds + 1,
      }),
    });
    assert.equal(byAge.score, 100 - HEALTH_SCORE_WEIGHTS.telemetryStale);
    assert.equal(byAge.reasons[0].id, "telemetry_stale");

    const atBoundary = computeNetworkHealthScore({
      routerStatus: makeRouterStatus({
        telemetry_stale: false,
        telemetry_age_seconds: HEALTH_SCORE_THRESHOLDS.telemetryStaleSeconds,
      }),
    });
    assert.equal(atBoundary.score, 100);
    assert.equal(atBoundary.reasons.length, 0);

    const collectorStale = computeNetworkHealthScore({
      health: makeHealth({ collector_status: "stale" }),
    });
    assert.equal(collectorStale.score, 100 - HEALTH_SCORE_WEIGHTS.collectorStale);
    assert.equal(collectorStale.reasons[0].id, "collector_stale");
  });

  it("penalizes router RAM pressure, high 1m load average, and elevated SoC temperature", () => {
    const warnVitals = computeNetworkHealthScore({
      routerStatus: makeRouterStatus({
        latest: makeSnapshot({
          mem_used_pct: 74.2,
          load_1m: 2.3,
          temp_c: 64.5,
        }),
      }),
    });
    assert.equal(
      warnVitals.score,
      100 -
        HEALTH_SCORE_WEIGHTS.memWarn -
        HEALTH_SCORE_WEIGHTS.loadWarn -
        HEALTH_SCORE_WEIGHTS.tempWarn
    );
    assert.equal(warnVitals.tone, "warn");
    assert.deepEqual(
      warnVitals.reasons.map((r) => r.id).sort(),
      ["router_load_warn", "router_mem_warn", "router_temp_warn"]
    );

    const criticalVitals = computeNetworkHealthScore({
      routerStatus: makeRouterStatus({
        latest: makeSnapshot({
          mem_used_pct: 91.0,
          load_1m: 4.75,
          temp_c: 79.0,
        }),
      }),
    });
    assert.equal(
      criticalVitals.score,
      100 -
        HEALTH_SCORE_WEIGHTS.memCritical -
        HEALTH_SCORE_WEIGHTS.loadCritical -
        HEALTH_SCORE_WEIGHTS.tempCritical
    );
    assert.equal(criticalVitals.tone, "danger");
    assert.deepEqual(
      criticalVitals.reasons.map((r) => r.id).sort(),
      ["router_load_critical", "router_mem_critical", "router_temp_critical"]
    );
  });

  it("weights open suspicious and worth_a_look alerts with caps and filter targets", () => {
    const oneSuspicious = computeNetworkHealthScore({
      overview: makeOverview({ suspicious_open: 1, open_alerts: 1 }),
    });
    assert.equal(
      oneSuspicious.score,
      100 - HEALTH_SCORE_WEIGHTS.suspiciousAlertEach
    );
    assert.equal(oneSuspicious.tone, "warn");
    assert.equal(oneSuspicious.reasons[0].id, "alerts_suspicious");
    assert.equal(oneSuspicious.reasons[0].label, "1 suspicious alert");
    assert.deepEqual(oneSuspicious.reasons[0].target, {
      tab: "alerts",
      alertFilter: "suspicious",
    });

    const manyAlerts = computeNetworkHealthScore({
      overview: makeOverview({
        suspicious_open: 5,
        worth_a_look_open: 8,
        open_alerts: 13,
      }),
    });
    assert.equal(
      manyAlerts.score,
      100 -
        HEALTH_SCORE_WEIGHTS.suspiciousAlertMax -
        HEALTH_SCORE_WEIGHTS.worthALookAlertMax
    );
    assert.equal(manyAlerts.tone, "danger");
    assert.equal(manyAlerts.reasons[0].id, "alerts_suspicious");
    assert.equal(manyAlerts.reasons[1].id, "alerts_worth_a_look");
    assert.deepEqual(manyAlerts.reasons[1].target, {
      tab: "alerts",
      alertFilter: "worth_a_look",
    });

    // Falls back to alerts list when overview is omitted, ignoring acknowledged alerts
    const fromAlertsOnly = computeNetworkHealthScore({
      alerts: [
        makeAlert({ id: 1, severity: "suspicious", status: "open" }),
        makeAlert({ id: 2, severity: "suspicious", status: "acknowledged" }),
        makeAlert({ id: 3, severity: "worth_a_look", status: "open" }),
      ],
    });
    assert.equal(
      fromAlertsOnly.score,
      100 -
        HEALTH_SCORE_WEIGHTS.suspiciousAlertEach -
        HEALTH_SCORE_WEIGHTS.worthALookAlertEach
    );
    assert.equal(fromAlertsOnly.reasons.length, 2);
  });

  it("clamps extreme cumulative penalties to 0 and sorts severe reasons first", () => {
    const meltdown = computeNetworkHealthScore({
      overview: makeOverview({
        suspicious_open: 6,
        worth_a_look_open: 10,
        open_alerts: 16,
      }),
      routerStatus: makeRouterStatus({
        telemetry_stale: true,
        telemetry_age_seconds: 3700,
        latest: makeSnapshot({
          wan_up: false,
          mem_used_pct: 96,
          load_1m: 6.5,
          temp_c: 86,
        }),
        wan_probes: {
          overall_uptime_pct: 10,
          avg_latency_ms: null,
          targets: [
            makeProbeTarget({ target: "1.1.1.1", latest_success: false }),
          ],
          recent: [],
        },
      }),
    });

    assert.equal(meltdown.score, 0);
    assert.equal(meltdown.tone, "danger");
    assert.ok(meltdown.totalPenalty > 100);
    // Danger reasons appear before warn reasons, ordered by penalty descending
    const firstWarnIdx = meltdown.reasons.findIndex((r) => r.tone === "warn");
    const lastDangerIdx = meltdown.reasons
      .map((r) => r.tone)
      .lastIndexOf("danger");
    assert.ok(firstWarnIdx > lastDangerIdx);
    assert.equal(meltdown.reasons[0].id, "wan_down");
  });

  it("respects ok / warn / danger tone thresholds accurately", () => {
    // 100 - 15 (3 worth_a_look) = 85 -> ok
    const atOkMin = computeNetworkHealthScore({
      overview: makeOverview({ worth_a_look_open: 3 }),
    });
    assert.equal(atOkMin.score, 85);
    assert.equal(atOkMin.tone, "ok");

    // 100 - 16 (1 suspicious) = 84 -> warn
    const belowOkMin = computeNetworkHealthScore({
      overview: makeOverview({ suspicious_open: 1 }),
    });
    assert.equal(belowOkMin.score, 84);
    assert.equal(belowOkMin.tone, "warn");

    // 100 - 32 (2 suspicious) - 8 (RAM warn) = 60 -> warn
    const atWarnMin = computeNetworkHealthScore({
      overview: makeOverview({ suspicious_open: 2 }),
      routerStatus: makeRouterStatus({
        latest: makeSnapshot({ mem_used_pct: 75 }),
      }),
    });
    assert.equal(atWarnMin.score, 60);
    assert.equal(atWarnMin.tone, "warn");

    // 100 - 42 (3 suspicious) = 58 -> danger
    const belowWarnMin = computeNetworkHealthScore({
      overview: makeOverview({ suspicious_open: 3 }),
    });
    assert.equal(belowWarnMin.score, 58);
    assert.equal(belowWarnMin.tone, "danger");
  });
});
