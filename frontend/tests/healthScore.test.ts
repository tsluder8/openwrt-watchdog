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

const NOW_ISO = "2026-01-01T12:00:00Z";
const NOW_MS = Date.parse(NOW_ISO);

function hoursAgoIso(hours: number): string {
  return new Date(NOW_MS - hours * 3600 * 1000).toISOString();
}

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
    last_syslog_at: NOW_ISO,
    last_lease_sync_at: NOW_ISO,
    last_telemetry_at: NOW_ISO,
    collector_status: "live",
    syslog_dropped_datagrams: 0,
    db_size_bytes: 1024 * 1024,
    ...overrides,
  };
}

function makeSnapshot(overrides: Partial<RouterSnapshot> = {}): RouterSnapshot {
  return {
    timestamp: NOW_ISO,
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
    latest_timestamp: NOW_ISO,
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
    created_at: hoursAgoIso(0.2),
    last_seen_at: hoursAgoIso(0.1),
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
      overview: makeOverview({
        recent_suspicious_open: 0,
        recent_worth_a_look_open: 0,
        recent_infra_suspicious_open: 0,
        active_alert_window_hours: 6,
      }),
      routerStatus: makeRouterStatus(),
      health: makeHealth(),
      alerts: [],
      nowMs: NOW_MS,
    });

    assert.equal(res.score, 100);
    assert.equal(res.tone, "ok");
    assert.equal(res.label, "Healthy");
    assert.equal(res.totalPenalty, 0);
    assert.equal(res.hasData, true);
    assert.equal(res.staleOpenAlerts, 0);
    assert.equal(res.activeAlertWindowHours, 6);
    assert.deepEqual(res.reasons, []);
  });

  it("handles empty/initial loading inputs cleanly", () => {
    const res = computeNetworkHealthScore({});
    assert.equal(res.score, 100);
    assert.equal(res.tone, "ok");
    assert.equal(res.hasData, false);
    assert.equal(res.staleOpenAlerts, 0);
    assert.deepEqual(res.reasons, []);
  });

  it("heavily penalizes WAN link down into danger and routes to router WAN", () => {
    const res = computeNetworkHealthScore({
      overview: makeOverview(),
      routerStatus: makeRouterStatus({
        latest: makeSnapshot({ wan_up: false, wan_device: "eth1" }),
      }),
      health: makeHealth(),
      nowMs: NOW_MS,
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
      nowMs: NOW_MS,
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
      nowMs: NOW_MS,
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
      nowMs: NOW_MS,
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
      nowMs: NOW_MS,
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
      nowMs: NOW_MS,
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
      nowMs: NOW_MS,
    });
    assert.equal(byAge.score, 100 - HEALTH_SCORE_WEIGHTS.telemetryStale);
    assert.equal(byAge.reasons[0].id, "telemetry_stale");

    const atBoundary = computeNetworkHealthScore({
      routerStatus: makeRouterStatus({
        telemetry_stale: false,
        telemetry_age_seconds: HEALTH_SCORE_THRESHOLDS.telemetryStaleSeconds,
      }),
      nowMs: NOW_MS,
    });
    assert.equal(atBoundary.score, 100);
    assert.equal(atBoundary.reasons.length, 0);

    const staleRouter = makeRouterStatus({
      telemetry_stale: true,
      telemetry_age_seconds: 7200,
    });
    const logsOnly = computeNetworkHealthScore({
      routerStatus: staleRouter,
      health: makeHealth(),
      nowMs: NOW_MS,
    });
    assert.equal(logsOnly.score, 100 - HEALTH_SCORE_WEIGHTS.telemetryStale);
    assert.match(logsOnly.reasons[0].label, /logs OK · 2h/);
    assert.match(logsOnly.reasons[0].detail, /OpenWrt upgrade/);

    for (const last_syslog_at of [hoursAgoIso(2), null]) {
      const allQuiet = computeNetworkHealthScore({
        routerStatus: staleRouter,
        health: makeHealth({ last_syslog_at }),
        nowMs: NOW_MS,
      });
      assert.equal(allQuiet.reasons[0].label, "Telemetry stale · 2h");
    }

    const collectorStale = computeNetworkHealthScore({
      health: makeHealth({ collector_status: "stale" }),
      nowMs: NOW_MS,
    });
    assert.equal(collectorStale.score, 100 - HEALTH_SCORE_WEIGHTS.collectorStale);
    assert.equal(collectorStale.reasons[0].id, "collector_stale");
  });

  it("penalizes router RAM pressure, high 1m load average, and elevated SoC temperature into danger", () => {
    const warnVitals = computeNetworkHealthScore({
      routerStatus: makeRouterStatus({
        latest: makeSnapshot({
          mem_used_pct: 74.2,
          load_1m: 2.3,
          temp_c: 64.5,
        }),
      }),
      nowMs: NOW_MS,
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
      nowMs: NOW_MS,
    });
    assert.equal(
      criticalVitals.score,
      100 -
        HEALTH_SCORE_WEIGHTS.memCritical -
        HEALTH_SCORE_WEIGHTS.loadCritical -
        HEALTH_SCORE_WEIGHTS.tempCritical
    );
    assert.equal(criticalVitals.tone, "danger");
    assert.equal(criticalVitals.label, "Critical");
    assert.deepEqual(
      criticalVitals.reasons.map((r) => r.id).sort(),
      ["router_load_critical", "router_mem_critical", "router_temp_critical"]
    );
  });

  it("caps noisy DNS/advisory alerts so they alone cannot turn a healthy network Red", () => {
    const floodedDns = computeNetworkHealthScore({
      overview: makeOverview({
        open_alerts: 35,
        suspicious_open: 15,
        worth_a_look_open: 20,
        recent_suspicious_open: 15,
        recent_worth_a_look_open: 20,
        recent_infra_suspicious_open: 0,
        active_alert_window_hours: 6,
      }),
      routerStatus: makeRouterStatus(),
      health: makeHealth(),
      nowMs: NOW_MS,
    });

    // Max DNS/advisory penalty: -18 (suspicious cap) - 6 (worth_a_look cap) = -24 -> 76 (Degraded)
    assert.equal(
      floodedDns.score,
      100 -
        HEALTH_SCORE_WEIGHTS.suspiciousAlertMax -
        HEALTH_SCORE_WEIGHTS.worthALookAlertMax
    );
    assert.equal(floodedDns.score, 76);
    assert.ok(floodedDns.score >= HEALTH_SCORE_THRESHOLDS.warnMin);
    assert.equal(floodedDns.tone, "warn");
    assert.equal(floodedDns.label, "Degraded");
    assert.equal(floodedDns.reasons.length, 2);
    assert.equal(floodedDns.reasons[0].id, "alerts_suspicious");
    assert.equal(floodedDns.reasons[0].tone, "warn");
    assert.equal(floodedDns.reasons[0].penalty, HEALTH_SCORE_WEIGHTS.suspiciousAlertMax);
    assert.deepEqual(floodedDns.reasons[0].target, {
      tab: "alerts",
      alertFilter: "suspicious",
    });
    assert.equal(floodedDns.reasons[1].id, "alerts_worth_a_look");
    assert.equal(floodedDns.reasons[1].tone, "warn");
    assert.equal(floodedDns.reasons[1].penalty, HEALTH_SCORE_WEIGHTS.worthALookAlertMax);
    assert.deepEqual(floodedDns.reasons[1].target, {
      tab: "alerts",
      alertFilter: "worth_a_look",
    });
  });

  it("does not penalize stale open alerts (>6h) and exposes non-penalizing stale inbox count", () => {
    const staleOnly = computeNetworkHealthScore({
      overview: makeOverview({
        open_alerts: 12,
        suspicious_open: 5,
        worth_a_look_open: 7,
        recent_suspicious_open: 0,
        recent_worth_a_look_open: 0,
        recent_infra_suspicious_open: 0,
        active_alert_window_hours: 6,
      }),
      routerStatus: makeRouterStatus(),
      health: makeHealth(),
      nowMs: NOW_MS,
    });

    assert.equal(staleOnly.score, 100);
    assert.equal(staleOnly.tone, "ok");
    assert.equal(staleOnly.label, "Healthy");
    assert.equal(staleOnly.totalPenalty, 0);
    assert.deepEqual(staleOnly.reasons, []);
    assert.equal(staleOnly.staleOpenAlerts, 12);

    const mixedActiveAndStale = computeNetworkHealthScore({
      overview: makeOverview({
        open_alerts: 9,
        suspicious_open: 4,
        worth_a_look_open: 5,
        recent_suspicious_open: 1,
        recent_worth_a_look_open: 2,
        recent_infra_suspicious_open: 0,
        active_alert_window_hours: 6,
      }),
      routerStatus: makeRouterStatus(),
      health: makeHealth(),
      nowMs: NOW_MS,
    });

    assert.equal(
      mixedActiveAndStale.score,
      100 -
        HEALTH_SCORE_WEIGHTS.suspiciousAlertEach -
        2 * HEALTH_SCORE_WEIGHTS.worthALookAlertEach
    );
    assert.equal(mixedActiveAndStale.staleOpenAlerts, 6);
  });

  it("falls back gracefully to filtering alerts by last_seen_at within 6h when recent_* is absent", () => {
    const res = computeNetworkHealthScore({
      overview: makeOverview({
        open_alerts: 5,
        suspicious_open: 3,
        worth_a_look_open: 2,
        // recent_* omitted intentionally (older backend compatibility)
      }),
      alerts: [
        makeAlert({
          id: 1,
          severity: "suspicious",
          rule_id: "suspicious_domain",
          last_seen_at: hoursAgoIso(1),
        }),
        makeAlert({
          id: 2,
          severity: "suspicious",
          rule_id: "suspicious_domain",
          last_seen_at: hoursAgoIso(6), // exact 6h boundary -> active
        }),
        makeAlert({
          id: 3,
          severity: "suspicious",
          rule_id: "suspicious_domain",
          last_seen_at: hoursAgoIso(6.01), // >6h -> stale
        }),
        makeAlert({
          id: 4,
          severity: "worth_a_look",
          rule_id: "new_device",
          last_seen_at: hoursAgoIso(12), // >6h -> stale
        }),
        makeAlert({
          id: 5,
          severity: "worth_a_look",
          rule_id: "nxdomain_burst",
          last_seen_at: hoursAgoIso(2),
        }),
        makeAlert({
          id: 6,
          severity: "suspicious",
          rule_id: "suspicious_domain",
          status: "acknowledged",
          last_seen_at: hoursAgoIso(0.5),
        }),
      ],
      routerStatus: makeRouterStatus(),
      nowMs: NOW_MS,
    });

    // 2 recent DNS suspicious (-12) + 1 recent worth_a_look (-2) = -14 -> 86
    assert.equal(
      res.score,
      100 -
        2 * HEALTH_SCORE_WEIGHTS.suspiciousAlertEach -
        HEALTH_SCORE_WEIGHTS.worthALookAlertEach
    );
    assert.equal(res.staleOpenAlerts, 2);

    // Alerts missing timestamps fall back conservatively to counting as active
    const missingTimestamps = computeNetworkHealthScore({
      alerts: [
        makeAlert({
          id: 10,
          severity: "suspicious",
          rule_id: "suspicious_domain",
          created_at: "",
          last_seen_at: "",
        }),
      ],
      nowMs: NOW_MS,
    });
    assert.equal(
      missingTimestamps.score,
      100 - HEALTH_SCORE_WEIGHTS.suspiciousAlertEach
    );
    assert.equal(missingTimestamps.staleOpenAlerts, 0);

    // Legacy overview without recent_* and without alerts list falls back to totals
    const legacyOverviewOnly = computeNetworkHealthScore({
      overview: makeOverview({
        open_alerts: 4,
        suspicious_open: 2,
        worth_a_look_open: 2,
      }),
      nowMs: NOW_MS,
    });
    assert.equal(
      legacyOverviewOnly.score,
      100 -
        2 * HEALTH_SCORE_WEIGHTS.suspiciousAlertEach -
        2 * HEALTH_SCORE_WEIGHTS.worthALookAlertEach
    );
    assert.equal(legacyOverviewOnly.staleOpenAlerts, 0);
  });

  it("penalizes active infrastructure suspicious alerts strongly and avoids double-counting direct checks", () => {
    // Active servfail_spike (not covered by direct WAN/vital checks) carries -14 danger penalty
    const servfailActive = computeNetworkHealthScore({
      overview: makeOverview({
        open_alerts: 2,
        suspicious_open: 2,
        recent_suspicious_open: 2,
        recent_infra_suspicious_open: 1,
        recent_worth_a_look_open: 0,
      }),
      alerts: [
        makeAlert({
          id: 1,
          severity: "suspicious",
          rule_id: "servfail_spike",
          last_seen_at: hoursAgoIso(0.5),
        }),
        makeAlert({
          id: 2,
          severity: "suspicious",
          rule_id: "suspicious_domain",
          last_seen_at: hoursAgoIso(0.5),
        }),
      ],
      routerStatus: makeRouterStatus(),
      nowMs: NOW_MS,
    });
    assert.equal(
      servfailActive.score,
      100 -
        HEALTH_SCORE_WEIGHTS.infraSuspiciousAlertEach -
        HEALTH_SCORE_WEIGHTS.suspiciousAlertEach
    );
    assert.equal(servfailActive.reasons[0].id, "alerts_infra_suspicious");
    assert.equal(servfailActive.reasons[0].tone, "danger");
    assert.equal(servfailActive.reasons[1].id, "alerts_suspicious");
    assert.equal(servfailActive.reasons[1].tone, "warn");

    // 3 uncovered infra alerts cap at infraSuspiciousAlertMax (-28)
    const infraCap = computeNetworkHealthScore({
      overview: makeOverview({
        open_alerts: 3,
        suspicious_open: 3,
        recent_suspicious_open: 3,
        recent_infra_suspicious_open: 3,
        recent_worth_a_look_open: 0,
      }),
      routerStatus: makeRouterStatus(),
      nowMs: NOW_MS,
    });
    assert.equal(
      infraCap.score,
      100 - HEALTH_SCORE_WEIGHTS.infraSuspiciousAlertMax
    );
    assert.equal(infraCap.reasons.length, 1);
    assert.equal(infraCap.reasons[0].id, "alerts_infra_suspicious");
    assert.equal(infraCap.reasons[0].tone, "danger");

    // Direct WAN down already deducts -45; a simultaneous wan_down alert must NOT double-penalize
    const wanDirectAndAlert = computeNetworkHealthScore({
      overview: makeOverview({
        open_alerts: 1,
        suspicious_open: 1,
        recent_suspicious_open: 1,
        recent_infra_suspicious_open: 1,
        recent_worth_a_look_open: 0,
      }),
      alerts: [
        makeAlert({
          id: 1,
          severity: "suspicious",
          rule_id: "wan_down",
          last_seen_at: hoursAgoIso(0.2),
        }),
      ],
      routerStatus: makeRouterStatus({
        latest: makeSnapshot({ wan_up: false }),
      }),
      nowMs: NOW_MS,
    });
    assert.equal(wanDirectAndAlert.score, 100 - HEALTH_SCORE_WEIGHTS.wanDown);
    assert.equal(wanDirectAndAlert.tone, "danger");
    assert.deepEqual(
      wanDirectAndAlert.reasons.map((r) => r.id),
      ["wan_down"]
    );

    // Same deduplication when alerts array is filtered/omitted
    const wanDirectFilteredAlerts = computeNetworkHealthScore({
      overview: makeOverview({
        open_alerts: 1,
        suspicious_open: 1,
        recent_suspicious_open: 1,
        recent_infra_suspicious_open: 1,
        recent_worth_a_look_open: 0,
      }),
      routerStatus: makeRouterStatus({
        latest: makeSnapshot({ wan_up: false }),
      }),
      nowMs: NOW_MS,
    });
    assert.equal(
      wanDirectFilteredAlerts.score,
      100 - HEALTH_SCORE_WEIGHTS.wanDown
    );
    assert.deepEqual(
      wanDirectFilteredAlerts.reasons.map((r) => r.id),
      ["wan_down"]
    );

    // WAN down + servfail_spike: wan_down is deduplicated, servfail_spike STILL penalizes -14
    const wanPlusServfail = computeNetworkHealthScore({
      overview: makeOverview({
        open_alerts: 2,
        suspicious_open: 2,
        recent_suspicious_open: 2,
        recent_infra_suspicious_open: 2,
        recent_worth_a_look_open: 0,
      }),
      alerts: [
        makeAlert({
          id: 1,
          severity: "suspicious",
          rule_id: "wan_down",
          last_seen_at: hoursAgoIso(0.2),
        }),
        makeAlert({
          id: 2,
          severity: "suspicious",
          rule_id: "servfail_spike",
          last_seen_at: hoursAgoIso(0.2),
        }),
      ],
      routerStatus: makeRouterStatus({
        latest: makeSnapshot({ wan_up: false }),
      }),
      nowMs: NOW_MS,
    });
    assert.equal(
      wanPlusServfail.score,
      100 -
        HEALTH_SCORE_WEIGHTS.wanDown -
        HEALTH_SCORE_WEIGHTS.infraSuspiciousAlertEach
    );
    assert.deepEqual(
      wanPlusServfail.reasons.map((r) => r.id),
      ["wan_down", "alerts_infra_suspicious"]
    );
  });

  it("clamps extreme cumulative penalties to 0 and sorts severe reasons first", () => {
    const meltdown = computeNetworkHealthScore({
      overview: makeOverview({
        suspicious_open: 6,
        worth_a_look_open: 10,
        recent_suspicious_open: 6,
        recent_worth_a_look_open: 10,
        recent_infra_suspicious_open: 1,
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
      nowMs: NOW_MS,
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
    // 100 - 14 (1 infra alert) = 86 -> ok
    const aboveOkMin = computeNetworkHealthScore({
      overview: makeOverview({
        suspicious_open: 1,
        recent_suspicious_open: 1,
        recent_infra_suspicious_open: 1,
      }),
      nowMs: NOW_MS,
    });
    assert.equal(aboveOkMin.score, 86);
    assert.equal(aboveOkMin.tone, "ok");

    // 100 - 16 (partial WAN probe fail) = 84 -> warn
    const belowOkMin = computeNetworkHealthScore({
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
      nowMs: NOW_MS,
    });
    assert.equal(belowOkMin.score, 84);
    assert.equal(belowOkMin.tone, "warn");

    // 100 - 28 (2 infra alerts) - 12 (2 DNS suspicious) = 60 -> warn
    const atWarnMin = computeNetworkHealthScore({
      overview: makeOverview({
        suspicious_open: 4,
        recent_suspicious_open: 4,
        recent_infra_suspicious_open: 2,
      }),
      nowMs: NOW_MS,
    });
    assert.equal(atWarnMin.score, 60);
    assert.equal(atWarnMin.tone, "warn");

    // 100 - 28 (2 infra alerts) - 12 (2 DNS suspicious) - 2 (1 worth_a_look) = 58 -> danger
    const belowWarnMin = computeNetworkHealthScore({
      overview: makeOverview({
        suspicious_open: 4,
        worth_a_look_open: 1,
        recent_suspicious_open: 4,
        recent_infra_suspicious_open: 2,
        recent_worth_a_look_open: 1,
      }),
      nowMs: NOW_MS,
    });
    assert.equal(belowWarnMin.score, 58);
    assert.equal(belowWarnMin.tone, "danger");
  });
});
