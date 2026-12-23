import assert from "node:assert/strict";
import { describe, it } from "node:test";
import type {
  RouterStatusPayload,
  ServiceCheck,
  ServiceCheckLatest,
} from "../src/api.ts";
import { computeNetworkHealthScore } from "../src/lib/healthScore.ts";
import { serviceCheckTiming, serviceCheckView } from "../src/lib/serviceChecks.ts";

const NOW = Date.parse("2026-01-31T12:00:00Z");
const SUMMARY = { interval_seconds: 300, window_hours: 24 };

function minutesAgo(minutes: number): string {
  return new Date(NOW - minutes * 60_000).toISOString();
}

function service(
  latest: Partial<ServiceCheckLatest> = {},
  overrides: Partial<ServiceCheck> = {}
): ServiceCheck {
  return {
    name: "Example",
    hostname: "www.example.com",
    latest: {
      timestamp: minutesAgo(2),
      success: false,
      step: "",
      reason: "",
      status_code: null,
      response_ms: null,
      internet_down: false,
      ...latest,
    },
    uptime_pct: 50,
    sample_count: 288,
    first_timestamp: minutesAgo(24 * 60 - 3),
    ...overrides,
  };
}

const view = (s: ServiceCheck) => serviceCheckView(s, SUMMARY, NOW);

describe("serviceCheckView", () => {
  it("shows response time only for a reachable service", () => {
    const ok = view(service({ success: true, status_code: 405, response_ms: 183.6 }));
    assert.equal(ok.label, "Reachable");
    assert.equal(ok.response, "184 ms");
    assert.equal(ok.detail, "");
    const error = view(
      service({ step: "http", reason: "server_error", status_code: 503, response_ms: 90 })
    );
    assert.equal(error.label, "Service error");
    assert.match(error.detail, /HTTP 503/);
    assert.equal(error.response, "");
  });

  it("hedges blocked-style answers and keeps other DNS failures apart", () => {
    for (const reason of ["no_address", "null_address", "non_public_address"]) {
      const v = view(service({ step: "dns", reason }));
      assert.equal(v.label, "Possibly blocked");
      assert.match(v.detail, /may block/);
    }
    for (const reason of ["timeout", "resolver_error"]) {
      const v = view(service({ step: "dns", reason }));
      assert.equal(v.label, "DNS failed");
      assert.doesNotMatch(v.detail, /block/);
    }
  });

  it("names the failing step", () => {
    const detail = (step: ServiceCheckLatest["step"], reason: string) =>
      view(service({ step, reason })).detail;
    assert.match(detail("connect", "timeout"), /connection timed out/);
    assert.match(detail("tls", "certificate"), /certificate/);
    assert.match(detail("http", "closed"), /without an HTTP response/);
    assert.equal(detail("tls", "something_new"), "The TLS step failed.");
  });

  it("blames the internet connection, not the service, during a WAN outage", () => {
    const v = view(service({ step: "dns", reason: "no_address", internet_down: true }));
    assert.equal(v.label, "Internet down");
    assert.match(v.detail, /nothing about the service/);
  });

  it("does not present an old or missing result as current", () => {
    const old = view(service({ success: true, response_ms: 90, timestamp: minutesAgo(180) }));
    assert.equal(old.label, "No recent check");
    assert.equal(old.detail, "Last checked 3h ago.");
    assert.equal(old.response, "");
    const none = view(service({}, { latest: null, uptime_pct: null, sample_count: 0 }));
    assert.equal(none.label, "Not checked yet");
    assert.equal(none.uptime, "");
  });

  it("always gives uptime with its sample count and span", () => {
    const uptime = (o: Partial<ServiceCheck>) => view(service({ success: true }, o)).uptime;
    assert.equal(uptime({ uptime_pct: 100 }), "100% of 288 checks (24h)");
    assert.equal(uptime({ uptime_pct: 99.98, sample_count: 5000 }), "99.9% of 5,000 checks (24h)");
    assert.equal(
      uptime({ uptime_pct: 97.5, sample_count: 40, first_timestamp: minutesAgo(202) }),
      "97.5% of 40 checks (3h)"
    );
    assert.equal(
      uptime({ uptime_pct: 100, sample_count: 3, first_timestamp: minutesAgo(12) }),
      "100% of 3 checks (10m)"
    );
    assert.equal(
      uptime({ uptime_pct: 0, sample_count: 1, first_timestamp: minutesAgo(2) }),
      "0.0% of 1 check"
    );
  });
});

describe("health score", () => {
  it("ignores failing services", () => {
    const status: RouterStatusPayload = {
      has_telemetry: true,
      latest: null,
      history_24h: [],
      wireguard_peers: [],
      wan_probes: { overall_uptime_pct: 100, avg_latency_ms: 9, targets: [], recent: [] },
    };
    const score = (routerStatus: RouterStatusPayload) =>
      computeNetworkHealthScore({
        overview: null,
        routerStatus,
        alerts: [],
        health: null,
        nowMs: NOW,
      });
    const failing = service({ step: "connect", reason: "timeout" }, { uptime_pct: 0 });
    assert.deepEqual(
      score({ ...status, service_checks: { ...SUMMARY, services: [failing] } }),
      score(status)
    );
  });
});

describe("serviceCheckTiming", () => {
  it("uses the newest check", () => {
    const services = [service({ timestamp: minutesAgo(9) }), service({ timestamp: minutesAgo(4) })];
    assert.equal(
      serviceCheckTiming({ ...SUMMARY, services }, NOW),
      "Checked 4m ago, every 5 min"
    );
    assert.equal(
      serviceCheckTiming({ ...SUMMARY, services: [service({}, { latest: null })] }, NOW),
      "Checks run every 5 min"
    );
  });
});
