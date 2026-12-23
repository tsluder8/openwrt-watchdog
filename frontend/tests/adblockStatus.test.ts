import assert from "node:assert/strict";
import { describe, it } from "node:test";
import type { AdblockStatus, RouterStatusPayload } from "../src/api.ts";
import { adblockBadge } from "../src/lib/adblockStatus.ts";

const NOW = Date.parse("2026-01-02T12:00:00Z");

function badge(over: Partial<AdblockStatus> | null, stale = false) {
  const adblock = over && {
    enabled: true,
    status: "success",
    entries: 239320,
    dns: "dnsmasq.servers",
    version: "1.2.4-r4",
    list_updated_at: "2026-01-02T09:00:00+00:00",
    ...over,
  };
  return adblockBadge(
    { latest: { adblock }, telemetry_stale: stale } as unknown as RouterStatusPayload,
    NOW
  );
}

describe("adblockBadge", () => {
  it("is hidden when not installed, not reported, or not loaded", () => {
    assert.equal(badge(null), null);
    assert.equal(adblockBadge(null), null);
    assert.equal(
      adblockBadge({ latest: {} } as unknown as RouterStatusPayload),
      null
    );
  });

  it("maps every state in the issue table", () => {
    const state = (o: Partial<AdblockStatus>, stale = false) =>
      badge(o, stale)?.state;
    assert.equal(state({}), "active");
    for (const status of [
      "starting",
      "restarting",
      "reloading",
      "downloading",
      "processing",
      "waiting",
    ] as const) {
      assert.equal(state({ status, entries: null }), "updating");
    }
    assert.equal(state({ status: "fail" }), "problem");
    assert.equal(state({ status: "stopped", entries: null }), "problem");
    assert.equal(state({ entries: 0 }), "problem");
    assert.equal(state({ enabled: false, status: "stopped" }), "off");
    assert.equal(state({ enabled: false }), "off");
    assert.equal(state({}, true), "stale");
    assert.equal(state({ status: "unknown" }), "unknown");
    assert.equal(state({ entries: null }), "unknown");
    assert.equal(state({ enabled: null }), "unknown");
  });

  it("explains abnormal states without relying on hover", () => {
    assert.equal(badge({})?.reason, "");
    assert.match(badge({ status: "fail" })?.reason ?? "", /failed to start/);
    assert.match(badge({}, true)?.reason ?? "", /10 minutes old/);
  });

  it("formats the domain count and list age", () => {
    const b = badge({});
    assert.equal(b?.domains, "239,320 domains");
    assert.equal(b?.listAge, "List built 3h ago");
    assert.equal(badge({ entries: 1 })?.domains, "1 domain");
    assert.equal(badge({ list_updated_at: null })?.listAge, "");
    // Router clock slightly ahead of this device.
    assert.equal(
      badge({ list_updated_at: "2026-01-02T12:00:30Z" })?.listAge,
      "List built just now"
    );
  });
});
