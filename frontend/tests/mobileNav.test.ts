import assert from "node:assert/strict";
import { describe, it } from "node:test";
import {
  DESKTOP_RAIL_TABS,
  MOBILE_OVERFLOW_TABS,
  MOBILE_PRIMARY_TABS,
  MOBILE_TAB_META,
  formatAlertBadgeCount,
  getAlertBadgeTone,
  getMoreButtonLabel,
  isOverflowTab,
} from "../src/lib/mobileNav.ts";

describe("mobile navigation tab partitioning", () => {
  it("pins Overview, Router, Devices, and Alerts on the primary bar", () => {
    assert.deepEqual(MOBILE_PRIMARY_TABS, [
      "overview",
      "router",
      "devices",
      "alerts",
    ]);
  });

  it("places Topology, DNS, and Agent Context in the More sheet", () => {
    assert.deepEqual(MOBILE_OVERFLOW_TABS, ["topology", "dns", "context"]);
  });

  it("covers every dashboard tab once with no overlap", () => {
    const combined = [...MOBILE_PRIMARY_TABS, ...MOBILE_OVERFLOW_TABS];
    const unique = new Set(combined);
    assert.equal(unique.size, combined.length);
    assert.deepEqual(
      [...unique].sort(),
      Object.keys(MOBILE_TAB_META).sort()
    );
  });

  it("includes every dashboard tab in desktop rail order", () => {
    assert.deepEqual(DESKTOP_RAIL_TABS, [
      "overview",
      "topology",
      "router",
      "devices",
      "dns",
      "alerts",
      "context",
    ]);
    assert.deepEqual(
      [...DESKTOP_RAIL_TABS].sort(),
      Object.keys(MOBILE_TAB_META).sort()
    );
  });
});

describe("overflow helpers", () => {
  it("identifies overflow tabs accurately", () => {
    assert.equal(isOverflowTab("overview"), false);
    assert.equal(isOverflowTab("router"), false);
    assert.equal(isOverflowTab("devices"), false);
    assert.equal(isOverflowTab("alerts"), false);
    assert.equal(isOverflowTab("topology"), true);
    assert.equal(isOverflowTab("dns"), true);
    assert.equal(isOverflowTab("context"), true);
  });

  it("shows the active overflow tab short label on the More button", () => {
    assert.equal(getMoreButtonLabel("overview"), "More");
    assert.equal(getMoreButtonLabel("alerts"), "More");
    assert.equal(getMoreButtonLabel("topology"), "Topology");
    assert.equal(getMoreButtonLabel("dns"), "DNS");
    assert.equal(getMoreButtonLabel("context"), "Context");
  });
});

describe("alert badge helpers", () => {
  it("formats alert counts and caps above 99", () => {
    assert.equal(formatAlertBadgeCount(0), null);
    assert.equal(formatAlertBadgeCount(-3), null);
    assert.equal(formatAlertBadgeCount(Number.NaN), null);
    assert.equal(formatAlertBadgeCount(3), "3");
    assert.equal(formatAlertBadgeCount(99), "99");
    assert.equal(formatAlertBadgeCount(142), "99+");
  });

  it("picks error tone for infrastructure suspicious alerts and warning otherwise", () => {
    assert.equal(
      getAlertBadgeTone({ activeAlertCount: 0, recentInfraSuspiciousOpen: 0 }),
      "none"
    );
    assert.equal(
      getAlertBadgeTone({ activeAlertCount: 3, recentInfraSuspiciousOpen: 0 }),
      "warning"
    );
    assert.equal(
      getAlertBadgeTone({ activeAlertCount: 2, recentInfraSuspiciousOpen: 1 }),
      "error"
    );
  });
});
