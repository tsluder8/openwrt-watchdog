import assert from "node:assert/strict";
import { describe, it } from "node:test";
import type { DnsEncryption, RouterStatusPayload } from "../src/api.ts";
import { dnsEncryptionBadge, upstreamLabel } from "../src/lib/dnsUpstream.ts";

function badge(over: Partial<DnsEncryption> | null, stale = false) {
  const dns_encryption = over && {
    state: "encrypted",
    doh: 10,
    plain: 0,
    unknown: 0,
    providers: ["Cloudflare", "Quad9"],
    window_minutes: 15,
    ...over,
  };
  return dnsEncryptionBadge({
    dns_encryption,
    telemetry_stale: stale,
  } as unknown as RouterStatusPayload);
}

describe("upstreamLabel", () => {
  it("names DoH, marks plain, and falls back to the raw value", () => {
    assert.equal(upstreamLabel("127.0.0.1#5053", "Cloudflare", "doh"), "Cloudflare (DoH)");
    assert.equal(upstreamLabel("1.1.1.1", null, "plain"), "1.1.1.1 (unencrypted)");
    assert.equal(upstreamLabel("127.0.0.1#5999", null, null), "127.0.0.1#5999");
    assert.equal(upstreamLabel("127.0.0.1#5053"), "127.0.0.1#5053");
    assert.equal(upstreamLabel("", null, null), "");
  });
});

describe("dnsEncryptionBadge", () => {
  it("is hidden when not reported or not loaded", () => {
    assert.equal(badge(null), null);
    assert.equal(dnsEncryptionBadge(null), null);
    assert.equal(dnsEncryptionBadge({} as unknown as RouterStatusPayload), null);
  });

  it("labels every state and explains the abnormal ones visibly", () => {
    const encrypted = badge({});
    assert.equal(encrypted?.label, "Encrypted");
    assert.equal(encrypted?.reason, "");
    assert.equal(encrypted?.providers, "Cloudflare, Quad9");

    const mixed = badge({ state: "mixed", plain: 3 });
    assert.equal(mixed?.label, "Mixed");
    assert.match(mixed?.hint ?? "", /10 over DoH, 3 unencrypted/);
    assert.ok(mixed?.reason);

    for (const [state, label] of [
      ["unencrypted", "Unencrypted"],
      ["unknown", "Unknown"],
    ] as const) {
      const b = badge({ state, doh: 0, providers: [] });
      assert.equal(b?.label, label);
      assert.ok(b?.reason);
    }
    assert.equal(badge({ state: "no_data", providers: [] })?.label, "No recent lookups");
  });

  it("does not claim encryption from stale telemetry", () => {
    const b = badge({}, true);
    assert.equal(b?.label, "Stale");
    assert.equal(b?.providers, "");
  });
});
