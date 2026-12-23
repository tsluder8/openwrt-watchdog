import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { probeLabel } from "../src/lib/wanProbe.ts";

describe("probeLabel", () => {
  it("names the default targets and keeps custom ones raw", () => {
    assert.equal(probeLabel("104.16.132.229:443"), "Cloudflare");
    assert.equal(probeLabel("151.101.1.69:443"), "Fastly");
    assert.equal(probeLabel("192.0.2.10:8443"), "192.0.2.10:8443");
    assert.equal(probeLabel("2001:db8::1:443"), "2001:db8::1:443");
  });
});
