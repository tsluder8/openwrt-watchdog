import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { buildAdblockAllowCmd } from "../src/lib/adblock.ts";

describe("buildAdblockAllowCmd", () => {
  it("builds the router command for public domains", () => {
    assert.equal(
      buildAdblockAllowCmd("ads.example.com"),
      "service adblock-fast allow ads.example.com"
    );
    assert.equal(
      buildAdblockAllowCmd(" Ads.Example.COM. "),
      "service adblock-fast allow ads.example.com"
    );
  });

  it("rejects names that could inject shell syntax", () => {
    for (const bad of [
      "a.com;reboot",
      "$(reboot).example.com",
      "`id`.example.com",
      "a.com && reboot",
      "a.com\nreboot",
      "a'b.example.com",
      "-rf.example.com",
      "a.com|sh",
      "",
    ]) {
      assert.equal(buildAdblockAllowCmd(bad), null, JSON.stringify(bad));
    }
  });

  it("skips local names and IP addresses", () => {
    for (const local of [
      "printer",
      "api.example.com.lan",
      "nas.local",
      "1.1.168.192.in-addr.arpa",
      "this-url-does-not-exist-5cb32ff0-2346-42f8-95d8-1bd27a2e2359.invalid",
      "192.168.1.128",
      "fd00::1",
    ]) {
      assert.equal(buildAdblockAllowCmd(local), null, local);
    }
  });
});
