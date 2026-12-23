import assert from "node:assert/strict";
import { describe, it } from "node:test";
import {
  isLocalHostname,
  readNoticeDismissed,
  saveNoticeDismissed,
  shouldShowOpenAccessNotice,
} from "../src/lib/openAccess.ts";

const PROXIED = "watchdog-host.tail12345.ts.net";

describe("isLocalHostname", () => {
  it("accepts only addresses on this computer", () => {
    for (const host of ["localhost", "LOCALHOST", "app.localhost", "127.0.0.1", "127.1.2.3", "[::1]", "::1"]) {
      assert.equal(isLocalHostname(host), true, host);
    }
    for (const host of [PROXIED, "192.168.1.20", "127.0.0.1.example.com", "localhost.example.com", "[2001:db8::1]"]) {
      assert.equal(isLocalHostname(host), false, host);
    }
  });
});

describe("shouldShowOpenAccessNotice", () => {
  it("shows only for a remote address without sign-in, until dismissed", () => {
    assert.equal(shouldShowOpenAccessNotice(PROXIED, false, false), true);
    assert.equal(shouldShowOpenAccessNotice(PROXIED, true, false), false);
    assert.equal(shouldShowOpenAccessNotice(PROXIED, false, true), false);
    assert.equal(shouldShowOpenAccessNotice("127.0.0.1", false, false), false);
  });

  it("treats blocked browser storage as not dismissed", () => {
    // `window` does not exist here, so every access throws.
    assert.doesNotThrow(saveNoticeDismissed);
    assert.equal(readNoticeDismissed(), false);
  });
});
