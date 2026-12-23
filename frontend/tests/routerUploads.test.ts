import assert from "node:assert/strict";
import { describe, it } from "node:test";
import type { LogGap, LogUploads, PlainPortsAdvice } from "../src/api.ts";
import {
  aboutCount,
  formatGapTime,
  gapReasonText,
  plainPortsNotice,
  plainSendersText,
  readPlainPortsDismissed,
  rejectedRows,
  savePlainPortsDismissed,
  uploadModeText,
} from "../src/lib/routerUploads.ts";

const none = () => ({
  address: 0,
  token: 0,
  too_large: 0,
  rate_limited: 0,
  malformed: 0,
  handshake: 0,
});

function uploads(
  advice: PlainPortsAdvice,
  ports: Partial<LogUploads["ports"]> = {},
  last_batch_at: string | null = null
): LogUploads {
  return {
    hours: 168,
    last_batch_at,
    missing_entries: 0,
    gaps: [],
    ports: {
      since: "2026-01-01T00:00:00+00:00",
      plain_open: true,
      encrypted_status: "on",
      encrypted_in_use: false,
      last_encrypted_at: null,
      advice,
      plain_senders: [],
      rejected: { http: none(), https: none(), udp: none() },
      ...ports,
    },
  };
}

function gap(reason: LogGap["reason"], before_at = "2026-01-02T12:30:00+00:00"): LogGap {
  return {
    id: 1,
    missing: 1234,
    after_at: "2026-01-02T12:05:00+00:00",
    before_at,
    detected_at: before_at,
    reason,
  };
}

const sender = {
  port: "udp" as const,
  address: "192.168.1.2",
  last_at: "2026-01-02T12:00:00+00:00",
};

describe("plainPortsNotice", () => {
  it("reminds only when closing is safe, until dismissed", () => {
    assert.equal(plainPortsNotice(uploads("safe_to_close"), false), "safe_to_close");
    assert.equal(plainPortsNotice(uploads("safe_to_close"), true), null);
    for (const advice of ["closed", "not_encrypted", "still_used", "waiting"] as const) {
      assert.equal(plainPortsNotice(uploads(advice), false), null, advice);
    }
    assert.equal(plainPortsNotice(null, false), null);
  });

  it("always shows when the router has no way in", () => {
    assert.equal(plainPortsNotice(uploads("no_way_in"), true), "no_way_in");
  });

  it("treats blocked browser storage as not dismissed", () => {
    // `window` does not exist here, so every access throws.
    assert.doesNotThrow(savePlainPortsDismissed);
    assert.equal(readPlainPortsDismissed(), false);
  });
});

describe("uploadModeText", () => {
  it("describes plain mode as normal", () => {
    const text = uploadModeText(uploads("not_encrypted", { plain_senders: [sender] }));
    assert.equal(text, "The router uploads in plain mode.");
  });

  it("says whether the plain ports are open", () => {
    const encrypted = { encrypted_in_use: true };
    assert.match(uploadModeText(uploads("waiting", encrypted)), /encrypted.*open too/);
    assert.match(
      uploadModeText(uploads("closed", { ...encrypted, plain_open: false })),
      /encrypted.*closed/
    );
  });

  it("explains missing data when the plain ports are closed", () => {
    assert.match(uploadModeText(uploads("closed", { plain_open: false })), /plain mode cannot/);
    assert.match(uploadModeText(uploads("no_way_in", { plain_open: false })), /cannot send anything/);
  });
});

describe("rejected messages", () => {
  it("lists only what happened, most frequent first", () => {
    const { ports } = uploads("not_encrypted");
    assert.deepEqual(rejectedRows(ports), []);
    ports.rejected.udp.address = 40;
    ports.rejected.https.token = 3;
    ports.rejected.http.token = 7;
    assert.deepEqual(
      rejectedRows(ports).map((row) => [row.key, row.count]),
      [
        ["udp:address", 40],
        ["http:token", 7],
        ["https:token", 3],
      ]
    );
  });
});

describe("gaps", () => {
  it("rounds large counts", () => {
    assert.equal(aboutCount(1), "1");
    assert.equal(aboutCount(99), "99");
    assert.equal(aboutCount(1234).replace(/\D/g, ""), "1200");
    assert.match(aboutCount(100), /^About 100$/);
  });

  it("names a reason only when it is known", () => {
    assert.match(gapReasonText(gap("watchdog_off")), /off or asleep/);
    assert.match(gapReasonText(gap("log_restarted")), /restarted/);
    assert.match(gapReasonText(gap(null)), /not known/);
  });

  it("does not repeat the same minute", () => {
    assert.match(formatGapTime(gap(null), "UTC"), / – /);
    assert.doesNotMatch(
      formatGapTime(gap(null, "2026-01-02T12:05:40+00:00"), "UTC"),
      / – /
    );
  });
});

it("names each plain sender once", () => {
  const { ports } = uploads("still_used", {
    plain_senders: [sender, { ...sender, port: "http" }, { ...sender, address: "192.168.1.3" }],
  });
  assert.equal(plainSendersText(ports), "192.168.1.2, 192.168.1.3");
});
