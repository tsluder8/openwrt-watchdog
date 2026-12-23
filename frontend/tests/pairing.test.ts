import assert from "node:assert/strict";
import fs from "node:fs";
import { after, before, describe, it } from "node:test";
import { createElement, type ComponentType } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { createServer, type ViteDevServer } from "vite";
import { api } from "../src/api.ts";
import {
  CODE_ALPHABET,
  CODE_LENGTH,
  buildPairingLink,
  formatCode,
  formatCountdown,
  normalizeCode,
  phoneAddresses,
  takePairingCode,
} from "../src/lib/pairing.ts";
import { qrPath } from "../src/lib/qr.ts";

const HTTPS = "https://watchdog-host.tail12345.ts.net";

describe("device codes", () => {
  it("use the same format as the backend", () => {
    const backend = fs.readFileSync(
      new URL("../../backend/app/pairing.py", import.meta.url),
      "utf8"
    );
    assert.equal(backend.match(/^CODE_ALPHABET = "(.*)"$/m)?.[1], CODE_ALPHABET);
    assert.equal(Number(backend.match(/^CODE_LENGTH = (\d+)$/m)?.[1]), CODE_LENGTH);
  });

  it("can be typed in lower case, with spaces and dashes", () => {
    for (const typed of ["acde-2345", " ACDE 2345 ", "a c d e 2 3 4 5", "acde\u20132345"]) {
      assert.equal(normalizeCode(typed), "ACDE2345");
    }
    for (const bad of ["", "ACDE234", "ACDE23456", "ACDE234O", "ACDE_2345"]) {
      assert.equal(normalizeCode(bad), null);
    }
    assert.equal(formatCode("ACDE2345"), "ACDE-2345");
  });

  it("shows the time left", () => {
    assert.equal(formatCountdown(300), "5:00");
    assert.equal(formatCountdown(61.2), "1:02");
    assert.equal(formatCountdown(-3), "0:00");
  });
});

describe("pairing link", () => {
  const open = (href: string) => {
    const url = new URL(href);
    const replaced: string[] = [];
    const code = takePairingCode(url, {
      state: null,
      replaceState: (_state: unknown, _title: string, next?: string | URL | null) => {
        replaced.push(String(next));
      },
    });
    return { code, replaced };
  };

  it("keeps the code out of the part that is sent to the server", () => {
    const url = new URL(buildPairingLink(HTTPS, "ACDE2345"));
    assert.equal(url.hash, "#pair=ACDE2345");
    assert.equal(url.origin + url.pathname + url.search, `${HTTPS}/`);
  });

  it("is removed from the address, also when the code is damaged", () => {
    assert.deepEqual(open(`${HTTPS}/?tab=alerts#pair=acde-2345`), {
      code: "ACDE2345",
      replaced: ["/?tab=alerts"],
    });
    assert.deepEqual(open(`${HTTPS}/#pair=ACDE`), { code: null, replaced: ["/"] });
  });

  it("leaves other addresses alone", () => {
    assert.deepEqual(open(`${HTTPS}/#other`), { code: null, replaced: [] });
  });

  it("uses the opened address unless only this computer can open it", () => {
    const from = (href: string) => phoneAddresses(new URL(href), [HTTPS]);
    assert.deepEqual(from("https://watchdog.example.com:10443/"), [
      "https://watchdog.example.com:10443",
    ]);
    assert.deepEqual(from("http://192.168.1.10:8080/"), ["http://192.168.1.10:8080"]);
    for (const host of ["127.0.0.1", "localhost", "[::1]", "0.0.0.0"]) {
      assert.deepEqual(from(`http://${host}:8080/`), [HTTPS]);
    }
    assert.deepEqual(phoneAddresses(new URL("http://localhost:8080"), []), []);
  });
});

describe("QR code", () => {
  it("has a light margin of 4 modules on every side", () => {
    const { path, size } = qrPath(buildPairingLink(HTTPS, "ACDE2345"));
    const runs = [...path.matchAll(/M(\d+) (\d+)h(\d+)v1H\1z/g)].map((m) =>
      m.slice(1).map(Number)
    );
    assert.equal(runs.map(([x, y, w]) => `M${x} ${y}h${w}v1H${x}z`).join(""), path);
    assert.equal(Math.min(...runs.map(([x]) => x)), 4);
    assert.equal(Math.min(...runs.map(([, y]) => y)), 4);
    assert.equal(Math.max(...runs.map(([x, , w]) => x + w)), size - 4);
    assert.equal(Math.max(...runs.map(([, y]) => y)), size - 5);
  });
});

describe("pairing requests", () => {
  const calls: { url: string; init: RequestInit }[] = [];
  const realFetch = globalThis.fetch;
  before(() => {
    globalThis.fetch = (async (url: string, init: RequestInit) => {
      calls.push({ url, init });
      return new Response("{}");
    }) as typeof fetch;
  });
  after(() => {
    globalThis.fetch = realFetch;
  });

  it("send the code only in the body, with the CSRF header", async () => {
    await api.redeemPairingCode("ACDE2345", true);
    await api.cancelPairingCode("some-id");
    assert.equal(calls[0].url, "/api/auth/pairing/redeem");
    assert.deepEqual(JSON.parse(String(calls[0].init.body)), {
      code: "ACDE2345",
      stay_signed_in: true,
    });
    assert.equal(calls[1].init.method, "DELETE");
    for (const { init } of calls) {
      assert.equal(new Headers(init.headers).get("X-Requested-With"), "fetch");
    }
  });
});

describe("pairing screens", () => {
  let server: ViteDevServer;
  before(async () => {
    server = await createServer({
      server: { middlewareMode: true, ws: false, watch: null },
      optimizeDeps: { noDiscovery: true },
      appType: "custom",
      logLevel: "error",
    });
  });
  after(() => server.close());

  const render = async (file: string, name: string, props: object) => {
    const mod = await server.ssrLoadModule(`/src/components/${file}.tsx`);
    return renderToStaticMarkup(createElement(mod[name] as ComponentType, props));
  };
  const pair = (linkCode: string | null) =>
    render("PairDeviceScreen", "PairDeviceScreen", {
      linkCode,
      host: "watchdog-host.tail12345.ts.net",
    });
  const checkbox = (html: string) =>
    html.match(/<input[^>]*type="checkbox"[^>]*>/)?.[0] ?? "";

  it("asks before using the code from a link", async () => {
    const html = await pair("ACDE2345");
    assert.match(html, /Sign in on this device\?/);
    assert.match(html, /watchdog-host\.tail12345\.ts\.net/);
    assert.match(html, /ACDE-2345/);
    assert.match(html, /If someone sent you this link, cancel/);
    assert.match(checkbox(html), /checked/);
    assert.doesNotMatch(html, /type="text"/);
  });

  it("lets the user type a code, offered on the sign-in page", async () => {
    const html = await pair(null);
    assert.match(html, /<input[^>]*type="text"/);
    assert.match(checkbox(html), /checked/);
    assert.match(await render("AdminLoginScreen", "AdminLoginScreen", {}), /Use a code/);
  });

  it("says when the browser is already signed in", async () => {
    const html = await render("PairDeviceScreen", "AlreadySignedIn", {});
    assert.match(html, /already signed in/);
    assert.match(html, /code was not used/);
  });

  it("offers to add a device only when sign-in is on", async () => {
    assert.match(
      await render("AddDevice", "AddDevice", { adminAuthEnabled: true }),
      /Add a device/
    );
    assert.equal(await render("AddDevice", "AddDevice", { adminAuthEnabled: false }), "");
  });

  it("shows the code, the address, and a warning only without HTTPS", async () => {
    const openCode = (address: string, addresses = [address]) =>
      render("AddDevice", "OpenCode", {
        code: "ACDE2345",
        address,
        addresses,
        secondsLeft: 272,
      });
    const html = await openCode(HTTPS);
    assert.match(html, /ACDE-2345/);
    assert.match(html, /4:32/);
    assert.ok(html.includes(HTTPS));
    assert.doesNotMatch(html, /not encrypted|type="radio"/);
    assert.match(await openCode("http://192.168.1.10:8080"), /not encrypted/);
    const several = await openCode(HTTPS, [HTTPS, "https://watchdog.example.com"]);
    assert.equal(several.match(/type="radio"/g)?.length, 2);
  });

  it("explains what to do without an address for the phone", async () => {
    const html = await render("AddDevice", "NoPhoneAddress", { host: "127.0.0.1:8080" });
    assert.match(html, /works only on this computer/);
    assert.match(html, /docs\/remote-access\.md/);
  });

  it("explains every way a code can end", async () => {
    const texts = { used: /Device added/, expired: /expired/, cancelled: /cancelled/ };
    const more = { replaced: /newer one/, blocked: /Too many wrong codes/ };
    for (const [state, text] of Object.entries({ ...texts, ...more })) {
      const html = await render("AddDevice", "EndedCode", { state });
      assert.match(html, text);
      assert.match(html, state === "used" ? /Add another device/ : /Make a new code/);
    }
  });
});
