import assert from "node:assert/strict";
import fs from "node:fs";
import { after, before, describe, it } from "node:test";
import vm from "node:vm";
import { createElement, type ComponentType } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { createServer, type ViteDevServer } from "vite";
import { api } from "../src/api.ts";
import {
  readPushMarker,
  repairPushSubscription,
  savePushMarker,
} from "../src/lib/pushRenewal.ts";

describe("sign-in requests", () => {
  const calls: { url: string; init: RequestInit }[] = [];
  const realFetch = globalThis.fetch;
  before(() => {
    globalThis.fetch = (async (url: string, init: RequestInit) => {
      calls.push({ url, init });
      return new Response('{"admin_auth_enabled":true,"authenticated":true}');
    }) as typeof fetch;
  });
  after(() => {
    globalThis.fetch = realFetch;
  });

  it("sends the checkbox and the CSRF header", async () => {
    await api.login("test-admin-token", true);
    await api.login("test-admin-token", false);
    await api.logoutEverywhere();
    assert.deepEqual(
      calls.slice(0, 2).map((c) => JSON.parse(String(c.init.body)).stay_signed_in),
      [true, false]
    );
    const last = calls[2];
    assert.equal(last.url, "/api/auth/logout-all");
    assert.equal(last.init.method, "POST");
    assert.equal(new Headers(last.init.headers).get("X-Requested-With"), "fetch");
  });
});

describe("sign-in page and Settings", () => {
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

  const render = async (name: string, props: object) => {
    const mod = await server.ssrLoadModule(`/src/components/${name}.tsx`);
    return renderToStaticMarkup(createElement(mod[name] as ComponentType, props));
  };

  it("offers to stay signed in, off by default", async () => {
    const html = await render("AdminLoginScreen", { onAuthenticated() {} });
    assert.match(html, /Stay signed in on this device/);
    const checkbox = html.match(/<input[^>]*type="checkbox"[^>]*>/)?.[0] ?? "";
    assert.ok(checkbox);
    assert.doesNotMatch(checkbox, /checked/);
  });

  it("offers to sign out everywhere only when sign-in is on", async () => {
    const props = { onSignedOut() {} };
    assert.match(
      await render("SignOutEverywhere", { ...props, adminAuthEnabled: true }),
      /Sign out everywhere/
    );
    assert.equal(
      await render("SignOutEverywhere", { ...props, adminAuthEnabled: false }),
      ""
    );
  });
});

/** Runs the real service worker and fires `pushsubscriptionchange`. */
async function changeSubscription(newSubscription: unknown, fetchImpl: () => Promise<unknown>) {
  const listeners: Record<string, (event: unknown) => void> = {};
  const notifications: { title: string; options: { data: { url: string } } }[] = [];
  let requests = 0;
  const context = vm.createContext({
    self: {
      addEventListener: (type: string, fn: (event: unknown) => void) => {
        listeners[type] = fn;
      },
      registration: {
        showNotification: async (title: string, options: { data: { url: string } }) => {
          notifications.push({ title, options });
        },
      },
    },
    fetch: () => {
      requests += 1;
      return fetchImpl();
    },
  });
  vm.runInContext(
    fs.readFileSync(new URL("../public/sw.js", import.meta.url), "utf8"),
    context
  );
  let done: Promise<unknown> = Promise.resolve();
  listeners.pushsubscriptionchange({
    newSubscription,
    waitUntil: (p: Promise<unknown>) => {
      done = p;
    },
  });
  await done;
  return { notifications, requests };
}

describe("pushsubscriptionchange in the service worker", () => {
  const renewed = {
    toJSON: () => ({
      endpoint: "https://push.example.com/new",
      keys: { p256dh: "key", auth: "secret" },
    }),
  };

  it("saves the new subscription quietly while signed in", async () => {
    const r = await changeSubscription(renewed, async () => ({ ok: true, status: 200 }));
    assert.equal(r.requests, 1);
    assert.equal(r.notifications.length, 0);
  });

  it("tells the user when the session has expired", async () => {
    const r = await changeSubscription(renewed, async () => ({ ok: false, status: 401 }));
    assert.equal(r.requests, 1);
    assert.equal(r.notifications.length, 1);
    assert.equal(r.notifications[0].options.data.url, "/");
  });

  it("tells the user when Watchdog is unreachable or there is no new subscription", async () => {
    const offline = await changeSubscription(renewed, async () => {
      throw new TypeError("Failed to fetch");
    });
    assert.equal(offline.notifications.length, 1);
    const dropped = await changeSubscription(null, async () => ({ ok: true }));
    assert.equal(dropped.requests, 0);
    assert.equal(dropped.notifications.length, 1);
  });
});

describe("repairPushSubscription", () => {
  const setup = (opts: { marker?: string; endpoint: string | null; registered?: string[]; allowed?: boolean }) => {
    const data = new Map<string, string>();
    const storage = {
      getItem: (k: string) => data.get(k) ?? null,
      setItem: (k: string, v: string) => void data.set(k, v),
      removeItem: (k: string) => void data.delete(k),
    };
    savePushMarker(opts.marker ?? null, storage);
    const labels: (string | undefined)[] = [];
    const run = () =>
      repairPushSubscription({
        allowed: opts.allowed ?? true,
        currentEndpoint: async () => opts.endpoint,
        hashEndpoint: async (e) => `#${e}`,
        registered: async () =>
          (opts.registered ?? []).map((e) => ({ endpoint_hash: `#${e}`, label: `label ${e}` })),
        register: async (label) => {
          labels.push(label);
          return opts.endpoint ?? "fresh";
        },
        storage,
      });
    return { run, labels, marker: () => readPushMarker(storage) };
  };

  it("registers a subscription renewed while signed out and keeps its name", async () => {
    const t = setup({ marker: "#old", endpoint: "new", registered: ["old"] });
    assert.equal(await t.run(), "renewed");
    assert.deepEqual(t.labels, ["label old"]);
    assert.equal(t.marker(), "#new");
  });

  it("subscribes again when the browser dropped the subscription", async () => {
    const t = setup({ marker: "#old", endpoint: null });
    assert.equal(await t.run(), "renewed");
    assert.equal(t.marker(), "#fresh");
  });

  it("remembers a subscription Watchdog already has", async () => {
    const t = setup({ endpoint: "a", registered: ["a"] });
    assert.equal(await t.run(), "current");
    assert.equal(t.marker(), "#a");
    assert.equal(t.labels.length, 0);
  });

  it("does not bring back a device that was removed on purpose", async () => {
    const t = setup({ marker: "#a", endpoint: "a" });
    assert.equal(await t.run(), "removed");
    assert.equal(t.labels.length, 0);
    assert.equal(t.marker(), null);
  });

  it("does nothing without permission or an earlier registration", async () => {
    for (const t of [
      setup({ marker: "#old", endpoint: "new", allowed: false }),
      setup({ endpoint: null }),
      setup({ endpoint: "new" }),
    ]) {
      assert.notEqual(await t.run(), "renewed");
      assert.equal(t.labels.length, 0);
    }
  });
});
