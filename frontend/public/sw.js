/* OpenWrt Network Watchdog — Service Worker for Native Web Push (VAPID) */

self.addEventListener("install", () => {
  self.skipWaiting();
});

self.addEventListener("activate", (event) => {
  event.waitUntil(self.clients.claim());
});

self.addEventListener("push", (event) => {
  let payload = {
    title: "OpenWrt Watchdog Alert",
    body: "A new network alert was detected.",
    tag: "watchdog-alert",
    renotify: false,
    severity: "suspicious",
    rule_id: "",
    alert_id: null,
    hit_count: 1,
    url: "/?tab=alerts",
    timestamp: null,
  };

  if (event.data) {
    try {
      const parsed = event.data.json();
      if (parsed && typeof parsed === "object") {
        payload = { ...payload, ...parsed };
      }
    } catch {
      try {
        const text = event.data.text();
        if (text) {
          payload.body = text;
        }
      } catch {
        // Use fallback payload.
      }
    }
  }

  const options = {
    body: payload.body || "",
    icon: "/icons/watchdog-192.png",
    badge: "/icons/watchdog-maskable-192.png",
    tag: payload.tag || "watchdog-alert",
    renotify: Boolean(payload.renotify),
    requireInteraction: payload.severity === "suspicious",
    data: {
      url: payload.url || "/?tab=alerts",
      alert_id: payload.alert_id ?? null,
      rule_id: payload.rule_id || "",
      severity: payload.severity || "suspicious",
      tag: payload.tag || "watchdog-alert",
    },
  };

  if (payload.timestamp) {
    const parsedTs = Date.parse(payload.timestamp);
    if (Number.isFinite(parsedTs)) {
      options.timestamp = parsedTs;
    }
  }

  event.waitUntil(
    self.registration.showNotification(
      payload.title || "OpenWrt Watchdog Alert",
      options
    )
  );
});

self.addEventListener("notificationclick", (event) => {
  event.notification.close();
  const data = (event.notification && event.notification.data) || {};
  const targetUrl =
    typeof data.url === "string" && data.url.startsWith("/")
      ? data.url
      : "/?tab=alerts";

  event.waitUntil(
    self.clients
      .matchAll({ type: "window", includeUncontrolled: true })
      .then((windowClients) => {
        for (const client of windowClients) {
          try {
            if (new URL(client.url).origin === self.location.origin) {
              client.postMessage({
                type: "watchdog:notification-click",
                data,
              });
              if ("focus" in client) {
                return client.focus();
              }
            }
          } catch {
            // Ignore malformed client URLs.
          }
        }
        if (self.clients.openWindow) {
          return self.clients.openWindow(targetUrl);
        }
        return undefined;
      })
  );
});

// The browser replaced or dropped this device's push subscription. If Watchdog
// cannot be told, for example because the session expired, say so: alerts stop
// until the dashboard is opened again, which repairs the subscription.
async function saveRenewedSubscription(newSub) {
  const json = newSub && typeof newSub.toJSON === "function" ? newSub.toJSON() : null;
  if (json && json.endpoint && json.keys && json.keys.p256dh && json.keys.auth) {
    try {
      const res = await fetch("/api/push/subscribe", {
        method: "POST",
        credentials: "same-origin",
        headers: {
          "Content-Type": "application/json",
          "X-Requested-With": "fetch",
        },
        body: JSON.stringify({
          endpoint: json.endpoint,
          keys: {
            p256dh: json.keys.p256dh,
            auth: json.keys.auth,
          },
        }),
      });
      if (res.ok) return;
    } catch {
      // Unreachable: handled like a refused request.
    }
  }
  await self.registration.showNotification("Watchdog alerts are paused", {
    body: "Open Watchdog and sign in to turn notifications back on.",
    icon: "/icons/watchdog-192.png",
    badge: "/icons/watchdog-maskable-192.png",
    tag: "watchdog-push-renewal",
    data: { url: "/" },
  });
}

self.addEventListener("pushsubscriptionchange", (event) => {
  event.waitUntil(
    saveRenewedSubscription(event.newSubscription).catch(() => undefined)
  );
});
