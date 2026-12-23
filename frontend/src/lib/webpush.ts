import { api } from "../api";
import { repairPushSubscription } from "./pushRenewal";

export interface WebPushEnvironment {
  supported: boolean;
  isSecureContext: boolean;
  hasServiceWorker: boolean;
  hasPushManager: boolean;
  hasNotification: boolean;
  isIosNonStandalone: boolean;
  permission: NotificationPermission | "unsupported";
  reason: string | null;
}

export function detectWebPushEnvironment(): WebPushEnvironment {
  if (typeof window === "undefined" || typeof navigator === "undefined") {
    return {
      supported: false,
      isSecureContext: false,
      hasServiceWorker: false,
      hasPushManager: false,
      hasNotification: false,
      isIosNonStandalone: false,
      permission: "unsupported",
      reason: "Browser APIs unavailable.",
    };
  }

  const isSecureContext = Boolean(window.isSecureContext);
  const hasServiceWorker = "serviceWorker" in navigator;
  const hasPushManager = "PushManager" in window;
  const hasNotification = "Notification" in window;
  const permission: NotificationPermission | "unsupported" = hasNotification
    ? Notification.permission
    : "unsupported";

  const ua = navigator.userAgent || "";
  const isIos =
    /iPad|iPhone|iPod/i.test(ua) ||
    (navigator.platform === "MacIntel" && navigator.maxTouchPoints > 1);
  const navStandalone = (navigator as Navigator & { standalone?: boolean }).standalone === true;
  const displayStandalone =
    typeof window.matchMedia === "function" &&
    window.matchMedia("(display-mode: standalone)").matches;
  const isIosNonStandalone = isIos && !navStandalone && !displayStandalone;

  if (!isSecureContext) {
    return {
      supported: false,
      isSecureContext,
      hasServiceWorker,
      hasPushManager,
      hasNotification,
      isIosNonStandalone,
      permission,
      reason:
        "Web Push requires a secure HTTPS context (e.g., Tailscale Serve https://<node>.<tailnet>.ts.net) or localhost.",
    };
  }

  if (isIosNonStandalone && (!hasPushManager || !hasNotification)) {
    return {
      supported: false,
      isSecureContext,
      hasServiceWorker,
      hasPushManager,
      hasNotification,
      isIosNonStandalone,
      permission,
      reason:
        "On iOS/iPadOS, tap Share → Add to Home Screen and open Watchdog from the Home Screen icon to enable Web Push.",
    };
  }

  if (!hasServiceWorker || !hasPushManager || !hasNotification) {
    return {
      supported: false,
      isSecureContext,
      hasServiceWorker,
      hasPushManager,
      hasNotification,
      isIosNonStandalone,
      permission,
      reason:
        "This browser does not support Service Worker PushManager notifications.",
    };
  }

  return {
    supported: true,
    isSecureContext,
    hasServiceWorker,
    hasPushManager,
    hasNotification,
    isIosNonStandalone,
    permission,
    reason: null,
  };
}

export function urlBase64ToUint8Array(base64String: string): Uint8Array<ArrayBuffer> {
  const padding = "=".repeat((4 - (base64String.length % 4)) % 4);
  const base64 = (base64String + padding).replace(/-/g, "+").replace(/_/g, "/");
  const rawData = window.atob(base64);
  const buffer = new ArrayBuffer(rawData.length);
  const outputArray = new Uint8Array(buffer);
  for (let i = 0; i < rawData.length; i += 1) {
    outputArray[i] = rawData.charCodeAt(i);
  }
  return outputArray;
}

export async function sha256HexPrefix(value: string, length = 16): Promise<string> {
  if (typeof crypto === "undefined" || !crypto.subtle) {
    return "";
  }
  const data = new TextEncoder().encode(value);
  const digest = await crypto.subtle.digest("SHA-256", data);
  const bytes = new Uint8Array(digest);
  let hex = "";
  for (let i = 0; i < bytes.length; i += 1) {
    hex += bytes[i].toString(16).padStart(2, "0");
  }
  return hex.slice(0, length);
}

export function defaultDeviceLabel(): string {
  if (typeof navigator === "undefined") return "PWA Device";
  const ua = (navigator.userAgent || "").toLowerCase();
  let device = "Browser";
  if (ua.includes("iphone")) device = "iPhone";
  else if (ua.includes("ipad")) device = "iPad";
  else if (ua.includes("android")) device = "Android";
  else if (ua.includes("macintosh") || ua.includes("mac os x")) device = "macOS";
  else if (ua.includes("windows")) device = "Windows";
  else if (ua.includes("linux")) device = "Linux";

  let browser = "PWA";
  if (ua.includes("firefox") || ua.includes("fxios")) browser = "Firefox";
  else if (ua.includes("edg/") || ua.includes("edga/") || ua.includes("edgios/")) {
    browser = "Edge";
  } else if (ua.includes("chrome") || ua.includes("crios")) browser = "Chrome";
  else if (ua.includes("safari")) browser = "Safari";

  return `${device} ${browser}`;
}

export async function registerPushServiceWorker(): Promise<ServiceWorkerRegistration> {
  if (!("serviceWorker" in navigator)) {
    throw new Error("Service Workers are not supported in this browser.");
  }
  const existing = await navigator.serviceWorker.getRegistration("/");
  if (!existing) {
    await navigator.serviceWorker.register("/sw.js", { scope: "/" });
  }
  return navigator.serviceWorker.ready;
}

export async function getCurrentPushSubscription(): Promise<PushSubscription | null> {
  const env = detectWebPushEnvironment();
  if (!env.supported) return null;
  const reg = await navigator.serviceWorker.getRegistration("/");
  if (!reg || !reg.pushManager) return null;
  return reg.pushManager.getSubscription();
}

export async function subscribeBrowserPush(
  vapidPublicKey: string
): Promise<{ endpoint: string; keys: { p256dh: string; auth: string } }> {
  const env = detectWebPushEnvironment();
  if (!env.supported) {
    throw new Error(env.reason || "Web Push is not supported in this browser.");
  }

  let permission = Notification.permission;
  if (permission === "default") {
    permission = await Notification.requestPermission();
  }
  if (permission !== "granted") {
    throw new Error(
      "Notification permission was denied. Enable notifications in your browser or OS settings."
    );
  }

  const reg = await registerPushServiceWorker();
  let sub = await reg.pushManager.getSubscription();
  if (!sub) {
    sub = await reg.pushManager.subscribe({
      userVisibleOnly: true,
      applicationServerKey: urlBase64ToUint8Array(vapidPublicKey),
    });
  }

  const json = sub.toJSON();
  const endpoint = json.endpoint || sub.endpoint;
  const p256dh = json.keys?.p256dh;
  const auth = json.keys?.auth;
  if (!endpoint || !p256dh || !auth) {
    throw new Error("Browser returned an incomplete push subscription.");
  }
  return {
    endpoint,
    keys: { p256dh, auth },
  };
}

/** Re-register this browser if its subscription changed in the background. */
export async function repairBrowserPush(): Promise<void> {
  const env = detectWebPushEnvironment();
  let publicKey = "";
  await repairPushSubscription({
    allowed: env.supported && env.permission === "granted",
    currentEndpoint: async () =>
      (await getCurrentPushSubscription())?.endpoint ?? null,
    hashEndpoint: (endpoint) => sha256HexPrefix(endpoint),
    registered: async () => {
      const status = await api.getPushStatus();
      publicKey = status.public_key;
      return status.subscriptions;
    },
    register: async (label) => {
      const sub = await subscribeBrowserPush(publicKey);
      await api.subscribePush({
        ...sub,
        label: label || defaultDeviceLabel(),
      });
      return sub.endpoint;
    },
  });
}

export async function unsubscribeBrowserPush(): Promise<string | null> {
  const sub = await getCurrentPushSubscription();
  if (!sub) return null;
  const endpoint = sub.endpoint;
  await sub.unsubscribe();
  return endpoint;
}
