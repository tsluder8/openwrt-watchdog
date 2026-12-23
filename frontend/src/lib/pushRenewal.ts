/**
 * Repairs this browser's notification subscription after a silent change.
 *
 * Browsers can replace or drop a push subscription in the background. The service
 * worker reports a replacement right away, but that fails when its session has
 * expired or Watchdog is unreachable. So each time the signed-in dashboard opens,
 * compare the browser's subscription with the last one Watchdog accepted.
 */

const STORAGE_KEY = "watchdog.push.registered";

type MarkerStorage = Pick<Storage, "getItem" | "setItem" | "removeItem">;

function browserStorage(): MarkerStorage | null {
  try {
    return globalThis.localStorage ?? null;
  } catch {
    return null; // Blocked site data.
  }
}

/** Hash of the last subscription endpoint Watchdog accepted from this browser. */
export function readPushMarker(storage = browserStorage()): string | null {
  try {
    return storage?.getItem(STORAGE_KEY) || null;
  } catch {
    return null;
  }
}

/** Pass null when notifications are turned off here on purpose. */
export function savePushMarker(hash: string | null, storage = browserStorage()): void {
  try {
    if (hash) storage?.setItem(STORAGE_KEY, hash);
    else storage?.removeItem(STORAGE_KEY);
  } catch {
    // Without storage, Settings still offers "Re-sync Push Subscription".
  }
}

export interface PushRenewalDeps {
  /** False unless notifications are supported and already allowed. */
  allowed: boolean;
  currentEndpoint: () => Promise<string | null>;
  hashEndpoint: (endpoint: string) => Promise<string>;
  /** Subscriptions Watchdog has now. */
  registered: () => Promise<{ endpoint_hash: string; label: string }[]>;
  /** Subscribe this browser if needed, register it, and return its endpoint. */
  register: (label: string | undefined) => Promise<string>;
  storage?: MarkerStorage | null;
}

export type PushRenewalResult = "skipped" | "current" | "removed" | "renewed";

export async function repairPushSubscription(
  deps: PushRenewalDeps
): Promise<PushRenewalResult> {
  if (!deps.allowed) return "skipped";
  const storage = deps.storage === undefined ? browserStorage() : deps.storage;
  const marker = readPushMarker(storage);
  const endpoint = await deps.currentEndpoint();
  if (!endpoint && !marker) return "skipped";

  const hash = endpoint ? await deps.hashEndpoint(endpoint) : null;
  const registered = await deps.registered();
  if (hash && registered.some((s) => s.endpoint_hash === hash)) {
    savePushMarker(hash, storage);
    return "current";
  }
  // Never registered from here, or the same subscription was removed from
  // Watchdog: someone chose that, so do not add it back.
  if (!marker || marker === hash) {
    savePushMarker(null, storage);
    return "removed";
  }

  const label = registered.find((s) => s.endpoint_hash === marker)?.label;
  const renewed = await deps.register(label);
  savePushMarker(await deps.hashEndpoint(renewed), storage);
  return "renewed";
}
