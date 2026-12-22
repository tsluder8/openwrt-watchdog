import type { TimerHandle, VisibilitySource } from "./pollLoop";

export type SseEventType = "alert" | "telemetry" | "leases";
export type SseConnectionState = "connecting" | "open" | "disconnected" | "paused";

export const SSE_EVENT_TYPES: readonly SseEventType[] = [
  "alert",
  "telemetry",
  "leases",
];

export interface EventSourceLike {
  readonly readyState: number;
  onopen: ((ev: unknown) => void) | null;
  onerror: ((ev: unknown) => void) | null;
  addEventListener(type: string, listener: (ev: { data?: string }) => void): void;
  removeEventListener(type: string, listener: (ev: { data?: string }) => void): void;
  close(): void;
}

export interface SseClientOptions {
  /** Stream endpoint path (defaults to `/api/stream`). */
  url?: string;
  /** Called (debounced & non-overlapping per slice) when a coarse event arrives. */
  onEvent: (eventType: SseEventType) => unknown | Promise<unknown>;
  /** Called whenever the SSE connection state changes. */
  onStateChange?: (state: SseConnectionState) => void;
  /** Called once when returning from hidden to foreground to catch up missed updates. */
  onForegroundResume?: () => unknown | Promise<unknown>;
  /** Optional error observer for slice refresh or foreground resume failures. */
  onError?: (err: unknown) => void;
  /** Per-slice debounce window in ms to coalesce bursts (default 250ms). */
  debounceMs?: number;
  /** Initial reconnect backoff delay in ms after error/disconnect (default 5000ms). */
  reconnectDelayMs?: number;
  /** Maximum reconnect backoff delay in ms (default 30000ms). */
  maxReconnectDelayMs?: number;
  /** Timeout in ms before a stuck connecting EventSource is treated as failed (default 10000ms). */
  connectTimeoutMs?: number;
  /** Document-like visibility source. Defaults to global `document` when available. */
  visibilitySource?: VisibilitySource | null;
  /** Custom EventSource factory (defaults to browser `globalThis.EventSource`). */
  createEventSource?: (url: string) => EventSourceLike;
  /** Custom timeout scheduler (defaults to `globalThis.setTimeout`). */
  setTimeoutFn?: (callback: () => void, delayMs: number) => TimerHandle;
  /** Custom timeout canceller (defaults to `globalThis.clearTimeout`). */
  clearTimeoutFn?: (handle: TimerHandle) => void;
}

export interface SseClientHandle {
  stop(): void;
  readonly state: SseConnectionState;
}

interface SliceState {
  timerId: TimerHandle | null;
  inFlight: boolean;
  pending: boolean;
}

function resolveDefaultVisibilitySource(): VisibilitySource | null {
  if (
    typeof document !== "undefined" &&
    typeof document.addEventListener === "function" &&
    typeof document.removeEventListener === "function"
  ) {
    return document;
  }
  return null;
}

function resolveDefaultEventSourceFactory():
  | ((url: string) => EventSourceLike)
  | null {
  if (typeof globalThis.EventSource === "function") {
    return (url: string) =>
      new globalThis.EventSource(url) as unknown as EventSourceLike;
  }
  return null;
}

/**
 * Visibility-aware, self-healing SSE client for coarse Watchdog invalidation events.
 *
 * - Subscribes to `/api/stream` via `EventSource` while visible and closes the
 *   connection immediately when `document.hidden` becomes `true`.
 * - Coalesces rapid bursts per event slice (`alert`, `telemetry`, `leases`) and
 *   guarantees slice refreshes never overlap (with one trailing catch-up if an
 *   event arrives while a refresh is in flight).
 * - Transitions cleanly to `"disconnected"` on error or stalled connect with
 *   bounded exponential backoff so callers can fall back to `startPollLoop`.
 */
export function startSseClient(options: SseClientOptions): SseClientHandle {
  const url = options.url ?? "/api/stream";
  const debounceMs = Math.max(0, options.debounceMs ?? 250);
  const reconnectDelayMs = Math.max(50, options.reconnectDelayMs ?? 5000);
  const maxReconnectDelayMs = Math.max(
    reconnectDelayMs,
    options.maxReconnectDelayMs ?? 30_000
  );
  const connectTimeoutMs = Math.max(0, options.connectTimeoutMs ?? 10_000);

  const visibilitySource =
    options.visibilitySource === undefined
      ? resolveDefaultVisibilitySource()
      : options.visibilitySource;
  const createEventSource =
    options.createEventSource ?? resolveDefaultEventSourceFactory();
  const setTimeoutFn =
    options.setTimeoutFn ??
    ((cb: () => void, ms: number) => globalThis.setTimeout(cb, ms));
  const clearTimeoutFn =
    options.clearTimeoutFn ??
    ((handle: TimerHandle) => globalThis.clearTimeout(handle));

  const isHidden = (): boolean => Boolean(visibilitySource?.hidden);

  let stopped = false;
  let paused = isHidden();
  let state: SseConnectionState = paused ? "paused" : "connecting";
  let hasNotifiedState = false;
  let source: EventSourceLike | null = null;
  let reconnectTimer: TimerHandle | null = null;
  let connectTimeoutTimer: TimerHandle | null = null;
  let currentReconnectDelay = reconnectDelayMs;

  const slices: Record<SseEventType, SliceState> = {
    alert: { timerId: null, inFlight: false, pending: false },
    telemetry: { timerId: null, inFlight: false, pending: false },
    leases: { timerId: null, inFlight: false, pending: false },
  };

  const reportError = (err: unknown) => {
    if (stopped || !options.onError) return;
    try {
      options.onError(err);
    } catch {
      // Never allow an error observer to break SSE recovery.
    }
  };

  const setState = (next: SseConnectionState, force = false) => {
    if (stopped) return;
    if (hasNotifiedState && !force && state === next) return;
    hasNotifiedState = true;
    state = next;
    options.onStateChange?.(next);
  };

  const clearReconnectTimer = () => {
    if (reconnectTimer !== null) {
      clearTimeoutFn(reconnectTimer);
      reconnectTimer = null;
    }
  };

  const clearConnectTimeout = () => {
    if (connectTimeoutTimer !== null) {
      clearTimeoutFn(connectTimeoutTimer);
      connectTimeoutTimer = null;
    }
  };

  const clearAllSliceTimers = () => {
    for (const type of SSE_EVENT_TYPES) {
      const slice = slices[type];
      if (slice.timerId !== null) {
        clearTimeoutFn(slice.timerId);
        slice.timerId = null;
      }
      slice.pending = false;
    }
  };

  const closeSource = () => {
    clearConnectTimeout();
    if (!source) return;
    const current = source;
    source = null;
    current.onopen = null;
    current.onerror = null;
    try {
      current.close();
    } catch {
      // Ignore close errors on already-closed streams.
    }
  };

  const runSlice = async (type: SseEventType): Promise<void> => {
    const slice = slices[type];
    if (stopped || isHidden() || slice.inFlight) return;
    slice.inFlight = true;
    slice.pending = false;
    try {
      await options.onEvent(type);
    } catch (err) {
      reportError(err);
    } finally {
      slice.inFlight = false;
      if (!stopped && !isHidden() && slice.pending) {
        slice.pending = false;
        scheduleSlice(type);
      }
    }
  };

  const scheduleSlice = (type: SseEventType) => {
    if (stopped || isHidden()) return;
    const slice = slices[type];
    if (slice.inFlight) {
      slice.pending = true;
      return;
    }
    if (slice.timerId !== null) {
      // Already scheduled within the debounce window — coalesce.
      return;
    }
    if (debounceMs <= 0) {
      void runSlice(type);
      return;
    }
    slice.timerId = setTimeoutFn(() => {
      slice.timerId = null;
      void runSlice(type);
    }, debounceMs);
  };

  const scheduleReconnect = () => {
    if (stopped || isHidden()) return;
    clearReconnectTimer();
    const delay = currentReconnectDelay;
    currentReconnectDelay = Math.min(
      maxReconnectDelayMs,
      currentReconnectDelay * 2
    );
    reconnectTimer = setTimeoutFn(() => {
      reconnectTimer = null;
      openStream();
    }, delay);
  };

  const openStream = () => {
    if (stopped || isHidden() || source !== null) return;
    clearReconnectTimer();
    clearConnectTimeout();

    if (!createEventSource) {
      setState("disconnected", true);
      return;
    }

    setState("connecting");
    let es: EventSourceLike;
    try {
      es = createEventSource(url);
    } catch {
      setState("disconnected", true);
      scheduleReconnect();
      return;
    }

    source = es;

    if (connectTimeoutMs > 0) {
      connectTimeoutTimer = setTimeoutFn(() => {
        connectTimeoutTimer = null;
        if (stopped || source !== es || state === "open") return;
        closeSource();
        setState("disconnected");
        scheduleReconnect();
      }, connectTimeoutMs);
    }

    es.onopen = () => {
      if (stopped || source !== es) return;
      clearConnectTimeout();
      currentReconnectDelay = reconnectDelayMs;
      setState("open");
    };

    es.onerror = () => {
      if (stopped || source !== es) return;
      closeSource();
      setState("disconnected");
      scheduleReconnect();
    };

    for (const type of SSE_EVENT_TYPES) {
      es.addEventListener(type, () => {
        if (stopped || source !== es) return;
        scheduleSlice(type);
      });
    }
  };

  const handleVisibilityChange = () => {
    if (stopped) return;
    if (isHidden()) {
      paused = true;
      closeSource();
      clearReconnectTimer();
      clearAllSliceTimers();
      setState("paused");
      return;
    }
    if (paused) {
      paused = false;
      currentReconnectDelay = reconnectDelayMs;
      openStream();
      if (options.onForegroundResume) {
        try {
          Promise.resolve(options.onForegroundResume()).catch(reportError);
        } catch (err) {
          reportError(err);
        }
      }
    }
  };

  if (visibilitySource) {
    visibilitySource.addEventListener("visibilitychange", handleVisibilityChange);
  }

  if (paused) {
    setState("paused", true);
  } else {
    openStream();
  }

  return {
    get state() {
      return state;
    },
    stop() {
      if (stopped) return;
      stopped = true;
      closeSource();
      clearReconnectTimer();
      clearAllSliceTimers();
      if (visibilitySource) {
        visibilitySource.removeEventListener(
          "visibilitychange",
          handleVisibilityChange
        );
      }
    },
  };
}
