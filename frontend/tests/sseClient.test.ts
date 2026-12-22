import assert from "node:assert/strict";
import { describe, it } from "node:test";
import type { TimerHandle, VisibilitySource } from "../src/lib/pollLoop.ts";
import {
  startSseClient,
  type EventSourceLike,
  type SseConnectionState,
  type SseEventType,
} from "../src/lib/sseClient.ts";

interface ScheduledTask {
  id: number;
  runAt: number;
  delayMs: number;
  callback: () => void;
}

function createFakeClock() {
  let now = 0;
  let nextId = 1;
  const tasks = new Map<number, ScheduledTask>();

  const setTimeoutFn = (callback: () => void, delayMs: number): TimerHandle => {
    const id = nextId++;
    tasks.set(id, { id, runAt: now + delayMs, delayMs, callback });
    return id as unknown as TimerHandle;
  };

  const clearTimeoutFn = (handle: TimerHandle): void => {
    tasks.delete(handle as unknown as number);
  };

  const flushMicrotasks = async (turns = 6): Promise<void> => {
    for (let i = 0; i < turns; i++) {
      await Promise.resolve();
    }
  };

  const advanceBy = async (ms: number): Promise<void> => {
    const target = now + ms;
    while (true) {
      let earliest: ScheduledTask | null = null;
      for (const task of tasks.values()) {
        if (task.runAt <= target && (!earliest || task.runAt < earliest.runAt)) {
          earliest = task;
        }
      }
      if (!earliest) break;
      tasks.delete(earliest.id);
      now = earliest.runAt;
      earliest.callback();
      await flushMicrotasks();
    }
    now = target;
    await flushMicrotasks();
  };

  return {
    get now() {
      return now;
    },
    get pendingCount() {
      return tasks.size;
    },
    setTimeoutFn,
    clearTimeoutFn,
    advanceBy,
    flushMicrotasks,
  };
}

function createFakeVisibilitySource(initialHidden = false): VisibilitySource & {
  setHidden(next: boolean): void;
  readonly listenerCount: number;
} {
  let hidden = initialHidden;
  const listeners = new Set<() => void>();

  return {
    get hidden() {
      return hidden;
    },
    get listenerCount() {
      return listeners.size;
    },
    addEventListener(_type, listener) {
      listeners.add(listener);
    },
    removeEventListener(_type, listener) {
      listeners.delete(listener);
    },
    setHidden(next: boolean) {
      hidden = next;
      for (const listener of Array.from(listeners)) {
        listener();
      }
    },
  };
}

class FakeEventSource implements EventSourceLike {
  readonly url: string;
  readyState = 0;
  closed = false;
  onopen: ((ev: unknown) => void) | null = null;
  onerror: ((ev: unknown) => void) | null = null;
  private listeners = new Map<string, Set<(ev: { data?: string }) => void>>();

  constructor(url: string) {
    this.url = url;
  }

  addEventListener(type: string, listener: (ev: { data?: string }) => void): void {
    let set = this.listeners.get(type);
    if (!set) {
      set = new Set();
      this.listeners.set(type, set);
    }
    set.add(listener);
  }

  removeEventListener(type: string, listener: (ev: { data?: string }) => void): void {
    this.listeners.get(type)?.delete(listener);
  }

  close(): void {
    this.readyState = 2;
    this.closed = true;
  }

  emitOpen(): void {
    this.readyState = 1;
    this.onopen?.({});
  }

  emitError(): void {
    this.onerror?.({});
  }

  emitEvent(type: string, data = "{}"): void {
    for (const listener of Array.from(this.listeners.get(type) ?? [])) {
      listener({ data });
    }
  }
}

function createDeferred<T = void>() {
  let resolve!: (value: T | PromiseLike<T>) => void;
  let reject!: (reason?: unknown) => void;
  const promise = new Promise<T>((res, rej) => {
    resolve = res;
    reject = rej;
  });
  return { promise, resolve, reject };
}

describe("startSseClient", () => {
  it("connects when visible, coalesces bursts per slice, and keeps slices independent", async () => {
    const clock = createFakeClock();
    const doc = createFakeVisibilitySource(false);
    const sources: FakeEventSource[] = [];
    const states: SseConnectionState[] = [];
    const events: SseEventType[] = [];

    const client = startSseClient({
      url: "/api/stream",
      debounceMs: 200,
      visibilitySource: doc,
      createEventSource: (url) => {
        const es = new FakeEventSource(url);
        sources.push(es);
        return es;
      },
      setTimeoutFn: clock.setTimeoutFn,
      clearTimeoutFn: clock.clearTimeoutFn,
      onStateChange: (s) => states.push(s),
      onEvent: (type) => {
        events.push(type);
      },
    });

    assert.equal(sources.length, 1);
    assert.equal(sources[0].url, "/api/stream");
    assert.deepEqual(states, ["connecting"]);

    sources[0].emitOpen();
    assert.equal(client.state, "open");
    assert.deepEqual(states, ["connecting", "open"]);

    // Burst of alert events + a single telemetry event
    sources[0].emitEvent("alert");
    sources[0].emitEvent("alert");
    sources[0].emitEvent("alert");
    sources[0].emitEvent("telemetry");

    await clock.advanceBy(199);
    assert.deepEqual(events, []);

    await clock.advanceBy(1);
    assert.deepEqual(events, ["alert", "telemetry"]);

    client.stop();
    assert.equal(sources[0].closed, true);
  });

  it("prevents overlapping refreshes per slice and runs one trailing catch-up", async () => {
    const clock = createFakeClock();
    const doc = createFakeVisibilitySource(false);
    const sources: FakeEventSource[] = [];
    const alertDeferreds: Array<ReturnType<typeof createDeferred>> = [];
    const started: SseEventType[] = [];

    const client = startSseClient({
      debounceMs: 100,
      visibilitySource: doc,
      createEventSource: (url) => {
        const es = new FakeEventSource(url);
        sources.push(es);
        return es;
      },
      setTimeoutFn: clock.setTimeoutFn,
      clearTimeoutFn: clock.clearTimeoutFn,
      onEvent: (type) => {
        started.push(type);
        if (type === "alert") {
          const d = createDeferred();
          alertDeferreds.push(d);
          return d.promise;
        }
        return Promise.resolve();
      },
    });

    sources[0].emitOpen();
    sources[0].emitEvent("alert");
    await clock.advanceBy(100);
    assert.deepEqual(started, ["alert"]);
    assert.equal(alertDeferreds.length, 1);

    // While first alert refresh is in flight, multiple alerts + a leases event arrive.
    sources[0].emitEvent("alert");
    sources[0].emitEvent("alert");
    sources[0].emitEvent("leases");

    await clock.advanceBy(100);
    // Leases runs immediately without waiting for alert; alert does NOT overlap.
    assert.deepEqual(started, ["alert", "leases"]);
    assert.equal(alertDeferreds.length, 1);

    // Resolving first alert refresh schedules exactly one trailing alert refresh.
    alertDeferreds[0].resolve();
    await clock.flushMicrotasks();
    await clock.advanceBy(100);
    assert.deepEqual(started, ["alert", "leases", "alert"]);
    assert.equal(alertDeferreds.length, 2);

    alertDeferreds[1].resolve();
    await clock.flushMicrotasks();
    await clock.advanceBy(1000);
    assert.equal(alertDeferreds.length, 2);

    client.stop();
  });

  it("pauses and closes EventSource when hidden, then reconnects and catches up on foreground return", async () => {
    const clock = createFakeClock();
    const doc = createFakeVisibilitySource(true);
    const sources: FakeEventSource[] = [];
    const states: SseConnectionState[] = [];
    let foregroundCalls = 0;

    const client = startSseClient({
      visibilitySource: doc,
      createEventSource: (url) => {
        const es = new FakeEventSource(url);
        sources.push(es);
        return es;
      },
      setTimeoutFn: clock.setTimeoutFn,
      clearTimeoutFn: clock.clearTimeoutFn,
      onStateChange: (s) => states.push(s),
      onEvent: () => {},
      onForegroundResume: () => {
        foregroundCalls += 1;
      },
    });

    // Initially hidden -> no EventSource opened
    assert.equal(sources.length, 0);
    assert.deepEqual(states, ["paused"]);

    // Return to foreground -> opens stream + runs catch-up once
    doc.setHidden(false);
    await clock.flushMicrotasks();
    assert.equal(sources.length, 1);
    assert.equal(foregroundCalls, 1);
    assert.deepEqual(states, ["paused", "connecting"]);

    sources[0].emitOpen();
    assert.deepEqual(states, ["paused", "connecting", "open"]);

    // Hide again -> closes EventSource immediately and enters paused
    doc.setHidden(true);
    assert.equal(sources[0].closed, true);
    assert.equal(client.state, "paused");

    // Return to foreground again -> opens a fresh EventSource + catches up
    doc.setHidden(false);
    await clock.flushMicrotasks();
    assert.equal(sources.length, 2);
    assert.equal(foregroundCalls, 2);

    client.stop();
    assert.equal(sources[1].closed, true);
    assert.equal(doc.listenerCount, 0);
  });

  it("transitions to disconnected on error or connect timeout with exponential backoff", async () => {
    const clock = createFakeClock();
    const doc = createFakeVisibilitySource(false);
    const sources: FakeEventSource[] = [];
    const states: SseConnectionState[] = [];

    const client = startSseClient({
      reconnectDelayMs: 1000,
      maxReconnectDelayMs: 4000,
      connectTimeoutMs: 500,
      visibilitySource: doc,
      createEventSource: (url) => {
        const es = new FakeEventSource(url);
        sources.push(es);
        return es;
      },
      setTimeoutFn: clock.setTimeoutFn,
      clearTimeoutFn: clock.clearTimeoutFn,
      onStateChange: (s) => states.push(s),
      onEvent: () => {},
    });

    // 1st attempt stalls past connectTimeoutMs -> disconnected, retry in 1000ms
    await clock.advanceBy(500);
    assert.equal(sources[0].closed, true);
    assert.equal(client.state, "disconnected");

    await clock.advanceBy(999);
    assert.equal(sources.length, 1);
    await clock.advanceBy(1);
    assert.equal(sources.length, 2);

    // 2nd attempt errors immediately -> disconnected, retry in 2000ms
    sources[1].emitError();
    assert.equal(sources[1].closed, true);
    assert.equal(client.state, "disconnected");

    await clock.advanceBy(1999);
    assert.equal(sources.length, 2);
    await clock.advanceBy(1);
    assert.equal(sources.length, 3);

    // 3rd attempt opens -> backoff resets to 1000ms
    sources[2].emitOpen();
    assert.equal(client.state, "open");

    // Subsequent disconnect uses reset 1000ms backoff
    sources[2].emitError();
    assert.equal(client.state, "disconnected");
    await clock.advanceBy(1000);
    assert.equal(sources.length, 4);

    assert.equal(states[states.length - 1], "connecting");
    client.stop();
  });

  it("reports disconnected cleanly when EventSource is unavailable", () => {
    const doc = createFakeVisibilitySource(false);
    const states: SseConnectionState[] = [];

    // Node test environment without custom createEventSource or global EventSource
    const originalEs = globalThis.EventSource;
    // @ts-expect-error testing missing browser global
    delete globalThis.EventSource;
    try {
      const client = startSseClient({
        visibilitySource: doc,
        onStateChange: (s) => states.push(s),
        onEvent: () => {},
      });
      assert.equal(client.state, "disconnected");
      assert.deepEqual(states, ["disconnected"]);
      client.stop();
    } finally {
      if (originalEs !== undefined) {
        globalThis.EventSource = originalEs;
      }
    }
  });
});
