import assert from "node:assert/strict";
import { describe, it } from "node:test";
import {
  startPollLoop,
  type TimerHandle,
  type VisibilitySource,
} from "../src/lib/pollLoop.ts";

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
    get pendingDelays() {
      return Array.from(tasks.values()).map((t) => t.delayMs);
    },
    setTimeoutFn,
    clearTimeoutFn,
    advanceBy,
    flushMicrotasks,
  };
}

function createFakeVisibilitySource(initialHidden = false): VisibilitySource & {
  setHidden(next: boolean): void;
  dispatch(): void;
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
    dispatch() {
      for (const listener of Array.from(listeners)) {
        listener();
      }
    },
  };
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

describe("startPollLoop", () => {
  it("waits intervalMs before first tick and strictly avoids overlapping slow requests", async () => {
    const clock = createFakeClock();
    const doc = createFakeVisibilitySource(false);
    const deferreds: Array<ReturnType<typeof createDeferred>> = [];
    const startedAt: number[] = [];

    const loop = startPollLoop(
      () => {
        startedAt.push(clock.now);
        const d = createDeferred();
        deferreds.push(d);
        return d.promise;
      },
      1000,
      {
        visibilitySource: doc,
        setTimeoutFn: clock.setTimeoutFn,
        clearTimeoutFn: clock.clearTimeoutFn,
      }
    );

    assert.equal(startedAt.length, 0);
    assert.equal(clock.pendingCount, 1);

    await clock.advanceBy(999);
    assert.equal(startedAt.length, 0);

    await clock.advanceBy(1);
    assert.deepEqual(startedAt, [1000]);
    assert.equal(clock.pendingCount, 0);

    // Simulate a slow request lasting 3.5x the poll interval; no overlapping calls occur.
    await clock.advanceBy(3500);
    assert.deepEqual(startedAt, [1000]);
    assert.equal(clock.pendingCount, 0);

    // Complete first request at t=4500 -> next poll scheduled for t=5500.
    deferreds[0].resolve();
    await clock.flushMicrotasks();
    assert.equal(clock.pendingCount, 1);

    await clock.advanceBy(999);
    assert.deepEqual(startedAt, [1000]);

    await clock.advanceBy(1);
    assert.deepEqual(startedAt, [1000, 5500]);

    loop.stop();
    deferreds[1].resolve();
    await clock.flushMicrotasks();
    assert.equal(clock.pendingCount, 0);
  });

  it("reschedules cleanly after both rejected promises and synchronous throws", async () => {
    const clock = createFakeClock();
    const doc = createFakeVisibilitySource(false);
    const errors: unknown[] = [];
    let calls = 0;

    const loop = startPollLoop(
      () => {
        calls += 1;
        if (calls === 1) {
          return Promise.reject(new Error("async boom"));
        }
        if (calls === 2) {
          throw new Error("sync boom");
        }
        return Promise.resolve();
      },
      500,
      {
        visibilitySource: doc,
        setTimeoutFn: clock.setTimeoutFn,
        clearTimeoutFn: clock.clearTimeoutFn,
        onError: (err) => errors.push(err),
      }
    );

    await clock.advanceBy(500);
    assert.equal(calls, 1);
    assert.equal(errors.length, 1);
    assert.match(String(errors[0]), /async boom/);
    assert.equal(clock.pendingCount, 1);

    await clock.advanceBy(500);
    assert.equal(calls, 2);
    assert.equal(errors.length, 2);
    assert.match(String(errors[1]), /sync boom/);
    assert.equal(clock.pendingCount, 1);

    await clock.advanceBy(500);
    assert.equal(calls, 3);
    assert.equal(errors.length, 2);
    assert.equal(clock.pendingCount, 1);

    loop.stop();
  });

  it("pauses when hidden, cancels pending timer, and runs a catch-up refresh when visible again", async () => {
    const clock = createFakeClock();
    const doc = createFakeVisibilitySource(false);
    const startedAt: number[] = [];

    const loop = startPollLoop(
      async () => {
        startedAt.push(clock.now);
      },
      1000,
      {
        visibilitySource: doc,
        setTimeoutFn: clock.setTimeoutFn,
        clearTimeoutFn: clock.clearTimeoutFn,
      }
    );

    assert.equal(clock.pendingCount, 1);

    // Hide before the first timer fires.
    await clock.advanceBy(400);
    doc.setHidden(true);
    assert.equal(clock.pendingCount, 0);

    // Long period in background triggers zero polls.
    await clock.advanceBy(60_000);
    assert.deepEqual(startedAt, []);
    assert.equal(clock.pendingCount, 0);

    // Return to foreground triggers immediate catch-up refresh and resumes schedule.
    doc.setHidden(false);
    await clock.flushMicrotasks();
    assert.deepEqual(startedAt, [60_400]);
    assert.equal(clock.pendingCount, 1);

    // Spurious visibilitychange while already visible does not double-refresh.
    doc.dispatch();
    await clock.flushMicrotasks();
    assert.deepEqual(startedAt, [60_400]);

    // Next scheduled tick happens intervalMs after catch-up completed.
    await clock.advanceBy(1000);
    assert.deepEqual(startedAt, [60_400, 61_400]);

    loop.stop();
  });

  it("does not schedule while initially hidden and catches up on first foreground transition", async () => {
    const clock = createFakeClock();
    const doc = createFakeVisibilitySource(true);
    let calls = 0;

    const loop = startPollLoop(
      async () => {
        calls += 1;
      },
      1000,
      {
        visibilitySource: doc,
        setTimeoutFn: clock.setTimeoutFn,
        clearTimeoutFn: clock.clearTimeoutFn,
      }
    );

    assert.equal(clock.pendingCount, 0);
    await clock.advanceBy(10_000);
    assert.equal(calls, 0);

    doc.setHidden(false);
    await clock.flushMicrotasks();
    assert.equal(calls, 1);
    assert.equal(clock.pendingCount, 1);

    await clock.advanceBy(1000);
    assert.equal(calls, 2);

    loop.stop();
  });

  it("handles hide/show transitions during an in-flight poll without overlapping", async () => {
    const clock = createFakeClock();
    const doc = createFakeVisibilitySource(false);
    const deferreds: Array<ReturnType<typeof createDeferred>> = [];

    const loop = startPollLoop(
      () => {
        const d = createDeferred();
        deferreds.push(d);
        return d.promise;
      },
      1000,
      {
        visibilitySource: doc,
        setTimeoutFn: clock.setTimeoutFn,
        clearTimeoutFn: clock.clearTimeoutFn,
      }
    );

    // Start poll #1.
    await clock.advanceBy(1000);
    assert.equal(deferreds.length, 1);

    // Hide and return to foreground while poll #1 is still in flight -> no duplicate call.
    doc.setHidden(true);
    await clock.advanceBy(200);
    doc.setHidden(false);
    await clock.flushMicrotasks();
    assert.equal(deferreds.length, 1);
    assert.equal(clock.pendingCount, 0);

    // Poll #1 finishes while visible -> resumes normal schedule.
    deferreds[0].resolve();
    await clock.flushMicrotasks();
    assert.equal(clock.pendingCount, 1);

    // Start poll #2, then hide before it finishes.
    await clock.advanceBy(1000);
    assert.equal(deferreds.length, 2);
    doc.setHidden(true);

    // Poll #2 finishes while hidden -> must NOT schedule next timer.
    deferreds[1].resolve();
    await clock.flushMicrotasks();
    assert.equal(clock.pendingCount, 0);
    await clock.advanceBy(5000);
    assert.equal(deferreds.length, 2);

    // Returning to foreground triggers catch-up poll #3.
    doc.setHidden(false);
    await clock.flushMicrotasks();
    assert.equal(deferreds.length, 3);

    loop.stop();
    deferreds[2].resolve();
    await clock.flushMicrotasks();
    assert.equal(clock.pendingCount, 0);
  });

  it("stop() cancels timers, removes listeners, and prevents in-flight completion from rescheduling", async () => {
    const clock = createFakeClock();
    const doc = createFakeVisibilitySource(false);
    const deferred = createDeferred();
    let calls = 0;

    const loop = startPollLoop(
      () => {
        calls += 1;
        return deferred.promise;
      },
      1000,
      {
        visibilitySource: doc,
        setTimeoutFn: clock.setTimeoutFn,
        clearTimeoutFn: clock.clearTimeoutFn,
      }
    );

    assert.equal(doc.listenerCount, 1);

    // Kick off in-flight poll.
    await clock.advanceBy(1000);
    assert.equal(calls, 1);

    // Stop while in flight.
    loop.stop();
    loop.stop(); // idempotent
    assert.equal(doc.listenerCount, 0);
    assert.equal(clock.pendingCount, 0);

    // In-flight completion must not reschedule.
    deferred.resolve();
    await clock.flushMicrotasks();
    assert.equal(clock.pendingCount, 0);

    // Subsequent visibility changes and time advances do nothing.
    doc.setHidden(true);
    doc.setHidden(false);
    await clock.advanceBy(10_000);
    assert.equal(calls, 1);

    // Also verify in-flight rejection after stop() does not reschedule or fire onError.
    const rejectedDeferred = createDeferred();
    const lateErrors: unknown[] = [];
    const loop2 = startPollLoop(() => rejectedDeferred.promise, 500, {
      visibilitySource: doc,
      setTimeoutFn: clock.setTimeoutFn,
      clearTimeoutFn: clock.clearTimeoutFn,
      onError: (err) => lateErrors.push(err),
    });
    await clock.advanceBy(500);
    loop2.stop();
    rejectedDeferred.reject(new Error("late failure"));
    await clock.flushMicrotasks();
    assert.equal(clock.pendingCount, 0);
    assert.equal(lateErrors.length, 0);
  });

  it("stop() called synchronously inside fn() prevents rescheduling", async () => {
    const clock = createFakeClock();
    const doc = createFakeVisibilitySource(false);
    let calls = 0;
    let loop: ReturnType<typeof startPollLoop> | null = null;

    loop = startPollLoop(
      () => {
        calls += 1;
        loop?.stop();
      },
      500,
      {
        visibilitySource: doc,
        setTimeoutFn: clock.setTimeoutFn,
        clearTimeoutFn: clock.clearTimeoutFn,
      }
    );

    await clock.advanceBy(500);
    assert.equal(calls, 1);
    assert.equal(clock.pendingCount, 0);
    assert.equal(doc.listenerCount, 0);

    await clock.advanceBy(5000);
    assert.equal(calls, 1);
  });

  it("returns a no-op handle for non-positive or non-finite intervals", () => {
    const clock = createFakeClock();
    const doc = createFakeVisibilitySource(false);

    for (const invalid of [0, -100, Number.NaN, Number.POSITIVE_INFINITY]) {
      const loop = startPollLoop(() => {}, invalid, {
        visibilitySource: doc,
        setTimeoutFn: clock.setTimeoutFn,
        clearTimeoutFn: clock.clearTimeoutFn,
      });
      assert.equal(clock.pendingCount, 0);
      assert.equal(doc.listenerCount, 0);
      loop.stop();
    }
  });

  it("works with default real timers when visibilitySource is omitted in Node", async () => {
    let calls = 0;
    const done = createDeferred();

    const loop = startPollLoop(async () => {
      calls += 1;
      if (calls >= 2) {
        done.resolve();
      }
    }, 15);

    await done.promise;
    loop.stop();
    const countAfterStop = calls;
    await new Promise((r) => setTimeout(r, 50));
    assert.equal(calls, countAfterStop);
  });
});
