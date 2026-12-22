export interface VisibilitySource {
  readonly hidden: boolean;
  addEventListener(type: "visibilitychange", listener: () => void): void;
  removeEventListener(type: "visibilitychange", listener: () => void): void;
}

export type TimerHandle = ReturnType<typeof setTimeout>;

export interface PollLoopOptions {
  /**
   * Document-like visibility source. Defaults to global `document` when available.
   * Pass `null` to disable visibility pausing.
   */
  visibilitySource?: VisibilitySource | null;
  /**
   * Custom timeout scheduler (defaults to `globalThis.setTimeout`).
   */
  setTimeoutFn?: (callback: () => void, delayMs: number) => TimerHandle;
  /**
   * Custom timeout canceller (defaults to `globalThis.clearTimeout`).
   */
  clearTimeoutFn?: (handle: TimerHandle) => void;
  /**
   * Optional error observer called when `fn()` throws synchronously or rejects.
   * Errors never stop the poll loop from rescheduling.
   */
  onError?: (err: unknown) => void;
}

export interface PollLoopHandle {
  stop(): void;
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

/**
 * Starts a visibility-aware, strictly non-overlapping poll loop.
 *
 * - Waits `intervalMs` before the first invocation (matching `setInterval` semantics)
 *   and awaits `fn()` completion before scheduling the next `setTimeout`.
 * - Pauses scheduling while `document.hidden` is `true`, cancelling any pending timer.
 * - Triggers an immediate catch-up refresh upon returning to foreground (`!document.hidden`)
 *   when no poll is already in flight, then resumes the scheduled cadence.
 * - Returns a `stop()` handle that cancels timers, removes listeners, and prevents any
 *   in-flight invocation from rescheduling upon completion.
 */
export function startPollLoop(
  fn: () => unknown | Promise<unknown>,
  intervalMs: number,
  options: PollLoopOptions = {}
): PollLoopHandle {
  if (!Number.isFinite(intervalMs) || intervalMs <= 0) {
    return {
      stop() {
        // No-op for disabled / non-positive intervals.
      },
    };
  }

  const visibilitySource =
    options.visibilitySource === undefined
      ? resolveDefaultVisibilitySource()
      : options.visibilitySource;
  const setTimeoutFn =
    options.setTimeoutFn ??
    ((cb: () => void, ms: number) => globalThis.setTimeout(cb, ms));
  const clearTimeoutFn =
    options.clearTimeoutFn ??
    ((handle: TimerHandle) => globalThis.clearTimeout(handle));
  const onError = options.onError;

  const isHidden = (): boolean => Boolean(visibilitySource?.hidden);

  let stopped = false;
  let inFlight = false;
  let paused = isHidden();
  let timerId: TimerHandle | null = null;

  const clearTimer = () => {
    if (timerId !== null) {
      clearTimeoutFn(timerId);
      timerId = null;
    }
  };

  const scheduleNext = () => {
    if (stopped || inFlight || isHidden() || timerId !== null) return;
    timerId = setTimeoutFn(() => {
      timerId = null;
      void runOnce();
    }, intervalMs);
  };

  const runOnce = async (): Promise<void> => {
    if (stopped || inFlight) return;
    if (isHidden()) {
      paused = true;
      return;
    }

    clearTimer();
    inFlight = true;
    try {
      await fn();
    } catch (err) {
      if (!stopped && onError) {
        try {
          onError(err);
        } catch {
          // Never allow an error observer to break loop recovery.
        }
      }
    } finally {
      inFlight = false;
      if (!stopped) {
        if (isHidden()) {
          paused = true;
        } else {
          scheduleNext();
        }
      }
    }
  };

  const handleVisibilityChange = () => {
    if (stopped) return;
    if (isHidden()) {
      paused = true;
      clearTimer();
      return;
    }
    if (paused) {
      paused = false;
      if (!inFlight) {
        void runOnce();
      }
    } else if (!inFlight && timerId === null) {
      scheduleNext();
    }
  };

  if (visibilitySource) {
    visibilitySource.addEventListener("visibilitychange", handleVisibilityChange);
  }

  if (!paused) {
    scheduleNext();
  }

  return {
    stop() {
      if (stopped) return;
      stopped = true;
      clearTimer();
      if (visibilitySource) {
        visibilitySource.removeEventListener(
          "visibilitychange",
          handleVisibilityChange
        );
      }
    },
  };
}
