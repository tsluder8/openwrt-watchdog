"""Bounded, thread-safe Server-Sent Events (SSE) hub for coarse UI invalidation.

Design goals:
- **Zero router impact / coarse events only:** Only ``alert``, ``telemetry``,
  and ``leases`` invalidation signals are published. Raw DNS query lines are
  never streamed over SSE.
- **Strictly bounded memory:** Enforces ``max_clients`` (returning HTTP 503
  when full) and per-subscriber bounded queues that coalesce duplicate pending
  event types in place and drop the oldest entry if capacity is reached.
- **Thread-safe publishing:** Sync FastAPI route handlers, background threads
  (``asyncio.to_thread``), and the dedicated ingest sub-app can call
  :meth:`SSEHub.publish` safely from any thread.
- **Clean shutdown:** :meth:`SSEHub.shutdown` wakes and terminates all active
  subscriber streams promptly so uvicorn exits without hanging.
"""

from __future__ import annotations

import asyncio
import json
import threading
import time
from collections import deque
from collections.abc import AsyncIterator, Callable
from dataclasses import dataclass
from typing import Any

from app.db import utc_now_iso

EVENT_ALERT = "alert"
EVENT_TELEMETRY = "telemetry"
EVENT_LEASES = "leases"
VALID_SSE_EVENTS = frozenset({EVENT_ALERT, EVENT_TELEMETRY, EVENT_LEASES})

DEFAULT_MAX_SSE_CLIENTS = 16
DEFAULT_SSE_HEARTBEAT_SECONDS = 30.0
DEFAULT_SSE_QUEUE_SIZE = 16
DEFAULT_SSE_MIN_INTERVAL_SECONDS = 0.25
DEFAULT_SSE_RETRY_MS = 5000

SSE_HEARTBEAT_COMMENT = ":hb\n\n"
# HTTP/2-safe SSE headers (avoid hop-by-hop Connection header for Tailscale Serve).
SSE_RESPONSE_HEADERS: dict[str, str] = {
    "Cache-Control": "no-cache",
    "X-Accel-Buffering": "no",
}


class SSECapacityError(RuntimeError):
    """Raised when the SSE hub has reached ``max_clients`` or is shutting down."""


@dataclass(frozen=True, slots=True)
class SSEEvent:
    event: str
    ts: str
    reason: str = ""

    def format_sse(self) -> str:
        payload: dict[str, str] = {"type": self.event, "ts": self.ts}
        if self.reason:
            payload["reason"] = self.reason
        data = json.dumps(payload, separators=(",", ":"))
        return f"event: {self.event}\ndata: {data}\n\n"


class SSESubscriber:
    """Per-client bounded SSE queue bound to the client's asyncio event loop."""

    def __init__(
        self,
        *,
        subscriber_id: int,
        hub: SSEHub,
        loop: asyncio.AbstractEventLoop,
        max_queue_size: int,
        heartbeat_seconds: float,
        min_interval_seconds: float,
        retry_ms: int,
        clock: Callable[[], float],
        session_id: str | None = None,
        is_session_active: Callable[[], bool] | None = None,
    ) -> None:
        self.subscriber_id = subscriber_id
        self.session_id = session_id
        self._is_session_active = is_session_active
        self._hub = hub
        self._loop = loop
        self._wakeup = asyncio.Event()
        self._queue: deque[SSEEvent] = deque()
        self._max_queue_size = max(1, int(max_queue_size))
        self._heartbeat_seconds = max(0.01, float(heartbeat_seconds))
        self._min_interval_seconds = max(0.0, float(min_interval_seconds))
        self._retry_ms = max(1000, int(retry_ms))
        self._clock = clock
        self._closed = False
        self._last_sent_at: dict[str, float] = {}

    @property
    def closed(self) -> bool:
        with self._hub._lock:
            return self._closed

    @property
    def pending_count(self) -> int:
        with self._hub._lock:
            return len(self._queue)

    def _signal_wakeup(self) -> None:
        if self._loop.is_closed():
            return
        try:
            self._loop.call_soon_threadsafe(self._wakeup.set)
        except RuntimeError:
            pass

    def _enqueue_locked(
        self, event: SSEEvent, *, coalesce_by_type: bool = True
    ) -> tuple[bool, bool]:
        """Enqueue an event while holding ``self._hub._lock``.

        Returns ``(coalesced, dropped_oldest)``.
        """
        if self._closed:
            return False, False
        if coalesce_by_type:
            for idx, existing in enumerate(self._queue):
                if existing.event == event.event:
                    self._queue[idx] = event
                    self._signal_wakeup()
                    return True, False
        dropped = False
        while len(self._queue) >= self._max_queue_size:
            self._queue.popleft()
            dropped = True
        self._queue.append(event)
        self._signal_wakeup()
        return False, dropped

    def _close_locked(self) -> None:
        if self._closed:
            return
        self._closed = True
        self._queue.clear()
        self._signal_wakeup()

    def _pop_ready_locked(self, now: float) -> tuple[SSEEvent | None, float | None]:
        """Pop the oldest event whose per-type cooldown has elapsed."""
        earliest_wait: float | None = None
        for idx, ev in enumerate(self._queue):
            if self._min_interval_seconds > 0.0:
                last = self._last_sent_at.get(ev.event)
                if last is not None:
                    remaining = (last + self._min_interval_seconds) - now
                    if remaining > 0.0:
                        if earliest_wait is None or remaining < earliest_wait:
                            earliest_wait = remaining
                        continue
            del self._queue[idx]
            self._last_sent_at[ev.event] = now
            return ev, None
        return None, earliest_wait

    async def iter_sse(self, request: Any | None = None) -> AsyncIterator[str]:
        """Yield formatted SSE frames until disconnected or the hub shuts down."""
        try:
            yield f"retry: {self._retry_ms}\n:connected\n\n"
            next_heartbeat_at = self._clock() + self._heartbeat_seconds
            while True:
                if request is not None and await request.is_disconnected():
                    break
                # Ends streams whose session expired, or was revoked between the
                # access check and subscribe(). Runs at least once per heartbeat.
                if self._is_session_active is not None and not self._is_session_active():
                    break

                now = self._clock()
                with self._hub._lock:
                    if self._closed:
                        break
                    # Clear wakeup under the hub lock before checking the queue
                    # so concurrent publish()/shutdown() calls can never miss a wakeup.
                    self._wakeup.clear()
                    ev, cooldown_wait = self._pop_ready_locked(now)

                if ev is not None:
                    yield ev.format_sse()
                    next_heartbeat_at = self._clock() + self._heartbeat_seconds
                    continue

                hb_wait = next_heartbeat_at - now
                if hb_wait <= 0.0:
                    yield SSE_HEARTBEAT_COMMENT
                    next_heartbeat_at = self._clock() + self._heartbeat_seconds
                    continue

                wait_timeout = (
                    min(hb_wait, cooldown_wait)
                    if cooldown_wait is not None
                    else hb_wait
                )
                try:
                    await asyncio.wait_for(
                        self._wakeup.wait(),
                        timeout=max(0.001, wait_timeout),
                    )
                except TimeoutError:
                    pass
        finally:
            self._hub.unsubscribe(self)


class SSEHub:
    """Thread-safe bounded SSE broker for coarse UI invalidation events."""

    def __init__(
        self,
        *,
        max_clients: int = DEFAULT_MAX_SSE_CLIENTS,
        heartbeat_seconds: float = DEFAULT_SSE_HEARTBEAT_SECONDS,
        max_queue_size: int = DEFAULT_SSE_QUEUE_SIZE,
        min_interval_seconds: float = DEFAULT_SSE_MIN_INTERVAL_SECONDS,
        retry_ms: int = DEFAULT_SSE_RETRY_MS,
        coalesce_by_type: bool = True,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._max_clients = max(1, int(max_clients))
        self._heartbeat_seconds = max(0.01, float(heartbeat_seconds))
        self._max_queue_size = max(1, int(max_queue_size))
        self._min_interval_seconds = max(0.0, float(min_interval_seconds))
        self._retry_ms = max(1000, int(retry_ms))
        self._coalesce_by_type = bool(coalesce_by_type)
        self._clock = clock

        self._lock = threading.Lock()
        self._subscribers: set[SSESubscriber] = set()
        self._next_id = 1
        self._closed = False
        self._connections_total = 0
        self._rejected_total = 0
        self._published_total = 0
        self._coalesced_total = 0
        self._dropped_total = 0

    @property
    def max_clients(self) -> int:
        return self._max_clients

    @property
    def heartbeat_seconds(self) -> float:
        return self._heartbeat_seconds

    @property
    def client_count(self) -> int:
        with self._lock:
            return len(self._subscribers)

    @property
    def is_closed(self) -> bool:
        with self._lock:
            return self._closed

    def subscribe(
        self,
        *,
        session_id: str | None = None,
        is_session_active: Callable[[], bool] | None = None,
        loop: asyncio.AbstractEventLoop | None = None,
    ) -> SSESubscriber:
        """Register a new SSE client slot or raise :class:`SSECapacityError`."""
        eff_loop = loop if loop is not None else asyncio.get_running_loop()
        with self._lock:
            if self._closed:
                self._rejected_total += 1
                raise SSECapacityError("SSE stream is shutting down")
            if len(self._subscribers) >= self._max_clients:
                self._rejected_total += 1
                raise SSECapacityError(
                    f"Maximum SSE client limit ({self._max_clients}) reached"
                )
            sub_id = self._next_id
            self._next_id += 1
            sub = SSESubscriber(
                subscriber_id=sub_id,
                hub=self,
                loop=eff_loop,
                max_queue_size=self._max_queue_size,
                heartbeat_seconds=self._heartbeat_seconds,
                min_interval_seconds=self._min_interval_seconds,
                retry_ms=self._retry_ms,
                clock=self._clock,
                session_id=session_id,
                is_session_active=is_session_active,
            )
            self._subscribers.add(sub)
            self._connections_total += 1
            return sub

    def unsubscribe(self, subscriber: SSESubscriber) -> None:
        """Release a subscriber slot and mark it closed (idempotent)."""
        with self._lock:
            self._subscribers.discard(subscriber)
            subscriber._close_locked()

    def disconnect_session(self, session_id: str) -> int:
        """Close all SSE streams bound to a revoked admin session cookie."""
        if not session_id:
            return 0
        return self._disconnect_where(lambda sub: sub.session_id == session_id)

    def disconnect_all_sessions(self) -> int:
        """Close every SSE stream that was opened with an admin session cookie."""
        return self._disconnect_where(lambda sub: sub.session_id is not None)

    def _disconnect_where(self, matches: Callable[[SSESubscriber], bool]) -> int:
        with self._lock:
            targets = [s for s in self._subscribers if matches(s)]
            for sub in targets:
                self._subscribers.discard(sub)
                sub._close_locked()
        return len(targets)

    def publish(
        self,
        event_type: str,
        *,
        reason: str = "",
        ts: str | None = None,
    ) -> int:
        """Publish a coarse invalidation event to all connected subscribers.

        Thread-safe and non-blocking. Returns the number of active subscribers
        notified.
        """
        if event_type not in VALID_SSE_EVENTS:
            raise ValueError(
                f"Unsupported SSE event type {event_type!r}; expected one of {sorted(VALID_SSE_EVENTS)}"
            )
        clean_reason = (reason or "").strip()[:64]
        event = SSEEvent(
            event=event_type,
            ts=(ts or "").strip() or utc_now_iso(),
            reason=clean_reason,
        )
        notified = 0
        with self._lock:
            if self._closed:
                return 0
            self._published_total += 1
            for sub in list(self._subscribers):
                if sub._closed:
                    self._subscribers.discard(sub)
                    continue
                coalesced, dropped = sub._enqueue_locked(
                    event, coalesce_by_type=self._coalesce_by_type
                )
                if coalesced:
                    self._coalesced_total += 1
                if dropped:
                    self._dropped_total += 1
                notified += 1
        return notified

    def shutdown(self) -> int:
        """Close the hub and wake all active subscriber generators cleanly."""
        with self._lock:
            self._closed = True
            active = list(self._subscribers)
            self._subscribers.clear()
            for sub in active:
                sub._close_locked()
        return len(active)

    def stats(self) -> dict[str, int | bool]:
        with self._lock:
            return {
                "active_clients": len(self._subscribers),
                "max_clients": self._max_clients,
                "connections_total": self._connections_total,
                "rejected_total": self._rejected_total,
                "published_total": self._published_total,
                "coalesced_total": self._coalesced_total,
                "dropped_total": self._dropped_total,
                "closed": self._closed,
            }
