"""Thread-safe short-TTL single-flight read cache using Python stdlib only.

Designed for expensive read-only SQLite aggregation endpoints (``/api/overview``,
``/api/timeline``, ``/api/analytics``) so multiple open dashboard tabs or rapid
manual refreshes coalesce into a single database query per cache key.

Concurrency guarantees:
- **Per-key single-flight coalescing:** Concurrent callers requesting the same
  uncached key block on a shared ``threading.Event`` while a single leader runs
  the loader outside the cache lock; unrelated keys proceed in parallel.
- **No error caching:** Exceptions raised by ``loader()`` are propagated to the
  leader and any coalesced waiters without storing anything in the cache, so
  subsequent callers can retry cleanly.
- **Race-safe invalidation:** Calling ``invalidate()``, ``invalidate_prefix()``,
  or ``clear()`` removes cached entries *and* marks/detaches matching in-flight
  loads so an older load completing after a mutation cannot write stale data
  back into the cache.
"""

from __future__ import annotations

import threading
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any, TypeVar

T = TypeVar("T")

DEFAULT_READ_CACHE_TTL_SECONDS = 5.0
DEFAULT_READ_CACHE_MAX_ENTRIES = 256


@dataclass(slots=True)
class _CacheEntry:
    value: Any
    expires_at: float


@dataclass(slots=True)
class _InFlight:
    done: threading.Event = field(default_factory=threading.Event)
    value: Any = None
    error: BaseException | None = None
    invalidated: bool = False


class SingleFlightTTLCache:
    """Pure-stdlib thread-safe TTL cache with per-key single-flight coalescing.

    Callers should treat cached values returned by :meth:`get_or_load` as
    read-only and avoid mutating them in place.
    """

    def __init__(
        self,
        ttl_seconds: float = DEFAULT_READ_CACHE_TTL_SECONDS,
        *,
        max_entries: int | None = DEFAULT_READ_CACHE_MAX_ENTRIES,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._ttl_seconds = max(0.0, float(ttl_seconds))
        self._max_entries = (
            max(1, int(max_entries)) if max_entries is not None else None
        )
        self._clock = clock
        self._lock = threading.Lock()
        self._entries: dict[str, _CacheEntry] = {}
        self._inflight: dict[str, _InFlight] = {}
        self._hits = 0
        self._misses = 0
        self._coalesced = 0
        self._errors = 0
        self._invalidations = 0

    @property
    def ttl_seconds(self) -> float:
        return self._ttl_seconds

    def get_or_load(
        self,
        key: str,
        loader: Callable[[], T],
        *,
        ttl_seconds: float | None = None,
    ) -> T:
        """Return a cached value for ``key`` or compute it via ``loader()``.

        If another thread is already computing ``key``, this call waits for
        that leader and returns its result (or re-raises its exception) without
        invoking ``loader()`` a second time.
        """
        effective_ttl = (
            self._ttl_seconds
            if ttl_seconds is None
            else max(0.0, float(ttl_seconds))
        )
        if effective_ttl <= 0.0:
            return loader()

        with self._lock:
            now = self._clock()
            entry = self._entries.get(key)
            if entry is not None:
                if now < entry.expires_at:
                    self._hits += 1
                    return entry.value
                del self._entries[key]

            existing_flight = self._inflight.get(key)
            if existing_flight is not None:
                self._coalesced += 1
                leader = False
                flight = existing_flight
            else:
                self._misses += 1
                leader = True
                flight = _InFlight()
                self._inflight[key] = flight

        if not leader:
            flight.done.wait()
            if flight.error is not None:
                raise flight.error
            return flight.value

        succeeded = False
        value: Any = None
        try:
            value = loader()
            succeeded = True
            return value
        except BaseException as exc:
            flight.error = exc
            raise
        finally:
            with self._lock:
                if succeeded:
                    flight.value = value
                    if not flight.invalidated:
                        done_at = self._clock()
                        self._entries[key] = _CacheEntry(
                            value=value,
                            expires_at=done_at + effective_ttl,
                        )
                        self._evict_if_needed_locked(done_at)
                else:
                    self._errors += 1
                if self._inflight.get(key) is flight:
                    del self._inflight[key]
                flight.done.set()

    def invalidate(self, *keys: str) -> int:
        """Invalidate specific exact cache keys (and detach matching in-flight loads)."""
        removed = 0
        with self._lock:
            for key in keys:
                hit = False
                if key in self._entries:
                    del self._entries[key]
                    hit = True
                flight = self._inflight.pop(key, None)
                if flight is not None:
                    flight.invalidated = True
                    hit = True
                if hit:
                    removed += 1
            self._invalidations += removed
        return removed

    def invalidate_prefix(self, *prefixes: str) -> int:
        """Invalidate all keys starting with any of the given non-empty prefixes."""
        valid_prefixes = tuple(p for p in prefixes if p)
        if not valid_prefixes:
            return 0
        removed_keys: set[str] = set()
        with self._lock:
            for key in list(self._entries):
                if key.startswith(valid_prefixes):
                    del self._entries[key]
                    removed_keys.add(key)
            for key in list(self._inflight):
                if key.startswith(valid_prefixes):
                    flight = self._inflight.pop(key)
                    flight.invalidated = True
                    removed_keys.add(key)
            removed = len(removed_keys)
            self._invalidations += removed
        return removed

    def clear(self) -> int:
        """Invalidate all cached entries and detach all in-flight loads."""
        with self._lock:
            keys = set(self._entries) | set(self._inflight)
            self._entries.clear()
            for flight in self._inflight.values():
                flight.invalidated = True
            self._inflight.clear()
            removed = len(keys)
            self._invalidations += removed
        return removed

    def stats(self) -> dict[str, int]:
        """Return a thread-safe snapshot of cache counters and live sizes."""
        with self._lock:
            return {
                "hits": self._hits,
                "misses": self._misses,
                "coalesced": self._coalesced,
                "errors": self._errors,
                "invalidations": self._invalidations,
                "entries": len(self._entries),
                "inflight": len(self._inflight),
            }

    def _evict_if_needed_locked(self, now: float) -> None:
        if self._max_entries is None or len(self._entries) <= self._max_entries:
            return
        expired = [
            key
            for key, entry in self._entries.items()
            if now >= entry.expires_at
        ]
        for key in expired:
            del self._entries[key]
        while len(self._entries) > self._max_entries:
            oldest_key = min(
                self._entries,
                key=lambda k: self._entries[k].expires_at,
            )
            del self._entries[oldest_key]
