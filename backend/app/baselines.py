from __future__ import annotations

import json
import math
import threading
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import TYPE_CHECKING, Callable, ContextManager

if TYPE_CHECKING:
    from app.db import WatchdogDB

NUM_SLOTS = 168  # 7 weekdays * 24 hours in UTC (Mon 00:00 = 0 .. Sun 23:00 = 167)
BUCKET_SECONDS = 300  # 5-minute baseline buckets
WARMUP_SAMPLES = 20  # Exact Welford for n <= 20; 1/20 == 0.05 seamless EWMA handoff
EWMA_ALPHA = 0.05  # Slow EWMA decay after warmup (half-life ~13.5 slot observations)
MIN_SLOT_SAMPLES = 3  # Minimum samples in an exact slot before preferring it
Z_SCORE_THRESHOLD = 3.0  # Standard deviations above slot mean in log1p(x) space
MAX_SIGMA_FOR_THRESHOLD = 0.85  # Cap sigma in expm1(mu + z*sigma) against bimodal blowup
MIN_SIGMA_FOR_ZSCORE = 0.15  # Denominator floor for reported z-score
DEFAULT_FLUSH_INTERVAL_SECONDS = 3600.0  # Hourly periodic persistence
DEFAULT_FLUSH_MAX_UPDATES = 200  # Or batched after 200 bucket observations
LOOKBACK_DAYS = 14  # Backfill horizon when bootstrapping an uninitialized client


def _ensure_utc(dt: datetime) -> datetime:
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def parse_utc_timestamp(ts_iso: str) -> datetime:
    """Parse an ISO-8601 timestamp into UTC, falling back to current UTC time."""
    try:
        dt = datetime.fromisoformat(ts_iso)
    except (TypeError, ValueError):
        return datetime.now(timezone.utc).replace(microsecond=0)
    return _ensure_utc(dt)


def hour_of_week_slot(dt: datetime) -> int:
    """Return 0..167 hour-of-week index in UTC (Mon 00:00 = 0 .. Sun 23:00 = 167)."""
    utc_dt = _ensure_utc(dt)
    return utc_dt.weekday() * 24 + utc_dt.hour


def bucket_id_for_dt(dt: datetime, bucket_seconds: int = BUCKET_SECONDS) -> int:
    """Return integer epoch bucket index (epoch_seconds // bucket_seconds)."""
    utc_dt = _ensure_utc(dt)
    return int(utc_dt.timestamp()) // bucket_seconds


def slot_for_bucket(bucket_id: int, bucket_seconds: int = BUCKET_SECONDS) -> int:
    """Return 0..167 hour-of-week UTC slot for a 5-minute epoch bucket."""
    dt = datetime.fromtimestamp(bucket_id * bucket_seconds, tz=timezone.utc)
    return dt.weekday() * 24 + dt.hour


def bucket_start_iso(bucket_id: int, bucket_seconds: int = BUCKET_SECONDS) -> str:
    """Return ISO-8601 UTC start timestamp for a bucket ID."""
    return datetime.fromtimestamp(
        bucket_id * bucket_seconds, tz=timezone.utc
    ).isoformat()


@dataclass
class SlotStats:
    """Sufficient statistics for one hour-of-week slot in ``log1p(x)`` space.

    Uses exact Welford online mean/variance for ``count <= warmup_samples`` and
    transitions seamlessly to Finch's numerically stable incremental EWMA mean
    and variance afterward.
    """

    count: int = 0
    mean: float = 0.0
    var: float = 0.0
    _m2: float = 0.0

    def update(
        self,
        raw_count: float,
        *,
        warmup_samples: int = WARMUP_SAMPLES,
        ewma_alpha: float = EWMA_ALPHA,
    ) -> None:
        y = math.log1p(max(0.0, float(raw_count)))
        if self.count == 0:
            self.count = 1
            self.mean = y
            self.var = 0.0
            self._m2 = 0.0
            return

        if self.count < warmup_samples:
            self.count += 1
            delta = y - self.mean
            self.mean += delta / float(self.count)
            delta2 = y - self.mean
            self._m2 = max(0.0, self._m2 + delta * delta2)
            self.var = max(0.0, self._m2 / float(self.count - 1))
            return

        # Slow EWMA phase (Finch 2009 incremental EWMA mean + variance)
        self.count += 1
        delta = y - self.mean
        self.mean += ewma_alpha * delta
        self.var = max(0.0, (1.0 - ewma_alpha) * (self.var + ewma_alpha * delta * delta))

    @property
    def std(self) -> float:
        return math.sqrt(max(0.0, self.var))

    @property
    def baseline_5m(self) -> float:
        return max(0.0, math.expm1(self.mean))

    def phase(self, warmup_samples: int = WARMUP_SAMPLES) -> str:
        if self.count == 0:
            return "cold"
        if self.count <= warmup_samples:
            return "welford"
        return "ewma"

    def to_compact_list(self) -> list[int | float]:
        return [self.count, self.mean, self.var]

    @classmethod
    def from_compact_list(
        cls,
        values: object,
        *,
        warmup_samples: int = WARMUP_SAMPLES,
    ) -> "SlotStats | None":
        if not isinstance(values, (list, tuple)) or len(values) != 3:
            return None
        try:
            count = int(values[0])
            mean = float(values[1])
            var = float(values[2])
        except (TypeError, ValueError):
            return None
        if count <= 0 or not math.isfinite(mean) or not math.isfinite(var) or var < 0.0:
            return None
        m2 = var * float(count - 1) if 2 <= count <= warmup_samples else 0.0
        return cls(count=count, mean=mean, var=var, _m2=m2)


@dataclass(frozen=True)
class BaselineEstimate:
    """Resolved time-of-week baseline estimate for a device at a timestamp."""

    slot: int
    source: str  # "hour_of_week" | "hour_of_day" | "device_overall" | "cold"
    phase: str  # "welford" | "ewma" | "cold"
    sample_count: int
    slot_sample_count: int
    log_mean: float
    log_std: float
    baseline_5m: float


def _pool_slots(
    slots: list[SlotStats], *, warmup_samples: int = WARMUP_SAMPLES
) -> tuple[int, float, float, str]:
    """Combine multiple slots via weighted mixture mean and total variance."""
    non_empty = [s for s in slots if s.count > 0]
    if not non_empty:
        return 0, 0.0, 0.0, "cold"

    total_count = sum(s.count for s in non_empty)
    weights = [float(min(s.count, warmup_samples)) for s in non_empty]
    total_weight = sum(weights)
    if total_weight <= 0.0:
        return 0, 0.0, 0.0, "cold"

    pooled_mean = sum(w * s.mean for w, s in zip(weights, non_empty)) / total_weight
    pooled_var = (
        sum(
            w * (max(0.0, s.var) + (s.mean - pooled_mean) ** 2)
            for w, s in zip(weights, non_empty)
        )
        / total_weight
    )
    phase = (
        "ewma"
        if any(s.count > warmup_samples for s in non_empty)
        else "welford"
    )
    return total_count, pooled_mean, math.sqrt(max(0.0, pooled_var)), phase


@dataclass
class ClientBaseline:
    """Sparse 168-slot hour-of-week ``log1p(x)`` baseline for one client."""

    client_key: str
    slots: dict[int, SlotStats] = field(default_factory=dict)
    last_bucket: int = 0
    last_checked_bucket: int = 0
    warmup_samples: int = WARMUP_SAMPLES
    ewma_alpha: float = EWMA_ALPHA
    min_slot_samples: int = MIN_SLOT_SAMPLES

    def update_slot(self, slot: int, raw_count: float) -> SlotStats:
        if not (0 <= slot < NUM_SLOTS):
            raise ValueError(f"slot must be in [0, {NUM_SLOTS - 1}], got {slot}")
        stats = self.slots.get(slot)
        if stats is None:
            stats = SlotStats()
            self.slots[slot] = stats
        stats.update(
            raw_count,
            warmup_samples=self.warmup_samples,
            ewma_alpha=self.ewma_alpha,
        )
        return stats

    def update_bucket(self, bucket_id: int, raw_count: float) -> SlotStats:
        return self.update_slot(slot_for_bucket(bucket_id), raw_count)

    @property
    def total_samples(self) -> int:
        return sum(s.count for s in self.slots.values())

    def estimate_for_slot(self, slot: int) -> BaselineEstimate:
        if not (0 <= slot < NUM_SLOTS):
            raise ValueError(f"slot must be in [0, {NUM_SLOTS - 1}], got {slot}")

        exact = self.slots.get(slot)
        exact_count = exact.count if exact is not None else 0
        if exact is not None and exact.count >= self.min_slot_samples:
            return BaselineEstimate(
                slot=slot,
                source="hour_of_week",
                phase=exact.phase(self.warmup_samples),
                sample_count=exact.count,
                slot_sample_count=exact.count,
                log_mean=exact.mean,
                log_std=exact.std,
                baseline_5m=exact.baseline_5m,
            )

        # Fallback 1: same UTC hour across all 7 days of the week
        hour = slot % 24
        same_hour_slots = [
            self.slots[d * 24 + hour]
            for d in range(7)
            if (d * 24 + hour) in self.slots and self.slots[d * 24 + hour].count > 0
        ]
        if same_hour_slots:
            cnt, mean, std, phase = _pool_slots(
                same_hour_slots, warmup_samples=self.warmup_samples
            )
            if cnt >= self.min_slot_samples:
                return BaselineEstimate(
                    slot=slot,
                    source="hour_of_day",
                    phase=phase,
                    sample_count=cnt,
                    slot_sample_count=exact_count,
                    log_mean=mean,
                    log_std=std,
                    baseline_5m=max(0.0, math.expm1(mean)),
                )

        # Fallback 2: all observed slots for this device
        all_slots = [s for s in self.slots.values() if s.count > 0]
        if all_slots:
            cnt, mean, std, phase = _pool_slots(
                all_slots, warmup_samples=self.warmup_samples
            )
            return BaselineEstimate(
                slot=slot,
                source="device_overall",
                phase=phase,
                sample_count=cnt,
                slot_sample_count=exact_count,
                log_mean=mean,
                log_std=std,
                baseline_5m=max(0.0, math.expm1(mean)),
            )

        return BaselineEstimate(
            slot=slot,
            source="cold",
            phase="cold",
            sample_count=0,
            slot_sample_count=0,
            log_mean=0.0,
            log_std=0.0,
            baseline_5m=0.0,
        )

    def estimate_for_dt(self, dt: datetime) -> BaselineEstimate:
        return self.estimate_for_slot(hour_of_week_slot(dt))

    def to_compact_json(self) -> str:
        payload = {
            str(slot): stats.to_compact_list()
            for slot, stats in sorted(self.slots.items())
            if stats.count > 0
        }
        return json.dumps(payload, separators=(",", ":"))

    @classmethod
    def from_compact_json(
        cls,
        client_key: str,
        raw_json: str,
        *,
        last_bucket: int = 0,
        warmup_samples: int = WARMUP_SAMPLES,
        ewma_alpha: float = EWMA_ALPHA,
        min_slot_samples: int = MIN_SLOT_SAMPLES,
    ) -> "ClientBaseline":
        slots: dict[int, SlotStats] = {}
        try:
            parsed = json.loads(raw_json) if raw_json else {}
        except (TypeError, ValueError, json.JSONDecodeError):
            parsed = {}
        if isinstance(parsed, dict):
            for k, v in parsed.items():
                try:
                    slot_idx = int(k)
                except (TypeError, ValueError):
                    continue
                if not (0 <= slot_idx < NUM_SLOTS):
                    continue
                stats = SlotStats.from_compact_list(v, warmup_samples=warmup_samples)
                if stats is not None:
                    slots[slot_idx] = stats
        return cls(
            client_key=client_key,
            slots=slots,
            last_bucket=max(0, int(last_bucket)),
            last_checked_bucket=0,
            warmup_samples=warmup_samples,
            ewma_alpha=ewma_alpha,
            min_slot_samples=min_slot_samples,
        )


def compute_spike_threshold(
    estimate: BaselineEstimate,
    *,
    spike_floor: int,
    spike_multiplier: float,
    z_threshold: float = Z_SCORE_THRESHOLD,
    max_sigma: float = MAX_SIGMA_FOR_THRESHOLD,
) -> tuple[int, float]:
    """Compute effective 5-minute spike threshold from a ``BaselineEstimate``.

    Combines the absolute floor (``query_spike_floor``), the configurable
    multiplier on the time-of-week geometric baseline (``query_spike_multiplier``),
    and the variance-aware ``log1p(x)`` upper bound ``expm1(mu + z * min(sigma, max_sigma))``.
    """
    mult_threshold = estimate.baseline_5m * float(spike_multiplier)
    if estimate.sample_count >= 2:
        capped_std = min(max(0.0, estimate.log_std), max_sigma)
        stat_threshold = max(
            0.0, math.expm1(estimate.log_mean + z_threshold * capped_std)
        )
    else:
        stat_threshold = 0.0
    dynamic_threshold = max(
        int(spike_floor),
        int(mult_threshold),
        int(math.ceil(stat_threshold)),
    )
    return dynamic_threshold, stat_threshold


def compute_z_score(estimate: BaselineEstimate, recent_count: int) -> float | None:
    """Compute the ``log1p(x)`` z-score of ``recent_count`` against ``estimate``."""
    if estimate.sample_count < 2:
        return None
    denom = max(estimate.log_std, MIN_SIGMA_FOR_ZSCORE)
    return (math.log1p(max(0, int(recent_count))) - estimate.log_mean) / denom


class QuerySpikeBaselineStore:
    """In-memory cache + gap-aware bucket absorber + periodic SQLite flusher.

    Lock ordering invariant: ``self._lock`` -> ``db._lock`` (never reversed).
    """

    def __init__(
        self,
        db: "WatchdogDB",
        *,
        warmup_samples: int = WARMUP_SAMPLES,
        ewma_alpha: float = EWMA_ALPHA,
        min_slot_samples: int = MIN_SLOT_SAMPLES,
        flush_interval_seconds: float = DEFAULT_FLUSH_INTERVAL_SECONDS,
        flush_max_updates: int = DEFAULT_FLUSH_MAX_UPDATES,
        lookback_days: int = LOOKBACK_DAYS,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._db = db
        self.warmup_samples = max(2, int(warmup_samples))
        self.ewma_alpha = float(ewma_alpha)
        self.min_slot_samples = max(1, int(min_slot_samples))
        self.flush_interval_seconds = max(0.0, float(flush_interval_seconds))
        self.flush_max_updates = max(1, int(flush_max_updates))
        self.lookback_days = max(1, int(lookback_days))
        self._clock = clock

        self._lock = threading.RLock()
        self._clients: dict[str, ClientBaseline] = {}
        self._dirty_keys: set[str] = set()
        self._pending_updates: int = 0
        self._last_flush_mono: float = self._clock()
        self.flush_count: int = 0

    def hold(self) -> ContextManager[object]:
        """Return this store's lock, for callers that need it before ``db._lock``."""
        return self._lock

    def _get_or_load_locked(self, client_key: str) -> ClientBaseline:
        cached = self._clients.get(client_key)
        if cached is not None:
            return cached
        row = self._db.load_query_spike_baseline(client_key)
        if row is not None:
            client = ClientBaseline.from_compact_json(
                client_key,
                str(row["slots_json"]),
                last_bucket=int(row["last_bucket"] or 0),
                warmup_samples=self.warmup_samples,
                ewma_alpha=self.ewma_alpha,
                min_slot_samples=self.min_slot_samples,
            )
        else:
            client = ClientBaseline(
                client_key=client_key,
                warmup_samples=self.warmup_samples,
                ewma_alpha=self.ewma_alpha,
                min_slot_samples=self.min_slot_samples,
            )
        self._clients[client_key] = client
        return client

    def get_client_baseline(self, client_key: str) -> ClientBaseline:
        """Return the loaded ``ClientBaseline`` for inspection or testing."""
        with self._lock:
            return self._get_or_load_locked(client_key)

    def evict(self, client_key: str) -> None:
        """Remove a deleted client from memory and pending flush queue."""
        with self._lock:
            self._clients.pop(client_key, None)
            self._dirty_keys.discard(client_key)

    @property
    def dirty_count(self) -> int:
        with self._lock:
            return len(self._dirty_keys)

    @property
    def pending_updates(self) -> int:
        with self._lock:
            return self._pending_updates

    def _absorb_completed_buckets_locked(
        self,
        client: ClientBaseline,
        *,
        client_mac: str | None,
        client_ip: str,
        current_bucket: int,
    ) -> int:
        """Absorb completed collector-active 5-minute buckets strictly prior to the 5m window.

        Stops at ``cutoff_bucket = current_bucket - 2`` so that the sliding 5-minute
        evaluation window ``[ts - 5m, ts]`` (which spans ``current_bucket - 1`` and
        ``current_bucket``) can never contaminate its own baseline.

        Collector-offline gaps (buckets with neither ``dns_queries`` nor
        ``router_snapshots``) are never fed into any slot.
        """
        cutoff_bucket = current_bucket - 2
        if cutoff_bucket <= 0:
            client.last_checked_bucket = max(client.last_checked_bucket, current_bucket)
            return 0
        if current_bucket <= client.last_checked_bucket and cutoff_bucket <= client.last_bucket:
            return 0
        if client.last_bucket >= cutoff_bucket:
            client.last_checked_bucket = max(client.last_checked_bucket, current_bucket)
            return 0

        min_lookback_bucket = max(
            1, cutoff_bucket - (self.lookback_days * 24 * 12) + 1
        )
        is_bootstrap = client.last_bucket == 0
        query_start_bucket = (
            min_lookback_bucket
            if is_bootstrap
            else max(min_lookback_bucket, client.last_bucket + 1)
        )
        if query_start_bucket > cutoff_bucket:
            client.last_checked_bucket = max(client.last_checked_bucket, current_bucket)
            return 0

        start_iso = bucket_start_iso(query_start_bucket)
        end_iso = bucket_start_iso(cutoff_bucket + 1)

        client_counts = self._db.get_client_unblocked_bucket_counts(
            client_mac=client_mac,
            client_ip=client_ip,
            since_iso=start_iso,
            before_iso=end_iso,
            min_bucket=query_start_bucket,
            max_bucket=cutoff_bucket,
        )

        if is_bootstrap:
            if not client_counts:
                # Brand new client with no prior completed buckets: do not feed
                # pre-existence zero buckets.
                client.last_checked_bucket = max(
                    client.last_checked_bucket, current_bucket
                )
                return 0
            effective_start_bucket = min(client_counts.keys())
        else:
            effective_start_bucket = query_start_bucket

        active_start_iso = bucket_start_iso(effective_start_bucket)
        active_buckets = self._db.get_collector_active_buckets(
            since_iso=active_start_iso,
            before_iso=end_iso,
            min_bucket=effective_start_bucket,
            max_bucket=cutoff_bucket,
        )

        absorbed = 0
        # Ensure any bucket where this client itself queried is included even if
        # timestamps had unusual formatting; union stays sorted ascending.
        buckets_to_absorb = sorted(active_buckets | set(client_counts.keys()))
        for bucket_id in buckets_to_absorb:
            if bucket_id < effective_start_bucket or bucket_id > cutoff_bucket:
                continue
            client.update_bucket(bucket_id, client_counts.get(bucket_id, 0))
            absorbed += 1

        client.last_bucket = max(client.last_bucket, cutoff_bucket)
        client.last_checked_bucket = max(client.last_checked_bucket, current_bucket)

        if absorbed > 0 or client.total_samples > 0:
            self._dirty_keys.add(client.client_key)
            self._pending_updates += max(1, absorbed)
        return absorbed

    def _maybe_flush_locked(self) -> int:
        if not self._dirty_keys:
            return 0
        now_mono = self._clock()
        if (
            self._pending_updates >= self.flush_max_updates
            or (now_mono - self._last_flush_mono) >= self.flush_interval_seconds
        ):
            # Not inside a caller's transaction: a rollback would lose the rows.
            self._db.after_commit(self.flush)
        return 0

    def evaluate_client(
        self,
        *,
        client_key: str,
        client_mac: str | None,
        client_ip: str,
        timestamp_iso: str,
    ) -> BaselineEstimate:
        """Advance completed buckets for ``client_key`` and return its baseline estimate."""
        dt = parse_utc_timestamp(timestamp_iso)
        current_bucket = bucket_id_for_dt(dt)
        slot = hour_of_week_slot(dt)

        with self._lock:
            client = self._get_or_load_locked(client_key)
            if (
                current_bucket > client.last_checked_bucket
                and (current_bucket - 2) > client.last_bucket
            ):
                self._absorb_completed_buckets_locked(
                    client,
                    client_mac=client_mac,
                    client_ip=client_ip,
                    current_bucket=current_bucket,
                )
                self._maybe_flush_locked()
            return client.estimate_for_slot(slot)

    def flush(self, *, force: bool = False) -> int:
        """Persist dirty client baselines to SQLite in one batched transaction."""
        with self._lock:
            if not self._dirty_keys and not force:
                return 0
            keys = sorted(self._dirty_keys)
            rows: list[tuple[str, str, int]] = []
            for key in keys:
                client = self._clients.get(key)
                if client is None or client.total_samples == 0:
                    continue
                rows.append((key, client.to_compact_json(), client.last_bucket))
            if rows:
                self._db.save_query_spike_baselines(rows)
                self.flush_count += 1
            self._dirty_keys.clear()
            self._pending_updates = 0
            self._last_flush_mono = self._clock()
            return len(rows)
