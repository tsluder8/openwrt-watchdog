"""Collector runtime stats and UDP syslog datagram protocol."""

from __future__ import annotations

import asyncio
import logging
import threading
import time
from datetime import datetime, timedelta, timezone
from typing import TYPE_CHECKING, Any, Sequence

from app.db import WatchdogDB, utc_now, utc_now_iso
from app.ingest.common import (
    MAX_SYSLOG_DATAGRAM_BYTES,
    MAX_SYSLOG_LINE_CHARS,
    _max_iso_ts,
)
from app.ingest.syslog import ingest_syslog_lines
from app.security import (
    DEFAULT_SYSLOG_MAX_PER_SEC,
    IPNetwork,
    SyslogRateLimiter,
    is_ip_allowed,
)
from app.upload_ports import UploadPorts

if TYPE_CHECKING:
    from app.cache import SingleFlightTTLCache
    from app.sse import SSEHub

logger = logging.getLogger(__name__)


class CollectorStats:
    """Thread-safe runtime telemetry for syslog, lease sync, and router telemetry health."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self.started_at: str = utc_now_iso()
        self.last_syslog_at: str | None = None
        self.last_lease_sync_at: str | None = None
        self.last_telemetry_at: str | None = None
        self.upload_ports = UploadPorts()
        self.syslog_parse_errors: int = 0
        self.syslog_ingested_total: int = 0

    def seed_from_db(self, db: WatchdogDB) -> None:
        """Hydrate last-seen timestamps from SQLite on startup without clobbering live state."""
        try:
            latest = db.get_last_activity_timestamps()
        except Exception:
            return
        with self._lock:
            self.last_syslog_at = _max_iso_ts(
                self.last_syslog_at, latest.get("last_syslog_at")
            )
            self.last_lease_sync_at = _max_iso_ts(
                self.last_lease_sync_at, latest.get("last_lease_sync_at")
            )
            self.last_telemetry_at = _max_iso_ts(
                self.last_telemetry_at, latest.get("last_telemetry_at")
            )

    def record_syslog(
        self, ingested: int, parse_errors: int = 0, at: str | None = None
    ) -> None:
        ts = at or utc_now_iso()
        with self._lock:
            if ingested > 0:
                self.last_syslog_at = _max_iso_ts(self.last_syslog_at, ts)
                self.syslog_ingested_total += ingested
            if parse_errors > 0:
                self.syslog_parse_errors += parse_errors

    def record_dropped(self, count: int = 1) -> None:
        self.upload_ports.rejected("udp", "rate_limited", max(0, count))

    def record_leases(self, at: str | None = None) -> None:
        ts = at or utc_now_iso()
        with self._lock:
            self.last_lease_sync_at = _max_iso_ts(self.last_lease_sync_at, ts)

    def record_telemetry(self, at: str | None = None) -> None:
        ts = at or utc_now_iso()
        with self._lock:
            self.last_telemetry_at = _max_iso_ts(self.last_telemetry_at, ts)

    def snapshot(self) -> dict[str, Any]:
        with self._lock:
            last_syslog = self.last_syslog_at
            last_leases = self.last_lease_sync_at
            last_telemetry = self.last_telemetry_at
            parse_errors = self.syslog_parse_errors
            ingested_total = self.syslog_ingested_total

        timestamps: list[datetime] = []
        for raw_ts in (last_syslog, last_leases, last_telemetry):
            if not raw_ts:
                continue
            try:
                dt = datetime.fromisoformat(raw_ts)
                if dt.tzinfo is None:
                    dt = dt.replace(tzinfo=timezone.utc)
                timestamps.append(dt)
            except ValueError:
                continue

        if not timestamps:
            status = "idle"
        else:
            latest = max(timestamps)
            status = (
                "live" if (utc_now() - latest) <= timedelta(minutes=15) else "stale"
            )

        return {
            "collector_status": status,
            "last_syslog_at": last_syslog,
            "last_lease_sync_at": last_leases,
            "last_telemetry_at": last_telemetry,
            "syslog_dropped_datagrams": self.upload_ports.rejected_count(
                "udp", "rate_limited"
            ),
            "syslog_parse_errors": parse_errors,
            "syslog_ingested_total": ingested_total,
        }


class SyslogUDPProtocol(asyncio.DatagramProtocol):
    def __init__(
        self,
        db: WatchdogDB,
        webhook_url: str = "",
        allowed_networks: Sequence[IPNetwork] = (),
        queue: asyncio.Queue[list[str]] | None = None,
        webhook_format: str = "generic",
        stats: CollectorStats | None = None,
        syslog_tz: str = "",
        sse_hub: SSEHub | None = None,
        read_cache: SingleFlightTTLCache | None = None,
        require_allowlist: bool = False,
        max_per_sec: int = DEFAULT_SYSLOG_MAX_PER_SEC,
    ) -> None:
        self.db = db
        self.webhook_url = webhook_url
        self.webhook_format = webhook_format
        self.allowed_networks = tuple(allowed_networks)
        self.require_allowlist = require_allowlist
        self.queue = queue
        self.stats = stats
        self.syslog_tz = syslog_tz
        self.sse_hub = sse_hub
        self.read_cache = read_cache
        self._rate_limiter = SyslogRateLimiter(max_per_sec=max_per_sec)
        self._dropped_count = 0
        self._rate_limited_count = 0
        self._last_warning: dict[str, float] = {}

    def _may_warn(self, problem: str) -> bool:
        """At most once a minute, so that a flood cannot fill the log."""
        now = time.monotonic()
        if now - self._last_warning.get(problem, float("-inf")) < 60:
            return False
        self._last_warning[problem] = now
        return True

    def datagram_received(self, data: bytes, addr: tuple[str, int]) -> None:
        source_ip = addr[0] if addr else ""
        if (self.allowed_networks or self.require_allowlist) and not is_ip_allowed(
            source_ip,
            self.allowed_networks,
            require_allowlist=self.require_allowlist,
        ):
            if self.stats is not None:
                self.stats.upload_ports.rejected("udp", "address")
            logger.debug("Dropped unauthorized syslog UDP datagram from %s", source_ip)
            return
        if not self._rate_limiter.allow(source_ip):
            self._rate_limited_count += 1
            if self.stats is not None:
                self.stats.record_dropped(1)
            if self._may_warn("rate"):
                logger.warning(
                    "Syslog UDP rate limit exceeded for %s; dropped %d datagrams",
                    source_ip,
                    self._rate_limited_count,
                )
            return
        try:
            text = data[:MAX_SYSLOG_DATAGRAM_BYTES].decode("utf-8", errors="replace")
            lines = [
                ln[:MAX_SYSLOG_LINE_CHARS] for ln in text.splitlines() if ln.strip()
            ]
            if not lines:
                if self.stats is not None:
                    self.stats.upload_ports.rejected("udp", "malformed")
                return
            if self.stats is not None:
                self.stats.upload_ports.accepted("udp", source_ip)
            if self.queue is not None:
                try:
                    self.queue.put_nowait(lines)
                except asyncio.QueueFull:
                    self._dropped_count += 1
                    if self.stats is not None:
                        self.stats.record_dropped(1)
                    if self._may_warn("queue"):
                        logger.warning(
                            "Syslog ingest queue full; dropped %d datagrams",
                            self._dropped_count,
                        )
            else:
                ingest_syslog_lines(
                    self.db,
                    lines,
                    webhook_url=self.webhook_url,
                    webhook_format=self.webhook_format,
                    stats=self.stats,
                    syslog_tz=self.syslog_tz,
                    sse_hub=self.sse_hub,
                    read_cache=self.read_cache,
                )
        except Exception:
            logger.exception("Failed to process syslog UDP datagram from %s", addr)
