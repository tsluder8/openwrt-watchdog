"""Lightweight, zero-router-load ThinkPad-side WAN latency and reachability probe.

Uses minimal TCP connect + immediate close (no raw ICMP sockets), compatible with
rootless Podman containers running under ``--cap-drop=ALL``.
"""

from __future__ import annotations

import socket
import time
from collections.abc import Sequence
from datetime import datetime, timedelta, timezone
from typing import TYPE_CHECKING, Any

from app.config import DEFAULT_WAN_PROBE_TARGETS as _DEFAULT_TARGETS

if TYPE_CHECKING:
    from app.db import WatchdogDB

DEFAULT_WAN_PROBE_TARGETS: tuple[tuple[str, int], ...] = tuple(
    (host, int(port))
    for host, port in (target.rsplit(":", 1) for target in _DEFAULT_TARGETS)
)
# Ports a DNS-enforcing router typically redirects to itself or rejects.
DNS_PROBE_PORTS = frozenset({53, 853})

SLEEP_RESUME_JUMP_THRESHOLD_S: float = 30.0
SLEEP_RESUME_GRACE_SECONDS: float = 15.0


def _utc_now() -> datetime:
    return datetime.now(timezone.utc).replace(microsecond=0)


def _utc_now_iso() -> str:
    return _utc_now().isoformat()


def _parse_iso_dt(value: str | None) -> datetime | None:
    if not value:
        return None
    try:
        dt = datetime.fromisoformat(value)
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt


def probe_single_target(
    host: str,
    port: int,
    timeout_s: float = 2.0,
) -> dict[str, Any]:
    """Measure TCP handshake latency and reachability for a single host:port target."""
    timestamp = _utc_now_iso()
    target = f"{host}:{port}"
    start = time.perf_counter()
    try:
        with socket.create_connection((host, port), timeout=timeout_s):
            latency_ms = round((time.perf_counter() - start) * 1000.0, 2)
        return {
            "timestamp": timestamp,
            "target": target,
            "success": True,
            "latency_ms": latency_ms,
            "error": "",
        }
    except TimeoutError:
        return {
            "timestamp": timestamp,
            "target": target,
            "success": False,
            "latency_ms": None,
            "error": "timeout",
        }
    except OSError as exc:
        return {
            "timestamp": timestamp,
            "target": target,
            "success": False,
            "latency_ms": None,
            "error": str(exc) or exc.__class__.__name__,
        }


def probe_wan_once(
    targets: Sequence[tuple[str, int]] = DEFAULT_WAN_PROBE_TARGETS,
    timeout_s: float = 2.0,
) -> list[dict[str, Any]]:
    """Run one WAN reachability/latency sweep across the configured TCP targets."""
    return [
        probe_single_target(host, port, timeout_s=timeout_s)
        for host, port in targets
    ]


class WanOutageTracker:
    """Converts consecutive all-target failed WAN probe sweeps into discrete outages.

    - Opens a ``wan_outages`` row when every target in a sweep fails.
    - Keeps the same row open across consecutive all-failing sweeps.
    - Closes the row once any target succeeds again.
    - Reloads any open outage (``ended_at IS NULL``) on collector restart.
    - Caps pre-sleep/offline outages at their last observed pre-gap failure and
      honors a short post-resume grace window so host sleep gaps are never
      reported as multi-hour ISP outages.
    """

    def __init__(
        self,
        db: WatchdogDB,
        *,
        probe_interval_seconds: int = 60,
        max_gap_seconds: float | None = None,
    ) -> None:
        self.db = db
        self.probe_interval_seconds = max(10, int(probe_interval_seconds))
        self.max_gap_seconds = (
            float(max_gap_seconds)
            if max_gap_seconds is not None
            else float(max(self.probe_interval_seconds * 3, 180))
        )
        self._open_outage: dict[str, Any] | None = None
        self._last_failed_at: datetime | None = None
        self._grace_until: datetime | None = None
        self._consecutive_failed_sweeps: int = 0
        self.reload_open_outage()

    @property
    def open_outage(self) -> dict[str, Any] | None:
        return dict(self._open_outage) if self._open_outage is not None else None

    @property
    def consecutive_failed_sweeps(self) -> int:
        return self._consecutive_failed_sweeps

    def reload_open_outage(self) -> dict[str, Any] | None:
        """Reload any open outage (ended_at IS NULL) after collector startup."""
        open_row = self.db.get_open_wan_outage()
        self._open_outage = open_row
        if open_row is None:
            self._last_failed_at = None
            self._consecutive_failed_sweeps = 0
            return None
        last_failed_ts = self.db.get_latest_failed_wan_probe_timestamp(
            since_iso=str(open_row["started_at"])
        )
        self._last_failed_at = _parse_iso_dt(last_failed_ts) or _parse_iso_dt(
            str(open_row["started_at"])
        )
        self._consecutive_failed_sweeps = max(
            1,
            self.db.count_failed_wan_probe_sweeps(
                since_iso=str(open_row["started_at"])
            ),
        )
        return self.open_outage

    def on_sleep_resume(
        self,
        *,
        resume_at: str | None = None,
        grace_seconds: float = SLEEP_RESUME_GRACE_SECONDS,
    ) -> dict[str, Any] | None:
        """Handle a detected host sleep/resume wall-clock jump.

        Closes any pre-sleep open outage at its last observed pre-sleep failure
        timestamp and opens a brief post-resume grace window while Wi-Fi/DHCP
        settles.
        """
        resume_dt = _parse_iso_dt(resume_at) or _utc_now()
        if grace_seconds > 0:
            self._grace_until = resume_dt + timedelta(seconds=float(grace_seconds))
        else:
            self._grace_until = None

        self._consecutive_failed_sweeps = 0
        if self._open_outage is None:
            return None

        end_iso = (
            self._last_failed_at.isoformat()
            if self._last_failed_at is not None
            else str(self._open_outage["started_at"])
        )
        closed = self.db.close_wan_outage(
            int(self._open_outage["id"]), ended_at=end_iso
        )
        self._open_outage = None
        self._last_failed_at = None
        return closed

    def process_sweep(
        self, results: Sequence[dict[str, Any]]
    ) -> dict[str, Any] | None:
        """Update discrete WAN outage state from one completed probe sweep."""
        valid_results = [
            r for r in results if str(r.get("target") or "").strip()
        ]
        if not valid_results:
            return None

        dts = [
            _parse_iso_dt(str(r.get("timestamp") or "")) or _utc_now()
            for r in valid_results
        ]
        sweep_start_dt = min(dts)
        sweep_end_dt = max(dts)
        sweep_start_iso = sweep_start_dt.isoformat()

        all_failed = all(not bool(r.get("success")) for r in valid_results)
        failed_targets = sorted(
            {
                str(r["target"]).strip()
                for r in valid_results
                if not bool(r.get("success"))
            }
        )

        # If the collector was offline/asleep across a large gap while an outage
        # was open, cap the old outage at its last observed failure instead of
        # stretching it across the gap.
        stale_closed: dict[str, Any] | None = None
        if self._open_outage is not None:
            ref_dt = self._last_failed_at or _parse_iso_dt(
                str(self._open_outage["started_at"])
            )
            if (
                ref_dt is not None
                and (sweep_start_dt - ref_dt).total_seconds() > self.max_gap_seconds
            ):
                stale_closed = self.db.close_wan_outage(
                    int(self._open_outage["id"]), ended_at=ref_dt.isoformat()
                )
                self._open_outage = None
                self._last_failed_at = None
                self._consecutive_failed_sweeps = 0

        # Respect post-sleep/resume grace window so Wi-Fi/DHCP reconnect doesn't
        # open a false outage; any successful sweep clears the grace early.
        if self._grace_until is not None:
            if sweep_start_dt < self._grace_until:
                if all_failed:
                    return stale_closed
                self._grace_until = None
            else:
                self._grace_until = None

        if all_failed:
            self._consecutive_failed_sweeps += 1
            if self._open_outage is None:
                self._open_outage = self.db.open_wan_outage(
                    started_at=sweep_start_iso,
                    targets_down=failed_targets,
                )
                self._last_failed_at = sweep_end_dt
                return self.open_outage

            existing_targets = set(self._open_outage.get("targets_down") or [])
            merged_targets = existing_targets.union(failed_targets)
            if merged_targets != existing_targets:
                updated = self.db.update_wan_outage_targets(
                    int(self._open_outage["id"]), sorted(merged_targets)
                )
                if updated is not None:
                    self._open_outage = updated
            if self._last_failed_at is None or sweep_end_dt > self._last_failed_at:
                self._last_failed_at = sweep_end_dt
            return self.open_outage

        self._consecutive_failed_sweeps = 0
        if self._open_outage is not None:
            closed = self.db.close_wan_outage(
                int(self._open_outage["id"]), ended_at=sweep_start_iso
            )
            self._open_outage = None
            self._last_failed_at = None
            return closed

        return stale_closed
