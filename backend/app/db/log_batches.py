"""Which numbered router log entries were received, and which are missing."""

from __future__ import annotations

import sqlite3
import threading
import time
from collections import deque
from collections.abc import Iterable, Sequence
from datetime import datetime, timedelta
from typing import Any

from app.db.schema import DNS_RAW_LINE_SQL, _parse_iso_dt, utc_now, utc_now_iso

# The same message, received over UDP and in a batch at most this far apart, is one line.
# Covers CLOCK_TOLERANCE_MS (60s) of uncorrected router clock skew plus a 30s margin.
UDP_MATCH_SECONDS = 90
# Allows for a few late WAN probes around the time that Watchdog stopped.
_PROBE_MARGIN = timedelta(minutes=3)


def printed_log_id(seq: int) -> int:
    """Return an entry's number as ``ubus`` prints it: a signed 32-bit integer."""
    return (seq + 2**31) % 2**32 - 2**31


class RecentBatchLines:
    """Messages just stored from a batch, so that their UDP copies can be ignored.

    Only in memory: after a restart, a few UDP lines still on their way may count twice.
    """

    MAX_LINES = 20_000
    KEEP_SECONDS = 2.0 * UDP_MATCH_SECONDS

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._times: dict[str, list[tuple[datetime, ...]]] = {}
        self._order: deque[tuple[float, str, tuple[datetime, ...]]] = deque()

    def __bool__(self) -> bool:
        return bool(self._order)

    def _drop_old_locked(self, now: float) -> None:
        while self._order and (
            len(self._order) > self.MAX_LINES
            or now - self._order[0][0] > self.KEEP_SECONDS
        ):
            _, message, stamps = self._order.popleft()
            times = self._times.get(message, [])
            if stamps in times:
                times.remove(stamps)
            if not times:
                self._times.pop(message, None)

    def add(
        self,
        message: str,
        timestamp: str,
        *,
        alt_timestamp: str | None = None,
    ) -> None:
        at = _parse_iso_dt(timestamp)
        if at is None:
            return
        alt = _parse_iso_dt(alt_timestamp) if alt_timestamp else None
        stamps = (at, alt) if alt is not None and alt != at else (at,)
        now = time.monotonic()
        with self._lock:
            self._times.setdefault(message, []).append(stamps)
            self._order.append((now, message, stamps))
            self._drop_old_locked(now)

    def take(self, message: str, timestamp: str) -> bool:
        """Return True, once per stored line, if ``message`` is a copy of one."""
        at = _parse_iso_dt(timestamp)
        with self._lock:
            self._drop_old_locked(time.monotonic())
            times = self._times.get(message, [])
            for index, stamps in enumerate(times):
                if at and any(
                    abs((stored - at).total_seconds()) <= UDP_MATCH_SECONDS
                    for stored in stamps
                ):
                    del times[index]
                    if not times:
                        self._times.pop(message, None)
                    return True
        return False


class LogBatchesMixin:
    """Repository methods for ``log_sources`` and ``log_gaps``.

    Entries are numbered with ``seq``: the 32-bit ``logd`` ID, continued past its wrap.
    Everything from ``first_seq`` to ``last_seq`` was received, except the open gaps.
    """

    def get_log_source(self, boot_id: str, logd_id: str) -> dict[str, Any] | None:
        with self._read_connection() as conn:
            row = conn.execute(
                "SELECT * FROM log_sources WHERE boot_id = ? AND logd_id = ?",
                (boot_id, logd_id),
            ).fetchone()
            return dict(row) if row else None

    def filter_new_log_seqs(
        self, source: dict[str, Any] | None, seqs: Sequence[int]
    ) -> set[int]:
        """Return the numbers that were not received before."""
        if source is None or not seqs:
            return set(seqs)
        with self._read_connection() as conn:
            gaps = conn.execute(
                """
                SELECT first_seq, last_seq FROM log_gaps
                WHERE boot_id = ? AND logd_id = ? AND last_seq >= ? AND first_seq <= ?
                """,
                (source["boot_id"], source["logd_id"], min(seqs), max(seqs)),
            ).fetchall()
        first, last = source["first_seq"], source["last_seq"]
        new = {seq for seq in seqs if not first <= seq <= last}
        in_gaps: set[int] = set()
        candidates = set(seqs) - new
        for gap in gaps:
            low, high = gap["first_seq"], gap["last_seq"]
            if high - low < len(candidates):
                in_gaps.update(candidates.intersection(range(low, high + 1)))
            else:
                in_gaps.update(seq for seq in candidates if low <= seq <= high)
        return new | in_gaps

    def record_log_entries(
        self,
        *,
        boot_id: str,
        logd_id: str,
        address: str,
        entries: Sequence[tuple[int, str]],
        rejected: int = 0,
        clock_offset_ms: int | None = None,
        received_at: str | None = None,
    ) -> int:
        """Mark new ``(seq, timestamp)`` entries as received.

        Call it in the ``write_transaction()`` that stores their lines. Returns the change
        in the number of missing entries, which is negative when old gaps were filled.
        """
        now_iso = received_at or utc_now_iso()
        ordered = sorted(entries)
        key = (boot_id, logd_id)
        change = 0
        with self._lock:
            source = self.get_log_source(boot_id, logd_id)
            if source is None:
                if not ordered:
                    return 0
                first, first_at = ordered[0]
                # A log that follows another one from this router began at 0. For the
                # first log ever seen, nothing is known about what came before.
                previous = self._conn.execute(
                    """
                    SELECT last_entry_at FROM log_sources WHERE address = ?
                    ORDER BY last_received_at DESC, rowid DESC LIMIT 1
                    """,
                    (address,),
                ).fetchone()
                start = first
                if previous is not None and first > 0:
                    start = 0
                    change += self._add_log_gap(
                        key, 0, first - 1, previous["last_entry_at"], first_at, now_iso
                    )
                source = {
                    "first_seq": start,
                    "last_seq": first - 1,
                    "first_entry_at": first_at,
                    "last_entry_at": first_at,
                }
                self._conn.execute(
                    """
                    INSERT INTO log_sources (
                        boot_id, logd_id, address, first_seq, last_seq,
                        first_entry_at, last_entry_at, first_received_at, last_received_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (*key, address, start, first - 1, first_at, first_at, now_iso, now_iso),
                )
            first_seq, last_seq = int(source["first_seq"]), int(source["last_seq"])
            first_at, last_at = source["first_entry_at"], source["last_entry_at"]
            for (low, low_at), (high, high_at) in _runs(ordered):
                if low > last_seq:
                    if low > last_seq + 1:
                        change += self._add_log_gap(
                            key, last_seq + 1, low - 1, last_at, low_at, now_iso
                        )
                    last_seq, last_at = high, high_at
                elif high < first_seq:
                    if high < first_seq - 1:
                        change += self._add_log_gap(
                            key, high + 1, first_seq - 1, high_at, first_at, now_iso
                        )
                    first_seq, first_at = low, low_at
                else:
                    change -= self._fill_log_gap(key, low, high, low_at, high_at)
            self._conn.execute(
                """
                UPDATE log_sources
                SET address = ?, first_seq = ?, last_seq = ?, first_entry_at = ?,
                    last_entry_at = ?, received = received + ?, rejected = rejected + ?,
                    clock_offset_ms = COALESCE(?, clock_offset_ms), last_received_at = ?
                WHERE boot_id = ? AND logd_id = ?
                """,
                (
                    address,
                    first_seq,
                    last_seq,
                    first_at,
                    last_at,
                    len(ordered),
                    rejected,
                    clock_offset_ms,
                    now_iso,
                    *key,
                ),
            )
        return change

    def _add_log_gap(
        self,
        key: tuple[str, str],
        first: int,
        last: int,
        after_at: str,
        before_at: str,
        detected_at: str,
    ) -> int:
        self._conn.execute(
            """
            INSERT INTO log_gaps (
                boot_id, logd_id, first_seq, last_seq, after_at, before_at, detected_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (*key, first, last, after_at, before_at, detected_at),
        )
        return last - first + 1

    def _fill_log_gap(
        self, key: tuple[str, str], low: int, high: int, low_at: str, high_at: str
    ) -> int:
        gap = self._conn.execute(
            """
            SELECT * FROM log_gaps
            WHERE boot_id = ? AND logd_id = ? AND first_seq <= ? AND last_seq >= ?
            """,
            (*key, low, high),
        ).fetchone()
        if gap is None:  # Pruned in the meantime
            return 0
        self._conn.execute("DELETE FROM log_gaps WHERE id = ?", (gap["id"],))
        found = gap["detected_at"]
        if gap["first_seq"] < low:
            self._add_log_gap(
                key, gap["first_seq"], low - 1, gap["after_at"], low_at, found
            )
        if gap["last_seq"] > high:
            self._add_log_gap(
                key, high + 1, gap["last_seq"], high_at, gap["before_at"], found
            )
        return high - low + 1

    # --- Lines that also arrive over UDP ---

    def find_udp_lines(
        self, table: str, since: str, until: str
    ) -> list[tuple[int, datetime, str]]:
        """Return ``(id, time, raw_line)`` of lines that came with a syslog prefix."""
        assert table in ("dns_queries", "wifi_events")
        low, high = _parse_iso_dt(since), _parse_iso_dt(until)
        if low is None or high is None:
            return []
        margin = timedelta(seconds=UDP_MATCH_SECONDS)
        raw_line = DNS_RAW_LINE_SQL if table == "dns_queries" else "raw_line"
        with self._read_connection() as conn:
            rows = conn.execute(
                f"""
                SELECT id, timestamp, {raw_line} AS line FROM {table}
                WHERE timestamp >= ? AND timestamp <= ? AND line LIKE '<%'
                ORDER BY id
                """,
                ((low - margin).isoformat(), (high + margin).isoformat()),
            ).fetchall()
        times = ((row, _parse_iso_dt(row["timestamp"])) for row in rows)
        return [(int(r["id"]), at, str(r["line"])) for r, at in times if at]

    def claim_udp_line(self, table: str, row_id: int, message: str) -> None:
        """Mark a UDP row as also received in a batch, by dropping its syslog prefix."""
        assert table in ("dns_queries", "wifi_events")
        update = "UPDATE {} SET raw_line = ? WHERE id = ?"
        with self._lock:
            if table == "dns_queries":
                moved = self._conn.execute(
                    update.format("dns_raw_lines"), (message, row_id)
                ).rowcount
                if moved:
                    return
            self._conn.execute(update.format(table), (message, row_id))

    # --- For the dashboard ---

    def get_log_upload_status(
        self, *, hours: int = 24, limit: int = 100
    ) -> dict[str, Any]:
        """Describe recent uploads: each ``logd`` run, and the entries never received."""
        since = (utc_now() - timedelta(hours=hours)).isoformat()
        with self._read_connection() as conn:
            sources = conn.execute(
                """
                SELECT * FROM log_sources WHERE last_received_at >= ?
                ORDER BY last_received_at DESC, rowid DESC LIMIT ?
                """,
                (since, limit),
            ).fetchall()
            gaps = conn.execute(
                "SELECT * FROM log_gaps WHERE detected_at >= ? ORDER BY id DESC LIMIT ?",
                (since, limit),
            ).fetchall()
            missing = conn.execute(
                """
                SELECT COALESCE(SUM(last_seq - first_seq + 1), 0) AS n
                FROM log_gaps WHERE detected_at >= ?
                """,
                (since,),
            ).fetchone()["n"]
            reasons = [_gap_reason(conn, row) for row in gaps]
        return {
            "hours": hours,
            "last_batch_at": sources[0]["last_received_at"] if sources else None,
            "missing_entries": int(missing),
            "gaps": [
                {
                    **_public(row),
                    "missing": row["last_seq"] - row["first_seq"] + 1,
                    "reason": reason,
                }
                for row, reason in zip(gaps, reasons)
            ],
            "sources": [_public(row) for row in sources],
        }


def _gap_reason(conn: sqlite3.Connection, gap: sqlite3.Row) -> str | None:
    """Say why entries are missing, but only if the data shows it.

    - ``log_restarted``: they are the first ones of a new ``logd`` run
    - ``watchdog_off``: Watchdog's own WAN probes, which run every minute, stopped during
      this time. It was not running, or its computer was off or asleep.
    """
    if gap["first_seq"] == 0:
        return "log_restarted"
    after, before = _parse_iso_dt(gap["after_at"]), _parse_iso_dt(gap["before_at"])
    if after is None or before is None or before - after < 2 * _PROBE_MARGIN:
        return None

    def probed(start: datetime, end: datetime) -> bool:
        return (
            conn.execute(
                "SELECT 1 FROM wan_probes WHERE timestamp >= ? AND timestamp <= ? LIMIT 1",
                (start.isoformat(), end.isoformat()),
            ).fetchone()
            is not None
        )

    if probed(after - _PROBE_MARGIN, after + _PROBE_MARGIN) and not probed(
        after + _PROBE_MARGIN, before
    ):
        return "watchdog_off"
    return None


def _public(row: sqlite3.Row) -> dict[str, Any]:
    data = dict(row)
    data["first_id"] = printed_log_id(data.pop("first_seq"))
    data["last_id"] = printed_log_id(data.pop("last_seq"))
    return data


def _runs(
    ordered: Iterable[tuple[int, str]],
) -> list[tuple[tuple[int, str], tuple[int, str]]]:
    """Group sorted entries into ``(first, last)`` pairs of consecutive numbers."""
    runs: list[tuple[tuple[int, str], tuple[int, str]]] = []
    for entry in ordered:
        if runs and entry[0] == runs[-1][1][0] + 1:
            runs[-1] = (runs[-1][0], entry)
        else:
            runs.append((entry, entry))
    return runs
