"""Batches of numbered router log entries: ``POST /api/ingest/logs``.

The router polls its in-RAM log (``logd``) and uploads new entries. ``logd`` numbers them
from 0, so resent entries are stored once and missing ones are noticed.

Request
-------
::

    POST /api/ingest/logs?boot=<id>&logd=<id>&now=<seconds>&uptime=<seconds>

======  ==============================================================================
boot    ``/proc/sys/kernel/random/boot_id``
logd    process ID of ``logd``. Optionally followed by ``-`` and its start time (field 22
        of ``/proc/<pid>/stat``), in case a restarted ``logd`` gets the same process ID.
now     ``date +%s`` on the router, taken right before *this* upload
uptime  first number of ``/proc/uptime``, taken at the same time
======  ==============================================================================

The body is output of ``ubus call log read '{"lines":N,"stream":false}'``, unchanged, with
or without ``-S``. Any part of it that starts and ends between two entries works too, with
or without the surrounding ``{"log": [`` and ``]}`` and the comma after the last entry. In
the indented form, each entry is exactly 7 lines and the first one starts on line 3, so
``sed -n '3,3502p'`` is a valid upload of the first 500. The content type is ignored.

At most ``MAX_ENTRIES`` entries and 4 MB. Do not filter entries: a missing number is
recorded as a gap. An empty body stores nothing and returns ``last_id``.

Reply
-----
``200`` with, among others, ``{"last_id": 1234, ...}``. ``last_id`` is the highest entry
number stored for this ``boot`` and ``logd``, printed like ``ubus`` prints it (a signed
32-bit number, so -2147483648 follows 2147483647), or ``null`` if there is none yet.

- ``200`` means that every entry in the body was dealt with. Go on with the next part, even
  if ``last_id`` did not change: then the entries were repeats or unusable.
- Anything else, or no reply: stop, and send the same entries again at the next poll.
  Everything that was already stored is skipped. ``503`` means busy or out of disk space.
- Send parts in order. If the router's log does not contain ``last_id``, send all of it.

Crashes
-------
Entries are stored ``CHUNK_ENTRIES`` at a time. Each transaction holds the lines, the alerts
they cause, and the progress marker. After a crash, a resent batch continues exactly where
the last one ended. Only a notification sent just before the crash may be missing.
"""

from __future__ import annotations

import json
import logging
import re
import sqlite3
import time
from collections import defaultdict
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from functools import partial
from typing import TYPE_CHECKING, Any

from app.db import WatchdogDB
from app.db.log_batches import UDP_MATCH_SECONDS, printed_log_id
from app.ingest import (
    CollectorStats,
    ParsedDnsLine,
    ParsedHostapdEvent,
    bare_syslog_message,
    parse_dnsmasq_line,
    parse_hostapd_line,
    store_dns_line,
    store_wifi_event,
)
from app.rules import _emit_alert_sse

if TYPE_CHECKING:
    from app.cache import SingleFlightTTLCache
    from app.sse import SSEHub

logger = logging.getLogger(__name__)

MAX_ENTRIES = 4000
# Entries per transaction. Other writers wait while one runs.
CHUNK_ENTRIES = 100
# Pause between transactions, because Python locks do not favor whoever waited longest.
CHUNK_PAUSE_SECONDS = 0.002
# One log read holds consecutive entries. Numbers further apart than this are damaged.
MAX_ID_DISTANCE = 100_000
# Router and host clocks may differ this much before entry times are corrected.
CLOCK_TOLERANCE_MS = 60_000
SOURCE_SYSLOG = 1  # 0 is the kernel, 2 is logd itself

_WRAPPER_START_RE = re.compile(r'\s*\{\s*"log"\s*:\s*\[')
_SEPARATOR_RE = re.compile(r"[\s,]*")
_WRAPPER_END_RE = re.compile(r"[\s,]*\]?\s*\}?\s*$")
# Quotes inside a message are escaped, so this only matches where an entry starts.
_ENTRY_START_RE = re.compile(r'\{\s*"msg"\s*:')
_DECODER = json.JSONDecoder(strict=False)


class TooManyEntriesError(ValueError):
    """The batch has more than ``MAX_ENTRIES`` entries. Nothing was stored."""


@dataclass
class LogEntry:
    log_id: int  # Unsigned 32-bit
    time_ms: int | None
    message: str | None  # None if unusable. The number still counts as received.
    source: int


def _integer(value: Any, low: int, high: int) -> int | None:
    if isinstance(value, int) and not isinstance(value, bool) and low <= value <= high:
        return value
    return None


def _read_entry(raw: Any) -> LogEntry | None:
    if not isinstance(raw, dict):
        return None
    # ubus prints unsigned fields as signed.
    log_id = _integer(raw.get("id"), -(2**31), 2**32 - 1)
    if log_id is None:
        return None
    message, source = raw.get("msg"), _integer(raw.get("source"), 0, 255)
    usable = isinstance(message, str) and source is not None
    return LogEntry(
        log_id=log_id % 2**32,
        time_ms=_integer(raw.get("time"), 0, 2**53),
        # JSON can escape half a character, which SQLite refuses.
        message=message.encode("utf-8", "replace").decode() if usable else None,
        source=source or 0,
    )


def parse_log_entries(body: bytes) -> tuple[list[LogEntry], int]:
    """Return the entries and how many pieces of the body had no usable number.

    A damaged entry, or one cut off at the end, does not affect the others.
    """
    text = body.decode("utf-8", errors="replace")  # Messages may hold any bytes
    entries: list[LogEntry] = []
    rejected = 0
    wrapper = _WRAPPER_START_RE.match(text)
    position = wrapper.end() if wrapper else 0
    while True:
        position = _SEPARATOR_RE.match(text, position).end()
        if position == len(text) or _WRAPPER_END_RE.match(text, position):
            return entries, rejected
        if len(entries) + rejected >= MAX_ENTRIES:
            raise TooManyEntriesError
        entry = None
        try:
            raw, end = _DECODER.raw_decode(text, position)
            entry = _read_entry(raw)
        except (ValueError, RecursionError):
            following = _ENTRY_START_RE.search(text, position + 1)
            end = following.start() if following else len(text)
        if entry is None:
            rejected += 1
        else:
            entries.append(entry)
        position = end


def _signed32(value: int) -> int:
    return (value + 2**31) % 2**32 - 2**31


def number_entries(
    entries: Sequence[LogEntry], source: dict[str, Any] | None
) -> tuple[dict[int, LogEntry], int]:
    """Continue the 32-bit IDs past their wrap. Returns entries by number, and rejects."""
    if not entries:
        return {}, 0
    # The number closest to one already known, in either direction. Without one, take it
    # from the middle, where a single damaged entry cannot be the reference.
    near = (
        int(source["last_seq"])
        if source
        else sorted(entry.log_id for entry in entries)[len(entries) // 2]
    )
    seqs = [near + _signed32(entry.log_id - near) for entry in entries]
    middle = sorted(seqs)[len(seqs) // 2]
    lowest = int(source["first_seq"]) - MAX_ID_DISTANCE if source else None
    numbered: dict[int, LogEntry] = {}
    rejected = 0
    for seq, entry in zip(seqs, entries):
        if abs(seq - middle) > MAX_ID_DISTANCE or (lowest is not None and seq < lowest):
            rejected += 1
        else:
            numbered.setdefault(seq, entry)
    return numbered, rejected


def correct_times(
    times: Sequence[int | None],
    *,
    router_now_ms: int,
    uptime_ms: int,
    received_ms: int,
    known_offset_ms: int | None = None,
) -> tuple[list[int], int | None]:
    """Convert entry times to the host's clock. All values are in milliseconds.

    - If the router's clock is wrong now, all its times are wrong by the same amount.
    - Times from before the router started, or after its current time, were written before
      its clock was set, usually by NTP. Such a run of entries is moved as a whole, so it
      keeps its spacing: by the offset known from earlier batches, or else so that it ends
      at the next entry with a good time, or else so that it starts when the router did.

    Every result is between the router's start and ``received_ms``. Also returns the offset
    used, if any, for later batches.
    """
    skew = received_ms - router_now_ms
    if abs(skew) <= CLOCK_TOLERANCE_MS:
        skew = 0
    offset = skew or None
    earliest = router_now_ms - uptime_ms - CLOCK_TOLERANCE_MS
    latest = router_now_ms + CLOCK_TOLERANCE_MS
    started = min(received_ms, router_now_ms - uptime_ms + skew)
    result = [
        t + skew if t is not None and earliest <= t <= latest else None for t in times
    ]

    index = 0
    while index < len(result):
        if result[index] is not None:
            index += 1
            continue
        end = index
        while end < len(result) and result[end] is None:
            end += 1
        following = result[end] if end < len(result) else None
        limit = received_ms if following is None else following
        known = [t for t in times[index:end] if t is not None]
        shift = 0
        if known:
            shifts = [] if known_offset_ms is None else [known_offset_ms]
            if following is not None or known[0] > latest:
                shifts.append(limit - known[-1])
            else:
                shifts.append(started - known[0])
            shift = next(
                (
                    s
                    for s in shifts
                    if started - CLOCK_TOLERANCE_MS <= known[0] + s
                    and known[-1] + s <= limit + CLOCK_TOLERANCE_MS
                ),
                shifts[-1],
            )
            offset = known_offset_ms = shift
        previous = result[index - 1] if index else None
        for i in range(index, end):
            t = times[i]
            if t is not None:
                previous = t + shift
            elif previous is None:
                previous = known[0] + shift if known else limit
            result[i] = previous
        index = end

    return [min(max(t, started), received_ms) for t in result], offset  # type: ignore[type-var]


def _iso(ms: int) -> str:
    return (
        datetime.fromtimestamp(ms / 1000, tz=timezone.utc)
        .replace(microsecond=0)
        .isoformat()
    )


Parsed = ParsedDnsLine | ParsedHostapdEvent | None


def _parse(entry: LogEntry) -> Parsed:
    """Parse a log message. It starts with the program's name, unlike a UDP line."""
    if entry.message is None or entry.source != SOURCE_SYSLOG:
        return None
    message = entry.message.strip()
    if bare_syslog_message(message) != message:  # Another program quoting such a line
        return None
    if message.startswith("dnsmasq"):
        return parse_dnsmasq_line(message)
    return parse_hostapd_line(message)


def _shift_iso(timestamp: str, delta_ms: int) -> str | None:
    if not delta_ms:
        return None
    try:
        return (
            datetime.fromisoformat(timestamp) + timedelta(milliseconds=delta_ms)
        ).isoformat()
    except (OverflowError, ValueError):
        return None


class _UDPCopies:
    """Rows that UDP already stored for the lines about to be stored."""

    def __init__(
        self,
        db: WatchdogDB,
        lines: Sequence[tuple[str, Parsed]],
        *,
        clock_skew_ms: int = 0,
    ) -> None:
        self._db = db
        self._clock_skew_ms = clock_skew_ms
        self._rows: dict[tuple[str, str], list[tuple[int, datetime]]] = defaultdict(list)
        for table, kind in (
            ("dns_queries", ParsedDnsLine),
            ("wifi_events", ParsedHostapdEvent),
        ):
            times = [at for at, parsed in lines if isinstance(parsed, kind)]
            if not times:
                continue
            low, high = min(times), max(times)
            windows = [(low, high)]
            if clock_skew_ms:
                alt_low = _shift_iso(low, -clock_skew_ms)
                alt_high = _shift_iso(high, -clock_skew_ms)
                if alt_low and alt_high:
                    windows.append((alt_low, alt_high))
            seen_ids: set[int] = set()
            for since, until in windows:
                for row_id, at, raw in db.find_udp_lines(table, since, until):
                    if row_id in seen_ids:
                        continue
                    seen_ids.add(row_id)
                    message = bare_syslog_message(raw)
                    if message:
                        self._rows[table, message].append((row_id, at))

    def claim(self, table: str, message: str, timestamp: str) -> bool:
        """Return True, once per UDP row, if UDP already stored this line."""
        rows = self._rows.get((table, message))
        if not rows:
            return False
        at = datetime.fromisoformat(timestamp)
        alt_at: datetime | None = None
        if self._clock_skew_ms:
            try:
                alt_at = at - timedelta(milliseconds=self._clock_skew_ms)
            except OverflowError:
                alt_at = None
        for index, (row_id, row_at) in enumerate(rows):
            if abs((row_at - at).total_seconds()) <= UDP_MATCH_SECONDS or (
                alt_at is not None
                and abs((row_at - alt_at).total_seconds()) <= UDP_MATCH_SECONDS
            ):
                self._db.claim_udp_line(table, row_id, message)
                del rows[index]
                return True
        return False


def ingest_log_batch(
    db: WatchdogDB,
    body: bytes,
    *,
    boot_id: str,
    logd_id: str,
    address: str,
    router_now_ms: int,
    uptime_ms: int,
    received_ms: int,
    webhook_url: str = "",
    webhook_format: str = "generic",
    stats: CollectorStats | None = None,
    sse_hub: SSEHub | None = None,
    read_cache: SingleFlightTTLCache | None = None,
) -> dict[str, Any] | None:
    """Store a batch and return the reply, or None if another batch is being stored.

    Raises ``sqlite3.Error`` if the database cannot be written. What was stored
    until then stays, and the router sends the rest again.
    """
    if not db.log_batch_lock.acquire(blocking=False):
        return None
    try:
        entries, rejected = parse_log_entries(body)
        source = db.get_log_source(boot_id, logd_id)
        numbered, misnumbered = number_entries(entries, source)
        rejected += misnumbered
        order = sorted(numbered)
        raw_skew_ms = received_ms - router_now_ms
        applied_skew_ms = raw_skew_ms if abs(raw_skew_ms) > CLOCK_TOLERANCE_MS else 0
        times, offset = correct_times(
            [numbered[seq].time_ms for seq in order],
            router_now_ms=router_now_ms,
            uptime_ms=uptime_ms,
            received_ms=received_ms,
            known_offset_ms=source["clock_offset_ms"] if source else None,
        )
        new = db.filter_new_log_seqs(source, order)
        waiting = [
            (seq, _iso(ms), numbered[seq]) for seq, ms in zip(order, times) if seq in new
        ]
        rejected += sum(entry.message is None for _, _, entry in waiting)
        totals = {
            "new": len(waiting),
            "repeated": len(entries) - misnumbered - len(waiting),
            "rejected": rejected,
            "missing": 0,
            "ingested": 0,
            "wifi_events": 0,
            "udp_copies": 0,
            "alerts_created": 0,
        }
        # Always once, also without new entries, to record that the router is uploading.
        for start in range(0, len(waiting) or 1, CHUNK_ENTRIES):
            if start:
                time.sleep(CHUNK_PAUSE_SECONDS)
            chunk = [
                (seq, at, _parse(entry))
                for seq, at, entry in waiting[start : start + CHUNK_ENTRIES]
            ]
            counts, latest, wifi_changed = _store_chunk(
                db,
                chunk,
                source_fields={
                    "boot_id": boot_id,
                    "logd_id": logd_id,
                    "address": address,
                    "rejected": 0 if start else rejected,
                    "clock_offset_ms": offset,
                },
                clock_skew_ms=applied_skew_ms,
                webhook_url=webhook_url,
                webhook_format=webhook_format,
                sse_hub=sse_hub,
                read_cache=read_cache,
            )
            for name, value in counts.items():
                totals[name] += value
            # Same reporting as for UDP lines, after the rows are visible to readers.
            if stats is not None and counts["ingested"]:
                stats.record_syslog(counts["ingested"], at=latest)
            if sse_hub is not None and wifi_changed:
                sse_hub.publish("telemetry", reason="wifi_event")
        source = db.get_log_source(boot_id, logd_id)
        last_id = printed_log_id(source["last_seq"]) if source else None
        return {"last_id": last_id, **totals}
    finally:
        db.log_batch_lock.release()


def _store_chunk(
    db: WatchdogDB,
    chunk: Sequence[tuple[int, str, Parsed]],
    *,
    source_fields: dict[str, Any],
    clock_skew_ms: int = 0,
    webhook_url: str,
    webhook_format: str,
    sse_hub: SSEHub | None,
    read_cache: SingleFlightTTLCache | None,
) -> tuple[dict[str, int], str | None, bool]:
    counts = dict.fromkeys(
        ("missing", "ingested", "wifi_events", "udp_copies", "alerts_created", "rejected"),
        0,
    )
    notify = {"webhook_url": webhook_url, "webhook_format": webhook_format}
    times: list[str] = []
    with db.write_transaction():
        copies = _UDPCopies(
            db,
            [(at, parsed) for _, at, parsed in chunk],
            clock_skew_ms=clock_skew_ms,
        )
        for seq, at, parsed in chunk:
            if parsed is None:
                continue
            is_dns = isinstance(parsed, ParsedDnsLine)
            table = "dns_queries" if is_dns else "wifi_events"
            try:
                with db.savepoint():
                    if copies.claim(table, parsed.raw_line, at):
                        counts["udp_copies"] += 1
                        continue
                    if is_dns:
                        alerts = store_dns_line(db, parsed, at, **notify)
                    else:
                        alerts, _ = store_wifi_event(db, parsed, at, **notify)
                    for alert in alerts:
                        db.after_commit(
                            partial(_emit_alert_sse, sse_hub, alert, read_cache=read_cache)
                        )
            except Exception as exc:
                if isinstance(exc, sqlite3.Error) and not isinstance(
                    exc, (sqlite3.DataError, sqlite3.IntegrityError)
                ):
                    raise  # The database, not this entry: let the router try again
                # Skip it, or the router would send it again forever.
                logger.exception("Skipped a router log entry that could not be stored")
                counts["rejected"] += 1
                continue
            counts["ingested"] += 1
            counts["wifi_events"] += not is_dns
            counts["alerts_created"] += len(alerts)
            times.append(at)
            db.recent_batch_lines.add(
                parsed.raw_line,
                at,
                alt_timestamp=_shift_iso(at, -clock_skew_ms),
            )
        source_fields["rejected"] += counts["rejected"]
        counts["missing"] = db.record_log_entries(
            entries=[(seq, at) for seq, at, _ in chunk], **source_fields
        )
    return counts, max(times, default=None), counts["wifi_events"] > 0
