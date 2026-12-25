"""Hourly DNS counts, so that the 24-hour and 7-day views do not read every row.

An hour is counted once it is over. Its counts are used only while ``dns_counted_hours``
says ``complete``. Triggers delete that mark in the same transaction as any change to the
hour's rows, whoever makes it, also version 0.8.0 or a manual edit. Unmarked hours are
read row by row, so results are always exact.
"""

from __future__ import annotations

import json
import logging
import sqlite3
import time
from collections.abc import Iterator, Sequence
from contextlib import contextmanager
from datetime import datetime, timedelta
from typing import NamedTuple

from app.db.maintenance import _stop_when_closed
from app.db.schema import utc_now

logger = logging.getLogger(__name__)

# Lines often arrive a little late. Counting an hour too early only means counting twice.
SETTLE_SECONDS = 120
# Rows written per transaction, and the pause after it, so that new logs get their turn.
WRITE_BATCH_ROWS = 500
WRITE_PAUSE_SECONDS = 0.005
HOUR_PAUSE_SECONDS = 0.05
# After every text, including timestamps that are not one: a range without an end.
END = "\U0010ffff"

_HOUR = "%Y-%m-%dT%H"
_IS_ERROR = "UPPER(rcode) IN ('NXDOMAIN', 'SERVFAIL', 'REFUSED')"
_IS_BLOCKED = "(LOWER(action) = 'blocked' OR UPPER(rcode) = 'BLOCKED')"
_OTHER = f"NOT ({_IS_ERROR}) AND NOT {_IS_BLOCKED}"


class Counts(NamedTuple):
    """A table with counts per hour. Views and the counting share its expressions."""

    table: str
    keys: dict[str, str]
    # Each is 1 for a row of `dns_queries` that counts, otherwise 0.
    counts: dict[str, str]
    where: str = "1"

    def rows_sql(self) -> str:
        """Every group of the complete hours after `:since`, and every row in `:raw`."""
        names = [*self.keys, *self.counts]
        rows = {**self.keys, **self.counts}
        return f"""(
            SELECT {', '.join(f'c.{name}' for name in names)}
            FROM dns_counted_hours h CROSS JOIN {self.table} c ON c.hour = h.hour
            WHERE h.hour >= :since AND h.state = 'complete'
            UNION ALL
            SELECT {', '.join(f'{rows[name]} AS {name}' for name in names)}
            FROM {RAW_ROWS_SQL}
            WHERE {self.where}
        )"""

    def hour_sql(self) -> str:
        """The counts of the rows from `:hour` until `:until`, for `insert_sql()`."""
        return f"""
            SELECT :hour, {', '.join(self.keys.values())},
                   {', '.join(f'SUM({count})' for count in self.counts.values())}
            FROM dns_queries
            WHERE timestamp >= :hour AND timestamp < :until AND {self.where}
            GROUP BY {', '.join(self.keys.values())}
        """

    def insert_sql(self) -> str:
        names = ["hour", *self.keys, *self.counts]
        return (
            f"INSERT INTO {self.table} ({', '.join(names)})"
            f" VALUES ({', '.join('?' * len(names))})"
        )


# `:raw` is a JSON list of `[since, until]`. `CROSS JOIN` keeps SQLite from starting with
# the big table.
RAW_ROWS_SQL = """json_each(:raw) r CROSS JOIN dns_queries q
    ON q.timestamp >= json_extract(r.value, '$[0]')
   AND q.timestamp < json_extract(r.value, '$[1]')"""

MINUTES = Counts(
    "dns_minute_counts",
    {"minute": "substr(timestamp, 1, 16)"},
    {
        "total": "1",
        "queries": "LOWER(action) = 'query'",
        "forwarded": f"{_OTHER} AND LOWER(action) = 'forwarded'",
        "cached": f"{_OTHER} AND LOWER(action) = 'cached'",
        "blocked": f"NOT ({_IS_ERROR}) AND {_IS_BLOCKED}",
        "errors": _IS_ERROR,
    },
)
DOMAINS = Counts(
    "dns_hourly_domains",
    {"domain": "domain", "domain_tag": "domain_tag"},
    {
        "total": "1",
        "queries": "action = 'query'",
        "blocked": "(action = 'blocked' OR rcode = 'BLOCKED')",
        "nxdomain": "UPPER(rcode) = 'NXDOMAIN'",
    },
)
CLIENTS = Counts(
    "dns_hourly_clients",
    {"client_mac": "client_mac", "client_ip": "client_ip", "query_type": "query_type"},
    {"total": "1", "queries": "action = 'query'"},
)
UPSTREAMS = Counts(
    "dns_hourly_upstreams",
    {"upstream": "upstream_or_reply"},
    {"forwarded": "1"},
    where="action = 'forwarded' AND upstream_or_reply != ''",
)
ALL_COUNTS = (MINUTES, DOMAINS, CLIENTS, UPSTREAMS)

# The analytics lists that come from DOMAINS: what is listed, which rows count (None: the
# column chosen by the caller), and the order of names with equal counts.
DOMAIN_LISTS = {
    "top_domains": ("domain", None, "ASC"),
    "top_blocked": ("domain", "blocked", "ASC"),
    "top_nxdomain": ("domain", "nxdomain", "ASC"),
    "domain_tags": ("domain_tag", None, "DESC"),
}


def domain_lists_sql(hits: str) -> str:
    """Return the top 15 of every list in one statement, which groups the counts once."""
    lists = [
        f"""
        SELECT * FROM (
            SELECT '{title}' AS list, {name} AS name, SUM({count or hits}) AS hits,
                   MAX(domain_tag) AS tag,
                   ROW_NUMBER() OVER (
                       ORDER BY SUM({count or hits}) DESC, {name} {order}
                   ) AS position
            FROM grouped WHERE {count or hits} AND {name} != ''
            GROUP BY {name}
        ) WHERE position <= 15
        """
        for title, (name, count, order) in DOMAIN_LISTS.items()
    ]
    return f"""
        WITH grouped AS MATERIALIZED (
            SELECT domain, domain_tag, {', '.join(f'SUM({c}) AS {c}' for c in DOMAINS.counts)}
            FROM {DOMAINS.rows_sql()}
            GROUP BY domain, domain_tag
        )
        {' UNION ALL '.join(lists)}
        ORDER BY list, position
    """


# The timeline: bucket numbers from `:start` (epoch) in steps of `:step` seconds. `:edges`
# are the minutes that a bucket starts in, whose rows are in `:raw`.
_BUCKET = "CAST((CAST(strftime('%s', {}) AS REAL) - :start) / :step AS INTEGER)"
TIMELINE_SQL = f"""
SELECT bucket_idx, {', '.join(f'SUM({name}) AS {name}' for name in MINUTES.counts)}
FROM (
    SELECT {_BUCKET.format('c.minute')} AS bucket_idx,
           {', '.join(f'c.{name}' for name in MINUTES.counts)}
    FROM dns_counted_hours h CROSS JOIN dns_minute_counts c ON c.hour = h.hour
    WHERE h.hour >= :since_hour AND h.state = 'complete'
      AND c.minute > substr(:since, 1, 16)
      AND c.minute NOT IN (SELECT value FROM json_each(:edges))
    UNION ALL
    SELECT {_BUCKET.format('timestamp')},
           {', '.join(MINUTES.counts.values())}
    FROM {RAW_ROWS_SQL}
    WHERE strftime('%s', timestamp) IS NOT NULL
)
GROUP BY bucket_idx
"""

# An hour's range covers all text from `hour` until `until`, so odd timestamps such as
# `2026-01-01 05:00` belong to one as well. If the minute SQLite reads from a timestamp is
# not the one it starts with, the counts cannot stand for the row.
_HAS_ODD_TIMESTAMPS_SQL = """
SELECT EXISTS (
    SELECT 1 FROM dns_queries WHERE timestamp >= :hour AND timestamp < :until
      AND strftime('%Y-%m-%dT%H:%M', timestamp) IS NOT substr(timestamp, 1, 16)
)
"""


def hour_of(timestamp: str) -> str | None:
    """Return the UTC hour that a stored timestamp starts with, or None if it does not."""
    hour = timestamp[:13]
    try:
        return hour if datetime.fromisoformat(hour).strftime(_HOUR) == hour else None
    except ValueError:
        return None


def next_hour(hour: str) -> str:
    return (datetime.fromisoformat(hour) + timedelta(hours=1)).strftime(_HOUR)


class DnsHoursMixin:
    """Repository methods that keep and use the hourly DNS counts."""

    @contextmanager
    def _dns_counts_since(
        self, since: str, bucket_starts: Sequence[str] = ()
    ) -> Iterator[tuple[sqlite3.Connection, dict[str, object]]]:
        """Yield a connection and the values for `rows_sql()` or `TIMELINE_SQL`.

        Everything read in the block is from the same moment, so marks, counts, and rows
        fit together.
        """
        first = since[:13] if bucket_starts else since
        with self._read_snapshot() as conn:
            hours = conn.execute(
                """
                SELECT hour, until FROM dns_counted_hours
                WHERE hour >= ? AND state = 'complete' ORDER BY hour
                """,
                (first,),
            ).fetchall()
            raw: list[tuple[str, str]] = []
            position = since
            for hour, until in hours:
                if position < hour:
                    raw.append((position, hour))
                position = until
            raw.append((position, END))
            complete = {hour for hour, _ in hours}
            edges = [start[:16] for start in bucket_starts]
            raw += [(max(m, since), m + END) for m in edges if m[:13] in complete]
            yield conn, {
                "since": since,
                "since_hour": first,
                "raw": json.dumps(raw),
                "edges": json.dumps(edges),
            }

    @_stop_when_closed
    def count_dns_hours(self) -> int:
        """Count finished hours that are not counted yet, and return how many.

        Run it in the background. The newest hours come first, as more views need them.
        Interrupted, or if rows change meanwhile, the next run counts the hour again.
        """
        started = time.monotonic()
        counted = 0
        for hour in reversed(self._uncounted_hours()):
            try:
                counted += self._count_dns_hour(hour)
            except sqlite3.Error:
                if self._closed:
                    raise
                # Its rows are read instead. The next run tries again.
                logger.exception("Failed to count the DNS history of %s", hour)
            time.sleep(HOUR_PAUSE_SECONDS)
        if counted > 1:
            logger.info(
                "Counted %d hours of DNS history in %.1f s",
                counted,
                time.monotonic() - started,
            )
        return counted

    def _uncounted_hours(self) -> list[str]:
        """Return the finished hours that have rows but no counts, oldest first."""
        end = (utc_now() - timedelta(seconds=SETTLE_SECONDS)).strftime(_HOUR)
        found: list[str] = []
        with self._read_snapshot() as conn:
            counted = conn.execute(
                "SELECT hour, until FROM dns_counted_hours WHERE state != 'counting' ORDER BY hour"
            ).fetchall()
            position = ""
            for hour, until in [*counted, (end, end)]:
                while position < min(hour, end):
                    first = conn.execute(
                        "SELECT MIN(timestamp) FROM dns_queries WHERE timestamp >= ? AND timestamp < ?",
                        (position, min(hour, end)),
                    ).fetchone()[0]
                    if first is None:
                        break
                    start = hour_of(first)
                    if start is not None:
                        found.append(start)
                    # Step over a timestamp that starts with no hour. It belongs to an
                    # hour that has a mark or is found through its other rows, or is read.
                    position = next_hour(start) if start else first + " "
                position = max(position, until)
        return found

    def _count_dns_hour(self, hour: str) -> bool:
        """Count one hour. Return False if its rows changed meanwhile or are gone.

        Reading takes longest, so it does not hold the write lock. The `counting` mark is
        committed before the rows are read. Any later change deletes it, and without it
        nothing is written. So a `complete` mark always stands for the rows of its hour.
        """
        window = {"hour": hour, "until": next_hour(hour)}
        with self.dns_count_lock:
            with self._lock:
                self._conn.execute(
                    "INSERT OR REPLACE INTO dns_counted_hours VALUES (:hour, :until, 'counting')",
                    window,
                )
            with self._read_snapshot() as conn:
                odd = conn.execute(_HAS_ODD_TIMESTAMPS_SQL, window).fetchone()[0]
                counts = [
                    (kind, [] if odd else conn.execute(kind.hour_sql(), window).fetchall())
                    for kind in ALL_COUNTS
                ]
            for kind, rows in counts:
                delete = (f"DELETE FROM {kind.table} WHERE hour = :hour", [window])
                if not self._write_counts(hour, *delete):
                    return False
                for start in range(0, len(rows), WRITE_BATCH_ROWS):
                    batch = rows[start : start + WRITE_BATCH_ROWS]
                    if not self._write_counts(hour, kind.insert_sql(), batch):
                        return False
            if not odd and not counts[0][1]:
                # Retention deleted the rows since the hour was found. Nothing would ever
                # clear a mark without rows.
                self._write_counts(
                    hour, "DELETE FROM dns_counted_hours WHERE hour = :hour", [window]
                )
                return False
            return self._write_counts(
                hour,
                "UPDATE dns_counted_hours SET state = ? WHERE hour = ?",
                [("odd" if odd else "complete", hour)],
            )

    def _write_counts(self, hour: str, sql: str, values: Sequence[object]) -> bool:
        """Write in a short transaction, unless the hour's `counting` mark is gone."""
        with self.write_transaction():
            counting = self._conn.execute(
                "SELECT 1 FROM dns_counted_hours WHERE hour = ? AND state = 'counting'",
                (hour,),
            ).fetchone()
            if counting:
                self._conn.executemany(sql, values)
        time.sleep(WRITE_PAUSE_SECONDS)
        return counting is not None

    @_stop_when_closed
    def delete_unmarked_counts(self) -> int:
        """Delete the counts of hours without a mark, and return the number of hours.

        They are never read. Retention leaves them when it deletes rows, also in version
        0.8.0 or if interrupted. An hour that still has rows is counted again.
        """
        hours: set[str] = set()
        with self._read_snapshot() as conn:
            for kind in ALL_COUNTS:
                rows = conn.execute(
                    f"""
                    WITH RECURSIVE hours(hour) AS (
                        SELECT MIN(hour) FROM {kind.table}
                        UNION ALL
                        SELECT (SELECT MIN(hour) FROM {kind.table} WHERE hour > hours.hour)
                        FROM hours WHERE hours.hour IS NOT NULL
                    )
                    SELECT hour FROM hours
                    WHERE hour IS NOT NULL AND hour NOT IN (SELECT hour FROM dns_counted_hours)
                    """
                )
                hours.update(hour for (hour,) in rows)
        for hour in sorted(hours):
            for kind in ALL_COUNTS:
                with self._lock:
                    # Checks again: the hour may just have been marked for counting.
                    self._conn.execute(
                        f"""
                        DELETE FROM {kind.table} WHERE hour = :hour AND NOT EXISTS (
                            SELECT 1 FROM dns_counted_hours WHERE hour = :hour
                        )
                        """,
                        {"hour": hour},
                    )
            time.sleep(WRITE_PAUSE_SECONDS)
        return len(hours)
