"""Retention pruning, stale alert auto-expiry, WAL truncation, and conditional VACUUM."""

from __future__ import annotations

import functools
import logging
import sqlite3
import time
from collections.abc import Callable
from datetime import datetime, timedelta, timezone
from pathlib import Path

from app.db.schema import (
    CREATE_RCODE_INDEX_SQL,
    RAW_LINE_HOURS,
    RCODE_INDEX,
    OPENWRT_UPDATE_RULE_ID,
    DEFAULT_APP_SETTINGS,
    WIREGUARD_DAILY_RETENTION_DAYS,
    WIREGUARD_RAW_RETENTION_DAYS,
    utc_now,
)

logger = logging.getLogger(__name__)

# Rows deleted per transaction, and the pause after it, so that new logs get their turn.
PRUNE_BATCH_ROWS = 1000
PRUNE_PAUSE_SECONDS = 0.005
# Rows read at a time before the index is built.
READ_AHEAD_ROWS = 50_000


def _stop_when_closed(method: Callable[..., int]) -> Callable[..., int]:
    """End background work quietly, with 0, once the database is closed on shutdown.

    The app does not wait for it. The next start does what is left.
    """

    @functools.wraps(method)
    def wrapper(self: MaintenanceMixin, *args: object, **kwargs: object) -> int:
        try:
            return method(self, *args, **kwargs)
        except sqlite3.ProgrammingError:
            if self._closed:
                return 0
            raise

    return wrapper


class MaintenanceMixin:
    """Repository methods for SQLite size reporting, retention pruning, and WAL/VACUUM maintenance."""

    def get_db_size_bytes(self) -> int:
        total = 0
        for suffix in ("", "-wal", "-shm"):
            p = Path(f"{self.db_path}{suffix}")
            try:
                if p.exists():
                    total += p.stat().st_size
            except OSError:
                continue
        return total

    def auto_expire_stale_alerts(
        self,
        *,
        max_age_hours: int | None = None,
        now: datetime | None = None,
    ) -> int:
        """Auto-acknowledge open ``normal`` and ``worth_a_look`` alerts older than ``max_age_hours``.

        Leaves ``suspicious`` and ``openwrt_update`` alerts open for explicit review. ``max_age_hours <= 0`` disables expiry.
        """
        if max_age_hours is None:
            cfg = self.get_settings()
            try:
                hours = max(
                    0,
                    int(
                        cfg.get(
                            "alert_auto_expire_hours",
                            DEFAULT_APP_SETTINGS["alert_auto_expire_hours"],
                        )
                    ),
                )
            except (TypeError, ValueError):
                hours = int(DEFAULT_APP_SETTINGS["alert_auto_expire_hours"])
        else:
            hours = max(0, int(max_age_hours))

        if hours <= 0:
            return 0

        now_dt = now if now is not None else utc_now()
        if now_dt.tzinfo is None:
            now_dt = now_dt.replace(tzinfo=timezone.utc)
        cutoff = (now_dt - timedelta(hours=hours)).replace(microsecond=0).isoformat()
        with self._lock:
            cur = self._conn.execute(
                """
                UPDATE alerts
                SET status = 'acknowledged'
                WHERE status = 'open'
                  AND severity IN ('normal', 'worth_a_look')
                  AND last_seen_at < ?
                  AND rule_id != ?
                """,
                (cutoff, OPENWRT_UPDATE_RULE_ID),
            )
            expired = cur.rowcount
        if expired > 0:
            logger.info(
                "Auto-expired %d stale open alerts older than %dh", expired, hours
            )
        return expired

    def _delete_in_batches(self, table: str, where: str, order: str, value: object) -> int:
        """Delete the rows that match, oldest first, in short transactions."""
        deleted = 0
        while True:
            with self._lock:
                count = self._conn.execute(
                    f"""
                    DELETE FROM {table} WHERE id IN (
                        SELECT id FROM {table} WHERE {where} ORDER BY {order} LIMIT ?
                    )
                    """,
                    (value, PRUNE_BATCH_ROWS),
                ).rowcount
            deleted += count
            if count < PRUNE_BATCH_ROWS:
                return deleted
            time.sleep(PRUNE_PAUSE_SECONDS)

    def _prune_raw_lines(self, now: datetime) -> int:
        """Delete the original DNS lines from before the last ``RAW_LINE_HOURS``.

        By row ID, which frees whole pages for new rows. A line that arrived late stays
        until its neighbors go. A row whose time is over a day ahead does not hold older
        ones back. A smaller lead counts as recent: clocks differ a little, and new rows
        can arrive after ``now`` was read.
        """
        since = (now - timedelta(hours=RAW_LINE_HOURS)).isoformat()
        until = (now + timedelta(hours=24)).isoformat()
        with self._read_connection() as conn:
            first_kept = conn.execute(
                """
                SELECT COALESCE(
                    (SELECT MIN(+id) FROM dns_queries WHERE timestamp >= ? AND timestamp <= ?),
                    (SELECT MAX(id) + 1 FROM dns_raw_lines),
                    0
                )
                """,
                (since, until),
            ).fetchone()[0]
        return self._delete_in_batches("dns_raw_lines", "id < ?", "id", first_kept)

    @_stop_when_closed
    def upgrade_rcode_index(self) -> int:
        """Replace the ``rcode`` index of Watchdog 0.8.0 and older with a smaller one.

        Run it in the background after startup. Building the index makes new logs wait, so
        the table is read into the system's cache first, which does not. If interrupted,
        the next start does what is left. Until then, reads use the old index.
        """
        with self._read_connection() as conn:
            indexes = {r["name"] for r in conn.execute("PRAGMA index_list(dns_queries)")}
            first, last = conn.execute(
                "SELECT (SELECT MIN(id) FROM dns_queries), (SELECT MAX(id) FROM dns_queries)"
            ).fetchone()
        if RCODE_INDEX not in indexes:
            for start in range(first or 0, (last or 0) + 1, READ_AHEAD_ROWS):
                with self._read_connection() as conn:
                    conn.execute(
                        "SELECT COUNT(*) FROM dns_queries WHERE id >= ? AND id < ?",
                        (start, start + READ_AHEAD_ROWS),
                    ).fetchone()
            self._change_index(CREATE_RCODE_INDEX_SQL)
        if "idx_dns_queries_rcode" in indexes:
            self._change_index("DROP INDEX IF EXISTS idx_dns_queries_rcode")
        return 0

    def _change_index(self, sql: str) -> None:
        with self._lock:
            started = time.monotonic()
            self._conn.execute(sql)
            logger.info("Changed a DNS index in %.1f s", time.monotonic() - started)

    @_stop_when_closed
    def prune_old_records(
        self,
        retention_days: int,
        *,
        wg_raw_retention_days: int = WIREGUARD_RAW_RETENTION_DAYS,
        wg_daily_retention_days: int = WIREGUARD_DAILY_RETENTION_DAYS,
    ) -> int:
        """Delete old rows and return the number of DNS rows deleted.

        Original DNS lines go after ``RAW_LINE_HOURS``, even if ``retention_days`` is 0,
        which keeps everything else.
        """
        now = utc_now()
        raw_deleted = self._prune_raw_lines(now)
        if retention_days <= 0:
            return 0
        self.auto_expire_stale_alerts(now=now)
        cutoff = (now - timedelta(days=retention_days)).isoformat()
        wg_raw_cutoff = (now - timedelta(days=max(1, wg_raw_retention_days))).isoformat()
        wg_daily_days = max(retention_days, max(30, wg_daily_retention_days))
        wg_daily_cutoff_day = (now - timedelta(days=wg_daily_days)).strftime("%Y-%m-%d")
        deleted = self._delete_in_batches(
            "dns_queries", "timestamp < ?", "timestamp", cutoff
        )
        if deleted:
            self.delete_unmarked_counts()
        with self._lock:
            extra_deleted = raw_deleted
            extra_deleted += self._conn.execute(
                "DELETE FROM device_domains WHERE last_seen < ?", (cutoff,)
            ).rowcount
            extra_deleted += self._conn.execute(
                "DELETE FROM device_addresses WHERE last_seen < ?", (cutoff,)
            ).rowcount
            extra_deleted += self._conn.execute(
                "DELETE FROM device_events WHERE created_at < ?", (cutoff,)
            ).rowcount
            extra_deleted += self._conn.execute(
                """
                DELETE FROM alerts
                WHERE status = 'acknowledged' AND last_seen_at < ? AND rule_id != ?
                """,
                (cutoff, OPENWRT_UPDATE_RULE_ID),
            ).rowcount
            extra_deleted += self._conn.execute(
                "DELETE FROM mute_rules WHERE expires_at IS NOT NULL AND expires_at < ?",
                (cutoff,),
            ).rowcount
            extra_deleted += self._conn.execute(
                "DELETE FROM router_snapshots WHERE timestamp < ?", (cutoff,)
            ).rowcount
            extra_deleted += self._conn.execute(
                "DELETE FROM wifi_events WHERE timestamp < ?", (cutoff,)
            ).rowcount
            extra_deleted += self._conn.execute(
                "DELETE FROM wifi_roaming_events WHERE timestamp < ?", (cutoff,)
            ).rowcount
            extra_deleted += self._conn.execute(
                "DELETE FROM wifi_signal_history WHERE timestamp < ?", (cutoff,)
            ).rowcount
            extra_deleted += self._conn.execute(
                "DELETE FROM wan_probes WHERE timestamp < ?", (cutoff,)
            ).rowcount
            extra_deleted += self._conn.execute(
                "DELETE FROM service_checks WHERE timestamp < ?", (cutoff,)
            ).rowcount
            extra_deleted += self._conn.execute(
                "DELETE FROM wan_outages WHERE ended_at IS NOT NULL AND ended_at < ?",
                (cutoff,),
            ).rowcount
            extra_deleted += self._conn.execute(
                "DELETE FROM log_gaps WHERE detected_at < ?", (cutoff,)
            ).rowcount
            extra_deleted += self._conn.execute(
                "DELETE FROM log_sources WHERE last_received_at < ?", (cutoff,)
            ).rowcount
            extra_deleted += self._conn.execute(
                "DELETE FROM wireguard_series_raw WHERE timestamp < ?",
                (wg_raw_cutoff,),
            ).rowcount
            extra_deleted += self._conn.execute(
                "DELETE FROM wireguard_series_daily WHERE day < ?",
                (wg_daily_cutoff_day,),
            ).rowcount
            if deleted > 0 or extra_deleted > 0:
                self._run_post_prune_maintenance()
        # Flush buffered time-of-week baselines during periodic maintenance without
        # pruning them, preserving long-term seasonal baselines past raw log retention.
        self.query_baselines.flush()
        return deleted

    def _checkpoint_wal_truncate(self) -> bool:
        """Run ``PRAGMA wal_checkpoint(TRUNCATE)`` while holding ``self._lock``.

        Returns True when the WAL was fully checkpointed and truncated, or False
        when a concurrent reader/writer prevented completion. Never raises on
        busy/locked errors so periodic retention maintenance stays resilient.
        """
        try:
            row = self._conn.execute("PRAGMA wal_checkpoint(TRUNCATE);").fetchone()
        except sqlite3.OperationalError as exc:
            logger.warning(
                "SQLite WAL TRUNCATE checkpoint skipped (busy/locked): %s", exc
            )
            return False
        if row is None:
            return True
        busy = int(row[0])
        if busy != 0:
            logger.warning(
                "SQLite WAL TRUNCATE checkpoint incomplete (busy=%d, log=%d, checkpointed=%d)",
                busy,
                int(row[1]),
                int(row[2]),
            )
            return False
        return True

    def _should_vacuum(self, page_count: int, freelist_count: int) -> bool:
        # Bigger databases reuse their free pages but never shrink by themselves: new logs
        # would wait too long, and VACUUM builds the copy in memory, which is limited.
        return (
            0 < page_count - freelist_count <= self.VACUUM_MAX_USED_PAGES
            and freelist_count > self.VACUUM_MIN_FREELIST_PAGES
            and (freelist_count / page_count) > self.VACUUM_MIN_FREELIST_RATIO
        )

    def _run_post_prune_maintenance(self) -> bool:
        """Truncate WAL after pruning and conditionally VACUUM if heavily fragmented.

        Must be called while holding ``self._lock``. Returns True if ``VACUUM`` ran.
        """
        if self._conn.in_transaction:
            self._conn.commit()
        if not self._checkpoint_wal_truncate():
            return False

        try:
            page_row = self._conn.execute("PRAGMA page_count;").fetchone()
            freelist_row = self._conn.execute("PRAGMA freelist_count;").fetchone()
        except sqlite3.OperationalError as exc:
            logger.warning("SQLite freelist inspection skipped (busy/locked): %s", exc)
            return False

        page_count = int(page_row[0]) if page_row else 0
        freelist_count = int(freelist_row[0]) if freelist_row else 0
        if not self._should_vacuum(page_count, freelist_count):
            return False

        if self._conn.in_transaction:
            self._conn.commit()
        try:
            self._conn.execute("VACUUM;")
        except sqlite3.OperationalError as exc:
            logger.warning(
                "SQLite conditional VACUUM skipped (busy/locked, pages=%d, freelist=%d): %s",
                page_count,
                freelist_count,
                exc,
            )
            return False

        # VACUUM in WAL mode writes rebuilt pages through -wal; re-checkpoint to
        # persist the compacted main DB file and truncate -wal back to 0 bytes.
        self._checkpoint_wal_truncate()
        logger.info(
            "SQLite conditional VACUUM completed (reclaimed %d/%d free pages)",
            freelist_count,
            page_count,
        )
        return True
