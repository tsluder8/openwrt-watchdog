"""Retention pruning, stale alert auto-expiry, WAL truncation, and conditional VACUUM."""

from __future__ import annotations

import logging
import sqlite3
from datetime import datetime, timedelta, timezone
from pathlib import Path

from app.db.schema import (
    OPENWRT_UPDATE_RULE_ID,
    DEFAULT_APP_SETTINGS,
    WIREGUARD_DAILY_RETENTION_DAYS,
    WIREGUARD_RAW_RETENTION_DAYS,
    utc_now,
)

logger = logging.getLogger(__name__)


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

    def prune_old_records(
        self,
        retention_days: int,
        *,
        wg_raw_retention_days: int = WIREGUARD_RAW_RETENTION_DAYS,
        wg_daily_retention_days: int = WIREGUARD_DAILY_RETENTION_DAYS,
    ) -> int:
        if retention_days <= 0:
            return 0
        now = utc_now()
        self.auto_expire_stale_alerts(now=now)
        cutoff = (now - timedelta(days=retention_days)).isoformat()
        wg_raw_cutoff = (now - timedelta(days=max(1, wg_raw_retention_days))).isoformat()
        wg_daily_days = max(retention_days, max(30, wg_daily_retention_days))
        wg_daily_cutoff_day = (now - timedelta(days=wg_daily_days)).strftime("%Y-%m-%d")
        with self._lock:
            cur = self._conn.execute(
                "DELETE FROM dns_queries WHERE timestamp < ?", (cutoff,)
            )
            deleted = cur.rowcount
            extra_deleted = 0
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
        return (
            page_count > 0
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
