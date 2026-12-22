from __future__ import annotations

import sqlite3
from datetime import timedelta
from pathlib import Path
from typing import Any

from app.db import WatchdogDB, utc_now


def _bulk_insert_dns_queries(
    db: WatchdogDB,
    *,
    count: int,
    timestamp: str,
    payload_len: int = 3500,
    domain_prefix: str = "host",
) -> None:
    payload = "x" * payload_len
    rows = [
        (
            timestamp,
            f"q{i}",
            "192.168.1.50",
            "aa:bb:cc:dd:ee:01",
            "A",
            f"{domain_prefix}-{i}.example.test",
            "query",
            "NOERROR",
            "",
            "192.0.2.10",
            payload,
        )
        for i in range(count)
    ]
    with db._lock:
        db._conn.execute("BEGIN;")
        try:
            db._conn.executemany(
                """
                INSERT INTO dns_queries (
                    timestamp, query_id, client_ip, client_mac, query_type, domain,
                    action, rcode, domain_tag, upstream_or_reply, raw_line
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                rows,
            )
            db._conn.execute("COMMIT;")
        except Exception:
            db._conn.execute("ROLLBACK;")
            raise


def _page_stats(db: WatchdogDB) -> tuple[int, int]:
    with db._lock:
        page_count = int(db._conn.execute("PRAGMA page_count;").fetchone()[0])
        freelist_count = int(db._conn.execute("PRAGMA freelist_count;").fetchone()[0])
    return page_count, freelist_count


def test_connection_init_pragmas_and_wal_mode(tmp_path: Path) -> None:
    db_path = tmp_path / "watchdog.db"
    db = WatchdogDB(db_path)
    try:
        with db._lock:
            journal_mode = str(db._conn.execute("PRAGMA journal_mode;").fetchone()[0]).lower()
            synchronous = int(db._conn.execute("PRAGMA synchronous;").fetchone()[0])
            foreign_keys = int(db._conn.execute("PRAGMA foreign_keys;").fetchone()[0])
            busy_timeout = int(db._conn.execute("PRAGMA busy_timeout;").fetchone()[0])
            journal_size_limit = int(
                db._conn.execute("PRAGMA journal_size_limit;").fetchone()[0]
            )
            cache_size = int(db._conn.execute("PRAGMA cache_size;").fetchone()[0])
            temp_store = int(db._conn.execute("PRAGMA temp_store;").fetchone()[0])

        assert journal_mode == "wal"
        assert synchronous == 1  # NORMAL
        assert foreign_keys == 1  # ON
        assert busy_timeout == 5000
        assert journal_size_limit == 16_777_216
        assert cache_size == -8000
        assert temp_store == 2  # MEMORY
    finally:
        db.close()


def test_wal_mode_supports_concurrent_readonly_reader(tmp_path: Path) -> None:
    db_path = tmp_path / "watchdog.db"
    db = WatchdogDB(db_path)
    ro_conn: sqlite3.Connection | None = None
    try:
        now = utc_now()
        old_ts = (now - timedelta(days=30)).isoformat()
        recent_ts = now.isoformat()
        _bulk_insert_dns_queries(db, count=25, timestamp=old_ts, payload_len=128)
        _bulk_insert_dns_queries(db, count=10, timestamp=recent_ts, payload_len=128)

        # Open a separate read-only connection (mirroring `sqlite3 -readonly`)
        ro_conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True, isolation_level=None)
        count_before = int(ro_conn.execute("SELECT COUNT(*) FROM dns_queries;").fetchone()[0])
        assert count_before == 35

        # Prune + TRUNCATE checkpoint while the idle read-only connection remains open
        deleted = db.prune_old_records(14)
        assert deleted == 25

        # Read-only reader stays usable and sees the post-prune committed state
        count_after = int(ro_conn.execute("SELECT COUNT(*) FROM dns_queries;").fetchone()[0])
        assert count_after == 10

        with db._lock:
            journal_mode = str(db._conn.execute("PRAGMA journal_mode;").fetchone()[0]).lower()
        assert journal_mode == "wal"
    finally:
        if ro_conn is not None:
            ro_conn.close()
        db.close()


def test_prune_wal_checkpoint_truncate_reclaims_wal_space(tmp_path: Path) -> None:
    db_path = tmp_path / "watchdog.db"
    wal_path = Path(f"{db_path}-wal")
    db = WatchdogDB(db_path)
    try:
        now = utc_now()
        old_ts = (now - timedelta(days=30)).isoformat()
        recent_ts = now.isoformat()

        # Write enough rows to produce a non-trivial WAL file, while staying under the
        # 1000-page VACUUM threshold so this specifically exercises TRUNCATE checkpointing.
        _bulk_insert_dns_queries(db, count=200, timestamp=old_ts, payload_len=2000)
        _bulk_insert_dns_queries(db, count=50, timestamp=recent_ts, payload_len=2000)

        assert wal_path.exists()
        assert wal_path.stat().st_size > 100_000

        deleted = db.prune_old_records(14)
        assert deleted == 200

        # TRUNCATE checkpoint returns -wal disk space back to 0 bytes
        assert not wal_path.exists() or wal_path.stat().st_size == 0

        # WAL mode is preserved
        with db._lock:
            journal_mode = str(db._conn.execute("PRAGMA journal_mode;").fetchone()[0]).lower()
        assert journal_mode == "wal"
    finally:
        db.close()


def test_prune_handles_busy_readonly_snapshot_gracefully(tmp_path: Path) -> None:
    db_path = tmp_path / "watchdog.db"
    wal_path = Path(f"{db_path}-wal")
    db = WatchdogDB(db_path)
    ro_conn: sqlite3.Connection | None = None
    try:
        # Shorten busy_timeout for fast test execution under lock contention
        with db._lock:
            db._conn.execute("PRAGMA busy_timeout=50;")

        now = utc_now()
        old_ts = (now - timedelta(days=30)).isoformat()
        _bulk_insert_dns_queries(db, count=120, timestamp=old_ts, payload_len=1500)

        # Hold an active read snapshot on a concurrent read-only connection
        ro_conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
        ro_conn.execute("BEGIN;")
        assert int(ro_conn.execute("SELECT COUNT(*) FROM dns_queries;").fetchone()[0]) == 120

        # Pruning must still succeed even though TRUNCATE checkpoint returns busy=1
        deleted = db.prune_old_records(14)
        assert deleted == 120

        # Active reader still sees its consistent snapshot without error
        assert int(ro_conn.execute("SELECT COUNT(*) FROM dns_queries;").fetchone()[0]) == 120

        # Once the reader finishes its transaction, a subsequent prune truncates -wal cleanly
        ro_conn.commit()
        _bulk_insert_dns_queries(db, count=5, timestamp=old_ts, payload_len=1500)
        deleted_next = db.prune_old_records(14)
        assert deleted_next == 5
        assert not wal_path.exists() or wal_path.stat().st_size == 0
    finally:
        if ro_conn is not None:
            ro_conn.close()
        db.close()


def test_checkpoint_and_vacuum_handle_operational_error_gracefully(tmp_path: Path) -> None:
    db_path = tmp_path / "watchdog.db"
    db = WatchdogDB(db_path)
    try:
        real_conn = db._conn

        class _LockedProxy:
            def __init__(self, fail_sql_prefix: str) -> None:
                self._fail_sql_prefix = fail_sql_prefix

            @property
            def in_transaction(self) -> bool:
                return real_conn.in_transaction

            def commit(self) -> None:
                real_conn.commit()

            def execute(self, sql: str, *args: Any, **kwargs: Any) -> Any:
                if sql.strip().upper().startswith(self._fail_sql_prefix):
                    raise sqlite3.OperationalError("database is locked")
                return real_conn.execute(sql, *args, **kwargs)

        # 1. OperationalError on wal_checkpoint(TRUNCATE) does not fail prune_old_records
        old_ts = (utc_now() - timedelta(days=30)).isoformat()
        _bulk_insert_dns_queries(db, count=10, timestamp=old_ts, payload_len=200)
        db._conn = _LockedProxy("PRAGMA WAL_CHECKPOINT(TRUNCATE)")  # type: ignore[assignment]
        try:
            assert db.prune_old_records(14) == 10
        finally:
            db._conn = real_conn

        # 2. OperationalError on VACUUM does not fail maintenance
        _bulk_insert_dns_queries(db, count=1200, timestamp=old_ts, payload_len=3500)
        db._conn = _LockedProxy("VACUUM")  # type: ignore[assignment]
        try:
            assert db.prune_old_records(14) == 1200
        finally:
            db._conn = real_conn
    finally:
        db.close()


def test_should_vacuum_threshold_boundaries(tmp_path: Path) -> None:
    db = WatchdogDB(tmp_path / "watchdog.db")
    try:
        # page_count == 0 -> never vacuum
        assert db._should_vacuum(0, 0) is False
        # freelist_count <= 1000 even when ratio > 0.25 -> do not vacuum
        assert db._should_vacuum(1500, 1000) is False
        assert db._should_vacuum(2000, 999) is False
        # freelist_count > 1000 but ratio <= 0.25 -> do not vacuum
        assert db._should_vacuum(4004, 1001) is False  # exact 0.25
        assert db._should_vacuum(5000, 1100) is False  # 0.22
        # Both strictly above threshold (> 1000 pages AND > 0.25 ratio) -> vacuum
        assert db._should_vacuum(4000, 1001) is True
        assert db._should_vacuum(1500, 1200) is True
    finally:
        db.close()


def test_conditional_vacuum_skips_when_freelist_at_or_below_1000_pages(tmp_path: Path) -> None:
    db_path = tmp_path / "watchdog.db"
    db = WatchdogDB(db_path)
    try:
        now = utc_now()
        old_ts = (now - timedelta(days=30)).isoformat()
        recent_ts = now.isoformat()

        # High free ratio (> 80%), but well below the 1000-page floor (~250 pages)
        _bulk_insert_dns_queries(db, count=250, timestamp=old_ts, payload_len=3500)
        _bulk_insert_dns_queries(db, count=10, timestamp=recent_ts, payload_len=200)
        with db._lock:
            db._conn.execute("PRAGMA wal_checkpoint(TRUNCATE);")
        size_before = db_path.stat().st_size

        deleted = db.prune_old_records(14)
        assert deleted == 250

        page_count, freelist_count = _page_stats(db)
        assert page_count > 0
        assert 0 < freelist_count <= 1000
        assert (freelist_count / page_count) > 0.25
        # VACUUM did not run, so freelist pages remain and DB file was not rewritten smaller
        assert db_path.stat().st_size == size_before
    finally:
        db.close()


def test_conditional_vacuum_skips_when_freelist_ratio_at_or_below_25_percent(
    tmp_path: Path,
) -> None:
    db_path = tmp_path / "watchdog.db"
    db = WatchdogDB(db_path)
    try:
        now = utc_now()
        old_ts = (now - timedelta(days=30)).isoformat()
        recent_ts = now.isoformat()

        # > 1000 free pages (~1100 pages), but kept rows hold ~4400 pages -> ratio ~20% <= 25%
        _bulk_insert_dns_queries(db, count=1100, timestamp=old_ts, payload_len=3500)
        _bulk_insert_dns_queries(db, count=4400, timestamp=recent_ts, payload_len=3500)
        with db._lock:
            db._conn.execute("PRAGMA wal_checkpoint(TRUNCATE);")
        size_before = db_path.stat().st_size

        deleted = db.prune_old_records(14)
        assert deleted == 1100

        page_count, freelist_count = _page_stats(db)
        assert freelist_count > 1000
        assert (freelist_count / page_count) <= 0.25
        # VACUUM did not run because ratio is <= 25%
        assert db_path.stat().st_size == size_before
    finally:
        db.close()


def test_conditional_vacuum_triggers_above_both_thresholds_and_recheckpoints(
    tmp_path: Path,
) -> None:
    db_path = tmp_path / "watchdog.db"
    wal_path = Path(f"{db_path}-wal")
    db = WatchdogDB(db_path)
    ro_conn: sqlite3.Connection | None = None
    try:
        now = utc_now()
        old_ts = (now - timedelta(days=30)).isoformat()
        recent_ts = now.isoformat()

        # > 1000 free pages AND > 25% free ratio after pruning
        _bulk_insert_dns_queries(db, count=1300, timestamp=old_ts, payload_len=3500)
        _bulk_insert_dns_queries(db, count=20, timestamp=recent_ts, payload_len=200)
        with db._lock:
            db._conn.execute("PRAGMA wal_checkpoint(TRUNCATE);")
        size_before = db_path.stat().st_size
        assert size_before > 4_500_000

        # Idle read-only connection remains compatible across VACUUM + re-checkpoint
        ro_conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True, isolation_level=None)
        assert int(ro_conn.execute("SELECT COUNT(*) FROM dns_queries;").fetchone()[0]) == 1320

        deleted = db.prune_old_records(14)
        assert deleted == 1300

        page_count, freelist_count = _page_stats(db)
        assert page_count > 0
        assert freelist_count == 0
        # Main DB shrunk substantially and post-VACUUM TRUNCATE returned -wal to 0 bytes
        assert db_path.stat().st_size < size_before * 0.25
        assert not wal_path.exists() or wal_path.stat().st_size == 0

        # WAL mode preserved and concurrent read-only reader works seamlessly
        with db._lock:
            journal_mode = str(db._conn.execute("PRAGMA journal_mode;").fetchone()[0]).lower()
        assert journal_mode == "wal"
        assert int(ro_conn.execute("SELECT COUNT(*) FROM dns_queries;").fetchone()[0]) == 20
    finally:
        if ro_conn is not None:
            ro_conn.close()
        db.close()


def test_post_prune_maintenance_commits_open_transaction_before_vacuum(tmp_path: Path) -> None:
    db_path = tmp_path / "watchdog.db"
    db = WatchdogDB(db_path)
    try:
        now = utc_now()
        old_ts = (now - timedelta(days=30)).isoformat()
        _bulk_insert_dns_queries(db, count=1250, timestamp=old_ts, payload_len=3500)

        with db._lock:
            db._conn.execute("BEGIN;")
            db._conn.execute("DELETE FROM dns_queries;")
            assert db._conn.in_transaction is True
            ran_vacuum = db._run_post_prune_maintenance()
            assert ran_vacuum is True
            assert db._conn.in_transaction is False

        _, freelist_count = _page_stats(db)
        assert freelist_count == 0
    finally:
        db.close()
