"""Core SQLite connection management and thread-local read-only WAL pool."""

from __future__ import annotations

import sqlite3
import threading
import weakref
from collections import Counter
from contextlib import contextmanager
from pathlib import Path
from typing import Callable, ContextManager, Iterator

from app.baselines import QuerySpikeBaselineStore
from app.db.dns import PendingQueries
from app.db.log_batches import RecentBatchLines
from app.db.schema import SCHEMA_SQL


class ConnectionMixin:
    """Manages the primary read-write SQLite connection and per-thread read-only pool."""

    SQLITE_JOURNAL_SIZE_LIMIT = 16_777_216  # 16 MiB WAL size cap
    SQLITE_CACHE_SIZE_KIB = -8000  # ~8 MB page cache cap
    SQLITE_READ_CACHE_SIZE_KIB = -4000  # ~4 MB page cache cap per reader thread
    CLOSE_WAIT_SECONDS = 5.0  # how long close() waits for reads in other threads
    VACUUM_MIN_FREELIST_RATIO = 0.25
    VACUUM_MIN_FREELIST_PAGES = 1000
    VACUUM_MAX_USED_PAGES = 32_768  # 128 MiB

    def __init__(self, db_path: Path | str) -> None:
        raw_path = str(db_path)
        self._is_memory_db = raw_path == ":memory:" or raw_path.startswith(
            "file::memory:"
        )
        self.db_path = db_path if isinstance(db_path, Path) else Path(db_path)
        if not self._is_memory_db:
            self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._read_uri = (
            "" if self._is_memory_db else f"{self.db_path.resolve().as_uri()}?mode=ro"
        )
        # ``host:port`` WAN probe targets in use; summaries skip retired ones. Empty
        # means unknown (probing disabled), which includes every stored target.
        self.active_wan_probe_targets: tuple[str, ...] = ()
        # ``(name, hostname)`` service checks in use; empty means disabled.
        self.active_service_checks: tuple[tuple[str, str], ...] = ()
        self.service_check_interval_seconds: int = 300
        self._lock = threading.RLock()
        self._read_conns_lock = threading.Lock()
        self._reads_idle = threading.Condition(self._read_conns_lock)
        # Reads in progress, by ``id(connection)``.
        self._active_reads: Counter[int] = Counter()
        self._read_local = threading.local()
        self._read_conns: dict[
            int, tuple[weakref.ref[threading.Thread], sqlite3.Connection]
        ] = {}
        self._closed = False
        # Thread inside ``write_transaction()``, and what it does after the commit.
        self._transaction_thread: int | None = None
        self._after_commit: list[Callable[[], object]] = []
        # Held while a batch of router log entries is stored: one at a time.
        self.log_batch_lock = threading.Lock()
        self.dns_count_lock = threading.Lock()  # One hour of DNS rows is counted at a time
        self.recent_batch_lines = RecentBatchLines()
        self.pending_queries = PendingQueries()
        self._conn = sqlite3.connect(
            raw_path if self._is_memory_db else str(self.db_path),
            check_same_thread=False,
            isolation_level=None,
            uri=raw_path.startswith("file:"),
        )
        self._conn.row_factory = sqlite3.Row
        with self._lock:
            self._conn.execute("PRAGMA journal_mode=WAL;")
            self._conn.execute("PRAGMA synchronous=NORMAL;")
            self._conn.execute("PRAGMA foreign_keys=ON;")
            # Rows that INSERT OR REPLACE deletes run delete triggers too.
            self._conn.execute("PRAGMA recursive_triggers=ON;")
            self._conn.execute("PRAGMA busy_timeout=5000;")
            self._conn.execute(
                f"PRAGMA journal_size_limit={self.SQLITE_JOURNAL_SIZE_LIMIT};"
            )
            self._conn.execute(f"PRAGMA cache_size={self.SQLITE_CACHE_SIZE_KIB};")
            self._conn.execute("PRAGMA temp_store=MEMORY;")
            self._conn.executescript(SCHEMA_SQL)
            self._run_migrations()
            self._ensure_installed_at()
        self.query_baselines = QuerySpikeBaselineStore(self)

    def _reap_dead_read_conns_locked(self) -> list[sqlite3.Connection]:
        """Detach connections owned by threads that have exited.

        Must be called while holding ``self._read_conns_lock``. Returns the
        detached connections so the caller can close them outside the lock.
        """
        stale_conns: list[sqlite3.Connection] = []
        dead_keys: list[int] = []
        for key, (thread_ref, conn) in self._read_conns.items():
            owner = thread_ref()
            if owner is None or not owner.is_alive():
                dead_keys.append(key)
                stale_conns.append(conn)
        for key in dead_keys:
            self._read_conns.pop(key, None)
        return stale_conns

    def _read_conn(self) -> sqlite3.Connection:
        """Return a thread-local read-only SQLite connection for concurrent WAL reads.

        For ``:memory:`` databases, falls back to ``self._conn`` (callers should
        use ``_read_connection()`` so ``:memory:`` access is serialized under
        ``self._lock``).
        """
        if self._closed:
            raise sqlite3.ProgrammingError("Cannot operate on a closed database.")
        if self._is_memory_db:
            return self._conn

        read_local = self._read_local
        conn: sqlite3.Connection | None = getattr(read_local, "conn", None)
        if conn is not None:
            return conn

        conn = sqlite3.connect(
            self._read_uri,
            uri=True,
            check_same_thread=False,
            isolation_level=None,
        )
        conn.row_factory = sqlite3.Row
        try:
            conn.execute("PRAGMA query_only=ON;")
            conn.execute("PRAGMA busy_timeout=5000;")
            conn.execute(f"PRAGMA cache_size={self.SQLITE_READ_CACHE_SIZE_KIB};")
            conn.execute("PRAGMA temp_store=MEMORY;")
        except Exception:
            conn.close()
            raise

        thread_ref = weakref.ref(threading.current_thread())
        stale_conns: list[sqlite3.Connection] = []
        with self._read_conns_lock:
            if self._closed:
                conn.close()
                raise sqlite3.ProgrammingError("Cannot operate on a closed database.")
            stale_conns = self._reap_dead_read_conns_locked()
            self._read_conns[id(conn)] = (thread_ref, conn)
        for stale in stale_conns:
            try:
                stale.close()
            except sqlite3.Error:
                pass

        read_local.conn = conn
        return conn

    @contextmanager
    def _read_connection(self) -> Iterator[sqlite3.Connection]:
        """Yield a read-only connection without holding ``self._lock`` (except ``:memory:``)."""
        if self._in_own_transaction():
            yield self._conn  # Must see what this transaction wrote
            return
        if self._is_memory_db:
            with self._lock:
                if self._closed:
                    raise sqlite3.ProgrammingError(
                        "Cannot operate on a closed database."
                    )
                yield self._conn
            return
        conn = self._read_conn()
        key = id(conn)
        with self._read_conns_lock:
            if self._closed:
                raise sqlite3.ProgrammingError("Cannot operate on a closed database.")
            self._active_reads[key] += 1
        try:
            yield conn
        finally:
            with self._read_conns_lock:
                self._active_reads[key] -= 1
                if self._active_reads[key] <= 0:
                    del self._active_reads[key]
                    self._reads_idle.notify_all()

    @contextmanager
    def _read_snapshot(self) -> Iterator[sqlite3.Connection]:
        """Like ``_read_connection()``, but all reads in the block see the same moment."""
        with self._read_connection() as conn:
            if conn is self._conn:  # Holds ``self._lock``, so nobody else writes
                yield conn
                return
            conn.execute("BEGIN")
            try:
                yield conn
            finally:
                if conn.in_transaction:
                    conn.execute("COMMIT")

    def _in_own_transaction(self) -> bool:
        return self._transaction_thread == threading.get_ident()

    @contextmanager
    def write_transaction(self) -> Iterator[None]:
        """Commit everything this thread writes in the block together, or none of it.

        Other writers wait, so keep it short. Reads in this thread see the new rows;
        reads in other threads continue and see the state before.
        """
        # Same lock order as the baseline store, which writes while holding its lock.
        with self.query_baselines.hold(), self._lock:
            if self._in_own_transaction():
                raise RuntimeError("write_transaction() cannot be nested")
            self._conn.execute("BEGIN IMMEDIATE")
            self._transaction_thread = threading.get_ident()
            try:
                yield
                self._conn.execute("COMMIT")
                callbacks = self._after_commit
            except BaseException:
                if self._conn.in_transaction:
                    self._conn.execute("ROLLBACK")
                self.pending_queries.clear()  # May hold rows that are gone now
                raise
            finally:
                self._transaction_thread = None
                self._after_commit = []
        for callback in callbacks:
            callback()

    def no_transaction_running(self) -> ContextManager[object]:
        """Wait for a transaction in another thread, and keep new ones from starting."""
        return self._lock

    @contextmanager
    def savepoint(self) -> Iterator[None]:
        """Undo only this block if it fails. Hold ``self._lock``.

        Outside ``write_transaction()``, it is a transaction of its own, but reads in the
        block do not see its rows and ``after_commit()`` does not wait for it.
        """
        callbacks = len(self._after_commit)
        nested = self._conn.in_transaction
        self._conn.execute("SAVEPOINT entry")
        try:
            yield
            self._conn.execute("RELEASE entry")
        except BaseException:
            # SQLite may already have ended the transaction, e.g. on a full disk.
            if self._conn.in_transaction:
                if nested:
                    self._conn.execute("ROLLBACK TO entry")
                    self._conn.execute("RELEASE entry")
                else:  # RELEASE would commit, which may be what just failed
                    self._conn.execute("ROLLBACK")
            del self._after_commit[callbacks:]
            raise

    def after_commit(self, callback: Callable[[], object]) -> None:
        """Run ``callback`` once this thread's transaction commits, or now without one."""
        if self._in_own_transaction():
            self._after_commit.append(callback)
        else:
            callback()

    def close(self) -> None:
        """Close every connection once reads running in other threads finish.

        Closing a SQLite connection while another thread is using it can crash the
        process, so one still busy after ``CLOSE_WAIT_SECONDS`` is left open.
        """
        if not self._closed:
            try:
                self.query_baselines.flush()
            except sqlite3.Error:
                pass
        # Wait without holding ``self._lock``, which a running read may need.
        with self._read_conns_lock:
            if self._closed:
                return
            self._closed = True
            self._reads_idle.wait_for(
                lambda: not self._active_reads, timeout=self.CLOSE_WAIT_SECONDS
            )
            read_conns = [
                conn
                for key, (_, conn) in self._read_conns.items()
                if key not in self._active_reads
            ]
            self._read_conns.clear()
            self._read_local = threading.local()
        with self._lock:
            for rconn in read_conns:
                try:
                    rconn.close()
                except sqlite3.Error:
                    pass
            self._conn.close()
