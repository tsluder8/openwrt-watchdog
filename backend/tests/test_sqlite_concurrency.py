from __future__ import annotations

import os
import sqlite3
import threading
from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta
from pathlib import Path
from typing import Any

import pytest

from app.db import WatchdogDB, utc_now


def _seed_sample_data(db: WatchdogDB) -> str:
    now = utc_now()
    ts = now.isoformat()
    mac = "aa:bb:cc:dd:ee:01"
    db.upsert_device(
        mac=mac,
        ip="192.168.1.50",
        hostname="laptop-test",
        vendor="TestVendor",
        category="personal",
        seen_at=ts,
    )
    db.insert_dns_query(
        timestamp=ts,
        query_id="q100",
        client_ip="192.168.1.50",
        client_mac=mac,
        query_type="A",
        domain="service.example.test",
        action="query",
        rcode="NOERROR",
        upstream_or_reply="192.0.2.53",
    )
    db.create_or_rollup_alert(
        severity="worth_a_look",
        rule_id="new_domain_burst",
        title="Test alert",
        summary="Seeded alert for concurrency test",
        client_mac=mac,
        client_ip="192.168.1.50",
        created_at=ts,
    )
    db.create_mute_rule(
        rule_id="new_domain_burst",
        client_mac=mac,
        domain_suffix="example.test",
        reason="test mute",
    )
    db.insert_router_snapshot(
        timestamp=ts,
        router_name="router-test",
        openwrt_version="24.10.0",
        uptime_seconds=3600,
        load_1m=0.25,
        mem_total_kb=524288,
        mem_available_kb=262144,
        temp_c=48.5,
        wan_up=True,
        wan_ip="198.51.100.10",
    )
    db.replace_wifi_radios(
        [
            {
                "iface": "phy1-ap0",
                "ssid": "TestNet",
                "band": "5 GHz",
                "channel": 36,
                "frequency_mhz": 5180,
                "width": "80 MHz",
            }
        ],
        updated_at=ts,
    )
    db.replace_wifi_clients(
        [
            {
                "mac": mac,
                "iface": "phy1-ap0",
                "ssid": "TestNet",
                "band": "5 GHz",
                "signal_dbm": -55,
                "rx_rate_mbps": 400.0,
                "tx_rate_mbps": 400.0,
            }
        ],
        updated_at=ts,
    )
    db.replace_wireguard_peers(
        [
            {
                "iface": "wg0",
                "peer_key": "peer-key-placeholder-001",
                "endpoint": "203.0.113.20:51820",
                "allowed_ips": "192.168.200.2/32",
                "latest_handshake": int(now.timestamp()),
                "rx_bytes": 1024,
                "tx_bytes": 2048,
            }
        ],
        updated_at=ts,
    )
    return mac


def test_read_conn_pragmas_and_rejects_writes(tmp_path: Path) -> None:
    db = WatchdogDB(tmp_path / "watchdog.db")
    try:
        rconn = db._read_conn()
        assert rconn is not db._conn
        assert db._read_conn() is rconn  # Reused on the same thread

        assert int(rconn.execute("PRAGMA query_only;").fetchone()[0]) == 1
        assert int(rconn.execute("PRAGMA busy_timeout;").fetchone()[0]) == 5000
        assert int(rconn.execute("PRAGMA cache_size;").fetchone()[0]) == -4000
        assert int(rconn.execute("PRAGMA temp_store;").fetchone()[0]) == 2  # MEMORY

        with pytest.raises(sqlite3.OperationalError):
            rconn.execute(
                "INSERT INTO app_settings (key, value_json, updated_at) VALUES ('k', '1', '2026-01-01T00:00:00+00:00')"
            )
        with pytest.raises(sqlite3.OperationalError):
            rconn.execute("DELETE FROM app_settings")
        with pytest.raises(sqlite3.OperationalError):
            rconn.execute("CREATE TABLE should_fail (id INTEGER)")
    finally:
        db.close()


def test_read_conn_is_thread_local(tmp_path: Path) -> None:
    db = WatchdogDB(tmp_path / "watchdog.db")
    try:
        main_conn = db._read_conn()
        worker_conn_ids: list[int] = []
        barrier = threading.Barrier(3)

        def _worker() -> None:
            c1 = db._read_conn()
            c2 = db._read_conn()
            assert c1 is c2
            assert c1 is not main_conn
            worker_conn_ids.append(id(c1))
            barrier.wait(timeout=5.0)

        threads = [threading.Thread(target=_worker) for _ in range(3)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=5.0)
            assert not t.is_alive()

        assert len(worker_conn_ids) == 3
        assert len(set(worker_conn_ids)) == 3
    finally:
        db.close()


def test_concurrent_readers_do_not_block_behind_write_lock(tmp_path: Path) -> None:
    db = WatchdogDB(tmp_path / "watchdog.db")
    try:
        mac = _seed_sample_data(db)

        lock_acquired = threading.Event()
        release_lock = threading.Event()

        def _hold_write_lock() -> None:
            with db._lock:
                lock_acquired.set()
                release_lock.wait(timeout=5.0)

        holder = threading.Thread(target=_hold_write_lock)
        holder.start()
        assert lock_acquired.wait(timeout=2.0)

        read_results: dict[str, Any] = {}
        errors: list[BaseException] = []

        def _run_reads() -> None:
            try:
                read_results["overview"] = db.get_overview()
                read_results["timeline"] = db.get_timeline("24h")
                read_results["analytics"] = db.get_analytics("24h")
                read_results["dns_logs"] = db.list_dns_logs(limit=10)
                read_results["dns_logs_paged"] = db.list_dns_logs_paged(limit=10)
                read_results["devices"] = db.list_devices()
                read_results["device_detail"] = db.get_device_detail(mac)
                read_results["alerts"] = db.list_alerts()
                read_results["router_status"] = db.get_router_status()
                read_results["wifi_status"] = db.list_wifi_status()
                read_results["wg_history"] = db.get_wireguard_history()
                read_results["mutes"] = db.list_mute_rules()
                read_results["settings"] = db.get_settings()
                read_results["installed_at"] = db.get_installed_at()
            except BaseException as exc:  # pragma: no cover
                errors.append(exc)

        readers = [threading.Thread(target=_run_reads) for _ in range(4)]
        for r in readers:
            r.start()
        for r in readers:
            r.join(timeout=3.0)
            assert not r.is_alive(), "Reader thread blocked on active write lock"

        release_lock.set()
        holder.join(timeout=2.0)

        assert not errors
        assert read_results["overview"]["device_count"] == 1
        assert len(read_results["devices"]) == 1
        assert read_results["device_detail"]["device"]["mac"] == mac
        assert len(read_results["dns_logs"]) == 1
        assert read_results["dns_logs_paged"]["total"] == 1
        assert len(read_results["alerts"]) == 1
        assert read_results["router_status"]["has_telemetry"] is True
        assert len(read_results["wifi_status"]["clients"]) == 1
        assert len(read_results["wg_history"]["peers"]) == 1
        assert len(read_results["mutes"]) == 1
        assert isinstance(read_results["settings"], dict)
        assert read_results["installed_at"]
    finally:
        db.close()


def test_reads_see_newly_committed_writes_in_wal_mode(tmp_path: Path) -> None:
    db = WatchdogDB(tmp_path / "watchdog.db")
    try:
        # Warm up the thread-local read connection before any writes
        assert db.list_devices() == []
        assert db.list_alerts() == []
        assert db.list_dns_logs() == []
        assert db.list_mute_rules() == []

        read_conn_before = db._read_conn()

        # Commit writes from a separate writer thread
        def _writer() -> None:
            _seed_sample_data(db)
            db.update_settings({"query_spike_floor": 95})

        writer = threading.Thread(target=_writer)
        writer.start()
        writer.join(timeout=5.0)
        assert not writer.is_alive()

        # Same read connection immediately sees all newly committed rows
        assert db._read_conn() is read_conn_before
        assert len(db.list_devices()) == 1
        assert len(db.list_alerts()) == 1
        assert len(db.list_dns_logs()) == 1
        assert len(db.list_mute_rules()) == 1
        assert db.get_settings()["query_spike_floor"] == 95
    finally:
        db.close()


def test_parallel_readers_and_writers_stress(tmp_path: Path) -> None:
    db = WatchdogDB(tmp_path / "watchdog.db")
    try:
        mac = _seed_sample_data(db)
        ts = utc_now().isoformat()
        errors: list[BaseException] = []

        def _writer_loop() -> None:
            try:
                for i in range(40):
                    db.insert_dns_query(
                        timestamp=ts,
                        query_id=f"w{i}",
                        client_ip="192.168.1.50",
                        client_mac=mac,
                        query_type="A",
                        domain=f"host-{i}.example.test",
                        action="query",
                        rcode="NOERROR",
                    )
            except BaseException as exc:  # pragma: no cover
                errors.append(exc)

        def _reader_loop() -> None:
            try:
                for _ in range(40):
                    ov = db.get_overview()
                    assert ov["device_count"] >= 1
                    logs = db.list_dns_logs(limit=5)
                    assert len(logs) >= 1
            except BaseException as exc:  # pragma: no cover
                errors.append(exc)

        with ThreadPoolExecutor(max_workers=5) as pool:
            futs = [pool.submit(_writer_loop)]
            futs.extend(pool.submit(_reader_loop) for _ in range(4))
            for fut in futs:
                fut.result(timeout=15.0)

        assert not errors
        assert db.list_dns_logs_paged(limit=1)["total"] == 41
    finally:
        db.close()


def test_close_closes_all_pooled_read_connections(tmp_path: Path) -> None:
    db = WatchdogDB(tmp_path / "watchdog.db")
    captured: list[sqlite3.Connection] = []
    ready = threading.Barrier(4)
    release = threading.Event()

    def _reader() -> None:
        conn = db._read_conn()
        conn.execute("SELECT 1").fetchone()
        captured.append(conn)
        ready.wait(timeout=5.0)
        release.wait(timeout=5.0)

    threads = [threading.Thread(target=_reader) for _ in range(4)]
    for t in threads:
        t.start()
    try:
        # Wait until all 4 threads have opened and used their read connections
        while len(captured) < 4:
            threading.Event().wait(0.01)

        main_rconn = db._read_conn()
        captured.append(main_rconn)
        assert len(db._read_conns) == 5

        db.close()
        assert len(db._read_conns) == 0

        # Every pooled read connection must now be closed
        for conn in captured:
            with pytest.raises(sqlite3.ProgrammingError):
                conn.execute("SELECT 1")

        # Requesting a read connection after close raises ProgrammingError
        with pytest.raises(sqlite3.ProgrammingError):
            db._read_conn()
    finally:
        release.set()
        for t in threads:
            t.join(timeout=5.0)


def test_dead_thread_read_connections_are_reaped_without_fd_leak(
    tmp_path: Path,
) -> None:
    db = WatchdogDB(tmp_path / "watchdog.db")
    try:
        _seed_sample_data(db)
        proc_fd = Path("/proc/self/fd")
        fds_before = len(os.listdir(proc_fd)) if proc_fd.exists() else None

        for _ in range(25):
            t = threading.Thread(target=lambda: db.get_overview())
            t.start()
            t.join(timeout=5.0)
            assert not t.is_alive()

        # Trigger one more read on a fresh thread so dead threads are reaped
        t_final = threading.Thread(target=lambda: db.get_overview())
        t_final.start()
        t_final.join(timeout=5.0)

        # At most 1 connection (from t_final) should remain tracked before close
        assert len(db._read_conns) <= 2

        if fds_before is not None:
            fds_after = len(os.listdir(proc_fd))
            # Should not have leaked ~25 file descriptors
            assert fds_after - fds_before < 10
    finally:
        db.close()


def test_memory_db_fallback_works_safely() -> None:
    db = WatchdogDB(":memory:")
    try:
        assert db._is_memory_db is True
        assert db._read_conn() is db._conn
        mac = _seed_sample_data(db)
        assert db.get_overview()["device_count"] == 1
        assert db.get_device_detail(mac)["device"]["mac"] == mac
        assert len(db.list_alerts()) == 1
        assert db.get_settings()["query_spike_floor"] == 200
    finally:
        db.close()
        with pytest.raises(sqlite3.ProgrammingError):
            db.get_overview()


def test_pooled_read_connections_stay_healthy_across_prune_and_vacuum(
    tmp_path: Path,
) -> None:
    db_path = tmp_path / "watchdog.db"
    db = WatchdogDB(db_path)
    try:
        now = utc_now()
        old_ts = (now - timedelta(days=30)).isoformat()
        recent_ts = now.isoformat()
        payload = "x" * 3500
        rows = [
            (
                old_ts,
                f"q{i}",
                "192.168.1.50",
                "aa:bb:cc:dd:ee:01",
                "A",
                f"old-{i}.example.test",
                "query",
                "NOERROR",
                "",
                "192.0.2.10",
                payload,
            )
            for i in range(1250)
        ]
        with db._lock:
            db._conn.execute("BEGIN;")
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
        db.insert_dns_query(
            timestamp=recent_ts,
            client_ip="192.168.1.50",
            client_mac="aa:bb:cc:dd:ee:01",
            query_type="A",
            domain="fresh.example.test",
            action="query",
            rcode="NOERROR",
        )

        # Open pooled read connection before prune/VACUUM
        assert db.list_dns_logs_paged(limit=1)["total"] == 1251

        deleted = db.prune_old_records(14)
        assert deleted == 1250

        # Pooled read connection continues working and sees post-VACUUM state
        assert db.list_dns_logs_paged(limit=1)["total"] == 1
        assert db.list_dns_logs(limit=5)[0]["domain"] == "fresh.example.test"
    finally:
        db.close()


def _start_slow_reader(
    db: WatchdogDB, release: threading.Event, results: list[object]
) -> threading.Thread:
    """Start a thread that holds a read open until ``release`` is set."""
    reading = threading.Event()

    def _read() -> None:
        try:
            with db._read_connection() as conn:
                conn.execute("SELECT 1").fetchone()
                reading.set()
                release.wait(5)
                results.append(conn.execute("SELECT 42").fetchone()[0])
        except sqlite3.Error as exc:
            results.append(exc)

    thread = threading.Thread(target=_read)
    thread.start()
    assert reading.wait(5)
    return thread


def test_close_waits_for_reads_in_other_threads(tmp_path: Path) -> None:
    db = WatchdogDB(tmp_path / "watchdog.db")
    release = threading.Event()
    results: list[object] = []
    reader = _start_slow_reader(db, release, results)

    closer = threading.Thread(target=db.close)
    closer.start()
    closer.join(0.2)
    assert closer.is_alive()

    # New reads are refused while the running one finishes.
    with pytest.raises(sqlite3.ProgrammingError):
        with db._read_connection():
            pass

    release.set()
    reader.join(5)
    closer.join(5)
    assert not closer.is_alive()
    assert results == [42]
    with pytest.raises(sqlite3.ProgrammingError):
        db._conn.execute("SELECT 1")


def test_close_leaves_a_stuck_read_open_instead_of_closing_it(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(WatchdogDB, "CLOSE_WAIT_SECONDS", 0.05)
    db = WatchdogDB(tmp_path / "watchdog.db")
    release = threading.Event()
    results: list[object] = []
    reader = _start_slow_reader(db, release, results)

    db.close()
    release.set()
    reader.join(5)
    assert results == [42]
