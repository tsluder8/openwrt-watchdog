"""Original DNS lines for a day, the smaller rcode index, and databases from 0.8.0."""

from __future__ import annotations

import json
import sqlite3
import time
from collections.abc import Iterator
from datetime import timedelta
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from app.config import Settings
from app.db import WatchdogDB, maintenance, utc_now
from app.db.schema import RCODE_INDEX
from app.explain import build_log_prompt
from app.main import create_app

IP = "192.168.1.50"
OLD_INDEX_SQL = (
    "CREATE INDEX IF NOT EXISTS idx_dns_queries_rcode ON dns_queries(rcode, timestamp DESC)"
)


@pytest.fixture
def db(tmp_path: Path) -> Iterator[WatchdogDB]:
    database = WatchdogDB(tmp_path / "watchdog.db")
    yield database
    database.close()


def _settings(tmp_path: Path, **overrides: Any) -> Settings:
    values: dict[str, Any] = {
        "db_path": tmp_path / "watchdog.db",
        "syslog_host": "127.0.0.1",
        "syslog_port": 0,
        "enable_syslog": False,
        "retention_days": 14,
        "repo_root": tmp_path,
        "frontend_dist": tmp_path / "none",
        "api_base_url": "http://localhost:8080",
        "webhook_url": "",
        "enable_wan_probe": False,
        **overrides,
    }
    return Settings(**values)


def _add(db: WatchdogDB, n: int, *, hours: float = 0, **columns: Any) -> int:
    values: dict[str, Any] = {
        "timestamp": (utc_now() - timedelta(hours=hours)).isoformat(),
        "client_ip": IP,
        "client_mac": None,
        "query_type": "A",
        "domain": f"d{n}.example",
        "action": "query",
        "raw_line": f"dnsmasq[1]: {n} original line",
        **columns,
    }
    return int(db.insert_dns_query(**values)[0]["id"])


def _add_as_080(db: WatchdogDB, n: int, *, hours: float = 0) -> int:
    cursor = db._conn.execute(
        """
        INSERT INTO dns_queries (timestamp, client_ip, domain, rcode, raw_line)
        VALUES (?, ?, ?, 'NXDOMAIN', ?)
        """,
        (
            (utc_now() - timedelta(hours=hours)).isoformat(),
            IP,
            f"d{n}.example",
            f"<30>Dec 21 23:49:30 dnsmasq[1]: {n} original line",
        ),
    )
    return int(cursor.lastrowid or 0)


def _raw_ids(db: WatchdogDB) -> list[int]:
    return [r["id"] for r in db._conn.execute("SELECT id FROM dns_raw_lines ORDER BY id")]


def _dns_indexes(db: WatchdogDB) -> set[str]:
    rows = db._conn.execute("PRAGMA index_list(dns_queries)").fetchall()
    return {r["name"] for r in rows if "rcode" in r["name"]}


def test_only_the_original_line_goes_after_a_day(db: WatchdogDB) -> None:
    old, recent = _add(db, 1, hours=25, upstream_or_reply="192.0.2.77"), _add(db, 2, hours=23)
    before = {r["id"]: r for r in db.list_dns_logs()}
    assert before[old]["raw_line"] and before[recent]["raw_line"]

    assert db.prune_old_records(14) == 0
    after = {r["id"]: r for r in db.list_dns_logs()}
    assert after == {**before, old: {**before[old], "raw_line": ""}}
    # Every other read agrees.
    lines = {old: "", recent: "dnsmasq[1]: 2 original line"}
    for row_id, line in lines.items():
        row = db.get_dns_log(row_id)
        assert row is not None and row["raw_line"] == line
    for grouped in (False, True):
        items = db.list_dns_logs_paged(grouped=grouped)["items"]
        assert {r["id"]: r["raw_line"] for r in items} == lines
    # Text of the original line finds recent rows; parsed columns also find older ones.
    assert [r["id"] for r in db.list_dns_logs(search="original line")] == [recent]
    assert db.list_dns_logs_paged(search="original line")["total"] == 1
    for text in ("d1.example", "192.0.2.77"):
        assert [r["id"] for r in db.list_dns_logs(search=text)] == [old]


def test_grouped_entry_and_device_page_show_the_line(db: WatchdogDB) -> None:
    mac = "02:00:00:00:00:01"
    db.upsert_device(mac, IP, "laptop", "Example")
    common = {"domain": "a.example", "query_id": "7", "client_mac": mac}
    _add(db, 1, **common)
    _add(db, 2, **common, action="cached")
    (entry,) = db.list_dns_logs_paged(grouped=True)["items"]
    assert (entry["event_count"], entry["raw_line"]) == (2, "dnsmasq[1]: 1 original line")
    detail = db.get_device_detail(mac)
    assert detail is not None
    assert [r["raw_line"] for r in detail["recent_queries"]] == [
        "dnsmasq[1]: 2 original line",
        "dnsmasq[1]: 1 original line",
    ]


def test_pruning_by_id_with_late_and_future_rows(db: WatchdogDB) -> None:
    _add(db, 1, hours=30)
    _add(db, 2, hours=-48)  # A wrong clock must not keep older lines forever
    recent = _add(db, 3, hours=1)
    late = _add(db, 4, hours=30)  # Goes together with the rows around it
    db.prune_old_records(14)
    assert _raw_ids(db) == [recent, late]


def test_without_recent_rows_every_line_goes(db: WatchdogDB) -> None:
    db.prune_old_records(14)  # Empty
    _add(db, 1, hours=30)
    db.prune_old_records(14)
    assert _raw_ids(db) == []


def test_new_lines_survive_small_clock_differences(db: WatchdogDB) -> None:
    now = utc_now()
    _add(db, 1, hours=30)
    # Arrived while pruning started, after a quiet day: nothing else is recent.
    ahead = _add(db, 2, hours=-5 / 3600)
    db._prune_raw_lines(now)
    assert _raw_ids(db) == [ahead]
    # The clock was a few minutes fast, then a row with an earlier time follows.
    fast = _add(db, 3, hours=-10 / 60)
    late = _add(db, 4, hours=1)
    db._prune_raw_lines(now)
    assert _raw_ids(db) == [ahead, fast, late]


def test_unlimited_retention_still_drops_original_lines(tmp_path: Path) -> None:
    db = WatchdogDB(tmp_path / "watchdog.db")
    old = _add(db, 1, hours=24 * 400)
    db.close()
    settings = _settings(tmp_path, retention_days=0, prune_interval_seconds=0)
    with TestClient(create_app(settings)) as client:
        assert [(r["id"], r["raw_line"]) for r in client.get("/api/logs").json()] == [(old, "")]


def test_pruning_uses_short_transactions(
    db: WatchdogDB, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(maintenance, "PRUNE_BATCH_ROWS", 10)
    for n in range(35):
        _add(db, n, hours=24 * 20)
    kept = _add(db, 99)
    changes: list[int] = []
    total = db._conn.total_changes

    def pause(_seconds: float) -> None:
        nonlocal total
        assert not db._conn.in_transaction
        changes.append(db._conn.total_changes - total)
        total = db._conn.total_changes

    monkeypatch.setattr(maintenance.time, "sleep", pause)
    assert db.prune_old_records(14) == 35
    assert changes and max(changes) <= 15  # The rest of one batch and the next one
    assert [r["id"] for r in db.list_dns_logs()] == [kept]


def test_file_stops_growing(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    db = WatchdogDB(tmp_path / "watchdog.db")
    monkeypatch.setattr(db, "VACUUM_MIN_FREELIST_RATIO", 1)  # Reuse, not compaction
    start = utc_now()
    pages = []
    try:
        for day in range(12):
            now = start + timedelta(days=day)
            with db.write_transaction():
                for n in range(1500):
                    at = now - timedelta(seconds=(1500 - n) * 50)
                    _add(db, n, timestamp=at.isoformat(), raw_line="x" * 400)
            monkeypatch.setattr(maintenance, "utc_now", lambda now=now: now)
            db.prune_old_records(3)
            pages.append(db._conn.execute("PRAGMA page_count").fetchone()[0])
            assert len(_raw_ids(db)) == 1500
    finally:
        db.close()
    assert max(pages[6:]) <= pages[5] * 1.03


@pytest.mark.parametrize("closing_pause", [1, 3])  # Original lines, then whole rows
def test_close_during_pruning(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, closing_pause: int
) -> None:
    db = WatchdogDB(tmp_path / "watchdog.db")
    monkeypatch.setattr(maintenance, "PRUNE_BATCH_ROWS", 2)
    for n in range(5):
        _add(db, n, hours=24 * 20)
    pauses: list[float] = []

    def pause(seconds: float) -> None:
        pauses.append(seconds)
        if len(pauses) == closing_pause:
            db.close()

    monkeypatch.setattr(maintenance.time, "sleep", pause)
    db.prune_old_records(14)
    assert len(pauses) == closing_pause
    db.prune_old_records(14)  # Started just after closing
    db.upgrade_rcode_index()
    db = WatchdogDB(tmp_path / "watchdog.db")
    try:
        db.prune_old_records(14)
        assert db.list_dns_logs() == [] and _raw_ids(db) == []
    finally:
        db.close()


def test_a_nested_savepoint_undoes_only_itself(db: WatchdogDB) -> None:
    with db._lock, db.savepoint():
        _add(db, 1)
        with pytest.raises(KeyError), db.savepoint():
            _add(db, 2)
            raise KeyError
        _add(db, 3)
    assert not db._conn.in_transaction
    assert [r["domain"] for r in db.list_dns_logs()] == ["d3.example", "d1.example"]


def test_a_failed_commit_ends_the_transaction(tmp_path: Path) -> None:
    db = WatchdogDB(tmp_path / "watchdog.db")
    try:
        db._conn.execute("PRAGMA busy_timeout=0")
        db._conn.execute("PRAGMA journal_mode=DELETE")
        reader = sqlite3.connect(db.db_path, isolation_level=None)
        reader.execute("BEGIN")
        reader.execute("SELECT COUNT(*) FROM dns_queries").fetchone()  # Blocks the commit
        with pytest.raises(sqlite3.OperationalError):
            _add(db, 1)
        reader.close()
        assert not db._conn.in_transaction
        _add(db, 2)
        assert [r["domain"] for r in db.list_dns_logs()] == ["d2.example"]
    finally:
        db.close()


def test_a_failed_insert_leaves_nothing_behind(db: WatchdogDB) -> None:
    db._conn.execute("DROP TABLE device_domains")
    with pytest.raises(sqlite3.OperationalError):
        _add(db, 1)
    assert not db._conn.in_transaction
    assert db.list_dns_logs() == [] and _raw_ids(db) == []


def test_api_and_explain_when_the_line_is_gone(tmp_path: Path) -> None:
    db = WatchdogDB(tmp_path / "watchdog.db")
    old, recent = _add(db, 1, hours=30), _add(db, 2)
    db.close()
    settings = _settings(tmp_path)
    with TestClient(create_app(settings)) as client:  # Prunes at startup
        lines = {recent: "dnsmasq[1]: 2 original line", old: ""}
        exported = json.loads(client.get("/api/logs/export?format=json").text)
        for rows in (
            client.get("/api/logs").json(),
            client.get("/api/logs/paged").json()["items"],
            exported,
        ):
            assert {r["id"]: r["raw_line"] for r in rows} == lines
        assert "d1.example" in client.get("/api/logs/export?format=csv").text
        text = client.get(f"/api/logs/{old}/explain").json()["markdown"]
        assert "**Raw Line:** (no longer stored: original lines are kept for 24 hours)" in text
        text = client.get(f"/api/logs/{recent}/explain").json()["markdown"]
        assert "**Raw Line:** `dnsmasq[1]: 2 original line`" in text


# --- Databases from 0.8.0 ---


def _as_080(tmp_path: Path, rows: int = 3) -> Path:
    """A database as 0.8.0 leaves it: full index, original lines in `dns_queries`."""
    path = tmp_path / "watchdog.db"
    db = WatchdogDB(path)
    for n in range(rows):
        _add_as_080(db, n)
    db._conn.execute(f"DROP INDEX {RCODE_INDEX}")
    db._conn.execute("DROP TABLE dns_raw_lines")
    db._conn.execute(OLD_INDEX_SQL)
    db.close()
    return path


def test_upgrade_keeps_and_finds_lines_stored_in_the_row(tmp_path: Path) -> None:
    db = WatchdogDB(_as_080(tmp_path))
    try:
        new = _add(db, 9)
        rows = db.list_dns_logs()
        assert [r["id"] for r in rows] == [new, 3, 2, 1]
        assert all("original line" in r["raw_line"] for r in rows)
        assert len(db.list_dns_logs(search="original line")) == 4
        assert build_log_prompt(db, _settings(tmp_path), 1) is not None
        # A UDP line stored just before the upgrade still matches its copy in a batch.
        now = utc_now().isoformat()
        assert [r[0] for r in db.find_udp_lines("dns_queries", now, now)] == [1, 2, 3]
        db.claim_udp_line("dns_queries", 1, "dnsmasq[1]: 0 original line")
        assert [r[0] for r in db.find_udp_lines("dns_queries", now, now)] == [2, 3]
    finally:
        db.close()


def test_start_does_not_wait_for_the_index(tmp_path: Path) -> None:
    path = _as_080(tmp_path)
    db = WatchdogDB(path)
    try:
        assert _dns_indexes(db) == {"idx_dns_queries_rcode"}
        since = (utc_now() - timedelta(hours=1)).isoformat()
        assert db.count_recent_rcode(rcode="NXDOMAIN", since_iso=since) == 3
        db.upgrade_rcode_index()
        assert _dns_indexes(db) == {RCODE_INDEX}
        assert db.count_recent_rcode(rcode="NXDOMAIN", since_iso=since) == 3
        db.upgrade_rcode_index()  # Nothing left to do
    finally:
        db.close()


def test_interrupted_upgrade_continues_and_080_can_return(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = _as_080(tmp_path)
    db = WatchdogDB(path)
    change = db._change_index

    def stop_before_drop(sql: str) -> None:
        if sql.startswith("DROP"):
            raise KeyboardInterrupt
        change(sql)

    monkeypatch.setattr(db, "_change_index", stop_before_drop)
    with pytest.raises(KeyboardInterrupt):
        db.upgrade_rcode_index()
    assert _dns_indexes(db) == {"idx_dns_queries_rcode", RCODE_INDEX}
    db.close()

    for _ in range(2):  # The second time after 0.8.0 ran on this file
        db = WatchdogDB(path)
        db.upgrade_rcode_index()
        assert _dns_indexes(db) == {RCODE_INDEX}
        db._conn.execute(OLD_INDEX_SQL)
        _add_as_080(db, 7)
        assert all(r["raw_line"] for r in db.list_dns_logs())
        db.close()


def test_app_upgrades_the_index_in_the_background(tmp_path: Path) -> None:
    path = _as_080(tmp_path)
    with TestClient(create_app(_settings(tmp_path, prune_interval_seconds=0))) as client:
        assert len(client.get("/api/logs").json()) == 3
        reader = sqlite3.connect(path)
        try:
            deadline = time.monotonic() + 5
            sql = "SELECT name FROM sqlite_master WHERE name LIKE 'idx_dns_queries_rcode%'"
            while reader.execute(sql).fetchall() != [(RCODE_INDEX,)]:
                assert time.monotonic() < deadline
                time.sleep(0.01)
        finally:
            reader.close()


def test_close_during_the_upgrade(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    db = WatchdogDB(_as_080(tmp_path))
    change = db._change_index

    def close_after_create(sql: str) -> None:
        change(sql)
        db.close()

    monkeypatch.setattr(db, "_change_index", close_after_create)
    db.upgrade_rcode_index()  # The second change finds the database closed
    db = WatchdogDB(tmp_path / "watchdog.db")
    try:
        db.upgrade_rcode_index()
        assert _dns_indexes(db) == {RCODE_INDEX}
    finally:
        db.close()


def test_big_databases_are_not_vacuumed_while_running(db: WatchdogDB) -> None:
    limit = db.VACUUM_MAX_USED_PAGES
    assert db._should_vacuum(2 * limit, limit)
    assert not db._should_vacuum(2 * limit + 2, limit)
