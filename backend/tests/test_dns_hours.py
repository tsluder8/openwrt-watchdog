"""Views built from hourly counts must equal a count of every row, whatever happened."""

from __future__ import annotations

import random
import sqlite3
import threading
import time
from collections import Counter, defaultdict
from collections.abc import Iterator
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from app.config import Settings
from app.db import WatchdogDB, devices, dns, dns_hours, maintenance
from app.main import create_app

NOW = datetime(2026, 3, 10, 14, 17, 43, tzinfo=timezone.utc)
MACS = [f"02:00:00:00:00:0{n}" for n in range(4)]
TABLES = [kind.table for kind in dns_hours.ALL_COUNTS]
TRIGGERS = [f"dns_queries_{change}_unmarks_hour" for change in ("insert", "delete", "update")]


class Clock:
    now = NOW


@pytest.fixture
def clock(monkeypatch: pytest.MonkeyPatch) -> Clock:
    clock = Clock()
    for module in (devices, dns, dns_hours, maintenance):
        monkeypatch.setattr(module, "utc_now", lambda: clock.now)
    monkeypatch.setattr(dns_hours, "HOUR_PAUSE_SECONDS", 0)
    monkeypatch.setattr(dns_hours, "WRITE_PAUSE_SECONDS", 0)
    return clock


@pytest.fixture
def db(tmp_path: Path, clock: Clock) -> Iterator[WatchdogDB]:
    database = WatchdogDB(tmp_path / "watchdog.db")
    yield database
    database.close()


def _add(db: WatchdogDB, at: datetime | str, **columns: Any) -> None:
    values: dict[str, Any] = {
        "timestamp": at if isinstance(at, str) else at.isoformat(),
        "client_ip": "192.168.1.50",
        "client_mac": None,
        "query_type": "A",
        "domain": "a.example",
        "action": "query",
        **columns,
    }
    db.insert_dns_query(**values)


def _ago(clock: Clock, hours: float) -> datetime:
    return clock.now - timedelta(hours=hours)


def _states(db: WatchdogDB) -> dict[str, str]:
    return dict(
        tuple(row) for row in db._conn.execute("SELECT hour, state FROM dns_counted_hours")
    )


# --- The reference: plain Python over every row, without any shared code ---


def _top(counts: Counter[Any], limit: int, *, ascending: bool = False) -> list[Any]:
    names = sorted(counts, reverse=not ascending)
    return sorted(names, key=lambda name: -counts[name])[:limit]


def _expected(db: WatchdogDB, now: datetime, range_key: str) -> dict[str, Any]:
    length = {"1h": 3600, "24h": 86400, "7d": 7 * 86400}[range_key]
    start = now - timedelta(seconds=length)
    rows = [
        dict(r)
        for r in db._conn.execute(
            "SELECT *, CAST(strftime('%s', timestamp) AS INTEGER) AS epoch FROM dns_queries"
        )
        if r["timestamp"] >= start.isoformat()
    ]
    queries = [r for r in rows if r["action"] == "query"]
    hits = queries or rows

    def domains(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
        rows = [r for r in rows if r["domain"]]
        tags: dict[str, str] = defaultdict(str)
        for r in rows:
            tags[r["domain"]] = max(tags[r["domain"]], r["domain_tag"])
        counts = Counter(r["domain"] for r in rows)
        return [
            {"domain": name, "hits": counts[name], "tag": tags[name]}
            for name in _top(counts, 15, ascending=True)
        ]

    def listed(name: str, values: list[str], limit: int = 15) -> list[dict[str, Any]]:
        counts = Counter(value for value in values if value)
        return [{name: value, "count": counts[value]} for value in _top(counts, limit)]

    known = {r["mac"]: r for r in db._conn.execute("SELECT * FROM devices")}
    clients: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for r in hits:
        if r["client_mac"] is not None or r["client_ip"]:
            clients[r["client_mac"] or r["client_ip"]].append(r)
    talkers = []
    for key in _top(Counter({k: len(v) for k, v in clients.items()}), 12):
        macs = [r["client_mac"] for r in clients[key] if r["client_mac"] is not None]
        ip = max(r["client_ip"] for r in clients[key])
        device = known.get(key)
        talkers.append(
            {
                "client_mac": max(macs, default=None),
                "client_ip": ip,
                "label": (device and (device["custom_name"] or device["hostname"]))
                or ip
                or max(macs, default=None)
                or "unknown",
                "category": device["category"] if device else "guest",
                "vendor": device["vendor"] if device else "Unknown",
                "hits": len(clients[key]),
            }
        )

    timeline = [
        dict.fromkeys(("forwarded", "cached", "blocked", "error"), 0) for _ in range(12)
    ]
    online = [False] * 12
    only_queries = [0] * 12
    for r in rows:
        if r["epoch"] is None:
            continue
        # Rounds towards zero, so times up to one step before the start are in the first.
        index = int((r["epoch"] - start.timestamp()) / (length / 12))
        if index < 0:
            continue
        index = min(index, 11)
        online[index] = True
        action, rcode = r["action"].lower(), r["rcode"].upper()
        only_queries[index] += action == "query"
        if rcode in ("NXDOMAIN", "SERVFAIL", "REFUSED"):
            timeline[index]["error"] += 1
        elif action == "blocked" or rcode == "BLOCKED":
            timeline[index]["blocked"] += 1
        elif action in ("cached", "forwarded"):
            timeline[index][action] += 1
    for index, bucket in enumerate(timeline):
        if not any(bucket.values()):
            bucket["forwarded"] = only_queries[index]
        bucket["collector_online"] = online[index]
    return {
        "top_domains": domains(hits),
        "top_blocked": domains(
            [r for r in rows if r["action"] == "blocked" or r["rcode"] == "BLOCKED"]
        ),
        "top_nxdomain": domains([r for r in rows if r["rcode"].upper() == "NXDOMAIN"]),
        "top_talkers": talkers,
        "query_types": listed("query_type", [r["query_type"].upper() for r in hits]),
        "domain_tags": listed("tag", [r["domain_tag"] for r in hits]),
        "upstreams": listed(
            "upstream", [r["upstream_or_reply"] for r in rows if r["action"] == "forwarded"]
        ),
        "timeline": timeline,
    }


def _check(db: WatchdogDB, clock: Clock) -> None:
    for range_key in ("1h", "24h", "7d"):
        found = db.get_analytics(range_key)
        del found["range"], found["since"]
        found["upstreams"] = [
            {"upstream": r["upstream"], "count": r["count"]} for r in found["upstreams"]
        ]
        found["timeline"] = [
            {k: v for k, v in bucket.items() if k not in ("label", "since", "until")}
            for bucket in db.get_timeline(range_key)
        ]
        assert found == _expected(db, clock.now, range_key), range_key


# --- Random histories ---


def _random_row(rng: random.Random, only_queries: bool) -> dict[str, Any]:
    mac = rng.choice([None, None, "", *MACS])
    action = rng.choice(["query", "query", "Query", "forwarded", "cached", "blocked", "reply"])
    return {
        "client_ip": rng.choice(["", *(f"192.168.1.{n}" for n in range(1, 16)), "2001:db8::1"]),
        "client_mac": mac,
        "query_type": rng.choice(["", "A", "a", "AAAA", *(f"TYPE{n}" for n in range(16))]),
        "domain": rng.choice(["", *(f"d{n}.example" for n in range(25))]),
        "action": "query" if only_queries else action,
        "rcode": rng.choice(["", "", "NOERROR", "BLOCKED", "NXDOMAIN", "nxdomain", "SERVFAIL"]),
        "domain_tag": rng.choice(["", "", *(f"tag{n}" for n in range(17))]),
        "upstream_or_reply": rng.choice(["", *(f"192.0.2.{n}" for n in range(17))]),
    }


def _random_time(rng: random.Random, now: datetime, hours: float) -> str:
    at = now - timedelta(hours=rng.uniform(0, hours))
    kind = rng.random()
    if kind < 0.3:  # On and next to the edges of hours, buckets, and the range itself
        at = rng.choice([at.replace(minute=0, second=0), at.replace(minute=17, second=43)])
        at = at.replace(microsecond=0) + timedelta(seconds=rng.choice([-1, 0, 0, 1]))
    elif kind < 0.6:
        at = at.replace(microsecond=0)
    return at.isoformat()


def _add_random(
    db: WatchdogDB, rng: random.Random, now: datetime, count: int, hours: float, only_queries: bool
) -> None:
    with db.write_transaction():
        for _ in range(count):
            _add(db, _random_time(rng, now, hours), **_random_row(rng, only_queries))


class _Interrupted(Exception):
    pass


def _interrupt_counting(db: WatchdogDB, monkeypatch: pytest.MonkeyPatch, after: int) -> None:
    write = db._write_counts
    left = [after]

    def stop(*args: Any) -> bool:
        left[0] -= 1
        if left[0] < 0:
            raise _Interrupted
        return write(*args)

    with monkeypatch.context() as patch:
        patch.setattr(db, "_write_counts", stop)
        try:
            db.count_dns_hours()
        except _Interrupted:
            pass


def _run_080(path: Path, rng: random.Random, now: datetime, only_queries: bool) -> None:
    """Change the file with the statements of 0.8.0, which knows nothing about counts."""
    conn = sqlite3.connect(path, isolation_level=None)
    for _ in range(rng.choice([0, 1, 30])):
        row = {
            "timestamp": _random_time(rng, now, 100),
            **_random_row(rng, only_queries),
            "raw_line": "x",
        }
        conn.execute(
            f"INSERT INTO dns_queries ({', '.join(row)}) VALUES ({', '.join('?' * len(row))})",
            tuple(row.values()),
        )
    if rng.random() < 0.5:
        conn.execute(
            """
            UPDATE dns_queries SET client_mac = ? WHERE id IN (
                SELECT id FROM dns_queries
                WHERE client_ip = ? AND client_mac IS NULL AND timestamp >= ? LIMIT ?
            )
            """,
            (MACS[0], f"192.168.1.{rng.randint(1, 15)}", "", 20_000),
        )
    if rng.random() < 0.5:
        cutoff = now - timedelta(hours=rng.uniform(90, 170))
        conn.execute("DELETE FROM dns_queries WHERE timestamp < ?", (cutoff.isoformat(),))
    conn.close()


@pytest.mark.parametrize("seed", range(8))
def test_random_histories(
    tmp_path: Path, clock: Clock, monkeypatch: pytest.MonkeyPatch, seed: int
) -> None:
    rng = random.Random(seed)
    only_queries = seed % 4 == 3  # The fallbacks for logs without outcomes
    path = tmp_path / "watchdog.db"
    db = WatchdogDB(path)
    monkeypatch.setattr(dns_hours, "WRITE_BATCH_ROWS", 7)
    monkeypatch.setattr(maintenance, "PRUNE_BATCH_ROWS", 40)
    monkeypatch.setattr(maintenance, "PRUNE_PAUSE_SECONDS", 0)
    used = 0
    try:
        for mac in MACS[:3]:
            db.upsert_device(mac, "", rng.choice(["", f"host-{mac[-1]}"]), "Example")
        _add_random(db, rng, clock.now, 1500, 200, only_queries)
        for _ in range(14):
            step = rng.choice(
                ["count", "count", "late", "future", "address", "prune", "restart",
                 "interrupt", "0.8.0", "clock", "clock"]
            )  # fmt: skip
            if step == "count":
                db.count_dns_hours()
            elif step == "late":
                _add_random(db, rng, clock.now, rng.choice([1, 40]), 190, only_queries)
            elif step == "future":
                _add_random(
                    db, rng, clock.now + timedelta(hours=30), 10, 30, only_queries
                )
            elif step == "address":
                address = rng.choice(["2001:db8::1", f"192.168.1.{rng.randint(1, 15)}"])
                db.record_device_addresses(rng.choice(MACS), [(address, True)])
            elif step == "prune":
                db.prune_old_records(rng.choice([0, 3, 6, 7]))
            elif step == "interrupt":
                _interrupt_counting(db, monkeypatch, rng.randint(0, 60))
            elif step == "clock":
                clock.now += timedelta(seconds=rng.choice([17, 600, 3600, 30_000]))
            else:
                db.close()
                if step == "0.8.0":
                    _run_080(path, rng, clock.now, only_queries)
                db = WatchdogDB(path)
            _check(db, clock)
            used += "complete" in _states(db).values()
        assert used, "no counts were used"
        db.count_dns_hours()
        _check(db, clock)
        assert set(_states(db).values()) == {"complete"}
        assert db._uncounted_hours() == []
    finally:
        db.close()


# --- Each change on its own ---


def _change(db: WatchdogDB, clock: Clock, name: str) -> None:
    if name == "insert":
        _add(db, _ago(clock, 5))
    elif name == "delete":
        db.prune_old_records(2)
    else:
        db.record_device_addresses(MACS[0], [("2001:db8::1", True)])


def _counted_history(db: WatchdogDB, clock: Clock) -> None:
    for hours in (60, 47, 5, 4):
        _add(db, _ago(clock, hours), client_ip="2001:db8::1")
    db.count_dns_hours()
    assert list(_states(db).values()) == ["complete"] * 4
    _check(db, clock)


@pytest.mark.parametrize("change", ["insert", "delete", "update"])
def test_every_change_clears_the_mark(db: WatchdogDB, clock: Clock, change: str) -> None:
    _counted_history(db, clock)
    _change(db, clock, change)
    assert len(_states(db)) == {"insert": 3, "delete": 3, "update": 0}[change]
    _check(db, clock)


@pytest.mark.parametrize("trigger", TRIGGERS)
def test_a_mark_that_is_not_cleared_is_noticed(
    db: WatchdogDB, clock: Clock, trigger: str
) -> None:
    """Proves that `_check()` finds wrong counts, and that nothing else hides them."""
    _counted_history(db, clock)
    db._conn.execute(f"DROP TRIGGER {trigger}")
    _change(db, clock, trigger.split("_")[2])
    with pytest.raises(AssertionError):
        _check(db, clock)


def test_changing_any_counted_column_clears_the_mark(db: WatchdogDB, clock: Clock) -> None:
    _counted_history(db, clock)
    columns = {r["name"] for r in db._conn.execute("PRAGMA table_info(dns_queries)")}
    hour = _ago(clock, 5).isoformat()[:13]
    row_id = db._conn.execute(
        "SELECT id FROM dns_queries WHERE timestamp LIKE ?", (f"{hour}%",)
    ).fetchone()[0]
    for column in columns - {"id", "query_id", "raw_line"}:
        db.count_dns_hours()
        assert _states(db)[hour] == "complete"
        db._conn.execute(f"UPDATE dns_queries SET {column} = {column} WHERE id = ?", (row_id,))
        assert hour not in _states(db), column
    # A UDP line that also came in a batch only changes its original line.
    db.count_dns_hours()
    db.claim_udp_line("dns_queries", row_id, "dnsmasq[1]: line")
    assert _states(db)[hour] == "complete"


def test_moving_a_row_clears_both_hours(db: WatchdogDB, clock: Clock) -> None:
    _counted_history(db, clock)
    old, new = _ago(clock, 5).isoformat(), _ago(clock, 4).isoformat()
    db._conn.execute("UPDATE dns_queries SET timestamp = ? WHERE timestamp = ?", (new, old))
    assert len(_states(db)) == 2
    _check(db, clock)


def test_an_undone_change_keeps_the_mark(db: WatchdogDB, clock: Clock) -> None:
    _counted_history(db, clock)
    with pytest.raises(KeyError), db.write_transaction():
        _add(db, _ago(clock, 5))
        assert len(_states(db)) == 3
        raise KeyError
    assert len(_states(db)) == 4
    _check(db, clock)


# --- Counting ---


def test_only_finished_hours_are_counted(db: WatchdogDB, clock: Clock) -> None:
    clock.now = NOW.replace(minute=1, second=59)
    for hours in (-3, 0, 1, 2):
        _add(db, _ago(clock, hours))
    assert db.count_dns_hours() == 1  # Lines of the last hour may still arrive
    clock.now += timedelta(seconds=1)
    assert db.count_dns_hours() == 1
    assert db.count_dns_hours() == 0
    assert list(_states(db)) == ["2026-03-10T12", "2026-03-10T13"]
    _check(db, clock)
    # The clock goes back. The counts stay right, and hours that go on are not counted.
    clock.now -= timedelta(hours=2)
    _add(db, clock.now)
    assert db.count_dns_hours() == 0
    _check(db, clock)


@pytest.mark.parametrize("when", ["marked", "read", "written"])
def test_a_change_while_counting(
    db: WatchdogDB, clock: Clock, monkeypatch: pytest.MonkeyPatch, when: str
) -> None:
    at = _ago(clock, 5)
    _add(db, at)
    calls = [0]

    def change() -> None:
        calls[0] += 1
        if calls[0] == 1:
            _add(db, at, domain="late.example")

    snapshot, write = db._read_snapshot, db._write_counts

    def read_later() -> Any:
        if _states(db):  # Marked as `counting`
            change()
        return snapshot()

    def write_later(hour: str, sql: str, values: Any) -> bool:
        if when == "read" or sql.startswith("UPDATE"):
            change()
        return write(hour, sql, values)

    with monkeypatch.context() as patch:
        if when == "marked":
            patch.setattr(db, "_read_snapshot", read_later)
        else:
            patch.setattr(db, "_write_counts", write_later)
        assert db.count_dns_hours() == 0
    assert calls[0] and _states(db) == {}
    _check(db, clock)
    assert db.count_dns_hours() == 1
    _check(db, clock)


def test_views_stay_right_while_rows_arrive_and_are_counted(
    db: WatchdogDB, clock: Clock
) -> None:
    for hours in (3, 2, 1):
        _add(db, _ago(clock, hours))
    stop = threading.Event()
    errors: list[BaseException] = []

    def repeat(work: Any) -> None:
        try:
            while not stop.is_set():
                work()
        except BaseException as exc:
            errors.append(exc)

    def total() -> int:
        with db._read_connection() as conn:
            return int(conn.execute("SELECT COUNT(*) FROM dns_queries").fetchone()[0])

    used = [0]

    def read() -> None:
        before = total()
        (domain,) = db.get_analytics("24h")["top_domains"]
        shown = sum(bucket["forwarded"] for bucket in db.get_timeline("24h"))
        after = total()
        assert before <= domain["hits"] <= shown <= after
        used[0] += "complete" in _states(db).values()

    def write() -> None:
        for hours in (3, 2, 1):
            _add(db, _ago(clock, hours))
        time.sleep(0.01)

    threads = [
        threading.Thread(target=repeat, args=(work,))
        for work in (read, write, db.count_dns_hours)
    ]
    for thread in threads:
        thread.start()
    time.sleep(1.5)
    stop.set()
    for thread in threads:
        thread.join()
    assert errors == []
    assert used[0]


def test_counts_are_written_in_short_transactions(
    db: WatchdogDB, clock: Clock, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(dns_hours, "WRITE_BATCH_ROWS", 10)
    with db.write_transaction():
        for n in range(95):
            _add(db, _ago(clock, 5), domain=f"d{n}.example")
    changes: list[int] = []
    total = db._conn.total_changes

    def pause(_seconds: float) -> None:
        nonlocal total
        assert not db._conn.in_transaction
        changes.append(db._conn.total_changes - total)
        total = db._conn.total_changes

    monkeypatch.setattr(dns_hours.time, "sleep", pause)
    assert db.count_dns_hours() == 1
    assert sum(changes) >= 95 and max(changes) <= 11  # A batch and the mark


@pytest.mark.parametrize("closing_pause", [1, 4, 9])
def test_close_while_counting(
    tmp_path: Path, clock: Clock, monkeypatch: pytest.MonkeyPatch, closing_pause: int
) -> None:
    db = WatchdogDB(tmp_path / "watchdog.db")
    _add(db, _ago(clock, 5))
    pauses = [0]

    def pause(_seconds: float) -> None:
        pauses[0] += 1
        if pauses[0] == closing_pause:
            db.close()

    with monkeypatch.context() as patch:
        patch.setattr(dns_hours.time, "sleep", pause)
        db.count_dns_hours()
    db.count_dns_hours()  # Started just after closing
    db = WatchdogDB(tmp_path / "watchdog.db")
    try:
        _check(db, clock)
        db.count_dns_hours()
        assert list(_states(db).values()) == ["complete"]
        _check(db, clock)
    finally:
        db.close()


@pytest.mark.parametrize(
    "odd",
    [
        "",
        "garbage",
        "2026",
        "2026-03-10 09:30:00",
        "2026-03-10T09:30:00+02:00",
        "2026-03-10T09:59:59.9999+00:00",
        "2026-03-10T09",
        "2026-02-30T05:00:00+00:00",
        "9999-12-31T23:59:59+00:00",
    ],
)
def test_odd_timestamps(db: WatchdogDB, clock: Clock, odd: str) -> None:
    for hours in (30 * 24, 14 * 24, 12, 5, 4):
        _add(db, _ago(clock, hours))
    _add(db, odd, domain="odd.example")
    assert db.count_dns_hours() >= 4
    _check(db, clock)
    _add(db, odd, domain="odd.example")
    _check(db, clock)
    db.count_dns_hours()
    _check(db, clock)
    assert "complete" in _states(db).values()
    assert db.count_dns_hours() == 0  # Does not try such hours again and again


def test_regular_forms_of_a_timestamp_are_counted(db: WatchdogDB, clock: Clock) -> None:
    for form in ("09:30", "09:30:15", "09:30Z", "09:30:15Z", "09:30:15.25+00:00", "09:17:43"):
        _add(db, f"2026-03-10T{form}")
    db.count_dns_hours()
    assert _states(db) == {"2026-03-10T09": "complete"}
    for minute in (0, 17, 30, 31):  # Also as the minute in which a bucket starts
        clock.now = NOW.replace(minute=minute, second=20)
        _check(db, clock)


# --- Retention and 0.8.0 ---


def _count_rows(db: WatchdogDB) -> dict[str, set[str]]:
    return {
        table: {r["hour"] for r in db._conn.execute(f"SELECT hour FROM {table}")}
        for table in TABLES
    }


def test_retention_deletes_counts_with_their_rows(db: WatchdogDB, clock: Clock) -> None:
    for hours in (80, 72.2, 71.9, 5):
        _add(db, _ago(clock, hours), action="forwarded", upstream_or_reply="192.0.2.1")
    db.count_dns_hours()
    before = _count_rows(db)
    db.prune_old_records(0)
    assert _count_rows(db) == before and len(before[TABLES[0]]) == 3
    db.prune_old_records(3)
    kept = {_ago(clock, 5).isoformat()[:13]}  # The hour with the limit is counted again
    assert all(hours == kept for hours in _count_rows(db).values())
    assert set(_states(db)) == kept
    _check(db, clock)
    assert db.count_dns_hours() == 1
    _check(db, clock)


def test_counts_left_by_080_are_deleted(tmp_path: Path, clock: Clock) -> None:
    path = tmp_path / "watchdog.db"
    db = WatchdogDB(path)
    _counted_history(db, clock)
    db.close()
    conn = sqlite3.connect(path)
    conn.execute("DELETE FROM dns_queries WHERE timestamp < ?", (_ago(clock, 24).isoformat(),))
    conn.commit()
    conn.close()
    db = WatchdogDB(path)
    try:
        assert len(_states(db)) == 2 and len(_count_rows(db)[TABLES[0]]) == 4
        _check(db, clock)
        assert db.delete_unmarked_counts() == 2
        assert _count_rows(db)[TABLES[0]] == set(_states(db))
        _check(db, clock)
    finally:
        db.close()


def test_the_app_counts_in_the_background(tmp_path: Path) -> None:
    path = tmp_path / "watchdog.db"
    db = WatchdogDB(path)
    now = datetime.now(timezone.utc)
    for hours in (3, 30):
        _add(db, now - timedelta(hours=hours))
    left_by_080 = "INSERT INTO dns_hourly_upstreams VALUES ('2026-01-01T00', '192.0.2.1', 5)"
    db._conn.execute(left_by_080)
    db.close()
    settings = Settings(
        db_path=path,
        syslog_host="127.0.0.1",
        syslog_port=0,
        enable_syslog=False,
        retention_days=14,
        repo_root=tmp_path,
        frontend_dist=tmp_path / "none",
        api_base_url="http://localhost:8080",
        webhook_url="",
        enable_wan_probe=False,
        prune_interval_seconds=0,
    )
    with TestClient(create_app(settings)) as client:
        reader = sqlite3.connect(path)
        try:
            deadline = time.monotonic() + 5
            sql = "SELECT COUNT(*) FROM dns_counted_hours WHERE state = 'complete'"
            while reader.execute(sql).fetchone()[0] < 2:
                assert time.monotonic() < deadline
                time.sleep(0.01)
            assert not reader.execute("SELECT * FROM dns_hourly_upstreams").fetchall()
        finally:
            reader.close()
        (domain,) = client.get("/api/analytics?range=7d").json()["top_domains"]
        assert domain["hits"] == 2


def test_retention_during_a_run_leaves_no_empty_marks(
    db: WatchdogDB, clock: Clock, monkeypatch: pytest.MonkeyPatch
) -> None:
    for hours in (240, 239, 5):
        _add(db, _ago(clock, hours))
    count = db._count_dns_hour

    def count_then_prune(hour: str) -> bool:
        done = count(hour)
        db.prune_old_records(7)
        return done

    monkeypatch.setattr(db, "_count_dns_hour", count_then_prune)
    assert db.count_dns_hours() == 1
    assert _states(db) == {_ago(clock, 5).isoformat()[:13]: "complete"}
    _check(db, clock)


def test_an_hour_that_fails_does_not_stop_older_ones(
    db: WatchdogDB, clock: Clock, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    for hours in (5, 4, 3, 2):
        _add(db, _ago(clock, hours))
    bad = _ago(clock, 3).isoformat()[:13]
    write = db._write_counts

    def fail(hour: str, *args: Any) -> bool:
        if hour == bad:
            raise sqlite3.OperationalError("database is locked")
        return write(hour, *args)

    with monkeypatch.context() as patch:
        patch.setattr(db, "_write_counts", fail)
        assert db.count_dns_hours() == 3
    assert bad in caplog.text and _states(db)[bad] == "counting"
    _check(db, clock)
    assert db.count_dns_hours() == 1
    _check(db, clock)


def test_replacing_a_row_clears_both_hours(db: WatchdogDB, clock: Clock) -> None:
    _counted_history(db, clock)
    row_id = db._conn.execute(
        "SELECT id FROM dns_queries WHERE timestamp = ?", (_ago(clock, 5).isoformat(),)
    ).fetchone()[0]
    db._conn.execute(
        "INSERT OR REPLACE INTO dns_queries (id, timestamp, client_ip, domain, action)"
        " VALUES (?, ?, '192.168.1.50', 'new.example', 'query')",
        (row_id, _ago(clock, 4).isoformat()),
    )
    assert len(_states(db)) == 2
    _check(db, clock)
