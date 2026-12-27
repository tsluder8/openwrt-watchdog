"""Issue #80: numbered log batches from the router, ``POST /api/ingest/logs``."""

from __future__ import annotations

import http.client
import json
import socket
import sqlite3
import ssl
import threading
import time
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from app import log_batches, tls
from app.config import Settings
from app.db import WatchdogDB
from app.db.log_batches import UDP_MATCH_SECONDS, RecentBatchLines
from app.ingest import CollectorStats, ingest_syslog_lines
from app.log_batches import (
    CHUNK_ENTRIES,
    CLOCK_TOLERANCE_MS,
    MAX_ENTRIES,
    correct_times,
    ingest_log_batch,
    parse_log_entries,
)
from app.main import create_app, create_ingest_app
from app.sse import SSEHub

TOKEN = "test-ingest-token"
BOOT = "00000000-0000-4000-8000-000000000001"
BOOT2 = "00000000-0000-4000-8000-000000000002"
DAY = 86_400_000
ROUTER = "192.168.1.1"


def _now_ms() -> int:
    return int(time.time()) * 1000


def _query(n: int, ip: str = "192.168.1.50") -> str:
    return f"dnsmasq[1]: {n} {ip}/40000 query[A] host{n}.example.com from {ip}"


def _entry(log_id: Any, msg: Any = None, at: Any = None, source: Any = 1) -> dict[str, Any]:
    return {
        "msg": _query(log_id) if msg is None else msg,
        "id": log_id,
        "priority": 30,
        "source": source,
        "time": _now_ms() if at is None else at,
    }


def _body(entries: list[dict[str, Any]]) -> bytes:
    return json.dumps({"log": entries}, separators=(",", ":")).encode()


@pytest.fixture
def db(tmp_path: Path) -> Iterator[WatchdogDB]:
    database = WatchdogDB(tmp_path / "watchdog.db")
    database.set_installed_at("2020-01-01T00:00:00+00:00")
    yield database
    database.close()


def _send(db: WatchdogDB, entries: Any, **kwargs: Any) -> dict[str, Any]:
    now = _now_ms()
    fields: dict[str, Any] = {
        "boot_id": BOOT,
        "logd_id": "100",
        "address": ROUTER,
        "router_now_ms": now,
        "uptime_ms": 30 * DAY,
        "received_ms": now,
        **kwargs,
    }
    body = entries if isinstance(entries, bytes) else _body(entries)
    reply = ingest_log_batch(db, body, **fields)
    assert reply is not None
    return reply


def _ids(*ranges: tuple[int, int]) -> list[dict[str, Any]]:
    return [_entry(i) for low, high in ranges for i in range(low, high + 1)]


def _rows(db: WatchdogDB, table: str = "dns_queries") -> list[dict[str, Any]]:
    return [dict(r) for r in db._conn.execute(f"SELECT * FROM {table} ORDER BY rowid")]


def _query_ids(db: WatchdogDB) -> list[int]:
    return [int(r["query_id"]) for r in _rows(db)]


def _gaps(db: WatchdogDB) -> list[tuple[int, int]]:
    return sorted((r["first_seq"], r["last_seq"]) for r in _rows(db, "log_gaps"))


# --- Reading what ubus prints ---

# From OpenWrt 25.12.0; 24.10 prints the same. The message holds bytes that are not UTF-8.
ENTRY = (
    b'"msg": "dnsmasq[1]: 1 192.168.1.50/40000 query[A] example.com from 192.168.1.50"',
    b'"id": 0',
    b'"priority": 30',
    b'"source": 1',
    b'"time": 1798048716871',
)
OTHER = (
    b'"msg": "test: quote \\" back\\\\slash \\t },{\\"msg\\": \xff\xc3 end \\u0001"',
    b'"id": 1',
    b'"priority": 13',
    b'"source": 1',
    b'"time": 1798048716873',
)


def _indented(*entries: tuple[bytes, ...]) -> bytes:
    items = b",\n".join(
        b"\t\t{\n\t\t\t" + b",\n\t\t\t".join(e) + b"\n\t\t}" for e in entries
    )
    return b'{\n\t"log": [\n' + (items or b"\t\t") + b"\n\t]\n}\n"


COMPACT = (
    b'{"log":['
    + b",".join(b"{" + b",".join(f.replace(b'": ', b'":', 1) for f in e) + b"}" for e in (ENTRY, OTHER))
    + b"]}\n"
)
INDENTED = _indented(ENTRY, OTHER)


@pytest.mark.parametrize(
    "body",
    [
        COMPACT,
        INDENTED,
        b"".join(INDENTED.splitlines(keepends=True)[2:16]),  # No wrapper
        b"".join(INDENTED.splitlines(keepends=True)[:9])
        + b"".join(INDENTED.splitlines(keepends=True)[9:16]),  # Only its start
        b"\n".join(b"{ " + b", ".join(e) + b" }" for e in (ENTRY, OTHER)),  # jsonfilter
    ],
)
def test_reads_every_form_of_ubus_output(body: bytes) -> None:
    entries, rejected = parse_log_entries(body)
    assert rejected == 0
    assert [e.log_id for e in entries] == [0, 1]
    assert entries[0].message.endswith("query[A] example.com from 192.168.1.50")
    assert entries[1].message == 'test: quote " back\\slash \t },{"msg": \ufffd\ufffd end \x01'
    assert entries[0].time_ms == 1798048716871


def test_slice_with_trailing_comma() -> None:
    first = b"".join(INDENTED.splitlines(keepends=True)[2:9])
    assert first.rstrip().endswith(b"},")
    entries, rejected = parse_log_entries(first)
    assert (len(entries), rejected) == (1, 0)


@pytest.mark.parametrize("body", [b"", b" \n", _indented(), b'{"log":[]}'])
def test_empty_batch_only_asks_for_the_last_id(db: WatchdogDB, body: bytes) -> None:
    assert _send(db, body)["last_id"] is None
    _send(db, _ids((0, 4)))
    reply = _send(db, body)
    assert (reply["last_id"], reply["new"], reply["rejected"]) == (4, 0, 0)


# --- Repeats, order and gaps ---


def test_repeats_and_overlaps_are_stored_once(db: WatchdogDB) -> None:
    assert _send(db, _ids((0, 9)))["last_id"] == 9
    again = _send(db, _ids((0, 9)))
    assert (again["last_id"], again["new"], again["repeated"]) == (9, 0, 10)
    overlap = _send(db, _ids((5, 14), (12, 14)))
    assert (overlap["last_id"], overlap["new"]) == (14, 5)
    assert _query_ids(db) == list(range(15))
    assert _gaps(db) == []


def test_gap_is_recorded_and_filled_by_a_late_batch(db: WatchdogDB) -> None:
    now = _now_ms()
    _send(db, [_entry(i, at=now - 60_000) for i in range(3)])
    reply = _send(db, [_entry(i, at=now - 10_000) for i in range(10, 13)])
    assert (reply["last_id"], reply["missing"]) == (12, 7)
    status = db.get_log_upload_status()
    assert status["missing_entries"] == 7
    [gap] = status["gaps"]
    assert (gap["first_id"], gap["last_id"], gap["missing"]) == (3, 9, 7)
    seconds = datetime.fromisoformat(gap["before_at"]) - datetime.fromisoformat(gap["after_at"])
    assert seconds == timedelta(seconds=50)

    assert _send(db, _ids((5, 6)))["missing"] == -2
    assert _gaps(db) == [(3, 4), (7, 9)]
    assert _send(db, _ids((0, 12)))["last_id"] == 12
    assert _gaps(db) == []
    assert sorted(_query_ids(db)) == list(range(13))
    assert db.get_log_upload_status()["missing_entries"] == 0


def test_gap_inside_a_batch_and_reversed_first_batches(db: WatchdogDB) -> None:
    _send(db, _ids((200, 204), (210, 214)))
    assert _gaps(db) == [(205, 209)]
    _send(db, _ids((100, 104)))  # Arrives late, before the first one ever seen
    assert _gaps(db) == [(105, 199), (205, 209)]
    assert _send(db, _ids((100, 214)))["last_id"] == 214
    assert _gaps(db) == []
    assert sorted(_query_ids(db)) == list(range(100, 215))


def test_concurrent_batches_are_stored_one_at_a_time(tmp_path: Path) -> None:
    with _client(tmp_path) as post, WatchdogDB_(tmp_path) as db:
        bodies = [_body(_ids((n, n + 249))) for n in (0, 200, 400, 0, 200, 400)]
        replies: list[tuple[int, dict[str, Any]]] = []
        threads = [
            threading.Thread(target=lambda b=b: replies.append(post(b))) for b in bodies
        ]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        assert [status for status, _ in replies] == [200] * 6
        assert max(reply["last_id"] for _, reply in replies) == 649
        assert sorted(_query_ids(db)) == list(range(650))
        assert _gaps(db) == []


def test_busy_server_refuses_after_a_wait(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("app.main.LOG_BATCH_WAIT_SECONDS", 0.1)
    app = create_app(_settings(tmp_path))
    with TestClient(app) as client:
        with app.state.db.log_batch_lock:
            busy = _http(client, _body(_ids((0, 1))))
        assert busy.status_code == 503 and busy.headers["Retry-After"]
        assert _http(client, _body(_ids((0, 1)))).json()["last_id"] == 1


# --- Restarts ---


def test_logd_restart_and_reboot_start_a_new_numbering(db: WatchdogDB) -> None:
    now = _now_ms()
    _send(db, [_entry(i, at=now - 9000) for i in range(6)])
    restarted = _send(db, _ids((0, 2)), logd_id="200-12345")
    assert (restarted["last_id"], restarted["new"], restarted["missing"]) == (2, 3, 0)
    # The router's log was already full, so its beginning is gone.
    rebooted = _send(db, _ids((4, 6)), boot_id=BOOT2, uptime_ms=60_000)
    assert (rebooted["last_id"], rebooted["missing"]) == (6, 4)
    [gap] = db.get_log_upload_status()["gaps"]
    assert (gap["boot_id"], gap["first_id"], gap["last_id"]) == (BOOT2, 0, 3)
    assert gap["after_at"] and gap["after_at"] <= gap["before_at"]
    # A late batch from before the restart still belongs to the old numbering.
    assert _send(db, _ids((4, 8)))["last_id"] == 8
    assert len(_rows(db)) == 6 + 3 + 3 + 3


def test_first_log_ever_seen_and_another_router_have_no_gap(db: WatchdogDB) -> None:
    assert _send(db, _ids((500, 502)))["missing"] == 0
    other = _send(db, _ids((70, 72)), boot_id=BOOT2, address="192.168.1.2")
    assert other["missing"] == 0


def test_ids_continue_after_the_32_bit_limit(db: WatchdogDB) -> None:
    now = _now_ms()

    def batch(first: int, count: int) -> list[dict[str, Any]]:
        return [
            _entry((n + 2**31) % 2**32 - 2**31, msg=_query(n % 1000), at=now)
            for n in range(first, first + count)
        ]

    assert _send(db, batch(2**31 - 3, 6))["last_id"] == -(2**31) + 2
    assert _send(db, batch(2**31 + 1, 4))["new"] == 2
    db._conn.execute("UPDATE log_sources SET last_seq = ?", (2**32 - 3,))
    reply = _send(db, batch(2**32 - 4, 8))
    assert (reply["last_id"], reply["new"], reply["missing"]) == (3, 6, 0)
    assert _send(db, batch(2**32 - 4, 8))["new"] == 0
    assert _send(db, batch(2**32 + 5, 1))["missing"] == 1
    # A first batch may also contain the wrap.
    assert _send(db, batch(2**32 - 2, 4), boot_id=BOOT2, address="x")["last_id"] == 1


# --- Bad input ---


@pytest.mark.parametrize(
    ("bad", "marks_received"),
    [
        (b'{"msg":"cut off,"id":5,"source":1}', False),
        (b"ubus: Command failed", False),
        (b"null", False),
        (b'{"msg":' * 3000, False),
        (b'{"msg":"x","source":1,"time":1}', False),
        (b'{"msg":"x","id":"5","source":1,"time":1}', False),
        (b'{"msg":"x","id":true,"source":1,"time":1}', False),
        (b'{"msg":"x","id":5.0,"source":1,"time":1}', False),
        (b'{"msg":"x","id":4294967296,"source":1,"time":1}', False),
        (b'{"msg":"x","id":-2147483649,"source":1,"time":1}', False),
        (b'{"msg":"x","id":' + b"9" * 5000 + b"}", False),
        (b'{"msg":"x","id":4000000000,"source":1,"time":1}', False),
        (b'{"msg":"x","id":1500000000,"source":1,"time":1}', False),
        (b'{"msg":"x","id":-7,"source":1,"time":1}', None),
        (b'{"msg":7,"id":5,"source":1,"time":1}', True),
        (b'{"id":5,"source":1,"time":1}', True),
        (b'{"msg":"x","id":5,"time":1}', True),
        (b'{"msg":"x","id":5,"source":-1,"time":1}', True),
    ],
)
def test_bad_entry_does_not_block_the_rest(
    db: WatchdogDB, bad: bytes, marks_received: bool | None
) -> None:
    def text(low: int, high: int) -> bytes:
        return b",".join(json.dumps(e).encode() for e in _ids((low, high)))

    reply = _send(db, b'{"log":[' + text(0, 4) + b"," + bad + b"," + text(6, 9) + b"]}")
    assert reply["last_id"] == 9
    if marks_received is None:  # Old, but a valid number
        assert reply["new"] == 10
    else:
        assert reply["rejected"] >= 1
        assert _gaps(db) == ([] if marks_received else [(5, 5)])
    assert _query_ids(db) == [0, 1, 2, 3, 4, 6, 7, 8, 9]
    assert _send(db, _ids((8, 12)))["last_id"] == 12


@pytest.mark.parametrize("bad_time", [None, "x", -1, 2**70, 1.5, True])
def test_unusable_time_is_taken_from_the_neighbor(db: WatchdogDB, bad_time: Any) -> None:
    now = _now_ms()
    entries = [_entry(0, at=now - 60_000), _entry(1), _entry(2, at=now)]
    entries[1]["time"] = bad_time
    assert _send(db, entries)["new"] == 3
    times = [r["timestamp"] for r in _rows(db)]
    assert times[1] == times[0] < times[2]


def test_batch_of_only_unusable_entries_is_answered(db: WatchdogDB) -> None:
    _send(db, _ids((0, 1)))
    reply = _send(db, b'{"log":[{"msg":"x"},{"msg":"y"}]}')
    assert (reply["last_id"], reply["rejected"], reply["new"]) == (1, 2, 0)


def test_upload_cut_off_in_the_middle(db: WatchdogDB) -> None:
    body = _body(_ids((0, 9)))
    reply = _send(db, body[: body.index(b'"id":7')])
    assert (reply["last_id"], reply["rejected"]) == (6, 1)
    assert _send(db, body)["last_id"] == 9
    assert _query_ids(db) == list(range(10))


def test_long_lines_and_strange_characters(db: WatchdogDB) -> None:
    long = _query(0) + " x" * 5000
    body = _body([_entry(0, msg=long)])[:-2] + (
        b',{"msg":"dnsmasq[1]: 1 192.168.1.50/4 query[A] a\\ud800\\u0000\xff.example.com'
        b' from 192.168.1.50","id":1,"source":1,"time":%d}]}' % _now_ms()
    )
    assert _send(db, body)["new"] == 2
    assert len(_rows(db)[0]["raw_line"]) <= 2048


def test_entry_that_cannot_be_stored_is_skipped(
    db: WatchdogDB, monkeypatch: pytest.MonkeyPatch
) -> None:
    real = log_batches.store_dns_line

    def fail(db: WatchdogDB, parsed: Any, *args: Any, **kwargs: Any) -> Any:
        result = real(db, parsed, *args, **kwargs)
        if parsed.query_id == "3":
            raise ValueError("test")
        return result

    monkeypatch.setattr(log_batches, "store_dns_line", fail)
    reply = _send(db, _ids((0, 5)))
    assert (reply["last_id"], reply["rejected"], reply["ingested"]) == (5, 1, 5)
    assert _query_ids(db) == [0, 1, 2, 4, 5]


# --- Crashes and database errors ---


def test_lost_reply_and_crash_continue_exactly(
    db: WatchdogDB, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Fail in the second transaction: the first stays, the second leaves nothing."""
    total = CHUNK_ENTRIES * 3
    real = log_batches.store_dns_line

    def fail(db: WatchdogDB, parsed: Any, *args: Any, **kwargs: Any) -> Any:
        if parsed.query_id == str(CHUNK_ENTRIES + 50):
            raise sqlite3.OperationalError("database or disk is full")
        return real(db, parsed, *args, **kwargs)

    batch = _ids((0, total - 1))
    with monkeypatch.context() as patch:
        patch.setattr(log_batches, "store_dns_line", fail)
        with pytest.raises(sqlite3.OperationalError):
            _send(db, batch)
    assert not db.log_batch_lock.locked()
    # What another process, such as a restarted Watchdog, finds on disk.
    with sqlite3.connect(tmp_path / "watchdog.db") as disk:
        [stored] = disk.execute("SELECT COUNT(*) FROM dns_queries").fetchone()
        [last] = disk.execute("SELECT last_seq FROM log_sources").fetchone()
    disk.close()
    assert (stored, last) == (CHUNK_ENTRIES, CHUNK_ENTRIES - 1)

    reply = _send(db, batch)
    assert (reply["last_id"], reply["repeated"]) == (total - 1, CHUNK_ENTRIES)
    assert _query_ids(db) == list(range(total))
    assert _send(db, batch)["new"] == 0


def test_notifications_wait_for_the_commit(
    db: WatchdogDB, monkeypatch: pytest.MonkeyPatch
) -> None:
    sent: list[bool] = []
    monkeypatch.setattr(
        "app.rules._maybe_notify_webhook",
        lambda *a, **k: sent.append(db._conn.in_transaction),
    )
    fails = [_entry(i, msg=_wifi_failure()) for i in range(6)]
    _send(db, fails)
    assert sent == [False]


def _wifi_failure(mac: str = "02:00:00:00:00:09") -> str:
    return f"hostapd: phy0-ap0: AP-STA-POSSIBLE-PSK-MISMATCH {mac}"


# --- Time ---


def _times(times: list[int | None], now: int, uptime: int, received: int, **kw: Any) -> Any:
    return correct_times(
        times, router_now_ms=now, uptime_ms=uptime, received_ms=received, **kw
    )


NOW = 1_800_000_000_000


def test_good_times_are_kept_and_never_in_the_future() -> None:
    times = [NOW - DAY, NOW - 5000, NOW, NOW + 3000]
    assert _times(times, NOW, 2 * DAY, NOW + 1000) == (
        [NOW - DAY, NOW - 5000, NOW, NOW + 1000],
        None,
    )


@pytest.mark.parametrize("router_now", [100_000, NOW - 40 * DAY, NOW + 3 * DAY])
def test_wrong_router_clock_is_corrected(router_now: int) -> None:
    times = [router_now - 50_000, router_now - 1000]
    fixed, offset = _times(times, router_now, 90_000, NOW)
    assert fixed == [NOW - 50_000, NOW - 1000]
    assert offset == NOW - router_now


@pytest.mark.parametrize("stale", [5_000, NOW - 40 * DAY])
def test_entries_from_before_the_clock_was_set(stale: int) -> None:
    """The clock starts in 1970, or at the date of the newest file, until NTP sets it."""
    times = [stale, stale + 10_000, stale + 20_000, NOW - 30_000, NOW - 1000]
    fixed, offset = _times(times, NOW, 60_000, NOW)
    assert fixed == [NOW - 50_000, NOW - 40_000, NOW - 30_000, NOW - 30_000, NOW - 1000]

    # Split into two uploads, the first has no entry with a good time.
    first, offset = _times(times[:2], NOW, 60_000, NOW)
    assert first == [NOW - 60_000, NOW - 50_000]
    second, _ = _times(times[2:], NOW, 60_000, NOW, known_offset_ms=offset)
    assert second == [NOW - 40_000, NOW - 30_000, NOW - 1000]


def test_clock_set_between_two_polls(db: WatchdogDB) -> None:
    now = _now_ms()
    stale = now - 40 * DAY
    _send(
        db,
        [_entry(0, at=stale + 10_000), _entry(1, at=stale + 20_000)],
        router_now_ms=stale + 25_000,
        uptime_ms=25_000,
        received_ms=now - 35_000,
    )
    # Entry 2 is still from before the change, and the only one of its kind here.
    _send(
        db,
        [_entry(1, at=stale + 20_000), _entry(2, at=stale + 30_000), _entry(3, at=now - 5000)],
        uptime_ms=60_000,
    )
    stored = [datetime.fromisoformat(r["timestamp"]).timestamp() for r in _rows(db)]
    assert [now // 1000 - int(t) for t in stored] == [50, 40, 30, 5]


def test_clock_set_back_and_times_after_now() -> None:
    fixed, _ = _times([NOW + DAY, NOW + DAY + 5000, NOW - 1000], NOW, DAY, NOW)
    assert fixed == [NOW - 6000, NOW - 1000, NOW - 1000]
    assert _times([NOW + DAY], NOW, DAY, NOW)[0] == [NOW]


@pytest.mark.parametrize("times", [[None, None], [], [0, NOW + 9 * DAY, 0], [2**53]])
def test_times_always_stay_between_boot_and_arrival(times: list[int | None]) -> None:
    fixed, _ = _times(times, NOW, 60_000, NOW)
    assert all(NOW - 60_000 <= t <= NOW for t in fixed) and len(fixed) == len(times)


# --- Same result as UDP ---

LINES = [
    "dnsmasq[1]: 1 192.168.1.50/40000 query[A] www.example.com from 192.168.1.50",
    "dnsmasq[1]: 1 192.168.1.50/40000 forwarded www.example.com to 127.0.0.1#5053",
    "dnsmasq[1]: 1 192.168.1.50/40000 reply www.example.com is 192.0.2.10",
    "dnsmasq[1]: 2 192.168.1.51/40001 query[AAAA] www.example.com from 192.168.1.51",
    "dnsmasq[1]: 2 192.168.1.51/40001 cached www.example.com is NODATA-IPv6",
    "dnsmasq[1]: 3 192.168.1.51/40002 config ads.example.net is 0.0.0.0",
    "dnsmasq[1]: 4 192.168.1.50/40003 reply query is duplicate",
    "dnsmasq[1]: query[A] plain.example.org from 192.168.1.50",
    "dnsmasq-dhcp[1]: DHCPACK(br-lan) 192.168.1.50 02:00:00:00:00:01 laptop",
    "hostapd: phy0-ap0: AP-STA-CONNECTED 02:00:00:00:00:01 auth_alg=open",
    "hostapd: phy1-ap0: AP-STA-CONNECTED 02:00:00:00:00:01 auth_alg=ft",
    "hostapd: phy1-ap0: STA 02:00:00:00:00:01 IEEE 802.11: disassociated",
    "odhcpd[2]: something else",
    *[_wifi_failure()] * 6,
    *[
        f"dnsmasq[1]: {n} 192.168.1.50/4 reply gone{n}.example.com is NXDOMAIN"
        for n in range(20, 40)
    ],
    *[_query(n) for n in range(100, 310)],
]


def _udp(line: str) -> str:
    return f"<30>Dec 21 23:49:30 {line}"


def _content(db: WatchdogDB) -> dict[str, Any]:
    tables = (
        "dns_queries", "device_domains", "devices", "wifi_events",
        "wifi_roaming_events", "device_events", "alerts",
    )  # fmt: skip
    text = json.dumps({table: _rows(db, table) for table in tables})
    return json.loads(text.replace("<30>Dec 21 23:49:30 ", ""))


def test_same_lines_give_the_same_rows_as_udp(tmp_path: Path) -> None:
    start = _now_ms() - 3_600_000
    contents = []
    for way in ("udp", "batch"):
        db = WatchdogDB(tmp_path / f"{way}.db")
        db.set_installed_at("2020-01-01T00:00:00+00:00")
        seen = datetime.fromtimestamp(start / 1000 - 9, tz=timezone.utc).isoformat()
        db.upsert_device(
            "02:00:00:00:00:01", "192.168.1.50", "laptop", "Test", seen_at=seen
        )
        times = [start + n * 1000 for n in range(len(LINES))]
        if way == "udp":
            for line, ms in zip(LINES, times):
                at = datetime.fromtimestamp(ms / 1000, tz=timezone.utc).isoformat()
                ingest_syslog_lines(db, [_udp(line)], timestamp=at)
        else:
            _send(db, [_entry(n, line, at) for n, (line, at) in enumerate(zip(LINES, times))])
        contents.append(_content(db))
        db.close()
    assert contents[0] == contents[1]
    assert {a["rule_id"] for a in contents[0]["alerts"]} >= {
        "query_spike", "nxdomain_burst", "wifi_auth_failure_burst",
    }  # fmt: skip
    assert contents[0]["wifi_roaming_events"]


def test_only_real_dnsmasq_and_hostapd_messages_are_parsed(db: WatchdogDB) -> None:
    entries = [
        _entry(0, source=0),  # The kernel
        _entry(1, source=2),  # logd itself
        _entry(2, msg="someapp: " + _query(2)),  # Another program quoting one
        _entry(3, msg="hostapd: phy0-ap0: identity 'dnsmasq[1]: " + _query(3)[12:] + "'"),
    ]
    reply = _send(db, entries)
    assert (reply["new"], reply["ingested"], reply["last_id"]) == (4, 0, 3)
    assert _rows(db) == [] and _gaps(db) == []


# --- Rules and delayed batches ---


def test_delayed_batches_do_not_look_like_a_spike(db: WatchdogDB) -> None:
    """Two hours of normal traffic arrive at once, in order and then out of order."""
    start = _now_ms() - 7_200_000
    device = "02:00:00:00:00:01"
    db.upsert_device(device, "192.168.1.50", "laptop", "Test")
    seen = db.get_device(device)["last_seen"]
    entries = [
        _entry(n, msg=_query(n % 40), at=start + n * 10_000) for n in range(720)
    ]
    for part in (entries[360:540], entries[540:], entries[:360]):
        assert _send(db, part)["alerts_created"] == 0
    assert _gaps(db) == []
    # Late lines must not make the device look offline.
    assert db.get_device(device)["last_seen"] == seen


def test_real_spike_in_a_delayed_batch_has_its_own_time(db: WatchdogDB) -> None:
    at = _now_ms() - 7_200_000
    _send(db, [_entry(n, msg=_query(n % 9), at=at + n * 100) for n in range(210)])
    [alert] = [a for a in db.list_alerts() if a["rule_id"] == "query_spike"]
    created = datetime.fromisoformat(alert["created_at"]).timestamp() * 1000
    assert at <= created <= at + 20_000


def test_late_wifi_line_is_not_a_move_back(db: WatchdogDB) -> None:
    mac, now = "02:00:00:00:00:01", _now_ms()
    db.replace_wifi_clients([{"mac": mac, "iface": "phy1-ap0", "band": "5 GHz"}])
    msg = f"hostapd: phy0-ap0: AP-STA-CONNECTED {mac}"
    _send(db, [_entry(0, msg=msg, at=now - 7_200_000)])
    assert _rows(db, "wifi_roaming_events") == []


def test_freshness_live_updates_and_health(tmp_path: Path) -> None:
    app = create_app(_settings(tmp_path))
    with TestClient(app) as client:
        assert client.get("/api/health").json()["collector_status"] == "idle"
        before = app.state.sse_hub.stats()["published_total"]
        wifi = [_entry(n, msg=_wifi_failure()) for n in range(6)]
        reply = _http(client, _body(wifi))
        assert reply.json()["alerts_created"] >= 1
        health = client.get("/api/health").json()
        assert health["collector_status"] == "live" and health["last_syslog_at"]
        assert app.state.sse_hub.stats()["published_total"] > before
        uploads = client.get("/api/logs/uploads").json()
        assert uploads["last_batch_at"] and uploads["sources"][0]["last_id"] == 5


def test_stats_use_the_time_of_the_entries(db: WatchdogDB) -> None:
    stats, at = CollectorStats(), _now_ms() - 3_600_000
    _send(db, [_entry(0, at=at)], stats=stats, sse_hub=SSEHub())
    assert stats.snapshot()["collector_status"] == "stale"
    _send(db, [_entry(1)], stats=stats)
    assert stats.snapshot()["collector_status"] == "live"
    assert stats.snapshot()["syslog_ingested_total"] == 2


# --- UDP and batches at the same time ---


def test_line_sent_both_ways_counts_once(db: WatchdogDB) -> None:
    lines = [_query(1), _query(2), _query(2), _wifi_failure(), _wifi_failure()]
    # First seen over UDP, which includes everything still in the router's log.
    ingest_syslog_lines(db, [_udp(line) for line in lines])
    batch = [_entry(n, msg=line) for n, line in enumerate([*lines, _query(2), _query(3)])]
    reply = _send(db, batch)
    assert (reply["udp_copies"], reply["ingested"]) == (5, 2)
    # First seen in a batch, with the UDP copy still on its way.
    assert ingest_syslog_lines(db, [_udp(_query(3))])["ingested"] == 0
    assert ingest_syslog_lines(db, [_udp(_query(3))])["ingested"] == 1
    assert _query_ids(db) == [1, 2, 2, 2, 3, 3]
    assert len(_rows(db, "wifi_events")) == 2
    [spike] = db._conn.execute(
        "SELECT query_count FROM device_domains WHERE domain = 'host2.example.com'"
    ).fetchone()
    assert spike == 3


def test_same_message_much_later_is_a_new_line(db: WatchdogDB) -> None:
    ingest_syslog_lines(db, [_udp(_query(1))])
    assert _send(db, [_entry(0, msg=_query(1), at=_now_ms() - 300_000)])["ingested"] == 1


def test_udp_match_window_covers_clock_tolerance() -> None:
    assert UDP_MATCH_SECONDS > CLOCK_TOLERANCE_MS / 1000
    assert RecentBatchLines.KEEP_SECONDS >= UDP_MATCH_SECONDS


@pytest.mark.parametrize("router_offset_ms", [-45_000, 45_000])
def test_skewed_router_clock_within_tolerance_counts_once(
    db: WatchdogDB, router_offset_ms: int
) -> None:
    """A router clock off by 45s (<= CLOCK_TOLERANCE_MS) deduplicates UDP and batches."""
    host_now_ms = _now_ms()
    router_now_ms = host_now_ms + router_offset_ms
    # Event occurred 50s ago in host time so even a +45s router clock stays <= host_now_ms.
    event_host_ms = host_now_ms - 50_000
    event_router_ms = event_host_ms + router_offset_ms
    event_host_iso = datetime.fromtimestamp(
        event_host_ms / 1000, tz=timezone.utc
    ).isoformat()

    # UDP-first (host time) then batch (uncorrected router time).
    assert ingest_syslog_lines(db, [_udp(_query(1))], timestamp=event_host_iso)["ingested"] == 1
    reply = _send(
        db,
        [_entry(0, msg=_query(1), at=event_router_ms)],
        router_now_ms=router_now_ms,
        received_ms=host_now_ms,
    )
    assert (reply["udp_copies"], reply["ingested"]) == (1, 0)

    # Batch-first (uncorrected router time) then UDP (host time).
    reply = _send(
        db,
        [_entry(1, msg=_query(2), at=event_router_ms)],
        router_now_ms=router_now_ms,
        received_ms=host_now_ms,
    )
    assert (reply["udp_copies"], reply["ingested"]) == (0, 1)
    assert ingest_syslog_lines(db, [_udp(_query(2))], timestamp=event_host_iso)["ingested"] == 0

    assert _query_ids(db) == [1, 2]


def test_skewed_router_clock_beyond_tolerance_with_syslog_tz_counts_once(
    db: WatchdogDB,
) -> None:
    """With WATCHDOG_SYSLOG_TZ set and skew > 60s, UDP uses router time while batches shift."""
    host_now_ms = _now_ms()
    router_now_ms = host_now_ms - 300_000  # Router clock 5 minutes behind
    event_router_ms = router_now_ms - 5_000
    event_router_iso = datetime.fromtimestamp(
        event_router_ms / 1000, tz=timezone.utc
    ).isoformat()

    # UDP-first (uncorrected router time) then batch (shifted to host time).
    assert (
        ingest_syslog_lines(db, [_udp(_query(1))], timestamp=event_router_iso)["ingested"]
        == 1
    )
    reply = _send(
        db,
        [_entry(0, msg=_query(1), at=event_router_ms)],
        router_now_ms=router_now_ms,
        received_ms=host_now_ms,
    )
    assert (reply["udp_copies"], reply["ingested"]) == (1, 0)

    # Batch-first (shifted to host time) then UDP (uncorrected router time).
    reply = _send(
        db,
        [_entry(1, msg=_query(2), at=event_router_ms)],
        router_now_ms=router_now_ms,
        received_ms=host_now_ms,
    )
    assert (reply["udp_copies"], reply["ingested"]) == (0, 1)
    assert (
        ingest_syslog_lines(db, [_udp(_query(2))], timestamp=event_router_iso)["ingested"]
        == 0
    )

    assert _query_ids(db) == [1, 2]


def test_recent_lines_are_limited(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(RecentBatchLines, "MAX_LINES", 3)
    recent, at = RecentBatchLines(), "2026-01-01T00:00:00+00:00"
    for n in range(5):
        recent.add(f"m{n}", at)
    assert not recent.take("m1", at) and recent.take("m2", at)
    monkeypatch.setattr(RecentBatchLines, "KEEP_SECONDS", -1)
    assert not recent.take("m4", at) and not recent


# --- Database ---


def test_other_threads_read_and_write_during_a_batch(db: WatchdogDB) -> None:
    """A transaction hides unfinished rows from other threads, without blocking them."""
    seen: list[int] = []

    def read() -> None:
        with db._read_connection() as conn:
            seen.append(conn.execute("SELECT COUNT(*) FROM dns_queries").fetchone()[0])

    with db.write_transaction():
        ingest_syslog_lines(db, [_udp(_query(1))])
        thread = threading.Thread(target=read)
        thread.start()
        thread.join(5)
        assert seen == [0]
        read()
    assert seen == [0, 1]
    with pytest.raises(ValueError), db.write_transaction():
        db.record_device_event("02:00:00:00:00:01", "test")
        db.after_commit(lambda: seen.append(-1))
        raise ValueError
    assert _rows(db, "device_events") == [] and -1 not in seen


def test_baseline_flush_during_a_batch_does_not_deadlock(db: WatchdogDB) -> None:
    db.query_baselines.flush_max_updates = 1
    stop = threading.Event()

    def flush() -> None:
        while not stop.is_set():
            db.query_baselines.flush(force=True)
            db.query_baselines.evaluate_client(
                client_key="x", client_mac=None, client_ip="x",
                timestamp_iso=datetime.now(timezone.utc).isoformat(),
            )  # fmt: skip

    thread = threading.Thread(target=flush, daemon=True)
    thread.start()
    start = _now_ms() - 7_200_000
    done: list[Any] = []
    batch = [_entry(n, at=start + n * 9000) for n in range(800)]
    worker = threading.Thread(target=lambda: done.append(_send(db, batch)), daemon=True)
    worker.start()
    worker.join(30)
    stop.set()
    assert done and done[0]["last_id"] == 799
    assert db.list_query_spike_baselines()


def test_memory_database() -> None:
    db = WatchdogDB(":memory:")
    assert _send(db, _ids((0, 150)))["last_id"] == 150
    db.close()


def test_old_sources_and_gaps_are_pruned(db: WatchdogDB) -> None:
    _send(db, _ids((0, 1), (5, 6)))
    db.prune_old_records(7)
    assert _gaps(db) == [(2, 4)]
    db._conn.execute("UPDATE log_gaps SET detected_at = '2020-01-01'")
    db._conn.execute("UPDATE log_sources SET last_received_at = '2020-01-01'")
    db.prune_old_records(7)
    assert _gaps(db) == [] and _rows(db, "log_sources") == []


# --- HTTP ---


def _settings(tmp_path: Path, **overrides: Any) -> Settings:
    return Settings(
        **{
            "db_path": tmp_path / "watchdog.db",
            "syslog_host": "127.0.0.1",
            "syslog_port": 0,
            "enable_syslog": False,
            "retention_days": 14,
            "repo_root": tmp_path,
            "frontend_dist": tmp_path / "dist",
            "api_base_url": "http://127.0.0.1:8080",
            "webhook_url": "",
            "ingest_host": "127.0.0.1",
            "ingest_port": 0,
            "ingest_tls_port": 0,
            "ingest_token": TOKEN,
            **overrides,
        }
    )


def _path(**params: Any) -> str:
    values = {"boot": BOOT, "logd": "100", "now": int(time.time()), "uptime": "123456.78"}
    pairs = {**values, **params}.items()
    return "/api/ingest/logs?" + "&".join(f"{k}={v}" for k, v in pairs if v is not None)


def _http(client: TestClient, body: bytes, token: str = TOKEN, **params: Any) -> Any:
    return client.post(
        _path(**params), content=body, headers={"Authorization": f"Bearer {token}"}
    )


@contextmanager
def WatchdogDB_(tmp_path: Path) -> Iterator[WatchdogDB]:
    """A second connection to the database of a running server."""
    db = WatchdogDB(tmp_path / "watchdog.db")
    try:
        yield db
    finally:
        db.close()


@contextmanager
def _client(tmp_path: Path, port_kind: str = "tls") -> Iterator[Callable[..., Any]]:
    """Run Watchdog with its real ports, and send with a client that trusts its file."""
    with socket.create_server(("127.0.0.1", 0)) as sock:
        port = sock.getsockname()[1]
    name = "ingest_tls_port" if port_kind == "tls" else "ingest_port"
    app = create_app(_settings(tmp_path, **{name: port}))

    def post(body: bytes, token: str = TOKEN, **params: Any) -> tuple[int, Any]:
        sock = socket.create_connection(("127.0.0.1", port), timeout=20)
        if port_kind == "tls":
            context = ssl.create_default_context(cafile=str(tmp_path / tls.CERT_FILENAME))
            sock = context.wrap_socket(sock, server_hostname=tls.CERT_HOSTNAME)
        connection = http.client.HTTPConnection("127.0.0.1", port)
        connection.sock = sock
        try:
            # As uclient-fetch sends it: no Content-Length, and a form content type.
            connection.request(
                "POST", _path(**params), body=iter([body]), encode_chunked=True,
                headers={
                    "Authorization": f"Bearer {token}",
                    "Transfer-Encoding": "chunked",
                    "Content-Type": "application/x-www-form-urlencoded",
                },
            )  # fmt: skip
            response = connection.getresponse()
            return response.status, json.loads(response.read())
        finally:
            connection.close()

    with TestClient(app):
        deadline = time.monotonic() + 10
        while True:
            try:
                socket.create_connection(("127.0.0.1", port), timeout=1).close()
                break
            except OSError:
                assert time.monotonic() < deadline
                time.sleep(0.02)
        yield post


@pytest.mark.parametrize("port_kind", ["tls", "plain"])
def test_router_session_through_a_real_server(tmp_path: Path, port_kind: str) -> None:
    with _client(tmp_path, port_kind) as post:
        assert post(b"", token="wrong")[0] == 401
        assert post(b"") [1]["last_id"] is None
        big = _body(_ids((0, MAX_ENTRIES - 1)))
        started = time.monotonic()
        status, reply = post(big)
        assert (status, reply["last_id"], reply["new"]) == (200, 3999, 4000)
        assert time.monotonic() - started < 30
        assert post(big)[1]["repeated"] == 4000  # The reply was lost
        assert post(_body(_ids((3990, 4009))))[1]["new"] == 10
        assert post(_body(_ids((4020, 4021))))[1]["missing"] == 10
        assert post(_body(_ids((4005, 4025))))[1]["missing"] == -10
        assert post(_body(_ids((0, 3))), logd="7")[1]["last_id"] == 3  # logd restarted
        assert post(_body(_ids((0, 3))), boot=BOOT2)[1]["last_id"] == 3  # Rebooted
        assert post(b'{"msg":7,"id":4},' + _body(_ids((5, 6))), boot=BOOT2)[0] == 200
    with WatchdogDB_(tmp_path) as db:
        assert _query_ids(db)[:4026] == [*range(4010), 4020, 4021, *range(4010, 4020), *range(4022, 4026)]


@pytest.mark.parametrize(
    "params",
    [
        {"boot": None}, {"boot": "x"}, {"boot": "a" * 65}, {"logd": None}, {"logd": "-1"},
        {"logd": "1;2"}, {"now": None}, {"now": "x"}, {"now": "nan"}, {"now": -1},
        {"now": NOW}, {"uptime": None}, {"uptime": "inf"}, {"uptime": -5},
    ],
)  # fmt: skip
def test_wrong_parameters_are_refused(tmp_path: Path, params: dict[str, Any]) -> None:
    db = WatchdogDB(tmp_path / "watchdog.db")
    client = TestClient(create_ingest_app(db, _settings(tmp_path)))
    assert _http(client, _body(_ids((0, 1))), **params).status_code == 422
    assert _rows(db) == []
    db.close()


def test_limits_and_database_errors(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    db = WatchdogDB(tmp_path / "watchdog.db")
    client = TestClient(create_ingest_app(db, _settings(tmp_path)))
    assert _http(client, _body(_ids((0, MAX_ENTRIES)))).status_code == 413
    assert _http(client, b" " * (4 * 1_048_576 + 1)).status_code == 413
    assert _rows(db) == []

    def fail(*args: Any, **kwargs: Any) -> None:
        raise sqlite3.OperationalError("disk I/O error")

    with monkeypatch.context() as patch:
        patch.setattr(db, "record_log_entries", fail)
        assert _http(client, _body(_ids((0, 1)))).status_code == 503
    assert _rows(db) == []
    assert _http(client, _body(_ids((0, 1)))).json()["new"] == 2
    db.close()


def test_batches_are_not_rate_limited_like_udp(tmp_path: Path) -> None:
    app = create_app(_settings(tmp_path, syslog_max_per_sec=1))
    with TestClient(app) as client:
        assert _http(client, _body(_ids((0, 2999)))).json()["ingested"] == 3000
        assert client.get("/api/health").json()["syslog_dropped_datagrams"] == 0


def test_upload_status_requires_sign_in(tmp_path: Path) -> None:
    app = create_app(_settings(tmp_path, admin_token="admin-token-for-tests"))
    with TestClient(app) as client:
        assert client.get("/api/logs/uploads").status_code == 401
