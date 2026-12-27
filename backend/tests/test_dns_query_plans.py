"""Time-limited DNS reads must use a time range, not walk all stored history."""

from __future__ import annotations

import json
from collections.abc import Callable, Iterator
from datetime import timedelta
from typing import Any

import pytest

from app.db import WatchdogDB, dns_hours, utc_now
from app.db.schema import _UNMARK_HOUR_SQL, RCODE_INDEX

IP = "192.168.1.50"
MAC = "02:00:00:00:00:01"


@pytest.fixture
def db() -> Iterator[WatchdogDB]:
    database = WatchdogDB(":memory:")
    yield database
    database.close()


def _add(db: WatchdogDB, domain: str, *, age_minutes: float = 5, **columns: Any) -> int:
    row = {
        "timestamp": (utc_now() - timedelta(minutes=age_minutes)).isoformat(),
        "client_ip": IP,
        "domain": domain,
        "action": "query",
        **columns,
    }
    cursor = db._conn.execute(
        f"INSERT INTO dns_queries ({', '.join(row)}) VALUES ({', '.join('?' * len(row))})",
        tuple(row.values()),
    )
    return int(cursor.lastrowid or 0)


def _dns_statements(db: WatchdogDB, read: Callable[[], object]) -> list[str]:
    """The `dns_queries` statements that ``read`` really runs, with their values."""
    statements: list[str] = []
    db._conn.set_trace_callback(statements.append)
    try:
        read()
    finally:
        db._conn.set_trace_callback(None)
    found = [sql for sql in statements if "dns_queries" in sql]
    assert found, "no dns_queries statement was traced"
    return found


def _assert_no_full_scan(db: WatchdogDB, read: Callable[[], object]) -> None:
    for sql in _dns_statements(db, read):
        plan = [str(r["detail"]) for r in db._conn.execute(f"EXPLAIN QUERY PLAN {sql}")]
        # An alias replaces the table name in a plan (`q` for the top clients).
        reads = [s for s in plan if s.split()[1:2] in (["dns_queries"], ["q"])]
        assert reads, (sql, plan)
        # MIN(id) without the `+` walks the table, but shows up as a bare SEARCH.
        for step in reads:
            assert step.startswith("SEARCH") and " USING " in step, (sql, plan)


@pytest.mark.parametrize("with_queries", [False, True])
@pytest.mark.parametrize("range_key", ["1h", "24h", "7d"])
def test_analytics_and_timeline_do_not_scan_history(
    db: WatchdogDB, range_key: str, with_queries: bool
) -> None:
    # Without `query` rows, get_analytics() runs its statements without that filter.
    _add(db, "a.example", action="query" if with_queries else "forwarded")
    _assert_no_full_scan(db, lambda: db.get_analytics(range_key))
    _assert_no_full_scan(db, lambda: db.get_timeline(range_key))


def _counted_week(db: WatchdogDB, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(dns_hours.time, "sleep", lambda _seconds: None)
    for hours in range(8 * 24):
        _add(db, "a.example", age_minutes=60 * hours + 5)
    assert db.count_dns_hours() >= 8 * 24 - 2


@pytest.mark.parametrize("range_key", ["24h", "7d"])
def test_counted_hours_are_searched_and_their_rows_are_not_read(
    db: WatchdogDB, monkeypatch: pytest.MonkeyPatch, range_key: str
) -> None:
    _counted_week(db, monkeypatch)
    hours = {"24h": 24, "7d": 168}[range_key]
    # Analytics: whether there are `query` rows, all domain lists, and three others.
    for read, steps in ((db.get_analytics, 5), (db.get_timeline, 1)):
        found = 0
        for sql in _dns_statements(db, lambda: read(range_key)):
            plan = [str(r["detail"]) for r in db._conn.execute(f"EXPLAIN QUERY PLAN {sql}")]
            if not any("dns_counted_hours" in sql and s.startswith("SEARCH h") for s in plan):
                continue  # The latency sample
            found += 1
            assert [s for s in plan if s.startswith(("SEARCH h", "SCAN h"))] == [
                "SEARCH h USING PRIMARY KEY (hour>?)"
            ]
            (counts,) = [s for s in plan if s.startswith(("SEARCH c", "SCAN c"))]
            assert counts.startswith("SEARCH c USING") and "(hour=?" in counts, plan
            (rows,) = [s for s in plan if s.startswith(("SEARCH q", "SCAN q"))]
            assert "idx_dns_queries_ts (timestamp>? AND timestamp<?)" in rows, plan
        assert found == steps

    since = (utc_now() - timedelta(hours=hours)).isoformat()
    starts = [
        (utc_now() - timedelta(hours=hours * (12 - n) / 12)).isoformat() for n in range(12)
    ]
    for bucket_starts, expected in (((), 3), (starts, 3)):  # The first and last hours
        with db._dns_counts_since(since, bucket_starts) as (conn, values):
            rows = conn.execute(
                f"SELECT COUNT(*) FROM {dns_hours.RAW_ROWS_SQL}", values
            ).fetchone()[0]
        assert rows <= expected


def test_views_do_not_read_rows_of_counted_hours_for_bucket_edges(
    db: WatchdogDB, monkeypatch: pytest.MonkeyPatch
) -> None:
    _counted_week(db, monkeypatch)
    now = utc_now()
    starts = [(now - timedelta(hours=14 * (12 - n))).isoformat() for n in range(12)]
    with db._dns_counts_since(starts[0], starts) as (_, values):
        ranges = json.loads(str(values["raw"]))
    minutes = [since for since, until in ranges if until == since[:16] + dns_hours.END]
    assert len(minutes) == 12  # Only the minute in which each bucket starts


@pytest.mark.parametrize("row", ["NEW", "OLD"])
def test_clearing_a_mark_is_one_lookup(db: WatchdogDB, row: str) -> None:
    sql = _UNMARK_HOUR_SQL.format(row=row).replace(f"{row}.timestamp", "'2026-01-01'")
    plan = [str(r["detail"]) for r in db._conn.execute(f"EXPLAIN QUERY PLAN {sql}")]
    assert [step for step in plan if "dns_counted_hours" in step] == [
        "SEARCH dns_counted_hours USING PRIMARY KEY (hour=?)",
        "SEARCH dns_counted_hours USING PRIMARY KEY (hour<?)",
    ]


def test_overview_does_not_scan_history_and_counts_totals_once(db: WatchdogDB) -> None:
    _assert_no_full_scan(db, db.get_overview)
    assert len(_dns_statements(db, db.get_overview)) == 1


@pytest.mark.parametrize(
    "filters",
    [
        {},
        {"outcome": "blocked"},
        {"outcome": "nxdomain"},
        {"tag": "ads"},
        {"search": "example"},
        {"client_ip": IP},
        {"client_mac": MAC},
    ],
)
def test_time_limited_log_lists_do_not_scan_history(
    db: WatchdogDB, filters: dict[str, Any]
) -> None:
    since = (utc_now() - timedelta(hours=1)).isoformat()
    _assert_no_full_scan(db, lambda: db.list_dns_logs(since=since, **filters))
    for grouped in (False, True):
        _assert_no_full_scan(
            db,
            lambda: db.list_dns_logs_paged(since=since, grouped=grouped, **filters),
        )


@pytest.mark.parametrize(
    "filters", [{}, {"outcome": "blocked"}, {"tag": "ads"}, {"search": "example"}]
)
def test_time_slices_read_only_the_slice(
    db: WatchdogDB, filters: dict[str, Any]
) -> None:
    now = utc_now()
    window = {
        "since": (now - timedelta(days=6)).isoformat(),
        "until": (now - timedelta(days=6, hours=-1)).isoformat(),
    }

    def read() -> None:
        db.list_dns_logs(**window, **filters)
        db.list_dns_logs_paged(**window, **filters)
        db.list_dns_logs_paged(**window, grouped=True, **filters)

    _assert_no_full_scan(db, read)
    # Finding the first row would read everything from the start of the slice until now.
    assert not [sql for sql in _dns_statements(db, read) if "MIN(+id)" in sql]


@pytest.mark.parametrize("rcode", ["NXDOMAIN", "SERVFAIL", "BLOCKED", "LOCAL_NXDOMAIN"])
@pytest.mark.parametrize(
    "client", [{}, {"client_ip": IP}, {"client_ip": IP, "client_mac": MAC}]
)
def test_rcode_lookups_use_the_partial_index(
    db: WatchdogDB, rcode: str, client: dict[str, str]
) -> None:
    _add(db, "a.example", rcode=rcode)
    since = (utc_now() - timedelta(hours=1)).isoformat()
    assert db.count_recent_rcode(rcode=rcode, since_iso=since, **client) == 1
    (sql,) = _dns_statements(
        db, lambda: db.count_recent_rcode(rcode=rcode, since_iso=since, **client)
    )
    (step,) = [str(r["detail"]) for r in db._conn.execute(f"EXPLAIN QUERY PLAN {sql}")]
    assert f"INDEX {RCODE_INDEX} (rcode=? AND timestamp>? AND timestamp<?)" in step


@pytest.mark.parametrize(
    "client", [{}, {"client_ip": IP}, {"client_ip": IP, "client_mac": MAC}]
)
def test_nxdomain_local_exclusion_uses_the_partial_index(
    db: WatchdogDB, client: dict[str, str]
) -> None:
    _add(db, "lb._dns-sd._udp.0.1.168.192.in-addr.arpa", rcode="NXDOMAIN")
    _add(db, "missing.example.org", rcode="NXDOMAIN")
    since = (utc_now() - timedelta(hours=1)).isoformat()
    assert (
        db.count_recent_rcode(
            rcode="NXDOMAIN",
            since_iso=since,
            exclude_local_domains=True,
            **client,
        )
        == 1
    )
    (sql,) = _dns_statements(
        db,
        lambda: db.count_recent_rcode(
            rcode="NXDOMAIN",
            since_iso=since,
            exclude_local_domains=True,
            **client,
        ),
    )
    (step,) = [str(r["detail"]) for r in db._conn.execute(f"EXPLAIN QUERY PLAN {sql}")]
    assert f"INDEX {RCODE_INDEX} (rcode=? AND timestamp>? AND timestamp<?)" in step


def test_blocked_lookups_use_the_partial_index(db: WatchdogDB) -> None:
    since = (utc_now() - timedelta(minutes=5)).isoformat()
    client = {"client_mac": MAC, "client_ip": IP, "since_iso": since}
    for read in (
        lambda: db.get_recent_blocked_domains(MAC, since),
        lambda: db.count_recent_spike_queries(**client),
        lambda: db.get_client_spike_bucket_counts(**client, before_iso="9999"),
    ):
        (sql,) = _dns_statements(db, read)
        plan = [str(r["detail"]) for r in db._conn.execute(f"EXPLAIN QUERY PLAN {sql}")]
        steps = [step for step in plan if RCODE_INDEX in step]
        assert len(steps) == 1, plan
        assert "(rcode=? AND timestamp>? AND timestamp<?)" in steps[0]


def test_device_list_uses_the_partial_index(db: WatchdogDB) -> None:
    (sql,) = _dns_statements(db, db.list_devices)
    plan = [str(r["detail"]) for r in db._conn.execute(f"EXPLAIN QUERY PLAN {sql}")]
    steps = [step for step in plan if RCODE_INDEX in step]
    assert len(steps) == 1, plan
    assert "(rcode=? AND timestamp>?)" in steps[0]


@pytest.mark.parametrize("grouped", [False, True])
@pytest.mark.parametrize("outcome", ["nxdomain", "servfail", "local_nxdomain"])
def test_only_the_count_of_an_outcome_uses_the_partial_index(
    db: WatchdogDB, outcome: str, grouped: bool
) -> None:
    _add(db, "a.example", rcode=outcome.upper())
    _add(db, "b.example", rcode="NOERROR")

    def read() -> dict[str, Any]:
        return db.list_dns_logs_paged(outcome=outcome, grouped=grouped)

    page = read()
    assert (page["total"], len(page["items"])) == (1, 1)
    count, rows = _dns_statements(db, read)
    plans = [
        " ".join(str(r["detail"]) for r in db._conn.execute(f"EXPLAIN QUERY PLAN {sql}"))
        for sql in (count, rows)
    ]
    assert f"{RCODE_INDEX} (rcode=?)" in plans[0]
    assert RCODE_INDEX not in plans[1] and "ORDER BY" not in plans[1]


def test_other_rcodes_are_counted_too(db: WatchdogDB) -> None:
    _add(db, "a.example", rcode="NOERROR")
    since = (utc_now() - timedelta(hours=1)).isoformat()
    assert db.count_recent_rcode(rcode="NOERROR", since_iso=since) == 1
    _assert_no_full_scan(
        db, lambda: db.count_recent_rcode(rcode="NOERROR", since_iso=since)
    )


def test_empty_database(db: WatchdogDB) -> None:
    overview = db.get_overview()
    for key in (
        "queries_24h",
        "unique_domains_24h",
        "cache_hit_pct",
        "blocked_pct",
        "nxdomain_pct",
        "servfail_24h",
    ):
        assert overview[key] == 0, key
    analytics = db.get_analytics()
    for key in ("top_domains", "top_blocked", "top_nxdomain", "top_talkers"):
        assert analytics[key] == [], key
    assert analytics["query_types"] == analytics["upstreams"] == []
    since = (utc_now() - timedelta(hours=1)).isoformat()
    assert db.list_dns_logs(since=since) == []
    assert db.list_dns_logs_paged(since=since)["total"] == 0


def test_overview_totals(db: WatchdogDB) -> None:
    for domain in ("a.example", "b.example", "c.example", "a.example"):
        _add(db, domain)
    for _ in range(4):
        _add(db, "a.example", action="query")
    _add(db, "a.example", action="cached")
    _add(db, "a.example", action="cached")
    _add(db, "b.example", action="blocked", rcode="BLOCKED")  # counted once
    _add(db, "b.example", action="blocked")
    _add(db, "b.example", action="config", rcode="BLOCKED")
    _add(db, "d.example", action="reply", rcode="NXDOMAIN")
    _add(db, "a.example", action="reply", rcode="SERVFAIL")
    _add(db, "a.example", action="reply", rcode="SERVFAIL")
    for rcode in ("BLOCKED", "NXDOMAIN", "SERVFAIL"):
        _add(db, "old.example", age_minutes=25 * 60, rcode=rcode)

    overview = db.get_overview()
    assert overview["queries_24h"] == 8
    assert overview["unique_domains_24h"] == 4
    assert overview["cache_hit_pct"] == 25.0
    assert overview["blocked_pct"] == 37.5
    assert overview["nxdomain_pct"] == 12.5
    assert overview["servfail_24h"] == 2


def test_overview_without_query_rows(db: WatchdogDB) -> None:
    for action in ("forwarded", "forwarded", "forwarded", "cached", "reply"):
        _add(db, "a.example", action=action)
    overview = db.get_overview()
    assert overview["queries_24h"] == 5
    assert overview["cache_hit_pct"] == 25.0


def test_analytics_counts_and_tie_order(db: WatchdogDB) -> None:
    for domain in ("c.example", "a.example", "b.example", "b.example"):
        _add(db, domain, domain_tag="ads" if domain == "b.example" else "")
    for domain in ("z.example", "y.example"):
        _add(db, domain, action="blocked")
        _add(db, domain, action="reply", rcode="NXDOMAIN")
    for _ in range(5):
        _add(db, "old.example", age_minutes=120)

    analytics = db.get_analytics("1h")
    assert analytics["top_domains"] == [
        {"domain": "b.example", "hits": 2, "tag": "ads"},
        {"domain": "a.example", "hits": 1, "tag": ""},
        {"domain": "c.example", "hits": 1, "tag": ""},
    ]
    for key in ("top_blocked", "top_nxdomain"):
        assert [(r["domain"], r["hits"]) for r in analytics[key]] == [
            ("y.example", 1),
            ("z.example", 1),
        ]


def test_analytics_limit_keeps_the_same_tied_rows(db: WatchdogDB) -> None:
    for i in range(20):
        _add(
            db,
            f"d{i:02}.example",
            client_ip=f"192.168.1.{100 + i}",
            query_type=f"TYPE{i:02}",
            domain_tag=f"tag{i:02}",
        )
        _add(
            db,
            "a.example",
            action="forwarded",
            upstream_or_reply=f"192.0.2.{100 + i}",
        )
    analytics = db.get_analytics("1h")
    highest_15 = range(19, 4, -1)
    assert [r["domain"] for r in analytics["top_domains"]] == [
        f"d{i:02}.example" for i in range(15)
    ]
    assert [r["client_ip"] for r in analytics["top_talkers"]] == [
        f"192.168.1.{100 + i}" for i in range(19, 7, -1)
    ]
    assert [r["query_type"] for r in analytics["query_types"]] == [
        f"TYPE{i:02}" for i in highest_15
    ]
    assert [r["tag"] for r in analytics["domain_tags"]] == [
        f"tag{i:02}" for i in highest_15
    ]
    assert [r["upstream"] for r in analytics["upstreams"]] == [
        f"192.0.2.{100 + i}" for i in highest_15
    ]


def test_latency_uses_only_the_time_window(db: WatchdogDB) -> None:
    for age_minutes, reply_ms in ((120, 900), (5, 40)):
        sent = utc_now().replace(microsecond=1000) - timedelta(minutes=age_minutes)
        for action, at in (
            ("forwarded", sent),
            ("reply", sent + timedelta(milliseconds=reply_ms)),
        ):
            _add(
                db,
                "a.example",
                timestamp=at.isoformat(),
                action=action,
                query_id="7",
                upstream_or_reply="192.0.2.1",
            )
    (upstream,) = db.get_analytics("1h")["upstreams"]
    assert (upstream["count"], upstream["avg_latency_ms"]) == (1, 40.0)


def test_log_lists_with_rows_stored_out_of_time_order(db: WatchdogDB) -> None:
    _add(db, "old.example", age_minutes=300)
    first = _add(db, "a.example", age_minutes=10)
    _add(db, "late.example", age_minutes=200)
    last = _add(db, "b.example", age_minutes=30)

    since = (utc_now() - timedelta(hours=1)).isoformat()
    assert [r["id"] for r in db.list_dns_logs(since=since)] == [last, first]
    assert [r["id"] for r in db.list_dns_logs(since=since, limit=1)] == [last]
    page = db.list_dns_logs_paged(since=since, limit=1, offset=1)
    assert (page["total"], [r["id"] for r in page["items"]]) == (2, [first])
    grouped = db.list_dns_logs_paged(since=since, grouped=True)
    assert (grouped["total"], len(grouped["items"])) == (2, 2)
