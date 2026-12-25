"""Lookups that the router blocks do not cause burst or canary alerts (issue #54).

Nor do unknown local names cause a query spike (issue #104).
"""

from __future__ import annotations

import ipaddress
import json
import sqlite3
import time
from collections.abc import Callable, Iterator
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import pytest

from app.db import WatchdogDB
from app.db.dns import PendingQueries
from app.ingest import ingest_syslog_lines, parse_dnsmasq_line
from app.log_batches import ingest_log_batch

MAC = "00:00:5e:00:53:10"
IP = "192.168.1.50"
CANARY = "use-application-dns.net"

Ingest = Callable[[list[str]], None]


@pytest.fixture
def db(tmp_path: Path) -> Iterator[WatchdogDB]:
    database = WatchdogDB(tmp_path / "watchdog.db")
    database.set_installed_at("2020-01-01T00:00:00+00:00")
    database.update_settings({"learning_mode_hours": 0})
    database.upsert_device(MAC, IP, "laptop", "", seen_at="2026-01-01T00:00:00+00:00")
    yield database
    database.close()


def _query(n: int, domain: str, qtype: str = "A") -> str:
    return f"dnsmasq[1]: {n} {IP}/40000 query[{qtype}] {domain} from {IP}"


def _lookup(n: int, domain: str, outcome: str, qtype: str = "A") -> list[str]:
    text = {
        "blocked": f"config {domain} is NXDOMAIN",
        "forwarded": f"forwarded {domain} to 192.0.2.53",
        "cached": f"cached {domain} is 198.51.100.7",
    }[outcome]
    return [_query(n, domain, qtype), f"dnsmasq[1]: {n} {IP}/40000 {text}"]


def _lookups(start: int, count: int, outcome: str, name: str = "site") -> list[str]:
    return [
        line
        for n in range(start, start + count)
        for line in _lookup(n, f"www.{name}{n}.com", outcome)
    ]


def _batch(db: WatchdogDB, first_id: int, lines: list[str]) -> None:
    now = int(time.time()) * 1000
    entries = [
        {"msg": line, "id": first_id + i, "priority": 30, "source": 1, "time": now}
        for i, line in enumerate(lines)
    ]
    reply = ingest_log_batch(
        db,
        json.dumps({"log": entries}).encode(),
        boot_id="00000000-0000-4000-8000-000000000001",
        logd_id="100",
        address="192.168.1.1",
        router_now_ms=now,
        uptime_ms=86_400_000,
        received_ms=now,
    )
    assert reply is not None and reply["ingested"] == len(lines)


@pytest.fixture(params=["udp", "one-batch", "batch-per-line"])
def ingest(request: pytest.FixtureRequest, db: WatchdogDB) -> Ingest:
    """Every way in which a query and its outcome can arrive."""
    sent = 0

    def run(lines: list[str]) -> None:
        nonlocal sent
        if request.param == "one-batch":
            _batch(db, sent, lines)
        for i, line in enumerate(lines):
            if request.param == "udp":  # One datagram per line
                ingest_syslog_lines(db, [f"<30>Dec 21 19:45:00 OpenWrt {line}"])
            elif request.param == "batch-per-line":
                _batch(db, sent + i, [line])
        sent += len(lines)

    return run


def _alerts(db: WatchdogDB, rule_id: str) -> list[dict[str, Any]]:
    return [a for a in db.list_alerts(status="all") if a["rule_id"] == rule_id]


# --- new_domain_burst (default threshold: 10 new parent domains) ---


def test_blocked_domains_do_not_count_as_a_new_domain_burst(db, ingest) -> None:
    ingest(_lookups(1, 9, "forwarded") + _lookups(100, 15, "blocked", "ads"))
    assert _alerts(db, "new_domain_burst") == []

    ingest(_lookup(200, "www.tenth.com", "cached"))
    [alert] = _alerts(db, "new_domain_burst")
    assert alert["hit_count"] == 1
    assert alert["evidence"]["new_domain_count"] == 10
    assert not any("ads" in d for d in alert["evidence"]["sample_domains"])


def test_blocked_lookup_right_at_the_threshold(db, ingest) -> None:
    lines = _lookups(1, 9, "forwarded")
    ingest(lines + [_query(50, "ads.example.net")])
    assert _alerts(db, "new_domain_burst") == []  # Its outcome is not known yet
    ingest(_lookup(50, "ads.example.net", "blocked")[1:])
    assert _alerts(db, "new_domain_burst") == []


def test_unblocked_burst_alerts_without_waiting_for_more_traffic(db, ingest) -> None:
    ingest(_lookups(1, 10, "forwarded"))
    [alert] = _alerts(db, "new_domain_burst")
    assert alert["hit_count"] == 1


def test_domain_blocked_for_one_record_type_only(db, ingest) -> None:
    """A blocklist in a hosts file does not cover HTTPS lookups of its domains."""
    lines = []
    for n in range(1, 13):
        lines += _lookup(2 * n, f"www.ads{n}.com", "blocked")
        lines += _lookup(2 * n + 1, f"www.ads{n}.com", "forwarded", "HTTPS")
    ingest(lines)
    assert _alerts(db, "new_domain_burst") == []


# --- query_spike ---


def test_blocked_retries_are_not_a_query_spike(db, ingest) -> None:
    db.update_settings({"query_spike_floor": 20})
    retries = [x for n in range(1, 61) for x in _lookup(n, "ads.example.net", "blocked")]
    mixed = [x for n in range(100, 119) for x in _lookup(n, "www.example.com", "cached")]
    ingest(retries + mixed)
    assert _alerts(db, "query_spike") == []

    ingest(_lookup(200, "www.example.com", "cached"))
    [alert] = _alerts(db, "query_spike")
    assert alert["hit_count"] == 1
    assert alert["evidence"]["query_count_5m"] == 20


def _blocked_with_retry(n: int, name: str = "ads.example.net") -> list[str]:
    """A blocked lookup, and the retry with the local search suffix that follows it."""
    return _lookup(n, name, "blocked") + _lookup(n + 1, f"{name}.lan", "blocked")


def test_local_suffix_retries_are_not_a_query_spike(db, ingest) -> None:
    db.update_settings({"query_spike_floor": 20})
    mixed = [x for n in range(1, 20) for x in _lookup(n, "www.example.com", "cached")]
    ingest(mixed + [x for n in range(100, 160, 2) for x in _blocked_with_retry(n)])
    assert _alerts(db, "query_spike") == []

    ingest(_lookup(200, "www.example.com", "cached"))
    [alert] = _alerts(db, "query_spike")
    assert alert["hit_count"] == 1
    assert alert["evidence"]["query_count_5m"] == 20

    ingest(_blocked_with_retry(300))  # Does not trigger the rule either
    [alert] = _alerts(db, "query_spike")
    assert alert["hit_count"] == 1


@pytest.mark.parametrize("with_ids", [True, False])
@pytest.mark.parametrize("address", ["192.168.1.77", "fd00::77"])
def test_unknown_private_addresses_are_not_a_query_spike(db, address, with_ids) -> None:
    """dnsmasq logs the query with the `.arpa` name, and its answer with the address."""
    db.update_settings({"query_spike_floor": 5})
    name = ipaddress.ip_address(address).reverse_pointer
    for n in range(1, 11):
        prefix = f"dnsmasq[1]: {n} {IP}/40000" if with_ids else "dnsmasq[1]:"
        ingest_syslog_lines(db, [f"{prefix} query[PTR] {name} from {IP}"])
        ingest_syslog_lines(db, [f"{prefix} config {address} is NXDOMAIN"])
    ingest_syslog_lines(db, _lookup(50, "www.example.com", "cached"))
    assert db.list_alerts(status="all") == []


def test_known_local_names_still_count(db, ingest) -> None:
    db.update_settings({"query_spike_floor": 20})
    lines = []
    for n in range(1, 21):
        lines += [_query(n, "nas.lan"), f"dnsmasq[1]: {n} {IP}/40000 cached nas.lan is 192.168.1.5"]
    ingest(lines)
    [alert] = _alerts(db, "query_spike")
    assert alert["evidence"]["query_count_5m"] == 20


def test_queries_without_an_outcome_still_count(db, ingest) -> None:
    """dnsmasq logs `query is duplicate` for retries, and a line can get lost."""
    db.update_settings({"query_spike_floor": 20})
    lines = [_query(n, "www.example.com") for n in range(1, 22)]
    ingest(lines[:20])
    assert _alerts(db, "query_spike") == []
    ingest(lines[20:])  # The next query shows that the one before got no outcome
    [alert] = _alerts(db, "query_spike")
    assert alert["evidence"]["query_count_5m"] == 20


def test_baseline_leaves_out_the_same_queries(db) -> None:
    start = datetime(2026, 12, 7, 3, 0, tzinfo=timezone.utc)
    for bucket in range(6):
        at = (start + timedelta(minutes=5 * bucket)).isoformat()
        base = 1000 * bucket
        lines = _lookups(base, 3, "forwarded")
        for n in range(base + 100, base + 200, 2):
            lines += _blocked_with_retry(n)
        ingest_syslog_lines(db, lines, timestamp=at)
    baseline = db.query_baselines.get_client_baseline(MAC)
    slot = baseline.estimate_for_dt(start)
    assert slot.sample_count >= 3
    assert slot.baseline_5m == pytest.approx(3.0)


def test_learned_baseline_stays_usable(db) -> None:
    now = datetime(2026, 12, 7, 3, 0, tzinfo=timezone.utc)
    bucket = int(now.timestamp()) // 300
    # 20 samples of 100 queries per 5 minutes: log1p(100) = 4.6151
    db.save_query_spike_baselines([(MAC, '{"3": [20, 4.6151, 0.0]}', bucket - 2)])
    before = db.query_baselines.get_client_baseline(MAC).estimate_for_dt(now)
    ingest_syslog_lines(db, _lookups(1, 5, "forwarded"), timestamp=now.isoformat())
    after = db.query_baselines.get_client_baseline(MAC).estimate_for_dt(now)
    assert after == before
    assert after.baseline_5m == pytest.approx(100, rel=0.01)


# --- doh_canary ---


def test_blocked_canary_is_not_reported(db, ingest) -> None:
    ingest(_lookup(1, CANARY, "blocked") + _lookup(2, "www.example.com", "cached"))
    # Blocked for A only, as with a hosts file
    ingest(_lookup(3, CANARY, "forwarded", "HTTPS"))
    assert _alerts(db, "doh_canary") == []


def test_unblocked_canary_is_reported_once(db, ingest) -> None:
    ingest(
        _lookup(1, CANARY, "forwarded")
        + [f"dnsmasq[1]: 1 {IP}/40000 reply {CANARY} is NXDOMAIN"]  # By the upstream
    )
    [alert] = _alerts(db, "doh_canary")
    assert alert["hit_count"] == 1


# --- Rules that keep alerting on blocked domains ---


def test_blocked_suspicious_domain_still_alerts(db, ingest) -> None:
    ingest(_lookup(1, "update-node.example-panel.ru", "blocked"))
    [alert] = _alerts(db, "suspicious_domain")
    assert alert["hit_count"] == 1


def test_blocked_subdomain_fanout_still_alerts(db, ingest) -> None:
    lines = []
    for n in range(12):
        name = f"{n:02d}4a6f686e446f65536563726574{n:02d}.a1b2c3d4e5f6.tunnel-test.org"
        lines += _lookup(n + 1, name, "blocked")
    ingest(lines)
    [alert] = _alerts(db, "dns_tunneling")
    assert alert["evidence"]["reason"] == "subdomain_fanout"


def test_blocked_txt_burst_still_alerts(db, ingest) -> None:
    ingest(
        [x for n in range(20) for x in _lookup(n, "cmd.c2-tunnel.org", "blocked", "TXT")]
    )
    [alert] = _alerts(db, "dns_tunneling")
    assert alert["evidence"]["reason"] == "txt_null_burst"


# --- Matching a query with its outcome ---


def test_plain_log_queries_without_ids(db) -> None:
    """Without `log-queries=extra`, only the query line names the client."""
    db.update_settings({"query_spike_floor": 5})
    for n in range(12):
        name = f"www.ads{n}.com"
        ingest_syslog_lines(db, [f"dnsmasq[1]: query[A] {name} from {IP}"])
        ingest_syslog_lines(db, [f"dnsmasq[1]: config {name} is NXDOMAIN"])
    assert db.list_alerts(status="all") == []
    for n in range(5):
        name = f"www.site{n}.com"
        ingest_syslog_lines(db, [f"dnsmasq[1]: query[A] {name} from {IP}"])
        ingest_syslog_lines(db, [f"dnsmasq[1]: forwarded {name} to 192.0.2.53"])
    assert [a["rule_id"] for a in db.list_alerts(status="all")] == ["query_spike"]


def test_lines_of_other_clients_in_between(db) -> None:
    other = "192.168.1.51"
    for n in range(1, 13):
        mine = _lookup(n, f"www.ads{n}.com", "blocked")
        theirs = [x.replace(IP, other) for x in _lookup(n + 500, f"www.x{n}.com", "cached")]
        ingest_syslog_lines(db, [mine[0], theirs[0], theirs[1], mine[1]])
    assert not any(a["client_ip"] == IP for a in _alerts(db, "new_domain_burst"))


def test_rolled_back_query_is_forgotten(db) -> None:
    with pytest.raises(sqlite3.OperationalError), db.write_transaction():
        ingest_syslog_lines(db, [_query(1, CANARY)])
        raise sqlite3.OperationalError("disk full")
    ingest_syslog_lines(db, _lookup(2, "www.example.com", "cached"))
    assert db.list_alerts(status="all") == []


def test_pending_queries_are_bounded() -> None:
    pending = PendingQueries()
    pending.MAX_CLIENTS = 3
    for n in range(5):
        pending.add({"client_ip": f"192.168.1.{n}", "query_id": "1", "domain": "a.com"}, True)
    assert pending.take_previous("192.168.1.0", "2") is None
    assert pending.take_answered("192.168.1.4", "9", "a.com") is None  # Another query
    assert pending.take_answered("192.168.1.4", "1", "a.com") is not None


# --- Reply variants ---

HOSTS = "/var/run/adblock-fast/dnsmasq.addnhosts"


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("config ads.example.net is NXDOMAIN", ("blocked", "BLOCKED")),
        ("config ads.example.net is 0.0.0.0", ("blocked", "BLOCKED")),
        ("config ads.example.net is ::", ("blocked", "BLOCKED")),
        # adblock-fast's hosts file holds 127.0.0.1 and, with IPv6 enabled, ::
        (f"{HOSTS} ads.example.net is 127.0.0.1", ("blocked", "BLOCKED")),
        (f"{HOSTS} ads.example.net is ::", ("blocked", "BLOCKED")),
        ("/etc/hosts ads.example.net is 0.0.0.0", ("blocked", "BLOCKED")),
        # Normal hosts file entries
        ("/etc/hosts localhost is 127.0.0.1", None),
        ("/etc/hosts localhost is ::1", None),
        ("/etc/hosts nas.lan is 192.168.1.5", None),
        # Also logged for `filter_aaaa` on domains that are not blocked
        ("config www.example.com is NODATA-IPv6", None),
        ("config www.example.com is NODATA", None),
        ("config printer.lan is NXDOMAIN", ("reply", "LOCAL_NXDOMAIN")),
        ("reply www.example.com is NXDOMAIN", ("reply", "NXDOMAIN")),
        ("cached www.example.com is NODATA-IPv6", ("cached", "NODATA")),
    ],
)
def test_reply_variants(text: str, expected: tuple[str, str] | None) -> None:
    parsed = parse_dnsmasq_line(f"dnsmasq[1]: 7 {IP}/40000 {text}")
    assert (parsed and (parsed.action, parsed.rcode)) == expected


# --- Speed ---


def test_queries_use_indexes(db) -> None:
    seen: list[str] = []
    ingest_syslog_lines(db, _lookup(1, "www.example.com", "cached"))
    conn = db._read_conn()
    conn.set_trace_callback(seen.append)
    window = ("2026-12-01T00:00:00+00:00", "2026-12-02T00:00:00+00:00")
    db.count_recent_spike_queries(
        client_mac=MAC, client_ip=IP, since_iso=window[0], until_iso=window[1]
    )
    db.get_client_spike_bucket_counts(
        client_mac=MAC, client_ip=IP, since_iso=window[0], before_iso=window[1]
    )
    db.get_recent_blocked_domains(MAC, *window)
    conn.set_trace_callback(None)
    assert len(seen) == 3
    for sql in seen:
        plan = [r["detail"] for r in conn.execute(f"EXPLAIN QUERY PLAN {sql}")]
        assert not any(step.startswith("SCAN") for step in plan), plan
