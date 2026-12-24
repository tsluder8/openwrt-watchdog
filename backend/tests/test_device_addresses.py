"""Devices are matched by every address they use, not just the latest one."""

from __future__ import annotations

from datetime import timedelta
from pathlib import Path

import pytest

from app.db import WatchdogDB, utc_now
from app.ingest import ingest_dhcp_leases, ingest_router_telemetry, ingest_syslog_lines

PHONE = "02:00:00:00:00:01"
CAMERA = "02:00:00:00:00:02"
V6_A = "2001:db8::a"
V6_B = "2001:db8::b"
TUNNEL_IP = "100.64.0.9"  # privacy-ok: synthetic CGNAT address


@pytest.fixture
def db(tmp_path: Path):
    database = WatchdogDB(tmp_path / "watchdog.db")
    yield database
    database.close()


def _ago(**kwargs: float) -> str:
    return (utc_now() - timedelta(**kwargs)).isoformat()


def _neighbors(db: WatchdogDB, *entries: tuple[str, str, str], at: str | None = None) -> None:
    raw = "\n".join(f"{ip} dev br-lan lladdr {mac} {state}" for ip, mac, state in entries)
    payload = {"neighbors_raw": raw}
    if at:
        payload["timestamp"] = at
    ingest_router_telemetry(db, payload)


def _lease(db: WatchdogDB, mac: str, ip: str, name: str = "phone") -> None:
    expires = int((utc_now() + timedelta(hours=12)).timestamp())
    ingest_dhcp_leases(db, f"{expires} {mac} {ip} {name} *\n")


def _query(db: WatchdogDB, ip: str, domain: str, at: str, mac: str | None = None) -> None:
    db.insert_dns_query(
        timestamp=at, client_ip=ip, client_mac=mac, query_type="A", domain=domain, action="query"
    )


def _rows(db: WatchdogDB, sql: str, *params: object) -> list[tuple]:
    return [tuple(r) for r in db._conn.execute(sql, params).fetchall()]


def _events(db: WatchdogDB) -> list[tuple]:
    return _rows(
        db,
        "SELECT mac, event_type, old_value FROM device_events WHERE event_type LIKE 'ip_%'",
    )


def test_every_neighbor_address_resolves_to_its_device(db):
    _lease(db, PHONE, "192.168.1.50")
    _neighbors(
        db,
        ("192.168.1.50", PHONE, "REACHABLE"),
        (V6_A, PHONE, "STALE"),
        (V6_B, PHONE, "REACHABLE"),
        ("fe80::1", PHONE, "STALE"),
        ("2001:db8::dead", CAMERA, "FAILED"),
    )

    for address in ("192.168.1.50", V6_A, V6_B, "2001:0DB8:0:0::A", "fe80::1%br-lan"):
        assert db.resolve_mac_for_ip(address) == PHONE
    assert db.resolve_mac_for_ip("2001:db8::dead") is None
    assert db.get_device(PHONE)["ipv6"] == V6_B

    # An address stays matched after it leaves the neighbor table.
    _neighbors(db, ("2001:db8::c", PHONE, "REACHABLE"))
    assert db.resolve_mac_for_ip(V6_A) == PHONE


def test_mac_mute_applies_to_queries_from_any_address(db):
    _neighbors(db, (V6_A, PHONE, "STALE"), (V6_B, PHONE, "REACHABLE"))
    db.create_mute_rule(rule_id="doh_canary", client_mac=PHONE)
    lines = [
        "dnsmasq[1]: 7 {ip}/5000 query[A] use-application-dns.net from {ip}",
        "dnsmasq[1]: 7 {ip}/5000 forwarded use-application-dns.net to 1.1.1.1",
    ]

    ingest_syslog_lines(db, [line.format(ip=V6_A) for line in lines], timestamp=_ago())
    assert _rows(db, "SELECT client_mac FROM dns_queries") == [(PHONE,), (PHONE,)]
    assert db.list_alerts() == []

    # The same query from an unknown client does alert, so the mute did the work.
    ingest_syslog_lines(db, [line.format(ip="2001:db8::99") for line in lines], timestamp=_ago())
    assert [a["rule_id"] for a in db.list_alerts()] == ["doh_canary"]


def test_learning_an_address_claims_its_earlier_activity(db):
    _lease(db, PHONE, "192.168.1.50")
    _query(db, "192.168.1.50", "both.example", _ago(days=3), mac=PHONE)
    _query(db, V6_A, "both.example", _ago(days=4))
    _query(db, V6_A, "only-v6.example", _ago(minutes=1))
    db.query_baselines.get_client_baseline(PHONE)
    db.save_query_spike_baselines([(PHONE, "{}", 5), (V6_A, "{}", 5)])
    db.create_or_rollup_alert(
        severity="worth_a_look", rule_id="query_spike", title="t", summary="s", client_ip=V6_A
    )

    _neighbors(db, (V6_A, PHONE, "REACHABLE"))

    assert _rows(db, "SELECT DISTINCT client_mac FROM dns_queries") == [(PHONE,)]
    domains = {
        d: (key, count, first)
        for key, d, count, first in _rows(
            db, "SELECT client_key, domain, query_count, first_seen FROM device_domains"
        )
    }
    assert domains["both.example"][:2] == (PHONE, 2)
    assert domains["both.example"][2] < _ago(days=3, hours=12)
    assert domains["only-v6.example"][:2] == (PHONE, 1)
    assert [a["client_mac"] for a in db.list_alerts()] == [PHONE]
    # Both baselines are dropped so the device's reloads from the merged history.
    assert db.list_query_spike_baselines() == []
    assert db.get_device_detail(PHONE)["device"]["mac"] == PHONE


def test_recent_only_backfill_keeps_the_device_baseline(db):
    _lease(db, PHONE, "192.168.1.50")
    db.save_query_spike_baselines([(PHONE, "{}", 5)])
    _query(db, V6_A, "a.example", _ago(minutes=2))
    _neighbors(db, (V6_A, PHONE, "REACHABLE"))
    assert [b["client_key"] for b in db.list_query_spike_baselines()] == [PHONE]


def test_backfill_runs_in_batches_and_resumes(db, monkeypatch):
    monkeypatch.setattr("app.db.devices.ADDRESS_BACKFILL_BATCH", 2)
    for i in range(5):
        _query(db, V6_A, f"d{i}.example", _ago(minutes=i))
    # As left behind by a restart after the address was stored but not backfilled.
    db._conn.execute(
        "INSERT INTO device_addresses VALUES (?, ?, ?, ?, 0)", (V6_A, PHONE, _ago(), _ago())
    )
    db.record_device_addresses(PHONE, [(V6_A, True)])
    assert _rows(db, "SELECT DISTINCT client_mac FROM dns_queries") == [(PHONE,)]
    assert _rows(db, "SELECT backfilled FROM device_addresses") == [(1,)]


def test_ipv4_backfill_ignores_history_older_than_a_day(db):
    _query(db, "192.168.1.50", "old.example", _ago(days=2))
    _query(db, "192.168.1.50", "new.example", _ago(hours=1))
    _lease(db, PHONE, "192.168.1.50")
    assert dict(_rows(db, "SELECT domain, client_mac FROM dns_queries")) == {
        "old.example": None,
        "new.example": PHONE,
    }


def test_backfill_acknowledges_only_alerts_the_device_mutes(db):
    db.create_mute_rule(rule_id="suspicious_domain", client_mac=PHONE, domain_suffix="ok.example")
    for ip, domain in ((V6_A, "x.ok.example"), (V6_B, "bad.example")):
        db.create_or_rollup_alert(
            severity="suspicious",
            rule_id="suspicious_domain",
            title=domain,
            summary="s",
            client_ip=ip,
            evidence={"domain": domain},
        )
    _neighbors(db, (V6_A, PHONE, "REACHABLE"), (V6_B, PHONE, "REACHABLE"))
    assert {a["title"]: a["status"] for a in db.list_alerts(status="all")} == {
        "x.ok.example": "acknowledged",
        "bad.example": "open",
    }


def test_stale_neighbor_cannot_take_a_leased_address(db):
    _lease(db, CAMERA, "192.168.1.60", "camera")
    _neighbors(db, ("192.168.1.60", PHONE, "STALE"), ("192.168.1.50", PHONE, "REACHABLE"))
    assert db.resolve_mac_for_ip("192.168.1.60") == CAMERA
    assert db.get_device(CAMERA)["ip"] == "192.168.1.60"
    assert db.get_device(PHONE)["ip"] == "192.168.1.50"
    assert _events(db) == []


def test_reassigned_address_follows_the_new_device_without_its_history(db):
    _neighbors(db, ("192.168.1.60", CAMERA, "REACHABLE"))
    _query(db, "192.168.1.60", "unclaimed.example", _ago(minutes=5))
    _lease(db, PHONE, "192.168.1.60")
    assert db.resolve_mac_for_ip("192.168.1.60") == PHONE
    assert _rows(db, "SELECT client_mac FROM dns_queries") == [(None,)]


def test_second_ipv4_address_does_not_replace_the_leased_one(db):
    for _ in range(3):
        _lease(db, PHONE, "192.168.1.50")
        _neighbors(
            db, ("192.168.1.50", PHONE, "DELAY"), (TUNNEL_IP, PHONE, "STALE")
        )
    assert db.get_device(PHONE)["ip"] == "192.168.1.50"
    assert db.resolve_mac_for_ip("192.168.1.50") == PHONE
    assert db.resolve_mac_for_ip(TUNNEL_IP) == PHONE
    assert _events(db) == []


def test_static_device_prefers_its_lan_address_over_a_tunnel_address(db):
    _neighbors(db, (TUNNEL_IP, PHONE, "REACHABLE"), ("192.168.1.50", PHONE, "STALE"))
    assert db.get_device(PHONE)["ip"] == "192.168.1.50"


def test_addresses_are_pruned_and_deleted_with_the_device(db):
    db.record_device_addresses(PHONE, [(V6_A, True)], seen_at=_ago(days=40))
    _neighbors(db, (V6_B, PHONE, "REACHABLE"))
    db.prune_old_records(30)
    assert _rows(db, "SELECT address FROM device_addresses") == [(V6_B,)]
    db.delete_device(PHONE)
    assert _rows(db, "SELECT address FROM device_addresses") == []
