from __future__ import annotations

import os
import stat
import subprocess
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from fastapi.testclient import TestClient

from app.config import Settings
from app.db import WatchdogDB, utc_now
from app.ingest import (
    CollectorStats,
    ingest_dhcp_leases,
    ingest_router_telemetry,
    ingest_syslog_lines,
    parse_syslog_timestamp,
)
from app.main import create_app


def _make_settings(tmp_path: Path, *, syslog_tz: str = "") -> Settings:
    repo_root = Path(__file__).resolve().parents[2]
    return Settings(
        db_path=tmp_path / "watchdog.db",
        syslog_host="127.0.0.1",
        syslog_port=0,
        enable_syslog=False,
        retention_days=14,
        repo_root=repo_root,
        frontend_dist=tmp_path / "nonexistent-dist",
        api_base_url="http://localhost:8080",
        webhook_url="",
        enable_wan_probe=False,
        syslog_tz=syslog_tz,
    )


def test_baseline_5m_ignores_offline_gaps(tmp_path: Path) -> None:
    db = WatchdogDB(tmp_path / "watchdog.db")
    try:
        now = utc_now()
        eighteen_hours_ago = now - timedelta(hours=18)
        seven_days_ago = (now - timedelta(days=7)).isoformat()

        # 50 queries in one 5m bucket 18h ago + 50 queries in current 5m bucket
        # (simulates ThinkPad asleep for 18 hours between two active sessions)
        for i in range(50):
            db.insert_dns_query(
                timestamp=(eighteen_hours_ago + timedelta(seconds=i)).isoformat(),
                query_id=f"old-{i}",
                client_ip="192.168.1.50",
                client_mac="aa:bb:cc:dd:ee:01",
                query_type="A",
                domain=f"old-{i}.example.com",
                action="query",
            )
            db.insert_dns_query(
                timestamp=(now - timedelta(seconds=50 - i)).isoformat(),
                query_id=f"new-{i}",
                client_ip="192.168.1.50",
                client_mac="aa:bb:cc:dd:ee:01",
                query_type="A",
                domain=f"new-{i}.example.com",
                action="query",
            )

        baseline = db.get_device_baseline_5m(
            client_mac="aa:bb:cc:dd:ee:01",
            client_ip="192.168.1.50",
            since_iso=seven_days_ago,
        )
        # Depending on 5m epoch boundary alignment, 2..4 active buckets (not ~216!)
        assert 25.0 <= baseline <= 55.0

        # Adding router_snapshots in two quiet active buckets increases active bucket count
        for offset_h in (6, 12):
            db.insert_router_snapshot(
                timestamp=(now - timedelta(hours=offset_h)).isoformat(),
                router_name="main",
            )
        baseline_with_quiet_snaps = db.get_device_baseline_5m(
            client_mac="aa:bb:cc:dd:ee:01",
            client_ip="192.168.1.50",
            since_iso=seven_days_ago,
        )
        assert baseline_with_quiet_snaps < baseline
    finally:
        db.close()


def test_parse_syslog_timestamp_iso_rfc3164_and_fallback(tmp_path: Path) -> None:
    # RFC 5424 / ISO-8601 with explicit offset is always parsed into UTC
    iso_line = "<30>1 2026-12-21T23:49:30-07:00 main dnsmasq 1 - - query[A] example.com from 192.168.1.20"
    assert parse_syslog_timestamp(iso_line) == "2026-12-22T06:49:30+00:00"

    iso_z = "<30>2026-12-22T06:49:30Z main dnsmasq[1]: query[A] example.com from 192.168.1.20"
    assert parse_syslog_timestamp(iso_z) == "2026-12-22T06:49:30+00:00"

    # RFC 3164 without explicit syslog_tz returns None (avoids local-router vs UTC-container skew)
    rfc_line = "<30>Dec 21 23:49:30 main dnsmasq[1]: query[A] example.com from 192.168.1.20"
    ref = datetime(2026, 12, 22, 6, 50, 0, tzinfo=timezone.utc)
    assert parse_syslog_timestamp(rfc_line, now=ref) is None

    # With explicit syslog_tz, RFC 3164 converts cleanly into UTC
    assert (
        parse_syslog_timestamp(rfc_line, syslog_tz="America/Denver", now=ref)
        == "2026-12-22T06:49:30+00:00"
    )

    # Year rollover boundary (Dec 31 line parsed on Jan 1 UTC)
    rollover_line = "<30>Dec 31 23:55:00 main dnsmasq[1]: query[A] example.com from 192.168.1.20"
    jan1 = datetime(2027, 1, 1, 0, 5, 0, tzinfo=timezone.utc)
    assert (
        parse_syslog_timestamp(rollover_line, syslog_tz="UTC", now=jan1)
        == "2026-12-31T23:55:00+00:00"
    )

    # ingest_syslog_lines preserves ISO timestamps and never regresses CollectorStats.last_syslog_at
    db = WatchdogDB(tmp_path / "watchdog.db")
    stats = CollectorStats()
    try:
        newer = "<30>1 2026-12-22T06:49:30Z main dnsmasq[1]: query[A] newer.example.com from 192.168.1.20"
        older = "<30>1 2026-12-22T05:00:00Z main dnsmasq[1]: query[A] older.example.com from 192.168.1.20"
        ingest_syslog_lines(db, [newer], stats=stats)
        ingest_syslog_lines(db, [older], stats=stats)
        assert stats.snapshot()["last_syslog_at"] == "2026-12-22T06:49:30+00:00"
        rows = db.list_dns_logs(limit=10)
        ts_by_domain = {r["domain"]: r["timestamp"] for r in rows}
        assert ts_by_domain["newer.example.com"] == "2026-12-22T06:49:30+00:00"
        assert ts_by_domain["older.example.com"] == "2026-12-22T05:00:00+00:00"
    finally:
        db.close()


def test_collector_stats_seeded_from_db_on_restart(tmp_path: Path) -> None:
    db_path = tmp_path / "watchdog.db"
    db = WatchdogDB(db_path)
    now_iso = utc_now().isoformat()
    try:
        ingest_dhcp_leases(
            db,
            "1899999999 54:e1:ad:42:10:01 192.168.1.20 thinkpad *",
            seen_at=now_iso,
        )
        ingest_syslog_lines(
            db,
            ["<30>Dec 21 19:45:00 main dnsmasq[1]: query[A] api.github.com from 192.168.1.20"],
            timestamp=now_iso,
        )
        ingest_router_telemetry(
            db,
            {"timestamp": now_iso, "router_name": "main", "temp_raw": "43000"},
        )
    finally:
        db.close()

    # Fresh app startup should immediately hydrate CollectorStats from SQLite
    with TestClient(create_app(_make_settings(tmp_path))) as client:
        h = client.get("/api/health").json()
        o = client.get("/api/overview").json()
        for payload in (h, o):
            assert payload["collector_status"] == "live"
            assert payload["last_syslog_at"] == now_iso
            assert payload["last_lease_sync_at"] == now_iso
            assert payload["last_telemetry_at"] == now_iso


def test_timeline_marks_collector_online_vs_offline_buckets(tmp_path: Path) -> None:
    settings = _make_settings(tmp_path)
    now = utc_now()
    with TestClient(create_app(settings)) as client:
        db: WatchdogDB = client.app.state.db  # type: ignore[attr-defined]
        # Recent bucket: DNS query
        db.insert_dns_query(
            timestamp=(now - timedelta(minutes=15)).isoformat(),
            query_id="1",
            client_ip="192.168.1.20",
            client_mac=None,
            query_type="A",
            domain="example.com",
            action="forwarded",
        )
        # Older bucket (~11 hours ago): router snapshot only (quiet LAN, collector online)
        db.insert_router_snapshot(
            timestamp=(now - timedelta(hours=11)).isoformat(),
            router_name="main",
        )

        buckets: list[dict[str, Any]] = client.get("/api/timeline?range=24h").json()
        assert len(buckets) == 12
        online_flags = [b["collector_online"] for b in buckets]
        assert online_flags[-1] is True
        assert sum(1 for flag in online_flags if flag) == 2
        assert sum(1 for flag in online_flags if not flag) == 10


def test_router_status_skips_bps_across_offline_gap_and_flags_stale(
    tmp_path: Path,
) -> None:
    settings = _make_settings(tmp_path)
    now = utc_now()
    net_1 = (
        "Inter-|   Receive                                                |  Transmit\n"
        " face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed\n"
        "  eth1: 1000000 1000 0 0 0 0 0 0 500000 500 0 0 0 0 0 0\n"
    )
    net_2 = (
        "Inter-|   Receive                                                |  Transmit\n"
        " face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed\n"
        "  eth1: 2000000 2000 0 0 0 0 0 0 900000 900 0 0 0 0 0 0\n"
    )
    with TestClient(create_app(settings)) as client:
        # Two snapshots separated by 2 hours, latest 20 minutes old -> stale & no bogus bps
        client.post(
            "/api/ingest/telemetry",
            json={
                "timestamp": (now - timedelta(hours=2, minutes=20)).isoformat(),
                "router_name": "main",
                "net_dev_raw": net_1,
            },
        )
        client.post(
            "/api/ingest/telemetry",
            json={
                "timestamp": (now - timedelta(minutes=20)).isoformat(),
                "router_name": "main",
                "net_dev_raw": net_2,
            },
        )
        rs_stale = client.get("/api/router/status").json()
        assert rs_stale["telemetry_stale"] is True
        assert rs_stale["telemetry_age_seconds"] >= 1190
        eth1_stale = next(
            i for i in rs_stale["latest"]["interfaces"] if i["name"] == "eth1"
        )
        assert eth1_stale["rx_bps"] is None
        assert eth1_stale["tx_bps"] is None

        # Two fresh snapshots 60s apart -> not stale & bps populated
        client.post(
            "/api/ingest/telemetry",
            json={
                "timestamp": (now - timedelta(seconds=60)).isoformat(),
                "router_name": "main",
                "net_dev_raw": net_1,
            },
        )
        client.post(
            "/api/ingest/telemetry",
            json={
                "timestamp": now.isoformat(),
                "router_name": "main",
                "net_dev_raw": net_2,
            },
        )
        rs_live = client.get("/api/router/status").json()
        assert rs_live["telemetry_stale"] is False
        assert rs_live["telemetry_age_seconds"] < 60
        eth1_live = next(
            i for i in rs_live["latest"]["interfaces"] if i["name"] == "eth1"
        )
        assert eth1_live["rx_bps"] is not None and eth1_live["rx_bps"] > 0


def test_openwrt_shipper_syntax_and_offline_short_circuit(tmp_path: Path) -> None:
    repo_root = Path(__file__).resolve().parents[2]
    shipper = repo_root / "scripts" / "openwrt-shipper.sh"

    # 1. POSIX sh syntax check
    res = subprocess.run(["sh", "-n", str(shipper)], capture_output=True, text=True)
    assert res.returncode == 0, res.stderr

    # 2. Mock wget failing (offline ThinkPad) and verify push_all short-circuits on first failure
    #    (only 1 wget call instead of 2) and cleans up /tmp/watchdog-shipper.lock
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    calls_log = tmp_path / "wget_calls.log"
    fake_wget = bin_dir / "wget"
    fake_wget.write_text(
        f"#!/bin/sh\necho \"$@\" >> '{calls_log}'\nexit 1\n",
        encoding="utf-8",
    )
    fake_wget.chmod(fake_wget.stat().st_mode | stat.S_IXUSR)

    # Create a temporary dhcp.leases if not present so push_all executes push_leases first
    leases_path = Path("/tmp/dhcp.leases")
    created_leases = False
    if not leases_path.exists():
        leases_path.write_text(
            "1899999999 aa:bb:cc:dd:ee:ff 192.168.1.99 test-client *\n",
            encoding="utf-8",
        )
        created_leases = True

    env = os.environ.copy()
    env["PATH"] = f"{bin_dir}:{env.get('PATH', '')}"
    env["WATCHDOG_HOST"] = "192.0.2.1"
    env["WATCHDOG_INGEST_TOKEN"] = "test-token"

    try:
        run_res = subprocess.run(
            ["sh", str(shipper), "--push-all"],
            env=env,
            capture_output=True,
            text=True,
            timeout=10,
        )
        assert run_res.returncode != 0
        # Calls include `wget --help` check + 1 actual POST (short-circuited before telemetry)
        calls = calls_log.read_text(encoding="utf-8").splitlines()
        post_calls = [c for c in calls if "--post-file=" in c]
        assert len(post_calls) == 1
        assert "/api/ingest/leases" in post_calls[0]
        assert not Path("/tmp/watchdog-shipper.lock").exists()
    finally:
        if created_leases:
            leases_path.unlink(missing_ok=True)
