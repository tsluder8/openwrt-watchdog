from __future__ import annotations

import sqlite3
from datetime import datetime, timedelta, timezone
from pathlib import Path

from fastapi.testclient import TestClient

from app.config import Settings
from app.db import SCHEMA_SQL, WatchdogDB, utc_now
from app.ingest import ingest_dhcp_leases, ingest_router_telemetry, ingest_syslog_lines
from app.main import create_app
from app.rules import evaluate_dns_query, process_wan_probe_sweep
from app.wan_probe import WanOutageTracker


def _make_client(tmp_path: Path) -> TestClient:
    cfg = Settings(
        db_path=tmp_path / "watchdog.db",
        syslog_host="127.0.0.1",
        syslog_port=0,
        enable_syslog=False,
        retention_days=14,
        repo_root=Path(__file__).resolve().parents[2],
        frontend_dist=tmp_path / "nonexistent-dist",
        api_base_url="http://localhost:8080",
        webhook_url="",
        prune_interval_seconds=0,
        enable_wan_probe=False,
    )
    return TestClient(create_app(cfg))


def _query_line(qid: int, ip: str, domain: str, qtype: str = "A") -> str:
    return (
        f"<30>Dec 21 19:45:00 OpenWrt dnsmasq[1234]: {qid} {ip}/51234 "
        f"query[{qtype}] {domain} from {ip}"
    )


def _reply_line(qid: int, ip: str, domain: str, rcode: str) -> str:
    return (
        f"<30>Dec 21 19:45:00 OpenWrt dnsmasq[1234]: {qid} {ip}/51234 "
        f"reply {domain} is {rcode}"
    )


def test_fresh_db_learning_mode_vs_existing_db_upgrade(tmp_path: Path) -> None:
    # 1. Brand-new DB records installed_at=now and activates 24h learning mode
    fresh_path = tmp_path / "fresh.db"
    db = WatchdogDB(fresh_path)
    try:
        installed_1 = db.get_installed_at()
        status = db.get_learning_mode_status()
        assert status["learning_mode_active"] is True
        assert status["learning_mode_hours"] == 24
        assert status["learning_mode_until"] is not None
        assert status["installed_at"] == installed_1
        installed_dt = datetime.fromisoformat(installed_1)
        until_dt = datetime.fromisoformat(status["learning_mode_until"])
        assert until_dt - installed_dt == timedelta(hours=24)
    finally:
        db.close()

    # Re-opening preserves original installed_at (idempotent across restarts)
    db_reopen = WatchdogDB(fresh_path)
    try:
        assert db_reopen.get_installed_at() == installed_1
    finally:
        db_reopen.close()

    # 2. Upgrading an existing DB (> 24h old data, no installed_at row) does NOT mute it
    existing_path = tmp_path / "existing.db"
    old_device_ts = (utc_now() - timedelta(hours=72)).isoformat()
    older_query_ts = (utc_now() - timedelta(hours=96)).isoformat()
    raw_conn = sqlite3.connect(str(existing_path))
    try:
        raw_conn.executescript(SCHEMA_SQL)
        raw_conn.execute(
            """
            INSERT INTO devices (mac, ip, hostname, first_seen, last_seen)
            VALUES ('54:e1:ad:42:10:01', '192.168.1.20', 'workstation', ?, ?)
            """,
            (old_device_ts, old_device_ts),
        )
        raw_conn.execute(
            """
            INSERT INTO dns_queries (timestamp, client_ip, domain, action)
            VALUES (?, '192.168.1.20', 'example.org', 'query')
            """,
            (older_query_ts,),
        )
        raw_conn.commit()
    finally:
        raw_conn.close()

    upgraded = WatchdogDB(existing_path)
    try:
        assert upgraded.get_installed_at() == older_query_ts
        up_status = upgraded.get_learning_mode_status()
        assert up_status["learning_mode_active"] is False
        assert up_status["learning_mode_until"] is None
    finally:
        upgraded.close()

    # 3. Upgrading a recently created DB (6h old data, no installed_at row) finishes remaining ~18h
    recent_path = tmp_path / "recent_existing.db"
    recent_ts = (utc_now() - timedelta(hours=6)).isoformat()
    raw_conn2 = sqlite3.connect(str(recent_path))
    try:
        raw_conn2.executescript(SCHEMA_SQL)
        raw_conn2.execute(
            """
            INSERT INTO devices (mac, ip, hostname, first_seen, last_seen)
            VALUES ('a4:83:e7:91:33:12', '192.168.1.31', 'phone', ?, ?)
            """,
            (recent_ts, recent_ts),
        )
        raw_conn2.commit()
    finally:
        raw_conn2.close()

    recent_upgraded = WatchdogDB(recent_path)
    try:
        assert recent_upgraded.get_installed_at() == recent_ts
        rec_status = recent_upgraded.get_learning_mode_status()
        assert rec_status["learning_mode_active"] is True
        assert rec_status["learning_mode_until"] == (
            datetime.fromisoformat(recent_ts) + timedelta(hours=24)
        ).isoformat()
    finally:
        recent_upgraded.close()


def test_learning_mode_suppresses_onboarding_noise_while_keeping_critical_rules_active(
    tmp_path: Path,
) -> None:
    db = WatchdogDB(tmp_path / "learning.db")
    try:
        install_dt = datetime(2026, 12, 20, 0, 0, 0, tzinfo=timezone.utc)
        db.set_installed_at(install_dt.isoformat())
        db.update_settings({"learning_mode_hours": 24, "query_spike_floor": 10})

        t_learn = (install_dt + timedelta(hours=2)).isoformat()

        # 1. new_device is suppressed during learning mode, yet device IS silently seeded
        lease_res = ingest_dhcp_leases(
            db,
            "1799999999 54:e1:ad:42:10:01 192.168.1.20 workstation *",
            seen_at=t_learn,
        )
        assert lease_res["new_devices"] == 1
        assert db.get_device("54:e1:ad:42:10:01") is not None
        assert db.list_alerts(status="open") == []

        # 2. new_domain_burst AND query_spike are suppressed during learning mode,
        #    while device_domains and query_baselines still warm up.
        burst_lines = [
            _query_line(100 + i, "192.168.1.20", f"www.brand-new-site-{i:02d}.com")
            for i in range(15)
        ]
        ingest_syslog_lines(db, burst_lines, timestamp=t_learn)
        # Verify device_domains warmed up cleanly
        recent_new = db.get_recent_new_domains(
            "54:e1:ad:42:10:01", (install_dt + timedelta(hours=1)).isoformat()
        )
        assert len(recent_new) == 15
        # Verify no new_domain_burst or query_spike alert was fired
        rule_ids = {a["rule_id"] for a in db.list_alerts(status="open")}
        assert "new_domain_burst" not in rule_ids
        assert "query_spike" not in rule_ids

        # 3. Critical security & infrastructure rules STAY ACTIVE during learning mode!
        #    3a. suspicious_domain
        ingest_syslog_lines(
            db,
            [_query_line(201, "192.168.1.20", "dropper.evil-c2.ru")],
            timestamp=t_learn,
        )
        #    3b. dns_tunneling (12 deep encoded subdomains)
        tunnel_lines = [
            _query_line(
                210 + i,
                "192.168.1.20",
                f"a8f4c2e9b1d7036f5a9c{i:02d}.exfil-tunnel-lab.org",
            )
            for i in range(12)
        ]
        ingest_syslog_lines(db, tunnel_lines, timestamp=t_learn)
        #    3c. servfail_spike (10 SERVFAIL replies)
        servfail_lines = [
            _reply_line(300 + i, "192.168.1.20", f"upstream-{i}.example.org", "SERVFAIL")
            for i in range(10)
        ]
        ingest_syslog_lines(db, servfail_lines, timestamp=t_learn)
        #    3d. wan_down (2 consecutive all-failed sweeps)
        tracker = WanOutageTracker(db, probe_interval_seconds=60)
        for offset_s in (0, 60):
            sweep_ts = (install_dt + timedelta(hours=2, seconds=offset_s)).isoformat()
            process_wan_probe_sweep(
                db,
                tracker,
                [
                    {"timestamp": sweep_ts, "target": "104.16.132.229:443", "success": False, "latency_ms": None, "error": "timeout"},
                    {"timestamp": sweep_ts, "target": "151.101.1.69:443", "success": False, "latency_ms": None, "error": "timeout"},
                ],
            )
        #    3e. router_high_temp & router_high_memory (2 sustained samples)
        for offset_s in (0, 60):
            snap_ts = (install_dt + timedelta(hours=2, seconds=offset_s)).isoformat()
            ingest_router_telemetry(
                db,
                {
                    "router_name": "OpenWrt",
                    "temp_c": 83.5,
                    "mem_total_kb": 512000,
                    "mem_available_kb": 30000,
                },
                timestamp=snap_ts,
            )

        active_rules = {a["rule_id"] for a in db.list_alerts(status="open")}
        assert {
            "suspicious_domain",
            "dns_tunneling",
            "servfail_spike",
            "wan_down",
            "router_high_temp",
            "router_high_memory",
        }.issubset(active_rules)
        assert "new_device" not in active_rules
        assert "new_domain_burst" not in active_rules
        assert "query_spike" not in active_rules

        # 4. After learning_mode_hours (25h after install), new_device, new_domain_burst,
        #    and query_spike fire normally!
        t_after = (install_dt + timedelta(hours=25)).isoformat()
        ingest_dhcp_leases(
            db,
            "1799999999 a4:83:e7:91:33:12 192.168.1.31 later-phone *",
            seen_at=t_after,
        )
        post_lines = [
            _query_line(500 + i, "192.168.1.31", f"www.post-learning-{i:02d}.com")
            for i in range(12)
        ]
        ingest_syslog_lines(db, post_lines, timestamp=t_after)

        post_rules = {a["rule_id"] for a in db.list_alerts(status="open")}
        assert "new_device" in post_rules
        assert "new_domain_burst" in post_rules
        assert "query_spike" in post_rules
    finally:
        db.close()


def test_24h_open_alert_deduplication_and_window_overrides(tmp_path: Path) -> None:
    db = WatchdogDB(tmp_path / "dedup.db")
    try:
        t0 = datetime(2026, 12, 20, 8, 0, 0, tzinfo=timezone.utc)

        a1, is_new1 = db.create_or_rollup_alert(
            severity="worth_a_look",
            rule_id="nxdomain_burst",
            title="NXDOMAIN burst",
            summary="First hit",
            client_mac="30:ae:a4:18:77:09",
            client_ip="192.168.1.62",
            evidence={"latest_domain": "retired-1.iot.example"},
            created_at=t0.isoformat(),
        )
        assert is_new1 is True
        assert a1["hit_count"] == 1

        # 6 hours later (would previously have created a duplicate row under 30m window)
        a2, is_new2 = db.create_or_rollup_alert(
            severity="worth_a_look",
            rule_id="nxdomain_burst",
            title="NXDOMAIN burst",
            summary="Hit at +6h",
            client_mac="30:ae:a4:18:77:09",
            client_ip="192.168.1.62",
            evidence={"latest_domain": "retired-2.iot.example"},
            created_at=(t0 + timedelta(hours=6)).isoformat(),
        )
        assert a2["id"] == a1["id"]
        assert a2["hit_count"] == 2
        assert is_new2 is False
        assert a2["last_seen_at"] == (t0 + timedelta(hours=6)).isoformat()

        # 23h later from last_seen_at (+29h from t0) STILL rolls up into the open alert
        a3, is_new3 = db.create_or_rollup_alert(
            severity="worth_a_look",
            rule_id="nxdomain_burst",
            title="NXDOMAIN burst",
            summary="Hit at +29h",
            client_mac="30:ae:a4:18:77:09",
            client_ip="192.168.1.62",
            evidence={"latest_domain": "retired-3.iot.example"},
            created_at=(t0 + timedelta(hours=29)).isoformat(),
        )
        assert a3["id"] == a1["id"]
        assert a3["hit_count"] == 3
        assert is_new3 is False

        # > 24h after last_seen_at (+54h from t0) spawns a fresh alert row
        a4, is_new4 = db.create_or_rollup_alert(
            severity="worth_a_look",
            rule_id="nxdomain_burst",
            title="NXDOMAIN burst",
            summary="Hit at +54h",
            client_mac="30:ae:a4:18:77:09",
            client_ip="192.168.1.62",
            created_at=(t0 + timedelta(hours=54)).isoformat(),
        )
        assert a4["id"] != a1["id"]
        assert is_new4 is True

        # Backwards-compatible explicit window_minutes / rollup_window_minutes override
        a5, is_new5 = db.create_or_rollup_alert(
            severity="worth_a_look",
            rule_id="nxdomain_burst",
            title="NXDOMAIN burst",
            summary="Outside explicit 30m override",
            client_mac="30:ae:a4:18:77:09",
            client_ip="192.168.1.62",
            created_at=(t0 + timedelta(hours=55)).isoformat(),
            window_minutes=30,
        )
        assert a5["id"] != a4["id"]
        assert is_new5 is True

        # Custom app_settings alert_rollup_window_hours=2 respected when no explicit arg passed
        db.update_settings({"alert_rollup_window_hours": 2})
        a6, _ = db.create_or_rollup_alert(
            severity="worth_a_look",
            rule_id="nxdomain_burst",
            title="NXDOMAIN burst",
            summary="Within 2h configured window",
            client_mac="30:ae:a4:18:77:09",
            client_ip="192.168.1.62",
            created_at=(t0 + timedelta(hours=56, minutes=30)).isoformat(),
        )
        assert a6["id"] == a5["id"]

        a7, _ = db.create_or_rollup_alert(
            severity="worth_a_look",
            rule_id="nxdomain_burst",
            title="NXDOMAIN burst",
            summary="Past 2h configured window",
            client_mac="30:ae:a4:18:77:09",
            client_ip="192.168.1.62",
            created_at=(t0 + timedelta(hours=59)).isoformat(),
        )
        assert a7["id"] != a5["id"]
    finally:
        db.close()


def test_auto_expire_stale_low_severity_alerts_preserves_suspicious(
    tmp_path: Path,
) -> None:
    db = WatchdogDB(tmp_path / "expire.db")
    try:
        now = utc_now()
        stale_ts = (now - timedelta(hours=30)).isoformat()
        fresh_ts = (now - timedelta(hours=4)).isoformat()

        stale_normal, _ = db.create_or_rollup_alert(
            severity="normal",
            rule_id="doh_canary",
            title="Stale normal",
            summary="Old normal",
            client_mac="aa:bb:cc:dd:ee:01",
            created_at=stale_ts,
        )
        stale_wal, _ = db.create_or_rollup_alert(
            severity="worth_a_look",
            rule_id="new_device",
            title="Stale worth_a_look",
            summary="Old worth_a_look",
            client_mac="aa:bb:cc:dd:ee:02",
            created_at=stale_ts,
        )
        # Created 30h ago but rolled up 4h ago -> must stay OPEN!
        refreshed_wal, _ = db.create_or_rollup_alert(
            severity="worth_a_look",
            rule_id="nxdomain_burst",
            title="Active worth_a_look",
            summary="Created 30h ago",
            client_mac="aa:bb:cc:dd:ee:03",
            created_at=stale_ts,
        )
        db.create_or_rollup_alert(
            severity="worth_a_look",
            rule_id="nxdomain_burst",
            title="Active worth_a_look",
            summary="Still firing at -4h",
            client_mac="aa:bb:cc:dd:ee:03",
            created_at=fresh_ts,
            rollup_window_minutes=48 * 60,
        )
        stale_suspicious, _ = db.create_or_rollup_alert(
            severity="suspicious",
            rule_id="suspicious_domain",
            title="Stale suspicious",
            summary="Must stay open for review",
            client_mac="aa:bb:cc:dd:ee:04",
            created_at=stale_ts,
        )

        # 1. When alert_auto_expire_hours=0 (disabled), prune_old_records leaves all open
        db.update_settings({"alert_auto_expire_hours": 0})
        db.prune_old_records(14)
        for aid in (
            stale_normal["id"],
            stale_wal["id"],
            refreshed_wal["id"],
            stale_suspicious["id"],
        ):
            row = db.get_alert(aid)
            assert row is not None and row["status"] == "open"

        # 2. With default alert_auto_expire_hours=24, stale normal & worth_a_look auto-ack,
        #    while active worth_a_look and stale suspicious stay open!
        db.update_settings({"alert_auto_expire_hours": 24})
        db.prune_old_records(14)

        assert db.get_alert(stale_normal["id"])["status"] == "acknowledged"
        assert db.get_alert(stale_wal["id"])["status"] == "acknowledged"
        assert db.get_alert(refreshed_wal["id"])["status"] == "open"
        assert db.get_alert(stale_suspicious["id"])["status"] == "open"
    finally:
        db.close()


def test_doh_canary_normal_severity_7d_rate_limit_and_toggle(tmp_path: Path) -> None:
    db = WatchdogDB(tmp_path / "doh.db")
    try:
        db.update_settings({"learning_mode_hours": 0})
        db.upsert_device("a4:83:e7:91:33:12", "192.168.1.31", "iphone-a", "Apple")
        db.upsert_device("54:e1:ad:42:10:01", "192.168.1.20", "laptop-b", "Lenovo")

        t0 = datetime(2026, 12, 1, 10, 0, 0, tzinfo=timezone.utc)

        # 1. First DoH canary fires at severity='normal'
        ingest_syslog_lines(
            db,
            [_query_line(1, "192.168.1.31", "mask.icloud.com", qtype="HTTPS"), _reply_line(1, "192.168.1.31", "mask.icloud.com", "192.0.2.1")],
            timestamp=t0.isoformat(),
        )
        alerts = db.list_alerts(status="all", client_mac="a4:83:e7:91:33:12")
        assert len(alerts) == 1
        assert alerts[0]["rule_id"] == "doh_canary"
        assert alerts[0]["severity"] == "normal"
        assert alerts[0]["hit_count"] == 1

        # 2. Repeat 3 hours later while open rolls up into the same row
        ingest_syslog_lines(
            db,
            [_query_line(2, "192.168.1.31", "mask-h2.icloud.com", qtype="HTTPS"), _reply_line(2, "192.168.1.31", "mask-h2.icloud.com", "192.0.2.1")],
            timestamp=(t0 + timedelta(hours=3)).isoformat(),
        )
        alerts = db.list_alerts(status="all", client_mac="a4:83:e7:91:33:12")
        assert len(alerts) == 1
        assert alerts[0]["hit_count"] == 2

        # 3. Acknowledge alert; repeat 3 days later is rate-limited (< 7 days)
        db.set_alert_status(alerts[0]["id"], "acknowledged")
        ingest_syslog_lines(
            db,
            [_query_line(3, "192.168.1.31", "mask.icloud.com", qtype="HTTPS"), _reply_line(3, "192.168.1.31", "mask.icloud.com", "192.0.2.1")],
            timestamp=(t0 + timedelta(days=3)).isoformat(),
        )
        assert len(db.list_alerts(status="all", client_mac="a4:83:e7:91:33:12")) == 1
        assert db.list_alerts(status="open", client_mac="a4:83:e7:91:33:12") == []

        # 4. Another client alerts independently during client A's 7d rate-limit window
        ingest_syslog_lines(
            db,
            [_query_line(4, "192.168.1.20", "use-application-dns.net"), _reply_line(4, "192.168.1.20", "use-application-dns.net", "192.0.2.1")],
            timestamp=(t0 + timedelta(days=3, minutes=5)).isoformat(),
        )
        laptop_alerts = db.list_alerts(status="open", client_mac="54:e1:ad:42:10:01")
        assert len(laptop_alerts) == 1
        assert laptop_alerts[0]["severity"] == "normal"

        # 5. Past 7 days (+7d 4h from t0, >7d after last_seen_at at t0+3h), client A can alert again
        ingest_syslog_lines(
            db,
            [_query_line(5, "192.168.1.31", "mask.icloud.com", qtype="HTTPS"), _reply_line(5, "192.168.1.31", "mask.icloud.com", "192.0.2.1")],
            timestamp=(t0 + timedelta(days=7, hours=4)).isoformat(),
        )
        assert len(db.list_alerts(status="all", client_mac="a4:83:e7:91:33:12")) == 2

        # 6. Disabling doh_canary_alerts_enabled suppresses new DoH canary alerts completely
        db.update_settings({"doh_canary_alerts_enabled": False})
        ingest_syslog_lines(
            db,
            [_query_line(6, "192.168.1.31", "dns.google"), _reply_line(6, "192.168.1.31", "dns.google", "192.0.2.1")],
            timestamp=(t0 + timedelta(days=20)).isoformat(),
        )
        assert len(db.list_alerts(status="all", client_mac="a4:83:e7:91:33:12")) == 2
    finally:
        db.close()


def test_query_spike_6h_per_client_cooldown_and_open_rollup(tmp_path: Path) -> None:
    db = WatchdogDB(tmp_path / "spike_cooldown.db")
    try:
        db.update_settings({"learning_mode_hours": 0, "query_spike_floor": 10})
        mac_a = "54:e1:ad:42:10:01"
        ip_a = "192.168.1.20"
        mac_b = "a4:83:e7:91:33:12"
        ip_b = "192.168.1.31"
        db.upsert_device(mac_a, ip_a, "laptop-a", "Lenovo")
        db.upsert_device(mac_b, ip_b, "phone-b", "Apple")

        t0 = datetime(2026, 12, 10, 14, 0, 0, tzinfo=timezone.utc)

        def _trigger_spike(
            mac: str, ip: str, at: datetime, prefix: str, count: int = 80
        ) -> list[dict]:
            for i in range(count):
                db.insert_dns_query(
                    timestamp=(at + timedelta(seconds=i)).isoformat(),
                    client_ip=ip,
                    client_mac=mac,
                    query_type="A",
                    domain=f"{prefix}-{i}.example.org",
                    action="query",
                )
            return evaluate_dns_query(
                db,
                {
                    "timestamp": (at + timedelta(seconds=count + 1)).isoformat(),
                    "client_ip": ip,
                    "client_mac": mac,
                    "domain": f"{prefix}-trigger.example.org",
                    "action": "query",
                    "query_type": "A",
                    "rcode": "",
                },
                is_new_domain=False,
            )

        # Seed a steady low baseline (~2 queries / 5m) for mac_a so repeated spikes
        # clearly exceed the dynamic threshold across the 6h cooldown window.
        for b in range(6):
            bucket_ts = t0 - timedelta(minutes=10 * (b + 1))
            for j in range(2):
                db.insert_dns_query(
                    timestamp=(bucket_ts + timedelta(seconds=j)).isoformat(),
                    client_ip=ip_a,
                    client_mac=mac_a,
                    query_type="A",
                    domain=f"quiet-{b}-{j}.example.org",
                    action="query",
                )

        # 1. First spike creates open alert #1
        res1 = _trigger_spike(mac_a, ip_a, t0, "burst1", count=80)
        assert any(a["rule_id"] == "query_spike" for a in res1)
        alerts_a = [
            a
            for a in db.list_alerts(status="all", client_mac=mac_a)
            if a["rule_id"] == "query_spike"
        ]
        assert len(alerts_a) == 1
        assert alerts_a[0]["hit_count"] == 1

        # 2. While alert #1 is still open (+30m), another spike rolls up cleanly
        res2 = _trigger_spike(mac_a, ip_a, t0 + timedelta(minutes=30), "burst2", count=100)
        assert any(a["rule_id"] == "query_spike" for a in res2)
        alerts_a = [
            a
            for a in db.list_alerts(status="all", client_mac=mac_a)
            if a["rule_id"] == "query_spike"
        ]
        assert len(alerts_a) == 1
        assert alerts_a[0]["hit_count"] == 2

        # 3. Acknowledge alert #1; another spike 2h later (< 6h cooldown) is suppressed!
        db.set_alert_status(alerts_a[0]["id"], "acknowledged")
        res3 = _trigger_spike(mac_a, ip_a, t0 + timedelta(hours=2), "burst3", count=140)
        assert not any(a["rule_id"] == "query_spike" for a in res3)
        alerts_a = [
            a
            for a in db.list_alerts(status="all", client_mac=mac_a)
            if a["rule_id"] == "query_spike"
        ]
        assert len(alerts_a) == 1

        # 4. Different client spiking during client A's cooldown alerts independently
        res_b = _trigger_spike(mac_b, ip_b, t0 + timedelta(hours=2, minutes=5), "burstb", count=80)
        assert any(a["rule_id"] == "query_spike" for a in res_b)

        # 5. Past 6h cooldown (+6h 45m from t0, >6h after last_seen_at at t0+30m),
        #    client A is eligible for a fresh query_spike alert
        res4 = _trigger_spike(mac_a, ip_a, t0 + timedelta(hours=6, minutes=45), "burst4", count=180)
        assert any(a["rule_id"] == "query_spike" for a in res4)
        alerts_a = [
            a
            for a in db.list_alerts(status="all", client_mac=mac_a)
            if a["rule_id"] == "query_spike"
        ]
        assert len(alerts_a) == 2
    finally:
        db.close()


def test_health_learning_mode_and_settings_api_validation(tmp_path: Path) -> None:
    with _make_client(tmp_path) as client:
        # Fresh app reports learning mode active on /api/health
        h0 = client.get("/api/health").json()
        assert h0["learning_mode_active"] is True
        assert isinstance(h0["learning_mode_until"], str)

        # Defaults on GET /api/settings
        s0 = client.get("/api/settings").json()
        assert s0["learning_mode_hours"] == 24
        assert s0["alert_rollup_window_hours"] == 24
        assert s0["alert_auto_expire_hours"] == 24
        assert s0["doh_canary_alerts_enabled"] is True

        # Validation rejects invalid bounds
        assert (
            client.patch("/api/settings", json={"learning_mode_hours": -1}).status_code
            == 422
        )
        assert (
            client.patch("/api/settings", json={"learning_mode_hours": 169}).status_code
            == 422
        )
        assert (
            client.patch(
                "/api/settings", json={"alert_rollup_window_hours": 0}
            ).status_code
            == 422
        )
        assert (
            client.patch(
                "/api/settings", json={"alert_auto_expire_hours": -1}
            ).status_code
            == 422
        )
        assert (
            client.patch(
                "/api/settings", json={"alert_auto_expire_hours": 721}
            ).status_code
            == 422
        )

        # Valid update persists and immediately updates /api/health learning mode state
        upd = client.patch(
            "/api/settings",
            json={
                "learning_mode_hours": 0,
                "alert_rollup_window_hours": 12,
                "alert_auto_expire_hours": 48,
                "doh_canary_alerts_enabled": False,
            },
        )
        assert upd.status_code == 200
        body = upd.json()
        assert body["learning_mode_hours"] == 0
        assert body["alert_rollup_window_hours"] == 12
        assert body["alert_auto_expire_hours"] == 48
        assert body["doh_canary_alerts_enabled"] is False

        h1 = client.get("/api/health").json()
        assert h1["learning_mode_active"] is False
        assert h1["learning_mode_until"] is None


def test_nxdomain_burst_ignores_local_and_reverse_dns_domains(tmp_path: Path) -> None:
    db = WatchdogDB(tmp_path / "nxdomain_local.db")
    try:
        db.update_settings({"learning_mode_hours": 0, "nxdomain_burst_threshold": 15})
        apple_mac = "a4:83:e7:91:33:12"
        apple_ip = "192.168.1.31"
        iot_mac = "30:ae:a4:18:77:09"
        iot_ip = "192.168.1.62"
        db.upsert_device(apple_mac, apple_ip, "macbook", "Apple")
        db.upsert_device(iot_mac, iot_ip, "smart-plug", "Espressif")

        t0 = datetime(2026, 12, 20, 12, 0, 0, tzinfo=timezone.utc).isoformat()

        # 1. Wide-Area Bonjour and other local/reverse-DNS NXDOMAIN replies above
        #    threshold must NOT trigger nxdomain_burst.
        local_domains = [
            "lb._dns-sd._udp.0.1.168.192.in-addr.arpa",
            "b._dns-sd._udp.0.1.168.192.in-addr.arpa",
            "db._dns-sd._udp.0.1.168.192.in-addr.arpa",
            "r._dns-sd._udp.0.1.168.192.in-addr.arpa",
            "dr._dns-sd._udp.0.1.168.192.in-addr.arpa",
            "lb._dns-sd._udp.home.arpa",
            "1.1.168.192.in-addr.arpa",
            "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.ip6.arpa",
            "printer.local",
            "nas.lan",
            "router.home.arpa",
            "_hap._tcp.local",
            "_airplay._tcp.example.com",
            "_sleep-proxy._udp.example.com",
            "singlelabelhost",
        ]
        # Repeat to 20 total NXDOMAIN replies (> threshold 15)
        local_burst_lines = [
            _reply_line(100 + i, apple_ip, local_domains[i % len(local_domains)], "NXDOMAIN")
            for i in range(20)
        ]
        ingest_syslog_lines(db, local_burst_lines, timestamp=t0)
        assert [
            a for a in db.list_alerts(status="all") if a["rule_id"] == "nxdomain_burst"
        ] == []

        # 2. Mixed burst: 14 Bonjour NXDOMAIN replies + 1 external NXDOMAIN reply
        #    must NOT trigger nxdomain_burst at threshold 15 (external count is 1).
        mixed_ip = "192.168.1.99"  # Unresolved client_ip (no DHCP lease)
        mixed_lines = [
            _reply_line(
                200 + i,
                mixed_ip,
                "lb._dns-sd._udp.0.1.168.192.in-addr.arpa",
                "NXDOMAIN",
            )
            for i in range(14)
        ]
        mixed_lines.append(
            _reply_line(220, mixed_ip, "retired-1.example.org", "NXDOMAIN")
        )
        ingest_syslog_lines(db, mixed_lines, timestamp=t0)
        assert [
            a for a in db.list_alerts(status="all") if a["rule_id"] == "nxdomain_burst"
        ] == []

        # 3. 14 external NXDOMAINs + 5 Bonjour NXDOMAINs still must NOT trigger.
        almost_lines = [
            _reply_line(300 + i, iot_ip, f"retired-ota-{i}.example.net", "NXDOMAIN")
            for i in range(14)
        ] + [
            _reply_line(
                320 + i,
                iot_ip,
                "lb._dns-sd._udp.0.1.168.192.in-addr.arpa",
                "NXDOMAIN",
            )
            for i in range(5)
        ]
        ingest_syslog_lines(db, almost_lines, timestamp=t0)
        assert [
            a for a in db.list_alerts(status="all") if a["rule_id"] == "nxdomain_burst"
        ] == []

        # 4. One more external NXDOMAIN (15th external) DOES trigger nxdomain_burst,
        #    and counts only the 15 external replies (not the 5 Bonjour replies).
        ingest_syslog_lines(
            db,
            [_reply_line(340, iot_ip, "retired-ota-14.example.net", "NXDOMAIN")],
            timestamp=t0,
        )
        nxd_alerts = [
            a for a in db.list_alerts(status="open") if a["rule_id"] == "nxdomain_burst"
        ]
        assert len(nxd_alerts) == 1
        assert nxd_alerts[0]["client_mac"] == iot_mac
        assert nxd_alerts[0]["evidence"]["nxdomain_count_10m"] == 15
        assert nxd_alerts[0]["evidence"]["latest_domain"] == "retired-ota-14.example.net"
    finally:
        db.close()
