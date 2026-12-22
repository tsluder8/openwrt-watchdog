from __future__ import annotations

from pathlib import Path

from fastapi.testclient import TestClient

from app.config import Settings
from app.ingest import parse_dhcp_leases, parse_dnsmasq_line
from app.main import create_app


def _make_client(tmp_path: Path) -> TestClient:
    repo_root = Path(__file__).resolve().parents[2]
    settings = Settings(
        db_path=tmp_path / "watchdog.db",
        syslog_host="127.0.0.1",
        syslog_port=0,
        enable_syslog=False,
        retention_days=14,
        repo_root=repo_root,
        frontend_dist=tmp_path / "nonexistent-dist",
        api_base_url="http://localhost:8080",
        webhook_url="",
    )
    app = create_app(settings)
    return TestClient(app)


def test_parse_dnsmasq_standard_and_extra() -> None:
    std = parse_dnsmasq_line(
        "<30>Dec 21 19:15:02 OpenWrt dnsmasq[1234]: query[A] api.github.com from 192.168.1.20"
    )
    assert std is not None
    assert std.action == "query"
    assert std.domain == "api.github.com"
    assert std.client_ip == "192.168.1.20"

    extra_reply = parse_dnsmasq_line(
        "<30>Dec 21 19:15:02 OpenWrt dnsmasq[1234]: 421 192.168.1.62/51234 reply legacy-ota.iot-vendor.net is NXDOMAIN"
    )
    assert extra_reply is not None
    assert extra_reply.query_id == "421"
    assert extra_reply.client_ip == "192.168.1.62"
    assert extra_reply.action == "reply"
    assert extra_reply.rcode == "NXDOMAIN"

    blocked = parse_dnsmasq_line(
        "<30>Dec 21 19:15:02 OpenWrt dnsmasq[1234]: 422 192.168.1.44/49100 config ads.tracker.com is 0.0.0.0"
    )
    assert blocked is not None
    assert blocked.action == "blocked"
    assert blocked.rcode == "BLOCKED"
    assert blocked.client_ip == "192.168.1.44"


def test_parse_dhcp_leases() -> None:
    leases = parse_dhcp_leases(
        "1799999999 54:e1:ad:42:10:01 192.168.1.20 thinkpad-omarchy *\n"
        "1799999999 02:8f:4a:9c:11:77 192.168.1.119 * *\n"
    )
    assert len(leases) == 2
    assert leases[0]["hostname"] == "thinkpad-omarchy"
    assert leases[1]["hostname"] == ""


def test_end_to_end_simulation_rules_mutes_and_explain(tmp_path: Path) -> None:
    with _make_client(tmp_path) as client:
        # 1. Run simulation
        sim = client.post("/api/simulate")
        assert sim.status_code == 200
        body = sim.json()
        assert body["leases"]["new_devices"] == 6
        assert body["syslog"]["ingested"] > 40

        # 2. Overview & timeline
        overview = client.get("/api/overview").json()
        assert overview["device_count"] == 6
        assert overview["open_alerts"] >= 4
        assert overview["suspicious_open"] >= 1
        assert overview["random_mac_count"] == 1

        timeline = client.get("/api/timeline?range=24h").json()
        assert len(timeline) == 12
        assert sum(b["forwarded"] + b["cached"] + b["blocked"] + b["error"] for b in timeline) > 0

        # 3. Alerts include expected deterministic rule IDs
        alerts = client.get("/api/alerts?status=open").json()
        rule_ids = {a["rule_id"] for a in alerts}
        assert "suspicious_domain" in rule_ids
        assert "new_domain_burst" in rule_ids
        assert "nxdomain_burst" in rule_ids
        assert "doh_canary" in rule_ids

        # 4. Update device notes & verify Explain prompt includes notes
        mac = "c4:73:1e:55:21:88"
        patch = client.patch(
            f"/api/devices/{mac}",
            json={"notes": "Living room OLED TV", "category": "iot", "trusted": True},
        )
        assert patch.status_code == 200
        assert patch.json()["notes"] == "Living room OLED TV"

        dev_explain = client.get(f"/api/devices/{mac}/explain").json()
        assert "Living room OLED TV" in dev_explain["markdown"]
        assert dev_explain["uri"].startswith("openwrt-explain://investigate?")

        # 5. Filtered logs + Slice Explain
        nxd_logs = client.get("/api/logs?outcome=NXDOMAIN").json()
        assert len(nxd_logs) >= 16
        slice_exp = client.post("/api/logs/explain", json={"outcome": "NXDOMAIN"}).json()
        assert "Filtered DNS Slice" in slice_exp["title"]
        assert "NXDOMAIN" in slice_exp["markdown"]

        # 6. Mute rule suppresses future alerts for that domain
        mute = client.post(
            "/api/mutes",
            json={
                "rule_id": "suspicious_domain",
                "client_mac": "*",
                "domain_suffix": "example-panel.ru",
                "expires_hours": 24,
                "reason": "test mute",
            },
        ).json()
        assert mute["id"] > 0

        # Ack all open alerts, then re-ingest muted domain -> should not alert
        for a in alerts:
            client.post(f"/api/alerts/{a['id']}/ack")
        res = client.post(
            "/api/ingest/syslog",
            json={
                "lines": [
                    "<30>Dec 21 19:50:00 OpenWrt dnsmasq[1234]: 999 192.168.1.119/55555 query[A] update-node.example-panel.ru from 192.168.1.119"
                ]
            },
        ).json()
        assert res["alerts_created"] == 0

        # 7. IP change event recorded on lease update
        client.post(
            "/api/ingest/leases",
            json={"content": "1799999999 54:e1:ad:42:10:01 192.168.1.99 thinkpad-omarchy *"},
        )
        detail = client.get("/api/devices/54:e1:ad:42:10:01").json()
        event_types = [e["event_type"] for e in detail["events"]]
        assert "ip_changed" in event_types

        # 8. Context doc endpoint works
        ctx = client.get("/api/context")
        assert ctx.status_code == 200
        assert "NETWORK_CONTEXT.md" in ctx.text


def test_retention_pruning_on_startup(tmp_path: Path) -> None:
    from datetime import timedelta

    from app.db import WatchdogDB, utc_now

    db_path = tmp_path / "watchdog.db"
    db = WatchdogDB(db_path)
    old_ts = (utc_now() - timedelta(days=20)).isoformat()
    recent_ts = (utc_now() - timedelta(days=2)).isoformat()
    db.insert_dns_query(
        timestamp=old_ts,
        client_ip="192.168.1.20",
        client_mac=None,
        query_type="A",
        domain="old.example.com",
        action="query",
    )
    db.insert_dns_query(
        timestamp=recent_ts,
        client_ip="192.168.1.20",
        client_mac=None,
        query_type="A",
        domain="recent.example.com",
        action="query",
    )
    db.close()

    with _make_client(tmp_path) as client:
        health = client.get("/api/health").json()
        assert health["retention_days"] == 14
        logs = client.get("/api/logs").json()
        domains = [row["domain"] for row in logs]
        assert "recent.example.com" in domains
        assert "old.example.com" not in domains
