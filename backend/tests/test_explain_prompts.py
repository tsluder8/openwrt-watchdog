from __future__ import annotations

from pathlib import Path
from urllib.parse import parse_qs, urlparse

from fastapi.testclient import TestClient

from app.config import Settings
from app.db import WatchdogDB, utc_now_iso
from app.explain import (
    build_alert_prompt,
    build_alerts_batch_prompt,
    build_device_prompt,
    build_log_prompt,
    build_slice_prompt,
)
from app.main import create_app


def _make_settings(tmp_path: Path) -> Settings:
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
    )


def test_suspicious_alert_explain_includes_candidate_domains_and_block_option(
    tmp_path: Path,
) -> None:
    db = WatchdogDB(tmp_path / "explain_alert.db")
    settings = _make_settings(tmp_path)
    try:
        ts = utc_now_iso()
        db.upsert_device("02:aa:bb:cc:dd:01", "192.168.1.42", "smart-tv", "Example Labs")
        for _ in range(3):
            db.insert_dns_query(
                timestamp=ts,
                client_ip="192.168.1.42",
                client_mac="02:aa:bb:cc:dd:01",
                query_type="A",
                domain="telemetry.tracker.example",
                action="query",
            )
        db.insert_dns_query(
            timestamp=ts,
            client_ip="192.168.1.42",
            client_mac="02:aa:bb:cc:dd:01",
            query_type="A",
            domain="printer.lan",
            action="query",
        )
        alert, _ = db.create_or_rollup_alert(
            severity="suspicious",
            rule_id="suspicious_domain",
            title="Suspicious domain queried",
            summary="Device queried suspect-c2.example",
            client_mac="02:aa:bb:cc:dd:01",
            client_ip="192.168.1.42",
            evidence={"domain": "suspect-c2.example"},
            created_at=ts,
        )

        payload = build_alert_prompt(db, settings, int(alert["id"]))
        assert payload is not None
        assert payload["severity"] == "suspicious"
        # Evidence domain prioritized, repeated external domain included, .lan excluded
        assert payload["candidate_domains"] == [
            "suspect-c2.example",
            "telemetry.tracker.example",
        ]
        md = payload["markdown"]
        assert md.count("\n<untrusted_network_data>\n") == 1
        assert md.count("\n</untrusted_network_data>\n") == 1
        assert "Offer to Block or Remediate (Ask Me Before Executing)" in md
        assert "uci add_list dhcp.@dnsmasq[0].address='/<domain>/'" in md
        assert "uci del_list dhcp.@dnsmasq[0].address='/<domain>/'" in md
        assert "Suspicious alert priority" in md
        assert "wait for explicit user confirmation" in md
    finally:
        db.close()


def test_explain_rejects_malicious_or_non_dns_domains_from_candidates(
    tmp_path: Path,
) -> None:
    db = WatchdogDB(tmp_path / "explain_sanitize.db")
    settings = _make_settings(tmp_path)
    try:
        ts = utc_now_iso()
        alert, _ = db.create_or_rollup_alert(
            severity="suspicious",
            rule_id="suspicious_domain",
            title="Injection attempt",
            summary="Crafted payload",
            client_ip="192.168.1.99",
            evidence={
                "domain": "evil.example; rm -rf /",
                "domains": [
                    "$(whoami).example",
                    "good-domain.example",
                    "router.local",
                    "1.1.168.192.in-addr.arpa",
                ],
            },
            created_at=ts,
        )

        payload = build_alert_prompt(db, settings, int(alert["id"]))
        assert payload is not None
        assert payload["candidate_domains"] == ["good-domain.example"]
        md = payload["markdown"]
        # Untrusted content remains strictly inside the single delimiter pair
        assert md.count("\n<untrusted_network_data>\n") == 1
        assert md.count("\n</untrusted_network_data>\n") == 1
        after_untrusted = md.split("\n</untrusted_network_data>\n", 1)[1]
        assert "rm -rf" not in after_untrusted
        assert "whoami" not in after_untrusted
    finally:
        db.close()


def test_log_device_and_slice_explain_include_block_guidance(tmp_path: Path) -> None:
    db = WatchdogDB(tmp_path / "explain_other.db")
    settings = _make_settings(tmp_path)
    try:
        ts = utc_now_iso()
        db.upsert_device("02:aa:bb:cc:dd:02", "192.168.1.55", "iot-plug", "Example IoT")
        log_row, _ = db.insert_dns_query(
            timestamp=ts,
            client_ip="192.168.1.55",
            client_mac="02:aa:bb:cc:dd:02",
            query_type="A",
            domain="beacon.iot.example",
            action="query",
        )

        log_payload = build_log_prompt(db, settings, int(log_row["id"]))
        assert log_payload is not None
        assert log_payload["candidate_domains"] == ["beacon.iot.example"]
        assert "Offer to Block or Remediate" in log_payload["markdown"]

        dev_payload = build_device_prompt(db, settings, "02:aa:bb:cc:dd:02")
        assert dev_payload is not None
        assert dev_payload["candidate_domains"] == ["beacon.iot.example"]
        assert "Offer to Block or Remediate" in dev_payload["markdown"]

        slice_payload = build_slice_prompt(db, settings, client_ip="192.168.1.55")
        assert slice_payload["candidate_domains"] == ["beacon.iot.example"]
        assert "Offer to Block or Remediate" in slice_payload["markdown"]
    finally:
        db.close()


def test_explain_all_alerts_batch_groups_by_rule_prioritizes_domains_and_consumes_nonce(
    tmp_path: Path,
) -> None:
    app = create_app(_make_settings(tmp_path))
    db: WatchdogDB = app.state.db
    ts = utc_now_iso()
    db.upsert_device("02:aa:bb:cc:dd:01", "192.168.1.42", "smart-tv", "Example Labs")
    db.upsert_device("02:aa:bb:cc:dd:02", "192.168.1.43", "phone-01", "Example Mobile")

    db.create_or_rollup_alert(
        severity="suspicious",
        rule_id="suspicious_domain",
        title="Suspicious domain queried",
        summary="Smart TV called suspect.example",
        client_mac="02:aa:bb:cc:dd:01",
        client_ip="192.168.1.42",
        evidence={"domain": "suspect.example"},
        created_at=ts,
    )
    db.create_or_rollup_alert(
        severity="suspicious",
        rule_id="dns_tunneling",
        title="Possible DNS tunneling",
        summary="Subdomain fanout on tunnel.example",
        client_mac="02:aa:bb:cc:dd:01",
        client_ip="192.168.1.42",
        evidence={
            "apex_domain": "tunnel.example",
            "domains": ["evil.example; rm -rf /", "router.lan"],
        },
        created_at=ts,
    )
    db.create_or_rollup_alert(
        severity="worth_a_look",
        rule_id="doh_canary",
        title="DoH canary queried",
        summary="Phone queried mask.icloud.com",
        client_mac="02:aa:bb:cc:dd:02",
        client_ip="192.168.1.43",
        evidence={"domain": "mask.icloud.com"},
        created_at=ts,
    )

    with TestClient(app) as client:
        resp = client.post(
            "/api/alerts/explain",
            json={"status": "open", "severity": "all"},
            headers={"X-Requested-With": "fetch"},
        )
        assert resp.status_code == 200
        body = resp.json()
        assert body["kind"] == "slice"
        assert body["target"] == "filtered"
        assert body["severity"] == "suspicious"
        assert body["alert_count"] == 3
        # Suspicious domains come before worth_a_look; invalid/local domains rejected
        assert body["candidate_domains"][:2] == ["suspect.example", "tunnel.example"]
        assert "mask.icloud.com" in body["candidate_domains"]
        assert "router.lan" not in body["candidate_domains"]

        md = body["markdown"]
        assert md.count("\n<untrusted_network_data>\n") == 1
        assert md.count("\n</untrusted_network_data>\n") == 1
        assert "Group by Recommended Action" in md
        assert "Block on OpenWrt `dnsmasq`" in md
        assert "Acknowledge & Mute" in md
        assert "Investigate Device Further" in md
        assert "for d in <domain1> <domain2>" in md
        assert "```sh" not in md

        # One-time launch URI uses existing slice/filtered handler contract
        qs = parse_qs(urlparse(body["uri"]).query)
        assert qs["type"] == ["slice"]
        assert qs["id"] == ["filtered"]
        nonce = qs["nonce"][0]

        consumed = client.post(
            "/api/explain/consume",
            json={"nonce": nonce, "kind": "slice", "target": "filtered"},
            headers={"X-Requested-With": "openwrt-explain-handler"},
        )
        assert consumed.status_code == 200
        assert consumed.json()["markdown"] == md

        # Rule-scoped batch explain filters cleanly
        scoped = client.post(
            "/api/alerts/explain",
            json={"status": "open", "severity": "all", "rule_id": "doh_canary"},
            headers={"X-Requested-With": "fetch"},
        )
        assert scoped.status_code == 200
        scoped_body = scoped.json()
        assert scoped_body["alert_count"] == 1
        assert scoped_body["candidate_domains"] == ["mask.icloud.com"]
        assert scoped_body["severity"] == "worth_a_look"
