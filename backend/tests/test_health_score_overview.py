from __future__ import annotations

from datetime import timedelta
from pathlib import Path
from typing import Any

from fastapi.testclient import TestClient

from app.config import Settings
from app.db import WatchdogDB, utc_now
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


def _insert_alert_row(
    db: WatchdogDB,
    *,
    created_at: str,
    last_seen_at: str,
    severity: str,
    rule_id: str,
    title: str = "Synthetic alert",
    summary: str = "Synthetic summary",
    status: str = "open",
    client_ip: str = "192.168.1.50",
) -> int:
    with db._lock:
        cur = db._conn.execute(
            """
            INSERT INTO alerts (
                created_at, last_seen_at, hit_count, severity, rule_id,
                title, summary, client_mac, client_ip, evidence_json, status
            ) VALUES (?, ?, 1, ?, ?, ?, ?, NULL, ?, '{}', ?)
            """,
            (
                created_at,
                last_seen_at,
                severity,
                rule_id,
                title,
                summary,
                client_ip,
                status,
            ),
        )
        return int(cur.lastrowid)


def test_overview_empty_db_includes_active_window_fields(tmp_path: Path) -> None:
    db = WatchdogDB(tmp_path / "empty.db")
    try:
        ov = db.get_overview()
        assert ov["open_alerts"] == 0
        assert ov["suspicious_open"] == 0
        assert ov["worth_a_look_open"] == 0
        assert ov["recent_suspicious_open"] == 0
        assert ov["recent_worth_a_look_open"] == 0
        assert ov["recent_infra_suspicious_open"] == 0
        assert ov["active_alert_window_hours"] == 6
    finally:
        db.close()


def test_overview_separates_recent_active_alerts_from_stale_inbox_and_infra_rules(
    tmp_path: Path,
) -> None:
    db = WatchdogDB(tmp_path / "mixed.db")
    try:
        now = utc_now()
        recent_1h = (now - timedelta(hours=1)).isoformat()
        recent_5h55m = (now - timedelta(hours=5, minutes=55)).isoformat()
        stale_6h05m = (now - timedelta(hours=6, minutes=5)).isoformat()
        stale_18h = (now - timedelta(hours=18)).isoformat()

        # Recent DNS/advisory suspicious alerts (2)
        _insert_alert_row(
            db,
            created_at=recent_1h,
            last_seen_at=recent_1h,
            severity="suspicious",
            rule_id="suspicious_domain",
        )
        # Rolled-up alert: created 18h ago, last_seen_at 1h ago -> MUST count as recent
        _insert_alert_row(
            db,
            created_at=stale_18h,
            last_seen_at=recent_1h,
            severity="suspicious",
            rule_id="dns_tunneling",
        )

        # Recent infrastructure suspicious alerts (all 4 infra rule_ids)
        for rule_id in (
            "wan_down",
            "router_high_temp",
            "router_high_memory",
            "servfail_spike",
        ):
            _insert_alert_row(
                db,
                created_at=recent_5h55m,
                last_seen_at=recent_5h55m,
                severity="suspicious",
                rule_id=rule_id,
                client_ip="router",
            )

        # Stale suspicious alerts (>6h): 1 DNS + 1 infra -> in totals, NOT in recent_*
        _insert_alert_row(
            db,
            created_at=stale_6h05m,
            last_seen_at=stale_6h05m,
            severity="suspicious",
            rule_id="suspicious_domain",
        )
        _insert_alert_row(
            db,
            created_at=stale_18h,
            last_seen_at=stale_18h,
            severity="suspicious",
            rule_id="wan_down",
            client_ip="wan",
        )

        # Recent worth_a_look alerts (2, including an infra rule at worth_a_look severity)
        _insert_alert_row(
            db,
            created_at=recent_1h,
            last_seen_at=recent_1h,
            severity="worth_a_look",
            rule_id="new_domain_burst",
        )
        _insert_alert_row(
            db,
            created_at=recent_1h,
            last_seen_at=recent_1h,
            severity="worth_a_look",
            rule_id="router_high_temp",
            client_ip="router",
        )

        # Stale worth_a_look alert (>6h) -> in totals, NOT in recent_worth_a_look_open
        _insert_alert_row(
            db,
            created_at=stale_18h,
            last_seen_at=stale_18h,
            severity="worth_a_look",
            rule_id="nxdomain_burst",
        )

        # Recent normal alert -> counts in open_alerts only
        _insert_alert_row(
            db,
            created_at=recent_1h,
            last_seen_at=recent_1h,
            severity="normal",
            rule_id="weak_wifi_signal",
        )

        # Acknowledged recent infra alert -> must NEVER count in open or recent_*
        _insert_alert_row(
            db,
            created_at=recent_1h,
            last_seen_at=recent_1h,
            severity="suspicious",
            rule_id="servfail_spike",
            status="acknowledged",
        )

        ov = db.get_overview()
        # Total open: 8 suspicious + 3 worth_a_look + 1 normal = 12
        assert ov["open_alerts"] == 12
        assert ov["suspicious_open"] == 8
        assert ov["worth_a_look_open"] == 3
        # Recent open (<= 6h): 2 DNS suspicious + 4 infra suspicious = 6
        assert ov["recent_suspicious_open"] == 6
        assert ov["recent_infra_suspicious_open"] == 4
        assert ov["recent_worth_a_look_open"] == 2
        assert ov["active_alert_window_hours"] == 6
    finally:
        db.close()


def test_overview_handles_z_timestamps_and_empty_last_seen_fallback(
    tmp_path: Path,
) -> None:
    db = WatchdogDB(tmp_path / "iso_variants.db")
    try:
        now = utc_now()
        recent_z = (now - timedelta(minutes=30)).strftime("%Y-%m-%dT%H:%M:%SZ")
        stale_z = (now - timedelta(hours=8)).strftime("%Y-%m-%dT%H:%M:%SZ")

        # Z-suffixed recent infra alert
        _insert_alert_row(
            db,
            created_at=recent_z,
            last_seen_at=recent_z,
            severity="suspicious",
            rule_id="servfail_spike",
        )
        # Empty last_seen_at falls back to created_at (recent)
        _insert_alert_row(
            db,
            created_at=recent_z,
            last_seen_at="",
            severity="worth_a_look",
            rule_id="new_device",
        )
        # Z-suffixed stale alert
        _insert_alert_row(
            db,
            created_at=stale_z,
            last_seen_at=stale_z,
            severity="suspicious",
            rule_id="suspicious_domain",
        )

        ov = db.get_overview()
        assert ov["open_alerts"] == 3
        assert ov["suspicious_open"] == 2
        assert ov["worth_a_look_open"] == 1
        assert ov["recent_suspicious_open"] == 1
        assert ov["recent_infra_suspicious_open"] == 1
        assert ov["recent_worth_a_look_open"] == 1
    finally:
        db.close()


def test_api_overview_exposes_recent_alert_counts_and_updates_on_ack(
    tmp_path: Path,
) -> None:
    app = create_app(_make_settings(tmp_path))
    db: WatchdogDB = app.state.db
    now = utc_now()
    recent_ts = (now - timedelta(minutes=20)).isoformat()
    stale_ts = (now - timedelta(hours=10)).isoformat()

    recent_infra_id = _insert_alert_row(
        db,
        created_at=recent_ts,
        last_seen_at=recent_ts,
        severity="suspicious",
        rule_id="servfail_spike",
    )
    _insert_alert_row(
        db,
        created_at=recent_ts,
        last_seen_at=recent_ts,
        severity="suspicious",
        rule_id="suspicious_domain",
    )
    _insert_alert_row(
        db,
        created_at=stale_ts,
        last_seen_at=stale_ts,
        severity="suspicious",
        rule_id="suspicious_domain",
    )

    with TestClient(app) as client:
        resp = client.get("/api/overview")
        assert resp.status_code == 200
        data: dict[str, Any] = resp.json()
        assert data["open_alerts"] == 3
        assert data["suspicious_open"] == 3
        assert data["recent_suspicious_open"] == 2
        assert data["recent_infra_suspicious_open"] == 1
        assert data["recent_worth_a_look_open"] == 0
        assert data["active_alert_window_hours"] == 6

        # Acknowledging the recent infra alert invalidates overview cache and updates counts
        ack_resp = client.post(f"/api/alerts/{recent_infra_id}/ack")
        assert ack_resp.status_code == 200

        after = client.get("/api/overview").json()
        assert after["open_alerts"] == 2
        assert after["suspicious_open"] == 2
        assert after["recent_suspicious_open"] == 1
        assert after["recent_infra_suspicious_open"] == 0
