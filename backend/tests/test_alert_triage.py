from __future__ import annotations

import asyncio
import json
from datetime import timedelta
from pathlib import Path
from typing import Any

import httpx
import pytest
from fastapi.testclient import TestClient

from app.config import Settings
from app.db import WatchdogDB, utc_now
from app.main import create_app
from app.sse import EVENT_ALERT


def _parse_sse_frame(frame: str) -> tuple[str | None, dict[str, Any] | None]:
    event_name: str | None = None
    data_lines: list[str] = []
    for line in frame.splitlines():
        if line.startswith("event:"):
            event_name = line.split(":", 1)[1].strip()
        elif line.startswith("data:"):
            data_lines.append(line.split(":", 1)[1].strip())
    if not data_lines:
        return event_name, None
    return event_name, json.loads("\n".join(data_lines))


def _make_settings(
    tmp_path: Path,
    *,
    read_cache_ttl_seconds: float = 60.0,
) -> Settings:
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
        admin_token="",
        ingest_token="",
        enable_wan_probe=False,
        read_cache_ttl_seconds=read_cache_ttl_seconds,
        sse_min_event_interval_seconds=0.0,
    )


def _seed_sample_alerts(db: WatchdogDB) -> dict[str, int]:
    now = utc_now()
    ids: dict[str, int] = {}

    a1, _ = db.create_or_rollup_alert(
        severity="worth_a_look",
        rule_id="new_domain_burst",
        title="Burst on dev1 (recent)",
        summary="12 new domains",
        client_mac="02:aa:bb:cc:dd:01",
        client_ip="192.168.1.21",
        created_at=(now - timedelta(hours=1)).isoformat(),
    )
    ids["burst_dev1_recent"] = a1["id"]

    a2, _ = db.create_or_rollup_alert(
        severity="suspicious",
        rule_id="new_domain_burst",
        title="Burst on dev2 (stale)",
        summary="35 new domains",
        client_mac="02:aa:bb:cc:dd:02",
        client_ip="192.168.1.22",
        created_at=(now - timedelta(hours=8)).isoformat(),
    )
    ids["burst_dev2_stale"] = a2["id"]

    a3, _ = db.create_or_rollup_alert(
        severity="worth_a_look",
        rule_id="weak_wifi_signal",
        title="Weak Wi-Fi on dev1 (stale)",
        summary="-82 dBm",
        client_mac="02:aa:bb:cc:dd:01",
        client_ip="192.168.1.21",
        created_at=(now - timedelta(hours=10)).isoformat(),
    )
    ids["wifi_dev1_stale"] = a3["id"]

    a4, _ = db.create_or_rollup_alert(
        severity="normal",
        rule_id="new_device",
        title="New device dev3 (recent)",
        summary="Joined LAN",
        client_mac="02:aa:bb:cc:dd:03",
        client_ip="192.168.1.23",
        created_at=(now - timedelta(minutes=20)).isoformat(),
    )
    ids["new_dev3_recent"] = a4["id"]

    # Already acknowledged alert should never be counted as newly acknowledged
    a5, _ = db.create_or_rollup_alert(
        severity="worth_a_look",
        rule_id="new_domain_burst",
        title="Already acked burst",
        summary="Old alert",
        client_mac="02:aa:bb:cc:dd:03",
        client_ip="192.168.1.23",
        created_at=(now - timedelta(hours=12)).isoformat(),
    )
    db.set_alert_status(a5["id"], "acknowledged")
    ids["already_acked"] = a5["id"]

    return ids


def test_ack_all_backwards_compatible_empty_body_and_empty_json(tmp_path: Path) -> None:
    app = create_app(_make_settings(tmp_path))
    with TestClient(app) as client:
        _seed_sample_alerts(app.state.db)
        assert len(client.get("/api/alerts?status=open").json()) == 4

        # No body at all
        res = client.post("/api/alerts/ack-all")
        assert res.status_code == 200
        assert res.json() == {"acknowledged": 4}
        assert client.get("/api/alerts?status=open").json() == []

        # Re-seed and test empty JSON object {}
        _seed_sample_alerts(app.state.db)
        res2 = client.post("/api/alerts/ack-all", json={})
        assert res2.status_code == 200
        assert res2.json() == {"acknowledged": 4}
        assert client.get("/api/alerts?status=open").json() == []


def test_ack_all_scoped_by_rule_id(tmp_path: Path) -> None:
    app = create_app(_make_settings(tmp_path))
    with TestClient(app) as client:
        ids = _seed_sample_alerts(app.state.db)

        res = client.post("/api/alerts/ack-all", json={"rule_id": "new_domain_burst"})
        assert res.status_code == 200
        assert res.json() == {"acknowledged": 2}

        remaining_ids = {a["id"] for a in client.get("/api/alerts?status=open").json()}
        assert remaining_ids == {ids["wifi_dev1_stale"], ids["new_dev3_recent"]}

        # Also works via query param
        res_q = client.post("/api/alerts/ack-all?rule_id=weak_wifi_signal")
        assert res_q.status_code == 200
        assert res_q.json() == {"acknowledged": 1}
        remaining_after = {
            a["id"] for a in client.get("/api/alerts?status=open").json()
        }
        assert remaining_after == {ids["new_dev3_recent"]}


def test_ack_all_scoped_by_severity(tmp_path: Path) -> None:
    app = create_app(_make_settings(tmp_path))
    with TestClient(app) as client:
        ids = _seed_sample_alerts(app.state.db)

        res = client.post("/api/alerts/ack-all", json={"severity": "worth_a_look"})
        assert res.status_code == 200
        assert res.json() == {"acknowledged": 2}

        remaining_ids = {a["id"] for a in client.get("/api/alerts?status=open").json()}
        assert remaining_ids == {ids["burst_dev2_stale"], ids["new_dev3_recent"]}

        # Normal severity
        res_norm = client.post("/api/alerts/ack-all", json={"severity": "normal"})
        assert res_norm.status_code == 200
        assert res_norm.json() == {"acknowledged": 1}
        remaining_ids2 = {
            a["id"] for a in client.get("/api/alerts?status=open").json()
        }
        assert remaining_ids2 == {ids["burst_dev2_stale"]}


def test_ack_all_scoped_by_client_mac_case_insensitive(tmp_path: Path) -> None:
    app = create_app(_make_settings(tmp_path))
    with TestClient(app) as client:
        ids = _seed_sample_alerts(app.state.db)

        res = client.post(
            "/api/alerts/ack-all",
            json={"client_mac": "02:AA:BB:CC:DD:01"},
        )
        assert res.status_code == 200
        assert res.json() == {"acknowledged": 2}

        remaining_ids = {a["id"] for a in client.get("/api/alerts?status=open").json()}
        assert remaining_ids == {ids["burst_dev2_stale"], ids["new_dev3_recent"]}


def test_ack_all_scoped_by_older_than_hours(tmp_path: Path) -> None:
    app = create_app(_make_settings(tmp_path))
    with TestClient(app) as client:
        ids = _seed_sample_alerts(app.state.db)

        # Alerts older than 6h: burst_dev2_stale (8h) and wifi_dev1_stale (10h)
        res = client.post("/api/alerts/ack-all", json={"older_than_hours": 6})
        assert res.status_code == 200
        assert res.json() == {"acknowledged": 2}

        remaining_ids = {a["id"] for a in client.get("/api/alerts?status=open").json()}
        assert remaining_ids == {ids["burst_dev1_recent"], ids["new_dev3_recent"]}

        # Fractional hours: older than 0.5h acknowledges burst_dev1_recent (1h old)
        # while keeping new_dev3_recent (20m old) open
        res_frac = client.post("/api/alerts/ack-all", json={"older_than_hours": 0.5})
        assert res_frac.status_code == 200
        assert res_frac.json() == {"acknowledged": 1}
        remaining_ids2 = {
            a["id"] for a in client.get("/api/alerts?status=open").json()
        }
        assert remaining_ids2 == {ids["new_dev3_recent"]}


def test_ack_all_combined_filters(tmp_path: Path) -> None:
    app = create_app(_make_settings(tmp_path))
    with TestClient(app) as client:
        ids = _seed_sample_alerts(app.state.db)

        # Combine rule_id + severity -> matches only burst_dev2_stale
        res = client.post(
            "/api/alerts/ack-all",
            json={
                "rule_id": "new_domain_burst",
                "severity": "suspicious",
                "client_mac": "02:aa:bb:cc:dd:02",
                "older_than_hours": 6,
            },
        )
        assert res.status_code == 200
        assert res.json() == {"acknowledged": 1}

        remaining_ids = {a["id"] for a in client.get("/api/alerts?status=open").json()}
        assert remaining_ids == {
            ids["burst_dev1_recent"],
            ids["wifi_dev1_stale"],
            ids["new_dev3_recent"],
        }

        # Combine severity + older_than_hours -> matches only wifi_dev1_stale
        res2 = client.post(
            "/api/alerts/ack-all",
            json={"severity": "worth_a_look", "older_than_hours": 6},
        )
        assert res2.status_code == 200
        assert res2.json() == {"acknowledged": 1}

        remaining_ids2 = {
            a["id"] for a in client.get("/api/alerts?status=open").json()
        }
        assert remaining_ids2 == {ids["burst_dev1_recent"], ids["new_dev3_recent"]}


def test_ack_all_validation_rejects_invalid_filters(tmp_path: Path) -> None:
    app = create_app(_make_settings(tmp_path))
    with TestClient(app) as client:
        _seed_sample_alerts(app.state.db)

        bad_payloads = [
            {"severity": "critical"},
            {"rule_id": ""},
            {"rule_id": "   "},
            {"rule_id": "*"},
            {"rule_id": "bad rule"},
            {"client_mac": ""},
            {"client_mac": "   "},
            {"client_mac": "*"},
            {"older_than_hours": 0},
            {"older_than_hours": -2},
            {"older_than_hours": 10000},
        ]
        for payload in bad_payloads:
            res = client.post("/api/alerts/ack-all", json=payload)
            assert res.status_code == 422, f"Expected 422 for {payload}, got {res.status_code}"

        # None of the invalid requests should have modified any alerts
        assert len(client.get("/api/alerts?status=open").json()) == 4

        # Direct DB guard against non-positive older_than_hours
        with pytest.raises(ValueError, match="older_than_hours"):
            app.state.db.ack_all_alerts(older_than_hours=0)


def test_ack_all_invalidates_overview_cache_and_publishes_sse(tmp_path: Path) -> None:
    async def run() -> None:
        app = create_app(_make_settings(tmp_path, read_cache_ttl_seconds=60.0))
        _seed_sample_alerts(app.state.db)

        sub = app.state.sse_hub.subscribe()
        stream = sub.iter_sse()
        _ = await asyncio.wait_for(anext(stream), timeout=1.0)

        transport = httpx.ASGITransport(app=app)
        try:
            async with httpx.AsyncClient(
                transport=transport, base_url="http://testserver"
            ) as client:
                # Prime read cache for /api/overview
                ov_before = (await client.get("/api/overview")).json()
                assert ov_before["open_alerts"] == 4
                assert ov_before["suspicious_open"] == 1
                assert ov_before["worth_a_look_open"] == 2

                # Scoped ack that matches 0 alerts should not emit a spurious SSE event
                res_zero = await client.post(
                    "/api/alerts/ack-all", json={"rule_id": "nonexistent_rule"}
                )
                assert res_zero.status_code == 200
                assert res_zero.json() == {"acknowledged": 0}
                assert sub.pending_count == 0

                # Scoped ack matching 2 alerts invalidates overview cache & emits SSE
                res = await client.post(
                    "/api/alerts/ack-all", json={"severity": "worth_a_look"}
                )
                assert res.status_code == 200
                assert res.json() == {"acknowledged": 2}

                ov_after = (await client.get("/api/overview")).json()
                assert ov_after["open_alerts"] == 2
                assert ov_after["worth_a_look_open"] == 0
                assert ov_after["suspicious_open"] == 1

                raw_frame = await asyncio.wait_for(anext(stream), timeout=1.0)
                event_name, payload = _parse_sse_frame(raw_frame)
                assert event_name == EVENT_ALERT
                assert payload is not None
                assert payload["reason"] == "ack_all"
        finally:
            await stream.aclose()
            app.state.sse_hub.unsubscribe(sub)
            app.state.db.close()

    asyncio.run(run())
