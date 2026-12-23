from __future__ import annotations

import json
import socket
import sqlite3
import time
import urllib.request
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

import app.rules as rules_mod
import app.security as security_mod
from app.config import Settings
from app.db import WatchdogDB, utc_now
from app.ingest import ingest_router_telemetry
from app.main import create_app
from app.rules import (
    _build_webhook_request,
    process_wan_probe_sweep,
    resolve_notify_level,
    should_notify_webhook,
)
from app.wan_probe import WanOutageTracker


def _make_settings(
    tmp_path: Path,
    *,
    webhook_url: str = "",
    webhook_format: str = "generic",
    enable_wan_probe: bool = False,
    wan_probe_interval_seconds: int = 60,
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
        webhook_url=webhook_url,
        webhook_format=webhook_format,
        enable_wan_probe=enable_wan_probe,
        wan_probe_interval_seconds=wan_probe_interval_seconds,
    )


def _make_client(tmp_path: Path, **kwargs: Any) -> TestClient:
    return TestClient(create_app(_make_settings(tmp_path, **kwargs)))


def _wan_sweep(ts: datetime, s1: bool, s2: bool) -> list[dict[str, Any]]:
    iso = ts.isoformat()
    return [
        {
            "timestamp": iso,
            "target": "104.16.132.229:443",
            "success": s1,
            "latency_ms": 10.5 if s1 else None,
            "error": "" if s1 else "timeout",
        },
        {
            "timestamp": iso,
            "target": "151.101.1.69:443",
            "success": s2,
            "latency_ms": 14.2 if s2 else None,
            "error": "" if s2 else "timeout",
        },
    ]


def _install_webhook_capture(
    monkeypatch: pytest.MonkeyPatch,
) -> list[urllib.request.Request]:
    captured: list[urllib.request.Request] = []

    class _FakeResp:
        status = 200

        def __enter__(self) -> "_FakeResp":
            return self

        def __exit__(self, *_args: Any) -> bool:
            return False

    def _fake_open(req: urllib.request.Request, timeout: float = 3) -> _FakeResp:
        captured.append(req)
        return _FakeResp()

    monkeypatch.setattr(rules_mod._WEBHOOK_OPENER, "open", _fake_open)
    monkeypatch.setattr(
        rules_mod._WEBHOOK_EXECUTOR,
        "submit",
        lambda fn, *args, **kwargs: fn(*args, **kwargs),
    )
    monkeypatch.setattr(
        security_mod.socket,
        "getaddrinfo",
        lambda host, port, type=0: [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("203.0.113.10", port))
        ],
    )
    return captured


# ---------------------------------------------------------------------------
# 1. wan_down Rule (Consecutive Sweeps, Roll-up, Grace, Restart, Mute)
# ---------------------------------------------------------------------------


def test_wan_down_requires_consecutive_sweeps_rolls_up_and_resets_on_recovery(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    captured = _install_webhook_capture(monkeypatch)
    db = WatchdogDB(tmp_path / "wan_down.db")
    try:
        t0 = datetime(2026, 12, 22, 10, 0, 0, tzinfo=timezone.utc)
        tracker = WanOutageTracker(db, probe_interval_seconds=60)
        wh = "https://hooks.example.test/wan"

        # 1. Partial failure does not increment consecutive failures or alert
        s0 = _wan_sweep(t0, False, True)
        db.insert_wan_probes(s0)
        _, alert0 = process_wan_probe_sweep(db, tracker, s0, webhook_url=wh)
        assert alert0 is None
        assert tracker.consecutive_failed_sweeps == 0

        # 2. Single all-target failed sweep (blip) opens outage but does NOT fire wan_down
        s1 = _wan_sweep(t0 + timedelta(seconds=60), False, False)
        db.insert_wan_probes(s1)
        outage1, alert1 = process_wan_probe_sweep(db, tracker, s1, webhook_url=wh)
        assert outage1 is not None
        assert tracker.consecutive_failed_sweeps == 1
        assert alert1 is None
        assert db.list_alerts(status="open") == []
        assert captured == []

        # 3. Second consecutive all-target failed sweep fires suspicious wan_down + webhook
        s2 = _wan_sweep(t0 + timedelta(seconds=120), False, False)
        db.insert_wan_probes(s2)
        outage2, alert2 = process_wan_probe_sweep(db, tracker, s2, webhook_url=wh)
        assert outage2 is not None and outage2["id"] == outage1["id"]
        assert tracker.consecutive_failed_sweeps == 2
        assert alert2 is not None
        assert alert2["rule_id"] == "wan_down"
        assert alert2["severity"] == "suspicious"
        assert alert2["client_ip"] == "wan"
        assert alert2["evidence"]["consecutive_failed_sweeps"] == 2
        assert alert2["evidence"]["outage_id"] == outage1["id"]
        assert alert2["evidence"]["targets_down"] == ["104.16.132.229:443", "151.101.1.69:443"]
        assert len(captured) == 1

        # 4. Third consecutive failed sweep rolls up (hit_count=2, no duplicate webhook)
        s3 = _wan_sweep(t0 + timedelta(seconds=180), False, False)
        db.insert_wan_probes(s3)
        _, alert3 = process_wan_probe_sweep(db, tracker, s3, webhook_url=wh)
        assert alert3 is not None
        assert alert3["id"] == alert2["id"]
        assert alert3["hit_count"] == 2
        assert len(db.list_alerts(status="open")) == 1
        assert len(captured) == 1

        # 5. Recovery closes outage and resets consecutive counter so 1 new blip doesn't alert
        s4 = _wan_sweep(t0 + timedelta(seconds=240), True, True)
        db.insert_wan_probes(s4)
        closed, alert4 = process_wan_probe_sweep(db, tracker, s4, webhook_url=wh)
        assert closed is not None and closed["ended_at"] is not None
        assert alert4 is None
        assert tracker.consecutive_failed_sweeps == 0

        db.set_alert_status(alert2["id"], "acknowledged")
        s5 = _wan_sweep(t0 + timedelta(seconds=300), False, False)
        db.insert_wan_probes(s5)
        _, alert5 = process_wan_probe_sweep(db, tracker, s5, webhook_url=wh)
        assert alert5 is None
        assert tracker.consecutive_failed_sweeps == 1
    finally:
        db.close()


def test_wan_down_respects_sleep_resume_grace_threshold_mute_and_restart(
    tmp_path: Path,
) -> None:
    db_path = tmp_path / "wan_grace.db"
    t0 = datetime(2026, 12, 22, 8, 0, 0, tzinfo=timezone.utc)

    db = WatchdogDB(db_path)
    try:
        tracker = WanOutageTracker(db, probe_interval_seconds=60)
        # 1 failed sweep before sleep
        s0 = _wan_sweep(t0, False, False)
        db.insert_wan_probes(s0)
        process_wan_probe_sweep(db, tracker, s0)
        assert tracker.consecutive_failed_sweeps == 1

        # Sleep/resume closes pre-sleep outage, resets counter, and starts 15s grace
        resume_dt = t0 + timedelta(hours=3)
        tracker.on_sleep_resume(resume_at=resume_dt.isoformat(), grace_seconds=15.0)
        assert tracker.consecutive_failed_sweeps == 0

        # Multiple failures inside grace window must NOT open outage or fire wan_down
        for sec in (3, 9):
            sg = _wan_sweep(resume_dt + timedelta(seconds=sec), False, False)
            _, alert_g = process_wan_probe_sweep(db, tracker, sg)
            assert alert_g is None
            assert tracker.consecutive_failed_sweeps == 0
        assert db.list_alerts(status="open") == []

        # Raise threshold to 3 consecutive sweeps
        db.update_settings({"wan_down_consecutive_sweeps": 3})
        for idx, sec in enumerate((20, 80), start=1):
            sp = _wan_sweep(resume_dt + timedelta(seconds=sec), False, False)
            db.insert_wan_probes(sp)
            _, alert_p = process_wan_probe_sweep(db, tracker, sp)
            assert alert_p is None
            assert tracker.consecutive_failed_sweeps == idx
    finally:
        db.close()

    # Simulated collector restart: reload tracker with 2 failed sweeps already recorded
    db2 = WatchdogDB(db_path)
    try:
        tracker2 = WanOutageTracker(db2, probe_interval_seconds=60)
        assert tracker2.open_outage is not None
        assert tracker2.consecutive_failed_sweeps == 2

        # Mute rule suppresses wan_down on the 3rd sweep
        mute = db2.create_mute_rule(rule_id="wan_down", reason="ISP maintenance")
        s_muted = _wan_sweep(resume_dt + timedelta(seconds=140), False, False)
        db2.insert_wan_probes(s_muted)
        _, muted_alert = process_wan_probe_sweep(db2, tracker2, s_muted)
        assert muted_alert is None
        assert tracker2.consecutive_failed_sweeps == 3

        # Deleting mute rule allows subsequent sweep to fire
        db2.delete_mute_rule(mute["id"])
        s_fired = _wan_sweep(resume_dt + timedelta(seconds=200), False, False)
        db2.insert_wan_probes(s_fired)
        _, fired_alert = process_wan_probe_sweep(db2, tracker2, s_fired)
        assert fired_alert is not None
        assert fired_alert["rule_id"] == "wan_down"
        assert fired_alert["evidence"]["consecutive_failed_sweeps"] == 4
    finally:
        db2.close()


def test_wan_probe_lifespan_loop_fires_wan_down_after_two_sweeps(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import asyncio
    import app.wan_probe as wan_probe_mod

    now = utc_now()
    sweeps = [
        _wan_sweep(now, False, False),
        _wan_sweep(now + timedelta(seconds=60), False, False),
        _wan_sweep(now + timedelta(seconds=120), True, True),
    ]
    call_idx = 0

    def _fake_probe(_targets: Any, timeout_s: float = 2.0) -> list[dict[str, Any]]:
        nonlocal call_idx
        idx = min(call_idx, len(sweeps) - 1)
        call_idx += 1
        return sweeps[idx]

    real_sleep = asyncio.sleep

    async def _fast_sleep(_delay: float) -> None:
        await real_sleep(0.01)

    monkeypatch.setattr(wan_probe_mod, "probe_wan_once", _fake_probe)
    monkeypatch.setattr(asyncio, "sleep", _fast_sleep)

    settings = _make_settings(
        tmp_path, enable_wan_probe=True, wan_probe_interval_seconds=60
    )
    with TestClient(create_app(settings)) as client:
        deadline = time.monotonic() + 3.0
        wan_alerts: list[dict[str, Any]] = []
        while time.monotonic() < deadline:
            alerts = client.get("/api/alerts?status=open").json()
            wan_alerts = [a for a in alerts if a["rule_id"] == "wan_down"]
            if wan_alerts:
                break
            time.sleep(0.02)

        assert len(wan_alerts) == 1
        assert wan_alerts[0]["severity"] == "suspicious"
        assert wan_alerts[0]["evidence"]["consecutive_failed_sweeps"] >= 2


# ---------------------------------------------------------------------------
# 2. router_high_temp & router_high_memory Rules
# ---------------------------------------------------------------------------


def test_router_high_temp_sustained_escalation_gap_settings_and_mute(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    captured = _install_webhook_capture(monkeypatch)
    with _make_client(
        tmp_path,
        webhook_url="https://hooks.example.test/router",
        webhook_format="generic",
    ) as client:
        # Configure router category to "urgent" so worth_a_look stays feed-only,
        # while escalation to suspicious dispatches a webhook!
        res_cfg = client.patch(
            "/api/settings",
            json={"notify_categories": {"router": "urgent"}},
        )
        assert res_cfg.status_code == 200

        t0 = utc_now() - timedelta(hours=2)

        # 1. Single hot snapshot followed by 1h gap + 1 hot snapshot -> NOT sustained
        r_old = client.post(
            "/api/ingest/telemetry",
            json={
                "timestamp": t0.isoformat(),
                "router_name": "OpenWrt-Main",
                "temp_c": 74.0,
            },
        )
        assert r_old.status_code == 200
        assert r_old.json()["alerts_created"] == 0

        t1 = t0 + timedelta(hours=1)
        r1 = client.post(
            "/api/ingest/telemetry",
            json={
                "timestamp": t1.isoformat(),
                "router_name": "OpenWrt-Main",
                "temp_c": 73.5,
            },
        )
        assert r1.status_code == 200
        assert r1.json()["alerts_created"] == 0
        assert client.get("/api/alerts?status=open").json() == []

        # 2. Second consecutive hot snapshot (1m later) -> triggers worth_a_look
        t2 = t1 + timedelta(minutes=1)
        r2 = client.post(
            "/api/ingest/telemetry",
            json={
                "timestamp": t2.isoformat(),
                "router_name": "OpenWrt-Main",
                "temp_c": 75.2,
            },
        )
        assert r2.status_code == 200
        assert r2.json()["alerts_created"] == 1
        alerts = client.get("/api/alerts?status=open").json()
        assert len(alerts) == 1
        assert alerts[0]["rule_id"] == "router_high_temp"
        assert alerts[0]["severity"] == "worth_a_look"
        assert alerts[0]["client_ip"] == "router"
        # Suppressed from webhook because router category is "urgent"
        assert captured == []

        # 3. One critical reading (82 °C) rolls up at worth_a_look (still only 1 >= 80 °C)
        t3 = t2 + timedelta(minutes=1)
        client.post(
            "/api/ingest/telemetry",
            json={
                "timestamp": t3.isoformat(),
                "router_name": "OpenWrt-Main",
                "temp_c": 82.0,
            },
        )
        alerts = client.get("/api/alerts?status=open").json()
        assert len(alerts) == 1
        assert alerts[0]["severity"] == "worth_a_look"
        assert alerts[0]["hit_count"] == 2
        assert captured == []

        # 4. Second consecutive >= 80 °C escalates to suspicious & fires urgent webhook!
        t4 = t3 + timedelta(minutes=1)
        client.post(
            "/api/ingest/telemetry",
            json={
                "timestamp": t4.isoformat(),
                "router_name": "OpenWrt-Main",
                "temp_c": 83.4,
            },
        )
        alerts = client.get("/api/alerts?status=open").json()
        assert len(alerts) == 1
        assert alerts[0]["severity"] == "suspicious"
        assert alerts[0]["hit_count"] == 3
        assert "critical" in alerts[0]["title"].lower()
        assert len(captured) == 1
        payload = json.loads(captured[0].data.decode("utf-8"))
        assert payload["rule_id"] == "router_high_temp"
        assert payload["severity"] == "suspicious"

        # 5. Mute rule prevents new alerts after acknowledging
        client.post(f"/api/alerts/{alerts[0]['id']}/ack")
        client.post(
            "/api/mutes",
            json={"rule_id": "router_high_temp", "reason": "Summer heatwave"},
        )
        t5 = t4 + timedelta(minutes=1)
        r_muted = client.post(
            "/api/ingest/telemetry",
            json={
                "timestamp": t5.isoformat(),
                "router_name": "OpenWrt-Main",
                "temp_c": 85.0,
            },
        )
        assert r_muted.json()["alerts_created"] == 0
        assert client.get("/api/alerts?status=open").json() == []


def test_router_high_memory_sustained_threshold_rollup_and_mute(
    tmp_path: Path,
) -> None:
    with _make_client(tmp_path) as client:
        t0 = utc_now() - timedelta(minutes=10)

        # Exactly 10.0% free does NOT trigger (< 10% free)
        for i in range(2):
            client.post(
                "/api/ingest/telemetry",
                json={
                    "timestamp": (t0 + timedelta(minutes=i)).isoformat(),
                    "router_name": "OpenWrt-Main",
                    "mem_total_kb": 500000,
                    "mem_available_kb": 50000,
                },
            )
        assert client.get("/api/alerts?status=open").json() == []

        # Single snapshot below 10% free (8% free) does NOT trigger yet
        client.post(
            "/api/ingest/telemetry",
            json={
                "timestamp": (t0 + timedelta(minutes=2)).isoformat(),
                "router_name": "OpenWrt-Main",
                "mem_total_kb": 500000,
                "mem_available_kb": 40000,
            },
        )
        assert client.get("/api/alerts?status=open").json() == []

        # Second consecutive snapshot below 10% free -> triggers worth_a_look
        r2 = client.post(
            "/api/ingest/telemetry",
            json={
                "timestamp": (t0 + timedelta(minutes=3)).isoformat(),
                "router_name": "OpenWrt-Main",
                "mem_total_kb": 500000,
                "mem_available_kb": 35000,
            },
        )
        assert r2.status_code == 200
        assert r2.json()["alerts_created"] == 1
        alerts = client.get("/api/alerts?status=open").json()
        assert len(alerts) == 1
        assert alerts[0]["rule_id"] == "router_high_memory"
        assert alerts[0]["severity"] == "worth_a_look"
        assert alerts[0]["evidence"]["free_mem_pct"] == 7.0
        assert alerts[0]["evidence"]["used_mem_pct"] == 93.0

        # Third consecutive snapshot rolls up (hit_count=2)
        client.post(
            "/api/ingest/telemetry",
            json={
                "timestamp": (t0 + timedelta(minutes=4)).isoformat(),
                "router_name": "OpenWrt-Main",
                "mem_total_kb": 500000,
                "mem_available_kb": 30000,
            },
        )
        alerts = client.get("/api/alerts?status=open").json()
        assert len(alerts) == 1
        assert alerts[0]["hit_count"] == 2

        # Tune router_min_free_mem_pct higher (e.g. 25%) and sustained=1 after ack
        client.post(f"/api/alerts/{alerts[0]['id']}/ack")
        client.patch(
            "/api/settings",
            json={
                "router_min_free_mem_pct": 25.0,
                "router_health_sustained_samples": 1,
            },
        )
        client.post(
            "/api/ingest/telemetry",
            json={
                "timestamp": (t0 + timedelta(minutes=5)).isoformat(),
                "router_name": "OpenWrt-Main",
                "mem_total_kb": 500000,
                "mem_available_kb": 100000,  # 20% free < 25%
            },
        )
        open_alerts = client.get("/api/alerts?status=open").json()
        assert len(open_alerts) == 1
        assert open_alerts[0]["rule_id"] == "router_high_memory"
        assert open_alerts[0]["evidence"]["threshold_min_free_pct"] == 25.0

        # Mute suppresses rule
        client.post(f"/api/alerts/{open_alerts[0]['id']}/ack")
        client.post("/api/mutes", json={"rule_id": "router_high_memory"})
        client.post(
            "/api/ingest/telemetry",
            json={
                "timestamp": (t0 + timedelta(minutes=6)).isoformat(),
                "router_name": "OpenWrt-Main",
                "mem_total_kb": 500000,
                "mem_available_kb": 20000,
            },
        )
        assert client.get("/api/alerts?status=open").json() == []


# ---------------------------------------------------------------------------
# 3. weak_wifi_signal Rule (Persistence, Severity, 24h Rate Limit, Mute, Migration)
# ---------------------------------------------------------------------------


def test_weak_wifi_signal_persistence_severity_24h_rate_limit_and_mute(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    captured = _install_webhook_capture(monkeypatch)
    db = WatchdogDB(tmp_path / "wifi_signal.db")
    try:
        db.upsert_device(
            "30:ae:a4:18:77:09", "192.168.1.62", "garage-plug", "Espressif"
        )
        db.upsert_device(
            "54:e1:ad:42:10:01", "192.168.1.20", "patio-tablet", "Lenovo"
        )

        def _send_wifi(
            ts: datetime, clients: list[dict[str, Any]]
        ) -> dict[str, Any]:
            return ingest_router_telemetry(
                db,
                {"router_name": "OpenWrt", "wifi_clients": clients},
                timestamp=ts.isoformat(),
                webhook_url="https://hooks.example.test/wifi",
            )

        t0 = datetime(2026, 12, 20, 12, 0, 0, tzinfo=timezone.utc)

        # 1. Exact threshold (-75 dBm) does NOT trigger (< -75 dBm)
        for i in range(3):
            _send_wifi(
                t0 + timedelta(minutes=i),
                [
                    {
                        "mac": "30:ae:a4:18:77:09",
                        "iface": "phy0-ap0",
                        "ssid": "HomeIoT",
                        "band": "2.4 GHz",
                        "signal_dbm": -75,
                    }
                ],
            )
        assert db.list_alerts(status="open") == []

        # 2. Two weak readings + one strong reading breaks the streak (no alert)
        for offset, sig in ((3, -78), (4, -79), (5, -62), (6, -78), (7, -79)):
            _send_wifi(
                t0 + timedelta(minutes=offset),
                [
                    {
                        "mac": "30:ae:a4:18:77:09",
                        "iface": "phy0-ap0",
                        "ssid": "HomeIoT",
                        "band": "2.4 GHz",
                        "signal_dbm": sig,
                    }
                ],
            )
        assert db.list_alerts(status="open") == []

        # 3. 3rd consecutive weak reading (-78, -79, -77) triggers normal severity
        res_fire = _send_wifi(
            t0 + timedelta(minutes=8),
            [
                {
                    "mac": "30:ae:a4:18:77:09",
                    "iface": "phy0-ap0",
                    "ssid": "HomeIoT",
                    "band": "2.4 GHz",
                    "signal_dbm": -77,
                }
            ],
        )
        assert res_fire["alerts_created"] == 1
        alerts = db.list_alerts(status="open")
        assert len(alerts) == 1
        a1 = alerts[0]
        assert a1["rule_id"] == "weak_wifi_signal"
        assert a1["severity"] == "normal"
        assert a1["client_mac"] == "30:ae:a4:18:77:09"
        assert a1["client_ip"] == "192.168.1.62"
        assert a1["evidence"]["recent_signals_dbm"] == [-78, -79, -77]
        assert len(captured) == 1

        # 4. Another weak reading 5 min later rolls up into the open alert (no new alert, no webhook)
        _send_wifi(
            t0 + timedelta(minutes=13),
            [
                {
                    "mac": "30:ae:a4:18:77:09",
                    "iface": "phy0-ap0",
                    "ssid": "HomeIoT",
                    "band": "2.4 GHz",
                    "signal_dbm": -79,
                }
            ],
        )
        alerts = db.list_alerts(status="all")
        assert len(alerts) == 1
        assert alerts[0]["hit_count"] == 2
        assert len(captured) == 1

        # 5. Even if acknowledged, another weak streak within 24h is rate-limited!
        db.set_alert_status(a1["id"], "acknowledged")
        for offset in (20, 21, 22):
            _send_wifi(
                t0 + timedelta(minutes=offset),
                [
                    {
                        "mac": "30:ae:a4:18:77:09",
                        "iface": "phy0-ap0",
                        "ssid": "HomeIoT",
                        "band": "2.4 GHz",
                        "signal_dbm": -80,
                    }
                ],
            )
        assert len(db.list_alerts(status="all")) == 1
        assert db.list_alerts(status="open") == []

        # 6. Reopened open alert 2h later rolls up cleanly within the 24h dedup window (still 1 row)
        db.set_alert_status(a1["id"], "open")
        for offset in (120, 121, 122):
            _send_wifi(
                t0 + timedelta(minutes=offset),
                [
                    {
                        "mac": "30:ae:a4:18:77:09",
                        "iface": "phy0-ap0",
                        "ssid": "HomeIoT",
                        "band": "2.4 GHz",
                        "signal_dbm": -80,
                    }
                ],
            )
        all_garage = db.list_alerts(status="all", client_mac="30:ae:a4:18:77:09")
        assert len(all_garage) == 1
        assert all_garage[0]["hit_count"] == 3

        # 7. A second client with severely weak signal (<= -82 dBm) alerts independently as worth_a_look
        for offset in (125, 126, 127):
            _send_wifi(
                t0 + timedelta(minutes=offset),
                [
                    {
                        "mac": "54:e1:ad:42:10:01",
                        "iface": "phy1-ap0",
                        "ssid": "HomeNet-5G",
                        "band": "5 GHz",
                        "signal_dbm": -84,
                    }
                ],
            )
        patio_alerts = db.list_alerts(client_mac="54:e1:ad:42:10:01")
        assert len(patio_alerts) == 1
        assert patio_alerts[0]["severity"] == "worth_a_look"

        # 8. After > 24h past last_seen_at, garage-plug is eligible for a fresh daily weak_wifi_signal alert
        t_next_day = t0 + timedelta(hours=26, minutes=15)
        for i in range(3):
            _send_wifi(
                t_next_day + timedelta(minutes=i),
                [
                    {
                        "mac": "30:ae:a4:18:77:09",
                        "iface": "phy0-ap0",
                        "ssid": "HomeIoT",
                        "band": "2.4 GHz",
                        "signal_dbm": -78,
                    }
                ],
            )
        garage_alerts = db.list_alerts(client_mac="30:ae:a4:18:77:09")
        assert len(garage_alerts) == 2

        # 9. Device-scoped mute rule suppresses weak_wifi_signal for that MAC
        db.create_mute_rule(
            rule_id="weak_wifi_signal",
            client_mac="30:ae:a4:18:77:09",
            reason="Known far garage plug",
        )
        t_day3 = t_next_day + timedelta(hours=25)
        for i in range(3):
            _send_wifi(
                t_day3 + timedelta(minutes=i),
                [
                    {
                        "mac": "30:ae:a4:18:77:09",
                        "iface": "phy0-ap0",
                        "ssid": "HomeIoT",
                        "band": "2.4 GHz",
                        "signal_dbm": -86,
                    }
                ],
            )
        assert len(db.list_alerts(client_mac="30:ae:a4:18:77:09")) == 2
    finally:
        db.close()


def test_sqlite_migration_adds_signal_history_json_backwards_compatibly(
    tmp_path: Path,
) -> None:
    db_path = tmp_path / "legacy.db"
    # Create an older wifi_clients table without signal_history_json
    conn = sqlite3.connect(str(db_path))
    try:
        conn.execute(
            """
            CREATE TABLE wifi_clients (
                mac TEXT PRIMARY KEY,
                iface TEXT NOT NULL DEFAULT '',
                ssid TEXT NOT NULL DEFAULT '',
                band TEXT NOT NULL DEFAULT '',
                signal_dbm INTEGER,
                rx_rate_mbps REAL,
                tx_rate_mbps REAL,
                updated_at TEXT NOT NULL
            )
            """
        )
        conn.commit()
    finally:
        conn.close()

    db = WatchdogDB(db_path)
    try:
        db.replace_wifi_clients(
            [
                {
                    "mac": "30:ae:a4:18:77:09",
                    "iface": "phy0-ap0",
                    "ssid": "HomeIoT",
                    "band": "2.4 GHz",
                    "signal_dbm": -79,
                }
            ]
        )
        clients = db.get_wifi_clients_for_rules()
        assert len(clients) == 1
        assert len(clients[0]["signal_history"]) == 1
        assert clients[0]["signal_history"][0]["signal_dbm"] == -79
    finally:
        db.close()


# ---------------------------------------------------------------------------
# 4. Per-Category / Per-Rule Notification Granularity & Settings API
# ---------------------------------------------------------------------------


def test_notify_level_precedence_and_webhook_filtering() -> None:
    # Default: all severities notify
    assert resolve_notify_level("weak_wifi_signal", {}) == "all"
    assert should_notify_webhook({"rule_id": "weak_wifi_signal", "severity": "normal"}, {}) is True
    assert should_notify_webhook({"rule_id": "router_high_memory", "severity": "worth_a_look"}, {}) is True
    assert should_notify_webhook({"rule_id": "wan_down", "severity": "suspicious"}, {}) is True

    # Backwards-compatible global notify_level="urgent" applies to all categories without overrides
    urgent_only = {"notify_level": "urgent", "notify_categories": {}, "notify_rules": {}}
    assert should_notify_webhook({"rule_id": "weak_wifi_signal", "severity": "normal"}, urgent_only) is False
    assert should_notify_webhook({"rule_id": "query_spike", "severity": "worth_a_look"}, urgent_only) is False
    assert should_notify_webhook({"rule_id": "wan_down", "severity": "suspicious"}, urgent_only) is True

    # Global notify_level="none" silences everything unless overridden
    none_cfg = {"notify_level": "none", "notify_categories": {}, "notify_rules": {}}
    assert should_notify_webhook({"rule_id": "wan_down", "severity": "suspicious"}, none_cfg) is False

    # Category override beats global; rule override beats category
    layered = {
        "notify_level": "all",
        "notify_categories": {"wifi": "none", "router": "urgent"},
        "notify_rules": {"wan_down": "all", "weak_wifi_signal": "urgent"},
    }
    assert resolve_notify_level("wifi_auth_failure_burst", layered) == "none"
    assert resolve_notify_level("weak_wifi_signal", layered) == "urgent"
    assert resolve_notify_level("router_high_memory", layered) == "urgent"
    assert resolve_notify_level("wan_down", layered) == "all"
    assert resolve_notify_level("new_device", layered) == "all"

    # Normal severity webhook formatting across all 4 formats
    normal_alert = {
        "id": 7,
        "severity": "normal",
        "rule_id": "weak_wifi_signal",
        "title": "Weak Wi-Fi signal on garage-plug (-78 dBm)",
        "summary": "Client stayed below -75 dBm.",
        "client_mac": "30:ae:a4:18:77:09",
        "client_ip": "192.168.1.62",
        "created_at": "2026-12-22T10:00:00+00:00",
    }
    req_ntfy = _build_webhook_request("https://ntfy.example.test/t", normal_alert, "ntfy")
    assert req_ntfy.get_header("Priority") == "low"
    assert req_ntfy.get_header("Tags") == "information_source"

    req_discord = _build_webhook_request("https://discord.example.test/h", normal_alert, "discord")
    assert json.loads(req_discord.data.decode("utf-8"))["embeds"][0]["color"] == 0x3498DB

    req_slack = _build_webhook_request("https://slack.example.test/h", normal_alert, "slack")
    assert "[NORMAL]" in json.loads(req_slack.data.decode("utf-8"))["text"]


def test_settings_api_health_thresholds_notify_granularity_and_webhook_dispatch(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    captured = _install_webhook_capture(monkeypatch)
    with _make_client(
        tmp_path,
        webhook_url="https://hooks.example.test/alerts",
        webhook_format="generic",
    ) as client:
        # 1. Defaults are backwards-compatible and include all new keys
        defaults = client.get("/api/settings").json()
        assert defaults["wan_down_consecutive_sweeps"] == 2
        assert defaults["router_high_temp_warn_c"] == 70.0
        assert defaults["router_high_temp_suspicious_c"] == 80.0
        assert defaults["router_min_free_mem_pct"] == 10.0
        assert defaults["router_health_sustained_samples"] == 2
        assert defaults["weak_wifi_signal_dbm"] == -75
        assert defaults["weak_wifi_sustained_samples"] == 3
        assert defaults["notify_level"] == "all"
        assert defaults["notify_categories"] == {}
        assert defaults["notify_rules"] == {}

        # 2. Validation rejects unknown categories, unknown rules, and bad levels
        assert (
            client.patch("/api/settings", json={"notify_level": "loud"}).status_code
            == 422
        )
        assert (
            client.patch(
                "/api/settings", json={"notify_categories": {"unknown_cat": "none"}}
            ).status_code
            == 422
        )
        assert (
            client.patch(
                "/api/settings", json={"notify_categories": {"wifi": "bad_level"}}
            ).status_code
            == 422
        )
        assert (
            client.patch(
                "/api/settings", json={"notify_rules": {"not_a_rule": "none"}}
            ).status_code
            == 422
        )

        # 3. Silence wifi category, keep router at all, lower sustained samples for test
        patched = client.patch(
            "/api/settings",
            json={
                "notify_level": "all",
                "notify_categories": {"wifi": "none", "dns": "inherit"},
                "notify_rules": {"router_high_memory": "all"},
                "weak_wifi_sustained_samples": 1,
                "router_health_sustained_samples": 1,
            },
        )
        assert patched.status_code == 200
        body = patched.json()
        # "inherit" is stripped cleanly
        assert body["notify_categories"] == {"wifi": "none"}
        assert body["notify_rules"] == {"router_high_memory": "all"}

        # 4. Ingest telemetry triggering BOTH weak_wifi_signal and router_high_memory:
        #    both appear in feed, ONLY router_high_memory fires a webhook!
        client.post(
            "/api/ingest/telemetry",
            json={
                "router_name": "OpenWrt",
                "mem_total_kb": 500000,
                "mem_available_kb": 25000,  # 5% free
                "wifi_clients": [
                    {
                        "mac": "30:ae:a4:18:77:09",
                        "iface": "phy0-ap0",
                        "ssid": "HomeIoT",
                        "band": "2.4 GHz",
                        "signal_dbm": -84,
                    }
                ],
            },
        )
        open_rules = {a["rule_id"] for a in client.get("/api/alerts?status=open").json()}
        assert "weak_wifi_signal" in open_rules
        assert "router_high_memory" in open_rules

        notified_rules = [
            json.loads(req.data.decode("utf-8"))["rule_id"] for req in captured
        ]
        assert notified_rules == ["router_high_memory"]
