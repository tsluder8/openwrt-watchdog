from __future__ import annotations

import json
import sqlite3
from datetime import timedelta
from pathlib import Path
from typing import Any

from fastapi.testclient import TestClient

from app.config import Settings
from app.db import WatchdogDB, utc_now
from app.ingest import _parse_eth_ports, _parse_net_dev, ingest_router_telemetry
from app.main import create_app, create_ingest_app


def _make_settings(tmp_path: Path, *, ingest_token: str = "") -> Settings:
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
        webhook_format="generic",
        ingest_token=ingest_token,
        admin_token="",
        enable_wan_probe=False,
        enable_release_check=False,
    )


def _net_dev_block(
    *,
    eth1_rx_bytes: int = 1_000_000,
    eth1_rx_errs: int = 0,
    eth1_rx_drops: int = 0,
    eth1_tx_bytes: int = 500_000,
    eth1_tx_errs: int = 0,
    eth1_tx_drops: int = 0,
    lan1_rx_bytes: int = 2_000_000,
    lan1_rx_errs: int = 0,
    lan1_rx_drops: int = 0,
    lan1_tx_bytes: int = 3_000_000,
    lan1_tx_errs: int = 0,
    lan1_tx_drops: int = 0,
) -> str:
    return (
        "Inter-|   Receive                                                |  Transmit\n"
        " face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed\n"
        "    lo:   12400     180    0    0    0     0          0         0    12400     180    0    0    0     0       0          0\n"
        f"  eth1: {eth1_rx_bytes} 1000 {eth1_rx_errs} {eth1_rx_drops} 0 0 0 0 {eth1_tx_bytes} 800 {eth1_tx_errs} {eth1_tx_drops} 0 0 0 0\n"
        f"  lan1: {lan1_rx_bytes} 2000 {lan1_rx_errs} {lan1_rx_drops} 0 0 0 0 {lan1_tx_bytes} 2500 {lan1_tx_errs} {lan1_tx_drops} 0 0 0 0\n"
    )


# ---------------------------------------------------------------------------
# 1. Unit tests for _parse_net_dev and _parse_eth_ports
# ---------------------------------------------------------------------------


def test_parse_net_dev_extracts_error_and_drop_counters() -> None:
    raw = _net_dev_block(
        eth1_rx_bytes=123456,
        eth1_rx_errs=7,
        eth1_rx_drops=19,
        eth1_tx_bytes=654321,
        eth1_tx_errs=3,
        eth1_tx_drops=11,
    )
    parsed = _parse_net_dev(raw)
    by_name = {i["name"]: i for i in parsed}
    assert "lo" not in by_name
    assert by_name["eth1"]["rx_bytes"] == 123456
    assert by_name["eth1"]["rx_errors"] == 7
    assert by_name["eth1"]["rx_drops"] == 19
    assert by_name["eth1"]["tx_bytes"] == 654321
    assert by_name["eth1"]["tx_errors"] == 3
    assert by_name["eth1"]["tx_drops"] == 11


def test_parse_eth_ports_handles_tab_delimited_and_unreadable_sysfs_values() -> None:
    raw = "\n".join(
        [
            "wan\tup\t2500\tfull\t1",
            "lan1\tup\t1000\tfull\t1",
            "lan2\tup\t100\thalf\t1",
            # Down port where sysfs speed returned EINVAL (empty) and duplex is unknown
            "lan3\tdown\t\tunknown\t0",
            # Negative SPEED_UNKNOWN (-1) and 16-bit/32-bit unsigned -1 sentinels
            "lan4\tdown\t-1\tunknown\t0",
            "eth0\tup\t65535\t\t1",
            "eth1\tup\t4294967295\tfull\t1",
            # Non-numeric / zero speed
            "eth2\tup\tInvalid argument\tfull\t1",
            "eth3\tdown\t0\tunknown\t0",
            # Loopback should be skipped
            "lo\tunknown\t\t\t1",
        ]
    )
    ports = _parse_eth_ports(raw)
    by_name = {p["name"]: p for p in ports}

    assert "lo" not in by_name
    assert by_name["wan"] == {
        "name": "wan",
        "operstate": "up",
        "speed_mbps": 2500,
        "duplex": "full",
        "carrier": True,
    }
    assert by_name["lan1"]["speed_mbps"] == 1000
    assert by_name["lan1"]["duplex"] == "full"
    assert by_name["lan1"]["carrier"] is True

    assert by_name["lan2"]["speed_mbps"] == 100
    assert by_name["lan2"]["duplex"] == "half"

    assert by_name["lan3"] == {
        "name": "lan3",
        "operstate": "down",
        "speed_mbps": None,
        "duplex": "unknown",
        "carrier": False,
    }
    assert by_name["lan4"]["speed_mbps"] is None
    assert by_name["eth0"]["speed_mbps"] is None
    assert by_name["eth0"]["carrier"] is True
    assert by_name["eth1"]["speed_mbps"] is None
    assert by_name["eth2"]["speed_mbps"] is None
    assert by_name["eth3"]["speed_mbps"] is None


def test_parse_eth_ports_supports_kv_space_and_structured_formats() -> None:
    raw = "\n".join(
        [
            "# comment line",
            "wan operstate=up speed=1000 duplex=full carrier=1",
            "lan1 up 100 full 1",
            "lan2 down - unknown 0",
        ]
    )
    ports = _parse_eth_ports(
        raw,
        structured=[
            {
                "name": "lan3",
                "operstate": "up",
                "speed_mbps": 10,
                "duplex": "half",
                "carrier": True,
            }
        ],
    )
    by_name = {p["name"]: p for p in ports}
    assert by_name["wan"]["speed_mbps"] == 1000
    assert by_name["lan1"]["speed_mbps"] == 100
    assert by_name["lan2"]["speed_mbps"] is None
    assert by_name["lan2"]["carrier"] is False
    assert by_name["lan3"]["speed_mbps"] == 10
    assert by_name["lan3"]["duplex"] == "half"


# ---------------------------------------------------------------------------
# 2. Interface error/drop deltas, rates, counter resets, and >10m gaps
# ---------------------------------------------------------------------------


def test_interface_error_drop_deltas_and_rates(tmp_path: Path) -> None:
    db = WatchdogDB(tmp_path / "watchdog.db")
    try:
        t0 = utc_now() - timedelta(seconds=120)
        t1 = utc_now()

        ingest_router_telemetry(
            db,
            {
                "router_name": "OpenWrt",
                "net_dev_raw": _net_dev_block(
                    eth1_rx_bytes=1_000_000,
                    eth1_rx_errs=10,
                    eth1_rx_drops=20,
                    eth1_tx_bytes=500_000,
                    eth1_tx_errs=2,
                    eth1_tx_drops=5,
                ),
            },
            timestamp=t0.isoformat(),
        )
        # First snapshot has no previous sample -> deltas/rates must be None
        status_first = db.get_router_status()
        eth1_first = {i["name"]: i for i in status_first["latest"]["interfaces"]}["eth1"]
        assert eth1_first["rx_errors"] == 10
        assert eth1_first["rx_drops"] == 20
        assert eth1_first["rx_errors_delta"] is None
        assert eth1_first["tx_errors_delta"] is None
        assert eth1_first["rx_drops_delta"] is None
        assert eth1_first["tx_drops_delta"] is None
        assert eth1_first["errors_per_min"] is None
        assert eth1_first["drops_per_min"] is None

        # Second snapshot 120s (2m) later with rising errors and drops
        ingest_router_telemetry(
            db,
            {
                "router_name": "OpenWrt",
                "net_dev_raw": _net_dev_block(
                    eth1_rx_bytes=1_240_000,
                    eth1_rx_errs=14,
                    eth1_rx_drops=30,
                    eth1_tx_bytes=620_000,
                    eth1_tx_errs=3,
                    eth1_tx_drops=7,
                ),
            },
            timestamp=t1.isoformat(),
        )
        status = db.get_router_status()
        eth1 = {i["name"]: i for i in status["latest"]["interfaces"]}["eth1"]
        assert eth1["rx_errors_delta"] == 4
        assert eth1["tx_errors_delta"] == 1
        assert eth1["rx_drops_delta"] == 10
        assert eth1["tx_drops_delta"] == 2
        # (4 + 1) errors over 120s = 2.5 / min; (10 + 2) drops over 120s = 6.0 / min
        assert eth1["errors_per_min"] == 2.5
        assert eth1["drops_per_min"] == 6.0
        assert eth1["rx_bps"] == 16000.0
        assert eth1["tx_bps"] == 8000.0
    finally:
        db.close()


def test_interface_counter_reset_produces_none_never_negative(tmp_path: Path) -> None:
    db = WatchdogDB(tmp_path / "watchdog.db")
    try:
        t0 = utc_now() - timedelta(seconds=120)
        t1 = utc_now()

        ingest_router_telemetry(
            db,
            {
                "router_name": "OpenWrt",
                "net_dev_raw": _net_dev_block(
                    eth1_rx_bytes=5_000_000,
                    eth1_rx_errs=50,
                    eth1_rx_drops=100,
                    eth1_tx_bytes=4_000_000,
                    eth1_tx_errs=10,
                    eth1_tx_drops=0,
                ),
            },
            timestamp=t0.isoformat(),
        )
        # Simulated router reboot: counters drop below previous snapshot
        ingest_router_telemetry(
            db,
            {
                "router_name": "OpenWrt",
                "net_dev_raw": _net_dev_block(
                    eth1_rx_bytes=120_000,
                    eth1_rx_errs=2,
                    eth1_rx_drops=5,
                    eth1_tx_bytes=80_000,
                    eth1_tx_errs=0,
                    eth1_tx_drops=0,
                ),
            },
            timestamp=t1.isoformat(),
        )
        status = db.get_router_status()
        eth1 = {i["name"]: i for i in status["latest"]["interfaces"]}["eth1"]
        assert eth1["rx_bps"] is None
        assert eth1["tx_bps"] is None
        assert eth1["rx_errors_delta"] is None
        assert eth1["tx_errors_delta"] is None
        assert eth1["rx_drops_delta"] is None
        # tx_drops went 0 -> 0 (non-negative), but rx_drops reset so drops_per_min is None
        assert eth1["tx_drops_delta"] == 0
        assert eth1["errors_per_min"] is None
        assert eth1["drops_per_min"] is None
    finally:
        db.close()


def test_interface_deltas_and_rates_omitted_across_over_10_min_gap(
    tmp_path: Path,
) -> None:
    db = WatchdogDB(tmp_path / "watchdog.db")
    try:
        t0 = utc_now() - timedelta(minutes=15)
        t1 = utc_now()

        ingest_router_telemetry(
            db,
            {
                "router_name": "OpenWrt",
                "net_dev_raw": _net_dev_block(
                    eth1_rx_bytes=1_000_000,
                    eth1_rx_errs=5,
                    eth1_rx_drops=10,
                ),
            },
            timestamp=t0.isoformat(),
        )
        ingest_router_telemetry(
            db,
            {
                "router_name": "OpenWrt",
                "net_dev_raw": _net_dev_block(
                    eth1_rx_bytes=5_000_000,
                    eth1_rx_errs=25,
                    eth1_rx_drops=60,
                ),
            },
            timestamp=t1.isoformat(),
        )
        status = db.get_router_status()
        eth1 = {i["name"]: i for i in status["latest"]["interfaces"]}["eth1"]
        assert eth1["rx_errors"] == 25
        assert eth1["rx_drops"] == 60
        assert eth1["rx_bps"] is None
        assert eth1["tx_bps"] is None
        assert eth1["rx_errors_delta"] is None
        assert eth1["tx_errors_delta"] is None
        assert eth1["rx_drops_delta"] is None
        assert eth1["tx_drops_delta"] is None
        assert eth1["errors_per_min"] is None
        assert eth1["drops_per_min"] is None
    finally:
        db.close()


# ---------------------------------------------------------------------------
# 3. Degraded Ethernet link detection (low speed, half-duplex, speed drop)
# ---------------------------------------------------------------------------


def test_eth_port_degraded_link_detection_and_speed_drop_history(
    tmp_path: Path,
) -> None:
    db = WatchdogDB(tmp_path / "watchdog.db")
    try:
        t0 = utc_now() - timedelta(minutes=4)
        t1 = utc_now() - timedelta(minutes=2)
        t2 = utc_now()

        # Baseline snapshot: wan @ 2500 Mbps, lan1 @ 1000 Mbps, lan2 @ 1000 Mbps, lan3 down (with stale speed), eth0 unknown speed
        ingest_router_telemetry(
            db,
            {
                "router_name": "OpenWrt",
                "eth_ports_raw": "\n".join(
                    [
                        "wan\tup\t2500\tfull\t1",
                        "lan1\tup\t1000\tfull\t1",
                        "lan2\tup\t1000\tfull\t1",
                        "lan3\tdown\t1000\tunknown\t0",
                        "eth0\tup\t\t\t1",
                    ]
                ),
            },
            timestamp=t0.isoformat(),
        )

        # Second snapshot: everything healthy
        status_0 = db.get_router_status()
        ports_0 = {p["name"]: p for p in status_0["eth_ports"]}
        assert ports_0["wan"]["degraded"] is False
        assert ports_0["lan1"]["degraded"] is False
        assert ports_0["lan3"]["link_up"] is False
        assert ports_0["lan3"]["degraded"] is False
        assert ports_0["eth0"]["link_up"] is True
        assert ports_0["eth0"]["degraded"] is False

        # Third snapshot:
        # - wan dropped from 2500 -> 1000 Mbps (speed_drop)
        # - lan1 dropped from 1000 -> 100 Mbps full (speed_drop + low_speed)
        # - lan2 running at 1000 Mbps half-duplex (half_duplex)
        # - lan3 comes up at 1000 Mbps full (should NOT inherit down-state speed as drop)
        # - lan4 new port at 10 Mbps full (low_speed)
        # - lan5 down port (not degraded)
        ingest_router_telemetry(
            db,
            {
                "router_name": "OpenWrt",
                "eth_ports_raw": "\n".join(
                    [
                        "wan\tup\t1000\tfull\t1",
                        "lan1\tup\t100\tfull\t1",
                        "lan2\tup\t1000\thalf\t1",
                        "lan3\tup\t1000\tfull\t1",
                        "lan4\tup\t10\tfull\t1",
                        "lan5\tdown\t-1\tunknown\t0",
                        "eth0\tup\t-1\t\t1",
                    ]
                ),
            },
            timestamp=t1.isoformat(),
        )
        # Verify latest equals top-level eth_ports
        status_1 = db.get_router_status()
        assert status_1["eth_ports"] == status_1["latest"]["eth_ports"]
        ports = {p["name"]: p for p in status_1["eth_ports"]}

        assert ports["wan"]["degraded"] is True
        assert ports["wan"]["previous_max_speed_mbps"] == 2500
        assert ports["wan"]["degraded_reasons"] == ["speed_drop"]
        assert "2500 Mbps to 1000 Mbps" in ports["wan"]["degraded_reason"]

        assert ports["lan1"]["degraded"] is True
        assert ports["lan1"]["previous_max_speed_mbps"] == 1000
        assert "speed_drop" in ports["lan1"]["degraded_reasons"]
        assert "low_speed" in ports["lan1"]["degraded_reasons"]

        assert ports["lan2"]["degraded"] is True
        assert ports["lan2"]["degraded_reasons"] == ["half_duplex"]

        assert ports["lan3"]["degraded"] is False
        assert ports["lan3"]["previous_max_speed_mbps"] is None

        assert ports["lan4"]["degraded"] is True
        assert ports["lan4"]["degraded_reasons"] == ["low_speed"]
        assert "10 Mbps" in ports["lan4"]["degraded_reason"]

        assert ports["lan5"]["link_up"] is False
        assert ports["lan5"]["degraded"] is False

        assert ports["eth0"]["link_up"] is True
        assert ports["eth0"]["speed_mbps"] is None
        assert ports["eth0"]["degraded"] is False

        # Snapshot t2: lan1 recovers back to 1000 Mbps full -> no longer degraded
        ingest_router_telemetry(
            db,
            {
                "router_name": "OpenWrt",
                "eth_ports_raw": "lan1\tup\t1000\tfull\t1\n",
            },
            timestamp=t2.isoformat(),
        )
        status_2 = db.get_router_status()
        lan1_recovered = status_2["eth_ports"][0]
        assert lan1_recovered["name"] == "lan1"
        assert lan1_recovered["degraded"] is False
        assert lan1_recovered["degraded_reasons"] == []
    finally:
        db.close()


# ---------------------------------------------------------------------------
# 4. Backwards-compatible migration on legacy router_snapshots table
# ---------------------------------------------------------------------------


def test_backwards_compatible_eth_ports_json_migration(tmp_path: Path) -> None:
    db_path = tmp_path / "legacy_watchdog.db"
    conn = sqlite3.connect(str(db_path))
    conn.execute(
        """
        CREATE TABLE router_snapshots (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT NOT NULL,
            router_name TEXT NOT NULL DEFAULT '',
            openwrt_version TEXT NOT NULL DEFAULT '',
            uptime_seconds INTEGER,
            load_1m REAL,
            load_5m REAL,
            load_15m REAL,
            mem_total_kb INTEGER,
            mem_available_kb INTEGER,
            temp_c REAL,
            wan_up INTEGER,
            wan_ip TEXT NOT NULL DEFAULT '',
            wan_gateway TEXT NOT NULL DEFAULT '',
            wan_proto TEXT NOT NULL DEFAULT '',
            wan_device TEXT NOT NULL DEFAULT '',
            wan_uptime_seconds INTEGER,
            interfaces_json TEXT NOT NULL DEFAULT '[]'
        )
        """
    )
    ts = utc_now().isoformat()
    conn.execute(
        """
        INSERT INTO router_snapshots (timestamp, router_name, interfaces_json)
        VALUES (?, 'LegacyRouter', ?)
        """,
        (ts, json.dumps([{"name": "eth0", "rx_bytes": 100, "tx_bytes": 200}])),
    )
    conn.commit()
    conn.close()

    # Opening with WatchdogDB should safely add eth_ports_json via ALTER TABLE
    db = WatchdogDB(db_path)
    try:
        cols = {
            r["name"]
            for r in db._conn.execute("PRAGMA table_info(router_snapshots)").fetchall()
        }
        assert "eth_ports_json" in cols

        status = db.get_router_status()
        assert status["has_telemetry"] is True
        assert status["eth_ports"] == []
        assert status["latest"]["eth_ports"] == []
        assert status["latest"]["interfaces"][0]["rx_errors"] == 0
        assert status["latest"]["interfaces"][0]["rx_drops"] == 0
        assert status["latest"]["interfaces"][0]["errors_per_min"] is None
    finally:
        db.close()


# ---------------------------------------------------------------------------
# 5. End-to-end HTTP integration (/api/ingest/telemetry -> /api/router/status)
# ---------------------------------------------------------------------------


def test_http_telemetry_ingest_and_router_status_integration(tmp_path: Path) -> None:
    token = "test-ingest-token-1234"
    cfg = _make_settings(tmp_path, ingest_token=token)
    app = create_app(cfg)
    client = TestClient(app)
    headers = {"Authorization": f"Bearer {token}"}

    t0 = utc_now() - timedelta(seconds=120)
    t1 = utc_now()

    r1 = client.post(
        "/api/ingest/telemetry",
        headers=headers,
        json={
            "timestamp": t0.isoformat(),
            "router_name": "OpenWrt-Test",
            "net_dev_raw": _net_dev_block(
                eth1_rx_bytes=10_000_000,
                eth1_rx_errs=1,
                eth1_rx_drops=2,
                eth1_tx_bytes=5_000_000,
                eth1_tx_errs=0,
                eth1_tx_drops=1,
            ),
            "eth_ports_raw": "wan\tup\t1000\tfull\t1\nlan1\tup\t1000\tfull\t1\n",
        },
    )
    assert r1.status_code == 200
    assert r1.json()["eth_ports"] == 2

    # Also verify dedicated LAN ingest app accepts eth_ports_raw identically
    ingest_app = create_ingest_app(app.state.db, cfg)
    ingest_client = TestClient(ingest_app)
    r2 = ingest_client.post(
        "/api/ingest/telemetry",
        headers=headers,
        json={
            "timestamp": t1.isoformat(),
            "router_name": "OpenWrt-Test",
            "net_dev_raw": _net_dev_block(
                eth1_rx_bytes=10_600_000,
                eth1_rx_errs=7,
                eth1_rx_drops=14,
                eth1_tx_bytes=5_300_000,
                eth1_tx_errs=2,
                eth1_tx_drops=3,
            ),
            "eth_ports_raw": "wan\tup\t1000\tfull\t1\nlan1\tup\t100\thalf\t1\nlan2\tdown\t\tunknown\t0\n",
        },
    )
    assert r2.status_code == 200
    assert r2.json()["eth_ports"] == 3

    status_resp = client.get("/api/router/status")
    assert status_resp.status_code == 200
    body: dict[str, Any] = status_resp.json()

    # Check interface error/drop deltas & rates
    eth1 = {i["name"]: i for i in body["latest"]["interfaces"]}["eth1"]
    assert eth1["rx_errors_delta"] == 6
    assert eth1["tx_errors_delta"] == 2
    assert eth1["rx_drops_delta"] == 12
    assert eth1["tx_drops_delta"] == 2
    assert eth1["errors_per_min"] == 4.0
    assert eth1["drops_per_min"] == 7.0

    # Check Ethernet port degraded-link detection
    ports = {p["name"]: p for p in body["eth_ports"]}
    assert ports["wan"]["degraded"] is False
    assert ports["lan1"]["degraded"] is True
    assert ports["lan1"]["previous_max_speed_mbps"] == 1000
    assert set(ports["lan1"]["degraded_reasons"]) == {
        "speed_drop",
        "low_speed",
        "half_duplex",
    }
    assert ports["lan2"]["link_up"] is False
    assert ports["lan2"]["speed_mbps"] is None
    assert ports["lan2"]["degraded"] is False
