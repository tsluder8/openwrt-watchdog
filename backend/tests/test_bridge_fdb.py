from __future__ import annotations

import os
import sqlite3
import stat
import subprocess
from datetime import timedelta
from pathlib import Path
from typing import Any

from fastapi.testclient import TestClient

from app.config import Settings
from app.db import WatchdogDB, utc_now
from app.ingest import _parse_bridge_fdb, ingest_dhcp_leases, ingest_router_telemetry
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


# ---------------------------------------------------------------------------
# 1. Unit tests for _parse_bridge_fdb (`bridge fdb show`, `brctl`, structured)
# ---------------------------------------------------------------------------


def test_parse_bridge_fdb_show_and_filters() -> None:
    raw = "\n".join(
        [
            # Valid learned wired entries
            "aa:bb:cc:dd:ee:01 dev lan1 vlan 1 master br-lan",
            "AA:BB:CC:DD:EE:02 dev lan2 master br-lan",
            "aa:bb:cc:dd:ee:03 dev lan2 vlan 1 extern_learn master br-lan",
            "aa:bb:cc:dd:ee:04 dev eth0.1 master br-lan offload",
            # Permanent / self / local entries must be ignored
            "aa:bb:cc:dd:ee:10 dev lan1 vlan 1 master br-lan permanent",
            "aa:bb:cc:dd:ee:11 dev lan1 self permanent",
            "aa:bb:cc:dd:ee:12 dev lan1 self",
            "aa:bb:cc:dd:ee:13 dev lan1 local",
            # Multicast, broadcast, and all-zero MACs must be ignored
            "00:00:00:00:00:00 dev lan1 master br-lan",
            "ff:ff:ff:ff:ff:ff dev lan1 master br-lan",
            "01:00:5e:00:00:fb dev lan1 master br-lan",
            "33:33:00:00:00:01 dev lan2 master br-lan",
            "01:80:c2:00:00:00 dev lan2 master br-lan",
            "03:11:22:33:44:55 dev lan1 master br-lan",
            # Bridge interface itself and loopback must be ignored
            "aa:bb:cc:dd:ee:14 dev br-lan master br-lan",
            "aa:bb:cc:dd:ee:15 dev lo master br-lan",
            # Wireless AP bridge ports must be ignored
            "aa:bb:cc:dd:ee:20 dev phy0-ap0 master br-lan",
            "aa:bb:cc:dd:ee:21 dev phy1-ap1 vlan 1 master br-lan",
            "aa:bb:cc:dd:ee:22 dev wlan0 master br-lan",
            "aa:bb:cc:dd:ee:23 dev ath0 master br-lan",
            "aa:bb:cc:dd:ee:24 dev ra0 master br-lan",
            "aa:bb:cc:dd:ee:25 dev rax0 master br-lan",
            "aa:bb:cc:dd:ee:26 dev wl0.1 master br-lan",
            "aa:bb:cc:dd:ee:27 dev custom-ap-iface master br-lan",
        ]
    )

    parsed = _parse_bridge_fdb(raw, wifi_ifaces={"custom-ap-iface"})
    assert parsed == {
        "aa:bb:cc:dd:ee:01": "lan1",
        "aa:bb:cc:dd:ee:02": "lan2",
        "aa:bb:cc:dd:ee:03": "lan2",
        "aa:bb:cc:dd:ee:04": "eth0.1",
    }


def test_parse_brctl_showmacs_with_and_without_portmap() -> None:
    raw_with_map = "\n".join(
        [
            "PORTMAP\t0x1\tlan1",
            "PORTMAP\t0x2\tlan2",
            "PORTMAP\t0x3\tphy1-ap0",
            "port no\tmac addr\t\tis local?\tageing timer",
            "  1\taa:bb:cc:dd:ee:01\tno\t\t   1.25",
            "  1\taa:bb:cc:dd:ee:99\tyes\t\t   0.00",
            "  2\tAA:BB:CC:DD:EE:02\tno\t\t  15.40",
            # Same MAC seen fresher on lan1 than stale entry on lan2 -> prefer lower ageing
            "  1\taa:bb:cc:dd:ee:02\tno\t\t   0.50",
            "  2\taa:bb:cc:dd:ee:03\tno\t\t   4.10",
            # Wireless port mapped via PORTMAP must be ignored
            "  3\taa:bb:cc:dd:ee:04\tno\t\t   0.10",
            # Multicast MAC must be ignored
            "  2\t01:00:5e:00:00:01\tno\t\t   0.20",
        ]
    )
    parsed = _parse_bridge_fdb(raw_with_map)
    assert parsed == {
        "aa:bb:cc:dd:ee:01": "lan1",
        "aa:bb:cc:dd:ee:02": "lan1",
        "aa:bb:cc:dd:ee:03": "lan2",
    }

    # Without PORTMAP, numeric port numbers fall back cleanly to `port<N>`
    raw_no_map = "\n".join(
        [
            "port no mac addr                is local?       ageing timer",
            "  2     aa:bb:cc:dd:ee:05       no                 2.00",
            "  2     aa:bb:cc:dd:ee:06       yes                0.00",
        ]
    )
    assert _parse_bridge_fdb(raw_no_map) == {"aa:bb:cc:dd:ee:05": "port2"}


def test_parse_structured_bridge_fdb_and_filters() -> None:
    entries = [
        {"mac": "AA:BB:CC:DD:EE:01", "port": "lan1"},
        {"mac": "aa:bb:cc:dd:ee:02", "dev": "lan2", "master": "br-lan"},
        {"mac": "aa:bb:cc:dd:ee:03", "wired_port": "lan3", "is_local": True},
        {"mac": "aa:bb:cc:dd:ee:04", "port": "lan3", "flags": ["permanent"]},
        {"mac": "aa:bb:cc:dd:ee:05", "port": "lan3", "flags": "self"},
        {"mac": "aa:bb:cc:dd:ee:06", "iface": "phy0-ap0"},
        {"mac": "aa:bb:cc:dd:ee:07", "iface": "mywifi0"},
        {"mac": "ff:ff:ff:ff:ff:ff", "port": "lan1"},
        {"mac": "01:00:5e:00:00:02", "port": "lan1"},
    ]
    parsed = _parse_bridge_fdb(None, entries, wifi_ifaces={"mywifi0"})
    assert parsed == {
        "aa:bb:cc:dd:ee:01": "lan1",
        "aa:bb:cc:dd:ee:02": "lan2",
    }


# ---------------------------------------------------------------------------
# 2. Wi-Fi precedence and wired <-> Wi-Fi roaming transitions
# ---------------------------------------------------------------------------


def test_wifi_association_takes_precedence_and_handles_transitions(
    tmp_path: Path,
) -> None:
    db = WatchdogDB(tmp_path / "watchdog.db")
    try:
        t0 = utc_now() - timedelta(minutes=6)
        t1 = utc_now() - timedelta(minutes=4)
        t2 = utc_now() - timedelta(minutes=2)
        t3 = utc_now()

        ingest_dhcp_leases(
            db,
            "\n".join(
                [
                    "1899999999 aa:bb:cc:dd:ee:01 192.168.1.10 laptop *",
                    "1899999999 aa:bb:cc:dd:ee:02 192.168.1.11 desktop *",
                ]
            ),
            seen_at=t0.isoformat(),
        )

        # Step 1: laptop is on Wi-Fi (also shows up on a stale FDB port lan1),
        # desktop is wired on lan2.
        ingest_router_telemetry(
            db,
            {
                "router_name": "OpenWrt",
                "wifi_clients": [
                    {
                        "mac": "aa:bb:cc:dd:ee:01",
                        "iface": "custom-wlan-5g",
                        "ssid": "HomeNet-5G",
                        "band": "5 GHz",
                        "signal_dbm": -52,
                    }
                ],
                "bridge_fdb_raw": "\n".join(
                    [
                        "aa:bb:cc:dd:ee:01 dev lan1 master br-lan",
                        "aa:bb:cc:dd:ee:01 dev custom-wlan-5g master br-lan",
                        "aa:bb:cc:dd:ee:02 dev lan2 master br-lan",
                    ]
                ),
            },
            timestamp=t1.isoformat(),
        )
        by_mac = {d["mac"]: d for d in db.list_devices()}
        assert by_mac["aa:bb:cc:dd:ee:01"]["wifi_iface"] == "custom-wlan-5g"
        assert by_mac["aa:bb:cc:dd:ee:01"]["wired_port"] == ""
        assert by_mac["aa:bb:cc:dd:ee:01"]["wired_port_device_count"] == 0
        assert by_mac["aa:bb:cc:dd:ee:01"]["wired_port_is_switch"] is False

        assert by_mac["aa:bb:cc:dd:ee:02"]["wired_port"] == "lan2"
        assert by_mac["aa:bb:cc:dd:ee:02"]["wired_port_device_count"] == 1
        assert by_mac["aa:bb:cc:dd:ee:02"]["wired_port_is_switch"] is False

        # Step 2: laptop docks onto wired lan1 (no longer on Wi-Fi), desktop moves to Wi-Fi
        ingest_router_telemetry(
            db,
            {
                "router_name": "OpenWrt",
                "wifi_clients": [
                    {
                        "mac": "aa:bb:cc:dd:ee:02",
                        "iface": "phy1-ap0",
                        "ssid": "HomeNet-5G",
                        "band": "5 GHz",
                        "signal_dbm": -58,
                    }
                ],
                "bridge_fdb_raw": "\n".join(
                    [
                        "aa:bb:cc:dd:ee:01 dev lan1 master br-lan",
                        "aa:bb:cc:dd:ee:02 dev lan2 master br-lan",
                    ]
                ),
            },
            timestamp=t2.isoformat(),
        )
        by_mac = {d["mac"]: d for d in db.list_devices()}
        assert by_mac["aa:bb:cc:dd:ee:01"]["wifi_iface"] == ""
        assert by_mac["aa:bb:cc:dd:ee:01"]["wired_port"] == "lan1"
        assert by_mac["aa:bb:cc:dd:ee:01"]["wired_port_device_count"] == 1
        assert by_mac["aa:bb:cc:dd:ee:01"]["wired_port_is_switch"] is False

        assert by_mac["aa:bb:cc:dd:ee:02"]["wifi_iface"] == "phy1-ap0"
        assert by_mac["aa:bb:cc:dd:ee:02"]["wired_port"] == ""
        assert by_mac["aa:bb:cc:dd:ee:02"]["wired_port_device_count"] == 0

        # Step 3: laptop associates via Wi-Fi in a telemetry push WITHOUT bridge_fdb_raw ->
        # wired_port must still be cleared immediately.
        ingest_router_telemetry(
            db,
            {
                "router_name": "OpenWrt",
                "wifi_clients": [
                    {
                        "mac": "aa:bb:cc:dd:ee:01",
                        "iface": "phy1-ap0",
                        "ssid": "HomeNet-5G",
                        "band": "5 GHz",
                        "signal_dbm": -50,
                    },
                    {
                        "mac": "aa:bb:cc:dd:ee:02",
                        "iface": "phy1-ap0",
                        "ssid": "HomeNet-5G",
                        "band": "5 GHz",
                        "signal_dbm": -58,
                    },
                ],
            },
            timestamp=t3.isoformat(),
        )
        detail = db.get_device_detail("aa:bb:cc:dd:ee:01")
        assert detail is not None
        assert detail["device"]["wifi_iface"] == "phy1-ap0"
        assert detail["device"]["wired_port"] == ""
        assert detail["device"]["wired_port_device_count"] == 0
        assert detail["device"]["wired_port_is_switch"] is False
    finally:
        db.close()


# ---------------------------------------------------------------------------
# 3. Unmanaged-switch detection (1 vs multiple MACs on a physical wired port)
# ---------------------------------------------------------------------------


def test_unmanaged_switch_detection_and_category_filtering(tmp_path: Path) -> None:
    db = WatchdogDB(tmp_path / "watchdog.db")
    try:
        ts = utc_now().isoformat()
        ingest_dhcp_leases(
            db,
            "\n".join(
                [
                    "1899999999 aa:bb:cc:dd:ee:01 192.168.1.20 workstation *",
                    "1899999999 aa:bb:cc:dd:ee:02 192.168.1.21 nas-box *",
                    "1899999999 aa:bb:cc:dd:ee:03 192.168.1.22 smart-tv *",
                    "1899999999 aa:bb:cc:dd:ee:04 192.168.1.23 printer *",
                ]
            ),
            seen_at=ts,
        )
        db.update_device("aa:bb:cc:dd:ee:01", category="personal")
        db.update_device("aa:bb:cc:dd:ee:02", category="infra")
        db.update_device("aa:bb:cc:dd:ee:03", category="iot")
        db.update_device("aa:bb:cc:dd:ee:04", category="iot")

        # lan1 has 1 direct device; lan2 has 3 devices behind an unmanaged switch
        res = ingest_router_telemetry(
            db,
            {
                "router_name": "OpenWrt",
                "eth_ports_raw": "lan1\tup\t1000\tfull\t1\nlan2\tup\t1000\tfull\t1\nlan3\tdown\t\tunknown\t0\n",
                "bridge_fdb_raw": "\n".join(
                    [
                        "aa:bb:cc:dd:ee:01 dev lan1 vlan 1 master br-lan",
                        "aa:bb:cc:dd:ee:02 dev lan2 vlan 1 master br-lan",
                        "aa:bb:cc:dd:ee:03 dev lan2 vlan 1 master br-lan",
                        "aa:bb:cc:dd:ee:04 dev lan2 vlan 1 master br-lan",
                    ]
                ),
            },
            timestamp=ts,
        )
        assert res["wired_ports_mapped"] == 4

        all_devs = {d["mac"]: d for d in db.list_devices()}
        assert all_devs["aa:bb:cc:dd:ee:01"]["wired_port"] == "lan1"
        assert all_devs["aa:bb:cc:dd:ee:01"]["wired_port_device_count"] == 1
        assert all_devs["aa:bb:cc:dd:ee:01"]["wired_port_is_switch"] is False

        for mac in ("aa:bb:cc:dd:ee:02", "aa:bb:cc:dd:ee:03", "aa:bb:cc:dd:ee:04"):
            assert all_devs[mac]["wired_port"] == "lan2"
            assert all_devs[mac]["wired_port_device_count"] == 3
            assert all_devs[mac]["wired_port_is_switch"] is True

        # Filtering by category='iot' (only 2 of the 3 devices on lan2) must still
        # report total count=3 across all known devices on lan2!
        iot_devs = {d["mac"]: d for d in db.list_devices(category="iot")}
        assert len(iot_devs) == 2
        assert iot_devs["aa:bb:cc:dd:ee:03"]["wired_port_device_count"] == 3
        assert iot_devs["aa:bb:cc:dd:ee:03"]["wired_port_is_switch"] is True

        # Router status exposes wired_ports summary and enriches eth_ports
        status = db.get_router_status()
        assert status["wired_ports"] == [
            {"port": "lan1", "device_count": 1, "is_switch": False},
            {"port": "lan2", "device_count": 3, "is_switch": True},
        ]
        eth_by_name = {p["name"]: p for p in status["eth_ports"]}
        assert eth_by_name["lan1"]["wired_device_count"] == 1
        assert eth_by_name["lan1"]["is_switch"] is False
        assert eth_by_name["lan2"]["wired_device_count"] == 3
        assert eth_by_name["lan2"]["is_switch"] is True
        assert eth_by_name["lan3"]["wired_device_count"] == 0
        assert eth_by_name["lan3"]["is_switch"] is False

        # Removing two devices from lan2 leaves 1 device -> no longer flagged as switch
        ingest_router_telemetry(
            db,
            {
                "router_name": "OpenWrt",
                "bridge_fdb_raw": "\n".join(
                    [
                        "aa:bb:cc:dd:ee:01 dev lan1 vlan 1 master br-lan",
                        "aa:bb:cc:dd:ee:02 dev lan2 vlan 1 master br-lan",
                    ]
                ),
            },
            timestamp=utc_now().isoformat(),
        )
        updated = {d["mac"]: d for d in db.list_devices()}
        assert updated["aa:bb:cc:dd:ee:02"]["wired_port"] == "lan2"
        assert updated["aa:bb:cc:dd:ee:02"]["wired_port_device_count"] == 1
        assert updated["aa:bb:cc:dd:ee:02"]["wired_port_is_switch"] is False
        assert updated["aa:bb:cc:dd:ee:03"]["wired_port"] == ""
        assert updated["aa:bb:cc:dd:ee:03"]["wired_port_device_count"] == 0
    finally:
        db.close()


# ---------------------------------------------------------------------------
# 4. Backwards-compatible `devices.wired_port` schema migration
# ---------------------------------------------------------------------------


def test_backwards_compatible_wired_port_migration(tmp_path: Path) -> None:
    db_path = tmp_path / "legacy_devices.db"
    conn = sqlite3.connect(str(db_path))
    conn.execute(
        """
        CREATE TABLE devices (
            mac TEXT PRIMARY KEY,
            ip TEXT NOT NULL DEFAULT '',
            hostname TEXT NOT NULL DEFAULT '',
            custom_name TEXT NOT NULL DEFAULT '',
            vendor TEXT NOT NULL DEFAULT 'Unknown',
            category TEXT NOT NULL DEFAULT 'guest',
            notes TEXT NOT NULL DEFAULT '',
            can_sleep INTEGER NOT NULL DEFAULT 0,
            first_seen TEXT NOT NULL,
            last_seen TEXT NOT NULL,
            trusted INTEGER NOT NULL DEFAULT 0,
            lease_expires_at TEXT NOT NULL DEFAULT '',
            ipv6 TEXT NOT NULL DEFAULT '',
            wifi_iface TEXT NOT NULL DEFAULT '',
            wifi_ssid TEXT NOT NULL DEFAULT '',
            wifi_signal INTEGER,
            last_neighbor_at TEXT NOT NULL DEFAULT '',
            discovery_source TEXT NOT NULL DEFAULT 'dhcp'
        )
        """
    )
    ts = utc_now().isoformat()
    conn.execute(
        """
        INSERT INTO devices (mac, ip, hostname, first_seen, last_seen)
        VALUES ('aa:bb:cc:dd:ee:01', '192.168.1.50', 'legacy-host', ?, ?)
        """,
        (ts, ts),
    )
    conn.commit()
    conn.close()

    db = WatchdogDB(db_path)
    try:
        cols = {
            r["name"]
            for r in db._conn.execute("PRAGMA table_info(devices)").fetchall()
        }
        assert "wired_port" in cols

        devs = db.list_devices()
        assert len(devs) == 1
        assert devs[0]["wired_port"] == ""
        assert devs[0]["wired_port_device_count"] == 0
        assert devs[0]["wired_port_is_switch"] is False

        # Subsequent FDB ingest populates the migrated column seamlessly
        ingest_router_telemetry(
            db,
            {
                "router_name": "OpenWrt",
                "bridge_fdb_raw": "aa:bb:cc:dd:ee:01 dev lan3 master br-lan\n",
            },
            timestamp=ts,
        )
        detail = db.get_device_detail("aa:bb:cc:dd:ee:01")
        assert detail is not None
        assert detail["device"]["wired_port"] == "lan3"
        assert detail["device"]["wired_port_device_count"] == 1
        assert detail["device"]["wired_port_is_switch"] is False
    finally:
        db.close()


# ---------------------------------------------------------------------------
# 5. End-to-end HTTP integration: telemetry -> /api/devices & /api/devices/{mac}
# ---------------------------------------------------------------------------


def test_http_telemetry_bridge_fdb_to_devices_api(tmp_path: Path) -> None:
    token = "test-fdb-ingest-token-5678"
    cfg = _make_settings(tmp_path, ingest_token=token)
    app = create_app(cfg)
    client = TestClient(app)
    ingest_app = create_ingest_app(app.state.db, cfg)
    ingest_client = TestClient(ingest_app)
    headers = {"Authorization": f"Bearer {token}"}

    # Seed devices via /api/ingest/leases
    leases_resp = client.post(
        "/api/ingest/leases",
        headers=headers,
        json={
            "content": "\n".join(
                [
                    "1899999999 aa:bb:cc:dd:ee:01 192.168.1.30 office-pc *",
                    "1899999999 aa:bb:cc:dd:ee:02 192.168.1.31 media-box *",
                    "1899999999 aa:bb:cc:dd:ee:03 192.168.1.32 game-console *",
                    "1899999999 aa:bb:cc:dd:ee:04 192.168.1.33 phone-wifi *",
                ]
            )
        },
    )
    assert leases_resp.status_code == 200

    # Push passive telemetry with bridge_fdb_raw via dedicated LAN ingest app
    tele_resp = ingest_client.post(
        "/api/ingest/telemetry",
        headers=headers,
        json={
            "router_name": "OpenWrt-Test",
            "eth_ports_raw": "lan1\tup\t1000\tfull\t1\nlan2\tup\t1000\tfull\t1\n",
            "wifi_raw": (
                "===IFACE:phy1-ap0===\n"
                '{"freq":5180,"clients":{"aa:bb:cc:dd:ee:04":{"signal":-54}}}\n'
                'ESSID: "HomeNet-5G"\n'
            ),
            "bridge_fdb_raw": "\n".join(
                [
                    "aa:bb:cc:dd:ee:01 dev lan1 vlan 1 master br-lan",
                    "aa:bb:cc:dd:ee:02 dev lan2 vlan 1 master br-lan",
                    "aa:bb:cc:dd:ee:03 dev lan2 vlan 1 master br-lan",
                    "aa:bb:cc:dd:ee:04 dev phy1-ap0 master br-lan",
                    "54:e1:ad:00:00:01 dev lan1 vlan 1 master br-lan permanent",
                    "33:33:00:00:00:01 dev lan1 self permanent",
                ]
            ),
        },
    )
    assert tele_resp.status_code == 200
    assert tele_resp.json()["wired_ports_mapped"] == 3

    # Verify GET /api/devices
    devs_resp = client.get("/api/devices")
    assert devs_resp.status_code == 200
    devs_by_mac: dict[str, Any] = {d["mac"]: d for d in devs_resp.json()}

    assert devs_by_mac["aa:bb:cc:dd:ee:01"]["wired_port"] == "lan1"
    assert devs_by_mac["aa:bb:cc:dd:ee:01"]["wired_port_device_count"] == 1
    assert devs_by_mac["aa:bb:cc:dd:ee:01"]["wired_port_is_switch"] is False

    assert devs_by_mac["aa:bb:cc:dd:ee:02"]["wired_port"] == "lan2"
    assert devs_by_mac["aa:bb:cc:dd:ee:02"]["wired_port_device_count"] == 2
    assert devs_by_mac["aa:bb:cc:dd:ee:02"]["wired_port_is_switch"] is True

    assert devs_by_mac["aa:bb:cc:dd:ee:03"]["wired_port"] == "lan2"
    assert devs_by_mac["aa:bb:cc:dd:ee:03"]["wired_port_device_count"] == 2
    assert devs_by_mac["aa:bb:cc:dd:ee:03"]["wired_port_is_switch"] is True

    assert devs_by_mac["aa:bb:cc:dd:ee:04"]["wifi_ssid"] == "HomeNet-5G"
    assert devs_by_mac["aa:bb:cc:dd:ee:04"]["wired_port"] == ""
    assert devs_by_mac["aa:bb:cc:dd:ee:04"]["wired_port_device_count"] == 0
    assert devs_by_mac["aa:bb:cc:dd:ee:04"]["wired_port_is_switch"] is False

    # Verify GET /api/devices/{mac}
    detail_resp = client.get("/api/devices/aa:bb:cc:dd:ee:02")
    assert detail_resp.status_code == 200
    detail_dev = detail_resp.json()["device"]
    assert detail_dev["wired_port"] == "lan2"
    assert detail_dev["wired_port_device_count"] == 2
    assert detail_dev["wired_port_is_switch"] is True

    # Verify Explain prompt mentions wired port + switch count
    explain_resp = client.get("/api/devices/aa:bb:cc:dd:ee:02/explain")
    assert explain_resp.status_code == 200
    assert "lan2" in explain_resp.json()["markdown"]
    assert "unmanaged switch" in explain_resp.json()["markdown"]

    # Verify GET /api/router/status
    router_resp = client.get("/api/router/status")
    assert router_resp.status_code == 200
    router_body = router_resp.json()
    assert router_body["wired_ports"] == [
        {"port": "lan1", "device_count": 1, "is_switch": False},
        {"port": "lan2", "device_count": 2, "is_switch": True},
    ]


# ---------------------------------------------------------------------------
# 6. Shipper script POSIX syntax & `collect_bridge_fdb` smoke check
# ---------------------------------------------------------------------------


def test_shipper_collect_bridge_fdb_filters_permanent_and_handles_missing_tools(
    tmp_path: Path,
) -> None:
    repo_root = Path(__file__).resolve().parents[2]
    shipper = repo_root / "scripts" / "openwrt-shipper.sh"

    # Syntax check with POSIX sh
    chk = subprocess.run(["sh", "-n", str(shipper)], capture_output=True, text=True)
    assert chk.returncode == 0, chk.stderr

    # Extract function definitions up to the case dispatch so we can unit-test collect_bridge_fdb
    script_text = shipper.read_text(encoding="utf-8")
    func_only = script_text.split('case "${1:-}" in', 1)[0]
    harness = tmp_path / "harness.sh"
    harness.write_text(func_only + "\ncollect_bridge_fdb\n", encoding="utf-8")

    # Mock `bridge` binary
    bin_dir = tmp_path / "mockbin"
    bin_dir.mkdir()
    mock_bridge = bin_dir / "bridge"
    mock_bridge.write_text(
        "#!/bin/sh\n"
        "cat <<'EOF'\n"
        "aa:bb:cc:dd:ee:01 dev lan1 vlan 1 master br-lan\n"
        "54:e1:ad:00:00:01 dev lan1 vlan 1 master br-lan permanent\n"
        "33:33:00:00:00:01 dev br-lan self permanent\n"
        "aa:bb:cc:dd:ee:02 dev lan2 local\n"
        "aa:bb:cc:dd:ee:03 dev lan2 master br-lan\n"
        "EOF\n",
        encoding="utf-8",
    )
    mock_bridge.chmod(mock_bridge.stat().st_mode | stat.S_IXUSR)

    env = dict(os.environ)
    env["PATH"] = f"{bin_dir}:{env.get('PATH', '/usr/bin:/bin')}"
    out = subprocess.run(
        ["sh", str(harness)], capture_output=True, text=True, env=env
    )
    assert out.returncode == 0, out.stderr
    lines = [ln.strip() for ln in out.stdout.splitlines() if ln.strip()]
    assert lines == [
        "aa:bb:cc:dd:ee:01 dev lan1 vlan 1 master br-lan",
        "aa:bb:cc:dd:ee:03 dev lan2 master br-lan",
    ]

    # When neither `bridge` nor `brctl` is available on PATH, emit empty output cleanly under `set -eu`
    empty_bin = tmp_path / "emptybin"
    empty_bin.mkdir()
    env_empty = dict(os.environ)
    env_empty["PATH"] = str(empty_bin)
    out_empty = subprocess.run(
        ["/bin/sh", str(harness)], capture_output=True, text=True, env=env_empty
    )
    assert out_empty.returncode == 0, out_empty.stderr
    assert out_empty.stdout.strip() == ""
