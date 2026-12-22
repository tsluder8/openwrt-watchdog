from __future__ import annotations

import sqlite3
from datetime import timedelta
from pathlib import Path
from typing import Any

from fastapi.testclient import TestClient

from app.config import Settings
from app.db import WatchdogDB, utc_now
from app.ingest import _parse_wifi_telemetry, ingest_router_telemetry, ingest_syslog_lines
from app.main import create_app


def _make_settings(tmp_path: Path, *, retention_days: int = 14) -> Settings:
    repo_root = Path(__file__).resolve().parents[2]
    return Settings(
        db_path=tmp_path / "watchdog.db",
        syslog_host="127.0.0.1",
        syslog_port=0,
        enable_syslog=False,
        retention_days=retention_days,
        repo_root=repo_root,
        frontend_dist=tmp_path / "nonexistent-dist",
        api_base_url="http://localhost:8080",
        webhook_url="",
        enable_wan_probe=False,
    )


def _make_client(tmp_path: Path, **kwargs: Any) -> TestClient:
    return TestClient(create_app(_make_settings(tmp_path, **kwargs)))


# ---------------------------------------------------------------------------
# 1. Passive Radio Metadata Parsing (iwinfo <iface> info & iw dev)
# ---------------------------------------------------------------------------


def test_parse_iwinfo_radio_metadata_full_and_zero_client_radio() -> None:
    wifi_raw = (
        "===IFACE:phy1-ap0===\n"
        '{\n'
        '  "freq": 5180,\n'
        '  "clients": {\n'
        '    "54:e1:ad:42:10:01": {\n'
        '      "signal": -52,\n'
        '      "rx": { "rate": 866700 },\n'
        '      "tx": { "rate": 1201000 }\n'
        '    }\n'
        '  }\n'
        '}\n'
        'phy1-ap0  ESSID: "HomeNet-5G"\n'
        "          Access Point: AA:BB:CC:DD:EE:01\n"
        "          Mode: Master  Channel: 36 (5.180 GHz)  HT Mode: HE80\n"
        "          Center Channel 1: 42 2: unknown\n"
        "          Tx-Power: 20 dBm  Link Quality: 65/70\n"
        "          Signal: -52 dBm  Noise: -92 dBm\n"
        "          Bit Rate: 1201.0 MBit/s\n"
        "===IFACE:phy0-ap0===\n"
        '{\n'
        '  "freq": 2437,\n'
        '  "clients": {}\n'
        '}\n'
        'phy0-ap0  ESSID: "HomeNet-2G"\n'
        "          Access Point: AA:BB:CC:DD:EE:02\n"
        "          Mode: Master  Channel: 6 (2.437 GHz)  HT Mode: HT20\n"
        "          Tx-Power: 17 dBm  Link Quality: unknown/70\n"
        "          Signal: unknown  Noise: -95 dBm\n"
        "          Bit Rate: unknown\n"
    )

    clients, radios = _parse_wifi_telemetry(wifi_raw)
    assert len(clients) == 1
    assert clients[0]["mac"] == "54:e1:ad:42:10:01"
    assert clients[0]["band"] == "5 GHz"
    assert clients[0]["ssid"] == "HomeNet-5G"

    radios_by_if = {r["iface"]: r for r in radios}
    assert set(radios_by_if.keys()) == {"phy1-ap0", "phy0-ap0"}

    r5 = radios_by_if["phy1-ap0"]
    assert r5["ssid"] == "HomeNet-5G"
    assert r5["band"] == "5 GHz"
    assert r5["channel"] == 36
    assert r5["frequency_mhz"] == 5180
    assert r5["width"] == "HE80"
    assert r5["noise_dbm"] == -92
    assert r5["tx_power_dbm"] == 20

    r2 = radios_by_if["phy0-ap0"]
    assert r2["ssid"] == "HomeNet-2G"
    assert r2["band"] == "2.4 GHz"
    assert r2["channel"] == 6
    assert r2["frequency_mhz"] == 2437
    assert r2["width"] == "HT20"
    assert r2["noise_dbm"] == -95
    assert r2["tx_power_dbm"] == 17


def test_parse_iwinfo_unknown_fields_and_iw_dev_radio_metadata() -> None:
    iwinfo_unknown = (
        'wlan0     ESSID: "GuestNet"\n'
        "          Mode: Master  Channel: 11 (2.462 GHz)  HT Mode: unknown\n"
        "          Tx-Power: unknown  Link Quality: unknown\n"
        "          Signal: unknown  Noise: unknown\n"
    )
    _, radios_u = _parse_wifi_telemetry(iwinfo_unknown)
    assert len(radios_u) == 1
    assert radios_u[0]["iface"] == "wlan0"
    assert radios_u[0]["ssid"] == "GuestNet"
    assert radios_u[0]["channel"] == 11
    assert radios_u[0]["frequency_mhz"] == 2462
    assert radios_u[0]["band"] == "2.4 GHz"
    assert radios_u[0]["width"] == ""
    assert radios_u[0]["noise_dbm"] is None
    assert radios_u[0]["tx_power_dbm"] is None

    iw_dev_raw = (
        "Interface phy1-ap0\n"
        "\tssid Lab-5G\n"
        "\tchannel 149 (5745 MHz), width: 80 MHz, center1: 5775 MHz\n"
        "\ttxpower 23.00 dBm\n"
        "Station 54:e1:ad:42:10:01 (on phy1-ap0)\n"
        "\tsignal: -55 dBm\n"
    )
    clients_iw, radios_iw = _parse_wifi_telemetry(iw_dev_raw)
    assert len(clients_iw) == 1
    assert len(radios_iw) == 1
    assert radios_iw[0]["iface"] == "phy1-ap0"
    assert radios_iw[0]["channel"] == 149
    assert radios_iw[0]["frequency_mhz"] == 5745
    assert radios_iw[0]["width"] == "80 MHz"
    assert radios_iw[0]["tx_power_dbm"] == 23
    assert radios_iw[0]["band"] == "5 GHz"


# ---------------------------------------------------------------------------
# 2. AP/Band Roaming Detection (Snapshots, Brief Disconnects, Ping-Pong)
# ---------------------------------------------------------------------------


def test_roaming_detection_across_telemetry_snapshots(tmp_path: Path) -> None:
    db = WatchdogDB(tmp_path / "roam.db")
    try:
        now = utc_now()
        mac = "a4:83:e7:91:33:12"
        db.upsert_device(mac=mac, ip="192.168.1.31", hostname="phone", vendor="Apple")

        # Initial snapshot on 5 GHz (phy1-ap0) — no roaming event yet
        t0 = (now - timedelta(minutes=20)).isoformat()
        res0 = ingest_router_telemetry(
            db,
            {
                "wifi_clients": [
                    {
                        "mac": mac,
                        "iface": "phy1-ap0",
                        "ssid": "HomeNet",
                        "band": "5 GHz",
                        "signal_dbm": -54,
                    }
                ]
            },
            timestamp=t0,
        )
        assert res0["wifi_roaming_events"] == 0

        # Same AP/band — should NOT record roaming
        t1 = (now - timedelta(minutes=15)).isoformat()
        res1 = ingest_router_telemetry(
            db,
            {
                "wifi_clients": [
                    {
                        "mac": mac,
                        "iface": "phy1-ap0",
                        "ssid": "HomeNet",
                        "band": "5 GHz",
                        "signal_dbm": -62,
                    }
                ]
            },
            timestamp=t1,
        )
        assert res1["wifi_roaming_events"] == 0

        # Roam to 2.4 GHz (phy0-ap0)
        t2 = (now - timedelta(minutes=10)).isoformat()
        res2 = ingest_router_telemetry(
            db,
            {
                "wifi_clients": [
                    {
                        "mac": mac,
                        "iface": "phy0-ap0",
                        "ssid": "HomeNet",
                        "band": "2.4 GHz",
                        "signal_dbm": -68,
                    }
                ]
            },
            timestamp=t2,
        )
        assert res2["wifi_roaming_events"] == 1

        # Brief disconnect (absent in snapshot), then reappear back on 5 GHz (phy1-ap0)
        t3 = (now - timedelta(minutes=8)).isoformat()
        ingest_router_telemetry(db, {"wifi_clients": []}, timestamp=t3)

        t4 = (now - timedelta(minutes=6)).isoformat()
        res4 = ingest_router_telemetry(
            db,
            {
                "wifi_clients": [
                    {
                        "mac": mac,
                        "iface": "phy1-ap0",
                        "ssid": "HomeNet",
                        "band": "5 GHz",
                        "signal_dbm": -51,
                    }
                ]
            },
            timestamp=t4,
        )
        assert res4["wifi_roaming_events"] == 1

        # Same-band AP roam (phy1-ap0 -> phy1-ap1 on 5 GHz)
        t5 = (now - timedelta(minutes=2)).isoformat()
        res5 = ingest_router_telemetry(
            db,
            {
                "wifi_clients": [
                    {
                        "mac": mac,
                        "iface": "phy1-ap1",
                        "ssid": "HomeNet-Upstairs",
                        "band": "5 GHz",
                        "signal_dbm": -48,
                    }
                ]
            },
            timestamp=t5,
        )
        assert res5["wifi_roaming_events"] == 1

        roams = db.list_wifi_roaming_events(mac=mac)
        assert len(roams) == 3
        # Newest first
        assert roams[0]["from_iface"] == "phy1-ap0"
        assert roams[0]["to_iface"] == "phy1-ap1"
        assert roams[0]["from_band"] == "5 GHz"
        assert roams[0]["to_band"] == "5 GHz"
        assert "phy1-ap0 → phy1-ap1" in roams[0]["detail"]
        assert roams[0]["source"] == "telemetry"

        assert roams[1]["from_iface"] == "phy0-ap0"
        assert roams[1]["to_iface"] == "phy1-ap0"
        assert roams[1]["from_band"] == "2.4 GHz"
        assert roams[1]["to_band"] == "5 GHz"
        assert "2.4 GHz → 5 GHz" in roams[1]["detail"]

        assert roams[2]["from_iface"] == "phy1-ap0"
        assert roams[2]["to_iface"] == "phy0-ap0"
        assert roams[2]["from_band"] == "5 GHz"
        assert roams[2]["to_band"] == "2.4 GHz"
        assert roams[2]["signal_dbm"] == -68
    finally:
        db.close()


# ---------------------------------------------------------------------------
# 3. hostapd Connect Roaming & Deduplication Against Follow-Up Telemetry
# ---------------------------------------------------------------------------


def test_hostapd_connect_roaming_and_telemetry_dedup(tmp_path: Path) -> None:
    db = WatchdogDB(tmp_path / "hostapd_roam.db")
    try:
        now = utc_now()
        mac = "54:e1:ad:42:10:01"
        db.upsert_device(mac=mac, ip="192.168.1.20", hostname="thinkpad", vendor="Lenovo")

        # Seed radios so hostapd roaming resolves accurate band/SSID metadata
        db.replace_wifi_radios(
            [
                {
                    "iface": "phy1-ap0",
                    "ssid": "HomeNet-5G",
                    "band": "5 GHz",
                    "channel": 36,
                },
                {
                    "iface": "phy0-ap0",
                    "ssid": "HomeNet-2G",
                    "band": "2.4 GHz",
                    "channel": 6,
                },
            ],
            updated_at=(now - timedelta(minutes=10)).isoformat(),
        )

        # Initial association on phy1-ap0 via telemetry
        t0 = (now - timedelta(minutes=5)).isoformat()
        ingest_router_telemetry(
            db,
            {
                "wifi_clients": [
                    {
                        "mac": mac,
                        "iface": "phy1-ap0",
                        "ssid": "HomeNet-5G",
                        "band": "5 GHz",
                        "signal_dbm": -58,
                    }
                ]
            },
            timestamp=t0,
        )

        # hostapd logs disconnect + associated + connected on phy0-ap0
        t1 = (now - timedelta(minutes=3)).isoformat()
        sys_res = ingest_syslog_lines(
            db,
            [
                f"<30>Dec 22 10:00:00 OpenWrt hostapd: phy1-ap0: AP-STA-DISCONNECTED {mac}",
                f"<30>Dec 22 10:00:01 OpenWrt hostapd: phy0-ap0: STA {mac} IEEE 802.11: associated (aid 1)",
                f"<30>Dec 22 10:00:01 OpenWrt hostapd: phy0-ap0: AP-STA-CONNECTED {mac}",
            ],
            timestamp=t1,
        )
        assert sys_res["wifi_roaming_events"] == 1

        roams = db.list_wifi_roaming_events(mac=mac)
        assert len(roams) == 1
        assert roams[0]["source"] == "hostapd"
        assert roams[0]["from_iface"] == "phy1-ap0"
        assert roams[0]["to_iface"] == "phy0-ap0"
        assert roams[0]["from_band"] == "5 GHz"
        assert roams[0]["to_band"] == "2.4 GHz"
        assert roams[0]["to_ssid"] == "HomeNet-2G"
        assert roams[0]["signal_dbm"] is None

        # Telemetry poll arrives 2 minutes later confirming client on phy0-ap0:
        # Must NOT duplicate the roaming row, and SHOULD backfill signal_dbm!
        t2 = (now - timedelta(minutes=1)).isoformat()
        tel_res = ingest_router_telemetry(
            db,
            {
                "wifi_clients": [
                    {
                        "mac": mac,
                        "iface": "phy0-ap0",
                        "ssid": "HomeNet-2G",
                        "band": "2.4 GHz",
                        "signal_dbm": -64,
                    }
                ]
            },
            timestamp=t2,
        )
        assert tel_res["wifi_roaming_events"] == 0

        roams_after = db.list_wifi_roaming_events(mac=mac)
        assert len(roams_after) == 1
        assert roams_after[0]["signal_dbm"] == -64

        # Second hostapd connect transition back to phy1-ap0 (pure hostapd -> hostapd)
        t3 = now.isoformat()
        sys_res2 = ingest_syslog_lines(
            db,
            [
                f"<30>Dec 22 10:03:00 OpenWrt hostapd: phy1-ap0: AP-STA-CONNECTED {mac}",
            ],
            timestamp=t3,
        )
        assert sys_res2["wifi_roaming_events"] == 1
        assert len(db.list_wifi_roaming_events(mac=mac)) == 2
    finally:
        db.close()


# ---------------------------------------------------------------------------
# 4. Per-Client RSSI History Rate-Limiting, Downsampling & Retention Pruning
# ---------------------------------------------------------------------------


def test_wifi_signal_history_dedup_rate_limit_and_pruning(tmp_path: Path) -> None:
    db = WatchdogDB(tmp_path / "rssi.db")
    try:
        now = utc_now()
        mac = "30:ae:a4:18:77:09"
        db.upsert_device(mac=mac, ip="192.168.1.62", hostname="smart-plug", vendor="Espressif")

        # Sample 1: initial reading -> recorded
        t0 = (now - timedelta(minutes=30)).isoformat()
        db.replace_wifi_clients(
            [{"mac": mac, "iface": "phy0-ap0", "ssid": "IoT", "band": "2.4 GHz", "signal_dbm": -65}],
            updated_at=t0,
        )

        # Sample 2: 60s later, only 1 dBm delta (-66) -> deduplicated/skipped
        t1 = (now - timedelta(minutes=29)).isoformat()
        db.replace_wifi_clients(
            [{"mac": mac, "iface": "phy0-ap0", "ssid": "IoT", "band": "2.4 GHz", "signal_dbm": -66}],
            updated_at=t1,
        )

        # Sample 3: 120s after t0, 4 dBm jump (-69 vs -65 >= 3 dBm) -> recorded!
        t2 = (now - timedelta(minutes=28)).isoformat()
        db.replace_wifi_clients(
            [{"mac": mac, "iface": "phy0-ap0", "ssid": "IoT", "band": "2.4 GHz", "signal_dbm": -69}],
            updated_at=t2,
        )

        # Sample 4: 6 minutes after t2, same signal (-69) -> recorded (>= 5 min heartbeat)
        t3 = (now - timedelta(minutes=22)).isoformat()
        db.replace_wifi_clients(
            [{"mac": mac, "iface": "phy0-ap0", "ssid": "IoT", "band": "2.4 GHz", "signal_dbm": -69}],
            updated_at=t3,
        )

        # Sample 5: 30s after t3, same signal (-69) BUT band/iface changed -> recorded!
        t4 = (now - timedelta(minutes=21, seconds=30)).isoformat()
        db.replace_wifi_clients(
            [{"mac": mac, "iface": "phy1-ap0", "ssid": "IoT", "band": "5 GHz", "signal_dbm": -69}],
            updated_at=t4,
        )

        hist = db.get_wifi_signal_history(mac, hours=24)
        assert len(hist) == 4
        assert [p["signal_dbm"] for p in hist] == [-65, -69, -69, -69]
        assert hist[0]["timestamp"] == t0
        assert hist[1]["timestamp"] == t2
        assert hist[2]["timestamp"] == t3
        assert hist[3]["timestamp"] == t4
        assert hist[3]["band"] == "5 GHz"

        # Insert an old signal sample and an old roaming event beyond 14-day retention
        old_ts = (now - timedelta(days=20)).isoformat()
        with db._lock:
            db._conn.execute(
                "INSERT INTO wifi_signal_history (mac, timestamp, iface, band, signal_dbm) VALUES (?, ?, ?, ?, ?)",
                (mac, old_ts, "phy0-ap0", "2.4 GHz", -72),
            )
            db._conn.execute(
                """
                INSERT INTO wifi_roaming_events (
                    timestamp, mac, from_iface, to_iface, from_band, to_band, source, detail
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (old_ts, mac, "phy1-ap0", "phy0-ap0", "5 GHz", "2.4 GHz", "telemetry", "old roam"),
            )

        db.prune_old_records(retention_days=14)

        with db._lock:
            sig_ts = [
                r["timestamp"]
                for r in db._conn.execute("SELECT timestamp FROM wifi_signal_history").fetchall()
            ]
            roam_ts = [
                r["timestamp"]
                for r in db._conn.execute("SELECT timestamp FROM wifi_roaming_events").fetchall()
            ]
        assert old_ts not in sig_ts
        assert len(sig_ts) == 4
        assert old_ts not in roam_ts
        assert len(roam_ts) == 1
    finally:
        db.close()


# ---------------------------------------------------------------------------
# 5. API Integration: /api/devices/{mac}, /api/wifi, /api/router/status
# ---------------------------------------------------------------------------


def test_api_exposes_signal_history_roaming_and_radios(tmp_path: Path) -> None:
    with _make_client(tmp_path) as client:
        now = utc_now()
        mac = "54:e1:ad:42:10:01"
        client.post(
            "/api/ingest/leases",
            json={"content": f"1899999999 {mac} 192.168.1.20 thinkpad *"},
        )

        wifi_snap_1 = (
            "===IFACE:phy1-ap0===\n"
            f'{{"freq": 5180, "clients": {{"{mac}": {{"signal": -51, "rx": {{"rate": 866700}}, "tx": {{"rate": 1201000}}}}}}}}\n'
            'phy1-ap0  ESSID: "HomeNet-5G"\n'
            "          Mode: Master  Channel: 36 (5.180 GHz)  HT Mode: HE80\n"
            "          Tx-Power: 20 dBm  Link Quality: 68/70\n"
            "          Signal: -51 dBm  Noise: -91 dBm\n"
            "===IFACE:phy0-ap0===\n"
            '{"freq": 2437, "clients": {}}\n'
            'phy0-ap0  ESSID: "HomeNet-2G"\n'
            "          Mode: Master  Channel: 6 (2.437 GHz)  HT Mode: HT20\n"
            "          Tx-Power: 17 dBm\n"
            "          Signal: unknown  Noise: -95 dBm\n"
        )
        wifi_snap_2 = (
            "===IFACE:phy1-ap0===\n"
            '{"freq": 5180, "clients": {}}\n'
            'phy1-ap0  ESSID: "HomeNet-5G"\n'
            "          Mode: Master  Channel: 36 (5.180 GHz)  HT Mode: HE80\n"
            "          Tx-Power: 20 dBm\n"
            "          Signal: unknown  Noise: -91 dBm\n"
            "===IFACE:phy0-ap0===\n"
            f'{{"freq": 2437, "clients": {{"{mac}": {{"signal": -63, "rx": {{"rate": 144400}}, "tx": {{"rate": 144400}}}}}}}}\n'
            'phy0-ap0  ESSID: "HomeNet-2G"\n'
            "          Mode: Master  Channel: 6 (2.437 GHz)  HT Mode: HT20\n"
            "          Tx-Power: 17 dBm\n"
            "          Signal: -63 dBm  Noise: -95 dBm\n"
        )

        r1 = client.post(
            "/api/ingest/telemetry",
            json={
                "timestamp": (now - timedelta(minutes=10)).isoformat(),
                "router_name": "OpenWrt-Lab",
                "wifi_raw": wifi_snap_1,
            },
        )
        assert r1.status_code == 200
        assert r1.json()["wifi_radios"] == 2
        assert r1.json()["wifi_roaming_events"] == 0

        r2 = client.post(
            "/api/ingest/telemetry",
            json={
                "timestamp": (now - timedelta(minutes=2)).isoformat(),
                "router_name": "OpenWrt-Lab",
                "wifi_raw": wifi_snap_2,
            },
        )
        assert r2.status_code == 200
        assert r2.json()["wifi_radios"] == 2
        assert r2.json()["wifi_roaming_events"] == 1

        # Verify GET /api/devices/{mac}
        detail_res = client.get(f"/api/devices/{mac}")
        assert detail_res.status_code == 200
        detail = detail_res.json()
        assert len(detail["wifi_signal_history"]) == 2
        assert detail["wifi_signal_history"][0]["signal_dbm"] == -51
        assert detail["wifi_signal_history"][0]["band"] == "5 GHz"
        assert detail["wifi_signal_history"][1]["signal_dbm"] == -63
        assert detail["wifi_signal_history"][1]["band"] == "2.4 GHz"
        assert len(detail["wifi_roaming_events"]) == 1
        roam = detail["wifi_roaming_events"][0]
        assert roam["from_iface"] == "phy1-ap0"
        assert roam["to_iface"] == "phy0-ap0"
        assert roam["from_band"] == "5 GHz"
        assert roam["to_band"] == "2.4 GHz"
        assert roam["signal_dbm"] == -63

        # Verify GET /api/wifi
        wifi_res = client.get("/api/wifi")
        assert wifi_res.status_code == 200
        wifi = wifi_res.json()
        radios = {r["iface"]: r for r in wifi["radios"]}
        assert set(radios.keys()) == {"phy0-ap0", "phy1-ap0"}
        assert radios["phy1-ap0"]["channel"] == 36
        assert radios["phy1-ap0"]["width"] == "HE80"
        assert radios["phy1-ap0"]["noise_dbm"] == -91
        assert radios["phy1-ap0"]["tx_power_dbm"] == 20
        assert radios["phy1-ap0"]["client_count"] == 0
        assert radios["phy0-ap0"]["channel"] == 6
        assert radios["phy0-ap0"]["width"] == "HT20"
        assert radios["phy0-ap0"]["noise_dbm"] == -95
        assert radios["phy0-ap0"]["tx_power_dbm"] == 17
        assert radios["phy0-ap0"]["client_count"] == 1
        assert len(wifi["roaming_events"]) == 1
        assert wifi["roaming_events"][0]["device_name"] == "thinkpad"

        # Verify GET /api/router/status also exposes wifi_radios
        status_res = client.get("/api/router/status")
        assert status_res.status_code == 200
        status = status_res.json()
        assert len(status["wifi_radios"]) == 2
        status_radios = {r["iface"]: r for r in status["wifi_radios"]}
        assert status_radios["phy1-ap0"]["width"] == "HE80"
        assert status_radios["phy0-ap0"]["tx_power_dbm"] == 17


# ---------------------------------------------------------------------------
# 6. Backwards-Compatible Schema Migration on Legacy DB
# ---------------------------------------------------------------------------


def test_backwards_compatible_migration_from_legacy_schema(tmp_path: Path) -> None:
    db_path = tmp_path / "legacy.db"
    now_iso = utc_now().isoformat()

    # Build a minimal legacy DB without wifi_roaming_events, wifi_signal_history, or wifi_radios
    conn = sqlite3.connect(str(db_path))
    try:
        conn.executescript(
            """
            CREATE TABLE devices (
                mac TEXT PRIMARY KEY,
                ip TEXT NOT NULL DEFAULT '',
                hostname TEXT NOT NULL DEFAULT '',
                custom_name TEXT NOT NULL DEFAULT '',
                vendor TEXT NOT NULL DEFAULT 'Unknown',
                first_seen TEXT NOT NULL,
                last_seen TEXT NOT NULL,
                trusted INTEGER NOT NULL DEFAULT 0
            );
            CREATE TABLE wifi_clients (
                mac TEXT PRIMARY KEY,
                iface TEXT NOT NULL DEFAULT '',
                ssid TEXT NOT NULL DEFAULT '',
                band TEXT NOT NULL DEFAULT '',
                signal_dbm INTEGER,
                rx_rate_mbps REAL,
                tx_rate_mbps REAL,
                updated_at TEXT NOT NULL
            );
            """
        )
        conn.execute(
            "INSERT INTO devices (mac, ip, hostname, first_seen, last_seen) VALUES (?, ?, ?, ?, ?)",
            ("aa:bb:cc:dd:ee:10", "192.168.1.50", "legacy-client", now_iso, now_iso),
        )
        conn.execute(
            "INSERT INTO wifi_clients (mac, iface, ssid, band, signal_dbm, updated_at) VALUES (?, ?, ?, ?, ?, ?)",
            ("aa:bb:cc:dd:ee:10", "phy1-ap0", "LegacyNet", "5 GHz", -55, now_iso),
        )
        conn.commit()
    finally:
        conn.close()

    # Opening with WatchdogDB should transparently create new tables & keep legacy data intact
    db = WatchdogDB(db_path)
    try:
        detail = db.get_device_detail("aa:bb:cc:dd:ee:10")
        assert detail is not None
        assert detail["device"]["hostname"] == "legacy-client"
        assert detail["wifi_signal_history"] == []
        assert detail["wifi_roaming_events"] == []

        wifi = db.list_wifi_status()
        assert len(wifi["clients"]) == 1
        assert wifi["radios"] == []
        assert wifi["roaming_events"] == []

        # Subsequent roam from legacy wifi_clients row should be detected seamlessly
        db.replace_wifi_clients(
            [
                {
                    "mac": "aa:bb:cc:dd:ee:10",
                    "iface": "phy0-ap0",
                    "ssid": "LegacyNet",
                    "band": "2.4 GHz",
                    "signal_dbm": -66,
                }
            ],
            updated_at=(utc_now() + timedelta(minutes=2)).isoformat(),
        )
        detail2 = db.get_device_detail("aa:bb:cc:dd:ee:10")
        assert detail2 is not None
        assert len(detail2["wifi_roaming_events"]) == 1
        assert len(detail2["wifi_signal_history"]) == 1
        assert detail2["wifi_signal_history"][0]["signal_dbm"] == -66
    finally:
        db.close()
