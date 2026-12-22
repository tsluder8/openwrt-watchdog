from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timedelta, timezone
from pathlib import Path

from fastapi.testclient import TestClient

from app.config import Settings
from app.db import WatchdogDB, utc_now
from app.main import create_app


PEER_ALPHA = "PeerAlphaSyntheticPubKey0000000000000000001="
PEER_BETA = "PeerBetaSyntheticPubKey00000000000000000002="


def _make_settings(tmp_path: Path) -> Settings:
    return Settings(
        db_path=tmp_path / "watchdog.db",
        syslog_host="127.0.0.1",
        syslog_port=0,
        enable_syslog=False,
        retention_days=14,
        repo_root=Path(__file__).resolve().parents[2],
        frontend_dist=tmp_path / "no-dist",
        api_base_url="http://localhost:8080",
        webhook_url="",
        ingest_port=0,
        ingest_token="",
        admin_token="",
        allow_unauthenticated_ingest=True,
        enable_wan_probe=False,
    )


def _peer(
    peer_key: str,
    *,
    iface: str = "wg0",
    rx_bytes: int = 0,
    tx_bytes: int = 0,
    endpoint: str = "198.51.100.10:51820",
    allowed_ips: str = "10.14.0.2/32",
    latest_handshake: int = 1766400000,
) -> dict[str, object]:
    return {
        "iface": iface,
        "peer_key": peer_key,
        "endpoint": endpoint,
        "allowed_ips": allowed_ips,
        "latest_handshake": latest_handshake,
        "rx_bytes": rx_bytes,
        "tx_bytes": tx_bytes,
    }


def test_first_seen_peer_establishes_baseline_without_spike(tmp_path: Path) -> None:
    db = WatchdogDB(tmp_path / "watchdog.db")
    try:
        t0 = utc_now() - timedelta(minutes=5)
        count = db.replace_wireguard_peers(
            [_peer(PEER_ALPHA, rx_bytes=50_000_000, tx_bytes=12_000_000)],
            updated_at=t0.isoformat(),
        )
        assert count == 1

        totals = db.get_wireguard_peer_totals()
        assert totals[("wg0", PEER_ALPHA)] == {
            "rx_24h": 0,
            "tx_24h": 0,
            "rx_7d": 0,
            "tx_7d": 0,
            "rx_30d": 0,
            "tx_30d": 0,
        }

        conn = sqlite3.connect(str(tmp_path / "watchdog.db"))
        try:
            raw_rows = conn.execute(
                "SELECT rx_bytes, tx_bytes, d_rx, d_tx, reset_detected FROM wireguard_series_raw"
            ).fetchall()
            daily_rows = conn.execute(
                "SELECT d_rx, d_tx, sample_count, reset_count FROM wireguard_series_daily"
            ).fetchall()
        finally:
            conn.close()

        assert raw_rows == [(50_000_000, 12_000_000, 0, 0, 0)]
        assert daily_rows == []
    finally:
        db.close()


def test_monotonic_increments_and_idle_suppression(tmp_path: Path) -> None:
    db = WatchdogDB(tmp_path / "watchdog.db")
    try:
        now = utc_now()
        t0 = now - timedelta(minutes=10)
        t1 = now - timedelta(minutes=8)
        t2 = now - timedelta(minutes=6)
        t3 = now - timedelta(minutes=4)

        # Baseline
        db.replace_wireguard_peers(
            [_peer(PEER_ALPHA, rx_bytes=10_000, tx_bytes=5_000)],
            updated_at=t0.isoformat(),
        )
        # Normal increment: +4000 RX, +1500 TX
        db.replace_wireguard_peers(
            [_peer(PEER_ALPHA, rx_bytes=14_000, tx_bytes=6_500)],
            updated_at=t1.isoformat(),
        )
        # Idle tick: identical counters should not create redundant rows
        db.replace_wireguard_peers(
            [_peer(PEER_ALPHA, rx_bytes=14_000, tx_bytes=6_500)],
            updated_at=t2.isoformat(),
        )
        # Another increment: +2500 RX, +500 TX
        db.replace_wireguard_peers(
            [_peer(PEER_ALPHA, rx_bytes=16_500, tx_bytes=7_000)],
            updated_at=t3.isoformat(),
        )

        totals = db.get_wireguard_peer_totals(now=now)
        assert totals[("wg0", PEER_ALPHA)] == {
            "rx_24h": 6_500,
            "tx_24h": 2_000,
            "rx_7d": 6_500,
            "tx_7d": 2_000,
            "rx_30d": 6_500,
            "tx_30d": 2_000,
        }

        conn = sqlite3.connect(str(tmp_path / "watchdog.db"))
        try:
            raw_count = conn.execute(
                "SELECT COUNT(*) FROM wireguard_series_raw"
            ).fetchone()[0]
            daily_row = conn.execute(
                "SELECT d_rx, d_tx, sample_count, reset_count FROM wireguard_series_daily"
            ).fetchone()
        finally:
            conn.close()

        # Baseline + 2 non-idle deltas = 3 rows (idle tick skipped)
        assert raw_count == 3
        assert daily_row == (6_500, 2_000, 2, 0)
    finally:
        db.close()


def test_counter_reset_across_reboot_and_transient_disappearance(
    tmp_path: Path,
) -> None:
    db = WatchdogDB(tmp_path / "watchdog.db")
    try:
        now = utc_now()
        # 1. Baseline at 50 MB / 12 MB
        db.replace_wireguard_peers(
            [_peer(PEER_ALPHA, rx_bytes=50_000_000, tx_bytes=12_000_000)],
            updated_at=(now - timedelta(minutes=20)).isoformat(),
        )
        # 2. Normal monotonic growth: +5000 RX, +2000 TX
        db.replace_wireguard_peers(
            [_peer(PEER_ALPHA, rx_bytes=50_005_000, tx_bytes=12_002_000)],
            updated_at=(now - timedelta(minutes=18)).isoformat(),
        )
        # 3. Router reboots -> counters drop to (1500, 600); delta must be (1500, 600)
        db.replace_wireguard_peers(
            [_peer(PEER_ALPHA, rx_bytes=1_500, tx_bytes=600)],
            updated_at=(now - timedelta(minutes=15)).isoformat(),
        )
        # 4. Post-reboot monotonic increment: +2000 RX, +400 TX
        db.replace_wireguard_peers(
            [_peer(PEER_ALPHA, rx_bytes=3_500, tx_bytes=1_000)],
            updated_at=(now - timedelta(minutes=12)).isoformat(),
        )
        # 5. Peer reloads cleanly to (0, 0)
        db.replace_wireguard_peers(
            [_peer(PEER_ALPHA, rx_bytes=0, tx_bytes=0)],
            updated_at=(now - timedelta(minutes=10)).isoformat(),
        )
        # 6. Traffic resumes from 0: +700 RX, +300 TX
        db.replace_wireguard_peers(
            [_peer(PEER_ALPHA, rx_bytes=700, tx_bytes=300)],
            updated_at=(now - timedelta(minutes=8)).isoformat(),
        )
        # 7. Transient empty snapshot (missed scrape without reboot)
        db.replace_wireguard_peers(
            [],
            updated_at=(now - timedelta(minutes=6)).isoformat(),
        )
        # 8. Peer reappears with higher counter (900, 450) -> delta is (200, 150), NOT (900, 450)
        db.replace_wireguard_peers(
            [_peer(PEER_ALPHA, rx_bytes=900, tx_bytes=450)],
            updated_at=(now - timedelta(minutes=4)).isoformat(),
        )
        # 9. Empty snapshot during interface restart, then reappears with lower counter (250, 100)
        db.replace_wireguard_peers(
            [],
            updated_at=(now - timedelta(minutes=2)).isoformat(),
        )
        db.replace_wireguard_peers(
            [_peer(PEER_ALPHA, rx_bytes=250, tx_bytes=100)],
            updated_at=(now - timedelta(minutes=1)).isoformat(),
        )

        # Expected RX: 5000 + 1500 + 2000 + 0 + 700 + 200 + 250 = 9650
        # Expected TX: 2000 + 600 + 400 + 0 + 300 + 150 + 100 = 3550
        totals = db.get_wireguard_peer_totals(now=now)
        assert totals[("wg0", PEER_ALPHA)]["rx_24h"] == 9_650
        assert totals[("wg0", PEER_ALPHA)]["tx_24h"] == 3_550
        assert totals[("wg0", PEER_ALPHA)]["rx_7d"] == 9_650
        assert totals[("wg0", PEER_ALPHA)]["tx_7d"] == 3_550
        assert totals[("wg0", PEER_ALPHA)]["rx_30d"] == 9_650
        assert totals[("wg0", PEER_ALPHA)]["tx_30d"] == 3_550

        conn = sqlite3.connect(str(tmp_path / "watchdog.db"))
        try:
            negatives = conn.execute(
                "SELECT COUNT(*) FROM wireguard_series_raw WHERE d_rx < 0 OR d_tx < 0"
            ).fetchone()[0]
            resets = conn.execute(
                "SELECT SUM(reset_detected) FROM wireguard_series_raw"
            ).fetchone()[0]
            daily_resets = conn.execute(
                "SELECT SUM(reset_count) FROM wireguard_series_daily"
            ).fetchone()[0]
        finally:
            conn.close()

        assert negatives == 0
        # Resets at step 3, step 5, and step 9
        assert resets == 3
        assert daily_resets == 3
    finally:
        db.close()


def test_multi_peer_multi_interface_and_duplicate_snapshot_isolation(
    tmp_path: Path,
) -> None:
    db = WatchdogDB(tmp_path / "watchdog.db")
    try:
        now = utc_now()
        t0 = now - timedelta(minutes=5)
        t1 = now - timedelta(minutes=2)

        db.replace_wireguard_peers(
            [
                _peer(PEER_ALPHA, iface="wg0", rx_bytes=1_000, tx_bytes=500),
                _peer(PEER_BETA, iface="wg0", rx_bytes=2_000, tx_bytes=1_000),
                _peer(PEER_ALPHA, iface="wg1", rx_bytes=5_000, tx_bytes=3_000),
            ],
            updated_at=t0.isoformat(),
        )
        # Include a duplicate entry for (wg0, PEER_ALPHA) in the same snapshot
        db.replace_wireguard_peers(
            [
                _peer(PEER_ALPHA, iface="wg0", rx_bytes=1_200, tx_bytes=600),
                _peer(PEER_ALPHA, iface="wg0", rx_bytes=1_500, tx_bytes=800),
                _peer(PEER_BETA, iface="wg0", rx_bytes=2_400, tx_bytes=1_100),
                _peer(PEER_ALPHA, iface="wg1", rx_bytes=6_000, tx_bytes=3_500),
            ],
            updated_at=t1.isoformat(),
        )

        totals = db.get_wireguard_peer_totals(now=now)
        assert totals[("wg0", PEER_ALPHA)]["rx_24h"] == 500
        assert totals[("wg0", PEER_ALPHA)]["tx_24h"] == 300
        assert totals[("wg0", PEER_BETA)]["rx_24h"] == 400
        assert totals[("wg0", PEER_BETA)]["tx_24h"] == 100
        assert totals[("wg1", PEER_ALPHA)]["rx_24h"] == 1_000
        assert totals[("wg1", PEER_ALPHA)]["tx_24h"] == 500
    finally:
        db.close()


def test_windowed_aggregation_across_raw_and_daily_with_pruning(
    tmp_path: Path,
) -> None:
    db = WatchdogDB(tmp_path / "watchdog.db")
    try:
        # Fixed reference timestamp midday UTC so day boundaries are deterministic
        now = datetime(2026, 12, 22, 14, 0, 0, tzinfo=timezone.utc)

        # Baseline 40 days ago
        db.replace_wireguard_peers(
            [_peer(PEER_ALPHA, rx_bytes=100, tx_bytes=50)],
            updated_at=(now - timedelta(days=40)).isoformat(),
        )
        # 35 days ago (outside 30d window): +10_000 RX, +5_000 TX
        db.replace_wireguard_peers(
            [_peer(PEER_ALPHA, rx_bytes=10_100, tx_bytes=5_050)],
            updated_at=(now - timedelta(days=35)).isoformat(),
        )
        # 15 days ago (inside 30d, outside 7d): +20_000 RX, +8_000 TX
        db.replace_wireguard_peers(
            [_peer(PEER_ALPHA, rx_bytes=30_100, tx_bytes=13_050)],
            updated_at=(now - timedelta(days=15)).isoformat(),
        )
        # 7 days + 4 hours ago (same UTC day as 7d boundary, outside 7d, inside 30d): +7_000 RX, +3_000 TX
        db.replace_wireguard_peers(
            [_peer(PEER_ALPHA, rx_bytes=37_100, tx_bytes=16_050)],
            updated_at=(now - timedelta(days=7, hours=4)).isoformat(),
        )
        # 6 days + 20 hours ago (same UTC day as above, INSIDE 7d!): +4_000 RX, +1_500 TX
        db.replace_wireguard_peers(
            [_peer(PEER_ALPHA, rx_bytes=41_100, tx_bytes=17_550)],
            updated_at=(now - timedelta(days=6, hours=20)).isoformat(),
        )
        # 3 days ago (inside 7d, outside 24h): +5_000 RX, +2_000 TX
        db.replace_wireguard_peers(
            [_peer(PEER_ALPHA, rx_bytes=46_100, tx_bytes=19_550)],
            updated_at=(now - timedelta(days=3)).isoformat(),
        )
        # 2 hours ago (inside 24h): +1_200 RX, +400 TX
        db.replace_wireguard_peers(
            [_peer(PEER_ALPHA, rx_bytes=47_300, tx_bytes=19_950)],
            updated_at=(now - timedelta(hours=2)).isoformat(),
        )

        expected = {
            "rx_24h": 1_200,
            "tx_24h": 400,
            "rx_7d": 4_000 + 5_000 + 1_200,  # 10_200
            "tx_7d": 1_500 + 2_000 + 400,  # 3_900
            "rx_30d": 20_000 + 7_000 + 4_000 + 5_000 + 1_200,  # 37_200
            "tx_30d": 8_000 + 3_000 + 1_500 + 2_000 + 400,  # 14_900
        }

        # Before pruning raw rows older than 7d
        totals_before = db.get_wireguard_peer_totals(now=now)
        assert totals_before[("wg0", PEER_ALPHA)] == expected

        # Simulate raw pruning at 7d relative to `now` (delete raw older than now - 7d)
        cutoff_raw = (now - timedelta(days=7)).isoformat()
        with db._lock:
            db._conn.execute(
                "DELETE FROM wireguard_series_raw WHERE timestamp < ?", (cutoff_raw,)
            )

        # After pruning old raw rows, 24h / 7d / 30d must remain identical (zero double-count, zero data loss)
        totals_after = db.get_wireguard_peer_totals(now=now)
        assert totals_after[("wg0", PEER_ALPHA)] == expected
    finally:
        db.close()


def test_prune_old_records_enforces_7d_raw_and_30d_plus_daily_retention(
    tmp_path: Path,
) -> None:
    db = WatchdogDB(tmp_path / "watchdog.db")
    try:
        now = utc_now()
        # Seed baseline at 105 days ago and increments at 100d, 40d, 20d, 9d, 5d, 1h ago
        timestamps_and_counters = [
            (now - timedelta(days=105), 100, 50),
            (now - timedelta(days=100), 1_100, 550),  # > 90d daily -> pruned
            (now - timedelta(days=40), 3_100, 1_550),  # 40d -> kept at 90d, pruned at 35d
            (now - timedelta(days=20), 6_100, 3_050),  # 20d -> kept in daily, pruned from raw
            (now - timedelta(days=9), 9_100, 4_550),  # 9d -> kept in daily, pruned from raw
            (now - timedelta(days=5), 12_100, 6_050),  # 5d -> kept in raw & daily
            (now - timedelta(hours=1), 15_100, 7_550),  # 1h -> kept in raw & daily
        ]
        for dt, rx, tx in timestamps_and_counters:
            db.replace_wireguard_peers(
                [_peer(PEER_ALPHA, rx_bytes=rx, tx_bytes=tx)],
                updated_at=dt.isoformat(),
            )

        # Default prune with retention_days=14:
        # - wireguard_series_raw retained 7 days (only 5d and 1h remain)
        # - wireguard_series_daily retained 90 days (100d pruned; 40d, 20d, 9d, 5d, 1h remain)
        db.prune_old_records(14)

        conn = sqlite3.connect(str(tmp_path / "watchdog.db"))
        try:
            raw_timestamps = [
                r[0]
                for r in conn.execute(
                    "SELECT timestamp FROM wireguard_series_raw ORDER BY timestamp ASC"
                ).fetchall()
            ]
            daily_days = [
                r[0]
                for r in conn.execute(
                    "SELECT day FROM wireguard_series_daily ORDER BY day ASC"
                ).fetchall()
            ]
        finally:
            conn.close()

        assert len(raw_timestamps) == 2
        assert (now - timedelta(days=100)).strftime("%Y-%m-%d") not in daily_days
        assert (now - timedelta(days=40)).strftime("%Y-%m-%d") in daily_days
        assert (now - timedelta(days=20)).strftime("%Y-%m-%d") in daily_days
        assert (now - timedelta(days=9)).strftime("%Y-%m-%d") in daily_days
        assert (now - timedelta(days=5)).strftime("%Y-%m-%d") in daily_days
        assert (now - timedelta(hours=1)).strftime("%Y-%m-%d") in daily_days

        # Prune again with explicit wg_daily_retention_days=35 -> 40d pruned, 20d kept
        db.prune_old_records(14, wg_daily_retention_days=35)
        conn = sqlite3.connect(str(tmp_path / "watchdog.db"))
        try:
            daily_days_after = [
                r[0]
                for r in conn.execute(
                    "SELECT day FROM wireguard_series_daily ORDER BY day ASC"
                ).fetchall()
            ]
        finally:
            conn.close()

        assert (now - timedelta(days=40)).strftime("%Y-%m-%d") not in daily_days_after
        assert (now - timedelta(days=20)).strftime("%Y-%m-%d") in daily_days_after
    finally:
        db.close()


def test_router_status_and_wireguard_history_api_integration_and_secret_safety(
    tmp_path: Path,
) -> None:
    settings = _make_settings(tmp_path)
    app = create_app(settings)

    secret_priv = "SYNTHETIC_ROUTER_PRIVATE_KEY_NEVER_STORE="
    secret_psk = "SYNTHETIC_PEER_PRESHARED_KEY_NEVER_STORE="
    now = utc_now()
    hs_epoch = int((now - timedelta(seconds=30)).timestamp())

    def _wg_dump(rx: int, tx: int) -> str:
        return (
            f"wg0\t{secret_priv}\tRouterSyntheticPubKey0000000000000000000=\t51820\toff\n"
            f"wg0\t{PEER_ALPHA}\t{secret_psk}\t198.51.100.42:51820\t10.14.0.2/32\t{hs_epoch}\t{rx}\t{tx}\t25\n"
        )

    with TestClient(app) as client:
        # 1. Initial telemetry snapshot (establishes baseline: 100 MB RX / 25 MB TX)
        r1 = client.post(
            "/api/ingest/telemetry",
            json={
                "timestamp": (now - timedelta(minutes=10)).isoformat(),
                "router_name": "OpenWrt-Lab",
                "wireguard_raw": _wg_dump(100_000_000, 25_000_000),
            },
        )
        assert r1.status_code == 200
        assert r1.json()["wireguard_peers"] == 1

        # 2. Monotonic growth: +2_500_000 RX, +500_000 TX
        r2 = client.post(
            "/api/ingest/telemetry",
            json={
                "timestamp": (now - timedelta(minutes=6)).isoformat(),
                "router_name": "OpenWrt-Lab",
                "wireguard_raw": _wg_dump(102_500_000, 25_500_000),
            },
        )
        assert r2.status_code == 200

        # 3. Simulated router reboot: counters drop to 750_000 RX / 250_000 TX
        r3 = client.post(
            "/api/ingest/telemetry",
            json={
                "timestamp": (now - timedelta(minutes=2)).isoformat(),
                "router_name": "OpenWrt-Lab",
                "wireguard_raw": _wg_dump(750_000, 250_000),
            },
        )
        assert r3.status_code == 200

        # Verify GET /api/router/status exposes current session counters AND persisted 24h/7d/30d totals
        status = client.get("/api/router/status").json()
        wg_peers = status["wireguard_peers"]
        assert len(wg_peers) == 1
        peer = wg_peers[0]
        assert peer["iface"] == "wg0"
        assert peer["peer_key"] == PEER_ALPHA
        assert peer["rx_bytes"] == 750_000
        assert peer["tx_bytes"] == 250_000
        assert peer["rx_24h"] == 3_250_000
        assert peer["tx_24h"] == 750_000
        assert peer["rx_7d"] == 3_250_000
        assert peer["tx_7d"] == 750_000
        assert peer["rx_30d"] == 3_250_000
        assert peer["tx_30d"] == 750_000

        # Verify GET /api/wireguard/history across 24h, 7d, 30d and filtering
        for rng in ("24h", "7d", "30d"):
            hist = client.get(f"/api/wireguard/history?range={rng}&iface=wg0").json()
            assert hist["range"] == rng
            assert len(hist["peers"]) == 1
            hp = hist["peers"][0]
            assert hp["active"] is True
            assert hp["rx_24h"] == 3_250_000
            assert hp["tx_24h"] == 750_000
            assert hp["rx_30d"] == 3_250_000
            assert hp["tx_30d"] == 750_000
            assert sum(pt["d_rx"] for pt in hp["series"]) == 3_250_000
            assert sum(pt["d_tx"] for pt in hp["series"]) == 750_000
            assert sum(pt["resets"] for pt in hp["series"]) == 1

        # Filter mismatch returns empty peers list
        empty_hist = client.get("/api/wireguard/history?iface=wg9").json()
        assert empty_hist["peers"] == []

        # Secrets must never appear in API responses or any SQLite WireGuard table
        serialized = json.dumps(status) + json.dumps(
            client.get("/api/wireguard/history?range=30d").json()
        )
        assert secret_priv not in serialized
        assert secret_psk not in serialized

        conn = sqlite3.connect(str(settings.db_path))
        try:
            for tbl in (
                "wireguard_peers",
                "wireguard_series_raw",
                "wireguard_series_daily",
            ):
                dump = str(conn.execute(f"SELECT * FROM {tbl}").fetchall())
                assert secret_priv not in dump
                assert secret_psk not in dump
        finally:
            conn.close()


def test_backwards_compatible_upgrade_from_existing_wireguard_peers_table(
    tmp_path: Path,
) -> None:
    db_path = tmp_path / "legacy_watchdog.db"
    now = utc_now()

    # Create a legacy DB that already has a wireguard_peers row but none of the new tables
    conn = sqlite3.connect(str(db_path))
    try:
        conn.execute(
            """
            CREATE TABLE wireguard_peers (
                iface TEXT NOT NULL,
                peer_key TEXT NOT NULL,
                endpoint TEXT NOT NULL DEFAULT '',
                allowed_ips TEXT NOT NULL DEFAULT '',
                latest_handshake INTEGER NOT NULL DEFAULT 0,
                rx_bytes INTEGER NOT NULL DEFAULT 0,
                tx_bytes INTEGER NOT NULL DEFAULT 0,
                updated_at TEXT NOT NULL,
                PRIMARY KEY (iface, peer_key)
            )
            """
        )
        conn.execute(
            """
            INSERT INTO wireguard_peers (
                iface, peer_key, endpoint, allowed_ips,
                latest_handshake, rx_bytes, tx_bytes, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                "wg0",
                PEER_ALPHA,
                "198.51.100.15:51820",
                "10.14.0.2/32",
                int(now.timestamp()),
                10_000_000,
                4_000_000,
                (now - timedelta(minutes=5)).isoformat(),
            ),
        )
        conn.commit()
    finally:
        conn.close()

    # Open with WatchdogDB: new tables & indexes should be created cleanly,
    # and the next sample should diff against the existing wireguard_peers row.
    db = WatchdogDB(db_path)
    try:
        status_before = db.get_router_status()
        assert len(status_before["wireguard_peers"]) == 1
        assert status_before["wireguard_peers"][0]["rx_24h"] == 0
        assert status_before["wireguard_peers"][0]["rx_30d"] == 0

        db.replace_wireguard_peers(
            [_peer(PEER_ALPHA, rx_bytes=10_004_500, tx_bytes=4_001_200)],
            updated_at=now.isoformat(),
        )
        status_after = db.get_router_status()
        peer = status_after["wireguard_peers"][0]
        assert peer["rx_24h"] == 4_500
        assert peer["tx_24h"] == 1_200
        assert peer["rx_7d"] == 4_500
        assert peer["tx_7d"] == 1_200
        assert peer["rx_30d"] == 4_500
        assert peer["tx_30d"] == 1_200
    finally:
        db.close()
