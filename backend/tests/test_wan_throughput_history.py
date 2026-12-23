from __future__ import annotations

from datetime import timedelta
from pathlib import Path
from typing import Any

from app.db import WatchdogDB, utc_now


def _snap_interfaces(wan_name: str, rx_bytes: int, tx_bytes: int) -> list[dict[str, Any]]:
    return [
        {
            "name": wan_name,
            "rx_bytes": rx_bytes,
            "tx_bytes": tx_bytes,
            "rx_packets": 100,
            "tx_packets": 80,
            "rx_errors": 0,
            "tx_errors": 0,
            "rx_drops": 0,
            "tx_drops": 0,
        },
        {
            "name": "br-lan",
            "rx_bytes": tx_bytes,
            "tx_bytes": rx_bytes,
            "rx_packets": 80,
            "tx_packets": 100,
            "rx_errors": 0,
            "tx_errors": 0,
            "rx_drops": 0,
            "tx_drops": 0,
        },
    ]


def test_router_status_history_computes_wan_throughput_with_gap_and_reset_guards(
    tmp_path: Path,
) -> None:
    db = WatchdogDB(tmp_path / "wan_history.db")
    try:
        base = utc_now() - timedelta(hours=1)
        # 1. Baseline snapshot
        db.insert_router_snapshot(
            timestamp=base.isoformat(),
            router_name="openwrt-lab",
            wan_up=True,
            wan_device="eth1",
            interfaces=_snap_interfaces("eth1", 1_000_000, 200_000),
        )
        # 2. +60s, +600,000 RX bytes (80,000 bps) and +150,000 TX bytes (20,000 bps)
        db.insert_router_snapshot(
            timestamp=(base + timedelta(seconds=60)).isoformat(),
            router_name="openwrt-lab",
            wan_up=True,
            wan_device="eth1",
            interfaces=_snap_interfaces("eth1", 1_600_000, 350_000),
        )
        # 3. Counter reset (+60s, lower byte counts -> rates must be None)
        db.insert_router_snapshot(
            timestamp=(base + timedelta(seconds=120)).isoformat(),
            router_name="openwrt-lab",
            wan_up=True,
            wan_device="eth1",
            interfaces=_snap_interfaces("eth1", 50_000, 10_000),
        )
        # 4. Normal increment after reset (+60s, +300,000 RX = 40,000 bps, +60,000 TX = 8,000 bps)
        db.insert_router_snapshot(
            timestamp=(base + timedelta(seconds=180)).isoformat(),
            router_name="openwrt-lab",
            wan_up=True,
            wan_device="eth1",
            interfaces=_snap_interfaces("eth1", 350_000, 70_000),
        )
        # 5. Long offline gap (+900s > 600s max gap -> rates must be None)
        db.insert_router_snapshot(
            timestamp=(base + timedelta(seconds=1080)).isoformat(),
            router_name="openwrt-lab",
            wan_up=True,
            wan_device="eth1",
            interfaces=_snap_interfaces("eth1", 9_350_000, 1_070_000),
        )

        status = db.get_router_status()
        history = status["history_24h"]
        assert len(history) == 5

        assert history[0]["wan_rx_bps"] is None
        assert history[0]["wan_tx_bps"] is None

        assert history[1]["wan_rx_bps"] == 80000.0
        assert history[1]["wan_tx_bps"] == 20000.0

        assert history[2]["wan_rx_bps"] is None
        assert history[2]["wan_tx_bps"] is None

        assert history[3]["wan_rx_bps"] == 40000.0
        assert history[3]["wan_tx_bps"] == 8000.0

        assert history[4]["wan_rx_bps"] is None
        assert history[4]["wan_tx_bps"] is None
    finally:
        db.close()
