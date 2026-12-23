from __future__ import annotations

from dataclasses import replace
from datetime import timedelta
from pathlib import Path

from app.config import DEFAULT_WAN_PROBE_TARGETS, Settings
from app.db import WatchdogDB, utc_now
from app.main import create_app

NEW = "192.0.2.10:443"
OLD = "192.0.2.53:53"


def _probe(target: str, minutes_ago: float, ok: bool = True, ms: float = 10.0) -> dict:
    return {
        "timestamp": (utc_now() - timedelta(minutes=minutes_ago)).isoformat(),
        "target": target,
        "success": ok,
        "latency_ms": ms if ok else None,
        "error": "" if ok else "timeout",
    }


def test_retired_targets_do_not_mask_an_outage(tmp_path: Path) -> None:
    db = WatchdogDB(tmp_path / "w.db")
    try:
        db.insert_wan_probes([_probe(OLD, 3, ms=1.0), _probe(NEW, 2), _probe(NEW, 1, ok=False)])
        assert {t["target"] for t in db.get_wan_probe_summary()["targets"]} == {NEW, OLD}

        db.active_wan_probe_targets = (NEW,)
        summary = db.get_wan_probe_summary()
        assert [t["target"] for t in summary["targets"]] == [NEW]
        target = summary["targets"][0]
        assert target["latest_success"] is False
        assert target["latest_latency_ms"] is None
        assert target["avg_latency_ms"] == 10.0
        assert summary["overall_uptime_pct"] == 50.0
        assert summary["avg_latency_ms"] == 10.0
        assert [r["success"] for r in summary["recent"]] == [True, False]

        db.active_wan_probe_targets = ("192.0.2.99:443",)
        assert db.get_wan_probe_summary()["targets"] == []
    finally:
        db.close()


def test_summary_covers_the_whole_window(tmp_path: Path) -> None:
    db = WatchdogDB(tmp_path / "w.db")
    try:
        # Two targets once a minute for 23h; only the oldest hour failed.
        db.insert_wan_probes(
            [
                _probe(target, minute, ok=minute <= 22 * 60)
                for minute in range(23 * 60, 0, -1)
                for target in (NEW, "198.51.100.10:443")
            ]
        )
        summary = db.get_wan_probe_summary(hours=24)
        assert [t["sample_count"] for t in summary["targets"]] == [1380, 1380]
        assert summary["overall_uptime_pct"] == round(22 / 23 * 100, 2)
        assert len(summary["recent"]) == 60
    finally:
        db.close()


def test_app_sets_active_targets_only_when_probing(tmp_path: Path) -> None:
    base = replace(Settings.from_env(), db_path=tmp_path / "a.db")
    on = create_app(replace(base, enable_wan_probe=True))
    assert on.state.db.active_wan_probe_targets == DEFAULT_WAN_PROBE_TARGETS
    off = create_app(replace(base, enable_wan_probe=False))
    assert off.state.db.active_wan_probe_targets == ()
