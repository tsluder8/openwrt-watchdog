from __future__ import annotations

import json
import math
import sqlite3
import statistics
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from app.baselines import (
    EWMA_ALPHA,
    NUM_SLOTS,
    WARMUP_SAMPLES,
    ClientBaseline,
    QuerySpikeBaselineStore,
    SlotStats,
    bucket_id_for_dt,
    compute_spike_threshold,
    compute_z_score,
    hour_of_week_slot,
    slot_for_bucket,
)
from app.db import DEFAULT_APP_SETTINGS, WatchdogDB
from app.rules import QUERY_SPIKE_FLOOR, evaluate_dns_query


def _seed_bucket_queries(
    db: WatchdogDB,
    *,
    bucket_start: datetime,
    count: int,
    client_ip: str = "192.168.1.50",
    client_mac: str | None = "aa:bb:cc:dd:ee:50",
    domain_prefix: str = "app",
) -> None:
    """Insert ``count`` DNS queries spread cleanly inside a single 5-minute bucket."""
    step_s = max(1, 240 // max(1, count))
    for i in range(count):
        ts = (bucket_start + timedelta(seconds=min(290, i * step_s))).isoformat()
        db.insert_dns_query(
            timestamp=ts,
            query_id=f"{int(bucket_start.timestamp())}-{i}",
            client_ip=client_ip,
            client_mac=client_mac,
            query_type="A",
            domain=f"{domain_prefix}-{i % 5}.example.com",
            action="query",
        )


def test_168_hour_of_week_slot_indexing_and_timezone_normalization() -> None:
    # 2026-12-21 is a Monday
    mon_00 = datetime(2026, 12, 21, 0, 0, 0, tzinfo=timezone.utc)
    mon_23 = datetime(2026, 12, 21, 23, 55, 0, tzinfo=timezone.utc)
    tue_00 = datetime(2026, 12, 22, 0, 0, 0, tzinfo=timezone.utc)
    sun_23 = datetime(2026, 12, 27, 23, 55, 0, tzinfo=timezone.utc)

    assert hour_of_week_slot(mon_00) == 0
    assert hour_of_week_slot(mon_23) == 23
    assert hour_of_week_slot(tue_00) == 24
    assert hour_of_week_slot(sun_23) == 167

    # Non-UTC offset converts cleanly into UTC slot
    mst = timezone(timedelta(hours=-7))
    sun_local = datetime(2026, 12, 20, 17, 30, 0, tzinfo=mst)  # == Mon 00:30 UTC
    assert hour_of_week_slot(sun_local) == 0

    # Every hour across a full 7-day week maps uniquely to 0..167 and agrees with bucket_id
    seen_slots: set[int] = set()
    for hour_offset in range(NUM_SLOTS):
        dt = mon_00 + timedelta(hours=hour_offset, minutes=17)
        slot = hour_of_week_slot(dt)
        seen_slots.add(slot)
        assert slot == hour_offset
        assert slot_for_bucket(bucket_id_for_dt(dt)) == slot
    assert len(seen_slots) == NUM_SLOTS

    cb = ClientBaseline("aa:bb:cc:dd:ee:01")
    with pytest.raises(ValueError):
        cb.update_slot(-1, 5)
    with pytest.raises(ValueError):
        cb.update_slot(NUM_SLOTS, 5)


def test_welford_exact_warmup_and_ewma_transition_in_log1p_space() -> None:
    samples = [
        4, 6, 5, 9, 3, 7, 8, 5, 6, 10,
        4, 5, 7, 6, 8, 9, 5, 4, 6, 7,
    ]
    assert len(samples) == WARMUP_SAMPLES

    slot = SlotStats()
    assert slot.phase() == "cold"

    for idx, x in enumerate(samples, start=1):
        slot.update(x)
        logs = [math.log1p(v) for v in samples[:idx]]
        assert slot.count == idx
        assert slot.phase() == "welford"
        assert math.isclose(slot.mean, statistics.mean(logs), rel_tol=1e-12, abs_tol=1e-12)
        if idx >= 2:
            assert math.isclose(
                slot.var, statistics.variance(logs), rel_tol=1e-12, abs_tol=1e-12
            )
        else:
            assert slot.var == 0.0

    # Transition on sample 21 into slow Finch incremental EWMA
    prev_mean = slot.mean
    prev_var = slot.var
    next_x = 40
    next_y = math.log1p(next_x)
    slot.update(next_x)

    expected_delta = next_y - prev_mean
    expected_mean = prev_mean + EWMA_ALPHA * expected_delta
    expected_var = (1.0 - EWMA_ALPHA) * (
        prev_var + EWMA_ALPHA * expected_delta * expected_delta
    )
    assert slot.count == WARMUP_SAMPLES + 1
    assert slot.phase() == "ewma"
    assert math.isclose(slot.mean, expected_mean, rel_tol=1e-12, abs_tol=1e-12)
    assert math.isclose(slot.var, expected_var, rel_tol=1e-12, abs_tol=1e-12)

    # Single massive outlier in EWMA phase moves log1p mean modestly (outlier-resistant)
    before_outlier = slot.baseline_5m
    slot.update(5000)
    assert slot.baseline_5m < before_outlier * 2.0

    # Sustained regime shift gradually tracks toward the new level
    for _ in range(120):
        slot.update(80)
    assert 70.0 <= slot.baseline_5m <= 85.0
    assert slot.var >= 0.0


def test_welford_serialization_roundtrip_preserves_exact_variance_mid_warmup() -> None:
    samples = [3, 12, 5, 8, 15, 4, 7, 11, 9, 6, 10, 14]
    cb1 = ClientBaseline("aa:bb:cc:dd:ee:02")
    for x in samples[:6]:
        cb1.update_slot(42, x)

    raw = cb1.to_compact_json()
    cb2 = ClientBaseline.from_compact_json("aa:bb:cc:dd:ee:02", raw, last_bucket=999)
    for x in samples[6:]:
        cb2.update_slot(42, x)

    logs = [math.log1p(v) for v in samples]
    stats = cb2.slots[42]
    assert stats.count == len(samples)
    assert math.isclose(stats.mean, statistics.mean(logs), rel_tol=1e-12, abs_tol=1e-12)
    assert math.isclose(stats.var, statistics.variance(logs), rel_tol=1e-12, abs_tol=1e-12)


def test_slot_fallback_hierarchy_and_bimodal_sigma_cap() -> None:
    cb = ClientBaseline("aa:bb:cc:dd:ee:03")

    # 1. Cold start
    cold = cb.estimate_for_slot(20)
    assert cold.source == "cold"
    assert cold.phase == "cold"
    assert cold.baseline_5m == 0.0

    # 2. Only Monday 08:00 populated -> Wednesday 15:00 falls back to device_overall
    for x in (20, 22, 18, 25):
        cb.update_slot(8, x)
    overall = cb.estimate_for_slot(2 * 24 + 15)
    assert overall.source == "device_overall"
    assert 18.0 <= overall.baseline_5m <= 25.0

    # 3. Populate Monday & Tuesday 20:00 -> Wednesday 20:00 uses hour_of_day fallback
    for x in (95, 105, 100):
        cb.update_slot(20, x)  # Mon 20:00
        cb.update_slot(24 + 20, x)  # Tue 20:00
    hod = cb.estimate_for_slot(2 * 24 + 20)  # Wed 20:00 (0 exact samples)
    assert hod.source == "hour_of_day"
    assert hod.slot_sample_count == 0
    assert 95.0 <= hod.baseline_5m <= 105.0

    # 4. Once Wednesday 20:00 reaches MIN_SLOT_SAMPLES, exact hour_of_week wins
    for x in (40, 42, 38):
        cb.update_slot(2 * 24 + 20, x)
    exact = cb.estimate_for_slot(2 * 24 + 20)
    assert exact.source == "hour_of_week"
    assert exact.slot_sample_count == 3
    assert 37.0 <= exact.baseline_5m <= 43.0

    # 5. Bimodal slot (alternating 0 and 100) caps sigma so threshold stays sensible
    bimodal = ClientBaseline("aa:bb:cc:dd:ee:04")
    for _ in range(10):
        bimodal.update_slot(14, 0)
        bimodal.update_slot(14, 100)
    est = bimodal.estimate_for_slot(14)
    assert est.log_std > 2.0  # Uncapped bimodal sigma is large
    threshold, _ = compute_spike_threshold(est, spike_floor=60, spike_multiplier=4.0)
    # Stays above normal 100-query wakeups without exploding to thousands
    assert 100 < threshold < 250

    # 6. Naturally bursty slot raises threshold above flat multiplier via log1p variance
    bursty = ClientBaseline("aa:bb:cc:dd:ee:05")
    for x in (30, 180, 45, 220, 50, 200, 40, 190, 35, 210):
        bursty.update_slot(20, x)
    est_bursty = bursty.estimate_for_slot(20)
    bursty_thresh, stat_thresh = compute_spike_threshold(
        est_bursty, spike_floor=60, spike_multiplier=4.0
    )
    assert stat_thresh > est_bursty.baseline_5m * 4.0
    assert bursty_thresh == math.ceil(stat_thresh)


def test_diurnal_time_of_week_query_spike_and_floor_enforcement(tmp_path: Path) -> None:
    db = WatchdogDB(tmp_path / "watchdog.db")
    try:
        db.update_settings({"learning_mode_hours": 0})
        mac = "aa:bb:cc:dd:ee:10"
        ip = "192.168.1.50"
        db.upsert_device(mac, ip, "workstation", "TestVendor")

        # Seed two prior Mondays (Dec 7 & Dec 14, 2026):
        # - Quiet at Monday 03:00 UTC (slot 3): ~2 queries / 5m
        # - Busy at Monday 20:00 UTC (slot 20): ~100 queries / 5m
        for mon_day in (7, 14):
            mon_3am = datetime(2026, 12, mon_day, 3, 0, 0, tzinfo=timezone.utc)
            mon_8pm = datetime(2026, 12, mon_day, 20, 0, 0, tzinfo=timezone.utc)
            for b in range(4):
                _seed_bucket_queries(
                    db,
                    bucket_start=mon_3am + timedelta(minutes=5 * b),
                    count=2,
                    client_ip=ip,
                    client_mac=mac,
                    domain_prefix="idle",
                )
                _seed_bucket_queries(
                    db,
                    bucket_start=mon_8pm + timedelta(minutes=5 * b),
                    count=100,
                    client_ip=ip,
                    client_mac=mac,
                    domain_prefix="evening",
                )

        # Evaluate on Monday Dec 21 at 03:00 UTC (slot 3, quiet hour):
        # 1. Quiet device jumping from 2 -> 10 queries must NOT trigger default floor=200
        eval_3am = datetime(2026, 12, 21, 3, 10, 0, tzinfo=timezone.utc)
        _seed_bucket_queries(
            db,
            bucket_start=eval_3am,
            count=10,
            client_ip=ip,
            client_mac=mac,
            domain_prefix="minor",
        )
        alerts_minor = evaluate_dns_query(
            db,
            {
                "timestamp": (eval_3am + timedelta(seconds=60)).isoformat(),
                "client_ip": ip,
                "client_mac": mac,
                "domain": "minor-check.example.com",
                "action": "query",
                "query_type": "A",
                "rcode": "",
            },
            is_new_domain=False,
        )
        assert not any(a["rule_id"] == "query_spike" for a in alerts_minor)

        # 2. 210 queries at 3 AM DOES trigger query_spike (threshold = floor 200,
        #    even though evening traffic is 100/5m!)
        _seed_bucket_queries(
            db,
            bucket_start=eval_3am,
            count=200,
            client_ip=ip,
            client_mac=mac,
            domain_prefix="nightburst",
        )
        alerts_3am = evaluate_dns_query(
            db,
            {
                "timestamp": (eval_3am + timedelta(seconds=250)).isoformat(),
                "client_ip": ip,
                "client_mac": mac,
                "domain": "nightburst-trigger.example.com",
                "action": "query",
                "query_type": "A",
                "rcode": "",
            },
            is_new_domain=False,
        )
        spike_3am = [a for a in alerts_3am if a["rule_id"] == "query_spike"]
        assert len(spike_3am) == 1
        ev = spike_3am[0]["evidence"]
        assert ev["hour_of_week_slot"] == 3
        assert ev["baseline_source"] == "hour_of_week"
        assert ev["threshold"] == 200
        assert ev["baseline_5m"] < 5.0
        assert ev["z_score"] is not None and ev["z_score"] > 5.0

        # 3. On Monday Dec 21 at 20:00 UTC (slot 20, busy hour):
        #    250 queries in 5m exceeds the 200 floor, yet is normal evening traffic -> NO query_spike alert!
        eval_8pm = datetime(2026, 12, 21, 20, 10, 0, tzinfo=timezone.utc)
        _seed_bucket_queries(
            db,
            bucket_start=eval_8pm,
            count=250,
            client_ip=ip,
            client_mac=mac,
            domain_prefix="stream",
        )
        alerts_8pm_normal = evaluate_dns_query(
            db,
            {
                "timestamp": (eval_8pm + timedelta(seconds=250)).isoformat(),
                "client_ip": ip,
                "client_mac": mac,
                "domain": "stream-normal.example.com",
                "action": "query",
                "query_type": "A",
                "rcode": "",
            },
            is_new_domain=False,
        )
        assert not any(a["rule_id"] == "query_spike" for a in alerts_8pm_normal)

        # 4. Lowering query_spike_floor allows a small quiet-device jump to alert
        quiet_mac = "aa:bb:cc:dd:ee:11"
        quiet_ip = "192.168.1.51"
        db.upsert_device(quiet_mac, quiet_ip, "iot-sensor", "TestVendor")
        db.update_settings({"query_spike_floor": 10})
        _seed_bucket_queries(
            db,
            bucket_start=eval_8pm - timedelta(hours=1),
            count=1,
            client_ip=quiet_ip,
            client_mac=quiet_mac,
            domain_prefix="ping",
        )
        _seed_bucket_queries(
            db,
            bucket_start=eval_8pm,
            count=10,
            client_ip=quiet_ip,
            client_mac=quiet_mac,
            domain_prefix="ping",
        )
        alerts_floor = evaluate_dns_query(
            db,
            {
                "timestamp": (eval_8pm + timedelta(seconds=260)).isoformat(),
                "client_ip": quiet_ip,
                "client_mac": quiet_mac,
                "domain": "ping-floor.example.com",
                "action": "query",
                "query_type": "A",
                "rcode": "",
            },
            is_new_domain=False,
        )
        assert any(a["rule_id"] == "query_spike" for a in alerts_floor)
    finally:
        db.close()


def test_offline_gap_immunity_active_zero_buckets_and_no_self_contamination(
    tmp_path: Path,
) -> None:
    db = WatchdogDB(tmp_path / "watchdog.db")
    try:
        mac = "aa:bb:cc:dd:ee:20"
        ip = "192.168.1.60"
        mon_10 = datetime(2026, 12, 21, 10, 0, 0, tzinfo=timezone.utc)

        # Seed 3 active buckets on Monday 10:00..10:15 with 50 queries each
        for b in range(3):
            _seed_bucket_queries(
                db,
                bucket_start=mon_10 + timedelta(minutes=5 * b),
                count=50,
                client_ip=ip,
                client_mac=mac,
                domain_prefix="active",
            )

        # Simulate 18-hour ThinkPad sleep/offline gap (no dns_queries, no router_snapshots)
        # Wake up Tuesday 04:15 UTC and evaluate
        tue_0415 = mon_10 + timedelta(hours=18, minutes=15)
        est_after_sleep = db.query_baselines.evaluate_client(
            client_key=mac,
            client_mac=mac,
            client_ip=ip,
            timestamp_iso=tue_0415.isoformat(),
        )
        client_state = db.query_baselines.get_client_baseline(mac)
        # Only the 3 active buckets should have been absorbed (NOT 216 offline buckets!)
        assert client_state.total_samples == 3
        assert client_state.slots[10].count == 3
        assert math.isclose(client_state.slots[10].baseline_5m, 50.0, rel_tol=1e-6)
        assert est_after_sleep.source == "device_overall"

        # Now collector IS online for 3 quiet buckets on Tuesday 04:15..04:30
        # (router_snapshots arrive, but this client sends 0 queries)
        for b in range(3):
            db.insert_router_snapshot(
                timestamp=(tue_0415 + timedelta(minutes=5 * b, seconds=30)).isoformat(),
                router_name="main",
            )

        # Advance 25 minutes so those 3 quiet collector-active buckets are completed
        tue_0440 = tue_0415 + timedelta(minutes=25)
        db.query_baselines.evaluate_client(
            client_key=mac,
            client_mac=mac,
            client_ip=ip,
            timestamp_iso=tue_0440.isoformat(),
        )
        # Slot 28 (Tue 04:00 UTC) absorbed the 3 collector-active zero buckets
        tue_slot = hour_of_week_slot(tue_0415)
        assert client_state.slots[tue_slot].count == 3
        assert client_state.slots[tue_slot].baseline_5m == 0.0
        # Meanwhile Monday 10:00 (slot 10) remains untouched at 50.0!
        assert math.isclose(client_state.slots[10].baseline_5m, 50.0, rel_tol=1e-6)

        # Self-contamination guard across a 5-minute boundary:
        # Spike begins at 04:44:30 (40 queries) and continues at 04:45:10 (40 queries).
        # At 04:45:10, bucket 04:40..04:45 overlaps the 5m window [04:40:10, 04:45:10]
        # and MUST NOT be absorbed yet.
        b_0440 = datetime(2026, 12, 22, 4, 40, 0, tzinfo=timezone.utc)
        _seed_bucket_queries(
            db,
            bucket_start=b_0440 + timedelta(minutes=4, seconds=20),
            count=15,
            client_ip=ip,
            client_mac=mac,
            domain_prefix="splitspike",
        )
        before_samples = client_state.slots[tue_slot].count
        db.query_baselines.evaluate_client(
            client_key=mac,
            client_mac=mac,
            client_ip=ip,
            timestamp_iso=datetime(2026, 12, 22, 4, 45, 10, tzinfo=timezone.utc).isoformat(),
        )
        # Bucket 04:40..04:45 was NOT absorbed into tue_slot at 04:45:10
        assert client_state.slots[tue_slot].count == before_samples
        assert client_state.slots[tue_slot].baseline_5m == 0.0
    finally:
        db.close()


def test_batched_periodic_flush_and_restart_reload_without_double_counting(
    tmp_path: Path,
) -> None:
    db_path = tmp_path / "watchdog.db"
    fake_now = [1000.0]

    def _clock() -> float:
        return fake_now[0]

    db1 = WatchdogDB(db_path)
    try:
        db1.query_baselines = QuerySpikeBaselineStore(
            db1,
            flush_interval_seconds=3600.0,
            flush_max_updates=50,
            clock=_clock,
        )
        mac = "aa:bb:cc:dd:ee:30"
        ip = "192.168.1.70"
        t0 = datetime(2026, 12, 21, 14, 0, 0, tzinfo=timezone.utc)

        # Seed 4 completed buckets (14:00..14:20)
        for b in range(4):
            _seed_bucket_queries(
                db1,
                bucket_start=t0 + timedelta(minutes=5 * b),
                count=20 + b * 2,
                client_ip=ip,
                client_mac=mac,
                domain_prefix="steady",
            )

        # Evaluate 50 queries inside bucket 14:30..14:35:
        # Must NOT flush on every DNS query (flush_count stays 0; DB table still empty)
        eval_ts = (t0 + timedelta(minutes=30)).isoformat()
        for _ in range(50):
            db1.query_baselines.evaluate_client(
                client_key=mac,
                client_mac=mac,
                client_ip=ip,
                timestamp_iso=eval_ts,
            )
        assert db1.query_baselines.flush_count == 0
        assert db1.query_baselines.dirty_count == 1
        assert db1.list_query_spike_baselines() == []

        # Advance clock by 30 minutes (< 1 hour) and one more bucket: still no flush
        fake_now[0] += 1800.0
        _seed_bucket_queries(
            db1,
            bucket_start=t0 + timedelta(minutes=25),
            count=24,
            client_ip=ip,
            client_mac=mac,
            domain_prefix="steady2",
        )
        db1.query_baselines.evaluate_client(
            client_key=mac,
            client_mac=mac,
            client_ip=ip,
            timestamp_iso=(t0 + timedelta(minutes=35)).isoformat(),
        )
        assert db1.query_baselines.flush_count == 0

        # Advance clock past 1 hour -> next bucket evaluation triggers periodic flush
        fake_now[0] += 1805.0
        _seed_bucket_queries(
            db1,
            bucket_start=t0 + timedelta(minutes=30),
            count=22,
            client_ip=ip,
            client_mac=mac,
            domain_prefix="steady3",
        )
        db1.query_baselines.evaluate_client(
            client_key=mac,
            client_mac=mac,
            client_ip=ip,
            timestamp_iso=(t0 + timedelta(minutes=40)).isoformat(),
        )
        assert db1.query_baselines.flush_count == 1
        assert db1.query_baselines.dirty_count == 0
        persisted = db1.list_query_spike_baselines()
        assert len(persisted) == 1
        assert persisted[0]["client_key"] == mac

        # Add one more un-flushed update and verify db.close() flushes it cleanly
        _seed_bucket_queries(
            db1,
            bucket_start=t0 + timedelta(minutes=35),
            count=26,
            client_ip=ip,
            client_mac=mac,
            domain_prefix="steady4",
        )
        db1.query_baselines.evaluate_client(
            client_key=mac,
            client_mac=mac,
            client_ip=ip,
            timestamp_iso=(t0 + timedelta(minutes=45)).isoformat(),
        )
        assert db1.query_baselines.dirty_count == 1
        expected_slot = hour_of_week_slot(t0)
        expected_count = db1.query_baselines.get_client_baseline(mac).slots[expected_slot].count
        expected_mean = db1.query_baselines.get_client_baseline(mac).slots[expected_slot].mean
        expected_last_bucket = db1.query_baselines.get_client_baseline(mac).last_bucket
    finally:
        db1.close()

    # Reopen DB (simulating collector restart): state reloads cleanly with zero double-counting
    db2 = WatchdogDB(db_path)
    try:
        reloaded = db2.query_baselines.evaluate_client(
            client_key=mac,
            client_mac=mac,
            client_ip=ip,
            timestamp_iso=(t0 + timedelta(minutes=45)).isoformat(),
        )
        client2 = db2.query_baselines.get_client_baseline(mac)
        assert client2.last_bucket == expected_last_bucket
        assert client2.slots[expected_slot].count == expected_count
        assert math.isclose(reloaded.log_mean, expected_mean, rel_tol=1e-12, abs_tol=1e-12)

        # Retention pruning keeps query_spike_baselines intact even when old dns_queries are purged
        db2.prune_old_records(14)
        assert db2.load_query_spike_baseline(mac) is not None

        # Deleting a device removes its baseline row and evicts memory cache
        db2.upsert_device(mac, ip, "dev", "TestVendor")
        assert db2.delete_device(mac) is True
        assert db2.load_query_spike_baseline(mac) is None
        assert db2.query_baselines.get_client_baseline(mac).total_samples == 0
    finally:
        db2.close()


def test_batch_size_threshold_triggers_flush(tmp_path: Path) -> None:
    db = WatchdogDB(tmp_path / "watchdog.db")
    try:
        db.query_baselines = QuerySpikeBaselineStore(
            db,
            flush_interval_seconds=86400.0,  # Very long interval; force flush via batch count
            flush_max_updates=5,
        )
        mac = "aa:bb:cc:dd:ee:31"
        ip = "192.168.1.71"
        t0 = datetime(2026, 12, 21, 9, 0, 0, tzinfo=timezone.utc)
        for b in range(6):
            _seed_bucket_queries(
                db,
                bucket_start=t0 + timedelta(minutes=5 * b),
                count=15,
                client_ip=ip,
                client_mac=mac,
                domain_prefix="batch",
            )
        # Absorbing 6 completed buckets exceeds flush_max_updates=5 -> flushes once
        db.query_baselines.evaluate_client(
            client_key=mac,
            client_mac=mac,
            client_ip=ip,
            timestamp_iso=(t0 + timedelta(minutes=40)).isoformat(),
        )
        assert db.query_baselines.flush_count == 1
        assert db.load_query_spike_baseline(mac) is not None
    finally:
        db.close()


def test_backwards_compatible_schema_migration_and_corrupt_json_resilience(
    tmp_path: Path,
) -> None:
    db_path = tmp_path / "legacy.db"

    # Build a legacy DB without query_spike_baselines (simulating pre-Issue-#6 install)
    conn = sqlite3.connect(str(db_path))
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
        CREATE TABLE dns_queries (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT NOT NULL,
            query_id TEXT NOT NULL DEFAULT '',
            client_ip TEXT NOT NULL,
            client_mac TEXT,
            query_type TEXT NOT NULL DEFAULT '',
            domain TEXT NOT NULL,
            action TEXT NOT NULL DEFAULT 'query',
            rcode TEXT NOT NULL DEFAULT '',
            domain_tag TEXT NOT NULL DEFAULT '',
            upstream_or_reply TEXT NOT NULL DEFAULT '',
            raw_line TEXT NOT NULL DEFAULT ''
        );
        CREATE TABLE alerts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            created_at TEXT NOT NULL,
            last_seen_at TEXT NOT NULL DEFAULT '',
            hit_count INTEGER NOT NULL DEFAULT 1,
            severity TEXT NOT NULL,
            rule_id TEXT NOT NULL,
            title TEXT NOT NULL,
            summary TEXT NOT NULL,
            client_mac TEXT,
            client_ip TEXT,
            evidence_json TEXT NOT NULL DEFAULT '{}',
            status TEXT NOT NULL DEFAULT 'open'
        );
        """
    )
    t0 = datetime(2026, 12, 21, 16, 0, 0, tzinfo=timezone.utc)
    for b in range(4):
        for i in range(12):
            ts = (t0 + timedelta(minutes=5 * b, seconds=i * 5)).isoformat()
            conn.execute(
                """
                INSERT INTO dns_queries (timestamp, client_ip, client_mac, query_type, domain, action)
                VALUES (?, ?, ?, 'A', ?, 'query')
                """,
                (ts, "192.168.1.80", "aa:bb:cc:dd:ee:80", f"legacy-{i}.example.com"),
            )
    conn.commit()
    conn.close()

    # Open with WatchdogDB: schema migrates cleanly and backfills historical buckets
    db = WatchdogDB(db_path)
    try:
        est = db.query_baselines.evaluate_client(
            client_key="aa:bb:cc:dd:ee:80",
            client_mac="aa:bb:cc:dd:ee:80",
            client_ip="192.168.1.80",
            timestamp_iso=(t0 + timedelta(minutes=30)).isoformat(),
        )
        assert est.source == "hour_of_week"
        assert est.slot == 16
        assert est.slot_sample_count == 4
        assert math.isclose(est.baseline_5m, 12.0, rel_tol=1e-6)

        # Corrupt JSON in SQLite degrades safely without raising
        db.save_query_spike_baselines([("corrupt-client", "{not-valid-json", 123)])
        loaded = db.query_baselines.get_client_baseline("corrupt-client")
        assert loaded.total_samples == 0
        assert loaded.last_bucket == 123

        # Invalid slot entries inside JSON are skipped safely
        bad_payload = json.dumps({"999": [5, 1.0, 0.1], "bad": [1, 1.0, 0.1], "5": [-1, 1.0, 0.1], "6": [3, 2.0, 0.25]})
        cb = ClientBaseline.from_compact_json("partial", bad_payload)
        assert list(cb.slots.keys()) == [6]
        assert compute_z_score(cb.estimate_for_slot(6), 20) is not None
    finally:
        db.close()


def test_cold_baseline_default_floor_200_and_saved_setting_preserved(
    tmp_path: Path,
) -> None:
    assert QUERY_SPIKE_FLOOR == 200
    assert DEFAULT_APP_SETTINGS["query_spike_floor"] == 200

    db_path = tmp_path / "watchdog.db"
    db = WatchdogDB(db_path)
    try:
        assert db.get_settings()["query_spike_floor"] == 200
        db.update_settings({"learning_mode_hours": 0})
        mac = "aa:bb:cc:dd:ee:99"
        ip = "192.168.1.99"
        db.upsert_device(mac, ip, "wakeup-laptop", "TestVendor")

        # Keep all queries inside one 5-minute bucket so baseline remains cold (0 samples)
        t0 = datetime(2026, 12, 21, 12, 0, 0, tzinfo=timezone.utc)

        def _insert_range(start_idx: int, end_idx: int) -> None:
            for i in range(start_idx, end_idx):
                db.insert_dns_query(
                    timestamp=(t0 + timedelta(seconds=i)).isoformat(),
                    query_id=f"cold-{i}",
                    client_ip=ip,
                    client_mac=mac,
                    query_type="A",
                    domain=f"wake-{i % 5}.example.com",
                    action="query",
                )

        def _eval_at(offset_s: int) -> list[dict]:
            return evaluate_dns_query(
                db,
                {
                    "timestamp": (t0 + timedelta(seconds=offset_s)).isoformat(),
                    "client_ip": ip,
                    "client_mac": mac,
                    "domain": "wake-check.example.com",
                    "action": "query",
                    "query_type": "A",
                    "rcode": "",
                },
                is_new_domain=False,
            )

        # 60, 180, and 199 queries on a cold baseline must NOT trigger default floor=200
        _insert_range(0, 60)
        assert not any(a["rule_id"] == "query_spike" for a in _eval_at(60))

        _insert_range(60, 180)
        assert not any(a["rule_id"] == "query_spike" for a in _eval_at(180))

        _insert_range(180, 199)
        assert not any(a["rule_id"] == "query_spike" for a in _eval_at(199))

        # 200 queries on a cold baseline DOES trigger query_spike with threshold=200
        _insert_range(199, 200)
        alerts_200 = _eval_at(200)
        spikes = [a for a in alerts_200 if a["rule_id"] == "query_spike"]
        assert len(spikes) == 1
        assert spikes[0]["evidence"]["threshold"] == 200
        assert spikes[0]["evidence"]["query_count_5m"] == 200
        assert spikes[0]["evidence"]["baseline_source"] == "cold"
    finally:
        db.close()

    # Backwards compatibility: existing DB without saved query_spike_floor inherits 200
    db_reopen = WatchdogDB(db_path)
    try:
        assert db_reopen.get_settings()["query_spike_floor"] == 200
        # Explicitly saved floor in app_settings is preserved across restarts
        db_reopen.update_settings({"query_spike_floor": 60})
    finally:
        db_reopen.close()

    db_saved = WatchdogDB(db_path)
    try:
        assert db_saved.get_settings()["query_spike_floor"] == 60
    finally:
        db_saved.close()
