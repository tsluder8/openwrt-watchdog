from __future__ import annotations

import threading
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from app.cache import SingleFlightTTLCache
from app.config import Settings
from app.db import WatchdogDB
from app.main import (
    create_app,
    create_ingest_app,
)


class FakeClock:
    """Deterministic monotonic clock for unit and integration tests."""

    def __init__(self, start: float = 100.0) -> None:
        self._now = float(start)
        self._lock = threading.Lock()

    def __call__(self) -> float:
        with self._lock:
            return self._now

    def advance(self, seconds: float) -> float:
        with self._lock:
            self._now += float(seconds)
            return self._now


def _make_settings(
    tmp_path: Path,
    *,
    db_name: str = "watchdog.db",
    read_cache_ttl_seconds: float = 5.0,
    ingest_token: str = "",
) -> Settings:
    repo_root = Path(__file__).resolve().parents[2]
    return Settings(
        db_path=tmp_path / db_name,
        syslog_host="127.0.0.1",
        syslog_port=0,
        enable_syslog=False,
        retention_days=14,
        repo_root=repo_root,
        frontend_dist=tmp_path / "nonexistent-dist",
        api_base_url="http://localhost:8080",
        webhook_url="",
        ingest_token=ingest_token,
        enable_wan_probe=False,
        read_cache_ttl_seconds=read_cache_ttl_seconds,
    )


# ---------------------------------------------------------------------------
# 1. Unit tests for SingleFlightTTLCache
# ---------------------------------------------------------------------------


def test_cache_hit_within_ttl_and_expiry_after_ttl() -> None:
    clock = FakeClock(1000.0)
    cache = SingleFlightTTLCache(ttl_seconds=5.0, clock=clock)
    calls = 0

    def loader() -> dict[str, int]:
        nonlocal calls
        calls += 1
        return {"version": calls}

    first = cache.get_or_load("overview", loader)
    assert first == {"version": 1}
    assert calls == 1

    # Within TTL -> hit
    clock.advance(4.99)
    second = cache.get_or_load("overview", loader)
    assert second == {"version": 1}
    assert calls == 1

    # Exact expiry boundary -> expired, reloads
    clock.advance(0.01)
    third = cache.get_or_load("overview", loader)
    assert third == {"version": 2}
    assert calls == 2

    stats = cache.stats()
    assert stats["hits"] == 1
    assert stats["misses"] == 2
    assert stats["entries"] == 1
    assert stats["inflight"] == 0


def test_cache_handles_none_and_falsy_values() -> None:
    clock = FakeClock()
    cache = SingleFlightTTLCache(ttl_seconds=5.0, clock=clock)
    calls = 0

    def load_none() -> None:
        nonlocal calls
        calls += 1
        return None

    assert cache.get_or_load("empty-none", load_none) is None
    assert cache.get_or_load("empty-none", load_none) is None
    assert calls == 1

    list_calls = 0

    def load_empty_list() -> list[Any]:
        nonlocal list_calls
        list_calls += 1
        return []

    assert cache.get_or_load("empty-list", load_empty_list) == []
    assert cache.get_or_load("empty-list", load_empty_list) == []
    assert list_calls == 1


def test_cache_zero_ttl_disables_caching() -> None:
    clock = FakeClock()
    cache = SingleFlightTTLCache(ttl_seconds=0.0, clock=clock)
    calls = 0

    def loader() -> int:
        nonlocal calls
        calls += 1
        return calls

    assert cache.get_or_load("k", loader) == 1
    assert cache.get_or_load("k", loader) == 2
    assert cache.stats()["entries"] == 0

    # Per-call ttl_seconds=0 also bypasses cache even when default TTL > 0
    enabled = SingleFlightTTLCache(ttl_seconds=10.0, clock=clock)
    assert enabled.get_or_load("k", loader, ttl_seconds=0.0) == 3
    assert enabled.get_or_load("k", loader, ttl_seconds=0.0) == 4
    assert enabled.stats()["entries"] == 0


def test_cache_max_entries_eviction() -> None:
    clock = FakeClock(10.0)
    cache = SingleFlightTTLCache(ttl_seconds=5.0, max_entries=2, clock=clock)

    cache.get_or_load("k1", lambda: 1)
    clock.advance(1.0)
    cache.get_or_load("k2", lambda: 2)
    clock.advance(1.0)
    # Adding k3 should evict oldest-expiring k1
    cache.get_or_load("k3", lambda: 3)

    assert cache.stats()["entries"] == 2
    k1_reloaded = False

    def reload_k1() -> int:
        nonlocal k1_reloaded
        k1_reloaded = True
        return 10

    assert cache.get_or_load("k1", reload_k1) == 10
    assert k1_reloaded is True


def test_single_flight_coalesces_concurrent_callers_for_same_key() -> None:
    cache = SingleFlightTTLCache(ttl_seconds=10.0)
    loader_started = threading.Event()
    release_loader = threading.Event()
    loader_calls = 0
    loader_lock = threading.Lock()

    def slow_loader() -> dict[str, Any]:
        nonlocal loader_calls
        with loader_lock:
            loader_calls += 1
        loader_started.set()
        assert release_loader.wait(timeout=5.0)
        return {"payload": "shared", "count": 42}

    num_callers = 10
    start_barrier = threading.Barrier(num_callers)

    def worker() -> dict[str, Any]:
        start_barrier.wait(timeout=5.0)
        return cache.get_or_load("analytics:24h", slow_loader)

    with ThreadPoolExecutor(max_workers=num_callers) as pool:
        futures = [pool.submit(worker) for _ in range(num_callers)]
        assert loader_started.wait(timeout=5.0)
        # Wait until all other callers have queued onto the single-flight leader
        deadline = threading.Event()
        for _ in range(200):
            if cache.stats()["coalesced"] == num_callers - 1:
                break
            deadline.wait(0.005)
        release_loader.set()
        results = [f.result(timeout=5.0) for f in futures]

    assert loader_calls == 1
    assert all(r == {"payload": "shared", "count": 42} for r in results)
    stats = cache.stats()
    assert stats["misses"] == 1
    assert stats["coalesced"] == num_callers - 1
    assert stats["inflight"] == 0
    assert stats["entries"] == 1


def test_single_flight_different_keys_do_not_block_each_other() -> None:
    cache = SingleFlightTTLCache(ttl_seconds=10.0)
    key_a_started = threading.Event()
    release_key_a = threading.Event()

    def slow_a() -> str:
        key_a_started.set()
        assert release_key_a.wait(timeout=5.0)
        return "value-a"

    with ThreadPoolExecutor(max_workers=2) as pool:
        fut_a = pool.submit(cache.get_or_load, "key-a", slow_a)
        assert key_a_started.wait(timeout=5.0)

        # Unrelated key must complete immediately while key-a is still in flight
        res_b = cache.get_or_load("key-b", lambda: "value-b")
        assert res_b == "value-b"

        release_key_a.set()
        assert fut_a.result(timeout=5.0) == "value-a"


def test_single_flight_never_caches_exceptions_and_wakes_waiters_cleanly() -> None:
    cache = SingleFlightTTLCache(ttl_seconds=10.0)
    loader_started = threading.Event()
    release_loader = threading.Event()
    attempts = 0
    attempts_lock = threading.Lock()

    def flaky_loader() -> str:
        nonlocal attempts
        with attempts_lock:
            attempts += 1
            cur = attempts
        if cur == 1:
            loader_started.set()
            assert release_loader.wait(timeout=5.0)
            raise RuntimeError("transient sqlite lock")
        return f"recovered-{cur}"

    num_callers = 6
    barrier = threading.Barrier(num_callers)

    def worker() -> str:
        barrier.wait(timeout=5.0)
        return cache.get_or_load("timeline:24h", flaky_loader)

    with ThreadPoolExecutor(max_workers=num_callers) as pool:
        futures = [pool.submit(worker) for _ in range(num_callers)]
        assert loader_started.wait(timeout=5.0)
        wait_evt = threading.Event()
        for _ in range(200):
            if cache.stats()["coalesced"] == num_callers - 1:
                break
            wait_evt.wait(0.005)
        release_loader.set()

        errors = []
        for fut in futures:
            with pytest.raises(RuntimeError, match="transient sqlite lock") as exc_info:
                fut.result(timeout=5.0)
            errors.append(exc_info.value)

    assert len(errors) == num_callers
    assert attempts == 1
    stats = cache.stats()
    assert stats["errors"] == 1
    assert stats["entries"] == 0
    assert stats["inflight"] == 0

    # Subsequent call must retry cleanly and cache the recovered result
    assert cache.get_or_load("timeline:24h", flaky_loader) == "recovered-2"
    assert cache.get_or_load("timeline:24h", flaky_loader) == "recovered-2"
    assert attempts == 2
    assert cache.stats()["entries"] == 1


def test_targeted_invalidation_and_inflight_race_safety() -> None:
    clock = FakeClock(50.0)
    cache = SingleFlightTTLCache(ttl_seconds=10.0, clock=clock)

    cache.get_or_load("overview", lambda: "ov-1")
    cache.get_or_load("analytics:1h", lambda: "an-1h-1")
    cache.get_or_load("analytics:24h", lambda: "an-24h-1")
    cache.get_or_load("timeline:24h", lambda: "tl-24h-1")

    assert cache.invalidate("overview") == 1
    assert cache.invalidate("nonexistent") == 0
    assert cache.invalidate_prefix("") == 0
    assert cache.invalidate_prefix("analytics:") == 2

    # timeline:24h was NOT invalidated
    assert cache.get_or_load("timeline:24h", lambda: "tl-24h-2") == "tl-24h-1"
    # overview and analytics:* reload fresh values
    assert cache.get_or_load("overview", lambda: "ov-2") == "ov-2"
    assert cache.get_or_load("analytics:24h", lambda: "an-24h-2") == "an-24h-2"

    assert cache.clear() == 3
    assert cache.stats()["entries"] == 0

    # Race-safety: an in-flight load invalidated mid-flight must NOT poison cache
    in_flight_entered = threading.Event()
    release_stale = threading.Event()

    def stale_loader() -> str:
        in_flight_entered.set()
        assert release_stale.wait(timeout=5.0)
        return "stale-v1"

    with ThreadPoolExecutor(max_workers=2) as pool:
        stale_fut = pool.submit(cache.get_or_load, "overview", stale_loader)
        assert in_flight_entered.wait(timeout=5.0)

        # Mutation invalidates while stale_loader is still running
        assert cache.invalidate("overview") == 1

        # A post-mutation caller starts a fresh load and caches "fresh-v2"
        fresh_val = cache.get_or_load("overview", lambda: "fresh-v2")
        assert fresh_val == "fresh-v2"

        # Now release stale_loader: it returns its own value but does NOT overwrite fresh-v2
        release_stale.set()
        assert stale_fut.result(timeout=5.0) == "stale-v1"

    assert cache.get_or_load("overview", lambda: "unexpected-v3") == "fresh-v2"


# ---------------------------------------------------------------------------
# 2. FastAPI integration tests
# ---------------------------------------------------------------------------


def test_endpoints_cache_within_ttl_and_expire_after_ttl(tmp_path: Path) -> None:
    clock = FakeClock(500.0)
    app = create_app(_make_settings(tmp_path, read_cache_ttl_seconds=6.0))
    app.state.read_cache = SingleFlightTTLCache(ttl_seconds=6.0, clock=clock)
    db: WatchdogDB = app.state.db

    counts = {"overview": 0, "timeline": 0, "analytics": 0}
    orig_overview = db.get_overview
    orig_timeline = db.get_timeline
    orig_analytics = db.get_analytics

    def counted_overview() -> dict[str, Any]:
        counts["overview"] += 1
        return orig_overview()

    def counted_timeline(range_key: str = "24h") -> list[dict[str, Any]]:
        counts["timeline"] += 1
        return orig_timeline(range_key)

    def counted_analytics(range_key: str = "24h") -> dict[str, Any]:
        counts["analytics"] += 1
        return orig_analytics(range_key)

    db.get_overview = counted_overview  # type: ignore[method-assign]
    db.get_timeline = counted_timeline  # type: ignore[method-assign]
    db.get_analytics = counted_analytics  # type: ignore[method-assign]

    with TestClient(app) as client:
        assert client.get("/api/overview").status_code == 200
        assert client.get("/api/overview").status_code == 200
        assert counts["overview"] == 1

        # Distinct timeline/analytics ranges use independent cache keys
        assert client.get("/api/timeline?range=24h").status_code == 200
        assert client.get("/api/timeline?range=24h").status_code == 200
        assert client.get("/api/timeline?range=1h").status_code == 200
        assert counts["timeline"] == 2

        assert client.get("/api/analytics?range=24h").status_code == 200
        assert client.get("/api/analytics?range=24h").status_code == 200
        assert client.get("/api/analytics?range=7d").status_code == 200
        assert counts["analytics"] == 2

        # Advance past TTL -> all cached keys expire and reload
        clock.advance(6.1)
        assert client.get("/api/overview").status_code == 200
        assert client.get("/api/timeline?range=24h").status_code == 200
        assert client.get("/api/analytics?range=24h").status_code == 200
        assert counts["overview"] == 2
        assert counts["timeline"] == 3
        assert counts["analytics"] == 3


def test_endpoint_concurrent_single_flight_and_exception_recovery(
    tmp_path: Path,
) -> None:
    app = create_app(_make_settings(tmp_path, read_cache_ttl_seconds=10.0))
    db: WatchdogDB = app.state.db
    orig_analytics = db.get_analytics

    started = threading.Event()
    release = threading.Event()
    calls = 0
    calls_lock = threading.Lock()
    should_fail = True

    def controlled_analytics(range_key: str = "24h") -> dict[str, Any]:
        nonlocal calls
        with calls_lock:
            calls += 1
        if should_fail:
            raise RuntimeError("simulated db error")
        started.set()
        assert release.wait(timeout=5.0)
        return orig_analytics(range_key)

    db.get_analytics = controlled_analytics  # type: ignore[method-assign]

    with TestClient(app, raise_server_exceptions=False) as client:
        # 1) Failing request must not poison the cache
        err_resp = client.get("/api/analytics?range=24h")
        assert err_resp.status_code == 500
        assert calls == 1
        assert app.state.read_cache.stats()["entries"] == 0
        assert app.state.read_cache.stats()["inflight"] == 0

        # 2) Recover and fire concurrent requests against the same key
        should_fail = False
        num_threads = 5
        barrier = threading.Barrier(num_threads)

        def fetch() -> tuple[int, dict[str, Any]]:
            barrier.wait(timeout=5.0)
            r = client.get("/api/analytics?range=24h")
            return r.status_code, r.json()

        with ThreadPoolExecutor(max_workers=num_threads) as pool:
            futs = [pool.submit(fetch) for _ in range(num_threads)]
            assert started.wait(timeout=5.0)
            wait_evt = threading.Event()
            for _ in range(200):
                if app.state.read_cache.stats()["coalesced"] == num_threads - 1:
                    break
                wait_evt.wait(0.005)
            release.set()
            responses = [f.result(timeout=5.0) for f in futs]

        assert all(code == 200 for code, _ in responses)
        first_body = responses[0][1]
        assert all(body == first_body for _, body in responses)
        # Only 1 failed call + 1 coalesced successful call
        assert calls == 2


def test_mutations_invalidate_affected_read_cache_keys(tmp_path: Path) -> None:
    clock = FakeClock(1000.0)
    app = create_app(_make_settings(tmp_path, read_cache_ttl_seconds=60.0))
    app.state.read_cache = SingleFlightTTLCache(ttl_seconds=60.0, clock=clock)
    db: WatchdogDB = app.state.db

    counts = {"overview": 0, "timeline": 0, "analytics": 0}
    orig_overview = db.get_overview
    orig_timeline = db.get_timeline
    orig_analytics = db.get_analytics

    def counted_overview() -> dict[str, Any]:
        counts["overview"] += 1
        return orig_overview()

    def counted_timeline(range_key: str = "24h") -> list[dict[str, Any]]:
        counts["timeline"] += 1
        return orig_timeline(range_key)

    def counted_analytics(range_key: str = "24h") -> dict[str, Any]:
        counts["analytics"] += 1
        return orig_analytics(range_key)

    db.get_overview = counted_overview  # type: ignore[method-assign]
    db.get_timeline = counted_timeline  # type: ignore[method-assign]
    db.get_analytics = counted_analytics  # type: ignore[method-assign]

    with TestClient(app) as client:
        # Warm cache before simulation
        ov0 = client.get("/api/overview").json()
        assert ov0["device_count"] == 0
        assert client.get("/api/timeline?range=24h").status_code == 200
        assert client.get("/api/analytics?range=24h").status_code == 200
        assert counts == {"overview": 1, "timeline": 1, "analytics": 1}

        # 1) POST /api/simulate clears all three cached domains
        sim = client.post("/api/simulate")
        assert sim.status_code == 200
        ov1 = client.get("/api/overview").json()
        assert ov1["device_count"] > 0
        assert ov1["open_alerts"] > 0
        assert client.get("/api/timeline?range=24h").status_code == 200
        assert client.get("/api/analytics?range=24h").status_code == 200
        assert counts == {"overview": 2, "timeline": 2, "analytics": 2}

        # 2) Alert ack & reopen invalidate overview only (timeline & analytics stay warm)
        alerts = client.get("/api/alerts?status=open").json()
        assert len(alerts) >= 1
        alert_id = alerts[0]["id"]
        open_before = ov1["open_alerts"]

        assert client.post(f"/api/alerts/{alert_id}/ack").status_code == 200
        ov_acked = client.get("/api/overview").json()
        assert ov_acked["open_alerts"] == open_before - 1
        assert client.get("/api/timeline?range=24h").status_code == 200
        assert client.get("/api/analytics?range=24h").status_code == 200
        assert counts == {"overview": 3, "timeline": 2, "analytics": 2}

        assert client.post(f"/api/alerts/{alert_id}/reopen").status_code == 200
        ov_reopened = client.get("/api/overview").json()
        assert ov_reopened["open_alerts"] == open_before
        assert counts["overview"] == 4

        assert client.post("/api/alerts/ack-all").status_code == 200
        ov_all_acked = client.get("/api/overview").json()
        assert ov_all_acked["open_alerts"] == 0
        assert counts == {"overview": 5, "timeline": 2, "analytics": 2}

        # 3) Mute create & delete invalidate overview (keeping timeline/analytics warm)
        mute_resp = client.post(
            "/api/mutes",
            json={"rule_id": "new_domain_burst", "client_mac": "*", "reason": "test"},
        )
        assert mute_resp.status_code == 200
        mute_id = mute_resp.json()["id"]
        assert client.get("/api/overview").status_code == 200
        assert counts == {"overview": 6, "timeline": 2, "analytics": 2}

        assert client.delete(f"/api/mutes/{mute_id}").status_code == 200
        assert client.get("/api/overview").status_code == 200
        assert counts == {"overview": 7, "timeline": 2, "analytics": 2}

        # 4) Settings patch invalidates overview
        assert (
            client.patch("/api/settings", json={"nxdomain_burst_threshold": 25}).status_code
            == 200
        )
        assert client.get("/api/overview").status_code == 200
        assert counts == {"overview": 8, "timeline": 2, "analytics": 2}

        # 5) Device edit invalidates overview + analytics:* (NOT timeline:*)
        analytics_before = client.get("/api/analytics?range=24h").json()
        talker_mac = next(
            (t["client_mac"] for t in analytics_before["top_talkers"] if t.get("client_mac")),
            None,
        )
        assert talker_mac is not None
        assert (
            client.patch(
                f"/api/devices/{talker_mac}",
                json={"custom_name": "Renamed Test Laptop"},
            ).status_code
            == 200
        )
        analytics_after = client.get("/api/analytics?range=24h").json()
        labels = [t["label"] for t in analytics_after["top_talkers"]]
        assert "Renamed Test Laptop" in labels
        assert client.get("/api/overview").status_code == 200
        assert client.get("/api/timeline?range=24h").status_code == 200
        assert counts == {"overview": 9, "timeline": 2, "analytics": 3}

        # 6) Device delete invalidates overview + analytics:*
        devices_before = client.get("/api/overview").json()["device_count"]
        assert client.delete(f"/api/devices/{talker_mac}").status_code == 200
        devices_after = client.get("/api/overview").json()["device_count"]
        assert devices_after == devices_before - 1
        assert client.get("/api/analytics?range=24h").status_code == 200
        assert counts == {"overview": 10, "timeline": 2, "analytics": 4}


def test_ingest_subapp_invalidates_shared_read_cache(tmp_path: Path) -> None:
    token = "test-ingest-token"
    settings = _make_settings(
        tmp_path, read_cache_ttl_seconds=60.0, ingest_token=token
    )
    app = create_app(settings)
    ingest_app = create_ingest_app(
        app.state.db,
        settings,
        collector_stats=app.state.collector_stats,
        read_cache=app.state.read_cache,
    )
    auth_headers = {"Authorization": f"Bearer {token}"}

    with TestClient(app) as main_client, TestClient(ingest_app) as ingest_client:
        # Warm overview, timeline, analytics
        assert main_client.get("/api/overview").json()["device_count"] == 0
        assert main_client.get("/api/timeline?range=24h").status_code == 200
        assert main_client.get("/api/analytics?range=24h").status_code == 200
        assert app.state.read_cache.stats()["entries"] == 3

        # Ingesting a DHCP lease on the ingest subapp invalidates overview & analytics
        resp = ingest_client.post(
            "/api/ingest/leases",
            headers=auth_headers,
            json={"content": "1899999999 54:e1:ad:42:10:01 192.168.1.20 thinkpad *"},
        )
        assert resp.status_code == 200
        assert main_client.get("/api/overview").json()["device_count"] == 1

        # Ingesting syslog on the ingest subapp clears all read-cache keys
        sys_resp = ingest_client.post(
            "/api/ingest/syslog",
            headers=auth_headers,
            json={
                "lines": [
                    "<30>Dec 21 19:45:00 OpenWrt dnsmasq[1234]: query[A] example.com from 192.168.1.20"
                ]
            },
        )
        assert sys_resp.status_code == 200
        assert app.state.read_cache.stats()["entries"] == 0

        # Re-warm and verify telemetry ingest also clears all read-cache keys
        assert main_client.get("/api/overview").status_code == 200
        assert main_client.get("/api/timeline?range=24h").status_code == 200
        assert app.state.read_cache.stats()["entries"] == 2
        tel_resp = ingest_client.post(
            "/api/ingest/telemetry",
            headers=auth_headers,
            json={"router_name": "OpenWrt", "temp_raw": "46000"},
        )
        assert tel_resp.status_code == 200
        assert app.state.read_cache.stats()["entries"] == 0


def test_overview_overlays_live_collector_stats_without_mutating_cached_entry(
    tmp_path: Path,
) -> None:
    clock = FakeClock(200.0)
    app = create_app(_make_settings(tmp_path, read_cache_ttl_seconds=60.0))
    app.state.read_cache = SingleFlightTTLCache(ttl_seconds=60.0, clock=clock)

    with TestClient(app) as client:
        o1 = client.get("/api/overview").json()
        assert o1["collector_status"] == "idle"
        assert o1["last_syslog_at"] is None

        # Simulate UDP syslog updating collector_stats in-memory without invalidating cache
        app.state.collector_stats.record_syslog(3)
        o2 = client.get("/api/overview").json()
        assert o2["collector_status"] == "live"
        assert o2["last_syslog_at"] is not None
        # Served from cache (1 miss + 1 hit)
        assert app.state.read_cache.stats()["misses"] == 1
        assert app.state.read_cache.stats()["hits"] == 1


def test_per_app_read_cache_isolation(tmp_path: Path) -> None:
    app_a = create_app(_make_settings(tmp_path, db_name="a.db", read_cache_ttl_seconds=60.0))
    app_b = create_app(_make_settings(tmp_path, db_name="b.db", read_cache_ttl_seconds=60.0))
    assert app_a.state.read_cache is not app_b.state.read_cache

    with TestClient(app_a) as client_a, TestClient(app_b) as client_b:
        assert client_a.post("/api/simulate").status_code == 200
        ov_a = client_a.get("/api/overview").json()
        an_a = client_a.get("/api/analytics?range=24h").json()
        assert ov_a["device_count"] > 0
        assert len(an_a["top_domains"]) > 0

        ov_b = client_b.get("/api/overview").json()
        an_b = client_b.get("/api/analytics?range=24h").json()
        assert ov_b["device_count"] == 0
        assert an_b["top_domains"] == []
        assert app_b.state.read_cache.stats()["hits"] == 0


def test_settings_from_env_read_cache_ttl(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("WATCHDOG_READ_CACHE_TTL_SECONDS", raising=False)
    assert Settings.from_env().read_cache_ttl_seconds == 5.0

    monkeypatch.setenv("WATCHDOG_READ_CACHE_TTL_SECONDS", "7.5")
    assert Settings.from_env().read_cache_ttl_seconds == 7.5

    monkeypatch.setenv("WATCHDOG_READ_CACHE_TTL_SECONDS", "-3")
    assert Settings.from_env().read_cache_ttl_seconds == 0.0

    monkeypatch.setenv("WATCHDOG_READ_CACHE_TTL_SECONDS", "")
    assert Settings.from_env().read_cache_ttl_seconds == 5.0
