from __future__ import annotations

import asyncio
import json
from pathlib import Path
from typing import Any

import httpx
import pytest
from fastapi.testclient import TestClient

from app.cache import SingleFlightTTLCache
from app.config import Settings
from app.db import WatchdogDB
from app.ingest import CollectorStats, ingest_dhcp_leases, ingest_syslog_lines
from app.main import create_app, create_ingest_app
from app.rules import process_wan_probe_sweep
from app.sse import (
    EVENT_ALERT,
    EVENT_LEASES,
    EVENT_TELEMETRY,
    SSE_HEARTBEAT_COMMENT,
    SSECapacityError,
    SSEHub,
)
from app.wan_probe import WanOutageTracker


def _make_settings(
    tmp_path: Path,
    *,
    db_name: str = "watchdog.db",
    admin_token: str = "",
    ingest_token: str = "",
    max_sse_clients: int = 16,
    sse_heartbeat_seconds: float = 30.0,
    sse_min_event_interval_seconds: float = 0.0,
    read_cache_ttl_seconds: float = 10.0,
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
        admin_token=admin_token,
        ingest_token=ingest_token,
        enable_wan_probe=False,
        read_cache_ttl_seconds=read_cache_ttl_seconds,
        max_sse_clients=max_sse_clients,
        sse_heartbeat_seconds=sse_heartbeat_seconds,
        sse_min_event_interval_seconds=sse_min_event_interval_seconds,
    )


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


# ---------------------------------------------------------------------------
# 1. Unit tests for SSEHub
# ---------------------------------------------------------------------------


def test_sse_hub_enforces_max_clients_and_frees_slot_on_unsubscribe() -> None:
    async def run() -> None:
        hub = SSEHub(max_clients=2, heartbeat_seconds=1.0, min_interval_seconds=0.0)
        sub1 = hub.subscribe()
        sub2 = hub.subscribe()
        assert hub.client_count == 2

        with pytest.raises(SSECapacityError):
            hub.subscribe()

        assert hub.stats()["rejected_total"] == 1

        # Releasing a slot allows a new client to connect
        hub.unsubscribe(sub1)
        assert hub.client_count == 1
        sub3 = hub.subscribe()
        assert hub.client_count == 2

        hub.unsubscribe(sub2)
        hub.unsubscribe(sub3)
        assert hub.client_count == 0

    asyncio.run(run())


def test_sse_hub_rejects_non_coarse_event_types() -> None:
    hub = SSEHub(max_clients=4)
    with pytest.raises(ValueError, match="Unsupported SSE event type"):
        hub.publish("dns_query")
    with pytest.raises(ValueError, match="Unsupported SSE event type"):
        hub.publish("raw_syslog")


def test_sse_hub_emits_heartbeat_comment() -> None:
    async def run() -> None:
        hub = SSEHub(max_clients=4, heartbeat_seconds=0.04, min_interval_seconds=0.0)
        sub = hub.subscribe()
        stream = sub.iter_sse()
        try:
            first = await asyncio.wait_for(anext(stream), timeout=1.0)
            assert "retry:" in first
            assert ":connected" in first

            hb = await asyncio.wait_for(anext(stream), timeout=1.0)
            assert hb == SSE_HEARTBEAT_COMMENT
        finally:
            await stream.aclose()
        assert hub.client_count == 0

    asyncio.run(run())


def test_sse_hub_coalesces_bursts_and_rate_limits_with_trailing_edge() -> None:
    async def run() -> None:
        hub = SSEHub(max_clients=4, heartbeat_seconds=5.0, min_interval_seconds=0.08)
        sub = hub.subscribe()
        stream = sub.iter_sse()
        try:
            _ = await asyncio.wait_for(anext(stream), timeout=1.0)

            # Burst of 20 alert publications: leading edge is immediate,
            # remaining 19 coalesce in place and emit a single trailing alert.
            hub.publish(EVENT_ALERT, reason="burst_0")
            leading = await asyncio.wait_for(anext(stream), timeout=1.0)
            ev_name, payload = _parse_sse_frame(leading)
            assert ev_name == EVENT_ALERT
            assert payload is not None
            assert payload["reason"] == "burst_0"

            for idx in range(1, 20):
                hub.publish(EVENT_ALERT, reason=f"burst_{idx}")
            # Different event type must NOT be blocked by alert's cooldown
            hub.publish(EVENT_TELEMETRY, reason="probe")

            assert sub.pending_count == 2
            assert hub.stats()["coalesced_total"] >= 18

            # Telemetry arrives immediately while alert is still cooling down
            second = await asyncio.wait_for(anext(stream), timeout=1.0)
            ev2, p2 = _parse_sse_frame(second)
            assert ev2 == EVENT_TELEMETRY
            assert p2 is not None and p2["reason"] == "probe"

            # Trailing coalesced alert arrives after cooldown with the latest reason
            third = await asyncio.wait_for(anext(stream), timeout=1.0)
            ev3, p3 = _parse_sse_frame(third)
            assert ev3 == EVENT_ALERT
            assert p3 is not None and p3["reason"] == "burst_19"
            assert sub.pending_count == 0
        finally:
            await stream.aclose()

    asyncio.run(run())


def test_sse_hub_slow_consumer_bounded_queue_drops_oldest() -> None:
    async def run() -> None:
        # Bounded queue of size 2 across 3 distinct coarse event types drops oldest
        hub = SSEHub(
            max_clients=4,
            heartbeat_seconds=5.0,
            max_queue_size=2,
            min_interval_seconds=0.0,
        )
        sub = hub.subscribe()
        hub.publish(EVENT_ALERT, reason="oldest")
        hub.publish(EVENT_TELEMETRY, reason="middle")
        hub.publish(EVENT_LEASES, reason="newest")

        assert sub.pending_count == 2
        assert hub.stats()["dropped_total"] == 1

        stream = sub.iter_sse()
        try:
            _ = await asyncio.wait_for(anext(stream), timeout=1.0)
            f1 = await asyncio.wait_for(anext(stream), timeout=1.0)
            f2 = await asyncio.wait_for(anext(stream), timeout=1.0)
            ev1, p1 = _parse_sse_frame(f1)
            ev2, p2 = _parse_sse_frame(f2)
            assert ev1 == EVENT_TELEMETRY and p1 is not None and p1["reason"] == "middle"
            assert ev2 == EVENT_LEASES and p2 is not None and p2["reason"] == "newest"
        finally:
            await stream.aclose()

    asyncio.run(run())


def test_sse_hub_clean_shutdown_wakes_and_closes_active_streams() -> None:
    async def run() -> None:
        hub = SSEHub(max_clients=4, heartbeat_seconds=30.0, min_interval_seconds=0.0)
        sub = hub.subscribe()
        stream = sub.iter_sse()

        first = await asyncio.wait_for(anext(stream), timeout=1.0)
        assert ":connected" in first

        async def drain() -> list[str]:
            chunks: list[str] = []
            async for chunk in stream:
                chunks.append(chunk)
            return chunks

        drain_task = asyncio.create_task(drain())
        await asyncio.sleep(0.02)
        closed_count = hub.shutdown()
        assert closed_count == 1
        assert hub.is_closed is True
        assert hub.client_count == 0

        remaining = await asyncio.wait_for(drain_task, timeout=1.0)
        assert remaining == []

        with pytest.raises(SSECapacityError):
            hub.subscribe()

    asyncio.run(run())


def test_settings_from_env_parses_max_sse_clients(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("WATCHDOG_MAX_SSE_CLIENTS", "7")
    monkeypatch.setenv("WATCHDOG_SSE_HEARTBEAT_SECONDS", "15")
    cfg = Settings.from_env()
    assert cfg.max_sse_clients == 7
    assert cfg.sse_heartbeat_seconds == 15.0


# ---------------------------------------------------------------------------
# 2. HTTP /api/stream auth, headers, 503 capacity, and logout disconnect
# ---------------------------------------------------------------------------


def test_stream_requires_admin_auth_and_rejects_unauthenticated_401(tmp_path: Path) -> None:
    cfg = _make_settings(
        tmp_path,
        admin_token="test-admin-secret-token",
        max_sse_clients=2,
    )
    app = create_app(cfg)

    with TestClient(app) as client:
        unauth = client.get("/api/stream")
        assert unauth.status_code == 401
        # Rejected requests must not leak SSE slots
        assert app.state.sse_hub.client_count == 0

        wrong = client.get(
            "/api/stream",
            headers={"Authorization": "Bearer wrong-token"},
        )
        assert wrong.status_code == 401
        assert app.state.sse_hub.client_count == 0


class _ASGIStream:
    """Minimal real-time ASGI streaming driver (unlike httpx.ASGITransport, does not buffer)."""

    def __init__(
        self,
        app: Any,
        path: str,
        *,
        headers: dict[str, str] | None = None,
    ) -> None:
        raw_headers = [
            (k.lower().encode("latin-1"), v.encode("latin-1"))
            for k, v in (headers or {}).items()
        ]
        self._scope: dict[str, Any] = {
            "type": "http",
            "asgi": {"version": "3.0"},
            "http_version": "1.1",
            "method": "GET",
            "scheme": "http",
            "path": path,
            "raw_path": path.encode("ascii"),
            "query_string": b"",
            "headers": raw_headers,
            "client": ("127.0.0.1", 54321),
            "server": ("testserver", 80),
        }
        self._app = app
        self._sent: asyncio.Queue[dict[str, Any]] = asyncio.Queue()
        self._disconnect = asyncio.Event()
        self._task: asyncio.Task[None] | None = None
        self.status_code: int = 0
        self.headers: dict[str, str] = {}

    async def start(self) -> None:
        async def receive() -> dict[str, Any]:
            await self._disconnect.wait()
            return {"type": "http.disconnect"}

        async def send(message: dict[str, Any]) -> None:
            await self._sent.put(message)

        self._task = asyncio.create_task(self._app(self._scope, receive, send))
        msg = await asyncio.wait_for(self._sent.get(), timeout=2.0)
        assert msg["type"] == "http.response.start"
        self.status_code = int(msg["status"])
        self.headers = {
            k.decode("latin-1").lower(): v.decode("latin-1")
            for k, v in msg.get("headers", [])
        }

    async def next_chunk(self, timeout: float = 2.0) -> bytes | None:
        while True:
            msg = await asyncio.wait_for(self._sent.get(), timeout=timeout)
            assert msg["type"] == "http.response.body"
            body: bytes = msg.get("body", b"")
            more = bool(msg.get("more_body", False))
            if body:
                return body
            if not more:
                return None

    async def wait_closed(self, timeout: float = 2.0) -> None:
        assert self._task is not None
        await asyncio.wait_for(self._task, timeout=timeout)

    async def disconnect(self, timeout: float = 2.0) -> None:
        self._disconnect.set()
        if self._task is not None:
            await asyncio.wait_for(self._task, timeout=timeout)


def test_stream_headers_heartbeat_and_capacity_503_over_asgi(tmp_path: Path) -> None:
    async def run() -> None:
        cfg = _make_settings(
            tmp_path,
            admin_token="stream-test-secret",
            max_sse_clients=1,
            sse_heartbeat_seconds=0.05,
            sse_min_event_interval_seconds=0.0,
        )
        app = create_app(cfg)
        headers = {"Authorization": "Bearer stream-test-secret"}

        stream = _ASGIStream(app, "/api/stream", headers=headers)
        await stream.start()
        assert stream.status_code == 200
        assert stream.headers["content-type"].startswith("text/event-stream")
        assert stream.headers["cache-control"] == "no-cache"
        assert stream.headers["x-accel-buffering"] == "no"
        assert "connection" not in stream.headers

        first_chunk = await stream.next_chunk()
        assert first_chunk is not None
        assert b"retry:" in first_chunk
        assert b":connected" in first_chunk
        assert app.state.sse_hub.client_count == 1

        # Second client must be rejected with HTTP 503 while first holds the only slot
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(
            transport=transport, base_url="http://testserver"
        ) as client:
            overflow = await client.get("/api/stream", headers=headers)
            assert overflow.status_code == 503
            assert "retry-after" in overflow.headers

        # Wait for periodic :hb heartbeat comment
        hb_chunk = await stream.next_chunk()
        assert hb_chunk == b":hb\n\n"

        # Disconnecting the client frees the slot cleanly
        await stream.disconnect()
        assert app.state.sse_hub.client_count == 0

        # A new client can now acquire the freed slot
        stream2 = _ASGIStream(app, "/api/stream", headers=headers)
        await stream2.start()
        assert stream2.status_code == 200
        assert app.state.sse_hub.client_count == 1
        app.state.sse_hub.shutdown()
        await stream2.wait_closed()
        assert app.state.sse_hub.client_count == 0

    asyncio.run(run())


def test_stream_cookie_auth_and_logout_disconnect(tmp_path: Path) -> None:
    async def run() -> None:
        cfg = _make_settings(
            tmp_path,
            admin_token="cookie-admin-secret",
            max_sse_clients=4,
            sse_heartbeat_seconds=10.0,
        )
        app = create_app(cfg)
        transport = httpx.ASGITransport(app=app)

        async with httpx.AsyncClient(
            transport=transport, base_url="http://testserver"
        ) as client:
            login = await client.post(
                "/api/auth/login",
                json={"token": "cookie-admin-secret"},
                headers={"X-Requested-With": "fetch"},
            )
            assert login.status_code == 200
            cookie_val = client.cookies.get("watchdog_session")
            assert cookie_val

            stream = _ASGIStream(
                app,
                "/api/stream",
                headers={"Cookie": f"watchdog_session={cookie_val}"},
            )
            await stream.start()
            assert stream.status_code == 200
            first_chunk = await stream.next_chunk()
            assert first_chunk is not None and b"retry:" in first_chunk
            assert app.state.sse_hub.client_count == 1

            # Logout revokes session and terminates the attached SSE stream promptly
            logout = await client.post(
                "/api/auth/logout",
                headers={"X-Requested-With": "fetch"},
            )
            assert logout.status_code == 200

            await stream.wait_closed()
            assert app.state.sse_hub.client_count == 0

    asyncio.run(run())


# ---------------------------------------------------------------------------
# 3. End-to-end event publishing from ingest, rules, mutations & cache coherence
# ---------------------------------------------------------------------------


def test_ingest_mutations_and_cache_coherence_emit_coarse_events(tmp_path: Path) -> None:
    async def run() -> None:
        cfg = _make_settings(
            tmp_path,
            max_sse_clients=4,
            sse_heartbeat_seconds=30.0,
            sse_min_event_interval_seconds=0.0,
            read_cache_ttl_seconds=30.0,
        )
        app = create_app(cfg)
        app.state.db.update_settings({"learning_mode_hours": 0})
        sub = app.state.sse_hub.subscribe()
        stream = sub.iter_sse()
        _ = await asyncio.wait_for(anext(stream), timeout=1.0)

        async def next_events(count: int) -> list[tuple[str | None, dict[str, Any] | None]]:
            out: list[tuple[str | None, dict[str, Any] | None]] = []
            for _ in range(count):
                raw = await asyncio.wait_for(anext(stream), timeout=1.0)
                out.append(_parse_sse_frame(raw))
            return out

        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(
            transport=transport, base_url="http://testserver"
        ) as client:
            # Prime overview cache
            ov0 = (await client.get("/api/overview")).json()
            assert ov0["device_count"] == 0
            assert ov0["open_alerts"] == 0

            # 1) DHCP leases ingest -> new_device alert + leases event + cache invalidated
            r_leases = await client.post(
                "/api/ingest/leases",
                json={
                    "content": "1799999999 02:11:22:33:44:55 192.168.1.50 test-laptop *"
                },
            )
            assert r_leases.status_code == 200
            ev_pair = await next_events(2)
            assert {e[0] for e in ev_pair} == {EVENT_ALERT, EVENT_LEASES}

            # Immediate overview fetch must see fresh device & alert count (not stale cache)
            ov1 = (await client.get("/api/overview")).json()
            assert ov1["device_count"] == 1
            assert ov1["open_alerts"] == 1

            # 2) Normal DNS query via syslog -> ZERO SSE events (never stream DNS firehose!)
            r_normal = await client.post(
                "/api/ingest/syslog",
                json={
                    "lines": [
                        "<30>2026-12-22T20:00:00Z OpenWrt dnsmasq[1234]: 1 192.168.1.50/50000 query[A] example.com from 192.168.1.50",
                        "<30>2026-12-22T20:00:00Z OpenWrt dnsmasq[1234]: 1 192.168.1.50/50000 reply example.com is 93.184.216.34",
                    ]
                },
            )
            assert r_normal.status_code == 200
            assert sub.pending_count == 0

            # 3) Suspicious domain via syslog -> emits coarse alert event (no raw domain leaked)
            r_susp = await client.post(
                "/api/ingest/syslog",
                json={
                    "lines": [
                        "<30>2026-12-22T20:00:05Z OpenWrt dnsmasq[1234]: 2 192.168.1.50/50001 query[A] beacon.evil-example.ru from 192.168.1.50"
                    ]
                },
            )
            assert r_susp.status_code == 200
            [(ev_name, payload)] = await next_events(1)
            assert ev_name == EVENT_ALERT
            assert payload is not None
            assert payload["reason"] == "suspicious_domain"
            assert "evil-example.ru" not in json.dumps(payload)

            # 4) Alert ack, reopen, ack-all, mute create/delete -> emit alert events
            alerts = (await client.get("/api/alerts")).json()
            alert_id = alerts[0]["id"]

            assert (await client.post(f"/api/alerts/{alert_id}/ack")).status_code == 200
            [(ev_ack, p_ack)] = await next_events(1)
            assert ev_ack == EVENT_ALERT and p_ack is not None and p_ack["reason"] == "ack"

            assert (await client.post(f"/api/alerts/{alert_id}/reopen")).status_code == 200
            [(ev_reopen, p_reopen)] = await next_events(1)
            assert ev_reopen == EVENT_ALERT and p_reopen is not None and p_reopen["reason"] == "reopen"

            mute_resp = await client.post(
                "/api/mutes",
                json={"rule_id": "new_device", "client_mac": "02:11:22:33:44:55"},
            )
            assert mute_resp.status_code == 200
            mute_id = mute_resp.json()["id"]
            [(ev_mc, p_mc)] = await next_events(1)
            assert ev_mc == EVENT_ALERT and p_mc is not None and p_mc["reason"] == "mute_created"

            assert (await client.delete(f"/api/mutes/{mute_id}")).status_code == 200
            [(ev_md, p_md)] = await next_events(1)
            assert ev_md == EVENT_ALERT and p_md is not None and p_md["reason"] == "mute_deleted"

            assert (await client.post("/api/alerts/ack-all")).status_code == 200
            [(ev_aa, p_aa)] = await next_events(1)
            assert ev_aa == EVENT_ALERT and p_aa is not None and p_aa["reason"] == "ack_all"
            assert (await client.get("/api/overview")).json()["open_alerts"] == 0

            # 5) Router telemetry ingest -> emits telemetry event
            r_tel = await client.post(
                "/api/ingest/telemetry",
                json={
                    "router_name": "OpenWrt",
                    "load_1m": 0.2,
                    "mem_total_kb": 512000,
                    "mem_available_kb": 300000,
                },
            )
            assert r_tel.status_code == 200
            [(ev_tel, p_tel)] = await next_events(1)
            assert ev_tel == EVENT_TELEMETRY and p_tel is not None and p_tel["reason"] == "telemetry"

            # 6) Device patch & delete -> emit leases events
            assert (
                await client.patch(
                    "/api/devices/02:11:22:33:44:55",
                    json={"custom_name": "Work Laptop", "trusted": True},
                )
            ).status_code == 200
            [(ev_du, p_du)] = await next_events(1)
            assert ev_du == EVENT_LEASES and p_du is not None and p_du["reason"] == "device_updated"

            assert (
                await client.delete("/api/devices/02:11:22:33:44:55")
            ).status_code == 200
            [(ev_dd, p_dd)] = await next_events(1)
            assert ev_dd == EVENT_LEASES and p_dd is not None and p_dd["reason"] == "device_deleted"

            # 7) Simulator -> emits leases, telemetry, and alert
            assert (await client.post("/api/simulate")).status_code == 200
            sim_events = await next_events(3)
            assert {e[0] for e in sim_events} == {
                EVENT_LEASES,
                EVENT_TELEMETRY,
                EVENT_ALERT,
            }

        await stream.aclose()

    asyncio.run(run())


def test_dedicated_ingest_subapp_and_wan_probe_share_sse_hub(tmp_path: Path) -> None:
    async def run() -> None:
        cfg = _make_settings(
            tmp_path,
            ingest_token="ingest-secret-token",
            sse_min_event_interval_seconds=0.0,
        )
        db = WatchdogDB(cfg.db_path)
        cache = SingleFlightTTLCache(ttl_seconds=30.0)
        hub = SSEHub(max_clients=4, heartbeat_seconds=10.0, min_interval_seconds=0.0)
        stats = CollectorStats()

        ingest_app = create_ingest_app(
            db,
            cfg,
            collector_stats=stats,
            read_cache=cache,
            sse_hub=hub,
        )
        sub = hub.subscribe()
        stream = sub.iter_sse()
        _ = await asyncio.wait_for(anext(stream), timeout=1.0)

        transport = httpx.ASGITransport(app=ingest_app)
        async with httpx.AsyncClient(
            transport=transport, base_url="http://ingestserver"
        ) as client:
            resp = await client.post(
                "/api/ingest/telemetry",
                headers={"Authorization": "Bearer ingest-secret-token"},
                json={"router_name": "OpenWrt", "load_1m": 0.15},
            )
            assert resp.status_code == 200

        frame = await asyncio.wait_for(anext(stream), timeout=1.0)
        ev_name, payload = _parse_sse_frame(frame)
        assert ev_name == EVENT_TELEMETRY
        assert payload is not None and payload["reason"] == "telemetry"

        # WAN probe sweep -> telemetry event (+ alert on consecutive all-target failures)
        tracker = WanOutageTracker(db, probe_interval_seconds=60)
        fail_sweep_1 = [
            {"timestamp": "2026-12-22T20:00:00+00:00", "target": "104.16.132.229:443", "success": False, "latency_ms": None, "error": "timeout"},
            {"timestamp": "2026-12-22T20:00:00+00:00", "target": "151.101.1.69:443", "success": False, "latency_ms": None, "error": "timeout"},
        ]
        fail_sweep_2 = [
            {"timestamp": "2026-12-22T20:01:00+00:00", "target": "104.16.132.229:443", "success": False, "latency_ms": None, "error": "timeout"},
            {"timestamp": "2026-12-22T20:01:00+00:00", "target": "151.101.1.69:443", "success": False, "latency_ms": None, "error": "timeout"},
        ]

        process_wan_probe_sweep(db, tracker, fail_sweep_1, sse_hub=hub, read_cache=cache)
        f_wp1 = await asyncio.wait_for(anext(stream), timeout=1.0)
        ev_wp1, p_wp1 = _parse_sse_frame(f_wp1)
        assert ev_wp1 == EVENT_TELEMETRY and p_wp1 is not None and p_wp1["reason"] == "wan_probe"

        process_wan_probe_sweep(db, tracker, fail_sweep_2, sse_hub=hub, read_cache=cache)
        got_2 = [
            _parse_sse_frame(await asyncio.wait_for(anext(stream), timeout=1.0)),
            _parse_sse_frame(await asyncio.wait_for(anext(stream), timeout=1.0)),
        ]
        assert {g[0] for g in got_2} == {EVENT_ALERT, EVENT_TELEMETRY}

        await stream.aclose()
        db.close()

    asyncio.run(run())


def test_lifespan_shutdown_closes_sse_hub(tmp_path: Path) -> None:
    cfg = _make_settings(tmp_path)
    app = create_app(cfg)
    assert app.state.sse_hub.is_closed is False
    with TestClient(app) as client:
        assert client.get("/api/health").status_code == 200
        assert app.state.sse_hub.is_closed is False
    assert app.state.sse_hub.is_closed is True


def test_direct_ingest_helpers_work_with_and_without_sse_hub(tmp_path: Path) -> None:
    async def run() -> None:
        db = WatchdogDB(tmp_path / "direct.db")
        hub = SSEHub(max_clients=4, min_interval_seconds=0.0)
        sub = hub.subscribe()
        stream = sub.iter_sse()
        _ = await asyncio.wait_for(anext(stream), timeout=1.0)

        # Backwards-compatible call without sse_hub
        res0 = ingest_dhcp_leases(
            db, "1799999999 02:aa:bb:cc:dd:01 192.168.1.30 host-a *"
        )
        assert res0["new_devices"] == 1
        assert sub.pending_count == 0

        # Call with sse_hub emits leases (existing device -> no new_device alert)
        res1 = ingest_dhcp_leases(
            db,
            "1799999999 02:aa:bb:cc:dd:01 192.168.1.30 host-a *",
            sse_hub=hub,
        )
        assert res1["new_devices"] == 0
        f_leases = await asyncio.wait_for(anext(stream), timeout=1.0)
        assert _parse_sse_frame(f_leases)[0] == EVENT_LEASES

        # hostapd syslog event emits telemetry without flooding on normal DNS
        ingest_syslog_lines(
            db,
            [
                "<30>2026-12-22T20:05:00Z OpenWrt hostapd: phy1-ap0: AP-STA-CONNECTED 02:aa:bb:cc:dd:01"
            ],
            sse_hub=hub,
        )
        f_wifi = await asyncio.wait_for(anext(stream), timeout=1.0)
        ev_w, p_w = _parse_sse_frame(f_wifi)
        assert ev_w == EVENT_TELEMETRY and p_w is not None and p_w["reason"] == "wifi_event"

        await stream.aclose()
        db.close()

    asyncio.run(run())
