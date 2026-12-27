"""Issue #80: closing the plain ports, and what the dashboard knows about each port."""

from __future__ import annotations

import json
import logging
import socket
import time
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from test_ingest_tls import TOKEN, _client_context, _connect, _free_port, _post, _settings

from app import upload_ports
from app.config import Settings
from app.db import WatchdogDB
from app.ingest import CollectorStats, SyslogUDPProtocol
from app.main import create_app, create_ingest_app
from app.security import parse_allowed_networks
from app.upload_ports import MAX_SENDERS, UploadPorts, read_plain_choice

LINE = b"<30>dnsmasq[1]: 1 192.168.1.50/4000 query[A] example.com from 192.168.1.50"
AUTH = {"Authorization": f"Bearer {TOKEN}"}
BATCH = "/api/ingest/logs?boot=aaaaaaaa-0000&logd=1&now={now}&uptime=100"
ROUTER, ACCESS_POINT = "192.168.1.1", "192.168.1.2"
MINUTE, HOUR = 60, 3600


# --- The setting ---


def test_saved_choice_counts_without_the_variable(tmp_path: Path) -> None:
    saved = tmp_path / ".plain_ingest"
    assert read_plain_choice("", tmp_path) == (True, "")
    saved.write_text("0\n")
    assert read_plain_choice("", tmp_path) == (False, "")
    assert read_plain_choice("1", tmp_path) == (True, "")
    saved.write_text("1\n")
    assert read_plain_choice(" ", tmp_path) == (True, "")
    assert read_plain_choice("0", tmp_path) == (False, "")


@pytest.mark.parametrize("content", [b"", b"yes", b"10", b"\xff\x00", b"1" * 100_000])
def test_damaged_choice_never_opens_the_ports(tmp_path: Path, content: bytes) -> None:
    (tmp_path / ".plain_ingest").write_bytes(content)
    is_open, problem = read_plain_choice("", tmp_path)
    assert not is_open
    assert "WATCHDOG_PLAIN_INGEST" in problem
    assert read_plain_choice("1", tmp_path) == (True, "")


def test_unreadable_choice_never_opens_the_ports(tmp_path: Path) -> None:
    (tmp_path / ".plain_ingest").mkdir()
    assert not read_plain_choice("", tmp_path)[0]


@pytest.mark.parametrize("value", ["2", "off", "true", "01"])
def test_other_values_are_rejected(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, value: str
) -> None:
    monkeypatch.setenv("WATCHDOG_DB_PATH", str(tmp_path / "watchdog.db"))
    monkeypatch.setenv("WATCHDOG_PLAIN_INGEST", value)
    with pytest.raises(ValueError, match="must be 0 or 1"):
        Settings.from_env()


# --- Which ports the app listens on ---


def _udp_in_use(port: int) -> bool:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        try:
            sock.bind(("127.0.0.1", port))
        except OSError:
            return True
    return False


def _tcp_open(port: int) -> bool:
    try:
        socket.create_connection(("127.0.0.1", port), timeout=1).close()
    except OSError:
        return False
    return True


def _live_settings(data: Path, **overrides: object) -> Settings:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.bind(("127.0.0.1", 0))
        udp = sock.getsockname()[1]
    return _settings(
        data,
        **{
            "enable_syslog": True,
            "syslog_port": udp,
            "ingest_port": _free_port(),
            "ingest_tls_port": _free_port(),
            **overrides,
        },
    )


@pytest.mark.parametrize("plain", [True, False])
def test_app_listens_only_on_the_chosen_ports(tmp_path: Path, plain: bool) -> None:
    cfg = _live_settings(tmp_path, plain_ingest=plain)
    with TestClient(create_app(cfg)) as client:
        assert _udp_in_use(cfg.syslog_port) is plain
        assert _tcp_open(cfg.ingest_port) is plain
        # Encrypted uploads work either way.
        with _connect(cfg.ingest_tls_port, tmp_path / "ingest-tls.crt") as sock:
            assert _post(sock) == 200
        health = client.get("/api/health").json()
        assert health["plain_ingest_enabled"] is plain
        assert health["ingest_tls_status"] == "on"
        ports = client.get("/api/logs/uploads").json()["ports"]
        assert ports["advice"] == ("not_encrypted" if plain else "closed")
        assert ports["last_encrypted_at"]


def test_default_is_open(tmp_path: Path) -> None:
    assert _settings(tmp_path).plain_ingest is True


def test_dashboard_does_not_mount_ingest_routes_when_plain_ingest_off(
    tmp_path: Path,
) -> None:
    cfg = _live_settings(tmp_path, plain_ingest=False)
    batch = BATCH.format(now=int(time.time()))
    with TestClient(create_app(cfg), headers=AUTH) as client:
        assert client.post("/api/ingest/leases", json={"content": ""}).status_code == 404
        assert client.post("/api/ingest/syslog", json={"lines": []}).status_code == 404
        assert (
            client.post("/api/ingest/telemetry", json={"router_name": "OpenWrt"}).status_code
            == 404
        )
        assert client.post(batch, content=b"").status_code == 404

        # Encrypted ingest on :8443 still works.
        with _connect(cfg.ingest_tls_port, tmp_path / "ingest-tls.crt") as sock:
            assert _post(sock) == 200


def test_dashboard_mounts_ingest_routes_when_plain_ingest_on(tmp_path: Path) -> None:
    cfg = _settings(tmp_path, plain_ingest=True, ingest_port=0, ingest_tls_port=0)
    batch = BATCH.format(now=int(time.time()))
    with TestClient(create_app(cfg), headers=AUTH) as client:
        assert client.post("/api/ingest/leases", json={"content": ""}).status_code == 200
        assert client.post("/api/ingest/syslog", json={"lines": []}).status_code == 200
        assert (
            client.post("/api/ingest/telemetry", json={"router_name": "OpenWrt"}).status_code
            == 200
        )
        assert client.post(batch, content=b"").status_code == 200


@pytest.mark.parametrize("problem", ["off", "in_use", "certificate"])
def test_no_way_in_keeps_the_dashboard_and_the_ports_closed(
    tmp_path: Path, caplog: pytest.LogCaptureFixture, problem: str
) -> None:
    other = socket.create_server(("127.0.0.1", 0))
    overrides: dict[str, object] = {}
    if problem == "off":
        overrides["ingest_tls_port"] = 0
    elif problem == "in_use":
        overrides["ingest_tls_port"] = other.getsockname()[1]
    else:
        (tmp_path / "ingest-tls.key").write_text("damaged")
    cfg = _live_settings(tmp_path, plain_ingest=False, **overrides)
    with other, TestClient(create_app(cfg)) as client:
        assert not _udp_in_use(cfg.syslog_port)
        assert not _tcp_open(cfg.ingest_port)
        assert client.get("/api/health").status_code == 200
        ports = client.get("/api/logs/uploads").json()["ports"]
        assert ports["advice"] == "no_way_in"
    assert "cannot send anything" in caplog.text


# --- When closing is suggested ---


class Clock:
    def __init__(self) -> None:
        self.now = 1000.0

    def __call__(self) -> float:
        return self.now


@pytest.fixture
def clock() -> Clock:
    return Clock()


@pytest.fixture
def ports(clock: Clock) -> UploadPorts:
    return UploadPorts(clock)


def _run(ports: UploadPorts, clock: Clock, seconds: float, *, batches: bool = True) -> None:
    """Let time pass while the router uploads encrypted."""
    end = clock.now + seconds
    while clock.now < end:
        clock.now += 5 * MINUTE
        ports.accepted("https", ROUTER, log_batch=False)
        if batches:
            ports.accepted("https", ROUTER, log_batch=True)


def _advice(ports: UploadPorts, *, plain_open: bool = True, status: str = "on") -> str:
    return ports.snapshot(plain_open=plain_open, encrypted_status=status)["advice"]


def test_suggested_after_a_quiet_day(ports: UploadPorts, clock: Clock) -> None:
    assert _advice(ports) == "not_encrypted"
    ports.accepted("udp", ROUTER)  # Before the router switches
    _run(ports, clock, 5 * MINUTE)
    ports.accepted("udp", ROUTER)  # While --setup runs
    _run(ports, clock, HOUR)
    snapshot = ports.snapshot(plain_open=True, encrypted_status="on")
    assert snapshot["advice"] == "waiting"
    assert snapshot["plain_senders"] == []
    _run(ports, clock, 22 * HOUR)
    assert _advice(ports) == "waiting"
    _run(ports, clock, HOUR + 5 * MINUTE)
    assert _advice(ports) == "safe_to_close"
    assert _advice(ports, plain_open=False) == "closed"


def test_not_suggested_right_after_a_start(ports: UploadPorts, clock: Clock) -> None:
    _run(ports, clock, 23 * HOUR)
    assert _advice(ports) == "waiting"
    _run(ports, clock, HOUR)
    assert _advice(ports) == "safe_to_close"


@pytest.mark.parametrize("port", ["udp", "http"])
def test_other_device_on_a_plain_port_is_named(
    ports: UploadPorts, clock: Clock, port: str
) -> None:
    _run(ports, clock, 30 * HOUR)
    ports.accepted(port, ACCESS_POINT)
    _run(ports, clock, 20 * HOUR)
    snapshot = ports.snapshot(plain_open=True, encrypted_status="on")
    assert snapshot["advice"] == "still_used"
    [sender] = snapshot["plain_senders"]
    assert (sender["port"], sender["address"]) == (port, ACCESS_POINT)
    _run(ports, clock, 5 * HOUR)
    assert _advice(ports) == "safe_to_close"


def test_not_suggested_unless_the_router_is_uploading_logs(
    ports: UploadPorts, clock: Clock
) -> None:
    _run(ports, clock, 25 * HOUR, batches=False)
    assert _advice(ports) == "not_encrypted"
    _run(ports, clock, 5 * MINUTE)
    assert _advice(ports) == "safe_to_close"
    assert _advice(ports, status="error") == "not_encrypted"
    clock.now += 16 * MINUTE  # The router went quiet
    assert _advice(ports) == "not_encrypted"


def test_router_that_went_back_to_plain_and_switched_again(
    ports: UploadPorts, clock: Clock
) -> None:
    _run(ports, clock, 25 * HOUR)
    clock.now += 2 * HOUR
    ports.accepted("udp", ROUTER)
    assert _advice(ports) == "not_encrypted"
    _run(ports, clock, 2 * HOUR)
    assert _advice(ports) == "waiting"


def test_memory_stays_bounded(ports: UploadPorts) -> None:
    for i in range(5000):
        address = f"10.0.{i // 250}.{i % 250}"
        ports.accepted("udp", address)
        ports.rejected("udp", "address")
    snapshot = ports.snapshot(plain_open=True, encrypted_status="on")
    assert len(ports._plain_senders) == MAX_SENDERS == len(snapshot["plain_senders"])
    assert snapshot["plain_senders"][0]["address"] == address  # The latest one
    assert snapshot["rejected"]["udp"]["address"] == 5000


# --- Rejected messages ---


@pytest.fixture
def db(tmp_path: Path):
    database = WatchdogDB(tmp_path / "watchdog.db")
    yield database
    database.close()


def _count(stats: CollectorStats, port: str) -> dict[str, int]:
    rejected = stats.upload_ports.snapshot(plain_open=True, encrypted_status="on")["rejected"]
    others = {p: sum(c.values()) for p, c in rejected.items() if p != port}
    assert not any(others.values())
    return {reason: count for reason, count in rejected[port].items() if count}


@pytest.mark.parametrize("port", ["http", "https"])
def test_uploads_are_counted_per_port_and_reason(
    tmp_path: Path, db: WatchdogDB, port: str
) -> None:
    stats = CollectorStats()
    app = create_ingest_app(
        db,
        _settings(tmp_path),
        parse_allowed_networks([ROUTER]),
        collector_stats=stats,
        port=port,
    )
    # A proxy's header must not make a plain upload look encrypted, or the other way round.
    headers = {**AUTH, "X-Forwarded-Proto": "https" if port == "http" else "http"}
    router = TestClient(app, client=(ROUTER, 4000), headers=headers)
    stranger = TestClient(app, client=("192.168.1.99", 4000), headers=headers)
    batch = BATCH.format(now=int(time.time()))

    assert stranger.post("/api/ingest/leases", json={"content": ""}).status_code == 403
    bad = {"Authorization": "Bearer wrong"}
    assert router.post("/api/ingest/leases", json={}, headers=bad).status_code == 401
    assert router.post("/api/ingest/telemetry", content=b"x" * 1_100_000).status_code == 413
    assert router.post("/api/ingest/telemetry", content=b"{").status_code == 400
    assert router.post("/api/ingest/leases", json={"content": 5}).status_code == 422
    assert router.post("/api/ingest/logs", content=b"").status_code == 422
    assert router.get("/api/health").status_code == 200
    assert _count(stats, port) == {"address": 1, "token": 1, "too_large": 1, "malformed": 3}
    snapshot = stats.upload_ports.snapshot(plain_open=True, encrypted_status="on")
    assert not snapshot["plain_senders"] and not snapshot["last_encrypted_at"]

    assert router.post(batch, content=b"").status_code == 200
    snapshot = stats.upload_ports.snapshot(plain_open=True, encrypted_status="on")
    assert [s["address"] for s in snapshot["plain_senders"]] == ([ROUTER] * (port == "http"))
    assert snapshot["encrypted_in_use"] is (port == "https")


def test_udp_is_counted_without_flooding_the_log(
    db: WatchdogDB, caplog: pytest.LogCaptureFixture
) -> None:
    stats = CollectorStats()
    proto = SyslogUDPProtocol(
        db, allowed_networks=parse_allowed_networks([ROUTER]), stats=stats, max_per_sec=2
    )
    with caplog.at_level(logging.INFO):
        for i in range(1000):
            proto.datagram_received(LINE, (f"10.0.0.{i % 250}", 5514))
        proto.datagram_received(b" \n", (ROUTER, 5514))
        for _ in range(500):
            proto.datagram_received(LINE, (ROUTER, 5514))
    counts = _count(stats, "udp")
    assert counts.pop("rate_limited") == stats.snapshot()["syslog_dropped_datagrams"] > 400
    assert counts == {"address": 1000, "malformed": 1}
    assert len(caplog.records) == 1
    [sender] = stats.upload_ports.snapshot(plain_open=True, encrypted_status="on")[
        "plain_senders"
    ]
    assert sender["address"] == ROUTER


def test_failed_encrypted_connections_are_counted(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("app.tls.MAX_CONNECTIONS_PER_ADDRESS", 1)
    cfg = _live_settings(tmp_path, plain_ingest=False)
    with TestClient(create_app(cfg)) as client:

        def rejected() -> dict[str, int]:
            return client.get("/api/logs/uploads").json()["ports"]["rejected"]["https"]

        def wait_for(reason: str) -> None:
            deadline = time.monotonic() + 5
            while not rejected()[reason]:
                assert time.monotonic() < deadline
                time.sleep(0.02)

        with socket.create_connection(("127.0.0.1", cfg.ingest_tls_port)) as sock:
            sock.sendall(b"GET / HTTP/1.0\r\n\r\n")
            wait_for("handshake")
        context = _client_context(tmp_path / "ingest-tls.crt")
        deadline = time.monotonic() + 5
        while True:  # The failed connection may still be closing
            try:
                first = _connect(cfg.ingest_tls_port, tmp_path / "ingest-tls.crt", context=context)
                break
            except OSError:
                assert time.monotonic() < deadline
        with first, socket.create_connection(("127.0.0.1", cfg.ingest_tls_port)):
            wait_for("rate_limited")


def test_public_health_has_no_details(tmp_path: Path) -> None:
    cfg = _live_settings(tmp_path, admin_token="admin")
    app = create_app(cfg)
    with TestClient(app) as client:
        for _ in range(3):
            app.state.collector_stats.upload_ports.rejected("http", "token")
        app.state.collector_stats.upload_ports.accepted("udp", ACCESS_POINT)
        health = client.get("/api/health")
        assert health.status_code == 200
        assert ACCESS_POINT not in health.text
        assert "rejected" not in health.text and "advice" not in health.text
        assert client.get("/api/logs/uploads").status_code == 401


# --- Why log lines are missing ---


def _record(db: WatchdogDB, logd: str, entries: list[tuple[int, str]]) -> None:
    with db.write_transaction():
        db.record_log_entries(
            boot_id="aaaaaaaa", logd_id=logd, address=ROUTER, entries=entries
        )


def _at(minute: int) -> str:
    return f"2026-01-01T{10 + minute // 60}:{minute % 60:02d}:00+00:00"


def _probe(db: WatchdogDB, minutes: range) -> None:
    db.insert_wan_probes(
        [{"timestamp": _at(m), "target": "192.0.2.1:443", "success": True} for m in minutes]
    )


def _reason(db: WatchdogDB) -> str | None:
    return db.get_log_upload_status()["gaps"][0]["reason"]


def test_gap_reason_only_if_known(db: WatchdogDB) -> None:
    _record(db, "1", [(5, _at(10)), (50, _at(40))])
    assert _reason(db) is None  # No probes at all, for example because they are off
    _probe(db, range(0, 12))
    _probe(db, range(41, 45))
    assert _reason(db) == "watchdog_off"
    _probe(db, range(20, 21))
    assert _reason(db) is None  # It was running
    _record(db, "2", [(30, _at(50))])
    assert _reason(db) == "log_restarted"


def test_short_gap_has_no_reason(db: WatchdogDB) -> None:
    _probe(db, range(0, 12))
    _record(db, "1", [(5, _at(10)), (50, _at(12))])
    assert _reason(db) is None


def test_dashboard_reply_is_json(tmp_path: Path) -> None:
    ports = UploadPorts()
    ports.accepted("https", ROUTER, log_batch=True)
    reply = json.loads(json.dumps(ports.snapshot(plain_open=True, encrypted_status="on")))
    assert set(reply["rejected"]) == set(upload_ports.PORTS)
