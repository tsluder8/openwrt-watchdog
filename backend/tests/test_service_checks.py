from __future__ import annotations

import asyncio
import contextlib
import logging
import socket
import sqlite3
import ssl
import threading
import time
from collections.abc import Callable, Iterator
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
from fastapi.testclient import TestClient

import app.service_checks as sc
from app.config import DEFAULT_SERVICE_CHECKS, Settings
from app.db import WatchdogDB, utc_now
from app.main import create_app
from app.security import is_public_ip

HOST = "www.example.com"
# Globally routable literals that are only ever passed to a fake connector.
PUBLIC_V4 = "104.16.132.229"
PUBLIC_V6 = "2606:2800:21f:cb07:6820:80da:af6b:8b2c"
SERVICES = (("Example", HOST),)


@pytest.fixture(autouse=True)
def _no_network(monkeypatch: pytest.MonkeyPatch) -> None:
    """Any lookup or connection a test does not replace is an error."""

    def _refuse(*args: Any, **_kwargs: Any) -> Any:
        raise AssertionError(f"unexpected network use: {args}")

    monkeypatch.setattr(sc, "_getaddrinfo", _refuse)
    monkeypatch.setattr(sc, "_connect", _refuse)


@pytest.fixture
def db(tmp_path: Path) -> Iterator[WatchdogDB]:
    database = WatchdogDB(tmp_path / "w.db")
    yield database
    database.close()


def _resolve_to(monkeypatch: pytest.MonkeyPatch, *addresses: str) -> None:
    monkeypatch.setattr(sc, "_getaddrinfo", lambda _host: list(addresses))


# --- Local TLS server ---------------------------------------------------------


@pytest.fixture(scope="module")
def tls_files(tmp_path_factory: pytest.TempPathFactory) -> Path:
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, HOST)])
    now = datetime.now(timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=1))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(HOST)]), critical=False)
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(key, hashes.SHA256())
    )
    pem = tmp_path_factory.mktemp("tls") / "server.pem"
    pem.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
        + cert.public_bytes(serialization.Encoding.PEM)
    )
    return pem


@contextlib.contextmanager
def _server(
    monkeypatch: pytest.MonkeyPatch,
    tls_files: Path,
    reply: bytes | None,
    *,
    tls: bool = True,
) -> Iterator[dict[str, Any]]:
    """Serve one-shot replies locally; ``reply=None`` stays silent."""
    seen: dict[str, Any] = {"requests": [], "sni": [], "connected": []}
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(tls_files)
    context.sni_callback = lambda _s, name, _c: seen["sni"].append(name)
    listener = socket.create_server(("127.0.0.1", 0))
    done = threading.Event()

    def _serve() -> None:
        while True:
            try:
                conn, _ = listener.accept()
            except OSError:
                return
            with contextlib.suppress(OSError), conn:
                if not tls:
                    conn.recv(4096)
                    conn.sendall(b"not tls at all\r\n")
                    continue
                with context.wrap_socket(conn, server_side=True) as tls_conn:
                    seen["requests"].append(tls_conn.recv(4096))
                    if reply is None:
                        done.wait(5)
                    else:
                        tls_conn.sendall(reply)

    thread = threading.Thread(target=_serve, daemon=True)
    thread.start()

    def _connect(address: str, timeout_s: float) -> socket.socket:
        seen["connected"].append(address)
        return socket.create_connection(listener.getsockname(), timeout=timeout_s)

    monkeypatch.setattr(sc, "_connect", _connect)
    _resolve_to(monkeypatch, PUBLIC_V4)
    try:
        yield seen
    finally:
        done.set()
        listener.shutdown(socket.SHUT_RDWR)
        listener.close()
        thread.join(5)


def _check(tls_files: Path | None = None, host: str = HOST) -> dict[str, Any]:
    context = sc._create_ssl_context()
    if tls_files is not None:
        context.load_verify_locations(tls_files)
    return sc.check_service("Example", host, context=context)


@pytest.mark.parametrize(
    ("status", "ok"),
    [(200, True), (301, True), (403, True), (405, True), (429, True), (500, False), (503, False)],
)
def test_http_status_mapping(
    monkeypatch: pytest.MonkeyPatch, tls_files: Path, status: int, ok: bool
) -> None:
    reply = f"HTTP/1.1 {status} X\r\nLocation: https://192.0.2.1/\r\n\r\n".encode()
    with _server(monkeypatch, tls_files, reply) as seen:
        result = _check(tls_files)
    assert result["success"] is ok
    assert result["status_code"] == status
    assert result["response_ms"] > 0
    assert (result["step"], result["reason"]) == (("", "") if ok else ("http", "server_error"))
    # One request to the validated address, no redirect followed, name kept for SNI.
    assert seen["connected"] == [PUBLIC_V4]
    assert seen["sni"] == [HOST]
    (request,) = seen["requests"]
    assert request.startswith(b"HEAD / HTTP/1.1\r\nHost: www.example.com\r\n")
    assert b"cookie" not in request.lower() and b"authorization" not in request.lower()
    assert b"watchdog" not in request.lower()


@pytest.mark.parametrize(
    ("reply", "reason"),
    [(b"", "closed"), (b"SSH-2.0-nope\r\n", "invalid_response"), (None, "timeout")],
)
def test_http_step_failures(
    monkeypatch: pytest.MonkeyPatch, tls_files: Path, reply: bytes | None, reason: str
) -> None:
    monkeypatch.setattr(sc, "STEP_TIMEOUT_S", 0.5)
    with _server(monkeypatch, tls_files, reply):
        result = _check(tls_files)
    assert (result["step"], result["reason"]) == ("http", reason)
    assert result["success"] is False and result["response_ms"] is None


def test_tls_step_failures(monkeypatch: pytest.MonkeyPatch, tls_files: Path) -> None:
    ok = b"HTTP/1.1 200 OK\r\n\r\n"
    with _server(monkeypatch, tls_files, ok) as seen:
        untrusted = _check()
        wrong_name = _check(tls_files, host="www.example.net")
        assert seen["requests"] == [] or all(r == b"" for r in seen["requests"])
    for result in (untrusted, wrong_name):
        assert (result["step"], result["reason"]) == ("tls", "certificate")
    with _server(monkeypatch, tls_files, ok, tls=False):
        result = _check(tls_files)
    assert (result["step"], result["reason"]) == ("tls", "error")


@pytest.mark.parametrize(
    ("error", "reason"),
    [
        (TimeoutError("timed out"), "timeout"),
        (ConnectionRefusedError(111, "refused"), "refused"),
        (OSError(101, "Network is unreachable"), "unreachable"),
        (ConnectionResetError(104, "reset"), "error"),
    ],
)
def test_connect_step_failures(
    monkeypatch: pytest.MonkeyPatch, error: OSError, reason: str
) -> None:
    def _fail(_address: str, _timeout: float) -> socket.socket:
        raise error

    _resolve_to(monkeypatch, PUBLIC_V4)
    monkeypatch.setattr(sc, "_connect", _fail)
    result = _check()
    assert (result["step"], result["reason"]) == ("connect", reason)


# --- DNS ----------------------------------------------------------------------


@pytest.mark.parametrize(
    ("error", "reason"),
    [
        (socket.gaierror(socket.EAI_NONAME, "Name or service not known"), "no_address"),
        (socket.gaierror(socket.EAI_NODATA, "No address"), "no_address"),
        (socket.gaierror(socket.EAI_AGAIN, "Temporary failure"), "resolver_error"),
        (socket.gaierror(socket.EAI_FAIL, "Failure"), "resolver_error"),
    ],
)
def test_dns_errors(
    monkeypatch: pytest.MonkeyPatch, error: OSError, reason: str
) -> None:
    def _fail(_host: str) -> list[str]:
        raise error

    monkeypatch.setattr(sc, "_getaddrinfo", _fail)
    result = _check()
    assert (result["step"], result["reason"]) == ("dns", reason)


def test_dns_timeout_does_not_wait_for_the_resolver(monkeypatch: pytest.MonkeyPatch) -> None:
    release = threading.Event()

    def _hang(_host: str) -> list[str]:
        release.wait(5)
        return []

    monkeypatch.setattr(sc, "_getaddrinfo", _hang)
    started = time.monotonic()
    with pytest.raises(sc.CheckFailure) as caught:
        sc.resolve_public_addresses(HOST, timeout_s=0.05)
    release.set()
    assert (caught.value.step, caught.value.reason) == ("dns", "timeout")
    assert time.monotonic() - started < 2


def test_lookup_is_absolute(monkeypatch: pytest.MonkeyPatch) -> None:
    asked: list[str] = []

    def _fake(host: str, _port: int, **_kwargs: Any) -> list[Any]:
        asked.append(host)
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (PUBLIC_V4, 443))] * 2

    monkeypatch.undo()
    monkeypatch.setattr(socket, "getaddrinfo", _fake)
    assert sc._getaddrinfo(HOST) == [PUBLIC_V4]
    assert asked == [f"{HOST}."]


@pytest.mark.parametrize(
    ("addresses", "reason"),
    [
        (["0.0.0.0"], "null_address"),
        (["::"], "null_address"),
        (["0.0.0.0", PUBLIC_V6], "null_address"),
        (["192.168.1.1"], "non_public_address"),
        (["127.0.0.1", "::1"], "non_public_address"),
        (["169.254.169.254"], "non_public_address"),
        (["::ffff:10.0.0.1", "fe80::1%eth0", "fd00::1"], "non_public_address"),
        (["192.0.2.1", "2001:db8::1"], "non_public_address"),
        ([], "no_address"),
    ],
)
def test_blocked_style_answers_are_never_connected_to(
    monkeypatch: pytest.MonkeyPatch, addresses: list[str], reason: str
) -> None:
    _resolve_to(monkeypatch, *addresses)
    # The autouse fixture fails the test on any connection.
    result = _check()
    assert (result["step"], result["reason"]) == ("dns", reason)


def test_mixed_answers_connect_only_to_public_addresses(
    monkeypatch: pytest.MonkeyPatch, tls_files: Path
) -> None:
    with _server(monkeypatch, tls_files, b"HTTP/1.1 200 OK\r\n\r\n") as seen:
        _resolve_to(monkeypatch, "192.168.1.1", "64:ff9b::6810:84e5", PUBLIC_V4)
        assert _check(tls_files)["success"] is True
    assert seen["connected"] == [PUBLIC_V4]


def test_is_public_ip() -> None:
    assert is_public_ip(PUBLIC_V4) and is_public_ip(PUBLIC_V6)
    for raw in (
        "10.0.0.1",
        "172.16.0.1",
        "198.18.0.1",
        "224.0.0.1",
        "255.255.255.255",
        "fec0::1",
        "2002:a00:1::1",
        "64:ff9b::a00:1",
        "ff02::1",
        "",
        "not-an-ip",
    ):
        assert not is_public_ip(raw), raw


# --- IPv4 and IPv6 ------------------------------------------------------------


def test_host_without_ipv6_falls_back_to_ipv4(
    monkeypatch: pytest.MonkeyPatch, tls_files: Path
) -> None:
    with _server(monkeypatch, tls_files, b"HTTP/1.1 200 OK\r\n\r\n") as seen:
        connect_locally = sc._connect

        def _connect(address: str, timeout_s: float) -> socket.socket:
            if ":" in address:
                seen["connected"].append(address)
                raise OSError(101, "Network is unreachable")
            return connect_locally(address, timeout_s)

        monkeypatch.setattr(sc, "_connect", _connect)
        v6 = [f"2606:4700::{i}" for i in range(1, 6)]
        _resolve_to(monkeypatch, *v6, PUBLIC_V4)
        assert _check(tls_files)["success"] is True
    assert seen["connected"] == [v6[0], PUBLIC_V4]


@pytest.mark.parametrize("order", [(PUBLIC_V6, PUBLIC_V4), (PUBLIC_V4, PUBLIC_V6)])
def test_missing_ipv6_does_not_hide_the_ipv4_failure(
    monkeypatch: pytest.MonkeyPatch, order: tuple[str, str]
) -> None:
    def _connect(address: str, _timeout: float) -> socket.socket:
        raise OSError(101, "unreachable") if ":" in address else TimeoutError()

    _resolve_to(monkeypatch, *order)
    monkeypatch.setattr(sc, "_connect", _connect)
    result = _check()
    assert (result["step"], result["reason"]) == ("connect", "timeout")


# --- Configuration ------------------------------------------------------------


def test_parse_service_checks_skips_invalid_entries(caplog: pytest.LogCaptureFixture) -> None:
    bad = [
        "no-separator.example.com",
        "=www.example.com",
        "Bad\nName=www.example.org",
        "<b>=www.example.org",
        "Url=https://www.example.org",
        "Path=www.example.org/x",
        "Port=www.example.org:443",
        "User=me@www.example.org",
        "V4=192.0.2.1",
        "Short=127.1",
        "V6=2001:db8::1",
        "V6b=[2001:db8::1]",
        "Local=localhost",
        "Empty=",
        "Dash=-x.example.org",
        "Long=" + "a" * 64 + ".example.org",
        "good=other.example.org",
        "Other=WWW.example.com",
    ]
    with caplog.at_level(logging.WARNING):
        parsed = sc.parse_service_checks([" Good = WWW.Example.com ", *bad])
    assert parsed == (("Good", "www.example.com"),)
    assert len(caplog.records) == len(bad)
    assert all("\n" not in r.getMessage() for r in caplog.records)


def test_service_count_is_capped(caplog: pytest.LogCaptureFixture) -> None:
    parsed = sc.parse_service_checks([f"S{i}=s{i}.example.com" for i in range(20)])
    assert len(parsed) == sc.MAX_SERVICES
    assert len(caplog.records) == 20 - sc.MAX_SERVICES


def test_settings_from_env(monkeypatch: pytest.MonkeyPatch) -> None:
    for key in ("ENABLE_SERVICE_CHECKS", "SERVICE_CHECKS", "SERVICE_CHECK_INTERVAL_SECONDS"):
        monkeypatch.delenv(f"WATCHDOG_{key}", raising=False)
    cfg = Settings.from_env()
    assert cfg.enable_service_checks is False
    assert cfg.service_checks == DEFAULT_SERVICE_CHECKS
    assert cfg.service_check_interval_seconds == 300
    assert [n for n, _ in sc.parse_service_checks(cfg.service_checks)] == [
        "Netflix",
        "YouTube",
        "Facebook",
        "Instagram",
    ]
    # run-podman.sh passes an empty list through when the variable is unset.
    monkeypatch.setenv("WATCHDOG_SERVICE_CHECKS", "")
    monkeypatch.setenv("WATCHDOG_ENABLE_SERVICE_CHECKS", "1")
    monkeypatch.setenv("WATCHDOG_SERVICE_CHECK_INTERVAL_SECONDS", "1")
    cfg = Settings.from_env()
    assert cfg.enable_service_checks is True
    assert cfg.service_checks == DEFAULT_SERVICE_CHECKS
    assert cfg.service_check_interval_seconds == sc.MIN_INTERVAL_SECONDS
    monkeypatch.setenv("WATCHDOG_SERVICE_CHECKS", "A=a.example.com, B=b.example.com,")
    assert Settings.from_env().service_checks == ("A=a.example.com", "B=b.example.com")


# --- Storage and summary ------------------------------------------------------


def _row(minutes_ago: float, ok: bool = True, host: str = HOST, **extra: Any) -> dict[str, Any]:
    return {
        "timestamp": (utc_now() - timedelta(minutes=minutes_ago)).isoformat(),
        "name": "Example",
        "hostname": host,
        "success": ok,
        "step": "" if ok else "connect",
        "reason": "" if ok else "timeout",
        "status_code": 200 if ok else None,
        "response_ms": 100.0 if ok else None,
        "error": "",
        **extra,
    }


def test_summary_covers_configured_services_and_whole_window(db: WatchdogDB) -> None:
    # Once a minute for 25h; the first hour in the window failed.
    db.insert_service_checks(
        [_row(m, ok=m <= 23 * 60, response_ms=200.0) for m in range(25 * 60, 0, -1)]
        + [_row(1, host="retired.example.com")]
    )
    db.active_service_checks = (("Renamed", HOST), ("New", "new.example.com"))
    summary = db.get_service_check_summary()
    first, second = summary["services"]
    assert (first["name"], first["hostname"]) == ("Renamed", HOST)
    assert first["sample_count"] in (1439, 1440)
    assert first["uptime_pct"] == pytest.approx(23 / 24 * 100, abs=0.1)
    assert first["avg_response_ms"] == 200.0
    assert first["latest"]["success"] is True
    span = datetime.fromisoformat(first["latest"]["timestamp"]) - datetime.fromisoformat(
        first["first_timestamp"]
    )
    assert timedelta(hours=23, minutes=55) < span < timedelta(hours=24)
    assert second["latest"] is None and second["sample_count"] == 0


def test_internet_down_is_only_a_label(db: WatchdogDB) -> None:
    db.active_service_checks = SERVICES

    def _down(**kwargs: Any) -> bool:
        return db.get_service_check_summary(**kwargs)["services"][0]["latest"]["internet_down"]

    db.insert_service_checks([_row(10, ok=False)])
    assert _down() is False
    assert _down(router_wan_down=True) is True

    old = db.open_wan_outage(started_at=(utc_now() - timedelta(hours=3)).isoformat())
    # Probing is off, so the open row is a leftover that nothing will close.
    assert _down() is False
    db.active_wan_probe_targets = ("192.0.2.10:443",)
    assert _down() is True
    db.close_wan_outage(old["id"], ended_at=(utc_now() - timedelta(hours=2)).isoformat())
    assert _down() is False

    # Noticed by the WAN probe a minute after the check failed, over since.
    recent = db.open_wan_outage(started_at=(utc_now() - timedelta(minutes=9)).isoformat())
    db.close_wan_outage(recent["id"], ended_at=(utc_now() - timedelta(minutes=5)).isoformat())
    assert _down() is True

    db.insert_service_checks([_row(4, ok=False)])
    assert _down() is False
    db.insert_service_checks([_row(1)])
    assert _down(router_wan_down=True) is False


def test_pruning(db: WatchdogDB) -> None:
    db.insert_service_checks([_row(60 * 24 * 20), _row(5)])
    db.prune_old_records(14)
    with db._read_connection() as conn:
        assert conn.execute("SELECT COUNT(*) FROM service_checks").fetchone()[0] == 1


def test_existing_database_gains_the_table(tmp_path: Path) -> None:
    path = tmp_path / "old.db"
    first = WatchdogDB(path)
    first.insert_wan_probes(
        [{"timestamp": utc_now().isoformat(), "target": "192.0.2.1:443", "success": True}]
    )
    first.close()
    raw = sqlite3.connect(path)
    raw.execute("DROP TABLE service_checks")
    raw.commit()
    raw.close()

    upgraded = WatchdogDB(path)
    try:
        upgraded.active_service_checks = SERVICES
        upgraded.insert_service_checks([_row(1)])
        assert upgraded.get_service_check_summary()["services"][0]["sample_count"] == 1
        assert len(upgraded.get_wan_probe_summary()["targets"]) == 1
    finally:
        upgraded.close()


# --- Loop ---------------------------------------------------------------------




class _Clock:
    """Fake clocks: ``suspend`` moves wall time only, like a sleeping host."""

    def __init__(self, monkeypatch: pytest.MonkeyPatch) -> None:
        self.wall, self.mono = 1_000_000.0, 0.0
        self.slept: list[float] = []
        self.on_sleep: Callable[[int], None] = lambda _n: None
        monkeypatch.setattr(sc, "time", self)

    def time(self) -> float:
        return self.wall

    def monotonic(self) -> float:
        return self.mono

    def suspend(self, seconds: float) -> None:
        self.wall += seconds

    async def sleep(self, seconds: float) -> None:
        self.slept.append(seconds)
        self.wall += seconds
        self.mono += seconds
        self.on_sleep(len(self.slept))


def _run_loop(
    db: WatchdogDB,
    clock: _Clock,
    monkeypatch: pytest.MonkeyPatch,
    sweep: Callable[[int], list[dict[str, Any]]],
    sweeps: int,
) -> list[float]:
    """Run the loop for ``sweeps`` sweeps; returns the fake time of each one."""
    times: list[float] = []

    def _fake(_services: Any, _stop: Any) -> list[dict[str, Any]]:
        if len(times) == sweeps:
            raise SystemExit  # Not an Exception, so it ends the loop.
        times.append(clock.mono)
        return sweep(len(times))

    monkeypatch.setattr(sc, "check_services_once", _fake)

    async def _main() -> None:
        await sc.run_service_check_loop(db, SERVICES, 300, sleep=clock.sleep)

    with pytest.raises(SystemExit):
        asyncio.run(_main())
    return times


def _stored(db: WatchdogDB) -> int:
    with db._read_connection() as conn:
        return conn.execute("SELECT COUNT(*) FROM service_checks").fetchone()[0]


def test_sweep_interrupted_by_sleep_is_discarded(
    db: WatchdogDB, monkeypatch: pytest.MonkeyPatch
) -> None:
    clock = _Clock(monkeypatch)

    def _sweep(n: int) -> list[dict[str, Any]]:
        if n == 1:
            clock.suspend(3600)
            return [_row(0, ok=False)]
        return [_row(0)]

    times = _run_loop(db, clock, monkeypatch, _sweep, 2)
    assert times == [0.0, 15.0]  # Retried right after the settle delay.
    assert _stored(db) == 1
    db.active_service_checks = SERVICES
    assert db.get_service_check_summary()["services"][0]["uptime_pct"] == 100.0


def test_resume_between_sweeps_waits_for_the_network(
    db: WatchdogDB, monkeypatch: pytest.MonkeyPatch
) -> None:
    clock = _Clock(monkeypatch)
    # Suspended during the second 30s slice, and again while settling.
    clock.on_sleep = lambda n: clock.suspend(3600) if n in (2, 3) else None
    times = _run_loop(db, clock, monkeypatch, lambda _n: [_row(0)], 2)
    assert clock.slept[:4] == [30.0, 30.0, 15.0, 15.0]
    assert times == [0.0, 90.0]


def test_loop_keeps_its_interval_and_survives_errors(
    db: WatchdogDB, monkeypatch: pytest.MonkeyPatch
) -> None:
    clock = _Clock(monkeypatch)

    def _sweep(n: int) -> list[dict[str, Any]]:
        if n == 1:
            raise RuntimeError("boom")
        return [_row(0)]

    assert _run_loop(db, clock, monkeypatch, _sweep, 3) == [0.0, 300.0, 600.0]
    assert _stored(db) == 2


def test_concurrency_is_bounded_and_stop_ends_the_sweep(monkeypatch: pytest.MonkeyPatch) -> None:
    lock, running, peak = threading.Lock(), 0, 0
    stop = threading.Event()

    def _fake(name: str, host: str, **_kwargs: Any) -> dict[str, Any]:
        nonlocal running, peak
        with lock:
            running += 1
            peak = max(peak, running)
        time.sleep(0.02)
        with lock:
            running -= 1
        return {"name": name}

    monkeypatch.setattr(sc, "check_service", _fake)
    services = [(f"S{i}", f"s{i}.example.com") for i in range(sc.MAX_SERVICES)]
    assert [r["name"] for r in sc.check_services_once(services, stop)] == [n for n, _ in services]
    assert peak <= sc.MAX_CONCURRENT_CHECKS
    stop.set()
    assert sc.check_services_once(services, stop) == []


# --- App ----------------------------------------------------------------------


def _settings(tmp_path: Path, **overrides: Any) -> Settings:
    return replace(
        Settings.from_env(),
        db_path=tmp_path / "app.db",
        enable_syslog=False,
        enable_wan_probe=False,
        ingest_port=0,
        frontend_dist=tmp_path / "none",
        read_cache_ttl_seconds=0.0,
        **overrides,
    )


@pytest.mark.parametrize("entries", [None, ("Bad=https://www.example.com/",)])
def test_nothing_runs_or_appears_without_services(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, entries: tuple[str, ...] | None
) -> None:
    def _fail(*_a: Any, **_k: Any) -> Any:
        raise AssertionError("the check loop must not start")

    monkeypatch.setattr("app.main.run_service_check_loop", _fail)
    overrides = {} if entries is None else {"enable_service_checks": True, "service_checks": entries}
    app = create_app(_settings(tmp_path, **overrides))
    with TestClient(app) as client:
        # Leftover rows from an earlier, enabled run stay hidden too.
        app.state.db.insert_service_checks([_row(1)])
        assert "service_checks" not in client.get("/api/router/status").json()


def test_failures_change_nothing_but_their_own_field(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    swept = threading.Event()

    def _all_fail(services: Any, _stop: Any) -> list[dict[str, Any]]:
        swept.set()
        return [_row(0, ok=False, host=host, name=name) for name, host in services]

    release = threading.Event()

    def _gated(services: Any, stop: Any) -> list[dict[str, Any]]:
        release.wait(5)
        return _all_fail(services, stop)

    monkeypatch.setattr(sc, "check_services_once", _gated)
    app = create_app(_settings(tmp_path, enable_service_checks=True))
    db = app.state.db

    def _tables() -> dict[str, list[tuple[Any, ...]]]:
        with db._read_connection() as conn:
            return {
                table: [tuple(r) for r in conn.execute(f"SELECT * FROM {table}")]
                for table in ("alerts", "wan_probes", "wan_outages", "dns_queries")
            }

    with TestClient(app) as client:
        db.insert_wan_probes(
            [
                {
                    "timestamp": utc_now().isoformat(),
                    "target": "192.0.2.10:443",
                    "success": True,
                    "latency_ms": 9.0,
                }
            ]
        )

        def _state() -> tuple[Any, ...]:
            # Everything the health score is computed from.
            status = client.get("/api/router/status").json()
            checks = status.pop("service_checks")
            overview = client.get("/api/overview").json()
            overview.pop("db_size_bytes")
            alerts = client.get("/api/alerts").json()
            return checks, status, overview, alerts, _tables()

        before = _state()
        assert [s["latest"] for s in before[0]["services"]] == [None] * 4
        release.set()
        deadline = time.monotonic() + 5
        after = _state()
        while after[0] == before[0] and time.monotonic() < deadline:
            time.sleep(0.02)
            after = _state()
        assert swept.is_set()
        assert all(s["latest"]["success"] is False for s in after[0]["services"])
        assert after[1:] == before[1:]
