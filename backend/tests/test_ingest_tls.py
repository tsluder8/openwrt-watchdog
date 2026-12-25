"""Issue #80: the encrypted upload port, with real TLS clients and a real server."""

from __future__ import annotations

import asyncio
import contextlib
import gc
import hashlib
import logging
import multiprocessing
import os
import socket
import ssl
import stat
import threading
import time
from collections.abc import Callable, Iterator
from pathlib import Path

import pytest
import uvloop
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from fastapi.testclient import TestClient

from app import tls
from app.config import Settings
from app.db import WatchdogDB
from app.main import create_app, create_ingest_app
from app.security import parse_allowed_networks

TOKEN = "test-ingest-token"
NAME = tls.CERT_HOSTNAME
TELEMETRY = b'{"router_name": "OpenWrt"}'


def _free_port() -> int:
    with socket.create_server(("127.0.0.1", 0)) as sock:
        return sock.getsockname()[1]


def _settings(data: Path, **overrides: object) -> Settings:
    values: dict[str, object] = {
        "db_path": data / "watchdog.db",
        "syslog_host": "127.0.0.1",
        "syslog_port": 0,
        "enable_syslog": False,
        "retention_days": 14,
        "repo_root": data,
        "frontend_dist": data / "dist",
        "api_base_url": "http://127.0.0.1:8080",
        "webhook_url": "",
        "ingest_host": "127.0.0.1",
        "ingest_token": TOKEN,
        **overrides,
    }
    return Settings(**values)  # type: ignore[arg-type]


@pytest.fixture
def data(tmp_path: Path) -> Path:
    path = tmp_path / "data"
    path.mkdir()
    return path


@pytest.fixture(params=["asyncio", "uvloop"])
def new_loop(request: pytest.FixtureRequest) -> Callable[[], asyncio.AbstractEventLoop]:
    """The container runs on uvloop, which has its own TLS code."""
    return asyncio.new_event_loop if request.param == "asyncio" else uvloop.new_event_loop


@contextlib.contextmanager
def _serve(
    data: Path,
    new_loop: Callable[[], asyncio.AbstractEventLoop] = uvloop.new_event_loop,
    allowed_ips: tuple[str, ...] = (),
) -> Iterator[tls.IngestTLSServer]:
    cfg = _settings(data)
    db = WatchdogDB(cfg.db_path)
    app = create_ingest_app(
        db, cfg, allowed_networks=parse_allowed_networks(allowed_ips)
    )
    server = tls.IngestTLSServer("127.0.0.1", _free_port(), data)
    loop = new_loop()
    thread = threading.Thread(target=loop.run_forever, daemon=True)
    thread.start()
    try:
        asyncio.run_coroutine_threadsafe(server.start(app), loop).result(10)
        assert server.status == "on"
        yield server
    finally:
        asyncio.run_coroutine_threadsafe(server.stop(), loop).result(10)
        loop.call_soon_threadsafe(loop.stop)
        thread.join(10)
        loop.close()
        db.close()


def _client_context(cert: Path) -> ssl.SSLContext:
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.load_verify_locations(cert)
    return context


def _connect(
    port: int, cert: Path, name: str = NAME, context: ssl.SSLContext | None = None
) -> ssl.SSLSocket:
    raw = socket.create_connection(("127.0.0.1", port), timeout=5)
    try:
        return (context or _client_context(cert)).wrap_socket(raw, server_hostname=name)
    except BaseException:
        raw.close()
        raise


def _post(sock: socket.socket, token: str = TOKEN, body: bytes = TELEMETRY) -> int:
    sock.sendall(
        (
            f"POST /api/ingest/telemetry HTTP/1.1\r\nHost: {NAME}\r\n"
            f"Authorization: Bearer {token}\r\nContent-Type: application/json\r\n"
            f"Content-Length: {len(body)}\r\n\r\n"
        ).encode()
        + body
    )
    return _status(sock)


def _status(sock: socket.socket) -> int:
    """Read one whole response, so that the connection can be used again."""
    with sock.makefile("rb") as stream:
        status = int(stream.readline().split()[1])
        length = 0
        while line := stream.readline().strip():
            name, _, value = line.partition(b":")
            if name.lower() == b"content-length":
                length = int(value)
        stream.read(length)
    return status


def _wait_until(condition: Callable[[], bool], timeout: float = 5) -> None:
    deadline = time.monotonic() + timeout
    while not condition():
        assert time.monotonic() < deadline
        time.sleep(0.01)


def _open_sockets() -> int:
    count = 0
    for fd in os.listdir("/proc/self/fd"):
        with contextlib.suppress(OSError):
            count += os.readlink(f"/proc/self/fd/{fd}").startswith("socket:")
    return count


def _closed_by_server(sock: socket.socket) -> bool:
    try:
        return sock.recv(1) == b""
    except (ConnectionError, ssl.SSLError):
        return True


def _mode(path: Path) -> int:
    return stat.S_IMODE(path.stat().st_mode)


# --- The certificate ---


def test_certificate_contents_and_file_modes(data: Path) -> None:
    old_umask = os.umask(0)  # Modes must not depend on it
    try:
        cert_path, key_path = tls.ensure_certificate(data)
    finally:
        os.umask(old_umask)
    assert _mode(key_path) == 0o600
    assert _mode(cert_path) == 0o644
    assert sorted(p.name for p in data.iterdir()) == ["ingest-tls.crt", "ingest-tls.key"]
    assert b"PRIVATE" not in cert_path.read_bytes()

    cert = x509.load_pem_x509_certificate(cert_path.read_bytes())
    assert isinstance(cert.public_key(), ec.EllipticCurvePublicKey)
    assert cert.public_key().curve.name == "secp256r1"
    assert cert.not_valid_before_utc.year == 2020
    assert cert.not_valid_after_utc.year == 2049
    names = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    assert names.get_values_for_type(x509.DNSName) == [NAME]
    # Tag 0x17 is UTCTime; 0x18 would be GeneralizedTime.
    der = cert.public_bytes(serialization.Encoding.DER)
    assert b"\x17\x0d200101000000Z\x17\x0d491231235959Z" in der


def test_key_is_private_before_it_has_its_name(
    data: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    modes: dict[str, int] = {}
    real_link = os.link

    def link(src: str, dst: Path) -> None:
        modes[Path(dst).name] = _mode(Path(src))
        real_link(src, dst)

    monkeypatch.setattr(tls.os, "link", link)
    tls.ensure_certificate(data)
    assert modes == {"ingest-tls.key": 0o600, "ingest-tls.crt": 0o644}


def test_certificate_bytes_never_change_for_a_key() -> None:
    """If this fails, a restored certificate no longer matches the one on routers."""
    pem = tls._build_certificate(ec.derive_private_key(80, ec.SECP256R1()))
    der = x509.load_pem_x509_certificate(pem).public_bytes(serialization.Encoding.DER)
    assert hashlib.sha256(der).hexdigest() == "4c761bb8164c958c78084aca563db6c746f1b5d0eb2e5db361d76e61cabc6ec1"


# --- Partial and broken states ---


def _snapshot(data: Path) -> dict[str, bytes]:
    return {p.name: p.read_bytes() for p in data.iterdir() if p.is_file()}


def test_existing_files_are_kept(data: Path) -> None:
    tls.ensure_certificate(data)
    before = _snapshot(data)
    tls.create_server_context(data)
    assert _snapshot(data) == before


def test_lost_certificate_is_restored_identically(data: Path) -> None:
    cert_path, _ = tls.ensure_certificate(data)
    before = _snapshot(data)
    cert_path.unlink()
    tls.ensure_certificate(data)
    assert _snapshot(data) == before


def _remove_key(data: Path) -> None:
    (data / tls.KEY_FILENAME).unlink()


def _other_key(data: Path) -> None:
    other = data / "other"
    other.mkdir()
    (data / tls.KEY_FILENAME).write_bytes(tls.ensure_certificate(other)[1].read_bytes())


def _password_key(data: Path) -> None:
    (data / tls.KEY_FILENAME).write_bytes(
        ec.generate_private_key(ec.SECP256R1()).private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.BestAvailableEncryption(b"test"),
        )
    )


def _truncate(name: str, size: int) -> Callable[[Path], None]:
    return lambda data: os.truncate(data / name, size)


def _replace(name: str, make: Callable[[Path], object]) -> Callable[[Path], None]:
    def change(data: Path) -> None:
        (data / name).unlink()
        make(data / name)

    return change


BROKEN: dict[str, tuple[Callable[[Path], None], str]] = {
    "key missing": (_remove_key, "ingest-tls.key is missing"),
    "mismatch": (_other_key, "do not belong together"),
    "key empty": (_truncate(tls.KEY_FILENAME, 0), "ingest-tls.key is damaged"),
    "key cut off": (_truncate(tls.KEY_FILENAME, 90), "ingest-tls.key is damaged"),
    "key with password": (_password_key, "not an unencrypted PEM private key"),
    "certificate empty": (_truncate(tls.CERT_FILENAME, 0), "ingest-tls.crt is damaged"),
    "certificate cut off": (_truncate(tls.CERT_FILENAME, 90), "ingest-tls.crt is damaged"),
    "key is a folder": (_replace(tls.KEY_FILENAME, Path.mkdir), "Is a directory"),
    "key is a pipe": (_replace(tls.KEY_FILENAME, os.mkfifo), "ingest-tls.key is damaged"),
    "key is a dangling link": (
        _replace(tls.KEY_FILENAME, lambda p: p.symlink_to("gone")),
        "No such file",
    ),
    "key unreadable": (lambda d: (d / tls.KEY_FILENAME).chmod(0), "Permission denied"),
    "certificate unreadable": (
        lambda d: (d / tls.CERT_FILENAME).chmod(0),
        "Permission denied",
    ),
}


@pytest.mark.parametrize("state", BROKEN)
def test_broken_state_is_reported_and_left_alone(
    data: Path, state: str, caplog: pytest.LogCaptureFixture
) -> None:
    if "unreadable" in state and os.geteuid() == 0:
        pytest.skip("root can read everything")
    tls.ensure_certificate(data)
    change, message = BROKEN[state]
    change(data)
    names = sorted(p.name for p in data.iterdir())
    plain_port = _free_port()

    # The rest of Watchdog runs, and /api/health reports it without details.
    app = create_app(
        _settings(data, ingest_port=plain_port, ingest_tls_port=_free_port())
    )
    with TestClient(app) as client:
        health = client.get("/api/health")
        assert health.status_code == 200
        assert health.json()["ingest_tls_status"] == "error"
        assert "ingest-tls" not in health.text and str(data) not in health.text
        with socket.create_connection(("127.0.0.1", plain_port), timeout=5) as sock:
            assert _post(sock) == 200
    assert message in caplog.text
    assert "PRIVATE KEY" not in caplog.text
    left = [p.name for p in data.iterdir() if not p.name.startswith("watchdog.db")]
    assert sorted(left) == names


def test_open_key_file_is_locked_down(data: Path) -> None:
    _, key_path = tls.ensure_certificate(data)
    key_path.chmod(0o644)
    tls.ensure_certificate(data)
    assert _mode(key_path) == 0o600


def test_read_only_data_folder_is_reported(data: Path) -> None:
    if os.geteuid() == 0:
        pytest.skip("root can write everywhere")
    data.chmod(0o500)
    try:
        with pytest.raises(tls.TLSSetupError, match="Could not create ingest-tls.key"):
            tls.ensure_certificate(data)
    finally:
        data.chmod(0o700)


def _start_together(data: Path, barrier, results) -> None:  # type: ignore[no-untyped-def]
    barrier.wait()
    try:
        tls.create_server_context(data)
        results.put((data / tls.CERT_FILENAME).read_bytes())
    except Exception as exc:
        results.put(repr(exc))


def test_simultaneous_starts_agree(data: Path) -> None:
    ctx = multiprocessing.get_context("spawn")
    count = 6
    barrier = ctx.Barrier(count)
    results = ctx.Queue()
    workers = [
        ctx.Process(target=_start_together, args=(data, barrier, results))
        for _ in range(count)
    ]
    for worker in workers:
        worker.start()
    seen = {results.get(timeout=60) for _ in workers}
    for worker in workers:
        worker.join(10)
    assert seen == {(data / tls.CERT_FILENAME).read_bytes()}
    assert len(list(data.iterdir())) == 2


@pytest.mark.parametrize("winner", ["key", "both"])
def test_another_start_wins_the_race(
    data: Path, monkeypatch: pytest.MonkeyPatch, winner: str
) -> None:
    """The other process creates its files just before this one creates its key."""
    real_create = tls._create_file
    raced = False

    def create(path: Path, content: bytes, mode: int) -> bool:
        nonlocal raced
        if not raced:
            raced = True
            tls.ensure_certificate(data)
            if winner == "key":
                (data / tls.CERT_FILENAME).unlink()
        return real_create(path, content, mode)

    monkeypatch.setattr(tls, "_create_file", create)
    tls.create_server_context(data)


# --- The server ---


def test_pinned_certificate_is_accepted(data: Path, new_loop) -> None:  # type: ignore[no-untyped-def]
    for _ in range(2):  # A restart keeps the certificate that the client has
        with _serve(data, new_loop) as server:
            cert = data / "copied.crt"
            if not cert.exists():
                cert.write_bytes((data / tls.CERT_FILENAME).read_bytes())
            for version in (ssl.TLSVersion.TLSv1_2, ssl.TLSVersion.TLSv1_3):
                context = _client_context(cert)
                context.minimum_version = context.maximum_version = version
                with _connect(server.port, cert, context=context) as sock:
                    assert _post(sock) == 200
                    assert _post(sock, token="wrong") == 401


def test_other_certificate_and_wrong_name_are_refused(data: Path, tmp_path: Path) -> None:
    other = tmp_path / "other"
    other.mkdir()
    other_cert, _ = tls.ensure_certificate(other)
    with _serve(data) as server:
        cert = data / tls.CERT_FILENAME
        for trusted, name, reason in (
            (other_cert, NAME, "certificate verify failed"),
            (cert, "watchdog.example", "Hostname mismatch"),
            (cert, "127.0.0.1", "IP address mismatch"),
        ):
            with pytest.raises(ssl.SSLCertVerificationError, match=reason):
                _connect(server.port, trusted, name)
        with _connect(server.port, cert) as sock:
            assert _post(sock) == 200


@pytest.mark.filterwarnings("ignore::DeprecationWarning")
def test_tls_1_1_is_refused(data: Path, caplog: pytest.LogCaptureFixture) -> None:
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    context.set_ciphers("ALL:@SECLEVEL=0")  # Otherwise OpenSSL refuses on its own
    context.minimum_version = ssl.TLSVersion.TLSv1
    context.maximum_version = ssl.TLSVersion.TLSv1_1
    with caplog.at_level(logging.DEBUG, logger="app.tls"), _serve(data) as server:
        with pytest.raises((ssl.SSLError, ConnectionError)):
            _connect(server.port, data / tls.CERT_FILENAME, context=context)
        # The server refused the version; it was not the client giving up.
        _wait_until(lambda: "UNSUPPORTED_PROTOCOL" in caplog.text)


def test_allowlist_token_and_body_limit_apply(data: Path) -> None:
    cert = data / tls.CERT_FILENAME
    with _serve(data, allowed_ips=("192.168.1.1",)) as server:
        with _connect(server.port, cert) as sock:
            assert _post(sock) == 403
    with _serve(data, allowed_ips=("127.0.0.1",)) as server:
        with _connect(server.port, cert) as sock:
            assert _post(sock, token="wrong") == 401
        with _connect(server.port, cert) as sock:
            assert _post(sock) == 200
        with _connect(server.port, cert) as sock:
            sock.sendall(
                f"POST /api/ingest/telemetry HTTP/1.1\r\nHost: {NAME}\r\n"
                f"Authorization: Bearer {TOKEN}\r\n"
                "Content-Length: 1048577\r\n\r\n".encode()
            )
            assert _status(sock) == 413


def test_plain_http_does_not_get_an_answer(data: Path) -> None:
    with _serve(data) as server:
        with socket.create_connection(("127.0.0.1", server.port), timeout=5) as sock:
            sock.sendall(b"GET /api/health HTTP/1.1\r\nHost: x\r\n\r\n")
            assert b"HTTP/" not in sock.makefile("rb").read()


def test_stalled_handshakes_are_limited_and_dropped(
    data: Path, new_loop, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture  # type: ignore[no-untyped-def]
) -> None:
    monkeypatch.setattr(tls, "HANDSHAKE_TIMEOUT_SECONDS", 1.5)
    with _serve(data, new_loop) as server:
        cert = data / tls.CERT_FILENAME
        sockets_before = _open_sockets()
        stalled = [
            socket.create_connection(("127.0.0.1", server.port), timeout=5)
            for _ in range(tls.MAX_CONNECTIONS_PER_ADDRESS)
        ]
        stalled[0].sendall(b"\x16\x03\x01\x02\x00\x01")  # Part of a ClientHello
        _wait_until(lambda: len(server._connections) == len(stalled))

        # This address used up its share, but another one is served right away.
        with socket.create_connection(("127.0.0.1", server.port), timeout=1) as extra:
            assert _closed_by_server(extra)
        _wait_until(lambda: "refused one from 127.0.0.1" in caplog.text)
        raw = socket.create_connection(
            ("127.0.0.1", server.port), timeout=1, source_address=("127.0.0.2", 0)
        )
        started = time.monotonic()
        with _client_context(cert).wrap_socket(raw, server_hostname=NAME) as sock:
            assert _post(sock) == 200
        assert time.monotonic() - started < 1

        assert all(_closed_by_server(sock) for sock in stalled)
        _wait_until(lambda: not server._connections)
        assert not server._per_address
        for sock in stalled:
            sock.close()
        with _connect(server.port, cert) as sock:
            assert _post(sock) == 200
        _wait_until(lambda: not server._connections)
        gc.collect()
        _wait_until(lambda: _open_sockets() <= sockets_before)


def test_total_connection_limit(data: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(tls, "MAX_CONNECTIONS", 3)
    with _serve(data) as server:
        held = [
            socket.create_connection(
                ("127.0.0.1", server.port), 5, source_address=(f"127.0.0.{n}", 0)
            )
            for n in range(2, 5)
        ]
        _wait_until(lambda: len(server._connections) == 3)
        with socket.create_connection(("127.0.0.1", server.port), timeout=2) as extra:
            assert _closed_by_server(extra)
        for sock in held:
            sock.close()
        _wait_until(lambda: not server._connections)
        with _connect(server.port, data / tls.CERT_FILENAME) as sock:
            assert _post(sock) == 200


def test_silent_connection_is_closed_after_the_handshake(
    data: Path, new_loop, monkeypatch: pytest.MonkeyPatch  # type: ignore[no-untyped-def]
) -> None:
    monkeypatch.setattr(tls, "CONNECTION_LIFETIME_SECONDS", 0.5)
    with _serve(data, new_loop) as server:
        cert = data / tls.CERT_FILENAME
        with _connect(server.port, cert) as silent, _connect(server.port, cert) as busy:
            busy.sendall(
                f"POST /api/ingest/telemetry HTTP/1.1\r\nHost: {NAME}\r\n"
                f"Authorization: Bearer {TOKEN}\r\n"
                f"Content-Length: {len(TELEMETRY)}\r\n\r\n".encode()
            )
            assert _closed_by_server(silent)
            # A running upload may still finish.
            busy.sendall(TELEMETRY)
            assert _status(busy) == 200
            assert _closed_by_server(busy)
        _wait_until(lambda: not server._connections)


def test_stop_does_not_wait_for_open_connections(data: Path, new_loop) -> None:  # type: ignore[no-untyped-def]
    with _serve(data, new_loop) as server:
        idle = _connect(server.port, data / tls.CERT_FILENAME)
        stalled = socket.create_connection(("127.0.0.1", server.port), timeout=5)
        _wait_until(lambda: len(server._connections) == 2)
        started = time.monotonic()
    assert time.monotonic() - started < tls.SHUTDOWN_TIMEOUT_SECONDS + 2
    assert server.status == "off"
    assert not server._connections
    assert _closed_by_server(idle) and _closed_by_server(stalled)
    idle.close()
    stalled.close()


# --- Inside the whole app ---


def test_app_serves_both_ports(data: Path) -> None:
    plain_port, tls_port = _free_port(), _free_port()
    app = create_app(_settings(data, ingest_port=plain_port, ingest_tls_port=tls_port))
    with TestClient(app) as client:
        assert client.get("/api/health").json()["ingest_tls_status"] == "on"
        with socket.create_connection(("127.0.0.1", plain_port), timeout=5) as sock:
            assert _post(sock) == 200
        with _connect(tls_port, data / tls.CERT_FILENAME) as sock:
            assert _post(sock) == 200
    for port in (plain_port, tls_port):
        with pytest.raises(ConnectionRefusedError):
            socket.create_connection(("127.0.0.1", port), timeout=1)


def test_app_without_a_tls_port_creates_nothing(data: Path) -> None:
    with TestClient(create_app(_settings(data))) as client:
        assert client.get("/api/health").json()["ingest_tls_status"] == "off"
    assert not list(data.glob("*ingest-tls*"))


@pytest.mark.parametrize("taken_by", ["other program", "plain ingest", "invalid"])
def test_unusable_port_only_turns_off_tls(
    data: Path, taken_by: str, caplog: pytest.LogCaptureFixture
) -> None:
    with socket.create_server(("127.0.0.1", 0)) as other:
        plain_port = _free_port()
        tls_port = {
            "other program": other.getsockname()[1],
            "plain ingest": plain_port,
            "invalid": 70000,
        }[taken_by]
        app = create_app(
            _settings(data, ingest_port=plain_port, ingest_tls_port=tls_port)
        )
        with caplog.at_level(logging.ERROR), TestClient(app) as client:
            assert client.get("/api/health").json()["ingest_tls_status"] == "error"
            with socket.create_connection(("127.0.0.1", plain_port), timeout=5) as sock:
                assert _post(sock) == 200
    assert "encrypted upload port is off" in caplog.text
    if taken_by != "invalid":
        assert f"Port {tls_port} is already in use" in caplog.text


def test_port_setting(monkeypatch: pytest.MonkeyPatch) -> None:
    for raw, expected in ((None, 0), ("", 0), ("0", 0), ("8443", 8443)):
        if raw is None:
            monkeypatch.delenv("WATCHDOG_INGEST_TLS_PORT", raising=False)
        else:
            monkeypatch.setenv("WATCHDOG_INGEST_TLS_PORT", raw)
        assert Settings.from_env().ingest_tls_port == expected
