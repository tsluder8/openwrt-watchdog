"""Upload routes check access before reading the body and limit it while reading.

These run a real uvicorn server and raw sockets, because TestClient always delivers the
whole body and so hides the order of the checks.
"""

from __future__ import annotations

import json
import socket
import threading
import time
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from pathlib import Path

import pytest
import uvicorn
from fastapi import FastAPI
from fastapi.testclient import TestClient

from app.config import Settings
from app.db import WatchdogDB
from app.main import create_app, create_ingest_app
from app.security import parse_allowed_networks

TOKEN = "test-ingest-token"
MB = 1_048_576
LOGS = "logs?boot=00000000-0000-4000-8000-000000000001&logd=1&now=9&uptime=9"
VALID = {
    "leases": {
        "content": "1790000000 02:00:00:00:00:01 192.168.1.50 laptop 01:02:00:00:00:00:01\n"
    },
    "syslog": {
        "lines": [
            "<30>Dec 21 19:15:02 OpenWrt dnsmasq[1234]: query[A] example.com from 192.168.1.50"
        ]
    },
    "telemetry": {"router_name": "OpenWrt"},
    LOGS: {"log": [{"msg": "test: hello", "id": 0, "source": 1, "time": 0}]},
}
LIMITS = {"leases": 4 * MB, "syslog": 4 * MB, "telemetry": MB, LOGS: 4 * MB}
ROUTES = sorted(VALID)
AppFactory = Callable[..., FastAPI]


@pytest.fixture(params=["main", "ingest"])
def make_app(request: pytest.FixtureRequest, tmp_path: Path) -> Iterator[AppFactory]:
    """Build the dashboard app (8080) or the router-facing app (8081)."""
    databases: list[WatchdogDB] = []

    def build(allowed_ips: tuple[str, ...] = ()) -> FastAPI:
        cfg = Settings(
            db_path=tmp_path / "watchdog.db",
            syslog_host="127.0.0.1",
            syslog_port=0,
            enable_syslog=False,
            retention_days=14,
            repo_root=tmp_path,
            frontend_dist=tmp_path / "dist",
            api_base_url="http://127.0.0.1:8080",
            webhook_url="",
            ingest_token=TOKEN,
            allowed_ingest_ips=allowed_ips,
        )
        if request.param == "main":
            return create_app(cfg)
        db = WatchdogDB(cfg.db_path)
        databases.append(db)
        return create_ingest_app(
            db, cfg, allowed_networks=parse_allowed_networks(allowed_ips)
        )

    yield build
    for db in databases:
        db.close()


@contextmanager
def _serve(app: FastAPI) -> Iterator[int]:
    listener = socket.create_server(("127.0.0.1", 0))
    server = uvicorn.Server(
        uvicorn.Config(app, log_level="error", timeout_graceful_shutdown=1)
    )
    thread = threading.Thread(target=server.run, args=([listener],), daemon=True)
    thread.start()
    try:
        deadline = time.monotonic() + 10
        while not server.started:
            assert thread.is_alive() and time.monotonic() < deadline
            time.sleep(0.01)
        yield listener.getsockname()[1]
    finally:
        server.should_exit = True
        thread.join(timeout=10)
        listener.close()


def _head(route: str, *headers: str, token: str = TOKEN) -> bytes:
    lines = [
        f"POST /api/ingest/{route} HTTP/1.1",
        "Host: 127.0.0.1",
        "Content-Type: application/json",
        f"Authorization: Bearer {token}",
        *headers,
    ]
    return ("\r\n".join(lines) + "\r\n\r\n").encode()


def _chunk(data: bytes) -> bytes:
    return b"%x\r\n%s\r\n" % (len(data), data)


def _response(sock: socket.socket) -> tuple[int, dict[str, str], bytes]:
    with sock.makefile("rb") as stream:
        status = int(stream.readline().split()[1])
        headers: dict[str, str] = {}
        while line := stream.readline().strip():
            name, _, value = line.decode().partition(":")
            headers[name.lower()] = value.strip()
        return status, headers, stream.read(int(headers["content-length"]))


def _exchange(port: int, *parts: bytes) -> tuple[int, dict[str, str], bytes]:
    """Send the parts, leave the connection open, and wait up to 3 s for the reply."""
    with socket.create_connection(("127.0.0.1", port), timeout=3) as sock:
        for part in parts:
            sock.sendall(part)
        return _response(sock)


# How a client can announce a body and then not deliver it.
WITHHELD = {
    "content-length": (["Content-Length: 5000"], b""),
    "chunked": (["Transfer-Encoding: chunked"], b""),
    "trickled": (["Transfer-Encoding: chunked"], _chunk(b"{")),
}


@pytest.mark.parametrize("kind", sorted(WITHHELD))
def test_wrong_token_is_refused_without_waiting_for_body(
    make_app: AppFactory, kind: str
) -> None:
    headers, start = WITHHELD[kind]
    with _serve(make_app()) as port:
        for route in ROUTES:
            status, reply_headers, _ = _exchange(
                port, _head(route, *headers, token="wrong") + start
            )
            assert (route, status) == (route, 401)
            assert reply_headers["www-authenticate"] == "Bearer"
            assert reply_headers["connection"] == "close"


@pytest.mark.parametrize("kind", sorted(WITHHELD))
def test_wrong_ip_is_refused_before_token_and_body(
    make_app: AppFactory, kind: str
) -> None:
    headers, start = WITHHELD[kind]
    with _serve(make_app(allowed_ips=("192.0.2.1",))) as port:
        for route in ROUTES:
            for token in (TOKEN, "wrong"):
                status, _, _ = _exchange(
                    port, _head(route, *headers, token=token) + start
                )
                assert (route, status) == (route, 403)


def test_oversized_chunked_body_is_stopped_while_uploading(
    make_app: AppFactory,
) -> None:
    with _serve(make_app()) as port:
        for route in ROUTES:
            # One byte over the limit, and the upload never ends.
            status, headers, body = _exchange(
                port,
                _head(route, "Transfer-Encoding: chunked"),
                _chunk(b" " * LIMITS[route]),
                _chunk(b" "),
            )
            assert (route, status) == (route, 413)
            assert headers["connection"] == "close"
            assert b"exceeds" in body


def test_oversized_content_length_is_refused_before_upload(
    make_app: AppFactory,
) -> None:
    with _serve(make_app()) as port:
        for route in ROUTES:
            status, _, _ = _exchange(
                port, _head(route, f"Content-Length: {LIMITS[route] + 1}")
            )
            assert (route, status) == (route, 413)


def test_valid_uploads_with_and_without_content_length(make_app: AppFactory) -> None:
    with _serve(make_app()) as port:
        for route in ROUTES:
            raw = json.dumps(VALID[route]).encode()
            sized = _exchange(port, _head(route, f"Content-Length: {len(raw)}"), raw)
            assert (route, sized[0]) == (route, 200)
            chunked = _exchange(
                port,
                _head(route, "Transfer-Encoding: chunked"),
                _chunk(raw[:10]),
                _chunk(raw[10:]),
                b"0\r\n\r\n",
            )
            assert (route, chunked[0]) == (route, 200)
            assert json.loads(chunked[2]).keys() == json.loads(sized[2]).keys()


def test_body_of_exactly_the_limit_is_accepted(make_app: AppFactory) -> None:
    with _serve(make_app()) as port:
        for route in ROUTES:
            raw = json.dumps(VALID[route]).encode().ljust(LIMITS[route])
            status, _, _ = _exchange(
                port, _head(route, "Transfer-Encoding: chunked"), _chunk(raw), b"0\r\n\r\n"
            )
            assert (route, status) == (route, 200)


def test_slow_authenticated_body_times_out(
    make_app: AppFactory, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("app.ingest_http.BODY_READ_TIMEOUT_SECONDS", 0.2)
    with _serve(make_app()) as port:
        for route in ROUTES:
            status, headers, _ = _exchange(port, _head(route, "Content-Length: 50"))
            assert (route, status) == (route, 408)
            assert headers["connection"] == "close"


@pytest.mark.parametrize("declared", ["10", "-5", "abc", "", "9" * 5000, None])
def test_received_bytes_decide_when_content_length_is_wrong(
    make_app: AppFactory, declared: str | None
) -> None:
    """uvicorn rejects most of these itself; another ASGI server may pass them on."""
    # Only an honest number may be used to refuse early.
    huge = declared is not None and declared.startswith("999")

    def oversized(size: int) -> Iterator[bytes]:
        for _ in range(size // MB):
            yield b" " * MB
        yield b" "

    headers = {"Authorization": f"Bearer {TOKEN}", "Content-Type": "application/json"}
    if declared is not None:
        headers["Content-Length"] = declared
    with TestClient(make_app()) as client:
        for route in ROUTES:
            url = f"/api/ingest/{route}"
            res = client.post(url, content=oversized(LIMITS[route]), headers=headers)
            assert (route, res.status_code) == (route, 413)
            if not huge:
                raw = json.dumps(VALID[route]).encode()
                res = client.post(url, content=raw, headers=headers)
                assert (route, res.status_code) == (route, 200)


def test_validation_errors_keep_their_shape(make_app: AppFactory) -> None:
    auth = {"Authorization": f"Bearer {TOKEN}"}
    json_auth = {**auth, "Content-Type": "application/json"}
    with TestClient(make_app()) as client:
        for route, field in (("leases", "content"), ("syslog", "lines")):
            url = f"/api/ingest/{route}"
            [missing] = client.post(url, json={}, headers=auth).json()["detail"]
            assert (missing["type"], missing["loc"]) == ("missing", ["body", field])

            res = client.post(url, content=b'{"x', headers=json_auth)
            assert res.status_code == 422
            assert res.json()["detail"][0]["type"] == "json_invalid"

            [empty] = client.post(url, headers=auth).json()["detail"]
            assert (empty["type"], empty["loc"]) == ("missing", ["body"])

            # JSON sent without a JSON content type is still not accepted.
            raw = json.dumps(VALID[route]).encode()
            assert client.post(url, content=raw, headers=auth).status_code == 422

        url = "/api/ingest/telemetry"
        assert client.post(url, content=b"{", headers=auth).status_code == 400
        assert client.post(url, json=[], headers=auth).status_code == 422
        assert client.post(url, json={"router_name": 5}, headers=auth).status_code == 422
