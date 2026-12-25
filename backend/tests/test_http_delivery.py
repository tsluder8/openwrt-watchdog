"""Compression, asset caching, and the disabled API schema (#109)."""

from __future__ import annotations

import gzip
import socket
import time
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from app.config import Settings
from app.db import WatchdogDB
from app.http_delivery import COMPRESSED_API_PATHS, IMMUTABLE_CACHE_CONTROL
from app.main import _SECURITY_HEADERS, create_app, create_ingest_app
from app.mcp import MCP_TOOL_DEFINITIONS
from app.security import ADMIN_SESSION_COOKIE, AdminSessionStore
from app.sse import EVENT_ALERT
from test_ingest_body_limits import _serve

TOKEN = "test-admin-token-0001"
MCP_TOKEN = "test-mcp-token-0123456789abcdef"
ORIGIN = "https://watchdog-host.tail12345.ts.net"
FETCH = {"X-Requested-With": "fetch"}
GZIP = {"Accept-Encoding": "gzip"}
IDENTITY = {"Accept-Encoding": "identity"}

HASHED = "index-SsN4tXiJ.js"
# Larger than one 64 KiB file chunk, so it is sent as a stream.
SCRIPT = b"console.log('watchdog');\n" * 8000


@pytest.fixture
def dist(tmp_path: Path) -> Path:
    root = tmp_path / "dist"
    (root / "assets").mkdir(parents=True)
    (root / "index.html").write_text("<!doctype html>" + "<p>watchdog</p>" * 200)
    (root / "sw.js").write_text("// worker\n" * 200)
    (root / "icon.png").write_bytes(b"\x89PNG" * 1000)
    (root / "assets" / HASHED).write_bytes(SCRIPT)
    (root / "assets" / "style-CqZPuRLP.css").write_text("a{}")
    (root / "assets" / "my-filename.js").write_text("// not hashed\n" * 200)
    return root


@pytest.fixture
def app(tmp_path: Path, dist: Path) -> FastAPI:
    return create_app(_settings(tmp_path, dist))


@pytest.fixture
def client(app: FastAPI) -> Iterator[TestClient]:
    with TestClient(app) as test_client:
        yield test_client


def _settings(tmp_path: Path, dist: Path, **kw: Any) -> Settings:
    return Settings(
        db_path=tmp_path / "watchdog.db",
        syslog_host="127.0.0.1",
        syslog_port=0,
        enable_syslog=False,
        retention_days=14,
        repo_root=Path(__file__).resolve().parents[2],
        frontend_dist=dist,
        api_base_url="http://localhost:8080",
        webhook_url="",
        admin_token=TOKEN,
        enable_wan_probe=False,
        cors_origins=(ORIGIN,),
        enable_mcp=True,
        mcp_token=MCP_TOKEN,
        **kw,
    )


def _login(client: TestClient, *, stay: bool = False) -> None:
    resp = client.post(
        "/api/auth/login", json={"token": TOKEN, "stay_signed_in": stay}, headers=FETCH
    )
    assert resp.status_code == 200


def _vary(resp: Any) -> set[str]:
    return {v.strip().lower() for v in resp.headers.get("vary", "").split(",") if v.strip()}


# --- Static files -----------------------------------------------------------


def test_large_asset_is_compressed_and_cached_for_good(client: TestClient) -> None:
    with client.stream("GET", f"/assets/{HASHED}", headers=GZIP) as resp:
        raw = b"".join(resp.iter_raw())
    assert resp.headers["content-encoding"] == "gzip"
    assert gzip.decompress(raw) == SCRIPT
    assert len(raw) < len(SCRIPT) / 3
    assert resp.headers["cache-control"] == IMMUTABLE_CACHE_CONTROL
    assert resp.headers["vary"] == "Accept-Encoding, Origin"  # Each only once.
    for name, value in _SECURITY_HEADERS.items():
        assert resp.headers[name] == value


@pytest.mark.parametrize(
    "accept", ["identity", "", "br", "gzip;q=0", "gzip; q=0.0, br", "gzip;x=1;q=0"]
)
def test_client_without_gzip_gets_plain_bytes(client: TestClient, accept: str) -> None:
    resp = client.get(f"/assets/{HASHED}", headers={"Accept-Encoding": accept})
    assert "content-encoding" not in resp.headers
    assert resp.content == SCRIPT
    assert int(resp.headers["content-length"]) == len(SCRIPT)
    # A shared cache must keep this copy apart from the compressed one.
    assert "accept-encoding" in _vary(resp)


@pytest.mark.parametrize("accept", [["GZIP"], ["br", "gzip"], ["br, GZip;q=0.5"]])
def test_every_way_to_accept_gzip_works(client: TestClient, accept: list[str]) -> None:
    headers = [("Accept-Encoding", value) for value in accept]
    resp = client.get(f"/assets/{HASHED}", headers=headers)
    assert resp.headers["content-encoding"] == "gzip"
    assert resp.content == SCRIPT


@pytest.mark.parametrize("path", ["/assets/style-CqZPuRLP.css", "/icon.png"])
def test_tiny_and_already_compressed_files_stay_as_they_are(
    client: TestClient, path: str
) -> None:
    resp = client.get(path, headers=GZIP)
    assert resp.status_code == 200
    assert "content-encoding" not in resp.headers


def test_only_existing_hashed_files_are_cached_for_good(client: TestClient) -> None:
    assert client.get("/assets/style-CqZPuRLP.css").headers["cache-control"] == (
        IMMUTABLE_CACHE_CONTROL
    )
    assert "cache-control" not in client.get("/assets/my-filename.js").headers
    missing = client.get("/assets/index-AAAAAAA1.js")
    assert missing.status_code == 404
    assert "cache-control" not in missing.headers


@pytest.mark.parametrize("path", ["/", "/index.html", "/some/page", "/sw.js"])
def test_page_and_service_worker_are_always_revalidated(
    client: TestClient, path: str
) -> None:
    resp = client.get(path, headers=GZIP)
    assert resp.status_code == 200
    assert resp.headers["cache-control"] == "no-cache"
    assert resp.headers["content-encoding"] == "gzip"


@pytest.mark.parametrize("encoding", [GZIP, IDENTITY])
def test_revalidation(client: TestClient, encoding: dict[str, str]) -> None:
    url = f"/assets/{HASHED}"
    etag = client.get(url, headers=encoding).headers["etag"]
    assert etag.startswith("W/") == (encoding is GZIP)
    resp = client.get(url, headers={**encoding, "If-None-Match": etag})
    assert resp.status_code == 304
    assert resp.headers["etag"] == etag  # Replaces the one the browser stored.
    assert resp.content == b""
    assert "content-encoding" not in resp.headers
    assert resp.headers["cache-control"] == IMMUTABLE_CACHE_CONTROL
    assert "accept-encoding" in _vary(resp)
    assert client.get(url, headers={**encoding, "If-None-Match": '"old"'}).status_code == 200


def test_head_describes_the_plain_file(client: TestClient) -> None:
    resp = client.head(f"/assets/{HASHED}", headers=GZIP)
    assert resp.status_code == 200
    assert resp.content == b""
    assert "content-encoding" not in resp.headers
    assert int(resp.headers["content-length"]) == len(SCRIPT)
    assert resp.headers["cache-control"] == IMMUTABLE_CACHE_CONTROL
    assert "accept-encoding" in _vary(resp)


def test_ranges_are_plain_and_never_mix_with_a_compressed_copy(client: TestClient) -> None:
    url = f"/assets/{HASHED}"
    part = client.get(url, headers={**GZIP, "Range": "bytes=10-4009"})
    assert part.status_code == 206
    assert "content-encoding" not in part.headers
    assert part.content == SCRIPT[10:4010]
    assert part.headers["content-range"] == f"bytes 10-4009/{len(SCRIPT)}"
    more = client.get(
        url, headers={**GZIP, "Range": "bytes=4010-4999", "If-Range": part.headers["etag"]}
    )
    assert more.status_code == 206
    assert more.content == SCRIPT[4010:5000]

    full = client.get(url, headers=GZIP)
    assert "accept-ranges" not in full.headers
    resumed = client.get(
        url, headers={**GZIP, "Range": "bytes=10-", "If-Range": full.headers["etag"]}
    )
    assert resumed.status_code == 200
    assert resumed.content == SCRIPT

    bad = client.get(url, headers={**GZIP, "Range": "bytes=99999999-"})
    assert bad.status_code == 416
    assert "cache-control" not in bad.headers


# --- API responses ----------------------------------------------------------


def test_large_json_is_compressed_and_small_json_is_not(client: TestClient) -> None:
    _login(client)
    assert client.post("/api/simulate", headers=FETCH).status_code == 200
    plain = client.get("/api/logs", headers=IDENTITY)
    packed = client.get("/api/logs", headers=GZIP)
    assert "content-encoding" not in plain.headers
    assert packed.headers["content-encoding"] == "gzip"
    assert int(packed.headers["content-length"]) < len(plain.content) / 3
    assert packed.json() == plain.json()

    small = client.get("/api/logs?limit=1", headers=GZIP)
    assert "content-encoding" not in small.headers
    assert "accept-encoding" in _vary(small)


def test_device_detail_and_log_export_are_compressed(client: TestClient) -> None:
    _login(client)
    assert client.post("/api/simulate", headers=FETCH).status_code == 200
    mac = client.get("/api/devices").json()[0]["mac"]
    for path in (f"/api/devices/{mac}", "/api/logs/export"):
        resp = client.get(path, headers=GZIP)
        assert resp.headers["content-encoding"] == "gzip", path
        assert resp.content == client.get(path, headers=IDENTITY).content, path


def test_every_compressed_path_is_a_real_get_endpoint(client: TestClient) -> None:
    _login(client)
    for path in COMPRESSED_API_PATHS:
        assert client.get(path).status_code == 200, path


def test_responses_with_secrets_are_never_compressed(
    app: FastAPI, client: TestClient
) -> None:
    _login(client)
    assert client.post("/api/simulate", headers=FETCH).status_code == 200
    alert_id = client.get("/api/alerts").json()[0]["id"]
    long_webhook = "https://192.0.2.1/" + "hook" * 400

    def call(method: str, path: str, **kw: Any) -> Any:
        resp = client.request(
            method, path, headers={**FETCH, **GZIP, **kw.pop("headers", {})}, **kw
        )
        assert "content-encoding" not in resp.headers, path
        # Set for every path that may be compressed, also when the response is small.
        assert "accept-encoding" not in _vary(resp), path
        return resp

    assert call("GET", "/api/auth/session").status_code == 200
    assert "code" in call("POST", "/api/auth/pairing").json()
    # Long enough that only the path keeps them uncompressed.
    app.state.db.update_settings({"webhook_url": long_webhook})
    assert call("GET", "/api/settings").json()["webhook_url"] == long_webhook
    explained = call("GET", f"/api/alerts/{alert_id}/explain")
    assert explained.status_code == 200
    assert "nonce" in explained.text
    mac = client.get("/api/devices").json()[0]["mac"]
    log_id = client.get("/api/logs").json()[0]["id"]
    for path in (f"/api/devices/{mac}/explain", f"/api/logs/{log_id}/explain"):
        assert "nonce" in call("GET", path).text
    assert call("GET", "/api/push/status").status_code == 200
    assert len(explained.content) > 1024
    tools = call(
        "POST",
        "/mcp",
        json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
        headers={"Authorization": f"Bearer {MCP_TOKEN}"},
    )
    assert len(tools.json()["result"]["tools"]) == len(MCP_TOOL_DEFINITIONS)
    assert len(tools.content) > 1024


def test_session_renewal_and_cors_work_on_compressed_responses(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    _login(client, stay=True)
    assert client.post("/api/simulate", headers=FETCH).status_code == 200
    monkeypatch.setattr(AdminSessionStore, "touch", lambda self, session_id: 1234)
    resp = client.get("/api/logs", headers={**GZIP, "Origin": ORIGIN})
    assert resp.status_code == 200
    assert resp.headers["content-encoding"] == "gzip"
    assert resp.headers["set-cookie"].startswith(f"{ADMIN_SESSION_COOKIE}=")
    assert "Max-Age=1234" in resp.headers["set-cookie"]
    assert resp.headers["cache-control"] == "no-store"
    assert resp.headers["access-control-allow-origin"] == ORIGIN
    assert {"accept-encoding", "origin"} <= _vary(resp)
    for name, value in _SECURITY_HEADERS.items():
        assert resp.headers[name] == value


def test_ingest_app_never_compresses(tmp_path: Path, dist: Path) -> None:
    db = WatchdogDB(tmp_path / "ingest.db")
    try:
        ingest = create_ingest_app(db, _settings(tmp_path, dist))
        # The main app's middleware would add this even to small responses.
        assert "vary" not in TestClient(ingest).get("/api/health", headers=GZIP).headers
        assert all("GZip" not in str(m.cls) for m in ingest.user_middleware)
    finally:
        db.close()


# --- Live events ------------------------------------------------------------


def test_stream_event_arrives_at_once_with_gzip_accepted(app: FastAPI) -> None:
    """Over a real socket, because TestClient waits for the whole response."""
    with _serve(app) as port, socket.create_connection(("127.0.0.1", port), timeout=5) as sock:
        sock.sendall(
            (
                "GET /api/stream HTTP/1.1\r\nHost: 127.0.0.1\r\n"
                f"Authorization: Bearer {TOKEN}\r\nAccept-Encoding: gzip\r\n\r\n"
            ).encode()
        )

        def read_until(marker: bytes) -> bytes:
            data = b""
            while marker not in data:
                chunk = sock.recv(4096)
                assert chunk, data
                data += chunk
            return data

        opening = read_until(b":connected\n\n").lower()
        assert b"content-type: text/event-stream" in opening
        assert b"content-encoding" not in opening

        started = time.monotonic()
        app.state.sse_hub.publish(EVENT_ALERT, reason="test")
        assert b"event: alert" in read_until(b'"reason":"test"}\n\n')
        # Heartbeats are 30 s apart, so nothing else could have flushed it.
        assert time.monotonic() - started < 2


# --- API schema -------------------------------------------------------------


@pytest.mark.parametrize(
    "path", ["/docs", "/docs/", "/docs/oauth2-redirect", "/redoc", "/openapi.json"]
)
def test_api_schema_is_not_served(client: TestClient, path: str) -> None:
    resp = client.get(path)
    assert resp.status_code == 404
    assert resp.json() == {"detail": "Not found"}
