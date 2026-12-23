"""Longer "stay signed in" sessions, sign out everywhere, and token changes (#86)."""

from __future__ import annotations

import asyncio
import json
import sqlite3
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from app.config import Settings
from app.db import WatchdogDB
from app.main import create_app
from app.mcp import MCP_TOOL_DEFINITIONS
from app.security import (
    ADMIN_SESSION_COOKIE,
    CLOCK_SKEW_TOLERANCE,
    PERSISTENT_IDLE,
    PERSISTENT_MAX_AGE,
    AdminSessionStore,
)
from test_sse import _ASGIStream

TOKEN = "test-admin-token-0001"
OTHER_TOKEN = "test-admin-token-0002"
MCP_TOKEN = "test-mcp-token-0123456789abcdef"
FETCH = {"X-Requested-With": "fetch"}
START = datetime(2026, 1, 31, 12, 0, tzinfo=timezone.utc)
DAY = timedelta(days=1)


class Clock:
    def __init__(self) -> None:
        self.now = START

    def __call__(self) -> datetime:
        return self.now


@pytest.fixture
def clock() -> Clock:
    return Clock()


@pytest.fixture
def db(tmp_path: Path):
    database = WatchdogDB(tmp_path / "watchdog.db")
    yield database
    database.close()


def _store(db: WatchdogDB, clock: Clock, token: str = TOKEN, **kw: Any) -> AdminSessionStore:
    """A store as a fresh Watchdog process would build it."""
    return AdminSessionStore(db=db, admin_token=token, clock=clock, **kw)


def _app(tmp_path: Path, token: str = TOKEN, **kw: Any):
    return create_app(
        Settings(
            db_path=tmp_path / "watchdog.db",
            syslog_host="127.0.0.1",
            syslog_port=0,
            enable_syslog=False,
            retention_days=14,
            repo_root=Path(__file__).resolve().parents[2],
            frontend_dist=tmp_path / "nonexistent-dist",
            api_base_url="http://localhost:8080",
            webhook_url="",
            admin_token=token,
            enable_wan_probe=False,
            **kw,
        )
    )


def _login(client: TestClient, *, stay: bool = True, token: str = TOKEN, **headers: str):
    resp = client.post(
        "/api/auth/login",
        json={"token": token, "stay_signed_in": stay},
        headers={**FETCH, **headers},
    )
    assert resp.status_code == 200
    return resp


def _rows(tmp_path: Path) -> list[dict[str, Any]]:
    conn = sqlite3.connect(tmp_path / "watchdog.db")
    conn.row_factory = sqlite3.Row
    try:
        return [dict(r) for r in conn.execute("SELECT * FROM admin_sessions")]
    finally:
        conn.close()


def _age_sessions(tmp_path: Path, by: timedelta) -> None:
    """Move every stored session back in time."""
    conn = sqlite3.connect(tmp_path / "watchdog.db")
    try:
        for id_hash, created, used in conn.execute(
            "SELECT id_hash, created_at, last_used_at FROM admin_sessions"
        ).fetchall():
            conn.execute(
                "UPDATE admin_sessions SET created_at = ?, last_used_at = ? WHERE id_hash = ?",
                (
                    (datetime.fromisoformat(created) - by).isoformat(),
                    (datetime.fromisoformat(used) - by).isoformat(),
                    id_hash,
                ),
            )
        conn.commit()
    finally:
        conn.close()


# --- Lifetime ---------------------------------------------------------------


def test_lasts_30_days_since_last_use_up_to_180_days(db, clock) -> None:
    store = _store(db, clock)
    idle, _ = store.issue(persistent=True)
    used, max_age = store.issue(persistent=True)
    assert max_age == PERSISTENT_IDLE.total_seconds()

    clock.now = START + PERSISTENT_IDLE - timedelta(seconds=1)
    assert store.validate(idle)
    clock.now = START + PERSISTENT_IDLE
    assert not store.validate(idle)

    # Used every 20 days, across restarts, it keeps working until day 180.
    clock.now = START
    while clock.now + 20 * DAY < START + PERSISTENT_MAX_AGE:
        clock.now += 20 * DAY
        store = _store(db, clock)
        assert store.validate(used)
        max_age = store.touch(used)
        left = START + PERSISTENT_MAX_AGE - clock.now
        assert max_age == min(PERSISTENT_IDLE, left).total_seconds()
    clock.now = START + PERSISTENT_MAX_AGE
    assert not store.validate(used)


def test_last_use_is_written_at_most_once_an_hour(db, clock) -> None:
    store = _store(db, clock)
    session_id, _ = store.issue(persistent=True)
    statements: list[str] = []
    db._conn.set_trace_callback(statements.append)
    for _ in range(59):
        clock.now += timedelta(minutes=1)
        assert store.validate(session_id)
        assert store.touch(session_id) is None
    assert statements == []

    clock.now += timedelta(minutes=1)
    assert store.touch(session_id) == PERSISTENT_IDLE.total_seconds()
    assert store.touch(session_id) is None
    assert len(statements) == 1
    db._conn.set_trace_callback(None)
    assert db.list_admin_sessions()[0]["last_used_at"] == clock.now.isoformat()


def test_wrong_clock_never_extends_or_deletes_a_session(db, clock) -> None:
    store = _store(db, clock)
    session_id, _ = store.issue(persistent=True)

    # A small step back is normal clock correction.
    clock.now = START - CLOCK_SKEW_TOLERANCE
    assert store.validate(session_id)
    assert store.touch(session_id) is None

    # A host that boots without the time refuses the session but keeps it.
    clock.now = datetime(1970, 1, 1, tzinfo=timezone.utc)
    store = _store(db, clock)
    store.cleanup()
    assert not store.validate(session_id)
    clock.now = START + timedelta(minutes=5)
    assert store.validate(session_id)


def test_unreadable_timestamps_are_expired(db, clock) -> None:
    store = _store(db, clock)
    session_id, _ = store.issue(persistent=True)
    db._conn.execute("UPDATE admin_sessions SET created_at = 'nonsense'")
    store = _store(db, clock)
    assert not store.validate(session_id)
    store.cleanup()
    assert db.list_admin_sessions() == []


# --- Storage ----------------------------------------------------------------


def test_database_never_holds_session_id_or_token(tmp_path: Path) -> None:
    with TestClient(_app(tmp_path)) as client:
        _login(client)
        session_id = client.cookies[ADMIN_SESSION_COOKIE]
        [row] = _rows(tmp_path)
    assert set(row) == {"id_hash", "token_binding", "created_at", "last_used_at"}
    assert row["created_at"].endswith("+00:00")
    for file in tmp_path.glob("watchdog.db*"):
        data = file.read_bytes()
        assert session_id.encode() not in data
        assert TOKEN.encode() not in data


def test_same_token_gives_unrelated_bindings(db, clock) -> None:
    """Nothing stored is a function of the token alone, so it cannot confirm a guess."""
    store = _store(db, clock)
    for _ in range(3):
        store.issue(persistent=True)
    assert len({r["token_binding"] for r in db.list_admin_sessions()}) == 3


def test_expired_sessions_are_deleted(tmp_path: Path, db, clock) -> None:
    store = _store(db, clock)
    store.issue(persistent=True)
    clock.now += 20 * DAY
    kept, _ = store.issue(persistent=True)
    clock.now += 10 * DAY
    store.cleanup()
    assert len(db.list_admin_sessions()) == 1
    assert store.validate(kept)
    # Signing in cleans up too.
    clock.now += 30 * DAY
    store.issue(persistent=True)
    assert len(db.list_admin_sessions()) == 1


def test_startup_deletes_expired_sessions(tmp_path: Path) -> None:
    with TestClient(_app(tmp_path)) as client:
        _login(client)
    _age_sessions(tmp_path, 31 * DAY)
    with TestClient(_app(tmp_path)):
        assert _rows(tmp_path) == []


def test_limit_drops_least_recently_used(db, clock) -> None:
    store = _store(db, clock, max_persistent=3)
    ids = []
    for _ in range(3):
        clock.now += timedelta(hours=1)
        ids.append(store.issue(persistent=True)[0])
    clock.now += timedelta(hours=1)
    store.touch(ids[0])
    ids.append(store.issue(persistent=True)[0])
    assert [store.validate(i) for i in ids] == [True, False, True, True]
    assert len(db.list_admin_sessions()) == 3


def test_database_from_an_older_version_gets_the_table(tmp_path: Path) -> None:
    path = tmp_path / "watchdog.db"
    WatchdogDB(path).close()
    conn = sqlite3.connect(path)
    conn.execute("DROP TABLE admin_sessions")
    conn.close()
    with TestClient(_app(tmp_path)) as client:
        _login(client)
        assert len(_rows(tmp_path)) == 1


# --- Over HTTP --------------------------------------------------------------


def test_stays_signed_in_after_restart_and_12_hours(tmp_path: Path) -> None:
    with TestClient(_app(tmp_path)) as client:
        _login(client)
        cookies = dict(client.cookies)
    _age_sessions(tmp_path, 5 * DAY)
    with TestClient(_app(tmp_path), cookies=cookies) as client:
        assert client.get("/api/overview").status_code == 200
        assert client.get("/api/auth/session").json()["authenticated"] is True


def test_unchecked_keeps_12_hours_and_ends_on_restart(tmp_path: Path) -> None:
    with TestClient(_app(tmp_path)) as client:
        resp = client.post("/api/auth/login", json={"token": TOKEN}, headers=FETCH)
        assert f"Max-Age={12 * 3600};" in resp.headers["set-cookie"]
        assert client.get("/api/overview").status_code == 200
        assert _rows(tmp_path) == []
        cookies = dict(client.cookies)
    with TestClient(_app(tmp_path), cookies=cookies) as client:
        assert client.get("/api/overview").status_code == 401


@pytest.mark.parametrize("path", ["/api/overview", "/api/auth/session", "/api/logs/export"])
def test_cookie_is_renewed_with_the_same_protections(tmp_path: Path, path: str) -> None:
    with TestClient(_app(tmp_path)) as client:
        first = _login(client).headers["set-cookie"]
        session_id = client.cookies[ADMIN_SESSION_COOKIE]
        assert "set-cookie" not in client.get(path).headers
    _age_sessions(tmp_path, 2 * DAY)
    https = {"X-Forwarded-Proto": "https"}
    with TestClient(
        _app(tmp_path),
        cookies={ADMIN_SESSION_COOKIE: session_id},
        client=("127.0.0.1", 50000),
    ) as client:
        resp = client.get(path, headers=https)
        assert resp.status_code == 200
        renewed = resp.headers["set-cookie"]
        assert resp.headers["cache-control"]
        assert "set-cookie" not in client.get(path, headers=https).headers
    assert "Secure" not in first
    assert "Secure" in renewed
    for cookie in (first, renewed):
        assert cookie.startswith(f"{ADMIN_SESSION_COOKIE}={session_id};")
        assert f"Max-Age={30 * 86400};" in cookie
        assert "HttpOnly" in cookie
        assert "SameSite=strict" in cookie
        assert "Path=/api" in cookie


def test_login_cookie_is_secure_over_https(tmp_path: Path) -> None:
    with TestClient(_app(tmp_path), client=("127.0.0.1", 50000)) as client:
        resp = _login(client, **{"X-Forwarded-Proto": "https"})
        assert "Secure" in resp.headers["set-cookie"]


def test_sign_out_ends_only_that_session(tmp_path: Path) -> None:
    app = _app(tmp_path)
    with TestClient(app) as phone:
        laptop = TestClient(app)
        _login(phone)
        _login(laptop)
        cookies = dict(phone.cookies)
        assert phone.post("/api/auth/logout", headers=FETCH).status_code == 200
        assert TestClient(app, cookies=cookies).get("/api/overview").status_code == 401
        assert laptop.get("/api/overview").status_code == 200
        assert len(_rows(tmp_path)) == 1


def test_sign_out_everywhere_ends_every_session(tmp_path: Path) -> None:
    app = _app(tmp_path)
    with TestClient(app) as phone:
        laptop, tablet = TestClient(app), TestClient(app)
        _login(phone)
        _login(laptop)
        _login(tablet, stay=False)
        saved = [dict(c.cookies) for c in (phone, laptop, tablet)]
        resp = phone.post("/api/auth/logout-all", headers=FETCH)
        assert resp.json() == {"admin_auth_enabled": True, "authenticated": False}
        assert "Max-Age=0" in resp.headers["set-cookie"]
        for cookies in saved:
            assert TestClient(app, cookies=cookies).get("/api/overview").status_code == 401
        assert _rows(tmp_path) == []
    with TestClient(_app(tmp_path), cookies=saved[1]) as client:
        assert client.get("/api/overview").status_code == 401


def test_sign_out_everywhere_does_not_renew_the_cookie_it_ends(tmp_path: Path) -> None:
    with TestClient(_app(tmp_path)) as client:
        _login(client)
        cookies = dict(client.cookies)
    _age_sessions(tmp_path, 2 * DAY)
    with TestClient(_app(tmp_path), cookies=cookies) as client:
        resp = client.post("/api/auth/logout-all", headers=FETCH)
        [cookie] = resp.headers.get_list("set-cookie")
        assert "Max-Age=0" in cookie


def test_sign_out_everywhere_keeps_csrf_protections(tmp_path: Path) -> None:
    with TestClient(_app(tmp_path)) as client:
        url = "/api/auth/logout-all"
        assert client.post(url, headers=FETCH).status_code == 401
        _login(client)
        assert client.post(url).status_code == 403
        for headers in (
            {"Origin": "https://attacker.example.com"},
            {"Sec-Fetch-Site": "cross-site"},
            {"Referer": "https://attacker.example.com/"},
        ):
            assert client.post(url, headers={**FETCH, **headers}).status_code == 403
        assert client.get(url).status_code in (404, 405)
        assert client.get("/api/overview").status_code == 200


def test_changed_token_ends_sessions(tmp_path: Path) -> None:
    with TestClient(_app(tmp_path)) as client:
        _login(client)
        cookies = dict(client.cookies)
    with TestClient(_app(tmp_path, OTHER_TOKEN), cookies=cookies) as client:
        assert client.get("/api/overview").status_code == 401
        assert _rows(tmp_path) == []
    # The session was deleted, so going back to the old token does not revive it.
    with TestClient(_app(tmp_path), cookies=cookies) as client:
        assert client.get("/api/overview").status_code == 401


@pytest.mark.parametrize("next_token", [TOKEN, OTHER_TOKEN])
def test_turning_sign_in_off_ends_sessions(tmp_path: Path, next_token: str) -> None:
    with TestClient(_app(tmp_path)) as client:
        _login(client)
        cookies = dict(client.cookies)
    with TestClient(_app(tmp_path, "")):
        assert _rows(tmp_path) == []
    with TestClient(_app(tmp_path, next_token), cookies=cookies) as client:
        assert client.get("/api/overview").status_code == 401


def test_failed_delete_is_reported_and_can_be_retried(tmp_path: Path, monkeypatch) -> None:
    app = _app(tmp_path)
    with TestClient(app, raise_server_exceptions=False) as client:
        _login(client)

        def _fail() -> None:
            raise sqlite3.OperationalError("disk I/O error")

        with monkeypatch.context() as m:
            m.setattr(app.state.db, "delete_all_admin_sessions", _fail)
            assert client.post("/api/auth/logout-all", headers=FETCH).status_code == 500
        assert client.post("/api/auth/logout-all", headers=FETCH).status_code == 200
        assert _rows(tmp_path) == []


# --- Live updates -----------------------------------------------------------


async def _open_stream(app, headers: dict[str, str]) -> _ASGIStream:
    stream = _ASGIStream(app, "/api/stream", headers=headers)
    await stream.start()
    assert stream.status_code == 200
    assert await stream.next_chunk()
    return stream


def test_sign_out_everywhere_disconnects_all_session_streams(tmp_path: Path) -> None:
    async def run() -> None:
        app = _app(tmp_path)
        clients = [TestClient(app) for _ in range(3)]
        streams = []
        for i, client in enumerate(clients):
            _login(client, stay=i > 0)
            cookie = f"{ADMIN_SESSION_COOKIE}={client.cookies[ADMIN_SESSION_COOKIE]}"
            streams.append(await _open_stream(app, {"Cookie": cookie}))
        script = await _open_stream(app, {"Authorization": f"Bearer {TOKEN}"})

        # Signing out ends that session's stream only.
        await asyncio.to_thread(clients[0].post, "/api/auth/logout", headers=FETCH)
        await streams[0].wait_closed()
        assert app.state.sse_hub.client_count == 3

        await asyncio.to_thread(clients[1].post, "/api/auth/logout-all", headers=FETCH)
        for stream in streams[1:]:
            await stream.wait_closed()
        # A script using the token itself has no session to end.
        assert app.state.sse_hub.client_count == 1
        await script.disconnect()

    asyncio.run(run())


def test_stream_ends_when_revoked_before_it_subscribed(tmp_path: Path) -> None:
    """Sign out can land between the access check and the subscription."""

    async def run() -> None:
        app = _app(tmp_path)
        client = TestClient(app)
        _login(client)
        hub = app.state.sse_hub
        subscribe = hub.subscribe

        def _revoke_then_subscribe(**kw: Any):
            assert client.post("/api/auth/logout-all", headers=FETCH).status_code == 200
            return subscribe(**kw)

        hub.subscribe = _revoke_then_subscribe
        cookie = f"{ADMIN_SESSION_COOKIE}={client.cookies[ADMIN_SESSION_COOKIE]}"
        stream = _ASGIStream(app, "/api/stream", headers={"Cookie": cookie})
        await stream.start()
        await stream.wait_closed()
        assert hub.client_count == 0

    asyncio.run(run())


def test_stream_ends_when_its_session_expires(tmp_path: Path, monkeypatch) -> None:
    async def run() -> None:
        app = _app(tmp_path, sse_heartbeat_seconds=0.05)
        client = TestClient(app)
        _login(client)
        cookie = f"{ADMIN_SESSION_COOKIE}={client.cookies[ADMIN_SESSION_COOKIE]}"
        stream = await _open_stream(app, {"Cookie": cookie})
        assert await stream.next_chunk() == b":hb\n\n"
        monkeypatch.setattr("app.security.PERSISTENT_IDLE", timedelta(0))
        await stream.wait_closed()
        assert app.state.sse_hub.client_count == 0

    asyncio.run(run())


# --- Push renewal -----------------------------------------------------------


def test_push_subscribe_still_needs_a_valid_session(tmp_path: Path) -> None:
    body = {
        "endpoint": "https://push.example.com/renewed",
        "keys": {"p256dh": "x", "auth": "y"},
    }
    with TestClient(_app(tmp_path)) as client:
        _login(client)
        cookies = dict(client.cookies)
    _age_sessions(tmp_path, 31 * DAY)
    app = _app(tmp_path)
    with TestClient(app, cookies=cookies) as client:
        resp = client.post("/api/push/subscribe", json=body, headers=FETCH)
        assert resp.status_code == 401
        assert app.state.db.count_push_subscriptions() == 0


# --- Exposure ---------------------------------------------------------------


def test_sessions_are_not_exposed_by_api_mcp_or_prompts(tmp_path: Path) -> None:
    app = _app(tmp_path, enable_mcp=True, mcp_token=MCP_TOKEN)
    with TestClient(app) as client:
        _login(client)
        [row] = _rows(tmp_path)
        secrets = [row["id_hash"], row["token_binding"], client.cookies[ADMIN_SESSION_COOKIE]]
        app.state.db.upsert_device(
            mac="02:00:00:00:00:01", ip="192.168.1.20", hostname="laptop", vendor=""
        )
        outputs: dict[str, str] = {}
        for route in app.routes:
            path = getattr(route, "path", "")
            if "GET" not in (getattr(route, "methods", None) or ()):
                continue
            if not path.startswith("/api/") or path == "/api/stream":
                continue
            path = path.replace("{mac}", "02:00:00:00:00:01").replace("{alert_id}", "1")
            outputs[path] = client.get(path.replace("{log_id}", "1")).text
        assert "/api/settings" in outputs
        assert "Explain Device" in outputs["/api/devices/02:00:00:00:00:01/explain"]
        for tool in MCP_TOOL_DEFINITIONS:
            args = {"mac": "02:00:00:00:00:01"} if tool["name"] == "get_device_detail" else {}
            resp = client.post(
                "/mcp",
                json={
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "tools/call",
                    "params": {"name": tool["name"], "arguments": args},
                },
                headers={"Authorization": f"Bearer {MCP_TOKEN}"},
            )
            assert resp.status_code == 200
            assert "result" in resp.json(), tool["name"]
            outputs[f"mcp:{tool['name']}"] = resp.text + json.dumps(tool)
        for name, text in outputs.items():
            assert not any(s in text for s in secrets), name
            if name != "/api/context":  # the schema guide names the table
                assert "admin_sessions" not in text, name
