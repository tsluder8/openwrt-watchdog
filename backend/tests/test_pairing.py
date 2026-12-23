"""Signing in another device with a one-time code (#90)."""

from __future__ import annotations

import logging
import threading
from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app import pairing
from app.pairing import (
    CODE_ALPHABET,
    CODE_LENGTH,
    CODE_TTL_SECONDS,
    MAX_WRONG_ATTEMPTS,
    MAX_WRONG_ATTEMPTS_PER_CLIENT,
    InvalidPairingCode,
    PairingCodeStore,
    generate_code,
    normalize_code,
    phone_addresses,
)
from app.security import ADMIN_SESSION_COOKIE, PERSISTENT_IDLE, AdminSessionStore
from test_persistent_sessions import (
    FETCH,
    OTHER_TOKEN,
    TOKEN,
    _app,
    _login,
    _rows,
)

PATH = "/api/auth/pairing"
HTTPS = "https://watchdog-host.tail12345.ts.net"
UNKNOWN_CODE = "22222222"


class MonotonicClock:
    now = 1000.0

    def __call__(self) -> float:
        return self.now


@pytest.fixture
def clock(monkeypatch) -> MonotonicClock:
    """Controls the lifetime of codes in apps created after it."""
    clock = MonotonicClock()
    original = PairingCodeStore.__init__

    def _init(self, sessions, **kw):
        original(self, sessions, **{"clock": clock, **kw})

    monkeypatch.setattr(PairingCodeStore, "__init__", _init)
    return clock


def _create(client: TestClient) -> dict:
    resp = client.post(PATH, headers=FETCH)
    assert resp.status_code == 200
    return resp.json()


def _redeem(client: TestClient, code: str, *, stay: bool = True, **headers: str):
    return client.post(
        f"{PATH}/redeem",
        json={"code": code, "stay_signed_in": stay},
        headers={**FETCH, **headers},
    )


def _state(client: TestClient, created: dict) -> str:
    return client.get(f"{PATH}/{created['id']}").json()["state"]


def _signed_in(client: TestClient) -> bool:
    return client.get("/api/overview").status_code == 200


def _wrong(code: str, n: int = 0) -> str:
    """A well-formed code that differs from ``code``."""
    i = (CODE_ALPHABET.index(code[0]) + 1 + n) % len(CODE_ALPHABET)
    return CODE_ALPHABET[i] + code[1:]


def _browsers(tmp_path: Path, **kw) -> tuple[TestClient, TestClient]:
    app = _app(tmp_path, **kw)
    desktop, phone = TestClient(app), TestClient(app)
    _login(desktop)
    return desktop, phone


# --- Format -----------------------------------------------------------------


def test_code_format() -> None:
    assert len(set(CODE_ALPHABET)) == 26
    for group in ("0O", "1IL", "2Z", "5S", "6G", "8B", "UV"):
        assert sum(c in CODE_ALPHABET for c in group) <= 1
    codes = {generate_code() for _ in range(500)}
    assert len(codes) == 500
    assert all(normalize_code(c) == c and len(c) == CODE_LENGTH for c in codes)


def test_typed_codes_may_have_lower_case_spaces_and_dashes() -> None:
    for typed in ("acde-2345", " ACDE 2345 ", "a c d e 2 3 4 5", "acde\u20132345"):
        assert normalize_code(typed) == "ACDE2345"
    for bad in ("", "ACDE234", "ACDE23456", "ACDE234O", "ACDE234\u00c4", "ACDE_2345"):
        assert normalize_code(bad) is None


def test_phone_addresses_are_https_and_not_this_computer() -> None:
    assert phone_addresses(
        [
            "http://192.168.1.10:8080",
            "https://localhost:8443",
            "https://127.0.0.1",
            "https://[::1]:8443",
            "https://0.0.0.0",
            "*",
            "https://*.example.com",
            "https://bad:port",
            "",
        ]
    ) == []
    assert phone_addresses(
        [HTTPS, f"{HTTPS}:443/", "https://WATCHDOG.example.com:10443", "https://[2001:db8::1]"]
    ) == [HTTPS, "https://watchdog.example.com:10443", "https://[2001:db8::1]"]


# --- Signing in -------------------------------------------------------------


def test_code_signs_in_another_browser_once(tmp_path: Path) -> None:
    desktop, phone = _browsers(tmp_path)
    created = _create(desktop)
    assert created["expires_in"] == CODE_TTL_SECONDS
    assert _state(desktop, created) == "open"

    typed = f" {created['code'][:4]}-{created['code'][4:]} ".lower()
    phone.base_url = "https://watchdog-host.tail12345.ts.net"
    resp = _redeem(phone, typed)
    assert resp.status_code == 200
    assert resp.json() == {"admin_auth_enabled": True, "authenticated": True}
    assert resp.headers["cache-control"] == "no-store"
    cookie = resp.headers["set-cookie"]
    assert "HttpOnly" in cookie and "SameSite=strict" in cookie and "Secure" in cookie
    assert f"Max-Age={int(PERSISTENT_IDLE.total_seconds())}" in cookie
    assert _signed_in(phone)
    assert phone.cookies[ADMIN_SESSION_COOKIE] != desktop.cookies[ADMIN_SESSION_COOKIE]
    assert len(_rows(tmp_path)) == 2
    assert _state(desktop, created) == "used"

    third = TestClient(phone.app)
    assert _redeem(third, created["code"]).status_code == 401
    assert not _signed_in(third)

    # Each has its own session: signing out the desktop leaves the phone alone.
    desktop.post("/api/auth/logout", headers=FETCH)
    assert _signed_in(phone)


def test_session_only_sign_in_is_not_stored(tmp_path: Path) -> None:
    desktop, phone = _browsers(tmp_path)
    resp = _redeem(phone, _create(desktop)["code"], stay=False)
    assert "Max-Age=43200" in resp.headers["set-cookie"]
    assert _signed_in(phone)
    assert len(_rows(tmp_path)) == 1


def test_paired_sign_ins_count_toward_the_same_limit(tmp_path: Path, monkeypatch) -> None:
    original = AdminSessionStore.__init__
    monkeypatch.setattr(
        AdminSessionStore,
        "__init__",
        lambda self, **kw: original(self, **{**kw, "max_persistent": 3}),
    )
    desktop, _ = _browsers(tmp_path)
    for _ in range(2):
        assert _redeem(TestClient(desktop.app), _create(desktop)["code"]).status_code == 200
    assert len(_rows(tmp_path)) == 3
    # The next one drops the least recently used: here the desktop that made the
    # code, so the code stops working with it instead of leaving a stray sign-in.
    assert _redeem(TestClient(desktop.app), _create(desktop)["code"]).status_code == 401
    assert len(_rows(tmp_path)) == 2


def test_simultaneous_redeems_give_one_session(tmp_path: Path) -> None:
    desktop, _ = _browsers(tmp_path)
    for _ in range(5):
        before = len(_rows(tmp_path))
        code = _create(desktop)["code"]
        phones = [TestClient(desktop.app) for _ in range(8)]
        barrier = threading.Barrier(len(phones))

        def _go(phone: TestClient) -> int:
            barrier.wait()
            return _redeem(phone, code).status_code

        with ThreadPoolExecutor(len(phones)) as pool:
            statuses = list(pool.map(_go, phones))
        assert sorted(statuses) == [200] + [401] * 7
        assert len(_rows(tmp_path)) == before + 1


def test_never_replaces_a_working_sign_in(tmp_path: Path) -> None:
    desktop, phone = _browsers(tmp_path)
    _login(phone)
    before = phone.cookies[ADMIN_SESSION_COOKIE]
    created = _create(desktop)
    resp = _redeem(phone, created["code"])
    assert resp.status_code == 409
    assert "set-cookie" not in resp.headers
    assert phone.cookies[ADMIN_SESSION_COOKIE] == before
    assert _state(desktop, created) == "open"

    # A cookie that no longer works does not get in the way.
    stale = TestClient(desktop.app, cookies={ADMIN_SESSION_COOKIE: "stale"})
    assert _redeem(stale, created["code"]).status_code == 200


def test_failed_save_keeps_the_code_usable(tmp_path: Path, monkeypatch) -> None:
    desktop, _ = _browsers(tmp_path)
    phone = TestClient(desktop.app, raise_server_exceptions=False)
    created = _create(desktop)
    db = desktop.app.state.db
    with monkeypatch.context() as m:
        m.setattr(db, "insert_admin_session", lambda **kw: 1 / 0)
        assert _redeem(phone, created["code"]).status_code == 500
    assert _redeem(phone, created["code"]).status_code == 200


# --- Codes that no longer work ----------------------------------------------


def test_expired_code(tmp_path: Path, clock) -> None:
    desktop, phone = _browsers(tmp_path)
    created = _create(desktop)
    clock.now += CODE_TTL_SECONDS - 1
    assert desktop.get(f"{PATH}/{created['id']}").json() == {"state": "open", "expires_in": 1}
    clock.now += 1
    assert _redeem(phone, created["code"]).status_code == 401
    assert _state(desktop, created) == "expired"
    assert _redeem(phone, _create(desktop)["code"]).status_code == 200


def test_cancelled_code(tmp_path: Path) -> None:
    desktop, phone = _browsers(tmp_path)
    created = _create(desktop)
    assert desktop.delete(f"{PATH}/{created['id']}", headers=FETCH).status_code == 200
    assert _state(desktop, created) == "cancelled"
    assert _redeem(phone, created["code"]).status_code == 401


def test_newer_code_replaces_the_previous_one(tmp_path: Path) -> None:
    desktop, phone = _browsers(tmp_path)
    laptop = TestClient(desktop.app)
    _login(laptop)
    first = _create(desktop)
    second = _create(laptop)
    assert _state(desktop, first) == "replaced"
    # Another browser can neither see nor cancel a code it did not make.
    assert _state(desktop, second) == "cancelled"
    desktop.delete(f"{PATH}/{second['id']}", headers=FETCH)
    desktop.delete(f"{PATH}/{first['id']}", headers=FETCH)
    assert _redeem(phone, first["code"]).status_code == 401
    assert _redeem(phone, second["code"]).status_code == 200
    # What became of a code stays known after a newer one.
    third = _create(desktop)
    assert _state(laptop, second) == "used"
    assert _state(desktop, third) == "open"


def _end_logout(desktop: TestClient, tmp_path: Path) -> None:
    desktop.post("/api/auth/logout", headers=FETCH)


def _end_everywhere_elsewhere(desktop: TestClient, tmp_path: Path) -> None:
    other = TestClient(desktop.app)
    _login(other)
    assert other.post("/api/auth/logout-all", headers=FETCH).status_code == 200


def _end_everywhere_by_script(desktop: TestClient, tmp_path: Path) -> None:
    resp = TestClient(desktop.app).post(
        "/api/auth/logout-all", headers={"Authorization": f"Bearer {TOKEN}"}
    )
    assert resp.status_code == 200


def _end_new_login(desktop: TestClient, tmp_path: Path) -> None:
    _login(desktop)


@pytest.mark.parametrize("stay", [True, False])
@pytest.mark.parametrize(
    "end",
    [_end_logout, _end_everywhere_elsewhere, _end_everywhere_by_script, _end_new_login],
)
def test_ending_the_session_cancels_its_code(tmp_path: Path, end, stay: bool) -> None:
    desktop = TestClient(_app(tmp_path))
    _login(desktop, stay=stay)
    code = _create(desktop)["code"]
    end(desktop, tmp_path)
    phone = TestClient(desktop.app)
    assert _redeem(phone, code).status_code == 401
    assert not _signed_in(phone)


def test_expired_session_cancels_its_code(tmp_path: Path, monkeypatch) -> None:
    desktop, phone = _browsers(tmp_path)
    code = _create(desktop)["code"]
    monkeypatch.setattr("app.security.PERSISTENT_IDLE", timedelta(0))
    assert _redeem(phone, code).status_code == 401


@pytest.mark.parametrize("next_token", [TOKEN, OTHER_TOKEN, ""])
def test_restart_or_new_token_cancels_codes(tmp_path: Path, next_token: str) -> None:
    desktop, paired = _browsers(tmp_path)
    assert _redeem(paired, _create(desktop)["code"]).status_code == 200
    created = _create(desktop)

    app = _app(tmp_path, token=next_token)
    desktop2 = TestClient(app, cookies=desktop.cookies)
    phone, paired2 = TestClient(app), TestClient(app, cookies=paired.cookies)
    _redeem(phone, created["code"])
    assert ADMIN_SESSION_COOKIE not in phone.cookies
    if next_token == TOKEN:
        assert _state(desktop2, created) == "cancelled"
    if next_token == OTHER_TOKEN:
        assert not _signed_in(paired2)


def test_sign_out_everywhere_ends_paired_sessions(tmp_path: Path) -> None:
    desktop, phone = _browsers(tmp_path)
    _redeem(phone, _create(desktop)["code"])
    desktop.post("/api/auth/logout-all", headers=FETCH)
    assert not _signed_in(phone)
    assert _rows(tmp_path) == []


@pytest.mark.parametrize("persistent", [True, False])
@pytest.mark.parametrize("when", ["before", "after"])
def test_sign_out_everywhere_during_a_redeem(
    tmp_path: Path, monkeypatch, persistent: bool, when: str
) -> None:
    """It lands after the session check, around the moment the session is stored."""
    db = _app(tmp_path).state.db
    sessions = AdminSessionStore(db=db, admin_token=TOKEN)
    store = PairingCodeStore(sessions)
    creator, _ = sessions.issue(persistent=True)
    _, code, _ = store.create(creator)
    issue, issued = sessions.issue, []

    def _issue(**kw):
        if when == "before":
            sessions.revoke_all()
        issued.append(issue(**kw))
        if when == "after":
            sessions.revoke_all()
        return issued[-1]

    monkeypatch.setattr(sessions, "issue", _issue)
    with pytest.raises(InvalidPairingCode):
        store.redeem(code, client="192.168.1.20", persistent=persistent)
    assert not sessions.is_active(issued[0][0])
    assert _rows(tmp_path) == []


# --- Guessing ---------------------------------------------------------------


def test_one_client_is_stopped_before_it_can_cancel_the_code(tmp_path: Path) -> None:
    desktop, phone = _browsers(tmp_path)
    created = _create(desktop)
    for n in range(MAX_WRONG_ATTEMPTS_PER_CLIENT):
        assert _redeem(phone, _wrong(created["code"], n)).status_code == 401
    assert _redeem(phone, created["code"]).status_code == 429
    assert not _signed_in(phone)
    assert _state(desktop, created) == "open"
    # A new code starts afresh, so this cannot block anyone for long.
    assert _redeem(phone, _create(desktop)["code"]).status_code == 200


@pytest.mark.parametrize("proxied", [True, False])
def test_code_is_cancelled_after_too_many_wrong_attempts_overall(
    tmp_path: Path, caplog, proxied: bool
) -> None:
    app = _app(tmp_path, trusted_proxies=("127.0.0.1",))
    desktop = TestClient(app)
    _login(desktop)
    created = _create(desktop)

    def _attacker(i: int) -> tuple[TestClient, dict[str, str]]:
        ip = f"198.51.100.{i + 1}"
        if proxied:
            return TestClient(app, client=("127.0.0.1", 1)), {"X-Forwarded-For": ip}
        return TestClient(app, client=(ip, 1)), {}

    with caplog.at_level(logging.INFO):
        for n in range(50):
            client, headers = _attacker(n)
            code = _wrong(created["code"], n % 20)
            assert _redeem(client, code, **headers).status_code == 401
            assert _state(desktop, created) == (
                "open" if n + 1 < MAX_WRONG_ATTEMPTS else "blocked"
            )
    assert len([r for r in caplog.records if r.name == "app.pairing"]) == 1

    # From one of those addresses: the code is gone, a new one and the token work.
    client, headers = _attacker(0)
    assert _redeem(client, created["code"], **headers).status_code == 401
    assert _redeem(client, _create(desktop)["code"], **headers).status_code == 200
    client, headers = _attacker(1)
    _login(client, **headers)


def test_wrong_codes_do_not_limit_token_sign_in(tmp_path: Path) -> None:
    desktop, phone = _browsers(tmp_path)
    _create(desktop)
    for _ in range(40):
        _redeem(phone, UNKNOWN_CODE)
    _login(phone)


def test_typos_that_cannot_be_a_code_are_not_counted(tmp_path: Path) -> None:
    desktop, phone = _browsers(tmp_path)
    created = _create(desktop)
    for _ in range(MAX_WRONG_ATTEMPTS + 1):
        assert _redeem(phone, "ACDE").status_code == 401
    assert _redeem(phone, created["code"]).status_code == 200


def test_same_answer_with_and_without_an_open_code(tmp_path: Path) -> None:
    desktop, phone = _browsers(tmp_path)
    none_open = _redeem(phone, UNKNOWN_CODE)
    created = _create(desktop)
    wrong = _redeem(phone, _wrong(created["code"]))
    assert (none_open.status_code, none_open.text) == (wrong.status_code, wrong.text)


# --- Who may do what --------------------------------------------------------


def _requests(client: TestClient, headers: dict[str, str]) -> list[int]:
    return [
        client.get(PATH, headers=headers).status_code,
        client.post(PATH, headers=headers).status_code,
        client.get(f"{PATH}/some-id", headers=headers).status_code,
        client.delete(f"{PATH}/some-id", headers=headers).status_code,
    ]


def test_needs_a_signed_in_browser(tmp_path: Path) -> None:
    app = _app(tmp_path, cors_origins=(HTTPS,))
    # Also on the Watchdog computer itself.
    local = TestClient(app, base_url="http://127.0.0.1:8080", client=("127.0.0.1", 1))
    assert _requests(local, FETCH) == [401] * 4
    assert HTTPS not in local.get(PATH).text
    # A bearer token is refused, with or without a session cookie.
    bearer = {**FETCH, "Authorization": f"Bearer {TOKEN}"}
    assert _requests(local, bearer) == [403] * 4
    _login(local)
    assert _requests(local, bearer) == [403] * 4
    assert _requests(local, FETCH) == [200] * 4
    assert local.get(PATH).json() == {"addresses": [HTTPS]}


def test_refused_when_sign_in_is_off(tmp_path: Path) -> None:
    client = TestClient(_app(tmp_path, token="", cors_origins=(HTTPS,)))
    assert _requests(client, FETCH) == [403] * 4
    assert HTTPS not in client.get(PATH).text
    assert _redeem(client, UNKNOWN_CODE).json()["admin_auth_enabled"] is False
    assert ADMIN_SESSION_COOKIE not in client.cookies


@pytest.mark.parametrize(
    "headers",
    [
        {**FETCH, "Origin": "https://attacker.example.com"},
        {**FETCH, "Origin": "null"},
        {**FETCH, "Sec-Fetch-Site": "cross-site"},
        {**FETCH, "Sec-Fetch-Site": "same-site"},
        {**FETCH, "Referer": "https://attacker.example.com/"},
        {},
    ],
)
def test_cross_site_requests_are_refused(tmp_path: Path, headers: dict[str, str]) -> None:
    desktop, phone = _browsers(tmp_path)
    created = _create(desktop)
    assert desktop.post(PATH, headers=headers).status_code == 403
    assert desktop.delete(f"{PATH}/{created['id']}", headers=headers).status_code == 403
    resp = phone.post(f"{PATH}/redeem", json={"code": created["code"]}, headers=headers)
    assert resp.status_code == 403
    assert "set-cookie" not in resp.headers
    assert _state(desktop, created) == "open"


def test_code_appears_only_in_the_response_that_makes_it(
    tmp_path: Path, caplog, monkeypatch
) -> None:
    made: list[str] = []

    def _generate() -> str:
        made.append(generate_code())
        return made[-1]

    monkeypatch.setattr(pairing, "generate_code", _generate)
    with caplog.at_level(logging.DEBUG):
        desktop, phone = _browsers(tmp_path)
        created = _create(desktop)
        assert created["code"] == made[0]
        texts = [_redeem(phone, _wrong(made[0])).text]
        for path in (f"{PATH}/{created['id']}", PATH, "/api/health", "/api/auth/session"):
            texts.append(desktop.get(path).text)
        resp = _redeem(phone, made[0])
        texts += [resp.text, str(resp.headers), _redeem(TestClient(phone.app), made[0]).text]
        texts.append(desktop.get(f"{PATH}/{created['id']}").text)
        created2 = _create(desktop)
        texts.append(desktop.delete(f"{PATH}/{created2['id']}", headers=FETCH).text)
    texts.append(caplog.text)
    for file in tmp_path.glob("watchdog.db*"):
        texts.append(file.read_bytes().decode("latin-1"))
    for code in made:
        assert not any(code in text for text in texts)


def test_only_a_hash_is_kept(tmp_path: Path) -> None:
    sessions = AdminSessionStore(db=_app(tmp_path).state.db, admin_token=TOKEN)
    store = PairingCodeStore(sessions)
    _, code, _ = store.create(sessions.issue()[0])
    assert code not in repr(store._codes)
