from __future__ import annotations

import socket
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

import app.rules as rules_mod
import app.security as security_mod
from app.config import Settings
from app.db import WatchdogDB
from app.main import create_app
from app.rules import (
    _NoRedirectHandler,
    _maybe_notify_webhook,
    _send_webhook_sync,
    evaluate_new_device,
    send_test_webhook,
)
from app.security import validate_webhook_url


def _addrinfo(ip: str, port: int = 443) -> tuple[Any, ...]:
    if ":" in ip:
        return (socket.AF_INET6, socket.SOCK_STREAM, 6, "", (ip, port, 0, 0))
    return (socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, port))


def _make_settings(
    tmp_path: Path,
    *,
    webhook_url: str = "",
    webhook_format: str = "generic",
    allow_private_webhooks: bool = False,
) -> Settings:
    repo_root = Path(__file__).resolve().parents[2]
    return Settings(
        db_path=tmp_path / "watchdog.db",
        syslog_host="127.0.0.1",
        syslog_port=0,
        enable_syslog=False,
        retention_days=14,
        repo_root=repo_root,
        frontend_dist=tmp_path / "nonexistent-dist",
        api_base_url="http://localhost:8080",
        webhook_url=webhook_url,
        webhook_format=webhook_format,
        allow_private_webhooks=allow_private_webhooks,
        enable_wan_probe=False,
    )


def _make_client(tmp_path: Path, **kwargs: Any) -> TestClient:
    return TestClient(create_app(_make_settings(tmp_path, **kwargs)))


class _FakeWebhookResp:
    status = 200

    def __enter__(self) -> "_FakeWebhookResp":
        return self

    def __exit__(self, *_args: Any) -> bool:
        return False


# ---------------------------------------------------------------------------
# 1. Pure URL & IP validation unit tests (validate_webhook_url)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "url",
    [
        "https://203.0.113.10/hooks/alert",
        "http://198.51.100.20:8080/ntfy",
        "https://192.0.2.5/webhook",
        "https://[2001:db8::1]/webhook",
    ],
)
def test_validate_webhook_url_allows_public_literals(url: str) -> None:
    assert validate_webhook_url(url) == url
    assert validate_webhook_url(url, allow_private=True) == url


@pytest.mark.parametrize(
    "bad_url,expected_fragment",
    [
        ("", "required"),
        ("   ", "required"),
        ("file:///etc/passwd", "http:// or https://"),
        ("ftp://203.0.113.10/hook", "http:// or https://"),
        ("gopher://203.0.113.10/1", "http:// or https://"),
        ("https://", "hostname"),
        ("https:///no-host", "hostname"),
        ("https://203.0.113.10:99999/hook", "port"),
        ("https://203.0.113.10/bad\nheader", "whitespace or control"),
        ("https://user:secret@203.0.113.10/hook", "credentials"),
        ("https://user@203.0.113.10/hook", "credentials"),
        ("https://:secret@203.0.113.10/hook", "credentials"),
        ("https://@203.0.113.10/hook", "credentials"),
    ],
)
def test_validate_webhook_url_rejects_bad_syntax_and_credentials(
    bad_url: str, expected_fragment: str
) -> None:
    with pytest.raises(ValueError, match=expected_fragment):
        validate_webhook_url(bad_url)
    with pytest.raises(ValueError, match=expected_fragment):
        validate_webhook_url(bad_url, allow_private=True)


@pytest.mark.parametrize(
    "blocked_url,reason_fragment",
    [
        # Loopback (IPv4, IPv6, IPv4-mapped IPv6)
        ("http://127.0.0.1:8080/api/overview", "loopback"),
        ("http://127.0.0.2/hook", "loopback"),
        ("http://[::1]:8080/hook", "loopback"),
        ("http://[::ffff:127.0.0.1]:8080/hook", "loopback"),
        ("http://[::ffff:7f00:1]/hook", "loopback"),
        # Link-local / cloud metadata (IPv4, IPv6, IPv4-mapped IPv6)
        ("http://169.254.169.254/latest/meta-data/", "link-local"),
        ("http://[fe80::1]/hook", "link-local"),
        ("http://[fe80::1%25eth0]/hook", "link-local"),
        ("http://[::ffff:169.254.169.254]/latest/meta-data/", "link-local"),
        # Unspecified
        ("http://0.0.0.0/hook", "unspecified"),
        ("http://0.0.0.1/hook", "unspecified"),
        ("http://[::]/hook", "unspecified"),
        ("http://[::ffff:0.0.0.0]/hook", "unspecified"),
        # Multicast
        ("http://224.0.0.1/hook", "multicast"),
        ("http://[ff02::1]/hook", "multicast"),
        # Reserved / broadcast
        ("http://240.0.0.1/hook", "reserved"),
        ("http://255.255.255.255/hook", "reserved"),
    ],
)
def test_validate_webhook_url_always_blocks_loopback_metadata_and_special_ranges(
    blocked_url: str, reason_fragment: str
) -> None:
    # Blocked by default AND still blocked even when allow_private=True
    with pytest.raises(ValueError, match=reason_fragment):
        validate_webhook_url(blocked_url, allow_private=False)
    with pytest.raises(ValueError, match=reason_fragment):
        validate_webhook_url(blocked_url, allow_private=True)


@pytest.mark.parametrize(
    "private_url",
    [
        "http://10.0.0.5:8080/ntfy",
        "http://172.16.0.10/ntfy",
        "http://192.168.1.50:8080/ntfy",
        "http://[::ffff:192.168.1.50]:8080/ntfy",
        "http://100.64.0.10:8080/ntfy",  # RFC 6598 CGNAT / Tailscale  # privacy-ok
        "http://100.100.100.100/ntfy",  # RFC 6598 CGNAT / Tailscale  # privacy-ok
        "http://[::ffff:100.64.0.10]/ntfy",  # privacy-ok
        "http://[fc00::1]/ntfy",
        "http://[fd12:3456:789a::1]:8080/ntfy",
    ],
)
def test_validate_webhook_url_private_ranges_opt_in(private_url: str) -> None:
    with pytest.raises(ValueError, match="WATCHDOG_ALLOW_PRIVATE_WEBHOOKS=1"):
        validate_webhook_url(private_url, allow_private=False)
    assert validate_webhook_url(private_url, allow_private=True) == private_url


# ---------------------------------------------------------------------------
# 2. DNS resolution mocking (single, multi-record, rebinding, failure)
# ---------------------------------------------------------------------------


def test_validate_webhook_url_dns_resolution_single_and_multi_record(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # All resolved records are public -> allowed
    monkeypatch.setattr(
        security_mod.socket,
        "getaddrinfo",
        lambda host, port, type=0: [
            _addrinfo("203.0.113.10", port),
            _addrinfo("198.51.100.20", port),
        ],
    )
    assert (
        validate_webhook_url("https://hooks.example.test/alerts")
        == "https://hooks.example.test/alerts"
    )

    # Multi-record with one public IP and one loopback IP -> blocked
    monkeypatch.setattr(
        security_mod.socket,
        "getaddrinfo",
        lambda host, port, type=0: [
            _addrinfo("203.0.113.10", port),
            _addrinfo("127.0.0.1", port),
        ],
    )
    with pytest.raises(ValueError, match="loopback"):
        validate_webhook_url("https://rebind.example.test/alerts", allow_private=True)

    # Multi-record with IPv4-mapped metadata IPv6 -> blocked
    monkeypatch.setattr(
        security_mod.socket,
        "getaddrinfo",
        lambda host, port, type=0: [
            _addrinfo("203.0.113.10", port),
            _addrinfo("::ffff:169.254.169.254", port),
        ],
    )
    with pytest.raises(ValueError, match="link-local"):
        validate_webhook_url("https://meta.example.test/alerts", allow_private=True)

    # Multi-record with one public IP and one RFC 1918 IP -> blocked by default, allowed with opt-in
    monkeypatch.setattr(
        security_mod.socket,
        "getaddrinfo",
        lambda host, port, type=0: [
            _addrinfo("203.0.113.10", port),
            _addrinfo("192.168.1.50", port),
        ],
    )
    with pytest.raises(ValueError, match="private/LAN"):
        validate_webhook_url("https://hybrid.example.test/alerts", allow_private=False)
    assert (
        validate_webhook_url("https://hybrid.example.test/alerts", allow_private=True)
        == "https://hybrid.example.test/alerts"
    )


def test_validate_webhook_url_dns_failure_and_empty_results(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def _fail_dns(host: str, port: int, type: int = 0) -> list[Any]:
        raise socket.gaierror(socket.EAI_NONAME, "Name or service not known")

    monkeypatch.setattr(security_mod.socket, "getaddrinfo", _fail_dns)
    with pytest.raises(ValueError, match="could not be resolved"):
        validate_webhook_url("https://nonexistent.example.test/alerts")

    monkeypatch.setattr(
        security_mod.socket, "getaddrinfo", lambda host, port, type=0: []
    )
    with pytest.raises(ValueError, match="no addresses"):
        validate_webhook_url("https://empty.example.test/alerts")


# ---------------------------------------------------------------------------
# 3. Settings.from_env() flag wiring
# ---------------------------------------------------------------------------


def test_settings_from_env_allow_private_webhooks(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("WATCHDOG_ALLOW_PRIVATE_WEBHOOKS", raising=False)
    assert Settings.from_env().allow_private_webhooks is False

    monkeypatch.setenv("WATCHDOG_ALLOW_PRIVATE_WEBHOOKS", "1")
    assert Settings.from_env().allow_private_webhooks is True

    monkeypatch.setenv("WATCHDOG_ALLOW_PRIVATE_WEBHOOKS", "true")
    assert Settings.from_env().allow_private_webhooks is True

    monkeypatch.setenv("WATCHDOG_ALLOW_PRIVATE_WEBHOOKS", "0")
    assert Settings.from_env().allow_private_webhooks is False


# ---------------------------------------------------------------------------
# 4. API endpoints: PATCH /api/settings and POST /api/webhook/test
# ---------------------------------------------------------------------------


def test_patch_settings_and_webhook_test_enforce_ssrf_default_mode(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    opened: list[urllib.request.Request] = []
    monkeypatch.setattr(
        rules_mod._WEBHOOK_OPENER,
        "open",
        lambda req, timeout=5: (opened.append(req), _FakeWebhookResp())[1],
    )

    with _make_client(tmp_path, allow_private_webhooks=False) as client:
        # Loopback, metadata, private LAN, CGNAT, and credentials all rejected with 422
        for bad in (
            "http://127.0.0.1:8080/api/overview",
            "http://169.254.169.254/latest/meta-data/",
            "http://[::ffff:127.0.0.1]/hook",
            "http://192.168.1.50:8080/ntfy",
            "http://100.64.0.10:8080/ntfy",  # privacy-ok
            "https://user:pass@203.0.113.10/hook",
        ):
            r_patch = client.patch("/api/settings", json={"webhook_url": bad})
            assert r_patch.status_code == 422, f"Expected 422 for {bad}"
            assert r_patch.json()["detail"]

            r_test = client.post("/api/webhook/test", json={"webhook_url": bad})
            assert r_test.status_code == 422, f"Expected 422 on test for {bad}"
            assert r_test.json()["detail"]

        assert opened == []

        # Public RFC 5737 URL succeeds on both PATCH and POST /api/webhook/test
        r_ok = client.patch(
            "/api/settings",
            json={"webhook_url": "https://203.0.113.10/hooks/watchdog"},
        )
        assert r_ok.status_code == 200
        assert r_ok.json()["webhook_url"] == "https://203.0.113.10/hooks/watchdog"
        assert r_ok.json()["allow_private_webhooks"] is False

        r_test_ok = client.post("/api/webhook/test", json={})
        assert r_test_ok.status_code == 200
        assert r_test_ok.json()["ok"] is True
        assert len(opened) == 1
        assert opened[0].full_url == "https://203.0.113.10/hooks/watchdog"

        # Clearing webhook_url with empty string is still allowed
        r_clear = client.patch("/api/settings", json={"webhook_url": ""})
        assert r_clear.status_code == 200
        assert r_clear.json()["webhook_url"] == ""


def test_patch_settings_and_webhook_test_allow_private_opt_in(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    opened: list[urllib.request.Request] = []
    monkeypatch.setattr(
        rules_mod._WEBHOOK_OPENER,
        "open",
        lambda req, timeout=5: (opened.append(req), _FakeWebhookResp())[1],
    )

    with _make_client(tmp_path, allow_private_webhooks=True) as client:
        # LAN ntfy receiver is allowed when opt-in is enabled
        r_lan = client.patch(
            "/api/settings",
            json={
                "webhook_url": "http://192.168.1.50:8080/openwrt-alerts",
                "webhook_format": "ntfy",
            },
        )
        assert r_lan.status_code == 200
        assert r_lan.json()["allow_private_webhooks"] is True

        r_test = client.post("/api/webhook/test", json={})
        assert r_test.status_code == 200
        assert r_test.json()["ok"] is True
        assert len(opened) == 1

        # Loopback and cloud metadata remain strictly blocked even with opt-in
        for still_blocked in (
            "http://127.0.0.1:8080/api/health",
            "http://[::1]:8080/api/health",
            "http://169.254.169.254/latest/meta-data/",
            "http://[::ffff:169.254.169.254]/latest/meta-data/",
        ):
            assert (
                client.patch(
                    "/api/settings", json={"webhook_url": still_blocked}
                ).status_code
                == 422
            )
            assert (
                client.post(
                    "/api/webhook/test", json={"webhook_url": still_blocked}
                ).status_code
                == 422
            )

        assert len(opened) == 1


def test_webhook_test_blocks_env_configured_ssrf_url(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    opened: list[urllib.request.Request] = []
    monkeypatch.setattr(
        rules_mod._WEBHOOK_OPENER,
        "open",
        lambda req, timeout=5: (opened.append(req), _FakeWebhookResp())[1],
    )

    with _make_client(
        tmp_path,
        webhook_url="http://169.254.169.254/latest/meta-data/",
        allow_private_webhooks=False,
    ) as client:
        r = client.post("/api/webhook/test", json={})
        assert r.status_code == 422
        assert "link-local" in r.json()["detail"]
        assert opened == []


# ---------------------------------------------------------------------------
# 5. Runtime dispatch blocking in rules.py (DNS rebinding, env bypass, redirects)
# ---------------------------------------------------------------------------


def test_runtime_dispatch_blocks_ssrf_and_dns_rebinding(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    opened: list[urllib.request.Request] = []
    queued: list[tuple[Any, tuple[Any, ...], dict[str, Any]]] = []

    monkeypatch.setattr(
        rules_mod._WEBHOOK_OPENER,
        "open",
        lambda req, timeout=3: (opened.append(req), _FakeWebhookResp())[1],
    )
    monkeypatch.setattr(
        rules_mod._WEBHOOK_EXECUTOR,
        "submit",
        lambda fn, *args, **kwargs: queued.append((fn, args, kwargs)),
    )
    monkeypatch.delenv("WATCHDOG_ALLOW_PRIVATE_WEBHOOKS", raising=False)

    alert = {
        "id": 1,
        "severity": "suspicious",
        "rule_id": "suspicious_domain",
        "title": "Test alert",
        "summary": "Summary",
        "created_at": "2026-12-22T12:00:00+00:00",
    }

    # 1. Loopback, metadata, and private LAN URLs are blocked before enqueue
    _maybe_notify_webhook("http://127.0.0.1:8080/hook", alert)
    _maybe_notify_webhook("http://169.254.169.254/latest/meta-data/", alert)
    _maybe_notify_webhook("http://192.168.1.50:8080/ntfy", alert)
    assert queued == []
    assert opened == []

    # 2. DNS rebinding: resolves to public RFC 5737 at enqueue time, then rebinds
    #    to 127.0.0.1 right before _send_webhook_sync opens the connection
    resolve_state = {"ip": "203.0.113.10"}
    monkeypatch.setattr(
        security_mod.socket,
        "getaddrinfo",
        lambda host, port, type=0: [_addrinfo(resolve_state["ip"], port)],
    )

    _maybe_notify_webhook("https://rebind.example.test/hook", alert)
    assert len(queued) == 1

    # Rebind DNS to loopback before worker executes
    resolve_state["ip"] = "127.0.0.1"
    fn, args, kwargs = queued.pop()
    fn(*args, **kwargs)
    assert opened == []

    # 3. Opt-in env var allows RFC 1918 LAN dispatch, but still blocks loopback
    monkeypatch.setenv("WATCHDOG_ALLOW_PRIVATE_WEBHOOKS", "1")
    _maybe_notify_webhook("http://192.168.1.50:8080/ntfy", alert)
    assert len(queued) == 1
    fn, args, kwargs = queued.pop()
    fn(*args, **kwargs)
    assert len(opened) == 1
    assert opened[0].full_url == "http://192.168.1.50:8080/ntfy"

    # Direct _send_webhook_sync call still blocks loopback even with env var set
    _send_webhook_sync(urllib.request.Request("http://127.0.0.1:8080/api/health"))
    assert len(opened) == 1

    # 4. Env-var bypass through evaluate_new_device is blocked at dispatch time
    db = WatchdogDB(tmp_path / "dispatch.db")
    try:
        db.update_settings({"learning_mode_hours": 0})
        now_iso = datetime(2026, 12, 22, 12, 0, 0, tzinfo=timezone.utc).isoformat()
        dev, _ = db.upsert_device(
            mac="aa:bb:cc:dd:ee:44",
            ip="192.168.1.44",
            hostname="test-host",
            vendor="ExampleCorp",
            seen_at=now_iso,
        )
        evaluate_new_device(
            db,
            dev,
            webhook_url="http://169.254.169.254/latest/meta-data/",
        )
        assert queued == []
        assert len(opened) == 1
    finally:
        db.close()

    # 5. send_test_webhook direct call blocks SSRF and returns ok=False
    res = send_test_webhook("http://127.0.0.1:8080/hook")
    assert res["ok"] is False
    assert "loopback" in res["error"]

    # 6. _NoRedirectHandler remains installed and blocks redirects
    assert any(
        isinstance(h, _NoRedirectHandler)
        for h in rules_mod._WEBHOOK_OPENER.handlers
    )
    handler = _NoRedirectHandler()
    req = urllib.request.Request("https://203.0.113.10/hook")
    with pytest.raises(urllib.error.HTTPError):
        handler.redirect_request(
            req, None, 302, "Found", {}, "http://169.254.169.254/latest/meta-data/"
        )
