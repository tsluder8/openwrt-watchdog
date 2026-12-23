"""Tests for Issue #51 security hardening:
- Trusted-proxy X-Forwarded-Proto handling in is_https_request()
- Proxy-aware client IP extraction and LoginRateLimiter keying
- Strict fail-closed WATCHDOG_REQUIRE_INGEST_ALLOWLIST
- Per-IP UDP syslog rate limiting in SyslogUDPProtocol / SyslogRateLimiter
- Stdin auth via `curl -K -` with `wget` fallback in scripts/openwrt-shipper.sh
"""

from __future__ import annotations

import logging
import os
import shutil
import stat
import subprocess
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from starlette.requests import Request

from app.config import Settings
from app.db import WatchdogDB
from app.ingest import CollectorStats, SyslogUDPProtocol
from app.main import create_app, create_ingest_app
from app.security import (
    LoginRateLimiter,
    SyslogRateLimiter,
    get_client_ip,
    is_https_request,
    is_ip_allowed,
    parse_allowed_networks,
)

REPO_ROOT = Path(__file__).resolve().parents[2]
SHIPPER_SCRIPT = REPO_ROOT / "scripts" / "openwrt-shipper.sh"


def _make_request(
    *,
    scheme: str = "http",
    client_host: str | None = "127.0.0.1",
    headers: dict[str, str] | None = None,
    path: str = "/api/auth/login",
) -> Request:
    raw_headers = [
        (k.lower().encode("latin-1"), v.encode("latin-1"))
        for k, v in (headers or {}).items()
    ]
    scope = {
        "type": "http",
        "asgi": {"version": "3.0"},
        "http_version": "1.1",
        "method": "POST",
        "scheme": scheme,
        "path": path,
        "raw_path": path.encode("ascii"),
        "query_string": b"",
        "headers": raw_headers,
        "client": (client_host, 54321) if client_host is not None else None,
        "server": ("127.0.0.1", 8080),
    }
    return Request(scope)


# ---------------------------------------------------------------------------
# 1. Trusted-proxy is_https_request() & Settings.from_env()
# ---------------------------------------------------------------------------


def test_is_https_request_respects_trusted_proxies() -> None:
    loopback_proxies = parse_allowed_networks(("127.0.0.1", "::1"))

    # Direct HTTPS is always True regardless of trusted proxies.
    req_direct_https = _make_request(scheme="https", client_host="198.51.100.10")
    assert is_https_request(req_direct_https) is True
    assert is_https_request(req_direct_https, trusted_proxies=()) is True

    # Trusted proxy sending X-Forwarded-Proto: https -> True.
    req_from_proxy = _make_request(
        scheme="http",
        client_host="127.0.0.1",
        headers={"X-Forwarded-Proto": "https"},
    )
    assert is_https_request(req_from_proxy, trusted_proxies=loopback_proxies) is True

    # IPv4-mapped IPv6 loopback proxy -> True.
    req_v4_mapped = _make_request(
        scheme="http",
        client_host="::ffff:127.0.0.1",
        headers={"X-Forwarded-Proto": "https, http"},
    )
    assert is_https_request(req_v4_mapped, trusted_proxies=loopback_proxies) is True

    # Trusted proxy sending X-Forwarded-Proto: http -> False.
    req_proxy_http = _make_request(
        scheme="http",
        client_host="127.0.0.1",
        headers={"X-Forwarded-Proto": "http"},
    )
    assert is_https_request(req_proxy_http, trusted_proxies=loopback_proxies) is False

    # Untrusted peer spoofing X-Forwarded-Proto: https -> False!
    req_spoofed = _make_request(
        scheme="http",
        client_host="198.51.100.55",
        headers={"X-Forwarded-Proto": "https"},
    )
    assert is_https_request(req_spoofed, trusted_proxies=loopback_proxies) is False

    # Empty trusted_proxies (default) never trusts X-Forwarded-Proto even from 127.0.0.1.
    assert is_https_request(req_from_proxy) is False
    assert is_https_request(req_from_proxy, trusted_proxies=()) is False


def test_settings_from_env_trusted_proxies_and_security_flags(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("WATCHDOG_TRUSTED_PROXIES", raising=False)
    monkeypatch.delenv("WATCHDOG_REQUIRE_INGEST_ALLOWLIST", raising=False)
    monkeypatch.delenv("WATCHDOG_SYSLOG_MAX_PER_SEC", raising=False)

    default_cfg = Settings.from_env()
    assert default_cfg.trusted_proxies == ("127.0.0.1", "::1")
    assert default_cfg.require_ingest_allowlist is False
    assert default_cfg.syslog_max_per_sec == 250

    # Explicit empty WATCHDOG_TRUSTED_PROXIES disables trusting any proxy.
    monkeypatch.setenv("WATCHDOG_TRUSTED_PROXIES", "")
    monkeypatch.setenv("WATCHDOG_REQUIRE_INGEST_ALLOWLIST", "1")
    monkeypatch.setenv("WATCHDOG_SYSLOG_MAX_PER_SEC", "400")
    strict_cfg = Settings.from_env()
    assert strict_cfg.trusted_proxies == ()
    assert strict_cfg.require_ingest_allowlist is True
    assert strict_cfg.syslog_max_per_sec == 400

    # Custom CIDR list
    monkeypatch.setenv("WATCHDOG_TRUSTED_PROXIES", "127.0.0.1, 192.0.2.0/24")
    custom_cfg = Settings.from_env()
    assert custom_cfg.trusted_proxies == ("127.0.0.1", "192.0.2.0/24")


# ---------------------------------------------------------------------------
# 2. Proxy-aware get_client_ip() & LoginRateLimiter
# ---------------------------------------------------------------------------


def test_get_client_ip_proxy_awareness_and_spoof_resistance() -> None:
    trusted = parse_allowed_networks(("127.0.0.1", "::1", "192.0.2.0/24"))

    # Untrusted peer cannot spoof X-Forwarded-For or X-Real-IP.
    req_untrusted = _make_request(
        client_host="198.51.100.9",
        headers={
            "X-Forwarded-For": "203.0.113.1",
            "X-Real-IP": "203.0.113.2",
        },
    )
    assert get_client_ip(req_untrusted, trusted) == "198.51.100.9"

    # Trusted proxy with single forwarded client IP (e.g. Tailscale Serve).
    req_ts = _make_request(
        client_host="127.0.0.1",
        headers={"X-Forwarded-For": "198.51.100.10"},
    )
    assert get_client_ip(req_ts, trusted) == "198.51.100.10"

    # Spoofed leftmost XFF behind a trusted proxy: rightmost untrusted IP wins.
    req_spoofed_xff = _make_request(
        client_host="127.0.0.1",
        headers={"X-Forwarded-For": "203.0.113.77, 198.51.100.10"},
    )
    assert get_client_ip(req_spoofed_xff, trusted) == "198.51.100.10"

    # Multi-hop trusted proxy chain skips trusted hops on the right.
    req_chain = _make_request(
        client_host="127.0.0.1",
        headers={"X-Forwarded-For": "198.51.100.25, 192.0.2.5, 127.0.0.1"},
    )
    assert get_client_ip(req_chain, trusted) == "198.51.100.25"

    # X-Real-IP fallback when X-Forwarded-For is absent.
    req_xri = _make_request(
        client_host="::1",
        headers={"X-Real-IP": "198.51.100.30"},
    )
    assert get_client_ip(req_xri, trusted) == "198.51.100.30"

    # Invalid forwarded headers fall back cleanly to peer IP.
    req_bad = _make_request(
        client_host="127.0.0.1",
        headers={"X-Forwarded-For": "not-an-ip", "X-Real-IP": "also-bad"},
    )
    assert get_client_ip(req_bad, trusted) == "127.0.0.1"


def test_login_rate_limiter_isolates_proxied_clients_and_blocks_spoofing(
    tmp_path: Path,
) -> None:
    # Unit-level check with LoginRateLimiter.client_key_for_request
    trusted = parse_allowed_networks(("127.0.0.1", "::1"))
    limiter = LoginRateLimiter(
        max_failures=2, window_seconds=60, trusted_proxies=trusted
    )

    req_a = _make_request(
        client_host="127.0.0.1", headers={"X-Forwarded-For": "198.51.100.10"}
    )
    req_b = _make_request(
        client_host="127.0.0.1", headers={"X-Forwarded-For": "198.51.100.11"}
    )
    key_a = limiter.client_key_for_request(req_a)
    key_b = limiter.client_key_for_request(req_b)
    assert key_a == "198.51.100.10"
    assert key_b == "198.51.100.11"

    limiter.record_failure(key_a)
    limiter.record_failure(key_a)
    assert limiter.is_limited(key_a) is True
    assert limiter.is_limited(key_b) is False

    # End-to-end check on /api/auth/login with Starlette TestClient (client=(127.0.0.1, ...)).
    settings = Settings(
        db_path=tmp_path / "watchdog.db",
        syslog_host="127.0.0.1",
        syslog_port=0,
        enable_syslog=False,
        retention_days=14,
        repo_root=tmp_path,
        frontend_dist=tmp_path / "dist",
        api_base_url="http://127.0.0.1:8080",
        webhook_url="",
        admin_token="super-secret-admin-token",
        trusted_proxies=("127.0.0.1", "::1"),
        enable_wan_probe=False,
        enable_simulator=False,
    )
    app = create_app(settings)
    with TestClient(app, client=("127.0.0.1", 50000)) as client:
        # Exhaust 10 failed attempts for proxied client A (198.51.100.10)
        for _ in range(10):
            resp = client.post(
                "/api/auth/login",
                json={"token": "wrong-token"},
                headers={"X-Forwarded-For": "198.51.100.10"},
            )
            assert resp.status_code == 401

        # 11th attempt for client A is rate-limited (429)
        resp_limited = client.post(
            "/api/auth/login",
            json={"token": "super-secret-admin-token"},
            headers={"X-Forwarded-For": "198.51.100.10"},
        )
        assert resp_limited.status_code == 429

        # Client B behind the same 127.0.0.1 proxy is NOT blocked and gets Secure cookie over HTTPS proxy
        resp_b = client.post(
            "/api/auth/login",
            json={"token": "super-secret-admin-token"},
            headers={
                "X-Forwarded-For": "198.51.100.11",
                "X-Forwarded-Proto": "https",
            },
        )
        assert resp_b.status_code == 200
        assert "secure" in resp_b.headers.get("set-cookie", "").lower()

    # Untrusted peer cannot spoof X-Forwarded-Proto or X-Forwarded-For to bypass rate limit
    with TestClient(app, client=("203.0.113.50", 50000)) as untrusted_client:
        for idx in range(10):
            resp = untrusted_client.post(
                "/api/auth/login",
                json={"token": "wrong-token"},
                headers={"X-Forwarded-For": f"198.51.100.{100 + idx}"},
            )
            assert resp.status_code == 401

        # Still rate-limited despite rotating X-Forwarded-For!
        resp_blocked = untrusted_client.post(
            "/api/auth/login",
            json={"token": "super-secret-admin-token"},
            headers={"X-Forwarded-For": "198.51.100.250"},
        )
        assert resp_blocked.status_code == 429

    # Untrusted peer sending X-Forwarded-Proto: https does NOT get Secure cookie over HTTP
    with TestClient(app, client=("203.0.113.51", 50000)) as untrusted_ok:
        resp_ok = untrusted_ok.post(
            "/api/auth/login",
            json={"token": "super-secret-admin-token"},
            headers={"X-Forwarded-Proto": "https"},
        )
        assert resp_ok.status_code == 200
        assert "secure" not in resp_ok.headers.get("set-cookie", "").lower()


# ---------------------------------------------------------------------------
# 3. Strict fail-closed WATCHDOG_REQUIRE_INGEST_ALLOWLIST
# ---------------------------------------------------------------------------


def test_require_ingest_allowlist_fail_closed(tmp_path: Path) -> None:
    # Helper behavior
    assert is_ip_allowed("192.168.1.50", (), require_allowlist=False) is True
    assert is_ip_allowed("192.168.1.50", (), require_allowlist=True) is False
    nets = parse_allowed_networks(("192.168.1.1",))
    assert is_ip_allowed("192.168.1.1", nets, require_allowlist=True) is True
    assert is_ip_allowed("192.168.1.50", nets, require_allowlist=True) is False

    # HTTP ingest sub-app fails closed with 403 when allowlist is required but empty
    db = WatchdogDB(tmp_path / "watchdog.db")
    try:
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
            ingest_token="router-secret",
            allowed_ingest_ips=(),
            require_ingest_allowlist=True,
            enable_wan_probe=False,
            enable_simulator=False,
        )
        ingest_app = create_ingest_app(db, cfg, allowed_networks=())
        with TestClient(ingest_app, client=("192.168.1.1", 40000)) as client:
            resp = client.post(
                "/api/ingest/syslog",
                json={"lines": []},
                headers={"Authorization": "Bearer router-secret"},
            )
            assert resp.status_code == 403

        # UDP syslog listener also fails closed when allowlist is required but empty
        proto = SyslogUDPProtocol(
            db, allowed_networks=(), require_allowlist=True
        )
        line = b"<30>Dec 21 19:15:02 OpenWrt dnsmasq[1234]: query[A] blocked.example.com from 192.168.1.20"
        proto.datagram_received(line, ("192.168.1.1", 5514))
        assert len(db.list_dns_logs()) == 0
    finally:
        db.close()


# ---------------------------------------------------------------------------
# 4. UDP syslog per-IP rate limiting
# ---------------------------------------------------------------------------


def test_syslog_rate_limiter_token_bucket_behavior() -> None:
    limiter = SyslogRateLimiter(max_per_sec=3, max_clients=4)
    assert limiter.enabled is True

    # Allows initial burst of 3 at t=100.0, drops 4th
    assert limiter.allow("192.168.1.99", now=100.0) is True
    assert limiter.allow("192.168.1.99", now=100.0) is True
    assert limiter.allow("192.168.1.99", now=100.0) is True
    assert limiter.allow("192.168.1.99", now=100.0) is False
    # IPv4-mapped IPv6 shares the same bucket
    assert limiter.allow("::ffff:192.168.1.99", now=100.0) is False

    # Different IP has its own independent bucket
    assert limiter.allow("192.168.1.1", now=100.0) is True

    # After 0.5s at 3/sec -> 1.5 tokens refilled -> 1 allowed, next denied
    assert limiter.allow("192.168.1.99", now=100.5) is True
    assert limiter.allow("192.168.1.99", now=100.5) is False

    # Disabled when max_per_sec == 0
    unlimited = SyslogRateLimiter(max_per_sec=0)
    assert unlimited.enabled is False
    for _ in range(50):
        assert unlimited.allow("192.168.1.99", now=100.0) is True


def test_syslog_udp_protocol_per_ip_rate_limit_isolates_router(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    db = WatchdogDB(tmp_path / "watchdog.db")
    stats = CollectorStats()
    try:
        proto = SyslogUDPProtocol(
            db,
            allowed_networks=(),
            stats=stats,
            max_per_sec=4,
        )
        noisy_line = b"<30>Dec 21 19:15:02 OpenWrt dnsmasq[1234]: query[A] flood.example.com from 192.168.1.99"
        router_line = b"<30>Dec 21 19:15:02 OpenWrt dnsmasq[1234]: query[A] router.example.com from 192.168.1.20"

        with caplog.at_level(logging.WARNING, logger="app.ingest"):
            for _ in range(12):
                proto.datagram_received(noisy_line, ("192.168.1.99", 5514))

        assert proto._rate_limited_count == 8
        assert stats.snapshot()["syslog_dropped_datagrams"] == 8
        # Warning is throttled (emitted once for the 1st drop, not 8 times)
        rate_warnings = [
            rec for rec in caplog.records if "rate limit exceeded" in rec.getMessage()
        ]
        assert len(rate_warnings) == 1

        # Router's own bucket is unaffected by the noisy host
        for _ in range(4):
            proto.datagram_received(router_line, ("192.168.1.1", 5514))

        logs = db.list_dns_logs(limit=50)
        flood_logs = [row for row in logs if row["domain"] == "flood.example.com"]
        router_logs = [row for row in logs if row["domain"] == "router.example.com"]
        assert len(flood_logs) == 4
        assert len(router_logs) == 4
    finally:
        db.close()


# ---------------------------------------------------------------------------
# 5. openwrt-shipper.sh curl -K - stdin auth & wget fallback
# ---------------------------------------------------------------------------


def _make_shipper_harness(tmp_path: Path, body: str, name: str = "harness.sh") -> Path:
    script_text = SHIPPER_SCRIPT.read_text(encoding="utf-8")
    func_only = script_text.split('case "${1:-}" in', 1)[0]
    harness = tmp_path / name
    harness.write_text(func_only + "\n" + body + "\n", encoding="utf-8")
    harness.chmod(harness.stat().st_mode | stat.S_IXUSR)
    return harness


def _build_minimal_bin(tmp_path: Path, name: str, tools: tuple[str, ...]) -> Path:
    bin_dir = tmp_path / name
    bin_dir.mkdir(exist_ok=True)
    for tool in tools:
        resolved = shutil.which(tool)
        if resolved:
            link = bin_dir / tool
            if not link.exists():
                link.symlink_to(resolved)
    return bin_dir


def test_shipper_http_post_file_prefers_curl_stdin_auth(tmp_path: Path) -> None:
    bin_dir = _build_minimal_bin(tmp_path, "curl_bin", ("sh", "sed", "tr", "rm", "cat"))
    argv_log = tmp_path / "curl_argv.log"
    stdin_log = tmp_path / "curl_stdin.log"
    payload_file = tmp_path / "payload.json"
    payload_file.write_text('{"ok":true}\n', encoding="utf-8")

    fake_curl = bin_dir / "curl"
    fake_curl.write_text(
        f"""#!/bin/sh
printf '%s\\n' "$@" > '{argv_log}'
cat > '{stdin_log}'
printf '{{"status":"ok"}}\\n'
""",
        encoding="utf-8",
    )
    fake_curl.chmod(fake_curl.stat().st_mode | stat.S_IXUSR)

    token = 'tok-secret-999"quoted\\slash'
    harness = _make_shipper_harness(
        tmp_path,
        f"http_post_file 'http://192.0.2.1:8081/api/ingest/telemetry' '{payload_file}'",
    )
    env = {
        "PATH": str(bin_dir),
        "WATCHDOG_INGEST_TOKEN": token,
    }
    res = subprocess.run(
        ["/bin/sh", str(harness)],
        env=env,
        capture_output=True,
        text=True,
        timeout=10,
    )
    assert res.returncode == 0, res.stderr

    argv_lines = argv_log.read_text(encoding="utf-8").splitlines()
    stdin_text = stdin_log.read_text(encoding="utf-8")

    # Token must NEVER appear in curl's CLI argv (/proc/<pid>/cmdline)
    assert all("tok-secret-999" not in arg for arg in argv_lines)
    assert "-K" in argv_lines
    assert "-" in argv_lines
    assert f"@{payload_file}" in argv_lines

    # Token IS passed via curl -K - stdin with quotes/backslashes escaped
    assert (
        stdin_text.strip()
        == 'header = "Authorization: Bearer tok-secret-999\\"quoted\\\\slash"'
    )


def test_shipper_http_post_file_falls_back_to_wget_when_curl_absent(
    tmp_path: Path,
) -> None:
    bin_dir = _build_minimal_bin(tmp_path, "wget_bin", ("sh", "grep", "rm", "cat"))
    assert shutil.which("curl", path=str(bin_dir)) is None

    wget_log = tmp_path / "wget_argv.log"
    payload_file = tmp_path / "payload.json"
    payload_file.write_text('{"ok":true}\n', encoding="utf-8")

    fake_wget = bin_dir / "wget"
    fake_wget.write_text(
        f"""#!/bin/sh
case "$*" in
  *--help*)
    echo "--tries"
    exit 0
    ;;
esac
printf '%s\\n' "$@" > '{wget_log}'
printf '{{"status":"ok"}}\\n'
""",
        encoding="utf-8",
    )
    fake_wget.chmod(fake_wget.stat().st_mode | stat.S_IXUSR)

    harness = _make_shipper_harness(
        tmp_path,
        f"http_post_file 'http://192.0.2.1:8081/api/ingest/leases' '{payload_file}'",
    )
    env = {
        "PATH": str(bin_dir),
        "WATCHDOG_INGEST_TOKEN": "fallback-wget-token",
    }
    res = subprocess.run(
        ["/bin/sh", str(harness)],
        env=env,
        capture_output=True,
        text=True,
        timeout=10,
    )
    assert res.returncode == 0, res.stderr

    argv_lines = wget_log.read_text(encoding="utf-8").splitlines()
    assert "--tries=1" in argv_lines
    assert "--header=Authorization: Bearer fallback-wget-token" in argv_lines
    assert f"--post-file={payload_file}" in argv_lines


def test_shipper_http_post_file_errors_when_no_http_client(tmp_path: Path) -> None:
    bin_dir = _build_minimal_bin(tmp_path, "empty_bin", ("sh", "rm"))
    payload_file = tmp_path / "payload.json"
    payload_file.write_text("{}\n", encoding="utf-8")

    harness = _make_shipper_harness(
        tmp_path,
        f"http_post_file 'http://192.0.2.1:8081/api/ingest/leases' '{payload_file}'",
    )
    env = {
        "PATH": str(bin_dir),
        "WATCHDOG_INGEST_TOKEN": "some-token",
    }
    res = subprocess.run(
        ["/bin/sh", str(harness)],
        env=env,
        capture_output=True,
        text=True,
        timeout=10,
    )
    assert res.returncode != 0
    assert "curl or wget is required" in res.stderr


def test_shell_scripts_syntax() -> None:
    sh_res = subprocess.run(
        ["sh", "-n", str(SHIPPER_SCRIPT)],
        capture_output=True,
        text=True,
        timeout=10,
    )
    assert sh_res.returncode == 0, sh_res.stderr

    for bash_script in (
        REPO_ROOT / "scripts" / "run-podman.sh",
        REPO_ROOT / "scripts" / "setup-tailscale-serve.sh",
        REPO_ROOT / "scripts" / "omarchy-explain-handler.sh",
    ):
        bash_res = subprocess.run(
            ["bash", "-n", str(bash_script)],
            capture_output=True,
            text=True,
            timeout=10,
        )
        assert bash_res.returncode == 0, bash_res.stderr
