"""Encrypted router DNS: DoH listener map, upstream names, state, and probe targets."""

from __future__ import annotations

import json
import logging
import os
import re
import sqlite3
import stat
import subprocess
from datetime import timedelta
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from app.config import DEFAULT_WAN_PROBE_TARGETS, Settings
from app.db import WatchdogDB, utc_now
from app.doh import DOH_PROVIDERS, normalize_doh_listeners
from app.explain import build_log_prompt
from app.ingest import ingest_router_telemetry
from app.main import _parse_probe_targets, create_app
from app.wan_probe import DEFAULT_WAN_PROBE_TARGETS as PROBE_TUPLES

REPO_ROOT = Path(__file__).resolve().parents[2]
SHIPPER = REPO_ROOT / "scripts" / "openwrt-shipper.sh"
PROFILE_ID = "abc123profile"

LISTENERS = [
    {"address": "127.0.0.1", "port": "5053", "provider": "cloudflare-dns.com"},
    {"address": "127.0.0.1", "port": "5054", "provider": "quad9.net"},
]
CF, Q9 = "127.0.0.1#5053", "127.0.0.1#5054"


def _settings(tmp_path: Path, **over: Any) -> Settings:
    return Settings(
        **{
            "db_path": tmp_path / "watchdog.db",
            "syslog_host": "127.0.0.1",
            "syslog_port": 0,
            "enable_syslog": False,
            "retention_days": 14,
            "repo_root": REPO_ROOT,
            "frontend_dist": tmp_path / "nonexistent-dist",
            "api_base_url": "http://localhost:8080",
            "webhook_url": "",
            "enable_wan_probe": False,
            **over,
        }
    )


@pytest.fixture
def client(tmp_path: Path):
    with TestClient(create_app(_settings(tmp_path))) as c:
        yield c


@pytest.fixture
def db(tmp_path: Path):
    database = WatchdogDB(tmp_path / "watchdog.db")
    yield database
    database.close()


def _forward(
    db: WatchdogDB, upstream: str, *, minutes_ago: float = 1, count: int = 1
) -> None:
    ts = (utc_now() - timedelta(minutes=minutes_ago)).isoformat()
    for i in range(count):
        db.insert_dns_query(
            timestamp=ts,
            query_id=f"{upstream}-{minutes_ago}-{i}",
            client_ip="192.168.1.20",
            client_mac=None,
            query_type="",
            domain="example.com",
            action="forwarded",
            upstream_or_reply=upstream,
            raw_line=f"forwarded example.com to {upstream}",
        )


# ---------------------------------------------------------------------------
# Backend validation
# ---------------------------------------------------------------------------


def test_listener_map_is_normalized() -> None:
    assert normalize_doh_listeners(LISTENERS) == [
        {"address": "127.0.0.1", "port": 5053, "provider": "cloudflare-dns.com"},
        {"address": "127.0.0.1", "port": 5054, "provider": "quad9.net"},
    ]


@pytest.mark.parametrize(
    ("provider", "expected"),
    [
        (f"{PROFILE_ID}.dns.nextdns.io", "nextdns.io"),
        (f"{PROFILE_ID}.d.adguard-dns.com", "adguard-dns.com"),
        ("DNS.Quad9.NET.", "quad9.net"),
        ("notquad9.net", "custom"),
        ("quad9.net.example.com", "custom"),
        (f"https://dns.nextdns.io/{PROFILE_ID}", "custom"),
        (f"{PROFILE_ID}.example.net", "custom"),
        (None, "custom"),
        (["quad9.net"], "custom"),
    ],
)
def test_backend_never_keeps_an_unknown_provider(provider: Any, expected: str) -> None:
    result = normalize_doh_listeners(
        [{"address": "127.0.0.1", "port": 5053, "provider": provider}]
    )
    assert result is not None
    assert result[0]["provider"] == expected
    assert PROFILE_ID not in json.dumps(result)


@pytest.mark.parametrize(
    ("address", "port", "expected"),
    [
        ("0.0.0.0", 5053, ("127.0.0.1", 5053)),
        ("::ffff:0.0.0.0", 5053, ("127.0.0.1", 5053)),
        ("::", 5053, ("::1", 5053)),
        ("192.168.1.1", "5053", ("192.168.1.1", 5053)),
        ("1.1.1.1", 53, None),
        ("localhost", 5053, None),
        ("", 5053, None),
        (None, 5053, None),
        ("127.0.0.1", 0, None),
        ("127.0.0.1", 65536, None),
        ("127.0.0.1", "", None),
        ("127.0.0.1", True, None),
        ("127.0.0.1", "9" * 5000, None),
        ("127.0.0.1", "\u0665\u0660\u0665\u0663", None),
    ],
)
def test_address_and_port_validation(
    address: Any, port: Any, expected: tuple[str, int] | None
) -> None:
    result = normalize_doh_listeners(
        [{"address": address, "port": port, "provider": "quad9.net"}]
    )
    assert result is not None
    assert [(r["address"], r["port"]) for r in result] == (
        [expected] if expected else []
    )


def test_listener_count_and_duplicates_are_bounded() -> None:
    many = [
        {"address": "127.0.0.1", "port": p, "provider": "quad9.net"}
        for p in range(5000, 5100)
    ]
    assert len(normalize_doh_listeners(many) or []) == 16
    assert len(normalize_doh_listeners([LISTENERS[0], LISTENERS[0]]) or []) == 1


@pytest.mark.parametrize("raw", [None, "x", 7, {}, {"address": "127.0.0.1"}])
def test_malformed_or_absent_report_keeps_telemetry(
    client: TestClient, raw: Any
) -> None:
    res = client.post(
        "/api/ingest/telemetry", json={"router_name": "main", "doh_listeners": raw}
    )
    assert res.status_code == 200, res.text
    status = client.get("/api/router/status").json()
    assert status["latest"]["router_name"] == "main"
    assert status["latest"]["doh_listeners"] is None
    assert status["dns_encryption"] is None


def test_api_exposes_map_and_older_shipper_hides_it(client: TestClient) -> None:
    client.post("/api/ingest/telemetry", json={"doh_listeners": LISTENERS})
    status = client.get("/api/router/status").json()
    assert status["latest"]["doh_listeners"][0] == {
        "address": "127.0.0.1",
        "port": 5053,
        "provider": "cloudflare-dns.com",
        "name": "Cloudflare",
    }
    assert "doh_listeners_json" not in status["latest"]
    assert status["dns_encryption"]["state"] == "no_data"

    client.post("/api/ingest/telemetry", json={"router_name": "main"})
    status = client.get("/api/router/status").json()
    assert status["latest"]["doh_listeners"] is None
    assert status["dns_encryption"] is None


def test_existing_database_is_migrated(tmp_path: Path) -> None:
    path = tmp_path / "existing.db"
    db = WatchdogDB(path)
    ingest_router_telemetry(db, {"router_name": "before-upgrade"})
    _forward(db, CF)
    db.close()
    with sqlite3.connect(path) as conn:
        conn.execute("DROP INDEX idx_router_snapshots_doh")
        conn.execute("ALTER TABLE router_snapshots DROP COLUMN doh_listeners_json")
    conn.close()

    db = WatchdogDB(path)
    try:
        latest = db.get_router_status()["latest"]
        assert latest["router_name"] == "before-upgrade"
        assert latest["doh_listeners"] is None
        assert db.list_dns_logs()[0]["upstream_provider"] is None
        ingest_router_telemetry(db, {"doh_listeners": LISTENERS})
        assert db.list_dns_logs()[0]["upstream_provider"] == "Cloudflare"
    finally:
        db.close()


# ---------------------------------------------------------------------------
# Upstream names
# ---------------------------------------------------------------------------


def test_analytics_names_mixed_upstreams_and_keeps_raw_values(db: WatchdogDB) -> None:
    ingest_router_telemetry(db, {"doh_listeners": LISTENERS})
    # A newer snapshot without the map must not lose the names.
    ingest_router_telemetry(db, {"router_name": "main"})
    for upstream, count in ((CF, 4), (Q9, 3), ("1.1.1.1", 2), ("127.0.0.1#5999", 1)):
        _forward(db, upstream, count=count)

    rows = [
        (u["upstream"], u["upstream_provider"], u["upstream_transport"], u["count"])
        for u in db.get_analytics("24h")["upstreams"]
    ]
    assert rows == [
        (CF, "Cloudflare", "doh", 4),
        (Q9, "Quad9", "doh", 3),
        ("1.1.1.1", None, "plain", 2),
        ("127.0.0.1#5999", None, None, 1),
    ]


def test_log_views_name_forwarded_rows_only(db: WatchdogDB) -> None:
    ingest_router_telemetry(db, {"doh_listeners": LISTENERS})
    common = {
        "timestamp": utc_now().isoformat(),
        "query_id": "7",
        "client_ip": "192.168.1.20",
        "client_mac": None,
        "query_type": "",
        "domain": "example.com",
    }
    db.insert_dns_query(
        **common, action="forwarded", upstream_or_reply=CF, raw_line=f"to {CF}"
    )
    db.insert_dns_query(**common, action="reply", upstream_or_reply="1.1.1.1")

    reply, forwarded = db.list_dns_logs_paged()["items"]
    assert (forwarded["upstream_or_reply"], forwarded["upstream_provider"]) == (
        CF,
        "Cloudflare",
    )
    # A resolved address is not an upstream.
    assert (reply["upstream_provider"], reply["upstream_transport"]) == (None, None)

    grouped = db.list_dns_logs_paged(grouped=True)["items"][0]
    assert (grouped["upstream"], grouped["reply"]) == (CF, "1.1.1.1")
    assert (grouped["upstream_provider"], grouped["upstream_transport"]) == (
        "Cloudflare",
        "doh",
    )
    # Searching by the raw address still works.
    assert db.list_dns_logs_paged(search=CF)["total"] == 1

    prompt = build_log_prompt(db, _settings(Path("/nonexistent")), forwarded["id"])
    assert prompt is not None
    assert f"`{CF}` (Cloudflare, encrypted DNS over HTTPS)" in prompt["markdown"]
    prompt = build_log_prompt(db, _settings(Path("/nonexistent")), reply["id"])
    assert prompt is not None and "**Upstream:**" not in prompt["markdown"]


def test_port_53_and_ipv6_listeners_match_dnsmasq_format(db: WatchdogDB) -> None:
    ingest_router_telemetry(
        db,
        {
            "doh_listeners": [
                {"address": "127.0.0.53", "port": 53, "provider": "quad9.net"},
                {"address": "::1", "port": 5053, "provider": "custom"},
            ]
        },
    )
    _forward(db, "127.0.0.53", count=2)
    _forward(db, "::1#5053")
    assert [
        u["upstream_provider"] for u in db.get_analytics("1h")["upstreams"]
    ] == ["Quad9", "Other provider"]


# ---------------------------------------------------------------------------
# Encryption state
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("upstreams", "state"),
    [
        ([], "no_data"),
        ([CF, Q9], "encrypted"),
        ([CF, "9.9.9.9"], "mixed"),
        ([CF, "127.0.0.1#5999"], "mixed"),
        (["1.1.1.1"], "unencrypted"),
        (["1.1.1.1", "192.168.1.2"], "unencrypted"),
        (["127.0.0.1#5999"], "unknown"),
    ],
)
def test_encryption_state_follows_traffic(
    db: WatchdogDB, upstreams: list[str], state: str
) -> None:
    ingest_router_telemetry(db, {"doh_listeners": LISTENERS})
    for upstream in upstreams:
        _forward(db, upstream)
    assert db.get_router_status()["dns_encryption"]["state"] == state


def test_old_plain_rows_do_not_cause_a_warning(db: WatchdogDB) -> None:
    ingest_router_telemetry(db, {"doh_listeners": LISTENERS})
    _forward(db, "1.1.1.1", minutes_ago=60, count=20)
    _forward(db, CF, count=2)
    enc = db.get_router_status()["dns_encryption"]
    assert (enc["state"], enc["plain"], enc["providers"]) == (
        "encrypted",
        0,
        ["Cloudflare"],
    )
    assert len(db.get_analytics("24h")["upstreams"]) == 2


def test_lookups_use_indexes(db: WatchdogDB) -> None:
    traced: list[str] = []
    with db._read_connection() as conn:
        conn.set_trace_callback(traced.append)
        try:
            db._doh_upstream_names(conn)
            db.get_dns_encryption([])
        finally:
            conn.set_trace_callback(None)
        plans = [
            " ".join(r["detail"] for r in conn.execute(f"EXPLAIN QUERY PLAN {sql}"))
            for sql in traced
            if "SELECT" in sql
        ]
    assert len(plans) == 2
    assert "idx_router_snapshots_doh" in plans[0]
    assert "idx_dns_queries_ts (timestamp>?)" in plans[1]


# ---------------------------------------------------------------------------
# Shipper with stubbed UCI
# ---------------------------------------------------------------------------


class Router:
    def __init__(self, tmp_path: Path) -> None:
        self.tmp = tmp_path
        self.bin = tmp_path / "bin"
        self.bin.mkdir()
        self.init = tmp_path / "init-https-dns-proxy"
        self.init.write_text("#!/bin/sh\n")
        self.init.chmod(0o755)

    def configure(
        self, *instances: dict[str, str], config: dict[str, str] | None = None
    ) -> None:
        values = {f"https-dns-proxy.config.{k}": v for k, v in (config or {}).items()}
        for i, options in enumerate(instances):
            section = f"https-dns-proxy.@https-dns-proxy[{i}]"
            values[section] = "https-dns-proxy"
            values.update({f"{section}.{k}": v for k, v in options.items()})
        lines = [f"  '{key}') printf '%s\\n' '{val}' ;;" for key, val in values.items()]
        uci = self.bin / "uci"
        uci.write_text(
            '#!/bin/sh\n[ "$1 $2" = "-q get" ] || exit 9\ncase "$3" in\n'
            + "\n".join(lines)
            + "\n  *) exit 1 ;;\nesac\n"
        )
        uci.chmod(uci.stat().st_mode | stat.S_IXUSR)

    def payload(self) -> tuple[dict[str, Any], str]:
        script = SHIPPER.read_text(encoding="utf-8").split('case "${1:-}" in', 1)[0]
        assert script.count("/etc/init.d/https-dns-proxy") == 1
        script = script.replace("/etc/init.d/https-dns-proxy", str(self.init))
        harness = self.tmp / "harness.sh"
        harness.write_text(script + "\nbuild_telemetry_payload\n")
        out = subprocess.run(
            ["sh", str(harness)],
            capture_output=True,
            text=True,
            timeout=30,
            env={**os.environ, "PATH": f"{self.bin}:{os.environ['PATH']}"},
        )
        assert out.returncode == 0, out.stderr
        return json.loads(out.stdout), out.stdout


@pytest.fixture
def router(tmp_path: Path) -> Router:
    return Router(tmp_path)


def test_shipper_reports_live_style_config(router: Router, db: WatchdogDB) -> None:
    router.configure(
        {
            "resolver_url": "https://cloudflare-dns.com/dns-query",
            "listen_port": "5053",
            "bootstrap_dns": "192.0.2.53,192.0.2.54",
        },
        {"resolver_url": "https://dns.quad9.net/dns-query", "listen_port": "5054"},
        config={"listen_addr": "127.0.0.1", "force_dns": "1"},
    )
    parsed, raw = router.payload()
    assert parsed["doh_listeners"] == LISTENERS
    assert "192.0.2.5" not in raw and "dns-query" not in raw

    ingest_router_telemetry(db, parsed)
    names = [x["name"] for x in db.get_router_status()["latest"]["doh_listeners"]]
    assert names == ["Cloudflare", "Quad9"]


@pytest.mark.parametrize(
    ("url", "provider"),
    [
        (f"https://dns.nextdns.io/{PROFILE_ID}", "nextdns.io"),
        (f"https://{PROFILE_ID}.dns.nextdns.io/dns-query", "nextdns.io"),
        (f"https://{PROFILE_ID}.d.adguard-dns.com/dns-query", "adguard-dns.com"),
        (f"https://d.adguard-dns.com/dns-query/{PROFILE_ID}", "adguard-dns.com"),
        (f"https://dns.quad9.net?x={PROFILE_ID}", "quad9.net"),
        (f"https://dns.quad9.net#{PROFILE_ID}", "quad9.net"),
        (f"https://{PROFILE_ID}:{PROFILE_ID}@dns.quad9.net:443/q", "quad9.net"),
        (f"HTTPS://{PROFILE_ID}.DNS.NextDNS.io/q", "nextdns.io"),
        (f"https://{PROFILE_ID}.example.net/dns-query", "custom"),
        (f"https://example.net/{PROFILE_ID}@dns.quad9.net", "custom"),
        (f"https://example.net/{PROFILE_ID}.quad9.net", "custom"),
        ("https://1.1.1.1/dns-query", "cloudflare-dns.com"),
        ("https://192.0.2.10/dns-query", "custom"),
    ],
)
def test_shipper_never_sends_a_profile_id(
    router: Router, url: str, provider: str
) -> None:
    router.configure({"resolver_url": url, "listen_port": "5053"})
    parsed, raw = router.payload()
    assert parsed["doh_listeners"] == [
        {"address": "127.0.0.1", "port": "5053", "provider": provider}
    ]
    assert PROFILE_ID.lower() not in raw.lower()
    assert "https:" not in raw.lower()


def test_shipper_applies_package_defaults(router: Router) -> None:
    quad9 = "https://dns.quad9.net/dns-query"
    router.configure(
        {"resolver_url": quad9},
        {"resolver_url": quad9, "listen_port": "6000", "listen_addr": "::1"},
        {"resolver_url": quad9},
        config={"listen_addr": "192.168.1.1"},
    )
    listeners = router.payload()[0]["doh_listeners"]
    assert [(x["address"], x["port"]) for x in listeners] == [
        ("192.168.1.1", "5053"),
        ("::1", "6000"),
        ("192.168.1.1", "5055"),
    ]


def test_shipper_skips_unusable_instances(router: Router) -> None:
    quad9 = "https://dns.quad9.net/dns-query"
    router.configure(
        {"listen_port": "5053"},
        {"resolver_url": "http://dns.quad9.net/", "listen_port": "5054"},
        {"resolver_url": quad9, "listen_port": '5055"'},
        {"resolver_url": quad9, "listen_addr": "local host"},
        {"resolver_url": quad9, "listen_port": "5057"},
    )
    listeners = router.payload()[0]["doh_listeners"]
    assert [x["port"] for x in listeners] == ["5057"]


def test_shipper_field_is_absent_or_empty(router: Router) -> None:
    router.configure()
    assert router.payload()[0]["doh_listeners"] == []
    router.init.unlink()
    assert "doh_listeners" not in router.payload()[0]


def test_provider_lists_match() -> None:
    match = re.search(r'^DOH_PROVIDERS="([^"]+)"', SHIPPER.read_text(), re.M)
    assert match is not None
    assert sorted(match.group(1).split()) == sorted(DOH_PROVIDERS)


# ---------------------------------------------------------------------------
# WAN probe targets
# ---------------------------------------------------------------------------


def test_probe_defaults_agree_everywhere(monkeypatch: pytest.MonkeyPatch) -> None:
    expected = ("104.16.132.229:443", "151.101.1.69:443")
    assert DEFAULT_WAN_PROBE_TARGETS == expected
    assert PROBE_TUPLES == (("104.16.132.229", 443), ("151.101.1.69", 443))
    assert _parse_probe_targets(()) == PROBE_TUPLES
    for value in (None, "", " , "):
        if value is None:
            monkeypatch.delenv("WATCHDOG_WAN_PROBE_TARGETS", raising=False)
        else:
            monkeypatch.setenv("WATCHDOG_WAN_PROBE_TARGETS", value)
        assert Settings.from_env().wan_probe_targets == expected
    run_script = (REPO_ROOT / "scripts" / "run-podman.sh").read_text()
    assert f"WATCHDOG_WAN_PROBE_TARGETS:-{','.join(expected)}}}" in run_script


def test_probe_env_override(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("WATCHDOG_WAN_PROBE_TARGETS", "192.0.2.1:53, 192.0.2.2")
    targets = Settings.from_env().wan_probe_targets
    assert _parse_probe_targets(targets) == (("192.0.2.1", 53), ("192.0.2.2", 443))


@pytest.mark.parametrize(
    ("targets", "warned"),
    [
        (("192.0.2.1:53", "192.0.2.2:853", "192.0.2.3:443"), True),
        (DEFAULT_WAN_PROBE_TARGETS, False),
    ],
)
def test_startup_warning_keeps_configured_targets(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
    targets: tuple[str, ...],
    warned: bool,
) -> None:
    monkeypatch.setattr("app.wan_probe.probe_wan_once", lambda *_a, **_k: [])
    settings = _settings(tmp_path, enable_wan_probe=True, wan_probe_targets=targets)
    with caplog.at_level(logging.INFO, logger="app.main"):
        with TestClient(create_app(settings)):
            pass
    warnings = [
        r.getMessage() for r in caplog.records if "port 53 or 853" in r.getMessage()
    ]
    assert bool(warnings) is warned
    if warned:
        assert "192.0.2.1:53, 192.0.2.2:853 use" in warnings[0]
        assert "192.0.2.3" not in warnings[0]
    started = [r.getMessage() for r in caplog.records if "Started WAN" in r.getMessage()]
    assert ", ".join(targets) in started[0]
