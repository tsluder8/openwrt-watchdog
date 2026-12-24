from __future__ import annotations

import json
import time
import urllib.error
import urllib.request
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app.config import Settings
from app.db import WatchdogDB
from app.enrichment import (
    OPENWRT_RELEASES_INDEX_URL,
    OPENWRT_VERSIONS_JSON_URL,
    OpenWrtReleaseCatalog,
    OpenWrtReleaseChecker,
    classify_openwrt_release,
    parse_openwrt_releases_html,
    parse_openwrt_series,
    parse_openwrt_versions_json,
)
from app.main import create_app
from app.rules import evaluate_openwrt_update

SAMPLE_VERSIONS_JSON = json.dumps(
    {
        "stable_version": "24.10.2",
        "oldstable_version": "23.05.5",
        "upcoming_version": "25.12.0-rc1",
        "versions_list": [
            "24.10.2",
            "24.10.1",
            "24.10.0",
            "24.10.0-rc7",
            "23.05.5",
            "23.05.4",
            "22.03.7",
            "21.02.7",
            "19.07.10",
            "19.07.9",
        ],
    }
)

SAMPLE_VERSIONS_JSON_SINGLE_SUPPORTED = json.dumps(
    {
        "stable_version": "24.10.3",
        "oldstable_version": "",
        "upcoming_version": "",
        "versions_list": [
            "24.10.3",
            "24.10.2",
            "24.10.1",
            "23.05.5",
            "22.03.7",
        ],
    }
)

SAMPLE_RELEASES_HTML = """
<html><body><table>
  <tr><td class="n"><a href="19.07.9/">19.07.9</a>/</td></tr>
  <tr><td class="n"><a href="19.07.10/">19.07.10</a>/</td></tr>
  <tr><td class="n"><a href="22.03.7/">22.03.7</a>/</td></tr>
  <tr><td class="n"><a href="23.05.5/">23.05.5</a>/</td></tr>
  <tr><td class="n"><a href="24.10.0-rc2/">24.10.0-rc2</a>/</td></tr>
  <tr><td class="n"><a href="24.10.1/">24.10.1</a>/</td></tr>
  <tr><td class="n"><a href="24.10.2/">24.10.2</a>/</td></tr>
  <tr><td class="n"><a href="25.12.0-rc1/">25.12.0-rc1</a>/</td></tr>
  <tr><td class="n"><a href="faillogs-24.10/">faillogs-24.10</a>/</td></tr>
  <tr><td class="n"><a href="packages-24.10/">packages-24.10</a>/</td></tr>
</table></body></html>
"""


def _make_app(
    tmp_path: Path,
    *,
    enable_release_check: bool = False,
    release_check_cache_ttl_seconds: int = 24 * 3600,
):
    settings = Settings(
        db_path=tmp_path / "watchdog.db",
        syslog_host="127.0.0.1",
        syslog_port=0,
        enable_syslog=False,
        retention_days=14,
        repo_root=Path(__file__).resolve().parents[2],
        frontend_dist=tmp_path / "no-dist",
        api_base_url="http://localhost:8080",
        webhook_url="",
        prune_interval_seconds=0,
        enable_wan_probe=False,
        enable_release_check=enable_release_check,
        release_check_cache_ttl_seconds=release_check_cache_ttl_seconds,
    )
    return create_app(settings)


def test_parse_openwrt_series_valid_and_ignored() -> None:
    valid_cases = [
        ("24.10.1", "24.10"),
        ("23.05.5", "23.05"),
        ("OpenWrt 24.10.0 r28427-6df0e3d02a", "24.10"),
        ("OpenWrt 24.10.1 r28597-0425664679", "24.10"),
        ("OpenWrt 23.05.5 r24106-10cc5fcd00", "23.05"),
        ("OpenWrt 19.07.10 r11427-9ce6aa9d8d", "19.07"),
        ("OpenWrt 24.10", "24.10"),
        ("OpenWrt 24.10.1-r28597-0425664679", "24.10"),
    ]
    for raw, expected in valid_cases:
        assert parse_openwrt_series(raw) == expected, f"Failed for {raw!r}"

    ignored_cases: list[str | None] = [
        None,
        "",
        "   ",
        "OpenWrt",
        "SNAPSHOT",
        "OpenWrt SNAPSHOT r29000-abcdef1234",
        "OpenWrt 24.10-SNAPSHOT r28123-abcdef1234",
        "24.10.0-rc2",
        "OpenWrt 24.10.0-rc2 r28211-d55754ce0d",
        "24.10-rc1",
        "OpenWrt 25.12.0-RC1 r30000-1234567890",
        "OpenWrt 24.10.0 rc2",
        "24.10.0-beta1",
        "Linux 6.6.73",
        "192.168.1.1",
        "24.13.0",
        "24.10.0.1",  # privacy-ok (synthetic 4-segment version string)
        "09.01.0",
    ]
    for raw in ignored_cases:
        assert parse_openwrt_series(raw) is None, f"Expected None for {raw!r}"


def test_parse_openwrt_versions_json_and_releases_html() -> None:
    cat = parse_openwrt_versions_json(SAMPLE_VERSIONS_JSON)
    assert cat is not None
    assert cat.supported_series == ("24.10", "23.05")
    assert cat.latest_stable == "24.10.2"
    assert cat.latest_by_series["19.07"] == "19.07.10"
    assert "25.12" not in cat.supported_series
    assert "22.03" in cat.known_series

    single = parse_openwrt_versions_json(SAMPLE_VERSIONS_JSON_SINGLE_SUPPORTED)
    assert single is not None
    assert single.supported_series == ("24.10",)
    assert single.latest_stable == "24.10.3"
    assert "23.05" in single.known_series

    assert parse_openwrt_versions_json("not json") is None
    assert parse_openwrt_versions_json("{}") is None
    assert parse_openwrt_versions_json('{"stable_version": "SNAPSHOT"}') is None

    html_cat = parse_openwrt_releases_html(SAMPLE_RELEASES_HTML)
    assert html_cat is not None
    assert html_cat.supported_series == ("24.10", "23.05")
    assert html_cat.latest_stable == "24.10.2"
    assert html_cat.latest_by_series["19.07"] == "19.07.10"
    assert "25.12" not in html_cat.known_series

    assert parse_openwrt_releases_html("<html><body>no releases</body></html>") is None


def test_classify_openwrt_release_invariants() -> None:
    catalog = OpenWrtReleaseCatalog(
        supported_series=("24.10",),
        known_series=("24.10", "23.05", "22.03"),
        latest_stable="24.10.3",
        latest_by_series={"24.10": "24.10.3", "23.05": "23.05.5", "22.03": "22.03.7"},
    )

    sup = classify_openwrt_release("OpenWrt 24.10.1 r28597-0425664679", catalog)
    assert sup["status"] == "supported"
    assert sup["label"] == "Update available"
    assert sup["installed_version"] == "24.10.1"
    assert sup["update_version"] == "24.10.3"
    assert sup["hint"] == "OpenWrt 24.10.3 is available. This router runs 24.10.1."
    assert sup["series"] == "24.10"
    assert sup["latest_stable"] == "24.10.3"
    assert sup["source"] == "upstream"

    eol = classify_openwrt_release("OpenWrt 23.05.5 r24106-10cc5fcd00", catalog)
    assert eol["status"] == "eol"
    assert eol["label"] == "EOL"
    assert eol["series"] == "23.05"
    assert eol["source"] == "upstream"

    ancient = classify_openwrt_release("18.06.9", catalog)
    assert ancient["status"] == "eol"
    assert ancient["series"] == "18.06"

    # Unreleased / future series is never reported as supported or eol
    future = classify_openwrt_release("27.01.0", catalog)
    assert future["status"] == "unknown"
    assert future["series"] == "27.01"

    # Disabled, offline, and unparsed must NEVER be reported as supported
    disabled = classify_openwrt_release("24.10.1", catalog, enabled=False)
    assert disabled["status"] == "unknown"
    assert disabled["enabled"] is False
    assert disabled["source"] == "disabled"
    assert disabled["series"] == "24.10"

    offline = classify_openwrt_release(
        "24.10.1", None, enabled=True, fetch_error="network unreachable"
    )
    assert offline["status"] == "unknown"
    assert offline["source"] == "error"
    assert "network unreachable" in offline["hint"]

    for raw in ("SNAPSHOT", "OpenWrt 24.10.0-rc2 r28211-abc", ""):
        res = classify_openwrt_release(raw, catalog, enabled=True)
        assert res["status"] == "unknown"
        assert res["series"] is None
        assert res["source"] == "unparsed"


def test_settings_enable_release_check_defaults_off(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("WATCHDOG_ENABLE_RELEASE_CHECK", raising=False)
    assert Settings.from_env().enable_release_check is False

    monkeypatch.setenv("WATCHDOG_ENABLE_RELEASE_CHECK", "0")
    assert Settings.from_env().enable_release_check is False

    monkeypatch.setenv("WATCHDOG_ENABLE_RELEASE_CHECK", "1")
    assert Settings.from_env().enable_release_check is True


def test_release_checker_disabled_makes_zero_network_calls() -> None:
    calls: list[str] = []

    def _forbidden_fetch(url: str, timeout: float) -> str:
        calls.append(url)
        raise AssertionError("Outbound network call should never happen when disabled")

    checker = OpenWrtReleaseChecker(enabled=False, fetcher=_forbidden_fetch)
    res = checker.check("OpenWrt 24.10.1 r28597-0425664679")
    assert calls == []
    assert res["status"] == "unknown"
    assert res["enabled"] is False
    assert res["series"] == "24.10"
    assert res["source"] == "disabled"


def test_release_checker_caching_expiry_fallback_and_offline_handling() -> None:
    now = [1000.0]
    calls: list[str] = []
    mode = ["json"]

    def _fake_fetch(url: str, timeout: float) -> str:
        calls.append(url)
        if mode[0] == "json":
            return SAMPLE_VERSIONS_JSON_SINGLE_SUPPORTED
        if mode[0] == "html_fallback":
            if url == OPENWRT_VERSIONS_JSON_URL:
                raise urllib.error.URLError("versions json unavailable")
            if url == OPENWRT_RELEASES_INDEX_URL:
                return SAMPLE_RELEASES_HTML
            raise AssertionError(f"Unexpected URL {url}")
        raise urllib.error.URLError("offline")

    checker = OpenWrtReleaseChecker(
        enabled=True,
        cache_ttl_seconds=24 * 3600,
        error_retry_seconds=900,
        fetcher=_fake_fetch,
        clock=lambda: now[0],
    )

    # Unparsed versions (SNAPSHOT / RC) do not trigger upstream fetches
    assert checker.check("OpenWrt SNAPSHOT r29000-abcdef")["status"] == "unknown"
    assert checker.check("24.10.0-rc2")["status"] == "unknown"
    assert calls == []

    # First parsed check fetches once and caches for 24h
    res1 = checker.check("OpenWrt 24.10.1 r28597-0425664679")
    assert res1["status"] == "supported"
    assert res1["latest_stable"] == "24.10.3"
    assert len(calls) == 1

    # Subsequent checks within 24h reuse cache (including EOL check for older series)
    now[0] += 24 * 3600 - 1
    res2 = checker.check("OpenWrt 23.05.5 r24106-10cc5fcd00")
    assert res2["status"] == "eol"
    assert len(calls) == 1

    # After 24h, cache expires; if upstream is now offline, NEVER keep reporting supported
    now[0] += 2
    mode[0] = "offline"
    res3 = checker.check("24.10.1")
    assert res3["status"] == "unknown"
    assert res3["source"] == "error"
    calls_after_failure = len(calls)
    assert calls_after_failure == 3  # tried .versions.json + /releases/ fallback

    # Within error cooldown, returns unknown without hammering upstream
    now[0] += 60
    res4 = checker.check("24.10.1")
    assert res4["status"] == "unknown"
    assert len(calls) == calls_after_failure

    # After error cooldown, falls back to /releases/ HTML cleanly when .versions.json fails
    now[0] += 900
    mode[0] = "html_fallback"
    res5 = checker.check("23.05.5")
    assert res5["status"] == "supported"
    assert res5["latest_stable"] == "24.10.2"
    res6 = checker.check("22.03.7")
    assert res6["status"] == "eol"


def test_api_router_status_default_off_makes_zero_network_calls(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def _boom(*args, **kwargs):
        raise AssertionError("No outbound HTTP requests permitted when release check is off")

    monkeypatch.setattr(urllib.request.OpenerDirector, "open", _boom)
    monkeypatch.setattr(urllib.request, "urlopen", _boom)

    app = _make_app(tmp_path, enable_release_check=False)
    with TestClient(app) as client:
        health = client.get("/api/health").json()
        assert health["release_check_enabled"] is False

        # Even before telemetry arrives, release_status is present and unknown
        empty_status = client.get("/api/router/status").json()
        assert empty_status["has_telemetry"] is False
        assert empty_status["release_status"]["status"] == "unknown"
        assert empty_status["release_status"]["enabled"] is False
        assert empty_status["release_status"]["series"] is None

        # After ingesting router telemetry, series is parsed but status stays unknown (no network)
        res = client.post(
            "/api/ingest/telemetry",
            json={
                "router_name": "OpenWrt",
                "openwrt_version": "OpenWrt 24.10.1 r28597-0425664679",
                "wan": {"up": True, "wan_ip": "203.0.113.10"},
            },
        )
        assert res.status_code == 200

        status = client.get("/api/router/status").json()
        assert status["latest"]["openwrt_version"] == "OpenWrt 24.10.1 r28597-0425664679"
        assert status["latest"]["wan_exposure"] == "public"
        rel = status["release_status"]
        assert rel["status"] == "unknown"
        assert rel["enabled"] is False
        assert rel["series"] == "24.10"
        assert rel["source"] == "disabled"


def test_api_router_status_release_check_enabled_end_to_end(tmp_path: Path) -> None:
    fetch_count = [0]

    def _fake_fetch(url: str, timeout: float) -> str:
        fetch_count[0] += 1
        return SAMPLE_VERSIONS_JSON_SINGLE_SUPPORTED

    app = _make_app(tmp_path, enable_release_check=True)
    app.state.release_checker = OpenWrtReleaseChecker(
        enabled=True,
        cache_ttl_seconds=24 * 3600,
        fetcher=_fake_fetch,
    )

    with TestClient(app) as client:
        assert client.get("/api/health").json()["release_check_enabled"] is True

        cases = [
            ("OpenWrt 24.10.1 r28597-0425664679", "supported", "Update available", "24.10"),
            ("OpenWrt 24.10.3 r28872-daca7c049b", "supported", "Supported", "24.10"),
            ("OpenWrt 23.05.5 r24106-10cc5fcd00", "eol", "EOL", "23.05"),
            ("OpenWrt SNAPSHOT r29000-abcdef1234", "unknown", "Unknown", None),
            ("OpenWrt 24.10.0-rc2 r28211-d55754ce0d", "unknown", "Unknown", None),
        ]
        for version_str, exp_status, exp_label, exp_series in cases:
            resp = client.post(
                "/api/ingest/telemetry",
                json={"router_name": "OpenWrt", "openwrt_version": version_str},
            )
            assert resp.status_code == 200
            body = client.get("/api/router/status").json()
            rel = body["release_status"]
            assert rel["status"] == exp_status
            assert rel["label"] == exp_label
            assert rel["series"] == exp_series
            assert rel["enabled"] is True
            assert rel["hint"]

        # Upstream fetched only once across all requests thanks to 24h cache
        assert fetch_count[0] == 1


def test_api_router_status_upstream_failure_returns_unknown(tmp_path: Path) -> None:
    def _failing_fetch(url: str, timeout: float) -> str:
        raise urllib.error.URLError("DNS lookup failed")

    app = _make_app(tmp_path, enable_release_check=True)
    app.state.release_checker = OpenWrtReleaseChecker(
        enabled=True,
        fetcher=_failing_fetch,
    )

    with TestClient(app) as client:
        client.post(
            "/api/ingest/telemetry",
            json={
                "router_name": "OpenWrt",
                "openwrt_version": "OpenWrt 24.10.1 r28597-0425664679",
            },
        )
        resp = client.get("/api/router/status")
        assert resp.status_code == 200
        rel = resp.json()["release_status"]
        assert rel["status"] == "unknown"
        assert rel["series"] == "24.10"
        assert rel["source"] == "error"
        assert rel["enabled"] is True


def _catalog(*versions: str, stable: str) -> OpenWrtReleaseCatalog:
    catalog = parse_openwrt_versions_json(
        json.dumps(
            {
                "stable_version": stable,
                "oldstable_version": "24.10.8",
                "versions_list": list(versions),
            }
        )
    )
    assert catalog is not None
    return catalog


@pytest.mark.parametrize(
    ("installed", "update"),
    [
        ("OpenWrt 25.12.9 r33311-981c978eff", "25.12.10"),  # not compared as text
        ("OpenWrt 25.12.10 r33553-be3d18fc70", None),
        ("OpenWrt 25.12.11 r33600-be3d18fc70", None),  # newer than the list
        ("OpenWrt 24.10.7 r29000-be3d18fc70", "24.10.8"),  # stays in its own series
        ("OpenWrt 24.10.8 r29100-be3d18fc70", None),
        ("OpenWrt 25.12", None),  # no patch number to compare
        ("OpenWrt 23.05.5 r24106-10cc5fcd00", None),  # end-of-life has its own label
        ("OpenWrt 25.12.0-rc2 r32000-be3d18fc70", None),
        ("OpenWrt SNAPSHOT r34000-be3d18fc70", None),
    ],
)
def test_update_version(installed: str, update: str | None) -> None:
    # 25.12.12 is listed, but not announced as the stable release yet.
    catalog = _catalog("25.12.12", "25.12.10", "24.10.8", "23.05.6", stable="25.12.10")
    res = classify_openwrt_release(installed, catalog)
    assert res["update_version"] == update
    assert (res["label"] == "Update available") is (update is not None)


def test_openwrt_update_alert_lifecycle(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    sent: list[str] = []
    monkeypatch.setattr(
        "app.rules._dispatch_alert_notifications",
        lambda db, url, alert, *args, **kwargs: sent.append(alert["title"]),
    )
    db = WatchdogDB(tmp_path / "watchdog.db")

    def run(installed: str, stable: str) -> None:
        catalog = _catalog(stable, stable=stable)
        evaluate_openwrt_update(
            db, classify_openwrt_release(installed, catalog), router_name="main"
        )

    def open_versions() -> list[str]:
        return [
            a["evidence"]["update_version"]
            for a in db.list_alerts(status="open")
            if a["rule_id"] == "openwrt_update"
        ]

    def age_and_prune() -> None:
        with db._lock:
            db._conn.execute(
                "UPDATE alerts SET created_at = ?, last_seen_at = ?",
                ("2020-01-01T00:00:00+00:00", "2020-01-01T00:00:00+00:00"),
            )
        db.prune_old_records(14)

    try:
        run("25.12.7", "25.12.7")
        assert open_versions() == [] and sent == []

        db.create_mute_rule(rule_id="openwrt_update")
        run("25.12.6", "25.12.7")
        assert open_versions() == []
        db.delete_mute_rule(db.list_mute_rules()[0]["id"])

        # One alert per release, which does not expire by itself
        run("25.12.6", "25.12.7")
        run("25.12.6", "25.12.7")
        age_and_prune()
        assert open_versions() == ["25.12.7"]
        assert sent == ["OpenWrt 25.12.7 is available (main)"]

        # Being offline says nothing about the router
        evaluate_openwrt_update(db, classify_openwrt_release("25.12.6", None))
        assert open_versions() == ["25.12.7"]

        # A newer release replaces it and notifies again
        run("25.12.6", "25.12.8")
        assert open_versions() == ["25.12.8"]
        assert len(sent) == 2

        # Once acknowledged, it stays away, also after the retention period
        db.ack_all_alerts()
        age_and_prune()
        run("25.12.6", "25.12.8")
        assert open_versions() == [] and len(sent) == 2

        # Upgrading the router closes the alert
        run("25.12.8", "25.12.9")
        assert open_versions() == ["25.12.9"]
        run("25.12.9", "25.12.9")
        assert open_versions() == [] and len(sent) == 3
    finally:
        db.close()


def test_release_loop_alerts_without_anyone_opening_the_dashboard(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("app.main.RELEASE_CHECK_INTERVAL_SECONDS", 0.02)
    app = _make_app(tmp_path, enable_release_check=True)
    app.state.release_checker = OpenWrtReleaseChecker(
        enabled=True, fetcher=lambda url, timeout: SAMPLE_VERSIONS_JSON_SINGLE_SUPPORTED
    )

    def wait_for_open(client: TestClient, count: int) -> list[dict]:
        deadline = time.monotonic() + 5
        while True:
            alerts = [
                a
                for a in client.get("/api/alerts").json()
                if a["rule_id"] == "openwrt_update"
            ]
            if len(alerts) == count or time.monotonic() > deadline:
                assert len(alerts) == count
                return alerts
            time.sleep(0.02)

    with TestClient(app) as client:
        for version, count in (("24.10.1", 1), ("24.10.3", 0)):
            client.post(
                "/api/ingest/telemetry",
                json={"router_name": "main", "openwrt_version": f"OpenWrt {version}"},
            )
            alerts = wait_for_open(client, count)
            if alerts:
                assert alerts[0]["title"] == "OpenWrt 24.10.3 is available (main)"
                assert alerts[0]["severity"] == "worth_a_look"
