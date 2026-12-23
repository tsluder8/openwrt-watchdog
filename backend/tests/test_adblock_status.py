"""adblock-fast status badge: shipper extraction, ingest validation, storage, API."""

from __future__ import annotations

import json
import os
import shutil
import sqlite3
import stat
import subprocess
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from app.config import Settings
from app.db import WatchdogDB, utc_now
from app.ingest import _normalize_adblock, ingest_router_telemetry
from app.main import create_app

REPO_ROOT = Path(__file__).resolve().parents[2]
SHIPPER = REPO_ROOT / "scripts" / "openwrt-shipper.sh"
LIST_URL = "https://lists.example.com/hosts.txt?token=SECRETTOKEN"
LIST_EPOCH = 1_766_000_000


def _report(**overrides: Any) -> dict[str, Any]:
    return {
        "enabled": "1",
        "status": "statusSuccess",
        "entries": "239320",
        "dns": "dnsmasq.servers",
        "version": "1.2.4-r4",
        "list_updated": str(LIST_EPOCH),
        **overrides,
    }


@pytest.fixture
def client(tmp_path: Path):
    settings = Settings(
        db_path=tmp_path / "watchdog.db",
        syslog_host="127.0.0.1",
        syslog_port=0,
        enable_syslog=False,
        retention_days=14,
        repo_root=REPO_ROOT,
        frontend_dist=tmp_path / "nonexistent-dist",
        api_base_url="http://localhost:8080",
        webhook_url="",
        enable_wan_probe=False,
    )
    with TestClient(create_app(settings)) as c:
        yield c


def _push(client: TestClient, **payload: Any) -> dict[str, Any]:
    res = client.post(
        "/api/ingest/telemetry", json={"router_name": "main", **payload}
    )
    assert res.status_code == 200, res.text
    return client.get("/api/router/status").json()


# ---------------------------------------------------------------------------
# Backend validation
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("statusSuccess", "success"),
        ("success", "success"),
        ("statusFail", "fail"),
        ("failed to start", "fail"),
        ("statusStopped", "stopped"),
        ("stopped", "stopped"),
        ("statusStarting", "starting"),
        ("starting", "starting"),
        ("statusRestarting", "restarting"),
        ("restarting", "restarting"),
        ("statusForceReloading", "reloading"),
        ("force-reloading", "reloading"),
        ("statusDownloading", "downloading"),
        ("downloading", "downloading"),
        ("statusProcessing", "processing"),
        ("processing", "processing"),
        ("statusTriggerBootWait", "waiting"),
        ("waiting for trigger (on_boot)", "waiting"),
        ("statusTriggerStartWait", "waiting"),
        ("waiting for trigger (on_start)", "waiting"),
        ("statusSomethingNew", "unknown"),
        ("", "unknown"),
        (None, "unknown"),
        (["statusSuccess"], "unknown"),
    ],
)
def test_status_accepts_key_names_and_display_strings(raw: Any, expected: str) -> None:
    result = _normalize_adblock(_report(status=raw))
    assert result is not None
    assert result["status"] == expected


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        (239320, 239320),
        ("239320", 239320),
        (0, 0),
        ("0", 0),
        (-1, None),
        ("-1", None),
        (10**12, None),
        ("9" * 5000, None),
        ("12abc", None),
        ("", None),
        (True, None),
        (1.5, None),
        (None, None),
    ],
)
def test_entries_integer_or_string_with_bounds(raw: Any, expected: int | None) -> None:
    result = _normalize_adblock(_report(entries=raw))
    assert result is not None
    assert result["entries"] == expected


@pytest.mark.parametrize(
    ("raw", "expected"),
    [("1", True), (1, True), (True, True), ("0", False), (0, False), (False, False),
     ("", None), ("maybe", None), (None, None), ([], None)],
)
def test_enabled_flag(raw: Any, expected: bool | None) -> None:
    result = _normalize_adblock(_report(enabled=raw))
    assert result is not None
    assert result["enabled"] is expected


def test_list_time_dns_and_version_are_bounded() -> None:
    ok = _normalize_adblock(_report())
    assert ok is not None
    assert ok["list_updated_at"] == datetime.fromtimestamp(
        LIST_EPOCH, tz=timezone.utc
    ).isoformat()
    assert (ok["dns"], ok["version"]) == ("dnsmasq.servers", "1.2.4-r4")

    far_future = int((utc_now() + timedelta(days=30)).timestamp())
    for bad in (0, -5, 86_400, far_future, "soon", None, 10**30):
        result = _normalize_adblock(_report(list_updated=bad))
        assert result is not None and result["list_updated_at"] is None

    bad_text = _normalize_adblock(
        _report(dns=LIST_URL, version="1" * 33, url=LIST_URL, errors=["detail"])
    )
    assert bad_text is not None
    assert (bad_text["dns"], bad_text["version"]) == ("", "")
    assert set(bad_text) == {
        "enabled", "status", "entries", "dns", "version", "list_updated_at",
    }


@pytest.mark.parametrize("raw", [None, "", "text", 7, [], [1], {}])
def test_unusable_report_does_not_reject_telemetry(
    client: TestClient, raw: Any
) -> None:
    status = _push(client, loadavg_raw="0.50 0.40 0.30 1/100 1", adblock=raw)
    assert status["latest"]["load_1m"] == 0.5
    assert status["latest"]["adblock"] is None


# ---------------------------------------------------------------------------
# API and storage
# ---------------------------------------------------------------------------


def test_api_reports_latest_status_and_hides_it_after_removal(
    client: TestClient,
) -> None:
    # Older shipper: no field at all.
    assert _push(client)["latest"]["adblock"] is None

    # Each push must be visible at once, i.e. never served from a stale cache.
    first = _push(client, adblock=_report())["latest"]["adblock"]
    assert first["enabled"] is True
    assert first["status"] == "success"
    assert first["entries"] == 239320
    second = _push(client, adblock=_report(status="statusFail", entries=0))
    assert second["latest"]["adblock"]["status"] == "fail"
    assert second["latest"]["adblock"]["entries"] == 0

    # adblock-fast uninstalled: the previous snapshot must not leak through.
    removed = _push(client)["latest"]
    assert removed["adblock"] is None
    assert "adblock_json" not in removed


def test_old_report_is_marked_stale(client: TestClient) -> None:
    old = (utc_now() - timedelta(minutes=20)).isoformat()
    status = _push(client, timestamp=old, adblock=_report())
    assert status["telemetry_stale"] is True


def test_existing_database_is_migrated(tmp_path: Path) -> None:
    db_path = tmp_path / "existing.db"
    db = WatchdogDB(db_path)
    ingest_router_telemetry(db, {"router_name": "before-upgrade"})
    db.close()
    with sqlite3.connect(db_path) as conn:
        conn.execute("ALTER TABLE router_snapshots DROP COLUMN adblock_json")
    conn.close()

    db = WatchdogDB(db_path)
    try:
        latest = db.get_router_status()["latest"]
        assert latest["router_name"] == "before-upgrade"
        assert latest["adblock"] is None
        ingest_router_telemetry(db, {"adblock": _report()})
        assert db.get_router_status()["latest"]["adblock"]["entries"] == 239320
    finally:
        db.close()


# ---------------------------------------------------------------------------
# Shipper with stubbed router commands
# ---------------------------------------------------------------------------

# Minimal stand-in for OpenWrt's jsonfilter: `@` or `@['name'].data.key`, on stdin.
_JSONFILTER = f"""#!{sys.executable}
import json, re, sys
try:
    doc = json.load(sys.stdin)
except ValueError:
    sys.exit(126)
expr = sys.argv[sys.argv.index("-e") + 1]
if expr == "@":
    sys.exit(0)
name, key = re.fullmatch(r"@\\['([^']+)'\\]\\.data\\.(\\w+)", expr).groups()
value = doc.get(name, {{}}).get("data", {{}}).get(key)
if value is None:
    sys.exit(1)
print(value)
"""


class Router:
    """Runs build_telemetry_payload() against stub ubus/uci/jsonfilter/pgrep."""

    def __init__(self, tmp_path: Path) -> None:
        self.tmp = tmp_path
        self.bin = tmp_path / "bin"
        self.bin.mkdir()
        self.init = tmp_path / "init-adblock-fast"
        self.list_file = tmp_path / "dnsmasq.servers"
        self.list_file.write_text("server=/ads.example.com/\n")
        os.utime(self.list_file, (LIST_EPOCH, LIST_EPOCH))
        self.stub("jsonfilter", _JSONFILTER)
        self.stub("pgrep", "#!/bin/sh\nexit 1\n")
        self.uci(enabled="1")
        self.install()

    def stub(self, name: str, text: str) -> None:
        path = self.bin / name
        path.write_text(text)
        path.chmod(path.stat().st_mode | stat.S_IXUSR)

    def install(self) -> None:
        self.init.write_text("#!/bin/sh\n")
        self.init.chmod(0o755)

    def uci(self, enabled: str) -> None:
        self.stub(
            "uci",
            "#!/bin/sh\ncase \"$*\" in\n"
            f"  *adblock-fast.config.enabled) echo '{enabled}' ;;\n"
            "  *adblock-fast.config.dns) echo dnsmasq.servers ;;\n"
            "  *) exit 1 ;;\nesac\n",
        )

    def ubus(self, reply: str, rc: int = 0) -> None:
        (self.tmp / "reply.json").write_text(reply)
        self.stub(
            "ubus",
            "#!/bin/sh\ncase \"$*\" in\n"
            f"  '-t 3 call service list'*) cat '{self.tmp}/reply.json'; exit {rc} ;;\n"
            "  *) exit 1 ;;\nesac\n",
        )

    def service(self, **data: Any) -> None:
        self.ubus(
            json.dumps(
                {
                    "adblock-fast": {
                        "data": {
                            "version": "1.2.4-r4",
                            "status": "statusSuccess",
                            "entries": 239320,
                            "dns": "dnsmasq.servers",
                            "outputFile": str(self.list_file),
                            "errors": [
                                {"code": "errorDownloadingList", "info": LIST_URL}
                            ],
                            "file_url": [{"url": LIST_URL, "size": "1"}],
                            **data,
                        }
                    }
                }
            )
        )

    def payload(self) -> tuple[dict[str, Any], str]:
        script = SHIPPER.read_text(encoding="utf-8").split('case "${1:-}" in', 1)[0]
        assert script.count("/etc/init.d/adblock-fast") == 1
        script = script.replace("/etc/init.d/adblock-fast", str(self.init))
        harness = self.tmp / "harness.sh"
        harness.write_text(script + "\nbuild_telemetry_payload\necho END >&2\n")
        out = subprocess.run(
            ["sh", str(harness)],
            capture_output=True,
            text=True,
            timeout=30,
            env={**os.environ, "PATH": f"{self.bin}:{os.environ['PATH']}"},
        )
        assert out.returncode == 0, out.stderr
        assert "END" in out.stderr
        parsed = json.loads(out.stdout)
        assert "wireguard_raw" in parsed and "router_name" in parsed
        return parsed, out.stdout


@pytest.fixture
def router(tmp_path: Path) -> Router:
    r = Router(tmp_path)
    r.service()
    return r


@pytest.mark.parametrize("entries", [239320, "239320"])
def test_shipper_sends_only_allowlisted_fields(router: Router, entries: Any) -> None:
    router.service(entries=entries)
    parsed, raw = router.payload()
    assert parsed["adblock"] == _report()
    for secret in ("SECRETTOKEN", "lists.example.com", "errorDownloadingList",
                   str(router.list_file)):
        assert secret not in raw


@pytest.mark.parametrize("field", ["status", "dns", "version", "entries"])
def test_shipper_drops_url_inside_an_allowed_field(router: Router, field: str) -> None:
    router.service(**{field: LIST_URL})
    parsed, raw = router.payload()
    assert parsed["adblock"][field] == ""
    assert "SECRETTOKEN" not in raw


def test_shipper_keeps_display_string_status(router: Router) -> None:
    router.service(status="waiting for trigger (on_boot)")
    assert router.payload()[0]["adblock"]["status"] == "waiting for trigger (on_boot)"


def test_shipper_omits_field_when_not_installed(router: Router) -> None:
    router.init.unlink()
    assert "adblock" not in router.payload()[0]


@pytest.mark.parametrize("reply", ["{}", '{"adblock-fast": {}}'])
def test_shipper_reports_stopped_when_procd_has_no_data(
    router: Router, reply: str
) -> None:
    router.ubus(reply)
    adblock = router.payload()[0]["adblock"]
    assert adblock["status"] == "statusStopped"
    assert (adblock["entries"], adblock["list_updated"]) == ("", "")


@pytest.mark.parametrize(("reply", "rc"), [("", 7), ("", 0), ("{not json", 0)])
def test_shipper_ubus_failure_is_unknown_and_payload_stays_valid(
    router: Router, reply: str, rc: int
) -> None:
    router.ubus(reply, rc)
    adblock = router.payload()[0]["adblock"]
    assert adblock["enabled"] == "1"
    assert adblock["status"] == ""


def test_shipper_without_jsonfilter_is_unknown(router: Router) -> None:
    if shutil.which("jsonfilter"):
        pytest.skip("host has a real jsonfilter")
    (router.bin / "jsonfilter").unlink()
    assert router.payload()[0]["adblock"]["status"] == ""


@pytest.mark.parametrize("flag", ["0", "", "off"])
def test_shipper_reports_disabled(router: Router, flag: str) -> None:
    router.uci(enabled=flag)
    assert router.payload()[0]["adblock"]["enabled"] == "0"


def test_shipper_reports_run_in_progress(router: Router) -> None:
    router.stub("pgrep", "#!/bin/sh\nexit 0\n")
    assert router.payload()[0]["adblock"]["status"] == "statusStarting"


def test_shipper_output_is_accepted_by_backend(
    router: Router, client: TestClient
) -> None:
    parsed, _ = router.payload()
    latest = _push(client, **{k: v for k, v in parsed.items() if k != "router_name"})
    assert latest["latest"]["adblock"]["status"] == "success"
    assert latest["latest"]["adblock"]["entries"] == 239320
