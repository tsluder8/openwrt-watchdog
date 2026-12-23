"""Issue #82: a dashboard reachable from other devices needs an admin token.

The scripts run against stub ``podman``/``tailscale`` binaries on a PATH that
holds nothing else of the sort, so no real container or tailnet is touched.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import stat
import subprocess
import threading
from collections.abc import Iterator
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app.config import Settings
from app.main import create_app

REPO_ROOT = Path(__file__).resolve().parents[2]
RUN_SCRIPT = REPO_ROOT / "scripts" / "run-podman.sh"
SERVE_SCRIPT = REPO_ROOT / "scripts" / "setup-tailscale-serve.sh"
ORIGIN = "https://watchdog-host.tail12345.ts.net"
ENV_TOKEN = "test-admin-token-env"
FILE_TOKEN = "test-admin-token-file"
TOOLS = (
    "bash", "cat", "chmod", "cut", "dirname", "mkdir", "mktemp", "mv", "python3", "rm", "tr",
)


def _bin_dir(tmp_path: Path, stubs: dict[str, str]) -> Path:
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    for tool in TOOLS:
        resolved = shutil.which(tool)
        assert resolved, tool
        (bin_dir / tool).symlink_to(resolved)
    for name, body in stubs.items():
        stub = bin_dir / name
        stub.write_text(body, encoding="utf-8")
        stub.chmod(0o755)
    return bin_dir


class RunPodman:
    def __init__(self, tmp_path: Path) -> None:
        self.data = tmp_path / "data"
        self.data.mkdir()
        self.token_file = self.data / ".admin_token"
        self.create_log = tmp_path / "create.json"
        self.build_fails = tmp_path / "build-fails"
        self.bin_dir = _bin_dir(
            tmp_path,
            {
                "podman": f"""#!/usr/bin/env python3
import json, os, sys
args = sys.argv[1:]
if args[:2] == ["container", "exists"]:
    sys.exit(1)
if args[0] == "build":
    sys.exit(os.path.exists({str(self.build_fails)!r}))
if args[0] == "create":
    with open({str(self.create_log)!r}, "w") as f:
        json.dump({{"argv": args, "token": os.environ.get("WATCHDOG_ADMIN_TOKEN")}}, f)
"""
            },
        )

    def run(self, **env: str) -> subprocess.CompletedProcess[str]:
        self.create_log.unlink(missing_ok=True)
        return subprocess.run(
            ["bash", str(RUN_SCRIPT)],
            env={
                "PATH": str(self.bin_dir),
                "HOME": str(self.data.parent),
                "WATCHDOG_USE_SYSTEMD": "0",
                "WATCHDOG_DATA_DIR": str(self.data),
                "WATCHDOG_INGEST_TOKEN": "test-ingest-token",
                "WATCHDOG_ALLOWED_INGEST_IPS": "192.168.1.1",
                # The script tests whether this port is free on the real host.
                "WATCHDOG_INGEST_TLS_PORT": "0",
                **env,
            },
            capture_output=True,
            text=True,
            timeout=20,
            check=False,
        )

    def container_token(self) -> str:
        """The token the container gets, checking it is not on the command line."""
        created = json.loads(self.create_log.read_text(encoding="utf-8"))
        argv = created["argv"]
        assert argv[argv.index("WATCHDOG_ADMIN_TOKEN") - 1] == "-e"
        if created["token"]:
            assert not any(created["token"] in arg for arg in argv)
        return created["token"]


@pytest.fixture
def podman(tmp_path: Path) -> RunPodman:
    return RunPodman(tmp_path)


def _mode(path: Path) -> int:
    return stat.S_IMODE(path.stat().st_mode)


@pytest.mark.parametrize("blank_token", ["", "  \t"])
def test_local_only_stays_without_sign_in(podman: RunPodman, blank_token: str) -> None:
    res = podman.run(WATCHDOG_ADMIN_TOKEN=blank_token)
    assert res.returncode == 0, res.stderr
    assert podman.container_token() == ""
    assert not podman.token_file.exists()
    assert "sign-in" not in (res.stdout + res.stderr).lower()


@pytest.mark.parametrize(
    "env",
    [
        {"WATCHDOG_CORS_ORIGINS": ORIGIN},
        {"WATCHDOG_CORS_ORIGINS": ORIGIN, "WATCHDOG_ADMIN_TOKEN": "   "},
        {"WATCHDOG_HTTP_BIND": "192.168.1.20"},
        # The opt-out must never cover a bind other devices can reach directly.
        {"WATCHDOG_HTTP_BIND": "0.0.0.0", "WATCHDOG_ALLOW_UNAUTHENTICATED_PROXY": "1"},
        {
            "WATCHDOG_HTTP_BIND": "192.168.1.20",
            "WATCHDOG_CORS_ORIGINS": ORIGIN,
            "WATCHDOG_ALLOW_UNAUTHENTICATED_PROXY": "1",
        },
    ],
)
@pytest.mark.parametrize("existing_file", [None, "", " \n\t\n"])
def test_exposed_dashboard_gets_a_generated_token(
    podman: RunPodman, env: dict[str, str], existing_file: str | None
) -> None:
    if existing_file is not None:
        podman.token_file.write_text(existing_file, encoding="utf-8")
        podman.token_file.chmod(0o644)

    res = podman.run(**env)
    assert res.returncode == 0, res.stderr
    token = podman.token_file.read_text(encoding="utf-8").strip()
    assert re.fullmatch(r"[0-9a-f]{32}", token)
    assert _mode(podman.token_file) == 0o600
    assert podman.container_token() == token
    assert token not in res.stdout + res.stderr
    assert "now requires sign-in" in res.stdout
    # The printed command works as it is, from any folder.
    command = next(
        line.strip() for line in res.stdout.splitlines() if "show-admin-token.sh" in line
    )
    shown = subprocess.run(
        ["bash", "-c", command],
        cwd="/",
        env={"PATH": str(podman.bin_dir)},
        capture_output=True,
        text=True,
        timeout=20,
    )
    assert shown.stdout.strip() == token, shown.stderr
    offers_opt_out = "WATCHDOG_ALLOW_UNAUTHENTICATED_PROXY=1" in res.stdout
    assert offers_opt_out == ("WATCHDOG_HTTP_BIND" not in env)
    assert [p.name for p in podman.data.iterdir()] == [".admin_token"]

    # The next run reuses it, without announcing a change again.
    again = podman.run(**env)
    assert again.returncode == 0, again.stderr
    assert podman.container_token() == token
    assert "now requires sign-in" not in again.stdout
    assert token not in again.stdout + again.stderr


def test_opt_out_leaves_a_proxied_loopback_dashboard_open(podman: RunPodman) -> None:
    env = {"WATCHDOG_CORS_ORIGINS": ORIGIN, "WATCHDOG_ALLOW_UNAUTHENTICATED_PROXY": "1"}
    res = podman.run(**env)
    assert res.returncode == 0, res.stderr
    assert podman.container_token() == ""
    assert not podman.token_file.exists()
    assert "without signing in" in res.stderr

    # An existing token still wins, so the opt-out cannot switch sign-in off.
    podman.token_file.write_text(FILE_TOKEN, encoding="utf-8")
    assert podman.run(**env).returncode == 0
    assert podman.container_token() == FILE_TOKEN


def test_existing_token_file_is_used_and_locked_down(podman: RunPodman) -> None:
    podman.token_file.write_text(f"  {FILE_TOKEN}\r\n", encoding="utf-8")
    podman.token_file.chmod(0o644)
    res = podman.run()
    assert res.returncode == 0, res.stderr
    assert podman.container_token() == FILE_TOKEN
    assert _mode(podman.token_file) == 0o600
    assert FILE_TOKEN not in res.stdout + res.stderr


def test_explicit_token_wins_over_the_file(podman: RunPodman) -> None:
    podman.token_file.write_text(FILE_TOKEN, encoding="utf-8")
    res = podman.run(WATCHDOG_ADMIN_TOKEN=ENV_TOKEN, WATCHDOG_CORS_ORIGINS=ORIGIN)
    assert res.returncode == 0, res.stderr
    assert podman.container_token() == ENV_TOKEN
    assert podman.token_file.read_text(encoding="utf-8") == FILE_TOKEN
    assert "overrides a different token" in res.stderr
    assert ENV_TOKEN not in res.stdout + res.stderr


def test_unusable_token_file_stops_before_replacing_the_container(
    podman: RunPodman,
) -> None:
    podman.token_file.write_text("test-line-one\ntest-line-two\n", encoding="utf-8")
    res = podman.run(WATCHDOG_CORS_ORIGINS=ORIGIN)
    assert res.returncode != 0
    assert "single line" in res.stderr
    assert "test-line-one" not in res.stderr
    assert not podman.create_log.exists()


def test_failed_build_does_not_leave_a_token(podman: RunPodman) -> None:
    podman.build_fails.touch()
    assert podman.run(WATCHDOG_CORS_ORIGINS=ORIGIN).returncode != 0
    assert not podman.token_file.exists()


# --- setup-tailscale-serve.sh ---


@contextmanager
def _dashboard(health: dict[str, object]) -> Iterator[int]:
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:  # noqa: N802
            body = json.dumps(health).encode()
            self.send_response(200 if self.path == "/api/health" else 404)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args: object) -> None:
            return

    server = HTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield server.server_port
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


def _serve(tmp_path: Path, port: int, *args: str, **env: str) -> tuple[subprocess.CompletedProcess[str], str]:
    log = tmp_path / "tailscale.log"
    host = ORIGIN.removeprefix("https://")
    status = json.dumps(
        {"BackendState": "Running", "Self": {"DNSName": f"{host}."}, "CertDomains": [host]}
    )
    bin_dir = _bin_dir(
        tmp_path,
        {
            "tailscale": f"""#!/usr/bin/env bash
echo "$*" >> '{log}'
case "$*" in
  "status --json") echo '{status}' ;;
  "serve status --json") echo '{{}}' ;;
esac
"""
        },
    )
    res = subprocess.run(
        ["bash", str(SERVE_SCRIPT), *args],
        env={"PATH": str(bin_dir), "WATCHDOG_HTTP_PORT": str(port), **env},
        capture_output=True,
        text=True,
        timeout=20,
        check=False,
    )
    return res, log.read_text(encoding="utf-8")


def test_serve_exposes_a_dashboard_that_requires_sign_in(tmp_path: Path) -> None:
    with _dashboard({"admin_auth_enabled": True}) as port:
        # A proxy setting must not send the local check elsewhere.
        res, calls = _serve(tmp_path, port, http_proxy="http://127.0.0.1:9")
    assert res.returncode == 0, res.stderr
    assert f"serve --bg --https=443 http://127.0.0.1:{port}" in calls


@pytest.mark.parametrize("health", [{"admin_auth_enabled": False}, {"status": "ok"}])
def test_serve_refuses_a_dashboard_without_sign_in(
    tmp_path: Path, health: dict[str, object]
) -> None:
    with _dashboard(health) as port:
        # A token in this shell says nothing about the running dashboard.
        res, calls = _serve(tmp_path, port, "--force", WATCHDOG_ADMIN_TOKEN=ENV_TOKEN)
    assert res.returncode != 0
    assert "--bg" not in calls
    assert f'WATCHDOG_CORS_ORIGINS="{ORIGIN}" ./scripts/run-podman.sh' in res.stderr
    assert "WATCHDOG_ALLOW_UNAUTHENTICATED_PROXY=1" in res.stderr


def test_serve_refuses_when_the_dashboard_is_not_running(tmp_path: Path) -> None:
    res, calls = _serve(tmp_path, 9)
    assert res.returncode != 0
    assert "Is it running?" in res.stderr
    assert "--bg" not in calls


def test_serve_opt_out_exposes_without_sign_in(tmp_path: Path) -> None:
    with _dashboard({"admin_auth_enabled": False}) as port:
        res, calls = _serve(tmp_path, port, WATCHDOG_ALLOW_UNAUTHENTICATED_PROXY="1")
    assert res.returncode == 0, res.stderr
    assert "--bg" in calls
    assert "WARNING" in res.stderr


@pytest.mark.parametrize(
    ("flag", "expected"),
    [("--status", "serve status"), ("--off", "serve --https=443 off")],
)
def test_serve_status_and_off_work_without_a_token(
    tmp_path: Path, flag: str, expected: str
) -> None:
    res, calls = _serve(tmp_path, 9, flag)
    assert res.returncode == 0, res.stderr
    assert expected in calls
    assert "--bg" not in calls


# --- the app behind a proxy with a token set ---


def test_phone_sign_in_push_and_agent_launch_through_a_proxy(tmp_path: Path) -> None:
    app = create_app(
        Settings(
            db_path=tmp_path / "watchdog.db",
            syslog_host="127.0.0.1",
            syslog_port=0,
            enable_syslog=False,
            retention_days=14,
            repo_root=REPO_ROOT,
            frontend_dist=tmp_path / "missing",
            api_base_url="http://localhost:8080",
            webhook_url="",
            admin_token=FILE_TOKEN,
            cors_origins=(ORIGIN,),
            enable_wan_probe=False,
        )
    )
    # Tailscale Serve connects from loopback, keeps Host and adds X-Forwarded-*.
    proxied = {
        "Origin": ORIGIN,
        "X-Forwarded-Proto": "https",
        "X-Forwarded-For": "192.0.2.10",
        "X-Requested-With": "fetch",
    }
    with TestClient(app, base_url=ORIGIN, client=("127.0.0.1", 50000)) as phone:
        assert phone.get("/api/overview", headers=proxied).status_code == 401
        assert phone.get("/api/push/vapid-public-key", headers=proxied).status_code == 401

        login = phone.post("/api/auth/login", json={"token": FILE_TOKEN}, headers=proxied)
        assert login.status_code == 200
        assert "Secure" in login.headers["set-cookie"]
        assert phone.get("/api/overview", headers=proxied).status_code == 200
        assert phone.get("/api/push/vapid-public-key", headers=proxied).status_code == 200

        explained = phone.post("/api/logs/explain", json={}, headers=proxied)
        assert explained.status_code == 200
        nonce = re.search(r"nonce=([A-Za-z0-9_-]+)", explained.json()["uri"])
        assert nonce

        # The desktop handler has no cookie: only the bearer token gets it in.
        phone.cookies.clear()
        body = {"nonce": nonce.group(1), "kind": "slice", "target": "filtered"}
        assert phone.post("/api/explain/consume", json=body).status_code == 401
        consumed = phone.post(
            "/api/explain/consume",
            json=body,
            headers={"Authorization": f"Bearer {FILE_TOKEN}"},
        )
        assert consumed.status_code == 200
        assert consumed.json()["markdown"]
