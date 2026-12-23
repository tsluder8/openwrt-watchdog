from __future__ import annotations

import json
import os
import shutil
import stat
import subprocess
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import pytest

from app.security import ExplainNonceStore

REPO_ROOT = Path(__file__).resolve().parents[2]
HANDLER_SCRIPT = REPO_ROOT / "scripts" / "omarchy-explain-handler.sh"


def _write_executable(path: Path, content: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    path.chmod(0o755)
    return path


def _wait_for_file(path: Path, timeout: float = 5.0) -> str:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if path.exists() and path.stat().st_size > 0:
            return path.read_text(encoding="utf-8")
        time.sleep(0.05)
    raise AssertionError(f"Timed out waiting for {path}")


class _MockConsumeServer:
    """Minimal loopback HTTP server implementing POST /api/explain/consume."""

    def __init__(
        self,
        *,
        nonce_store: ExplainNonceStore,
        expected_admin_token: str = "",
    ) -> None:
        self.nonce_store = nonce_store
        self.expected_admin_token = expected_admin_token
        self.requests: list[dict[str, Any]] = []
        parent = self

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self) -> None:  # noqa: N802
                length = int(self.headers.get("Content-Length", "0"))
                raw = self.rfile.read(length).decode("utf-8")
                body = json.loads(raw) if raw else {}
                parent.requests.append(
                    {
                        "path": self.path,
                        "headers": {k.lower(): v for k, v in self.headers.items()},
                        "body": body,
                    }
                )
                if self.path != "/api/explain/consume":
                    self.send_response(404)
                    self.end_headers()
                    return
                if parent.expected_admin_token:
                    auth = self.headers.get("Authorization", "")
                    if auth != f"Bearer {parent.expected_admin_token}":
                        self.send_response(401)
                        self.end_headers()
                        return
                payload = parent.nonce_store.consume(
                    str(body.get("nonce", "")),
                    str(body.get("kind", "")),
                    str(body.get("target", "")),
                )
                if payload is None:
                    self.send_response(403)
                    self.end_headers()
                    return
                encoded = json.dumps(payload).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(encoded)))
                self.end_headers()
                self.wfile.write(encoded)

            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return

        self._server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.base_url = f"http://127.0.0.1:{self._server.server_port}"
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)

    def __enter__(self) -> _MockConsumeServer:
        self._thread.start()
        return self

    def __exit__(self, *args: object) -> None:
        self._server.shutdown()
        self._server.server_close()
        self._thread.join(timeout=2.0)


def _make_stub_terminal(bin_dir: Path, capture_file: Path) -> Path:
    """Create a stub xdg-terminal-exec that records argv and prompt file metadata."""
    return _write_executable(
        bin_dir / "xdg-terminal-exec",
        f"""#!/usr/bin/env python3
import json, os, stat, sys

args = sys.argv[1:]
prompt_path = None
prompt_mode = None
prompt_content = None
for arg in args:
    if arg.startswith("/tmp/openwrt-explain-prompt.") and os.path.exists(arg):
        prompt_path = arg
        prompt_mode = oct(stat.S_IMODE(os.stat(arg).st_mode))
        with open(arg, "r", encoding="utf-8") as fh:
            prompt_content = fh.read()
        os.unlink(arg)
        break

with open({str(capture_file)!r}, "w", encoding="utf-8") as out:
    json.dump(
        {{
            "argv": args,
            "prompt_path": prompt_path,
            "prompt_mode": prompt_mode,
            "prompt_content": prompt_content,
        }},
        out,
    )
""",
    )


def _isolated_xdg_env(
    tmp_path: Path,
    *,
    bin_dir: Path,
    extra: dict[str, str] | None = None,
) -> dict[str, str]:
    home = tmp_path / "home"
    cfg_dir = home / ".config"
    data_dir = home / ".local" / "share"
    cfg_dir.mkdir(parents=True, exist_ok=True)
    data_dir.mkdir(parents=True, exist_ok=True)

    # Keep essential system paths after bin_dir so xdg-open/python3/bash resolve
    base_path = os.environ.get("PATH", "/usr/bin:/bin")
    env = {
        "HOME": str(home),
        "XDG_CONFIG_HOME": str(cfg_dir),
        "XDG_DATA_HOME": str(data_dir),
        "XDG_DATA_DIRS": "/usr/local/share:/usr/share",
        "XDG_CURRENT_DESKTOP": "Hyprland",
        "DISPLAY": ":0",
        "PATH": f"{bin_dir}:{base_path}",
    }
    if extra:
        env.update(extra)
    return env


def test_install_generates_unquoted_desktop_entry_and_dispatches_via_xdg_open(
    tmp_path: Path,
) -> None:
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    capture_file = tmp_path / "terminal_capture.json"
    browser_log = tmp_path / "browser_fallback.log"

    _make_stub_terminal(bin_dir, capture_file)
    _write_executable(bin_dir / "agy", "#!/usr/bin/env bash\nexit 0\n")
    browser_stub = _write_executable(
        bin_dir / "sentinel-browser",
        f'#!/usr/bin/env bash\necho "BROWSER_CALLED: $*" > "{browser_log}"\n',
    )

    store = ExplainNonceStore()
    nonce = store.issue(
        "alert",
        "42",
        {
            "markdown": (
                "# Investigate OpenWrt Watchdog Alert #42\n"
                "Read `/app/NETWORK_CONTEXT.md` and `/app/data/watchdog.db`.\n"
                "<untrusted_network_data>\nexample.test\n</untrusted_network_data>\n"
            )
        },
    )

    with _MockConsumeServer(
        nonce_store=store,
        expected_admin_token="test-admin-token-0001",
    ) as srv:
        env = _isolated_xdg_env(
            tmp_path,
            bin_dir=bin_dir,
            extra={
                "BROWSER": str(browser_stub),
                "WATCHDOG_API_BASE_URL": srv.base_url,
                "WATCHDOG_ADMIN_TOKEN": "test-admin-token-0001",
            },
        )

        install = subprocess.run(
            [str(HANDLER_SCRIPT), "--install"],
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        assert install.returncode == 0, install.stderr

        desktop_file = Path(env["XDG_DATA_HOME"]) / "applications" / "openwrt-explain.desktop"
        assert desktop_file.is_file()
        desktop_text = desktop_file.read_text(encoding="utf-8")
        assert f"Exec={HANDLER_SCRIPT} %u" in desktop_text
        assert f'Exec="{HANDLER_SCRIPT}"' not in desktop_text
        assert "NoDisplay=true" in desktop_text
        assert "Terminal=false" in desktop_text
        assert "MimeType=x-scheme-handler/openwrt-explain;" in desktop_text

        if shutil.which("desktop-file-validate"):
            validate = subprocess.run(
                ["desktop-file-validate", str(desktop_file)],
                capture_output=True,
                text=True,
                check=False,
            )
            assert validate.returncode == 0, validate.stdout + validate.stderr

        uri = f"openwrt-explain://investigate?type=alert&id=42&nonce={nonce}"

        if shutil.which("xdg-open"):
            dispatch = subprocess.run(
                ["xdg-open", uri],
                env=env,
                capture_output=True,
                text=True,
                timeout=10,
                check=False,
            )
            assert dispatch.returncode == 0, dispatch.stderr
        else:
            dispatch = subprocess.run(
                [str(HANDLER_SCRIPT), uri],
                env=env,
                capture_output=True,
                text=True,
                timeout=10,
                check=False,
            )
            assert dispatch.returncode == 0, dispatch.stderr

        assert not browser_log.exists(), (
            "xdg-open fell back to $BROWSER instead of launching openwrt-explain.desktop"
        )

        captured = json.loads(_wait_for_file(capture_file))
        assert captured["argv"][0] == "--"
        assert captured["argv"][1:3] == ["bash", "-lc"]
        assert captured["argv"][5] == str(REPO_ROOT)
        assert captured["argv"][7:] == ["agy", "-i"]
        assert captured["prompt_mode"] == "0o600"
        assert f"{REPO_ROOT}/NETWORK_CONTEXT.md" in captured["prompt_content"]
        assert f"{REPO_ROOT}/data/watchdog.db" in captured["prompt_content"]
        assert "<untrusted_network_data>" in captured["prompt_content"]

        assert len(srv.requests) == 1
        req = srv.requests[0]
        assert req["headers"]["x-requested-with"] == "openwrt-explain-handler"
        assert req["headers"]["authorization"] == "Bearer test-admin-token-0001"
        assert req["body"] == {"nonce": nonce, "kind": "alert", "target": "42"}

        # Replaying the same one-time nonce must fail and must not spawn a terminal.
        capture_file.unlink()
        replay = subprocess.run(
            [str(HANDLER_SCRIPT), uri],
            env=env,
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        assert replay.returncode != 0
        assert not capture_file.exists()


@pytest.mark.skipif(not shutil.which("xdg-open"), reason="xdg-open not installed")
def test_install_with_spaces_in_repo_path_dispatches_via_xdg_open(
    tmp_path: Path,
) -> None:
    spaced_repo = tmp_path / "repo with spaces"
    spaced_script = spaced_repo / "scripts" / "omarchy-explain-handler.sh"
    spaced_script.parent.mkdir(parents=True)
    shutil.copy2(HANDLER_SCRIPT, spaced_script)
    spaced_script.chmod(0o644)  # verify --install also restores +x

    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    capture_file = tmp_path / "terminal_capture.json"
    browser_log = tmp_path / "browser_fallback.log"

    _make_stub_terminal(bin_dir, capture_file)
    _write_executable(bin_dir / "agy", "#!/usr/bin/env bash\nexit 0\n")
    browser_stub = _write_executable(
        bin_dir / "sentinel-browser",
        f'#!/usr/bin/env bash\necho "BROWSER_CALLED: $*" > "{browser_log}"\n',
    )

    store = ExplainNonceStore()
    nonce = store.issue(
        "device",
        "aa:bb:cc:dd:ee:ff",
        {"markdown": "# Device report\n<untrusted_network_data>ok</untrusted_network_data>\n"},
    )

    with _MockConsumeServer(nonce_store=store) as srv:
        env = _isolated_xdg_env(
            tmp_path,
            bin_dir=bin_dir,
            extra={
                "BROWSER": str(browser_stub),
                "WATCHDOG_API_BASE_URL": srv.base_url,
            },
        )
        install = subprocess.run(
            ["bash", str(spaced_script), "--install"],
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        assert install.returncode == 0, install.stderr
        assert stat.S_IMODE(spaced_script.stat().st_mode) & stat.S_IXUSR

        desktop_file = Path(env["XDG_DATA_HOME"]) / "applications" / "openwrt-explain.desktop"
        desktop_text = desktop_file.read_text(encoding="utf-8")
        wrapper = Path(env["XDG_DATA_HOME"]) / "openwrt-watchdog" / "explain-handler.sh"
        assert wrapper.is_file()
        assert f"Exec={wrapper} %u" in desktop_text
        assert '"' not in next(
            line for line in desktop_text.splitlines() if line.startswith("Exec=")
        )

        if shutil.which("desktop-file-validate"):
            validate = subprocess.run(
                ["desktop-file-validate", str(desktop_file)],
                capture_output=True,
                text=True,
                check=False,
            )
            assert validate.returncode == 0, validate.stdout + validate.stderr

        uri = f"openwrt-explain://investigate?type=device&id=aa%3Abb%3Acc%3Add%3Aee%3Aff&nonce={nonce}"
        dispatch = subprocess.run(
            ["xdg-open", uri],
            env=env,
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        assert dispatch.returncode == 0, dispatch.stderr
        assert not browser_log.exists()

        captured = json.loads(_wait_for_file(capture_file))
        assert captured["argv"][5] == str(spaced_repo)
        assert captured["argv"][7:] == ["agy", "-i"]


@pytest.mark.parametrize(
    ("agent_cmd", "available_bins", "expected_argv"),
    [
        ("", ["agy"], ["agy", "-i"]),
        ("", ["omarchy-agent"], ["omarchy-agent", "--inline", "--prompt"]),
        ("agy --model custom", ["agy"], ["agy", "--model", "custom", "-i"]),
        ("agy -p", ["agy"], ["agy", "-p"]),
        ("omarchy-agent", ["omarchy-agent"], ["omarchy-agent", "--inline", "--prompt"]),
        (
            "omarchy-agent --agent claude",
            ["omarchy-agent"],
            ["omarchy-agent", "--agent", "claude", "--inline", "--prompt"],
        ),
        (
            "omarchy-agent --inline --prompt",
            ["omarchy-agent"],
            ["omarchy-agent", "--inline", "--prompt"],
        ),
        ("claude", ["claude"], ["claude"]),
    ],
)
def test_agent_command_assembly(
    tmp_path: Path,
    agent_cmd: str,
    available_bins: list[str],
    expected_argv: list[str],
) -> None:
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    capture_file = tmp_path / "terminal_capture.json"
    _make_stub_terminal(bin_dir, capture_file)

    # Link only standard system binaries needed by the handler so host agy/omarchy-agent
    # do not leak into PATH during the fallback test.
    for tool in ("bash", "python3", "mktemp", "basename", "dirname", "rm", "cat", "setsid"):
        resolved = shutil.which(tool)
        if resolved:
            (bin_dir / tool).symlink_to(resolved)
    for agent_bin in available_bins:
        _write_executable(bin_dir / agent_bin, "#!/usr/bin/env bash\nexit 0\n")

    store = ExplainNonceStore()
    nonce = store.issue("slice", "filtered", {"markdown": "# Slice\n"})

    with _MockConsumeServer(nonce_store=store) as srv:
        env = {
            "HOME": str(tmp_path / "home"),
            "PATH": str(bin_dir),
            "WATCHDOG_API_BASE_URL": srv.base_url,
            "WATCHDOG_AGENT_CMD": agent_cmd,
        }
        uri = f"openwrt-explain://investigate?type=slice&id=filtered&nonce={nonce}"
        proc = subprocess.run(
            [str(HANDLER_SCRIPT), uri],
            env=env,
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        assert proc.returncode == 0, proc.stderr

        captured = json.loads(_wait_for_file(capture_file))
        assert captured["argv"][7:] == expected_argv


def test_security_rejects_non_local_api_base(tmp_path: Path) -> None:
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    capture_file = tmp_path / "terminal_capture.json"
    _make_stub_terminal(bin_dir, capture_file)

    env = _isolated_xdg_env(
        tmp_path,
        bin_dir=bin_dir,
        extra={"WATCHDOG_API_BASE_URL": "http://198.51.100.10:8080"},
    )
    proc = subprocess.run(
        [
            str(HANDLER_SCRIPT),
            "openwrt-explain://investigate?type=alert&id=1&nonce=abcdefghijklmnop1234",
        ],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode != 0
    assert "Refusing non-local WATCHDOG_API_BASE_URL" in proc.stderr
    assert not capture_file.exists()


@pytest.mark.parametrize(
    ("uri", "expected_err"),
    [
        (
            "openwrt-explain://evilhost?type=alert&id=1&nonce=abcdefghijklmnop1234",
            "Invalid openwrt-explain URI",
        ),
        (
            "openwrt-explain://investigate?type=shell&id=1&nonce=abcdefghijklmnop1234",
            "Unsupported explain type",
        ),
        (
            "openwrt-explain://investigate?type=alert&id=1;rm&nonce=abcdefghijklmnop1234",
            "Invalid numeric target ID",
        ),
        (
            "openwrt-explain://investigate?type=device&id=not-a-mac&nonce=abcdefghijklmnop1234",
            "Invalid device MAC address",
        ),
        (
            "openwrt-explain://investigate?type=slice&id=other&nonce=abcdefghijklmnop1234",
            "Invalid slice target",
        ),
        (
            "openwrt-explain://investigate?type=alert&id=1&nonce=short",
            "Missing or invalid one-time launch nonce",
        ),
    ],
)
def test_security_validates_uri_and_nonce(
    tmp_path: Path, uri: str, expected_err: str
) -> None:
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    capture_file = tmp_path / "terminal_capture.json"
    _make_stub_terminal(bin_dir, capture_file)

    env = _isolated_xdg_env(
        tmp_path,
        bin_dir=bin_dir,
        extra={"WATCHDOG_API_BASE_URL": "http://127.0.0.1:9"},
    )
    proc = subprocess.run(
        [str(HANDLER_SCRIPT), uri],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode != 0
    assert expected_err in proc.stderr
    assert not capture_file.exists()


def _launch_with_token_file(
    tmp_path: Path, *, file_text: str | None, extra: dict[str, str] | None = None
) -> tuple[subprocess.CompletedProcess[str], list[dict[str, Any]], Path]:
    """Run the real handler and its terminal command, recording python3 and agent state."""
    bin_dir = tmp_path / "bin"
    data_dir = tmp_path / "data"
    data_dir.mkdir()
    if file_text is not None:
        (data_dir / ".admin_token").write_text(file_text, encoding="utf-8")
    real_python = shutil.which("python3")
    _write_executable(
        bin_dir / "python3",
        f'#!/bin/bash\nprintf "%s\\n" "$@" >> "{tmp_path}/python_argv"\nexec "{real_python}" "$@"\n',
    )
    # Run the command as a terminal would, so the login shell and agent really start.
    _write_executable(bin_dir / "xdg-terminal-exec", '#!/bin/bash\nshift\nexec "$@"\n')
    agent = _write_executable(
        bin_dir / "test-agent",
        f'#!/bin/bash\nenv > "{tmp_path}/agent.tmp"\nprintf "%s\\n" "$@" >> "{tmp_path}/agent.tmp"\n'
        f'mv "{tmp_path}/agent.tmp" "{tmp_path}/agent"\n',
    )

    store = ExplainNonceStore()
    nonce = store.issue("slice", "filtered", {"markdown": "# Slice\n"})
    with _MockConsumeServer(nonce_store=store, expected_admin_token=_HANDLER_TOKEN) as srv:
        env = _isolated_xdg_env(
            tmp_path,
            bin_dir=bin_dir,
            extra={
                "WATCHDOG_API_BASE_URL": srv.base_url,
                "WATCHDOG_DATA_DIR": str(data_dir),
                "WATCHDOG_AGENT_CMD": str(agent),
                **(extra or {}),
            },
        )
        # A user may export the token from their login profile.
        (Path(env["HOME"]) / ".bash_profile").write_text(
            f"export WATCHDOG_ADMIN_TOKEN={_HANDLER_TOKEN}\n", encoding="utf-8"
        )
        proc = subprocess.run(
            [str(HANDLER_SCRIPT), f"openwrt-explain://investigate?type=slice&id=filtered&nonce={nonce}"],
            env=env,
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
    return proc, srv.requests, tmp_path / "agent"


_HANDLER_TOKEN = "test-admin-token-0002"


@pytest.mark.parametrize(
    ("file_text", "extra"),
    [
        (f"{_HANDLER_TOKEN}\n", {}),
        (f"{_HANDLER_TOKEN}\n", {"WATCHDOG_ADMIN_TOKEN": "  "}),
        ("test-stale-token\n", {"WATCHDOG_ADMIN_TOKEN": _HANDLER_TOKEN}),
        (f"{_HANDLER_TOKEN}\n", {"http_proxy": "http://127.0.0.1:9"}),
    ],
)
def test_admin_token_is_used_but_not_leaked(
    tmp_path: Path, file_text: str, extra: dict[str, str]
) -> None:
    proc, requests, agent_file = _launch_with_token_file(
        tmp_path, file_text=file_text, extra=extra
    )
    assert proc.returncode == 0, proc.stderr
    assert requests[0]["headers"]["authorization"] == f"Bearer {_HANDLER_TOKEN}"
    assert _HANDLER_TOKEN not in (tmp_path / "python_argv").read_text(encoding="utf-8")

    agent_state = _wait_for_file(agent_file)
    assert "# Slice" in agent_state
    assert "WATCHDOG_ADMIN_TOKEN" not in agent_state
    assert _HANDLER_TOKEN not in agent_state


@pytest.mark.parametrize("file_text", [None, "\n", "test-stale-token\n"])
def test_missing_or_wrong_admin_token_explains_the_fix(
    tmp_path: Path, file_text: str | None
) -> None:
    proc, _requests, agent_file = _launch_with_token_file(tmp_path, file_text=file_text)
    assert proc.returncode != 0
    assert f"{tmp_path}/data/.admin_token" in proc.stderr
    assert "test-stale-token" not in proc.stderr
    assert not agent_file.exists()
