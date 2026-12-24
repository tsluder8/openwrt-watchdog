"""Issue #80: run-podman.sh publishes the encrypted port, but never depends on it.

Uses the stub ``podman`` from the admin token tests. Port checks are real, so these only
use free high ports, and reach the default 8443 only on paths that skip the check.
"""

from __future__ import annotations

import json
import socket
import threading
import time
from pathlib import Path

import pytest
from test_admin_token_scripts import RunPodman, podman  # noqa: F401


def _free_port() -> int:
    with socket.create_server(("127.0.0.1", 0)) as sock:
        return sock.getsockname()[1]


def _argv(podman: RunPodman) -> list[str]:  # noqa: F811
    return json.loads(podman.create_log.read_text(encoding="utf-8"))["argv"]


def _assert_off(podman: RunPodman) -> None:  # noqa: F811
    """The container is created with everything except the encrypted port."""
    argv = _argv(podman)
    assert "WATCHDOG_INGEST_TLS_PORT=0" in argv
    assert not any(arg.endswith(":8443/tcp") for arg in argv)
    assert "0.0.0.0:5514:5514/udp" in argv


def test_port_is_published_like_the_plain_one(podman: RunPodman) -> None:  # noqa: F811
    port = _free_port()
    res = podman.run(WATCHDOG_INGEST_TLS_PORT=str(port))
    assert res.returncode == 0, res.stderr
    argv = _argv(podman)
    assert argv[argv.index(f"0.0.0.0:{port}:8443/tcp") - 1] == "-p"
    assert argv[argv.index("0.0.0.0:8081:8081/tcp") - 1] == "-p"
    assert argv[argv.index("WATCHDOG_INGEST_TLS_PORT=8443") - 1] == "-e"
    assert f"https://<HOST_LAN_IP>:{port}" in res.stdout
    assert "Encrypted uploads are off" not in res.stderr
    # Key material stays in the data folder.
    assert "ingest-tls" not in " ".join(argv)


def test_zero_turns_it_off_without_a_warning(podman: RunPodman) -> None:  # noqa: F811
    res = podman.run(WATCHDOG_INGEST_TLS_PORT="0")
    assert res.returncode == 0, res.stderr
    _assert_off(podman)
    assert "ncrypted" not in res.stdout + res.stderr


# A listener on one address, such as Tailscale Serve's, blocks 0.0.0.0 as well.
@pytest.mark.parametrize("address", ["0.0.0.0", "127.0.0.1"])
def test_taken_port_only_turns_off_encryption(
    podman: RunPodman, address: str  # noqa: F811
) -> None:
    with socket.create_server((address, 0)) as other:
        port = str(other.getsockname()[1])
        res = podman.run(WATCHDOG_INGEST_TLS_PORT=port)
    assert res.returncode == 0, res.stderr
    _assert_off(podman)
    assert f"port {port} cannot be used: address already in use" in res.stderr
    assert "WATCHDOG_INGEST_TLS_PORT to a free port" in res.stderr
    assert "no certificate to copy" in res.stderr  # What a new install runs into


def test_waits_for_the_replaced_container_to_release_the_port(
    podman: RunPodman,  # noqa: F811
) -> None:
    other = socket.create_server(("0.0.0.0", 0))
    port = other.getsockname()[1]
    created: list[bool] = []

    def release() -> None:
        time.sleep(1.5)
        created.append(podman.create_log.exists())
        other.close()

    thread = threading.Thread(target=release)
    thread.start()
    res = podman.run(WATCHDOG_INGEST_TLS_PORT=str(port))
    thread.join()
    assert res.returncode == 0, res.stderr
    assert created == [False]
    assert f"0.0.0.0:{port}:8443/tcp" in _argv(podman)


@pytest.mark.parametrize(
    ("env", "reason"),
    [
        (
            {"WATCHDOG_CORS_ORIGINS": "https://watchdog-host.tail12345.ts.net:8443"},
            "WATCHDOG_CORS_ORIGINS uses it",
        ),
        (
            {
                "WATCHDOG_CORS_ORIGINS": "https://watchdog-host.tail12345.ts.net:8443/ ,"
                "http://192.168.1.20:8080"
            },
            "WATCHDOG_CORS_ORIGINS uses it",
        ),
        ({"WATCHDOG_HTTP_PORT": "8443"}, "it is also the dashboard"),
        ({"WATCHDOG_INGEST_PORT": "8443"}, "it is also the dashboard"),
    ],
)
def test_existing_use_of_the_default_port_wins(
    podman: RunPodman, env: dict[str, str], reason: str  # noqa: F811
) -> None:
    # An empty value means the default, 8443.
    res = podman.run(WATCHDOG_INGEST_TLS_PORT="", **env)
    assert res.returncode == 0, res.stderr
    assert "WATCHDOG_INGEST_TLS_PORT=0" in _argv(podman)
    assert f"port 8443 cannot be used: {reason}" in res.stderr


def test_similar_origin_port_is_not_a_conflict(podman: RunPodman) -> None:  # noqa: F811
    port = _free_port()
    res = podman.run(
        WATCHDOG_INGEST_TLS_PORT=str(port),
        WATCHDOG_CORS_ORIGINS=f"https://watchdog-host.tail12345.ts.net:1{port}",
    )
    assert res.returncode == 0, res.stderr
    assert "WATCHDOG_INGEST_TLS_PORT=8443" in _argv(podman)


@pytest.mark.parametrize("value", ["off", "-1", "65536", "08443", "8443x", "8443 0"])
def test_invalid_port_stops_before_anything_changes(
    podman: RunPodman, value: str  # noqa: F811
) -> None:
    res = podman.run(WATCHDOG_INGEST_TLS_PORT=value)
    assert res.returncode != 0
    assert "WATCHDOG_INGEST_TLS_PORT must be a port number" in res.stderr
    assert not podman.create_log.exists()


def test_key_files_cannot_be_committed() -> None:
    root = Path(__file__).resolve().parents[2]
    assert "ingest-tls" in (root / ".gitignore").read_text(encoding="utf-8")
    assert "ingest-tls" in (root / "scripts/check-privacy.sh").read_text(encoding="utf-8")
