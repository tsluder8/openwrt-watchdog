"""Issue #80: run-podman.sh closes the plain ports, remembers it, and never locks the user out."""

from __future__ import annotations

import json
import socket
from pathlib import Path

import pytest
from test_admin_token_scripts import RunPodman, podman  # noqa: F401
from test_run_podman_tls import _argv, _free_port

from app.tls import ensure_certificate

SAVED = ".plain_ingest"
PLAIN_PUBLISHED = ("0.0.0.0:8081:8081/tcp", "0.0.0.0:5514:5514/udp")


@pytest.fixture
def tls_port() -> str:
    return str(_free_port())


def _is_open(podman: RunPodman) -> bool:  # noqa: F811
    argv = _argv(podman)
    published = [port in argv for port in PLAIN_PUBLISHED]
    assert len(set(published)) == 1
    assert f"WATCHDOG_PLAIN_INGEST={int(published[0])}" in argv
    return published[0]


def _refused(podman: RunPodman, res, *reasons: str) -> None:  # noqa: F811
    assert res.returncode == 1
    assert not podman.create_log.exists()
    for reason in reasons:
        assert reason in res.stderr


@pytest.mark.parametrize("saved", [None, "0\n", "1\n", "damaged"])
@pytest.mark.parametrize("value", [None, "", "0", "1"])
@pytest.mark.parametrize("encrypted", ["usable", "off", "taken"])
def test_every_combination(
    podman: RunPodman,  # noqa: F811
    tls_port: str,
    saved: str | None,
    value: str | None,
    encrypted: str,
) -> None:
    path = podman.data / SAVED
    if saved is not None:
        path.write_text(saved)
    env = {} if value is None else {"WATCHDOG_PLAIN_INGEST": value}
    port = "0" if encrypted == "off" else tls_port
    if encrypted == "taken":  # Unlike a port in use, this needs no waiting
        env["WATCHDOG_CORS_ORIGINS"] = f"https://watchdog-host.tail12345.ts.net:{port}"
        env["WATCHDOG_ADMIN_TOKEN"] = "test-admin-token"
    res = podman.run(WATCHDOG_INGEST_TLS_PORT=port, **env)

    if not value and saved == "damaged":
        _refused(podman, res, SAVED, "damaged or not readable", "WATCHDOG_PLAIN_INGEST=0")
        assert path.read_text() == saved
        return
    expect_open = (value or (saved or "1").strip()) == "1"
    if not expect_open and encrypted != "usable":
        _refused(podman, res, "no way to send data", "WATCHDOG_PLAIN_INGEST=1")
        assert "WATCHDOG_CORS_ORIGINS uses it" in res.stderr or encrypted == "off"
        assert (path.read_text() if path.exists() else None) == saved
        return

    assert res.returncode == 0, res.stderr
    assert _is_open(podman) is expect_open
    assert ("Plain ports: OPEN" in res.stdout) is expect_open
    assert ("Plain ports: CLOSED" in res.stdout) is not expect_open
    if value:
        assert path.read_text() == f"{value}\n"
        assert path.stat().st_mode & 0o077 == 0
        assert f"(set with WATCHDOG_PLAIN_INGEST, remembered in {path})" in res.stdout
    elif saved:
        assert path.read_text() == saved
        assert f"(remembered in {path})" in res.stdout
    else:
        assert not path.exists()
        assert "(the default)" in res.stdout
    assert (f"https://<HOST_LAN_IP>:{port}" in res.stdout) is (encrypted == "usable")
    assert ("Encrypted uploads are off" in res.stderr) is (encrypted == "taken")
    assert not list(podman.data.glob(f"{SAVED}.*"))


@pytest.mark.parametrize("value", ["2", "off", "true", " 0", "00"])
def test_other_values_are_rejected(podman: RunPodman, value: str) -> None:  # noqa: F811
    _refused(podman, podman.run(WATCHDOG_PLAIN_INGEST=value), "must be 1 (open) or 0 (closed)")
    assert not (podman.data / SAVED).exists()


def test_choice_that_is_not_a_file(podman: RunPodman, tls_port: str) -> None:  # noqa: F811
    path = podman.data / SAVED
    path.symlink_to(podman.data / "gone")
    _refused(podman, podman.run(), "damaged or not readable")
    path.unlink()
    path.mkdir()
    _refused(podman, podman.run(), "damaged or not readable")
    res = podman.run(WATCHDOG_PLAIN_INGEST="0", WATCHDOG_INGEST_TLS_PORT=tls_port)
    _refused(podman, res, "Could not save the choice")
    assert not list(podman.data.glob(f"{SAVED}.*"))


def test_failed_build_does_not_save_the_choice(
    podman: RunPodman, tls_port: str  # noqa: F811
) -> None:
    podman.build_fails.touch()
    res = podman.run(WATCHDOG_PLAIN_INGEST="0", WATCHDOG_INGEST_TLS_PORT=tls_port)
    assert res.returncode != 0
    assert not (podman.data / SAVED).exists()


@pytest.mark.parametrize(
    ("env", "reason"),
    [
        ({"WATCHDOG_HTTP_PORT": "8443"}, "it is also the dashboard"),
        (
            {"WATCHDOG_CORS_ORIGINS": "https://watchdog-host.tail12345.ts.net:8443"},
            "WATCHDOG_CORS_ORIGINS uses it",
        ),
    ],
)
def test_dashboard_on_the_encrypted_port(
    podman: RunPodman, env: dict[str, str], reason: str  # noqa: F811
) -> None:
    res = podman.run(WATCHDOG_PLAIN_INGEST="0", WATCHDOG_INGEST_TLS_PORT="", **env)
    _refused(podman, res, f"port 8443 cannot be used: {reason}")


def test_closed_plain_port_number_can_be_reused(
    podman: RunPodman, tls_port: str  # noqa: F811
) -> None:
    res = podman.run(
        WATCHDOG_PLAIN_INGEST="0",
        WATCHDOG_INGEST_PORT=tls_port,
        WATCHDOG_INGEST_TLS_PORT=tls_port,
    )
    assert res.returncode == 0, res.stderr
    assert f"0.0.0.0:{tls_port}:8443/tcp" in _argv(podman)


@pytest.mark.parametrize("damage", ["key_missing", "key_damaged", "mismatch", "none", "no_crt"])
def test_certificate_is_checked_first(
    podman: RunPodman, tls_port: str, tmp_path: Path, damage: str  # noqa: F811
) -> None:
    cert, key = ensure_certificate(podman.data)
    if damage == "key_missing":
        key.unlink()
    elif damage == "key_damaged":
        key.write_text("damaged")
    elif damage == "mismatch":
        (tmp_path / "other").mkdir()
        cert.write_bytes(ensure_certificate(tmp_path / "other")[0].read_bytes())
    elif damage == "no_crt":
        cert.unlink()
    res = podman.run(WATCHDOG_PLAIN_INGEST="0", WATCHDOG_INGEST_TLS_PORT=tls_port)
    if damage in ("none", "no_crt"):
        assert res.returncode == 0, res.stderr
    else:
        _refused(podman, res, "ingest-tls.key")
        assert "WATCHDOG_PLAIN_INGEST=1" in res.stderr


def _running_container(podman: RunPodman, port: int, *, running: bool = True) -> Path:  # noqa: F811
    """Make the stub report a container that owns ``port``; returns the removal marker."""
    removed = podman.data.parent / "removed"
    stub = podman.bin_dir / "podman"
    body = stub.read_text(encoding="utf-8")
    stub.write_text(
        body.replace(
            'if args[:2] == ["container", "exists"]:\n    sys.exit(1)\n',
            f'''if args[:2] == ["container", "exists"]:
    sys.exit(0)
if args[0] == "inspect" and "Running" in args[-1]:
    print({str(running).lower()!r})
if args[0] == "port":
    print("8443/tcp -> 0.0.0.0:{port}\\n5514/udp -> 0.0.0.0:5514")
if args[0] == "rm":
    open({str(removed)!r}, "w").close()
''',
        ),
        encoding="utf-8",
    )
    return removed


def test_running_container_may_hold_the_encrypted_port(
    podman: RunPodman,  # noqa: F811
) -> None:
    """It is replaced. If the port then stays taken, the plain ports still do not open."""
    with socket.create_server(("0.0.0.0", 0)) as own:
        port = own.getsockname()[1]
        removed = _running_container(podman, port)
        res = podman.run(WATCHDOG_PLAIN_INGEST="0", WATCHDOG_INGEST_TLS_PORT=str(port))
    assert res.returncode == 0, res.stderr
    assert removed.exists()
    assert not _is_open(podman)
    assert "NO ROUTER CAN SEND DATA NOW" in res.stderr


@pytest.mark.parametrize("running", [True, False])
def test_refusal_leaves_the_old_container_alone(
    podman: RunPodman, running: bool  # noqa: F811
) -> None:
    with socket.create_server(("0.0.0.0", 0)) as other:
        port = other.getsockname()[1]
        removed = _running_container(podman, port + 1 if running else port, running=running)
        res = podman.run(WATCHDOG_PLAIN_INGEST="0", WATCHDOG_INGEST_TLS_PORT=str(port))
    _refused(podman, res, "address already in use")
    assert not removed.exists()


def test_allowlist_warning_names_only_open_ports(
    podman: RunPodman, tls_port: str  # noqa: F811
) -> None:
    res = podman.run(
        WATCHDOG_PLAIN_INGEST="0",
        WATCHDOG_INGEST_TLS_PORT=tls_port,
        WATCHDOG_ALLOWED_INGEST_IPS="",
    )
    assert "HTTPS ingest" in res.stderr
    assert "8081" not in res.stdout + res.stderr
    assert "5514" not in res.stdout + res.stderr
    assert json.loads(podman.create_log.read_text())  # It still starts


@pytest.mark.parametrize("allowed", ["", "192.168.1.1"])
def test_missing_allowlist_is_the_last_thing_shown(
    podman: RunPodman, tls_port: str, allowed: str  # noqa: F811
) -> None:
    """Not above the output of the image build, where nobody sees it."""
    res = podman.run(WATCHDOG_INGEST_TLS_PORT=tls_port, WATCHDOG_ALLOWED_INGEST_IPS=allowed)
    assert res.returncode == 0, res.stderr
    last = res.stderr[res.stderr.rfind("WARNING") :] if "WARNING" in res.stderr else ""
    assert last.startswith("WARNING: WATCHDOG_ALLOWED_INGEST_IPS is not set") is (not allowed)
