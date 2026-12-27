"""Issue #144: run-podman.sh supports pulling a prebuilt image via WATCHDOG_IMAGE."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from test_admin_token_scripts import RunPodman, podman  # noqa: F401
from test_run_podman_tls import _argv, _free_port


def _instrument_podman(podman: RunPodman) -> tuple[Path, Path, Path]:  # noqa: F811
    """Extend the podman stub to record build/pull calls and simulate pull failures."""
    build_log = podman.data.parent / "build.json"
    pull_log = podman.data.parent / "pull.json"
    pull_fails = podman.data.parent / "pull-fails"
    stub = podman.bin_dir / "podman"
    body = stub.read_text(encoding="utf-8")
    stub.write_text(
        body.replace(
            'if args[0] == "build":\n'
            f"    sys.exit(os.path.exists({str(podman.build_fails)!r}))\n",
            f"""if args[0] == "build":
    with open({str(build_log)!r}, "w") as f:
        json.dump({{"argv": args}}, f)
    sys.exit(os.path.exists({str(podman.build_fails)!r}))
if args[0] == "pull":
    with open({str(pull_log)!r}, "w") as f:
        json.dump({{"argv": args}}, f)
    sys.exit(os.path.exists({str(pull_fails)!r}))
""",
        ),
        encoding="utf-8",
    )
    return build_log, pull_log, pull_fails


def test_default_builds_locally_without_pull(podman: RunPodman) -> None:  # noqa: F811
    build_log, pull_log, _ = _instrument_podman(podman)
    res = podman.run()
    assert res.returncode == 0, res.stderr
    assert build_log.exists()
    assert not pull_log.exists()
    assert _argv(podman)[-1] == "openwrt-watchdog:latest"
    assert "Building openwrt-watchdog:latest with Podman" in res.stdout


@pytest.mark.parametrize(
    "image",
    [
        "ghcr.io/tsluder8/openwrt-watchdog:latest",
        "ghcr.io/tsluder8/openwrt-watchdog:v0.10.1",
    ],
)
def test_watchdog_image_pulls_and_skips_build(
    podman: RunPodman, image: str  # noqa: F811
) -> None:
    build_log, pull_log, _ = _instrument_podman(podman)
    res = podman.run(WATCHDOG_IMAGE=image)
    assert res.returncode == 0, res.stderr
    assert not build_log.exists()
    assert json.loads(pull_log.read_text(encoding="utf-8"))["argv"] == ["pull", image]
    assert _argv(podman)[-1] == image
    assert f"Pulling {image} with Podman" in res.stdout


def test_failed_pull_does_not_create_container_or_save_state(
    podman: RunPodman,  # noqa: F811
) -> None:
    _, pull_log, pull_fails = _instrument_podman(podman)
    pull_fails.touch()
    res = podman.run(
        WATCHDOG_IMAGE="ghcr.io/tsluder8/openwrt-watchdog:v0.10.1",
        WATCHDOG_PLAIN_INGEST="0",
        WATCHDOG_INGEST_TLS_PORT=str(_free_port()),
        WATCHDOG_CORS_ORIGINS="https://watchdog-host.tail12345.ts.net",
    )
    assert res.returncode != 0
    assert pull_log.exists()
    assert not podman.create_log.exists()
    assert not (podman.data / ".plain_ingest").exists()
    assert not podman.token_file.exists()


@pytest.mark.parametrize(
    "bad_image",
    [
        "ghcr.io/tsluder8/openwrt-watchdog:latest extra",
        " ghcr.io/tsluder8/openwrt-watchdog:latest",
        "-t",
        "--pull=always",
    ],
)
def test_invalid_watchdog_image_is_rejected(
    podman: RunPodman, bad_image: str  # noqa: F811
) -> None:
    build_log, pull_log, _ = _instrument_podman(podman)
    res = podman.run(WATCHDOG_IMAGE=bad_image)
    assert res.returncode == 1
    assert "WATCHDOG_IMAGE must be an image reference without spaces" in res.stderr
    assert not build_log.exists()
    assert not pull_log.exists()
    assert not podman.create_log.exists()
