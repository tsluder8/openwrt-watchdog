"""Tests for how openwrt-shipper.sh --setup keeps its files across a sysupgrade.

The script runs with /etc, /root and /tmp rewritten to a fake root and with
stubbed router commands, so nothing on the machine running the tests changes.
"""

from __future__ import annotations

import os
import re
import subprocess
from pathlib import Path

import pytest


REPO_ROOT = Path(__file__).resolve().parents[2]
SHIPPER_SCRIPT = REPO_ROOT / "scripts" / "openwrt-shipper.sh"


class FakeRouter:
    def __init__(self, base: Path) -> None:
        self.root = base.resolve() / "router"
        self.bin = base / "bin"
        self.bin.mkdir()
        for name in ("etc", "root", "tmp", "opt"):
            (self.root / name).mkdir(parents=True)
        for name in ("uci", "curl", "wget"):
            stub = self.bin / name
            stub.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            stub.chmod(0o755)
        # --setup stops running --push-logs jobs. The real pgrep would find those of other
        # tests and containers on this machine.
        pgrep = self.bin / "pgrep"
        pgrep.write_text("#!/bin/sh\nexit 1\n", encoding="utf-8")
        pgrep.chmod(0o755)
        self.conf = self.root / "etc" / "sysupgrade.conf"
        self.env_file = self.root / "root" / ".watchdog-env"
        self.script = self.install("root")

    def install(self, directory: str) -> Path:
        text = re.sub(
            r"/(etc|root|tmp)/",
            lambda m: f"{self.root}{m.group(0)}",
            SHIPPER_SCRIPT.read_text(encoding="utf-8"),
        )
        script = self.root / directory / "openwrt-shipper.sh"
        script.write_text(text, encoding="utf-8")
        return script

    def setup(
        self, script: str | Path | None = None, cwd: Path | None = None
    ) -> subprocess.CompletedProcess[str]:
        res = subprocess.run(
            ["sh", str(script or self.script), "--setup"],
            env={
                "PATH": f"{self.bin}:{os.environ['PATH']}",
                "WATCHDOG_HOST": "192.0.2.1",
                "WATCHDOG_INGEST_TOKEN": "test-token",
            },
            cwd=cwd or self.root,
            capture_output=True,
            text=True,
            timeout=30,
        )
        assert res.returncode == 0, res.stderr
        assert "==> Done!" in res.stdout
        return res


@pytest.fixture
def router(tmp_path: Path) -> FakeRouter:
    return FakeRouter(tmp_path)


@pytest.mark.parametrize(
    ("before", "kept"),
    [
        (None, ""),
        ("", ""),
        ("# comment\n/etc/example.conf\n", "# comment\n/etc/example.conf\n"),
        ("/etc/example.conf", "/etc/example.conf\n"),
    ],
    ids=["missing", "empty", "existing", "no-trailing-newline"],
)
def test_setup_lists_both_files_once(
    router: FakeRouter, before: str | None, kept: str
) -> None:
    if before is not None:
        router.conf.write_text(before, encoding="utf-8")
    router.setup()
    expected = f"{kept}{router.script}\n{router.env_file}\n"
    assert router.conf.read_text(encoding="utf-8") == expected

    # A second run must not write to flash at all.
    os.utime(router.conf, ns=(1, 1))
    router.setup()
    assert router.conf.read_text(encoding="utf-8") == expected
    assert router.conf.stat().st_mtime_ns == 1


def test_setup_adds_only_the_missing_file(router: FakeRouter) -> None:
    # A commented-out or longer path is not a match.
    before = f"#{router.env_file}\n{router.env_file}.bak\n{router.script}\n"
    router.conf.write_text(before, encoding="utf-8")
    router.setup()
    assert router.conf.read_text(encoding="utf-8") == f"{before}{router.env_file}\n"


def test_setup_uses_the_installed_path_when_run_relatively(router: FakeRouter) -> None:
    script = router.install("opt")
    router.setup(script="./openwrt-shipper.sh", cwd=script.parent)
    assert router.conf.read_text(encoding="utf-8") == f"{script}\n{router.env_file}\n"


def test_setup_warns_and_continues_when_the_list_cannot_be_written(
    router: FakeRouter,
) -> None:
    router.conf.mkdir()
    assert "sysupgrade.conf was not updated" in router.setup().stderr


def test_setup_does_not_list_a_script_in_ram(router: FakeRouter) -> None:
    res = router.setup(script=router.install("tmp"))
    assert "is in RAM" in res.stderr
    assert not router.conf.exists()
