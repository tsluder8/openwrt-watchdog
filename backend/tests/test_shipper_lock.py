"""Tests for scripts/openwrt-shipper.sh locking (flock primary + POSIX mkdir fallback)."""

from __future__ import annotations

import os
import shutil
import signal
import stat
import subprocess
import time
from pathlib import Path

import pytest


REPO_ROOT = Path(__file__).resolve().parents[2]
SHIPPER_SCRIPT = REPO_ROOT / "scripts" / "openwrt-shipper.sh"


def _make_lock_harness(tmp_path: Path, body: str) -> Path:
    """Extract function definitions from openwrt-shipper.sh and append test body."""
    script_text = SHIPPER_SCRIPT.read_text(encoding="utf-8")
    func_only = script_text.split('case "${1:-}" in', 1)[0]
    harness = tmp_path / "lock_harness.sh"
    harness.write_text(func_only + "\n" + body + "\n", encoding="utf-8")
    harness.chmod(harness.stat().st_mode | stat.S_IXUSR)
    return harness


def _build_path_without_flock(tmp_path: Path) -> str:
    """Create a synthetic PATH directory containing basic POSIX tools but no flock."""
    no_flock_bin = tmp_path / "no_flock_bin"
    no_flock_bin.mkdir(exist_ok=True)
    for tool in ("sh", "mkdir", "rmdir", "rm", "find", "cat", "touch", "sleep"):
        resolved = shutil.which(tool)
        if resolved:
            link = no_flock_bin / tool
            if not link.exists():
                link.symlink_to(resolved)
    assert shutil.which("flock", path=str(no_flock_bin)) is None
    return str(no_flock_bin)


def _wait_for_file(path: Path, timeout: float = 5.0) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if path.exists():
            return
        time.sleep(0.02)
    raise TimeoutError(f"Timed out waiting for {path}")


def test_shipper_posix_sh_syntax() -> None:
    res = subprocess.run(
        ["sh", "-n", str(SHIPPER_SCRIPT)],
        capture_output=True,
        text=True,
        timeout=10,
    )
    assert res.returncode == 0, res.stderr


@pytest.mark.skipif(shutil.which("flock") is None, reason="flock binary not installed")
def test_flock_prevents_concurrent_overlap(tmp_path: Path) -> None:
    lock_file = tmp_path / "shipper.lock"
    ready_file = tmp_path / "holder.ready"
    fifo_path = tmp_path / "release.fifo"
    log_file = tmp_path / "entered.log"
    os.mkfifo(fifo_path)

    holder_harness = _make_lock_harness(
        tmp_path,
        f"""
acquire_lock
printf '%s\\n' "${{LOCK_MODE}}" > '{ready_file}'
printf 'holder\\n' >> '{log_file}'
# Block in a shell builtin (no child process) until released.
read _unused < '{fifo_path}' || true
""",
    )

    contender_harness = tmp_path / "contender_harness.sh"
    script_text = SHIPPER_SCRIPT.read_text(encoding="utf-8")
    func_only = script_text.split('case "${1:-}" in', 1)[0]
    contender_harness.write_text(
        func_only
        + f"""
acquire_lock
printf 'contender:%s\\n' "${{LOCK_MODE}}" >> '{log_file}'
""",
        encoding="utf-8",
    )

    env = os.environ.copy()
    env["WATCHDOG_LOCK_FILE"] = str(lock_file)

    holder = subprocess.Popen(
        ["sh", str(holder_harness)],
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        _wait_for_file(ready_file)
        assert ready_file.read_text(encoding="utf-8").strip() == "flock"

        # Multiple concurrent contenders must all exit cleanly without entering critical section.
        contenders = [
            subprocess.run(
                ["sh", str(contender_harness)],
                env=env,
                capture_output=True,
                text=True,
                timeout=10,
            )
            for _ in range(3)
        ]
        for res in contenders:
            assert res.returncode == 0, res.stderr

        assert log_file.read_text(encoding="utf-8").splitlines() == ["holder"]

        # Release the holder and confirm clean exit + lockfile cleanup.
        with open(fifo_path, "w", encoding="utf-8") as f:
            f.write("go\n")
        stdout, stderr = holder.communicate(timeout=10)
        assert holder.returncode == 0, stderr
        assert not lock_file.exists()
    finally:
        if holder.poll() is None:
            holder.kill()
            holder.wait(timeout=5)

    # Once released, a subsequent invocation acquires the lock cleanly.
    after = subprocess.run(
        ["sh", str(contender_harness)],
        env=env,
        capture_output=True,
        text=True,
        timeout=10,
    )
    assert after.returncode == 0, after.stderr
    assert log_file.read_text(encoding="utf-8").splitlines() == [
        "holder",
        "contender:flock",
    ]
    assert not lock_file.exists()


@pytest.mark.skipif(shutil.which("flock") is None, reason="flock binary not installed")
def test_flock_recovers_immediately_after_sigkill(tmp_path: Path) -> None:
    lock_file = tmp_path / "shipper.lock"
    ready_file = tmp_path / "holder.ready"
    fifo_path = tmp_path / "never_released.fifo"
    log_file = tmp_path / "recovery.log"
    os.mkfifo(fifo_path)

    holder_harness = _make_lock_harness(
        tmp_path,
        f"""
acquire_lock
printf '%s\\n' "${{LOCK_MODE}}" > '{ready_file}'
# Block in shell builtin so SIGKILL kills the only process holding fd 9.
read _unused < '{fifo_path}' || true
""",
    )

    recovery_harness = tmp_path / "recovery_harness.sh"
    script_text = SHIPPER_SCRIPT.read_text(encoding="utf-8")
    func_only = script_text.split('case "${1:-}" in', 1)[0]
    recovery_harness.write_text(
        func_only
        + f"""
acquire_lock
printf 'recovered:%s\\n' "${{LOCK_MODE}}" >> '{log_file}'
""",
        encoding="utf-8",
    )

    env = os.environ.copy()
    env["WATCHDOG_LOCK_FILE"] = str(lock_file)

    holder = subprocess.Popen(
        ["sh", str(holder_harness)],
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        _wait_for_file(ready_file)
        assert ready_file.read_text(encoding="utf-8").strip() == "flock"

        # Abruptly kill the lock holder (bypasses EXIT/INT/TERM traps).
        holder.send_signal(signal.SIGKILL)
        holder.wait(timeout=5)
    finally:
        if holder.poll() is None:
            holder.kill()
            holder.wait(timeout=5)

    # Lockfile still exists on disk because traps could not run on SIGKILL,
    # yet the kernel released the flock immediately so the next run succeeds.
    assert lock_file.exists()

    recovered = subprocess.run(
        ["sh", str(recovery_harness)],
        env=env,
        capture_output=True,
        text=True,
        timeout=10,
    )
    assert recovered.returncode == 0, recovered.stderr
    assert log_file.read_text(encoding="utf-8").splitlines() == ["recovered:flock"]
    assert not lock_file.exists()


@pytest.mark.skipif(shutil.which("flock") is None, reason="flock binary not installed")
def test_flock_end_to_end_push_telemetry_skips_overlap(tmp_path: Path) -> None:
    lock_file = tmp_path / "e2e.lock"
    ready_file = tmp_path / "wget.ready"
    fifo_path = tmp_path / "wget.fifo"
    calls_log = tmp_path / "wget_calls.log"
    os.mkfifo(fifo_path)

    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    for tool_name in ("curl", "wget"):
        fake_tool = bin_dir / tool_name
        fake_tool.write_text(
            f"""#!/bin/sh
case "$*" in
  *--help*)
    echo "--tries"
    exit 0
    ;;
esac
printf '%s\\n' "$*" >> '{calls_log}'
printf 'ready\\n' > '{ready_file}'
read _unused < '{fifo_path}' || true
printf '{{"ok":true}}\\n'
exit 0
""",
            encoding="utf-8",
        )
        fake_tool.chmod(fake_tool.stat().st_mode | stat.S_IXUSR)

    env = os.environ.copy()
    env["PATH"] = f"{bin_dir}:{env.get('PATH', '')}"
    env["WATCHDOG_HOST"] = "192.0.2.1"
    env["WATCHDOG_INGEST_TOKEN"] = "test-token"
    env["WATCHDOG_LOCK_FILE"] = str(lock_file)

    first = subprocess.Popen(
        ["sh", str(SHIPPER_SCRIPT), "--push-telemetry"],
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        _wait_for_file(ready_file)

        # Second invocation while first is pushing must exit 0 immediately without POSTing.
        second = subprocess.run(
            ["sh", str(SHIPPER_SCRIPT), "--push-telemetry"],
            env=env,
            capture_output=True,
            text=True,
            timeout=10,
        )
        assert second.returncode == 0, second.stderr

        with open(fifo_path, "w", encoding="utf-8") as f:
            f.write("done\n")
        _, stderr = first.communicate(timeout=10)
        assert first.returncode == 0, stderr
    finally:
        if first.poll() is None:
            first.kill()
            first.wait(timeout=5)

    calls = calls_log.read_text(encoding="utf-8").splitlines()
    assert len(calls) == 1
    assert "/api/ingest/telemetry" in calls[0]
    assert not lock_file.exists()


def test_mkdir_fallback_prevents_overlap_and_cleans_up(tmp_path: Path) -> None:
    lock_file = tmp_path / "fallback.lock"
    ready_file = tmp_path / "fallback.ready"
    fifo_path = tmp_path / "fallback.fifo"
    log_file = tmp_path / "fallback.log"
    os.mkfifo(fifo_path)

    no_flock_path = _build_path_without_flock(tmp_path)

    holder_harness = _make_lock_harness(
        tmp_path,
        f"""
acquire_lock
printf '%s\\n' "${{LOCK_MODE}}" > '{ready_file}'
printf 'holder\\n' >> '{log_file}'
read _unused < '{fifo_path}' || true
""",
    )

    contender_harness = tmp_path / "fallback_contender.sh"
    script_text = SHIPPER_SCRIPT.read_text(encoding="utf-8")
    func_only = script_text.split('case "${1:-}" in', 1)[0]
    contender_harness.write_text(
        func_only
        + f"""
acquire_lock
printf 'contender:%s\\n' "${{LOCK_MODE}}" >> '{log_file}'
""",
        encoding="utf-8",
    )

    env = {
        "PATH": no_flock_path,
        "WATCHDOG_LOCK_FILE": str(lock_file),
    }

    holder = subprocess.Popen(
        ["/bin/sh", str(holder_harness)],
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        _wait_for_file(ready_file)
        assert ready_file.read_text(encoding="utf-8").strip() == "mkdir"
        assert lock_file.is_dir()

        contender = subprocess.run(
            ["/bin/sh", str(contender_harness)],
            env=env,
            capture_output=True,
            text=True,
            timeout=10,
        )
        assert contender.returncode == 0, contender.stderr
        assert log_file.read_text(encoding="utf-8").splitlines() == ["holder"]
        # Contender must not delete the active holder's lock directory.
        assert lock_file.is_dir()

        with open(fifo_path, "w", encoding="utf-8") as f:
            f.write("go\n")
        _, stderr = holder.communicate(timeout=10)
        assert holder.returncode == 0, stderr
        assert not lock_file.exists()
    finally:
        if holder.poll() is None:
            holder.kill()
            holder.wait(timeout=5)

    # Subsequent run succeeds and cleans up.
    after = subprocess.run(
        ["/bin/sh", str(contender_harness)],
        env=env,
        capture_output=True,
        text=True,
        timeout=10,
    )
    assert after.returncode == 0, after.stderr
    assert log_file.read_text(encoding="utf-8").splitlines() == [
        "holder",
        "contender:mkdir",
    ]
    assert not lock_file.exists()


def test_mkdir_fallback_recovers_stale_lock_by_age_and_preserves_fresh(
    tmp_path: Path,
) -> None:
    lock_file = tmp_path / "stale.lock"
    recover_dir = tmp_path / "stale.lock.recover"
    log_file = tmp_path / "stale.log"
    no_flock_path = _build_path_without_flock(tmp_path)

    harness = _make_lock_harness(
        tmp_path,
        f"""
acquire_lock
printf 'entered:%s\\n' "${{LOCK_MODE}}" >> '{log_file}'
""",
    )

    env = {
        "PATH": no_flock_path,
        "WATCHDOG_LOCK_FILE": str(lock_file),
        "WATCHDOG_LOCK_STALE_MINUTES": "5",
    }

    # 1. Fresh pre-existing lock dir must NOT be stolen.
    lock_file.mkdir()
    fresh_res = subprocess.run(
        ["/bin/sh", str(harness)],
        env=env,
        capture_output=True,
        text=True,
        timeout=10,
    )
    assert fresh_res.returncode == 0, fresh_res.stderr
    assert not log_file.exists()
    assert lock_file.is_dir()

    # 2. Age the lock dir past the stale threshold (10 minutes old) and verify recovery.
    ten_minutes_ago = time.time() - 600
    os.utime(lock_file, (ten_minutes_ago, ten_minutes_ago))

    stale_res = subprocess.run(
        ["/bin/sh", str(harness)],
        env=env,
        capture_output=True,
        text=True,
        timeout=10,
    )
    assert stale_res.returncode == 0, stale_res.stderr
    assert log_file.read_text(encoding="utf-8").splitlines() == ["entered:mkdir"]
    assert not lock_file.exists()
    assert not recover_dir.exists()
