"""``scripts/show-admin-token.sh``, run against stub clipboard tools."""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parents[2] / "scripts" / "show-admin-token.sh"
TOKEN = "test-admin-token-file"


class Runner:
    def __init__(self, tmp_path: Path) -> None:
        self.data = tmp_path / "data"
        self.data.mkdir()
        self.token_file = self.data / ".admin_token"
        self.token_file.write_text(TOKEN + "\n", encoding="utf-8")
        self.copied = tmp_path / "copied"
        self.args = tmp_path / "args"
        self.bin = tmp_path / "bin"
        self.bin.mkdir()
        for tool in ("bash", "cat", "dirname"):
            resolved = shutil.which(tool)
            assert resolved, tool
            (self.bin / tool).symlink_to(resolved)

    def stub(self, name: str, *, help_text: str = "", exit_code: int = 0) -> None:
        path = self.bin / name
        path.write_text(
            "#!/usr/bin/env bash\n"
            f'if [[ "${{1:-}}" == --help ]]; then echo "{help_text}"; exit 0; fi\n'
            f'echo "{name} $*" > "{self.args}"\n'
            f'cat > "{self.copied}"\n'
            f"exit {exit_code}\n",
            encoding="utf-8",
        )
        path.chmod(0o755)

    def run(self, *args: str, **env: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [str(SCRIPT), *args],
            env={"PATH": str(self.bin), "WATCHDOG_DATA_DIR": str(self.data), **env},
            capture_output=True,
            text=True,
            timeout=20,
        )


@pytest.fixture
def runner(tmp_path: Path) -> Runner:
    return Runner(tmp_path)


def test_prints_only_the_token(runner: Runner) -> None:
    result = runner.run()
    assert (result.returncode, result.stdout, result.stderr) == (0, TOKEN + "\n", "")


def test_own_token_wins_over_the_file(runner: Runner) -> None:
    assert runner.run(WATCHDOG_ADMIN_TOKEN=" own-token ").stdout == "own-token\n"
    assert runner.run(WATCHDOG_ADMIN_TOKEN="  ").stdout == TOKEN + "\n"


@pytest.mark.parametrize("content", [None, " \n"])
def test_explains_a_missing_or_empty_file(runner: Runner, content: str | None) -> None:
    if content is None:
        runner.token_file.unlink()
    else:
        runner.token_file.write_text(content, encoding="utf-8")
    result = runner.run()
    assert result.returncode == 1
    assert result.stdout == ""
    assert str(runner.token_file) in result.stderr


@pytest.mark.parametrize("args", [("--qr",), ("--copy", "extra")])
def test_refuses_unknown_arguments(runner: Runner, args: tuple[str, ...]) -> None:
    result = runner.run(*args)
    assert result.returncode == 2
    assert TOKEN not in result.stdout + result.stderr


@pytest.mark.parametrize(
    ("tool", "help_text", "env", "command", "warns"),
    [
        ("wl-copy", "--sensitive", {"WAYLAND_DISPLAY": "x"}, "wl-copy --sensitive", False),
        ("wl-copy", "--paste-once", {"WAYLAND_DISPLAY": "x"}, "wl-copy", True),
        ("xclip", "", {"DISPLAY": ":0"}, "xclip -selection clipboard", True),
        ("xsel", "", {"DISPLAY": ":0"}, "xsel --clipboard --input", True),
        ("pbcopy", "", {}, "pbcopy", True),
    ],
)
def test_copies_without_showing(
    runner: Runner,
    tool: str,
    help_text: str,
    env: dict[str, str],
    command: str,
    warns: bool,
) -> None:
    runner.stub(tool, help_text=help_text)
    result = runner.run("--copy", **env)
    assert result.returncode == 0, result.stderr
    assert runner.copied.read_text(encoding="utf-8") == TOKEN
    assert runner.args.read_text(encoding="utf-8").strip() == command
    assert TOKEN not in result.stdout + result.stderr
    assert ("clipboard history" in result.stdout) is warns


def test_copy_reports_failure(runner: Runner) -> None:
    # Installed, but there is no desktop session, for example over SSH.
    runner.stub("wl-copy")
    result = runner.run("--copy")
    assert result.returncode == 1
    assert "without --copy" in result.stderr

    runner.stub("wl-copy", exit_code=1)
    result = runner.run("--copy", WAYLAND_DISPLAY="x")
    assert result.returncode == 1
    assert "Copied" not in result.stdout
    assert TOKEN not in result.stdout + result.stderr
