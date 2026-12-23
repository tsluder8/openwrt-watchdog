"""One version everywhere, and release tags that must match it."""

from __future__ import annotations

import importlib.util
import tomllib
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app.config import Settings
from app.main import create_app
from app.mcp import MCP_SERVER_VERSION
from app.version import __version__

ROOT = Path(__file__).resolve().parents[2]
_spec = importlib.util.spec_from_file_location(
    "release_notes", ROOT / "scripts" / "release-notes.py"
)
_module = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_module)
release_notes = _module.release_notes


def _repo(root: Path, *, version: str = "1.2.3", locked: str = "1.2.3", notes: str) -> Path:
    (root / "backend").mkdir()
    (root / "backend/pyproject.toml").write_text(f'[project]\nversion = "{version}"\n')
    (root / "backend/uv.lock").write_text(
        f'[[package]]\nname = "openwrt-watchdog-backend"\nversion = "{locked}"\n'
    )
    (root / "CHANGELOG.md").write_text(notes)
    return root


NOTES = "# Changelog\n\n## 1.2.3 - 2026-01-31\n\n- New thing\n\n## 1.2.2 - 2026-01-01\n\n- Old thing\n"


def test_app_reports_the_project_version(tmp_path):
    project = tomllib.loads((ROOT / "backend/pyproject.toml").read_text("utf-8"))
    assert __version__ == MCP_SERVER_VERSION == project["project"]["version"]
    app = create_app(
        Settings(
            db_path=tmp_path / "watchdog.db",
            syslog_host="127.0.0.1",
            syslog_port=0,
            enable_syslog=False,
            retention_days=14,
            repo_root=tmp_path,
            frontend_dist=tmp_path / "dist",
            api_base_url="http://127.0.0.1:8080",
            webhook_url="",
        )
    )
    assert app.version == __version__
    with TestClient(app) as client:
        assert client.get("/api/health").json()["version"] == __version__


def test_lockfile_matches_the_project_version():
    lock = tomllib.loads((ROOT / "backend/uv.lock").read_text("utf-8"))
    locked = [p["version"] for p in lock["package"] if p["name"] == _module.PACKAGE]
    assert locked == [__version__], "run 'uv lock' in backend/"


def test_release_notes_returns_only_the_tagged_section(tmp_path):
    assert release_notes("v1.2.3", _repo(tmp_path, notes=NOTES)) == "- New thing"


@pytest.mark.parametrize(
    ("tag", "overrides", "message"),
    [
        ("1.2.3", {}, "must look like"),
        ("v1.2.3-rc1", {}, "must look like"),
        ("v1.2.2", {}, "does not match"),
        ("v1.2.3", {"locked": "1.2.2"}, "uv.lock"),
        ("v1.2.3", {"notes": "# Changelog\n\n## Unreleased\n\n- x\n"}, "no dated notes"),
        ("v1.2.3", {"notes": "## 1.2.3 - 2026-01-31\n\n## 1.2.2 - 2026-01-01\n\n- x\n"}, "no dated notes"),
    ],
)
def test_release_notes_rejects_tags_that_are_not_ready(tmp_path, tag, overrides, message):
    with pytest.raises(ValueError, match=message):
        release_notes(tag, _repo(tmp_path, **{"notes": NOTES, **overrides}))
