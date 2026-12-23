#!/usr/bin/env python3
"""Check that a release tag is ready and print its notes from CHANGELOG.md.

Usage: python3 scripts/release-notes.py v1.2.3
"""

from __future__ import annotations

import re
import sys
import tomllib
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
PACKAGE = "openwrt-watchdog-backend"


def release_notes(tag: str, root: Path = REPO_ROOT) -> str:
    """Return the changelog section for ``tag``, or raise ``ValueError``."""
    if not re.fullmatch(r"v\d+\.\d+\.\d+", tag):
        raise ValueError(f"tag {tag!r} must look like v1.2.3")
    wanted = tag[1:]

    project = tomllib.loads((root / "backend/pyproject.toml").read_text("utf-8"))
    version = project["project"]["version"]
    if version != wanted:
        raise ValueError(f"tag {tag} does not match version {version} in pyproject.toml")

    lock = tomllib.loads((root / "backend/uv.lock").read_text("utf-8"))
    locked = next(p["version"] for p in lock["package"] if p["name"] == PACKAGE)
    if locked != wanted:
        raise ValueError(f"uv.lock has version {locked}; run 'uv lock' in backend/")

    changelog = (root / "CHANGELOG.md").read_text("utf-8")
    # Headings look like: ## 1.2.3 - 2026-01-31
    section = re.search(
        rf"^## {re.escape(wanted)} - \d{{4}}-\d{{2}}-\d{{2}}[ \t]*\n(.*?)(?=^## |\Z)",
        changelog,
        re.MULTILINE | re.DOTALL,
    )
    if section is None or not section.group(1).strip():
        raise ValueError(f"CHANGELOG.md has no dated notes for {wanted}")
    return section.group(1).strip()


def main() -> int:
    if len(sys.argv) != 2:
        print(__doc__, file=sys.stderr)
        return 2
    try:
        print(release_notes(sys.argv[1]))
    except ValueError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
