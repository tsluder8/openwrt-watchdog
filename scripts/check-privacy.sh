#!/usr/bin/env bash
set -euo pipefail

# Privacy & secret guardrail for public openwrt-watchdog commits and CI.
# Usage:
#   ./scripts/check-privacy.sh --staged              # pre-commit check (staged files + git author)
#   ./scripts/check-privacy.sh --all                 # full tracked-repo audit (CI / manual)
#   ./scripts/check-privacy.sh --commit-msg <file>   # commit-msg hook check

MODE="${1:---all}"
COMMIT_MSG_FILE="${2:-}"
if [[ "$MODE" == "--commit-msg" ]]; then
  if [[ -z "$COMMIT_MSG_FILE" || ! -f "$COMMIT_MSG_FILE" ]]; then
    echo "Usage: $0 --commit-msg <file>" >&2
    exit 2
  fi
elif [[ "$MODE" != "--staged" && "$MODE" != "--all" ]]; then
  echo "Usage: $0 [--staged|--all|--commit-msg <file>]" >&2
  exit 2
fi

REPO_ROOT="$(git rev-parse --show-toplevel)"
cd "$REPO_ROOT"

python3 - "$MODE" "$COMMIT_MSG_FILE" <<'PY'
from __future__ import annotations

import ipaddress
import os
import re
import subprocess
import sys
from pathlib import Path

mode = sys.argv[1]
commit_msg_file = sys.argv[2] if len(sys.argv) > 2 else ""

# 1. Blocked filenames / paths that must never be committed
FORBIDDEN_PATH_RES = [
    re.compile(r"(^|/)data(/|$)"),
    re.compile(r"\.db(-wal|-shm)?$", re.I),
    re.compile(r"(^|/)\.ingest_token$"),
    re.compile(r"(^|/)\.admin_token[^/]*$"),
    re.compile(r"(^|/)\.vapid_keys\.json$"),
    # HTTPS key and certificate, including the key's temporary file
    re.compile(r"(^|/)\.?ingest-tls\.[^/]*$"),
    re.compile(r"(^|/)\.env(\..+)?$"),
    re.compile(r"\.(pem|key|p12|pfx)$", re.I),
    re.compile(r"\.tsbuildinfo$", re.I),
]

# Files exempt from content scanning (lockfiles, icons, this script's regex defs)
SKIP_CONTENT_FILES = {
    "frontend/package-lock.json",
    "backend/uv.lock",
    "scripts/check-privacy.sh",
}
SKIP_EXTENSIONS = {".ico", ".png", ".jpg", ".jpeg", ".webp", ".woff", ".woff2"}

# 2. Content patterns for personal data & secrets
HOME_PATH_RE = re.compile(r"(?:/home/|/Users/|C:\\Users\\)([A-Za-z0-9._-]+)")
ALLOWED_HOME_USERS = {"user", "username", "example", "runner", "root", "ubuntu", "app"}

TAILNET_RE = re.compile(r"\b([a-z0-9-]+\.tail[a-z0-9]+\.ts\.net)\b", re.I)
ALLOWED_TAILNETS = {"watchdog-host.tail12345.ts.net"}

PERSONAL_EMAIL_RE = re.compile(
    r"\b[A-Za-z0-9._%+-]+@(?:gmail|googlemail|yahoo|outlook|hotmail|live|icloud|me|proton|protonmail|fastmail)\.[A-Za-z]{2,}\b",
    re.I,
)

SECRET_RES: list[tuple[str, re.Pattern[str]]] = [
    ("GitHub token", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b")),
    ("GitHub fine-grained PAT", re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b")),
    ("Private key block", re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----")),
    ("Google API key", re.compile(r"\bAIza[0-9A-Za-z_-]{30,}\b")),
    ("AWS access key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("OpenAI/Anthropic API key", re.compile(r"\bsk-(?:proj-|ant-)[A-Za-z0-9_-]{20,}\b")),
    ("Slack webhook URL", re.compile(r"https://hooks\.slack\.com/services/[A-Za-z0-9/_-]{15,}")),
    ("Discord webhook URL", re.compile(r"https://(?:ptb\.|canary\.)?discord(?:app)?\.com/api/webhooks/\d+/[A-Za-z0-9_-]{20,}")),
    (
        "Hardcoded Watchdog token",
        re.compile(
            r"\bWATCHDOG_(?:ADMIN|INGEST|MCP)_TOKEN\s*=\s*['\"]?(?!<|\$|\{|\s|test|dummy|example|changeme|placeholder)[A-Za-z0-9._-]{16,}"
        ),
    ),
]

IPV4_RE = re.compile(r"(?<![0-9.])(\d{1,3}(?:\.\d{1,3}){3})(?![0-9.])")
ALLOWED_PUBLIC_IPS = {
    "1.1.1.1",
    "1.0.0.1",
    "9.9.9.9",
    "8.8.8.8",
    "8.8.4.4",
    "104.16.132.229",  # default WAN probe target (Cloudflare CDN anycast)
    "151.101.1.69",    # default WAN probe target (Fastly anycast)
    "93.184.216.34",  # example.com
}
ALLOWED_PUBLIC_NETS = [
    ipaddress.ip_network("192.0.2.0/24"),     # RFC 5737 TEST-NET-1
    ipaddress.ip_network("198.51.100.0/24"),  # RFC 5737 TEST-NET-2
    ipaddress.ip_network("203.0.113.0/24"),   # RFC 5737 TEST-NET-3
    ipaddress.ip_network("140.82.112.0/20"),  # GitHub example DNS reply in simulator
]


def is_allowed_ip(ip_str: str) -> bool:
    try:
        ip = ipaddress.ip_address(ip_str)
    except ValueError:
        return True  # Not a valid IPv4 (e.g., version number like 24.10.0.1)
    if (
        ip.is_private
        or ip.is_loopback
        or ip.is_unspecified
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
    ):
        return True
    if ip_str in ALLOWED_PUBLIC_IPS:
        return True
    # Common subnet masks (255.x.x.x) or reverse-DNS octets in tests (0.x.x.x / 1.x.x.x)
    first_octet = int(ip_str.split(".")[0])
    if first_octet in (0, 1, 255):
        return True
    return any(ip in net for net in ALLOWED_PUBLIC_NETS)


def get_files() -> list[str]:
    if mode == "--staged":
        out = subprocess.check_output(
            ["git", "diff", "--cached", "--name-only", "--diff-filter=ACMR"],
            text=True,
        )
    else:
        out = subprocess.check_output(["git", "ls-files"], text=True)
    return [line.strip() for line in out.splitlines() if line.strip()]


def read_file_bytes(rel: str) -> bytes:
    if mode == "--staged":
        return subprocess.check_output(["git", "show", f":{rel}"])
    return Path(rel).read_bytes()


def scan_text(label_prefix: str, text: str, *, is_svg: bool = False) -> None:
    for lineno, line in enumerate(text.splitlines(), 1):
        if "privacy-ok" in line:
            continue

        for m in HOME_PATH_RE.finditer(line):
            user = m.group(1).lower()
            if user not in ALLOWED_HOME_USERS:
                violations.append(f"{label_prefix}:{lineno}: personal home path '{m.group(0)}'")

        for m in TAILNET_RE.finditer(line):
            if m.group(1).lower() not in ALLOWED_TAILNETS:
                violations.append(f"{label_prefix}:{lineno}: Tailscale MagicDNS hostname '{m.group(1)}'")

        for m in PERSONAL_EMAIL_RE.finditer(line):
            violations.append(f"{label_prefix}:{lineno}: personal email '{m.group(0)}'")

        for label, rx in SECRET_RES:
            if rx.search(line):
                violations.append(f"{label_prefix}:{lineno}: possible {label}")

        if not is_svg:
            for m in IPV4_RE.finditer(line):
                ip_str = m.group(1)
                if not is_allowed_ip(ip_str):
                    violations.append(
                        f"{label_prefix}:{lineno}: non-private/non-example IPv4 '{ip_str}' "
                        "(use RFC 5737 192.0.2.x / 198.51.100.x / 203.0.113.x or add '# privacy-ok')"
                    )


violations: list[str] = []

if mode == "--commit-msg":
    raw_lines = Path(commit_msg_file).read_text(encoding="utf-8", errors="replace").splitlines()
    msg_lines: list[str] = []
    for line in raw_lines:
        if line.startswith("# ------------------------ >8 ------------------------"):
            break
        if line.lstrip().startswith("#"):
            msg_lines.append("")
            continue
        msg_lines.append(line)
    scan_text("commit-msg", "\n".join(msg_lines))
    if violations:
        print("Privacy/secret guardrail FAILED on commit message:", file=sys.stderr)
        for v in violations:
            print(f"  - {v}", file=sys.stderr)
        sys.exit(1)
    print("Privacy/secret guardrail passed (commit message checked).")
    sys.exit(0)

# Author email check on staged commits
if mode == "--staged":
    try:
        ident = subprocess.check_output(["git", "var", "GIT_AUTHOR_IDENT"], text=True).strip()
        m = re.search(r"<([^>]+)>", ident)
        if m:
            email = m.group(1)
            if PERSONAL_EMAIL_RE.search(email):
                violations.append(
                    f"[git author] Personal email '{email}' detected. "
                    "Set a noreply address: git config user.email '<id>+<user>@users.noreply.github.com'"
                )
    except subprocess.CalledProcessError:
        pass

files = get_files()
for rel in files:
    for rx in FORBIDDEN_PATH_RES:
        if rx.search(rel):
            violations.append(f"[forbidden path] {rel}")
            break

    if rel in SKIP_CONTENT_FILES or Path(rel).suffix.lower() in SKIP_EXTENSIONS:
        continue

    try:
        raw = read_file_bytes(rel)
    except Exception:
        continue

    if b"\x00" in raw[:4096]:
        continue

    text = raw.decode("utf-8", errors="replace")
    scan_text(rel, text, is_svg=rel.endswith(".svg"))

if violations:
    print("Privacy/secret guardrail FAILED:", file=sys.stderr)
    for v in violations:
        print(f"  - {v}", file=sys.stderr)
    sys.exit(1)

print(f"Privacy/secret guardrail passed ({len(files)} file(s) checked in {mode} mode).")
PY
