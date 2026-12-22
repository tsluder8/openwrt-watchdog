#!/usr/bin/env bash
# Optional Omarchy host URI handler for `openwrt-explain://investigate?...`
#
# Install:
#   ./scripts/omarchy-explain-handler.sh --install
#
# When invoked by the browser, validates the URI and one-time launch nonce against
# the local Watchdog API, fetches the sanitized Markdown investigation prompt, and
# launches your default agent in a terminal inside this repo.

set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SCRIPT_PATH="$REPO_ROOT/scripts/omarchy-explain-handler.sh"
API_BASE="${WATCHDOG_API_BASE_URL:-http://127.0.0.1:8080}"
AGENT_CMD="${WATCHDOG_AGENT_CMD:-agy}"
ADMIN_TOKEN="${WATCHDOG_ADMIN_TOKEN:-}"

install_handler() {
  local desktop_dir="$HOME/.local/share/applications"
  local desktop_file="$desktop_dir/openwrt-explain.desktop"
  mkdir -p "$desktop_dir"
  cat > "$desktop_file" <<EOF
[Desktop Entry]
Type=Application
Name=OpenWrt Watchdog Explain
Exec="${SCRIPT_PATH}" %u
Terminal=false
NoDisplay=true
MimeType=x-scheme-handler/openwrt-explain;
EOF
  xdg-mime default openwrt-explain.desktop x-scheme-handler/openwrt-explain
  update-desktop-database "$desktop_dir" 2>/dev/null || true
  echo "Installed openwrt-explain:// handler -> $desktop_file"
}

build_agent_argv() {
  local -a parts=()
  read -r -a parts <<< "$AGENT_CMD"
  if [[ ${#parts[@]} -eq 0 ]]; then
    parts=(agy)
  fi

  local bin_name
  bin_name="$(basename "${parts[0]}")"
  if [[ "$bin_name" == "agy" ]]; then
    local has_prompt_flag=0
    local arg
    for arg in "${parts[@]:1}"; do
      case "$arg" in
        -i|--prompt-interactive|-p|--print|--prompt)
          has_prompt_flag=1
          break
          ;;
      esac
    done
    if [[ $has_prompt_flag -eq 0 ]]; then
      parts+=(-i)
    fi
  fi

  AGENT_ARGV=("${parts[@]}")
}

handle_uri() {
  local uri="$1"
  local prompt_file
  umask 077
  prompt_file="$(mktemp /tmp/openwrt-explain-prompt.XXXXXX.md)"
  local launched=0
  cleanup() {
    if [[ $launched -eq 0 && -f "$prompt_file" ]]; then
      rm -f "$prompt_file"
    fi
  }
  trap cleanup EXIT

  python3 - "$uri" "$API_BASE" "$prompt_file" "$REPO_ROOT" "$ADMIN_TOKEN" <<'PY'
import json, os, re, sys, urllib.parse, urllib.request

uri, api_base, out_path, repo_root, admin_token = sys.argv[1:6]

base_parsed = urllib.parse.urlparse(api_base)
if base_parsed.scheme not in ("http", "https") or base_parsed.hostname not in (
    "127.0.0.1",
    "localhost",
    "::1",
):
    sys.exit("Refusing non-local WATCHDOG_API_BASE_URL")

parsed = urllib.parse.urlparse(uri)
if parsed.scheme != "openwrt-explain" or parsed.netloc != "investigate":
    sys.exit("Invalid openwrt-explain URI")

qs = urllib.parse.parse_qs(parsed.query, strict_parsing=False)
kind = (qs.get("type") or [""])[0]
target = (qs.get("id") or [""])[0]
nonce = (qs.get("nonce") or [""])[0]

if kind not in ("alert", "device", "log", "slice"):
    sys.exit(f"Unsupported explain type: {kind!r}")

if kind in ("alert", "log") and not re.fullmatch(r"\d+", target):
    sys.exit("Invalid numeric target ID")
elif kind == "device" and not re.fullmatch(r"[0-9a-fA-F]{2}(:[0-9a-fA-F]{2}){5}", target):
    sys.exit("Invalid device MAC address")
elif kind == "slice" and target != "filtered":
    sys.exit("Invalid slice target")

if not re.fullmatch(r"[A-Za-z0-9_-]{16,128}", nonce):
    sys.exit("Missing or invalid one-time launch nonce (click Launch from the local dashboard)")

headers = {"Content-Type": "application/json", "X-Requested-With": "openwrt-explain-handler"}
if admin_token:
    headers["Authorization"] = f"Bearer {admin_token}"

url = f"{api_base.rstrip('/')}/api/explain/consume"
body = json.dumps({"nonce": nonce, "kind": kind, "target": target}).encode("utf-8")
req = urllib.request.Request(url, data=body, headers=headers, method="POST")

with urllib.request.urlopen(req, timeout=5) as resp:
    data = json.loads(resp.read().decode("utf-8"))

markdown = data.get("markdown", "")
if not markdown:
    sys.exit("Empty markdown prompt returned from API")

if repo_root and not os.path.exists("/app/NETWORK_CONTEXT.md"):
    markdown = markdown.replace("/app/NETWORK_CONTEXT.md", f"{repo_root}/NETWORK_CONTEXT.md")
    markdown = markdown.replace("/app/data/watchdog.db", f"{repo_root}/data/watchdog.db")

with open(out_path, "w", encoding="utf-8") as f:
    f.write(markdown)
PY

  local -a AGENT_ARGV=()
  build_agent_argv

  local -a runner_cmd=(
    bash -lc
    'cd "$1" && prompt="$(cat "$2")" && rm -f "$2" && shift 2 && "$@" "$prompt"; exec bash'
    _
    "$REPO_ROOT"
    "$prompt_file"
    "${AGENT_ARGV[@]}"
  )

  launched=1
  if command -v xdg-terminal-exec >/dev/null 2>&1; then
    xdg-terminal-exec "${runner_cmd[@]}" &
  elif command -v ghostty >/dev/null 2>&1; then
    ghostty -e "${runner_cmd[@]}" &
  elif command -v alacritty >/dev/null 2>&1; then
    alacritty -e "${runner_cmd[@]}" &
  else
    "${runner_cmd[@]}"
  fi
}

case "${1:-}" in
  --install) install_handler ;;
  openwrt-explain://*) handle_uri "$1" ;;
  *)
    echo "Usage: $0 [--install | openwrt-explain://investigate?...]"
    exit 1
    ;;
esac
