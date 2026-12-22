#!/usr/bin/env bash
# Optional Omarchy host URI handler for `openwrt-explain://investigate?...`
#
# Install:
#   ./scripts/omarchy-explain-handler.sh --install
#
# When invoked by the browser, fetches the Markdown investigation prompt from the
# local Watchdog API and launches your default agent in a terminal inside this repo.

set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SCRIPT_PATH="$REPO_ROOT/scripts/omarchy-explain-handler.sh"
API_BASE="${WATCHDOG_API_BASE_URL:-http://localhost:8080}"
AGENT_CMD="${WATCHDOG_AGENT_CMD:-agy}"

install_handler() {
  local desktop_dir="$HOME/.local/share/applications"
  local desktop_file="$desktop_dir/openwrt-explain.desktop"
  mkdir -p "$desktop_dir"
  cat > "$desktop_file" <<EOF
[Desktop Entry]
Type=Application
Name=OpenWrt Watchdog Explain
Exec=${SCRIPT_PATH} %u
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
  prompt_file="$(mktemp /tmp/openwrt-explain-prompt.XXXXXX.md)"

  python3 - "$uri" "$API_BASE" "$prompt_file" "$REPO_ROOT" <<'PY'
import json, os, sys, urllib.parse, urllib.request

uri, api_base, out_path, repo_root = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4]
parsed = urllib.parse.urlparse(uri)
qs = urllib.parse.parse_qs(parsed.query)
kind = (qs.get("type") or ["alert"])[0]
target = (qs.get("id") or [""])[0]

if kind == "alert":
    url = f"{api_base}/api/alerts/{urllib.parse.quote(target)}/explain"
    req = urllib.request.Request(url)
elif kind == "device":
    url = f"{api_base}/api/devices/{urllib.parse.quote(target)}/explain"
    req = urllib.request.Request(url)
elif kind == "log":
    url = f"{api_base}/api/logs/{urllib.parse.quote(target)}/explain"
    req = urllib.request.Request(url)
else:
    url = f"{api_base}/api/logs/explain"
    req = urllib.request.Request(
        url,
        data=json.dumps({"limit": 50}).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )

with urllib.request.urlopen(req, timeout=5) as resp:
    data = json.loads(resp.read().decode("utf-8"))

markdown = data.get("markdown", "")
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
