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

handle_uri() {
  local uri="$1"
  local prompt_file="/tmp/openwrt-explain-prompt.md"

  python3 - "$uri" "$API_BASE" "$prompt_file" <<'PY'
import json, sys, urllib.parse, urllib.request

uri, api_base, out_path = sys.argv[1], sys.argv[2], sys.argv[3]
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

with open(out_path, "w", encoding="utf-8") as f:
    f.write(data.get("markdown", ""))
PY

  local launch_cmd="cd '$REPO_ROOT' && $AGENT_CMD \"\$(cat '$prompt_file')\""
  if command -v xdg-terminal-exec >/dev/null 2>&1; then
    xdg-terminal-exec bash -lc "$launch_cmd; exec bash" &
  elif command -v ghostty >/dev/null 2>&1; then
    ghostty -e bash -lc "$launch_cmd; exec bash" &
  elif command -v alacritty >/dev/null 2>&1; then
    alacritty -e bash -lc "$launch_cmd; exec bash" &
  else
    bash -lc "$launch_cmd"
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
