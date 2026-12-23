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
AGENT_CMD="${WATCHDOG_AGENT_CMD:-}"
# Written by run-podman.sh. A handler started by the browser usually has no
# WATCHDOG_ADMIN_TOKEN in its environment, so this file is the fallback.
ADMIN_TOKEN_FILE="${WATCHDOG_DATA_DIR:-$REPO_ROOT/data}/.admin_token"

is_safe_desktop_exec_path() {
  [[ "$1" =~ ^[A-Za-z0-9._/@:+-]+$ ]]
}

install_handler() {
  local data_home="${XDG_DATA_HOME:-$HOME/.local/share}"
  local desktop_dir="$data_home/applications"
  local desktop_file="$desktop_dir/openwrt-explain.desktop"
  mkdir -p "$desktop_dir"

  # xdg-open's generic desktop launcher checks `command -v` on the first word of
  # Exec=, which requires the handler to be executable and unquoted.
  if [[ ! -x "$SCRIPT_PATH" ]]; then
    chmod +x "$SCRIPT_PATH"
  fi

  local exec_path="$SCRIPT_PATH"
  if ! is_safe_desktop_exec_path "$exec_path"; then
    # xdg-open's generic desktop parser (used on Hyprland/Omarchy) does not
    # strip double quotes from Exec=. When the repo path contains spaces or
    # desktop-entry special characters, route through a space-free wrapper.
    local wrapper_dir="$data_home/openwrt-watchdog"
    local wrapper_path="$wrapper_dir/explain-handler.sh"
    mkdir -p "$wrapper_dir"
    local quoted_script
    printf -v quoted_script '%q' "$SCRIPT_PATH"
    cat > "$wrapper_path" <<EOF
#!/usr/bin/env bash
exec ${quoted_script} "\$@"
EOF
    chmod 700 "$wrapper_path"
    if is_safe_desktop_exec_path "$wrapper_path"; then
      exec_path="$wrapper_path"
    else
      exec_path="${SCRIPT_PATH// /\\ }"
    fi
  fi

  cat > "$desktop_file" <<EOF
[Desktop Entry]
Type=Application
Name=OpenWrt Watchdog Explain
Exec=${exec_path} %u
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
  if [[ -n "$AGENT_CMD" ]]; then
    read -r -a parts <<< "$AGENT_CMD"
  fi
  if [[ ${#parts[@]} -eq 0 ]]; then
    if command -v agy >/dev/null 2>&1 || ! command -v omarchy-agent >/dev/null 2>&1; then
      parts=(agy)
    else
      parts=(omarchy-agent)
    fi
  fi

  local bin_name
  bin_name="$(basename "${parts[0]}")"
  if [[ "$bin_name" == "agy" ]]; then
    local has_prompt_flag=0
    local arg
    for arg in "${parts[@]:1}"; do
      case "$arg" in
        -i|--prompt-interactive|--prompt-interactive=*|-p|--print|--print=*|--prompt|--prompt=*)
          has_prompt_flag=1
          break
          ;;
      esac
    done
    if [[ $has_prompt_flag -eq 0 ]]; then
      parts+=(-i)
    fi
  elif [[ "$bin_name" == "omarchy-agent" ]]; then
    local has_inline=0
    local has_prompt_flag=0
    local arg
    for arg in "${parts[@]:1}"; do
      case "$arg" in
        --inline) has_inline=1 ;;
        --prompt) has_prompt_flag=1 ;;
      esac
    done
    if [[ $has_inline -eq 0 ]]; then
      parts+=(--inline)
    fi
    if [[ $has_prompt_flag -eq 0 ]]; then
      parts+=(--prompt)
    fi
  fi

  AGENT_ARGV=("${parts[@]}")
}

launch_detached() {
  if command -v setsid >/dev/null 2>&1; then
    setsid "$@" </dev/null >/dev/null 2>&1 &
  else
    "$@" </dev/null >/dev/null 2>&1 &
  fi
}

PROMPT_FILE=""
LAUNCHED=0

cleanup_prompt_file() {
  if [[ "${LAUNCHED:-0}" -eq 0 && -n "${PROMPT_FILE:-}" && -f "$PROMPT_FILE" ]]; then
    rm -f "$PROMPT_FILE"
  fi
}

handle_uri() {
  local uri="$1"
  umask 077
  PROMPT_FILE="$(mktemp /tmp/openwrt-explain-prompt.XXXXXX.md)"
  LAUNCHED=0
  trap cleanup_prompt_file EXIT

  python3 - "$uri" "$API_BASE" "$PROMPT_FILE" "$REPO_ROOT" "$ADMIN_TOKEN_FILE" <<'PY'
import json, os, re, sys, urllib.error, urllib.parse, urllib.request

uri, api_base, out_path, repo_root, token_file = sys.argv[1:6]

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

# The token stays inside this process: never on a command line, where other local
# users could see it, and never passed on to the agent.
admin_token = os.environ.get("WATCHDOG_ADMIN_TOKEN", "").strip()
if not admin_token:
    try:
        with open(token_file, encoding="utf-8") as f:
            admin_token = f.read().strip()
    except FileNotFoundError:
        pass
    except (OSError, UnicodeDecodeError) as exc:
        sys.exit(f"Cannot read the admin token in {token_file}: {exc}")

headers = {"Content-Type": "application/json", "X-Requested-With": "openwrt-explain-handler"}
if admin_token:
    headers["Authorization"] = f"Bearer {admin_token}"

url = f"{api_base.rstrip('/')}/api/explain/consume"
body = json.dumps({"nonce": nonce, "kind": kind, "target": target}).encode("utf-8")
req = urllib.request.Request(url, data=body, headers=headers, method="POST")

# Ignore http_proxy settings so the token and prompt stay on this computer.
opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
try:
    with opener.open(req, timeout=5) as resp:
        data = json.loads(resp.read().decode("utf-8"))
except urllib.error.HTTPError as exc:
    if exc.code == 401:
        sys.exit(
            "The dashboard rejected the admin token. Put its current token in "
            f"{token_file} (mode 0600), or set WATCHDOG_ADMIN_TOKEN for your desktop session."
        )
    raise

markdown = data.get("markdown", "")
if not markdown:
    sys.exit("Empty markdown prompt returned from API")

if repo_root and not os.path.exists("/app/NETWORK_CONTEXT.md"):
    markdown = markdown.replace("/app/NETWORK_CONTEXT.md", f"{repo_root}/NETWORK_CONTEXT.md")
    markdown = markdown.replace("/app/data/watchdog.db", f"{repo_root}/data/watchdog.db")

with open(out_path, "w", encoding="utf-8") as f:
    f.write(markdown)
PY

  unset WATCHDOG_ADMIN_TOKEN

  local -a AGENT_ARGV=()
  build_agent_argv

  local -a runner_cmd=(
    bash -lc
    # The login shell may load the token again from the user's profile.
    'unset WATCHDOG_ADMIN_TOKEN; cd "$1" && prompt="$(cat "$2")" && rm -f "$2" && shift 2 && "$@" "$prompt"; exec bash'
    _
    "$REPO_ROOT"
    "$PROMPT_FILE"
    "${AGENT_ARGV[@]}"
  )

  LAUNCHED=1
  if command -v xdg-terminal-exec >/dev/null 2>&1; then
    launch_detached xdg-terminal-exec -- "${runner_cmd[@]}"
  elif command -v ghostty >/dev/null 2>&1; then
    launch_detached ghostty -e "${runner_cmd[@]}"
  elif command -v alacritty >/dev/null 2>&1; then
    launch_detached alacritty -e "${runner_cmd[@]}"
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
