#!/usr/bin/env bash
# Show the dashboard's admin token, or copy it to the clipboard.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
TOKEN_FILE="${WATCHDOG_DATA_DIR:-$REPO_ROOT/data}/.admin_token"

usage() {
  cat <<'EOF'
Usage: ./scripts/show-admin-token.sh [--copy]

Shows the token for signing in to the dashboard. Treat it like a password.

  --copy   Copy it to the clipboard instead of showing it
EOF
}

die() {
  printf 'ERROR: %s\n' "$@" >&2
  exit 1
}

COPY=0
case "${1:-}" in
  "") ;;
  --copy) COPY=1 ;;
  -h | --help) usage; exit 0 ;;
  *) usage >&2; exit 2 ;;
esac
if (( $# > 1 )); then usage >&2; exit 2; fi

# Same order as run-podman.sh: your own token wins over the file.
TOKEN="${WATCHDOG_ADMIN_TOKEN:-}"
if [[ -z "${TOKEN//[[:space:]]/}" ]]; then
  if [[ ! -e "$TOKEN_FILE" ]]; then
    die "There is no admin token in $TOKEN_FILE." \
      "If the dashboard asks for one, you set it yourself with WATCHDOG_ADMIN_TOKEN, or your data folder is somewhere else (set WATCHDOG_DATA_DIR)."
  fi
  [[ -r "$TOKEN_FILE" ]] || die "Cannot read $TOKEN_FILE. Run this as the user who runs Watchdog."
  TOKEN="$(< "$TOKEN_FILE")"
fi
TOKEN="${TOKEN#"${TOKEN%%[![:space:]]*}"}"
TOKEN="${TOKEN%"${TOKEN##*[![:space:]]}"}"
[[ -n "$TOKEN" ]] || die "$TOKEN_FILE is empty. Run ./scripts/run-podman.sh to create a token."

if (( ! COPY )); then
  printf '%s\n' "$TOKEN"
  exit 0
fi

# The token goes through stdin, because other users can see command lines.
HIDDEN=0
if [[ -n "${WAYLAND_DISPLAY:-}" ]] && command -v wl-copy >/dev/null 2>&1; then
  CLIPBOARD=(wl-copy)
  # Asks clipboard history tools to skip it. Older versions do not have this.
  if [[ "$(wl-copy --help 2>&1 || true)" == *--sensitive* ]]; then
    CLIPBOARD+=(--sensitive)
    HIDDEN=1
  fi
elif [[ -n "${DISPLAY:-}" ]] && command -v xclip >/dev/null 2>&1; then
  CLIPBOARD=(xclip -selection clipboard)
elif [[ -n "${DISPLAY:-}" ]] && command -v xsel >/dev/null 2>&1; then
  CLIPBOARD=(xsel --clipboard --input)
elif command -v pbcopy >/dev/null 2>&1; then
  CLIPBOARD=(pbcopy)
else
  die "No clipboard found. Install wl-clipboard or xclip, or run this without --copy."
fi

printf '%s' "$TOKEN" | "${CLIPBOARD[@]}" >/dev/null \
  || die "Could not copy the token. Run this without --copy to show it."

echo "Copied the admin token. Paste it into the dashboard's sign-in page."
if (( ! HIDDEN )); then
  echo "If you use a clipboard history, delete the token from it afterwards."
fi
