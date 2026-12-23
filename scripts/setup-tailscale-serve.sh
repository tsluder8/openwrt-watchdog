#!/usr/bin/env bash
set -euo pipefail

# Expose OpenWrt Network Watchdog over Tailscale Serve (tailnet-only HTTPS,
# never public Tailscale Funnel) while 127.0.0.1:8080 remains loopback-only.
# Existing handlers on the chosen port are only replaced with --force.

TS_PORT="${WATCHDOG_TAILSCALE_PORT:-443}"
HTTP_PORT="${WATCHDOG_HTTP_PORT:-8080}"
MODE="apply"
FORCE=0

usage() {
  cat <<'EOF'
Usage: scripts/setup-tailscale-serve.sh [--apply | --status | --off] [--force]

Options:
  --apply   Configure Tailscale Serve for the dashboard (default)
  --status  Show current Tailscale Serve status and dashboard URL
  --off     Disable only the dashboard's Tailscale Serve port (leaves other ports untouched)
  --force   Overwrite an existing handler on WATCHDOG_TAILSCALE_PORT
  -h, --help

Environment variables:
  WATCHDOG_TAILSCALE_PORT  Tailscale HTTPS port to serve on (default: 443)
  WATCHDOG_HTTP_PORT       Local loopback dashboard port (default: 8080)
  WATCHDOG_ALLOW_UNAUTHENTICATED_PROXY
                           1 = expose the dashboard even if it does not require
                           sign-in (only for a tailnet nobody else uses)
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --apply)  MODE="apply"; shift ;;
    --status) MODE="status"; shift ;;
    --off)    MODE="off"; shift ;;
    --force)  FORCE=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *)
      echo "ERROR: Unknown argument: $1" >&2
      usage >&2
      exit 1
      ;;
  esac
done

validate_port() {
  local name="$1" val="$2"
  if [[ ! "$val" =~ ^[0-9]+$ ]] || (( val < 1 || val > 65535 )); then
    echo "ERROR: ${name} must be a valid TCP port (1-65535), got '${val}'." >&2
    exit 1
  fi
}

validate_port "WATCHDOG_TAILSCALE_PORT" "$TS_PORT"
validate_port "WATCHDOG_HTTP_PORT" "$HTTP_PORT"

if ! command -v tailscale >/dev/null 2>&1; then
  echo "ERROR: 'tailscale' CLI not found in PATH." >&2
  exit 1
fi
if ! command -v python3 >/dev/null 2>&1; then
  echo "ERROR: 'python3' is required to inspect Tailscale JSON status." >&2
  exit 1
fi

TS_STATUS_JSON="$(tailscale status --json)"
DNS_NAME="$(
  python3 -c '
import json, sys
data = json.load(sys.stdin)
state = data.get("BackendState", "")
if state != "Running":
    print(f"ERROR: Tailscale BackendState is {state!r} (expected Running).", file=sys.stderr)
    sys.exit(1)
dns = (data.get("Self", {}).get("DNSName") or "").rstrip(".")
if not dns:
    print("ERROR: Tailscale MagicDNS name is empty; enable MagicDNS in your tailnet.", file=sys.stderr)
    sys.exit(1)
cert_domains = [d.rstrip(".") for d in (data.get("CertDomains") or [])]
if dns not in cert_domains:
    print(f"ERROR: HTTPS certificates are not enabled for {dns} (CertDomains={cert_domains}). Enable HTTPS in Tailscale admin console.", file=sys.stderr)
    sys.exit(1)
print(dns)
' <<< "$TS_STATUS_JSON"
)"

if [[ "$TS_PORT" == "443" ]]; then
  ORIGIN="https://${DNS_NAME}"
else
  ORIGIN="https://${DNS_NAME}:${TS_PORT}"
fi
TARGET="http://127.0.0.1:${HTTP_PORT}"

if [[ "$MODE" == "status" ]]; then
  echo "==> Expected dashboard tailnet URL: ${ORIGIN} -> ${TARGET}"
  echo "==> Current Tailscale Serve config:"
  tailscale serve status
  exit 0
fi

if [[ "$MODE" == "off" ]]; then
  echo "==> Disabling Tailscale Serve on HTTPS port ${TS_PORT} (leaving all other ports untouched)..."
  tailscale serve --https="${TS_PORT}" off
  echo "==> Updated Tailscale Serve config:"
  tailscale serve status
  exit 0
fi

# Ask the running dashboard, not this shell's environment: only the dashboard
# knows whether sign-in is really on.
dashboard_auth_state() {
  python3 -c '
import json, sys, urllib.request

opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
try:
    with opener.open(sys.argv[1] + "/api/health", timeout=5) as resp:
        enabled = json.load(resp)["admin_auth_enabled"]
except Exception:
    print("unknown")
else:
    print("on" if enabled is True else "off")
' "$TARGET"
}

if [[ "${WATCHDOG_ALLOW_UNAUTHENTICATED_PROXY:-0}" == "1" ]]; then
  echo "WARNING: WATCHDOG_ALLOW_UNAUTHENTICATED_PROXY=1: skipping the sign-in check. Without sign-in," >&2
  echo "         everyone on your tailnet who can reach ${ORIGIN} can read and change everything." >&2
else
  AUTH_STATE="$(dashboard_auth_state)"
  if [[ "$AUTH_STATE" != "on" ]]; then
    if [[ "$AUTH_STATE" == "off" ]]; then
      echo "ERROR: The dashboard at ${TARGET} does not require sign-in, so it was not exposed." >&2
    else
      echo "ERROR: Could not confirm that the dashboard at ${TARGET} requires sign-in, so it was not exposed. Is it running?" >&2
    fi
    cat >&2 <<EOF
Start it with its tailnet address, together with your other settings. This
creates an admin token if you do not have one, and tells you where it is:
  WATCHDOG_CORS_ORIGINS="${ORIGIN}" ./scripts/run-podman.sh
Then run this script again.

If Tailscale Serve was already on, it still is. Turn it off with --off.
To expose the dashboard without sign-in on a tailnet only you use, set
WATCHDOG_ALLOW_UNAUTHENTICATED_PROXY=1 for both scripts.
EOF
    exit 1
  fi
fi

SERVE_JSON="$(tailscale serve status --json 2>/dev/null || echo '{}')"
python3 -c '
import json, sys

dns_name, ts_port, http_port, force = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4] == "1"
raw = sys.stdin.read().strip() or "{}"
cfg = json.loads(raw)
web = cfg.get("Web") or {}
host_port = f"{dns_name}:{ts_port}"
entry = web.get(host_port)
if entry:
    handlers = entry.get("Handlers") or {}
    allowed_targets = {
        f"http://127.0.0.1:{http_port}",
        f"http://localhost:{http_port}",
    }
    root_handler = handlers.get("/") or {}
    proxy = root_handler.get("Proxy")
    if len(handlers) == 1 and proxy in allowed_targets:
        print(f"==> Tailscale Serve already maps https://{host_port}/ -> {proxy}")
        sys.exit(0)
    if not force:
        print(
            f"ERROR: Tailscale Serve port {ts_port} on {dns_name} is already in use: {json.dumps(handlers)}\n"
            f"Choose another WATCHDOG_TAILSCALE_PORT or re-run with --force to overwrite.",
            file=sys.stderr,
        )
        sys.exit(1)
' "$DNS_NAME" "$TS_PORT" "$HTTP_PORT" "$FORCE" <<< "$SERVE_JSON"

echo "==> Configuring Tailscale Serve (tailnet-only HTTPS): ${ORIGIN} -> ${TARGET}"
tailscale serve --bg --https="${TS_PORT}" "${TARGET}"

echo ""
echo "==> Active Tailscale Serve config:"
tailscale serve status
echo ""
echo "==> Phone / Tailnet URL:       ${ORIGIN}"
echo "==> Required container origin: WATCHDOG_CORS_ORIGINS=\"${ORIGIN}\""
echo "    (Pass WATCHDOG_CORS_ORIGINS to scripts/run-podman.sh so POST/PATCH/DELETE"
echo "     mutations pass CSRF Origin checks behind Tailscale Serve.)"
