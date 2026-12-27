#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
IMAGE_NAME="openwrt-watchdog:latest"
USE_PREBUILT_IMAGE=0
if [[ -n "${WATCHDOG_IMAGE:-}" ]]; then
  if [[ "$WATCHDOG_IMAGE" =~ [[:space:]] || "$WATCHDOG_IMAGE" == -* ]]; then
    echo "ERROR: WATCHDOG_IMAGE must be an image reference without spaces (got '${WATCHDOG_IMAGE}')." >&2
    exit 1
  fi
  IMAGE_NAME="$WATCHDOG_IMAGE"
  USE_PREBUILT_IMAGE=1
fi
CONTAINER_NAME="openwrt-watchdog"
HTTP_BIND="${WATCHDOG_HTTP_BIND:-127.0.0.1}"
HTTP_PORT="${WATCHDOG_HTTP_PORT:-8080}"
INGEST_PORT="${WATCHDOG_INGEST_PORT:-8081}"
INGEST_TLS_PORT="${WATCHDOG_INGEST_TLS_PORT:-8443}"  # 0 = off
SYSLOG_PORT="${WATCHDOG_SYSLOG_PORT:-5514}"
DATA_DIR="${WATCHDOG_DATA_DIR:-$REPO_ROOT/data}"
TOKEN_FILE="$DATA_DIR/.ingest_token"
ADMIN_TOKEN_FILE="$DATA_DIR/.admin_token"
PLAIN_INGEST_FILE="$DATA_DIR/.plain_ingest"
# 1 = let a proxied dashboard on a loopback bind run without sign-in.
ALLOW_UNAUTHENTICATED_PROXY="${WATCHDOG_ALLOW_UNAUTHENTICATED_PROXY:-0}"
# Start the container from the user's systemd session so conmon is not tied to
# the invoking shell/terminal/agent scope (auto | 1 | 0).
USE_SYSTEMD="${WATCHDOG_USE_SYSTEMD:-auto}"
SYSTEMD_UNIT="${WATCHDOG_SYSTEMD_UNIT:-openwrt-watchdog-container}"

if [[ ! "$INGEST_TLS_PORT" =~ ^(0|[1-9][0-9]{0,4})$ ]] || (( INGEST_TLS_PORT > 65535 )); then
  echo "ERROR: WATCHDOG_INGEST_TLS_PORT must be a port number, or 0 to turn it off (got '${INGEST_TLS_PORT}')." >&2
  exit 1
fi

# 1 = also accept unencrypted uploads and logs, 0 = close both plain ports. Open is the default,
# although new installs do not need them: closing them would cut off a router in plain mode.
# Unlike other settings, this one is remembered: forgetting it would reopen the ports.
PLAIN_INGEST="${WATCHDOG_PLAIN_INGEST:-}"
if [[ -n "$PLAIN_INGEST" ]]; then
  PLAIN_INGEST_SOURCE="set with WATCHDOG_PLAIN_INGEST"
  if [[ "$PLAIN_INGEST" != "0" && "$PLAIN_INGEST" != "1" ]]; then
    echo "ERROR: WATCHDOG_PLAIN_INGEST must be 1 (open) or 0 (closed) (got '${PLAIN_INGEST}')." >&2
    exit 1
  fi
elif [[ -e "$PLAIN_INGEST_FILE" || -L "$PLAIN_INGEST_FILE" ]]; then
  PLAIN_INGEST_SOURCE="remembered in $PLAIN_INGEST_FILE"
  if [[ -f "$PLAIN_INGEST_FILE" && -r "$PLAIN_INGEST_FILE" ]]; then
    { PLAIN_INGEST="$(< "$PLAIN_INGEST_FILE")"; } 2>/dev/null || true
  fi
  # Never guess: this could open ports that were closed on purpose, or cut off a router.
  if [[ "$PLAIN_INGEST" != "0" && "$PLAIN_INGEST" != "1" ]]; then
    echo "ERROR: Cannot tell whether the plain upload ports should be open: $PLAIN_INGEST_FILE is damaged or not readable." >&2
    echo "       Run this again with WATCHDOG_PLAIN_INGEST=0 (closed) or 1 (open) to replace it. Nothing was changed." >&2
    exit 1
  fi
else
  PLAIN_INGEST=1
  PLAIN_INGEST_SOURCE="the default"
fi

# Print why the encrypted port cannot be published, or nothing if it can. Podman would
# refuse to start the whole container over it, after the old one is already gone.
# $1: how many seconds to wait for the port to become free.
tls_port_problem() {
  if [[ "$INGEST_TLS_PORT" == "$HTTP_PORT" ]] \
    || [[ "$PLAIN_INGEST" == "1" && "$INGEST_TLS_PORT" == "$INGEST_PORT" ]]; then
    echo "it is also the dashboard or plain upload port"
  elif [[ ",${WATCHDOG_CORS_ORIGINS:-}," =~ :${INGEST_TLS_PORT}/?[[:space:]]*, ]]; then
    # Tailscale Serve or a proxy, which may not be running right now.
    echo "WATCHDOG_CORS_ORIGINS uses it for the dashboard"
  else
    python3 - "$INGEST_TLS_PORT" "$1" <<'PY'
import socket, sys, time

deadline = time.monotonic() + float(sys.argv[2])
while True:
    with socket.socket() as sock:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            sock.bind(("0.0.0.0", int(sys.argv[1])))
            break
        except OSError as exc:
            if time.monotonic() >= deadline:
                print(exc.strerror.lower())
                break
    time.sleep(0.25)
PY
  fi
}

# Print why the certificate cannot be used, or nothing. Missing files are fine: Watchdog
# creates both, or the certificate from its key.
certificate_problem() {
  python3 - "$DATA_DIR/ingest-tls.crt" "$DATA_DIR/ingest-tls.key" <<'PY'
import os, ssl, sys

crt, key = sys.argv[1:]
if not os.path.lexists(key):
    if os.path.lexists(crt):
        print("ingest-tls.key is missing, but ingest-tls.crt exists")
elif os.path.lexists(crt):
    try:
        ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER).load_cert_chain(crt, key, password=lambda: "")
    except (OSError, ValueError):  # ssl.SSLError is an OSError
        print("ingest-tls.crt and ingest-tls.key are damaged, not readable, or do not belong together")
PY
}

# The container about to be replaced may be the one that uses the encrypted port.
published_by_running_container() {
  [[ "$(podman inspect "$CONTAINER_NAME" --format '{{.State.Running}}' 2>/dev/null)" == "true" ]] \
    && [[ "$(podman port "$CONTAINER_NAME" 2>/dev/null)" =~ /tcp\ -\>\ [^[:space:]]*:${INGEST_TLS_PORT}([[:space:]]|$) ]]
}

# With the plain ports closed, the encrypted one is the router's only way in. Stop here,
# while the current container still runs, rather than replace it with one that no router can
# reach, or reopen ports that were closed on purpose.
if [[ "$PLAIN_INGEST" == "0" ]]; then
  if [[ "$INGEST_TLS_PORT" == "0" ]]; then
    NO_WAY_IN="WATCHDOG_INGEST_TLS_PORT=0 turns it off"
  else
    NO_WAY_IN="$(tls_port_problem 0)" || NO_WAY_IN="checking it failed"
    if [[ "$NO_WAY_IN" == "address already in use" ]] && published_by_running_container; then
      NO_WAY_IN=""
    fi
    if [[ -n "$NO_WAY_IN" ]]; then
      NO_WAY_IN="port ${INGEST_TLS_PORT} cannot be used: ${NO_WAY_IN}"
    else
      NO_WAY_IN="$(certificate_problem)" || NO_WAY_IN="checking the certificate failed"
    fi
  fi
  if [[ -n "$NO_WAY_IN" ]]; then
    cat >&2 <<EOF
ERROR: The router would have no way to send data, so nothing was changed.
       The plain ports are closed ($PLAIN_INGEST_SOURCE), and the encrypted port is not
       usable: ${NO_WAY_IN}.
       Fix the encrypted port (see docs/configuration.md#encrypted-upload-port), or open the
       plain ports by running this again with WATCHDOG_PLAIN_INGEST=1.
       If Watchdog was already running, it still runs as before, with its dashboard.
EOF
    exit 1
  fi
fi

systemd_user_available() {
  command -v systemd-run >/dev/null 2>&1 \
    && command -v systemctl >/dev/null 2>&1 \
    && systemctl --user show-environment >/dev/null 2>&1
}

case "$USE_SYSTEMD" in
  auto) if systemd_user_available; then USE_SYSTEMD=1; else USE_SYSTEMD=0; fi ;;
  1)
    if ! systemd_user_available; then
      echo "ERROR: WATCHDOG_USE_SYSTEMD=1 but no systemd --user session is available." >&2
      exit 1
    fi
    ;;
  0) ;;
  *)
    echo "ERROR: WATCHDOG_USE_SYSTEMD must be auto, 1, or 0 (got '${USE_SYSTEMD}')." >&2
    exit 1
    ;;
esac

trim() {
  local value="$1"
  value="${value#"${value%%[![:space:]]*}"}"
  value="${value%"${value##*[![:space:]]}"}"
  printf '%s' "$value"
}

require_usable_admin_token() {
  local LC_ALL=C
  if [[ "$1" == *[![:print:]]* ]]; then
    echo "ERROR: The admin token in $2 must be a single line of plain ASCII text." >&2
    exit 1
  fi
}

# An explicit WATCHDOG_ADMIN_TOKEN wins over the token file. Blank values never
# count as a token, because the app would treat them as "no sign-in".
ADMIN_TOKEN="$(trim "${WATCHDOG_ADMIN_TOKEN:-}")"
ADMIN_TOKEN_SOURCE="WATCHDOG_ADMIN_TOKEN"
require_usable_admin_token "$ADMIN_TOKEN" "WATCHDOG_ADMIN_TOKEN"
if [[ -e "$ADMIN_TOKEN_FILE" ]]; then
  chmod 600 "$ADMIN_TOKEN_FILE"
  FILE_ADMIN_TOKEN="$(trim "$(< "$ADMIN_TOKEN_FILE")")"
  if [[ -z "$ADMIN_TOKEN" ]]; then
    require_usable_admin_token "$FILE_ADMIN_TOKEN" "$ADMIN_TOKEN_FILE"
    ADMIN_TOKEN="$FILE_ADMIN_TOKEN"
    ADMIN_TOKEN_SOURCE="$ADMIN_TOKEN_FILE"
  elif [[ -n "$FILE_ADMIN_TOKEN" && "$FILE_ADMIN_TOKEN" != "$ADMIN_TOKEN" ]]; then
    echo "WARNING: WATCHDOG_ADMIN_TOKEN overrides a different token in $ADMIN_TOKEN_FILE." >&2
    echo "         One-click agent launch reads that file, so update or remove it." >&2
  fi
fi

# Reachable from other devices without a token: generate one, unless a proxied
# loopback setup deliberately opted out. The opt-out never covers other binds.
GENERATE_ADMIN_TOKEN=0
if [[ -z "$ADMIN_TOKEN" ]]; then
  if [[ "$HTTP_BIND" != "127.0.0.1" && "$HTTP_BIND" != "::1" && "$HTTP_BIND" != "localhost" ]]; then
    GENERATE_ADMIN_TOKEN=1
    if [[ "$ALLOW_UNAUTHENTICATED_PROXY" == "1" ]]; then
      echo "WARNING: WATCHDOG_ALLOW_UNAUTHENTICATED_PROXY does not apply when the dashboard listens on ${HTTP_BIND}; sign-in will be required." >&2
    fi
  elif [[ -n "${WATCHDOG_CORS_ORIGINS:-}" ]]; then
    if [[ "$ALLOW_UNAUTHENTICATED_PROXY" == "1" ]]; then
      echo "WARNING: WATCHDOG_ALLOW_UNAUTHENTICATED_PROXY=1: anyone who can reach the proxied address can read and change everything without signing in." >&2
    else
      GENERATE_ADMIN_TOKEN=1
    fi
  fi
fi

mkdir -p "$DATA_DIR"
chmod 700 "$DATA_DIR"
for dbfile in "$DATA_DIR"/watchdog.db "$DATA_DIR"/watchdog.db-shm "$DATA_DIR"/watchdog.db-wal; do
  if [[ -f "$dbfile" ]]; then
    chmod 600 "$dbfile"
  fi
done

if [[ -n "${WATCHDOG_INGEST_TOKEN:-}" ]]; then
  INGEST_TOKEN="$WATCHDOG_INGEST_TOKEN"
elif [[ -f "$TOKEN_FILE" ]]; then
  chmod 600 "$TOKEN_FILE"
  INGEST_TOKEN="$(tr -d '[:space:]' < "$TOKEN_FILE")"
else
  umask 077
  INGEST_TOKEN="$(python3 -c 'import secrets; print(secrets.token_hex(32))')"
  printf '%s\n' "$INGEST_TOKEN" > "$TOKEN_FILE"
  chmod 600 "$TOKEN_FILE"
  echo "==> Generated new ingest token in $TOKEN_FILE (mode 600)"
fi

if [[ "$USE_PREBUILT_IMAGE" == "1" ]]; then
  echo "==> Pulling $IMAGE_NAME with Podman..."
  podman pull "$IMAGE_NAME"
else
  echo "==> Building $IMAGE_NAME with Podman..."
  podman build -t "$IMAGE_NAME" -f "$REPO_ROOT/Containerfile" "$REPO_ROOT"
fi

# After the build, so a failed build does not leave a token behind that the
# running container does not use yet.
if [[ "$GENERATE_ADMIN_TOKEN" == "1" ]]; then
  # 128 bits: short enough to type on a phone.
  ADMIN_TOKEN="$(python3 -c 'import secrets; print(secrets.token_hex(16))')"
  ADMIN_TOKEN_SOURCE="$ADMIN_TOKEN_FILE"
  ADMIN_TOKEN_TMP="$(mktemp "$DATA_DIR/.admin_token.XXXXXX")"  # mktemp creates it 0600
  printf '%s\n' "$ADMIN_TOKEN" > "$ADMIN_TOKEN_TMP"
  mv -f "$ADMIN_TOKEN_TMP" "$ADMIN_TOKEN_FILE"
fi

# Only an explicit choice is saved, once nothing can refuse it anymore.
if [[ -n "${WATCHDOG_PLAIN_INGEST:-}" ]]; then
  PLAIN_INGEST_TMP="$(mktemp "$DATA_DIR/.plain_ingest.XXXXXX")"
  printf '%s\n' "$PLAIN_INGEST" > "$PLAIN_INGEST_TMP"
  if ! mv -fT "$PLAIN_INGEST_TMP" "$PLAIN_INGEST_FILE"; then
    rm -f "$PLAIN_INGEST_TMP"
    echo "ERROR: Could not save the choice in $PLAIN_INGEST_FILE. The container was not changed." >&2
    exit 1
  fi
  PLAIN_INGEST_SOURCE+=", remembered in $PLAIN_INGEST_FILE"
fi

if podman container exists "$CONTAINER_NAME"; then
  echo "==> Replacing existing container $CONTAINER_NAME..."
  podman rm -f "$CONTAINER_NAME" >/dev/null
fi

TLS_ARGS=(-e "WATCHDOG_INGEST_TLS_PORT=0")
TLS_PROBLEM=""
if [[ "$INGEST_TLS_PORT" != "0" ]]; then
  # The replaced container may need a moment to let go of the port.
  TLS_PROBLEM="$(tls_port_problem 5)" || TLS_PROBLEM="checking it failed"
  if [[ -z "$TLS_PROBLEM" ]]; then
    TLS_ARGS=(-p "0.0.0.0:${INGEST_TLS_PORT}:8443/tcp" -e "WATCHDOG_INGEST_TLS_PORT=8443")
  fi
fi

PLAIN_ARGS=(-e "WATCHDOG_PLAIN_INGEST=${PLAIN_INGEST}")
if [[ "$PLAIN_INGEST" == "1" ]]; then
  PLAIN_ARGS+=(-p "0.0.0.0:${INGEST_PORT}:8081/tcp" -p "0.0.0.0:${SYSLOG_PORT}:5514/udp")
fi

echo "==> Creating $CONTAINER_NAME (UI: http://${HTTP_BIND}:${HTTP_PORT})..."
# The admin token goes through the environment, not the command line, where other
# local users could see it.
WATCHDOG_ADMIN_TOKEN="$ADMIN_TOKEN" podman create \
  --name "$CONTAINER_NAME" \
  --restart unless-stopped \
  --userns=keep-id:uid=1000,gid=1000 \
  --cap-drop=ALL \
  --security-opt=no-new-privileges \
  --read-only \
  --tmpfs /tmp:rw,noexec,nosuid,size=64m \
  --pids-limit 128 \
  --memory 512m \
  -p "${HTTP_BIND}:${HTTP_PORT}:8080/tcp" \
  "${PLAIN_ARGS[@]}" \
  "${TLS_ARGS[@]}" \
  -v "$DATA_DIR:/app/data:Z" \
  -e "WATCHDOG_RETENTION_DAYS=${WATCHDOG_RETENTION_DAYS:-14}" \
  -e "WATCHDOG_WEBHOOK_URL=${WATCHDOG_WEBHOOK_URL:-}" \
  -e "WATCHDOG_WEBHOOK_FORMAT=${WATCHDOG_WEBHOOK_FORMAT:-generic}" \
  -e "WATCHDOG_ALLOW_PRIVATE_WEBHOOKS=${WATCHDOG_ALLOW_PRIVATE_WEBHOOKS:-0}" \
  -e "WATCHDOG_ENABLE_WAN_PROBE=${WATCHDOG_ENABLE_WAN_PROBE:-1}" \
  -e "WATCHDOG_WAN_PROBE_INTERVAL_SECONDS=${WATCHDOG_WAN_PROBE_INTERVAL_SECONDS:-60}" \
  -e "WATCHDOG_WAN_PROBE_TARGETS=${WATCHDOG_WAN_PROBE_TARGETS:-104.16.132.229:443,151.101.1.69:443}" \
  -e "WATCHDOG_ENABLE_SERVICE_CHECKS=${WATCHDOG_ENABLE_SERVICE_CHECKS:-0}" \
  -e "WATCHDOG_SERVICE_CHECKS=${WATCHDOG_SERVICE_CHECKS:-}" \
  -e "WATCHDOG_SERVICE_CHECK_INTERVAL_SECONDS=${WATCHDOG_SERVICE_CHECK_INTERVAL_SECONDS:-300}" \
  -e "WATCHDOG_ENABLE_RELEASE_CHECK=${WATCHDOG_ENABLE_RELEASE_CHECK:-0}" \
  -e "WATCHDOG_ENABLE_MCP=${WATCHDOG_ENABLE_MCP:-0}" \
  -e "WATCHDOG_MCP_TOKEN=${WATCHDOG_MCP_TOKEN:-}" \
  -e "WATCHDOG_MCP_RATE_LIMIT_PER_MINUTE=${WATCHDOG_MCP_RATE_LIMIT_PER_MINUTE:-60}" \
  -e "WATCHDOG_SYSLOG_TZ=${WATCHDOG_SYSLOG_TZ:-}" \
  -e "WATCHDOG_INGEST_PORT=8081" \
  -e "WATCHDOG_INGEST_TOKEN=${INGEST_TOKEN}" \
  -e WATCHDOG_ADMIN_TOKEN \
  -e "WATCHDOG_ALLOWED_INGEST_IPS=${WATCHDOG_ALLOWED_INGEST_IPS:-}" \
  -e "WATCHDOG_REQUIRE_INGEST_ALLOWLIST=${WATCHDOG_REQUIRE_INGEST_ALLOWLIST:-0}" \
  -e "WATCHDOG_TRUSTED_PROXIES=${WATCHDOG_TRUSTED_PROXIES-127.0.0.1,::1}" \
  -e "WATCHDOG_SYSLOG_MAX_PER_SEC=${WATCHDOG_SYSLOG_MAX_PER_SEC:-250}" \
  -e "WATCHDOG_CORS_ORIGINS=${WATCHDOG_CORS_ORIGINS:-}" \
  -e "WATCHDOG_READ_CACHE_TTL_SECONDS=${WATCHDOG_READ_CACHE_TTL_SECONDS:-}" \
  -e "WATCHDOG_MAX_SSE_CLIENTS=${WATCHDOG_MAX_SSE_CLIENTS:-}" \
  -e "WATCHDOG_SSE_HEARTBEAT_SECONDS=${WATCHDOG_SSE_HEARTBEAT_SECONDS:-}" \
  -e "WATCHDOG_VAPID_SUBJECT=${WATCHDOG_VAPID_SUBJECT:-}" \
  -e "WATCHDOG_ENABLE_SIMULATOR=${WATCHDOG_ENABLE_SIMULATOR:-0}" \
  "$IMAGE_NAME" >/dev/null

if [[ "$USE_SYSTEMD" == "1" ]]; then
  echo "==> Starting $CONTAINER_NAME via systemd --user unit ${SYSTEMD_UNIT}.service..."
  systemctl --user stop "${SYSTEMD_UNIT}.service" 2>/dev/null || true
  systemctl --user reset-failed "${SYSTEMD_UNIT}.service" 2>/dev/null || true
  systemd-run --user --quiet --unit="$SYSTEMD_UNIT" --remain-after-exit \
    "$(command -v podman)" start "$CONTAINER_NAME"
else
  echo "==> WARNING: No systemd --user session; starting $CONTAINER_NAME from this shell." >&2
  echo "    The container may stop when this shell's session/scope ends." >&2
  podman start "$CONTAINER_NAME" >/dev/null
fi

CONMON_PID="$(podman inspect "$CONTAINER_NAME" --format '{{.State.ConmonPid}}' 2>/dev/null || true)"
if [[ -n "$CONMON_PID" && "$CONMON_PID" != "0" && -r "/proc/$CONMON_PID/cgroup" ]]; then
  echo "==> conmon cgroup: $(cut -d: -f3- "/proc/$CONMON_PID/cgroup")"
fi

echo "==> Running! Dashboard (localhost-only): http://${HTTP_BIND}:${HTTP_PORT}"
if [[ -n "${WATCHDOG_CORS_ORIGINS:-}" ]]; then
  echo "==> Trusted CORS / Proxy origins:        ${WATCHDOG_CORS_ORIGINS}"
fi
if [[ "${WATCHDOG_ENABLE_MCP:-0}" == "1" && -n "${WATCHDOG_MCP_TOKEN:-}" ]]; then
  echo "==> Read-only MCP endpoint:              http://${HTTP_BIND}:${HTTP_PORT}/mcp (bearer token required)"
fi
if [[ -n "$TLS_PROBLEM" ]]; then
  echo "WARNING: Encrypted uploads are off, because port ${INGEST_TLS_PORT} cannot be used: ${TLS_PROBLEM}." >&2
  if [[ "$PLAIN_INGEST" == "0" ]]; then
    echo "         NO ROUTER CAN SEND DATA NOW, because the plain ports are closed too. The dashboard still works." >&2
    echo "         Set WATCHDOG_INGEST_TLS_PORT to a free port, or WATCHDOG_PLAIN_INGEST=1, and run this again." >&2
  else
    echo "         A router in encrypted mode cannot send data, and a new install has no certificate to copy." >&2
    echo "         Set WATCHDOG_INGEST_TLS_PORT to a free port, here and in /root/.watchdog-env on the router." >&2
    echo "         If your router uses plain mode, it works as before, and 0 hides this." >&2
  fi
elif [[ "$INGEST_TLS_PORT" != "0" ]]; then
  echo "==> Encrypted port: https://<HOST_LAN_IP>:${INGEST_TLS_PORT}"
  echo "    Certificate for the router: $DATA_DIR/ingest-tls.crt"
fi
if [[ "$PLAIN_INGEST" == "1" ]]; then
  echo "==> Plain ports: OPEN ($PLAIN_INGEST_SOURCE)"
  echo "    Only needed for routers in plain mode: http://<HOST_LAN_IP>:${INGEST_PORT}, and UDP ${SYSLOG_PORT} for logs"
else
  echo "==> Plain ports: CLOSED ($PLAIN_INGEST_SOURCE)"
  echo "    A router in plain mode cannot send anything. WATCHDOG_PLAIN_INGEST=1 opens them again."
fi
echo "==> Ingest token stored at (0600):       $TOKEN_FILE"
echo "==> Host SQLite DB (read-only for agents): $DATA_DIR/watchdog.db"
if [[ "$GENERATE_ADMIN_TOKEN" == "1" ]]; then
  SHOW_TOKEN_COMMAND="$(printf '%q' "$REPO_ROOT/scripts/show-admin-token.sh")"
  if [[ "$DATA_DIR" != "$REPO_ROOT/data" ]]; then
    SHOW_TOKEN_COMMAND="WATCHDOG_DATA_DIR=$(printf '%q' "$DATA_DIR") $SHOW_TOKEN_COMMAND"
  fi
  cat <<EOF

==> IMPORTANT: the dashboard now requires sign-in.
    It can be reached from other devices and had no admin token, so one was
    created in (0600): $ADMIN_TOKEN_FILE
    To sign in, show it with the command below and paste it into the dashboard
    on each browser and phone:
      $SHOW_TOKEN_COMMAND
    Later runs reuse this file. Scripts that call the API must now send the token.
EOF
  if [[ "$HTTP_BIND" == "127.0.0.1" || "$HTTP_BIND" == "::1" || "$HTTP_BIND" == "localhost" ]]; then
    echo "    If only you can reach the proxied address and you do not want sign-in, delete"
    echo "    that file and run this again with WATCHDOG_ALLOW_UNAUTHENTICATED_PROXY=1."
  fi
elif [[ -n "$ADMIN_TOKEN" ]]; then
  echo "==> Sign-in required; admin token from:  $ADMIN_TOKEN_SOURCE"
fi

# Last, because the build output above would push it out of sight.
if [[ -z "${WATCHDOG_ALLOWED_INGEST_IPS:-}" ]]; then
  if [[ "$PLAIN_INGEST" == "1" ]]; then
    OPEN_PORTS="HTTP ingest (:${INGEST_PORT}), HTTPS ingest (:${INGEST_TLS_PORT}, 0 = off) and UDP syslog (:${SYSLOG_PORT})"
  else
    OPEN_PORTS="HTTPS ingest (:${INGEST_TLS_PORT})"
  fi
  cat >&2 <<EOF

WARNING: WATCHDOG_ALLOWED_INGEST_IPS is not set.
         ${OPEN_PORTS} will accept traffic from any LAN IP.
         Run this again with WATCHDOG_ALLOWED_INGEST_IPS="192.168.1.1" (your OpenWrt router's IP)
         and your other settings. Optionally add WATCHDOG_REQUIRE_INGEST_ALLOWLIST=1.
EOF
fi
