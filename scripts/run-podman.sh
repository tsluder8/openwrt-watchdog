#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
IMAGE_NAME="openwrt-watchdog:latest"
CONTAINER_NAME="openwrt-watchdog"
HTTP_BIND="${WATCHDOG_HTTP_BIND:-127.0.0.1}"
HTTP_PORT="${WATCHDOG_HTTP_PORT:-8080}"
INGEST_PORT="${WATCHDOG_INGEST_PORT:-8081}"
SYSLOG_PORT="${WATCHDOG_SYSLOG_PORT:-5514}"
TOKEN_FILE="$REPO_ROOT/data/.ingest_token"

if [[ "$HTTP_BIND" != "127.0.0.1" && "$HTTP_BIND" != "::1" && "$HTTP_BIND" != "localhost" ]]; then
  if [[ -z "${WATCHDOG_ADMIN_TOKEN:-}" ]]; then
    echo "ERROR: Refusing to bind dashboard UI/API to ${HTTP_BIND} without WATCHDOG_ADMIN_TOKEN set." >&2
    exit 1
  fi
fi

mkdir -p "$REPO_ROOT/data"
chmod 700 "$REPO_ROOT/data"
for dbfile in "$REPO_ROOT/data"/watchdog.db "$REPO_ROOT/data"/watchdog.db-shm "$REPO_ROOT/data"/watchdog.db-wal; do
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

echo "==> Building $IMAGE_NAME with Podman..."
podman build -t "$IMAGE_NAME" -f "$REPO_ROOT/Containerfile" "$REPO_ROOT"

if podman container exists "$CONTAINER_NAME"; then
  echo "==> Replacing existing container $CONTAINER_NAME..."
  podman rm -f "$CONTAINER_NAME" >/dev/null
fi

echo "==> Starting $CONTAINER_NAME (UI: http://${HTTP_BIND}:${HTTP_PORT}, Ingest: :${INGEST_PORT}, Syslog UDP: :${SYSLOG_PORT})..."
podman run -d \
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
  -p "0.0.0.0:${INGEST_PORT}:8081/tcp" \
  -p "0.0.0.0:${SYSLOG_PORT}:5514/udp" \
  -v "$REPO_ROOT/data:/app/data:Z" \
  -e "WATCHDOG_RETENTION_DAYS=${WATCHDOG_RETENTION_DAYS:-14}" \
  -e "WATCHDOG_WEBHOOK_URL=${WATCHDOG_WEBHOOK_URL:-}" \
  -e "WATCHDOG_WEBHOOK_FORMAT=${WATCHDOG_WEBHOOK_FORMAT:-generic}" \
  -e "WATCHDOG_ENABLE_WAN_PROBE=${WATCHDOG_ENABLE_WAN_PROBE:-1}" \
  -e "WATCHDOG_WAN_PROBE_INTERVAL_SECONDS=${WATCHDOG_WAN_PROBE_INTERVAL_SECONDS:-60}" \
  -e "WATCHDOG_WAN_PROBE_TARGETS=${WATCHDOG_WAN_PROBE_TARGETS:-1.1.1.1:53,9.9.9.9:53}" \
  -e "WATCHDOG_INGEST_PORT=8081" \
  -e "WATCHDOG_INGEST_TOKEN=${INGEST_TOKEN}" \
  -e "WATCHDOG_ADMIN_TOKEN=${WATCHDOG_ADMIN_TOKEN:-}" \
  -e "WATCHDOG_ALLOWED_INGEST_IPS=${WATCHDOG_ALLOWED_INGEST_IPS:-}" \
  -e "WATCHDOG_ENABLE_SIMULATOR=${WATCHDOG_ENABLE_SIMULATOR:-0}" \
  "$IMAGE_NAME"

echo "==> Running! Dashboard (localhost-only): http://${HTTP_BIND}:${HTTP_PORT}"
echo "==> Authenticated OpenWrt Ingest API:    http://<HOST_LAN_IP>:${INGEST_PORT}/api/ingest/{leases,telemetry}"
echo "==> Ingest token stored at (0600):       $TOKEN_FILE"
echo "==> Host SQLite DB (read-only for agents): $REPO_ROOT/data/watchdog.db"
