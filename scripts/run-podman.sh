#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
IMAGE_NAME="openwrt-watchdog:latest"
CONTAINER_NAME="openwrt-watchdog"
HTTP_PORT="${WATCHDOG_HTTP_PORT:-8080}"
SYSLOG_PORT="${WATCHDOG_SYSLOG_PORT:-5514}"

mkdir -p "$REPO_ROOT/data"

echo "==> Building $IMAGE_NAME with Podman..."
podman build -t "$IMAGE_NAME" -f "$REPO_ROOT/Containerfile" "$REPO_ROOT"

if podman container exists "$CONTAINER_NAME"; then
  echo "==> Replacing existing container $CONTAINER_NAME..."
  podman rm -f "$CONTAINER_NAME" >/dev/null
fi

echo "==> Starting $CONTAINER_NAME (UI: http://localhost:${HTTP_PORT}, Syslog UDP: ${SYSLOG_PORT})..."
podman run -d \
  --name "$CONTAINER_NAME" \
  --restart unless-stopped \
  -p "0.0.0.0:${HTTP_PORT}:8080/tcp" \
  -p "0.0.0.0:${SYSLOG_PORT}:5514/udp" \
  -v "$REPO_ROOT/data:/app/data:Z" \
  -e "WATCHDOG_RETENTION_DAYS=${WATCHDOG_RETENTION_DAYS:-14}" \
  -e "WATCHDOG_WEBHOOK_URL=${WATCHDOG_WEBHOOK_URL:-}" \
  "$IMAGE_NAME"

echo "==> Running! Dashboard: http://localhost:${HTTP_PORT}"
echo "==> Host SQLite DB (read-only for agents): $REPO_ROOT/data/watchdog.db"
