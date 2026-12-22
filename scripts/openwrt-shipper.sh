#!/bin/sh
# OpenWrt helper script: enables dnsmasq log-queries=extra, forwards syslog to your
# ThinkPad Watchdog container, and ships /tmp/dhcp.leases with bearer-token auth.
#
# Usage on OpenWrt:
#   WATCHDOG_HOST=192.168.1.20 WATCHDOG_INGEST_TOKEN=<token> sh openwrt-shipper.sh --setup
#   WATCHDOG_HOST=192.168.1.20 WATCHDOG_INGEST_TOKEN=<token> sh openwrt-shipper.sh --push-leases
#
# Tip: store secrets in /root/.watchdog-env (chmod 600) so cron does not expose
# WATCHDOG_INGEST_TOKEN in crontab or process lists.

set -eu

if [ -f /root/.watchdog-env ]; then
  # shellcheck disable=SC1091
  . /root/.watchdog-env
fi

WATCHDOG_HOST="${WATCHDOG_HOST:-192.168.1.20}"
WATCHDOG_INGEST_PORT="${WATCHDOG_INGEST_PORT:-8081}"
WATCHDOG_SYSLOG_PORT="${WATCHDOG_SYSLOG_PORT:-5514}"
WATCHDOG_INGEST_TOKEN="${WATCHDOG_INGEST_TOKEN:-}"

push_leases() {
  if [ ! -f /tmp/dhcp.leases ]; then
    echo "No /tmp/dhcp.leases found" >&2
    exit 1
  fi
  if [ -z "${WATCHDOG_INGEST_TOKEN}" ]; then
    echo "ERROR: WATCHDOG_INGEST_TOKEN is required (copy from data/.ingest_token on the host)" >&2
    exit 1
  fi
  # JSON-escape backslashes, quotes, and control chars into a 0600 temp file (avoids ARG_MAX / ps exposure)
  umask 077
  TMP_PAYLOAD="$(mktemp /tmp/watchdog-leases.XXXXXX)"
  trap 'rm -f "$TMP_PAYLOAD"' EXIT INT TERM
  {
    printf '{"content":"'
    awk '{gsub(/[\001-\037]/," "); gsub(/\\/,"\\\\"); gsub(/"/,"\\\""); printf "%s\\n", $0}' /tmp/dhcp.leases
    printf '"}'
  } > "$TMP_PAYLOAD"
  wget -q -O - --timeout=5 \
    --header="Content-Type: application/json" \
    --header="Authorization: Bearer ${WATCHDOG_INGEST_TOKEN}" \
    --post-file="${TMP_PAYLOAD}" \
    "http://${WATCHDOG_HOST}:${WATCHDOG_INGEST_PORT}/api/ingest/leases"
  rm -f "$TMP_PAYLOAD"
  trap - EXIT INT TERM
  echo ""
}

setup_openwrt() {
  echo "==> Configuring OpenWrt dnsmasq query logging (extra) + remote syslog -> ${WATCHDOG_HOST}:${WATCHDOG_SYSLOG_PORT}"
  uci set dhcp.@dnsmasq[0].logqueries='1'
  uci commit dhcp

  if ! grep -q -- '--log-queries=extra' /etc/init.d/dnsmasq 2>/dev/null; then
    if ! grep -q '^log-queries=extra' /etc/dnsmasq.conf 2>/dev/null; then
      echo 'log-queries=extra' >> /etc/dnsmasq.conf
    fi
  fi

  uci set system.@system[0].log_ip="${WATCHDOG_HOST}"
  uci set system.@system[0].log_port="${WATCHDOG_SYSLOG_PORT}"
  uci set system.@system[0].log_proto='udp'
  uci commit system

  # Restart logd before dnsmasq so dnsmasq's ujail bind-mounts the fresh /dev/log socket.
  /etc/init.d/log restart
  /etc/init.d/dnsmasq restart

  echo "==> Pushing initial /tmp/dhcp.leases..."
  push_leases
  echo "==> Done! Save credentials in /root/.watchdog-env (chmod 600):"
  echo "    WATCHDOG_HOST=${WATCHDOG_HOST}"
  echo "    WATCHDOG_INGEST_PORT=${WATCHDOG_INGEST_PORT}"
  echo "    WATCHDOG_INGEST_TOKEN=<token from data/.ingest_token>"
  echo "==> Then add a cron entry to sync DHCP leases every 5 minutes:"
  echo "    */5 * * * * /root/openwrt-shipper.sh --push-leases >/dev/null 2>&1"
}

case "${1:-}" in
  --setup) setup_openwrt ;;
  --push-leases) push_leases ;;
  *)
    echo "Usage: WATCHDOG_HOST=<thinkpad-ip> WATCHDOG_INGEST_TOKEN=<token> $0 [--setup | --push-leases]"
    exit 1
    ;;
esac
