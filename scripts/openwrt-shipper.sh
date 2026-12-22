#!/bin/sh
# OpenWrt helper script: enables dnsmasq log-queries=extra, forwards syslog to your
# ThinkPad Watchdog container, and ships /tmp/dhcp.leases.
#
# Usage on OpenWrt:
#   WATCHDOG_HOST=192.168.1.20 sh openwrt-shipper.sh --setup
#   WATCHDOG_HOST=192.168.1.20 sh openwrt-shipper.sh --push-leases

set -eu

WATCHDOG_HOST="${WATCHDOG_HOST:-192.168.1.20}"
WATCHDOG_HTTP_PORT="${WATCHDOG_HTTP_PORT:-8080}"
WATCHDOG_SYSLOG_PORT="${WATCHDOG_SYSLOG_PORT:-5514}"

push_leases() {
  if [ ! -f /tmp/dhcp.leases ]; then
    echo "No /tmp/dhcp.leases found" >&2
    exit 1
  fi
  # JSON-escape newlines minimally using awk so no jq/python is required on OpenWrt
  PAYLOAD="$(awk '{gsub(/\\/,"\\\\"); gsub(/"/,"\\\""); printf "%s\\n", $0}' /tmp/dhcp.leases)"
  wget -q -O - --timeout=5 \
    --header="Content-Type: application/json" \
    --post-data="{\"content\":\"${PAYLOAD}\"}" \
    "http://${WATCHDOG_HOST}:${WATCHDOG_HTTP_PORT}/api/ingest/leases"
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
  echo "==> Done! Add a cron entry to sync DHCP leases every 5 minutes:"
  echo "*/5 * * * * WATCHDOG_HOST=${WATCHDOG_HOST} /root/openwrt-shipper.sh --push-leases >/dev/null 2>&1"
}

case "${1:-}" in
  --setup) setup_openwrt ;;
  --push-leases) push_leases ;;
  *)
    echo "Usage: WATCHDOG_HOST=<thinkpad-ip> $0 [--setup | --push-leases]"
    exit 1
    ;;
esac
