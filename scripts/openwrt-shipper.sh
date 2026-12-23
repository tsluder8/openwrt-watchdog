#!/bin/sh
# OpenWrt helper script: enables dnsmasq log-queries=extra, forwards UDP syslog to
# your Watchdog container, ships /tmp/dhcp.leases, and pushes strictly passive
# router telemetry (procfs/sysfs/ubus/iwinfo/wg) with zero flash writes.
#
# Usage on OpenWrt:
#   WATCHDOG_HOST=192.168.1.20 WATCHDOG_INGEST_TOKEN=<token> sh openwrt-shipper.sh --setup
#   WATCHDOG_HOST=192.168.1.20 WATCHDOG_INGEST_TOKEN=<token> sh openwrt-shipper.sh --push-leases
#   WATCHDOG_HOST=192.168.1.20 WATCHDOG_INGEST_TOKEN=<token> sh openwrt-shipper.sh --push-telemetry
#   WATCHDOG_HOST=192.168.1.20 WATCHDOG_INGEST_TOKEN=<token> sh openwrt-shipper.sh --push-all
#
# Tip: store secrets in /root/.watchdog-env (chmod 600) so cron does not expose
# WATCHDOG_INGEST_TOKEN in crontab or process lists.

set -eu

if [ -f /root/.watchdog-env ]; then
  # shellcheck disable=SC1091
  . /root/.watchdog-env
fi

WATCHDOG_HOST="${WATCHDOG_HOST:-192.168.1.20}"
WATCHDOG_INGEST_SCHEME="${WATCHDOG_INGEST_SCHEME:-http}"
WATCHDOG_INGEST_PORT="${WATCHDOG_INGEST_PORT:-8081}"
WATCHDOG_SYSLOG_PORT="${WATCHDOG_SYSLOG_PORT:-5514}"
WATCHDOG_INGEST_TOKEN="${WATCHDOG_INGEST_TOKEN:-}"
WATCHDOG_LOG_SIZE_KB="${WATCHDOG_LOG_SIZE_KB:-}"

INGEST_BASE_URL="${WATCHDOG_INGEST_SCHEME}://${WATCHDOG_HOST}:${WATCHDOG_INGEST_PORT}"

TMP_PAYLOAD=""
LOCK_FILE="${WATCHDOG_LOCK_FILE:-/tmp/watchdog-shipper.lock}"
LOCK_STALE_MINUTES="${WATCHDOG_LOCK_STALE_MINUTES:-5}"
case "${LOCK_STALE_MINUTES}" in
  ''|*[!0-9]*) LOCK_STALE_MINUTES=5 ;;
esac
LOCK_HELD=0
LOCK_MODE=""

cleanup_tmp() {
  if [ -n "${TMP_PAYLOAD}" ]; then
    rm -f "${TMP_PAYLOAD}"
    TMP_PAYLOAD=""
  fi
}

release_lock() {
  if [ "${LOCK_HELD}" = "1" ]; then
    if [ "${LOCK_MODE}" = "flock" ]; then
      # Remove lockfile while still holding fd 9, then release fd 9.
      rm -f "${LOCK_FILE}"
      exec 9>&-
    else
      rmdir "${LOCK_FILE}" 2>/dev/null || rm -rf "${LOCK_FILE}"
    fi
    LOCK_HELD=0
    LOCK_MODE=""
  fi
}

cleanup_all() {
  cleanup_tmp
  release_lock
}

trap cleanup_all EXIT INT TERM

is_lock_dir_stale() {
  [ -d "${LOCK_FILE}" ] || return 1
  if command -v find >/dev/null 2>&1; then
    _stale="$(find "${LOCK_FILE}" -prune -mmin "+${LOCK_STALE_MINUTES}" 2>/dev/null || true)"
    if [ -n "${_stale}" ]; then
      return 0
    fi
  fi
  return 1
}

acquire_lock_mkdir() {
  if mkdir "${LOCK_FILE}" 2>/dev/null; then
    LOCK_MODE="mkdir"
    LOCK_HELD=1
    return 0
  fi
  if is_lock_dir_stale; then
    # Serialize stale-lock recovery with an atomic guard directory and re-check
    # age inside the guard so two contenders cannot race to delete a fresh lock.
    _recover_dir="${LOCK_FILE}.recover"
    if mkdir "${_recover_dir}" 2>/dev/null; then
      if is_lock_dir_stale; then
        rm -rf "${LOCK_FILE}"
        if mkdir "${LOCK_FILE}" 2>/dev/null; then
          LOCK_MODE="mkdir"
          LOCK_HELD=1
          rmdir "${_recover_dir}" 2>/dev/null || true
          return 0
        fi
      fi
      rmdir "${_recover_dir}" 2>/dev/null || true
    fi
  fi
  # Another cron invocation is already running; skip cleanly instead of piling up.
  exit 0
}

acquire_lock() {
  if [ "${LOCK_HELD}" = "1" ]; then
    return 0
  fi
  # Prefer kernel-enforced non-blocking flock (automatically released on exit,
  # crash, or SIGKILL with zero stale-lock or PID-reuse hazards).
  if command -v flock >/dev/null 2>&1 && [ ! -d "${LOCK_FILE}" ]; then
    exec 9>>"${LOCK_FILE}"
    if flock -n 9; then
      LOCK_MODE="flock"
      LOCK_HELD=1
      return 0
    fi
    exec 9>&-
    # Another cron invocation is already running; skip cleanly instead of piling up.
    exit 0
  fi
  acquire_lock_mkdir
}

make_tmp_payload() {
  _prefix="$1"
  cleanup_tmp
  _old_umask="$(umask)"
  umask 077
  TMP_PAYLOAD="$(mktemp "/tmp/${_prefix}.XXXXXX")"
  umask "${_old_umask}"
}

require_token() {
  if [ -z "${WATCHDOG_INGEST_TOKEN}" ]; then
    echo "ERROR: WATCHDOG_INGEST_TOKEN is required (copy from data/.ingest_token on the host)" >&2
    exit 1
  fi
}

# Escape stdin into a JSON string body (without surrounding quotes).
# Uses index/substr for backslashes so escaping is identical on GNU awk,
# POSIX awk, and BusyBox awk. Preserves tabs (\t) for tab-delimited outputs
# such as `wg show all dump`.
json_escape_stdin() {
  awk '
  BEGIN { first = 1 }
  {
    s = $0
    out = ""
    while ((i = index(s, "\\")) > 0) {
      out = out substr(s, 1, i - 1) "\\\\"
      s = substr(s, i + 1)
    }
    s = out s
    gsub(/"/, "\\\"", s)
    gsub(/\t/, "\\t", s)
    gsub(/\r/, "\\r", s)
    gsub(/[\001-\010\013\014\016-\037\177]/, " ", s)
    if (!first) printf "\\n"
    first = 0
    printf "%s", s
  }
  '
}

write_json_field() {
  _prefix="$1"
  _key="$2"
  printf '%s"%s":"' "${_prefix}" "${_key}"
  json_escape_stdin
  printf '"'
}

http_post_file() {
  _url="$1"
  _file="$2"
  if command -v curl >/dev/null 2>&1; then
    # Pass Authorization header via stdin (-K -) so WATCHDOG_INGEST_TOKEN never
    # appears in /proc/<pid>/cmdline. Strip CR/LF and escape backslashes/quotes.
    _escaped_tok="$(printf '%s' "${WATCHDOG_INGEST_TOKEN}" | tr -d '\r\n' | sed 's/\\/\\\\/g; s/"/\\"/g')"
    printf 'header = "Authorization: Bearer %s"\n' "${_escaped_tok}" \
      | curl -fsS --connect-timeout 5 --max-time 5 \
        -K - \
        -H "Content-Type: application/json" \
        --data-binary "@${_file}" \
        "${_url}"
  else
    if ! command -v wget >/dev/null 2>&1; then
      echo "ERROR: curl or wget is required to push payloads" >&2
      exit 1
    fi
    # GNU wget defaults to 20 retries; pass --tries=1 when supported so an offline
    # host fails fast after --timeout=5. BusyBox wget and uclient-fetch already
    # make a single attempt and reject --tries.
    if wget --help 2>&1 | grep -q -- '--tries'; then
      wget -q -O - --timeout=5 --tries=1 \
        --header="Content-Type: application/json" \
        --header="Authorization: Bearer ${WATCHDOG_INGEST_TOKEN}" \
        --post-file="${_file}" \
        "${_url}"
    else
      wget -q -O - --timeout=5 \
        --header="Content-Type: application/json" \
        --header="Authorization: Bearer ${WATCHDOG_INGEST_TOKEN}" \
        --post-file="${_file}" \
        "${_url}"
    fi
  fi
}

collect_router_name() {
  _name=""
  if command -v uci >/dev/null 2>&1; then
    _name="$(uci -q get system.@system[0].hostname 2>/dev/null || true)"
  fi
  if [ -z "${_name}" ]; then
    _name="$(uname -n 2>/dev/null || true)"
  fi
  printf '%s' "${_name}"
}

collect_temp() {
  for _tz in /sys/class/thermal/thermal_zone*/temp; do
    if [ -r "${_tz}" ]; then
      _val="$(cat "${_tz}" 2>/dev/null || true)"
      if [ -n "${_val}" ]; then
        printf '%s' "${_val}"
        break
      fi
    fi
  done
}

# Strictly passive sysfs reads for physical Ethernet ports (zero flash writes, no ethtool).
collect_eth_ports() {
  for _dir in /sys/class/net/eth* /sys/class/net/lan* /sys/class/net/wan*; do
    [ -d "${_dir}" ] || continue
    _iface="${_dir##*/}"
    case "${_iface}" in
      *.*) continue ;;
    esac
    _oper=""
    _speed=""
    _duplex=""
    _carrier=""
    if [ -r "${_dir}/operstate" ]; then
      _oper="$(cat "${_dir}/operstate" 2>/dev/null || true)"
    fi
    if [ -r "${_dir}/speed" ]; then
      _speed="$(cat "${_dir}/speed" 2>/dev/null || true)"
    fi
    if [ -r "${_dir}/duplex" ]; then
      _duplex="$(cat "${_dir}/duplex" 2>/dev/null || true)"
    fi
    if [ -r "${_dir}/carrier" ]; then
      _carrier="$(cat "${_dir}/carrier" 2>/dev/null || true)"
    fi
    printf '%s\t%s\t%s\t%s\t%s\n' "${_iface}" "${_oper}" "${_speed}" "${_duplex}" "${_carrier}"
  done
}

# Strictly passive kernel bridge FDB read (zero flash writes, no active probes).
# Prefers `bridge fdb show`, falls back to `brctl showmacs` + sysfs port_no map,
# and emits empty output if neither tool is installed.
collect_bridge_fdb() {
  if command -v bridge >/dev/null 2>&1; then
    bridge fdb show 2>/dev/null | awk '
      {
        for (i = 1; i <= NF; i++) {
          if ($i == "permanent" || $i == "self" || $i == "local") next
        }
        print
      }
    ' || true
  elif command -v brctl >/dev/null 2>&1; then
    _br="br-lan"
    if [ ! -d "/sys/class/net/${_br}/brif" ]; then
      _br=""
      for _d in /sys/class/net/*/brif; do
        [ -d "${_d}" ] || continue
        _br="${_d#/sys/class/net/}"
        _br="${_br%/brif}"
        break
      done
    fi
    if [ -n "${_br}" ] && [ -d "/sys/class/net/${_br}/brif" ]; then
      for _p in /sys/class/net/"${_br}"/brif/*; do
        [ -e "${_p}" ] || continue
        _pif="${_p##*/}"
        _pno=""
        if [ -r "${_p}/port_no" ]; then
          _pno="$(cat "${_p}/port_no" 2>/dev/null || true)"
        fi
        if [ -n "${_pno}" ]; then
          printf 'PORTMAP\t%s\t%s\n' "${_pno}" "${_pif}"
        fi
      done
      brctl showmacs "${_br}" 2>/dev/null | awk '
        NR == 1 && tolower($1) == "port" { next }
        tolower($3) == "yes" { next }
        { print }
      ' || true
    fi
  fi
}

# Strictly passive connected-station reads only (NEVER active Wi-Fi scans).
collect_wifi() {
  _has_iwinfo=0
  if command -v iwinfo >/dev/null 2>&1; then
    _has_iwinfo=1
  fi
  _found=0
  if command -v ubus >/dev/null 2>&1; then
    _objs="$(ubus -t 3 list 'hostapd.*' 2>/dev/null || true)"
    for _obj in ${_objs}; do
      case "${_obj}" in
        hostapd.*)
          _iface="${_obj#hostapd.}"
          [ -n "${_iface}" ] || continue
          _found=1
          printf '===IFACE:%s===\n' "${_iface}"
          ubus -t 3 call "${_obj}" get_clients 2>/dev/null || true
          if [ "${_has_iwinfo}" = "1" ]; then
            iwinfo "${_iface}" info 2>/dev/null || true
          fi
          ;;
      esac
    done
  fi
  if [ "${_found}" = "0" ] && [ "${_has_iwinfo}" = "1" ]; then
    _ifaces="$(iwinfo 2>/dev/null | awk '/^[^ \t].*ESSID:/ { print $1 }' || true)"
    for _iface in ${_ifaces}; do
      printf '===IFACE:%s===\n' "${_iface}"
      iwinfo "${_iface}" info 2>/dev/null || true
      iwinfo "${_iface}" assoclist 2>/dev/null || true
    done
  fi
}

# Print $1 only when it is a short plain token or phrase. Anything containing a URL,
# path, quote, or newline is dropped, so list URLs can never pass through.
adblock_safe_value() {
  case "$1" in
    *[!A-Za-z0-9._\ \(\)-]*) return 0 ;;
  esac
  if [ "${#1}" -le 48 ]; then
    printf '%s' "$1"
  fi
}

# Read one service-level procd data field from ${_ab_json}. The JSON goes over stdin
# because it contains list URLs that must not show up in process arguments.
adblock_field() {
  printf '%s' "${_ab_json}" | jsonfilter -e "@['adblock-fast'].data.$1" 2>/dev/null || true
}

# Optional adblock-fast status (read-only). Prints nothing when it is not installed.
# The raw `ubus` reply holds list URLs and error details, so only allowlisted values
# are extracted here and everything else stays on the router.
write_adblock_field() {
  [ -x /etc/init.d/adblock-fast ] || return 0
  _ab_enabled=""
  _ab_status=""
  _ab_entries=""
  _ab_dns=""
  _ab_version=""
  _ab_updated=""

  if command -v uci >/dev/null 2>&1; then
    # Same truthy values as adblock-fast; an unset option means disabled.
    case "$(uci -q get adblock-fast.config.enabled 2>/dev/null || true)" in
      1|yes|on|true) _ab_enabled=1 ;;
      *) _ab_enabled=0 ;;
    esac
    _ab_dns="$(uci -q get adblock-fast.config.dns 2>/dev/null || true)"
  fi

  _ab_json=""
  if command -v ubus >/dev/null 2>&1 && command -v jsonfilter >/dev/null 2>&1; then
    _ab_json="$(ubus -t 3 call service list '{"name":"adblock-fast"}' 2>/dev/null)" || _ab_json=""
  fi
  # A failed or unparsable reply leaves the status empty (unknown), never "stopped".
  if [ -n "${_ab_json}" ] && printf '%s' "${_ab_json}" | jsonfilter -e '@' >/dev/null 2>&1; then
    _ab_status="$(adblock_field status)"
    # procd drops the service data on stop; adblock-fast itself reads that as stopped.
    [ -n "${_ab_status}" ] || _ab_status="statusStopped"
    _ab_entries="$(adblock_field entries)"
    _ab_version="$(adblock_field version)"
    _ab_live_dns="$(adblock_field dns)"
    [ -z "${_ab_live_dns}" ] || _ab_dns="${_ab_live_dns}"
    # Modification time of the generated block list. The path is not sent.
    _ab_file="$(adblock_field outputFile)"
    if [ -n "${_ab_file}" ] && [ -s "${_ab_file}" ]; then
      _ab_updated="$(date -r "${_ab_file}" +%s 2>/dev/null || true)"
    fi
  fi
  # adblock-fast publishes its status only once a start/download run has finished,
  # so a run in progress is visible only as a process.
  if command -v pgrep >/dev/null 2>&1 \
    && pgrep -f '/lib/adblock-fast/cli\.uc -- start' >/dev/null 2>&1; then
    _ab_status="statusStarting"
  fi
  case "${_ab_entries}" in *[!0-9]*) _ab_entries="" ;; esac
  case "${_ab_updated}" in *[!0-9]*) _ab_updated="" ;; esac

  printf ',"adblock":{'
  printf '%s' "${_ab_enabled}" | write_json_field '' 'enabled'
  adblock_safe_value "${_ab_status}" | write_json_field ',' 'status'
  adblock_safe_value "${_ab_entries}" | write_json_field ',' 'entries'
  adblock_safe_value "${_ab_dns}" | write_json_field ',' 'dns'
  adblock_safe_value "${_ab_version}" | write_json_field ',' 'version'
  adblock_safe_value "${_ab_updated}" | write_json_field ',' 'list_updated'
  printf '}'
}

# Provider domains that may be reported. Keep in sync with backend/app/doh.py.
DOH_PROVIDERS="cloudflare-dns.com one.one.one.one cloudflare-gateway.com dns.google
quad9.net nextdns.io adguard-dns.com adguard.com controld.com mullvad.net opendns.com
umbrella.com cleanbrowsing.org rethinkdns.com decloudus.com dns.sb he.net cira.ca
joindns4.eu wikimedia-dns.org applied-privacy.net digitale-gesellschaft.ch libredns.gr
dnsforge.de alidns.com doh.pub"

# Reduce a resolver URL to a domain from DOH_PROVIDERS, or "custom". The URL's path
# and subdomain can hold a private profile ID, so no part of the URL is printed.
doh_provider() {
  _doh_host="${1#*://}"
  _doh_host="${_doh_host%%[/?#]*}"
  _doh_host="${_doh_host##*@}"
  _doh_host="${_doh_host%%:*}"
  _doh_host="$(printf '%s' "${_doh_host%.}" | tr 'A-Z' 'a-z')"
  case "${_doh_host}" in
    1.1.1.1|1.0.0.1) _doh_host="cloudflare-dns.com" ;;
    8.8.8.8|8.8.4.4) _doh_host="dns.google" ;;
    9.9.9.9) _doh_host="quad9.net" ;;
  esac
  for _doh_known in ${DOH_PROVIDERS}; do
    case ".${_doh_host}" in
      *".${_doh_known}")
        printf '%s' "${_doh_known}"
        return 0
        ;;
    esac
  done
  printf 'custom'
}

# Optional https-dns-proxy listener map (read-only UCI): listen address, port, and
# provider domain only. Prints nothing when it is not installed.
write_doh_listeners_field() {
  [ -x /etc/init.d/https-dns-proxy ] || return 0
  command -v uci >/dev/null 2>&1 || return 0
  _doh_default_addr="$(uci -q get https-dns-proxy.config.listen_addr 2>/dev/null || true)"
  _doh_i=0
  _doh_sep=""
  printf ',"doh_listeners":['
  while [ "${_doh_i}" -lt 16 ]; do
    _doh_cfg="https-dns-proxy.@https-dns-proxy[${_doh_i}]"
    uci -q get "${_doh_cfg}" >/dev/null 2>&1 || break
    _doh_url="$(uci -q get "${_doh_cfg}.resolver_url" 2>/dev/null || true)"
    _doh_addr="$(uci -q get "${_doh_cfg}.listen_addr" 2>/dev/null || true)"
    _doh_port="$(uci -q get "${_doh_cfg}.listen_port" 2>/dev/null || true)"
    # Same defaults as the package's init script: the global listen address, and
    # 5053 plus the number of instances before this one.
    _doh_addr="${_doh_addr:-${_doh_default_addr:-127.0.0.1}}"
    _doh_port="${_doh_port:-$((5053 + _doh_i))}"
    _doh_i=$((_doh_i + 1))
    case "${_doh_url}" in [Hh][Tt][Tt][Pp][Ss]://*) ;; *) continue ;; esac
    case "${_doh_addr}" in *[!0-9A-Fa-f:.]*) continue ;; esac
    case "${_doh_port}" in *[!0-9]*) continue ;; esac
    printf '%s{' "${_doh_sep}"
    printf '%s' "${_doh_addr}" | write_json_field '' 'address'
    printf '%s' "${_doh_port}" | write_json_field ',' 'port'
    doh_provider "${_doh_url}" | write_json_field ',' 'provider'
    printf '}'
    _doh_sep=","
  done
  printf ']'
}

build_telemetry_payload() {
  printf '{'
  collect_router_name | write_json_field '' 'router_name'
  { if [ -r /etc/openwrt_release ]; then cat /etc/openwrt_release 2>/dev/null || true; fi; } | write_json_field ',' 'openwrt_release_raw'
  { if [ -r /proc/loadavg ]; then cat /proc/loadavg 2>/dev/null || true; fi; } | write_json_field ',' 'loadavg_raw'
  { if [ -r /proc/uptime ]; then cat /proc/uptime 2>/dev/null || true; fi; } | write_json_field ',' 'uptime_raw'
  { if [ -r /proc/meminfo ]; then awk '/^(MemTotal|MemFree|MemAvailable|Buffers|Cached):/' /proc/meminfo 2>/dev/null || true; fi; } | write_json_field ',' 'meminfo_raw'
  collect_temp | write_json_field ',' 'temp_raw'
  { if [ -r /proc/net/dev ]; then cat /proc/net/dev 2>/dev/null || true; fi; } | write_json_field ',' 'net_dev_raw'
  collect_eth_ports | write_json_field ',' 'eth_ports_raw'
  { if command -v ubus >/dev/null 2>&1; then ubus -t 3 call network.interface.wan status 2>/dev/null || true; fi; } | write_json_field ',' 'wan_status_raw'
  { if command -v ip >/dev/null 2>&1; then ip neigh show 2>/dev/null || true; fi; } | write_json_field ',' 'neighbors_raw'
  collect_bridge_fdb | write_json_field ',' 'bridge_fdb_raw'
  { if [ -r /tmp/hosts/odhcpd ]; then cat /tmp/hosts/odhcpd 2>/dev/null || true; fi; } | write_json_field ',' 'odhcpd_raw'
  collect_wifi | write_json_field ',' 'wifi_raw'
  # Only emit WireGuard peer rows with preshared key redacted (never transmit interface private keys or PSKs)
  { if command -v wg >/dev/null 2>&1; then wg show all dump 2>/dev/null | awk -F '\t' 'NF >= 8 { $3 = "(redacted)"; OFS = "\t"; print }' || true; fi; } | write_json_field ',' 'wireguard_raw'
  write_adblock_field || true
  write_doh_listeners_field || true
  printf '}\n'
}

push_leases() {
  if [ ! -f /tmp/dhcp.leases ]; then
    echo "No /tmp/dhcp.leases found" >&2
    exit 1
  fi
  require_token
  acquire_lock
  # JSON-escape into a 0600 tmpfs file (zero flash writes, avoids ARG_MAX / ps exposure)
  make_tmp_payload "watchdog-leases"
  {
    printf '{"content":"'
    json_escape_stdin < /tmp/dhcp.leases
    printf '"}\n'
  } > "${TMP_PAYLOAD}"
  http_post_file "${INGEST_BASE_URL}/api/ingest/leases" "${TMP_PAYLOAD}" || {
    _rc=$?
    cleanup_tmp
    return "${_rc}"
  }
  cleanup_tmp
  echo ""
}

push_telemetry() {
  require_token
  acquire_lock
  # Build passive RAM/procfs/ubus snapshot in a 0600 tmpfs file (zero flash writes)
  make_tmp_payload "watchdog-telemetry"
  build_telemetry_payload > "${TMP_PAYLOAD}"
  http_post_file "${INGEST_BASE_URL}/api/ingest/telemetry" "${TMP_PAYLOAD}" || {
    _rc=$?
    cleanup_tmp
    return "${_rc}"
  }
  cleanup_tmp
  echo ""
}

push_all() {
  require_token
  acquire_lock
  if [ -f /tmp/dhcp.leases ]; then
    # Fail fast if the Watchdog host is offline so we don't pay a second timeout.
    push_leases || return $?
  fi
  push_telemetry
}

recommend_log_size_kb() {
  if [ -n "${WATCHDOG_LOG_SIZE_KB}" ]; then
    case "${WATCHDOG_LOG_SIZE_KB}" in
      ''|*[!0-9]*) ;;
      *)
        if [ "${WATCHDOG_LOG_SIZE_KB}" -gt 0 ]; then
          printf '%s' "${WATCHDOG_LOG_SIZE_KB}"
          return 0
        fi
        ;;
    esac
  fi
  _mem_kb=0
  if [ -r /proc/meminfo ]; then
    _mem_kb="$(awk '/^MemTotal:/ { print $2; exit }' /proc/meminfo 2>/dev/null || echo 0)"
  fi
  case "${_mem_kb}" in
    ''|*[!0-9]*) _mem_kb=0 ;;
  esac
  if [ "${_mem_kb}" -ge 262144 ]; then
    printf '2048'
  elif [ "${_mem_kb}" -ge 131072 ]; then
    printf '512'
  fi
}

# List this script and its settings in /etc/sysupgrade.conf, because a sysupgrade
# that keeps settings still drops files in /root that are not listed there.
keep_files_on_upgrade() {
  _conf=/etc/sysupgrade.conf
  _script="$(readlink -f "$0" 2>/dev/null || true)"
  if [ ! -f "${_script}" ]; then
    echo "WARNING: could not find this script's own path" >&2
    return 1
  fi
  case "${_script}" in
    /tmp/*)
      echo "WARNING: ${_script} is in RAM and is lost at every reboot; copy it to /root and run --setup again" >&2
      return 1
      ;;
  esac

  _missing=""
  for _file in "${_script}" /root/.watchdog-env; do
    if ! grep -qxF -- "${_file}" "${_conf}" 2>/dev/null; then
      _missing="${_missing}${_file}
"
    fi
  done
  # Skip the flash write when both files are already listed.
  [ -n "${_missing}" ] || return 0

  # Do not join the first new line onto a last line that has no newline.
  if [ -s "${_conf}" ] && [ -n "$(tail -c 1 "${_conf}")" ]; then
    _missing="
${_missing}"
  fi
  printf '%s' "${_missing}" >> "${_conf}" || return 1
  echo "==> Added this script and /root/.watchdog-env to ${_conf}, so they survive upgrades that keep settings"
}

setup_openwrt() {
  require_token
  if ! command -v uci >/dev/null 2>&1; then
    echo "ERROR: uci not found; --setup must be run on an OpenWrt router" >&2
    exit 1
  fi

  echo "==> Configuring OpenWrt dnsmasq query logging (extra) + remote UDP syslog -> ${WATCHDOG_HOST}:${WATCHDOG_SYSLOG_PORT}"

  _dhcp_changed=0
  if [ "$(uci -q get dhcp.@dnsmasq[0].logqueries 2>/dev/null || true)" != "1" ]; then
    uci set dhcp.@dnsmasq[0].logqueries='1'
    _dhcp_changed=1
  fi
  if [ "${_dhcp_changed}" = "1" ]; then
    uci commit dhcp
  fi

  if ! grep -q -- '--log-queries=extra' /etc/init.d/dnsmasq 2>/dev/null; then
    if ! grep -Eq '^[[:space:]]*log-queries=extra([[:space:]]|$)' /etc/dnsmasq.conf 2>/dev/null; then
      echo 'log-queries=extra' >> /etc/dnsmasq.conf
    fi
  fi

  _sys_changed=0
  if [ "$(uci -q get system.@system[0].log_ip 2>/dev/null || true)" != "${WATCHDOG_HOST}" ]; then
    uci set system.@system[0].log_ip="${WATCHDOG_HOST}"
    _sys_changed=1
  fi
  if [ "$(uci -q get system.@system[0].log_port 2>/dev/null || true)" != "${WATCHDOG_SYSLOG_PORT}" ]; then
    uci set system.@system[0].log_port="${WATCHDOG_SYSLOG_PORT}"
    _sys_changed=1
  fi
  # Keep UDP (fire-and-forget) so logd/dnsmasq never block if the Watchdog host is asleep.
  if [ "$(uci -q get system.@system[0].log_proto 2>/dev/null || true)" != "udp" ]; then
    uci set system.@system[0].log_proto='udp'
    _sys_changed=1
  fi
  # Size the in-memory logd ring buffer for log-queries=extra so DNS traffic does not
  # evict kernel/firewall/Wi-Fi logs every minute while the Watchdog host is offline.
  _target_log_size="$(recommend_log_size_kb)"
  if [ -n "${_target_log_size}" ]; then
    _cur_log_size="$(uci -q get system.@system[0].log_size 2>/dev/null || true)"
    case "${_cur_log_size}" in
      ''|*[!0-9]*) _cur_log_size=0 ;;
    esac
    if [ -n "${WATCHDOG_LOG_SIZE_KB}" ] && [ "${_cur_log_size}" != "${_target_log_size}" ]; then
      uci set system.@system[0].log_size="${_target_log_size}"
      _sys_changed=1
    elif [ "${_cur_log_size}" -lt "${_target_log_size}" ]; then
      uci set system.@system[0].log_size="${_target_log_size}"
      _sys_changed=1
    fi
  fi
  if [ "${_sys_changed}" = "1" ]; then
    uci commit system
  fi

  if ! keep_files_on_upgrade; then
    echo "WARNING: /etc/sysupgrade.conf was not updated, so an OpenWrt upgrade may remove this script and /root/.watchdog-env" >&2
  fi

  # Restart logd before dnsmasq so dnsmasq's ujail bind-mounts the fresh /dev/log socket.
  if [ -x /etc/init.d/log ]; then
    /etc/init.d/log restart
  fi
  if [ -x /etc/init.d/dnsmasq ]; then
    /etc/init.d/dnsmasq restart
  fi

  if [ -f /tmp/dhcp.leases ]; then
    echo "==> Pushing initial /tmp/dhcp.leases..."
    push_leases
  else
    echo "==> Skipping initial /tmp/dhcp.leases push (file not found yet)"
  fi

  echo "==> Pushing initial passive router telemetry..."
  push_telemetry

  echo "==> Done! Save credentials in /root/.watchdog-env (chmod 600):"
  echo "    WATCHDOG_HOST=${WATCHDOG_HOST}"
  echo "    WATCHDOG_INGEST_SCHEME=${WATCHDOG_INGEST_SCHEME}"
  echo "    WATCHDOG_INGEST_PORT=${WATCHDOG_INGEST_PORT}"
  echo "    WATCHDOG_INGEST_TOKEN=<token from data/.ingest_token>"
  echo "==> Then add a cron entry to sync DHCP leases + passive telemetry every 2 minutes:"
  echo "    */2 * * * * /root/openwrt-shipper.sh --push-all >/dev/null 2>&1"
  echo "    (or every 5 minutes: */5 * * * * /root/openwrt-shipper.sh --push-all >/dev/null 2>&1)"
}

case "${1:-}" in
  --setup) setup_openwrt ;;
  --push-leases) push_leases ;;
  --push-telemetry) push_telemetry ;;
  --push-all) push_all ;;
  *)
    echo "Usage: WATCHDOG_HOST=<thinkpad-ip> WATCHDOG_INGEST_TOKEN=<token> $0 [--setup | --push-leases | --push-telemetry | --push-all]"
    exit 1
    ;;
esac
