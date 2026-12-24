#!/bin/sh
# OpenWrt helper script: enables dnsmasq log-queries=extra, sends the DNS and Wi-Fi logs
# and /tmp/dhcp.leases to your Watchdog container, and pushes strictly passive router
# telemetry (procfs/sysfs/ubus/iwinfo/wg) with zero flash writes.
#
# Settings go in /root/.watchdog-env (chmod 600), which keeps the token out of the crontab
# and process lists. For a new install:
#   WATCHDOG_HOST=192.168.1.20
#   WATCHDOG_INGEST_TOKEN=<token>
#   WATCHDOG_INGEST_MODE=encrypted
#
# Usage on OpenWrt:
#   sh openwrt-shipper.sh --setup           # Once, and after changing the host or mode
#   sh openwrt-shipper.sh --push-all        # Leases and telemetry, by cron every 2 minutes
#   sh openwrt-shipper.sh --push-logs       # Encrypted mode only, by cron every minute
#   sh openwrt-shipper.sh --push-leases     # Only the leases
#   sh openwrt-shipper.sh --push-telemetry  # Only the telemetry
#
# Encrypted mode sends everything over HTTPS. Plain mode sends the logs over UDP syslog and
# the rest, with the token, over HTTP. See docs/router-setup.md.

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
# Keep "plain" here. New installs set "encrypted" in the file above. Without the setting, the
# router was set up before that, and a new copy of this script must not switch it.
WATCHDOG_INGEST_MODE="${WATCHDOG_INGEST_MODE:-plain}"
WATCHDOG_INGEST_TLS_PORT="${WATCHDOG_INGEST_TLS_PORT:-8443}"

INGEST_BASE_URL="${WATCHDOG_INGEST_SCHEME}://${WATCHDOG_HOST}:${WATCHDOG_INGEST_PORT}"

# Encrypted mode. The certificate is a copy of data/ingest-tls.crt from the host, and is
# only valid for this name.
TLS_NAME="openwrt-watchdog.internal"
TLS_CERT="/root/ingest-tls.crt"
TLS_TIMEOUT=10
if [ "${WATCHDOG_INGEST_MODE}" = "encrypted" ]; then
  INGEST_BASE_URL="https://${TLS_NAME}:${WATCHDOG_INGEST_TLS_PORT}"
fi
# In RAM. Unlike /tmp, only root can create files in /var/run.
RUN_DIR="/var/run/watchdog"
LOG_POLL_SECONDS=5
LOG_RUN_SECONDS=56  # Less than a minute, so that the next cron run finds the lock free
LOG_LOCK_WAIT_SECONDS=20
LOG_FEW_LINES=100
LOG_MAX_LINES=4000
LOG_PART_LINES=1000
HTTPS_CLIENT=""
HOSTS_BACKUP=""
LOG_TMP=""
LOGD_PID=""
LOGD_ID=""
SYNCED_LOGD_ID=""
LAST_ID=""

TMP_PAYLOAD=""
LOCK_FILE="${WATCHDOG_LOCK_FILE:-/tmp/watchdog-shipper.lock}"
LOCK_STALE_MINUTES="${WATCHDOG_LOCK_STALE_MINUTES:-5}"
case "${LOCK_STALE_MINUTES}" in
  ''|*[!0-9]*) LOCK_STALE_MINUTES=5 ;;
esac
LOCK_HELD=0
LOCK_MODE=""
KEEP_LOCK_FILE=0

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
      if [ "${KEEP_LOCK_FILE}" != "1" ]; then
        rm -f "${LOCK_FILE}"
      fi
      exec 9>&-
    else
      rmdir "${LOCK_FILE}" 2>/dev/null || rm -rf "${LOCK_FILE}"
    fi
    LOCK_HELD=0
    LOCK_MODE=""
  fi
}

# Undo the change to /etc/hosts, unless --setup got far enough to keep it.
restore_hosts() {
  if [ -n "${HOSTS_BACKUP}" ]; then
    cat "${HOSTS_BACKUP}" > /etc/hosts
    rm -f "${HOSTS_BACKUP}"
    HOSTS_BACKUP=""
  fi
}

cleanup_all() {
  cleanup_tmp
  if [ -n "${LOG_TMP}" ]; then
    rm -f "${LOG_TMP}.raw" "${LOG_TMP}.part"
    LOG_TMP=""
  fi
  restore_hosts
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

try_lock_mkdir() {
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
  return 1
}

try_lock() {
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
    return 1
  fi
  try_lock_mkdir
}

acquire_lock() {
  # Another cron invocation is already running; skip cleanly instead of piling up.
  try_lock || exit 0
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

fail() {
  echo "ERROR: $*" >&2
  return 1
}

make_run_dir() {
  # no-ca stays empty; see https_post.
  [ -d "${RUN_DIR}/no-ca" ] || ( umask 077 && mkdir -p "${RUN_DIR}/no-ca" )
}

# Encrypted mode never uses `wget`: GNU wget also trusts the system's certificates, and
# BusyBox wget does not check any.
find_https_client() {
  [ -z "${HTTPS_CLIENT}" ] || return 0
  if command -v curl >/dev/null 2>&1; then
    HTTPS_CLIENT="curl"
  elif command -v uclient-fetch >/dev/null 2>&1 \
    && uclient-fetch --help 2>&1 | grep -q -- '--header'; then
    HTTPS_CLIENT="uclient-fetch"
  else
    fail "encrypted mode needs curl on this OpenWrt version, because its wget cannot send the token. Run: opkg update && opkg install curl"
  fi
}

check_hosts_entry() {
  while read -r _address _name _; do
    if [ "${_name}" = "${TLS_NAME}" ] && [ "${_address}" = "${WATCHDOG_HOST}" ]; then
      return 0
    fi
  done < /etc/hosts
  fail "/etc/hosts does not map ${TLS_NAME} to ${WATCHDOG_HOST}. Run --setup again"
}

# POST a file over HTTPS and print the reply. Only ${TLS_CERT} is trusted, not the system's
# certificates. That matters for the token: uclient-fetch on OpenWrt 24.10 sends it before
# it rejects a wrong name, but sends nothing to a server without this certificate's key.
https_post() {
  _url="$1"
  _file="$2"
  # curl and uclient-fetch may ignore a missing certificate file.
  [ -s "${TLS_CERT}" ] || { missing_certificate; return 1; }
  # Without the entry, the name would be looked up in DNS.
  check_hosts_entry && find_https_client && make_run_dir || return 1
  _rc=0
  # The command's stdout goes to fd 3, this function's stdout. Its errors are captured.
  if [ "${HTTPS_CLIENT}" = "curl" ]; then
    _escaped_tok="$(printf '%s' "${WATCHDOG_INGEST_TOKEN}" | tr -d '\r\n' | sed 's/\\/\\\\/g; s/"/\\"/g')"
    # -q ignores ~/.curlrc. --capath replaces a certificate folder built into curl.
    { _error="$(printf 'header = "Authorization: Bearer %s"\n' "${_escaped_tok}" \
      | curl -q -fsS --connect-timeout 5 --max-time "${TLS_TIMEOUT}" \
        --proto =https --noproxy '*' \
        --cacert "${TLS_CERT}" --capath "${RUN_DIR}/no-ca" \
        -K - \
        -H "Content-Type: application/json" \
        --data-binary "@${_file}" \
        "${_url}" 2>&1 >&3)" || _rc=$?; } 3>&1
  else
    { _error="$(uclient-fetch -O - --no-proxy --timeout="${TLS_TIMEOUT}" \
        --ca-certificate="${TLS_CERT}" \
        --header="Content-Type: application/json" \
        --header="Authorization: Bearer ${WATCHDOG_INGEST_TOKEN}" \
        --post-file="${_file}" \
        "${_url}" 2>&1 >&3)" || _rc=$?; } 3>&1
  fi
  [ "${_rc}" = "0" ] || explain_https_error "${_error}" || true
  return "${_rc}"
}

missing_certificate() {
  fail "${TLS_CERT} is missing or empty. From the Watchdog folder on the host, run: scp -O data/ingest-tls.crt root@<router>:${TLS_CERT}"
}

# Turn the output of a failed curl or uclient-fetch into one clear message.
explain_https_error() {
  _where="${WATCHDOG_HOST} port ${WATCHDOG_INGEST_TLS_PORT}"
  case "$1" in
    *'rror: 401'*|*'rror 401'*)
      fail "wrong token. WATCHDOG_INGEST_TOKEN must match data/.ingest_token on the host" ;;
    *'rror: 403'*|*'rror 403'*)
      fail "Watchdog does not allow this router's address. Check WATCHDOG_ALLOWED_INGEST_IPS on the host" ;;
    *'rror: 404'*|*'rror 404'*)
      fail "this Watchdog is too old for encrypted logs. Update it on the host first" ;;
    *'rror: 503'*|*'rror 503'*)
      fail "Watchdog is busy, out of disk space, or has no ingest token. Try again, then check its log" ;;
    *'rror: '[45][0-9][0-9]*|*'HTTP error '*)
      fail "Watchdog refused the upload: $(printf '%s' "$1" | grep -i 'error' | head -n 1)" ;;
    *'does not match'*|*'subject name matches'*)
      fail "the certificate is for another name than ${TLS_NAME}. Copy data/ingest-tls.crt from the host again" ;;
    *'certificate'*|*'verif'*)
      if [ "$(date +%Y)" -lt 2020 ]; then
        fail "the router's clock is wrong ($(date)), so it cannot check the certificate"
      else
        fail "${TLS_CERT} is not the certificate that ${_where} uses. Copy data/ingest-tls.crt from the host again. Also check the router's clock: $(date)"
      fi ;;
    *'imed out'*)
      fail "no answer from ${_where}. Usually the host's firewall blocks TCP ${WATCHDOG_INGEST_TLS_PORT}, or the host is off" ;;
    *)
      fail "cannot connect to ${_where}. Check that Watchdog runs with its encrypted port on, and that the host's firewall allows it ($(printf '%s' "$1" | tail -n 1))" ;;
  esac
}

http_post_file() {
  if [ "${WATCHDOG_INGEST_MODE}" = "encrypted" ]; then
    https_post "$1" "$2"
    return $?
  fi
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

# --- Encrypted mode: logs ---
#
# logd numbers its entries. Watchdog replies with the last number it has, so nothing needs
# to be remembered here between runs. backend/app/log_batches.py describes the format.

# Set DISTANCE to $1 - $2. The numbers are 32 bits and wrap from 2147483647 to -2147483648.
id_distance() {
  DISTANCE=$(($1 - $2))
  if [ "${DISTANCE}" -gt 2147483647 ]; then
    DISTANCE=$((DISTANCE - 4294967296))
  elif [ "${DISTANCE}" -lt -2147483648 ]; then
    DISTANCE=$((DISTANCE + 4294967296))
  fi
}

# Set LOGD_ID to logd's process ID and start time, which change when its numbers restart.
read_logd_id() {
  [ -n "${LOGD_PID}" ] || return 1
  { read -r _stat < "/proc/${LOGD_PID}/stat"; } 2>/dev/null || return 1
  case "${_stat}" in *'(logd) '*) ;; *) return 1 ;; esac
  # shellcheck disable=SC2086
  set -- ${_stat##*) }  # Starts at field 3
  LOGD_ID="${LOGD_PID}-${20}"
}

find_logd() {
  read_logd_id && return 0
  LOGD_PID="$(pidof logd 2>/dev/null || true)"
  LOGD_PID="${LOGD_PID%% *}"
  read_logd_id || fail "logd, OpenWrt's log service, is not running"
}

seconds_up() {
  read -r _uptime _ < /proc/uptime
  SECONDS_UP="${_uptime%%.*}"
}

# Upload part of the log and set REPLY_ID to the last entry Watchdog has, or to nothing.
upload_logs() {
  read -r _boot < /proc/sys/kernel/random/boot_id || return 1
  _now="$(date +%s)"
  seconds_up
  _reply="$(https_post "${INGEST_BASE_URL}/api/ingest/logs?boot=${_boot}&logd=${LOGD_ID}&now=${_now}&uptime=${_uptime}" "$1")" || return 1
  case "${_reply}" in
    *'"last_id":'*) ;;
    *) fail "unexpected reply from Watchdog"; return 1 ;;
  esac
  REPLY_ID="${_reply#*\"last_id\":}"
  REPLY_ID="${REPLY_ID%%[,\}]*}"
  REPLY_ID="${REPLY_ID# }"
  case "${REPLY_ID#-}" in
    null) REPLY_ID="" ;;
    ''|*[!0-9]*) fail "unexpected reply from Watchdog"; return 1 ;;
  esac
}

# Write the newest log entries to ${LOG_TMP}.raw, starting at or before the first one
# after LAST_ID if logd still has it. Sets FIRST_ID, COUNT, and SKIP, the number of entries
# at the start that Watchdog already has.
read_log() {
  _max="${LOG_MAX_LINES}"
  _lines="${LOG_FEW_LINES}"
  while :; do
    [ -n "${LAST_ID}" ] || _lines="${_max}"
    if ! ubus -t 5 call log read "{\"lines\":${_lines},\"stream\":false}" > "${LOG_TMP}.raw" 2>/dev/null; then
      # logd does not answer if the reply would be over 1 MB. That is about 4,000 normal
      # lines, but fewer long ones.
      if [ "${_lines}" -gt 1000 ]; then
        _max=$((_lines - 1000))
      else
        _max=$((_lines / 2))
      fi
      if [ "${_max}" -lt 50 ]; then
        fail "could not read the router's log"
        return 1
      fi
      _lines="${_max}"
      continue
    fi
    # Each entry is 7 lines, from line 3. The last line shows that nothing is cut off.
    # For an empty log, logd returns one entry without text and time. Sending it would make
    # Watchdog take the real entry with that number for a repeat.
    # shellcheck disable=SC2046
    set -- $(awk '
      /^\t\t\t"id": / { sub(/,$/, "", $2); if (!n++) first = $2; last = $2 }
      /^\t\t\t"msg": "",$/ { no_text = 1 }
      /^\t\t\t"time": 0$/ { no_time = 1 }
      END {
        if (n == 1 && no_text && no_time) n = 0
        if ($0 == "}") print n + 0, first, last
      }
    ' "${LOG_TMP}.raw")
    COUNT="${1:-}"
    FIRST_ID="${2:-}"
    if [ -z "${COUNT}" ]; then
      fail "the router's log could not be read completely. Is /tmp full?"
      return 1
    fi
    SKIP=0
    [ "${COUNT}" -gt 0 ] && [ -n "${LAST_ID}" ] || return 0
    id_distance "$3" "${LAST_ID}"
    if [ "${DISTANCE}" -lt 0 ]; then
      # Watchdog's number is not in this log, so send all of it.
      LAST_ID=""
      continue
    fi
    _behind="${DISTANCE}"
    id_distance "$3" "${FIRST_ID}"
    if [ "${DISTANCE}" -ne $((COUNT - 1)) ]; then
      return 0  # Numbers are missing in between. Send it all; Watchdog skips repeats.
    fi
    if [ "${_behind}" -le "${COUNT}" ]; then
      SKIP=$((COUNT - _behind))
      return 0
    fi
    # Entries are missing before the first one. Read again with more lines, and with some
    # to spare for new ones, unless this was already everything there is.
    if [ "${COUNT}" -lt "${_lines}" ] || [ "${_lines}" -ge "${_max}" ]; then
      return 0
    fi
    _lines=$((_behind + _behind / 4 + LOG_FEW_LINES))
    [ "${_lines}" -le "${_max}" ] || _lines="${_max}"
  done
}

# Send all log entries that Watchdog does not have yet.
poll_logs() {
  find_logd || return 1
  if [ "${SYNCED_LOGD_ID}" != "${LOGD_ID}" ]; then
    # An empty upload returns the last number. It also avoids reading a large log again
    # and again while the host is off.
    : > "${LOG_TMP}.part" || return 1
    upload_logs "${LOG_TMP}.part" || return 1
    LAST_ID="${REPLY_ID}"
    SYNCED_LOGD_ID="${LOGD_ID}"
  fi
  read_log || return 1
  if ! read_logd_id || [ "${LOGD_ID}" != "${SYNCED_LOGD_ID}" ]; then
    return 0  # logd just restarted: this may be the new log. The next poll sorts it out.
  fi
  while [ "${SKIP}" -lt "${COUNT}" ]; do
    _sent=$((SKIP + LOG_PART_LINES))
    [ "${_sent}" -le "${COUNT}" ] || _sent="${COUNT}"
    _end=$((2 + 7 * _sent))
    if ! sed -n "$((3 + 7 * SKIP)),${_end}p;${_end}q" "${LOG_TMP}.raw" > "${LOG_TMP}.part" \
      || ! upload_logs "${LOG_TMP}.part"; then
      SYNCED_LOGD_ID=""
      return 1
    fi
    # Accepted, so continue after it, even if Watchdog's last number did not change.
    id_distance "$((FIRST_ID + _sent - 1))" 0
    LAST_ID="${DISTANCE}"
    SKIP="${_sent}"
    seconds_up
    [ "${SECONDS_UP}" -lt "${LOG_STOP_AT}" ] || return 0
  done
}

push_logs() {
  if [ "${WATCHDOG_INGEST_MODE}" != "encrypted" ]; then
    fail "--push-logs needs WATCHDOG_INGEST_MODE=encrypted in /root/.watchdog-env"
    exit 1
  fi
  require_token
  find_https_client || exit 1
  umask 077
  make_run_dir
  trap 'exit 143' INT TERM
  # Counts from here, not from getting the lock. So a run that waits still ends on time,
  # and the next one does not have to wait longer.
  seconds_up
  LOG_STOP_AT=$((SECONDS_UP + LOG_RUN_SECONDS))
  _give_up_at=$((SECONDS_UP + LOG_LOCK_WAIT_SECONDS))
  # Not the lock of --push-all, so that neither can hold up the other.
  LOCK_FILE="${RUN_DIR}/logs.lock"
  # Removing it could let a waiting run lock the deleted file, and another one a new file.
  KEEP_LOCK_FILE=1
  # A run takes over a minute when Watchdog does not answer. Wait for its last upload to
  # time out, but less than a minute, so that at most one run waits.
  until try_lock; do
    seconds_up
    [ "${SECONDS_UP}" -lt "${_give_up_at}" ] || exit 0
    sleep 1
  done
  # Fixed names, so a killed run leaves at most one copy, which the next run replaces.
  LOG_TMP="${RUN_DIR}/logs"
  while :; do
    _status=0
    poll_logs || _status=1
    : > "${LOG_TMP}.raw"  # Free the memory while waiting
    : > "${LOG_TMP}.part"
    seconds_up
    [ $((SECONDS_UP + LOG_POLL_SECONDS)) -lt "${LOG_STOP_AT}" ] || break
    sleep "${LOG_POLL_SECONDS}"
  done
  exit "${_status}"
}

# Stop runs of --push-logs, which may still use old settings. One can be waiting for the
# lock of another.
stop_log_push() {
  # Only the runs themselves, not a shell with a longer command line that names them.
  _pattern="^[^ ]*sh [^ ]*${0##*/} --push-logs *\$"
  _tries=0
  while [ "${_tries}" -lt 15 ]; do
    _pids="$(pgrep -f "${_pattern}" 2>/dev/null || true)"
    [ -n "${_pids}" ] || return 0
    # shellcheck disable=SC2086
    kill ${_pids} 2>/dev/null || true
    sleep 1
    _tries=$((_tries + 1))
  done
}

# --- Encrypted mode: setup ---

# Set the address of ${TLS_NAME} in /etc/hosts, or remove it if $1 is empty. Only touches
# lines with this one name. Keeps a backup until the caller clears HOSTS_BACKUP.
set_hosts_entry() {
  make_run_dir
  if ! awk -v name="${TLS_NAME}" -v address="$1" '
    {
      line = $0
      sub(/#.*/, "", line)
      n = split(line, field, /[ \t\r]+/)
      if (n && field[n] == "") n--
      first = (field[1] == "") ? 2 : 1
      for (i = first + 1; i <= n; i++) {
        if (field[i] != name) continue
        if (n - first == 1) next
        exit 1
      }
      print
    }
    END { if (address != "") print address " " name " # added by openwrt-shipper.sh" }
  ' /etc/hosts > "${RUN_DIR}/hosts.new"; then
    rm -f "${RUN_DIR}/hosts.new"
    fail "a line in /etc/hosts lists ${TLS_NAME} together with other names. Remove it from that line, then run --setup again"
    return 1
  fi
  if ! cmp -s /etc/hosts "${RUN_DIR}/hosts.new"; then
    cat /etc/hosts > "${RUN_DIR}/hosts.old"
    HOSTS_BACKUP="${RUN_DIR}/hosts.old"
    cat "${RUN_DIR}/hosts.new" > /etc/hosts
  fi
  rm -f "${RUN_DIR}/hosts.new"
}

keep_hosts_entry() {
  HOSTS_BACKUP=""
  rm -f "${RUN_DIR}/hosts.old"
}

# Make the crontab hold exactly one --push-logs job, for the script $1, or none if $1 is
# empty. Keeps the schedule of an existing job for that script. Sets CRON_CHANGED.
#
# The job must end with "&". crond does not start a job that it thinks is still running, and
# at the start of a minute it does not know yet that a job ended in the last 10 seconds. So
# it would skip every second run. In the background, the job ends for crond at once, and the
# script's own lock prevents two runs.
set_log_cron_job() {
  _crontab=/etc/crontabs/root
  make_run_dir
  {
    [ ! -f "${_crontab}" ] || cat "${_crontab}"
  } | awk -v any="${0##*/} --push-logs" -v script="$1" '
      /^[ \t]*#/ || !index($0, any) { print; next }
      script != "" && !found && index($0, " " script " --push-logs") {
        found = 1
        sub(/[ \t]+$/, "")
        if ($0 !~ /[^&]&$/) $0 = $0 " &"
        print
      }
      END {
        if (script != "" && !found)
          print "* * * * * sh " script " --push-logs >/dev/null 2>&1 &"
      }
    ' > "${RUN_DIR}/crontab.new" || return 1
  if [ -f "${_crontab}" ] && cmp -s "${_crontab}" "${RUN_DIR}/crontab.new"; then
    rm -f "${RUN_DIR}/crontab.new"
    return 0
  fi
  ( umask 077 && cat "${RUN_DIR}/crontab.new" > "${_crontab}" ) || return 1
  rm -f "${RUN_DIR}/crontab.new"
  CRON_CHANGED=1
}

restart_cron() {
  [ -x /etc/init.d/cron ] || return 1
  /etc/init.d/cron enable && /etc/init.d/cron restart || return 1
  _tries=0
  while ! pidof crond >/dev/null 2>&1; do
    _tries=$((_tries + 1))
    [ "${_tries}" -lt 10 ] || return 1
    sleep 1
  done
}

check_certificate_file() {
  [ -s "${TLS_CERT}" ] || { missing_certificate; return 1; }
  if grep -q 'PRIVATE KEY' "${TLS_CERT}"; then
    fail "${TLS_CERT} holds a private key, which must stay on the host. Delete it here and copy data/ingest-tls.crt instead"
    return 1
  fi
  if [ "$(grep -c '^-----BEGIN CERTIFICATE-----' "${TLS_CERT}")" != "1" ] \
    || ! grep -q '^-----END CERTIFICATE-----' "${TLS_CERT}"; then
    fail "${TLS_CERT} is not exactly one complete certificate. Copy data/ingest-tls.crt from the host again"
  fi
}

check_encrypted_settings() {
  if ! printf '%s\n' "${WATCHDOG_HOST}" | grep -Eq '^([0-9]{1,3}(\.[0-9]{1,3}){3}|[0-9A-Fa-f:]*:[0-9A-Fa-f:.]*)$'; then
    fail "encrypted mode needs an IP address in WATCHDOG_HOST, not a name"
    return 1
  fi
  # Cron only knows what is in the file.
  if ! (
    unset WATCHDOG_INGEST_MODE WATCHDOG_INGEST_TOKEN WATCHDOG_INGEST_TLS_PORT _host
    _host="${WATCHDOG_HOST}"
    unset WATCHDOG_HOST
    # shellcheck disable=SC1091
    . /root/.watchdog-env
    [ "${WATCHDOG_INGEST_MODE:-}" = "encrypted" ] \
      && [ -n "${WATCHDOG_INGEST_TOKEN:-}" ] \
      && [ "${WATCHDOG_HOST:-192.168.1.20}" = "${_host}" ] \
      && [ "${WATCHDOG_INGEST_TLS_PORT:-8443}" = "${1}" ]
  ) 2>/dev/null; then
    fail "save WATCHDOG_INGEST_MODE=encrypted, WATCHDOG_HOST and WATCHDOG_INGEST_TOKEN in /root/.watchdog-env, because cron only reads that file"
    return 1
  fi
  _script="$(readlink -f "$0" 2>/dev/null || true)"
  case "${_script}" in
    ''|/tmp/*|/var/*)
      fail "copy this script to /root first, because cron must find it after a reboot"
      return 1
      ;;
  esac
}

# Everything that can go wrong, checked before any log setting changes. If this fails, the
# router keeps sending what it sent before.
prepare_encrypted() {
  trap 'exit 130' INT TERM
  check_encrypted_settings "${WATCHDOG_INGEST_TLS_PORT}" \
    && check_certificate_file \
    && find_https_client \
    && make_run_dir \
    && set_hosts_entry "${WATCHDOG_HOST}" || return 1

  echo "==> Testing an encrypted upload to ${WATCHDOG_HOST}:${WATCHDOG_INGEST_TLS_PORT}"
  LOG_TMP="${RUN_DIR}/setup"
  seconds_up
  LOG_STOP_AT=$((SECONDS_UP + 120))
  # Sends the current log, so it also shows that reading the log works. Watchdog drops
  # lines that it already has from UDP.
  poll_logs || return 1

  CRON_CHANGED=0
  _quiet_cron=0
  # By default, cron logs each job it starts, which would be another line every minute.
  # From level 9 it only logs problems.
  if [ -z "$(uci -q get system.@system[0].cronloglevel 2>/dev/null || true)" ]; then
    uci set system.@system[0].cronloglevel='9' && uci commit system || return 1
    _quiet_cron=1
    CRON_CHANGED=1
  fi
  if ! set_log_cron_job "${_script}"; then
    fail "could not add the log job to /etc/crontabs/root"
    return 1
  fi
  if [ "${CRON_CHANGED}" = "1" ] || ! pidof crond >/dev/null 2>&1; then
    if ! restart_cron; then
      set_log_cron_job "" || true
      if [ "${_quiet_cron}" = "1" ]; then
        uci -q delete system.@system[0].cronloglevel && uci commit system || true
      fi
      fail "cron is not running, so nothing would send the logs"
      return 1
    fi
  fi
  stop_log_push
  keep_hosts_entry
}

# Back to plain: remove what encrypted mode added. Does nothing on other routers.
leave_encrypted() {
  CRON_CHANGED=0
  if grep -q -- '--push-logs' /etc/crontabs/root 2>/dev/null; then
    set_log_cron_job "" || true
  fi
  if [ "${CRON_CHANGED}" = "1" ]; then
    restart_cron || true
    echo "==> Removed the cron job for encrypted logs"
  fi
  stop_log_push
  if grep -Eq "^[^#]*${TLS_NAME}" /etc/hosts 2>/dev/null; then
    set_hosts_entry "" || true
    keep_hosts_entry
  fi
}

# Turn off the UDP log, but only if it goes to Watchdog.
remove_udp_log() {
  _log_ip="$(uci -q get system.@system[0].log_ip 2>/dev/null || true)"
  [ -n "${_log_ip}" ] || return 0
  _log_port="$(uci -q get system.@system[0].log_port 2>/dev/null || true)"
  _log_port="${_log_port:-514}"
  if [ "${_log_ip}" = "${WATCHDOG_HOST}" ] && [ "${_log_port}" = "${WATCHDOG_SYSLOG_PORT}" ]; then
    uci delete system.@system[0].log_ip
    uci -q delete system.@system[0].log_port || true
    uci -q delete system.@system[0].log_proto || true
    _sys_changed=1
  else
    echo "==> Kept your other log server: the router still sends its log unencrypted to ${_log_ip}:${_log_port}."
    echo "    If that is an old address of Watchdog, remove it:"
    echo "    uci delete system.@system[0].log_ip; uci commit system; /etc/init.d/log restart"
  fi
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
  _certificate=""
  if [ "${WATCHDOG_INGEST_MODE}" = "encrypted" ]; then
    _certificate="${TLS_CERT}"
  fi
  # shellcheck disable=SC2086
  for _file in "${_script}" /root/.watchdog-env ${_certificate}; do
    if ! grep -qxF -- "${_file}" "${_conf}" 2>/dev/null; then
      _missing="${_missing}${_file}
"
    fi
  done
  # Skip the flash write when all files are already listed.
  [ -n "${_missing}" ] || return 0

  # Do not join the first new line onto a last line that has no newline.
  if [ -s "${_conf}" ] && [ -n "$(tail -c 1 "${_conf}")" ]; then
    _missing="
${_missing}"
  fi
  printf '%s' "${_missing}" >> "${_conf}" || return 1
  echo "==> Added this script and /root/.watchdog-env${_certificate:+ and ${_certificate}} to ${_conf}, so they survive upgrades that keep settings"
}

setup_openwrt() {
  require_token
  if ! command -v uci >/dev/null 2>&1; then
    echo "ERROR: uci not found; --setup must be run on an OpenWrt router" >&2
    exit 1
  fi

  if [ "${WATCHDOG_INGEST_MODE}" = "encrypted" ]; then
    if ! prepare_encrypted; then
      echo "Encrypted mode is not on. The log settings did not change." >&2
      exit 1
    fi
    echo "==> It works. Turning on dnsmasq query logging (extra) and encrypted logs"
  else
    echo "==> Configuring OpenWrt dnsmasq query logging (extra) + remote UDP syslog -> ${WATCHDOG_HOST}:${WATCHDOG_SYSLOG_PORT}"
  fi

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
  if [ "${WATCHDOG_INGEST_MODE}" = "encrypted" ]; then
    remove_udp_log
  else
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

  if [ "${WATCHDOG_INGEST_MODE}" != "encrypted" ]; then
    leave_encrypted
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

  if [ "${WATCHDOG_INGEST_MODE}" = "encrypted" ]; then
    echo "==> Done! Logs, leases and router status now go to Watchdog encrypted."
    if ! grep -Eq '^[^#]*--push-all' /etc/crontabs/root 2>/dev/null; then
      echo "==> Add the cron job for leases and status, then restart cron:"
      echo "    */2 * * * * sh ${_script} --push-all >/dev/null 2>&1"
    fi
    echo "==> If this router used plain mode before, replace the ingest token: the old one crossed your network unencrypted. See docs/router-setup.md"
    return 0
  fi

  echo "==> Done! Save credentials in /root/.watchdog-env (chmod 600):"
  echo "    WATCHDOG_HOST=${WATCHDOG_HOST}"
  echo "    WATCHDOG_INGEST_SCHEME=${WATCHDOG_INGEST_SCHEME}"
  echo "    WATCHDOG_INGEST_PORT=${WATCHDOG_INGEST_PORT}"
  echo "    WATCHDOG_INGEST_TOKEN=<token from data/.ingest_token>"
  echo "    WATCHDOG_INGEST_MODE=plain"
  echo "==> Then add a cron entry to sync DHCP leases + passive telemetry every 2 minutes:"
  echo "    */2 * * * * sh /root/openwrt-shipper.sh --push-all >/dev/null 2>&1"
  echo "    (or every 5 minutes: */5 * * * * sh /root/openwrt-shipper.sh --push-all >/dev/null 2>&1)"
  echo "==> This router uses plain mode: its logs, and without a TLS proxy also the token, cross your network unencrypted."
  echo "    To encrypt them, see \"Switch to encrypted\" in docs/router-setup.md"
}

case "${WATCHDOG_INGEST_MODE}" in
  plain|encrypted) ;;
  *)
    # Never guess: a typo must not send anything unencrypted.
    fail "WATCHDOG_INGEST_MODE must be plain or encrypted"
    exit 1
    ;;
esac

case "${1:-}" in
  --setup) setup_openwrt ;;
  --push-leases) push_leases ;;
  --push-telemetry) push_telemetry ;;
  --push-all) push_all ;;
  --push-logs) push_logs ;;
  *)
    echo "Usage: WATCHDOG_HOST=<host-ip> WATCHDOG_INGEST_TOKEN=<token> $0 [--setup | --push-leases | --push-telemetry | --push-all | --push-logs]"
    exit 1
    ;;
esac
