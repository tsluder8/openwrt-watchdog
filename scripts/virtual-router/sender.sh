#!/bin/sh
# Test sender for run.py: polls the log once and uploads it, with stock OpenWrt tools only.
# It follows the format in backend/app/log_batches.py. It is not the script for routers.
#
# Usage: sender.sh <work folder>, with these variables set:
#   URL, TOKEN, CERT        where to upload
#   BOOT, UPTIME            boot ID and uptime to report, if not the real ones
#   CLOCK_OFFSET            pretend that the router's clock is this many seconds off
#   CLOCK_SET_ID            ... but only for entries before this ID, as if NTP then set it
#   PART                    entries per upload
dir=$1
mkdir -p "$dir"
boot=${BOOT:-$(cat /proc/sys/kernel/random/boot_id)}
pid=$(pidof logd) || exit 1
logd="$pid-$(cut -d' ' -f22 "/proc/$pid/stat")"
part=${PART:-500}
offset=${CLOCK_OFFSET:-0}
now_offset=$offset
[ -n "$CLOCK_SET_ID" ] && now_offset=0

ubus call log read '{"lines":4000,"stream":false}' > "$dir/log" || exit 1
if [ "$offset" != 0 ]; then
  awk -v ms="${offset}000" -v set="${CLOCK_SET_ID:-4294967296}" '
    $1 == "\"id\":" { id = $2 + 0 }
    $1 == "\"time\":" && id < set { printf "\t\t\t\"time\": %.0f\n", $2 + ms; next }
    { print }' "$dir/log" > "$dir/log.new" && mv "$dir/log.new" "$dir/log"
fi

total=$(grep -c '^			"id": ' "$dir/log")
last=
[ "$(cat "$dir/run" 2>/dev/null)" = "$boot $logd" ] && last=$(cat "$dir/last_id")
start=1
if [ -n "$last" ]; then
  # Repeat a few entries on purpose. Send everything if the last one is gone.
  at=$(grep '^			"id": ' "$dir/log" | grep -n "\"id\": $last," | cut -d: -f1)
  [ -n "$at" ] && [ "$at" -gt 5 ] && start=$((at - 4))
fi

while [ "$start" -le "$total" ]; do
  first=$((3 + (start - 1) * 7))
  sed -n "${first},$((first + part * 7 - 1))p" "$dir/log" > "$dir/part"
  now=$(($(date +%s) + now_offset))
  read -r uptime _ < /proc/uptime
  uclient-fetch -q -O "$dir/reply" --timeout=5 --ca-certificate="$CERT" \
    --header="Authorization: Bearer $TOKEN" --post-file="$dir/part" \
    "$URL?boot=$boot&logd=$logd&now=$now&uptime=${UPTIME:-$uptime}" || exit 2
  cat "$dir/reply"
  echo
  last=$(sed -n 's/.*"last_id":\(-\{0,1\}[0-9]*\).*/\1/p' "$dir/reply")
  if [ -n "$last" ]; then
    echo "$last" > "$dir/last_id"
    echo "$boot $logd" > "$dir/run"
  fi
  start=$((start + part))
done
