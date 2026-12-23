# Router setup

The [quick start](../README.md#quick-start) covers installation. This page explains what [`openwrt-shipper.sh`](../scripts/openwrt-shipper.sh) does, how to undo it, and its optional features.

## What the script needs

It uses tools found on a normal OpenWrt install: `uci`, `awk`, `ubus`, `iwinfo`, `ip`, and `curl` or `wget`. It also reads `bridge` or `brctl`, and `wg`, when present. Missing tools only leave out the matching data.

With `curl`, the token is passed over standard input so it does not show up in the process list. With `wget`, it is briefly visible in the process list on the router.

## What `--setup` changes

These changes are saved to the router's flash once:

| Setting | New value |
|---|---|
| `dhcp.@dnsmasq[0].logqueries` | `1` |
| `/etc/dnsmasq.conf` | Adds `log-queries=extra`, unless the OpenWrt version already does this itself |
| `system.@system[0].log_ip`, `log_port`, `log_proto` | Your Watchdog host, `5514`, `udp`. **Replaces any remote log server you already use.** |
| `system.@system[0].log_size` | Raised to 512 KB (128 MB RAM or more) or 2048 KB (256 MB or more), never lowered. This buffer is in RAM. Set `WATCHDOG_LOG_SIZE_KB` to choose a size. |
| `/etc/sysupgrade.conf` | Adds `/root/openwrt-shipper.sh` (or wherever you put the script) and `/root/.watchdog-env`, so they [survive an OpenWrt upgrade](#openwrt-upgrades) |

It then restarts the log service and `dnsmasq`, and sends the first leases and status. It does not add the cron job; the quick start does that separately.

## What it sends

- **All the time:** the router's system log over UDP. Watchdog keeps the `dnsmasq` and `hostapd` lines and ignores the rest.
- **At each cron run:** DHCP leases, hostname and OpenWrt version, load, memory, temperature, interface counters, Ethernet link state, WAN status, neighbor table, bridge table, connected Wi-Fi clients, and WireGuard peers. WireGuard private and preshared keys are never sent.

Cron runs only read. Temporary files go to `/tmp`, which is in RAM. A lock file and a 5-second timeout stop runs from piling up when the host is off.

## Settings on the router

Keep them in `/root/.watchdog-env`, readable only by root (`chmod 600`):

| Variable | Default |
|---|---|
| `WATCHDOG_HOST` | `192.168.1.20` |
| `WATCHDOG_INGEST_TOKEN` | None, required |
| `WATCHDOG_INGEST_SCHEME` | `http` |
| `WATCHDOG_INGEST_PORT` | `8081` |
| `WATCHDOG_SYSLOG_PORT` | `5514` |
| `WATCHDOG_LOG_SIZE_KB` | Chosen from the router's RAM |

Run `--setup` again after changing the host or the syslog port. You can also run `--push-leases` or `--push-telemetry` on their own.

### Use HTTPS for uploads

Watchdog serves port `8081` over plain HTTP. It also has an [encrypted port](./configuration.md#encrypted-upload-port), but this script cannot use it yet. To encrypt uploads now, put a TLS proxy in front of it and set `WATCHDOG_INGEST_SCHEME=https` and the proxy's port. If you use the IP allowlist, it will then see the proxy's address instead of the router's. The UDP log stream stays unencrypted.

## Update the script

Rebuilding the container does not update the copy on the router. When a release changes the script, rebuild the container first, then:

```bash
ssh root@192.168.1.1 'cp /root/openwrt-shipper.sh /root/openwrt-shipper.sh.bak'
scp -O scripts/openwrt-shipper.sh root@192.168.1.1:/root/openwrt-shipper.sh
ssh root@192.168.1.1 'sh /root/openwrt-shipper.sh --push-all'
```

Check that the Overview tab shows new data.

If you set up the router with 0.4.0 or earlier, also [add both files to the upgrade list](#add-the-files-without-running---setup-again) once.

## OpenWrt upgrades

| | Upgrade that keeps settings | Upgrade without keeping settings, or a factory reset |
|---|---|---|
| Log and DNS settings, cron job | Kept | Lost |
| `/root/openwrt-shipper.sh`, `/root/.watchdog-env` | Kept only if listed in `/etc/sysupgrade.conf` | Lost |
| What to do afterwards | Nothing, if both files were listed | Repeat steps 2 and 3 of the [quick start](../README.md#quick-start) |

If only the two files are lost, DNS logs keep arriving but leases and router status stop. To fix that, copy the script to the router and create `/root/.watchdog-env` again, as in the quick start. The cron job is still there, so do not add it twice.

Before an upgrade, check on the router that both files will be kept:

```sh
sysupgrade -l | grep -E 'openwrt-shipper|watchdog-env'
```

This should print both paths.

**Router backups will contain your ingest token.** The same list decides what goes into a backup made in LuCI or with `sysupgrade -b`, and `.watchdog-env` holds the token. Store those backups somewhere private.

### Add the files without running `--setup` again

`--setup` adds them for you, but it also restarts the log and DNS services. To add them without a restart, run this on the router. It is safe to run more than once:

```sh
for f in /root/openwrt-shipper.sh /root/.watchdog-env; do
  grep -qxF "$f" /etc/sysupgrade.conf || printf '\n%s\n' "$f" >> /etc/sysupgrade.conf
done
```

If your script is somewhere else, change the path.

## Undo the setup

On the router, delete the `openwrt-shipper.sh` line with `crontab -e`, then:

```sh
uci -q delete dhcp.@dnsmasq[0].logqueries
uci commit dhcp
sed -i '/^log-queries=extra$/d' /etc/dnsmasq.conf
uci -q delete system.@system[0].log_ip
uci -q delete system.@system[0].log_port
uci -q delete system.@system[0].log_proto
uci -q delete system.@system[0].log_size
uci commit system
/etc/init.d/log restart
/etc/init.d/dnsmasq restart
sed -i -e '\|^/root/openwrt-shipper\.sh$|d' -e '\|^/root/\.watchdog-env$|d' /etc/sysupgrade.conf
rm -f /root/openwrt-shipper.sh /root/.watchdog-env
```

This returns the settings to OpenWrt defaults. If you had your own values before, set those instead.

## Ad blocking badge

If [`adblock-fast`](https://github.com/openwrt/packages/tree/master/net/adblock-fast) is installed, the Overview and Router & Wi-Fi tabs show an **Ad blocking** badge. The router reports whether it is enabled and running, its blocked-domain count, DNS backend, version, and block list age. List URLs and error details never leave the router.

## Encrypted DNS

If [`https-dns-proxy`](https://github.com/openwrt/packages/tree/master/net/https-dns-proxy) is installed, the DNS tab shows names such as `Cloudflare (DoH)` instead of `127.0.0.1#5053`. Hover to see the raw address.

The Overview tab also shows an **Upstream DNS** badge. It is based on lookups forwarded in the last 15 minutes (at most the newest 200), not on configuration alone:

| Badge | Meaning |
|---|---|
| Encrypted | All of them went to a reported DoH listener |
| Mixed | Only some did |
| Unencrypted | None did |
| Unknown | They went to another local resolver |
| No recent lookups | Nothing to judge by |
| Stale | Router status is more than 10 minutes old |

- **Privacy:** resolver URLs can contain a private profile ID, so they never leave the router. It sends only a provider domain from a fixed list, or `custom`, shown as `Other provider (DoH)`.
- **Old rows:** names come from the latest report. If you point a port at another provider, older rows for that port show the new name too.

Devices that use their own encrypted DNS still bypass the router. To keep their lookups visible you would have to redirect LAN port 53 to the router, reject port 853, and block known DoH providers yourself. Watchdog does not do this.
