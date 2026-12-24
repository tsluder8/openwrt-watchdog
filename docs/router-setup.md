# Router setup

The [quick start](../README.md#quick-start) covers installation. This page explains what [`openwrt-shipper.sh`](../scripts/openwrt-shipper.sh) does, how to undo it, and its optional features.

The script has two modes, set with `WATCHDOG_INGEST_MODE` in `/root/.watchdog-env` on the router:

- **[Encrypted](#encrypted-mode)** is recommended, and what the quick start sets up.
- **[Plain](#plain-mode)** sends everything unencrypted. A router without this setting uses plain mode. That is on purpose: routers set up with version 0.6.0 or earlier keep working as they are, also with a new copy of the script. Nothing [switches them](#switch-to-encrypted) but you.

## What the script needs

It uses tools found on a normal OpenWrt install: `uci`, `awk`, `ubus`, `iwinfo`, `ip`, and `curl` or `wget`. It also reads `bridge` or `brctl`, and `wg`, when present. Missing tools only leave out the matching data.

OpenWrt 24.10 and newer need nothing extra. On 23.05, encrypted mode needs `curl` (`opkg update && opkg install curl`), because the built-in `wget` cannot send the token.

With `curl`, the token is passed over standard input so it does not show up in the process list. With `wget`, it is briefly visible in the process list on the router.

## What `--setup` changes

These changes are saved to the router's flash once. In both modes:

| Setting | New value |
|---|---|
| `dhcp.@dnsmasq[0].logqueries` | `1` |
| `/etc/dnsmasq.conf` | Adds `log-queries=extra`, unless the OpenWrt version already does this itself |
| `system.@system[0].log_size` | Raised to 512 KB (128 MB RAM or more) or 2048 KB (256 MB or more), never lowered. This buffer is in RAM. Set `WATCHDOG_LOG_SIZE_KB` to choose a size. |
| `/etc/sysupgrade.conf` | Adds `/root/openwrt-shipper.sh` (or wherever you put the script) and `/root/.watchdog-env`, so they [survive an OpenWrt upgrade](#openwrt-upgrades) |

In encrypted mode, also:

| Setting | Change |
|---|---|
| `system.@system[0].log_ip`, `log_port`, `log_proto` | Removed if they point to Watchdog, so the log no longer goes out over UDP. **Another log server stays**, and `--setup` tells you about it. |
| `/etc/crontabs/root` | Adds the log job: `* * * * * sh /root/openwrt-shipper.sh --push-logs >/dev/null 2>&1 &`. Keep the `&` at the end: without it, cron skips every second run, and logs arrive up to a minute late. It replaces the UDP log, so `--setup` does not turn off UDP unless this job is in place and cron is running. |
| `system.@system[0].cronloglevel` | Set to `9` if you had not set it. Otherwise cron adds a line to the log each time it starts a job. Problems are still logged. |
| `/etc/hosts` | Adds `192.168.1.20 openwrt-watchdog.internal`, the name in the certificate. Other lines are not changed. |
| `/etc/sysupgrade.conf` | Also lists `/root/ingest-tls.crt` |

In plain mode, instead:

| Setting | New value |
|---|---|
| `system.@system[0].log_ip`, `log_port`, `log_proto` | Your Watchdog host, `5514`, `udp`. **Replaces any remote log server you already use.** |

In both modes, it then restarts the log service and `dnsmasq`, and sends the first leases and status. It does not add the cron job for leases and status; the quick start does that separately.

More about encrypted mode:

- **The name is visible on your network.** `dnsmasq` answers from `/etc/hosts`, so any device can look up `openwrt-watchdog.internal` and see the host's address. A reverse lookup of that address may show this name instead of the host's own. Neither gives access to anything. The built-in `uclient-fetch` can only find the name this way.
- **Load is small.** Each poll reads the newest 100 lines, and more only if more are new. Files are kept in RAM, in a folder only root can read, and removed after each run. Nothing is written to flash.
- **It does not pile up.** Each run polls for almost a minute. If the host does not answer, a run can take a little longer. The next one then waits up to 20 seconds for it, or gives up. Logs and leases have separate locks, so neither holds up the other.

## What it sends

- **All the time:** the router's system log, every 5 seconds over HTTPS, or in [plain mode](#plain-mode) as it happens over UDP. Watchdog keeps the `dnsmasq` and `hostapd` lines and ignores the rest.
- **At each cron run:** DHCP leases, hostname and OpenWrt version, load, memory, temperature, interface counters, Ethernet link state, WAN status, neighbor table, bridge table, connected Wi-Fi clients, and WireGuard peers. WireGuard private and preshared keys are never sent.

Cron runs only read. Temporary files go to `/tmp`, which is in RAM. A lock file and a 5-second timeout stop runs from piling up when the host is off.

## Settings on the router

Keep them in `/root/.watchdog-env`, readable only by root (`chmod 600`):

| Variable | Default |
|---|---|
| `WATCHDOG_HOST` | `192.168.1.20` |
| `WATCHDOG_INGEST_TOKEN` | None, required |
| `WATCHDOG_INGEST_MODE` | `plain`, if the setting is missing. The quick start sets `encrypted`. |
| `WATCHDOG_INGEST_TLS_PORT` | `8443`. Encrypted mode only. |
| `WATCHDOG_INGEST_SCHEME` | `http`. Plain mode only. |
| `WATCHDOG_INGEST_PORT` | `8081`. Plain mode only. |
| `WATCHDOG_SYSLOG_PORT` | `5514`. Plain mode only. |
| `WATCHDOG_LOG_SIZE_KB` | Chosen from the router's RAM |

Run `--setup` again after changing the host, the mode, or a port. You can also run `--push-leases` or `--push-telemetry` on their own.

## Keep other devices out

Encryption stops other devices from reading what the router sends. These steps stop them from sending false data to Watchdog:

1. **Set `WATCHDOG_ALLOWED_INGEST_IPS` to your router's address** each time you start Watchdog. The start script warns you if it is missing.
2. **Allow only the router in the host's firewall**, as below.
3. **[Close the plain ports](#close-the-plain-ports)** if no router uses them. `5514` cannot check a token, and a device can fake the router's address there.
4. **Put IoT devices on a separate network**, such as a [guest network](https://openwrt.org/docs/guide-user/network/wifi/guestwifi/guest-wlan), that cannot reach the Watchdog host. Cameras, plugs, and TVs rarely get updates. If they use the router for DNS, Watchdog still shows their lookups.

### Open the firewall

In encrypted mode, the router needs only TCP `8443` on the host. With another `WATCHDOG_INGEST_TLS_PORT`, use that port.

```bash
# ufw
sudo ufw allow from 192.168.1.1 to any port 8443 proto tcp

# firewalld
sudo firewall-cmd --permanent --add-rich-rule='rule family="ipv4" source address="192.168.1.1" port port="8443" protocol="tcp" accept'
sudo firewall-cmd --reload
```

## Encrypted mode

The router sends leases, status, and logs over HTTPS to port `8443`, and nothing to Watchdog over UDP. After a short outage it also recovers logs: it sends what is still in its log, up to about 4,000 lines.

The router trusts exactly one certificate, the one your Watchdog created. If anything is wrong with it, uploads stop. They never go back to plain HTTP.

### Switch to encrypted

For a router that uses plain mode now. You need Watchdog 0.6.0 or newer, and the matching script.

**1. Check the host.** `ingest_tls_status` must be `on`:

```bash
curl -s http://127.0.0.1:8080/api/health | grep -o '"ingest_tls_status":"[a-z]*"'
```

**2. [Open TCP port `8443`](#open-the-firewall) in the host's firewall**, if it has one, for the router only.

**3. Copy the new script and the certificate**, from the Watchdog folder on the host. Copy the `.crt` file, never the `.key` file:

```bash
ssh root@192.168.1.1 'cp /root/openwrt-shipper.sh /root/openwrt-shipper.sh.bak'
scp -O scripts/openwrt-shipper.sh root@192.168.1.1:/root/openwrt-shipper.sh
scp -O data/ingest-tls.crt root@192.168.1.1:/root/ingest-tls.crt
```

**4. Turn it on**, on the router:

```sh
echo 'WATCHDOG_INGEST_MODE=encrypted' >> /root/.watchdog-env
sh /root/openwrt-shipper.sh --setup
```

If you chose another `WATCHDOG_INGEST_TLS_PORT` on the host, add the same line to `/root/.watchdog-env` first.

`--setup` first sends the current log encrypted. Only if that works does it turn off the UDP log. If it fails, it says why, and logs keep going over UDP. **Uploads by cron already use the new mode at that point**, so fix the problem, or set `WATCHDOG_INGEST_MODE=plain` until you can.

**5. Check that new DNS lookups appear** in the dashboard. The first ones can take a minute.

**6. Replace the ingest token.** The old one crossed your network unencrypted, so someone may have read it. On the host, move the old one away and start Watchdog again with your usual settings. That creates a new token:

```bash
mv data/.ingest_token data/.ingest_token.old
./scripts/run-podman.sh   # with your usual WATCHDOG_* settings
cat data/.ingest_token
```

If you pass your own `WATCHDOG_INGEST_TOKEN`, choose a new one there instead. Then put the new token in `/root/.watchdog-env` on the router and run `sh /root/openwrt-shipper.sh --push-all` to test it. Logs from the time between are sent afterwards.

**7. [Close the plain ports](#close-the-plain-ports)** after a day or so. Until then, ports `8081` and `5514` stay open, and anyone on your network can still send forged log lines to `5514`.

### Close the plain ports

Watchdog never closes them by itself. On a new install in encrypted mode, close them as soon as new DNS lookups appear.

If you switched from plain mode, wait a day. When your router has uploaded encrypted and nothing else has used the plain ports for 24 hours, the dashboard shows a reminder. The **Router Uploads** card on the Router & Wi-Fi tab shows if something still uses them, such as an access point that sends its log there. Turn that off first, or its data stops arriving. The 24 hours start again when Watchdog restarts, and do not count time that the host is asleep.

On the host, start Watchdog with your usual settings and `WATCHDOG_PLAIN_INGEST=0`. For example, if you only use the allowlist:

```bash
WATCHDOG_PLAIN_INGEST=0 WATCHDOG_ALLOWED_INGEST_IPS="192.168.1.1" ./scripts/run-podman.sh
```

Any other setting you leave out goes back to its default. If you are not sure which ones you use, [list them first](./agent-setup.md#restart-without-losing-settings).

The script prints `Plain ports: CLOSED`. This choice is remembered in `data/.plain_ingest`, so you do not need to repeat it. Check that new DNS lookups still appear.

If the encrypted port cannot be used, the script stops with an error and changes nothing, because your router would have no way to send data.

Optional: if you added firewall rules for `8081/tcp` and `5514/udp` on the host, you can now remove them. [Going back](#switch-back-to-plain) then takes one more step.

### Change the host's address

Change `WATCHDOG_HOST` in `/root/.watchdog-env` and run `sh /root/openwrt-shipper.sh --setup` again. It updates `/etc/hosts`. The certificate stays the same. Give the host a fixed address to avoid this.

### Replace the certificate

Only needed if you delete the key on the host or it leaks. After [creating new files](./configuration.md#encrypted-upload-port), copy `data/ingest-tls.crt` to the router again, as in step 3 of [Switch to encrypted](#switch-to-encrypted). Nothing else changes.

## Plain mode

**Everything the router sends is unencrypted.** A device on your network that can intercept the traffic can read your DNS history and the ingest token, and use the token to send false data. Any device that can reach port `5514` can also send forged log lines, because UDP logs have no token. Use it only on a network where you trust every device, and [keep other devices out](#keep-other-devices-out).

Use it if encrypted mode does not work for you, for example on OpenWrt 23.05 without room for `curl`. It needs no extra packages.

### Set up plain mode

Follow the [quick start](../README.md#quick-start) with these differences:

- **Step 1:** in the host's firewall, allow TCP `8081` and UDP `5514` instead of `8443`, from the router only:

  ```bash
  # ufw
  sudo ufw allow from 192.168.1.1 to any port 8081 proto tcp
  sudo ufw allow from 192.168.1.1 to any port 5514 proto udp

  # firewalld
  sudo firewall-cmd --permanent --add-rich-rule='rule family="ipv4" source address="192.168.1.1" port port="8081" protocol="tcp" accept'
  sudo firewall-cmd --permanent --add-rich-rule='rule family="ipv4" source address="192.168.1.1" port port="5514" protocol="udp" accept'
  sudo firewall-cmd --reload
  ```

- **Step 2:** copy only the script. The certificate is not used.
- **Step 3:** write `WATCHDOG_INGEST_MODE=plain` instead of `encrypted`. If you already send logs to another server, `--setup` replaces that setting.
- **Step 5:** leave the plain ports open.

### Switch back to plain

Open the plain ports first. Otherwise the router has nowhere to send its data.

1. If you [closed the plain ports](#close-the-plain-ports), open them again on the host, with your usual settings:

   ```bash
   WATCHDOG_PLAIN_INGEST=1 WATCHDOG_ALLOWED_INGEST_IPS="192.168.1.1" ./scripts/run-podman.sh
   ```

   It prints `Plain ports: OPEN`, and remembers this too.
2. Make sure that ports `8081/tcp` and `5514/udp` are open for the router in the host's firewall.
3. On the router, change the mode and run `--setup` again:

   ```sh
   sed -i 's/^WATCHDOG_INGEST_MODE=.*/WATCHDOG_INGEST_MODE=plain/' /root/.watchdog-env
   sh /root/openwrt-shipper.sh --setup
   ```

This turns UDP logging on again, and removes the log job and the `/etc/hosts` line. The certificate and `cronloglevel` stay; they do no harm, and [Undo the setup](#undo-the-setup) removes them. The same `--setup` run replaces any other remote log server, as it always does in plain mode.

### Use your own TLS proxy

[Encrypted mode](#encrypted-mode) is simpler and also covers the logs. If your router uses plain mode and you already have a TLS proxy in front of port `8081`, `WATCHDOG_INGEST_SCHEME=https` with the proxy's port keeps working. The proxy needs a certificate that the router already trusts. If you use the IP allowlist, it sees the proxy's address instead of the router's. The UDP log stream stays unencrypted.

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
| Log and DNS settings, cron jobs, `/etc/hosts` | Kept | Lost |
| `/root/openwrt-shipper.sh`, `/root/.watchdog-env`, and in encrypted mode `/root/ingest-tls.crt` | Kept only if listed in `/etc/sysupgrade.conf` | Lost |
| What to do afterwards | Nothing, if the files were listed | Repeat steps 2 and 3 of the [quick start](../README.md#quick-start), or [their plain version](#set-up-plain-mode) |

If only these files are lost, nothing arrives anymore. In plain mode, DNS logs still do. To fix that, copy the script and the certificate to the router and create `/root/.watchdog-env` again, as in the quick start. Use the mode you had before. The cron jobs are still there, so do not add them twice.

Before an upgrade, check on the router that the files will be kept:

```sh
sysupgrade -l | grep -E 'openwrt-shipper|watchdog-env|ingest-tls'
```

This should print three paths, or two in plain mode, which has no `/root/ingest-tls.crt`.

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

On the router, delete the lines with `openwrt-shipper.sh` with `crontab -e`. **If you used encrypted mode**, also run:

```sh
sed -i '/^[0-9A-Fa-f.:]* openwrt-watchdog\.internal # added by openwrt-shipper\.sh$/d' /etc/hosts
sed -i '\|^/root/ingest-tls\.crt$|d' /etc/sysupgrade.conf
rm -f /root/ingest-tls.crt
uci -q delete system.@system[0].cronloglevel
uci commit system
/etc/init.d/cron restart
```

Then, in both modes:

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
