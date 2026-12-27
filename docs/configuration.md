# Configuration

Set these as environment variables when you run the start script:

```bash
WATCHDOG_ALLOWED_INGEST_IPS="192.168.1.1" WATCHDOG_RETENTION_DAYS=30 ./scripts/run-podman.sh
```

Each run rebuilds the image (or pulls `WATCHDOG_IMAGE`, if set) and replaces the container. Your data in `data/` is kept, but **settings are not remembered**, so pass all of them every time. The only exception is `WATCHDOG_PLAIN_INGEST`. To update Watchdog, read the [release notes](https://github.com/tsluder8/openwrt-watchdog/releases), run `git pull` (or pass the new `WATCHDOG_IMAGE` tag), and then the same command. **Settings** shows the version you are running.

A few options (webhook, notification level, alert thresholds) can also be changed under **Settings** in the dashboard, and are saved in the database.

## Access and security

| Variable | Default | Purpose |
|---|---|---|
| `WATCHDOG_ALLOWED_INGEST_IPS` | Empty: any address | IPs or CIDRs allowed to send data to ports `8443`, `8081`, and `5514`. **Always set this to your router's IP.** Without it, any device can send fake logs to port `5514`. |
| `WATCHDOG_PLAIN_INGEST` | `1` | `0` closes the [plain ports](#plain-ports) `8081` and `5514`, which only a router in plain mode needs. Remembered until you set it again. |
| `WATCHDOG_REQUIRE_INGEST_ALLOWLIST` | `0` | `1` rejects all router data while the allowlist is empty |
| `WATCHDOG_INGEST_TOKEN` | Created in `data/.ingest_token` | Token the router must send to ports `8443` and `8081` |
| `WATCHDOG_SYSLOG_MAX_PER_SEC` | `250` | Log messages accepted per second from each address. `0` removes the limit. |
| `WATCHDOG_HTTP_BIND` | `127.0.0.1` | Address the dashboard listens on. Anything but this computer always requires sign-in. |
| `WATCHDOG_ADMIN_TOKEN` | Read from `data/.admin_token` | Requires [sign-in](./remote-access.md#sign-in). Without a token or that file, there is no sign-in on this computer, and one is created when other devices can reach the dashboard. Scripts can send it as `Authorization: Bearer` or `X-Watchdog-Token`. |
| `WATCHDOG_CORS_ORIGINS` | Empty | Other addresses you open the dashboard from, such as `https://<node>.<tailnet>.ts.net`. Turns on sign-in. |
| `WATCHDOG_ALLOW_UNAUTHENTICATED_PROXY` | `0` | `1` lets a [proxied dashboard](./remote-access.md#sign-in) run without sign-in. Ignored if `WATCHDOG_HTTP_BIND` is not this computer. |
| `WATCHDOG_TRUSTED_PROXIES` | `127.0.0.1,::1` | Proxies whose `X-Forwarded-*` and `X-Real-IP` headers are trusted. Set to `""` to trust none. |

## Storage and startup

| Variable | Default | Purpose |
|---|---|---|
| `WATCHDOG_IMAGE` | Empty (builds locally) | Prebuilt container image to pull instead of building from source, such as `ghcr.io/tsluder8/openwrt-watchdog:latest` or `:v0.10.1` |
| `WATCHDOG_DATA_DIR` | `./data` | Folder for the database, tokens, notification keys, and HTTPS key |
| `WATCHDOG_RETENTION_DAYS` | `14` | Days to keep detailed history. Open alerts are kept, and daily WireGuard totals stay for at least 90 days. |
| `WATCHDOG_HTTP_PORT` | `8080` | Dashboard port on the host |
| `WATCHDOG_INGEST_PORT` | `8081` | Plain upload port on the host. Set the same value on the router if it uses plain mode. |
| `WATCHDOG_INGEST_TLS_PORT` | `8443` | [Encrypted upload port](#encrypted-upload-port) on the host, which new installs use. Set the same value on the router. `0` turns it off. |
| `WATCHDOG_SYSLOG_PORT` | `5514` | Plain log port on the host. Set the same value on the router if it uses plain mode. |
| `WATCHDOG_SYSLOG_TZ` | Empty | Router time zone, such as `America/Denver`, if log times are wrong. Not needed for logs with full ISO timestamps. |
| `WATCHDOG_USE_SYSTEMD` | `auto` | Start through `systemd --user`, so the container keeps running after you close the terminal. `0` turns this off. |
| `WATCHDOG_SYSTEMD_UNIT` | `openwrt-watchdog-container` | Name of that systemd unit |
| `WATCHDOG_ENABLE_SIMULATOR` | `0` | `1` shows **+ Simulate Traffic**, which writes made-up data to your database |

## Internet connections

| Variable | Default | Purpose |
|---|---|---|
| `WATCHDOG_ENABLE_WAN_PROBE` | `1` | Measure WAN latency and detect outages. `0` turns it off. |
| `WATCHDOG_WAN_PROBE_INTERVAL_SECONDS` | `60` | Seconds between probes, at least `10` |
| `WATCHDOG_WAN_PROBE_TARGETS` | `104.16.132.229:443,151.101.1.69:443` | `host:port` pairs to connect to (Cloudflare and Fastly). See the note below. |
| `WATCHDOG_WEBHOOK_URL` | Empty | Send alerts to this `http://` or `https://` address |
| `WATCHDOG_WEBHOOK_FORMAT` | `generic` | `generic` (JSON), `ntfy`, `discord`, or `slack` |
| `WATCHDOG_ALLOW_PRIVATE_WEBHOOKS` | `0` | `1` allows webhooks on your LAN or tailnet, such as your own ntfy server. Loopback, link-local, and cloud metadata addresses stay blocked. |
| `WATCHDOG_ENABLE_RELEASE_CHECK` | `0` | `1` checks `downloads.openwrt.org` for new OpenWrt releases, at most once a day. The router card then shows **Update available**, and you get one alert per release |
| `WATCHDOG_ENABLE_SERVICE_CHECKS` | `0` | `1` turns on [Popular services](#popular-services) |
| `WATCHDOG_SERVICE_CHECKS` | Netflix, YouTube, Facebook, Instagram | Up to 8 `Name=hostname` pairs, separated by commas. Invalid entries are skipped with a warning in the log. |
| `WATCHDOG_SERVICE_CHECK_INTERVAL_SECONDS` | `300` | Seconds between checks, at least `60` |

**Choosing probe targets:** do not use ports `53` or `853`, or public DNS server addresses. A router that enforces its own DNS may answer those itself, which shows about 1 ms and can hide a real outage.

## MCP

See [AI agents](./ai-agents.md#mcp-endpoint).

| Variable | Default | Purpose |
|---|---|---|
| `WATCHDOG_ENABLE_MCP` | `0` | `1` turns on the read-only `/mcp` endpoint. Also needs the token. |
| `WATCHDOG_MCP_TOKEN` | Empty | Must differ from the admin and ingest tokens |
| `WATCHDOG_MCP_RATE_LIMIT_PER_MINUTE` | `60` | Requests per minute per IP address |

## Advanced

| Variable | Default | Purpose |
|---|---|---|
| `WATCHDOG_READ_CACHE_TTL_SECONDS` | `5.0` | How long busy dashboard endpoints are cached. `0` turns caching off. |
| `WATCHDOG_MAX_SSE_CLIENTS` | `16` | Browser tabs that can receive live updates at once |
| `WATCHDOG_SSE_HEARTBEAT_SECONDS` | `30.0` | Keep-alive interval for live updates |
| `WATCHDOG_VAPID_SUBJECT` | Automatic | Contact address (`mailto:` or `https://`) sent to push services |

## Prebuilt image and release assets

Each tagged [GitHub Release](https://github.com/tsluder8/openwrt-watchdog/releases) publishes:

- **Container images** for `linux/amd64` and `linux/arm64` at `ghcr.io/tsluder8/openwrt-watchdog`, tagged with the release version (`vX.Y.Z` and `X.Y.Z`) and `latest`.
- **Downloadable router script assets:** `openwrt-shipper.sh` and `SHA256SUMS`.

To run a prebuilt image with `run-podman.sh` instead of building locally:

```bash
WATCHDOG_IMAGE="ghcr.io/tsluder8/openwrt-watchdog:latest" \
  WATCHDOG_ALLOWED_INGEST_IPS="192.168.1.1" ./scripts/run-podman.sh
```

To pin a specific release, replace `:latest` with `:vX.Y.Z`. Leaving `WATCHDOG_IMAGE` unset builds the image locally from `Containerfile`.

To verify `openwrt-shipper.sh` downloaded from a GitHub Release before copying it to the router:

```bash
sha256sum -c SHA256SUMS
```

## Start at boot

The container does not start by itself after a reboot. On systems whose Podman package includes the user service `podman-restart.service`, turn it on once:

```bash
systemctl --user enable podman-restart.service
loginctl enable-linger
```

The first command starts containers with a restart policy, which this one has. The second lets them start before you log in. Reboot once to confirm it works on your system.

## Container hardening

`run-podman.sh` runs the container as a non-root user in rootless Podman, with:

- a read-only filesystem, apart from the data folder and a 64 MB `/tmp` that cannot run programs
- all Linux capabilities dropped, and no way to gain new privileges
- limits of 512 MB of memory and 128 processes
- the data folder set to `0700`, and the token and key files to `0600`

Ports `8443`, `8081`, and `5514` listen on all of the host's network interfaces. Never forward them from the internet. If the host has a firewall, [allow only the router](./router-setup.md#open-the-firewall), and only the ports it uses. Also [keep other devices out](./router-setup.md#keep-other-devices-out), such as IoT devices.

## Plain ports

Ports `8081` (leases and router status) and `5514` (logs) are not encrypted, and `5514` cannot check a token. Only a router in [plain mode](./router-setup.md#plain-mode) needs them. They are open by default, also on new installs, so that an update never cuts off such a router. If yours uses [encrypted mode](./router-setup.md#encrypted-mode), [close both](./router-setup.md#close-the-plain-ports) with `WATCHDOG_PLAIN_INGEST=0`. The start script then does not publish them, and Watchdog does not listen on them.

- **It is remembered** in `data/.plain_ingest`, so a later start without the variable does not open them again. `WATCHDOG_PLAIN_INGEST=1` opens them and is remembered too. The start script prints which applies and why. Other values are refused.
- **If that file is damaged**, the start script stops and changes nothing. Set the variable to `0` or `1` to replace the file. If you run the app without the script, the ports stay closed instead.
- **If the encrypted port cannot be used**, the start script stops before it replaces the container, because the router would have no way in. The container that is running, and its dashboard, are not touched. This covers `WATCHDOG_INGEST_TLS_PORT=0`, a port in use, and damaged certificate files.
- **If the encrypted port fails later**, the plain ports still stay closed. The dashboard keeps running and says that the router cannot send data.

**Rejected messages:** the **Router Uploads** card on the Router & Wi-Fi tab counts messages that Watchdog refused, by port and reason, since it last started. It does not record who sent them, because an address can be forged. It also lists log lines that never arrived, which is only known in encrypted mode.

## Encrypted upload port

Watchdog accepts everything the router sends over HTTPS (TLS 1.2 or newer) on port `8443`, with the same token, IP allowlist, and limits as port `8081`. The [quick start](../README.md#quick-start) sets up the router to use it. A router that was set up for [plain mode](./router-setup.md#plain-mode) keeps using ports `8081` and `5514` until you [switch it](./router-setup.md#switch-to-encrypted).

On first start, Watchdog creates two files in the data folder:

| File | Purpose |
|---|---|
| `ingest-tls.key` | Private key. Keep it on the host, and include it in backups. |
| `ingest-tls.crt` | Certificate for the name `openwrt-watchdog.internal`, valid from 2020 to 2049. In encrypted mode, the router trusts exactly this one. |

Watchdog never replaces these files. If only the certificate is lost, the next start creates the same one again. To get a new key and certificate, delete both files and restart Watchdog. Routers that trust the old certificate then [need the new one](./router-setup.md#replace-the-certificate).

**If the port is already in use**, the start script prints a warning and starts Watchdog without it. It does the same if `WATCHDOG_CORS_ORIGINS` contains that port, because Tailscale Serve or your proxy then needs it. If you closed the [plain ports](#plain-ports), it stops with an error instead. Choose another port with `WATCHDOG_INGEST_TLS_PORT`, and set it on the router too. On a new install, the two files above do not exist until this port works.

**If something is wrong with the files**, only this port stays off. `ingest_tls_status` in `/api/health` is then `error` instead of `on` or `off`, and `podman logs openwrt-watchdog` says what to do.

Each address can have 8 connections open at once, with 64 in total. A client has 10 seconds to finish the TLS handshake.

## Popular services

![Popular services panel showing Netflix, YouTube, Facebook and Instagram as reachable, each with a response time and 24-hour uptime](./screenshots/popular-services.png)

With `WATCHDOG_ENABLE_SERVICE_CHECKS=1`, the host looks up each service, connects over HTTPS, and sends one `HEAD /` request. If a check fails, the panel shows which step failed. Before you turn it on:

- **It contacts these companies from your public IP address** at every interval. Requests carry no cookies, credentials, or Watchdog details. Redirects are not followed.
- **It adds lookups to your DNS log**, listed under the Watchdog host. If your DNS answers three or more of them with `NXDOMAIN`, that can raise an `nxdomain_burst` alert. Remove those services or mute the rule for the host.
- **Reachable does not mean the app works.** Any HTTP answer below `500` counts, including "access denied". Sign-in and streaming use other servers.
- **Possibly blocked** means DNS gave no address, a null address, or a private one. Ad blockers answer this way, but so can a name that does not exist. Watchdog never connects to a private address.
- **It is display only.** Results do not affect alerts, the health score, or WAN uptime. The 24-hour figure includes failures while your internet was down.
- **Only hostnames work**, always on port `443`. URLs, ports, paths, and IP addresses are not accepted.
