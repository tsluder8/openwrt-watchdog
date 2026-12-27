# Changelog

Notable changes in each release. Versions follow [Semantic Versioning](https://semver.org/). Before 1.0, a minor release (0.x.0) may change settings or setup steps; the notes say so when it does.

## Unreleased

## 0.11.0 - 2026-12-27

Watchdog now publishes prebuilt multi-arch container images and downloadable router script assets, hardens webhook SSRF protection and plain-ingest port isolation, and fixes UDP-to-batch clock-skew deduplication. You do not need to copy `scripts/openwrt-shipper.sh` to the router again or change any setting.

**New**

- **Prebuilt container images and release assets:** tagged releases now publish multi-architecture (`linux/amd64`, `linux/arm64`) container images to `ghcr.io/tsluder8/openwrt-watchdog` (tagged `vX.Y.Z`, `X.Y.Z`, and `latest`) and attach `openwrt-shipper.sh` with a `SHA256SUMS` checksum file to each GitHub Release.
- `scripts/run-podman.sh` now accepts `WATCHDOG_IMAGE` (for example `WATCHDOG_IMAGE=ghcr.io/tsluder8/openwrt-watchdog:latest`) to pull and run a prebuilt image instead of building locally. Leaving it unset keeps the existing local build behavior.

**Fixed**

- When `WATCHDOG_PLAIN_INGEST=0`, the dashboard app (`:8080`) no longer mounts `/api/ingest/*` routes; encrypted router uploads continue on `:8443`.
- Outbound webhook deliveries and test webhooks now pin TCP/TLS connections directly to the IP address validated during SSRF checks instead of performing a second DNS lookup, preventing TOCTOU DNS rebinding while preserving HTTPS SNI, certificate hostname verification, and `Host` headers.
- Switching from plain UDP syslog to encrypted log batches no longer stores duplicate DNS or Wi-Fi log lines when the router's clock differs from the Watchdog host by more than 30 seconds.

## 0.10.1 - 2026-12-26

Watchdog cuts down false alert noise from query spikes, local and reverse-DNS lookups, and benign connectivity or generated-subdomain queries. You do not need to copy the router script again; existing installations that previously saved Settings can raise **Query Spike Minimum Floor** to `200` in Settings.

**Changed**

- The default minimum floor for "query spike" alerts (`query_spike_floor`) is now `200` queries in 5 minutes (up from `60`) to reduce cold-baseline wake-up noise. Existing installations that previously saved Settings keep their saved value and can raise **Query Spike Minimum Floor** (`query_spike_floor`) to `200` in Settings.

**Fixed**

- RFC 2606 `.invalid` connectivity probes (such as `this-url-does-not-exist-<uuid>.invalid`) and generated subdomains under `oaiusercontent.com` and `wix-host.com` no longer trigger false `suspicious_domain`, `dns_tunneling`, or `new_domain_burst` alerts.
- Local and reverse-DNS lookups (such as Wide-Area Bonjour `_dns-sd` / `in-addr.arpa`, `ip6.arpa`, `.local`, `.lan`, and `home.arpa` queries) no longer trigger or count toward "NXDOMAIN burst" alerts. Genuine bursts of external `NXDOMAIN` replies still alert as before.

## 0.10.0 - 2026-12-25

Watchdog has a redesigned navigation system built for both phones and desktops, with custom duotone glyphs, a docked glass mobile bottom bar, and a compact desktop left rail. You do not need to copy the router script again or change a setting.

**New**

- **Glyph navigation (mobile bottom bar & desktop left rail):** Watchdog now uses a unified docked translucent glass navigation system with custom duotone glyphs and crisp labels. On small screens, a bottom bar pins **Overview**, **Router**, **Devices**, **Alerts** (with live count badge), and a **More** sheet for **Topology**, **DNS**, **Agent Context**, and quick controls. On wider screens, a compact left glyph rail replaces the second top tab row so all 7 views stay one click away while reclaiming vertical space.

## 0.9.0 - 2026-12-25

Watchdog is faster and smaller: the 24-hour and 7-day views load much quicker, and the database and container image take less space. You do not need to copy the router script again or change a setting.

**Changed**

- The overview, analytics, and time-filtered DNS log load faster on databases with a long history, because they no longer read all stored DNS queries to show recent ones.
- The 24-hour and 7-day analytics and timeline load much faster, and stay fast as the history grows. Watchdog now counts each finished hour of DNS history once, with the same exact results. After you update, it counts the existing history in the background, which can take a few minutes. This adds a few MB per day of history to the database.
- The dashboard loads faster, especially over a slow connection. Its files and larger responses are now compressed (the main script is about 105 KB instead of 355 KB), and browsers keep unchanged files instead of checking them on every visit. Sign-in, pairing, and settings responses are never compressed.
- The API description pages (`/docs`, `/redoc`, and `/openapi.json`) are turned off. They listed every endpoint without asking for sign-in.
- The database needs about 25% less space. Watchdog now keeps the original text of DNS log lines for about 24 hours; all other details stay for the full retention period. You can still find older entries by domain, client IP, upstream, or reply. After you update, one index is rebuilt in the background, and new log lines may wait a few seconds. An existing large database stops growing but does not shrink by itself; `NETWORK_CONTEXT.md` explains how to compact it once.
- Deleting old entries no longer holds up new log lines for several seconds on large databases.
- The container image is about 49 MB smaller (174 MB instead of 223 MB). Nothing changes in how Watchdog works.

## 0.8.0 - 2026-12-24

Watchdog can now tell you when an OpenWrt update is available, and "query spike" alerts are less noisy. You do not need to copy the router script again.

**New**

- **OpenWrt update reminder:** with `WATCHDOG_ENABLE_RELEASE_CHECK=1`, the router card shows **Update available** when a newer release of your OpenWrt series is out, and you get one alert per release. The alert closes by itself after you upgrade the router. Before, the card only said whether the series was still supported. To also get it as a push notification, set **Web Push Alert Level** in Settings to **Follow notification levels**. The default only sends urgent alerts.

**Changed**

- Lookups of local names that your router does not know no longer count toward "query spike" alerts. Many devices retry a blocked name with your local suffix, such as `ads.example.com.lan`, which made these alerts too frequent. A device that floods the router with made-up local names no longer causes this alert either, but you still see its lookups in the DNS stream.

## 0.7.0 - 2026-12-23

New installs now send everything from the router encrypted. Existing setups are not switched. You can also sign in a phone with a QR code, and lookups that your router blocks cause fewer false alerts.

**If you already run Watchdog**

- Nothing changes for your router. It keeps the mode it uses now, also if you copy the new script to it or run `--setup` again. You do not need to copy the script again.
- If it still uses plain mode, its logs and token cross your network unencrypted. To change that, follow [Switch to encrypted](https://github.com/tsluder8/openwrt-watchdog/blob/main/docs/router-setup.md#switch-to-encrypted).

**New**

- **Add a device:** sign in a phone without the admin token. In a signed-in browser, open **Settings → Add a device**, scan the QR code with the phone, and confirm. For an app on the home screen, or if you cannot scan, choose **Use a code** on the sign-in page and type the short code. A code works once, for 5 minutes. Needs [sign-in](https://github.com/tsluder8/openwrt-watchdog/blob/main/docs/remote-access.md#sign-in) and an address the phone can open. See [Add a phone or another device](https://github.com/tsluder8/openwrt-watchdog/blob/main/docs/remote-access.md#add-a-phone-or-another-device).

**Changed**

- **New installs are encrypted:** the [quick start](https://github.com/tsluder8/openwrt-watchdog#quick-start) now sets up encrypted mode, so the router sends its logs, leases, and status over HTTPS. It needs only port `8443`. OpenWrt 23.05 also needs `curl`. [Plain mode](https://github.com/tsluder8/openwrt-watchdog/blob/main/docs/router-setup.md#plain-mode) is still available.
- Ports `8081` and `5514` stay open until you [close them](https://github.com/tsluder8/openwrt-watchdog/blob/main/docs/router-setup.md#close-the-plain-ports), also on new installs.
- The start script now shows the warning about a missing `WATCHDOG_ALLOWED_INGEST_IPS` at the end, where it is easier to see.
- The router guide explains how to [keep other devices out](https://github.com/tsluder8/openwrt-watchdog/blob/main/docs/router-setup.md#keep-other-devices-out), such as IoT devices.
- Lookups that your router blocks, for example with `adblock-fast`, no longer cause "new domains", "query spike", or "DoH canary" alerts. Suspicious domains and possible DNS tunneling still alert, even when blocked.
- Lookups blocked by `adblock-fast` in its hosts-file mode are now shown as blocked.

## 0.6.0 - 2026-12-23

The router can now send everything to Watchdog encrypted, so other devices on your network cannot read it. You can then close the unencrypted ports, so they cannot send forged log lines either.

**If you already run Watchdog**

- You do not have to change anything. Your router keeps working as before, also with the script it has now.
- To use encryption, update Watchdog first, then follow [Switch to encrypted](https://github.com/tsluder8/openwrt-watchdog/blob/main/docs/router-setup.md#switch-to-encrypted). You copy the script and a certificate to the router, allow port `8443` in the host's firewall if it has one, replace the ingest token, and close the unencrypted ports at the end.
- A later release will make encrypted mode the default for new installs. Existing setups will not be switched.

**New**

- **Setup help from your AI agent:** point it at [`docs/agent-setup.md`](https://github.com/tsluder8/openwrt-watchdog/blob/main/docs/agent-setup.md). It covers the install, how to find the broken step, and what each error means.
- **Encrypted mode for the router (optional):** the router can send DNS and Wi-Fi logs, leases, and status over HTTPS instead of UDP and plain HTTP. It trusts only the certificate that your Watchdog creates. Log lines are numbered, so after a short outage the missing ones are sent again and none are counted twice. Nothing changes until you turn it on: see [Encrypted mode](https://github.com/tsluder8/openwrt-watchdog/blob/main/docs/router-setup.md#encrypted-mode). To use it, **copy `scripts/openwrt-shipper.sh` to the router again** after updating Watchdog. OpenWrt 23.05 also needs `curl`.
- Watchdog listens on a new port, `8443`, for these uploads, and creates `ingest-tls.key` and `ingest-tls.crt` in the data folder on first start. If the port is already in use, the start script prints a warning and starts without it. Set `WATCHDOG_INGEST_TLS_PORT` to use another port, or `0` to turn it off. See [Encrypted upload port](https://github.com/tsluder8/openwrt-watchdog/blob/main/docs/configuration.md#encrypted-upload-port).
- **Close the unencrypted ports:** once your router uses encrypted mode, `WATCHDOG_PLAIN_INGEST=0 ./scripts/run-podman.sh`, with your other settings, closes ports `8081` and `5514`, so nobody can send forged log lines. This choice is remembered. The dashboard tells you when nothing uses them anymore. Nothing closes by itself. See [Close the plain ports](https://github.com/tsluder8/openwrt-watchdog/blob/main/docs/router-setup.md#close-the-plain-ports).
- The Router & Wi-Fi tab has a **Router Uploads** card. It shows how the router uploads, which messages were rejected and why, and in encrypted mode, which log lines are missing.

**Changed**

- Log lines that arrive late or out of order no longer count toward bursts and spikes at a later time, and no longer set a device's "last seen" back.
- Router uploads with a wrong token or from an address that is not allowed are now refused before their data is read. Uploads that are too large (4 MB for leases and logs, 1 MB for router status) or take longer than 30 seconds are stopped. Plain mode needs no change on the router.
- When too many UDP logs arrive at once, Watchdog writes at most one warning a minute to its own log.

**Fixed**

- The "No Router Telemetry Yet" message shows the right path of the router script.

## 0.5.0 - 2026-12-23

**If you open the dashboard through Tailscale Serve or another proxy**

- **Sign-in is now required.** If `WATCHDOG_CORS_ORIGINS` is set and you had no admin token, the next `./scripts/run-podman.sh` creates one in `data/.admin_token`. Run `./scripts/show-admin-token.sh` on the host, then sign in with it on each browser and phone. Notifications and MCP clients keep working. Scripts that call the API must send the token.
- If only you can reach that address and you do not want sign-in, set `WATCHDOG_ALLOW_UNAUTHENTICATED_PROXY=1`. See [Sign-in](https://github.com/tsluder8/openwrt-watchdog/blob/main/docs/remote-access.md#sign-in).

If you only use the dashboard on the host itself, nothing changes.

**If you already run Watchdog**

- Run the [short command in the router guide](https://github.com/tsluder8/openwrt-watchdog/blob/main/docs/router-setup.md#add-the-files-without-running---setup-again) on the router once, before your next OpenWrt upgrade. It restarts nothing.
- [Copy the script to the router again](https://github.com/tsluder8/openwrt-watchdog/blob/main/docs/router-setup.md#update-the-script), so that later `--setup` runs do this too.
- Router backups will then contain your ingest token, so keep them private.

**New**

- The router script and its settings now survive an OpenWrt upgrade that keeps settings. Before, the upgrade removed them without a warning: DNS logs kept arriving, but devices and router status stopped updating. New installs get this from `--setup`.
- The health card now says when logs still arrive but router status has stopped, and what to check.
- **Stay signed in on this device**, on the sign-in page, keeps you signed in for 30 days after you last use it, up to 180 days, even when Watchdog restarts. Without it, sign-in still lasts 12 hours.
- `./scripts/show-admin-token.sh` shows the admin token, or copies it with `--copy`. The sign-in page shows this command.
- **Sign out everywhere**, in Settings, ends the sign-in on every browser and phone. Changing the admin token does too.

**Changed**

- `run-podman.sh` reads the admin token from `data/.admin_token`, so you no longer have to pass `WATCHDOG_ADMIN_TOKEN` every time. It creates a token for a non-local `WATCHDOG_HTTP_BIND` instead of refusing to start.
- `setup-tailscale-serve.sh` stops unless the running dashboard requires sign-in.
- The dashboard shows a notice when it is opened from another address without sign-in.

**Fixed**

- One-click agent launch works when sign-in is on.
- Phone notifications no longer stop without a message when the browser renews them while you are signed out. The phone tells you, and opening the dashboard repairs them. If a phone already stopped getting them, use **Re-sync Push Subscription** in Settings once.
- If signing out fails, for example because Watchdog is unreachable, the dashboard says so instead of showing you as signed out.
- The DNS history no longer shows lookups of domains called `query` and `reply`, which were really status messages from the router. Entries already stored are kept until they expire.
- The admin token no longer appears in the process list while the container is created or an agent is launched.

## 0.4.0 - 2026-12-23

The first published release of OpenWrt Watchdog, a private dashboard for your OpenWrt router. To install it, follow the [quick start](https://github.com/tsluder8/openwrt-watchdog#quick-start).

### What it does

- **Network overview:** a health score, internet speed and outages, router load and temperature, and a map of what is connected where.
- **Devices:** names, addresses, Wi-Fi signal history, and DNS history for each device.
- **DNS:** every lookup the router handled, and whether it was forwarded, cached, or blocked.
- **Alerts:** 13 explainable rules, with muting and optional notifications to your phone, ntfy, Discord, Slack, or a webhook.
- **AI help, if you want it:** ready-made prompts for any assistant, one-click launch of a local agent, and an optional read-only MCP endpoint.

### If you already run an earlier copy

Your data and history are kept. After `git pull`, run `./scripts/run-podman.sh` again with all of your settings, then [copy the script to the router again](https://github.com/tsluder8/openwrt-watchdog/blob/main/docs/router-setup.md#update-the-script).

**New**

- Encrypted DNS providers and `adblock-fast` status appear when the router uses them.
- An optional Popular services panel shows whether sites such as Netflix and YouTube are reachable.
- Settings shows the version you are running.
- There is a new logo, larger tabs, and a shorter README.

**Changed**

- The WAN probe now connects to Cloudflare and Fastly web addresses instead of public DNS servers, which a router that enforces its own DNS can answer itself. If you set `WATCHDOG_WAN_PROBE_TARGETS`, avoid ports 53 and 853.

**Fixed**

- Devices are matched by every IPv4 and IPv6 address they use. Traffic from extra addresses no longer shows up as an unknown client or skips that device's mute rules. Earlier activity is matched too, where possible.
- Devices with two IPv4 addresses no longer log a false address change at every sync.
- `run-podman.sh` passes on four advanced settings it used to ignore.
- Shutting down while the database is being read can no longer crash the app.
