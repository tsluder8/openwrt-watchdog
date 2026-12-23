# Changelog

Notable changes in each release. Versions follow [Semantic Versioning](https://semver.org/). Before 1.0, a minor release (0.x.0) may change settings or setup steps; the notes say so when it does.

## Unreleased

**New**

- The router script and its settings now survive an OpenWrt upgrade that keeps settings. Before, the upgrade removed them without a warning: DNS logs kept arriving, but devices and router status stopped updating. New installs get this from `--setup`.
- The health card now says when logs still arrive but router status has stopped, and what to check.

**If you already run Watchdog**

- Run the [short command in the router guide](https://github.com/tsluder8/openwrt-watchdog/blob/main/docs/router-setup.md#add-the-files-without-running---setup-again) on the router once, before your next OpenWrt upgrade. It restarts nothing.
- [Copy the script to the router again](https://github.com/tsluder8/openwrt-watchdog/blob/main/docs/router-setup.md#update-the-script), so that later `--setup` runs do this too.
- Router backups will then contain your ingest token, so keep them private.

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
