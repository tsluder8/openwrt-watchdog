<p align="center">
  <img src="./frontend/public/icons/watchdog-512.png" width="140" height="140" alt="OpenWrt Watchdog logo: a guard dog with a Wi-Fi symbol for an eye">
</p>

<h1 align="center">OpenWrt Watchdog</h1>

<p align="center">
  A private dashboard for your OpenWrt router: what is on your network, what it is looking up, and what needs your attention.
</p>

<p align="center">
  <a href="#quick-start">Quick start</a> ·
  <a href="#why-use-it">Why use it</a> ·
  <a href="#what-you-get">What you get</a> ·
  <a href="#limitations">Limitations</a> ·
  <a href="#documentation">Documentation</a>
</p>

![Overview tab with the left glyph rail, a health score of 90, 24-hour WAN throughput, latency, router load, memory and temperature, and the state of each Ethernet port](./docs/screenshots/overview-hero.png)

OpenWrt Watchdog is for people who run OpenWrt at home and have an always-on (or mostly on) Linux machine. The router sends its logs and status to that machine, which stores them in SQLite, checks them against 13 fixed rules, and shows the result in a web dashboard.

## Why use it

- **It is light on the router.** There is no packet capture, and OpenWrt 24.10 and newer need no extra package. One [shell script](./scripts/openwrt-shipper.sh) run by cron sends the DNS and Wi-Fi logs that OpenWrt already writes, and counters the system already keeps.
- **It stays out of the traffic path.** It adds no firewall rules, never scans Wi-Fi, and does not touch flow offloading. If the Watchdog host is off, your network keeps working.
- **Your data stays with you.** Everything is in one SQLite file on your disk, kept for 14 days by default. There is no account, cloud service, or usage tracking. By default its only connection to the internet is a small [WAN probe](#what-leaves-your-network).
- **Alerts are explainable.** Each one comes from a documented rule with adjustable thresholds and shows its evidence. Repeats are grouped for 24 hours, and the noisiest rules wait out a 24-hour learning period.
- **It is locked down by default.** The dashboard listens only on `127.0.0.1`. The container is rootless, has a read-only filesystem, and drops all Linux capabilities. The router uploads over HTTPS, trusts only your Watchdog's certificate, and needs a token.
- **AI is optional.** No model runs inside Watchdog. If you want help with an alert, it writes a prompt you can paste into any assistant. On [Omarchy](https://omarchy.org/), one click launches your default agent with it, after a [one-time setup](./docs/ai-agents.md#open-it-in-a-local-agent). 😉

## Quick start

You need an OpenWrt router with SSH access, and a Linux host on the same network with `git`, `python3`, and rootless [Podman](https://podman.io/). The examples use `192.168.1.1` for the router and `192.168.1.20` for the host; change them to match yours.

**On OpenWrt 23.05**, first install `curl` on the router: `opkg update && opkg install curl`. Newer versions need nothing extra.

These steps are for a new install. If your router already sends data to Watchdog, it keeps working as it is; see [how to switch it to encrypted](./docs/router-setup.md#switch-to-encrypted).

**1. Start Watchdog on the host.**

```bash
git clone https://github.com/tsluder8/openwrt-watchdog.git
cd openwrt-watchdog
WATCHDOG_ALLOWED_INGEST_IPS="192.168.1.1" ./scripts/run-podman.sh
cat data/.ingest_token
```

This builds and starts the container, then prints the token the router needs.

- **Want to skip the local build?** Pass `WATCHDOG_IMAGE` to pull a prebuilt `linux/amd64` or `linux/arm64` image from GitHub Container Registry (`latest` or a pinned release tag such as `v0.10.1`):
  ```bash
  WATCHDOG_IMAGE="ghcr.io/tsluder8/openwrt-watchdog:latest" \
    WATCHDOG_ALLOWED_INGEST_IPS="192.168.1.1" ./scripts/run-podman.sh
  ```
- **`WATCHDOG_ALLOWED_INGEST_IPS` must be your router's address.** Without it, any device on your network can send fake log lines to Watchdog. Settings are not remembered, so pass it every time you run the script.
- **If the host has a firewall**, allow only TCP `8443`, and only from the router. [Commands for ufw and firewalld](./docs/router-setup.md#open-the-firewall)
- **If you see `Encrypted uploads are off`**, port `8443` is not available, and the certificate for step 2 may be missing. Run the script again with another port, such as `WATCHDOG_INGEST_TLS_PORT=9443`. Use that port in the firewall too, and add the same line to the file in step 3.

**2. Copy the script and the certificate to the router.** Copy the `.crt` file, never `ingest-tls.key`. OpenWrt has no SFTP server by default, so newer `scp` versions need `-O`. You can also download `openwrt-shipper.sh` and its `SHA256SUMS` file directly from [GitHub Releases](https://github.com/tsluder8/openwrt-watchdog/releases).

```bash
scp -O scripts/openwrt-shipper.sh root@192.168.1.1:/root/openwrt-shipper.sh
scp -O data/ingest-tls.crt root@192.168.1.1:/root/ingest-tls.crt
```

**3. Set up the router.** Run this over SSH on the router, with your host address and token:

```sh
umask 077
cat <<'EOT' > /root/.watchdog-env
WATCHDOG_HOST=192.168.1.20
WATCHDOG_INGEST_TOKEN=<token from data/.ingest_token>
WATCHDOG_INGEST_MODE=encrypted
EOT

sh /root/openwrt-shipper.sh --setup
echo '*/2 * * * * sh /root/openwrt-shipper.sh --push-all >/dev/null 2>&1' >> /etc/crontabs/root
/etc/init.d/cron enable
/etc/init.d/cron restart
```

`--setup` first tests an encrypted upload. If that fails, it says why: fix it, then run only the `--setup` line again. If it works, it turns on DNS query logging, adds a cron job that sends the logs, and restarts the log and DNS services, so expect a brief DNS interruption. The `echo` line adds a second cron job, for devices and router status.

The script, certificate, and token are kept across OpenWrt upgrades that keep settings, so router backups will contain the token. See [exactly what changes and how to undo it](./docs/router-setup.md#what---setup-changes).

**4. Open <http://127.0.0.1:8080> on the host.** Devices and router status appear straight away, and new DNS lookups within about a minute.

**5. Close the ports you do not use.** Ports `8081` and `5514` are for routers in [plain mode](./docs/router-setup.md#plain-mode), and stay open until you [close them](./docs/router-setup.md#close-the-plain-ports). On a new install, you can do that as soon as lookups appear.

The container does not start again after a reboot until you [set that up](./docs/configuration.md#start-at-boot). To use the dashboard from your phone, see [remote access](./docs/remote-access.md).

**Stuck, or want help?** Point your AI agent at [`docs/agent-setup.md`](./docs/agent-setup.md). It covers the install, how to find the broken step, and what each error means. For example, paste this:

```text
Read https://github.com/tsluder8/openwrt-watchdog/blob/main/docs/agent-setup.md and help me set up OpenWrt Watchdog. Ask before you change anything.
```

**Just want to look around?** Follow [local development](#local-development) and click **+ Simulate Traffic** for made-up data, no router needed.

## What you get

All screenshots use made-up data.

### A map of your network

See which device is on which Wi-Fi band or Ethernet port. Watchdog spots ports that have dropped to a slower speed, and ports that probably have an unmanaged switch behind them.

![Topology tab: WAN and WireGuard connect to the router, then to two Wi-Fi bands and three Ethernet ports, one with an inferred switch and one that dropped to 100 Mbps](./docs/screenshots/topology-map.png)

### Alerts you can act on

Rules cover suspicious domains, DNS tunneling, unusual lookup volume, new devices, WAN outages, router heat and memory, and Wi-Fi problems. Acknowledge, mute, or allowlist from the list. Alerts can also go to a webhook, ntfy, Discord, Slack, or your phone. [All 13 rules](./NETWORK_CONTEXT.md#3-deterministic-rules-backendapprulespy)

![Alerts tab with open alerts from suspicious to normal, each with Explain, Mute and Ack buttons](./docs/screenshots/alerts-triage.png)

### DNS history per device

Search every lookup the router handled, see whether it was forwarded, cached, or blocked, and export it as CSV or JSON. Lookups are matched to devices by every IPv4 and IPv6 address they use. If the router runs `https-dns-proxy` or `adblock-fast`, you also see the encrypted DNS provider and the ad blocker's status.

![DNS tab with a 24-hour chart of forwarded, cached, blocked and failed lookups above a searchable list showing Cloudflare over DoH as the upstream](./docs/screenshots/dns-unified.png)

### Device details

Name, categorize, and annotate devices, and look back over 24 hours of Wi-Fi signal and band changes.

![Details for a phone: addresses, editable name and notes, a 24-hour Wi-Fi signal chart, and a list of moves between 2.4 and 5 GHz](./docs/screenshots/devices-roster.png)

### Help from any AI assistant

**Explain** turns an alert, device, or set of lookups into a Markdown prompt with the evidence, plus commands to block a domain and undo it. Nothing is sent until you paste it somewhere, and Watchdog never runs those commands itself. You can also [open it in a local agent or connect over MCP](./docs/ai-agents.md).

![Explain window for a suspicious domain alert with buttons to launch an agent, copy the prompt or download it, and commands to block two domains](./docs/screenshots/explain-modal.png)

### Made for desktop and phone

On desktop, a compact docked glass left glyph rail keeps all seven views one click away while leaving full width for tables and charts. On phones and home-screen installs, it switches to a docked glass bottom bar with **Overview**, **Router**, **Devices**, **Alerts**, and a **More** sheet for **Topology**, **DNS**, **Agent Context**, and quick controls.

<p align="center">
  <img src="./docs/screenshots/mobile-nav.png" width="320" alt="Mobile Overview screen with a streamlined top bar, Network Health score, 24-hour WAN throughput chart, and docked glass bottom navigation bar with Overview, Router, Devices, Alerts, and More">
</p>

Also included: WireGuard transfer history for 24 hours, 7 days, and 30 days, WAN outage history, live updates, a `Ctrl`/`Cmd`+`K` search, and an optional [Popular services](./docs/configuration.md#popular-services) panel.

## How it works

![Diagram: a script on the router sends logs and status over HTTPS on port 8443 to a Podman container on your Linux host, which stores them in SQLite and serves the dashboard on 127.0.0.1:8080. AI agents and phone access are optional.](./docs/architecture.svg)

| Port | Open to | Protection | Used for |
|---|---|---|---|
| `8080/tcp` | This computer only | Cross-site request checks, optional admin token | Dashboard and API |
| `8443/tcp` | Local network | HTTPS, token, plus an IP allowlist if set | Everything the router sends |
| `8081/tcp` | Local network | Token, plus the allowlist. Not encrypted. | Leases and status from a router in [plain mode](./docs/router-setup.md#plain-mode). [Can be closed](./docs/router-setup.md#close-the-plain-ports). |
| `5514/udp` | Local network | Allowlist, rate limit. Not encrypted, no token. | Logs from a router in plain mode. Can be closed like `8081`. |

### What leaves your network

| Connection | Default |
|---|---|
| WAN probe: opens a TCP connection to one Cloudflare and one Fastly address every 60 seconds to measure latency and detect outages | On |
| Webhook or phone notifications, with the alert text | Off |
| Popular services checks | Off |
| OpenWrt release check | Off |

Each can be changed in the [configuration](./docs/configuration.md). Building the container also downloads its base images and dependencies.

## Limitations

- **It only sees DNS that goes through the router.** Devices using their own encrypted DNS or a VPN bypass it. Watchdog flags lookups that suggest this, but does not block them.
- **It does not inspect traffic.** You see which names were looked up, not what was sent or how much data each device used.
- **Data is lost while the host is off.** The router does not store it for later, which avoids wearing its flash or filling its memory. Only logs from a short outage are recovered, from the router's memory. The dashboard marks the gaps.
- **Other devices on your network can try to send false data.** Set the IP allowlist, [close the plain ports](./docs/router-setup.md#close-the-plain-ports), and put IoT devices on [a separate network](./docs/router-setup.md#keep-other-devices-out).
- **Plain mode is not encrypted.** Routers set up before encrypted mode became the default still use it, until you [switch them](./docs/router-setup.md#switch-to-encrypted). Other devices may be able to read their DNS logs and token.
- **Rules are heuristics.** Expect some false alarms, and do not treat a quiet dashboard as proof that nothing is wrong.
- **It watches; it does not protect.** It never blocks anything by itself.
- **DNS history is sensitive.** Anyone who can open the dashboard can read it. On the host itself there is no sign-in by default. [Sign-in](./docs/remote-access.md#sign-in) turns on when you set it up for other devices.

## Documentation

| Guide | Covers |
|---|---|
| [Configuration](./docs/configuration.md) | All settings, start at boot, container hardening, Popular services |
| [Router setup](./docs/router-setup.md) | What changes on the router, encrypted and plain mode, undo, updates, ad blocking and encrypted DNS badges |
| [Remote access](./docs/remote-access.md) | Phone access with Tailscale, adding a phone with a QR code, installing the app, notifications |
| [Setup guide for AI agents](./docs/agent-setup.md) | Guided install and troubleshooting, with errors and fixes |
| [AI agents](./docs/ai-agents.md) | Explain prompts, one-click launch, MCP |
| [Network context](./NETWORK_CONTEXT.md) | Database tables, alert rules, sample queries |
| [Changelog](./CHANGELOG.md) | What changed in each release |

## Local development

Needs Python 3.12+ with [`uv`](https://docs.astral.sh/uv/), and Node.js 22+. Run each part in its own terminal from the repository root.

```bash
# Backend on port 8080
cd backend
uv sync --extra dev
uv run pytest
uv run uvicorn app.main:app --reload --port 8080
```

```bash
# Frontend on port 5173, using the backend above
cd frontend
npm ci
npm test
npm run build && npm run check:budget
npm run dev
```

Open <http://localhost:5173>. **+ Simulate Traffic** fills the local database with made-up devices, lookups, and alerts. It is off in the Podman container so it cannot mix with real data.

## License

[MIT](./LICENSE)
