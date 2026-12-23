# OpenWrt Network Watchdog

Local-first OpenWrt network health, topology, DNS, Wi-Fi, and WireGuard watchdog running in hardened rootless **Podman** on Linux — built with **Python 3.12 (FastAPI + SQLite WAL)** and **React (Vite + TypeScript + PWA)**.

Instead of bolting on a heavy local LLM or slowing down your router, Watchdog pairs **true zero-impact OpenWrt telemetry** and **13 quiet-by-default deterministic rules** with **agent-ready Markdown prompts** backed by [`NETWORK_CONTEXT.md`](./NETWORK_CONTEXT.md) — copy/paste them into **any AI agent anywhere**, or launch your default local CLI agent in one click (`openwrt-explain://`).

[Why Watchdog?](#why-watchdog) · [Screenshots](#screenshots) · [How It Works](#how-it-works) · [Run in Podman](#run-in-podman-recommended) · [Connect OpenWrt](#connect-your-openwrt-router) · [Mobile & Tailscale](#mobile--pwa-access-via-tailscale-serve) · [AI Explain & MCP](#ai-agent-investigation-copy-anywhere-local-cli-launch--mcp) · [Design Decisions](#design-decisions--intentional-trade-offs) · [Local Dev](#local-development)

![OpenWrt Network Watchdog — Network-First Overview with Health Score, 24h WAN Throughput, Physical Ethernet Ports & Wi-Fi Radios](./docs/screenshots/overview-hero.png)

---

## Why Watchdog?

Most home-network dashboards either burn router CPU with packet inspection or drown you in raw logs with no path from *"what is this domain?"* to *"safely fix it."* Watchdog is built around four differentiators:

### 1. Built for AI Agents — Zero Local LLM Required
- **Living Agent Context Guide ([`NETWORK_CONTEXT.md`](./NETWORK_CONTEXT.md)):** Ships a structured Markdown architecture guide, complete **20-table SQLite schema**, **13-rule reference**, and copy-paste `sqlite3 -readonly` query playbook right alongside `data/watchdog.db` — and viewable directly inside the dashboard's **Agent Context** tab. Point any coding agent or frontier model straight at your network data without guessing table names, sleep-gap semantics, or rule logic.
- **One-Click `⚡ Explain` & `⚡ Explain All` → Any AI Agent (`Copy / Download` or Local CLI Launch):** Every alert, device profile, DNS query, filtered log slice, and grouped alert batch (**⚡ Explain All**) generates a hardened Markdown investigation brief with `<untrusted_network_data>` prompt-injection boundaries and **user-confirmed OpenWrt `dnsmasq` domain-block + undo commands**. Use **Copy Markdown Prompt** or **Download `.md`** to paste directly into **any AI agent anywhere** (ChatGPT, Claude, Gemini, Cursor, Codex, mobile chat apps, etc. — zero setup), or install the optional desktop URI handler (`openwrt-explain://`) so **⚡ Launch in Omarchy Agent** mints a **5-minute one-time nonce** and launches your default local CLI agent (`agy`, `omarchy-agent`, `claude`, `codex`, or any `WATCHDOG_AGENT_CMD`) in a terminal inside this repo.
- **Opt-In Read-Only MCP Endpoint (`/mcp`):** Disabled by default; when enabled over your private Tailscale tailnet, remote AI assistants can call **8 read-only forensic tools** protected by a dedicated bearer token (strictly rejecting browser cookies), per-IP rate limiting, and structured audit logs.

### 2. True Zero-Impact OpenWrt Collection
- **Router forwarding path stays untouched:** Strictly passive reads (`procfs`, `sysfs`, `ubus`, `iwinfo`, `bridge fdb`, `ip neigh`, `wg`) plus fire-and-forget UDP syslog (`:5514`).
- **Zero router risk:** Zero flash writes during periodic pushes (tmpfs `/tmp` only), zero extra OpenWrt packages, zero `conntrack`/`nftables`/flow-offloading changes, and zero active `iw scan` Wi-Fi disruptions.
- **Host sleep/resume resilient:** If your Linux host sleeps, `dnsmasq` never blocks, cron jobs never pile up (lockfile + 5s timeout), timelines mark offline gaps explicitly, throughput deltas never smear across sleep intervals, and WAN outage tracking caps pre-sleep episodes cleanly.

### 3. Network-First Visibility & Interactive Topology
- **Infrastructure-First 0–100 Network Health Score:** Prioritizes WAN availability and router vitals over noisy DNS backlogs, with clickable reason chips that jump straight to the cause.
- **WAN, Ethernet & Switch Intelligence:** 24h WAN throughput chart, host-side TCP WAN latency probes (`104.16.132.229:443`, `151.101.1.69:443`) with discrete WAN outage episodes, WAN exposure badge (`Public` / `CGNAT` / `Double-NAT`), physical Ethernet port speeds & **degraded-link detection** (`100M` / half-duplex / speed drops), and **passive bridge FDB wired-port & unmanaged-switch detection**.
- **Wi-Fi & WireGuard History:** Passive Wi-Fi radio specs (channel, width, noise floor, TX power), AP/band roaming timeline, 24h per-client RSSI sparklines, and **persisted 24h / 7d / 30d WireGuard transfer history** that survives router reboots.

### 4. Quiet-by-Default Signal Engine & Fast Triage
- **13 Deterministic Rules + Adaptive Baselines:** `suspicious_domain`, `dns_tunneling`, `new_domain_burst`, `query_spike` (**168 hour-of-week `log1p(x)` Welford→EWMA**), `nxdomain_burst`, `servfail_spike`, `doh_canary`, `new_device`, `wan_down`, `router_high_temp`, `router_high_memory`, `wifi_auth_failure_burst`, and `weak_wifi_signal` — paired with cloud/CDN/OS noise reduction.
- **Low-Noise Lifecycle:** 24h first-run learning mode, 24h open-alert deduplication/roll-up, automatic expiry of stale low-severity alerts, and scoped mute/allowlist rules.
- **Instant Triage UX:** **Group-by-Rule** alerts with one-click Ack/Mute and **⚡ Explain All**, real-time **SSE (`/api/stream`)** updates, **`Cmd/Ctrl+K` Command Palette**, async webhooks (`generic`, `ntfy`, `discord`, `slack`), and **native Web Push (VAPID)** notifications for installed mobile PWAs over Tailscale Serve.

---

## Screenshots

> All screenshots below were captured against an isolated, purely synthetic demo database (RFC 1918 `192.168.1.x` LAN addresses, RFC 5737 `203.0.113.x` / `198.51.100.x` documentation IPs, and generated traffic).

### One-Click AI Explain & Batch Triage Handoff
Click **⚡ Explain** on any alert, device, or DNS slice — or **⚡ Explain All** to triage every open alert in one prompt. Copy or download the hardened Markdown prompt to paste into **any AI agent anywhere**, or launch your default local CLI agent in one click (`openwrt-explain://` one-time nonce) with `<untrusted_network_data>` prompt-injection isolation, `NETWORK_CONTEXT.md` pointers, and copyable single/batch OpenWrt `dnsmasq` block commands.

![One-Click AI Explain All Modal with Copy Prompt, Default Agent Launch, Batch dnsmasq Block Commands, and Untrusted Telemetry Isolation](./docs/screenshots/explain-modal.png)

### Interactive Network Topology
Live gateway view connecting WAN (`Public` / `CGNAT` / `Double-NAT`) and WireGuard VPN peers through OpenWrt into Wi-Fi radios, physical Ethernet ports, **inferred unmanaged switches** (`lan2`), and **degraded-link alerts** (`lan3` dropped from `1000M` to `100M`).

![Interactive Network Topology showing WAN, WireGuard, OpenWrt Gateway, Wi-Fi Radios, Unmanaged Switch Detection, and Degraded Ethernet Link](./docs/screenshots/topology-map.png)

### Triage, Device Forensics & Unified DNS

| Group-by-Rule Alerts & Fast Triage | Device Roster & Wi-Fi RSSI / Roaming Drawer |
| :---: | :---: |
| ![Group-by-Rule Alerts and Fast Triage](./docs/screenshots/alerts-triage.png)<br>Auto-grouped alerts by rule with scoped Ack/Mute, roll-up counts, and one-click **⚡ Explain All**. | ![Device Roster and Detail Drawer](./docs/screenshots/devices-roster.png)<br>Wired port & switch badges, OUI vendor, IPv6, 24h RSSI sparkline, and AP/band roaming history. |

### Unified DNS Activity Timeline & Correlated Stream
24h DNS volume & outcome breakdown (Forwarded, Cached, Blocked, NXDOMAIN) paired with `log-queries=extra` grouped transactions, local domain tags (`Risk TLD`, `High-Entropy`, `DoH Canary`, `Telemetry`), CSV/JSON export, and **⚡ Explain Slice**.

![Unified DNS Timeline and Grouped Stream](./docs/screenshots/dns-unified.png)

---

## How It Works

![OpenWrt Network Watchdog Architecture](./docs/architecture.svg)

### Trust & Port Boundaries

| Listener / Path | Scope | Protection | Purpose |
|---|---|---|---|
| `127.0.0.1:8080/tcp` | Localhost only | CSP & security headers, Origin/Fetch Metadata CSRF checks, optional `WATCHDOG_ADMIN_TOKEN` (`HttpOnly` cookie) | React PWA web UI, read-cached REST API, SSE hub (`/api/stream`), one-time Explain nonce handoff |
| Tailscale `:443/tcp` *(optional)* | Private tailnet | Tailnet ACLs + `WATCHDOG_CORS_ORIGINS` + optional `WATCHDOG_ADMIN_TOKEN` | HTTPS reverse proxy to `127.0.0.1:8080` for phone / mobile PWA & native Web Push |
| `POST /mcp` *(opt-in)* | Localhost / Tailnet | Dedicated `WATCHDOG_MCP_TOKEN` Bearer auth (cookies rejected), per-IP rate limit, audit log | 8 strictly read-only forensic MCP tools with `<untrusted_network_data>` isolation |
| `0.0.0.0:8081/tcp` | LAN | Constant-time Bearer token (`data/.ingest_token`) + optional IP/CIDR allowlist | Dedicated router ingest API (`/api/ingest/leases`, `/api/ingest/telemetry`, `/api/ingest/syslog`, `/api/health`) |
| `0.0.0.0:5514/udp` | LAN | Optional IP/CIDR allowlist (`WATCHDOG_ALLOWED_INGEST_IPS`) | Fire-and-forget OpenWrt `dnsmasq` (`log-queries=extra`) & `hostapd` remote syslog stream |
| `./data/` (`0700`) | Host bind mount | `watchdog.db`, `.ingest_token`, `.vapid_keys.json` locked to `0600` | Persistent SQLite WAL storage (**21 tables**, 14d raw / 90d WG daily retention) & safe `sqlite3 -readonly` agent access |

---

## Run in Podman (Recommended)

```bash
WATCHDOG_ALLOWED_INGEST_IPS="192.168.1.1" ./scripts/run-podman.sh
```

[`scripts/run-podman.sh`](./scripts/run-podman.sh) builds the digest-pinned multi-stage [`Containerfile`](./Containerfile) (`npm ci` + frozen `uv sync`) and launches a hardened rootless container owned by your `systemd --user` session:

- **Non-root, read-only runtime:** Runs as `UID/GID 1000` (`--userns=keep-id:uid=1000,gid=1000`) with `--cap-drop=ALL`, `--security-opt=no-new-privileges`, `--read-only`, a `64m` `noexec,nosuid` `/tmp` tmpfs, `--pids-limit 128`, and `--memory 512m`.
- **Session-persistent startup:** Starts via `systemd-run --user --unit=openwrt-watchdog-container` (`WATCHDOG_USE_SYSTEMD=auto`) so `conmon` stays alive after your terminal or agent session closes.
- **Locked-down host storage:** Creates `./data` (`0700`), sets `0600` on `watchdog.db*`, and auto-generates a 32-byte bearer secret in `data/.ingest_token` (`0600`) on first run.
- **Separated ports:** Dashboard on `http://127.0.0.1:8080` only, LAN ingest API on `:8081`, and OpenWrt UDP syslog on `:5514`.

> **Firewall note:** Allow only your OpenWrt router's LAN IP to reach TCP `8081` and UDP `5514`, and keep TCP `8080` loopback-only.

### Security & Runtime Environment Variables

| Variable | Default (Podman) | Description |
|---|---|---|
| `WATCHDOG_ALLOWED_INGEST_IPS` | *(empty — any LAN IP)* | Comma-separated IP/CIDR allowlist (e.g. `192.168.1.1`) enforced on both HTTP ingest (`:8081`) and UDP syslog (`:5514`). Strongly recommended. |
| `WATCHDOG_REQUIRE_INGEST_ALLOWLIST` | `0` | Set `1` for strict fail-closed ingest: when enabled and `WATCHDOG_ALLOWED_INGEST_IPS` is empty, all HTTP ingest and UDP syslog sources are rejected instead of failing open. |
| `WATCHDOG_SYSLOG_MAX_PER_SEC` | `250` | Per-source-IP token-bucket rate limit (datagrams/sec) for UDP syslog (`:5514`) so a noisy/rogue LAN host cannot drown out router logs (`0` disables). |
| `WATCHDOG_TRUSTED_PROXIES` | `127.0.0.1,::1` | Comma-separated IPs/CIDRs whose `X-Forwarded-Proto`, `X-Forwarded-For`, and `X-Real-IP` headers are trusted for HTTPS cookie flags and per-client login rate limiting (set empty `""` to trust no proxies). |
| `WATCHDOG_INGEST_TOKEN` | Auto-generated in `data/.ingest_token` | Shared bearer secret required by `:8081` (`Authorization: Bearer <token>`). |
| `WATCHDOG_HTTP_BIND` | `127.0.0.1` | Host interface for the dashboard/API (`:8080`). `run-podman.sh` refuses non-loopback binds unless `WATCHDOG_ADMIN_TOKEN` is also set. |
| `WATCHDOG_ADMIN_TOKEN` | *(empty)* | Required alongside non-loopback `WATCHDOG_HTTP_BIND`; enforces auth on management API routes (`HttpOnly` session cookie in browser; `Authorization: Bearer` or `X-Watchdog-Token` for CLI/API). |
| `WATCHDOG_CORS_ORIGINS` | *(empty)* | Comma-separated trusted browser origins (e.g. `https://<node>.<tailnet>.ts.net`) allowed by CSRF Origin checks behind Tailscale Serve. |
| `WATCHDOG_DATA_DIR` | `./data` | Host directory bind-mounted to `/app/data` (`watchdog.db`, `.ingest_token`, `.vapid_keys.json`). |
| `WATCHDOG_USE_SYSTEMD` | `auto` | `auto`/`1` start the container via `systemd-run --user`; `0` falls back to plain `podman start`. |
| `WATCHDOG_SYSTEMD_UNIT` | `openwrt-watchdog-container` | Transient `systemd --user` unit name used when `WATCHDOG_USE_SYSTEMD` is enabled. |
| `WATCHDOG_ENABLE_SIMULATOR` | `0` (`1` in local dev) | Disables `POST /api/simulate` in Podman so live data cannot be polluted; set `1` to re-enable. |
| `WATCHDOG_RETENTION_DAYS` | `14` | Days to retain raw `dns_queries`, `router_snapshots`, `wifi_events`, `wifi_roaming_events`, `wifi_signal_history`, `wan_probes`, `service_checks`, closed `wan_outages`, and acknowledged alerts (WG daily rollups retain ≥90 days; baselines persist across pruning). |
| `WATCHDOG_WEBHOOK_URL` | *(empty)* | Optional `http://` or `https://` webhook for alert dispatch (redirects blocked, SSRF-validated against loopback/link-local/metadata and private ranges by default; also configurable in Settings UI). |
| `WATCHDOG_WEBHOOK_FORMAT` | `generic` | Webhook payload format: `generic` (JSON), `ntfy`, `discord`, or `slack` (also configurable in Settings UI). |
| `WATCHDOG_ALLOW_PRIVATE_WEBHOOKS` | `0` | Set `1` to allow webhooks resolving to RFC 1918 LAN, RFC 6598 CGNAT/Tailscale, or IPv6 ULA addresses (e.g., self-hosted LAN `ntfy`). Loopback (`127.0.0.0/8`, `::1`), link-local/cloud metadata (`169.254.0.0/16`, `fe80::/10`), unspecified, multicast, and reserved ranges remain blocked. |
| `WATCHDOG_VAPID_SUBJECT` | *(auto)* | Optional VAPID `sub` contact URI (e.g. `mailto:ops@example.com` or `https://<node>.<tailnet>.ts.net`) used for native Web Push (RFC 8292). |
| `WATCHDOG_ENABLE_WAN_PROBE` | `1` | Enables the host-side TCP connect WAN latency and discrete outage probe (`0` to disable). |
| `WATCHDOG_WAN_PROBE_INTERVAL_SECONDS` | `60` | Interval in seconds between host-side WAN probe sweeps (minimum `10`). |
| `WATCHDOG_WAN_PROBE_TARGETS` | `104.16.132.229:443,151.101.1.69:443` | Comma-separated `host:port` TCP targets probed from the Watchdog host (port `443` when omitted). The defaults are anycast CDN addresses on two independent networks. Avoid port `53`/`853` and public DNS resolver IPs: a router that enforces its own DNS answers or rejects those itself, so latency looks like ~1 ms and a WAN outage can go unnoticed. Watchdog logs a startup warning for port `53` or `853` but still uses the target. |
| `WATCHDOG_ENABLE_SERVICE_CHECKS` | `0` | Set `1` to show a **Popular services** panel on Overview with the HTTPS reachability of each service. See [Popular services checks](#popular-services-checks) before enabling it. |
| `WATCHDOG_SERVICE_CHECKS` | `Netflix=www.netflix.com,YouTube=www.youtube.com,Facebook=www.facebook.com,Instagram=www.instagram.com` | Comma-separated `Name=hostname` pairs, up to `8`, always checked on port `443`. URLs, ports, paths, and IP addresses are not accepted; invalid entries are skipped with a startup warning. |
| `WATCHDOG_SERVICE_CHECK_INTERVAL_SECONDS` | `300` | Interval in seconds between service checks (minimum `60`). |
| `WATCHDOG_ENABLE_RELEASE_CHECK` | `0` | Opt-in host-side OpenWrt release / EOL support check against `downloads.openwrt.org` (cached 24h in memory; zero external calls when disabled). |
| `WATCHDOG_ENABLE_MCP` | `0` | Opt-in read-only MCP endpoint at `POST /mcp` (`1` to enable; fails closed with `404` unless a distinct `WATCHDOG_MCP_TOKEN` is also set). |
| `WATCHDOG_MCP_TOKEN` | *(empty)* | Dedicated bearer secret for `/mcp`. Must differ from `WATCHDOG_ADMIN_TOKEN` and `WATCHDOG_INGEST_TOKEN`; cookies are rejected. |
| `WATCHDOG_MCP_RATE_LIMIT_PER_MINUTE` | `60` | Per-IP sliding-window request limit for `/mcp` (returns HTTP `429` with `Retry-After`). |
| `WATCHDOG_READ_CACHE_TTL_SECONDS` | `5.0` | In-memory single-flight read cache TTL for hot dashboard endpoints (`/api/overview`, `/api/analytics`, `/api/router/status`; `0` disables). |
| `WATCHDOG_MAX_SSE_CLIENTS` | `16` | Maximum concurrent `/api/stream` SSE subscribers (returns HTTP `503` when full). |
| `WATCHDOG_SSE_HEARTBEAT_SECONDS` | `30.0` | Keep-alive `:hb` heartbeat interval on `/api/stream` (helps prevent proxy/tailnet idle drops). |
| `WATCHDOG_SYSLOG_TZ` | *(empty)* | Optional IANA timezone (e.g. `America/Denver`) for RFC 3164 syslog timestamps; RFC 5424 ISO timestamps always parse directly to UTC. |
| `WATCHDOG_HTTP_PORT` / `WATCHDOG_INGEST_PORT` / `WATCHDOG_SYSLOG_PORT` | `8080` / `8081` / `5514` | Override host port mappings in `scripts/run-podman.sh`. |

### Popular Services Checks

With `WATCHDOG_ENABLE_SERVICE_CHECKS=1`, the Watchdog host looks up each configured service, connects over HTTPS, and sends one `HEAD /` request. The panel shows the current state, the step that failed (DNS, connection, TLS, or HTTP), the response time, and 24h reachability. Know this before enabling it:

- **It contacts these companies from your public IP address** at every interval. Requests carry no cookies, credentials, or Watchdog details, redirects are not followed, and page content is not read.
- **It adds lookups to your DNS log**, listed under the Watchdog host. They go through the normal DNS alert rules, so if your DNS answers three or more of the services with `NXDOMAIN`, the host can trigger an `nxdomain_burst` alert. Remove those services or mute the rule for that device.
- **Reachable does not mean the app works.** Any HTTP answer below `500` counts, including "access denied". Sign-in, apps, and streaming use other servers.
- **"Possibly blocked"** means DNS gave no address, a null address, or a non-public one. Ad blockers answer this way, but a name that does not exist can look the same. Watchdog never connects to a non-public address.
- **It is display only.** Results never affect the health score, alerts, WAN outages, WAN uptime, or latency. The response time covers DNS, connection, TLS, and the first reply, so do not compare it with WAN latency. The 24h figure includes checks that failed because the internet connection was down.

---

## Connect Your OpenWrt Router

[`scripts/openwrt-shipper.sh`](./scripts/openwrt-shipper.sh) uses only stock OpenWrt utilities (`uci`, `awk`, `curl` or `wget`, plus passive reads from `/proc`, `/sys`, `ubus`, `iwinfo`, `bridge`/`brctl`, `ip`, and `wg` when present) — no extra packages required and zero flash writes during periodic pushes. When `curl` is installed on the router, it passes the `Authorization: Bearer` header over stdin (`curl -K -`) so the ingest token never appears in `/proc/<pid>/cmdline`, falling back cleanly to `wget` otherwise.

1. **Copy the shipper script to OpenWrt:**
   ```bash
   scp scripts/openwrt-shipper.sh root@192.168.1.1:/root/openwrt-shipper.sh
   ```
2. **Create `/root/.watchdog-env` (`0600`) on the router** using the token in `data/.ingest_token` on your host:
   ```sh
   umask 077
   cat <<'EOF' > /root/.watchdog-env
   WATCHDOG_HOST=192.168.1.20
   WATCHDOG_INGEST_SCHEME=http
   WATCHDOG_INGEST_PORT=8081
   WATCHDOG_SYSLOG_PORT=5514
   WATCHDOG_INGEST_TOKEN=<token from data/.ingest_token>
   EOF
   chmod 600 /root/.watchdog-env
   ```
   *(Set `WATCHDOG_INGEST_SCHEME=https` if terminating TLS in front of `:8081`.)*
3. **Run one-time setup on the router:**
   ```sh
   sh /root/openwrt-shipper.sh --setup
   ```
   Enables `dnsmasq` `log-queries=extra`, configures fire-and-forget UDP remote syslog (`:5514`), scales `logd`'s in-memory ring buffer (`log_size`), restarts `log` before `dnsmasq` (preserving OpenWrt `ujail` `/dev/log` mounts), and pushes initial DHCP leases and passive telemetry.
4. **Add a cron job (`crontab -e` on the router)** every 2 minutes (recommended):
   ```cron
   */2 * * * * /root/openwrt-shipper.sh --push-all >/dev/null 2>&1
   ```

If [`adblock-fast`](https://github.com/openwrt/packages/tree/master/net/adblock-fast) is installed, the shipper also reports whether it is enabled and running, its blocked-domain count, backend, version, and block list age, shown as an **Ad blocking** badge on the Overview and Router tabs. List URLs and error details never leave the router. Existing installs need the updated `openwrt-shipper.sh` copied to the router for the badge to appear.

If [`https-dns-proxy`](https://github.com/openwrt/packages/tree/master/net/https-dns-proxy) is installed, the shipper also reports each local listener's address, port, and provider, so Analytics and DNS Stream show `Cloudflare (DoH)` instead of `127.0.0.1#5053` (the raw address stays available on hover), and the Overview shows an **Upstream DNS** badge:

- **Encrypted** appears only when all forwarded lookups sampled from the last 15 minutes (at most the newest 200) went to reported DoH listeners. Otherwise it shows **Mixed**, **Unencrypted**, **Unknown** (another local resolver), or **No recent lookups**. Having the proxy configured is not enough.
- The resolver URL and bootstrap addresses never leave the router, because URLs can contain a private profile ID. The router sends only a provider domain from a fixed list (for example `nextdns.io`), or `custom`, which is shown as `Other provider (DoH)`.
- Names come from the latest reported listener map. If you point a port at a different provider, older rows for that port show the new name too; stored rows are not changed.

This also needs the updated `openwrt-shipper.sh` on the router.

---

## Mobile / PWA Access via Tailscale Serve

Access Watchdog from your phone over your private Tailscale tailnet — without exposing `:8080` to the LAN or internet (Tailscale Serve is tailnet-only, unlike Funnel):

1. **Configure Tailscale Serve on HTTPS `:443`** (pass `WATCHDOG_TAILSCALE_PORT=8443` for an alternate port, `--status` to check, or `--off` to disable):
   ```bash
   ./scripts/setup-tailscale-serve.sh
   ```
2. **Start or restart Podman with `WATCHDOG_CORS_ORIGINS`** set to the printed origin so browser write actions pass CSRF Origin checks:
   ```bash
   WATCHDOG_ALLOWED_INGEST_IPS="192.168.1.1" \
   WATCHDOG_CORS_ORIGINS="https://<node>.<tailnet>.ts.net" \
   ./scripts/run-podman.sh
   ```
3. **Install as a PWA & enable Native Web Push:** Open `https://<node>.<tailnet>.ts.net` on your phone, tap **Add to Home Screen**, then open **⚙ Settings → Mobile Web Push (Native PWA Alerts)** and click **Enable Push on This Device**. Watchdog auto-generates a persistent VAPID keypair (`data/.vapid_keys.json`, mode `0600`) and delivers encrypted `aes128gcm` push notifications directly to your phone with per-alert `tag` deduplication and automatic `404`/`410` cleanup.

> **Tip:** If you share your tailnet, also set `WATCHDOG_ADMIN_TOKEN` so the UI requires sign-in (`HttpOnly` cookie). **Copy Markdown Prompt** and **Download .md** work everywhere (mobile or desktop) so you can paste into any AI app or browser chat; optional one-click local CLI launch (`openwrt-explain://`) is desktop-only.

---

## AI-Agent Investigation: Copy Anywhere, Local CLI Launch & MCP

Watchdog works with **any AI model or coding agent**, whether you want zero-setup copy/paste, one-click local terminal launch, or remote MCP access:

### 1. Copy / Download Prompt — Works With Any Agent Anywhere (Zero Setup)
Every **Explain** and **⚡ Explain All** modal includes **Copy Markdown Prompt** and **Download `.md`**. Paste the prompt directly into any AI chat, IDE, or coding agent (Claude, ChatGPT, Gemini, Cursor, Codex, etc. — on desktop or mobile). Every prompt already includes the relevant evidence wrapped in `<untrusted_network_data>` tags, pointers to [`NETWORK_CONTEXT.md`](./NETWORK_CONTEXT.md), and user-confirmed OpenWrt `dnsmasq` block/undo commands.

### 2. Optional One-Click Default Local Agent Launch (`openwrt-explain://`)
On Linux desktops, install the optional URI handler once so the **⚡ Launch in Omarchy Agent** button automatically opens your default local CLI agent (`WATCHDOG_AGENT_CMD` — works with `claude`, `codex`, `agy`, `omarchy-agent`, or any terminal coding agent) straight from any Explain or **⚡ Explain All** modal:

```bash
./scripts/omarchy-explain-handler.sh --install
```

**How the hardened handoff works:**
1. Clicking the launch button mints a **5-minute one-time launch nonce** embedded in `openwrt-explain://investigate?type=...&id=...&nonce=...`.
2. [`scripts/omarchy-explain-handler.sh`](./scripts/omarchy-explain-handler.sh) validates URI parameters, enforces loopback-only `WATCHDOG_API_BASE_URL`, and consumes the nonce once via `POST /api/explain/consume`.
3. The handler rewrites container paths (`/app/...`) to your local checkout, passes the sanitized prompt (with untrusted LAN telemetry isolated inside `<untrusted_network_data>` tags and [`NETWORK_CONTEXT.md`](./NETWORK_CONTEXT.md) referenced first) to your configured default agent in a terminal (`xdg-terminal-exec`, `ghostty`, or `alacritty`), and instructs it to inspect `data/watchdog.db` strictly via `sqlite3 -readonly` and ask for your confirmation before executing any OpenWrt `dnsmasq` block/undo command.

**Choosing your default local agent:**
- `WATCHDOG_AGENT_CMD` — Defaults to `agy -i` (falling back to `omarchy-agent --inline --prompt` if `agy` is absent). Set it to any local CLI agent you prefer (for example `WATCHDOG_AGENT_CMD="claude"` or `WATCHDOG_AGENT_CMD="codex"`).
- `WATCHDOG_API_BASE_URL` — Defaults to `http://127.0.0.1:8080` (must remain loopback).
- `WATCHDOG_ADMIN_TOKEN` — Optional; set when admin authentication is enabled.

### 3. Opt-In Read-Only MCP Endpoint (`/mcp`)
For remote AI assistants without local `sqlite3` access (e.g., over your private Tailscale tailnet), Watchdog ships a **disabled-by-default**, strictly read-only MCP JSON-RPC 2.0 / Streamable HTTP endpoint at `POST /mcp`:

- **Fail-closed & dedicated bearer auth:** Returns `404` unless both `WATCHDOG_ENABLE_MCP=1` and a distinct `WATCHDOG_MCP_TOKEN` are set. Rejects browser session cookies and admin/ingest tokens.
- **Rate limiting & audit logs:** Per-IP sliding-window limit (`WATCHDOG_MCP_RATE_LIMIT_PER_MINUTE`, default `60` req/min → `429`) + structured JSON audit logs (`app.mcp.audit`, tokens redacted).
- **8 read-only forensic tools:** `overview`, `list_alerts`, `list_devices`, `get_device_detail`, `dns_analytics`, `query_dns_logs`, `router_status`, and `wan_probes` — all wrapping untrusted LAN fields inside `<untrusted_network_data>` tags. Zero mutation tools exist.

```bash
WATCHDOG_ALLOWED_INGEST_IPS="192.168.1.1" \
WATCHDOG_ENABLE_MCP=1 \
WATCHDOG_MCP_TOKEN="<dedicated-32-byte-secret>" \
./scripts/run-podman.sh
```

```json
{
  "mcpServers": {
    "openwrt-watchdog": {
      "url": "https://watchdog-host.tail12345.ts.net/mcp",
      "headers": {
        "Authorization": "Bearer <WATCHDOG_MCP_TOKEN>"
      }
    }
  }
}
```

---

## Design Decisions & Intentional Trade-offs

Several architectural choices in OpenWrt Network Watchdog are deliberate homelab trade-offs rather than omissions:

- **Fire-and-forget UDP syslog / no router disk spooling on collector downtime:** OpenWrt routers often have limited RAM and flash endurance. Watchdog intentionally avoids spooling DNS logs to router flash or buffering unbounded queues when the Linux host sleeps or reboots — guaranteeing zero flash wear and zero router OOM risk. Instead, the collector handles downtime gracefully on the host side via explicit timeline gap markers, gap-aware `query_spike` baselines, and sleep-safe WAN outage tracking.
- **Passive `dnsmasq` visibility ceiling for DoH/DoT/hardcoded external DNS:** Watchdog observes DNS strictly passively from `dnsmasq` logs and changes nothing on the router: it never modifies OpenWrt firewall/NAT rules or intercepts port 53/853 traffic. Without router-level enforcement, devices using DNS-over-HTTPS (DoH), DNS-over-TLS (DoT), or hardcoded external resolvers bypass `dnsmasq`; the built-in `doh_canary` rule surfaces DoH/Private Relay usage so admins can decide whether to enforce it themselves. If you do configure the router to redirect LAN port 53 to itself, reject port 853, and forward through an encrypted upstream such as `https-dns-proxy`, those LAN lookups stay visible in `dnsmasq` while leaving the router encrypted. Devices using their own DoH can still bypass it unless the router also blocks known DoH providers.
- **Homelab loopback-first defaults & opt-in private webhooks:** The dashboard/API binds to `127.0.0.1:8080` by default (relying on Tailscale Serve for remote HTTPS access) and `scripts/run-podman.sh` refuses non-loopback binds unless `WATCHDOG_ADMIN_TOKEN` is set. Outbound webhooks validate resolved IPv4/IPv6 addresses at save, test, and dispatch time — always blocking loopback, link-local/cloud metadata, unspecified, multicast, and reserved targets, and blocking private LAN/tailnet ranges by default unless `WATCHDOG_ALLOW_PRIVATE_WEBHOOKS=1` is explicitly enabled for self-hosted receivers like LAN `ntfy`.

---

## Local Development

Requires **Python 3.12+** with [`uv`](https://docs.astral.sh/uv/) and **Node.js 22+**.

```bash
# 1. Backend (port 8080)
cd backend && uv sync --extra dev && uv run pytest
uv run uvicorn app.main:app --reload --port 8080

# 2. Frontend (port 5173, proxies /api -> 8080)
cd frontend && npm ci && npm test && npm run build && npm run check:budget
npm run dev
```

Open `http://localhost:5173` and click **+ Simulate Traffic** in the header to populate synthetic OpenWrt devices, `log-queries=extra` DNS transactions, passive router/Wi-Fi telemetry, WAN probes, and alerts.
