# OpenWrt Network Watchdog

Local-first OpenWrt DNS, DHCP, Wi-Fi, and router health watchdog running in hardened rootless **Podman** on Linux — built with **Python 3.12 (FastAPI + SQLite WAL)** and **React (Vite + TypeScript + PWA)**.

Instead of running a heavyweight local LLM, Watchdog pairs **9 fast deterministic anomaly rules** with an on-demand **Explain** handoff backed by [`NETWORK_CONTEXT.md`](./NETWORK_CONTEXT.md) for safe, read-only investigation in your Omarchy agent or any frontier model.

[Screenshots](#screenshots) · [How It Works](#how-it-works) · [Run in Podman](#run-in-podman-recommended) · [Connect OpenWrt](#connect-your-openwrt-router) · [Mobile & Tailscale](#mobile--pwa-access-via-tailscale-serve) · [AI Explain](#on-demand-ai-investigation--omarchy-handler) · [Local Dev](#local-development)

![OpenWrt Network Watchdog — Alerts & 24h DNS Activity Timeline](./docs/screenshots/alerts-overview.png)

---

## Highlights

- **Zero-Impact OpenWrt Collection:** Keeps your router's forwarding path completely untouched — no `conntrack` scraping, no `nftables` or flow-offloading changes, no active `iw scan` Wi-Fi disruptions, and zero flash writes during periodic pushes (all payloads serialize in `0600` `/tmp` tmpfs and are cleaned up immediately).
- **Full DNS, DHCP, Wi-Fi & Router Visibility:** Correlates `dnsmasq` `log-queries=extra` transactions (`query_id` → client IP/MAC) and `hostapd` Wi-Fi syslog events with `/tmp/dhcp.leases` and passive `/api/ingest/telemetry` snapshots (CPU load, uptime, RAM, SoC temperature, WAN status, `/proc/net/dev` counters, associated Wi-Fi stations, WireGuard peers with PSKs redacted on-router, and ARP/IPv6 neighbor tables).
- **Offline Enrichment & Host-Side WAN Probes:** Enriches devices with an offline IEEE OUI vendor table, randomized-MAC detection, local domain tags, and CDN/reverse-DNS-exempt Shannon entropy, paired with a lightweight host-side TCP WAN latency probe (`1.1.1.1:53`, `9.9.9.9:53` — standard TCP sockets, works under `--cap-drop=ALL`, zero router load).
- **9 Deterministic Rules & Configurable Alerts:** `new_device`, `suspicious_domain`, `new_domain_burst`, `query_spike`, `nxdomain_burst`, `servfail_spike`, `doh_canary`, `dns_tunneling`, and `wifi_auth_failure_burst` — with UI-tunable thresholds (`app_settings`), gap-aware rolling baselines, 30-minute roll-up, mute/allowlist rules, and async webhook delivery (`generic`, `ntfy`, `discord`, `slack`).
- **Hardened Explain Workflow:** Isolates untrusted LAN telemetry inside `<untrusted_network_data>` tags and uses 5-minute one-time launch nonces (`openwrt-explain://`) for safe `sqlite3 -readonly` agent investigation.
- **Installable Mobile PWA & Native Web Push via Tailscale:** Optionally serve the dashboard over HTTPS on your private tailnet (`Tailscale Serve`) with `HttpOnly` cookie sign-in, home-screen PWA support, and opt-in native Web Push (VAPID) notifications for `suspicious` alerts even when the PWA is closed.

---

## Screenshots

> All screenshots below were captured against synthetic, anonymized demo data (RFC 1918 LAN addresses, RFC 5737 documentation WAN/peer IPs, and generated traffic).

### Router Health, WAN Probes, Wi-Fi & WireGuard
Passive OpenWrt CPU/RAM/temperature telemetry, per-interface RX/TX throughput, host-side TCP WAN latency bars, associated Wi-Fi clients, and `hostapd` authentication events.

![Router Health, WAN Probes, Wi-Fi Clients and hostapd Events](./docs/screenshots/router-wifi.png)

### Analytics, Device Inventory, DNS Stream & AI Explain

| Global DNS Analytics | LAN Device Roster |
| :---: | :---: |
| ![Global DNS Analytics](./docs/screenshots/dns-analytics.png)<br>Top queried domains, top talkers, blocked trackers, and NXDOMAIN hotspots. | ![LAN Device Roster](./docs/screenshots/devices-roster.png)<br>Online status, Wi-Fi SSID & RSSI, IPv6 tags, OUI vendor, randomized-MAC badges, and trust controls. |

| Grouped DNS Stream | On-Demand AI Explain Handoff |
| :---: | :---: |
| ![Grouped DNS Stream](./docs/screenshots/dns-stream.png)<br>Correlated `log-queries=extra` transactions with local domain tags, outcomes, filtering, and CSV/JSON export. | ![On-Demand AI Explain Modal](./docs/screenshots/explain-modal.png)<br>One-time launch nonce (`openwrt-explain://`), copy/download Markdown prompt, and `<untrusted_network_data>` isolation. |

---

## How It Works

![OpenWrt Network Watchdog Architecture](./docs/architecture.svg)

### Trust & Port Boundaries

| Listener / Path | Scope | Protection | Purpose |
|---|---|---|---|
| `127.0.0.1:8080/tcp` | Localhost only | CSP & security headers, Origin/Fetch Metadata CSRF checks, optional `WATCHDOG_ADMIN_TOKEN` (`HttpOnly` session cookie) | React PWA web UI, management/analytics/settings REST API, one-time Explain nonce handoff |
| Tailscale `:443/tcp` *(optional)* | Private tailnet | Tailnet ACLs + `WATCHDOG_CORS_ORIGINS` + optional `WATCHDOG_ADMIN_TOKEN` | HTTPS reverse proxy to `127.0.0.1:8080` for phone / mobile PWA access |
| `0.0.0.0:8081/tcp` | LAN | Constant-time Bearer token (`data/.ingest_token`) + optional IP/CIDR allowlist | Dedicated router ingest API (`/api/ingest/leases`, `/api/ingest/telemetry`, `/api/ingest/syslog`, `/api/health`) |
| `0.0.0.0:5514/udp` | LAN | Optional IP/CIDR allowlist (`WATCHDOG_ALLOWED_INGEST_IPS`) | Fire-and-forget OpenWrt `dnsmasq` (`log-queries=extra`) & `hostapd` remote syslog stream |
| `./data/` (`0700`) | Host bind mount | `watchdog.db` & `.ingest_token` locked to `0600` | Persistent SQLite WAL storage (12 tables, 14-day retention) and safe `sqlite3 -readonly` agent access |

---

## Run in Podman (Recommended)

```bash
WATCHDOG_ALLOWED_INGEST_IPS="192.168.1.1" ./scripts/run-podman.sh
```

[`scripts/run-podman.sh`](./scripts/run-podman.sh) builds the digest-pinned multi-stage [`Containerfile`](./Containerfile) (`npm ci` + frozen `uv sync`) and launches a hardened container owned by your `systemd --user` session:

- **Non-root, read-only runtime:** Runs as `UID/GID 1000` (`--userns=keep-id:uid=1000,gid=1000`) with `--cap-drop=ALL`, `--security-opt=no-new-privileges`, `--read-only`, a `64m` `noexec,nosuid` `/tmp` tmpfs, `--pids-limit 128`, and `--memory 512m`.
- **Session-persistent startup:** Starts via `systemd-run --user --unit=openwrt-watchdog-container` (`WATCHDOG_USE_SYSTEMD=auto`) so the container stays running after the launching terminal exits.
- **Locked-down host storage:** Creates `./data` (`0700`), sets `0600` on `watchdog.db*`, and auto-generates a 32-byte bearer secret in `data/.ingest_token` (`0600`) on first run.
- **Separated ports:** Serves the dashboard on `http://127.0.0.1:8080` only, LAN ingest API on `:8081`, and OpenWrt UDP syslog on `:5514`.

> **Firewall note:** Allow only your OpenWrt router's LAN IP to reach TCP `8081` and UDP `5514`, and keep TCP `8080` loopback-only.

### Security & Runtime Environment Variables

| Variable | Default (Podman) | Description |
|---|---|---|
| `WATCHDOG_ALLOWED_INGEST_IPS` | *(empty — any LAN IP)* | Comma-separated IP/CIDR allowlist (e.g. `192.168.1.1`) enforced on both HTTP ingest (`:8081`) and UDP syslog (`:5514`). Strongly recommended. |
| `WATCHDOG_INGEST_TOKEN` | Auto-generated in `data/.ingest_token` | Shared bearer secret required by `:8081` (`Authorization: Bearer <token>`). |
| `WATCHDOG_HTTP_BIND` | `127.0.0.1` | Host interface for the dashboard/API (`:8080`). `run-podman.sh` refuses non-loopback binds unless `WATCHDOG_ADMIN_TOKEN` is also set. |
| `WATCHDOG_ADMIN_TOKEN` | *(empty)* | Required alongside non-loopback `WATCHDOG_HTTP_BIND`; enforces auth on management API routes (browser UI signs in for an `HttpOnly` cookie; CLI/API clients use `Authorization: Bearer <token>` or `X-Watchdog-Token`). |
| `WATCHDOG_CORS_ORIGINS` | *(empty)* | Comma-separated trusted browser origins (e.g. `https://<node>.<tailnet>.ts.net`) allowed by CSRF Origin checks behind a loopback reverse proxy such as Tailscale Serve. |
| `WATCHDOG_DATA_DIR` | `./data` | Override the host directory bind-mounted to `/app/data` (`watchdog.db` and `.ingest_token`). |
| `WATCHDOG_USE_SYSTEMD` | `auto` | `auto`/`1` start the container via `systemd-run --user`; `0` falls back to plain `podman start`. |
| `WATCHDOG_SYSTEMD_UNIT` | `openwrt-watchdog-container` | Transient `systemd --user` unit name used when `WATCHDOG_USE_SYSTEMD` is enabled. |
| `WATCHDOG_ENABLE_SIMULATOR` | `0` (`1` in local dev) | Disables `POST /api/simulate` in Podman so live data cannot be polluted; set `1` to re-enable. |
| `WATCHDOG_RETENTION_DAYS` | `14` | Days to retain `dns_queries`, `router_snapshots`, `wifi_events`, `wan_probes`, and acknowledged alerts before periodic pruning (startup + every 6 hours). |
| `WATCHDOG_WEBHOOK_URL` | *(empty)* | Optional `http://` or `https://` webhook for `worth_a_look` / `suspicious` alerts (redirects blocked; also configurable in the Settings UI). |
| `WATCHDOG_WEBHOOK_FORMAT` | `generic` | Webhook payload format: `generic` (JSON), `ntfy`, `discord`, or `slack` (also configurable in the Settings UI). |
| `WATCHDOG_ENABLE_WAN_PROBE` | `1` | Enables the host-side TCP connect WAN latency and reachability probe (`0` to disable). |
| `WATCHDOG_WAN_PROBE_INTERVAL_SECONDS` | `60` | Interval in seconds between host-side WAN probe sweeps (minimum `10`). |
| `WATCHDOG_WAN_PROBE_TARGETS` | `1.1.1.1:53,9.9.9.9:53` | Comma-separated `host:port` TCP targets probed from the Watchdog host. |
| `WATCHDOG_ENABLE_RELEASE_CHECK` | `0` | Opt-in host-side OpenWrt release / EOL support check against `downloads.openwrt.org` (cached 24h in memory; makes zero external requests when disabled). |
| `WATCHDOG_ENABLE_MCP` | `0` | Opt-in read-only MCP JSON-RPC / Streamable HTTP endpoint at `/mcp` (`1` to enable; fails closed with `404` unless a dedicated `WATCHDOG_MCP_TOKEN` is also set). |
| `WATCHDOG_MCP_TOKEN` | *(empty)* | Dedicated bearer secret required for `/mcp` (`Authorization: Bearer <token>`). Must differ from `WATCHDOG_ADMIN_TOKEN` and `WATCHDOG_INGEST_TOKEN`; browser session cookies are strictly rejected. |
| `WATCHDOG_MCP_RATE_LIMIT_PER_MINUTE` | `60` | Per-IP sliding-window request limit for `/mcp` (returns HTTP `429` with `Retry-After` when exceeded). |
| `WATCHDOG_SYSLOG_TZ` | *(empty)* | Optional IANA timezone (e.g. `America/Denver`) for parsing RFC 3164 syslog timestamps; when unset, RFC 5424 ISO timestamps are parsed and RFC 3164 lines use collector UTC ingest time. |
| `WATCHDOG_HTTP_PORT` / `WATCHDOG_INGEST_PORT` / `WATCHDOG_SYSLOG_PORT` | `8080` / `8081` / `5514` | Override host port mappings in `scripts/run-podman.sh`. |

---

## Connect Your OpenWrt Router

[`scripts/openwrt-shipper.sh`](./scripts/openwrt-shipper.sh) uses only standard OpenWrt utilities (`uci`, `awk`, `wget`, plus passive reads from `/proc`, `/sys`, `ubus`, `iwinfo`, `ip`, and `wg` when present) — no extra router packages required and zero flash writes during periodic pushes.

1. **Copy the shipper script to your OpenWrt router:**
   ```bash
   scp scripts/openwrt-shipper.sh root@192.168.1.1:/root/openwrt-shipper.sh
   ```
2. **Create `/root/.watchdog-env` (`0600`) on the router** using the token generated in `data/.ingest_token` on your host (keeping secrets out of crontab and process lists):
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
   *(Set `WATCHDOG_INGEST_SCHEME=https` if you terminate TLS in front of the ingest endpoint.)*
3. **Run one-time setup on the router:**
   ```sh
   sh /root/openwrt-shipper.sh --setup
   ```
   This enables `dnsmasq` `log-queries=extra`, configures remote UDP syslog (`log_proto=udp`) to `<WATCHDOG_HOST>:5514`, scales the in-memory `logd` ring buffer (`log_size` to `2048` KB on ≥256 MB RAM routers or `512` KB on ≥128 MB RAM; override with `WATCHDOG_LOG_SIZE_KB`), restarts `log` before `dnsmasq` (preserving OpenWrt `ujail` `/dev/log` bind mounts), and pushes initial DHCP leases and passive telemetry snapshots.
4. **Add a cron job (`crontab -e` on the router)** to sync DHCP leases and passive telemetry every 2 minutes (recommended) or 5 minutes:
   ```cron
   */2 * * * * /root/openwrt-shipper.sh --push-all >/dev/null 2>&1
   ```
   *(You can also invoke `--push-leases` or `--push-telemetry` individually.)*

### Host Offline / Sleep Resilience
- **Router-safe when the Watchdog host sleeps:** `log_proto=udp` is fire-and-forget (never blocks `dnsmasq`), zero flash writes occur, and `openwrt-shipper.sh` uses a `/tmp/watchdog-shipper.lock` lockfile and short-circuits `--push-all` after the first 5-second timeout so cron jobs never pile up.
- **Automatic recovery:** OpenWrt `logread` resumes UDP forwarding automatically once your host wakes or rejoins the LAN (no `/etc/init.d/log restart` needed). Traffic during host downtime is not buffered or replayed.
- **Gap-aware rules & UI:** Rolling `query_spike` baselines divide only by collector-active 5-minute buckets, the timeline marks offline/no-data buckets, Router Health flags stale telemetry (`>10 min`) without smearing sleep gaps into interface throughput, and host-side WAN probes pause briefly after suspend/resume.

---

## Mobile / PWA Access via Tailscale Serve

Access the dashboard from your phone over your private Tailscale tailnet — without exposing port `8080` on the LAN or public internet (Tailscale Serve is tailnet-only, unlike Funnel):

1. **Configure Tailscale Serve on HTTPS `:443`** (the default; pass `WATCHDOG_TAILSCALE_PORT=8443` for an alternate port, or `--force` to replace an existing binding):
   ```bash
   ./scripts/setup-tailscale-serve.sh
   ```
   *(Check status with `--status`, or disable just this port with `--off`.)*
2. **Start or restart Podman with `WATCHDOG_CORS_ORIGINS`** set to the printed origin (`https://<node>.<tailnet>.ts.net`, plus `:<port>` for non-443 ports) so browser `POST`/`PATCH`/`DELETE` actions pass CSRF Origin checks:
   ```bash
   WATCHDOG_ALLOWED_INGEST_IPS="192.168.1.1" \
   WATCHDOG_CORS_ORIGINS="https://<node>.<tailnet>.ts.net" \
   ./scripts/run-podman.sh
   ```
3. **Verify tailnet ACLs:** Ensure your Tailscale access policy allows your phone to reach this host on the chosen port (`tcp:443` by default). You can inspect active rules with `tailscale debug netmap | jq '.PacketFilterRules'`.
4. **Open & install as a PWA:** Visit `https://<node>.<tailnet>.ts.net` on your phone and use **Add to Home Screen** to install Watchdog as a standalone mobile app.
5. **Optional — Enable Native Web Push alerts:** Open **⚙ Settings → Mobile Web Push (Native PWA Alerts)** on your phone and click **Enable Push on This Device**. Watchdog auto-generates a persistent VAPID keypair (`data/.vapid_keys.json`, mode `0600`) and delivers encrypted `aes128gcm` notifications directly to your installed PWA (defaulting to `suspicious` alerts with per-alert `tag` deduplication and automatic HTTP `404`/`410` subscription cleanup; optionally customize the VAPID `sub` URI with `WATCHDOG_VAPID_SUBJECT`). On iOS/iPadOS, add Watchdog to the Home Screen first so Safari exposes `PushManager`.

> **Notes:** `127.0.0.1:8080` remains loopback-only. If you share your tailnet with other users, also set `WATCHDOG_ADMIN_TOKEN` (the UI presents a sign-in screen that issues an `HttpOnly` session cookie). In the **Explain** modal on mobile, **Copy Markdown Prompt** and **Download .md** work over HTTPS, while **Launch in Omarchy Agent** (`openwrt-explain://`) is desktop-only.

---

## On-Demand AI Investigation & Omarchy Handler

Every alert, device profile, DNS log entry, and filtered log slice includes an **Explain** modal that builds a structured Markdown investigation prompt pointing to [`NETWORK_CONTEXT.md`](./NETWORK_CONTEXT.md) and `sqlite3 -readonly data/watchdog.db`. Copy or download the prompt for any frontier model, or install the local URI handler:

```bash
./scripts/omarchy-explain-handler.sh --install
```

### Hardened Handoff Flow
1. Clicking **Launch in Omarchy Agent** mints a short-lived **one-time launch nonce** (5-minute TTL) embedded in `openwrt-explain://investigate?type=...&id=...&nonce=...`.
2. [`scripts/omarchy-explain-handler.sh`](./scripts/omarchy-explain-handler.sh) validates the URI parameters and confirms `WATCHDOG_API_BASE_URL` is loopback-only (`127.0.0.1` / `localhost`), then consumes the nonce once via `POST /api/explain/consume`.
3. The handler rewrites container paths (`/app/...`) to your host checkout, passes the sanitized prompt (with untrusted LAN telemetry isolated inside `<untrusted_network_data>` tags) to your agent (`WATCHDOG_AGENT_CMD`, default `agy -i`) in a terminal (`xdg-terminal-exec`, `ghostty`, or `alacritty`), and directs the agent to query `data/watchdog.db` strictly with `sqlite3 -readonly`.

Optional handler environment variables: `WATCHDOG_AGENT_CMD` (default `agy`, falling back to `omarchy-agent` if `agy` is absent; `omarchy-agent` automatically receives `--inline --prompt`), `WATCHDOG_API_BASE_URL` (default `http://127.0.0.1:8080`), and `WATCHDOG_ADMIN_TOKEN` (when admin auth is enabled).

### Opt-In Read-Only MCP Endpoint (`/mcp`)
For AI assistants that do not have direct local `sqlite3` access (for example, remote clients over your private Tailscale tailnet), Watchdog includes a **disabled-by-default**, strictly read-only Model Context Protocol (MCP) JSON-RPC 2.0 / Streamable HTTP endpoint at `POST /mcp`:

- **Fail-closed & dedicated bearer auth:** Returns `404` unless both `WATCHDOG_ENABLE_MCP=1` and a dedicated `WATCHDOG_MCP_TOKEN` (distinct from `WATCHDOG_ADMIN_TOKEN` and `WATCHDOG_INGEST_TOKEN`) are configured. Only `Authorization: Bearer <WATCHDOG_MCP_TOKEN>` is accepted (constant-time comparison); browser session cookies are strictly rejected.
- **Rate limiting & audit logging:** Enforces a per-IP sliding-window limit (`WATCHDOG_MCP_RATE_LIMIT_PER_MINUTE`, default `60` req/min → `429`) and emits structured JSON audit logs (`app.mcp.audit`) for every RPC/tool call without logging bearer tokens.
- **Read-only tools & prompt-injection isolation:** Exposes 8 read-only tools — `overview`, `list_alerts`, `list_devices`, `get_device_detail`, `dns_analytics`, `query_dns_logs`, `router_status`, and `wan_probes` — with untrusted LAN strings sanitized and wrapped inside `<untrusted_network_data>` boundaries consistent with `backend/app/explain.py`. Zero mutation tools exist.

Enable in Podman:
```bash
WATCHDOG_ALLOWED_INGEST_IPS="192.168.1.1" \
WATCHDOG_ENABLE_MCP=1 \
WATCHDOG_MCP_TOKEN="<dedicated-32-byte-secret>" \
./scripts/run-podman.sh
```

Example MCP client configuration (local or over Tailscale Serve):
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

## Local Development

Requires **Python 3.12+** with [`uv`](https://docs.astral.sh/uv/) and **Node.js 22+**.

### 1. Backend
```bash
cd backend
uv sync --extra dev
uv run pytest
uv run uvicorn app.main:app --reload --port 8080
```

### 2. Frontend
```bash
cd frontend
npm install
npm run dev
```

Open `http://localhost:5173` (Vite proxies `/api` to `http://localhost:8080`). Click **+ Simulate Traffic** in the header to immediately populate sample OpenWrt devices, `log-queries=extra` DNS logs, passive router/Wi-Fi telemetry, WAN probes, and anomalies.
