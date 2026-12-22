# OpenWrt Network Watchdog Dashboard

Local-first OpenWrt DNS, DHCP, Wi-Fi, and router health watchdog dashboard running in hardened rootless **Podman** on Linux, built with **Python 3.12 (FastAPI + SQLite WAL)** and **React (Vite + TypeScript)**. Instead of running a local LLM, it combines fast deterministic anomaly rules with an on-demand **Explain** workflow backed by [`NETWORK_CONTEXT.md`](./NETWORK_CONTEXT.md) for read-only investigation with your Omarchy agent or any frontier model.

## How It Works

![OpenWrt Network Watchdog Architecture](./docs/architecture.svg)

### Trust & Port Boundaries

| Listener / Path | Scope | Protection | Purpose |
|---|---|---|---|
| `127.0.0.1:8080/tcp` | Localhost only | CSP & security headers, Origin/Fetch Metadata CSRF checks, optional `WATCHDOG_ADMIN_TOKEN` | React web UI, management/analytics/settings REST API, one-time Explain nonce handoff |
| `0.0.0.0:8081/tcp` | LAN | Constant-time Bearer token (`data/.ingest_token`) + optional IP/CIDR allowlist | Dedicated router ingest API (`/api/ingest/leases`, `/api/ingest/telemetry`, `/api/ingest/syslog`, `/api/health`) |
| `0.0.0.0:5514/udp` | LAN | Optional IP/CIDR allowlist (`WATCHDOG_ALLOWED_INGEST_IPS`) | OpenWrt `dnsmasq` (`log-queries=extra`) & `hostapd` Wi-Fi remote syslog stream |
| `./data/` (`0700`) | Host bind mount | `watchdog.db` & `.ingest_token` locked to `0600` | Persistent SQLite WAL storage (14-day retention) and safe `sqlite3 -readonly` agent access |

### Highlights
- **DNS, DHCP & Passive Router Telemetry:** Correlates `dnsmasq` `log-queries=extra` transactions (`query_id` → client IP/MAC) and `hostapd` Wi-Fi syslog events with `/tmp/dhcp.leases` snapshots and passive `/api/ingest/telemetry` payloads (router CPU load, uptime, RAM, SoC temperature, WAN status, `/proc/net/dev` interface counters, Wi-Fi associated stations, WireGuard peer counters with PSKs redacted on-router, and ARP/IPv6 neighbor tables). Enriches devices with an expanded offline IEEE OUI vendor table, randomized-MAC detection, local domain tags, and CDN/reverse-DNS-exempt Shannon entropy.
- **Global DNS Analytics & ThinkPad-Side WAN Probe:** Tracks top queried domains, top clients, query types, cache/block/rcode breakdowns, and domain tags alongside a lightweight host-side TCP connect WAN latency & reachability probe (`1.1.1.1:53`, `9.9.9.9:53` by default — uses standard TCP sockets with no raw ICMP, works under `--cap-drop=ALL`, and adds zero router load).
- **9 Deterministic Rules & Configurable Alerts:** `new_device`, `suspicious_domain`, `new_domain_burst`, `query_spike`, `nxdomain_burst`, `servfail_spike`, `doh_canary`, `dns_tunneling`, and `wifi_auth_failure_burst`, with UI-tunable thresholds (`app_settings`), automatic 30-minute roll-up, mute/allowlist rules, and multi-format async webhook delivery (`generic`, `ntfy`, `discord`, `slack`) with one-click test notifications.
- **Zero-Network-Impact Design:** Built to keep your OpenWrt router's forwarding path completely untouched:
  - **No `conntrack` / `nftables` / flow-offloading disruption:** Never scrapes connection tracking tables or modifies firewall/offloading rules.
  - **No active Wi-Fi scans:** Reads only associated stations passively via `ubus call hostapd.* get_clients` / `iwinfo` (never runs `iw scan` or disconnects clients).
  - **Zero router flash writes on push:** Periodic shipper runs serialize payloads in `0600` tmpfs files under `/tmp` and clean them up immediately.
  - **Fire-and-forget UDP syslog & fail-fast HTTP:** OpenWrt `logd` uses UDP (`log_proto=udp`) so `dnsmasq` and `hostapd` never block if the Watchdog host is asleep or offline, and HTTP pushes fail fast (`--timeout=5`, single attempt).
- **Hardened Explain Workflow:** Sanitizes and delimits untrusted network telemetry inside `<untrusted_network_data>` tags and uses one-time launch nonces (`openwrt-explain://`) for safe local agent handoff.

---

## Quickstart (Local Dev)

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

Open `http://localhost:5173` (Vite proxies `/api` to `http://localhost:8080`). Click **Simulate Traffic** in the header to populate sample OpenWrt devices, `log-queries=extra` DNS logs, router/Wi-Fi telemetry, and anomalies immediately.

---

## Run in Podman (Recommended)

```bash
WATCHDOG_ALLOWED_INGEST_IPS="192.168.1.1" ./scripts/run-podman.sh
```

[`scripts/run-podman.sh`](./scripts/run-podman.sh) builds the digest-pinned multi-stage [`Containerfile`](./Containerfile) (`npm ci` + frozen `uv sync`) and starts a hardened container:
- **Non-root, read-only runtime:** runs as `UID/GID 1000` (`--userns=keep-id:uid=1000,gid=1000`) with `--cap-drop=ALL`, `--security-opt=no-new-privileges`, `--read-only`, a `64m` `noexec,nosuid` `/tmp` tmpfs, `--pids-limit 128`, and `--memory 512m`.
- **Locked-down host storage:** creates `./data` (`0700`), sets `0600` on `watchdog.db*`, and auto-generates a 32-byte bearer token in `data/.ingest_token` (`0600`) on first run.
- **Separated ports:** binds the dashboard to `http://127.0.0.1:8080` only, starts the authenticated LAN ingest server on `:8081`, and listens for OpenWrt UDP syslog on `:5514`.

> **Firewall note:** If your host runs a firewall, allow only your OpenWrt router's LAN IP to reach TCP `8081` and UDP `5514`, and keep TCP `8080` loopback-only.

### Security & Runtime Environment Variables

| Variable | Default (Podman) | Description |
|---|---|---|
| `WATCHDOG_ALLOWED_INGEST_IPS` | *(empty — any LAN IP)* | Comma-separated IP/CIDR allowlist (e.g. `192.168.1.1`) enforced on both HTTP ingest (`:8081`) and UDP syslog (`:5514`). Strongly recommended. |
| `WATCHDOG_INGEST_TOKEN` | Auto-generated in `data/.ingest_token` | Shared bearer secret required by `:8081` (`Authorization: Bearer <token>`). |
| `WATCHDOG_HTTP_BIND` | `127.0.0.1` | Host interface for the dashboard/API (`:8080`). `run-podman.sh` refuses non-loopback binds unless `WATCHDOG_ADMIN_TOKEN` is also set. |
| `WATCHDOG_ADMIN_TOKEN` | *(empty)* | Required alongside non-loopback `WATCHDOG_HTTP_BIND`; enforces auth on all management API routes (browser UI prompts to sign in for an `HttpOnly` session cookie; CLI/API clients use `Authorization: Bearer <token>` or `X-Watchdog-Token`). |
| `WATCHDOG_CORS_ORIGINS` | *(empty)* | Comma-separated trusted browser origins (e.g. `https://<node>.<tailnet>.ts.net`) allowed by CSRF Origin checks when accessing the dashboard through a loopback reverse proxy like Tailscale Serve. |
| `WATCHDOG_DATA_DIR` | `./data` | Override the host directory bind-mounted to `/app/data` (`watchdog.db` and `.ingest_token`). |
| `WATCHDOG_USE_SYSTEMD` | `auto` | `auto`/`1` start the container via `systemd-run --user` so it is owned by your user session (not the invoking terminal or agent scope); `0` falls back to a plain `podman start`. |
| `WATCHDOG_SYSTEMD_UNIT` | `openwrt-watchdog-container` | Transient `systemd --user` unit name used when `WATCHDOG_USE_SYSTEMD` is enabled. |
| `WATCHDOG_ENABLE_SIMULATOR` | `0` (`1` in local dev) | Disables `POST /api/simulate` in Podman so live data cannot be polluted; set `1` to re-enable. |
| `WATCHDOG_RETENTION_DAYS` | `14` | Days to retain `dns_queries`, `router_snapshots`, `wifi_events`, `wan_probes`, and acknowledged alerts before periodic pruning (runs at startup and every 6 hours). |
| `WATCHDOG_WEBHOOK_URL` | *(empty)* | Optional `http://` or `https://` webhook for `worth_a_look` / `suspicious` alerts (redirects blocked; can also be set in the Settings UI). |
| `WATCHDOG_WEBHOOK_FORMAT` | `generic` | Webhook payload format: `generic` (JSON), `ntfy`, `discord`, or `slack` (can also be set in the Settings UI). |
| `WATCHDOG_ENABLE_WAN_PROBE` | `1` | Enables the ThinkPad-side TCP connect WAN latency and reachability probe (`0` to disable). |
| `WATCHDOG_WAN_PROBE_INTERVAL_SECONDS` | `60` | Interval in seconds between host-side WAN probe sweeps (minimum `10`). |
| `WATCHDOG_WAN_PROBE_TARGETS` | `1.1.1.1:53,9.9.9.9:53` | Comma-separated `host:port` TCP targets probed from the Watchdog host. |
| `WATCHDOG_SYSLOG_TZ` | *(empty)* | Optional IANA timezone (e.g. `America/Denver`) used to parse RFC 3164 syslog timestamps from OpenWrt; when unset, RFC 5424 ISO timestamps are parsed and RFC 3164 lines use collector UTC ingest time. |
| `WATCHDOG_HTTP_PORT` / `WATCHDOG_INGEST_PORT` / `WATCHDOG_SYSLOG_PORT` | `8080` / `8081` / `5514` | Override host port mappings in `scripts/run-podman.sh`. |

---

## Mobile / Remote Access via Tailscale Serve

To access the dashboard from your phone while connected to your private Tailscale tailnet — without exposing port `8080` on the LAN or the public internet (Tailscale Serve is tailnet-only, unlike Funnel):

1. Configure Tailscale Serve on HTTPS port `:443` (the default). If another service already uses that port, the script refuses to replace it unless you pass `--force`; alternatively pick another port with `WATCHDOG_TAILSCALE_PORT=8443`:
   ```bash
   ./scripts/setup-tailscale-serve.sh
   ```
   *(Check status with `./scripts/setup-tailscale-serve.sh --status`, or disable just this port with `./scripts/setup-tailscale-serve.sh --off`.)*
2. Start or restart the Podman container with `WATCHDOG_CORS_ORIGINS` set to the printed origin (`https://<node>.<tailnet>.ts.net`, plus `:<port>` for non-443 ports) so browser `POST`/`PATCH`/`DELETE` actions pass CSRF Origin checks behind Tailscale Serve's loopback proxy:
   ```bash
   WATCHDOG_ALLOWED_INGEST_IPS="192.168.1.1" \
   WATCHDOG_CORS_ORIGINS="https://<node>.<tailnet>.ts.net" \
   ./scripts/run-podman.sh
   ```
3. Make sure your tailnet access policy (admin console → **Access controls**) allows your phone to reach this machine on the chosen port. Policies often only allow ports like `tcp:22` and `tcp:443`; connections to other ports are silently dropped and `journalctl -u tailscaled` shows `Drop: TCP{<phone-ip>:… > <host-ip>:<port>} … no rules matched`. Check the allowed ports with `tailscale debug netmap | jq '.PacketFilterRules'`.
4. Open `https://<node>.<tailnet>.ts.net` on your phone with Tailscale active.

> **Notes:** `127.0.0.1:8080` remains loopback-only. If you share your tailnet with other users, consider also setting `WATCHDOG_ADMIN_TOKEN` (the UI shows a sign-in screen that sets an `HttpOnly` session cookie). In the **Explain** modal on mobile, **Copy Markdown Prompt** and **Download .md** work over HTTPS, while **Launch in Omarchy Agent** (`openwrt-explain://`) is desktop-only.

---

## Connect Your OpenWrt Router

[`scripts/openwrt-shipper.sh`](./scripts/openwrt-shipper.sh) uses only standard OpenWrt utilities (`uci`, `awk`, `wget`, plus passive reads from `/proc`, `/sys`, `ubus`, `iwinfo`, `ip`, and `wg` when installed) — no extra router packages required and zero flash writes during periodic pushes.

1. Copy the shipper script to your OpenWrt router:
   ```bash
   scp scripts/openwrt-shipper.sh root@192.168.1.1:/root/openwrt-shipper.sh
   ```
2. On the router, create `/root/.watchdog-env` (`chmod 600`) using the token generated in `data/.ingest_token` on your host (keeping credentials out of crontab and process lists):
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
3. Run one-time setup on the router:
   ```sh
   sh /root/openwrt-shipper.sh --setup
   ```
   This enables `dnsmasq` `log-queries=extra`, points remote UDP syslog (`log_proto=udp`) to `<WATCHDOG_HOST>:5514`, scales the in-memory `logd` ring buffer (`log_size` to `2048` KB on ≥256 MB RAM routers or `512` KB on ≥128 MB RAM routers; override with `WATCHDOG_LOG_SIZE_KB`) so DNS query logging does not evict kernel/firewall logs every minute, restarts `log` before `dnsmasq` (preserving OpenWrt `ujail` `/dev/log` bind mounts), and pushes initial `/tmp/dhcp.leases` (`/api/ingest/leases`) and passive router telemetry (`/api/ingest/telemetry`) snapshots via `wget --post-file` with `Authorization: Bearer <token>`.
4. Add a cron entry (`crontab -e` on the router) to sync both DHCP leases and passive telemetry every 2 minutes (recommended) or every 5 minutes:
   ```cron
   */2 * * * * /root/openwrt-shipper.sh --push-all >/dev/null 2>&1
   ```
   *(Or every 5 minutes: `*/5 * * * * /root/openwrt-shipper.sh --push-all >/dev/null 2>&1`. You can also invoke `--push-leases` or `--push-telemetry` individually.)*

### Host Offline / Sleep Behavior (Fire-and-Forget UDP)
- **Router-safe when ThinkPad is offline:** `log_proto=udp` never blocks `dnsmasq`, zero flash writes occur, and `openwrt-shipper.sh` guards cron pushes with a `/tmp/watchdog-shipper.lock` lockfile and short-circuits `--push-all` after the first 5-second timeout so cron jobs never pile up.
- **Automatic recovery:** OpenWrt `logread` resumes UDP forwarding automatically once the ThinkPad wakes or rejoins the LAN (no `/etc/init.d/log restart` required). DNS logs and telemetry generated while offline are not buffered or replayed.
- **Gap-aware rules & UI:** Rolling `query_spike` baselines divide only by collector-active 5-minute buckets (excluding the active spike window), the timeline highlights offline/no-data buckets, Router Health flags stale telemetry (>10 min) without smearing overnight gaps into interface bps, and host-side WAN probes wait briefly to settle after suspend/resume.

---

## On-Demand AI Investigation & Omarchy Handler

Every alert, device profile, DNS log entry, and filtered log slice includes an **Explain** modal that builds a structured Markdown investigation prompt pointing to [`NETWORK_CONTEXT.md`](./NETWORK_CONTEXT.md) and `sqlite3 -readonly data/watchdog.db`. You can copy/download the prompt for any frontier model, or launch your local agent directly:

```bash
./scripts/omarchy-explain-handler.sh --install
```

### How the Hardened Handoff Works
1. Clicking **Launch in Omarchy Agent** in the dashboard generates a short-lived **one-time launch nonce** (5-minute TTL) embedded in `openwrt-explain://investigate?type=...&id=...&nonce=...`.
2. [`scripts/omarchy-explain-handler.sh`](./scripts/omarchy-explain-handler.sh) validates the URI parameters and confirms `WATCHDOG_API_BASE_URL` is loopback-only (`127.0.0.1` / `localhost`), then consumes the nonce once via `POST /api/explain/consume`.
3. The handler rewrites container paths (`/app/...`) to your host checkout, passes the sanitized prompt (with untrusted LAN data isolated inside `<untrusted_network_data>` tags) to your agent (`WATCHDOG_AGENT_CMD`, default `agy -i`) in a terminal (`xdg-terminal-exec`, `ghostty`, or `alacritty`), and directs the agent to inspect `data/watchdog.db` strictly with `sqlite3 -readonly`.

Optional environment variables for the handler: `WATCHDOG_AGENT_CMD` (default `agy`), `WATCHDOG_API_BASE_URL` (default `http://127.0.0.1:8080`), and `WATCHDOG_ADMIN_TOKEN` (if admin auth is enabled).
