# OpenWrt Network Watchdog Dashboard

Local-first OpenWrt DNS & DHCP watchdog dashboard running in hardened rootless **Podman** on Linux, built with **Python 3.12 (FastAPI + SQLite WAL)** and **React (Vite + TypeScript)**. Instead of running a local LLM, it combines fast deterministic anomaly rules with an on-demand **Explain** workflow backed by [`NETWORK_CONTEXT.md`](./NETWORK_CONTEXT.md) for read-only investigation with your Omarchy agent or any frontier model.

## How It Works

![OpenWrt Network Watchdog Architecture](./docs/architecture.svg)

### Trust & Port Boundaries

| Listener / Path | Scope | Protection | Purpose |
|---|---|---|---|
| `127.0.0.1:8080/tcp` | Localhost only | CSP & security headers, Origin/Fetch Metadata CSRF checks, optional `WATCHDOG_ADMIN_TOKEN` | React web UI, management REST API, one-time Explain nonce handoff |
| `0.0.0.0:8081/tcp` | LAN | Constant-time Bearer token (`data/.ingest_token`) + optional IP/CIDR allowlist | Dedicated router ingest API (`/api/ingest/leases`, `/api/ingest/syslog`, `/api/health`) |
| `0.0.0.0:5514/udp` | LAN | Optional IP/CIDR allowlist (`WATCHDOG_ALLOWED_INGEST_IPS`) | OpenWrt `dnsmasq` remote syslog stream (`log-queries=extra`) |
| `./data/` (`0700`) | Host bind mount | `watchdog.db` & `.ingest_token` locked to `0600` | Persistent SQLite WAL storage (14-day retention) and safe `sqlite3 -readonly` agent access |

### Highlights
- **DNS & DHCP Telemetry:** Correlates `dnsmasq` `log-queries=extra` transactions (`query_id` → client IP/MAC) with `/tmp/dhcp.leases` snapshots, offline OUI vendor lookups, randomized-MAC detection, local domain tags, and Shannon entropy.
- **7 Deterministic Rules:** `new_device`, `suspicious_domain`, `new_domain_burst`, `query_spike`, `nxdomain_burst`, `servfail_spike`, and `doh_canary`, with automatic 30-minute roll-up, mute/allowlist rules, and optional async webhook delivery.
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

Open `http://localhost:5173` (Vite proxies `/api` to `http://localhost:8080`). Click **Simulate Traffic** in the header to populate sample OpenWrt devices, `log-queries=extra` DNS logs, and anomalies immediately.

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
| `WATCHDOG_ADMIN_TOKEN` | *(empty)* | Required alongside non-loopback `WATCHDOG_HTTP_BIND`; enforces bearer auth on all management API routes. |
| `WATCHDOG_ENABLE_SIMULATOR` | `0` (`1` in local dev) | Disables `POST /api/simulate` in Podman so live data cannot be polluted; set `1` to re-enable. |
| `WATCHDOG_RETENTION_DAYS` | `14` | Days to retain `dns_queries` before periodic pruning (runs at startup and every 6 hours). |
| `WATCHDOG_WEBHOOK_URL` | *(empty)* | Optional `http://` or `https://` webhook for `worth_a_look` / `suspicious` alerts (redirects blocked). |
| `WATCHDOG_HTTP_PORT` / `WATCHDOG_INGEST_PORT` / `WATCHDOG_SYSLOG_PORT` | `8080` / `8081` / `5514` | Override host port mappings in `scripts/run-podman.sh`. |

---

## Connect Your OpenWrt Router

[`scripts/openwrt-shipper.sh`](./scripts/openwrt-shipper.sh) uses only standard OpenWrt utilities (`uci`, `awk`, `wget`) — no extra router packages required.

1. Copy the shipper script to your OpenWrt router:
   ```bash
   scp scripts/openwrt-shipper.sh root@192.168.1.1:/root/openwrt-shipper.sh
   ```
2. On the router, create `/root/.watchdog-env` (`chmod 600`) using the token generated in `data/.ingest_token` on your host (keeping credentials out of crontab and process lists):
   ```sh
   umask 077
   cat <<'EOF' > /root/.watchdog-env
   WATCHDOG_HOST=192.168.1.20
   WATCHDOG_INGEST_PORT=8081
   WATCHDOG_SYSLOG_PORT=5514
   WATCHDOG_INGEST_TOKEN=<token from data/.ingest_token>
   EOF
   chmod 600 /root/.watchdog-env
   ```
3. Run one-time setup on the router:
   ```sh
   sh /root/openwrt-shipper.sh --setup
   ```
   This enables `dnsmasq` `log-queries=extra`, points remote UDP syslog to `<WATCHDOG_HOST>:5514`, restarts `log` before `dnsmasq` (preserving OpenWrt `ujail` `/dev/log` bind mounts), and sends an initial `/tmp/dhcp.leases` snapshot via `wget --post-file` with `Authorization: Bearer <token>` to `http://<WATCHDOG_HOST>:8081/api/ingest/leases`.
4. Add a cron entry (`crontab -e` on the router) to sync DHCP leases every 5 minutes:
   ```cron
   */5 * * * * /root/openwrt-shipper.sh --push-leases >/dev/null 2>&1
   ```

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
