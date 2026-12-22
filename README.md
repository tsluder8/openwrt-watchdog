# OpenWrt Network Watchdog Dashboard

Local-first OpenWrt DNS/DHCP watchdog dashboard running in **Podman** on Linux, built with **Python (FastAPI + SQLite)** and **React (Vite + TypeScript)**. Instead of running a local LLM, alerts and logs include an **Explain** workflow backed by [`NETWORK_CONTEXT.md`](./NETWORK_CONTEXT.md) for on-demand investigation with your Omarchy agent or any frontier model.

## How It Works

![OpenWrt Network Watchdog Architecture](./docs/architecture.svg)

## Quickstart (Local Dev)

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
Open http://localhost:5173 (proxies `/api` to `http://localhost:8080`). Click **Simulate Traffic** in the header to populate sample OpenWrt devices, DNS queries, and anomalies immediately.

## Run in Podman
```bash
./scripts/run-podman.sh
```
This builds the multi-stage image via `Containerfile`, bind-mounts `./data` (`0700`) for `watchdog.db` (`0600`), exposes the dashboard **on localhost only** (`http://127.0.0.1:8080`), starts a dedicated **bearer-token-authenticated** ingest API on `:8081` (auto-generating a 32-byte token in `data/.ingest_token`), and listens for OpenWrt UDP syslog on port `5514`.

Optional security environment variables for `./scripts/run-podman.sh`:
- `WATCHDOG_ALLOWED_INGEST_IPS="192.168.1.1"` — restrict HTTP ingest (`:8081`) and UDP syslog (`:5514`) to your OpenWrt router's IP/CIDR.
- `WATCHDOG_ENABLE_SIMULATOR="0"` — disabled by default in Podman to prevent polluting live data (set `1` to re-enable).
- `WATCHDOG_HTTP_BIND` + `WATCHDOG_ADMIN_TOKEN` — required together if you intentionally expose the UI beyond `127.0.0.1`.

## Connect Your OpenWrt Router
1. Copy [`scripts/openwrt-shipper.sh`](./scripts/openwrt-shipper.sh) to `/root/openwrt-shipper.sh` on your OpenWrt router, and copy the token from `data/.ingest_token` into `/root/.watchdog-env` (`chmod 600`):
   ```sh
   WATCHDOG_HOST=192.168.1.20
   WATCHDOG_INGEST_PORT=8081
   WATCHDOG_INGEST_TOKEN=<token from data/.ingest_token>
   ```
2. Run `sh /root/openwrt-shipper.sh --setup`. `dnsmasq` query logs stream over UDP `5514` and `/tmp/dhcp.leases` snapshots POST with `Authorization: Bearer <token>` to `http://<THINKPAD_IP>:8081/api/ingest/leases`.

## Optional: Omarchy "Explain" URI Handler
To let the dashboard's **Launch in Omarchy Agent** button open your default terminal/agent directly with the alert context:
```bash
./scripts/omarchy-explain-handler.sh --install
```
