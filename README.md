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
This builds the multi-stage image via `Containerfile`, bind-mounts `./data` for `watchdog.db`, exposes the dashboard on `http://localhost:8080`, and listens for OpenWrt UDP syslog on port `5514`.

## Connect Your OpenWrt Router
1. Copy [`scripts/openwrt-shipper.sh`](./scripts/openwrt-shipper.sh) or run its commands on your OpenWrt router, pointing `WATCHDOG_HOST` to your ThinkPad's LAN IP.
2. `dnsmasq` query logs stream over UDP `5514` and `/tmp/dhcp.leases` snapshots POST to `http://<THINKPAD_IP>:8080/api/ingest/leases`.

## Optional: Omarchy "Explain" URI Handler
To let the dashboard's **Launch in Omarchy Agent** button open your default terminal/agent directly with the alert context:
```bash
./scripts/omarchy-explain-handler.sh --install
```
