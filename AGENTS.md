# AGENTS.md

Project-specific guide for coding agents working in `openwrt-watchdog` (public repository).

## Stack
- **Backend:** Python 3.12+ managed with `uv` (`backend/pyproject.toml`), FastAPI, SQLite (WAL mode).
- **Frontend:** React + TypeScript + Vite (`frontend/`).
- **Container:** Podman (`Containerfile`, `scripts/run-podman.sh`).
- **Network Log Context:** See `NETWORK_CONTEXT.md` when investigating live SQLite data in `data/watchdog.db`.

## Common Commands
- **Backend tests:** `cd backend && uv run pytest`
- **Backend dev server:** `cd backend && uv run uvicorn app.main:app --reload --port 8080`
- **Frontend build:** `cd frontend && npm run build`
- **Frontend dev server:** `cd frontend && npm run dev`
- **Podman build & run:** `./scripts/run-podman.sh`

## Public Repository & Privacy Guardrails (Required)
- This repository is **public**. Never commit real Tailscale hostnames (`*.tail*.ts.net`), personal usernames or `/home/<user>` paths, personal email addresses, real home WAN IPs, real device MACs, webhook URLs, tokens, or anything under `data/`.
- Use only RFC 1918 (`192.168.1.x`), RFC 5737 (`192.0.2.x`, `198.51.100.x`, `203.0.113.x`), and synthetic placeholder hostnames (`watchdog-host.tail12345.ts.net` / `<node>.<tailnet>.ts.net`) in tests, docs, and screenshots.
- Keep `git config core.hooksPath .githooks` enabled so `.githooks/pre-commit` runs `./scripts/check-privacy.sh --staged` on every commit, and keep `git config user.email` set to a GitHub `@users.noreply.github.com` address.
- Run `./scripts/check-privacy.sh --all` before pushing; GitHub Actions (`.github/workflows/ci.yml`) also enforces it on every push and PR.

## Conventions
- Keep SQLite schema changes backwards-compatible and update `NETWORK_CONTEXT.md` whenever tables, columns, or anomaly rules change.
- Always open `data/watchdog.db` read-only (`sqlite3 -readonly`) when inspecting live data outside the backend process.
- Keep deterministic rules fast and zero-dependency; avoid introducing local LLM runtimes.
- `scripts/openwrt-shipper.sh` runs on the router, so rebuilding the container does not update it. When a merged change touches it, also recommend copying it to the router (back up the installed copy first, rebuild the container before copying, then confirm new telemetry arrives).
- When finishing a task, always recommend merging/pushing changes with `origin`, and after changes are merged into `main`, always recommend pulling `main` in the primary checkout and rebuilding/restarting the live Podman container via `systemd --user` (preserving existing `WATCHDOG_*` environment settings).

## Restarting the Live Container (Required)
- Agent threads run inside a T3 Code `systemd` scope; any `conmon` spawned there (via `podman run`, `podman start`, `podman restart`, or `./scripts/run-podman.sh`) **dies when the thread ends or the agent server restarts**, leaving stale "Up" state with nothing listening.
- Always (re)start the live container as the user's `systemd --user` session so `conmon` lands in `app.slice/openwrt-watchdog-container.service`.
- `./scripts/run-podman.sh` does this automatically (`WATCHDOG_USE_SYSTEMD=auto`): it `podman create`s the container, then starts it with `systemd-run --user --unit=openwrt-watchdog-container`. Never use bare `podman start`/`podman restart`/`podman run` for the live container.
- To restart without rebuilding:
  ```bash
  podman stop -t 5 openwrt-watchdog || true
  systemctl --user stop openwrt-watchdog-container.service 2>/dev/null || true
  systemctl --user reset-failed openwrt-watchdog-container.service 2>/dev/null || true
  systemd-run --user --unit=openwrt-watchdog-container --remain-after-exit /usr/bin/podman start openwrt-watchdog
  ```
- Verify: `cat /proc/$(podman inspect openwrt-watchdog --format '{{.State.ConmonPid}}')/cgroup` must show `openwrt-watchdog-container.service`, not a `t3code-*` scope, and `curl -fsS http://127.0.0.1:8080/api/health` must succeed.
- Live deployments mount `<repo-root>/data`; from a worktree pass `WATCHDOG_DATA_DIR=/path/to/openwrt-dashboard/data`, plus `WATCHDOG_ALLOWED_INGEST_IPS=192.168.1.1` and `WATCHDOG_CORS_ORIGINS=https://<node>.<tailnet>.ts.net` (Tailscale Serve on :443).
