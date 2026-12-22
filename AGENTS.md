# AGENTS.md

Project-specific guide for coding agents working in `openwrt-dashboard`.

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

## Conventions
- Keep SQLite schema changes backwards-compatible and update `NETWORK_CONTEXT.md` whenever tables, columns, or anomaly rules change.
- Always open `data/watchdog.db` read-only (`sqlite3 -readonly`) when inspecting live data outside the backend process.
- Keep deterministic rules fast and zero-dependency; avoid introducing local LLM runtimes.
- When finishing a task, always recommend merging/pushing changes with `origin`.
