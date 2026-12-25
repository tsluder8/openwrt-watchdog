# Stage 1: Build React + TypeScript frontend from locked dependencies
FROM docker.io/library/node:26-slim@sha256:a74d637856659a6f5bb7e8e815a0c9c0be1901711ae0d0279c1e8a53e8d0c27e AS frontend-builder
WORKDIR /build/frontend
COPY frontend/package.json frontend/package-lock.json ./
RUN npm ci
COPY frontend/ ./
RUN npm run build

# Stage 2: Lightweight non-root Python FastAPI + UDP Syslog runtime
FROM docker.io/library/python:3.12-slim@sha256:d348349087e79cfc52b4a3eda389c62ff9cee8f71f01cafb9e0f4e3e7eb70c14
WORKDIR /app

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PATH="/app/.venv/bin:$PATH" \
    WATCHDOG_REPO_ROOT=/app \
    WATCHDOG_DB_PATH=/app/data/watchdog.db \
    WATCHDOG_FRONTEND_DIST=/app/frontend/dist \
    WATCHDOG_SYSLOG_HOST=0.0.0.0 \
    WATCHDOG_SYSLOG_PORT=5514 \
    WATCHDOG_INGEST_HOST=0.0.0.0 \
    WATCHDOG_INGEST_PORT=8081 \
    WATCHDOG_INGEST_TLS_PORT=8443

COPY --from=ghcr.io/astral-sh/uv:0.13.12 /uv /usr/local/bin/uv
COPY backend/pyproject.toml backend/uv.lock /app/backend/
RUN cd /app/backend \
    && UV_PROJECT_ENVIRONMENT=/app/.venv uv sync --frozen --no-dev --no-install-project \
    && rm -rf /root/.cache /usr/local/bin/uv

COPY backend/app /app/backend/app
COPY NETWORK_CONTEXT.md /app/NETWORK_CONTEXT.md
COPY --from=frontend-builder /build/frontend/dist /app/frontend/dist

RUN groupadd -g 1000 watchdog \
    && useradd -u 1000 -g 1000 -m -s /usr/sbin/nologin watchdog \
    && mkdir -p /app/data \
    && chown -R 1000:1000 /app/data

VOLUME ["/app/data"]

EXPOSE 8080/tcp 8081/tcp 8443/tcp 5514/udp

USER 1000:1000
WORKDIR /app/backend
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8080"]
