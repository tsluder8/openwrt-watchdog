# Stage 1: Build React + TypeScript frontend from locked dependencies
FROM docker.io/library/node:22-slim@sha256:c88745c2d38bc82ba20d2bdfdb18423b1d2b8968dbcfc6dbae140044ed14b31e AS frontend-builder
WORKDIR /build/frontend
COPY frontend/package.json frontend/package-lock.json ./
RUN npm ci
COPY frontend/ ./
RUN npm run build

# Images used below, as FROM lines so that Dependabot updates them
FROM ghcr.io/astral-sh/uv:0.13.12@sha256:9a080616fc96583cc7014041433121eec66b0e00d255a25b4d9ba81397716fbb AS uv
# One Python base for the next two stages: the virtual environment links to its interpreter
FROM docker.io/library/python:3.12-slim@sha256:d348349087e79cfc52b4a3eda389c62ff9cee8f71f01cafb9e0f4e3e7eb70c14 AS python-base

# Stage 2: Install locked Python dependencies, so uv itself stays out of the final image
FROM python-base AS venv-builder
COPY --from=uv /uv /usr/local/bin/uv
COPY backend/pyproject.toml backend/uv.lock /app/backend/
# Same path as in the final image, because the scripts in the environment contain it.
# Fail here if the base has the wrong Python: one downloaded by uv would not be copied along.
RUN cd /app/backend \
    && UV_PYTHON_DOWNLOADS=never UV_PROJECT_ENVIRONMENT=/app/.venv uv sync --frozen --no-dev --no-install-project

# Stage 3: Lightweight non-root Python FastAPI + UDP Syslog runtime
FROM python-base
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

# The app reads its version from this file
COPY backend/pyproject.toml /app/backend/
COPY --from=venv-builder /app/.venv /app/.venv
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
