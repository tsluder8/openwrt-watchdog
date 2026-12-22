# Stage 1: Build React + TypeScript frontend
FROM docker.io/library/node:22-slim AS frontend-builder
WORKDIR /build/frontend
COPY frontend/package.json ./
RUN npm install
COPY frontend/ ./
RUN npm run build

# Stage 2: Lightweight Python FastAPI + UDP Syslog runtime
FROM docker.io/library/python:3.12-slim
WORKDIR /app

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    WATCHDOG_REPO_ROOT=/app \
    WATCHDOG_DB_PATH=/app/data/watchdog.db \
    WATCHDOG_FRONTEND_DIST=/app/frontend/dist \
    WATCHDOG_SYSLOG_HOST=0.0.0.0 \
    WATCHDOG_SYSLOG_PORT=5514

COPY backend/pyproject.toml /app/backend/
RUN pip install --no-cache-dir fastapi "uvicorn[standard]" pydantic

COPY backend/app /app/backend/app
COPY NETWORK_CONTEXT.md /app/NETWORK_CONTEXT.md
COPY --from=frontend-builder /build/frontend/dist /app/frontend/dist

RUN mkdir -p /app/data
VOLUME ["/app/data"]

EXPOSE 8080/tcp 5514/udp

WORKDIR /app/backend
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8080"]
