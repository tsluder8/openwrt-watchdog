from __future__ import annotations

import asyncio
import json
import logging
import sqlite3
import time
from collections.abc import Callable
from typing import Annotated, Any

from fastapi import APIRouter, HTTPException, Query, Request
from pydantic import BaseModel, Field, ValidationError

from app.cache import SingleFlightTTLCache
from app.config import Settings
from app.db import WatchdogDB
from app.ingest import (
    CollectorStats,
    ingest_dhcp_leases,
    ingest_router_telemetry,
    ingest_syslog_lines,
)
from app.ingest_http import ingest_router
from app.log_batches import MAX_ENTRIES, TooManyEntriesError, ingest_log_batch
from app.sse import SSEHub

logger = logging.getLogger(__name__)

MAX_TELEMETRY_PAYLOAD_BYTES = 1_048_576
# Leases may hold 512,000 characters, which JSON escaping can grow to about 3 MB.
MAX_LEASES_PAYLOAD_BYTES = 4 * 1_048_576
MAX_SYSLOG_PAYLOAD_BYTES = 4 * 1_048_576
MAX_LOG_BATCH_BYTES = 4 * 1_048_576
# Default wait for a log batch behind an in-flight batch.
DEFAULT_LOG_BATCH_WAIT_SECONDS = 4.0


class LeasesPayload(BaseModel):
    content: str = Field(..., max_length=512_000)


class SyslogPayload(BaseModel):
    lines: list[str] = Field(..., max_length=2000)


class TelemetryPayload(BaseModel):
    timestamp: str | None = Field(default=None, max_length=64)
    router_name: str | None = Field(default=None, max_length=120)
    openwrt_release_raw: str | None = Field(default=None, max_length=16_384)
    loadavg_raw: str | None = Field(default=None, max_length=512)
    uptime_raw: str | None = Field(default=None, max_length=512)
    meminfo_raw: str | None = Field(default=None, max_length=32_768)
    temp_raw: str | None = Field(default=None, max_length=4096)
    net_dev_raw: str | None = Field(default=None, max_length=65_536)
    eth_ports_raw: str | None = Field(default=None, max_length=32_768)
    wan_status_raw: str | None = Field(default=None, max_length=65_536)
    neighbors_raw: str | None = Field(default=None, max_length=262_144)
    bridge_fdb_raw: str | None = Field(default=None, max_length=262_144)
    odhcpd_raw: str | None = Field(default=None, max_length=131_072)
    wifi_raw: str | None = Field(default=None, max_length=262_144)
    wireguard_raw: str | None = Field(default=None, max_length=65_536)
    # Untyped on purpose: a malformed optional field must not reject the whole
    # payload. _normalize_adblock() bounds and validates it.
    adblock: Any = None
    # Untyped for the same reason; validated by normalize_doh_listeners().
    doh_listeners: Any = None
    # Optional structured equivalents
    openwrt_version: str | None = Field(default=None, max_length=120)
    uptime_seconds: int | None = Field(default=None, ge=0)
    load_1m: float | None = None
    load_5m: float | None = None
    load_15m: float | None = None
    mem_total_kb: int | None = Field(default=None, ge=0)
    mem_available_kb: int | None = Field(default=None, ge=0)
    temp_c: float | None = None
    wan: dict[str, Any] | None = None
    interfaces: list[dict[str, Any]] | None = None
    eth_ports: list[dict[str, Any]] | None = None
    neighbors: list[dict[str, Any]] | None = None
    bridge_fdb: list[dict[str, Any]] | None = None
    wifi_clients: list[dict[str, Any]] | None = None
    wifi_radios: list[dict[str, Any]] | None = None
    wireguard_peers: list[dict[str, Any]] | None = None


async def _parse_telemetry(request: Request) -> TelemetryPayload:
    raw = await request.body()  # Already read and size-checked by ingest_router()
    try:
        data = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise HTTPException(status_code=400, detail=f"Invalid JSON: {exc}") from exc
    if not isinstance(data, dict):
        raise HTTPException(
            status_code=422, detail="Telemetry payload must be a JSON object"
        )
    try:
        return TelemetryPayload.model_validate(data)
    except ValidationError as exc:
        raise HTTPException(status_code=422, detail=exc.errors()) from exc


def _log_batch_router(
    guard: Callable[[Request], None],
    db: WatchdogDB,
    cfg: Settings,
    *,
    collector_stats: CollectorStats | None,
    get_sse_hub: Callable[[], SSEHub | None],
    get_read_cache: Callable[[], SingleFlightTTLCache | None],
    get_wait_seconds: Callable[[], float] = lambda: DEFAULT_LOG_BATCH_WAIT_SECONDS,
    observe: Callable[[Request, str | None], None] | None = None,
) -> APIRouter:
    """``POST /api/ingest/logs``. app/log_batches.py describes the format."""
    router = ingest_router(
        guard, max_body_bytes=MAX_LOG_BATCH_BYTES, label="Log", observe=observe
    )

    @router.post("/api/ingest/logs")
    async def ingest_logs(
        request: Request,
        boot: Annotated[str, Query(pattern=r"^[0-9a-fA-F-]{8,64}$")],
        logd: Annotated[str, Query(pattern=r"^[0-9]{1,10}(-[0-9]{1,20})?$")],
        # Seconds. The upper limit rejects milliseconds.
        now: Annotated[float, Query(ge=0, le=100_000_000_000)],
        uptime: Annotated[float, Query(ge=0, le=100_000_000_000)],
    ) -> dict[str, Any]:
        received = time.time()
        body = await request.body()  # Already read and size-checked by ingest_router()
        deadline = time.monotonic() + get_wait_seconds()
        while True:
            # Wait here instead of in a worker thread, which other requests may need.
            if not db.log_batch_lock.locked():
                try:
                    reply = await asyncio.to_thread(
                        ingest_log_batch,
                        db,
                        body,
                        boot_id=boot.lower(),
                        logd_id=logd,
                        address=request.client.host if request.client else "",
                        router_now_ms=int(now * 1000),
                        uptime_ms=int(uptime * 1000),
                        received_ms=int(received * 1000),
                        webhook_url=cfg.webhook_url,
                        webhook_format=cfg.webhook_format,
                        stats=collector_stats,
                        sse_hub=get_sse_hub(),
                        read_cache=get_read_cache(),
                    )
                except TooManyEntriesError as exc:
                    raise HTTPException(
                        status_code=413,
                        detail=f"Log batch has more than {MAX_ENTRIES} entries",
                    ) from exc
                except sqlite3.Error as exc:
                    logger.exception("Could not store a router log batch")
                    raise HTTPException(
                        status_code=503, detail="Could not store the log batch"
                    ) from exc
                if reply is not None:
                    return reply
            if time.monotonic() >= deadline:
                raise HTTPException(
                    status_code=503,
                    detail="Another log batch is being stored",
                    headers={"Retry-After": "5"},
                )
            await asyncio.sleep(0.02)

    return router


def create_ingest_routers(
    guard: Callable[[Request], None],
    db: WatchdogDB,
    cfg: Settings,
    *,
    collector_stats: CollectorStats | None,
    get_sse_hub: Callable[[], SSEHub | None],
    get_read_cache: Callable[[], SingleFlightTTLCache | None],
    get_log_batch_wait_seconds: Callable[[], float] = (
        lambda: DEFAULT_LOG_BATCH_WAIT_SECONDS
    ),
    observe: Callable[[Request, str | None], None] | None = None,
) -> tuple[APIRouter, APIRouter, APIRouter, APIRouter]:
    """Build the four size-bounded router ingest APIRouters."""
    leases_router = ingest_router(
        guard, max_body_bytes=MAX_LEASES_PAYLOAD_BYTES, label="Leases", observe=observe
    )

    @leases_router.post("/api/ingest/leases")
    def ingest_leases_endpoint(body: LeasesPayload) -> dict[str, Any]:
        return ingest_dhcp_leases(
            db,
            body.content,
            webhook_url=cfg.webhook_url,
            webhook_format=cfg.webhook_format,
            stats=collector_stats,
            sse_hub=get_sse_hub(),
            read_cache=get_read_cache(),
        )

    syslog_router = ingest_router(
        guard, max_body_bytes=MAX_SYSLOG_PAYLOAD_BYTES, label="Syslog", observe=observe
    )

    @syslog_router.post("/api/ingest/syslog")
    def ingest_syslog_endpoint(body: SyslogPayload) -> dict[str, Any]:
        cache = get_read_cache()
        res = ingest_syslog_lines(
            db,
            body.lines,
            webhook_url=cfg.webhook_url,
            webhook_format=cfg.webhook_format,
            stats=collector_stats,
            syslog_tz=cfg.syslog_tz,
            sse_hub=get_sse_hub(),
            read_cache=cache,
        )
        if cache is not None:
            cache.clear()
        return res

    telemetry_router = ingest_router(
        guard,
        max_body_bytes=MAX_TELEMETRY_PAYLOAD_BYTES,
        label="Telemetry",
        observe=observe,
    )

    @telemetry_router.post("/api/ingest/telemetry")
    async def ingest_telemetry_endpoint(request: Request) -> dict[str, Any]:
        payload = await _parse_telemetry(request)
        return await asyncio.to_thread(
            ingest_router_telemetry,
            db,
            payload.model_dump(exclude_none=True),
            webhook_url=cfg.webhook_url,
            webhook_format=cfg.webhook_format,
            stats=collector_stats,
            sse_hub=get_sse_hub(),
            read_cache=get_read_cache(),
        )

    logs_router = _log_batch_router(
        guard,
        db,
        cfg,
        collector_stats=collector_stats,
        get_sse_hub=get_sse_hub,
        get_read_cache=get_read_cache,
        get_wait_seconds=get_log_batch_wait_seconds,
        observe=observe,
    )

    return (leases_router, syslog_router, telemetry_router, logs_router)
