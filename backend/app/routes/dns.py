from __future__ import annotations

import csv
import io
import json
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi.responses import Response
from pydantic import BaseModel, Field

from app.explain import build_log_prompt, build_slice_prompt
from app.routes.deps import (
    CACHE_KEY_OVERVIEW,
    CACHE_PREFIX_ANALYTICS,
    CACHE_PREFIX_TIMELINE,
    RouteContext,
)


class SliceExplainPayload(BaseModel):
    search: str | None = Field(default=None, max_length=255)
    client_ip: str | None = Field(default=None, max_length=64)
    outcome: str | None = Field(default=None, max_length=32)
    tag: str | None = Field(default=None, max_length=64)
    since: str | None = Field(default=None, max_length=64)
    until: str | None = Field(default=None, max_length=64)
    limit: int = Field(default=50, ge=1, le=500)


def _sanitize_csv_cell(value: Any) -> str:
    text = "" if value is None else str(value)
    if text and (
        text[0] in ("=", "+", "-", "@", "\t", "\r")
        or text.lstrip().startswith(("=", "+", "-", "@"))
    ):
        return "'" + text
    return text


def create_dns_router(ctx: RouteContext) -> APIRouter:
    router = APIRouter()
    db = ctx.db
    cfg = ctx.cfg
    collector_stats = ctx.collector_stats

    @router.get("/api/overview", dependencies=[Depends(ctx.guard_admin)])
    def overview() -> dict[str, Any]:
        base = ctx.read_cache.get_or_load(CACHE_KEY_OVERVIEW, db.get_overview)
        snap = collector_stats.snapshot()
        return {
            **base,
            "collector_status": snap["collector_status"],
            "last_syslog_at": snap["last_syslog_at"],
            "last_lease_sync_at": snap["last_lease_sync_at"],
            "last_telemetry_at": snap["last_telemetry_at"],
            "db_size_bytes": db.get_db_size_bytes(),
        }

    @router.get("/api/timeline", dependencies=[Depends(ctx.guard_admin)])
    def timeline(
        range: str = Query(default="24h", pattern="^(1h|24h|7d)$")
    ) -> list[dict[str, Any]]:
        return ctx.read_cache.get_or_load(
            f"{CACHE_PREFIX_TIMELINE}{range}",
            lambda: db.get_timeline(range),
        )

    @router.get("/api/analytics", dependencies=[Depends(ctx.guard_admin)])
    def analytics(
        range: str = Query(default="24h", pattern="^(1h|24h|7d)$")
    ) -> dict[str, Any]:
        return ctx.read_cache.get_or_load(
            f"{CACHE_PREFIX_ANALYTICS}{range}",
            lambda: db.get_analytics(range),
        )

    @router.get("/api/logs", dependencies=[Depends(ctx.guard_admin)])
    def list_logs(
        search: str | None = Query(default=None),
        client_ip: str | None = Query(default=None),
        client_mac: str | None = Query(default=None),
        outcome: str | None = Query(default=None),
        tag: str | None = Query(default=None),
        since: str | None = Query(default=None),
        until: str | None = Query(default=None),
        limit: int = Query(default=100, ge=1, le=500),
    ) -> list[dict[str, Any]]:
        return db.list_dns_logs(
            search=search,
            client_ip=client_ip,
            client_mac=client_mac,
            outcome=outcome,
            tag=tag,
            since=since,
            until=until,
            limit=limit,
        )

    @router.get("/api/logs/paged", dependencies=[Depends(ctx.guard_admin)])
    def list_logs_paged(
        search: str | None = Query(default=None),
        client_ip: str | None = Query(default=None),
        client_mac: str | None = Query(default=None),
        outcome: str | None = Query(default=None),
        tag: str | None = Query(default=None),
        since: str | None = Query(default=None),
        until: str | None = Query(default=None),
        grouped: bool = Query(default=False),
        limit: int = Query(default=100, ge=1, le=500),
        offset: int = Query(default=0, ge=0, le=100_000),
    ) -> dict[str, Any]:
        return db.list_dns_logs_paged(
            search=search,
            client_ip=client_ip,
            client_mac=client_mac,
            outcome=outcome,
            tag=tag,
            since=since,
            until=until,
            grouped=grouped,
            limit=limit,
            offset=offset,
        )

    @router.get("/api/logs/export", dependencies=[Depends(ctx.guard_admin)])
    def export_logs(
        format: str = Query(default="csv", pattern="^(csv|json)$"),
        search: str | None = Query(default=None),
        client_ip: str | None = Query(default=None),
        client_mac: str | None = Query(default=None),
        outcome: str | None = Query(default=None),
        tag: str | None = Query(default=None),
        since: str | None = Query(default=None),
        until: str | None = Query(default=None),
        limit: int = Query(default=1000, ge=1, le=2000),
    ) -> Response:
        rows = db.list_dns_logs(
            search=search,
            client_ip=client_ip,
            client_mac=client_mac,
            outcome=outcome,
            tag=tag,
            since=since,
            until=until,
            limit=limit,
        )
        if format == "json":
            return Response(
                content=json.dumps(rows, indent=2),
                media_type="application/json; charset=utf-8",
                headers={
                    "Content-Disposition": 'attachment; filename="openwrt-dns-logs.json"'
                },
            )

        columns = [
            "id",
            "timestamp",
            "query_id",
            "client_ip",
            "client_mac",
            "query_type",
            "domain",
            "action",
            "rcode",
            "domain_tag",
            "upstream_or_reply",
        ]
        buf = io.StringIO()
        writer = csv.writer(buf)
        writer.writerow(columns)
        for row in rows:
            writer.writerow([_sanitize_csv_cell(row.get(col, "")) for col in columns])
        return Response(
            content=buf.getvalue(),
            media_type="text/csv; charset=utf-8",
            headers={
                "Content-Disposition": 'attachment; filename="openwrt-dns-logs.csv"'
            },
        )

    @router.post("/api/logs/explain", dependencies=[Depends(ctx.guard_admin)])
    def explain_log_slice(body: SliceExplainPayload) -> dict[str, Any]:
        payload = build_slice_prompt(
            db,
            cfg,
            search=body.search,
            client_ip=body.client_ip,
            outcome=body.outcome,
            tag=body.tag,
            since=body.since,
            until=body.until,
            limit=body.limit,
        )
        return ctx.with_nonce(payload)

    @router.get("/api/logs/{log_id}/explain", dependencies=[Depends(ctx.guard_admin)])
    def explain_log(log_id: int) -> dict[str, Any]:
        payload = build_log_prompt(db, cfg, log_id)
        if payload is None:
            raise HTTPException(status_code=404, detail="Log entry not found")
        return ctx.with_nonce(payload)

    return router
