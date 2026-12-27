from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi.responses import PlainTextResponse

from app.mcp import is_mcp_enabled
from app.routes.deps import RouteContext
from app.simulator import run_simulation
from app.sse import EVENT_ALERT, EVENT_LEASES, EVENT_TELEMETRY
from app.version import __version__


def create_router_status_router(ctx: RouteContext) -> APIRouter:
    router = APIRouter()
    db = ctx.db
    cfg = ctx.cfg
    collector_stats = ctx.collector_stats
    ingest_tls = ctx.ingest_tls

    @router.get("/api/health")
    def health() -> dict[str, Any]:
        snap = collector_stats.snapshot()
        learning = db.get_learning_mode_status()
        return {
            "status": "ok",
            "version": __version__,
            "syslog_port": cfg.syslog_port,
            "ingest_port": cfg.ingest_port,
            "ingest_tls_status": ingest_tls.status,
            "plain_ingest_enabled": cfg.plain_ingest,
            "retention_days": cfg.retention_days,
            "ingest_auth_enabled": bool(cfg.ingest_token),
            "admin_auth_enabled": bool(cfg.admin_token),
            "simulator_enabled": cfg.enable_simulator,
            "wan_probe_enabled": cfg.enable_wan_probe,
            "release_check_enabled": cfg.enable_release_check,
            "mcp_enabled": is_mcp_enabled(cfg),
            "learning_mode_active": learning["learning_mode_active"],
            "learning_mode_until": learning["learning_mode_until"],
            "last_syslog_at": snap["last_syslog_at"],
            "last_lease_sync_at": snap["last_lease_sync_at"],
            "last_telemetry_at": snap["last_telemetry_at"],
            "collector_status": snap["collector_status"],
            "syslog_dropped_datagrams": snap["syslog_dropped_datagrams"],
            "db_size_bytes": db.get_db_size_bytes(),
        }

    @router.get("/api/router/status", dependencies=[Depends(ctx.guard_admin)])
    def router_status() -> dict[str, Any]:
        status = db.get_router_status()
        latest = status.get("latest")
        openwrt_version = (
            str(latest.get("openwrt_version") or "")
            if isinstance(latest, dict)
            else ""
        )
        status["release_status"] = ctx.release_checker.check(openwrt_version)
        return status

    @router.get("/api/wireguard/history", dependencies=[Depends(ctx.guard_admin)])
    def wireguard_history(
        range: str = Query(default="7d", pattern="^(24h|7d|30d)$"),
        iface: str | None = Query(default=None, max_length=32),
        peer_key: str | None = Query(default=None, max_length=64),
    ) -> dict[str, Any]:
        return db.get_wireguard_history(
            range_key=range,
            iface=iface,
            peer_key=peer_key,
        )

    @router.get("/api/wifi", dependencies=[Depends(ctx.guard_admin)])
    def wifi_status() -> dict[str, Any]:
        return db.list_wifi_status()

    @router.get("/api/logs/uploads", dependencies=[Depends(ctx.guard_admin)])
    def log_uploads(hours: int = Query(default=24, ge=1, le=8760)) -> dict[str, Any]:
        return {
            **db.get_log_upload_status(hours=hours),
            "ports": collector_stats.upload_ports.snapshot(
                plain_open=cfg.plain_ingest, encrypted_status=ingest_tls.status
            ),
        }

    @router.post("/api/simulate", dependencies=[Depends(ctx.guard_admin)])
    def simulate() -> dict[str, Any]:
        if not cfg.enable_simulator:
            raise HTTPException(status_code=403, detail="Simulator is disabled")
        res = run_simulation(db)
        collector_stats.record_leases()
        collector_stats.record_syslog(int(res.get("syslog", {}).get("ingested", 0)))
        collector_stats.record_telemetry()
        ctx.read_cache.clear()
        ctx.sse_hub.publish(EVENT_LEASES, reason="simulate")
        ctx.sse_hub.publish(EVENT_TELEMETRY, reason="simulate")
        ctx.sse_hub.publish(EVENT_ALERT, reason="simulate")
        return res

    @router.get(
        "/api/context",
        response_class=PlainTextResponse,
        dependencies=[Depends(ctx.guard_admin)],
    )
    def get_context_doc() -> str:
        ctx_file = cfg.repo_root / "NETWORK_CONTEXT.md"
        if not ctx_file.exists():
            raise HTTPException(status_code=404, detail="NETWORK_CONTEXT.md not found")
        return ctx_file.read_text(encoding="utf-8")

    return router
