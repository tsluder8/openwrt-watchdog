from __future__ import annotations

import asyncio
import logging
from contextlib import asynccontextmanager
from typing import Any

from fastapi import FastAPI, HTTPException, Query
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, PlainTextResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

from app.config import Settings
from app.db import WatchdogDB
from app.explain import (
    build_alert_prompt,
    build_device_prompt,
    build_log_prompt,
    build_slice_prompt,
)
from app.ingest import SyslogUDPProtocol, ingest_dhcp_leases, ingest_syslog_lines
from app.simulator import run_simulation

logger = logging.getLogger(__name__)


class LeasesPayload(BaseModel):
    content: str


class SyslogPayload(BaseModel):
    lines: list[str]


class DevicePatchPayload(BaseModel):
    custom_name: str | None = None
    category: str | None = None
    notes: str | None = None
    trusted: bool | None = None
    can_sleep: bool | None = None


class MuteRuleCreatePayload(BaseModel):
    rule_id: str
    client_mac: str = "*"
    domain_suffix: str = "*"
    expires_hours: int | None = None
    reason: str = ""


class SliceExplainPayload(BaseModel):
    search: str | None = None
    client_ip: str | None = None
    outcome: str | None = None
    tag: str | None = None
    since: str | None = None
    until: str | None = None
    limit: int = 50


def create_app(settings: Settings | None = None) -> FastAPI:
    cfg = settings or Settings.from_env()
    db = WatchdogDB(cfg.db_path)

    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        transport: asyncio.BaseTransport | None = None
        prune_task: asyncio.Task[None] | None = None

        async def _prune_once() -> None:
            try:
                deleted = await asyncio.to_thread(
                    db.prune_old_records, cfg.retention_days
                )
                if deleted:
                    logger.info(
                        "Pruned %d dns_queries older than %d days",
                        deleted,
                        cfg.retention_days,
                    )
            except Exception:
                logger.exception("Failed to prune old dns_queries")

        async def _prune_loop() -> None:
            while True:
                await asyncio.sleep(cfg.prune_interval_seconds)
                await _prune_once()

        if cfg.retention_days > 0:
            await _prune_once()
            if cfg.prune_interval_seconds > 0:
                prune_task = asyncio.create_task(_prune_loop())

        if cfg.enable_syslog:
            loop = asyncio.get_running_loop()
            try:
                transport, _ = await loop.create_datagram_endpoint(
                    lambda: SyslogUDPProtocol(db, webhook_url=cfg.webhook_url),
                    local_addr=(cfg.syslog_host, cfg.syslog_port),
                )
                logger.info(
                    "Listening for OpenWrt UDP syslog on %s:%s",
                    cfg.syslog_host,
                    cfg.syslog_port,
                )
            except OSError:
                logger.exception(
                    "Could not bind UDP syslog listener on %s:%s",
                    cfg.syslog_host,
                    cfg.syslog_port,
                )
        yield
        if prune_task is not None:
            prune_task.cancel()
            try:
                await prune_task
            except asyncio.CancelledError:
                pass
        if transport is not None:
            transport.close()
        db.close()

    app = FastAPI(title="OpenWrt Network Watchdog", version="0.2.0", lifespan=lifespan)
    app.state.db = db
    app.state.settings = cfg

    app.add_middleware(
        CORSMiddleware,
        allow_origins=["http://localhost:5173", "http://127.0.0.1:5173"],
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    @app.get("/api/health")
    def health() -> dict[str, Any]:
        return {
            "status": "ok",
            "db_path": str(cfg.db_path),
            "syslog_port": cfg.syslog_port,
            "retention_days": cfg.retention_days,
        }

    @app.get("/api/overview")
    def overview() -> dict[str, Any]:
        return db.get_overview()

    @app.get("/api/timeline")
    def timeline(range: str = Query(default="24h", pattern="^(1h|24h|7d)$")) -> list[dict[str, Any]]:
        return db.get_timeline(range)

    @app.get("/api/alerts")
    def list_alerts(
        status: str = Query(default="open"),
        severity: str = Query(default="all"),
        limit: int = Query(default=100, ge=1, le=500),
    ) -> list[dict[str, Any]]:
        return db.list_alerts(status=status, severity=severity, limit=limit)

    @app.post("/api/alerts/{alert_id}/ack")
    def acknowledge_alert(alert_id: int) -> dict[str, Any]:
        alert = db.set_alert_status(alert_id, "acknowledged")
        if alert is None:
            raise HTTPException(status_code=404, detail="Alert not found")
        return alert

    @app.post("/api/alerts/{alert_id}/reopen")
    def reopen_alert(alert_id: int) -> dict[str, Any]:
        alert = db.set_alert_status(alert_id, "open")
        if alert is None:
            raise HTTPException(status_code=404, detail="Alert not found")
        return alert

    @app.get("/api/alerts/{alert_id}/explain")
    def explain_alert(alert_id: int) -> dict[str, Any]:
        payload = build_alert_prompt(db, cfg, alert_id)
        if payload is None:
            raise HTTPException(status_code=404, detail="Alert not found")
        return payload

    @app.get("/api/mutes")
    def list_mutes() -> list[dict[str, Any]]:
        return db.list_mute_rules()

    @app.post("/api/mutes")
    def create_mute(body: MuteRuleCreatePayload) -> dict[str, Any]:
        return db.create_mute_rule(
            rule_id=body.rule_id,
            client_mac=body.client_mac,
            domain_suffix=body.domain_suffix,
            expires_hours=body.expires_hours,
            reason=body.reason,
        )

    @app.delete("/api/mutes/{mute_id}")
    def delete_mute(mute_id: int) -> dict[str, bool]:
        ok = db.delete_mute_rule(mute_id)
        if not ok:
            raise HTTPException(status_code=404, detail="Mute rule not found")
        return {"deleted": True}

    @app.get("/api/devices")
    def list_devices(category: str = Query(default="all")) -> list[dict[str, Any]]:
        return db.list_devices(category=category)

    @app.get("/api/devices/{mac}")
    def get_device(mac: str) -> dict[str, Any]:
        detail = db.get_device_detail(mac)
        if detail is None:
            raise HTTPException(status_code=404, detail="Device not found")
        return detail

    @app.patch("/api/devices/{mac}")
    def patch_device(mac: str, body: DevicePatchPayload) -> dict[str, Any]:
        updated = db.update_device(
            mac,
            custom_name=body.custom_name,
            category=body.category,
            notes=body.notes,
            trusted=body.trusted,
            can_sleep=body.can_sleep,
        )
        if updated is None:
            raise HTTPException(status_code=404, detail="Device not found")
        return updated

    @app.get("/api/devices/{mac}/explain")
    def explain_device(mac: str) -> dict[str, Any]:
        payload = build_device_prompt(db, cfg, mac)
        if payload is None:
            raise HTTPException(status_code=404, detail="Device not found")
        return payload

    @app.get("/api/logs")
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

    @app.post("/api/logs/explain")
    def explain_log_slice(body: SliceExplainPayload) -> dict[str, Any]:
        return build_slice_prompt(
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

    @app.get("/api/logs/{log_id}/explain")
    def explain_log(log_id: int) -> dict[str, Any]:
        payload = build_log_prompt(db, cfg, log_id)
        if payload is None:
            raise HTTPException(status_code=404, detail="Log entry not found")
        return payload

    @app.post("/api/ingest/leases")
    def ingest_leases_endpoint(body: LeasesPayload) -> dict[str, Any]:
        return ingest_dhcp_leases(db, body.content, webhook_url=cfg.webhook_url)

    @app.post("/api/ingest/syslog")
    def ingest_syslog_endpoint(body: SyslogPayload) -> dict[str, Any]:
        return ingest_syslog_lines(db, body.lines, webhook_url=cfg.webhook_url)

    @app.post("/api/simulate")
    def simulate() -> dict[str, Any]:
        return run_simulation(db)

    @app.get("/api/context", response_class=PlainTextResponse)
    def get_context_doc() -> str:
        ctx_file = cfg.repo_root / "NETWORK_CONTEXT.md"
        if not ctx_file.exists():
            raise HTTPException(status_code=404, detail="NETWORK_CONTEXT.md not found")
        return ctx_file.read_text(encoding="utf-8")

    # Serve built React frontend if present (Podman / production build)
    if cfg.frontend_dist.exists():
        assets_dir = cfg.frontend_dist / "assets"
        if assets_dir.exists():
            app.mount("/assets", StaticFiles(directory=str(assets_dir)), name="assets")

        @app.get("/{full_path:path}")
        def serve_spa(full_path: str):
            candidate = cfg.frontend_dist / full_path
            if full_path and candidate.is_file():
                return FileResponse(candidate)
            return FileResponse(cfg.frontend_dist / "index.html")

    return app


app = create_app()
