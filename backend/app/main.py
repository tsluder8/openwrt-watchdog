from __future__ import annotations

import asyncio
import logging
from contextlib import asynccontextmanager
from typing import Any

import uvicorn
from fastapi import Depends, FastAPI, HTTPException, Query, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, PlainTextResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from app.config import Settings
from app.db import WatchdogDB
from app.explain import (
    attach_uri_nonce,
    build_alert_prompt,
    build_device_prompt,
    build_log_prompt,
    build_slice_prompt,
)
from app.ingest import SyslogUDPProtocol, ingest_dhcp_leases, ingest_syslog_lines
from app.security import (
    ExplainNonceStore,
    IPNetwork,
    enforce_admin_access,
    enforce_csrf_protection,
    enforce_ingest_access,
    parse_allowed_networks,
)
from app.simulator import run_simulation

logger = logging.getLogger(__name__)

_SECURITY_HEADERS: dict[str, str] = {
    "X-Frame-Options": "DENY",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
    "Content-Security-Policy": (
        "default-src 'self'; "
        "script-src 'self'; "
        "style-src 'self' 'unsafe-inline'; "
        "img-src 'self' data:; "
        "connect-src 'self'; "
        "object-src 'none'; "
        "base-uri 'none'; "
        "frame-ancestors 'none'; "
        "form-action 'self'"
    ),
}


class LeasesPayload(BaseModel):
    content: str = Field(..., max_length=512_000)


class SyslogPayload(BaseModel):
    lines: list[str] = Field(..., max_length=2000)


class DevicePatchPayload(BaseModel):
    custom_name: str | None = Field(default=None, max_length=120)
    category: str | None = Field(
        default=None, pattern="^(personal|iot|infra|guest)$"
    )
    notes: str | None = Field(default=None, max_length=1000)
    trusted: bool | None = None
    can_sleep: bool | None = None


class MuteRuleCreatePayload(BaseModel):
    rule_id: str = Field(..., min_length=1, max_length=64)
    client_mac: str = Field(default="*", max_length=64)
    domain_suffix: str = Field(default="*", max_length=255)
    expires_hours: int | None = Field(default=None, ge=1, le=8760)
    reason: str = Field(default="", max_length=300)


class SliceExplainPayload(BaseModel):
    search: str | None = Field(default=None, max_length=255)
    client_ip: str | None = Field(default=None, max_length=64)
    outcome: str | None = Field(default=None, max_length=32)
    tag: str | None = Field(default=None, max_length=64)
    since: str | None = Field(default=None, max_length=64)
    until: str | None = Field(default=None, max_length=64)
    limit: int = Field(default=50, ge=1, le=500)


class ExplainConsumePayload(BaseModel):
    nonce: str = Field(..., min_length=16, max_length=128)
    kind: str = Field(..., pattern="^(alert|device|log|slice)$")
    target: str = Field(..., min_length=1, max_length=128)


def create_ingest_app(
    db: WatchdogDB,
    cfg: Settings,
    allowed_networks: tuple[IPNetwork, ...] = (),
) -> FastAPI:
    """Dedicated minimal FastAPI app for LAN-facing router ingestion only."""
    ingest_app = FastAPI(
        title="OpenWrt Network Watchdog Ingest",
        version="0.2.0",
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
    )

    @ingest_app.middleware("http")
    async def add_ingest_security_headers(request: Request, call_next):
        response = await call_next(request)
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        return response

    def _guard_ingest(request: Request) -> None:
        enforce_ingest_access(
            request,
            ingest_token=cfg.ingest_token,
            allowed_networks=allowed_networks,
            require_token=True,
            allow_unauthenticated=cfg.allow_unauthenticated_ingest,
        )

    @ingest_app.get("/api/health")
    def ingest_health() -> dict[str, Any]:
        return {"status": "ok", "role": "ingest"}

    @ingest_app.post("/api/ingest/leases", dependencies=[Depends(_guard_ingest)])
    def ingest_leases_only(body: LeasesPayload) -> dict[str, Any]:
        return ingest_dhcp_leases(db, body.content, webhook_url=cfg.webhook_url)

    @ingest_app.post("/api/ingest/syslog", dependencies=[Depends(_guard_ingest)])
    def ingest_syslog_only(body: SyslogPayload) -> dict[str, Any]:
        return ingest_syslog_lines(db, body.lines, webhook_url=cfg.webhook_url)

    return ingest_app


def create_app(settings: Settings | None = None) -> FastAPI:
    cfg = settings or Settings.from_env()
    allowed_networks = parse_allowed_networks(cfg.allowed_ingest_ips)
    db = WatchdogDB(cfg.db_path)
    explain_nonces = ExplainNonceStore()

    def _guard_admin(request: Request) -> None:
        enforce_csrf_protection(request, allowed_origins=cfg.cors_origins)
        enforce_admin_access(request, admin_token=cfg.admin_token)

    def _guard_ingest(request: Request) -> None:
        enforce_ingest_access(
            request,
            ingest_token=cfg.ingest_token,
            allowed_networks=allowed_networks,
            require_token=False,
            allow_unauthenticated=cfg.allow_unauthenticated_ingest,
        )

    def _with_nonce(payload: dict[str, Any]) -> dict[str, Any]:
        kind = str(payload["kind"])
        target = "filtered" if kind == "slice" else str(payload["target"])
        nonce = explain_nonces.issue(kind, target, payload)
        return attach_uri_nonce(payload, nonce)

    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        transport: asyncio.BaseTransport | None = None
        prune_task: asyncio.Task[None] | None = None
        syslog_worker_task: asyncio.Task[None] | None = None
        ingest_server: uvicorn.Server | None = None
        ingest_task: asyncio.Task[None] | None = None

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
            syslog_queue: asyncio.Queue[list[str]] = asyncio.Queue(maxsize=4096)

            async def _syslog_worker() -> None:
                while True:
                    batch = list(await syslog_queue.get())
                    while len(batch) < 128:
                        try:
                            batch.extend(syslog_queue.get_nowait())
                        except asyncio.QueueEmpty:
                            break
                    try:
                        await asyncio.to_thread(
                            ingest_syslog_lines,
                            db,
                            batch,
                            webhook_url=cfg.webhook_url,
                        )
                    except Exception:
                        logger.exception("Failed to ingest queued syslog batch")

            syslog_worker_task = asyncio.create_task(_syslog_worker())
            try:
                transport, _ = await loop.create_datagram_endpoint(
                    lambda: SyslogUDPProtocol(
                        db,
                        webhook_url=cfg.webhook_url,
                        allowed_networks=allowed_networks,
                        queue=syslog_queue,
                    ),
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

        if cfg.ingest_port > 0:
            ingest_subapp = create_ingest_app(db, cfg, allowed_networks)
            ingest_config = uvicorn.Config(
                ingest_subapp,
                host=cfg.ingest_host,
                port=cfg.ingest_port,
                log_config=None,
                access_log=False,
            )
            ingest_server = uvicorn.Server(ingest_config)
            ingest_server.install_signal_handlers = lambda: None  # type: ignore[method-assign]
            ingest_task = asyncio.create_task(ingest_server.serve())
            logger.info(
                "Listening for authenticated OpenWrt HTTP ingest on %s:%s",
                cfg.ingest_host,
                cfg.ingest_port,
            )

        yield
        if ingest_server is not None:
            ingest_server.should_exit = True
        if ingest_task is not None:
            try:
                await asyncio.wait_for(ingest_task, timeout=5)
            except (asyncio.CancelledError, TimeoutError):
                ingest_task.cancel()
        if transport is not None:
            transport.close()
        if syslog_worker_task is not None:
            syslog_worker_task.cancel()
            try:
                await syslog_worker_task
            except asyncio.CancelledError:
                pass
        if prune_task is not None:
            prune_task.cancel()
            try:
                await prune_task
            except asyncio.CancelledError:
                pass
        db.close()

    app = FastAPI(title="OpenWrt Network Watchdog", version="0.2.0", lifespan=lifespan)
    app.state.db = db
    app.state.settings = cfg

    @app.middleware("http")
    async def add_security_headers(request: Request, call_next):
        response = await call_next(request)
        for header_name, header_val in _SECURITY_HEADERS.items():
            response.headers.setdefault(header_name, header_val)
        return response

    if cfg.cors_origins:
        app.add_middleware(
            CORSMiddleware,
            allow_origins=list(cfg.cors_origins),
            allow_credentials=False,
            allow_methods=["GET", "POST", "PATCH", "DELETE", "OPTIONS"],
            allow_headers=["Authorization", "Content-Type", "X-Requested-With"],
        )

    @app.get("/api/health")
    def health() -> dict[str, Any]:
        return {
            "status": "ok",
            "syslog_port": cfg.syslog_port,
            "ingest_port": cfg.ingest_port,
            "retention_days": cfg.retention_days,
            "ingest_auth_enabled": bool(cfg.ingest_token),
            "admin_auth_enabled": bool(cfg.admin_token),
            "simulator_enabled": cfg.enable_simulator,
        }

    @app.get("/api/overview", dependencies=[Depends(_guard_admin)])
    def overview() -> dict[str, Any]:
        return db.get_overview()

    @app.get("/api/timeline", dependencies=[Depends(_guard_admin)])
    def timeline(range: str = Query(default="24h", pattern="^(1h|24h|7d)$")) -> list[dict[str, Any]]:
        return db.get_timeline(range)

    @app.get("/api/alerts", dependencies=[Depends(_guard_admin)])
    def list_alerts(
        status: str = Query(default="open"),
        severity: str = Query(default="all"),
        limit: int = Query(default=100, ge=1, le=500),
    ) -> list[dict[str, Any]]:
        return db.list_alerts(status=status, severity=severity, limit=limit)

    @app.post("/api/alerts/{alert_id}/ack", dependencies=[Depends(_guard_admin)])
    def acknowledge_alert(alert_id: int) -> dict[str, Any]:
        alert = db.set_alert_status(alert_id, "acknowledged")
        if alert is None:
            raise HTTPException(status_code=404, detail="Alert not found")
        return alert

    @app.post("/api/alerts/{alert_id}/reopen", dependencies=[Depends(_guard_admin)])
    def reopen_alert(alert_id: int) -> dict[str, Any]:
        alert = db.set_alert_status(alert_id, "open")
        if alert is None:
            raise HTTPException(status_code=404, detail="Alert not found")
        return alert

    @app.get("/api/alerts/{alert_id}/explain", dependencies=[Depends(_guard_admin)])
    def explain_alert(alert_id: int) -> dict[str, Any]:
        payload = build_alert_prompt(db, cfg, alert_id)
        if payload is None:
            raise HTTPException(status_code=404, detail="Alert not found")
        return _with_nonce(payload)

    @app.get("/api/mutes", dependencies=[Depends(_guard_admin)])
    def list_mutes() -> list[dict[str, Any]]:
        return db.list_mute_rules()

    @app.post("/api/mutes", dependencies=[Depends(_guard_admin)])
    def create_mute(body: MuteRuleCreatePayload) -> dict[str, Any]:
        return db.create_mute_rule(
            rule_id=body.rule_id,
            client_mac=body.client_mac,
            domain_suffix=body.domain_suffix,
            expires_hours=body.expires_hours,
            reason=body.reason,
        )

    @app.delete("/api/mutes/{mute_id}", dependencies=[Depends(_guard_admin)])
    def delete_mute(mute_id: int) -> dict[str, bool]:
        ok = db.delete_mute_rule(mute_id)
        if not ok:
            raise HTTPException(status_code=404, detail="Mute rule not found")
        return {"deleted": True}

    @app.get("/api/devices", dependencies=[Depends(_guard_admin)])
    def list_devices(category: str = Query(default="all")) -> list[dict[str, Any]]:
        return db.list_devices(category=category)

    @app.get("/api/devices/{mac}", dependencies=[Depends(_guard_admin)])
    def get_device(mac: str) -> dict[str, Any]:
        detail = db.get_device_detail(mac)
        if detail is None:
            raise HTTPException(status_code=404, detail="Device not found")
        return detail

    @app.patch("/api/devices/{mac}", dependencies=[Depends(_guard_admin)])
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

    @app.get("/api/devices/{mac}/explain", dependencies=[Depends(_guard_admin)])
    def explain_device(mac: str) -> dict[str, Any]:
        payload = build_device_prompt(db, cfg, mac)
        if payload is None:
            raise HTTPException(status_code=404, detail="Device not found")
        return _with_nonce(payload)

    @app.get("/api/logs", dependencies=[Depends(_guard_admin)])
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

    @app.post("/api/logs/explain", dependencies=[Depends(_guard_admin)])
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
        return _with_nonce(payload)

    @app.get("/api/logs/{log_id}/explain", dependencies=[Depends(_guard_admin)])
    def explain_log(log_id: int) -> dict[str, Any]:
        payload = build_log_prompt(db, cfg, log_id)
        if payload is None:
            raise HTTPException(status_code=404, detail="Log entry not found")
        return _with_nonce(payload)

    @app.post("/api/explain/consume", dependencies=[Depends(_guard_admin)])
    def consume_explain_nonce(body: ExplainConsumePayload) -> dict[str, Any]:
        payload = explain_nonces.consume(body.nonce, body.kind, body.target)
        if payload is None:
            raise HTTPException(
                status_code=403,
                detail="Invalid, expired, or already-used explain launch nonce",
            )
        return payload

    @app.post("/api/ingest/leases", dependencies=[Depends(_guard_ingest)])
    def ingest_leases_endpoint(body: LeasesPayload) -> dict[str, Any]:
        return ingest_dhcp_leases(db, body.content, webhook_url=cfg.webhook_url)

    @app.post("/api/ingest/syslog", dependencies=[Depends(_guard_ingest)])
    def ingest_syslog_endpoint(body: SyslogPayload) -> dict[str, Any]:
        return ingest_syslog_lines(db, body.lines, webhook_url=cfg.webhook_url)

    @app.post("/api/simulate", dependencies=[Depends(_guard_admin)])
    def simulate() -> dict[str, Any]:
        if not cfg.enable_simulator:
            raise HTTPException(status_code=403, detail="Simulator is disabled")
        return run_simulation(db)

    @app.get(
        "/api/context",
        response_class=PlainTextResponse,
        dependencies=[Depends(_guard_admin)],
    )
    def get_context_doc() -> str:
        ctx_file = cfg.repo_root / "NETWORK_CONTEXT.md"
        if not ctx_file.exists():
            raise HTTPException(status_code=404, detail="NETWORK_CONTEXT.md not found")
        return ctx_file.read_text(encoding="utf-8")

    # Serve built React frontend if present (Podman / production build)
    if cfg.frontend_dist.exists():
        dist_root = cfg.frontend_dist.resolve()
        assets_dir = dist_root / "assets"
        if assets_dir.exists():
            app.mount("/assets", StaticFiles(directory=str(assets_dir)), name="assets")

        @app.get("/{full_path:path}")
        def serve_spa(full_path: str):
            if (
                full_path.startswith("/")
                or "\\" in full_path
                or "\x00" in full_path
                or full_path == "api"
                or full_path.startswith("api/")
            ):
                raise HTTPException(status_code=404, detail="Not found")
            if full_path:
                try:
                    candidate = (dist_root / full_path).resolve()
                except (OSError, ValueError):
                    raise HTTPException(status_code=404, detail="Not found")
                if not candidate.is_relative_to(dist_root):
                    raise HTTPException(status_code=404, detail="Not found")
                if candidate.is_file():
                    return FileResponse(candidate)
            return FileResponse(dist_root / "index.html")

    return app


app = create_app()
