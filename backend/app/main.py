from __future__ import annotations

import asyncio
import logging
import time
from contextlib import asynccontextmanager
from typing import Any

import uvicorn
from fastapi import APIRouter, FastAPI, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse

from app.cache import SingleFlightTTLCache
from app.config import Settings
from app.db import WatchdogDB
from app.enrichment import OpenWrtReleaseChecker
from app.http_delivery import HashedAssetFiles, SelectiveGZipMiddleware
from app.ingest import (
    CollectorStats,
    SyslogUDPProtocol,
    ingest_syslog_lines,
)
from app.mcp import create_mcp_router
from app.pairing import PairingCodeStore
from app.routes import (
    CACHE_KEY_OVERVIEW,
    CACHE_PREFIX_ANALYTICS,
    CACHE_PREFIX_TIMELINE,
    RouteContext,
    create_alerts_router,
    create_auth_router,
    create_devices_router,
    create_dns_router,
    create_ingest_routers,
    create_router_status_router,
    create_settings_router,
)
from app.routes.ingest import (
    DEFAULT_LOG_BATCH_WAIT_SECONDS,
    MAX_LEASES_PAYLOAD_BYTES,
    MAX_LOG_BATCH_BYTES,
    MAX_SYSLOG_PAYLOAD_BYTES,
    MAX_TELEMETRY_PAYLOAD_BYTES,
)
from app.rules import evaluate_openwrt_update, process_wan_probe_sweep
from app.security import (
    AdminSessionStore,
    ExplainNonceStore,
    IPNetwork,
    LoginRateLimiter,
    enforce_ingest_access,
    parse_allowed_networks,
)
from app.service_checks import (
    MIN_INTERVAL_SECONDS,
    parse_service_checks,
    run_service_check_loop,
)
from app.sse import SSEHub
from app.tls import IngestTLSServer
from app.version import __version__
from app.wan_probe import DEFAULT_WAN_PROBE_TARGETS, DNS_PROBE_PORTS

logger = logging.getLogger(__name__)

# Only how often to compare versions. The release list itself is cached for a day.
RELEASE_CHECK_INTERVAL_SECONDS = 300
# How often to look for finished or changed hours of DNS history to count.
COUNT_INTERVAL_SECONDS = 60
# How long a batch waits for the one before it.
LOG_BATCH_WAIT_SECONDS = DEFAULT_LOG_BATCH_WAIT_SECONDS

# The dashboard page never answers for these, so a missing endpoint is a plain 404. The
# last three are FastAPI's schema pages, which are turned off.
_NOT_DASHBOARD_PATHS = frozenset({"api", "mcp", "docs", "redoc", "openapi.json"})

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
        "worker-src 'self'; "
        "object-src 'none'; "
        "base-uri 'none'; "
        "frame-ancestors 'none'; "
        "form-action 'self'"
    ),
}

__all__ = [
    "CACHE_KEY_OVERVIEW",
    "CACHE_PREFIX_ANALYTICS",
    "CACHE_PREFIX_TIMELINE",
    "COUNT_INTERVAL_SECONDS",
    "LOG_BATCH_WAIT_SECONDS",
    "MAX_LEASES_PAYLOAD_BYTES",
    "MAX_LOG_BATCH_BYTES",
    "MAX_SYSLOG_PAYLOAD_BYTES",
    "MAX_TELEMETRY_PAYLOAD_BYTES",
    "RELEASE_CHECK_INTERVAL_SECONDS",
    "_SECURITY_HEADERS",
    "_parse_probe_targets",
    "app",
    "create_app",
    "create_ingest_app",
]


def _parse_probe_targets(raw_targets: tuple[str, ...]) -> tuple[tuple[str, int], ...]:
    parsed: list[tuple[str, int]] = []
    for item in raw_targets:
        s = item.strip()
        if not s:
            continue
        if ":" in s:
            host, port_str = s.rsplit(":", 1)
            try:
                port = int(port_str)
            except ValueError:
                port = 443
        else:
            host, port = s, 443
        host = host.strip("[] ")
        if host and 1 <= port <= 65535:
            parsed.append((host, port))
    return tuple(parsed) or DEFAULT_WAN_PROBE_TARGETS


def _mount_router(target: FastAPI, router: APIRouter) -> None:
    """Attach a dashboard APIRouter's routes directly onto target.router.

    FastAPI >= 0.135 wraps include_router() entries in _IncludedRouter objects
    inside app.routes; attaching the APIRoute instances directly preserves a flat
    app.routes list for route-inspection tests and callers.
    """
    for route in router.routes:
        if hasattr(route, "dependency_overrides_provider"):
            route.dependency_overrides_provider = target
        target.router.routes.append(route)
    mark_changed = getattr(target.router, "_mark_routes_changed", None)
    if callable(mark_changed):
        mark_changed()


def create_ingest_app(
    db: WatchdogDB,
    cfg: Settings,
    allowed_networks: tuple[IPNetwork, ...] = (),
    collector_stats: CollectorStats | None = None,
    read_cache: SingleFlightTTLCache | None = None,
    sse_hub: SSEHub | None = None,
    port: str = "http",
) -> FastAPI:
    """Dedicated minimal FastAPI app for LAN-facing router ingestion only.

    Each listener has its own, so that ``port`` ("http" or "https") is certain. A request's
    scheme is not: a proxy in front of the plain port can set it.
    """
    ingest_app = FastAPI(
        title="OpenWrt Network Watchdog Ingest",
        version=__version__,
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
            require_allowlist=cfg.require_ingest_allowlist,
        )

    def _observe(request: Request, reason: str | None) -> None:
        if collector_stats is None:
            return
        if reason is not None:
            collector_stats.upload_ports.rejected(port, reason)
            return
        collector_stats.upload_ports.accepted(
            port,
            request.client.host if request.client else "",
            log_batch=request.url.path == "/api/ingest/logs",
        )

    @ingest_app.get("/api/health")
    def ingest_health() -> dict[str, Any]:
        return {"status": "ok", "role": "ingest"}

    for router in create_ingest_routers(
        _guard_ingest,
        db,
        cfg,
        collector_stats=collector_stats,
        get_sse_hub=lambda: sse_hub,
        get_read_cache=lambda: read_cache,
        get_log_batch_wait_seconds=lambda: LOG_BATCH_WAIT_SECONDS,
        observe=_observe,
    ):
        ingest_app.include_router(router)

    return ingest_app


def create_app(settings: Settings | None = None) -> FastAPI:
    cfg = settings or Settings.from_env()
    allowed_networks = parse_allowed_networks(cfg.allowed_ingest_ips)
    trusted_proxy_networks = parse_allowed_networks(cfg.trusted_proxies)
    db = WatchdogDB(cfg.db_path)
    if cfg.enable_wan_probe:
        db.active_wan_probe_targets = tuple(
            f"{host}:{port}"
            for host, port in _parse_probe_targets(cfg.wan_probe_targets)
        )
    if cfg.enable_service_checks:
        db.active_service_checks = parse_service_checks(cfg.service_checks)
        db.service_check_interval_seconds = max(
            MIN_INTERVAL_SECONDS, int(cfg.service_check_interval_seconds)
        )
        if not db.active_service_checks:
            logger.warning(
                "Service checks are enabled, but WATCHDOG_SERVICE_CHECKS has no "
                "valid entry; nothing will be checked."
            )
    explain_nonces = ExplainNonceStore()
    collector_stats = CollectorStats()
    collector_stats.seed_from_db(db)
    admin_sessions = AdminSessionStore(db=db, admin_token=cfg.admin_token)
    login_limiter = LoginRateLimiter(trusted_proxies=trusted_proxy_networks)
    pairing_codes = PairingCodeStore(admin_sessions)
    release_checker = OpenWrtReleaseChecker(
        enabled=cfg.enable_release_check,
        cache_ttl_seconds=cfg.release_check_cache_ttl_seconds,
    )
    read_cache = SingleFlightTTLCache(ttl_seconds=cfg.read_cache_ttl_seconds)
    sse_hub = SSEHub(
        max_clients=cfg.max_sse_clients,
        heartbeat_seconds=cfg.sse_heartbeat_seconds,
        min_interval_seconds=cfg.sse_min_event_interval_seconds,
    )

    ingest_tls = IngestTLSServer(
        cfg.ingest_host,
        cfg.ingest_tls_port,
        cfg.db_path.parent,
        on_reject=lambda reason: collector_stats.upload_ports.rejected("https", reason),
    )

    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        transport: asyncio.BaseTransport | None = None
        prune_task: asyncio.Task[None] | None = None
        dns_history_task: asyncio.Task[None] | None = None
        syslog_worker_task: asyncio.Task[None] | None = None
        wan_probe_task: asyncio.Task[None] | None = None
        service_check_task: asyncio.Task[None] | None = None
        release_check_task: asyncio.Task[None] | None = None
        ingest_server: uvicorn.Server | None = None
        ingest_task: asyncio.Task[None] | None = None

        async def _cleanup_sessions() -> None:
            try:
                if cfg.admin_token:
                    await asyncio.to_thread(admin_sessions.cleanup)
                else:
                    # Turning sign-in off ends every session, so turning it on
                    # again always starts with none.
                    await asyncio.to_thread(admin_sessions.revoke_all)
            except Exception:
                logger.exception("Failed to clean up dashboard sessions")

        async def _prune_once() -> None:
            try:
                deleted = await asyncio.to_thread(
                    db.prune_old_records, cfg.retention_days
                )
                if deleted:
                    _app.state.read_cache.clear()
                    logger.info(
                        "Pruned %d dns_queries older than %d days",
                        deleted,
                        cfg.retention_days,
                    )
                else:
                    _app.state.read_cache.invalidate(CACHE_KEY_OVERVIEW)
            except Exception:
                logger.exception("Failed to prune old records")

        async def _dns_history() -> None:
            try:
                await asyncio.to_thread(db.upgrade_rcode_index)
            except Exception:
                logger.exception(
                    "Failed to upgrade a DNS index; the next start retries"
                )
            try:
                await asyncio.to_thread(db.delete_unmarked_counts)
            except Exception:
                logger.exception(
                    "Failed to delete old DNS counts; the next start retries"
                )
            while True:
                try:
                    await asyncio.to_thread(db.count_dns_hours)
                except Exception:
                    logger.exception("Failed to count DNS history; retrying")
                await asyncio.sleep(COUNT_INTERVAL_SECONDS)

        async def _maintenance() -> None:
            while cfg.prune_interval_seconds > 0:
                await asyncio.sleep(cfg.prune_interval_seconds)
                await _prune_once()
                await _cleanup_sessions()

        await _cleanup_sessions()
        await _prune_once()  # Without a retention period, only the original DNS lines
        prune_task = asyncio.create_task(_maintenance())
        dns_history_task = asyncio.create_task(_dns_history())

        if cfg.plain_ingest_problem:
            logger.error("%s", cfg.plain_ingest_problem)
        if not cfg.plain_ingest:
            logger.info("The plain upload ports (HTTP and UDP logs) are closed.")

        if cfg.enable_syslog and cfg.plain_ingest:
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
                            webhook_format=cfg.webhook_format,
                            stats=collector_stats,
                            syslog_tz=cfg.syslog_tz,
                            sse_hub=_app.state.sse_hub,
                            read_cache=_app.state.read_cache,
                        )
                    except Exception:
                        logger.exception("Failed to ingest queued syslog batch")

            syslog_worker_task = asyncio.create_task(_syslog_worker())
            try:
                transport, _ = await loop.create_datagram_endpoint(
                    lambda: SyslogUDPProtocol(
                        db,
                        webhook_url=cfg.webhook_url,
                        webhook_format=cfg.webhook_format,
                        allowed_networks=allowed_networks,
                        queue=syslog_queue,
                        stats=collector_stats,
                        syslog_tz=cfg.syslog_tz,
                        sse_hub=_app.state.sse_hub,
                        read_cache=_app.state.read_cache,
                        require_allowlist=cfg.require_ingest_allowlist,
                        max_per_sec=cfg.syslog_max_per_sec,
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

        if cfg.enable_wan_probe:
            probe_targets = _parse_probe_targets(cfg.wan_probe_targets)
            probe_interval = max(10, int(cfg.wan_probe_interval_seconds))
            dns_port_targets = [
                f"{h}:{p}" for h, p in probe_targets if p in DNS_PROBE_PORTS
            ]
            if dns_port_targets:
                logger.warning(
                    "WAN probe target(s) %s use DNS port 53 or 853. A router that "
                    "enforces its own DNS answers or rejects these itself, so latency "
                    "and outage detection can be wrong. Use non-DNS targets on port "
                    "443 in WATCHDOG_WAN_PROBE_TARGETS.",
                    ", ".join(dns_port_targets),
                )

            async def _wan_probe_loop() -> None:
                try:
                    from app.wan_probe import (
                        SLEEP_RESUME_GRACE_SECONDS,
                        SLEEP_RESUME_JUMP_THRESHOLD_S,
                        WanOutageTracker,
                        probe_wan_once,
                    )
                except ImportError:
                    logger.warning(
                        "WAN probe enabled but app.wan_probe module is unavailable"
                    )
                    return
                outage_tracker = await asyncio.to_thread(
                    WanOutageTracker,
                    db,
                    probe_interval_seconds=probe_interval,
                )
                _app.state.wan_outage_tracker = outage_tracker
                while True:
                    try:
                        wall_before_probe = time.time()
                        mono_before_probe = time.monotonic()
                        results = await asyncio.to_thread(
                            probe_wan_once, probe_targets
                        )
                        probe_wall_jump = (time.time() - wall_before_probe) - (
                            time.monotonic() - mono_before_probe
                        )
                        if probe_wall_jump > SLEEP_RESUME_JUMP_THRESHOLD_S:
                            logger.info(
                                "Detected host sleep/resume during WAN probe (%.0fs jump); delaying %.0fs for network settle",
                                probe_wall_jump,
                                SLEEP_RESUME_GRACE_SECONDS,
                            )
                            await asyncio.to_thread(
                                outage_tracker.on_sleep_resume,
                                grace_seconds=SLEEP_RESUME_GRACE_SECONDS,
                            )
                            await asyncio.sleep(SLEEP_RESUME_GRACE_SECONDS)
                            continue
                        if results:
                            await asyncio.to_thread(db.insert_wan_probes, results)
                            await asyncio.to_thread(
                                process_wan_probe_sweep,
                                db,
                                outage_tracker,
                                results,
                                webhook_url=cfg.webhook_url,
                                webhook_format=cfg.webhook_format,
                                sse_hub=_app.state.sse_hub,
                                read_cache=_app.state.read_cache,
                            )
                    except asyncio.CancelledError:
                        raise
                    except Exception:
                        logger.debug("WAN probe iteration failed", exc_info=True)
                    wall_before = time.time()
                    mono_before = time.monotonic()
                    await asyncio.sleep(probe_interval)
                    # Detect ThinkPad suspend/resume wall-clock jumps and let Wi-Fi/DHCP settle
                    wall_jump = (time.time() - wall_before) - (
                        time.monotonic() - mono_before
                    )
                    if wall_jump > SLEEP_RESUME_JUMP_THRESHOLD_S:
                        logger.info(
                            "Detected host sleep/resume (%.0fs jump); delaying WAN probe %.0fs for network settle",
                            wall_jump,
                            SLEEP_RESUME_GRACE_SECONDS,
                        )
                        await asyncio.to_thread(
                            outage_tracker.on_sleep_resume,
                            grace_seconds=SLEEP_RESUME_GRACE_SECONDS,
                        )
                        await asyncio.sleep(SLEEP_RESUME_GRACE_SECONDS)

            wan_probe_task = asyncio.create_task(_wan_probe_loop())
            logger.info(
                "Started WAN availability probe every %ds against %s",
                probe_interval,
                ", ".join(f"{h}:{p}" for h, p in probe_targets),
            )

        if db.active_service_checks:
            service_check_task = asyncio.create_task(
                run_service_check_loop(
                    db,
                    db.active_service_checks,
                    db.service_check_interval_seconds,
                    on_saved=lambda: _app.state.sse_hub.publish(
                        "telemetry", reason="service_checks"
                    ),
                )
            )
            logger.info(
                "Started service checks every %ds against %s",
                db.service_check_interval_seconds,
                ", ".join(host for _, host in db.active_service_checks),
            )

        if cfg.enable_release_check:

            def _check_release() -> None:
                latest = db.get_recent_router_snapshots(limit=1)
                if not latest:
                    return
                evaluate_openwrt_update(
                    db,
                    _app.state.release_checker.check(latest[0].get("openwrt_version")),
                    router_name=str(latest[0].get("router_name") or ""),
                    webhook_url=cfg.webhook_url,
                    webhook_format=cfg.webhook_format,
                    sse_hub=_app.state.sse_hub,
                    read_cache=_app.state.read_cache,
                )

            async def _release_check_loop() -> None:
                while True:
                    try:
                        await asyncio.to_thread(_check_release)
                    except Exception:
                        logger.exception("OpenWrt release check failed")
                    await asyncio.sleep(RELEASE_CHECK_INTERVAL_SECONDS)

            release_check_task = asyncio.create_task(_release_check_loop())

        def _ingest_app(port: str) -> FastAPI:
            return create_ingest_app(
                db,
                cfg,
                allowed_networks,
                collector_stats=collector_stats,
                read_cache=_app.state.read_cache,
                sse_hub=_app.state.sse_hub,
                port=port,
            )

        if cfg.ingest_port > 0 and cfg.plain_ingest:
            ingest_config = uvicorn.Config(
                _ingest_app("http"),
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

        if cfg.ingest_tls_port > 0:
            # Plain ingest gets its port first: failing to bind it stops the process.
            while ingest_task and not (ingest_task.done() or ingest_server.started):
                await asyncio.sleep(0.01)
            await ingest_tls.start(_ingest_app("https"))
        if not cfg.plain_ingest and ingest_tls.status != "on":
            # Keep the dashboard, which also says this, but never reopen the plain ports.
            logger.error(
                "The router cannot send anything: the plain upload ports are closed and "
                "the encrypted one is not working. Fix it, or open the plain ports with "
                "WATCHDOG_PLAIN_INGEST=1."
            )

        yield
        _app.state.sse_hub.shutdown()
        if wan_probe_task is not None:
            wan_probe_task.cancel()
            try:
                await wan_probe_task
            except asyncio.CancelledError:
                pass
        if service_check_task is not None:
            service_check_task.cancel()
            try:
                await service_check_task
            except asyncio.CancelledError:
                pass
        if release_check_task is not None:
            release_check_task.cancel()
            try:
                await release_check_task
            except asyncio.CancelledError:
                pass
        if ingest_server is not None:
            ingest_server.should_exit = True
        await ingest_tls.stop()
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
        for task in (prune_task, dns_history_task):
            if task is not None:
                task.cancel()
                try:
                    await task
                except asyncio.CancelledError:
                    pass
        db.close()

    app = FastAPI(
        title="OpenWrt Network Watchdog",
        version=__version__,
        lifespan=lifespan,
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
    )
    app.state.db = db
    app.state.settings = cfg
    app.state.collector_stats = collector_stats
    app.state.release_checker = release_checker
    app.state.read_cache = read_cache
    app.state.sse_hub = sse_hub

    ctx = RouteContext(
        app=app,
        db=db,
        cfg=cfg,
        collector_stats=collector_stats,
        admin_sessions=admin_sessions,
        login_limiter=login_limiter,
        pairing_codes=pairing_codes,
        explain_nonces=explain_nonces,
        ingest_tls=ingest_tls,
        allowed_networks=allowed_networks,
        trusted_proxy_networks=trusted_proxy_networks,
    )

    # Added first, so it runs innermost (see its docstring).
    app.add_middleware(SelectiveGZipMiddleware)

    @app.middleware("http")
    async def add_security_headers(request: Request, call_next):
        response = await call_next(request)
        for header_name, header_val in _SECURITY_HEADERS.items():
            response.headers.setdefault(header_name, header_val)
        renewal = getattr(request.state, "renew_admin_session", None)
        if renewal is not None:
            ctx.set_session_cookie(request, response, *renewal)
            response.headers.setdefault("Cache-Control", "no-store")
        return response

    if cfg.cors_origins:
        app.add_middleware(
            CORSMiddleware,
            allow_origins=list(cfg.cors_origins),
            allow_credentials=False,
            allow_methods=["GET", "POST", "PATCH", "DELETE", "OPTIONS"],
            allow_headers=[
                "Authorization",
                "Content-Type",
                "X-Requested-With",
                "X-Watchdog-Token",
            ],
        )

    for router in (
        create_router_status_router(ctx),
        create_auth_router(ctx),
        create_settings_router(ctx),
        create_dns_router(ctx),
        create_alerts_router(ctx),
        create_devices_router(ctx),
    ):
        _mount_router(app, router)

    if cfg.plain_ingest:
        for router in create_ingest_routers(
            ctx.guard_ingest,
            db,
            cfg,
            collector_stats=collector_stats,
            get_sse_hub=lambda: app.state.sse_hub,
            get_read_cache=lambda: app.state.read_cache,
            get_log_batch_wait_seconds=lambda: LOG_BATCH_WAIT_SECONDS,
        ):
            app.include_router(router)

    app.include_router(
        create_mcp_router(
            db=db,
            cfg=cfg,
            collector_stats=collector_stats,
            release_checker=release_checker,
        )
    )

    # Serve built React frontend if present (Podman / production build)
    if cfg.frontend_dist.exists():
        dist_root = cfg.frontend_dist.resolve()
        assets_dir = dist_root / "assets"
        if assets_dir.exists():
            app.mount(
                "/assets", HashedAssetFiles(directory=str(assets_dir)), name="assets"
            )

        @app.get("/{full_path:path}")
        def serve_spa(full_path: str):
            if (
                full_path.startswith("/")
                or "\\" in full_path
                or "\x00" in full_path
                or full_path.split("/", 1)[0] in _NOT_DASHBOARD_PATHS
            ):
                raise HTTPException(status_code=404, detail="Not found")
            if full_path:
                try:
                    candidate = (dist_root / full_path).resolve()
                except (OSError, ValueError):
                    raise HTTPException(status_code=404, detail="Not found")
                if not candidate.is_relative_to(dist_root):
                    raise HTTPException(status_code=404, detail="Not found")
                if candidate.is_file() and candidate != dist_root / "index.html":
                    if candidate == dist_root / "sw.js":
                        return FileResponse(
                            candidate,
                            media_type="application/javascript",
                            headers={
                                "Cache-Control": "no-cache",
                                "Service-Worker-Allowed": "/",
                            },
                        )
                    return FileResponse(candidate)
            # Revalidate the shell so clients pick up new asset/icon URLs after a deploy.
            return FileResponse(
                dist_root / "index.html", headers={"Cache-Control": "no-cache"}
            )

    return app


app = create_app()
