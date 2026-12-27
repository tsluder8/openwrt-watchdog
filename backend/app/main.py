from __future__ import annotations

import asyncio
import csv
import io
import json
import logging
import sqlite3
import time
import urllib.parse
from collections.abc import Callable
from contextlib import asynccontextmanager
from typing import Annotated, Any

import uvicorn
from fastapi import APIRouter, Body, Depends, FastAPI, HTTPException, Query, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, PlainTextResponse, Response, StreamingResponse
from pydantic import BaseModel, Field, ValidationError

from app.cache import SingleFlightTTLCache
from app.config import Settings
from app.db import WatchdogDB
from app.enrichment import OpenWrtReleaseChecker
from app.explain import (
    attach_uri_nonce,
    build_alert_prompt,
    build_alerts_batch_prompt,
    build_device_prompt,
    build_log_prompt,
    build_slice_prompt,
)
from app.http_delivery import HashedAssetFiles, SelectiveGZipMiddleware
from app.ingest import (
    CollectorStats,
    SyslogUDPProtocol,
    ingest_dhcp_leases,
    ingest_router_telemetry,
    ingest_syslog_lines,
)
from app.ingest_http import ingest_router
from app.log_batches import MAX_ENTRIES, TooManyEntriesError, ingest_log_batch
from app.mcp import create_mcp_router, is_mcp_enabled
from app.pairing import (
    InvalidPairingCode,
    PairingCodeStore,
    TooManyPairingAttempts,
    phone_addresses,
)
from app.rules import (
    RULE_CATEGORIES,
    VALID_NOTIFY_CATEGORIES,
    VALID_NOTIFY_LEVELS,
    VALID_WEBHOOK_FORMATS,
    evaluate_openwrt_update,
    process_wan_probe_sweep,
    send_test_webhook,
)
from app.security import (
    ADMIN_SESSION_COOKIE,
    AdminSessionStore,
    ExplainNonceStore,
    IPNetwork,
    LoginRateLimiter,
    enforce_admin_access,
    enforce_csrf_protection,
    enforce_ingest_access,
    extract_auth_token,
    is_admin_authenticated,
    is_https_request,
    parse_allowed_networks,
    validate_webhook_url,
    verify_secret,
)
from app.service_checks import (
    MIN_INTERVAL_SECONDS,
    parse_service_checks,
    run_service_check_loop,
)
from app.simulator import run_simulation
from app.sse import (
    EVENT_ALERT,
    EVENT_LEASES,
    EVENT_TELEMETRY,
    SSE_RESPONSE_HEADERS,
    SSECapacityError,
    SSEHub,
)
from app.wan_probe import DEFAULT_WAN_PROBE_TARGETS, DNS_PROBE_PORTS
from app.webpush import (
    VALID_PUSH_NOTIFY_LEVELS,
    build_test_push_payload,
    get_vapid_keypair_for_db,
    infer_subscription_label,
    sanitize_subscription_for_api,
    send_push_notifications,
    validate_push_endpoint,
    validate_subscription_keys,
)
from app.tls import IngestTLSServer
from app.version import __version__

logger = logging.getLogger(__name__)

# Only how often to compare versions. The release list itself is cached for a day.
RELEASE_CHECK_INTERVAL_SECONDS = 300
# How often to look for finished or changed hours of DNS history to count.
COUNT_INTERVAL_SECONDS = 60

MAX_TELEMETRY_PAYLOAD_BYTES = 1_048_576
# Leases may hold 512,000 characters, which JSON escaping can grow to about 3 MB.
MAX_LEASES_PAYLOAD_BYTES = 4 * 1_048_576
MAX_SYSLOG_PAYLOAD_BYTES = 4 * 1_048_576
MAX_LOG_BATCH_BYTES = 4 * 1_048_576
# How long a batch waits for the one before it.
LOG_BATCH_WAIT_SECONDS = 4.0

# Cache keys/prefixes for expensive read-only SQLite aggregation endpoints.
# Admin mutations, maintenance prunes, and low-frequency HTTP ingest endpoints
# explicitly invalidate affected keys; high-frequency UDP syslog and background
# WAN probe sweeps intentionally rely on the short TTL to avoid cache thrashing.
CACHE_KEY_OVERVIEW = "overview"
CACHE_PREFIX_TIMELINE = "timeline:"
CACHE_PREFIX_ANALYTICS = "analytics:"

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


class AckAllPayload(BaseModel):
    severity: str | None = Field(
        default=None, pattern="^(all|normal|worth_a_look|suspicious)$"
    )
    rule_id: str | None = Field(
        default=None, min_length=1, max_length=64, pattern=r"^[a-zA-Z0-9_.:-]+$"
    )
    client_mac: str | None = Field(
        default=None, min_length=1, max_length=64, pattern=r"^[0-9a-fA-F:.-]+$"
    )
    older_than_hours: float | None = Field(default=None, gt=0, le=8760)


class SettingsPatchPayload(BaseModel):
    new_domain_burst_threshold: int | None = Field(default=None, ge=1, le=1000)
    new_domain_burst_suspicious: int | None = Field(default=None, ge=1, le=2000)
    query_spike_floor: int | None = Field(default=None, ge=5, le=100_000)
    query_spike_multiplier: float | None = Field(default=None, ge=1.1, le=100.0)
    nxdomain_burst_threshold: int | None = Field(default=None, ge=1, le=5000)
    servfail_spike_threshold: int | None = Field(default=None, ge=1, le=5000)
    dns_tunneling_subdomains: int | None = Field(default=None, ge=3, le=500)
    dns_tunneling_txt_burst: int | None = Field(default=None, ge=3, le=2000)
    wifi_auth_failure_threshold: int | None = Field(default=None, ge=1, le=500)
    wan_down_consecutive_sweeps: int | None = Field(default=None, ge=1, le=20)
    router_high_temp_warn_c: float | None = Field(default=None, ge=30.0, le=120.0)
    router_high_temp_suspicious_c: float | None = Field(default=None, ge=30.0, le=130.0)
    router_min_free_mem_pct: float | None = Field(default=None, ge=1.0, le=95.0)
    router_health_sustained_samples: int | None = Field(default=None, ge=1, le=20)
    weak_wifi_signal_dbm: int | None = Field(default=None, ge=-100, le=-30)
    weak_wifi_sustained_samples: int | None = Field(default=None, ge=1, le=20)
    learning_mode_hours: int | None = Field(default=None, ge=0, le=168)
    alert_rollup_window_hours: int | None = Field(default=None, ge=1, le=168)
    alert_auto_expire_hours: int | None = Field(default=None, ge=0, le=720)
    doh_canary_alerts_enabled: bool | None = None
    webhook_url: str | None = Field(default=None, max_length=512)
    webhook_format: str | None = Field(
        default=None, pattern="^(|generic|ntfy|discord|slack)$"
    )
    notify_level: str | None = Field(default=None, pattern="^(none|urgent|all)$")
    notify_categories: dict[str, str] | None = None
    notify_rules: dict[str, str] | None = None
    push_notify_level: str | None = Field(default=None, pattern="^(none|urgent|all)$")


class PushSubscriptionKeysPayload(BaseModel):
    p256dh: str = Field(..., min_length=16, max_length=256)
    auth: str = Field(..., min_length=8, max_length=128)


class PushSubscribePayload(BaseModel):
    endpoint: str = Field(..., min_length=12, max_length=2048)
    keys: PushSubscriptionKeysPayload
    label: str = Field(default="", max_length=120)


class PushUnsubscribePayload(BaseModel):
    endpoint: str | None = Field(default=None, max_length=2048)
    id: int | None = Field(default=None, ge=1)


class PushTestPayload(BaseModel):
    endpoint: str | None = Field(default=None, max_length=2048)


class WebhookTestPayload(BaseModel):
    webhook_url: str | None = Field(default=None, max_length=512)
    webhook_format: str | None = Field(
        default=None, pattern="^(|generic|ntfy|discord|slack)$"
    )


class AlertsExplainPayload(BaseModel):
    status: str = Field(default="open", pattern="^(open|acknowledged|all)$")
    severity: str = Field(
        default="all", pattern="^(all|normal|worth_a_look|suspicious)$"
    )
    rule_id: str | None = Field(default=None, max_length=64)
    limit: int = Field(default=200, ge=1, le=500)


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


class AdminLoginPayload(BaseModel):
    token: str = Field(..., min_length=1, max_length=512)
    stay_signed_in: bool = False


class PairingRedeemPayload(BaseModel):
    code: str = Field(..., min_length=1, max_length=64)
    stay_signed_in: bool = False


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


def _sanitize_csv_cell(value: Any) -> str:
    text = "" if value is None else str(value)
    if text and (
        text[0] in ("=", "+", "-", "@", "\t", "\r")
        or text.lstrip().startswith(("=", "+", "-", "@"))
    ):
        return "'" + text
    return text


async def _parse_telemetry(request: Request) -> TelemetryPayload:
    raw = await request.body()  # Already read and size-checked by ingest_router()
    try:
        data = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise HTTPException(status_code=400, detail=f"Invalid JSON: {exc}") from exc
    if not isinstance(data, dict):
        raise HTTPException(status_code=422, detail="Telemetry payload must be a JSON object")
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
    sse_hub: SSEHub | None,
    read_cache: SingleFlightTTLCache | None,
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
        deadline = time.monotonic() + LOG_BATCH_WAIT_SECONDS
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
                        sse_hub=sse_hub,
                        read_cache=read_cache,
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

    leases_router = ingest_router(
        _guard_ingest, max_body_bytes=MAX_LEASES_PAYLOAD_BYTES, label="Leases", observe=_observe
    )

    @leases_router.post("/api/ingest/leases")
    def ingest_leases_only(body: LeasesPayload) -> dict[str, Any]:
        return ingest_dhcp_leases(
            db,
            body.content,
            webhook_url=cfg.webhook_url,
            webhook_format=cfg.webhook_format,
            stats=collector_stats,
            sse_hub=sse_hub,
            read_cache=read_cache,
        )

    syslog_router = ingest_router(
        _guard_ingest, max_body_bytes=MAX_SYSLOG_PAYLOAD_BYTES, label="Syslog", observe=_observe
    )

    @syslog_router.post("/api/ingest/syslog")
    def ingest_syslog_only(body: SyslogPayload) -> dict[str, Any]:
        res = ingest_syslog_lines(
            db,
            body.lines,
            webhook_url=cfg.webhook_url,
            webhook_format=cfg.webhook_format,
            stats=collector_stats,
            syslog_tz=cfg.syslog_tz,
            sse_hub=sse_hub,
            read_cache=read_cache,
        )
        if read_cache is not None:
            read_cache.clear()
        return res

    telemetry_router = ingest_router(
        _guard_ingest, max_body_bytes=MAX_TELEMETRY_PAYLOAD_BYTES, label="Telemetry", observe=_observe
    )

    @telemetry_router.post("/api/ingest/telemetry")
    async def ingest_telemetry_only(request: Request) -> dict[str, Any]:
        payload = await _parse_telemetry(request)
        return await asyncio.to_thread(
            ingest_router_telemetry,
            db,
            payload.model_dump(exclude_none=True),
            webhook_url=cfg.webhook_url,
            webhook_format=cfg.webhook_format,
            stats=collector_stats,
            sse_hub=sse_hub,
            read_cache=read_cache,
        )

    logs_router = _log_batch_router(
        _guard_ingest,
        db,
        cfg,
        collector_stats=collector_stats,
        sse_hub=sse_hub,
        read_cache=read_cache,
        observe=_observe,
    )

    for router in (leases_router, syslog_router, telemetry_router, logs_router):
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

    def _guard_admin(request: Request) -> None:
        enforce_csrf_protection(request, allowed_origins=cfg.cors_origins)
        enforce_admin_access(
            request, admin_token=cfg.admin_token, session_store=admin_sessions
        )

    def _guard_browser_session(request: Request) -> str:
        """Return the session ID of a signed-in browser. Refuses API clients.

        A device code ends with the session that made it. A bearer token has no
        session, and whoever holds it can sign in without a code.
        """
        _guard_admin(request)
        if not cfg.admin_token:
            raise HTTPException(
                status_code=403,
                detail="Adding a device is only possible when sign-in is on.",
            )
        if extract_auth_token(request):
            raise HTTPException(
                status_code=403,
                detail="Adding a device needs a signed-in browser, not an API token.",
            )
        return request.cookies.get(ADMIN_SESSION_COOKIE, "").strip()

    def _set_session_cookie(
        request: Request, response: Response, session_id: str, max_age: int
    ) -> None:
        response.set_cookie(
            key=ADMIN_SESSION_COOKIE,
            value=session_id,
            max_age=max_age,
            path="/api",
            httponly=True,
            samesite="strict",
            secure=is_https_request(request, trusted_proxies=trusted_proxy_networks),
        )

    def _delete_session_cookie(request: Request, response: Response) -> None:
        response.delete_cookie(
            key=ADMIN_SESSION_COOKIE,
            path="/api",
            httponly=True,
            samesite="strict",
            secure=is_https_request(request, trusted_proxies=trusted_proxy_networks),
        )

    def _end_session(session_id: str) -> None:
        admin_sessions.revoke(session_id)
        app.state.sse_hub.disconnect_session(session_id)

    def _guard_ingest(request: Request) -> None:
        enforce_ingest_access(
            request,
            ingest_token=cfg.ingest_token,
            allowed_networks=allowed_networks,
            require_token=False,
            allow_unauthenticated=cfg.allow_unauthenticated_ingest,
            require_allowlist=cfg.require_ingest_allowlist,
        )

    def _with_nonce(payload: dict[str, Any]) -> dict[str, Any]:
        kind = str(payload["kind"])
        target = "filtered" if kind == "slice" else str(payload["target"])
        nonce = explain_nonces.issue(kind, target, payload)
        return attach_uri_nonce(payload, nonce)

    def _effective_settings() -> dict[str, Any]:
        current = db.get_settings()
        if not current.get("webhook_url") and cfg.webhook_url:
            current["webhook_url"] = cfg.webhook_url
        if not current.get("webhook_format"):
            current["webhook_format"] = cfg.webhook_format
        current["env_webhook_configured"] = bool(cfg.webhook_url)
        current["allow_private_webhooks"] = cfg.allow_private_webhooks
        return current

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
                logger.exception("Failed to upgrade a DNS index; the next start retries")
            try:
                await asyncio.to_thread(db.delete_unmarked_counts)
            except Exception:
                logger.exception("Failed to delete old DNS counts; the next start retries")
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

    # Added first, so it runs innermost (see its docstring).
    app.add_middleware(SelectiveGZipMiddleware)

    @app.middleware("http")
    async def add_security_headers(request: Request, call_next):
        response = await call_next(request)
        for header_name, header_val in _SECURITY_HEADERS.items():
            response.headers.setdefault(header_name, header_val)
        renewal = getattr(request.state, "renew_admin_session", None)
        if renewal is not None:
            _set_session_cookie(request, response, *renewal)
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

    @app.get("/api/health")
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

    @app.get("/api/auth/session")
    def auth_session(request: Request, response: Response) -> dict[str, bool]:
        response.headers["Cache-Control"] = "no-store"
        return {
            "admin_auth_enabled": bool(cfg.admin_token),
            "authenticated": is_admin_authenticated(
                request, admin_token=cfg.admin_token, session_store=admin_sessions
            ),
        }

    @app.post("/api/auth/login")
    def auth_login(
        body: AdminLoginPayload, request: Request, response: Response
    ) -> dict[str, bool]:
        response.headers["Cache-Control"] = "no-store"
        enforce_csrf_protection(request, allowed_origins=cfg.cors_origins)
        if not cfg.admin_token:
            return {"admin_auth_enabled": False, "authenticated": True}

        client_key = login_limiter.client_key_for_request(request)
        if login_limiter.is_limited(client_key):
            raise HTTPException(
                status_code=429,
                detail="Too many failed login attempts. Try again shortly.",
            )

        if not verify_secret(body.token.strip(), cfg.admin_token):
            login_limiter.record_failure(client_key)
            raise HTTPException(
                status_code=401,
                detail="Invalid admin token",
                headers={"WWW-Authenticate": "Bearer"},
            )

        login_limiter.reset(client_key)
        existing_session = request.cookies.get(ADMIN_SESSION_COOKIE, "").strip()
        if existing_session:
            _end_session(existing_session)
        session_id, max_age = admin_sessions.issue(persistent=body.stay_signed_in)
        _set_session_cookie(request, response, session_id, max_age)
        return {"admin_auth_enabled": True, "authenticated": True}

    @app.post("/api/auth/logout")
    def auth_logout(request: Request, response: Response) -> dict[str, bool]:
        response.headers["Cache-Control"] = "no-store"
        enforce_csrf_protection(request, allowed_origins=cfg.cors_origins)
        if not request.headers.get("x-requested-with", "").strip():
            raise HTTPException(
                status_code=403,
                detail="Missing X-Requested-With header for logout request",
            )
        existing_session = request.cookies.get(ADMIN_SESSION_COOKIE, "").strip()
        if existing_session:
            _end_session(existing_session)
        _delete_session_cookie(request, response)
        return {
            "admin_auth_enabled": bool(cfg.admin_token),
            "authenticated": not bool(cfg.admin_token),
        }

    @app.post("/api/auth/logout-all", dependencies=[Depends(_guard_admin)])
    def auth_logout_all(request: Request, response: Response) -> dict[str, bool]:
        response.headers["Cache-Control"] = "no-store"
        admin_sessions.revoke_all()
        app.state.sse_hub.disconnect_all_sessions()
        # The access check may have just extended the session that ends here.
        request.state.renew_admin_session = None
        _delete_session_cookie(request, response)
        logger.info("Signed out all dashboard sessions")
        return {
            "admin_auth_enabled": bool(cfg.admin_token),
            "authenticated": not bool(cfg.admin_token),
        }

    @app.get("/api/auth/pairing")
    def pairing_options(
        response: Response, _session_id: str = Depends(_guard_browser_session)
    ) -> dict[str, list[str]]:
        response.headers["Cache-Control"] = "no-store"
        return {"addresses": phone_addresses(cfg.cors_origins)}

    @app.post("/api/auth/pairing")
    def pairing_create(
        response: Response, session_id: str = Depends(_guard_browser_session)
    ) -> dict[str, Any]:
        response.headers["Cache-Control"] = "no-store"
        code_id, code, expires_in = pairing_codes.create(session_id)
        return {"id": code_id, "code": code, "expires_in": expires_in}

    @app.post("/api/auth/pairing/redeem")
    def pairing_redeem(
        body: PairingRedeemPayload, request: Request, response: Response
    ) -> dict[str, bool]:
        response.headers["Cache-Control"] = "no-store"
        enforce_csrf_protection(request, allowed_origins=cfg.cors_origins)
        if not request.headers.get("x-requested-with", "").strip():
            raise HTTPException(
                status_code=403,
                detail="Missing X-Requested-With header for sign-in request",
            )
        if not cfg.admin_token:
            return {"admin_auth_enabled": False, "authenticated": True}
        # Never replace a working sign-in, whoever sent the link.
        if admin_sessions.is_active(
            request.cookies.get(ADMIN_SESSION_COOKIE, "").strip()
        ):
            raise HTTPException(
                status_code=409, detail="This browser is already signed in."
            )
        try:
            session_id, max_age = pairing_codes.redeem(
                body.code,
                client=login_limiter.client_key_for_request(request),
                persistent=body.stay_signed_in,
            )
        except TooManyPairingAttempts:
            raise HTTPException(
                status_code=429,
                detail="Too many wrong codes. Make a new code on the signed-in device.",
            ) from None
        except InvalidPairingCode:
            raise HTTPException(
                status_code=401,
                detail=(
                    "This code does not work. It may be mistyped, expired, or "
                    "already used."
                ),
            ) from None
        _set_session_cookie(request, response, session_id, max_age)
        return {"admin_auth_enabled": True, "authenticated": True}

    @app.get("/api/auth/pairing/{code_id}")
    def pairing_status(
        code_id: str,
        response: Response,
        session_id: str = Depends(_guard_browser_session),
    ) -> dict[str, Any]:
        response.headers["Cache-Control"] = "no-store"
        state, expires_in = pairing_codes.status(code_id, session_id)
        return {"state": state, "expires_in": expires_in}

    @app.delete("/api/auth/pairing/{code_id}")
    def pairing_cancel(
        code_id: str,
        response: Response,
        session_id: str = Depends(_guard_browser_session),
    ) -> dict[str, bool]:
        response.headers["Cache-Control"] = "no-store"
        pairing_codes.cancel(code_id, session_id)
        return {"cancelled": True}

    @app.get("/api/stream", dependencies=[Depends(_guard_admin)])
    async def event_stream(request: Request) -> StreamingResponse:
        # Bind the stream to the cookie only when the cookie is what granted access.
        session_id: str | None = None
        if cfg.admin_token and not extract_auth_token(request):
            session_id = request.cookies.get(ADMIN_SESSION_COOKIE, "").strip()
        try:
            subscriber = app.state.sse_hub.subscribe(
                session_id=session_id,
                is_session_active=(
                    None
                    if session_id is None
                    else lambda: admin_sessions.is_active(session_id)
                ),
            )
        except SSECapacityError as exc:
            raise HTTPException(
                status_code=503,
                detail=str(exc),
                headers={"Retry-After": "10"},
            ) from exc
        return StreamingResponse(
            subscriber.iter_sse(request=request),
            media_type="text/event-stream",
            headers=dict(SSE_RESPONSE_HEADERS),
        )

    @app.get("/api/overview", dependencies=[Depends(_guard_admin)])
    def overview() -> dict[str, Any]:
        base = app.state.read_cache.get_or_load(CACHE_KEY_OVERVIEW, db.get_overview)
        snap = collector_stats.snapshot()
        return {
            **base,
            "collector_status": snap["collector_status"],
            "last_syslog_at": snap["last_syslog_at"],
            "last_lease_sync_at": snap["last_lease_sync_at"],
            "last_telemetry_at": snap["last_telemetry_at"],
            "db_size_bytes": db.get_db_size_bytes(),
        }

    @app.get("/api/timeline", dependencies=[Depends(_guard_admin)])
    def timeline(range: str = Query(default="24h", pattern="^(1h|24h|7d)$")) -> list[dict[str, Any]]:
        return app.state.read_cache.get_or_load(
            f"{CACHE_PREFIX_TIMELINE}{range}",
            lambda: db.get_timeline(range),
        )

    @app.get("/api/analytics", dependencies=[Depends(_guard_admin)])
    def analytics(range: str = Query(default="24h", pattern="^(1h|24h|7d)$")) -> dict[str, Any]:
        return app.state.read_cache.get_or_load(
            f"{CACHE_PREFIX_ANALYTICS}{range}",
            lambda: db.get_analytics(range),
        )

    @app.get("/api/alerts", dependencies=[Depends(_guard_admin)])
    def list_alerts(
        status: str = Query(default="open"),
        severity: str = Query(default="all"),
        limit: int = Query(default=100, ge=1, le=500),
    ) -> list[dict[str, Any]]:
        return db.list_alerts(status=status, severity=severity, limit=limit)

    @app.post("/api/alerts/ack-all", dependencies=[Depends(_guard_admin)])
    def acknowledge_all_alerts(
        severity: str | None = Query(
            default=None, pattern="^(all|normal|worth_a_look|suspicious)$"
        ),
        rule_id: str | None = Query(
            default=None, min_length=1, max_length=64, pattern=r"^[a-zA-Z0-9_.:-]+$"
        ),
        client_mac: str | None = Query(
            default=None, min_length=1, max_length=64, pattern=r"^[0-9a-fA-F:.-]+$"
        ),
        older_than_hours: float | None = Query(default=None, gt=0, le=8760),
        body: AckAllPayload | None = Body(default=None),
    ) -> dict[str, int]:
        eff_severity = severity or (body.severity if body else None)
        eff_rule_id = rule_id or (body.rule_id if body else None)
        eff_client_mac = client_mac or (body.client_mac if body else None)
        eff_older_than = (
            older_than_hours
            if older_than_hours is not None
            else (body.older_than_hours if body else None)
        )
        count = db.ack_all_alerts(
            severity=eff_severity,
            rule_id=eff_rule_id,
            client_mac=eff_client_mac,
            older_than_hours=eff_older_than,
        )
        if count > 0:
            app.state.read_cache.invalidate(CACHE_KEY_OVERVIEW)
            app.state.sse_hub.publish(EVENT_ALERT, reason="ack_all")
        return {"acknowledged": count}

    @app.post("/api/alerts/{alert_id}/ack", dependencies=[Depends(_guard_admin)])
    def acknowledge_alert(alert_id: int) -> dict[str, Any]:
        alert = db.set_alert_status(alert_id, "acknowledged")
        if alert is None:
            raise HTTPException(status_code=404, detail="Alert not found")
        app.state.read_cache.invalidate(CACHE_KEY_OVERVIEW)
        app.state.sse_hub.publish(EVENT_ALERT, reason="ack")
        return alert

    @app.post("/api/alerts/{alert_id}/reopen", dependencies=[Depends(_guard_admin)])
    def reopen_alert(alert_id: int) -> dict[str, Any]:
        alert = db.set_alert_status(alert_id, "open")
        if alert is None:
            raise HTTPException(status_code=404, detail="Alert not found")
        app.state.read_cache.invalidate(CACHE_KEY_OVERVIEW)
        app.state.sse_hub.publish(EVENT_ALERT, reason="reopen")
        return alert

    @app.post("/api/alerts/explain", dependencies=[Depends(_guard_admin)])
    def explain_alerts_batch(
        body: AlertsExplainPayload | None = None,
    ) -> dict[str, Any]:
        req = body or AlertsExplainPayload()
        payload = build_alerts_batch_prompt(
            db,
            cfg,
            status=req.status,
            severity=req.severity,
            rule_id=req.rule_id,
            limit=req.limit,
        )
        return _with_nonce(payload)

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
        rule = db.create_mute_rule(
            rule_id=body.rule_id,
            client_mac=body.client_mac,
            domain_suffix=body.domain_suffix,
            expires_hours=body.expires_hours,
            reason=body.reason,
        )
        app.state.read_cache.invalidate(CACHE_KEY_OVERVIEW)
        app.state.sse_hub.publish(EVENT_ALERT, reason="mute_created")
        return rule

    @app.delete("/api/mutes/{mute_id}", dependencies=[Depends(_guard_admin)])
    def delete_mute(mute_id: int) -> dict[str, bool]:
        ok = db.delete_mute_rule(mute_id)
        if not ok:
            raise HTTPException(status_code=404, detail="Mute rule not found")
        app.state.read_cache.invalidate(CACHE_KEY_OVERVIEW)
        app.state.sse_hub.publish(EVENT_ALERT, reason="mute_deleted")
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
        app.state.read_cache.invalidate(CACHE_KEY_OVERVIEW)
        app.state.read_cache.invalidate_prefix(CACHE_PREFIX_ANALYTICS)
        app.state.sse_hub.publish(EVENT_LEASES, reason="device_updated")
        return updated

    @app.delete("/api/devices/{mac}", dependencies=[Depends(_guard_admin)])
    def delete_device(mac: str) -> dict[str, Any]:
        ok = db.delete_device(mac)
        if not ok:
            raise HTTPException(status_code=404, detail="Device not found")
        app.state.read_cache.invalidate(CACHE_KEY_OVERVIEW)
        app.state.read_cache.invalidate_prefix(CACHE_PREFIX_ANALYTICS)
        app.state.sse_hub.publish(EVENT_LEASES, reason="device_deleted")
        return {"deleted": True, "mac": mac.strip().lower()}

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

    @app.get("/api/logs/paged", dependencies=[Depends(_guard_admin)])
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

    @app.get("/api/logs/export", dependencies=[Depends(_guard_admin)])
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

    @app.get("/api/logs/uploads", dependencies=[Depends(_guard_admin)])
    def log_uploads(hours: int = Query(default=24, ge=1, le=8760)) -> dict[str, Any]:
        return {
            **db.get_log_upload_status(hours=hours),
            "ports": collector_stats.upload_ports.snapshot(
                plain_open=cfg.plain_ingest, encrypted_status=ingest_tls.status
            ),
        }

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

    @app.get("/api/router/status", dependencies=[Depends(_guard_admin)])
    def router_status() -> dict[str, Any]:
        status = db.get_router_status()
        latest = status.get("latest")
        openwrt_version = (
            str(latest.get("openwrt_version") or "")
            if isinstance(latest, dict)
            else ""
        )
        status["release_status"] = app.state.release_checker.check(openwrt_version)
        return status

    @app.get("/api/wireguard/history", dependencies=[Depends(_guard_admin)])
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

    @app.get("/api/wifi", dependencies=[Depends(_guard_admin)])
    def wifi_status() -> dict[str, Any]:
        return db.list_wifi_status()

    @app.get("/api/settings", dependencies=[Depends(_guard_admin)])
    def get_settings() -> dict[str, Any]:
        return _effective_settings()

    @app.patch("/api/settings", dependencies=[Depends(_guard_admin)])
    def patch_settings(body: SettingsPatchPayload) -> dict[str, Any]:
        patch = body.model_dump(exclude_none=True)
        if "webhook_url" in patch:
            url = str(patch["webhook_url"]).strip()
            if url:
                try:
                    url = validate_webhook_url(
                        url, allow_private=cfg.allow_private_webhooks
                    )
                except ValueError as exc:
                    raise HTTPException(status_code=422, detail=str(exc)) from exc
            patch["webhook_url"] = url
        if "webhook_format" in patch:
            fmt = str(patch["webhook_format"]).strip().lower()
            if fmt and fmt not in VALID_WEBHOOK_FORMATS:
                raise HTTPException(
                    status_code=422,
                    detail="webhook_format must be generic, ntfy, discord, or slack",
                )
            patch["webhook_format"] = fmt
        if "notify_level" in patch:
            lvl = str(patch["notify_level"]).strip().lower()
            if lvl not in VALID_NOTIFY_LEVELS:
                raise HTTPException(
                    status_code=422,
                    detail="notify_level must be none, urgent, or all",
                )
            patch["notify_level"] = lvl
        if "notify_categories" in patch:
            cleaned_cats: dict[str, str] = {}
            for raw_cat, raw_lvl in patch["notify_categories"].items():
                cat = str(raw_cat).strip().lower()
                if cat not in VALID_NOTIFY_CATEGORIES:
                    raise HTTPException(
                        status_code=422,
                        detail=f"Unknown notification category: {raw_cat}",
                    )
                lvl = str(raw_lvl).strip().lower()
                if lvl in ("", "inherit"):
                    continue
                if lvl not in VALID_NOTIFY_LEVELS:
                    raise HTTPException(
                        status_code=422,
                        detail=f"Invalid notification level '{raw_lvl}' for category '{cat}' (expected none, urgent, all, or inherit)",
                    )
                cleaned_cats[cat] = lvl
            patch["notify_categories"] = cleaned_cats
        if "notify_rules" in patch:
            cleaned_rules: dict[str, str] = {}
            for raw_rule, raw_lvl in patch["notify_rules"].items():
                rid = str(raw_rule).strip().lower()
                if rid not in RULE_CATEGORIES:
                    raise HTTPException(
                        status_code=422,
                        detail=f"Unknown notification rule: {raw_rule}",
                    )
                lvl = str(raw_lvl).strip().lower()
                if lvl in ("", "inherit"):
                    continue
                if lvl not in VALID_NOTIFY_LEVELS:
                    raise HTTPException(
                        status_code=422,
                        detail=f"Invalid notification level '{raw_lvl}' for rule '{rid}' (expected none, urgent, all, or inherit)",
                    )
                cleaned_rules[rid] = lvl
            patch["notify_rules"] = cleaned_rules
        if "push_notify_level" in patch:
            plvl = str(patch["push_notify_level"]).strip().lower()
            if plvl not in VALID_PUSH_NOTIFY_LEVELS:
                raise HTTPException(
                    status_code=422,
                    detail="push_notify_level must be none, urgent, or all",
                )
            patch["push_notify_level"] = plvl
        db.update_settings(patch)
        app.state.read_cache.invalidate(CACHE_KEY_OVERVIEW)
        return _effective_settings()

    @app.post("/api/webhook/test", dependencies=[Depends(_guard_admin)])
    async def test_webhook(
        body: WebhookTestPayload | None = Body(default=None),
    ) -> dict[str, Any]:
        eff = _effective_settings()
        url = (
            body.webhook_url.strip()
            if body and body.webhook_url is not None and body.webhook_url.strip()
            else str(eff.get("webhook_url") or "")
        )
        fmt = (
            body.webhook_format.strip().lower()
            if body and body.webhook_format is not None and body.webhook_format.strip()
            else str(eff.get("webhook_format") or "generic")
        )
        if url:
            try:
                url = await asyncio.to_thread(
                    validate_webhook_url,
                    url,
                    allow_private=cfg.allow_private_webhooks,
                )
            except ValueError as exc:
                raise HTTPException(status_code=422, detail=str(exc)) from exc
        return await asyncio.to_thread(
            send_test_webhook,
            url,
            fmt,
            allow_private=cfg.allow_private_webhooks,
        )

    @app.get("/api/push/vapid-public-key", dependencies=[Depends(_guard_admin)])
    def get_push_vapid_public_key(response: Response) -> dict[str, str]:
        response.headers["Cache-Control"] = "no-store"
        kp = get_vapid_keypair_for_db(db)
        return {"public_key": kp.public_key_b64, "subject": kp.subject}

    @app.get("/api/push/status", dependencies=[Depends(_guard_admin)])
    def get_push_status(response: Response) -> dict[str, Any]:
        response.headers["Cache-Control"] = "no-store"
        kp = get_vapid_keypair_for_db(db)
        subs = db.list_push_subscriptions()
        eff = _effective_settings()
        return {
            "vapid_ready": True,
            "public_key": kp.public_key_b64,
            "push_notify_level": str(eff.get("push_notify_level") or "urgent"),
            "subscription_count": len(subs),
            "subscriptions": [sanitize_subscription_for_api(s) for s in subs],
        }

    @app.post("/api/push/subscribe", dependencies=[Depends(_guard_admin)])
    def subscribe_push(
        body: PushSubscribePayload, request: Request
    ) -> dict[str, Any]:
        try:
            endpoint = validate_push_endpoint(body.endpoint)
            validate_subscription_keys(body.keys.p256dh, body.keys.auth)
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        # Ensure VAPID keypair is initialized on first subscription
        get_vapid_keypair_for_db(db)
        user_agent = request.headers.get("user-agent", "").strip()[:256]
        label = body.label.strip() or infer_subscription_label(user_agent)
        sub = db.upsert_push_subscription(
            endpoint=endpoint,
            p256dh=body.keys.p256dh.strip(),
            auth=body.keys.auth.strip(),
            user_agent=user_agent,
            label=label,
        )
        return {
            "subscribed": True,
            "subscription": sanitize_subscription_for_api(sub),
            "subscription_count": db.count_push_subscriptions(),
        }

    def _remove_push_subscription(
        endpoint: str | None, sub_id: int | None
    ) -> dict[str, Any]:
        deleted = False
        if endpoint and endpoint.strip():
            deleted = db.delete_push_subscription(endpoint.strip())
        elif sub_id is not None:
            deleted = db.delete_push_subscription_by_id(sub_id)
        else:
            raise HTTPException(
                status_code=422,
                detail="Provide either endpoint or id to unsubscribe",
            )
        return {
            "deleted": deleted,
            "subscription_count": db.count_push_subscriptions(),
        }

    @app.post("/api/push/unsubscribe", dependencies=[Depends(_guard_admin)])
    def unsubscribe_push_post(body: PushUnsubscribePayload) -> dict[str, Any]:
        return _remove_push_subscription(body.endpoint, body.id)

    @app.delete("/api/push/subscribe", dependencies=[Depends(_guard_admin)])
    def unsubscribe_push_delete(
        id: int | None = Query(default=None, ge=1),
        body: PushUnsubscribePayload | None = Body(default=None),
    ) -> dict[str, Any]:
        ep = body.endpoint if body else None
        eff_id = id if id is not None else (body.id if body else None)
        return _remove_push_subscription(ep, eff_id)

    @app.delete(
        "/api/push/subscriptions/{sub_id}", dependencies=[Depends(_guard_admin)]
    )
    def delete_push_subscription_by_id(sub_id: int) -> dict[str, Any]:
        deleted = db.delete_push_subscription_by_id(sub_id)
        if not deleted:
            raise HTTPException(status_code=404, detail="Push subscription not found")
        return {
            "deleted": True,
            "subscription_count": db.count_push_subscriptions(),
        }

    @app.post("/api/push/test", dependencies=[Depends(_guard_admin)])
    async def test_push(
        body: PushTestPayload | None = Body(default=None),
    ) -> dict[str, Any]:
        ep_filter = (
            body.endpoint.strip()
            if body and body.endpoint and body.endpoint.strip()
            else None
        )
        payload = build_test_push_payload()
        return await asyncio.to_thread(
            send_push_notifications,
            db,
            payload,
            endpoint_filter=ep_filter,
            urgency="normal",
        )

    if cfg.plain_ingest:
        leases_router = ingest_router(
            _guard_ingest, max_body_bytes=MAX_LEASES_PAYLOAD_BYTES, label="Leases"
        )

        @leases_router.post("/api/ingest/leases")
        def ingest_leases_endpoint(body: LeasesPayload) -> dict[str, Any]:
            return ingest_dhcp_leases(
                db,
                body.content,
                webhook_url=cfg.webhook_url,
                webhook_format=cfg.webhook_format,
                stats=collector_stats,
                sse_hub=app.state.sse_hub,
                read_cache=app.state.read_cache,
            )

        syslog_router = ingest_router(
            _guard_ingest, max_body_bytes=MAX_SYSLOG_PAYLOAD_BYTES, label="Syslog"
        )

        @syslog_router.post("/api/ingest/syslog")
        def ingest_syslog_endpoint(body: SyslogPayload) -> dict[str, Any]:
            res = ingest_syslog_lines(
                db,
                body.lines,
                webhook_url=cfg.webhook_url,
                webhook_format=cfg.webhook_format,
                stats=collector_stats,
                syslog_tz=cfg.syslog_tz,
                sse_hub=app.state.sse_hub,
                read_cache=app.state.read_cache,
            )
            app.state.read_cache.clear()
            return res

        telemetry_router = ingest_router(
            _guard_ingest, max_body_bytes=MAX_TELEMETRY_PAYLOAD_BYTES, label="Telemetry"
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
                sse_hub=app.state.sse_hub,
                read_cache=app.state.read_cache,
            )

        logs_router = _log_batch_router(
            _guard_ingest,
            db,
            cfg,
            collector_stats=collector_stats,
            sse_hub=sse_hub,
            read_cache=read_cache,
        )

        for router in (leases_router, syslog_router, telemetry_router, logs_router):
            app.include_router(router)

    @app.post("/api/simulate", dependencies=[Depends(_guard_admin)])
    def simulate() -> dict[str, Any]:
        if not cfg.enable_simulator:
            raise HTTPException(status_code=403, detail="Simulator is disabled")
        res = run_simulation(db)
        collector_stats.record_leases()
        collector_stats.record_syslog(int(res.get("syslog", {}).get("ingested", 0)))
        collector_stats.record_telemetry()
        app.state.read_cache.clear()
        app.state.sse_hub.publish(EVENT_LEASES, reason="simulate")
        app.state.sse_hub.publish(EVENT_TELEMETRY, reason="simulate")
        app.state.sse_hub.publish(EVENT_ALERT, reason="simulate")
        return res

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
            app.mount("/assets", HashedAssetFiles(directory=str(assets_dir)), name="assets")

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
