from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

from app.upload_ports import read_plain_choice

# Anycast HTTPS endpoints on two independent CDN networks (Cloudflare, Fastly).
# Never use port 53/853 or public DNS resolver IPs: a router that enforces its own
# DNS answers or rejects those itself, which hides real latency and WAN outages.
DEFAULT_WAN_PROBE_TARGETS: tuple[str, ...] = (
    "104.16.132.229:443",
    "151.101.1.69:443",
)

# ``Name=hostname`` pairs, checked over HTTPS only when service checks are enabled.
DEFAULT_SERVICE_CHECKS: tuple[str, ...] = (
    "Netflix=www.netflix.com",
    "YouTube=www.youtube.com",
    "Facebook=www.facebook.com",
    "Instagram=www.instagram.com",
)


@dataclass(frozen=True)
class Settings:
    db_path: Path
    syslog_host: str
    syslog_port: int
    enable_syslog: bool
    retention_days: int
    repo_root: Path
    frontend_dist: Path
    api_base_url: str
    webhook_url: str
    prune_interval_seconds: int = 6 * 3600
    ingest_host: str = "0.0.0.0"
    ingest_port: int = 0
    ingest_tls_port: int = 0
    # False closes ingest_port and the UDP log port, whatever their settings.
    plain_ingest: bool = True
    plain_ingest_problem: str = ""
    ingest_token: str = ""
    admin_token: str = ""
    allowed_ingest_ips: tuple[str, ...] = ()
    require_ingest_allowlist: bool = False
    trusted_proxies: tuple[str, ...] = ("127.0.0.1", "::1")
    syslog_max_per_sec: int = 250
    cors_origins: tuple[str, ...] = ()
    enable_simulator: bool = True
    allow_unauthenticated_ingest: bool = False
    webhook_format: str = "generic"
    allow_private_webhooks: bool = False
    enable_wan_probe: bool = False
    wan_probe_interval_seconds: int = 60
    wan_probe_targets: tuple[str, ...] = DEFAULT_WAN_PROBE_TARGETS
    enable_service_checks: bool = False
    service_checks: tuple[str, ...] = DEFAULT_SERVICE_CHECKS
    service_check_interval_seconds: int = 300
    syslog_tz: str = ""
    enable_release_check: bool = False
    release_check_cache_ttl_seconds: int = 24 * 3600
    enable_mcp: bool = False
    mcp_token: str = ""
    mcp_rate_limit_per_minute: int = 60
    read_cache_ttl_seconds: float = 5.0
    max_sse_clients: int = 16
    sse_heartbeat_seconds: float = 30.0
    sse_min_event_interval_seconds: float = 0.25

    @classmethod
    def from_env(cls) -> "Settings":
        repo_root = Path(
            os.environ.get(
                "WATCHDOG_REPO_ROOT",
                str(Path(__file__).resolve().parents[2]),
            )
        )
        default_db = repo_root / "data" / "watchdog.db"
        default_dist = repo_root / "frontend" / "dist"
        raw_allowed = os.environ.get("WATCHDOG_ALLOWED_INGEST_IPS", "")
        allowed_ips = tuple(
            item.strip() for item in raw_allowed.split(",") if item.strip()
        )
        require_ingest_allowlist = os.environ.get(
            "WATCHDOG_REQUIRE_INGEST_ALLOWLIST", "0"
        ).strip().lower() in ("1", "true", "yes", "on")
        raw_trusted_proxies = os.environ.get("WATCHDOG_TRUSTED_PROXIES")
        if raw_trusted_proxies is None:
            trusted_proxies: tuple[str, ...] = ("127.0.0.1", "::1")
        else:
            trusted_proxies = tuple(
                item.strip()
                for item in raw_trusted_proxies.split(",")
                if item.strip()
            )
        syslog_max_per_sec = max(
            0, int(os.environ.get("WATCHDOG_SYSLOG_MAX_PER_SEC") or "250")
        )
        raw_cors = os.environ.get("WATCHDOG_CORS_ORIGINS", "")
        cors_origins = tuple(
            item.strip().rstrip("/") for item in raw_cors.split(",") if item.strip()
        )
        raw_webhook_fmt = (
            os.environ.get("WATCHDOG_WEBHOOK_FORMAT", "generic").strip().lower()
        )
        webhook_format = (
            raw_webhook_fmt
            if raw_webhook_fmt in ("generic", "ntfy", "discord", "slack")
            else "generic"
        )
        allow_private_webhooks = os.environ.get(
            "WATCHDOG_ALLOW_PRIVATE_WEBHOOKS", "0"
        ).strip().lower() in ("1", "true", "yes", "on")
        raw_probe_targets = os.environ.get("WATCHDOG_WAN_PROBE_TARGETS", "")
        wan_probe_targets = tuple(
            item.strip() for item in raw_probe_targets.split(",") if item.strip()
        ) or DEFAULT_WAN_PROBE_TARGETS
        wan_probe_interval = max(
            10, int(os.environ.get("WATCHDOG_WAN_PROBE_INTERVAL_SECONDS", "60"))
        )
        enable_service_checks = os.environ.get(
            "WATCHDOG_ENABLE_SERVICE_CHECKS", "0"
        ).strip().lower() in ("1", "true", "yes", "on")
        raw_service_checks = os.environ.get("WATCHDOG_SERVICE_CHECKS", "")
        service_checks = tuple(
            item.strip() for item in raw_service_checks.split(",") if item.strip()
        ) or DEFAULT_SERVICE_CHECKS
        service_check_interval = max(
            60, int(os.environ.get("WATCHDOG_SERVICE_CHECK_INTERVAL_SECONDS") or "300")
        )
        release_check_cache_ttl = max(
            60,
            int(
                os.environ.get(
                    "WATCHDOG_RELEASE_CHECK_CACHE_TTL_SECONDS", str(24 * 3600)
                )
            ),
        )
        enable_release_check = os.environ.get(
            "WATCHDOG_ENABLE_RELEASE_CHECK", "0"
        ).strip().lower() in ("1", "true", "yes", "on")
        enable_mcp = os.environ.get(
            "WATCHDOG_ENABLE_MCP", "0"
        ).strip().lower() in ("1", "true", "yes", "on")
        mcp_token = os.environ.get("WATCHDOG_MCP_TOKEN", "").strip()
        mcp_rate_limit_per_minute = max(
            1, int(os.environ.get("WATCHDOG_MCP_RATE_LIMIT_PER_MINUTE", "60"))
        )
        read_cache_ttl_seconds = max(
            0.0,
            float(os.environ.get("WATCHDOG_READ_CACHE_TTL_SECONDS") or "5.0"),
        )
        max_sse_clients = max(
            1, int(os.environ.get("WATCHDOG_MAX_SSE_CLIENTS") or "16")
        )
        sse_heartbeat_seconds = max(
            1.0,
            float(os.environ.get("WATCHDOG_SSE_HEARTBEAT_SECONDS") or "30.0"),
        )
        sse_min_event_interval_seconds = max(
            0.0,
            float(os.environ.get("WATCHDOG_SSE_MIN_EVENT_INTERVAL_SECONDS") or "0.25"),
        )
        db_path = Path(os.environ.get("WATCHDOG_DB_PATH", str(default_db)))
        plain_ingest, plain_ingest_problem = read_plain_choice(
            os.environ.get("WATCHDOG_PLAIN_INGEST", ""), db_path.parent
        )
        return cls(
            db_path=db_path,
            syslog_host=os.environ.get("WATCHDOG_SYSLOG_HOST", "0.0.0.0"),
            syslog_port=int(os.environ.get("WATCHDOG_SYSLOG_PORT", "5514")),
            enable_syslog=os.environ.get("WATCHDOG_ENABLE_SYSLOG", "1") == "1",
            retention_days=int(os.environ.get("WATCHDOG_RETENTION_DAYS", "14")),
            prune_interval_seconds=int(
                os.environ.get("WATCHDOG_PRUNE_INTERVAL_SECONDS", str(6 * 3600))
            ),
            repo_root=repo_root,
            frontend_dist=Path(
                os.environ.get("WATCHDOG_FRONTEND_DIST", str(default_dist))
            ),
            api_base_url=os.environ.get(
                "WATCHDOG_API_BASE_URL", "http://localhost:8080"
            ),
            webhook_url=os.environ.get("WATCHDOG_WEBHOOK_URL", "").strip(),
            webhook_format=webhook_format,
            allow_private_webhooks=allow_private_webhooks,
            ingest_host=os.environ.get("WATCHDOG_INGEST_HOST", "0.0.0.0"),
            ingest_port=int(os.environ.get("WATCHDOG_INGEST_PORT", "0")),
            ingest_tls_port=int(os.environ.get("WATCHDOG_INGEST_TLS_PORT") or "0"),
            plain_ingest=plain_ingest,
            plain_ingest_problem=plain_ingest_problem,
            ingest_token=os.environ.get("WATCHDOG_INGEST_TOKEN", "").strip(),
            admin_token=os.environ.get("WATCHDOG_ADMIN_TOKEN", "").strip(),
            allowed_ingest_ips=allowed_ips,
            require_ingest_allowlist=require_ingest_allowlist,
            trusted_proxies=trusted_proxies,
            syslog_max_per_sec=syslog_max_per_sec,
            cors_origins=cors_origins,
            enable_simulator=os.environ.get("WATCHDOG_ENABLE_SIMULATOR", "1") == "1",
            allow_unauthenticated_ingest=os.environ.get(
                "WATCHDOG_ALLOW_UNAUTHENTICATED_INGEST", "0"
            )
            == "1",
            enable_wan_probe=os.environ.get("WATCHDOG_ENABLE_WAN_PROBE", "1") == "1",
            wan_probe_interval_seconds=wan_probe_interval,
            wan_probe_targets=wan_probe_targets,
            enable_service_checks=enable_service_checks,
            service_checks=service_checks,
            service_check_interval_seconds=service_check_interval,
            syslog_tz=os.environ.get("WATCHDOG_SYSLOG_TZ", "").strip(),
            enable_release_check=enable_release_check,
            release_check_cache_ttl_seconds=release_check_cache_ttl,
            enable_mcp=enable_mcp,
            mcp_token=mcp_token,
            mcp_rate_limit_per_minute=mcp_rate_limit_per_minute,
            read_cache_ttl_seconds=read_cache_ttl_seconds,
            max_sse_clients=max_sse_clients,
            sse_heartbeat_seconds=sse_heartbeat_seconds,
            sse_min_event_interval_seconds=sse_min_event_interval_seconds,
        )
