from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path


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
    ingest_token: str = ""
    admin_token: str = ""
    allowed_ingest_ips: tuple[str, ...] = ()
    cors_origins: tuple[str, ...] = ()
    enable_simulator: bool = True
    allow_unauthenticated_ingest: bool = False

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
        raw_cors = os.environ.get("WATCHDOG_CORS_ORIGINS", "")
        cors_origins = tuple(
            item.strip().rstrip("/") for item in raw_cors.split(",") if item.strip()
        )
        return cls(
            db_path=Path(os.environ.get("WATCHDOG_DB_PATH", str(default_db))),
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
            ingest_host=os.environ.get("WATCHDOG_INGEST_HOST", "0.0.0.0"),
            ingest_port=int(os.environ.get("WATCHDOG_INGEST_PORT", "0")),
            ingest_token=os.environ.get("WATCHDOG_INGEST_TOKEN", "").strip(),
            admin_token=os.environ.get("WATCHDOG_ADMIN_TOKEN", "").strip(),
            allowed_ingest_ips=allowed_ips,
            cors_origins=cors_origins,
            enable_simulator=os.environ.get("WATCHDOG_ENABLE_SIMULATOR", "1") == "1",
            allow_unauthenticated_ingest=os.environ.get(
                "WATCHDOG_ALLOW_UNAUTHENTICATED_INGEST", "0"
            )
            == "1",
        )
