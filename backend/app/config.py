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
        )
