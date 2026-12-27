from __future__ import annotations

from app.routes.alerts import create_alerts_router
from app.routes.auth import create_auth_router
from app.routes.deps import (
    CACHE_KEY_OVERVIEW,
    CACHE_PREFIX_ANALYTICS,
    CACHE_PREFIX_TIMELINE,
    RouteContext,
)
from app.routes.devices import create_devices_router
from app.routes.dns import create_dns_router
from app.routes.ingest import create_ingest_routers
from app.routes.router import create_router_status_router
from app.routes.settings import create_settings_router

__all__ = [
    "CACHE_KEY_OVERVIEW",
    "CACHE_PREFIX_ANALYTICS",
    "CACHE_PREFIX_TIMELINE",
    "RouteContext",
    "create_alerts_router",
    "create_auth_router",
    "create_devices_router",
    "create_dns_router",
    "create_ingest_routers",
    "create_router_status_router",
    "create_settings_router",
]
