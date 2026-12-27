from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from fastapi import FastAPI, HTTPException, Request, Response

from app.cache import SingleFlightTTLCache
from app.config import Settings
from app.db import WatchdogDB
from app.enrichment import OpenWrtReleaseChecker
from app.explain import attach_uri_nonce
from app.ingest import CollectorStats
from app.pairing import PairingCodeStore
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
    is_https_request,
)
from app.sse import SSEHub
from app.tls import IngestTLSServer

# Cache keys/prefixes for expensive read-only SQLite aggregation endpoints.
# Admin mutations, maintenance prunes, and low-frequency HTTP ingest endpoints
# explicitly invalidate affected keys; high-frequency UDP syslog and background
# WAN probe sweeps intentionally rely on the short TTL to avoid cache thrashing.
CACHE_KEY_OVERVIEW = "overview"
CACHE_PREFIX_TIMELINE = "timeline:"
CACHE_PREFIX_ANALYTICS = "analytics:"


@dataclass
class RouteContext:
    """Shared state and request guards passed to dashboard APIRouter factories."""

    app: FastAPI
    db: WatchdogDB
    cfg: Settings
    collector_stats: CollectorStats
    admin_sessions: AdminSessionStore
    login_limiter: LoginRateLimiter
    pairing_codes: PairingCodeStore
    explain_nonces: ExplainNonceStore
    ingest_tls: IngestTLSServer
    allowed_networks: tuple[IPNetwork, ...]
    trusted_proxy_networks: tuple[IPNetwork, ...]

    @property
    def read_cache(self) -> SingleFlightTTLCache:
        return self.app.state.read_cache

    @property
    def sse_hub(self) -> SSEHub:
        return self.app.state.sse_hub

    @property
    def release_checker(self) -> OpenWrtReleaseChecker:
        return self.app.state.release_checker

    def guard_admin(self, request: Request) -> None:
        enforce_csrf_protection(request, allowed_origins=self.cfg.cors_origins)
        enforce_admin_access(
            request, admin_token=self.cfg.admin_token, session_store=self.admin_sessions
        )

    def guard_browser_session(self, request: Request) -> str:
        """Return the session ID of a signed-in browser. Refuses API clients.

        A device code ends with the session that made it. A bearer token has no
        session, and whoever holds it can sign in without a code.
        """
        self.guard_admin(request)
        if not self.cfg.admin_token:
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

    def guard_ingest(self, request: Request) -> None:
        enforce_ingest_access(
            request,
            ingest_token=self.cfg.ingest_token,
            allowed_networks=self.allowed_networks,
            require_token=False,
            allow_unauthenticated=self.cfg.allow_unauthenticated_ingest,
            require_allowlist=self.cfg.require_ingest_allowlist,
        )

    def set_session_cookie(
        self, request: Request, response: Response, session_id: str, max_age: int
    ) -> None:
        response.set_cookie(
            key=ADMIN_SESSION_COOKIE,
            value=session_id,
            max_age=max_age,
            path="/api",
            httponly=True,
            samesite="strict",
            secure=is_https_request(
                request, trusted_proxies=self.trusted_proxy_networks
            ),
        )

    def delete_session_cookie(self, request: Request, response: Response) -> None:
        response.delete_cookie(
            key=ADMIN_SESSION_COOKIE,
            path="/api",
            httponly=True,
            samesite="strict",
            secure=is_https_request(
                request, trusted_proxies=self.trusted_proxy_networks
            ),
        )

    def end_session(self, session_id: str) -> None:
        self.admin_sessions.revoke(session_id)
        self.sse_hub.disconnect_session(session_id)

    def with_nonce(self, payload: dict[str, Any]) -> dict[str, Any]:
        kind = str(payload["kind"])
        target = "filtered" if kind == "slice" else str(payload["target"])
        nonce = self.explain_nonces.issue(kind, target, payload)
        return attach_uri_nonce(payload, nonce)

    def effective_settings(self) -> dict[str, Any]:
        current = self.db.get_settings()
        if not current.get("webhook_url") and self.cfg.webhook_url:
            current["webhook_url"] = self.cfg.webhook_url
        if not current.get("webhook_format"):
            current["webhook_format"] = self.cfg.webhook_format
        current["env_webhook_configured"] = bool(self.cfg.webhook_url)
        current["allow_private_webhooks"] = self.cfg.allow_private_webhooks
        return current
