from __future__ import annotations

import logging
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from pydantic import BaseModel, Field

from app.pairing import InvalidPairingCode, TooManyPairingAttempts, phone_addresses
from app.routes.deps import RouteContext
from app.security import (
    ADMIN_SESSION_COOKIE,
    enforce_csrf_protection,
    is_admin_authenticated,
    verify_secret,
)

logger = logging.getLogger(__name__)


class AdminLoginPayload(BaseModel):
    token: str = Field(..., min_length=1, max_length=512)
    stay_signed_in: bool = False


class PairingRedeemPayload(BaseModel):
    code: str = Field(..., min_length=1, max_length=64)
    stay_signed_in: bool = False


def create_auth_router(ctx: RouteContext) -> APIRouter:
    router = APIRouter()
    cfg = ctx.cfg
    admin_sessions = ctx.admin_sessions
    login_limiter = ctx.login_limiter
    pairing_codes = ctx.pairing_codes

    @router.get("/api/auth/session")
    def auth_session(request: Request, response: Response) -> dict[str, bool]:
        response.headers["Cache-Control"] = "no-store"
        return {
            "admin_auth_enabled": bool(cfg.admin_token),
            "authenticated": is_admin_authenticated(
                request, admin_token=cfg.admin_token, session_store=admin_sessions
            ),
        }

    @router.post("/api/auth/login")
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
            ctx.end_session(existing_session)
        session_id, max_age = admin_sessions.issue(persistent=body.stay_signed_in)
        ctx.set_session_cookie(request, response, session_id, max_age)
        return {"admin_auth_enabled": True, "authenticated": True}

    @router.post("/api/auth/logout")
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
            ctx.end_session(existing_session)
        ctx.delete_session_cookie(request, response)
        return {
            "admin_auth_enabled": bool(cfg.admin_token),
            "authenticated": not bool(cfg.admin_token),
        }

    @router.post("/api/auth/logout-all", dependencies=[Depends(ctx.guard_admin)])
    def auth_logout_all(request: Request, response: Response) -> dict[str, bool]:
        response.headers["Cache-Control"] = "no-store"
        admin_sessions.revoke_all()
        ctx.sse_hub.disconnect_all_sessions()
        # The access check may have just extended the session that ends here.
        request.state.renew_admin_session = None
        ctx.delete_session_cookie(request, response)
        logger.info("Signed out all dashboard sessions")
        return {
            "admin_auth_enabled": bool(cfg.admin_token),
            "authenticated": not bool(cfg.admin_token),
        }

    @router.get("/api/auth/pairing")
    def pairing_options(
        response: Response, _session_id: str = Depends(ctx.guard_browser_session)
    ) -> dict[str, list[str]]:
        response.headers["Cache-Control"] = "no-store"
        return {"addresses": phone_addresses(cfg.cors_origins)}

    @router.post("/api/auth/pairing")
    def pairing_create(
        response: Response, session_id: str = Depends(ctx.guard_browser_session)
    ) -> dict[str, Any]:
        response.headers["Cache-Control"] = "no-store"
        code_id, code, expires_in = pairing_codes.create(session_id)
        return {"id": code_id, "code": code, "expires_in": expires_in}

    @router.post("/api/auth/pairing/redeem")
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
        ctx.set_session_cookie(request, response, session_id, max_age)
        return {"admin_auth_enabled": True, "authenticated": True}

    @router.get("/api/auth/pairing/{code_id}")
    def pairing_status(
        code_id: str,
        response: Response,
        session_id: str = Depends(ctx.guard_browser_session),
    ) -> dict[str, Any]:
        response.headers["Cache-Control"] = "no-store"
        state, expires_in = pairing_codes.status(code_id, session_id)
        return {"state": state, "expires_in": expires_in}

    @router.delete("/api/auth/pairing/{code_id}")
    def pairing_cancel(
        code_id: str,
        response: Response,
        session_id: str = Depends(ctx.guard_browser_session),
    ) -> dict[str, bool]:
        response.headers["Cache-Control"] = "no-store"
        pairing_codes.cancel(code_id, session_id)
        return {"cancelled": True}

    return router
