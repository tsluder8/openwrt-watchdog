from __future__ import annotations

import asyncio
from typing import Any

from fastapi import APIRouter, Body, Depends, HTTPException, Query, Request, Response
from fastapi.responses import StreamingResponse
from pydantic import BaseModel, Field

from app.routes.deps import CACHE_KEY_OVERVIEW, RouteContext
from app.rules import (
    RULE_CATEGORIES,
    VALID_NOTIFY_CATEGORIES,
    VALID_NOTIFY_LEVELS,
    VALID_WEBHOOK_FORMATS,
    send_test_webhook,
)
from app.security import ADMIN_SESSION_COOKIE, extract_auth_token, validate_webhook_url
from app.sse import SSE_RESPONSE_HEADERS, SSECapacityError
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
    router_high_temp_suspicious_c: float | None = Field(
        default=None, ge=30.0, le=130.0
    )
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


def create_settings_router(ctx: RouteContext) -> APIRouter:
    router = APIRouter()
    db = ctx.db
    cfg = ctx.cfg
    admin_sessions = ctx.admin_sessions

    @router.get("/api/stream", dependencies=[Depends(ctx.guard_admin)])
    async def event_stream(request: Request) -> StreamingResponse:
        # Bind the stream to the cookie only when the cookie is what granted access.
        session_id: str | None = None
        if cfg.admin_token and not extract_auth_token(request):
            session_id = request.cookies.get(ADMIN_SESSION_COOKIE, "").strip()
        try:
            subscriber = ctx.sse_hub.subscribe(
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

    @router.get("/api/settings", dependencies=[Depends(ctx.guard_admin)])
    def get_settings() -> dict[str, Any]:
        return ctx.effective_settings()

    @router.patch("/api/settings", dependencies=[Depends(ctx.guard_admin)])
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
        ctx.read_cache.invalidate(CACHE_KEY_OVERVIEW)
        return ctx.effective_settings()

    @router.post("/api/webhook/test", dependencies=[Depends(ctx.guard_admin)])
    async def test_webhook(
        body: WebhookTestPayload | None = Body(default=None),
    ) -> dict[str, Any]:
        eff = ctx.effective_settings()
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

    @router.get("/api/push/vapid-public-key", dependencies=[Depends(ctx.guard_admin)])
    def get_push_vapid_public_key(response: Response) -> dict[str, str]:
        response.headers["Cache-Control"] = "no-store"
        kp = get_vapid_keypair_for_db(db)
        return {"public_key": kp.public_key_b64, "subject": kp.subject}

    @router.get("/api/push/status", dependencies=[Depends(ctx.guard_admin)])
    def get_push_status(response: Response) -> dict[str, Any]:
        response.headers["Cache-Control"] = "no-store"
        kp = get_vapid_keypair_for_db(db)
        subs = db.list_push_subscriptions()
        eff = ctx.effective_settings()
        return {
            "vapid_ready": True,
            "public_key": kp.public_key_b64,
            "push_notify_level": str(eff.get("push_notify_level") or "urgent"),
            "subscription_count": len(subs),
            "subscriptions": [sanitize_subscription_for_api(s) for s in subs],
        }

    @router.post("/api/push/subscribe", dependencies=[Depends(ctx.guard_admin)])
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

    @router.post("/api/push/unsubscribe", dependencies=[Depends(ctx.guard_admin)])
    def unsubscribe_push_post(body: PushUnsubscribePayload) -> dict[str, Any]:
        return _remove_push_subscription(body.endpoint, body.id)

    @router.delete("/api/push/subscribe", dependencies=[Depends(ctx.guard_admin)])
    def unsubscribe_push_delete(
        id: int | None = Query(default=None, ge=1),
        body: PushUnsubscribePayload | None = Body(default=None),
    ) -> dict[str, Any]:
        ep = body.endpoint if body else None
        eff_id = id if id is not None else (body.id if body else None)
        return _remove_push_subscription(ep, eff_id)

    @router.delete(
        "/api/push/subscriptions/{sub_id}", dependencies=[Depends(ctx.guard_admin)]
    )
    def delete_push_subscription_by_id(sub_id: int) -> dict[str, Any]:
        deleted = db.delete_push_subscription_by_id(sub_id)
        if not deleted:
            raise HTTPException(status_code=404, detail="Push subscription not found")
        return {
            "deleted": True,
            "subscription_count": db.count_push_subscriptions(),
        }

    @router.post("/api/push/test", dependencies=[Depends(ctx.guard_admin)])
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

    return router
