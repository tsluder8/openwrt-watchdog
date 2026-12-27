from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field

from app.explain import build_device_prompt
from app.routes.deps import CACHE_KEY_OVERVIEW, CACHE_PREFIX_ANALYTICS, RouteContext
from app.sse import EVENT_LEASES


class DevicePatchPayload(BaseModel):
    custom_name: str | None = Field(default=None, max_length=120)
    category: str | None = Field(
        default=None, pattern="^(personal|iot|infra|guest)$"
    )
    notes: str | None = Field(default=None, max_length=1000)
    trusted: bool | None = None
    can_sleep: bool | None = None


def create_devices_router(ctx: RouteContext) -> APIRouter:
    router = APIRouter()
    db = ctx.db
    cfg = ctx.cfg

    @router.get("/api/devices", dependencies=[Depends(ctx.guard_admin)])
    def list_devices(category: str = Query(default="all")) -> list[dict[str, Any]]:
        return db.list_devices(category=category)

    @router.get("/api/devices/{mac}", dependencies=[Depends(ctx.guard_admin)])
    def get_device(mac: str) -> dict[str, Any]:
        detail = db.get_device_detail(mac)
        if detail is None:
            raise HTTPException(status_code=404, detail="Device not found")
        return detail

    @router.patch("/api/devices/{mac}", dependencies=[Depends(ctx.guard_admin)])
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
        ctx.read_cache.invalidate(CACHE_KEY_OVERVIEW)
        ctx.read_cache.invalidate_prefix(CACHE_PREFIX_ANALYTICS)
        ctx.sse_hub.publish(EVENT_LEASES, reason="device_updated")
        return updated

    @router.delete("/api/devices/{mac}", dependencies=[Depends(ctx.guard_admin)])
    def delete_device(mac: str) -> dict[str, Any]:
        ok = db.delete_device(mac)
        if not ok:
            raise HTTPException(status_code=404, detail="Device not found")
        ctx.read_cache.invalidate(CACHE_KEY_OVERVIEW)
        ctx.read_cache.invalidate_prefix(CACHE_PREFIX_ANALYTICS)
        ctx.sse_hub.publish(EVENT_LEASES, reason="device_deleted")
        return {"deleted": True, "mac": mac.strip().lower()}

    @router.get("/api/devices/{mac}/explain", dependencies=[Depends(ctx.guard_admin)])
    def explain_device(mac: str) -> dict[str, Any]:
        payload = build_device_prompt(db, cfg, mac)
        if payload is None:
            raise HTTPException(status_code=404, detail="Device not found")
        return ctx.with_nonce(payload)

    return router
