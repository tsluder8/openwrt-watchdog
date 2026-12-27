from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Body, Depends, HTTPException, Query
from pydantic import BaseModel, Field

from app.explain import build_alert_prompt, build_alerts_batch_prompt
from app.routes.deps import CACHE_KEY_OVERVIEW, RouteContext
from app.sse import EVENT_ALERT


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


class AlertsExplainPayload(BaseModel):
    status: str = Field(default="open", pattern="^(open|acknowledged|all)$")
    severity: str = Field(
        default="all", pattern="^(all|normal|worth_a_look|suspicious)$"
    )
    rule_id: str | None = Field(default=None, max_length=64)
    limit: int = Field(default=200, ge=1, le=500)


class ExplainConsumePayload(BaseModel):
    nonce: str = Field(..., min_length=16, max_length=128)
    kind: str = Field(..., pattern="^(alert|device|log|slice)$")
    target: str = Field(..., min_length=1, max_length=128)


def create_alerts_router(ctx: RouteContext) -> APIRouter:
    router = APIRouter()
    db = ctx.db
    cfg = ctx.cfg

    @router.get("/api/alerts", dependencies=[Depends(ctx.guard_admin)])
    def list_alerts(
        status: str = Query(default="open"),
        severity: str = Query(default="all"),
        limit: int = Query(default=100, ge=1, le=500),
    ) -> list[dict[str, Any]]:
        return db.list_alerts(status=status, severity=severity, limit=limit)

    @router.post("/api/alerts/ack-all", dependencies=[Depends(ctx.guard_admin)])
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
            ctx.read_cache.invalidate(CACHE_KEY_OVERVIEW)
            ctx.sse_hub.publish(EVENT_ALERT, reason="ack_all")
        return {"acknowledged": count}

    @router.post("/api/alerts/{alert_id}/ack", dependencies=[Depends(ctx.guard_admin)])
    def acknowledge_alert(alert_id: int) -> dict[str, Any]:
        alert = db.set_alert_status(alert_id, "acknowledged")
        if alert is None:
            raise HTTPException(status_code=404, detail="Alert not found")
        ctx.read_cache.invalidate(CACHE_KEY_OVERVIEW)
        ctx.sse_hub.publish(EVENT_ALERT, reason="ack")
        return alert

    @router.post(
        "/api/alerts/{alert_id}/reopen", dependencies=[Depends(ctx.guard_admin)]
    )
    def reopen_alert(alert_id: int) -> dict[str, Any]:
        alert = db.set_alert_status(alert_id, "open")
        if alert is None:
            raise HTTPException(status_code=404, detail="Alert not found")
        ctx.read_cache.invalidate(CACHE_KEY_OVERVIEW)
        ctx.sse_hub.publish(EVENT_ALERT, reason="reopen")
        return alert

    @router.post("/api/alerts/explain", dependencies=[Depends(ctx.guard_admin)])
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
        return ctx.with_nonce(payload)

    @router.get(
        "/api/alerts/{alert_id}/explain", dependencies=[Depends(ctx.guard_admin)]
    )
    def explain_alert(alert_id: int) -> dict[str, Any]:
        payload = build_alert_prompt(db, cfg, alert_id)
        if payload is None:
            raise HTTPException(status_code=404, detail="Alert not found")
        return ctx.with_nonce(payload)

    @router.get("/api/mutes", dependencies=[Depends(ctx.guard_admin)])
    def list_mutes() -> list[dict[str, Any]]:
        return db.list_mute_rules()

    @router.post("/api/mutes", dependencies=[Depends(ctx.guard_admin)])
    def create_mute(body: MuteRuleCreatePayload) -> dict[str, Any]:
        rule = db.create_mute_rule(
            rule_id=body.rule_id,
            client_mac=body.client_mac,
            domain_suffix=body.domain_suffix,
            expires_hours=body.expires_hours,
            reason=body.reason,
        )
        ctx.read_cache.invalidate(CACHE_KEY_OVERVIEW)
        ctx.sse_hub.publish(EVENT_ALERT, reason="mute_created")
        return rule

    @router.delete("/api/mutes/{mute_id}", dependencies=[Depends(ctx.guard_admin)])
    def delete_mute(mute_id: int) -> dict[str, bool]:
        ok = db.delete_mute_rule(mute_id)
        if not ok:
            raise HTTPException(status_code=404, detail="Mute rule not found")
        ctx.read_cache.invalidate(CACHE_KEY_OVERVIEW)
        ctx.sse_hub.publish(EVENT_ALERT, reason="mute_deleted")
        return {"deleted": True}

    @router.post("/api/explain/consume", dependencies=[Depends(ctx.guard_admin)])
    def consume_explain_nonce(body: ExplainConsumePayload) -> dict[str, Any]:
        payload = ctx.explain_nonces.consume(body.nonce, body.kind, body.target)
        if payload is None:
            raise HTTPException(
                status_code=403,
                detail="Invalid, expired, or already-used explain launch nonce",
            )
        return payload

    return router
