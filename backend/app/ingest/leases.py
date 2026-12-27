"""DHCP lease parsing and device discovery ingestion."""

from __future__ import annotations

import ipaddress
from datetime import datetime, timezone
from typing import TYPE_CHECKING, Any

from app.db import WatchdogDB
from app.enrichment import infer_default_category, lookup_oui_vendor
from app.ingest.common import MAC_RE
from app.rules import evaluate_new_device

if TYPE_CHECKING:
    from app.cache import SingleFlightTTLCache
    from app.ingest.udp import CollectorStats
    from app.sse import SSEHub


def _lease_expiry_to_iso(expiry_raw: str) -> str:
    val = (expiry_raw or "").strip()
    if not val:
        return ""
    if val == "0":
        return "infinite"
    try:
        epoch = int(val)
        if epoch <= 0:
            return ""
        return (
            datetime.fromtimestamp(epoch, tz=timezone.utc)
            .replace(microsecond=0)
            .isoformat()
        )
    except (ValueError, OSError, OverflowError):
        return ""


def parse_dhcp_leases(content: str) -> list[dict[str, str]]:
    leases: list[dict[str, str]] = []
    for raw in content.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split()
        if len(parts) < 4:
            continue
        expiry, mac, ip, hostname = parts[0], parts[1], parts[2], parts[3]
        if not MAC_RE.fullmatch(mac):
            continue
        try:
            ipaddress.ip_address(ip)
        except ValueError:
            continue
        leases.append(
            {
                "expiry": expiry,
                "lease_expires_at": _lease_expiry_to_iso(expiry),
                "mac": mac.lower(),
                "ip": ip,
                "hostname": "" if hostname == "*" else hostname[:120],
            }
        )
    return leases


def ingest_dhcp_leases(
    db: WatchdogDB,
    content: str,
    *,
    seen_at: str | None = None,
    webhook_url: str = "",
    webhook_format: str = "generic",
    stats: CollectorStats | None = None,
    sse_hub: SSEHub | None = None,
    read_cache: SingleFlightTTLCache | None = None,
) -> dict[str, Any]:
    parsed = parse_dhcp_leases(content)
    new_devices = 0
    alerts_created = 0
    for lease in parsed:
        vendor = lookup_oui_vendor(lease["mac"])
        category = infer_default_category(vendor, lease["hostname"])
        device, is_new = db.upsert_device(
            mac=lease["mac"],
            ip=lease["ip"],
            hostname=lease["hostname"],
            vendor=vendor,
            category=category,
            seen_at=seen_at,
            lease_expires_at=lease.get("lease_expires_at") or "",
            discovery_source="dhcp",
        )
        if is_new:
            new_devices += 1
            if evaluate_new_device(
                db,
                device,
                webhook_url=webhook_url,
                webhook_format=webhook_format,
                sse_hub=sse_hub,
                read_cache=read_cache,
            ):
                alerts_created += 1
    if stats is not None:
        stats.record_leases(seen_at)
    if read_cache is not None:
        read_cache.invalidate("overview")
        read_cache.invalidate_prefix("analytics:")
    if sse_hub is not None:
        sse_hub.publish("leases", reason="leases_sync")
    return {
        "leases_processed": len(parsed),
        "new_devices": new_devices,
        "alerts_created": alerts_created,
    }
