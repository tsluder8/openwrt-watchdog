from __future__ import annotations

import json
import logging
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from typing import Any

from app.db import WatchdogDB
from app.enrichment import analyze_domain

logger = logging.getLogger(__name__)
_WEBHOOK_EXECUTOR = ThreadPoolExecutor(
    max_workers=2, thread_name_prefix="watchdog-webhook"
)

NEW_DOMAIN_BURST_THRESHOLD = 10
NEW_DOMAIN_BURST_SUSPICIOUS = 25
QUERY_SPIKE_FLOOR = 60
QUERY_SPIKE_MULTIPLIER = 4.0
NXDOMAIN_BURST_THRESHOLD = 15
SERVFAIL_SPIKE_THRESHOLD = 10


def _minutes_ago_iso(ts_iso: str, minutes: int) -> str:
    try:
        dt = datetime.fromisoformat(ts_iso)
    except ValueError:
        dt = datetime.now(timezone.utc)
    return (dt - timedelta(minutes=minutes)).replace(microsecond=0).isoformat()


def _device_label(db: WatchdogDB, client_mac: str | None, client_ip: str | None) -> str:
    if client_mac:
        dev = db.get_device(client_mac)
        if dev:
            return dev["custom_name"] or dev["hostname"] or dev["mac"]
        return client_mac
    return client_ip or "unknown-client"


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise urllib.error.HTTPError(
            req.full_url, code, f"Webhook redirect blocked ({code})", headers, fp
        )


_WEBHOOK_OPENER = urllib.request.build_opener(_NoRedirectHandler)


def _send_webhook_sync(webhook_url: str, payload: bytes) -> None:
    try:
        req = urllib.request.Request(
            webhook_url,
            data=payload,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        _WEBHOOK_OPENER.open(req, timeout=3)
    except Exception:
        logger.debug("Optional webhook notification failed", exc_info=True)


def _maybe_notify_webhook(webhook_url: str, alert: dict[str, Any]) -> None:
    if not webhook_url or alert.get("severity") not in ("suspicious", "worth_a_look"):
        return
    parsed = urllib.parse.urlparse(webhook_url)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        logger.warning("Ignoring webhook URL with disallowed scheme: %s", parsed.scheme)
        return
    payload = json.dumps(
        {
            "id": alert["id"],
            "severity": alert["severity"],
            "rule_id": alert["rule_id"],
            "title": alert["title"],
            "summary": alert["summary"],
        }
    ).encode("utf-8")
    try:
        _WEBHOOK_EXECUTOR.submit(_send_webhook_sync, webhook_url, payload)
    except Exception:
        logger.debug("Failed to enqueue webhook notification", exc_info=True)


def evaluate_new_device(
    db: WatchdogDB, device: dict[str, Any], *, webhook_url: str = ""
) -> dict[str, Any] | None:
    mac = device["mac"]
    if db.is_muted(rule_id="new_device", client_mac=mac):
        return None
    ip = device.get("ip", "")
    hostname = device.get("hostname") or "unnamed device"
    vendor = device.get("vendor") or "Unknown"
    alert, is_new = db.create_or_rollup_alert(
        severity="worth_a_look",
        rule_id="new_device",
        title=f"New device joined LAN: {hostname} ({mac})",
        summary=(
            f"First time seeing MAC {mac} (vendor: {vendor}) at IP {ip or 'unknown'}. "
            "Verify this device belongs on your network and mark it trusted if expected."
        ),
        client_mac=mac,
        client_ip=ip or None,
        evidence={
            "mac": mac,
            "ip": ip,
            "hostname": hostname,
            "vendor": vendor,
            "first_seen": device.get("first_seen"),
        },
        created_at=device.get("first_seen"),
    )
    if is_new:
        _maybe_notify_webhook(webhook_url, alert)
    return alert


def evaluate_dns_query(
    db: WatchdogDB,
    query_row: dict[str, Any],
    is_new_domain: bool,
    *,
    webhook_url: str = "",
) -> list[dict[str, Any]]:
    created_alerts: list[dict[str, Any]] = []
    ts = str(query_row["timestamp"])
    client_ip = str(query_row.get("client_ip") or "")
    client_mac = query_row.get("client_mac")
    domain = str(query_row.get("domain") or "")
    action = str(query_row.get("action") or "")
    rcode = str(query_row.get("rcode") or "").upper()
    client_key = client_mac or client_ip
    label = _device_label(db, client_mac, client_ip)

    # Rule A: NXDOMAIN burst (broken IoT retry loop or DGA)
    if rcode == "NXDOMAIN" and client_key and not db.is_muted(
        rule_id="nxdomain_burst", client_mac=client_mac, domain=domain
    ):
        ten_min_ago = _minutes_ago_iso(ts, 10)
        nxd_count = db.count_recent_rcode(
            rcode="NXDOMAIN",
            since_iso=ten_min_ago,
            client_mac=client_mac,
            client_ip=client_ip,
        )
        if nxd_count >= NXDOMAIN_BURST_THRESHOLD:
            alert, is_new = db.create_or_rollup_alert(
                severity="worth_a_look",
                rule_id="nxdomain_burst",
                title=f"{label} hit {nxd_count} NXDOMAIN responses in 10 min",
                summary=(
                    f"Device {label} ({client_ip}) received {nxd_count} NXDOMAIN responses in 10 minutes "
                    f"(latest: {domain}). Often indicates retired IoT endpoints or DGA probing."
                ),
                client_mac=client_mac,
                client_ip=client_ip,
                evidence={
                    "nxdomain_count_10m": nxd_count,
                    "latest_domain": domain,
                },
                created_at=ts,
            )
            created_alerts.append(alert)
            if is_new:
                _maybe_notify_webhook(webhook_url, alert)

    # Rule B: Global SERVFAIL spike (upstream DNS / ISP issue)
    if rcode == "SERVFAIL" and not db.is_muted(
        rule_id="servfail_spike", client_mac=client_mac, domain=domain
    ):
        five_min_ago = _minutes_ago_iso(ts, 5)
        sf_count = db.count_recent_rcode(rcode="SERVFAIL", since_iso=five_min_ago)
        if sf_count >= SERVFAIL_SPIKE_THRESHOLD:
            alert, is_new = db.create_or_rollup_alert(
                severity="suspicious",
                rule_id="servfail_spike",
                title=f"Upstream DNS SERVFAIL spike ({sf_count} failures in 5 min)",
                summary=(
                    f"OpenWrt dnsmasq recorded {sf_count} SERVFAIL replies in 5 minutes "
                    "(possible upstream resolver or WAN outage)."
                ),
                client_mac=None,
                client_ip="upstream",
                evidence={"servfail_count_5m": sf_count, "latest_domain": domain},
                created_at=ts,
            )
            created_alerts.append(alert)
            if is_new:
                _maybe_notify_webhook(webhook_url, alert)

    if action != "query" or not domain:
        return created_alerts

    analysis = analyze_domain(domain)

    # Rule C: DoH / Private Relay canary detection
    if analysis["is_doh_canary"] and not db.is_muted(
        rule_id="doh_canary", client_mac=client_mac, domain=domain
    ):
        alert, _ = db.create_or_rollup_alert(
            severity="worth_a_look",
            rule_id="doh_canary",
            title=f"{label} queried DoH / Private Relay canary ({domain})",
            summary=(
                f"Device {label} ({client_ip}) queried {domain}. While encrypted DNS / Private Relay "
                "is active, local OpenWrt DNS visibility for this device may be bypassed."
            ),
            client_mac=client_mac,
            client_ip=client_ip,
            evidence={"domain": domain, "domain_tag": "DoH Canary"},
            created_at=ts,
        )
        created_alerts.append(alert)

    # Rule D: Suspicious TLD or high-entropy DGA-like domain
    if (analysis["is_high_risk_tld"] or analysis["is_high_entropy"]) and not db.is_muted(
        rule_id="suspicious_domain", client_mac=client_mac, domain=domain
    ):
        reasons: list[str] = []
        if analysis["is_high_risk_tld"]:
            reasons.append(f"uncommon/high-risk TLD (.{analysis['tld']})")
        if analysis["is_high_entropy"]:
            reasons.append(
                f"high-entropy label ({analysis['entropy']} bits, len {len(str(analysis['longest_label']))})"
            )
        alert, is_new = db.create_or_rollup_alert(
            severity="suspicious",
            rule_id="suspicious_domain",
            title=f"{label} queried suspicious domain {domain}",
            summary=(
                f"Device {label} ({client_ip}) queried {domain}, flagged for "
                + " and ".join(reasons)
                + "."
            ),
            client_mac=client_mac,
            client_ip=client_ip,
            evidence={
                "domain": domain,
                "query_type": query_row.get("query_type"),
                "analysis": analysis,
                "query_id": query_row.get("id"),
                "raw_line": query_row.get("raw_line"),
            },
            created_at=ts,
        )
        created_alerts.append(alert)
        if is_new:
            _maybe_notify_webhook(webhook_url, alert)

    # Rule E: Burst of newly seen domains within 10 minutes
    if is_new_domain and client_key and not db.is_muted(
        rule_id="new_domain_burst", client_mac=client_mac, domain=domain
    ):
        ten_min_ago = _minutes_ago_iso(ts, 10)
        recent_new = db.get_recent_new_domains(client_key, ten_min_ago)
        if len(recent_new) >= NEW_DOMAIN_BURST_THRESHOLD:
            severity = (
                "suspicious"
                if len(recent_new) >= NEW_DOMAIN_BURST_SUSPICIOUS
                else "worth_a_look"
            )
            alert, is_new = db.create_or_rollup_alert(
                severity=severity,
                rule_id="new_domain_burst",
                title=f"{label} queried {len(recent_new)} newly seen domains in 10 min",
                summary=(
                    f"Device {label} ({client_ip}) contacted {len(recent_new)} previously unseen "
                    "domains in a 10-minute window. Often caused by telemetry bursts, new apps, or scanning."
                ),
                client_mac=client_mac,
                client_ip=client_ip,
                evidence={
                    "new_domain_count": len(recent_new),
                    "domain_tag": analysis.get("tag") or "",
                    "sample_domains": recent_new[:20],
                    "window_minutes": 10,
                },
                created_at=ts,
            )
            created_alerts.append(alert)
            if is_new:
                _maybe_notify_webhook(webhook_url, alert)

    # Rule F: Rolling per-device query volume spike within 5 minutes
    if client_key and not db.is_muted(
        rule_id="query_spike", client_mac=client_mac, domain=domain
    ):
        five_min_ago = _minutes_ago_iso(ts, 5)
        seven_days_ago = _minutes_ago_iso(ts, 7 * 24 * 60)
        recent_count = db.count_recent_queries(
            client_mac=client_mac, client_ip=client_ip, since_iso=five_min_ago
        )
        baseline_5m = db.get_device_baseline_5m(
            client_mac=client_mac, client_ip=client_ip, since_iso=seven_days_ago
        )
        dynamic_threshold = max(QUERY_SPIKE_FLOOR, int(baseline_5m * QUERY_SPIKE_MULTIPLIER))
        if recent_count >= dynamic_threshold:
            alert, _ = db.create_or_rollup_alert(
                severity="worth_a_look",
                rule_id="query_spike",
                title=f"DNS query spike from {label} ({recent_count} queries in 5 min)",
                summary=(
                    f"Device {label} ({client_ip}) issued {recent_count} DNS queries in 5 minutes "
                    f"(threshold: {dynamic_threshold}, rolling 5m avg: {baseline_5m:.1f})."
                ),
                client_mac=client_mac,
                client_ip=client_ip,
                evidence={
                    "query_count_5m": recent_count,
                    "threshold": dynamic_threshold,
                    "baseline_5m": round(baseline_5m, 2),
                    "latest_domain": domain,
                },
                created_at=ts,
            )
            created_alerts.append(alert)

    return created_alerts
