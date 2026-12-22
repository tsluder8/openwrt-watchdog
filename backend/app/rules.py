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

try:
    from app.enrichment import extract_apex_domain
except ImportError:

    def extract_apex_domain(domain: str) -> str:
        parts = [p for p in domain.strip().lower().rstrip(".").split(".") if p]
        if len(parts) >= 2:
            return ".".join(parts[-2:])
        return parts[0] if parts else ""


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
DNS_TUNNELING_SUBDOMAINS = 12
DNS_TUNNELING_TXT_BURST = 20
WIFI_AUTH_FAILURE_THRESHOLD = 5

VALID_WEBHOOK_FORMATS = frozenset({"generic", "ntfy", "discord", "slack"})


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


def _load_rule_settings(db: WatchdogDB) -> dict[str, Any]:
    try:
        return db.get_settings()
    except Exception:
        return {}


def _setting_int(settings: dict[str, Any], key: str, default: int) -> int:
    try:
        val = settings.get(key)
        return max(1, int(val)) if val is not None else default
    except (TypeError, ValueError):
        return default


def _setting_float(settings: dict[str, Any], key: str, default: float) -> float:
    try:
        val = settings.get(key)
        return max(1.0, float(val)) if val is not None else default
    except (TypeError, ValueError):
        return default


def _resolve_webhook(
    settings: dict[str, Any], webhook_url: str, webhook_format: str
) -> tuple[str, str]:
    db_url = str(settings.get("webhook_url") or "").strip()
    db_fmt = str(settings.get("webhook_format") or "").strip().lower()
    eff_url = db_url or (webhook_url or "").strip()
    eff_fmt = db_fmt or (webhook_format or "generic").strip().lower()
    if eff_fmt not in VALID_WEBHOOK_FORMATS:
        eff_fmt = "generic"
    return eff_url, eff_fmt


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise urllib.error.HTTPError(
            req.full_url, code, f"Webhook redirect blocked ({code})", headers, fp
        )


_WEBHOOK_OPENER = urllib.request.build_opener(_NoRedirectHandler)


def _build_webhook_request(
    webhook_url: str, alert: dict[str, Any], webhook_format: str = "generic"
) -> urllib.request.Request:
    fmt = (webhook_format or "generic").strip().lower()
    if fmt not in VALID_WEBHOOK_FORMATS:
        fmt = "generic"

    severity = str(alert.get("severity") or "worth_a_look")
    rule_id = str(alert.get("rule_id") or "")
    title = str(alert.get("title") or "OpenWrt Watchdog Alert")
    summary = str(alert.get("summary") or "")

    if fmt == "ntfy":
        priority = "high" if severity == "suspicious" else "default"
        tags = "rotating_light" if severity == "suspicious" else "warning"
        clean_title = title.replace("\r", " ").replace("\n", " ")[:200]
        return urllib.request.Request(
            webhook_url,
            data=summary.encode("utf-8"),
            headers={
                "Content-Type": "text/plain; charset=utf-8",
                "Title": f"[OpenWrt Watchdog] {clean_title}",
                "Priority": priority,
                "Tags": tags,
            },
            method="POST",
        )

    if fmt == "discord":
        color = 0xE74C3C if severity == "suspicious" else 0xF39C12
        body = {
            "content": f"**[{severity.upper()}]** {title}",
            "embeds": [
                {
                    "title": title[:256],
                    "description": summary[:2000],
                    "color": color,
                    "fields": [
                        {"name": "Rule", "value": rule_id or "-", "inline": True},
                        {"name": "Severity", "value": severity, "inline": True},
                    ],
                }
            ],
        }
        return urllib.request.Request(
            webhook_url,
            data=json.dumps(body).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )

    if fmt == "slack":
        body = {
            "text": f"*[{severity.upper()}] {title}*\n{summary}\n_Rule: `{rule_id}`_",
        }
        return urllib.request.Request(
            webhook_url,
            data=json.dumps(body).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )

    # generic JSON
    payload = json.dumps(
        {
            "id": alert.get("id"),
            "severity": severity,
            "rule_id": rule_id,
            "title": title,
            "summary": summary,
            "client_mac": alert.get("client_mac"),
            "client_ip": alert.get("client_ip"),
            "created_at": alert.get("created_at"),
        }
    ).encode("utf-8")
    return urllib.request.Request(
        webhook_url,
        data=payload,
        headers={"Content-Type": "application/json"},
        method="POST",
    )


def _send_webhook_sync(req: urllib.request.Request) -> None:
    try:
        _WEBHOOK_OPENER.open(req, timeout=3)
    except Exception:
        logger.debug("Optional webhook notification failed", exc_info=True)


def _maybe_notify_webhook(
    webhook_url: str, alert: dict[str, Any], webhook_format: str = "generic"
) -> None:
    if not webhook_url or alert.get("severity") not in ("suspicious", "worth_a_look"):
        return
    parsed = urllib.parse.urlparse(webhook_url)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        logger.warning("Ignoring webhook URL with disallowed scheme: %s", parsed.scheme)
        return
    req = _build_webhook_request(webhook_url, alert, webhook_format)
    try:
        _WEBHOOK_EXECUTOR.submit(_send_webhook_sync, req)
    except Exception:
        logger.debug("Failed to enqueue webhook notification", exc_info=True)


def send_test_webhook(
    webhook_url: str, webhook_format: str = "generic"
) -> dict[str, Any]:
    fmt = (webhook_format or "generic").strip().lower()
    if fmt not in VALID_WEBHOOK_FORMATS:
        fmt = "generic"
    url = (webhook_url or "").strip()
    if not url:
        return {"ok": False, "format": fmt, "error": "No webhook URL configured"}
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        return {
            "ok": False,
            "format": fmt,
            "error": f"Disallowed webhook URL scheme: {parsed.scheme or 'missing'}",
        }
    sample_alert = {
        "id": 0,
        "severity": "worth_a_look",
        "rule_id": "webhook_test",
        "title": "Test alert from OpenWrt Network Watchdog",
        "summary": "Your OpenWrt Network Watchdog webhook integration is working.",
        "client_mac": None,
        "client_ip": None,
        "created_at": datetime.now(timezone.utc).replace(microsecond=0).isoformat(),
    }
    req = _build_webhook_request(url, sample_alert, fmt)
    try:
        with _WEBHOOK_OPENER.open(req, timeout=5) as resp:
            status = getattr(resp, "status", 200)
            return {"ok": True, "status_code": int(status), "format": fmt}
    except urllib.error.HTTPError as exc:
        return {
            "ok": False,
            "status_code": int(exc.code),
            "format": fmt,
            "error": f"HTTP {exc.code}: {exc.reason}",
        }
    except Exception as exc:
        return {"ok": False, "format": fmt, "error": str(exc)}


def _is_tunneling_subdomain(domain: str, apex: str) -> bool:
    if not apex or domain == apex or not domain.endswith("." + apex):
        return False
    prefix = domain[: -(len(apex) + 1)]
    if not prefix:
        return False
    if prefix.count(".") >= 1 and len(prefix) >= 12:
        return True
    if len(prefix) >= 22:
        return True
    return False


def evaluate_new_device(
    db: WatchdogDB,
    device: dict[str, Any],
    *,
    webhook_url: str = "",
    webhook_format: str = "generic",
) -> dict[str, Any] | None:
    mac = device["mac"]
    if db.is_muted(rule_id="new_device", client_mac=mac):
        return None
    settings = _load_rule_settings(db)
    eff_url, eff_fmt = _resolve_webhook(settings, webhook_url, webhook_format)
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
            "discovery_source": device.get("discovery_source") or "dhcp",
        },
        created_at=device.get("first_seen"),
    )
    if is_new:
        _maybe_notify_webhook(eff_url, alert, eff_fmt)
    return alert


def evaluate_wifi_event(
    db: WatchdogDB,
    wifi_event: dict[str, Any],
    *,
    webhook_url: str = "",
    webhook_format: str = "generic",
) -> dict[str, Any] | None:
    ev_type = str(wifi_event.get("event_type") or "")
    if ev_type not in ("psk_mismatch", "auth_failed"):
        return None
    mac = str(wifi_event.get("mac") or "").strip().lower() or None
    if db.is_muted(rule_id="wifi_auth_failure_burst", client_mac=mac):
        return None
    settings = _load_rule_settings(db)
    eff_url, eff_fmt = _resolve_webhook(settings, webhook_url, webhook_format)
    threshold = _setting_int(
        settings, "wifi_auth_failure_threshold", WIFI_AUTH_FAILURE_THRESHOLD
    )
    ts = str(wifi_event.get("timestamp") or "")
    ten_min_ago = _minutes_ago_iso(ts, 10)
    fail_count = db.count_recent_wifi_events(
        event_types=("psk_mismatch", "auth_failed"),
        since_iso=ten_min_ago,
        mac=mac,
    )
    if fail_count < threshold:
        return None

    label = _device_label(db, mac, None) if mac else "Wi-Fi client"
    iface = str(wifi_event.get("iface") or "wlan")
    alert, is_new = db.create_or_rollup_alert(
        severity="worth_a_look",
        rule_id="wifi_auth_failure_burst",
        title=f"Wi-Fi auth failures from {label} ({fail_count} in 10 min)",
        summary=(
            f"OpenWrt hostapd on {iface} recorded {fail_count} WPA/PSK authentication failures "
            f"in 10 minutes for {label}. Could indicate a wrong saved Wi-Fi password or brute-force attempt."
        ),
        client_mac=mac,
        client_ip=None,
        evidence={
            "iface": iface,
            "mac": mac or "",
            "failure_count_10m": fail_count,
            "latest_event_type": ev_type,
            "detail": wifi_event.get("detail") or "",
        },
        created_at=ts,
    )
    if is_new:
        _maybe_notify_webhook(eff_url, alert, eff_fmt)
    return alert


def evaluate_dns_query(
    db: WatchdogDB,
    query_row: dict[str, Any],
    is_new_domain: bool,
    *,
    webhook_url: str = "",
    webhook_format: str = "generic",
) -> list[dict[str, Any]]:
    created_alerts: list[dict[str, Any]] = []
    ts = str(query_row["timestamp"])
    client_ip = str(query_row.get("client_ip") or "")
    client_mac = query_row.get("client_mac")
    domain = str(query_row.get("domain") or "")
    action = str(query_row.get("action") or "")
    query_type = str(query_row.get("query_type") or "").upper()
    rcode = str(query_row.get("rcode") or "").upper()
    client_key = client_mac or client_ip
    label = _device_label(db, client_mac, client_ip)

    settings = _load_rule_settings(db)
    eff_url, eff_fmt = _resolve_webhook(settings, webhook_url, webhook_format)
    nxd_threshold = _setting_int(
        settings, "nxdomain_burst_threshold", NXDOMAIN_BURST_THRESHOLD
    )
    sf_threshold = _setting_int(
        settings, "servfail_spike_threshold", SERVFAIL_SPIKE_THRESHOLD
    )
    new_dom_threshold = _setting_int(
        settings, "new_domain_burst_threshold", NEW_DOMAIN_BURST_THRESHOLD
    )
    new_dom_suspicious = _setting_int(
        settings, "new_domain_burst_suspicious", NEW_DOMAIN_BURST_SUSPICIOUS
    )
    spike_floor = _setting_int(settings, "query_spike_floor", QUERY_SPIKE_FLOOR)
    spike_mult = _setting_float(
        settings, "query_spike_multiplier", QUERY_SPIKE_MULTIPLIER
    )
    tunnel_subdomains = _setting_int(
        settings, "dns_tunneling_subdomains", DNS_TUNNELING_SUBDOMAINS
    )
    tunnel_txt_burst = _setting_int(
        settings, "dns_tunneling_txt_burst", DNS_TUNNELING_TXT_BURST
    )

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
        if nxd_count >= nxd_threshold:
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
                _maybe_notify_webhook(eff_url, alert, eff_fmt)

    # Rule B: Global SERVFAIL spike (upstream DNS / ISP issue)
    if rcode == "SERVFAIL" and not db.is_muted(
        rule_id="servfail_spike", client_mac=client_mac, domain=domain
    ):
        five_min_ago = _minutes_ago_iso(ts, 5)
        sf_count = db.count_recent_rcode(rcode="SERVFAIL", since_iso=five_min_ago)
        if sf_count >= sf_threshold:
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
                _maybe_notify_webhook(eff_url, alert, eff_fmt)

    if action != "query" or not domain:
        return created_alerts

    analysis = analyze_domain(domain)

    # Rule C: DoH / Private Relay canary detection
    if analysis["is_doh_canary"] and not db.is_muted(
        rule_id="doh_canary", client_mac=client_mac, domain=domain
    ):
        alert, is_new = db.create_or_rollup_alert(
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
        if is_new:
            _maybe_notify_webhook(eff_url, alert, eff_fmt)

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
            _maybe_notify_webhook(eff_url, alert, eff_fmt)

    # Rule E: Burst of newly seen domains within 10 minutes
    if is_new_domain and client_key and not db.is_muted(
        rule_id="new_domain_burst", client_mac=client_mac, domain=domain
    ):
        ten_min_ago = _minutes_ago_iso(ts, 10)
        recent_new = db.get_recent_new_domains(client_key, ten_min_ago)
        if len(recent_new) >= new_dom_threshold:
            severity = (
                "suspicious"
                if len(recent_new) >= new_dom_suspicious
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
                _maybe_notify_webhook(eff_url, alert, eff_fmt)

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
            client_mac=client_mac,
            client_ip=client_ip,
            since_iso=seven_days_ago,
            before_iso=five_min_ago,
        )
        dynamic_threshold = max(spike_floor, int(baseline_5m * spike_mult))
        if recent_count >= dynamic_threshold:
            alert, is_new = db.create_or_rollup_alert(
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
            if is_new:
                _maybe_notify_webhook(eff_url, alert, eff_fmt)

    # Rule G: DNS tunneling / exfiltration heuristic
    if client_key and not db.is_muted(
        rule_id="dns_tunneling", client_mac=client_mac, domain=domain
    ):
        tunnel_triggered = False
        is_exempt = bool(analysis.get("is_entropy_exempt", False)) or domain.endswith(
            (".arpa", ".local")
        )
        apex = str(analysis.get("apex_domain") or extract_apex_domain(domain))

        if (
            is_new_domain
            and not is_exempt
            and apex
            and _is_tunneling_subdomain(domain, apex)
        ):
            ten_min_ago = _minutes_ago_iso(ts, 10)
            recent_subs = db.get_recent_subdomains(client_key, apex, ten_min_ago)
            deep_subs = [s for s in recent_subs if _is_tunneling_subdomain(s, apex)]
            if len(deep_subs) >= tunnel_subdomains:
                tunnel_triggered = True
                alert, is_new = db.create_or_rollup_alert(
                    severity="suspicious",
                    rule_id="dns_tunneling",
                    title=f"Possible DNS tunneling from {label} under {apex} ({len(deep_subs)} subdomains)",
                    summary=(
                        f"Device {label} ({client_ip}) queried {len(deep_subs)} distinct long/deep "
                        f"subdomains under {apex} within 10 minutes — a strong indicator of DNS tunneling or data exfiltration."
                    ),
                    client_mac=client_mac,
                    client_ip=client_ip,
                    evidence={
                        "reason": "subdomain_fanout",
                        "apex_domain": apex,
                        "subdomain_count_10m": len(deep_subs),
                        "sample_domains": deep_subs[:15],
                        "latest_domain": domain,
                    },
                    created_at=ts,
                )
                created_alerts.append(alert)
                if is_new:
                    _maybe_notify_webhook(eff_url, alert, eff_fmt)

        if not tunnel_triggered and query_type in ("TXT", "NULL"):
            five_min_ago = _minutes_ago_iso(ts, 5)
            txt_count = db.count_recent_qtype(
                client_mac=client_mac,
                client_ip=client_ip,
                query_type=("TXT", "NULL"),
                since_iso=five_min_ago,
            )
            if txt_count >= tunnel_txt_burst:
                alert, is_new = db.create_or_rollup_alert(
                    severity="suspicious",
                    rule_id="dns_tunneling",
                    title=f"Possible DNS tunneling from {label} ({txt_count} TXT/NULL queries in 5 min)",
                    summary=(
                        f"Device {label} ({client_ip}) issued {txt_count} TXT/NULL DNS queries in 5 minutes "
                        f"(latest: {domain}). High TXT/NULL volume is commonly used for DNS C2 or exfiltration."
                    ),
                    client_mac=client_mac,
                    client_ip=client_ip,
                    evidence={
                        "reason": "txt_null_burst",
                        "txt_null_count_5m": txt_count,
                        "query_type": query_type,
                        "latest_domain": domain,
                    },
                    created_at=ts,
                )
                created_alerts.append(alert)
                if is_new:
                    _maybe_notify_webhook(eff_url, alert, eff_fmt)

    return created_alerts
