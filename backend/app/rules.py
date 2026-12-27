from __future__ import annotations

import http.client
import ipaddress
import json
import logging
import math
import os
import socket
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Sequence
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from typing import TYPE_CHECKING, Any

from app.baselines import compute_spike_threshold, compute_z_score
from app.db import DEFAULT_ALERT_ROLLUP_WINDOW_HOURS, WatchdogDB, utc_now_iso
from app.db.schema import OPENWRT_UPDATE_RULE_ID
from app.domain_heuristics import (
    assess_suspicious_domain,
    is_benign_infra_domain,
    is_local_or_reverse_domain,
    is_tunneling_parent_exempt,
    is_tunneling_subdomain,
    summarize_new_domain_burst,
)
from app.enrichment import analyze_domain, is_randomized_mac
from app.security import (
    ValidatedWebhookTarget,
    resolve_and_validate_webhook_url,
    validate_webhook_url,
)
from app.webpush import maybe_notify_webpush

if TYPE_CHECKING:
    from app.cache import SingleFlightTTLCache
    from app.sse import SSEHub
    from app.wan_probe import WanOutageTracker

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
NEW_DOMAIN_BURST_WARMUP_MINUTES = 60
QUERY_SPIKE_FLOOR = 200
QUERY_SPIKE_MULTIPLIER = 4.0
NXDOMAIN_BURST_THRESHOLD = 15
SERVFAIL_SPIKE_THRESHOLD = 10
DNS_TUNNELING_SUBDOMAINS = 12
DNS_TUNNELING_TXT_BURST = 20
WIFI_AUTH_FAILURE_THRESHOLD = 5
WAN_DOWN_CONSECUTIVE_SWEEPS = 2
ROUTER_HIGH_TEMP_WARN_C = 70.0
ROUTER_HIGH_TEMP_SUSPICIOUS_C = 80.0
ROUTER_MIN_FREE_MEM_PCT = 10.0
ROUTER_HEALTH_SUSTAINED_SAMPLES = 2
WEAK_WIFI_SIGNAL_DBM = -75
WEAK_WIFI_SUSTAINED_SAMPLES = 3
WEAK_WIFI_RATE_LIMIT_HOURS = 24
DOH_CANARY_RATE_LIMIT_DAYS = 7
QUERY_SPIKE_COOLDOWN_HOURS = 6
LEARNING_MODE_SUPPRESSED_RULES = frozenset(
    {"new_device", "new_domain_burst", "query_spike"}
)

VALID_WEBHOOK_FORMATS = frozenset({"generic", "ntfy", "discord", "slack"})
VALID_NOTIFY_LEVELS = frozenset({"none", "urgent", "all"})
VALID_NOTIFY_CATEGORIES = frozenset({"security", "dns", "devices", "router", "wifi"})

RULE_CATEGORIES: dict[str, str] = {
    "suspicious_domain": "security",
    "dns_tunneling": "security",
    "doh_canary": "security",
    "new_domain_burst": "dns",
    "query_spike": "dns",
    "nxdomain_burst": "dns",
    "servfail_spike": "dns",
    "new_device": "devices",
    "wan_down": "router",
    "router_high_temp": "router",
    "router_high_memory": "router",
    OPENWRT_UPDATE_RULE_ID: "router",
    "wifi_auth_failure_burst": "wifi",
    "weak_wifi_signal": "wifi",
}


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


def _setting_float(
    settings: dict[str, Any], key: str, default: float, *, min_val: float = 1.0
) -> float:
    try:
        val = settings.get(key)
        return max(min_val, float(val)) if val is not None else default
    except (TypeError, ValueError):
        return default


def _setting_neg_int(
    settings: dict[str, Any],
    key: str,
    default: int,
    *,
    min_val: int = -100,
    max_val: int = -30,
) -> int:
    try:
        val = settings.get(key)
        if val is None:
            return default
        return max(min_val, min(max_val, int(val)))
    except (TypeError, ValueError):
        return default


def resolve_notify_level(
    rule_id: str, settings: dict[str, Any] | None = None
) -> str:
    """Resolve effective webhook notify level ('none' | 'urgent' | 'all') for a rule.

    Precedence: per-rule override > per-category override > global notify_level > 'all'.
    """
    cfg = settings or {}
    rules_map = cfg.get("notify_rules")
    if isinstance(rules_map, dict):
        val = str(rules_map.get(rule_id) or "").strip().lower()
        if val in VALID_NOTIFY_LEVELS:
            return val
    category = RULE_CATEGORIES.get(rule_id, "")
    cats_map = cfg.get("notify_categories")
    if category and isinstance(cats_map, dict):
        val = str(cats_map.get(category) or "").strip().lower()
        if val in VALID_NOTIFY_LEVELS:
            return val
    global_level = str(cfg.get("notify_level") or "all").strip().lower()
    return global_level if global_level in VALID_NOTIFY_LEVELS else "all"


def should_notify_webhook(
    alert: dict[str, Any], settings: dict[str, Any] | None = None
) -> bool:
    """Return True if an alert should fire a webhook under current notify granularity."""
    severity = str(alert.get("severity") or "")
    rule_id = str(alert.get("rule_id") or "")
    level = resolve_notify_level(rule_id, settings)
    if level == "none":
        return False
    if level == "urgent":
        return severity == "suspicious"
    return severity in ("normal", "worth_a_look", "suspicious")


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


def _connect_pinned_socket(
    pinned_ips: Sequence[str],
    port: int,
    timeout: Any,
    source_address: tuple[str, int] | None = None,
) -> socket.socket:
    """Open a TCP socket directly to a pre-validated IP literal.

    Never calls ``socket.getaddrinfo()`` so a DNS change after validation
    cannot redirect the outbound webhook connection.
    """
    if not pinned_ips:
        raise ValueError("No validated IP addresses available for webhook target")
    last_err: OSError | None = None
    for ip_str in pinned_ips:
        addr = ipaddress.ip_address(ip_str)
        family = socket.AF_INET6 if addr.version == 6 else socket.AF_INET
        sockaddr: tuple[Any, ...] = (
            (ip_str, port, 0, 0) if family == socket.AF_INET6 else (ip_str, port)
        )
        sock = socket.socket(family, socket.SOCK_STREAM)
        try:
            if timeout is not socket._GLOBAL_DEFAULT_TIMEOUT:
                sock.settimeout(timeout)
            if source_address:
                sock.bind(source_address)
            sock.connect(sockaddr)
            return sock
        except OSError as exc:
            last_err = exc
            sock.close()
    assert last_err is not None
    raise last_err


class _PinnedHTTPConnection(http.client.HTTPConnection):
    def __init__(
        self,
        host: str,
        port: int | None = None,
        *,
        pinned_ips: Sequence[str],
        **kwargs: Any,
    ) -> None:
        super().__init__(host, port=port, **kwargs)
        self._pinned_ips = tuple(pinned_ips)

    def connect(self) -> None:
        self.sock = _connect_pinned_socket(
            self._pinned_ips, self.port, self.timeout, self.source_address
        )
        if self._tunnel_host:
            self._tunnel()


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    def __init__(
        self,
        host: str,
        port: int | None = None,
        *,
        pinned_ips: Sequence[str],
        server_hostname: str | None = None,
        **kwargs: Any,
    ) -> None:
        super().__init__(host, port=port, **kwargs)
        self._pinned_ips = tuple(pinned_ips)
        self._server_hostname = server_hostname

    def connect(self) -> None:
        raw_sock = _connect_pinned_socket(
            self._pinned_ips, self.port, self.timeout, self.source_address
        )
        if self._tunnel_host:
            self.sock = raw_sock
            self._tunnel()
            server_hostname = self._tunnel_host
        else:
            server_hostname = (
                self._server_hostname
                if self._server_hostname is not None
                else self.host.rstrip(".")
            )
        try:
            self.sock = self._context.wrap_socket(
                raw_sock, server_hostname=server_hostname
            )
        except BaseException:
            raw_sock.close()
            raise


class _PinnedHTTPHandler(urllib.request.HTTPHandler):
    def http_open(self, req: urllib.request.Request):
        pinned_ips = getattr(req, "_pinned_ips", None)
        if not pinned_ips:
            raise ValueError("Webhook request is missing validated pinned IP addresses")
        return self.do_open(
            lambda host, **kwargs: _PinnedHTTPConnection(
                host, pinned_ips=pinned_ips, **kwargs
            ),
            req,
        )


class _PinnedHTTPSHandler(urllib.request.HTTPSHandler):
    def https_open(self, req: urllib.request.Request):
        pinned_ips = getattr(req, "_pinned_ips", None)
        if not pinned_ips:
            raise ValueError("Webhook request is missing validated pinned IP addresses")
        server_hostname = getattr(req, "_pinned_hostname", None)
        return self.do_open(
            lambda host, **kwargs: _PinnedHTTPSConnection(
                host,
                pinned_ips=pinned_ips,
                server_hostname=server_hostname,
                context=self._context,
                **kwargs,
            ),
            req,
        )


def _attach_pinned_target(
    req: urllib.request.Request, target: ValidatedWebhookTarget
) -> urllib.request.Request:
    req._pinned_ips = target.addresses  # type: ignore[attr-defined]
    req._pinned_hostname = target.hostname  # type: ignore[attr-defined]
    return req


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise urllib.error.HTTPError(
            req.full_url, code, f"Webhook redirect blocked ({code})", headers, fp
        )


_WEBHOOK_OPENER = urllib.request.build_opener(
    urllib.request.ProxyHandler({}),
    _PinnedHTTPHandler,
    _PinnedHTTPSHandler,
    _NoRedirectHandler,
)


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
        if severity == "suspicious":
            priority, tags = "high", "rotating_light"
        elif severity == "normal":
            priority, tags = "low", "information_source"
        else:
            priority, tags = "default", "warning"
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
        if severity == "suspicious":
            color = 0xE74C3C
        elif severity == "normal":
            color = 0x3498DB
        else:
            color = 0xF39C12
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


def _allow_private_webhooks(override: bool | None = None) -> bool:
    if override is not None:
        return override
    return os.environ.get(
        "WATCHDOG_ALLOW_PRIVATE_WEBHOOKS", "0"
    ).strip().lower() in ("1", "true", "yes", "on")


def _send_webhook_sync(
    req: urllib.request.Request, *, allow_private: bool | None = None
) -> None:
    try:
        target = resolve_and_validate_webhook_url(
            req.full_url, allow_private=_allow_private_webhooks(allow_private)
        )
    except ValueError as exc:
        logger.warning("Blocked webhook dispatch: %s", exc)
        return
    _attach_pinned_target(req, target)
    try:
        with _WEBHOOK_OPENER.open(req, timeout=3):
            pass
    except Exception:
        logger.debug("Optional webhook notification failed", exc_info=True)


def _maybe_notify_webhook(
    webhook_url: str,
    alert: dict[str, Any],
    webhook_format: str = "generic",
    *,
    settings: dict[str, Any] | None = None,
    allow_private: bool | None = None,
) -> None:
    if not webhook_url or not should_notify_webhook(alert, settings):
        return
    eff_allow_private = _allow_private_webhooks(allow_private)
    try:
        validated_url = validate_webhook_url(
            webhook_url, allow_private=eff_allow_private
        )
    except ValueError as exc:
        logger.warning("Ignoring blocked webhook URL: %s", exc)
        return
    req = _build_webhook_request(validated_url, alert, webhook_format)
    try:
        _WEBHOOK_EXECUTOR.submit(
            _send_webhook_sync, req, allow_private=eff_allow_private
        )
    except Exception:
        logger.debug("Failed to enqueue webhook notification", exc_info=True)


def _dispatch_alert_notifications(
    db: WatchdogDB,
    webhook_url: str,
    alert: dict[str, Any],
    webhook_format: str = "generic",
    *,
    settings: dict[str, Any] | None = None,
) -> None:
    def send() -> None:
        _maybe_notify_webhook(webhook_url, alert, webhook_format, settings=settings)
        rule_id = str(alert.get("rule_id") or "")
        maybe_notify_webpush(
            db,
            alert,
            settings=settings,
            resolved_rule_level=resolve_notify_level(rule_id, settings),
        )

    db.after_commit(send)  # Not for an alert that a failed transaction takes back


def _emit_alert_sse(
    sse_hub: SSEHub | None,
    alert: dict[str, Any],
    *,
    read_cache: SingleFlightTTLCache | None = None,
) -> None:
    if read_cache is not None:
        read_cache.invalidate("overview")
    if sse_hub is not None:
        sse_hub.publish(
            "alert",
            reason=str(alert.get("rule_id") or "alert"),
        )


def send_test_webhook(
    webhook_url: str,
    webhook_format: str = "generic",
    *,
    allow_private: bool | None = None,
) -> dict[str, Any]:
    fmt = (webhook_format or "generic").strip().lower()
    if fmt not in VALID_WEBHOOK_FORMATS:
        fmt = "generic"
    url = (webhook_url or "").strip()
    if not url:
        return {"ok": False, "format": fmt, "error": "No webhook URL configured"}
    try:
        target = resolve_and_validate_webhook_url(
            url, allow_private=_allow_private_webhooks(allow_private)
        )
    except ValueError as exc:
        return {"ok": False, "format": fmt, "error": str(exc)}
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
    req = _attach_pinned_target(
        _build_webhook_request(target.url, sample_alert, fmt), target
    )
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
    return is_tunneling_subdomain(domain, apex)


def _client_burst_context(
    db: WatchdogDB,
    client_mac: str | None,
    client_ip: str | None,
    ts_iso: str,
) -> tuple[bool, bool]:
    """Return ``(is_ephemeral_identity, is_newly_seen)`` for new_domain_burst."""
    is_ephemeral_identity = (not client_mac) or is_randomized_mac(client_mac)
    if not client_mac:
        return is_ephemeral_identity, True
    dev = db.get_device(client_mac)
    if not dev:
        return is_ephemeral_identity, True
    first_seen = str(dev.get("first_seen") or "")
    if not first_seen:
        return is_ephemeral_identity, True
    try:
        dt_now = datetime.fromisoformat(ts_iso)
        dt_first = datetime.fromisoformat(first_seen)
        is_newly_seen = (dt_now - dt_first) < timedelta(
            minutes=NEW_DOMAIN_BURST_WARMUP_MINUTES
        )
    except ValueError:
        is_newly_seen = False
    return is_ephemeral_identity, is_newly_seen


def evaluate_new_device(
    db: WatchdogDB,
    device: dict[str, Any],
    *,
    webhook_url: str = "",
    webhook_format: str = "generic",
    sse_hub: SSEHub | None = None,
    read_cache: SingleFlightTTLCache | None = None,
) -> dict[str, Any] | None:
    mac = device["mac"]
    if db.is_muted(rule_id="new_device", client_mac=mac):
        return None
    settings = _load_rule_settings(db)
    if db.is_learning_mode_active(now=device.get("first_seen"), settings=settings):
        return None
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
        _dispatch_alert_notifications(db, eff_url, alert, eff_fmt, settings=settings)
    _emit_alert_sse(sse_hub, alert, read_cache=read_cache)
    return alert


def evaluate_wifi_event(
    db: WatchdogDB,
    wifi_event: dict[str, Any],
    *,
    webhook_url: str = "",
    webhook_format: str = "generic",
    sse_hub: SSEHub | None = None,
    read_cache: SingleFlightTTLCache | None = None,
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
        until_iso=ts,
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
        _dispatch_alert_notifications(db, eff_url, alert, eff_fmt, settings=settings)
    _emit_alert_sse(sse_hub, alert, read_cache=read_cache)
    return alert


def evaluate_dns_query(
    db: WatchdogDB,
    query_row: dict[str, Any],
    is_new_domain: bool,
    *,
    outcome_known: bool = True,
    webhook_url: str = "",
    webhook_format: str = "generic",
    sse_hub: SSEHub | None = None,
    read_cache: SingleFlightTTLCache | None = None,
) -> list[dict[str, Any]]:
    """Run the rules for a stored DNS line and return the alerts.

    With ``outcome_known=False``, a query runs only the rules that alert on blocked
    lookups too: a blocked malware domain still points to an infected device. The caller
    then calls ``evaluate_unblocked_query()`` unless the lookup turns out to be blocked.
    """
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
    tunnel_subdomains = _setting_int(
        settings, "dns_tunneling_subdomains", DNS_TUNNELING_SUBDOMAINS
    )
    tunnel_txt_burst = _setting_int(
        settings, "dns_tunneling_txt_burst", DNS_TUNNELING_TXT_BURST
    )

    # Rule A: NXDOMAIN burst (broken IoT retry loop or DGA)
    if (
        rcode == "NXDOMAIN"
        and client_key
        and not is_local_or_reverse_domain(domain)
        and not db.is_muted(
            rule_id="nxdomain_burst", client_mac=client_mac, domain=domain
        )
    ):
        ten_min_ago = _minutes_ago_iso(ts, 10)
        nxd_count = db.count_recent_rcode(
            rcode="NXDOMAIN",
            since_iso=ten_min_ago,
            until_iso=ts,
            client_mac=client_mac,
            client_ip=client_ip,
            exclude_local_domains=True,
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
                _dispatch_alert_notifications(db, eff_url, alert, eff_fmt, settings=settings)

    # Rule B: Global SERVFAIL spike (upstream DNS / ISP issue)
    if rcode == "SERVFAIL" and not db.is_muted(
        rule_id="servfail_spike", client_mac=client_mac, domain=domain
    ):
        five_min_ago = _minutes_ago_iso(ts, 5)
        sf_count = db.count_recent_rcode(
            rcode="SERVFAIL", since_iso=five_min_ago, until_iso=ts
        )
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
                _dispatch_alert_notifications(db, eff_url, alert, eff_fmt, settings=settings)

    if action != "query" or not domain:
        for alert in created_alerts:
            _emit_alert_sse(sse_hub, alert, read_cache=read_cache)
        return created_alerts

    analysis = analyze_domain(domain)

    # Rule D: Suspicious TLD or high-entropy DGA-like domain
    suspicious_eval = assess_suspicious_domain(domain, base_analysis=analysis)
    if suspicious_eval["should_alert"] and not db.is_muted(
        rule_id="suspicious_domain", client_mac=client_mac, domain=domain
    ):
        reasons = list(suspicious_eval["reasons"])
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
                "analysis": suspicious_eval["analysis"],
                "query_id": query_row.get("id"),
                "raw_line": query_row.get("raw_line"),
            },
            created_at=ts,
        )
        created_alerts.append(alert)
        if is_new:
            _dispatch_alert_notifications(db, eff_url, alert, eff_fmt, settings=settings)

    # Rule G: DNS tunneling / exfiltration heuristic
    if client_key and not db.is_muted(
        rule_id="dns_tunneling", client_mac=client_mac, domain=domain
    ):
        tunnel_triggered = False
        apex = str(analysis.get("apex_domain") or extract_apex_domain(domain))
        is_exempt = bool(analysis.get("is_entropy_exempt", False)) or is_tunneling_parent_exempt(
            domain, apex
        )

        if (
            is_new_domain
            and not is_exempt
            and apex
            and _is_tunneling_subdomain(domain, apex)
        ):
            ten_min_ago = _minutes_ago_iso(ts, 10)
            recent_subs = db.get_recent_subdomains(client_key, apex, ten_min_ago, ts)
            deep_subs = [
                s
                for s in recent_subs
                if not is_tunneling_parent_exempt(s, apex)
                and _is_tunneling_subdomain(s, apex)
            ]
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
                    _dispatch_alert_notifications(db, eff_url, alert, eff_fmt, settings=settings)

        if not tunnel_triggered and not is_exempt and query_type in ("TXT", "NULL"):
            five_min_ago = _minutes_ago_iso(ts, 5)
            txt_count = db.count_recent_qtype(
                client_mac=client_mac,
                client_ip=client_ip,
                query_type=("TXT", "NULL"),
                since_iso=five_min_ago,
                until_iso=ts,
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
                    _dispatch_alert_notifications(db, eff_url, alert, eff_fmt, settings=settings)

    if outcome_known:
        created_alerts += evaluate_unblocked_query(
            db,
            query_row,
            is_new_domain,
            webhook_url=webhook_url,
            webhook_format=webhook_format,
        )

    for alert in created_alerts:
        _emit_alert_sse(sse_hub, alert, read_cache=read_cache)
    return created_alerts


def evaluate_unblocked_query(
    db: WatchdogDB,
    query_row: dict[str, Any],
    is_new_domain: bool,
    *,
    local_miss: bool = False,
    webhook_url: str = "",
    webhook_format: str = "generic",
    sse_hub: SSEHub | None = None,
    read_cache: SingleFlightTTLCache | None = None,
) -> list[dict[str, Any]]:
    """Run the rules that ignore blocked lookups, for a query that was not blocked.

    ``local_miss`` means the router answered that it does not know this local name.
    ``query_spike`` ignores such a query too.
    """
    created_alerts: list[dict[str, Any]] = []
    ts = str(query_row["timestamp"])
    client_ip = str(query_row.get("client_ip") or "")
    client_mac = query_row.get("client_mac")
    domain = str(query_row.get("domain") or "")
    client_key = client_mac or client_ip
    if not domain:
        return created_alerts
    label = _device_label(db, client_mac, client_ip)
    analysis = analyze_domain(domain)

    settings = _load_rule_settings(db)
    eff_url, eff_fmt = _resolve_webhook(settings, webhook_url, webhook_format)
    learning_active = db.is_learning_mode_active(now=ts, settings=settings)
    rollup_hours = _setting_int(
        settings, "alert_rollup_window_hours", DEFAULT_ALERT_ROLLUP_WINDOW_HOURS
    )
    doh_canary_enabled = bool(settings.get("doh_canary_alerts_enabled", True))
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

    # Rule C: DoH / Private Relay canary detection (normal severity, 7d per-client rate limit)
    if (
        doh_canary_enabled
        and analysis["is_doh_canary"]
        and not db.is_muted(
            rule_id="doh_canary", client_mac=client_mac, domain=domain
        )
    ):
        # A blocked canary keeps the device on the router's DNS. With a blocklist in a
        # hosts file, only its A and AAAA lookups are blocked, not HTTPS.
        allow_doh = domain not in db.get_recent_blocked_domains(
            client_key, _minutes_ago_iso(ts, 10), ts
        )
        if allow_doh and (client_mac or client_ip):
            rate_limit_since = _minutes_ago_iso(
                ts, DOH_CANARY_RATE_LIMIT_DAYS * 24 * 60
            )
            recent_doh = db.get_latest_alert_for_rule(
                rule_id="doh_canary",
                client_mac=client_mac,
                client_ip=client_ip,
                since_iso=rate_limit_since,
                time_column="last_seen_at",
            )
            if recent_doh is not None:
                rollup_since = _minutes_ago_iso(ts, rollup_hours * 60)
                allow_doh = (
                    recent_doh.get("status") == "open"
                    and str(recent_doh.get("last_seen_at") or "") >= rollup_since
                )
        if allow_doh:
            alert, is_new = db.create_or_rollup_alert(
                severity="normal",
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
                _dispatch_alert_notifications(
                    db, eff_url, alert, eff_fmt, settings=settings
                )

    # Rule E: Burst of newly seen non-benign registrable parent domains within 10 minutes
    if (
        not learning_active
        and is_new_domain
        and client_key
        and not is_local_or_reverse_domain(domain)
        and not is_benign_infra_domain(domain)
        and not db.is_muted(
            rule_id="new_domain_burst", client_mac=client_mac, domain=domain
        )
    ):
        ten_min_ago = _minutes_ago_iso(ts, 10)
        blocked = db.get_recent_blocked_domains(client_key, ten_min_ago, ts)
        recent_new = [
            name
            for name in db.get_recent_new_domains(client_key, ten_min_ago, ts)
            if name not in blocked
        ]
        burst = summarize_new_domain_burst(recent_new)
        non_benign_count = len(burst["non_benign_parents"])
        risky_count = len(burst["risky_parents"])
        is_ephemeral_identity, is_newly_seen = _client_burst_context(
            db, client_mac, client_ip, ts
        )
        lacks_baseline = is_ephemeral_identity or is_newly_seen
        effective_threshold = (
            math.ceil(new_dom_threshold * 1.5)
            if is_ephemeral_identity
            else new_dom_threshold
        )
        if non_benign_count >= effective_threshold:
            is_risk_corroborated = (
                non_benign_count >= new_dom_suspicious and risky_count >= 2
            )
            is_established_extreme = (
                (not lacks_baseline)
                and non_benign_count >= new_dom_suspicious
                and (risky_count >= 1 or non_benign_count >= new_dom_suspicious * 2)
            )
            severity = (
                "suspicious"
                if (is_risk_corroborated or is_established_extreme)
                else "worth_a_look"
            )
            alert, is_new = db.create_or_rollup_alert(
                severity=severity,
                rule_id="new_domain_burst",
                title=f"{label} queried {non_benign_count} newly seen parent domains in 10 min",
                summary=(
                    f"Device {label} ({client_ip}) contacted {non_benign_count} previously unseen "
                    f"non-infrastructure parent domains ({burst['raw_count']} raw hostnames) in a "
                    "10-minute window. Often caused by telemetry bursts, new apps, or scanning."
                ),
                client_mac=client_mac,
                client_ip=client_ip,
                evidence={
                    "new_domain_count": non_benign_count,
                    "unique_parent_count": len(burst["unique_parents"]),
                    "non_benign_parent_count": non_benign_count,
                    "raw_new_domain_count": burst["raw_count"],
                    "risky_parent_count": risky_count,
                    "lacks_baseline": lacks_baseline,
                    "domain_tag": analysis.get("tag") or "",
                    "sample_parents": burst["non_benign_parents"][:20],
                    "sample_domains": burst["sample_non_benign_domains"][:20],
                    "window_minutes": 10,
                },
                created_at=ts,
            )
            created_alerts.append(alert)
            if is_new:
                _dispatch_alert_notifications(db, eff_url, alert, eff_fmt, settings=settings)

    # Rule F: Time-of-week log1p(x) Welford->EWMA per-device query volume spike (5 min)
    if client_key and not local_miss:
        # Always advance the 168-slot baseline so diurnal/weekly patterns warm up
        # even during first-run learning mode or temporary mute windows.
        estimate = db.query_baselines.evaluate_client(
            client_key=client_key,
            client_mac=client_mac,
            client_ip=client_ip,
            timestamp_iso=ts,
        )
        if not learning_active and not db.is_muted(
            rule_id="query_spike", client_mac=client_mac, domain=domain
        ):
            five_min_ago = _minutes_ago_iso(ts, 5)
            recent_count = db.count_recent_spike_queries(
                client_mac=client_mac,
                client_ip=client_ip,
                since_iso=five_min_ago,
                until_iso=ts,
            )
            dynamic_threshold, stat_threshold = compute_spike_threshold(
                estimate,
                spike_floor=spike_floor,
                spike_multiplier=spike_mult,
            )
            if recent_count >= dynamic_threshold:
                cooldown_since = _minutes_ago_iso(
                    ts, QUERY_SPIKE_COOLDOWN_HOURS * 60
                )
                recent_spike = db.get_latest_alert_for_rule(
                    rule_id="query_spike",
                    client_mac=client_mac,
                    client_ip=client_ip,
                    since_iso=cooldown_since,
                    time_column="last_seen_at",
                )
                allow_spike = True
                if recent_spike is not None:
                    rollup_since = _minutes_ago_iso(ts, rollup_hours * 60)
                    allow_spike = (
                        recent_spike.get("status") == "open"
                        and str(recent_spike.get("last_seen_at") or "") >= rollup_since
                    )
                if allow_spike:
                    z_score = compute_z_score(estimate, recent_count)
                    alert, is_new = db.create_or_rollup_alert(
                        severity="worth_a_look",
                        rule_id="query_spike",
                        title=f"DNS query spike from {label} ({recent_count} queries in 5 min)",
                        summary=(
                            f"Device {label} ({client_ip}) issued {recent_count} DNS queries in 5 minutes, "
                            "not counting blocked ones and unknown local names "
                            f"(threshold: {dynamic_threshold}, time-of-week 5m baseline: {estimate.baseline_5m:.1f}, "
                            f"slot {estimate.slot}/168)."
                        ),
                        client_mac=client_mac,
                        client_ip=client_ip,
                        evidence={
                            "query_count_5m": recent_count,
                            "threshold": dynamic_threshold,
                            "baseline_5m": round(estimate.baseline_5m, 2),
                            "baseline_source": estimate.source,
                            "baseline_phase": estimate.phase,
                            "hour_of_week_slot": estimate.slot,
                            "slot_samples": estimate.slot_sample_count,
                            "effective_samples": estimate.sample_count,
                            "log_mean": round(estimate.log_mean, 4),
                            "log_std": round(estimate.log_std, 4),
                            "stat_threshold": round(stat_threshold, 2),
                            "z_score": round(z_score, 2) if z_score is not None else None,
                            "latest_domain": domain,
                        },
                        created_at=ts,
                    )
                    created_alerts.append(alert)
                    if is_new:
                        _dispatch_alert_notifications(
                            db, eff_url, alert, eff_fmt, settings=settings
                        )

    for alert in created_alerts:
        _emit_alert_sse(sse_hub, alert, read_cache=read_cache)
    return created_alerts


def evaluate_wan_down(
    db: WatchdogDB,
    *,
    consecutive_failed_sweeps: int,
    targets_down: Sequence[str],
    outage: dict[str, Any] | None = None,
    timestamp: str | None = None,
    webhook_url: str = "",
    webhook_format: str = "generic",
    sse_hub: SSEHub | None = None,
    read_cache: SingleFlightTTLCache | None = None,
) -> dict[str, Any] | None:
    """Trigger a suspicious ``wan_down`` alert after N consecutive all-target failed sweeps."""
    settings = _load_rule_settings(db)
    threshold = _setting_int(
        settings, "wan_down_consecutive_sweeps", WAN_DOWN_CONSECUTIVE_SWEEPS
    )
    if consecutive_failed_sweeps < threshold:
        return None
    if db.is_muted(rule_id="wan_down"):
        return None

    eff_url, eff_fmt = _resolve_webhook(settings, webhook_url, webhook_format)
    targets_list = sorted({str(t).strip() for t in targets_down if str(t).strip()})
    ts = (timestamp or "").strip() or utc_now_iso()
    targets_label = ", ".join(targets_list) if targets_list else "all probe targets"

    alert, is_new = db.create_or_rollup_alert(
        severity="suspicious",
        rule_id="wan_down",
        title=f"WAN connectivity down ({consecutive_failed_sweeps} consecutive failed sweeps)",
        summary=(
            f"All WAN probe targets ({targets_label}) failed for {consecutive_failed_sweeps} "
            f"consecutive sweeps (threshold: {threshold}). Check your ISP link, modem, or OpenWrt WAN interface."
        ),
        client_mac=None,
        client_ip="wan",
        evidence={
            "consecutive_failed_sweeps": consecutive_failed_sweeps,
            "threshold_sweeps": threshold,
            "targets_down": targets_list,
            "outage_id": outage.get("id") if outage else None,
            "outage_started_at": outage.get("started_at") if outage else None,
        },
        created_at=ts,
    )
    if is_new:
        _dispatch_alert_notifications(db, eff_url, alert, eff_fmt, settings=settings)
    _emit_alert_sse(sse_hub, alert, read_cache=read_cache)
    return alert


def process_wan_probe_sweep(
    db: WatchdogDB,
    tracker: WanOutageTracker,
    results: Sequence[dict[str, Any]],
    *,
    webhook_url: str = "",
    webhook_format: str = "generic",
    sse_hub: SSEHub | None = None,
    read_cache: SingleFlightTTLCache | None = None,
) -> tuple[dict[str, Any] | None, dict[str, Any] | None]:
    """Update ``WanOutageTracker`` and evaluate ``wan_down`` on one completed probe sweep."""
    outage_event = tracker.process_sweep(results)
    alert: dict[str, Any] | None = None
    if tracker.consecutive_failed_sweeps > 0 and tracker.open_outage is not None:
        latest_ts = max(
            (str(r.get("timestamp") or "") for r in results if str(r.get("timestamp") or "")),
            default=utc_now_iso(),
        )
        alert = evaluate_wan_down(
            db,
            consecutive_failed_sweeps=tracker.consecutive_failed_sweeps,
            targets_down=tracker.open_outage.get("targets_down") or [],
            outage=tracker.open_outage,
            timestamp=latest_ts,
            webhook_url=webhook_url,
            webhook_format=webhook_format,
            sse_hub=sse_hub,
            read_cache=read_cache,
        )
    if sse_hub is not None and results:
        sse_hub.publish("telemetry", reason="wan_probe")
    return outage_event, alert


def evaluate_router_health(
    db: WatchdogDB,
    snapshot: dict[str, Any],
    *,
    webhook_url: str = "",
    webhook_format: str = "generic",
    sse_hub: SSEHub | None = None,
    read_cache: SingleFlightTTLCache | None = None,
) -> list[dict[str, Any]]:
    """Evaluate sustained router SoC temperature and available RAM health rules."""
    created_alerts: list[dict[str, Any]] = []
    ts = str(snapshot.get("timestamp") or utc_now_iso())
    router_name = str(snapshot.get("router_name") or "OpenWrt")

    settings = _load_rule_settings(db)
    eff_url, eff_fmt = _resolve_webhook(settings, webhook_url, webhook_format)
    sustained = _setting_int(
        settings, "router_health_sustained_samples", ROUTER_HEALTH_SUSTAINED_SAMPLES
    )
    warn_c = _setting_float(
        settings, "router_high_temp_warn_c", ROUTER_HIGH_TEMP_WARN_C, min_val=30.0
    )
    suspicious_c = _setting_float(
        settings,
        "router_high_temp_suspicious_c",
        ROUTER_HIGH_TEMP_SUSPICIOUS_C,
        min_val=30.0,
    )
    eff_suspicious_c = max(warn_c, suspicious_c)
    min_free_mem_pct = _setting_float(
        settings, "router_min_free_mem_pct", ROUTER_MIN_FREE_MEM_PCT, min_val=1.0
    )

    window_since = _minutes_ago_iso(ts, 30)
    recent = db.get_recent_router_snapshots(limit=sustained, since_iso=window_since)
    if len(recent) < sustained:
        return created_alerts

    # Rule H: Sustained high router SoC temperature
    if not db.is_muted(rule_id="router_high_temp"):
        temps = [
            float(r["temp_c"])
            for r in recent
            if r.get("temp_c") is not None
        ]
        if len(temps) == sustained:
            latest_temp = temps[0]
            severity: str | None = None
            threshold_hit = warn_c
            if all(t >= eff_suspicious_c for t in temps):
                severity = "suspicious"
                threshold_hit = eff_suspicious_c
            elif all(t >= warn_c for t in temps):
                severity = "worth_a_look"
                threshold_hit = warn_c

            if severity is not None:
                level_word = "critical" if severity == "suspicious" else "elevated"
                alert, is_new = db.create_or_rollup_alert(
                    severity=severity,
                    rule_id="router_high_temp",
                    title=f"Router SoC temperature {level_word}: {latest_temp:.1f} °C ({router_name})",
                    summary=(
                        f"{router_name} SoC temperature remained at or above {threshold_hit:.1f} °C "
                        f"for {sustained} consecutive snapshots (latest: {latest_temp:.1f} °C, "
                        f"recent: {', '.join(f'{t:.1f} °C' for t in temps)}). Check ventilation, load, or ambient heat."
                    ),
                    client_mac=None,
                    client_ip="router",
                    evidence={
                        "router_name": router_name,
                        "temp_c": latest_temp,
                        "recent_temps_c": temps,
                        "warn_threshold_c": warn_c,
                        "suspicious_threshold_c": eff_suspicious_c,
                        "sustained_samples": sustained,
                    },
                    created_at=ts,
                )
                created_alerts.append(alert)
                if is_new:
                    _dispatch_alert_notifications(db, eff_url, alert, eff_fmt, settings=settings)

    # Rule I: Sustained low router available RAM
    if not db.is_muted(rule_id="router_high_memory"):
        free_pcts: list[float] = []
        for r in recent:
            tot = r.get("mem_total_kb")
            avail = r.get("mem_available_kb")
            if tot is not None and tot > 0 and avail is not None and avail >= 0:
                free_pcts.append(round((float(avail) / float(tot)) * 100.0, 1))
        if len(free_pcts) == sustained and all(fp < min_free_mem_pct for fp in free_pcts):
            latest_free = free_pcts[0]
            latest_used = round(max(0.0, min(100.0, 100.0 - latest_free)), 1)
            mem_avail_kb = recent[0].get("mem_available_kb")
            mem_total_kb = recent[0].get("mem_total_kb")
            alert, is_new = db.create_or_rollup_alert(
                severity="worth_a_look",
                rule_id="router_high_memory",
                title=f"Router available RAM low: {latest_free:.1f}% free ({router_name})",
                summary=(
                    f"{router_name} available RAM stayed below {min_free_mem_pct:.1f}% free "
                    f"({latest_used:.1f}% used; {mem_avail_kb} / {mem_total_kb} KiB) "
                    f"for {sustained} consecutive snapshots."
                ),
                client_mac=None,
                client_ip="router",
                evidence={
                    "router_name": router_name,
                    "free_mem_pct": latest_free,
                    "used_mem_pct": latest_used,
                    "recent_free_mem_pcts": free_pcts,
                    "mem_available_kb": mem_avail_kb,
                    "mem_total_kb": mem_total_kb,
                    "threshold_min_free_pct": min_free_mem_pct,
                    "sustained_samples": sustained,
                },
                created_at=ts,
            )
            created_alerts.append(alert)
            if is_new:
                _dispatch_alert_notifications(db, eff_url, alert, eff_fmt, settings=settings)

    for alert in created_alerts:
        _emit_alert_sse(sse_hub, alert, read_cache=read_cache)
    return created_alerts


def evaluate_openwrt_update(
    db: WatchdogDB,
    release_status: dict[str, Any],
    *,
    router_name: str = "",
    webhook_url: str = "",
    webhook_format: str = "generic",
    sse_hub: SSEHub | None = None,
    read_cache: SingleFlightTTLCache | None = None,
) -> dict[str, Any] | None:
    """Alert once per OpenWrt release, and close the alert when the router is up to date.

    Returns the alert if a new one was created.
    """
    if release_status.get("source") != "upstream":
        return None  # Off, offline, or not a stable release: nothing is known.

    update = release_status.get("update_version")
    if update:
        if db.is_muted(rule_id=OPENWRT_UPDATE_RULE_ID):
            return None
        last = db.get_latest_alert_for_rule(
            rule_id=OPENWRT_UPDATE_RULE_ID, client_ip="router"
        )
        if last and last["evidence"].get("update_version") == update:
            return None

    # The router was upgraded, or an even newer release replaces the one in the open alert.
    closed = db.ack_all_alerts(rule_id=OPENWRT_UPDATE_RULE_ID)
    if not update:
        if closed:
            _emit_alert_sse(
                sse_hub, {"rule_id": OPENWRT_UPDATE_RULE_ID}, read_cache=read_cache
            )
        return None

    installed = release_status.get("installed_version")
    name = router_name or "OpenWrt"
    settings = _load_rule_settings(db)
    eff_url, eff_fmt = _resolve_webhook(settings, webhook_url, webhook_format)
    alert, _ = db.create_or_rollup_alert(
        severity="worth_a_look",
        rule_id=OPENWRT_UPDATE_RULE_ID,
        title=f"OpenWrt {update} is available ({name})",
        summary=(
            f"{name} runs OpenWrt {installed}, and {update} is out. Updates often fix "
            "security problems. Read the release notes and back up the router first."
        ),
        client_mac=None,
        client_ip="router",
        evidence={
            "router_name": name,
            "installed_version": installed,
            "update_version": update,
        },
    )
    _dispatch_alert_notifications(db, eff_url, alert, eff_fmt, settings=settings)
    _emit_alert_sse(sse_hub, alert, read_cache=read_cache)
    return alert


def evaluate_weak_wifi_signals(
    db: WatchdogDB,
    *,
    timestamp: str | None = None,
    webhook_url: str = "",
    webhook_format: str = "generic",
    sse_hub: SSEHub | None = None,
    read_cache: SingleFlightTTLCache | None = None,
) -> list[dict[str, Any]]:
    """Flag associated Wi-Fi clients persistently below dBm threshold (<= 1 alert / 24h / client)."""
    created_alerts: list[dict[str, Any]] = []
    settings = _load_rule_settings(db)
    eff_url, eff_fmt = _resolve_webhook(settings, webhook_url, webhook_format)
    threshold_dbm = _setting_neg_int(
        settings, "weak_wifi_signal_dbm", WEAK_WIFI_SIGNAL_DBM
    )
    sustained = _setting_int(
        settings, "weak_wifi_sustained_samples", WEAK_WIFI_SUSTAINED_SAMPLES
    )
    severe_dbm = threshold_dbm - 7

    for client in db.get_wifi_clients_for_rules():
        mac = str(client.get("mac") or "").strip().lower()
        sig = client.get("signal_dbm")
        if not mac or sig is None:
            continue
        if db.is_muted(rule_id="weak_wifi_signal", client_mac=mac):
            continue

        hist = client.get("signal_history") or []
        tail = hist[-sustained:]
        if len(tail) < sustained:
            continue
        signals = [
            int(item["signal_dbm"])
            for item in tail
            if isinstance(item, dict) and item.get("signal_dbm") is not None
        ]
        if len(signals) < sustained or not all(s < threshold_dbm for s in signals):
            continue

        ev_ts = (timestamp or "").strip() or str(client.get("updated_at") or utc_now_iso())
        rate_limit_since = _minutes_ago_iso(ev_ts, WEAK_WIFI_RATE_LIMIT_HOURS * 60)
        recent_alert = db.get_latest_alert_for_rule(
            rule_id="weak_wifi_signal",
            client_mac=mac,
            since_iso=rate_limit_since,
        )
        if recent_alert is not None:
            rollup_hours = _setting_int(
                settings, "alert_rollup_window_hours", DEFAULT_ALERT_ROLLUP_WINDOW_HOURS
            )
            rollup_since = _minutes_ago_iso(ev_ts, rollup_hours * 60)
            can_rollup = (
                recent_alert.get("status") == "open"
                and str(recent_alert.get("last_seen_at") or "") >= rollup_since
            )
            if not can_rollup:
                continue

        severity = "worth_a_look" if all(s <= severe_dbm for s in signals) else "normal"
        dev = db.get_device(mac)
        client_ip = (str(dev.get("ip") or "") or None) if dev else None
        label = _device_label(db, mac, client_ip)
        avg_sig = round(sum(signals) / len(signals), 1)
        ssid = str(client.get("ssid") or "")
        band = str(client.get("band") or "")
        iface = str(client.get("iface") or "")
        net_desc = ssid or iface or "WLAN"
        if band:
            net_desc = f"{net_desc} ({band})"

        alert, is_new = db.create_or_rollup_alert(
            severity=severity,
            rule_id="weak_wifi_signal",
            title=f"Weak Wi-Fi signal on {label} ({int(sig)} dBm)",
            summary=(
                f"Wi-Fi client {label} ({mac}) on {net_desc} stayed below {threshold_dbm} dBm "
                f"for {len(signals)} consecutive readings (latest: {int(sig)} dBm, avg: {avg_sig} dBm)."
            ),
            client_mac=mac,
            client_ip=client_ip,
            evidence={
                "mac": mac,
                "iface": iface,
                "ssid": ssid,
                "band": band,
                "signal_dbm": int(sig),
                "avg_signal_dbm": avg_sig,
                "recent_signals_dbm": signals,
                "threshold_dbm": threshold_dbm,
                "severe_threshold_dbm": severe_dbm,
                "sustained_samples": len(signals),
                "rx_rate_mbps": client.get("rx_rate_mbps"),
                "tx_rate_mbps": client.get("tx_rate_mbps"),
            },
            created_at=ev_ts,
        )
        created_alerts.append(alert)
        if is_new:
            _dispatch_alert_notifications(db, eff_url, alert, eff_fmt, settings=settings)
        _emit_alert_sse(sse_hub, alert, read_cache=read_cache)

    return created_alerts
