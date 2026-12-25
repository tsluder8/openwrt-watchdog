from __future__ import annotations

import asyncio
import ipaddress
import json
import logging
import re
import threading
import time
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import TYPE_CHECKING, Any, Sequence
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from app.db import WatchdogDB, utc_now, utc_now_iso
from app.doh import normalize_doh_listeners
from app.domain_heuristics import is_local_or_reverse_domain
from app.enrichment import analyze_domain, infer_default_category, lookup_oui_vendor
from app.rules import (
    evaluate_dns_query,
    evaluate_new_device,
    evaluate_router_health,
    evaluate_unblocked_query,
    evaluate_weak_wifi_signals,
    evaluate_wifi_event,
)
from app.security import (
    DEFAULT_SYSLOG_MAX_PER_SEC,
    IPNetwork,
    SyslogRateLimiter,
    is_ip_allowed,
)
from app.upload_ports import UploadPorts

if TYPE_CHECKING:
    from app.cache import SingleFlightTTLCache
    from app.sse import SSEHub

logger = logging.getLogger(__name__)

MAX_SYSLOG_DATAGRAM_BYTES = 8192
MAX_SYSLOG_LINE_CHARS = 2048
MAC_RE = re.compile(r"^[0-9a-fA-F]{2}(:[0-9a-fA-F]{2}){5}$")
MAC_INLINE_RE = re.compile(r"\b([0-9a-fA-F]{2}(?::[0-9a-fA-F]{2}){5})\b")

# Optional `log-queries=extra` prefix: `<query_id> <client_ip>/<client_port>`
EXTRA_PREFIX = r"(?:(?P<qid>\d+)\s+(?P<extra_ip>[0-9a-fA-F:.]+)/(?P<extra_port>\d+)\s+)?"

QUERY_RE = re.compile(
    rf"dnsmasq(?:\[\d+\])?:\s+{EXTRA_PREFIX}query\[(?P<qtype>[^\]]+)\]\s+(?P<domain>\S+)\s+from\s+(?P<ip>\S+)"
)
FORWARDED_RE = re.compile(
    rf"dnsmasq(?:\[\d+\])?:\s+{EXTRA_PREFIX}forwarded\s+(?P<domain>\S+)\s+to\s+(?P<upstream>\S+)"
)
CACHED_OR_REPLY_RE = re.compile(
    rf"dnsmasq(?:\[\d+\])?:\s+{EXTRA_PREFIX}(?P<action>cached|reply)\s+(?P<domain>\S+)\s+is\s+(?P<reply>\S+)"
)
# Status messages with no domain, which otherwise look like replies for `query` or `reply`.
# Anchored so that real hosts with those names still match CACHED_OR_REPLY_RE.
STATUS_RE = re.compile(
    rf"dnsmasq(?:\[\d+\])?:\s+{EXTRA_PREFIX}(?:cached|reply)\s+(?:query is duplicate|reply is truncated)$"
)
# `config` is the dnsmasq configuration, a path is a hosts file. In its hosts file mode,
# adblock-fast answers with 127.0.0.1, which in any other hosts file is a normal entry.
# `config ... is NODATA*` is left out: dnsmasq logs it for `filter_aaaa` too, on domains
# that are not blocked. (?!\S) keeps `/etc/hosts localhost is ::1` out.
BLOCKED_RE = re.compile(
    rf"dnsmasq(?:\[\d+\])?:\s+{EXTRA_PREFIX}"
    r"(?:(?:config|/\S+)\s+(?P<domain>\S+)\s+is\s+(?P<reply>0\.0\.0\.0|::|NXDOMAIN)"
    r"|/\S*adblock\S*\s+(?P<hosts_domain>\S+)\s+is\s+(?P<hosts_reply>127\.0\.0\.1))(?!\S)"
)

HOSTAPD_BASE_RE = re.compile(
    r"hostapd(?:\[\d+\])?:\s+(?:(?P<iface>[A-Za-z0-9_.-]+):\s+)?(?P<msg>.+)"
)
HOSTAPD_AP_STA_RE = re.compile(
    r"^(?P<ev>AP-STA-CONNECTED|AP-STA-DISCONNECTED|AP-STA-POSSIBLE-PSK-MISMATCH)\s+"
    r"(?P<mac>[0-9a-fA-F]{2}(?::[0-9a-fA-F]{2}){5})(?:\s+(?P<detail>.*))?$"
)
HOSTAPD_IEEE_RE = re.compile(
    r"^STA\s+(?P<mac>[0-9a-fA-F]{2}(?::[0-9a-fA-F]{2}){5})\s+IEEE 802\.11:\s+"
    r"(?P<ev>authenticated|associated|disassociated|deauthenticated)(?P<detail>.*)$",
    re.IGNORECASE,
)
HOSTAPD_WPA_FAIL_RE = re.compile(
    r"^STA\s+(?P<mac>[0-9a-fA-F]{2}(?::[0-9a-fA-F]{2}){5})\s+WPA:\s+(?P<detail>.*(?:authentication failed|handshake failed|pre-shared key may be incorrect|4-way handshake failed|invalid mic).*)$",
    re.IGNORECASE,
)

# RFC 5424 / ISO-8601 syslog prefix with explicit timezone (e.g. `<30>1 2026-12-22T06:49:30Z ...`
# or `<30>2026-12-22T23:49:30-07:00 ...`)
SYSLOG_ISO_TS_RE = re.compile(
    r"^(?:<\d{1,3}>)?(?:\d+\s+)?(?P<ts>\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2}))\b"
)

# RFC 3164 syslog prefix without year/timezone (e.g. `<30>Dec 21 23:49:30 main ...`)
SYSLOG_RFC3164_TS_RE = re.compile(
    r"^(?:<\d{1,3}>)?(?P<mon>Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\s+(?P<day>\d{1,2})\s+(?P<hms>\d{2}:\d{2}:\d{2})\b"
)

_MONTH_MAP = {
    "Jan": 1,
    "Feb": 2,
    "Mar": 3,
    "Apr": 4,
    "May": 5,
    "Jun": 6,
    "Jul": 7,
    "Aug": 8,
    "Sep": 9,
    "Oct": 10,
    "Nov": 11,
    "Dec": 12,
}


def parse_syslog_timestamp(
    line: str,
    *,
    syslog_tz: str = "",
    now: datetime | None = None,
) -> str | None:
    """Extract a UTC ISO-8601 timestamp from a syslog line when unambiguous.

    - RFC 5424 / ISO-8601 timestamps with an explicit timezone offset are always parsed.
    - RFC 3164 timestamps (``Mon DD HH:MM:SS``) carry no timezone or year, so they are
      only parsed when ``syslog_tz`` (e.g. ``America/Denver`` or ``UTC``) is explicitly
      configured; otherwise ``None`` is returned so callers fall back to ``utc_now_iso()``
      without risking local-router vs. UTC-container clock skew.
    """
    raw = line.strip()
    if not raw:
        return None

    m_iso = SYSLOG_ISO_TS_RE.match(raw)
    if m_iso:
        ts_raw = m_iso.group("ts").replace(" ", "T")
        if ts_raw.endswith("Z"):
            ts_raw = ts_raw[:-1] + "+00:00"
        try:
            dt = datetime.fromisoformat(ts_raw)
            return dt.astimezone(timezone.utc).replace(microsecond=0).isoformat()
        except ValueError:
            return None

    tz_name = (syslog_tz or "").strip()
    if not tz_name:
        return None

    m_rfc = SYSLOG_RFC3164_TS_RE.match(raw)
    if not m_rfc:
        return None

    try:
        tz = ZoneInfo(tz_name)
    except ZoneInfoNotFoundError:
        return None

    ref_utc = now if now is not None else utc_now()
    if ref_utc.tzinfo is None:
        ref_utc = ref_utc.replace(tzinfo=timezone.utc)
    ref_local = ref_utc.astimezone(tz)
    month = _MONTH_MAP[m_rfc.group("mon")]
    day = int(m_rfc.group("day"))
    hh, mm, ss = (int(p) for p in m_rfc.group("hms").split(":"))

    best_utc: datetime | None = None
    best_delta: float | None = None
    for candidate_year in (ref_local.year - 1, ref_local.year, ref_local.year + 1):
        try:
            cand_local = datetime(candidate_year, month, day, hh, mm, ss, tzinfo=tz)
        except ValueError:
            continue
        cand_utc = cand_local.astimezone(timezone.utc)
        delta = abs((cand_utc - ref_utc).total_seconds())
        if best_delta is None or delta < best_delta:
            best_delta = delta
            best_utc = cand_utc

    if best_utc is None:
        return None
    return best_utc.replace(microsecond=0).isoformat()


def _max_iso_ts(current: str | None, candidate: str | None) -> str | None:
    if not candidate:
        return current
    if not current:
        return candidate
    try:
        c_dt = datetime.fromisoformat(current)
        n_dt = datetime.fromisoformat(candidate)
        if c_dt.tzinfo is None:
            c_dt = c_dt.replace(tzinfo=timezone.utc)
        if n_dt.tzinfo is None:
            n_dt = n_dt.replace(tzinfo=timezone.utc)
        return candidate if n_dt >= c_dt else current
    except ValueError:
        return max(current, candidate)


class CollectorStats:
    """Thread-safe runtime telemetry for syslog, lease sync, and router telemetry health."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self.started_at: str = utc_now_iso()
        self.last_syslog_at: str | None = None
        self.last_lease_sync_at: str | None = None
        self.last_telemetry_at: str | None = None
        self.upload_ports = UploadPorts()
        self.syslog_parse_errors: int = 0
        self.syslog_ingested_total: int = 0

    def seed_from_db(self, db: WatchdogDB) -> None:
        """Hydrate last-seen timestamps from SQLite on startup without clobbering live state."""
        try:
            latest = db.get_last_activity_timestamps()
        except Exception:
            return
        with self._lock:
            self.last_syslog_at = _max_iso_ts(
                self.last_syslog_at, latest.get("last_syslog_at")
            )
            self.last_lease_sync_at = _max_iso_ts(
                self.last_lease_sync_at, latest.get("last_lease_sync_at")
            )
            self.last_telemetry_at = _max_iso_ts(
                self.last_telemetry_at, latest.get("last_telemetry_at")
            )

    def record_syslog(
        self, ingested: int, parse_errors: int = 0, at: str | None = None
    ) -> None:
        ts = at or utc_now_iso()
        with self._lock:
            if ingested > 0:
                self.last_syslog_at = _max_iso_ts(self.last_syslog_at, ts)
                self.syslog_ingested_total += ingested
            if parse_errors > 0:
                self.syslog_parse_errors += parse_errors

    def record_dropped(self, count: int = 1) -> None:
        self.upload_ports.rejected("udp", "rate_limited", max(0, count))

    def record_leases(self, at: str | None = None) -> None:
        ts = at or utc_now_iso()
        with self._lock:
            self.last_lease_sync_at = _max_iso_ts(self.last_lease_sync_at, ts)

    def record_telemetry(self, at: str | None = None) -> None:
        ts = at or utc_now_iso()
        with self._lock:
            self.last_telemetry_at = _max_iso_ts(self.last_telemetry_at, ts)

    def snapshot(self) -> dict[str, Any]:
        with self._lock:
            last_syslog = self.last_syslog_at
            last_leases = self.last_lease_sync_at
            last_telemetry = self.last_telemetry_at
            parse_errors = self.syslog_parse_errors
            ingested_total = self.syslog_ingested_total

        timestamps: list[datetime] = []
        for raw_ts in (last_syslog, last_leases, last_telemetry):
            if not raw_ts:
                continue
            try:
                dt = datetime.fromisoformat(raw_ts)
                if dt.tzinfo is None:
                    dt = dt.replace(tzinfo=timezone.utc)
                timestamps.append(dt)
            except ValueError:
                continue

        if not timestamps:
            status = "idle"
        else:
            latest = max(timestamps)
            status = "live" if (utc_now() - latest) <= timedelta(minutes=15) else "stale"

        return {
            "collector_status": status,
            "last_syslog_at": last_syslog,
            "last_lease_sync_at": last_leases,
            "last_telemetry_at": last_telemetry,
            "syslog_dropped_datagrams": self.upload_ports.rejected_count(
                "udp", "rate_limited"
            ),
            "syslog_parse_errors": parse_errors,
            "syslog_ingested_total": ingested_total,
        }


@dataclass
class ParsedDnsLine:
    action: str
    domain: str
    query_id: str = ""
    client_ip: str = ""
    query_type: str = ""
    rcode: str = ""
    upstream_or_reply: str = ""
    raw_line: str = ""


@dataclass
class ParsedHostapdEvent:
    iface: str
    mac: str
    event_type: str
    detail: str = ""
    raw_line: str = ""


def _infer_rcode(action: str, reply: str) -> str:
    rep = reply.upper()
    if action == "blocked":
        return "BLOCKED"
    if "NXDOMAIN" in rep:
        return "NXDOMAIN"
    if "SERVFAIL" in rep:
        return "SERVFAIL"
    if "REFUSED" in rep:
        return "REFUSED"
    if "NODATA" in rep:
        return "NODATA"
    if action in ("cached", "reply"):
        return "NOERROR"
    return ""


def _is_local_lookup(domain: str) -> bool:
    """True for LAN/reverse names and IP literals (how dnsmasq logs PTR lookups)."""
    try:
        ipaddress.ip_address(domain)
    except ValueError:
        return is_local_or_reverse_domain(domain)
    return True


def _asked_name(domain: str) -> str:
    """Return the name in the query line: dnsmasq answers PTR lookups as an address."""
    try:
        return ipaddress.ip_address(domain).reverse_pointer
    except ValueError:
        return domain


def parse_dnsmasq_line(line: str) -> ParsedDnsLine | None:
    raw = line.strip()[:MAX_SYSLOG_LINE_CHARS]
    if not raw or "dnsmasq" not in raw:
        return None

    if STATUS_RE.search(raw):
        return None

    m = QUERY_RE.search(raw)
    if m:
        return ParsedDnsLine(
            action="query",
            query_id=m.group("qid") or "",
            query_type=m.group("qtype"),
            domain=m.group("domain").lower().rstrip("."),
            client_ip=m.group("ip") or m.group("extra_ip") or "",
            raw_line=raw,
        )

    m = BLOCKED_RE.search(raw)
    if m:
        reply = m.group("reply") or m.group("hosts_reply")
        domain = (m.group("domain") or m.group("hosts_domain")).lower().rstrip(".")
        # dnsmasq logs unknown LAN names (`local=/lan/`) and private PTR lookups
        # (`bogus-priv`) exactly like blocklist hits. A dedicated rcode keeps this
        # routine noise out of blocked stats, error stats, and `nxdomain_burst`.
        local_miss = reply == "NXDOMAIN" and _is_local_lookup(domain)
        return ParsedDnsLine(
            action="reply" if local_miss else "blocked",
            query_id=m.group("qid") or "",
            client_ip=m.group("extra_ip") or "",
            domain=_asked_name(domain) if local_miss else domain,
            rcode="LOCAL_NXDOMAIN" if local_miss else "BLOCKED",
            upstream_or_reply=reply,
            raw_line=raw,
        )

    m = FORWARDED_RE.search(raw)
    if m:
        return ParsedDnsLine(
            action="forwarded",
            query_id=m.group("qid") or "",
            client_ip=m.group("extra_ip") or "",
            domain=m.group("domain").lower().rstrip("."),
            upstream_or_reply=m.group("upstream"),
            raw_line=raw,
        )

    m = CACHED_OR_REPLY_RE.search(raw)
    if m:
        action = m.group("action")
        reply = m.group("reply")
        return ParsedDnsLine(
            action=action,
            query_id=m.group("qid") or "",
            client_ip=m.group("extra_ip") or "",
            domain=m.group("domain").lower().rstrip("."),
            rcode=_infer_rcode(action, reply),
            upstream_or_reply=reply,
            raw_line=raw,
        )

    return None


def parse_hostapd_line(line: str) -> ParsedHostapdEvent | None:
    raw = line.strip()[:MAX_SYSLOG_LINE_CHARS]
    if not raw or "hostapd" not in raw:
        return None
    m = HOSTAPD_BASE_RE.search(raw)
    if not m:
        return None
    iface = (m.group("iface") or "").strip()
    msg = m.group("msg").strip()

    ev_m = HOSTAPD_AP_STA_RE.match(msg)
    if ev_m:
        ev_map = {
            "AP-STA-CONNECTED": "connected",
            "AP-STA-DISCONNECTED": "disconnected",
            "AP-STA-POSSIBLE-PSK-MISMATCH": "psk_mismatch",
        }
        return ParsedHostapdEvent(
            iface=iface,
            mac=ev_m.group("mac").lower(),
            event_type=ev_map[ev_m.group("ev")],
            detail=(ev_m.group("detail") or "").strip(),
            raw_line=raw,
        )

    ev_m = HOSTAPD_IEEE_RE.match(msg)
    if ev_m:
        return ParsedHostapdEvent(
            iface=iface,
            mac=ev_m.group("mac").lower(),
            event_type=ev_m.group("ev").lower(),
            detail=(ev_m.group("detail") or "").strip(" :"),
            raw_line=raw,
        )

    ev_m = HOSTAPD_WPA_FAIL_RE.match(msg)
    if ev_m:
        return ParsedHostapdEvent(
            iface=iface,
            mac=ev_m.group("mac").lower(),
            event_type="auth_failed",
            detail=(ev_m.group("detail") or "").strip(),
            raw_line=raw,
        )

    return None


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


# From the program name on: a syslog line without its priority, time and hostname.
_BARE_MESSAGE_RE = re.compile(r"\b(?:dnsmasq|hostapd)(?:\[\d+\])?: .*", re.DOTALL)


def bare_syslog_message(line: str) -> str:
    """Return a dnsmasq or hostapd line as ``logd`` stores it, or ``""`` for others."""
    m = _BARE_MESSAGE_RE.search(line)
    return m.group() if m else ""


def store_dns_line(
    db: WatchdogDB, parsed: ParsedDnsLine, ts: str, **notify: Any
) -> list[dict[str, Any]]:
    """Store a parsed DNS line, run the rules, and return the alerts.

    Rules that ignore blocked lookups have to wait for the line after the query. They run
    when it shows another outcome, or when the client's next query shows that there is no
    such line: it was lost, or dnsmasq logged one that is not parsed.
    """
    alerts: list[dict[str, Any]] = []
    is_query = parsed.action == "query"
    if is_query:
        # Before the new query is stored, whose own outcome is not known yet.
        previous = db.pending_queries.take_previous(parsed.client_ip, parsed.query_id)
        if previous is not None:
            alerts += evaluate_unblocked_query(db, *previous, **notify)
    client_mac = db.resolve_mac_for_ip(parsed.client_ip) if parsed.client_ip else None
    analysis = analyze_domain(parsed.domain)
    query_row, is_new_domain = db.insert_dns_query(
        timestamp=ts,
        query_id=parsed.query_id,
        client_ip=parsed.client_ip,
        client_mac=client_mac,
        query_type=parsed.query_type,
        domain=parsed.domain,
        action=parsed.action,
        rcode=parsed.rcode,
        domain_tag=str(analysis.get("tag") or ""),
        upstream_or_reply=parsed.upstream_or_reply,
        raw_line=parsed.raw_line,
    )
    alerts += evaluate_dns_query(
        db, query_row, is_new_domain, outcome_known=not is_query, **notify
    )
    if is_query:
        db.pending_queries.add(query_row, is_new_domain)
        return alerts
    answered = db.pending_queries.take_answered(
        parsed.client_ip, parsed.query_id, query_row["domain"]
    )
    if answered is not None and parsed.action != "blocked":
        local_miss = parsed.rcode == "LOCAL_NXDOMAIN"
        alerts += evaluate_unblocked_query(db, *answered, local_miss=local_miss, **notify)
    return alerts


def store_wifi_event(
    db: WatchdogDB, wifi_ev: ParsedHostapdEvent, ts: str, **notify: Any
) -> tuple[list[dict[str, Any]], bool]:
    """Store a parsed hostapd event and run the rules.

    Returns the alerts, and whether the client changed access point or band.
    """
    roam = None
    if wifi_ev.event_type == "connected" and wifi_ev.iface and wifi_ev.mac:
        roam = db.detect_and_record_hostapd_roaming(
            mac=wifi_ev.mac,
            iface=wifi_ev.iface,
            timestamp=ts,
            to_band=_infer_band(iface=wifi_ev.iface),
        )
    ev_row = db.insert_wifi_event(
        timestamp=ts,
        iface=wifi_ev.iface,
        mac=wifi_ev.mac,
        event_type=wifi_ev.event_type,
        detail=wifi_ev.detail,
        raw_line=wifi_ev.raw_line,
    )
    if db.get_device(wifi_ev.mac) is not None:
        desc = (
            f"{wifi_ev.iface}: {wifi_ev.detail}"
            if wifi_ev.detail
            else wifi_ev.iface or "wifi"
        )
        db.record_device_event(wifi_ev.mac, f"wifi_{wifi_ev.event_type}", "", desc, ts)
    alert = evaluate_wifi_event(db, ev_row, **notify)
    return ([] if alert is None else [alert]), roam is not None


def ingest_syslog_lines(
    db: WatchdogDB,
    lines: list[str],
    *,
    timestamp: str | None = None,
    webhook_url: str = "",
    webhook_format: str = "generic",
    stats: CollectorStats | None = None,
    syslog_tz: str = "",
    sse_hub: SSEHub | None = None,
    read_cache: SingleFlightTTLCache | None = None,
) -> dict[str, int]:
    ingested = 0
    wifi_ingested = 0
    wifi_roaming_count = 0
    alerts_created = 0
    latest_ts: str | None = timestamp
    notify = {
        "webhook_url": webhook_url,
        "webhook_format": webhook_format,
        "sse_hub": sse_hub,
        "read_cache": read_cache,
    }
    for line in lines:
        ts = timestamp or parse_syslog_timestamp(line, syslog_tz=syslog_tz) or utc_now_iso()
        parsed = parse_dnsmasq_line(line)
        wifi_ev = parse_hostapd_line(line) if parsed is None else None
        if parsed is None and wifi_ev is None:
            continue
        # While the router switches from UDP to batches (app/log_batches.py), it may
        # send a line both ways.
        if db.recent_batch_lines:
            message = bare_syslog_message((parsed or wifi_ev).raw_line)
            with db.no_transaction_running():
                already_stored = db.recent_batch_lines.take(message, ts)
            if already_stored:
                continue
        if parsed is not None:
            alerts_created += len(store_dns_line(db, parsed, ts, **notify))
        else:
            alerts, roamed = store_wifi_event(db, wifi_ev, ts, **notify)
            alerts_created += len(alerts)
            wifi_roaming_count += roamed
            wifi_ingested += 1
        ingested += 1
        latest_ts = _max_iso_ts(latest_ts, ts)

    if stats is not None and ingested > 0:
        stats.record_syslog(ingested, at=latest_ts)
    if sse_hub is not None and (wifi_ingested > 0 or wifi_roaming_count > 0):
        sse_hub.publish("telemetry", reason="wifi_event")
    return {
        "ingested": ingested,
        "wifi_events": wifi_ingested,
        "wifi_roaming_events": wifi_roaming_count,
        "alerts_created": alerts_created,
    }


# --- Passive OpenWrt Telemetry Parsers ---
def _parse_openwrt_release(raw: str) -> str:
    if not raw:
        return ""
    for key in ("DISTRIB_DESCRIPTION", "PRETTY_NAME", "DISTRIB_RELEASE", "VERSION"):
        m = re.search(rf"^{key}=['\"]?([^'\"\r\n]+)['\"]?", raw, re.MULTILINE)
        if m:
            return m.group(1).strip()[:120]
    first_line = raw.strip().splitlines()[0].strip() if raw.strip() else ""
    return first_line[:120]


def _parse_loadavg(raw: str) -> tuple[float | None, float | None, float | None]:
    parts = raw.strip().split()
    if len(parts) < 3:
        return None, None, None
    try:
        return float(parts[0]), float(parts[1]), float(parts[2])
    except ValueError:
        return None, None, None


def _parse_uptime(raw: str) -> int | None:
    parts = raw.strip().split()
    if not parts:
        return None
    try:
        return max(0, int(float(parts[0])))
    except ValueError:
        return None


def _parse_meminfo(raw: str) -> tuple[int | None, int | None]:
    values: dict[str, int] = {}
    for line in raw.splitlines():
        m = re.match(r"^([A-Za-z0-9_()]+):\s+(\d+)", line.strip())
        if m:
            values[m.group(1)] = int(m.group(2))
    total = values.get("MemTotal")
    avail = values.get("MemAvailable")
    if avail is None and "MemFree" in values:
        avail = values["MemFree"] + values.get("Buffers", 0) + values.get("Cached", 0)
    return total, avail


def _parse_temp(raw: str) -> float | None:
    temps: list[float] = []
    for token in re.findall(r"-?\d+(?:\.\d+)?", raw or ""):
        try:
            val = float(token)
        except ValueError:
            continue
        if val > 200.0:
            val = val / 1000.0
        if -40.0 < val < 150.0:
            temps.append(round(val, 1))
    return max(temps) if temps else None


def _parse_net_dev(raw: str) -> list[dict[str, Any]]:
    interfaces: list[dict[str, Any]] = []
    for line in (raw or "").splitlines():
        if ":" not in line:
            continue
        iface_part, rest = line.split(":", 1)
        name = iface_part.strip()
        if not name or name == "lo" or "|" in name:
            continue
        cols = rest.split()
        if len(cols) < 12:
            continue
        try:
            interfaces.append(
                {
                    "name": name[:32],
                    "rx_bytes": max(0, int(cols[0])),
                    "rx_packets": max(0, int(cols[1])),
                    "rx_errors": max(0, int(cols[2])),
                    "rx_drops": max(0, int(cols[3])),
                    "tx_bytes": max(0, int(cols[8])),
                    "tx_packets": max(0, int(cols[9])),
                    "tx_errors": max(0, int(cols[10])),
                    "tx_drops": max(0, int(cols[11])),
                }
            )
        except ValueError:
            continue
    return interfaces


def _normalize_interfaces(items: list[dict[str, Any]]) -> list[dict[str, Any]]:
    normalized: list[dict[str, Any]] = []
    for item in items:
        if not isinstance(item, dict):
            continue
        name = str(item.get("name") or "").strip()
        if not name or name == "lo":
            continue
        try:
            normalized.append(
                {
                    "name": name[:32],
                    "rx_bytes": max(0, int(item.get("rx_bytes") or 0)),
                    "rx_packets": max(0, int(item.get("rx_packets") or 0)),
                    "rx_errors": max(0, int(item.get("rx_errors") or 0)),
                    "rx_drops": max(0, int(item.get("rx_drops") or 0)),
                    "tx_bytes": max(0, int(item.get("tx_bytes") or 0)),
                    "tx_packets": max(0, int(item.get("tx_packets") or 0)),
                    "tx_errors": max(0, int(item.get("tx_errors") or 0)),
                    "tx_drops": max(0, int(item.get("tx_drops") or 0)),
                }
            )
        except (TypeError, ValueError):
            continue
    return normalized


_ETH_PORT_NAME_RE = re.compile(r"^[A-Za-z0-9_.:@-]{1,32}$")
_VALID_OPERSTATES = {
    "up",
    "down",
    "unknown",
    "notpresent",
    "lowerlayerdown",
    "testing",
    "dormant",
}


def _parse_eth_speed_mbps(val: Any) -> int | None:
    if val is None or isinstance(val, bool):
        return None
    if isinstance(val, (int, float)):
        speed = int(val)
    else:
        s = str(val).strip()
        if not s or s == "-":
            return None
        try:
            speed = int(float(s))
        except ValueError:
            return None
    if speed <= 0 or speed in (65535, 4294967295) or speed > 400_000:
        return None
    return speed


def _parse_eth_duplex(val: Any) -> str:
    s = str(val or "").strip().lower()
    if s in ("full", "half", "unknown"):
        return s
    return ""


def _parse_eth_operstate(val: Any) -> str:
    s = str(val or "").strip().lower()
    if s in _VALID_OPERSTATES:
        return s
    return ""


def _parse_eth_carrier(val: Any) -> bool | None:
    if isinstance(val, bool):
        return val
    if isinstance(val, int):
        if val == 1:
            return True
        if val == 0:
            return False
        return None
    s = str(val or "").strip().lower()
    if s in ("1", "true", "up", "yes"):
        return True
    if s in ("0", "false", "down", "no"):
        return False
    return None


def _parse_eth_ports(
    raw: str | None, structured: list[dict[str, Any]] | None = None
) -> list[dict[str, Any]]:
    """Parse passive sysfs Ethernet port states (operstate, speed, duplex, carrier)."""
    ports_by_name: dict[str, dict[str, Any]] = {}

    for raw_line in (raw or "").splitlines():
        line = raw_line.strip("\r\n")
        if not line.strip() or line.lstrip().startswith("#"):
            continue

        name = ""
        oper_raw: Any = ""
        speed_raw: Any = ""
        duplex_raw: Any = ""
        carrier_raw: Any = ""

        if "\t" in line:
            parts = line.split("\t")
            name = parts[0].strip()
            oper_raw = parts[1].strip() if len(parts) > 1 else ""
            speed_raw = parts[2].strip() if len(parts) > 2 else ""
            duplex_raw = parts[3].strip() if len(parts) > 3 else ""
            carrier_raw = parts[4].strip() if len(parts) > 4 else ""
        elif "=" in line:
            kv: dict[str, str] = {}
            tokens = line.split()
            for idx, tok in enumerate(tokens):
                if "=" in tok:
                    k, v = tok.split("=", 1)
                    kv[k.strip().lower()] = v.strip()
                elif idx == 0:
                    name = tok.strip()
            if not name:
                name = kv.get("name") or kv.get("iface") or ""
            oper_raw = kv.get("operstate", kv.get("state", ""))
            speed_raw = kv.get("speed_mbps", kv.get("speed", ""))
            duplex_raw = kv.get("duplex", "")
            carrier_raw = kv.get("carrier", "")
        else:
            parts = line.split()
            if len(parts) < 2:
                continue
            name = parts[0].strip()
            oper_raw = "" if parts[1] == "-" else parts[1]
            speed_raw = "" if len(parts) < 3 or parts[2] == "-" else parts[2]
            duplex_raw = "" if len(parts) < 4 or parts[3] == "-" else parts[3]
            carrier_raw = "" if len(parts) < 5 or parts[4] == "-" else parts[4]

        if not name or name == "lo" or not _ETH_PORT_NAME_RE.fullmatch(name):
            continue
        ports_by_name[name] = {
            "name": name[:32],
            "operstate": _parse_eth_operstate(oper_raw),
            "speed_mbps": _parse_eth_speed_mbps(speed_raw),
            "duplex": _parse_eth_duplex(duplex_raw),
            "carrier": _parse_eth_carrier(carrier_raw),
        }

    if isinstance(structured, list):
        for item in structured:
            if not isinstance(item, dict):
                continue
            name = str(item.get("name") or item.get("iface") or "").strip()
            if not name or name == "lo" or not _ETH_PORT_NAME_RE.fullmatch(name):
                continue
            ports_by_name[name] = {
                "name": name[:32],
                "operstate": _parse_eth_operstate(
                    item.get("operstate", item.get("state"))
                ),
                "speed_mbps": _parse_eth_speed_mbps(
                    item.get("speed_mbps", item.get("speed"))
                ),
                "duplex": _parse_eth_duplex(item.get("duplex")),
                "carrier": _parse_eth_carrier(item.get("carrier")),
            }

    return list(ports_by_name.values())


def _parse_wan_status(raw: str | dict[str, Any] | None) -> dict[str, Any]:
    data: dict[str, Any] | None = None
    if isinstance(raw, dict):
        data = raw
    elif isinstance(raw, str) and raw.strip():
        try:
            parsed = json.loads(raw)
            if isinstance(parsed, dict):
                data = parsed
        except json.JSONDecodeError:
            data = None
    if not data:
        return {}

    wan_up = data.get("up")
    wan_proto = str(data.get("proto") or "")
    wan_device = str(data.get("l3_device") or data.get("device") or "")
    wan_uptime = data.get("uptime")
    wan_ip = str(data.get("wan_ip") or data.get("ip") or "")
    if not wan_ip:
        ipv4_list = data.get("ipv4-address") or data.get("ipv4_address") or []
        if isinstance(ipv4_list, list) and ipv4_list and isinstance(ipv4_list[0], dict):
            wan_ip = str(ipv4_list[0].get("address") or "")
    wan_gw = str(data.get("wan_gateway") or data.get("gateway") or "")
    if not wan_gw:
        routes = data.get("route") or []
        if isinstance(routes, list):
            for rt in routes:
                if (
                    isinstance(rt, dict)
                    and rt.get("target") in ("0.0.0.0", "::")
                    and int(rt.get("mask", -1)) == 0
                    and rt.get("nexthop")
                ):
                    wan_gw = str(rt["nexthop"])
                    break

    return {
        "wan_up": bool(wan_up) if wan_up is not None else None,
        "wan_proto": wan_proto[:32],
        "wan_device": wan_device[:32],
        "wan_uptime_seconds": int(wan_uptime) if isinstance(wan_uptime, (int, float)) else None,
        "wan_ip": wan_ip[:64],
        "wan_gateway": wan_gw[:64],
    }


# Neighbor states where the router has recent proof of the MAC behind an address.
# STALE entries can outlive a reassigned address.
_CONFIRMED_NEIGHBOR_STATES = {"REACHABLE", "DELAY", "PROBE", "PERMANENT"}


def _parse_neighbors(
    raw: str | None, structured: list[dict[str, Any]] | None = None
) -> dict[str, dict[str, bool]]:
    """Return mapping mac -> {address: confirmed} from ip neigh output or structured list."""
    by_mac: dict[str, dict[str, bool]] = {}

    def _record(mac: str, ip_str: str, state: str) -> None:
        mac_l = mac.strip().lower()
        if not MAC_RE.fullmatch(mac_l):
            return
        clean_ip = ip_str.split("%", 1)[0].strip()
        try:
            addr = ipaddress.ip_address(clean_ip)
        except ValueError:
            return
        if addr.is_multicast or addr.is_unspecified or addr.is_loopback:
            return
        entry = by_mac.setdefault(mac_l, {})
        confirmed = state in _CONFIRMED_NEIGHBOR_STATES
        entry[str(addr)] = entry.get(str(addr), False) or confirmed

    for line in (raw or "").splitlines():
        parts = line.strip().split()
        if len(parts) < 4:
            continue
        state = parts[-1].upper()
        if state in ("FAILED", "INCOMPLETE", "NONE"):
            continue
        ip_str = parts[0]
        if "lladdr" in parts:
            idx = parts.index("lladdr")
            if idx + 1 < len(parts):
                _record(parts[idx + 1], ip_str, state)

    if isinstance(structured, list):
        for item in structured:
            if not isinstance(item, dict):
                continue
            state = str(item.get("state") or "REACHABLE").upper()
            if state in ("FAILED", "INCOMPLETE", "NONE"):
                continue
            mac = str(item.get("mac") or item.get("lladdr") or "")
            ip_str = str(item.get("ip") or "")
            if mac and ip_str:
                _record(mac, ip_str, state)
            ipv6_str = str(item.get("ipv6") or "")
            if mac and ipv6_str:
                _record(mac, ipv6_str, state)

    return by_mac


_FDB_SKIP_FLAGS = {"permanent", "self", "local"}
_WIFI_BRIDGE_PORT_RE = re.compile(
    r"^(?:phy[^-\s]*-ap\S*|phy[^-\s]*-sta\S*|phy[^-\s]*-mesh\S*|wlan\S*|ath\S*|ra\S*|wl\d\S*|wlp\S*|wifi\d\S*|apcli\S*)$",
    re.IGNORECASE,
)


def _is_valid_unicast_fdb_mac(mac: str) -> bool:
    mac_l = (mac or "").strip().lower()
    if not MAC_RE.fullmatch(mac_l):
        return False
    if mac_l in ("00:00:00:00:00:00", "ff:ff:ff:ff:ff:ff"):
        return False
    # Reject multicast/broadcast MACs (I/G bit = LSB of first octet is 1)
    first_octet = int(mac_l[:2], 16)
    return (first_octet & 1) == 0


def _is_ignored_bridge_port(
    port: str,
    *,
    master: str = "",
    wifi_ifaces: set[str] | None = None,
) -> bool:
    clean = (port or "").strip()
    if not clean or not _ETH_PORT_NAME_RE.fullmatch(clean):
        return True
    low = clean.lower()
    if low == "lo" or low.startswith("br-"):
        return True
    if master and low == master.strip().lower():
        return True
    if wifi_ifaces and low in wifi_ifaces:
        return True
    if _WIFI_BRIDGE_PORT_RE.match(clean):
        return True
    return False


def _parse_bridge_fdb(
    raw: str | None,
    structured: list[dict[str, Any]] | None = None,
    *,
    wifi_ifaces: Sequence[str] | set[str] | None = None,
) -> dict[str, str]:
    """Parse passive bridge FDB output (`bridge fdb show`, `brctl showmacs`, or structured list).

    Returns a mapping ``{normalized_mac: wired_port}`` containing only valid unicast
    non-permanent/non-self/non-local entries on physical wired bridge ports.
    """
    wifi_set = {str(i).strip().lower() for i in (wifi_ifaces or ()) if str(i).strip()}
    port_map: dict[int, str] = {}
    brctl_rows: list[tuple[str, str, float | None]] = []
    by_mac: dict[str, str] = {}

    for raw_line in (raw or "").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split()
        if not parts:
            continue

        # Optional sysfs port_no -> ifname header emitted for `brctl showmacs` fallback:
        # `PORTMAP\t0x1\tlan1`
        if parts[0].upper() == "PORTMAP" and len(parts) >= 3:
            try:
                pno = int(parts[1], 0)
            except ValueError:
                continue
            pname = parts[2].strip()[:32]
            if pname and _ETH_PORT_NAME_RE.fullmatch(pname):
                port_map[pno] = pname
            continue

        # Skip `brctl showmacs` header line: `port no mac addr is local? ageing timer`
        if parts[0].lower() == "port" and len(parts) >= 2 and parts[1].lower() == "no":
            continue

        # Format 1: `bridge fdb show` -> `<mac> dev <iface> [vlan <id>] [master <br>] [flags...]`
        if MAC_RE.fullmatch(parts[0]):
            mac_l = parts[0].lower()
            if not _is_valid_unicast_fdb_mac(mac_l):
                continue
            port = ""
            master = ""
            skip_entry = False
            idx = 1
            while idx < len(parts):
                tok = parts[idx].lower()
                if tok == "dev" and idx + 1 < len(parts):
                    port = parts[idx + 1].strip()
                    idx += 2
                    continue
                if tok == "master" and idx + 1 < len(parts):
                    master = parts[idx + 1].strip()
                    idx += 2
                    continue
                if tok in ("vlan", "dst", "via", "src_vni", "vni", "port", "nhid") and idx + 1 < len(parts):
                    idx += 2
                    continue
                if tok in _FDB_SKIP_FLAGS:
                    skip_entry = True
                    break
                idx += 1
            if skip_entry or not port:
                continue
            if _is_ignored_bridge_port(port, master=master, wifi_ifaces=wifi_set):
                continue
            by_mac[mac_l] = port[:32]
            continue

        # Format 2: `brctl showmacs <bridge>` -> `<port_no_or_name> <mac> <yes|no> [ageing]`
        if len(parts) >= 3 and MAC_RE.fullmatch(parts[1]):
            mac_l = parts[1].lower()
            if not _is_valid_unicast_fdb_mac(mac_l):
                continue
            is_local = parts[2].strip().lower()
            if is_local in ("yes", "true", "1", "local", "permanent", "self"):
                continue
            ageing: float | None = None
            if len(parts) >= 4:
                try:
                    ageing = float(parts[3])
                except ValueError:
                    ageing = None
            brctl_rows.append((parts[0].strip(), mac_l, ageing))

    # Resolve `brctl showmacs` rows after collecting all PORTMAP lines
    brctl_best_age: dict[str, float] = {}
    for port_tok, mac_l, ageing in brctl_rows:
        try:
            pno = int(port_tok, 0)
            port = port_map.get(pno, f"port{pno}")
        except ValueError:
            port = port_tok
        if _is_ignored_bridge_port(port, wifi_ifaces=wifi_set):
            continue
        if ageing is not None and mac_l in brctl_best_age and ageing >= brctl_best_age[mac_l]:
            continue
        if ageing is not None:
            brctl_best_age[mac_l] = ageing
        by_mac[mac_l] = port[:32]

    if isinstance(structured, list):
        for item in structured:
            if not isinstance(item, dict):
                continue
            mac_raw = str(item.get("mac") or item.get("lladdr") or "").strip().lower()
            if not _is_valid_unicast_fdb_mac(mac_raw):
                continue
            if (
                item.get("is_local")
                or item.get("local")
                or item.get("permanent")
                or item.get("self")
            ):
                continue
            raw_flags = item.get("flags") or item.get("state") or []
            if isinstance(raw_flags, str):
                flag_tokens = {f.strip().lower() for f in raw_flags.split() if f.strip()}
            elif isinstance(raw_flags, (list, tuple, set)):
                flag_tokens = {str(f).strip().lower() for f in raw_flags if str(f).strip()}
            else:
                flag_tokens = set()
            if flag_tokens & _FDB_SKIP_FLAGS:
                continue
            port = str(
                item.get("port")
                or item.get("wired_port")
                or item.get("dev")
                or item.get("iface")
                or item.get("interface")
                or ""
            ).strip()
            master = str(item.get("master") or "").strip()
            if _is_ignored_bridge_port(port, master=master, wifi_ifaces=wifi_set):
                continue
            by_mac[mac_raw] = port[:32]

    return by_mac


def _parse_odhcpd(raw: str) -> list[tuple[str, str]]:
    """Parse /tmp/hosts/odhcpd (hosts lines or odhcpd lease comments) into (hostname, ipv6)."""
    results: list[tuple[str, str]] = []
    for line in (raw or "").splitlines():
        s = line.strip()
        if not s:
            continue
        if s.startswith("#"):
            # odhcpd lease format: # <iface> <duid> <iaid> <hostname> <ts> <id> <len> <ipv6/prefix>
            parts = s.lstrip("#").strip().split()
            if len(parts) >= 8:
                host = parts[3]
                addr_str = parts[7].split("/", 1)[0]
                if host and host != "-":
                    try:
                        addr = ipaddress.ip_address(addr_str)
                        if addr.version == 6 and not addr.is_multicast:
                            results.append((host, str(addr)))
                    except ValueError:
                        pass
            continue
        parts = s.split()
        if len(parts) >= 2:
            addr_str, host = parts[0], parts[1]
            try:
                addr = ipaddress.ip_address(addr_str)
                if addr.version == 6 and not addr.is_multicast:
                    results.append((host, str(addr)))
            except ValueError:
                pass
    return results


def _infer_band(freq_mhz: int | None = None, channel: int | None = None, iface: str = "") -> str:
    if freq_mhz is not None:
        if freq_mhz < 3000:
            return "2.4 GHz"
        if freq_mhz < 5900:
            return "5 GHz"
        return "6 GHz"
    if channel is not None:
        if 1 <= channel <= 14:
            return "2.4 GHz"
        if 32 <= channel <= 177:
            return "5 GHz"
        return "6 GHz"
    low = iface.lower()
    if "6g" in low or "phy2" in low or "wlan2" in low:
        return "6 GHz"
    if "5g" in low or "phy1" in low or "wlan1" in low:
        return "5 GHz"
    if "2g" in low or "phy0" in low or "wlan0" in low:
        return "2.4 GHz"
    return ""


_INVALID_WIFI_WIDTHS = {"unknown", "none", "n/a", "-", ""}


def _parse_wifi_telemetry(
    raw: str | None,
    structured_clients: list[dict[str, Any]] | None = None,
    structured_radios: list[dict[str, Any]] | None = None,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    clients_by_mac: dict[str, dict[str, Any]] = {}
    radios_by_iface: dict[str, dict[str, Any]] = {}

    def _ensure_radio(ifname: str) -> dict[str, Any]:
        clean = ifname.strip()[:32]
        radio = radios_by_iface.get(clean)
        if radio is None:
            radio = {
                "iface": clean,
                "ssid": "",
                "band": _infer_band(iface=clean),
                "channel": None,
                "frequency_mhz": None,
                "width": "",
                "noise_dbm": None,
                "tx_power_dbm": None,
            }
            radios_by_iface[clean] = radio
        return radio

    if raw:
        iface_meta: dict[str, dict[str, str]] = {}
        cur_dev_iface = ""
        cur_station: dict[str, Any] | None = None

        def _flush_station() -> None:
            nonlocal cur_station
            if cur_station and cur_station.get("mac"):
                meta = iface_meta.get(cur_station.get("iface", ""), {})
                if not cur_station.get("ssid") and meta.get("ssid"):
                    cur_station["ssid"] = meta["ssid"]
                if not cur_station.get("band"):
                    cur_station["band"] = meta.get("band") or _infer_band(
                        iface=str(cur_station.get("iface") or "")
                    )
                clients_by_mac[cur_station["mac"]] = cur_station
            cur_station = None

        def _ingest_ubus_clients_json(json_text: str, iface_name: str) -> None:
            try:
                parsed = json.loads(json_text)
            except json.JSONDecodeError:
                return
            if not isinstance(parsed, dict):
                return
            freq = parsed.get("freq")
            freq_int = int(freq) if isinstance(freq, (int, float)) else None
            if freq_int is not None and iface_name:
                band_val = _infer_band(freq_mhz=freq_int, iface=iface_name)
                meta = iface_meta.setdefault(iface_name, {"ssid": "", "band": ""})
                meta["band"] = band_val
                radio = _ensure_radio(iface_name)
                radio["frequency_mhz"] = freq_int
                radio["band"] = band_val
            clients_obj = parsed.get("clients")
            if not isinstance(clients_obj, dict):
                return
            meta = iface_meta.get(iface_name, {})
            for mac_raw, info in clients_obj.items():
                mac_l = str(mac_raw).strip().lower()
                if not MAC_RE.fullmatch(mac_l) or not isinstance(info, dict):
                    continue
                sig = info.get("signal")
                sig_int = int(sig) if isinstance(sig, (int, float)) else None
                rx_rate = None
                tx_rate = None
                if isinstance(info.get("rx"), dict) and isinstance(info["rx"].get("rate"), (int, float)):
                    rx_rate = round(float(info["rx"]["rate"]) / 1000.0, 1)
                if isinstance(info.get("tx"), dict) and isinstance(info["tx"].get("rate"), (int, float)):
                    tx_rate = round(float(info["tx"]["rate"]) / 1000.0, 1)
                clients_by_mac[mac_l] = {
                    "mac": mac_l,
                    "iface": iface_name,
                    "ssid": meta.get("ssid", ""),
                    "band": meta.get("band") or _infer_band(freq_mhz=freq_int, iface=iface_name),
                    "signal_dbm": sig_int,
                    "rx_rate_mbps": rx_rate,
                    "tx_rate_mbps": tx_rate,
                }

        json_buf: list[str] = []
        json_depth = 0

        for raw_line in raw.splitlines():
            line = raw_line.strip()
            if not line:
                continue

            # Capture multi-line JSON objects emitted by `ubus call hostapd.<iface> get_clients`
            if json_depth > 0 or line.startswith("{"):
                json_buf.append(line)
                json_depth += line.count("{") - line.count("}")
                if json_depth <= 0:
                    _ingest_ubus_clients_json("\n".join(json_buf), cur_dev_iface)
                    json_buf = []
                    json_depth = 0
                continue

            # Shipper header: `===IFACE:phy1-ap0===` or `=== IFACE phy1-ap0 SSID HomeNet FREQ 5180 ===`
            hdr = re.match(
                r"^={2,}\s*IFACE[:\s]+([^=\s]+)(?:\s+SSID\s+(.+?))?(?:\s+FREQ\s+(\d+))?\s*={2,}$",
                line,
                re.IGNORECASE,
            )
            if hdr:
                _flush_station()
                ifname = hdr.group(1).strip()
                cur_dev_iface = ifname
                freq = int(hdr.group(3)) if hdr.group(3) else None
                ssid_hdr = (hdr.group(2) or "").strip()
                band_hdr = _infer_band(freq_mhz=freq, iface=ifname)
                iface_meta[ifname] = {
                    "ssid": ssid_hdr,
                    "band": band_hdr,
                }
                radio = _ensure_radio(ifname)
                if ssid_hdr:
                    radio["ssid"] = ssid_hdr
                if freq is not None:
                    radio["frequency_mhz"] = freq
                if band_hdr:
                    radio["band"] = band_hdr
                continue

            # `iw dev` output
            m_iface = re.match(r"^Interface\s+(\S+)$", line)
            if m_iface:
                _flush_station()
                cur_dev_iface = m_iface.group(1).strip()
                iface_meta.setdefault(cur_dev_iface, {"ssid": "", "band": ""})
                _ensure_radio(cur_dev_iface)
                continue

            # `iw dev <iface> station dump`
            m_sta = re.match(
                r"^Station\s+([0-9a-fA-F]{2}(?::[0-9a-fA-F]{2}){5})\s+\(on\s+([^)]+)\)",
                line,
            )
            if m_sta:
                _flush_station()
                ifname = m_sta.group(2).strip()
                cur_dev_iface = ifname
                cur_station = {
                    "mac": m_sta.group(1).lower(),
                    "iface": ifname,
                    "ssid": iface_meta.get(ifname, {}).get("ssid", ""),
                    "band": iface_meta.get(ifname, {}).get("band", ""),
                    "signal_dbm": None,
                    "rx_rate_mbps": None,
                    "tx_rate_mbps": None,
                }
                continue

            # `iwinfo <iface> assoclist` fallback line: `AA:BB:CC:DD:EE:FF  -54 dBm / -95 dBm ...`
            m_assoc = re.match(
                r"^([0-9a-fA-F]{2}(?::[0-9a-fA-F]{2}){5})\s+(-?\d+)\s*dBm", line
            )
            if m_assoc:
                _flush_station()
                ifname = cur_dev_iface or "wlan"
                cur_station = {
                    "mac": m_assoc.group(1).lower(),
                    "iface": ifname,
                    "ssid": iface_meta.get(ifname, {}).get("ssid", ""),
                    "band": iface_meta.get(ifname, {}).get("band", ""),
                    "signal_dbm": int(m_assoc.group(2)),
                    "rx_rate_mbps": None,
                    "tx_rate_mbps": None,
                }
                continue

            if cur_station is not None:
                m_sig = re.match(r"^signal(?:\s+avg)?:\s*(-?\d+)", line)
                if m_sig:
                    # Prefer instant signal, keep avg if instant not seen yet
                    if cur_station["signal_dbm"] is None or not line.startswith("signal avg"):
                        cur_station["signal_dbm"] = int(m_sig.group(1))
                    continue
                m_rx = re.match(r"^(?:rx bitrate|RX):\s*(\d+(?:\.\d+)?)\s*MBit/s", line, re.IGNORECASE)
                if m_rx:
                    cur_station["rx_rate_mbps"] = round(float(m_rx.group(1)), 1)
                    continue
                m_tx = re.match(r"^(?:tx bitrate|TX):\s*(\d+(?:\.\d+)?)\s*MBit/s", line, re.IGNORECASE)
                if m_tx:
                    cur_station["tx_rate_mbps"] = round(float(m_tx.group(1)), 1)
                    continue

            # Standalone `iwinfo <iface> info` header without `===IFACE:...===`
            if raw_line and not raw_line[0].isspace():
                m_bare_iwinfo = re.match(
                    r'^([A-Za-z0-9_.:@-]+)\s+ESSID:\s*(?:"([^"]*)"|unknown\b)',
                    raw_line,
                )
                if m_bare_iwinfo:
                    _flush_station()
                    cur_dev_iface = m_bare_iwinfo.group(1).strip()
                    iface_meta.setdefault(cur_dev_iface, {"ssid": "", "band": ""})
                    _ensure_radio(cur_dev_iface)

            if cur_dev_iface and cur_station is None:
                matched_radio_meta = False

                # `iwinfo <iface> info` ESSID
                m_essid = re.search(r'ESSID:\s*"([^"]+)"', line)
                if m_essid:
                    ssid_val = m_essid.group(1).strip()
                    iface_meta.setdefault(cur_dev_iface, {"ssid": "", "band": ""})[
                        "ssid"
                    ] = ssid_val
                    _ensure_radio(cur_dev_iface)["ssid"] = ssid_val
                    for c in clients_by_mac.values():
                        if c.get("iface") == cur_dev_iface and not c.get("ssid"):
                            c["ssid"] = ssid_val
                    matched_radio_meta = True

                # `iwinfo <iface> info` Channel + Frequency (may share line with HT Mode)
                m_iwinfo_chan = re.search(
                    r"Channel:\s*(\d+)\s*\((\d+(?:\.\d+)?)\s*(GHz|MHz)\)",
                    line,
                    re.IGNORECASE,
                )
                if m_iwinfo_chan:
                    ch = int(m_iwinfo_chan.group(1))
                    freq_raw = float(m_iwinfo_chan.group(2))
                    unit = m_iwinfo_chan.group(3).lower()
                    freq_mhz = (
                        int(round(freq_raw * 1000))
                        if unit == "ghz"
                        else int(round(freq_raw))
                    )
                    band_val = _infer_band(
                        freq_mhz=freq_mhz, channel=ch, iface=cur_dev_iface
                    )
                    iface_meta.setdefault(cur_dev_iface, {"ssid": "", "band": ""})[
                        "band"
                    ] = band_val
                    radio = _ensure_radio(cur_dev_iface)
                    radio["channel"] = ch
                    radio["frequency_mhz"] = freq_mhz
                    radio["band"] = band_val
                    for c in clients_by_mac.values():
                        if c.get("iface") == cur_dev_iface and not c.get("band"):
                            c["band"] = band_val
                    matched_radio_meta = True
                else:
                    m_iwinfo_chan_only = re.search(
                        r"\bChannel:\s*(\d+)\b", line, re.IGNORECASE
                    )
                    if m_iwinfo_chan_only:
                        ch = int(m_iwinfo_chan_only.group(1))
                        band_val = _infer_band(channel=ch, iface=cur_dev_iface)
                        radio = _ensure_radio(cur_dev_iface)
                        radio["channel"] = ch
                        if band_val:
                            radio["band"] = band_val
                            iface_meta.setdefault(
                                cur_dev_iface, {"ssid": "", "band": ""}
                            )["band"] = band_val
                        matched_radio_meta = True

                # `iwinfo <iface> info` HT Mode (e.g. HT20, VHT80, HE80, EHT160, NOHT)
                m_ht_mode = re.search(
                    r"HT\s*Mode:\s*([A-Za-z0-9_+.-]+)", line, re.IGNORECASE
                )
                if m_ht_mode:
                    ht_val = m_ht_mode.group(1).strip()
                    if ht_val.lower() not in _INVALID_WIFI_WIDTHS:
                        _ensure_radio(cur_dev_iface)["width"] = ht_val.upper()
                    matched_radio_meta = True

                # `iwinfo <iface> info` Noise floor (e.g. `Noise: -92 dBm`)
                m_noise = re.search(
                    r"\bNoise:\s*(-?\d+)\s*dBm", line, re.IGNORECASE
                )
                if m_noise:
                    noise_val = int(m_noise.group(1))
                    if -130 <= noise_val <= 0:
                        _ensure_radio(cur_dev_iface)["noise_dbm"] = noise_val
                    matched_radio_meta = True

                # `iwinfo <iface> info` TX Power (e.g. `Tx-Power: 20 dBm`)
                m_txp = re.search(
                    r"\bTx-?Power:\s*(-?\d+(?:\.\d+)?)\s*dBm",
                    line,
                    re.IGNORECASE,
                )
                if m_txp:
                    txp_val = float(m_txp.group(1))
                    if 0.0 <= txp_val <= 40.0:
                        _ensure_radio(cur_dev_iface)["tx_power_dbm"] = int(
                            round(txp_val)
                        )
                    matched_radio_meta = True

                if matched_radio_meta:
                    continue

                # `iw dev` metadata lines
                m_ssid = re.match(r"^ssid\s+(.+)$", line)
                if m_ssid:
                    ssid_val = m_ssid.group(1).strip()
                    iface_meta.setdefault(cur_dev_iface, {"ssid": "", "band": ""})[
                        "ssid"
                    ] = ssid_val
                    _ensure_radio(cur_dev_iface)["ssid"] = ssid_val
                    continue
                m_chan = re.match(
                    r"^channel\s+(\d+)\s+\((\d+)\s*MHz\)(?:.*?\bwidth:\s*(\d+\s*MHz(?:\s*\(no HT\))?))?",
                    line,
                    re.IGNORECASE,
                )
                if m_chan:
                    ch = int(m_chan.group(1))
                    freq_mhz = int(m_chan.group(2))
                    band_val = _infer_band(
                        freq_mhz=freq_mhz,
                        channel=ch,
                        iface=cur_dev_iface,
                    )
                    iface_meta.setdefault(cur_dev_iface, {"ssid": "", "band": ""})[
                        "band"
                    ] = band_val
                    radio = _ensure_radio(cur_dev_iface)
                    radio["channel"] = ch
                    radio["frequency_mhz"] = freq_mhz
                    radio["band"] = band_val
                    if m_chan.group(3):
                        radio["width"] = m_chan.group(3).strip()
                    continue
                m_iw_txp = re.match(
                    r"^txpower\s+(-?\d+(?:\.\d+)?)\s*dBm", line, re.IGNORECASE
                )
                if m_iw_txp:
                    txp_val = float(m_iw_txp.group(1))
                    if 0.0 <= txp_val <= 40.0:
                        _ensure_radio(cur_dev_iface)["tx_power_dbm"] = int(
                            round(txp_val)
                        )
                    continue

        _flush_station()

    if isinstance(structured_clients, list):
        for item in structured_clients:
            if not isinstance(item, dict):
                continue
            mac = str(item.get("mac") or "").strip().lower()
            if not MAC_RE.fullmatch(mac):
                continue
            iface = str(item.get("iface") or "")
            clients_by_mac[mac] = {
                "mac": mac,
                "iface": iface,
                "ssid": str(item.get("ssid") or ""),
                "band": str(item.get("band") or _infer_band(iface=iface)),
                "signal_dbm": int(item["signal_dbm"])
                if item.get("signal_dbm") is not None
                else None,
                "rx_rate_mbps": float(item["rx_rate_mbps"])
                if item.get("rx_rate_mbps") is not None
                else None,
                "tx_rate_mbps": float(item["tx_rate_mbps"])
                if item.get("tx_rate_mbps") is not None
                else None,
            }

    if isinstance(structured_radios, list):
        for item in structured_radios:
            if not isinstance(item, dict):
                continue
            iface = str(item.get("iface") or "").strip()[:32]
            if not iface:
                continue
            ch_val = (
                int(item["channel"])
                if isinstance(item.get("channel"), (int, float))
                and not isinstance(item.get("channel"), bool)
                else None
            )
            freq_val = (
                int(item["frequency_mhz"])
                if isinstance(item.get("frequency_mhz"), (int, float))
                and not isinstance(item.get("frequency_mhz"), bool)
                else None
            )
            noise_val = (
                int(item["noise_dbm"])
                if isinstance(item.get("noise_dbm"), (int, float))
                and not isinstance(item.get("noise_dbm"), bool)
                else None
            )
            txp_val = (
                int(round(float(item["tx_power_dbm"])))
                if isinstance(item.get("tx_power_dbm"), (int, float))
                and not isinstance(item.get("tx_power_dbm"), bool)
                else None
            )
            width_val = str(item.get("width") or "").strip()
            if width_val.lower() in _INVALID_WIFI_WIDTHS:
                width_val = ""
            radios_by_iface[iface] = {
                "iface": iface,
                "ssid": str(item.get("ssid") or "").strip()[:120],
                "band": str(
                    item.get("band")
                    or _infer_band(freq_mhz=freq_val, channel=ch_val, iface=iface)
                ).strip()[:32],
                "channel": ch_val,
                "frequency_mhz": freq_val,
                "width": width_val[:32],
                "noise_dbm": noise_val,
                "tx_power_dbm": txp_val,
            }

    return list(clients_by_mac.values()), list(radios_by_iface.values())


def _parse_wifi_raw(
    raw: str | None, structured: list[dict[str, Any]] | None = None
) -> list[dict[str, Any]]:
    clients, _ = _parse_wifi_telemetry(raw, structured_clients=structured)
    return clients


def _parse_wireguard(
    raw: str | None, structured: list[dict[str, Any]] | None = None
) -> list[dict[str, Any]]:
    """Parse `wg show all dump` (never storing private keys or preshared keys)."""
    peers: list[dict[str, Any]] = []
    for line in (raw or "").splitlines():
        s = line.strip()
        if not s:
            continue
        cols = s.split("\t") if "\t" in s else s.split()
        # Peer lines in `wg show all dump` have 9 columns; interface lines have 5.
        if len(cols) >= 8 and len(cols) != 5:
            iface = cols[0].strip()
            peer_key = cols[1].strip()
            # cols[2] is preshared key — intentionally ignored!
            endpoint = "" if cols[3] in ("(none)", "-") else cols[3].strip()
            allowed_ips = "" if cols[4] in ("(none)", "-") else cols[4].strip()
            try:
                latest_hs = int(cols[5])
                rx_bytes = int(cols[6])
                tx_bytes = int(cols[7])
            except ValueError:
                continue
            if iface and peer_key:
                peers.append(
                    {
                        "iface": iface[:32],
                        "peer_key": peer_key[:64],
                        "endpoint": endpoint[:120],
                        "allowed_ips": allowed_ips[:255],
                        "latest_handshake": latest_hs,
                        "rx_bytes": rx_bytes,
                        "tx_bytes": tx_bytes,
                    }
                )

    if isinstance(structured, list):
        for item in structured:
            if not isinstance(item, dict):
                continue
            iface = str(item.get("iface") or "").strip()
            peer_key = str(item.get("peer_key") or "").strip()
            if not iface or not peer_key:
                continue
            peers.append(
                {
                    "iface": iface[:32],
                    "peer_key": peer_key[:64],
                    "endpoint": str(item.get("endpoint") or "")[:120],
                    "allowed_ips": str(item.get("allowed_ips") or "")[:255],
                    "latest_handshake": int(item.get("latest_handshake") or 0),
                    "rx_bytes": int(item.get("rx_bytes") or 0),
                    "tx_bytes": int(item.get("tx_bytes") or 0),
                }
            )
    return peers


# adblock-fast status keys and their upstream display strings -> stored token.
_ADBLOCK_STATUSES: dict[str, str] = {
    "statussuccess": "success",
    "success": "success",
    "statusfail": "fail",
    "failed to start": "fail",
    "statusstopped": "stopped",
    "stopped": "stopped",
    "statusstarting": "starting",
    "starting": "starting",
    "statusrestarting": "restarting",
    "restarting": "restarting",
    "statusforcereloading": "reloading",
    "force-reloading": "reloading",
    "statusdownloading": "downloading",
    "downloading": "downloading",
    "statusprocessing": "processing",
    "processing": "processing",
    "statustriggerbootwait": "waiting",
    "waiting for trigger (on_boot)": "waiting",
    "statustriggerstartwait": "waiting",
    "waiting for trigger (on_start)": "waiting",
}
_ADBLOCK_TOKEN_RE = re.compile(r"[A-Za-z0-9._+~-]{1,32}")
_ADBLOCK_MAX_ENTRIES = 100_000_000
_ADBLOCK_MIN_LIST_EPOCH = 1_577_836_800  # 2020-01-01; earlier means an unset clock
_ADBLOCK_MAX_CLOCK_SKEW_S = 86_400


def _adblock_int(raw: Any) -> int | None:
    if isinstance(raw, int) and not isinstance(raw, bool):
        return raw
    if isinstance(raw, str) and re.fullmatch(r"[0-9]{1,12}", raw.strip()):
        return int(raw)
    return None


def _normalize_adblock(raw: Any) -> dict[str, Any] | None:
    """Validate the optional shipper ``adblock`` object; ``None`` means not reported.

    Only known keys are kept and unusable values become ``None``/``unknown``/``""``.
    """
    if not isinstance(raw, dict) or not raw:
        return None

    enabled_raw = raw.get("enabled")
    enabled: bool | None = None
    if isinstance(enabled_raw, (bool, int, str)):
        enabled = {"1": True, "true": True, "0": False, "false": False}.get(
            str(enabled_raw)[:8].lower()
        )

    status_raw = raw.get("status")
    status = "unknown"
    if isinstance(status_raw, str):
        status = _ADBLOCK_STATUSES.get(status_raw[:64].strip().lower(), "unknown")

    entries = _adblock_int(raw.get("entries"))
    if entries is not None and not 0 <= entries <= _ADBLOCK_MAX_ENTRIES:
        entries = None

    def token(key: str) -> str:
        value = raw.get(key)
        if isinstance(value, str) and _ADBLOCK_TOKEN_RE.fullmatch(value):
            return value
        return ""

    list_updated_at: str | None = None
    epoch = _adblock_int(raw.get("list_updated"))
    if (
        epoch is not None
        and _ADBLOCK_MIN_LIST_EPOCH
        <= epoch
        <= utc_now().timestamp() + _ADBLOCK_MAX_CLOCK_SKEW_S
    ):
        list_updated_at = datetime.fromtimestamp(epoch, tz=timezone.utc).isoformat()

    return {
        "enabled": enabled,
        "status": status,
        "entries": entries,
        "dns": token("dns"),
        "version": token("version"),
        "list_updated_at": list_updated_at,
    }


def ingest_router_telemetry(
    db: WatchdogDB,
    payload: dict[str, Any],
    *,
    timestamp: str | None = None,
    webhook_url: str = "",
    webhook_format: str = "generic",
    stats: CollectorStats | None = None,
    sse_hub: SSEHub | None = None,
    read_cache: SingleFlightTTLCache | None = None,
) -> dict[str, Any]:
    ts = timestamp or str(payload.get("timestamp") or "") or utc_now_iso()

    router_name = str(payload.get("router_name") or "").strip()[:120]
    openwrt_version = str(payload.get("openwrt_version") or "").strip() or _parse_openwrt_release(
        str(payload.get("openwrt_release_raw") or "")
    )
    l1, l5, l15 = _parse_loadavg(str(payload.get("loadavg_raw") or ""))
    if payload.get("load_1m") is not None:
        l1 = float(payload["load_1m"])
    if payload.get("load_5m") is not None:
        l5 = float(payload["load_5m"])
    if payload.get("load_15m") is not None:
        l15 = float(payload["load_15m"])

    uptime_seconds = (
        int(payload["uptime_seconds"])
        if payload.get("uptime_seconds") is not None
        else _parse_uptime(str(payload.get("uptime_raw") or ""))
    )

    mem_total_kb, mem_avail_kb = _parse_meminfo(str(payload.get("meminfo_raw") or ""))
    if payload.get("mem_total_kb") is not None:
        mem_total_kb = int(payload["mem_total_kb"])
    if payload.get("mem_available_kb") is not None:
        mem_avail_kb = int(payload["mem_available_kb"])

    temp_c = (
        float(payload["temp_c"])
        if payload.get("temp_c") is not None
        else _parse_temp(str(payload.get("temp_raw") or ""))
    )

    interfaces = (
        _normalize_interfaces(payload["interfaces"])
        if isinstance(payload.get("interfaces"), list)
        else _parse_net_dev(str(payload.get("net_dev_raw") or ""))
    )
    eth_ports = _parse_eth_ports(
        payload.get("eth_ports_raw"),
        payload.get("eth_ports"),
    )
    wan_info = _parse_wan_status(
        payload.get("wan") if payload.get("wan") is not None else payload.get("wan_status_raw")
    )

    snapshot = db.insert_router_snapshot(
        timestamp=ts,
        router_name=router_name or "OpenWrt",
        openwrt_version=openwrt_version,
        uptime_seconds=uptime_seconds,
        load_1m=l1,
        load_5m=l5,
        load_15m=l15,
        mem_total_kb=mem_total_kb,
        mem_available_kb=mem_avail_kb,
        temp_c=temp_c,
        wan_up=wan_info.get("wan_up"),
        wan_ip=str(wan_info.get("wan_ip") or ""),
        wan_gateway=str(wan_info.get("wan_gateway") or ""),
        wan_proto=str(wan_info.get("wan_proto") or ""),
        wan_device=str(wan_info.get("wan_device") or ""),
        wan_uptime_seconds=wan_info.get("wan_uptime_seconds"),
        interfaces=interfaces,
        eth_ports=eth_ports,
        adblock=_normalize_adblock(payload.get("adblock")),
        doh_listeners=normalize_doh_listeners(payload.get("doh_listeners")),
    )

    # Neighbor table & odhcpd IPv6 discovery
    neighbors = _parse_neighbors(
        payload.get("neighbors_raw"),
        payload.get("neighbors"),
    )
    new_devices = 0
    alerts_created = 0
    health_alerts = evaluate_router_health(
        db,
        snapshot,
        webhook_url=webhook_url,
        webhook_format=webhook_format,
        sse_hub=sse_hub,
        read_cache=read_cache,
    )
    alerts_created += len(health_alerts)
    # Confirmed holders first, so a leftover STALE entry cannot claim their address.
    held_by_mac: dict[str, set[str]] = {mac: set() for mac in neighbors}
    for confirmed_pass in (True, False):
        for mac, addresses in neighbors.items():
            held_by_mac[mac].update(
                db.record_device_addresses(
                    mac,
                    [item for item in addresses.items() if item[1] is confirmed_pass],
                    seen_at=ts,
                )
            )
    now = utc_now()
    for mac, addresses in neighbors.items():
        held = [item for item in addresses.items() if item[0] in held_by_mac[mac]]
        known = db.get_device(mac)
        ipv4 = [item for item in held if ":" not in item[0]]
        ipv6 = [item for item in held if ":" in item[0]]
        vendor = lookup_oui_vendor(mac)
        category = infer_default_category(vendor, "")
        device, is_new = db.upsert_device(
            mac=mac,
            ip=db.choose_primary_address(known, "ip", ipv4, now=now),
            hostname="",
            vendor=vendor,
            category=category,
            seen_at=ts,
            ipv6=db.choose_primary_address(known, "ipv6", ipv6, now=now),
            last_neighbor_at=ts,
            discovery_source="neighbor",
            address_confirmed=False,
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

    odhcpd_entries = _parse_odhcpd(str(payload.get("odhcpd_raw") or ""))
    for host, ipv6_addr in odhcpd_entries:
        matched_mac = db.resolve_mac_for_hostname(host)
        if matched_mac:
            existing = db.get_device(matched_mac)
            if existing:
                db.upsert_device(
                    mac=matched_mac,
                    ip=existing.get("ip", ""),
                    hostname=existing.get("hostname", ""),
                    vendor=existing.get("vendor", "Unknown"),
                    seen_at=ts,
                    ipv6=ipv6_addr,
                    address_confirmed=False,
                )

    wifi_count = 0
    wifi_radio_count = 0
    wifi_roaming_events: list[dict[str, Any]] = []
    current_wifi_ifaces: set[str] = set()
    has_wifi_clients_input = (
        payload.get("wifi_raw") is not None or payload.get("wifi_clients") is not None
    )
    has_wifi_radios_input = payload.get("wifi_radios") is not None
    if has_wifi_clients_input or has_wifi_radios_input:
        wifi_clients, wifi_radios = _parse_wifi_telemetry(
            payload.get("wifi_raw"),
            payload.get("wifi_clients"),
            payload.get("wifi_radios"),
        )
        current_wifi_ifaces = {
            str(c.get("iface") or "").strip().lower()
            for c in wifi_clients
            if str(c.get("iface") or "").strip()
        } | {
            str(r.get("iface") or "").strip().lower()
            for r in wifi_radios
            if str(r.get("iface") or "").strip()
        }
        if wifi_radios or has_wifi_radios_input:
            wifi_radio_count = db.replace_wifi_radios(wifi_radios, updated_at=ts)
        if has_wifi_clients_input:
            wifi_count = db.replace_wifi_clients(
                wifi_clients, updated_at=ts, roaming_out=wifi_roaming_events
            )
            wifi_signal_alerts = evaluate_weak_wifi_signals(
                db,
                timestamp=ts,
                webhook_url=webhook_url,
                webhook_format=webhook_format,
                sse_hub=sse_hub,
                read_cache=read_cache,
            )
            alerts_created += len(wifi_signal_alerts)

    wired_ports_mapped = 0
    if payload.get("bridge_fdb_raw") is not None or payload.get("bridge_fdb") is not None:
        known_wifi_ifaces = current_wifi_ifaces | db.get_active_wifi_ifaces()
        fdb_map = _parse_bridge_fdb(
            payload.get("bridge_fdb_raw"),
            payload.get("bridge_fdb"),
            wifi_ifaces=known_wifi_ifaces,
        )
        wired_ports_mapped = db.update_wired_ports(fdb_map, updated_at=ts)

    wg_count = 0
    if payload.get("wireguard_raw") is not None or payload.get("wireguard_peers") is not None:
        wg_peers = _parse_wireguard(
            payload.get("wireguard_raw"),
            payload.get("wireguard_peers"),
        )
        wg_count = db.replace_wireguard_peers(wg_peers, updated_at=ts)

    if stats is not None:
        stats.record_telemetry(ts)
    if read_cache is not None:
        read_cache.clear()
    if sse_hub is not None:
        sse_hub.publish("telemetry", reason="telemetry")
        if new_devices > 0 or wired_ports_mapped > 0:
            sse_hub.publish("leases", reason="telemetry_devices")

    return {
        "snapshot_id": snapshot["id"],
        "interfaces": len(interfaces),
        "eth_ports": len(eth_ports),
        "neighbors_processed": len(neighbors),
        "new_devices": new_devices,
        "wifi_clients": wifi_count,
        "wifi_radios": wifi_radio_count,
        "wifi_roaming_events": len(wifi_roaming_events),
        "wired_ports_mapped": wired_ports_mapped,
        "wireguard_peers": wg_count,
        "alerts_created": alerts_created,
    }


class SyslogUDPProtocol(asyncio.DatagramProtocol):
    def __init__(
        self,
        db: WatchdogDB,
        webhook_url: str = "",
        allowed_networks: Sequence[IPNetwork] = (),
        queue: asyncio.Queue[list[str]] | None = None,
        webhook_format: str = "generic",
        stats: CollectorStats | None = None,
        syslog_tz: str = "",
        sse_hub: SSEHub | None = None,
        read_cache: SingleFlightTTLCache | None = None,
        require_allowlist: bool = False,
        max_per_sec: int = DEFAULT_SYSLOG_MAX_PER_SEC,
    ) -> None:
        self.db = db
        self.webhook_url = webhook_url
        self.webhook_format = webhook_format
        self.allowed_networks = tuple(allowed_networks)
        self.require_allowlist = require_allowlist
        self.queue = queue
        self.stats = stats
        self.syslog_tz = syslog_tz
        self.sse_hub = sse_hub
        self.read_cache = read_cache
        self._rate_limiter = SyslogRateLimiter(max_per_sec=max_per_sec)
        self._dropped_count = 0
        self._rate_limited_count = 0
        self._last_warning: dict[str, float] = {}

    def _may_warn(self, problem: str) -> bool:
        """At most once a minute, so that a flood cannot fill the log."""
        now = time.monotonic()
        if now - self._last_warning.get(problem, float("-inf")) < 60:
            return False
        self._last_warning[problem] = now
        return True

    def datagram_received(self, data: bytes, addr: tuple[str, int]) -> None:
        source_ip = addr[0] if addr else ""
        if (self.allowed_networks or self.require_allowlist) and not is_ip_allowed(
            source_ip,
            self.allowed_networks,
            require_allowlist=self.require_allowlist,
        ):
            if self.stats is not None:
                self.stats.upload_ports.rejected("udp", "address")
            logger.debug("Dropped unauthorized syslog UDP datagram from %s", source_ip)
            return
        if not self._rate_limiter.allow(source_ip):
            self._rate_limited_count += 1
            if self.stats is not None:
                self.stats.record_dropped(1)
            if self._may_warn("rate"):
                logger.warning(
                    "Syslog UDP rate limit exceeded for %s; dropped %d datagrams",
                    source_ip,
                    self._rate_limited_count,
                )
            return
        try:
            text = data[:MAX_SYSLOG_DATAGRAM_BYTES].decode("utf-8", errors="replace")
            lines = [
                ln[:MAX_SYSLOG_LINE_CHARS] for ln in text.splitlines() if ln.strip()
            ]
            if not lines:
                if self.stats is not None:
                    self.stats.upload_ports.rejected("udp", "malformed")
                return
            if self.stats is not None:
                self.stats.upload_ports.accepted("udp", source_ip)
            if self.queue is not None:
                try:
                    self.queue.put_nowait(lines)
                except asyncio.QueueFull:
                    self._dropped_count += 1
                    if self.stats is not None:
                        self.stats.record_dropped(1)
                    if self._may_warn("queue"):
                        logger.warning(
                            "Syslog ingest queue full; dropped %d datagrams",
                            self._dropped_count,
                        )
            else:
                ingest_syslog_lines(
                    self.db,
                    lines,
                    webhook_url=self.webhook_url,
                    webhook_format=self.webhook_format,
                    stats=self.stats,
                    syslog_tz=self.syslog_tz,
                    sse_hub=self.sse_hub,
                    read_cache=self.read_cache,
                )
        except Exception:
            logger.exception("Failed to process syslog UDP datagram from %s", addr)
