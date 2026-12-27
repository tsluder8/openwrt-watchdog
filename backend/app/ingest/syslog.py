"""Syslog timestamp, dnsmasq, and hostapd parsing and storage."""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import TYPE_CHECKING, Any
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from app.db import WatchdogDB, utc_now, utc_now_iso
from app.domain_heuristics import is_local_or_reverse_domain
from app.enrichment import analyze_domain
from app.ingest.common import MAX_SYSLOG_LINE_CHARS, _infer_band, _max_iso_ts
from app.rules import (
    evaluate_dns_query,
    evaluate_unblocked_query,
    evaluate_wifi_event,
)

if TYPE_CHECKING:
    from app.cache import SingleFlightTTLCache
    from app.ingest.udp import CollectorStats
    from app.sse import SSEHub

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

# From the program name on: a syslog line without its priority, time and hostname.
_BARE_MESSAGE_RE = re.compile(r"\b(?:dnsmasq|hostapd)(?:\[\d+\])?: .*", re.DOTALL)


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
