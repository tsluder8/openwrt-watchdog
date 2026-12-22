from __future__ import annotations

import asyncio
import ipaddress
import logging
import re
from dataclasses import dataclass
from typing import Any, Sequence

from app.db import WatchdogDB, utc_now_iso
from app.enrichment import analyze_domain, infer_default_category, lookup_oui_vendor
from app.rules import evaluate_dns_query, evaluate_new_device
from app.security import IPNetwork, is_ip_allowed

logger = logging.getLogger(__name__)

MAX_SYSLOG_DATAGRAM_BYTES = 8192
MAX_SYSLOG_LINE_CHARS = 2048
MAC_RE = re.compile(r"^[0-9a-fA-F]{2}(:[0-9a-fA-F]{2}){5}$")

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
BLOCKED_RE = re.compile(
    rf"dnsmasq(?:\[\d+\])?:\s+{EXTRA_PREFIX}(?:config|/\S+)\s+(?P<domain>\S+)\s+is\s+(?P<reply>0\.0\.0\.0|::|NXDOMAIN)"
)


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


def parse_dnsmasq_line(line: str) -> ParsedDnsLine | None:
    raw = line.strip()[:MAX_SYSLOG_LINE_CHARS]
    if not raw or "dnsmasq" not in raw:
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
        reply = m.group("reply")
        return ParsedDnsLine(
            action="blocked",
            query_id=m.group("qid") or "",
            client_ip=m.group("extra_ip") or "",
            domain=m.group("domain").lower().rstrip("."),
            rcode="BLOCKED",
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
        )
        if is_new:
            new_devices += 1
            if evaluate_new_device(db, device, webhook_url=webhook_url):
                alerts_created += 1
    return {
        "leases_processed": len(parsed),
        "new_devices": new_devices,
        "alerts_created": alerts_created,
    }


def ingest_syslog_lines(
    db: WatchdogDB,
    lines: list[str],
    *,
    timestamp: str | None = None,
    webhook_url: str = "",
) -> dict[str, int]:
    ingested = 0
    alerts_created = 0
    for line in lines:
        parsed = parse_dnsmasq_line(line)
        if parsed is None:
            continue
        ts = timestamp or utc_now_iso()
        client_mac = (
            db.resolve_mac_for_ip(parsed.client_ip) if parsed.client_ip else None
        )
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
        ingested += 1
        alerts = evaluate_dns_query(
            db, query_row, is_new_domain, webhook_url=webhook_url
        )
        alerts_created += len(alerts)
    return {"ingested": ingested, "alerts_created": alerts_created}


class SyslogUDPProtocol(asyncio.DatagramProtocol):
    def __init__(
        self,
        db: WatchdogDB,
        webhook_url: str = "",
        allowed_networks: Sequence[IPNetwork] = (),
        queue: asyncio.Queue[list[str]] | None = None,
    ) -> None:
        self.db = db
        self.webhook_url = webhook_url
        self.allowed_networks = tuple(allowed_networks)
        self.queue = queue
        self._dropped_count = 0

    def datagram_received(self, data: bytes, addr: tuple[str, int]) -> None:
        if self.allowed_networks and not is_ip_allowed(addr[0], self.allowed_networks):
            logger.debug("Dropped unauthorized syslog UDP datagram from %s", addr[0])
            return
        try:
            text = data[:MAX_SYSLOG_DATAGRAM_BYTES].decode("utf-8", errors="replace")
            lines = [
                ln[:MAX_SYSLOG_LINE_CHARS] for ln in text.splitlines() if ln.strip()
            ]
            if not lines:
                return
            if self.queue is not None:
                try:
                    self.queue.put_nowait(lines)
                except asyncio.QueueFull:
                    self._dropped_count += 1
                    if self._dropped_count == 1 or self._dropped_count % 100 == 0:
                        logger.warning(
                            "Syslog ingest queue full; dropped %d datagrams",
                            self._dropped_count,
                        )
            else:
                ingest_syslog_lines(self.db, lines, webhook_url=self.webhook_url)
        except Exception:
            logger.exception("Failed to process syslog UDP datagram from %s", addr)
