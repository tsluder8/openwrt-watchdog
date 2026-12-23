"""Names and transport for dnsmasq upstreams that are local ``https-dns-proxy`` listeners.

The router reports only a listen address, a port, and a known provider domain.
Everything is validated again here because resolver URLs can hold a private
profile ID in their path or subdomain, and that must never be stored or shown.
"""

from __future__ import annotations

import ipaddress
import json
from collections.abc import Iterable
from typing import Any

# Keep the keys in sync with DOH_PROVIDERS in scripts/openwrt-shipper.sh (tested).
DOH_PROVIDERS: dict[str, str] = {
    "cloudflare-dns.com": "Cloudflare",
    "one.one.one.one": "Cloudflare",
    "cloudflare-gateway.com": "Cloudflare Gateway",
    "dns.google": "Google",
    "quad9.net": "Quad9",
    "nextdns.io": "NextDNS",
    "adguard-dns.com": "AdGuard",
    "adguard.com": "AdGuard",
    "controld.com": "Control D",
    "mullvad.net": "Mullvad",
    "opendns.com": "OpenDNS",
    "umbrella.com": "Cisco Umbrella",
    "cleanbrowsing.org": "CleanBrowsing",
    "rethinkdns.com": "RethinkDNS",
    "decloudus.com": "DeCloudUs",
    "dns.sb": "DNS.SB",
    "he.net": "Hurricane Electric",
    "cira.ca": "CIRA",
    "joindns4.eu": "DNS4EU",
    "wikimedia-dns.org": "Wikimedia",
    "applied-privacy.net": "Applied Privacy",
    "digitale-gesellschaft.ch": "Digitale Gesellschaft",
    "libredns.gr": "LibreDNS",
    "dnsforge.de": "dnsforge",
    "alidns.com": "AliDNS",
    "doh.pub": "DNSPod",
}
CUSTOM_PROVIDER = "custom"
CUSTOM_PROVIDER_NAME = "Other provider"

MAX_DOH_LISTENERS = 16

TRANSPORT_DOH = "doh"
TRANSPORT_PLAIN = "plain"


def _reduce_provider(raw: Any) -> str:
    """Return a known provider domain, or ``custom``; the input is never echoed."""
    if isinstance(raw, str) and len(raw) <= 253:
        host = raw.strip().lower().rstrip(".")
        for domain in DOH_PROVIDERS:
            if host == domain or host.endswith(f".{domain}"):
                return domain
    return CUSTOM_PROVIDER


def _listener_address(raw: Any) -> str | None:
    if not isinstance(raw, str) or len(raw) > 45:
        return None
    try:
        ip = ipaddress.ip_address(raw.strip())
    except ValueError:
        return None
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    if ip.is_unspecified:
        # https-dns-proxy points dnsmasq at loopback for wildcard listeners.
        return "127.0.0.1" if ip.version == 4 else "::1"
    # A public address can never be the router's own proxy; accepting one would
    # let a bad report label plain DNS as encrypted.
    if ip.is_global or ip.is_multicast:
        return None
    return ip.compressed


def _listener_port(raw: Any) -> int | None:
    if isinstance(raw, str) and raw.isascii() and raw.isdigit() and len(raw) <= 5:
        raw = int(raw)
    if isinstance(raw, int) and not isinstance(raw, bool) and 1 <= raw <= 65535:
        return raw
    return None


def normalize_doh_listeners(raw: Any) -> list[dict[str, Any]] | None:
    """Validate the optional shipper ``doh_listeners`` list; ``None`` means not reported."""
    if not isinstance(raw, list):
        return None
    listeners: list[dict[str, Any]] = []
    seen: set[tuple[str, int]] = set()
    for item in raw[:MAX_DOH_LISTENERS]:
        if not isinstance(item, dict):
            continue
        address = _listener_address(item.get("address"))
        port = _listener_port(item.get("port"))
        if address is None or port is None or (address, port) in seen:
            continue
        seen.add((address, port))
        listeners.append(
            {
                "address": address,
                "port": port,
                "provider": _reduce_provider(item.get("provider")),
            }
        )
    return listeners


def load_doh_listeners(raw_json: str | None) -> list[dict[str, Any]] | None:
    """Decode a stored ``doh_listeners_json`` value and add display names."""
    try:
        listeners = normalize_doh_listeners(json.loads(raw_json or "null"))
    except json.JSONDecodeError:
        return None
    if listeners is None:
        return None
    for item in listeners:
        item["name"] = DOH_PROVIDERS.get(item["provider"], CUSTOM_PROVIDER_NAME)
    return listeners


def doh_upstream_names(listeners: list[dict[str, Any]] | None) -> dict[str, str]:
    """Map upstreams as dnsmasq logs them (``addr#port``, port 53 omitted) to names."""
    return {
        item["address"]
        if item["port"] == 53
        else f"{item['address']}#{item['port']}": item["name"]
        for item in listeners or []
    }


def describe_upstream(upstream: str, names: dict[str, str]) -> dict[str, str | None]:
    """Provider name and transport for a raw upstream value.

    Transport is ``None`` when unknown: an unmapped loopback or private address
    may be another encrypting proxy or a local resolver.
    """
    if upstream in names:
        return {
            "upstream_provider": names[upstream],
            "upstream_transport": TRANSPORT_DOH,
        }
    transport: str | None = None
    try:
        if ipaddress.ip_address(upstream.split("#", 1)[0]).is_global:
            transport = TRANSPORT_PLAIN
    except ValueError:
        pass
    return {"upstream_provider": None, "upstream_transport": transport}


def summarize_dns_encryption(
    counts: Iterable[tuple[str, int]], names: dict[str, str]
) -> dict[str, Any]:
    """Classify recently forwarded queries; only traffic, never config, is evidence."""
    doh = plain = unknown = 0
    providers: list[str] = []
    for upstream, count in counts:
        info = describe_upstream(upstream, names)
        if info["upstream_transport"] == TRANSPORT_DOH:
            doh += count
            name = str(info["upstream_provider"])
            if name not in providers:
                providers.append(name)
        elif info["upstream_transport"] == TRANSPORT_PLAIN:
            plain += count
        else:
            unknown += count
    if doh:
        state = "mixed" if plain or unknown else "encrypted"
    elif plain:
        state = "unencrypted"
    elif unknown:
        state = "unknown"
    else:
        state = "no_data"
    return {
        "state": state,
        "doh": doh,
        "plain": plain,
        "unknown": unknown,
        "providers": providers,
    }
