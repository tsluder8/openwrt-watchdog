from __future__ import annotations

import ipaddress
import json
import logging
import math
import re
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from collections import Counter
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any

from app.oui_data import OUI_VENDORS

logger = logging.getLogger(__name__)

_WAN_CGNAT_NETWORK = ipaddress.IPv4Network("100.64.0.0/10")  # privacy-ok (RFC 6598)
_WAN_RFC1918_NETWORKS: tuple[ipaddress.IPv4Network, ...] = (
    ipaddress.IPv4Network("10.0.0.0/8"),
    ipaddress.IPv4Network("172.16.0.0/12"),
    ipaddress.IPv4Network("192.168.0.0/16"),
)
# RFC 5737 TEST-NET prefixes are used as synthetic public WAN IP placeholders in
# tests and the simulator; Python's ipaddress marks them non-global, so list them explicitly.
_WAN_DOC_PUBLIC_NETWORKS: tuple[ipaddress.IPv4Network, ...] = (
    ipaddress.IPv4Network("192.0.2.0/24"),
    ipaddress.IPv4Network("198.51.100.0/24"),
    ipaddress.IPv4Network("203.0.113.0/24"),
)

_WAN_EXPOSURE_META: dict[str, tuple[str, str]] = {
    "public": (
        "Public",
        "Publicly routable IPv4 held by router; inbound WireGuard and port forwarding are supported.",
    ),
    "cgnat": (
        "CGNAT",
        "Carrier-grade NAT (RFC 6598); inbound WireGuard and port forwarding are blocked.",
    ),
    "private": (
        "Double-NAT",
        "Private WAN IP (RFC 1918) behind another router; inbound WireGuard and port forwarding require upstream forwarding or bridge mode.",
    ),
    "unknown": (
        "Unknown",
        "WAN IPv4 is missing or non-routable; inbound reachability cannot be determined.",
    ),
}

SUSPICIOUS_TLDS: frozenset[str] = frozenset(
    {
        "ru",
        "su",
        "tk",
        "top",
        "xyz",
        "pw",
        "cc",
        "gq",
        "ml",
        "cf",
        "ga",
        "zip",
        "mov",
    }
)

TWO_LEVEL_PUBLIC_SUFFIXES: frozenset[str] = frozenset(
    {
        "co.uk",
        "org.uk",
        "gov.uk",
        "ac.uk",
        "net.uk",
        "me.uk",
        "com.au",
        "net.au",
        "org.au",
        "edu.au",
        "gov.au",
        "co.jp",
        "ne.jp",
        "or.jp",
        "go.jp",
        "com.br",
        "org.br",
        "net.br",
        "co.nz",
        "co.za",
        "co.in",
        "co.kr",
        "co.il",
        "co.id",
        "co.th",
        "com.cn",
        "com.mx",
        "com.sg",
        "com.hk",
        "com.tw",
        "com.tr",
        "com.ar",
        "com.my",
        "com.ph",
        "com.vn",
        "com.ua",
        "com.pl",
    }
)

ENTROPY_EXEMPT_SUFFIXES: tuple[str, ...] = (
    "cloudfront.net",
    "akamaiedge.net",
    "akamaihd.net",
    "akadns.net",
    "amazonaws.com",
    "googleusercontent.com",
    "gstatic.com",
    "azureedge.net",
    "fastly.net",
    "fbcdn.net",
    "apple-dns.net",
    "icloud-content.com",
    "mzstatic.com",
    "cdninstagram.com",
    "nflxvideo.net",
    "googlevideo.com",
    "edgekey.net",
    "edgesuite.net",
    "cloudflare.net",
)

LOCAL_CRYPTOMINER_SUFFIXES: tuple[str, ...] = (
    "coinhive.com",
    "coin-hive.com",
    "authedmine.com",
    "cryptoloot.pro",
    "minero.cc",
    "webminepool.com",
    "moneroocean.stream",
    "supportxmr.com",
    "xmrpool.eu",
    "hashvault.pro",
    "minexmr.com",
)

LOCAL_EXFIL_CALLBACK_SUFFIXES: tuple[str, ...] = (
    "interact.sh",
    "interactsh.com",
    "oast.pro",
    "oast.live",
    "oast.site",
    "oast.online",
    "oast.fun",
    "oast.me",
    "burpcollaborator.net",
    "dnslog.cn",
    "ceye.io",
)

LOCAL_THREAT_LABEL_MARKERS: tuple[str, ...] = (
    "cobaltstrike",
    "xmrig",
    "cryptominer",
    "ransomware",
)

DOH_CANARY_DOMAINS: frozenset[str] = frozenset(
    {
        "use-application-dns.net",
        "mask.icloud.com",
        "mask-h2.icloud.com",
        "dns.google",
        "dns.quad9.net",
        "cloudflare-dns.com",
        "mozilla.cloudflare-dns.com",
        "doh.opendns.com",
    }
)

DDNS_SUFFIXES: tuple[str, ...] = (
    "duckdns.org",
    "no-ip.org",
    "no-ip.biz",
    "ddns.net",
    "dyndns.org",
    "hopto.org",
    "zapto.org",
)

TELEMETRY_KEYWORDS: tuple[str, ...] = (
    "telemetry",
    "metrics",
    "acr-",
    "smarttv",
    "diagnostics",
    "analytics",
    "logging",
)

TRACKER_KEYWORDS: tuple[str, ...] = (
    "doubleclick",
    "googlesyndication",
    "adservice",
    "ad-relay",
    "ads.",
    "tracker",
    "pixel.",
    "tiktokv.com",
)

INFRA_SUFFIXES: tuple[str, ...] = (
    "pool.ntp.org",
    "ntp.org",
    "time.apple.com",
    "time.windows.com",
    "connectivitycheck.gstatic.com",
    "captive.apple.com",
    "home.arpa",
    "local",
)

_IOT_VENDOR_KEYWORDS: tuple[str, ...] = (
    "espressif",
    "lg electronics",
    "roku",
    "sonos",
    "samsung",
    "tuya",
    "shelly",
    "allterco",
    "philips hue",
    "signify",
    "ring",
    "blink",
    "nest",
    "wyze",
    "ecobee",
    "irobot",
    "anker",
    "eufy",
    "hikvision",
    "reolink",
    "axis",
    "amazon",
    "bose",
    "garmin",
    "brother",
    "epson",
    "canon",
    "meross",
    "aqara",
    "nanoleaf",
    "lutron",
    "chamberlain",
    "vizio",
    "hisense",
    "tesla",
)

_IOT_HOSTNAME_KEYWORDS: tuple[str, ...] = (
    "tv",
    "plug",
    "cam",
    "thermostat",
    "bulb",
    "sensor",
    "printer",
    "speaker",
    "doorbell",
    "vacuum",
    "roomba",
    "shelly",
    "tuya",
    "echo",
)

_INFRA_VENDOR_KEYWORDS: tuple[str, ...] = (
    "raspberry pi",
    "ubiquiti",
    "synology",
    "qnap",
    "proxmox",
    "gl.inet",
    "mikrotik",
    "netgear",
    "tp-link",
    "cisco",
    "aruba",
    "vmware",
    "qemu",
    "hyper-v",
    "eero",
)

_INFRA_HOSTNAME_KEYWORDS: tuple[str, ...] = (
    "pihole",
    "server",
    "nas",
    "lab",
    "router",
    "openwrt",
    "switch",
    "unifi",
    "proxmox",
    "gateway",
    "firewall",
)

_PERSONAL_VENDOR_KEYWORDS: tuple[str, ...] = (
    "apple",
    "lenovo",
    "dell",
    "intel",
    "google",
    "hp",
    "asus",
    "asrock",
    "acer",
    "microsoft",
    "xiaomi",
    "oneplus",
    "motorola",
    "huawei",
    "sony",
    "nintendo",
    "valve",
)

_PERSONAL_HOSTNAME_KEYWORDS: tuple[str, ...] = (
    "thinkpad",
    "iphone",
    "macbook",
    "ipad",
    "pixel",
    "laptop",
    "desktop",
    "workstation",
    "steamdeck",
    "xbox",
    "playstation",
)


def _matches_suffix(domain: str, suffix: str) -> bool:
    return domain == suffix or domain.endswith("." + suffix)


def is_randomized_mac(mac: str) -> bool:
    parts = mac.strip().lower().replace("-", ":").split(":")
    if len(parts) < 3:
        return False
    try:
        return bool(int(parts[0], 16) & 0x02)
    except ValueError:
        return False


def lookup_oui_vendor(mac: str) -> str:
    parts = mac.strip().lower().replace("-", ":").split(":")
    if len(parts) < 3:
        return "Unknown"
    prefix = ":".join(parts[:3])
    if prefix in OUI_VENDORS:
        return OUI_VENDORS[prefix]
    if is_randomized_mac(mac):
        return "Randomized / Private MAC"
    return "Unknown"


def infer_default_category(vendor: str, hostname: str) -> str:
    v = vendor.lower()
    h = hostname.lower()
    if "randomized" in v:
        return "guest"
    if any(k in v for k in _IOT_VENDOR_KEYWORDS) or any(
        k in h for k in _IOT_HOSTNAME_KEYWORDS
    ):
        return "iot"
    if any(k in v for k in _INFRA_VENDOR_KEYWORDS) or any(
        k in h for k in _INFRA_HOSTNAME_KEYWORDS
    ):
        return "infra"
    if any(k in v for k in _PERSONAL_VENDOR_KEYWORDS) or any(
        k in h for k in _PERSONAL_HOSTNAME_KEYWORDS
    ):
        return "personal"
    return "guest"


def extract_tld(domain: str) -> str:
    clean = domain.strip().lower().rstrip(".")
    if "." not in clean:
        return ""
    return clean.rsplit(".", 1)[-1]


def extract_apex_domain(domain: str) -> str:
    clean = domain.strip().lower().rstrip(".")
    if not clean or "." not in clean:
        return clean
    labels = [lbl for lbl in clean.split(".") if lbl]
    if len(labels) <= 2:
        return ".".join(labels)
    if all(lbl.isdigit() for lbl in labels):
        return clean
    two_level = f"{labels[-2]}.{labels[-1]}"
    if two_level in TWO_LEVEL_PUBLIC_SUFFIXES:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])


def is_entropy_exempt(domain: str) -> bool:
    clean = domain.strip().lower().rstrip(".")
    if not clean:
        return False
    if _matches_suffix(clean, "in-addr.arpa") or _matches_suffix(clean, "ip6.arpa"):
        return True
    if (
        _matches_suffix(clean, "local")
        or _matches_suffix(clean, "home.arpa")
        or "_dns-sd" in clean
        or "._tcp." in clean
        or "._udp." in clean
        or clean.endswith("._tcp")
        or clean.endswith("._udp")
    ):
        return True
    return any(_matches_suffix(clean, suffix) for suffix in ENTROPY_EXEMPT_SUFFIXES)


def shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    counts = Counter(text)
    length = len(text)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def classify_local_threat(
    domain: str,
    custom_blocklist: Iterable[str] | None = None,
) -> str:
    clean = domain.strip().lower().rstrip(".")
    if not clean:
        return ""
    if custom_blocklist is not None:
        for raw_entry in custom_blocklist:
            entry = raw_entry.strip().lower().lstrip("*.").rstrip(".")
            if entry and _matches_suffix(clean, entry):
                return f"Matched local custom blocklist ({entry})"
    if any(_matches_suffix(clean, s) for s in LOCAL_CRYPTOMINER_SUFFIXES):
        return "Known cryptomining domain"
    if any(_matches_suffix(clean, s) for s in LOCAL_EXFIL_CALLBACK_SUFFIXES):
        return "Known DNS exfiltration / OAST callback domain"
    labels = [lbl for lbl in clean.split(".") if lbl]
    for marker in LOCAL_THREAT_LABEL_MARKERS:
        if any(marker in lbl for lbl in labels[:-1]):
            return f"Suspicious threat indicator label ({marker})"
    tld = extract_tld(clean)
    if tld in SUSPICIOUS_TLDS and any(lbl.startswith("xn--") for lbl in labels):
        return f"Punycode IDN domain on high-risk TLD (.{tld})"
    return ""


def classify_domain_tag(domain: str, analysis: dict[str, object] | None = None) -> str:
    clean = domain.strip().lower().rstrip(".")
    if not clean:
        return ""
    if clean in DOH_CANARY_DOMAINS or any(
        clean.endswith("." + d) for d in DOH_CANARY_DOMAINS
    ):
        return "DoH Canary"
    if any(_matches_suffix(clean, s) for s in INFRA_SUFFIXES):
        return "Infra/NTP"
    if any(_matches_suffix(clean, s) for s in DDNS_SUFFIXES):
        return "DDNS"
    if any(k in clean for k in TRACKER_KEYWORDS):
        return "Tracker"
    if any(k in clean for k in TELEMETRY_KEYWORDS):
        return "Telemetry"
    info = analysis or analyze_domain(clean)
    if info["is_high_entropy"]:
        return "High-Entropy"
    if info["is_high_risk_tld"]:
        return "Risk TLD"
    if classify_local_threat(clean):
        return "Local Threat"
    return ""


def analyze_domain(domain: str) -> dict[str, object]:
    clean = domain.strip().lower().rstrip(".")
    tld = extract_tld(clean)
    apex_domain = extract_apex_domain(clean)
    exempt = is_entropy_exempt(clean)
    labels = [lbl for lbl in clean.split(".") if lbl]
    longest_label = max(labels[:-1], key=len, default="") if len(labels) > 1 else ""
    entropy = round(shannon_entropy(longest_label), 3) if longest_label else 0.0
    is_high_risk_tld = tld in SUSPICIOUS_TLDS
    is_high_entropy = (not exempt) and (
        (len(longest_label) >= 18 and entropy >= 3.8) or len(clean) >= 65
    )
    is_doh_canary = clean in DOH_CANARY_DOMAINS or any(
        clean.endswith("." + d) for d in DOH_CANARY_DOMAINS
    )
    info: dict[str, object] = {
        "domain": clean,
        "tld": tld,
        "apex_domain": apex_domain,
        "longest_label": longest_label,
        "entropy": entropy,
        "is_high_risk_tld": is_high_risk_tld,
        "is_entropy_exempt": exempt,
        "is_high_entropy": is_high_entropy,
        "is_doh_canary": is_doh_canary,
    }
    info["tag"] = classify_domain_tag(clean, info)
    return info


def classify_wan_exposure(wan_ip: str | None) -> dict[str, str]:
    """Classify a router-reported WAN IPv4 address purely on the host.

    Returns a dictionary with:
      - ``classification``: ``"public"``, ``"cgnat"``, ``"private"``, or ``"unknown"``
      - ``label``: short human-readable badge label
      - ``hint``: short consequence hint for inbound connectivity
    """
    raw = (wan_ip or "").strip()
    classification = "unknown"
    if raw:
        try:
            addr = (
                ipaddress.ip_interface(raw).ip
                if "/" in raw
                else ipaddress.ip_address(raw)
            )
        except ValueError:
            addr = None

        if isinstance(addr, ipaddress.IPv4Address):
            if addr in _WAN_CGNAT_NETWORK:
                classification = "cgnat"
            elif any(addr in net for net in _WAN_RFC1918_NETWORKS):
                classification = "private"
            elif (addr.is_global and not addr.is_multicast) or any(
                addr in net for net in _WAN_DOC_PUBLIC_NETWORKS
            ):
                classification = "public"

    label, hint = _WAN_EXPOSURE_META[classification]
    return {
        "classification": classification,
        "label": label,
        "hint": hint,
    }


OPENWRT_VERSIONS_JSON_URL = "https://downloads.openwrt.org/.versions.json"
OPENWRT_RELEASES_INDEX_URL = "https://downloads.openwrt.org/releases/"
OPENWRT_RELEASE_CACHE_TTL_SECONDS = 24 * 3600
OPENWRT_RELEASE_ERROR_RETRY_SECONDS = 15 * 60
_OPENWRT_RELEASE_MAX_BYTES = 512 * 1024
_OPENWRT_RELEASE_TIMEOUT_SECONDS = 5.0

_OPENWRT_SNAPSHOT_RE = re.compile(r"snapshot", re.IGNORECASE)
_OPENWRT_RC_RE = re.compile(r"(?:^|[\s\-_~.+])rc\d*(?:$|[\s\-_~.+])", re.IGNORECASE)
_OPENWRT_VERSION_RE = re.compile(
    r"(?<![A-Za-z0-9.])(?P<major>\d{2})\.(?P<minor>0[1-9]|1[0-2])(?:\.(?P<patch>\d+))?(?P<suffix>[-_~][A-Za-z0-9._-]+)?(?![0-9.])"
)
_OPENWRT_PRERELEASE_SUFFIX_RE = re.compile(
    r"^[-_~](?:rc\d*|alpha\d*|beta\d*|dev\w*|snapshot\w*)",
    re.IGNORECASE,
)
_OPENWRT_STABLE_SEMVER_RE = re.compile(
    r"^(?P<major>\d{2})\.(?P<minor>0[1-9]|1[0-2])\.(?P<patch>\d+)$"
)
_OPENWRT_RELEASES_HREF_RE = re.compile(
    r"""href=["'](?:[^"']*/)?(?P<ver>\d{2}\.(?:0[1-9]|1[0-2])\.\d+(?:-[^"'/]+)?)/?["']""",
    re.IGNORECASE,
)


@dataclass(frozen=True)
class OpenWrtReleaseCatalog:
    supported_series: tuple[str, ...]
    known_series: tuple[str, ...]
    latest_stable: str | None
    latest_by_series: dict[str, str]


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise urllib.error.HTTPError(
            req.full_url,
            code,
            f"Redirect blocked ({code})",
            headers,
            fp,
        )


_RELEASE_OPENER = urllib.request.build_opener(_NoRedirectHandler())


def _series_sort_key(series: str) -> tuple[int, int]:
    major_s, minor_s = series.split(".", 1)
    return (int(major_s), int(minor_s))


def _parse_stable_semver(version: str | None) -> tuple[int, int, int] | None:
    raw = (version or "").strip()
    m = _OPENWRT_STABLE_SEMVER_RE.fullmatch(raw)
    if not m:
        return None
    major = int(m.group("major"))
    if major < 10:
        return None
    return (major, int(m.group("minor")), int(m.group("patch")))


def _match_openwrt_stable(version: str | None) -> re.Match[str] | None:
    raw = (version or "").strip()
    if not raw:
        return None
    if _OPENWRT_SNAPSHOT_RE.search(raw) or _OPENWRT_RC_RE.search(raw):
        return None
    m = _OPENWRT_VERSION_RE.search(raw)
    if not m:
        return None
    suffix = m.group("suffix") or ""
    if suffix and _OPENWRT_PRERELEASE_SUFFIX_RE.search(suffix):
        return None
    if int(m.group("major")) < 10:
        return None
    return m


def parse_openwrt_series(version: str | None) -> str | None:
    """Extract the OpenWrt ``major.minor`` release series from ``openwrt_version``.

    Returns ``None`` for missing values, ``SNAPSHOT`` builds, release candidates
    (``-rcN``), or unrecognized version strings.
    """
    m = _match_openwrt_stable(version)
    return f"{m.group('major')}.{m.group('minor')}" if m else None


def parse_openwrt_point_release(version: str | None) -> str | None:
    """Like ``parse_openwrt_series``, but the full ``major.minor.patch`` version."""
    m = _match_openwrt_stable(version)
    if not m or m.group("patch") is None:
        return None
    return f"{m.group('major')}.{m.group('minor')}.{int(m.group('patch'))}"


def parse_openwrt_versions_json(raw_text: str) -> OpenWrtReleaseCatalog | None:
    """Parse OpenWrt's official ``.versions.json`` metadata payload."""
    try:
        payload = json.loads(raw_text)
    except (TypeError, ValueError, json.JSONDecodeError):
        return None
    if not isinstance(payload, dict):
        return None

    stable_raw = str(payload.get("stable_version") or "").strip()
    oldstable_raw = str(payload.get("oldstable_version") or "").strip()
    versions_raw = payload.get("versions_list")

    latest_by_series: dict[str, tuple[tuple[int, int, int], str]] = {}

    def _record_version(ver_str: str) -> str | None:
        parsed_semver = _parse_stable_semver(ver_str)
        if parsed_semver is not None:
            series = f"{parsed_semver[0]:02d}.{parsed_semver[1]:02d}"
            prev = latest_by_series.get(series)
            if prev is None or parsed_semver > prev[0]:
                latest_by_series[series] = (parsed_semver, ver_str)
            return series
        return parse_openwrt_series(ver_str)

    supported_set: set[str] = set()
    known_set: set[str] = set()

    stable_series = _record_version(stable_raw) if stable_raw else None
    if stable_series:
        supported_set.add(stable_series)
        known_set.add(stable_series)

    oldstable_series = _record_version(oldstable_raw) if oldstable_raw else None
    if oldstable_series:
        supported_set.add(oldstable_series)
        known_set.add(oldstable_series)

    if isinstance(versions_raw, list):
        for item in versions_raw:
            if not isinstance(item, str):
                continue
            s = _record_version(item.strip())
            if s:
                known_set.add(s)

    if not supported_set:
        return None

    supported_sorted = tuple(
        sorted(supported_set, key=_series_sort_key, reverse=True)
    )
    known_sorted = tuple(sorted(known_set, key=_series_sort_key, reverse=True))
    latest_map = {series: ver for series, (_, ver) in latest_by_series.items()}

    latest_stable: str | None = None
    if stable_raw and _parse_stable_semver(stable_raw) is not None:
        latest_stable = stable_raw
    elif supported_sorted[0] in latest_map:
        latest_stable = latest_map[supported_sorted[0]]

    return OpenWrtReleaseCatalog(
        supported_series=supported_sorted,
        known_series=known_sorted,
        latest_stable=latest_stable,
        latest_by_series=latest_map,
    )


def parse_openwrt_releases_html(
    html: str, *, supported_series_count: int = 2
) -> OpenWrtReleaseCatalog | None:
    """Parse ``https://downloads.openwrt.org/releases/`` HTML directory index."""
    if not html:
        return None

    latest_by_series: dict[str, tuple[tuple[int, int, int], str]] = {}
    for match in _OPENWRT_RELEASES_HREF_RE.finditer(html):
        ver = match.group("ver").strip()
        semver = _parse_stable_semver(ver)
        if semver is None:
            continue
        series = f"{semver[0]:02d}.{semver[1]:02d}"
        prev = latest_by_series.get(series)
        if prev is None or semver > prev[0]:
            latest_by_series[series] = (semver, ver)

    if not latest_by_series:
        return None

    known_sorted = tuple(
        sorted(latest_by_series.keys(), key=_series_sort_key, reverse=True)
    )
    keep_n = max(1, int(supported_series_count))
    supported_sorted = known_sorted[:keep_n]
    latest_map = {series: ver for series, (_, ver) in latest_by_series.items()}

    return OpenWrtReleaseCatalog(
        supported_series=supported_sorted,
        known_series=known_sorted,
        latest_stable=latest_map.get(supported_sorted[0]),
        latest_by_series=latest_map,
    )


def classify_openwrt_release(
    openwrt_version: str | None,
    catalog: OpenWrtReleaseCatalog | None,
    *,
    enabled: bool = True,
    checked_at: str | None = None,
    fetch_error: str | None = None,
) -> dict[str, Any]:
    """Classify a router's OpenWrt release series as ``supported``, ``eol``, or ``unknown``.

    Never reports ``unknown``, disabled, or offline states as ``supported``.
    ``update_version`` is the newest release of the router's own series, if that is
    supported and newer than the installed one.
    """
    series = parse_openwrt_series(openwrt_version)
    installed = parse_openwrt_point_release(openwrt_version)

    if not enabled:
        return {
            "status": "unknown",
            "label": "Check off",
            "hint": (
                "Host-side OpenWrt release support check is disabled "
                "(set WATCHDOG_ENABLE_RELEASE_CHECK=1 to enable)."
            ),
            "series": series,
            "latest_stable": None,
            "supported_series": [],
            "installed_version": installed,
            "update_version": None,
            "enabled": False,
            "checked_at": None,
            "source": "disabled",
        }

    if series is None:
        return {
            "status": "unknown",
            "label": "Unknown",
            "hint": (
                "OpenWrt release series could not be determined from this version "
                "(snapshot, release candidate, or unrecognized format)."
            ),
            "series": None,
            "latest_stable": catalog.latest_stable if catalog else None,
            "supported_series": list(catalog.supported_series) if catalog else [],
            "installed_version": installed,
            "update_version": None,
            "enabled": True,
            "checked_at": checked_at,
            "source": "unparsed",
        }

    if catalog is None or not catalog.supported_series:
        reason = f" ({fetch_error})" if fetch_error else ""
        return {
            "status": "unknown",
            "label": "Unknown",
            "hint": (
                "Could not verify OpenWrt release support status from "
                f"downloads.openwrt.org{reason}."
            ),
            "series": series,
            "latest_stable": None,
            "supported_series": [],
            "installed_version": installed,
            "update_version": None,
            "enabled": True,
            "checked_at": checked_at,
            "source": "error",
        }

    supported_list = list(catalog.supported_series)
    latest_stable = catalog.latest_stable
    latest_in_series = catalog.latest_by_series.get(series)

    if series in catalog.supported_series:
        if series == catalog.supported_series[0]:
            detail = f" (latest: {latest_stable})" if latest_stable else ""
            hint = f"OpenWrt {series} is the current supported stable series{detail}."
        else:
            parts: list[str] = []
            if latest_in_series:
                parts.append(f"latest in series: {latest_in_series}")
            if latest_stable:
                parts.append(f"current stable: {latest_stable}")
            detail = f" ({'; '.join(parts)})" if parts else ""
            hint = f"OpenWrt {series} is a supported release series{detail}."
        # The version list can name a release before OpenWrt makes it the stable one.
        newest = (
            latest_stable
            if parse_openwrt_series(latest_stable) == series
            else latest_in_series
        )
        newest_key = _parse_stable_semver(newest)
        installed_key = _parse_stable_semver(installed)
        update = (
            newest if newest_key and installed_key and newest_key > installed_key else None
        )
        if update:
            hint = f"OpenWrt {update} is available. This router runs {installed}."
        return {
            "status": "supported",
            "label": "Update available" if update else "Supported",
            "hint": hint,
            "series": series,
            "latest_stable": latest_stable,
            "supported_series": supported_list,
            "installed_version": installed,
            "update_version": update,
            "enabled": True,
            "checked_at": checked_at,
            "source": "upstream",
        }

    min_supported_key = min(_series_sort_key(s) for s in catalog.supported_series)
    if _series_sort_key(series) < min_supported_key or series in catalog.known_series:
        supported_str = ", ".join(supported_list)
        latest_note = f"; latest stable: {latest_stable}" if latest_stable else ""
        return {
            "status": "eol",
            "label": "EOL",
            "hint": (
                f"OpenWrt {series} is end-of-life and no longer receives security "
                f"updates (supported: {supported_str}{latest_note})."
            ),
            "series": series,
            "latest_stable": latest_stable,
            "supported_series": supported_list,
            "installed_version": installed,
            "update_version": None,
            "enabled": True,
            "checked_at": checked_at,
            "source": "upstream",
        }

    latest_note = f" (latest stable: {latest_stable})" if latest_stable else ""
    return {
        "status": "unknown",
        "label": "Unknown",
        "hint": (
            f"OpenWrt {series} is not listed among published stable release "
            f"series{latest_note}."
        ),
        "series": series,
        "latest_stable": latest_stable,
        "supported_series": supported_list,
        "installed_version": installed,
        "update_version": None,
        "enabled": True,
        "checked_at": checked_at,
        "source": "upstream",
    }


def _default_fetch_release_url(url: str, timeout: float) -> str:
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme not in ("https", "http") or not parsed.netloc:
        raise ValueError(f"Disallowed release check URL: {url}")
    req = urllib.request.Request(
        url,
        headers={
            "User-Agent": "openwrt-watchdog/0.3",
            "Accept": "application/json, text/html",
        },
        method="GET",
    )
    with _RELEASE_OPENER.open(req, timeout=timeout) as resp:
        data = resp.read(_OPENWRT_RELEASE_MAX_BYTES + 1)
    if len(data) > _OPENWRT_RELEASE_MAX_BYTES:
        raise ValueError("Upstream release metadata exceeded size limit")
    return data.decode("utf-8", errors="replace")


class OpenWrtReleaseChecker:
    """Opt-in host-side OpenWrt release / EOL checker with 24h in-memory caching.

    Makes zero outbound network requests when ``enabled`` is ``False`` (default)
    or when the router version cannot be parsed into a stable ``major.minor`` series.
    """

    def __init__(
        self,
        *,
        enabled: bool = False,
        cache_ttl_seconds: int = OPENWRT_RELEASE_CACHE_TTL_SECONDS,
        error_retry_seconds: int = OPENWRT_RELEASE_ERROR_RETRY_SECONDS,
        versions_url: str = OPENWRT_VERSIONS_JSON_URL,
        releases_url: str = OPENWRT_RELEASES_INDEX_URL,
        timeout_seconds: float = _OPENWRT_RELEASE_TIMEOUT_SECONDS,
        fetcher: Callable[[str, float], str] | None = None,
        clock: Callable[[], float] | None = None,
    ) -> None:
        self.enabled = bool(enabled)
        self.cache_ttl_seconds = max(1, int(cache_ttl_seconds))
        self.error_retry_seconds = max(1, int(error_retry_seconds))
        self._versions_url = versions_url
        self._releases_url = releases_url
        self._timeout_seconds = max(0.5, float(timeout_seconds))
        self._fetcher = fetcher or _default_fetch_release_url
        self._clock = clock or time.monotonic
        self._lock = threading.Lock()
        self._cached_catalog: OpenWrtReleaseCatalog | None = None
        self._cached_at_mono: float | None = None
        self._cached_checked_at: str | None = None
        self._last_error: str | None = None
        self._last_error_mono: float | None = None

    def _fetch_catalog(self) -> tuple[OpenWrtReleaseCatalog | None, str | None]:
        errors: list[str] = []
        candidates: list[tuple[str, str]] = []
        if self._versions_url:
            candidates.append((self._versions_url, "auto"))
        if self._releases_url and self._releases_url != self._versions_url:
            candidates.append((self._releases_url, "html"))

        for url, mode in candidates:
            try:
                body = self._fetcher(url, self._timeout_seconds)
            except Exception as exc:
                errors.append(str(exc) or exc.__class__.__name__)
                continue

            catalog: OpenWrtReleaseCatalog | None = None
            if mode == "auto":
                catalog = parse_openwrt_versions_json(body)
                if catalog is None:
                    catalog = parse_openwrt_releases_html(body)
            else:
                catalog = parse_openwrt_releases_html(body)

            if catalog is not None:
                return catalog, None
            errors.append("unrecognized release metadata format")

        return None, (errors[-1] if errors else "upstream lookup failed")

    def _get_catalog(
        self,
    ) -> tuple[OpenWrtReleaseCatalog | None, str | None, str | None]:
        with self._lock:
            now = self._clock()
            if (
                self._cached_catalog is not None
                and self._cached_at_mono is not None
                and (now - self._cached_at_mono) < self.cache_ttl_seconds
            ):
                return self._cached_catalog, self._cached_checked_at, None

            if (
                self._cached_catalog is None
                and self._last_error_mono is not None
                and (now - self._last_error_mono) < self.error_retry_seconds
            ):
                return None, self._cached_checked_at, self._last_error

            catalog, err = self._fetch_catalog()
            checked_at = (
                datetime.now(timezone.utc).replace(microsecond=0).isoformat()
            )
            if catalog is not None:
                self._cached_catalog = catalog
                self._cached_at_mono = now
                self._cached_checked_at = checked_at
                self._last_error = None
                self._last_error_mono = None
                return catalog, checked_at, None

            # Never retain an expired catalog across an offline refresh failure.
            self._cached_catalog = None
            self._cached_at_mono = None
            self._cached_checked_at = checked_at
            self._last_error = err or "upstream unavailable"
            self._last_error_mono = now
            logger.debug("OpenWrt release status lookup failed: %s", self._last_error)
            return None, checked_at, self._last_error

    def check(self, openwrt_version: str | None) -> dict[str, Any]:
        if not self.enabled:
            return classify_openwrt_release(openwrt_version, None, enabled=False)

        series = parse_openwrt_series(openwrt_version)
        if series is None:
            return classify_openwrt_release(
                openwrt_version,
                self._cached_catalog,
                enabled=True,
                checked_at=self._cached_checked_at,
            )

        catalog, checked_at, fetch_error = self._get_catalog()
        return classify_openwrt_release(
            openwrt_version,
            catalog,
            enabled=True,
            checked_at=checked_at,
            fetch_error=fetch_error,
        )
