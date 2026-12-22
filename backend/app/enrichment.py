from __future__ import annotations

import ipaddress
import math
from collections import Counter
from collections.abc import Iterable

from app.oui_data import OUI_VENDORS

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
