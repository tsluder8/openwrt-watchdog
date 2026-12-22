from __future__ import annotations

import math
from collections import Counter

# Compact offline OUI vendor prefix table for common home/homelab devices.
OUI_VENDORS: dict[str, str] = {
    "00:1a:11": "Google",
    "3c:5a:b4": "Google",
    "f4:f5:d8": "Google",
    "a4:83:e7": "Apple",
    "ac:de:48": "Apple",
    "ac:bc:32": "Apple",
    "f0:18:98": "Apple",
    "dc:a6:32": "Raspberry Pi",
    "b8:27:eb": "Raspberry Pi",
    "e4:5f:01": "Raspberry Pi",
    "28:cd:c1": "Raspberry Pi",
    "54:e1:ad": "Lenovo",
    "00:21:cc": "Lenovo",
    "98:fa:9b": "Lenovo",
    "3c:f0:11": "Intel",
    "a0:36:9f": "Intel",
    "70:85:c2": "ASRock",
    "24:5e:be": "QNAP",
    "00:11:32": "Synology",
    "74:ac:b9": "Ubiquiti",
    "fc:ec:da": "Ubiquiti",
    "b0:be:76": "TP-Link",
    "50:c7:bf": "TP-Link",
    "68:ff:7b": "TP-Link",
    "30:ae:a4": "Espressif",
    "24:0a:c4": "Espressif",
    "7c:df:a1": "Espressif",
    "cc:50:e3": "Espressif",
    "b8:e9:37": "Sonos",
    "00:0e:58": "Sonos",
    "d8:31:34": "Roku",
    "b0:a7:37": "Roku",
    "78:bd:bc": "Samsung",
    "00:16:32": "Samsung",
    "c4:73:1e": "LG Electronics",
    "a8:23:fe": "LG Electronics",
    "44:65:0d": "Amazon",
    "fc:65:de": "Amazon",
    "94:83:c4": "GL.iNet",
    "52:54:00": "QEMU / KVM",
    "bc:24:11": "Proxmox",
    "00:50:56": "VMware",
    "00:1b:21": "Intel",
    "c8:63:f1": "Sony",
    "7c:bb:8a": "Nintendo",
    "00:15:5d": "Microsoft Hyper-V",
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
    if any(k in v for k in ("espressif", "lg electronics", "roku", "sonos", "samsung")) or any(
        k in h for k in ("tv", "plug", "cam", "thermostat", "bulb", "sensor")
    ):
        return "iot"
    if any(k in v for k in ("raspberry pi", "ubiquiti", "synology", "qnap", "proxmox", "gl.inet")) or any(
        k in h for k in ("pihole", "server", "nas", "lab", "router", "openwrt")
    ):
        return "infra"
    if any(k in v for k in ("apple", "lenovo", "dell", "intel", "google")) or any(
        k in h for k in ("thinkpad", "iphone", "macbook", "ipad", "pixel", "laptop")
    ):
        return "personal"
    return "guest"


def extract_tld(domain: str) -> str:
    clean = domain.strip().lower().rstrip(".")
    if "." not in clean:
        return ""
    return clean.rsplit(".", 1)[-1]


def shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    counts = Counter(text)
    length = len(text)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def classify_domain_tag(domain: str, analysis: dict[str, object] | None = None) -> str:
    clean = domain.strip().lower().rstrip(".")
    if not clean:
        return ""
    if clean in DOH_CANARY_DOMAINS or any(
        clean.endswith("." + d) for d in DOH_CANARY_DOMAINS
    ):
        return "DoH Canary"
    if any(clean == s or clean.endswith("." + s) for s in INFRA_SUFFIXES):
        return "Infra/NTP"
    if any(clean == s or clean.endswith("." + s) for s in DDNS_SUFFIXES):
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
    return ""


def analyze_domain(domain: str) -> dict[str, object]:
    clean = domain.strip().lower().rstrip(".")
    tld = extract_tld(clean)
    labels = [lbl for lbl in clean.split(".") if lbl]
    longest_label = max(labels[:-1], key=len, default="") if len(labels) > 1 else ""
    entropy = round(shannon_entropy(longest_label), 3) if longest_label else 0.0
    is_high_risk_tld = tld in SUSPICIOUS_TLDS
    is_high_entropy = (len(longest_label) >= 18 and entropy >= 3.8) or len(clean) >= 65
    is_doh_canary = clean in DOH_CANARY_DOMAINS or any(
        clean.endswith("." + d) for d in DOH_CANARY_DOMAINS
    )
    info: dict[str, object] = {
        "domain": clean,
        "tld": tld,
        "longest_label": longest_label,
        "entropy": entropy,
        "is_high_risk_tld": is_high_risk_tld,
        "is_high_entropy": is_high_entropy,
        "is_doh_canary": is_doh_canary,
    }
    info["tag"] = classify_domain_tag(clean, info)
    return info
