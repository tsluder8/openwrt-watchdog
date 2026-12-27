from __future__ import annotations

import re
from collections.abc import Sequence
from typing import Any

from app.enrichment import (
    ENTROPY_EXEMPT_SUFFIXES,
    SUSPICIOUS_TLDS,
    analyze_domain,
    classify_local_threat,
    extract_apex_domain,
    shannon_entropy,
)

# Local, reverse-DNS, DHCP/mDNS search-domain, and RFC 2606 non-public
# suffixes that should never trigger public-domain entropy, DNS tunneling,
# or new-domain-burst alerts.
LOCAL_DOMAIN_SUFFIXES: frozenset[str] = frozenset(
    {
        "in-addr.arpa",
        "ip6.arpa",
        "home.arpa",
        "resolver.arpa",
        "arpa",
        "local",
        "lan",
        "localdomain",
        "home",
        "internal",
        "intranet",
        "corp",
        "invalid",
    }
)

# Major public cloud, PaaS, and OS infrastructure parent domains known to use
# auto-generated, hashed, UUID-prefixed, or high-cardinality subdomains.
CLOUD_INFRA_SUFFIXES: frozenset[str] = frozenset(
    {
        # AWS & Amazon infrastructure
        "amazonaws.com",
        "on.aws",
        "aws.dev",
        "cloudfront.net",
        "ota-cloudfront.net",
        "awsstatic.com",
        "a2z.com",
        "amazon.com",
        "amazon.dev",
        "amazonvideo.com",
        "media-amazon.com",
        "ssl-images-amazon.com",
        "amazon-adsystem.com",
        "aiv-cdn.net",
        "aiv-delivery.net",
        "pv-cdn.net",
        "elasticbeanstalk.com",
        "awsglobalaccelerator.com",
        # Google & Google Cloud infrastructure
        "googleapis.com",
        "googleusercontent.com",
        "gstatic.com",
        "googlevideo.com",
        "google.com",
        "gvt1.com",
        "gvt2.com",
        "gvt3.com",
        "ggpht.com",
        "ytimg.com",
        "youtube.com",
        "googlesyndication.com",
        "googleadservices.com",
        "doubleclick.net",
        "2mdn.net",
        "run.app",
        "appspot.com",
        "cloudfunctions.net",
        "firebaseapp.com",
        "web.app",
        "pkg.dev",
        "gcr.io",
        "withgoogle.com",
        "android.com",
        "chromium.org",
        "adtrafficquality.google",
        "app-measurement.com",
        # Microsoft & Azure infrastructure
        "azureedge.net",
        "azure.com",
        "azurewebsites.net",
        "azurefd.net",
        "azure-dns.com",
        "trafficmanager.net",
        "cloudapp.net",
        "windows.net",
        "windows.com",
        "microsoft.com",
        "msedge.net",
        "msecnd.net",
        "office.com",
        "office365.com",
        "microsoftonline.com",
        "live.com",
        "skype.com",
        "xboxlive.com",
        "bing.com",
        "sharepoint.com",
        "onedrive.com",
        # Apple infrastructure
        "apple.com",
        "apple-dns.net",
        "aaplimg.com",
        "cdn-apple.com",
        "icloud.com",
        "icloud-content.com",
        "mzstatic.com",
        "apple-cloudkit.com",
        "apple.news",
        # Cloudflare infrastructure
        "cloudflare.net",
        "cloudflare.com",
        "cloudflareinsights.com",
        "cloudflareclient.com",
        "cloudflare-dns.com",
        "cloudflarestream.com",
        "cloudflarestorage.com",
        "imagedelivery.net",
        "workers.dev",
        "pages.dev",
        "r2.dev",
        "argotunnel.com",
        # Major PaaS, developer & AI cloud platforms
        "vercel.app",
        "vercel-dns.com",
        "netlify.app",
        "herokuapp.com",
        "fly.dev",
        "render.com",
        "railway.app",
        "digitaloceanspaces.com",
        "oraclecloud.com",
        "github.com",
        "githubusercontent.com",
        "githubassets.com",
        "gitlab.com",
        "docker.io",
        "docker.com",
        "cursorvm.com",
        "cursor.sh",
        "openai.com",
        "oaiusercontent.com",
        "anthropic.com",
        "expo.dev",
        "eascdn.net",
        "wix-host.com",
    }
)

# Public content delivery networks and edge providers.
CDN_INFRA_SUFFIXES: frozenset[str] = frozenset(
    {
        "fastly.net",
        "fastly-edge.com",
        "fastlylb.net",
        "akamai.net",
        "akamaiedge.net",
        "akamaihd.net",
        "akamaized.net",
        "akadns.net",
        "edgekey.net",
        "edgesuite.net",
        "srip.net",
        "llnwd.net",
        "llnwi.net",
        "footprint.net",
        "stackpathdns.com",
        "b-cdn.net",
        "bunnycdn.com",
        "cdn77.org",
        "jsdelivr.net",
        "unpkg.com",
        "cdnjs.com",
        "kxcdn.com",
        "hwcdn.net",
        "incapdns.net",
        "impervadns.net",
        "edgecastcdn.net",
        "lencr.org",
    }
)

# Streaming video, audio, and media delivery parents.
STREAMING_MEDIA_SUFFIXES: frozenset[str] = frozenset(
    {
        "netflix.com",
        "netflix.net",
        "nflxvideo.net",
        "nflxso.net",
        "nflxext.com",
        "nflximg.net",
        "hulu.com",
        "huluim.com",
        "bamgrid.com",
        "disneyplus.com",
        "espn.com",
        "tubi.io",
        "plex.tv",
        "plex.direct",
        "roku.com",
        "twitch.tv",
        "ttvnw.net",
        "jtvnw.net",
        "spotify.com",
        "scdn.co",
        "mux.com",
        "litix.io",
        "vimeocdn.com",
        "vimeo.com",
        "peacocktv.com",
        "paramountplus.com",
        "max.com",
        "hbomax.com",
        "pbs.org",
        "pbskids.org",
    }
)

# Major social and messaging platforms with high-cardinality edge/shard names.
SOCIAL_MESSAGING_SUFFIXES: frozenset[str] = frozenset(
    {
        "fbcdn.net",
        "facebook.com",
        "cdninstagram.com",
        "instagram.com",
        "whatsapp.net",
        "whatsapp.com",
        "messenger.com",
        "meta.com",
        "tiktokv.com",
        "tiktokv.us",
        "tiktokcdn.com",
        "tiktokcdn-us.com",
        "byteoversea.com",
        "ibytedtos.com",
        "muscdn.com",
        "twimg.com",
        "twitter.com",
        "x.com",
        "reddit.com",
        "redd.it",
        "redditmedia.com",
        "discord.com",
        "discordapp.com",
        "discord.gg",
        "snapchat.com",
        "sc-cdn.net",
        "linkedin.com",
        "licdn.com",
        "pinterest.com",
        "pinimg.com",
        "tenor.com",
    }
)

# Major observability, SaaS SDK, and ad-tech parents that routinely generate
# hashed/per-session subdomains or high-cardinality fanout during normal browsing.
TELEMETRY_ADTECH_INFRA_SUFFIXES: frozenset[str] = frozenset(
    {
        "datadoghq.com",
        "sentry.io",
        "newrelic.com",
        "nr-data.net",
        "segment.io",
        "segment.com",
        "amplitude.com",
        "mixpanel.com",
        "braze.com",
        "qualtrics.com",
        "imrworldwide.com",
        "nielsen.com",
        "forter.com",
        "perimeterx.net",
        "crashlytics.com",
        "bugfender.com",
        "pendo.io",
        "split.io",
        "statsigapi.net",
        "launchdarkly.com",
        "stripe.com",
        "branch.io",
        "urbanairship.com",
        "onesignal.com",
        "adobedtm.com",
        "adobedc.net",
        "casalemedia.com",
        "adsrvr.org",
        "criteo.com",
        "flashtalking.com",
        "openx.net",
        "rubiconproject.com",
        "pubmatic.com",
        "bidr.io",
        "doubleverify.com",
        "adsafeprotected.com",
        "scorecardresearch.com",
        "demdex.net",
        "everesttech.net",
        "taboola.com",
        "outbrain.com",
        "indexww.com",
        "rlcdn.com",
        "trustarc.com",
        "deepintent.com",
        "stackadapt.com",
        "yieldmo.com",
        "3lift.com",
        "sharethis.com",
        "yellowblue.io",
        "adnxs.com",
    }
)

# Combined set of well-known public cloud, CDN, streaming, OS, and app
# infrastructure parent domains (also preserving all legacy enrichment suffixes).
BENIGN_INFRA_SUFFIXES: frozenset[str] = (
    frozenset(ENTROPY_EXEMPT_SUFFIXES)
    | CLOUD_INFRA_SUFFIXES
    | CDN_INFRA_SUFFIXES
    | STREAMING_MEDIA_SUFFIXES
    | SOCIAL_MESSAGING_SUFFIXES
    | TELEMETRY_ADTECH_INFRA_SUFFIXES
)

_UUID_RE = re.compile(
    r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"
)
_HEX_RE = re.compile(r"^[0-9a-f]+$")
_CONSONANT_RUN_RE = re.compile(r"[bcdfghjklmnpqrstvwxz]+")
_VOWELS = frozenset("aeiouy")


def normalize_domain(domain: str) -> str:
    return domain.strip().lower().rstrip(".")


def matches_any_suffix(domain: str, suffixes: frozenset[str]) -> bool:
    """Return True if ``domain`` equals or is a subdomain of any entry in ``suffixes``.

    Runs in O(number of labels) using dot-walk lookups into ``suffixes``.
    """
    clean = normalize_domain(domain)
    if not clean:
        return False
    if clean in suffixes:
        return True
    idx = clean.find(".")
    while idx != -1:
        candidate = clean[idx + 1 :]
        if candidate in suffixes:
            return True
        idx = clean.find(".", idx + 1)
    return False


def is_local_or_reverse_domain(domain: str) -> bool:
    """Return True for reverse-DNS, mDNS/DNS-SD, single-label, or local LAN suffixes."""
    clean = normalize_domain(domain)
    if not clean or "." not in clean:
        return True
    if (
        "_dns-sd" in clean
        or "._tcp." in clean
        or "._udp." in clean
        or clean.endswith("._tcp")
        or clean.endswith("._udp")
    ):
        return True
    return matches_any_suffix(clean, LOCAL_DOMAIN_SUFFIXES)


def is_benign_infra_domain(domain: str) -> bool:
    """Return True if ``domain`` belongs to a well-known public cloud/CDN/streaming parent."""
    clean = normalize_domain(domain)
    if not clean:
        return False
    return matches_any_suffix(clean, BENIGN_INFRA_SUFFIXES)


def is_uuid_label(label: str) -> bool:
    return bool(_UUID_RE.fullmatch(label.strip().lower()))


def _digit_letter_transitions(text: str) -> int:
    return sum(1 for a, b in zip(text, text[1:]) if a.isdigit() != b.isdigit())


def _max_consonant_run(text: str) -> int:
    return max((len(m.group(0)) for m in _CONSONANT_RUN_RE.finditer(text)), default=0)


def is_random_looking_token(token: str) -> bool:
    """Return True when a single contiguous non-hyphenated DNS token looks DGA/random.

    Distinguishes genuinely random alphanumeric/hex/consonant-heavy labels from
    long English compound service names (e.g., ``cloudflareinsights`` or
    ``calendarpushsubscription``).
    """
    clean = token.strip().lower()
    length = len(clean)
    if length < 16:
        return False

    digits = sum(1 for ch in clean if ch.isdigit())
    letters = sum(1 for ch in clean if ch.isalpha())
    if letters == 0:
        # Purely numeric labels (project IDs, timestamps, shard IDs) are not DGA.
        return False

    entropy = shannon_entropy(clean)
    transitions = _digit_letter_transitions(clean)
    vowels = sum(1 for ch in clean if ch in _VOWELS)
    vowel_ratio = vowels / length
    max_cons = _max_consonant_run(clean)

    # 1. Mixed alphanumeric random/DGA token (e.g., base36/alnum C2 or DGA labels)
    if digits >= 2 and letters >= 4 and transitions >= 3 and entropy >= 3.55:
        return True

    # 2. Long hex-encoded token on an untrusted parent (e.g., MD5/SHA/exfil chunk)
    if (
        length >= 24
        and _HEX_RE.fullmatch(clean)
        and digits >= 2
        and letters >= 2
        and entropy >= 3.2
    ):
        return True

    # 3. Pure-alpha or near-alpha DGA with abnormal phonetics or extreme entropy
    if entropy >= 3.75 and (vowel_ratio < 0.18 or max_cons >= 6):
        return True
    if length >= 20 and entropy >= 4.15:
        return True

    return False


def find_suspicious_entropy_label(domain: str) -> tuple[str, float, str] | None:
    """Inspect a non-local, non-benign domain for DGA/random/encoded entropy.

    Returns ``(offending_label, entropy, reason_code)`` when suspicious, else ``None``.
    Structured hyphenated English hostnames (e.g. ``product-images-cdn`` or
    ``us-east4-production-rtb-wins``) are evaluated token-by-token so normal
    multi-word service names do not trigger false positives.
    """
    clean = normalize_domain(domain)
    if not clean or is_local_or_reverse_domain(clean) or is_benign_infra_domain(clean):
        return None

    labels = [lbl for lbl in clean.split(".") if lbl]
    if len(labels) < 2:
        return None
    non_tld = labels[:-1]

    for lbl in non_tld:
        if is_uuid_label(lbl):
            continue
        tokens = [t for t in lbl.split("-") if t]
        for tok in tokens:
            if is_random_looking_token(tok):
                return (tok, round(shannon_entropy(tok), 3), "random_token")

        # Catch hyphen-chunked random DGA strings (e.g. xk9p-2m7q-4w8z-3v6b-1n5c)
        if len(tokens) >= 3:
            joined = "".join(tokens)
            if len(joined) >= 18:
                digits = sum(1 for ch in joined if ch.isdigit())
                letters = sum(1 for ch in joined if ch.isalpha())
                transitions = _digit_letter_transitions(joined)
                vowels = sum(1 for ch in joined if ch in _VOWELS)
                joined_entropy = shannon_entropy(joined)
                if letters >= 6 and joined_entropy >= 3.85 and (
                    (digits >= 4 and transitions >= 6)
                    or (vowels / len(joined) < 0.14)
                ):
                    return (lbl, round(joined_entropy, 3), "chunked_random_label")

    # Extremely long unstructured FQDN on an unknown/untrusted parent
    if len(clean) >= 95:
        longest_tok = max(
            (tok for lbl in non_tld for tok in lbl.split("-") if tok),
            key=len,
            default="",
        )
        if len(longest_tok) >= 20:
            return (
                longest_tok,
                round(shannon_entropy(longest_tok), 3),
                "excessive_unstructured_fqdn",
            )

    return None


def assess_suspicious_domain(
    domain: str,
    base_analysis: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Evaluate whether ``domain`` should trigger ``suspicious_domain``.

    Preserves full detection for high-risk TLDs and genuine DGA / long-random
    labels on unknown parents, while exempting local/reverse-DNS queries and
    auto-generated/UUID/high-entropy hostnames under well-known cloud, CDN,
    streaming, and OS/app infrastructure parents.
    """
    clean = normalize_domain(domain)
    base = dict(base_analysis) if base_analysis is not None else analyze_domain(clean)
    local = is_local_or_reverse_domain(clean)
    benign = is_benign_infra_domain(clean)

    tld = str(base.get("tld") or "")
    is_high_risk_tld = (not local) and (
        bool(base.get("is_high_risk_tld", False)) or tld in SUSPICIOUS_TLDS
    )

    entropy_hit = None if (local or benign) else find_suspicious_entropy_label(clean)
    is_high_entropy = entropy_hit is not None

    reasons: list[str] = []
    if is_high_risk_tld:
        reasons.append(f"uncommon/high-risk TLD (.{tld})")
    if entropy_hit is not None:
        hit_label, hit_entropy, _ = entropy_hit
        reasons.append(
            f"high-entropy label ({hit_entropy} bits, len {len(hit_label)})"
        )

    refined_analysis = dict(base)
    refined_analysis["is_local_domain"] = local
    refined_analysis["is_benign_infra"] = benign
    refined_analysis["is_entropy_exempt"] = bool(
        base.get("is_entropy_exempt", False) or local or benign
    )
    refined_analysis["is_high_risk_tld"] = is_high_risk_tld
    refined_analysis["is_high_entropy"] = is_high_entropy
    if entropy_hit is not None:
        refined_analysis["suspicious_label"] = entropy_hit[0]
        refined_analysis["suspicious_entropy"] = entropy_hit[1]
        refined_analysis["entropy_reason"] = entropy_hit[2]

    return {
        "should_alert": is_high_risk_tld or is_high_entropy,
        "is_local": local,
        "is_benign_infra": benign,
        "is_high_risk_tld": is_high_risk_tld,
        "is_high_entropy": is_high_entropy,
        "reasons": reasons,
        "analysis": refined_analysis,
    }


def is_tunneling_parent_exempt(domain: str, apex: str = "") -> bool:
    """Return True if ``domain`` or its ``apex`` is exempt from DNS tunneling checks."""
    clean = normalize_domain(domain)
    clean_apex = normalize_domain(apex) if apex else extract_apex_domain(clean)
    if is_local_or_reverse_domain(clean):
        return True
    if is_benign_infra_domain(clean):
        return True
    if clean_apex and (
        is_local_or_reverse_domain(clean_apex) or is_benign_infra_domain(clean_apex)
    ):
        return True
    return False


def _label_looks_encoded_or_dynamic(label: str) -> bool:
    """Return True if a subdomain label resembles an encoded tunneling chunk."""
    clean = label.strip().lower()
    if not clean:
        return False
    tokens = [t for t in clean.split("-") if t]
    for tok in tokens:
        if is_random_looking_token(tok):
            return True
    length = len(clean)
    digits = sum(1 for ch in clean if ch.isdigit())
    letters = sum(1 for ch in clean if ch.isalpha())
    vowels = sum(1 for ch in clean if ch in _VOWELS)
    if length >= 22:
        # Reject clean multi-word hyphenated service names (short alpha tokens)
        max_tok_len = max((len(t) for t in tokens), default=0)
        if max_tok_len >= 16 and (
            digits >= 2
            or shannon_entropy(clean) >= 3.5
            or (letters > 0 and vowels / length < 0.22)
        ):
            return True
        if len(tokens) == 1 and shannon_entropy(clean) >= 3.3:
            return True
    if length >= 10 and letters >= 4:
        if digits >= 2 and _digit_letter_transitions(clean) >= 2:
            return True
        if (vowels / length) < 0.18 or _max_consonant_run(clean) >= 5:
            return True
    return False


def is_tunneling_subdomain(domain: str, apex: str) -> bool:
    """Return True when ``domain`` under ``apex`` exhibits DNS tunneling label structure.

    Detects encoded/long/high-entropy/digit-bearing single-label or multi-label
    exfiltration prefixes under untrusted parents while ignoring normal
    human-readable service subdomains (e.g. ``downloaddispatch.itunes``).
    """
    clean = normalize_domain(domain)
    clean_apex = normalize_domain(apex)
    if not clean_apex or clean == clean_apex or not clean.endswith("." + clean_apex):
        return False
    prefix = clean[: -(len(clean_apex) + 1)]
    if not prefix:
        return False

    prefix_labels = [lbl for lbl in prefix.split(".") if lbl]
    if not prefix_labels:
        return False

    # 1. Any individual label looks like an encoded/random/long tunneling chunk
    if any(_label_looks_encoded_or_dynamic(lbl) for lbl in prefix_labels):
        if len(prefix) >= 12:
            return True

    # 2. Multi-label prefix with encoded/dynamic indicators across labels
    if len(prefix_labels) >= 2 and len(prefix) >= 12:
        alnum = "".join(ch for ch in prefix if ch.isalnum())
        digits = sum(1 for ch in alnum if ch.isdigit())
        letters = sum(1 for ch in alnum if ch.isalpha())
        # E.g. data01aabbccdd.seg01 or hex/numbered chunks across labels
        if digits >= 2 and letters >= 4:
            return True
        # Deep 3+ level prefix (>= 20 chars) with at least some encoding/entropy
        if len(prefix_labels) >= 3 and len(prefix) >= 20:
            if shannon_entropy(alnum) >= 3.5:
                return True

    # 3. Very long single-label payload (>= 28 chars) that is not plain hyphenated words
    if len(prefix_labels) == 1 and len(prefix) >= 28:
        tokens = [t for t in prefix.split("-") if t]
        max_tok = max((len(t) for t in tokens), default=0)
        if max_tok >= 20:
            return True

    return False


def summarize_new_domain_burst(domains: Sequence[str]) -> dict[str, Any]:
    """Deduplicate newly seen domains by registrable parent and classify risk.

    - Excludes local / reverse-DNS / search-domain entries.
    - Deduplicates subdomains under the same registrable parent domain.
    - Separates known benign cloud/CDN/streaming/OS/ad-tech parents from
      unclassified (non-benign) parents so normal CDN fanout does not inflate
      burst counts.
    - Identifies risky parents (high-risk TLD, DGA/high-entropy, or local threat)
      to inform ``worth_a_look`` -> ``suspicious`` escalation.
    """
    unique_parents: list[str] = []
    seen_parents: set[str] = set()
    benign_parents: list[str] = []
    non_benign_parents: list[str] = []
    risky_parents: list[str] = []
    seen_risky_parents: set[str] = set()
    sample_non_benign_domains: list[str] = []
    public_domain_count = 0

    for raw in domains:
        clean = normalize_domain(raw)
        if not clean or is_local_or_reverse_domain(clean):
            continue
        public_domain_count += 1
        parent = extract_apex_domain(clean) or clean
        is_benign = is_benign_infra_domain(clean) or is_benign_infra_domain(parent)

        if parent not in seen_parents:
            seen_parents.add(parent)
            unique_parents.append(parent)
            if is_benign:
                benign_parents.append(parent)
            else:
                non_benign_parents.append(parent)

        if not is_benign:
            if len(sample_non_benign_domains) < 20:
                sample_non_benign_domains.append(clean)
            if parent not in seen_risky_parents:
                assessment = assess_suspicious_domain(clean)
                if assessment["should_alert"] or bool(classify_local_threat(clean)):
                    seen_risky_parents.add(parent)
                    risky_parents.append(parent)

    return {
        "raw_count": len(domains),
        "public_domain_count": public_domain_count,
        "unique_parents": unique_parents,
        "benign_parents": benign_parents,
        "non_benign_parents": non_benign_parents,
        "risky_parents": risky_parents,
        "sample_non_benign_domains": sample_non_benign_domains,
    }
