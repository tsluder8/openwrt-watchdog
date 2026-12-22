from __future__ import annotations

import hmac
import ipaddress
import secrets
import threading
import time
import urllib.parse
from typing import Any, Sequence

from fastapi import HTTPException, Request

IPNetwork = ipaddress.IPv4Network | ipaddress.IPv6Network


class ExplainNonceStore:
    """In-memory one-time nonce store binding Explain URIs to local dashboard clicks."""

    def __init__(self, *, ttl_seconds: int = 300, max_entries: int = 256) -> None:
        self._ttl = ttl_seconds
        self._max_entries = max_entries
        self._lock = threading.Lock()
        self._entries: dict[str, tuple[str, str, dict[str, Any], float]] = {}

    def _prune_locked(self, now: float) -> None:
        expired = [k for k, v in self._entries.items() if v[3] <= now]
        for k in expired:
            del self._entries[k]
        while len(self._entries) >= self._max_entries:
            oldest = next(iter(self._entries))
            del self._entries[oldest]

    def issue(self, kind: str, target: str, payload: dict[str, Any]) -> str:
        now = time.monotonic()
        nonce = secrets.token_urlsafe(24)
        with self._lock:
            self._prune_locked(now)
            self._entries[nonce] = (kind, target, dict(payload), now + self._ttl)
        return nonce

    def consume(self, nonce: str, kind: str, target: str) -> dict[str, Any] | None:
        if not nonce:
            return None
        now = time.monotonic()
        with self._lock:
            entry = self._entries.pop(nonce, None)
            if entry is None:
                return None
            exp_kind, exp_target, payload, expires_at = entry
            if expires_at <= now:
                return None
            if not (
                hmac.compare_digest(exp_kind, kind)
                and hmac.compare_digest(exp_target, target)
            ):
                return None
            return payload


def parse_allowed_networks(entries: Sequence[str]) -> tuple[IPNetwork, ...]:
    """Parse IP addresses or CIDR ranges into ip_network objects.

    Raises ValueError on any invalid entry so misconfigurations fail closed.
    """
    networks: list[IPNetwork] = []
    for raw in entries:
        item = raw.strip()
        if not item:
            continue
        networks.append(ipaddress.ip_network(item, strict=False))
    return tuple(networks)


def is_ip_allowed(client_ip: str | None, networks: Sequence[IPNetwork]) -> bool:
    """Return True if networks is empty or client_ip falls within an allowed network."""
    if not networks:
        return True
    if not client_ip:
        return False
    try:
        addr = ipaddress.ip_address(client_ip.strip())
    except ValueError:
        return False
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        addr = addr.ipv4_mapped
    return any(addr.version == net.version and addr in net for net in networks)


def extract_auth_token(request: Request) -> str:
    """Extract bearer token from Authorization or X-Watchdog-Token header."""
    auth = request.headers.get("authorization", "").strip()
    if auth.lower().startswith("bearer "):
        return auth[7:].strip()
    return request.headers.get("x-watchdog-token", "").strip()


def verify_secret(provided: str, expected: str) -> bool:
    if not provided or not expected:
        return False
    return hmac.compare_digest(provided, expected)


def enforce_ingest_access(
    request: Request,
    *,
    ingest_token: str,
    allowed_networks: Sequence[IPNetwork],
    require_token: bool,
    allow_unauthenticated: bool = False,
) -> None:
    client_host = request.client.host if request.client else None
    if not is_ip_allowed(client_host, allowed_networks):
        raise HTTPException(status_code=403, detail="Source IP not allowed for ingest")

    if ingest_token:
        provided = extract_auth_token(request)
        if not verify_secret(provided, ingest_token):
            raise HTTPException(
                status_code=401,
                detail="Invalid or missing ingest token",
                headers={"WWW-Authenticate": "Bearer"},
            )
    elif require_token and not allow_unauthenticated:
        raise HTTPException(
            status_code=503,
            detail="Network ingest requires WATCHDOG_INGEST_TOKEN to be configured",
        )


def enforce_admin_access(request: Request, *, admin_token: str) -> None:
    if not admin_token:
        return
    provided = extract_auth_token(request)
    if not verify_secret(provided, admin_token):
        raise HTTPException(
            status_code=401,
            detail="Invalid or missing admin token",
            headers={"WWW-Authenticate": "Bearer"},
        )


def enforce_csrf_protection(
    request: Request, *, allowed_origins: Sequence[str] = ()
) -> None:
    """Reject cross-site browser mutations via Origin, Sec-Fetch-Site, and Referer."""
    if request.method.upper() in ("GET", "HEAD", "OPTIONS"):
        return

    allowed_set = {o.rstrip("/").lower() for o in allowed_origins if o.strip()}
    host = request.headers.get("host", "").strip().lower()
    if host:
        scheme = (request.url.scheme or "http").lower()
        allowed_set.add(f"{scheme}://{host}")
        allowed_set.add(f"http://{host}")
        allowed_set.add(f"https://{host}")

    origin = request.headers.get("origin", "").strip().rstrip("/").lower()
    if origin:
        if origin == "null" or origin not in allowed_set:
            raise HTTPException(
                status_code=403, detail="Cross-origin request blocked"
            )

    sec_fetch_site = request.headers.get("sec-fetch-site", "").strip().lower()
    if sec_fetch_site and sec_fetch_site not in ("same-origin", "none"):
        if not (origin and origin in allowed_set):
            raise HTTPException(
                status_code=403, detail="Cross-site request blocked"
            )

    referer = request.headers.get("referer", "").strip()
    if referer and not origin:
        parsed_ref = urllib.parse.urlparse(referer)
        if parsed_ref.scheme and parsed_ref.netloc:
            ref_origin = f"{parsed_ref.scheme.lower()}://{parsed_ref.netloc.lower()}"
            if ref_origin not in allowed_set:
                raise HTTPException(
                    status_code=403, detail="Cross-origin referer blocked"
                )
