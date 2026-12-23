from __future__ import annotations

import hmac
import ipaddress
import secrets
import socket
import threading
import time
import urllib.parse
from typing import Any, Sequence

from fastapi import HTTPException, Request

IPNetwork = ipaddress.IPv4Network | ipaddress.IPv6Network
ADMIN_SESSION_COOKIE = "watchdog_session"
DEFAULT_ADMIN_SESSION_TTL_SECONDS = 12 * 3600

_WEBHOOK_UNSPECIFIED_V4 = ipaddress.ip_network("0.0.0.0/8")
_WEBHOOK_ALWAYS_BLOCKED_NETS: tuple[IPNetwork, ...] = (
    _WEBHOOK_UNSPECIFIED_V4,
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("224.0.0.0/4"),
    ipaddress.ip_network("240.0.0.0/4"),
    ipaddress.ip_network("::/128"),
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("fe80::/10"),
    ipaddress.ip_network("ff00::/8"),
)
_WEBHOOK_PRIVATE_NETS: tuple[IPNetwork, ...] = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("100.64.0.0/10"),  # RFC 6598 CGNAT / Tailscale  # privacy-ok
    ipaddress.ip_network("fc00::/7"),
)


class AdminSessionStore:
    """In-memory store for HttpOnly admin dashboard session cookies."""

    def __init__(
        self,
        *,
        ttl_seconds: int = DEFAULT_ADMIN_SESSION_TTL_SECONDS,
        max_entries: int = 256,
    ) -> None:
        self.ttl_seconds = ttl_seconds
        self._max_entries = max_entries
        self._lock = threading.Lock()
        self._sessions: dict[str, float] = {}

    def _prune_locked(self, now: float) -> None:
        expired = [sid for sid, exp in self._sessions.items() if exp <= now]
        for sid in expired:
            del self._sessions[sid]
        while len(self._sessions) >= self._max_entries:
            oldest = next(iter(self._sessions))
            del self._sessions[oldest]

    def issue(self) -> str:
        now = time.monotonic()
        session_id = secrets.token_urlsafe(32)
        with self._lock:
            self._prune_locked(now)
            self._sessions[session_id] = now + self.ttl_seconds
        return session_id

    def validate(self, session_id: str) -> bool:
        if not session_id:
            return False
        now = time.monotonic()
        with self._lock:
            expires_at = self._sessions.get(session_id)
            if expires_at is None:
                return False
            if expires_at <= now:
                self._sessions.pop(session_id, None)
                return False
            return True

    def revoke(self, session_id: str) -> None:
        if not session_id:
            return
        with self._lock:
            self._sessions.pop(session_id, None)


class LoginRateLimiter:
    """Bounded per-client sliding-window failure limiter for admin logins."""

    def __init__(
        self,
        *,
        max_failures: int = 10,
        window_seconds: int = 60,
        max_clients: int = 1024,
    ) -> None:
        self._max_failures = max_failures
        self._window = window_seconds
        self._max_clients = max_clients
        self._lock = threading.Lock()
        self._failures: dict[str, list[float]] = {}

    def _prune_client_locked(self, key: str, now: float) -> list[float]:
        cutoff = now - self._window
        entries = [ts for ts in self._failures.get(key, ()) if ts > cutoff]
        if entries:
            self._failures[key] = entries
        else:
            self._failures.pop(key, None)
        return entries

    def is_limited(self, client_key: str) -> bool:
        now = time.monotonic()
        with self._lock:
            entries = self._prune_client_locked(client_key, now)
            return len(entries) >= self._max_failures

    def record_failure(self, client_key: str) -> None:
        now = time.monotonic()
        with self._lock:
            entries = self._prune_client_locked(client_key, now)
            if client_key not in self._failures and len(self._failures) >= self._max_clients:
                oldest = next(iter(self._failures))
                del self._failures[oldest]
            entries.append(now)
            self._failures[client_key] = entries

    def reset(self, client_key: str) -> None:
        with self._lock:
            self._failures.pop(client_key, None)


def is_https_request(request: Request) -> bool:
    """Return True when the request arrived via HTTPS or an HTTPS reverse proxy."""
    if (request.url.scheme or "").lower() == "https":
        return True
    forwarded_proto = request.headers.get("x-forwarded-proto", "")
    if forwarded_proto:
        first_proto = forwarded_proto.split(",")[0].strip().lower()
        return first_proto == "https"
    return False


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


def is_admin_authenticated(
    request: Request,
    *,
    admin_token: str,
    session_store: AdminSessionStore | None = None,
) -> bool:
    if not admin_token:
        return True
    provided = extract_auth_token(request)
    if provided:
        return verify_secret(provided, admin_token)
    if session_store is not None:
        session_id = request.cookies.get(ADMIN_SESSION_COOKIE, "").strip()
        if session_id and session_store.validate(session_id):
            return True
    return False


def enforce_admin_access(
    request: Request,
    *,
    admin_token: str,
    session_store: AdminSessionStore | None = None,
) -> None:
    if not admin_token:
        return
    provided = extract_auth_token(request)
    if provided:
        if verify_secret(provided, admin_token):
            return
        raise HTTPException(
            status_code=401,
            detail="Invalid or missing admin token",
            headers={"WWW-Authenticate": "Bearer"},
        )
    if session_store is not None:
        session_id = request.cookies.get(ADMIN_SESSION_COOKIE, "").strip()
        if session_id and session_store.validate(session_id):
            if request.method.upper() not in ("GET", "HEAD", "OPTIONS"):
                if not request.headers.get("x-requested-with", "").strip():
                    raise HTTPException(
                        status_code=403,
                        detail="Missing X-Requested-With header for cookie-authenticated request",
                    )
            return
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


def _validate_webhook_ip(
    raw_addr: ipaddress.IPv4Address | ipaddress.IPv6Address,
    *,
    allow_private: bool,
) -> None:
    addr: ipaddress.IPv4Address | ipaddress.IPv6Address = raw_addr
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        addr = addr.ipv4_mapped

    if addr.is_loopback:
        raise ValueError(
            f"Webhook target resolves to blocked loopback address: {addr}"
        )
    if addr.is_link_local:
        raise ValueError(
            f"Webhook target resolves to blocked link-local/metadata address: {addr}"
        )
    if addr.is_unspecified or (
        addr.version == 4 and addr in _WEBHOOK_UNSPECIFIED_V4
    ):
        raise ValueError(
            f"Webhook target resolves to blocked unspecified address: {addr}"
        )
    if addr.is_multicast:
        raise ValueError(
            f"Webhook target resolves to blocked multicast address: {addr}"
        )
    if addr.is_reserved or any(
        addr.version == net.version and addr in net
        for net in _WEBHOOK_ALWAYS_BLOCKED_NETS
    ):
        raise ValueError(
            f"Webhook target resolves to blocked reserved address: {addr}"
        )

    if not allow_private and any(
        addr.version == net.version and addr in net
        for net in _WEBHOOK_PRIVATE_NETS
    ):
        raise ValueError(
            f"Webhook target resolves to private/LAN address ({addr}); "
            "set WATCHDOG_ALLOW_PRIVATE_WEBHOOKS=1 to allow private webhooks"
        )


def validate_webhook_url(url: str, *, allow_private: bool = False) -> str:
    """Validate a webhook URL against SSRF targets and unsafe URL syntax.

    Enforces ``http://`` or ``https://``, a valid hostname, and no embedded
    credentials, then resolves the hostname via ``socket.getaddrinfo()`` (or
    parses literal IPv4/IPv6 addresses) and validates every resolved IP address
    (including unwrapped IPv4-mapped IPv6 addresses).

    Always blocks loopback, link-local/metadata, unspecified, multicast, and
    reserved ranges. Blocks RFC 1918, RFC 6598 CGNAT/Tailscale, and IPv6 ULA
    ranges unless ``allow_private=True``.
    """
    cleaned = (url or "").strip()
    if not cleaned:
        raise ValueError("Webhook URL is required")
    if len(cleaned) > 2048:
        raise ValueError("Webhook URL is too long")
    if any(ch.isspace() or ord(ch) < 32 for ch in cleaned):
        raise ValueError("Webhook URL contains invalid whitespace or control characters")

    parsed = urllib.parse.urlparse(cleaned)
    scheme = (parsed.scheme or "").lower()
    if scheme not in ("http", "https"):
        raise ValueError("Webhook URL must use http:// or https://")
    if parsed.username is not None or parsed.password is not None:
        raise ValueError("Webhook URL must not include embedded credentials")

    try:
        port = parsed.port
    except ValueError as exc:
        raise ValueError(f"Webhook URL has an invalid port: {exc}") from exc

    raw_host = (parsed.hostname or "").strip().rstrip(".")
    if not raw_host:
        raise ValueError("Webhook URL must include a valid hostname")

    addresses: list[ipaddress.IPv4Address | ipaddress.IPv6Address] = []
    host_no_scope = raw_host.split("%", 1)[0]
    try:
        addresses.append(ipaddress.ip_address(host_no_scope))
    except ValueError:
        resolve_port = port or (443 if scheme == "https" else 80)
        try:
            infos = socket.getaddrinfo(
                raw_host, resolve_port, type=socket.SOCK_STREAM
            )
        except OSError as exc:
            raise ValueError(
                f"Webhook hostname could not be resolved: {raw_host}"
            ) from exc
        if not infos:
            raise ValueError(
                f"Webhook hostname resolved to no addresses: {raw_host}"
            )
        seen: set[str] = set()
        for info in infos:
            sockaddr = info[4]
            if not sockaddr:
                continue
            ip_str = str(sockaddr[0]).split("%", 1)[0]
            if ip_str in seen:
                continue
            seen.add(ip_str)
            try:
                addresses.append(ipaddress.ip_address(ip_str))
            except ValueError as exc:
                raise ValueError(
                    f"Webhook hostname resolved to invalid IP address: {ip_str}"
                ) from exc
        if not addresses:
            raise ValueError(
                f"Webhook hostname resolved to no valid addresses: {raw_host}"
            )

    for addr in addresses:
        _validate_webhook_ip(addr, allow_private=allow_private)

    return cleaned
