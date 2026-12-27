from __future__ import annotations

import hashlib
import hmac
import ipaddress
import logging
import secrets
import socket
import sqlite3
import threading
import time
import urllib.parse
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Sequence

from fastapi import HTTPException, Request

from app.db import WatchdogDB, _parse_iso_dt, utc_now

logger = logging.getLogger(__name__)

IPNetwork = ipaddress.IPv4Network | ipaddress.IPv6Network
ADMIN_SESSION_COOKIE = "watchdog_session"
DEFAULT_ADMIN_SESSION_TTL_SECONDS = 12 * 3600
PERSISTENT_IDLE = timedelta(days=30)
PERSISTENT_MAX_AGE = timedelta(days=180)
MAX_PERSISTENT_SESSIONS = 100
TOUCH_INTERVAL = timedelta(hours=1)
CLOCK_SKEW_TOLERANCE = timedelta(days=1)
_NEVER = datetime(1970, 1, 1, tzinfo=timezone.utc)
DEFAULT_TRUSTED_PROXIES: tuple[str, ...] = ("127.0.0.1", "::1")
DEFAULT_SYSLOG_MAX_PER_SEC = 250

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


@dataclass(slots=True)
class _PersistentSession:
    token_binding: str
    created_at: datetime
    last_used_at: datetime


class AdminSessionStore:
    """HttpOnly admin dashboard session cookies.

    Normal sessions live only in memory and end ``ttl_seconds`` after sign-in or
    on restart. Persistent ones ("stay signed in") are also stored in SQLite and
    end ``PERSISTENT_IDLE`` after last use, at most ``PERSISTENT_MAX_AGE`` after
    sign-in.

    Persistent rows are loaded once and then served from memory, so validation
    never touches the database. SQLite receives only:

    - ``id_hash``: SHA-256 of the random 256-bit session ID.
    - ``token_binding``: HMAC of the admin token, keyed with the session ID. It
      stops matching when the token changes. Testing a guessed token against it
      needs the session ID, which only the browser has, so a copy of the database
      does not help to guess a weak token.
    """

    def __init__(
        self,
        *,
        db: WatchdogDB | None = None,
        admin_token: str = "",
        ttl_seconds: int = DEFAULT_ADMIN_SESSION_TTL_SECONDS,
        max_entries: int = 256,
        max_persistent: int = MAX_PERSISTENT_SESSIONS,
        clock: Callable[[], datetime] = utc_now,
    ) -> None:
        self.ttl_seconds = ttl_seconds
        self._db = db
        self._admin_token = admin_token
        self._max_entries = max_entries
        self._max_persistent = max(1, max_persistent)
        self._clock = clock
        # Serializes changes, including their database writes. Always taken before
        # ``_lock``, which is held only briefly: validation runs on every API call
        # and on the event loop, and must not wait for SQLite.
        self._write_lock = threading.Lock()
        self._lock = threading.Lock()
        self._sessions: dict[str, float] = {}
        self._persistent: dict[str, _PersistentSession] = {}
        if db is not None:
            for row in db.list_admin_sessions():
                self._persistent[row["id_hash"]] = _PersistentSession(
                    token_binding=row["token_binding"],
                    created_at=_parse_iso_dt(row["created_at"]) or _NEVER,
                    last_used_at=_parse_iso_dt(row["last_used_at"]) or _NEVER,
                )

    @staticmethod
    def _hash_id(session_id: str) -> str:
        return hashlib.sha256(session_id.encode("utf-8")).hexdigest()

    def _bind_token(self, session_id: str) -> str:
        return hmac.new(
            session_id.encode("utf-8"),
            b"watchdog-admin-session\0" + self._admin_token.encode("utf-8"),
            hashlib.sha256,
        ).hexdigest()

    @staticmethod
    def _is_from_future(entry: _PersistentSession, now: datetime) -> bool:
        """True when the clock is well behind the one that wrote ``entry``.

        Either clock may be the wrong one, so such a session is refused but kept:
        it works again once the clock is right.
        """
        return max(entry.created_at, entry.last_used_at) > now + CLOCK_SKEW_TOLERANCE

    @staticmethod
    def _expires_at(entry: _PersistentSession) -> datetime:
        return min(
            entry.last_used_at + PERSISTENT_IDLE,
            entry.created_at + PERSISTENT_MAX_AGE,
        )

    def _is_usable(self, entry: _PersistentSession, now: datetime) -> bool:
        return not self._is_from_future(entry, now) and now < self._expires_at(entry)

    def _prune_locked(self, now: float) -> None:
        expired = [sid for sid, exp in self._sessions.items() if exp <= now]
        for sid in expired:
            del self._sessions[sid]
        while len(self._sessions) >= self._max_entries:
            oldest = next(iter(self._sessions))
            del self._sessions[oldest]

    def issue(self, *, persistent: bool = False) -> tuple[str, int]:
        """Create a session and return its ID and cookie lifetime in seconds."""
        session_id = secrets.token_urlsafe(32)
        if persistent and self._db is not None:
            self._issue_persistent(self._db, session_id)
            return session_id, int(PERSISTENT_IDLE.total_seconds())
        now = time.monotonic()
        with self._lock:
            self._prune_locked(now)
            self._sessions[session_id] = now + self.ttl_seconds
        return session_id, self.ttl_seconds

    def _issue_persistent(self, db: WatchdogDB, session_id: str) -> None:
        self.cleanup()
        now = self._clock()
        id_hash = self._hash_id(session_id)
        entry = _PersistentSession(self._bind_token(session_id), now, now)
        with self._write_lock:
            with self._lock:
                # Make room: sessions from the future first, then least recently used.
                by_age = sorted(
                    self._persistent,
                    key=lambda h: (
                        not self._is_from_future(self._persistent[h], now),
                        self._persistent[h].last_used_at,
                    ),
                )
            excess = len(by_age) - self._max_persistent + 1
            self._drop_persistent(by_age[: max(0, excess)])
            db.insert_admin_session(
                id_hash=id_hash,
                token_binding=entry.token_binding,
                created_at=now.isoformat(),
            )
            with self._lock:
                self._persistent[id_hash] = entry

    def _drop_persistent(self, id_hashes: list[str]) -> None:
        """Forget sessions. Caller holds ``_write_lock``.

        Deletes from the database first: if that fails, the caller sees the error
        and can retry, instead of the session coming back after a restart.
        """
        with self._lock:
            known = [h for h in id_hashes if h in self._persistent]
        if known and self._db is not None:
            self._db.delete_admin_sessions(known)
        with self._lock:
            for id_hash in known:
                self._persistent.pop(id_hash, None)

    def is_active(self, session_id: str) -> bool:
        """Check a session without counting it as use. Never touches the database."""
        if not session_id:
            return False
        with self._lock:
            expires_at = self._sessions.get(session_id)
            if expires_at is not None:
                if expires_at > time.monotonic():
                    return True
                del self._sessions[session_id]
                return False
            entry = self._persistent.get(self._hash_id(session_id))
            if entry is None or not self._is_usable(entry, self._clock()):
                return False
            return hmac.compare_digest(
                entry.token_binding, self._bind_token(session_id)
            )

    def validate(self, session_id: str) -> bool:
        if self.is_active(session_id):
            return True
        if session_id:
            id_hash = self._hash_id(session_id)
            with self._lock:
                entry = self._persistent.get(id_hash)
            if entry is not None and not hmac.compare_digest(
                entry.token_binding, self._bind_token(session_id)
            ):
                # Issued for an earlier admin token: gone for good, even if that
                # token is ever configured again.
                with self._write_lock:
                    self._drop_persistent([id_hash])
        return False

    def touch(self, session_id: str) -> int | None:
        """Record use of a valid persistent session, at most once per hour.

        Returns the new cookie lifetime in seconds when it was recorded, else None.
        """
        id_hash = self._hash_id(session_id)

        def _due(now: datetime) -> _PersistentSession | None:
            entry = self._persistent.get(id_hash)
            if entry is None or now - entry.last_used_at < TOUCH_INTERVAL:
                return None
            return entry

        with self._lock:
            if _due(self._clock()) is None:
                return None
        with self._write_lock:
            now = self._clock()
            with self._lock:
                entry = _due(now)
                if entry is None:
                    return None
                entry.last_used_at = now
                max_age = int((self._expires_at(entry) - now).total_seconds())
            if self._db is not None:
                try:
                    self._db.touch_admin_session(id_hash, now.isoformat())
                except sqlite3.Error:
                    # The session still works; only its stored last use is stale.
                    logger.warning("Could not store last use of a session", exc_info=True)
        return max(0, max_age)

    def cleanup(self) -> None:
        """Delete expired persistent sessions."""
        now = self._clock()
        with self._write_lock:
            with self._lock:
                expired = [
                    h
                    for h, entry in self._persistent.items()
                    if not self._is_from_future(entry, now)
                    and now >= self._expires_at(entry)
                ]
            self._drop_persistent(expired)

    def revoke(self, session_id: str) -> None:
        if not session_id:
            return
        with self._write_lock:
            with self._lock:
                self._sessions.pop(session_id, None)
            self._drop_persistent([self._hash_id(session_id)])

    def revoke_all(self) -> None:
        with self._write_lock:
            if self._db is not None:
                self._db.delete_all_admin_sessions()
            with self._lock:
                self._sessions.clear()
                self._persistent.clear()


class LoginRateLimiter:
    """Bounded per-client sliding-window failure limiter for admin logins."""

    def __init__(
        self,
        *,
        max_failures: int = 10,
        window_seconds: int = 60,
        max_clients: int = 1024,
        trusted_proxies: Sequence[IPNetwork] = (),
    ) -> None:
        self._max_failures = max_failures
        self._window = window_seconds
        self._max_clients = max_clients
        self._trusted_proxies = tuple(trusted_proxies)
        self._lock = threading.Lock()
        self._failures: dict[str, list[float]] = {}

    def client_key_for_request(self, request: Request) -> str:
        """Resolve the effective client IP key for a login request."""
        return get_client_ip(request, self._trusted_proxies)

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


def _parse_ip(
    raw: str | None,
) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    if not raw:
        return None
    cleaned = raw.strip()
    if not cleaned:
        return None
    try:
        addr = ipaddress.ip_address(cleaned)
    except ValueError:
        return None
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        return addr.ipv4_mapped
    return addr


def _is_ip_in_networks(
    client_ip: str | None, networks: Sequence[IPNetwork]
) -> bool:
    if not networks:
        return False
    addr = _parse_ip(client_ip)
    if addr is None:
        return False
    return any(addr.version == net.version and addr in net for net in networks)


def get_client_ip(
    request: Request, trusted_proxies: Sequence[IPNetwork] = ()
) -> str:
    """Return the effective client IP, honoring proxy headers only from trusted proxies.

    When the direct peer (``request.client.host``) is in ``trusted_proxies``,
    walks ``X-Forwarded-For`` right-to-left to select the rightmost untrusted
    client IP (falling back to the leftmost valid IP if all entries are trusted,
    then ``X-Real-IP``). Otherwise ignores forwarded headers and returns the
    direct peer address.
    """
    peer_host = ((request.client.host if request.client else "") or "").strip()
    if not peer_host:
        return "unknown"
    peer_addr = _parse_ip(peer_host)
    normalized_peer = str(peer_addr) if peer_addr is not None else peer_host

    if not (trusted_proxies and _is_ip_in_networks(peer_host, trusted_proxies)):
        return normalized_peer

    xff = request.headers.get("x-forwarded-for", "")
    if xff:
        parsed_chain: list[str] = []
        for part in xff.split(","):
            addr = _parse_ip(part)
            if addr is not None:
                parsed_chain.append(str(addr))
        if parsed_chain:
            for candidate in reversed(parsed_chain):
                if not _is_ip_in_networks(candidate, trusted_proxies):
                    return candidate
            return parsed_chain[0]

    xri_addr = _parse_ip(request.headers.get("x-real-ip", ""))
    if xri_addr is not None:
        return str(xri_addr)

    return normalized_peer


def is_https_request(
    request: Request, trusted_proxies: Sequence[IPNetwork] = ()
) -> bool:
    """Return True when the request arrived via HTTPS or a trusted HTTPS reverse proxy."""
    if (request.url.scheme or "").lower() == "https":
        return True
    peer_host = request.client.host if request.client else None
    if not (trusted_proxies and _is_ip_in_networks(peer_host, trusted_proxies)):
        return False
    forwarded_proto = request.headers.get("x-forwarded-proto", "")
    if forwarded_proto:
        first_proto = forwarded_proto.split(",")[0].strip().lower()
        return first_proto == "https"
    return False


class SyslogRateLimiter:
    """Bounded per-IP token-bucket rate limiter for UDP syslog datagrams."""

    def __init__(
        self,
        *,
        max_per_sec: float = DEFAULT_SYSLOG_MAX_PER_SEC,
        burst: float | None = None,
        max_clients: int = 1024,
    ) -> None:
        self._rate = max(0.0, float(max_per_sec))
        self._capacity = float(burst) if burst is not None else self._rate
        self._max_clients = max(1, int(max_clients))
        self._buckets: dict[str, tuple[float, float]] = {}

    @property
    def enabled(self) -> bool:
        return self._rate > 0.0

    def allow(self, client_ip: str, *, now: float | None = None) -> bool:
        if self._rate <= 0.0:
            return True
        ts = time.monotonic() if now is None else now
        addr = _parse_ip(client_ip)
        key = str(addr) if addr is not None else (client_ip.strip() or "unknown")
        entry = self._buckets.get(key)
        if entry is None:
            if len(self._buckets) >= self._max_clients:
                oldest = next(iter(self._buckets))
                del self._buckets[oldest]
            tokens = self._capacity
        else:
            prev_tokens, prev_ts = entry
            elapsed = max(0.0, ts - prev_ts)
            tokens = min(self._capacity, prev_tokens + elapsed * self._rate)
        if tokens < 1.0:
            self._buckets[key] = (tokens, ts)
            return False
        self._buckets[key] = (tokens - 1.0, ts)
        return True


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


def is_ip_allowed(
    client_ip: str | None,
    networks: Sequence[IPNetwork],
    *,
    require_allowlist: bool = False,
) -> bool:
    """Return True if client_ip falls within an allowed network.

    When ``networks`` is empty, returns ``False`` if ``require_allowlist=True``
    (strict fail-closed mode) and ``True`` otherwise (backwards-compatible local dev).
    """
    if not networks:
        return not require_allowlist
    return _is_ip_in_networks(client_ip, networks)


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
    require_allowlist: bool = False,
) -> None:
    client_host = request.client.host if request.client else None
    if not is_ip_allowed(
        client_host, allowed_networks, require_allowlist=require_allowlist
    ):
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
            _record_session_use(request, session_store, session_id)
            return True
    return False


def _record_session_use(
    request: Request, session_store: AdminSessionStore, session_id: str
) -> None:
    """Ask the response middleware to renew the cookie when the session was extended."""
    max_age = session_store.touch(session_id)
    if max_age is not None:
        request.state.renew_admin_session = (session_id, max_age)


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
            _record_session_use(request, session_store, session_id)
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


def is_public_ip(raw: str) -> bool:
    """Return True only for a globally routable unicast address.

    Applies the webhook SSRF blocks plus the remaining special-purpose ranges
    (documentation, benchmarking, site-local, 6to4), which have no real host.
    """
    addr = _parse_ip(raw)
    if addr is None:
        return False
    try:
        _validate_webhook_ip(addr, allow_private=False)
    except ValueError:
        return False
    if isinstance(addr, ipaddress.IPv6Address) and (
        addr.is_site_local or addr.sixtofour is not None
    ):
        return False
    return addr.is_global


@dataclass(frozen=True)
class ValidatedWebhookTarget:
    """Normalized webhook URL paired with its validated target IP addresses."""

    url: str
    scheme: str
    hostname: str
    port: int
    addresses: tuple[str, ...]


def resolve_and_validate_webhook_url(
    url: str, *, allow_private: bool = False
) -> ValidatedWebhookTarget:
    """Validate a webhook URL against SSRF targets and return pinned IPs.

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

    effective_port = port if port is not None else (443 if scheme == "https" else 80)

    addresses: list[ipaddress.IPv4Address | ipaddress.IPv6Address] = []
    host_no_scope = raw_host.split("%", 1)[0]
    try:
        addresses.append(ipaddress.ip_address(host_no_scope))
    except ValueError:
        try:
            infos = socket.getaddrinfo(
                raw_host, effective_port, type=socket.SOCK_STREAM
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

    return ValidatedWebhookTarget(
        url=cleaned,
        scheme=scheme,
        hostname=raw_host,
        port=effective_port,
        addresses=tuple(str(addr) for addr in addresses),
    )


def validate_webhook_url(url: str, *, allow_private: bool = False) -> str:
    """Validate a webhook URL against SSRF targets and unsafe URL syntax.

    Preserves the string return type for callers that only need validation;
    outbound dispatchers should use ``resolve_and_validate_webhook_url()`` and
    pin connections to the returned validated IP addresses.
    """
    return resolve_and_validate_webhook_url(url, allow_private=allow_private).url
