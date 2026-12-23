"""One-time codes that sign in another device without the admin token."""

from __future__ import annotations

import hashlib
import hmac
import ipaddress
import logging
import re
import secrets
import threading
import time
import urllib.parse
from collections import deque
from dataclasses import dataclass, field
from typing import Callable, Literal, Sequence

from app.security import AdminSessionStore

logger = logging.getLogger(__name__)

# At most one of each look-alike group: 0/O, 1/I/L, 2/Z, 5/S, 6/G, 8/B, U/V.
CODE_ALPHABET = "23456789ACDEFHJKMNPQRTVWXY"
CODE_LENGTH = 8
CODE_TTL_SECONDS = 300
MAX_WRONG_ATTEMPTS = 10
MAX_WRONG_ATTEMPTS_PER_CLIENT = 5

# "replaced": a newer code. "blocked": too many wrong attempts. "cancelled": by the
# user, or its session ended, or Watchdog restarted.
PairingState = Literal["open", "used", "expired", "cancelled", "replaced", "blocked"]


class InvalidPairingCode(Exception):
    """Wrong, used, expired, or cancelled. Callers must not learn which."""


class TooManyPairingAttempts(Exception):
    """This client used up its attempts for the open code."""


def generate_code() -> str:
    return "".join(secrets.choice(CODE_ALPHABET) for _ in range(CODE_LENGTH))


def normalize_code(raw: str) -> str | None:
    """Accept lower case, spaces, and dashes. None if it cannot be a code."""
    code = re.sub(r"[\s\-\u2010-\u2015]", "", raw).upper()
    if len(code) != CODE_LENGTH or any(c not in CODE_ALPHABET for c in code):
        return None
    return code


def phone_addresses(origins: Sequence[str]) -> list[str]:
    """Configured HTTPS origins that another device could open."""
    result: list[str] = []
    for raw in origins:
        try:
            parsed = urllib.parse.urlsplit(raw.strip())
            host, port = parsed.hostname or "", parsed.port
        except ValueError:
            continue
        if parsed.scheme.lower() != "https" or not re.fullmatch(r"[a-z0-9.:_-]+", host):
            continue
        if host == "localhost" or host.endswith(".localhost"):
            continue
        try:
            addr = ipaddress.ip_address(host)
        except ValueError:
            pass
        else:
            if addr.is_loopback or addr.is_unspecified:
                continue
            if addr.version == 6:
                host = f"[{host}]"
        origin = f"https://{host}" + (f":{port}" if port not in (None, 443) else "")
        if origin not in result:
            result.append(origin)
    return result


@dataclass(slots=True)
class _PairingCode:
    id: str
    code_hash: bytes
    creator: str
    expires_at: float
    state: PairingState = "open"
    wrong: int = 0
    wrong_by_client: dict[str, int] = field(default_factory=dict)


class PairingCodeStore:
    """At most one open code, in memory only: a restart cancels it.

    A code works only while the session that made it does. That is checked when the
    code is used, so every way of ending a session also cancels its code.

    Guessing: a code is one of 26^8 (about 2.1e11), and is cancelled after
    ``MAX_WRONG_ATTEMPTS`` wrong ones from all clients together, so guessing it
    works at most once in 2.1e10 codes. Attempts are counted per code and apart from
    token sign-in, so nobody can block that, and a new code always starts afresh.
    """

    def __init__(
        self,
        sessions: AdminSessionStore,
        *,
        ttl_seconds: int = CODE_TTL_SECONDS,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._sessions = sessions
        self._ttl = ttl_seconds
        self._clock = clock
        self._hash_key = secrets.token_bytes(32)
        # Taken before any lock of the session store, never the other way around.
        self._lock = threading.Lock()
        # Newest last. Only the newest can be open; older ones are kept so the
        # browser that made one can still show what became of it.
        self._codes: deque[_PairingCode] = deque(maxlen=16)

    def _hash(self, code: str) -> bytes:
        return hmac.new(self._hash_key, code.encode("ascii"), hashlib.sha256).digest()

    def _open_locked(self) -> _PairingCode | None:
        entry = self._codes[-1] if self._codes else None
        if entry is None or entry.state != "open":
            return None
        if self._clock() >= entry.expires_at:
            entry.state = "expired"
            return None
        if not self._sessions.is_active(entry.creator):
            entry.state = "cancelled"
            return None
        return entry

    def create(self, session_id: str) -> tuple[str, str, int]:
        """Return the new code's ID, the code, and its lifetime in seconds."""
        code = generate_code()
        entry = _PairingCode(
            id=secrets.token_urlsafe(12),
            code_hash=self._hash(code),
            creator=session_id,
            expires_at=0.0,
        )
        with self._lock:
            previous = self._open_locked()
            if previous is not None:
                previous.state = "replaced"
            entry.expires_at = self._clock() + self._ttl
            self._codes.append(entry)
        return entry.id, code, self._ttl

    def _find_locked(self, code_id: str, session_id: str) -> _PairingCode | None:
        for entry in self._codes:
            if entry.id == code_id and hmac.compare_digest(entry.creator, session_id):
                return entry
        return None

    def status(self, code_id: str, session_id: str) -> tuple[PairingState, int]:
        """What became of a code this session made, and the seconds it has left."""
        with self._lock:
            self._open_locked()
            entry = self._find_locked(code_id, session_id)
            if entry is None:
                return "cancelled", 0
            if entry.state != "open":
                return entry.state, 0
            return "open", max(0, round(entry.expires_at - self._clock()))

    def cancel(self, code_id: str, session_id: str) -> None:
        with self._lock:
            entry = self._find_locked(code_id, session_id)
            if entry is not None and entry.state == "open":
                entry.state = "cancelled"

    def redeem(self, raw_code: str, *, client: str, persistent: bool) -> tuple[str, int]:
        """Use up the code and return a new session's ID and cookie lifetime."""
        code = normalize_code(raw_code)
        if code is None:
            # Cannot match any code, so it is a typo and not a guess.
            raise InvalidPairingCode
        provided = self._hash(code)
        # Held until the session exists, so only one of several requests gets one.
        with self._lock:
            entry = self._open_locked()
            if entry is None:
                raise InvalidPairingCode
            if entry.wrong_by_client.get(client, 0) >= MAX_WRONG_ATTEMPTS_PER_CLIENT:
                raise TooManyPairingAttempts
            if not hmac.compare_digest(provided, entry.code_hash):
                entry.wrong += 1
                entry.wrong_by_client[client] = entry.wrong_by_client.get(client, 0) + 1
                if entry.wrong >= MAX_WRONG_ATTEMPTS:
                    entry.state = "blocked"
                    # At most one line per code, and only signed-in users make codes.
                    logger.warning("Cancelled a device code after too many wrong attempts")
                raise InvalidPairingCode
            session_id, max_age = self._sessions.issue(persistent=persistent)
            if not self._sessions.is_active(entry.creator):
                # Signed out since the check above. "Sign out everywhere" may have
                # run just before the new session was stored, so end that too.
                entry.state = "cancelled"
                self._sessions.revoke(session_id)
                raise InvalidPairingCode
            entry.state = "used"
        logger.info("Signed in another device with a one-time code")
        return session_id, max_age
