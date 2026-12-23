"""Who uses the three upload ports, and what they refuse. In memory only.

Everything here has a fixed size and nothing is logged or stored per message, so junk from
the network costs a counter at most. Refused messages are counted without their address:
over UDP it can be forged. Addresses are kept only for accepted messages, for a few of the
latest senders. Counts start at zero when Watchdog starts, and are shown that way.
"""

from __future__ import annotations

import threading
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

from app.db.schema import utc_now_iso

PORTS = ("http", "https", "udp")
REASONS = (
    "address",  # Not in WATCHDOG_ALLOWED_INGEST_IPS
    "token",  # Wrong or missing
    "too_large",
    "rate_limited",  # Also too many open connections, or a full queue
    "malformed",  # Not readable, or never finished
    "handshake",  # HTTPS only: no encrypted connection, so nothing was sent
)

# The router uploads every 2 minutes, and its log whenever something is new in it.
UPLOAD_RECENT_SECONDS = 15 * 60
BATCH_RECENT_SECONDS = 60 * 60
# The plain ports must be unused this long before closing them is suggested. An access
# point with few clients may log nothing for hours.
PLAIN_QUIET_SECONDS = 24 * 3600
# A router that switches to encrypted may still use plain for this long.
SWITCH_SECONDS = 10 * 60
MAX_SENDERS = 8

PLAIN_CHOICE_FILENAME = ".plain_ingest"


def read_plain_choice(value: str, data_dir: Path) -> tuple[bool, str]:
    """Return whether the plain ports are open, and a problem to log or "".

    ``value`` is WATCHDOG_PLAIN_INGEST. Without it, the choice that run-podman.sh saved
    counts. That file only exists after somebody chose, so a damaged one never opens ports.
    """
    value = value.strip()
    if value:
        if value not in ("0", "1"):
            raise ValueError(f"WATCHDOG_PLAIN_INGEST must be 0 or 1 (got {value!r})")
        return value == "1", ""
    path = data_dir / PLAIN_CHOICE_FILENAME
    try:
        with path.open("rb") as stream:
            saved = stream.read(16).strip()
    except FileNotFoundError:
        return True, ""
    except OSError as exc:
        saved, reason = b"", exc.strerror or type(exc).__name__
    else:
        reason = "it must contain 0 or 1"
    if saved in (b"0", b"1"):
        return saved == b"1", ""
    return False, (
        f"Could not read the saved choice in {path} ({reason}), so the plain upload ports "
        "stay closed. Set WATCHDOG_PLAIN_INGEST to 0 or 1."
    )


class UploadPorts:
    """Thread-safe. Durations use a clock that stops while the host sleeps."""

    def __init__(self, clock: Callable[[], float] = time.monotonic) -> None:
        self._lock = threading.Lock()
        self._clock = clock
        self._started = clock()
        self.since = utc_now_iso()
        self._rejected = {port: dict.fromkeys(REASONS, 0) for port in PORTS}
        # (port, address) -> (clock, time), the latest last
        self._plain_senders: dict[tuple[str, str], tuple[float, str]] = {}
        self._last_encrypted: tuple[float, str] | None = None
        self._last_batch: float | None = None
        self._batches_since = 0.0

    def rejected(self, port: str, reason: str, count: int = 1) -> None:
        with self._lock:
            self._rejected[port][reason] += count

    def rejected_count(self, port: str, reason: str) -> int:
        with self._lock:
            return self._rejected[port][reason]

    def accepted(self, port: str, address: str, *, log_batch: bool = False) -> None:
        now, at = self._clock(), utc_now_iso()
        with self._lock:
            if port != "https":
                self._plain_senders.pop((port, address), None)
                if len(self._plain_senders) >= MAX_SENDERS:
                    del self._plain_senders[next(iter(self._plain_senders))]
                self._plain_senders[port, address] = (now, at)
                return
            self._last_encrypted = (now, at)
            if log_batch:
                if self._last_batch is None or now - self._last_batch > BATCH_RECENT_SECONDS:
                    self._batches_since = now
                self._last_batch = now

    def snapshot(self, *, plain_open: bool, encrypted_status: str) -> dict[str, Any]:
        """Describe the ports for the dashboard. Contains addresses: not for /api/health.

        ``advice`` is one of:

        - ``closed``: the plain ports are closed and the encrypted one works
        - ``no_way_in``: the plain ports are closed and the encrypted one does not work
        - ``not_encrypted``: the router does not upload encrypted, or not right now
        - ``still_used``: it does, but ``plain_senders`` still use the plain ports
        - ``waiting``: nothing seems to use them, but not for long enough to be sure
        - ``safe_to_close``
        """
        now = self._clock()
        with self._lock:
            encrypted = (
                encrypted_status == "on"
                and self._last_encrypted is not None
                and now - self._last_encrypted[0] <= UPLOAD_RECENT_SECONDS
                and self._last_batch is not None
                and now - self._last_batch <= BATCH_RECENT_SECONDS
            )
            recent = [
                (port, address, seen, at)
                for (port, address), (seen, at) in reversed(self._plain_senders.items())
                if now - seen < PLAIN_QUIET_SECONDS
            ]
            if encrypted:  # Leave out the router itself, from before it switched
                switched = self._batches_since + SWITCH_SECONDS
                senders = [sender for sender in recent if sender[2] > switched]
            else:
                senders = recent
            if not plain_open:
                advice = "closed" if encrypted_status == "on" else "no_way_in"
            elif not encrypted:
                advice = "not_encrypted"
            elif senders:
                advice = "still_used"
            elif recent or now - self._started < PLAIN_QUIET_SECONDS:
                advice = "waiting"
            else:
                advice = "safe_to_close"
            return {
                "since": self.since,
                "plain_open": plain_open,
                "encrypted_status": encrypted_status,
                "encrypted_in_use": encrypted,
                "last_encrypted_at": self._last_encrypted and self._last_encrypted[1],
                "advice": advice,
                "plain_senders": [
                    {"port": port, "address": address, "last_at": at}
                    for port, address, _, at in senders
                ],
                "rejected": {port: dict(counts) for port, counts in self._rejected.items()},
            }
