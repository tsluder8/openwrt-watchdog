"""Optional host-side HTTPS reachability checks for popular services.

Display only: results live in their own ``service_checks`` table and never feed
the health score, alert rules, WAN probes or WAN outages. Each check is one DNS
lookup, one TCP connection, a verified TLS handshake and a ``HEAD /`` request
whose status line is the only thing read. No cookies, no redirects, no body.
"""

from __future__ import annotations

import asyncio
import errno
import logging
import re
import socket
import ssl
import threading
import time
from collections.abc import Awaitable, Callable, Sequence
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from typing import TYPE_CHECKING, Any

from app.security import is_public_ip
from app.wan_probe import SLEEP_RESUME_GRACE_SECONDS, SLEEP_RESUME_JUMP_THRESHOLD_S

if TYPE_CHECKING:
    from app.db import WatchdogDB

logger = logging.getLogger(__name__)

SERVICE_PORT = 443
# Kept below the default new-domain burst threshold (10), since the checks' own
# lookups are logged and evaluated like those of any other device.
MAX_SERVICES = 8
MAX_CONCURRENT_CHECKS = 4
MIN_INTERVAL_SECONDS = 60

DNS_TIMEOUT_S = 5.0
STEP_TIMEOUT_S = 4.0
CHECK_DEADLINE_S = 12.0
MAX_ADDRESSES_PER_FAMILY = 2
MAX_STATUS_LINE_BYTES = 1024
SLEEP_SLICE_SECONDS = 30.0
USER_AGENT = "reachability-check/1.0"

_NAME_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9 .+&'()_-]{0,31}")
_LABEL_RE = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
# A TLD is never numeric, which also rules out every IPv4 spelling.
_TLD_RE = re.compile(r"[a-z]{2,63}|xn--[a-z0-9-]{1,59}")
_STATUS_LINE_RE = re.compile(rb"HTTP/\d(?:\.\d)? (\d{3})(?: |$)")

_NO_ADDRESS_CODES = frozenset(
    {socket.EAI_NONAME, getattr(socket, "EAI_NODATA", socket.EAI_NONAME)}
)
# Typical for an IPv6 address on a host without IPv6.
_UNREACHABLE_ERRNOS = frozenset(
    {errno.ENETUNREACH, errno.EHOSTUNREACH, errno.EADDRNOTAVAIL, errno.EAFNOSUPPORT}
)
# How far a failed check got; the furthest failure is the most informative one.
_STEP_RANK = {"dns": 0, "connect": 1, "tls": 2, "http": 3}

# Bounds lookups that outlive DNS_TIMEOUT_S, since getaddrinfo cannot be cancelled.
_dns_slots = threading.BoundedSemaphore(MAX_SERVICES * 2)


class CheckFailure(Exception):
    """One failed step, e.g. ``CheckFailure("dns", "timeout")``."""

    def __init__(self, step: str, reason: str, detail: str = "") -> None:
        super().__init__(f"{step}: {reason}")
        self.step = step
        self.reason = reason
        self.detail = detail


def _is_valid_hostname(host: str) -> bool:
    labels = host.split(".")
    return (
        len(host) <= 253
        and len(labels) >= 2
        and all(_LABEL_RE.fullmatch(label) for label in labels)
        and _TLD_RE.fullmatch(labels[-1]) is not None
    )


def parse_service_checks(entries: Sequence[str]) -> tuple[tuple[str, str], ...]:
    """Parse ``Name=hostname`` entries, skipping invalid ones with a warning."""
    services: list[tuple[str, str]] = []
    seen_names: set[str] = set()
    seen_hosts: set[str] = set()
    for raw in entries:
        name, sep, host = raw.partition("=")
        name, host = name.strip(), host.strip().lower()
        if not sep:
            problem = "expected Name=hostname"
        elif not _NAME_RE.fullmatch(name):
            problem = "invalid name (up to 32 letters, digits, spaces or . + & ' ( ) _ -)"
        elif not _is_valid_hostname(host):
            problem = "invalid hostname (no URLs, ports, paths or IP addresses)"
        elif name.lower() in seen_names or host in seen_hosts:
            problem = "duplicate name or hostname"
        elif len(services) >= MAX_SERVICES:
            problem = f"only {MAX_SERVICES} services are supported"
        else:
            seen_names.add(name.lower())
            seen_hosts.add(host)
            services.append((name, host))
            continue
        logger.warning(
            "Ignoring WATCHDOG_SERVICE_CHECKS entry %r: %s", raw[:80], problem
        )
    return tuple(services)


def _getaddrinfo(host: str) -> list[str]:
    # The trailing dot stops the resolver from also trying local search domains.
    infos = socket.getaddrinfo(f"{host}.", SERVICE_PORT, type=socket.SOCK_STREAM)
    return list(dict.fromkeys(str(info[4][0]) for info in infos))


def resolve_public_addresses(host: str, timeout_s: float = DNS_TIMEOUT_S) -> list[str]:
    """Resolve ``host`` to public addresses only, or raise a ``dns`` failure."""
    if not _dns_slots.acquire(blocking=False):
        raise CheckFailure("dns", "timeout", "earlier lookups are still pending")
    outcome: list[list[str] | OSError] = []

    def _lookup() -> None:
        try:
            outcome.append(_getaddrinfo(host))
        except (OSError, UnicodeError) as exc:
            outcome.append(exc if isinstance(exc, OSError) else OSError(str(exc)))
        finally:
            _dns_slots.release()

    worker = threading.Thread(target=_lookup, name="service-check-dns", daemon=True)
    worker.start()
    worker.join(timeout_s)
    if not outcome:
        raise CheckFailure("dns", "timeout")
    result = outcome[0]
    if isinstance(result, OSError):
        reason = (
            "no_address"
            if isinstance(result, socket.gaierror) and result.errno in _NO_ADDRESS_CODES
            else "resolver_error"
        )
        raise CheckFailure("dns", reason, result.strerror or str(result))
    if not result:
        raise CheckFailure("dns", "no_address")
    # A real service never answers with a null address, so one is enough.
    if any(addr in ("0.0.0.0", "::") for addr in result):
        raise CheckFailure("dns", "null_address")
    public = [addr for addr in result if is_public_ip(addr)]
    if not public:
        raise CheckFailure("dns", "non_public_address", ", ".join(result[:4]))
    return public


def _pick_addresses(addresses: Sequence[str]) -> list[str]:
    """Limit attempts per family and alternate families, keeping resolver order.

    Alternating means a host with missing or broken IPv6 still gets to IPv4
    before the deadline.
    """
    v6 = [a for a in addresses if ":" in a][:MAX_ADDRESSES_PER_FAMILY]
    v4 = [a for a in addresses if ":" not in a][:MAX_ADDRESSES_PER_FAMILY]
    first, second = (v6, v4) if addresses and ":" in addresses[0] else (v4, v6)
    picked: list[str] = []
    for i in range(MAX_ADDRESSES_PER_FAMILY):
        picked += first[i : i + 1] + second[i : i + 1]
    return picked


def _create_ssl_context() -> ssl.SSLContext:
    context = ssl.create_default_context()
    context.set_alpn_protocols(["http/1.1"])
    return context


def _connect(address: str, timeout_s: float) -> socket.socket:
    # A literal address: nothing is resolved again after validation.
    return socket.create_connection((address, SERVICE_PORT), timeout=timeout_s)


def _read_status(sock: ssl.SSLSocket, deadline: float) -> int:
    data = b""
    while b"\n" not in data and len(data) < MAX_STATUS_LINE_BYTES:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError
        sock.settimeout(remaining)
        chunk = sock.recv(MAX_STATUS_LINE_BYTES - len(data))
        if not chunk:
            break
        data += chunk
    if not data:
        raise CheckFailure("http", "closed")
    match = _STATUS_LINE_RE.match(data.split(b"\n", 1)[0].rstrip(b"\r"))
    if match is None:
        raise CheckFailure("http", "invalid_response")
    return int(match.group(1))


def _request_status(
    host: str, address: str, context: ssl.SSLContext, deadline: float
) -> int:
    """Return the HTTP status from one address, or raise ``CheckFailure``."""

    def _budget() -> float:
        return max(0.05, min(STEP_TIMEOUT_S, deadline - time.monotonic()))

    step = "connect"
    try:
        with _connect(address, _budget()) as raw:
            step = "tls"
            raw.settimeout(_budget())
            with context.wrap_socket(raw, server_hostname=host) as sock:
                step = "http"
                sock.settimeout(_budget())
                sock.sendall(
                    f"HEAD / HTTP/1.1\r\nHost: {host}\r\nUser-Agent: {USER_AGENT}\r\n"
                    "Accept: */*\r\nConnection: close\r\n\r\n".encode("ascii")
                )
                return _read_status(sock, time.monotonic() + _budget())
    except TimeoutError as exc:
        raise CheckFailure(step, "timeout") from exc
    except ssl.SSLCertVerificationError as exc:
        raise CheckFailure(step, "certificate", exc.verify_message) from exc
    except ConnectionRefusedError as exc:
        raise CheckFailure(step, "refused") from exc
    except OSError as exc:
        if step == "connect" and exc.errno in _UNREACHABLE_ERRNOS:
            reason = "unreachable"
        else:
            reason = "closed" if step == "http" else "error"
        raise CheckFailure(step, reason, exc.strerror or str(exc)) from exc


def check_service(
    name: str,
    host: str,
    *,
    context: ssl.SSLContext | None = None,
    stop: threading.Event | None = None,
) -> dict[str, Any]:
    """Run one check. ``response_ms`` is DNS + connect + TLS + first response.

    Time lost on an address that failed before a working one is not included.
    """
    result: dict[str, Any] = {
        "timestamp": datetime.now(timezone.utc).replace(microsecond=0).isoformat(),
        "name": name,
        "hostname": host,
        "success": False,
        "step": "",
        "reason": "",
        "status_code": None,
        "response_ms": None,
        "error": "",
    }
    started = time.monotonic()
    deadline = started + CHECK_DEADLINE_S
    try:
        addresses = _pick_addresses(resolve_public_addresses(host))
        dns_s = time.monotonic() - started
        context = context or _create_ssl_context()
        failure: CheckFailure | None = None
        for address in addresses:
            if (stop is not None and stop.is_set()) or time.monotonic() >= deadline:
                break
            attempt_started = time.monotonic()
            try:
                status = _request_status(host, address, context, deadline)
            except CheckFailure as exc:
                # A missing route may only mean this host has no IPv6, so any other
                # equally far failure says more about the service.
                if failure is None or (
                    (_STEP_RANK[exc.step], exc.reason != "unreachable")
                    > (_STEP_RANK[failure.step], failure.reason != "unreachable")
                ):
                    failure = exc
                if exc.step == "http":
                    break  # The request was sent; do not repeat it.
                continue
            result["status_code"] = status
            result["response_ms"] = round(
                (dns_s + time.monotonic() - attempt_started) * 1000.0, 1
            )
            if status >= 500:
                raise CheckFailure("http", "server_error", f"HTTP {status}")
            result["success"] = True
            return result
        raise failure or CheckFailure("connect", "timeout")
    except CheckFailure as exc:
        result.update(step=exc.step, reason=exc.reason, error=exc.detail[:240])
    return result


def check_services_once(
    services: Sequence[tuple[str, str]], stop: threading.Event | None = None
) -> list[dict[str, Any]]:
    """Check every service with bounded concurrency; empty once ``stop`` is set."""
    if not services:
        return []
    context = _create_ssl_context()

    def _run(service: tuple[str, str]) -> dict[str, Any] | None:
        if stop is not None and stop.is_set():
            return None
        return check_service(*service, context=context, stop=stop)

    with ThreadPoolExecutor(
        max_workers=min(MAX_CONCURRENT_CHECKS, len(services)),
        thread_name_prefix="service-check",
    ) as pool:
        results = [r for r in pool.map(_run, services) if r is not None]
    return [] if stop is not None and stop.is_set() else results


def _suspended_seconds(wall_before: float, mono_before: float) -> float:
    """Wall-clock time the monotonic clock missed, i.e. time the host slept."""
    return (time.time() - wall_before) - (time.monotonic() - mono_before)


async def _sleep_until_due(
    seconds: float, sleep: Callable[[float], Awaitable[Any]]
) -> bool:
    """Wait for the next sweep. Returns True as soon as a host resume is seen."""
    remaining = seconds
    while remaining > 0:
        wall, mono = time.time(), time.monotonic()
        step = min(SLEEP_SLICE_SECONDS, remaining)
        await sleep(step)
        if _suspended_seconds(wall, mono) > SLEEP_RESUME_JUMP_THRESHOLD_S:
            return True
        remaining -= step
    return False


async def run_service_check_loop(
    db: WatchdogDB,
    services: Sequence[tuple[str, str]],
    interval_seconds: float,
    *,
    on_saved: Callable[[], None] | None = None,
    sleep: Callable[[float], Awaitable[Any]] = asyncio.sleep,
) -> None:
    """Check services forever, discarding sweeps interrupted by host sleep."""
    stop = threading.Event()
    try:
        while True:
            resumed = False
            try:
                wall, mono = time.time(), time.monotonic()
                results = await asyncio.to_thread(check_services_once, services, stop)
                resumed = _suspended_seconds(wall, mono) > SLEEP_RESUME_JUMP_THRESHOLD_S
                if results and not resumed:
                    await asyncio.to_thread(db.insert_service_checks, results)
                    if on_saved is not None:
                        on_saved()
            except Exception:
                logger.debug("Service check iteration failed", exc_info=True)
            if not resumed:
                resumed = await _sleep_until_due(interval_seconds, sleep)
            while resumed:
                logger.info(
                    "Detected host sleep/resume; delaying service checks %.0fs for network settle",
                    SLEEP_RESUME_GRACE_SECONDS,
                )
                # Another suspend during the grace period restarts it.
                resumed = await _sleep_until_due(SLEEP_RESUME_GRACE_SECONDS, sleep)
    finally:
        stop.set()
