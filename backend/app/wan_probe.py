"""Lightweight, zero-router-load ThinkPad-side WAN latency and reachability probe.

Uses minimal TCP connect + immediate close (no raw ICMP sockets), compatible with
rootless Podman containers running under ``--cap-drop=ALL``.
"""

from __future__ import annotations

import socket
import time
from collections.abc import Sequence
from datetime import datetime, timezone
from typing import Any

DEFAULT_WAN_PROBE_TARGETS: tuple[tuple[str, int], ...] = (
    ("1.1.1.1", 53),
    ("9.9.9.9", 53),
)


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


def probe_single_target(
    host: str,
    port: int,
    timeout_s: float = 2.0,
) -> dict[str, Any]:
    """Measure TCP handshake latency and reachability for a single host:port target."""
    timestamp = _utc_now_iso()
    target = f"{host}:{port}"
    start = time.perf_counter()
    try:
        with socket.create_connection((host, port), timeout=timeout_s):
            latency_ms = round((time.perf_counter() - start) * 1000.0, 2)
        return {
            "timestamp": timestamp,
            "target": target,
            "success": True,
            "latency_ms": latency_ms,
            "error": "",
        }
    except TimeoutError:
        return {
            "timestamp": timestamp,
            "target": target,
            "success": False,
            "latency_ms": None,
            "error": "timeout",
        }
    except OSError as exc:
        return {
            "timestamp": timestamp,
            "target": target,
            "success": False,
            "latency_ms": None,
            "error": str(exc) or exc.__class__.__name__,
        }


def probe_wan_once(
    targets: Sequence[tuple[str, int]] = DEFAULT_WAN_PROBE_TARGETS,
    timeout_s: float = 2.0,
) -> list[dict[str, Any]]:
    """Run one WAN reachability/latency sweep across the configured TCP targets."""
    return [
        probe_single_target(host, port, timeout_s=timeout_s)
        for host, port in targets
    ]
