"""Shared constants and small utilities for the ingestion package."""

from __future__ import annotations

import re
from datetime import datetime, timezone

MAX_SYSLOG_DATAGRAM_BYTES = 8192
MAX_SYSLOG_LINE_CHARS = 2048
MAC_RE = re.compile(r"^[0-9a-fA-F]{2}(:[0-9a-fA-F]{2}){5}$")
MAC_INLINE_RE = re.compile(r"\b([0-9a-fA-F]{2}(?::[0-9a-fA-F]{2}){5})\b")
_ETH_PORT_NAME_RE = re.compile(r"^[A-Za-z0-9_.:@-]{1,32}$")


def _max_iso_ts(current: str | None, candidate: str | None) -> str | None:
    if not candidate:
        return current
    if not current:
        return candidate
    try:
        c_dt = datetime.fromisoformat(current)
        n_dt = datetime.fromisoformat(candidate)
        if c_dt.tzinfo is None:
            c_dt = c_dt.replace(tzinfo=timezone.utc)
        if n_dt.tzinfo is None:
            n_dt = n_dt.replace(tzinfo=timezone.utc)
        return candidate if n_dt >= c_dt else current
    except ValueError:
        return max(current, candidate)


def _infer_band(
    freq_mhz: int | None = None, channel: int | None = None, iface: str = ""
) -> str:
    if freq_mhz is not None:
        if freq_mhz < 3000:
            return "2.4 GHz"
        if freq_mhz < 5900:
            return "5 GHz"
        return "6 GHz"
    if channel is not None:
        if 1 <= channel <= 14:
            return "2.4 GHz"
        if 32 <= channel <= 177:
            return "5 GHz"
        return "6 GHz"
    low = iface.lower()
    if "6g" in low or "phy2" in low or "wlan2" in low:
        return "6 GHz"
    if "5g" in low or "phy1" in low or "wlan1" in low:
        return "5 GHz"
    if "2g" in low or "phy0" in low or "wlan0" in low:
        return "2.4 GHz"
    return ""
