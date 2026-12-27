"""Router snapshots, Ethernet ports, Wi-Fi telemetry/roaming, WireGuard history, and WAN probes/outages."""

from __future__ import annotations

from app.db.router_snapshots import RouterSnapshotsMixin
from app.db.schema import (
    WIFI_ROAM_DEDUP_WINDOW_SECONDS,
    WIFI_ROAM_FALLBACK_WINDOW_SECONDS,
    WIFI_SIGNAL_CHANGE_THRESHOLD_DBM,
    WIFI_SIGNAL_MIN_INTERVAL_SECONDS,
)
from app.db.wan_probes import WanProbesMixin
from app.db.wifi import WifiMixin
from app.db.wifi_roaming import (
    WifiRoamingMixin,
    _format_roaming_detail,
    _infer_band_from_iface,
)
from app.db.wireguard import WireGuardMixin


class TelemetryMixin(
    RouterSnapshotsMixin,
    WifiMixin,
    WifiRoamingMixin,
    WireGuardMixin,
    WanProbesMixin,
):
    """Repository methods for router health, Wi-Fi, WireGuard, and WAN probe/outage telemetry."""


__all__ = [
    "TelemetryMixin",
    "RouterSnapshotsMixin",
    "WifiMixin",
    "WifiRoamingMixin",
    "WireGuardMixin",
    "WanProbesMixin",
    "WIFI_ROAM_DEDUP_WINDOW_SECONDS",
    "WIFI_ROAM_FALLBACK_WINDOW_SECONDS",
    "WIFI_SIGNAL_CHANGE_THRESHOLD_DBM",
    "WIFI_SIGNAL_MIN_INTERVAL_SECONDS",
    "_infer_band_from_iface",
    "_format_roaming_detail",
]
