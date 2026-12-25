"""Modular SQLite repository package for OpenWrt Watchdog.

Assembles ``WatchdogDB`` from domain mixins while preserving full backwards
compatibility for all ``from app.db import ...`` callers.
"""

from __future__ import annotations

from app.db.alerts import AlertsMixin
from app.db.connection import ConnectionMixin
from app.db.devices import DevicesMixin, _is_device_online
from app.db.dns import DnsMixin
from app.db.dns_hours import DnsHoursMixin
from app.db.log_batches import LogBatchesMixin
from app.db.maintenance import MaintenanceMixin
from app.db.schema import (
    DEFAULT_ALERT_ROLLUP_WINDOW_HOURS,
    DEFAULT_ALERT_ROLLUP_WINDOW_MINUTES,
    DEFAULT_APP_SETTINGS,
    SCHEMA_SQL,
    WIFI_ROAM_DEDUP_WINDOW_SECONDS,
    WIFI_ROAM_FALLBACK_WINDOW_SECONDS,
    WIFI_SIGNAL_CHANGE_THRESHOLD_DBM,
    WIFI_SIGNAL_MIN_INTERVAL_SECONDS,
    WIREGUARD_DAILY_RETENTION_DAYS,
    WIREGUARD_RAW_RETENTION_DAYS,
    SchemaMixin,
    _parse_iso_dt,
    utc_now,
    utc_now_iso,
)
from app.db.sessions import SessionsMixin
from app.db.telemetry import (
    TelemetryMixin,
    _format_roaming_detail,
    _infer_band_from_iface,
)


class WatchdogDB(
    ConnectionMixin,
    SchemaMixin,
    DevicesMixin,
    DnsMixin,
    DnsHoursMixin,
    AlertsMixin,
    TelemetryMixin,
    SessionsMixin,
    MaintenanceMixin,
    LogBatchesMixin,
):
    """Unified SQLite repository combining connection pooling and domain mixins."""


__all__ = [
    "WatchdogDB",
    "ConnectionMixin",
    "SchemaMixin",
    "DevicesMixin",
    "DnsMixin",
    "DnsHoursMixin",
    "AlertsMixin",
    "TelemetryMixin",
    "SessionsMixin",
    "MaintenanceMixin",
    "LogBatchesMixin",
    "DEFAULT_APP_SETTINGS",
    "SCHEMA_SQL",
    "WIREGUARD_RAW_RETENTION_DAYS",
    "WIREGUARD_DAILY_RETENTION_DAYS",
    "DEFAULT_ALERT_ROLLUP_WINDOW_HOURS",
    "DEFAULT_ALERT_ROLLUP_WINDOW_MINUTES",
    "WIFI_SIGNAL_MIN_INTERVAL_SECONDS",
    "WIFI_SIGNAL_CHANGE_THRESHOLD_DBM",
    "WIFI_ROAM_FALLBACK_WINDOW_SECONDS",
    "WIFI_ROAM_DEDUP_WINDOW_SECONDS",
    "utc_now",
    "utc_now_iso",
    "_parse_iso_dt",
    "_is_device_online",
    "_infer_band_from_iface",
    "_format_roaming_detail",
]
