from __future__ import annotations

import json
import logging
import sqlite3
import threading
import weakref
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Iterator, Sequence

from app.baselines import QuerySpikeBaselineStore
from app.enrichment import classify_wan_exposure

logger = logging.getLogger(__name__)

DEFAULT_APP_SETTINGS: dict[str, Any] = {
    "new_domain_burst_threshold": 10,
    "new_domain_burst_suspicious": 25,
    "query_spike_floor": 60,
    "query_spike_multiplier": 4.0,
    "nxdomain_burst_threshold": 15,
    "servfail_spike_threshold": 10,
    "dns_tunneling_subdomains": 12,
    "dns_tunneling_txt_burst": 20,
    "wifi_auth_failure_threshold": 5,
    "wan_down_consecutive_sweeps": 2,
    "router_high_temp_warn_c": 70.0,
    "router_high_temp_suspicious_c": 80.0,
    "router_min_free_mem_pct": 10.0,
    "router_health_sustained_samples": 2,
    "weak_wifi_signal_dbm": -75,
    "weak_wifi_sustained_samples": 3,
    "learning_mode_hours": 24,
    "alert_rollup_window_hours": 24,
    "alert_auto_expire_hours": 24,
    "doh_canary_alerts_enabled": True,
    "webhook_url": "",
    "webhook_format": "",
    "notify_level": "all",
    "notify_categories": {},
    "notify_rules": {},
    "push_notify_level": "urgent",
}


def utc_now() -> datetime:
    return datetime.now(timezone.utc).replace(microsecond=0)


def utc_now_iso() -> str:
    return utc_now().isoformat()


def _parse_iso_dt(value: str | None) -> datetime | None:
    if not value:
        return None
    try:
        dt = datetime.fromisoformat(value)
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt


def _is_device_online(
    dev: dict[str, Any], wifi_updated_at: str | None, now: datetime
) -> bool:
    lease_exp = str(dev.get("lease_expires_at") or "").strip()
    if lease_exp == "infinite":
        return True
    lease_dt = _parse_iso_dt(lease_exp)
    if lease_dt is not None and lease_dt > now:
        return True

    neigh_dt = _parse_iso_dt(dev.get("last_neighbor_at"))
    if neigh_dt is not None and (now - neigh_dt) <= timedelta(minutes=15):
        return True

    seen_dt = _parse_iso_dt(dev.get("last_seen"))
    if seen_dt is not None and (now - seen_dt) <= timedelta(minutes=15):
        return True

    wifi_dt = _parse_iso_dt(wifi_updated_at)
    if wifi_dt is not None and (now - wifi_dt) <= timedelta(minutes=10):
        return True

    return False


WIREGUARD_RAW_RETENTION_DAYS = 7
WIREGUARD_DAILY_RETENTION_DAYS = 90
DEFAULT_ALERT_ROLLUP_WINDOW_HOURS = 24
DEFAULT_ALERT_ROLLUP_WINDOW_MINUTES = DEFAULT_ALERT_ROLLUP_WINDOW_HOURS * 60
WIFI_SIGNAL_MIN_INTERVAL_SECONDS = 300
WIFI_SIGNAL_CHANGE_THRESHOLD_DBM = 3
WIFI_ROAM_FALLBACK_WINDOW_SECONDS = 1800
WIFI_ROAM_DEDUP_WINDOW_SECONDS = 300


def _infer_band_from_iface(iface: str) -> str:
    low = (iface or "").strip().lower()
    if not low:
        return ""
    if "6g" in low or "phy2" in low or "wlan2" in low:
        return "6 GHz"
    if "5g" in low or "phy1" in low or "wlan1" in low:
        return "5 GHz"
    if "2g" in low or "phy0" in low or "wlan0" in low:
        return "2.4 GHz"
    return ""


def _format_roaming_detail(
    from_iface: str,
    to_iface: str,
    from_band: str,
    to_band: str,
) -> str:
    if from_band and to_band and from_band != to_band:
        if from_iface and to_iface and from_iface != to_iface:
            return f"{from_band} → {to_band} ({from_iface} → {to_iface})"
        return f"{from_band} → {to_band}"
    if from_iface and to_iface and from_iface != to_iface:
        if to_band:
            return f"{from_iface} → {to_iface} ({to_band})"
        return f"{from_iface} → {to_iface}"
    return "AP/band transition"

SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS devices (
    mac TEXT PRIMARY KEY,
    ip TEXT NOT NULL DEFAULT '',
    hostname TEXT NOT NULL DEFAULT '',
    custom_name TEXT NOT NULL DEFAULT '',
    vendor TEXT NOT NULL DEFAULT 'Unknown',
    category TEXT NOT NULL DEFAULT 'guest',
    notes TEXT NOT NULL DEFAULT '',
    can_sleep INTEGER NOT NULL DEFAULT 0,
    first_seen TEXT NOT NULL,
    last_seen TEXT NOT NULL,
    trusted INTEGER NOT NULL DEFAULT 0,
    lease_expires_at TEXT NOT NULL DEFAULT '',
    ipv6 TEXT NOT NULL DEFAULT '',
    wifi_iface TEXT NOT NULL DEFAULT '',
    wifi_ssid TEXT NOT NULL DEFAULT '',
    wifi_signal INTEGER,
    wired_port TEXT NOT NULL DEFAULT '',
    last_neighbor_at TEXT NOT NULL DEFAULT '',
    discovery_source TEXT NOT NULL DEFAULT 'dhcp'
);

CREATE TABLE IF NOT EXISTS device_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    mac TEXT NOT NULL,
    event_type TEXT NOT NULL,
    old_value TEXT NOT NULL DEFAULT '',
    new_value TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS dns_queries (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp TEXT NOT NULL,
    query_id TEXT NOT NULL DEFAULT '',
    client_ip TEXT NOT NULL,
    client_mac TEXT,
    query_type TEXT NOT NULL DEFAULT '',
    domain TEXT NOT NULL,
    action TEXT NOT NULL DEFAULT 'query',
    rcode TEXT NOT NULL DEFAULT '',
    domain_tag TEXT NOT NULL DEFAULT '',
    upstream_or_reply TEXT NOT NULL DEFAULT '',
    raw_line TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS device_domains (
    client_key TEXT NOT NULL,
    domain TEXT NOT NULL,
    first_seen TEXT NOT NULL,
    last_seen TEXT NOT NULL,
    query_count INTEGER NOT NULL DEFAULT 1,
    PRIMARY KEY (client_key, domain)
);

CREATE TABLE IF NOT EXISTS alerts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    created_at TEXT NOT NULL,
    last_seen_at TEXT NOT NULL,
    hit_count INTEGER NOT NULL DEFAULT 1,
    severity TEXT NOT NULL,
    rule_id TEXT NOT NULL,
    title TEXT NOT NULL,
    summary TEXT NOT NULL,
    client_mac TEXT,
    client_ip TEXT,
    evidence_json TEXT NOT NULL DEFAULT '{}',
    status TEXT NOT NULL DEFAULT 'open'
);

CREATE TABLE IF NOT EXISTS mute_rules (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    rule_id TEXT NOT NULL,
    client_mac TEXT NOT NULL DEFAULT '*',
    domain_suffix TEXT NOT NULL DEFAULT '*',
    expires_at TEXT,
    reason TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS router_snapshots (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp TEXT NOT NULL,
    router_name TEXT NOT NULL DEFAULT '',
    openwrt_version TEXT NOT NULL DEFAULT '',
    uptime_seconds INTEGER,
    load_1m REAL,
    load_5m REAL,
    load_15m REAL,
    mem_total_kb INTEGER,
    mem_available_kb INTEGER,
    temp_c REAL,
    wan_up INTEGER,
    wan_ip TEXT NOT NULL DEFAULT '',
    wan_gateway TEXT NOT NULL DEFAULT '',
    wan_proto TEXT NOT NULL DEFAULT '',
    wan_device TEXT NOT NULL DEFAULT '',
    wan_uptime_seconds INTEGER,
    interfaces_json TEXT NOT NULL DEFAULT '[]',
    eth_ports_json TEXT NOT NULL DEFAULT '[]'
);

CREATE TABLE IF NOT EXISTS wifi_clients (
    mac TEXT PRIMARY KEY,
    iface TEXT NOT NULL DEFAULT '',
    ssid TEXT NOT NULL DEFAULT '',
    band TEXT NOT NULL DEFAULT '',
    signal_dbm INTEGER,
    rx_rate_mbps REAL,
    tx_rate_mbps REAL,
    signal_history_json TEXT NOT NULL DEFAULT '[]',
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS wifi_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp TEXT NOT NULL,
    iface TEXT NOT NULL DEFAULT '',
    mac TEXT NOT NULL DEFAULT '',
    event_type TEXT NOT NULL,
    detail TEXT NOT NULL DEFAULT '',
    raw_line TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS wifi_roaming_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp TEXT NOT NULL,
    mac TEXT NOT NULL,
    from_iface TEXT NOT NULL DEFAULT '',
    to_iface TEXT NOT NULL DEFAULT '',
    from_band TEXT NOT NULL DEFAULT '',
    to_band TEXT NOT NULL DEFAULT '',
    from_ssid TEXT NOT NULL DEFAULT '',
    to_ssid TEXT NOT NULL DEFAULT '',
    signal_dbm INTEGER,
    source TEXT NOT NULL DEFAULT 'telemetry',
    detail TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS wifi_signal_history (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    mac TEXT NOT NULL,
    timestamp TEXT NOT NULL,
    iface TEXT NOT NULL DEFAULT '',
    band TEXT NOT NULL DEFAULT '',
    signal_dbm INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS wifi_radios (
    iface TEXT PRIMARY KEY,
    ssid TEXT NOT NULL DEFAULT '',
    band TEXT NOT NULL DEFAULT '',
    channel INTEGER,
    frequency_mhz INTEGER,
    width TEXT NOT NULL DEFAULT '',
    noise_dbm INTEGER,
    tx_power_dbm INTEGER,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS wireguard_peers (
    iface TEXT NOT NULL,
    peer_key TEXT NOT NULL,
    endpoint TEXT NOT NULL DEFAULT '',
    allowed_ips TEXT NOT NULL DEFAULT '',
    latest_handshake INTEGER NOT NULL DEFAULT 0,
    rx_bytes INTEGER NOT NULL DEFAULT 0,
    tx_bytes INTEGER NOT NULL DEFAULT 0,
    updated_at TEXT NOT NULL,
    PRIMARY KEY (iface, peer_key)
);

CREATE TABLE IF NOT EXISTS wireguard_series_raw (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp TEXT NOT NULL,
    iface TEXT NOT NULL,
    peer_key TEXT NOT NULL,
    rx_bytes INTEGER NOT NULL DEFAULT 0,
    tx_bytes INTEGER NOT NULL DEFAULT 0,
    d_rx INTEGER NOT NULL DEFAULT 0,
    d_tx INTEGER NOT NULL DEFAULT 0,
    reset_detected INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS wireguard_series_daily (
    day TEXT NOT NULL,
    iface TEXT NOT NULL,
    peer_key TEXT NOT NULL,
    d_rx INTEGER NOT NULL DEFAULT 0,
    d_tx INTEGER NOT NULL DEFAULT 0,
    sample_count INTEGER NOT NULL DEFAULT 0,
    reset_count INTEGER NOT NULL DEFAULT 0,
    updated_at TEXT NOT NULL,
    PRIMARY KEY (day, iface, peer_key)
);

CREATE TABLE IF NOT EXISTS wan_probes (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp TEXT NOT NULL,
    target TEXT NOT NULL,
    success INTEGER NOT NULL DEFAULT 0,
    latency_ms REAL,
    error TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS wan_outages (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    started_at TEXT NOT NULL,
    ended_at TEXT,
    duration_s INTEGER,
    targets_down TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS app_settings (
    key TEXT PRIMARY KEY,
    value_json TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS query_spike_baselines (
    client_key TEXT PRIMARY KEY,
    slots_json TEXT NOT NULL DEFAULT '{}',
    last_bucket INTEGER NOT NULL DEFAULT 0,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS push_subscriptions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    endpoint TEXT NOT NULL UNIQUE,
    p256dh TEXT NOT NULL,
    auth TEXT NOT NULL,
    user_agent TEXT NOT NULL DEFAULT '',
    label TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    last_success_at TEXT,
    last_error TEXT NOT NULL DEFAULT ''
);

CREATE INDEX IF NOT EXISTS idx_dns_queries_ts ON dns_queries(timestamp DESC);
CREATE INDEX IF NOT EXISTS idx_dns_queries_ip_ts ON dns_queries(client_ip, timestamp DESC);
CREATE INDEX IF NOT EXISTS idx_dns_queries_mac_ts ON dns_queries(client_mac, timestamp DESC);
CREATE INDEX IF NOT EXISTS idx_dns_queries_domain ON dns_queries(domain);
CREATE INDEX IF NOT EXISTS idx_dns_queries_rcode ON dns_queries(rcode, timestamp DESC);
CREATE INDEX IF NOT EXISTS idx_dns_queries_qid_ts ON dns_queries(query_id, timestamp DESC);
CREATE INDEX IF NOT EXISTS idx_device_domains_key_first ON device_domains(client_key, first_seen DESC);
CREATE INDEX IF NOT EXISTS idx_device_events_mac ON device_events(mac, id DESC);
CREATE INDEX IF NOT EXISTS idx_alerts_status_id ON alerts(status, id DESC);
CREATE INDEX IF NOT EXISTS idx_alerts_rule_client ON alerts(rule_id, client_mac, client_ip, last_seen_at DESC);
CREATE INDEX IF NOT EXISTS idx_router_snapshots_ts ON router_snapshots(timestamp DESC);
CREATE INDEX IF NOT EXISTS idx_wifi_events_ts ON wifi_events(timestamp DESC);
CREATE INDEX IF NOT EXISTS idx_wifi_events_type_ts ON wifi_events(event_type, timestamp DESC);
CREATE INDEX IF NOT EXISTS idx_wifi_roaming_ts ON wifi_roaming_events(timestamp DESC);
CREATE INDEX IF NOT EXISTS idx_wifi_roaming_mac_ts ON wifi_roaming_events(mac, timestamp DESC);
CREATE INDEX IF NOT EXISTS idx_wifi_signal_history_ts ON wifi_signal_history(timestamp DESC);
CREATE INDEX IF NOT EXISTS idx_wifi_signal_history_mac_ts ON wifi_signal_history(mac, timestamp DESC);
CREATE INDEX IF NOT EXISTS idx_wan_probes_ts ON wan_probes(timestamp DESC);
CREATE INDEX IF NOT EXISTS idx_wan_outages_started ON wan_outages(started_at DESC);
CREATE INDEX IF NOT EXISTS idx_wan_outages_open ON wan_outages(ended_at);
CREATE INDEX IF NOT EXISTS idx_wg_raw_ts ON wireguard_series_raw(timestamp DESC);
CREATE INDEX IF NOT EXISTS idx_wg_raw_peer_ts ON wireguard_series_raw(iface, peer_key, timestamp DESC);
CREATE INDEX IF NOT EXISTS idx_wg_daily_peer_day ON wireguard_series_daily(iface, peer_key, day DESC);
CREATE INDEX IF NOT EXISTS idx_wg_daily_day ON wireguard_series_daily(day DESC);
"""


class WatchdogDB:
    SQLITE_JOURNAL_SIZE_LIMIT = 16_777_216  # 16 MiB WAL size cap
    SQLITE_CACHE_SIZE_KIB = -8000  # ~8 MB page cache cap
    SQLITE_READ_CACHE_SIZE_KIB = -4000  # ~4 MB page cache cap per reader thread
    VACUUM_MIN_FREELIST_RATIO = 0.25
    VACUUM_MIN_FREELIST_PAGES = 1000

    def __init__(self, db_path: Path | str) -> None:
        raw_path = str(db_path)
        self._is_memory_db = raw_path == ":memory:" or raw_path.startswith(
            "file::memory:"
        )
        self.db_path = db_path if isinstance(db_path, Path) else Path(db_path)
        if not self._is_memory_db:
            self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._read_uri = (
            "" if self._is_memory_db else f"{self.db_path.resolve().as_uri()}?mode=ro"
        )
        self._lock = threading.RLock()
        self._read_conns_lock = threading.Lock()
        self._read_local = threading.local()
        self._read_conns: dict[
            int, tuple[weakref.ref[threading.Thread], sqlite3.Connection]
        ] = {}
        self._closed = False
        self._conn = sqlite3.connect(
            raw_path if self._is_memory_db else str(self.db_path),
            check_same_thread=False,
            isolation_level=None,
            uri=raw_path.startswith("file:"),
        )
        self._conn.row_factory = sqlite3.Row
        with self._lock:
            self._conn.execute("PRAGMA journal_mode=WAL;")
            self._conn.execute("PRAGMA synchronous=NORMAL;")
            self._conn.execute("PRAGMA foreign_keys=ON;")
            self._conn.execute("PRAGMA busy_timeout=5000;")
            self._conn.execute(
                f"PRAGMA journal_size_limit={self.SQLITE_JOURNAL_SIZE_LIMIT};"
            )
            self._conn.execute(f"PRAGMA cache_size={self.SQLITE_CACHE_SIZE_KIB};")
            self._conn.execute("PRAGMA temp_store=MEMORY;")
            self._conn.executescript(SCHEMA_SQL)
            self._run_migrations()
            self._ensure_installed_at()
        self.query_baselines = QuerySpikeBaselineStore(self)

    def _reap_dead_read_conns_locked(self) -> list[sqlite3.Connection]:
        """Detach connections owned by threads that have exited.

        Must be called while holding ``self._read_conns_lock``. Returns the
        detached connections so the caller can close them outside the lock.
        """
        stale_conns: list[sqlite3.Connection] = []
        dead_keys: list[int] = []
        for key, (thread_ref, conn) in self._read_conns.items():
            owner = thread_ref()
            if owner is None or not owner.is_alive():
                dead_keys.append(key)
                stale_conns.append(conn)
        for key in dead_keys:
            self._read_conns.pop(key, None)
        return stale_conns

    def _read_conn(self) -> sqlite3.Connection:
        """Return a thread-local read-only SQLite connection for concurrent WAL reads.

        For ``:memory:`` databases, falls back to ``self._conn`` (callers should
        use ``_read_connection()`` so ``:memory:`` access is serialized under
        ``self._lock``).
        """
        if self._closed:
            raise sqlite3.ProgrammingError("Cannot operate on a closed database.")
        if self._is_memory_db:
            return self._conn

        read_local = self._read_local
        conn: sqlite3.Connection | None = getattr(read_local, "conn", None)
        if conn is not None:
            return conn

        conn = sqlite3.connect(
            self._read_uri,
            uri=True,
            check_same_thread=False,
            isolation_level=None,
        )
        conn.row_factory = sqlite3.Row
        try:
            conn.execute("PRAGMA query_only=ON;")
            conn.execute("PRAGMA busy_timeout=5000;")
            conn.execute(f"PRAGMA cache_size={self.SQLITE_READ_CACHE_SIZE_KIB};")
            conn.execute("PRAGMA temp_store=MEMORY;")
        except Exception:
            conn.close()
            raise

        thread_ref = weakref.ref(threading.current_thread())
        stale_conns: list[sqlite3.Connection] = []
        with self._read_conns_lock:
            if self._closed:
                conn.close()
                raise sqlite3.ProgrammingError("Cannot operate on a closed database.")
            stale_conns = self._reap_dead_read_conns_locked()
            self._read_conns[id(conn)] = (thread_ref, conn)
        for stale in stale_conns:
            try:
                stale.close()
            except sqlite3.Error:
                pass

        read_local.conn = conn
        return conn

    @contextmanager
    def _read_connection(self) -> Iterator[sqlite3.Connection]:
        """Yield a read-only connection without holding ``self._lock`` (except ``:memory:``)."""
        if self._is_memory_db:
            with self._lock:
                if self._closed:
                    raise sqlite3.ProgrammingError(
                        "Cannot operate on a closed database."
                    )
                yield self._conn
            return
        yield self._read_conn()

    def _run_migrations(self) -> None:
        """Backwards-compatible column additions for existing watchdog.db files."""
        migrations = [
            ("devices", "category", "TEXT NOT NULL DEFAULT 'guest'"),
            ("devices", "notes", "TEXT NOT NULL DEFAULT ''"),
            ("devices", "can_sleep", "INTEGER NOT NULL DEFAULT 0"),
            ("devices", "lease_expires_at", "TEXT NOT NULL DEFAULT ''"),
            ("devices", "ipv6", "TEXT NOT NULL DEFAULT ''"),
            ("devices", "wifi_iface", "TEXT NOT NULL DEFAULT ''"),
            ("devices", "wifi_ssid", "TEXT NOT NULL DEFAULT ''"),
            ("devices", "wifi_signal", "INTEGER"),
            ("devices", "wired_port", "TEXT NOT NULL DEFAULT ''"),
            ("devices", "last_neighbor_at", "TEXT NOT NULL DEFAULT ''"),
            ("devices", "discovery_source", "TEXT NOT NULL DEFAULT 'dhcp'"),
            ("dns_queries", "query_id", "TEXT NOT NULL DEFAULT ''"),
            ("dns_queries", "rcode", "TEXT NOT NULL DEFAULT ''"),
            ("dns_queries", "domain_tag", "TEXT NOT NULL DEFAULT ''"),
            ("alerts", "last_seen_at", "TEXT NOT NULL DEFAULT ''"),
            ("alerts", "hit_count", "INTEGER NOT NULL DEFAULT 1"),
            ("wifi_clients", "signal_history_json", "TEXT NOT NULL DEFAULT '[]'"),
            ("router_snapshots", "eth_ports_json", "TEXT NOT NULL DEFAULT '[]'"),
        ]
        for table, col, ddl in migrations:
            cols = {
                r["name"]
                for r in self._conn.execute(f"PRAGMA table_info({table})").fetchall()
            }
            if col not in cols:
                self._conn.execute(f"ALTER TABLE {table} ADD COLUMN {col} {ddl}")
        self._conn.execute(
            "UPDATE alerts SET last_seen_at = created_at WHERE last_seen_at = ''"
        )

    def _ensure_installed_at(self) -> None:
        """Persist ``installed_at`` in ``app_settings`` once on DB initialization.

        Brand-new databases (no devices and no dns_queries yet) record ``now`` so
        first-run learning mode warms up quietly. Upgrading existing databases
        infers ``installed_at`` from the earliest ``devices.first_seen`` or
        ``dns_queries.timestamp`` (or marks learning elapsed if timestamps cannot
        be parsed) so established deployments are not unexpectedly muted.
        """
        existing = self._conn.execute(
            "SELECT value_json FROM app_settings WHERE key = 'installed_at'"
        ).fetchone()
        if existing is not None:
            try:
                parsed = json.loads(existing["value_json"])
                if isinstance(parsed, str) and _parse_iso_dt(parsed) is not None:
                    return
            except json.JSONDecodeError:
                pass

        now = utc_now()
        now_iso = now.isoformat()
        candidates: list[datetime] = []
        has_existing_data = False
        for count_sql, min_sql in (
            (
                "SELECT 1 FROM devices LIMIT 1",
                "SELECT MIN(first_seen) AS ts FROM devices WHERE first_seen != ''",
            ),
            (
                "SELECT 1 FROM dns_queries LIMIT 1",
                "SELECT MIN(timestamp) AS ts FROM dns_queries WHERE timestamp != ''",
            ),
        ):
            if self._conn.execute(count_sql).fetchone() is not None:
                has_existing_data = True
                row = self._conn.execute(min_sql).fetchone()
                if row and row["ts"]:
                    dt = _parse_iso_dt(str(row["ts"]))
                    if dt is not None:
                        candidates.append(
                            dt.astimezone(timezone.utc).replace(microsecond=0)
                        )

        if candidates:
            installed_iso = min(candidates).isoformat()
        elif has_existing_data:
            fallback_hours = int(DEFAULT_APP_SETTINGS["learning_mode_hours"]) + 1
            installed_iso = (now - timedelta(hours=fallback_hours)).isoformat()
        else:
            installed_iso = now_iso

        self._conn.execute(
            """
            INSERT INTO app_settings (key, value_json, updated_at)
            VALUES ('installed_at', ?, ?)
            ON CONFLICT(key) DO UPDATE SET
                value_json = excluded.value_json,
                updated_at = excluded.updated_at
            """,
            (json.dumps(installed_iso), now_iso),
        )

    def get_installed_at(self) -> str:
        with self._read_connection() as conn:
            row = conn.execute(
                "SELECT value_json FROM app_settings WHERE key = 'installed_at'"
            ).fetchone()
            if row is not None:
                try:
                    val = json.loads(row["value_json"])
                    if isinstance(val, str) and _parse_iso_dt(val) is not None:
                        return val
                except json.JSONDecodeError:
                    pass
        with self._lock:
            self._ensure_installed_at()
            row = self._conn.execute(
                "SELECT value_json FROM app_settings WHERE key = 'installed_at'"
            ).fetchone()
            if row is not None:
                try:
                    val = json.loads(row["value_json"])
                    if isinstance(val, str):
                        return val
                except json.JSONDecodeError:
                    pass
            return utc_now_iso()

    def set_installed_at(self, ts_iso: str) -> str:
        dt = _parse_iso_dt(ts_iso)
        if dt is None:
            raise ValueError(f"Invalid ISO timestamp for installed_at: {ts_iso}")
        norm = dt.astimezone(timezone.utc).replace(microsecond=0).isoformat()
        now_iso = utc_now_iso()
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO app_settings (key, value_json, updated_at)
                VALUES ('installed_at', ?, ?)
                ON CONFLICT(key) DO UPDATE SET
                    value_json = excluded.value_json,
                    updated_at = excluded.updated_at
                """,
                (json.dumps(norm), now_iso),
            )
        return norm

    def get_learning_mode_status(
        self,
        *,
        now: datetime | str | None = None,
        settings: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        cfg = settings if settings is not None else self.get_settings()
        try:
            hours = max(
                0,
                int(
                    cfg.get(
                        "learning_mode_hours",
                        DEFAULT_APP_SETTINGS["learning_mode_hours"],
                    )
                ),
            )
        except (TypeError, ValueError):
            hours = int(DEFAULT_APP_SETTINGS["learning_mode_hours"])
        installed_at = self.get_installed_at()
        installed_dt = _parse_iso_dt(installed_at)
        if hours <= 0 or installed_dt is None:
            return {
                "learning_mode_active": False,
                "learning_mode_until": None,
                "installed_at": installed_at,
                "learning_mode_hours": hours,
            }
        until_dt = (
            (installed_dt + timedelta(hours=hours))
            .astimezone(timezone.utc)
            .replace(microsecond=0)
        )
        if isinstance(now, datetime):
            now_dt = now if now.tzinfo is not None else now.replace(tzinfo=timezone.utc)
        elif isinstance(now, str):
            now_dt = _parse_iso_dt(now) or utc_now()
        else:
            now_dt = utc_now()
        active = now_dt < until_dt
        return {
            "learning_mode_active": active,
            "learning_mode_until": until_dt.isoformat() if active else None,
            "installed_at": installed_at,
            "learning_mode_hours": hours,
        }

    def is_learning_mode_active(
        self,
        *,
        now: datetime | str | None = None,
        settings: dict[str, Any] | None = None,
    ) -> bool:
        return bool(
            self.get_learning_mode_status(now=now, settings=settings)[
                "learning_mode_active"
            ]
        )

    def close(self) -> None:
        if not self._closed:
            try:
                self.query_baselines.flush()
            except sqlite3.Error:
                pass
        with self._lock:
            if self._closed:
                return
            self._closed = True
            with self._read_conns_lock:
                read_conns = [conn for _, conn in self._read_conns.values()]
                self._read_conns.clear()
                self._read_local = threading.local()
            for rconn in read_conns:
                try:
                    rconn.close()
                except sqlite3.Error:
                    pass
            self._conn.close()

    def record_device_event(
        self,
        mac: str,
        event_type: str,
        old_value: str = "",
        new_value: str = "",
        created_at: str | None = None,
    ) -> None:
        ts = created_at or utc_now_iso()
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO device_events (mac, event_type, old_value, new_value, created_at)
                VALUES (?, ?, ?, ?, ?)
                """,
                (mac.strip().lower(), event_type, old_value, new_value, ts),
            )

    def upsert_device(
        self,
        mac: str,
        ip: str,
        hostname: str,
        vendor: str,
        *,
        category: str = "guest",
        seen_at: str | None = None,
        lease_expires_at: str | None = None,
        ipv6: str | None = None,
        discovery_source: str | None = None,
        last_neighbor_at: str | None = None,
    ) -> tuple[dict[str, Any], bool]:
        mac_norm = mac.strip().lower()
        ts = seen_at or utc_now_iso()
        clean_host = "" if hostname in ("*", "-", "") else hostname.strip()
        clean_ip = (ip or "").strip()
        clean_ipv6 = (ipv6 or "").strip()
        clean_lease_exp = (lease_expires_at or "").strip()
        clean_neigh_at = (last_neighbor_at or "").strip()
        clean_source = (discovery_source or "").strip().lower()
        with self._lock:
            if clean_ip:
                stale_holders = self._conn.execute(
                    "SELECT mac FROM devices WHERE ip = ? AND mac != ?",
                    (clean_ip, mac_norm),
                ).fetchall()
                for holder in stale_holders:
                    old_mac = str(holder["mac"])
                    self._conn.execute(
                        "UPDATE devices SET ip = '' WHERE mac = ?", (old_mac,)
                    )
                    self.record_device_event(
                        old_mac,
                        "ip_released",
                        clean_ip,
                        f"Reassigned to {mac_norm}",
                        ts,
                    )

            existing = self._conn.execute(
                "SELECT * FROM devices WHERE mac = ?", (mac_norm,)
            ).fetchone()
            if existing is None:
                src = clean_source or "dhcp"
                src_label = "DHCP" if src == "dhcp" else src
                self._conn.execute(
                    """
                    INSERT INTO devices (
                        mac, ip, hostname, custom_name, vendor, category, notes,
                        can_sleep, first_seen, last_seen, trusted,
                        lease_expires_at, ipv6, last_neighbor_at, discovery_source
                    ) VALUES (?, ?, ?, '', ?, ?, '', 0, ?, ?, 0, ?, ?, ?, ?)
                    """,
                    (
                        mac_norm,
                        clean_ip,
                        clean_host,
                        vendor,
                        category,
                        ts,
                        ts,
                        clean_lease_exp,
                        clean_ipv6,
                        clean_neigh_at,
                        src,
                    ),
                )
                self.record_device_event(
                    mac_norm,
                    "joined",
                    "",
                    f"Assigned {clean_ip or clean_ipv6 or 'unknown'} via {src_label}",
                    ts,
                )
                row = self._conn.execute(
                    "SELECT * FROM devices WHERE mac = ?", (mac_norm,)
                ).fetchone()
                return dict(row), True

            if clean_ip and existing["ip"] and clean_ip != existing["ip"]:
                self.record_device_event(
                    mac_norm, "ip_changed", existing["ip"], clean_ip, ts
                )
            if clean_host and existing["hostname"] and clean_host != existing["hostname"]:
                self.record_device_event(
                    mac_norm, "hostname_changed", existing["hostname"], clean_host, ts
                )

            new_host = clean_host or existing["hostname"]
            new_vendor = vendor if vendor != "Unknown" else existing["vendor"]
            new_ip = clean_ip or existing["ip"]
            new_lease_exp = clean_lease_exp or existing["lease_expires_at"]
            new_ipv6 = clean_ipv6 or existing["ipv6"]
            # Prefer non-link-local IPv6 over fe80:: if existing is global/ULA
            if (
                clean_ipv6.lower().startswith("fe80:")
                and existing["ipv6"]
                and not str(existing["ipv6"]).lower().startswith("fe80:")
            ):
                new_ipv6 = existing["ipv6"]
            new_neigh_at = clean_neigh_at or existing["last_neighbor_at"]
            existing_src = existing["discovery_source"] or "dhcp"
            new_src = existing_src
            if clean_source == "dhcp" or not existing["discovery_source"]:
                new_src = clean_source or existing_src
            self._conn.execute(
                """
                UPDATE devices
                SET ip = ?, hostname = ?, vendor = ?, last_seen = ?,
                    lease_expires_at = ?, ipv6 = ?, last_neighbor_at = ?, discovery_source = ?
                WHERE mac = ?
                """,
                (
                    new_ip,
                    new_host,
                    new_vendor,
                    ts,
                    new_lease_exp,
                    new_ipv6,
                    new_neigh_at,
                    new_src,
                    mac_norm,
                ),
            )
            row = self._conn.execute(
                "SELECT * FROM devices WHERE mac = ?", (mac_norm,)
            ).fetchone()
            return dict(row), False

    def resolve_mac_for_ip(self, ip: str) -> str | None:
        if not ip:
            return None
        clean = ip.strip()
        with self._read_connection() as conn:
            row = conn.execute(
                "SELECT mac FROM devices WHERE ip = ? OR ipv6 = ? ORDER BY last_seen DESC LIMIT 1",
                (clean, clean),
            ).fetchone()
            return str(row["mac"]) if row else None

    def resolve_mac_for_hostname(self, hostname: str) -> str | None:
        if not hostname:
            return None
        clean = hostname.strip().lower()
        short = clean.split(".", 1)[0]
        with self._read_connection() as conn:
            row = conn.execute(
                """
                SELECT mac FROM devices
                WHERE LOWER(hostname) = ? OR LOWER(hostname) = ?
                ORDER BY last_seen DESC LIMIT 1
                """,
                (clean, short),
            ).fetchone()
            return str(row["mac"]) if row else None

    def delete_device(self, mac: str) -> bool:
        mac_norm = mac.strip().lower()
        with self._lock:
            self._conn.execute("DELETE FROM wifi_clients WHERE mac = ?", (mac_norm,))
            self._conn.execute(
                "DELETE FROM query_spike_baselines WHERE client_key = ?", (mac_norm,)
            )
            cur = self._conn.execute("DELETE FROM devices WHERE mac = ?", (mac_norm,))
            deleted = cur.rowcount > 0
        self.query_baselines.evict(mac_norm)
        return deleted

    def get_device(self, mac: str) -> dict[str, Any] | None:
        with self._read_connection() as conn:
            row = conn.execute(
                "SELECT * FROM devices WHERE mac = ?", (mac.strip().lower(),)
            ).fetchone()
            return dict(row) if row else None

    def update_device(
        self,
        mac: str,
        *,
        custom_name: str | None = None,
        category: str | None = None,
        notes: str | None = None,
        trusted: bool | None = None,
        can_sleep: bool | None = None,
    ) -> dict[str, Any] | None:
        mac_norm = mac.strip().lower()
        with self._lock:
            existing = self._conn.execute(
                "SELECT * FROM devices WHERE mac = ?", (mac_norm,)
            ).fetchone()
            if existing is None:
                return None
            new_name = (
                existing["custom_name"] if custom_name is None else custom_name.strip()
            )
            new_cat = (
                existing["category"] if category is None else category.strip().lower()
            )
            new_notes = existing["notes"] if notes is None else notes.strip()
            new_trusted = (
                existing["trusted"] if trusted is None else (1 if trusted else 0)
            )
            new_sleep = (
                existing["can_sleep"] if can_sleep is None else (1 if can_sleep else 0)
            )
            self._conn.execute(
                """
                UPDATE devices
                SET custom_name = ?, category = ?, notes = ?, trusted = ?, can_sleep = ?
                WHERE mac = ?
                """,
                (new_name, new_cat, new_notes, new_trusted, new_sleep, mac_norm),
            )
            row = self._conn.execute(
                "SELECT * FROM devices WHERE mac = ?", (mac_norm,)
            ).fetchone()
            return dict(row)

    def insert_dns_query(
        self,
        *,
        timestamp: str,
        query_id: str = "",
        client_ip: str,
        client_mac: str | None,
        query_type: str,
        domain: str,
        action: str,
        rcode: str = "",
        domain_tag: str = "",
        upstream_or_reply: str = "",
        raw_line: str = "",
    ) -> tuple[dict[str, Any], bool]:
        domain_norm = domain.strip().lower().rstrip(".")
        client_key = client_mac or client_ip
        with self._lock:
            cur = self._conn.execute(
                """
                INSERT INTO dns_queries (
                    timestamp, query_id, client_ip, client_mac, query_type, domain,
                    action, rcode, domain_tag, upstream_or_reply, raw_line
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    timestamp,
                    query_id,
                    client_ip,
                    client_mac,
                    query_type,
                    domain_norm,
                    action,
                    rcode,
                    domain_tag,
                    upstream_or_reply,
                    raw_line,
                ),
            )
            row_id = int(cur.lastrowid)

            is_new_domain = False
            if action == "query" and client_key and domain_norm:
                existing = self._conn.execute(
                    "SELECT query_count FROM device_domains WHERE client_key = ? AND domain = ?",
                    (client_key, domain_norm),
                ).fetchone()
                if existing is None:
                    is_new_domain = True
                    self._conn.execute(
                        """
                        INSERT INTO device_domains (client_key, domain, first_seen, last_seen, query_count)
                        VALUES (?, ?, ?, ?, 1)
                        """,
                        (client_key, domain_norm, timestamp, timestamp),
                    )
                else:
                    self._conn.execute(
                        """
                        UPDATE device_domains
                        SET last_seen = ?, query_count = query_count + 1
                        WHERE client_key = ? AND domain = ?
                        """,
                        (timestamp, client_key, domain_norm),
                    )
                if client_mac:
                    self._conn.execute(
                        "UPDATE devices SET last_seen = ? WHERE mac = ?",
                        (timestamp, client_mac),
                    )

            row = self._conn.execute(
                "SELECT * FROM dns_queries WHERE id = ?", (row_id,)
            ).fetchone()
            return dict(row), is_new_domain

    def count_recent_queries(
        self, *, client_mac: str | None, client_ip: str, since_iso: str
    ) -> int:
        with self._read_connection() as conn:
            if client_mac:
                row = conn.execute(
                    """
                    SELECT COUNT(*) AS cnt FROM dns_queries
                    WHERE action = 'query' AND (client_mac = ? OR client_ip = ?) AND timestamp >= ?
                    """,
                    (client_mac, client_ip, since_iso),
                ).fetchone()
            else:
                row = conn.execute(
                    """
                    SELECT COUNT(*) AS cnt FROM dns_queries
                    WHERE action = 'query' AND client_ip = ? AND timestamp >= ?
                    """,
                    (client_ip, since_iso),
                ).fetchone()
            return int(row["cnt"]) if row else 0

    def count_recent_rcode(
        self,
        *,
        rcode: str,
        since_iso: str,
        client_mac: str | None = None,
        client_ip: str | None = None,
    ) -> int:
        with self._read_connection() as conn:
            if client_mac:
                row = conn.execute(
                    """
                    SELECT COUNT(*) AS cnt FROM dns_queries
                    WHERE rcode = ? AND (client_mac = ? OR client_ip = ?) AND timestamp >= ?
                    """,
                    (rcode, client_mac, client_ip or "", since_iso),
                ).fetchone()
            elif client_ip:
                row = conn.execute(
                    """
                    SELECT COUNT(*) AS cnt FROM dns_queries
                    WHERE rcode = ? AND client_ip = ? AND timestamp >= ?
                    """,
                    (rcode, client_ip, since_iso),
                ).fetchone()
            else:
                row = conn.execute(
                    "SELECT COUNT(*) AS cnt FROM dns_queries WHERE rcode = ? AND timestamp >= ?",
                    (rcode, since_iso),
                ).fetchone()
            return int(row["cnt"]) if row else 0

    def get_device_baseline_5m(
        self,
        *,
        client_mac: str | None,
        client_ip: str,
        since_iso: str,
        before_iso: str | None = None,
    ) -> float:
        """Average 5-minute query rate over collector-active 5m buckets in the window.

        Dividing by active collection buckets (instead of raw wall-clock span)
        prevents ThinkPad sleep/offline periods from artificially depressing
        per-device baselines and triggering false ``query_spike`` alerts. Passing
        ``before_iso`` excludes the in-progress spike window from its own baseline.
        """
        upper_clause = " AND timestamp < ?" if before_iso else ""
        upper_params: tuple[Any, ...] = (before_iso,) if before_iso else ()
        with self._read_connection() as conn:
            if client_mac:
                row = conn.execute(
                    f"""
                    SELECT COUNT(*) AS cnt, MIN(timestamp) AS first_ts, MAX(timestamp) AS last_ts
                    FROM dns_queries
                    WHERE action = 'query' AND (client_mac = ? OR client_ip = ?) AND timestamp >= ?{upper_clause}
                    """,
                    (client_mac, client_ip, since_iso, *upper_params),
                ).fetchone()
            else:
                row = conn.execute(
                    f"""
                    SELECT COUNT(*) AS cnt, MIN(timestamp) AS first_ts, MAX(timestamp) AS last_ts
                    FROM dns_queries
                    WHERE action = 'query' AND client_ip = ? AND timestamp >= ?{upper_clause}
                    """,
                    (client_ip, since_iso, *upper_params),
                ).fetchone()
            if not row or not row["first_ts"] or not row["last_ts"]:
                return 0.0
            first_ts = str(row["first_ts"])
            last_ts = str(row["last_ts"])
            active_row = conn.execute(
                """
                SELECT COUNT(*) AS active_buckets FROM (
                    SELECT CAST(strftime('%s', timestamp) AS INTEGER) / 300 AS bucket
                    FROM dns_queries
                    WHERE timestamp >= ? AND timestamp <= ?
                      AND strftime('%s', timestamp) IS NOT NULL
                    UNION
                    SELECT CAST(strftime('%s', timestamp) AS INTEGER) / 300 AS bucket
                    FROM router_snapshots
                    WHERE timestamp >= ? AND timestamp <= ?
                      AND strftime('%s', timestamp) IS NOT NULL
                )
                """,
                (first_ts, last_ts, first_ts, last_ts),
            ).fetchone()
            active_buckets = int(active_row["active_buckets"] or 0) if active_row else 0
            if active_buckets > 0:
                return float(row["cnt"]) / float(active_buckets)
            try:
                t0 = datetime.fromisoformat(first_ts)
                t1 = datetime.fromisoformat(last_ts)
                span_minutes = max((t1 - t0).total_seconds() / 60.0, 5.0)
            except ValueError:
                return 0.0
            buckets = max(span_minutes / 5.0, 1.0)
            return float(row["cnt"]) / buckets

    def get_client_query_bucket_counts(
        self,
        *,
        client_mac: str | None,
        client_ip: str,
        since_iso: str,
        before_iso: str,
        min_bucket: int | None = None,
        max_bucket: int | None = None,
    ) -> dict[int, int]:
        """Return ``{bucket_id: query_count}`` for a client over ``[since_iso, before_iso)``."""
        with self._read_connection() as conn:
            if client_mac:
                rows = conn.execute(
                    """
                    SELECT CAST(strftime('%s', timestamp) AS INTEGER) / 300 AS bucket,
                           COUNT(*) AS cnt
                    FROM dns_queries
                    WHERE action = 'query'
                      AND (client_mac = ? OR client_ip = ?)
                      AND timestamp >= ? AND timestamp < ?
                      AND strftime('%s', timestamp) IS NOT NULL
                    GROUP BY bucket
                    """,
                    (client_mac, client_ip, since_iso, before_iso),
                ).fetchall()
            else:
                rows = conn.execute(
                    """
                    SELECT CAST(strftime('%s', timestamp) AS INTEGER) / 300 AS bucket,
                           COUNT(*) AS cnt
                    FROM dns_queries
                    WHERE action = 'query'
                      AND client_ip = ?
                      AND timestamp >= ? AND timestamp < ?
                      AND strftime('%s', timestamp) IS NOT NULL
                    GROUP BY bucket
                    """,
                    (client_ip, since_iso, before_iso),
                ).fetchall()
        counts: dict[int, int] = {}
        for r in rows:
            if r["bucket"] is None:
                continue
            b = int(r["bucket"])
            if min_bucket is not None and b < min_bucket:
                continue
            if max_bucket is not None and b > max_bucket:
                continue
            counts[b] = int(r["cnt"])
        return counts

    def get_collector_active_buckets(
        self,
        *,
        since_iso: str,
        before_iso: str,
        min_bucket: int | None = None,
        max_bucket: int | None = None,
    ) -> set[int]:
        """Return 5-minute epoch buckets where the collector received router activity."""
        with self._read_connection() as conn:
            rows = conn.execute(
                """
                SELECT CAST(strftime('%s', timestamp) AS INTEGER) / 300 AS bucket
                FROM dns_queries
                WHERE timestamp >= ? AND timestamp < ?
                  AND strftime('%s', timestamp) IS NOT NULL
                UNION
                SELECT CAST(strftime('%s', timestamp) AS INTEGER) / 300 AS bucket
                FROM router_snapshots
                WHERE timestamp >= ? AND timestamp < ?
                  AND strftime('%s', timestamp) IS NOT NULL
                """,
                (since_iso, before_iso, since_iso, before_iso),
            ).fetchall()
        buckets: set[int] = set()
        for r in rows:
            if r["bucket"] is None:
                continue
            b = int(r["bucket"])
            if min_bucket is not None and b < min_bucket:
                continue
            if max_bucket is not None and b > max_bucket:
                continue
            buckets.add(b)
        return buckets

    def load_query_spike_baseline(self, client_key: str) -> dict[str, Any] | None:
        with self._read_connection() as conn:
            row = conn.execute(
                """
                SELECT client_key, slots_json, last_bucket, updated_at
                FROM query_spike_baselines
                WHERE client_key = ?
                """,
                (client_key,),
            ).fetchone()
            return dict(row) if row else None

    def save_query_spike_baselines(
        self, rows: Sequence[tuple[str, str, int]]
    ) -> int:
        """Batch-upsert compact time-of-week baseline rows in one transaction."""
        if not rows:
            return 0
        now_iso = utc_now_iso()
        payload = [
            (str(client_key), str(slots_json), int(last_bucket), now_iso)
            for client_key, slots_json, last_bucket in rows
        ]
        with self._lock:
            self._conn.execute("BEGIN")
            try:
                self._conn.executemany(
                    """
                    INSERT INTO query_spike_baselines (client_key, slots_json, last_bucket, updated_at)
                    VALUES (?, ?, ?, ?)
                    ON CONFLICT(client_key) DO UPDATE SET
                        slots_json = excluded.slots_json,
                        last_bucket = excluded.last_bucket,
                        updated_at = excluded.updated_at
                    """,
                    payload,
                )
                self._conn.execute("COMMIT")
            except Exception:
                self._conn.execute("ROLLBACK")
                raise
        return len(payload)

    def list_query_spike_baselines(self) -> list[dict[str, Any]]:
        with self._read_connection() as conn:
            rows = conn.execute(
                """
                SELECT client_key, slots_json, last_bucket, updated_at
                FROM query_spike_baselines
                ORDER BY client_key ASC
                """
            ).fetchall()
            return [dict(r) for r in rows]

    def get_last_activity_timestamps(self) -> dict[str, str | None]:
        """Return latest stored timestamps for syslog, DHCP leases, and router telemetry."""
        with self._read_connection() as conn:
            dns_ts = conn.execute(
                "SELECT MAX(timestamp) AS ts FROM dns_queries"
            ).fetchone()["ts"]
            wifi_ts = conn.execute(
                "SELECT MAX(timestamp) AS ts FROM wifi_events"
            ).fetchone()["ts"]
            last_syslog = max(
                (t for t in (dns_ts, wifi_ts) if t),
                default=None,
            )
            lease_ts = conn.execute(
                "SELECT MAX(last_seen) AS ts FROM devices WHERE discovery_source = 'dhcp'"
            ).fetchone()["ts"]
            if not lease_ts:
                lease_ts = conn.execute(
                    "SELECT MAX(last_seen) AS ts FROM devices"
                ).fetchone()["ts"]
            tele_ts = conn.execute(
                "SELECT MAX(timestamp) AS ts FROM router_snapshots"
            ).fetchone()["ts"]
        return {
            "last_syslog_at": str(last_syslog) if last_syslog else None,
            "last_lease_sync_at": str(lease_ts) if lease_ts else None,
            "last_telemetry_at": str(tele_ts) if tele_ts else None,
        }

    def get_recent_new_domains(self, client_key: str, since_iso: str) -> list[str]:
        with self._read_connection() as conn:
            rows = conn.execute(
                """
                SELECT domain FROM device_domains
                WHERE client_key = ? AND first_seen >= ?
                ORDER BY first_seen DESC
                """,
                (client_key, since_iso),
            ).fetchall()
            return [str(r["domain"]) for r in rows]

    def get_recent_subdomains(
        self, client_key: str, apex_domain: str, since_iso: str
    ) -> list[str]:
        apex = apex_domain.strip().lower().rstrip(".")
        if not client_key or not apex:
            return []
        with self._read_connection() as conn:
            rows = conn.execute(
                """
                SELECT domain FROM device_domains
                WHERE client_key = ? AND first_seen >= ? AND domain LIKE ?
                ORDER BY first_seen DESC
                """,
                (client_key, since_iso, f"%.{apex}"),
            ).fetchall()
            return [str(r["domain"]) for r in rows]

    def count_recent_subdomains(
        self, client_key: str, apex_domain: str, since_iso: str
    ) -> int:
        apex = apex_domain.strip().lower().rstrip(".")
        if not client_key or not apex:
            return 0
        with self._read_connection() as conn:
            row = conn.execute(
                """
                SELECT COUNT(*) AS cnt FROM device_domains
                WHERE client_key = ? AND first_seen >= ? AND domain LIKE ?
                """,
                (client_key, since_iso, f"%.{apex}"),
            ).fetchone()
            return int(row["cnt"]) if row else 0

    def count_recent_qtype(
        self,
        client_mac: str | None,
        client_ip: str,
        query_type: str | Sequence[str],
        since_iso: str,
    ) -> int:
        if isinstance(query_type, str):
            qtypes = [query_type.strip().upper()]
        else:
            qtypes = [str(q).strip().upper() for q in query_type if str(q).strip()]
        if not qtypes:
            return 0
        placeholders = ",".join("?" for _ in qtypes)
        with self._read_connection() as conn:
            if client_mac:
                row = conn.execute(
                    f"""
                    SELECT COUNT(*) AS cnt FROM dns_queries
                    WHERE action = 'query'
                      AND UPPER(query_type) IN ({placeholders})
                      AND (client_mac = ? OR client_ip = ?)
                      AND timestamp >= ?
                    """,
                    (*qtypes, client_mac, client_ip, since_iso),
                ).fetchone()
            else:
                row = conn.execute(
                    f"""
                    SELECT COUNT(*) AS cnt FROM dns_queries
                    WHERE action = 'query'
                      AND UPPER(query_type) IN ({placeholders})
                      AND client_ip = ?
                      AND timestamp >= ?
                    """,
                    (*qtypes, client_ip, since_iso),
                ).fetchone()
            return int(row["cnt"]) if row else 0

    # --- Mute / Allowlist Rules ---
    def list_mute_rules(self, include_expired: bool = False) -> list[dict[str, Any]]:
        now_iso = utc_now_iso()
        with self._read_connection() as conn:
            if include_expired:
                rows = conn.execute(
                    "SELECT * FROM mute_rules ORDER BY id DESC"
                ).fetchall()
            else:
                rows = conn.execute(
                    """
                    SELECT * FROM mute_rules
                    WHERE expires_at IS NULL OR expires_at > ?
                    ORDER BY id DESC
                    """,
                    (now_iso,),
                ).fetchall()
            return [dict(r) for r in rows]

    def create_mute_rule(
        self,
        *,
        rule_id: str,
        client_mac: str = "*",
        domain_suffix: str = "*",
        expires_hours: int | None = None,
        reason: str = "",
    ) -> dict[str, Any]:
        now = utc_now()
        expires_at = (
            (now + timedelta(hours=expires_hours)).isoformat()
            if expires_hours is not None and expires_hours > 0
            else None
        )
        mac_val = "*" if not client_mac or client_mac == "*" else client_mac.strip().lower()
        dom_val = (
            "*"
            if not domain_suffix or domain_suffix == "*"
            else domain_suffix.strip().lower().lstrip("*.")
        )
        with self._lock:
            cur = self._conn.execute(
                """
                INSERT INTO mute_rules (rule_id, client_mac, domain_suffix, expires_at, reason, created_at)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (rule_id.strip(), mac_val, dom_val, expires_at, reason.strip(), now.isoformat()),
            )
            row = self._conn.execute(
                "SELECT * FROM mute_rules WHERE id = ?", (int(cur.lastrowid),)
            ).fetchone()
            return dict(row)

    def delete_mute_rule(self, mute_id: int) -> bool:
        with self._lock:
            cur = self._conn.execute("DELETE FROM mute_rules WHERE id = ?", (mute_id,))
            return cur.rowcount > 0

    def is_muted(
        self, *, rule_id: str, client_mac: str | None = None, domain: str | None = None
    ) -> bool:
        now_iso = utc_now_iso()
        mac_norm = (client_mac or "").strip().lower()
        dom_norm = (domain or "").strip().lower().rstrip(".")
        with self._read_connection() as conn:
            rows = conn.execute(
                """
                SELECT * FROM mute_rules
                WHERE (rule_id = ? OR rule_id = '*')
                  AND (expires_at IS NULL OR expires_at > ?)
                """,
                (rule_id, now_iso),
            ).fetchall()
            for r in rows:
                mac_ok = r["client_mac"] == "*" or (
                    mac_norm and r["client_mac"] == mac_norm
                )
                dom_suffix = r["domain_suffix"]
                dom_ok = dom_suffix == "*" or (
                    dom_norm
                    and (dom_norm == dom_suffix or dom_norm.endswith("." + dom_suffix))
                )
                if mac_ok and dom_ok:
                    return True
            return False

    # --- Alerts (with Roll-up) ---
    def _configured_rollup_window_minutes(self) -> int:
        """Read configured ``alert_rollup_window_hours`` while holding ``self._lock``."""
        row = self._conn.execute(
            "SELECT value_json FROM app_settings WHERE key = 'alert_rollup_window_hours'"
        ).fetchone()
        if row is not None:
            try:
                hours = int(json.loads(row["value_json"]))
                if hours >= 1:
                    return hours * 60
            except (json.JSONDecodeError, TypeError, ValueError):
                pass
        return DEFAULT_ALERT_ROLLUP_WINDOW_MINUTES

    def create_or_rollup_alert(
        self,
        *,
        severity: str,
        rule_id: str,
        title: str,
        summary: str,
        client_mac: str | None = None,
        client_ip: str | None = None,
        evidence: dict[str, Any] | None = None,
        created_at: str | None = None,
        rollup_window_minutes: int | None = None,
        window_minutes: int | None = None,
    ) -> tuple[dict[str, Any], bool]:
        """Creates a new alert or rolls up into an existing open alert within the window.
        Returns (alert_dict, is_new).
        """
        ts = created_at or utc_now_iso()
        try:
            dt = datetime.fromisoformat(ts)
        except ValueError:
            dt = utc_now()
        evidence_str = json.dumps(evidence or {}, sort_keys=True)

        with self._lock:
            if rollup_window_minutes is not None:
                eff_window_minutes = max(0, int(rollup_window_minutes))
            elif window_minutes is not None:
                eff_window_minutes = max(0, int(window_minutes))
            else:
                eff_window_minutes = self._configured_rollup_window_minutes()
            window_since = (dt - timedelta(minutes=eff_window_minutes)).isoformat()

            if client_mac:
                existing = self._conn.execute(
                    """
                    SELECT * FROM alerts
                    WHERE status = 'open' AND rule_id = ? AND client_mac = ? AND last_seen_at >= ?
                    ORDER BY id DESC LIMIT 1
                    """,
                    (rule_id, client_mac, window_since),
                ).fetchone()
            elif client_ip is not None:
                existing = self._conn.execute(
                    """
                    SELECT * FROM alerts
                    WHERE status = 'open' AND rule_id = ? AND client_ip = ? AND last_seen_at >= ?
                    ORDER BY id DESC LIMIT 1
                    """,
                    (rule_id, client_ip, window_since),
                ).fetchone()
            else:
                existing = self._conn.execute(
                    """
                    SELECT * FROM alerts
                    WHERE status = 'open' AND rule_id = ? AND client_mac IS NULL AND client_ip IS NULL AND last_seen_at >= ?
                    ORDER BY id DESC LIMIT 1
                    """,
                    (rule_id, window_since),
                ).fetchone()

            if existing is not None:
                try:
                    prev_evidence = json.loads(existing["evidence_json"] or "{}")
                except json.JSONDecodeError:
                    prev_evidence = {}
                if not isinstance(prev_evidence, dict):
                    prev_evidence = {}

                seen_domains: list[str] = []
                for cand in prev_evidence.get("seen_domains") or []:
                    if isinstance(cand, str) and cand and cand not in seen_domains:
                        seen_domains.append(cand)
                for key in ("first_domain", "domain", "latest_domain"):
                    val = prev_evidence.get(key)
                    if isinstance(val, str) and val and val not in seen_domains:
                        seen_domains.append(val)

                new_ev = dict(evidence or {})
                has_unseen_domain = False
                for key in ("domain", "latest_domain"):
                    val = new_ev.get(key)
                    if isinstance(val, str) and val and val not in seen_domains:
                        has_unseen_domain = True
                        if len(seen_domains) < 25:
                            seen_domains.append(val)

                if seen_domains:
                    new_ev["seen_domains"] = seen_domains
                    new_ev.setdefault("first_domain", seen_domains[0])

                sev_rank = {"normal": 0, "worth_a_look": 1, "suspicious": 2}
                prev_severity = str(existing["severity"])
                merged_severity = (
                    severity
                    if sev_rank.get(severity, 0) > sev_rank.get(prev_severity, 0)
                    else prev_severity
                )
                escalated = sev_rank.get(merged_severity, 0) > sev_rank.get(
                    prev_severity, 0
                )
                merged_title = title if escalated else existing["title"]
                merged_evidence_str = json.dumps(new_ev, sort_keys=True)

                self._conn.execute(
                    """
                    UPDATE alerts
                    SET hit_count = hit_count + 1,
                        last_seen_at = ?,
                        severity = ?,
                        title = ?,
                        summary = ?,
                        evidence_json = ?
                    WHERE id = ?
                    """,
                    (
                        ts,
                        merged_severity,
                        merged_title,
                        summary,
                        merged_evidence_str,
                        existing["id"],
                    ),
                )
                row = self._conn.execute(
                    "SELECT * FROM alerts WHERE id = ?", (existing["id"],)
                ).fetchone()
                should_notify = (
                    (rule_id == "suspicious_domain" and has_unseen_domain)
                    or (escalated and merged_severity == "suspicious")
                )
                return self._hydrate_alert(row), should_notify

            cur = self._conn.execute(
                """
                INSERT INTO alerts (
                    created_at, last_seen_at, hit_count, severity, rule_id,
                    title, summary, client_mac, client_ip, evidence_json, status
                ) VALUES (?, ?, 1, ?, ?, ?, ?, ?, ?, ?, 'open')
                """,
                (
                    ts,
                    ts,
                    severity,
                    rule_id,
                    title,
                    summary,
                    client_mac,
                    client_ip,
                    evidence_str,
                ),
            )
            row = self._conn.execute(
                "SELECT * FROM alerts WHERE id = ?", (int(cur.lastrowid),)
            ).fetchone()
            return self._hydrate_alert(row), True

    @staticmethod
    def _hydrate_alert(row: sqlite3.Row) -> dict[str, Any]:
        d = dict(row)
        try:
            d["evidence"] = json.loads(d.get("evidence_json") or "{}")
        except json.JSONDecodeError:
            d["evidence"] = {}
        return d

    def get_alert(self, alert_id: int) -> dict[str, Any] | None:
        with self._read_connection() as conn:
            row = conn.execute(
                "SELECT * FROM alerts WHERE id = ?", (alert_id,)
            ).fetchone()
            return self._hydrate_alert(row) if row else None

    def get_latest_alert_for_rule(
        self,
        *,
        rule_id: str,
        client_mac: str | None = None,
        client_ip: str | None = None,
        since_iso: str | None = None,
        time_column: str = "created_at",
    ) -> dict[str, Any] | None:
        col = "last_seen_at" if time_column == "last_seen_at" else "created_at"
        clauses = ["rule_id = ?"]
        params: list[Any] = [rule_id]
        if client_mac:
            clauses.append("client_mac = ?")
            params.append(client_mac.strip().lower())
        elif client_ip:
            clauses.append("client_ip = ?")
            params.append(client_ip)
        if since_iso:
            clauses.append(f"{col} >= ?")
            params.append(since_iso)
        where = " AND ".join(clauses)
        with self._read_connection() as conn:
            row = conn.execute(
                f"SELECT * FROM alerts WHERE {where} ORDER BY {col} DESC, id DESC LIMIT 1",
                params,
            ).fetchone()
            return self._hydrate_alert(row) if row else None

    def list_alerts(
        self,
        *,
        status: str | None = None,
        severity: str | None = None,
        client_mac: str | None = None,
        limit: int = 100,
    ) -> list[dict[str, Any]]:
        clauses: list[str] = []
        params: list[Any] = []
        if status and status != "all":
            clauses.append("status = ?")
            params.append(status)
        if severity and severity != "all":
            clauses.append("severity = ?")
            params.append(severity)
        if client_mac:
            clauses.append("client_mac = ?")
            params.append(client_mac.strip().lower())
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        params.append(limit)
        with self._read_connection() as conn:
            rows = conn.execute(
                f"SELECT * FROM alerts {where} ORDER BY last_seen_at DESC, id DESC LIMIT ?",
                params,
            ).fetchall()
            return [self._hydrate_alert(r) for r in rows]

    def set_alert_status(self, alert_id: int, status: str) -> dict[str, Any] | None:
        with self._lock:
            self._conn.execute(
                "UPDATE alerts SET status = ? WHERE id = ?", (status, alert_id)
            )
            row = self._conn.execute(
                "SELECT * FROM alerts WHERE id = ?", (alert_id,)
            ).fetchone()
            return self._hydrate_alert(row) if row else None

    def ack_all_alerts(
        self,
        severity: str | None = None,
        *,
        rule_id: str | None = None,
        client_mac: str | None = None,
        older_than_hours: float | None = None,
    ) -> int:
        clauses: list[str] = ["status = 'open'"]
        params: list[Any] = []
        if severity:
            sev = severity.strip().lower()
            if sev and sev != "all":
                clauses.append("severity = ?")
                params.append(sev)
        if rule_id:
            rid = rule_id.strip()
            if rid:
                clauses.append("rule_id = ?")
                params.append(rid)
        if client_mac:
            mac = client_mac.strip().lower()
            if mac:
                clauses.append("LOWER(client_mac) = ?")
                params.append(mac)
        if older_than_hours is not None:
            hours = float(older_than_hours)
            if hours <= 0:
                raise ValueError("older_than_hours must be greater than 0")
            cutoff_iso = (utc_now() - timedelta(hours=hours)).isoformat()
            clauses.append(
                "julianday(COALESCE(NULLIF(last_seen_at, ''), created_at)) < julianday(?)"
            )
            params.append(cutoff_iso)
        where = " AND ".join(clauses)
        with self._lock:
            cur = self._conn.execute(
                f"UPDATE alerts SET status = 'acknowledged' WHERE {where}",
                params,
            )
            return int(cur.rowcount)

    # --- Devices & Details ---
    def _get_wired_port_counts_locked(
        self, conn: sqlite3.Connection | None = None
    ) -> dict[str, int]:
        active_conn = conn if conn is not None else self._conn
        rows = active_conn.execute(
            """
            SELECT wired_port, COUNT(*) AS cnt
            FROM devices
            WHERE wired_port != ''
              AND wifi_iface = ''
              AND wifi_signal IS NULL
              AND mac NOT IN (SELECT mac FROM wifi_clients)
            GROUP BY wired_port
            """
        ).fetchall()
        return {str(r["wired_port"]): int(r["cnt"]) for r in rows}

    @staticmethod
    def _apply_wired_port_fields(
        dev: dict[str, Any],
        *,
        is_wifi: bool,
        port_counts: dict[str, int],
    ) -> None:
        if is_wifi:
            dev["wired_port"] = ""
            dev["wired_port_device_count"] = 0
            dev["wired_port_is_switch"] = False
            return
        port = str(dev.get("wired_port") or "").strip()
        if port:
            cnt = max(1, int(port_counts.get(port, 1)))
            dev["wired_port"] = port
            dev["wired_port_device_count"] = cnt
            dev["wired_port_is_switch"] = cnt > 1
        else:
            dev["wired_port"] = ""
            dev["wired_port_device_count"] = 0
            dev["wired_port_is_switch"] = False

    def list_devices(self, category: str | None = None) -> list[dict[str, Any]]:
        now = utc_now()
        since_24h = (now - timedelta(hours=24)).isoformat()
        where = ""
        params: list[Any] = [since_24h, since_24h, since_24h]
        if category and category != "all":
            where = "WHERE d.category = ?"
            params.append(category.strip().lower())
        with self._read_connection() as conn:
            port_counts = self._get_wired_port_counts_locked(conn)
            rows = conn.execute(
                f"""
                SELECT
                    d.*,
                    w.band AS wifi_band,
                    w.rx_rate_mbps AS wifi_rx_rate_mbps,
                    w.tx_rate_mbps AS wifi_tx_rate_mbps,
                    w.updated_at AS _wifi_updated_at,
                    (
                        SELECT COUNT(*) FROM dns_queries q
                        WHERE q.action = 'query'
                          AND (q.client_mac = d.mac OR (q.client_mac IS NULL AND q.client_ip = d.ip))
                          AND q.timestamp >= ?
                    ) AS queries_24h,
                    (
                        SELECT COUNT(*) FROM dns_queries q
                        WHERE q.rcode = 'NXDOMAIN'
                          AND (q.client_mac = d.mac OR (q.client_mac IS NULL AND q.client_ip = d.ip))
                          AND q.timestamp >= ?
                    ) AS nxdomain_24h,
                    (
                        SELECT COUNT(*) FROM device_domains dd
                        WHERE dd.client_key = d.mac AND dd.first_seen >= ?
                    ) AS new_domains_24h,
                    (
                        SELECT COUNT(*) FROM alerts a
                        WHERE a.client_mac = d.mac AND a.status = 'open'
                    ) AS open_alerts
                FROM devices d
                LEFT JOIN wifi_clients w ON w.mac = d.mac
                {where}
                ORDER BY open_alerts DESC, queries_24h DESC, d.last_seen DESC
                """,
                params,
            ).fetchall()
            result: list[dict[str, Any]] = []
            for r in rows:
                d = dict(r)
                wifi_ts = d.pop("_wifi_updated_at", None)
                d["is_online"] = _is_device_online(d, wifi_ts, now)
                is_wifi = bool(
                    d.get("wifi_iface") or d.get("wifi_signal") is not None or wifi_ts
                )
                self._apply_wired_port_fields(
                    d, is_wifi=is_wifi, port_counts=port_counts
                )
                result.append(d)
            return result

    def get_device_detail(self, mac: str) -> dict[str, Any] | None:
        mac_norm = mac.strip().lower()
        now = utc_now()
        since_24h = (now - timedelta(hours=24)).isoformat()
        with self._read_connection() as conn:
            port_counts = self._get_wired_port_counts_locked(conn)
            dev_row = conn.execute(
                """
                SELECT
                    d.*,
                    w.band AS wifi_band,
                    w.rx_rate_mbps AS wifi_rx_rate_mbps,
                    w.tx_rate_mbps AS wifi_tx_rate_mbps,
                    w.updated_at AS _wifi_updated_at
                FROM devices d
                LEFT JOIN wifi_clients w ON w.mac = d.mac
                WHERE d.mac = ?
                """,
                (mac_norm,),
            ).fetchone()
            if dev_row is None:
                return None
            dev = dict(dev_row)
            wifi_ts = dev.pop("_wifi_updated_at", None)
            dev["is_online"] = _is_device_online(dev, wifi_ts, now)
            is_wifi = bool(
                dev.get("wifi_iface") or dev.get("wifi_signal") is not None or wifi_ts
            )
            self._apply_wired_port_fields(
                dev, is_wifi=is_wifi, port_counts=port_counts
            )
            ip = dev["ip"]

            top_domains = [
                dict(r)
                for r in conn.execute(
                    """
                    SELECT domain, COUNT(*) AS hits, MAX(timestamp) AS last_seen
                    FROM dns_queries
                    WHERE action = 'query'
                      AND (client_mac = ? OR (client_mac IS NULL AND client_ip = ?))
                      AND timestamp >= ?
                    GROUP BY domain
                    ORDER BY hits DESC
                    LIMIT 25
                    """,
                    (mac_norm, ip, since_24h),
                ).fetchall()
            ]
            new_domains = [
                dict(r)
                for r in conn.execute(
                    """
                    SELECT domain, query_count, first_seen, last_seen
                    FROM device_domains
                    WHERE client_key = ? AND first_seen >= ?
                    ORDER BY first_seen DESC
                    LIMIT 30
                    """,
                    (mac_norm, since_24h),
                ).fetchall()
            ]
            recent_queries = [
                dict(r)
                for r in conn.execute(
                    """
                    SELECT * FROM dns_queries
                    WHERE client_mac = ? OR (client_mac IS NULL AND client_ip = ?)
                    ORDER BY id DESC
                    LIMIT 60
                    """,
                    (mac_norm, ip),
                ).fetchall()
            ]
            events = [
                dict(r)
                for r in conn.execute(
                    "SELECT * FROM device_events WHERE mac = ? ORDER BY id DESC LIMIT 20",
                    (mac_norm,),
                ).fetchall()
            ]
            alerts = self.list_alerts(client_mac=mac_norm, limit=25)
            wifi_signal_history = self.get_wifi_signal_history(
                mac_norm, hours=24, limit=120
            )
            wifi_roaming_events = self.list_wifi_roaming_events(
                mac=mac_norm, limit=30
            )
            return {
                "device": dev,
                "top_domains_24h": top_domains,
                "new_domains_24h": new_domains,
                "recent_queries": recent_queries,
                "events": events,
                "alerts": alerts,
                "wifi_signal_history": wifi_signal_history,
                "wifi_roaming_events": wifi_roaming_events,
            }

    # --- Logs, Timeline & Overview ---
    def get_dns_log(self, log_id: int) -> dict[str, Any] | None:
        with self._read_connection() as conn:
            row = conn.execute(
                "SELECT * FROM dns_queries WHERE id = ?", (log_id,)
            ).fetchone()
            return dict(row) if row else None

    @staticmethod
    def _build_dns_log_where(
        *,
        search: str | None = None,
        client_ip: str | None = None,
        client_mac: str | None = None,
        outcome: str | None = None,
        tag: str | None = None,
        since: str | None = None,
        until: str | None = None,
    ) -> tuple[str, list[Any]]:
        clauses: list[str] = []
        params: list[Any] = []
        if search:
            clauses.append("(domain LIKE ? OR client_ip LIKE ? OR raw_line LIKE ?)")
            like = f"%{search.strip()}%"
            params.extend([like, like, like])
        if client_ip:
            clauses.append("client_ip = ?")
            params.append(client_ip.strip())
        if client_mac:
            clauses.append("client_mac = ?")
            params.append(client_mac.strip().lower())
        if outcome:
            out_norm = outcome.strip().lower()
            if out_norm in ("nxdomain", "servfail", "refused"):
                clauses.append("UPPER(rcode) = ?")
                params.append(out_norm.upper())
            elif out_norm == "blocked":
                clauses.append("(action = 'blocked' OR rcode = 'BLOCKED')")
            else:
                clauses.append("action = ?")
                params.append(out_norm)
        if tag:
            clauses.append("domain_tag = ?")
            params.append(tag.strip())
        if since:
            clauses.append("timestamp >= ?")
            params.append(since)
        if until:
            clauses.append("timestamp <= ?")
            params.append(until)
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        return where, params

    def list_dns_logs(
        self,
        *,
        search: str | None = None,
        client_ip: str | None = None,
        client_mac: str | None = None,
        outcome: str | None = None,
        tag: str | None = None,
        since: str | None = None,
        until: str | None = None,
        limit: int = 100,
    ) -> list[dict[str, Any]]:
        where, params = self._build_dns_log_where(
            search=search,
            client_ip=client_ip,
            client_mac=client_mac,
            outcome=outcome,
            tag=tag,
            since=since,
            until=until,
        )
        params.append(limit)
        with self._read_connection() as conn:
            rows = conn.execute(
                f"SELECT * FROM dns_queries {where} ORDER BY id DESC LIMIT ?",
                params,
            ).fetchall()
            return [dict(r) for r in rows]

    @staticmethod
    def _correlate_dns_rows(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
        """Group rows sharing non-empty (query_id, domain) in a window into single transactions."""
        groups: dict[tuple[Any, ...], list[dict[str, Any]]] = {}
        order: list[tuple[Any, ...]] = []
        for row in rows:
            qid = str(row.get("query_id") or "").strip()
            dom = str(row.get("domain") or "").strip()
            ts_hour = str(row.get("timestamp") or "")[:13]
            if qid and dom:
                key: tuple[Any, ...] = ("qid", qid, dom, ts_hour)
            else:
                key = ("row", row["id"])
            if key not in groups:
                groups[key] = []
                order.append(key)
            groups[key].append(row)

        rcode_priority = {
            "BLOCKED": 6,
            "SERVFAIL": 5,
            "REFUSED": 4,
            "NXDOMAIN": 3,
            "NODATA": 2,
            "NOERROR": 1,
        }
        result: list[dict[str, Any]] = []
        for key in order:
            grp = list(reversed(groups[key]))  # chronological (id ASC)
            base = next((r for r in grp if r.get("action") == "query"), grp[0])
            newest = grp[-1]

            query_type = next(
                (str(r["query_type"]) for r in grp if r.get("query_type")), ""
            )
            client_ip = next(
                (str(r["client_ip"]) for r in grp if r.get("client_ip")), ""
            )
            client_mac = next(
                (r["client_mac"] for r in grp if r.get("client_mac")), None
            )
            domain_tag = next(
                (str(r["domain_tag"]) for r in grp if r.get("domain_tag")), ""
            )
            upstream = next(
                (
                    str(r["upstream_or_reply"])
                    for r in grp
                    if r.get("action") == "forwarded" and r.get("upstream_or_reply")
                ),
                "",
            )
            reply = next(
                (
                    str(r["upstream_or_reply"])
                    for r in reversed(grp)
                    if r.get("action") in ("blocked", "reply", "cached")
                    and r.get("upstream_or_reply")
                ),
                "",
            )
            best_rcode = ""
            best_rank = 0
            actions = set()
            for r in grp:
                act = str(r.get("action") or "").lower()
                if act:
                    actions.add(act)
                rc = str(r.get("rcode") or "").upper()
                if rcode_priority.get(rc, 0) > best_rank:
                    best_rank = rcode_priority[rc]
                    best_rcode = rc

            if best_rcode == "BLOCKED" or "blocked" in actions:
                outcome = "BLOCKED"
                eff_action = "blocked"
            elif best_rcode in ("NXDOMAIN", "SERVFAIL", "REFUSED"):
                outcome = best_rcode
                eff_action = "reply"
            elif "cached" in actions:
                outcome = "Cached"
                eff_action = "cached"
            elif "forwarded" in actions:
                outcome = "Forwarded"
                eff_action = "forwarded"
            elif "reply" in actions:
                outcome = "Reply"
                eff_action = "reply"
            else:
                outcome = "Query"
                eff_action = str(base.get("action") or "query")

            merged = {
                "id": newest["id"],
                "timestamp": base["timestamp"],
                "query_id": base.get("query_id") or "",
                "client_ip": client_ip,
                "client_mac": client_mac,
                "query_type": query_type,
                "domain": base["domain"],
                "action": eff_action,
                "rcode": best_rcode,
                "domain_tag": domain_tag,
                "upstream_or_reply": reply or upstream,
                "raw_line": base.get("raw_line") or newest.get("raw_line") or "",
                "upstream": upstream,
                "reply": reply,
                "outcome": outcome,
                "event_count": len(grp),
            }
            result.append(merged)
        return result

    def list_dns_logs_paged(
        self,
        *,
        search: str | None = None,
        client_ip: str | None = None,
        client_mac: str | None = None,
        outcome: str | None = None,
        tag: str | None = None,
        since: str | None = None,
        until: str | None = None,
        limit: int = 100,
        offset: int = 0,
        grouped: bool = False,
    ) -> dict[str, Any]:
        where, params = self._build_dns_log_where(
            search=search,
            client_ip=client_ip,
            client_mac=client_mac,
            outcome=outcome,
            tag=tag,
            since=since,
            until=until,
        )
        with self._read_connection() as conn:
            if not grouped:
                total = int(
                    conn.execute(
                        f"SELECT COUNT(*) FROM dns_queries {where}", params
                    ).fetchone()[0]
                )
                rows = conn.execute(
                    f"SELECT * FROM dns_queries {where} ORDER BY id DESC LIMIT ? OFFSET ?",
                    [*params, limit, offset],
                ).fetchall()
                return {
                    "items": [dict(r) for r in rows],
                    "total": total,
                    "limit": limit,
                    "offset": offset,
                    "grouped": False,
                }

            total = int(
                conn.execute(
                    f"""
                    SELECT COUNT(*) FROM (
                        SELECT 1 FROM dns_queries {where}
                        GROUP BY CASE
                            WHEN query_id != '' THEN query_id || '|' || domain || '|' || substr(timestamp, 1, 13)
                            ELSE CAST(id AS TEXT)
                        END
                    )
                    """,
                    params,
                ).fetchone()[0]
            )
            fetch_limit = min(max((offset + limit) * 4, 400), 6000)
            rows = conn.execute(
                f"SELECT * FROM dns_queries {where} ORDER BY id DESC LIMIT ?",
                [*params, fetch_limit],
            ).fetchall()
            correlated = self._correlate_dns_rows([dict(r) for r in rows])
            page = correlated[offset : offset + limit]
            return {
                "items": page,
                "total": total,
                "limit": limit,
                "offset": offset,
                "grouped": True,
            }

    def get_timeline(self, range_key: str = "24h") -> list[dict[str, Any]]:
        now = utc_now()
        if range_key == "1h":
            total_minutes = 60
            label_fmt = "%H:%M"
        elif range_key == "7d":
            total_minutes = 7 * 24 * 60
            label_fmt = "%a %H:%M"
        else:
            total_minutes = 24 * 60
            label_fmt = "%H:%M"

        bucket_count = 12
        step = timedelta(minutes=total_minutes / bucket_count)
        start = now - timedelta(minutes=total_minutes)
        buckets: list[dict[str, Any]] = []
        query_only_counts: list[int] = [0] * bucket_count
        for idx in range(bucket_count):
            b_start = start + step * idx
            b_end = start + step * (idx + 1)
            buckets.append(
                {
                    "label": b_start.strftime(label_fmt),
                    "since": b_start.isoformat(),
                    "until": b_end.isoformat(),
                    "forwarded": 0,
                    "cached": 0,
                    "blocked": 0,
                    "error": 0,
                    "collector_online": False,
                }
            )

        start_epoch = start.timestamp()
        bucket_secs = (total_minutes * 60.0) / bucket_count

        with self._read_connection() as conn:
            rows = conn.execute(
                """
                SELECT
                    CAST((CAST(strftime('%s', timestamp) AS REAL) - ?) / ? AS INTEGER) AS bucket_idx,
                    SUM(
                        CASE
                            WHEN UPPER(rcode) IN ('NXDOMAIN', 'SERVFAIL', 'REFUSED') THEN 1
                            ELSE 0
                        END
                    ) AS error_cnt,
                    SUM(
                        CASE
                            WHEN UPPER(rcode) NOT IN ('NXDOMAIN', 'SERVFAIL', 'REFUSED')
                                 AND (LOWER(action) = 'blocked' OR UPPER(rcode) = 'BLOCKED')
                            THEN 1
                            ELSE 0
                        END
                    ) AS blocked_cnt,
                    SUM(
                        CASE
                            WHEN UPPER(rcode) NOT IN ('NXDOMAIN', 'SERVFAIL', 'REFUSED')
                                 AND NOT (LOWER(action) = 'blocked' OR UPPER(rcode) = 'BLOCKED')
                                 AND LOWER(action) = 'cached'
                            THEN 1
                            ELSE 0
                        END
                    ) AS cached_cnt,
                    SUM(
                        CASE
                            WHEN UPPER(rcode) NOT IN ('NXDOMAIN', 'SERVFAIL', 'REFUSED')
                                 AND NOT (LOWER(action) = 'blocked' OR UPPER(rcode) = 'BLOCKED')
                                 AND LOWER(action) = 'forwarded'
                            THEN 1
                            ELSE 0
                        END
                    ) AS forwarded_cnt,
                    SUM(
                        CASE
                            WHEN LOWER(action) = 'query' THEN 1
                            ELSE 0
                        END
                    ) AS query_cnt,
                    COUNT(*) AS total_cnt
                FROM dns_queries
                WHERE timestamp >= ?
                  AND strftime('%s', timestamp) IS NOT NULL
                GROUP BY bucket_idx
                """,
                (start_epoch, bucket_secs, start.isoformat()),
            ).fetchall()
            online_rows = conn.execute(
                """
                SELECT DISTINCT bucket_idx FROM (
                    SELECT CAST((CAST(strftime('%s', timestamp) AS REAL) - ?) / ? AS INTEGER) AS bucket_idx
                    FROM router_snapshots
                    WHERE timestamp >= ?
                      AND strftime('%s', timestamp) IS NOT NULL
                    UNION
                    SELECT CAST((CAST(strftime('%s', timestamp) AS REAL) - ?) / ? AS INTEGER) AS bucket_idx
                    FROM wan_probes
                    WHERE timestamp >= ?
                      AND strftime('%s', timestamp) IS NOT NULL
                )
                """,
                (
                    start_epoch,
                    bucket_secs,
                    start.isoformat(),
                    start_epoch,
                    bucket_secs,
                    start.isoformat(),
                ),
            ).fetchall()

        for r in rows:
            raw_idx = r["bucket_idx"]
            if raw_idx is None or int(raw_idx) < 0:
                continue
            idx = min(int(raw_idx), bucket_count - 1)
            buckets[idx]["error"] += int(r["error_cnt"] or 0)
            buckets[idx]["blocked"] += int(r["blocked_cnt"] or 0)
            buckets[idx]["cached"] += int(r["cached_cnt"] or 0)
            buckets[idx]["forwarded"] += int(r["forwarded_cnt"] or 0)
            query_only_counts[idx] += int(r["query_cnt"] or 0)
            if int(r["total_cnt"] or 0) > 0:
                buckets[idx]["collector_online"] = True

        for r in online_rows:
            raw_idx = r["bucket_idx"]
            if raw_idx is None or int(raw_idx) < 0:
                continue
            idx = min(int(raw_idx), bucket_count - 1)
            buckets[idx]["collector_online"] = True

        # Fallback for standard (non-extra) syslog where only `query` lines arrive
        for idx, bucket in enumerate(buckets):
            outcomes = (
                bucket["forwarded"]
                + bucket["cached"]
                + bucket["blocked"]
                + bucket["error"]
            )
            if outcomes == 0 and query_only_counts[idx] > 0:
                bucket["forwarded"] = query_only_counts[idx]
        return buckets

    def get_overview(self) -> dict[str, Any]:
        now = utc_now()
        since_24h = (now - timedelta(hours=24)).isoformat()
        active_alert_window_hours = 6
        active_alert_cutoff = now - timedelta(hours=active_alert_window_hours)
        infra_alert_rules = {
            "wan_down",
            "router_high_temp",
            "router_high_memory",
            "servfail_spike",
        }
        with self._read_connection() as conn:
            dev_rows = conn.execute(
                """
                SELECT d.lease_expires_at, d.last_neighbor_at, d.last_seen,
                       w.updated_at AS _wifi_updated_at
                FROM devices d
                LEFT JOIN wifi_clients w ON w.mac = d.mac
                """
            ).fetchall()
            device_count = len(dev_rows)
            online_device_count = sum(
                1
                for r in dev_rows
                if _is_device_online(dict(r), r["_wifi_updated_at"], now)
            )
            random_mac_count = int(
                conn.execute(
                    "SELECT COUNT(*) FROM devices WHERE vendor LIKE 'Randomized%'"
                ).fetchone()[0]
            )
            queries_24h = int(
                conn.execute(
                    "SELECT COUNT(*) FROM dns_queries WHERE action = 'query' AND timestamp >= ?",
                    (since_24h,),
                ).fetchone()[0]
            )
            total_events_24h = int(
                conn.execute(
                    "SELECT COUNT(*) FROM dns_queries WHERE timestamp >= ?",
                    (since_24h,),
                ).fetchone()[0]
            )
            forwarded_24h = int(
                conn.execute(
                    "SELECT COUNT(*) FROM dns_queries WHERE action = 'forwarded' AND timestamp >= ?",
                    (since_24h,),
                ).fetchone()[0]
            )
            cached_24h = int(
                conn.execute(
                    "SELECT COUNT(*) FROM dns_queries WHERE action = 'cached' AND timestamp >= ?",
                    (since_24h,),
                ).fetchone()[0]
            )
            blocked_24h = int(
                conn.execute(
                    "SELECT COUNT(*) FROM dns_queries WHERE (action = 'blocked' OR rcode = 'BLOCKED') AND timestamp >= ?",
                    (since_24h,),
                ).fetchone()[0]
            )
            nxdomain_24h = int(
                conn.execute(
                    "SELECT COUNT(*) FROM dns_queries WHERE rcode = 'NXDOMAIN' AND timestamp >= ?",
                    (since_24h,),
                ).fetchone()[0]
            )
            servfail_24h = int(
                conn.execute(
                    "SELECT COUNT(*) FROM dns_queries WHERE rcode = 'SERVFAIL' AND timestamp >= ?",
                    (since_24h,),
                ).fetchone()[0]
            )
            unique_domains_24h = int(
                conn.execute(
                    "SELECT COUNT(DISTINCT domain) FROM dns_queries WHERE timestamp >= ?",
                    (since_24h,),
                ).fetchone()[0]
            )
            open_alert_rows = conn.execute(
                """
                SELECT severity, rule_id, last_seen_at, created_at
                FROM alerts
                WHERE status = 'open'
                """
            ).fetchall()
            open_alerts = len(open_alert_rows)
            suspicious_open = 0
            worth_a_look_open = 0
            recent_suspicious_open = 0
            recent_worth_a_look_open = 0
            recent_infra_suspicious_open = 0
            for alert_row in open_alert_rows:
                sev = alert_row["severity"]
                rule_id = alert_row["rule_id"]
                seen_dt = _parse_iso_dt(alert_row["last_seen_at"]) or _parse_iso_dt(
                    alert_row["created_at"]
                )
                is_recent = seen_dt is not None and seen_dt >= active_alert_cutoff
                if sev == "suspicious":
                    suspicious_open += 1
                    if is_recent:
                        recent_suspicious_open += 1
                        if rule_id in infra_alert_rules:
                            recent_infra_suspicious_open += 1
                elif sev == "worth_a_look":
                    worth_a_look_open += 1
                    if is_recent:
                        recent_worth_a_look_open += 1
            outcome_denom = (
                queries_24h
                if queries_24h > 0
                else max(cached_24h + blocked_24h + nxdomain_24h + forwarded_24h, 1)
            )

            def _pct(num: int) -> float:
                val = round((num / outcome_denom) * 100.0, 1)
                return max(0.0, min(100.0, val))

            return {
                "device_count": device_count,
                "online_device_count": online_device_count,
                "random_mac_count": random_mac_count,
                "queries_24h": queries_24h or total_events_24h,
                "unique_domains_24h": unique_domains_24h,
                "cache_hit_pct": _pct(cached_24h),
                "blocked_pct": _pct(blocked_24h),
                "nxdomain_pct": _pct(nxdomain_24h),
                "servfail_24h": servfail_24h,
                "open_alerts": open_alerts,
                "suspicious_open": suspicious_open,
                "worth_a_look_open": worth_a_look_open,
                "recent_suspicious_open": recent_suspicious_open,
                "recent_worth_a_look_open": recent_worth_a_look_open,
                "recent_infra_suspicious_open": recent_infra_suspicious_open,
                "active_alert_window_hours": active_alert_window_hours,
            }

    def get_analytics(self, range_key: str = "24h") -> dict[str, Any]:
        now = utc_now()
        if range_key == "1h":
            delta = timedelta(hours=1)
        elif range_key == "7d":
            delta = timedelta(days=7)
        else:
            range_key = "24h"
            delta = timedelta(hours=24)
        since_iso = (now - delta).isoformat()

        with self._read_connection() as conn:
            has_query_rows = (
                int(
                    conn.execute(
                        "SELECT COUNT(*) FROM dns_queries WHERE action = 'query' AND timestamp >= ?",
                        (since_iso,),
                    ).fetchone()[0]
                )
                > 0
            )
            action_filter = "AND action = 'query'" if has_query_rows else ""

            top_domains = [
                {
                    "domain": str(r["domain"]),
                    "hits": int(r["hits"]),
                    "tag": str(r["tag"] or ""),
                }
                for r in conn.execute(
                    f"""
                    SELECT domain, COUNT(*) AS hits, MAX(domain_tag) AS tag
                    FROM dns_queries
                    WHERE timestamp >= ? {action_filter} AND domain != ''
                    GROUP BY domain
                    ORDER BY hits DESC
                    LIMIT 15
                    """,
                    (since_iso,),
                ).fetchall()
            ]

            top_blocked = [
                {
                    "domain": str(r["domain"]),
                    "hits": int(r["hits"]),
                    "tag": str(r["tag"] or ""),
                }
                for r in conn.execute(
                    """
                    SELECT domain, COUNT(*) AS hits, MAX(domain_tag) AS tag
                    FROM dns_queries
                    WHERE timestamp >= ?
                      AND (action = 'blocked' OR rcode = 'BLOCKED')
                      AND domain != ''
                    GROUP BY domain
                    ORDER BY hits DESC
                    LIMIT 15
                    """,
                    (since_iso,),
                ).fetchall()
            ]

            top_nxdomain = [
                {
                    "domain": str(r["domain"]),
                    "hits": int(r["hits"]),
                    "tag": str(r["tag"] or ""),
                }
                for r in conn.execute(
                    """
                    SELECT domain, COUNT(*) AS hits, MAX(domain_tag) AS tag
                    FROM dns_queries
                    WHERE timestamp >= ?
                      AND UPPER(rcode) = 'NXDOMAIN'
                      AND domain != ''
                    GROUP BY domain
                    ORDER BY hits DESC
                    LIMIT 15
                    """,
                    (since_iso,),
                ).fetchall()
            ]

            talker_rows = conn.execute(
                f"""
                SELECT
                    COALESCE(NULLIF(q.client_mac, ''), q.client_ip) AS client_key,
                    MAX(q.client_mac) AS client_mac,
                    MAX(q.client_ip) AS client_ip,
                    COUNT(*) AS hits,
                    d.custom_name,
                    d.hostname,
                    d.category,
                    d.vendor
                FROM dns_queries q
                LEFT JOIN devices d ON d.mac = q.client_mac
                WHERE q.timestamp >= ? {action_filter.replace('action', 'q.action')}
                  AND (q.client_mac IS NOT NULL OR q.client_ip != '')
                GROUP BY client_key
                ORDER BY hits DESC
                LIMIT 12
                """,
                (since_iso,),
            ).fetchall()
            top_talkers = [
                {
                    "client_mac": r["client_mac"],
                    "client_ip": str(r["client_ip"] or ""),
                    "label": str(
                        r["custom_name"]
                        or r["hostname"]
                        or r["client_ip"]
                        or r["client_mac"]
                        or "unknown"
                    ),
                    "category": str(r["category"] or "guest"),
                    "vendor": str(r["vendor"] or "Unknown"),
                    "hits": int(r["hits"]),
                }
                for r in talker_rows
            ]

            query_types = [
                {"query_type": str(r["query_type"]), "count": int(r["cnt"])}
                for r in conn.execute(
                    f"""
                    SELECT UPPER(query_type) AS query_type, COUNT(*) AS cnt
                    FROM dns_queries
                    WHERE timestamp >= ? {action_filter} AND query_type != ''
                    GROUP BY UPPER(query_type)
                    ORDER BY cnt DESC
                    LIMIT 15
                    """,
                    (since_iso,),
                ).fetchall()
            ]

            domain_tags = [
                {"tag": str(r["domain_tag"]), "count": int(r["cnt"])}
                for r in conn.execute(
                    f"""
                    SELECT domain_tag, COUNT(*) AS cnt
                    FROM dns_queries
                    WHERE timestamp >= ? {action_filter} AND domain_tag != ''
                    GROUP BY domain_tag
                    ORDER BY cnt DESC
                    LIMIT 15
                    """,
                    (since_iso,),
                ).fetchall()
            ]

            upstream_rows = conn.execute(
                """
                SELECT upstream_or_reply AS upstream, COUNT(*) AS cnt
                FROM dns_queries
                WHERE timestamp >= ? AND action = 'forwarded' AND upstream_or_reply != ''
                GROUP BY upstream_or_reply
                ORDER BY cnt DESC
                LIMIT 15
                """,
                (since_iso,),
            ).fetchall()

            # Estimate upstream latency by matching query_id between forwarded -> reply
            latency_rows = conn.execute(
                """
                SELECT query_id, domain, action, upstream_or_reply, timestamp
                FROM dns_queries
                WHERE timestamp >= ?
                  AND query_id != ''
                  AND action IN ('forwarded', 'reply')
                ORDER BY id ASC
                LIMIT 20000
                """,
                (since_iso,),
            ).fetchall()

        pending_fwd: dict[tuple[str, str], tuple[str, datetime, bool]] = {}
        latencies_by_upstream: dict[str, list[float]] = {}
        has_measurable_ts: dict[str, bool] = {}

        for r in latency_rows:
            qid = str(r["query_id"])
            dom = str(r["domain"])
            act = str(r["action"])
            ts_str = str(r["timestamp"])
            dt = _parse_iso_dt(ts_str)
            if dt is None:
                continue
            subsec = "." in ts_str
            key = (qid, dom)
            if act == "forwarded":
                pending_fwd[key] = (str(r["upstream_or_reply"]), dt, subsec)
            elif act == "reply" and key in pending_fwd:
                upstream_name, fwd_dt, fwd_subsec = pending_fwd.pop(key)
                delta_ms = (dt - fwd_dt).total_seconds() * 1000.0
                if 0.0 <= delta_ms <= 10_000.0:
                    if subsec or fwd_subsec or delta_ms > 0.0:
                        has_measurable_ts[upstream_name] = True
                    latencies_by_upstream.setdefault(upstream_name, []).append(delta_ms)

        upstreams: list[dict[str, Any]] = []
        for r in upstream_rows:
            up_name = str(r["upstream"])
            samples = latencies_by_upstream.get(up_name, [])
            avg_ms: float | None = None
            p95_ms: float | None = None
            if samples and has_measurable_ts.get(up_name, False):
                samples_sorted = sorted(samples)
                avg_ms = round(sum(samples_sorted) / len(samples_sorted), 1)
                p95_idx = min(
                    len(samples_sorted) - 1, int(0.95 * (len(samples_sorted) - 1))
                )
                p95_ms = round(samples_sorted[p95_idx], 1)
            upstreams.append(
                {
                    "upstream": up_name,
                    "count": int(r["cnt"]),
                    "avg_latency_ms": avg_ms,
                    "p95_latency_ms": p95_ms,
                }
            )

        return {
            "range": range_key,
            "since": since_iso,
            "top_domains": top_domains,
            "top_blocked": top_blocked,
            "top_nxdomain": top_nxdomain,
            "top_talkers": top_talkers,
            "query_types": query_types,
            "domain_tags": domain_tags,
            "upstreams": upstreams,
        }

    # --- Router Telemetry, Wi-Fi, WireGuard, WAN Probes & Settings ---
    def insert_router_snapshot(
        self,
        *,
        timestamp: str | None = None,
        router_name: str = "",
        openwrt_version: str = "",
        uptime_seconds: int | None = None,
        load_1m: float | None = None,
        load_5m: float | None = None,
        load_15m: float | None = None,
        mem_total_kb: int | None = None,
        mem_available_kb: int | None = None,
        temp_c: float | None = None,
        wan_up: bool | int | None = None,
        wan_ip: str = "",
        wan_gateway: str = "",
        wan_proto: str = "",
        wan_device: str = "",
        wan_uptime_seconds: int | None = None,
        interfaces: list[dict[str, Any]] | None = None,
        eth_ports: list[dict[str, Any]] | None = None,
    ) -> dict[str, Any]:
        ts = timestamp or utc_now_iso()
        wan_up_int = None if wan_up is None else (1 if wan_up else 0)
        iface_json = json.dumps(interfaces or [], sort_keys=True)
        eth_ports_json = json.dumps(eth_ports or [], sort_keys=True)
        with self._lock:
            cur = self._conn.execute(
                """
                INSERT INTO router_snapshots (
                    timestamp, router_name, openwrt_version, uptime_seconds,
                    load_1m, load_5m, load_15m, mem_total_kb, mem_available_kb,
                    temp_c, wan_up, wan_ip, wan_gateway, wan_proto, wan_device,
                    wan_uptime_seconds, interfaces_json, eth_ports_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    ts,
                    router_name,
                    openwrt_version,
                    uptime_seconds,
                    load_1m,
                    load_5m,
                    load_15m,
                    mem_total_kb,
                    mem_available_kb,
                    temp_c,
                    wan_up_int,
                    wan_ip,
                    wan_gateway,
                    wan_proto,
                    wan_device,
                    wan_uptime_seconds,
                    iface_json,
                    eth_ports_json,
                ),
            )
            row = self._conn.execute(
                "SELECT * FROM router_snapshots WHERE id = ?", (int(cur.lastrowid),)
            ).fetchone()
            return self._hydrate_router_snapshot(row)

    @staticmethod
    def _hydrate_router_snapshot(row: sqlite3.Row) -> dict[str, Any]:
        d = dict(row)
        try:
            ifaces = json.loads(d.pop("interfaces_json", "[]") or "[]")
        except json.JSONDecodeError:
            ifaces = []
        d["interfaces"] = ifaces if isinstance(ifaces, list) else []
        try:
            eth_ports = json.loads(d.pop("eth_ports_json", "[]") or "[]")
        except json.JSONDecodeError:
            eth_ports = []
        d["eth_ports"] = eth_ports if isinstance(eth_ports, list) else []
        if d.get("wan_up") is not None:
            d["wan_up"] = bool(d["wan_up"])
        mem_tot = d.get("mem_total_kb")
        mem_avail = d.get("mem_available_kb")
        if mem_tot and mem_avail is not None and mem_tot > 0:
            d["mem_used_pct"] = round(((mem_tot - mem_avail) / mem_tot) * 100.0, 1)
        else:
            d["mem_used_pct"] = None
        exposure = classify_wan_exposure(str(d.get("wan_ip") or ""))
        d["wan_exposure"] = exposure["classification"]
        d["wan_exposure_label"] = exposure["label"]
        d["wan_exposure_hint"] = exposure["hint"]
        return d

    @staticmethod
    def _enrich_eth_ports(
        ports: list[dict[str, Any]],
        prev_max_speeds: dict[str, int],
    ) -> list[dict[str, Any]]:
        enriched: list[dict[str, Any]] = []
        for item in ports:
            if not isinstance(item, dict):
                continue
            name = str(item.get("name") or "").strip()
            if not name:
                continue
            operstate = str(item.get("operstate") or "").strip().lower()
            raw_speed = item.get("speed_mbps")
            speed_mbps: int | None = None
            if isinstance(raw_speed, (int, float)) and not isinstance(raw_speed, bool):
                s_int = int(raw_speed)
                if 0 < s_int <= 400_000 and s_int != 65535:
                    speed_mbps = s_int
            duplex = str(item.get("duplex") or "").strip().lower()
            carrier_raw = item.get("carrier")
            if isinstance(carrier_raw, bool):
                carrier: bool | None = carrier_raw
            elif carrier_raw == 1:
                carrier = True
            elif carrier_raw == 0:
                carrier = False
            else:
                carrier = None

            link_up = operstate == "up" or (
                operstate in ("", "unknown") and carrier is True
            )
            prev_max = prev_max_speeds.get(name)

            reasons: list[str] = []
            reason_texts: list[str] = []
            if link_up:
                if (
                    prev_max is not None
                    and prev_max >= 1000
                    and speed_mbps is not None
                    and speed_mbps < prev_max
                ):
                    reasons.append("speed_drop")
                    reason_texts.append(
                        f"Link speed dropped from {prev_max} Mbps to {speed_mbps} Mbps"
                    )
                if speed_mbps is not None and speed_mbps <= 100:
                    reasons.append("low_speed")
                    if "speed_drop" not in reasons:
                        reason_texts.append(
                            f"Link negotiated at {speed_mbps} Mbps (expected 1000+ Mbps)"
                        )
                if duplex == "half":
                    reasons.append("half_duplex")
                    reason_texts.append("Half-duplex link")

            enriched.append(
                {
                    "name": name,
                    "operstate": operstate,
                    "speed_mbps": speed_mbps,
                    "duplex": duplex,
                    "carrier": carrier,
                    "link_up": link_up,
                    "previous_max_speed_mbps": prev_max,
                    "degraded": bool(reasons),
                    "degraded_reasons": reasons,
                    "degraded_reason": "; ".join(reason_texts),
                }
            )
        return enriched

    def get_recent_router_snapshots(
        self, *, limit: int = 5, since_iso: str | None = None
    ) -> list[dict[str, Any]]:
        with self._read_connection() as conn:
            if since_iso:
                rows = conn.execute(
                    """
                    SELECT * FROM router_snapshots
                    WHERE timestamp >= ?
                    ORDER BY timestamp DESC, id DESC
                    LIMIT ?
                    """,
                    (since_iso, max(1, int(limit))),
                ).fetchall()
            else:
                rows = conn.execute(
                    """
                    SELECT * FROM router_snapshots
                    ORDER BY timestamp DESC, id DESC
                    LIMIT ?
                    """,
                    (max(1, int(limit)),),
                ).fetchall()
            return [self._hydrate_router_snapshot(r) for r in rows]

    def get_router_status(self) -> dict[str, Any]:
        since_24h = (utc_now() - timedelta(hours=24)).isoformat()
        with self._read_connection() as conn:
            recent_two = conn.execute(
                "SELECT * FROM router_snapshots ORDER BY id DESC LIMIT 2"
            ).fetchall()
            history_rows = conn.execute(
                """
                SELECT timestamp, load_1m, load_5m, mem_total_kb, mem_available_kb,
                       temp_c, wan_up, wan_device, interfaces_json
                FROM router_snapshots
                WHERE timestamp >= ?
                ORDER BY id ASC
                """,
                (since_24h,),
            ).fetchall()
            wg_rows = conn.execute(
                "SELECT * FROM wireguard_peers ORDER BY iface ASC, peer_key ASC"
            ).fetchall()

        latest: dict[str, Any] | None = None
        eth_ports_out: list[dict[str, Any]] = []
        if recent_two:
            latest = self._hydrate_router_snapshot(recent_two[0])
            prev = (
                self._hydrate_router_snapshot(recent_two[1])
                if len(recent_two) > 1
                else None
            )
            dt_sec = 0.0
            prev_ifaces: dict[str, dict[str, Any]] = {}
            if prev is not None:
                t_cur = _parse_iso_dt(latest.get("timestamp"))
                t_prev = _parse_iso_dt(prev.get("timestamp"))
                if t_cur and t_prev:
                    dt_sec = (t_cur - t_prev).total_seconds()
                for item in prev.get("interfaces", []):
                    name = str(item.get("name") or "")
                    if name:
                        prev_ifaces[name] = item

            enriched_ifaces: list[dict[str, Any]] = []
            max_rate_gap_sec = 600.0
            for item in latest.get("interfaces", []):
                entry = dict(item)
                name = str(entry.get("name") or "")
                rx_errors = int(entry.get("rx_errors") or 0)
                tx_errors = int(entry.get("tx_errors") or 0)
                rx_drops = int(entry.get("rx_drops") or 0)
                tx_drops = int(entry.get("tx_drops") or 0)
                entry["rx_errors"] = rx_errors
                entry["tx_errors"] = tx_errors
                entry["rx_drops"] = rx_drops
                entry["tx_drops"] = tx_drops

                rx_bps: float | None = None
                tx_bps: float | None = None
                rx_bytes_sec: float | None = None
                tx_bytes_sec: float | None = None
                rx_errors_delta: int | None = None
                tx_errors_delta: int | None = None
                rx_drops_delta: int | None = None
                tx_drops_delta: int | None = None
                errors_per_min: float | None = None
                drops_per_min: float | None = None

                if 0.0 < dt_sec <= max_rate_gap_sec and name in prev_ifaces:
                    p = prev_ifaces[name]
                    rx_delta = int(entry.get("rx_bytes") or 0) - int(
                        p.get("rx_bytes") or 0
                    )
                    tx_delta = int(entry.get("tx_bytes") or 0) - int(
                        p.get("tx_bytes") or 0
                    )
                    if rx_delta >= 0:
                        rx_bytes_sec = round(rx_delta / dt_sec, 1)
                        rx_bps = round(rx_bytes_sec * 8.0, 1)
                    if tx_delta >= 0:
                        tx_bytes_sec = round(tx_delta / dt_sec, 1)
                        tx_bps = round(tx_bytes_sec * 8.0, 1)

                    rx_err_diff = rx_errors - int(p.get("rx_errors") or 0)
                    tx_err_diff = tx_errors - int(p.get("tx_errors") or 0)
                    rx_drop_diff = rx_drops - int(p.get("rx_drops") or 0)
                    tx_drop_diff = tx_drops - int(p.get("tx_drops") or 0)
                    if rx_err_diff >= 0:
                        rx_errors_delta = rx_err_diff
                    if tx_err_diff >= 0:
                        tx_errors_delta = tx_err_diff
                    if rx_drop_diff >= 0:
                        rx_drops_delta = rx_drop_diff
                    if tx_drop_diff >= 0:
                        tx_drops_delta = tx_drop_diff
                    if rx_errors_delta is not None and tx_errors_delta is not None:
                        errors_per_min = round(
                            ((rx_errors_delta + tx_errors_delta) / dt_sec) * 60.0, 2
                        )
                    if rx_drops_delta is not None and tx_drops_delta is not None:
                        drops_per_min = round(
                            ((rx_drops_delta + tx_drops_delta) / dt_sec) * 60.0, 2
                        )

                entry["rx_bps"] = rx_bps
                entry["tx_bps"] = tx_bps
                entry["rx_bytes_sec"] = rx_bytes_sec
                entry["tx_bytes_sec"] = tx_bytes_sec
                entry["rx_errors_delta"] = rx_errors_delta
                entry["tx_errors_delta"] = tx_errors_delta
                entry["rx_drops_delta"] = rx_drops_delta
                entry["tx_drops_delta"] = tx_drops_delta
                entry["errors_per_min"] = errors_per_min
                entry["drops_per_min"] = drops_per_min
                enriched_ifaces.append(entry)
            latest["interfaces"] = enriched_ifaces

            prev_max_speeds: dict[str, int] = {}
            latest_id = latest.get("id")
            if latest_id is not None and latest.get("eth_ports"):
                with self._read_connection() as conn:
                    prior_eth_rows = conn.execute(
                        """
                        SELECT eth_ports_json
                        FROM router_snapshots
                        WHERE id < ? AND eth_ports_json != '[]' AND eth_ports_json != ''
                        ORDER BY id DESC
                        LIMIT 1000
                        """,
                        (int(latest_id),),
                    ).fetchall()
                for pr in prior_eth_rows:
                    try:
                        parsed_ports = json.loads(pr["eth_ports_json"] or "[]")
                    except json.JSONDecodeError:
                        continue
                    if not isinstance(parsed_ports, list):
                        continue
                    for pp in parsed_ports:
                        if not isinstance(pp, dict):
                            continue
                        p_name = str(pp.get("name") or "").strip()
                        p_oper = str(pp.get("operstate") or "").strip().lower()
                        p_carrier = pp.get("carrier")
                        p_was_up = p_oper == "up" or (
                            p_oper in ("", "unknown") and p_carrier is not False
                        )
                        p_speed = pp.get("speed_mbps")
                        if (
                            p_name
                            and p_was_up
                            and isinstance(p_speed, (int, float))
                            and not isinstance(p_speed, bool)
                        ):
                            s_val = int(p_speed)
                            if 0 < s_val <= 400_000 and s_val != 65535:
                                if s_val > prev_max_speeds.get(p_name, 0):
                                    prev_max_speeds[p_name] = s_val

            eth_ports_out = self._enrich_eth_ports(
                latest.get("eth_ports", []), prev_max_speeds
            )
            with self._read_connection() as conn:
                wired_port_counts = self._get_wired_port_counts_locked(conn)
            for ep in eth_ports_out:
                wcnt = wired_port_counts.get(str(ep.get("name") or ""), 0)
                ep["wired_device_count"] = wcnt
                ep["is_switch"] = wcnt > 1
            latest["eth_ports"] = eth_ports_out
        else:
            with self._read_connection() as conn:
                wired_port_counts = self._get_wired_port_counts_locked(conn)

        wired_ports_summary = [
            {
                "port": port_name,
                "device_count": cnt,
                "is_switch": cnt > 1,
            }
            for port_name, cnt in sorted(wired_port_counts.items())
        ]

        # Compute per-interval WAN RX/TX throughput (bps) across consecutive 24h snapshots
        latest_wan_dev = str((latest or {}).get("wan_device") or "").strip()
        max_history_rate_gap_sec = 600.0
        wan_rates: list[tuple[float | None, float | None]] = []
        prev_ts_dt: datetime | None = None
        prev_wan_dev = ""
        prev_rx_bytes: int | None = None
        prev_tx_bytes: int | None = None

        for r in history_rows:
            cur_ts_dt = _parse_iso_dt(r["timestamp"])
            cur_wan_dev = str(r["wan_device"] or "").strip() or latest_wan_dev
            cur_rx_bytes: int | None = None
            cur_tx_bytes: int | None = None

            if cur_wan_dev:
                raw_ifaces = r["interfaces_json"] or "[]"
                try:
                    parsed_ifaces = json.loads(raw_ifaces)
                except json.JSONDecodeError:
                    parsed_ifaces = []
                if isinstance(parsed_ifaces, list):
                    for iface_item in parsed_ifaces:
                        if (
                            isinstance(iface_item, dict)
                            and str(iface_item.get("name") or "").strip() == cur_wan_dev
                        ):
                            try:
                                cur_rx_bytes = int(iface_item.get("rx_bytes") or 0)
                                cur_tx_bytes = int(iface_item.get("tx_bytes") or 0)
                            except (TypeError, ValueError):
                                cur_rx_bytes = None
                                cur_tx_bytes = None
                            break

            rx_bps_pt: float | None = None
            tx_bps_pt: float | None = None
            if (
                cur_ts_dt is not None
                and prev_ts_dt is not None
                and cur_wan_dev
                and cur_wan_dev == prev_wan_dev
                and cur_rx_bytes is not None
                and prev_rx_bytes is not None
                and cur_tx_bytes is not None
                and prev_tx_bytes is not None
            ):
                dt_hist = (cur_ts_dt - prev_ts_dt).total_seconds()
                if 0.0 < dt_hist <= max_history_rate_gap_sec:
                    d_rx = cur_rx_bytes - prev_rx_bytes
                    d_tx = cur_tx_bytes - prev_tx_bytes
                    if d_rx >= 0:
                        rx_bps_pt = round((d_rx / dt_hist) * 8.0, 1)
                    if d_tx >= 0:
                        tx_bps_pt = round((d_tx / dt_hist) * 8.0, 1)

            wan_rates.append((rx_bps_pt, tx_bps_pt))
            prev_ts_dt = cur_ts_dt
            prev_wan_dev = cur_wan_dev
            prev_rx_bytes = cur_rx_bytes
            prev_tx_bytes = cur_tx_bytes

        # Downsample 24h history to at most 120 points for lightweight sparklines
        history: list[dict[str, Any]] = []
        step = max(1, len(history_rows) // 120) if len(history_rows) > 120 else 1
        for idx in range(0, len(history_rows), step):
            r = history_rows[idx]
            tot = r["mem_total_kb"]
            avail = r["mem_available_kb"]
            used_pct = (
                round(((tot - avail) / tot) * 100.0, 1)
                if tot and avail is not None and tot > 0
                else None
            )
            bucket_rates = wan_rates[idx : idx + step]
            rx_vals = [pair[0] for pair in bucket_rates if pair[0] is not None]
            tx_vals = [pair[1] for pair in bucket_rates if pair[1] is not None]
            wan_rx_bps = round(sum(rx_vals) / len(rx_vals), 1) if rx_vals else None
            wan_tx_bps = round(sum(tx_vals) / len(tx_vals), 1) if tx_vals else None
            history.append(
                {
                    "timestamp": r["timestamp"],
                    "load_1m": r["load_1m"],
                    "load_5m": r["load_5m"],
                    "mem_used_pct": used_pct,
                    "mem_total_kb": tot,
                    "mem_available_kb": avail,
                    "temp_c": r["temp_c"],
                    "wan_up": None if r["wan_up"] is None else bool(r["wan_up"]),
                    "wan_rx_bps": wan_rx_bps,
                    "wan_tx_bps": wan_tx_bps,
                }
            )

        telemetry_age_seconds: int | None = None
        telemetry_stale = False
        if latest is not None:
            latest_dt = _parse_iso_dt(latest.get("timestamp"))
            if latest_dt is not None:
                telemetry_age_seconds = max(
                    0, int((utc_now() - latest_dt).total_seconds())
                )
                telemetry_stale = telemetry_age_seconds > 600

        wg_totals = self.get_wireguard_peer_totals()
        wg_peers: list[dict[str, Any]] = []
        for r in wg_rows:
            peer = dict(r)
            totals = wg_totals.get((str(peer["iface"]), str(peer["peer_key"])))
            peer["rx_24h"] = totals["rx_24h"] if totals else 0
            peer["tx_24h"] = totals["tx_24h"] if totals else 0
            peer["rx_7d"] = totals["rx_7d"] if totals else 0
            peer["tx_7d"] = totals["tx_7d"] if totals else 0
            peer["rx_30d"] = totals["rx_30d"] if totals else 0
            peer["tx_30d"] = totals["tx_30d"] if totals else 0
            wg_peers.append(peer)

        outage_summary = self.get_wan_outage_summary(hours=24, limit=20)
        wifi_radios = self.list_wifi_radios()
        return {
            "has_telemetry": latest is not None,
            "latest": latest,
            "eth_ports": eth_ports_out,
            "wired_ports": wired_ports_summary,
            "wifi_radios": wifi_radios,
            "telemetry_age_seconds": telemetry_age_seconds,
            "telemetry_stale": telemetry_stale,
            "history_24h": history,
            "wireguard_peers": wg_peers,
            "wan_probes": self.get_wan_probe_summary(hours=24),
            "wan_outages": outage_summary["recent"],
            "wan_outages_24h_count": outage_summary["count_24h"],
        }

    def _record_wifi_roaming_locked(
        self,
        *,
        mac: str,
        from_iface: str,
        to_iface: str,
        from_band: str = "",
        to_band: str = "",
        from_ssid: str = "",
        to_ssid: str = "",
        signal_dbm: int | None = None,
        source: str = "telemetry",
        timestamp: str | None = None,
        detail: str = "",
    ) -> dict[str, Any] | None:
        mac_norm = mac.strip().lower()
        if not mac_norm:
            return None
        f_if = from_iface.strip()
        t_if = to_iface.strip()
        f_band = from_band.strip()
        t_band = to_band.strip()
        f_ssid = from_ssid.strip()
        t_ssid = to_ssid.strip()
        iface_changed = bool(f_if and t_if and f_if != t_if)
        band_changed = bool(f_band and t_band and f_band != t_band)
        if not iface_changed and not band_changed:
            return None

        ts = timestamp or utc_now_iso()
        cur_dt = _parse_iso_dt(ts) or utc_now()

        # Deduplicate identical transitions reported by both hostapd and telemetry
        # within the dedup window, backfilling signal/band/ssid if newly available.
        last = self._conn.execute(
            """
            SELECT * FROM wifi_roaming_events
            WHERE mac = ?
            ORDER BY timestamp DESC, id DESC
            LIMIT 1
            """,
            (mac_norm,),
        ).fetchone()
        if last is not None:
            last_dt = _parse_iso_dt(last["timestamp"])
            same_ifaces = bool(f_if and t_if and last["from_iface"] == f_if and last["to_iface"] == t_if)
            same_bands = bool(
                f_band and t_band and last["from_band"] == f_band and last["to_band"] == t_band
            )
            if (
                (same_ifaces or (not f_if and not t_if and same_bands))
                and last_dt is not None
                and abs((cur_dt - last_dt).total_seconds()) <= WIFI_ROAM_DEDUP_WINDOW_SECONDS
            ):
                new_sig = (
                    signal_dbm
                    if last["signal_dbm"] is None and signal_dbm is not None
                    else last["signal_dbm"]
                )
                new_f_band = last["from_band"] or f_band
                new_t_band = last["to_band"] or t_band
                new_f_ssid = last["from_ssid"] or f_ssid
                new_t_ssid = last["to_ssid"] or t_ssid
                if (
                    new_sig != last["signal_dbm"]
                    or new_f_band != last["from_band"]
                    or new_t_band != last["to_band"]
                    or new_f_ssid != last["from_ssid"]
                    or new_t_ssid != last["to_ssid"]
                ):
                    updated_detail = detail.strip() or _format_roaming_detail(
                        last["from_iface"], last["to_iface"], new_f_band, new_t_band
                    )
                    self._conn.execute(
                        """
                        UPDATE wifi_roaming_events
                        SET signal_dbm = ?, from_band = ?, to_band = ?,
                            from_ssid = ?, to_ssid = ?, detail = ?
                        WHERE id = ?
                        """,
                        (
                            new_sig,
                            new_f_band,
                            new_t_band,
                            new_f_ssid,
                            new_t_ssid,
                            updated_detail,
                            int(last["id"]),
                        ),
                    )
                return None

        detail_text = detail.strip() or _format_roaming_detail(
            f_if, t_if, f_band, t_band
        )
        cur = self._conn.execute(
            """
            INSERT INTO wifi_roaming_events (
                timestamp, mac, from_iface, to_iface, from_band, to_band,
                from_ssid, to_ssid, signal_dbm, source, detail
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                ts,
                mac_norm,
                f_if,
                t_if,
                f_band,
                t_band,
                f_ssid,
                t_ssid,
                signal_dbm,
                source.strip() or "telemetry",
                detail_text,
            ),
        )
        row = self._conn.execute(
            "SELECT * FROM wifi_roaming_events WHERE id = ?", (int(cur.lastrowid),)
        ).fetchone()
        return dict(row) if row else None

    def record_wifi_roaming_event(
        self,
        *,
        mac: str,
        from_iface: str,
        to_iface: str,
        from_band: str = "",
        to_band: str = "",
        from_ssid: str = "",
        to_ssid: str = "",
        signal_dbm: int | None = None,
        source: str = "telemetry",
        timestamp: str | None = None,
        detail: str = "",
    ) -> dict[str, Any] | None:
        with self._lock:
            return self._record_wifi_roaming_locked(
                mac=mac,
                from_iface=from_iface,
                to_iface=to_iface,
                from_band=from_band,
                to_band=to_band,
                from_ssid=from_ssid,
                to_ssid=to_ssid,
                signal_dbm=signal_dbm,
                source=source,
                timestamp=timestamp,
                detail=detail,
            )

    def _maybe_insert_wifi_signal_sample_locked(
        self,
        *,
        mac: str,
        timestamp: str,
        iface: str,
        band: str,
        signal_dbm: int,
    ) -> bool:
        """Persist a compact RSSI sample, deduplicating/rate-limiting steady readings."""
        mac_norm = mac.strip().lower()
        cur_dt = _parse_iso_dt(timestamp) or utc_now()
        last = self._conn.execute(
            """
            SELECT timestamp, iface, band, signal_dbm
            FROM wifi_signal_history
            WHERE mac = ?
            ORDER BY timestamp DESC, id DESC
            LIMIT 1
            """,
            (mac_norm,),
        ).fetchone()
        if last is not None:
            same_iface = str(last["iface"] or "") == iface
            same_band = str(last["band"] or "") == band
            sig_diff = abs(signal_dbm - int(last["signal_dbm"]))
            last_dt = _parse_iso_dt(last["timestamp"])
            elapsed = (
                (cur_dt - last_dt).total_seconds()
                if last_dt is not None
                else float(WIFI_SIGNAL_MIN_INTERVAL_SECONDS)
            )
            if (
                same_iface
                and same_band
                and sig_diff < WIFI_SIGNAL_CHANGE_THRESHOLD_DBM
                and 0.0 <= elapsed < WIFI_SIGNAL_MIN_INTERVAL_SECONDS
            ):
                return False

        self._conn.execute(
            """
            INSERT INTO wifi_signal_history (mac, timestamp, iface, band, signal_dbm)
            VALUES (?, ?, ?, ?, ?)
            """,
            (mac_norm, timestamp, iface, band, int(signal_dbm)),
        )
        return True

    def detect_and_record_hostapd_roaming(
        self,
        *,
        mac: str,
        iface: str,
        timestamp: str | None = None,
        to_band: str = "",
        to_ssid: str = "",
    ) -> dict[str, Any] | None:
        """Detect AP/band transition when hostapd logs AP-STA-CONNECTED on a different iface/band."""
        mac_norm = mac.strip().lower()
        new_iface = iface.strip()
        if not mac_norm or not new_iface:
            return None
        ts = timestamp or utc_now_iso()
        cur_dt = _parse_iso_dt(ts) or utc_now()
        cutoff_iso = (
            cur_dt - timedelta(seconds=WIFI_ROAM_FALLBACK_WINDOW_SECONDS)
        ).isoformat()

        with self._lock:
            radio_rows = self._conn.execute(
                "SELECT iface, ssid, band FROM wifi_radios"
            ).fetchall()
            radios_by_iface = {
                str(r["iface"]): {
                    "ssid": str(r["ssid"] or ""),
                    "band": str(r["band"] or ""),
                }
                for r in radio_rows
            }

            eff_to_band = (
                to_band.strip()
                or radios_by_iface.get(new_iface, {}).get("band", "")
                or _infer_band_from_iface(new_iface)
            )
            eff_to_ssid = (
                to_ssid.strip()
                or radios_by_iface.get(new_iface, {}).get("ssid", "")
            )

            candidates: list[tuple[datetime, str, str, str]] = []

            wc = self._conn.execute(
                "SELECT iface, band, ssid, updated_at FROM wifi_clients WHERE mac = ?",
                (mac_norm,),
            ).fetchone()
            if wc and str(wc["iface"] or "").strip():
                wc_dt = _parse_iso_dt(wc["updated_at"]) or datetime.min.replace(
                    tzinfo=timezone.utc
                )
                candidates.append(
                    (
                        wc_dt,
                        str(wc["iface"]).strip(),
                        str(wc["band"] or "").strip(),
                        str(wc["ssid"] or "").strip(),
                    )
                )

            prev_ev = self._conn.execute(
                """
                SELECT iface, timestamp
                FROM wifi_events
                WHERE mac = ? AND event_type = 'connected' AND iface != ''
                  AND timestamp >= ? AND timestamp <= ?
                ORDER BY timestamp DESC, id DESC
                LIMIT 1
                """,
                (mac_norm, cutoff_iso, ts),
            ).fetchone()
            if prev_ev and str(prev_ev["iface"] or "").strip():
                ev_if = str(prev_ev["iface"]).strip()
                ev_dt = _parse_iso_dt(prev_ev["timestamp"]) or datetime.min.replace(
                    tzinfo=timezone.utc
                )
                candidates.append(
                    (
                        ev_dt,
                        ev_if,
                        radios_by_iface.get(ev_if, {}).get("band", ""),
                        radios_by_iface.get(ev_if, {}).get("ssid", ""),
                    )
                )

            prev_roam = self._conn.execute(
                """
                SELECT to_iface, to_band, to_ssid, timestamp
                FROM wifi_roaming_events
                WHERE mac = ? AND timestamp >= ? AND timestamp <= ?
                ORDER BY timestamp DESC, id DESC
                LIMIT 1
                """,
                (mac_norm, cutoff_iso, ts),
            ).fetchone()
            if prev_roam and str(prev_roam["to_iface"] or "").strip():
                r_dt = _parse_iso_dt(prev_roam["timestamp"]) or datetime.min.replace(
                    tzinfo=timezone.utc
                )
                candidates.append(
                    (
                        r_dt,
                        str(prev_roam["to_iface"]).strip(),
                        str(prev_roam["to_band"] or "").strip(),
                        str(prev_roam["to_ssid"] or "").strip(),
                    )
                )

            if not candidates:
                return None

            candidates.sort(key=lambda item: item[0], reverse=True)
            _, prev_iface, prev_band, prev_ssid = candidates[0]
            eff_from_band = (
                prev_band
                or radios_by_iface.get(prev_iface, {}).get("band", "")
                or _infer_band_from_iface(prev_iface)
            )
            eff_from_ssid = (
                prev_ssid or radios_by_iface.get(prev_iface, {}).get("ssid", "")
            )

            if prev_iface == new_iface and (
                not eff_from_band or not eff_to_band or eff_from_band == eff_to_band
            ):
                return None

            return self._record_wifi_roaming_locked(
                mac=mac_norm,
                from_iface=prev_iface,
                to_iface=new_iface,
                from_band=eff_from_band,
                to_band=eff_to_band,
                from_ssid=eff_from_ssid,
                to_ssid=eff_to_ssid,
                signal_dbm=None,
                source="hostapd",
                timestamp=ts,
            )

    def replace_wifi_radios(
        self, radios: list[dict[str, Any]], *, updated_at: str | None = None
    ) -> int:
        ts = updated_at or utc_now_iso()
        cleaned: dict[str, dict[str, Any]] = {}
        for item in radios:
            if not isinstance(item, dict):
                continue
            iface = str(item.get("iface") or "").strip()[:32]
            if not iface:
                continue
            channel_raw = item.get("channel")
            freq_raw = item.get("frequency_mhz")
            noise_raw = item.get("noise_dbm")
            txp_raw = item.get("tx_power_dbm")
            cleaned[iface] = {
                "iface": iface,
                "ssid": str(item.get("ssid") or "").strip()[:120],
                "band": str(item.get("band") or "").strip()[:32],
                "channel": int(channel_raw) if channel_raw is not None else None,
                "frequency_mhz": int(freq_raw) if freq_raw is not None else None,
                "width": str(item.get("width") or "").strip()[:32],
                "noise_dbm": int(noise_raw) if noise_raw is not None else None,
                "tx_power_dbm": int(round(float(txp_raw)))
                if txp_raw is not None
                else None,
            }
        with self._lock:
            self._conn.execute("DELETE FROM wifi_radios")
            for r in cleaned.values():
                self._conn.execute(
                    """
                    INSERT OR REPLACE INTO wifi_radios (
                        iface, ssid, band, channel, frequency_mhz, width,
                        noise_dbm, tx_power_dbm, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        r["iface"],
                        r["ssid"],
                        r["band"],
                        r["channel"],
                        r["frequency_mhz"],
                        r["width"],
                        r["noise_dbm"],
                        r["tx_power_dbm"],
                        ts,
                    ),
                )
        return len(cleaned)

    def list_wifi_radios(self) -> list[dict[str, Any]]:
        with self._read_connection() as conn:
            rows = conn.execute(
                "SELECT * FROM wifi_radios ORDER BY iface ASC"
            ).fetchall()
            count_rows = conn.execute(
                "SELECT iface, COUNT(*) AS cnt FROM wifi_clients WHERE iface != '' GROUP BY iface"
            ).fetchall()
        counts = {str(r["iface"]): int(r["cnt"]) for r in count_rows}
        return [
            {
                "iface": str(r["iface"]),
                "ssid": str(r["ssid"] or ""),
                "band": str(r["band"] or ""),
                "channel": r["channel"],
                "frequency_mhz": r["frequency_mhz"],
                "width": str(r["width"] or ""),
                "noise_dbm": r["noise_dbm"],
                "tx_power_dbm": r["tx_power_dbm"],
                "client_count": counts.get(str(r["iface"]), 0),
                "updated_at": str(r["updated_at"]),
            }
            for r in rows
        ]

    def get_wifi_signal_history(
        self, mac: str, *, hours: int = 24, limit: int = 120
    ) -> list[dict[str, Any]]:
        mac_norm = mac.strip().lower()
        since_iso = (utc_now() - timedelta(hours=max(1, hours))).isoformat()
        with self._read_connection() as conn:
            rows = conn.execute(
                """
                SELECT timestamp, iface, band, signal_dbm
                FROM wifi_signal_history
                WHERE mac = ? AND timestamp >= ?
                ORDER BY timestamp ASC, id ASC
                """,
                (mac_norm, since_iso),
            ).fetchall()
        points = [
            {
                "timestamp": str(r["timestamp"]),
                "iface": str(r["iface"] or ""),
                "band": str(r["band"] or ""),
                "signal_dbm": int(r["signal_dbm"]),
            }
            for r in rows
        ]
        max_pts = max(2, int(limit))
        if len(points) <= max_pts:
            return points
        # Evenly downsample while always preserving first and latest readings
        step = (len(points) - 1) / float(max_pts - 1)
        sampled = [points[int(round(i * step))] for i in range(max_pts - 1)]
        sampled.append(points[-1])
        return sampled

    def list_wifi_roaming_events(
        self, *, mac: str | None = None, limit: int = 50
    ) -> list[dict[str, Any]]:
        lim = max(1, min(int(limit), 500))
        with self._read_connection() as conn:
            if mac:
                rows = conn.execute(
                    """
                    SELECT r.*, d.custom_name, d.hostname
                    FROM wifi_roaming_events r
                    LEFT JOIN devices d ON d.mac = r.mac
                    WHERE r.mac = ?
                    ORDER BY r.timestamp DESC, r.id DESC
                    LIMIT ?
                    """,
                    (mac.strip().lower(), lim),
                ).fetchall()
            else:
                rows = conn.execute(
                    """
                    SELECT r.*, d.custom_name, d.hostname
                    FROM wifi_roaming_events r
                    LEFT JOIN devices d ON d.mac = r.mac
                    ORDER BY r.timestamp DESC, r.id DESC
                    LIMIT ?
                    """,
                    (lim,),
                ).fetchall()
        return [
            {
                "id": int(r["id"]),
                "timestamp": str(r["timestamp"]),
                "mac": str(r["mac"]),
                "device_name": str(
                    r["custom_name"] or r["hostname"] or r["mac"] or "unknown"
                ),
                "from_iface": str(r["from_iface"] or ""),
                "to_iface": str(r["to_iface"] or ""),
                "from_band": str(r["from_band"] or ""),
                "to_band": str(r["to_band"] or ""),
                "from_ssid": str(r["from_ssid"] or ""),
                "to_ssid": str(r["to_ssid"] or ""),
                "signal_dbm": r["signal_dbm"],
                "source": str(r["source"] or "telemetry"),
                "detail": str(r["detail"] or ""),
            }
            for r in rows
        ]

    def replace_wifi_clients(
        self,
        clients: list[dict[str, Any]],
        *,
        updated_at: str | None = None,
        roaming_out: list[dict[str, Any]] | None = None,
    ) -> int:
        ts = updated_at or utc_now_iso()
        now_dt = _parse_iso_dt(ts) or utc_now()
        history_cutoff = now_dt - timedelta(minutes=60)
        roam_fallback_cutoff = (
            now_dt - timedelta(seconds=WIFI_ROAM_FALLBACK_WINDOW_SECONDS)
        ).isoformat()
        with self._lock:
            prev_rows = self._conn.execute(
                """
                SELECT mac, iface, ssid, band, signal_dbm, signal_history_json, updated_at
                FROM wifi_clients
                """
            ).fetchall()
            prev_history_by_mac: dict[str, list[dict[str, Any]]] = {}
            prev_client_by_mac: dict[str, dict[str, Any]] = {}
            for pr in prev_rows:
                mac_k = str(pr["mac"]).strip().lower()
                prev_client_by_mac[mac_k] = {
                    "iface": str(pr["iface"] or "").strip(),
                    "ssid": str(pr["ssid"] or "").strip(),
                    "band": str(pr["band"] or "").strip(),
                    "updated_at": str(pr["updated_at"] or ""),
                }
                try:
                    parsed_hist = json.loads(pr["signal_history_json"] or "[]")
                except json.JSONDecodeError:
                    parsed_hist = []
                if isinstance(parsed_hist, list):
                    prev_history_by_mac[mac_k] = parsed_hist

            self._conn.execute("DELETE FROM wifi_clients")
            active_macs: set[str] = set()
            for c in clients:
                mac = str(c.get("mac") or "").strip().lower()
                if not mac:
                    continue
                active_macs.add(mac)
                iface = str(c.get("iface") or "").strip()
                ssid = str(c.get("ssid") or "").strip()
                band = str(c.get("band") or "").strip()
                sig = c.get("signal_dbm")
                sig_int = int(sig) if sig is not None else None
                rx_rate = c.get("rx_rate_mbps")
                tx_rate = c.get("tx_rate_mbps")

                # Detect AP/band roaming transition compared against prior snapshot
                # (or recent signal history if briefly disconnected between polls)
                prev_state = prev_client_by_mac.get(mac)
                prev_iface = prev_state["iface"] if prev_state else ""
                prev_band = prev_state["band"] if prev_state else ""
                prev_ssid = prev_state["ssid"] if prev_state else ""
                prev_ts = prev_state["updated_at"] if prev_state else ""

                if not prev_iface and not prev_band:
                    hist_row = self._conn.execute(
                        """
                        SELECT iface, band, timestamp
                        FROM wifi_signal_history
                        WHERE mac = ? AND timestamp >= ? AND timestamp <= ?
                        ORDER BY timestamp DESC, id DESC
                        LIMIT 1
                        """,
                        (mac, roam_fallback_cutoff, ts),
                    ).fetchone()
                    if hist_row is not None:
                        prev_iface = str(hist_row["iface"] or "").strip()
                        prev_band = str(hist_row["band"] or "").strip()
                        prev_ts = str(hist_row["timestamp"] or "")

                # Reconcile with any hostapd roaming event recorded after prev_ts
                skip_roam = False
                if prev_ts:
                    newer_roam = self._conn.execute(
                        """
                        SELECT id, to_iface, to_band, to_ssid, signal_dbm
                        FROM wifi_roaming_events
                        WHERE mac = ? AND timestamp > ? AND timestamp <= ?
                        ORDER BY timestamp DESC, id DESC
                        LIMIT 1
                        """,
                        (mac, prev_ts, ts),
                    ).fetchone()
                    if newer_roam is not None:
                        r_to_if = str(newer_roam["to_iface"] or "").strip()
                        r_to_band = str(newer_roam["to_band"] or "").strip()
                        r_to_ssid = str(newer_roam["to_ssid"] or "").strip()
                        if r_to_if == iface and (
                            not band or not r_to_band or r_to_band == band
                        ):
                            skip_roam = True
                            if (
                                newer_roam["signal_dbm"] is None
                                and sig_int is not None
                            ):
                                self._conn.execute(
                                    "UPDATE wifi_roaming_events SET signal_dbm = ? WHERE id = ?",
                                    (sig_int, int(newer_roam["id"])),
                                )
                        else:
                            prev_iface = r_to_if or prev_iface
                            prev_band = r_to_band or prev_band
                            prev_ssid = r_to_ssid or prev_ssid

                if not skip_roam and (
                    (prev_iface and iface and prev_iface != iface)
                    or (prev_band and band and prev_band != band)
                ):
                    roam_row = self._record_wifi_roaming_locked(
                        mac=mac,
                        from_iface=prev_iface,
                        to_iface=iface,
                        from_band=prev_band,
                        to_band=band,
                        from_ssid=prev_ssid,
                        to_ssid=ssid,
                        signal_dbm=sig_int,
                        source="telemetry",
                        timestamp=ts,
                    )
                    if roam_row is not None and roaming_out is not None:
                        roaming_out.append(roam_row)

                if sig_int is not None:
                    self._maybe_insert_wifi_signal_sample_locked(
                        mac=mac,
                        timestamp=ts,
                        iface=iface,
                        band=band,
                        signal_dbm=sig_int,
                    )

                hist: list[dict[str, Any]] = []
                for item in prev_history_by_mac.get(mac, []):
                    if not isinstance(item, dict):
                        continue
                    item_dt = _parse_iso_dt(str(item.get("ts") or ""))
                    if item_dt is None or item_dt < history_cutoff or item_dt > now_dt:
                        continue
                    if item.get("signal_dbm") is not None:
                        hist.append(
                            {
                                "ts": str(item["ts"]),
                                "signal_dbm": int(item["signal_dbm"]),
                            }
                        )
                if sig_int is not None:
                    hist.append({"ts": ts, "signal_dbm": sig_int})
                hist_json = json.dumps(hist[-20:])

                self._conn.execute(
                    """
                    INSERT OR REPLACE INTO wifi_clients (
                        mac, iface, ssid, band, signal_dbm, rx_rate_mbps, tx_rate_mbps,
                        signal_history_json, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        mac,
                        iface,
                        ssid,
                        band,
                        sig_int,
                        float(rx_rate) if rx_rate is not None else None,
                        float(tx_rate) if tx_rate is not None else None,
                        hist_json,
                        ts,
                    ),
                )
                self._conn.execute(
                    """
                    UPDATE devices
                    SET wifi_iface = ?, wifi_ssid = ?, wifi_signal = ?, wired_port = '', last_seen = ?
                    WHERE mac = ?
                    """,
                    (iface, ssid, sig_int, ts, mac),
                )
            # Clear stale Wi-Fi signal on devices no longer associated
            if active_macs:
                placeholders = ",".join("?" for _ in active_macs)
                self._conn.execute(
                    f"""
                    UPDATE devices
                    SET wifi_iface = '', wifi_ssid = '', wifi_signal = NULL
                    WHERE mac NOT IN ({placeholders}) AND (wifi_iface != '' OR wifi_signal IS NOT NULL)
                    """,
                    tuple(active_macs),
                )
            else:
                self._conn.execute(
                    "UPDATE devices SET wifi_iface = '', wifi_ssid = '', wifi_signal = NULL WHERE wifi_iface != '' OR wifi_signal IS NOT NULL"
                )
            return len(active_macs)

    def get_active_wifi_ifaces(self) -> set[str]:
        """Return lowercased wireless AP interface names currently known in SQLite."""
        with self._read_connection() as conn:
            rows = conn.execute(
                """
                SELECT DISTINCT iface FROM wifi_clients WHERE iface != ''
                UNION
                SELECT DISTINCT iface FROM wifi_radios WHERE iface != ''
                UNION
                SELECT DISTINCT wifi_iface AS iface FROM devices WHERE wifi_iface != ''
                """
            ).fetchall()
        return {str(r["iface"]).strip().lower() for r in rows if r["iface"]}

    def update_wired_ports(
        self, fdb_map: dict[str, str], *, updated_at: str | None = None
    ) -> int:
        """Sync passive bridge FDB wired ports onto known non-Wi-Fi devices.

        Devices currently associated via Wi-Fi always have ``wired_port`` cleared
        so Wi-Fi association takes precedence over stale bridge FDB entries.
        Returns the number of known devices mapped to a wired port.
        """
        ts = updated_at or utc_now_iso()
        normalized: dict[str, str] = {}
        for raw_mac, raw_port in fdb_map.items():
            mac = str(raw_mac or "").strip().lower()
            port = str(raw_port or "").strip()[:32]
            if mac and port:
                normalized[mac] = port

        with self._lock:
            wifi_rows = self._conn.execute(
                """
                SELECT mac FROM wifi_clients
                UNION
                SELECT mac FROM devices WHERE wifi_iface != '' OR wifi_signal IS NOT NULL
                """
            ).fetchall()
            active_wifi_macs = {str(r["mac"]).strip().lower() for r in wifi_rows}

            if active_wifi_macs:
                wifi_placeholders = ",".join("?" for _ in active_wifi_macs)
                self._conn.execute(
                    f"""
                    UPDATE devices
                    SET wired_port = ''
                    WHERE wired_port != '' AND mac IN ({wifi_placeholders})
                    """,
                    tuple(active_wifi_macs),
                )

            eligible = {
                mac: port
                for mac, port in normalized.items()
                if mac not in active_wifi_macs
            }

            mapped = 0
            for mac, port in eligible.items():
                cur = self._conn.execute(
                    """
                    UPDATE devices
                    SET wired_port = ?,
                        last_seen = CASE WHEN last_seen < ? THEN ? ELSE last_seen END
                    WHERE mac = ?
                    """,
                    (port, ts, ts, mac),
                )
                if cur.rowcount > 0:
                    mapped += 1

            if eligible:
                placeholders = ",".join("?" for _ in eligible)
                self._conn.execute(
                    f"""
                    UPDATE devices
                    SET wired_port = ''
                    WHERE wired_port != '' AND mac NOT IN ({placeholders})
                    """,
                    tuple(eligible.keys()),
                )
            else:
                self._conn.execute(
                    "UPDATE devices SET wired_port = '' WHERE wired_port != ''"
                )
            return mapped

    def get_wifi_clients_for_rules(self) -> list[dict[str, Any]]:
        with self._read_connection() as conn:
            rows = conn.execute("SELECT * FROM wifi_clients").fetchall()
        result: list[dict[str, Any]] = []
        for r in rows:
            d = dict(r)
            try:
                hist = json.loads(d.pop("signal_history_json", "[]") or "[]")
            except json.JSONDecodeError:
                hist = []
            d["signal_history"] = hist if isinstance(hist, list) else []
            result.append(d)
        return result

    def insert_wifi_event(
        self,
        *,
        timestamp: str | None = None,
        iface: str = "",
        mac: str = "",
        event_type: str,
        detail: str = "",
        raw_line: str = "",
    ) -> dict[str, Any]:
        ts = timestamp or utc_now_iso()
        mac_norm = mac.strip().lower()
        with self._lock:
            cur = self._conn.execute(
                """
                INSERT INTO wifi_events (timestamp, iface, mac, event_type, detail, raw_line)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (ts, iface.strip(), mac_norm, event_type.strip(), detail.strip(), raw_line),
            )
            row = self._conn.execute(
                "SELECT * FROM wifi_events WHERE id = ?", (int(cur.lastrowid),)
            ).fetchone()
            return dict(row)

    def count_recent_wifi_events(
        self,
        *,
        event_types: Sequence[str],
        since_iso: str,
        mac: str | None = None,
    ) -> int:
        types = [t.strip() for t in event_types if t.strip()]
        if not types:
            return 0
        placeholders = ",".join("?" for _ in types)
        with self._read_connection() as conn:
            if mac:
                row = conn.execute(
                    f"""
                    SELECT COUNT(*) AS cnt FROM wifi_events
                    WHERE event_type IN ({placeholders}) AND mac = ? AND timestamp >= ?
                    """,
                    (*types, mac.strip().lower(), since_iso),
                ).fetchone()
            else:
                row = conn.execute(
                    f"""
                    SELECT COUNT(*) AS cnt FROM wifi_events
                    WHERE event_type IN ({placeholders}) AND timestamp >= ?
                    """,
                    (*types, since_iso),
                ).fetchone()
            return int(row["cnt"]) if row else 0

    def list_wifi_status(self, event_limit: int = 50) -> dict[str, Any]:
        with self._read_connection() as conn:
            client_rows = conn.execute(
                """
                SELECT
                    w.*,
                    d.custom_name,
                    d.hostname,
                    d.ip,
                    d.vendor,
                    d.category,
                    d.trusted
                FROM wifi_clients w
                LEFT JOIN devices d ON d.mac = w.mac
                ORDER BY w.signal_dbm DESC, w.mac ASC
                """
            ).fetchall()
            event_rows = conn.execute(
                """
                SELECT
                    e.*,
                    d.custom_name,
                    d.hostname
                FROM wifi_events e
                LEFT JOIN devices d ON d.mac = e.mac
                ORDER BY e.id DESC
                LIMIT ?
                """,
                (event_limit,),
            ).fetchall()

        clients = [
            {
                "mac": r["mac"],
                "iface": r["iface"],
                "ssid": r["ssid"],
                "band": r["band"],
                "signal_dbm": r["signal_dbm"],
                "rx_rate_mbps": r["rx_rate_mbps"],
                "tx_rate_mbps": r["tx_rate_mbps"],
                "updated_at": r["updated_at"],
                "device_name": str(
                    r["custom_name"] or r["hostname"] or r["mac"]
                ),
                "ip": str(r["ip"] or ""),
                "vendor": str(r["vendor"] or "Unknown"),
                "category": str(r["category"] or "guest"),
                "trusted": bool(r["trusted"]) if r["trusted"] is not None else False,
            }
            for r in client_rows
        ]
        events = [
            {
                "id": r["id"],
                "timestamp": r["timestamp"],
                "iface": r["iface"],
                "mac": r["mac"],
                "event_type": r["event_type"],
                "detail": r["detail"],
                "raw_line": r["raw_line"],
                "device_name": str(
                    r["custom_name"] or r["hostname"] or r["mac"] or "unknown"
                ),
            }
            for r in event_rows
        ]
        radios = self.list_wifi_radios()
        roaming_events = self.list_wifi_roaming_events(limit=event_limit)
        return {
            "clients": clients,
            "events": events,
            "radios": radios,
            "roaming_events": roaming_events,
        }

    def replace_wireguard_peers(
        self, peers: list[dict[str, Any]], *, updated_at: str | None = None
    ) -> int:
        ts_raw = updated_at or utc_now_iso()
        ts_dt = _parse_iso_dt(ts_raw) or utc_now()
        ts_utc = ts_dt.astimezone(timezone.utc).replace(microsecond=0).isoformat()
        day_utc = ts_dt.astimezone(timezone.utc).strftime("%Y-%m-%d")

        # Deduplicate by (iface, peer_key) so repeated entries in one snapshot
        # do not emit duplicate deltas.
        deduped: dict[tuple[str, str], dict[str, Any]] = {}
        for p in peers:
            iface = str(p.get("iface") or "").strip()
            peer_key = str(p.get("peer_key") or "").strip()
            if not iface or not peer_key:
                continue
            deduped[(iface, peer_key)] = p

        with self._lock:
            prev_rows = self._conn.execute(
                "SELECT iface, peer_key, rx_bytes, tx_bytes FROM wireguard_peers"
            ).fetchall()
            prev_by_key: dict[tuple[str, str], tuple[int, int]] = {
                (str(r["iface"]), str(r["peer_key"])): (
                    max(0, int(r["rx_bytes"] or 0)),
                    max(0, int(r["tx_bytes"] or 0)),
                )
                for r in prev_rows
            }

            self._conn.execute("DELETE FROM wireguard_peers")
            count = 0
            for (iface, peer_key), p in deduped.items():
                new_rx = max(0, int(p.get("rx_bytes") or 0))
                new_tx = max(0, int(p.get("tx_bytes") or 0))
                self._conn.execute(
                    """
                    INSERT OR REPLACE INTO wireguard_peers (
                        iface, peer_key, endpoint, allowed_ips,
                        latest_handshake, rx_bytes, tx_bytes, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        iface,
                        peer_key,
                        str(p.get("endpoint") or ""),
                        str(p.get("allowed_ips") or ""),
                        int(p.get("latest_handshake") or 0),
                        new_rx,
                        new_tx,
                        ts_utc,
                    ),
                )

                prev_counters = prev_by_key.get((iface, peer_key))
                if prev_counters is None:
                    # Fall back to the most recent raw sample in case the peer
                    # was briefly absent (e.g. interface reload / empty scrape).
                    last_raw = self._conn.execute(
                        """
                        SELECT rx_bytes, tx_bytes FROM wireguard_series_raw
                        WHERE iface = ? AND peer_key = ?
                        ORDER BY timestamp DESC, id DESC
                        LIMIT 1
                        """,
                        (iface, peer_key),
                    ).fetchone()
                    if last_raw is not None:
                        prev_counters = (
                            max(0, int(last_raw["rx_bytes"] or 0)),
                            max(0, int(last_raw["tx_bytes"] or 0)),
                        )

                if prev_counters is None:
                    # First observation of this peer: establish counter baseline
                    # without attributing historical lifetime bytes as a spike.
                    d_rx = 0
                    d_tx = 0
                    reset_detected = 0
                    is_baseline = True
                else:
                    prev_rx, prev_tx = prev_counters
                    reset_detected = 0
                    if new_rx >= prev_rx:
                        d_rx = new_rx - prev_rx
                    else:
                        d_rx = new_rx
                        reset_detected = 1
                    if new_tx >= prev_tx:
                        d_tx = new_tx - prev_tx
                    else:
                        d_tx = new_tx
                        reset_detected = 1
                    is_baseline = False

                if is_baseline or d_rx > 0 or d_tx > 0 or reset_detected:
                    self._conn.execute(
                        """
                        INSERT INTO wireguard_series_raw (
                            timestamp, iface, peer_key, rx_bytes, tx_bytes,
                            d_rx, d_tx, reset_detected
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            ts_utc,
                            iface,
                            peer_key,
                            new_rx,
                            new_tx,
                            d_rx,
                            d_tx,
                            reset_detected,
                        ),
                    )

                if d_rx > 0 or d_tx > 0 or reset_detected:
                    self._conn.execute(
                        """
                        INSERT INTO wireguard_series_daily (
                            day, iface, peer_key, d_rx, d_tx,
                            sample_count, reset_count, updated_at
                        ) VALUES (?, ?, ?, ?, ?, 1, ?, ?)
                        ON CONFLICT(day, iface, peer_key) DO UPDATE SET
                            d_rx = d_rx + excluded.d_rx,
                            d_tx = d_tx + excluded.d_tx,
                            sample_count = sample_count + 1,
                            reset_count = reset_count + excluded.reset_count,
                            updated_at = excluded.updated_at
                        """,
                        (
                            day_utc,
                            iface,
                            peer_key,
                            d_rx,
                            d_tx,
                            reset_detected,
                            ts_utc,
                        ),
                    )
                count += 1
            return count

    def get_wireguard_peer_totals(
        self, *, now: datetime | None = None
    ) -> dict[tuple[str, str], dict[str, int]]:
        """Aggregate 24h, 7d, and 30d WireGuard transfer deltas per (iface, peer_key).

        - 24h and 7d are summed directly from ``wireguard_series_raw`` (retained 7d).
        - 30d stitches ``wireguard_series_daily`` for UTC days strictly older than
          the 6-day raw horizon with recent totals (avoiding double-counting while
          preserving totals after raw rows older than 7d are pruned).
        """
        now_dt = (now or utc_now()).astimezone(timezone.utc).replace(microsecond=0)
        since_24h = (now_dt - timedelta(hours=24)).isoformat()
        since_7d = (now_dt - timedelta(days=7)).isoformat()
        split_day = (now_dt - timedelta(days=6)).strftime("%Y-%m-%d")
        split_ts = f"{split_day}T00:00:00+00:00"
        since_30d_day = (now_dt - timedelta(days=30)).strftime("%Y-%m-%d")

        with self._read_connection() as conn:
            rows_24h = conn.execute(
                """
                SELECT iface, peer_key,
                       COALESCE(SUM(d_rx), 0) AS d_rx,
                       COALESCE(SUM(d_tx), 0) AS d_tx
                FROM wireguard_series_raw
                WHERE timestamp >= ?
                GROUP BY iface, peer_key
                """,
                (since_24h,),
            ).fetchall()
            rows_7d = conn.execute(
                """
                SELECT iface, peer_key,
                       COALESCE(SUM(d_rx), 0) AS d_rx,
                       COALESCE(SUM(d_tx), 0) AS d_tx
                FROM wireguard_series_raw
                WHERE timestamp >= ?
                GROUP BY iface, peer_key
                """,
                (since_7d,),
            ).fetchall()
            rows_raw_recent = conn.execute(
                """
                SELECT iface, peer_key,
                       COALESCE(SUM(d_rx), 0) AS d_rx,
                       COALESCE(SUM(d_tx), 0) AS d_tx
                FROM wireguard_series_raw
                WHERE timestamp >= ?
                GROUP BY iface, peer_key
                """,
                (split_ts,),
            ).fetchall()
            rows_daily_recent = conn.execute(
                """
                SELECT iface, peer_key,
                       COALESCE(SUM(d_rx), 0) AS d_rx,
                       COALESCE(SUM(d_tx), 0) AS d_tx
                FROM wireguard_series_daily
                WHERE day >= ?
                GROUP BY iface, peer_key
                """,
                (split_day,),
            ).fetchall()
            rows_daily_older = conn.execute(
                """
                SELECT iface, peer_key,
                       COALESCE(SUM(d_rx), 0) AS d_rx,
                       COALESCE(SUM(d_tx), 0) AS d_tx
                FROM wireguard_series_daily
                WHERE day >= ? AND day < ?
                GROUP BY iface, peer_key
                """,
                (since_30d_day, split_day),
            ).fetchall()

        map_24h = {
            (str(r["iface"]), str(r["peer_key"])): (int(r["d_rx"]), int(r["d_tx"]))
            for r in rows_24h
        }
        map_7d = {
            (str(r["iface"]), str(r["peer_key"])): (int(r["d_rx"]), int(r["d_tx"]))
            for r in rows_7d
        }
        map_raw_recent = {
            (str(r["iface"]), str(r["peer_key"])): (int(r["d_rx"]), int(r["d_tx"]))
            for r in rows_raw_recent
        }
        map_daily_recent = {
            (str(r["iface"]), str(r["peer_key"])): (int(r["d_rx"]), int(r["d_tx"]))
            for r in rows_daily_recent
        }
        map_daily_older = {
            (str(r["iface"]), str(r["peer_key"])): (int(r["d_rx"]), int(r["d_tx"]))
            for r in rows_daily_older
        }

        all_keys = (
            set(map_24h)
            | set(map_7d)
            | set(map_raw_recent)
            | set(map_daily_recent)
            | set(map_daily_older)
        )
        totals: dict[tuple[str, str], dict[str, int]] = {}
        for key in all_keys:
            rx_24h, tx_24h = map_24h.get(key, (0, 0))
            rx_7d, tx_7d = map_7d.get(key, (0, 0))
            raw_rec_rx, raw_rec_tx = map_raw_recent.get(key, (0, 0))
            day_rec_rx, day_rec_tx = map_daily_recent.get(key, (0, 0))
            day_old_rx, day_old_tx = map_daily_older.get(key, (0, 0))

            rx_7d = max(rx_7d, rx_24h)
            tx_7d = max(tx_7d, tx_24h)
            rx_30d = max(day_old_rx + max(raw_rec_rx, day_rec_rx), rx_7d)
            tx_30d = max(day_old_tx + max(raw_rec_tx, day_rec_tx), tx_7d)
            totals[key] = {
                "rx_24h": rx_24h,
                "tx_24h": tx_24h,
                "rx_7d": rx_7d,
                "tx_7d": tx_7d,
                "rx_30d": rx_30d,
                "tx_30d": tx_30d,
            }
        return totals

    def get_wireguard_history(
        self,
        *,
        range_key: str = "7d",
        iface: str | None = None,
        peer_key: str | None = None,
        now: datetime | None = None,
    ) -> dict[str, Any]:
        """Return per-peer WireGuard windowed totals and bucketed transfer series."""
        if range_key not in ("24h", "7d", "30d"):
            range_key = "7d"
        now_dt = (now or utc_now()).astimezone(timezone.utc).replace(microsecond=0)
        since_24h = (now_dt - timedelta(hours=24)).isoformat()
        since_7d = (now_dt - timedelta(days=7)).isoformat()
        split_day = (now_dt - timedelta(days=6)).strftime("%Y-%m-%d")
        split_ts = f"{split_day}T00:00:00+00:00"
        since_30d_day = (now_dt - timedelta(days=30)).strftime("%Y-%m-%d")

        iface_filter = (iface or "").strip()
        peer_filter = (peer_key or "").strip()

        totals_by_key = self.get_wireguard_peer_totals(now=now_dt)

        with self._read_connection() as conn:
            active_rows = conn.execute(
                "SELECT * FROM wireguard_peers ORDER BY iface ASC, peer_key ASC"
            ).fetchall()

            series_by_key: dict[tuple[str, str], list[dict[str, Any]]] = {}
            if range_key == "24h":
                s_rows = conn.execute(
                    """
                    SELECT iface, peer_key,
                           substr(timestamp, 1, 13) || ':00:00+00:00' AS bucket,
                           COALESCE(SUM(d_rx), 0) AS d_rx,
                           COALESCE(SUM(d_tx), 0) AS d_tx,
                           COALESCE(SUM(reset_detected), 0) AS resets
                    FROM wireguard_series_raw
                    WHERE timestamp >= ?
                    GROUP BY iface, peer_key, bucket
                    ORDER BY bucket ASC
                    """,
                    (since_24h,),
                ).fetchall()
                for r in s_rows:
                    series_by_key.setdefault(
                        (str(r["iface"]), str(r["peer_key"])), []
                    ).append(
                        {
                            "bucket": str(r["bucket"]),
                            "d_rx": int(r["d_rx"]),
                            "d_tx": int(r["d_tx"]),
                            "resets": int(r["resets"]),
                        }
                    )
            elif range_key == "7d":
                s_rows = conn.execute(
                    """
                    SELECT iface, peer_key,
                           substr(timestamp, 1, 10) AS bucket,
                           COALESCE(SUM(d_rx), 0) AS d_rx,
                           COALESCE(SUM(d_tx), 0) AS d_tx,
                           COALESCE(SUM(reset_detected), 0) AS resets
                    FROM wireguard_series_raw
                    WHERE timestamp >= ?
                    GROUP BY iface, peer_key, bucket
                    ORDER BY bucket ASC
                    """,
                    (since_7d,),
                ).fetchall()
                for r in s_rows:
                    series_by_key.setdefault(
                        (str(r["iface"]), str(r["peer_key"])), []
                    ).append(
                        {
                            "bucket": str(r["bucket"]),
                            "d_rx": int(r["d_rx"]),
                            "d_tx": int(r["d_tx"]),
                            "resets": int(r["resets"]),
                        }
                    )
            else:
                daily_rows = conn.execute(
                    """
                    SELECT iface, peer_key, day AS bucket,
                           d_rx, d_tx, reset_count AS resets
                    FROM wireguard_series_daily
                    WHERE day >= ?
                    ORDER BY day ASC
                    """,
                    (since_30d_day,),
                ).fetchall()
                raw_recent_rows = conn.execute(
                    """
                    SELECT iface, peer_key,
                           substr(timestamp, 1, 10) AS bucket,
                           COALESCE(SUM(d_rx), 0) AS d_rx,
                           COALESCE(SUM(d_tx), 0) AS d_tx,
                           COALESCE(SUM(reset_detected), 0) AS resets
                    FROM wireguard_series_raw
                    WHERE timestamp >= ?
                    GROUP BY iface, peer_key, bucket
                    ORDER BY bucket ASC
                    """,
                    (split_ts,),
                ).fetchall()
                merged_buckets: dict[tuple[str, str], dict[str, dict[str, Any]]] = {}
                for r in daily_rows:
                    k = (str(r["iface"]), str(r["peer_key"]))
                    b = str(r["bucket"])
                    merged_buckets.setdefault(k, {})[b] = {
                        "bucket": b,
                        "d_rx": int(r["d_rx"]),
                        "d_tx": int(r["d_tx"]),
                        "resets": int(r["resets"]),
                    }
                for r in raw_recent_rows:
                    k = (str(r["iface"]), str(r["peer_key"]))
                    b = str(r["bucket"])
                    existing = merged_buckets.setdefault(k, {}).get(b)
                    if existing is None:
                        merged_buckets[k][b] = {
                            "bucket": b,
                            "d_rx": int(r["d_rx"]),
                            "d_tx": int(r["d_tx"]),
                            "resets": int(r["resets"]),
                        }
                    else:
                        existing["d_rx"] = max(existing["d_rx"], int(r["d_rx"]))
                        existing["d_tx"] = max(existing["d_tx"], int(r["d_tx"]))
                        existing["resets"] = max(existing["resets"], int(r["resets"]))
                for k, buckets_map in merged_buckets.items():
                    series_by_key[k] = [
                        buckets_map[b] for b in sorted(buckets_map.keys())
                    ]

        active_by_key = {
            (str(r["iface"]), str(r["peer_key"])): dict(r) for r in active_rows
        }
        all_keys = sorted(set(active_by_key) | set(totals_by_key) | set(series_by_key))
        peers_out: list[dict[str, Any]] = []
        for k in all_keys:
            if iface_filter and k[0] != iface_filter:
                continue
            if peer_filter and k[1] != peer_filter:
                continue
            active_info = active_by_key.get(k)
            totals = totals_by_key.get(k)
            peers_out.append(
                {
                    "iface": k[0],
                    "peer_key": k[1],
                    "endpoint": str(active_info["endpoint"]) if active_info else "",
                    "allowed_ips": str(active_info["allowed_ips"]) if active_info else "",
                    "latest_handshake": int(active_info["latest_handshake"])
                    if active_info
                    else 0,
                    "rx_bytes": int(active_info["rx_bytes"]) if active_info else 0,
                    "tx_bytes": int(active_info["tx_bytes"]) if active_info else 0,
                    "updated_at": str(active_info["updated_at"]) if active_info else "",
                    "active": active_info is not None,
                    "rx_24h": totals["rx_24h"] if totals else 0,
                    "tx_24h": totals["tx_24h"] if totals else 0,
                    "rx_7d": totals["rx_7d"] if totals else 0,
                    "tx_7d": totals["tx_7d"] if totals else 0,
                    "rx_30d": totals["rx_30d"] if totals else 0,
                    "tx_30d": totals["tx_30d"] if totals else 0,
                    "series": series_by_key.get(k, []),
                }
            )
        return {"range": range_key, "peers": peers_out}

    def insert_wan_probes(self, results: list[dict[str, Any]]) -> int:
        if not results:
            return 0
        with self._lock:
            count = 0
            for r in results:
                ts = str(r.get("timestamp") or utc_now_iso())
                target = str(r.get("target") or "").strip()
                if not target:
                    continue
                success = 1 if r.get("success") else 0
                lat = r.get("latency_ms")
                lat_val = float(lat) if lat is not None else None
                err = str(r.get("error") or "")[:240]
                self._conn.execute(
                    """
                    INSERT INTO wan_probes (timestamp, target, success, latency_ms, error)
                    VALUES (?, ?, ?, ?, ?)
                    """,
                    (ts, target, success, lat_val, err),
                )
                count += 1
            return count

    def get_wan_probe_summary(self, hours: int = 24) -> dict[str, Any]:
        since_iso = (utc_now() - timedelta(hours=hours)).isoformat()
        with self._read_connection() as conn:
            rows = conn.execute(
                """
                SELECT * FROM wan_probes
                WHERE timestamp >= ?
                ORDER BY id DESC
                LIMIT 2000
                """,
                (since_iso,),
            ).fetchall()

        if not rows:
            return {
                "overall_uptime_pct": None,
                "avg_latency_ms": None,
                "targets": [],
                "recent": [],
            }

        total = len(rows)
        total_ok = sum(1 for r in rows if r["success"])
        all_latencies = [
            float(r["latency_ms"])
            for r in rows
            if r["success"] and r["latency_ms"] is not None
        ]

        by_target: dict[str, list[sqlite3.Row]] = {}
        for r in rows:
            by_target.setdefault(str(r["target"]), []).append(r)

        targets_summary: list[dict[str, Any]] = []
        for target, t_rows in sorted(by_target.items()):
            t_ok = sum(1 for r in t_rows if r["success"])
            t_lats = [
                float(r["latency_ms"])
                for r in t_rows
                if r["success"] and r["latency_ms"] is not None
            ]
            latest = t_rows[0]
            targets_summary.append(
                {
                    "target": target,
                    "uptime_pct": round((t_ok / len(t_rows)) * 100.0, 2),
                    "avg_latency_ms": round(sum(t_lats) / len(t_lats), 1)
                    if t_lats
                    else None,
                    "latest_success": bool(latest["success"]),
                    "latest_latency_ms": latest["latency_ms"],
                    "latest_timestamp": latest["timestamp"],
                    "sample_count": len(t_rows),
                }
            )

        recent = [
            {
                "id": r["id"],
                "timestamp": r["timestamp"],
                "target": r["target"],
                "success": bool(r["success"]),
                "latency_ms": r["latency_ms"],
                "error": r["error"],
            }
            for r in reversed(rows[:60])
        ]
        return {
            "overall_uptime_pct": round((total_ok / total) * 100.0, 2),
            "avg_latency_ms": round(sum(all_latencies) / len(all_latencies), 1)
            if all_latencies
            else None,
            "targets": targets_summary,
            "recent": recent,
        }

    @staticmethod
    def _hydrate_wan_outage(row: sqlite3.Row) -> dict[str, Any]:
        d = dict(row)
        raw_targets = str(d.get("targets_down") or "").strip()
        targets: list[str] = []
        if raw_targets:
            if raw_targets.startswith("["):
                try:
                    parsed = json.loads(raw_targets)
                    if isinstance(parsed, list):
                        targets = [str(t).strip() for t in parsed if str(t).strip()]
                except json.JSONDecodeError:
                    targets = [t.strip() for t in raw_targets.split(",") if t.strip()]
            else:
                targets = [t.strip() for t in raw_targets.split(",") if t.strip()]
        d["targets_down"] = targets
        return d

    @staticmethod
    def _serialize_targets_down(targets_down: Sequence[str]) -> str:
        return ",".join(
            sorted({str(t).strip() for t in targets_down if str(t).strip()})
        )

    def open_wan_outage(
        self,
        *,
        started_at: str | None = None,
        targets_down: Sequence[str] = (),
    ) -> dict[str, Any]:
        ts = started_at or utc_now_iso()
        targets_str = self._serialize_targets_down(targets_down)
        with self._lock:
            cur = self._conn.execute(
                """
                INSERT INTO wan_outages (started_at, ended_at, duration_s, targets_down)
                VALUES (?, NULL, NULL, ?)
                """,
                (ts, targets_str),
            )
            row = self._conn.execute(
                "SELECT * FROM wan_outages WHERE id = ?", (int(cur.lastrowid),)
            ).fetchone()
            return self._hydrate_wan_outage(row)

    def update_wan_outage_targets(
        self, outage_id: int, targets_down: Sequence[str]
    ) -> dict[str, Any] | None:
        targets_str = self._serialize_targets_down(targets_down)
        with self._lock:
            self._conn.execute(
                "UPDATE wan_outages SET targets_down = ? WHERE id = ?",
                (targets_str, outage_id),
            )
            row = self._conn.execute(
                "SELECT * FROM wan_outages WHERE id = ?", (outage_id,)
            ).fetchone()
            return self._hydrate_wan_outage(row) if row else None

    def close_wan_outage(
        self, outage_id: int, *, ended_at: str | None = None
    ) -> dict[str, Any] | None:
        end_ts = ended_at or utc_now_iso()
        with self._lock:
            existing = self._conn.execute(
                "SELECT * FROM wan_outages WHERE id = ?", (outage_id,)
            ).fetchone()
            if existing is None:
                return None
            if existing["ended_at"] is not None:
                return self._hydrate_wan_outage(existing)
            start_dt = _parse_iso_dt(str(existing["started_at"]))
            end_dt = _parse_iso_dt(end_ts)
            if start_dt is not None and end_dt is not None:
                duration_s = max(0, int(round((end_dt - start_dt).total_seconds())))
            else:
                duration_s = 0
            self._conn.execute(
                "UPDATE wan_outages SET ended_at = ?, duration_s = ? WHERE id = ?",
                (end_ts, duration_s, outage_id),
            )
            row = self._conn.execute(
                "SELECT * FROM wan_outages WHERE id = ?", (outage_id,)
            ).fetchone()
            return self._hydrate_wan_outage(row) if row else None

    def get_open_wan_outage(self) -> dict[str, Any] | None:
        with self._read_connection() as conn:
            row = conn.execute(
                "SELECT * FROM wan_outages WHERE ended_at IS NULL ORDER BY id DESC LIMIT 1"
            ).fetchone()
            return self._hydrate_wan_outage(row) if row else None

    def get_latest_failed_wan_probe_timestamp(
        self, *, since_iso: str | None = None
    ) -> str | None:
        with self._read_connection() as conn:
            if since_iso:
                row = conn.execute(
                    """
                    SELECT MAX(timestamp) AS ts FROM wan_probes
                    WHERE success = 0 AND timestamp >= ?
                    """,
                    (since_iso,),
                ).fetchone()
            else:
                row = conn.execute(
                    "SELECT MAX(timestamp) AS ts FROM wan_probes WHERE success = 0"
                ).fetchone()
            return str(row["ts"]) if row and row["ts"] else None

    def count_failed_wan_probe_sweeps(
        self, *, since_iso: str, cluster_gap_seconds: float = 5.0
    ) -> int:
        """Count distinct failed probe sweeps since ``since_iso`` by timestamp clusters."""
        with self._read_connection() as conn:
            rows = conn.execute(
                """
                SELECT timestamp FROM wan_probes
                WHERE success = 0 AND timestamp >= ?
                ORDER BY timestamp ASC, id ASC
                """,
                (since_iso,),
            ).fetchall()
        sweeps = 0
        last_dt: datetime | None = None
        for r in rows:
            dt = _parse_iso_dt(str(r["timestamp"]))
            if dt is None:
                continue
            if last_dt is None or (dt - last_dt).total_seconds() > cluster_gap_seconds:
                sweeps += 1
            last_dt = dt
        return sweeps

    def list_wan_outages(self, limit: int = 20) -> list[dict[str, Any]]:
        with self._read_connection() as conn:
            rows = conn.execute(
                """
                SELECT * FROM wan_outages
                ORDER BY (ended_at IS NULL) DESC, started_at DESC, id DESC
                LIMIT ?
                """,
                (max(1, int(limit)),),
            ).fetchall()
        return [self._hydrate_wan_outage(r) for r in rows]

    def get_wan_outage_summary(
        self, hours: int = 24, limit: int = 20
    ) -> dict[str, Any]:
        since_iso = (utc_now() - timedelta(hours=hours)).isoformat()
        with self._read_connection() as conn:
            count_row = conn.execute(
                """
                SELECT COUNT(*) AS cnt
                FROM wan_outages
                WHERE started_at >= ? OR ended_at IS NULL OR ended_at >= ?
                """,
                (since_iso, since_iso),
            ).fetchone()
            rows = conn.execute(
                """
                SELECT * FROM wan_outages
                ORDER BY (ended_at IS NULL) DESC, started_at DESC, id DESC
                LIMIT ?
                """,
                (max(1, int(limit)),),
            ).fetchall()
        return {
            "count_24h": int(count_row["cnt"]) if count_row else 0,
            "recent": [self._hydrate_wan_outage(r) for r in rows],
        }

    def get_settings(self) -> dict[str, Any]:
        merged: dict[str, Any] = {
            k: (dict(v) if isinstance(v, dict) else v)
            for k, v in DEFAULT_APP_SETTINGS.items()
        }
        with self._read_connection() as conn:
            rows = conn.execute("SELECT key, value_json FROM app_settings").fetchall()
        for r in rows:
            key = str(r["key"])
            if key not in DEFAULT_APP_SETTINGS:
                continue
            try:
                val = json.loads(r["value_json"])
            except json.JSONDecodeError:
                continue
            if isinstance(DEFAULT_APP_SETTINGS[key], dict) and not isinstance(val, dict):
                continue
            if isinstance(DEFAULT_APP_SETTINGS[key], bool):
                val = bool(val)
            merged[key] = val
        return merged

    def update_settings(self, patch: dict[str, Any]) -> dict[str, Any]:
        now_iso = utc_now_iso()
        with self._lock:
            for key, val in patch.items():
                if key not in DEFAULT_APP_SETTINGS or val is None:
                    continue
                self._conn.execute(
                    """
                    INSERT INTO app_settings (key, value_json, updated_at)
                    VALUES (?, ?, ?)
                    ON CONFLICT(key) DO UPDATE SET
                        value_json = excluded.value_json,
                        updated_at = excluded.updated_at
                    """,
                    (key, json.dumps(val), now_iso),
                )
        return self.get_settings()

    # --- Web Push Subscriptions ---
    def upsert_push_subscription(
        self,
        *,
        endpoint: str,
        p256dh: str,
        auth: str,
        user_agent: str = "",
        label: str = "",
    ) -> dict[str, Any]:
        now_iso = utc_now_iso()
        clean_ep = endpoint.strip()
        clean_p256dh = p256dh.strip()
        clean_auth = auth.strip()
        clean_ua = user_agent.strip()[:256]
        clean_label = label.strip()[:120]
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO push_subscriptions (
                    endpoint, p256dh, auth, user_agent, label,
                    created_at, updated_at, last_success_at, last_error
                ) VALUES (?, ?, ?, ?, ?, ?, ?, NULL, '')
                ON CONFLICT(endpoint) DO UPDATE SET
                    p256dh = excluded.p256dh,
                    auth = excluded.auth,
                    user_agent = CASE
                        WHEN excluded.user_agent != '' THEN excluded.user_agent
                        ELSE push_subscriptions.user_agent
                    END,
                    label = CASE
                        WHEN excluded.label != '' THEN excluded.label
                        ELSE push_subscriptions.label
                    END,
                    updated_at = excluded.updated_at,
                    last_error = ''
                """,
                (
                    clean_ep,
                    clean_p256dh,
                    clean_auth,
                    clean_ua,
                    clean_label,
                    now_iso,
                    now_iso,
                ),
            )
            row = self._conn.execute(
                "SELECT * FROM push_subscriptions WHERE endpoint = ?",
                (clean_ep,),
            ).fetchone()
            return dict(row)

    def delete_push_subscription(self, endpoint: str) -> bool:
        clean_ep = endpoint.strip()
        if not clean_ep:
            return False
        with self._lock:
            cur = self._conn.execute(
                "DELETE FROM push_subscriptions WHERE endpoint = ?",
                (clean_ep,),
            )
            return cur.rowcount > 0

    def delete_push_subscription_by_id(self, sub_id: int) -> bool:
        with self._lock:
            cur = self._conn.execute(
                "DELETE FROM push_subscriptions WHERE id = ?",
                (int(sub_id),),
            )
            return cur.rowcount > 0

    def list_push_subscriptions(self) -> list[dict[str, Any]]:
        with self._read_connection() as conn:
            rows = conn.execute(
                "SELECT * FROM push_subscriptions ORDER BY id DESC"
            ).fetchall()
        return [dict(r) for r in rows]

    def count_push_subscriptions(self) -> int:
        with self._read_connection() as conn:
            row = conn.execute(
                "SELECT COUNT(*) AS cnt FROM push_subscriptions"
            ).fetchone()
        return int(row["cnt"]) if row else 0

    def record_push_delivery_result(
        self,
        endpoint: str,
        *,
        success: bool,
        error: str = "",
    ) -> None:
        clean_ep = endpoint.strip()
        if not clean_ep:
            return
        now_iso = utc_now_iso()
        clean_err = (error or "").strip()[:240]
        with self._lock:
            if success:
                self._conn.execute(
                    """
                    UPDATE push_subscriptions
                    SET last_success_at = ?, last_error = '', updated_at = ?
                    WHERE endpoint = ?
                    """,
                    (now_iso, now_iso, clean_ep),
                )
            else:
                self._conn.execute(
                    """
                    UPDATE push_subscriptions
                    SET last_error = ?, updated_at = ?
                    WHERE endpoint = ?
                    """,
                    (clean_err, now_iso, clean_ep),
                )

    def get_db_size_bytes(self) -> int:
        total = 0
        for suffix in ("", "-wal", "-shm"):
            p = Path(f"{self.db_path}{suffix}")
            try:
                if p.exists():
                    total += p.stat().st_size
            except OSError:
                continue
        return total

    def auto_expire_stale_alerts(
        self,
        *,
        max_age_hours: int | None = None,
        now: datetime | None = None,
    ) -> int:
        """Auto-acknowledge open ``normal`` and ``worth_a_look`` alerts older than ``max_age_hours``.

        Leaves ``suspicious`` alerts open for explicit review. ``max_age_hours <= 0`` disables expiry.
        """
        if max_age_hours is None:
            cfg = self.get_settings()
            try:
                hours = max(
                    0,
                    int(
                        cfg.get(
                            "alert_auto_expire_hours",
                            DEFAULT_APP_SETTINGS["alert_auto_expire_hours"],
                        )
                    ),
                )
            except (TypeError, ValueError):
                hours = int(DEFAULT_APP_SETTINGS["alert_auto_expire_hours"])
        else:
            hours = max(0, int(max_age_hours))

        if hours <= 0:
            return 0

        now_dt = now if now is not None else utc_now()
        if now_dt.tzinfo is None:
            now_dt = now_dt.replace(tzinfo=timezone.utc)
        cutoff = (now_dt - timedelta(hours=hours)).replace(microsecond=0).isoformat()
        with self._lock:
            cur = self._conn.execute(
                """
                UPDATE alerts
                SET status = 'acknowledged'
                WHERE status = 'open'
                  AND severity IN ('normal', 'worth_a_look')
                  AND last_seen_at < ?
                """,
                (cutoff,),
            )
            expired = cur.rowcount
        if expired > 0:
            logger.info(
                "Auto-expired %d stale open alerts older than %dh", expired, hours
            )
        return expired

    def prune_old_records(
        self,
        retention_days: int,
        *,
        wg_raw_retention_days: int = WIREGUARD_RAW_RETENTION_DAYS,
        wg_daily_retention_days: int = WIREGUARD_DAILY_RETENTION_DAYS,
    ) -> int:
        if retention_days <= 0:
            return 0
        now = utc_now()
        self.auto_expire_stale_alerts(now=now)
        cutoff = (now - timedelta(days=retention_days)).isoformat()
        wg_raw_cutoff = (now - timedelta(days=max(1, wg_raw_retention_days))).isoformat()
        wg_daily_days = max(retention_days, max(30, wg_daily_retention_days))
        wg_daily_cutoff_day = (now - timedelta(days=wg_daily_days)).strftime("%Y-%m-%d")
        with self._lock:
            cur = self._conn.execute(
                "DELETE FROM dns_queries WHERE timestamp < ?", (cutoff,)
            )
            deleted = cur.rowcount
            extra_deleted = 0
            extra_deleted += self._conn.execute(
                "DELETE FROM device_domains WHERE last_seen < ?", (cutoff,)
            ).rowcount
            extra_deleted += self._conn.execute(
                "DELETE FROM device_events WHERE created_at < ?", (cutoff,)
            ).rowcount
            extra_deleted += self._conn.execute(
                "DELETE FROM alerts WHERE status = 'acknowledged' AND last_seen_at < ?",
                (cutoff,),
            ).rowcount
            extra_deleted += self._conn.execute(
                "DELETE FROM mute_rules WHERE expires_at IS NOT NULL AND expires_at < ?",
                (cutoff,),
            ).rowcount
            extra_deleted += self._conn.execute(
                "DELETE FROM router_snapshots WHERE timestamp < ?", (cutoff,)
            ).rowcount
            extra_deleted += self._conn.execute(
                "DELETE FROM wifi_events WHERE timestamp < ?", (cutoff,)
            ).rowcount
            extra_deleted += self._conn.execute(
                "DELETE FROM wifi_roaming_events WHERE timestamp < ?", (cutoff,)
            ).rowcount
            extra_deleted += self._conn.execute(
                "DELETE FROM wifi_signal_history WHERE timestamp < ?", (cutoff,)
            ).rowcount
            extra_deleted += self._conn.execute(
                "DELETE FROM wan_probes WHERE timestamp < ?", (cutoff,)
            ).rowcount
            extra_deleted += self._conn.execute(
                "DELETE FROM wan_outages WHERE ended_at IS NOT NULL AND ended_at < ?",
                (cutoff,),
            ).rowcount
            extra_deleted += self._conn.execute(
                "DELETE FROM wireguard_series_raw WHERE timestamp < ?",
                (wg_raw_cutoff,),
            ).rowcount
            extra_deleted += self._conn.execute(
                "DELETE FROM wireguard_series_daily WHERE day < ?",
                (wg_daily_cutoff_day,),
            ).rowcount
            if deleted > 0 or extra_deleted > 0:
                self._run_post_prune_maintenance()
        # Flush buffered time-of-week baselines during periodic maintenance without
        # pruning them, preserving long-term seasonal baselines past raw log retention.
        self.query_baselines.flush()
        return deleted

    def _checkpoint_wal_truncate(self) -> bool:
        """Run ``PRAGMA wal_checkpoint(TRUNCATE)`` while holding ``self._lock``.

        Returns True when the WAL was fully checkpointed and truncated, or False
        when a concurrent reader/writer prevented completion. Never raises on
        busy/locked errors so periodic retention maintenance stays resilient.
        """
        try:
            row = self._conn.execute("PRAGMA wal_checkpoint(TRUNCATE);").fetchone()
        except sqlite3.OperationalError as exc:
            logger.warning(
                "SQLite WAL TRUNCATE checkpoint skipped (busy/locked): %s", exc
            )
            return False
        if row is None:
            return True
        busy = int(row[0])
        if busy != 0:
            logger.warning(
                "SQLite WAL TRUNCATE checkpoint incomplete (busy=%d, log=%d, checkpointed=%d)",
                busy,
                int(row[1]),
                int(row[2]),
            )
            return False
        return True

    def _should_vacuum(self, page_count: int, freelist_count: int) -> bool:
        return (
            page_count > 0
            and freelist_count > self.VACUUM_MIN_FREELIST_PAGES
            and (freelist_count / page_count) > self.VACUUM_MIN_FREELIST_RATIO
        )

    def _run_post_prune_maintenance(self) -> bool:
        """Truncate WAL after pruning and conditionally VACUUM if heavily fragmented.

        Must be called while holding ``self._lock``. Returns True if ``VACUUM`` ran.
        """
        if self._conn.in_transaction:
            self._conn.commit()
        if not self._checkpoint_wal_truncate():
            return False

        try:
            page_row = self._conn.execute("PRAGMA page_count;").fetchone()
            freelist_row = self._conn.execute("PRAGMA freelist_count;").fetchone()
        except sqlite3.OperationalError as exc:
            logger.warning("SQLite freelist inspection skipped (busy/locked): %s", exc)
            return False

        page_count = int(page_row[0]) if page_row else 0
        freelist_count = int(freelist_row[0]) if freelist_row else 0
        if not self._should_vacuum(page_count, freelist_count):
            return False

        if self._conn.in_transaction:
            self._conn.commit()
        try:
            self._conn.execute("VACUUM;")
        except sqlite3.OperationalError as exc:
            logger.warning(
                "SQLite conditional VACUUM skipped (busy/locked, pages=%d, freelist=%d): %s",
                page_count,
                freelist_count,
                exc,
            )
            return False

        # VACUUM in WAL mode writes rebuilt pages through -wal; re-checkpoint to
        # persist the compacted main DB file and truncate -wal back to 0 bytes.
        self._checkpoint_wal_truncate()
        logger.info(
            "SQLite conditional VACUUM completed (reclaimed %d/%d free pages)",
            freelist_count,
            page_count,
        )
        return True
