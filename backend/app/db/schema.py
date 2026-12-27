"""SQLite schema, defaults, time helpers, and backwards-compatible migrations."""

from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from typing import Any

DEFAULT_APP_SETTINGS: dict[str, Any] = {
    "new_domain_burst_threshold": 10,
    "new_domain_burst_suspicious": 25,
    "query_spike_floor": 200,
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


# These alerts stay open until acknowledged or resolved. Their rows are kept, because they
# record which release was already announced, so that it is not announced again.
OPENWRT_UPDATE_RULE_ID = "openwrt_update"

# How long the original text of a DNS log line is kept. Its parsed columns stay for the
# full retention period.
RAW_LINE_HOURS = 24
# The original line of a `dns_queries` row. Rows stored by 0.8.0 or older have their own.
DNS_RAW_LINE_SQL = """COALESCE(
    NULLIF(raw_line, ''),
    (SELECT r.raw_line FROM dns_raw_lines r WHERE r.id = dns_queries.id),
    ''
)"""

# The response codes that are looked up through an index: about 1 in 12 rows. SQLite only
# uses this partial index if the query repeats its condition, INDEXED_RCODE_SQL.
INDEXED_RCODES = ("BLOCKED", "LOCAL_NXDOMAIN", "NXDOMAIN", "SERVFAIL")
INDEXED_RCODE_SQL = f"rcode IN {INDEXED_RCODES}"
# Not `idx_dns_queries_rcode`, the full index that 0.8.0 creates if it is missing.
RCODE_INDEX = "idx_dns_queries_rcode_lookup"
CREATE_RCODE_INDEX_SQL = f"""
CREATE INDEX IF NOT EXISTS {RCODE_INDEX} ON dns_queries(rcode, timestamp DESC)
WHERE {INDEXED_RCODE_SQL}
"""

# Delete the mark of the hour that a changed row belongs to: the last one that starts
# before the timestamp, if it has not ended by then. As triggers, they cannot be forgotten
# in new code, and also run for other programs that write to the file, such as 0.8.0.
# `id`, `query_id`, and `raw_line` are not counted. claim_udp_line() changes the last one.
_UNMARK_HOUR_SQL = """
    DELETE FROM dns_counted_hours
    WHERE hour = (
        SELECT hour FROM dns_counted_hours
        WHERE hour <= {row}.timestamp ORDER BY hour DESC LIMIT 1
    ) AND until > {row}.timestamp;"""
DNS_HOUR_TRIGGERS_SQL = f"""
CREATE TRIGGER IF NOT EXISTS dns_queries_insert_unmarks_hour AFTER INSERT ON dns_queries
BEGIN {_UNMARK_HOUR_SQL.format(row="NEW")} END;
CREATE TRIGGER IF NOT EXISTS dns_queries_delete_unmarks_hour AFTER DELETE ON dns_queries
BEGIN {_UNMARK_HOUR_SQL.format(row="OLD")} END;
CREATE TRIGGER IF NOT EXISTS dns_queries_update_unmarks_hour AFTER UPDATE OF
    timestamp, client_ip, client_mac, query_type, domain, action, rcode, domain_tag,
    upstream_or_reply ON dns_queries
BEGIN {_UNMARK_HOUR_SQL.format(row="OLD")} {_UNMARK_HOUR_SQL.format(row="NEW")} END;
"""

WIREGUARD_RAW_RETENTION_DAYS = 7
WIREGUARD_DAILY_RETENTION_DAYS = 90
DEFAULT_ALERT_ROLLUP_WINDOW_HOURS = 24
DEFAULT_ALERT_ROLLUP_WINDOW_MINUTES = DEFAULT_ALERT_ROLLUP_WINDOW_HOURS * 60
WIFI_SIGNAL_MIN_INTERVAL_SECONDS = 300
WIFI_SIGNAL_CHANGE_THRESHOLD_DBM = 3
WIFI_ROAM_FALLBACK_WINDOW_SECONDS = 1800
WIFI_ROAM_DEDUP_WINDOW_SECONDS = 300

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

CREATE TABLE IF NOT EXISTS device_addresses (
    address TEXT PRIMARY KEY,
    mac TEXT NOT NULL,
    first_seen TEXT NOT NULL,
    last_seen TEXT NOT NULL,
    backfilled INTEGER NOT NULL DEFAULT 0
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

-- The original line of a `dns_queries` row, by its `id`, for RAW_LINE_HOURS. In its own
-- table, because blanking a column leaves gaps in pages that SQLite does not reuse.
CREATE TABLE IF NOT EXISTS dns_raw_lines (
    id INTEGER PRIMARY KEY,
    raw_line TEXT NOT NULL
);

-- Hours of `dns_queries` that are counted in the four tables below, see dns_hours.py.
-- Only use counts whose hour has the state `complete` here. `counting`: not finished.
-- `odd`: has timestamps that cannot be counted by minute, so its rows are always read.
CREATE TABLE IF NOT EXISTS dns_counted_hours (
    hour TEXT PRIMARY KEY,
    until TEXT NOT NULL,
    state TEXT NOT NULL
) WITHOUT ROWID;

CREATE TABLE IF NOT EXISTS dns_minute_counts (
    hour TEXT NOT NULL,
    minute TEXT NOT NULL,
    total INTEGER NOT NULL,
    queries INTEGER NOT NULL,
    forwarded INTEGER NOT NULL,
    cached INTEGER NOT NULL,
    blocked INTEGER NOT NULL,
    errors INTEGER NOT NULL,
    PRIMARY KEY (hour, minute)
) WITHOUT ROWID;

CREATE TABLE IF NOT EXISTS dns_hourly_domains (
    hour TEXT NOT NULL,
    domain TEXT NOT NULL,
    domain_tag TEXT NOT NULL,
    total INTEGER NOT NULL,
    queries INTEGER NOT NULL,
    blocked INTEGER NOT NULL,
    nxdomain INTEGER NOT NULL,
    PRIMARY KEY (hour, domain, domain_tag)
) WITHOUT ROWID;

-- With row IDs, because `client_mac` can be NULL, which a primary key here cannot be.
CREATE TABLE IF NOT EXISTS dns_hourly_clients (
    hour TEXT NOT NULL,
    client_mac TEXT,
    client_ip TEXT NOT NULL,
    query_type TEXT NOT NULL,
    total INTEGER NOT NULL,
    queries INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS dns_hourly_upstreams (
    hour TEXT NOT NULL,
    upstream TEXT NOT NULL,
    forwarded INTEGER NOT NULL,
    PRIMARY KEY (hour, upstream)
) WITHOUT ROWID;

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
    eth_ports_json TEXT NOT NULL DEFAULT '[]',
    adblock_json TEXT NOT NULL DEFAULT '',
    doh_listeners_json TEXT NOT NULL DEFAULT ''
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

CREATE TABLE IF NOT EXISTS service_checks (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp TEXT NOT NULL,
    name TEXT NOT NULL,
    hostname TEXT NOT NULL,
    success INTEGER NOT NULL DEFAULT 0,
    step TEXT NOT NULL DEFAULT '',
    reason TEXT NOT NULL DEFAULT '',
    status_code INTEGER,
    response_ms REAL,
    error TEXT NOT NULL DEFAULT ''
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

CREATE TABLE IF NOT EXISTS admin_sessions (
    id_hash TEXT PRIMARY KEY,
    token_binding TEXT NOT NULL,
    created_at TEXT NOT NULL,
    last_used_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS log_sources (
    boot_id TEXT NOT NULL,
    logd_id TEXT NOT NULL,
    address TEXT NOT NULL DEFAULT '',
    first_seq INTEGER NOT NULL,
    last_seq INTEGER NOT NULL,
    first_entry_at TEXT NOT NULL,
    last_entry_at TEXT NOT NULL,
    received INTEGER NOT NULL DEFAULT 0,
    rejected INTEGER NOT NULL DEFAULT 0,
    clock_offset_ms INTEGER,
    first_received_at TEXT NOT NULL,
    last_received_at TEXT NOT NULL,
    PRIMARY KEY (boot_id, logd_id)
);

CREATE TABLE IF NOT EXISTS log_gaps (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    boot_id TEXT NOT NULL,
    logd_id TEXT NOT NULL,
    first_seq INTEGER NOT NULL,
    last_seq INTEGER NOT NULL,
    after_at TEXT NOT NULL DEFAULT '',
    before_at TEXT NOT NULL DEFAULT '',
    detected_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_dns_queries_ts ON dns_queries(timestamp DESC);
CREATE INDEX IF NOT EXISTS idx_dns_queries_ip_ts ON dns_queries(client_ip, timestamp DESC);
CREATE INDEX IF NOT EXISTS idx_dns_queries_mac_ts ON dns_queries(client_mac, timestamp DESC);
CREATE INDEX IF NOT EXISTS idx_dns_queries_domain ON dns_queries(domain);
CREATE INDEX IF NOT EXISTS idx_dns_queries_qid_ts ON dns_queries(query_id, timestamp DESC);
CREATE INDEX IF NOT EXISTS idx_dns_hourly_clients_hour ON dns_hourly_clients(hour);
CREATE INDEX IF NOT EXISTS idx_device_domains_key_first ON device_domains(client_key, first_seen DESC);
CREATE INDEX IF NOT EXISTS idx_device_addresses_mac ON device_addresses(mac, last_seen DESC);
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
CREATE INDEX IF NOT EXISTS idx_service_checks_ts ON service_checks(timestamp DESC);
CREATE INDEX IF NOT EXISTS idx_wg_raw_ts ON wireguard_series_raw(timestamp DESC);
CREATE INDEX IF NOT EXISTS idx_wg_raw_peer_ts ON wireguard_series_raw(iface, peer_key, timestamp DESC);
CREATE INDEX IF NOT EXISTS idx_wg_daily_peer_day ON wireguard_series_daily(iface, peer_key, day DESC);
CREATE INDEX IF NOT EXISTS idx_log_gaps_source ON log_gaps(boot_id, logd_id, last_seq);
CREATE INDEX IF NOT EXISTS idx_wg_daily_day ON wireguard_series_daily(day DESC);
"""


class SchemaMixin:
    """Backwards-compatible SQLite schema migrations and install-time tracking."""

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
            ("router_snapshots", "adblock_json", "TEXT NOT NULL DEFAULT ''"),
            ("router_snapshots", "doh_listeners_json", "TEXT NOT NULL DEFAULT ''"),
        ]
        for table, col, ddl in migrations:
            cols = {
                r["name"]
                for r in self._conn.execute(f"PRAGMA table_info({table})").fetchall()
            }
            if col not in cols:
                self._conn.execute(f"ALTER TABLE {table} ADD COLUMN {col} {ddl}")
        self._conn.executescript(DNS_HOUR_TRIGGERS_SQL)  # After their columns exist
        # After the column exists. Finds the latest listener map without scanning
        # every snapshot on installs that never report one.
        self._conn.execute(
            """
            CREATE INDEX IF NOT EXISTS idx_router_snapshots_doh
            ON router_snapshots(id)
            WHERE doh_listeners_json != '' AND doh_listeners_json != '[]'
            """
        )
        self._conn.execute(
            "UPDATE alerts SET last_seen_at = created_at WHERE last_seen_at = ''"
        )
        # With rows, building it can take a while: `upgrade_rcode_index()` does it later.
        if self._conn.execute("SELECT 1 FROM dns_queries LIMIT 1").fetchone() is None:
            self._conn.execute(CREATE_RCODE_INDEX_SQL)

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
