from __future__ import annotations

import json
import sqlite3
import threading
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any


def utc_now() -> datetime:
    return datetime.now(timezone.utc).replace(microsecond=0)


def utc_now_iso() -> str:
    return utc_now().isoformat()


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
    trusted INTEGER NOT NULL DEFAULT 0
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

CREATE INDEX IF NOT EXISTS idx_dns_queries_ts ON dns_queries(timestamp DESC);
CREATE INDEX IF NOT EXISTS idx_dns_queries_ip_ts ON dns_queries(client_ip, timestamp DESC);
CREATE INDEX IF NOT EXISTS idx_dns_queries_mac_ts ON dns_queries(client_mac, timestamp DESC);
CREATE INDEX IF NOT EXISTS idx_dns_queries_domain ON dns_queries(domain);
CREATE INDEX IF NOT EXISTS idx_dns_queries_rcode ON dns_queries(rcode, timestamp DESC);
CREATE INDEX IF NOT EXISTS idx_device_domains_key_first ON device_domains(client_key, first_seen DESC);
CREATE INDEX IF NOT EXISTS idx_device_events_mac ON device_events(mac, id DESC);
CREATE INDEX IF NOT EXISTS idx_alerts_status_id ON alerts(status, id DESC);
CREATE INDEX IF NOT EXISTS idx_alerts_rule_client ON alerts(rule_id, client_mac, client_ip, last_seen_at DESC);
"""


class WatchdogDB:
    def __init__(self, db_path: Path) -> None:
        self.db_path = db_path
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(
            str(self.db_path),
            check_same_thread=False,
            isolation_level=None,
        )
        self._conn.row_factory = sqlite3.Row
        with self._lock:
            self._conn.execute("PRAGMA journal_mode=WAL;")
            self._conn.execute("PRAGMA synchronous=NORMAL;")
            self._conn.execute("PRAGMA foreign_keys=ON;")
            self._conn.execute("PRAGMA busy_timeout=5000;")
            self._conn.executescript(SCHEMA_SQL)
            self._run_migrations()

    def _run_migrations(self) -> None:
        """Backwards-compatible column additions for existing watchdog.db files."""
        migrations = [
            ("devices", "category", "TEXT NOT NULL DEFAULT 'guest'"),
            ("devices", "notes", "TEXT NOT NULL DEFAULT ''"),
            ("devices", "can_sleep", "INTEGER NOT NULL DEFAULT 0"),
            ("dns_queries", "query_id", "TEXT NOT NULL DEFAULT ''"),
            ("dns_queries", "rcode", "TEXT NOT NULL DEFAULT ''"),
            ("dns_queries", "domain_tag", "TEXT NOT NULL DEFAULT ''"),
            ("alerts", "last_seen_at", "TEXT NOT NULL DEFAULT ''"),
            ("alerts", "hit_count", "INTEGER NOT NULL DEFAULT 1"),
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

    def close(self) -> None:
        with self._lock:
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
    ) -> tuple[dict[str, Any], bool]:
        mac_norm = mac.strip().lower()
        ts = seen_at or utc_now_iso()
        clean_host = "" if hostname in ("*", "-", "") else hostname.strip()
        with self._lock:
            if ip:
                stale_holders = self._conn.execute(
                    "SELECT mac FROM devices WHERE ip = ? AND mac != ?",
                    (ip, mac_norm),
                ).fetchall()
                for holder in stale_holders:
                    old_mac = str(holder["mac"])
                    self._conn.execute(
                        "UPDATE devices SET ip = '' WHERE mac = ?", (old_mac,)
                    )
                    self.record_device_event(
                        old_mac,
                        "ip_released",
                        ip,
                        f"Reassigned to {mac_norm}",
                        ts,
                    )

            existing = self._conn.execute(
                "SELECT * FROM devices WHERE mac = ?", (mac_norm,)
            ).fetchone()
            if existing is None:
                self._conn.execute(
                    """
                    INSERT INTO devices (
                        mac, ip, hostname, custom_name, vendor, category, notes,
                        can_sleep, first_seen, last_seen, trusted
                    ) VALUES (?, ?, ?, '', ?, ?, '', 0, ?, ?, 0)
                    """,
                    (mac_norm, ip, clean_host, vendor, category, ts, ts),
                )
                self.record_device_event(
                    mac_norm, "joined", "", f"Assigned {ip or 'unknown'} via DHCP", ts
                )
                row = self._conn.execute(
                    "SELECT * FROM devices WHERE mac = ?", (mac_norm,)
                ).fetchone()
                return dict(row), True

            if ip and existing["ip"] and ip != existing["ip"]:
                self.record_device_event(
                    mac_norm, "ip_changed", existing["ip"], ip, ts
                )
            if clean_host and existing["hostname"] and clean_host != existing["hostname"]:
                self.record_device_event(
                    mac_norm, "hostname_changed", existing["hostname"], clean_host, ts
                )

            new_host = clean_host or existing["hostname"]
            new_vendor = vendor if vendor != "Unknown" else existing["vendor"]
            new_ip = ip or existing["ip"]
            self._conn.execute(
                """
                UPDATE devices
                SET ip = ?, hostname = ?, vendor = ?, last_seen = ?
                WHERE mac = ?
                """,
                (new_ip, new_host, new_vendor, ts, mac_norm),
            )
            row = self._conn.execute(
                "SELECT * FROM devices WHERE mac = ?", (mac_norm,)
            ).fetchone()
            return dict(row), False

    def resolve_mac_for_ip(self, ip: str) -> str | None:
        if not ip:
            return None
        with self._lock:
            row = self._conn.execute(
                "SELECT mac FROM devices WHERE ip = ? ORDER BY last_seen DESC LIMIT 1",
                (ip,),
            ).fetchone()
            return str(row["mac"]) if row else None

    def get_device(self, mac: str) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute(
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
        with self._lock:
            if client_mac:
                row = self._conn.execute(
                    """
                    SELECT COUNT(*) AS cnt FROM dns_queries
                    WHERE action = 'query' AND (client_mac = ? OR client_ip = ?) AND timestamp >= ?
                    """,
                    (client_mac, client_ip, since_iso),
                ).fetchone()
            else:
                row = self._conn.execute(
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
        with self._lock:
            if client_mac:
                row = self._conn.execute(
                    """
                    SELECT COUNT(*) AS cnt FROM dns_queries
                    WHERE rcode = ? AND (client_mac = ? OR client_ip = ?) AND timestamp >= ?
                    """,
                    (rcode, client_mac, client_ip or "", since_iso),
                ).fetchone()
            elif client_ip:
                row = self._conn.execute(
                    """
                    SELECT COUNT(*) AS cnt FROM dns_queries
                    WHERE rcode = ? AND client_ip = ? AND timestamp >= ?
                    """,
                    (rcode, client_ip, since_iso),
                ).fetchone()
            else:
                row = self._conn.execute(
                    "SELECT COUNT(*) AS cnt FROM dns_queries WHERE rcode = ? AND timestamp >= ?",
                    (rcode, since_iso),
                ).fetchone()
            return int(row["cnt"]) if row else 0

    def get_device_baseline_5m(
        self, *, client_mac: str | None, client_ip: str, since_iso: str
    ) -> float:
        """Average 5-minute query rate over the historical window for rolling baseline."""
        with self._lock:
            if client_mac:
                row = self._conn.execute(
                    """
                    SELECT COUNT(*) AS cnt, MIN(timestamp) AS first_ts, MAX(timestamp) AS last_ts
                    FROM dns_queries
                    WHERE action = 'query' AND (client_mac = ? OR client_ip = ?) AND timestamp >= ?
                    """,
                    (client_mac, client_ip, since_iso),
                ).fetchone()
            else:
                row = self._conn.execute(
                    """
                    SELECT COUNT(*) AS cnt, MIN(timestamp) AS first_ts, MAX(timestamp) AS last_ts
                    FROM dns_queries
                    WHERE action = 'query' AND client_ip = ? AND timestamp >= ?
                    """,
                    (client_ip, since_iso),
                ).fetchone()
            if not row or not row["first_ts"] or not row["last_ts"]:
                return 0.0
            try:
                t0 = datetime.fromisoformat(row["first_ts"])
                t1 = datetime.fromisoformat(row["last_ts"])
                span_minutes = max((t1 - t0).total_seconds() / 60.0, 5.0)
            except ValueError:
                return 0.0
            buckets = max(span_minutes / 5.0, 1.0)
            return float(row["cnt"]) / buckets

    def get_recent_new_domains(self, client_key: str, since_iso: str) -> list[str]:
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT domain FROM device_domains
                WHERE client_key = ? AND first_seen >= ?
                ORDER BY first_seen DESC
                """,
                (client_key, since_iso),
            ).fetchall()
            return [str(r["domain"]) for r in rows]

    # --- Mute / Allowlist Rules ---
    def list_mute_rules(self, include_expired: bool = False) -> list[dict[str, Any]]:
        now_iso = utc_now_iso()
        with self._lock:
            if include_expired:
                rows = self._conn.execute(
                    "SELECT * FROM mute_rules ORDER BY id DESC"
                ).fetchall()
            else:
                rows = self._conn.execute(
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
        with self._lock:
            rows = self._conn.execute(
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
        rollup_window_minutes: int = 30,
    ) -> tuple[dict[str, Any], bool]:
        """Creates a new alert or rolls up into an existing open alert within the window.
        Returns (alert_dict, is_new).
        """
        ts = created_at or utc_now_iso()
        try:
            dt = datetime.fromisoformat(ts)
        except ValueError:
            dt = utc_now()
        window_since = (dt - timedelta(minutes=rollup_window_minutes)).isoformat()
        evidence_str = json.dumps(evidence or {}, sort_keys=True)

        with self._lock:
            if client_mac:
                existing = self._conn.execute(
                    """
                    SELECT * FROM alerts
                    WHERE status = 'open' AND rule_id = ? AND client_mac = ? AND last_seen_at >= ?
                    ORDER BY id DESC LIMIT 1
                    """,
                    (rule_id, client_mac, window_since),
                ).fetchone()
            else:
                existing = self._conn.execute(
                    """
                    SELECT * FROM alerts
                    WHERE status = 'open' AND rule_id = ? AND client_ip = ? AND last_seen_at >= ?
                    ORDER BY id DESC LIMIT 1
                    """,
                    (rule_id, client_ip, window_since),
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
                merged_severity = (
                    severity
                    if sev_rank.get(severity, 0) > sev_rank.get(existing["severity"], 0)
                    else existing["severity"]
                )
                merged_evidence_str = json.dumps(new_ev, sort_keys=True)

                self._conn.execute(
                    """
                    UPDATE alerts
                    SET hit_count = hit_count + 1,
                        last_seen_at = ?,
                        severity = ?,
                        summary = ?,
                        evidence_json = ?
                    WHERE id = ?
                    """,
                    (ts, merged_severity, summary, merged_evidence_str, existing["id"]),
                )
                row = self._conn.execute(
                    "SELECT * FROM alerts WHERE id = ?", (existing["id"],)
                ).fetchone()
                should_notify = rule_id == "suspicious_domain" and has_unseen_domain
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
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM alerts WHERE id = ?", (alert_id,)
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
        with self._lock:
            rows = self._conn.execute(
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

    # --- Devices & Details ---
    def list_devices(self, category: str | None = None) -> list[dict[str, Any]]:
        since_24h = (utc_now() - timedelta(hours=24)).isoformat()
        where = ""
        params: list[Any] = [since_24h, since_24h, since_24h]
        if category and category != "all":
            where = "WHERE d.category = ?"
            params.append(category.strip().lower())
        with self._lock:
            rows = self._conn.execute(
                f"""
                SELECT
                    d.*,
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
                {where}
                ORDER BY open_alerts DESC, queries_24h DESC, d.last_seen DESC
                """,
                params,
            ).fetchall()
            return [dict(r) for r in rows]

    def get_device_detail(self, mac: str) -> dict[str, Any] | None:
        mac_norm = mac.strip().lower()
        since_24h = (utc_now() - timedelta(hours=24)).isoformat()
        with self._lock:
            dev_row = self._conn.execute(
                "SELECT * FROM devices WHERE mac = ?", (mac_norm,)
            ).fetchone()
            if dev_row is None:
                return None
            dev = dict(dev_row)
            ip = dev["ip"]

            top_domains = [
                dict(r)
                for r in self._conn.execute(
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
                for r in self._conn.execute(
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
                for r in self._conn.execute(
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
                for r in self._conn.execute(
                    "SELECT * FROM device_events WHERE mac = ? ORDER BY id DESC LIMIT 20",
                    (mac_norm,),
                ).fetchall()
            ]
            alerts = self.list_alerts(client_mac=mac_norm, limit=25)
            return {
                "device": dev,
                "top_domains_24h": top_domains,
                "new_domains_24h": new_domains,
                "recent_queries": recent_queries,
                "events": events,
                "alerts": alerts,
            }

    # --- Logs, Timeline & Overview ---
    def get_dns_log(self, log_id: int) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM dns_queries WHERE id = ?", (log_id,)
            ).fetchone()
            return dict(row) if row else None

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
        params.append(limit)
        with self._lock:
            rows = self._conn.execute(
                f"SELECT * FROM dns_queries {where} ORDER BY id DESC LIMIT ?",
                params,
            ).fetchall()
            return [dict(r) for r in rows]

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
                }
            )

        start_epoch = start.timestamp()
        bucket_secs = (total_minutes * 60.0) / bucket_count

        with self._lock:
            rows = self._conn.execute(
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
                                 AND LOWER(action) != 'cached'
                            THEN 1
                            ELSE 0
                        END
                    ) AS forwarded_cnt
                FROM dns_queries
                WHERE timestamp >= ?
                  AND strftime('%s', timestamp) IS NOT NULL
                GROUP BY bucket_idx
                """,
                (start_epoch, bucket_secs, start.isoformat()),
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
        return buckets

    def get_overview(self) -> dict[str, Any]:
        since_24h = (utc_now() - timedelta(hours=24)).isoformat()
        with self._lock:
            device_count = int(
                self._conn.execute("SELECT COUNT(*) FROM devices").fetchone()[0]
            )
            random_mac_count = int(
                self._conn.execute(
                    "SELECT COUNT(*) FROM devices WHERE vendor LIKE 'Randomized%'"
                ).fetchone()[0]
            )
            queries_24h = int(
                self._conn.execute(
                    "SELECT COUNT(*) FROM dns_queries WHERE action = 'query' AND timestamp >= ?",
                    (since_24h,),
                ).fetchone()[0]
            )
            total_events_24h = int(
                self._conn.execute(
                    "SELECT COUNT(*) FROM dns_queries WHERE timestamp >= ?",
                    (since_24h,),
                ).fetchone()[0]
            )
            cached_24h = int(
                self._conn.execute(
                    "SELECT COUNT(*) FROM dns_queries WHERE action = 'cached' AND timestamp >= ?",
                    (since_24h,),
                ).fetchone()[0]
            )
            blocked_24h = int(
                self._conn.execute(
                    "SELECT COUNT(*) FROM dns_queries WHERE (action = 'blocked' OR rcode = 'BLOCKED') AND timestamp >= ?",
                    (since_24h,),
                ).fetchone()[0]
            )
            nxdomain_24h = int(
                self._conn.execute(
                    "SELECT COUNT(*) FROM dns_queries WHERE rcode = 'NXDOMAIN' AND timestamp >= ?",
                    (since_24h,),
                ).fetchone()[0]
            )
            servfail_24h = int(
                self._conn.execute(
                    "SELECT COUNT(*) FROM dns_queries WHERE rcode = 'SERVFAIL' AND timestamp >= ?",
                    (since_24h,),
                ).fetchone()[0]
            )
            unique_domains_24h = int(
                self._conn.execute(
                    "SELECT COUNT(DISTINCT domain) FROM dns_queries WHERE timestamp >= ?",
                    (since_24h,),
                ).fetchone()[0]
            )
            open_alerts = int(
                self._conn.execute(
                    "SELECT COUNT(*) FROM alerts WHERE status = 'open'"
                ).fetchone()[0]
            )
            suspicious_open = int(
                self._conn.execute(
                    "SELECT COUNT(*) FROM alerts WHERE status = 'open' AND severity = 'suspicious'"
                ).fetchone()[0]
            )
            worth_a_look_open = int(
                self._conn.execute(
                    "SELECT COUNT(*) FROM alerts WHERE status = 'open' AND severity = 'worth_a_look'"
                ).fetchone()[0]
            )
            denom = max(total_events_24h, 1)
            return {
                "device_count": device_count,
                "random_mac_count": random_mac_count,
                "queries_24h": queries_24h or total_events_24h,
                "unique_domains_24h": unique_domains_24h,
                "cache_hit_pct": round((cached_24h / denom) * 100, 1),
                "blocked_pct": round((blocked_24h / denom) * 100, 1),
                "nxdomain_pct": round((nxdomain_24h / denom) * 100, 1),
                "servfail_24h": servfail_24h,
                "open_alerts": open_alerts,
                "suspicious_open": suspicious_open,
                "worth_a_look_open": worth_a_look_open,
            }

    def prune_old_records(self, retention_days: int) -> int:
        if retention_days <= 0:
            return 0
        cutoff = (utc_now() - timedelta(days=retention_days)).isoformat()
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
            if deleted > 0 or extra_deleted > 0:
                self._conn.execute("PRAGMA wal_checkpoint(PASSIVE);")
            return deleted
