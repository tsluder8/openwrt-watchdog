"""DNS query ingestion, paged/correlated logs, timeline, overview, analytics, and baselines."""

from __future__ import annotations

import json
import sqlite3
import threading
from collections import OrderedDict
from contextlib import nullcontext
from datetime import datetime, timedelta
from typing import Any, Sequence

from app.db.devices import _is_device_online
from app.db.schema import (
    INDEXED_RCODE_SQL,
    INDEXED_RCODES,
    _parse_iso_dt,
    utc_now,
    utc_now_iso,
)
from app.doh import (
    describe_upstream,
    doh_upstream_names,
    load_doh_listeners,
    summarize_dns_encryption,
)

# Recent forwarded queries used as evidence for the encrypted-DNS state. Short, so
# plain lookups from before a switch to DoH stop counting soon after it.
DNS_ENCRYPTION_WINDOW_MINUTES = 15
DNS_ENCRYPTION_MAX_FORWARDS = 200

# Sorts after every stored timestamp: a time window without an end.
LATEST = "9999"

# Condition for a `query` row that `query_spike` counts: its lookup was neither blocked
# nor for an unknown local name, such as the retry with the local search suffix that
# follows a block. Its two parameters are the time window. A joined text key, because
# SQLite searches a list of `(query_id, domain)` row values one by one. The domain
# matters for logs without IDs.
SPIKE_QUERY_SQL = f"""(query_id || ' ' || domain) NOT IN (
    SELECT query_id || ' ' || domain FROM dns_queries
    WHERE rcode IN ('BLOCKED', 'LOCAL_NXDOMAIN') AND {INDEXED_RCODE_SQL}
      AND timestamp >= ? AND timestamp <= ?
)"""

# Keeps a read in `id` order inside a time window. Without it, SQLite walks the table by
# `id` and may read all history when few rows match. Its parameter is the window start.
# The `+` makes SQLite find the first row through the timestamp index.
FIRST_ID_SQL = "id >= (SELECT MIN(+id) FROM dns_queries WHERE timestamp >= ?)"


class PendingQueries:
    """The latest query of each client whose outcome is not known yet.

    ``dnsmasq`` logs a query first and what it did with it on the next line, which may
    arrive in another datagram or batch. In memory only: a restart forgets at most one
    query per client, and only as a trigger. The rules still count it.
    """

    MAX_CLIENTS = 1024

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._queries: OrderedDict[str, tuple[dict[str, Any], bool]] = OrderedDict()

    @staticmethod
    def _key(client_ip: str, query_id: str) -> str:
        # Without `log-queries=extra`, only `query` lines name the client.
        return client_ip if query_id else ""

    def add(self, query_row: dict[str, Any], is_new_domain: bool) -> None:
        key = self._key(query_row["client_ip"], query_row["query_id"])
        with self._lock:
            self._queries[key] = (query_row, is_new_domain)
            self._queries.move_to_end(key)
            if len(self._queries) > self.MAX_CLIENTS:
                self._queries.popitem(last=False)

    def take_previous(
        self, client_ip: str, query_id: str
    ) -> tuple[dict[str, Any], bool] | None:
        """Remove and return what the client's next query leaves without an outcome."""
        with self._lock:
            return self._queries.pop(self._key(client_ip, query_id), None)

    def take_answered(
        self, client_ip: str, query_id: str, domain: str
    ) -> tuple[dict[str, Any], bool] | None:
        """Remove and return the query that a line about its outcome belongs to."""
        key = self._key(client_ip, query_id)
        with self._lock:
            pending = self._queries.get(key)
            if pending is None or pending[0]["query_id"] != query_id:
                return None
            if not query_id and pending[0]["domain"] != domain:
                return None
            return self._queries.pop(key)

    def clear(self) -> None:
        with self._lock:
            self._queries.clear()


class DnsMixin:
    """Repository methods for DNS logs, analytics, timeline, overview, and query-spike baselines."""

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
        # One commit for the row, its original line, and the counters.
        with self._lock, nullcontext() if self._conn.in_transaction else self.savepoint():
            cur = self._conn.execute(
                """
                INSERT INTO dns_queries (
                    timestamp, query_id, client_ip, client_mac, query_type, domain,
                    action, rcode, domain_tag, upstream_or_reply
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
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
                ),
            )
            row_id = int(cur.lastrowid)
            if raw_line:
                self._conn.execute(
                    "INSERT OR REPLACE INTO dns_raw_lines (id, raw_line) VALUES (?, ?)",
                    (row_id, raw_line),
                )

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
                        SET first_seen = MIN(first_seen, ?),
                            last_seen = MAX(last_seen, ?),
                            query_count = query_count + 1
                        WHERE client_key = ? AND domain = ?
                        """,
                        (timestamp, timestamp, client_key, domain_norm),
                    )
                if client_mac:
                    self._conn.execute(
                        "UPDATE devices SET last_seen = MAX(last_seen, ?) WHERE mac = ?",
                        (timestamp, client_mac),
                    )

            row = self._conn.execute(
                "SELECT * FROM dns_queries WHERE id = ?", (row_id,)
            ).fetchone()
            return {**dict(row), "raw_line": raw_line}, is_new_domain

    def count_recent_spike_queries(
        self,
        *,
        client_mac: str | None,
        client_ip: str,
        since_iso: str,
        until_iso: str = LATEST,
    ) -> int:
        """Count a client's queries, except blocked lookups and unknown local names."""
        window = (since_iso, until_iso)
        with self._read_connection() as conn:
            if client_mac:
                row = conn.execute(
                    f"""
                    SELECT COUNT(*) AS cnt FROM dns_queries
                    WHERE action = 'query' AND (client_mac = ? OR client_ip = ?)
                      AND timestamp >= ? AND timestamp <= ?
                      AND {SPIKE_QUERY_SQL}
                    """,
                    (client_mac, client_ip, *window, *window),
                ).fetchone()
            else:
                row = conn.execute(
                    f"""
                    SELECT COUNT(*) AS cnt FROM dns_queries
                    WHERE action = 'query' AND client_ip = ?
                      AND timestamp >= ? AND timestamp <= ?
                      AND {SPIKE_QUERY_SQL}
                    """,
                    (client_ip, *window, *window),
                ).fetchone()
            return int(row["cnt"]) if row else 0

    def count_recent_rcode(
        self,
        *,
        rcode: str,
        since_iso: str,
        client_mac: str | None = None,
        client_ip: str | None = None,
        until_iso: str = LATEST,
    ) -> int:
        # SQLite uses the partial index only if the query repeats its condition.
        indexed = f"AND {INDEXED_RCODE_SQL}" if rcode in INDEXED_RCODES else ""
        with self._read_connection() as conn:
            if client_mac:
                row = conn.execute(
                    f"""
                    SELECT COUNT(*) AS cnt FROM dns_queries
                    WHERE rcode = ? {indexed} AND (client_mac = ? OR client_ip = ?)
                      AND timestamp >= ? AND timestamp <= ?
                    """,
                    (rcode, client_mac, client_ip or "", since_iso, until_iso),
                ).fetchone()
            elif client_ip:
                row = conn.execute(
                    f"""
                    SELECT COUNT(*) AS cnt FROM dns_queries
                    WHERE rcode = ? {indexed} AND client_ip = ?
                      AND timestamp >= ? AND timestamp <= ?
                    """,
                    (rcode, client_ip, since_iso, until_iso),
                ).fetchone()
            else:
                row = conn.execute(
                    f"""
                    SELECT COUNT(*) AS cnt FROM dns_queries
                    WHERE rcode = ? {indexed} AND timestamp >= ? AND timestamp <= ?
                    """,
                    (rcode, since_iso, until_iso),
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

    def get_client_spike_bucket_counts(
        self,
        *,
        client_mac: str | None,
        client_ip: str,
        since_iso: str,
        before_iso: str,
        min_bucket: int | None = None,
        max_bucket: int | None = None,
    ) -> dict[int, int]:
        """Return ``{bucket_id: query_count}`` for a client over ``[since_iso, before_iso)``.

        Leaves out the same queries as ``count_recent_spike_queries()``, which is
        compared with the baseline learned from these counts.
        """
        window = (since_iso, before_iso)
        with self._read_connection() as conn:
            if client_mac:
                rows = conn.execute(
                    f"""
                    SELECT CAST(strftime('%s', timestamp) AS INTEGER) / 300 AS bucket,
                           COUNT(*) AS cnt
                    FROM dns_queries
                    WHERE action = 'query'
                      AND (client_mac = ? OR client_ip = ?)
                      AND timestamp >= ? AND timestamp < ?
                      AND strftime('%s', timestamp) IS NOT NULL
                      AND {SPIKE_QUERY_SQL}
                    GROUP BY bucket
                    """,
                    (client_mac, client_ip, *window, *window),
                ).fetchall()
            else:
                rows = conn.execute(
                    f"""
                    SELECT CAST(strftime('%s', timestamp) AS INTEGER) / 300 AS bucket,
                           COUNT(*) AS cnt
                    FROM dns_queries
                    WHERE action = 'query'
                      AND client_ip = ?
                      AND timestamp >= ? AND timestamp < ?
                      AND strftime('%s', timestamp) IS NOT NULL
                      AND {SPIKE_QUERY_SQL}
                    GROUP BY bucket
                    """,
                    (client_ip, *window, *window),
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

    def get_recent_new_domains(
        self, client_key: str, since_iso: str, until_iso: str = LATEST
    ) -> list[str]:
        with self._read_connection() as conn:
            rows = conn.execute(
                """
                SELECT domain FROM device_domains
                WHERE client_key = ? AND first_seen >= ? AND first_seen <= ?
                ORDER BY first_seen DESC
                """,
                (client_key, since_iso, until_iso),
            ).fetchall()
            return [str(r["domain"]) for r in rows]

    def get_recent_blocked_domains(
        self, client_key: str, since_iso: str, until_iso: str = LATEST
    ) -> set[str]:
        """Return the domains that were blocked locally for a client (MAC or IP)."""
        with self._read_connection() as conn:
            rows = conn.execute(
                f"""
                SELECT DISTINCT domain FROM dns_queries
                WHERE rcode = 'BLOCKED' AND {INDEXED_RCODE_SQL} AND timestamp >= ? AND timestamp <= ?
                  AND (? IN (client_mac, client_ip) OR client_ip = '')
                """,
                (since_iso, until_iso, client_key),
            ).fetchall()
            return {str(r["domain"]) for r in rows}

    def get_recent_subdomains(
        self,
        client_key: str,
        apex_domain: str,
        since_iso: str,
        until_iso: str = LATEST,
    ) -> list[str]:
        apex = apex_domain.strip().lower().rstrip(".")
        if not client_key or not apex:
            return []
        with self._read_connection() as conn:
            rows = conn.execute(
                """
                SELECT domain FROM device_domains
                WHERE client_key = ? AND first_seen >= ? AND first_seen <= ?
                  AND domain LIKE ?
                ORDER BY first_seen DESC
                """,
                (client_key, since_iso, until_iso, f"%.{apex}"),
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
        until_iso: str = LATEST,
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
                      AND timestamp >= ? AND timestamp <= ?
                    """,
                    (*qtypes, client_mac, client_ip, since_iso, until_iso),
                ).fetchone()
            else:
                row = conn.execute(
                    f"""
                    SELECT COUNT(*) AS cnt FROM dns_queries
                    WHERE action = 'query'
                      AND UPPER(query_type) IN ({placeholders})
                      AND client_ip = ?
                      AND timestamp >= ? AND timestamp <= ?
                    """,
                    (*qtypes, client_ip, since_iso, until_iso),
                ).fetchone()
            return int(row["cnt"]) if row else 0

    def get_dns_log(self, log_id: int) -> dict[str, Any] | None:
        with self._read_connection() as conn:
            row = conn.execute(
                "SELECT * FROM dns_queries WHERE id = ?", (log_id,)
            ).fetchone()
            if row is None:
                return None
            return self._with_upstream_names(self._with_raw_lines([row], conn), conn)[0]

    @staticmethod
    def _with_raw_lines(
        rows: Sequence[sqlite3.Row], conn: sqlite3.Connection
    ) -> list[dict[str, Any]]:
        """Return ``dns_queries`` rows with their original line, or ``""`` if it is gone.

        Rows stored by Watchdog 0.8.0 or older still have it in the row itself.
        """
        result = [dict(row) for row in rows]
        missing = {row["id"]: row for row in result if not row["raw_line"]}
        for row_id, raw_line in conn.execute(
            """
            SELECT id, raw_line FROM dns_raw_lines
            WHERE id IN (SELECT value FROM json_each(?))
            """,
            (json.dumps(list(missing)),),
        ):
            missing[row_id]["raw_line"] = raw_line
        return result

    @staticmethod
    def _doh_upstream_names(conn: sqlite3.Connection) -> dict[str, str]:
        """Names from the latest known listener map, also used for older rows."""
        row = conn.execute(
            """
            SELECT doh_listeners_json FROM router_snapshots
            WHERE doh_listeners_json != '' AND doh_listeners_json != '[]'
            ORDER BY id DESC LIMIT 1
            """
        ).fetchone()
        return doh_upstream_names(load_doh_listeners(row[0])) if row else {}

    def _with_upstream_names(
        self, rows: list[dict[str, Any]], conn: sqlite3.Connection
    ) -> list[dict[str, Any]]:
        """Add provider/transport to rows; stored upstream values stay raw."""
        names = self._doh_upstream_names(conn)
        for row in rows:
            upstream = row.get("upstream")  # only set on grouped rows
            if upstream is None and row.get("action") == "forwarded":
                upstream = row.get("upstream_or_reply")
            row.update(describe_upstream(str(upstream or ""), names))
        return rows

    def get_dns_encryption(
        self, listeners: list[dict[str, Any]] | None
    ) -> dict[str, Any] | None:
        """Encrypted-upstream state from recent forwards; ``None`` when DoH is not reported."""
        if listeners is None:
            return None
        since = (
            utc_now() - timedelta(minutes=DNS_ENCRYPTION_WINDOW_MINUTES)
        ).isoformat()
        with self._read_connection() as conn:
            rows = conn.execute(
                """
                SELECT upstream_or_reply AS upstream, COUNT(*) AS cnt
                FROM (
                    SELECT upstream_or_reply FROM dns_queries
                    WHERE timestamp >= ? AND action = 'forwarded'
                      AND upstream_or_reply != ''
                    ORDER BY timestamp DESC
                    LIMIT ?
                )
                GROUP BY upstream_or_reply
                ORDER BY cnt DESC, upstream
                """,
                (since, DNS_ENCRYPTION_MAX_FORWARDS),
            ).fetchall()
        return {
            **summarize_dns_encryption(
                ((str(r["upstream"]), int(r["cnt"])) for r in rows),
                doh_upstream_names(listeners),
            ),
            "window_minutes": DNS_ENCRYPTION_WINDOW_MINUTES,
        }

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
            # The reply is also searched on its own: the original line, which has it too,
            # is gone after a day. `MIN(id)` skips looking for the lines of older rows.
            clauses.append(
                "(domain LIKE ? OR client_ip LIKE ? OR upstream_or_reply LIKE ?"
                " OR raw_line LIKE ? OR (id >= (SELECT MIN(id) FROM dns_raw_lines)"
                " AND (SELECT r.raw_line FROM dns_raw_lines r"
                " WHERE r.id = dns_queries.id) LIKE ?))"
            )
            params.extend([f"%{search.strip()}%"] * 5)
        if client_ip:
            clauses.append("client_ip = ?")
            params.append(client_ip.strip())
        if client_mac:
            clauses.append("client_mac = ?")
            params.append(client_mac.strip().lower())
        if outcome:
            out_norm = outcome.strip().lower()
            if out_norm in ("nxdomain", "local_nxdomain", "servfail", "refused"):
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

    @staticmethod
    def _bound_newest_first(
        where: str,
        params: list[Any],
        *,
        since: str | None,
        until: str | None,
        client_ip: str | None,
        client_mac: str | None,
    ) -> tuple[str, list[Any]]:
        """Stop a newest-first read of log rows at the start of its time window.

        Reads with an end time or for one client already use a timestamp index, so
        looking up the first row would only cost time.
        """
        if not since or until or client_ip or client_mac:
            return where, params
        return f"{where} AND {FIRST_ID_SQL}", [*params, since]

    @staticmethod
    def _count_where(where: str, outcome: str | None) -> str:
        """Let a count use the partial index, which a newest-first read must not do.

        That read stops after one page, but with the index it would sort every match.
        """
        if (outcome or "").strip().upper() not in INDEXED_RCODES:
            return where
        return where.replace("UPPER(rcode) = ?", f"rcode = ? AND {INDEXED_RCODE_SQL}")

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
        where, params = self._bound_newest_first(
            where,
            params,
            since=since,
            until=until,
            client_ip=client_ip,
            client_mac=client_mac,
        )
        with self._read_connection() as conn:
            rows = conn.execute(
                f"SELECT * FROM dns_queries {where} ORDER BY id DESC LIMIT ?",
                [*params, limit],
            ).fetchall()
            return self._with_upstream_names(self._with_raw_lines(rows, conn), conn)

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
            "BLOCKED": 7,
            "SERVFAIL": 6,
            "REFUSED": 5,
            "NXDOMAIN": 4,
            "LOCAL_NXDOMAIN": 3,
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
            elif best_rcode in ("NXDOMAIN", "LOCAL_NXDOMAIN", "SERVFAIL", "REFUSED"):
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
        page_where, page_params = self._bound_newest_first(
            where,
            params,
            since=since,
            until=until,
            client_ip=client_ip,
            client_mac=client_mac,
        )
        count_where = self._count_where(where, outcome)
        with self._read_connection() as conn:
            if not grouped:
                total = int(
                    conn.execute(
                        f"SELECT COUNT(*) FROM dns_queries {count_where}", params
                    ).fetchone()[0]
                )
                rows = conn.execute(
                    f"SELECT * FROM dns_queries {page_where} ORDER BY id DESC LIMIT ? OFFSET ?",
                    [*page_params, limit, offset],
                ).fetchall()
                return {
                    "items": self._with_upstream_names(
                        self._with_raw_lines(rows, conn), conn
                    ),
                    "total": total,
                    "limit": limit,
                    "offset": offset,
                    "grouped": False,
                }

            total = int(
                conn.execute(
                    f"""
                    SELECT COUNT(*) FROM (
                        SELECT 1 FROM dns_queries {count_where}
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
                f"SELECT * FROM dns_queries {page_where} ORDER BY id DESC LIMIT ?",
                [*page_params, fetch_limit],
            ).fetchall()
            correlated = self._correlate_dns_rows(self._with_raw_lines(rows, conn))
            page = self._with_upstream_names(
                correlated[offset : offset + limit], conn
            )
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
            # SUM() is NULL when no row matches. `+domain` keeps SQLite from scanning the
            # whole domain index.
            totals = conn.execute(
                """
                SELECT
                    COUNT(*) AS total_events,
                    COALESCE(SUM(action = 'query'), 0) AS queries,
                    COALESCE(SUM(action = 'forwarded'), 0) AS forwarded,
                    COALESCE(SUM(action = 'cached'), 0) AS cached,
                    COALESCE(SUM(action = 'blocked' OR rcode = 'BLOCKED'), 0) AS blocked,
                    COALESCE(SUM(rcode = 'NXDOMAIN'), 0) AS nxdomain,
                    COALESCE(SUM(rcode = 'SERVFAIL'), 0) AS servfail,
                    COUNT(DISTINCT +domain) AS unique_domains
                FROM dns_queries
                WHERE timestamp >= ?
                """,
                (since_24h,),
            ).fetchone()
            total_events_24h = int(totals["total_events"])
            queries_24h = int(totals["queries"])
            forwarded_24h = int(totals["forwarded"])
            cached_24h = int(totals["cached"])
            blocked_24h = int(totals["blocked"])
            nxdomain_24h = int(totals["nxdomain"])
            servfail_24h = int(totals["servfail"])
            unique_domains_24h = int(totals["unique_domains"])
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

            # `GROUP BY +domain` keeps SQLite from scanning the whole domain index. The
            # second sort keys in this method fix the order in which SQLite already
            # returned equal counts: domains ascending, everything else descending.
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
                    GROUP BY +domain
                    ORDER BY hits DESC, domain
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
                    GROUP BY +domain
                    ORDER BY hits DESC, domain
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
                    GROUP BY +domain
                    ORDER BY hits DESC, domain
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
                ORDER BY hits DESC, client_key DESC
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
                    ORDER BY cnt DESC, UPPER(query_type) DESC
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
                    ORDER BY cnt DESC, domain_tag DESC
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
                ORDER BY cnt DESC, upstream_or_reply DESC
                LIMIT 15
                """,
                (since_iso,),
            ).fetchall()

            upstream_names = self._doh_upstream_names(conn)

            # Estimate upstream latency by matching query_id between forwarded -> reply
            latency_rows = conn.execute(
                f"""
                SELECT query_id, domain, action, upstream_or_reply, timestamp
                FROM dns_queries
                WHERE {FIRST_ID_SQL}
                  AND timestamp >= ?
                  AND query_id != ''
                  AND action IN ('forwarded', 'reply')
                ORDER BY id ASC
                LIMIT 20000
                """,
                (since_iso, since_iso),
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
                    **describe_upstream(up_name, upstream_names),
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
