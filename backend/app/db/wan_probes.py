"""WAN probe telemetry, service health checks, and WAN outage tracking."""

from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timedelta
from typing import Any, Sequence

from app.db.schema import _parse_iso_dt, utc_now, utc_now_iso


class WanProbesMixin:
    """Repository methods for WAN probes, service checks, and WAN outages."""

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
        """Summarize the window for the targets in use now (all when none are set)."""
        where = "timestamp >= ?"
        params: list[Any] = [(utc_now() - timedelta(hours=hours)).isoformat()]
        active = self.active_wan_probe_targets
        if active:
            where += f" AND target IN ({', '.join('?' * len(active))})"
            params.extend(active)
        with self._read_connection() as conn:
            # With a single MAX(), SQLite takes the bare columns from that row, so
            # they describe each target's newest sample.
            target_rows = conn.execute(
                f"""
                SELECT target, MAX(id) AS latest_id, timestamp, success, latency_ms,
                       COUNT(*) AS samples,
                       SUM(success != 0) AS ok_count,
                       SUM(CASE WHEN success THEN latency_ms END) AS latency_sum,
                       COUNT(CASE WHEN success THEN latency_ms END) AS latency_count
                FROM wan_probes
                WHERE {where}
                GROUP BY target
                ORDER BY target
                """,
                params,
            ).fetchall()
            recent_rows = conn.execute(
                f"SELECT * FROM wan_probes WHERE {where} ORDER BY id DESC LIMIT 60",
                params,
            ).fetchall()

        if not target_rows:
            return {
                "overall_uptime_pct": None,
                "avg_latency_ms": None,
                "targets": [],
                "recent": [],
            }

        total = sum(int(r["samples"]) for r in target_rows)
        total_ok = sum(int(r["ok_count"]) for r in target_rows)
        latency_count = sum(int(r["latency_count"]) for r in target_rows)
        latency_sum = sum(float(r["latency_sum"] or 0.0) for r in target_rows)

        targets_summary = [
            {
                "target": r["target"],
                "uptime_pct": round((r["ok_count"] / r["samples"]) * 100.0, 2),
                "avg_latency_ms": round(r["latency_sum"] / r["latency_count"], 1)
                if r["latency_count"]
                else None,
                "latest_success": bool(r["success"]),
                "latest_latency_ms": r["latency_ms"],
                "latest_timestamp": r["timestamp"],
                "sample_count": int(r["samples"]),
            }
            for r in target_rows
        ]
        recent = [
            {
                "id": r["id"],
                "timestamp": r["timestamp"],
                "target": r["target"],
                "success": bool(r["success"]),
                "latency_ms": r["latency_ms"],
                "error": r["error"],
            }
            for r in reversed(recent_rows)
        ]
        return {
            "overall_uptime_pct": round((total_ok / total) * 100.0, 2),
            "avg_latency_ms": round(latency_sum / latency_count, 1)
            if latency_count
            else None,
            "targets": targets_summary,
            "recent": recent,
        }

    def insert_service_checks(self, results: Sequence[dict[str, Any]]) -> int:
        with self._lock:
            for r in results:
                self._conn.execute(
                    """
                    INSERT INTO service_checks (
                        timestamp, name, hostname, success, step, reason,
                        status_code, response_ms, error
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        r["timestamp"],
                        r["name"],
                        r["hostname"],
                        1 if r["success"] else 0,
                        r["step"],
                        r["reason"],
                        r["status_code"],
                        r["response_ms"],
                        r["error"],
                    ),
                )
        return len(results)

    def get_service_check_summary(
        self, hours: int = 24, *, router_wan_down: bool = False
    ) -> dict[str, Any]:
        """Summarize the window for the services configured now.

        ``internet_down`` marks a failed latest check that a WAN outage explains.
        WAN state is only read here.
        """
        services = self.active_service_checks
        rows: dict[str, sqlite3.Row] = {}
        internet_down: dict[str, bool] = {}
        # An outage left open while probing is disabled never closes, so ignore it.
        probing = 1 if self.active_wan_probe_targets else 0
        with self._read_connection() as conn:
            if services:
                # With a single MAX(), SQLite takes the bare columns from that row,
                # so they describe each service's newest check.
                for r in conn.execute(
                    f"""
                    SELECT hostname, MAX(id) AS latest_id, timestamp, success, step,
                           reason, status_code, response_ms,
                           COUNT(*) AS samples,
                           SUM(success != 0) AS ok_count,
                           AVG(CASE WHEN success THEN response_ms END) AS avg_ms,
                           (SELECT MIN(f.timestamp) FROM service_checks f
                            WHERE f.hostname = service_checks.hostname
                              AND f.timestamp >= ?) AS first_timestamp
                    FROM service_checks
                    WHERE timestamp >= ?
                      AND hostname IN ({', '.join('?' * len(services))})
                    GROUP BY hostname
                    """,
                    (
                        *[(utc_now() - timedelta(hours=hours)).isoformat()] * 2,
                        *(host for _, host in services),
                    ),
                ):
                    rows[r["hostname"]] = r
            for host, r in rows.items():
                if r["success"]:
                    continue
                checked = _parse_iso_dt(str(r["timestamp"])) or utc_now()
                # A check can fail shortly before the next WAN probe sweep
                # notices the same outage.
                noticed_by = (checked + timedelta(seconds=90)).isoformat()
                internet_down[host] = (
                    router_wan_down
                    or conn.execute(
                        """
                        SELECT 1 FROM wan_outages
                        WHERE (ended_at IS NULL AND ? = 1)
                           OR (started_at <= ? AND ended_at >= ?)
                        LIMIT 1
                        """,
                        (probing, noticed_by, r["timestamp"]),
                    ).fetchone()
                    is not None
                )

        def _describe(name: str, host: str) -> dict[str, Any]:
            r = rows.get(host)
            base = {"name": name, "hostname": host}
            if r is None:
                return {**base, "latest": None, "uptime_pct": None, "sample_count": 0}
            return {
                **base,
                "latest": {
                    "timestamp": r["timestamp"],
                    "success": bool(r["success"]),
                    "step": r["step"],
                    "reason": r["reason"],
                    "status_code": r["status_code"],
                    "response_ms": r["response_ms"],
                    "internet_down": internet_down.get(host, False),
                },
                "uptime_pct": round(r["ok_count"] / r["samples"] * 100.0, 2),
                "sample_count": int(r["samples"]),
                "first_timestamp": r["first_timestamp"],
                "avg_response_ms": round(r["avg_ms"], 1)
                if r["avg_ms"] is not None
                else None,
            }

        return {
            "window_hours": hours,
            "interval_seconds": self.service_check_interval_seconds,
            "services": [_describe(name, host) for name, host in services],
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
