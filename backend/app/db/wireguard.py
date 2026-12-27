"""WireGuard peer snapshots, delta tracking, and windowed transfer history."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any

from app.db.schema import _parse_iso_dt, utc_now, utc_now_iso


class WireGuardMixin:
    """Repository methods for WireGuard peers and transfer history."""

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
                    "allowed_ips": str(active_info["allowed_ips"])
                    if active_info
                    else "",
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
