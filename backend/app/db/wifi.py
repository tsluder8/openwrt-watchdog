"""Wi-Fi radios, client associations, RSSI signal history, and hostapd events."""

from __future__ import annotations

import json
from datetime import timedelta
from typing import Any, Sequence

from app.db.schema import (
    WIFI_ROAM_FALLBACK_WINDOW_SECONDS,
    WIFI_SIGNAL_CHANGE_THRESHOLD_DBM,
    WIFI_SIGNAL_MIN_INTERVAL_SECONDS,
    _parse_iso_dt,
    utc_now,
    utc_now_iso,
)


class WifiMixin:
    """Repository methods for Wi-Fi radios, clients, signal history, and events."""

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
                (
                    ts,
                    iface.strip(),
                    mac_norm,
                    event_type.strip(),
                    detail.strip(),
                    raw_line,
                ),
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
        until_iso: str = "9999",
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
                    WHERE event_type IN ({placeholders}) AND mac = ?
                      AND timestamp >= ? AND timestamp <= ?
                    """,
                    (*types, mac.strip().lower(), since_iso, until_iso),
                ).fetchone()
            else:
                row = conn.execute(
                    f"""
                    SELECT COUNT(*) AS cnt FROM wifi_events
                    WHERE event_type IN ({placeholders})
                      AND timestamp >= ? AND timestamp <= ?
                    """,
                    (*types, since_iso, until_iso),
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
                "device_name": str(r["custom_name"] or r["hostname"] or r["mac"]),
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
