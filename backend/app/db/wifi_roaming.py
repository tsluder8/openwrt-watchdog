"""Wi-Fi roaming detection, deduplication, and event history."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any

from app.db.schema import (
    WIFI_ROAM_DEDUP_WINDOW_SECONDS,
    WIFI_ROAM_FALLBACK_WINDOW_SECONDS,
    _parse_iso_dt,
    utc_now,
    utc_now_iso,
)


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


class WifiRoamingMixin:
    """Repository methods for Wi-Fi AP/band roaming detection and history."""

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
            same_ifaces = bool(
                f_if
                and t_if
                and last["from_iface"] == f_if
                and last["to_iface"] == t_if
            )
            same_bands = bool(
                f_band
                and t_band
                and last["from_band"] == f_band
                and last["to_band"] == t_band
            )
            if (
                (same_ifaces or (not f_if and not t_if and same_bands))
                and last_dt is not None
                and abs((cur_dt - last_dt).total_seconds())
                <= WIFI_ROAM_DEDUP_WINDOW_SECONDS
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
            wc_dt = _parse_iso_dt(wc["updated_at"]) if wc else None
            # A late log line says nothing about where the client went since then.
            if (
                wc
                and str(wc["iface"] or "").strip()
                and (wc_dt is None or wc_dt <= cur_dt)
            ):
                wc_dt = wc_dt or datetime.min.replace(tzinfo=timezone.utc)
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
