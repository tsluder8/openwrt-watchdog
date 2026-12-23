"""Router snapshots, Ethernet ports, Wi-Fi telemetry/roaming, WireGuard history, and WAN probes/outages."""

from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timedelta, timezone
from typing import Any, Sequence

from app.db.schema import (
    WIFI_ROAM_DEDUP_WINDOW_SECONDS,
    WIFI_ROAM_FALLBACK_WINDOW_SECONDS,
    WIFI_SIGNAL_CHANGE_THRESHOLD_DBM,
    WIFI_SIGNAL_MIN_INTERVAL_SECONDS,
    _parse_iso_dt,
    utc_now,
    utc_now_iso,
)
from app.doh import load_doh_listeners
from app.enrichment import classify_wan_exposure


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


class TelemetryMixin:
    """Repository methods for router health, Wi-Fi, WireGuard, and WAN probe/outage telemetry."""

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
        adblock: dict[str, Any] | None = None,
        doh_listeners: list[dict[str, Any]] | None = None,
    ) -> dict[str, Any]:
        ts = timestamp or utc_now_iso()
        wan_up_int = None if wan_up is None else (1 if wan_up else 0)
        iface_json = json.dumps(interfaces or [], sort_keys=True)
        eth_ports_json = json.dumps(eth_ports or [], sort_keys=True)
        # Empty when not reported, so the latest snapshot never shows older status.
        adblock_json = json.dumps(adblock, sort_keys=True) if adblock else ""
        # '' means not reported; '[]' means installed without a usable listener.
        doh_listeners_json = (
            "" if doh_listeners is None else json.dumps(doh_listeners, sort_keys=True)
        )
        with self._lock:
            cur = self._conn.execute(
                """
                INSERT INTO router_snapshots (
                    timestamp, router_name, openwrt_version, uptime_seconds,
                    load_1m, load_5m, load_15m, mem_total_kb, mem_available_kb,
                    temp_c, wan_up, wan_ip, wan_gateway, wan_proto, wan_device,
                    wan_uptime_seconds, interfaces_json, eth_ports_json,
                    adblock_json, doh_listeners_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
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
                    adblock_json,
                    doh_listeners_json,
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
        try:
            adblock = json.loads(d.pop("adblock_json", "") or "null")
        except json.JSONDecodeError:
            adblock = None
        d["adblock"] = adblock if isinstance(adblock, dict) else None
        d["doh_listeners"] = load_doh_listeners(d.pop("doh_listeners_json", ""))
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
        status = {
            "has_telemetry": latest is not None,
            "latest": latest,
            "eth_ports": eth_ports_out,
            "wired_ports": wired_ports_summary,
            "wifi_radios": wifi_radios,
            "telemetry_age_seconds": telemetry_age_seconds,
            "telemetry_stale": telemetry_stale,
            "dns_encryption": self.get_dns_encryption(
                (latest or {}).get("doh_listeners")
            ),
            "history_24h": history,
            "wireguard_peers": wg_peers,
            "wan_probes": self.get_wan_probe_summary(hours=24),
            "wan_outages": outage_summary["recent"],
            "wan_outages_24h_count": outage_summary["count_24h"],
        }
        if self.active_service_checks:
            router_wan_down = (
                latest is not None
                and not telemetry_stale
                and latest.get("wan_up") is False
            )
            status["service_checks"] = self.get_service_check_summary(
                hours=24, router_wan_down=router_wan_down
            )
        return status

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
