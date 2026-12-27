"""Router snapshot storage, Ethernet port enrichment, and router status queries."""

from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timedelta
from typing import Any

from app.db.schema import _parse_iso_dt, utc_now, utc_now_iso
from app.doh import load_doh_listeners
from app.enrichment import classify_wan_exposure


class RouterSnapshotsMixin:
    """Repository methods for router snapshots, Ethernet ports, and status summaries."""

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
