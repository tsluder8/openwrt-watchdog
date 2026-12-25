"""Device inventory, DHCP/neighbor/wired-port/switch detection, and device queries."""

from __future__ import annotations

import ipaddress
import json
import sqlite3
from collections.abc import Iterable
from datetime import datetime, timedelta
from typing import Any

from app.db.schema import INDEXED_RCODE_SQL, _parse_iso_dt, utc_now, utc_now_iso

# A weak claim (e.g. a STALE neighbor entry) cannot take an address from another
# device that was seen holding it this recently.
ADDRESS_HOLD_MINUTES = 15
# DHCP reuses IPv4 addresses, so older sightings and history prove little. IPv6
# addresses are effectively unique to one device and have no such limit.
IPV4_ADDRESS_MAX_AGE_HOURS = 24
ADDRESS_BACKFILL_BATCH = 20_000
# Backfilling more history than this shifts the device's normal query volume.
BASELINE_REBUILD_AGE_MINUTES = 60


def normalize_address(address: str | None) -> str:
    """Return the canonical text form of an IP address, or ``""`` if invalid."""
    try:
        return str(ipaddress.ip_address((address or "").split("%", 1)[0].strip()))
    except ValueError:
        return ""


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


class DevicesMixin:
    """Repository methods for LAN devices, device events, and wired bridge ports."""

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
        address_confirmed: bool = True,
    ) -> tuple[dict[str, Any], bool]:
        """Insert or update a device and remember its addresses.

        Pass ``address_confirmed=False`` when the address evidence may be outdated.
        """
        result = self._upsert_device_row(
            mac,
            ip,
            hostname,
            vendor,
            category=category,
            seen_at=seen_at,
            lease_expires_at=lease_expires_at,
            ipv6=ipv6,
            discovery_source=discovery_source,
            last_neighbor_at=last_neighbor_at,
        )
        self.record_device_addresses(
            mac,
            [(ip or "", address_confirmed), (ipv6 or "", address_confirmed)],
            seen_at=seen_at,
        )
        return result

    def _upsert_device_row(
        self,
        mac: str,
        ip: str,
        hostname: str,
        vendor: str,
        *,
        category: str,
        seen_at: str | None,
        lease_expires_at: str | None,
        ipv6: str | None,
        discovery_source: str | None,
        last_neighbor_at: str | None,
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
        clean = normalize_address(ip) or ip.strip()
        min_last_seen = (
            ""
            if ":" in clean
            else (utc_now() - timedelta(hours=IPV4_ADDRESS_MAX_AGE_HOURS)).isoformat()
        )
        with self._read_connection() as conn:
            row = conn.execute(
                "SELECT mac FROM device_addresses WHERE address = ? AND last_seen >= ?",
                (clean, min_last_seen),
            ).fetchone()
            if row:
                return str(row["mac"])
            row = conn.execute(
                "SELECT mac FROM devices WHERE ip = ? OR ipv6 = ? ORDER BY last_seen DESC LIMIT 1",
                (clean, clean),
            ).fetchone()
            return str(row["mac"]) if row else None

    def choose_primary_address(
        self,
        device: dict[str, Any] | None,
        field: str,
        candidates: list[tuple[str, bool]],
        *,
        now: datetime,
    ) -> str:
        """Pick the ``ip`` or ``ipv6`` to display from a device's current addresses.

        Keeps the stored one while it is still valid, so a device with several
        addresses does not appear to change address on every sync.
        """
        current = str((device or {}).get(field) or "")
        if current and field == "ip":
            lease = str((device or {}).get("lease_expires_at") or "")
            lease_dt = _parse_iso_dt(lease)
            if lease == "infinite" or (lease_dt is not None and lease_dt > now):
                return current

        def rank(item: tuple[str, bool]) -> tuple[bool, bool, bool]:
            address, confirmed = item
            parsed = ipaddress.ip_address(address)
            # is_private excludes the carrier-grade NAT range that Tailscale uses.
            local = parsed.version == 6 or parsed.is_private
            return (not parsed.is_link_local and local, confirmed, address == current)

        return max(candidates, key=rank)[0] if candidates else ""

    def record_device_addresses(
        self,
        mac: str,
        addresses: Iterable[tuple[str, bool]],
        *,
        seen_at: str | None = None,
    ) -> list[str]:
        """Remember ``(address, confirmed)`` sightings and return those ``mac`` holds.

        A device has many addresses at once, notably rotating IPv6 privacy ones.
        The first time an address is learned, activity already logged under the
        bare address is handed to the device.
        """
        mac_norm = mac.strip().lower()
        ts = seen_at or utc_now_iso()
        ts_dt = _parse_iso_dt(ts) or utc_now()
        hold_since = (ts_dt - timedelta(minutes=ADDRESS_HOLD_MINUTES)).isoformat()
        held: list[str] = []
        to_backfill: list[str] = []
        with self._lock:
            for raw, confirmed in addresses:
                address = normalize_address(raw)
                if not address or address in held:
                    continue
                row = self._conn.execute(
                    "SELECT mac, last_seen, backfilled FROM device_addresses WHERE address = ?",
                    (address,),
                ).fetchone()
                if row is None:
                    self._conn.execute(
                        """
                        INSERT INTO device_addresses (address, mac, first_seen, last_seen)
                        VALUES (?, ?, ?, ?)
                        """,
                        (address, mac_norm, ts, ts),
                    )
                    to_backfill.append(address)
                elif row["mac"] == mac_norm:
                    self._conn.execute(
                        "UPDATE device_addresses SET last_seen = MAX(last_seen, ?) WHERE address = ?",
                        (ts, address),
                    )
                    if not row["backfilled"]:
                        to_backfill.append(address)
                elif confirmed or str(row["last_seen"]) < hold_since:
                    # Unattributed history could belong to either holder: leave it.
                    self._conn.execute(
                        """
                        UPDATE device_addresses
                        SET mac = ?, first_seen = ?, last_seen = ?, backfilled = 1
                        WHERE address = ?
                        """,
                        (mac_norm, ts, ts, address),
                    )
                else:
                    continue
                held.append(address)
        for address in to_backfill:
            self._backfill_address(mac_norm, address)
        return held

    def _backfill_address(self, mac: str, address: str) -> None:
        """Attribute activity logged before ``address`` was learned to ``mac``."""
        now = utc_now()
        since = (
            ""
            if ":" in address
            else (now - timedelta(hours=IPV4_ADDRESS_MAX_AGE_HOURS)).isoformat()
        )
        oldest = self._oldest_unattributed_query(address, since)
        # Release the lock between batches so a large first backfill does not
        # stall other writers.
        while oldest is not None:
            with self._lock:
                moved = self._conn.execute(
                    """
                    UPDATE dns_queries SET client_mac = ?
                    WHERE id IN (
                        SELECT id FROM dns_queries
                        WHERE client_ip = ? AND client_mac IS NULL AND timestamp >= ?
                        LIMIT ?
                    )
                    """,
                    (mac, address, since, ADDRESS_BACKFILL_BATCH),
                ).rowcount
            if moved < ADDRESS_BACKFILL_BATCH:
                break

        rebuild_before = (
            now - timedelta(minutes=BASELINE_REBUILD_AGE_MINUTES)
        ).isoformat()
        rebuild_baseline = oldest is not None and oldest < rebuild_before
        with self._lock:
            self._conn.execute("BEGIN")
            try:
                self._conn.execute(
                    """
                    INSERT INTO device_domains (client_key, domain, first_seen, last_seen, query_count)
                    SELECT ?, domain, first_seen, last_seen, query_count
                    FROM device_domains WHERE client_key = ? AND last_seen >= ?
                    ON CONFLICT(client_key, domain) DO UPDATE SET
                        first_seen = MIN(first_seen, excluded.first_seen),
                        last_seen = MAX(last_seen, excluded.last_seen),
                        query_count = query_count + excluded.query_count
                    """,
                    (mac, address, since),
                )
                self._conn.execute(
                    "DELETE FROM device_domains WHERE client_key = ?", (address,)
                )
                alerts = self._conn.execute(
                    """
                    SELECT id, rule_id, status, evidence_json FROM alerts
                    WHERE client_ip = ? AND client_mac IS NULL AND last_seen_at >= ?
                    """,
                    (address, since),
                ).fetchall()
                for alert in alerts:
                    self._conn.execute(
                        "UPDATE alerts SET client_mac = ? WHERE id = ?",
                        (mac, alert["id"]),
                    )
                # Baselines reload from dns_queries when absent, now including
                # the rows moved above.
                self._conn.execute(
                    "DELETE FROM query_spike_baselines WHERE client_key IN (?, ?)",
                    (address, mac if rebuild_baseline else address),
                )
                self._conn.execute(
                    "UPDATE device_addresses SET backfilled = 1 WHERE address = ? AND mac = ?",
                    (address, mac),
                )
                self._conn.execute("COMMIT")
            except Exception:
                self._conn.execute("ROLLBACK")
                raise
        self.query_baselines.evict(address)
        if rebuild_baseline:
            self.query_baselines.evict(mac)

        # These alerts were raised before the device's own mutes could match.
        for alert in alerts:
            if alert["status"] == "open" and self._is_alert_muted(mac, alert):
                self.set_alert_status(int(alert["id"]), "acknowledged")

    def _oldest_unattributed_query(self, address: str, since: str) -> str | None:
        with self._lock:
            row = self._conn.execute(
                """
                SELECT timestamp FROM dns_queries
                WHERE client_ip = ? AND client_mac IS NULL AND timestamp >= ?
                ORDER BY timestamp ASC LIMIT 1
                """,
                (address, since),
            ).fetchone()
        return str(row["timestamp"]) if row else None

    def _is_alert_muted(self, mac: str, alert: sqlite3.Row) -> bool:
        try:
            evidence = json.loads(alert["evidence_json"] or "{}")
        except json.JSONDecodeError:
            evidence = {}
        if not isinstance(evidence, dict):
            evidence = {}
        domains = evidence.get("seen_domains") or [
            evidence.get("domain") or evidence.get("latest_domain")
        ]
        return all(
            self.is_muted(rule_id=alert["rule_id"], client_mac=mac, domain=domain)
            for domain in domains
        )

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
                "DELETE FROM device_addresses WHERE mac = ?", (mac_norm,)
            )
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
                        WHERE q.rcode = 'NXDOMAIN' AND q.{INDEXED_RCODE_SQL}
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
            recent_queries = self._with_raw_lines(
                conn.execute(
                    """
                    SELECT * FROM dns_queries
                    WHERE client_mac = ? OR (client_mac IS NULL AND client_ip = ?)
                    ORDER BY id DESC
                    LIMIT 60
                    """,
                    (mac_norm, ip),
                ).fetchall(),
                conn,
            )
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
