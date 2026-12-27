"""Passive OpenWrt router telemetry parsers and ingestion orchestrator."""

from __future__ import annotations

import json
import re
from datetime import datetime, timezone
from typing import TYPE_CHECKING, Any

from app.db import WatchdogDB, utc_now, utc_now_iso
from app.doh import normalize_doh_listeners
from app.enrichment import infer_default_category, lookup_oui_vendor
from app.ingest.common import _ETH_PORT_NAME_RE
from app.ingest.network import (
    _parse_bridge_fdb,
    _parse_neighbors,
    _parse_odhcpd,
    _parse_wireguard,
)
from app.ingest.wifi import _parse_wifi_telemetry
from app.rules import (
    evaluate_new_device,
    evaluate_router_health,
    evaluate_weak_wifi_signals,
)

if TYPE_CHECKING:
    from app.cache import SingleFlightTTLCache
    from app.ingest.udp import CollectorStats
    from app.sse import SSEHub


def _parse_openwrt_release(raw: str) -> str:
    if not raw:
        return ""
    for key in ("DISTRIB_DESCRIPTION", "PRETTY_NAME", "DISTRIB_RELEASE", "VERSION"):
        m = re.search(rf"^{key}=['\"]?([^'\"\r\n]+)['\"]?", raw, re.MULTILINE)
        if m:
            return m.group(1).strip()[:120]
    first_line = raw.strip().splitlines()[0].strip() if raw.strip() else ""
    return first_line[:120]


def _parse_loadavg(raw: str) -> tuple[float | None, float | None, float | None]:
    parts = raw.strip().split()
    if len(parts) < 3:
        return None, None, None
    try:
        return float(parts[0]), float(parts[1]), float(parts[2])
    except ValueError:
        return None, None, None


def _parse_uptime(raw: str) -> int | None:
    parts = raw.strip().split()
    if not parts:
        return None
    try:
        return max(0, int(float(parts[0])))
    except ValueError:
        return None


def _parse_meminfo(raw: str) -> tuple[int | None, int | None]:
    values: dict[str, int] = {}
    for line in raw.splitlines():
        m = re.match(r"^([A-Za-z0-9_()]+):\s+(\d+)", line.strip())
        if m:
            values[m.group(1)] = int(m.group(2))
    total = values.get("MemTotal")
    avail = values.get("MemAvailable")
    if avail is None and "MemFree" in values:
        avail = values["MemFree"] + values.get("Buffers", 0) + values.get("Cached", 0)
    return total, avail


def _parse_temp(raw: str) -> float | None:
    temps: list[float] = []
    for token in re.findall(r"-?\d+(?:\.\d+)?", raw or ""):
        try:
            val = float(token)
        except ValueError:
            continue
        if val > 200.0:
            val = val / 1000.0
        if -40.0 < val < 150.0:
            temps.append(round(val, 1))
    return max(temps) if temps else None


def _parse_net_dev(raw: str) -> list[dict[str, Any]]:
    interfaces: list[dict[str, Any]] = []
    for line in (raw or "").splitlines():
        if ":" not in line:
            continue
        iface_part, rest = line.split(":", 1)
        name = iface_part.strip()
        if not name or name == "lo" or "|" in name:
            continue
        cols = rest.split()
        if len(cols) < 12:
            continue
        try:
            interfaces.append(
                {
                    "name": name[:32],
                    "rx_bytes": max(0, int(cols[0])),
                    "rx_packets": max(0, int(cols[1])),
                    "rx_errors": max(0, int(cols[2])),
                    "rx_drops": max(0, int(cols[3])),
                    "tx_bytes": max(0, int(cols[8])),
                    "tx_packets": max(0, int(cols[9])),
                    "tx_errors": max(0, int(cols[10])),
                    "tx_drops": max(0, int(cols[11])),
                }
            )
        except ValueError:
            continue
    return interfaces


def _normalize_interfaces(items: list[dict[str, Any]]) -> list[dict[str, Any]]:
    normalized: list[dict[str, Any]] = []
    for item in items:
        if not isinstance(item, dict):
            continue
        name = str(item.get("name") or "").strip()
        if not name or name == "lo":
            continue
        try:
            normalized.append(
                {
                    "name": name[:32],
                    "rx_bytes": max(0, int(item.get("rx_bytes") or 0)),
                    "rx_packets": max(0, int(item.get("rx_packets") or 0)),
                    "rx_errors": max(0, int(item.get("rx_errors") or 0)),
                    "rx_drops": max(0, int(item.get("rx_drops") or 0)),
                    "tx_bytes": max(0, int(item.get("tx_bytes") or 0)),
                    "tx_packets": max(0, int(item.get("tx_packets") or 0)),
                    "tx_errors": max(0, int(item.get("tx_errors") or 0)),
                    "tx_drops": max(0, int(item.get("tx_drops") or 0)),
                }
            )
        except (TypeError, ValueError):
            continue
    return normalized


_VALID_OPERSTATES = {
    "up",
    "down",
    "unknown",
    "notpresent",
    "lowerlayerdown",
    "testing",
    "dormant",
}


def _parse_eth_speed_mbps(val: Any) -> int | None:
    if val is None or isinstance(val, bool):
        return None
    if isinstance(val, (int, float)):
        speed = int(val)
    else:
        s = str(val).strip()
        if not s or s == "-":
            return None
        try:
            speed = int(float(s))
        except ValueError:
            return None
    if speed <= 0 or speed in (65535, 4294967295) or speed > 400_000:
        return None
    return speed


def _parse_eth_duplex(val: Any) -> str:
    s = str(val or "").strip().lower()
    if s in ("full", "half", "unknown"):
        return s
    return ""


def _parse_eth_operstate(val: Any) -> str:
    s = str(val or "").strip().lower()
    if s in _VALID_OPERSTATES:
        return s
    return ""


def _parse_eth_carrier(val: Any) -> bool | None:
    if isinstance(val, bool):
        return val
    if isinstance(val, int):
        if val == 1:
            return True
        if val == 0:
            return False
        return None
    s = str(val or "").strip().lower()
    if s in ("1", "true", "up", "yes"):
        return True
    if s in ("0", "false", "down", "no"):
        return False
    return None


def _parse_eth_ports(
    raw: str | None, structured: list[dict[str, Any]] | None = None
) -> list[dict[str, Any]]:
    """Parse passive sysfs Ethernet port states (operstate, speed, duplex, carrier)."""
    ports_by_name: dict[str, dict[str, Any]] = {}

    for raw_line in (raw or "").splitlines():
        line = raw_line.strip("\r\n")
        if not line.strip() or line.lstrip().startswith("#"):
            continue

        name = ""
        oper_raw: Any = ""
        speed_raw: Any = ""
        duplex_raw: Any = ""
        carrier_raw: Any = ""

        if "\t" in line:
            parts = line.split("\t")
            name = parts[0].strip()
            oper_raw = parts[1].strip() if len(parts) > 1 else ""
            speed_raw = parts[2].strip() if len(parts) > 2 else ""
            duplex_raw = parts[3].strip() if len(parts) > 3 else ""
            carrier_raw = parts[4].strip() if len(parts) > 4 else ""
        elif "=" in line:
            kv: dict[str, str] = {}
            tokens = line.split()
            for idx, tok in enumerate(tokens):
                if "=" in tok:
                    k, v = tok.split("=", 1)
                    kv[k.strip().lower()] = v.strip()
                elif idx == 0:
                    name = tok.strip()
            if not name:
                name = kv.get("name") or kv.get("iface") or ""
            oper_raw = kv.get("operstate", kv.get("state", ""))
            speed_raw = kv.get("speed_mbps", kv.get("speed", ""))
            duplex_raw = kv.get("duplex", "")
            carrier_raw = kv.get("carrier", "")
        else:
            parts = line.split()
            if len(parts) < 2:
                continue
            name = parts[0].strip()
            oper_raw = "" if parts[1] == "-" else parts[1]
            speed_raw = "" if len(parts) < 3 or parts[2] == "-" else parts[2]
            duplex_raw = "" if len(parts) < 4 or parts[3] == "-" else parts[3]
            carrier_raw = "" if len(parts) < 5 or parts[4] == "-" else parts[4]

        if not name or name == "lo" or not _ETH_PORT_NAME_RE.fullmatch(name):
            continue
        ports_by_name[name] = {
            "name": name[:32],
            "operstate": _parse_eth_operstate(oper_raw),
            "speed_mbps": _parse_eth_speed_mbps(speed_raw),
            "duplex": _parse_eth_duplex(duplex_raw),
            "carrier": _parse_eth_carrier(carrier_raw),
        }

    if isinstance(structured, list):
        for item in structured:
            if not isinstance(item, dict):
                continue
            name = str(item.get("name") or item.get("iface") or "").strip()
            if not name or name == "lo" or not _ETH_PORT_NAME_RE.fullmatch(name):
                continue
            ports_by_name[name] = {
                "name": name[:32],
                "operstate": _parse_eth_operstate(
                    item.get("operstate", item.get("state"))
                ),
                "speed_mbps": _parse_eth_speed_mbps(
                    item.get("speed_mbps", item.get("speed"))
                ),
                "duplex": _parse_eth_duplex(item.get("duplex")),
                "carrier": _parse_eth_carrier(item.get("carrier")),
            }

    return list(ports_by_name.values())


def _parse_wan_status(raw: str | dict[str, Any] | None) -> dict[str, Any]:
    data: dict[str, Any] | None = None
    if isinstance(raw, dict):
        data = raw
    elif isinstance(raw, str) and raw.strip():
        try:
            parsed = json.loads(raw)
            if isinstance(parsed, dict):
                data = parsed
        except json.JSONDecodeError:
            data = None
    if not data:
        return {}

    wan_up = data.get("up")
    wan_proto = str(data.get("proto") or "")
    wan_device = str(data.get("l3_device") or data.get("device") or "")
    wan_uptime = data.get("uptime")
    wan_ip = str(data.get("wan_ip") or data.get("ip") or "")
    if not wan_ip:
        ipv4_list = data.get("ipv4-address") or data.get("ipv4_address") or []
        if isinstance(ipv4_list, list) and ipv4_list and isinstance(ipv4_list[0], dict):
            wan_ip = str(ipv4_list[0].get("address") or "")
    wan_gw = str(data.get("wan_gateway") or data.get("gateway") or "")
    if not wan_gw:
        routes = data.get("route") or []
        if isinstance(routes, list):
            for rt in routes:
                if (
                    isinstance(rt, dict)
                    and rt.get("target") in ("0.0.0.0", "::")
                    and int(rt.get("mask", -1)) == 0
                    and rt.get("nexthop")
                ):
                    wan_gw = str(rt["nexthop"])
                    break

    return {
        "wan_up": bool(wan_up) if wan_up is not None else None,
        "wan_proto": wan_proto[:32],
        "wan_device": wan_device[:32],
        "wan_uptime_seconds": (
            int(wan_uptime) if isinstance(wan_uptime, (int, float)) else None
        ),
        "wan_ip": wan_ip[:64],
        "wan_gateway": wan_gw[:64],
    }


# adblock-fast status keys and their upstream display strings -> stored token.
_ADBLOCK_STATUSES: dict[str, str] = {
    "statussuccess": "success",
    "success": "success",
    "statusfail": "fail",
    "failed to start": "fail",
    "statusstopped": "stopped",
    "stopped": "stopped",
    "statusstarting": "starting",
    "starting": "starting",
    "statusrestarting": "restarting",
    "restarting": "restarting",
    "statusforcereloading": "reloading",
    "force-reloading": "reloading",
    "statusdownloading": "downloading",
    "downloading": "downloading",
    "statusprocessing": "processing",
    "processing": "processing",
    "statustriggerbootwait": "waiting",
    "waiting for trigger (on_boot)": "waiting",
    "statustriggerstartwait": "waiting",
    "waiting for trigger (on_start)": "waiting",
}
_ADBLOCK_TOKEN_RE = re.compile(r"[A-Za-z0-9._+~-]{1,32}")
_ADBLOCK_MAX_ENTRIES = 100_000_000
_ADBLOCK_MIN_LIST_EPOCH = 1_577_836_800  # 2020-01-01; earlier means an unset clock
_ADBLOCK_MAX_CLOCK_SKEW_S = 86_400


def _adblock_int(raw: Any) -> int | None:
    if isinstance(raw, int) and not isinstance(raw, bool):
        return raw
    if isinstance(raw, str) and re.fullmatch(r"[0-9]{1,12}", raw.strip()):
        return int(raw)
    return None


def _normalize_adblock(raw: Any) -> dict[str, Any] | None:
    """Validate the optional shipper ``adblock`` object; ``None`` means not reported.

    Only known keys are kept and unusable values become ``None``/``unknown``/``""``.
    """
    if not isinstance(raw, dict) or not raw:
        return None

    enabled_raw = raw.get("enabled")
    enabled: bool | None = None
    if isinstance(enabled_raw, (bool, int, str)):
        enabled = {"1": True, "true": True, "0": False, "false": False}.get(
            str(enabled_raw)[:8].lower()
        )

    status_raw = raw.get("status")
    status = "unknown"
    if isinstance(status_raw, str):
        status = _ADBLOCK_STATUSES.get(status_raw[:64].strip().lower(), "unknown")

    entries = _adblock_int(raw.get("entries"))
    if entries is not None and not 0 <= entries <= _ADBLOCK_MAX_ENTRIES:
        entries = None

    def token(key: str) -> str:
        value = raw.get(key)
        if isinstance(value, str) and _ADBLOCK_TOKEN_RE.fullmatch(value):
            return value
        return ""

    list_updated_at: str | None = None
    epoch = _adblock_int(raw.get("list_updated"))
    if (
        epoch is not None
        and _ADBLOCK_MIN_LIST_EPOCH
        <= epoch
        <= utc_now().timestamp() + _ADBLOCK_MAX_CLOCK_SKEW_S
    ):
        list_updated_at = datetime.fromtimestamp(epoch, tz=timezone.utc).isoformat()

    return {
        "enabled": enabled,
        "status": status,
        "entries": entries,
        "dns": token("dns"),
        "version": token("version"),
        "list_updated_at": list_updated_at,
    }


def ingest_router_telemetry(
    db: WatchdogDB,
    payload: dict[str, Any],
    *,
    timestamp: str | None = None,
    webhook_url: str = "",
    webhook_format: str = "generic",
    stats: CollectorStats | None = None,
    sse_hub: SSEHub | None = None,
    read_cache: SingleFlightTTLCache | None = None,
) -> dict[str, Any]:
    ts = timestamp or str(payload.get("timestamp") or "") or utc_now_iso()

    router_name = str(payload.get("router_name") or "").strip()[:120]
    openwrt_version = str(payload.get("openwrt_version") or "").strip() or _parse_openwrt_release(
        str(payload.get("openwrt_release_raw") or "")
    )
    l1, l5, l15 = _parse_loadavg(str(payload.get("loadavg_raw") or ""))
    if payload.get("load_1m") is not None:
        l1 = float(payload["load_1m"])
    if payload.get("load_5m") is not None:
        l5 = float(payload["load_5m"])
    if payload.get("load_15m") is not None:
        l15 = float(payload["load_15m"])

    uptime_seconds = (
        int(payload["uptime_seconds"])
        if payload.get("uptime_seconds") is not None
        else _parse_uptime(str(payload.get("uptime_raw") or ""))
    )

    mem_total_kb, mem_avail_kb = _parse_meminfo(str(payload.get("meminfo_raw") or ""))
    if payload.get("mem_total_kb") is not None:
        mem_total_kb = int(payload["mem_total_kb"])
    if payload.get("mem_available_kb") is not None:
        mem_avail_kb = int(payload["mem_available_kb"])

    temp_c = (
        float(payload["temp_c"])
        if payload.get("temp_c") is not None
        else _parse_temp(str(payload.get("temp_raw") or ""))
    )

    interfaces = (
        _normalize_interfaces(payload["interfaces"])
        if isinstance(payload.get("interfaces"), list)
        else _parse_net_dev(str(payload.get("net_dev_raw") or ""))
    )
    eth_ports = _parse_eth_ports(
        payload.get("eth_ports_raw"),
        payload.get("eth_ports"),
    )
    wan_info = _parse_wan_status(
        payload.get("wan")
        if payload.get("wan") is not None
        else payload.get("wan_status_raw")
    )

    snapshot = db.insert_router_snapshot(
        timestamp=ts,
        router_name=router_name or "OpenWrt",
        openwrt_version=openwrt_version,
        uptime_seconds=uptime_seconds,
        load_1m=l1,
        load_5m=l5,
        load_15m=l15,
        mem_total_kb=mem_total_kb,
        mem_available_kb=mem_avail_kb,
        temp_c=temp_c,
        wan_up=wan_info.get("wan_up"),
        wan_ip=str(wan_info.get("wan_ip") or ""),
        wan_gateway=str(wan_info.get("wan_gateway") or ""),
        wan_proto=str(wan_info.get("wan_proto") or ""),
        wan_device=str(wan_info.get("wan_device") or ""),
        wan_uptime_seconds=wan_info.get("wan_uptime_seconds"),
        interfaces=interfaces,
        eth_ports=eth_ports,
        adblock=_normalize_adblock(payload.get("adblock")),
        doh_listeners=normalize_doh_listeners(payload.get("doh_listeners")),
    )

    # Neighbor table & odhcpd IPv6 discovery
    neighbors = _parse_neighbors(
        payload.get("neighbors_raw"),
        payload.get("neighbors"),
    )
    new_devices = 0
    alerts_created = 0
    health_alerts = evaluate_router_health(
        db,
        snapshot,
        webhook_url=webhook_url,
        webhook_format=webhook_format,
        sse_hub=sse_hub,
        read_cache=read_cache,
    )
    alerts_created += len(health_alerts)
    # Confirmed holders first, so a leftover STALE entry cannot claim their address.
    held_by_mac: dict[str, set[str]] = {mac: set() for mac in neighbors}
    for confirmed_pass in (True, False):
        for mac, addresses in neighbors.items():
            held_by_mac[mac].update(
                db.record_device_addresses(
                    mac,
                    [item for item in addresses.items() if item[1] is confirmed_pass],
                    seen_at=ts,
                )
            )
    now = utc_now()
    for mac, addresses in neighbors.items():
        held = [item for item in addresses.items() if item[0] in held_by_mac[mac]]
        known = db.get_device(mac)
        ipv4 = [item for item in held if ":" not in item[0]]
        ipv6 = [item for item in held if ":" in item[0]]
        vendor = lookup_oui_vendor(mac)
        category = infer_default_category(vendor, "")
        device, is_new = db.upsert_device(
            mac=mac,
            ip=db.choose_primary_address(known, "ip", ipv4, now=now),
            hostname="",
            vendor=vendor,
            category=category,
            seen_at=ts,
            ipv6=db.choose_primary_address(known, "ipv6", ipv6, now=now),
            last_neighbor_at=ts,
            discovery_source="neighbor",
            address_confirmed=False,
        )
        if is_new:
            new_devices += 1
            if evaluate_new_device(
                db,
                device,
                webhook_url=webhook_url,
                webhook_format=webhook_format,
                sse_hub=sse_hub,
                read_cache=read_cache,
            ):
                alerts_created += 1

    odhcpd_entries = _parse_odhcpd(str(payload.get("odhcpd_raw") or ""))
    for host, ipv6_addr in odhcpd_entries:
        matched_mac = db.resolve_mac_for_hostname(host)
        if matched_mac:
            existing = db.get_device(matched_mac)
            if existing:
                db.upsert_device(
                    mac=matched_mac,
                    ip=existing.get("ip", ""),
                    hostname=existing.get("hostname", ""),
                    vendor=existing.get("vendor", "Unknown"),
                    seen_at=ts,
                    ipv6=ipv6_addr,
                    address_confirmed=False,
                )

    wifi_count = 0
    wifi_radio_count = 0
    wifi_roaming_events: list[dict[str, Any]] = []
    current_wifi_ifaces: set[str] = set()
    has_wifi_clients_input = (
        payload.get("wifi_raw") is not None or payload.get("wifi_clients") is not None
    )
    has_wifi_radios_input = payload.get("wifi_radios") is not None
    if has_wifi_clients_input or has_wifi_radios_input:
        wifi_clients, wifi_radios = _parse_wifi_telemetry(
            payload.get("wifi_raw"),
            payload.get("wifi_clients"),
            payload.get("wifi_radios"),
        )
        current_wifi_ifaces = {
            str(c.get("iface") or "").strip().lower()
            for c in wifi_clients
            if str(c.get("iface") or "").strip()
        } | {
            str(r.get("iface") or "").strip().lower()
            for r in wifi_radios
            if str(r.get("iface") or "").strip()
        }
        if wifi_radios or has_wifi_radios_input:
            wifi_radio_count = db.replace_wifi_radios(wifi_radios, updated_at=ts)
        if has_wifi_clients_input:
            wifi_count = db.replace_wifi_clients(
                wifi_clients, updated_at=ts, roaming_out=wifi_roaming_events
            )
            wifi_signal_alerts = evaluate_weak_wifi_signals(
                db,
                timestamp=ts,
                webhook_url=webhook_url,
                webhook_format=webhook_format,
                sse_hub=sse_hub,
                read_cache=read_cache,
            )
            alerts_created += len(wifi_signal_alerts)

    wired_ports_mapped = 0
    if payload.get("bridge_fdb_raw") is not None or payload.get("bridge_fdb") is not None:
        known_wifi_ifaces = current_wifi_ifaces | db.get_active_wifi_ifaces()
        fdb_map = _parse_bridge_fdb(
            payload.get("bridge_fdb_raw"),
            payload.get("bridge_fdb"),
            wifi_ifaces=known_wifi_ifaces,
        )
        wired_ports_mapped = db.update_wired_ports(fdb_map, updated_at=ts)

    wg_count = 0
    if payload.get("wireguard_raw") is not None or payload.get("wireguard_peers") is not None:
        wg_peers = _parse_wireguard(
            payload.get("wireguard_raw"),
            payload.get("wireguard_peers"),
        )
        wg_count = db.replace_wireguard_peers(wg_peers, updated_at=ts)

    if stats is not None:
        stats.record_telemetry(ts)
    if read_cache is not None:
        read_cache.clear()
    if sse_hub is not None:
        sse_hub.publish("telemetry", reason="telemetry")
        if new_devices > 0 or wired_ports_mapped > 0:
            sse_hub.publish("leases", reason="telemetry_devices")

    return {
        "snapshot_id": snapshot["id"],
        "interfaces": len(interfaces),
        "eth_ports": len(eth_ports),
        "neighbors_processed": len(neighbors),
        "new_devices": new_devices,
        "wifi_clients": wifi_count,
        "wifi_radios": wifi_radio_count,
        "wifi_roaming_events": len(wifi_roaming_events),
        "wired_ports_mapped": wired_ports_mapped,
        "wireguard_peers": wg_count,
        "alerts_created": alerts_created,
    }
