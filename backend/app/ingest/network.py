"""Passive OpenWrt neighbor, bridge FDB, odhcpd, and WireGuard parsers."""

from __future__ import annotations

import ipaddress
import re
from typing import Any, Sequence

from app.ingest.common import MAC_RE, _ETH_PORT_NAME_RE

# Neighbor states where the router has recent proof of the MAC behind an address.
# STALE entries can outlive a reassigned address.
_CONFIRMED_NEIGHBOR_STATES = {"REACHABLE", "DELAY", "PROBE", "PERMANENT"}


def _parse_neighbors(
    raw: str | None, structured: list[dict[str, Any]] | None = None
) -> dict[str, dict[str, bool]]:
    """Return mapping mac -> {address: confirmed} from ip neigh output or structured list."""
    by_mac: dict[str, dict[str, bool]] = {}

    def _record(mac: str, ip_str: str, state: str) -> None:
        mac_l = mac.strip().lower()
        if not MAC_RE.fullmatch(mac_l):
            return
        clean_ip = ip_str.split("%", 1)[0].strip()
        try:
            addr = ipaddress.ip_address(clean_ip)
        except ValueError:
            return
        if addr.is_multicast or addr.is_unspecified or addr.is_loopback:
            return
        entry = by_mac.setdefault(mac_l, {})
        confirmed = state in _CONFIRMED_NEIGHBOR_STATES
        entry[str(addr)] = entry.get(str(addr), False) or confirmed

    for line in (raw or "").splitlines():
        parts = line.strip().split()
        if len(parts) < 4:
            continue
        state = parts[-1].upper()
        if state in ("FAILED", "INCOMPLETE", "NONE"):
            continue
        ip_str = parts[0]
        if "lladdr" in parts:
            idx = parts.index("lladdr")
            if idx + 1 < len(parts):
                _record(parts[idx + 1], ip_str, state)

    if isinstance(structured, list):
        for item in structured:
            if not isinstance(item, dict):
                continue
            state = str(item.get("state") or "REACHABLE").upper()
            if state in ("FAILED", "INCOMPLETE", "NONE"):
                continue
            mac = str(item.get("mac") or item.get("lladdr") or "")
            ip_str = str(item.get("ip") or "")
            if mac and ip_str:
                _record(mac, ip_str, state)
            ipv6_str = str(item.get("ipv6") or "")
            if mac and ipv6_str:
                _record(mac, ipv6_str, state)

    return by_mac


_FDB_SKIP_FLAGS = {"permanent", "self", "local"}
_WIFI_BRIDGE_PORT_RE = re.compile(
    r"^(?:phy[^-\s]*-ap\S*|phy[^-\s]*-sta\S*|phy[^-\s]*-mesh\S*|wlan\S*|ath\S*|ra\S*|wl\d\S*|wlp\S*|wifi\d\S*|apcli\S*)$",
    re.IGNORECASE,
)


def _is_valid_unicast_fdb_mac(mac: str) -> bool:
    mac_l = (mac or "").strip().lower()
    if not MAC_RE.fullmatch(mac_l):
        return False
    if mac_l in ("00:00:00:00:00:00", "ff:ff:ff:ff:ff:ff"):
        return False
    # Reject multicast/broadcast MACs (I/G bit = LSB of first octet is 1)
    first_octet = int(mac_l[:2], 16)
    return (first_octet & 1) == 0


def _is_ignored_bridge_port(
    port: str,
    *,
    master: str = "",
    wifi_ifaces: set[str] | None = None,
) -> bool:
    clean = (port or "").strip()
    if not clean or not _ETH_PORT_NAME_RE.fullmatch(clean):
        return True
    low = clean.lower()
    if low == "lo" or low.startswith("br-"):
        return True
    if master and low == master.strip().lower():
        return True
    if wifi_ifaces and low in wifi_ifaces:
        return True
    if _WIFI_BRIDGE_PORT_RE.match(clean):
        return True
    return False


def _parse_bridge_fdb(
    raw: str | None,
    structured: list[dict[str, Any]] | None = None,
    *,
    wifi_ifaces: Sequence[str] | set[str] | None = None,
) -> dict[str, str]:
    """Parse passive bridge FDB output (`bridge fdb show`, `brctl showmacs`, or structured list).

    Returns a mapping ``{normalized_mac: wired_port}`` containing only valid unicast
    non-permanent/non-self/non-local entries on physical wired bridge ports.
    """
    wifi_set = {str(i).strip().lower() for i in (wifi_ifaces or ()) if str(i).strip()}
    port_map: dict[int, str] = {}
    brctl_rows: list[tuple[str, str, float | None]] = []
    by_mac: dict[str, str] = {}

    for raw_line in (raw or "").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split()
        if not parts:
            continue

        # Optional sysfs port_no -> ifname header emitted for `brctl showmacs` fallback:
        # `PORTMAP\t0x1\tlan1`
        if parts[0].upper() == "PORTMAP" and len(parts) >= 3:
            try:
                pno = int(parts[1], 0)
            except ValueError:
                continue
            pname = parts[2].strip()[:32]
            if pname and _ETH_PORT_NAME_RE.fullmatch(pname):
                port_map[pno] = pname
            continue

        # Skip `brctl showmacs` header line: `port no mac addr is local? ageing timer`
        if parts[0].lower() == "port" and len(parts) >= 2 and parts[1].lower() == "no":
            continue

        # Format 1: `bridge fdb show` -> `<mac> dev <iface> [vlan <id>] [master <br>] [flags...]`
        if MAC_RE.fullmatch(parts[0]):
            mac_l = parts[0].lower()
            if not _is_valid_unicast_fdb_mac(mac_l):
                continue
            port = ""
            master = ""
            skip_entry = False
            idx = 1
            while idx < len(parts):
                tok = parts[idx].lower()
                if tok == "dev" and idx + 1 < len(parts):
                    port = parts[idx + 1].strip()
                    idx += 2
                    continue
                if tok == "master" and idx + 1 < len(parts):
                    master = parts[idx + 1].strip()
                    idx += 2
                    continue
                if (
                    tok in ("vlan", "dst", "via", "src_vni", "vni", "port", "nhid")
                    and idx + 1 < len(parts)
                ):
                    idx += 2
                    continue
                if tok in _FDB_SKIP_FLAGS:
                    skip_entry = True
                    break
                idx += 1
            if skip_entry or not port:
                continue
            if _is_ignored_bridge_port(port, master=master, wifi_ifaces=wifi_set):
                continue
            by_mac[mac_l] = port[:32]
            continue

        # Format 2: `brctl showmacs <bridge>` -> `<port_no_or_name> <mac> <yes|no> [ageing]`
        if len(parts) >= 3 and MAC_RE.fullmatch(parts[1]):
            mac_l = parts[1].lower()
            if not _is_valid_unicast_fdb_mac(mac_l):
                continue
            is_local = parts[2].strip().lower()
            if is_local in ("yes", "true", "1", "local", "permanent", "self"):
                continue
            ageing: float | None = None
            if len(parts) >= 4:
                try:
                    ageing = float(parts[3])
                except ValueError:
                    ageing = None
            brctl_rows.append((parts[0].strip(), mac_l, ageing))

    # Resolve `brctl showmacs` rows after collecting all PORTMAP lines
    brctl_best_age: dict[str, float] = {}
    for port_tok, mac_l, ageing in brctl_rows:
        try:
            pno = int(port_tok, 0)
            port = port_map.get(pno, f"port{pno}")
        except ValueError:
            port = port_tok
        if _is_ignored_bridge_port(port, wifi_ifaces=wifi_set):
            continue
        if (
            ageing is not None
            and mac_l in brctl_best_age
            and ageing >= brctl_best_age[mac_l]
        ):
            continue
        if ageing is not None:
            brctl_best_age[mac_l] = ageing
        by_mac[mac_l] = port[:32]

    if isinstance(structured, list):
        for item in structured:
            if not isinstance(item, dict):
                continue
            mac_raw = str(item.get("mac") or item.get("lladdr") or "").strip().lower()
            if not _is_valid_unicast_fdb_mac(mac_raw):
                continue
            if (
                item.get("is_local")
                or item.get("local")
                or item.get("permanent")
                or item.get("self")
            ):
                continue
            raw_flags = item.get("flags") or item.get("state") or []
            if isinstance(raw_flags, str):
                flag_tokens = {f.strip().lower() for f in raw_flags.split() if f.strip()}
            elif isinstance(raw_flags, (list, tuple, set)):
                flag_tokens = {
                    str(f).strip().lower() for f in raw_flags if str(f).strip()
                }
            else:
                flag_tokens = set()
            if flag_tokens & _FDB_SKIP_FLAGS:
                continue
            port = str(
                item.get("port")
                or item.get("wired_port")
                or item.get("dev")
                or item.get("iface")
                or item.get("interface")
                or ""
            ).strip()
            master = str(item.get("master") or "").strip()
            if _is_ignored_bridge_port(port, master=master, wifi_ifaces=wifi_set):
                continue
            by_mac[mac_raw] = port[:32]

    return by_mac


def _parse_odhcpd(raw: str) -> list[tuple[str, str]]:
    """Parse /tmp/hosts/odhcpd (hosts lines or odhcpd lease comments) into (hostname, ipv6)."""
    results: list[tuple[str, str]] = []
    for line in (raw or "").splitlines():
        s = line.strip()
        if not s:
            continue
        if s.startswith("#"):
            # odhcpd lease format: # <iface> <duid> <iaid> <hostname> <ts> <id> <len> <ipv6/prefix>
            parts = s.lstrip("#").strip().split()
            if len(parts) >= 8:
                host = parts[3]
                addr_str = parts[7].split("/", 1)[0]
                if host and host != "-":
                    try:
                        addr = ipaddress.ip_address(addr_str)
                        if addr.version == 6 and not addr.is_multicast:
                            results.append((host, str(addr)))
                    except ValueError:
                        pass
            continue
        parts = s.split()
        if len(parts) >= 2:
            addr_str, host = parts[0], parts[1]
            try:
                addr = ipaddress.ip_address(addr_str)
                if addr.version == 6 and not addr.is_multicast:
                    results.append((host, str(addr)))
            except ValueError:
                pass
    return results


def _parse_wireguard(
    raw: str | None, structured: list[dict[str, Any]] | None = None
) -> list[dict[str, Any]]:
    """Parse `wg show all dump` (never storing private keys or preshared keys)."""
    peers: list[dict[str, Any]] = []
    for line in (raw or "").splitlines():
        s = line.strip()
        if not s:
            continue
        cols = s.split("\t") if "\t" in s else s.split()
        # Peer lines in `wg show all dump` have 9 columns; interface lines have 5.
        if len(cols) >= 8 and len(cols) != 5:
            iface = cols[0].strip()
            peer_key = cols[1].strip()
            # cols[2] is preshared key — intentionally ignored!
            endpoint = "" if cols[3] in ("(none)", "-") else cols[3].strip()
            allowed_ips = "" if cols[4] in ("(none)", "-") else cols[4].strip()
            try:
                latest_hs = int(cols[5])
                rx_bytes = int(cols[6])
                tx_bytes = int(cols[7])
            except ValueError:
                continue
            if iface and peer_key:
                peers.append(
                    {
                        "iface": iface[:32],
                        "peer_key": peer_key[:64],
                        "endpoint": endpoint[:120],
                        "allowed_ips": allowed_ips[:255],
                        "latest_handshake": latest_hs,
                        "rx_bytes": rx_bytes,
                        "tx_bytes": tx_bytes,
                    }
                )

    if isinstance(structured, list):
        for item in structured:
            if not isinstance(item, dict):
                continue
            iface = str(item.get("iface") or "").strip()
            peer_key = str(item.get("peer_key") or "").strip()
            if not iface or not peer_key:
                continue
            peers.append(
                {
                    "iface": iface[:32],
                    "peer_key": peer_key[:64],
                    "endpoint": str(item.get("endpoint") or "")[:120],
                    "allowed_ips": str(item.get("allowed_ips") or "")[:255],
                    "latest_handshake": int(item.get("latest_handshake") or 0),
                    "rx_bytes": int(item.get("rx_bytes") or 0),
                    "tx_bytes": int(item.get("tx_bytes") or 0),
                }
            )
    return peers
