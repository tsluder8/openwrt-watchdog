"""Passive OpenWrt Wi-Fi radio and station telemetry parsers."""

from __future__ import annotations

import json
import re
from typing import Any

from app.ingest.common import MAC_RE, _infer_band

_INVALID_WIFI_WIDTHS = {"unknown", "none", "n/a", "-", ""}


def _parse_wifi_telemetry(
    raw: str | None,
    structured_clients: list[dict[str, Any]] | None = None,
    structured_radios: list[dict[str, Any]] | None = None,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    clients_by_mac: dict[str, dict[str, Any]] = {}
    radios_by_iface: dict[str, dict[str, Any]] = {}

    def _ensure_radio(ifname: str) -> dict[str, Any]:
        clean = ifname.strip()[:32]
        radio = radios_by_iface.get(clean)
        if radio is None:
            radio = {
                "iface": clean,
                "ssid": "",
                "band": _infer_band(iface=clean),
                "channel": None,
                "frequency_mhz": None,
                "width": "",
                "noise_dbm": None,
                "tx_power_dbm": None,
            }
            radios_by_iface[clean] = radio
        return radio

    if raw:
        iface_meta: dict[str, dict[str, str]] = {}
        cur_dev_iface = ""
        cur_station: dict[str, Any] | None = None

        def _flush_station() -> None:
            nonlocal cur_station
            if cur_station and cur_station.get("mac"):
                meta = iface_meta.get(cur_station.get("iface", ""), {})
                if not cur_station.get("ssid") and meta.get("ssid"):
                    cur_station["ssid"] = meta["ssid"]
                if not cur_station.get("band"):
                    cur_station["band"] = meta.get("band") or _infer_band(
                        iface=str(cur_station.get("iface") or "")
                    )
                clients_by_mac[cur_station["mac"]] = cur_station
            cur_station = None

        def _ingest_ubus_clients_json(json_text: str, iface_name: str) -> None:
            try:
                parsed = json.loads(json_text)
            except json.JSONDecodeError:
                return
            if not isinstance(parsed, dict):
                return
            freq = parsed.get("freq")
            freq_int = int(freq) if isinstance(freq, (int, float)) else None
            if freq_int is not None and iface_name:
                band_val = _infer_band(freq_mhz=freq_int, iface=iface_name)
                meta = iface_meta.setdefault(iface_name, {"ssid": "", "band": ""})
                meta["band"] = band_val
                radio = _ensure_radio(iface_name)
                radio["frequency_mhz"] = freq_int
                radio["band"] = band_val
            clients_obj = parsed.get("clients")
            if not isinstance(clients_obj, dict):
                return
            meta = iface_meta.get(iface_name, {})
            for mac_raw, info in clients_obj.items():
                mac_l = str(mac_raw).strip().lower()
                if not MAC_RE.fullmatch(mac_l) or not isinstance(info, dict):
                    continue
                sig = info.get("signal")
                sig_int = int(sig) if isinstance(sig, (int, float)) else None
                rx_rate = None
                tx_rate = None
                if isinstance(info.get("rx"), dict) and isinstance(
                    info["rx"].get("rate"), (int, float)
                ):
                    rx_rate = round(float(info["rx"]["rate"]) / 1000.0, 1)
                if isinstance(info.get("tx"), dict) and isinstance(
                    info["tx"].get("rate"), (int, float)
                ):
                    tx_rate = round(float(info["tx"]["rate"]) / 1000.0, 1)
                clients_by_mac[mac_l] = {
                    "mac": mac_l,
                    "iface": iface_name,
                    "ssid": meta.get("ssid", ""),
                    "band": meta.get("band")
                    or _infer_band(freq_mhz=freq_int, iface=iface_name),
                    "signal_dbm": sig_int,
                    "rx_rate_mbps": rx_rate,
                    "tx_rate_mbps": tx_rate,
                }

        json_buf: list[str] = []
        json_depth = 0

        for raw_line in raw.splitlines():
            line = raw_line.strip()
            if not line:
                continue

            # Capture multi-line JSON objects emitted by `ubus call hostapd.<iface> get_clients`
            if json_depth > 0 or line.startswith("{"):
                json_buf.append(line)
                json_depth += line.count("{") - line.count("}")
                if json_depth <= 0:
                    _ingest_ubus_clients_json("\n".join(json_buf), cur_dev_iface)
                    json_buf = []
                    json_depth = 0
                continue

            # Shipper header: `===IFACE:phy1-ap0===` or `=== IFACE phy1-ap0 SSID HomeNet FREQ 5180 ===`
            hdr = re.match(
                r"^={2,}\s*IFACE[:\s]+([^=\s]+)(?:\s+SSID\s+(.+?))?(?:\s+FREQ\s+(\d+))?\s*={2,}$",
                line,
                re.IGNORECASE,
            )
            if hdr:
                _flush_station()
                ifname = hdr.group(1).strip()
                cur_dev_iface = ifname
                freq = int(hdr.group(3)) if hdr.group(3) else None
                ssid_hdr = (hdr.group(2) or "").strip()
                band_hdr = _infer_band(freq_mhz=freq, iface=ifname)
                iface_meta[ifname] = {
                    "ssid": ssid_hdr,
                    "band": band_hdr,
                }
                radio = _ensure_radio(ifname)
                if ssid_hdr:
                    radio["ssid"] = ssid_hdr
                if freq is not None:
                    radio["frequency_mhz"] = freq
                if band_hdr:
                    radio["band"] = band_hdr
                continue

            # `iw dev` output
            m_iface = re.match(r"^Interface\s+(\S+)$", line)
            if m_iface:
                _flush_station()
                cur_dev_iface = m_iface.group(1).strip()
                iface_meta.setdefault(cur_dev_iface, {"ssid": "", "band": ""})
                _ensure_radio(cur_dev_iface)
                continue

            # `iw dev <iface> station dump`
            m_sta = re.match(
                r"^Station\s+([0-9a-fA-F]{2}(?::[0-9a-fA-F]{2}){5})\s+\(on\s+([^)]+)\)",
                line,
            )
            if m_sta:
                _flush_station()
                ifname = m_sta.group(2).strip()
                cur_dev_iface = ifname
                cur_station = {
                    "mac": m_sta.group(1).lower(),
                    "iface": ifname,
                    "ssid": iface_meta.get(ifname, {}).get("ssid", ""),
                    "band": iface_meta.get(ifname, {}).get("band", ""),
                    "signal_dbm": None,
                    "rx_rate_mbps": None,
                    "tx_rate_mbps": None,
                }
                continue

            # `iwinfo <iface> assoclist` fallback line: `AA:BB:CC:DD:EE:FF  -54 dBm / -95 dBm ...`
            m_assoc = re.match(
                r"^([0-9a-fA-F]{2}(?::[0-9a-fA-F]{2}){5})\s+(-?\d+)\s*dBm", line
            )
            if m_assoc:
                _flush_station()
                ifname = cur_dev_iface or "wlan"
                cur_station = {
                    "mac": m_assoc.group(1).lower(),
                    "iface": ifname,
                    "ssid": iface_meta.get(ifname, {}).get("ssid", ""),
                    "band": iface_meta.get(ifname, {}).get("band", ""),
                    "signal_dbm": int(m_assoc.group(2)),
                    "rx_rate_mbps": None,
                    "tx_rate_mbps": None,
                }
                continue

            if cur_station is not None:
                m_sig = re.match(r"^signal(?:\s+avg)?:\s*(-?\d+)", line)
                if m_sig:
                    # Prefer instant signal, keep avg if instant not seen yet
                    if cur_station["signal_dbm"] is None or not line.startswith(
                        "signal avg"
                    ):
                        cur_station["signal_dbm"] = int(m_sig.group(1))
                    continue
                m_rx = re.match(
                    r"^(?:rx bitrate|RX):\s*(\d+(?:\.\d+)?)\s*MBit/s",
                    line,
                    re.IGNORECASE,
                )
                if m_rx:
                    cur_station["rx_rate_mbps"] = round(float(m_rx.group(1)), 1)
                    continue
                m_tx = re.match(
                    r"^(?:tx bitrate|TX):\s*(\d+(?:\.\d+)?)\s*MBit/s",
                    line,
                    re.IGNORECASE,
                )
                if m_tx:
                    cur_station["tx_rate_mbps"] = round(float(m_tx.group(1)), 1)
                    continue

            # Standalone `iwinfo <iface> info` header without `===IFACE:...===`
            if raw_line and not raw_line[0].isspace():
                m_bare_iwinfo = re.match(
                    r'^([A-Za-z0-9_.:@-]+)\s+ESSID:\s*(?:"([^"]*)"|unknown\b)',
                    raw_line,
                )
                if m_bare_iwinfo:
                    _flush_station()
                    cur_dev_iface = m_bare_iwinfo.group(1).strip()
                    iface_meta.setdefault(cur_dev_iface, {"ssid": "", "band": ""})
                    _ensure_radio(cur_dev_iface)

            if cur_dev_iface and cur_station is None:
                matched_radio_meta = False

                # `iwinfo <iface> info` ESSID
                m_essid = re.search(r'ESSID:\s*"([^"]+)"', line)
                if m_essid:
                    ssid_val = m_essid.group(1).strip()
                    iface_meta.setdefault(cur_dev_iface, {"ssid": "", "band": ""})[
                        "ssid"
                    ] = ssid_val
                    _ensure_radio(cur_dev_iface)["ssid"] = ssid_val
                    for c in clients_by_mac.values():
                        if c.get("iface") == cur_dev_iface and not c.get("ssid"):
                            c["ssid"] = ssid_val
                    matched_radio_meta = True

                # `iwinfo <iface> info` Channel + Frequency (may share line with HT Mode)
                m_iwinfo_chan = re.search(
                    r"Channel:\s*(\d+)\s*\((\d+(?:\.\d+)?)\s*(GHz|MHz)\)",
                    line,
                    re.IGNORECASE,
                )
                if m_iwinfo_chan:
                    ch = int(m_iwinfo_chan.group(1))
                    freq_raw = float(m_iwinfo_chan.group(2))
                    unit = m_iwinfo_chan.group(3).lower()
                    freq_mhz = (
                        int(round(freq_raw * 1000))
                        if unit == "ghz"
                        else int(round(freq_raw))
                    )
                    band_val = _infer_band(
                        freq_mhz=freq_mhz, channel=ch, iface=cur_dev_iface
                    )
                    iface_meta.setdefault(cur_dev_iface, {"ssid": "", "band": ""})[
                        "band"
                    ] = band_val
                    radio = _ensure_radio(cur_dev_iface)
                    radio["channel"] = ch
                    radio["frequency_mhz"] = freq_mhz
                    radio["band"] = band_val
                    for c in clients_by_mac.values():
                        if c.get("iface") == cur_dev_iface and not c.get("band"):
                            c["band"] = band_val
                    matched_radio_meta = True
                else:
                    m_iwinfo_chan_only = re.search(
                        r"\bChannel:\s*(\d+)\b", line, re.IGNORECASE
                    )
                    if m_iwinfo_chan_only:
                        ch = int(m_iwinfo_chan_only.group(1))
                        band_val = _infer_band(channel=ch, iface=cur_dev_iface)
                        radio = _ensure_radio(cur_dev_iface)
                        radio["channel"] = ch
                        if band_val:
                            radio["band"] = band_val
                            iface_meta.setdefault(
                                cur_dev_iface, {"ssid": "", "band": ""}
                            )["band"] = band_val
                        matched_radio_meta = True

                # `iwinfo <iface> info` HT Mode (e.g. HT20, VHT80, HE80, EHT160, NOHT)
                m_ht_mode = re.search(
                    r"HT\s*Mode:\s*([A-Za-z0-9_+.-]+)", line, re.IGNORECASE
                )
                if m_ht_mode:
                    ht_val = m_ht_mode.group(1).strip()
                    if ht_val.lower() not in _INVALID_WIFI_WIDTHS:
                        _ensure_radio(cur_dev_iface)["width"] = ht_val.upper()
                    matched_radio_meta = True

                # `iwinfo <iface> info` Noise floor (e.g. `Noise: -92 dBm`)
                m_noise = re.search(r"\bNoise:\s*(-?\d+)\s*dBm", line, re.IGNORECASE)
                if m_noise:
                    noise_val = int(m_noise.group(1))
                    if -130 <= noise_val <= 0:
                        _ensure_radio(cur_dev_iface)["noise_dbm"] = noise_val
                    matched_radio_meta = True

                # `iwinfo <iface> info` TX Power (e.g. `Tx-Power: 20 dBm`)
                m_txp = re.search(
                    r"\bTx-?Power:\s*(-?\d+(?:\.\d+)?)\s*dBm",
                    line,
                    re.IGNORECASE,
                )
                if m_txp:
                    txp_val = float(m_txp.group(1))
                    if 0.0 <= txp_val <= 40.0:
                        _ensure_radio(cur_dev_iface)["tx_power_dbm"] = int(
                            round(txp_val)
                        )
                    matched_radio_meta = True

                if matched_radio_meta:
                    continue

                # `iw dev` metadata lines
                m_ssid = re.match(r"^ssid\s+(.+)$", line)
                if m_ssid:
                    ssid_val = m_ssid.group(1).strip()
                    iface_meta.setdefault(cur_dev_iface, {"ssid": "", "band": ""})[
                        "ssid"
                    ] = ssid_val
                    _ensure_radio(cur_dev_iface)["ssid"] = ssid_val
                    continue
                m_chan = re.match(
                    r"^channel\s+(\d+)\s+\((\d+)\s*MHz\)(?:.*?\bwidth:\s*(\d+\s*MHz(?:\s*\(no HT\))?))?",
                    line,
                    re.IGNORECASE,
                )
                if m_chan:
                    ch = int(m_chan.group(1))
                    freq_mhz = int(m_chan.group(2))
                    band_val = _infer_band(
                        freq_mhz=freq_mhz,
                        channel=ch,
                        iface=cur_dev_iface,
                    )
                    iface_meta.setdefault(cur_dev_iface, {"ssid": "", "band": ""})[
                        "band"
                    ] = band_val
                    radio = _ensure_radio(cur_dev_iface)
                    radio["channel"] = ch
                    radio["frequency_mhz"] = freq_mhz
                    radio["band"] = band_val
                    if m_chan.group(3):
                        radio["width"] = m_chan.group(3).strip()
                    continue
                m_iw_txp = re.match(
                    r"^txpower\s+(-?\d+(?:\.\d+)?)\s*dBm", line, re.IGNORECASE
                )
                if m_iw_txp:
                    txp_val = float(m_iw_txp.group(1))
                    if 0.0 <= txp_val <= 40.0:
                        _ensure_radio(cur_dev_iface)["tx_power_dbm"] = int(
                            round(txp_val)
                        )
                    continue

        _flush_station()

    if isinstance(structured_clients, list):
        for item in structured_clients:
            if not isinstance(item, dict):
                continue
            mac = str(item.get("mac") or "").strip().lower()
            if not MAC_RE.fullmatch(mac):
                continue
            iface = str(item.get("iface") or "")
            clients_by_mac[mac] = {
                "mac": mac,
                "iface": iface,
                "ssid": str(item.get("ssid") or ""),
                "band": str(item.get("band") or _infer_band(iface=iface)),
                "signal_dbm": int(item["signal_dbm"])
                if item.get("signal_dbm") is not None
                else None,
                "rx_rate_mbps": float(item["rx_rate_mbps"])
                if item.get("rx_rate_mbps") is not None
                else None,
                "tx_rate_mbps": float(item["tx_rate_mbps"])
                if item.get("tx_rate_mbps") is not None
                else None,
            }

    if isinstance(structured_radios, list):
        for item in structured_radios:
            if not isinstance(item, dict):
                continue
            iface = str(item.get("iface") or "").strip()[:32]
            if not iface:
                continue
            ch_val = (
                int(item["channel"])
                if isinstance(item.get("channel"), (int, float))
                and not isinstance(item.get("channel"), bool)
                else None
            )
            freq_val = (
                int(item["frequency_mhz"])
                if isinstance(item.get("frequency_mhz"), (int, float))
                and not isinstance(item.get("frequency_mhz"), bool)
                else None
            )
            noise_val = (
                int(item["noise_dbm"])
                if isinstance(item.get("noise_dbm"), (int, float))
                and not isinstance(item.get("noise_dbm"), bool)
                else None
            )
            txp_val = (
                int(round(float(item["tx_power_dbm"])))
                if isinstance(item.get("tx_power_dbm"), (int, float))
                and not isinstance(item.get("tx_power_dbm"), bool)
                else None
            )
            width_val = str(item.get("width") or "").strip()
            if width_val.lower() in _INVALID_WIFI_WIDTHS:
                width_val = ""
            radios_by_iface[iface] = {
                "iface": iface,
                "ssid": str(item.get("ssid") or "").strip()[:120],
                "band": str(
                    item.get("band")
                    or _infer_band(freq_mhz=freq_val, channel=ch_val, iface=iface)
                ).strip()[:32],
                "channel": ch_val,
                "frequency_mhz": freq_val,
                "width": width_val[:32],
                "noise_dbm": noise_val,
                "tx_power_dbm": txp_val,
            }

    return list(clients_by_mac.values()), list(radios_by_iface.values())


def _parse_wifi_raw(
    raw: str | None, structured: list[dict[str, Any]] | None = None
) -> list[dict[str, Any]]:
    clients, _ = _parse_wifi_telemetry(raw, structured_clients=structured)
    return clients
