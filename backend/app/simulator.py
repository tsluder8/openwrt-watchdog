from __future__ import annotations

import json
import random
import string
from datetime import timedelta
from typing import Any

from app.db import WatchdogDB, utc_now
from app.ingest import (
    ingest_dhcp_leases,
    ingest_router_telemetry,
    ingest_syslog_lines,
)

SAMPLE_LEASES = """1799999999 54:e1:ad:42:10:01 192.168.1.20 thinkpad-omarchy *
1799999999 a4:83:e7:91:33:12 192.168.1.31 iphone-personal *
1799999999 c4:73:1e:55:21:88 192.168.1.44 living-room-tv *
1799999999 30:ae:a4:18:77:09 192.168.1.62 garage-smartplug *
1799999999 dc:a6:32:10:aa:fe 192.168.1.15 pihole-lab *
1799999999 02:8f:4a:9c:11:77 192.168.1.119 * *
"""

DEFAULT_NOTES: dict[str, tuple[str, bool]] = {
    "54:e1:ad:42:10:01": ("Primary ThinkPad running this dashboard in Podman", True),
    "a4:83:e7:91:33:12": ("Personal iPhone — iCloud Private Relay occasionally on", True),
    "c4:73:1e:55:21:88": ("Living room LG TV — chatty ACR telemetry expected", True),
    "30:ae:a4:18:77:09": ("Controls garage dehumidifier", True),
    "dc:a6:32:10:aa:fe": ("Homelab Raspberry Pi server", True),
}

NORMAL_DOMAINS: dict[str, list[str]] = {
    "192.168.1.20": [
        "api.github.com",
        "archlinux.org",
        "pypi.org",
        "registry.npmjs.org",
        "docs.python.org",
    ],
    "192.168.1.31": [
        "gateway.icloud.com",
        "apple.com",
        "mesu.apple.com",
        "open.spotify.com",
    ],
    "192.168.1.44": [
        "api-global.netflix.com",
        "youtubei.googleapis.com",
        "cdn.nflxvideo.net",
    ],
    "192.168.1.62": [
        "pool.ntp.org",
        "mqtt.home.arpa",
    ],
    "192.168.1.15": [
        "deb.debian.org",
        "ghcr.io",
    ],
}

SAMPLE_OPENWRT_RELEASE = """DISTRIB_ID='OpenWrt'
DISTRIB_RELEASE='24.10.0'
DISTRIB_REVISION='r28427-6df0e3d02a'
DISTRIB_TARGET='mediatek/filogic'
DISTRIB_DESCRIPTION='OpenWrt 24.10.0 r28427-6df0e3d02a'
"""

SAMPLE_MEMINFO = """MemTotal:         512000 kB
MemFree:          245760 kB
MemAvailable:     348160 kB
Buffers:           24576 kB
Cached:            81920 kB
"""

SAMPLE_WAN_STATUS = json.dumps(
    {
        "up": True,
        "proto": "dhcp",
        "device": "eth1",
        "l3_device": "eth1",
        "uptime": 612480,
        "ipv4-address": [{"address": "203.0.113.42", "mask": 24}],
        "route": [{"target": "0.0.0.0", "mask": 0, "nexthop": "203.0.113.1"}],
    }
)

SAMPLE_NET_DEV_PREV = """Inter-|   Receive                                                |  Transmit
 face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed
    lo:   12400     180    0    0    0     0          0         0    12400     180    0    0    0     0       0          0
  eth1: 18450000000 14200000    0    2    0     0          0         0 3120000000 5800000    0    0    0     0       0          0
br-lan: 3110000000 5780000    0    0    0     0          0         0 18420000000 14180000    0    0    0     0       0          0
phy1-ap0: 1920000000 3210000    0    0    0     0          0         0 12450000000 9400000    0    1    0     0       0          0
phy0-ap0: 210000000  420000    0    0    0     0          0         0 680000000  790000    0    0    0     0       0          0
   wg0: 420000000  510000    0    0    0     0          0         0 185000000  290000    0    0    0     0       0          0
"""

SAMPLE_NET_DEV_CURR = """Inter-|   Receive                                                |  Transmit
 face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed
    lo:   12800     184    0    0    0     0          0         0    12800     184    0    0    0     0       0          0
  eth1: 18612000000 14310000    0    2    0     0          0         0 3144000000 5822000    0    0    0     0       0          0
br-lan: 3133500000 5801000    0    0    0     0          0         0 18580000000 14289000    0    0    0     0       0          0
phy1-ap0: 1938000000 3228000    0    0    0     0          0         0 12570000000 9485000    0    1    0     0       0          0
phy0-ap0: 211200000  421800    0    0    0     0          0         0 684500000  794200    0    0    0     0       0          0
   wg0: 424800000  514200    0    0    0     0          0         0 187100000  292400    0    0    0     0       0          0
"""

SAMPLE_NEIGHBORS = """192.168.1.20 dev br-lan lladdr 54:e1:ad:42:10:01 REACHABLE
fd42:10::20 dev br-lan lladdr 54:e1:ad:42:10:01 REACHABLE
192.168.1.31 dev br-lan lladdr a4:83:e7:91:33:12 REACHABLE
fd42:10::31 dev br-lan lladdr a4:83:e7:91:33:12 STALE
192.168.1.44 dev br-lan lladdr c4:73:1e:55:21:88 REACHABLE
192.168.1.62 dev br-lan lladdr 30:ae:a4:18:77:09 REACHABLE
192.168.1.15 dev br-lan lladdr dc:a6:32:10:aa:fe PERMANENT
fd42:10::15 dev br-lan lladdr dc:a6:32:10:aa:fe REACHABLE
"""

SAMPLE_WIFI_RAW = """Interface phy1-ap0
	ssid HomeNet-5G
	channel 36 (5180 MHz), width: 80 MHz
Interface phy0-ap0
	ssid HomeNet-IoT
	channel 6 (2437 MHz), width: 20 MHz
Station 54:e1:ad:42:10:01 (on phy1-ap0)
	signal:  	-49 dBm
	signal avg:	-50 dBm
	tx bitrate:	1201.0 MBit/s HE-MCS 11
	rx bitrate:	1080.9 MBit/s HE-MCS 10
Station a4:83:e7:91:33:12 (on phy1-ap0)
	signal:  	-56 dBm
	signal avg:	-57 dBm
	tx bitrate:	866.7 MBit/s VHT-MCS 9
	rx bitrate:	780.0 MBit/s VHT-MCS 8
Station c4:73:1e:55:21:88 (on phy1-ap0)
	signal:  	-63 dBm
	tx bitrate:	433.3 MBit/s VHT-MCS 9
	rx bitrate:	390.0 MBit/s VHT-MCS 8
Station 30:ae:a4:18:77:09 (on phy0-ap0)
	signal:  	-71 dBm
	tx bitrate:	72.2 MBit/s MCS 7
	rx bitrate:	65.0 MBit/s MCS 6
"""


def run_simulation(db: WatchdogDB) -> dict[str, Any]:
    now = utc_now()
    ts_prev = (now - timedelta(seconds=60)).isoformat()
    ts = now.isoformat()

    lease_stats = ingest_dhcp_leases(db, SAMPLE_LEASES, seen_at=ts)

    for mac, (note, trusted) in DEFAULT_NOTES.items():
        dev = db.get_device(mac)
        if dev and not dev["notes"]:
            db.update_device(mac, notes=note, trusted=trusted)

    lines: list[str] = []
    qid = random.randint(100, 900)

    # 1. Normal background traffic using `log-queries=extra` format
    for ip, domains in NORMAL_DOMAINS.items():
        for domain in domains:
            qid += 1
            lines.append(
                f"<30>Dec 21 19:45:00 OpenWrt dnsmasq[1234]: {qid} {ip}/51234 query[A] {domain} from {ip}"
            )
            if random.random() < 0.45:
                lines.append(
                    f"<30>Dec 21 19:45:00 OpenWrt dnsmasq[1234]: {qid} {ip}/51234 cached {domain} is 140.82.114.6"
                )
            else:
                lines.append(
                    f"<30>Dec 21 19:45:00 OpenWrt dnsmasq[1234]: {qid} {ip}/51234 forwarded {domain} to 1.1.1.1"
                )

    # 2. iPhone Private Relay DoH canary
    qid += 1
    lines.append(
        f"<30>Dec 21 19:45:01 OpenWrt dnsmasq[1234]: {qid} 192.168.1.31/52110 query[HTTPS] mask.icloud.com from 192.168.1.31"
    )
    lines.append(
        f"<30>Dec 21 19:45:01 OpenWrt dnsmasq[1234]: {qid} 192.168.1.31/52110 forwarded mask.icloud.com to 1.1.1.1"
    )

    # 3. Smart TV newly-seen telemetry domain burst + blocked ad tracker
    suffix = "".join(random.choices(string.ascii_lowercase + string.digits, k=4))
    for idx in range(18):  # 12 are not blocked, which is enough for new_domain_burst
        qid += 1
        dom = f"telemetry-{suffix}.smarttv-metrics-{idx}.net"
        lines.append(
            f"<30>Dec 21 19:45:01 OpenWrt dnsmasq[1234]: {qid} 192.168.1.44/49100 query[A] {dom} from 192.168.1.44"
        )
        if idx % 3 == 0:
            lines.append(
                f"<30>Dec 21 19:45:01 OpenWrt dnsmasq[1234]: {qid} 192.168.1.44/49100 config {dom} is 0.0.0.0"
            )

    # 4. Unknown randomized-MAC device querying suspicious TLD + high-entropy DGA label
    dga_label = "".join(random.choices(string.ascii_lowercase + string.digits, k=22))
    qid += 1
    lines.append(
        f"<30>Dec 21 19:45:02 OpenWrt dnsmasq[1234]: {qid} 192.168.1.119/55001 query[A] {dga_label}.beacon-sync.xyz from 192.168.1.119"
    )
    lines.append(
        f"<30>Dec 21 19:45:02 OpenWrt dnsmasq[1234]: {qid} 192.168.1.119/55001 reply {dga_label}.beacon-sync.xyz is NXDOMAIN"
    )
    qid += 1
    lines.append(
        f"<30>Dec 21 19:45:03 OpenWrt dnsmasq[1234]: {qid} 192.168.1.119/55002 query[A] update-node.example-panel.ru from 192.168.1.119"
    )

    # 5. Garage Smart Plug NXDOMAIN retry loop (triggers nxdomain_burst)
    for _ in range(16):
        qid += 1
        lines.append(
            f"<30>Dec 21 19:45:04 OpenWrt dnsmasq[1234]: {qid} 192.168.1.62/44321 query[A] legacy-ota.iot-vendor.net from 192.168.1.62"
        )
        lines.append(
            f"<30>Dec 21 19:45:04 OpenWrt dnsmasq[1234]: {qid} 192.168.1.62/44321 reply legacy-ota.iot-vendor.net is NXDOMAIN"
        )

    # 6. Sample hostapd Wi-Fi syslog events
    lines.extend(
        [
            "<30>Dec 21 19:45:05 OpenWrt hostapd: phy1-ap0: STA a4:83:e7:91:33:12 IEEE 802.11: associated (aid 2)",
            "<30>Dec 21 19:45:05 OpenWrt hostapd: phy1-ap0: AP-STA-CONNECTED a4:83:e7:91:33:12",
            "<30>Dec 21 19:45:06 OpenWrt hostapd: phy0-ap0: AP-STA-CONNECTED 30:ae:a4:18:77:09",
        ]
    )

    syslog_stats = ingest_syslog_lines(db, lines, timestamp=ts)

    # 7. Passive OpenWrt router telemetry (2 snapshots 60s apart so throughput deltas render immediately)
    handshake_epoch_prev = int((now - timedelta(seconds=155)).timestamp())
    handshake_epoch = int((now - timedelta(seconds=95)).timestamp())
    sample_wg_raw_prev = (
        "wg0\tREDACTED_PRIV\tPUBKEY_ROUTER\t51820\toff\n"
        f"wg0\tPeerKeyThinkPadMobile1234567890abcdef=\t(none)\t198.51.100.77:51820\t10.14.0.2/32\t{handshake_epoch_prev}\t420000000\t185000000\t25\n"
    )
    sample_wg_raw = (
        "wg0\tREDACTED_PRIV\tPUBKEY_ROUTER\t51820\toff\n"
        f"wg0\tPeerKeyThinkPadMobile1234567890abcdef=\t(none)\t198.51.100.77:51820\t10.14.0.2/32\t{handshake_epoch}\t424800000\t187100000\t25\n"
    )
    ingest_router_telemetry(
        db,
        {
            "router_name": "OpenWrt",
            "openwrt_release_raw": SAMPLE_OPENWRT_RELEASE,
            "loadavg_raw": "0.18 0.16 0.14 1/104 4100",
            "uptime_raw": "612420.10 1204000.00",
            "meminfo_raw": SAMPLE_MEMINFO,
            "temp_raw": "48400",
            "net_dev_raw": SAMPLE_NET_DEV_PREV,
            "wan_status_raw": SAMPLE_WAN_STATUS,
            "wireguard_raw": sample_wg_raw_prev,
        },
        timestamp=ts_prev,
    )
    telemetry_stats = ingest_router_telemetry(
        db,
        {
            "router_name": "OpenWrt",
            "openwrt_release_raw": SAMPLE_OPENWRT_RELEASE,
            "loadavg_raw": "0.24 0.19 0.15 1/108 4210",
            "uptime_raw": "612480.50 1204112.22",
            "meminfo_raw": SAMPLE_MEMINFO,
            "temp_raw": "49200",
            "net_dev_raw": SAMPLE_NET_DEV_CURR,
            "wan_status_raw": SAMPLE_WAN_STATUS,
            "neighbors_raw": SAMPLE_NEIGHBORS,
            "wifi_raw": SAMPLE_WIFI_RAW,
            "wireguard_raw": sample_wg_raw,
        },
        timestamp=ts,
    )

    # 8. Sample WAN probes
    probes_inserted = db.insert_wan_probes(
        [
            {
                "timestamp": ts_prev,
                "target": "104.16.132.229:443",
                "success": True,
                "latency_ms": 11.4,
                "error": "",
            },
            {
                "timestamp": ts_prev,
                "target": "151.101.1.69:443",
                "success": True,
                "latency_ms": 16.8,
                "error": "",
            },
            {
                "timestamp": ts,
                "target": "104.16.132.229:443",
                "success": True,
                "latency_ms": 12.1,
                "error": "",
            },
            {
                "timestamp": ts,
                "target": "151.101.1.69:443",
                "success": True,
                "latency_ms": 15.9,
                "error": "",
            },
        ]
    )

    return {
        "leases": lease_stats,
        "syslog": syslog_stats,
        "telemetry": telemetry_stats,
        "wan_probes": probes_inserted,
    }
