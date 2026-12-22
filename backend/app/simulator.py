from __future__ import annotations

import random
import string
from typing import Any

from app.db import WatchdogDB, utc_now_iso
from app.ingest import ingest_dhcp_leases, ingest_syslog_lines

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


def run_simulation(db: WatchdogDB) -> dict[str, Any]:
    ts = utc_now_iso()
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

    # 3. Smart TV newly-seen telemetry domain burst + blocked ad tracker
    suffix = "".join(random.choices(string.ascii_lowercase + string.digits, k=4))
    for idx in range(12):
        qid += 1
        dom = f"telemetry-{idx}-{suffix}.smarttv-metrics.net"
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

    syslog_stats = ingest_syslog_lines(db, lines, timestamp=ts)
    return {
        "leases": lease_stats,
        "syslog": syslog_stats,
    }
