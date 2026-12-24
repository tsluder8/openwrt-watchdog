from __future__ import annotations

import csv
import io
import json
import socket
import sqlite3
import urllib.request
from datetime import timedelta
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from app.config import Settings
from app.db import WatchdogDB, utc_now
from app.enrichment import (
    analyze_domain,
    classify_local_threat,
    classify_wan_exposure,
    extract_apex_domain,
    is_randomized_mac,
    lookup_oui_vendor,
)
from app.ingest import (
    CollectorStats,
    ingest_syslog_lines,
    parse_hostapd_line,
)
from app.main import create_app, create_ingest_app
from app.oui_data import OUI_VENDORS
from app.rules import _build_webhook_request
from app.wan_probe import WanOutageTracker, probe_wan_once


def _make_settings(
    tmp_path: Path,
    *,
    ingest_token: str = "",
    admin_token: str = "",
    webhook_url: str = "",
    webhook_format: str = "generic",
    retention_days: int = 14,
) -> Settings:
    repo_root = Path(__file__).resolve().parents[2]
    return Settings(
        db_path=tmp_path / "watchdog.db",
        syslog_host="127.0.0.1",
        syslog_port=0,
        enable_syslog=False,
        retention_days=retention_days,
        repo_root=repo_root,
        frontend_dist=tmp_path / "nonexistent-dist",
        api_base_url="http://localhost:8080",
        webhook_url=webhook_url,
        webhook_format=webhook_format,
        ingest_token=ingest_token,
        admin_token=admin_token,
        enable_wan_probe=False,
    )


def _make_client(tmp_path: Path, **kwargs: Any) -> TestClient:
    return TestClient(create_app(_make_settings(tmp_path, **kwargs)))


# ---------------------------------------------------------------------------
# 1. OUI & Enrichment
# ---------------------------------------------------------------------------


def test_oui_vendors_expanded_lookup_and_randomized_mac() -> None:
    assert len(OUI_VENDORS) >= 500

    assert lookup_oui_vendor("84:00:ec:11:22:33") == "Shelly / Allterco"
    assert lookup_oui_vendor("00:17:88:aa:bb:cc") == "Philips Hue / Signify"
    assert lookup_oui_vendor("fc:ec:da:01:02:03") == "Ubiquiti"
    assert lookup_oui_vendor("30:ae:a4:18:77:09") == "Espressif"
    assert lookup_oui_vendor("00:11:32:de:ad:be") == "Synology"
    # Uppercase / hyphen-separated normalization
    assert lookup_oui_vendor("FC-EC-DA-99-88-77") == "Ubiquiti"

    # Locally administered (bit 1 of first octet set) -> randomized MAC
    assert is_randomized_mac("02:8f:4a:9c:11:77") is True
    assert is_randomized_mac("da:11:22:33:44:55") is True
    assert lookup_oui_vendor("02:8f:4a:9c:11:77") == "Randomized / Private MAC"

    # Universally administered unknown OUI
    assert is_randomized_mac("54:e1:ad:42:10:01") is False
    assert lookup_oui_vendor("00:00:01:22:33:44") == "Unknown"


def test_extract_apex_domain_standard_and_two_level_suffixes() -> None:
    assert extract_apex_domain("api.v2.github.com") == "github.com"
    assert extract_apex_domain("example.com.") == "example.com"
    assert extract_apex_domain("sub.deep.bbc.co.uk") == "bbc.co.uk"
    assert extract_apex_domain("cdn.app.company.com.au") == "company.com.au"
    assert extract_apex_domain("mail.university.ac.uk") == "university.ac.uk"
    assert extract_apex_domain("shop.rakuten.co.jp") == "rakuten.co.jp"


def test_analyze_domain_entropy_exemptions_and_real_dga() -> None:
    exempt_domains = [
        "1.1.168.192.in-addr.arpa",
        "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa",
        "lb._dns-sd._udp.0.1.168.192.in-addr.arpa",
        "b._dns-sd._udp.example.com",
        "d1234567890abcdefghijk.cloudfront.net",
        "ec2-198-51-100-42-k9m2p7q4w8z3v6b1n5c0.compute-1.amazonaws.com",
        "a1b2c3d4e5f6g7h8i9j0k1l2.dscg.akamaiedge.net",
    ]
    for dom in exempt_domains:
        info = analyze_domain(dom)
        assert info["is_entropy_exempt"] is True, f"Expected exempt: {dom}"
        assert info["is_high_entropy"] is False, f"Expected non-high-entropy: {dom}"

    # Real DGA-like high-entropy label on a non-exempt domain MUST still trigger
    dga = analyze_domain("xk9p2m7q4w8z3v6b1n5c0r.example.org")
    assert dga["is_entropy_exempt"] is False
    assert dga["is_high_entropy"] is True
    assert dga["tag"] == "High-Entropy"


def test_classify_local_threat_builtin_and_custom_blocklist() -> None:
    assert "cryptomining" in classify_local_threat("pool.coinhive.com").lower()
    assert "exfiltration" in classify_local_threat("abc123.interact.sh").lower()
    assert "cobaltstrike" in classify_local_threat("stage.cobaltstrike.example.com").lower()
    assert "punycode" in classify_local_threat("xn--pple-43d.xyz").lower()

    # Optional custom blocklist (exact & subdomain match, wildcard normalization)
    custom = ["*.bad-c2.example", "evil-tracker.net."]
    assert "bad-c2.example" in classify_local_threat("beacon.bad-c2.example", custom)
    assert "evil-tracker.net" in classify_local_threat("evil-tracker.net", custom)

    # Benign domain
    assert classify_local_threat("api.github.com", custom) == ""


def test_classify_wan_exposure_all_categories() -> None:
    # Public IPv4 (real allowed examples, RFC 5737 placeholders, CIDR, and CGNAT/RFC1918 boundaries)
    public_ips = [
        "93.184.216.34",
        "1.1.1.1",
        "192.0.2.10",
        "198.51.100.25",
        "203.0.113.42",
        "203.0.113.42/24",
        "100.63.255.255",  # privacy-ok (boundary below RFC 6598)
        "100.128.0.0",  # privacy-ok (boundary above RFC 6598)
        "172.15.255.255",  # privacy-ok (boundary below RFC 1918 172.16/12)
        "172.32.0.1",  # privacy-ok (boundary above RFC 1918 172.16/12)
    ]
    for ip in public_ips:
        res = classify_wan_exposure(ip)
        assert res["classification"] == "public", f"Expected public for {ip}, got {res}"
        assert res["label"] == "Public"
        assert res["hint"]

    # RFC 6598 CGNAT shared address space
    cgnat_ips = [
        "100.64.0.0",  # privacy-ok (RFC 6598 start)
        "100.64.0.1",  # privacy-ok (RFC 6598 sample)
        "100.100.100.100",  # privacy-ok (RFC 6598 sample)
        "100.127.255.254",  # privacy-ok (RFC 6598 end)
        "100.127.255.255",  # privacy-ok (RFC 6598 broadcast)
        "100.64.1.2/10",  # privacy-ok (RFC 6598 CIDR)
    ]
    for ip in cgnat_ips:
        res = classify_wan_exposure(ip)
        assert res["classification"] == "cgnat", f"Expected cgnat for {ip}, got {res}"
        assert res["label"] == "CGNAT"
        assert "blocked" in res["hint"].lower()

    # RFC 1918 Private (Double-NAT)
    private_ips = [
        "10.0.0.1",
        "10.255.255.254",
        "172.16.0.1",
        "172.31.255.254",
        "192.168.0.1",
        "192.168.1.254/24",
    ]
    for ip in private_ips:
        res = classify_wan_exposure(ip)
        assert res["classification"] == "private", f"Expected private for {ip}, got {res}"
        assert res["label"] == "Double-NAT"
        assert "upstream" in res["hint"].lower()

    # Missing, loopback, link-local, unspecified, multicast, reserved, IPv6, invalid
    unknown_ips: list[str | None] = [
        None,
        "",
        "   ",
        "127.0.0.1",
        "169.254.1.1",
        "0.0.0.0",
        "0.1.2.3",
        "224.0.0.1",
        "240.0.0.1",
        "255.255.255.255",
        "2001:db8::1",
        "fe80::1",
        "::1",
        "not-an-ip",
        "203.0.113.10/bad",
    ]
    for ip in unknown_ips:
        res = classify_wan_exposure(ip)
        assert res["classification"] == "unknown", f"Expected unknown for {ip!r}, got {res}"
        assert res["label"] == "Unknown"
        assert res["hint"]


# ---------------------------------------------------------------------------
# 2. Accurate DNS Overview & Timeline Counting (No Multi-Line Inflation)
# ---------------------------------------------------------------------------


def test_dns_overview_and_timeline_no_multiline_inflation(tmp_path: Path) -> None:
    with _make_client(tmp_path) as client:
        client.post(
            "/api/ingest/leases",
            json={"content": "1899999999 54:e1:ad:42:10:01 192.168.1.20 thinkpad *"},
        )

        # Build a complete log-queries=extra sequence for exactly 10 queries:
        # - 5 cached (10 lines)
        # - 3 forwarded + reply NOERROR (9 lines)
        # - 1 blocked (2 lines)
        # - 1 forwarded + reply NXDOMAIN (3 lines)
        # Total raw syslog lines = 24, representing 10 real DNS queries.
        lines: list[str] = []
        qid = 1000
        for i in range(5):
            qid += 1
            dom = f"cached-{i}.example.com"
            lines.append(
                f"<30>Dec 21 19:45:00 OpenWrt dnsmasq[1234]: {qid} 192.168.1.20/50000 query[A] {dom} from 192.168.1.20"
            )
            lines.append(
                f"<30>Dec 21 19:45:00 OpenWrt dnsmasq[1234]: {qid} 192.168.1.20/50000 cached {dom} is 93.184.216.34"
            )

        for i in range(3):
            qid += 1
            dom = f"fwd-{i}.example.org"
            lines.append(
                f"<30>Dec 21 19:45:01 OpenWrt dnsmasq[1234]: {qid} 192.168.1.20/50001 query[A] {dom} from 192.168.1.20"
            )
            lines.append(
                f"<30>Dec 21 19:45:01 OpenWrt dnsmasq[1234]: {qid} 192.168.1.20/50001 forwarded {dom} to 1.1.1.1"
            )
            lines.append(
                f"<30>Dec 21 19:45:01 OpenWrt dnsmasq[1234]: {qid} 192.168.1.20/50001 reply {dom} is 93.184.216.34"
            )

        qid += 1
        lines.append(
            f"<30>Dec 21 19:45:02 OpenWrt dnsmasq[1234]: {qid} 192.168.1.20/50002 query[A] ads.tracker.example.com from 192.168.1.20"
        )
        lines.append(
            f"<30>Dec 21 19:45:02 OpenWrt dnsmasq[1234]: {qid} 192.168.1.20/50002 config ads.tracker.example.com is 0.0.0.0"
        )

        qid += 1
        lines.append(
            f"<30>Dec 21 19:45:03 OpenWrt dnsmasq[1234]: {qid} 192.168.1.20/50003 query[A] missing.example.net from 192.168.1.20"
        )
        lines.append(
            f"<30>Dec 21 19:45:03 OpenWrt dnsmasq[1234]: {qid} 192.168.1.20/50003 forwarded missing.example.net to 1.1.1.1"
        )
        lines.append(
            f"<30>Dec 21 19:45:03 OpenWrt dnsmasq[1234]: {qid} 192.168.1.20/50003 reply missing.example.net is NXDOMAIN"
        )

        res = client.post("/api/ingest/syslog", json={"lines": lines})
        assert res.status_code == 200
        assert res.json()["ingested"] == 24

        overview = client.get("/api/overview").json()
        assert overview["queries_24h"] == 10
        assert overview["cache_hit_pct"] == 50.0
        assert overview["blocked_pct"] == 10.0
        assert overview["nxdomain_pct"] == 10.0

        timeline = client.get("/api/timeline?range=24h").json()
        assert len(timeline) == 12
        cached_sum = sum(b["cached"] for b in timeline)
        blocked_sum = sum(b["blocked"] for b in timeline)
        error_sum = sum(b["error"] for b in timeline)
        forwarded_sum = sum(b["forwarded"] for b in timeline)

        assert cached_sum == 5
        assert blocked_sum == 1
        assert error_sum == 1
        # Must NOT double-count query + forwarded + reply (24 raw lines)
        assert forwarded_sum <= 4
        assert (cached_sum + blocked_sum + error_sum + forwarded_sum) <= 11


def test_dns_timeline_standard_query_only_fallback(tmp_path: Path) -> None:
    with _make_client(tmp_path) as client:
        lines = [
            "<30>Dec 21 19:45:00 OpenWrt dnsmasq[1234]: query[A] alpha.example.com from 192.168.1.20",
            "<30>Dec 21 19:45:01 OpenWrt dnsmasq[1234]: query[A] beta.example.com from 192.168.1.20",
            "<30>Dec 21 19:45:02 OpenWrt dnsmasq[1234]: query[AAAA] gamma.example.com from 192.168.1.20",
            "<30>Dec 21 19:45:03 OpenWrt dnsmasq[1234]: query[HTTPS] delta.example.com from 192.168.1.20",
        ]
        res = client.post("/api/ingest/syslog", json={"lines": lines})
        assert res.status_code == 200
        assert res.json()["ingested"] == 4

        timeline = client.get("/api/timeline?range=1h").json()
        assert len(timeline) == 12
        assert sum(b["forwarded"] for b in timeline) == 4
        assert sum(b["cached"] + b["blocked"] + b["error"] for b in timeline) == 0


# ---------------------------------------------------------------------------
# 3. Global Analytics (GET /api/analytics)
# ---------------------------------------------------------------------------


def test_global_analytics_endpoint_and_upstream_latency(tmp_path: Path) -> None:
    with _make_client(tmp_path) as client:
        client.post(
            "/api/ingest/leases",
            json={
                "content": (
                    "1899999999 54:e1:ad:42:10:01 192.168.1.20 thinkpad *\n"
                    "1899999999 c4:73:1e:55:21:88 192.168.1.44 smart-tv *\n"
                )
            },
        )

        db: WatchdogDB = client.app.state.db
        base_dt = utc_now() - timedelta(seconds=30)

        # Two forwarded+reply pairs to 1.1.1.1 with measurable sub-second latencies: 20ms and 80ms
        t1_fwd = base_dt.replace(microsecond=100_000).isoformat()
        t1_rep = base_dt.replace(microsecond=120_000).isoformat()
        t2_fwd = (base_dt + timedelta(seconds=1)).replace(microsecond=100_000).isoformat()
        t2_rep = (base_dt + timedelta(seconds=1)).replace(microsecond=180_000).isoformat()

        ingest_syslog_lines(
            db,
            [
                "<30>Dec 21 19:45:00 OpenWrt dnsmasq[1234]: 501 192.168.1.20/51000 query[A] api.github.com from 192.168.1.20",
                "<30>Dec 21 19:45:00 OpenWrt dnsmasq[1234]: 501 192.168.1.20/51000 forwarded api.github.com to 1.1.1.1",
            ],
            timestamp=t1_fwd,
        )
        ingest_syslog_lines(
            db,
            [
                "<30>Dec 21 19:45:00 OpenWrt dnsmasq[1234]: 501 192.168.1.20/51000 reply api.github.com is 140.82.114.6",
            ],
            timestamp=t1_rep,
        )
        ingest_syslog_lines(
            db,
            [
                "<30>Dec 21 19:45:01 OpenWrt dnsmasq[1234]: 502 192.168.1.20/51001 query[AAAA] api.github.com from 192.168.1.20",
                "<30>Dec 21 19:45:01 OpenWrt dnsmasq[1234]: 502 192.168.1.20/51001 forwarded api.github.com to 1.1.1.1",
            ],
            timestamp=t2_fwd,
        )
        ingest_syslog_lines(
            db,
            [
                "<30>Dec 21 19:45:01 OpenWrt dnsmasq[1234]: 502 192.168.1.20/51001 reply api.github.com is 2606:50c0:8000::154",
            ],
            timestamp=t2_rep,
        )

        # Blocked tracker + NXDOMAIN + Telemetry tag from smart-tv
        t3 = (base_dt + timedelta(seconds=2)).isoformat()
        ingest_syslog_lines(
            db,
            [
                "<30>Dec 21 19:45:02 OpenWrt dnsmasq[1234]: 503 192.168.1.44/52000 query[A] ads.tracker.example.com from 192.168.1.44",
                "<30>Dec 21 19:45:02 OpenWrt dnsmasq[1234]: 503 192.168.1.44/52000 config ads.tracker.example.com is 0.0.0.0",
                "<30>Dec 21 19:45:02 OpenWrt dnsmasq[1234]: 504 192.168.1.44/52001 query[TXT] gone.smarttv.example.net from 192.168.1.44",
                "<30>Dec 21 19:45:02 OpenWrt dnsmasq[1234]: 504 192.168.1.44/52001 forwarded gone.smarttv.example.net to 9.9.9.9",
                "<30>Dec 21 19:45:02 OpenWrt dnsmasq[1234]: 504 192.168.1.44/52001 reply gone.smarttv.example.net is NXDOMAIN",
            ],
            timestamp=t3,
        )

        resp = client.get("/api/analytics?range=24h")
        assert resp.status_code == 200
        data = resp.json()

        assert data["range"] == "24h"
        top_domains = {d["domain"]: d["hits"] for d in data["top_domains"]}
        assert top_domains["api.github.com"] == 2

        top_blocked = {d["domain"]: d["hits"] for d in data["top_blocked"]}
        assert top_blocked["ads.tracker.example.com"] == 1

        top_nxd = {d["domain"]: d["hits"] for d in data["top_nxdomain"]}
        assert top_nxd["gone.smarttv.example.net"] == 1

        talkers = {t["label"]: t["hits"] for t in data["top_talkers"]}
        assert talkers["thinkpad"] == 2
        assert talkers["smart-tv"] == 2

        qtypes = {q["query_type"]: q["count"] for q in data["query_types"]}
        assert qtypes["A"] == 2
        assert qtypes["AAAA"] == 1
        assert qtypes["TXT"] == 1

        tags = {t["tag"]: t["count"] for t in data["domain_tags"]}
        assert tags.get("Tracker", 0) >= 1
        assert tags.get("Telemetry", 0) >= 1

        upstreams = {u["upstream"]: u for u in data["upstreams"]}
        assert "1.1.1.1" in upstreams
        assert upstreams["1.1.1.1"]["count"] == 2
        assert upstreams["1.1.1.1"]["avg_latency_ms"] == 50.0
        assert upstreams["1.1.1.1"]["p95_latency_ms"] is not None
        assert upstreams["1.1.1.1"]["p95_latency_ms"] >= 20.0
        assert "9.9.9.9" in upstreams
        assert upstreams["9.9.9.9"]["count"] == 1


# ---------------------------------------------------------------------------
# 4. Grouped DNS Transactions, Pagination & Safe Export
# ---------------------------------------------------------------------------


def test_grouped_dns_transactions_pagination_and_safe_export(tmp_path: Path) -> None:
    with _make_client(tmp_path) as client:
        lines: list[str] = []
        for idx in range(5):
            qid = 700 + idx
            dom = f"svc-{idx}.example.com"
            lines.extend(
                [
                    f"<30>Dec 21 19:45:0{idx} OpenWrt dnsmasq[1234]: {qid} 192.168.1.20/5100{idx} query[A] {dom} from 192.168.1.20",
                    f"<30>Dec 21 19:45:0{idx} OpenWrt dnsmasq[1234]: {qid} 192.168.1.20/5100{idx} forwarded {dom} to 1.1.1.1",
                    f"<30>Dec 21 19:45:0{idx} OpenWrt dnsmasq[1234]: {qid} 192.168.1.20/5100{idx} reply {dom} is 93.184.216.{30 + idx}",
                ]
            )
        assert client.post("/api/ingest/syslog", json={"lines": lines}).status_code == 200

        # Grouped view merges each (query_id, domain) triple into 1 transaction row
        page1 = client.get("/api/logs/paged?grouped=true&limit=2&offset=0").json()
        page2 = client.get("/api/logs/paged?grouped=true&limit=2&offset=2").json()
        page3 = client.get("/api/logs/paged?grouped=true&limit=2&offset=4").json()

        assert page1["grouped"] is True
        assert page1["total"] == 5
        assert len(page1["items"]) == 2
        assert len(page2["items"]) == 2
        assert len(page3["items"]) == 1

        all_grouped = page1["items"] + page2["items"] + page3["items"]
        assert len({item["domain"] for item in all_grouped}) == 5
        sample = all_grouped[0]
        assert sample["event_count"] == 3
        assert sample["upstream"] == "1.1.1.1"
        assert sample["reply"].startswith("93.184.216.")
        assert sample["outcome"] == "Forwarded"

        # Ungrouped pagination sees all 15 individual rows
        raw_page = client.get("/api/logs/paged?grouped=false&limit=4&offset=2").json()
        assert raw_page["grouped"] is False
        assert raw_page["total"] == 15
        assert len(raw_page["items"]) == 4

        # CSV formula-injection escaping & JSON export
        db: WatchdogDB = client.app.state.db
        ts = utc_now().isoformat()
        payloads = [
            "=cmd|' /C calc'!A0.example.com",
            "+1+1.example.com",
            "-2+3.example.com",
            "@SUM(1+1).example.com",
        ]
        for dom in payloads:
            db.insert_dns_query(
                timestamp=ts,
                client_ip="192.168.1.20",
                client_mac=None,
                query_type="A",
                domain=dom,
                action="query",
                upstream_or_reply="=HYPERLINK(\"http://evil\")",
                raw_line=f"=RAW_PAYLOAD {dom}",
            )

        csv_resp = client.get("/api/logs/export?format=csv&limit=50")
        assert csv_resp.status_code == 200
        assert "text/csv" in csv_resp.headers["content-type"]
        rows = list(csv.DictReader(io.StringIO(csv_resp.text)))
        exported_domains = {r["domain"] for r in rows}
        for dom in payloads:
            norm = dom.lower()
            assert f"'{norm}" in exported_domains
            assert norm not in exported_domains
        hyperlink_cells = {r["upstream_or_reply"] for r in rows if "HYPERLINK" in r["upstream_or_reply"]}
        assert hyperlink_cells == {"'=HYPERLINK(\"http://evil\")"}

        json_resp = client.get("/api/logs/export?format=json&limit=50")
        assert json_resp.status_code == 200
        assert "application/json" in json_resp.headers["content-type"]
        parsed_json = json.loads(json_resp.text)
        assert isinstance(parsed_json, list)
        assert len(parsed_json) == 19


# ---------------------------------------------------------------------------
# 5. New Deterministic Rules, Settings & Webhooks
# ---------------------------------------------------------------------------


def test_dns_tunneling_subdomain_fanout_cdn_exemption_and_txt_burst(
    tmp_path: Path,
) -> None:
    with _make_client(tmp_path) as client:
        client.post(
            "/api/ingest/leases",
            json={
                "content": (
                    "1899999999 54:e1:ad:42:10:01 192.168.1.20 workstation *\n"
                    "1899999999 dc:a6:32:10:aa:fe 192.168.1.15 pi-node *\n"
                )
            },
        )

        # 1. High subdomain fanout on exempt CDN apex (cloudfront.net) -> must NOT alert
        cdn_lines = [
            f"<30>Dec 21 19:45:00 OpenWrt dnsmasq[1234]: {800 + i} 192.168.1.20/50000 "
            f"query[A] chunk{i:02d}abcdef.edge{i:02d}.cloudfront.net from 192.168.1.20"
            for i in range(15)
        ]
        client.post("/api/ingest/syslog", json={"lines": cdn_lines})
        alerts = client.get("/api/alerts?status=open").json()
        assert not any(a["rule_id"] == "dns_tunneling" for a in alerts)

        # 2. High subdomain fanout on non-exempt apex -> triggers dns_tunneling (subdomain_fanout)
        exfil_lines = [
            f"<30>Dec 21 19:45:01 OpenWrt dnsmasq[1234]: {900 + i} 192.168.1.20/50001 "
            f"query[A] data{i:02d}aabbccdd.seg{i:02d}.exfil-channel.org from 192.168.1.20"
            for i in range(13)
        ]
        client.post("/api/ingest/syslog", json={"lines": exfil_lines})
        alerts = client.get("/api/alerts?status=open").json()
        tunnel_alerts = [
            a for a in alerts if a["rule_id"] == "dns_tunneling" and a["client_ip"] == "192.168.1.20"
        ]
        assert len(tunnel_alerts) == 1
        assert tunnel_alerts[0]["severity"] == "suspicious"
        assert tunnel_alerts[0]["evidence"]["reason"] == "subdomain_fanout"
        assert tunnel_alerts[0]["evidence"]["apex_domain"] == "exfil-channel.org"

        # 3. TXT query burst on second device -> triggers dns_tunneling (txt_null_burst)
        txt_lines = [
            f"<30>Dec 21 19:45:02 OpenWrt dnsmasq[1234]: {950 + i} 192.168.1.15/50002 "
            f"query[TXT] cmd.tunnel-host.org from 192.168.1.15"
            for i in range(21)
        ]
        client.post("/api/ingest/syslog", json={"lines": txt_lines})
        alerts = client.get("/api/alerts?status=open").json()
        txt_alerts = [
            a for a in alerts if a["rule_id"] == "dns_tunneling" and a["client_ip"] == "192.168.1.15"
        ]
        assert len(txt_alerts) == 1
        assert txt_alerts[0]["severity"] == "suspicious"
        assert txt_alerts[0]["evidence"]["reason"] == "txt_null_burst"


def test_settings_persistence_and_immediate_rule_effect(tmp_path: Path) -> None:
    with _make_client(tmp_path) as client:
        initial = client.get("/api/settings").json()
        assert initial["nxdomain_burst_threshold"] == 15

        # Disallowed webhook scheme rejected
        bad = client.patch("/api/settings", json={"webhook_url": "file:///etc/passwd"})
        assert bad.status_code == 422

        # Lower nxdomain_burst_threshold to 3 and verify persistence
        patched = client.patch(
            "/api/settings",
            json={"nxdomain_burst_threshold": 3, "webhook_format": "ntfy"},
        )
        assert patched.status_code == 200
        assert patched.json()["nxdomain_burst_threshold"] == 3
        assert patched.json()["webhook_format"] == "ntfy"

        reloaded = client.get("/api/settings").json()
        assert reloaded["nxdomain_burst_threshold"] == 3
        assert reloaded["webhook_format"] == "ntfy"

        # Immediately ingest 3 NXDOMAIN replies -> triggers nxdomain_burst (default 15 would not)
        lines = [
            f"<30>Dec 21 19:45:00 OpenWrt dnsmasq[1234]: {1100 + i} 192.168.1.50/55555 reply nope-{i}.example.org is NXDOMAIN"
            for i in range(3)
        ]
        client.post("/api/ingest/syslog", json={"lines": lines})
        alerts = client.get("/api/alerts?status=open").json()
        assert any(a["rule_id"] == "nxdomain_burst" for a in alerts)


def test_webhook_formats_and_doh_canary_query_spike_notifications(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import app.rules as rules_mod

    alert_sample = {
        "id": 42,
        "severity": "suspicious",
        "rule_id": "suspicious_domain",
        "title": "Suspicious query detected",
        "summary": "Device queried bad.xyz",
        "client_mac": "54:e1:ad:42:10:01",
        "client_ip": "192.168.1.20",
        "created_at": "2026-12-22T06:00:00+00:00",
    }

    # Verify all 4 payload formats without making real HTTP calls
    req_generic = _build_webhook_request("https://hooks.example.test/generic", alert_sample, "generic")
    assert req_generic.get_header("Content-type") == "application/json"
    body_generic = json.loads(req_generic.data.decode("utf-8"))
    assert body_generic["rule_id"] == "suspicious_domain"
    assert body_generic["severity"] == "suspicious"

    req_ntfy = _build_webhook_request("https://ntfy.example.test/alerts", alert_sample, "ntfy")
    assert req_ntfy.get_header("Content-type") == "text/plain; charset=utf-8"
    assert req_ntfy.get_header("Priority") == "high"
    assert req_ntfy.get_header("Tags") == "rotating_light"
    assert "[OpenWrt Watchdog]" in (req_ntfy.get_header("Title") or "")
    assert req_ntfy.data.decode("utf-8") == "Device queried bad.xyz"

    req_discord = _build_webhook_request("https://discord.example.test/hook", alert_sample, "discord")
    body_discord = json.loads(req_discord.data.decode("utf-8"))
    assert "embeds" in body_discord
    assert body_discord["embeds"][0]["color"] == 0xE74C3C
    assert body_discord["embeds"][0]["title"] == "Suspicious query detected"

    req_slack = _build_webhook_request("https://hooks.slack.example.test/services/T/B/X", alert_sample, "slack")
    body_slack = json.loads(req_slack.data.decode("utf-8"))
    assert "text" in body_slack
    assert "suspicious_domain" in body_slack["text"]

    # Intercept opener & run executor synchronously so zero external HTTP happens and no race occurs
    captured: list[urllib.request.Request] = []

    class _FakeResp:
        status = 200

        def __enter__(self) -> "_FakeResp":
            return self

        def __exit__(self, *_args: Any) -> bool:
            return False

    def _fake_open(req: urllib.request.Request, timeout: float = 3) -> _FakeResp:
        captured.append(req)
        return _FakeResp()

    monkeypatch.setattr(rules_mod._WEBHOOK_OPENER, "open", _fake_open)
    monkeypatch.setattr(
        rules_mod._WEBHOOK_EXECUTOR,
        "submit",
        lambda fn, *args, **kwargs: fn(*args, **kwargs),
    )
    import socket
    import app.security as security_mod

    monkeypatch.setattr(
        security_mod.socket,
        "getaddrinfo",
        lambda host, port, type=0: [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("203.0.113.10", port))
        ],
    )

    with _make_client(
        tmp_path,
        webhook_url="https://hooks.example.test/alerts",
        webhook_format="generic",
    ) as client:
        # POST /api/webhook/test uses mocked opener
        test_res = client.post("/api/webhook/test", json={"webhook_format": "slack"})
        assert test_res.status_code == 200
        assert test_res.json()["ok"] is True
        assert test_res.json()["format"] == "slack"
        assert len(captured) == 1
        assert "webhook_test" in json.loads(captured[0].data.decode("utf-8"))["text"]

        captured.clear()

        # Lower query_spike_floor to 5 and disable learning mode so query_spike fires immediately
        client.patch(
            "/api/settings", json={"query_spike_floor": 5, "learning_mode_hours": 0}
        )

        # 1. doh_canary triggers webhook notification
        client.post(
            "/api/ingest/syslog",
            json={
                "lines": [
                    "<30>Dec 21 19:45:00 OpenWrt dnsmasq[1234]: 1201 192.168.1.31/52110 query[HTTPS] mask.icloud.com from 192.168.1.31",
                    "<30>Dec 21 19:45:00 OpenWrt dnsmasq[1234]: 1201 192.168.1.31/52110 forwarded mask.icloud.com to 1.1.1.1",
                ]
            },
        )
        doh_payloads = [json.loads(r.data.decode("utf-8")) for r in captured]
        assert any(p["rule_id"] == "doh_canary" for p in doh_payloads)

        captured.clear()

        # 2. query_spike triggers webhook notification
        # Seed one historical query 2h ago so the rolling 5m baseline is low (< spike_floor)
        db: WatchdogDB = client.app.state.db
        db.insert_dns_query(
            timestamp=(utc_now() - timedelta(hours=2)).isoformat(),
            client_ip="192.168.1.40",
            client_mac=None,
            query_type="A",
            domain="baseline.example.org",
            action="query",
        )
        spike_lines = [
            f"<30>Dec 21 19:45:01 OpenWrt dnsmasq[1234]: {1300 + i} 192.168.1.40/53000 {text}"
            for i in range(5)
            for text in (
                f"query[A] host-{i}.example.org from 192.168.1.40",
                f"forwarded host-{i}.example.org to 1.1.1.1",
            )
        ]
        client.post("/api/ingest/syslog", json={"lines": spike_lines})
        spike_payloads = [json.loads(r.data.decode("utf-8")) for r in captured]
        assert any(p["rule_id"] == "query_spike" for p in spike_payloads)


# ---------------------------------------------------------------------------
# 6. Passive OpenWrt Telemetry, hostapd, Presence, WAN Probe & Pruning
# ---------------------------------------------------------------------------


def test_passive_telemetry_ingest_both_apps_deltas_neighbors_wifi_and_wireguard(
    tmp_path: Path,
) -> None:
    openwrt_release = (
        "DISTRIB_ID='OpenWrt'\n"
        "DISTRIB_RELEASE='24.10.0'\n"
        "DISTRIB_DESCRIPTION='OpenWrt 24.10.0 r28427-6df0e3d02a'\n"
    )
    meminfo = (
        "MemTotal:         512000 kB\n"
        "MemFree:          128000 kB\n"
        "MemAvailable:     256000 kB\n"
        "Buffers:           16000 kB\n"
        "Cached:            64000 kB\n"
    )
    wan_status = json.dumps(
        {
            "up": True,
            "proto": "dhcp",
            "device": "eth1",
            "l3_device": "eth1",
            "uptime": 86400,
            "ipv4-address": [{"address": "203.0.113.10", "mask": 24}],
            "route": [{"target": "0.0.0.0", "mask": 0, "nexthop": "203.0.113.1"}],
        }
    )
    net_dev_1 = (
        "Inter-|   Receive | Transmit\n"
        " face |bytes packets errs drop fifo frame compressed multicast|bytes packets errs drop fifo colls carrier compressed\n"
        "    lo: 1000 10 0 0 0 0 0 0 1000 10 0 0 0 0 0 0\n"
        "  eth1: 1000000 5000 0 0 0 0 0 0 500000 2500 0 0 0 0 0 0\n"
    )
    # 60 seconds later: +600,000 rx bytes (10,000 B/s = 80,000 bps), +150,000 tx bytes (2,500 B/s = 20,000 bps)
    net_dev_2 = (
        "Inter-|   Receive | Transmit\n"
        " face |bytes packets errs drop fifo frame compressed multicast|bytes packets errs drop fifo colls carrier compressed\n"
        "    lo: 1200 12 0 0 0 0 0 0 1200 12 0 0 0 0 0 0\n"
        "  eth1: 1600000 5600 0 0 0 0 0 0 650000 2800 0 0 0 0 0 0\n"
    )
    neighbors_raw = (
        "192.168.1.90 dev br-lan lladdr 00:11:32:aa:bb:cc REACHABLE\n"
        "fe80::1 dev br-lan lladdr 00:11:32:aa:bb:cc REACHABLE\n"
        "fd42:10::90 dev br-lan lladdr 00:11:32:aa:bb:cc REACHABLE\n"
        "192.168.1.91 dev br-lan lladdr 00:11:32:dd:ee:ff FAILED\n"
        "192.168.1.92 dev br-lan lladdr 00:11:32:11:22:33 INCOMPLETE\n"
    )
    odhcpd_raw = (
        "fd42:10::20 thinkpad\n"
        "# br-lan 000100010001 1234 smart-plug 1899999999 10 128 fd42:10::62/128\n"
    )
    # Shipper format: ===IFACE:phy1-ap0=== + ubus get_clients JSON + iwinfo info
    wifi_shipper_raw = (
        "===IFACE:phy1-ap0===\n"
        "{\n"
        '  "freq": 5180,\n'
        '  "clients": {\n'
        '    "54:e1:ad:42:10:01": {\n'
        '      "signal": -51,\n'
        '      "rx": {"rate": 866700},\n'
        '      "tx": {"rate": 1201000}\n'
        "    }\n"
        "  }\n"
        "}\n"
        'phy1-ap0  ESSID: "HomeNet-5G"\n'
        "          Channel: 36 (5.180 GHz)\n"
    )
    # Raw wg show all dump containing sensitive private key & PSK (must NEVER be stored!)
    secret_priv = "SUPER_SECRET_WG_PRIVATE_KEY_DO_NOT_STORE="
    secret_psk = "SUPER_SECRET_WG_PRESHARED_KEY_DO_NOT_STORE="
    wg_raw_with_secrets = (
        f"wg0\t{secret_priv}\tRouterPubKey1234567890=\t51820\toff\n"
        f"wg0\tPeerPhonePubKey1234567=\t{secret_psk}\t198.51.100.50:51820\t10.14.0.2/32\t1760000000\t123456\t654321\t25\n"
    )
    wg_redacted = (
        "wg0\tPeerLaptopPubKey987654=\t(redacted)\t198.51.100.60:51820\t10.14.0.3/32\t1760000100\t999000\t888000\t25\n"
    )

    now = utc_now()
    ts1 = (now - timedelta(seconds=60)).isoformat()
    ts2 = now.isoformat()

    # 1. Test on main app with token auth
    settings = _make_settings(tmp_path, ingest_token="tok-main-123")
    with TestClient(create_app(settings)) as client:
        # Reject unauthenticated telemetry post when ingest_token is set
        assert client.post("/api/ingest/telemetry", json={"router_name": "OpenWrt"}).status_code == 401
        auth = {"Authorization": "Bearer tok-main-123"}

        # Seed two DHCP devices so odhcpd + wifi enrich them
        client.post(
            "/api/ingest/leases",
            headers=auth,
            json={
                "content": (
                    "1899999999 54:e1:ad:42:10:01 192.168.1.20 thinkpad *\n"
                    "1899999999 30:ae:a4:18:77:09 192.168.1.62 smart-plug *\n"
                )
            },
        )

        # Snapshot 1
        r1 = client.post(
            "/api/ingest/telemetry",
            headers=auth,
            json={
                "timestamp": ts1,
                "router_name": "OpenWrt-Main",
                "openwrt_release_raw": openwrt_release,
                "loadavg_raw": "0.10 0.12 0.15 1/100 1234",
                "uptime_raw": "86340.50 160000.00",
                "meminfo_raw": meminfo,
                "temp_raw": "51000",
                "net_dev_raw": net_dev_1,
                "wan_status_raw": wan_status,
            },
        )
        assert r1.status_code == 200

        # Snapshot 2 (60s later) with neighbors, odhcpd, shipper Wi-Fi, raw WG with secrets
        r2 = client.post(
            "/api/ingest/telemetry",
            headers=auth,
            json={
                "timestamp": ts2,
                "router_name": "OpenWrt-Main",
                "openwrt_release_raw": openwrt_release,
                "loadavg_raw": "0.25 0.20 0.18 2/105 1299",
                "uptime_raw": "86400.75 160120.00",
                "meminfo_raw": meminfo,
                "temp_raw": "52400",
                "net_dev_raw": net_dev_2,
                "wan_status_raw": wan_status,
                "neighbors_raw": neighbors_raw,
                "odhcpd_raw": odhcpd_raw,
                "wifi_raw": wifi_shipper_raw,
                "wireguard_raw": wg_raw_with_secrets,
            },
        )
        assert r2.status_code == 200
        body2 = r2.json()
        assert body2["neighbors_processed"] == 1
        assert body2["new_devices"] == 1
        assert body2["wifi_clients"] == 1
        assert body2["wireguard_peers"] == 1

        # Verify GET /api/router/status
        status = client.get("/api/router/status").json()
        assert status["has_telemetry"] is True
        latest = status["latest"]
        assert latest["openwrt_version"] == "OpenWrt 24.10.0 r28427-6df0e3d02a"
        assert latest["load_1m"] == 0.25
        assert latest["load_5m"] == 0.20
        assert latest["load_15m"] == 0.18
        assert latest["uptime_seconds"] == 86400
        assert latest["mem_total_kb"] == 512000
        assert latest["mem_available_kb"] == 256000
        assert latest["mem_used_pct"] == 50.0
        assert latest["temp_c"] == 52.4
        assert latest["wan_up"] is True
        assert latest["wan_ip"] == "203.0.113.10"
        assert latest["wan_exposure"] == "public"
        assert latest["wan_exposure_label"] == "Public"
        assert latest["wan_exposure_hint"]
        assert latest["wan_gateway"] == "203.0.113.1"

        eth1 = next(i for i in latest["interfaces"] if i["name"] == "eth1")
        assert eth1["rx_bytes_sec"] == 10000.0
        assert eth1["rx_bps"] == 80000.0
        assert eth1["tx_bytes_sec"] == 2500.0
        assert eth1["tx_bps"] == 20000.0

        # WireGuard peer present; private key & PSK NEVER stored anywhere
        wg_peers = status["wireguard_peers"]
        assert len(wg_peers) == 1
        assert wg_peers[0]["peer_key"] == "PeerPhonePubKey1234567="
        assert wg_peers[0]["rx_bytes"] == 123456
        assert secret_priv not in json.dumps(status)
        assert secret_psk not in json.dumps(status)

        # Verify directly against SQLite that neither secret exists in wireguard_peers
        conn = sqlite3.connect(str(settings.db_path))
        try:
            dump_rows = str(conn.execute("SELECT * FROM wireguard_peers").fetchall())
            assert secret_priv not in dump_rows
            assert secret_psk not in dump_rows
        finally:
            conn.close()

        # Verify static-IP neighbor discovery (FAILED/INCOMPLETE ignored) & odhcpd IPv6
        devices = {d["mac"]: d for d in client.get("/api/devices").json()}
        assert "00:11:32:aa:bb:cc" in devices
        assert "00:11:32:dd:ee:ff" not in devices
        assert "00:11:32:11:22:33" not in devices
        static_dev = devices["00:11:32:aa:bb:cc"]
        assert static_dev["ip"] == "192.168.1.90"
        assert static_dev["ipv6"] == "fd42:10::90"
        assert static_dev["vendor"] == "Synology"
        assert static_dev["discovery_source"] == "neighbor"

        assert devices["54:e1:ad:42:10:01"]["ipv6"] == "fd42:10::20"
        assert devices["30:ae:a4:18:77:09"]["ipv6"] == "fd42:10::62"

        # Verify shipper Wi-Fi in GET /api/wifi and enriched on devices
        wifi = client.get("/api/wifi").json()
        assert len(wifi["clients"]) == 1
        wc = wifi["clients"][0]
        assert wc["mac"] == "54:e1:ad:42:10:01"
        assert wc["iface"] == "phy1-ap0"
        assert wc["ssid"] == "HomeNet-5G"
        assert wc["band"] == "5 GHz"
        assert wc["signal_dbm"] == -51
        assert wc["rx_rate_mbps"] == 866.7
        assert wc["tx_rate_mbps"] == 1201.0

        assert devices["54:e1:ad:42:10:01"]["wifi_iface"] == "phy1-ap0"
        assert devices["54:e1:ad:42:10:01"]["wifi_ssid"] == "HomeNet-5G"
        assert devices["54:e1:ad:42:10:01"]["wifi_signal"] == -51

        # 2. Test iwinfo assoclist fallback format
        wifi_assoclist_raw = (
            "===IFACE:wlan0===\n"
            'wlan0     ESSID: "HomeIoT"\n'
            "          Channel: 6 (2.437 GHz)\n"
            "30:AE:A4:18:77:09  -68 dBm / -95 dBm (SNR 27)  120 ms ago\n"
            "\tRX: 65.0 MBit/s, MCS 7, 20MHz                   1000 packets\n"
            "\tTX: 72.2 MBit/s, MCS 7, 20MHz                   1200 packets\n"
        )
        r3 = client.post(
            "/api/ingest/telemetry",
            headers=auth,
            json={"wifi_raw": wifi_assoclist_raw, "wireguard_raw": wg_redacted},
        )
        assert r3.status_code == 200
        wifi2 = client.get("/api/wifi").json()
        assert len(wifi2["clients"]) == 1
        assert wifi2["clients"][0]["mac"] == "30:ae:a4:18:77:09"
        assert wifi2["clients"][0]["ssid"] == "HomeIoT"
        assert wifi2["clients"][0]["band"] == "2.4 GHz"
        assert wifi2["clients"][0]["signal_dbm"] == -68
        assert wifi2["clients"][0]["rx_rate_mbps"] == 65.0
        assert wifi2["clients"][0]["tx_rate_mbps"] == 72.2

        # Redacted WireGuard peer replaced previous peer cleanly
        wg2 = client.get("/api/router/status").json()["wireguard_peers"]
        assert len(wg2) == 1
        assert wg2[0]["peer_key"] == "PeerLaptopPubKey987654="

        # 3. Test `iw dev station dump` format
        wifi_iw_dev_raw = (
            "Interface phy1-ap0\n"
            "\tssid Lab-5G\n"
            "\tchannel 44 (5220 MHz), width: 80 MHz\n"
            "Station 54:e1:ad:42:10:01 (on phy1-ap0)\n"
            "\tsignal:  \t-48 dBm\n"
            "\ttx bitrate:\t866.7 MBit/s VHT-MCS 9\n"
            "\trx bitrate:\t780.0 MBit/s VHT-MCS 8\n"
        )
        r4 = client.post(
            "/api/ingest/telemetry",
            headers=auth,
            json={"wifi_raw": wifi_iw_dev_raw},
        )
        assert r4.status_code == 200
        wifi3 = client.get("/api/wifi").json()
        assert len(wifi3["clients"]) == 1
        assert wifi3["clients"][0]["ssid"] == "Lab-5G"
        assert wifi3["clients"][0]["band"] == "5 GHz"
        assert wifi3["clients"][0]["signal_dbm"] == -48
        assert wifi3["clients"][0]["tx_rate_mbps"] == 866.7
        assert wifi3["clients"][0]["rx_rate_mbps"] == 780.0

    # 4. Test dedicated create_ingest_app /api/ingest/telemetry with token auth
    ingest_db = WatchdogDB(tmp_path / "dedicated_ingest.db")
    try:
        ingest_cfg = _make_settings(tmp_path, ingest_token="router-ingest-secret")
        ingest_stats = CollectorStats()
        with TestClient(
            create_ingest_app(ingest_db, ingest_cfg, collector_stats=ingest_stats)
        ) as ingest_client:
            assert (
                ingest_client.post(
                    "/api/ingest/telemetry", json={"router_name": "OpenWrt"}
                ).status_code
                == 401
            )
            assert (
                ingest_client.post(
                    "/api/ingest/telemetry",
                    headers={"Authorization": "Bearer wrong-token"},
                    json={"router_name": "OpenWrt"},
                ).status_code
                == 401
            )
            ok = ingest_client.post(
                "/api/ingest/telemetry",
                headers={"Authorization": "Bearer router-ingest-secret"},
                json={
                    "router_name": "OpenWrt-Edge",
                    "openwrt_release_raw": openwrt_release,
                    "temp_raw": "46500",
                    "wifi_raw": wifi_shipper_raw,
                },
            )
            assert ok.status_code == 200
            assert ok.json()["wifi_clients"] == 1
            assert ingest_stats.snapshot()["last_telemetry_at"] is not None
            assert ingest_db.get_router_status()["latest"]["temp_c"] == 46.5
    finally:
        ingest_db.close()


def test_router_status_wan_exposure_classifications(tmp_path: Path) -> None:
    cases = [
        ("203.0.113.25", "public", "Public"),
        ("100.64.12.34", "cgnat", "CGNAT"),  # privacy-ok (RFC 6598 synthetic sample)
        ("192.168.0.2", "private", "Double-NAT"),
        ("169.254.10.5", "unknown", "Unknown"),
        ("2001:db8::1", "unknown", "Unknown"),
        ("", "unknown", "Unknown"),
    ]
    with _make_client(tmp_path) as client:
        for wan_ip, expected_cls, expected_label in cases:
            wan_payload = json.dumps(
                {
                    "up": bool(wan_ip),
                    "proto": "dhcp",
                    "l3_device": "eth1",
                    "wan_ip": wan_ip,
                }
            )
            res = client.post(
                "/api/ingest/telemetry",
                json={"router_name": "OpenWrt", "wan_status_raw": wan_payload},
            )
            assert res.status_code == 200
            latest = client.get("/api/router/status").json()["latest"]
            assert latest["wan_ip"] == wan_ip
            assert latest["wan_exposure"] == expected_cls
            assert latest["wan_exposure_label"] == expected_label
            assert isinstance(latest["wan_exposure_hint"], str) and latest["wan_exposure_hint"]


def test_hostapd_syslog_parsing_and_auth_failure_burst(tmp_path: Path) -> None:
    ev_conn = parse_hostapd_line(
        "<30>Dec 21 19:45:05 OpenWrt hostapd: phy1-ap0: AP-STA-CONNECTED a4:83:e7:91:33:12"
    )
    assert ev_conn is not None
    assert ev_conn.iface == "phy1-ap0"
    assert ev_conn.mac == "a4:83:e7:91:33:12"
    assert ev_conn.event_type == "connected"

    ev_disc = parse_hostapd_line(
        "<30>Dec 21 19:45:06 OpenWrt hostapd: phy1-ap0: AP-STA-DISCONNECTED a4:83:e7:91:33:12"
    )
    assert ev_disc is not None and ev_disc.event_type == "disconnected"

    ev_psk = parse_hostapd_line(
        "<30>Dec 21 19:45:07 OpenWrt hostapd: phy1-ap0: AP-STA-POSSIBLE-PSK-MISMATCH 02:8f:4a:9c:11:77"
    )
    assert ev_psk is not None and ev_psk.event_type == "psk_mismatch"

    ev_assoc = parse_hostapd_line(
        "<30>Dec 21 19:45:08 OpenWrt hostapd: phy1-ap0: STA a4:83:e7:91:33:12 IEEE 802.11: associated (aid 2)"
    )
    assert ev_assoc is not None and ev_assoc.event_type == "associated"

    ev_wpa = parse_hostapd_line(
        "<30>Dec 21 19:45:09 OpenWrt hostapd: phy0-ap0: STA 02:8f:4a:9c:11:77 WPA: 4-way handshake failed - pre-shared key may be incorrect"
    )
    assert ev_wpa is not None and ev_wpa.event_type == "auth_failed"

    with _make_client(tmp_path) as client:
        # 4 PSK mismatch lines -> recorded in wifi_events, no burst alert yet
        four_lines = [
            "<30>Dec 21 19:45:07 OpenWrt hostapd: phy1-ap0: AP-STA-POSSIBLE-PSK-MISMATCH 02:8f:4a:9c:11:77"
            for _ in range(4)
        ]
        res4 = client.post("/api/ingest/syslog", json={"lines": four_lines}).json()
        assert res4["wifi_events"] == 4
        assert res4["alerts_created"] == 0

        # 5th PSK mismatch within 10 minutes -> triggers wifi_auth_failure_burst
        res5 = client.post(
            "/api/ingest/syslog",
            json={
                "lines": [
                    "<30>Dec 21 19:45:08 OpenWrt hostapd: phy1-ap0: AP-STA-POSSIBLE-PSK-MISMATCH 02:8f:4a:9c:11:77"
                ]
            },
        ).json()
        assert res5["wifi_events"] == 1
        assert res5["alerts_created"] == 1

        wifi = client.get("/api/wifi").json()
        assert len(wifi["events"]) == 5
        assert wifi["events"][0]["event_type"] == "psk_mismatch"

        alerts = client.get("/api/alerts?status=open").json()
        wifi_alerts = [a for a in alerts if a["rule_id"] == "wifi_auth_failure_burst"]
        assert len(wifi_alerts) == 1
        assert wifi_alerts[0]["client_mac"] == "02:8f:4a:9c:11:77"
        assert wifi_alerts[0]["evidence"]["failure_count_10m"] == 5


def test_lease_expiry_online_presence_device_delete_and_ack_all(tmp_path: Path) -> None:
    with _make_client(tmp_path) as client:
        client.patch("/api/settings", json={"learning_mode_hours": 0})
        now = utc_now()
        future_epoch = int((now + timedelta(hours=4)).timestamp())
        past_epoch = int((now - timedelta(hours=2)).timestamp())
        old_seen = (now - timedelta(hours=2)).isoformat()

        # Future lease + infinite lease via API
        client.post(
            "/api/ingest/leases",
            json={
                "content": (
                    f"{future_epoch} 54:e1:ad:42:10:01 192.168.1.20 active-laptop *\n"
                    "0 dc:a6:32:10:aa:fe 192.168.1.15 static-pi *\n"
                )
            },
        )

        # Offline device: expired lease and last_seen 2h ago
        db: WatchdogDB = client.app.state.db
        db.upsert_device(
            "30:ae:a4:18:77:09",
            "192.168.1.62",
            "offline-plug",
            "Espressif",
            seen_at=old_seen,
            lease_expires_at=(now - timedelta(hours=1)).isoformat(),
        )
        assert past_epoch < future_epoch

        devices = {d["mac"]: d for d in client.get("/api/devices").json()}
        assert devices["54:e1:ad:42:10:01"]["is_online"] is True
        assert devices["54:e1:ad:42:10:01"]["lease_expires_at"] != ""
        assert devices["dc:a6:32:10:aa:fe"]["is_online"] is True
        assert devices["dc:a6:32:10:aa:fe"]["lease_expires_at"] == "infinite"
        assert devices["30:ae:a4:18:77:09"]["is_online"] is False

        # DELETE /api/devices/{mac}
        del_res = client.delete("/api/devices/30:ae:a4:18:77:09")
        assert del_res.status_code == 200
        assert del_res.json() == {"deleted": True, "mac": "30:ae:a4:18:77:09"}
        assert client.get("/api/devices/30:ae:a4:18:77:09").status_code == 404
        assert client.delete("/api/devices/30:ae:a4:18:77:09").status_code == 404

        # Create one suspicious alert alongside existing worth_a_look new_device alerts
        db.create_or_rollup_alert(
            severity="suspicious",
            rule_id="suspicious_domain",
            title="Suspicious test",
            summary="Test",
            client_mac="54:e1:ad:42:10:01",
            client_ip="192.168.1.20",
        )
        open_before = client.get("/api/alerts?status=open").json()
        assert any(a["severity"] == "worth_a_look" for a in open_before)
        assert any(a["severity"] == "suspicious" for a in open_before)

        # Ack only worth_a_look alerts
        ack_wal = client.post("/api/alerts/ack-all?severity=worth_a_look")
        assert ack_wal.status_code == 200
        assert ack_wal.json()["acknowledged"] >= 2
        remaining = client.get("/api/alerts?status=open").json()
        assert len(remaining) == 1
        assert remaining[0]["severity"] == "suspicious"

        # Ack all remaining open alerts
        ack_rest = client.post("/api/alerts/ack-all")
        assert ack_rest.status_code == 200
        assert ack_rest.json()["acknowledged"] == 1
        assert client.get("/api/alerts?status=open").json() == []


def test_collector_freshness_fields_on_health_and_overview(tmp_path: Path) -> None:
    with _make_client(tmp_path) as client:
        h0 = client.get("/api/health").json()
        o0 = client.get("/api/overview").json()
        for payload in (h0, o0):
            assert payload["collector_status"] == "idle"
            assert payload["last_syslog_at"] is None
            assert payload["last_lease_sync_at"] is None
            assert payload["last_telemetry_at"] is None
            assert isinstance(payload["db_size_bytes"], int)
            assert payload["db_size_bytes"] > 0

        client.post(
            "/api/ingest/leases",
            json={"content": "1899999999 54:e1:ad:42:10:01 192.168.1.20 thinkpad *"},
        )
        client.post(
            "/api/ingest/syslog",
            json={
                "lines": [
                    "<30>Dec 21 19:45:00 OpenWrt dnsmasq[1234]: query[A] api.github.com from 192.168.1.20"
                ]
            },
        )
        client.post(
            "/api/ingest/telemetry",
            json={"router_name": "OpenWrt", "temp_raw": "47000"},
        )

        h1 = client.get("/api/health").json()
        o1 = client.get("/api/overview").json()
        for payload in (h1, o1):
            assert payload["collector_status"] == "live"
            assert payload["last_syslog_at"] is not None
            assert payload["last_lease_sync_at"] is not None
            assert payload["last_telemetry_at"] is not None
            assert payload["db_size_bytes"] > 0


def test_wan_probe_local_tcp_and_db_summary(tmp_path: Path) -> None:
    # Open local ephemeral TCP listener
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.bind(("127.0.0.1", 0))
    srv.listen(5)
    open_port = srv.getsockname()[1]

    # Pick an immediately unreachable local port by binding and closing
    tmp_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    tmp_sock.bind(("127.0.0.1", 0))
    closed_port = tmp_sock.getsockname()[1]
    tmp_sock.close()

    try:
        results = probe_wan_once(
            [("127.0.0.1", open_port), ("127.0.0.1", closed_port)],
            timeout_s=1.0,
        )
    finally:
        srv.close()

    assert len(results) == 2
    assert results[0]["target"] == f"127.0.0.1:{open_port}"
    assert results[0]["success"] is True
    assert results[0]["latency_ms"] is not None
    assert results[0]["latency_ms"] >= 0.0
    assert results[0]["error"] == ""

    assert results[1]["target"] == f"127.0.0.1:{closed_port}"
    assert results[1]["success"] is False
    assert results[1]["latency_ms"] is None
    assert results[1]["error"] != ""

    db = WatchdogDB(tmp_path / "wan.db")
    try:
        inserted = db.insert_wan_probes(results)
        assert inserted == 2
        summary = db.get_wan_probe_summary(hours=24)
        assert summary["overall_uptime_pct"] == 50.0
        assert summary["avg_latency_ms"] is not None
        assert len(summary["targets"]) == 2
        by_target = {t["target"]: t for t in summary["targets"]}
        assert by_target[f"127.0.0.1:{open_port}"]["uptime_pct"] == 100.0
        assert by_target[f"127.0.0.1:{open_port}"]["latest_success"] is True
        assert by_target[f"127.0.0.1:{closed_port}"]["uptime_pct"] == 0.0
        assert by_target[f"127.0.0.1:{closed_port}"]["latest_success"] is False
    finally:
        db.close()


def test_pruning_removes_old_telemetry_wifi_events_and_wan_probes(
    tmp_path: Path,
) -> None:
    db = WatchdogDB(tmp_path / "prune_new_tables.db")
    try:
        old_ts = (utc_now() - timedelta(days=20)).isoformat()
        recent_ts = (utc_now() - timedelta(days=1)).isoformat()

        db.insert_router_snapshot(timestamp=old_ts, router_name="OldRouter", temp_c=40.0)
        db.insert_router_snapshot(timestamp=recent_ts, router_name="RecentRouter", temp_c=45.0)

        db.insert_wifi_event(
            timestamp=old_ts, iface="phy1-ap0", mac="aa:bb:cc:dd:ee:01", event_type="connected"
        )
        db.insert_wifi_event(
            timestamp=recent_ts, iface="phy1-ap0", mac="aa:bb:cc:dd:ee:02", event_type="connected"
        )

        db.insert_wan_probes(
            [
                {"timestamp": old_ts, "target": "104.16.132.229:443", "success": True, "latency_ms": 10.0, "error": ""},
                {"timestamp": recent_ts, "target": "104.16.132.229:443", "success": True, "latency_ms": 12.0, "error": ""},
            ]
        )

        old_outage = db.open_wan_outage(
            started_at=(utc_now() - timedelta(days=20, minutes=5)).isoformat(),
            targets_down=["104.16.132.229:443", "151.101.1.69:443"],
        )
        db.close_wan_outage(old_outage["id"], ended_at=old_ts)

        recent_outage = db.open_wan_outage(
            started_at=(utc_now() - timedelta(days=1, minutes=3)).isoformat(),
            targets_down=["104.16.132.229:443", "151.101.1.69:443"],
        )
        db.close_wan_outage(recent_outage["id"], ended_at=recent_ts)

        open_outage = db.open_wan_outage(
            started_at=old_ts,
            targets_down=["104.16.132.229:443", "151.101.1.69:443"],
        )

        db.prune_old_records(14)

        with sqlite3.connect(str(tmp_path / "prune_new_tables.db")) as conn:
            snaps = conn.execute("SELECT router_name FROM router_snapshots").fetchall()
            wifi_evs = conn.execute("SELECT mac FROM wifi_events").fetchall()
            probes = conn.execute("SELECT timestamp FROM wan_probes").fetchall()
            outages = conn.execute(
                "SELECT id, ended_at FROM wan_outages ORDER BY id ASC"
            ).fetchall()

        assert [r[0] for r in snaps] == ["RecentRouter"]
        assert [r[0] for r in wifi_evs] == ["aa:bb:cc:dd:ee:02"]
        assert [r[0] for r in probes] == [recent_ts]
        assert outages == [(recent_outage["id"], recent_ts), (open_outage["id"], None)]
    finally:
        db.close()


def test_wan_outage_lifecycle_and_router_status_payload(tmp_path: Path) -> None:
    now = utc_now()
    with _make_client(tmp_path) as client:
        db: WatchdogDB = client.app.state.db  # type: ignore[attr-defined]
        tracker = WanOutageTracker(db, probe_interval_seconds=60)

        def _sweep(offset_s: int, s1: bool, s2: bool) -> list[dict[str, Any]]:
            ts = (now + timedelta(seconds=offset_s)).isoformat()
            return [
                {
                    "timestamp": ts,
                    "target": "104.16.132.229:443",
                    "success": s1,
                    "latency_ms": 11.0 if s1 else None,
                    "error": "" if s1 else "timeout",
                },
                {
                    "timestamp": ts,
                    "target": "151.101.1.69:443",
                    "success": s2,
                    "latency_ms": 14.0 if s2 else None,
                    "error": "" if s2 else "timeout",
                },
            ]

        # Seed a closed historical outage older than 24h (excluded from 24h count, kept in recent list)
        old_start = (now - timedelta(hours=36)).isoformat()
        old_end = (now - timedelta(hours=35, minutes=57)).isoformat()
        old_row = db.open_wan_outage(
            started_at=old_start, targets_down=["104.16.132.229:443", "151.101.1.69:443"]
        )
        db.close_wan_outage(old_row["id"], ended_at=old_end)

        # 1. Healthy sweep and partial single-target failure do NOT open an outage
        assert tracker.process_sweep(_sweep(-600, True, True)) is None
        assert tracker.process_sweep(_sweep(-540, False, True)) is None
        assert tracker.open_outage is None

        # 2. Consecutive all-target failures open exactly ONE outage
        opened = tracker.process_sweep(_sweep(-480, False, False))
        assert opened is not None
        assert opened["ended_at"] is None
        assert opened["duration_s"] is None
        assert opened["targets_down"] == ["104.16.132.229:443", "151.101.1.69:443"]

        still_open = tracker.process_sweep(_sweep(-420, False, False))
        assert still_open is not None
        assert still_open["id"] == opened["id"]
        assert still_open["ended_at"] is None

        # 3. Any target recovering closes the outage with accurate duration
        closed = tracker.process_sweep(_sweep(-360, True, False))
        assert closed is not None
        assert closed["id"] == opened["id"]
        assert closed["ended_at"] == (now + timedelta(seconds=-360)).isoformat()
        assert closed["duration_s"] == 120
        assert tracker.open_outage is None

        # 4. A second ongoing outage stays open and sorts first in /api/router/status
        ongoing = tracker.process_sweep(_sweep(-60, False, False))
        assert ongoing is not None
        assert ongoing["ended_at"] is None

        resp = client.get("/api/router/status")
        assert resp.status_code == 200
        payload = resp.json()
        assert payload["wan_outages_24h_count"] == 2
        outages = payload["wan_outages"]
        assert len(outages) == 3
        # Ongoing outage appears first, followed by newest closed, then older >24h outage
        assert outages[0]["id"] == ongoing["id"]
        assert outages[0]["ended_at"] is None
        assert outages[0]["duration_s"] is None
        assert outages[0]["targets_down"] == ["104.16.132.229:443", "151.101.1.69:443"]
        assert outages[1]["id"] == closed["id"]
        assert outages[1]["duration_s"] == 120
        assert outages[2]["id"] == old_row["id"]
        assert outages[2]["duration_s"] == 180
