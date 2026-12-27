from __future__ import annotations

import re
from datetime import timedelta
from pathlib import Path

import pytest

from app.db import WatchdogDB, utc_now
from app.domain_heuristics import (
    BENIGN_INFRA_SUFFIXES,
    assess_suspicious_domain,
    is_benign_infra_domain,
    is_local_or_reverse_domain,
    is_tunneling_parent_exempt,
    is_tunneling_subdomain,
    summarize_new_domain_burst,
)
from app.enrichment import SUSPICIOUS_TLDS, extract_tld
from app.ingest import ingest_syslog_lines


def _query_line(
    qid: int,
    ip: str,
    domain: str,
    *,
    qtype: str = "A",
) -> str:
    return (
        f"<30>Dec 21 19:45:00 OpenWrt dnsmasq[1234]: {qid} {ip}/51234 "
        f"query[{qtype}] {domain} from {ip}"
    )


def _answered(lines: list[str]) -> list[str]:
    """Follow each query with its next line: forwarded, so not blocked."""
    return [
        text
        for line in lines
        for text in (line, re.sub(r"query\[\w+\] (\S+) from .*", r"forwarded \1 to 1.1.1.1", line))
    ]


def test_benign_infra_suffixes_never_use_suspicious_tlds() -> None:
    overlap = [s for s in BENIGN_INFRA_SUFFIXES if extract_tld(s) in SUSPICIOUS_TLDS]
    assert overlap == []


@pytest.mark.parametrize(
    "domain",
    [
        # AWS ELB / ECS / on.aws / CloudFront / Amazon Minerva
        "edge-lb-123568378.us-east-1.elb.amazonaws.com",
        "apiproxy-logging-s4-a123fa8d414246ea.elb.us-west-2.amazonaws.com",
        "ov-1d104299d2a447049cdc73700c9309f7.ecs.us-west-2.on.aws",
        "d1s31zyz7dcc2d.cloudfront.net",
        "1f88454ee83df77e7afcb7193d512d74b800c60573e4263388cb4776ab5abbc.us-east-1.prod.service.minerva.devices.a2z.com",
        # Google APIs / Cloud Run / SafeFrame / gvt / Fastly-edge
        "androidtvlauncherxfe-pa.googleapis.com",
        "prod-dynamite-prod-02-us-signaler-pa.googleapis.com",
        "androidplatformbackuprestore-pa.googleapis.com",
        "service-auto-updater-974169037036.us-central1.run.app",
        "95c26a0e1083b92fdc4f017491d7f96f.safeframe.googlesyndication.com",
        "rr1---sn-jxou0gtapo3-cvpe.gvt1.com",
        "ohttp-relay-safebrowsing-chrome.google.fastly-edge.com",
        # Streaming / Social / Cloud CDN / UUID / local search suffixes
        "mobile-ixanycast-def.ftl.netflix.com",
        "ipv4-c004-geg002-isp.1.oca.nflxvideo.net",
        "api16-normal-useast8.tiktokv.us",
        "ssp-prod-traffic-mgr-es-beacon-eastus.trafficmanager.net",
        "customer-pp0t2fahc1hu8o6o.cloudflarestream.com",
        "static.cloudflareinsights.com",
        "5cb32ff0-2346-42f8-95d8-1bd27a2e2359-netseer-ipaddr-assoc.xy.fbcdn.net",
        "5cb32ff0-2346-42f8-95d8-1bd27a2e2359-netseer-ipaddr-assoc.xy.fbcdn.net.lan",
        "browser-intake-datadoghq.com",
        "de2e25b8eb4e068f5c31-pod-thh7dai4pfhmtdupjrl2lfra2i-8790.gb-use2-xx3j.cursorvm.com",
        # Structured human-readable hyphenated hostnames on unlisted domains
        "product-images-cdn.example-shop.com",
        "us-east4-production-rtb-wins.example-app.io",
        "simple-redirect-us-west-2-kaas2-blue.sre.example-vendor.com",
        "analytics-ingestion-v3.main-production-custom.production.k8s.example-media.io",
        "calendarpushsubscription-pa.example-service.com",
        # Local, reverse DNS & RFC 2606 .invalid probes
        "129.1.168.192.in-addr.arpa",
        "lb._dns-sd._udp.lan",
        "device.home.arpa",
        "this-url-does-not-exist-5cb32ff0-2346-42f8-95d8-1bd27a2e2359.invalid",
        # OpenAI user-content & Wix hosted app subdomains
        "sdmntprwestus3x01.oaiusercontent.com",
        "c9e4a7f2b1d80356e4a9c2f1b8d7-4f8a9c2e1b7d-site.wix-host.com",
    ],
)
def test_suspicious_domain_ignores_benign_cloud_cdn_and_structured_hostnames(
    tmp_path: Path, domain: str
) -> None:
    res = assess_suspicious_domain(domain)
    assert res["should_alert"] is False, f"Unexpectedly flagged benign domain: {domain} ({res})"

    db = WatchdogDB(tmp_path / "benign.db")
    try:
        ts = utc_now().isoformat()
        db.upsert_device("54:e1:ad:42:10:01", "192.168.1.20", "workstation", "Lenovo", seen_at=ts)
        ingest_syslog_lines(db, [_query_line(100, "192.168.1.20", domain)], timestamp=ts)
        alerts = [a for a in db.list_alerts(status="open") if a["rule_id"] == "suspicious_domain"]
        assert alerts == [], f"Expected no suspicious_domain alert for {domain}"
    finally:
        db.close()


@pytest.mark.parametrize(
    ("domain", "expected_tld", "expected_entropy"),
    [
        # High-risk TLDs (including spoofed benign-looking names)
        ("update-node.example-panel.ru", True, False),
        ("amazonaws.ru", True, False),
        ("cdn.netflix.xyz", True, False),
        ("tracker.example-ads.cc", True, False),
        ("dropper.payload.zip", True, False),
        # Unknown mixed-alnum DGA
        ("xk9p2m7q4w8z3v6b1n5c0r.unknown-c2.org", False, True),
        ("a8f3k9m2p5q7x1z4b6n8v0.example.org", False, True),
        # Unknown pure-alpha consonant-heavy DGA
        ("qzxjvkmptwrnbdfghlmn.unknown-c2.com", False, True),
        # Unknown long hex payload label
        ("4a7f9c2e8b1d6f0a3c5e7b9d1f3a.exfil-node.net", False, True),
        # Unknown hyphen-chunked random DGA
        ("xk9p-2m7q-4w8z-3v6b-1n5c.unknown-c2.org", False, True),
        # Both high-risk TLD and high-entropy DGA
        ("m9x4q7k2p8v1z5b3n6c0r4.beacon-sync.xyz", True, True),
        # Spoofed lookalikes of newly exempt cloud parents still alert
        ("sdmntprwestus3x01.fake-oaiusercontent.com", False, True),
        ("oaiusercontent.com.xyz", True, False),
    ],
)
def test_suspicious_domain_still_flags_true_dga_and_risky_tlds(
    tmp_path: Path, domain: str, expected_tld: bool, expected_entropy: bool
) -> None:
    res = assess_suspicious_domain(domain)
    assert res["should_alert"] is True, f"Expected suspicious_domain for {domain}"
    assert res["is_high_risk_tld"] is expected_tld
    assert res["is_high_entropy"] is expected_entropy

    db = WatchdogDB(tmp_path / "malicious.db")
    try:
        ts = utc_now().isoformat()
        db.upsert_device("54:e1:ad:42:10:01", "192.168.1.20", "workstation", "Lenovo", seen_at=ts)
        ingest_syslog_lines(db, [_query_line(200, "192.168.1.20", domain)], timestamp=ts)
        alerts = [a for a in db.list_alerts(status="open") if a["rule_id"] == "suspicious_domain"]
        assert len(alerts) == 1
        assert alerts[0]["severity"] == "suspicious"
    finally:
        db.close()


def test_dns_tunneling_exempts_cloud_cdn_and_clean_service_subdomains(
    tmp_path: Path,
) -> None:
    db = WatchdogDB(tmp_path / "tunnel-benign.db")
    try:
        ts = utc_now().isoformat()
        db.upsert_device("54:e1:ad:42:10:01", "192.168.1.20", "workstation", "Lenovo", seen_at=ts)

        lines: list[str] = []
        qid = 1000
        # 1. Google/DoubleClick 2mdn.net video shard fanout
        for i in range(15):
            qid += 1
            lines.append(_query_line(qid, "192.168.1.20", f"rr{i}---sn-nx5e6nl{i:02d}.c.2mdn.net"))
        # 2. Prime Video pv-cdn.net DASH shard fanout
        for i in range(15):
            qid += 1
            lines.append(
                _query_line(
                    qid,
                    "192.168.1.20",
                    f"abedajzaaaaaaaampyare35ssv{i:02d}.vod-dash.main.amazon.pv-cdn.net",
                )
            )
        # 3. GoogleSyndication SafeFrame hex subdomain fanout
        for i in range(15):
            qid += 1
            lines.append(
                _query_line(
                    qid,
                    "192.168.1.20",
                    f"95c26a0e1083b92fdc4f017491d7f9{i:02x}.safeframe.googlesyndication.com",
                )
            )
        # 4. AWS / CloudFront / Akamai / Google APIs / Apple fanout
        for parent in ("amazonaws.com", "cloudfront.net", "akamaiedge.net", "googleapis.com", "apple.com"):
            assert is_tunneling_parent_exempt(f"a.b.{parent}", parent)
            for i in range(14):
                qid += 1
                lines.append(_query_line(qid, "192.168.1.20", f"edge{i:02d}aabbcc.region{i:02d}.{parent}"))
        # 5. Clean human-readable multi-label service names on an unlisted parent
        clean_service_subs = [
            "downloaddispatch.itunes",
            "carrierbundle.itunes",
            "musicstatus.itunes",
            "associate.itunes",
            "client-api.itunes",
            "register.appattest",
            "gateway-west.push",
            "manifest-edge.media",
            "account-sync.mobile",
            "settings-feed.mobile",
            "notifications.mobile",
            "catalog-search.store",
            "checkout-web.store",
            "billing-portal.store",
            "status-health.cloud",
        ]
        for sub in clean_service_subs:
            qid += 1
            dom = f"{sub}.example-vendor.com"
            assert not is_tunneling_subdomain(dom, "example-vendor.com")
            lines.append(_query_line(qid, "192.168.1.20", dom))
        # 6. TXT burst on a known benign cloud/local domain (e.g. Cloudflare Tunnel)
        for i in range(25):
            qid += 1
            lines.append(_query_line(qid, "192.168.1.20", "cfd-features.argotunnel.com", qtype="TXT"))

        ingest_syslog_lines(db, lines, timestamp=ts)
        tunnel_alerts = [a for a in db.list_alerts(status="open") if a["rule_id"] == "dns_tunneling"]
        assert tunnel_alerts == []
    finally:
        db.close()


def test_dns_tunneling_still_detects_untrusted_parent_exfiltration_and_txt_burst(
    tmp_path: Path,
) -> None:
    db = WatchdogDB(tmp_path / "tunnel-real.db")
    try:
        ts = utc_now().isoformat()
        db.upsert_device("54:e1:ad:42:10:01", "192.168.1.20", "workstation", "Lenovo", seen_at=ts)
        db.upsert_device("dc:a6:32:10:aa:fe", "192.168.1.15", "pi-node", "Raspberry Pi", seen_at=ts)

        # 1. Long hex single-label exfiltration fanout on unknown parent
        hex_lines = [
            _query_line(
                2000 + i,
                "192.168.1.20",
                f"4a7f9c2e8b1d6f0a3c5e7b{i:02x}.exfil-tunnel.org",
            )
            for i in range(13)
        ]
        ingest_syslog_lines(db, hex_lines, timestamp=ts)
        tunnel_alerts = [
            a
            for a in db.list_alerts(status="open")
            if a["rule_id"] == "dns_tunneling" and a["client_ip"] == "192.168.1.20"
        ]
        assert len(tunnel_alerts) == 1
        assert tunnel_alerts[0]["severity"] == "suspicious"
        assert tunnel_alerts[0]["evidence"]["reason"] == "subdomain_fanout"
        assert tunnel_alerts[0]["evidence"]["apex_domain"] == "exfil-tunnel.org"

        # 2. TXT burst on untrusted parent still alerts
        txt_lines = [
            _query_line(2100 + i, "192.168.1.15", "cmd.c2-tunnel.org", qtype="TXT")
            for i in range(21)
        ]
        ingest_syslog_lines(db, txt_lines, timestamp=ts)
        txt_alerts = [
            a
            for a in db.list_alerts(status="open")
            if a["rule_id"] == "dns_tunneling" and a["client_ip"] == "192.168.1.15"
        ]
        assert len(txt_alerts) == 1
        assert txt_alerts[0]["severity"] == "suspicious"
        assert txt_alerts[0]["evidence"]["reason"] == "txt_null_burst"

        # 3. Mute rules are respected
        db.create_mute_rule(rule_id="dns_tunneling", domain_suffix="muted-tunnel.org", reason="test")
        muted_lines = [
            _query_line(
                2200 + i,
                "192.168.1.15",
                f"data{i:02d}aabbccdd.seg{i:02d}.muted-tunnel.org",
            )
            for i in range(15)
        ]
        ingest_syslog_lines(db, muted_lines, timestamp=ts)
        muted_alerts = [
            a
            for a in db.list_alerts(status="open")
            if a["rule_id"] == "dns_tunneling"
            and a["evidence"].get("apex_domain") == "muted-tunnel.org"
        ]
        assert muted_alerts == []
    finally:
        db.close()


def test_new_domain_burst_deduplicates_parents_and_filters_benign_and_local(
    tmp_path: Path,
) -> None:
    # Direct unit test of summarize_new_domain_burst
    sample = [
        "129.1.168.192.in-addr.arpa",
        "130.1.168.192.in-addr.arpa",
        "5cb32ff0-2346-42f8-95d8-1bd27a2e2359-netseer-ipaddr-assoc.xy.fbcdn.net.lan",
        "rr1.googlevideo.com",
        "rr2.googlevideo.com",
        "rr3.googlevideo.com",
        "api.googleapis.com",
        "play.googleapis.com",
        "a.example-app.com",
        "b.example-app.com",
        "c.example-app.com",
    ]
    summary = summarize_new_domain_burst(sample)
    assert summary["non_benign_parents"] == ["example-app.com"]
    assert set(summary["benign_parents"]) == {"googlevideo.com", "googleapis.com"}
    assert summary["risky_parents"] == []

    db = WatchdogDB(tmp_path / "burst-benign.db")
    try:
        old_ts = (utc_now() - timedelta(hours=3)).isoformat()
        now_ts = utc_now().isoformat()
        db.upsert_device("54:e1:ad:42:10:01", "192.168.1.20", "workstation", "Lenovo", seen_at=old_ts)

        lines: list[str] = []
        qid = 3000
        # 25 reverse-DNS PTR domains
        for i in range(25):
            qid += 1
            lines.append(_query_line(qid, "192.168.1.20", f"{100 + i}.1.168.192.in-addr.arpa", qtype="PTR"))
        # 30 subdomains of the SAME unlisted app parent (deduplicates to 1 parent)
        for i in range(30):
            qid += 1
            lines.append(_query_line(qid, "192.168.1.20", f"shard-{i:02d}.single-app-parent.com"))
        # 16 distinct benign cloud/CDN/streaming/OS parents
        benign_parents = [
            "googleapis.com",
            "googlevideo.com",
            "gstatic.com",
            "youtube.com",
            "apple.com",
            "icloud.com",
            "aaplimg.com",
            "netflix.com",
            "nflxvideo.net",
            "amazonaws.com",
            "cloudfront.net",
            "amazon.com",
            "fbcdn.net",
            "instagram.com",
            "akamai.net",
            "cloudflare.net",
        ]
        for parent in benign_parents:
            assert is_benign_infra_domain(f"api.{parent}")
            qid += 1
            lines.append(_query_line(qid, "192.168.1.20", f"api.{parent}"))

        assert is_local_or_reverse_domain("120.1.168.192.in-addr.arpa")
        ingest_syslog_lines(db, lines, timestamp=now_ts)
        burst_alerts = [a for a in db.list_alerts(status="open") if a["rule_id"] == "new_domain_burst"]
        assert burst_alerts == []
    finally:
        db.close()


def test_new_domain_burst_escalation_and_ephemeral_warmup_calibration(
    tmp_path: Path,
) -> None:
    db = WatchdogDB(tmp_path / "burst-calibration.db")
    try:
        db.update_settings({"learning_mode_hours": 0})
        old_ts = (utc_now() - timedelta(hours=4)).isoformat()
        now_ts = utc_now().isoformat()

        # Device A: newly seen (warmup window, age 0m)
        db.upsert_device("a4:83:e7:91:33:12", "192.168.1.31", "new-laptop", "Apple", seen_at=now_ts)
        # Device B: randomized MAC (even if seen hours ago)
        db.upsert_device("02:8f:4a:9c:11:77", "192.168.1.119", "", "Randomized / Private MAC", seen_at=old_ts)
        # Device C: established known device (age 4h, non-randomized MAC)
        db.upsert_device("54:e1:ad:42:10:01", "192.168.1.20", "workstation", "Lenovo", seen_at=old_ts)
        # Device D: established known device for extreme clean burst
        db.upsert_device("dc:a6:32:10:aa:fe", "192.168.1.15", "homelab", "Raspberry Pi", seen_at=old_ts)

        # 1. Newly-seen device browsing 30 clean non-benign .com parents -> worth_a_look, NOT suspicious
        lines_new = [
            _query_line(4000 + i, "192.168.1.31", f"www.normal-site-{i:02d}.com")
            for i in range(30)
        ]
        ingest_syslog_lines(db, _answered(lines_new), timestamp=now_ts)
        a_alerts = [
            a for a in db.list_alerts(status="open")
            if a["rule_id"] == "new_domain_burst" and a["client_ip"] == "192.168.1.31"
        ]
        assert len(a_alerts) == 1
        assert a_alerts[0]["severity"] == "worth_a_look"
        assert a_alerts[0]["evidence"]["lacks_baseline"] is True

        # 2. Unresolved IPv6-privacy client hitting 12 clean parents -> below ephemeral 1.5x threshold (15)
        ipv6_client = "fd00:1234:5678::abcd"
        lines_v6_small = [
            _query_line(4100 + i, ipv6_client, f"www.v6-site-{i:02d}.com")
            for i in range(12)
        ]
        ingest_syslog_lines(db, _answered(lines_v6_small), timestamp=now_ts)
        assert not any(
            a["rule_id"] == "new_domain_burst" and a["client_ip"] == ipv6_client
            for a in db.list_alerts(status="open")
        )

        # Pushing unresolved IPv6 client to 30 clean parents -> worth_a_look, NOT suspicious
        lines_v6_more = [
            _query_line(4200 + i, ipv6_client, f"www.v6-site-{i:02d}.com")
            for i in range(12, 30)
        ]
        ingest_syslog_lines(db, _answered(lines_v6_more), timestamp=now_ts)
        v6_alerts = [
            a for a in db.list_alerts(status="open")
            if a["rule_id"] == "new_domain_burst" and a["client_ip"] == ipv6_client
        ]
        assert len(v6_alerts) == 1
        assert v6_alerts[0]["severity"] == "worth_a_look"

        # 3. Randomized-MAC client blasting 26 non-benign parents INCLUDING 2 risky domains -> escalates to suspicious!
        lines_rand_risky = [
            _query_line(4300 + i, "192.168.1.119", f"api.rand-app-{i:02d}.com")
            for i in range(24)
        ] + [
            _query_line(4390, "192.168.1.119", "c2-node.bad-panel-a.ru"),
            _query_line(4391, "192.168.1.119", "xk9p2m7q4w8z3v6b1n5c0r.dga-beacon.org"),
        ]
        ingest_syslog_lines(db, _answered(lines_rand_risky), timestamp=now_ts)
        b_alerts = [
            a for a in db.list_alerts(status="open")
            if a["rule_id"] == "new_domain_burst" and a["client_ip"] == "192.168.1.119"
        ]
        assert len(b_alerts) == 1
        assert b_alerts[0]["severity"] == "suspicious"
        assert b_alerts[0]["evidence"]["risky_parent_count"] >= 2

        # 4. Established device hitting 26 non-benign parents with 1 risky domain -> escalates to suspicious
        lines_est_risky = [
            _query_line(4400 + i, "192.168.1.20", f"www.est-site-{i:02d}.com")
            for i in range(25)
        ] + [
            _query_line(4490, "192.168.1.20", "dropper.bad-host.xyz"),
        ]
        ingest_syslog_lines(db, _answered(lines_est_risky), timestamp=now_ts)
        c_alerts = [
            a for a in db.list_alerts(status="open")
            if a["rule_id"] == "new_domain_burst" and a["client_ip"] == "192.168.1.20"
        ]
        assert len(c_alerts) == 1
        assert c_alerts[0]["severity"] == "suspicious"
        assert c_alerts[0]["evidence"]["lacks_baseline"] is False

        # 5. Established device hitting an extreme burst (52 distinct non-benign parents) -> escalates to suspicious
        lines_est_extreme = [
            _query_line(4500 + i, "192.168.1.15", f"node.scan-target-{i:02d}.org")
            for i in range(52)
        ]
        ingest_syslog_lines(db, _answered(lines_est_extreme), timestamp=now_ts)
        d_alerts = [
            a for a in db.list_alerts(status="open")
            if a["rule_id"] == "new_domain_burst" and a["client_ip"] == "192.168.1.15"
        ]
        assert len(d_alerts) == 1
        assert d_alerts[0]["severity"] == "suspicious"
    finally:
        db.close()


def test_new_domain_burst_respects_custom_app_settings_and_mutes(tmp_path: Path) -> None:
    db = WatchdogDB(tmp_path / "burst-settings.db")
    try:
        db.update_settings({"learning_mode_hours": 0})
        old_ts = (utc_now() - timedelta(hours=2)).isoformat()
        now_ts = utc_now().isoformat()
        db.upsert_device("54:e1:ad:42:10:01", "192.168.1.20", "workstation", "Lenovo", seen_at=old_ts)
        db.update_settings({"new_domain_burst_threshold": 4, "new_domain_burst_suspicious": 6})

        lines = [
            _query_line(5000 + i, "192.168.1.20", f"app.custom-site-{i:02d}.org")
            for i in range(4)
        ]
        ingest_syslog_lines(db, _answered(lines), timestamp=now_ts)
        alerts = [a for a in db.list_alerts(status="open") if a["rule_id"] == "new_domain_burst"]
        assert len(alerts) == 1
        assert alerts[0]["severity"] == "worth_a_look"

        # Mute rule suppresses new_domain_burst for a second device
        db.upsert_device("dc:a6:32:10:aa:fe", "192.168.1.15", "pi-node", "Raspberry Pi", seen_at=old_ts)
        db.create_mute_rule(rule_id="new_domain_burst", client_mac="dc:a6:32:10:aa:fe", reason="known scanner")
        lines_muted = [
            _query_line(5100 + i, "192.168.1.15", f"app.muted-site-{i:02d}.org")
            for i in range(8)
        ]
        ingest_syslog_lines(db, _answered(lines_muted), timestamp=now_ts)
        muted = [
            a for a in db.list_alerts(status="open")
            if a["rule_id"] == "new_domain_burst" and a["client_mac"] == "dc:a6:32:10:aa:fe"
        ]
        assert muted == []
    finally:
        db.close()


def test_rfc2606_invalid_probes_and_cloud_host_exemptions(tmp_path: Path) -> None:
    invalid_probe = "this-url-does-not-exist-5cb32ff0-2346-42f8-95d8-1bd27a2e2359.invalid"
    oai_host = "sdmntprwestus3x01.oaiusercontent.com"
    wix_host = "c9e4a7f2b1d80356e4a9c2f1b8d7-4f8a9c2e1b7d-site.wix-host.com"

    # RFC 2606 .invalid is treated as local/non-public (not substring-matched)
    assert is_local_or_reverse_domain(invalid_probe) is True
    assert is_local_or_reverse_domain("probe.invalid") is True
    assert is_local_or_reverse_domain("invalid.example.com") is False
    assert is_tunneling_parent_exempt(invalid_probe, invalid_probe) is True
    assert is_tunneling_parent_exempt("4a7f9c2e8b1d6f0a3c5e7b01.probe.invalid", "probe.invalid") is True

    invalid_assessment = assess_suspicious_domain(invalid_probe)
    assert invalid_assessment["should_alert"] is False
    assert invalid_assessment["is_local"] is True
    assert invalid_assessment["is_high_entropy"] is False

    # oaiusercontent.com and wix-host.com are recognized benign cloud parents
    for host in (oai_host, wix_host):
        assert is_benign_infra_domain(host) is True
        assessment = assess_suspicious_domain(host)
        assert assessment["should_alert"] is False
        assert assessment["is_benign_infra"] is True
        assert assessment["is_high_entropy"] is False

    # summarize_new_domain_burst ignores .invalid probes completely
    burst_summary = summarize_new_domain_burst(
        [
            f"this-url-does-not-exist-00000000-0000-4000-8000-0000000000{i:02x}.invalid"
            for i in range(20)
        ]
    )
    assert burst_summary["public_domain_count"] == 0
    assert burst_summary["unique_parents"] == []
    assert burst_summary["non_benign_parents"] == []

    # End-to-end ingest: .invalid probes never trigger suspicious_domain,
    # dns_tunneling, or new_domain_burst; oaiusercontent/wix-host never trigger
    # suspicious_domain.
    db = WatchdogDB(tmp_path / "issue-135.db")
    try:
        db.update_settings({"learning_mode_hours": 0})
        old_ts = (utc_now() - timedelta(hours=3)).isoformat()
        now_ts = utc_now().isoformat()
        db.upsert_device("54:e1:ad:42:10:01", "192.168.1.20", "workstation", "Lenovo", seen_at=old_ts)

        lines: list[str] = []
        qid = 6000
        # 18 distinct RFC 2606 .invalid probe domains (exceeds default new_domain_burst threshold)
        for i in range(18):
            qid += 1
            lines.append(
                _query_line(
                    qid,
                    "192.168.1.20",
                    f"this-url-does-not-exist-00000000-0000-4000-8000-0000000000{i:02x}.invalid",
                )
            )
        # 15 encoded subdomains under a single .invalid parent (exceeds dns_tunneling subdomain threshold)
        for i in range(15):
            qid += 1
            lines.append(
                _query_line(
                    qid,
                    "192.168.1.20",
                    f"4a7f9c2e8b1d6f0a3c5e7b{i:02x}.probe.invalid",
                )
            )
        # 25 TXT queries on .invalid (exceeds dns_tunneling TXT burst threshold)
        for _ in range(25):
            qid += 1
            lines.append(_query_line(qid, "192.168.1.20", "check.probe.invalid", qtype="TXT"))

        # High-entropy-looking subdomains under oaiusercontent.com and wix-host.com
        for host in (oai_host, wix_host):
            qid += 1
            lines.append(_query_line(qid, "192.168.1.20", host))

        ingest_syslog_lines(db, _answered(lines), timestamp=now_ts)
        open_alerts = db.list_alerts(status="open")
        relevant = [
            a
            for a in open_alerts
            if a["rule_id"] in {"suspicious_domain", "dns_tunneling", "new_domain_burst"}
        ]
        assert relevant == [], f"Unexpected alerts raised: {relevant}"
    finally:
        db.close()
