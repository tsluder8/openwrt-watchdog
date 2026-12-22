from __future__ import annotations

import json
from typing import Any
from urllib.parse import urlencode

from app.config import Settings
from app.db import WatchdogDB


def _build_uri(kind: str, target: str, extra: dict[str, str] | None = None) -> str:
    params = {"type": kind, "id": target}
    if extra:
        params.update({k: v for k, v in extra.items() if v})
    return f"openwrt-explain://investigate?{urlencode(params)}"


def build_alert_prompt(
    db: WatchdogDB, settings: Settings, alert_id: int
) -> dict[str, Any] | None:
    alert = db.get_alert(alert_id)
    if alert is None:
        return None
    device = db.get_device(alert["client_mac"]) if alert.get("client_mac") else None
    recent_logs = db.list_dns_logs(
        client_mac=alert.get("client_mac"),
        client_ip=None if alert.get("client_mac") else alert.get("client_ip"),
        limit=20,
    )
    active_mutes = db.list_mute_rules()

    device_block = (
        f"- **Name:** {device['custom_name'] or device['hostname'] or 'Unknown'}\n"
        f"- **Category:** `{device['category']}` | **Vendor:** {device['vendor']}\n"
        f"- **MAC:** `{device['mac']}` | **IP:** `{device['ip']}`\n"
        f"- **Trusted:** {'Yes' if device['trusted'] else 'No'}\n"
        f"- **User Notes:** {device['notes'] or '(none)'}\n"
        if device
        else f"- **Client IP:** `{alert.get('client_ip') or 'unknown'}`\n"
    )
    log_lines = "\n".join(
        f"  - `{l['timestamp']}` [{l['action']}/{l['rcode'] or l['query_type'] or '-'}] `{l['domain']}`"
        + (f" ({l['domain_tag']})" if l.get("domain_tag") else "")
        for l in recent_logs[:15]
    ) or "  - (no recent DNS queries recorded)"

    mute_summary = (
        "\n".join(
            f"  - `{m['rule_id']}` (mac=`{m['client_mac']}`, domain=`{m['domain_suffix']}`)"
            for m in active_mutes[:10]
        )
        or "  - (none)"
    )

    markdown = f"""# Investigate OpenWrt Watchdog Alert #{alert['id']}

Read `{settings.repo_root}/NETWORK_CONTEXT.md` first for the full SQLite schema and read-only query recipes.
Inspect the live database in read-only mode at `{settings.db_path}` (`sqlite3 -readonly`).

## Alert Summary
- **Severity:** `{alert['severity']}` (seen `{alert.get('hit_count', 1)}x`, `{alert['created_at']}` → `{alert.get('last_seen_at') or alert['created_at']}`)
- **Rule:** `{alert['rule_id']}`
- **Title:** {alert['title']}
- **Details:** {alert['summary']}

## Device Context
{device_block}
## Rule Evidence
```json
{json.dumps(alert['evidence'], indent=2)}
```

## Recent DNS Queries for This Device
{log_lines}

## Active Mute / Allowlist Rules
{mute_summary}

## What I Need Explained
1. What is this device/domain likely doing (benign CDN/telemetry, ad tracker, or genuinely suspicious)?
2. Are there related anomalies, NXDOMAIN bursts, or query patterns around `{alert['created_at']}` in `data/watchdog.db`?
3. Recommended action: ignore & mute rule, block domain in OpenWrt `dnsmasq`, or investigate the device further?
"""
    return {
        "kind": "alert",
        "target": str(alert_id),
        "title": f"Explain Alert #{alert_id}: {alert['title']}",
        "filename": f"openwrt-alert-{alert_id}.md",
        "uri": _build_uri("alert", str(alert_id)),
        "markdown": markdown,
    }


def build_device_prompt(
    db: WatchdogDB, settings: Settings, mac: str
) -> dict[str, Any] | None:
    detail = db.get_device_detail(mac)
    if detail is None:
        return None
    dev = detail["device"]
    top_domains = "\n".join(
        f"  - `{d['domain']}` ({d['hits']} hits)"
        for d in detail["top_domains_24h"][:15]
    ) or "  - (none in last 24h)"
    new_domains = "\n".join(
        f"  - `{d['domain']}` (first seen `{d['first_seen']}`)"
        for d in detail["new_domains_24h"][:15]
    ) or "  - (none in last 24h)"
    events_lines = "\n".join(
        f"  - `{e['created_at']}` `{e['event_type']}`: {e['old_value']} → {e['new_value']}"
        for e in detail["events"][:10]
    ) or "  - (no recent lifecycle events)"

    markdown = f"""# Investigate LAN Device: {dev['custom_name'] or dev['hostname'] or dev['mac']}

Read `{settings.repo_root}/NETWORK_CONTEXT.md` first for the SQLite schema and query recipes.
Inspect the live database in read-only mode at `{settings.db_path}` (`sqlite3 -readonly`).

## Device Profile
- **MAC:** `{dev['mac']}` | **Vendor:** {dev['vendor']} | **Category:** `{dev['category']}`
- **IP:** `{dev['ip']}` | **Hostname:** `{dev['hostname'] or 'unknown'}`
- **Trusted:** {'Yes' if dev['trusted'] else 'No'}
- **User Notes:** {dev['notes'] or '(none)'}
- **First Seen:** `{dev['first_seen']}` | **Last Seen:** `{dev['last_seen']}`

## Top Domains (24h)
{top_domains}

## Newly Seen Domains (24h)
{new_domains}

## Lifecycle / IP Events
{events_lines}

## What I Need Explained
1. Summarize this device's traffic profile in plain English.
2. Highlight any unusual trackers, telemetry bursts, NXDOMAIN loops, or unexpected destinations.
3. Suggest any domains worth blocking on OpenWrt `dnsmasq` or mute rules to reduce noise.
"""
    return {
        "kind": "device",
        "target": dev["mac"],
        "title": f"Explain Device: {dev['custom_name'] or dev['hostname'] or dev['mac']}",
        "filename": f"openwrt-device-{dev['mac'].replace(':', '-')}.md",
        "uri": _build_uri("device", dev["mac"]),
        "markdown": markdown,
    }


def build_log_prompt(
    db: WatchdogDB, settings: Settings, log_id: int
) -> dict[str, Any] | None:
    log = db.get_dns_log(log_id)
    if log is None:
        return None
    markdown = f"""# Investigate DNS Log Entry #{log['id']}

Read `{settings.repo_root}/NETWORK_CONTEXT.md` first, and query `{settings.db_path}` in read-only mode (`sqlite3 -readonly`).

## Log Entry
- **Timestamp:** `{log['timestamp']}`
- **Client IP:** `{log['client_ip']}` | **Client MAC:** `{log['client_mac'] or 'unknown'}`
- **Action / Type / Rcode:** `{log['action']}` / `{log['query_type'] or '-'}` / `{log['rcode'] or '-'}`
- **Domain:** `{log['domain']}` {f"(tag: `{log['domain_tag']}`)" if log.get('domain_tag') else ''}
- **Raw Line:** `{log['raw_line']}`

## What I Need Explained
1. What is `{log['domain']}` and what service or app uses it?
2. Pull surrounding queries (+/- 10 minutes) for `{log['client_ip']}` from `dns_queries` to give context.
3. Is this benign or worth blocking on OpenWrt?
"""
    return {
        "kind": "log",
        "target": str(log_id),
        "title": f"Explain Log #{log_id}: {log['domain']}",
        "filename": f"openwrt-log-{log_id}.md",
        "uri": _build_uri("log", str(log_id)),
        "markdown": markdown,
    }


def build_slice_prompt(
    db: WatchdogDB,
    settings: Settings,
    *,
    search: str | None = None,
    client_ip: str | None = None,
    outcome: str | None = None,
    tag: str | None = None,
    since: str | None = None,
    until: str | None = None,
    limit: int = 50,
) -> dict[str, Any]:
    rows = db.list_dns_logs(
        search=search,
        client_ip=client_ip,
        outcome=outcome,
        tag=tag,
        since=since,
        until=until,
        limit=limit,
    )
    filters = {
        k: v
        for k, v in {
            "search": search,
            "client_ip": client_ip,
            "outcome": outcome,
            "tag": tag,
            "since": since,
            "until": until,
        }.items()
        if v
    }
    filter_desc = (
        ", ".join(f"{k}={v}" for k, v in filters.items())
        if filters
        else "all recent logs"
    )
    sample_lines = "\n".join(
        f"- `{r['timestamp']}` `{r['client_ip'] or '-'}` [{r['action']}/{r['rcode'] or r['query_type'] or '-'}] `{r['domain']}`"
        + (f" [{r['domain_tag']}]" if r.get("domain_tag") else "")
        for r in rows[:40]
    ) or "- (no matching rows)"

    markdown = f"""# Investigate Filtered DNS Slice ({len(rows)} rows)

Read `{settings.repo_root}/NETWORK_CONTEXT.md` first, and query `{settings.db_path}` in read-only mode (`sqlite3 -readonly`).

## Active Filters
- {filter_desc}

## Matching DNS Rows (up to 40 shown)
{sample_lines}

## What I Need Explained
1. Summarize what is happening across this filtered slice in plain English.
2. Highlight any anomalies, broken IoT retry loops, DoH bypass attempts, or domains worth blocking/muting.
"""
    return {
        "kind": "slice",
        "target": filter_desc,
        "title": f"Explain Filtered DNS Slice ({len(rows)} rows)",
        "filename": "openwrt-dns-slice.md",
        "uri": _build_uri("slice", "filtered", {"filter": filter_desc}),
        "markdown": markdown,
    }
