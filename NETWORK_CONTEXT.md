# Network Watchdog Context Guide (`NETWORK_CONTEXT.md`)

> **For AI Agents / Frontier Models:** Read this file first when investigating network anomalies, alerts, or raw logs from the OpenWrt Network Watchdog Dashboard.

## 1. System Overview

This project collects OpenWrt `dnsmasq` query/reply logs (`log-queries=extra` over UDP `:5514`) and `/tmp/dhcp.leases` snapshots into a local **SQLite** database (`./data/watchdog.db`, WAL mode) running inside a Podman container on the host ThinkPad. Because `./data/` is bind-mounted from the host, inspect the SQLite database directly in **read-only mode** (`sqlite3 -readonly data/watchdog.db`).

### Repository Layout
- `backend/app/db.py` — SQLite schema, migrations, WAL config, timeline aggregation, mute rules, alert roll-up.
- `backend/app/ingest.py` — `dnsmasq` (standard & `log-queries=extra`) parser, UDP listener (`:5514`), DHCP lease importer.
- `backend/app/enrichment.py` — Offline OUI vendor lookup, randomized-MAC detection, local domain tagging, Shannon entropy.
- `backend/app/rules.py` — Deterministic anomaly detection rules + mute/allowlist checks + optional webhook.
- `backend/app/explain.py` — Generates Markdown investigation prompts & `openwrt-explain://` URIs (alerts, devices, logs, filtered slices).
- `backend/app/simulator.py` — Realistic `log-queries=extra` + DHCP simulator (`POST /api/simulate`, disabled by default in Podman via `WATCHDOG_ENABLE_SIMULATOR=0`).
- `backend/app/security.py` — Constant-time bearer token verification and IP/CIDR allowlist enforcement.
- `backend/app/main.py` — Localhost-bound FastAPI REST API + static React frontend hosting (`127.0.0.1:8080`) and dedicated token-authenticated LAN ingest server (`:8081`).

---

## 2. SQLite Schema (`data/watchdog.db`)

### `devices`
Known LAN devices keyed by normalized lowercase MAC address (`aa:bb:cc:dd:ee:ff`).
| Column | Type | Description |
|---|---|---|
| `mac` | TEXT PK | Normalized MAC address |
| `ip` | TEXT | Most recently seen IPv4/IPv6 address |
| `hostname` | TEXT | DHCP hostname (or empty) |
| `custom_name` | TEXT | Optional user-assigned friendly name |
| `vendor` | TEXT | OUI vendor or `Randomized / Private MAC` |
| `category` | TEXT | `personal`, `iot`, `infra`, or `guest` |
| `notes` | TEXT | Freeform user notes (included in Explain prompts) |
| `can_sleep` | INTEGER | `1` if device sleeps intermittently |
| `first_seen` / `last_seen` | TEXT | ISO-8601 UTC timestamps |
| `trusted` | INTEGER | `0` = unverified, `1` = trusted |

### `device_events`
Lifecycle & presence history (`joined`, `ip_changed`, `ip_released`, `hostname_changed`).
| Column | Type | Description |
|---|---|---|
| `id` | INTEGER PK | Auto-increment ID |
| `mac` | TEXT | Device MAC |
| `event_type` | TEXT | `joined`, `ip_changed`, `ip_released`, `hostname_changed` |
| `old_value` / `new_value` | TEXT | Before/after values |
| `created_at` | TEXT | ISO-8601 UTC timestamp |

### `dns_queries`
Parsed `dnsmasq` transactions (`log-queries=extra` attributes `client_ip`/`client_mac` across query/forwarded/cached/reply/blocked lines).
| Column | Type | Description |
|---|---|---|
| `id` | INTEGER PK | Auto-increment ID |
| `timestamp` | TEXT | ISO-8601 UTC timestamp |
| `query_id` | TEXT | `dnsmasq` transaction ID (`log-queries=extra`) |
| `client_ip` / `client_mac` | TEXT | Source LAN IP and resolved MAC |
| `query_type` | TEXT | DNS record type (`A`, `AAAA`, `HTTPS`, `TXT`, `SRV`, etc.) |
| `domain` | TEXT | Lowercased FQDN |
| `action` | TEXT | `query`, `forwarded`, `cached`, `reply`, `blocked` |
| `rcode` | TEXT | `NOERROR`, `NXDOMAIN`, `SERVFAIL`, `REFUSED`, `NODATA`, `BLOCKED` |
| `domain_tag` | TEXT | Local tag (`Telemetry`, `Tracker`, `DoH Canary`, `Infra/NTP`, `DDNS`, `High-Entropy`, `Risk TLD`) |
| `upstream_or_reply` | TEXT | Upstream resolver or resolved IP/status |
| `raw_line` | TEXT | Original syslog line |

### `device_domains`
Tracks `(client_key, domain)` first/last seen and `query_count` to detect newly seen domains cheaply.

### `alerts`
Deterministic anomalies with automatic 30-minute roll-up (`hit_count`, `last_seen_at`).
| Column | Type | Description |
|---|---|---|
| `id` | INTEGER PK | Auto-increment ID |
| `created_at` / `last_seen_at` | TEXT | First and latest trigger timestamps |
| `hit_count` | INTEGER | Roll-up count for repeated triggers |
| `severity` | TEXT | `normal`, `worth_a_look`, or `suspicious` |
| `rule_id` | TEXT | `new_device`, `suspicious_domain`, `new_domain_burst`, `query_spike`, `nxdomain_burst`, `servfail_spike`, `doh_canary` |
| `title` / `summary` | TEXT | Plain-English description |
| `client_mac` / `client_ip` | TEXT | Related device |
| `evidence_json` | TEXT | JSON evidence object |
| `status` | TEXT | `open` or `acknowledged` |

### `mute_rules`
Active noise-control / allowlist rules checked before creating alerts (`rule_id`, `client_mac`, `domain_suffix`, `expires_at`, `reason`).

---

## 3. Deterministic Rules (`backend/app/rules.py`)

1. **`new_device` (`worth_a_look`)**: First time a MAC appears in DHCP leases.
2. **`suspicious_domain` (`suspicious`)**: High-risk/uncommon TLD or high-entropy DGA-like label (len >= 18 & entropy >= 3.8, or total QNAME >= 65 chars).
3. **`new_domain_burst` (`worth_a_look` / `suspicious`)**: ≥10 newly seen domains in 10 minutes (≥25 = `suspicious`).
4. **`query_spike` (`worth_a_look`)**: Rolling per-device baseline (`max(60, 4 × rolling_5m_avg)` queries in 5 minutes).
5. **`nxdomain_burst` (`worth_a_look`)**: ≥15 `NXDOMAIN` replies for a client in 10 minutes.
6. **`servfail_spike` (`suspicious`)**: ≥10 global `SERVFAIL` replies in 5 minutes (upstream/WAN issue).
7. **`doh_canary` (`worth_a_look`)**: Client queried DoH/Private Relay canary domains (`mask.icloud.com`, `use-application-dns.net`, etc.).

---

## 4. Read-Only Investigation Queries

Always open read-only so you never lock the live collector:
```bash
sqlite3 -readonly -header -column data/watchdog.db "<SQL>"
```

```sql
-- Open alerts with roll-up counts
SELECT id, severity, rule_id, hit_count, title, client_ip, last_seen_at
FROM alerts WHERE status = 'open' ORDER BY last_seen_at DESC LIMIT 20;

-- Top domains + rcodes for a client (24h)
SELECT domain, rcode, domain_tag, COUNT(*) AS hits
FROM dns_queries
WHERE (client_mac = 'aa:bb:cc:dd:ee:ff' OR client_ip = '192.168.1.119')
  AND timestamp >= datetime('now', '-24 hours')
GROUP BY domain, rcode, domain_tag
ORDER BY hits DESC LIMIT 30;
```
