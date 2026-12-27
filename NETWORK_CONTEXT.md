# Network Watchdog Context Guide (`NETWORK_CONTEXT.md`)

> **For AI Agents / Frontier Models:** Read this file first when investigating network anomalies, alerts, or raw logs from the OpenWrt Network Watchdog Dashboard.

## 1. System Overview

This project collects OpenWrt `dnsmasq` query/reply logs (`log-queries=extra`) and `hostapd` Wi-Fi events over HTTPS (`:8443`), or over UDP syslog (`:5514`) in plain mode, `/tmp/dhcp.leases` snapshots (`/api/ingest/leases`), passive router/Wi-Fi/WireGuard/ARP/IPv6 telemetry (`/api/ingest/telemetry`), and host-side TCP WAN latency probes into a local **SQLite** database (`./data/watchdog.db`, WAL mode) running inside a Podman container on the host ThinkPad. Because `./data/` is bind-mounted from the host, inspect the SQLite database directly in **read-only mode** (`sqlite3 -readonly data/watchdog.db`).

### Repository Layout
- `backend/app/db/` — Modular SQLite repository package assembling `WatchdogDB` (re-exporting `WatchdogDB`, `SCHEMA_SQL`, `DEFAULT_APP_SETTINGS`, and time helpers from `app.db` for backwards compatibility):
  - `backend/app/db/__init__.py` — Assembles `WatchdogDB` from domain mixins and re-exports public constants/helpers.
  - `backend/app/db/connection.py` — Primary read-write SQLite connection (`WAL` mode) and per-thread read-only connection pool.
  - `backend/app/db/schema.py` — `SCHEMA_SQL`, defaults (`DEFAULT_APP_SETTINGS`), time helpers, and backwards-compatible migrations.
  - `backend/app/db/devices.py` — Device inventory, DHCP/neighbor/wired-port/switch detection, device events, and detail queries.
  - `backend/app/db/dns.py` — DNS query inserts, correlated/paged logs, timeline, overview, analytics, and `query_spike_baselines` persistence.
  - `backend/app/db/dns_hours.py` — Hourly DNS counts for the timeline and analytics: counting in the background, and reading them together with single rows.
  - `backend/app/db/alerts.py` — Alert roll-up/triage, mute rules, `app_settings`, learning mode, and Web Push subscriptions.
  - `backend/app/db/telemetry.py` — Composes `TelemetryMixin` from focused domain repository mixins: `router_snapshots.py` (router snapshots, Ethernet ports, interfaces), `wifi.py` (Wi-Fi clients/radios/events), `wifi_roaming.py` (roaming transitions & per-client RSSI history), `wireguard.py` (WireGuard peers & delta/daily series), and `wan_probes.py` (WAN probes/outages & service checks).
  - `backend/app/db/sessions.py` — Stored "stay signed in" dashboard sessions (hashes only).
  - `backend/app/db/log_batches.py` — Received ranges and gaps of numbered router log entries (`log_sources`, `log_gaps`).
  - `backend/app/db/maintenance.py` — Retention pruning in short transactions, stale alert auto-expiry, WAL `TRUNCATE` checkpoint, conditional `VACUUM` (only up to 128 MiB of data), and the one-time `rcode` index upgrade.
- `backend/app/baselines.py` — Pure-Python `math` 168 hour-of-week `log1p(x)` baseline engine (`SlotStats`, `ClientBaseline`, `QuerySpikeBaselineStore`) with exact Welford warmup transitioning to slow EWMA, collector-offline gap immunity, and periodic/batched SQLite flushing.
- `backend/app/ingest/` — Modular ingestion package (re-exporting all public symbols from `app.ingest`): `common.py` (shared helpers/regexes), `syslog.py` (`dnsmasq` standard & `log-queries=extra` and `hostapd` syslog parsers & storage), `leases.py` (DHCP lease importer), `network.py` (ARP/NDP/odhcpd/FDB/Ethernet/WireGuard parsers), `wifi.py` (wireless radio & station parsers), `telemetry.py` (passive OpenWrt router telemetry importer), and `udp.py` (`CollectorStats` & `SyslogUDPProtocol` listener on `:5514`).
- `backend/app/oui_data.py` — Offline IEEE OUI vendor prefix table (zero external dependencies).
- `backend/app/enrichment.py` — Offline OUI vendor lookup, randomized-MAC detection, default device category inference, local domain tagging/threat heuristics, Shannon entropy, CDN/reverse-DNS high-entropy exemptions, and host-side WAN IPv4 exposure classification (`public`, `cgnat`, `private`, `unknown`).
- `backend/app/doh.py` — Validates the `https-dns-proxy` listener map, names DoH upstreams (`127.0.0.1#5053` → `Cloudflare`, `doh`), and classifies recent forwarded queries for `dns_encryption`.
- `backend/app/domain_heuristics.py` — Pure, zero-dependency benign cloud/CDN/streaming/OS/ad-tech parent suffix tables, local/reverse-DNS/RFC 2606 filters (`.lan`, `.local`, `.arpa`, `.invalid`), token-level DGA/entropy inspection, DNS tunneling label-encoding checks, and parent-domain burst deduplication helpers.
- `backend/app/wan_probe.py` — Zero-router-load ThinkPad-side TCP connect WAN latency/reachability probe and `WanOutageTracker` discrete outage episode state machine (no raw ICMP sockets; compatible with rootless Podman `--cap-drop=ALL`).
- `backend/app/service_checks.py` — Opt-in, display-only HTTPS reachability checks for popular services (`WATCHDOG_ENABLE_SERVICE_CHECKS`), with their own table, loop, and sleep/resume handling. Connects only to validated public addresses.
- `backend/app/rules.py` — 14 deterministic anomaly & health detection rules + `app_settings` threshold loading + mute/allowlist checks + global/per-category/per-rule webhook notification levels (`none`, `urgent`, `all`) + optional multi-format async webhooks (`generic`, `ntfy`, `discord`, `slack`) + opt-in native Web Push dispatch.
- `backend/app/webpush.py` — Native Web Push (RFC 8291 `aes128gcm` + RFC 8292 VAPID ES256) keypair persistence (`data/.vapid_keys.json`, mode `0600`), alert `tag` deduplication, push notification severity filtering (`push_notify_level`), and automatic HTTP `404`/`410` subscription cleanup.
- `backend/app/explain.py` — Generates Markdown investigation prompts & `openwrt-explain://` URIs (alerts, devices, logs, filtered slices).
- `backend/app/mcp.py` — Opt-in, disabled-by-default read-only MCP JSON-RPC 2.0 / Streamable HTTP endpoint (`/mcp`) with dedicated `WATCHDOG_MCP_TOKEN` bearer auth (rejecting cookies and admin/ingest tokens), per-IP rate limiting, structured audit logging (`app.mcp.audit`), and `<untrusted_network_data>` sanitization across 8 read-only tools (`overview`, `list_alerts`, `list_devices`, `get_device_detail`, `dns_analytics`, `query_dns_logs`, `router_status`, `wan_probes`).
- `backend/app/simulator.py` — Realistic `log-queries=extra` + DHCP + router/Wi-Fi telemetry simulator (`POST /api/simulate`, disabled by default in Podman via `WATCHDOG_ENABLE_SIMULATOR=0`).
- `backend/app/security.py` — Constant-time bearer token verification, dashboard sessions (`AdminSessionStore`), Origin/Fetch Metadata CSRF checks, one-time Explain nonces, and IP/CIDR allowlist enforcement.
- `backend/app/pairing.py` — One-time codes that sign in another device (`/api/auth/pairing`). In memory only, as hashes, so no table holds them.
- `backend/app/sse.py` — Thread-safe bounded Server-Sent Events hub (`SSEHub`, `GET /api/stream`, default `WATCHDOG_MAX_SSE_CLIENTS=16`, HTTP `503` when full, 30s `:hb` heartbeats, HTTP/2-safe `Cache-Control: no-cache` + `X-Accel-Buffering: no`) emitting coarse, coalesced invalidation events (`alert`, `telemetry`, `leases`) so the React dashboard refreshes only affected slices without polling or streaming raw DNS lines.
- `backend/app/main.py` — App factories (`create_app`, `create_ingest_app`), middleware, lifespan/background loops, static React frontend hosting (`127.0.0.1:8080`), and dedicated token-authenticated LAN ingest server (`:8081`, and over HTTPS on `:8443`).
- `backend/app/routes/` — Focused FastAPI `APIRouter` modules mounted by `create_app()` and `create_ingest_app()`: `deps.py` (shared request models & helpers), `auth.py` (sign-in, sessions, pairing), `dns.py` (overview, DNS logs, timeline, analytics, export), `devices.py` (devices, events, detail), `router.py` (router status, Wi-Fi, WireGuard, WAN, log uploads), `alerts.py` (alerts, triage, mute rules, Explain), `settings.py` (settings, webhooks, Web Push, SSE `/api/stream`), and `ingest.py` (`/api/ingest/*` routers).
- `backend/app/ingest_http.py` — Shared router for `/api/ingest/*`: checks source IP and token before reading the body, then limits its size and read time.
- `backend/app/log_batches.py` — `POST /api/ingest/logs`: numbered log entries in batches, each stored once, with clock correction. **Its docstring is the format reference for the router script.**
- `backend/app/upload_ports.py` — Which upload ports (`http` `:8081`, `https` `:8443`, `udp` `:5514`) are used and by whom, and rejected messages by port and reason. In memory only, reset when Watchdog starts, and never logged per message. Served as `ports` in `GET /api/logs/uploads`; `/api/health` only has `plain_ingest_enabled` and `syslog_dropped_datagrams`. Also reads the saved `WATCHDOG_PLAIN_INGEST` choice (`data/.plain_ingest`): `0` closes `:8081` and `:5514`.
- `backend/app/tls.py` — Self-signed ECDSA P-256 certificate for `openwrt-watchdog.internal` (`data/ingest-tls.key`, mode `0600`, and `data/ingest-tls.crt`), and the HTTPS listener (`WATCHDOG_INGEST_TLS_PORT`) that serves the same ingest app with handshake and connection limits. Never replaces existing files; on any problem only this port stays off (`ingest_tls_status` in `/api/health`). The router uses it only with `WATCHDOG_INGEST_MODE=encrypted` (opt-in); otherwise its data arrives on `:8081` and `:5514`.

---

## 2. SQLite Schema (`data/watchdog.db`)

### `devices`
Known LAN devices keyed by normalized lowercase MAC address (`aa:bb:cc:dd:ee:ff`).
| Column | Type | Description |
|---|---|---|
| `mac` | TEXT PK | Normalized MAC address |
| `ip` | TEXT | Primary IPv4 address for display: the leased one while the lease is valid (or empty if released/IPv6-only). See `device_addresses` for all of them |
| `hostname` | TEXT | DHCP / `odhcpd` hostname (or empty) |
| `custom_name` | TEXT | Optional user-assigned friendly name |
| `vendor` | TEXT | OUI vendor (`oui_data.py`) or `Randomized / Private MAC` |
| `category` | TEXT | `personal`, `iot`, `infra`, or `guest` |
| `notes` | TEXT | Freeform user notes (included in Explain prompts) |
| `can_sleep` | INTEGER | `1` if device sleeps intermittently |
| `first_seen` / `last_seen` | TEXT | ISO-8601 UTC timestamps |
| `trusted` | INTEGER | `0` = unverified, `1` = trusted |
| `lease_expires_at` | TEXT | ISO-8601 UTC DHCP lease expiry, `infinite`, or empty |
| `ipv6` | TEXT | One current IPv6 address for display (prefers global/ULA over `fe80::`). Devices use many at once; never match on this column alone, use `device_addresses` |
| `wifi_iface` | TEXT | Associated OpenWrt wireless interface (e.g., `phy0-ap0`, `wlan0`) |
| `wifi_ssid` | TEXT | Connected Wi-Fi SSID |
| `wifi_signal` | INTEGER | Latest Wi-Fi signal strength in dBm (nullable) |
| `wired_port` | TEXT | Physical wired bridge port learned passively from `bridge fdb show` / `brctl showmacs` (e.g., `lan1`, `lan2`, `eth0`); empty when associated via Wi-Fi or unobserved. API responses (`/api/devices`, `/api/devices/{mac}`) also compute `wired_port_device_count` and `wired_port_is_switch` (`true` when > 1 known non-Wi-Fi MAC shares one physical wired port, indicating an unmanaged switch) |
| `last_neighbor_at` | TEXT | ISO-8601 UTC timestamp when last seen in ARP/NDP (`ip neigh`) |
| `discovery_source` | TEXT | Primary discovery source (`dhcp`, `arp`, `ndp`, `odhcpd`, `wifi`) |

### `device_addresses`
Every IPv4/IPv6 address a device has been seen using, from DHCP leases, `ip neigh`, and `odhcpd` (pruned by `WATCHDOG_RETENTION_DAYS`). Used to resolve `client_ip` to `client_mac` at ingest, because devices hold several addresses at once and rotate IPv6 privacy addresses.
| Column | Type | Description |
|---|---|---|
| `address` | TEXT PK | Address in canonical form (lowercase, compressed IPv6) |
| `mac` | TEXT | Device holding the address |
| `first_seen` / `last_seen` | TEXT | ISO-8601 UTC; `first_seen` restarts when the address moves to another device |
| `backfilled` | INTEGER | `1` once activity logged before the address was learned has been handled |

- When an address is first learned, unattributed `dns_queries`, `device_domains`, and `alerts` under it move to the device (IPv4: last 24 hours only, since DHCP reuses addresses). Open alerts the device's own mute rules cover are acknowledged. If the history moved is over an hour old, the device's query baseline is rebuilt.
- An address that moves to another device takes no history with it. A `STALE` neighbor entry cannot take an address its current holder used in the last 15 minutes.
- IPv4 addresses not seen for 24 hours stop resolving through this table (`devices.ip` still applies).
- The router's own lookups (`127.0.0.1`, `::1`) stay unattributed.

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
| `client_ip` / `client_mac` | TEXT | Source LAN IP and MAC resolved through `device_addresses` (NULL if unknown) |
| `query_type` | TEXT | DNS record type (`A`, `AAAA`, `HTTPS`, `TXT`, `SRV`, etc.) |
| `domain` | TEXT | Lowercased FQDN |
| `action` | TEXT | `query`, `forwarded`, `cached`, `reply`, `blocked` |
| `rcode` | TEXT | `NOERROR`, `NXDOMAIN`, `SERVFAIL`, `REFUSED`, `NODATA`, `BLOCKED`, `LOCAL_NXDOMAIN` (unknown LAN name or private reverse lookup answered locally by `dnsmasq`; `action = 'reply'`, excluded from blocked/error stats, `nxdomain_burst`, and `query_spike`). For a private reverse lookup, `domain` is the `.arpa` name that was asked, while the original line has the address `dnsmasq` logs; older rows have the address in `domain` too. Rows ingested before this value existed are stored as `blocked`/`BLOCKED`. |
| `domain_tag` | TEXT | Local tag (`Telemetry`, `Tracker`, `DoH Canary`, `Infra/NTP`, `DDNS`, `High-Entropy`, `Risk TLD`, `Local Threat`) |
| `upstream_or_reply` | TEXT | Upstream resolver (`action = 'forwarded'`) or resolved IP/status. Always the raw `dnsmasq` value: `127.0.0.1#5053` is a local listener such as `https-dns-proxy` on port 5053. The API, MCP tools, and Explain look up names at read time from the latest non-empty `router_snapshots.doh_listeners_json`, adding `upstream_provider` (e.g. `Cloudflare`) and `upstream_transport` (`doh`, `plain` for a public resolver IP, or `null` when unknown). Remapping a port therefore relabels its older rows. |
| `raw_line` | TEXT | Empty in rows stored by versions after 0.8.0: the original line is in `dns_raw_lines`. Rows from 0.8.0 or older keep theirs here until retention deletes them |

`idx_dns_queries_rcode_lookup` covers only `BLOCKED`, `LOCAL_NXDOMAIN`, `NXDOMAIN`, and `SERVFAIL`. SQLite uses it only if the query repeats its condition: `rcode = 'NXDOMAIN' AND rcode IN ('BLOCKED', 'LOCAL_NXDOMAIN', 'NXDOMAIN', 'SERVFAIL')`. It replaces `idx_dns_queries_rcode` from 0.8.0 and older, which held every row. After an upgrade, the change runs once in the background.

### `dns_raw_lines`
The original syslog line of recent `dns_queries` rows, kept for 24 hours. `prune_old_records()` deletes older ones when it runs (at startup and every 6 hours), so a line can stay up to 6 hours longer. This also happens with `WATCHDOG_RETENTION_DAYS=0`, which keeps everything else.
| Column | Type | Description |
|---|---|---|
| `id` | INTEGER PK | `dns_queries.id` |
| `raw_line` | TEXT | Original syslog line. Lines from UDP start with a priority, time, and sometimes a hostname (`<30>Dec 21 23:49:30 `). Lines received in a log batch start with the program name (`dnsmasq[1]: `) |

- The API, MCP tools, and JSON export return it as `raw_line`, or `""` once it is gone. In SQL, use `LEFT JOIN dns_raw_lines r ON r.id = q.id` and `COALESCE(NULLIF(q.raw_line, ''), r.raw_line, '')`, which also covers rows from 0.8.0 or older.
- Search covers the domain, client IP, and `upstream_or_reply` of every row, and the original line while it exists.
- A `suspicious_domain` alert keeps its own copy of the line in `evidence_json`.

### `dns_counted_hours` and the hourly DNS counts
Once an hour of `dns_queries` is over, a background task counts it, about two minutes later. After an upgrade, it also counts the existing history, newest hours first. The analytics and timeline add up these counts and read single rows only for the rest: the partial hours at both ends of the range, hours that are not counted, and the minutes in which a timeline bucket starts.

| Table | One row per | Columns |
|---|---|---|
| `dns_counted_hours` | hour | `hour` (the first 13 characters of `timestamp`, e.g. `2026-01-31T09`), `until` (the next hour), `state` |
| `dns_minute_counts` | `hour`, `minute` (the first 16 characters of `timestamp`) | `total`, `queries`, `forwarded`, `cached`, `blocked`, `errors`. As in the timeline, a row is an error (`NXDOMAIN`, `SERVFAIL`, `REFUSED`), or else blocked, or else cached or forwarded. `queries` is separate |
| `dns_hourly_domains` | `hour`, `domain`, `domain_tag` | `total`, `queries` (`action = 'query'`), `blocked` (`action = 'blocked'` or `rcode = 'BLOCKED'`), `nxdomain` |
| `dns_hourly_clients` | `hour`, `client_mac`, `client_ip`, `query_type` | `total`, `queries` |
| `dns_hourly_upstreams` | `hour`, `upstream` | `forwarded` |

- **Only use counts of hours whose `state` is `complete`:** always join `dns_counted_hours`, as in the example in section 6. Without that mark, a count can be old, partial, or missing. `counting` means that the task has not finished. `odd` means that the hour has a timestamp SQLite cannot read, or one that is not UTC, so its rows are always read.
- **Do not use them** for the current hour, for part of an hour, or for anything they do not hold: single lookups, other `rcode` values, which client asked for which domain, or latency. An hour without a mark may still have rows, so read `dns_queries` for it.
- **Changes clear the mark:** triggers on `dns_queries` delete it in the same transaction as any insert, delete, or change of a counted column. The task then counts the hour again within about a minute. The triggers are stored in the file, so they also run for version 0.8.0 and for manual edits. Never drop them.
- Retention deletes the counts of an hour together with its rows: the mark goes with the first row, the counts after the last. With `WATCHDOG_RETENTION_DAYS=0`, both stay.

### `device_domains`
Tracks `(client_key, domain)` first/last seen and `query_count` to detect newly seen domains and subdomain fanout cheaply.

### `alerts`
Deterministic anomalies with configurable open-alert roll-up (`alert_rollup_window_hours`, default **24 hours**, tracking `hit_count` and `last_seen_at`) and automatic expiry of stale low-severity alerts (`alert_auto_expire_hours`, default **24 hours**, transitioning open `normal` and `worth_a_look` alerts older than the cutoff to `acknowledged` during `prune_old_records()` while keeping `suspicious` alerts open for review). `/api/overview` returns both total open counts (`open_alerts`, `suspicious_open`, `worth_a_look_open`) and recently active open counts within the 6-hour live window (`recent_suspicious_open`, `recent_worth_a_look_open`, `recent_infra_suspicious_open`, `active_alert_window_hours = 6`), where infrastructure rules are `wan_down`, `router_high_temp`, `router_high_memory`, and `servfail_spike`.
| Column | Type | Description |
|---|---|---|
| `id` | INTEGER PK | Auto-increment ID |
| `created_at` / `last_seen_at` | TEXT | First and latest trigger timestamps |
| `hit_count` | INTEGER | Roll-up count for repeated triggers |
| `severity` | TEXT | `normal`, `worth_a_look`, or `suspicious` |
| `rule_id` | TEXT | `new_device`, `suspicious_domain`, `new_domain_burst`, `query_spike`, `nxdomain_burst`, `servfail_spike`, `doh_canary`, `dns_tunneling`, `wifi_auth_failure_burst`, `wan_down`, `router_high_temp`, `router_high_memory`, `openwrt_update`, `weak_wifi_signal` |
| `title` / `summary` | TEXT | Plain-English description |
| `client_mac` / `client_ip` | TEXT | Related device |
| `evidence_json` | TEXT | JSON evidence object |
| `status` | TEXT | `open` or `acknowledged` |

### `mute_rules`
Active noise-control / allowlist rules checked before creating alerts (`rule_id`, `client_mac`, `domain_suffix`, `expires_at`, `reason`).

### `router_snapshots`
Periodic passive OpenWrt health and WAN snapshots ingested via `POST /api/ingest/telemetry` (pruned by `WATCHDOG_RETENTION_DAYS`).
| Column | Type | Description |
|---|---|---|
| `id` | INTEGER PK | Auto-increment ID |
| `timestamp` | TEXT | ISO-8601 UTC snapshot timestamp |
| `router_name` | TEXT | OpenWrt system hostname |
| `openwrt_version` | TEXT | Parsed OpenWrt release string from `/etc/openwrt_release` |
| `uptime_seconds` | INTEGER | Router uptime in seconds (`/proc/uptime`) |
| `load_1m` / `load_5m` / `load_15m` | REAL | Linux load averages (`/proc/loadavg`) |
| `mem_total_kb` / `mem_available_kb` | INTEGER | RAM totals in KiB (`/proc/meminfo`) |
| `temp_c` | REAL | SoC/thermal zone temperature in °C (`/sys/class/thermal`, nullable) |
| `wan_up` | INTEGER | `1` if WAN interface is up, `0` if down (nullable) |
| `wan_ip` / `wan_gateway` | TEXT | WAN IPv4/IPv6 address and default gateway (`ubus call network.interface.wan status`). `/api/router/status` classifies `wan_ip` purely on the host into `wan_exposure` (`public`, `cgnat` for RFC 6598, `private` for RFC 1918 Double-NAT, or `unknown`) with `wan_exposure_label` and `wan_exposure_hint`. |
| `wan_proto` / `wan_device` | TEXT | WAN protocol (`dhcp`, `pppoe`, etc.) and L3 device name |
| `wan_uptime_seconds` | INTEGER | WAN interface uptime in seconds |
| `interfaces_json` | TEXT | JSON array of per-interface RX/TX byte, packet, error, and drop counters (`/proc/net/dev`). `/api/router/status` enriches each interface with per-interval deltas (`rx_errors_delta`, `tx_errors_delta`, `rx_drops_delta`, `tx_drops_delta`) and rates (`errors_per_min`, `drops_per_min`, alongside `rx_bps`/`tx_bps`), and enriches each `history_24h` point with WAN throughput (`wan_rx_bps`, `wan_tx_bps`) computed across consecutive snapshots, setting deltas/rates to `null` on counter resets (`new < prev`) or across `> 10 min` (`> 600s`) gaps. |
| `eth_ports_json` | TEXT | JSON array of passive physical Ethernet port link states (`name`, `operstate`, `speed_mbps`, `duplex`, `carrier`) read from `/sys/class/net/{eth,lan,wan}*/` (`eth_ports_raw`). `/api/router/status` exposes enriched `eth_ports` (at both top-level `eth_ports` and `latest.eth_ports`) with `link_up`, `previous_max_speed_mbps`, `degraded`, `degraded_reasons`, `degraded_reason`, `wired_device_count`, and `is_switch` — flagging active links at `<= 100` Mbps, `half`-duplex, or dropped below a previously observed `1000+` Mbps speed — plus a top-level `wired_ports` summary (`[{port, device_count, is_switch}]`) derived from `devices.wired_port`. |
| `adblock_json` | TEXT | Optional `adblock-fast` status from the shipper's `adblock` field, or `''` when it is not installed or the shipper does not report it. Exposed as `latest.adblock` (`null` when empty; never carried over from an older snapshot) with `enabled`, `status` (`success`, `fail`, `stopped`, `starting`, `restarting`, `reloading`, `downloading`, `processing`, `waiting`, `unknown`), `entries` (blocked-domain count), `dns` (backend), `version`, and `list_updated_at` (when the router last wrote its block list file: kept across a restart from cache, reset by unpacking the compressed cache or by `adblock-fast allow`). The router extracts only these values; list URLs and error details are never sent. |
| `doh_listeners_json` | TEXT | Optional `https-dns-proxy` listener map from the shipper's `doh_listeners` field: a JSON array of `address`, `port`, and `provider` (a known provider domain, or `custom`). `''` when not installed or not reported, `'[]'` when installed without a usable listener. Exposed as `latest.doh_listeners` with a display `name`. Resolver URLs and bootstrap addresses are never sent. `/api/router/status` also returns `dns_encryption` (`null` when not reported): `state` is `encrypted`, `mixed`, `unencrypted`, `unknown`, or `no_data`, judged only from the newest forwarded queries (at most 200 in the last 15 minutes) and the latest snapshot's map, never from the configuration alone. |

### `wifi_clients`
Latest associated Wi-Fi station table keyed by normalized lowercase MAC address (populated passively from `ubus call hostapd.* get_clients` / `iwinfo`, never active Wi-Fi scans).
| Column | Type | Description |
|---|---|---|
| `mac` | TEXT PK | Client MAC address |
| `iface` | TEXT | Wireless AP interface (e.g., `phy0-ap0`, `wlan0`) |
| `ssid` | TEXT | Wireless network SSID |
| `band` | TEXT | Frequency band (e.g., `2.4 GHz`, `5 GHz`, `6 GHz`) |
| `signal_dbm` | INTEGER | Signal strength in dBm (nullable) |
| `rx_rate_mbps` / `tx_rate_mbps` | REAL | Last reported RX/TX PHY link rates in Mbps (nullable) |
| `signal_history_json` | TEXT | JSON array of recent `{ts, signal_dbm}` observations within the last 60 minutes (up to 20 samples) used for sustained `weak_wifi_signal` evaluation |
| `updated_at` | TEXT | ISO-8601 UTC timestamp of latest observation |

### `wifi_events`
Parsed `hostapd` syslog events received over UDP `:5514` (pruned by `WATCHDOG_RETENTION_DAYS`).
| Column | Type | Description |
|---|---|---|
| `id` | INTEGER PK | Auto-increment ID |
| `timestamp` | TEXT | ISO-8601 UTC event timestamp |
| `iface` | TEXT | Wireless interface name |
| `mac` | TEXT | Normalized client MAC address |
| `event_type` | TEXT | `connected`, `disconnected`, `psk_mismatch`, `authenticated`, `associated`, `disassociated`, `deauthenticated`, `auth_failed` |
| `detail` | TEXT | Extra event context (reason code, WPA detail, etc.) |
| `raw_line` | TEXT | Original `hostapd` syslog line |

### `wifi_roaming_events`
AP and band roaming transitions detected passively when a client's `iface` or `band` changes between telemetry snapshots or `hostapd` `AP-STA-CONNECTED` syslog events (pruned by `WATCHDOG_RETENTION_DAYS`). Identical transitions observed by both `hostapd` and the next telemetry snapshot within 5 minutes are deduplicated (backfilling `signal_dbm` when telemetry arrives). Exposed as `wifi_roaming_events` on `GET /api/devices/{mac}` and `roaming_events` on `GET /api/wifi`.
| Column | Type | Description |
|---|---|---|
| `id` | INTEGER PK | Auto-increment ID |
| `timestamp` | TEXT | ISO-8601 UTC transition timestamp |
| `mac` | TEXT | Normalized client MAC address |
| `from_iface` / `to_iface` | TEXT | Previous and new wireless AP interface names (e.g., `phy1-ap0` → `phy0-ap0`) |
| `from_band` / `to_band` | TEXT | Previous and new frequency bands (e.g., `5 GHz` → `2.4 GHz`) |
| `from_ssid` / `to_ssid` | TEXT | Previous and new SSIDs |
| `signal_dbm` | INTEGER | Client signal strength in dBm at/after transition (nullable) |
| `source` | TEXT | Detection source (`telemetry` or `hostapd`) |
| `detail` | TEXT | Human-readable transition summary (e.g., `5 GHz → 2.4 GHz (phy1-ap0 → phy0-ap0)`) |

### `wifi_signal_history`
Compact per-client RSSI history sampled from passive telemetry snapshots (pruned by `WATCHDOG_RETENTION_DAYS`). Rate-limited/deduplicated so steady readings on the same interface/band (`|Δsignal| < 3 dBm` within 5 minutes) are skipped while AP/band changes, `>= 3 dBm` shifts, and `>= 5 minute` heartbeats are always persisted. Exposed as `wifi_signal_history` (last 24h, up to 120 chronological points) on `GET /api/devices/{mac}`.
| Column | Type | Description |
|---|---|---|
| `id` | INTEGER PK | Auto-increment ID |
| `mac` | TEXT | Normalized client MAC address |
| `timestamp` | TEXT | ISO-8601 UTC sample timestamp |
| `iface` | TEXT | Associated wireless AP interface |
| `band` | TEXT | Frequency band (`2.4 GHz`, `5 GHz`, `6 GHz`) |
| `signal_dbm` | INTEGER | Sampled client RSSI in dBm |

### `wifi_radios`
Latest passive wireless radio metadata parsed from `iwinfo <iface> info` (already shipped inside `wifi_raw` by `openwrt-shipper.sh`) or `iw dev` headers—zero active RF scans. Exposed as `radios` on `GET /api/wifi` and `wifi_radios` on `GET /api/router/status` (enriched with `client_count`).
| Column | Type | Description |
|---|---|---|
| `iface` | TEXT PK | Wireless AP interface name (e.g., `phy1-ap0`, `phy0-ap0`, `wlan0`) |
| `ssid` | TEXT | Broadcast SSID (`ESSID`) |
| `band` | TEXT | Frequency band (`2.4 GHz`, `5 GHz`, `6 GHz`) |
| `channel` | INTEGER | Operating channel number (nullable) |
| `frequency_mhz` | INTEGER | Operating center/primary frequency in MHz (nullable) |
| `width` | TEXT | Channel width / HT mode (e.g., `HE80`, `VHT80`, `HT20`, `80 MHz`) |
| `noise_dbm` | INTEGER | Passive radio noise floor in dBm (nullable) |
| `tx_power_dbm` | INTEGER | Configured radio transmit power in dBm (nullable) |
| `updated_at` | TEXT | ISO-8601 UTC timestamp of latest observation |

### `wireguard_peers`
Latest WireGuard peer state keyed by composite primary key `(iface, peer_key)` (populated passively from `wg show all dump` with private keys and preshared keys never stored). `/api/router/status` enriches each peer entry with persisted windowed transfer totals (`rx_24h`, `tx_24h`, `rx_7d`, `tx_7d`, `rx_30d`, `tx_30d`) computed across `wireguard_series_raw` and `wireguard_series_daily`; `GET /api/wireguard/history?range=24h|7d|30d` also returns per-peer time-bucketed delta series.
| Column | Type | Description |
|---|---|---|
| `iface` | TEXT PK | WireGuard interface name (e.g., `wg0`) |
| `peer_key` | TEXT PK | Peer public key |
| `endpoint` | TEXT | Last observed remote `ip:port` endpoint (or empty) |
| `allowed_ips` | TEXT | Comma-separated allowed CIDRs |
| `latest_handshake` | INTEGER | Unix epoch seconds of latest handshake (`0` if none) |
| `rx_bytes` / `tx_bytes` | INTEGER | Current router session cumulative peer RX/TX bytes (resets on reboot/reload) |
| `updated_at` | TEXT | ISO-8601 UTC timestamp of latest snapshot |

### `wireguard_series_raw`
Per-sample positive WireGuard transfer deltas (`d_rx`, `d_tx`) keyed by `(iface, peer_key)` and retained for **7 days** (pruned in `prune_old_records()`). On the first observation of a peer with no prior counter in `wireguard_peers` or `wireguard_series_raw`, a baseline row (`d_rx=0, d_tx=0`) is recorded so existing lifetime counters are not attributed as a sudden spike. On subsequent samples, monotonic increases record `d = new - prev`; counter drops (`new < prev`, e.g. router reboot or peer/interface reload) record `d = new` with `reset_detected = 1`. Idle zero-delta samples are omitted after baseline initialization.
| Column | Type | Description |
|---|---|---|
| `id` | INTEGER PK | Auto-increment ID |
| `timestamp` | TEXT | ISO-8601 UTC sample timestamp |
| `iface` | TEXT | WireGuard interface name (e.g., `wg0`) |
| `peer_key` | TEXT | Peer public key |
| `rx_bytes` / `tx_bytes` | INTEGER | Raw observed peer counters at this sample |
| `d_rx` / `d_tx` | INTEGER | Non-negative RX/TX byte deltas since previous sample |
| `reset_detected` | INTEGER | `1` if either counter dropped (`new < prev`), else `0` |

### `wireguard_series_daily`
UTC-day WireGuard transfer rollups keyed by `(day, iface, peer_key)` and retained for **90 days** (`max(retention_days, 90)`, pruned in `prune_old_records()`). Updated atomically alongside `wireguard_series_raw` so 30-day totals stay accurate after raw samples older than 7 days are pruned.
| Column | Type | Description |
|---|---|---|
| `day` | TEXT PK | UTC date string (`YYYY-MM-DD`) |
| `iface` | TEXT PK | WireGuard interface name (e.g., `wg0`) |
| `peer_key` | TEXT PK | Peer public key |
| `d_rx` / `d_tx` | INTEGER | Accumulated non-negative RX/TX bytes for that UTC day |
| `sample_count` | INTEGER | Number of non-idle/reset samples folded into this day |
| `reset_count` | INTEGER | Number of counter resets detected on this UTC day |
| `updated_at` | TEXT | ISO-8601 UTC timestamp of latest rollup update |

### `wan_probes`
Host-side (ThinkPad) TCP connect WAN reachability and latency probes from `backend/app/wan_probe.py` (pruned by `WATCHDOG_RETENTION_DAYS`). API and MCP summaries cover only the targets configured now, so filter by `target` when comparing raw rows with them after a target change.
| Column | Type | Description |
|---|---|---|
| `id` | INTEGER PK | Auto-increment ID |
| `timestamp` | TEXT | ISO-8601 UTC probe timestamp |
| `target` | TEXT | TCP `host:port` target (defaults: `104.16.132.229:443`, `151.101.1.69:443`). Older rows may hold `1.1.1.1:53` / `9.9.9.9:53`; on a router that enforces its own DNS those were answered by the router (~1 ms), so they say nothing about the WAN |
| `success` | INTEGER | `1` if TCP handshake succeeded, `0` on timeout/error |
| `latency_ms` | REAL | TCP handshake round-trip time in milliseconds (nullable on failure) |
| `error` | TEXT | Failure reason (`timeout`, socket error, or empty) |

### `wan_outages`
Discrete WAN outage episodes derived on the host from consecutive failed `wan_probes` sweeps where every configured target fails simultaneously (`WanOutageTracker` in `backend/app/wan_probe.py`). Closed rows are pruned by `WATCHDOG_RETENTION_DAYS`, and `/api/router/status` exposes `wan_outages` (recent episodes, newest first with any open episode at the top) and `wan_outages_24h_count`.
| Column | Type | Description |
|---|---|---|
| `id` | INTEGER PK | Auto-increment ID |
| `started_at` | TEXT | ISO-8601 UTC timestamp of the first all-failed probe sweep |
| `ended_at` | TEXT | ISO-8601 UTC timestamp when reachability recovered (or `NULL` while ongoing; capped at last pre-sleep/pre-gap failure across host sleep or long collector downtime) |
| `duration_s` | INTEGER | Outage duration in whole seconds once closed (`NULL` while ongoing) |
| `targets_down` | TEXT | Comma-separated sorted list of failing `host:port` targets (hydrated to a string list in `/api/router/status`) |

### `service_checks`
Host-side HTTPS checks from `backend/app/service_checks.py`, written only while `WATCHDOG_ENABLE_SERVICE_CHECKS=1` (pruned by `WATCHDOG_RETENTION_DAYS`). `/api/router/status` and the MCP `router_status` tool then include a 24h `service_checks` summary for the services configured now; the field is absent when disabled. These rows are display only: no anomaly rule, health score, WAN probe, or outage uses them. Sweeps interrupted by host sleep are not stored.
| Column | Type | Description |
|---|---|---|
| `id` | INTEGER PK | Auto-increment ID |
| `timestamp` | TEXT | ISO-8601 UTC start of the check |
| `name` / `hostname` | TEXT | Configured display name and the hostname checked on port `443`. Summaries group by `hostname` |
| `success` | INTEGER | `1` for any HTTP status below `500` (including redirects, `403`, `405`, and `429`), else `0` |
| `step` | TEXT | Step that failed: `dns`, `connect`, `tls`, or `http`; empty on success |
| `reason` | TEXT | `dns`: `no_address` (NXDOMAIN or no records), `null_address` (`0.0.0.0` / `::`), `non_public_address`, `timeout`, `resolver_error` (e.g. SERVFAIL). `connect`: `timeout`, `refused`, `unreachable`, `error`. `tls`: `certificate`, `timeout`, `error`. `http`: `server_error` (5xx), `timeout`, `closed`, `invalid_response` |
| `status_code` | INTEGER | HTTP status (nullable) |
| `response_ms` | REAL | DNS + connect + TLS + first response in milliseconds (nullable). Not comparable with `wan_probes.latency_ms` |
| `error` | TEXT | Extra detail, such as the resolver message |

- **Own DNS lookups:** the checked hostnames (by default `www.netflix.com`, `www.youtube.com`, `www.facebook.com`, `www.instagram.com`) appear in `dns_queries` as regular `A`/`AAAA` lookups from the Watchdog host. They are not evidence that someone used the service. The DNS rules evaluate them like any other query, so three or more services answered with `NXDOMAIN` can raise `nxdomain_burst` for that host.
- **"Possibly blocked" is a guess:** the first three `dns` reasons match how ad blockers answer, but the resolver cannot tell a block from a missing name. Check `dns_queries` for `rcode = 'BLOCKED'` on that hostname to confirm.
- **Failures during a WAN outage:** compare `timestamp` with `wan_outages` before blaming a service.

### `app_settings`
Runtime-configurable rule thresholds, alert hygiene controls, webhook overrides, notification granularity, and internal lifecycle metadata (`installed_at`, persisted on first DB init or inferred from earliest `devices.first_seen` / `dns_queries.timestamp` when upgrading an existing DB) managed via the Settings UI (`GET`/`PATCH /api/settings`).
| Column | Type | Description |
|---|---|---|
| `key` | TEXT PK | Setting key (`learning_mode_hours`, `alert_rollup_window_hours`, `alert_auto_expire_hours`, `doh_canary_alerts_enabled`, `new_domain_burst_threshold`, `new_domain_burst_suspicious`, `query_spike_floor`, `query_spike_multiplier`, `nxdomain_burst_threshold`, `servfail_spike_threshold`, `dns_tunneling_subdomains`, `dns_tunneling_txt_burst`, `wifi_auth_failure_threshold`, `wan_down_consecutive_sweeps`, `router_high_temp_warn_c`, `router_high_temp_suspicious_c`, `router_min_free_mem_pct`, `router_health_sustained_samples`, `weak_wifi_signal_dbm`, `weak_wifi_sustained_samples`, `webhook_url`, `webhook_format`, `notify_level`, `notify_categories`, `notify_rules`, `push_notify_level`, plus internal `installed_at`) |
| `value_json` | TEXT | JSON-encoded setting value |
| `updated_at` | TEXT | ISO-8601 UTC timestamp of last update |

### `query_spike_baselines`
Compact per-client 168 hour-of-week `log1p(x)` baseline state persisted periodically (hourly / batched or on clean shutdown) by `QuerySpikeBaselineStore` (`backend/app/baselines.py`). Retained across raw `dns_queries` retention pruning so long-term diurnal and weekly patterns persist; evicted automatically if a device is deleted.
| Column | Type | Description |
|---|---|---|
| `client_key` | TEXT PK | Client MAC address when known, else client IP |
| `slots_json` | TEXT | Compact sparse JSON object mapping UTC hour-of-week slot (`"0"` = Mon 00:00 .. `"167"` = Sun 23:00) to `[count, log_mean, log_var]` in `log1p(x)` space |
| `last_bucket` | INTEGER | Highest completed 5-minute epoch bucket (`epoch // 300`) already absorbed into the baseline |
| `updated_at` | TEXT | ISO-8601 UTC timestamp of last batched flush |

### `push_subscriptions`
Opt-in mobile/desktop PWA Web Push subscriptions (RFC 8291 `aes128gcm` + RFC 8292 VAPID). VAPID keypairs are auto-generated and stored with mode `0600` in `data/.vapid_keys.json` (compatible with `--read-only` rootfs). Active subscriptions are never deleted by `prune_old_records()`, and expired endpoints returning HTTP `404` or `410` are removed automatically on delivery.
| Column | Type | Description |
|---|---|---|
| `id` | INTEGER PK | Auto-increment subscription ID |
| `endpoint` | TEXT UNIQUE | Push service `https://` endpoint URL |
| `p256dh` | TEXT | Base64url uncompressed P-256 client public key (65 bytes) |
| `auth` | TEXT | Base64url client authentication secret (16 bytes) |
| `user_agent` | TEXT | Client `User-Agent` captured at subscription time |
| `label` | TEXT | Friendly device label (user-supplied or inferred from `User-Agent`) |
| `created_at` / `updated_at` | TEXT | ISO-8601 UTC creation and update timestamps |
| `last_success_at` | TEXT | ISO-8601 UTC timestamp of latest successful push delivery (nullable) |
| `last_error` | TEXT | Most recent delivery error string (empty on success) |

### `admin_sessions`
Dashboard sign-ins that chose **Stay signed in on this device**, with the admin token or a one-time code. **Agents do not need this table:** it says nothing about the network, so do not query it or include it in answers. It holds no session IDs or tokens, and no API or MCP tool returns it. Rows end 30 days after last use or 180 days after sign-in, are limited to 100, and are deleted on sign-out, when sign-in is turned off, and when a browser presents one from before a token change. Deleting rows while Watchdog runs has no effect until it restarts; use **Settings → Sign out everywhere**.
| Column | Type | Description |
|---|---|---|
| `id_hash` | TEXT PK | SHA-256 of the random session ID |
| `token_binding` | TEXT | HMAC-SHA256 of the admin token, keyed with the session ID, so the session ends when the token changes |
| `created_at` | TEXT | ISO-8601 UTC timestamp of sign-in |
| `last_used_at` | TEXT | ISO-8601 UTC timestamp of last use, updated at most hourly |

### `log_sources`
One row per run of the router's log daemon (`logd`) that uploaded batches to `POST /api/ingest/logs` (pruned by `WATCHDOG_RETENTION_DAYS` after its last upload). Empty while the router only sends UDP. `logd` numbers its entries from 0 at each start. Everything from `first_seq` to `last_seq` was received, except the ranges in `log_gaps`.
| Column | Type | Description |
|---|---|---|
| `boot_id` / `logd_id` | TEXT PK | Router boot ID, and `logd` process ID (optionally with its start time). A new pair means a reboot or `logd` restart |
| `address` | TEXT | Address that uploaded the latest batch |
| `first_seq` / `last_seq` | INTEGER | Lowest and highest entry number. Like the 32-bit `logd` ID, but continues past its wrap |
| `first_entry_at` / `last_entry_at` | TEXT | ISO-8601 UTC times of those entries |
| `received` / `rejected` | INTEGER | Entries received (all programs, not only `dnsmasq` and `hostapd`), and unusable ones |
| `clock_offset_ms` | INTEGER | Last correction applied to entry times because the router's clock was wrong (or `NULL`) |
| `first_received_at` / `last_received_at` | TEXT | ISO-8601 UTC host times of the first and latest batch |

### `log_gaps`
Router log entries that never arrived, usually because the host was off for longer than the router's log buffer lasts (pruned by `WATCHDOG_RETENTION_DAYS`). A late batch shrinks, splits, or removes a gap. Served with `log_sources` by `GET /api/logs/uploads?hours=24`, which adds a `reason` if the data shows one: `log_restarted` (`first_seq` is 0), or `watchdog_off` (no `wan_probes` in that time, but some right before it). Gaps do not affect alerts or the health score.
| Column | Type | Description |
|---|---|---|
| `id` | INTEGER PK | Auto-increment ID. Changes when a gap is split |
| `boot_id` / `logd_id` | TEXT | The `log_sources` row |
| `first_seq` / `last_seq` | INTEGER | First and last missing entry number. `last_seq - first_seq + 1` are missing |
| `after_at` / `before_at` | TEXT | ISO-8601 UTC times of the entries before and after the gap. At the start of a new `logd` run, `after_at` is the last entry of the run before |
| `detected_at` | TEXT | ISO-8601 UTC host time when the gap was noticed |

Entries lost at the **end** of a `logd` run cannot be counted: after a restart, compare `last_entry_at` of one `log_sources` row with `first_entry_at` of the next.

---

## 3. Deterministic Rules (`backend/app/rules.py`)

Thresholds below show built-in defaults; all numeric thresholds, webhook URL/format, and webhook notification levels can be customized live via the `app_settings` table or Settings UI (`PATCH /api/settings`), and any rule can be scoped/silenced via `mute_rules`.

### Webhook Notification Granularity
Webhook dispatch resolves the effective notification level (`none` = feed only, `urgent` = `suspicious` alerts only, `all` = all alert severities) using precedence: `notify_rules[rule_id]` > `notify_categories[category]` > global `notify_level` (default `all`). Categories map rules as:
- **`security`**: `suspicious_domain`, `dns_tunneling`, `doh_canary`
- **`dns`**: `new_domain_burst`, `query_spike`, `nxdomain_burst`, `servfail_spike`
- **`devices`**: `new_device`
- **`router`**: `wan_down`, `router_high_temp`, `router_high_memory`, `openwrt_update`
- **`wifi`**: `wifi_auth_failure_burst`, `weak_wifi_signal`

Alerts suppressed from webhooks remain visible in the dashboard alert feed.

### Native Web Push (VAPID) Notification Delivery
When one or more browser/PWA devices are subscribed via Settings (`/api/push/subscribe`), eligible alerts are also encrypted (`aes128gcm`) and pushed directly to subscribed endpoints without an external webhook relay:
- **Granularity (`push_notify_level`):** Defaults to `urgent` (`suspicious` alerts only) while honoring any rule, category, or global `none` override from `notify_rules` / `notify_categories` / `notify_level`. Setting `push_notify_level` to `all` mirrors full notification granularity; `none` pauses push delivery.
- **Tag deduplication:** Each push payload carries a deterministic `tag` (`watchdog-<rule_id>-<client_scope>`) with `renotify: false` and a matching RFC 8030 `Topic` header so rolled-up alerts replace the existing phone notification instead of flooding.
- **Lifecycle:** Subscriptions returning HTTP `404` or `410` are automatically removed from `push_subscriptions`.

### Quiet-by-Default Alert Lifecycle & Learning Mode
- **First-run learning mode (`learning_mode_hours`, default `24`, `0` disables):** On brand-new database initialization (no `devices` or `dns_queries`), `installed_at` is recorded as `now` in `app_settings`; when upgrading an existing database, `installed_at` is inferred from the earliest `devices.first_seen` / `dns_queries.timestamp` so established deployments are not unexpectedly muted. While `now < installed_at + learning_mode_hours`, Watchdog silently seeds LAN devices and warms up `device_domains` and 168-slot query baselines while suppressing `new_device`, `new_domain_burst`, and `query_spike` alerts. Critical security & infrastructure rules (`suspicious_domain`, `dns_tunneling`, `servfail_spike`, `wan_down`, `router_high_temp`, `router_high_memory`) remain active throughout. Exposed on `GET /api/health` as `learning_mode_active` and `learning_mode_until`.
- **24-hour open-alert deduplication (`alert_rollup_window_hours`, default `24`):** `create_or_rollup_alert()` rolls repeated triggers for an already-open `(rule_id, client)` alert into the existing row (`hit_count += 1`, `last_seen_at` updated) across the configured window instead of creating duplicate rows.
- **Stale low-severity auto-expiry (`alert_auto_expire_hours`, default `24`, `0` disables):** During `prune_old_records()`, open `normal` and `worth_a_look` alerts whose `last_seen_at` is older than `alert_auto_expire_hours` automatically transition to `status = 'acknowledged'`, leaving `suspicious` and `openwrt_update` alerts open for explicit review.

### Time Windows
Rules count activity in the minutes **before the log line's own `timestamp`**, never after it and never by arrival time. So lines that arrive late or out of order do not cause false bursts, and their alerts carry the time of the event.

### Locally Blocked Lookups
A lookup is blocked when `dnsmasq` answers it from its configuration or a hosts file with `NXDOMAIN`, `0.0.0.0`, or `::`, or from an `adblock-fast` hosts file with `127.0.0.1` (`rcode = 'BLOCKED'`). `config ... is NODATA*` is not stored as blocked, because `dnsmasq` also logs it for `filter_aaaa` on domains that are not blocked.
- **Ignored by:** `new_domain_burst`, `query_spike`, and `doh_canary`. `dnsmasq` logs the outcome on the line after the query, possibly in another datagram or batch, so these three rules wait for it. A query without an outcome line (lost, or a retry `dnsmasq` logs as a duplicate) counts as not blocked once the same client sends its next query.
- **Still alert:** `suspicious_domain` and `dns_tunneling`, right at the query, since a blocked lookup can still point to an infected device. Their evidence does not say whether it was blocked.
- **Unknown local names (`rcode = 'LOCAL_NXDOMAIN'`):** `query_spike` ignores these too. Many devices retry a name blocked with `NXDOMAIN` at once with the local search suffix (`ads.example.com.lan`), and the router answers that itself. So a device that floods the router with made-up local names does not cause this alert; its lookups are still in `dns_queries`.

### Rules
1. **`new_device` (`worth_a_look`)**: First time a MAC appears in DHCP leases or passive ARP/NDP/Wi-Fi telemetry (silently seeded without alerting during active first-run learning mode).
2. **`suspicious_domain` (`suspicious`)**: High-risk/uncommon TLD (`.ru`, `.su`, `.tk`, `.top`, `.xyz`, `.pw`, `.cc`, `.gq`, `.ml`, `.cf`, `.ga`, `.zip`, `.mov`) or genuine DGA/random-looking high-entropy tokens on unknown/untrusted parents (`backend/app/domain_heuristics.py`).
   - **Noise-reduction heuristics (`backend/app/domain_heuristics.py`):** Reverse-DNS (`in-addr.arpa`, `ip6.arpa`, `.arpa`), local/mDNS/DHCP search suffixes and RFC 2606 non-public probes (`.lan`, `.local`, `home.arpa`, `.invalid`, `_dns-sd`, `._tcp`, `._udp`), and well-known public cloud, CDN, streaming, social, OS, observability, and ad-tech infrastructure parents (e.g., `amazonaws.com`, `on.aws`, `cloudfront.net`, `a2z.com`, `googleapis.com`, `run.app`, `gvt1.com`, `googlesyndication.com`, `2mdn.net`, `fastly-edge.com`, `akamai*.net`, `cloudflare*.com/.net`, `trafficmanager.net`, `apple.com`, `netflix.com`, `nflxvideo.net`, `pv-cdn.net`, `tiktokv.us`, `fbcdn.net`, `oaiusercontent.com`, `wix-host.com`) are exempt from entropy flagging. On unlisted domains, hyphenated multi-word hostnames are inspected token-by-token so structured English service names do not trigger false positives, while mixed-alphanumeric DGA tokens, consonant-heavy pure-alpha DGA labels, long hex payloads, and high-risk TLDs continue to alert as `suspicious`.
3. **`new_domain_burst` (`worth_a_look` / `suspicious`)**: Deduplicates newly seen domains in a 10-minute window by registrable parent domain (`extract_apex_domain`), ignoring local/reverse-DNS queries, domains blocked locally for that client in the window, and known benign cloud/CDN/streaming/OS/ad-tech infrastructure parents (suppressed during active first-run learning mode while `device_domains` warms up). Triggers `worth_a_look` at ≥ `new_domain_burst_threshold` (default `10`; `1.5×` for unresolved IP / IPv6-privacy / randomized-MAC clients). Escalates to `suspicious` at ≥ `new_domain_burst_suspicious` (default `25`) when corroborated by ≥ 2 risky parent domains (high-risk TLD, DGA/high-entropy, or local threat), or for established non-randomized devices past the 60-minute warmup window at ≥ `new_domain_burst_suspicious` with ≥ 1 risky parent or ≥ `2× new_domain_burst_suspicious` non-benign parents.
4. **`query_spike` (`worth_a_look`)**: Compares the queries of the last 5 minutes, except blocked lookups and unknown local names (`query_count_5m`), with a 168 hour-of-week per-device baseline in `log1p(x)` space (`backend/app/baselines.py`). Each UTC hour-of-week slot (`weekday * 24 + hour`) uses exact Welford online mean/variance for the first 20 active 5-minute buckets (`WARMUP_SAMPLES = 20`) and transitions seamlessly to slow Finch incremental EWMA (`alpha = 0.05`) afterward. Cold slots (`< 3` samples) fall back to pooled same-hour-of-day slots across the week, then device-wide slots, then cold start. Only completed collector-active 5-minute buckets strictly prior to the sliding 5-minute evaluation window (confirmed via `dns_queries` or `router_snapshots`) are absorbed, without the same lookups. Baselines learned before these were left out stay in use; if they include them, the threshold is higher until newer buckets outweigh them. This keeps baselines immune to ThinkPad sleep/offline gaps and self-contamination. Effective threshold is `max(query_spike_floor, int(baseline_5m * query_spike_multiplier), ceil(expm1(log_mean + 3.0 * min(log_std, 0.85))))`, preserving the configurable `query_spike_floor` (default `200`) and `query_spike_multiplier` (default `4.0`). Suppressed during active first-run learning mode while baselines still absorb buckets; enforces a **6-hour per-client cooldown** even if acknowledged (still rolling up cleanly into an already-open alert). Compact baseline state is flushed periodically (hourly, every 200 bucket updates, during retention maintenance, and on clean shutdown) into `query_spike_baselines`.
5. **`nxdomain_burst` (`worth_a_look`)**: ≥ 15 external `NXDOMAIN` replies for a client in 10 minutes (`nxdomain_burst_threshold`). `LOCAL_NXDOMAIN`, `BLOCKED`, and local/reverse-DNS domains (`is_local_or_reverse_domain`, including Wide-Area Bonjour `_dns-sd` / `in-addr.arpa`, `ip6.arpa`, `.local`, `.lan`, `home.arpa`, and single-label names) are ignored and not counted.
6. **`servfail_spike` (`suspicious`)**: ≥ 10 global `SERVFAIL` replies in 5 minutes (`servfail_spike_threshold`; indicates upstream resolver or WAN issue).
7. **`doh_canary` (`normal`)**: Informational alert when a client queries DoH / Private Relay canary domains (`use-application-dns.net`, `mask.icloud.com`, `mask-h2.icloud.com`, `dns.google`, `dns.quad9.net`, `cloudflare-dns.com`, `mozilla.cloudflare-dns.com`, `doh.opendns.com`) and the lookup was not blocked locally. Rate-limited to at most once per **7 days** per client (still supporting open-alert roll-up) and toggleable via `doh_canary_alerts_enabled` (default `true`).
8. **`dns_tunneling` (`suspicious`)**: Triggers on either (a) ≥ 12 distinct encoded/long/high-entropy or digit-bearing multi-label subdomains under the same non-exempt apex domain within 10 minutes (`dns_tunneling_subdomains`), exempting local/reverse-DNS domains and known high-cardinality cloud/CDN/streaming/OS/ad-tech parents (`backend/app/domain_heuristics.py`) as well as clean human-readable multi-label service names, or (b) ≥ 20 `TXT`/`NULL` queries from a client in 5 minutes on non-exempt domains (`dns_tunneling_txt_burst`).
9. **`wifi_auth_failure_burst` (`worth_a_look`)**: ≥ 5 `hostapd` WPA/PSK authentication failures (`psk_mismatch` or `auth_failed`) for a client MAC in 10 minutes (`wifi_auth_failure_threshold`).
10. **`wan_down` (`suspicious`)**: All WAN probe targets fail for ≥ 2 consecutive sweeps (`wan_down_consecutive_sweeps`, integrated with `WanOutageTracker` so single-sweep blips and post-sleep/resume grace sweeps do not trigger false alerts; rolls up on `client_ip='wan'`).
11. **`router_high_temp` (`worth_a_look` / `suspicious`)**: Router SoC temperature remains at or above `70.0 °C` (`router_high_temp_warn_c`) or `80.0 °C` (`router_high_temp_suspicious_c`) across ≥ 2 consecutive telemetry snapshots within 30 minutes (`router_health_sustained_samples`; rolls up on `client_ip='router'` and escalates severity cleanly).
12. **`router_high_memory` (`worth_a_look`)**: Router available RAM stays below `10.0%` free / >90% used (`router_min_free_mem_pct`) across ≥ 2 consecutive telemetry snapshots within 30 minutes (`router_health_sustained_samples`; rolls up on `client_ip='router'`).
13. **`weak_wifi_signal` (`normal` / `worth_a_look`)**: Associated Wi-Fi client stays below `-75 dBm` (`weak_wifi_signal_dbm`; `worth_a_look` when `<= threshold - 7 dBm`, i.e. `<= -82 dBm`) across ≥ 3 consecutive telemetry readings within 60 minutes (`weak_wifi_sustained_samples`), rate-limited to at most one alert per 24 hours per client MAC (still supporting open-alert roll-up while open).
14. **`openwrt_update` (`worth_a_look`)**: A newer release of the router's own OpenWrt series is out (`evidence.installed_version`, `evidence.update_version`). Only with `WATCHDOG_ENABLE_RELEASE_CHECK=1`. Alerts once per release, also after it is acknowledged, and closes by itself once the router reports that release. Its rows are never pruned, since they record which release was already announced. An end-of-life series only shows as `EOL` on the router card.

### Network Health Score Calibration (`frontend/src/lib/healthScore.ts`)
The dashboard's composite Network Health Score (`0–100`; `>= 85` Healthy, `60–84` Degraded, `< 60` Critical) prioritizes **infrastructure availability and router vitals** over noisy DNS/advisory alert backlogs:
- **Direct infrastructure & hardware penalties:** WAN link down (`-45`), all host WAN probes failing (`-42`), partial WAN probe failure (`-16`), 24h WAN uptime `< 95%` / `< 99%` (`-18` / `-8`), stale telemetry (`-16`) or stale collector (`-12`), and router RAM/CPU/temperature warn/critical thresholds (`-7` to `-16` each).
- **Time-decayed active alert window (6 hours):** Alert penalties use `recent_suspicious_open`, `recent_worth_a_look_open`, and `recent_infra_suspicious_open` from `/api/overview` (open alerts with `last_seen_at` within the last `active_alert_window_hours = 6` hours, gracefully falling back to filtering `alerts` by `last_seen_at` if those fields are absent). Older unacknowledged alerts (`> 6h`) do not deduct from live network health and are surfaced as non-penalizing stale-inbox context (`+N older unacked alerts`).
- **Bounded DNS/advisory vs. infrastructure alert weights:** Active infrastructure `suspicious` alerts (`wan_down`, `router_high_temp`, `router_high_memory`, `servfail_spike`) not already captured by direct WAN/vital checks deduct `-14` each (capped at `-28`, `danger` chip). Active DNS/advisory `suspicious` alerts deduct `-6` each (capped at `-18`, `warn` chip) and active `worth_a_look` alerts deduct `-2` each (capped at `-6`, `warn` chip), capping DNS/advisory alert impact at `-24` (`76`, amber Degraded) so noisy DNS alerts alone cannot push a healthy network into Red (`Critical`).

---

## 4. Offline Host Behavior & Data Gaps

- **Fire-and-forget UDP logging (plain mode):** OpenWrt `logread` streams `dnsmasq` and `hostapd` logs over UDP `:5514` (`log_proto='udp'`) and resumes automatically when the ThinkPad wakes or rejoins the LAN. Logs and telemetry during host downtime are dropped (not buffered/replayed). With `WATCHDOG_PLAIN_INGEST=0`, nothing arrives this way.
- **Timeline & telemetry gap markers:** `/api/timeline` includes `collector_online` per bucket (true when any `dns_queries`, `router_snapshots`, or `wan_probes` row exists in that window), and `/api/router/status` exposes `telemetry_age_seconds` / `telemetry_stale` (`> 600s`) while omitting instantaneous `rx_bps`/`tx_bps` and interface error/drop deltas & per-minute rates (`rx_errors_delta`, `tx_errors_delta`, `rx_drops_delta`, `tx_drops_delta`, `errors_per_min`, `drops_per_min`) when consecutive snapshots are more than 10 minutes apart.
- **WAN outage sleep/resume & restart handling:** `WanOutageTracker` reloads any open `wan_outages` row (`ended_at IS NULL`) across collector restarts, caps pre-sleep/pre-gap outages at their last observed failed sweep instead of stretching them across host sleep or long collector downtime, and honors a 15-second post-resume settle grace window after wall-clock jumps (`> 30s`).
- **Syslog timestamps:** `ingest_syslog_lines()` parses RFC 5424/ISO-8601 timestamps with explicit timezone offsets into UTC; RFC 3164 timestamps are parsed only when `WATCHDOG_SYSLOG_TZ` is configured (otherwise collector UTC ingest time is used).
- **Log batches (routers in encrypted mode):** `openwrt-shipper.sh --push-logs` polls `logd` about every 5 seconds and uploads new entries, instead of UDP. After downtime it sends what `logd` still holds, at most about 4,000 lines (less if lines are long). `POST /api/ingest/logs` on `:8081` and `:8443` accepts the numbered entries. Missing entries become `log_gaps`. Format: docstring of `backend/app/log_batches.py`.
- **Batch timestamps:** each entry keeps its own time. If the router's clock is more than 60 seconds off, its times are shifted to host time. Entries from before the router's clock was set (1970 or an old date) are shifted as a group. No stored time is before the router's start or after arrival. `WATCHDOG_SYSLOG_TZ` does not apply.
- **UDP and batches at once:** a line that arrives both ways within 30 seconds of the same message is stored once. The row that came first stays, and loses its syslog prefix in the original line if that was UDP. Exceptions: a batch entry can no longer be matched, and is stored again, if its UDP copy is more than 24 hours old, because the original line is gone; a wrong `WATCHDOG_SYSLOG_TZ` or a restart of Watchdog in that moment can store a line twice, and if an access point sends UDP while the router sends batches, an identical `hostapd` message from both within 30 seconds counts once.

- **File size:** SQLite reuses the space of deleted rows, so the file stops growing once the retention period is full. It does not shrink by itself above 128 MiB of data, because `VACUUM` stops log collection while it runs and builds its copy in memory. To shrink a big file once, for example after lowering `WATCHDOG_RETENTION_DAYS`, ask the user to do it while Watchdog is stopped (about 10 seconds per GB on an SSD). It needs free disk space of about twice the current file size. After an upgrade from 0.8.0 or older, it saves most once a full retention period has passed, because older rows still hold their original lines until then:
  ```bash
  podman stop -t 5 openwrt-watchdog &&
    SQLITE_TMPDIR=data sqlite3 data/watchdog.db "VACUUM; PRAGMA wal_checkpoint(TRUNCATE);"
  ```
  Then start Watchdog as described in `AGENTS.md`.

---

## 5. Investigating Filtered & Encrypted DNS

These apply when the router runs `adblock-fast` and/or `https-dns-proxy`. Check the latest `router_snapshots.adblock_json` and `doh_listeners_json` first; an empty value means not installed or not reported.

- **A site or app is broken:** look for `rcode = 'BLOCKED'` rows from that client around the failure, including third-party domains the page needs. If one looks responsible, recommend `service adblock-fast allow <domain>` on the router for the user to run. That does not lift a domain blocked by hand in the `dnsmasq` config (`address=/<domain>/`); it must be removed there.
- **Blocked lookups are normal:** ads and telemetry are retried often, so many `BLOCKED` rows are not by themselves a sign of compromise. Judge the domain, the client, and any related alert. `suspicious_domain` and `dns_tunneling` alert whether or not the lookup was then blocked, so check the outcome before treating one as contact with the domain. Older `new_domain_burst`, `query_spike`, and `doh_canary` alerts may also include blocked lookups, and older `query_spike` alerts unknown local names.
- **`LOCAL_NXDOMAIN` is not a block:** it is an unknown LAN name or private reverse lookup.
- **Loopback upstreams such as `127.0.0.1#5053`:** a listener in `doh_listeners_json` is the router's own encrypted DNS proxy, not a suspicious service. Rows forwarded straight to a public IP (e.g. `1.1.1.1`) went out unencrypted, and may simply predate a switch to DoH.
- **DNS failures with a healthy WAN:** default WAN probes test TCP to CDN addresses, not DNS. `SERVFAIL` or unanswered forwards while probes succeed point to the DNS proxy or its provider; compare upstreams below.
- **Clients that bypass `dnsmasq`:** a device using its own DoH or a VPN leaves no rows here, so missing lookups do not prove it was idle.

---

## 6. Read-Only Investigation Queries

Always open read-only so you never lock the live collector:
```bash
sqlite3 -readonly -header -column data/watchdog.db "<SQL>"
```

Stored timestamps look like `2026-01-31T12:00:00+00:00`. Build time filters with `strftime('%Y-%m-%dT%H:%M:%S', 'now', ...)`: `datetime('now', ...)` uses a space instead of `T`, so comparing against it silently matches extra rows from earlier that day.

```sql
-- Open alerts with roll-up counts
SELECT id, severity, rule_id, hit_count, title, client_ip, last_seen_at
FROM alerts WHERE status = 'open' ORDER BY last_seen_at DESC LIMIT 20;

-- Top domains + rcodes for a client (24h)
SELECT domain, rcode, domain_tag, COUNT(*) AS hits
FROM dns_queries
WHERE (client_mac = 'aa:bb:cc:dd:ee:ff' OR client_ip = '192.168.1.119')
  AND timestamp >= strftime('%Y-%m-%dT%H:%M:%S', 'now', '-24 hours')
GROUP BY domain, rcode, domain_tag
ORDER BY hits DESC LIMIT 30;

-- Latest router health snapshots (load, RAM, temp, WAN status)
SELECT timestamp, router_name, openwrt_version,
       ROUND(uptime_seconds / 3600.0, 1) AS uptime_h,
       load_1m, mem_available_kb, mem_total_kb, temp_c, wan_up, wan_ip
FROM router_snapshots
ORDER BY timestamp DESC LIMIT 10;

-- WAN probe reachability & latency summary (last 24h)
SELECT target,
       COUNT(*) AS probes,
       SUM(CASE WHEN success = 1 THEN 1 ELSE 0 END) AS ok,
       ROUND(AVG(CASE WHEN success = 1 THEN latency_ms END), 2) AS avg_ms,
       ROUND(MAX(CASE WHEN success = 1 THEN latency_ms END), 2) AS max_ms
FROM wan_probes
WHERE timestamp >= strftime('%Y-%m-%dT%H:%M:%S', 'now', '-24 hours')
GROUP BY target;

-- Recent failed WAN probes
SELECT timestamp, target, error
FROM wan_probes
WHERE success = 0
ORDER BY timestamp DESC LIMIT 20;

-- Popular services: checks, successes, and failing step (last 24h)
SELECT hostname, step, reason, COUNT(*) AS checks,
       ROUND(AVG(response_ms)) AS avg_response_ms, MAX(timestamp) AS latest
FROM service_checks
WHERE timestamp >= strftime('%Y-%m-%dT%H:%M:%S', 'now', '-24 hours')
GROUP BY hostname, step, reason
ORDER BY hostname, checks DESC;

-- Discrete WAN outage episodes (recent & ongoing)
SELECT id, started_at, COALESCE(ended_at, 'ONGOING') AS ended_at,
       duration_s, targets_down
FROM wan_outages
ORDER BY (ended_at IS NULL) DESC, started_at DESC LIMIT 20;

-- Connected Wi-Fi clients with device names and signal strength
SELECT w.mac, COALESCE(NULLIF(d.custom_name, ''), NULLIF(d.hostname, ''), w.mac) AS device,
       w.iface, w.ssid, w.band, w.signal_dbm, w.rx_rate_mbps, w.tx_rate_mbps, w.updated_at
FROM wifi_clients w
LEFT JOIN devices d ON d.mac = w.mac
ORDER BY w.signal_dbm ASC;

-- Wired LAN devices mapped to physical bridge ports (and unmanaged switch detection)
SELECT wired_port, COUNT(*) AS devices_on_port,
       CASE WHEN COUNT(*) > 1 THEN 'switch' ELSE 'direct' END AS topology,
       GROUP_CONCAT(COALESCE(NULLIF(custom_name, ''), NULLIF(hostname, ''), mac), ', ') AS members
FROM devices
WHERE wired_port != '' AND wifi_iface = '' AND wifi_signal IS NULL
GROUP BY wired_port
ORDER BY devices_on_port DESC, wired_port ASC;

-- Recent hostapd Wi-Fi events (auth failures, disconnects, roaming)
SELECT timestamp, iface, mac, event_type, detail
FROM wifi_events
ORDER BY timestamp DESC LIMIT 30;

-- Recent Wi-Fi AP/band roaming transitions
SELECT r.timestamp, COALESCE(NULLIF(d.custom_name, ''), NULLIF(d.hostname, ''), r.mac) AS device,
       r.detail, r.signal_dbm, r.source
FROM wifi_roaming_events r
LEFT JOIN devices d ON d.mac = r.mac
ORDER BY r.timestamp DESC LIMIT 30;

-- Per-client RSSI history over the last 24h
SELECT timestamp, iface, band, signal_dbm
FROM wifi_signal_history
WHERE mac = 'aa:bb:cc:dd:ee:ff' AND timestamp >= strftime('%Y-%m-%dT%H:%M:%S', 'now', '-24 hours')
ORDER BY timestamp ASC;

-- Passive Wi-Fi radio metadata (channel, width, noise floor, TX power)
SELECT iface, ssid, band, channel, width, noise_dbm, tx_power_dbm, updated_at
FROM wifi_radios
ORDER BY iface ASC;

-- WireGuard peer status and current session transfer counters
SELECT iface, substr(peer_key, 1, 12) AS peer_prefix, endpoint, allowed_ips,
       datetime(latest_handshake, 'unixepoch') AS handshake_utc, rx_bytes, tx_bytes, updated_at
FROM wireguard_peers
ORDER BY latest_handshake DESC;

-- Persisted WireGuard per-peer transfer totals over the last 30 days (daily rollups)
SELECT iface, substr(peer_key, 1, 12) AS peer_prefix,
       SUM(d_rx) AS rx_30d, SUM(d_tx) AS tx_30d, SUM(reset_count) AS resets
FROM wireguard_series_daily
WHERE day >= date('now', '-30 days')
GROUP BY iface, peer_key
ORDER BY (rx_30d + tx_30d) DESC;

-- Global DNS analytics: top queried domains (24h)
SELECT domain, domain_tag, COUNT(*) AS queries, COUNT(DISTINCT COALESCE(client_mac, client_ip)) AS clients
FROM dns_queries
WHERE action = 'query' AND timestamp >= strftime('%Y-%m-%dT%H:%M:%S', 'now', '-24 hours')
GROUP BY domain, domain_tag
ORDER BY queries DESC LIMIT 25;

-- Global DNS analytics: rcode distribution & top NXDOMAIN clients (24h)
SELECT rcode, COUNT(*) AS hits
FROM dns_queries
WHERE rcode != '' AND timestamp >= strftime('%Y-%m-%dT%H:%M:%S', 'now', '-24 hours')
GROUP BY rcode ORDER BY hits DESC;

SELECT COALESCE(client_mac, client_ip) AS client, COUNT(*) AS nxdomains
FROM dns_queries
WHERE rcode = 'NXDOMAIN' AND rcode IN ('BLOCKED', 'LOCAL_NXDOMAIN', 'NXDOMAIN', 'SERVFAIL')
  AND timestamp >= strftime('%Y-%m-%dT%H:%M:%S', 'now', '-24 hours')
GROUP BY client ORDER BY nxdomains DESC LIMIT 15;

-- Top blocked domains (24h)
SELECT domain, COUNT(*) AS hits, COUNT(DISTINCT client_ip) AS clients
FROM dns_queries
WHERE rcode = 'BLOCKED' AND rcode IN ('BLOCKED', 'LOCAL_NXDOMAIN', 'NXDOMAIN', 'SERVFAIL')
  AND timestamp >= strftime('%Y-%m-%dT%H:%M:%S', 'now', '-24 hours')
GROUP BY domain ORDER BY hits DESC LIMIT 25;

-- Recent blocked lookups for one device (broken site or app)
SELECT timestamp, domain, query_type
FROM dns_queries
WHERE client_ip = '192.168.1.119' AND rcode = 'BLOCKED' AND rcode IN ('BLOCKED', 'LOCAL_NXDOMAIN', 'NXDOMAIN', 'SERVFAIL')
  AND timestamp >= strftime('%Y-%m-%dT%H:%M:%S', 'now', '-30 minutes')
ORDER BY timestamp DESC LIMIT 50;

-- Top domains over 7 days from hourly counts: fast, but only finished and counted hours
SELECT d.domain, SUM(d.queries) AS queries, SUM(d.blocked) AS blocked
FROM dns_counted_hours h JOIN dns_hourly_domains d ON d.hour = h.hour
WHERE h.state = 'complete' AND h.hour >= strftime('%Y-%m-%dT%H', 'now', '-7 days')
GROUP BY d.domain ORDER BY queries DESC LIMIT 25;

-- DNS upstreams in use over 1h (match loopback ports to doh_listeners_json below)
SELECT upstream_or_reply AS upstream, COUNT(*) AS forwards, MAX(timestamp) AS last_used
FROM dns_queries
WHERE action = 'forwarded' AND timestamp >= strftime('%Y-%m-%dT%H:%M:%S', 'now', '-1 hours')
GROUP BY upstream_or_reply ORDER BY forwards DESC;

-- Latest reported ad blocking status and encrypted DNS listeners
SELECT timestamp, adblock_json, doh_listeners_json
FROM router_snapshots ORDER BY id DESC LIMIT 1;
```
