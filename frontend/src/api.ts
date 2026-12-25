export interface HealthStatus {
  status: string;
  version?: string;
  syslog_port: number;
  ingest_port: number;
  plain_ingest_enabled?: boolean;
  retention_days: number;
  ingest_auth_enabled: boolean;
  admin_auth_enabled: boolean;
  simulator_enabled: boolean;
  wan_probe_enabled: boolean;
  release_check_enabled?: boolean;
  mcp_enabled?: boolean;
  learning_mode_active?: boolean;
  learning_mode_until?: string | null;
  last_syslog_at: string | null;
  last_lease_sync_at: string | null;
  last_telemetry_at: string | null;
  collector_status: "live" | "stale" | "idle";
  syslog_dropped_datagrams: number;
  db_size_bytes: number;
}

export type UploadPort = "http" | "https" | "udp";

export type RejectReason =
  | "address"
  | "token"
  | "too_large"
  | "rate_limited"
  | "malformed"
  | "handshake";

/** Meaning of `advice`: see backend/app/upload_ports.py. */
export type PlainPortsAdvice =
  | "closed"
  | "no_way_in"
  | "not_encrypted"
  | "still_used"
  | "waiting"
  | "safe_to_close";

export interface LogGap {
  id: number;
  missing: number;
  after_at: string;
  before_at: string;
  detected_at: string;
  reason: "log_restarted" | "watchdog_off" | null;
}

export interface LogUploads {
  hours: number;
  last_batch_at: string | null;
  missing_entries: number;
  gaps: LogGap[];
  ports: {
    since: string;
    plain_open: boolean;
    encrypted_status: "on" | "off" | "error";
    encrypted_in_use: boolean;
    last_encrypted_at: string | null;
    advice: PlainPortsAdvice;
    plain_senders: { port: UploadPort; address: string; last_at: string }[];
    rejected: Record<UploadPort, Record<RejectReason, number>>;
  };
}

export interface Overview {
  device_count: number;
  online_device_count: number;
  random_mac_count: number;
  queries_24h: number;
  unique_domains_24h: number;
  cache_hit_pct: number;
  blocked_pct: number;
  nxdomain_pct: number;
  servfail_24h: number;
  open_alerts: number;
  suspicious_open: number;
  worth_a_look_open: number;
  recent_suspicious_open?: number;
  recent_worth_a_look_open?: number;
  recent_infra_suspicious_open?: number;
  active_alert_window_hours?: number;
  collector_status?: "live" | "stale" | "idle";
  last_syslog_at?: string | null;
  last_lease_sync_at?: string | null;
  last_telemetry_at?: string | null;
  db_size_bytes?: number;
}

export interface TimelineBucket {
  label: string;
  since: string;
  until: string;
  forwarded: number;
  cached: number;
  blocked: number;
  error: number;
  collector_online?: boolean;
}

export interface AnalyticsDomainHit {
  domain: string;
  hits: number;
  tag: string;
}

export interface AnalyticsTalker {
  client_mac: string | null;
  client_ip: string;
  label: string;
  category: string;
  vendor: string;
  hits: number;
}

export interface AnalyticsQueryType {
  query_type: string;
  count: number;
}

export interface AnalyticsDomainTag {
  tag: string;
  count: number;
}

/** `"plain"` is unencrypted DNS; `null` means the transport is not known. */
export type UpstreamTransport = "doh" | "plain" | null;

export interface AnalyticsUpstream {
  upstream: string;
  upstream_provider?: string | null;
  upstream_transport?: UpstreamTransport;
  count: number;
  avg_latency_ms: number | null;
  p95_latency_ms: number | null;
}

export interface AnalyticsPayload {
  range: "1h" | "24h" | "7d";
  since: string;
  top_domains: AnalyticsDomainHit[];
  top_blocked: AnalyticsDomainHit[];
  top_nxdomain: AnalyticsDomainHit[];
  top_talkers: AnalyticsTalker[];
  query_types: AnalyticsQueryType[];
  domain_tags: AnalyticsDomainTag[];
  upstreams: AnalyticsUpstream[];
}

export interface RouterInterfaceStats {
  name: string;
  rx_bytes: number;
  tx_bytes: number;
  rx_packets: number;
  tx_packets: number;
  rx_errors: number;
  tx_errors: number;
  rx_drops: number;
  tx_drops: number;
  rx_bps: number | null;
  tx_bps: number | null;
  rx_bytes_sec: number | null;
  tx_bytes_sec: number | null;
  rx_errors_delta?: number | null;
  tx_errors_delta?: number | null;
  rx_drops_delta?: number | null;
  tx_drops_delta?: number | null;
  errors_per_min?: number | null;
  drops_per_min?: number | null;
}

export interface RouterEthPort {
  name: string;
  operstate: string;
  speed_mbps: number | null;
  duplex: string;
  carrier: boolean | null;
  link_up: boolean;
  previous_max_speed_mbps: number | null;
  degraded: boolean;
  degraded_reasons: string[];
  degraded_reason: string;
  wired_device_count?: number;
  is_switch?: boolean;
}

export interface RouterWiredPortSummary {
  port: string;
  device_count: number;
  is_switch: boolean;
}

export type WanExposure = "public" | "cgnat" | "private" | "unknown";

export interface AdblockStatus {
  enabled: boolean | null;
  status:
    | "success"
    | "fail"
    | "stopped"
    | "starting"
    | "restarting"
    | "reloading"
    | "downloading"
    | "processing"
    | "waiting"
    | "unknown";
  entries: number | null;
  dns: string;
  version: string;
  list_updated_at: string | null;
}

export interface DohListener {
  address: string;
  port: number;
  provider: string;
  name: string;
}

export interface DnsEncryption {
  state: "encrypted" | "mixed" | "unencrypted" | "unknown" | "no_data";
  /** Recent forwarded queries by transport. */
  doh: number;
  plain: number;
  unknown: number;
  providers: string[];
  window_minutes: number;
}

export interface RouterSnapshot {
  timestamp: string;
  router_name: string;
  openwrt_version: string;
  uptime_seconds: number | null;
  load_1m: number | null;
  load_5m: number | null;
  load_15m: number | null;
  mem_total_kb: number | null;
  mem_available_kb: number | null;
  mem_used_pct: number | null;
  temp_c: number | null;
  wan_up: boolean | null;
  wan_ip: string;
  wan_exposure?: WanExposure;
  wan_exposure_label?: string;
  wan_exposure_hint?: string;
  wan_gateway: string;
  wan_proto: string;
  wan_device: string;
  wan_uptime_seconds: number | null;
  interfaces: RouterInterfaceStats[];
  eth_ports?: RouterEthPort[];
  /** `null` when adblock-fast is not installed or not reported. */
  adblock?: AdblockStatus | null;
  /** `null` when https-dns-proxy is not installed or not reported. */
  doh_listeners?: DohListener[] | null;
}

export interface RouterHistoryPoint {
  timestamp: string;
  load_1m: number | null;
  load_5m: number | null;
  mem_used_pct: number | null;
  temp_c: number | null;
  wan_up: boolean | null;
  wan_rx_bps?: number | null;
  wan_tx_bps?: number | null;
}

export interface WireGuardPeer {
  iface: string;
  peer_key: string;
  endpoint: string;
  allowed_ips: string;
  latest_handshake: number;
  rx_bytes: number;
  tx_bytes: number;
  updated_at: string;
  rx_24h?: number;
  tx_24h?: number;
  rx_7d?: number;
  tx_7d?: number;
  rx_30d?: number;
  tx_30d?: number;
}

export interface WireGuardHistoryPoint {
  bucket: string;
  d_rx: number;
  d_tx: number;
  resets: number;
}

export interface WireGuardPeerHistory extends WireGuardPeer {
  active: boolean;
  series: WireGuardHistoryPoint[];
}

export interface WireGuardHistoryPayload {
  range: "24h" | "7d" | "30d";
  peers: WireGuardPeerHistory[];
}

export interface WanProbeTarget {
  target: string;
  uptime_pct: number;
  avg_latency_ms: number | null;
  latest_success: boolean;
  latest_latency_ms: number | null;
  latest_timestamp: string;
  sample_count: number;
}

export interface WanProbeSample {
  id?: number;
  timestamp: string;
  target: string;
  success: boolean;
  latency_ms: number | null;
  error: string;
}

export interface WanProbeSummary {
  overall_uptime_pct: number | null;
  avg_latency_ms: number | null;
  targets: WanProbeTarget[];
  recent: WanProbeSample[];
}

export interface WanOutage {
  id: number;
  started_at: string;
  ended_at: string | null;
  duration_s: number | null;
  targets_down: string[];
}

export interface ServiceCheckLatest {
  timestamp: string;
  success: boolean;
  /** The step that failed; empty on success. */
  step: "" | "dns" | "connect" | "tls" | "http";
  reason: string;
  status_code: number | null;
  /** DNS + connect + TLS + first response, so not comparable with WAN latency. */
  response_ms: number | null;
  /** The check failed, but a WAN outage explains it. */
  internet_down: boolean;
}

export interface ServiceCheck {
  name: string;
  hostname: string;
  latest: ServiceCheckLatest | null;
  uptime_pct: number | null;
  sample_count: number;
  first_timestamp?: string;
  avg_response_ms?: number | null;
}

export interface ServiceCheckSummary {
  window_hours: number;
  interval_seconds: number;
  services: ServiceCheck[];
}

export type OpenWrtReleaseSupportStatus = "supported" | "eol" | "unknown";

export interface RouterReleaseStatus {
  status: OpenWrtReleaseSupportStatus;
  label: string;
  hint: string;
  series: string | null;
  latest_stable: string | null;
  supported_series: string[];
  installed_version?: string | null;
  /** A newer release of the same series, or `null` if there is none. */
  update_version?: string | null;
  enabled: boolean;
  checked_at: string | null;
  source: "upstream" | "disabled" | "unparsed" | "error";
}

export interface RouterStatusPayload {
  has_telemetry: boolean;
  latest: RouterSnapshot | null;
  /** `null` when the router does not report https-dns-proxy. */
  dns_encryption?: DnsEncryption | null;
  eth_ports?: RouterEthPort[];
  wired_ports?: RouterWiredPortSummary[];
  wifi_radios?: WifiRadio[];
  telemetry_age_seconds?: number | null;
  telemetry_stale?: boolean;
  history_24h: RouterHistoryPoint[];
  wireguard_peers: WireGuardPeer[];
  wan_probes: WanProbeSummary;
  wan_outages?: WanOutage[];
  wan_outages_24h_count?: number;
  /** Absent when service checks are disabled. */
  service_checks?: ServiceCheckSummary;
  release_status?: RouterReleaseStatus;
}

export interface WifiRadio {
  iface: string;
  ssid: string;
  band: string;
  channel: number | null;
  frequency_mhz: number | null;
  width: string;
  noise_dbm: number | null;
  tx_power_dbm: number | null;
  client_count: number;
  updated_at: string;
}

export interface WifiSignalPoint {
  timestamp: string;
  iface: string;
  band: string;
  signal_dbm: number;
}

export interface WifiRoamingEvent {
  id: number;
  timestamp: string;
  mac: string;
  device_name?: string;
  from_iface: string;
  to_iface: string;
  from_band: string;
  to_band: string;
  from_ssid: string;
  to_ssid: string;
  signal_dbm: number | null;
  source: string;
  detail: string;
}

export interface WifiClient {
  mac: string;
  iface: string;
  ssid: string;
  band: string;
  signal_dbm: number | null;
  rx_rate_mbps: number | null;
  tx_rate_mbps: number | null;
  updated_at: string;
  device_name: string;
  ip: string;
  vendor: string;
  category: string;
  trusted: boolean;
}

export interface WifiEvent {
  id: number;
  timestamp: string;
  iface: string;
  mac: string;
  event_type: string;
  detail: string;
  raw_line: string;
  device_name: string;
}

export interface WifiStatusPayload {
  clients: WifiClient[];
  events: WifiEvent[];
  radios?: WifiRadio[];
  roaming_events?: WifiRoamingEvent[];
}

export interface AlertItem {
  id: number;
  created_at: string;
  last_seen_at: string;
  hit_count: number;
  severity: "normal" | "worth_a_look" | "suspicious";
  rule_id: string;
  title: string;
  summary: string;
  client_mac: string | null;
  client_ip: string | null;
  evidence: Record<string, unknown>;
  status: "open" | "acknowledged";
}

export interface AckAlertsFilter {
  severity?: "all" | "normal" | "worth_a_look" | "suspicious";
  rule_id?: string;
  client_mac?: string;
  older_than_hours?: number;
}

export interface MuteRule {
  id: number;
  rule_id: string;
  client_mac: string;
  domain_suffix: string;
  expires_at: string | null;
  reason: string;
  created_at: string;
}

export interface DeviceSummary {
  mac: string;
  ip: string;
  ipv6: string;
  hostname: string;
  custom_name: string;
  vendor: string;
  category: string;
  notes: string;
  can_sleep: number;
  first_seen: string;
  last_seen: string;
  trusted: number;
  is_online: boolean;
  lease_expires_at: string;
  wifi_iface: string;
  wifi_ssid: string;
  wifi_signal: number | null;
  wifi_band?: string | null;
  wifi_rx_rate_mbps?: number | null;
  wifi_tx_rate_mbps?: number | null;
  wired_port?: string;
  wired_port_device_count?: number;
  wired_port_is_switch?: boolean;
  last_neighbor_at: string;
  discovery_source: string;
  queries_24h: number;
  nxdomain_24h: number;
  new_domains_24h: number;
  open_alerts: number;
}

export interface DeviceDetail {
  device: DeviceSummary;
  top_domains_24h: { domain: string; hits: number; last_seen: string }[];
  new_domains_24h: { domain: string; query_count: number; first_seen: string; last_seen: string }[];
  recent_queries: DnsLogItem[];
  events: { id: number; event_type: string; old_value: string; new_value: string; created_at: string }[];
  alerts: AlertItem[];
  wifi_signal_history?: WifiSignalPoint[];
  wifi_roaming_events?: WifiRoamingEvent[];
}

export interface DnsLogItem {
  id: number;
  timestamp: string;
  query_id: string;
  client_ip: string;
  client_mac: string | null;
  query_type: string;
  domain: string;
  action: string;
  rcode: string;
  domain_tag: string;
  upstream_or_reply: string;
  /** Empty for entries older than about 24 hours. */
  raw_line: string;
  upstream?: string;
  upstream_provider?: string | null;
  upstream_transport?: UpstreamTransport;
  reply?: string;
  outcome?: string;
  event_count?: number;
}

export interface PagedDnsLogs {
  items: DnsLogItem[];
  total: number;
  limit: number;
  offset: number;
  grouped: boolean;
}

export type NotifyLevel = "none" | "urgent" | "all";
export type NotifyCategory = "security" | "dns" | "devices" | "router" | "wifi";

export interface WatchdogSettings {
  new_domain_burst_threshold: number;
  new_domain_burst_suspicious: number;
  query_spike_floor: number;
  query_spike_multiplier: number;
  nxdomain_burst_threshold: number;
  servfail_spike_threshold: number;
  dns_tunneling_subdomains: number;
  dns_tunneling_txt_burst: number;
  wifi_auth_failure_threshold: number;
  wan_down_consecutive_sweeps: number;
  router_high_temp_warn_c: number;
  router_high_temp_suspicious_c: number;
  router_min_free_mem_pct: number;
  router_health_sustained_samples: number;
  weak_wifi_signal_dbm: number;
  weak_wifi_sustained_samples: number;
  learning_mode_hours?: number;
  alert_rollup_window_hours?: number;
  alert_auto_expire_hours?: number;
  doh_canary_alerts_enabled?: boolean;
  webhook_url: string;
  webhook_format: "" | "generic" | "ntfy" | "discord" | "slack";
  notify_level: NotifyLevel;
  notify_categories: Partial<Record<NotifyCategory, NotifyLevel>>;
  notify_rules: Record<string, NotifyLevel>;
  push_notify_level?: NotifyLevel;
  env_webhook_configured?: boolean;
}

export interface WebhookTestResult {
  ok: boolean;
  status_code?: number;
  error?: string;
}

export interface PushVapidKeyResponse {
  public_key: string;
  subject: string;
}

export interface PushSubscriptionInfo {
  id: number;
  endpoint_host: string;
  endpoint_hash: string;
  label: string;
  user_agent: string;
  created_at: string;
  updated_at: string;
  last_success_at: string | null;
  last_error: string;
}

export interface PushStatusResponse {
  vapid_ready: boolean;
  public_key: string;
  push_notify_level: NotifyLevel;
  subscription_count: number;
  subscriptions: PushSubscriptionInfo[];
}

export interface PushSubscribeResult {
  subscribed: boolean;
  subscription: PushSubscriptionInfo;
  subscription_count: number;
}

export interface PushDeliveryItemResult {
  id: number | null;
  endpoint_host: string;
  ok: boolean;
  status_code: number | null;
  removed: boolean;
  error: string;
}

export interface PushTestResult {
  ok: boolean;
  sent: number;
  failed: number;
  removed: number;
  results: PushDeliveryItemResult[];
  error?: string;
}

export interface ExplainPayload {
  kind: string;
  target: string;
  title: string;
  filename: string;
  uri: string;
  markdown: string;
  severity?: string;
  candidate_domains?: string[];
  alert_count?: number;
}

export interface LogFilters {
  search?: string;
  client_ip?: string;
  outcome?: string;
  tag?: string;
  since?: string;
  until?: string;
  bucketLabel?: string;
}

export interface AuthSession {
  admin_auth_enabled: boolean;
  authenticated: boolean;
}

export interface PairingCode {
  id: string;
  code: string;
  expires_in: number;
}

export type PairingState =
  | "open"
  | "used"
  | "expired"
  | "cancelled"
  | "replaced"
  | "blocked";

export class ApiError extends Error {
  status: number;
  detail: string;

  constructor(status: number, detail: string) {
    super(`HTTP ${status}: ${detail}`);
    this.name = "ApiError";
    this.status = status;
    this.detail = detail;
  }
}

let unauthorizedHandler: (() => void) | null = null;

export function setUnauthorizedHandler(handler: (() => void) | null): void {
  unauthorizedHandler = handler;
}

async function parseErrorDetail(res: Response): Promise<string> {
  const text = await res.text();
  if (!text) return res.statusText || "Request failed";
  try {
    const parsed = JSON.parse(text) as { detail?: unknown };
    if (typeof parsed.detail === "string" && parsed.detail.trim()) {
      return parsed.detail;
    }
  } catch {
    // Fall back to raw response text.
  }
  return text;
}

async function requestApi(
  url: string,
  init?: RequestInit,
  options?: { notifyOnUnauthorized?: boolean; jsonContentType?: boolean }
): Promise<Response> {
  const notifyOnUnauthorized = options?.notifyOnUnauthorized ?? true;
  const jsonContentType = options?.jsonContentType ?? true;

  const headers = new Headers(init?.headers);
  if (jsonContentType && !headers.has("Content-Type")) {
    headers.set("Content-Type", "application/json");
  }
  if (!headers.has("X-Requested-With")) {
    headers.set("X-Requested-With", "fetch");
  }

  const res = await fetch(url, {
    ...init,
    credentials: "same-origin",
    headers,
  });

  if (!res.ok) {
    const detail = await parseErrorDetail(res);
    if (res.status === 401 && notifyOnUnauthorized) {
      unauthorizedHandler?.();
    }
    throw new ApiError(res.status, detail);
  }
  return res;
}

async function fetchJson<T>(
  url: string,
  init?: RequestInit,
  options?: { notifyOnUnauthorized?: boolean }
): Promise<T> {
  const res = await requestApi(url, init, {
    notifyOnUnauthorized: options?.notifyOnUnauthorized,
    jsonContentType: true,
  });
  return res.json() as Promise<T>;
}

function buildLogSearchParams(filters: LogFilters): URLSearchParams {
  const params = new URLSearchParams();
  if (filters.search) params.set("search", filters.search);
  if (filters.client_ip) params.set("client_ip", filters.client_ip);
  if (filters.outcome) params.set("outcome", filters.outcome);
  if (filters.tag) params.set("tag", filters.tag);
  if (filters.since) params.set("since", filters.since);
  if (filters.until) params.set("until", filters.until);
  return params;
}

async function fetchText(
  url: string,
  init?: RequestInit,
  options?: { notifyOnUnauthorized?: boolean }
): Promise<string> {
  const res = await requestApi(url, init, {
    notifyOnUnauthorized: options?.notifyOnUnauthorized,
    jsonContentType: false,
  });
  return res.text();
}

export const api = {
  streamUrl: "/api/stream",
  getHealth: () =>
    fetchJson<HealthStatus>("/api/health", undefined, {
      notifyOnUnauthorized: false,
    }),
  getAuthSession: () =>
    fetchJson<AuthSession>("/api/auth/session", undefined, {
      notifyOnUnauthorized: false,
    }),
  login: (token: string, staySignedIn: boolean) =>
    fetchJson<AuthSession>(
      "/api/auth/login",
      {
        method: "POST",
        body: JSON.stringify({ token, stay_signed_in: staySignedIn }),
      },
      { notifyOnUnauthorized: false }
    ),
  logout: () =>
    fetchJson<AuthSession>(
      "/api/auth/logout",
      { method: "POST" },
      { notifyOnUnauthorized: false }
    ),
  logoutEverywhere: () =>
    fetchJson<AuthSession>("/api/auth/logout-all", { method: "POST" }),
  getPairingAddresses: () =>
    fetchJson<{ addresses: string[] }>("/api/auth/pairing"),
  createPairingCode: () =>
    fetchJson<PairingCode>("/api/auth/pairing", { method: "POST" }),
  getPairingState: (id: string) =>
    fetchJson<{ state: PairingState; expires_in: number }>(
      `/api/auth/pairing/${encodeURIComponent(id)}`
    ),
  cancelPairingCode: (id: string) =>
    fetchJson<{ cancelled: boolean }>(
      `/api/auth/pairing/${encodeURIComponent(id)}`,
      { method: "DELETE" },
      { notifyOnUnauthorized: false }
    ),
  redeemPairingCode: (code: string, staySignedIn: boolean) =>
    fetchJson<AuthSession>(
      "/api/auth/pairing/redeem",
      {
        method: "POST",
        body: JSON.stringify({ code, stay_signed_in: staySignedIn }),
      },
      { notifyOnUnauthorized: false }
    ),
  getOverview: () => fetchJson<Overview>("/api/overview"),
  getTimeline: (range: "1h" | "24h" | "7d") =>
    fetchJson<TimelineBucket[]>(`/api/timeline?range=${range}`),
  getAnalytics: (range: "1h" | "24h" | "7d") =>
    fetchJson<AnalyticsPayload>(`/api/analytics?range=${range}`),
  getRouterStatus: () => fetchJson<RouterStatusPayload>("/api/router/status"),
  getWireGuardHistory: (range: "24h" | "7d" | "30d" = "7d") =>
    fetchJson<WireGuardHistoryPayload>(`/api/wireguard/history?range=${range}`),
  getLogUploads: () => fetchJson<LogUploads>("/api/logs/uploads?hours=168"),
  getWifi: () => fetchJson<WifiStatusPayload>("/api/wifi"),
  getAlerts: (status = "open", severity = "all") =>
    fetchJson<AlertItem[]>(`/api/alerts?status=${status}&severity=${severity}`),
  ackAlert: (id: number) => fetchJson<AlertItem>(`/api/alerts/${id}/ack`, { method: "POST" }),
  ackAllAlerts: (
    filter?:
      | "all"
      | "normal"
      | "worth_a_look"
      | "suspicious"
      | AckAlertsFilter
  ) => {
    const payload: AckAlertsFilter =
      typeof filter === "string"
        ? { severity: filter }
        : filter
        ? { ...filter }
        : {};
    return fetchJson<{ acknowledged: number }>("/api/alerts/ack-all", {
      method: "POST",
      body: JSON.stringify(payload),
    });
  },
  reopenAlert: (id: number) => fetchJson<AlertItem>(`/api/alerts/${id}/reopen`, { method: "POST" }),
  explainAlert: (id: number) => fetchJson<ExplainPayload>(`/api/alerts/${id}/explain`),
  explainAlertsBatch: (body?: {
    status?: "open" | "acknowledged" | "all";
    severity?: "all" | "normal" | "worth_a_look" | "suspicious";
    rule_id?: string;
    limit?: number;
  }) =>
    fetchJson<ExplainPayload>("/api/alerts/explain", {
      method: "POST",
      body: JSON.stringify(body ?? {}),
    }),
  getMutes: () => fetchJson<MuteRule[]>("/api/mutes"),
  createMute: (body: {
    rule_id: string;
    client_mac?: string;
    domain_suffix?: string;
    expires_hours?: number | null;
    reason?: string;
  }) => fetchJson<MuteRule>("/api/mutes", { method: "POST", body: JSON.stringify(body) }),
  deleteMute: (id: number) => fetchJson<{ deleted: boolean }>(`/api/mutes/${id}`, { method: "DELETE" }),
  getDevices: (category = "all") =>
    fetchJson<DeviceSummary[]>(`/api/devices?category=${category}`),
  getDeviceDetail: (mac: string) =>
    fetchJson<DeviceDetail>(`/api/devices/${encodeURIComponent(mac)}`),
  patchDevice: (
    mac: string,
    body: {
      custom_name?: string;
      category?: string;
      notes?: string;
      trusted?: boolean;
      can_sleep?: boolean;
    }
  ) =>
    fetchJson<DeviceSummary>(`/api/devices/${encodeURIComponent(mac)}`, {
      method: "PATCH",
      body: JSON.stringify(body),
    }),
  deleteDevice: (mac: string) =>
    fetchJson<{ deleted: boolean; mac: string }>(`/api/devices/${encodeURIComponent(mac)}`, {
      method: "DELETE",
    }),
  explainDevice: (mac: string) =>
    fetchJson<ExplainPayload>(`/api/devices/${encodeURIComponent(mac)}/explain`),
  getLogs: (filters: LogFilters) => {
    const params = buildLogSearchParams(filters);
    params.set("limit", "150");
    return fetchJson<DnsLogItem[]>(`/api/logs?${params.toString()}`);
  },
  getLogsPaged: (
    filters: LogFilters,
    opts: { grouped: boolean; limit: number; offset: number }
  ) => {
    const params = buildLogSearchParams(filters);
    params.set("grouped", String(opts.grouped));
    params.set("limit", String(opts.limit));
    params.set("offset", String(opts.offset));
    return fetchJson<PagedDnsLogs>(`/api/logs/paged?${params.toString()}`);
  },
  exportLogs: async (format: "csv" | "json", filters: LogFilters): Promise<string> => {
    const params = buildLogSearchParams(filters);
    params.set("format", format);
    params.set("limit", "2000");
    const res = await requestApi(`/api/logs/export?${params.toString()}`, undefined, {
      jsonContentType: false,
    });
    const blob = await res.blob();
    const filename = format === "json" ? "openwrt-dns-logs.json" : "openwrt-dns-logs.csv";
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
    return filename;
  },
  explainLog: (id: number) => fetchJson<ExplainPayload>(`/api/logs/${id}/explain`),
  explainSlice: (filters: LogFilters) =>
    fetchJson<ExplainPayload>("/api/logs/explain", {
      method: "POST",
      body: JSON.stringify({
        search: filters.search,
        client_ip: filters.client_ip,
        outcome: filters.outcome,
        tag: filters.tag,
        since: filters.since,
        until: filters.until,
        limit: 50,
      }),
    }),
  getSettings: () => fetchJson<WatchdogSettings>("/api/settings"),
  patchSettings: (body: Partial<WatchdogSettings>) =>
    fetchJson<WatchdogSettings>("/api/settings", {
      method: "PATCH",
      body: JSON.stringify(body),
    }),
  testWebhook: (body?: { webhook_url?: string; webhook_format?: string }) =>
    fetchJson<WebhookTestResult>("/api/webhook/test", {
      method: "POST",
      body: JSON.stringify(body ?? {}),
    }),
  getPushVapidPublicKey: () =>
    fetchJson<PushVapidKeyResponse>("/api/push/vapid-public-key"),
  getPushStatus: () => fetchJson<PushStatusResponse>("/api/push/status"),
  subscribePush: (body: {
    endpoint: string;
    keys: { p256dh: string; auth: string };
    label?: string;
  }) =>
    fetchJson<PushSubscribeResult>("/api/push/subscribe", {
      method: "POST",
      body: JSON.stringify(body),
    }),
  unsubscribePush: (body: { endpoint?: string; id?: number }) =>
    fetchJson<{ deleted: boolean; subscription_count: number }>(
      "/api/push/unsubscribe",
      {
        method: "POST",
        body: JSON.stringify(body),
      }
    ),
  deletePushSubscription: (id: number) =>
    fetchJson<{ deleted: boolean; subscription_count: number }>(
      `/api/push/subscriptions/${id}`,
      { method: "DELETE" }
    ),
  testPush: (body?: { endpoint?: string }) =>
    fetchJson<PushTestResult>("/api/push/test", {
      method: "POST",
      body: JSON.stringify(body ?? {}),
    }),
  simulate: () => fetchJson<unknown>("/api/simulate", { method: "POST" }),
  getContextDoc: () => fetchText("/api/context"),
};
