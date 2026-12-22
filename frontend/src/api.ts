export interface Overview {
  device_count: number;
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
}

export interface TimelineBucket {
  label: string;
  since: string;
  until: string;
  forwarded: number;
  cached: number;
  blocked: number;
  error: number;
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
  hostname: string;
  custom_name: string;
  vendor: string;
  category: string;
  notes: string;
  can_sleep: number;
  first_seen: string;
  last_seen: string;
  trusted: number;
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
  raw_line: string;
}

export interface ExplainPayload {
  kind: string;
  target: string;
  title: string;
  filename: string;
  uri: string;
  markdown: string;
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

async function fetchJson<T>(url: string, init?: RequestInit): Promise<T> {
  const res = await fetch(url, {
    headers: {
      "Content-Type": "application/json",
      "X-Requested-With": "fetch",
    },
    ...init,
  });
  if (!res.ok) {
    throw new Error(`HTTP ${res.status}: ${await res.text()}`);
  }
  return res.json() as Promise<T>;
}

export const api = {
  getOverview: () => fetchJson<Overview>("/api/overview"),
  getTimeline: (range: "1h" | "24h" | "7d") =>
    fetchJson<TimelineBucket[]>(`/api/timeline?range=${range}`),
  getAlerts: (status = "open", severity = "all") =>
    fetchJson<AlertItem[]>(`/api/alerts?status=${status}&severity=${severity}`),
  ackAlert: (id: number) => fetchJson<AlertItem>(`/api/alerts/${id}/ack`, { method: "POST" }),
  reopenAlert: (id: number) => fetchJson<AlertItem>(`/api/alerts/${id}/reopen`, { method: "POST" }),
  explainAlert: (id: number) => fetchJson<ExplainPayload>(`/api/alerts/${id}/explain`),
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
    body: { custom_name?: string; category?: string; notes?: string; trusted?: boolean }
  ) =>
    fetchJson<DeviceSummary>(`/api/devices/${encodeURIComponent(mac)}`, {
      method: "PATCH",
      body: JSON.stringify(body),
    }),
  explainDevice: (mac: string) =>
    fetchJson<ExplainPayload>(`/api/devices/${encodeURIComponent(mac)}/explain`),
  getLogs: (filters: LogFilters) => {
    const params = new URLSearchParams();
    if (filters.search) params.set("search", filters.search);
    if (filters.client_ip) params.set("client_ip", filters.client_ip);
    if (filters.outcome) params.set("outcome", filters.outcome);
    if (filters.tag) params.set("tag", filters.tag);
    if (filters.since) params.set("since", filters.since);
    if (filters.until) params.set("until", filters.until);
    params.set("limit", "150");
    return fetchJson<DnsLogItem[]>(`/api/logs?${params.toString()}`);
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
  simulate: () => fetchJson<unknown>("/api/simulate", { method: "POST" }),
  getContextDoc: async () => {
    const res = await fetch("/api/context");
    if (!res.ok) throw new Error("Failed to load NETWORK_CONTEXT.md");
    return res.text();
  },
};
