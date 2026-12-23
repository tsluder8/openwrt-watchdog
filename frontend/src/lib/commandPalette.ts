import type { AlertItem, DeviceSummary } from "../api";

export type PaletteTabKey =
  | "overview"
  | "topology"
  | "router"
  | "devices"
  | "dns"
  | "alerts"
  | "context";

export type PaletteAlertFilter =
  | "all"
  | "suspicious"
  | "worth_a_look"
  | "acknowledged";

export type PaletteItemGroup =
  | "DNS Filter"
  | "Navigation"
  | "Devices"
  | "Open Alerts";

export type PaletteBadgeTone =
  | "default"
  | "primary"
  | "success"
  | "warning"
  | "error";

export type PaletteAction =
  | { kind: "tab"; tab: PaletteTabKey }
  | { kind: "settings" }
  | { kind: "device"; mac: string }
  | {
      kind: "alert";
      alertId: number;
      severity: AlertItem["severity"];
      filter: PaletteAlertFilter;
      title: string;
    }
  | { kind: "filter_dns_domain"; domain: string };

export interface PaletteItem {
  id: string;
  group: PaletteItemGroup;
  title: string;
  subtitle: string;
  badge?: string;
  badgeTone?: PaletteBadgeTone;
  action: PaletteAction;
}

export interface PaletteSearchInput {
  query: string;
  devices: readonly DeviceSummary[];
  alerts: readonly AlertItem[];
  currentTab?: PaletteTabKey;
  maxDevices?: number;
  maxAlerts?: number;
}

export interface PaletteSearchResult {
  items: PaletteItem[];
  groups: { group: PaletteItemGroup; items: PaletteItem[] }[];
  dnsFilterPromoted: boolean;
}

interface NavDefinition {
  id: string;
  title: string;
  subtitle: string;
  keywords: string;
  action: { kind: "tab"; tab: PaletteTabKey } | { kind: "settings" };
}

const NAV_ITEMS: readonly NavDefinition[] = [
  {
    id: "nav:overview",
    title: "Overview",
    subtitle: "WAN throughput, router vitals, ports, Wi-Fi & live network summary",
    keywords: "overview home dashboard wan throughput latency vitals ports summary",
    action: { kind: "tab", tab: "overview" },
  },
  {
    id: "nav:topology",
    title: "Topology",
    subtitle: "Interactive map of WAN, router, switches, Wi-Fi radios & clients",
    keywords: "topology map graph network tree switch ports radios wifi clients",
    action: { kind: "tab", tab: "topology" },
  },
  {
    id: "nav:router",
    title: "Router & Wi-Fi",
    subtitle: "Telemetry, WAN probes, Ethernet ports, Wi-Fi radios & WireGuard",
    keywords: "router wifi wan telemetry eth ports wireguard uptime cpu temp signal roaming",
    action: { kind: "tab", tab: "router" },
  },
  {
    id: "nav:devices",
    title: "Devices",
    subtitle: "LAN device roster, vendors, wired ports & trust",
    keywords: "devices roster lan clients hosts mac ip wired wireless inventory",
    action: { kind: "tab", tab: "devices" },
  },
  {
    id: "nav:dns",
    title: "DNS",
    subtitle: "DNS query timeline, analytics, top domains & live dnsmasq stream",
    keywords: "dns stream logs analytics top domains talkers blocked nxdomain queries",
    action: { kind: "tab", tab: "dns" },
  },
  {
    id: "nav:alerts",
    title: "Alerts",
    subtitle: "Open security & network anomaly alerts and mute rules",
    keywords: "alerts feed security incidents suspicious worth a look mutes",
    action: { kind: "tab", tab: "alerts" },
  },
  {
    id: "nav:context",
    title: "Agent Context",
    subtitle: "NETWORK_CONTEXT.md schema & read-only SQLite guide",
    keywords: "agent context network_context docs sqlite schema",
    action: { kind: "tab", tab: "context" },
  },
  {
    id: "nav:settings",
    title: "Settings",
    subtitle: "Rule thresholds, webhooks & Web Push alerts",
    keywords: "settings config thresholds webhook push notifications preferences",
    action: { kind: "settings" },
  },
];

const DNS_PREFIX_RE = /^(?:dns|domain|logs?)\s*:\s*(.*)$/i;
const URL_SCHEME_RE = /^https?:\/\//i;
const IPV4_LIKE_RE = /^\d+(?:\.\d+)*$/;
const DOMAIN_CHARS_RE = /^[a-z0-9._-]+$/i;

function normalizeDomainCandidate(raw: string): string {
  const trimmed = raw.trim();
  if (!trimmed) return "";
  const withoutScheme = trimmed.replace(URL_SCHEME_RE, "");
  const hostPart = withoutScheme.split(/[/?#]/, 1)[0] ?? "";
  return hostPart.replace(/^\.+|\.+$/g, "").trim();
}

export function extractExplicitDnsQuery(raw: string): string | null {
  const match = raw.trim().match(DNS_PREFIX_RE);
  if (!match) return null;
  const candidate = normalizeDomainCandidate(match[1] ?? "");
  return candidate.length > 0 ? candidate : null;
}

export function looksLikeDomainQuery(raw: string): boolean {
  const trimmed = raw.trim();
  if (!trimmed || /\s/.test(trimmed)) return false;
  const candidate = normalizeDomainCandidate(trimmed);
  if (candidate.length < 3 || !candidate.includes(".")) return false;
  if (IPV4_LIKE_RE.test(candidate)) return false;
  if (!/[a-z]/i.test(candidate)) return false;
  return DOMAIN_CHARS_RE.test(candidate);
}

function isDelimiter(ch: string): boolean {
  return (
    ch === " " ||
    ch === "-" ||
    ch === "_" ||
    ch === "." ||
    ch === ":" ||
    ch === "/"
  );
}

function isSubsequence(needle: string, haystack: string): boolean {
  if (needle.length < 2 || needle.length > haystack.length) return false;
  let ni = 0;
  for (let hi = 0; hi < haystack.length && ni < needle.length; hi++) {
    if (haystack[hi] === needle[ni]) ni++;
  }
  return ni === needle.length;
}

function scoreSingleToken(token: string, rawField: string): number {
  if (!rawField) return 0;
  const field = rawField.toLowerCase();
  if (field === token) return 100;
  if (field.startsWith(token)) return 75;

  const idx = field.indexOf(token);
  if (idx > 0) {
    return isDelimiter(field[idx - 1]) ? 55 : 35;
  }
  if (idx === 0) return 75;

  // Allow compact subsequence matching for short single-word shortcuts (e.g. "rtr" -> "router")
  if (token.length >= 3 && token.length <= 8 && isSubsequence(token, field)) {
    return 12;
  }
  return 0;
}

interface WeightedField {
  value: string;
  weight: number;
}

function scoreWeightedFields(
  tokens: readonly string[],
  fields: readonly WeightedField[]
): number {
  if (tokens.length === 0) return 0;
  let total = 0;
  for (const token of tokens) {
    let best = 0;
    for (const field of fields) {
      if (!field.value) continue;
      const base = scoreSingleToken(token, field.value);
      if (base > 0) {
        const weighted = base * field.weight;
        if (weighted > best) best = weighted;
      }
    }
    if (best === 0) return 0;
    total += best;
  }
  return total;
}

function deviceDisplayName(device: DeviceSummary): string {
  return (
    device.custom_name?.trim() ||
    device.hostname?.trim() ||
    device.ip?.trim() ||
    device.mac
  );
}

function deviceSubtitle(device: DeviceSummary): string {
  const parts: string[] = [];
  if (device.ip) parts.push(device.ip);
  if (device.mac) parts.push(device.mac);
  if (device.vendor) parts.push(device.vendor);
  if (device.wired_port) {
    parts.push(`port ${device.wired_port}`);
  } else if (device.wifi_ssid) {
    parts.push(`Wi-Fi ${device.wifi_ssid}`);
  }
  return parts.join(" • ");
}

function severityRank(severity: AlertItem["severity"]): number {
  if (severity === "suspicious") return 3;
  if (severity === "worth_a_look") return 2;
  return 1;
}

export function alertSeverityToFilter(
  severity: AlertItem["severity"]
): PaletteAlertFilter {
  if (severity === "suspicious") return "suspicious";
  if (severity === "worth_a_look") return "worth_a_look";
  return "all";
}

function alertBadge(severity: AlertItem["severity"]): {
  badge: string;
  badgeTone: PaletteBadgeTone;
} {
  if (severity === "suspicious") {
    return { badge: "suspicious", badgeTone: "error" };
  }
  if (severity === "worth_a_look") {
    return { badge: "worth a look", badgeTone: "warning" };
  }
  return { badge: "normal", badgeTone: "default" };
}

function alertSubtitle(alert: AlertItem): string {
  const parts: string[] = [alert.rule_id];
  if (alert.client_ip) parts.push(alert.client_ip);
  if (typeof alert.evidence?.domain === "string" && alert.evidence.domain) {
    parts.push(alert.evidence.domain);
  } else if (alert.summary) {
    parts.push(alert.summary);
  }
  return parts.join(" • ");
}

export function buildPaletteSearch(
  input: PaletteSearchInput
): PaletteSearchResult {
  const trimmed = input.query.trim();
  const maxDevices = input.maxDevices ?? 8;
  const maxAlerts = input.maxAlerts ?? 6;
  const explicitDns = extractExplicitDnsQuery(trimmed);
  const isDomainLike = !explicitDns && looksLikeDomainQuery(trimmed);
  const dnsFilterPromoted = Boolean(explicitDns || isDomainLike);

  const tokens = trimmed
    .toLowerCase()
    .split(/\s+/)
    .filter(Boolean);

  // 1. Navigation items
  const navResults: PaletteItem[] = [];
  if (tokens.length === 0) {
    for (const nav of NAV_ITEMS) {
      const isCurrent =
        nav.action.kind === "tab" && nav.action.tab === input.currentTab;
      navResults.push({
        id: nav.id,
        group: "Navigation",
        title: nav.title,
        subtitle: nav.subtitle,
        badge: isCurrent ? "current" : undefined,
        badgeTone: isCurrent ? "primary" : undefined,
        action: nav.action,
      });
    }
  } else if (!explicitDns) {
    const scoredNav: { item: PaletteItem; score: number }[] = [];
    for (const nav of NAV_ITEMS) {
      const score = scoreWeightedFields(tokens, [
        { value: nav.title, weight: 1.4 },
        { value: nav.action.kind === "tab" ? nav.action.tab : "settings", weight: 1.25 },
        { value: nav.keywords, weight: 0.9 },
        { value: nav.subtitle, weight: 0.7 },
      ]);
      if (score > 0) {
        const isCurrent =
          nav.action.kind === "tab" && nav.action.tab === input.currentTab;
        scoredNav.push({
          score,
          item: {
            id: nav.id,
            group: "Navigation",
            title: nav.title,
            subtitle: nav.subtitle,
            badge: isCurrent ? "current" : undefined,
            badgeTone: isCurrent ? "primary" : undefined,
            action: nav.action,
          },
        });
      }
    }
    scoredNav.sort(
      (a, b) => b.score - a.score || a.item.title.localeCompare(b.item.title)
    );
    for (const entry of scoredNav) navResults.push(entry.item);
  }

  // 2. Devices
  const deviceResults: PaletteItem[] = [];
  if (tokens.length === 0) {
    const sorted = [...input.devices].sort(
      (a, b) =>
        b.open_alerts - a.open_alerts ||
        Number(b.is_online) - Number(a.is_online) ||
        b.queries_24h - a.queries_24h ||
        deviceDisplayName(a).localeCompare(deviceDisplayName(b))
    );
    for (const d of sorted.slice(0, Math.min(4, maxDevices))) {
      deviceResults.push({
        id: `device:${d.mac}`,
        group: "Devices",
        title: deviceDisplayName(d),
        subtitle: deviceSubtitle(d),
        badge: d.is_online ? "online" : "offline",
        badgeTone: d.is_online ? "success" : "default",
        action: { kind: "device", mac: d.mac },
      });
    }
  } else if (!explicitDns) {
    const scoredDevices: { item: PaletteItem; score: number; online: number }[] =
      [];
    for (const d of input.devices) {
      const compactMac = d.mac ? d.mac.replace(/:/g, "") : "";
      const score = scoreWeightedFields(tokens, [
        { value: d.custom_name, weight: 1.4 },
        { value: d.hostname, weight: 1.3 },
        { value: d.ip, weight: 1.25 },
        { value: d.mac, weight: 1.25 },
        { value: compactMac, weight: 1.2 },
        { value: d.vendor, weight: 1.05 },
        { value: d.wired_port ?? "", weight: 1.15 },
        { value: d.wifi_ssid, weight: 0.95 },
        { value: d.category, weight: 0.85 },
        { value: d.notes, weight: 0.7 },
      ]);
      if (score > 0) {
        scoredDevices.push({
          score: score + (d.is_online ? 2 : 0) + (d.open_alerts > 0 ? 1 : 0),
          online: d.is_online ? 1 : 0,
          item: {
            id: `device:${d.mac}`,
            group: "Devices",
            title: deviceDisplayName(d),
            subtitle: deviceSubtitle(d),
            badge: d.is_online ? "online" : "offline",
            badgeTone: d.is_online ? "success" : "default",
            action: { kind: "device", mac: d.mac },
          },
        });
      }
    }
    scoredDevices.sort(
      (a, b) =>
        b.score - a.score ||
        b.online - a.online ||
        a.item.title.localeCompare(b.item.title)
    );
    for (const entry of scoredDevices.slice(0, maxDevices)) {
      deviceResults.push(entry.item);
    }
  }

  // 3. Open Alerts
  const openAlerts = input.alerts.filter((a) => a.status === "open");
  const alertResults: PaletteItem[] = [];
  if (tokens.length === 0) {
    const sorted = [...openAlerts].sort(
      (a, b) =>
        severityRank(b.severity) - severityRank(a.severity) ||
        b.last_seen_at.localeCompare(a.last_seen_at) ||
        b.id - a.id
    );
    for (const a of sorted.slice(0, Math.min(3, maxAlerts))) {
      const { badge, badgeTone } = alertBadge(a.severity);
      alertResults.push({
        id: `alert:${a.id}`,
        group: "Open Alerts",
        title: a.title,
        subtitle: alertSubtitle(a),
        badge,
        badgeTone,
        action: {
          kind: "alert",
          alertId: a.id,
          severity: a.severity,
          filter: alertSeverityToFilter(a.severity),
          title: a.title,
        },
      });
    }
  } else {
    const alertTokens = explicitDns
      ? explicitDns.toLowerCase().split(/\s+/).filter(Boolean)
      : tokens;
    const scoredAlerts: { item: PaletteItem; score: number; sev: number }[] =
      [];
    for (const a of openAlerts) {
      const evidenceDomain =
        typeof a.evidence?.domain === "string" ? a.evidence.domain : "";
      const compactMac = a.client_mac ? a.client_mac.replace(/:/g, "") : "";
      const score = scoreWeightedFields(alertTokens, [
        { value: a.title, weight: 1.35 },
        { value: a.rule_id, weight: 1.25 },
        { value: evidenceDomain, weight: 1.2 },
        { value: a.client_ip ?? "", weight: 1.1 },
        { value: a.client_mac ?? "", weight: 1.1 },
        { value: compactMac, weight: 1.05 },
        { value: a.severity, weight: 1.0 },
        { value: a.summary, weight: 0.85 },
      ]);
      if (score > 0) {
        const { badge, badgeTone } = alertBadge(a.severity);
        scoredAlerts.push({
          score: score + severityRank(a.severity) * 3,
          sev: severityRank(a.severity),
          item: {
            id: `alert:${a.id}`,
            group: "Open Alerts",
            title: a.title,
            subtitle: alertSubtitle(a),
            badge,
            badgeTone,
            action: {
              kind: "alert",
              alertId: a.id,
              severity: a.severity,
              filter: alertSeverityToFilter(a.severity),
              title: a.title,
            },
          },
        });
      }
    }
    scoredAlerts.sort(
      (a, b) =>
        b.score - a.score ||
        b.sev - a.sev ||
        a.item.title.localeCompare(b.item.title)
    );
    for (const entry of scoredAlerts.slice(0, maxAlerts)) {
      alertResults.push(entry.item);
    }
  }

  // 4. DNS domain filter action
  const dnsResults: PaletteItem[] = [];
  if (explicitDns) {
    dnsResults.push({
      id: `dns:${explicitDns}`,
      group: "DNS Filter",
      title: `Filter DNS logs by "${explicitDns}"`,
      subtitle: "Open DNS Stream filtered to matching domains",
      badge: "DNS",
      badgeTone: "primary",
      action: { kind: "filter_dns_domain", domain: explicitDns },
    });
  } else if (isDomainLike) {
    const normalized = normalizeDomainCandidate(trimmed);
    dnsResults.push({
      id: `dns:${normalized}`,
      group: "DNS Filter",
      title: `Filter DNS logs by "${normalized}"`,
      subtitle: "Open DNS Stream filtered to this domain",
      badge: "DNS",
      badgeTone: "primary",
      action: { kind: "filter_dns_domain", domain: normalized },
    });
  } else if (trimmed.length >= 2) {
    dnsResults.push({
      id: `dns:${trimmed}`,
      group: "DNS Filter",
      title: `Filter DNS logs by "${trimmed}"`,
      subtitle: "Switch to DNS Stream and search for this domain or term",
      badge: "DNS",
      badgeTone: "default",
      action: { kind: "filter_dns_domain", domain: trimmed },
    });
  }

  const groupMap: Record<PaletteItemGroup, PaletteItem[]> = {
    "DNS Filter": dnsResults,
    Navigation: navResults,
    Devices: deviceResults,
    "Open Alerts": alertResults,
  };

  const groupOrder: PaletteItemGroup[] = dnsFilterPromoted
    ? ["DNS Filter", "Open Alerts", "Devices", "Navigation"]
    : ["Navigation", "Devices", "Open Alerts", "DNS Filter"];

  const groups: { group: PaletteItemGroup; items: PaletteItem[] }[] = [];
  const items: PaletteItem[] = [];

  for (const group of groupOrder) {
    const list = groupMap[group];
    if (list.length > 0) {
      groups.push({ group, items: list });
      items.push(...list);
    }
  }

  return {
    items,
    groups,
    dnsFilterPromoted,
  };
}
