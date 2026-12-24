import type { AlertItem } from "../api";

export type AlertFilterMode =
  | "all"
  | "suspicious"
  | "worth_a_look"
  | "acknowledged";

export type AlertSeverity = AlertItem["severity"];

export interface AlertRuleGroup {
  ruleId: string;
  label: string;
  highestSeverity: AlertSeverity;
  alertCount: number;
  openCount: number;
  totalHits: number;
  latestSeenAt: string;
  latestSeenMs: number;
  uniqueDevices: number;
  alerts: AlertItem[];
}

export const RULE_LABELS: Readonly<Record<string, string>> = Object.freeze({
  wan_down: "WAN Down",
  wan_outage: "WAN Outage",
  wan_interface_errors: "WAN Interface Errors",
  eth_port_degraded: "Ethernet Port Degraded",
  router_high_temp: "Router High Temp",
  router_high_memory: "Router High Memory",
  openwrt_update: "OpenWrt Update",
  suspicious_domain: "Suspicious Domain",
  dns_tunneling: "DNS Tunneling",
  doh_canary: "DoH Canary",
  doh_bypass_canary: "DoH Bypass Canary",
  new_domain_burst: "New Domain Burst",
  query_spike: "Query Spike",
  nxdomain_burst: "NXDOMAIN Burst",
  servfail_spike: "SERVFAIL Spike",
  wifi_auth_failure_burst: "Wi-Fi Auth Failures",
  wifi_auth_failure: "Wi-Fi Auth Failure",
  weak_wifi_signal: "Weak Wi-Fi Signal",
  new_device: "New Device",
  mac_ip_change: "MAC / IP Change",
});

const TOKEN_LABELS: Readonly<Record<string, string>> = Object.freeze({
  arp: "ARP",
  dhcp: "DHCP",
  dns: "DNS",
  doh: "DoH",
  eth: "Ethernet",
  ip: "IP",
  ipv6: "IPv6",
  lan: "LAN",
  mac: "MAC",
  nxdomain: "NXDOMAIN",
  servfail: "SERVFAIL",
  txt: "TXT",
  wan: "WAN",
  wg: "WireGuard",
  wifi: "Wi-Fi",
});

export function severityRank(severity: AlertSeverity): number {
  if (severity === "suspicious") return 3;
  if (severity === "worth_a_look") return 2;
  return 1;
}

export function formatRuleLabel(ruleId: string): string {
  const trimmed = ruleId.trim();
  if (!trimmed) return "Unknown Rule";
  const known = RULE_LABELS[trimmed.toLowerCase()];
  if (known) return known;
  return trimmed
    .split(/[_-]+/)
    .filter(Boolean)
    .map((part) => {
      const lower = part.toLowerCase();
      if (TOKEN_LABELS[lower]) return TOKEN_LABELS[lower];
      return lower.charAt(0).toUpperCase() + lower.slice(1);
    })
    .join(" ");
}

function parseTimestampMs(iso: string | null | undefined): number {
  if (!iso) return 0;
  const parsed = Date.parse(iso);
  return Number.isFinite(parsed) ? parsed : 0;
}

function normalizeRuleId(ruleId: string | null | undefined): string {
  const trimmed = (ruleId ?? "").trim();
  return trimmed || "unknown";
}

function compareAlerts(a: AlertItem, b: AlertItem): number {
  const sevDiff = severityRank(b.severity) - severityRank(a.severity);
  if (sevDiff !== 0) return sevDiff;
  const tsDiff =
    parseTimestampMs(b.last_seen_at || b.created_at) -
    parseTimestampMs(a.last_seen_at || a.created_at);
  if (tsDiff !== 0) return tsDiff;
  return b.id - a.id;
}

export function groupAlertsByRule(
  alerts: readonly AlertItem[]
): AlertRuleGroup[] {
  if (alerts.length === 0) return [];

  const buckets = new Map<string, AlertItem[]>();
  for (const alert of alerts) {
    const key = normalizeRuleId(alert.rule_id);
    const list = buckets.get(key);
    if (list) {
      list.push(alert);
    } else {
      buckets.set(key, [alert]);
    }
  }

  const groups: AlertRuleGroup[] = [];
  for (const [ruleId, items] of buckets.entries()) {
    const sortedItems = [...items].sort(compareAlerts);
    let highestSeverity: AlertSeverity = "normal";
    let openCount = 0;
    let totalHits = 0;
    let latestSeenAt = "";
    let latestSeenMs = -1;
    const devices = new Set<string>();

    for (const item of sortedItems) {
      if (severityRank(item.severity) > severityRank(highestSeverity)) {
        highestSeverity = item.severity;
      }
      if (item.status === "open") {
        openCount += 1;
      }
      const hits =
        typeof item.hit_count === "number" &&
        Number.isFinite(item.hit_count) &&
        item.hit_count > 0
          ? item.hit_count
          : 1;
      totalHits += hits;

      const tsRaw = item.last_seen_at || item.created_at || "";
      const tsMs = parseTimestampMs(tsRaw);
      if (
        tsMs > latestSeenMs ||
        (tsMs === latestSeenMs && tsRaw > latestSeenAt)
      ) {
        latestSeenMs = tsMs;
        latestSeenAt = tsRaw;
      }

      const deviceKey = (item.client_mac || item.client_ip || "")
        .trim()
        .toLowerCase();
      if (deviceKey && deviceKey !== "upstream") {
        devices.add(deviceKey);
      }
    }

    groups.push({
      ruleId,
      label: formatRuleLabel(ruleId),
      highestSeverity,
      alertCount: sortedItems.length,
      openCount,
      totalHits,
      latestSeenAt,
      latestSeenMs: Math.max(0, latestSeenMs),
      uniqueDevices: devices.size,
      alerts: sortedItems,
    });
  }

  groups.sort((a, b) => {
    const sevDiff =
      severityRank(b.highestSeverity) - severityRank(a.highestSeverity);
    if (sevDiff !== 0) return sevDiff;
    const tsDiff = b.latestSeenMs - a.latestSeenMs;
    if (tsDiff !== 0) return tsDiff;
    const countDiff = b.alertCount - a.alertCount;
    if (countDiff !== 0) return countDiff;
    const hitDiff = b.totalHits - a.totalHits;
    if (hitDiff !== 0) return hitDiff;
    return a.ruleId.localeCompare(b.ruleId);
  });

  return groups;
}

export function shouldDefaultToGrouped(
  alerts: readonly AlertItem[],
  filter: AlertFilterMode
): boolean {
  if (filter === "acknowledged" || alerts.length < 2) return false;
  const seen = new Set<string>();
  for (const alert of alerts) {
    if (alert.status !== "open") continue;
    const key = normalizeRuleId(alert.rule_id);
    if (seen.has(key)) return true;
    seen.add(key);
  }
  return false;
}

export function findRuleIdForAlert(
  alerts: readonly AlertItem[],
  alertId: number | null | undefined
): string | null {
  if (alertId == null) return null;
  const match = alerts.find((a) => a.id === alertId);
  return match ? normalizeRuleId(match.rule_id) : null;
}

export function countOpenAlertsBySeverity(
  alerts: readonly AlertItem[],
  severity: AlertSeverity
): number {
  let count = 0;
  for (const alert of alerts) {
    if (alert.status === "open" && alert.severity === severity) {
      count += 1;
    }
  }
  return count;
}

export function countStaleOpenAlerts(
  alerts: readonly AlertItem[],
  olderThanHours: number,
  nowMs: number = Date.now()
): number {
  if (!Number.isFinite(olderThanHours) || olderThanHours <= 0) return 0;
  const cutoffMs = nowMs - olderThanHours * 3_600_000;
  let count = 0;
  for (const alert of alerts) {
    if (alert.status !== "open") continue;
    const tsMs = parseTimestampMs(alert.last_seen_at || alert.created_at);
    if (tsMs > 0 && tsMs < cutoffMs) {
      count += 1;
    }
  }
  return count;
}
