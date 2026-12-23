import type {
  AlertItem,
  HealthStatus,
  Overview,
  RouterStatusPayload,
} from "../api";
import { probeLabel } from "./wanProbe.ts";

export type HealthTone = "ok" | "warn" | "danger";

export type HealthNavigationTarget =
  | {
      tab: "alerts";
      alertFilter?: "all" | "suspicious" | "worth_a_look";
    }
  | {
      tab: "router";
      section?: "vitals" | "wan" | "wan-probes";
    }
  | {
      tab: "logs";
    };

export interface HealthReason {
  id: string;
  label: string;
  detail: string;
  penalty: number;
  tone: Exclude<HealthTone, "ok">;
  target: HealthNavigationTarget;
}

export interface NetworkHealthInput {
  overview?: Overview | null;
  routerStatus?: RouterStatusPayload | null;
  alerts?: AlertItem[] | null;
  health?: HealthStatus | null;
  nowMs?: number;
}

export interface NetworkHealthResult {
  score: number;
  tone: HealthTone;
  label: "Healthy" | "Degraded" | "Critical";
  summary: string;
  totalPenalty: number;
  reasons: HealthReason[];
  hasData: boolean;
  staleOpenAlerts: number;
  activeAlertWindowHours: number;
}

export const INFRA_ALERT_RULE_IDS: ReadonlySet<string> = new Set([
  "wan_down",
  "router_high_temp",
  "router_high_memory",
  "servfail_spike",
]);

export const HEALTH_SCORE_THRESHOLDS = {
  okMin: 85,
  warnMin: 60,
  telemetryStaleSeconds: 600,
  activeAlertWindowHours: 6,
  wanUptimeWarnPct: 99,
  wanUptimeCriticalPct: 95,
  memWarnPct: 70,
  memCriticalPct: 85,
  load1mWarn: 2.0,
  load1mCritical: 4.0,
  tempWarnC: 60,
  tempCriticalC: 75,
} as const;

export const HEALTH_SCORE_WEIGHTS = {
  wanDown: 45,
  wanAllProbesFailing: 42,
  wanPartialProbesFailing: 16,
  wanUptimeCritical: 18,
  wanUptimeWarn: 8,
  telemetryStale: 16,
  collectorStale: 12,
  memCritical: 16,
  memWarn: 8,
  loadCritical: 16,
  loadWarn: 8,
  tempCritical: 16,
  tempWarn: 7,
  infraSuspiciousAlertEach: 14,
  infraSuspiciousAlertMax: 28,
  suspiciousAlertEach: 6,
  suspiciousAlertMax: 18,
  worthALookAlertEach: 2,
  worthALookAlertMax: 6,
} as const;

function formatAgeBrief(seconds: number | null | undefined): string {
  if (seconds == null || !Number.isFinite(seconds) || seconds < 0) return "";
  if (seconds < 60) return `${Math.round(seconds)}s`;
  if (seconds < 3600) return `${Math.floor(seconds / 60)}m`;
  const hours = Math.floor(seconds / 3600);
  const minutes = Math.floor((seconds % 3600) / 60);
  if (hours < 24) return minutes > 0 ? `${hours}h ${minutes}m` : `${hours}h`;
  return `${Math.floor(hours / 24)}d`;
}

function resolveTone(score: number): HealthTone {
  if (score >= HEALTH_SCORE_THRESHOLDS.okMin) return "ok";
  if (score >= HEALTH_SCORE_THRESHOLDS.warnMin) return "warn";
  return "danger";
}

function toneLabel(tone: HealthTone): NetworkHealthResult["label"] {
  if (tone === "ok") return "Healthy";
  if (tone === "warn") return "Degraded";
  return "Critical";
}

function parseAlertTimestampMs(alert: AlertItem): number | null {
  const raw = alert.last_seen_at || alert.created_at;
  if (!raw || typeof raw !== "string") return null;
  const parsed = Date.parse(raw);
  return Number.isFinite(parsed) ? parsed : null;
}

function isAlertActiveInWindow(
  alert: AlertItem,
  referenceNowMs: number,
  activeWindowMs: number
): boolean {
  const ts = parseAlertTimestampMs(alert);
  if (ts === null) return true;
  return referenceNowMs - ts <= activeWindowMs;
}

interface DirectInfraCoverage {
  wanDown: boolean;
  tempCritical: boolean;
  memCritical: boolean;
}

function isInfraRuleCoveredByDirectCheck(
  ruleId: string,
  coverage: DirectInfraCoverage
): boolean {
  if (ruleId === "wan_down") return coverage.wanDown;
  if (ruleId === "router_high_temp") return coverage.tempCritical;
  if (ruleId === "router_high_memory") return coverage.memCritical;
  return false;
}

export function computeNetworkHealthScore(
  input: NetworkHealthInput
): NetworkHealthResult {
  const { overview, routerStatus, alerts, health, nowMs } = input;
  const hasData = Boolean(
    overview || routerStatus || health || (alerts && alerts.length > 0)
  );

  const activeAlertWindowHours =
    typeof overview?.active_alert_window_hours === "number" &&
    Number.isFinite(overview.active_alert_window_hours) &&
    overview.active_alert_window_hours > 0
      ? overview.active_alert_window_hours
      : HEALTH_SCORE_THRESHOLDS.activeAlertWindowHours;
  const activeWindowMs = activeAlertWindowHours * 3600 * 1000;
  const referenceNowMs =
    typeof nowMs === "number" && Number.isFinite(nowMs) ? nowMs : Date.now();

  const reasons: HealthReason[] = [];
  const latest = routerStatus?.latest ?? null;

  let hasDirectWanDown = false;
  let hasDirectMemCritical = false;
  let hasDirectTempCritical = false;

  // 1. Router-reported WAN link status
  if (latest && latest.wan_up === false) {
    hasDirectWanDown = true;
    const ifaceHint = latest.wan_device ? ` (${latest.wan_device})` : "";
    reasons.push({
      id: "wan_down",
      label: "WAN link down",
      detail: `Router reports WAN link is down${ifaceHint}.`,
      penalty: HEALTH_SCORE_WEIGHTS.wanDown,
      tone: "danger",
      target: { tab: "router", section: "wan" },
    });
  }

  // 2. Host-side WAN probes (current target failures & 24h uptime degradation)
  const wanProbes = routerStatus?.wan_probes ?? null;
  const probeTargets = wanProbes?.targets ?? [];
  const failingTargets = probeTargets.filter((t) => !t.latest_success);
  const allTargetsFailing =
    probeTargets.length > 0 && failingTargets.length === probeTargets.length;

  if (allTargetsFailing) {
    hasDirectWanDown = true;
    const names = failingTargets.map((t) => probeLabel(t.target)).join(", ");
    reasons.push({
      id: "wan_probes_down",
      label: "All WAN probes failing",
      detail: `${failingTargets.length}/${probeTargets.length} host WAN probe targets unreachable (${names}).`,
      penalty: HEALTH_SCORE_WEIGHTS.wanAllProbesFailing,
      tone: "danger",
      target: { tab: "router", section: "wan-probes" },
    });
  } else if (failingTargets.length > 0) {
    const names = failingTargets.map((t) => probeLabel(t.target)).join(", ");
    reasons.push({
      id: "wan_probes_partial",
      label: `${failingTargets.length}/${probeTargets.length} WAN probes failing`,
      detail: `Host WAN probe failing for ${names}.`,
      penalty: HEALTH_SCORE_WEIGHTS.wanPartialProbesFailing,
      tone: "warn",
      target: { tab: "router", section: "wan-probes" },
    });
  }

  const uptimePct = wanProbes?.overall_uptime_pct ?? null;
  if (!allTargetsFailing && uptimePct != null && Number.isFinite(uptimePct)) {
    if (uptimePct < HEALTH_SCORE_THRESHOLDS.wanUptimeCriticalPct) {
      reasons.push({
        id: "wan_uptime_critical",
        label: `WAN uptime ${uptimePct.toFixed(1)}%`,
        detail: `24h host WAN probe uptime is ${uptimePct.toFixed(2)}% (below ${HEALTH_SCORE_THRESHOLDS.wanUptimeCriticalPct}%).`,
        penalty: HEALTH_SCORE_WEIGHTS.wanUptimeCritical,
        tone: "danger",
        target: { tab: "router", section: "wan-probes" },
      });
    } else if (uptimePct < HEALTH_SCORE_THRESHOLDS.wanUptimeWarnPct) {
      reasons.push({
        id: "wan_uptime_warn",
        label: `WAN uptime ${uptimePct.toFixed(1)}%`,
        detail: `24h host WAN probe uptime is ${uptimePct.toFixed(2)}% (below ${HEALTH_SCORE_THRESHOLDS.wanUptimeWarnPct}%).`,
        penalty: HEALTH_SCORE_WEIGHTS.wanUptimeWarn,
        tone: "warn",
        target: { tab: "router", section: "wan-probes" },
      });
    }
  }

  // 3. Telemetry & collector staleness
  const telemetryAgeSeconds = routerStatus?.telemetry_age_seconds ?? null;
  const telemetryStale =
    routerStatus?.telemetry_stale === true ||
    (telemetryAgeSeconds != null &&
      telemetryAgeSeconds > HEALTH_SCORE_THRESHOLDS.telemetryStaleSeconds);

  if (telemetryStale) {
    const ageLabel = formatAgeBrief(telemetryAgeSeconds);
    // Logs without router status means the router is up but its script is not running.
    const lastSyslogMs = Date.parse(
      health?.last_syslog_at ?? overview?.last_syslog_at ?? ""
    );
    const logsArriving =
      referenceNowMs - lastSyslogMs <=
      HEALTH_SCORE_THRESHOLDS.telemetryStaleSeconds * 1000;
    const label = logsArriving
      ? "Router status stopped, logs OK"
      : "Telemetry stale";
    const detail = ageLabel
      ? `Last router telemetry snapshot was ${ageLabel} ago (> 10m threshold).`
      : "Router telemetry snapshot is older than 10 minutes.";
    reasons.push({
      id: "telemetry_stale",
      label: ageLabel ? `${label} · ${ageLabel}` : label,
      detail: logsArriving
        ? `${detail} If this lasts, check that the script, its settings file, and its cron job are still on the router. An OpenWrt upgrade can remove them.`
        : detail,
      penalty: HEALTH_SCORE_WEIGHTS.telemetryStale,
      tone: "warn",
      target: { tab: "router", section: "vitals" },
    });
  } else {
    const collectorStatus = health?.collector_status ?? overview?.collector_status;
    if (collectorStatus === "stale") {
      reasons.push({
        id: "collector_stale",
        label: "Collector stale",
        detail: "No recent syslog or telemetry ingestion from the router.",
        penalty: HEALTH_SCORE_WEIGHTS.collectorStale,
        tone: "warn",
        target: { tab: "router", section: "vitals" },
      });
    }
  }

  // 4. Router hardware vitals (RAM pressure, 1m load average, SoC temperature)
  if (latest) {
    if (
      latest.mem_used_pct != null &&
      Number.isFinite(latest.mem_used_pct)
    ) {
      const memPct = latest.mem_used_pct;
      if (memPct >= HEALTH_SCORE_THRESHOLDS.memCriticalPct) {
        hasDirectMemCritical = true;
        reasons.push({
          id: "router_mem_critical",
          label: `Router RAM ${Math.round(memPct)}%`,
          detail: `Router memory usage is ${memPct.toFixed(1)}% (>= ${HEALTH_SCORE_THRESHOLDS.memCriticalPct}%).`,
          penalty: HEALTH_SCORE_WEIGHTS.memCritical,
          tone: "danger",
          target: { tab: "router", section: "vitals" },
        });
      } else if (memPct >= HEALTH_SCORE_THRESHOLDS.memWarnPct) {
        reasons.push({
          id: "router_mem_warn",
          label: `Router RAM ${Math.round(memPct)}%`,
          detail: `Router memory usage is ${memPct.toFixed(1)}% (>= ${HEALTH_SCORE_THRESHOLDS.memWarnPct}%).`,
          penalty: HEALTH_SCORE_WEIGHTS.memWarn,
          tone: "warn",
          target: { tab: "router", section: "vitals" },
        });
      }
    }

    if (latest.load_1m != null && Number.isFinite(latest.load_1m)) {
      const load1m = latest.load_1m;
      if (load1m >= HEALTH_SCORE_THRESHOLDS.load1mCritical) {
        reasons.push({
          id: "router_load_critical",
          label: `CPU load ${load1m.toFixed(2)}`,
          detail: `Router 1m load average is ${load1m.toFixed(2)} (>= ${HEALTH_SCORE_THRESHOLDS.load1mCritical.toFixed(1)}).`,
          penalty: HEALTH_SCORE_WEIGHTS.loadCritical,
          tone: "danger",
          target: { tab: "router", section: "vitals" },
        });
      } else if (load1m >= HEALTH_SCORE_THRESHOLDS.load1mWarn) {
        reasons.push({
          id: "router_load_warn",
          label: `CPU load ${load1m.toFixed(2)}`,
          detail: `Router 1m load average is ${load1m.toFixed(2)} (>= ${HEALTH_SCORE_THRESHOLDS.load1mWarn.toFixed(1)}).`,
          penalty: HEALTH_SCORE_WEIGHTS.loadWarn,
          tone: "warn",
          target: { tab: "router", section: "vitals" },
        });
      }
    }

    if (latest.temp_c != null && Number.isFinite(latest.temp_c)) {
      const tempC = latest.temp_c;
      if (tempC >= HEALTH_SCORE_THRESHOLDS.tempCriticalC) {
        hasDirectTempCritical = true;
        reasons.push({
          id: "router_temp_critical",
          label: `Router temp ${tempC.toFixed(1)}°C`,
          detail: `Router SoC temperature is ${tempC.toFixed(1)}°C (>= ${HEALTH_SCORE_THRESHOLDS.tempCriticalC}°C).`,
          penalty: HEALTH_SCORE_WEIGHTS.tempCritical,
          tone: "danger",
          target: { tab: "router", section: "vitals" },
        });
      } else if (tempC >= HEALTH_SCORE_THRESHOLDS.tempWarnC) {
        reasons.push({
          id: "router_temp_warn",
          label: `Router temp ${tempC.toFixed(1)}°C`,
          detail: `Router SoC temperature is ${tempC.toFixed(1)}°C (>= ${HEALTH_SCORE_THRESHOLDS.tempWarnC}°C).`,
          penalty: HEALTH_SCORE_WEIGHTS.tempWarn,
          tone: "warn",
          target: { tab: "router", section: "vitals" },
        });
      }
    }
  }

  // 5. Open alerts (time-decayed active window, infrastructure-first split)
  const openAlertsFromList = (alerts ?? []).filter((a) => a.status === "open");
  const openSuspiciousFromList = openAlertsFromList.filter(
    (a) => a.severity === "suspicious"
  );
  const openWorthFromList = openAlertsFromList.filter(
    (a) => a.severity === "worth_a_look"
  );

  const recentOpenSuspiciousFromList = openSuspiciousFromList.filter((a) =>
    isAlertActiveInWindow(a, referenceNowMs, activeWindowMs)
  );
  const recentOpenWorthFromList = openWorthFromList.filter((a) =>
    isAlertActiveInWindow(a, referenceNowMs, activeWindowMs)
  );
  const visibleRecentInfraSuspicious = recentOpenSuspiciousFromList.filter((a) =>
    INFRA_ALERT_RULE_IDS.has(a.rule_id)
  );

  const totalSuspiciousOpen =
    typeof overview?.suspicious_open === "number"
      ? Math.max(0, overview.suspicious_open)
      : openSuspiciousFromList.length;
  const totalWorthALookOpen =
    typeof overview?.worth_a_look_open === "number"
      ? Math.max(0, overview.worth_a_look_open)
      : openWorthFromList.length;

  let recentSuspiciousOpen: number;
  if (typeof overview?.recent_suspicious_open === "number") {
    recentSuspiciousOpen = Math.max(0, overview.recent_suspicious_open);
  } else if (
    openSuspiciousFromList.length > 0 &&
    openSuspiciousFromList.some((a) => parseAlertTimestampMs(a) !== null)
  ) {
    recentSuspiciousOpen = recentOpenSuspiciousFromList.length;
  } else {
    recentSuspiciousOpen = totalSuspiciousOpen;
  }

  let recentWorthALookOpen: number;
  if (typeof overview?.recent_worth_a_look_open === "number") {
    recentWorthALookOpen = Math.max(0, overview.recent_worth_a_look_open);
  } else if (
    openWorthFromList.length > 0 &&
    openWorthFromList.some((a) => parseAlertTimestampMs(a) !== null)
  ) {
    recentWorthALookOpen = recentOpenWorthFromList.length;
  } else {
    recentWorthALookOpen = totalWorthALookOpen;
  }

  let recentInfraSuspiciousOpen: number;
  if (typeof overview?.recent_infra_suspicious_open === "number") {
    recentInfraSuspiciousOpen = Math.min(
      recentSuspiciousOpen,
      Math.max(0, overview.recent_infra_suspicious_open)
    );
  } else {
    recentInfraSuspiciousOpen = Math.min(
      recentSuspiciousOpen,
      visibleRecentInfraSuspicious.length
    );
  }

  const recentAdvisorySuspiciousOpen = Math.max(
    0,
    recentSuspiciousOpen - recentInfraSuspiciousOpen
  );

  const staleOpenAlerts = Math.max(
    0,
    totalSuspiciousOpen +
      totalWorthALookOpen -
      (recentSuspiciousOpen + recentWorthALookOpen)
  );

  // Deduplicate active infra suspicious alerts against direct WAN/vital checks
  const directCoverage: DirectInfraCoverage = {
    wanDown: hasDirectWanDown,
    tempCritical: hasDirectTempCritical,
    memCritical: hasDirectMemCritical,
  };
  const directCoveredSlots =
    (directCoverage.wanDown ? 1 : 0) +
    (directCoverage.tempCritical ? 1 : 0) +
    (directCoverage.memCritical ? 1 : 0);

  let effectiveInfraSuspicious = 0;
  if (recentInfraSuspiciousOpen > 0) {
    if (visibleRecentInfraSuspicious.length >= recentInfraSuspiciousOpen) {
      const uncoveredVisible = visibleRecentInfraSuspicious.filter(
        (a) => !isInfraRuleCoveredByDirectCheck(a.rule_id, directCoverage)
      ).length;
      effectiveInfraSuspicious = Math.min(
        recentInfraSuspiciousOpen,
        uncoveredVisible
      );
    } else {
      const coveredRuleTypes = new Set<string>();
      let uncoveredVisible = 0;
      for (const alert of visibleRecentInfraSuspicious) {
        if (isInfraRuleCoveredByDirectCheck(alert.rule_id, directCoverage)) {
          coveredRuleTypes.add(alert.rule_id);
        } else {
          uncoveredVisible += 1;
        }
      }
      const unseenInfra = Math.max(
        0,
        recentInfraSuspiciousOpen - visibleRecentInfraSuspicious.length
      );
      const remainingDirectSlots = Math.max(
        0,
        directCoveredSlots - coveredRuleTypes.size
      );
      const uncoveredUnseen = Math.max(0, unseenInfra - remainingDirectSlots);
      effectiveInfraSuspicious = uncoveredVisible + uncoveredUnseen;
    }
  }

  if (effectiveInfraSuspicious > 0) {
    const penalty = Math.min(
      HEALTH_SCORE_WEIGHTS.infraSuspiciousAlertMax,
      effectiveInfraSuspicious * HEALTH_SCORE_WEIGHTS.infraSuspiciousAlertEach
    );
    reasons.push({
      id: "alerts_infra_suspicious",
      label: `${effectiveInfraSuspicious} infra ${effectiveInfraSuspicious === 1 ? "alert" : "alerts"}`,
      detail: `${effectiveInfraSuspicious} active infrastructure suspicious ${effectiveInfraSuspicious === 1 ? "alert" : "alerts"} in the last ${activeAlertWindowHours}h.`,
      penalty,
      tone: "danger",
      target: { tab: "alerts", alertFilter: "suspicious" },
    });
  }

  if (recentAdvisorySuspiciousOpen > 0) {
    const penalty = Math.min(
      HEALTH_SCORE_WEIGHTS.suspiciousAlertMax,
      recentAdvisorySuspiciousOpen * HEALTH_SCORE_WEIGHTS.suspiciousAlertEach
    );
    reasons.push({
      id: "alerts_suspicious",
      label: `${recentAdvisorySuspiciousOpen} suspicious ${recentAdvisorySuspiciousOpen === 1 ? "alert" : "alerts"}`,
      detail: `${recentAdvisorySuspiciousOpen} active DNS/advisory suspicious ${recentAdvisorySuspiciousOpen === 1 ? "alert" : "alerts"} in the last ${activeAlertWindowHours}h (capped at -${HEALTH_SCORE_WEIGHTS.suspiciousAlertMax}).`,
      penalty,
      tone: "warn",
      target: { tab: "alerts", alertFilter: "suspicious" },
    });
  }

  if (recentWorthALookOpen > 0) {
    const penalty = Math.min(
      HEALTH_SCORE_WEIGHTS.worthALookAlertMax,
      recentWorthALookOpen * HEALTH_SCORE_WEIGHTS.worthALookAlertEach
    );
    reasons.push({
      id: "alerts_worth_a_look",
      label: `${recentWorthALookOpen} worth-a-look ${recentWorthALookOpen === 1 ? "alert" : "alerts"}`,
      detail: `${recentWorthALookOpen} active worth-a-look ${recentWorthALookOpen === 1 ? "alert" : "alerts"} in the last ${activeAlertWindowHours}h.`,
      penalty,
      tone: "warn",
      target: { tab: "alerts", alertFilter: "worth_a_look" },
    });
  }

  // Sort most severe and highest-impact reasons first
  reasons.sort((a, b) => {
    if (a.tone !== b.tone) {
      return a.tone === "danger" ? -1 : 1;
    }
    return b.penalty - a.penalty;
  });

  const totalPenalty = reasons.reduce((sum, r) => sum + r.penalty, 0);
  const score = Math.max(0, Math.min(100, Math.round(100 - totalPenalty)));
  const tone = resolveTone(score);
  const label = toneLabel(tone);

  const summary = !hasData
    ? "Waiting for router and collector data."
    : reasons.length === 0
    ? staleOpenAlerts > 0
      ? "Live WAN, router, and recent alert signals look healthy."
      : "All monitored WAN, router, and alert signals look healthy."
    : `${reasons.length} active ${reasons.length === 1 ? "factor" : "factors"} impacting network health — click a chip to inspect.`;

  return {
    score,
    tone,
    label,
    summary,
    totalPenalty,
    reasons,
    hasData,
    staleOpenAlerts,
    activeAlertWindowHours,
  };
}
