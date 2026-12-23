import type {
  ServiceCheck,
  ServiceCheckLatest,
  ServiceCheckSummary,
} from "../api";
import { formatAge, TONES } from "./adblockStatus.ts";

export interface ServiceCheckView {
  /** Always shown next to the colour, so state never depends on colour alone. */
  label: string;
  cls: string;
  /** Visible explanation; empty when the service is reachable. */
  detail: string;
  /** e.g. "184 ms"; empty unless the latest check succeeded. */
  response: string;
  /** e.g. "99.3% of 288 checks (24h)"; empty before the first check. */
  uptime: string;
}

/** What the resolver result supports: these look alike to a block or a typo. */
const BLOCKED_DETAILS: Record<string, string> = {
  no_address:
    "DNS returned no address. Your router or DNS provider may block this name, or it may not exist.",
  null_address:
    "DNS returned a null address, which ad blockers use. Your router may block this name.",
  non_public_address:
    "DNS returned a non-public address, so no connection was made. Your router may block this name.",
};

const FAILURE_DETAILS: Record<string, string> = {
  "dns:timeout": "DNS lookup timed out.",
  "dns:resolver_error": "DNS lookup failed. The resolver did not give a usable answer.",
  "connect:timeout": "DNS worked, but the connection timed out.",
  "connect:refused": "DNS worked, but the connection was refused.",
  "connect:unreachable": "DNS worked, but the Watchdog host has no route to the address.",
  "connect:error": "DNS worked, but the connection failed.",
  "tls:timeout": "Connected, but the secure (TLS) handshake timed out.",
  "tls:certificate": "Connected, but the TLS certificate could not be verified.",
  "tls:error": "Connected, but the secure (TLS) handshake failed.",
  "http:timeout": "Connected securely, but no HTTP response arrived in time.",
  "http:closed": "Connected securely, but the connection closed without an HTTP response.",
  "http:invalid_response": "Connected securely, but the reply was not valid HTTP.",
};

const STEP_NAMES = { dns: "DNS", connect: "connection", tls: "TLS", http: "HTTP" };

function latestState(
  latest: ServiceCheckLatest
): Pick<ServiceCheckView, "label" | "cls" | "detail"> {
  if (latest.success) return { label: "Reachable", cls: TONES.success, detail: "" };
  if (latest.internet_down) {
    return {
      label: "Internet down",
      cls: TONES.warning,
      detail: "The internet connection was down, so this says nothing about the service.",
    };
  }
  if (latest.step === "dns" && BLOCKED_DETAILS[latest.reason]) {
    return {
      label: "Possibly blocked",
      cls: TONES.warning,
      detail: BLOCKED_DETAILS[latest.reason],
    };
  }
  if (latest.reason === "server_error") {
    return {
      label: "Service error",
      cls: TONES.error,
      detail: `The service answered with HTTP ${latest.status_code ?? "5xx"}.`,
    };
  }
  return {
    label: latest.step === "dns" ? "DNS failed" : "Not reachable",
    cls: TONES.error,
    detail:
      FAILURE_DETAILS[`${latest.step}:${latest.reason}`] ??
      `The ${latest.step ? STEP_NAMES[latest.step] : "check"} step failed.`,
  };
}

function uptimeText(service: ServiceCheck, windowHours: number): string {
  const { uptime_pct: pct, sample_count: n, latest, first_timestamp: first } = service;
  if (pct == null || !latest || n < 1) return "";
  // Never round an imperfect record up to 100%.
  const shown = pct === 100 ? "100" : Math.min(pct, 99.9).toFixed(1);
  const spanMin =
    (Date.parse(latest.timestamp) - Date.parse(first ?? latest.timestamp)) / 60_000;
  const span =
    spanMin >= (windowHours - 1) * 60
      ? `${windowHours}h`
      : spanMin >= 60
      ? `${Math.floor(spanMin / 60)}h`
      : `${Math.max(1, Math.round(spanMin))}m`;
  return n === 1
    ? `${shown}% of 1 check`
    : `${shown}% of ${n.toLocaleString("en-US")} checks (${span})`;
}

export function serviceCheckView(
  service: ServiceCheck,
  summary: Pick<ServiceCheckSummary, "interval_seconds" | "window_hours">,
  nowMs: number = Date.now()
): ServiceCheckView {
  const { latest } = service;
  if (!latest) {
    return {
      label: "Not checked yet",
      cls: TONES.muted,
      detail: `No check in the last ${summary.window_hours} hours.`,
      response: "",
      uptime: "",
    };
  }
  const uptime = uptimeText(service, summary.window_hours);
  // e.g. the Watchdog host was asleep: the last result is no longer current.
  const maxAgeMs = Math.max(summary.interval_seconds * 3, 900) * 1000;
  if (nowMs - Date.parse(latest.timestamp) > maxAgeMs) {
    return {
      label: "No recent check",
      cls: TONES.muted,
      detail: `Last checked ${formatAge(latest.timestamp, nowMs)}.`,
      response: "",
      uptime,
    };
  }
  return {
    ...latestState(latest),
    response:
      latest.success && latest.response_ms != null
        ? `${Math.round(latest.response_ms)} ms`
        : "",
    uptime,
  };
}

/** e.g. "Checked 2m ago, every 5 min". */
export function serviceCheckTiming(
  summary: ServiceCheckSummary,
  nowMs: number = Date.now()
): string {
  const every = `every ${Math.round(summary.interval_seconds / 60)} min`;
  const newest = summary.services
    .map((s) => s.latest?.timestamp ?? "")
    .reduce((a, b) => (b > a ? b : a), "");
  return newest ? `Checked ${formatAge(newest, nowMs)}, ${every}` : `Checks run ${every}`;
}
