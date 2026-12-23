import type {
  LogGap,
  LogUploads,
  RejectReason,
  UploadPort,
} from "../api";

const DISMISSED_KEY = "watchdog:plain-ports-notice-dismissed";

export const DOCS_URL =
  "https://github.com/tsluder8/openwrt-watchdog/blob/main/docs/router-setup.md";

/** The setting comes first, so that the user's own ones can stay where they are. */
export const CLOSE_COMMAND =
  "WATCHDOG_PLAIN_INGEST=0 <your other WATCHDOG_* settings> ./scripts/run-podman.sh";

const PORT_LABELS: Record<UploadPort, string> = {
  udp: "Plain logs (UDP)",
  http: "Plain uploads (HTTP)",
  https: "Encrypted uploads (HTTPS)",
};

const REASON_LABELS: Record<RejectReason, string> = {
  address: "address not allowed",
  token: "wrong or missing token",
  too_large: "too large",
  rate_limited: "too many at once",
  malformed: "not readable or incomplete",
  handshake: "no encrypted connection",
};

/** One line about how the router uploads. Never an error for plain mode. */
export function uploadModeText({ ports, last_batch_at }: LogUploads): string {
  if (ports.advice === "no_way_in") {
    return "The router cannot send anything: the plain ports are closed and the encrypted one is not working.";
  }
  if (ports.encrypted_in_use) {
    return ports.plain_open
      ? "The router uploads encrypted. The plain ports are open too."
      : "The router uploads encrypted. The plain ports are closed.";
  }
  if (!ports.plain_open) {
    return "The plain ports are closed, and no encrypted logs arrived recently. A router in plain mode cannot send anything.";
  }
  if (last_batch_at && ports.last_encrypted_at) {
    return "No encrypted logs arrived recently. Both plain ports are open.";
  }
  return ports.plain_senders.length > 0
    ? "The router uploads in plain mode."
    : "Nothing arrived since Watchdog started.";
}

export function plainSendersText(ports: LogUploads["ports"]): string {
  const addresses = [...new Set(ports.plain_senders.map((s) => s.address))];
  return addresses.join(", ");
}

export interface RejectedRow {
  key: string;
  port: string;
  reason: string;
  count: number;
}

/** What was refused, most frequent first. */
export function rejectedRows(ports: LogUploads["ports"]): RejectedRow[] {
  const rows: RejectedRow[] = [];
  for (const port of Object.keys(PORT_LABELS) as UploadPort[]) {
    for (const reason of Object.keys(REASON_LABELS) as RejectReason[]) {
      const count = ports.rejected[port]?.[reason] ?? 0;
      if (count > 0) {
        rows.push({
          key: `${port}:${reason}`,
          port: PORT_LABELS[port],
          reason: REASON_LABELS[reason],
          count,
        });
      }
    }
  }
  return rows.sort((a, b) => b.count - a.count);
}

export function formatWhen(iso: string, timeZone?: string): string {
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return "";
  return date.toLocaleString(undefined, {
    month: "short",
    day: "numeric",
    hour: "2-digit",
    minute: "2-digit",
    timeZone,
  });
}

export function formatGapTime(gap: LogGap, timeZone?: string): string {
  const [from, to] = [gap.after_at, gap.before_at].map((t) => formatWhen(t, timeZone));
  return from === to ? from : `${from} – ${to}`;
}

/** "About 1,200": exact only when small, because most lines are not DNS lookups. */
export function aboutCount(count: number): string {
  if (count < 100) return count.toLocaleString();
  const step = 10 ** (Math.floor(Math.log10(count)) - 1);
  return `About ${(Math.round(count / step) * step).toLocaleString()}`;
}

export function gapReasonText(gap: LogGap): string {
  switch (gap.reason) {
    case "watchdog_off":
      return "Watchdog was not running, or its computer was off or asleep.";
    case "log_restarted":
      return "The router or its log restarted, and its first lines were gone before they could be sent.";
    default:
      return "The reason is not known.";
  }
}

// Storage can throw when the browser blocks it; the notice then just comes back.
export function readPlainPortsDismissed(): boolean {
  try {
    return window.localStorage.getItem(DISMISSED_KEY) === "1";
  } catch {
    return false;
  }
}

export function savePlainPortsDismissed(): void {
  try {
    window.localStorage.setItem(DISMISSED_KEY, "1");
  } catch {
    // Dismissed for this visit only.
  }
}

export type PlainPortsNoticeKind = "no_way_in" | "safe_to_close" | null;

/** A broken setup always shows; the reminder only until it is dismissed. */
export function plainPortsNotice(
  uploads: LogUploads | null,
  dismissed: boolean
): PlainPortsNoticeKind {
  const advice = uploads?.ports.advice;
  if (advice === "no_way_in") return "no_way_in";
  return advice === "safe_to_close" && !dismissed ? "safe_to_close" : null;
}
