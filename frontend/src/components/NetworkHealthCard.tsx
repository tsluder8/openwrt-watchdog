import type {
  HealthReason,
  HealthTone,
  NetworkHealthResult,
} from "../lib/healthScore";

interface Props {
  result: NetworkHealthResult;
  onSelectReason: (reason: HealthReason) => void;
}

const TONE_STYLES: Record<
  HealthTone,
  {
    stroke: string;
    scoreText: string;
    badge: string;
    dot: string;
    borderAccent: string;
  }
> = {
  ok: {
    stroke: "var(--success)",
    scoreText: "text-[var(--success)]",
    badge:
      "bg-[var(--success)]/15 text-[var(--success)] border-[var(--success)]/30",
    dot: "bg-[var(--success)]",
    borderAccent: "border-[var(--border)]",
  },
  warn: {
    stroke: "var(--warning)",
    scoreText: "text-[var(--warning)]",
    badge:
      "bg-[var(--warning)]/15 text-[var(--warning)] border-[var(--warning)]/30",
    dot: "bg-[var(--warning)]",
    borderAccent: "border-[var(--warning)]/40",
  },
  danger: {
    stroke: "var(--error)",
    scoreText: "text-[var(--error)]",
    badge: "bg-[var(--error)]/15 text-[var(--error)] border-[var(--error)]/30",
    dot: "bg-[var(--error)]",
    borderAccent: "border-[var(--error)]/45",
  },
};

function chipClasses(tone: HealthReason["tone"]): string {
  if (tone === "danger") {
    return "bg-[var(--error)]/12 text-[var(--error)] border-[var(--error)]/35 hover:bg-[var(--error)]/20 hover:border-[var(--error)]/60";
  }
  return "bg-[var(--warning)]/12 text-[var(--warning)] border-[var(--warning)]/35 hover:bg-[var(--warning)]/20 hover:border-[var(--warning)]/60";
}

function chipDestinationHint(reason: HealthReason): string {
  if (reason.target.tab === "alerts") {
    return "Jump to Alerts";
  }
  if (reason.target.tab === "router") {
    return "Jump to Router & Wi-Fi";
  }
  return "Jump to DNS Stream";
}

export function NetworkHealthCard({ result, onSelectReason }: Props) {
  const tone = result.hasData ? result.tone : "ok";
  const styles = TONE_STYLES[tone];

  const radius = 20;
  const circumference = 2 * Math.PI * radius;
  const progress = result.hasData ? Math.max(0, Math.min(100, result.score)) : 0;
  const dashOffset = circumference * (1 - progress / 100);

  return (
    <section
      aria-label="Network health score"
      className={`bg-[var(--card)] border ${styles.borderAccent} rounded-lg px-4 py-3 flex flex-col md:flex-row md:items-center justify-between gap-3.5`}
    >
      {/* Left: Score Ring + Summary */}
      <div className="flex items-center gap-3.5 min-w-0">
        <div
          className="relative w-12 h-12 shrink-0 flex items-center justify-center"
          title={
            result.hasData
              ? `Network Health Score: ${result.score}/100 (${result.label})`
              : "Loading network health metrics"
          }
        >
          <svg
            className="w-12 h-12 -rotate-90"
            viewBox="0 0 48 48"
            aria-hidden="true"
          >
            <circle
              cx="24"
              cy="24"
              r={radius}
              fill="none"
              stroke="var(--border)"
              strokeWidth="4"
            />
            <circle
              cx="24"
              cy="24"
              r={radius}
              fill="none"
              stroke={result.hasData ? styles.stroke : "var(--muted)"}
              strokeWidth="4"
              strokeLinecap="round"
              strokeDasharray={circumference}
              strokeDashoffset={dashOffset}
              className="transition-all duration-300"
            />
          </svg>
          <span
            className={`absolute mono tabular-nums text-sm font-bold leading-none ${
              result.hasData ? styles.scoreText : "text-[var(--muted)]"
            }`}
          >
            {result.hasData ? result.score : "--"}
          </span>
        </div>

        <div className="min-w-0 space-y-0.5">
          <div className="flex items-center gap-2 flex-wrap">
            <h2 className="text-xs font-semibold tracking-tight text-[var(--fg)]">
              Network Health
            </h2>
            {result.hasData ? (
              <span
                className={`inline-flex items-center gap-1.5 text-[11px] font-medium px-2 py-0.5 rounded-full border ${styles.badge}`}
              >
                <span className={`w-1.5 h-1.5 rounded-full ${styles.dot}`} />
                {result.label}
              </span>
            ) : (
              <span className="text-[11px] px-2 py-0.5 rounded-full border bg-[var(--bg)] text-[var(--muted)] border-[var(--border)]">
                Loading
              </span>
            )}
            {result.hasData && result.totalPenalty > 0 && (
              <span className="mono tabular-nums text-[11px] text-[var(--muted)]">
                -{result.totalPenalty} pts
              </span>
            )}
          </div>
          <p className="text-xs text-[var(--muted)] leading-snug">
            {result.summary}
          </p>
        </div>
      </div>

      {/* Right: Clickable Reason Chips */}
      <div className="flex flex-wrap items-center gap-1.5 md:justify-end">
        {result.reasons.length > 0 ? (
          result.reasons.map((reason) => (
            <button
              key={reason.id}
              type="button"
              onClick={() => onSelectReason(reason)}
              title={`${reason.detail} (${chipDestinationHint(reason)})`}
              aria-label={`${reason.label} (-${reason.penalty} points). ${chipDestinationHint(reason)}`}
              className={`inline-flex items-center gap-1.5 text-xs px-2.5 py-1 rounded-full border transition cursor-pointer ${chipClasses(
                reason.tone
              )}`}
            >
              <span
                className={`w-1.5 h-1.5 rounded-full shrink-0 ${
                  reason.tone === "danger"
                    ? "bg-[var(--error)]"
                    : "bg-[var(--warning)]"
                }`}
              />
              <span className="font-medium whitespace-nowrap">
                {reason.label}
              </span>
              <span className="mono tabular-nums text-[11px] opacity-80">
                -{reason.penalty}
              </span>
              <span aria-hidden="true" className="text-[11px] opacity-70">
                →
              </span>
            </button>
          ))
        ) : result.hasData ? (
          <span className="inline-flex items-center gap-1.5 text-xs px-2.5 py-1 rounded-full border bg-[var(--success)]/10 text-[var(--success)] border-[var(--success)]/25">
            <span className="w-1.5 h-1.5 rounded-full bg-[var(--success)]" />
            All checks nominal
          </span>
        ) : null}
        {result.hasData && result.staleOpenAlerts > 0 && (
          <button
            type="button"
            onClick={() =>
              onSelectReason({
                id: "alerts_stale_inbox",
                label: `+${result.staleOpenAlerts} older unacked ${
                  result.staleOpenAlerts === 1 ? "alert" : "alerts"
                }`,
                detail: `${result.staleOpenAlerts} open ${
                  result.staleOpenAlerts === 1 ? "alert" : "alerts"
                } last seen more than ${result.activeAlertWindowHours}h ago (not penalized in live score).`,
                penalty: 0,
                tone: "warn",
                target: { tab: "alerts", alertFilter: "all" },
              })
            }
            title={`${result.staleOpenAlerts} open ${
              result.staleOpenAlerts === 1 ? "alert" : "alerts"
            } last seen more than ${result.activeAlertWindowHours}h ago — not penalized in live network health. Jump to Alerts`}
            aria-label={`${result.staleOpenAlerts} older unacknowledged ${
              result.staleOpenAlerts === 1 ? "alert" : "alerts"
            }, not affecting live score. Jump to Alerts`}
            className="inline-flex items-center gap-1 text-xs px-2.5 py-1 rounded-full border border-[var(--border)] bg-[var(--bg)] text-[var(--muted)] hover:text-[var(--fg)] hover:border-[var(--muted)]/50 transition cursor-pointer"
          >
            <span className="whitespace-nowrap">
              +{result.staleOpenAlerts} older unacked{" "}
              {result.staleOpenAlerts === 1 ? "alert" : "alerts"}
            </span>
            <span aria-hidden="true" className="text-[11px] opacity-70">
              →
            </span>
          </button>
        )}
      </div>
    </section>
  );
}
