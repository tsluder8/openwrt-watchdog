import type { TimelineBucket } from "../api";

interface Props {
  buckets: TimelineBucket[];
  range: "1h" | "24h" | "7d";
  onRangeChange: (r: "1h" | "24h" | "7d") => void;
  onSelectBucket: (bucket: TimelineBucket) => void;
}

export function TimelineChart({
  buckets,
  range,
  onRangeChange,
  onSelectBucket,
}: Props) {
  const maxTotal = Math.max(
    ...buckets.map((b) => b.forwarded + b.cached + b.blocked + b.error),
    1
  );
  const hasOfflineBuckets = buckets.some(
    (b) =>
      b.collector_online === false &&
      b.forwarded + b.cached + b.blocked + b.error === 0
  );

  return (
    <section className="bg-[var(--card)] border border-[var(--border)] rounded-lg p-4 space-y-3">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-3 flex-wrap">
          <h2 className="text-xs font-semibold tracking-tight">
            DNS Activity &amp; Outcomes
          </h2>
          <div className="flex items-center gap-3 text-xs text-[var(--muted)]">
            <span className="inline-flex items-center gap-1.5">
              <span className="w-2 h-2 rounded-sm bg-[var(--chart-fwd)]" />
              Forwarded
            </span>
            <span className="inline-flex items-center gap-1.5">
              <span className="w-2 h-2 rounded-sm bg-[var(--chart-cache)]" />
              Cached
            </span>
            <span className="inline-flex items-center gap-1.5">
              <span className="w-2 h-2 rounded-sm bg-[var(--chart-block)]" />
              Blocked
            </span>
            <span className="inline-flex items-center gap-1.5">
              <span className="w-2 h-2 rounded-sm bg-[var(--chart-err)]" />
              NXDOMAIN / Err
            </span>
            {hasOfflineBuckets && (
              <span className="inline-flex items-center gap-1.5">
                <span className="w-2 h-2 rounded-sm border border-dashed border-[var(--muted)]/70" />
                Offline / No data
              </span>
            )}
          </div>
        </div>
        <div className="flex items-center gap-1">
          {(["1h", "24h", "7d"] as const).map((r) => (
            <button
              key={r}
              onClick={() => onRangeChange(r)}
              className={`text-xs px-2 py-0.5 rounded border transition cursor-pointer ${
                range === r
                  ? "border-[var(--primary)] bg-[var(--primary)]/15 text-[var(--fg)] font-medium"
                  : "border-[var(--border)] bg-[var(--bg)] text-[var(--muted)] hover:text-[var(--fg)]"
              }`}
            >
              {r}
            </button>
          ))}
        </div>
      </div>

      <div className="grid grid-cols-12 gap-1.5 items-end h-24 pt-2">
        {buckets.map((b, i) => {
          const total = b.forwarded + b.cached + b.blocked + b.error;
          const isOffline = b.collector_online === false && total === 0;
          const hPct = isOffline
            ? 24
            : total === 0
            ? 4
            : Math.max(Math.round((total / maxTotal) * 100), 10);
          const denom = Math.max(total, 1);
          const errP = Math.round((b.error / denom) * 100);
          const blkP = Math.round((b.blocked / denom) * 100);
          const cchP = Math.round((b.cached / denom) * 100);
          const fwdP = Math.max(100 - errP - blkP - cchP, 0);
          return (
            <button
              key={`${b.label}-${i}`}
              onClick={() => onSelectBucket(b)}
              title={
                isOffline
                  ? `${b.label}: No telemetry collected (host offline or collector stopped)`
                  : `${b.label}: ${total} events (${b.error} err, ${b.blocked} blocked, ${b.cached} cached)`
              }
              className="group h-full flex flex-col justify-end items-center cursor-pointer focus:outline-none"
            >
              <div
                className={`w-full rounded-t overflow-hidden flex flex-col justify-end group-hover:ring-1 group-hover:ring-[var(--primary)] transition ${
                  isOffline
                    ? "border border-dashed border-[var(--muted)]/45 bg-[var(--bg)]/60"
                    : "bg-[var(--border)]/40"
                }`}
                style={{ height: `${hPct}%` }}
              >
                {total > 0 && (
                  <>
                    <div style={{ height: `${errP}%` }} className="bg-[var(--chart-err)]" />
                    <div style={{ height: `${blkP}%` }} className="bg-[var(--chart-block)]" />
                    <div style={{ height: `${cchP}%` }} className="bg-[var(--chart-cache)]" />
                    <div style={{ height: `${fwdP}%` }} className="bg-[var(--chart-fwd)]" />
                  </>
                )}
              </div>
            </button>
          );
        })}
      </div>

      <div className="flex items-center justify-between text-xs text-[var(--muted)]">
        <span className="mono">{buckets[0]?.label ?? ""}</span>
        <span>Click any bar to filter the DNS Stream</span>
        <span className="mono">{buckets[buckets.length - 1]?.label ?? "Now"}</span>
      </div>
    </section>
  );
}
