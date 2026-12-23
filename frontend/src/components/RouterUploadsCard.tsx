import type { LogUploads } from "../api";
import {
  aboutCount,
  formatGapTime,
  formatWhen,
  gapReasonText,
  plainSendersText,
  rejectedRows,
  uploadModeText,
} from "../lib/routerUploads";
import { ClosePlainPortsSteps } from "./PlainPortsNotice";

const MAX_GAPS_SHOWN = 5;

export function RouterUploadsCard({ uploads }: { uploads: LogUploads }) {
  const { ports, gaps } = uploads;
  const rejected = rejectedRows(ports);
  const rejectedTotal = rejected.reduce((sum, row) => sum + row.count, 0);
  const days = Math.round(uploads.hours / 24);

  return (
    <div className="bg-[var(--card)] border border-[var(--border)] rounded-lg p-4 space-y-3 text-xs">
      <div>
        <h3 className="text-xs font-semibold">Router Uploads</h3>
        <p className="text-[var(--muted)]">{uploadModeText(uploads)}</p>
      </div>

      {ports.advice === "still_used" && (
        <p className="text-[var(--muted)] leading-relaxed">
          Keep the plain ports open for now.{" "}
          <span className="mono text-[var(--fg)] break-words">
            {plainSendersText(ports)}
          </span>{" "}
          still used them (last {formatWhen(ports.plain_senders[0].last_at)}). This can be an
          access point or another device that sends its log here. Turn that off first, or its
          data stops arriving.
        </p>
      )}
      {ports.advice === "waiting" && (
        <p className="text-[var(--muted)] leading-relaxed">
          Watchdog is checking whether anything else still uses the plain ports. That takes a
          day.
        </p>
      )}
      {ports.advice === "safe_to_close" && (
        <details className="text-[var(--muted)] leading-relaxed">
          <summary className="cursor-pointer hover:text-[var(--fg)]">
            Nothing has used the plain ports for a day, so you can close them
          </summary>
          <div className="pt-2 space-y-1.5">
            <ClosePlainPortsSteps />
          </div>
        </details>
      )}

      {uploads.last_batch_at &&
        (gaps.length === 0 ? (
          <p className="text-[var(--muted)]">
            No log lines are missing from the last {days} days.
          </p>
        ) : (
          <div className="space-y-1.5">
            <p>
              <span className="font-medium">
                {aboutCount(uploads.missing_entries)} log{" "}
                {uploads.missing_entries === 1 ? "line is" : "lines are"} missing
              </span>{" "}
              <span className="text-[var(--muted)]">
                from the last {days} days. Some may be DNS lookups.
              </span>
            </p>
            <ul className="divide-y divide-[var(--border)]/60 border-y border-[var(--border)]/60">
              {gaps.slice(0, MAX_GAPS_SHOWN).map((gap) => (
                <li
                  key={gap.id}
                  className="py-1.5 flex flex-col sm:flex-row sm:items-baseline gap-x-3"
                >
                  <span className="mono tabular-nums sm:shrink-0">
                    {formatGapTime(gap)}
                  </span>
                  <span className="text-[var(--muted)]">
                    {aboutCount(gap.missing)} {gap.missing === 1 ? "line" : "lines"}.{" "}
                    {gapReasonText(gap)}
                  </span>
                </li>
              ))}
            </ul>
            {gaps.length > MAX_GAPS_SHOWN && (
              <p className="text-[var(--muted)]">
                Only the latest {MAX_GAPS_SHOWN} are listed.
              </p>
            )}
          </div>
        ))}

      {rejectedTotal === 0 ? (
        <p className="text-[var(--muted)]">
          No messages rejected since Watchdog started ({formatWhen(ports.since)}).
        </p>
      ) : (
        <details>
          <summary className="cursor-pointer text-[var(--muted)] hover:text-[var(--fg)]">
            {rejectedTotal.toLocaleString()}{" "}
            {rejectedTotal === 1 ? "message" : "messages"} rejected since Watchdog started (
            {formatWhen(ports.since)})
          </summary>
          <ul className="pt-2 space-y-1">
            {rejected.map((row) => (
              <li key={row.key} className="flex items-baseline justify-between gap-3">
                <span className="min-w-0 text-[var(--muted)]">
                  {row.port}: {row.reason}
                </span>
                <span className="mono tabular-nums shrink-0">
                  {row.count.toLocaleString()}
                </span>
              </li>
            ))}
          </ul>
          <p className="pt-2 text-[var(--muted)] leading-relaxed">
            None of these were stored. If the router's own data is missing, compare its
            address and token with Watchdog's settings.
          </p>
        </details>
      )}
    </div>
  );
}
