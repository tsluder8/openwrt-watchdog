import type { ServiceCheckSummary } from "../api";
import { serviceCheckTiming, serviceCheckView } from "../lib/serviceChecks";

export function PopularServicesPanel({ summary }: { summary: ServiceCheckSummary }) {
  return (
    <section className="bg-[var(--card)] border border-[var(--border)] rounded-lg p-4 space-y-3">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h2 className="text-sm font-semibold">Popular services</h2>
        <span className="text-[11px] text-[var(--muted)]">
          {serviceCheckTiming(summary)}
        </span>
      </div>

      <ul className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-2.5">
        {summary.services.map((service) => {
          const view = serviceCheckView(service, summary);
          return (
            <li
              key={service.hostname}
              className="min-w-0 rounded-lg bg-[var(--bg)] border border-[var(--border)] p-2.5 space-y-1.5"
            >
              <div className="flex items-center justify-between gap-2">
                <span
                  title={service.hostname}
                  className="text-xs font-medium text-[var(--fg)] truncate"
                >
                  {service.name}
                </span>
                <span
                  className={`px-1.5 py-0.5 rounded-full text-[11px] font-medium border shrink-0 ${view.cls}`}
                >
                  {view.label}
                </span>
              </div>
              {view.detail && (
                <p className="text-[11px] text-[var(--muted)]">{view.detail}</p>
              )}
              {view.response && (
                <div className="flex items-center justify-between gap-2 text-[11px] text-[var(--muted)]">
                  <span>Full response time</span>
                  <span className="mono tabular-nums text-[var(--fg)]">
                    {view.response}
                  </span>
                </div>
              )}
              {view.uptime && (
                <div className="flex items-center justify-between gap-2 text-[11px] text-[var(--muted)]">
                  <span>Uptime</span>
                  <span className="mono tabular-nums">{view.uptime}</span>
                </div>
              )}
            </li>
          );
        })}
      </ul>

      <p className="pt-2 border-t border-[var(--border)]/60 text-[11px] text-[var(--muted)]">
        Checked from the Watchdog host. Full response time covers DNS, connection, TLS and
        the first reply, so it is not comparable with WAN latency. Reachable does not
        mean that the app, sign-in or streaming works.
      </p>
    </section>
  );
}
