import type { DnsLogItem, LogFilters } from "../api";

interface Props {
  logs: DnsLogItem[];
  filters: LogFilters;
  onFiltersChange: (next: LogFilters) => void;
  onExplainLog: (id: number) => void;
  onExplainSlice: () => void;
}

function outcomeLabel(log: DnsLogItem): string {
  if (log.rcode === "NXDOMAIN" || log.rcode === "SERVFAIL" || log.rcode === "REFUSED") {
    return log.rcode;
  }
  if (log.action === "blocked" || log.rcode === "BLOCKED") return "Blocked";
  if (log.action === "cached") return "Cached";
  if (log.action === "forwarded") return "Forwarded";
  return log.action;
}

function outcomeStyle(label: string): string {
  if (label === "NXDOMAIN" || label === "SERVFAIL" || label === "REFUSED") {
    return "bg-[var(--error)]/15 text-[var(--error)] border-[var(--error)]/30";
  }
  if (label === "Blocked") {
    return "bg-[var(--chart-block)]/15 text-[var(--chart-block)] border-[var(--chart-block)]/30";
  }
  if (label === "Cached") {
    return "bg-[var(--chart-cache)]/15 text-[var(--chart-cache)] border-[var(--chart-cache)]/30";
  }
  return "bg-[var(--chart-fwd)]/15 text-[var(--chart-fwd)] border-[var(--chart-fwd)]/30";
}

export function DnsStream({
  logs,
  filters,
  onFiltersChange,
  onExplainLog,
  onExplainSlice,
}: Props) {
  const chips: { key: keyof LogFilters; label: string }[] = [];
  if (filters.client_ip) chips.push({ key: "client_ip", label: `client:${filters.client_ip}` });
  if (filters.outcome) chips.push({ key: "outcome", label: `outcome:${filters.outcome}` });
  if (filters.tag) chips.push({ key: "tag", label: `tag:${filters.tag}` });
  if (filters.bucketLabel) chips.push({ key: "bucketLabel", label: `bucket:${filters.bucketLabel}` });

  const removeChip = (key: keyof LogFilters) => {
    const next = { ...filters };
    delete next[key];
    if (key === "bucketLabel") {
      delete next.since;
      delete next.until;
    }
    onFiltersChange(next);
  };

  return (
    <section className="space-y-3">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2 flex-wrap flex-1 min-w-0">
          <input
            value={filters.search ?? ""}
            onChange={(e) => onFiltersChange({ ...filters, search: e.target.value || undefined })}
            type="text"
            placeholder="Search domain, IP, raw line..."
            className="w-full sm:w-64 text-xs px-3 py-1.5 rounded-md bg-[var(--card)] border border-[var(--border)] text-[var(--fg)] placeholder:text-[var(--muted)] focus:outline-none focus:border-[var(--primary)]"
          />
          {chips.map((c) => (
            <span
              key={c.key}
              className="inline-flex items-center gap-1.5 text-xs px-2 py-1 rounded-md bg-[var(--primary)]/15 text-[var(--fg)] border border-[var(--primary)]/30 mono"
            >
              {c.label}
              <button
                onClick={() => removeChip(c.key)}
                className="hover:text-[var(--error)] cursor-pointer"
              >
                ✕
              </button>
            </span>
          ))}
        </div>
        <button
          onClick={onExplainSlice}
          className="text-xs px-3 py-1.5 rounded-md bg-[var(--primary)] text-[var(--primary-fg)] font-medium hover:opacity-90 transition cursor-pointer shrink-0"
        >
          ⚡ Explain Filtered Slice (<span className="mono">{logs.length}</span>)
        </button>
      </div>

      <div className="bg-[var(--card)] border border-[var(--border)] rounded-lg overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="border-b border-[var(--border)] text-xs text-[var(--muted)]">
                <th className="py-2.5 px-3 font-medium">Time</th>
                <th className="py-2.5 px-3 font-medium">Client IP</th>
                <th className="py-2.5 px-3 font-medium">Type</th>
                <th className="py-2.5 px-3 font-medium">Domain &amp; Local Tag</th>
                <th className="py-2.5 px-3 font-medium">Outcome</th>
                <th className="py-2.5 px-3 font-medium text-right">Investigate</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[var(--border)]/60 text-xs">
              {logs.map((l) => {
                const outcome = outcomeLabel(l);
                return (
                  <tr key={l.id} className="hover:bg-[var(--bg)]/60">
                    <td className="py-2.5 px-3 mono text-[var(--muted)] whitespace-nowrap">
                      {l.timestamp.slice(11, 19)}
                    </td>
                    <td className="py-2.5 px-3 mono whitespace-nowrap">
                      {l.client_ip ? (
                        <button
                          onClick={() => onFiltersChange({ ...filters, client_ip: l.client_ip })}
                          className="hover:underline text-[var(--primary)] cursor-pointer"
                        >
                          {l.client_ip}
                        </button>
                      ) : (
                        <span className="text-[var(--muted)]">-</span>
                      )}
                    </td>
                    <td className="py-2.5 px-3 mono text-[var(--muted)]">
                      {l.query_type || "-"}
                    </td>
                    <td className="py-2.5 px-3">
                      <div className="flex items-center gap-2 flex-wrap">
                        <span
                          className={`mono ${
                            outcome === "NXDOMAIN" ? "text-[var(--error)] font-medium" : ""
                          }`}
                        >
                          {l.domain}
                        </span>
                        {l.domain_tag && (
                          <button
                            onClick={() => onFiltersChange({ ...filters, tag: l.domain_tag })}
                            className="px-1.5 py-0.5 rounded text-xs bg-[var(--bg)] border border-[var(--border)] text-[var(--muted)] hover:border-[var(--primary)] cursor-pointer"
                          >
                            {l.domain_tag}
                          </button>
                        )}
                      </div>
                    </td>
                    <td className="py-2.5 px-3">
                      <button
                        onClick={() => onFiltersChange({ ...filters, outcome })}
                        className={`px-2 py-0.5 rounded border mono text-xs cursor-pointer ${outcomeStyle(outcome)}`}
                      >
                        {outcome}
                      </button>
                    </td>
                    <td className="py-2.5 px-3 text-right">
                      <button
                        onClick={() => onExplainLog(l.id)}
                        className="px-2.5 py-1 rounded bg-[var(--bg)] border border-[var(--border)] hover:border-[var(--primary)] cursor-pointer"
                      >
                        Explain
                      </button>
                    </td>
                  </tr>
                );
              })}
              {logs.length === 0 && (
                <tr>
                  <td colSpan={6} className="py-8 text-center text-[var(--muted)]">
                    No DNS logs match the current filters.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </div>
    </section>
  );
}
