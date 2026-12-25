import { useState } from "react";
import type { DnsLogItem, LogFilters, PagedDnsLogs } from "../api";
import { buildAdblockAllowCmd } from "../lib/adblock";
import { upstreamLabel } from "../lib/dnsUpstream";

interface Props {
  paged: PagedDnsLogs;
  filters: LogFilters;
  grouped: boolean;
  onGroupedChange: (grouped: boolean) => void;
  onPageChange: (offset: number) => void;
  onFiltersChange: (next: LogFilters) => void;
  onExport: (format: "csv" | "json") => Promise<void>;
  onExplainLog: (id: number) => void;
  onExplainSlice: () => void;
  onNotify: (msg: string) => void;
}

function outcomeLabel(log: DnsLogItem): string {
  if (log.outcome) {
    if (log.outcome.toUpperCase() === "BLOCKED") return "Blocked";
    return log.outcome;
  }
  if (["NXDOMAIN", "LOCAL_NXDOMAIN", "SERVFAIL", "REFUSED"].includes(log.rcode)) {
    return log.rcode;
  }
  if (log.action === "blocked" || log.rcode === "BLOCKED") return "Blocked";
  if (log.action === "cached") return "Cached";
  if (log.action === "forwarded") return "Forwarded";
  return log.action;
}

function outcomeStyle(label: string): string {
  const upper = label.toUpperCase();
  if (upper === "NXDOMAIN" || upper === "SERVFAIL" || upper === "REFUSED") {
    return "bg-[var(--error)]/15 text-[var(--error)] border-[var(--error)]/30";
  }
  if (upper === "BLOCKED") {
    return "bg-[var(--chart-block)]/15 text-[var(--chart-block)] border-[var(--chart-block)]/30";
  }
  if (upper === "LOCAL_NXDOMAIN") {
    return "bg-[var(--bg)] text-[var(--muted)] border-[var(--border)]";
  }
  if (upper === "CACHED") {
    return "bg-[var(--chart-cache)]/15 text-[var(--chart-cache)] border-[var(--chart-cache)]/30";
  }
  return "bg-[var(--chart-fwd)]/15 text-[var(--chart-fwd)] border-[var(--chart-fwd)]/30";
}

export function DnsStream({
  paged,
  filters,
  grouped,
  onGroupedChange,
  onPageChange,
  onFiltersChange,
  onExport,
  onExplainLog,
  onExplainSlice,
  onNotify,
}: Props) {
  // Row whose allow command is shown inline, so it stays usable without clipboard access.
  const [allowRowId, setAllowRowId] = useState<number | null>(null);
  const [exporting, setExporting] = useState<"csv" | "json" | null>(null);
  const logs = paged.items;
  const total = paged.total;
  const startIdx = total === 0 ? 0 : paged.offset + 1;
  const endIdx = Math.min(paged.offset + logs.length, total);
  const hasPrev = paged.offset > 0;
  const hasNext = paged.offset + paged.limit < total;

  const chips: { key: keyof LogFilters; label: string }[] = [];
  if (filters.client_ip) chips.push({ key: "client_ip", label: `client:${filters.client_ip}` });
  if (filters.outcome) chips.push({ key: "outcome", label: `outcome:${filters.outcome}` });
  if (filters.tag) chips.push({ key: "tag", label: `tag:${filters.tag}` });
  if (filters.bucketLabel)
    chips.push({ key: "bucketLabel", label: `bucket:${filters.bucketLabel}` });

  const removeChip = (key: keyof LogFilters) => {
    const next = { ...filters };
    delete next[key];
    if (key === "bucketLabel") {
      delete next.since;
      delete next.until;
    }
    onFiltersChange(next);
  };

  const showingBlocked = filters.outcome?.toUpperCase() === "BLOCKED";

  const handleAllow = async (id: number, cmd: string) => {
    setAllowRowId(id);
    try {
      await navigator.clipboard.writeText(cmd);
      onNotify("Copied allow command. Run it on the router");
    } catch {
      onNotify("Clipboard unavailable. Select the command shown in the row");
    }
  };

  const handleExport = async (fmt: "csv" | "json") => {
    setExporting(fmt);
    try {
      await onExport(fmt);
    } finally {
      setExporting(null);
    }
  };

  return (
    <section className="space-y-3">
      {/* Toolbar */}
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2 flex-wrap flex-1 min-w-0">
          <input
            value={filters.search ?? ""}
            onChange={(e) =>
              onFiltersChange({ ...filters, search: e.target.value || undefined })
            }
            type="text"
            placeholder="Search domain, IP, log line (24h)..."
            title="Original log lines are kept for 24 hours. Older entries are found by domain, client IP, upstream, or reply."
            className="w-full sm:w-64 text-xs px-3 py-1.5 rounded-md bg-[var(--card)] border border-[var(--border)] text-[var(--fg)] placeholder:text-[var(--muted)] focus:outline-none focus:border-[var(--primary)]"
          />

          {/* Grouped / Raw Segmented Toggle */}
          <div className="inline-flex rounded-md border border-[var(--border)] bg-[var(--card)] overflow-hidden text-xs">
            <button
              onClick={() => onGroupedChange(true)}
              className={`px-2.5 py-1 transition cursor-pointer ${
                grouped
                  ? "bg-[var(--primary)]/15 text-[var(--fg)] font-medium"
                  : "text-[var(--muted)] hover:text-[var(--fg)]"
              }`}
            >
              Grouped
            </button>
            <button
              onClick={() => onGroupedChange(false)}
              className={`px-2.5 py-1 border-l border-[var(--border)] transition cursor-pointer ${
                !grouped
                  ? "bg-[var(--primary)]/15 text-[var(--fg)] font-medium"
                  : "text-[var(--muted)] hover:text-[var(--fg)]"
              }`}
            >
              Raw Lines
            </button>
          </div>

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

        <div className="flex items-center gap-1.5 shrink-0">
          <button
            disabled={exporting !== null}
            onClick={() => handleExport("csv")}
            className="text-xs px-2.5 py-1.5 rounded-md bg-[var(--card)] border border-[var(--border)] hover:border-[var(--primary)] disabled:opacity-50 transition cursor-pointer"
          >
            {exporting === "csv" ? "Exporting..." : "Export CSV"}
          </button>
          <button
            disabled={exporting !== null}
            onClick={() => handleExport("json")}
            className="text-xs px-2.5 py-1.5 rounded-md bg-[var(--card)] border border-[var(--border)] hover:border-[var(--primary)] disabled:opacity-50 transition cursor-pointer"
          >
            {exporting === "json" ? "Exporting..." : "Export JSON"}
          </button>
          <button
            onClick={onExplainSlice}
            className="text-xs px-3 py-1.5 rounded-md bg-[var(--primary)] text-[var(--primary-fg)] font-medium hover:opacity-90 transition cursor-pointer"
          >
            ⚡ Explain Slice (<span className="mono">{total}</span>)
          </button>
        </div>
      </div>

      {/* Broken-app help */}
      <div className="flex flex-wrap items-center gap-x-2 gap-y-1 text-xs text-[var(--muted)] px-3 py-2 rounded-md bg-[var(--card)] border border-[var(--border)]">
        <span className="font-medium text-[var(--fg)]">App or site not working?</span>
        {showingBlocked ? (
          <span>
            Find its domain below, press <strong>Allow</strong>, and run the copied{" "}
            <code className="mono">service adblock-fast allow &lt;domain&gt;</code> command on
            the router. Domains you blocked by hand in dnsmasq must be removed there instead.
          </span>
        ) : (
          <>
            <span>An ad blocker may be blocking a domain it needs.</span>
            <button
              onClick={() => onFiltersChange({ ...filters, outcome: "Blocked" })}
              className="text-[var(--primary)] hover:underline cursor-pointer"
            >
              Show blocked queries
            </button>
          </>
        )}
      </div>

      {/* Table */}
      <div className="bg-[var(--card)] border border-[var(--border)] rounded-lg overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="border-b border-[var(--border)] text-xs text-[var(--muted)]">
                <th className="py-2.5 px-3 font-medium">Time</th>
                <th className="py-2.5 px-3 font-medium">Client IP</th>
                <th className="py-2.5 px-3 font-medium">Type</th>
                <th className="py-2.5 px-3 font-medium">Domain &amp; Local Tag</th>
                <th className="py-2.5 px-3 font-medium">
                  {grouped ? "Upstream → Reply" : "Detail"}
                </th>
                <th className="py-2.5 px-3 font-medium">Outcome</th>
                <th className="py-2.5 px-3 font-medium text-right">Investigate</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[var(--border)]/60 text-xs">
              {logs.map((l) => {
                const outcome = outcomeLabel(l);
                const allowCmd =
                  outcome === "Blocked" ? buildAdblockAllowCmd(l.domain) : null;
                const eventCount = l.event_count ?? 1;
                const detail = (named: boolean) => {
                  const show = (raw: string) =>
                    named
                      ? upstreamLabel(raw, l.upstream_provider, l.upstream_transport)
                      : raw;
                  if (!grouped) return show(l.upstream_or_reply) || "-";
                  if (l.upstream && l.reply) return `${show(l.upstream)} → ${l.reply}`;
                  return l.reply || show(l.upstream || "") || l.upstream_or_reply || "-";
                };
                return (
                  <tr key={`${l.id}-${l.query_id}`} className="hover:bg-[var(--bg)]/60">
                    <td className="py-2.5 px-3 mono text-[var(--muted)] whitespace-nowrap">
                      {l.timestamp.slice(11, 19)}
                    </td>
                    <td className="py-2.5 px-3 mono whitespace-nowrap">
                      {l.client_ip ? (
                        <button
                          onClick={() =>
                            onFiltersChange({ ...filters, client_ip: l.client_ip })
                          }
                          className="hover:underline text-[var(--primary)] cursor-pointer"
                        >
                          {l.client_ip}
                        </button>
                      ) : (
                        <span className="text-[var(--muted)]">-</span>
                      )}
                    </td>
                    <td className="py-2.5 px-3 mono text-[var(--muted)] whitespace-nowrap">
                      {l.query_type || "-"}
                    </td>
                    <td className="py-2.5 px-3">
                      <div className="flex items-center gap-1.5 flex-wrap">
                        <span
                          className={`mono ${
                            outcome === "NXDOMAIN"
                              ? "text-[var(--error)] font-medium"
                              : ""
                          }`}
                        >
                          {l.domain}
                        </span>
                        {grouped && eventCount > 1 && (
                          <span
                            title={`${eventCount} correlated dnsmasq log lines`}
                            className="px-1.5 py-0.5 rounded text-[10px] mono bg-[var(--bg)] border border-[var(--border)] text-[var(--muted)]"
                          >
                            ×{eventCount}
                          </span>
                        )}
                        {l.domain_tag && (
                          <button
                            onClick={() =>
                              onFiltersChange({ ...filters, tag: l.domain_tag })
                            }
                            className="px-1.5 py-0.5 rounded text-xs bg-[var(--bg)] border border-[var(--border)] text-[var(--muted)] hover:border-[var(--primary)] cursor-pointer"
                          >
                            {l.domain_tag}
                          </button>
                        )}
                      </div>
                      {allowCmd && allowRowId === l.id && (
                        <code className="mono block mt-1.5 px-2 py-1 rounded bg-[var(--bg)] border border-[var(--border)] select-all break-all">
                          {allowCmd}
                        </code>
                      )}
                    </td>
                    <td
                      className="py-2.5 px-3 mono text-[var(--muted)] max-w-xs truncate"
                      title={detail(false)}
                    >
                      {detail(true)}
                    </td>
                    <td className="py-2.5 px-3 whitespace-nowrap">
                      <button
                        onClick={() => onFiltersChange({ ...filters, outcome })}
                        className={`px-2 py-0.5 rounded border mono text-xs cursor-pointer ${outcomeStyle(
                          outcome
                        )}`}
                      >
                        {outcome}
                      </button>
                    </td>
                    <td className="py-2.5 px-3 text-right whitespace-nowrap space-x-1.5">
                      {allowCmd && (
                        <button
                          onClick={() => handleAllow(l.id, allowCmd)}
                          title="Copy the adblock-fast command that allows this domain"
                          className="px-2.5 py-1 rounded bg-[var(--bg)] border border-[var(--border)] hover:border-[var(--primary)] cursor-pointer"
                        >
                          Allow
                        </button>
                      )}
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
                  <td colSpan={7} className="py-8 text-center text-[var(--muted)]">
                    No DNS logs match the current filters.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>

        {/* Pagination Footer */}
        <div className="px-4 py-2.5 border-t border-[var(--border)] flex flex-wrap items-center justify-between gap-2 text-xs text-[var(--muted)] bg-[var(--bg)]/40">
          <div className="mono tabular-nums">
            Showing {startIdx}–{endIdx} of {total} {grouped ? "transactions" : "lines"}
          </div>
          <div className="flex items-center gap-1.5">
            <button
              disabled={!hasPrev}
              onClick={() => onPageChange(Math.max(0, paged.offset - paged.limit))}
              className="px-2.5 py-1 rounded bg-[var(--card)] border border-[var(--border)] hover:border-[var(--primary)] disabled:opacity-40 disabled:cursor-not-allowed transition cursor-pointer text-[var(--fg)]"
            >
              ← Prev
            </button>
            <button
              disabled={!hasNext}
              onClick={() => onPageChange(paged.offset + paged.limit)}
              className="px-2.5 py-1 rounded bg-[var(--card)] border border-[var(--border)] hover:border-[var(--primary)] disabled:opacity-40 disabled:cursor-not-allowed transition cursor-pointer text-[var(--fg)]"
            >
              Next →
            </button>
          </div>
        </div>
      </div>
    </section>
  );
}
