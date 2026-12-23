import type { AnalyticsPayload } from "../api";
import { upstreamLabel } from "../lib/dnsUpstream";

interface Props {
  analytics: AnalyticsPayload | null;
  range: "1h" | "24h" | "7d";
  onRangeChange: (r: "1h" | "24h" | "7d") => void;
  onFilterDomain: (domain: string, outcome?: string) => void;
  onFilterTag: (tag: string) => void;
  onSelectDevice: (mac: string) => void;
  onJumpToLogs: (ip: string) => void;
}

export function AnalyticsPanel({
  analytics,
  range,
  onRangeChange,
  onFilterDomain,
  onFilterTag,
  onSelectDevice,
  onJumpToLogs,
}: Props) {
  const topDomains = analytics?.top_domains ?? [];
  const topTalkers = analytics?.top_talkers ?? [];
  const topBlocked = analytics?.top_blocked ?? [];
  const topNxdomain = analytics?.top_nxdomain ?? [];
  const queryTypes = analytics?.query_types ?? [];
  const domainTags = analytics?.domain_tags ?? [];
  const upstreams = analytics?.upstreams ?? [];

  const maxDomain = Math.max(...topDomains.map((d) => d.hits), 1);
  const maxTalker = Math.max(...topTalkers.map((t) => t.hits), 1);
  const maxBlocked = Math.max(...topBlocked.map((d) => d.hits), 1);
  const maxNx = Math.max(...topNxdomain.map((d) => d.hits), 1);
  const maxQtype = Math.max(...queryTypes.map((q) => q.count), 1);
  const maxTag = Math.max(...domainTags.map((t) => t.count), 1);
  const maxUpstream = Math.max(...upstreams.map((u) => u.count), 1);

  return (
    <section className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div>
          <h2 className="text-sm font-semibold">DNS Analytics</h2>
          <p className="text-xs text-[var(--muted)]">
            Aggregated over the selected window
            {analytics?.since
              ? ` (since ${analytics.since.replace("T", " ").slice(0, 19)} UTC)`
              : ""}
          </p>
        </div>
        <div className="flex items-center gap-1">
          {(["1h", "24h", "7d"] as const).map((r) => (
            <button
              key={r}
              onClick={() => onRangeChange(r)}
              className={`text-xs px-2.5 py-1 rounded border transition cursor-pointer ${
                range === r
                  ? "border-[var(--primary)] bg-[var(--primary)]/15 text-[var(--fg)] font-medium"
                  : "border-[var(--border)] bg-[var(--card)] text-[var(--muted)] hover:text-[var(--fg)]"
              }`}
            >
              {r}
            </button>
          ))}
        </div>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        {/* Top Queried Domains */}
        <div className="bg-[var(--card)] border border-[var(--border)] rounded-lg p-4 space-y-3">
          <div className="flex items-center justify-between">
            <h3 className="text-xs font-semibold">Top Queried Domains</h3>
            <span className="text-[11px] text-[var(--muted)]">Click to inspect logs</span>
          </div>
          {topDomains.length === 0 ? (
            <div className="py-6 text-center text-xs text-[var(--muted)]">
              No DNS queries in this range.
            </div>
          ) : (
            <div className="space-y-2">
              {topDomains.map((d) => (
                <button
                  key={d.domain}
                  onClick={() => onFilterDomain(d.domain)}
                  className="w-full text-left space-y-1 group cursor-pointer"
                >
                  <div className="flex items-center justify-between gap-2 text-xs">
                    <div className="flex items-center gap-1.5 min-w-0">
                      <span className="mono truncate group-hover:text-[var(--primary)] transition">
                        {d.domain}
                      </span>
                      {d.tag && (
                        <span className="px-1.5 py-0.5 rounded text-[10px] bg-[var(--bg)] border border-[var(--border)] text-[var(--muted)] shrink-0">
                          {d.tag}
                        </span>
                      )}
                    </div>
                    <span className="mono tabular-nums text-[var(--muted)] shrink-0">
                      {d.hits}
                    </span>
                  </div>
                  <div className="h-1.5 w-full rounded-full bg-[var(--bg)] overflow-hidden">
                    <div
                      className="h-full rounded-full bg-[var(--chart-fwd)]"
                      style={{ width: `${Math.max(3, Math.round((d.hits / maxDomain) * 100))}%` }}
                    />
                  </div>
                </button>
              ))}
            </div>
          )}
        </div>

        {/* Top Talkers */}
        <div className="bg-[var(--card)] border border-[var(--border)] rounded-lg p-4 space-y-3">
          <div className="flex items-center justify-between">
            <h3 className="text-xs font-semibold">Top Talkers</h3>
            <span className="text-[11px] text-[var(--muted)]">Click device to inspect</span>
          </div>
          {topTalkers.length === 0 ? (
            <div className="py-6 text-center text-xs text-[var(--muted)]">
              No client traffic in this range.
            </div>
          ) : (
            <div className="space-y-2.5">
              {topTalkers.map((t, idx) => (
                <div
                  key={`${t.client_mac ?? t.client_ip}-${idx}`}
                  className="space-y-1"
                >
                  <div className="flex items-center justify-between gap-2 text-xs">
                    <div className="flex items-center gap-1.5 min-w-0">
                      <button
                        onClick={() => {
                          if (t.client_mac) {
                            onSelectDevice(t.client_mac);
                          } else if (t.client_ip) {
                            onJumpToLogs(t.client_ip);
                          }
                        }}
                        className="font-medium text-left truncate hover:text-[var(--primary)] transition cursor-pointer"
                      >
                        {t.label}
                      </button>
                      <span className="px-1.5 py-0.5 rounded text-[10px] bg-[var(--bg)] border border-[var(--border)] text-[var(--muted)] capitalize shrink-0">
                        {t.category}
                      </span>
                      {t.client_ip && (
                        <button
                          onClick={() => onJumpToLogs(t.client_ip)}
                          className="mono text-[11px] text-[var(--muted)] hover:text-[var(--primary)] cursor-pointer shrink-0"
                          title={`Filter DNS Stream to ${t.client_ip}`}
                        >
                          {t.client_ip}
                        </button>
                      )}
                    </div>
                    <span className="mono tabular-nums text-[var(--muted)] shrink-0">
                      {t.hits}
                    </span>
                  </div>
                  <div className="h-1.5 w-full rounded-full bg-[var(--bg)] overflow-hidden">
                    <div
                      className="h-full rounded-full bg-[var(--chart-cache)]"
                      style={{ width: `${Math.max(3, Math.round((t.hits / maxTalker) * 100))}%` }}
                    />
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>

        {/* Top Blocked Domains */}
        <div className="bg-[var(--card)] border border-[var(--border)] rounded-lg p-4 space-y-3">
          <div className="flex items-center justify-between">
            <h3 className="text-xs font-semibold">Top Blocked Domains</h3>
            <span className="text-[11px] text-[var(--chart-block)] mono">
              {topBlocked.reduce((sum, d) => sum + d.hits, 0)} hits
            </span>
          </div>
          {topBlocked.length === 0 ? (
            <div className="py-6 text-center text-xs text-[var(--muted)]">
              No blocked domains in this range.
            </div>
          ) : (
            <div className="space-y-2">
              {topBlocked.map((d) => (
                <button
                  key={d.domain}
                  onClick={() => onFilterDomain(d.domain, "Blocked")}
                  className="w-full text-left space-y-1 group cursor-pointer"
                >
                  <div className="flex items-center justify-between gap-2 text-xs">
                    <div className="flex items-center gap-1.5 min-w-0">
                      <span className="mono truncate group-hover:text-[var(--primary)] transition">
                        {d.domain}
                      </span>
                      {d.tag && (
                        <span className="px-1.5 py-0.5 rounded text-[10px] bg-[var(--bg)] border border-[var(--border)] text-[var(--muted)] shrink-0">
                          {d.tag}
                        </span>
                      )}
                    </div>
                    <span className="mono tabular-nums text-[var(--muted)] shrink-0">
                      {d.hits}
                    </span>
                  </div>
                  <div className="h-1.5 w-full rounded-full bg-[var(--bg)] overflow-hidden">
                    <div
                      className="h-full rounded-full bg-[var(--chart-block)]"
                      style={{ width: `${Math.max(3, Math.round((d.hits / maxBlocked) * 100))}%` }}
                    />
                  </div>
                </button>
              ))}
            </div>
          )}
        </div>

        {/* Top NXDOMAIN Domains */}
        <div className="bg-[var(--card)] border border-[var(--border)] rounded-lg p-4 space-y-3">
          <div className="flex items-center justify-between">
            <h3 className="text-xs font-semibold">Top NXDOMAIN Domains</h3>
            <span className="text-[11px] text-[var(--chart-err)] mono">
              {topNxdomain.reduce((sum, d) => sum + d.hits, 0)} hits
            </span>
          </div>
          {topNxdomain.length === 0 ? (
            <div className="py-6 text-center text-xs text-[var(--muted)]">
              No NXDOMAIN responses in this range.
            </div>
          ) : (
            <div className="space-y-2">
              {topNxdomain.map((d) => (
                <button
                  key={d.domain}
                  onClick={() => onFilterDomain(d.domain, "NXDOMAIN")}
                  className="w-full text-left space-y-1 group cursor-pointer"
                >
                  <div className="flex items-center justify-between gap-2 text-xs">
                    <span className="mono truncate group-hover:text-[var(--error)] transition">
                      {d.domain}
                    </span>
                    <span className="mono tabular-nums text-[var(--muted)] shrink-0">
                      {d.hits}
                    </span>
                  </div>
                  <div className="h-1.5 w-full rounded-full bg-[var(--bg)] overflow-hidden">
                    <div
                      className="h-full rounded-full bg-[var(--chart-err)]"
                      style={{ width: `${Math.max(3, Math.round((d.hits / maxNx) * 100))}%` }}
                    />
                  </div>
                </button>
              ))}
            </div>
          )}
        </div>

        {/* Query Types & Domain Tags */}
        <div className="bg-[var(--card)] border border-[var(--border)] rounded-lg p-4 space-y-4">
          <div className="space-y-2.5">
            <h3 className="text-xs font-semibold">Query Types</h3>
            {queryTypes.length === 0 ? (
              <div className="text-xs text-[var(--muted)]">No query type breakdown yet.</div>
            ) : (
              <div className="space-y-1.5">
                {queryTypes.map((q) => (
                  <div key={q.query_type} className="space-y-1">
                    <div className="flex items-center justify-between text-xs">
                      <span className="mono font-medium">{q.query_type}</span>
                      <span className="mono tabular-nums text-[var(--muted)]">{q.count}</span>
                    </div>
                    <div className="h-1.5 w-full rounded-full bg-[var(--bg)] overflow-hidden">
                      <div
                        className="h-full rounded-full bg-[var(--chart-fwd)]"
                        style={{
                          width: `${Math.max(3, Math.round((q.count / maxQtype) * 100))}%`,
                        }}
                      />
                    </div>
                  </div>
                ))}
              </div>
            )}
          </div>

          <div className="pt-3 border-t border-[var(--border)]/60 space-y-2.5">
            <div className="flex items-center justify-between">
              <h3 className="text-xs font-semibold">Domain Tags</h3>
              <span className="text-[11px] text-[var(--muted)]">Click to filter logs</span>
            </div>
            {domainTags.length === 0 ? (
              <div className="text-xs text-[var(--muted)]">No tagged domains in this range.</div>
            ) : (
              <div className="space-y-1.5">
                {domainTags.map((t) => (
                  <button
                    key={t.tag}
                    onClick={() => onFilterTag(t.tag)}
                    className="w-full text-left space-y-1 group cursor-pointer"
                  >
                    <div className="flex items-center justify-between text-xs">
                      <span className="group-hover:text-[var(--primary)] transition">
                        {t.tag}
                      </span>
                      <span className="mono tabular-nums text-[var(--muted)]">{t.count}</span>
                    </div>
                    <div className="h-1.5 w-full rounded-full bg-[var(--bg)] overflow-hidden">
                      <div
                        className="h-full rounded-full bg-[var(--warning)]"
                        style={{
                          width: `${Math.max(3, Math.round((t.count / maxTag) * 100))}%`,
                        }}
                      />
                    </div>
                  </button>
                ))}
              </div>
            )}
          </div>
        </div>

        {/* Upstream Resolvers */}
        <div className="bg-[var(--card)] border border-[var(--border)] rounded-lg p-4 space-y-3">
          <div className="flex items-center justify-between">
            <h3 className="text-xs font-semibold">Upstream Resolvers</h3>
            <span className="text-[11px] text-[var(--muted)]">Forwarded queries &amp; latency</span>
          </div>
          {upstreams.length === 0 ? (
            <div className="py-6 text-center text-xs text-[var(--muted)]">
              No forwarded upstream traffic in this range.
            </div>
          ) : (
            <div className="space-y-2.5">
              {upstreams.map((u) => (
                <div key={u.upstream} className="space-y-1">
                  <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
                    <span className="mono font-medium truncate" title={u.upstream}>
                      {upstreamLabel(
                        u.upstream,
                        u.upstream_provider,
                        u.upstream_transport
                      )}
                    </span>
                    <div className="flex items-center gap-2 shrink-0">
                      {u.avg_latency_ms != null && (
                        <span className="px-1.5 py-0.5 rounded bg-[var(--bg)] border border-[var(--border)] mono text-[11px] text-[var(--success)]">
                          avg {u.avg_latency_ms}ms
                          {u.p95_latency_ms != null ? ` • p95 ${u.p95_latency_ms}ms` : ""}
                        </span>
                      )}
                      <span className="mono tabular-nums text-[var(--muted)]">{u.count}</span>
                    </div>
                  </div>
                  <div className="h-1.5 w-full rounded-full bg-[var(--bg)] overflow-hidden">
                    <div
                      className="h-full rounded-full bg-[var(--primary)]"
                      style={{
                        width: `${Math.max(3, Math.round((u.count / maxUpstream) * 100))}%`,
                      }}
                    />
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>
      </div>
    </section>
  );
}
