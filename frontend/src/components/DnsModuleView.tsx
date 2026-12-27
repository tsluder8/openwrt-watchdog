import { lazy } from "react";
import {
  api,
  type AnalyticsPayload,
  type ExplainPayload,
  type LogFilters,
  type Overview,
  type PagedDnsLogs,
  type TimelineBucket,
} from "../api";
import { ErrorBoundary } from "./ErrorBoundary";
import type { DnsSubTab, TimeRange } from "../lib/dashboardMeta";

const TimelineChart = lazy(() =>
  import("./TimelineChart").then((m) => ({
    default: m.TimelineChart,
  }))
);
const DnsStream = lazy(() =>
  import("./DnsStream").then((m) => ({
    default: m.DnsStream,
  }))
);
const AnalyticsPanel = lazy(() =>
  import("./AnalyticsPanel").then((m) => ({
    default: m.AnalyticsPanel,
  }))
);

interface DnsModuleViewProps {
  overview: Overview | null;
  dnsSubTab: DnsSubTab;
  onSelectSubTab: (next: DnsSubTab) => void;
  activeFilterCount: number;
  timeline: TimelineBucket[];
  range: TimeRange;
  onRangeChange: (next: TimeRange) => void;
  pagedLogs: PagedDnsLogs;
  logFilters: LogFilters;
  logsGrouped: boolean;
  onLogsGroupedChange: (grouped: boolean) => void;
  onPageChange: (offset: number) => void;
  onFiltersChange: (next: LogFilters) => void;
  analytics: AnalyticsPayload | null;
  onOpenDnsStreamWithFilters: (filters: LogFilters, message?: string) => void;
  onSelectDevice: (mac: string) => void;
  onExplain: (payload: ExplainPayload) => void;
  notify: (msg: string) => void;
  handleApiError: (err: unknown, prefix: string) => void;
}

export function DnsModuleView({
  overview,
  dnsSubTab,
  onSelectSubTab,
  activeFilterCount,
  timeline,
  range,
  onRangeChange,
  pagedLogs,
  logFilters,
  logsGrouped,
  onLogsGroupedChange,
  onPageChange,
  onFiltersChange,
  analytics,
  onOpenDnsStreamWithFilters,
  onSelectDevice,
  onExplain,
  notify,
  handleApiError,
}: DnsModuleViewProps) {
  return (
    <div className="space-y-4">
      {/* Consolidated DNS Header + Sub-View Switcher */}
      <div className="flex flex-wrap items-center justify-between gap-2 bg-[var(--card)] border border-[var(--border)] rounded-lg px-4 py-2.5">
        <div className="flex items-center gap-3 flex-wrap">
          <h2 className="text-sm font-semibold">DNS Module</h2>
          <span className="text-xs text-[var(--muted)] mono tabular-nums">
            {(overview?.queries_24h ?? 0).toLocaleString()} queries (24h) •{" "}
            <span className="text-[var(--success)]">
              {overview?.cache_hit_pct ?? 0}% cached
            </span>{" "}
            • {overview?.blocked_pct ?? 0}% blocked •{" "}
            <span className="text-[var(--warning)]">
              {overview?.nxdomain_pct ?? 0}% NXDOMAIN
            </span>
          </span>
        </div>
        <div className="inline-flex rounded-md bg-[var(--bg)] border border-[var(--border)] text-xs overflow-hidden">
          <button
            type="button"
            onClick={() => onSelectSubTab("stream")}
            className={`px-3 py-1.5 transition cursor-pointer ${
              dnsSubTab === "stream"
                ? "bg-[var(--primary)]/15 text-[var(--fg)] font-medium"
                : "text-[var(--muted)] hover:text-[var(--fg)]"
            }`}
          >
            Query Stream
            {activeFilterCount > 0 && (
              <span className="ml-1.5 px-1.5 py-0.2 rounded-full text-[11px] bg-[var(--primary)]/20 text-[var(--primary)]">
                {activeFilterCount}
              </span>
            )}
          </button>
          <button
            type="button"
            onClick={() => onSelectSubTab("analytics")}
            className={`px-3 py-1.5 transition cursor-pointer ${
              dnsSubTab === "analytics"
                ? "bg-[var(--primary)]/15 text-[var(--fg)] font-medium"
                : "text-[var(--muted)] hover:text-[var(--fg)]"
            }`}
          >
            Top Domains & Analytics
          </button>
        </div>
      </div>

      {/* DNS Timeline lives inside DNS module */}
      <ErrorBoundary sectionName="DNS Timeline" resetKey={range} compact>
        <TimelineChart
          buckets={timeline}
          range={range}
          onRangeChange={onRangeChange}
          onSelectBucket={(b) => {
            onOpenDnsStreamWithFilters(
              {
                ...logFilters,
                since: b.since,
                until: b.until,
                bucketLabel: b.label,
              },
              `Filtered DNS Stream to ${b.label}`
            );
          }}
        />
      </ErrorBoundary>

      {dnsSubTab === "stream" ? (
        <DnsStream
          onNotify={notify}
          paged={pagedLogs}
          filters={logFilters}
          grouped={logsGrouped}
          onGroupedChange={onLogsGroupedChange}
          onPageChange={onPageChange}
          onFiltersChange={onFiltersChange}
          onExport={async (fmt) => {
            try {
              const filename = await api.exportLogs(fmt, logFilters);
              notify(`Exported ${filename}`);
            } catch (e) {
              handleApiError(e, "Export failed");
            }
          }}
          onExplainLog={async (id) => {
            try {
              onExplain(await api.explainLog(id));
            } catch (e) {
              handleApiError(e, "Explain failed");
            }
          }}
          onExplainSlice={async () => {
            try {
              onExplain(await api.explainSlice(logFilters));
            } catch (e) {
              handleApiError(e, "Explain failed");
            }
          }}
        />
      ) : (
        <AnalyticsPanel
          analytics={analytics}
          range={range}
          onRangeChange={onRangeChange}
          onFilterDomain={(domain, outcome) => {
            onOpenDnsStreamWithFilters(
              {
                search: domain,
                outcome: outcome || undefined,
              },
              `Filtered DNS Stream to ${domain}`
            );
          }}
          onFilterTag={(tag) => {
            onOpenDnsStreamWithFilters(
              { tag },
              `Filtered DNS Stream to tag:${tag}`
            );
          }}
          onSelectDevice={onSelectDevice}
          onJumpToLogs={(ip) => {
            onOpenDnsStreamWithFilters({ client_ip: ip });
          }}
        />
      )}
    </div>
  );
}
