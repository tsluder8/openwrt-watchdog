import { Suspense, lazy, type RefObject } from "react";
import {
  api,
  type AlertItem,
  type AnalyticsPayload,
  type DeviceSummary,
  type ExplainPayload,
  type LogFilters,
  type LogUploads,
  type MuteRule,
  type Overview,
  type PagedDnsLogs,
  type RouterStatusPayload,
  type TimelineBucket,
  type WifiStatusPayload,
} from "../api";
import { ContextDocView } from "./ContextDocView";
import { DnsModuleView } from "./DnsModuleView";
import { ErrorBoundary } from "./ErrorBoundary";
import { NetworkOverviewPanel } from "./NetworkOverviewPanel";
import {
  TAB_SECTION_LABELS,
  type AlertFilter,
  type DnsSubTab,
  type TabKey,
  type TimeRange,
} from "../lib/dashboardMeta";

const NetworkTopologyPanel = lazy(() =>
  import("./NetworkTopologyPanel").then((m) => ({
    default: m.NetworkTopologyPanel,
  }))
);
const RouterHealthPanel = lazy(() =>
  import("./RouterHealthPanel").then((m) => ({
    default: m.RouterHealthPanel,
  }))
);
const DeviceRoster = lazy(() =>
  import("./DeviceRoster").then((m) => ({
    default: m.DeviceRoster,
  }))
);
const AlertFeed = lazy(() =>
  import("./AlertFeed").then((m) => ({
    default: m.AlertFeed,
  }))
);

function TabLoadingFallback({ label }: { label: string }) {
  return (
    <div className="bg-[var(--card)] border border-[var(--border)] rounded-lg p-8 text-center text-xs text-[var(--muted)]">
      Loading {label}…
    </div>
  );
}

interface DashboardTabsProps {
  tabContentRef: RefObject<HTMLDivElement | null>;
  tab: TabKey;
  onSelectTab: (next: TabKey) => void;
  dnsSubTab: DnsSubTab;
  onSelectDnsSubTab: (next: DnsSubTab) => void;
  range: TimeRange;
  onRangeChange: (next: TimeRange) => void;
  overview: Overview | null;
  routerStatus: RouterStatusPayload | null;
  logUploads: LogUploads | null;
  wifiStatus: WifiStatusPayload | null;
  devices: DeviceSummary[];
  devCategory: string;
  onDevCategoryChange: (next: string) => void;
  timeline: TimelineBucket[];
  analytics: AnalyticsPayload | null;
  pagedLogs: PagedDnsLogs;
  logFilters: LogFilters;
  logsGrouped: boolean;
  activeFilterCount: number;
  onLogsGroupedChange: (grouped: boolean) => void;
  onPageChange: (offset: number) => void;
  onLogFiltersChange: (next: LogFilters) => void;
  onOpenDnsStreamWithFilters: (filters: LogFilters, message?: string) => void;
  alerts: AlertItem[];
  mutes: MuteRule[];
  alertFilter: AlertFilter;
  highlightedAlertId: number | null;
  onAlertFilterChange: (next: AlertFilter) => void;
  onClearHighlightedAlert: () => void;
  contextDoc: string;
  simulatorEnabled: boolean;
  busy: boolean;
  onSimulate: () => void;
  onSelectDevice: (mac: string) => void;
  onDeleteDevice: (mac: string) => Promise<void>;
  onExplain: (payload: ExplainPayload) => void;
  refreshCore: () => Promise<void>;
  notify: (msg: string) => void;
  handleApiError: (err: unknown, prefix: string) => void;
}

export function DashboardTabs({
  tabContentRef,
  tab,
  onSelectTab,
  dnsSubTab,
  onSelectDnsSubTab,
  range,
  onRangeChange,
  overview,
  routerStatus,
  logUploads,
  wifiStatus,
  devices,
  devCategory,
  onDevCategoryChange,
  timeline,
  analytics,
  pagedLogs,
  logFilters,
  logsGrouped,
  activeFilterCount,
  onLogsGroupedChange,
  onPageChange,
  onLogFiltersChange,
  onOpenDnsStreamWithFilters,
  alerts,
  mutes,
  alertFilter,
  highlightedAlertId,
  onAlertFilterChange,
  onClearHighlightedAlert,
  contextDoc,
  simulatorEnabled,
  busy,
  onSimulate,
  onSelectDevice,
  onDeleteDevice,
  onExplain,
  refreshCore,
  notify,
  handleApiError,
}: DashboardTabsProps) {
  const handleMuteAlert = async (
    alert: AlertItem,
    mode: "24h" | "device" | "domain"
  ) => {
    try {
      const domain =
        mode === "domain" && typeof alert.evidence?.domain === "string"
          ? alert.evidence.domain
          : "*";
      await api.createMute({
        rule_id: alert.rule_id,
        client_mac: mode === "domain" ? "*" : alert.client_mac || "*",
        domain_suffix: domain,
        expires_hours: mode === "24h" ? 24 : null,
        reason: `Muted from alert #${alert.id}`,
      });
      await api.ackAlert(alert.id);
      await refreshCore();
      notify(`Created mute rule for ${alert.rule_id}`);
    } catch (e) {
      handleApiError(e, "Mute failed");
    }
  };

  return (
    <div ref={tabContentRef}>
      <ErrorBoundary sectionName={TAB_SECTION_LABELS[tab]} resetKey={tab}>
        <Suspense
          fallback={<TabLoadingFallback label={TAB_SECTION_LABELS[tab]} />}
        >
          {tab === "overview" && (
            <NetworkOverviewPanel
              overview={overview}
              routerStatus={routerStatus}
              wifi={wifiStatus}
              devices={devices}
              onNavigateTab={onSelectTab}
              onSelectDevice={onSelectDevice}
            />
          )}

          {tab === "topology" && (
            <NetworkTopologyPanel
              routerStatus={routerStatus}
              wifi={wifiStatus}
              devices={devices}
              onSelectDevice={onSelectDevice}
              onOpenRouter={() => onSelectTab("router")}
            />
          )}

          {tab === "router" && (
            <RouterHealthPanel
              routerStatus={routerStatus}
              uploads={logUploads}
              wifi={wifiStatus}
              simulatorEnabled={simulatorEnabled}
              busy={busy}
              onSimulate={onSimulate}
              onSelectDevice={onSelectDevice}
            />
          )}

          {tab === "devices" && (
            <DeviceRoster
              devices={devices}
              category={devCategory}
              onCategoryChange={onDevCategoryChange}
              onSelectDevice={onSelectDevice}
              onExplainDevice={async (mac) => {
                try {
                  onExplain(await api.explainDevice(mac));
                } catch (e) {
                  handleApiError(e, "Explain failed");
                }
              }}
              onDeleteDevice={onDeleteDevice}
            />
          )}

          {tab === "dns" && (
            <DnsModuleView
              overview={overview}
              dnsSubTab={dnsSubTab}
              onSelectSubTab={onSelectDnsSubTab}
              activeFilterCount={activeFilterCount}
              timeline={timeline}
              range={range}
              onRangeChange={onRangeChange}
              pagedLogs={pagedLogs}
              logFilters={logFilters}
              logsGrouped={logsGrouped}
              onLogsGroupedChange={onLogsGroupedChange}
              onPageChange={onPageChange}
              onFiltersChange={onLogFiltersChange}
              analytics={analytics}
              onOpenDnsStreamWithFilters={onOpenDnsStreamWithFilters}
              onSelectDevice={onSelectDevice}
              onExplain={onExplain}
              notify={notify}
              handleApiError={handleApiError}
            />
          )}

          {tab === "alerts" && (
            <AlertFeed
              alerts={alerts}
              mutes={mutes}
              filter={alertFilter}
              highlightedAlertId={highlightedAlertId}
              onFilterChange={(next) => {
                onClearHighlightedAlert();
                onAlertFilterChange(next);
              }}
              onAck={async (id) => {
                try {
                  await api.ackAlert(id);
                  await refreshCore();
                  notify(`Alert #${id} acknowledged`);
                } catch (e) {
                  handleApiError(e, "Failed to acknowledge alert");
                }
              }}
              onAckAll={async (ackFilter) => {
                try {
                  const res = await api.ackAllAlerts(ackFilter);
                  await refreshCore();
                  notify(`Acknowledged ${res.acknowledged} alert(s)`);
                } catch (e) {
                  handleApiError(e, "Failed to acknowledge alerts");
                }
              }}
              onAckAndMuteRule={async (ruleId, expiresHours) => {
                try {
                  await api.createMute({
                    rule_id: ruleId,
                    client_mac: "*",
                    domain_suffix: "*",
                    expires_hours: expiresHours,
                    reason:
                      expiresHours != null
                        ? `Bulk muted from Alerts (${expiresHours}h)`
                        : "Bulk muted from Alerts (permanent)",
                  });
                  const res = await api.ackAllAlerts({ rule_id: ruleId });
                  await refreshCore();
                  const durLabel =
                    expiresHours === 168
                      ? "for 7d"
                      : expiresHours != null
                      ? `for ${expiresHours}h`
                      : "forever";
                  notify(
                    `Muted ${ruleId} ${durLabel} and acknowledged ${res.acknowledged} alert(s)`
                  );
                } catch (e) {
                  handleApiError(e, "Failed to mute and acknowledge rule");
                }
              }}
              onReopen={async (id) => {
                try {
                  await api.reopenAlert(id);
                  await refreshCore();
                  notify(`Alert #${id} reopened`);
                } catch (e) {
                  handleApiError(e, "Failed to reopen alert");
                }
              }}
              onExplain={async (id) => {
                try {
                  onExplain(await api.explainAlert(id));
                } catch (e) {
                  handleApiError(e, "Explain failed");
                }
              }}
              onExplainAll={async (opts) => {
                try {
                  const statusParam =
                    alertFilter === "acknowledged" ? "acknowledged" : "open";
                  const sevParam =
                    alertFilter === "suspicious" ||
                    alertFilter === "worth_a_look"
                      ? alertFilter
                      : "all";
                  onExplain(
                    await api.explainAlertsBatch({
                      status: statusParam,
                      severity: sevParam,
                      rule_id: opts?.rule_id,
                    })
                  );
                } catch (e) {
                  handleApiError(e, "Batch explain failed");
                }
              }}
              onMute={handleMuteAlert}
              onCreateMute={async (body) => {
                try {
                  await api.createMute(body);
                  await refreshCore();
                  notify(`Created mute rule for ${body.rule_id}`);
                } catch (e) {
                  handleApiError(e, "Failed to create mute rule");
                }
              }}
              onDeleteMute={async (id) => {
                try {
                  await api.deleteMute(id);
                  await refreshCore();
                  notify("Mute rule removed");
                } catch (e) {
                  handleApiError(e, "Failed to delete mute rule");
                }
              }}
              onSelectDevice={onSelectDevice}
              onJumpToLogs={(ip) => {
                onOpenDnsStreamWithFilters({ client_ip: ip });
              }}
            />
          )}

          {tab === "context" && (
            <ContextDocView contextDoc={contextDoc} onNotify={notify} />
          )}
        </Suspense>
      </ErrorBoundary>
    </div>
  );
}
