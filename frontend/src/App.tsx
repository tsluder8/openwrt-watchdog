import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { ApiError, type ExplainPayload, type LogFilters } from "./api";
import { AppHeader } from "./components/AppHeader";
import { AppOverlays } from "./components/AppOverlays";
import { AuthGate } from "./components/AuthGate";
import { DashboardTabs } from "./components/DashboardTabs";
import { DesktopGlyphRail } from "./components/DesktopGlyphRail";
import { ErrorBoundary } from "./components/ErrorBoundary";
import { KpiStrip } from "./components/KpiStrip";
import { MobileBottomNav } from "./components/MobileBottomNav";
import { NetworkHealthCard } from "./components/NetworkHealthCard";
import { OpenAccessNotice } from "./components/OpenAccessNotice";
import { PlainPortsNotice } from "./components/PlainPortsNotice";
import { useAuthSession } from "./hooks/useAuthSession";
import { useDashboardData } from "./hooks/useDashboardData";
import type { PaletteAction } from "./lib/commandPalette";
import {
  getCollectorStatusMeta,
  type DnsSubTab,
  type TabKey,
  type TimeRange,
} from "./lib/dashboardMeta";
import {
  computeNetworkHealthScore,
  type HealthReason,
} from "./lib/healthScore";
import { computeWanThroughputSummary } from "./lib/topology";

interface Props {
  /** From the link in a QR code. */
  initialPairingCode?: string | null;
}

export default function App({ initialPairingCode = null }: Props) {
  const [tab, setTab] = useState<TabKey>("overview");
  const [dnsSubTab, setDnsSubTab] = useState<DnsSubTab>("stream");
  const [range, setRange] = useState<TimeRange>("24h");

  const [explainPayload, setExplainPayload] = useState<ExplainPayload | null>(
    null
  );
  const [settingsOpen, setSettingsOpen] = useState(false);
  const [commandPaletteOpen, setCommandPaletteOpen] = useState(false);
  const [highlightedAlertId, setHighlightedAlertId] = useState<number | null>(
    null
  );
  const [toast, setToast] = useState<string | null>(null);

  const tabContentRef = useRef<HTMLDivElement | null>(null);
  const clearLoadedDataRef = useRef<() => void>(() => undefined);

  const notify = useCallback((msg: string) => {
    setToast(msg);
    setTimeout(() => setToast((cur) => (cur === msg ? null : cur)), 2800);
  }, []);

  const handleApiError = useCallback(
    (err: unknown, prefix: string) => {
      if (err instanceof ApiError && err.status === 401) return;
      const msg = err instanceof Error ? err.message : String(err);
      notify(`${prefix}: ${msg}`);
    },
    [notify]
  );

  const clearAllData = useCallback(() => {
    clearLoadedDataRef.current();
    setExplainPayload(null);
    setSettingsOpen(false);
    setCommandPaletteOpen(false);
    setHighlightedAlertId(null);
  }, []);

  const auth = useAuthSession({
    initialPairingCode,
    onClearData: clearAllData,
    onApiError: handleApiError,
  });

  const handleNotificationClick = useCallback(() => {
    setTab("alerts");
  }, []);

  const data = useDashboardData({
    authState: auth.authState,
    tab,
    dnsSubTab,
    range,
    commandPaletteOpen,
    onNotificationClick: handleNotificationClick,
    notify,
    handleApiError,
  });

  clearLoadedDataRef.current = data.clearLoadedData;

  const openDnsStreamWithFilters = useCallback(
    (filters: LogFilters, message?: string) => {
      data.handleLogFiltersChange(filters);
      setDnsSubTab("stream");
      setTab("dns");
      if (message) notify(message);
    },
    [data.handleLogFiltersChange, notify]
  );

  const networkHealth = useMemo(
    () =>
      computeNetworkHealthScore({
        overview: data.overview,
        routerStatus: data.routerStatus,
        alerts: data.alerts,
        health: data.health,
      }),
    [data.overview, data.routerStatus, data.alerts, data.health]
  );

  const wanSummary = useMemo(
    () => computeWanThroughputSummary(data.routerStatus),
    [data.routerStatus]
  );

  const scrollTabIntoView = useCallback(() => {
    window.requestAnimationFrame(() => {
      tabContentRef.current?.scrollIntoView({
        behavior: "smooth",
        block: "nearest",
      });
    });
  }, []);

  const handleSelectHealthReason = useCallback(
    (reason: HealthReason) => {
      const { target } = reason;
      if (target.tab === "alerts") {
        const nextFilter = target.alertFilter ?? "all";
        data.setAlertFilter(nextFilter);
        setTab("alerts");
        notify(
          nextFilter === "suspicious"
            ? "Filtered Alerts to suspicious"
            : nextFilter === "worth_a_look"
            ? "Filtered Alerts to worth a look"
            : "Opened Alerts"
        );
      } else if (target.tab === "router") {
        setTab("router");
        notify(`Opened Router & Wi-Fi — ${reason.label}`);
      } else if (target.tab === "logs") {
        setDnsSubTab("stream");
        setTab("dns");
      }
      scrollTabIntoView();
    },
    [data.setAlertFilter, notify, scrollTabIntoView]
  );

  // Global Cmd+K / Ctrl+K shortcut for CommandPalette
  useEffect(() => {
    if (auth.authState !== "authenticated") return;
    const onKeyDown = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && !e.altKey && e.key.toLowerCase() === "k") {
        e.preventDefault();
        setCommandPaletteOpen((open) => !open);
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [auth.authState]);

  const handlePaletteAction = useCallback(
    (action: PaletteAction) => {
      if (action.kind === "tab") {
        setTab(action.tab);
        scrollTabIntoView();
        return;
      }
      if (action.kind === "settings") {
        setSettingsOpen(true);
        return;
      }
      if (action.kind === "device") {
        void data.handleSelectDevice(action.mac);
        return;
      }
      if (action.kind === "alert") {
        data.setAlertFilter(action.filter);
        setHighlightedAlertId(action.alertId);
        setTab("alerts");
        notify(`Jumped to alert #${action.alertId}`);
        scrollTabIntoView();
        return;
      }
      if (action.kind === "filter_dns_domain") {
        openDnsStreamWithFilters(
          { search: action.domain },
          `Filtered DNS Stream to ${action.domain}`
        );
        scrollTabIntoView();
      }
    },
    [
      data.handleSelectDevice,
      data.setAlertFilter,
      notify,
      openDnsStreamWithFilters,
      scrollTabIntoView,
    ]
  );

  const showAuthGate =
    Boolean(auth.sessionError) ||
    auth.authState !== "authenticated" ||
    Boolean(auth.pairing?.code && auth.adminAuthEnabled);

  if (showAuthGate) {
    return (
      <AuthGate
        sessionError={auth.sessionError}
        authState={auth.authState}
        adminAuthEnabled={auth.adminAuthEnabled}
        authNotice={auth.authNotice}
        pairing={auth.pairing}
        onRetrySession={auth.checkSession}
        onAuthenticated={auth.handleAuthenticated}
        onSetPairing={auth.setPairing}
      />
    );
  }

  const { collectorStatus, collectorDotClass, collectorTooltip } =
    getCollectorStatusMeta(data.health, data.overview, data.sseState);

  const activeFilterCount = Object.values(data.logFilters).filter(
    Boolean
  ).length;
  const simulatorEnabled = data.health?.simulator_enabled !== false;
  const isMacPlatform =
    typeof navigator !== "undefined" &&
    /Mac|iPhone|iPad|iPod/i.test(navigator.platform || navigator.userAgent);
  const commandShortcutLabel = isMacPlatform ? "⌘K" : "Ctrl K";
  const commandPaletteDevices = data.paletteDevices ?? data.devices;
  const commandPaletteAlerts =
    data.paletteOpenAlerts ?? data.alerts.filter((a) => a.status === "open");

  const activeAlertCount =
    (data.overview?.recent_suspicious_open ??
      data.overview?.suspicious_open ??
      0) +
    (data.overview?.recent_worth_a_look_open ??
      data.overview?.worth_a_look_open ??
      0);
  const wifiClientCount = data.wifiStatus?.clients.length ?? 0;
  const wiredDeviceCount = data.devices.filter(
    (d) => d.wired_port && !d.wifi_iface
  ).length;

  return (
    <div className="min-h-screen bg-[var(--bg)] text-[var(--fg)] md:pl-[76px]">
      <DesktopGlyphRail
        activeTab={tab}
        onSelectTab={setTab}
        collectorDotClass={collectorDotClass}
        collectorTooltip={collectorTooltip}
        onlineDeviceCount={data.overview?.online_device_count}
        totalDeviceCount={data.overview?.device_count}
        activeAlertCount={activeAlertCount}
        totalOpenAlerts={data.overview?.open_alerts}
        activeAlertWindowHours={data.overview?.active_alert_window_hours ?? 6}
        recentInfraSuspiciousOpen={
          data.overview?.recent_infra_suspicious_open ?? 0
        }
        activeDnsFilterCount={activeFilterCount}
      />

      <AppHeader
        tab={tab}
        onSelectTab={setTab}
        collectorStatus={collectorStatus}
        collectorDotClass={collectorDotClass}
        collectorTooltip={collectorTooltip}
        openwrtVersion={data.routerStatus?.latest?.openwrt_version}
        dbSizeBytes={
          data.health?.db_size_bytes ?? data.overview?.db_size_bytes
        }
        commandShortcutLabel={commandShortcutLabel}
        refreshSeconds={data.refreshSeconds}
        onChangeRefreshSeconds={data.setRefreshSeconds}
        refreshing={data.refreshing}
        onRefreshNow={() => data.refreshActive()}
        onOpenCommandPalette={() => setCommandPaletteOpen(true)}
        onOpenSettings={() => setSettingsOpen(true)}
        simulatorEnabled={simulatorEnabled}
        busy={data.busy}
        onSimulate={data.handleSimulate}
        adminAuthEnabled={auth.adminAuthEnabled}
        onLogout={auth.handleLogout}
      />

      <main className="max-w-6xl mx-auto px-4 sm:px-6 pt-4 pb-[calc(5.25rem+env(safe-area-inset-bottom))] md:py-5 space-y-5">
        <OpenAccessNotice adminAuthEnabled={auth.adminAuthEnabled} />
        <PlainPortsNotice uploads={data.logUploads} />

        {/* Network Health Score */}
        <ErrorBoundary sectionName="Network Health" compact>
          <NetworkHealthCard
            result={networkHealth}
            onSelectReason={handleSelectHealthReason}
          />
        </ErrorBoundary>

        {/* Network-First KPI Strip */}
        <KpiStrip
          overview={data.overview}
          routerStatus={data.routerStatus}
          wanSummary={wanSummary}
          activeAlertCount={activeAlertCount}
          wifiClientCount={wifiClientCount}
          wiredDeviceCount={wiredDeviceCount}
          onSelectTab={setTab}
        />

        {/* Active Tab View */}
        <DashboardTabs
          tabContentRef={tabContentRef}
          tab={tab}
          onSelectTab={setTab}
          dnsSubTab={dnsSubTab}
          onSelectDnsSubTab={setDnsSubTab}
          range={range}
          onRangeChange={setRange}
          overview={data.overview}
          routerStatus={data.routerStatus}
          logUploads={data.logUploads}
          wifiStatus={data.wifiStatus}
          devices={data.devices}
          devCategory={data.devCategory}
          onDevCategoryChange={data.setDevCategory}
          timeline={data.timeline}
          analytics={data.analytics}
          pagedLogs={data.pagedLogs}
          logFilters={data.logFilters}
          logsGrouped={data.logsGrouped}
          activeFilterCount={activeFilterCount}
          onLogsGroupedChange={data.handleLogsGroupedChange}
          onPageChange={data.setLogsOffset}
          onLogFiltersChange={data.handleLogFiltersChange}
          onOpenDnsStreamWithFilters={openDnsStreamWithFilters}
          alerts={data.alerts}
          mutes={data.mutes}
          alertFilter={data.alertFilter}
          highlightedAlertId={highlightedAlertId}
          onAlertFilterChange={data.setAlertFilter}
          onClearHighlightedAlert={() => setHighlightedAlertId(null)}
          contextDoc={data.contextDoc}
          simulatorEnabled={simulatorEnabled}
          busy={data.busy}
          onSimulate={data.handleSimulate}
          onSelectDevice={data.handleSelectDevice}
          onDeleteDevice={data.handleDeleteDevice}
          onExplain={setExplainPayload}
          refreshCore={data.refreshCore}
          notify={notify}
          handleApiError={handleApiError}
        />
      </main>

      <MobileBottomNav
        activeTab={tab}
        onSelectTab={setTab}
        activeAlertCount={activeAlertCount}
        recentInfraSuspiciousOpen={
          data.overview?.recent_infra_suspicious_open ?? 0
        }
        activeDnsFilterCount={activeFilterCount}
        refreshSeconds={data.refreshSeconds}
        refreshing={data.refreshing}
        simulatorEnabled={simulatorEnabled}
        adminAuthEnabled={auth.adminAuthEnabled}
        busy={data.busy}
        onChangeRefreshSeconds={data.setRefreshSeconds}
        onRefreshNow={() => data.refreshActive()}
        onOpenSettings={() => setSettingsOpen(true)}
        onSimulate={data.handleSimulate}
        onLogout={auth.handleLogout}
      />

      <AppOverlays
        deviceDetail={data.deviceDetail}
        onCloseDeviceDetail={() => data.setDeviceDetail(null)}
        onSaveDevice={data.handleSaveDevice}
        onDeleteDevice={data.handleDeleteDevice}
        explainPayload={explainPayload}
        onSetExplainPayload={setExplainPayload}
        settingsOpen={settingsOpen}
        onCloseSettings={() => setSettingsOpen(false)}
        adminAuthEnabled={auth.adminAuthEnabled}
        onSignedOutEverywhere={() =>
          auth.showSignedOut("Signed out on every device.")
        }
        commandPaletteOpen={commandPaletteOpen}
        onCloseCommandPalette={() => setCommandPaletteOpen(false)}
        commandPaletteDevices={commandPaletteDevices}
        commandPaletteAlerts={commandPaletteAlerts}
        currentTab={tab}
        onPaletteAction={handlePaletteAction}
        onOpenDnsStreamWithFilters={openDnsStreamWithFilters}
        toast={toast}
        notify={notify}
        handleApiError={handleApiError}
      />
    </div>
  );
}
