import { useCallback, useEffect, useRef, useState } from "react";
import {
  ApiError,
  api,
  type AlertItem,
  type AnalyticsPayload,
  type DeviceDetail,
  type DeviceSummary,
  type HealthStatus,
  type LogFilters,
  type LogUploads,
  type MuteRule,
  type Overview,
  type PagedDnsLogs,
  type RouterStatusPayload,
  type TimelineBucket,
  type WifiStatusPayload,
} from "../api";
import {
  LOG_PAGE_SIZE,
  repairPush,
  type AlertFilter,
  type AuthState,
  type DnsSubTab,
  type RefreshInterval,
  type TabKey,
  type TimeRange,
} from "../lib/dashboardMeta";
import { startPollLoop } from "../lib/pollLoop";
import { startSseClient, type SseConnectionState } from "../lib/sseClient";

interface UseDashboardDataOptions {
  authState: AuthState;
  tab: TabKey;
  dnsSubTab: DnsSubTab;
  range: TimeRange;
  commandPaletteOpen: boolean;
  onNotificationClick: () => void;
  notify: (msg: string) => void;
  handleApiError: (err: unknown, prefix: string) => void;
}

export function useDashboardData({
  authState,
  tab,
  dnsSubTab,
  range,
  commandPaletteOpen,
  onNotificationClick,
  notify,
  handleApiError,
}: UseDashboardDataOptions) {
  const [refreshSeconds, setRefreshSeconds] = useState<RefreshInterval>(30);
  const [refreshing, setRefreshing] = useState(false);
  const [sseState, setSseState] = useState<SseConnectionState>("paused");

  const [health, setHealth] = useState<HealthStatus | null>(null);
  const [overview, setOverview] = useState<Overview | null>(null);
  const [timeline, setTimeline] = useState<TimelineBucket[]>([]);
  const [analytics, setAnalytics] = useState<AnalyticsPayload | null>(null);
  const [routerStatus, setRouterStatus] = useState<RouterStatusPayload | null>(
    null
  );
  const [logUploads, setLogUploads] = useState<LogUploads | null>(null);
  const [wifiStatus, setWifiStatus] = useState<WifiStatusPayload | null>(null);

  const [alerts, setAlerts] = useState<AlertItem[]>([]);
  const [alertFilter, setAlertFilter] = useState<AlertFilter>("all");
  const [mutes, setMutes] = useState<MuteRule[]>([]);
  const [devices, setDevices] = useState<DeviceSummary[]>([]);
  const [devCategory, setDevCategory] = useState("all");
  const [deviceDetail, setDeviceDetail] = useState<DeviceDetail | null>(null);

  const [logFilters, setLogFilters] = useState<LogFilters>({});
  const [logsGrouped, setLogsGrouped] = useState(true);
  const [logsOffset, setLogsOffset] = useState(0);
  const [pagedLogs, setPagedLogs] = useState<PagedDnsLogs>({
    items: [],
    total: 0,
    limit: LOG_PAGE_SIZE,
    offset: 0,
    grouped: true,
  });

  const [contextDoc, setContextDoc] = useState("");
  const [paletteDevices, setPaletteDevices] = useState<DeviceSummary[] | null>(
    null
  );
  const [paletteOpenAlerts, setPaletteOpenAlerts] = useState<
    AlertItem[] | null
  >(null);
  const [busy, setBusy] = useState(false);

  const clearLoadedData = useCallback(() => {
    setOverview(null);
    setTimeline([]);
    setAnalytics(null);
    setRouterStatus(null);
    setLogUploads(null);
    setWifiStatus(null);
    setAlerts([]);
    setMutes([]);
    setDevices([]);
    setDeviceDetail(null);
    setPagedLogs({
      items: [],
      total: 0,
      limit: LOG_PAGE_SIZE,
      offset: 0,
      grouped: true,
    });
    setContextDoc("");
    setPaletteDevices(null);
    setPaletteOpenAlerts(null);
  }, []);

  const refreshCore = useCallback(async () => {
    const statusParam =
      alertFilter === "acknowledged" ? "acknowledged" : "open";
    const sevParam =
      alertFilter === "suspicious" || alertFilter === "worth_a_look"
        ? alertFilter
        : "all";
    const [h, ov, rs, up, wf, al, mu, dv] = await Promise.all([
      api.getHealth(),
      api.getOverview(),
      api.getRouterStatus(),
      api.getLogUploads(),
      api.getWifi(),
      api.getAlerts(statusParam, sevParam),
      api.getMutes(),
      api.getDevices(devCategory),
    ]);
    setHealth(h);
    setOverview(ov);
    setRouterStatus(rs);
    setLogUploads(up);
    setWifiStatus(wf);
    setAlerts(al);
    if (alertFilter === "all") {
      setPaletteOpenAlerts(al);
    }
    setMutes(mu);
    setDevices(dv);
    if (devCategory === "all") {
      setPaletteDevices(dv);
    }
  }, [alertFilter, devCategory]);

  const refreshLogs = useCallback(async () => {
    const res = await api.getLogsPaged(logFilters, {
      grouped: logsGrouped,
      limit: LOG_PAGE_SIZE,
      offset: logsOffset,
    });
    setPagedLogs(res);
  }, [logFilters, logsGrouped, logsOffset]);

  const refreshTimeline = useCallback(async () => {
    const tl = await api.getTimeline(range);
    setTimeline(tl);
  }, [range]);

  const refreshAnalytics = useCallback(async () => {
    const data = await api.getAnalytics(range);
    setAnalytics(data);
  }, [range]);

  const refreshAlertsSlice = useCallback(async () => {
    const statusParam =
      alertFilter === "acknowledged" ? "acknowledged" : "open";
    const sevParam =
      alertFilter === "suspicious" || alertFilter === "worth_a_look"
        ? alertFilter
        : "all";
    const [ov, al, mu] = await Promise.all([
      api.getOverview(),
      api.getAlerts(statusParam, sevParam),
      api.getMutes(),
    ]);
    setOverview(ov);
    setAlerts(al);
    if (alertFilter === "all") {
      setPaletteOpenAlerts(al);
    }
    setMutes(mu);
  }, [alertFilter]);

  const refreshTelemetrySlice = useCallback(async () => {
    if (tab === "overview" || tab === "topology" || tab === "router") {
      const [h, rs, up, wf] = await Promise.all([
        api.getHealth(),
        api.getRouterStatus(),
        api.getLogUploads(),
        api.getWifi(),
      ]);
      setHealth(h);
      setRouterStatus(rs);
      setLogUploads(up);
      setWifiStatus(wf);
      return;
    }
    const [h, rs] = await Promise.all([
      api.getHealth(),
      api.getRouterStatus(),
    ]);
    setHealth(h);
    setRouterStatus(rs);
  }, [tab]);

  const refreshLeasesSlice = useCallback(async () => {
    const [h, ov, dv] = await Promise.all([
      api.getHealth(),
      api.getOverview(),
      api.getDevices(devCategory),
    ]);
    setHealth(h);
    setOverview(ov);
    setDevices(dv);
    if (devCategory === "all") {
      setPaletteDevices(dv);
    }
  }, [devCategory]);

  const refreshDnsSlices = useCallback(async () => {
    if (tab !== "dns") return;
    try {
      const jobs: Promise<unknown>[] = [refreshTimeline()];
      if (dnsSubTab === "stream") jobs.push(refreshLogs());
      if (dnsSubTab === "analytics") jobs.push(refreshAnalytics());
      await Promise.all(jobs);
    } catch (e) {
      handleApiError(e, "Refresh failed");
    }
  }, [
    tab,
    dnsSubTab,
    refreshTimeline,
    refreshLogs,
    refreshAnalytics,
    handleApiError,
  ]);

  const refreshActive = useCallback(async () => {
    setRefreshing(true);
    try {
      const jobs: Promise<unknown>[] = [refreshCore()];
      if (tab === "dns") {
        jobs.push(refreshTimeline());
        if (dnsSubTab === "stream") jobs.push(refreshLogs());
        if (dnsSubTab === "analytics") jobs.push(refreshAnalytics());
      }
      await Promise.all(jobs);
    } catch (e) {
      handleApiError(e, "Refresh failed");
    } finally {
      setRefreshing(false);
    }
  }, [
    refreshCore,
    refreshTimeline,
    refreshLogs,
    refreshAnalytics,
    tab,
    dnsSubTab,
    handleApiError,
  ]);

  const refreshAlertsSliceRef = useRef(refreshAlertsSlice);
  const refreshTelemetrySliceRef = useRef(refreshTelemetrySlice);
  const refreshLeasesSliceRef = useRef(refreshLeasesSlice);
  const refreshActiveRef = useRef(refreshActive);
  const handleApiErrorRef = useRef(handleApiError);
  const onNotificationClickRef = useRef(onNotificationClick);
  refreshAlertsSliceRef.current = refreshAlertsSlice;
  refreshTelemetrySliceRef.current = refreshTelemetrySlice;
  refreshLeasesSliceRef.current = refreshLeasesSlice;
  refreshActiveRef.current = refreshActive;
  handleApiErrorRef.current = handleApiError;
  onNotificationClickRef.current = onNotificationClick;

  useEffect(() => {
    if (authState !== "authenticated") return;
    refreshCore().catch((e) => handleApiError(e, "Failed to load data"));
  }, [authState, refreshCore, handleApiError]);

  useEffect(() => {
    if (authState !== "authenticated" || tab !== "dns") return;
    refreshTimeline().catch((e) =>
      handleApiError(e, "Failed to load DNS timeline")
    );
  }, [authState, tab, refreshTimeline, handleApiError]);

  useEffect(() => {
    if (
      authState !== "authenticated" ||
      tab !== "dns" ||
      dnsSubTab !== "stream"
    )
      return;
    refreshLogs().catch((e) => handleApiError(e, "Failed to load logs"));
  }, [authState, tab, dnsSubTab, refreshLogs, handleApiError]);

  useEffect(() => {
    if (
      authState !== "authenticated" ||
      tab !== "dns" ||
      dnsSubTab !== "analytics"
    )
      return;
    refreshAnalytics().catch((e) =>
      handleApiError(e, "Failed to load analytics")
    );
  }, [authState, tab, dnsSubTab, refreshAnalytics, handleApiError]);

  useEffect(() => {
    if (authState !== "authenticated") return;
    if (tab === "context" && !contextDoc) {
      api
        .getContextDoc()
        .then(setContextDoc)
        .catch((e) => {
          if (e instanceof ApiError && e.status === 401) return;
          setContextDoc("Unable to load NETWORK_CONTEXT.md");
        });
    }
  }, [authState, tab, contextDoc]);

  // Lightweight SSE push stream for real-time alert, telemetry, and lease updates.
  useEffect(() => {
    if (authState !== "authenticated") {
      setSseState("paused");
      return;
    }
    const client = startSseClient({
      url: api.streamUrl,
      onEvent: (eventType) => {
        if (eventType === "alert") return refreshAlertsSliceRef.current();
        if (eventType === "telemetry")
          return refreshTelemetrySliceRef.current();
        return refreshLeasesSliceRef.current();
      },
      onStateChange: setSseState,
      onForegroundResume: () => refreshActiveRef.current(),
      onError: (err) => handleApiErrorRef.current(err, "Live update failed"),
    });
    return () => client.stop();
  }, [authState]);

  // Visibility-aware, non-overlapping auto-refresh loop:
  useEffect(() => {
    if (authState !== "authenticated" || refreshSeconds <= 0) return;
    if (sseState === "open") {
      if (tab !== "dns") return;
      const relaxedMs = Math.max(refreshSeconds * 2, 60) * 1000;
      const loop = startPollLoop(refreshDnsSlices, relaxedMs, {
        visibilitySource: null,
      });
      return () => loop.stop();
    }
    if (sseState === "disconnected") {
      const loop = startPollLoop(refreshActive, refreshSeconds * 1000);
      return () => loop.stop();
    }
  }, [
    authState,
    refreshSeconds,
    sseState,
    tab,
    refreshActive,
    refreshDnsSlices,
  ]);

  // Register PWA service worker for Web Push and focus Alerts when a push notification is clicked
  useEffect(() => {
    if (authState !== "authenticated") return;
    if (!window.isSecureContext || !("serviceWorker" in navigator)) return;
    navigator.serviceWorker
      .register("/sw.js", { scope: "/" })
      .catch(() => undefined);

    const onSwMessage = (event: MessageEvent) => {
      const payload = event.data as { type?: string } | null;
      if (payload?.type === "watchdog:notification-click") {
        onNotificationClickRef.current();
        setAlertFilter("all");
        refreshCore().catch(() => undefined);
        repairPush();
      }
    };
    navigator.serviceWorker.addEventListener("message", onSwMessage);
    return () => {
      navigator.serviceWorker.removeEventListener("message", onSwMessage);
    };
  }, [authState, refreshCore]);

  // Ensure CommandPalette sees full devices & open alerts even when tab filters are narrowed
  useEffect(() => {
    if (!commandPaletteOpen || authState !== "authenticated") return;
    let cancelled = false;
    if (devCategory !== "all") {
      api
        .getDevices("all")
        .then((allDevices) => {
          if (!cancelled) setPaletteDevices(allDevices);
        })
        .catch(() => undefined);
    }
    if (alertFilter !== "all") {
      api
        .getAlerts("open", "all")
        .then((openAlerts) => {
          if (!cancelled) setPaletteOpenAlerts(openAlerts);
        })
        .catch(() => undefined);
    }
    return () => {
      cancelled = true;
    };
  }, [commandPaletteOpen, authState, devCategory, alertFilter]);

  const handleLogFiltersChange = useCallback((next: LogFilters) => {
    setLogsOffset(0);
    setLogFilters(next);
  }, []);

  const handleLogsGroupedChange = useCallback((grouped: boolean) => {
    setLogsOffset(0);
    setLogsGrouped(grouped);
  }, []);

  const handleSimulate = useCallback(async () => {
    setBusy(true);
    try {
      await api.simulate();
      const jobs: Promise<unknown>[] = [refreshCore()];
      if (tab === "dns") {
        jobs.push(refreshTimeline(), refreshLogs(), refreshAnalytics());
      }
      await Promise.all(jobs);
      notify("Simulated OpenWrt DHCP, telemetry & dnsmasq traffic");
    } catch (e) {
      handleApiError(e, "Simulation failed");
    } finally {
      setBusy(false);
    }
  }, [
    refreshCore,
    refreshTimeline,
    refreshLogs,
    refreshAnalytics,
    tab,
    notify,
    handleApiError,
  ]);

  const handleSelectDevice = useCallback(
    async (mac: string) => {
      try {
        const detail = await api.getDeviceDetail(mac);
        setDeviceDetail(detail);
      } catch (e) {
        handleApiError(e, "Could not load device");
      }
    },
    [handleApiError]
  );

  const handleSaveDevice = useCallback(
    async (
      mac: string,
      patch: {
        custom_name?: string;
        category?: string;
        notes?: string;
        trusted?: boolean;
        can_sleep?: boolean;
      }
    ) => {
      try {
        await api.patchDevice(mac, patch);
        const detail = await api.getDeviceDetail(mac);
        setDeviceDetail(detail);
        await refreshCore();
        notify("Updated device profile");
      } catch (e) {
        handleApiError(e, "Could not update device");
      }
    },
    [refreshCore, notify, handleApiError]
  );

  const handleDeleteDevice = useCallback(
    async (mac: string) => {
      try {
        await api.deleteDevice(mac);
        setDeviceDetail((cur) => (cur?.device.mac === mac ? null : cur));
        await refreshCore();
        notify(`Deleted device ${mac}`);
      } catch (e) {
        handleApiError(e, "Could not delete device");
      }
    },
    [refreshCore, notify, handleApiError]
  );

  return {
    refreshSeconds,
    setRefreshSeconds,
    refreshing,
    sseState,
    health,
    overview,
    timeline,
    analytics,
    routerStatus,
    logUploads,
    wifiStatus,
    alerts,
    alertFilter,
    setAlertFilter,
    mutes,
    devices,
    devCategory,
    setDevCategory,
    deviceDetail,
    setDeviceDetail,
    logFilters,
    logsGrouped,
    logsOffset,
    setLogsOffset,
    pagedLogs,
    contextDoc,
    paletteDevices,
    paletteOpenAlerts,
    busy,
    clearLoadedData,
    refreshCore,
    refreshActive,
    handleLogFiltersChange,
    handleLogsGroupedChange,
    handleSimulate,
    handleSelectDevice,
    handleSaveDevice,
    handleDeleteDevice,
  };
}
