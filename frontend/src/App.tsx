import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  ApiError,
  api,
  setUnauthorizedHandler,
  type AlertItem,
  type AnalyticsPayload,
  type DeviceDetail,
  type DeviceSummary,
  type ExplainPayload,
  type HealthStatus,
  type LogFilters,
  type MuteRule,
  type Overview,
  type PagedDnsLogs,
  type RouterStatusPayload,
  type TimelineBucket,
  type WifiStatusPayload,
} from "./api";
import { AdminLoginScreen } from "./components/AdminLoginScreen";
import { AlertFeed } from "./components/AlertFeed";
import { AnalyticsPanel } from "./components/AnalyticsPanel";
import { CommandPalette } from "./components/CommandPalette";
import { DeviceDetailDrawer } from "./components/DeviceDetailDrawer";
import { DeviceRoster } from "./components/DeviceRoster";
import { DnsStream } from "./components/DnsStream";
import { ErrorBoundary } from "./components/ErrorBoundary";
import { ExplainModal } from "./components/ExplainModal";
import { NetworkHealthCard } from "./components/NetworkHealthCard";
import { RouterHealthPanel } from "./components/RouterHealthPanel";
import { SettingsModal } from "./components/SettingsModal";
import { TimelineChart } from "./components/TimelineChart";
import type { PaletteAction } from "./lib/commandPalette";
import {
  computeNetworkHealthScore,
  type HealthReason,
} from "./lib/healthScore";
import { startPollLoop } from "./lib/pollLoop";
import {
  startSseClient,
  type SseConnectionState,
} from "./lib/sseClient";

type TabKey = "alerts" | "router" | "analytics" | "devices" | "logs" | "context";
type RefreshInterval = 0 | 10 | 30;
type AuthState = "checking" | "authenticated" | "unauthenticated";

const LOG_PAGE_SIZE = 100;

const TAB_SECTION_LABELS: Record<TabKey, string> = {
  alerts: "Alerts",
  router: "Router & Wi-Fi",
  analytics: "Analytics",
  devices: "Devices",
  logs: "DNS Stream",
  context: "Agent Context",
};

function formatTs(ts: string | null | undefined): string {
  if (!ts) return "never";
  return ts.replace("T", " ").slice(0, 19);
}

function formatDbSize(bytes: number | undefined): string {
  if (bytes == null) return "-";
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

export default function App() {
  const [authState, setAuthState] = useState<AuthState>("checking");
  const [adminAuthEnabled, setAdminAuthEnabled] = useState(false);
  const [authNotice, setAuthNotice] = useState<string | null>(null);
  const [sessionError, setSessionError] = useState<string | null>(null);

  const [tab, setTab] = useState<TabKey>("alerts");
  const [range, setRange] = useState<"1h" | "24h" | "7d">("24h");
  const [refreshSeconds, setRefreshSeconds] = useState<RefreshInterval>(30);
  const [refreshing, setRefreshing] = useState(false);
  const [sseState, setSseState] = useState<SseConnectionState>("paused");

  const [health, setHealth] = useState<HealthStatus | null>(null);
  const [overview, setOverview] = useState<Overview | null>(null);
  const [timeline, setTimeline] = useState<TimelineBucket[]>([]);
  const [analytics, setAnalytics] = useState<AnalyticsPayload | null>(null);
  const [routerStatus, setRouterStatus] = useState<RouterStatusPayload | null>(null);
  const [wifiStatus, setWifiStatus] = useState<WifiStatusPayload | null>(null);

  const [alerts, setAlerts] = useState<AlertItem[]>([]);
  const [alertFilter, setAlertFilter] = useState<
    "all" | "suspicious" | "worth_a_look" | "acknowledged"
  >("all");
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
  const [explainPayload, setExplainPayload] = useState<ExplainPayload | null>(null);
  const [settingsOpen, setSettingsOpen] = useState(false);
  const [commandPaletteOpen, setCommandPaletteOpen] = useState(false);
  const [paletteDevices, setPaletteDevices] = useState<DeviceSummary[] | null>(null);
  const [paletteOpenAlerts, setPaletteOpenAlerts] = useState<AlertItem[] | null>(null);
  const [highlightedAlertId, setHighlightedAlertId] = useState<number | null>(null);

  const [toast, setToast] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const tabContentRef = useRef<HTMLDivElement | null>(null);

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

  const clearLoadedData = useCallback(() => {
    setOverview(null);
    setTimeline([]);
    setAnalytics(null);
    setRouterStatus(null);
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
    setExplainPayload(null);
    setSettingsOpen(false);
    setCommandPaletteOpen(false);
    setPaletteDevices(null);
    setPaletteOpenAlerts(null);
    setHighlightedAlertId(null);
  }, []);

  const checkSession = useCallback(async () => {
    setAuthState("checking");
    setSessionError(null);
    try {
      const session = await api.getAuthSession();
      setAdminAuthEnabled(session.admin_auth_enabled);
      setAuthState(session.authenticated ? "authenticated" : "unauthenticated");
    } catch (e) {
      setSessionError(
        e instanceof Error ? e.message : "Unable to reach Watchdog API"
      );
    }
  }, []);

  useEffect(() => {
    checkSession();
  }, [checkSession]);

  useEffect(() => {
    setUnauthorizedHandler(() => {
      clearLoadedData();
      setAdminAuthEnabled(true);
      setAuthNotice("Your admin session expired. Sign in again to continue.");
      setAuthState("unauthenticated");
    });
    return () => setUnauthorizedHandler(null);
  }, [clearLoadedData]);

  const refreshCore = useCallback(async () => {
    const statusParam = alertFilter === "acknowledged" ? "acknowledged" : "open";
    const sevParam =
      alertFilter === "suspicious" || alertFilter === "worth_a_look"
        ? alertFilter
        : "all";
    const [h, ov, tl, rs, al, mu, dv] = await Promise.all([
      api.getHealth(),
      api.getOverview(),
      api.getTimeline(range),
      api.getRouterStatus(),
      api.getAlerts(statusParam, sevParam),
      api.getMutes(),
      api.getDevices(devCategory),
    ]);
    setHealth(h);
    setOverview(ov);
    setTimeline(tl);
    setRouterStatus(rs);
    setAlerts(al);
    if (alertFilter === "all") {
      setPaletteOpenAlerts(al);
    }
    setMutes(mu);
    setDevices(dv);
    if (devCategory === "all") {
      setPaletteDevices(dv);
    }
  }, [alertFilter, devCategory, range]);

  const refreshLogs = useCallback(async () => {
    const res = await api.getLogsPaged(logFilters, {
      grouped: logsGrouped,
      limit: LOG_PAGE_SIZE,
      offset: logsOffset,
    });
    setPagedLogs(res);
  }, [logFilters, logsGrouped, logsOffset]);

  const refreshAnalytics = useCallback(async () => {
    const data = await api.getAnalytics(range);
    setAnalytics(data);
  }, [range]);

  const refreshRouter = useCallback(async () => {
    const wf = await api.getWifi();
    setWifiStatus(wf);
  }, []);

  const refreshAlertsSlice = useCallback(async () => {
    const statusParam = alertFilter === "acknowledged" ? "acknowledged" : "open";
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
    if (tab === "router") {
      const [h, rs, wf] = await Promise.all([
        api.getHealth(),
        api.getRouterStatus(),
        api.getWifi(),
      ]);
      setHealth(h);
      setRouterStatus(rs);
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
    try {
      const jobs: Promise<unknown>[] = [
        api.getTimeline(range).then(setTimeline),
      ];
      if (tab === "logs") jobs.push(refreshLogs());
      if (tab === "analytics") jobs.push(refreshAnalytics());
      await Promise.all(jobs);
    } catch (e) {
      handleApiError(e, "Refresh failed");
    }
  }, [range, tab, refreshLogs, refreshAnalytics, handleApiError]);

  const refreshActive = useCallback(async () => {
    setRefreshing(true);
    try {
      const jobs: Promise<unknown>[] = [refreshCore(), refreshLogs()];
      if (tab === "analytics") jobs.push(refreshAnalytics());
      if (tab === "router") jobs.push(refreshRouter());
      await Promise.all(jobs);
    } catch (e) {
      handleApiError(e, "Refresh failed");
    } finally {
      setRefreshing(false);
    }
  }, [refreshCore, refreshLogs, refreshAnalytics, refreshRouter, tab, handleApiError]);

  const refreshAlertsSliceRef = useRef(refreshAlertsSlice);
  const refreshTelemetrySliceRef = useRef(refreshTelemetrySlice);
  const refreshLeasesSliceRef = useRef(refreshLeasesSlice);
  const refreshActiveRef = useRef(refreshActive);
  const handleApiErrorRef = useRef(handleApiError);
  refreshAlertsSliceRef.current = refreshAlertsSlice;
  refreshTelemetrySliceRef.current = refreshTelemetrySlice;
  refreshLeasesSliceRef.current = refreshLeasesSlice;
  refreshActiveRef.current = refreshActive;
  handleApiErrorRef.current = handleApiError;

  useEffect(() => {
    if (authState !== "authenticated") return;
    refreshCore().catch((e) => handleApiError(e, "Failed to load data"));
  }, [authState, refreshCore, handleApiError]);

  useEffect(() => {
    if (authState !== "authenticated") return;
    refreshLogs().catch((e) => handleApiError(e, "Failed to load logs"));
  }, [authState, refreshLogs, handleApiError]);

  useEffect(() => {
    if (authState !== "authenticated") return;
    if (tab === "analytics") {
      refreshAnalytics().catch((e) => handleApiError(e, "Failed to load analytics"));
    }
  }, [authState, tab, refreshAnalytics, handleApiError]);

  useEffect(() => {
    if (authState !== "authenticated") return;
    if (tab === "router") {
      refreshRouter().catch((e) => handleApiError(e, "Failed to load router status"));
    }
  }, [authState, tab, refreshRouter, handleApiError]);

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
  // Stays open across tab/filter switches, closes while hidden or unauthenticated,
  // and refreshes only the affected slice per event.
  useEffect(() => {
    if (authState !== "authenticated") {
      setSseState("paused");
      return;
    }
    const client = startSseClient({
      url: api.streamUrl,
      onEvent: (eventType) => {
        if (eventType === "alert") return refreshAlertsSliceRef.current();
        if (eventType === "telemetry") return refreshTelemetrySliceRef.current();
        return refreshLeasesSliceRef.current();
      },
      onStateChange: setSseState,
      onForegroundResume: () => refreshActiveRef.current(),
      onError: (err) => handleApiErrorRef.current(err, "Live update failed"),
    });
    return () => client.stop();
  }, [authState]);

  // Visibility-aware, non-overlapping auto-refresh loop:
  // - Falls back to full polling when SSE is disconnected/unavailable.
  // - While SSE is live, suppresses aggressive 7-endpoint polling and only
  //   refreshes DNS timeline/logs/analytics on a relaxed cadence.
  useEffect(() => {
    if (authState !== "authenticated" || refreshSeconds <= 0) return;
    if (sseState === "open") {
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
  }, [authState, refreshSeconds, sseState, refreshActive, refreshDnsSlices]);

  // Register PWA service worker for Web Push and focus Alerts when a push notification is clicked
  useEffect(() => {
    if (authState !== "authenticated") return;
    if (!window.isSecureContext || !("serviceWorker" in navigator)) return;
    navigator.serviceWorker.register("/sw.js", { scope: "/" }).catch(() => undefined);

    const onSwMessage = (event: MessageEvent) => {
      const payload = event.data as { type?: string } | null;
      if (payload?.type === "watchdog:notification-click") {
        setTab("alerts");
        setAlertFilter("all");
        refreshCore().catch(() => undefined);
      }
    };
    navigator.serviceWorker.addEventListener("message", onSwMessage);
    return () => {
      navigator.serviceWorker.removeEventListener("message", onSwMessage);
    };
  }, [authState, refreshCore]);

  const handleLogout = async () => {
    try {
      await api.logout();
    } catch (e) {
      handleApiError(e, "Sign out failed");
    } finally {
      clearLoadedData();
      setAuthNotice("Signed out.");
      setAuthState("unauthenticated");
    }
  };

  const handleLogFiltersChange = useCallback((next: LogFilters) => {
    setLogsOffset(0);
    setLogFilters(next);
  }, []);

  const handleLogsGroupedChange = (grouped: boolean) => {
    setLogsOffset(0);
    setLogsGrouped(grouped);
  };

  const handleSimulate = async () => {
    setBusy(true);
    try {
      await api.simulate();
      const jobs: Promise<unknown>[] = [refreshCore(), refreshLogs()];
      if (tab === "analytics") jobs.push(refreshAnalytics());
      if (tab === "router") jobs.push(refreshRouter());
      await Promise.all(jobs);
      notify("Simulated OpenWrt DHCP, telemetry & dnsmasq traffic");
    } catch (e) {
      handleApiError(e, "Simulation failed");
    } finally {
      setBusy(false);
    }
  };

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

  const handleSaveDevice = async (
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
  };

  const handleDeleteDevice = async (mac: string) => {
    try {
      await api.deleteDevice(mac);
      if (deviceDetail?.device.mac === mac) {
        setDeviceDetail(null);
      }
      await refreshCore();
      notify(`Deleted device ${mac}`);
    } catch (e) {
      handleApiError(e, "Could not delete device");
    }
  };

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

  const networkHealth = useMemo(
    () =>
      computeNetworkHealthScore({
        overview,
        routerStatus,
        alerts,
        health,
      }),
    [overview, routerStatus, alerts, health]
  );

  const handleSelectHealthReason = useCallback(
    (reason: HealthReason) => {
      const { target } = reason;
      if (target.tab === "alerts") {
        const nextFilter = target.alertFilter ?? "all";
        setAlertFilter(nextFilter);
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
      } else {
        setTab(target.tab);
      }
      window.requestAnimationFrame(() => {
        tabContentRef.current?.scrollIntoView({
          behavior: "smooth",
          block: "nearest",
        });
      });
    },
    [notify]
  );

  // Global Cmd+K / Ctrl+K shortcut for CommandPalette
  useEffect(() => {
    if (authState !== "authenticated") return;
    const onKeyDown = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && !e.altKey && e.key.toLowerCase() === "k") {
        e.preventDefault();
        setCommandPaletteOpen((open) => !open);
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [authState]);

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

  const handlePaletteAction = useCallback(
    (action: PaletteAction) => {
      if (action.kind === "tab") {
        setTab(action.tab);
        window.requestAnimationFrame(() => {
          tabContentRef.current?.scrollIntoView({
            behavior: "smooth",
            block: "nearest",
          });
        });
        return;
      }
      if (action.kind === "settings") {
        setSettingsOpen(true);
        return;
      }
      if (action.kind === "device") {
        void handleSelectDevice(action.mac);
        return;
      }
      if (action.kind === "alert") {
        setAlertFilter(action.filter);
        setHighlightedAlertId(action.alertId);
        setTab("alerts");
        notify(`Jumped to alert #${action.alertId}`);
        window.requestAnimationFrame(() => {
          tabContentRef.current?.scrollIntoView({
            behavior: "smooth",
            block: "nearest",
          });
        });
        return;
      }
      if (action.kind === "filter_dns_domain") {
        handleLogFiltersChange({ search: action.domain });
        setTab("logs");
        notify(`Filtered DNS Stream to ${action.domain}`);
        window.requestAnimationFrame(() => {
          tabContentRef.current?.scrollIntoView({
            behavior: "smooth",
            block: "nearest",
          });
        });
      }
    },
    [notify, handleSelectDevice, handleLogFiltersChange]
  );

  if (sessionError) {
    return (
      <div className="min-h-screen bg-[var(--bg)] text-[var(--fg)] flex items-center justify-center p-4">
        <div className="w-full max-w-md bg-[var(--card)] border border-[var(--border)] rounded-xl p-6 space-y-4">
          <h1 className="text-sm font-semibold">Unable to connect to Watchdog API</h1>
          <p className="text-xs text-[var(--muted)] mono break-words">{sessionError}</p>
          <button
            onClick={checkSession}
            className="text-xs px-3.5 py-1.5 rounded-md bg-[var(--primary)] text-[var(--primary-fg)] font-medium hover:opacity-90 transition cursor-pointer"
          >
            Retry
          </button>
        </div>
      </div>
    );
  }

  if (authState === "checking") {
    return (
      <div className="min-h-screen bg-[var(--bg)] text-[var(--muted)] flex items-center justify-center text-xs">
        Checking session...
      </div>
    );
  }

  if (authState === "unauthenticated") {
    return (
      <AdminLoginScreen
        notice={authNotice}
        onAuthenticated={() => {
          setAuthNotice(null);
          setAuthState("authenticated");
        }}
      />
    );
  }

  const collectorStatus = health?.collector_status ?? overview?.collector_status ?? "idle";
  const collectorDotClass =
    collectorStatus === "live"
      ? "bg-[var(--success)]"
      : collectorStatus === "stale"
      ? "bg-[var(--warning)]"
      : "bg-[var(--muted)]";
  const sseStatusLabel =
    sseState === "open"
      ? "live (/api/stream)"
      : sseState === "connecting"
      ? "connecting"
      : sseState === "paused"
      ? "paused (background)"
      : "polling fallback";
  const collectorTooltip = [
    `Collector: ${collectorStatus}`,
    `Realtime updates: ${sseStatusLabel}`,
    `Last syslog: ${formatTs(health?.last_syslog_at ?? overview?.last_syslog_at)}`,
    `Last lease sync: ${formatTs(health?.last_lease_sync_at ?? overview?.last_lease_sync_at)}`,
    `Last telemetry: ${formatTs(health?.last_telemetry_at ?? overview?.last_telemetry_at)}`,
    `Dropped UDP datagrams: ${health?.syslog_dropped_datagrams ?? 0}`,
    `SQLite DB size: ${formatDbSize(health?.db_size_bytes ?? overview?.db_size_bytes)}`,
  ].join("\n");

  const activeFilterCount = Object.values(logFilters).filter(Boolean).length;
  const simulatorEnabled = health?.simulator_enabled !== false;
  const isMacPlatform =
    typeof navigator !== "undefined" &&
    /Mac|iPhone|iPad|iPod/i.test(navigator.platform || navigator.userAgent);
  const commandShortcutLabel = isMacPlatform ? "⌘K" : "Ctrl K";
  const commandPaletteDevices = paletteDevices ?? devices;
  const commandPaletteAlerts =
    paletteOpenAlerts ?? alerts.filter((a) => a.status === "open");

  return (
    <div className="min-h-screen bg-[var(--bg)] text-[var(--fg)]">
      {/* Header */}
      <header className="sticky top-0 z-20 bg-[var(--bg)]/95 backdrop-blur border-b border-[var(--border)]">
        <div className="max-w-6xl mx-auto px-4 sm:px-6 py-3 flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-3 min-w-0">
            <div className="w-8 h-8 rounded-lg bg-[var(--card)] border border-[var(--border)] flex items-center justify-center shrink-0 text-[var(--primary)] font-bold text-xs">
              OW
            </div>
            <div className="min-w-0">
              <div className="flex items-center gap-2 flex-wrap">
                <h1 className="text-sm font-semibold tracking-tight">
                  OpenWrt Watchdog
                </h1>
                <span
                  title={collectorTooltip}
                  className="inline-flex items-center gap-1.5 text-xs px-2 py-0.5 rounded-full bg-[var(--card)] border border-[var(--border)] text-[var(--muted)] cursor-help"
                >
                  <span className={`w-1.5 h-1.5 rounded-full ${collectorDotClass}`} />
                  <span className="capitalize text-[var(--fg)]">{collectorStatus}</span>
                  <span>• UDP :{health?.syslog_port ?? 5514}</span>
                  {sseState === "open" && (
                    <span className="text-[var(--success)] font-medium">• Live</span>
                  )}
                </span>
              </div>
              <p className="text-xs text-[var(--muted)] truncate">
                Podman • SQLite WAL ({formatDbSize(health?.db_size_bytes ?? overview?.db_size_bytes)}) • Zero-LLM Local Collector
              </p>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            {/* Auto-refresh selector */}
            <div className="inline-flex items-center rounded-md bg-[var(--card)] border border-[var(--border)] text-xs overflow-hidden">
              <span className="px-2 py-1 text-[var(--muted)] border-r border-[var(--border)]">
                Auto
              </span>
              {([0, 10, 30] as const).map((sec) => (
                <button
                  key={sec}
                  onClick={() => setRefreshSeconds(sec)}
                  className={`px-2 py-1 transition cursor-pointer ${
                    refreshSeconds === sec
                      ? "bg-[var(--primary)]/15 text-[var(--fg)] font-medium"
                      : "text-[var(--muted)] hover:text-[var(--fg)]"
                  }`}
                >
                  {sec === 0 ? "Off" : `${sec}s`}
                </button>
              ))}
            </div>

            <button
              type="button"
              onClick={() => setCommandPaletteOpen(true)}
              title={`Open command palette (${commandShortcutLabel})`}
              aria-label="Open command palette"
              className="inline-flex items-center gap-1.5 text-xs px-2.5 py-1.5 rounded-md bg-[var(--card)] border border-[var(--border)] hover:border-[var(--primary)] text-[var(--muted)] hover:text-[var(--fg)] transition cursor-pointer"
            >
              <span>Search</span>
              <kbd className="mono text-[11px] px-1 py-0.2 rounded bg-[var(--bg)] border border-[var(--border)] text-[var(--muted)]">
                {commandShortcutLabel}
              </kbd>
            </button>

            <button
              disabled={refreshing}
              onClick={() => refreshActive()}
              title="Refresh now"
              className="text-xs px-2.5 py-1.5 rounded-md bg-[var(--card)] border border-[var(--border)] hover:border-[var(--primary)] disabled:opacity-50 transition cursor-pointer"
            >
              {refreshing ? "Refreshing..." : "↻ Refresh"}
            </button>

            <button
              onClick={() => setSettingsOpen(true)}
              title="Configure rule thresholds & webhook"
              className="text-xs px-2.5 py-1.5 rounded-md bg-[var(--card)] border border-[var(--border)] hover:border-[var(--primary)] transition cursor-pointer"
            >
              ⚙ Settings
            </button>

            {simulatorEnabled && (
              <button
                disabled={busy}
                onClick={handleSimulate}
                className="text-xs px-3 py-1.5 rounded-md bg-[var(--primary)] text-[var(--primary-fg)] font-medium hover:opacity-90 disabled:opacity-50 transition cursor-pointer"
              >
                {busy ? "Simulating..." : "+ Simulate Traffic"}
              </button>
            )}

            {adminAuthEnabled && (
              <button
                onClick={handleLogout}
                className="text-xs px-3 py-1.5 rounded-md bg-[var(--card)] border border-[var(--border)] hover:border-[var(--error)] hover:text-[var(--error)] transition cursor-pointer"
              >
                Sign Out
              </button>
            )}
          </div>
        </div>

        {/* Tabs */}
        <div className="max-w-6xl mx-auto px-4 sm:px-6 flex items-center gap-1 overflow-x-auto whitespace-nowrap border-t border-[var(--border)]/60">
          {(
            [
              ["alerts", "Alerts"],
              ["router", "Router & Wi-Fi"],
              ["analytics", "Analytics"],
              ["devices", "Devices"],
              ["logs", "DNS Stream"],
              ["context", "Agent Context"],
            ] as const
          ).map(([key, label]) => (
            <button
              key={key}
              onClick={() => setTab(key)}
              className={`px-3 py-2.5 text-xs font-medium border-b-2 transition cursor-pointer ${
                tab === key
                  ? "border-[var(--primary)] text-[var(--fg)]"
                  : "border-transparent text-[var(--muted)] hover:text-[var(--fg)]"
              }`}
            >
              {label}
              {key === "alerts" && overview && (
                <span
                  className={`ml-1.5 px-1.5 py-0.5 rounded-full text-xs mono tabular-nums ${
                    overview.suspicious_open > 0
                      ? "bg-[var(--error)]/15 text-[var(--error)]"
                      : "bg-[var(--card)] text-[var(--muted)]"
                  }`}
                >
                  {overview.open_alerts}
                </span>
              )}
              {key === "devices" && overview && (
                <span className="ml-1.5 px-1.5 py-0.5 rounded-full text-xs mono tabular-nums bg-[var(--card)] text-[var(--muted)]">
                  {overview.online_device_count ?? 0}/{overview.device_count}
                </span>
              )}
              {key === "logs" && activeFilterCount > 0 && (
                <span className="ml-1.5 px-1.5 py-0.5 rounded-full text-xs bg-[var(--primary)]/15 text-[var(--primary)]">
                  filtered
                </span>
              )}
            </button>
          ))}
        </div>
      </header>

      <main className="max-w-6xl mx-auto px-4 sm:px-6 py-5 space-y-5">
        {/* Network Health Score */}
        <ErrorBoundary sectionName="Network Health" compact>
          <NetworkHealthCard
            result={networkHealth}
            onSelectReason={handleSelectHealthReason}
          />
        </ErrorBoundary>

        {/* KPI Strip */}
        <section className="grid grid-cols-2 lg:grid-cols-4 gap-3">
          <div className="bg-[var(--card)] border border-[var(--border)] rounded-lg p-3.5">
            <div className="text-xs text-[var(--muted)]">Open Alerts</div>
            <div className="mt-1 flex items-baseline gap-2">
              <span className="text-xl font-semibold mono tabular-nums">
                {overview?.open_alerts ?? 0}
              </span>
              <span className="text-xs text-[var(--error)]">
                {overview?.suspicious_open ?? 0} suspicious
              </span>
            </div>
          </div>
          <div className="bg-[var(--card)] border border-[var(--border)] rounded-lg p-3.5">
            <div className="text-xs text-[var(--muted)]">LAN Devices</div>
            <div className="mt-1 flex items-baseline gap-2 flex-wrap">
              <span className="text-xl font-semibold mono tabular-nums">
                <span className="text-[var(--success)]">
                  {overview?.online_device_count ?? 0}
                </span>
                <span className="text-[var(--muted)] text-sm">
                  {" "}
                  / {overview?.device_count ?? 0}
                </span>
              </span>
              <span className="text-xs text-[var(--muted)]">
                online •{" "}
                <span className="text-[var(--warning)]">
                  {overview?.random_mac_count ?? 0} random MAC
                </span>
              </span>
            </div>
          </div>
          <div className="bg-[var(--card)] border border-[var(--border)] rounded-lg p-3.5">
            <div className="text-xs text-[var(--muted)]">DNS Queries (24h)</div>
            <div className="mt-1 flex items-baseline gap-2">
              <span className="text-xl font-semibold mono tabular-nums">
                {overview?.queries_24h ?? 0}
              </span>
              <span className="text-xs text-[var(--success)]">
                {overview?.cache_hit_pct ?? 0}% cached
              </span>
            </div>
          </div>
          <div className="bg-[var(--card)] border border-[var(--border)] rounded-lg p-3.5">
            <div className="text-xs text-[var(--muted)]">DNS Health</div>
            <div className="mt-1 flex items-baseline gap-2">
              <span className="text-xl font-semibold mono tabular-nums">
                {overview?.blocked_pct ?? 0}%
              </span>
              <span className="text-xs text-[var(--muted)]">
                blocked •{" "}
                <span className="text-[var(--warning)]">
                  {overview?.nxdomain_pct ?? 0}% NXDOMAIN
                </span>
              </span>
            </div>
          </div>
        </section>

        {/* Timeline */}
        <ErrorBoundary sectionName="DNS Timeline" resetKey={range} compact>
          <TimelineChart
            buckets={timeline}
            range={range}
            onRangeChange={setRange}
            onSelectBucket={(b) => {
              handleLogFiltersChange({
                ...logFilters,
                since: b.since,
                until: b.until,
                bucketLabel: b.label,
              });
              setTab("logs");
              notify(`Filtered DNS Stream to ${b.label}`);
            }}
          />
        </ErrorBoundary>

        {/* Active Tab View */}
        <div ref={tabContentRef}>
        <ErrorBoundary
          sectionName={TAB_SECTION_LABELS[tab]}
          resetKey={tab}
        >
        {tab === "alerts" && (
          <AlertFeed
            alerts={alerts}
            mutes={mutes}
            filter={alertFilter}
            highlightedAlertId={highlightedAlertId}
            onFilterChange={(next) => {
              setHighlightedAlertId(null);
              setAlertFilter(next);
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
                setExplainPayload(await api.explainAlert(id));
              } catch (e) {
                handleApiError(e, "Explain failed");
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
            onSelectDevice={handleSelectDevice}
            onJumpToLogs={(ip) => {
              handleLogFiltersChange({ client_ip: ip });
              setTab("logs");
            }}
          />
        )}

        {tab === "router" && (
          <RouterHealthPanel
            routerStatus={routerStatus}
            wifi={wifiStatus}
            simulatorEnabled={simulatorEnabled}
            busy={busy}
            onSimulate={handleSimulate}
            onSelectDevice={handleSelectDevice}
          />
        )}

        {tab === "analytics" && (
          <AnalyticsPanel
            analytics={analytics}
            range={range}
            onRangeChange={setRange}
            onFilterDomain={(domain, outcome) => {
              handleLogFiltersChange({
                search: domain,
                outcome: outcome || undefined,
              });
              setTab("logs");
              notify(`Filtered DNS Stream to ${domain}`);
            }}
            onFilterTag={(tag) => {
              handleLogFiltersChange({ tag });
              setTab("logs");
              notify(`Filtered DNS Stream to tag:${tag}`);
            }}
            onSelectDevice={handleSelectDevice}
            onJumpToLogs={(ip) => {
              handleLogFiltersChange({ client_ip: ip });
              setTab("logs");
            }}
          />
        )}

        {tab === "devices" && (
          <DeviceRoster
            devices={devices}
            category={devCategory}
            onCategoryChange={setDevCategory}
            onSelectDevice={handleSelectDevice}
            onExplainDevice={async (mac) => {
              try {
                setExplainPayload(await api.explainDevice(mac));
              } catch (e) {
                handleApiError(e, "Explain failed");
              }
            }}
            onDeleteDevice={handleDeleteDevice}
          />
        )}

        {tab === "logs" && (
          <DnsStream
            paged={pagedLogs}
            filters={logFilters}
            grouped={logsGrouped}
            onGroupedChange={handleLogsGroupedChange}
            onPageChange={setLogsOffset}
            onFiltersChange={handleLogFiltersChange}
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
                setExplainPayload(await api.explainLog(id));
              } catch (e) {
                handleApiError(e, "Explain failed");
              }
            }}
            onExplainSlice={async () => {
              try {
                setExplainPayload(await api.explainSlice(logFilters));
              } catch (e) {
                handleApiError(e, "Explain failed");
              }
            }}
          />
        )}

        {tab === "context" && (
          <section className="bg-[var(--card)] border border-[var(--border)] rounded-lg p-5 space-y-3">
            <div className="flex items-center justify-between gap-2 pb-3 border-b border-[var(--border)]">
              <div>
                <h2 className="text-sm font-semibold">NETWORK_CONTEXT.md</h2>
                <p className="text-xs text-[var(--muted)]">
                  Point your Omarchy agent or any frontier model here to inspect{" "}
                  <code className="mono">data/watchdog.db</code> read-only.
                </p>
              </div>
              <button
                onClick={async () => {
                  await navigator.clipboard.writeText(contextDoc);
                  notify("Copied NETWORK_CONTEXT.md");
                }}
                className="text-xs px-3 py-1.5 rounded-md bg-[var(--bg)] border border-[var(--border)] hover:border-[var(--primary)] cursor-pointer"
              >
                Copy Full Doc
              </button>
            </div>
            <pre className="p-4 rounded-lg bg-[var(--bg)] border border-[var(--border)] mono text-xs overflow-x-auto whitespace-pre-wrap text-[var(--fg)]">
              {contextDoc || "Loading..."}
            </pre>
          </section>
        )}
        </ErrorBoundary>
        </div>
      </main>

      <ErrorBoundary
        sectionName="Device Detail Drawer"
        resetKey={deviceDetail?.device.mac ?? null}
        compact
        onReset={() => setDeviceDetail(null)}
      >
        <DeviceDetailDrawer
          detail={deviceDetail}
          onClose={() => setDeviceDetail(null)}
          onSave={handleSaveDevice}
          onDelete={handleDeleteDevice}
          onExplain={async (mac) => {
            try {
              setExplainPayload(await api.explainDevice(mac));
            } catch (e) {
              handleApiError(e, "Explain failed");
            }
          }}
          onJumpToLogs={(ip) => {
            handleLogFiltersChange({ client_ip: ip });
            setTab("logs");
          }}
        />
      </ErrorBoundary>

      <ErrorBoundary
        sectionName="Agent Explain Modal"
        resetKey={explainPayload?.uri ?? null}
        compact
        onReset={() => setExplainPayload(null)}
      >
        <ExplainModal
          payload={explainPayload}
          onClose={() => setExplainPayload(null)}
          onNotify={notify}
        />
      </ErrorBoundary>

      <ErrorBoundary
        sectionName="Settings Modal"
        resetKey={settingsOpen ? "open" : "closed"}
        compact
        onReset={() => setSettingsOpen(false)}
      >
        <SettingsModal
          open={settingsOpen}
          onClose={() => setSettingsOpen(false)}
          onNotify={notify}
        />
      </ErrorBoundary>

      <ErrorBoundary
        sectionName="Command Palette"
        resetKey={commandPaletteOpen ? "open" : "closed"}
        compact
        onReset={() => setCommandPaletteOpen(false)}
      >
        <CommandPalette
          open={commandPaletteOpen}
          onClose={() => setCommandPaletteOpen(false)}
          devices={commandPaletteDevices}
          alerts={commandPaletteAlerts}
          currentTab={tab}
          onAction={handlePaletteAction}
        />
      </ErrorBoundary>

      {toast && (
        <div className="fixed bottom-4 right-4 z-50 px-3.5 py-2 rounded-lg bg-[var(--card)] border border-[var(--primary)] text-xs shadow-lg">
          {toast}
        </div>
      )}
    </div>
  );
}
