import {
  Suspense,
  lazy,
  useCallback,
  useEffect,
  useMemo,
  useRef,
  useState,
} from "react";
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
  type LogUploads,
  type MuteRule,
  type Overview,
  type PagedDnsLogs,
  type RouterStatusPayload,
  type TimelineBucket,
  type WifiStatusPayload,
} from "./api";
import { AdminLoginScreen } from "./components/AdminLoginScreen";
import { AlreadySignedIn, PairDeviceScreen } from "./components/PairDeviceScreen";
import { CommandPalette } from "./components/CommandPalette";
import { DesktopGlyphRail } from "./components/DesktopGlyphRail";
import { ErrorBoundary } from "./components/ErrorBoundary";
import { MobileBottomNav } from "./components/MobileBottomNav";
import { NetworkHealthCard } from "./components/NetworkHealthCard";
import { OpenAccessNotice } from "./components/OpenAccessNotice";
import { PlainPortsNotice } from "./components/PlainPortsNotice";
import { NetworkOverviewPanel } from "./components/NetworkOverviewPanel";
import type { PaletteAction, PaletteTabKey } from "./lib/commandPalette";
import {
  computeNetworkHealthScore,
  type HealthReason,
} from "./lib/healthScore";
import { takePairingCode } from "./lib/pairing";
import { startPollLoop } from "./lib/pollLoop";
import {
  startSseClient,
  type SseConnectionState,
} from "./lib/sseClient";
import {
  computeWanThroughputSummary,
  formatRateBps,
  formatUptimeBrief,
} from "./lib/topology";

const NetworkTopologyPanel = lazy(() =>
  import("./components/NetworkTopologyPanel").then((m) => ({
    default: m.NetworkTopologyPanel,
  }))
);
const RouterHealthPanel = lazy(() =>
  import("./components/RouterHealthPanel").then((m) => ({
    default: m.RouterHealthPanel,
  }))
);
const DeviceRoster = lazy(() =>
  import("./components/DeviceRoster").then((m) => ({
    default: m.DeviceRoster,
  }))
);
const AlertFeed = lazy(() =>
  import("./components/AlertFeed").then((m) => ({
    default: m.AlertFeed,
  }))
);
const AnalyticsPanel = lazy(() =>
  import("./components/AnalyticsPanel").then((m) => ({
    default: m.AnalyticsPanel,
  }))
);
const DnsStream = lazy(() =>
  import("./components/DnsStream").then((m) => ({
    default: m.DnsStream,
  }))
);
const TimelineChart = lazy(() =>
  import("./components/TimelineChart").then((m) => ({
    default: m.TimelineChart,
  }))
);
const DeviceDetailDrawer = lazy(() =>
  import("./components/DeviceDetailDrawer").then((m) => ({
    default: m.DeviceDetailDrawer,
  }))
);
const ExplainModal = lazy(() =>
  import("./components/ExplainModal").then((m) => ({
    default: m.ExplainModal,
  }))
);
const SettingsModal = lazy(() =>
  import("./components/SettingsModal").then((m) => ({
    default: m.SettingsModal,
  }))
);

type TabKey = PaletteTabKey;
type DnsSubTab = "stream" | "analytics";
type RefreshInterval = 0 | 10 | 30;
type AuthState = "checking" | "authenticated" | "unauthenticated";

const LOG_PAGE_SIZE = 100;

function repairPush(): void {
  import("./lib/webpush")
    .then((m) => m.repairBrowserPush())
    .catch(() => undefined);
}

const TAB_SECTION_LABELS: Record<TabKey, string> = {
  overview: "Overview",
  topology: "Topology",
  router: "Router & Wi-Fi",
  devices: "Devices",
  dns: "DNS",
  alerts: "Alerts",
  context: "Agent Context",
};

function TabLoadingFallback({ label }: { label: string }) {
  return (
    <div className="bg-[var(--card)] border border-[var(--border)] rounded-lg p-8 text-center text-xs text-[var(--muted)]">
      Loading {label}…
    </div>
  );
}

function formatTs(ts: string | null | undefined): string {
  if (!ts) return "never";
  return ts.replace("T", " ").slice(0, 19);
}

function formatDbSize(bytes: number | undefined): string {
  if (bytes == null) return "-";
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

interface Props {
  /** From the link in a QR code. */
  initialPairingCode?: string | null;
}

export default function App({ initialPairingCode = null }: Props) {
  const [authState, setAuthState] = useState<AuthState>("checking");
  const [adminAuthEnabled, setAdminAuthEnabled] = useState(false);
  const signedOutRef = useRef(false);
  const [authNotice, setAuthNotice] = useState<string | null>(null);
  const [sessionError, setSessionError] = useState<string | null>(null);
  // Signing in with a one-time code: from a link, or typed when `code` is null.
  const [pairing, setPairing] = useState<{ code: string | null } | null>(
    initialPairingCode ? { code: initialPairingCode } : null
  );

  const [tab, setTab] = useState<TabKey>("overview");
  const [dnsSubTab, setDnsSubTab] = useState<DnsSubTab>("stream");
  const [range, setRange] = useState<"1h" | "24h" | "7d">("24h");
  const [refreshSeconds, setRefreshSeconds] = useState<RefreshInterval>(30);
  const [refreshing, setRefreshing] = useState(false);
  const [sseState, setSseState] = useState<SseConnectionState>("paused");

  const [health, setHealth] = useState<HealthStatus | null>(null);
  const [overview, setOverview] = useState<Overview | null>(null);
  const [timeline, setTimeline] = useState<TimelineBucket[]>([]);
  const [analytics, setAnalytics] = useState<AnalyticsPayload | null>(null);
  const [routerStatus, setRouterStatus] = useState<RouterStatusPayload | null>(null);
  const [logUploads, setLogUploads] = useState<LogUploads | null>(null);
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
      if (session.authenticated) signedOutRef.current = false;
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

  // A link opened in a tab that already shows Watchdog does not reload the page.
  useEffect(() => {
    const onHashChange = () => {
      const code = takePairingCode();
      if (code) setPairing({ code });
    };
    window.addEventListener("hashchange", onHashChange);
    return () => window.removeEventListener("hashchange", onHashChange);
  }, []);

  useEffect(() => {
    setUnauthorizedHandler(() => {
      // Requests still running at sign-out also fail; keep the "Signed out" notice.
      if (signedOutRef.current) return;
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
  }, [tab, dnsSubTab, refreshTimeline, refreshLogs, refreshAnalytics, handleApiError]);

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
  }, [refreshCore, refreshTimeline, refreshLogs, refreshAnalytics, tab, dnsSubTab, handleApiError]);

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
    if (authState !== "authenticated" || tab !== "dns") return;
    refreshTimeline().catch((e) => handleApiError(e, "Failed to load DNS timeline"));
  }, [authState, tab, refreshTimeline, handleApiError]);

  useEffect(() => {
    if (authState !== "authenticated" || tab !== "dns" || dnsSubTab !== "stream") return;
    refreshLogs().catch((e) => handleApiError(e, "Failed to load logs"));
  }, [authState, tab, dnsSubTab, refreshLogs, handleApiError]);

  useEffect(() => {
    if (authState !== "authenticated" || tab !== "dns" || dnsSubTab !== "analytics") return;
    refreshAnalytics().catch((e) => handleApiError(e, "Failed to load analytics"));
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
  }, [authState, refreshSeconds, sseState, tab, refreshActive, refreshDnsSlices]);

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
        repairPush();
      }
    };
    navigator.serviceWorker.addEventListener("message", onSwMessage);
    return () => {
      navigator.serviceWorker.removeEventListener("message", onSwMessage);
    };
  }, [authState, refreshCore]);

  // Notifications stop if the browser replaced its subscription while signed out.
  useEffect(() => {
    if (authState === "authenticated") repairPush();
  }, [authState]);

  const showSignedOut = (notice: string) => {
    signedOutRef.current = true;
    clearLoadedData();
    setAuthNotice(notice);
    setAuthState("unauthenticated");
  };

  const handleLogout = async () => {
    try {
      await api.logout();
    } catch (e) {
      // The session is still valid, so do not claim otherwise.
      handleApiError(e, "Sign out failed");
      return;
    }
    showSignedOut("Signed out.");
  };

  const handleLogFiltersChange = useCallback((next: LogFilters) => {
    setLogsOffset(0);
    setLogFilters(next);
  }, []);

  const handleLogsGroupedChange = (grouped: boolean) => {
    setLogsOffset(0);
    setLogsGrouped(grouped);
  };

  const openDnsStreamWithFilters = useCallback(
    (filters: LogFilters, message?: string) => {
      handleLogFiltersChange(filters);
      setDnsSubTab("stream");
      setTab("dns");
      if (message) notify(message);
    },
    [handleLogFiltersChange, notify]
  );

  const handleSimulate = async () => {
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

  const wanSummary = useMemo(
    () => computeWanThroughputSummary(routerStatus),
    [routerStatus]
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
      } else if (target.tab === "logs") {
        setDnsSubTab("stream");
        setTab("dns");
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
        openDnsStreamWithFilters(
          { search: action.domain },
          `Filtered DNS Stream to ${action.domain}`
        );
        window.requestAnimationFrame(() => {
          tabContentRef.current?.scrollIntoView({
            behavior: "smooth",
            block: "nearest",
          });
        });
      }
    },
    [notify, handleSelectDevice, openDnsStreamWithFilters]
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
    const handleAuthenticated = () => {
      signedOutRef.current = false;
      setAuthNotice(null);
      setPairing(null);
      setAuthState("authenticated");
    };
    return pairing ? (
      <PairDeviceScreen
        key={pairing.code}
        linkCode={pairing.code}
        host={window.location.host}
        onAuthenticated={handleAuthenticated}
        onAlreadySignedIn={checkSession}
        onBack={() => setPairing(null)}
      />
    ) : (
      <AdminLoginScreen
        notice={authNotice}
        onAuthenticated={handleAuthenticated}
        onUseCode={() => setPairing({ code: null })}
      />
    );
  }

  if (pairing?.code && adminAuthEnabled) {
    return <AlreadySignedIn onContinue={() => setPairing(null)} />;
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
    ...(health?.plain_ingest_enabled === false
      ? []
      : [`Dropped UDP datagrams: ${health?.syslog_dropped_datagrams ?? 0}`]),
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

  const latestSnap = routerStatus?.latest ?? null;
  const wanProbes = routerStatus?.wan_probes ?? null;
  const activeAlertCount =
    (overview?.recent_suspicious_open ?? overview?.suspicious_open ?? 0) +
    (overview?.recent_worth_a_look_open ?? overview?.worth_a_look_open ?? 0);
  const wifiClientCount = wifiStatus?.clients.length ?? 0;
  const wiredDeviceCount = devices.filter(
    (d) => d.wired_port && !d.wifi_iface
  ).length;

  return (
    <div className="min-h-screen bg-[var(--bg)] text-[var(--fg)] md:pl-[76px]">
      <DesktopGlyphRail
        activeTab={tab}
        onSelectTab={setTab}
        collectorDotClass={collectorDotClass}
        collectorTooltip={collectorTooltip}
        onlineDeviceCount={overview?.online_device_count}
        totalDeviceCount={overview?.device_count}
        activeAlertCount={activeAlertCount}
        totalOpenAlerts={overview?.open_alerts}
        activeAlertWindowHours={overview?.active_alert_window_hours ?? 6}
        recentInfraSuspiciousOpen={overview?.recent_infra_suspicious_open ?? 0}
        activeDnsFilterCount={activeFilterCount}
      />

      {/* Header */}
      <header className="sticky top-0 z-20 bg-[var(--bg)]/95 backdrop-blur border-b border-[var(--border)]">
        <div className="max-w-6xl mx-auto px-4 sm:px-6 py-2.5 md:py-3 flex flex-nowrap md:flex-wrap items-center justify-between gap-2.5 md:gap-3">
          <div className="flex items-center gap-2.5 md:gap-3 min-w-0 flex-1 md:flex-initial">
            <button
              type="button"
              onClick={() => setTab("overview")}
              className="md:hidden w-8 h-8 rounded-lg shrink-0 cursor-pointer transition opacity-90 hover:opacity-100"
              title="Go to Overview"
              aria-label="Go to Overview"
            >
              <img src="/icons/watchdog-192.png" alt="" className="w-full h-full" />
            </button>
            <div className="min-w-0">
              <div className="flex items-center gap-2 flex-wrap">
                <h1 className="text-sm font-semibold tracking-tight flex items-center gap-1.5">
                  <span className="md:hidden">{TAB_SECTION_LABELS[tab]}</span>
                  <span className="hidden md:inline">OpenWrt Watchdog</span>
                  <span className="hidden md:inline text-[var(--border)] font-normal">/</span>
                  <span className="hidden md:inline text-[var(--primary)]">
                    {TAB_SECTION_LABELS[tab]}
                  </span>
                </h1>
                <span
                  title={collectorTooltip}
                  className="inline-flex items-center gap-1.5 text-xs px-2 py-0.5 rounded-full bg-[var(--card)] border border-[var(--border)] text-[var(--muted)] cursor-help"
                >
                  <span className={`w-1.5 h-1.5 rounded-full ${collectorDotClass}`} />
                  <span className="capitalize text-[var(--fg)]">{collectorStatus}</span>
                </span>
              </div>
              <p className="text-[11px] md:text-xs text-[var(--muted)] truncate">
                {latestSnap?.openwrt_version
                  ? `${latestSnap.openwrt_version} • `
                  : ""}
                SQLite WAL ({formatDbSize(health?.db_size_bytes ?? overview?.db_size_bytes)})
                <span className="hidden md:inline"> • Passive Network Dashboard</span>
              </p>
            </div>
          </div>

          {/* Mobile Compact Header Actions */}
          <div className="flex md:hidden items-center gap-1.5 shrink-0">
            <button
              type="button"
              onClick={() => setCommandPaletteOpen(true)}
              title={`Open command palette (${commandShortcutLabel})`}
              aria-label="Search"
              className="w-8 h-8 rounded-[10px] bg-[var(--card)] border border-[var(--border)] hover:border-[var(--primary)] text-[var(--muted)] hover:text-[var(--fg)] inline-flex items-center justify-center transition active:scale-95 cursor-pointer"
            >
              <svg
                viewBox="0 0 24 24"
                className="w-4 h-4"
                fill="none"
                stroke="currentColor"
                strokeWidth="2"
                strokeLinecap="round"
                aria-hidden="true"
              >
                <circle cx="11" cy="11" r="7" />
                <path d="m20 20-3.5-3.5" />
              </svg>
            </button>
            <button
              type="button"
              onClick={() => setSettingsOpen(true)}
              title="Configure rule thresholds & webhook"
              aria-label="Settings"
              className="w-8 h-8 rounded-[10px] bg-[var(--card)] border border-[var(--border)] hover:border-[var(--primary)] text-[var(--muted)] hover:text-[var(--fg)] inline-flex items-center justify-center transition active:scale-95 cursor-pointer"
            >
              <svg
                viewBox="0 0 24 24"
                className="w-4 h-4"
                fill="none"
                stroke="currentColor"
                strokeWidth="1.9"
                strokeLinecap="round"
                strokeLinejoin="round"
                aria-hidden="true"
              >
                <path d="M12.22 2h-.44a2 2 0 0 0-2 2v.18a2 2 0 0 1-1 1.73l-.43.25a2 2 0 0 1-2 0l-.15-.08a2 2 0 0 0-2.73.73l-.22.38a2 2 0 0 0 .73 2.73l.15.1a2 2 0 0 1 1 1.72v.51a2 2 0 0 1-1 1.74l-.15.09a2 2 0 0 0-.73 2.73l.22.38a2 2 0 0 0 2.73.73l.15-.08a2 2 0 0 1 2 0l.43.25a2 2 0 0 1 1 1.73V20a2 2 0 0 0 2 2h.44a2 2 0 0 0 2-2v-.18a2 2 0 0 1 1-1.73l.43-.25a2 2 0 0 1 2 0l.15.08a2 2 0 0 0 2.73-.73l.22-.39a2 2 0 0 0-.73-2.73l-.15-.08a2 2 0 0 1-1-1.74v-.5a2 2 0 0 1 1-1.74l.15-.09a2 2 0 0 0 .73-2.73l-.22-.38a2 2 0 0 0-2.73-.73l-.15.08a2 2 0 0 1-2 0l-.43-.25a2 2 0 0 1-1-1.73V4a2 2 0 0 0-2-2z" />
                <circle cx="12" cy="12" r="3" />
              </svg>
            </button>
          </div>

          <div className="hidden md:flex flex-wrap items-center gap-2">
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
              className="inline-flex items-center gap-1.5 text-xs px-2.5 py-1.5 rounded-md bg-[var(--card)] border border-[var(--border)] hover:border-[var(--primary)] transition cursor-pointer"
            >
              <svg
                viewBox="0 0 24 24"
                className="w-3.5 h-3.5 text-[var(--muted)]"
                fill="none"
                stroke="currentColor"
                strokeWidth="2"
                strokeLinecap="round"
                strokeLinejoin="round"
                aria-hidden="true"
              >
                <path d="M12.22 2h-.44a2 2 0 0 0-2 2v.18a2 2 0 0 1-1 1.73l-.43.25a2 2 0 0 1-2 0l-.15-.08a2 2 0 0 0-2.73.73l-.22.38a2 2 0 0 0 .73 2.73l.15.1a2 2 0 0 1 1 1.72v.51a2 2 0 0 1-1 1.74l-.15.09a2 2 0 0 0-.73 2.73l.22.38a2 2 0 0 0 2.73.73l.15-.08a2 2 0 0 1 2 0l.43.25a2 2 0 0 1 1 1.73V20a2 2 0 0 0 2 2h.44a2 2 0 0 0 2-2v-.18a2 2 0 0 1 1-1.73l.43-.25a2 2 0 0 1 2 0l.15.08a2 2 0 0 0 2.73-.73l.22-.39a2 2 0 0 0-.73-2.73l-.15-.08a2 2 0 0 1-1-1.74v-.5a2 2 0 0 1 1-1.74l.15-.09a2 2 0 0 0 .73-2.73l-.22-.38a2 2 0 0 0-2.73-.73l-.15.08a2 2 0 0 1-2 0l-.43-.25a2 2 0 0 1-1-1.73V4a2 2 0 0 0-2-2z" />
                <circle cx="12" cy="12" r="3" />
              </svg>
              Settings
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
      </header>

      <main className="max-w-6xl mx-auto px-4 sm:px-6 pt-4 pb-[calc(5.25rem+env(safe-area-inset-bottom))] md:py-5 space-y-5">
        <OpenAccessNotice adminAuthEnabled={adminAuthEnabled} />
        <PlainPortsNotice uploads={logUploads} />

        {/* Network Health Score */}
        <ErrorBoundary sectionName="Network Health" compact>
          <NetworkHealthCard
            result={networkHealth}
            onSelectReason={handleSelectHealthReason}
          />
        </ErrorBoundary>

        {/* Network-First KPI Strip */}
        <section className="grid grid-cols-2 lg:grid-cols-4 gap-3">
          <button
            type="button"
            onClick={() => setTab("router")}
            className="text-left bg-[var(--card)] border border-[var(--border)] hover:border-[var(--primary)]/60 rounded-lg p-3.5 transition cursor-pointer"
          >
            <div className="flex items-center justify-between gap-2 text-xs text-[var(--muted)]">
              <span>WAN & Throughput</span>
              <span
                className={`inline-flex items-center gap-1 text-[11px] font-medium ${
                  latestSnap?.wan_up === false
                    ? "text-[var(--error)]"
                    : latestSnap?.wan_up === true
                    ? "text-[var(--success)]"
                    : "text-[var(--muted)]"
                }`}
              >
                <span
                  className={`w-1.5 h-1.5 rounded-full ${
                    latestSnap?.wan_up === false
                      ? "bg-[var(--error)]"
                      : latestSnap?.wan_up === true
                      ? "bg-[var(--success)]"
                      : "bg-[var(--muted)]"
                  }`}
                />
                {latestSnap?.wan_up === false
                  ? "Down"
                  : latestSnap?.wan_up === true
                  ? "Up"
                  : "—"}
              </span>
            </div>
            <div className="mt-1 flex items-baseline gap-2 flex-wrap mono tabular-nums">
              <span className="text-lg font-semibold text-[var(--primary)]">
                ↓ {formatRateBps(wanSummary.currentRxBps)}
              </span>
              <span className="text-xs text-[var(--success)]">
                ↑ {formatRateBps(wanSummary.currentTxBps)}
              </span>
            </div>
            <div className="mt-0.5 text-[11px] text-[var(--muted)] mono tabular-nums truncate">
              {wanProbes?.avg_latency_ms != null
                ? `${wanProbes.avg_latency_ms.toFixed(1)} ms RTT`
                : "No probe RTT"}
              {wanProbes?.overall_uptime_pct != null
                ? ` • ${wanProbes.overall_uptime_pct.toFixed(1)}% 24h`
                : ""}
            </div>
          </button>

          <button
            type="button"
            onClick={() => setTab("router")}
            className="text-left bg-[var(--card)] border border-[var(--border)] hover:border-[var(--primary)]/60 rounded-lg p-3.5 transition cursor-pointer"
          >
            <div className="flex items-center justify-between gap-2 text-xs text-[var(--muted)]">
              <span>Router Vitals</span>
              <span className="mono text-[11px]">
                up {formatUptimeBrief(latestSnap?.uptime_seconds)}
              </span>
            </div>
            <div className="mt-1 flex items-baseline gap-2.5 flex-wrap mono tabular-nums">
              <span className="text-lg font-semibold">
                {latestSnap?.load_1m != null
                  ? latestSnap.load_1m.toFixed(2)
                  : "—"}
                <span className="text-xs font-normal text-[var(--muted)]">
                  {" "}
                  load
                </span>
              </span>
              <span className="text-xs text-[var(--fg)]">
                {latestSnap?.mem_used_pct != null
                  ? `${Math.round(latestSnap.mem_used_pct)}% RAM`
                  : "— RAM"}
              </span>
            </div>
            <div className="mt-0.5 text-[11px] text-[var(--muted)] mono tabular-nums">
              SoC{" "}
              <span
                className={
                  latestSnap?.temp_c != null && latestSnap.temp_c >= 75
                    ? "text-[var(--error)]"
                    : latestSnap?.temp_c != null && latestSnap.temp_c >= 60
                    ? "text-[var(--warning)]"
                    : "text-[var(--fg)]"
                }
              >
                {latestSnap?.temp_c != null
                  ? `${latestSnap.temp_c.toFixed(1)}°C`
                  : "—"}
              </span>
              {" • "}
              {(routerStatus?.wifi_radios ?? []).length} radios
            </div>
          </button>

          <button
            type="button"
            onClick={() => setTab("devices")}
            className="text-left bg-[var(--card)] border border-[var(--border)] hover:border-[var(--primary)]/60 rounded-lg p-3.5 transition cursor-pointer"
          >
            <div className="flex items-center justify-between gap-2 text-xs text-[var(--muted)]">
              <span>LAN & Wi-Fi Clients</span>
              <span className="text-[11px] text-[var(--primary)]">
                Topology →
              </span>
            </div>
            <div className="mt-1 flex items-baseline gap-2 flex-wrap">
              <span className="text-lg font-semibold mono tabular-nums">
                <span className="text-[var(--success)]">
                  {overview?.online_device_count ?? 0}
                </span>
                <span className="text-[var(--muted)] text-sm">
                  {" "}
                  / {overview?.device_count ?? 0}
                </span>
              </span>
              <span className="text-xs text-[var(--muted)]">online</span>
            </div>
            <div className="mt-0.5 text-[11px] text-[var(--muted)] mono tabular-nums">
              {wifiClientCount} Wi-Fi • {wiredDeviceCount} wired
              {(routerStatus?.wireguard_peers ?? []).length > 0
                ? ` • ${routerStatus?.wireguard_peers.length} WG`
                : ""}
            </div>
          </button>

          <button
            type="button"
            onClick={() => setTab("alerts")}
            className="text-left bg-[var(--card)] border border-[var(--border)] hover:border-[var(--primary)]/60 rounded-lg p-3.5 transition cursor-pointer"
          >
            <div className="flex items-center justify-between gap-2 text-xs text-[var(--muted)]">
              <span>Active Alerts ({overview?.active_alert_window_hours ?? 6}h)</span>
              <span className="mono text-[11px]">
                {overview?.open_alerts ?? 0} total
              </span>
            </div>
            <div className="mt-1 flex items-baseline gap-2 flex-wrap">
              <span className="text-lg font-semibold mono tabular-nums">
                {activeAlertCount}
              </span>
              <span
                className={`text-xs ${
                  (overview?.recent_infra_suspicious_open ?? 0) > 0
                    ? "text-[var(--error)]"
                    : (overview?.recent_suspicious_open ?? 0) > 0
                    ? "text-[var(--warning)]"
                    : "text-[var(--success)]"
                }`}
              >
                {overview?.recent_suspicious_open ?? 0} suspicious
              </span>
            </div>
            <div className="mt-0.5 text-[11px] text-[var(--muted)] mono tabular-nums">
              DNS: {(overview?.queries_24h ?? 0).toLocaleString()} (24h) •{" "}
              {overview?.cache_hit_pct ?? 0}% cached
            </div>
          </button>
        </section>

        {/* Active Tab View */}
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
                  onNavigateTab={(next) => setTab(next)}
                  onSelectDevice={handleSelectDevice}
                />
              )}

              {tab === "topology" && (
                <NetworkTopologyPanel
                  routerStatus={routerStatus}
                  wifi={wifiStatus}
                  devices={devices}
                  onSelectDevice={handleSelectDevice}
                  onOpenRouter={() => setTab("router")}
                />
              )}

              {tab === "router" && (
                <RouterHealthPanel
                  routerStatus={routerStatus}
                  uploads={logUploads}
                  wifi={wifiStatus}
                  simulatorEnabled={simulatorEnabled}
                  busy={busy}
                  onSimulate={handleSimulate}
                  onSelectDevice={handleSelectDevice}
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

              {tab === "dns" && (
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
                        onClick={() => setDnsSubTab("stream")}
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
                        onClick={() => setDnsSubTab("analytics")}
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
                  <ErrorBoundary
                    sectionName="DNS Timeline"
                    resetKey={range}
                    compact
                  >
                    <TimelineChart
                      buckets={timeline}
                      range={range}
                      onRangeChange={setRange}
                      onSelectBucket={(b) => {
                        openDnsStreamWithFilters(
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
                  ) : (
                    <AnalyticsPanel
                      analytics={analytics}
                      range={range}
                      onRangeChange={setRange}
                      onFilterDomain={(domain, outcome) => {
                        openDnsStreamWithFilters(
                          {
                            search: domain,
                            outcome: outcome || undefined,
                          },
                          `Filtered DNS Stream to ${domain}`
                        );
                      }}
                      onFilterTag={(tag) => {
                        openDnsStreamWithFilters(
                          { tag },
                          `Filtered DNS Stream to tag:${tag}`
                        );
                      }}
                      onSelectDevice={handleSelectDevice}
                      onJumpToLogs={(ip) => {
                        openDnsStreamWithFilters({ client_ip: ip });
                      }}
                    />
                  )}
                </div>
              )}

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
                  onExplainAll={async (opts) => {
                    try {
                      const statusParam =
                        alertFilter === "acknowledged" ? "acknowledged" : "open";
                      const sevParam =
                        alertFilter === "suspicious" ||
                        alertFilter === "worth_a_look"
                          ? alertFilter
                          : "all";
                      setExplainPayload(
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
                  onSelectDevice={handleSelectDevice}
                  onJumpToLogs={(ip) => {
                    openDnsStreamWithFilters({ client_ip: ip });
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
            </Suspense>
          </ErrorBoundary>
        </div>
      </main>

      <MobileBottomNav
        activeTab={tab}
        onSelectTab={setTab}
        activeAlertCount={activeAlertCount}
        recentInfraSuspiciousOpen={overview?.recent_infra_suspicious_open ?? 0}
        activeDnsFilterCount={activeFilterCount}
        refreshSeconds={refreshSeconds}
        refreshing={refreshing}
        simulatorEnabled={simulatorEnabled}
        adminAuthEnabled={adminAuthEnabled}
        busy={busy}
        onChangeRefreshSeconds={setRefreshSeconds}
        onRefreshNow={() => refreshActive()}
        onOpenSettings={() => setSettingsOpen(true)}
        onSimulate={handleSimulate}
        onLogout={handleLogout}
      />

      {deviceDetail && (
        <ErrorBoundary
          sectionName="Device Detail Drawer"
          resetKey={deviceDetail.device.mac}
          compact
          onReset={() => setDeviceDetail(null)}
        >
          <Suspense fallback={null}>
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
                openDnsStreamWithFilters({ client_ip: ip });
              }}
            />
          </Suspense>
        </ErrorBoundary>
      )}

      {explainPayload && (
        <ErrorBoundary
          sectionName="Agent Explain Modal"
          resetKey={explainPayload.uri}
          compact
          onReset={() => setExplainPayload(null)}
        >
          <Suspense fallback={null}>
            <ExplainModal
              payload={explainPayload}
              onClose={() => setExplainPayload(null)}
              onNotify={notify}
            />
          </Suspense>
        </ErrorBoundary>
      )}

      {settingsOpen && (
        <ErrorBoundary
          sectionName="Settings Modal"
          resetKey="open"
          compact
          onReset={() => setSettingsOpen(false)}
        >
          <Suspense fallback={null}>
            <SettingsModal
              open={settingsOpen}
              adminAuthEnabled={adminAuthEnabled}
              onClose={() => setSettingsOpen(false)}
              onSignedOutEverywhere={() =>
                showSignedOut("Signed out on every device.")
              }
              onNotify={notify}
            />
          </Suspense>
        </ErrorBoundary>
      )}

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
        <div className="fixed bottom-[calc(4.75rem+env(safe-area-inset-bottom))] md:bottom-4 right-4 z-50 px-3.5 py-2 rounded-lg bg-[var(--card)] border border-[var(--primary)] text-xs shadow-lg">
          {toast}
        </div>
      )}
    </div>
  );
}
