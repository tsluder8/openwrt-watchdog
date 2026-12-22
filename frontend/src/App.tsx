import { useCallback, useEffect, useState } from "react";
import {
  api,
  type AlertItem,
  type DeviceDetail,
  type DeviceSummary,
  type DnsLogItem,
  type ExplainPayload,
  type LogFilters,
  type MuteRule,
  type Overview,
  type TimelineBucket,
} from "./api";
import { AlertFeed } from "./components/AlertFeed";
import { DeviceDetailDrawer } from "./components/DeviceDetailDrawer";
import { DeviceRoster } from "./components/DeviceRoster";
import { DnsStream } from "./components/DnsStream";
import { ExplainModal } from "./components/ExplainModal";
import { TimelineChart } from "./components/TimelineChart";

type TabKey = "alerts" | "devices" | "logs" | "context";

export default function App() {
  const [tab, setTab] = useState<TabKey>("alerts");
  const [range, setRange] = useState<"1h" | "24h" | "7d">("24h");
  const [overview, setOverview] = useState<Overview | null>(null);
  const [timeline, setTimeline] = useState<TimelineBucket[]>([]);
  const [alerts, setAlerts] = useState<AlertItem[]>([]);
  const [alertFilter, setAlertFilter] = useState<
    "all" | "suspicious" | "worth_a_look" | "acknowledged"
  >("all");
  const [mutes, setMutes] = useState<MuteRule[]>([]);
  const [devices, setDevices] = useState<DeviceSummary[]>([]);
  const [devCategory, setDevCategory] = useState("all");
  const [deviceDetail, setDeviceDetail] = useState<DeviceDetail | null>(null);
  const [logs, setLogs] = useState<DnsLogItem[]>([]);
  const [logFilters, setLogFilters] = useState<LogFilters>({});
  const [contextDoc, setContextDoc] = useState("");
  const [explainPayload, setExplainPayload] = useState<ExplainPayload | null>(null);
  const [toast, setToast] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const notify = useCallback((msg: string) => {
    setToast(msg);
    setTimeout(() => setToast((cur) => (cur === msg ? null : cur)), 2800);
  }, []);

  const refreshCore = useCallback(async () => {
    const statusParam = alertFilter === "acknowledged" ? "acknowledged" : "open";
    const sevParam =
      alertFilter === "suspicious" || alertFilter === "worth_a_look"
        ? alertFilter
        : "all";
    const [ov, tl, al, mu, dv] = await Promise.all([
      api.getOverview(),
      api.getTimeline(range),
      api.getAlerts(statusParam, sevParam),
      api.getMutes(),
      api.getDevices(devCategory),
    ]);
    setOverview(ov);
    setTimeline(tl);
    setAlerts(al);
    setMutes(mu);
    setDevices(dv);
  }, [alertFilter, devCategory, range]);

  const refreshLogs = useCallback(async () => {
    const rows = await api.getLogs(logFilters);
    setLogs(rows);
  }, [logFilters]);

  useEffect(() => {
    refreshCore().catch((e) => notify(`Failed to load data: ${e.message}`));
  }, [refreshCore, notify]);

  useEffect(() => {
    refreshLogs().catch((e) => notify(`Failed to load logs: ${e.message}`));
  }, [refreshLogs, notify]);

  useEffect(() => {
    if (tab === "context" && !contextDoc) {
      api
        .getContextDoc()
        .then(setContextDoc)
        .catch(() => setContextDoc("Unable to load NETWORK_CONTEXT.md"));
    }
  }, [tab, contextDoc]);

  const handleSimulate = async () => {
    setBusy(true);
    try {
      await api.simulate();
      await Promise.all([refreshCore(), refreshLogs()]);
      notify("Simulated OpenWrt DHCP & dnsmasq traffic");
    } catch (e) {
      notify(`Simulation failed: ${(e as Error).message}`);
    } finally {
      setBusy(false);
    }
  };

  const handleSelectDevice = async (mac: string) => {
    try {
      const detail = await api.getDeviceDetail(mac);
      setDeviceDetail(detail);
    } catch (e) {
      notify(`Could not load device: ${(e as Error).message}`);
    }
  };

  const handleSaveDevice = async (
    mac: string,
    patch: { custom_name?: string; category?: string; notes?: string; trusted?: boolean }
  ) => {
    await api.patchDevice(mac, patch);
    const detail = await api.getDeviceDetail(mac);
    setDeviceDetail(detail);
    await refreshCore();
    notify("Updated device profile");
  };

  const handleMuteAlert = async (
    alert: AlertItem,
    mode: "24h" | "device" | "domain"
  ) => {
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
  };

  const activeFilterCount = Object.values(logFilters).filter(Boolean).length;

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
                <span className="inline-flex items-center gap-1.5 text-xs px-2 py-0.5 rounded-full bg-[var(--card)] border border-[var(--border)] text-[var(--muted)]">
                  <span className="w-1.5 h-1.5 rounded-full bg-[var(--success)]" />
                  dnsmasq:extra • UDP :5514
                </span>
              </div>
              <p className="text-xs text-[var(--muted)] truncate">
                Podman • SQLite WAL • Zero-LLM Local Collector
              </p>
            </div>
          </div>

          <div className="flex items-center gap-2">
            <button
              onClick={() => setTab("context")}
              className="text-xs px-3 py-1.5 rounded-md bg-[var(--card)] border border-[var(--border)] hover:border-[var(--primary)] transition cursor-pointer"
            >
              NETWORK_CONTEXT.md
            </button>
            <button
              disabled={busy}
              onClick={handleSimulate}
              className="text-xs px-3 py-1.5 rounded-md bg-[var(--primary)] text-[var(--primary-fg)] font-medium hover:opacity-90 disabled:opacity-50 transition cursor-pointer"
            >
              {busy ? "Simulating..." : "+ Simulate Traffic"}
            </button>
          </div>
        </div>

        {/* Tabs */}
        <div className="max-w-6xl mx-auto px-4 sm:px-6 flex items-center gap-1 overflow-x-auto whitespace-nowrap border-t border-[var(--border)]/60">
          {(
            [
              ["alerts", "Alerts"],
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
                  {overview.device_count}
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
            <div className="mt-1 flex items-baseline gap-2">
              <span className="text-xl font-semibold mono tabular-nums">
                {overview?.device_count ?? 0}
              </span>
              <span className="text-xs text-[var(--warning)]">
                {overview?.random_mac_count ?? 0} random MAC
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
        <TimelineChart
          buckets={timeline}
          range={range}
          onRangeChange={setRange}
          onSelectBucket={(b) => {
            setLogFilters((prev) => ({
              ...prev,
              since: b.since,
              until: b.until,
              bucketLabel: b.label,
            }));
            setTab("logs");
            notify(`Filtered DNS Stream to ${b.label}`);
          }}
        />

        {/* Active Tab View */}
        {tab === "alerts" && (
          <AlertFeed
            alerts={alerts}
            mutes={mutes}
            filter={alertFilter}
            onFilterChange={setAlertFilter}
            onAck={async (id) => {
              await api.ackAlert(id);
              await refreshCore();
              notify(`Alert #${id} acknowledged`);
            }}
            onReopen={async (id) => {
              await api.reopenAlert(id);
              await refreshCore();
              notify(`Alert #${id} reopened`);
            }}
            onExplain={async (id) => setExplainPayload(await api.explainAlert(id))}
            onMute={handleMuteAlert}
            onDeleteMute={async (id) => {
              await api.deleteMute(id);
              await refreshCore();
              notify("Mute rule removed");
            }}
            onSelectDevice={handleSelectDevice}
            onJumpToLogs={(ip) => {
              setLogFilters({ client_ip: ip });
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
            onExplainDevice={async (mac) =>
              setExplainPayload(await api.explainDevice(mac))
            }
          />
        )}

        {tab === "logs" && (
          <DnsStream
            logs={logs}
            filters={logFilters}
            onFiltersChange={setLogFilters}
            onExplainLog={async (id) => setExplainPayload(await api.explainLog(id))}
            onExplainSlice={async () =>
              setExplainPayload(await api.explainSlice(logFilters))
            }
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
      </main>

      <DeviceDetailDrawer
        detail={deviceDetail}
        onClose={() => setDeviceDetail(null)}
        onSave={handleSaveDevice}
        onExplain={async (mac) => setExplainPayload(await api.explainDevice(mac))}
        onJumpToLogs={(ip) => {
          setLogFilters({ client_ip: ip });
          setTab("logs");
        }}
      />

      <ExplainModal
        payload={explainPayload}
        onClose={() => setExplainPayload(null)}
        onNotify={notify}
      />

      {toast && (
        <div className="fixed bottom-4 right-4 z-50 px-3.5 py-2 rounded-lg bg-[var(--card)] border border-[var(--primary)] text-xs shadow-lg">
          {toast}
        </div>
      )}
    </div>
  );
}
