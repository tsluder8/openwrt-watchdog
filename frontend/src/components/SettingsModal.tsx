import { useCallback, useEffect, useState } from "react";
import {
  ApiError,
  api,
  type HealthStatus,
  type NotifyCategory,
  type NotifyLevel,
  type PushStatusResponse,
  type PushTestResult,
  type WatchdogSettings,
  type WebhookTestResult,
} from "../api";
import {
  defaultDeviceLabel,
  detectWebPushEnvironment,
  getCurrentPushSubscription,
  sha256HexPrefix,
  subscribeBrowserPush,
  unsubscribeBrowserPush,
  type WebPushEnvironment,
} from "../lib/webpush";
import { savePushMarker } from "../lib/pushRenewal";
import { AddDevice } from "./AddDevice";
import { SignOutEverywhere } from "./SignOutEverywhere";

interface Props {
  open: boolean;
  adminAuthEnabled: boolean;
  onClose: () => void;
  onSignedOutEverywhere: () => void;
  onNotify: (msg: string) => void;
}

type NumericSettingKey = keyof Pick<
  WatchdogSettings,
  | "new_domain_burst_threshold"
  | "new_domain_burst_suspicious"
  | "query_spike_floor"
  | "query_spike_multiplier"
  | "nxdomain_burst_threshold"
  | "servfail_spike_threshold"
  | "dns_tunneling_subdomains"
  | "dns_tunneling_txt_burst"
  | "wifi_auth_failure_threshold"
  | "wan_down_consecutive_sweeps"
  | "router_high_temp_warn_c"
  | "router_high_temp_suspicious_c"
  | "router_min_free_mem_pct"
  | "router_health_sustained_samples"
  | "weak_wifi_signal_dbm"
  | "weak_wifi_sustained_samples"
  | "learning_mode_hours"
  | "alert_rollup_window_hours"
  | "alert_auto_expire_hours"
>;

interface ThresholdFieldDef {
  key: NumericSettingKey;
  label: string;
  step?: string;
  min: number;
  max: number;
  isFloat?: boolean;
}

const ALERT_HYGIENE_FIELDS: ThresholdFieldDef[] = [
  {
    key: "learning_mode_hours",
    label: "First-Run Learning Mode (hours, 0 disables)",
    min: 0,
    max: 168,
  },
  {
    key: "alert_rollup_window_hours",
    label: "Open-Alert Dedup Roll-up Window (hours)",
    min: 1,
    max: 168,
  },
  {
    key: "alert_auto_expire_hours",
    label: "Auto-Expire Low-Severity Alerts (hours, 0 disables)",
    min: 0,
    max: 720,
  },
];

const DNS_THRESHOLD_FIELDS: ThresholdFieldDef[] = [
  { key: "new_domain_burst_threshold", label: "New Domain Burst (Worth a Look)", min: 1, max: 1000 },
  { key: "new_domain_burst_suspicious", label: "New Domain Burst (Suspicious)", min: 1, max: 2000 },
  { key: "query_spike_floor", label: "Query Spike Minimum Floor", min: 5, max: 100000 },
  {
    key: "query_spike_multiplier",
    label: "Query Spike Baseline Multiplier",
    step: "0.1",
    min: 1.1,
    max: 100,
    isFloat: true,
  },
  { key: "nxdomain_burst_threshold", label: "NXDOMAIN Burst Threshold", min: 1, max: 5000 },
  { key: "servfail_spike_threshold", label: "SERVFAIL Spike Threshold", min: 1, max: 5000 },
  { key: "dns_tunneling_subdomains", label: "DNS Tunneling Unique Subdomains", min: 3, max: 500 },
  { key: "dns_tunneling_txt_burst", label: "DNS Tunneling TXT Burst", min: 3, max: 2000 },
  { key: "wifi_auth_failure_threshold", label: "Wi-Fi Auth Failure Threshold", min: 1, max: 500 },
];

const HEALTH_THRESHOLD_FIELDS: ThresholdFieldDef[] = [
  { key: "wan_down_consecutive_sweeps", label: "WAN Down Consecutive Failed Sweeps", min: 1, max: 20 },
  {
    key: "router_high_temp_warn_c",
    label: "Router High Temp — Worth a Look (°C)",
    step: "0.5",
    min: 30,
    max: 120,
    isFloat: true,
  },
  {
    key: "router_high_temp_suspicious_c",
    label: "Router High Temp — Suspicious (°C)",
    step: "0.5",
    min: 30,
    max: 130,
    isFloat: true,
  },
  {
    key: "router_min_free_mem_pct",
    label: "Router Low Available RAM (% free)",
    step: "0.5",
    min: 1,
    max: 95,
    isFloat: true,
  },
  {
    key: "router_health_sustained_samples",
    label: "Router Health Sustained Snapshots",
    min: 1,
    max: 20,
  },
  {
    key: "weak_wifi_signal_dbm",
    label: "Weak Wi-Fi Signal Threshold (dBm)",
    min: -100,
    max: -30,
  },
  {
    key: "weak_wifi_sustained_samples",
    label: "Weak Wi-Fi Sustained Readings",
    min: 1,
    max: 20,
  },
];

const NOTIFY_CATEGORIES: {
  key: NotifyCategory;
  label: string;
  description: string;
}[] = [
  {
    key: "router",
    label: "Router & WAN Health",
    description: "wan_down, router_high_temp, router_high_memory, openwrt_update",
  },
  {
    key: "security",
    label: "DNS Security",
    description: "suspicious_domain, dns_tunneling, doh_canary",
  },
  {
    key: "dns",
    label: "DNS Volume & Errors",
    description: "new_domain_burst, query_spike, nxdomain_burst, servfail_spike",
  },
  {
    key: "wifi",
    label: "Wi-Fi Health & Auth",
    description: "wifi_auth_failure_burst, weak_wifi_signal",
  },
  {
    key: "devices",
    label: "LAN Devices",
    description: "new_device",
  },
];

const RULE_OVERRIDE_DEFS: { id: string; label: string; category: NotifyCategory }[] = [
  { id: "wan_down", label: "WAN Down", category: "router" },
  { id: "router_high_temp", label: "Router High Temp", category: "router" },
  { id: "router_high_memory", label: "Router High Memory", category: "router" },
  { id: "openwrt_update", label: "OpenWrt Update", category: "router" },
  { id: "suspicious_domain", label: "Suspicious Domain", category: "security" },
  { id: "dns_tunneling", label: "DNS Tunneling", category: "security" },
  { id: "doh_canary", label: "DoH Canary", category: "security" },
  { id: "new_domain_burst", label: "New Domain Burst", category: "dns" },
  { id: "query_spike", label: "Query Spike", category: "dns" },
  { id: "nxdomain_burst", label: "NXDOMAIN Burst", category: "dns" },
  { id: "servfail_spike", label: "SERVFAIL Spike", category: "dns" },
  { id: "wifi_auth_failure_burst", label: "Wi-Fi Auth Failures", category: "wifi" },
  { id: "weak_wifi_signal", label: "Weak Wi-Fi Signal", category: "wifi" },
  { id: "new_device", label: "New Device", category: "devices" },
];

export function SettingsModal({
  open,
  adminAuthEnabled,
  onClose,
  onSignedOutEverywhere,
  onNotify,
}: Props) {
  const [form, setForm] = useState<WatchdogSettings | null>(null);
  const [health, setHealth] = useState<HealthStatus | null>(null);
  const [loading, setLoading] = useState(false);
  const [saving, setSaving] = useState(false);
  const [testing, setTesting] = useState(false);
  const [showRuleOverrides, setShowRuleOverrides] = useState(false);
  const [testResult, setTestResult] = useState<WebhookTestResult | null>(null);
  const [error, setError] = useState<string | null>(null);

  const [pushEnv, setPushEnv] = useState<WebPushEnvironment>(() =>
    detectWebPushEnvironment()
  );
  const [pushStatus, setPushStatus] = useState<PushStatusResponse | null>(null);
  const [localPushEndpoint, setLocalPushEndpoint] = useState<string | null>(null);
  const [localPushRegistered, setLocalPushRegistered] = useState(false);
  const [pushLabel, setPushLabel] = useState<string>(() => defaultDeviceLabel());
  const [pushBusy, setPushBusy] = useState(false);
  const [pushTesting, setPushTesting] = useState(false);
  const [pushTestResult, setPushTestResult] = useState<PushTestResult | null>(null);
  const [pushError, setPushError] = useState<string | null>(null);

  const refreshPushState = useCallback(async () => {
    const env = detectWebPushEnvironment();
    setPushEnv(env);
    try {
      const [status, currentSub] = await Promise.all([
        api.getPushStatus(),
        env.supported ? getCurrentPushSubscription().catch(() => null) : Promise.resolve(null),
      ]);
      setPushStatus(status);
      const endpoint = currentSub?.endpoint ?? null;
      setLocalPushEndpoint(endpoint);
      if (endpoint) {
        const hash = await sha256HexPrefix(endpoint);
        const match = status.subscriptions.some(
          (s) => Boolean(hash) && s.endpoint_hash === hash
        );
        setLocalPushRegistered(match);
      } else {
        setLocalPushRegistered(false);
      }
    } catch (e) {
      if (e instanceof ApiError && e.status === 401) {
        onClose();
        return;
      }
      setPushError((e as Error).message);
    }
  }, [onClose]);

  useEffect(() => {
    if (!open) return;
    setLoading(true);
    setError(null);
    setTestResult(null);
    setPushError(null);
    setPushTestResult(null);
    Promise.all([api.getSettings(), api.getHealth().catch(() => null)])
      .then(([s, h]) => {
        setForm({
          ...s,
          learning_mode_hours: s.learning_mode_hours ?? 24,
          alert_rollup_window_hours: s.alert_rollup_window_hours ?? 24,
          alert_auto_expire_hours: s.alert_auto_expire_hours ?? 24,
          doh_canary_alerts_enabled: s.doh_canary_alerts_enabled ?? true,
          notify_level: s.notify_level || "all",
          notify_categories: s.notify_categories || {},
          notify_rules: s.notify_rules || {},
          push_notify_level: s.push_notify_level || "urgent",
        });
        setHealth(h);
      })
      .catch((e) => {
        if (e instanceof ApiError && e.status === 401) {
          onClose();
          return;
        }
        setError((e as Error).message);
      })
      .finally(() => setLoading(false));
    refreshPushState();
  }, [open, onClose, refreshPushState]);

  if (!open) return null;

  const updateNumber = (key: NumericSettingKey, raw: string, isFloat: boolean) => {
    if (!form) return;
    const parsed = isFloat ? parseFloat(raw) : parseInt(raw, 10);
    setForm({
      ...form,
      [key]: Number.isFinite(parsed) ? parsed : form[key],
    });
  };

  const updateCategoryLevel = (cat: NotifyCategory, val: string) => {
    if (!form) return;
    const next = { ...(form.notify_categories || {}) };
    if (val === "none" || val === "urgent" || val === "all") {
      next[cat] = val;
    } else {
      delete next[cat];
    }
    setForm({ ...form, notify_categories: next });
  };

  const updateRuleLevel = (ruleId: string, val: string) => {
    if (!form) return;
    const next = { ...(form.notify_rules || {}) };
    if (val === "none" || val === "urgent" || val === "all") {
      next[ruleId] = val;
    } else {
      delete next[ruleId];
    }
    setForm({ ...form, notify_rules: next });
  };

  const handleSave = async () => {
    if (!form) return;
    setSaving(true);
    setError(null);
    try {
      const updated = await api.patchSettings({
        new_domain_burst_threshold: form.new_domain_burst_threshold,
        new_domain_burst_suspicious: form.new_domain_burst_suspicious,
        query_spike_floor: form.query_spike_floor,
        query_spike_multiplier: form.query_spike_multiplier,
        nxdomain_burst_threshold: form.nxdomain_burst_threshold,
        servfail_spike_threshold: form.servfail_spike_threshold,
        dns_tunneling_subdomains: form.dns_tunneling_subdomains,
        dns_tunneling_txt_burst: form.dns_tunneling_txt_burst,
        wifi_auth_failure_threshold: form.wifi_auth_failure_threshold,
        wan_down_consecutive_sweeps: form.wan_down_consecutive_sweeps,
        router_high_temp_warn_c: form.router_high_temp_warn_c,
        router_high_temp_suspicious_c: form.router_high_temp_suspicious_c,
        router_min_free_mem_pct: form.router_min_free_mem_pct,
        router_health_sustained_samples: form.router_health_sustained_samples,
        weak_wifi_signal_dbm: form.weak_wifi_signal_dbm,
        weak_wifi_sustained_samples: form.weak_wifi_sustained_samples,
        learning_mode_hours: form.learning_mode_hours ?? 24,
        alert_rollup_window_hours: form.alert_rollup_window_hours ?? 24,
        alert_auto_expire_hours: form.alert_auto_expire_hours ?? 24,
        doh_canary_alerts_enabled: form.doh_canary_alerts_enabled ?? true,
        webhook_url: form.webhook_url,
        webhook_format: form.webhook_format || "generic",
        notify_level: form.notify_level || "all",
        notify_categories: form.notify_categories || {},
        notify_rules: form.notify_rules || {},
        push_notify_level: form.push_notify_level || "urgent",
      });
      setForm(updated);
      onNotify("Saved detection thresholds & alert notification settings");
      onClose();
    } catch (e) {
      if (e instanceof ApiError && e.status === 401) {
        onClose();
        return;
      }
      setError((e as Error).message);
    } finally {
      setSaving(false);
    }
  };

  const handleTestWebhook = async () => {
    if (!form) return;
    setTesting(true);
    setTestResult(null);
    setError(null);
    try {
      const res = await api.testWebhook({
        webhook_url: form.webhook_url,
        webhook_format: form.webhook_format || "generic",
      });
      setTestResult(res);
    } catch (e) {
      if (e instanceof ApiError && e.status === 401) {
        onClose();
        return;
      }
      setTestResult({ ok: false, error: (e as Error).message });
    } finally {
      setTesting(false);
    }
  };

  const handleTogglePush = async () => {
    setPushBusy(true);
    setPushError(null);
    setPushTestResult(null);
    try {
      if (localPushEndpoint && localPushRegistered) {
        try {
          await api.unsubscribePush({ endpoint: localPushEndpoint });
        } finally {
          await unsubscribeBrowserPush().catch(() => null);
          savePushMarker(null);
        }
        await refreshPushState();
        onNotify("Disabled Web Push notifications on this device");
      } else {
        const vapid = await api.getPushVapidPublicKey();
        const sub = await subscribeBrowserPush(vapid.public_key);
        await api.subscribePush({
          endpoint: sub.endpoint,
          keys: sub.keys,
          label: pushLabel.trim() || defaultDeviceLabel(),
        });
        savePushMarker(await sha256HexPrefix(sub.endpoint));
        await refreshPushState();
        onNotify("Enabled Web Push notifications on this device");
      }
    } catch (e) {
      if (e instanceof ApiError && e.status === 401) {
        onClose();
        return;
      }
      setPushError((e as Error).message);
    } finally {
      setPushBusy(false);
    }
  };

  const handleRemovePushDevice = async (subId: number) => {
    setPushBusy(true);
    setPushError(null);
    try {
      await api.deletePushSubscription(subId);
      await refreshPushState();
      onNotify("Removed push device subscription");
    } catch (e) {
      if (e instanceof ApiError && e.status === 401) {
        onClose();
        return;
      }
      setPushError((e as Error).message);
    } finally {
      setPushBusy(false);
    }
  };

  const handleTestPush = async () => {
    setPushTesting(true);
    setPushTestResult(null);
    setPushError(null);
    try {
      const res = await api.testPush();
      setPushTestResult(res);
      await refreshPushState();
    } catch (e) {
      if (e instanceof ApiError && e.status === 401) {
        onClose();
        return;
      }
      setPushTestResult({
        ok: false,
        sent: 0,
        failed: 1,
        removed: 0,
        results: [],
        error: (e as Error).message,
      });
    } finally {
      setPushTesting(false);
    }
  };

  const activeRuleOverrideCount = Object.keys(form?.notify_rules || {}).length;

  return (
    <div
      onClick={onClose}
      className="fixed inset-0 z-40 bg-black/60 backdrop-blur-[1px] flex items-center justify-center p-4"
    >
      <div
        onClick={(e) => e.stopPropagation()}
        className="w-full max-w-2xl bg-[var(--card)] border border-[var(--border)] rounded-xl overflow-hidden shadow-2xl max-h-[90vh] flex flex-col"
      >
        <div className="px-5 py-3.5 border-b border-[var(--border)] flex items-center justify-between gap-3">
          <div>
            <div className="text-xs text-[var(--primary)] font-medium">
              Watchdog Configuration
            </div>
            <h3 className="text-sm font-semibold">Rule Thresholds &amp; Alert Webhook</h3>
          </div>
          <button
            onClick={onClose}
            className="text-xs px-2 py-1 rounded hover:bg-[var(--bg)] text-[var(--muted)] cursor-pointer"
          >
            ✕
          </button>
        </div>

        <div className="p-5 space-y-5 overflow-y-auto text-xs">
          {loading && <div className="py-6 text-center text-[var(--muted)]">Loading settings...</div>}

          {error && (
            <div className="p-3 rounded-md bg-[var(--error)]/15 border border-[var(--error)]/30 text-[var(--error)]">
              {error}
            </div>
          )}

          {form && !loading && (
            <>
              <div className="space-y-3">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <h4 className="text-xs font-semibold text-[var(--muted)] uppercase tracking-wider">
                    Alert Hygiene &amp; Quiet Defaults
                  </h4>
                  {health && (
                    <span
                      className={`px-2 py-0.5 rounded-full text-[11px] border ${
                        health.learning_mode_active
                          ? "bg-[var(--warning)]/15 text-[var(--warning)] border-[var(--warning)]/30"
                          : "bg-[var(--bg)] text-[var(--muted)] border-[var(--border)]"
                      }`}
                    >
                      {health.learning_mode_active
                        ? "Learning mode active"
                        : (form.learning_mode_hours ?? 24) === 0
                        ? "Learning mode disabled"
                        : "Learning mode complete"}
                    </span>
                  )}
                </div>

                {health?.learning_mode_active && (
                  <div className="p-2.5 rounded-md bg-[var(--warning)]/10 border border-[var(--warning)]/30 text-[11px] text-[var(--fg)] flex flex-col sm:flex-row sm:items-center justify-between gap-2">
                    <div>
                      <div className="font-medium text-[var(--warning)]">
                        First-run learning mode active
                        {health.learning_mode_until
                          ? ` until ${new Date(health.learning_mode_until).toLocaleString()}`
                          : ""}
                      </div>
                      <div className="text-[var(--muted)] mt-0.5">
                        Silently seeding LAN devices and warming DNS baselines (
                        <span className="mono">new_device</span>,{" "}
                        <span className="mono">new_domain_burst</span>,{" "}
                        <span className="mono">query_spike</span> suppressed). Security and router
                        health alerts remain active.
                      </div>
                    </div>
                    {(form.learning_mode_hours ?? 24) > 0 && (
                      <button
                        type="button"
                        onClick={() => setForm({ ...form, learning_mode_hours: 0 })}
                        className="shrink-0 text-[11px] px-2.5 py-1 rounded border border-[var(--warning)]/40 text-[var(--warning)] hover:bg-[var(--warning)]/15 transition cursor-pointer"
                      >
                        End Early (set 0h)
                      </button>
                    )}
                  </div>
                )}

                <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
                  {ALERT_HYGIENE_FIELDS.map((f) => (
                    <label key={f.key} className="space-y-1">
                      <span className="text-[var(--muted)]">{f.label}</span>
                      <input
                        type="number"
                        step={f.step ?? "1"}
                        min={f.min}
                        max={f.max}
                        value={form[f.key] ?? 0}
                        onChange={(e) => updateNumber(f.key, e.target.value, !!f.isFloat)}
                        className="w-full px-2.5 py-1.5 rounded bg-[var(--bg)] border border-[var(--border)] text-[var(--fg)] mono focus:outline-none focus:border-[var(--primary)]"
                      />
                    </label>
                  ))}
                </div>

                <label className="flex items-start gap-2.5 p-2.5 rounded-md bg-[var(--bg)] border border-[var(--border)] cursor-pointer">
                  <input
                    type="checkbox"
                    checked={form.doh_canary_alerts_enabled ?? true}
                    onChange={(e) =>
                      setForm({ ...form, doh_canary_alerts_enabled: e.target.checked })
                    }
                    className="mt-0.5 accent-[var(--primary)] cursor-pointer"
                  />
                  <span className="text-[11px] leading-relaxed">
                    <span className="font-medium text-[var(--fg)] block">
                      Enable DoH / Private Relay canary alerts
                    </span>
                    <span className="text-[var(--muted)]">
                      Logged at informational (<span className="mono">normal</span>) severity and
                      rate-limited to at most once every 7 days per client.
                    </span>
                  </span>
                </label>
              </div>

              <div className="space-y-3 pt-4 border-t border-[var(--border)]">
                <h4 className="text-xs font-semibold text-[var(--muted)] uppercase tracking-wider">
                  DNS &amp; Wi-Fi Auth Rule Thresholds
                </h4>
                <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                  {DNS_THRESHOLD_FIELDS.map((f) => (
                    <label key={f.key} className="space-y-1">
                      <span className="text-[var(--muted)]">{f.label}</span>
                      <input
                        type="number"
                        step={f.step ?? "1"}
                        min={f.min}
                        max={f.max}
                        value={form[f.key]}
                        onChange={(e) => updateNumber(f.key, e.target.value, !!f.isFloat)}
                        className="w-full px-2.5 py-1.5 rounded bg-[var(--bg)] border border-[var(--border)] text-[var(--fg)] mono focus:outline-none focus:border-[var(--primary)]"
                      />
                    </label>
                  ))}
                </div>
              </div>

              <div className="space-y-3 pt-4 border-t border-[var(--border)]">
                <h4 className="text-xs font-semibold text-[var(--muted)] uppercase tracking-wider">
                  Router, WAN &amp; Wi-Fi Health Thresholds
                </h4>
                <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                  {HEALTH_THRESHOLD_FIELDS.map((f) => (
                    <label key={f.key} className="space-y-1">
                      <span className="text-[var(--muted)]">{f.label}</span>
                      <input
                        type="number"
                        step={f.step ?? "1"}
                        min={f.min}
                        max={f.max}
                        value={form[f.key]}
                        onChange={(e) => updateNumber(f.key, e.target.value, !!f.isFloat)}
                        className="w-full px-2.5 py-1.5 rounded bg-[var(--bg)] border border-[var(--border)] text-[var(--fg)] mono focus:outline-none focus:border-[var(--primary)]"
                      />
                    </label>
                  ))}
                </div>
              </div>

              <div className="space-y-3 pt-4 border-t border-[var(--border)]">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div>
                    <h4 className="text-xs font-semibold text-[var(--muted)] uppercase tracking-wider">
                      Mobile Web Push (Native PWA Alerts)
                    </h4>
                    <p className="text-[11px] text-[var(--muted)] mt-0.5">
                      Receive native push notifications on your phone over Tailscale Serve HTTPS
                      even when the PWA is closed — no external webhook service required.
                    </p>
                  </div>
                  <span
                    className={`px-2 py-0.5 rounded-full text-[11px] border ${
                      localPushRegistered
                        ? "bg-[var(--success)]/15 text-[var(--success)] border-[var(--success)]/30"
                        : "bg-[var(--bg)] text-[var(--muted)] border-[var(--border)]"
                    }`}
                  >
                    {localPushRegistered
                      ? "Subscribed on this device"
                      : `${pushStatus?.subscription_count ?? 0} device(s) subscribed`}
                  </span>
                </div>

                {!pushEnv.supported && pushEnv.reason && (
                  <div className="p-2.5 rounded-md bg-[var(--warning)]/10 border border-[var(--warning)]/30 text-[var(--warning)] text-[11px]">
                    {pushEnv.reason}
                  </div>
                )}

                {pushEnv.supported && pushEnv.permission === "denied" && (
                  <div className="p-2.5 rounded-md bg-[var(--error)]/10 border border-[var(--error)]/30 text-[var(--error)] text-[11px]">
                    Notifications are blocked for this site in your browser or OS settings. Allow
                    notifications and reload to subscribe.
                  </div>
                )}

                {pushError && (
                  <div className="p-2.5 rounded-md bg-[var(--error)]/15 border border-[var(--error)]/30 text-[var(--error)] text-[11px]">
                    {pushError}
                  </div>
                )}

                <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                  <label className="space-y-1">
                    <span className="text-[var(--muted)]">Web Push Alert Level</span>
                    <select
                      value={form.push_notify_level || "urgent"}
                      onChange={(e) =>
                        setForm({
                          ...form,
                          push_notify_level: e.target.value as NotifyLevel,
                        })
                      }
                      className="w-full px-2.5 py-1.5 rounded bg-[var(--bg)] border border-[var(--border)] text-[var(--fg)] focus:outline-none focus:border-[var(--primary)]"
                    >
                      <option value="urgent">Urgent only (suspicious alerts — recommended)</option>
                      <option value="all">Follow notification levels (all/category/rule)</option>
                      <option value="none">Paused (do not send push alerts)</option>
                    </select>
                  </label>

                  {pushEnv.supported && !localPushRegistered && (
                    <label className="space-y-1">
                      <span className="text-[var(--muted)]">This Device Label</span>
                      <input
                        type="text"
                        maxLength={120}
                        value={pushLabel}
                        onChange={(e) => setPushLabel(e.target.value)}
                        placeholder="e.g. iPhone Safari"
                        className="w-full px-2.5 py-1.5 rounded bg-[var(--bg)] border border-[var(--border)] text-[var(--fg)] focus:outline-none focus:border-[var(--primary)]"
                      />
                    </label>
                  )}
                </div>

                <div className="flex flex-wrap items-center gap-2">
                  <button
                    type="button"
                    disabled={pushBusy || !pushEnv.supported || pushEnv.permission === "denied"}
                    onClick={handleTogglePush}
                    className={`px-3 py-1.5 rounded-md font-medium transition cursor-pointer disabled:opacity-50 ${
                      localPushRegistered
                        ? "bg-[var(--bg)] border border-[var(--border)] hover:border-[var(--error)] hover:text-[var(--error)]"
                        : "bg-[var(--primary)] text-[var(--primary-fg)] hover:opacity-90"
                    }`}
                  >
                    {pushBusy
                      ? "Working..."
                      : localPushRegistered
                      ? "Disable Push on This Device"
                      : localPushEndpoint
                      ? "Re-sync Push Subscription"
                      : "Enable Push on This Device"}
                  </button>

                  <button
                    type="button"
                    disabled={pushTesting || (pushStatus?.subscription_count ?? 0) === 0}
                    onClick={handleTestPush}
                    className="px-3 py-1.5 rounded-md bg-[var(--bg)] border border-[var(--border)] hover:border-[var(--primary)] disabled:opacity-50 transition cursor-pointer"
                  >
                    {pushTesting ? "Sending..." : "Send Test Push"}
                  </button>

                  {pushTestResult && (
                    <span
                      className={`px-2.5 py-1 rounded border mono ${
                        pushTestResult.ok
                          ? "bg-[var(--success)]/15 text-[var(--success)] border-[var(--success)]/30"
                          : "bg-[var(--error)]/15 text-[var(--error)] border-[var(--error)]/30"
                      }`}
                    >
                      {pushTestResult.ok
                        ? `Sent to ${pushTestResult.sent} device(s)${
                            pushTestResult.removed > 0
                              ? ` (${pushTestResult.removed} expired removed)`
                              : ""
                          }`
                        : `Failed: ${
                            pushTestResult.error ||
                            pushTestResult.results[0]?.error ||
                            "delivery failed"
                          }`}
                    </span>
                  )}
                </div>

                {pushStatus && pushStatus.subscriptions.length > 0 && (
                  <div className="space-y-1.5">
                    <div className="text-[11px] text-[var(--muted)] font-medium">
                      Registered Push Devices ({pushStatus.subscriptions.length})
                    </div>
                    <div className="space-y-1.5">
                      {pushStatus.subscriptions.map((sub) => (
                        <div
                          key={sub.id}
                          className="flex items-center justify-between gap-2 px-2.5 py-1.5 rounded bg-[var(--bg)] border border-[var(--border)]"
                        >
                          <div className="min-w-0">
                            <div className="font-medium text-[var(--fg)] truncate">
                              {sub.label || "PWA Device"}{" "}
                              <span className="text-[10px] font-normal text-[var(--muted)] mono">
                                ({sub.endpoint_host || "push service"})
                              </span>
                            </div>
                            <div className="text-[10px] text-[var(--muted)] truncate">
                              {sub.last_error
                                ? `Last error: ${sub.last_error}`
                                : sub.last_success_at
                                ? `Last delivered: ${sub.last_success_at.replace("T", " ").slice(0, 19)}`
                                : `Subscribed: ${sub.created_at.replace("T", " ").slice(0, 19)}`}
                            </div>
                          </div>
                          <button
                            type="button"
                            disabled={pushBusy}
                            onClick={() => handleRemovePushDevice(sub.id)}
                            title="Remove device subscription"
                            className="shrink-0 text-[11px] px-2 py-0.5 rounded border border-[var(--border)] text-[var(--muted)] hover:border-[var(--error)] hover:text-[var(--error)] disabled:opacity-50 cursor-pointer"
                          >
                            Remove
                          </button>
                        </div>
                      ))}
                    </div>
                  </div>
                )}
              </div>

              <div className="space-y-3 pt-4 border-t border-[var(--border)]">
                <h4 className="text-xs font-semibold text-[var(--muted)] uppercase tracking-wider">
                  Alert Webhook Delivery
                </h4>
                <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
                  <label className="sm:col-span-2 space-y-1">
                    <span className="text-[var(--muted)]">Webhook URL (http:// or https://)</span>
                    <input
                      type="url"
                      value={form.webhook_url}
                      onChange={(e) => setForm({ ...form, webhook_url: e.target.value })}
                      placeholder="https://ntfy.sh/my-openwrt-alerts"
                      className="w-full px-2.5 py-1.5 rounded bg-[var(--bg)] border border-[var(--border)] text-[var(--fg)] mono focus:outline-none focus:border-[var(--primary)]"
                    />
                  </label>
                  <label className="space-y-1">
                    <span className="text-[var(--muted)]">Payload Format</span>
                    <select
                      value={form.webhook_format || "generic"}
                      onChange={(e) =>
                        setForm({
                          ...form,
                          webhook_format: e.target.value as WatchdogSettings["webhook_format"],
                        })
                      }
                      className="w-full px-2.5 py-1.5 rounded bg-[var(--bg)] border border-[var(--border)] text-[var(--fg)] focus:outline-none focus:border-[var(--primary)]"
                    >
                      <option value="generic">Generic JSON</option>
                      <option value="ntfy">ntfy</option>
                      <option value="discord">Discord</option>
                      <option value="slack">Slack</option>
                    </select>
                  </label>
                </div>

                {form.env_webhook_configured && (
                  <div className="text-[11px] text-[var(--muted)]">
                    Note: A default webhook URL is also configured via environment variable.
                  </div>
                )}

                <div className="flex flex-wrap items-center gap-2">
                  <button
                    type="button"
                    disabled={testing}
                    onClick={handleTestWebhook}
                    className="px-3 py-1.5 rounded-md bg-[var(--bg)] border border-[var(--border)] hover:border-[var(--primary)] disabled:opacity-50 transition cursor-pointer"
                  >
                    {testing ? "Testing..." : "Test Webhook"}
                  </button>
                  {testResult && (
                    <span
                      className={`px-2.5 py-1 rounded border mono ${
                        testResult.ok
                          ? "bg-[var(--success)]/15 text-[var(--success)] border-[var(--success)]/30"
                          : "bg-[var(--error)]/15 text-[var(--error)] border-[var(--error)]/30"
                      }`}
                    >
                      {testResult.ok
                        ? `OK${testResult.status_code ? ` (HTTP ${testResult.status_code})` : ""}`
                        : `Failed: ${testResult.error || `HTTP ${testResult.status_code ?? "error"}`}`}
                    </span>
                  )}
                </div>
              </div>

              <div className="space-y-3 pt-4 border-t border-[var(--border)]">
                <div className="space-y-1">
                  <h4 className="text-xs font-semibold text-[var(--muted)] uppercase tracking-wider">
                    Webhook Notification Levels
                  </h4>
                  <p className="text-[11px] text-[var(--muted)]">
                    Control which alerts dispatch webhooks. Silenced categories still appear in the
                    dashboard alert feed.
                  </p>
                </div>

                <label className="block space-y-1">
                  <span className="text-[var(--muted)]">Global Default Level</span>
                  <select
                    value={form.notify_level || "all"}
                    onChange={(e) =>
                      setForm({
                        ...form,
                        notify_level: e.target.value as NotifyLevel,
                      })
                    }
                    className="w-full sm:w-64 px-2.5 py-1.5 rounded bg-[var(--bg)] border border-[var(--border)] text-[var(--fg)] focus:outline-none focus:border-[var(--primary)]"
                  >
                    <option value="all">All alerts (normal, worth a look, suspicious)</option>
                    <option value="urgent">Urgent only (suspicious)</option>
                    <option value="none">None (dashboard feed only)</option>
                  </select>
                </label>

                <div className="space-y-2">
                  <div className="text-[11px] text-[var(--muted)] font-medium">
                    Per-Category Overrides
                  </div>
                  <div className="space-y-2">
                    {NOTIFY_CATEGORIES.map((cat) => (
                      <div
                        key={cat.key}
                        className="flex flex-col sm:flex-row sm:items-center justify-between gap-2 p-2.5 rounded-md bg-[var(--bg)] border border-[var(--border)]"
                      >
                        <div className="min-w-0">
                          <div className="font-medium text-[var(--fg)]">{cat.label}</div>
                          <div className="text-[11px] text-[var(--muted)] mono truncate">
                            {cat.description}
                          </div>
                        </div>
                        <select
                          aria-label={`${cat.label} notification level`}
                          value={form.notify_categories?.[cat.key] || ""}
                          onChange={(e) => updateCategoryLevel(cat.key, e.target.value)}
                          className="sm:w-44 shrink-0 px-2 py-1 rounded bg-[var(--card)] border border-[var(--border)] text-[var(--fg)] focus:outline-none focus:border-[var(--primary)]"
                        >
                          <option value="">Inherit global ({form.notify_level || "all"})</option>
                          <option value="all">All alerts</option>
                          <option value="urgent">Urgent only</option>
                          <option value="none">None (feed only)</option>
                        </select>
                      </div>
                    ))}
                  </div>
                </div>

                <div className="pt-1">
                  <button
                    type="button"
                    onClick={() => setShowRuleOverrides((v) => !v)}
                    className="text-[11px] text-[var(--primary)] hover:underline cursor-pointer"
                  >
                    {showRuleOverrides ? "Hide" : "Show"} per-rule overrides
                    {activeRuleOverrideCount > 0 ? ` (${activeRuleOverrideCount} active)` : ""}
                  </button>

                  {showRuleOverrides && (
                    <div className="mt-2 grid grid-cols-1 sm:grid-cols-2 gap-2">
                      {RULE_OVERRIDE_DEFS.map((rule) => (
                        <div
                          key={rule.id}
                          className="flex items-center justify-between gap-2 px-2.5 py-1.5 rounded bg-[var(--bg)] border border-[var(--border)]"
                        >
                          <div className="min-w-0">
                            <div className="truncate text-[var(--fg)]">{rule.label}</div>
                            <div className="text-[10px] text-[var(--muted)] mono truncate">
                              {rule.id}
                            </div>
                          </div>
                          <select
                            aria-label={`${rule.label} notification level`}
                            value={form.notify_rules?.[rule.id] || ""}
                            onChange={(e) => updateRuleLevel(rule.id, e.target.value)}
                            className="w-32 shrink-0 px-1.5 py-1 rounded bg-[var(--card)] border border-[var(--border)] text-[var(--fg)] focus:outline-none focus:border-[var(--primary)]"
                          >
                            <option value="">Inherit</option>
                            <option value="all">All</option>
                            <option value="urgent">Urgent</option>
                            <option value="none">None</option>
                          </select>
                        </div>
                      ))}
                    </div>
                  )}
                </div>
              </div>
            </>
          )}
          {!loading && (
            <>
              <AddDevice adminAuthEnabled={adminAuthEnabled} />
              <SignOutEverywhere
                adminAuthEnabled={adminAuthEnabled}
                onSignedOut={onSignedOutEverywhere}
              />
            </>
          )}
        </div>

        <div className="px-5 py-3 border-t border-[var(--border)] flex items-center justify-end gap-2 bg-[var(--bg)]/50">
          {health?.version && (
            <a
              href="https://github.com/tsluder8/openwrt-watchdog/releases"
              target="_blank"
              rel="noreferrer"
              title="Release notes on GitHub"
              className="mr-auto text-xs text-[var(--muted)] hover:text-[var(--primary)] transition"
            >
              Watchdog v{health.version}
            </a>
          )}
          <button
            type="button"
            onClick={onClose}
            className="text-xs px-3 py-1.5 rounded-md bg-[var(--card)] border border-[var(--border)] hover:border-[var(--primary)] transition cursor-pointer"
          >
            Cancel
          </button>
          <button
            type="button"
            disabled={saving || loading || !form}
            onClick={handleSave}
            className="text-xs px-3.5 py-1.5 rounded-md bg-[var(--primary)] text-[var(--primary-fg)] font-medium hover:opacity-90 disabled:opacity-50 transition cursor-pointer"
          >
            {saving ? "Saving..." : "Save Settings"}
          </button>
        </div>
      </div>
    </div>
  );
}
