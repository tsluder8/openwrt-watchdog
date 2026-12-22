import { useEffect, useState } from "react";
import {
  ApiError,
  api,
  type NotifyCategory,
  type NotifyLevel,
  type WatchdogSettings,
  type WebhookTestResult,
} from "../api";

interface Props {
  open: boolean;
  onClose: () => void;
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
>;

interface ThresholdFieldDef {
  key: NumericSettingKey;
  label: string;
  step?: string;
  min: number;
  max: number;
  isFloat?: boolean;
}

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
    description: "wan_down, router_high_temp, router_high_memory",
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

export function SettingsModal({ open, onClose, onNotify }: Props) {
  const [form, setForm] = useState<WatchdogSettings | null>(null);
  const [loading, setLoading] = useState(false);
  const [saving, setSaving] = useState(false);
  const [testing, setTesting] = useState(false);
  const [showRuleOverrides, setShowRuleOverrides] = useState(false);
  const [testResult, setTestResult] = useState<WebhookTestResult | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (!open) return;
    setLoading(true);
    setError(null);
    setTestResult(null);
    api
      .getSettings()
      .then((s) =>
        setForm({
          ...s,
          notify_level: s.notify_level || "all",
          notify_categories: s.notify_categories || {},
          notify_rules: s.notify_rules || {},
        })
      )
      .catch((e) => {
        if (e instanceof ApiError && e.status === 401) {
          onClose();
          return;
        }
        setError((e as Error).message);
      })
      .finally(() => setLoading(false));
  }, [open, onClose]);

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
        webhook_url: form.webhook_url,
        webhook_format: form.webhook_format || "generic",
        notify_level: form.notify_level || "all",
        notify_categories: form.notify_categories || {},
        notify_rules: form.notify_rules || {},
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
        </div>

        <div className="px-5 py-3 border-t border-[var(--border)] flex items-center justify-end gap-2 bg-[var(--bg)]/50">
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
