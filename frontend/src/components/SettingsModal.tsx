import { useEffect, useState } from "react";
import {
  api,
  UnauthorizedError,
  type WatchdogSettings,
  type WebhookTestResult,
} from "../api";

interface Props {
  open: boolean;
  onClose: () => void;
  onNotify: (msg: string) => void;
  onUnauthorized: () => void;
}

const THRESHOLD_FIELDS: {
  key: keyof Pick<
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
  >;
  label: string;
  step?: string;
  min: number;
  max: number;
}[] = [
  { key: "new_domain_burst_threshold", label: "New Domain Burst (Worth a Look)", min: 1, max: 1000 },
  { key: "new_domain_burst_suspicious", label: "New Domain Burst (Suspicious)", min: 1, max: 2000 },
  { key: "query_spike_floor", label: "Query Spike Minimum Floor", min: 5, max: 100000 },
  {
    key: "query_spike_multiplier",
    label: "Query Spike Baseline Multiplier",
    step: "0.1",
    min: 1.1,
    max: 100,
  },
  { key: "nxdomain_burst_threshold", label: "NXDOMAIN Burst Threshold", min: 1, max: 5000 },
  { key: "servfail_spike_threshold", label: "SERVFAIL Spike Threshold", min: 1, max: 5000 },
  { key: "dns_tunneling_subdomains", label: "DNS Tunneling Unique Subdomains", min: 3, max: 500 },
  { key: "dns_tunneling_txt_burst", label: "DNS Tunneling TXT Burst", min: 3, max: 2000 },
  { key: "wifi_auth_failure_threshold", label: "Wi-Fi Auth Failure Threshold", min: 1, max: 500 },
];

export function SettingsModal({ open, onClose, onNotify, onUnauthorized }: Props) {
  const [form, setForm] = useState<WatchdogSettings | null>(null);
  const [loading, setLoading] = useState(false);
  const [saving, setSaving] = useState(false);
  const [testing, setTesting] = useState(false);
  const [testResult, setTestResult] = useState<WebhookTestResult | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (!open) return;
    setLoading(true);
    setError(null);
    setTestResult(null);
    api
      .getSettings()
      .then((s) => setForm(s))
      .catch((e) => {
        if (e instanceof UnauthorizedError) {
          onClose();
          onUnauthorized();
          return;
        }
        setError((e as Error).message);
      })
      .finally(() => setLoading(false));
  }, [open, onClose, onUnauthorized]);

  if (!open) return null;

  const updateNumber = (key: keyof WatchdogSettings, raw: string, isFloat: boolean) => {
    if (!form) return;
    const parsed = isFloat ? parseFloat(raw) : parseInt(raw, 10);
    setForm({
      ...form,
      [key]: Number.isFinite(parsed) ? parsed : 0,
    });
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
        webhook_url: form.webhook_url,
        webhook_format: form.webhook_format || "generic",
      });
      setForm(updated);
      onNotify("Saved detection thresholds & webhook settings");
      onClose();
    } catch (e) {
      if (e instanceof UnauthorizedError) {
        onClose();
        onUnauthorized();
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
      if (e instanceof UnauthorizedError) {
        onClose();
        onUnauthorized();
        return;
      }
      setTestResult({ ok: false, error: (e as Error).message });
    } finally {
      setTesting(false);
    }
  };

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
                  Deterministic Anomaly Rule Thresholds
                </h4>
                <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                  {THRESHOLD_FIELDS.map((f) => (
                    <label key={f.key} className="space-y-1">
                      <span className="text-[var(--muted)]">{f.label}</span>
                      <input
                        type="number"
                        step={f.step ?? "1"}
                        min={f.min}
                        max={f.max}
                        value={form[f.key]}
                        onChange={(e) =>
                          updateNumber(f.key, e.target.value, f.key === "query_spike_multiplier")
                        }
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
