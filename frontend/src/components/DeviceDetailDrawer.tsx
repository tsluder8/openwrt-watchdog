import { useEffect, useState } from "react";
import type { DeviceDetail } from "../api";

interface Props {
  detail: DeviceDetail | null;
  onClose: () => void;
  onSave: (
    mac: string,
    patch: {
      custom_name?: string;
      category?: string;
      notes?: string;
      trusted?: boolean;
      can_sleep?: boolean;
    }
  ) => Promise<void>;
  onDelete: (mac: string) => Promise<void>;
  onExplain: (mac: string) => void;
  onJumpToLogs: (ip: string) => void;
}

export function DeviceDetailDrawer({
  detail,
  onClose,
  onSave,
  onDelete,
  onExplain,
  onJumpToLogs,
}: Props) {
  const [name, setName] = useState("");
  const [category, setCategory] = useState("guest");
  const [notes, setNotes] = useState("");
  const [canSleep, setCanSleep] = useState(false);
  const [confirmDelete, setConfirmDelete] = useState(false);
  const [deleting, setDeleting] = useState(false);

  useEffect(() => {
    if (detail) {
      setName(detail.device.custom_name || detail.device.hostname || "");
      setCategory(detail.device.category || "guest");
      setNotes(detail.device.notes || "");
      setCanSleep(Boolean(detail.device.can_sleep));
      setConfirmDelete(false);
    }
  }, [detail]);

  if (!detail) return null;
  const dev = detail.device;
  const maxHits = Math.max(...detail.top_domains_24h.map((d) => d.hits), 1);

  const handleDelete = async () => {
    setDeleting(true);
    try {
      await onDelete(dev.mac);
      onClose();
    } finally {
      setDeleting(false);
    }
  };

  return (
    <>
      <div
        onClick={onClose}
        className="fixed inset-0 z-30 bg-black/50 backdrop-blur-[1px]"
      />
      <aside className="fixed top-0 right-0 z-40 h-full w-full max-w-lg bg-[var(--bg)] border-l border-[var(--border)] overflow-y-auto">
        <div className="p-5 space-y-5">
          {/* Header */}
          <div className="flex items-start justify-between gap-3 pb-4 border-b border-[var(--border)]">
            <div className="min-w-0 space-y-1">
              <div className="flex items-center gap-2 flex-wrap text-xs text-[var(--muted)]">
                <span
                  className={`inline-flex items-center gap-1 px-2 py-0.5 rounded-full font-medium border ${
                    dev.is_online
                      ? "bg-[var(--success)]/15 text-[var(--success)] border-[var(--success)]/30"
                      : "bg-[var(--card)] text-[var(--muted)] border-[var(--border)]"
                  }`}
                >
                  <span
                    className={`w-1.5 h-1.5 rounded-full ${
                      dev.is_online ? "bg-[var(--success)]" : "bg-[var(--muted)]"
                    }`}
                  />
                  {dev.is_online ? "Online" : "Offline"}
                </span>
                <span>{dev.vendor}</span>
                <span>•</span>
                <span className="capitalize">{dev.category}</span>
              </div>
              <h2 className="text-base font-semibold truncate">
                {dev.custom_name || dev.hostname || "Unnamed Device"}
              </h2>
              <div className="mono text-xs text-[var(--muted)] space-y-0.5">
                <div>
                  {dev.ip || "No IPv4"} • {dev.mac}
                </div>
                {dev.ipv6 && (
                  <div className="truncate" title={dev.ipv6}>
                    IPv6: {dev.ipv6}
                  </div>
                )}
              </div>
            </div>
            <button
              onClick={onClose}
              className="text-xs px-2 py-1 rounded hover:bg-[var(--card)] text-[var(--muted)] cursor-pointer shrink-0"
            >
              ✕
            </button>
          </div>

          {/* Connection & Lease Metadata */}
          <div className="grid grid-cols-2 gap-2 text-xs">
            <div className="p-2.5 rounded-md bg-[var(--card)] border border-[var(--border)]">
              <div className="text-[var(--muted)] text-[11px]">
                {dev.wifi_ssid || dev.wifi_iface ? "Wi-Fi Association" : "Connection / Port"}
              </div>
              <div className="mt-0.5 mono font-medium truncate">
                {dev.wifi_ssid || dev.wifi_iface ? (
                  <>
                    {dev.wifi_ssid || dev.wifi_iface}
                    {dev.wifi_signal != null ? ` (${dev.wifi_signal} dBm)` : ""}
                  </>
                ) : dev.wired_port ? (
                  <span
                    className="inline-flex items-center gap-1.5 flex-wrap"
                    title={
                      dev.wired_port_is_switch
                        ? `Wired behind unmanaged switch on ${dev.wired_port} (${dev.wired_port_device_count ?? 2} devices)`
                        : `Wired on bridge port ${dev.wired_port}`
                    }
                  >
                    <span>{dev.wired_port}</span>
                    {dev.wired_port_is_switch && (dev.wired_port_device_count ?? 0) > 1 && (
                      <span className="px-1.5 py-0.5 rounded text-[10px] bg-[var(--primary)]/15 text-[var(--primary)] border border-[var(--primary)]/30">
                        switch, {dev.wired_port_device_count} devices
                      </span>
                    )}
                  </span>
                ) : (
                  <span className="text-[var(--muted)] font-normal">Wired / Not associated</span>
                )}
              </div>
              {dev.wifi_iface ? (
                <div className="text-[11px] text-[var(--muted)] mono">{dev.wifi_iface}</div>
              ) : dev.wired_port ? (
                <div className="text-[11px] text-[var(--muted)]">
                  {dev.wired_port_is_switch
                    ? `Unmanaged switch (${dev.wired_port_device_count ?? 2} MACs on port)`
                    : "Direct wired bridge port"}
                </div>
              ) : null}
            </div>
            <div className="p-2.5 rounded-md bg-[var(--card)] border border-[var(--border)]">
              <div className="text-[var(--muted)] text-[11px]">DHCP Lease Expiry</div>
              <div className="mt-0.5 mono font-medium truncate">
                {dev.lease_expires_at
                  ? dev.lease_expires_at.replace("T", " ").slice(0, 19)
                  : "No active lease"}
              </div>
              {dev.discovery_source && (
                <div className="text-[11px] text-[var(--muted)]">
                  source: {dev.discovery_source}
                </div>
              )}
            </div>
          </div>

          {/* Action Buttons */}
          <div className="flex flex-wrap items-center gap-2">
            <button
              onClick={() => onExplain(dev.mac)}
              className="text-xs px-3 py-1.5 rounded-md bg-[var(--primary)] text-[var(--primary-fg)] font-medium cursor-pointer"
            >
              ⚡ Explain Device
            </button>
            <button
              onClick={() => onSave(dev.mac, { trusted: !dev.trusted })}
              className="text-xs px-3 py-1.5 rounded-md bg-[var(--card)] border border-[var(--border)] hover:border-[var(--primary)] cursor-pointer"
            >
              {dev.trusted ? "Mark Unverified" : "Mark Trusted"}
            </button>
            {dev.ip && (
              <button
                onClick={() => {
                  onClose();
                  onJumpToLogs(dev.ip);
                }}
                className="text-xs px-3 py-1.5 rounded-md bg-[var(--card)] border border-[var(--border)] hover:border-[var(--primary)] cursor-pointer"
              >
                DNS Logs →
              </button>
            )}
          </div>

          {/* Editable Name / Category / Notes / can_sleep */}
          <div className="bg-[var(--card)] border border-[var(--border)] rounded-lg p-3.5 space-y-3 text-xs">
            <div className="grid grid-cols-2 gap-2">
              <label className="space-y-1">
                <span className="text-[var(--muted)]">Friendly Name</span>
                <input
                  value={name}
                  onChange={(e) => setName(e.target.value)}
                  className="w-full px-2.5 py-1.5 rounded bg-[var(--bg)] border border-[var(--border)] text-[var(--fg)] focus:outline-none focus:border-[var(--primary)]"
                />
              </label>
              <label className="space-y-1">
                <span className="text-[var(--muted)]">Category</span>
                <select
                  value={category}
                  onChange={(e) => setCategory(e.target.value)}
                  className="w-full px-2.5 py-1.5 rounded bg-[var(--bg)] border border-[var(--border)] text-[var(--fg)] focus:outline-none focus:border-[var(--primary)]"
                >
                  <option value="personal">Personal</option>
                  <option value="iot">IoT</option>
                  <option value="infra">Infra</option>
                  <option value="guest">Guest</option>
                </select>
              </label>
            </div>
            <label className="block space-y-1">
              <span className="text-[var(--muted)]">
                Device Notes (carried into Agent Explain prompts)
              </span>
              <textarea
                rows={2}
                value={notes}
                onChange={(e) => setNotes(e.target.value)}
                placeholder="e.g., Living room LG TV — ACR telemetry expected"
                className="w-full p-2 rounded bg-[var(--bg)] border border-[var(--border)] text-[var(--fg)] focus:outline-none focus:border-[var(--primary)]"
              />
            </label>
            <label className="flex items-center gap-2 cursor-pointer select-none">
              <input
                type="checkbox"
                checked={canSleep}
                onChange={(e) => setCanSleep(e.target.checked)}
                className="accent-[var(--primary)] rounded"
              />
              <span className="text-[var(--fg)]">
                Device sleeps / disconnects regularly (<code className="mono">can_sleep</code>)
              </span>
            </label>
            <div className="flex items-center justify-between gap-2 pt-1">
              <button
                onClick={() =>
                  onSave(dev.mac, {
                    custom_name: name,
                    category,
                    notes,
                    can_sleep: canSleep,
                  })
                }
                className="px-3 py-1.5 rounded bg-[var(--bg)] border border-[var(--primary)] text-[var(--primary)] font-medium hover:bg-[var(--primary)]/10 cursor-pointer"
              >
                Save Profile
              </button>

              {confirmDelete ? (
                <div className="inline-flex items-center gap-1.5">
                  <button
                    disabled={deleting}
                    onClick={handleDelete}
                    className="px-2.5 py-1.5 rounded bg-[var(--error)]/15 border border-[var(--error)] text-[var(--error)] font-medium hover:bg-[var(--error)]/25 disabled:opacity-50 cursor-pointer"
                  >
                    {deleting ? "Deleting..." : "Confirm Delete"}
                  </button>
                  <button
                    onClick={() => setConfirmDelete(false)}
                    className="px-2 py-1.5 rounded bg-[var(--bg)] border border-[var(--border)] text-[var(--muted)] hover:text-[var(--fg)] cursor-pointer"
                  >
                    Cancel
                  </button>
                </div>
              ) : (
                <button
                  onClick={() => setConfirmDelete(true)}
                  className="px-2.5 py-1.5 rounded bg-[var(--bg)] border border-[var(--border)] text-[var(--muted)] hover:text-[var(--error)] hover:border-[var(--error)]/50 transition cursor-pointer"
                >
                  Delete Device
                </button>
              )}
            </div>
          </div>

          {/* Device Alerts */}
          <div className="space-y-2">
            <h3 className="text-xs font-medium text-[var(--muted)] uppercase tracking-wider">
              Device Alerts ({detail.alerts.length})
            </h3>
            {detail.alerts.length === 0 ? (
              <div className="text-xs text-[var(--muted)]">No alerts recorded for this device.</div>
            ) : (
              <div className="space-y-1.5 text-xs">
                {detail.alerts.slice(0, 10).map((a) => (
                  <div
                    key={a.id}
                    className="p-2.5 rounded-md bg-[var(--card)] border border-[var(--border)] space-y-1"
                  >
                    <div className="flex items-center justify-between gap-2">
                      <div className="flex items-center gap-1.5">
                        <span
                          className={`px-1.5 py-0.5 rounded-full text-[11px] font-medium border ${
                            a.severity === "suspicious"
                              ? "bg-[var(--error)]/15 text-[var(--error)] border-[var(--error)]/30"
                              : a.severity === "worth_a_look"
                              ? "bg-[var(--warning)]/15 text-[var(--warning)] border-[var(--warning)]/30"
                              : "bg-[var(--bg)] text-[var(--muted)] border-[var(--border)]"
                          }`}
                        >
                          {a.severity === "suspicious"
                            ? "Suspicious"
                            : a.severity === "worth_a_look"
                            ? "Worth a Look"
                            : "Normal"}
                        </span>
                        <span
                          className={`px-1.5 py-0.5 rounded text-[10px] mono border ${
                            a.status === "open"
                              ? "bg-[var(--primary)]/15 text-[var(--primary)] border-[var(--primary)]/30"
                              : "bg-[var(--bg)] text-[var(--muted)] border-[var(--border)]"
                          }`}
                        >
                          {a.status}
                        </span>
                      </div>
                      <span className="mono text-[11px] text-[var(--muted)]">
                        {a.last_seen_at.replace("T", " ").slice(5, 16)}
                      </span>
                    </div>
                    <div className="font-medium leading-snug">{a.title}</div>
                  </div>
                ))}
              </div>
            )}
          </div>

          {/* Newly Seen Domains (24h) */}
          <div className="space-y-2">
            <h3 className="text-xs font-medium text-[var(--muted)] uppercase tracking-wider">
              Newly Seen Domains (24h) ({detail.new_domains_24h.length})
            </h3>
            {detail.new_domains_24h.length === 0 ? (
              <div className="text-xs text-[var(--muted)]">
                No first-time domains observed in the last 24h.
              </div>
            ) : (
              <div className="space-y-1.5 text-xs">
                {detail.new_domains_24h.slice(0, 15).map((d) => (
                  <div
                    key={d.domain}
                    className="px-2.5 py-2 rounded-md bg-[var(--card)] border border-[var(--border)] flex items-center justify-between gap-2"
                  >
                    <span className="mono truncate text-[var(--warning)]">{d.domain}</span>
                    <span className="mono text-[11px] text-[var(--muted)] shrink-0">
                      {d.query_count}× • {d.first_seen.replace("T", " ").slice(11, 16)}
                    </span>
                  </div>
                ))}
              </div>
            )}
          </div>

          {/* Top Queried Domains */}
          <div className="space-y-2">
            <h3 className="text-xs font-medium text-[var(--muted)] uppercase tracking-wider">
              Top Queried Domains (24h)
            </h3>
            <div className="space-y-2">
              {detail.top_domains_24h.slice(0, 12).map((d) => (
                <div key={d.domain} className="space-y-1">
                  <div className="flex items-center justify-between text-xs">
                    <span className="mono truncate pr-2">{d.domain}</span>
                    <span className="mono tabular-nums text-[var(--muted)]">
                      {d.hits}
                    </span>
                  </div>
                  <div className="h-1.5 w-full rounded-full bg-[var(--card)] overflow-hidden">
                    <div
                      className="h-full rounded-full bg-[var(--chart-fwd)]"
                      style={{ width: `${Math.round((d.hits / maxHits) * 100)}%` }}
                    />
                  </div>
                </div>
              ))}
              {detail.top_domains_24h.length === 0 && (
                <div className="text-xs text-[var(--muted)]">No DNS queries in last 24h.</div>
              )}
            </div>
          </div>

          {/* Presence & IP History */}
          <div className="space-y-2">
            <h3 className="text-xs font-medium text-[var(--muted)] uppercase tracking-wider">
              Presence &amp; IP History
            </h3>
            <div className="space-y-1.5 text-xs">
              {detail.events.map((ev) => (
                <div
                  key={ev.id}
                  className="p-2.5 rounded-md bg-[var(--card)] border border-[var(--border)] flex items-center justify-between gap-2"
                >
                  <div>
                    <span className="mono text-[var(--primary)]">{ev.event_type}</span>
                    {" — "}
                    {ev.old_value ? `${ev.old_value} → ` : ""}
                    {ev.new_value}
                  </div>
                  <span className="mono text-[var(--muted)] shrink-0">
                    {ev.created_at.replace("T", " ").slice(5, 16)}
                  </span>
                </div>
              ))}
              {detail.events.length === 0 && (
                <div className="text-xs text-[var(--muted)]">No presence events yet.</div>
              )}
            </div>
          </div>
        </div>
      </aside>
    </>
  );
}
