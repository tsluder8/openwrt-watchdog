import { useEffect, useState } from "react";
import type { DeviceDetail } from "../api";

interface Props {
  detail: DeviceDetail | null;
  onClose: () => void;
  onSave: (
    mac: string,
    patch: { custom_name?: string; category?: string; notes?: string; trusted?: boolean }
  ) => Promise<void>;
  onExplain: (mac: string) => void;
  onJumpToLogs: (ip: string) => void;
}

export function DeviceDetailDrawer({
  detail,
  onClose,
  onSave,
  onExplain,
  onJumpToLogs,
}: Props) {
  const [name, setName] = useState("");
  const [category, setCategory] = useState("guest");
  const [notes, setNotes] = useState("");

  useEffect(() => {
    if (detail) {
      setName(detail.device.custom_name || detail.device.hostname || "");
      setCategory(detail.device.category || "guest");
      setNotes(detail.device.notes || "");
    }
  }, [detail]);

  if (!detail) return null;
  const dev = detail.device;
  const maxHits = Math.max(...detail.top_domains_24h.map((d) => d.hits), 1);

  return (
    <>
      <div
        onClick={onClose}
        className="fixed inset-0 z-30 bg-black/50 backdrop-blur-[1px]"
      />
      <aside className="fixed top-0 right-0 z-40 h-full w-full max-w-lg bg-[var(--bg)] border-l border-[var(--border)] overflow-y-auto">
        <div className="p-5 space-y-5">
          <div className="flex items-start justify-between gap-3 pb-4 border-b border-[var(--border)]">
            <div>
              <div className="text-xs text-[var(--muted)]">
                {dev.vendor} • <span className="capitalize">{dev.category}</span>
              </div>
              <h2 className="text-base font-semibold mt-0.5">
                {dev.custom_name || dev.hostname || "Unnamed Device"}
              </h2>
              <div className="mono text-xs text-[var(--muted)] mt-1">
                {dev.ip} • {dev.mac}
              </div>
            </div>
            <button
              onClick={onClose}
              className="text-xs px-2 py-1 rounded hover:bg-[var(--card)] text-[var(--muted)] cursor-pointer"
            >
              ✕
            </button>
          </div>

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

          {/* Editable Name / Category / Notes */}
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
            <button
              onClick={() =>
                onSave(dev.mac, { custom_name: name, category, notes })
              }
              className="px-3 py-1.5 rounded bg-[var(--bg)] border border-[var(--primary)] text-[var(--primary)] font-medium hover:bg-[var(--primary)]/10 cursor-pointer"
            >
              Save Profile
            </button>
          </div>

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
            </div>
          </div>
        </div>
      </aside>
    </>
  );
}
