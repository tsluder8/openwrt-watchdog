import { useState } from "react";
import type { DeviceSummary } from "../api";

interface Props {
  devices: DeviceSummary[];
  category: string;
  onCategoryChange: (c: string) => void;
  onSelectDevice: (mac: string) => void;
  onExplainDevice: (mac: string) => void;
}

export function DeviceRoster({
  devices,
  category,
  onCategoryChange,
  onSelectDevice,
  onExplainDevice,
}: Props) {
  const [search, setSearch] = useState("");
  const q = search.trim().toLowerCase();

  const filtered = devices.filter((d) => {
    if (!q) return true;
    return (
      (d.custom_name || "").toLowerCase().includes(q) ||
      (d.hostname || "").toLowerCase().includes(q) ||
      d.mac.toLowerCase().includes(q) ||
      d.ip.toLowerCase().includes(q) ||
      d.vendor.toLowerCase().includes(q) ||
      (d.notes || "").toLowerCase().includes(q)
    );
  });

  return (
    <section className="space-y-3">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-1.5 flex-wrap">
          {(
            [
              ["all", "All"],
              ["personal", "Personal"],
              ["iot", "IoT"],
              ["infra", "Infra"],
              ["guest", "Guest / Unknown"],
            ] as const
          ).map(([key, label]) => (
            <button
              key={key}
              onClick={() => onCategoryChange(key)}
              className={`text-xs px-2.5 py-1 rounded-md border transition cursor-pointer ${
                category === key
                  ? "border-[var(--primary)] bg-[var(--primary)]/15 text-[var(--fg)] font-medium"
                  : "border-[var(--border)] bg-[var(--card)] text-[var(--muted)] hover:text-[var(--fg)]"
              }`}
            >
              {label}
            </button>
          ))}
        </div>
        <input
          value={search}
          onChange={(e) => setSearch(e.target.value)}
          type="text"
          placeholder="Filter name, MAC, IP, vendor, notes..."
          className="w-full sm:w-72 text-xs px-3 py-1.5 rounded-md bg-[var(--card)] border border-[var(--border)] text-[var(--fg)] placeholder:text-[var(--muted)] focus:outline-none focus:border-[var(--primary)]"
        />
      </div>

      <div className="bg-[var(--card)] border border-[var(--border)] rounded-lg overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="border-b border-[var(--border)] text-xs text-[var(--muted)]">
                <th className="py-2.5 px-4 font-medium">Device &amp; Notes</th>
                <th className="py-2.5 px-4 font-medium">Category</th>
                <th className="py-2.5 px-4 font-medium">IP / MAC</th>
                <th className="py-2.5 px-4 font-medium text-right">Queries (24h)</th>
                <th className="py-2.5 px-4 font-medium text-right">NXDOMAIN</th>
                <th className="py-2.5 px-4 font-medium">Trust</th>
                <th className="py-2.5 px-4 font-medium text-right">Action</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[var(--border)]/60 text-xs">
              {filtered.map((d) => {
                const label = d.custom_name || d.hostname || "Unnamed Device";
                const isRandom = d.vendor.startsWith("Randomized");
                return (
                  <tr
                    key={d.mac}
                    onClick={() => onSelectDevice(d.mac)}
                    className="hover:bg-[var(--bg)]/60 transition cursor-pointer"
                  >
                    <td className="py-3 px-4">
                      <div className="flex items-center gap-2">
                        <span className="font-medium">{label}</span>
                        {isRandom && (
                          <span className="px-1.5 py-0.5 rounded text-xs bg-[var(--warning)]/15 text-[var(--warning)]">
                            Random MAC
                          </span>
                        )}
                      </div>
                      <div className="text-xs text-[var(--muted)] truncate max-w-xs">
                        {d.notes || d.vendor}
                      </div>
                    </td>
                    <td className="py-3 px-4">
                      <span className="px-2 py-0.5 rounded bg-[var(--bg)] border border-[var(--border)] capitalize">
                        {d.category}
                      </span>
                    </td>
                    <td className="py-3 px-4 mono">
                      <div>{d.ip || "-"}</div>
                      <div className="text-[var(--muted)]">{d.mac}</div>
                    </td>
                    <td className="py-3 px-4 text-right mono tabular-nums">
                      {d.queries_24h}
                    </td>
                    <td
                      className={`py-3 px-4 text-right mono tabular-nums ${
                        d.nxdomain_24h > 10 ? "text-[var(--error)] font-medium" : "text-[var(--muted)]"
                      }`}
                    >
                      {d.nxdomain_24h}
                    </td>
                    <td className="py-3 px-4">
                      {d.trusted ? (
                        <span className="px-2 py-0.5 rounded-full bg-[var(--success)]/15 text-[var(--success)]">
                          Trusted
                        </span>
                      ) : (
                        <span className="px-2 py-0.5 rounded-full bg-[var(--warning)]/15 text-[var(--warning)]">
                          Unverified
                        </span>
                      )}
                    </td>
                    <td className="py-3 px-4 text-right">
                      <button
                        onClick={(e) => {
                          e.stopPropagation();
                          onExplainDevice(d.mac);
                        }}
                        className="px-2.5 py-1 rounded bg-[var(--bg)] border border-[var(--border)] hover:border-[var(--primary)] cursor-pointer"
                      >
                        Explain
                      </button>
                    </td>
                  </tr>
                );
              })}
              {filtered.length === 0 && (
                <tr>
                  <td colSpan={7} className="py-8 text-center text-[var(--muted)]">
                    No devices found.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </div>
    </section>
  );
}
