import { useMemo, useState } from "react";
import type { DeviceSummary } from "../api";

interface Props {
  devices: DeviceSummary[];
  category: string;
  onCategoryChange: (c: string) => void;
  onSelectDevice: (mac: string) => void;
  onExplainDevice: (mac: string) => void;
  onDeleteDevice: (mac: string) => Promise<void>;
}

type SortKey = "device" | "online" | "queries" | "nxdomain" | "last_seen";

function formatShortTime(ts: string): string {
  if (!ts) return "-";
  return ts.replace("T", " ").slice(5, 16);
}

function rssiColor(dbm: number): string {
  if (dbm >= -60) return "text-[var(--success)]";
  if (dbm >= -72) return "text-[var(--warning)]";
  return "text-[var(--error)]";
}

export function DeviceRoster({
  devices,
  category,
  onCategoryChange,
  onSelectDevice,
  onExplainDevice,
  onDeleteDevice,
}: Props) {
  const [search, setSearch] = useState("");
  const [sortKey, setSortKey] = useState<SortKey>("queries");
  const [sortDir, setSortDir] = useState<"asc" | "desc">("desc");
  const [confirmDeleteMac, setConfirmDeleteMac] = useState<string | null>(null);
  const [deletingMac, setDeletingMac] = useState<string | null>(null);

  const toggleSort = (key: SortKey) => {
    if (sortKey === key) {
      setSortDir((d) => (d === "asc" ? "desc" : "asc"));
    } else {
      setSortKey(key);
      setSortDir(key === "device" ? "asc" : "desc");
    }
  };

  const sortIndicator = (key: SortKey) => {
    if (sortKey !== key) return "";
    return sortDir === "asc" ? " ↑" : " ↓";
  };

  const sorted = useMemo(() => {
    const q = search.trim().toLowerCase();
    const filtered = devices.filter((d) => {
      if (!q) return true;
      return (
        (d.custom_name || "").toLowerCase().includes(q) ||
        (d.hostname || "").toLowerCase().includes(q) ||
        d.mac.toLowerCase().includes(q) ||
        d.ip.toLowerCase().includes(q) ||
        (d.ipv6 || "").toLowerCase().includes(q) ||
        d.vendor.toLowerCase().includes(q) ||
        (d.wifi_ssid || "").toLowerCase().includes(q) ||
        (d.wired_port || "").toLowerCase().includes(q) ||
        (Boolean(d.wired_port_is_switch) && "switch".includes(q)) ||
        (d.notes || "").toLowerCase().includes(q)
      );
    });

    const mult = sortDir === "asc" ? 1 : -1;
    return [...filtered].sort((a, b) => {
      if (sortKey === "device") {
        const la = (a.custom_name || a.hostname || a.mac).toLowerCase();
        const lb = (b.custom_name || b.hostname || b.mac).toLowerCase();
        return la.localeCompare(lb) * mult;
      }
      if (sortKey === "online") {
        const oa = a.is_online ? 1 : 0;
        const ob = b.is_online ? 1 : 0;
        if (oa !== ob) return (oa - ob) * mult;
        return (a.queries_24h - b.queries_24h) * mult;
      }
      if (sortKey === "queries") {
        return (a.queries_24h - b.queries_24h) * mult;
      }
      if (sortKey === "nxdomain") {
        return (a.nxdomain_24h - b.nxdomain_24h) * mult;
      }
      return (a.last_seen || "").localeCompare(b.last_seen || "") * mult;
    });
  }, [devices, search, sortKey, sortDir]);

  const handleConfirmDelete = async (mac: string) => {
    setDeletingMac(mac);
    try {
      await onDeleteDevice(mac);
      setConfirmDeleteMac(null);
    } finally {
      setDeletingMac(null);
    }
  };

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
          placeholder="Filter name, MAC, IP, SSID, port, vendor, notes..."
          className="w-full sm:w-72 text-xs px-3 py-1.5 rounded-md bg-[var(--card)] border border-[var(--border)] text-[var(--fg)] placeholder:text-[var(--muted)] focus:outline-none focus:border-[var(--primary)]"
        />
      </div>

      <div className="bg-[var(--card)] border border-[var(--border)] rounded-lg overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="border-b border-[var(--border)] text-xs text-[var(--muted)]">
                <th className="py-2.5 px-3 font-medium">
                  <button
                    onClick={() => toggleSort("online")}
                    className="hover:text-[var(--fg)] cursor-pointer"
                    title="Sort by Online status"
                  >
                    State{sortIndicator("online")}
                  </button>
                </th>
                <th className="py-2.5 px-3 font-medium">
                  <button
                    onClick={() => toggleSort("device")}
                    className="hover:text-[var(--fg)] cursor-pointer"
                  >
                    Device &amp; Link{sortIndicator("device")}
                  </button>
                </th>
                <th className="py-2.5 px-3 font-medium">Category</th>
                <th className="py-2.5 px-3 font-medium">IP / MAC</th>
                <th className="py-2.5 px-3 font-medium text-right">
                  <button
                    onClick={() => toggleSort("queries")}
                    className="hover:text-[var(--fg)] cursor-pointer"
                  >
                    Queries (24h){sortIndicator("queries")}
                  </button>
                </th>
                <th className="py-2.5 px-3 font-medium text-right">
                  <button
                    onClick={() => toggleSort("nxdomain")}
                    className="hover:text-[var(--fg)] cursor-pointer"
                  >
                    NXDOMAIN{sortIndicator("nxdomain")}
                  </button>
                </th>
                <th className="py-2.5 px-3 font-medium">
                  <button
                    onClick={() => toggleSort("last_seen")}
                    className="hover:text-[var(--fg)] cursor-pointer"
                  >
                    Last Seen{sortIndicator("last_seen")}
                  </button>
                </th>
                <th className="py-2.5 px-3 font-medium">Trust</th>
                <th className="py-2.5 px-3 font-medium text-right">Action</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[var(--border)]/60 text-xs">
              {sorted.map((d) => {
                const label = d.custom_name || d.hostname || "Unnamed Device";
                const isRandom = d.vendor.startsWith("Randomized");
                const isConfirming = confirmDeleteMac === d.mac;
                return (
                  <tr
                    key={d.mac}
                    onClick={() => onSelectDevice(d.mac)}
                    className="hover:bg-[var(--bg)]/60 transition cursor-pointer"
                  >
                    <td className="py-3 px-3 whitespace-nowrap">
                      <span
                        className="inline-flex items-center gap-1.5"
                        title={d.is_online ? "Online" : "Offline"}
                      >
                        <span
                          className={`w-2 h-2 rounded-full ${
                            d.is_online ? "bg-[var(--success)]" : "bg-[var(--muted)]/50"
                          }`}
                        />
                        <span
                          className={
                            d.is_online ? "text-[var(--success)]" : "text-[var(--muted)]"
                          }
                        >
                          {d.is_online ? "Online" : "Offline"}
                        </span>
                      </span>
                    </td>
                    <td className="py-3 px-3">
                      <div className="flex items-center gap-1.5 flex-wrap">
                        <span className="font-medium">{label}</span>
                        {isRandom && (
                          <span className="px-1.5 py-0.5 rounded text-[11px] bg-[var(--warning)]/15 text-[var(--warning)]">
                            Random MAC
                          </span>
                        )}
                        {d.wifi_signal != null && (
                          <span
                            className={`px-1.5 py-0.5 rounded text-[11px] bg-[var(--bg)] border border-[var(--border)] mono ${rssiColor(
                              d.wifi_signal
                            )}`}
                            title={
                              d.wifi_iface
                                ? `${d.wifi_ssid || "Wi-Fi"} (${d.wifi_iface})`
                                : d.wifi_ssid || "Wi-Fi"
                            }
                          >
                            {d.wifi_ssid ? `${d.wifi_ssid} ` : ""}
                            {d.wifi_signal} dBm
                          </span>
                        )}
                        {!d.wifi_iface && d.wifi_signal == null && d.wired_port && (
                          <span
                            className={`px-1.5 py-0.5 rounded text-[11px] bg-[var(--bg)] border mono ${
                              d.wired_port_is_switch
                                ? "border-[var(--primary)]/40 text-[var(--primary)]"
                                : "border-[var(--border)] text-[var(--fg)]"
                            }`}
                            title={
                              d.wired_port_is_switch
                                ? `Wired behind unmanaged switch on ${d.wired_port} (${d.wired_port_device_count ?? 2} devices)`
                                : `Wired on bridge port ${d.wired_port}`
                            }
                          >
                            {d.wired_port}
                            {d.wired_port_is_switch && (d.wired_port_device_count ?? 0) > 1
                              ? ` (switch, ${d.wired_port_device_count} devices)`
                              : ""}
                          </span>
                        )}
                      </div>
                      <div className="text-xs text-[var(--muted)] truncate max-w-xs">
                        {d.notes || d.vendor}
                      </div>
                    </td>
                    <td className="py-3 px-3">
                      <span className="px-2 py-0.5 rounded bg-[var(--bg)] border border-[var(--border)] capitalize">
                        {d.category}
                      </span>
                    </td>
                    <td className="py-3 px-3 mono">
                      <div className="flex items-center gap-1.5">
                        <span>{d.ip || "-"}</span>
                        {d.ipv6 && (
                          <span
                            title={d.ipv6}
                            className="px-1 py-0.5 rounded text-[10px] bg-[var(--primary)]/15 text-[var(--primary)] border border-[var(--primary)]/30"
                          >
                            IPv6
                          </span>
                        )}
                      </div>
                      <div className="text-[var(--muted)]">{d.mac}</div>
                    </td>
                    <td className="py-3 px-3 text-right mono tabular-nums">
                      {d.queries_24h}
                    </td>
                    <td
                      className={`py-3 px-3 text-right mono tabular-nums ${
                        d.nxdomain_24h > 10
                          ? "text-[var(--error)] font-medium"
                          : "text-[var(--muted)]"
                      }`}
                    >
                      {d.nxdomain_24h}
                    </td>
                    <td className="py-3 px-3 mono text-[var(--muted)] whitespace-nowrap">
                      {formatShortTime(d.last_seen)}
                    </td>
                    <td className="py-3 px-3">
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
                    <td
                      className="py-3 px-3 text-right whitespace-nowrap"
                      onClick={(e) => e.stopPropagation()}
                    >
                      <div className="inline-flex items-center gap-1.5">
                        <button
                          onClick={() => onExplainDevice(d.mac)}
                          className="px-2.5 py-1 rounded bg-[var(--bg)] border border-[var(--border)] hover:border-[var(--primary)] cursor-pointer"
                        >
                          Explain
                        </button>
                        {isConfirming ? (
                          <>
                            <button
                              disabled={deletingMac === d.mac}
                              onClick={() => handleConfirmDelete(d.mac)}
                              className="px-2 py-1 rounded bg-[var(--error)]/15 border border-[var(--error)] text-[var(--error)] hover:bg-[var(--error)]/25 disabled:opacity-50 cursor-pointer"
                            >
                              {deletingMac === d.mac ? "..." : "Confirm"}
                            </button>
                            <button
                              onClick={() => setConfirmDeleteMac(null)}
                              className="px-1.5 py-1 rounded bg-[var(--bg)] border border-[var(--border)] text-[var(--muted)] hover:text-[var(--fg)] cursor-pointer"
                            >
                              ✕
                            </button>
                          </>
                        ) : (
                          <button
                            onClick={() => setConfirmDeleteMac(d.mac)}
                            title="Delete stale device"
                            className="px-2 py-1 rounded bg-[var(--bg)] border border-[var(--border)] text-[var(--muted)] hover:text-[var(--error)] hover:border-[var(--error)]/50 transition cursor-pointer"
                          >
                            Delete
                          </button>
                        )}
                      </div>
                    </td>
                  </tr>
                );
              })}
              {sorted.length === 0 && (
                <tr>
                  <td colSpan={9} className="py-8 text-center text-[var(--muted)]">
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
