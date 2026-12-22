import { useState } from "react";
import type { AlertItem, MuteRule } from "../api";

interface Props {
  alerts: AlertItem[];
  mutes: MuteRule[];
  filter: "all" | "suspicious" | "worth_a_look" | "acknowledged";
  onFilterChange: (f: "all" | "suspicious" | "worth_a_look" | "acknowledged") => void;
  onAck: (id: number) => void;
  onReopen: (id: number) => void;
  onExplain: (id: number) => void;
  onMute: (alert: AlertItem, mode: "24h" | "device" | "domain") => void;
  onDeleteMute: (id: number) => void;
  onSelectDevice: (mac: string) => void;
  onJumpToLogs: (ip: string) => void;
}

function SeverityPill({ severity }: { severity: AlertItem["severity"] }) {
  if (severity === "suspicious") {
    return (
      <span className="px-2 py-0.5 rounded-full text-xs font-medium bg-[var(--error)]/15 text-[var(--error)] border border-[var(--error)]/30">
        Suspicious
      </span>
    );
  }
  if (severity === "worth_a_look") {
    return (
      <span className="px-2 py-0.5 rounded-full text-xs font-medium bg-[var(--warning)]/15 text-[var(--warning)] border border-[var(--warning)]/30">
        Worth a Look
      </span>
    );
  }
  return (
    <span className="px-2 py-0.5 rounded-full text-xs font-medium bg-[var(--bg)] text-[var(--muted)] border border-[var(--border)]">
      Normal
    </span>
  );
}

export function AlertFeed({
  alerts,
  mutes,
  filter,
  onFilterChange,
  onAck,
  onReopen,
  onExplain,
  onMute,
  onDeleteMute,
  onSelectDevice,
  onJumpToLogs,
}: Props) {
  const [expanded, setExpanded] = useState<Record<number, boolean>>({});
  const [muteMenuId, setMuteMenuId] = useState<number | null>(null);
  const [showMutes, setShowMutes] = useState(false);

  const toggleExpand = (id: number) =>
    setExpanded((prev) => ({ ...prev, [id]: !prev[id] }));

  return (
    <section className="space-y-3">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-1.5 flex-wrap">
          {(
            [
              ["all", "All Open"],
              ["suspicious", "Suspicious"],
              ["worth_a_look", "Worth a Look"],
              ["acknowledged", "Acknowledged"],
            ] as const
          ).map(([key, label]) => (
            <button
              key={key}
              onClick={() => onFilterChange(key)}
              className={`text-xs px-2.5 py-1 rounded-md border transition cursor-pointer ${
                filter === key
                  ? "border-[var(--primary)] bg-[var(--primary)]/15 text-[var(--fg)] font-medium"
                  : "border-[var(--border)] bg-[var(--card)] text-[var(--muted)] hover:text-[var(--fg)]"
              }`}
            >
              {label}
            </button>
          ))}
        </div>
        <button
          onClick={() => setShowMutes((s) => !s)}
          className="text-xs px-2.5 py-1 rounded-md bg-[var(--card)] border border-[var(--border)] hover:border-[var(--primary)] text-[var(--muted)] hover:text-[var(--fg)] transition cursor-pointer"
        >
          Mute Rules (<span className="mono">{mutes.length}</span>)
        </button>
      </div>

      {showMutes && (
        <div className="bg-[var(--card)] border border-[var(--border)] rounded-lg p-3.5 space-y-2">
          <div className="flex items-center justify-between">
            <span className="text-xs font-medium">Active Mute &amp; Allowlist Rules</span>
            <button
              onClick={() => setShowMutes(false)}
              className="text-xs text-[var(--muted)] hover:text-[var(--fg)] cursor-pointer"
            >
              Hide
            </button>
          </div>
          {mutes.length === 0 ? (
            <div className="text-xs text-[var(--muted)]">No active mute rules.</div>
          ) : (
            <div className="space-y-1.5 text-xs">
              {mutes.map((m) => (
                <div
                  key={m.id}
                  className="flex flex-wrap items-center justify-between gap-2 px-3 py-2 rounded bg-[var(--bg)] border border-[var(--border)]"
                >
                  <div className="mono">
                    <span>{m.rule_id}</span>
                    <span className="text-[var(--muted)]">
                      {" "}
                      • mac:{m.client_mac} • domain:{m.domain_suffix} •{" "}
                      {m.expires_at ? `until ${m.expires_at.slice(0, 16)}` : "permanent"}
                    </span>
                  </div>
                  <button
                    onClick={() => onDeleteMute(m.id)}
                    className="text-[var(--error)] hover:underline cursor-pointer"
                  >
                    Remove
                  </button>
                </div>
              ))}
            </div>
          )}
        </div>
      )}

      {alerts.length === 0 ? (
        <div className="bg-[var(--card)] border border-[var(--border)] rounded-lg p-8 text-center text-xs text-[var(--muted)]">
          All quiet — no alerts match this filter. Click <strong>+ Simulate Traffic</strong> in the
          header to generate sample OpenWrt events.
        </div>
      ) : (
        <div className="space-y-2.5">
          {alerts.map((a) => {
            const isExp = !!expanded[a.id];
            const domainHint =
              typeof a.evidence?.domain === "string" ? a.evidence.domain : "";
            return (
              <article
                key={a.id}
                className="bg-[var(--card)] border border-[var(--border)] rounded-lg p-4 space-y-3"
              >
                <div className="flex flex-wrap items-start justify-between gap-3">
                  <div className="space-y-1.5 min-w-0 flex-1">
                    <div className="flex flex-wrap items-center gap-2">
                      <SeverityPill severity={a.severity} />
                      <span className="mono text-xs text-[var(--muted)]">{a.rule_id}</span>
                      {a.hit_count > 1 && (
                        <span className="px-1.5 py-0.5 rounded bg-[var(--bg)] border border-[var(--border)] mono text-xs text-[var(--muted)]">
                          seen {a.hit_count}×
                        </span>
                      )}
                      <span className="mono text-xs text-[var(--muted)]">
                        {a.last_seen_at.replace("T", " ").slice(0, 19)}
                      </span>
                    </div>
                    <h3 className="text-sm font-semibold leading-snug">{a.title}</h3>
                    <p className="text-xs text-[var(--muted)] leading-relaxed">{a.summary}</p>
                  </div>

                  <div className="flex items-center gap-1.5 shrink-0 relative">
                    <button
                      onClick={() => onExplain(a.id)}
                      className="text-xs px-3 py-1.5 rounded-md bg-[var(--primary)] text-[var(--primary-fg)] font-medium hover:opacity-90 transition cursor-pointer"
                    >
                      ⚡ Explain
                    </button>
                    <div className="relative">
                      <button
                        onClick={() => setMuteMenuId(muteMenuId === a.id ? null : a.id)}
                        className="text-xs px-2.5 py-1.5 rounded-md bg-[var(--bg)] border border-[var(--border)] hover:border-[var(--primary)] transition cursor-pointer"
                      >
                        Mute ▾
                      </button>
                      {muteMenuId === a.id && (
                        <div className="absolute right-0 mt-1 w-56 rounded-lg bg-[var(--card)] border border-[var(--border)] shadow-xl p-1 z-20 text-xs">
                          <button
                            onClick={() => {
                              setMuteMenuId(null);
                              onMute(a, "24h");
                            }}
                            className="w-full text-left px-2.5 py-1.5 rounded hover:bg-[var(--bg)] cursor-pointer"
                          >
                            Mute rule for device (24h)
                          </button>
                          <button
                            onClick={() => {
                              setMuteMenuId(null);
                              onMute(a, "device");
                            }}
                            className="w-full text-left px-2.5 py-1.5 rounded hover:bg-[var(--bg)] cursor-pointer"
                          >
                            Mute rule for device forever
                          </button>
                          {domainHint && (
                            <button
                              onClick={() => {
                                setMuteMenuId(null);
                                onMute(a, "domain");
                              }}
                              className="w-full text-left px-2.5 py-1.5 rounded hover:bg-[var(--bg)] cursor-pointer truncate"
                            >
                              Allowlist {domainHint}
                            </button>
                          )}
                        </div>
                      )}
                    </div>
                    <button
                      onClick={() => (a.status === "open" ? onAck(a.id) : onReopen(a.id))}
                      className="text-xs px-2.5 py-1.5 rounded-md bg-[var(--bg)] border border-[var(--border)] hover:border-[var(--primary)] transition cursor-pointer"
                    >
                      {a.status === "open" ? "Ack" : "Reopen"}
                    </button>
                  </div>
                </div>

                <div className="flex flex-wrap items-center justify-between gap-2 pt-2 border-t border-[var(--border)]/60 text-xs">
                  <div className="flex items-center gap-3">
                    {a.client_mac && (
                      <button
                        onClick={() => onSelectDevice(a.client_mac!)}
                        className="text-[var(--primary)] hover:underline cursor-pointer mono"
                      >
                        {a.client_mac} {a.client_ip ? `(${a.client_ip})` : ""}
                      </button>
                    )}
                    {a.client_ip && a.client_ip !== "upstream" && (
                      <button
                        onClick={() => onJumpToLogs(a.client_ip!)}
                        className="text-[var(--muted)] hover:text-[var(--fg)] cursor-pointer"
                      >
                        View DNS logs →
                      </button>
                    )}
                  </div>
                  <button
                    onClick={() => toggleExpand(a.id)}
                    className="text-[var(--muted)] hover:text-[var(--fg)] cursor-pointer"
                  >
                    {isExp ? "Hide Evidence ▲" : "Show Evidence ▼"}
                  </button>
                </div>

                {isExp && (
                  <pre className="p-3 rounded-md bg-[var(--bg)] border border-[var(--border)] mono text-xs overflow-x-auto text-[var(--muted)]">
                    {JSON.stringify(a.evidence, null, 2)}
                  </pre>
                )}
              </article>
            );
          })}
        </div>
      )}
    </section>
  );
}
