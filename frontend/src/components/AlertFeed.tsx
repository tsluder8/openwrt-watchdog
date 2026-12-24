import { useEffect, useMemo, useRef, useState } from "react";
import type { AckAlertsFilter, AlertItem, MuteRule } from "../api";
import {
  countOpenAlertsBySeverity,
  countStaleOpenAlerts,
  findRuleIdForAlert,
  groupAlertsByRule,
  shouldDefaultToGrouped,
} from "../lib/alertGrouping";

interface Props {
  alerts: AlertItem[];
  mutes: MuteRule[];
  filter: "all" | "suspicious" | "worth_a_look" | "acknowledged";
  highlightedAlertId?: number | null;
  onFilterChange: (
    f: "all" | "suspicious" | "worth_a_look" | "acknowledged"
  ) => void;
  onAck: (id: number) => void;
  onAckAll: (filter?: AckAlertsFilter) => Promise<void>;
  onAckAndMuteRule: (
    ruleId: string,
    expiresHours: number | null
  ) => Promise<void>;
  onReopen: (id: number) => void;
  onExplain: (id: number) => void;
  onExplainAll: (opts?: { rule_id?: string }) => Promise<void>;
  onMute: (alert: AlertItem, mode: "24h" | "device" | "domain") => void;
  onCreateMute: (body: {
    rule_id: string;
    client_mac: string;
    domain_suffix: string;
    expires_hours: number | null;
    reason: string;
  }) => Promise<void>;
  onDeleteMute: (id: number) => void;
  onSelectDevice: (mac: string) => void;
  onJumpToLogs: (ip: string) => void;
}

const STALE_ALERT_HOURS = 6;
const MUTE_7D_HOURS = 24 * 7;

const KNOWN_RULES = [
  "*",
  "new_device",
  "suspicious_domain",
  "new_domain_burst",
  "query_spike",
  "nxdomain_burst",
  "servfail_spike",
  "doh_canary",
  "dns_tunneling",
  "wifi_auth_failure_burst",
  "weak_wifi_signal",
  "wan_down",
  "router_high_temp",
  "router_high_memory",
  "openwrt_update",
];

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
  highlightedAlertId = null,
  onFilterChange,
  onAck,
  onAckAll,
  onAckAndMuteRule,
  onReopen,
  onExplain,
  onExplainAll,
  onMute,
  onCreateMute,
  onDeleteMute,
  onSelectDevice,
  onJumpToLogs,
}: Props) {
  const [expanded, setExpanded] = useState<Record<number, boolean>>({});
  const [expandedGroups, setExpandedGroups] = useState<Record<string, boolean>>(
    {}
  );
  const [viewModeOverride, setViewModeOverride] = useState<
    "grouped" | "flat" | null
  >(null);
  const [muteMenuId, setMuteMenuId] = useState<number | null>(null);
  const [showMutes, setShowMutes] = useState(false);
  const [search, setSearch] = useState("");
  const [confirmAckAll, setConfirmAckAll] = useState(false);
  const [ackAllBusy, setAckAllBusy] = useState(false);
  const [scopedBusy, setScopedBusy] = useState<"worth_a_look" | "stale" | null>(
    null
  );
  const [explainAllBusy, setExplainAllBusy] = useState(false);
  const [busyRuleId, setBusyRuleId] = useState<string | null>(null);
  const lastScrolledAlertIdRef = useRef<number | null>(null);

  // Inline "+ Add Mute Rule" form state
  const [showAddMute, setShowAddMute] = useState(false);
  const [ruleId, setRuleId] = useState("*");
  const [clientMac, setClientMac] = useState("*");
  const [domainSuffix, setDomainSuffix] = useState("*");
  const [expiresHours, setExpiresHours] = useState("");
  const [reason, setReason] = useState("");
  const [muteBusy, setMuteBusy] = useState(false);

  const autoGrouped = useMemo(
    () => shouldDefaultToGrouped(alerts, filter),
    [alerts, filter]
  );
  const viewMode: "grouped" | "flat" =
    viewModeOverride ?? (autoGrouped ? "grouped" : "flat");

  const toggleExpand = (id: number) =>
    setExpanded((prev) => ({ ...prev, [id]: !prev[id] }));

  const toggleGroup = (targetRuleId: string) =>
    setExpandedGroups((prev) => ({
      ...prev,
      [targetRuleId]: !prev[targetRuleId],
    }));

  useEffect(() => {
    if (highlightedAlertId == null) {
      lastScrolledAlertIdRef.current = null;
      return;
    }
    setSearch("");
    setExpanded((prev) =>
      prev[highlightedAlertId] ? prev : { ...prev, [highlightedAlertId]: true }
    );
    const targetRule = findRuleIdForAlert(alerts, highlightedAlertId);
    if (targetRule) {
      setExpandedGroups((prev) =>
        prev[targetRule] ? prev : { ...prev, [targetRule]: true }
      );
    }
    if (lastScrolledAlertIdRef.current === highlightedAlertId) return;
    const frame = window.requestAnimationFrame(() => {
      const el = document.getElementById(`alert-card-${highlightedAlertId}`);
      if (el) {
        el.scrollIntoView({ behavior: "smooth", block: "nearest" });
        lastScrolledAlertIdRef.current = highlightedAlertId;
      }
    });
    return () => window.cancelAnimationFrame(frame);
  }, [highlightedAlertId, alerts, expandedGroups, viewMode]);

  const q = search.trim().toLowerCase();
  const visibleAlerts = useMemo(
    () =>
      alerts.filter((a) => {
        if (!q) return true;
        return (
          a.title.toLowerCase().includes(q) ||
          a.summary.toLowerCase().includes(q) ||
          a.rule_id.toLowerCase().includes(q) ||
          (a.client_ip || "").toLowerCase().includes(q) ||
          (a.client_mac || "").toLowerCase().includes(q)
        );
      }),
    [alerts, q]
  );

  const groups = useMemo(
    () => groupAlertsByRule(visibleAlerts),
    [visibleAlerts]
  );

  const activeSeverity: "suspicious" | "worth_a_look" | undefined =
    filter === "suspicious" || filter === "worth_a_look" ? filter : undefined;

  const worthALookCount = useMemo(
    () => countOpenAlertsBySeverity(alerts, "worth_a_look"),
    [alerts]
  );
  const staleCount = useMemo(
    () => countStaleOpenAlerts(alerts, STALE_ALERT_HOURS),
    [alerts]
  );

  const allGroupsExpanded =
    groups.length > 0 && groups.every((g) => !!expandedGroups[g.ruleId]);

  const handleToggleAllGroups = () => {
    const nextState = !allGroupsExpanded;
    setExpandedGroups((prev) => {
      const next = { ...prev };
      for (const g of groups) {
        next[g.ruleId] = nextState;
      }
      return next;
    });
  };

  const handleConfirmAckAll = async () => {
    setAckAllBusy(true);
    try {
      await onAckAll(activeSeverity ? { severity: activeSeverity } : {});
      setConfirmAckAll(false);
    } finally {
      setAckAllBusy(false);
    }
  };

  const handleAckWorthALook = async () => {
    setScopedBusy("worth_a_look");
    setConfirmAckAll(false);
    try {
      await onAckAll({ severity: "worth_a_look" });
    } finally {
      setScopedBusy(null);
    }
  };

  const handleClearStale = async () => {
    setScopedBusy("stale");
    setConfirmAckAll(false);
    try {
      await onAckAll({
        older_than_hours: STALE_ALERT_HOURS,
        ...(activeSeverity ? { severity: activeSeverity } : {}),
      });
    } finally {
      setScopedBusy(null);
    }
  };

  const handleAckRuleGroup = async (targetRuleId: string) => {
    setBusyRuleId(targetRuleId);
    try {
      await onAckAll({
        rule_id: targetRuleId,
        ...(activeSeverity ? { severity: activeSeverity } : {}),
      });
    } finally {
      setBusyRuleId((cur) => (cur === targetRuleId ? null : cur));
    }
  };

  const handleAckAndMuteGroup = async (
    targetRuleId: string,
    hours: number | null
  ) => {
    setBusyRuleId(targetRuleId);
    try {
      await onAckAndMuteRule(targetRuleId, hours);
    } finally {
      setBusyRuleId((cur) => (cur === targetRuleId ? null : cur));
    }
  };

  const handleExplainAllClick = async () => {
    setExplainAllBusy(true);
    try {
      await onExplainAll();
    } finally {
      setExplainAllBusy(false);
    }
  };

  const handleExplainGroupClick = async (targetRuleId: string) => {
    setBusyRuleId(targetRuleId);
    try {
      await onExplainAll({ rule_id: targetRuleId });
    } finally {
      setBusyRuleId((cur) => (cur === targetRuleId ? null : cur));
    }
  };

  const handleCreateMuteSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    const trimmedRule = ruleId.trim() || "*";
    setMuteBusy(true);
    try {
      const hrs = expiresHours.trim() ? parseInt(expiresHours.trim(), 10) : null;
      await onCreateMute({
        rule_id: trimmedRule,
        client_mac: clientMac.trim() || "*",
        domain_suffix: domainSuffix.trim() || "*",
        expires_hours: hrs && Number.isFinite(hrs) && hrs > 0 ? hrs : null,
        reason: reason.trim(),
      });
      setRuleId("*");
      setClientMac("*");
      setDomainSuffix("*");
      setExpiresHours("");
      setReason("");
      setShowAddMute(false);
    } finally {
      setMuteBusy(false);
    }
  };

  const renderAlertCard = (a: AlertItem) => {
    const isExp = !!expanded[a.id];
    const isHighlighted = highlightedAlertId === a.id;
    const domainHint =
      typeof a.evidence?.domain === "string" ? a.evidence.domain : "";
    return (
      <article
        key={a.id}
        id={`alert-card-${a.id}`}
        className={`bg-[var(--card)] border rounded-lg p-4 space-y-3 transition ${
          isHighlighted
            ? "border-[var(--primary)] ring-1 ring-[var(--primary)]/40"
            : "border-[var(--border)]"
        }`}
      >
        <div className="flex flex-wrap items-start justify-between gap-3">
          <div className="space-y-1.5 min-w-0 flex-1">
            <div className="flex flex-wrap items-center gap-2">
              <SeverityPill severity={a.severity} />
              <span className="mono text-xs text-[var(--muted)]">
                {a.rule_id}
              </span>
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
            <p className="text-xs text-[var(--muted)] leading-relaxed">
              {a.summary}
            </p>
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
              onClick={() =>
                a.status === "open" ? onAck(a.id) : onReopen(a.id)
              }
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
  };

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
              onClick={() => {
                setConfirmAckAll(false);
                onFilterChange(key);
              }}
              className={`text-xs px-2.5 py-1 rounded-md border transition cursor-pointer ${
                filter === key
                  ? "border-[var(--primary)] bg-[var(--primary)]/15 text-[var(--fg)] font-medium"
                  : "border-[var(--border)] bg-[var(--card)] text-[var(--muted)] hover:text-[var(--fg)]"
              }`}
            >
              {label}
            </button>
          ))}

          <div
            role="group"
            aria-label="Alert view mode"
            className="inline-flex items-center rounded-md bg-[var(--card)] border border-[var(--border)] text-xs overflow-hidden ml-1"
          >
            {(
              [
                ["grouped", "Grouped"],
                ["flat", "Flat"],
              ] as const
            ).map(([mode, label]) => (
              <button
                key={mode}
                type="button"
                aria-pressed={viewMode === mode}
                onClick={() => setViewModeOverride(mode)}
                className={`px-2.5 py-1 transition cursor-pointer ${
                  viewMode === mode
                    ? "bg-[var(--primary)]/15 text-[var(--fg)] font-medium"
                    : "text-[var(--muted)] hover:text-[var(--fg)]"
                }`}
              >
                {label}
              </button>
            ))}
          </div>

          {viewMode === "grouped" && groups.length > 1 && (
            <button
              type="button"
              onClick={handleToggleAllGroups}
              className="text-xs px-2 py-1 rounded-md border border-[var(--border)] bg-[var(--card)] text-[var(--muted)] hover:text-[var(--fg)] transition cursor-pointer"
            >
              {allGroupsExpanded ? "Collapse all" : "Expand all"}
            </button>
          )}
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <input
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            type="text"
            placeholder="Search alerts, rules, IP, MAC..."
            className="w-full sm:w-56 text-xs px-2.5 py-1 rounded-md bg-[var(--card)] border border-[var(--border)] text-[var(--fg)] placeholder:text-[var(--muted)] focus:outline-none focus:border-[var(--primary)]"
          />

          {alerts.length > 0 && (
            <button
              type="button"
              disabled={explainAllBusy}
              onClick={handleExplainAllClick}
              title="Send all matching alerts and extracted domains to the agent grouped by recommended actions"
              className="text-xs px-3 py-1 rounded-md bg-[var(--primary)] text-[var(--primary-fg)] font-medium hover:opacity-90 disabled:opacity-50 transition cursor-pointer"
            >
              {explainAllBusy ? (
                "Preparing..."
              ) : (
                <>
                  ⚡ Explain All (<span className="mono">{alerts.length}</span>)
                </>
              )}
            </button>
          )}

          {filter === "all" && worthALookCount > 0 && (
            <button
              type="button"
              disabled={scopedBusy !== null || ackAllBusy}
              onClick={handleAckWorthALook}
              className="text-xs px-2.5 py-1 rounded-md bg-[var(--card)] border border-[var(--border)] hover:border-[var(--warning)] text-[var(--muted)] hover:text-[var(--fg)] disabled:opacity-50 transition cursor-pointer"
            >
              {scopedBusy === "worth_a_look" ? (
                "Acking..."
              ) : (
                <>
                  Ack worth-a-look (
                  <span className="mono">{worthALookCount}</span>)
                </>
              )}
            </button>
          )}

          {filter !== "acknowledged" && staleCount > 0 && (
            <button
              type="button"
              disabled={scopedBusy !== null || ackAllBusy}
              onClick={handleClearStale}
              className="text-xs px-2.5 py-1 rounded-md bg-[var(--card)] border border-[var(--border)] hover:border-[var(--primary)] text-[var(--muted)] hover:text-[var(--fg)] disabled:opacity-50 transition cursor-pointer"
            >
              {scopedBusy === "stale" ? (
                "Clearing..."
              ) : (
                <>
                  Clear stale (&gt;{STALE_ALERT_HOURS}h) (
                  <span className="mono">{staleCount}</span>)
                </>
              )}
            </button>
          )}

          {filter !== "acknowledged" && alerts.length > 0 && (
            confirmAckAll ? (
              <div className="inline-flex items-center gap-1">
                <button
                  disabled={ackAllBusy}
                  onClick={handleConfirmAckAll}
                  className="text-xs px-2.5 py-1 rounded-md bg-[var(--warning)]/20 border border-[var(--warning)] text-[var(--warning)] font-medium hover:bg-[var(--warning)]/30 disabled:opacity-50 transition cursor-pointer"
                >
                  {ackAllBusy ? "Acking..." : `Confirm Ack (${alerts.length})`}
                </button>
                <button
                  onClick={() => setConfirmAckAll(false)}
                  className="text-xs px-2 py-1 rounded-md bg-[var(--card)] border border-[var(--border)] text-[var(--muted)] hover:text-[var(--fg)] cursor-pointer"
                >
                  Cancel
                </button>
              </div>
            ) : (
              <button
                onClick={() => setConfirmAckAll(true)}
                className="text-xs px-2.5 py-1 rounded-md bg-[var(--card)] border border-[var(--border)] hover:border-[var(--warning)] text-[var(--muted)] hover:text-[var(--fg)] transition cursor-pointer"
              >
                Ack All (<span className="mono">{alerts.length}</span>)
              </button>
            )
          )}

          <button
            onClick={() => setShowMutes((s) => !s)}
            className="text-xs px-2.5 py-1 rounded-md bg-[var(--card)] border border-[var(--border)] hover:border-[var(--primary)] text-[var(--muted)] hover:text-[var(--fg)] transition cursor-pointer"
          >
            Mute Rules (<span className="mono">{mutes.length}</span>)
          </button>
        </div>
      </div>

      {showMutes && (
        <div className="bg-[var(--card)] border border-[var(--border)] rounded-lg p-3.5 space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <span className="text-xs font-medium">
              Active Mute &amp; Allowlist Rules
            </span>
            <div className="flex items-center gap-2">
              <button
                onClick={() => setShowAddMute((v) => !v)}
                className="text-xs px-2.5 py-1 rounded-md bg-[var(--bg)] border border-[var(--primary)] text-[var(--primary)] hover:bg-[var(--primary)]/10 transition cursor-pointer"
              >
                {showAddMute ? "Cancel" : "+ Add Mute Rule"}
              </button>
              <button
                onClick={() => setShowMutes(false)}
                className="text-xs text-[var(--muted)] hover:text-[var(--fg)] cursor-pointer"
              >
                Hide
              </button>
            </div>
          </div>

          {showAddMute && (
            <form
              onSubmit={handleCreateMuteSubmit}
              className="p-3 rounded-md bg-[var(--bg)] border border-[var(--border)] space-y-2.5 text-xs"
            >
              <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-5 gap-2">
                <label className="space-y-1">
                  <span className="text-[var(--muted)]">Rule ID</span>
                  <input
                    list="watchdog-rule-ids"
                    value={ruleId}
                    onChange={(e) => setRuleId(e.target.value)}
                    placeholder="* or rule_id"
                    required
                    className="w-full px-2 py-1.5 rounded bg-[var(--card)] border border-[var(--border)] text-[var(--fg)] mono focus:outline-none focus:border-[var(--primary)]"
                  />
                  <datalist id="watchdog-rule-ids">
                    {KNOWN_RULES.map((r) => (
                      <option key={r} value={r} />
                    ))}
                  </datalist>
                </label>
                <label className="space-y-1">
                  <span className="text-[var(--muted)]">Client MAC</span>
                  <input
                    value={clientMac}
                    onChange={(e) => setClientMac(e.target.value)}
                    placeholder="* or aa:bb:cc:..."
                    className="w-full px-2 py-1.5 rounded bg-[var(--card)] border border-[var(--border)] text-[var(--fg)] mono focus:outline-none focus:border-[var(--primary)]"
                  />
                </label>
                <label className="space-y-1">
                  <span className="text-[var(--muted)]">Domain Suffix</span>
                  <input
                    value={domainSuffix}
                    onChange={(e) => setDomainSuffix(e.target.value)}
                    placeholder="* or example.com"
                    className="w-full px-2 py-1.5 rounded bg-[var(--card)] border border-[var(--border)] text-[var(--fg)] mono focus:outline-none focus:border-[var(--primary)]"
                  />
                </label>
                <label className="space-y-1">
                  <span className="text-[var(--muted)]">Expires (hrs)</span>
                  <input
                    type="number"
                    min={1}
                    max={8760}
                    value={expiresHours}
                    onChange={(e) => setExpiresHours(e.target.value)}
                    placeholder="Forever"
                    className="w-full px-2 py-1.5 rounded bg-[var(--card)] border border-[var(--border)] text-[var(--fg)] mono focus:outline-none focus:border-[var(--primary)]"
                  />
                </label>
                <label className="space-y-1">
                  <span className="text-[var(--muted)]">Reason</span>
                  <input
                    value={reason}
                    onChange={(e) => setReason(e.target.value)}
                    placeholder="Expected IoT traffic"
                    className="w-full px-2 py-1.5 rounded bg-[var(--card)] border border-[var(--border)] text-[var(--fg)] focus:outline-none focus:border-[var(--primary)]"
                  />
                </label>
              </div>
              <div className="flex justify-end">
                <button
                  type="submit"
                  disabled={muteBusy}
                  className="px-3 py-1.5 rounded-md bg-[var(--primary)] text-[var(--primary-fg)] font-medium hover:opacity-90 disabled:opacity-50 transition cursor-pointer"
                >
                  {muteBusy ? "Creating..." : "Create Mute Rule"}
                </button>
              </div>
            </form>
          )}

          {mutes.length === 0 ? (
            <div className="text-xs text-[var(--muted)]">
              No active mute rules.
            </div>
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
                      {m.expires_at
                        ? `until ${m.expires_at.slice(0, 16)}`
                        : "permanent"}
                    </span>
                    {m.reason && (
                      <span className="text-[var(--muted)] font-sans">
                        {" "}
                        — {m.reason}
                      </span>
                    )}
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

      {visibleAlerts.length === 0 ? (
        <div className="bg-[var(--card)] border border-[var(--border)] rounded-lg p-8 text-center text-xs text-[var(--muted)]">
          {q
            ? "No alerts match your search query."
            : "All quiet — no alerts match this filter."}
        </div>
      ) : viewMode === "grouped" ? (
        <div className="space-y-2.5">
          {groups.map((group) => {
            const isGroupExpanded = !!expandedGroups[group.ruleId];
            const isGroupBusy = busyRuleId === group.ruleId;
            const hasHighlighted =
              highlightedAlertId != null &&
              group.alerts.some((a) => a.id === highlightedAlertId);
            return (
              <div
                key={group.ruleId}
                className={`bg-[var(--card)] border rounded-lg overflow-hidden transition ${
                  hasHighlighted
                    ? "border-[var(--primary)]"
                    : "border-[var(--border)]"
                }`}
              >
                <div className="px-4 py-3 flex flex-wrap items-center justify-between gap-3">
                  <button
                    type="button"
                    aria-expanded={isGroupExpanded}
                    onClick={() => toggleGroup(group.ruleId)}
                    className="flex flex-wrap items-center gap-2 min-w-0 flex-1 text-left cursor-pointer group"
                  >
                    <span className="text-xs text-[var(--muted)] w-3 text-center">
                      {isGroupExpanded ? "▾" : "▸"}
                    </span>
                    <SeverityPill severity={group.highestSeverity} />
                    <span className="text-sm font-semibold group-hover:text-[var(--primary)] transition">
                      {group.label}
                    </span>
                    <span className="mono text-xs text-[var(--muted)]">
                      {group.ruleId}
                    </span>
                    <span className="px-1.5 py-0.5 rounded bg-[var(--bg)] border border-[var(--border)] mono text-xs text-[var(--fg)]">
                      {group.alertCount}{" "}
                      {group.alertCount === 1 ? "alert" : "alerts"}
                    </span>
                    {group.totalHits > group.alertCount && (
                      <span className="px-1.5 py-0.5 rounded bg-[var(--bg)] border border-[var(--border)] mono text-xs text-[var(--muted)]">
                        {group.totalHits} hits
                      </span>
                    )}
                    {group.uniqueDevices > 0 && (
                      <span className="text-xs text-[var(--muted)]">
                        {group.uniqueDevices}{" "}
                        {group.uniqueDevices === 1 ? "device" : "devices"}
                      </span>
                    )}
                    {group.latestSeenAt && (
                      <span className="mono text-xs text-[var(--muted)]">
                        latest {group.latestSeenAt.replace("T", " ").slice(0, 19)}
                      </span>
                    )}
                  </button>

                  <div className="flex flex-wrap items-center gap-1.5 shrink-0">
                    <button
                      type="button"
                      disabled={isGroupBusy}
                      onClick={() => handleExplainGroupClick(group.ruleId)}
                      title={`Explain all ${group.alertCount} ${group.ruleId} alert(s) grouped by recommended action`}
                      className="text-xs px-2.5 py-1 rounded-md bg-[var(--primary)]/15 border border-[var(--primary)]/50 hover:border-[var(--primary)] text-[var(--primary)] font-medium disabled:opacity-50 transition cursor-pointer"
                    >
                      ⚡ Explain
                    </button>
                    {filter !== "acknowledged" && group.openCount > 0 && (
                      <>
                        <button
                          type="button"
                          disabled={isGroupBusy}
                          onClick={() => handleAckRuleGroup(group.ruleId)}
                          className="text-xs px-2.5 py-1 rounded-md bg-[var(--bg)] border border-[var(--border)] hover:border-[var(--primary)] text-[var(--fg)] disabled:opacity-50 transition cursor-pointer"
                        >
                          {isGroupBusy ? "Working..." : "Ack all"}
                        </button>
                        <button
                          type="button"
                          disabled={isGroupBusy}
                          onClick={() =>
                            handleAckAndMuteGroup(group.ruleId, MUTE_7D_HOURS)
                          }
                          className="text-xs px-2.5 py-1 rounded-md bg-[var(--bg)] border border-[var(--border)] hover:border-[var(--warning)] text-[var(--muted)] hover:text-[var(--fg)] disabled:opacity-50 transition cursor-pointer"
                        >
                          Ack &amp; Mute 7d
                        </button>
                        <button
                          type="button"
                          disabled={isGroupBusy}
                          onClick={() =>
                            handleAckAndMuteGroup(group.ruleId, null)
                          }
                          className="text-xs px-2.5 py-1 rounded-md bg-[var(--bg)] border border-[var(--border)] hover:border-[var(--error)] text-[var(--muted)] hover:text-[var(--fg)] disabled:opacity-50 transition cursor-pointer"
                        >
                          Ack &amp; Mute Forever
                        </button>
                      </>
                    )}
                  </div>
                </div>

                {isGroupExpanded && (
                  <div className="border-t border-[var(--border)]/70 p-3 space-y-2.5 bg-[var(--bg)]/40">
                    {group.alerts.map((a) => renderAlertCard(a))}
                  </div>
                )}
              </div>
            );
          })}
        </div>
      ) : (
        <div className="space-y-2.5">
          {visibleAlerts.map((a) => renderAlertCard(a))}
        </div>
      )}
    </section>
  );
}
