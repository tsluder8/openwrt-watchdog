import {
  formatDbSize,
  TAB_SECTION_LABELS,
  type RefreshInterval,
  type TabKey,
} from "../lib/dashboardMeta";

interface AppHeaderProps {
  tab: TabKey;
  onSelectTab: (tab: TabKey) => void;
  collectorStatus: string;
  collectorDotClass: string;
  collectorTooltip: string;
  openwrtVersion?: string | null;
  dbSizeBytes?: number;
  commandShortcutLabel: string;
  refreshSeconds: RefreshInterval;
  onChangeRefreshSeconds: (sec: RefreshInterval) => void;
  refreshing: boolean;
  onRefreshNow: () => void;
  onOpenCommandPalette: () => void;
  onOpenSettings: () => void;
  simulatorEnabled: boolean;
  busy: boolean;
  onSimulate: () => void;
  adminAuthEnabled: boolean;
  onLogout: () => void;
}

export function AppHeader({
  tab,
  onSelectTab,
  collectorStatus,
  collectorDotClass,
  collectorTooltip,
  openwrtVersion,
  dbSizeBytes,
  commandShortcutLabel,
  refreshSeconds,
  onChangeRefreshSeconds,
  refreshing,
  onRefreshNow,
  onOpenCommandPalette,
  onOpenSettings,
  simulatorEnabled,
  busy,
  onSimulate,
  adminAuthEnabled,
  onLogout,
}: AppHeaderProps) {
  return (
    <header className="sticky top-0 z-20 bg-[var(--bg)]/95 backdrop-blur border-b border-[var(--border)]">
      <div className="max-w-6xl mx-auto px-4 sm:px-6 py-2.5 md:py-3 flex flex-nowrap md:flex-wrap items-center justify-between gap-2.5 md:gap-3">
        <div className="flex items-center gap-2.5 md:gap-3 min-w-0 flex-1 md:flex-initial">
          <button
            type="button"
            onClick={() => onSelectTab("overview")}
            className="md:hidden w-8 h-8 rounded-lg shrink-0 cursor-pointer transition opacity-90 hover:opacity-100"
            title="Go to Overview"
            aria-label="Go to Overview"
          >
            <img
              src="/icons/watchdog-192.png"
              alt=""
              className="w-full h-full"
            />
          </button>
          <div className="min-w-0">
            <div className="flex items-center gap-2 flex-wrap">
              <h1 className="text-sm font-semibold tracking-tight flex items-center gap-1.5">
                <span className="md:hidden">{TAB_SECTION_LABELS[tab]}</span>
                <span className="hidden md:inline">OpenWrt Watchdog</span>
                <span className="hidden md:inline text-[var(--border)] font-normal">
                  /
                </span>
                <span className="hidden md:inline text-[var(--primary)]">
                  {TAB_SECTION_LABELS[tab]}
                </span>
              </h1>
              <span
                title={collectorTooltip}
                className="inline-flex items-center gap-1.5 text-xs px-2 py-0.5 rounded-full bg-[var(--card)] border border-[var(--border)] text-[var(--muted)] cursor-help"
              >
                <span
                  className={`w-1.5 h-1.5 rounded-full ${collectorDotClass}`}
                />
                <span className="capitalize text-[var(--fg)]">
                  {collectorStatus}
                </span>
              </span>
            </div>
            <p className="text-[11px] md:text-xs text-[var(--muted)] truncate">
              {openwrtVersion ? `${openwrtVersion} • ` : ""}
              SQLite WAL ({formatDbSize(dbSizeBytes)})
              <span className="hidden md:inline">
                {" "}
                • Passive Network Dashboard
              </span>
            </p>
          </div>
        </div>

        {/* Mobile Compact Header Actions */}
        <div className="flex md:hidden items-center gap-1.5 shrink-0">
          <button
            type="button"
            onClick={onOpenCommandPalette}
            title={`Open command palette (${commandShortcutLabel})`}
            aria-label="Search"
            className="w-8 h-8 rounded-[10px] bg-[var(--card)] border border-[var(--border)] hover:border-[var(--primary)] text-[var(--muted)] hover:text-[var(--fg)] inline-flex items-center justify-center transition active:scale-95 cursor-pointer"
          >
            <svg
              viewBox="0 0 24 24"
              className="w-4 h-4"
              fill="none"
              stroke="currentColor"
              strokeWidth="2"
              strokeLinecap="round"
              aria-hidden="true"
            >
              <circle cx="11" cy="11" r="7" />
              <path d="m20 20-3.5-3.5" />
            </svg>
          </button>
          <button
            type="button"
            onClick={onOpenSettings}
            title="Configure rule thresholds & webhook"
            aria-label="Settings"
            className="w-8 h-8 rounded-[10px] bg-[var(--card)] border border-[var(--border)] hover:border-[var(--primary)] text-[var(--muted)] hover:text-[var(--fg)] inline-flex items-center justify-center transition active:scale-95 cursor-pointer"
          >
            <svg
              viewBox="0 0 24 24"
              className="w-4 h-4"
              fill="none"
              stroke="currentColor"
              strokeWidth="1.9"
              strokeLinecap="round"
              strokeLinejoin="round"
              aria-hidden="true"
            >
              <path d="M12.22 2h-.44a2 2 0 0 0-2 2v.18a2 2 0 0 1-1 1.73l-.43.25a2 2 0 0 1-2 0l-.15-.08a2 2 0 0 0-2.73.73l-.22.38a2 2 0 0 0 .73 2.73l.15.1a2 2 0 0 1 1 1.72v.51a2 2 0 0 1-1 1.74l-.15.09a2 2 0 0 0-.73 2.73l.22.38a2 2 0 0 0 2.73.73l.15-.08a2 2 0 0 1 2 0l.43.25a2 2 0 0 1 1 1.73V20a2 2 0 0 0 2 2h.44a2 2 0 0 0 2-2v-.18a2 2 0 0 1 1-1.73l.43-.25a2 2 0 0 1 2 0l.15.08a2 2 0 0 0 2.73-.73l.22-.39a2 2 0 0 0-.73-2.73l-.15-.08a2 2 0 0 1-1-1.74v-.5a2 2 0 0 1 1-1.74l.15-.09a2 2 0 0 0 .73-2.73l-.22-.38a2 2 0 0 0-2.73-.73l-.15.08a2 2 0 0 1-2 0l-.43-.25a2 2 0 0 1-1-1.73V4a2 2 0 0 0-2-2z" />
              <circle cx="12" cy="12" r="3" />
            </svg>
          </button>
        </div>

        <div className="hidden md:flex flex-wrap items-center gap-2">
          {/* Auto-refresh selector */}
          <div className="inline-flex items-center rounded-md bg-[var(--card)] border border-[var(--border)] text-xs overflow-hidden">
            <span className="px-2 py-1 text-[var(--muted)] border-r border-[var(--border)]">
              Auto
            </span>
            {([0, 10, 30] as const).map((sec) => (
              <button
                key={sec}
                onClick={() => onChangeRefreshSeconds(sec)}
                className={`px-2 py-1 transition cursor-pointer ${
                  refreshSeconds === sec
                    ? "bg-[var(--primary)]/15 text-[var(--fg)] font-medium"
                    : "text-[var(--muted)] hover:text-[var(--fg)]"
                }`}
              >
                {sec === 0 ? "Off" : `${sec}s`}
              </button>
            ))}
          </div>

          <button
            type="button"
            onClick={onOpenCommandPalette}
            title={`Open command palette (${commandShortcutLabel})`}
            aria-label="Open command palette"
            className="inline-flex items-center gap-1.5 text-xs px-2.5 py-1.5 rounded-md bg-[var(--card)] border border-[var(--border)] hover:border-[var(--primary)] text-[var(--muted)] hover:text-[var(--fg)] transition cursor-pointer"
          >
            <span>Search</span>
            <kbd className="mono text-[11px] px-1 py-0.2 rounded bg-[var(--bg)] border border-[var(--border)] text-[var(--muted)]">
              {commandShortcutLabel}
            </kbd>
          </button>

          <button
            disabled={refreshing}
            onClick={onRefreshNow}
            title="Refresh now"
            className="text-xs px-2.5 py-1.5 rounded-md bg-[var(--card)] border border-[var(--border)] hover:border-[var(--primary)] disabled:opacity-50 transition cursor-pointer"
          >
            {refreshing ? "Refreshing..." : "↻ Refresh"}
          </button>

          <button
            onClick={onOpenSettings}
            title="Configure rule thresholds & webhook"
            className="inline-flex items-center gap-1.5 text-xs px-2.5 py-1.5 rounded-md bg-[var(--card)] border border-[var(--border)] hover:border-[var(--primary)] transition cursor-pointer"
          >
            <svg
              viewBox="0 0 24 24"
              className="w-3.5 h-3.5 text-[var(--muted)]"
              fill="none"
              stroke="currentColor"
              strokeWidth="2"
              strokeLinecap="round"
              strokeLinejoin="round"
              aria-hidden="true"
            >
              <path d="M12.22 2h-.44a2 2 0 0 0-2 2v.18a2 2 0 0 1-1 1.73l-.43.25a2 2 0 0 1-2 0l-.15-.08a2 2 0 0 0-2.73.73l-.22.38a2 2 0 0 0 .73 2.73l.15.1a2 2 0 0 1 1 1.72v.51a2 2 0 0 1-1 1.74l-.15.09a2 2 0 0 0-.73 2.73l.22.38a2 2 0 0 0 2.73.73l.15-.08a2 2 0 0 1 2 0l.43.25a2 2 0 0 1 1 1.73V20a2 2 0 0 0 2 2h.44a2 2 0 0 0 2-2v-.18a2 2 0 0 1 1-1.73l.43-.25a2 2 0 0 1 2 0l.15.08a2 2 0 0 0 2.73-.73l.22-.39a2 2 0 0 0-.73-2.73l-.15-.08a2 2 0 0 1-1-1.74v-.5a2 2 0 0 1 1-1.74l.15-.09a2 2 0 0 0 .73-2.73l-.22-.38a2 2 0 0 0-2.73-.73l-.15.08a2 2 0 0 1-2 0l-.43-.25a2 2 0 0 1-1-1.73V4a2 2 0 0 0-2-2z" />
              <circle cx="12" cy="12" r="3" />
            </svg>
            Settings
          </button>

          {simulatorEnabled && (
            <button
              disabled={busy}
              onClick={onSimulate}
              className="text-xs px-3 py-1.5 rounded-md bg-[var(--primary)] text-[var(--primary-fg)] font-medium hover:opacity-90 disabled:opacity-50 transition cursor-pointer"
            >
              {busy ? "Simulating..." : "+ Simulate Traffic"}
            </button>
          )}

          {adminAuthEnabled && (
            <button
              onClick={onLogout}
              className="text-xs px-3 py-1.5 rounded-md bg-[var(--card)] border border-[var(--border)] hover:border-[var(--error)] hover:text-[var(--error)] transition cursor-pointer"
            >
              Sign Out
            </button>
          )}
        </div>
      </div>
    </header>
  );
}
