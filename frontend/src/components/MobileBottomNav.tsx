import { useEffect, useState } from "react";
import type { PaletteTabKey } from "../lib/commandPalette";
import {
  MOBILE_OVERFLOW_TABS,
  MOBILE_PRIMARY_TABS,
  MOBILE_TAB_META,
  formatAlertBadgeCount,
  getAlertBadgeTone,
  getMoreButtonLabel,
  isOverflowTab,
} from "../lib/mobileNav";
import { NavGlyph } from "./NavGlyph";

type RefreshInterval = 0 | 10 | 30;

interface Props {
  activeTab: PaletteTabKey;
  onSelectTab: (tab: PaletteTabKey) => void;
  activeAlertCount: number;
  recentInfraSuspiciousOpen: number;
  activeDnsFilterCount: number;
  refreshSeconds: RefreshInterval;
  refreshing: boolean;
  simulatorEnabled: boolean;
  adminAuthEnabled: boolean;
  busy: boolean;
  onChangeRefreshSeconds: (sec: RefreshInterval) => void;
  onRefreshNow: () => void;
  onOpenSettings: () => void;
  onSimulate: () => void;
  onLogout: () => void;
}

export function MobileBottomNav({
  activeTab,
  onSelectTab,
  activeAlertCount,
  recentInfraSuspiciousOpen,
  activeDnsFilterCount,
  refreshSeconds,
  refreshing,
  simulatorEnabled,
  adminAuthEnabled,
  busy,
  onChangeRefreshSeconds,
  onRefreshNow,
  onOpenSettings,
  onSimulate,
  onLogout,
}: Props) {
  const [sheetOpen, setSheetOpen] = useState(false);

  useEffect(() => {
    if (!sheetOpen) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        setSheetOpen(false);
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [sheetOpen]);

  const inOverflow = isOverflowTab(activeTab);
  const moreActive = sheetOpen || inOverflow;
  const moreLabel = getMoreButtonLabel(activeTab);
  const alertBadgeText = formatAlertBadgeCount(activeAlertCount);
  const alertBadgeTone = getAlertBadgeTone({
    activeAlertCount,
    recentInfraSuspiciousOpen,
  });

  const handlePrimaryClick = (tab: PaletteTabKey) => {
    setSheetOpen(false);
    onSelectTab(tab);
  };

  const handleOverflowClick = (tab: PaletteTabKey) => {
    setSheetOpen(false);
    onSelectTab(tab);
  };

  const nextRefreshInterval = (): RefreshInterval =>
    refreshSeconds === 30 ? 10 : refreshSeconds === 10 ? 0 : 30;

  return (
    <>
      {/* Native "More" Bottom Sheet */}
      {sheetOpen && (
        <div
          className="md:hidden fixed inset-0 z-30 bg-[#04070c]/65 backdrop-blur-[4px]"
          onClick={() => setSheetOpen(false)}
          aria-hidden="true"
        />
      )}
      <div
        role="dialog"
        aria-modal={sheetOpen ? "true" : undefined}
        aria-label="More navigation and controls"
        aria-hidden={!sheetOpen}
        className={`md:hidden fixed inset-x-0 bottom-0 z-30 bg-[#121721]/96 backdrop-blur-2xl border-t border-white/12 rounded-t-[24px] px-4 pt-2.5 pb-[calc(1.25rem+env(safe-area-inset-bottom))] shadow-[0_-16px_40px_rgba(0,0,0,0.55)] transition-transform duration-250 ease-out ${
          sheetOpen
            ? "translate-y-0 pointer-events-auto"
            : "translate-y-full pointer-events-none"
        }`}
      >
        <div className="w-9 h-1 rounded-full bg-[var(--fg)]/22 mx-auto mb-3" />
        <div className="flex items-center justify-between px-1 mb-2">
          <span className="text-[11px] font-semibold uppercase tracking-wider text-[var(--muted)]">
            More Views
          </span>
          <button
            type="button"
            onClick={() => setSheetOpen(false)}
            className="text-xs font-medium text-[var(--primary)] px-2 py-0.5 rounded-md active:opacity-70 cursor-pointer"
          >
            Done
          </button>
        </div>

        <div className="space-y-1.5">
          {MOBILE_OVERFLOW_TABS.map((key) => {
            const meta = MOBILE_TAB_META[key];
            const isActive = activeTab === key;
            return (
              <button
                key={key}
                type="button"
                onClick={() => handleOverflowClick(key)}
                aria-current={isActive ? "page" : undefined}
                className={`w-full flex items-center gap-3 px-3 py-2.5 rounded-2xl border text-left transition active:scale-[0.99] cursor-pointer ${
                  isActive
                    ? "border-[var(--primary)]/55 bg-[var(--primary)]/12 text-[var(--fg)]"
                    : "border-[var(--border)] bg-[var(--bg)]/55 text-[var(--fg)] hover:border-[var(--primary)]/40"
                }`}
              >
                <span
                  className={`w-9 h-9 rounded-xl border flex items-center justify-center shrink-0 ${
                    isActive
                      ? "text-[var(--primary)] border-[var(--primary)]/35 bg-[var(--primary)]/14"
                      : "text-[var(--fg)]/85 border-[var(--border)] bg-[#161d2a]"
                  }`}
                >
                  <NavGlyph name={key} active={isActive} />
                </span>
                <div className="min-w-0 flex-1">
                  <div className="text-[13px] font-semibold leading-tight">
                    {meta.fullLabel}
                  </div>
                  <div className="text-[11px] text-[var(--muted)] mt-0.5 truncate">
                    {meta.sheetDescription}
                  </div>
                </div>
                {key === "dns" && activeDnsFilterCount > 0 && (
                  <span className="px-2 py-0.5 rounded-full text-[10px] font-semibold bg-[var(--primary)]/15 text-[var(--primary)] shrink-0">
                    {activeDnsFilterCount} filter{activeDnsFilterCount === 1 ? "" : "s"}
                  </span>
                )}
              </button>
            );
          })}
        </div>

        {/* Quick Controls tucked cleanly out of the mobile header */}
        <div className="mt-3 pt-3 border-t border-[var(--border)] grid grid-cols-2 gap-2">
          <button
            type="button"
            onClick={() => onChangeRefreshSeconds(nextRefreshInterval())}
            className="flex items-center justify-center gap-1.5 px-3 py-2 rounded-xl bg-[#161d2a] border border-[var(--border)] text-xs text-[var(--fg)]/90 active:scale-[0.98] transition cursor-pointer"
          >
            <span className="text-[var(--muted)]">Auto</span>
            <span className="mono font-medium text-[var(--primary)]">
              {refreshSeconds === 0 ? "Off" : `${refreshSeconds}s`}
            </span>
          </button>

          <button
            type="button"
            disabled={refreshing}
            onClick={() => {
              onRefreshNow();
              setSheetOpen(false);
            }}
            className="flex items-center justify-center gap-1.5 px-3 py-2 rounded-xl bg-[#161d2a] border border-[var(--border)] text-xs text-[var(--fg)]/90 disabled:opacity-50 active:scale-[0.98] transition cursor-pointer"
          >
            <span>{refreshing ? "Refreshing…" : "↻ Refresh now"}</span>
          </button>

          <button
            type="button"
            onClick={() => {
              setSheetOpen(false);
              onOpenSettings();
            }}
            className="flex items-center justify-center gap-1.5 px-3 py-2 rounded-xl bg-[#161d2a] border border-[var(--border)] text-xs text-[var(--fg)]/90 active:scale-[0.98] transition cursor-pointer"
          >
            <span>Settings</span>
          </button>

          {simulatorEnabled && (
            <button
              type="button"
              disabled={busy}
              onClick={() => {
                setSheetOpen(false);
                onSimulate();
              }}
              className="flex items-center justify-center gap-1.5 px-3 py-2 rounded-xl bg-[var(--primary)] text-[var(--primary-fg)] text-xs font-semibold disabled:opacity-50 active:scale-[0.98] transition cursor-pointer"
            >
              <span>{busy ? "Simulating…" : "+ Simulate"}</span>
            </button>
          )}

          {adminAuthEnabled && (
            <button
              type="button"
              onClick={() => {
                setSheetOpen(false);
                onLogout();
              }}
              className={`flex items-center justify-center gap-1.5 px-3 py-2 rounded-xl bg-[#161d2a] border border-[var(--error)]/40 text-xs text-[var(--error)] active:scale-[0.98] transition cursor-pointer ${
                simulatorEnabled ? "col-span-2" : ""
              }`}
            >
              <span>Sign Out</span>
            </button>
          )}
        </div>
      </div>

      {/* Docked Glass Bottom Navigation Bar */}
      <nav
        aria-label="Mobile navigation"
        className="md:hidden fixed inset-x-0 bottom-0 z-20 bg-[#0e131d]/88 backdrop-blur-xl backdrop-saturate-150 border-t border-white/[0.09] shadow-[0_-10px_28px_rgba(0,0,0,0.35)] px-1.5 pt-1.5 pb-[calc(0.45rem+env(safe-area-inset-bottom))] select-none"
        style={{ WebkitTapHighlightColor: "transparent" }}
      >
        <div className="flex items-stretch justify-around gap-0.5 max-w-lg mx-auto">
          {MOBILE_PRIMARY_TABS.map((key) => {
            const meta = MOBILE_TAB_META[key];
            const isActive = !sheetOpen && activeTab === key;
            return (
              <button
                key={key}
                type="button"
                onClick={() => handlePrimaryClick(key)}
                aria-current={isActive ? "page" : undefined}
                className={`relative flex-1 min-w-0 flex flex-col items-center justify-center gap-[3px] py-1 px-0.5 rounded-2xl transition duration-150 active:scale-[0.92] cursor-pointer ${
                  isActive
                    ? "text-[var(--primary)]"
                    : "text-[var(--fg)]/52 hover:text-[var(--fg)]/80"
                }`}
              >
                {isActive && (
                  <span
                    aria-hidden="true"
                    className="absolute -top-1.5 left-1/2 -translate-x-1/2 w-6 h-[2.5px] rounded-full bg-[var(--primary)] shadow-[0_0_10px_rgba(88,166,255,0.85)]"
                  />
                )}
                <span
                  className={`relative w-7 h-[25px] flex items-center justify-center transition-transform duration-200 ${
                    isActive ? "-translate-y-[1px] scale-[1.04]" : ""
                  }`}
                >
                  {isActive && (
                    <span
                      aria-hidden="true"
                      className="absolute -inset-x-1.5 -inset-y-0.5 rounded-full bg-[radial-gradient(circle,rgba(88,166,255,0.2)_0%,transparent_72%)] -z-10"
                    />
                  )}
                  <NavGlyph name={key} active={isActive} />
                  {key === "alerts" && alertBadgeText && alertBadgeTone !== "none" && (
                    <span
                      className={`absolute -top-0.5 -right-1.5 min-w-[16px] h-4 px-1 rounded-full text-[9.5px] font-bold leading-[14px] text-center mono border-[1.5px] border-[#0e131d] shadow-sm ${
                        alertBadgeTone === "error"
                          ? "bg-[var(--error)] text-white"
                          : "bg-[var(--warning)] text-[#0b0e14]"
                      }`}
                    >
                      {alertBadgeText}
                    </span>
                  )}
                </span>
                <span
                  className={`text-[10px] leading-[1.1] tracking-[0.01em] truncate max-w-full ${
                    isActive ? "font-semibold text-[#dbeafe]" : "font-medium"
                  }`}
                >
                  {meta.shortLabel}
                </span>
              </button>
            );
          })}

          {/* More overflow trigger */}
          <button
            type="button"
            onClick={() => setSheetOpen((open) => !open)}
            aria-expanded={sheetOpen}
            aria-haspopup="dialog"
            aria-current={inOverflow && !sheetOpen ? "page" : undefined}
            className={`relative flex-1 min-w-0 flex flex-col items-center justify-center gap-[3px] py-1 px-0.5 rounded-2xl transition duration-150 active:scale-[0.92] cursor-pointer ${
              moreActive
                ? "text-[var(--primary)]"
                : "text-[var(--fg)]/52 hover:text-[var(--fg)]/80"
            }`}
          >
            {moreActive && (
              <span
                aria-hidden="true"
                className="absolute -top-1.5 left-1/2 -translate-x-1/2 w-6 h-[2.5px] rounded-full bg-[var(--primary)] shadow-[0_0_10px_rgba(88,166,255,0.85)]"
              />
            )}
            <span
              className={`relative w-7 h-[25px] flex items-center justify-center transition-transform duration-200 ${
                moreActive ? "-translate-y-[1px] scale-[1.04]" : ""
              }`}
            >
              {moreActive && (
                <span
                  aria-hidden="true"
                  className="absolute -inset-x-1.5 -inset-y-0.5 rounded-full bg-[radial-gradient(circle,rgba(88,166,255,0.2)_0%,transparent_72%)] -z-10"
                />
              )}
              <NavGlyph name="more" active={moreActive} />
              {(inOverflow || activeDnsFilterCount > 0) && (
                <span
                  aria-hidden="true"
                  className="absolute top-0 right-0 w-[7px] h-[7px] rounded-full bg-[var(--primary)] border-[1.5px] border-[#0e131d]"
                />
              )}
            </span>
            <span
              className={`text-[10px] leading-[1.1] tracking-[0.01em] truncate max-w-full ${
                moreActive ? "font-semibold text-[#dbeafe]" : "font-medium"
              }`}
            >
              {moreLabel}
            </span>
          </button>
        </div>
      </nav>
    </>
  );
}
