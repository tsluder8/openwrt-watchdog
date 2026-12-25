import type { PaletteTabKey } from "../lib/commandPalette";
import {
  DESKTOP_RAIL_TABS,
  MOBILE_TAB_META,
  formatAlertBadgeCount,
  getAlertBadgeTone,
} from "../lib/mobileNav";
import { NavGlyph } from "./NavGlyph";

interface Props {
  activeTab: PaletteTabKey;
  onSelectTab: (tab: PaletteTabKey) => void;
  collectorDotClass: string;
  collectorTooltip: string;
  onlineDeviceCount?: number;
  totalDeviceCount?: number;
  activeAlertCount: number;
  totalOpenAlerts?: number;
  activeAlertWindowHours?: number;
  recentInfraSuspiciousOpen: number;
  activeDnsFilterCount: number;
}

export function DesktopGlyphRail({
  activeTab,
  onSelectTab,
  collectorDotClass,
  collectorTooltip,
  onlineDeviceCount,
  totalDeviceCount,
  activeAlertCount,
  totalOpenAlerts,
  activeAlertWindowHours = 6,
  recentInfraSuspiciousOpen,
  activeDnsFilterCount,
}: Props) {
  const alertBadgeText = formatAlertBadgeCount(activeAlertCount);
  const alertBadgeTone = getAlertBadgeTone({
    activeAlertCount,
    recentInfraSuspiciousOpen,
  });

  return (
    <aside
      aria-label="Primary navigation"
      className="hidden md:flex fixed inset-y-0 left-0 z-20 w-[76px] flex-col items-center bg-[#0e131d]/88 backdrop-blur-xl backdrop-saturate-150 border-r border-white/[0.09] shadow-[8px_0_28px_rgba(0,0,0,0.28)] px-1.5 py-3 select-none"
    >
      {/* Brand mark + live status indicator */}
      <div className="w-full flex flex-col items-center gap-1.5 pb-3 mb-2 border-b border-[var(--border)]/70">
        <button
          type="button"
          onClick={() => onSelectTab("overview")}
          className="w-10 h-10 rounded-xl overflow-hidden border border-[var(--border)] bg-[var(--card)] hover:border-[var(--primary)]/60 transition active:scale-95 cursor-pointer"
          title="OpenWrt Watchdog — Go to Overview"
          aria-label="Go to Overview"
        >
          <img
            src="/icons/watchdog-192.png"
            alt=""
            className="w-full h-full object-cover block"
          />
        </button>
        <span
          title={collectorTooltip}
          className={`w-2 h-2 rounded-full ${collectorDotClass} cursor-help`}
          aria-hidden="true"
        />
      </div>

      {/* Vertical Glyph Navigation */}
      <nav className="w-full flex-1 flex flex-col gap-1 overflow-y-auto overflow-x-hidden">
        {DESKTOP_RAIL_TABS.map((key) => {
          const meta = MOBILE_TAB_META[key];
          const isActive = activeTab === key;

          let title = meta.fullLabel;
          if (
            key === "devices" &&
            onlineDeviceCount != null &&
            totalDeviceCount != null
          ) {
            title = `Devices (${onlineDeviceCount}/${totalDeviceCount} online)`;
          } else if (key === "dns" && activeDnsFilterCount > 0) {
            title = `DNS (${activeDnsFilterCount} active filter${
              activeDnsFilterCount === 1 ? "" : "s"
            })`;
          } else if (key === "alerts") {
            title = `${activeAlertCount} active alert${
              activeAlertCount === 1 ? "" : "s"
            } in last ${activeAlertWindowHours}h${
              totalOpenAlerts != null ? ` (${totalOpenAlerts} total open)` : ""
            }`;
          }

          return (
            <button
              key={key}
              type="button"
              onClick={() => onSelectTab(key)}
              title={title}
              aria-current={isActive ? "page" : undefined}
              className={`relative w-full flex flex-col items-center justify-center gap-[3px] py-2 px-1 rounded-xl transition duration-150 active:scale-[0.94] cursor-pointer ${
                isActive
                  ? "text-[var(--primary)] bg-[var(--primary)]/12"
                  : "text-[var(--fg)]/55 hover:text-[var(--fg)]/88 hover:bg-white/[0.04]"
              }`}
            >
              {isActive && (
                <span
                  aria-hidden="true"
                  className="absolute -left-1.5 top-1/2 -translate-y-1/2 w-[3px] h-6 rounded-r-full bg-[var(--primary)] shadow-[0_0_10px_rgba(88,166,255,0.85)]"
                />
              )}
              <span className="relative w-7 h-6 flex items-center justify-center">
                <NavGlyph
                  name={key}
                  active={isActive}
                  className="w-[22px] h-[22px] block"
                />
                {key === "alerts" &&
                  alertBadgeText &&
                  alertBadgeTone !== "none" && (
                    <span
                      className={`absolute -top-1 -right-1.5 min-w-[16px] h-4 px-1 rounded-full text-[9.5px] font-bold leading-[14px] text-center mono border-[1.5px] border-[#0e131d] shadow-sm ${
                        alertBadgeTone === "error"
                          ? "bg-[var(--error)] text-white"
                          : "bg-[var(--warning)] text-[#0b0e14]"
                      }`}
                    >
                      {alertBadgeText}
                    </span>
                  )}
                {key === "dns" && activeDnsFilterCount > 0 && (
                  <span
                    aria-hidden="true"
                    className="absolute -top-0.5 -right-0.5 w-[7px] h-[7px] rounded-full bg-[var(--primary)] border-[1.5px] border-[#0e131d]"
                  />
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
      </nav>
    </aside>
  );
}
