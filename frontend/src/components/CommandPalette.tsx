import { useEffect, useMemo, useRef, useState } from "react";
import type { AlertItem, DeviceSummary } from "../api";
import {
  buildPaletteSearch,
  type PaletteAction,
  type PaletteBadgeTone,
  type PaletteTabKey,
} from "../lib/commandPalette";

interface CommandPaletteProps {
  open: boolean;
  onClose: () => void;
  devices: DeviceSummary[];
  alerts: AlertItem[];
  currentTab: PaletteTabKey;
  onAction: (action: PaletteAction) => void;
}

function badgeClass(tone: PaletteBadgeTone | undefined): string {
  switch (tone) {
    case "primary":
      return "bg-[var(--primary)]/15 text-[var(--primary)] border-[var(--primary)]/30";
    case "success":
      return "bg-[var(--success)]/15 text-[var(--success)] border-[var(--success)]/30";
    case "warning":
      return "bg-[var(--warning)]/15 text-[var(--warning)] border-[var(--warning)]/30";
    case "error":
      return "bg-[var(--error)]/15 text-[var(--error)] border-[var(--error)]/30";
    default:
      return "bg-[var(--bg)] text-[var(--muted)] border-[var(--border)]";
  }
}

export function CommandPalette({
  open,
  onClose,
  devices,
  alerts,
  currentTab,
  onAction,
}: CommandPaletteProps) {
  const [query, setQuery] = useState("");
  const [activeIndex, setActiveIndex] = useState(0);
  const inputRef = useRef<HTMLInputElement | null>(null);
  const optionRefs = useRef<Record<string, HTMLButtonElement | null>>({});

  const searchResult = useMemo(
    () =>
      buildPaletteSearch({
        query,
        devices,
        alerts,
        currentTab,
      }),
    [query, devices, alerts, currentTab]
  );

  const flatItems = searchResult.items;
  const clampedActiveIndex =
    flatItems.length === 0 ? -1 : Math.min(activeIndex, flatItems.length - 1);

  useEffect(() => {
    if (!open) return;
    setQuery("");
    setActiveIndex(0);
    const frame = window.requestAnimationFrame(() => {
      inputRef.current?.focus();
    });
    return () => window.cancelAnimationFrame(frame);
  }, [open]);

  useEffect(() => {
    setActiveIndex(0);
  }, [query]);

  useEffect(() => {
    if (!open || clampedActiveIndex < 0) return;
    const activeItem = flatItems[clampedActiveIndex];
    if (!activeItem) return;
    optionRefs.current[activeItem.id]?.scrollIntoView({
      block: "nearest",
    });
  }, [open, clampedActiveIndex, flatItems]);

  if (!open) return null;

  const executeItem = (index: number) => {
    const item = flatItems[index];
    if (!item) return;
    onClose();
    onAction(item.action);
  };

  const handleKeyDown = (e: React.KeyboardEvent) => {
    if (e.key === "Escape") {
      e.preventDefault();
      e.stopPropagation();
      onClose();
      return;
    }
    if (e.key === "ArrowDown") {
      e.preventDefault();
      if (flatItems.length > 0) {
        setActiveIndex((prev) => (prev + 1) % flatItems.length);
      }
      return;
    }
    if (e.key === "ArrowUp") {
      e.preventDefault();
      if (flatItems.length > 0) {
        setActiveIndex(
          (prev) => (prev - 1 + flatItems.length) % flatItems.length
        );
      }
      return;
    }
    if (e.key === "Enter") {
      if (clampedActiveIndex >= 0) {
        e.preventDefault();
        executeItem(clampedActiveIndex);
      }
    }
  };

  const activeItem =
    clampedActiveIndex >= 0 ? flatItems[clampedActiveIndex] : null;
  let runningIndex = 0;

  return (
    <div
      onClick={onClose}
      onKeyDown={handleKeyDown}
      role="dialog"
      aria-modal="true"
      aria-label="Command palette"
      className="fixed inset-0 z-50 bg-black/60 backdrop-blur-[1px] flex items-start justify-center p-4 pt-[12vh]"
    >
      <div
        onClick={(e) => e.stopPropagation()}
        className="w-full max-w-xl bg-[var(--card)] border border-[var(--border)] rounded-xl overflow-hidden shadow-2xl"
      >
        {/* Search Input */}
        <div className="px-4 py-3 border-b border-[var(--border)] flex items-center gap-2.5">
          <span className="text-xs text-[var(--muted)] shrink-0" aria-hidden="true">
            ⌘
          </span>
          <input
            ref={inputRef}
            type="text"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="Jump to tab, device (name/IP/MAC/port), open alert, or domain..."
            aria-label="Search tabs, devices, alerts, or DNS domains"
            aria-controls="command-palette-listbox"
            aria-activedescendant={
              activeItem ? `palette-option-${activeItem.id}` : undefined
            }
            className="w-full bg-transparent text-sm text-[var(--fg)] placeholder:text-[var(--muted)] focus:outline-none"
          />
          <button
            type="button"
            onClick={onClose}
            className="text-xs px-1.5 py-0.5 rounded bg-[var(--bg)] border border-[var(--border)] text-[var(--muted)] hover:text-[var(--fg)] mono shrink-0 cursor-pointer"
          >
            Esc
          </button>
        </div>

        {/* Results */}
        <div
          id="command-palette-listbox"
          role="listbox"
          className="max-h-[55vh] overflow-y-auto divide-y divide-[var(--border)]/60"
        >
          {searchResult.groups.length === 0 ? (
            <div className="px-4 py-8 text-center text-xs text-[var(--muted)]">
              No matching tabs, devices, open alerts, or DNS filters.
            </div>
          ) : (
            searchResult.groups.map(({ group, items }) => (
              <div key={group} className="py-1.5">
                <div className="px-3.5 py-1 text-[11px] font-medium uppercase tracking-wider text-[var(--muted)]">
                  {group}
                </div>
                {items.map((item) => {
                  const idx = runningIndex++;
                  const isActive = idx === clampedActiveIndex;
                  return (
                    <button
                      key={item.id}
                      id={`palette-option-${item.id}`}
                      ref={(el) => {
                        optionRefs.current[item.id] = el;
                      }}
                      type="button"
                      role="option"
                      aria-selected={isActive}
                      onMouseEnter={() => setActiveIndex(idx)}
                      onClick={() => executeItem(idx)}
                      className={`w-full text-left px-3.5 py-2 flex items-center justify-between gap-3 transition cursor-pointer ${
                        isActive
                          ? "bg-[var(--primary)]/15 text-[var(--fg)]"
                          : "text-[var(--fg)] hover:bg-[var(--bg)]/60"
                      }`}
                    >
                      <div className="min-w-0 flex-1">
                        <div className="text-xs font-medium truncate">
                          {item.title}
                        </div>
                        {item.subtitle && (
                          <div className="text-xs text-[var(--muted)] truncate mono">
                            {item.subtitle}
                          </div>
                        )}
                      </div>
                      {item.badge && (
                        <span
                          className={`px-2 py-0.5 rounded-full text-[11px] border shrink-0 ${badgeClass(
                            item.badgeTone
                          )}`}
                        >
                          {item.badge}
                        </span>
                      )}
                    </button>
                  );
                })}
              </div>
            ))
          )}
        </div>

        {/* Footer Hints */}
        <div className="px-4 py-2 border-t border-[var(--border)] bg-[var(--bg)]/50 flex flex-wrap items-center justify-between gap-2 text-[11px] text-[var(--muted)]">
          <div className="flex items-center gap-3">
            <span>
              <kbd className="mono px-1 py-0.5 rounded bg-[var(--card)] border border-[var(--border)]">
                ↑↓
              </kbd>{" "}
              navigate
            </span>
            <span>
              <kbd className="mono px-1 py-0.5 rounded bg-[var(--card)] border border-[var(--border)]">
                ↵
              </kbd>{" "}
              select
            </span>
            <span>
              <kbd className="mono px-1 py-0.5 rounded bg-[var(--card)] border border-[var(--border)]">
                Esc
              </kbd>{" "}
              close
            </span>
          </div>
          <span className="mono">Tip: type domain or dns:&lt;host&gt;</span>
        </div>
      </div>
    </div>
  );
}
