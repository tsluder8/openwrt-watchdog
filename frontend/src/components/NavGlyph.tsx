import type { PaletteTabKey } from "../lib/commandPalette";

export type NavGlyphKey = PaletteTabKey | "more";

interface Props {
  name: NavGlyphKey;
  active: boolean;
  className?: string;
}

export function NavGlyph({
  name,
  active,
  className = "w-[23px] h-[23px] block",
}: Props) {
  const fillClass = active
    ? "opacity-25 transition-opacity duration-200"
    : "opacity-0 transition-opacity duration-200";

  const common = {
    className,
    viewBox: "0 0 24 24",
    fill: "none",
    stroke: "currentColor",
    strokeWidth: 1.75,
    strokeLinecap: "round" as const,
    strokeLinejoin: "round" as const,
    "aria-hidden": true,
  };

  switch (name) {
    case "overview":
      return (
        <svg {...common}>
          <rect
            className={fillClass}
            x="3.25"
            y="3.25"
            width="7.75"
            height="9.75"
            rx="2.4"
            fill="currentColor"
            stroke="none"
          />
          <rect
            className={fillClass}
            x="13"
            y="11"
            width="7.75"
            height="9.75"
            rx="2.4"
            fill="currentColor"
            stroke="none"
          />
          <rect x="3.25" y="3.25" width="7.75" height="9.75" rx="2.4" />
          <rect x="13" y="3.25" width="7.75" height="5.5" rx="2.2" />
          <rect x="13" y="11" width="7.75" height="9.75" rx="2.4" />
          <rect x="3.25" y="15.25" width="7.75" height="5.5" rx="2.2" />
        </svg>
      );
    case "router":
      return (
        <svg {...common}>
          <rect
            className={fillClass}
            x="3"
            y="13.5"
            width="18"
            height="6.75"
            rx="2.5"
            fill="currentColor"
            stroke="none"
          />
          <rect x="3" y="13.5" width="18" height="6.75" rx="2.5" />
          <path d="M12 13.5V10.5" />
          <path d="M8.6 8.6a4.9 4.9 0 0 1 6.8 0" />
          <path d="M5.7 5.8a9 9 0 0 1 12.6 0" />
          <circle cx="7.25" cy="16.9" r="0.95" fill="currentColor" stroke="none" />
          <circle cx="10.75" cy="16.9" r="0.95" fill="currentColor" stroke="none" />
          <path d="M14.75 16.9h2.75" />
        </svg>
      );
    case "devices":
      return (
        <svg {...common}>
          <path
            className={fillClass}
            d="M4.8 5h10.4A1.8 1.8 0 0 1 17 6.8v.4h-2a2.2 2.2 0 0 0-2.2 2.2v5.1H4.8A1.8 1.8 0 0 1 3 12.7V6.8A1.8 1.8 0 0 1 4.8 5Z"
            fill="currentColor"
            stroke="none"
          />
          <rect
            className={fillClass}
            x="15"
            y="9.5"
            width="6"
            height="10.5"
            rx="1.6"
            fill="currentColor"
            stroke="none"
          />
          <path d="M12.5 14.5H4.8A1.8 1.8 0 0 1 3 12.7V6.8A1.8 1.8 0 0 1 4.8 5h10.4A1.8 1.8 0 0 1 17 6.8V7.2" />
          <path d="M2.25 17.5H12.5" />
          <rect x="15" y="9.5" width="6" height="10.5" rx="1.6" />
          <path d="M17.4 17.4h1.2" />
        </svg>
      );
    case "dns":
      return (
        <svg {...common}>
          <circle
            className={fillClass}
            cx="12"
            cy="12"
            r="8.5"
            fill="currentColor"
            stroke="none"
          />
          <circle cx="12" cy="12" r="8.5" />
          <ellipse cx="12" cy="12" rx="3.7" ry="8.5" />
          <path d="M3.9 9.2h16.2" />
          <path d="M3.9 14.8h16.2" />
        </svg>
      );
    case "alerts":
      return (
        <svg {...common}>
          <path
            className={fillClass}
            d="M6.2 10.2a5.8 5.8 0 0 1 11.6 0c0 3.7 1.3 5.2 2 6.2H4.2c.7-1 2-2.5 2-6.2Z"
            fill="currentColor"
            stroke="none"
          />
          <path d="M6.2 10.2a5.8 5.8 0 0 1 11.6 0c0 3.7 1.3 5.2 2 6.2H4.2c.7-1 2-2.5 2-6.2Z" />
          <path d="M9.7 19.2a2.5 2.5 0 0 0 4.6 0" />
          <path d="M12 3.2v1.2" />
        </svg>
      );
    case "topology":
      return (
        <svg {...common}>
          <circle
            className={fillClass}
            cx="12"
            cy="5.5"
            r="2.6"
            fill="currentColor"
            stroke="none"
          />
          <circle
            className={fillClass}
            cx="5.5"
            cy="18.2"
            r="2.3"
            fill="currentColor"
            stroke="none"
          />
          <circle
            className={fillClass}
            cx="18.5"
            cy="18.2"
            r="2.3"
            fill="currentColor"
            stroke="none"
          />
          <circle cx="12" cy="5.5" r="2.6" />
          <circle cx="5.5" cy="18.2" r="2.3" />
          <circle cx="12" cy="18.2" r="2.3" />
          <circle cx="18.5" cy="18.2" r="2.3" />
          <path d="M12 8.1v7.8" />
          <path d="M12 11.8H6.8a1.3 1.3 0 0 0-1.3 1.3v2.8" />
          <path d="M12 11.8h5.2a1.3 1.3 0 0 1 1.3 1.3v2.8" />
        </svg>
      );
    case "context":
      return (
        <svg {...common}>
          <rect
            className={fillClass}
            x="4.25"
            y="3.25"
            width="15.5"
            height="17.5"
            rx="3"
            fill="currentColor"
            stroke="none"
          />
          <rect x="4.25" y="3.25" width="15.5" height="17.5" rx="3" />
          <path d="m8.25 10 2.5 2.25-2.5 2.25" />
          <path d="M12.5 14.5h3.25" />
          <path d="M8.25 7h7.5" />
        </svg>
      );
    case "more":
      return (
        <svg {...common}>
          <circle
            className={fillClass}
            cx="12"
            cy="12"
            r="8.5"
            fill="currentColor"
            stroke="none"
          />
          <circle cx="7.2" cy="12" r="1.45" fill="currentColor" stroke="none" />
          <circle cx="12" cy="12" r="1.45" fill="currentColor" stroke="none" />
          <circle cx="16.8" cy="12" r="1.45" fill="currentColor" stroke="none" />
          <circle cx="12" cy="12" r="8.5" strokeOpacity="0.72" />
        </svg>
      );
  }
}
