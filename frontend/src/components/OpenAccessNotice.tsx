import { useState } from "react";
import {
  readNoticeDismissed,
  saveNoticeDismissed,
  shouldShowOpenAccessNotice,
} from "../lib/openAccess";

export function OpenAccessNotice({
  adminAuthEnabled,
}: {
  adminAuthEnabled: boolean;
}) {
  const [dismissed, setDismissed] = useState(readNoticeDismissed);

  if (
    !shouldShowOpenAccessNotice(
      window.location.hostname,
      adminAuthEnabled,
      dismissed
    )
  ) {
    return null;
  }

  return (
    <div
      role="status"
      className="flex items-start justify-between gap-3 px-3 py-2 rounded-md bg-[var(--warning)]/10 border border-[var(--warning)]/30 text-xs"
    >
      <p className="leading-relaxed">
        <span className="font-medium text-[var(--warning)]">
          Sign-in is off.
        </span>{" "}
        Anyone who can open this address can read your DNS history and change
        settings.{" "}
        <a
          href="https://github.com/tsluder8/openwrt-watchdog/blob/main/docs/remote-access.md"
          target="_blank"
          rel="noreferrer"
          className="underline hover:text-[var(--primary)]"
        >
          Turn on sign-in
        </a>
      </p>
      <button
        type="button"
        onClick={() => {
          saveNoticeDismissed();
          setDismissed(true);
        }}
        className="shrink-0 px-2 py-0.5 rounded text-[var(--muted)] hover:text-[var(--fg)] cursor-pointer"
      >
        Dismiss
      </button>
    </div>
  );
}
