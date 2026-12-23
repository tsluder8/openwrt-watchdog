import { useState } from "react";
import type { LogUploads } from "../api";
import {
  CLOSE_COMMAND,
  DOCS_URL,
  plainPortsNotice,
  readPlainPortsDismissed,
  savePlainPortsDismissed,
} from "../lib/routerUploads";

/** The exact step for closing the plain ports. Also used in the Router uploads card. */
export function ClosePlainPortsSteps() {
  return (
    <>
      <p>
        On the Watchdog computer, run the start command you normally use, with one setting
        added. Keep your other settings: any you leave out goes back to its default.
      </p>
      <pre className="p-2 rounded-md bg-[var(--bg)] border border-[var(--border)] mono text-[11px] text-[var(--fg)] whitespace-pre-wrap break-words">
        {CLOSE_COMMAND}
      </pre>
      <p>
        <a
          href={`${DOCS_URL}#close-the-plain-ports`}
          target="_blank"
          rel="noreferrer"
          className="underline hover:text-[var(--primary)]"
        >
          How to list your current settings, and how to go back
        </a>
      </p>
    </>
  );
}

export function PlainPortsNotice({ uploads }: { uploads: LogUploads | null }) {
  const [dismissed, setDismissed] = useState(readPlainPortsDismissed);
  const kind = plainPortsNotice(uploads, dismissed);

  if (kind === "no_way_in") {
    return (
      <div
        role="status"
        className="px-3 py-2 rounded-md bg-[var(--warning)]/10 border border-[var(--warning)]/30 text-xs leading-relaxed"
      >
        <span className="font-medium text-[var(--warning)]">
          The router cannot send data.
        </span>{" "}
        The plain ports are closed, and the encrypted port{" "}
        {uploads?.ports.encrypted_status === "error" ? (
          <>
            is not working. <code className="mono">podman logs openwrt-watchdog</code> says
            why.
          </>
        ) : (
          "is turned off, or was in use when Watchdog started."
        )}{" "}
        To open the plain ports again, start Watchdog with{" "}
        <code className="mono">WATCHDOG_PLAIN_INGEST=1</code>.
      </div>
    );
  }
  if (kind !== "safe_to_close") return null;

  return (
    <div
      role="status"
      className="flex items-start justify-between gap-3 px-3 py-2 rounded-md bg-[var(--card)] border border-[var(--border)] text-xs"
    >
      <div className="min-w-0 space-y-1.5 leading-relaxed text-[var(--muted)]">
        <p>
          <span className="font-medium text-[var(--fg)]">
            You can close the unencrypted ports.
          </span>{" "}
          Your router uploads encrypted, and nothing has used them for a day. Closing them
          keeps forged log lines out.
        </p>
        <ClosePlainPortsSteps />
      </div>
      <button
        type="button"
        onClick={() => {
          savePlainPortsDismissed();
          setDismissed(true);
        }}
        className="shrink-0 px-2 py-0.5 rounded text-[var(--muted)] hover:text-[var(--fg)] cursor-pointer"
      >
        Dismiss
      </button>
    </div>
  );
}
