import { useCallback, useEffect, useRef, useState } from "react";
import { ApiError, api, type PairingCode, type PairingState } from "../api";
import {
  buildPairingLink,
  formatCode,
  formatCountdown,
  phoneAddresses,
} from "../lib/pairing";
import { startPollLoop } from "../lib/pollLoop";

const HELP_URL =
  "https://github.com/tsluder8/openwrt-watchdog/blob/main/docs/remote-access.md#set-it-up";
const POLL_MS = 3000;

const BUTTON =
  "text-xs px-3 py-1.5 rounded-md bg-[var(--bg)] border border-[var(--border)] hover:border-[var(--primary)] transition cursor-pointer";
const PRIMARY_BUTTON =
  "text-xs px-3.5 py-1.5 rounded-md bg-[var(--primary)] text-[var(--primary-fg)] font-medium hover:opacity-90 transition cursor-pointer";

export function AddDevice({ adminAuthEnabled }: { adminAuthEnabled: boolean }) {
  const [open, setOpen] = useState(false);
  if (!adminAuthEnabled) return null;
  return (
    <div className="space-y-3 pt-4 border-t border-[var(--border)]">
      <div className="space-y-1">
        <h4 className="text-xs font-semibold text-[var(--muted)] uppercase tracking-wider">
          Add a device
        </h4>
        <p className="text-[11px] text-[var(--muted)]">
          Sign in a phone or another browser with a one-time code. It never sees the
          admin token.
        </p>
      </div>
      <button type="button" onClick={() => setOpen(true)} className={BUTTON}>
        Add a device
      </button>
      {open && <AddDeviceDialog onClose={() => setOpen(false)} />}
    </div>
  );
}

function AddDeviceDialog({ onClose }: { onClose: () => void }) {
  const dialogRef = useRef<HTMLDialogElement | null>(null);
  const [addresses, setAddresses] = useState<string[] | null>(null);
  const [address, setAddress] = useState("");
  const [code, setCode] = useState<PairingCode | null>(null);
  const [state, setState] = useState<PairingState>("open");
  const [secondsLeft, setSecondsLeft] = useState(0);
  const [error, setError] = useState<string | null>(null);
  // Changes when a newer request starts or the dialog closes.
  const requestRef = useRef(0);
  const openIdRef = useRef<string | null>(null);
  const endsAtRef = useRef(0);

  const syncCountdown = useCallback((expiresIn: number) => {
    endsAtRef.current = Date.now() + expiresIn * 1000;
    setSecondsLeft(expiresIn);
  }, []);

  const start = useCallback(async () => {
    const request = ++requestRef.current;
    setCode(null);
    setError(null);
    try {
      const configured = await api.getPairingAddresses();
      if (request !== requestRef.current) return;
      const usable = phoneAddresses(window.location, configured.addresses);
      setAddresses(usable);
      setAddress((current) => (usable.includes(current) ? current : usable[0] ?? ""));
      if (usable.length === 0) return;
      const created = await api.createPairingCode();
      if (request !== requestRef.current) {
        api.cancelPairingCode(created.id).catch(() => undefined);
        return;
      }
      openIdRef.current = created.id;
      syncCountdown(created.expires_in);
      setState("open");
      setCode(created);
    } catch (e) {
      // An expired session already brings up the sign-in page.
      if (e instanceof ApiError && e.status === 401) return;
      if (request === requestRef.current) {
        setError(`Could not make a code: ${(e as Error).message}`);
      }
    }
  }, [syncCountdown]);

  // Closing in any way cancels the code: nobody can see it anymore.
  useEffect(() => {
    dialogRef.current?.showModal();
    void start();
    return () => {
      requestRef.current += 1;
      if (openIdRef.current) {
        api.cancelPairingCode(openIdRef.current).catch(() => undefined);
        openIdRef.current = null;
      }
    };
  }, [start]);

  const codeId = code?.id;
  useEffect(() => {
    if (!codeId || state !== "open") return;
    const end = (next: PairingState) => {
      openIdRef.current = null;
      setState(next);
    };
    const poll = startPollLoop(async () => {
      try {
        const status = await api.getPairingState(codeId);
        if (openIdRef.current !== codeId) return;
        if (status.state === "open") syncCountdown(status.expires_in);
        else end(status.state);
      } catch {
        // Unreachable for now. The code expires in any case.
        if (Date.now() >= endsAtRef.current) end("expired");
      }
    }, POLL_MS);
    const timer = setInterval(
      () => setSecondsLeft((endsAtRef.current - Date.now()) / 1000),
      1000
    );
    return () => {
      poll.stop();
      clearInterval(timer);
    };
  }, [codeId, state, syncCountdown]);

  return (
    <dialog
      ref={dialogRef}
      onClose={onClose}
      aria-labelledby="add-device-title"
      className="m-auto w-[calc(100%-2rem)] max-w-md max-h-[90vh] overflow-y-auto rounded-xl bg-[var(--card)] text-[var(--fg)] border border-[var(--border)] shadow-2xl backdrop:bg-black/70"
    >
      <div className="px-5 py-3.5 border-b border-[var(--border)] flex items-center justify-between gap-3">
        <h3 id="add-device-title" className="text-sm font-semibold">
          Add a device
        </h3>
        <button
          type="button"
          onClick={() => dialogRef.current?.close()}
          aria-label="Close"
          className="text-xs px-2 py-1 rounded hover:bg-[var(--bg)] text-[var(--muted)] cursor-pointer"
        >
          ✕
        </button>
      </div>
      <div className="p-5 text-xs">
        {error ? (
          <div className="space-y-3">
            <p role="alert" className="text-[var(--error)]">
              {error}
            </p>
            <button type="button" onClick={start} className={BUTTON}>
              Try again
            </button>
          </div>
        ) : addresses?.length === 0 ? (
          <NoPhoneAddress host={window.location.host} />
        ) : !code ? (
          <p className="py-6 text-center text-[var(--muted)]">Making a code...</p>
        ) : state === "open" ? (
          <OpenCode
            code={code.code}
            addresses={addresses ?? []}
            address={address}
            onAddressChange={setAddress}
            secondsLeft={secondsLeft}
          />
        ) : (
          <EndedCode
            state={state}
            onNewCode={start}
            onDone={() => dialogRef.current?.close()}
          />
        )}
      </div>
    </dialog>
  );
}

export function NoPhoneAddress({ host }: { host: string }) {
  return (
    <div className="space-y-3 leading-relaxed">
      <p>
        Other devices cannot open <span className="mono">{host}</span>. That address
        works only on this computer.
      </p>
      <p className="text-[var(--muted)]">
        First give Watchdog an HTTPS address that your phone can open, for example
        with Tailscale, and set it as{" "}
        <code className="mono">WATCHDOG_CORS_ORIGINS</code>.
      </p>
      <a
        href={HELP_URL}
        target="_blank"
        rel="noreferrer"
        className="inline-block text-[var(--primary)] hover:underline"
      >
        How to set up phone access
      </a>
    </div>
  );
}

interface OpenCodeProps {
  code: string;
  addresses: string[];
  address: string;
  onAddressChange: (address: string) => void;
  secondsLeft: number;
}

export function OpenCode({
  code,
  addresses,
  address,
  onAddressChange,
  secondsLeft,
}: OpenCodeProps) {
  return (
    <div className="space-y-4">
      {addresses.length > 1 && (
        <fieldset className="space-y-1.5">
          <legend className="text-[var(--muted)] mb-1.5">
            Which address can the device open?
          </legend>
          {addresses.map((a) => (
            <label key={a} className="flex items-start gap-2 cursor-pointer">
              <input
                type="radio"
                name="pairing-address"
                checked={a === address}
                onChange={() => onAddressChange(a)}
                className="mt-0.5 accent-[var(--primary)] cursor-pointer"
              />
              <span className="mono break-all">{a}</span>
            </label>
          ))}
        </fieldset>
      )}

      <p>Scan this with the phone's camera, then confirm on the phone.</p>
      <QrCode text={buildPairingLink(address, code)} />

      <div className="space-y-2">
        <p className="text-[var(--muted)] leading-relaxed">
          For an app on the home screen, or if you cannot scan: open this address
          there, choose <span className="text-[var(--fg)]">Use a code</span>, and type
          the code.
        </p>
        <p className="mono text-center break-all select-all">{address}</p>
        <p
          data-testid="pairing-code"
          className="mono text-xl text-center tracking-widest py-2 rounded-md bg-[var(--bg)] border border-[var(--border)] select-all"
        >
          {formatCode(code)}
        </p>
      </div>

      {address.startsWith("http://") && (
        <p className="text-[var(--warning)] leading-relaxed">
          This address is not encrypted. Others on the network could read the code and
          your DNS history. Phone notifications need HTTPS.
        </p>
      )}

      <p className="text-[var(--muted)]">
        Works once, for another{" "}
        <span className="mono text-[var(--fg)]">{formatCountdown(secondsLeft)}</span>.
        Closing this cancels the code.
      </p>
    </div>
  );
}

function QrCode({ text }: { text: string }) {
  const [qr, setQr] = useState<{ path: string; size: number } | null>(null);
  const [failed, setFailed] = useState(false);

  useEffect(() => {
    let current = true;
    import("../lib/qr")
      .then((m) => current && setQr(m.qrPath(text)))
      .catch(() => current && setFailed(true));
    return () => {
      current = false;
    };
  }, [text]);

  if (failed) {
    return (
      <p className="text-[var(--warning)]">
        Could not draw the QR code. Type the code instead.
      </p>
    );
  }
  // Dark on light in every theme: many scanners cannot read inverted codes.
  return (
    <div className="mx-auto w-60 max-w-full aspect-square rounded-md bg-white overflow-hidden">
      {qr && (
        <svg
          viewBox={`0 0 ${qr.size} ${qr.size}`}
          shapeRendering="crispEdges"
          role="img"
          aria-label="QR code with the sign-in link. You can type the code below instead."
          className="block w-full h-full"
        >
          <path d={qr.path} fill="#000" />
        </svg>
      )}
    </div>
  );
}

const ENDED_TEXT: Record<Exclude<PairingState, "open">, [string, string]> = {
  used: [
    "Device added",
    "It is signed in now. If that was not you, use Sign out everywhere.",
  ],
  expired: ["The code expired", "Make a new one to continue."],
  cancelled: ["The code was cancelled", "Make a new one to continue."],
  replaced: [
    "The code was cancelled",
    "Another signed-in browser made a newer one.",
  ],
  blocked: [
    "The code was cancelled",
    "Too many wrong codes were entered. If that was not you, someone else who can open this dashboard may have tried to guess it.",
  ],
};

interface EndedCodeProps {
  state: Exclude<PairingState, "open">;
  onNewCode: () => void;
  onDone: () => void;
}

export function EndedCode({ state, onNewCode, onDone }: EndedCodeProps) {
  const [title, detail] = ENDED_TEXT[state];
  const added = state === "used";
  return (
    <div className="space-y-4">
      <div role="status" className="space-y-1">
        <p className={`text-sm font-semibold ${added ? "text-[var(--success)]" : ""}`}>
          {title}
        </p>
        <p className="text-[var(--muted)] leading-relaxed">{detail}</p>
      </div>
      <div className="flex flex-wrap gap-2">
        <button
          type="button"
          onClick={added ? onDone : onNewCode}
          className={PRIMARY_BUTTON}
        >
          {added ? "Done" : "Make a new code"}
        </button>
        <button type="button" onClick={added ? onNewCode : onDone} className={BUTTON}>
          {added ? "Add another device" : "Close"}
        </button>
      </div>
    </div>
  );
}
