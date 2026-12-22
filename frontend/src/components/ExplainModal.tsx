import type { ExplainPayload } from "../api";

interface Props {
  payload: ExplainPayload | null;
  onClose: () => void;
  onNotify: (msg: string) => void;
}

export function ExplainModal({ payload, onClose, onNotify }: Props) {
  if (!payload) return null;

  const copyPrompt = async () => {
    try {
      await navigator.clipboard.writeText(payload.markdown);
      onNotify("Copied investigation prompt to clipboard");
    } catch {
      onNotify("Clipboard unavailable — select and copy below");
    }
  };

  const downloadMd = () => {
    const blob = new Blob([payload.markdown], { type: "text/markdown" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = payload.filename;
    a.click();
    URL.revokeObjectURL(url);
    onNotify(`Downloaded ${payload.filename}`);
  };

  const launchAgent = () => {
    if (!payload.uri.startsWith("openwrt-explain://")) {
      onNotify("Blocked invalid agent URI scheme");
      return;
    }
    window.location.href = payload.uri;
    onNotify("Triggered Omarchy agent URI handler");
  };

  return (
    <div
      onClick={onClose}
      className="fixed inset-0 z-40 bg-black/60 backdrop-blur-[1px] flex items-center justify-center p-4"
    >
      <div
        onClick={(e) => e.stopPropagation()}
        className="w-full max-w-2xl bg-[var(--card)] border border-[var(--border)] rounded-xl overflow-hidden shadow-2xl"
      >
        <div className="px-5 py-3.5 border-b border-[var(--border)] flex items-center justify-between gap-3">
          <div className="min-w-0">
            <div className="text-xs text-[var(--primary)] font-medium">
              Agent Investigation Handoff
            </div>
            <h3 className="text-sm font-semibold truncate">{payload.title}</h3>
          </div>
          <button
            onClick={onClose}
            className="text-xs px-2 py-1 rounded hover:bg-[var(--bg)] text-[var(--muted)] cursor-pointer"
          >
            ✕
          </button>
        </div>

        <div className="p-5 space-y-4">
          <div className="flex flex-wrap items-center gap-2">
            <button
              onClick={launchAgent}
              className="text-xs px-3.5 py-2 rounded-md bg-[var(--primary)] text-[var(--primary-fg)] font-medium hover:opacity-90 transition cursor-pointer"
            >
              ⚡ Launch in Omarchy Agent
            </button>
            <button
              onClick={copyPrompt}
              className="text-xs px-3 py-2 rounded-md bg-[var(--bg)] border border-[var(--border)] hover:border-[var(--primary)] transition cursor-pointer"
            >
              Copy Markdown Prompt
            </button>
            <button
              onClick={downloadMd}
              className="text-xs px-3 py-2 rounded-md bg-[var(--bg)] border border-[var(--border)] hover:border-[var(--primary)] transition cursor-pointer"
            >
              Download .md
            </button>
          </div>

          <div className="text-xs text-[var(--muted)] flex items-center gap-2">
            <span>URI:</span>
            <code className="mono px-2 py-0.5 rounded bg-[var(--bg)] border border-[var(--border)] truncate">
              {payload.uri}
            </code>
          </div>

          <pre className="p-3.5 rounded-lg bg-[var(--bg)] border border-[var(--border)] mono text-xs max-h-80 overflow-y-auto whitespace-pre-wrap text-[var(--fg)]">
            {payload.markdown}
          </pre>
        </div>
      </div>
    </div>
  );
}
