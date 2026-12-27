interface ContextDocViewProps {
  contextDoc: string;
  onNotify: (msg: string) => void;
}

export function ContextDocView({ contextDoc, onNotify }: ContextDocViewProps) {
  return (
    <section className="bg-[var(--card)] border border-[var(--border)] rounded-lg p-5 space-y-3">
      <div className="flex items-center justify-between gap-2 pb-3 border-b border-[var(--border)]">
        <div>
          <h2 className="text-sm font-semibold">NETWORK_CONTEXT.md</h2>
          <p className="text-xs text-[var(--muted)]">
            Point your Omarchy agent or any frontier model here to inspect{" "}
            <code className="mono">data/watchdog.db</code> read-only.
          </p>
        </div>
        <button
          onClick={async () => {
            await navigator.clipboard.writeText(contextDoc);
            onNotify("Copied NETWORK_CONTEXT.md");
          }}
          className="text-xs px-3 py-1.5 rounded-md bg-[var(--bg)] border border-[var(--border)] hover:border-[var(--primary)] cursor-pointer"
        >
          Copy Full Doc
        </button>
      </div>
      <pre className="p-4 rounded-lg bg-[var(--bg)] border border-[var(--border)] mono text-xs overflow-x-auto whitespace-pre-wrap text-[var(--fg)]">
        {contextDoc || "Loading..."}
      </pre>
    </section>
  );
}
