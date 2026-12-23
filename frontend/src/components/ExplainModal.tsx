import type { ExplainPayload } from "../api";

interface Props {
  payload: ExplainPayload | null;
  onClose: () => void;
  onNotify: (msg: string) => void;
}

const VALID_DOMAIN_RE =
  /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/i;

function buildOpenWrtBlockCmd(domain: string): string {
  const clean = domain.trim().toLowerCase().replace(/\.+$/, "");
  return `ssh root@192.168.1.1 "uci del_list dhcp.@dnsmasq[0].address='/${clean}/' 2>/dev/null; uci add_list dhcp.@dnsmasq[0].address='/${clean}/' && uci commit dhcp && /etc/init.d/dnsmasq restart"`;
}

function buildOpenWrtBatchBlockCmd(domains: string[]): string {
  const clean = domains
    .map((d) => d.trim().toLowerCase().replace(/\.+$/, ""))
    .filter((d) => VALID_DOMAIN_RE.test(d));
  return `ssh root@192.168.1.1 'for d in ${clean.join(" ")}; do uci del_list dhcp.@dnsmasq[0].address="/$d/" 2>/dev/null; uci add_list dhcp.@dnsmasq[0].address="/$d/"; done && uci commit dhcp && /etc/init.d/dnsmasq restart'`;
}

export function ExplainModal({ payload, onClose, onNotify }: Props) {
  if (!payload) return null;

  const candidateDomains = (payload.candidate_domains ?? []).filter((d) =>
    VALID_DOMAIN_RE.test(d)
  );
  const visibleDomains = candidateDomains.slice(0, 8);
  const hiddenCount = Math.max(0, candidateDomains.length - visibleDomains.length);
  const isSuspicious = payload.severity === "suspicious";

  const copyPrompt = async () => {
    try {
      await navigator.clipboard.writeText(payload.markdown);
      onNotify("Copied investigation prompt to clipboard");
    } catch {
      onNotify("Clipboard unavailable — select and copy below");
    }
  };

  const copyBlockCmd = async (domain: string) => {
    try {
      await navigator.clipboard.writeText(buildOpenWrtBlockCmd(domain));
      onNotify(`Copied OpenWrt dnsmasq block command for ${domain}`);
    } catch {
      onNotify("Clipboard unavailable — check prompt below");
    }
  };

  const copyBatchBlockCmd = async () => {
    try {
      await navigator.clipboard.writeText(
        buildOpenWrtBatchBlockCmd(candidateDomains)
      );
      onNotify(
        `Copied batch OpenWrt dnsmasq block command (${candidateDomains.length} domains)`
      );
    } catch {
      onNotify("Clipboard unavailable — check prompt below");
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

          {candidateDomains.length > 0 && (
            <div
              className={`rounded-lg border p-3 space-y-2 ${
                isSuspicious
                  ? "border-[var(--error)]/40 bg-[var(--error)]/8"
                  : "border-[var(--border)] bg-[var(--bg)]/80"
              }`}
            >
              <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
                <span className="font-medium text-[var(--fg)]">
                  {isSuspicious
                    ? `Suspicious domain block option included (${candidateDomains.length})`
                    : `OpenWrt dnsmasq block option included (${candidateDomains.length})`}
                </span>
                {candidateDomains.length > 1 ? (
                  <button
                    type="button"
                    onClick={copyBatchBlockCmd}
                    className="text-[11px] px-2 py-0.5 rounded bg-[var(--card)] border border-[var(--border)] hover:border-[var(--primary)] text-[var(--primary)] cursor-pointer"
                  >
                    Copy batch block cmd ({candidateDomains.length})
                  </button>
                ) : (
                  <span className="text-[11px] text-[var(--muted)]">
                    Agent will ask for confirmation before blocking
                  </span>
                )}
              </div>
              <div className="flex flex-wrap items-center gap-1.5">
                {visibleDomains.map((domain) => (
                  <button
                    key={domain}
                    type="button"
                    onClick={() => copyBlockCmd(domain)}
                    title={`Copy idempotent OpenWrt dnsmasq block command for ${domain}`}
                    className="inline-flex items-center gap-1.5 text-[11px] mono px-2 py-1 rounded-md bg-[var(--card)] border border-[var(--border)] hover:border-[var(--primary)] text-[var(--fg)] transition cursor-pointer"
                  >
                    <span>{domain}</span>
                    <span className="text-[var(--primary)]">Copy</span>
                  </button>
                ))}
                {hiddenCount > 0 && (
                  <span className="text-[11px] text-[var(--muted)] mono px-1.5">
                    +{hiddenCount} more in prompt
                  </span>
                )}
              </div>
            </div>
          )}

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
