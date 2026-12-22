#!/usr/bin/env node
/**
 * Zero-dependency frontend bundle budget guardrail.
 *
 * Parses `dist/index.html`, discovers all referenced initial JS and CSS assets
 * (`<script src>`, `<link rel="stylesheet">`, `<link rel="modulepreload">`),
 * measures real gzipped byte sizes (`zlib.gzipSync`, level 9, matching Vite's
 * build output), prints a summary table, and exits non-zero if any budget is
 * exceeded.
 *
 * Default budgets (decimal kB, 1 kB = 1000 bytes, matching Vite output):
 *   - Total initial JS + CSS gzipped: 150 kB  (env: BUNDLE_BUDGET_TOTAL_KB)
 *   - Initial JS gzipped:             135 kB  (env: BUNDLE_BUDGET_JS_KB)
 *   - Initial CSS gzipped:             25 kB  (env: BUNDLE_BUDGET_CSS_KB)
 *
 * Optional dist directory override:
 *   - BUNDLE_BUDGET_DIST_DIR (defaults to `<frontend>/dist`)
 */

import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import zlib from "node:zlib";

export const BYTES_PER_KB = 1000;

export const DEFAULT_BUDGETS_KB = Object.freeze({
  total: 150,
  js: 135,
  css: 25,
});

const SCRIPT_TAG_RE = /<script\b([^>]*)>/gi;
const LINK_TAG_RE = /<link\b([^>]*)>/gi;
const ATTR_RE =
  /([a-zA-Z_:][a-zA-Z0-9_.:-]*)(?:\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'=<>`]+)))?/g;

function parseAttributes(rawAttrs) {
  const attrs = Object.create(null);
  let match;
  ATTR_RE.lastIndex = 0;
  while ((match = ATTR_RE.exec(rawAttrs)) !== null) {
    const key = match[1].toLowerCase();
    const value = match[2] ?? match[3] ?? match[4] ?? "";
    attrs[key] = value;
  }
  return attrs;
}

function isExternalUrl(ref) {
  const trimmed = ref.trim();
  return (
    !trimmed ||
    trimmed.startsWith("http://") ||
    trimmed.startsWith("https://") ||
    trimmed.startsWith("//") ||
    trimmed.startsWith("data:")
  );
}

function normalizeAssetHref(ref) {
  const withoutQuery = ref.trim().split(/[?#]/, 1)[0] ?? "";
  return withoutQuery.replace(/^\/+/, "");
}

/**
 * Extract initial JS and CSS asset references from a built `index.html`.
 * @param {string} html
 * @returns {{ kind: "js" | "css", href: string }[]}
 */
export function extractInitialAssetsFromHtml(html) {
  const seen = new Set();
  const assets = [];

  const addAsset = (kind, rawRef) => {
    if (!rawRef || isExternalUrl(rawRef)) return;
    const href = normalizeAssetHref(rawRef);
    if (!href) return;
    const key = `${kind}:${href}`;
    if (seen.has(key)) return;
    seen.add(key);
    assets.push({ kind, href });
  };

  let match;
  SCRIPT_TAG_RE.lastIndex = 0;
  while ((match = SCRIPT_TAG_RE.exec(html)) !== null) {
    const attrs = parseAttributes(match[1]);
    if (attrs.src) {
      addAsset("js", attrs.src);
    }
  }

  LINK_TAG_RE.lastIndex = 0;
  while ((match = LINK_TAG_RE.exec(html)) !== null) {
    const attrs = parseAttributes(match[1]);
    if (!attrs.href || !attrs.rel) continue;
    const relTokens = attrs.rel
      .toLowerCase()
      .split(/\s+/)
      .filter(Boolean);
    if (relTokens.includes("stylesheet")) {
      addAsset("css", attrs.href);
    } else if (relTokens.includes("modulepreload")) {
      addAsset("js", attrs.href);
    }
  }

  return assets;
}

/**
 * Parse budget overrides from environment variables.
 * @param {Record<string, string | undefined>} env
 * @returns {{ total: number, js: number, css: number }}
 */
export function resolveBudgetsFromEnv(env = process.env) {
  const parseLimit = (name, fallback) => {
    const raw = env[name];
    if (raw === undefined || raw.trim() === "") return fallback;
    const parsed = Number(raw);
    if (!Number.isFinite(parsed) || parsed <= 0) {
      throw new Error(
        `Invalid ${name}="${raw}": expected a positive finite number (in kB).`
      );
    }
    return parsed;
  };

  return {
    total: parseLimit("BUNDLE_BUDGET_TOTAL_KB", DEFAULT_BUDGETS_KB.total),
    js: parseLimit("BUNDLE_BUDGET_JS_KB", DEFAULT_BUDGETS_KB.js),
    css: parseLimit("BUNDLE_BUDGET_CSS_KB", DEFAULT_BUDGETS_KB.css),
  };
}

/**
 * Evaluate measured asset byte totals against configured kB budgets.
 * @param {{ kind: "js" | "css", href: string, rawBytes: number, gzipBytes: number }[]} assets
 * @param {{ total: number, js: number, css: number }} budgetsKb
 */
export function evaluateBundleBudget(
  assets,
  budgetsKb = DEFAULT_BUDGETS_KB
) {
  let jsRawBytes = 0;
  let jsGzipBytes = 0;
  let cssRawBytes = 0;
  let cssGzipBytes = 0;

  for (const asset of assets) {
    if (asset.kind === "js") {
      jsRawBytes += asset.rawBytes;
      jsGzipBytes += asset.gzipBytes;
    } else if (asset.kind === "css") {
      cssRawBytes += asset.rawBytes;
      cssGzipBytes += asset.gzipBytes;
    }
  }

  const totalRawBytes = jsRawBytes + cssRawBytes;
  const totalGzipBytes = jsGzipBytes + cssGzipBytes;

  const budgetsBytes = {
    js: Math.round(budgetsKb.js * BYTES_PER_KB),
    css: Math.round(budgetsKb.css * BYTES_PER_KB),
    total: Math.round(budgetsKb.total * BYTES_PER_KB),
  };

  const checks = [
    {
      name: "Initial JS",
      key: "js",
      gzipBytes: jsGzipBytes,
      budgetBytes: budgetsBytes.js,
      ok: jsGzipBytes <= budgetsBytes.js,
    },
    {
      name: "Initial CSS",
      key: "css",
      gzipBytes: cssGzipBytes,
      budgetBytes: budgetsBytes.css,
      ok: cssGzipBytes <= budgetsBytes.css,
    },
    {
      name: "Total Initial",
      key: "total",
      gzipBytes: totalGzipBytes,
      budgetBytes: budgetsBytes.total,
      ok: totalGzipBytes <= budgetsBytes.total,
    },
  ];

  const failures = checks
    .filter((c) => !c.ok)
    .map(
      (c) =>
        `${c.name} gzipped size (${formatKb(c.gzipBytes)}) exceeds budget (${formatKb(
          c.budgetBytes
        )}) by ${formatKb(c.gzipBytes - c.budgetBytes)}`
    );

  return {
    assets,
    totals: {
      jsRawBytes,
      jsGzipBytes,
      cssRawBytes,
      cssGzipBytes,
      totalRawBytes,
      totalGzipBytes,
    },
    budgetsKb,
    budgetsBytes,
    checks,
    ok: failures.length === 0,
    failures,
  };
}

/**
 * Inspect a built Vite `dist/` directory and evaluate bundle budgets.
 * @param {{ distDir: string, budgetsKb?: { total: number, js: number, css: number } }} options
 */
export function checkBundleBudget({ distDir, budgetsKb = DEFAULT_BUDGETS_KB }) {
  const resolvedDist = path.resolve(distDir);
  const indexPath = path.join(resolvedDist, "index.html");

  if (!fs.existsSync(indexPath)) {
    throw new Error(
      `Built index.html not found at ${indexPath}. Run "npm run build" first.`
    );
  }

  const html = fs.readFileSync(indexPath, "utf8");
  const refs = extractInitialAssetsFromHtml(html);

  if (refs.length === 0) {
    throw new Error(
      `No initial JS or CSS assets discovered in ${indexPath}.`
    );
  }

  const measuredAssets = refs.map(({ kind, href }) => {
    const absPath = path.resolve(resolvedDist, href);
    const relCheck = path.relative(resolvedDist, absPath);
    if (relCheck.startsWith("..") || path.isAbsolute(relCheck)) {
      throw new Error(
        `Refusing to inspect asset outside dist directory: "${href}"`
      );
    }
    if (!fs.existsSync(absPath)) {
      throw new Error(
        `Asset referenced by index.html does not exist: "${href}" (${absPath})`
      );
    }
    const buf = fs.readFileSync(absPath);
    const gzipBuf = zlib.gzipSync(buf, { level: 9 });
    return {
      kind,
      href,
      rawBytes: buf.length,
      gzipBytes: gzipBuf.length,
    };
  });

  return evaluateBundleBudget(measuredAssets, budgetsKb);
}

export function formatKb(bytes) {
  return `${(bytes / BYTES_PER_KB).toFixed(2)} kB`;
}

export function formatReport(report) {
  const lines = [];
  lines.push("Frontend Initial Bundle Budget Report (1 kB = 1000 B, gzip level 9)");
  lines.push("-------------------------------------------------------------------");
  lines.push(
    `${"Type".padEnd(6)} ${"Asset".padEnd(36)} ${"Raw".padStart(10)} ${"Gzip".padStart(10)}`
  );
  for (const asset of report.assets) {
    lines.push(
      `${asset.kind.toUpperCase().padEnd(6)} ${asset.href.padEnd(36)} ${formatKb(
        asset.rawBytes
      ).padStart(10)} ${formatKb(asset.gzipBytes).padStart(10)}`
    );
  }
  lines.push("-------------------------------------------------------------------");
  lines.push(
    `${"Category".padEnd(16)} ${"Gzip".padStart(10)} ${"Budget".padStart(10)} ${"Usage".padStart(8)}  Status`
  );
  for (const check of report.checks) {
    const pct =
      check.budgetBytes > 0
        ? `${((check.gzipBytes / check.budgetBytes) * 100).toFixed(1)}%`
        : "-";
    lines.push(
      `${check.name.padEnd(16)} ${formatKb(check.gzipBytes).padStart(
        10
      )} ${formatKb(check.budgetBytes).padStart(10)} ${pct.padStart(8)}  ${
        check.ok ? "PASS" : "FAIL"
      }`
    );
  }
  return lines.join("\n");
}

function runCli() {
  const scriptDir = path.dirname(fileURLToPath(import.meta.url));
  const defaultDistDir = path.resolve(scriptDir, "..", "dist");
  const distDir = process.env.BUNDLE_BUDGET_DIST_DIR || defaultDistDir;

  try {
    const budgetsKb = resolveBudgetsFromEnv(process.env);
    const report = checkBundleBudget({ distDir, budgetsKb });
    console.log(formatReport(report));
    if (!report.ok) {
      console.error("\nBundle budget check FAILED:");
      for (const failure of report.failures) {
        console.error(`  - ${failure}`);
      }
      process.exitCode = 1;
    }
  } catch (err) {
    console.error(
      `Bundle budget check ERROR: ${
        err instanceof Error ? err.message : String(err)
      }`
    );
    process.exitCode = 1;
  }
}

const isMainModule =
  process.argv[1] &&
  path.resolve(process.argv[1]) === path.resolve(fileURLToPath(import.meta.url));

if (isMainModule) {
  runCli();
}
