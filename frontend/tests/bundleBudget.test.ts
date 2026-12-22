import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { describe, it } from "node:test";
import {
  checkBundleBudget,
  DEFAULT_BUDGETS_KB,
  evaluateBundleBudget,
  extractInitialAssetsFromHtml,
  formatReport,
  resolveBudgetsFromEnv,
} from "../scripts/check-bundle-budget.mjs";

describe("extractInitialAssetsFromHtml", () => {
  it("discovers module scripts, stylesheets, and modulepreloads while ignoring icons and external URLs", () => {
    const html = `<!doctype html>
      <html>
        <head>
          <link rel="manifest" href="/manifest.webmanifest" />
          <link rel="icon" href="/icons/watchdog.svg" type="image/svg+xml" />
          <script type="module" crossorigin src="/assets/index-abc123.js?v=1"></script>
          <link rel="modulepreload" href="/assets/vendor-def456.js" />
          <link crossorigin href="/assets/index-xyz789.css" rel="stylesheet" />
          <script src="https://cdn.example.com/ignored.js"></script>
          <link rel="stylesheet" href="https://cdn.example.com/ignored.css" />
        </head>
        <body></body>
      </html>`;

    const assets = extractInitialAssetsFromHtml(html);
    assert.deepEqual(assets, [
      { kind: "js", href: "assets/index-abc123.js" },
      { kind: "js", href: "assets/vendor-def456.js" },
      { kind: "css", href: "assets/index-xyz789.css" },
    ]);
  });

  it("deduplicates repeated references", () => {
    const html = `
      <script type="module" src="/assets/app.js"></script>
      <link rel="modulepreload" href="/assets/app.js">
      <link rel="stylesheet" href="assets/app.css">
      <link rel="stylesheet" href="/assets/app.css">
    `;

    assert.deepEqual(extractInitialAssetsFromHtml(html), [
      { kind: "js", href: "assets/app.js" },
      { kind: "css", href: "assets/app.css" },
    ]);
  });
});

describe("resolveBudgetsFromEnv", () => {
  it("uses defaults when env vars are unset and accepts valid numeric overrides", () => {
    assert.deepEqual(resolveBudgetsFromEnv({}), DEFAULT_BUDGETS_KB);
    assert.deepEqual(
      resolveBudgetsFromEnv({
        BUNDLE_BUDGET_TOTAL_KB: "160",
        BUNDLE_BUDGET_JS_KB: "140.5",
        BUNDLE_BUDGET_CSS_KB: "20",
      }),
      { total: 160, js: 140.5, css: 20 }
    );
  });

  it("throws on non-positive or non-numeric overrides", () => {
    assert.throws(
      () => resolveBudgetsFromEnv({ BUNDLE_BUDGET_TOTAL_KB: "0" }),
      /Invalid BUNDLE_BUDGET_TOTAL_KB/
    );
    assert.throws(
      () => resolveBudgetsFromEnv({ BUNDLE_BUDGET_JS_KB: "abc" }),
      /Invalid BUNDLE_BUDGET_JS_KB/
    );
  });
});

describe("evaluateBundleBudget", () => {
  it("passes when JS, CSS, and total gzipped sizes are within budget", () => {
    const report = evaluateBundleBudget(
      [
        { kind: "js", href: "assets/index.js", rawBytes: 380_000, gzipBytes: 105_000 },
        { kind: "css", href: "assets/index.css", rawBytes: 38_000, gzipBytes: 6_500 },
      ],
      { total: 150, js: 135, css: 25 }
    );
    assert.equal(report.ok, true);
    assert.equal(report.failures.length, 0);
    assert.equal(report.totals.totalGzipBytes, 111_500);
    const formatted = formatReport(report);
    assert.match(formatted, /assets\/index\.js/);
    assert.match(formatted, /PASS/);
  });

  it("fails when total exceeds budget even if JS and CSS pass individually", () => {
    const report = evaluateBundleBudget(
      [
        { kind: "js", href: "assets/index.js", rawBytes: 400_000, gzipBytes: 130_000 },
        { kind: "css", href: "assets/index.css", rawBytes: 100_000, gzipBytes: 24_000 },
      ],
      { total: 150, js: 135, css: 25 }
    );
    assert.equal(report.ok, false);
    assert.equal(report.failures.length, 1);
    assert.match(report.failures[0], /Total Initial/);
  });

  it("fails individually when JS or CSS exceeds its category budget", () => {
    const report = evaluateBundleBudget(
      [
        { kind: "js", href: "assets/index.js", rawBytes: 500_000, gzipBytes: 140_000 },
        { kind: "css", href: "assets/index.css", rawBytes: 120_000, gzipBytes: 26_000 },
      ],
      { total: 150, js: 135, css: 25 }
    );
    assert.equal(report.ok, false);
    assert.equal(report.failures.length, 3);
  });
});

describe("checkBundleBudget filesystem integration", () => {
  it("measures real gzipped asset sizes from a dist directory and enforces limits", () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "watchdog-budget-"));
    try {
      fs.mkdirSync(path.join(tmpDir, "assets"));
      fs.writeFileSync(
        path.join(tmpDir, "index.html"),
        `<!doctype html><html><head>
          <script type="module" src="/assets/app.js"></script>
          <link rel="stylesheet" href="/assets/app.css">
        </head><body></body></html>`
      );
      fs.writeFileSync(
        path.join(tmpDir, "assets", "app.js"),
        "export const hello = () => 'openwrt watchdog';\n".repeat(40)
      );
      fs.writeFileSync(
        path.join(tmpDir, "assets", "app.css"),
        "body { background: #0b0e14; color: #e6edf3; }\n".repeat(20)
      );

      const passReport = checkBundleBudget({
        distDir: tmpDir,
        budgetsKb: { total: 10, js: 8, css: 4 },
      });
      assert.equal(passReport.ok, true);
      assert.equal(passReport.assets.length, 2);
      assert.ok(passReport.totals.jsGzipBytes > 0);
      assert.ok(passReport.totals.cssGzipBytes > 0);

      const failReport = checkBundleBudget({
        distDir: tmpDir,
        budgetsKb: { total: 0.05, js: 0.02, css: 0.02 },
      });
      assert.equal(failReport.ok, false);
      assert.equal(failReport.failures.length, 3);
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it("rejects missing assets and path traversal references", () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "watchdog-budget-"));
    try {
      fs.writeFileSync(
        path.join(tmpDir, "index.html"),
        `<script type="module" src="/assets/missing.js"></script>`
      );
      assert.throws(
        () => checkBundleBudget({ distDir: tmpDir }),
        /does not exist/
      );

      fs.writeFileSync(
        path.join(tmpDir, "index.html"),
        `<script type="module" src="../outside.js"></script>`
      );
      assert.throws(
        () => checkBundleBudget({ distDir: tmpDir }),
        /outside dist directory/
      );
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });
});
