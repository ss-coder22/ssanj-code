#!/usr/bin/env node
/**
 * SSANJ Code — Closed-Loop Browser Automation & Self-Repair (P1.4: Build + Verify)
 *
 * Launches a local HTTP server for a target web app directory, inspects it in real
 * headless Chromium via Playwright (capturing console errors, uncaught pageerrors,
 * horizontal overflow, and broken DOM assertions), applies a repair callback if any
 * issue is detected, and re-verifies 0 errors + clean screenshot.
 */
import http from "node:http";
import fs from "node:fs";
import path from "node:path";
import { createRequire } from "node:module";
import { fileURLToPath } from "node:url";

async function loadPlaywright() {
  for (const modName of ["@playwright/test", "playwright", "playwright-core"]) {
    try {
      return await import(modName);
    } catch {}
  }
  const __dirname = path.dirname(fileURLToPath(import.meta.url));
  const rootPkg = path.resolve(__dirname, "..", "package.json");
  const req = createRequire(rootPkg);
  return req("@playwright/test");
}

function startStaticServer(rootDir) {
  return new Promise((resolve) => {
    const server = http.createServer((req, res) => {
      const cleanUrl = (req.url || "/").split("?")[0];
      const rel = cleanUrl === "/" ? "index.html" : cleanUrl.replace(/^\/+/, "");
      const full = path.join(rootDir, rel);
      if (!fs.existsSync(full) || !fs.statSync(full).isFile()) {
        res.writeHead(404);
        res.end("Not Found");
        return;
      }
      const ext = path.extname(full);
      const mime =
        ext === ".html"
          ? "text/html; charset=utf-8"
          : ext === ".js"
            ? "application/javascript; charset=utf-8"
            : ext === ".css"
              ? "text/css; charset=utf-8"
              : "application/octet-stream";
      res.writeHead(200, { "Content-Type": mime });
      fs.createReadStream(full).pipe(res);
    });
    server.listen(0, "127.0.0.1", () => {
      const addr = server.address();
      resolve({ server, url: `http://127.0.0.1:${addr.port}` });
    });
  });
}

export async function inspectWebApp({ appDir, expectedText = null, screenshotPath = null, viewport = { width: 1280, height: 800 } }) {
  const { chromium } = await loadPlaywright();
  const { server, url } = await startStaticServer(appDir);
  const consoleErrors = [];
  const pageErrors = [];
  let browser = null;
  try {
    browser = await chromium.launch({ headless: true });
    const page = await browser.newPage({ viewport });
    page.on("console", (msg) => {
      if (msg.type() === "error") consoleErrors.push(msg.text());
    });
    page.on("pageerror", (err) => {
      pageErrors.push(String(err?.message || err));
    });
    await page.goto(url, { waitUntil: "networkidle", timeout: 10000 });
    const metrics = await page.evaluate(() => ({
      title: document.title,
      bodyText: (document.body?.innerText || "").trim(),
      hasHorizontalOverflow: document.documentElement.scrollWidth > window.innerWidth + 1,
      scrollWidth: document.documentElement.scrollWidth,
      innerWidth: window.innerWidth,
    }));
    if (screenshotPath) {
      fs.mkdirSync(path.dirname(screenshotPath), { recursive: true });
      await page.screenshot({ path: screenshotPath, fullPage: true });
    }
    const textMissing = expectedText && !metrics.bodyText.includes(expectedText);
    const ok = consoleErrors.length === 0 && pageErrors.length === 0 && !metrics.hasHorizontalOverflow && !textMissing;
    return {
      ok,
      url,
      consoleErrors,
      pageErrors,
      hasHorizontalOverflow: metrics.hasHorizontalOverflow,
      textMissing: Boolean(textMissing),
      bodyTextSnippet: metrics.bodyText.slice(0, 160),
      screenshotPath,
    };
  } finally {
    if (browser) await browser.close().catch(() => {});
    server.close();
  }
}

export async function closedLoopInspectAndRepair({ appDir, expectedText, repairFn, screenshotPath }) {
  const before = await inspectWebApp({ appDir, expectedText });
  if (before.ok) {
    return { ok: true, repaired: false, before, after: before };
  }
  await repairFn({ appDir, diagnostics: before });
  const after = await inspectWebApp({ appDir, expectedText, screenshotPath });
  return { ok: after.ok, repaired: true, before, after };
}

// Self-test when invoked directly: creates a broken web app (JS ReferenceError + overflow),
// inspects it in real headless Chromium, repairs it, and verifies 0 errors + 0 overflow.
if (process.argv[1] && process.argv[1].endsWith("closedLoopBrowserRepair.mjs")) {
  const os = await import("node:os");
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "ssanj-browser-loop-"));
  try {
    fs.writeFileSync(
      path.join(tmpDir, "index.html"),
      `<!doctype html><html><head><title>SSANJ Test</title><style>body{margin:0}.wide{width:2400px;}</style></head><body><div class="wide" id="out">Loading...</div><script>document.getElementById('out').textContent = missingGlobalValue;</script></body></html>`,
      "utf8",
    );
    const result = await closedLoopInspectAndRepair({
      appDir: tmpDir,
      expectedText: "SSANJ_BROWSER_REPAIRED_OK",
      repairFn: async ({ appDir }) => {
        fs.writeFileSync(
          path.join(appDir, "index.html"),
          `<!doctype html><html><head><title>SSANJ Test</title><style>body{margin:0;max-width:100vw;overflow-x:hidden;}</style></head><body><div id="out">SSANJ_BROWSER_REPAIRED_OK</div></body></html>`,
          "utf8",
        );
      },
    });
    console.log(JSON.stringify(result, null, 2));
    if (!result.ok || result.before.ok) process.exit(1);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
}
