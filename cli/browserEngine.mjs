// Copyright (c) 2026 Sanjai Suri (Orbzz.tech). All Rights Reserved.
// Autonomous Browser Control & Deep Live DevTools (CDP) Engine
// Supports: local_isolated (default), human-approved auto-connect, and remote Cloud CDP (BROWSER_CDP_WS_URL).
// Zero arbitrary RCE eval — strictly typed low-token tools with secret redaction & URL allowlist.

import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { spawn } from "node:child_process";
import { createRequire } from "node:module";

const require = createRequire(import.meta.url);
const IDLE_TIMEOUT_MS = 30 * 60 * 1000; // 30 minutes
const DEFAULT_ALLOWED_URL_PATTERNS = [
  "http://localhost:*",
  "http://127.0.0.1:*",
  "https://localhost:*",
  "https://127.0.0.1:*",
];

function loadPlaywrightChromium() {
  for (const pkg of ["@playwright/test", "playwright", "playwright-core"]) {
    try {
      const mod = require(pkg);
      if (mod?.chromium) return mod.chromium;
    } catch {}
  }
  return null;
}

// ============================================================================
// 1. STRICT SECRET REDACTION & URL ALLOWLIST GUARDRAILS
// ============================================================================

const BROWSER_SECRET_PATTERNS = [
  { re: /(Authorization\s*:\s*Bearer\s+)[^\s"',;\r\n]+/gi, rep: "$1[REDACTED_SECRET]" },
  { re: /(Bearer\s+)(?:sk-[a-zA-Z0-9_-]{8,}|ghp_[a-zA-Z0-9]{12,}|[A-Za-z0-9._-]{20,})/g, rep: "$1[REDACTED_SECRET]" },
  { re: /\b(sk-(?:proj-|live-|test-)?[A-Za-z0-9_-]{12,}|ghp_[A-Za-z0-9]{20,}|rzp_(?:live|test)_[A-Za-z0-9]{10,}|AIza[0-9A-Za-z_-]{20,})\b/g, rep: "[REDACTED_SECRET]" },
  { re: /((?:x-api-key|api[-_]?key|token|secret|password|cookie|set-cookie)\s*[:=]\s*["']?)[^\s"',;\r\n]+/gi, rep: "$1[REDACTED_SECRET]" },
];

export function scrubBrowserText(raw, extraRedactFn = null) {
  let out = String(raw ?? "");
  for (const p of BROWSER_SECRET_PATTERNS) {
    out = out.replace(p.re, p.rep);
  }
  if (typeof extraRedactFn === "function") {
    try {
      out = extraRedactFn(out);
    } catch {}
  }
  return out;
}

export function scrubBrowserPayload(value, extraRedactFn = null, depth = 0) {
  if (depth > 8) return "[TRUNCATED]";
  if (typeof value === "string") return scrubBrowserText(value, extraRedactFn);
  if (Array.isArray(value)) return value.map((v) => scrubBrowserPayload(v, extraRedactFn, depth + 1));
  if (value && typeof value === "object") {
    const out = {};
    for (const [k, v] of Object.entries(value)) {
      const lowerKey = k.toLowerCase();
      if (["authorization", "cookie", "set-cookie", "x-api-key", "x-byok-api-key", "x-byok-key"].includes(lowerKey)) {
        out[k] = typeof v === "string" && /^Bearer\s+/i.test(v) ? "Bearer [REDACTED_SECRET]" : "[REDACTED_SECRET]";
      } else {
        out[k] = scrubBrowserPayload(v, extraRedactFn, depth + 1);
      }
    }
    return out;
  }
  return value;
}

function wildcardToRegex(pattern) {
  const escaped = String(pattern || "")
    .trim()
    .replace(/[.+?^${}()|[\]\\]/g, "\\$&")
    .replace(/\*/g, ".*");
  return new RegExp(`^${escaped}$`, "i");
}

export function isBrowserUrlAllowed(rawUrl, allowedPatterns = DEFAULT_ALLOWED_URL_PATTERNS, sessionApprovedHosts = new Set()) {
  let parsed;
  try {
    parsed = new URL(String(rawUrl || "").trim());
  } catch {
    return { allowed: false, reason: "BROWSER_URL_INVALID", host: null };
  }
  if (!["http:", "https:"].includes(parsed.protocol)) {
    return { allowed: false, reason: "BROWSER_URL_NOT_ALLOWED", host: parsed.hostname };
  }

  const host = parsed.hostname.toLowerCase();
  if (sessionApprovedHosts && sessionApprovedHosts.has(host)) {
    return { allowed: true, host, matchedBy: "session_approved" };
  }

  const originWithPort = parsed.origin.toLowerCase();
  const fullHref = parsed.href.toLowerCase();
  const patterns =
    Array.isArray(allowedPatterns) && allowedPatterns.length > 0
      ? allowedPatterns
      : DEFAULT_ALLOWED_URL_PATTERNS;

  for (const pat of patterns) {
    const clean = String(pat || "").trim().toLowerCase();
    if (!clean) continue;
    if (!clean.includes("://")) {
      // Bare hostname or *.staging.example.com
      if (clean === host || (clean.startsWith("*.") && host.endsWith(clean.slice(1)))) {
        return { allowed: true, host, matchedBy: clean };
      }
      continue;
    }
    const re = wildcardToRegex(clean);
    if (re.test(originWithPort) || re.test(fullHref) || re.test(`${parsed.protocol}//${host}:${parsed.port || (parsed.protocol === "https:" ? "443" : "80")}`)) {
      return { allowed: true, host, matchedBy: clean };
    }
  }

  return {
    allowed: false,
    blocked: true,
    reason: "BROWSER_URL_NOT_ALLOWED",
    host,
    message: `Navigation to '${parsed.origin}' is blocked by SSANJ browser allowlist. Approve domain '${host}' for this session or add it to .ssanj/policy.json.`,
  };
}

// ============================================================================
// 2. COMPACT ACCESSIBILITY SNAPSHOT & DIFF ENGINE (@e1, @e2, ...)
// ============================================================================

export function computeSnapshotDiff(prevLines = [], nextLines = []) {
  const prevSet = new Set(prevLines);
  const nextSet = new Set(nextLines);
  const removed = prevLines.filter((l) => !nextSet.has(l)).map((l) => `- ${l}`);
  const added = nextLines.filter((l) => !prevSet.has(l)).map((l) => `+ ${l}`);
  return {
    changed: added.length > 0 || removed.length > 0,
    addedCount: added.length,
    removedCount: removed.length,
    diffLines: [...removed, ...added],
    diffText: [...removed, ...added].join("\n") || "(no accessibility tree changes)",
  };
}

export function formatAccessibilitySnapshotLines(nodes = []) {
  return nodes.map((n) => {
    const indent = "  ".repeat(Math.max(0, Math.min(6, Number(n.depth || 0))));
    const frameTag = n.frameIndex > 0 ? ` [iframe#${n.frameIndex}]` : "";
    const stateTags = [
      n.disabled ? "disabled" : null,
      n.checked === true ? "checked" : null,
      n.expanded === true ? "expanded" : null,
      n.value ? `value="${String(n.value).slice(0, 40)}"` : null,
    ]
      .filter(Boolean)
      .join(", ");
    const namePart = n.name ? ` "${String(n.name).replace(/\s+/g, " ").trim().slice(0, 80)}"` : "";
    const statePart = stateTags ? ` (${stateTags})` : "";
    return `${indent}${n.ref} [${n.role}]${namePart}${statePart}${frameTag}`;
  });
}

// ============================================================================
// 3. PLAYWRIGHT .SPEC.TS REGRESSION TEST EXPORTER
// ============================================================================

function escapeJsStr(s) {
  return JSON.stringify(String(s ?? ""));
}

export function generatePlaywrightSpecFromActions({ testName = "verified_user_flow", actions = [] } = {}) {
  const safeName = String(testName || "verified_user_flow").replace(/['`\\]/g, "").slice(0, 120);
  const lines = [
    `import { test, expect } from "@playwright/test";`,
    ``,
    `test(${escapeJsStr(safeName)}, async ({ page }) => {`,
    `  const consoleErrors: string[] = [];`,
    `  const failedRequests: string[] = [];`,
    `  page.on("console", (msg) => {`,
    `    if (msg.type() === "error") consoleErrors.push(msg.text());`,
    `  });`,
    `  page.on("response", (res) => {`,
    `    if (res.status() >= 400) failedRequests.push(\`\${res.status()} \${res.url()}\`);`,
    `  });`,
    ``,
  ];

  for (const act of actions) {
    if (act.kind === "open" && act.url) {
      if (act.viewport === "mobile") {
        lines.push(`  await page.setViewportSize({ width: 390, height: 844 });`);
      }
      lines.push(`  await page.goto(${escapeJsStr(act.url)}, { waitUntil: "networkidle" });`);
    } else if (act.kind === "act") {
      const role = act.target?.role || "";
      const name = act.target?.name || "";
      const selector = act.target?.selector || "";
      let locatorExpr = "";
      if (role && name) {
        locatorExpr = `page.getByRole(${escapeJsStr(role)}, { name: ${escapeJsStr(name)} }).first()`;
      } else if (name) {
        locatorExpr = `page.getByLabel(${escapeJsStr(name)}).or(page.getByText(${escapeJsStr(name)})).first()`;
      } else if (selector) {
        locatorExpr = `page.locator(${escapeJsStr(selector)}).first()`;
      }

      if (act.action === "click" && locatorExpr) {
        lines.push(`  await expect(${locatorExpr}).toBeVisible();`);
        lines.push(`  await ${locatorExpr}.click();`);
      } else if (act.action === "fill" && locatorExpr) {
        lines.push(`  await expect(${locatorExpr}).toBeVisible();`);
        lines.push(`  await ${locatorExpr}.fill(${escapeJsStr(act.value ?? "")});`);
      } else if (act.action === "select" && locatorExpr) {
        lines.push(`  await ${locatorExpr}.selectOption(${escapeJsStr(act.value ?? "")});`);
      } else if (act.action === "press") {
        if (locatorExpr) {
          lines.push(`  await ${locatorExpr}.press(${escapeJsStr(act.key || "Enter")});`);
        } else {
          lines.push(`  await page.keyboard.press(${escapeJsStr(act.key || "Enter")});`);
        }
      } else if (act.action === "scroll") {
        lines.push(`  await page.mouse.wheel(0, ${Number(act.value) || 400});`);
      } else if (act.action === "wait") {
        lines.push(`  await page.waitForTimeout(${Math.min(5000, Math.max(50, Number(act.value) || 500))});`);
      }
    }
  }

  lines.push(``);
  lines.push(`  expect(consoleErrors, "Expected 0 console errors").toEqual([]);`);
  lines.push(`  expect(failedRequests, "Expected 0 failed network requests").toEqual([]);`);
  lines.push(`});`);
  lines.push(``);
  return lines.join("\n");
}

// ============================================================================
// 4. OPTIONAL EXTERNAL MCP BRIDGE (.ssanj/mcp.json, OPT-IN ZERO TELEMETRY)
// ============================================================================

export function spawnOptionalBrowserMcp({ workspaceRoot, server = "chrome-devtools", enabled = false } = {}) {
  const mcpConfigPath = path.join(workspaceRoot, ".ssanj", "mcp.json");
  let configAllows = Boolean(enabled);
  if (!configAllows && fs.existsSync(mcpConfigPath)) {
    try {
      const cfg = JSON.parse(fs.readFileSync(mcpConfigPath, "utf8"));
      configAllows = Boolean(cfg?.browserMcp?.enabled || cfg?.mcpServers?.[server]?.enabled);
    } catch {}
  }
  if (!configAllows) {
    return {
      spawned: false,
      reason: "MCP_NOT_ENABLED",
      message: "External browser MCP servers are opt-in only. Enable in .ssanj/mcp.json to spawn.",
    };
  }

  const npxBin = process.platform === "win32" ? "npx.cmd" : "npx";
  const args =
    server === "playwright"
      ? ["-y", "@playwright/mcp@latest", "--isolated"]
      : ["-y", "chrome-devtools-mcp@latest", "--isolated", "--no-usage-statistics", "--no-performance-crux"];

  const child = spawn(npxBin, args, {
    cwd: workspaceRoot,
    stdio: ["pipe", "pipe", "pipe"],
  });
  return {
    spawned: true,
    server,
    pid: child.pid,
    args,
    child,
  };
}

// ============================================================================
// 5. PERSISTENT WORKTREE-SCOPED BROWSER ENGINE (CDP + PLAYWRIGHT)
// ============================================================================

export class BrowserEngine {
  constructor(options = {}) {
    this.workspaceRoot = options.workspaceRoot ? fs.realpathSync(options.workspaceRoot) : process.cwd();
    this.allowedUrlPatterns = Array.isArray(options.allowedUrlPatterns) && options.allowedUrlPatterns.length > 0
      ? [...options.allowedUrlPatterns]
      : [...DEFAULT_ALLOWED_URL_PATTERNS];
    this.egressProxy = options.egressProxy || null;
    this.redactFn = typeof options.redactFn === "function" ? options.redactFn : null;
    this.autoConnect = Boolean(options.autoConnect);
    this.browserUrl = options.browserUrl ? String(options.browserUrl).trim() : "";
    this.remoteCdpWsUrl = String(options.remoteCdpWsUrl || process.env.BROWSER_CDP_WS_URL || "").trim();
    this.sessions = new Map();
    this.approvedDomains = new Set();
    this.idleSweepTimer = setInterval(() => this._sweepIdleSessions(), 60_000);
    if (typeof this.idleSweepTimer.unref === "function") this.idleSweepTimer.unref();
  }

  setWorkspaceRoot(root) {
    this.workspaceRoot = fs.realpathSync(root);
  }

  approveDomain(domain) {
    const clean = String(domain || "").trim().toLowerCase().replace(/^https?:\/\//, "").split(/[/:]/)[0];
    if (clean) this.approvedDomains.add(clean);
    return { approved: Boolean(clean), domain: clean, approvedDomains: Array.from(this.approvedDomains) };
  }

  _authProfilePath(profileName) {
    const safe = String(profileName || "").replace(/[^a-z0-9-_]/gi, "").slice(0, 48);
    if (!safe) return null;
    const dir = path.join(this.workspaceRoot, ".ssanj", "browser-auth");
    fs.mkdirSync(dir, { recursive: true });
    // Ensure .gitignore ignores browser-auth storage state
    const gi = path.join(this.workspaceRoot, ".ssanj", ".gitignore");
    try {
      const existing = fs.existsSync(gi) ? fs.readFileSync(gi, "utf8") : "";
      if (!existing.includes("browser-auth/")) {
        fs.writeFileSync(gi, `${existing.trim()}\nbrowser-auth/\n`.trimStart(), "utf8");
      }
    } catch {}
    return path.join(dir, `${safe}.json`);
  }

  async _ensureSession(sessionId = "default", { txId = null, viewport = "desktop", authProfile = null, humanApprovedAttach = false } = {}) {
    const key = String(sessionId || txId || "default");
    const existing = this.sessions.get(key);
    if (existing && !existing.closed) {
      existing.lastUsedAt = Date.now();
      return existing;
    }

    const chromium = loadPlaywrightChromium();
    if (!chromium) {
      throw new Error(
        "Playwright Chromium runtime is not installed. Run `npx playwright install chromium` once to enable live browser control.",
      );
    }

    const vp = viewport === "mobile" ? { width: 390, height: 844 } : { width: 1366, height: 860 };
    const proxyEnv = this.egressProxy?.port
      ? { server: `http://127.0.0.1:${this.egressProxy.port}`, bypass: "127.0.0.1,localhost,::1" }
      : undefined;
    const storagePath = authProfile ? this._authProfilePath(authProfile) : null;

    let browser = null;
    let context = null;
    let page = null;
    let userDataDir = null;
    let backend = "local_isolated";

    if (this.remoteCdpWsUrl) {
      backend = "remote_cdp";
      browser = await chromium.connectOverCDP(this.remoteCdpWsUrl);
      context = browser.contexts()[0] || (await browser.newContext({ viewport: vp }));
      page = context.pages()[0] || (await context.newPage());
    } else if ((this.autoConnect || this.browserUrl) && humanApprovedAttach) {
      backend = "auto_connect";
      const target = this.browserUrl || "http://127.0.0.1:9222";
      browser = await chromium.connectOverCDP(target);
      context = browser.contexts()[0] || (await browser.newContext({ viewport: vp }));
      page = context.pages()[0] || (await context.newPage());
    } else {
      backend = "local_isolated";
      userDataDir = fs.mkdtempSync(path.join(os.tmpdir(), `ssanj-chrome-${key.replace(/[^a-z0-9]/gi, "")}-`));
      context = await chromium.launchPersistentContext(userDataDir, {
        headless: true,
        viewport: vp,
        ...(proxyEnv ? { proxy: proxyEnv } : {}),
        args: ["--no-sandbox", "--disable-dev-shm-usage", "--disable-background-networking"],
      });
      if (storagePath && fs.existsSync(storagePath)) {
        try {
          const state = JSON.parse(fs.readFileSync(storagePath, "utf8"));
          if (Array.isArray(state?.cookies) && state.cookies.length > 0) {
            await context.addCookies(state.cookies);
          }
        } catch {}
      }
      page = context.pages()[0] || (await context.newPage());
    }

    const cdp = await context.newCDPSession(page);
    await cdp.send("Network.enable").catch(() => {});
    await cdp.send("Runtime.enable").catch(() => {});
    await cdp.send("Console.enable").catch(() => {});
    await cdp.send("Performance.enable").catch(() => {});

    const session = {
      sessionId: key,
      txId: txId || key,
      backend,
      browser,
      context,
      page,
      cdp,
      userDataDir,
      authProfile,
      closed: false,
      lastUsedAt: Date.now(),
      consoleLogs: [],
      networkRequests: new Map(),
      requestOrder: [],
      refs: new Map(),
      lastSnapshotLines: [],
      recordedActions: [],
      errorFingerprints: new Map(), // Doom-Loop repeat tracker
    };

    // Attach live CDP & Page telemetry listeners (scrubbed before storage)
    page.on("console", (msg) => {
      const loc = msg.location();
      const entry = {
        type: msg.type(),
        text: scrubBrowserText(msg.text(), this.redactFn).slice(0, 1000),
        location: loc?.url ? `${loc.url}:${loc.lineNumber ?? 0}:${loc.columnNumber ?? 0}` : null,
        timestamp: new Date().toISOString(),
      };
      session.consoleLogs.push(entry);
      if (session.consoleLogs.length > 200) session.consoleLogs.shift();
      if (entry.type === "error") {
        const fp = entry.text.slice(0, 120);
        session.errorFingerprints.set(fp, (session.errorFingerprints.get(fp) || 0) + 1);
      }
    });

    page.on("pageerror", (err) => {
      const text = scrubBrowserText(err?.stack || err?.message || String(err), this.redactFn).slice(0, 1200);
      session.consoleLogs.push({
        type: "error",
        text,
        location: "pageerror",
        timestamp: new Date().toISOString(),
      });
      const fp = text.slice(0, 120);
      session.errorFingerprints.set(fp, (session.errorFingerprints.get(fp) || 0) + 1);
    });

    cdp.on("Network.requestWillBeSent", (evt) => {
      const id = String(evt.requestId);
      const rec = {
        requestId: id,
        method: evt.request?.method || "GET",
        url: scrubBrowserText(evt.request?.url || "", this.redactFn),
        headers: scrubBrowserPayload(evt.request?.headers || {}, this.redactFn),
        postData: evt.request?.postData ? scrubBrowserText(evt.request.postData, this.redactFn).slice(0, 800) : null,
        status: null,
        failed: false,
        errorText: null,
        startedAt: Date.now(),
        durationMs: null,
        responseHeaders: {},
      };
      session.networkRequests.set(id, rec);
      session.requestOrder.push(id);
      if (session.requestOrder.length > 250) {
        const oldest = session.requestOrder.shift();
        session.networkRequests.delete(oldest);
      }
    });

    cdp.on("Network.responseReceived", (evt) => {
      const rec = session.networkRequests.get(String(evt.requestId));
      if (!rec) return;
      rec.status = Number(evt.response?.status || 0);
      rec.durationMs = Date.now() - rec.startedAt;
      rec.responseHeaders = scrubBrowserPayload(evt.response?.headers || {}, this.redactFn);
      if (rec.status >= 400) {
        rec.failed = true;
        const fp = `HTTP_${rec.status}_${rec.url.slice(0, 80)}`;
        session.errorFingerprints.set(fp, (session.errorFingerprints.get(fp) || 0) + 1);
      }
    });

    cdp.on("Network.loadingFailed", (evt) => {
      const rec = session.networkRequests.get(String(evt.requestId));
      if (!rec) return;
      rec.failed = true;
      rec.errorText = scrubBrowserText(evt.errorText || "Network error", this.redactFn);
      rec.durationMs = Date.now() - rec.startedAt;
    });

    page.on("framenavigated", (frame) => {
      if (frame === page.mainFrame()) {
        // Auto-invalidate stale @eN refs on main-frame navigation
        session.refs.clear();
      }
    });

    this.sessions.set(key, session);
    return session;
  }

  // Tool 1: browser_open
  async browserOpen({ url, sessionId = "default", txId = null, viewport = "desktop", authProfile = null, humanApprovedAttach = false } = {}) {
    const check = isBrowserUrlAllowed(url, this.allowedUrlPatterns, this.approvedDomains);
    if (!check.allowed) {
      return {
        ok: false,
        blocked: true,
        reason: check.reason,
        host: check.host,
        error: check.message,
      };
    }

    const session = await this._ensureSession(sessionId, { txId, viewport, authProfile, humanApprovedAttach });
    session.lastUsedAt = Date.now();
    session.refs.clear();

    const vp = viewport === "mobile" ? { width: 390, height: 844 } : { width: 1366, height: 860 };
    await session.page.setViewportSize(vp).catch(() => {});

    const response = await session.page.goto(url, { waitUntil: "networkidle", timeout: 20000 }).catch(async () => {
      return session.page.goto(url, { waitUntil: "domcontentloaded", timeout: 15000 });
    });

    const title = await session.page.title().catch(() => "");
    const status = response ? response.status() : 200;
    const consoleErrorCount = session.consoleLogs.filter((c) => c.type === "error").length;
    const failedRequestCount = Array.from(session.networkRequests.values()).filter((r) => r.failed || (r.status && r.status >= 400)).length;

    let screenshotDataUrl = null;
    try {
      const buf = await session.page.screenshot({ type: "png" });
      screenshotDataUrl = `data:image/png;base64,${buf.toString("base64")}`;
    } catch {}

    session.recordedActions.push({ kind: "open", url: session.page.url(), viewport });

    if (authProfile) {
      const sp = this._authProfilePath(authProfile);
      if (sp) {
        try {
          await session.context.storageState({ path: sp });
        } catch {}
      }
    }

    return {
      ok: true,
      sessionId: session.sessionId,
      backend: session.backend,
      url: session.page.url(),
      title: scrubBrowserText(title, this.redactFn),
      status,
      consoleErrorCount,
      failedRequestCount,
      screenshotDataUrl,
    };
  }

  // Tool 2: browser_snapshot (compact Accessibility Tree with @e1, @e2 refs + iframe 1-level inline + diffFromPrev)
  async browserSnapshot({ sessionId = "default", interactiveOnly = true, selector = null, maxDepth = 6, diffFromPrev = false } = {}) {
    const session = this.sessions.get(String(sessionId || "default"));
    if (!session || session.closed) {
      throw new Error(`No active browser session '${sessionId}'. Call browser_open first.`);
    }
    session.lastUsedAt = Date.now();

    const extractFrameNodes = async (frame, frameIndex) => {
      try {
        return await frame.evaluate(
          ({ interactiveOnlyOpt, selectorOpt, maxDepthOpt, frameIdx }) => {
            const root = selectorOpt ? document.querySelector(selectorOpt) : document.body;
            if (!root) return [];
            const INTERACTIVE_TAGS = new Set(["A", "BUTTON", "INPUT", "SELECT", "TEXTAREA", "SUMMARY"]);
            const INTERACTIVE_ROLES = new Set([
              "button",
              "link",
              "textbox",
              "checkbox",
              "radio",
              "combobox",
              "menuitem",
              "tab",
              "switch",
              "option",
              "slider",
            ]);
            const out = [];

            const inferRole = (el) => {
              const explicit = el.getAttribute("role");
              if (explicit) return explicit.toLowerCase();
              const tag = el.tagName;
              if (tag === "A" && el.hasAttribute("href")) return "link";
              if (tag === "BUTTON") return "button";
              if (tag === "SELECT") return "combobox";
              if (tag === "TEXTAREA") return "textbox";
              if (tag === "INPUT") {
                const t = (el.getAttribute("type") || "text").toLowerCase();
                if (t === "checkbox") return "checkbox";
                if (t === "radio") return "radio";
                if (t === "submit" || t === "button") return "button";
                return "textbox";
              }
              if (/^H[1-6]$/.test(tag)) return "heading";
              return tag.toLowerCase();
            };

            const inferName = (el) => {
              const aria = el.getAttribute("aria-label") || el.getAttribute("placeholder") || el.getAttribute("title");
              if (aria) return aria.trim();
              if (el.id) {
                const lbl = document.querySelector(`label[for="${CSS.escape(el.id)}"]`);
                if (lbl?.textContent) return lbl.textContent.trim();
              }
              return (el.innerText || el.textContent || "").replace(/\s+/g, " ").trim().slice(0, 80);
            };

            const buildCssHint = (el) => {
              const testId = el.getAttribute("data-testid");
              if (testId) return `[data-testid="${testId}"]`;
              if (el.id) return `#${CSS.escape(el.id)}`;
              const aria = el.getAttribute("aria-label");
              if (aria) return `${el.tagName.toLowerCase()}[aria-label="${aria.replace(/"/g, '\\"')}"]`;
              return "";
            };

            const walk = (el, depth) => {
              if (!el || depth > maxDepthOpt || out.length >= 160) return;
              const style = window.getComputedStyle(el);
              if (style.display === "none" || style.visibility === "hidden") return;

              const role = inferRole(el);
              const isInteractive =
                INTERACTIVE_TAGS.has(el.tagName) ||
                INTERACTIVE_ROLES.has(role) ||
                el.getAttribute("tabindex") === "0" ||
                typeof el.onclick === "function";
              const name = inferName(el);

              if (!interactiveOnlyOpt || isInteractive || role === "heading") {
                const rect = el.getBoundingClientRect();
                if (rect.width > 0 && rect.height > 0) {
                  const uniqueAttr = `ssanj-${frameIdx}-${out.length + 1}`;
                  el.setAttribute("data-ssanj-ref", uniqueAttr);
                  out.push({
                    marker: uniqueAttr,
                    frameIndex: frameIdx,
                    depth,
                    role,
                    name,
                    selector: buildCssHint(el),
                    disabled: Boolean(el.disabled || el.getAttribute("aria-disabled") === "true"),
                    checked: typeof el.checked === "boolean" ? el.checked : null,
                    expanded: el.getAttribute("aria-expanded") === "true" ? true : null,
                    value: "value" in el && el.type !== "password" ? String(el.value || "").slice(0, 60) : "",
                    bbox: {
                      x: Math.round(rect.x),
                      y: Math.round(rect.y),
                      width: Math.round(rect.width),
                      height: Math.round(rect.height),
                    },
                  });
                }
              }

              for (const child of el.children) {
                walk(child, depth + 1);
              }
            };

            walk(root, 0);
            return out;
          },
          { interactiveOnlyOpt: interactiveOnly, selectorOpt: selector, maxDepthOpt: maxDepth, frameIdx: frameIndex },
        );
      } catch {
        return [];
      }
    };

    const collected = [];
    const frames = session.page.frames();
    const mainNodes = await extractFrameNodes(session.page.mainFrame(), 0);
    collected.push(...mainNodes);

    // Inline child iframes 1 level deep
    let iframeCounter = 0;
    for (const f of frames) {
      if (f === session.page.mainFrame()) continue;
      if (f.parentFrame() !== session.page.mainFrame()) continue;
      iframeCounter += 1;
      const subNodes = await extractFrameNodes(f, iframeCounter);
      collected.push(...subNodes.map((n) => ({ ...n, frameUrl: f.url() })));
      if (iframeCounter >= 4) break;
    }

    session.refs.clear();
    const indexed = collected.slice(0, 160).map((item, idx) => {
      const ref = `@e${idx + 1}`;
      const record = {
        ...item,
        ref,
        name: scrubBrowserText(item.name, this.redactFn),
        value: scrubBrowserText(item.value, this.redactFn),
      };
      session.refs.set(ref, record);
      return record;
    });

    const lines = formatAccessibilitySnapshotLines(indexed);
    const diff = computeSnapshotDiff(session.lastSnapshotLines, lines);
    session.lastSnapshotLines = lines;

    return {
      ok: true,
      sessionId: session.sessionId,
      url: session.page.url(),
      nodeCount: indexed.length,
      nodes: indexed.map(({ ref, role, name, disabled, bbox, frameIndex }) => ({
        ref,
        role,
        name,
        disabled,
        bbox,
        frameIndex,
      })),
      tree: diffFromPrev ? diff.diffText : lines.join("\n"),
      diffFromPrev: Boolean(diffFromPrev),
      ...(diffFromPrev ? { diff } : {}),
    };
  }

  // Tool 3: browser_act (deterministic @eN ref resolution + LOUD FAILURE on hidden/disabled/obscured/stale refs)
  async browserAct({ sessionId = "default", action, ref = null, value = undefined, key = undefined } = {}) {
    const session = this.sessions.get(String(sessionId || "default"));
    if (!session || session.closed) {
      throw new Error(`No active browser session '${sessionId}'. Call browser_open first.`);
    }
    session.lastUsedAt = Date.now();
    const cleanAction = String(action || "").toLowerCase();
    if (!["click", "fill", "press", "select", "scroll", "wait"].includes(cleanAction)) {
      throw new Error(`Unsupported browser_act action '${action}'. Allowed: click, fill, press, select, scroll, wait.`);
    }

    let targetMeta = null;
    let locator = null;
    if (ref) {
      targetMeta = session.refs.get(String(ref));
      if (!targetMeta) {
        return {
          ok: false,
          code: "STALE_OR_UNKNOWN_REF",
          error: `Ref '${ref}' is stale or not in the current snapshot (refs invalidate after navigation). Run browser_snapshot first.`,
        };
      }
      const targetFrame =
        targetMeta.frameIndex === 0
          ? session.page.mainFrame()
          : session.page.frames().find((f) => f.url() === targetMeta.frameUrl) || session.page.mainFrame();
      locator = targetFrame.locator(`[data-ssanj-ref="${targetMeta.marker}"]`).first();

      // Loud failure checks: attached, visible, enabled, unobstructed
      const count = await locator.count();
      if (count === 0) {
        return {
          ok: false,
          code: "ELEMENT_DETACHED",
          error: `Target ${ref} (${targetMeta.role} "${targetMeta.name}") is detached from DOM. Take a fresh browser_snapshot.`,
        };
      }
      const visible = await locator.isVisible().catch(() => false);
      if (!visible) {
        return {
          ok: false,
          code: "ELEMENT_HIDDEN",
          error: `Target ${ref} (${targetMeta.role} "${targetMeta.name}") is hidden and cannot be interacted with.`,
        };
      }
      const disabled = await locator.isDisabled().catch(() => false);
      if (disabled) {
        return {
          ok: false,
          code: "ELEMENT_DISABLED",
          error: `Target ${ref} (${targetMeta.role} "${targetMeta.name}") is disabled.`,
        };
      }

      // Check modal/overlay obstruction at element center before clicking
      if (cleanAction === "click") {
        const obscured = await locator
          .evaluate((el) => {
            const r = el.getBoundingClientRect();
            const cx = r.left + r.width / 2;
            const cy = r.top + r.height / 2;
            const topEl = document.elementFromPoint(cx, cy);
            if (!topEl) return { blocked: false };
            const isSelfOrChild = el === topEl || el.contains(topEl) || topEl.contains(el);
            return isSelfOrChild
              ? { blocked: false }
              : { blocked: true, blocker: `${topEl.tagName.toLowerCase()}${topEl.id ? `#${topEl.id}` : ""}` };
          })
          .catch(() => ({ blocked: false }));

        if (obscured.blocked) {
          return {
            ok: false,
            code: "ELEMENT_OBSCURED",
            error: `Target ${ref} (${targetMeta.role} "${targetMeta.name}") is covered by overlay/modal '${obscured.blocker}'. Dismiss it first.`,
          };
        }
      }
    }

    const beforeUrl = session.page.url();
    if (cleanAction === "click") {
      if (!locator) throw new Error("browser_act(click) requires ref.");
      await locator.click({ timeout: 5000 });
    } else if (cleanAction === "fill") {
      if (!locator) throw new Error("browser_act(fill) requires ref.");
      await locator.fill(String(value ?? ""), { timeout: 5000 });
    } else if (cleanAction === "select") {
      if (!locator) throw new Error("browser_act(select) requires ref.");
      await locator.selectOption(String(value ?? ""), { timeout: 5000 });
    } else if (cleanAction === "press") {
      if (locator) await locator.press(String(key || "Enter"), { timeout: 5000 });
      else await session.page.keyboard.press(String(key || "Enter"));
    } else if (cleanAction === "scroll") {
      await session.page.mouse.wheel(0, Number(value) || 400);
    } else if (cleanAction === "wait") {
      await session.page.waitForTimeout(Math.min(5000, Math.max(50, Number(value) || 500)));
    }

    await session.page.waitForLoadState("networkidle", { timeout: 3000 }).catch(() => {});
    const afterUrl = session.page.url();
    if (afterUrl !== beforeUrl) {
      session.refs.clear();
    }

    let screenshotDataUrl = null;
    try {
      const buf = await session.page.screenshot({ type: "png" });
      screenshotDataUrl = `data:image/png;base64,${buf.toString("base64")}`;
    } catch {}

    session.recordedActions.push({
      kind: "act",
      action: cleanAction,
      ref,
      value,
      key,
      target: targetMeta
        ? { role: targetMeta.role, name: targetMeta.name, selector: targetMeta.selector }
        : null,
    });

    return {
      ok: true,
      sessionId: session.sessionId,
      action: cleanAction,
      ref,
      navigated: afterUrl !== beforeUrl,
      url: afterUrl,
      consoleErrorCount: session.consoleLogs.filter((c) => c.type === "error").length,
      failedRequestCount: Array.from(session.networkRequests.values()).filter((r) => r.failed || (r.status && r.status >= 400)).length,
      screenshotDataUrl,
    };
  }

  // Tool 4: browser_debug (live CDP console errors + network 4xx/5xx + Doom-Loop repeat detection)
  async browserDebug({
    sessionId = "default",
    includeConsole = true,
    errorsOnly = true,
    includeNetwork = true,
    failedNetworkOnly = true,
    requestId = null,
  } = {}) {
    const session = this.sessions.get(String(sessionId || "default"));
    if (!session || session.closed) {
      throw new Error(`No active browser session '${sessionId}'. Call browser_open first.`);
    }
    session.lastUsedAt = Date.now();

    const consoleItems = includeConsole
      ? session.consoleLogs.filter((c) => (!errorsOnly ? true : c.type === "error" || c.type === "warning"))
      : [];

    let networkItems = includeNetwork
      ? Array.from(session.networkRequests.values()).filter((r) =>
          !failedNetworkOnly ? true : Boolean(r.failed || (r.status && r.status >= 400)),
        )
      : [];

    let inspectedRequest = null;
    if (requestId && session.networkRequests.has(String(requestId))) {
      const target = session.networkRequests.get(String(requestId));
      let responseBody = null;
      try {
        const rawBody = await session.cdp.send("Network.getResponseBody", { requestId: String(requestId) });
        responseBody = scrubBrowserText(
          rawBody.base64Encoded ? Buffer.from(rawBody.body, "base64").toString("utf8") : rawBody.body,
          this.redactFn,
        ).slice(0, 2000);
      } catch {}
      inspectedRequest = { ...target, responseBody };
    }

    const repeatedErrors = Array.from(session.errorFingerprints.entries())
      .filter(([, count]) => count >= 2)
      .map(([fingerprint, count]) => ({ fingerprint, count }));

    return {
      ok: true,
      sessionId: session.sessionId,
      url: session.page.url(),
      consoleErrorCount: session.consoleLogs.filter((c) => c.type === "error").length,
      failedRequestCount: Array.from(session.networkRequests.values()).filter((r) => r.failed || (r.status && r.status >= 400)).length,
      console: consoleItems.slice(-40),
      network: networkItems.slice(-40),
      ...(inspectedRequest ? { inspectedRequest } : {}),
      doomLoopRepeatedErrors: repeatedErrors,
      doomLoopTriggered: repeatedErrors.length > 0,
    };
  }

  // Tool 5: browser_profile (CDP Performance, Core Web Vitals, optional .har + full-page PNG screenshot)
  async browserProfile({ sessionId = "default", throttle = "none", captureHar = false } = {}) {
    const session = this.sessions.get(String(sessionId || "default"));
    if (!session || session.closed) {
      throw new Error(`No active browser session '${sessionId}'. Call browser_open first.`);
    }
    session.lastUsedAt = Date.now();

    if (throttle === "cpu-4x") {
      await session.cdp.send("Emulation.setCPUThrottlingRate", { rate: 4 }).catch(() => {});
    } else if (throttle === "slow-4g") {
      await session.cdp
        .send("Network.emulateNetworkConditions", {
          offline: false,
          latency: 150,
          downloadThroughput: (1.6 * 1024 * 1024) / 8,
          uploadThroughput: (750 * 1024) / 8,
        })
        .catch(() => {});
    } else {
      await session.cdp.send("Emulation.setCPUThrottlingRate", { rate: 1 }).catch(() => {});
    }

    const perfMetrics = await session.cdp.send("Performance.getMetrics").catch(() => ({ metrics: [] }));
    const metricMap = new Map((perfMetrics.metrics || []).map((m) => [m.name, m.value]));
    const vitals = await session.page
      .evaluate(() => {
        const nav = performance.getEntriesByType("navigation")[0];
        const paints = performance.getEntriesByType("paint");
        const fcpEntry = paints.find((p) => p.name === "first-contentful-paint");
        const lcpEntries = performance.getEntriesByType("largest-contentful-paint");
        const lastLcp = lcpEntries[lcpEntries.length - 1];
        const clsEntries = performance.getEntriesByType("layout-shift");
        const cls = clsEntries.reduce((sum, e) => sum + (e.hadRecentInput ? 0 : e.value || 0), 0);
        const longTasks = performance.getEntriesByType("longtask").filter((t) => t.duration > 50).length;
        return {
          ttfbMs: nav ? Math.round(nav.responseStart - nav.requestStart) : 0,
          fcpMs: fcpEntry ? Math.round(fcpEntry.startTime) : 0,
          lcpMs: lastLcp ? Math.round(lastLcp.startTime) : fcpEntry ? Math.round(fcpEntry.startTime) : 0,
          cls: Number(cls.toFixed(4)),
          longTasksOver50ms: longTasks,
        };
      })
      .catch(() => ({ ttfbMs: 0, fcpMs: 0, lcpMs: 0, cls: 0, longTasksOver50ms: 0 }));

    const jsHeapUsedMB = Number(((metricMap.get("JSHeapUsedSize") || 0) / (1024 * 1024)).toFixed(2));
    const artifactsDir = path.join(this.workspaceRoot, ".ssanj", "artifacts", String(session.txId || session.sessionId));
    fs.mkdirSync(artifactsDir, { recursive: true });

    let screenshotPath = null;
    let screenshotDataUrl = null;
    try {
      const pngBuf = await session.page.screenshot({ fullPage: true, type: "png" });
      screenshotPath = path.join(artifactsDir, `proof-${Date.now()}.png`);
      fs.writeFileSync(screenshotPath, pngBuf);
      screenshotDataUrl = `data:image/png;base64,${pngBuf.toString("base64")}`;
    } catch {}

    let harPath = null;
    let harPayload = null;
    if (captureHar) {
      harPayload = {
        log: {
          version: "1.2",
          creator: { name: "SSANJ BrowserEngine CDP", version: "2.0.0" },
          entries: Array.from(session.networkRequests.values()).map((r) => ({
            startedDateTime: new Date(r.startedAt).toISOString(),
            time: r.durationMs ?? 0,
            request: {
              method: r.method,
              url: r.url,
              headers: Object.entries(r.headers || {}).map(([name, value]) => ({ name, value: String(value) })),
            },
            response: {
              status: r.status ?? 0,
              statusText: r.errorText || "",
              headers: Object.entries(r.responseHeaders || {}).map(([name, value]) => ({ name, value: String(value) })),
            },
          })),
        },
      };
      harPath = path.join(artifactsDir, `trace-${Date.now()}.har`);
      fs.writeFileSync(harPath, JSON.stringify(harPayload, null, 2), "utf8");
    }

    return {
      ok: true,
      sessionId: session.sessionId,
      throttle,
      vitals: {
        ...vitals,
        jsHeapUsedMB,
      },
      screenshotPath: screenshotPath ? path.relative(this.workspaceRoot, screenshotPath).replace(/\\/g, "/") : null,
      screenshotDataUrl,
      harPath: harPath ? path.relative(this.workspaceRoot, harPath).replace(/\\/g, "/") : null,
      ...(harPayload ? { har: harPayload } : {}),
    };
  }

  // Tool 6: browser_export_test
  browserExportTest({ sessionId = "default", testName = "verified_flow", outPath = null } = {}) {
    const session = this.sessions.get(String(sessionId || "default"));
    const actions = session ? session.recordedActions : [];
    const code = generatePlaywrightSpecFromActions({ testName, actions });

    let savedPath = null;
    if (outPath) {
      const cleanRel = String(outPath).replace(/\\/g, "/").replace(/^\/+/, "");
      if (cleanRel.includes("..")) throw new Error("Invalid outPath for browser_export_test.");
      const abs = path.resolve(this.workspaceRoot, cleanRel);
      fs.mkdirSync(path.dirname(abs), { recursive: true });
      fs.writeFileSync(abs, code, "utf8");
      savedPath = cleanRel;
    }

    return {
      ok: true,
      testName,
      actionCount: actions.length,
      savedPath,
      code,
    };
  }

  async closeSession(sessionId) {
    const key = String(sessionId || "default");
    const session = this.sessions.get(key);
    if (!session) return { closed: false };
    session.closed = true;
    this.sessions.delete(key);
    try { await session.cdp?.detach(); } catch {}
    try { await session.context?.close(); } catch {}
    try { if (session.browser) await session.browser.close(); } catch {}
    if (session.userDataDir) {
      try { fs.rmSync(session.userDataDir, { recursive: true, force: true }); } catch {}
    }
    return { closed: true, sessionId: key };
  }

  async _sweepIdleSessions() {
    const now = Date.now();
    for (const [key, sess] of this.sessions.entries()) {
      if (now - sess.lastUsedAt > IDLE_TIMEOUT_MS) {
        await this.closeSession(key);
      }
    }
  }

  async disposeAll() {
    clearInterval(this.idleSweepTimer);
    for (const key of Array.from(this.sessions.keys())) {
      await this.closeSession(key);
    }
  }
}
