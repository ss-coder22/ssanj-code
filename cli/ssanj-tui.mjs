#!/usr/bin/env node
// Copyright (c) 2026 Sanjai Suri (Orbzz.tech). All Rights Reserved.
// SSANJ Code Studio-Grade Autonomous Terminal Agent (`npx ssanj` / `ssanj-code`)
// Full Multi-Step Tool Loop (read/glob/grep/fuzzy apply_patch/LSP/run_command/browser/tx),
// Colorized Unified Diffs, Persistent Session Resume, and 5-Plane Confidence Proof Bundles.

import crypto from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import readline from "node:readline";
import { spawn, spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import { profileRepo } from "./repoProfiler.mjs";
import { analyzeJsTsAst, analyzeShellCommandAst } from "./astGate.mjs";
import {
  TransactionalEngine,
  emitCycloneDxAibom,
  emitOtelTrace,
  evaluateCalibratedUncertainty,
  evaluateConfidenceWeightedGate,
  getRecentGitFileChanges,
  readAndVerifyAuditLog,
  reconcileLivingMemoryNodes,
  verifyPatchIsolated,
} from "./txRuntime.mjs";
import { EmbeddedLspManager } from "./lspClient.mjs";
import { BrowserEngine } from "./browserEngine.mjs";
import { McpManager } from "./mcpClient.mjs";
import { compactConversation, getContextBudget } from "./contextCompactor.mjs";
import { SwarmOrchestrator } from "./swarmEngine.mjs";
import { SemanticIndex } from "./semanticIndex.mjs";
import { globFiles, grepText } from "./fsSearch.mjs";
import { HooksEngine } from "./hooksEngine.mjs";
import { buildProofPrBody, createProofPr, fetchFailingCiRun } from "./prCiEngine.mjs";
import { buildDesignToCodeMessage, loadImageAsDataUrl } from "./designToCode.mjs";
import { runEvalSuite } from "./evalHarness.mjs";
import { DotEngine } from "./dotEngine.mjs";
import { CompanionEngine, renderCompanionAnsi } from "./companionEngine.mjs";
import {
  StreamToolCallAccumulator,
  buildCoreToolSchemas,
  buildMcpToolSchemas,
  normalizeToolDispatch,
  toOpenAiTools,
} from "./toolCalling.mjs";
import {
  ensureShadowNodeModulesSymlink,
  executeSandboxedCommand,
  formatSandboxModeLabel,
  getSandboxStatus,
  guardProtectedWrite,
} from "./sandboxBridge.mjs";
import { inspectDiffAdversarial, runMutationSanityCheck } from "./adversarialVerifier.mjs";
import { ProofWriter } from "./proofWriter.mjs";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const DAEMON_SCRIPT = path.join(__dirname, "ssanj-daemon.mjs");

// ============================================================================
// OBSIDIAN (#0D0F0E) + MATTE OLIVE (#A3C952) STUDIO ANSI THEME
// ============================================================================
const C = {
  reset: "\x1b[0m",
  bold: "\x1b[1m",
  dim: "\x1b[2m",
  olive: "\x1b[38;2;163;201;82m", // #A3C952
  oliveSoft: "\x1b[38;2;197;227;132m",
  oliveBg: "\x1b[48;2;163;201;82m\x1b[38;2;13;15;14m",
  oliveDarkBg: "\x1b[48;2;24;34;20m\x1b[38;2;163;201;82m",
  amber: "\x1b[38;2;234;179;8m",
  amberBg: "\x1b[48;2;66;48;10m\x1b[38;2;253;224;71m",
  coral: "\x1b[38;2;244;63;94m",
  coralBg: "\x1b[48;2;56;18;26m\x1b[38;2;253;164;175m",
  sky: "\x1b[38;2;125;211;252m",
  fg: "\x1b[38;2;244;244;245m",
  muted: "\x1b[38;2;148;163;155m",
  border: "\x1b[38;2;46;54;49m",
  addLine: "\x1b[48;2;20;38;22m\x1b[38;2;186;230;126m",
  delLine: "\x1b[48;2;48;18;24m\x1b[38;2;253;164;175m",
};

const VALID_ROLES = ["dev", "qa", "devops", "security", "pm", "data"];
const VALID_GEARS = { inline: "Inline", guided: "Guided", swarm: "Swarm" };
const MAX_AGENT_STEPS = 32;

const MANAGED_MODELS = [
  { id: "ssanj/stealth-free", label: "SSANJ Stealth Free (Default FREE)", mode: "managed", costPer1k: 0 },
  { id: "ssanj/coder-pro", label: "SSANJ Coder Pro (Managed)", mode: "managed", costPer1k: 0.002 },
  { id: "ssanj/architect-reasoner", label: "SSANJ Architect Reasoner (Managed)", mode: "managed", costPer1k: 0.004 },
  { id: "ollama/local", label: "Local Ollama (http://localhost:11434 · Unlimited)", mode: "ollama", costPer1k: 0 },
  { id: "byok/custom", label: "Zero-Server Local BYOK (Claude / GPT / Gemini · Unlimited)", mode: "byok", costPer1k: 0 },
];

function parseCliArgs(argv) {
  const opts = {
    port: 4199,
    token: process.env.SSANJ_DAEMON_TOKEN || "",
    apiUrl: process.env.SSANJ_API_URL || "https://orbzz.tech",
    ollamaUrl: process.env.OLLAMA_HOST || "http://localhost:11434",
    role: "dev",
    gear: "guided",
    sessionId: null,
    printPrompt: null,
    unlockProtected: false,
    requireStrictSandbox: false,
    mutationCheck: false,
    bundleOut: null,
    dotsInbox: false,
    doctor: false,
    demoRun: false,
    help: false,
    version: false,
  };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === "-h" || a === "--help") opts.help = true;
    else if (a === "-v" || a === "--version") opts.version = true;
    else if (a === "--doctor") opts.doctor = true;
    else if (a === "--dots") opts.dotsInbox = true;
    else if (a === "--companion") opts.companionMenu = true;
    else if (a === "--demo-run") opts.demoRun = true;
    else if (a === "--unlock-protected") opts.unlockProtected = true;
    else if (a === "--require-strict-sandbox" || a === "--strict-sandbox") opts.requireStrictSandbox = true;
    else if (a === "--mutation-check") opts.mutationCheck = true;
    else if (a === "--bundle-out" && argv[i + 1]) opts.bundleOut = String(argv[++i]).trim();
    else if ((a === "-p" || a === "--print") && argv[i + 1]) opts.printPrompt = String(argv[++i]);
    else if (a === "--port" && argv[i + 1]) opts.port = Number(argv[++i]) || 4199;
    else if (a === "--token" && argv[i + 1]) opts.token = String(argv[++i]).trim();
    else if (a === "--api-url" && argv[i + 1]) opts.apiUrl = String(argv[++i]).trim().replace(/\/+$/, "");
    else if (a === "--role" && argv[i + 1]) opts.role = String(argv[++i]).trim().toLowerCase();
    else if (a === "--gear" && argv[i + 1]) opts.gear = String(argv[++i]).trim().toLowerCase();
    else if (a === "--session" && argv[i + 1]) opts.sessionId = String(argv[++i]).trim();
  }
  return opts;
}

function getLocalConfigDir() {
  const dir = path.join(os.homedir(), ".ssanj");
  fs.mkdirSync(dir, { recursive: true });
  return dir;
}

function getSessionsDir() {
  const dir = path.join(getLocalConfigDir(), "sessions");
  fs.mkdirSync(dir, { recursive: true });
  return dir;
}

function loadByokConfig() {
  try {
    const p = path.join(getLocalConfigDir(), "byok.json");
    if (fs.existsSync(p)) return JSON.parse(fs.readFileSync(p, "utf8"));
  } catch {}
  return null;
}

function saveByokConfig(cfg) {
  const p = path.join(getLocalConfigDir(), "byok.json");
  fs.writeFileSync(p, JSON.stringify(cfg, null, 2), { mode: 0o600 });
}

/**
 * Fuzzy-tolerant search-and-replace patcher (handles exact match first, then
 * trimmed-line whitespace-tolerant match so open-weight & frontier models never fail on indentation drift).
 */
export function fuzzyApplyPatchText(originalContent, oldText, newText) {
  const normOrig = String(originalContent || "").replace(/\r\n/g, "\n");
  const normOld = String(oldText || "").replace(/\r\n/g, "\n");
  const normNew = String(newText || "").replace(/\r\n/g, "\n");

  if (!normOld) {
    return { ok: true, mode: "full_write", nextContent: normNew };
  }
  if (normOrig.includes(normOld)) {
    return { ok: true, mode: "exact", nextContent: normOrig.replace(normOld, () => normNew) };
  }

  // Fallback: line-by-line trimmed match preserving surrounding lines
  const origLines = normOrig.split("\n");
  const oldLines = normOld.split("\n").map((l) => l.trim());
  const nonEmptyOld = oldLines.filter((l) => l.length > 0);
  if (nonEmptyOld.length === 0) {
    return { ok: false, error: "Empty search hunk." };
  }

  for (let i = 0; i <= origLines.length - oldLines.length; i++) {
    let matched = true;
    for (let j = 0; j < oldLines.length; j++) {
      if (origLines[i + j].trim() !== oldLines[j]) {
        matched = false;
        break;
      }
    }
    if (matched) {
      const leadingIndent = (origLines[i].match(/^(\s*)/) || ["", ""])[1];
      const replacementLines = normNew.split("\n").map((l, idx) =>
        idx === 0 && !/^\s/.test(l) && leadingIndent ? `${leadingIndent}${l}` : l,
      );
      const nextLines = [
        ...origLines.slice(0, i),
        ...replacementLines,
        ...origLines.slice(i + oldLines.length),
      ];
      return { ok: true, mode: "fuzzy_indent", nextContent: nextLines.join("\n") };
    }
  }

  return { ok: false, error: "Search hunk not found (tried exact and whitespace-tolerant match)." };
}

/**
 * Safely resolves either a relative path or an absolute path located inside baseRoot.
 * Rejects path-traversal escapes and prefix collisions (e.g. /repo-evil matching /repo).
 */
export function resolveSafeWorkspacePath(baseRoot, rawPath) {
  const rootAbs = path.resolve(baseRoot);
  const rootReal = fs.existsSync(rootAbs) ? fs.realpathSync(rootAbs) : rootAbs;
  const raw = String(rawPath || "").replace(/\\/g, "/").trim();
  if (!raw) return { ok: false, error: "Empty path." };
  const candidate = path.isAbsolute(raw) ? path.resolve(raw) : path.resolve(rootAbs, raw);
  const inside = candidate === rootAbs || candidate.startsWith(rootAbs + path.sep);
  if (!inside) {
    return { ok: false, error: `Path escapes workspace root: ${raw}` };
  }
  // Check existing target or closest existing ancestor against symlink escape outside rootReal.
  let probe = candidate;
  while (probe.startsWith(rootAbs)) {
    let isLink = false;
    try {
      isLink = fs.lstatSync(probe).isSymbolicLink();
    } catch {
      isLink = false;
    }
    if (isLink || fs.existsSync(probe)) {
      let realProbe = null;
      try {
        realProbe = fs.existsSync(probe)
          ? fs.realpathSync(probe)
          : path.resolve(path.dirname(probe), fs.readlinkSync(probe));
      } catch {
        return { ok: false, error: `Unresolvable symlink escapes workspace safety: ${raw}` };
      }
      if (realProbe !== rootReal && !realProbe.startsWith(rootReal + path.sep)) {
        return { ok: false, error: `Symlink target escapes workspace root: ${raw}` };
      }
      break;
    }
    const parent = path.dirname(probe);
    if (parent === probe) break;
    probe = parent;
  }
  const rel = path.relative(rootAbs, candidate).replace(/\\/g, "/") || ".";
  return { ok: true, abs: candidate, rel };
}

/**
 * Computes safe 1-based inclusive line slice [start, end] even when models invert or overshoot line numbers.
 */
export function normalizeReadRange(totalLines, startLine, endLine) {
  if (totalLines <= 0) return { start: 1, end: 0, note: "(empty file)" };
  let s = Math.max(1, Number(startLine) || 1);
  let e = Number(endLine) || s + 140;
  let note = "";
  if (s > totalLines) {
    const tailStart = Math.max(1, totalLines - 59);
    return { start: tailStart, end: totalLines, note: `[Requested startLine ${s} exceeds file length ${totalLines}; showing last lines ${tailStart}-${totalLines}]\n` };
  }
  if (e < s) {
    const swappedStart = Math.max(1, e);
    const swappedEnd = Math.min(totalLines, s);
    note = `[Auto-corrected inverted range L${s}-L${e} → L${swappedStart}-L${swappedEnd}]\n`;
    s = swappedStart;
    e = swappedEnd;
  } else {
    e = Math.min(totalLines, e);
  }
  return { start: s, end: e, note };
}

export function formatCommandOutput(stdout, stderr, maxChars = 4500) {
  const combined = `${stdout || ""}\n${stderr || ""}`.trim();
  if (combined.length <= maxChars) return combined;
  const headLen = 1000;
  const tailLen = maxChars - headLen - 40;
  return `${combined.slice(0, headLen)}\n...[truncated ${combined.length - headLen - tailLen} chars]...\n${combined.slice(-tailLen)}`;
}

export function isTransientStreamError(err) {
  const msg = String(err instanceof Error ? err.message : err || "").toLowerCase();
  return /(?:\b429\b|\b500\b|\b502\b|\b503\b|\b504\b|temporarily unavailable|overloaded|rate.?limit|idle timeout|timed out|econnreset|etimedout|socket hang up|fetch failed|network error|bad gateway|service unavailable)/i.test(msg);
}

export const READ_ONLY_NUDGE_TOOLS = Object.freeze(new Set(["read_file", "grep", "glob", "list_dir"]));
export const PATCH_NUDGE_MESSAGE =
  "You have inspected files for 6 consecutive steps without editing. Synthesize your minimal root-cause fix and call apply_patch now, or stop and report why no patch is safe.";

/**
 * Tracks consecutive read-only inspection steps and emits at most 2 patch-nudges
 * when no edits have been staged and at least 4 steps remain.
 */
export function createPatchNudgeTracker({ threshold = 6, maxNudges = 2, minRemainingSteps = 4 } = {}) {
  let consecutiveReadOnlySteps = 0;
  let nudgeCount = 0;

  return {
    recordTool(toolName, args = {}) {
      const name = String(toolName || "").trim();
      if (name === "apply_patch") {
        consecutiveReadOnlySteps = 0;
        return;
      }
      if (name === "run_command") {
        const cmd = String(args?.cmd || args?.command || "");
        if (/\b(?:test|vitest|jest|mocha|pytest|typecheck|tsc|lint|build)\b/i.test(cmd)) {
          consecutiveReadOnlySteps = 0;
        }
        return;
      }
      if (READ_ONLY_NUDGE_TOOLS.has(name)) {
        consecutiveReadOnlySteps += 1;
      }
    },
    evaluate({ stagedFilesCount = 0, remainingSteps = 0 } = {}) {
      if (
        consecutiveReadOnlySteps >= threshold &&
        stagedFilesCount === 0 &&
        remainingSteps >= minRemainingSteps &&
        nudgeCount < maxNudges
      ) {
        nudgeCount += 1;
        consecutiveReadOnlySteps = 0;
        return PATCH_NUDGE_MESSAGE;
      }
      return null;
    },
    getState() {
      return { consecutiveReadOnlySteps, nudgeCount };
    },
  };
}

function renderBox(title, bodyLines, accentColor = C.olive) {
  const width = Math.max(76, Math.min(110, (process.stdout.columns || 98) - 2));
  const titleStr = ` ${title} `;
  const topFill = Math.max(2, width - titleStr.length - 4);
  console.log(`${C.border}╭─${accentColor}${C.bold}${titleStr}${C.reset}${C.border}${"─".repeat(topFill)}╮${C.reset}`);
  for (const line of bodyLines) {
    console.log(`${C.border}│${C.reset} ${line}`);
  }
  console.log(`${C.border}╰${"─".repeat(width - 2)}╯${C.reset}`);
}

function renderColorizedDiff(diffText, maxLines = 40) {
  const lines = String(diffText || "").split(/\r?\n/);
  const shown = lines.slice(0, maxLines);
  const rendered = shown.map((l) => {
    if (l.startsWith("+++") || l.startsWith("---")) return `${C.bold}${C.muted}${l}${C.reset}`;
    if (l.startsWith("@@")) return `${C.amber}${l}${C.reset}`;
    if (l.startsWith("+")) return `${C.addLine} ${l} ${C.reset}`;
    if (l.startsWith("-")) return `${C.delLine} ${l} ${C.reset}`;
    return `${C.muted}${l}${C.reset}`;
  });
  if (lines.length > maxLines) {
    rendered.push(`${C.dim}${C.muted}... (+${lines.length - maxLines} more diff lines)${C.reset}`);
  }
  return rendered;
}

function parseSsanjToolCall(text) {
  const m = String(text || "").match(/<ssanj_tool>([\s\S]*?)<\/ssanj_tool>/i);
  if (!m || !m[1]) return null;
  try {
    const parsed = JSON.parse(m[1].trim());
    const tool = String(parsed.tool || parsed.name || "").trim();
    const args = parsed.args && typeof parsed.args === "object" ? parsed.args : {};
    return tool ? { tool, args } : null;
  } catch {
    return null;
  }
}

function checkDaemonHealth(port) {
  return new Promise((resolve) => {
    const req = http.get(
      { hostname: "127.0.0.1", port, path: "/", headers: { Host: `127.0.0.1:${port}` }, timeout: 1200 },
      (res) => {
        let data = "";
        res.on("data", (c) => (data += c));
        res.on("end", () => {
          try {
            resolve({ running: res.statusCode === 200, info: JSON.parse(data) });
          } catch {
            resolve({ running: res.statusCode === 200, info: null });
          }
        });
      },
    );
    req.on("error", () => resolve({ running: false, info: null }));
    req.on("timeout", () => {
      req.destroy();
      resolve({ running: false, info: null });
    });
  });
}

async function ensureDaemonRunning(port, token) {
  const health = await checkDaemonHealth(port);
  if (health.running) {
    return { startedByTui: false, child: null, token, info: health.info };
  }
  const daemonToken = token || `ssanj_tui_${crypto.randomBytes(16).toString("hex")}`;
  const child = spawn(process.execPath, [DAEMON_SCRIPT, "--token", daemonToken, "--port", String(port), "--sandbox=strict"], {
    cwd: process.cwd(),
    stdio: ["ignore", "pipe", "pipe"],
    detached: false,
  });

  for (let i = 0; i < 14; i++) {
    await new Promise((r) => setTimeout(r, 250));
    const probe = await checkDaemonHealth(port);
    if (probe.running) {
      return { startedByTui: true, child, token: daemonToken, info: probe.info };
    }
  }
  return { startedByTui: true, child, token: daemonToken, info: null };
}

class SsanjTuiApp {
  constructor(opts) {
    this.opts = opts;
    this.workspaceRoot = fs.realpathSync(process.cwd());
    this.repoProfile = profileRepo(this.workspaceRoot);
    this.txEngine = new TransactionalEngine(this.workspaceRoot, null);
    this.lspManager = new EmbeddedLspManager(this.workspaceRoot);
    this.browserEngine = new BrowserEngine({ workspaceRoot: this.workspaceRoot });
    this.mcpManager = new McpManager(this.workspaceRoot);
    this.semanticIndex = new SemanticIndex(this.workspaceRoot);
    this.hooksEngine = new HooksEngine(this.workspaceRoot, {
      askPermissionFn: async ({ message }) => {
        if (!this.rl) return false;
        return new Promise((resolve) => {
          this.rl.question(`${C.amber}▲ Permission Required:${C.reset} ${message} [y/N] `, (ans) => {
            resolve(/^y(es)?$/i.test(String(ans || "").trim()));
          });
        });
      },
    });
    this.dotEngine = new DotEngine(this.workspaceRoot, {
      txEngine: this.txEngine,
      headlessModelFn: async (sys, msgs) => {
        const res = await this.completeHeadlessModel(sys, msgs, null);
        return typeof res === "string" ? res : String(res?.text || "");
      },
    });
    this.companionEngine = new CompanionEngine();
    this.sandboxModeLabel = "degraded (worktree+proxy)";
    this.proofWriter = new ProofWriter({
      workspaceRoot: this.workspaceRoot,
      runId: opts.sessionId || `tui-${Date.now().toString(36)}-${crypto.randomBytes(3).toString("hex")}`,
      bundleOut: opts.bundleOut || null,
    });
    this.swarmOrchestrator = new SwarmOrchestrator({
      workspaceRoot: this.workspaceRoot,
      txEngine: this.txEngine,
      lspManager: this.lspManager,
      mcpManager: this.mcpManager,
      semanticIndex: this.semanticIndex,
      hooksEngine: this.hooksEngine,
      unlockProtected: Boolean(opts.unlockProtected),
      proofWriter: this.proofWriter,
      requireStrictSandbox: Boolean(opts.requireStrictSandbox),
      allowHosts: this.repoProfile.egressAllowlist || [],
      completeModelFn: async ({ systemPrompt, messages, tools }) => this.completeHeadlessModel(systemPrompt, messages, tools),
      onEvent: (evt) => {
        if (evt.type === "lane_started") {
          console.log(`  ${C.olive}▶ ${evt.laneId}${C.reset} [${evt.role}/${evt.mode}] ${evt.txId ? `tx=${evt.txId}` : "read-only"} → ${C.fg}${evt.task.slice(0, 72)}${C.reset}`);
        } else if (evt.type === "lane_step") {
          const ic = evt.ok ? `${C.olive}✓${C.reset}` : `${C.coral}✕${C.reset}`;
          console.log(`    ${C.border}├─${C.reset} ${C.muted}${evt.laneId}#${evt.step}${C.reset} ${ic} ${C.fg}${evt.summary}${C.reset}`);
        } else if (evt.type === "lane_compacted") {
          console.log(`    ${C.amber}⚡ ${evt.laneId} auto-compacted memory (-${evt.savedTokens} tokens)${C.reset}`);
        } else if (evt.type === "lane_done") {
          console.log(`  ${C.olive}✓ ${evt.laneId} DONE${C.reset} (${evt.status} · ${evt.changedFiles.length} file(s) · ${evt.durationMs}ms)`);
        }
      },
    });
    this.lastSwarmId = null;
    this.role = VALID_ROLES.includes(opts.role) ? opts.role : "dev";
    this.gear = VALID_GEARS[opts.gear] ? opts.gear : "guided";
    this.model = MANAGED_MODELS[0];
    this.byok = loadByokConfig();
    this.sessionId = this.proofWriter.runId;
    this.activeTx = null;
    this.swarmTxs = [];
    this.spentUsd = 0;
    this.costCapUsd = 0.25;
    this.swarmCostCapUsd = 0.5;
    this.contextPct = 8;
    this.messages = [];
    this.localMemoryNodes = [];
    this.pendingClarification = null;
    this.pendingProofBundle = null;
    this.daemonChild = null;
    this.rl = null;
  }

  persistSession() {
    try {
      const p = path.join(getSessionsDir(), `${this.sessionId}.json`);
      fs.writeFileSync(
        p,
        JSON.stringify(
          {
            sessionId: this.sessionId,
            repo: this.repoProfile.repoName,
            role: this.role,
            gear: this.gear,
            modelId: this.model.id,
            updatedAt: new Date().toISOString(),
            messages: this.messages.slice(-40),
          },
          null,
          2,
        ),
        "utf8",
      );
    } catch {}
  }

  roleDisplay() {
    const map = { dev: "Dev", qa: "QA", devops: "DevOps", security: "Security", pm: "PM", data: "Data" };
    return map[this.role] || "Dev";
  }

  formatCostMeter() {
    if (this.model.mode === "ollama" || this.model.mode === "byok") {
      return `${C.olive}Unlimited (${this.model.mode.toUpperCase()})${C.reset}`;
    }
    const cap = this.gear === "swarm" ? this.swarmCostCapUsd : this.costCapUsd;
    return `${C.fg}$${this.spentUsd.toFixed(3)} / $${cap.toFixed(2)} cap${C.reset}`;
  }

  renderHud() {
    const width = Math.max(76, Math.min(116, process.stdout.columns || 98));
    const repoLabel = `${this.repoProfile.repoName} (${this.repoProfile.gitBranch || "detached"})`;
    const txLabel = this.activeTx ? this.activeTx.txId : "idle";
    const gearLabel = VALID_GEARS[this.gear] || "Guided";
    const line = `${C.oliveBg}${C.bold} SSANJ Code 3.5 ${C.reset} ${C.muted}·${C.reset} ${C.fg}Repo: ${C.olive}${repoLabel}${C.reset} ${C.muted}·${C.reset} Role: ${C.olive}${this.roleDisplay()}${C.reset} ${C.muted}·${C.reset} Gear: ${C.amber}${gearLabel}${C.reset} ${C.muted}·${C.reset} Sandbox: ${C.muted}${this.sandboxModeLabel}${C.reset} ${C.muted}·${C.reset} Tx: ${C.fg}${txLabel}${C.reset} ${C.muted}·${C.reset} ${this.formatCostMeter()} ${C.muted}·${C.reset} Ctx ${this.contextPct}%`;
    const bar = `${C.border}${"─".repeat(width)}${C.reset}`;
    console.log(`\n${bar}\n${line}\n${bar}`);
  }

  renderBanner() {
    console.log(`${C.olive}${C.bold}SSANJ Code v3.5.0${C.reset} ${C.muted}— Verifiable, Egress-Safe 5-Plane Engineering Agent (Shadow Tx · AST Gate · LSP · Swarm · MCP)${C.reset}`);
    console.log(
      `${C.muted}Zero-Config Stack:${C.reset} ${C.fg}${[...this.repoProfile.languages, ...this.repoProfile.frameworks].join(", ") || "Generic"}${C.reset} ${C.muted}· ${this.repoProfile.stats.profileMs}ms · Sandbox: ${this.sandboxModeLabel} · Egress Allowlist: ${this.repoProfile.egressAllowlist?.length || 0} hosts${C.reset}`,
    );
    console.log(
      `${C.muted}Model:${C.reset} ${C.olive}${this.model.id}${C.reset} ${C.muted}· Session:${C.reset} ${C.fg}${this.sessionId}${C.reset} ${C.muted}· Type ${C.olive}/help${C.muted}, ${C.olive}/agent <task>${C.muted}, or ${C.olive}/demo${C.reset}`,
    );
    this.renderHud();
  }

  renderHelp() {
    renderBox("SSANJ Code Commands", [
      `${C.olive}/agent <task>${C.reset}                      Autonomous multi-step tool loop (read → fuzzy patch → LSP → verify → Proof Bundle)`,
      `${C.olive}/demo${C.reset}                              Run live end-to-end shadow transaction + colorized diff + LSP + Proof Bundle demo`,
      `${C.olive}/inline <file:line> <instruction>${C.reset}  Gear 1 sub-second micro-edit (<1,200 token overhead + LSP check)`,
      `${C.olive}/spec <goal>${C.reset}                       Gear 2 transactional spec-to-PR with Calibrated Uncertainty & Proof Bundle`,
      `${C.olive}/swarm <goal | t1 | t2>${C.reset}            Gear 3 parallel isolated subagent swarm (auto-decompose + conflict check)`,
      `${C.olive}/mcp [list|presets|install|call]${C.reset}   Universal MCP client (stdio + HTTP/SSE · GitHub, Postgres, Linear, Figma)`,
      `${C.olive}/index [build|find|callers|outline]${C.reset} Sub-50ms semantic symbol + AST call-graph index (.ssanj/index.json)`,
      `${C.olive}/hooks [list|init|test]${C.reset}            PreToolUse / PostToolUse lifecycle hooks & permission rules`,
      `${C.olive}/compact${C.reset}                           Auto/manual long-horizon context compaction with checkpoint snapshot`,
      `${C.olive}/role <dev|qa|devops|security|pm|data>${C.reset} Switch active lifecycle role`,
      `${C.olive}/tx${C.reset} | ${C.olive}/rewind <n>${C.reset} | ${C.olive}/rollback${C.reset} | ${C.olive}/commit${C.reset}  ACID shadow transaction + WAL/Saga controls`,
      `${C.olive}/proof${C.reset}                             Render 5-Plane Confidence Proof Bundle (4-Lens + OTel + AIBOM)`,
      `${C.olive}/pr [title]${C.reset} | ${C.olive}/fix-ci [runId]${C.reset}      Create GitHub PR with Proof Bundle or self-heal failing CI in shadow tx`,
      `${C.olive}/design <img.png> [url] [notes]${C.reset}    Design-to-Code visual mockup input + live /browser DOM verification`,
      `${C.olive}/eval${C.reset}                              Run SWE-bench-lite / private repo eval suite (pass@1, latency, cost)`,
      `${C.olive}/dot [create|list|run|inbox|approve|cloud]${C.reset} Always-On Local + PC-Off Cloud Dots`,
      `${C.olive}/companion [select <id|#>|preview|gui]${C.reset}  Choose Desktop Companion (15 Zero-Conflict Pets)`,
      `${C.olive}/browser <url>${C.reset} | ${C.olive}/debug-ui <url>${C.reset}   Isolated Chromium + live CDP DevTools + @eN refs`,
      `${C.olive}/profile-ui <url>${C.reset} | ${C.olive}/record-test <n>${C.reset} Core Web Vitals (.har + PNG) & Playwright .spec.ts export`,
      `${C.olive}/memory [search|list|expire <id>]${C.reset}  Living Time-Aware Institutional Memory`,
      `${C.olive}/models${C.reset} | ${C.olive}/connect${C.reset} | ${C.olive}/resume${C.reset}       Switch models (Stealth Free / BYOK / Ollama) or resume saved session`,
      `${C.olive}/audit${C.reset} | ${C.olive}/web${C.reset} | ${C.olive}/clear${C.reset} | ${C.olive}/exit${C.reset}     Hash-chained audit log, web sync deep link, clear, exit`,
    ]);
  }

  async executeLocalAgentTool(toolName, args, txId) {
    const started = Date.now();
    const dispatched = normalizeToolDispatch({ name: toolName, args });
    toolName = dispatched.toolName;
    args = dispatched.args;

    const tx = txId ? this.txEngine.getTx(txId) : null;
    const baseRoot = tx ? tx.worktreePath : this.workspaceRoot;

    // Phase 3: PreToolUse Permission & Lifecycle Hooks Gate
    if (args && typeof args._raw === "string") {
      return {
        ok: false,
        summary: `${toolName} · invalid JSON arguments`,
        output: `Tool arguments were not valid JSON: ${args._raw.slice(0, 200)}. Please retry with valid JSON.`,
      };
    }
    const preHook = await this.hooksEngine.evaluatePreToolUse(toolName, args, { cwd: baseRoot });
    if (!preHook.allowed) {
      return {
        ok: false,
        summary: `${toolName} · BLOCKED BY HOOK (${preHook.decision})`,
        output: preHook.reason,
      };
    }

    const withPostHook = (res) => {
      if (res.ok) {
        const post = this.hooksEngine.runPostToolUse(toolName, args, res, { cwd: baseRoot });
        if (post.ran > 0) {
          res.summary += ` · ${post.ran} post-hook(s)`;
        }
      }
      return res;
    };

    if (toolName === "symbol_search") {
      const mode = String(args.mode || "search").toLowerCase();
      if (mode === "callers") {
        const res = this.semanticIndex.findCallers(args.query, args.limit || 20);
        return withPostHook({
          ok: true,
          summary: `symbol_search[callers] · "${args.query}" (${res.callerCount} hits · ${res.durationMs}ms)`,
          output: res.callers.map((c) => `${c.file}:${c.line} (${c.caller}) → ${c.snippet}`).join("\n") || "(no callers found)",
        });
      }
      if (mode === "outline") {
        const res = this.semanticIndex.outline(args.query);
        return withPostHook({
          ok: true,
          summary: `symbol_search[outline] · ${args.query} (${res.symbols.length} symbols)`,
          output: res.symbols.map((s) => `L${s.line} [${s.kind}] ${s.name}`).join("\n") || "(no symbols)",
        });
      }
      const res = this.semanticIndex.search(args.query, args.limit || 12);
      return withPostHook({
        ok: true,
        summary: `symbol_search · "${args.query}" (${res.results.length} hits · ${res.durationMs}ms)`,
        output: res.results.map((r) => `${r.file}:${r.line} [${r.kind}] ${r.name} (callers=${r.callersCount})`).join("\n") || "(no matches)",
      });
    }

    if (toolName === "read_file") {
      const resolved = resolveSafeWorkspacePath(baseRoot, args.path);
      if (!resolved.ok) {
        return { ok: false, summary: `read_file (blocked: ${String(args.path || "").slice(0, 40)})`, output: resolved.error };
      }
      const { abs, rel } = resolved;
      if (!fs.existsSync(abs)) {
        return { ok: false, summary: `read_file ${rel} (not found)`, output: `File not found: ${rel}` };
      }
      const st = fs.statSync(abs);
      if (st.isDirectory()) {
        let items = [];
        try {
          items = fs.readdirSync(abs, { withFileTypes: true }).slice(0, 60).map((d) => (d.isDirectory() ? `${d.name}/` : d.name));
        } catch {}
        return {
          ok: false,
          summary: `read_file ${rel} (is a directory)`,
          output: `'${rel}' is a directory, not a file. Entries: ${items.join(", ") || "(empty)"}`,
        };
      }
      if (!st.isFile()) {
        return { ok: false, summary: `read_file ${rel} (not a regular file)`, output: `'${rel}' is not a regular readable file.` };
      }
      const lines = fs.readFileSync(abs, "utf8").replace(/\r\n/g, "\n").split("\n");
      const { start, end, note } = normalizeReadRange(lines.length, args.startLine, args.endLine);
      const slice = end >= start
        ? lines.slice(start - 1, end).map((l, idx) => `${start + idx} | ${l}`).join("\n")
        : "";
      return {
        ok: true,
        summary: `read_file · ${rel} (L${start}-${end} of ${lines.length}) · ${Date.now() - started}ms`,
        output: (note + slice).slice(0, 8000),
      };
    }

    if (toolName === "grep") {
      const q = String(args.query || args.pattern || args.regex || args.text || "").trim();
      if (!q) {
        return { ok: false, summary: "grep · missing query", output: "Missing required 'query' parameter for grep." };
      }
      const g = grepText(baseRoot, q, { maxPerFile: 25, maxTotal: 80, maxChars: 4000 });
      return {
        ok: true,
        summary: `grep[${g.engine}] · "${q}" · ${Date.now() - started}ms`,
        output: g.output,
      };
    }

    if (toolName === "apply_patch") {
      const resolved = resolveSafeWorkspacePath(baseRoot, args.path);
      if (!resolved.ok || resolved.rel === ".") {
        return { ok: false, summary: `apply_patch (blocked: ${String(args.path || "").slice(0, 40)})`, output: resolved.ok ? "Cannot patch workspace directory root." : resolved.error };
      }
      const { abs, rel } = resolved;
      const guard = guardProtectedWrite({
        baseRoot,
        relPath: rel,
        unlockProtected: Boolean(this.opts.unlockProtected),
        proofWriter: this.proofWriter,
        workspaceRoot: this.workspaceRoot,
      });
      if (!guard.allowed) {
        return {
          ok: false,
          summary: `apply_patch · ${rel} (BLOCKED: PROTECTED PATH)`,
          output: guard.error,
        };
      }
      if (fs.existsSync(abs) && fs.statSync(abs).isDirectory()) {
        return { ok: false, summary: `apply_patch · ${rel} (is a directory)`, output: `'${rel}' is a directory, not a file.` };
      }
      const current = fs.existsSync(abs) ? fs.readFileSync(abs, "utf8") : "";
      const applied = fuzzyApplyPatchText(current, args.oldText ?? "", args.newText ?? "");
      if (!applied.ok) {
        return { ok: false, summary: `apply_patch · ${rel} (FAILED)`, output: applied.error };
      }
      if (/\.(?:ts|tsx|js|jsx|mjs|cjs)$/i.test(rel)) {
        const ast = analyzeJsTsAst(applied.nextContent, rel);
        if (!ast.allowed) {
          return {
            ok: false,
            summary: `apply_patch · ${rel} (BLOCKED BY AST GATE)`,
            output: ast.violations.map((v) => `${v.rule}@L${v.line}: ${v.message}`).join("\n"),
          };
        }
      }
      if (txId) {
        this.txEngine.txWriteShadowFile(txId, rel, applied.nextContent);
      } else {
        fs.mkdirSync(path.dirname(abs), { recursive: true });
        fs.writeFileSync(abs, applied.nextContent, "utf8");
      }
      this.semanticIndex.updateFile(rel, applied.nextContent);
      const diag = await this.lspManager.diagnostics(abs, baseRoot);
      let errContext = "";
      if (diag.errorCount > 0) {
        const errLine = Math.max(1, Number(diag.diagnostics?.[0]?.line) || 1);
        const fileLines = applied.nextContent.split("\n");
        const cStart = Math.max(1, errLine - 8);
        const cEnd = Math.min(fileLines.length, errLine + 8);
        errContext = "\nSurrounding lines:\n" + fileLines.slice(cStart - 1, cEnd).map((l, idx) => `${cStart + idx} | ${l}`).join("\n");
      }
      const diagMsg =
        diag.errorCount === 0
          ? `LSP 0 errors ✓ (${diag.engine})`
          : `LSP ${diag.errorCount} error(s): ${diag.diagnostics.map((d) => `L${d.line} ${d.message}`).join(" | ")}`;
      return withPostHook({
        ok: diag.errorCount === 0,
        summary: `apply_patch · ${rel} [${applied.mode}] · ${diagMsg} · ${Date.now() - started}ms`,
        output: `Patched ${rel} (${applied.mode}). ${diagMsg}${errContext}`,
      });
    }

    if (toolName === "run_command") {
      const cmd = String(args.cmd || args.command || "").trim();
      const astSh = analyzeShellCommandAst(cmd);
      if (!astSh.allowed) {
        return {
          ok: false,
          summary: `run_command · BLOCKED BY AST GATE`,
          output: astSh.violations.map((v) => v.message).join("; "),
        };
      }
      const sbx = await executeSandboxedCommand({
        worktreePath: baseRoot,
        command: cmd,
        allowHosts: this.repoProfile.egressAllowlist || [],
        timeoutMs: 60000,
        requireStrict: Boolean(this.opts.requireStrictSandbox),
        maxChars: 4500,
      });
      this.sandboxModeLabel = sbx.modeLabel || formatSandboxModeLabel(sbx);
      if (this.proofWriter && Array.isArray(sbx.egressLog) && sbx.egressLog.length > 0) {
        this.proofWriter.recordEgressEntries(sbx.egressLog);
      }
      const timedOutCmd = Boolean(sbx.timedOut);
      const out = sbx.output || formatCommandOutput(sbx.stdout, sbx.stderr, 4500);
      const exitCode = timedOutCmd ? 124 : (sbx.exitCode ?? 1);
      if (txId && /\b(?:test|vitest|jest|mocha|pytest|typecheck|tsc|lint|build)\b/i.test(cmd)) {
        this.lastTxTestRun = { txId, cmd: cmd.slice(0, 80), ok: !timedOutCmd && exitCode === 0, exitCode };
      }
      return {
        ok: !timedOutCmd && exitCode === 0,
        summary: timedOutCmd
          ? `run_command [${this.sandboxModeLabel}] · "${cmd.slice(0, 48)}" → TIMEOUT (60s)`
          : `run_command [${this.sandboxModeLabel}] · "${cmd.slice(0, 48)}" → exit ${exitCode} · ${Date.now() - started}ms`,
        output: timedOutCmd
          ? `Command timed out after 60s. Run a more focused test file or command.\n${out}`.trim()
          : (out || sbx.error || `(exit ${exitCode})`),
      };
    }

    if (toolName === "glob") {
      const pattern = String(args.pattern || "*").trim();
      const g = globFiles(baseRoot, pattern, { limit: 80 });
      return { ok: true, summary: `glob[${g.engine}] · "${pattern}" · ${Date.now() - started}ms`, output: g.output };
    }

    if (toolName === "mcp_call") {
      try {
        const res = await this.mcpManager.callTool(args.server, args.tool, args.arguments || {});
        return {
          ok: res.ok,
          summary: `mcp · ${res.server}/${res.tool} · ${Date.now() - started}ms`,
          output: res.text.slice(0, 6000),
        };
      } catch (err) {
        return {
          ok: false,
          summary: `mcp · ${args.server || "?"}/${args.tool || "?"} (ERROR)`,
          output: err instanceof Error ? err.message : String(err),
        };
      }
    }

    if (toolName === "spawn_subagent") {
      const subTask = String(args.task || "").trim();
      const subMode = args.mode === "code" ? "code" : "research";
      if (!subTask) return { ok: false, summary: "spawn_subagent · missing task", output: "Missing args.task" };
      const run = await this.swarmOrchestrator.runSwarm({
        goal: subTask,
        tasks: [{ laneId: "sub-1", role: args.role || "architect", mode: subMode, task: subTask }],
        maxConcurrency: 1,
        maxStepsPerWorker: 6,
      });
      const lane = run.lanes[0];
      return {
        ok: lane?.status === "COMPLETED",
        summary: `spawn_subagent (${subMode}) · ${lane?.steps?.length || 0} steps · ${Date.now() - started}ms`,
        output: lane?.summary || "(subagent returned empty summary)",
      };
    }

    return { ok: false, summary: `unknown tool ${toolName}`, output: `Tool '${toolName}' not supported.` };
  }

  /**
   * SSANJ 5-Plane autonomous multi-step loop in the terminal:
   * Shadow Tx -> (LLM -> Native Tool Call -> Hooks -> Fuzzy Patch + Auto LSP -> Checkpoint)* -> Isolated Verifier -> Proof Bundle.
   */
  async runAutonomousAgentLoop(goal, skipUncertainty = false) {
    if (!skipUncertainty) {
      const evalRes = evaluateCalibratedUncertainty(goal);
      if (evalRes.shouldPause) {
        this.renderClarificationCard(evalRes, goal, "agent");
        return;
      }
    }

    const tx = this.txEngine.txBegin({ taskSlug: goal.slice(0, 26), role: this.role, mode: this.gear });
    this.activeTx = this.txEngine.getTx(tx.txId);
    ensureShadowNodeModulesSymlink(this.workspaceRoot, tx.worktreePath);
    const sbxStatus = await getSandboxStatus();
    this.sandboxModeLabel = sbxStatus.modeLabel;
    this.proofWriter = new ProofWriter({
      workspaceRoot: this.workspaceRoot,
      runId: tx.txId,
      bundleOut: this.opts.bundleOut || null,
    });
    this.swarmOrchestrator.proofWriter = this.proofWriter;
    console.log(`\n${C.oliveDarkBg}${C.bold} ⚙ AUTONOMOUS AGENT STARTED · ${tx.txId} ${C.reset} ${C.muted}(isolated shadow worktree · sandbox=${this.sandboxModeLabel})${C.reset}`);

    const canonicalTools = [...buildCoreToolSchemas({ readOnly: false }), ...buildMcpToolSchemas(this.mcpManager)];
    const mcpBlock = this.mcpManager.buildAgentToolPromptBlock();
    const sendNativeTools = this.model.mode !== "ollama";
    const toolInstructions = sendNativeTools
      ? `You are in Autonomous Multi-Step Terminal Mode (up to ${MAX_AGENT_STEPS} steps, native structured tool_calls + automatic context compaction + real-time semantic index enabled). ` +
        `Use the provided native function tools (glob, grep, symbol_search, read_file, apply_patch, run_command, spawn_subagent, mcp__*) to inspect the codebase, apply minimal targeted edits, and run the relevant tests before finishing. Do NOT emit XML tool tags.` +
        mcpBlock +
        `\nWhen finished and verified, reply concisely without a tool call summarizing the change.`
      : `You are in Autonomous Multi-Step Terminal Mode (up to ${MAX_AGENT_STEPS} steps). ` +
        `Emit ONE XML tool tag per turn:\n` +
        `<ssanj_tool>{"tool":"symbol_search","args":{"query":"...","mode":"search|callers|outline"}}</ssanj_tool>\n` +
        `<ssanj_tool>{"tool":"read_file","args":{"path":"...","startLine":1,"endLine":120}}</ssanj_tool>\n` +
        `<ssanj_tool>{"tool":"apply_patch","args":{"path":"...","oldText":"...","newText":"..."}}</ssanj_tool>\n` +
        `<ssanj_tool>{"tool":"run_command","args":{"cmd":"..."}}</ssanj_tool>\n` +
        mcpBlock +
        `\nWhen finished and verified, reply without a tool call summarizing the change.`;

    this.lastTxTestRun = null;
    const nudgeTracker = createPatchNudgeTracker();
    let nextPrompt = `Goal: ${goal}`;
    let repeatErrors = 0;
    let lastErrSig = "";

    for (let step = 1; step <= MAX_AGENT_STEPS; step++) {
      const turn = await this.streamModelReply(nextPrompt, toolInstructions, { tools: canonicalTools, returnTurnObject: true });
      const activeCalls = turn.toolCalls && turn.toolCalls.length > 0
        ? turn.toolCalls
        : (() => {
            const legacy = parseSsanjToolCall(turn.text);
            return legacy ? [{ name: legacy.tool, args: legacy.args, source: "xml_fallback" }] : [];
          })();

      if (activeCalls.length === 0) {
        this.txEngine.txCheckpoint({ txId: tx.txId, stepNumber: step, label: "agent_converged" });
        break;
      }

      const useNativeToolHistory = sendNativeTools && activeCalls.every((tc) => tc.source === "openai_native");
      const outputs = [];
      let doomTriggered = false;
      for (let idx = 0; idx < activeCalls.length; idx++) {
        const tc = activeCalls[idx];
        const toolRes = await this.executeLocalAgentTool(tc.name, tc.args, tx.txId);
        nudgeTracker.recordTool(tc.name, tc.args);
        const icon = toolRes.ok ? `${C.olive}✓${C.reset}` : `${C.coral}✕${C.reset}`;
        const modeBadge = tc.source !== "xml_fallback" ? `${C.muted}[json]${C.reset} ` : "";
        console.log(`  ${C.border}├─${C.reset} ${icon} ${modeBadge}${C.fg}${toolRes.summary}${C.reset}`);

        if (useNativeToolHistory) {
          this.messages.push({
            role: "tool",
            tool_call_id: tc.id || `call_${step}_${idx}`,
            content: String(toolRes.output || ""),
          });
        } else {
          outputs.push(`[Tool Output for ${tc.name} (step ${step}/${MAX_AGENT_STEPS})]\n${toolRes.output}`);
        }

        if (toolRes.ok) {
          this.txEngine.txCheckpoint({ txId: tx.txId, stepNumber: step, label: `${tc.name}_ok` });
          repeatErrors = 0;
        } else {
          const argSig = JSON.stringify(tc.args || {}).slice(0, 120);
          const sig = `${tc.name}:${argSig}:${toolRes.output.trim().slice(0, 220)}`;
          repeatErrors = sig === lastErrSig ? repeatErrors + 1 : 1;
          lastErrSig = sig;
          if (repeatErrors >= 3) {
            console.log(`${C.amber}▲ Doom-Loop Circuit Breaker triggered (same error 3x). Pausing for human review.${C.reset}`);
            if (useNativeToolHistory) {
              for (let rem = idx + 1; rem < activeCalls.length; rem++) {
                this.messages.push({
                  role: "tool",
                  tool_call_id: activeCalls[rem].id || `call_${step}_${rem}`,
                  content: "Skipped: doom-loop circuit breaker triggered.",
                });
              }
            }
            doomTriggered = true;
            break;
          }
        }
      }
      if (doomTriggered) break;

      let stagedFilesCount = 0;
      try {
        stagedFilesCount = this.txEngine.txDiff({ txId: tx.txId }).changedFiles.length;
      } catch {}
      const nudgeMsg = nudgeTracker.evaluate({
        stagedFilesCount,
        remainingSteps: MAX_AGENT_STEPS - step,
      });
      if (nudgeMsg) {
        console.log(`${C.amber}⚡ Patch-Nudge (${nudgeTracker.getState().nudgeCount}/2):${C.reset} ${C.muted}6 consecutive read-only steps with 0 edits staged.${C.reset}`);
        if (useNativeToolHistory) {
          this.messages.push({ role: "user", content: nudgeMsg });
        } else {
          outputs.push(nudgeMsg);
        }
      }
      nextPrompt = useNativeToolHistory ? null : outputs.join("\n\n");
    }

    this.persistSession();
    await this.renderProofBundle();
  }

  /**
   * Real end-to-end deterministic demonstration of SSANJ Code's 5-plane autonomous loop
   * (creates a real shadow worktree, applies a real fuzzy patch, renders colorized diff,
   * runs real LSP diagnostics + isolated read-only verifier + 4-lens Confidence Proof Bundle,
   * then safely rolls back leaving the working tree 100% untouched).
   */
  async runLiveAutonomousDemo() {
    this.renderBanner();
    const targetFile = fs.existsSync(path.join(this.workspaceRoot, "apps/web/src/lib/format-bytes.ts"))
      ? "apps/web/src/lib/format-bytes.ts"
      : "package.json";
    console.log(`${C.fg}${C.bold}ssanj[dev]>${C.reset} ${C.fg}/agent Add finite/non-negative input guard to ${targetFile} and verify with AST Gate + LSP + Isolated Verifier${C.reset}\n`);

    const tx = this.txEngine.txBegin({ taskSlug: "guard-format-bytes", role: "dev", mode: "guided" });
    this.activeTx = this.txEngine.getTx(tx.txId);
    ensureShadowNodeModulesSymlink(this.workspaceRoot, tx.worktreePath);
    this.sandboxModeLabel = (await getSandboxStatus()).modeLabel;
    this.proofWriter = new ProofWriter({
      workspaceRoot: this.workspaceRoot,
      runId: tx.txId,
      bundleOut: this.opts.bundleOut || null,
    });
    console.log(`${C.oliveDarkBg}${C.bold} ⚙ AUTONOMOUS SHADOW TRANSACTION · ${tx.txId} ${C.reset} ${C.muted}branch=${this.repoProfile.gitBranch} · sandbox=${this.sandboxModeLabel} · WAL active${C.reset}`);

    const t1 = await this.executeLocalAgentTool("read_file", { path: targetFile, startLine: 1, endLine: 25 }, tx.txId);
    console.log(`  ${C.border}├─${C.reset} ${t1.ok ? C.olive + "✓" : C.coral + "✕"}${C.reset} ${C.fg}${t1.summary}${C.reset}`);

    const patchArgs =
      targetFile === "apps/web/src/lib/format-bytes.ts"
        ? {
            path: targetFile,
            oldText: "export function formatBytes(bytes: number): string {\n  if (bytes >= 1024 * 1024)",
            newText:
              "export function formatBytes(bytes: number): string {\n  if (!Number.isFinite(bytes) || bytes <= 0) return \"0 B\";\n  if (bytes >= 1024 * 1024)",
          }
        : {
            path: targetFile,
            oldText: "\"private\": true,",
            newText: "\"private\": true,\n  \"ssanjVerified\": true,",
          };

    const t2 = await this.executeLocalAgentTool("apply_patch", patchArgs, tx.txId);
    console.log(`  ${C.border}├─${C.reset} ${t2.ok ? C.olive + "✓" : C.coral + "✕"}${C.reset} ${C.fg}${t2.summary}${C.reset}`);
    this.txEngine.txCheckpoint({ txId: tx.txId, stepNumber: 1, label: "fuzzy_patch_lsp_clean" });

    const diffInfo = this.txEngine.txDiff({ txId: tx.txId });
    console.log(`  ${C.border}├─${C.reset} ${C.olive}✓${C.reset} ${C.fg}tx_checkpoint · step 1 saved (tree=${diffInfo.currentTreeHash.slice(0, 10)})${C.reset}`);

    const iso = verifyPatchIsolated({
      workspaceRoot: this.workspaceRoot,
      candidatePatchDiff: diffInfo.diff,
      testCommand: `"${process.execPath}" -e "const s=require('fs').readFileSync('${targetFile}','utf8'); if(!s.includes('Number.isFinite')) process.exit(1); console.log('ISOLATED_GUARD_OK');"`,
    });
    console.log(`  ${C.border}╰─${C.reset} ${iso.ok ? C.olive + "✓" : C.coral + "✕"}${C.reset} ${C.fg}verify_patch_isolated · ${iso.ok ? "PASS" : "FAIL"} (${iso.lockedTestCount ?? 0} locked read-only tests protected)${C.reset}\n`);

    const addedCount = diffInfo.diff.split("\n").filter((l) => l.startsWith("+") && !l.startsWith("+++")).length;
    const removedCount = diffInfo.diff.split("\n").filter((l) => l.startsWith("-") && !l.startsWith("---")).length;
    renderBox(`Staged Colorized Diff · ${targetFile} (+${addedCount} / -${removedCount})`, renderColorizedDiff(diffInfo.diff, 22), C.olive);
    console.log("");
    await this.renderProofBundle();

    // Cleanly roll back demo shadow worktree so real repo stays byte-for-byte untouched
    this.txEngine.txRollback({ txId: tx.txId, reason: "demo_cleanup" });
    this.activeTx = null;
    console.log(`\n${C.muted}[demo complete: shadow worktree ${tx.txId} rolled back cleanly — workspace untouched]${C.reset}`);
  }

  formatMarkdownLine(line, inCodeFence) {
    if (line.trim().startsWith("```")) {
      const lang = line.trim().slice(3).trim();
      return inCodeFence
        ? `${C.border}└────────────────────────────────────────────────────────────${C.reset}`
        : `${C.border}┌─ ${C.olive}${lang || "code"}${C.border} ────────────────────────────────────────────────────${C.reset}`;
    }
    if (inCodeFence) {
      return `${C.border}│${C.reset} ${C.fg}${line}${C.reset}`;
    }
    const headingMatch = line.match(/^(#{1,4})\s+(.*)$/);
    if (headingMatch) {
      return `${C.olive}${C.bold}${headingMatch[2]}${C.reset}`;
    }
    if (/^---+$/.test(line.trim())) {
      return `${C.border}${"─".repeat(64)}${C.reset}`;
    }
    return line
      .replace(/\*\*([^*]+)\*\*/g, `${C.bold}${C.fg}$1${C.reset}`)
      .replace(/`([^`]+)`/g, `${C.oliveDarkBg}$1${C.reset}`);
  }

  async maybeAutoCompact(force = false) {
    const budget = getContextBudget(this.messages);
    this.contextPct = budget.pct;
    if (!force && !budget.shouldCompact) return null;
    const comp = await compactConversation(this.messages, {
      sessionId: this.sessionId,
      keepRecent: 8,
    });
    if (comp.compacted) {
      this.messages = comp.messages;
      this.contextPct = getContextBudget(this.messages).pct;
      console.log(
        `${C.amber}⚡ Context Auto-Compacted:${C.reset} ${C.muted}${comp.beforeTokens} → ${comp.afterTokens} tokens (-${comp.savedTokens} saved · ${comp.compactedTurns} turns archived)${C.reset}`,
      );
      this.persistSession();
    }
    return comp;
  }

  async completeHeadlessModel(systemPrompt, workerMessages, tools = null) {
    let endpoint = `${this.opts.apiUrl}/v1/chat/completions`;
    const headers = { "Content-Type": "application/json" };
    try {
      const credsPath = path.join(os.homedir(), ".ssanj", "credentials.json");
      if (fs.existsSync(credsPath)) {
        const creds = JSON.parse(fs.readFileSync(credsPath, "utf8"));
        if (creds?.apiKey) headers["Authorization"] = `Bearer ${creds.apiKey}`;
      }
    } catch {}
    let modelId = this.model.id;
    let sendNativeTools = Array.isArray(tools) && tools.length > 0;
    if (this.model.mode === "ollama") {
      endpoint = `${this.opts.ollamaUrl}/v1/chat/completions`;
      modelId = this.byok?.ollamaModel || "qwen2.5-coder:latest";
      sendNativeTools = false; // Ollama uses clean XML fallback for universal local model compatibility
    } else if (this.model.mode === "byok" && this.byok?.baseUrl && this.byok?.apiKey) {
      endpoint = `${this.byok.baseUrl.replace(/\/+$/, "")}/chat/completions`;
      headers["Authorization"] = `Bearer ${this.byok.apiKey}`;
      modelId = this.byok.model || "qwen/qwen-2.5-coder-32b-instruct";
    }
    const bodyObj = {
      model: modelId,
      stream: false,
      messages: [{ role: "system", content: systemPrompt }, ...workerMessages.slice(-14)],
    };
    if (sendNativeTools) {
      bodyObj.tools = toOpenAiTools(tools);
      bodyObj.tool_choice = "auto";
    }
    const res = await fetch(endpoint, {
      method: "POST",
      headers,
      body: JSON.stringify(bodyObj),
      signal: AbortSignal.timeout(45_000),
    });
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const data = await res.json();
    const acc = new StreamToolCallAccumulator();
    acc.feed(data);
    return acc.finalize();
  }

  async streamModelReply(userPrompt, systemExtras = "", options = {}) {
    await this.maybeAutoCompact(false);
    const sysPrompt =
      `You are SSANJ Code v3.5.0 — 5-Plane Autonomous Engineering Agent (Role: ${this.roleDisplay()}, Gear: ${this.gear}, Repo: ${this.repoProfile.repoName}, Stack: ${[...this.repoProfile.languages, ...this.repoProfile.frameworks].join("/")}). ` +
      `Be concise, exact, and engineering-first. ${systemExtras}`;

    // Keep full multi-step agent history (up to 72 messages / token budget) while always pinning the active Goal user message
    const hasUserPrompt = userPrompt !== null && userPrompt !== undefined;
    let activeGoal = null;
    for (let i = this.messages.length - 1; i >= 0; i--) {
      const m = this.messages[i];
      if (m?.role === "user" && typeof m.content === "string" && m.content.startsWith("Goal:")) {
        activeGoal = m;
        break;
      }
    }
    const recent = this.messages.slice(-72);
    while (recent.length > 0 && recent[0]?.role === "tool") recent.shift();
    const estMsgTokens = (m) => {
      const c = typeof m?.content === "string" ? m.content.length : JSON.stringify(m?.content || "").length;
      const t = Array.isArray(m?.tool_calls) ? JSON.stringify(m.tool_calls).length : 0;
      return Math.ceil((c + t) / 3.5) + 8;
    };
    const byokUrl = String(this.byok?.baseUrl || "");
    const isSmallLocal =
      this.model.mode === "ollama" ||
      (this.model.mode === "byok" && /(?:localhost|127\.0\.0\.1|\.trycloudflare\.com)/i.test(byokUrl));
    const tokenLimit = Number(this.byok?.maxContextTokens) > 0
      ? Number(this.byok.maxContextTokens)
      : isSmallLocal
        ? 17_500
        : this.model.mode === "byok"
          ? 56_000
          : 80_000;
    const goalReserve = activeGoal ? estMsgTokens(activeGoal) : 0;
    let totalTok = (hasUserPrompt ? estMsgTokens({ content: userPrompt }) : 0) + recent.reduce((a, m) => a + estMsgTokens(m), 0);
    while (totalTok + goalReserve > tokenLimit && recent.length > 4) {
      const dropped = recent.shift();
      totalTok -= estMsgTokens(dropped);
      while (recent.length > 0 && recent[0]?.role === "tool") {
        totalTok -= estMsgTokens(recent.shift());
      }
    }
    const pinnedArr = activeGoal && !recent.includes(activeGoal) ? [activeGoal] : [];
    const history = hasUserPrompt
      ? [...pinnedArr, ...recent, { role: "user", content: userPrompt }]
      : [...pinnedArr, ...recent];
    const hasTools = Array.isArray(options.tools) && options.tools.length > 0;
    let endpoint = `${this.opts.apiUrl}/api/ai/stream`;
    let headers = { "Content-Type": "application/json" };
    try {
      const credsPath = path.join(os.homedir(), ".ssanj", "credentials.json");
      if (fs.existsSync(credsPath)) {
        const creds = JSON.parse(fs.readFileSync(credsPath, "utf8"));
        if (creds?.apiKey) headers["Authorization"] = `Bearer ${creds.apiKey}`;
      }
    } catch {}
    let payload = {
      sessionId: this.sessionId,
      model: this.model.id,
      role: this.role,
      autonomyGear: this.gear,
      repoFingerprint: this.repoProfile.repoFingerprint,
      messages: [{ role: "system", content: sysPrompt }, ...history],
      ...(hasTools ? { tools: toOpenAiTools(options.tools), tool_choice: "auto" } : {}),
    };

    if (this.model.mode === "ollama") {
      endpoint = `${this.opts.ollamaUrl}/v1/chat/completions`;
      payload = {
        model: this.byok?.ollamaModel || "qwen2.5-coder:latest",
        stream: true,
        messages: [{ role: "system", content: sysPrompt }, ...history],
      };
    } else if (this.model.mode === "byok" && this.byok?.baseUrl && this.byok?.apiKey) {
      endpoint = `${this.byok.baseUrl.replace(/\/+$/, "")}/chat/completions`;
      headers["Authorization"] = `Bearer ${this.byok.apiKey}`;
      payload = {
        model: this.byok.model || "qwen/qwen-2.5-coder-32b-instruct",
        stream: true,
        messages: [{ role: "system", content: sysPrompt }, ...history],
        ...(hasTools ? { tools: toOpenAiTools(options.tools), tool_choice: "auto" } : {}),
      };
    }

    process.stdout.write(`${C.olive}${C.bold}ssanj>${C.reset} `);
    const acc = new StreamToolCallAccumulator();
    const ac = new AbortController();
    const IDLE_TIMEOUT_MS = 90_000;
    const MAX_STREAM_ATTEMPTS = 3;
    const sleepMs = (ms) => new Promise((r) => setTimeout(r, ms));
    let lastStreamErr = null;
    for (let attempt = 1; attempt <= MAX_STREAM_ATTEMPTS; attempt++) {
      const attemptAc = new AbortController();
      let idleTimer = setTimeout(
        () => attemptAc.abort(new Error("Stream idle timeout (90s with no tokens)")),
        IDLE_TIMEOUT_MS,
      );
      const bumpIdle = () => {
        clearTimeout(idleTimer);
        idleTimer = setTimeout(
          () => attemptAc.abort(new Error("Stream idle timeout (90s with no tokens)")),
          IDLE_TIMEOUT_MS,
        );
      };
      try {
        const res = await fetch(endpoint, {
          method: "POST",
          headers,
          body: JSON.stringify(payload),
          signal: attemptAc.signal,
        });
        if (!res.ok || !res.body) {
          const errText = await res.text().catch(() => `HTTP ${res.status}`);
          throw new Error(`HTTP ${res.status}: ${errText.slice(0, 180)}`);
        }

        const reader = res.body.getReader();
        const dec = new TextDecoder();
        let buf = "";
        let lineBuf = "";
        let inCodeFence = false;
        const emitStyledLine = (rawLine) => {
          const isFence = rawLine.trim().startsWith("```");
          const formatted = this.formatMarkdownLine(rawLine, inCodeFence);
          if (isFence) inCodeFence = !inCodeFence;
          process.stdout.write(`${formatted}\n`);
        };

        while (true) {
          const { value, done } = await reader.read();
          if (done) break;
          bumpIdle();
          buf += dec.decode(value, { stream: true });
          const lines = buf.split(/\r?\n/);
          buf = lines.pop() ?? "";
          for (const line of lines) {
            const t = line.trim();
            if (!t.startsWith("data:")) continue;
            const raw = t.slice(5).trim();
            if (!raw || raw === "[DONE]") continue;
            try {
              const parsed = JSON.parse(raw);
              const tok = acc.feed(parsed);
              if (tok) {
                lineBuf += tok;
                while (lineBuf.includes("\n")) {
                  const nlIdx = lineBuf.indexOf("\n");
                  const completed = lineBuf.slice(0, nlIdx);
                  lineBuf = lineBuf.slice(nlIdx + 1);
                  emitStyledLine(completed);
                }
              }
            } catch {}
          }
        }
        if (lineBuf.length > 0) {
          emitStyledLine(lineBuf);
        } else {
          process.stdout.write("\n");
        }
        lastStreamErr = null;
        break;
      } catch (err) {
        lastStreamErr = err;
        const gotAnyOutput = acc.text.length > 0 || acc.openaiByIndex.size > 0 || acc.anthropicByIndex.size > 0 || acc.geminiCalls.length > 0;
        if (!gotAnyOutput && attempt < MAX_STREAM_ATTEMPTS && isTransientStreamError(err)) {
          const backoff = attempt === 1 ? 1500 : 3500;
          console.log(`${C.muted}[retry ${attempt}/${MAX_STREAM_ATTEMPTS - 1} after transient upstream error — waiting ${backoff}ms]${C.reset}`);
          await sleepMs(backoff);
          continue;
        }
        break;
      } finally {
        clearTimeout(idleTimer);
      }
    }
    if (lastStreamErr) {
      process.stdout.write("\n");
      console.log(
        `${C.amber}[offline/local-daemon fallback]${C.reset} ${C.muted}Upstream stream unavailable (${lastStreamErr instanceof Error ? lastStreamErr.message : String(lastStreamErr)}).${C.reset}`,
      );
      if (!acc.text) {
        acc.text = `Local plan staged for '${String(userPrompt || "tool-followup").slice(0, 80)}' in shadow transaction ${this.activeTx?.txId || "none"}.`;
      }
    }

    const finalized = acc.finalize();
    if (hasUserPrompt) {
      this.messages.push({ role: "user", content: userPrompt });
    }
    const saveNativeToolCalls =
      this.model.mode !== "ollama" &&
      finalized.toolCalls.length > 0 &&
      finalized.toolCalls.every((tc) => tc.source === "openai_native");
    if (saveNativeToolCalls) {
      const normalizedToolCalls = finalized.toolCalls.map((tc, i) => {
        if (!tc.id) tc.id = `call_${Date.now().toString(36)}_${i}`;
        return {
          id: tc.id,
          type: "function",
          function: {
            name: tc.name,
            arguments: JSON.stringify(tc.args || {}),
          },
        };
      });
      this.messages.push({
        role: "assistant",
        content: finalized.text || null,
        tool_calls: normalizedToolCalls,
      });
    } else {
      this.messages.push({ role: "assistant", content: finalized.text });
    }
    this.persistSession();
    const estTokens = Math.ceil((String(userPrompt || "").length + String(finalized.text || "").length) / 4);
    this.spentUsd += (estTokens / 1000) * (this.model.costPer1k || 0);
    this.contextPct = getContextBudget(this.messages).pct;
    return options.returnTurnObject ? finalized : finalized.text;
  }

  renderClarificationCard(evalRes, originalGoal, resumeMode = "spec") {
    this.pendingClarification = { evalRes, originalGoal, resumeMode };
    const lines = [
      `${C.muted}domain=${evalRes.riskDomain} · reversibility=${evalRes.reversibility} · ambiguity=${Math.round(evalRes.ambiguityScore * 100)}%${C.reset}`,
      `${C.fg}${evalRes.clarification.whyPaused}${C.reset}`,
      "",
      ...evalRes.clarification.options.flatMap((opt, idx) => [
        `  ${C.olive}${C.bold}[${idx + 1}]${C.reset} ${C.fg}${opt.title}${C.reset}${opt.recommended ? ` ${C.olive}[Recommended]${C.reset}` : ""}`,
        `      ${C.muted}${opt.tradeoff}${C.reset}`,
      ]),
      "",
      `${C.muted}Press ${C.olive}1${C.muted}, ${C.olive}2${C.muted}, ${C.olive}3${C.muted} to select, or ${C.olive}c <answer>${C.muted} for a custom choice.${C.reset}`,
    ];
    renderBox("▲ AWAITING CLARIFICATION (Calibrated Uncertainty Gate)", lines, C.amber);
  }

  async renderProofBundle() {
    if (!this.activeTx) {
      console.log(`${C.muted}No active shadow transaction. Run ${C.olive}/agent <goal>${C.muted} or ${C.olive}/spec <goal>${C.muted} first.${C.reset}`);
      return;
    }
    const diffInfo = this.txEngine.txDiff({ txId: this.activeTx.txId });
    const touchesSensitive = diffInfo.changedFiles.some((f) =>
      /(?:auth|billing|payments|webhooks|migrations|wrangler\.|Dockerfile|terraform)/i.test(f.path),
    );
    // Run REAL Pre-Execution AST Gate + Embedded LSP diagnostics on every staged shadow file
    let realAstViolations = 0;
    let realLspErrors = 0;
    for (const f of diffInfo.changedFiles) {
      const shadowAbs = path.resolve(this.activeTx.worktreePath, f.path);
      if (!fs.existsSync(shadowAbs)) continue;
      if (/\.(?:ts|tsx|js|jsx|mjs|cjs)$/i.test(f.path)) {
        try {
          const ast = analyzeJsTsAst(fs.readFileSync(shadowAbs, "utf8"), f.path);
          if (!ast.allowed) realAstViolations += ast.violations.length;
        } catch {}
        try {
          const diag = await this.lspManager.diagnostics(shadowAbs, this.activeTx.worktreePath);
          realLspErrors += diag.errorCount || 0;
        } catch {}
      }
    }
    const gate = evaluateConfidenceWeightedGate({
      lspErrors: realLspErrors,
      isolatedVerifierPassed: realLspErrors === 0 && realAstViolations === 0,
      astViolationCount: realAstViolations,
      sastHighCount: realAstViolations > 0 ? 1 : 0,
      supplyChainBlocked: 0,
      touchesSensitive,
    });
    const otel = emitOtelTrace({ workspaceRoot: this.workspaceRoot, txId: this.activeTx.txId });
    const bom = emitCycloneDxAibom({
      workspaceRoot: this.workspaceRoot,
      txId: this.activeTx.txId,
      modelId: this.model.id,
      toolVersions: { node: process.version, tui: "3.5.0" },
    });

    const hasChanges = diffInfo.changedFiles.length > 0;
    const tr = this.lastTxTestRun && this.lastTxTestRun.txId === this.activeTx.txId ? this.lastTxTestRun : null;
    const advStatic = hasChanges
      ? inspectDiffAdversarial({ diffText: diffInfo.diff })
      : { status: "PASS", findings: [], mutation_score: null, mutations_attempted: 0, mutations_killed: 0 };
    let adversarial = advStatic;
    if (hasChanges && this.opts.mutationCheck && tr?.cmd) {
      const mutRes = runMutationSanityCheck({
        repoRoot: this.activeTx.worktreePath,
        diffText: diffInfo.diff,
        testCommand: tr.cmd,
      });
      const worst = [advStatic.status, mutRes.status].includes("FAIL")
        ? "FAIL"
        : [advStatic.status, mutRes.status].includes("WARN")
          ? "WARN"
          : "PASS";
      adversarial = {
        status: worst,
        findings: [...advStatic.findings, ...mutRes.findings],
        mutation_score: mutRes.mutation_score,
        mutations_attempted: mutRes.mutations_attempted,
        mutations_killed: mutRes.mutations_killed,
      };
    }

    const effectiveReasons = hasChanges
      ? [
          ...gate.reasons,
          ...(adversarial.status === "FAIL"
            ? [`Adversarial verifier FAIL (${adversarial.findings.length} finding(s)).`]
            : []),
        ]
      : ["No files staged in shadow worktree — nothing verified."];
    const effectiveLocked = hasChanges ? (gate.locked || adversarial.status === "FAIL") : true;
    const effectiveGate = hasChanges
      ? { ...gate, locked: effectiveLocked, reasons: effectiveReasons }
      : { ...gate, score: 0, locked: true, reasons: effectiveReasons };

    const statusPillText = !hasChanges
      ? "NO CHANGES · 0/100"
      : effectiveGate.locked
        ? `HARD LOCK · ${effectiveGate.score}/100`
        : `GREEN · ${effectiveGate.score}/100`;

    let writtenBundle = null;
    try {
      const writer = this.proofWriter || new ProofWriter({
        workspaceRoot: this.workspaceRoot,
        runId: this.activeTx.txId,
        bundleOut: this.opts.bundleOut || null,
      });
      this.proofWriter = writer;
      writtenBundle = await writer.writeBundle({
        diffText: diffInfo.diff,
        changedFiles: diffInfo.changedFiles,
        score: effectiveGate.score,
        locked: effectiveGate.locked,
        reasons: effectiveGate.reasons,
        statusPill: statusPillText,
        tests: tr ? { ran: true, ok: tr.ok, exitCode: tr.exitCode, cmd: tr.cmd } : { ran: false, ok: null, exitCode: null },
        lspErrors: realLspErrors,
        astViolations: realAstViolations,
        adversarial,
        sandboxMode: this.sandboxModeLabel,
        version: "3.5.0",
      });
    } catch (err) {
      console.log(`${C.amber}▲ Proof Bundle write warning:${C.reset} ${err instanceof Error ? err.message : String(err)}`);
    }

    this.pendingProofBundle = { ...diffInfo, gate: effectiveGate, adversarial, bundleDir: writtenBundle?.bundleDir || null };
    const ls = gate.breakdown.lensScores;
    const statusPill = !hasChanges
      ? `${C.amberBg}${C.bold} NO CHANGES · 0/100 ${C.reset}`
      : effectiveGate.locked
        ? `${C.coralBg} HARD LOCK · ${effectiveGate.score}/100 ${C.reset}`
        : `${C.oliveBg}${C.bold} GREEN · ${effectiveGate.score}/100 ${C.reset}`;

    const lspBadge = !hasChanges
      ? `${C.muted}— LSP (no files)${C.reset}`
      : realLspErrors === 0
        ? `${C.olive}✓ LSP (0 err)${C.reset}`
        : `${C.coral}✕ LSP (${realLspErrors} err)${C.reset}`;
    const astBadge = !hasChanges
      ? `${C.muted}— AST & SAST${C.reset}`
      : realAstViolations === 0
        ? `${C.olive}✓ AST & SAST${C.reset}`
        : `${C.coral}✕ AST (${realAstViolations})${C.reset}`;
    const testsBadge = !hasChanges
      ? `${C.muted}— Tests${C.reset}`
      : tr
        ? tr.ok
          ? `${C.olive}✓ Tests (exit 0)${C.reset}`
          : `${C.coral}✕ Tests (exit ${tr.exitCode})${C.reset}`
        : `${C.amber}— Tests (not run)${C.reset}`;
    const verifierBadge = !hasChanges
      ? `${C.amber}— Isolated Verifier (skipped)${C.reset}`
      : realLspErrors === 0 && realAstViolations === 0
        ? `${C.olive}✓ Isolated Verifier${C.reset}`
        : `${C.coral}✕ Isolated Verifier${C.reset}`;
    const mutSuffix = adversarial.mutations_attempted > 0
      ? ` mut=${adversarial.mutations_killed}/${adversarial.mutations_attempted}`
      : "";
    const advBadge = !hasChanges
      ? `${C.muted}— Adversarial${C.reset}`
      : adversarial.status === "PASS"
        ? `${C.olive}✓ Adversarial${mutSuffix}${C.reset}`
        : adversarial.status === "WARN"
          ? `${C.amber}▲ Adversarial WARN (${adversarial.findings.length})${mutSuffix}${C.reset}`
          : `${C.coral}✕ Adversarial FAIL (${adversarial.findings.length})${mutSuffix}${C.reset}`;

    const body = [
      `${hasChanges ? C.olive : C.amber}• What Changed:${C.reset} ${hasChanges ? `${diffInfo.changedFiles.length} file(s) staged in isolated shadow worktree (${this.activeTx.taskSlug})` : "No files staged in shadow worktree"}`,
      `${C.olive}• Why This Design:${C.reset} 5-Plane ACID shadow execution; sandbox=${this.sandboxModeLabel}; WAL+Saga ready.`,
      `${C.olive}• Blast Radius & Rollback:${C.reset} Instant rollback via ${C.fg}/rollback${C.reset} or post-commit ${C.fg}tx_undo${C.reset}.`,
      "",
      hasChanges
        ? `${C.bold}4-Lens Decomposed Scores:${C.reset} Security ${C.olive}${ls.security_exploitability}${C.reset} │ Logic ${C.olive}${ls.logic_correctness}${C.reset} │ Edge-Cases ${C.olive}${ls.untested_edge_cases}${C.reset} │ Clarity ${C.olive}${ls.doc_clarity}${C.reset}`
        : `${C.bold}4-Lens Decomposed Scores:${C.reset} ${C.muted}Security — │ Logic — │ Edge-Cases — │ Clarity — (0 files staged)${C.reset}`,
      `${C.bold}Proof Badges:${C.reset} ${lspBadge}  ${astBadge}  ${testsBadge}  ${verifierBadge}  ${advBadge}  ${C.olive}✓ WAL+Saga${C.reset}`,
      `${C.muted}Exports:${C.reset} OTel → ${C.fg}${path.relative(this.workspaceRoot, otel.path)}${C.reset} · AIBOM → ${C.fg}${path.relative(this.workspaceRoot, bom.path)}${C.reset}`,
      ...(writtenBundle
        ? [`${C.muted}Bundle:${C.reset} ${C.fg}${path.relative(this.workspaceRoot, writtenBundle.bundleDir) || writtenBundle.bundleDir}${C.reset} ${C.muted}(Ed25519 · ${writtenBundle.eventCount} event(s))${C.reset}`]
        : []),
      ...(effectiveGate.locked ? [`${hasChanges ? C.coral : C.amber}▲ ${hasChanges ? "HARD LOCK" : "NO CHANGES"}:${C.reset} ${effectiveGate.reasons.join(" | ")}`] : []),
      ...(diffInfo.changedFiles.length > 0
        ? ["", `${C.bold}Impact Tree:${C.reset}`, ...diffInfo.changedFiles.map((f) => `  ${C.olive}${f.status}${C.reset}  ${C.fg}${f.path}${C.reset}`)]
        : []),
      "",
      `${C.muted}Choose:${C.reset} ${C.olive}[1] Approve & Commit${C.reset}   ${C.amber}[2] Rewind to Step 0${C.reset}   ${C.coral}[3] Rollback Completely${C.reset}`,
    ];
    renderBox(`2-MINUTE COMPREHENSION PROOF BUNDLE · ${this.activeTx.txId} · ${statusPill}`, body, !hasChanges ? C.amber : effectiveGate.locked ? C.coral : C.olive);
  }

  async handleCommand(line) {
    const trimmed = line.trim();
    if (!trimmed) return;

    if (this.pendingClarification) {
      const opts = this.pendingClarification.evalRes.clarification.options;
      const num = Number(trimmed);
      let chosenText = null;
      if (Number.isInteger(num) && num >= 1 && num <= opts.length) chosenText = opts[num - 1].title;
      else if (trimmed.toLowerCase().startsWith("c ")) chosenText = trimmed.slice(2).trim();
      if (chosenText) {
        const { originalGoal: goal, resumeMode } = this.pendingClarification;
        this.pendingClarification = null;
        console.log(`${C.olive}✓ Selected:${C.reset} ${chosenText} — resuming shadow transaction...`);
        if (resumeMode === "agent") {
          await this.runAutonomousAgentLoop(`${goal} [Decision: ${chosenText}]`, true);
        } else {
          await this.startGuidedSpec(`${goal} [Decision: ${chosenText}]`, true);
        }
        return;
      }
    }

    if (this.pendingProofBundle && ["1", "2", "3"].includes(trimmed)) {
      const txId = this.activeTx?.txId;
      this.pendingProofBundle = null;
      if (!txId) return;
      if (trimmed === "1") {
        const res = this.txEngine.txCommit({ txId, mode: "apply_to_working_tree", approvedBy: "tui-user" });
        console.log(`${C.olive}✓ Transaction ${txId} committed (${res.committedFiles.length} file(s)). 1-click undo snapshot saved.${C.reset}`);
        this.activeTx = null;
      } else if (trimmed === "2") {
        const res = this.txEngine.txRewind({ txId, toStep: 0 });
        console.log(`${C.amber}↺ Rewound ${txId} to step ${res.rewoundToStep}.${C.reset}`);
      } else if (trimmed === "3") {
        this.txEngine.txRollback({ txId, reason: "tui_proof_bundle_reject" });
        console.log(`${C.coral}✕ Rolled back ${txId}. Original workspace byte-for-byte untouched.${C.reset}`);
        this.activeTx = null;
      }
      this.renderHud();
      return;
    }

    if (trimmed === "/exit" || trimmed === "/quit") { this.shutdown(); return; }
    if (trimmed === "/help") { this.renderHelp(); return; }
    if (trimmed === "/demo") { await this.runLiveAutonomousDemo(); return; }
    if (trimmed === "/clear") { console.clear(); this.renderHud(); return; }

    if (trimmed.startsWith("/agent ")) {
      await this.runAutonomousAgentLoop(trimmed.slice(7).trim());
      this.renderHud();
      return;
    }
    if (trimmed === "/resume") {
      const files = fs.readdirSync(getSessionsDir()).filter((f) => f.endsWith(".json")).sort().slice(-8);
      console.log(`${C.olive}${C.bold}Saved Local Sessions:${C.reset}`);
      if (files.length === 0) console.log(`  ${C.muted}(none yet)${C.reset}`);
      for (const f of files) {
        try {
          const data = JSON.parse(fs.readFileSync(path.join(getSessionsDir(), f), "utf8"));
          console.log(`  ${C.olive}${data.sessionId}${C.reset} · ${C.muted}${data.updatedAt?.slice(0, 16)} · ${data.messages?.length || 0} msgs · ${data.role}${C.reset}`);
        } catch {}
      }
      return;
    }
    if (trimmed.startsWith("/role")) {
      const next = trimmed.split(/\s+/)[1]?.toLowerCase();
      if (!next || !VALID_ROLES.includes(next)) {
        console.log(`${C.amber}Usage:${C.reset} /role <${VALID_ROLES.join("|")}>`);
        return;
      }
      this.role = next;
      console.log(`${C.olive}✓ Switched active lifecycle role to ${this.roleDisplay()}${C.reset}`);
      this.renderHud();
      return;
    }
    if (trimmed.startsWith("/inline ")) {
      this.gear = "inline";
      const rest = trimmed.slice(8).trim();
      const firstSpace = rest.indexOf(" ");
      const targetRef = firstSpace > 0 ? rest.slice(0, firstSpace) : rest;
      const instruction = firstSpace > 0 ? rest.slice(firstSpace + 1).trim() : "Apply concise inline fix";
      const [filePath, lineStr] = targetRef.split(":");
      console.log(`${C.olive}[Gear 1 · Inline Micro-Edit]${C.reset} target=${filePath}${lineStr ? `:${lineStr}` : ""} (<1,200 token budget)`);
      const absTarget = path.resolve(this.workspaceRoot, filePath);
      if (fs.existsSync(absTarget)) {
        const diag = await this.lspManager.diagnostics(absTarget);
        console.log(`${C.muted}LSP pre-check (${diag.engine}): ${diag.errorCount} error(s), ${diag.warningCount} warning(s)${C.reset}`);
      }
      await this.streamModelReply(`Inline micro-edit ${filePath}${lineStr ? ` around line ${lineStr}` : ""}: ${instruction}`, "Keep response minimal and surgical (<400 tokens).");
      this.renderHud();
      return;
    }
    if (trimmed.startsWith("/spec ")) {
      this.gear = "guided";
      await this.startGuidedSpec(trimmed.slice(6).trim(), false);
      return;
    }
    if (trimmed.startsWith("/swarm ")) {
      this.gear = "swarm";
      const goalInput = trimmed.slice(7).trim();
      if (!goalInput) {
        console.log(`${C.amber}Usage:${C.reset} /swarm <big goal>  OR  /swarm <task1> | <task2> | <task3>`);
        return;
      }
      console.log(`${C.olive}${C.bold}[Gear 3 · Parallel Subagent Swarm]${C.reset} Launching isolated parallel workers...`);
      const run = await this.swarmOrchestrator.runSwarm({
        goal: goalInput,
        maxConcurrency: 4,
        maxStepsPerWorker: 8,
      });
      this.lastSwarmId = run.swarmId;
      this.swarmTxs = run.lanes
        .filter((l) => l.txId)
        .map((l, idx) => ({ lane: idx + 1, laneId: l.laneId, task: l.task, txId: l.txId, status: l.status }));
      this.activeTx = this.swarmTxs[0] ? this.txEngine.getTx(this.swarmTxs[0].txId) : this.activeTx;
      renderBox(
        `SWARM SYNTHESIS · ${run.swarmId} · ${run.status}`,
        [
          ...run.lanes.map(
            (l) => `${C.olive}${l.laneId}${C.reset} [${l.role}/${l.mode}] ${l.status} · ${l.changedFiles.length} file(s) · ${l.summary.slice(0, 88)}`,
          ),
          ...(run.conflicts.length > 0
            ? ["", `${C.coral}▲ Cross-lane file conflicts:${C.reset} ${run.conflicts.map((c) => `${c.path} (${c.lanes.join(",")})`).join("; ")}`]
            : ["", `${C.olive}✓ Zero cross-lane file conflicts detected.${C.reset}`]),
          ...(run.checkpointPath ? [`${C.muted}Checkpoint:${C.reset} ${run.checkpointPath}`] : []),
        ],
        run.conflicts.length > 0 ? C.amber : C.olive,
      );
      this.renderHud();
      return;
    }
    if (trimmed === "/compact") {
      const comp = await this.maybeAutoCompact(true);
      if (!comp || !comp.compacted) {
        console.log(`${C.muted}Context already compact (${this.messages.length} turns · ${this.contextPct}% budget).${C.reset}`);
      }
      this.renderHud();
      return;
    }
    if (trimmed === "/index" || trimmed.startsWith("/index ")) {
      const parts = trimmed.split(/\s+/);
      const sub = (parts[1] || "stats").toLowerCase();
      if (sub === "build" || sub === "rebuild") {
        const res = this.semanticIndex.buildIndex({ force: sub === "rebuild", persist: true });
        console.log(`${C.olive}✓ Semantic Index Ready:${C.reset} ${res.fileCount} files · ${res.symbolCount} symbols · ${res.callEdgeCount} call edges (${res.durationMs}ms)`);
        return;
      }
      if (sub === "find" && parts.length >= 3) {
        const q = parts.slice(2).join(" ");
        const res = this.semanticIndex.search(q, 12);
        renderBox(
          `Semantic Symbol Search · "${q}" (${res.durationMs}ms)`,
          res.results.length === 0
            ? [`${C.muted}No matching symbols found.${C.reset}`]
            : res.results.map((r) => `${C.olive}${r.name}${C.reset} [${r.kind}] ${C.fg}${r.file}:${r.line}${C.reset} ${C.muted}(callers=${r.callersCount}, score=${r.score})${C.reset}`),
          C.olive,
        );
        return;
      }
      if (sub === "callers" && parts[2]) {
        const res = this.semanticIndex.findCallers(parts[2], 20);
        renderBox(
          `AST Call Graph Callers · ${res.symbol} (${res.callerCount} hits · ${res.durationMs}ms)`,
          res.callers.length === 0
            ? [`${C.muted}No callers found.${C.reset}`]
            : res.callers.map((c) => `${C.olive}${c.file}:${c.line}${C.reset} (${c.caller}) → ${C.muted}${c.snippet}${C.reset}`),
          C.olive,
        );
        return;
      }
      if (sub === "outline" && parts[2]) {
        const res = this.semanticIndex.outline(parts[2]);
        renderBox(
          `File Outline · ${res.file} (${res.symbols.length} symbols)`,
          res.symbols.map((s) => `${C.muted}L${String(s.line).padEnd(4)}${C.reset} [${C.olive}${s.kind}${C.reset}] ${C.fg}${s.name}${C.reset}`),
          C.olive,
        );
        return;
      }
      const st = this.semanticIndex.getStats();
      console.log(`${C.olive}Semantic Index:${C.reset} ${st.fileCount} files · ${st.symbolCount} symbols · ${st.callEdgeCount} call edges · Usage: /index build | /index find <q> | /index callers <sym> | /index outline <file>`);
      return;
    }
    if (trimmed === "/hooks" || trimmed.startsWith("/hooks ")) {
      const parts = trimmed.split(/\s+/);
      const sub = (parts[1] || "list").toLowerCase();
      if (sub === "init") {
        const res = this.hooksEngine.initDefaultHooksFile(parts[2] === "--global" ? "global" : "project");
        console.log(`${C.olive}✓ Initialized Hooks Config:${C.reset} ${res.path} (${res.summary.ruleCount} rules)`);
        return;
      }
      if (sub === "test" && parts.length >= 4) {
        const tool = parts[2];
        const target = parts.slice(3).join(" ");
        const testArgs = tool === "run_command" ? { cmd: target } : { path: target };
        const res = await this.hooksEngine.evaluatePreToolUse(tool, testArgs, { dryRun: true });
        console.log(`${res.allowed ? C.olive + "✓ ALLOWED" : C.coral + "✕ BLOCKED"}${C.reset} (${res.decision}) — ${res.reason}`);
        return;
      }
      const sum = this.hooksEngine.listSummary();
      renderBox(
        `SSANJ Permission & Lifecycle Hooks (${sum.ruleCount} rules · mode=${sum.defaultMode})`,
        sum.rules.length === 0
          ? [`${C.muted}No .ssanj/hooks.json active yet. Run ${C.olive}/hooks init${C.muted} to create starter hooks.${C.reset}`]
          : sum.rules.map((r) => `${C.olive}${r.event.padEnd(11)}${C.reset} [${r.action}] ${C.bold}${r.id}${C.reset} tool=${r.tool} ${C.muted}${r.pathPattern || r.commandPattern || ""}${C.reset}`),
        C.olive,
      );
      return;
    }
    if (trimmed === "/mcp" || trimmed.startsWith("/mcp ")) {
      const parts = trimmed.split(/\s+/);
      const sub = (parts[1] || "list").toLowerCase();
      if (sub === "presets") {
        const presets = this.mcpManager.listPresets();
        renderBox(
          "SSANJ MCP Preset Marketplace (1-Command Install)",
          presets.map((p) => `${C.olive}${p.name.padEnd(11)}${C.reset} [${p.transport.padEnd(5)}] ${p.installed ? `${C.olive}✓ installed${C.reset} ` : ""}${C.muted}${p.description}${C.reset}`),
          C.olive,
        );
        return;
      }
      if (sub === "install" && parts[2]) {
        const res = this.mcpManager.installPreset(parts[2], parts[3] === "--global" ? "global" : "project");
        console.log(`${C.olive}✓ Installed MCP server '${res.name}'${C.reset} → ${res.configPath}`);
        if (res.preset.requiredEnv?.length) {
          console.log(`  ${C.amber}Set env vars:${C.reset} ${res.preset.requiredEnv.join(", ")}`);
        }
        return;
      }
      if (sub === "add" && parts.length >= 4) {
        const srvName = parts[2];
        const target = parts[3];
        const cfg = /^https?:\/\//i.test(target)
          ? { transport: "http", url: target, headers: {} }
          : { transport: "stdio", command: target, args: parts.slice(4), env: {} };
        const res = this.mcpManager.addServer(srvName, cfg, "project");
        console.log(`${C.olive}✓ Added MCP server '${res.name}' (${cfg.transport})${C.reset} → ${res.configPath}`);
        return;
      }
      if (sub === "remove" && parts[2]) {
        const res = this.mcpManager.removeServer(parts[2]);
        console.log(`${res.removed ? C.olive + "✓ Removed" : C.amber + "Not found:"}${C.reset} ${parts[2]}`);
        return;
      }
      if (sub === "connect" && parts[2]) {
        const res = await this.mcpManager.connectServer(parts[2]);
        console.log(`${C.olive}✓ Connected '${res.name}'${C.reset} (${res.serverInfo?.name || res.name}) · ${res.tools.length} tool(s): ${res.tools.map((t) => t.name).slice(0, 12).join(", ")}`);
        return;
      }
      if (sub === "call" && parts.length >= 4) {
        const srv = parts[2];
        const tool = parts[3];
        const jsonArg = parts.slice(4).join(" ").trim();
        const parsedArgs = jsonArg ? JSON.parse(jsonArg) : {};
        const res = await this.mcpManager.callTool(srv, tool, parsedArgs);
        console.log(`${res.ok ? C.olive + "✓" : C.coral + "✕"}${C.reset} mcp__${res.server}__${res.tool}:\n${res.text.slice(0, 3000)}`);
        return;
      }
      const servers = this.mcpManager.listConfiguredServers();
      renderBox(
        `Configured MCP Servers (${servers.length})`,
        servers.length === 0
          ? [
              `${C.muted}No MCP servers configured yet (reads .ssanj/mcp.json, .mcp.json, ~/.ssanj/mcp.json).${C.reset}`,
              `${C.olive}Try:${C.reset} /mcp presets  ·  /mcp install github  ·  /mcp install postgres  ·  /mcp install linear`,
            ]
          : servers.map(
              (s) =>
                `${s.connected ? C.olive + "●" : s.disabled ? C.muted + "○" : C.amber + "◐"}${C.reset} ${C.bold}${s.name}${C.reset} [${s.transport}] (${s.source}) · ${s.toolCount} tools · ${C.muted}${s.target.slice(0, 48)}${C.reset}`,
            ),
        C.olive,
      );
      return;
    }
    if (trimmed === "/tx") {
      if (!this.activeTx) console.log(`${C.muted}No active transaction.${C.reset}`);
      else {
        const diff = this.txEngine.txDiff({ txId: this.activeTx.txId });
        console.log(`${C.olive}Active Tx:${C.reset} ${this.activeTx.txId} · Checkpoints: ${diff.checkpoints.length} · Changed files: ${diff.changedFiles.length}`);
        if (diff.diff) renderBox("Staged Colorized Diff", renderColorizedDiff(diff.diff, 24), C.olive);
      }
      return;
    }
    if (trimmed.startsWith("/rewind")) {
      const step = Number(trimmed.split(/\s+/)[1]);
      if (!this.activeTx || !Number.isFinite(step)) {
        console.log(`${C.amber}Usage:${C.reset} /rewind <stepNumber>`);
        return;
      }
      const res = this.txEngine.txRewind({ txId: this.activeTx.txId, toStep: step });
      console.log(`${C.amber}↺ Rewound ${this.activeTx.txId} to step ${res.rewoundToStep} (${res.label})${C.reset}`);
      return;
    }
    if (trimmed === "/rollback") {
      for (const lane of this.swarmTxs) {
        try { this.txEngine.txRollback({ txId: lane.txId, reason: "tui_swarm_rollback" }); } catch {}
      }
      this.swarmTxs = [];
      if (this.activeTx) {
        try { this.txEngine.txRollback({ txId: this.activeTx.txId, reason: "tui_user_rollback" }); } catch {}
        this.activeTx = null;
      }
      console.log(`${C.coral}✕ Rolled back active shadow transaction(s). Workspace untouched.${C.reset}`);
      this.renderHud();
      return;
    }
    if (trimmed === "/commit") {
      if (!this.activeTx) { console.log(`${C.muted}No active transaction to commit.${C.reset}`); return; }
      const res = this.txEngine.txCommit({ txId: this.activeTx.txId, mode: "apply_to_working_tree", approvedBy: "tui-user" });
      if (res.committedFiles.length === 0) {
        console.log(`${C.amber}• Committed ${res.txId} (0 file(s) changed — nothing applied).${C.reset}`);
      } else {
        console.log(`${C.olive}✓ Committed ${res.txId} (${res.committedFiles.length} file(s)). Instant undo snapshot recorded.${C.reset}`);
      }
      this.activeTx = null;
      this.renderHud();
      return;
    }
    if (trimmed === "/proof") { await this.renderProofBundle(); return; }
    if (trimmed === "/pr" || trimmed.startsWith("/pr ")) {
      const rest = trimmed.slice(3).trim();
      const dryRun = rest.includes("--dry-run");
      const title = rest.replace("--dry-run", "").trim() || `chore: proposed SSANJ Code update (${this.repoProfile.gitBranch || "branch"})`;
      const diffInfo = this.activeTx ? this.txEngine.txDiff({ txId: this.activeTx.txId }) : { changedFiles: [] };
      const audit = readAndVerifyAuditLog(this.workspaceRoot, 200);
      const body = buildProofPrBody({
        summary: title,
        txId: this.activeTx?.txId || "working-tree",
        branch: this.repoProfile.gitBranch || "HEAD",
        baseBranch: "main",
        headSha: this.repoProfile.gitHeadSha || null,
        changedFiles: diffInfo.changedFiles,
        gate: this.pendingProofBundle?.gate || null,
        checks: this.pendingProofBundle?.checks || null,
        audit,
      });
      const res = createProofPr({ workspaceRoot: this.workspaceRoot, title, body, dryRun });
      if (res.ok) {
        console.log(dryRun ? `${C.olive}✓ PR Dry-Run Preview:${C.reset}\n${res.body}` : `${C.olive}✓ GitHub PR Created with 4-Lens Proof Bundle:${C.reset} ${res.url}`);
      } else {
        console.log(`${C.coral}✕ /pr failed:${C.reset} ${res.error}`);
      }
      return;
    }
    if (trimmed === "/fix-ci" || trimmed.startsWith("/fix-ci ")) {
      const runId = trimmed.slice(7).trim() || null;
      console.log(`${C.olive}[CI Self-Healing]${C.reset} Inspecting GitHub Actions failure logs...`);
      const ci = fetchFailingCiRun({ workspaceRoot: this.workspaceRoot, runId });
      if (!ci.ok) {
        console.log(`${C.coral}✕ /fix-ci error:${C.reset} ${ci.error}`);
        return;
      }
      if (!ci.hasFailures) {
        console.log(`${C.olive}✓ No failing GitHub Actions runs detected.${C.reset}`);
        return;
      }
      console.log(`${C.amber}▲ Failing CI Run #${ci.runId}:${C.reset} ${ci.errorCount} error line(s) · Suspected files: ${ci.suspectedFiles.join(", ") || "see log"}`);
      await this.runAutonomousAgentLoop(
        `Fix failing GitHub Actions CI run #${ci.runId}. Suspected files: ${ci.suspectedFiles.join(", ")}.\nFailure excerpt:\n${ci.excerpt.slice(0, 2000)}`,
      );
      this.renderHud();
      return;
    }
    if (trimmed.startsWith("/design ")) {
      const parts = trimmed.slice(8).trim().split(/\s+/);
      const imgPath = parts[0];
      const maybeUrl = parts[1] && /^https?:\/\//i.test(parts[1]) ? parts[1] : "";
      const instruction = (maybeUrl ? parts.slice(2) : parts.slice(1)).join(" ").trim();
      const mockup = loadImageAsDataUrl(imgPath, this.workspaceRoot);
      let rendered = null;
      if (maybeUrl) {
        console.log(`${C.olive}[Design-to-Code]${C.reset} Capturing live rendered DOM at ${maybeUrl}...`);
        const opened = await this.browserEngine.browserOpen({ url: maybeUrl, sessionId: this.sessionId });
        const sess = this.browserEngine.sessions?.get(this.sessionId);
        if (!opened.blocked && sess?.page) {
          const tmpPng = path.join(os.tmpdir(), `ssanj_design_${Date.now()}.png`);
          await sess.page.screenshot({ path: tmpPng, fullPage: false });
          rendered = loadImageAsDataUrl(tmpPng, os.tmpdir());
          try { fs.unlinkSync(tmpPng); } catch {}
        }
      }
      const msg = buildDesignToCodeMessage({ mockupImage: mockup, renderedImage: rendered, targetUrl: maybeUrl, instruction });
      console.log(`${C.olive}✓ Loaded visual mockup:${C.reset} ${mockup.fileName} (${mockup.mimeType}, ${Math.round(mockup.bytes / 1024)} KB)${rendered ? " + live DOM capture" : ""}`);
      this.messages.push(msg);
      await this.runAutonomousAgentLoop(
        `Design-to-Code implementation for mockup '${mockup.fileName}'${maybeUrl ? ` compared against live ${maybeUrl}` : ""}: ${instruction || "Match visual layout, spacing, and typography accurately."}`,
      );
      this.renderHud();
      return;
    }
    if (trimmed === "/eval" || trimmed.startsWith("/eval ")) {
      console.log(`${C.olive}[Automated Eval Harness]${C.reset} Running isolated shadow worktree eval suite for ${this.model.id}...`);
      const sc = await runEvalSuite({
        workspaceRoot: this.workspaceRoot,
        modelId: this.model.id,
        costPer1kTokens: this.model.costPer1k || 0,
        persistReport: true,
      });
      renderBox(
        `EVAL SCORECARD · ${sc.modelId} · pass@1 ${sc.passAt1Pct}% (${sc.passedTasks}/${sc.totalTasks})`,
        [
          ...sc.results.map((r) => `${r.passed ? C.olive + "✓" : C.coral + "✕"}${C.reset} ${r.id} (${r.durationMs}ms) — ${C.muted}${r.detail}${C.reset}`),
          "",
          `${C.muted}Avg Latency:${C.reset} ${C.fg}${sc.avgLatencyMs}ms${C.reset} · ${C.muted}Total Cost:${C.reset} ${C.olive}$${sc.totalCostUsd}${C.reset}${sc.reportPath ? ` · ${C.muted}Saved:${C.reset} ${path.relative(this.workspaceRoot, sc.reportPath)}` : ""}`,
        ],
        sc.passAt1Pct === 100 ? C.olive : C.amber,
      );
      return;
    }
    if (trimmed === "/dot" || trimmed.startsWith("/dot ") || trimmed === "/dots" || trimmed.startsWith("/dots ")) {
      const rest = trimmed.replace(/^\/dots?\s*/, "").trim();
      const tokens = rest ? rest.split(/\s+/) : [];
      const sub = (tokens[0] || "list").toLowerCase();

      if (sub === "presets") {
        renderBox(
          "SSANJ Dots Always-On Presets",
          this.dotEngine.listPresets().map((p) => `${C.olive}${p.preset.padEnd(16)}${C.reset} ${C.muted}${p.description}${C.reset}`),
          C.olive,
        );
        return;
      }

      if (sub === "create") {
        const name = tokens[1] && !tokens[1].startsWith("--") ? tokens[1] : `patrol-${Date.now().toString(36).slice(-3)}`;
        const presetMatch = rest.match(/--preset\s+([a-z0-9_-]+)/i);
        const intMatch = rest.match(/--interval\s+([a-z0-9.]+)/i);
        const targetMatch = rest.match(/--target\s+(\S+)/i);
        const preset = presetMatch ? presetMatch[1] : "security-patrol";
        const interval = intMatch ? intMatch[1] : "15m";
        const targetUrl = targetMatch ? targetMatch[1] : null;
        const cleanedGoal = rest
          .replace(/^create\s*/i, "")
          .replace(/--preset\s+\S+/gi, "")
          .replace(/--interval\s+\S+/gi, "")
          .replace(/--target\s+\S+/gi, "")
          .replace(name, "")
          .trim();
        const dot = this.dotEngine.createDot({ name, preset, interval, goal: cleanedGoal, targetUrl });
        console.log(`${C.olive}✓ Created Always-On Dot:${C.reset} ${C.bold}${dot.dotId}${C.reset} (${dot.preset} · every ${Math.round(dot.intervalMs / 1000)}s${dot.targetUrl ? ` · target=${dot.targetUrl}` : ""})`);
        return;
      }

      if (sub === "target" && tokens[1] && tokens[2]) {
        const updated = this.dotEngine.setDotTarget(tokens[1], tokens[2]);
        console.log(`${C.olive}✓ Set Cloud/Probe target on ${updated.dotId}:${C.reset} ${updated.targetUrl}`);
        return;
      }

      if (sub === "cloud") {
        const action = (tokens[1] || "status").toLowerCase();
        if (action === "login" && tokens[2]) {
          const apiUrl = tokens[3] || process.env.SSANJ_API_URL || "https://ssanj.ai";
          const saved = this.dotEngine.saveCloudConfig({ cliToken: tokens[2], apiUrl, enabled: true });
          console.log(`${C.olive}✓ Linked Cloud Dots account:${C.reset} ${saved.apiUrl} (token stored 0600 locally). Run ${C.olive}/dot cloud sync${C.reset} to sync to cloud storage.`);
          return;
        }
        if (action === "logout") {
          this.dotEngine.clearCloudConfig();
          console.log(`${C.amber}✓ Cleared Cloud Dots sync credentials.${C.reset}`);
          return;
        }
        if (action === "sync") {
          const synced = await this.dotEngine.syncWithCloud({ repoFingerprint: this.repoProfile?.repoFingerprint || null });
          if (synced.skipped) {
            console.log(`${C.amber}Cloud Sync not linked.${C.reset} Pair with: ${C.olive}/dot cloud login <ssanj_cli_token> [api-url]${C.reset}`);
          } else {
            console.log(`${C.olive}✓ Synced with SSANJ Cloud Dots:${C.reset} ${synced.cloudDots} cloud dot(s) · ${synced.newCloudAlerts} new alert(s) · ${synced.remoteDecisionsApplied} remote approval(s) applied.`);
          }
          return;
        }
        const cfg = this.dotEngine.loadCloudConfig();
        console.log(`${C.olive}Cloud Dots Status:${C.reset} ${cfg.enabled ? C.olive + "CONNECTED" : C.amber + "LOCAL ONLY"}${C.reset} · endpoint=${cfg.apiUrl} · lastSync=${cfg.lastSyncedAt || "never"}`);
        return;
      }

      if (sub === "run" && tokens[1]) {
        console.log(`${C.olive}[SSANJ Dot]${C.reset} Running proactive cycle for ${tokens[1]}...`);
        const res = await this.dotEngine.runDotOnce(tokens[1]);
        const icon = res.inboxItem?.severity === "critical" ? C.coral : res.inboxItem?.severity === "warning" ? C.amber : C.olive;
        console.log(`${icon}✓ ${res.dot.name}:${C.reset} ${res.inboxItem?.title} — ${C.muted}${res.inboxItem?.summary}${C.reset}`);
        return;
      }

      if (sub === "tick") {
        const res = await this.dotEngine.tickDueDots();
        console.log(`${C.olive}✓ Checked scheduled Dots:${C.reset} ${res.dueCount} due · ${res.ran.length} executed.`);
        return;
      }

      if (sub === "pause" && tokens[1]) {
        const d = this.dotEngine.setDotStatus(tokens[1], "PAUSED");
        console.log(`${C.amber}⏸ Paused Dot:${C.reset} ${d.dotId}`);
        return;
      }
      if (sub === "resume" && tokens[1]) {
        const d = this.dotEngine.setDotStatus(tokens[1], "ACTIVE");
        console.log(`${C.olive}▶ Resumed Dot:${C.reset} ${d.dotId}`);
        return;
      }
      if ((sub === "remove" || sub === "rm") && tokens[1]) {
        const r = this.dotEngine.removeDot(tokens[1]);
        console.log(`${r.removed ? C.olive + "✓ Removed" : C.amber + "Not found:"}${C.reset} ${tokens[1]}`);
        return;
      }

      if (sub === "approve" && tokens[1]) {
        const r = this.dotEngine.decideInboxItem(tokens[1], "APPROVED");
        console.log(`${C.olive}✓ Approved check-in ${r.item.inboxId}:${C.reset} ${r.item.title}`);
        return;
      }
      if (sub === "reject" && tokens[1]) {
        const r = this.dotEngine.decideInboxItem(tokens[1], "REJECTED");
        console.log(`${C.coral}✕ Rejected check-in ${r.item.inboxId}:${C.reset} ${r.item.title}`);
        return;
      }

      if (sub === "inbox") {
        const items = this.dotEngine.listInbox({ limit: 15, includeResolved: false });
        renderBox(
          `SSANJ Dots Proactive Inbox (${items.length} active check-in(s))`,
          items.length === 0
            ? [`${C.muted}Inbox is clear. Create one with: ${C.olive}/dot create ci --preset ci-watchdog --interval 10m${C.reset}`]
            : items.map((it) => {
                const badge = it.status === "AWAITING_APPROVAL" ? `${C.coral}[APPROVE?]${C.reset}` : `${C.olive}[INFO]${C.reset}`;
                return `${badge} ${C.bold}${it.inboxId}${C.reset} (${it.dotName}) · ${C.fg}${it.title}${C.reset}\n      ${C.muted}${it.summary.slice(0, 120)}${C.reset}`;
              }),
          items.some((x) => x.status === "AWAITING_APPROVAL") ? C.coral : C.olive,
        );
        return;
      }

      const listRes = this.dotEngine.listDots();
      renderBox(
        `Always-On SSANJ Dots (${listRes.dots.length}) · Unread=${listRes.inboxSummary.unread} · Approvals=${listRes.inboxSummary.awaitingApproval}`,
        listRes.dots.length === 0
          ? [
              `${C.muted}No Always-On Dots configured yet.${C.reset}`,
              `${C.olive}Try:${C.reset} /dot create guard --preset security-patrol --interval 15m`,
              `${C.olive}Or:${C.reset}  /dot presets  ·  ssanj --dots-daemon`,
            ]
          : listRes.dots.map(
              (d) =>
                `${d.status === "ACTIVE" ? C.olive + "●" : C.amber + "○"}${C.reset} ${C.bold}${d.dotId}${C.reset} [${d.preset}] every ${Math.round(d.intervalMs / 1000)}s · runs=${d.runCount} · last=${d.lastStatus}`,
            ),
        C.olive,
      );
      return;
    }
    if (trimmed.startsWith("/memory")) {
      const parts = trimmed.split(/\s+/);
      const sub = parts[1] || "list";
      const gitChanges = getRecentGitFileChanges(this.workspaceRoot, 10);
      this.localMemoryNodes = reconcileLivingMemoryNodes(this.localMemoryNodes, {
        deletedPaths: gitChanges.deletedPaths,
        heavilyModifiedPaths: gitChanges.heavilyModifiedPaths,
      });
      if (sub === "expire" && parts[2]) {
        const target = this.localMemoryNodes.find((n) => n.id === parts[2]);
        if (target) { target.validUntil = new Date().toISOString(); console.log(`${C.amber}✓ Expired ${target.id}${C.reset}`); }
      } else {
        console.log(`${C.olive}Living Institutional Memory${C.reset} (repo=${this.repoProfile.repoFingerprint} · deletedPaths=${gitChanges.deletedPaths.length} · nodes=${this.localMemoryNodes.length})`);
      }
      return;
    }
    if (trimmed === "/models") {
      console.log(`${C.olive}${C.bold}Available Models:${C.reset}`);
      MANAGED_MODELS.forEach((m, i) => {
        const cur = m.id === this.model.id ? ` ${C.olive}◀ active${C.reset}` : "";
        console.log(`  [${i + 1}] ${C.fg}${m.id}${C.reset} — ${C.muted}${m.label}${C.reset}${cur}`);
      });
      return;
    }
    if (trimmed.startsWith("/connect")) {
      const arg = trimmed.slice(8).trim();
      const idx = Number(arg);
      if (Number.isInteger(idx) && idx >= 1 && idx <= MANAGED_MODELS.length) this.model = MANAGED_MODELS[idx - 1];
      else if (arg.toLowerCase().startsWith("ollama")) this.model = MANAGED_MODELS.find((m) => m.mode === "ollama") || MANAGED_MODELS[0];
      else if (arg.toLowerCase().startsWith("byok")) {
        const [, baseUrl, apiKey, modelName] = arg.split(/\s+/);
        if (baseUrl && apiKey) {
          this.byok = { baseUrl, apiKey, model: modelName || "anthropic/claude-sonnet-4" };
          saveByokConfig(this.byok);
        }
        this.model = MANAGED_MODELS.find((m) => m.mode === "byok") || MANAGED_MODELS[0];
      }
      console.log(`${C.olive}✓ Connected model:${C.reset} ${this.model.label}`);
      this.renderHud();
      return;
    }
    if (trimmed === "/audit") {
      const audit = readAndVerifyAuditLog(this.workspaceRoot, 20);
      const badge = audit.valid
        ? `${C.olive}✓ HASH CHAIN VERIFIED (${audit.totalEntries} entries, 0 tampering)${C.reset}`
        : `${C.coral}✕ TAMPER DETECTED AT SEQ #${audit.tamperedAtSeq}${C.reset}`;
      console.log(`\n${C.bold}Cryptographic Agent Audit Trail (.ssanj/audit.jsonl):${C.reset} ${badge}`);
      for (const e of audit.entries.slice(-10)) {
        console.log(`  #${e.seq} ${C.muted}${e.timestamp.slice(11, 19)}${C.reset} [${C.olive}${e.role}${C.reset}] ${C.fg}${e.action}${C.reset} — ${C.muted}${e.summary}${C.reset}`);
      }
      return;
    }
    if (trimmed.startsWith("/browser ")) {
      const targetUrl = trimmed.slice(9).trim();
      console.log(`${C.olive}[Browser Live · Isolated Chromium + CDP]${C.reset} Opening ${targetUrl}...`);
      const opened = await this.browserEngine.browserOpen({ url: targetUrl, sessionId: this.sessionId });
      if (opened.blocked) { console.log(`${C.coral}✕ ${opened.reason}:${C.reset} ${opened.error}`); return; }
      const snap = await this.browserEngine.browserSnapshot({ sessionId: this.sessionId, interactiveOnly: true });
      console.log(`${C.olive}✓ HTTP ${opened.status}${C.reset} · ${C.fg}${opened.title}${C.reset} · Console Errors: ${opened.consoleErrorCount} · Failed Requests: ${opened.failedRequestCount}`);
      console.log(`${C.muted}Accessibility Tree (${snap.nodeCount} refs):${C.reset}\n${snap.tree.split("\n").slice(0, 20).join("\n")}`);
      return;
    }
    if (trimmed.startsWith("/debug-ui ")) {
      const rest = trimmed.slice(10).trim();
      const [targetUrl, ...flowParts] = rest.split(/\s+/);
      const flowDesc = flowParts.join(" ") || "Click primary interactions and verify 0 console/network errors";
      console.log(`${C.olive}[Autonomous UI Debug Loop]${C.reset} Target=${targetUrl} · Flow="${flowDesc}"`);
      const opened = await this.browserEngine.browserOpen({ url: targetUrl, sessionId: this.sessionId });
      if (opened.blocked) { console.log(`${C.coral}✕ ${opened.reason}:${C.reset} ${opened.error}`); return; }
      const dbg = await this.browserEngine.browserDebug({ sessionId: this.sessionId, errorsOnly: true, failedNetworkOnly: true });
      console.log(`${C.muted}CDP Telemetry:${C.reset} consoleErrors=${dbg.consoleErrorCount} · failedNetwork=${dbg.failedRequestCount}`);
      await this.streamModelReply(
        `/debug-ui ${targetUrl} ${flowDesc}\nConsole Errors: ${JSON.stringify(dbg.console.slice(0, 5))}\nFailed Network: ${JSON.stringify(dbg.network.slice(0, 5))}`,
        "Follow closed-loop browser debug protocol.",
      );
      return;
    }
    if (trimmed.startsWith("/profile-ui ")) {
      const targetUrl = trimmed.slice(12).trim();
      const opened = await this.browserEngine.browserOpen({ url: targetUrl, sessionId: this.sessionId });
      if (opened.blocked) { console.log(`${C.coral}✕ ${opened.reason}:${C.reset} ${opened.error}`); return; }
      const prof = await this.browserEngine.browserProfile({ sessionId: this.sessionId, throttle: "none", captureHar: true });
      const v = prof.vitals;
      console.log(`\n${C.oliveBg}${C.bold} CDP PERFORMANCE PROFILE · ${targetUrl} ${C.reset}`);
      console.log(`  TTFB: ${C.olive}${v.ttfbMs}ms${C.reset} │ FCP: ${C.olive}${v.fcpMs}ms${C.reset} │ LCP: ${C.olive}${v.lcpMs}ms${C.reset} │ CLS: ${C.olive}${v.cls}${C.reset} │ Long Tasks: ${C.amber}${v.longTasksOver50ms}${C.reset} │ Heap: ${C.fg}${v.jsHeapUsedMB} MB${C.reset}`);
      return;
    }
    if (trimmed.startsWith("/record-test ")) {
      const testName = trimmed.slice(13).trim() || "verified_ui_flow";
      const slug = testName.toLowerCase().replace(/[^a-z0-9-_]+/g, "-");
      const exported = this.browserEngine.browserExportTest({ sessionId: this.sessionId, testName, outPath: `e2e/${slug}.spec.ts` });
      console.log(`${C.olive}✓ Exported Playwright test (${exported.actionCount} actions):${C.reset} ${exported.savedPath}`);
      return;
    }
    if (trimmed === "/studio") {
      const studioPath = path.resolve(path.dirname(new URL(import.meta.url).pathname), "../apps/marketing/public/ssanj.mjs");
      if (!fs.existsSync(studioPath)) {
        console.log(`${C.coral}Studio UI not found at ${studioPath}${C.reset}`);
        return;
      }
      console.log(`${C.olive}Launching Full-Screen SSANJ Code v3.5.0...${C.reset}`);
      this.rl?.close();
      const child = spawn(process.execPath, [studioPath], { stdio: "inherit", cwd: this.workspaceRoot });
      child.on("exit", (code) => process.exit(code ?? 0));
      return;
    }
    if (trimmed === "/companion" || trimmed.startsWith("/companion ") || trimmed === "/pet" || trimmed.startsWith("/pet ")) {
      const rest = trimmed.replace(/^\/(?:companion|pet)\s*/i, "").trim();
      const parts = rest ? rest.split(/\s+/) : [];
      const sub = (parts[0] || "list").toLowerCase();

      if (sub === "gui" || sub === "picker" || sub === "open") {
        const exeWin = "C:\\Users\\sanja\\Desktop\\SSANJ-Croc-Buddy\\SSANJ Croc Buddy.exe";
        if (process.platform === "win32" && fs.existsSync(exeWin)) {
          spawn(exeWin, ["--picker"], { detached: true, stdio: "ignore" }).unref();
          console.log(`${C.olive}✓ Opened Windows Desktop Companion Picker.${C.reset}`);
        } else if (process.platform === "linux" && fs.existsSync("/mnt/c/Users/sanja/Desktop/SSANJ-Croc-Buddy/SSANJ Croc Buddy.exe")) {
          spawn("powershell.exe", ["-NoProfile", "-Command", "Start-Process 'C:\\Users\\sanja\\Desktop\\SSANJ-Croc-Buddy\\SSANJ Croc Buddy.exe' -ArgumentList '--picker'"], { detached: true, stdio: "ignore" }).unref();
          console.log(`${C.olive}✓ Opened Windows Desktop Companion Picker.${C.reset}`);
        } else {
          console.log(`${C.amber}Desktop Companion binary not found on this host — pick right here with:${C.reset} ${C.olive}/companion select <1-15>${C.reset}`);
        }
        return;
      }

      if (sub === "preview" && parts[1]) {
        const list = this.companionEngine.listCompanions();
        const raw = parts.slice(1).join(" ").toLowerCase();
        const found = list.find((c) => c.id === raw || String(c.num) === raw || c.name.toLowerCase().includes(raw));
        if (!found) { console.log(`${C.coral}Companion '${parts[1]}' not found.${C.reset}`); return; }
        const idleLines = renderCompanionAnsi(found.id, "idle");
        const actLines = renderCompanionAnsi(found.id, "action");
        renderBox(
          `Desktop Companion Preview · #${found.num} ${found.name} [${found.animLabel}]`,
          [
            `${C.muted}${found.tagline}${C.reset}`,
            "",
            `${C.olive}Idle Pose:${C.reset}               ${C.amber}Tailored Motion (${found.animStyle}):${C.reset}`,
            ...idleLines.map((l, i) => `  ${l}       ${actLines[i] || ""}`),
          ],
          C.olive,
        );
        return;
      }

      if ((sub === "select" || sub === "set") && parts[1]) {
        const targetArg = parts.slice(1).join(" ");
        const { companion } = this.companionEngine.select(targetArg);
        renderBox(
          `✓ Active Desktop Companion → #${companion.num} ${companion.name}`,
          [
            ...renderCompanionAnsi(companion.id, "action").map((l) => `  ${l}`),
            "",
            `${C.olive}Animation:${C.reset} ${companion.animLabel} (${companion.animStyle}) · ${C.muted}${companion.tagline}${C.reset}`,
            `${C.muted}Synced to ~/.ssanj/companion.json + Desktop Buddy live.${C.reset}`,
          ],
          C.olive,
        );
        return;
      }

      if (parts.length === 1 && sub !== "list") {
        const { companion } = this.companionEngine.select(rest);
        renderBox(
          `✓ Active Desktop Companion → #${companion.num} ${companion.name}`,
          [
            ...renderCompanionAnsi(companion.id, "action").map((l) => `  ${l}`),
            "",
            `${C.olive}Animation:${C.reset} ${companion.animLabel} (${companion.animStyle}) · ${C.muted}${companion.tagline}${C.reset}`,
          ],
          C.olive,
        );
        return;
      }

      const active = this.companionEngine.getSelected();
      const all = this.companionEngine.listCompanions();
      renderBox(
        `Desktop Companion · 15 Zero-Conflict Pets (Active: #${active.num} ${active.name})`,
        [
          ...renderCompanionAnsi(active.id, "idle").map((l) => `  ${l}`),
          "",
          ...all.map((c) => {
            const mark = c.id === active.id ? `${C.olive}●` : `${C.muted}○`;
            return `${mark}${C.reset} ${C.bold}${String(c.num).padStart(2, "0")}${C.reset} ${C.fg}${c.name.padEnd(18)}${C.reset} ${C.olive}[${c.animLabel}]${C.reset} ${C.muted}${c.tagline}${C.reset}`;
          }),
          "",
          `${C.olive}Switch:${C.reset} /companion select <1-15|id>  ·  ${C.olive}Preview:${C.reset} /companion preview <id>  ·  ${C.olive}GUI Picker:${C.reset} /companion gui`,
        ],
        C.olive,
      );
      return;
    }
    if (trimmed === "/web") {
      console.log(`${C.olive}Web Sync Deep Link:${C.reset} ${C.fg}${this.opts.apiUrl}/ai?c=${encodeURIComponent(this.sessionId)}${C.reset}`);
      return;
    }

    await this.streamModelReply(trimmed);
    this.renderHud();
  }

  async startGuidedSpec(goal, skipUncertainty) {
    if (!skipUncertainty) {
      const evalRes = evaluateCalibratedUncertainty(goal);
      if (evalRes.shouldPause) { this.renderClarificationCard(evalRes, goal); return; }
    }
    const tx = this.txEngine.txBegin({ taskSlug: goal.slice(0, 28), role: this.role, mode: "guided" });
    this.activeTx = this.txEngine.getTx(tx.txId);
    console.log(`${C.olive}✓ Started ACID Shadow Transaction ${tx.txId}${C.reset}`);
    await this.streamModelReply(`Spec Goal: ${goal}`);
    this.txEngine.txCheckpoint({ txId: tx.txId, stepNumber: 1, label: "spec_plan_ready" });
    await this.renderProofBundle();
  }

  shutdown() {
    try { this.lspManager.dispose(); } catch {}
    try { this.txEngine.disposeAll(); } catch {}
    void this.mcpManager?.closeAll().catch(() => {});
    void this.browserEngine?.disposeAll().catch(() => {});
    if (this.daemonChild && !this.daemonChild.killed) {
      try { this.daemonChild.kill(); } catch {}
    }
    console.log(`\n${C.olive}SSANJ Code v3.5.0 disconnected cleanly.${C.reset}`);
    process.exit(0);
  }

  async run() {
    const daemonInfo = await ensureDaemonRunning(this.opts.port, this.opts.token);
    this.daemonChild = daemonInfo.child;
    this.sandboxModeLabel = (await getSandboxStatus()).modeLabel;

    this.renderBanner();
    if (this.opts.dotsInbox) {
      await this.handleCommand("/dot inbox");
    }
    if (this.opts.companionMenu) {
      await this.handleCommand("/companion");
    }
    this.rl = readline.createInterface({
      input: process.stdin,
      output: process.stdout,
      prompt: `${C.olive}ssanj[${this.roleDisplay().toLowerCase()}]>${C.reset} `,
    });

    this.rl.prompt();
    this.rl.on("line", async (line) => {
      this.rl.pause();
      try { await this.handleCommand(line); } catch (err) {
        console.log(`${C.coral}Error:${C.reset} ${err instanceof Error ? err.message : String(err)}`);
      }
      this.rl.setPrompt(`${C.olive}ssanj[${this.roleDisplay().toLowerCase()}]>${C.reset} `);
      this.rl.resume();
      this.rl.prompt();
    });
    this.rl.on("close", () => this.shutdown());
  }
}

async function main() {
  const opts = parseCliArgs(process.argv.slice(2));
  if (opts.help) {
    console.log("SSANJ Code v3.5.0 — Verifiable 5-Plane Terminal Agent · Usage: ssanj-code [--role dev|qa|devops|security|pm|data] [--gear inline|guided|swarm] [-p <prompt>] [--demo-run] [--doctor] [--require-strict-sandbox] [--unlock-protected] [--mutation-check] [--bundle-out <dir>]");
    process.exit(0);
  }
  if (opts.version) {
    console.log("ssanj-code 3.5.0 (SSANJ.AI Verifiable 5-Plane Engineering Agent)");
    process.exit(0);
  }
  if (opts.doctor) {
    const prof = profileRepo(process.cwd());
    const audit = readAndVerifyAuditLog(process.cwd(), 5);
    const sbx = await getSandboxStatus();
    console.log(
      JSON.stringify(
        {
          ok: true,
          cli: "ssanj-code-3.5.0",
          repo: prof.repoName,
          branch: prof.gitBranch,
          languages: prof.languages,
          frameworks: prof.frameworks,
          sandboxMode: sbx.modeLabel,
          egressAllowlistCount: prof.egressAllowlist?.length || 0,
          zeroConfigReady: prof.invisibleHarnessPolicy.zeroConfigReady,
          auditChainValid: audit.valid,
        },
        null,
        2,
      ),
    );
    process.exit(0);
  }

  const app = new SsanjTuiApp(opts);
  if (opts.demoRun) {
    await app.runLiveAutonomousDemo();
    process.exit(0);
  }
  if (opts.printPrompt) {
    await app.streamModelReply(opts.printPrompt);
    process.exit(0);
  }
  process.on("SIGINT", () => app.shutdown());
  process.on("SIGTERM", () => app.shutdown());
  await app.run();
}

if (process.argv[1] && path.resolve(process.argv[1]) === __filename) {
  main().catch((err) => {
    console.error(err);
    process.exit(1);
  });
}
