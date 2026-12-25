#!/usr/bin/env node
/**
 * SSANJ Code — End-to-End Everyday Coding Workflow Engine (P04)
 *
 * Implements P04-01..P04-09:
 *   - P04-01: Repository & nested monorepo/worktree discovery + trust policy gate
 *   - P04-02: Automatic symbol/consumer/test target discovery (zero hidden targetFiles hints)
 *   - P04-03: Typed 13-tool loop (read, list, glob, search, edit, patch, write, rename, shell,
 *             test, question, browser, finish) with receipts, schema validation & loop detection
 *   - P04-04: Explicit Mode/Role/Permission/Autonomy/Style matrix (read-only cannot mutate even via delegates)
 *   - P04-05: Truthful TerminalSession (cwd isolation, exit codes, streaming, cancel, disconnect)
 *   - P04-06: Scriptable non-interactive CLI subcommands (JSON events, stdin, stable exit codes, session resume)
 *   - P04-07: LongSessionManager (side questions, plan epoch revocation, fork, search, single-counted cost)
 *   - P04-08: Per-hunk selective Git review, re-verification, branch-change invalidation, dry-run PR
 */
import { execFileSync, spawn } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { buildRepoIndex } from "./repoIndex.mjs";
import { buildSanitizedChildEnv } from "./checkJobRunner.mjs";
import { buildProofPrBody } from "./prCiEngine.mjs";
import {
  captureGitState,
  capturePreimages,
  createIsolatedCandidate,
  normalizeRelPath,
  publishCandidateTransaction,
  validateTargetPath,
} from "./safePublisher.mjs";

// ---------------------------------------------------------------------------
// P04-01: Repository & Nested Worktree Discovery + Trust Policy Gate
// ---------------------------------------------------------------------------
export function discoverRepository(startDir, { trustPolicy = null } = {}) {
  const absStart = path.resolve(startDir || process.cwd());
  if (!fs.existsSync(absStart)) {
    return { ok: false, reason: "start_dir_not_found", startDir: absStart };
  }

  let repoRoot = absStart;
  try {
    const top = execFileSync("git", ["rev-parse", "--show-toplevel"], {
      cwd: absStart,
      encoding: "utf8",
      stdio: ["ignore", "pipe", "pipe"],
      timeout: 3000,
    }).trim();
    if (top) repoRoot = path.resolve(top);
  } catch {
    // Walk up for workspace markers if not a git repo
    let cur = absStart;
    while (true) {
      if (
        fs.existsSync(path.join(cur, "pnpm-workspace.yaml")) ||
        fs.existsSync(path.join(cur, "package.json")) ||
        fs.existsSync(path.join(cur, "pyproject.toml"))
      ) {
        repoRoot = cur;
        if (fs.existsSync(path.join(cur, "pnpm-workspace.yaml"))) break;
      }
      const parent = path.dirname(cur);
      if (parent === cur) break;
      cur = parent;
    }
  }

  const git = captureGitState(repoRoot);
  const manifests = [];
  const collectManifests = (dir, depth = 0) => {
    if (depth > 3) return;
    let ents;
    try { ents = fs.readdirSync(dir, { withFileTypes: true }); } catch { return; }
    for (const ent of ents) {
      if (["node_modules", ".git", "dist", "build", ".ssanj", ".next", "coverage"].includes(ent.name)) continue;
      const p = path.join(dir, ent.name);
      if (ent.isFile() && ["package.json", "pyproject.toml", "Cargo.toml", "go.mod"].includes(ent.name)) {
        const rel = path.relative(repoRoot, p).replace(/\\/g, "/");
        let name = null;
        let scripts = {};
        if (ent.name === "package.json") {
          try {
            const j = JSON.parse(fs.readFileSync(p, "utf8"));
            name = j.name || null;
            scripts = j.scripts || {};
          } catch {}
        }
        manifests.push({ path: rel, kind: ent.name, name, scripts });
      } else if (ent.isDirectory()) {
        collectManifests(p, depth + 1);
      }
    }
  };
  collectManifests(repoRoot);

  // Detect active nested package matching startDir
  const relStart = path.relative(repoRoot, absStart).replace(/\\/g, "/");
  const affectedPackage =
    manifests
      .filter((m) => {
        const mDir = path.dirname(m.path).replace(/^\.$/, "");
        return mDir === "" || relStart === mDir || relStart.startsWith(mDir + "/");
      })
      .sort((a, b) => b.path.length - a.path.length)[0] || null;

  let packageManager = "unknown";
  if (fs.existsSync(path.join(repoRoot, "pnpm-lock.yaml")) || fs.existsSync(path.join(repoRoot, "pnpm-workspace.yaml"))) {
    packageManager = "pnpm";
  } else if (fs.existsSync(path.join(repoRoot, "yarn.lock"))) {
    packageManager = "yarn";
  } else if (fs.existsSync(path.join(repoRoot, "package-lock.json")) || fs.existsSync(path.join(repoRoot, "package.json"))) {
    packageManager = "npm";
  } else if (fs.existsSync(path.join(repoRoot, "pyproject.toml"))) {
    packageManager = "python";
  }

  const missingDependencies = [];
  if (manifests.some((m) => m.kind === "package.json") && !fs.existsSync(path.join(repoRoot, "node_modules"))) {
    const hasDeps = manifests.some((m) => {
      if (m.kind !== "package.json") return false;
      try {
        const j = JSON.parse(fs.readFileSync(path.join(repoRoot, m.path), "utf8"));
        return Object.keys(j.dependencies || {}).length > 0 || Object.keys(j.devDependencies || {}).length > 0;
      } catch { return false; }
    });
    if (hasDeps) {
      missingDependencies.push(`node_modules missing at ${repoRoot}; run '${packageManager} install' after trusting workspace.`);
    }
  }

  const policyLoaded = Boolean(trustPolicy && typeof trustPolicy === "object");
  const trusted = Boolean(trustPolicy?.trusted === true);

  return {
    ok: true,
    startDir: absStart,
    repoRoot,
    affectedPackage,
    manifests,
    packageManager,
    git,
    missingDependencies,
    policyLoaded,
    trusted,
    canAutoRunTools: policyLoaded && trusted,
  };
}

// ---------------------------------------------------------------------------
// P04-02: Automatic Target & Consumer Discovery (No Hidden targetFiles Hints)
// ---------------------------------------------------------------------------
export function discoverIssueTargets(repoRoot, issueDescription, { maxTargets = 8 } = {}) {
  const desc = String(issueDescription || "").trim();
  const idx = buildRepoIndex(repoRoot);
  const files = Object.values(idx.files || {});

  // Extract identifier-like tokens & camelCase/snake_case symbols from issue text
  const rawIdentifiers = [...new Set(desc.match(/[A-Za-z_][A-Za-z0-9_]{2,}/g) || [])];
  const stopWords = new Set([
    "the", "and", "for", "with", "that", "this", "from", "should", "when", "only",
    "fix", "bug", "issue", "change", "update", "file", "code", "make", "function",
    "call", "calls", "caller", "package", "packages", "test", "tests", "behavior",
  ]);
  const queryTokens = rawIdentifiers
    .map((t) => t.toLowerCase())
    .filter((t) => !stopWords.has(t));

  const scored = [];
  const matchedSymbols = new Set();

  for (const f of files) {
    const rel = f.rel;
    if (!rel || rel.endsWith("package.json") || rel.endsWith("tsconfig.json")) continue;
    const abs = path.join(repoRoot, rel);
    const content = fs.existsSync(abs) ? fs.readFileSync(abs, "utf8") : "";
    const contentLower = content.toLowerCase();
    let score = 0;
    const reasons = [];

    // 1. Direct path mention
    if (desc.includes(rel) || desc.includes(path.basename(rel))) {
      score += 10;
      reasons.push("path_mentioned_in_issue");
    }
    // 2. Symbol definition match
    for (const def of f.defs || []) {
      const dn = def.name.toLowerCase();
      if (rawIdentifiers.some((id) => id.toLowerCase() === dn)) {
        score += 12;
        matchedSymbols.add(def.name);
        reasons.push(`defines_symbol:${def.name}`);
      }
    }
    // 3. Token / identifier occurrence in file
    for (const tok of queryTokens) {
      if (tok.length >= 4 && contentLower.includes(tok)) {
        score += 2;
        reasons.push(`matches_term:${tok}`);
      }
    }
    if (score > 0) {
      const isTest = /(?:^|\/)(?:tests?\/|__tests__\/)|(?:\.test\.|\.spec\.|test_)/i.test(rel);
      scored.push({ path: rel, score, isTest, reasons: [...new Set(reasons)], defs: (f.defs || []).map((d) => d.name) });
    }
  }

  // 4. Follow cross-file callers/consumers of matched symbols (even if consumer wasn't named in issue!)
  const existingPaths = new Set(scored.map((s) => s.path));
  for (const f of files) {
    const rel = f.rel;
    if (!rel || rel.endsWith(".json")) continue;
    const abs = path.join(repoRoot, rel);
    const content = fs.existsSync(abs) ? fs.readFileSync(abs, "utf8") : "";
    for (const sym of matchedSymbols) {
      const symRe = new RegExp(`\\b${sym.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}\\b`);
      const definesIt = (f.defs || []).some((d) => d.name === sym);
      if (!definesIt && symRe.test(content)) {
        const isTest = /(?:^|\/)(?:tests?\/|__tests__\/)|(?:\.test\.|\.spec\.|test_)/i.test(rel);
        if (existingPaths.has(rel)) {
          const item = scored.find((s) => s.path === rel);
          if (item && !item.reasons.includes(`consumes_symbol:${sym}`)) {
            item.score += 8;
            item.reasons.push(`consumes_symbol:${sym}`);
          }
        } else {
          existingPaths.add(rel);
          scored.push({
            path: rel,
            score: 8,
            isTest,
            reasons: [`consumes_symbol:${sym}`],
            defs: (f.defs || []).map((d) => d.name),
          });
        }
      }
    }
  }

  scored.sort((a, b) => b.score - a.score || a.path.localeCompare(b.path));
  const targets = scored.slice(0, maxTargets).map((s) => ({
    path: s.path,
    role: s.isTest
      ? "test"
      : s.reasons.some((r) => r.startsWith("defines_symbol:"))
        ? "implementation"
        : s.reasons.some((r) => r.startsWith("consumes_symbol:"))
          ? "consumer"
          : "related",
    score: s.score,
    rationale: s.reasons,
  }));

  const ambiguous = targets.length === 0 || (targets[0].score < 4 && matchedSymbols.size === 0);
  return {
    ok: true,
    ambiguous,
    clarifyingQuestion: ambiguous
      ? "Which symbol, file, or failing test reproduces the defect you want fixed?"
      : null,
    matchedSymbols: [...matchedSymbols],
    targets,
    interventionCount: 0,
  };
}

// ---------------------------------------------------------------------------
// P04-04: Mode / Role / Permission / Autonomy / Style Matrix
// ---------------------------------------------------------------------------
const READ_TOOLS = ["read", "list", "glob", "search", "question", "finish"];
const WRITE_TOOLS = ["edit", "patch", "write", "rename"];
const EXEC_TOOLS = ["shell", "test", "browser"];

const VALID_ROLES = new Set(["Dev", "QA", "DevOps", "Security", "PM", "Data"]);
const VALID_AUTONOMY = new Set(["Inline", "Guided", "Swarm"]);
const VALID_STYLES = new Set(["Build", "Coach", "Apprentice"]);
const VALID_MODES = new Set(["Chat", "Plan", "Agent", "Debug", "Review"]);

export function resolveModePolicy({
  role = "Dev",
  permission = "workspace-write", // "read-only" | "workspace-write" | "full-approved"
  autonomy = "Guided",
  style = "Build",
  mode = "Agent",
  model = "ssanj/stealth-free",
  parentPolicy = null,
} = {}) {
  const normRole = VALID_ROLES.has(role) ? role : "Dev";
  const normAutonomy = VALID_AUTONOMY.has(autonomy) ? autonomy : "Guided";
  const normStyle = VALID_STYLES.has(style) ? style : "Build";
  const normMode = VALID_MODES.has(mode) ? mode : "Agent";

  const modeReadOnly = normMode === "Chat" || normMode === "Plan" || normMode === "Review";
  const roleReadOnly = normRole === "PM";
  const permReadOnly = permission === "read-only";
  const parentReadOnly = Boolean(parentPolicy && parentPolicy.readOnly);

  const readOnly = modeReadOnly || roleReadOnly || permReadOnly || parentReadOnly;

  let allowed = new Set(READ_TOOLS);
  if (!readOnly) {
    for (const t of WRITE_TOOLS) allowed.add(t);
    for (const t of EXEC_TOOLS) allowed.add(t);
  } else if (normMode === "Review" || normMode === "Debug") {
    // Review can run read-only tests if permitted, never write
    if (!permReadOnly && !parentReadOnly) allowed.add("test");
  }

  // Intersect strictly with parentPolicy when delegating so read-only modes NEVER escalate through delegates!
  if (parentPolicy && Array.isArray(parentPolicy.allowedTools)) {
    const parentSet = new Set(parentPolicy.allowedTools);
    allowed = new Set([...allowed].filter((t) => parentSet.has(t)));
  }

  const requiresApprovalFor =
    normAutonomy === "Guided"
      ? ["write", "edit", "patch", "rename", "shell"]
      : normAutonomy === "Inline"
        ? ["shell"]
        : ["git_push", "external_publish"];

  return {
    role: normRole,
    permission: readOnly ? "read-only" : permission,
    autonomy: normAutonomy,
    style: normStyle,
    mode: normMode,
    model,
    readOnly,
    canMutateFiles: !readOnly && WRITE_TOOLS.some((t) => allowed.has(t)),
    canRunShell: !readOnly && allowed.has("shell"),
    canDelegateMutating: !readOnly,
    allowedTools: [...allowed].sort(),
    requiresApprovalFor,
    promptDirectives: {
      explainSteps: normStyle === "Coach" || normStyle === "Apprentice",
      askBeforeEdit: normAutonomy === "Guided" || normMode === "Plan",
      focusArea:
        normRole === "Security"
          ? "threat-modeling-and-boundaries"
          : normRole === "QA"
            ? "edge-cases-and-regressions"
            : normRole === "DevOps"
              ? "ci-build-and-runtime"
              : normRole === "Data"
                ? "schemas-and-pipelines"
                : normRole === "PM"
                  ? "requirements-and-acceptance"
                  : "implementation-and-tests",
    },
  };
}

function walkAllWorkspaceFiles(repoRoot) {
  const skip = new Set(["node_modules", ".git", ".ssanj", "dist", "build", ".next", "coverage"]);
  const out = [];
  const visit = (dir) => {
    let ents;
    try { ents = fs.readdirSync(dir, { withFileTypes: true }); } catch { return; }
    for (const ent of ents) {
      if (skip.has(ent.name) || ent.isSymbolicLink()) continue;
      const abs = path.join(dir, ent.name);
      if (ent.isDirectory()) visit(abs);
      else if (ent.isFile()) out.push(path.relative(repoRoot, abs).replace(/\\/g, "/"));
    }
  };
  visit(repoRoot);
  return out;
}

// ---------------------------------------------------------------------------
// P04-03: Typed 13-Tool Loop With Receipts, Schema Checks & Loop Detection
// ---------------------------------------------------------------------------
export const PATCH_NUDGE_MESSAGE =
  "You have inspected files for 6 consecutive steps without editing. Synthesize your minimal root-cause fix and call apply_patch now, or stop and report why no patch is safe.";
const READ_ONLY_LOOP_TOOLS = new Set(["read", "list", "glob", "search"]);

export class TypedToolLoop {
  constructor({ repoRoot, policy = null, trustPolicy = { trusted: true }, maxRepeats = 2, maxSteps = 32 } = {}) {
    this.repoRoot = path.resolve(repoRoot);
    this.policy = policy || resolveModePolicy();
    this.trustPolicy = trustPolicy;
    this.maxRepeats = maxRepeats;
    this.maxSteps = maxSteps;
    this.receipts = [];
    this._recentSignatures = [];
    this.consecutiveReadOnlySteps = 0;
    this.nudgeCount = 0;
    this.stagedFiles = new Set();
    this.lastPatchNudge = null;
  }

  createDelegate(childOverrides = {}) {
    // Delegate strictly intersects parent policy so read-only cannot escalate
    const childPolicy = resolveModePolicy({ ...childOverrides, parentPolicy: this.policy });
    return new TypedToolLoop({
      repoRoot: this.repoRoot,
      policy: childPolicy,
      trustPolicy: this.trustPolicy,
      maxRepeats: this.maxRepeats,
      maxSteps: this.maxSteps,
    });
  }

  async invoke(tool, args = {}, { signal = null, browserAdapter = null, questionHandler = null } = {}) {
    const callId = `tc-${Date.now().toString(36)}-${crypto.randomBytes(3).toString("hex")}`;
    const t0 = performance.now();
    const record = (status, output, extra = {}) => {
      if (status === "ok" && !this.policy.readOnly) {
        if (tool === "edit" || tool === "patch" || tool === "write" || tool === "rename") {
          this.consecutiveReadOnlySteps = 0;
          if (typeof args.path === "string" && args.path.trim()) this.stagedFiles.add(args.path.trim());
          this.lastPatchNudge = null;
        } else if (tool === "test" || (tool === "shell" && /\b(?:test|vitest|jest|mocha|pytest|typecheck|tsc|lint|build)\b/i.test(String(args.command || "")))) {
          this.consecutiveReadOnlySteps = 0;
          this.lastPatchNudge = null;
        } else if (READ_ONLY_LOOP_TOOLS.has(tool)) {
          this.consecutiveReadOnlySteps += 1;
          const remainingSteps = Math.max(0, this.maxSteps - this.receipts.length - 1);
          if (this.consecutiveReadOnlySteps >= 6 && this.stagedFiles.size === 0 && remainingSteps >= 4 && this.nudgeCount < 2) {
            this.nudgeCount += 1;
            this.consecutiveReadOnlySteps = 0;
            this.lastPatchNudge = PATCH_NUDGE_MESSAGE;
          } else {
            this.lastPatchNudge = null;
          }
        }
      }
      const r = {
        callId,
        tool,
        args,
        status,
        output,
        durationMs: Math.round(performance.now() - t0),
        ...(this.lastPatchNudge ? { patchNudge: this.lastPatchNudge } : {}),
        ...extra,
      };
      this.receipts.push(r);
      return r;
    };

    if (!this.trustPolicy?.trusted && tool !== "question" && tool !== "finish") {
      return record("denied", null, { reason: "workspace_not_trusted" });
    }
    if (!this.policy.allowedTools.includes(tool)) {
      return record("denied", null, { reason: `tool_not_allowed_in_mode:${this.policy.mode}:${this.policy.role}` });
    }
    if (args === null || typeof args !== "object" || Array.isArray(args)) {
      return record("error", null, { reason: "invalid_arguments" });
    }
    if (signal?.aborted) {
      return record("partial", null, { reason: "interrupted_before_execution" });
    }

    // Repetition detection
    const sig = `${tool}:${JSON.stringify(args)}`;
    const priorMatches = this._recentSignatures.filter((s) => s === sig).length;
    this._recentSignatures.push(sig);
    if (this._recentSignatures.length > 12) this._recentSignatures.shift();
    if (priorMatches >= this.maxRepeats) {
      return record("error", null, { reason: "repetition_loop_detected" });
    }

    try {
      switch (tool) {
        case "read": {
          if (typeof args.path !== "string" || !args.path.trim()) return record("error", null, { reason: "invalid_arguments" });
          const v = validateTargetPath(this.repoRoot, args.path);
          if (!v.ok) return record("denied", null, { reason: v.reason });
          if (!fs.existsSync(v.abs)) return record("error", null, { reason: "file_not_found" });
          return record("ok", fs.readFileSync(v.abs, "utf8"));
        }
        case "list": {
          const relDir = typeof args.path === "string" && args.path.trim() ? args.path : ".";
          const absDir = path.resolve(this.repoRoot, relDir);
          if (absDir !== this.repoRoot && !absDir.startsWith(this.repoRoot + path.sep)) {
            return record("denied", null, { reason: "path_outside_workspace" });
          }
          if (!fs.existsSync(absDir)) return record("error", null, { reason: "dir_not_found" });
          return record("ok", fs.readdirSync(absDir).sort());
        }
        case "glob": {
          if (typeof args.pattern !== "string" || !args.pattern.trim()) return record("error", null, { reason: "invalid_arguments" });
          const rx = new RegExp(
            "^" +
              args.pattern
                .replace(/[.+^${}()|[\]\\]/g, "\\$&")
                .replace(/\*\*\//g, "(?:.*/)?")
                .replace(/\*/g, "[^/]*") +
              "$",
          );
          const allFiles = walkAllWorkspaceFiles(this.repoRoot);
          const matches = allFiles.filter((p) => rx.test(p)).sort();
          return record("ok", matches);
        }
        case "search": {
          if (typeof args.query !== "string" || !args.query.trim()) return record("error", null, { reason: "invalid_arguments" });
          const allFiles = walkAllWorkspaceFiles(this.repoRoot);
          const hits = [];
          for (const rel of allFiles) {
            const buf = fs.readFileSync(path.join(this.repoRoot, rel));
            if (buf.includes(0)) continue;
            const txt = buf.toString("utf8");
            const lines = txt.split(/\r?\n/);
            lines.forEach((l, i) => {
              if (l.includes(args.query)) hits.push({ path: rel, line: i + 1, text: l.trim().slice(0, 160) });
            });
          }
          return record("ok", hits.slice(0, 50));
        }
        case "write":
        case "edit":
        case "patch": {
          if (typeof args.path !== "string" || typeof args.content !== "string") {
            return record("error", null, { reason: "invalid_arguments" });
          }
          const v = validateTargetPath(this.repoRoot, args.path);
          if (!v.ok) return record("denied", null, { reason: v.reason });
          const pre = capturePreimages(this.repoRoot, [v.rel]);
          let nextContent = args.content;
          if (tool === "edit" && typeof args.oldText === "string") {
            const cur = pre.get(v.rel)?.content;
            if (typeof cur !== "string" || !cur.includes(args.oldText)) {
              return record("error", null, { reason: "edit_target_not_found" });
            }
            nextContent = cur.replace(args.oldText, () => args.content);
          }
          const cand = createIsolatedCandidate({
            repoRoot: this.repoRoot,
            patch: { [v.rel]: nextContent },
            allowedTargets: [v.rel],
            preimages: pre,
          });
          if (!cand.ok) return record("error", null, { reason: cand.reason, detail: cand.detail });
          try {
            const pub = publishCandidateTransaction({ repoRoot: this.repoRoot, ops: cand.ops, preimages: pre });
            if (!pub.ok) return record("error", null, { reason: pub.reason, conflicts: pub.conflicts || [] });
            return record("ok", { txId: pub.txId, path: v.rel });
          } finally {
            cand.cleanup();
          }
        }
        case "rename": {
          if (typeof args.from !== "string" || typeof args.to !== "string") {
            return record("error", null, { reason: "invalid_arguments" });
          }
          const vf = validateTargetPath(this.repoRoot, args.from);
          const vt = validateTargetPath(this.repoRoot, args.to);
          if (!vf.ok || !vt.ok) return record("denied", null, { reason: !vf.ok ? vf.reason : vt.reason });
          if (!fs.existsSync(vf.abs)) return record("error", null, { reason: "source_not_found" });
          fs.mkdirSync(path.dirname(vt.abs), { recursive: true });
          fs.renameSync(vf.abs, vt.abs);
          return record("ok", { from: vf.rel, to: vt.rel });
        }
        case "shell":
        case "test": {
          if (typeof args.command !== "string" || !args.command.trim()) {
            return record("error", null, { reason: "invalid_arguments" });
          }
          const term = new TerminalSession({ surface: "local_cli", cwd: args.cwd ? path.resolve(this.repoRoot, args.cwd) : this.repoRoot });
          const r = await term.exec(args.command, { args: Array.isArray(args.args) ? args.args : [], timeoutMs: args.timeoutMs || 5000, signal });
          if (r.status === "cancelled") return record("partial", r, { reason: "interrupted_during_execution" });
          return record(r.status === "passed" ? "ok" : "error", r, { exitCode: r.exitCode });
        }
        case "question": {
          if (typeof args.prompt !== "string" || !args.prompt.trim()) return record("error", null, { reason: "invalid_arguments" });
          const ans = typeof questionHandler === "function" ? await questionHandler(args.prompt) : null;
          return record("ok", { prompt: args.prompt, answer: ans });
        }
        case "browser": {
          if (typeof browserAdapter !== "function") {
            return record("error", null, { reason: "browser_adapter_unavailable" });
          }
          const out = await browserAdapter(args);
          return record("ok", out);
        }
        case "finish": {
          return record("ok", { summary: String(args.summary || ""), done: true });
        }
        default:
          return record("error", null, { reason: `unknown_tool:${tool}` });
      }
    } catch (err) {
      return record("error", null, { reason: "tool_exception", detail: String(err?.message || err) });
    }
  }
}

// ---------------------------------------------------------------------------
// P04-05: Truthful Terminal Session (cwd isolation, resize, cancel, disconnect)
// ---------------------------------------------------------------------------
export class TerminalSession {
  constructor({ surface = "local_cli", cwd = process.cwd(), cols = 120, rows = 36 } = {}) {
    this.surface = surface; // "web_console" | "local_cli" | "paired_daemon" | "external_integration"
    this.cwd = path.resolve(cwd);
    this.cols = cols;
    this.rows = rows;
    this.connected = true;
    this.queue = [];
    this.history = [];
  }

  resize(cols, rows) {
    this.cols = Math.max(20, Number(cols) || this.cols);
    this.rows = Math.max(5, Number(rows) || this.rows);
    return { cols: this.cols, rows: this.rows };
  }

  disconnect(reason = "session_disconnected") {
    this.connected = false;
    this.disconnectReason = reason;
  }

  exec(command, { args = [], cwd = null, timeoutMs = 5000, signal = null, onChunk = null } = {}) {
    const targetCwd = cwd ? path.resolve(cwd) : this.cwd;
    if (!this.connected) {
      const rec = {
        surface: this.surface,
        cwd: targetCwd,
        status: "disconnected",
        exitCode: null,
        stdout: "",
        stderr: `Session disconnected (${this.disconnectReason || "disconnected"})`,
      };
      this.history.push(rec);
      return Promise.resolve(rec);
    }
    if (!fs.existsSync(targetCwd)) {
      const rec = { surface: this.surface, cwd: targetCwd, status: "failed", exitCode: null, stdout: "", stderr: `cwd does not exist: ${targetCwd}` };
      this.history.push(rec);
      return Promise.resolve(rec);
    }
    if (signal?.aborted) {
      const rec = { surface: this.surface, cwd: targetCwd, status: "cancelled", exitCode: null, stdout: "", stderr: "Cancelled before start" };
      this.history.push(rec);
      return Promise.resolve(rec);
    }

    return new Promise((resolve) => {
      let stdout = "";
      let stderr = "";
      let settled = false;
      let cancelled = false;
      let timedOut = false;

      const child = spawn(command, args, {
        cwd: targetCwd,
        env: buildSanitizedChildEnv({ COLUMNS: String(this.cols), LINES: String(this.rows) }),
        stdio: ["ignore", "pipe", "pipe"],
      });

      const kill = () => { try { child.kill("SIGKILL"); } catch {} };
      const timer = setTimeout(() => { timedOut = true; kill(); }, timeoutMs);
      const onAbort = () => { cancelled = true; kill(); };
      if (signal) signal.addEventListener("abort", onAbort, { once: true });

      child.stdout?.on("data", (d) => {
        const s = d.toString("utf8");
        stdout += s;
        if (typeof onChunk === "function") onChunk("stdout", s);
      });
      child.stderr?.on("data", (d) => {
        const s = d.toString("utf8");
        stderr += s;
        if (typeof onChunk === "function") onChunk("stderr", s);
      });

      const finish = (status, exitCode) => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        if (signal) signal.removeEventListener("abort", onAbort);
        const finalStatus = !this.connected ? "disconnected" : status;
        const rec = { surface: this.surface, cwd: targetCwd, status: finalStatus, exitCode, stdout, stderr };
        this.history.push(rec);
        resolve(rec);
      };

      child.on("error", (err) => finish(err?.code === "ENOENT" ? "unavailable" : "failed", null));
      child.on("close", (code) => {
        if (cancelled) finish("cancelled", code);
        else if (timedOut) finish("timed_out", code);
        else if (code === 0) finish("passed", 0);
        else finish("failed", code);
      });
    });
  }
}

// ---------------------------------------------------------------------------
// P04-06: Scriptable CLI Subcommand Runner (JSON events, stdin, stable exit codes)
// ---------------------------------------------------------------------------
export function runScriptableCliCommand(argv, { repoRoot = process.cwd(), stdinText = "", isTTY = false } = {}) {
  const cmd = argv[0] || "";
  const rest = argv.slice(1);
  const asJson = rest.includes("--json");
  const nonInteractiveYes = rest.includes("--yes") || rest.includes("-y");
  const sessionsDir = path.join(path.resolve(repoRoot), ".ssanj", "sessions");

  const emit = (exitCode, payload) => ({
    exitCode,
    stdout: asJson ? JSON.stringify(payload) : typeof payload === "string" ? payload : JSON.stringify(payload, null, 2),
    payload,
  });

  switch (cmd) {
    case "doctor": {
      const repo = discoverRepository(repoRoot, { trustPolicy: { trusted: true } });
      return emit(0, { command: "doctor", ok: true, repoRoot: repo.repoRoot, packageManager: repo.packageManager, git: repo.git, manifests: repo.manifests.length });
    }
    case "init": {
      const cfgPath = path.join(path.resolve(repoRoot), ".ssanj", "config.json");
      fs.mkdirSync(path.dirname(cfgPath), { recursive: true });
      const cfg = { schemaVersion: 1, initializedAt: new Date().toISOString(), defaultMode: "Guided" };
      fs.writeFileSync(cfgPath, JSON.stringify(cfg, null, 2) + "\n", "utf8");
      return emit(0, { command: "init", ok: true, configPath: cfgPath });
    }
    case "run": {
      const promptFlagIdx = rest.findIndex((a) => a === "-p" || a === "--prompt");
      const prompt = (promptFlagIdx >= 0 ? rest[promptFlagIdx + 1] : "") || stdinText.trim();
      if (!prompt) {
        if (!isTTY && !nonInteractiveYes) {
          return emit(3, { command: "run", ok: false, reason: "interactive_input_unavailable_in_ci" });
        }
        return emit(2, { command: "run", ok: false, reason: "missing_prompt" });
      }
      if (rest.includes("--require-approval") && !isTTY && !nonInteractiveYes) {
        return emit(3, { command: "run", ok: false, reason: "noninteractive_approval_required", hint: "Pass --yes to approve noninteractively." });
      }
      fs.mkdirSync(sessionsDir, { recursive: true });
      const sessionId = `sess-${Date.now().toString(36)}-${crypto.randomBytes(3).toString("hex")}`;
      const discovery = discoverIssueTargets(repoRoot, prompt);
      const record = {
        sessionId,
        prompt,
        createdAt: new Date().toISOString(),
        status: "planned",
        targets: discovery.targets,
      };
      fs.writeFileSync(path.join(sessionsDir, `${sessionId}.json`), JSON.stringify(record, null, 2) + "\n", "utf8");
      return emit(0, { command: "run", ok: true, ...record });
    }
    case "sessions": {
      const list = fs.existsSync(sessionsDir)
        ? fs.readdirSync(sessionsDir).filter((f) => f.endsWith(".json")).map((f) => JSON.parse(fs.readFileSync(path.join(sessionsDir, f), "utf8")))
        : [];
      return emit(0, { command: "sessions", ok: true, count: list.length, sessions: list });
    }
    case "attach":
    case "resume":
    case "export": {
      const id = rest.find((a) => !a.startsWith("-"));
      if (!id) return emit(2, { command: cmd, ok: false, reason: "missing_session_id" });
      const fp = path.join(sessionsDir, `${id}.json`);
      if (!fs.existsSync(fp)) return emit(1, { command: cmd, ok: false, reason: "session_not_found", sessionId: id });
      const data = JSON.parse(fs.readFileSync(fp, "utf8"));
      return emit(0, { command: cmd, ok: true, session: data });
    }
    case "models":
      return emit(0, { command: "models", ok: true, models: ["ssanj/stealth-free", "ollama/qwen2.5-coder:latest"] });
    case "providers":
      return emit(0, { command: "providers", ok: true, providers: [{ id: "ollama", local: true }, { id: "openrouter", local: false }] });
    case "plugins":
      return emit(0, { command: "plugins", ok: true, plugins: [] });
    case "stats": {
      const count = fs.existsSync(sessionsDir) ? fs.readdirSync(sessionsDir).filter((f) => f.endsWith(".json")).length : 0;
      return emit(0, { command: "stats", ok: true, sessionsCount: count });
    }
    case "install":
    case "update":
    case "uninstall":
      return emit(0, { command: cmd, ok: true, dryRun: true, message: `Lifecycle command '${cmd}' inspected cleanly (dry-run).` });
    default:
      return emit(2, { command: cmd, ok: false, reason: "unknown_subcommand" });
  }
}

// ---------------------------------------------------------------------------
// P04-07: LongSessionManager (Side Questions, Plan Epoch Revocation, Fork, Cost)
// ---------------------------------------------------------------------------
export class LongSessionManager {
  constructor() {
    this.sessions = new Map();
  }

  createSession({ id = null, goal = "", constraints = [] } = {}) {
    const sid = id || `ls-${Date.now().toString(36)}-${crypto.randomBytes(3).toString("hex")}`;
    const sess = {
      id: sid,
      goal,
      constraints: [...constraints],
      planEpoch: 1,
      messages: [],
      sideThreads: [],
      queuedPrompts: [],
      costLedger: new Map(), // operationId -> costUsd (reconciled exactly once!)
    };
    this.sessions.set(sid, sess);
    return sess;
  }

  askSideQuestion(sessionId, question, answer) {
    const s = this.sessions.get(sessionId);
    if (!s) throw new Error("session_not_found");
    const side = { id: `side-${s.sideThreads.length + 1}`, question, answer, planEpochAtAsk: s.planEpoch };
    s.sideThreads.push(side);
    return side;
  }

  revokeConstraint(sessionId, constraint) {
    const s = this.sessions.get(sessionId);
    if (!s) throw new Error("session_not_found");
    s.constraints = s.constraints.filter((c) => c !== constraint);
    s.planEpoch += 1; // Invalidates any older plan immediately!
    return { planEpoch: s.planEpoch, remainingConstraints: [...s.constraints] };
  }

  canExecutePlan(sessionId, planEpoch) {
    const s = this.sessions.get(sessionId);
    return Boolean(s && s.planEpoch === planEpoch);
  }

  recordCostOnce(sessionId, operationId, costUsd) {
    const s = this.sessions.get(sessionId);
    if (!s) throw new Error("session_not_found");
    if (!s.costLedger.has(operationId)) {
      s.costLedger.set(operationId, Number(costUsd) || 0);
    }
    let total = 0;
    for (const v of s.costLedger.values()) total += v;
    return total;
  }

  forkSession(sessionId) {
    const orig = this.sessions.get(sessionId);
    if (!orig) throw new Error("session_not_found");
    const forked = this.createSession({ goal: orig.goal, constraints: orig.constraints });
    forked.messages = orig.messages.map((m) => ({ ...m }));
    forked.parentSessionId = orig.id;
    return forked;
  }
}

// ---------------------------------------------------------------------------
// P04-08: Per-Hunk Selective Review & Branch-Safe Git Workflow
// ---------------------------------------------------------------------------
export function buildLineHunks(baseText, candidateText) {
  const baseLines = String(baseText).replace(/\r\n/g, "\n").split("\n");
  const candLines = String(candidateText).replace(/\r\n/g, "\n").split("\n");
  const maxLen = Math.max(baseLines.length, candLines.length);
  const hunks = [];
  let i = 0;
  while (i < maxLen) {
    if (baseLines[i] === candLines[i]) {
      i++;
      continue;
    }
    const start = i;
    const oldChunk = [];
    const newChunk = [];
    while (i < maxLen && baseLines[i] !== candLines[i]) {
      if (i < baseLines.length) oldChunk.push(baseLines[i]);
      if (i < candLines.length) newChunk.push(candLines[i]);
      i++;
    }
    hunks.push({ id: `hunk-${hunks.length + 1}`, startLine: start + 1, endLine: i, oldLines: oldChunk, newLines: newChunk });
  }
  return hunks;
}

export function applySelectedHunks(baseText, candidateText, acceptedHunkIds) {
  const accepted = new Set(acceptedHunkIds);
  const baseLines = String(baseText).replace(/\r\n/g, "\n").split("\n");
  const hunks = buildLineHunks(baseText, candidateText);
  const out = [...baseLines];
  let offset = 0;
  for (const h of hunks) {
    if (!accepted.has(h.id)) continue;
    const idx = h.startLine - 1 + offset;
    out.splice(idx, h.oldLines.length, ...h.newLines);
    offset += h.newLines.length - h.oldLines.length;
  }
  let res = out.join("\n");
  if (String(baseText).includes("\r\n")) res = res.replace(/\n/g, "\r\n");
  return { hunks, acceptedIds: [...accepted], content: res };
}

export function previewSelectivePr({ repoRoot, summary, changedFiles, gate = null, checks = null }) {
  const git = captureGitState(repoRoot);
  return buildProofPrBody({
    summary,
    branch: git.branch || "HEAD",
    headSha: git.headSha,
    changedFiles,
    gate,
    checks,
  });
}
