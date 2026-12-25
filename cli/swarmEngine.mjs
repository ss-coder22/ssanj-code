// Copyright (c) 2026 Sanjai Suri (Orbzz.tech). All Rights Reserved.
// Parallel Subagent Swarm Orchestrator for SSANJ Code v3.0
// Runs N isolated worker subagents concurrently (read-only research OR isolated shadow Git worktrees),
// with automatic context compaction, AST Gate, LSP verification, conflict detection, and checkpoint persistence.

import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { spawnSync } from "node:child_process";
import { globFiles, grepText } from "./fsSearch.mjs";
import { analyzeJsTsAst, analyzeShellCommandAst } from "./astGate.mjs";
import { compactConversation, getCheckpointsDir, getContextBudget } from "./contextCompactor.mjs";
import { buildCoreToolSchemas, buildMcpToolSchemas, normalizeToolDispatch, parseXmlToolCalls } from "./toolCalling.mjs";
import { DEFAULT_PROTECTED_GLOBS, executeSandboxedCommand, guardProtectedWrite } from "./sandboxBridge.mjs";

/**
 * Splits a high-level goal or pipe-separated list into parallel worker task slices.
 */
export function planSwarmTasks(input, maxLanes = 4) {
  const raw = String(input || "").trim();
  if (!raw) return [];

  // Explicit pipe-delimited slices: "/swarm task1 | task2 | task3"
  if (raw.includes("|")) {
    return raw
      .split("|")
      .map((s) => s.trim())
      .filter(Boolean)
      .slice(0, maxLanes)
      .map((task, idx) => ({
        laneId: `lane-${idx + 1}`,
        role: inferLaneRole(task),
        mode: /\b(audit|inspect|research|map|find|analyze|review)\b/i.test(task) ? "research" : "code",
        task,
      }));
  }

  // Auto-decompose a single large multi-file goal into parallel specialized slices
  return [
    {
      laneId: "lane-1",
      role: "architect",
      mode: "research",
      task: `Map all impacted files, symbols, exports, and dependencies for: ${raw}`,
    },
    {
      laneId: "lane-2",
      role: "dev",
      mode: "code",
      task: `Implement the core code changes with strict type safety and AST/LSP cleanliness for: ${raw}`,
    },
    {
      laneId: "lane-3",
      role: "qa",
      mode: "code",
      task: `Add or update targeted automated tests and edge-case verifications for: ${raw}`,
    },
  ].slice(0, maxLanes);
}

function inferLaneRole(task) {
  if (/\b(test|qa|e2e|spec|verify)\b/i.test(task)) return "qa";
  if (/\b(sec|auth|audit|vuln|xss|sql|csrf)\b/i.test(task)) return "security";
  if (/\b(ci|docker|deploy|wrangler|infra|build)\b/i.test(task)) return "devops";
  if (/\b(doc|readme|spec|plan|map|research)\b/i.test(task)) return "architect";
  return "dev";
}

/**
 * Detects overlapping file modifications across parallel shadow worktree lanes before merging.
 */
export function detectSwarmConflicts(laneResults) {
  const fileToLanes = new Map();
  for (const lane of laneResults) {
    for (const file of lane.changedFiles || []) {
      const p = typeof file === "string" ? file : file.path;
      if (!p) continue;
      if (!fileToLanes.has(p)) fileToLanes.set(p, []);
      fileToLanes.get(p).push(lane.laneId);
    }
  }
  const conflicts = [];
  for (const [filePath, lanes] of fileToLanes.entries()) {
    if (lanes.length > 1) {
      conflicts.push({ path: filePath, lanes });
    }
  }
  return conflicts;
}

/**
 * Extracts a single <ssanj_tool>{...}</ssanj_tool> tag from model output.
 */
function parseToolCall(text) {
  const m = String(text || "").match(/<ssanj_tool>\s*(\{[\s\S]*?\})\s*<\/ssanj_tool>/);
  if (!m) return null;
  try {
    const parsed = JSON.parse(m[1]);
    if (parsed && typeof parsed.tool === "string") {
      return { tool: parsed.tool, args: parsed.args && typeof parsed.args === "object" ? parsed.args : {} };
    }
  } catch {}
  return null;
}

/**
 * Minimal fuzzy search-and-replace patcher for swarm worker lanes.
 */
function fuzzyPatch(originalContent, oldText, newText) {
  const orig = String(originalContent || "").replace(/\r\n/g, "\n");
  const oldNorm = String(oldText || "").replace(/\r\n/g, "\n");
  const newNorm = String(newText || "").replace(/\r\n/g, "\n");
  if (!oldNorm) return { ok: true, mode: "full_write", nextContent: newNorm };
  if (orig.includes(oldNorm)) return { ok: true, mode: "exact", nextContent: orig.replace(oldNorm, () => newNorm) };

  const origLines = orig.split("\n");
  const oldLines = oldNorm.split("\n").map((l) => l.trim());
  for (let i = 0; i <= origLines.length - oldLines.length; i++) {
    let ok = true;
    for (let j = 0; j < oldLines.length; j++) {
      if (origLines[i + j].trim() !== oldLines[j]) {
        ok = false;
        break;
      }
    }
    if (ok) {
      const indent = (origLines[i].match(/^(\s*)/) || ["", ""])[1];
      const repl = newNorm.split("\n").map((l, idx) => (idx === 0 && !/^\s/.test(l) && indent ? `${indent}${l}` : l));
      return {
        ok: true,
        mode: "fuzzy",
        nextContent: [...origLines.slice(0, i), ...repl, ...origLines.slice(i + oldLines.length)].join("\n"),
      };
    }
  }
  return { ok: false, error: "Search hunk not found in file." };
}

/**
 * Parallel Subagent Swarm Orchestrator.
 */
export class SwarmOrchestrator {
  constructor({
    workspaceRoot,
    txEngine,
    lspManager,
    mcpManager = null,
    semanticIndex = null,
    hooksEngine = null,
    completeModelFn = null,
    onEvent = null,
    unlockProtected = false,
    protectedGlobs = DEFAULT_PROTECTED_GLOBS,
    proofWriter = null,
    requireStrictSandbox = false,
    allowHosts = [],
  }) {
    this.workspaceRoot = path.resolve(workspaceRoot);
    this.txEngine = txEngine;
    this.lspManager = lspManager;
    this.mcpManager = mcpManager;
    this.semanticIndex = semanticIndex;
    this.hooksEngine = hooksEngine;
    this.completeModelFn = completeModelFn;
    this.onEvent = typeof onEvent === "function" ? onEvent : () => {};
    this.unlockProtected = Boolean(unlockProtected);
    this.protectedGlobs = Array.isArray(protectedGlobs) && protectedGlobs.length > 0 ? protectedGlobs : DEFAULT_PROTECTED_GLOBS;
    this.proofWriter = proofWriter;
    this.requireStrictSandbox = Boolean(requireStrictSandbox);
    this.allowHosts = Array.isArray(allowHosts) ? allowHosts : [];
    this.runs = new Map();
  }

  async _execWorkerTool(toolName, args, { baseRoot, txId, readOnly }) {
    const started = Date.now();
    const dispatched = normalizeToolDispatch({ name: toolName, args });
    toolName = dispatched.toolName;
    args = dispatched.args;

    if (this.hooksEngine) {
      const pre = await this.hooksEngine.evaluatePreToolUse(toolName, args, { cwd: baseRoot });
      if (!pre.allowed) {
        return { ok: false, summary: `${toolName} BLOCKED BY HOOK (${pre.decision})`, output: pre.reason };
      }
    }

    const finalize = (res) => {
      if (this.hooksEngine && res.ok) {
        this.hooksEngine.runPostToolUse(toolName, args, res, { cwd: baseRoot });
      }
      return res;
    };

    if (toolName === "symbol_search") {
      if (!this.semanticIndex) {
        return finalize({ ok: false, summary: "symbol_search unavailable", output: "Semantic index not initialized." });
      }
      const mode = String(args.mode || "search").toLowerCase();
      if (mode === "callers") {
        const res = this.semanticIndex.findCallers(args.query, args.limit || 20);
        return finalize({
          ok: true,
          summary: `symbol_search[callers] "${args.query}" (${res.callerCount} hits · ${res.durationMs}ms)`,
          output: res.callers.map((c) => `${c.file}:${c.line} (${c.caller}) → ${c.snippet}`).join("\n") || "(no callers found)",
        });
      }
      if (mode === "outline") {
        const res = this.semanticIndex.outline(args.query);
        return finalize({
          ok: true,
          summary: `symbol_search[outline] ${args.query} (${res.symbols.length} symbols)`,
          output: res.symbols.map((s) => `L${s.line} [${s.kind}] ${s.name}`).join("\n") || "(no symbols)",
        });
      }
      const res = this.semanticIndex.search(args.query, args.limit || 12);
      return finalize({
        ok: true,
        summary: `symbol_search "${args.query}" (${res.results.length} hits · ${res.durationMs}ms)`,
        output: res.results.map((r) => `${r.file}:${r.line} [${r.kind}] ${r.name} (callers=${r.callersCount}, score=${r.score})`).join("\n") || "(no matches)",
      });
    }

    if (toolName === "glob") {
      const pattern = String(args.pattern || "*").trim();
      const g = globFiles(baseRoot, pattern, { limit: 80 });
      return { ok: true, summary: `glob[${g.engine}] ${pattern} (${Date.now() - started}ms)`, output: g.output };
    }

    if (toolName === "read_file") {
      const rel = String(args.path || "").replace(/\\/g, "/").replace(/^\/+/, "");
      const abs = path.resolve(baseRoot, rel);
      const inRoot = abs === baseRoot || abs.startsWith(baseRoot + path.sep);
      if (!inRoot || rel.includes("..") || !fs.existsSync(abs) || !fs.statSync(abs).isFile()) {
        return { ok: false, summary: `read_file ${rel} (not found or blocked)`, output: `File not found or outside root: ${rel}` };
      }
      const lines = fs.readFileSync(abs, "utf8").replace(/\r\n/g, "\n").split("\n");
      const start = Math.max(1, Number(args.startLine) || 1);
      const end = Math.min(lines.length, Number(args.endLine) || start + 140);
      const slice = lines.slice(start - 1, end).map((l, i) => `${start + i} | ${l}`).join("\n");
      return { ok: true, summary: `read_file ${rel} L${start}-${end}`, output: slice.slice(0, 7500) };
    }

    if (toolName === "grep") {
      const q = String(args.query || args.pattern || args.regex || args.text || "").trim();
      if (!q) {
        return { ok: false, summary: "grep · missing query", output: "Missing required 'query' parameter for grep." };
      }
      const g = grepText(baseRoot, q, { maxPerFile: 30, maxTotal: 80, maxChars: 4500 });
      return { ok: true, summary: `grep[${g.engine}] "${q}"`, output: g.output };
    }

    if (toolName === "mcp_call") {
      if (!this.mcpManager) return { ok: false, summary: "mcp_call unavailable", output: "MCP manager not configured." };
      try {
        const res = await this.mcpManager.callTool(args.server, args.tool, args.arguments || {});
        return {
          ok: res.ok,
          summary: `mcp__${res.server}__${res.tool} (${Date.now() - started}ms)`,
          output: res.text.slice(0, 6000),
        };
      } catch (err) {
        return { ok: false, summary: `mcp_call error`, output: err instanceof Error ? err.message : String(err) };
      }
    }

    if (readOnly) {
      return {
        ok: false,
        summary: `${toolName} blocked (read-only research worker)`,
        output: "This subagent runs in read-only research mode and cannot modify files or execute mutating commands.",
      };
    }

    if (toolName === "apply_patch") {
      const rawPath = String(args.path || "").replace(/\\/g, "/").trim();
      const rootAbs = path.resolve(baseRoot);
      const abs = path.isAbsolute(rawPath) ? path.resolve(rawPath) : path.resolve(rootAbs, rawPath);
      const inRoot = abs !== rootAbs && abs.startsWith(rootAbs + path.sep);
      if (!rawPath || !inRoot) {
        return { ok: false, summary: `apply_patch ${rawPath} blocked`, output: `Path escapes workspace root: ${rawPath}` };
      }
      const rel = path.relative(rootAbs, abs).replace(/\\/g, "/");
      const guard = guardProtectedWrite({
        baseRoot,
        relPath: rel,
        unlockProtected: this.unlockProtected,
        protectedGlobs: this.protectedGlobs,
        proofWriter: this.proofWriter,
        workspaceRoot: this.workspaceRoot,
      });
      if (!guard.allowed) {
        return { ok: false, summary: `apply_patch ${rel} BLOCKED (PROTECTED PATH)`, output: guard.error };
      }
      const current = fs.existsSync(abs) ? fs.readFileSync(abs, "utf8") : "";
      const patched = fuzzyPatch(current, args.oldText ?? "", args.newText ?? "");
      if (!patched.ok) return { ok: false, summary: `apply_patch ${rel} failed`, output: patched.error };
      if (/\.(?:ts|tsx|js|jsx|mjs|cjs)$/i.test(rel)) {
        const ast = analyzeJsTsAst(patched.nextContent, rel);
        if (!ast.allowed) {
          return {
            ok: false,
            summary: `apply_patch ${rel} BLOCKED BY AST GATE`,
            output: ast.violations.map((v) => `${v.rule}@L${v.line}: ${v.message}`).join("\n"),
          };
        }
      }
      if (txId) {
        this.txEngine.txWriteShadowFile(txId, rel, patched.nextContent);
      } else {
        fs.mkdirSync(path.dirname(abs), { recursive: true });
        fs.writeFileSync(abs, patched.nextContent, "utf8");
      }
      if (this.semanticIndex) {
        this.semanticIndex.updateFile(rel, patched.nextContent);
      }
      const diag = this.lspManager ? await this.lspManager.diagnostics(abs, baseRoot) : { errorCount: 0, diagnostics: [] };
      const diagMsg = diag.errorCount === 0 ? "LSP 0 errors" : `LSP ${diag.errorCount} error(s)`;
      const resObj = { ok: diag.errorCount === 0, summary: `apply_patch ${rel} [${patched.mode}] · ${diagMsg}`, output: `Patched ${rel}. ${diagMsg}` };
      if (this.hooksEngine && resObj.ok) this.hooksEngine.runPostToolUse(toolName, args, resObj, { cwd: baseRoot });
      return resObj;
    }

    if (toolName === "run_command") {
      const cmd = String(args.cmd || args.command || "").trim();
      const astSh = analyzeShellCommandAst(cmd);
      if (!astSh.allowed) {
        return { ok: false, summary: "run_command BLOCKED BY AST GATE", output: astSh.violations.map((v) => v.message).join("; ") };
      }
      const sbx = await executeSandboxedCommand({
        worktreePath: baseRoot,
        command: cmd,
        allowHosts: this.allowHosts,
        timeoutMs: 25000,
        requireStrict: this.requireStrictSandbox,
        maxChars: 4000,
      });
      if (this.proofWriter && Array.isArray(sbx.egressLog) && sbx.egressLog.length > 0) {
        this.proofWriter.recordEgressEntries(sbx.egressLog);
      }
      return {
        ok: sbx.ok,
        summary: `run_command [${sbx.modeLabel}] exit=${sbx.exitCode}`,
        output: sbx.output || sbx.error || `(exit ${sbx.exitCode})`,
      };
    }

    return { ok: false, summary: `unknown tool ${toolName}`, output: `Unsupported tool '${toolName}'.` };
  }

  async _runSingleLane(swarmId, slice, opts) {
    const started = Date.now();
    const readOnly = slice.mode === "research";
    let txId = null;
    let baseRoot = this.workspaceRoot;

    if (!readOnly && this.txEngine) {
      const tx = this.txEngine.txBegin({
        taskSlug: `${swarmId.slice(-6)}-${slice.laneId}`,
        role: slice.role || "dev",
        mode: "swarm",
      });
      txId = tx.txId;
      baseRoot = tx.worktreePath;
    }

    this.onEvent({ type: "lane_started", swarmId, laneId: slice.laneId, role: slice.role, mode: slice.mode, txId, task: slice.task });

    const stepsLog = [];
    let finalSummary = "";
    let status = "COMPLETED";
    const messages = [];
    const maxSteps = Math.max(1, Math.min(20, Number(opts.maxStepsPerWorker) || 8));

    const mcpBlock = this.mcpManager ? this.mcpManager.buildAgentToolPromptBlock() : "";
    const systemPrompt =
      `You are SSANJ Swarm Worker '${slice.laneId}' (role=${slice.role}, mode=${slice.mode}). ` +
      `Focus strictly on your assigned slice. Emit ONE XML tool call per turn if needed:\n` +
      `<ssanj_tool>{"tool":"glob","args":{"pattern":"**/*.ts"}}</ssanj_tool>\n` +
      `<ssanj_tool>{"tool":"read_file","args":{"path":"...","startLine":1,"endLine":120}}</ssanj_tool>\n` +
      `<ssanj_tool>{"tool":"grep","args":{"query":"..."}}</ssanj_tool>\n` +
      (readOnly
        ? ""
        : `<ssanj_tool>{"tool":"apply_patch","args":{"path":"...","oldText":"...","newText":"..."}}</ssanj_tool>\n` +
          `<ssanj_tool>{"tool":"run_command","args":{"cmd":"..."}}</ssanj_tool>\n`) +
      mcpBlock +
      `\nWhen finished, reply concisely without a tool tag.`;

    let nextPrompt = `Assigned Slice (${slice.laneId}): ${slice.task}`;
    let repeatErrors = 0;
    let lastErrSig = "";

    // If no model callback is wired (e.g., deterministic dry/self-test mode), perform fast deterministic lane scan
    if (typeof this.completeModelFn !== "function") {
      const scan = await this._execWorkerTool("glob", { pattern: "*.json" }, { baseRoot, txId, readOnly: true });
      stepsLog.push({ step: 1, tool: "glob", ok: scan.ok, summary: scan.summary });
      finalSummary = `Lane ${slice.laneId} (${slice.role}/${slice.mode}) ready in ${txId || "read-only"} · scanned workspace (${scan.output.split("\n").length} manifests).`;
    } else {
      try {
        for (let step = 1; step <= maxSteps; step++) {
          // Automatic long-horizon context compaction inside each worker!
          const budget = getContextBudget(messages);
          if (budget.shouldCompact) {
            const comp = await compactConversation(messages, {
              sessionId: `${swarmId}_${slice.laneId}`,
              keepRecent: 6,
            });
            messages.length = 0;
            messages.push(...comp.messages);
            this.onEvent({ type: "lane_compacted", swarmId, laneId: slice.laneId, savedTokens: comp.savedTokens });
          }

          messages.push({ role: "user", content: nextPrompt });
          const workerTools = [
            ...buildCoreToolSchemas({ readOnly }),
            ...buildMcpToolSchemas(this.mcpManager),
          ];
          const modelOut = await this.completeModelFn({
            systemPrompt,
            messages,
            tools: workerTools,
            laneId: slice.laneId,
            role: slice.role,
          });
          const replyText = typeof modelOut === "string" ? modelOut : String(modelOut?.text || "");
          const nativeCalls = typeof modelOut === "object" && Array.isArray(modelOut?.toolCalls) ? modelOut.toolCalls : [];
          messages.push({ role: "assistant", content: replyText });

          const calls = nativeCalls.length > 0 ? nativeCalls : parseXmlToolCalls(replyText);
          const legacySingle = calls.length === 0 ? parseToolCall(replyText) : null;
          const activeCalls = calls.length > 0 ? calls : legacySingle ? [{ name: legacySingle.tool, args: legacySingle.args }] : [];

          if (activeCalls.length === 0) {
            finalSummary = replyText.trim();
            if (txId) {
              this.txEngine.txCheckpoint({ txId, stepNumber: step, label: "worker_converged" });
            }
            break;
          }

          const outputs = [];
          let hitDoomLoop = false;
          for (const call of activeCalls) {
            const res = await this._execWorkerTool(call.name, call.args, { baseRoot, txId, readOnly });
            stepsLog.push({ step, tool: call.name, ok: res.ok, summary: res.summary });
            this.onEvent({ type: "lane_step", swarmId, laneId: slice.laneId, step, tool: call.name, ok: res.ok, summary: res.summary });
            outputs.push(`[Tool Output for ${call.name} (step ${step}/${maxSteps})]\n${res.output}`);

            if (res.ok) {
              repeatErrors = 0;
              if (txId) {
                this.txEngine.txCheckpoint({ txId, stepNumber: step, label: `${call.name}_ok` });
              }
            } else {
              const sig = `${call.name}:${res.output.slice(0, 80)}`;
              repeatErrors = sig === lastErrSig ? repeatErrors + 1 : 1;
              lastErrSig = sig;
              if (repeatErrors >= 2) {
                status = "PAUSED_DOOM_LOOP";
                finalSummary = `Paused by Doom-Loop breaker on ${call.name}: ${res.output.slice(0, 160)}`;
                hitDoomLoop = true;
                break;
              }
            }
          }
          if (hitDoomLoop) break;
          nextPrompt = outputs.join("\n\n");
        }
      } catch (err) {
        status = "ERROR";
        finalSummary = err instanceof Error ? err.message : String(err);
      }
    }

    let changedFiles = [];
    let diff = "";
    if (txId && this.txEngine) {
      try {
        const d = this.txEngine.txDiff({ txId });
        changedFiles = d.changedFiles || [];
        diff = d.diff || "";
      } catch {}
    }

    const laneResult = {
      laneId: slice.laneId,
      role: slice.role,
      mode: slice.mode,
      task: slice.task,
      txId,
      status,
      durationMs: Date.now() - started,
      steps: stepsLog,
      changedFiles,
      diffPreview: diff.slice(0, 3000),
      summary: finalSummary || `Completed ${stepsLog.length} step(s).`,
    };
    this.onEvent({ type: "lane_done", swarmId, ...laneResult });
    return laneResult;
  }

  /**
   * Executes a full parallel Swarm wave with bounded concurrency, conflict detection,
   * and persistent checkpointing.
   */
  async runSwarm({ goal, tasks = null, maxConcurrency = 4, maxStepsPerWorker = 8, autoRollbackEmpty = true }) {
    const swarmId = `swarm_${Date.now().toString(36)}_${crypto.randomBytes(3).toString("hex")}`;
    const slices = Array.isArray(tasks) && tasks.length > 0
      ? tasks.slice(0, 6).map((t, idx) =>
          typeof t === "string"
            ? { laneId: `lane-${idx + 1}`, role: inferLaneRole(t), mode: /\b(audit|inspect|research|map|find|analyze)\b/i.test(t) ? "research" : "code", task: t }
            : { laneId: t.laneId || `lane-${idx + 1}`, role: t.role || "dev", mode: t.mode || "code", task: t.task },
        )
      : planSwarmTasks(goal, maxConcurrency);

    if (slices.length === 0) {
      throw new Error("Swarm requires a goal or at least one task slice.");
    }

    const startedAt = new Date().toISOString();
    const record = {
      swarmId,
      goal: goal || slices.map((s) => s.task).join(" | "),
      status: "RUNNING",
      startedAt,
      finishedAt: null,
      lanes: [],
      conflicts: [],
      checkpointPath: null,
    };
    this.runs.set(swarmId, record);

    // Bounded concurrency worker pool
    const results = new Array(slices.length);
    let cursor = 0;
    const workerCount = Math.min(Math.max(1, maxConcurrency), slices.length);

    const workers = Array.from({ length: workerCount }, async () => {
      while (cursor < slices.length) {
        const idx = cursor++;
        results[idx] = await this._runSingleLane(swarmId, slices[idx], { maxStepsPerWorker });
      }
    });
    await Promise.all(workers);

    // Optional cleanup of shadow worktrees that made 0 edits so disk stays clean
    if (autoRollbackEmpty && this.txEngine) {
      for (const r of results) {
        if (r.txId && r.changedFiles.length === 0) {
          try {
            this.txEngine.txRollback({ txId: r.txId, reason: "swarm_no_edits_cleanup" });
            r.txId = null;
          } catch {}
        }
      }
    }

    const conflicts = detectSwarmConflicts(results);
    record.lanes = results;
    record.conflicts = conflicts;
    record.status = conflicts.length > 0 ? "COMPLETED_WITH_CONFLICTS" : "COMPLETED";
    record.finishedAt = new Date().toISOString();

    try {
      const cpPath = path.join(getCheckpointsDir(), `${swarmId}.json`);
      fs.writeFileSync(cpPath, JSON.stringify(record, null, 2), "utf8");
      record.checkpointPath = cpPath;
    } catch {}

    return record;
  }

  getRun(swarmId) {
    return this.runs.get(swarmId) || null;
  }

  listRuns() {
    return [...this.runs.values()].map((r) => ({
      swarmId: r.swarmId,
      goal: r.goal,
      status: r.status,
      startedAt: r.startedAt,
      finishedAt: r.finishedAt,
      laneCount: r.lanes.length,
      conflictCount: r.conflicts.length,
    }));
  }

  rollbackSwarm(swarmId) {
    const run = this.runs.get(swarmId);
    if (!run) return { swarmId, rolledBack: [] };
    const rolledBack = [];
    for (const lane of run.lanes) {
      if (lane.txId && this.txEngine) {
        try {
          this.txEngine.txRollback({ txId: lane.txId, reason: "swarm_user_rollback" });
          rolledBack.push(lane.txId);
          lane.txId = null;
        } catch {}
      }
    }
    run.status = "ROLLED_BACK";
    return { swarmId, rolledBack };
  }
}
