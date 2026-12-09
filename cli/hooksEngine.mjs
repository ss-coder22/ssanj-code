// Copyright (c) 2026 Sanjai Suri (Orbzz.tech). All Rights Reserved.
// Phase 3: Interactive Permission & Lifecycle Hooks Engine (.ssanj/hooks.json & ~/.ssanj/hooks.json)
// Supports PreToolUse, PostToolUse, PreCommit, OnError with allow/deny/ask/command actions.
// Convention: shell hook exit code 0 = allow/ok; exit code 2 = hard block with stderr/stdout message.

import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { spawnSync } from "node:child_process";

export const VALID_HOOK_EVENTS = ["PreToolUse", "PostToolUse", "PreCommit", "OnError", "SessionStart"];

export const DEFAULT_HOOKS_TEMPLATE = {
  version: 1,
  permissions: {
    defaultMode: "guided", // guided | strict | autonomous
    denyPaths: [
      "**/.env",
      "**/.env.*",
      "**/*secret*",
      "**/*webhooks*",
      "**/.ssanj/hooks.json",
      "**/.ssanj/mcp.json",
      "**/.mcp.json",
      "**/.cursor/mcp.json",
      "**/.git/**",
    ],
  },
  hooks: {
    PreToolUse: [
      {
        id: "protect-migrations",
        description: "Require explicit human confirmation before editing SQL migrations",
        tool: "apply_patch",
        pathPattern: "**/migrations/**",
        action: "ask",
        message: "Editing a database migration file requires explicit approval.",
      },
      {
        id: "block-force-push",
        description: "Block destructive git push --force commands",
        tool: "run_command",
        commandPattern: "git\\s+push\\s+.*(?:--force|-f\\b)",
        action: "deny",
        message: "Blocked by SSANJ hook: force-pushing is disabled in .ssanj/hooks.json.",
      },
    ],
    PostToolUse: [
      {
        id: "log-patch-summary",
        description: "Example post-patch hook (replace command with prettier/eslint --fix if desired)",
        tool: "apply_patch",
        pathPattern: "**/*.{ts,tsx,js,mjs}",
        action: "command",
        command: "",
        enabled: false,
      },
    ],
    PreCommit: [],
    OnError: [],
  },
};

/**
 * Lightweight glob-to-RegExp matcher supporting **, *, ?, and {a,b} alternation.
 */
export function matchGlob(value, pattern) {
  if (!pattern || pattern === "*") return true;
  const normVal = String(value || "").replace(/\\/g, "/");
  let normPat = String(pattern).replace(/\\/g, "/");

  // Expand simple {ts,tsx,js} groups
  normPat = normPat.replace(/\{([^}]+)\}/g, (_, inner) => `(${inner.split(",").map((s) => s.trim()).join("|")})`);

  let reStr = "";
  for (let i = 0; i < normPat.length; i++) {
    const ch = normPat[i];
    if (ch === "*" && normPat[i + 1] === "*") {
      if (normPat[i + 2] === "/") {
        reStr += "(?:.*/)?";
        i += 2;
      } else {
        reStr += ".*";
        i += 1;
      }
    } else if (ch === "*") {
      reStr += "[^/]*";
    } else if (ch === "?") {
      reStr += "[^/]";
    } else if ("^$+?.[]\\".includes(ch)) {
      reStr += "\\" + ch;
    } else {
      reStr += ch;
    }
  }
  try {
    return new RegExp(`^${reStr}$`, "i").test(normVal);
  } catch {
    return false;
  }
}

/**
 * Checks whether a single hook rule matches the current tool invocation.
 */
function ruleMatches(rule, toolName, args = {}) {
  if (!rule || rule.enabled === false) return false;
  if (rule.tool && !matchGlob(toolName, rule.tool)) return false;

  if (rule.pathPattern) {
    const targetPath = String(args.path || args.file || args.filePath || "").replace(/\\/g, "/");
    if (!targetPath || !matchGlob(targetPath, rule.pathPattern)) return false;
  }

  if (rule.commandPattern) {
    const cmdText = String(args.cmd || args.command || "");
    try {
      if (!new RegExp(rule.commandPattern, "i").test(cmdText)) return false;
    } catch {
      return false;
    }
  }

  return true;
}

/**
 * Interactive Permission & Lifecycle Hooks Engine for SSANJ Code v3.1.
 */
export class HooksEngine {
  constructor(workspaceRoot = process.cwd(), opts = {}) {
    this.workspaceRoot = path.resolve(workspaceRoot);
    this.homeHooksPath = opts.homeHooksPath || path.join(os.homedir(), ".ssanj", "hooks.json");
    this.projectHooksPath = opts.projectHooksPath || path.join(this.workspaceRoot, ".ssanj", "hooks.json");
    this.askPermissionFn = typeof opts.askPermissionFn === "function" ? opts.askPermissionFn : null;
    this.config = { permissions: { defaultMode: "guided", denyPaths: [] }, hooks: {} };
    this.sourcesLoaded = [];
    this.reload();
  }

  reload() {
    const mergedHooks = {};
    for (const ev of VALID_HOOK_EVENTS) mergedHooks[ev] = [];
    const mergedPerms = { defaultMode: "guided", denyPaths: [] };
    this.sourcesLoaded = [];

    for (const file of [this.homeHooksPath, this.projectHooksPath]) {
      if (!fs.existsSync(file)) continue;
      try {
        const parsed = JSON.parse(fs.readFileSync(file, "utf8"));
        if (!parsed || typeof parsed !== "object") continue;
        this.sourcesLoaded.push(file);
        if (parsed.permissions && typeof parsed.permissions === "object") {
          if (parsed.permissions.defaultMode) mergedPerms.defaultMode = parsed.permissions.defaultMode;
          if (Array.isArray(parsed.permissions.denyPaths)) {
            mergedPerms.denyPaths.push(...parsed.permissions.denyPaths);
          }
        }
        if (parsed.hooks && typeof parsed.hooks === "object") {
          for (const ev of VALID_HOOK_EVENTS) {
            if (Array.isArray(parsed.hooks[ev])) {
              mergedHooks[ev].push(...parsed.hooks[ev].map((r) => ({ ...r, _source: file })));
            }
          }
        }
      } catch {}
    }

    mergedPerms.denyPaths = [...new Set(mergedPerms.denyPaths)];
    this.config = { permissions: mergedPerms, hooks: mergedHooks };
    return this.config;
  }

  initDefaultHooksFile(scope = "project") {
    const target = scope === "global" ? this.homeHooksPath : this.projectHooksPath;
    fs.mkdirSync(path.dirname(target), { recursive: true });
    if (!fs.existsSync(target)) {
      fs.writeFileSync(target, JSON.stringify(DEFAULT_HOOKS_TEMPLATE, null, 2) + "\n", "utf8");
    }
    this.reload();
    return { path: target, created: true, summary: this.listSummary() };
  }

  listSummary() {
    this.reload();
    const rules = [];
    for (const ev of VALID_HOOK_EVENTS) {
      for (const r of this.config.hooks[ev] || []) {
        rules.push({
          event: ev,
          id: r.id || "(unnamed)",
          tool: r.tool || "*",
          action: r.action || "command",
          enabled: r.enabled !== false,
          pathPattern: r.pathPattern || null,
          commandPattern: r.commandPattern || null,
          description: r.description || "",
        });
      }
    }
    return {
      sources: this.sourcesLoaded,
      defaultMode: this.config.permissions.defaultMode,
      denyPaths: this.config.permissions.denyPaths,
      ruleCount: rules.length,
      rules,
    };
  }

  _execHookCommand(rule, payload, cwd) {
    const cmd = String(rule.command || "").trim();
    if (!cmd) return { exitCode: 0, output: "", skipped: true };
    // Strip sensitive API/cloud/daemon secrets from hook subprocess environment
    const safeEnv = {};
    for (const [k, v] of Object.entries(process.env)) {
      if (/(?:API_KEY|SECRET|TOKEN|PASSWORD|PRIVATE_KEY|AWS_|AZURE_|CLOUDFLARE_|RZP_|STRIPE_)/i.test(k)) continue;
      safeEnv[k] = v;
    }
    const res = spawnSync(cmd, {
      cwd: cwd || this.workspaceRoot,
      shell: true,
      input: JSON.stringify(payload),
      encoding: "utf8",
      timeout: Math.min(30_000, Number(rule.timeoutMs) || 10_000),
      env: {
        ...safeEnv,
        SSANJ_HOOK_EVENT: String(payload.event || ""),
        SSANJ_HOOK_ID: String(rule.id || ""),
        SSANJ_TOOL_NAME: String(payload.toolName || ""),
        SSANJ_TOOL_PATH: String(payload.args?.path || ""),
      },
    });
    const out = `${res.stdout || ""}\n${res.stderr || ""}`.trim().slice(0, 1500);
    return { exitCode: res.status ?? 1, output: out, skipped: false };
  }

  /**
   * Evaluates PreToolUse permissions & hooks before executing any tool.
   * Returns `{ allowed, decision, reason, hookLogs }`.
   */
  async evaluatePreToolUse(toolName, args = {}, opts = {}) {
    this.reload();
    const hookLogs = [];
    const targetPath = String(args.path || args.file || "").replace(/\\/g, "/");

    // 1. Check global/project denyPaths for mutating file writes
    if (toolName === "apply_patch" && targetPath) {
      for (const dp of this.config.permissions.denyPaths || []) {
        if (matchGlob(targetPath, dp)) {
          return {
            allowed: false,
            decision: "deny",
            reason: `Blocked by .ssanj/hooks.json denyPaths rule '${dp}' for '${targetPath}'.`,
            hookLogs,
          };
        }
      }
    }

    // 2. Evaluate matching PreToolUse hooks in order
    const rules = this.config.hooks.PreToolUse || [];
    for (const rule of rules) {
      if (!ruleMatches(rule, toolName, args)) continue;
      const action = String(rule.action || "command").toLowerCase();

      if (action === "deny") {
        const msg = rule.message || `Blocked by PreToolUse hook '${rule.id || "policy"}'.`;
        hookLogs.push({ id: rule.id, action: "deny", message: msg });
        return { allowed: false, decision: "deny", reason: msg, hookLogs };
      }

      if (action === "allow") {
        hookLogs.push({ id: rule.id, action: "allow" });
        return { allowed: true, decision: "allow", reason: "Explicitly allowed by hook.", hookLogs };
      }

      if (action === "ask") {
        const promptMsg = rule.message || `Hook '${rule.id || toolName}' requests confirmation for ${toolName}(${targetPath || args.cmd || ""})`;
        if (opts.dryRun) {
          return { allowed: false, decision: "ask", reason: promptMsg, hookLogs };
        }
        const askFn = opts.askPermissionFn || this.askPermissionFn;
        if (typeof askFn === "function") {
          const approved = await askFn({ rule, toolName, args, message: promptMsg });
          hookLogs.push({ id: rule.id, action: "ask", approved: Boolean(approved) });
          if (!approved) {
            return { allowed: false, decision: "denied_by_user", reason: `User declined: ${promptMsg}`, hookLogs };
          }
        } else {
          // Non-interactive daemon/worker safe default: block until human approves
          return { allowed: false, decision: "ask_required", reason: promptMsg, hookLogs };
        }
      }

      if (action === "command") {
        if (opts.dryRun) {
          hookLogs.push({ id: rule.id, action: "command", dryRun: true, command: rule.command });
          continue;
        }
        const execRes = this._execHookCommand(
          rule,
          { event: "PreToolUse", toolName, args, workspaceRoot: this.workspaceRoot },
          opts.cwd || this.workspaceRoot,
        );
        hookLogs.push({ id: rule.id, action: "command", exitCode: execRes.exitCode, output: execRes.output });
        if (execRes.exitCode === 2) {
          return {
            allowed: false,
            decision: "blocked_by_hook_command",
            reason: execRes.output || rule.message || `PreToolUse hook '${rule.id}' blocked execution (exit 2).`,
            hookLogs,
          };
        }
      }
    }

    return { allowed: true, decision: "allow", reason: "ok", hookLogs };
  }

  /**
   * Executes matching PostToolUse hooks after a tool finishes (e.g., auto-formatter, linter, notifier).
   */
  runPostToolUse(toolName, args = {}, toolResult = {}, opts = {}) {
    this.reload();
    const hookLogs = [];
    const rules = this.config.hooks.PostToolUse || [];
    for (const rule of rules) {
      if (!ruleMatches(rule, toolName, args)) continue;
      if (String(rule.action || "command").toLowerCase() !== "command" || !rule.command) continue;
      const execRes = this._execHookCommand(
        rule,
        { event: "PostToolUse", toolName, args, result: { ok: toolResult.ok, summary: toolResult.summary } },
        opts.cwd || this.workspaceRoot,
      );
      hookLogs.push({
        id: rule.id || "post-hook",
        exitCode: execRes.exitCode,
        output: execRes.output,
      });
    }
    return { ran: hookLogs.length, hookLogs };
  }
}
