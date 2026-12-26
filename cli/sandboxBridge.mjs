// Copyright (c) 2026 Sanjai Suri. All Rights Reserved.
// OS Sandbox Bridge & Protected Paths Guard for SSANJ Code v3.5.0.
// Dynamically bridges @ssanj/sandbox (packages/ssanj-sandbox/src/index.mjs)
// while preserving Track A's 60s timeout, head+tail output truncation,
// shadow node_modules symlink checks, and fail-closed strict mode semantics.

import fs from "node:fs";
import path from "node:path";
import { spawnSync } from "node:child_process";
import { appendAuditEntry } from "./txRuntime.mjs";

export const DEFAULT_COMMAND_TIMEOUT_MS = 60_000;

export const DEFAULT_PROTECTED_GLOBS = Object.freeze([
  "tests/**",
  "test/**",
  "__tests__/**",
  "**/*.test.*",
  "**/*.spec.*",
  ".github/workflows/**",
  ".gitlab-ci.yml",
  "ssanj.policy.yaml",
  ".ssanj/policy.json",
]);

let cachedSandboxPkg = null;

/**
 * Dynamically imports @ssanj/sandbox from the workspace monorepo package.
 */
export async function loadSandboxPackage() {
  if (cachedSandboxPkg) return cachedSandboxPkg;
  try {
    const mod = await import("../packages/ssanj-sandbox/src/index.mjs");
    if (typeof mod?.runSandboxedCommand !== "function" || typeof mod?.probeSandboxCapabilities !== "function") {
      throw new Error("@ssanj/sandbox package is missing expected exports (runSandboxedCommand, probeSandboxCapabilities).");
    }
    cachedSandboxPkg = mod;
    return cachedSandboxPkg;
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    throw new Error(`Failed to load @ssanj/sandbox from ../packages/ssanj-sandbox/src/index.mjs: ${msg}`);
  }
}

/**
 * Preserves Track A's head + tail truncation (head 1,000 + tail ~3,460/3,500 chars).
 */
export function formatCommandOutput(stdout, stderr, maxChars = 4500) {
  const combined = `${stdout || ""}\n${stderr || ""}`.trim();
  if (combined.length <= maxChars) return combined;
  const headLen = 1000;
  const tailLen = Math.max(0, maxChars - headLen - 40);
  return `${combined.slice(0, headLen)}\n...[truncated ${combined.length - headLen - tailLen} chars]...\n${combined.slice(-tailLen)}`;
}

/**
 * Formats an honest sandbox mode label without claiming isolation that is unavailable.
 */
export function formatSandboxModeLabel(info = {}) {
  const mode = info?.mode === "strict" ? "strict" : "degraded";
  if (mode !== "strict") {
    return "degraded (worktree+proxy)";
  }
  const platform = String(info?.platform || process.platform).toLowerCase();
  const backend = String(info?.backend || "").toLowerCase();
  if (platform === "darwin" || backend === "seatbelt" || info?.seatbeltAvailable === true) {
    return "strict (macos-seatbelt)";
  }
  if (
    platform === "linux" ||
    backend === "bwrap" ||
    backend.includes("unshare") ||
    info?.unshareAvailable === true ||
    info?.bwrapAvailable === true
  ) {
    return "strict (linux-unshare)";
  }
  return "degraded (worktree+proxy)";
}

/**
 * Ensures the shadow worktree has a node_modules symlink mirroring workspaceRoot
 * and registers node_modules in <git-common-dir>/info/exclude so git status/diff stay clean.
 */
export function ensureShadowNodeModulesSymlink(workspaceRoot, worktreePath) {
  if (!workspaceRoot || !worktreePath) return { linked: false, reason: "missing_path" };
  const rootAbs = path.resolve(workspaceRoot);
  const wtAbs = path.resolve(worktreePath);
  if (rootAbs === wtAbs) return { linked: false, reason: "same_directory" };

  const srcNm = path.join(rootAbs, "node_modules");
  const dstNm = path.join(wtAbs, "node_modules");
  if (!fs.existsSync(srcNm)) return { linked: false, reason: "no_source_node_modules" };

  try {
    const stat = fs.lstatSync(dstNm);
    if (stat.isSymbolicLink() || stat.isDirectory()) {
      return { linked: true, alreadyPresent: true, target: srcNm };
    }
  } catch {
    // Destination does not exist; proceed to symlink.
  }

  try {
    const commonDirRes = spawnSync("git", ["rev-parse", "--git-common-dir"], {
      cwd: rootAbs,
      encoding: "utf8",
      timeout: 3000,
      stdio: ["ignore", "pipe", "pipe"],
    });
    if (commonDirRes.status === 0) {
      const rawCommon = String(commonDirRes.stdout || "").trim();
      if (rawCommon) {
        const commonDir = path.resolve(rootAbs, rawCommon);
        const exclPath = path.join(commonDir, "info", "exclude");
        fs.mkdirSync(path.dirname(exclPath), { recursive: true });
        const cur = fs.existsSync(exclPath) ? fs.readFileSync(exclPath, "utf8") : "";
        if (!/(?:^|\r?\n)node_modules(?:\/|\r?\n|$)/.test(cur)) {
          fs.appendFileSync(exclPath, "\nnode_modules\n", "utf8");
        }
      }
    }
    fs.symlinkSync(srcNm, dstNm, "dir");
    return { linked: true, alreadyPresent: false, target: srcNm };
  } catch (err) {
    return { linked: false, reason: err instanceof Error ? err.message : String(err) };
  }
}

/**
 * Queries current host sandbox capabilities and returns honest mode metadata.
 */
export async function getSandboxStatus({ sandboxLoader = loadSandboxPackage, probeFn = null } = {}) {
  try {
    const caps = typeof probeFn === "function"
      ? await probeFn()
      : (await sandboxLoader()).probeSandboxCapabilities();
    const mode = caps?.mode === "strict" ? "strict" : "degraded";
    return {
      ok: true,
      mode,
      modeLabel: formatSandboxModeLabel(caps),
      platform: caps?.platform || process.platform,
      caps,
    };
  } catch (err) {
    return {
      ok: false,
      mode: "degraded",
      modeLabel: "degraded (worktree+proxy)",
      platform: process.platform,
      caps: null,
      error: err instanceof Error ? err.message : String(err),
    };
  }
}

/**
 * Executes a shell command (or argv command) through @ssanj/sandbox with fail-closed
 * requireStrict enforcement, 60s default timeout, and head+tail output formatting.
 */
export async function executeSandboxedCommand({
  worktreePath,
  command,
  args = null,
  allowHosts = [],
  timeoutMs = DEFAULT_COMMAND_TIMEOUT_MS,
  envAllow = {},
  requireStrict = false,
  blockByAstGate = true,
  maxChars = 4500,
  sandboxLoader = loadSandboxPackage,
  probeFn = null,
} = {}) {
  const started = Date.now();
  const cmdStr = String(command || "").trim();
  if (!cmdStr) {
    return {
      ok: false,
      exitCode: 2,
      stdout: "",
      stderr: "Empty command.",
      output: "Empty command.",
      error: "Empty command.",
      mode: "degraded",
      modeLabel: "degraded (worktree+proxy)",
      backend: "invalid-command",
      envStripped: true,
      egressLog: [],
      durationMs: 0,
      timedOut: false,
    };
  }

  let sbx;
  try {
    sbx = typeof sandboxLoader === "function" ? await sandboxLoader() : null;
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    return {
      ok: false,
      exitCode: 2,
      stdout: "",
      stderr: msg,
      output: msg,
      error: msg,
      mode: "degraded",
      modeLabel: "degraded (worktree+proxy)",
      backend: "sandbox-unavailable",
      envStripped: false,
      egressLog: [],
      durationMs: Date.now() - started,
      timedOut: false,
    };
  }

  let caps;
  try {
    caps = typeof probeFn === "function"
      ? await probeFn()
      : sbx.probeSandboxCapabilities();
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    caps = { platform: process.platform, mode: "degraded", notes: [msg] };
  }

  const preMode = caps?.mode === "strict" ? "strict" : "degraded";
  const preModeLabel = formatSandboxModeLabel(caps);

  if (requireStrict && preMode !== "strict") {
    const notes = Array.isArray(caps?.notes) && caps.notes.length > 0 ? ` (${caps.notes.join(" ")})` : "";
    const msg = `Strict sandbox mode required (--require-strict-sandbox), but host mode is ${preModeLabel}${notes}. Refusing to downgrade.`;
    return {
      ok: false,
      exitCode: 2,
      stdout: "",
      stderr: msg,
      output: msg,
      error: msg,
      mode: preMode,
      modeLabel: preModeLabel,
      backend: "rejected-non-strict",
      envStripped: true,
      egressLog: [],
      durationMs: Date.now() - started,
      timedOut: false,
    };
  }

  if (!sbx || typeof sbx.runSandboxedCommand !== "function") {
    const msg = "Sandbox package does not export runSandboxedCommand().";
    return {
      ok: false,
      exitCode: 2,
      stdout: "",
      stderr: msg,
      output: msg,
      error: msg,
      mode: preMode,
      modeLabel: preModeLabel,
      backend: "sandbox-unavailable",
      envStripped: false,
      egressLog: [],
      durationMs: Date.now() - started,
      timedOut: false,
    };
  }

  const hasExplicitArgs = Array.isArray(args) && args.length > 0;
  const execBin = hasExplicitArgs
    ? cmdStr
    : process.platform === "win32"
      ? (process.env.ComSpec || "cmd.exe")
      : "/bin/sh";
  const execArgs = hasExplicitArgs
    ? args
    : process.platform === "win32"
      ? ["/d", "/s", "/c", cmdStr]
      : ["-c", cmdStr];

  const effectiveTimeout = Number(timeoutMs) > 0 ? Number(timeoutMs) : DEFAULT_COMMAND_TIMEOUT_MS;
  const res = await sbx.runSandboxedCommand({
    worktreePath: worktreePath || process.cwd(),
    command: execBin,
    args: execArgs,
    allowHosts: Array.isArray(allowHosts) ? allowHosts : [],
    timeoutMs: effectiveTimeout,
    envAllow: envAllow && typeof envAllow === "object" ? envAllow : {},
    requireStrict: Boolean(requireStrict),
    blockByAstGate: blockByAstGate !== false,
  });

  const finalMode = res.mode === "strict" ? "strict" : "degraded";
  const finalModeLabel = formatSandboxModeLabel({
    ...caps,
    mode: finalMode,
    backend: res.backend,
    platform: caps?.platform || process.platform,
  });

  if (requireStrict && (res.backend === "rejected-non-strict" || finalMode !== "strict")) {
    const msg = res.stderr || `Strict sandbox mode required, but execution fell back to ${finalModeLabel}. Refusing to proceed.`;
    return {
      ok: false,
      exitCode: 2,
      stdout: res.stdout || "",
      stderr: msg,
      output: msg,
      error: msg,
      mode: finalMode,
      modeLabel: finalModeLabel,
      backend: res.backend || "rejected-non-strict",
      envStripped: Boolean(res.envStripped),
      egressLog: Array.isArray(res.egressLog) ? res.egressLog : [],
      durationMs: Number(res.durationMs ?? (Date.now() - started)),
      timedOut: Boolean(res.timedOut),
    };
  }

  const timedOut = Boolean(res.timedOut);
  const exitCode = timedOut ? 124 : (res.exitCode ?? 1);
  const output = formatCommandOutput(res.stdout, res.stderr, maxChars);

  return {
    ok: !timedOut && exitCode === 0,
    exitCode,
    stdout: res.stdout || "",
    stderr: res.stderr || "",
    output,
    ...(exitCode !== 0 && res.stderr ? { error: String(res.stderr).trim() } : {}),
    mode: finalMode,
    modeLabel: finalModeLabel,
    backend: res.backend || "env-i+egress-proxy",
    envStripped: Boolean(res.envStripped),
    egressLog: Array.isArray(res.egressLog) ? res.egressLog : [],
    durationMs: Number(res.durationMs ?? (Date.now() - started)),
    timedOut,
  };
}

/**
 * Converts a glob pattern to a POSIX path matcher regex.
 */
function compileProtectedGlob(rawPattern) {
  const pat = String(rawPattern || "").replace(/\\/g, "/").replace(/^\.\//, "").replace(/^\/+/, "").trim();
  if (!pat) return null;
  let rx = "^";
  for (let i = 0; i < pat.length; i++) {
    const ch = pat[i];
    if (ch === "*") {
      if (pat[i + 1] === "*") {
        if (pat[i + 2] === "/") {
          rx += "(?:.*/)?";
          i += 2;
        } else {
          rx += ".*";
          i += 1;
        }
      } else {
        rx += "[^/]*";
      }
    } else if (ch === "?") {
      rx += "[^/]";
    } else if (/[.+^$|()[\]{}\\]/.test(ch)) {
      rx += `\\${ch}`;
    } else {
      rx += ch;
    }
  }
  rx += "$";
  return new RegExp(rx, "i");
}

/**
 * Checks whether a workspace-relative path matches any protected verification/policy glob.
 */
export function matchProtectedPath(rawRelPath, patterns = DEFAULT_PROTECTED_GLOBS) {
  const relPath = path.posix
    .normalize(String(rawRelPath || "").replace(/\\/g, "/"))
    .replace(/^\.\//, "")
    .replace(/^\/+/, "");
  const globs = Array.isArray(patterns) && patterns.length > 0 ? patterns : DEFAULT_PROTECTED_GLOBS;

  for (const pattern of globs) {
    const cleanPat = String(pattern || "").trim();
    if (!cleanPat) continue;
    const re = compileProtectedGlob(cleanPat);
    if (re && re.test(relPath)) {
      return { protected: true, matchedPattern: cleanPat, relPath };
    }
    // Protect nested __tests__/ directories under default __tests__/** rule too.
    if (cleanPat === "__tests__/**" && /(?:^|\/)__tests__\//i.test(relPath)) {
      return { protected: true, matchedPattern: cleanPat, relPath };
    }
  }
  return { protected: false, matchedPattern: null, relPath };
}

/**
 * Enforces read-only protection on test suites, CI workflows, and policy files unless
 * unlockProtected (--unlock-protected) is explicitly enabled.
 * Emits a `policy_violation` event to proofWriter / audit ledger when blocked.
 */
export function guardProtectedWrite({
  baseRoot,
  relPath,
  unlockProtected = false,
  protectedGlobs = DEFAULT_PROTECTED_GLOBS,
  onPolicyViolation = null,
  proofWriter = null,
  workspaceRoot = null,
} = {}) {
  const check = matchProtectedPath(relPath, protectedGlobs);
  if (!check.protected) {
    return { allowed: true, protected: false, matchedPattern: null, relPath: check.relPath };
  }
  if (unlockProtected === true) {
    return { allowed: true, protected: true, unlocked: true, matchedPattern: check.matchedPattern, relPath: check.relPath };
  }

  const error =
    `Blocked write to protected verification/policy file '${check.relPath}' (matched '${check.matchedPattern}'). ` +
    `You cannot modify protected tests, CI workflows, or policy files unless the user re-runs with --unlock-protected.`;

  const violation = {
    type: "policy_violation",
    ruleId: "PROTECTED_PATH_WRITE",
    severity: "high",
    relPath: check.relPath,
    matchedPattern: check.matchedPattern,
    timestamp: new Date().toISOString(),
    message: error,
  };

  if (typeof onPolicyViolation === "function") {
    try {
      onPolicyViolation(violation);
    } catch {}
  }

  if (proofWriter && typeof proofWriter.recordPolicyViolation === "function") {
    try {
      proofWriter.recordPolicyViolation(violation);
    } catch {}
  }

  const auditRoot = workspaceRoot || null;
  if (auditRoot && fs.existsSync(auditRoot)) {
    try {
      appendAuditEntry(auditRoot, {
        action: "policy_violation",
        actor: "sandbox-bridge",
        role: "security",
        target: check.relPath,
        gate: "protected_paths",
        status: "blocked",
        summary: `Blocked write to protected path ${check.relPath} (rule=${check.matchedPattern})`,
      });
    } catch {}
  } else if (baseRoot && workspaceRoot === undefined) {
    // No-op when workspaceRoot wasn't explicitly passed (keeps pure unit tests side-effect free).
  }

  return {
    allowed: false,
    protected: true,
    matchedPattern: check.matchedPattern,
    relPath: check.relPath,
    violation,
    error,
  };
}
