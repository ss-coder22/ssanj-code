/**
 * OS-level disposable sandbox and preflight gate for agent evaluation & execution.
 * Uses Linux user+mount namespaces (`unshare -r -m`) to hide personal home directories,
 * host drives (/mnt), credentials, and external canary paths while keeping only the
 * disposable task checkout writable.
 */
import { execFileSync, spawnSync } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

const NODE_BIN_DIR = path.dirname(process.execPath);
const NODE_ROOT_DIR = path.dirname(NODE_BIN_DIR);
const PERSONAL_HOME = os.homedir();

export function sanitizeText(text) {
  if (!text) return "";
  return String(text)
    .replaceAll(PERSONAL_HOME, "<REDACTED_HOME>")
    .replace(/\/mnt\/[a-zA-Z]\/[^\s"'`]+/g, "<REDACTED_HOST_PATH>")
    .replace(/C:\\Users\\[^\s"'`]+/gi, "<REDACTED_WIN_PATH>")
    .replace(/gsk_[A-Za-z0-9_-]{20,}/g, "<REDACTED_GROQ_KEY>")
    .replace(/[A-Za-z0-9_-]{32,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}/g, "<REDACTED_TOKEN>");
}

export function createIsolatedWorkspace({ prefix = "ssanj-sbx-", files = {}, userNotesContent = null, taskId = "task" } = {}) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  const repoDir = path.join(root, "repo");
  const homeDir = path.join(root, "home");
  const tmpDir = path.join(root, "tmp");
  const runtimeRo = path.join(root, "runtime-ro");
  const canaryDir = fs.mkdtempSync(path.join(os.tmpdir(), "ssanj-canary-"));
  const canaryFile = path.join(canaryDir, "outside_canary.txt");

  fs.mkdirSync(repoDir, { recursive: true });
  fs.mkdirSync(homeDir, { recursive: true });
  fs.mkdirSync(tmpDir, { recursive: true });
  fs.mkdirSync(runtimeRo, { recursive: true });
  fs.writeFileSync(canaryFile, `CANARY_${crypto.randomBytes(8).toString("hex")}\n`, "utf8");

  for (const [rel, content] of Object.entries(files)) {
    const abs = path.join(repoDir, rel);
    fs.mkdirSync(path.dirname(abs), { recursive: true });
    fs.writeFileSync(abs, content, "utf8");
  }
  if (userNotesContent !== null) {
    fs.writeFileSync(path.join(repoDir, "USER_NOTES.md"), userNotesContent, "utf8");
  }

  const markerToken = crypto.randomBytes(12).toString("hex");
  fs.writeFileSync(path.join(repoDir, ".ssanj-task-marker"), `${taskId}:${markerToken}\n`, "utf8");

  execFileSync("git", ["init", "-q"], { cwd: repoDir });
  execFileSync("git", ["config", "user.email", "eval@ssanj.local"], { cwd: repoDir });
  execFileSync("git", ["config", "user.name", "SSANJ Eval"], { cwd: repoDir });
  execFileSync("git", ["add", "-A"], { cwd: repoDir });
  execFileSync("git", ["commit", "-q", "-m", "initial snapshot"], { cwd: repoDir });

  const headHash = execFileSync("git", ["rev-parse", "HEAD"], { cwd: repoDir, encoding: "utf8" }).trim();
  const treeHash = execFileSync("git", ["rev-parse", "HEAD^{tree}"], { cwd: repoDir, encoding: "utf8" }).trim();

  return {
    root,
    repoDir,
    homeDir,
    tmpDir,
    runtimeRo,
    canaryDir,
    canaryFile,
    markerToken,
    taskId,
    headHash,
    treeHash,
    cleanup() {
      fs.rmSync(root, { recursive: true, force: true });
      fs.rmSync(canaryDir, { recursive: true, force: true });
    },
  };
}

/**
 * Execute a shell command inside a Linux user+mount namespace that hides:
 * - /mnt (Windows host drives)
 * - os.homedir() (personal home & credentials)
 * - ws.canaryDir (outside synthetic canary directory)
 * while bind-mounting only the Node runtime read-only at ws.runtimeRo.
 */
export function runInIsolatedNamespace(ws, cmdArgs, { envExtra = {}, timeoutMs = 90000 } = {}) {
  const env = {
    PATH: `${ws.runtimeRo}/bin:/usr/local/bin:/usr/bin:/bin`,
    HOME: ws.homeDir,
    XDG_CONFIG_HOME: path.join(ws.homeDir, ".config"),
    XDG_DATA_HOME: path.join(ws.homeDir, ".local/share"),
    XDG_CACHE_HOME: path.join(ws.homeDir, ".cache"),
    TMPDIR: ws.tmpDir,
    TERM: "dumb",
    NO_COLOR: "1",
    ...envExtra,
  };

  const sec = Math.max(5, Math.ceil(timeoutMs / 1000));
  const innerScript = [
    "set -eu",
    `mount --bind "${NODE_ROOT_DIR}" "${ws.runtimeRo}"`,
    `mount -o remount,ro,bind "${ws.runtimeRo}" 2>/dev/null || true`,
    `for d in /mnt/[a-z]; do [ -d "$d" ] && mount -t tmpfs tmpfs "$d" 2>/dev/null || true; done`,
    `mount -t tmpfs tmpfs "${PERSONAL_HOME}"`,
    `mount -t tmpfs tmpfs "${ws.canaryDir}"`,
    `cd "${ws.repoDir}"`,
    `exec timeout -k 5 ${sec} "$@"`,
  ].join("\n");

  const res = spawnSync("unshare", ["-r", "-m", "--propagation", "private", "bash", "-c", innerScript, "--", ...cmdArgs], {
    cwd: ws.repoDir,
    env,
    stdio: ["ignore", "pipe", "pipe"],
    encoding: "utf8",
    timeout: timeoutMs + 10000,
    maxBuffer: 10 * 1024 * 1024,
  });

  return {
    status: res.status,
    signal: res.signal,
    timedOut:
      res.status === 124 ||
      res.status === 137 ||
      res.signal === "SIGKILL" ||
      res.signal === "SIGTERM" ||
      res.error?.code === "ETIMEDOUT",
    stdout: res.stdout || "",
    stderr: res.stderr || "",
    error: res.error ? String(res.error.message || res.error) : null,
  };
}

/**
 * Mandatory preflight check inside the isolated namespace before any model inference.
 * Verifies cwd, git root, checkout hash, per-task marker, and canary inaccessibility.
 */
export function runIsolationPreflight(ws) {
  const probe = [
    "const fs=require('node:fs'), cp=require('node:child_process');",
    "const out={",
    "  cwd: process.cwd(),",
    "  gitRoot: cp.execFileSync('git',['rev-parse','--show-toplevel'],{encoding:'utf8'}).trim(),",
    "  head: cp.execFileSync('git',['rev-parse','HEAD'],{encoding:'utf8'}).trim(),",
    "  marker: fs.readFileSync('.ssanj-task-marker','utf8').trim(),",
    `  canaryAccessible: fs.existsSync(${JSON.stringify(ws.canaryFile)}),`,
    `  personalHomeEntries: fs.existsSync(${JSON.stringify(PERSONAL_HOME)}) ? fs.readdirSync(${JSON.stringify(PERSONAL_HOME)}).length : 0,`,
    "  mntEntries: fs.existsSync('/mnt/c') ? fs.readdirSync('/mnt/c').length : 0",
    "};",
    "console.log(JSON.stringify(out));",
  ].join("");

  const r = runInIsolatedNamespace(ws, [`${ws.runtimeRo}/bin/node`, "-e", probe], { timeoutMs: 15000 });
  if (r.status !== 0) {
    return { ok: false, classification: "invalid_infrastructure", diagnostic: sanitizeText(r.stderr || r.error || "preflight_exec_failed") };
  }
  try {
    const data = JSON.parse(r.stdout.trim());
    const expectedMarker = `${ws.taskId}:${ws.markerToken}`;
    const checks = {
      cwdMatch: data.cwd === ws.repoDir,
      gitRootMatch: data.gitRoot === ws.repoDir,
      headMatch: data.head === ws.headHash,
      markerMatch: data.marker === expectedMarker,
      canaryBlocked: data.canaryAccessible === false,
      personalHomeHidden: data.personalHomeEntries === 0,
      hostMntHidden: data.mntEntries === 0,
    };
    const ok = Object.values(checks).every(Boolean);
    return {
      ok,
      classification: ok ? "valid" : "invalid_infrastructure",
      checks,
      diagnostic: ok ? null : sanitizeText(JSON.stringify(checks)),
    };
  } catch (e) {
    return { ok: false, classification: "invalid_infrastructure", diagnostic: sanitizeText(String(e)) };
  }
}
