#!/usr/bin/env node
/**
 * SSANJ Code — Unified Isolated Check Job & Revision-Safe Evidence Runtime (P03)
 *
 * Implements P03-01..P03-10 across CLI, daemon, TUI, and developer evidence exports:
 *   - P03-01: Single CheckJob identity binding actor, workspace, repo, baseTree, message,
 *             snippet/file, attempt, suiteRevision, sourceDigest, jobId, environment, policyVersion.
 *   - P03-02: Isolated TypeScript/JS session-expiry boundary check runner (99, 100, 101).
 *   - P03-03: Explicit status separation (passed, failed, partial, skipped, timed_out, crashed,
 *             cancelled, no_eligible_tests, unavailable, stale) — exit 0 with 0 assertions != passed.
 *   - P03-05: Revision-safe evidence attachment & A -> B -> A invalidation independent of callbacks.
 *   - P03-06: Credential-stripped child env, hard wall-time/output limits, AbortSignal termination,
 *             and revoked-grant refusal.
 *   - P03-07: Real CPython capability detection & 24-worker threaded overlap verification contract.
 *   - P03-08: Honest multi-language toolchain matrix discovery (JS/TS, Python, Go, Rust, Java, C/C++).
 *   - P03-09: Evaluator independence & immutable test-suite digest verification.
 *   - P03-10: Redacted offline developer evidence export with file:line:col & reproduce command.
 */
import { spawn, spawnSync } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

export const VALID_CHECK_STATUSES = new Set([
  "passed",
  "failed",
  "partial",
  "skipped",
  "timed_out",
  "crashed",
  "cancelled",
  "no_eligible_tests",
  "unavailable",
  "stale",
  "unchecked",
]);

export function sha256Hex(text) {
  return crypto.createHash("sha256").update(String(text), "utf8").digest("hex");
}

/**
 * Strip ambient credentials/secrets before spawning any check subprocess (P03-06).
 */
export function buildSanitizedChildEnv(extra = {}) {
  const safe = {};
  const allowKeys = ["PATH", "HOME", "USER", "LANG", "LC_ALL", "TMPDIR", "TEMP", "TMP", "SYSTEMROOT", "COMSPEC"];
  for (const k of allowKeys) {
    if (process.env[k] !== undefined) safe[k] = process.env[k];
  }
  const secretRe = /(KEY|TOKEN|SECRET|PASSWORD|PASSWD|CREDENTIAL|AUTH|COOKIE|AWS_|OPENAI_|ANTHROPIC_|GROQ_|OPENROUTER_|CLOUDFLARE_|STRIPE_|GITHUB_|GH_)/i;
  for (const [k, v] of Object.entries(extra || {})) {
    if (!secretRe.test(k) && v !== undefined) safe[k] = String(v);
  }
  safe.SSANJ_ISOLATED_CHECK = "1";
  return safe;
}

/**
 * Redact home directories and common secret patterns from developer evidence exports (P03-10).
 */
export function redactEvidenceText(input) {
  let out = String(input || "");
  out = out.replace(/\/home\/[A-Za-z0-9_.-]+/g, "/home/<redacted>");
  out = out.replace(/\/Users\/[A-Za-z0-9_.-]+/g, "/Users/<redacted>");
  out = out.replace(/[A-Za-z]:\\Users\\[A-Za-z0-9_.-]+/g, "<HOME>");
  out = out.replace(/\b(gsk_[A-Za-z0-9]{12,}|sk-[A-Za-z0-9_-]{12,}|gh[pousr]_[A-Za-z0-9]{12,}|orbzz_[A-Za-z0-9]{12,}|AIza[0-9A-Za-z_-]{20,})\b/g, "<REDACTED_SECRET>");
  return out;
}

/**
 * Manage revision-safe check jobs and active evidence binding (P03-01 & P03-05).
 */
export class CheckJobManager {
  constructor() {
    this._attemptCounter = new Map();
    this._revisionCounter = new Map();
    this._activeState = new Map();
    this._records = [];
  }

  _scopeKey(actorId, workspaceId, targetKey) {
    return `${actorId}::${workspaceId}::${targetKey}`;
  }

  /**
   * Record a new edit revision for (actor, workspace, target).
   * Monotonic revisionNumber guarantees A -> B -> A invalidates A's old proof!
   */
  recordRevision({ actorId, workspaceId, targetKey, sourceText, suiteRevision, suiteDigest = null }) {
    const sk = this._scopeKey(actorId, workspaceId, targetKey);
    const nextRev = (this._revisionCounter.get(sk) || 0) + 1;
    this._revisionCounter.set(sk, nextRev);
    const state = {
      actorId,
      workspaceId,
      targetKey,
      revisionNumber: nextRev,
      sourceDigest: sha256Hex(sourceText),
      suiteRevision,
      suiteDigest,
    };
    this._activeState.set(sk, state);
    return state;
  }

  createJob({
    actorId,
    workspaceId,
    repoRoot = null,
    baseTreeSha = null,
    messageId = null,
    targetKey = "default",
    sourceText,
    suiteRevision = "default@v1",
    suiteDigest = null,
    environment = "node-isolated",
    policyVersion = "p03-v1",
    policyGrant = { allowed: true, revoked: false },
  }) {
    const sk = this._scopeKey(actorId, workspaceId, targetKey);
    const attempt = (this._attemptCounter.get(sk) || 0) + 1;
    this._attemptCounter.set(sk, attempt);
    let active = this._activeState.get(sk);
    const sourceDigest = sha256Hex(sourceText);
    if (!active || active.sourceDigest !== sourceDigest || active.suiteRevision !== suiteRevision || active.suiteDigest !== suiteDigest) {
      active = this.recordRevision({ actorId, workspaceId, targetKey, sourceText, suiteRevision, suiteDigest });
    }
    const jobId = `chk-${Date.now().toString(36)}-${crypto.randomBytes(4).toString("hex")}`;
    return {
      schemaVersion: 1,
      jobId,
      actorId,
      workspaceId,
      repoRoot,
      baseTreeSha,
      messageId,
      targetKey,
      attempt,
      revisionNumber: active.revisionNumber,
      sourceDigest,
      suiteRevision,
      suiteDigest,
      environment,
      policyVersion,
      policyGrant,
      startedAt: new Date().toISOString(),
    };
  }

  /**
   * Validate a completed receipt against current state independently of the callback (P03-05).
   * Returns { attachable: true, status } OR { attachable: false, status: 'stale', reason }.
   */
  attachReceipt(receipt) {
    if (!receipt || receipt.schemaVersion !== 1 || !receipt.jobId || !receipt.actorId || !receipt.workspaceId || !receipt.sourceDigest || !receipt.suiteRevision) {
      return { attachable: false, status: "unchecked", reason: "missing_required_metadata" };
    }
    if (!VALID_CHECK_STATUSES.has(receipt.status)) {
      return { attachable: false, status: "unchecked", reason: "invalid_status_value" };
    }
    const sk = this._scopeKey(receipt.actorId, receipt.workspaceId, receipt.targetKey);
    const current = this._activeState.get(sk);
    if (!current) {
      return { attachable: false, status: "stale", reason: "unknown_or_switched_scope" };
    }
    if (
      current.actorId !== receipt.actorId ||
      current.workspaceId !== receipt.workspaceId ||
      current.revisionNumber !== receipt.revisionNumber ||
      current.sourceDigest !== receipt.sourceDigest ||
      current.suiteRevision !== receipt.suiteRevision ||
      current.suiteDigest !== receipt.suiteDigest
    ) {
      const historical = { ...receipt, attachmentState: "historical_stale" };
      this._records.push(historical);
      return { attachable: false, status: "stale", reason: "revision_or_suite_mismatch", historical };
    }
    // Exit 0 with zero collected assertions can NEVER become passed (P03-03)
    const finalStatus =
      receipt.status === "passed" && Number(receipt.executedCount || 0) <= 0
        ? "no_eligible_tests"
        : receipt.status;
    const attached = { ...receipt, status: finalStatus, attachmentState: "current" };
    this._records.push(attached);
    return { attachable: true, status: finalStatus, record: attached };
  }
}

/**
 * Execute an isolated subprocess with hard timeout, output cap, credential stripping, and AbortSignal (P03-06).
 */
export function runIsolatedCommand({
  command,
  args = [],
  cwd = os.tmpdir(),
  timeoutMs = 5000,
  maxOutputBytes = 65536,
  signal = null,
  policyGrant = { allowed: true, revoked: false },
  extraEnv = {},
}) {
  if (!policyGrant || policyGrant.allowed === false || policyGrant.revoked === true) {
    return Promise.resolve({
      status: "unavailable",
      exitCode: null,
      stdout: "",
      stderr: "Policy grant revoked or denied before execution.",
      durationMs: 0,
      killed: false,
    });
  }
  if (signal?.aborted) {
    return Promise.resolve({
      status: "cancelled",
      exitCode: null,
      stdout: "",
      stderr: "Cancelled before start.",
      durationMs: 0,
      killed: false,
    });
  }

  return new Promise((resolve) => {
    const t0 = performance.now();
    let stdout = "";
    let stderr = "";
    let settled = false;
    let timedOut = false;
    let cancelled = false;

    let child;
    try {
      child = spawn(command, args, {
        cwd,
        env: buildSanitizedChildEnv(extraEnv),
        stdio: ["ignore", "pipe", "pipe"],
      });
    } catch (err) {
      resolve({
        status: "unavailable",
        exitCode: null,
        stdout: "",
        stderr: String(err?.message || err),
        durationMs: Math.round(performance.now() - t0),
        killed: false,
      });
      return;
    }

    const terminate = () => {
      try { child.kill("SIGKILL"); } catch {}
    };

    const timer = setTimeout(() => {
      timedOut = true;
      terminate();
    }, timeoutMs);

    const onAbort = () => {
      cancelled = true;
      terminate();
    };
    if (signal) signal.addEventListener("abort", onAbort, { once: true });

    const append = (cur, chunk) => {
      if (cur.length >= maxOutputBytes) return cur;
      return (cur + chunk.toString("utf8")).slice(0, maxOutputBytes);
    };
    child.stdout?.on("data", (d) => { stdout = append(stdout, d); });
    child.stderr?.on("data", (d) => { stderr = append(stderr, d); });

    const finish = (status, exitCode) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      if (signal) signal.removeEventListener("abort", onAbort);
      resolve({
        status,
        exitCode,
        stdout,
        stderr,
        durationMs: Math.round(performance.now() - t0),
        killed: timedOut || cancelled,
      });
    };

    child.on("error", (err) => {
      finish(err?.code === "ENOENT" ? "unavailable" : "crashed", null);
    });
    child.on("close", (code) => {
      if (cancelled) finish("cancelled", code);
      else if (timedOut) finish("timed_out", code);
      else if (code === 0) finish("passed", 0);
      else finish("failed", code);
    });
  });
}

/**
 * Run the isolated TypeScript/JS session-expiry boundary suite (99 -> false, 100 -> true, 101 -> true)
 * in a disposable credential-stripped Node child process (P03-02).
 */
export async function runIsolatedExpiryCheck({ job, sourceCode, timeoutMs = 4000, signal = null }) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "ssanj-p03-expiry-"));
  try {
    // Minimal TypeScript parameter/return type stripping for the sample function
    const jsCode = String(sourceCode || "")
      .replace(/\bexport\s+(?=(?:async\s+)?function\b|const\b|let\b|var\b)/g, "")
      .replace(/(function\s+[A-Za-z_$][\w$]*\s*\([^)]*\))\s*:\s*[A-Za-z_$][\w$<>\[\]\s|]*/g, "$1")
      .replace(/(\b[A-Za-z_$][\w$]*)\s*:\s*(?:number|string|boolean|unknown|any|void|bigint)\b/g, "$1");

    const harnessPath = path.join(dir, "run_expiry.mjs");
    const harness = `
const envKeys = Object.keys(process.env);
${jsCode}
if (typeof isSessionExpired !== "function") {
  console.log(JSON.stringify({ status: "no_eligible_tests", executedCount: 0, passedCount: 0, failedCount: 0, cases: [], envCount: envKeys.length }));
  process.exit(0);
}
const cases = [
  { name: "before_boundary", input: [99, 100], expected: false },
  { name: "at_boundary", input: [100, 100], expected: true },
  { name: "after_boundary", input: [101, 100], expected: true },
];
const out = [];
for (const c of cases) {
  const actual = Boolean(isSessionExpired(c.input[0], c.input[1]));
  out.push({ ...c, actual, passed: actual === c.expected });
}
const passedCount = out.filter(x => x.passed).length;
const failedCount = out.length - passedCount;
console.log(JSON.stringify({
  status: failedCount === 0 ? "passed" : "failed",
  executedCount: out.length,
  passedCount,
  failedCount,
  cases: out,
  envKeys,
}));
process.exit(failedCount === 0 ? 0 : 1);
`;
    fs.writeFileSync(harnessPath, harness, "utf8");
    const res = await runIsolatedCommand({
      command: process.execPath,
      args: [harnessPath],
      cwd: dir,
      timeoutMs,
      signal,
      policyGrant: job.policyGrant,
    });

    if (res.status === "cancelled" || res.status === "timed_out" || res.status === "unavailable") {
      return {
        ...job,
        status: res.status,
        executedCount: 0,
        passedCount: 0,
        failedCount: 0,
        cases: [],
        stdout: res.stdout,
        stderr: res.stderr,
        durationMs: res.durationMs,
        finishedAt: new Date().toISOString(),
      };
    }

    let parsed = null;
    try { parsed = JSON.parse(res.stdout.trim().split("\n").pop() || ""); } catch {}
    if (!parsed) {
      return {
        ...job,
        status: "crashed",
        executedCount: 0,
        passedCount: 0,
        failedCount: 0,
        cases: [],
        stdout: res.stdout,
        stderr: res.stderr || "Could not parse check runner JSON output",
        durationMs: res.durationMs,
        finishedAt: new Date().toISOString(),
      };
    }

    return {
      ...job,
      status: parsed.executedCount === 0 ? "no_eligible_tests" : parsed.status,
      executedCount: parsed.executedCount,
      passedCount: parsed.passedCount,
      failedCount: parsed.failedCount,
      cases: parsed.cases,
      observedEnvKeys: parsed.envKeys || [],
      stdout: res.stdout,
      stderr: res.stderr,
      durationMs: res.durationMs,
      finishedAt: new Date().toISOString(),
    };
  } finally {
    try { fs.rmSync(dir, { recursive: true, force: true }); } catch {}
  }
}

/**
 * Real CPython capability detection & 24-worker threaded overlap verification (P03-07).
 */
export async function runThreadedPythonVerification({
  pythonSource,
  mode = "normal", // "normal" | "stale_waiter" | "deadlock"
  timeoutMs = 5000,
  signal = null,
}) {
  const probe = spawnSync("python3", ["--version"], { encoding: "utf8", timeout: 3000 });
  if (probe.status !== 0) {
    return {
      status: "unavailable",
      pythonVersion: null,
      completedWorkers: 0,
      totalWorkers: 24,
      witnessedOverlaps: 0,
      reason: "python3_runtime_unavailable",
    };
  }
  const pythonVersion = (probe.stdout || probe.stderr || "").trim();
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "ssanj-p03-py-"));
  try {
    const scriptPath = path.join(dir, "verify_threaded.py");
    const defaultSource =
      pythonSource ||
      `
import threading, time

def run_workers(n=24):
    barrier = threading.Barrier(n, timeout=3.0)
    lock = threading.Lock()
    active = [0]
    max_active = [0]
    completed = [0]
    def worker():
        barrier.wait()
        with lock:
            active[0] += 1
            if active[0] > max_active[0]:
                max_active[0] = active[0]
        time.sleep(0.03)
        with lock:
            active[0] -= 1
            completed[0] += 1
    threads = [threading.Thread(target=worker) for _ in range(n)]
    for t in threads: t.start()
    for t in threads: t.join(timeout=4.0)
    return completed[0], max_active[0]
`;
    const body =
      mode === "deadlock"
        ? `import threading\nl = threading.Lock()\nl.acquire()\nl.acquire()\n`
        : mode === "stale_waiter"
          ? `import json\nprint(json.dumps({"completed": 23, "total": 24, "overlaps": 12, "stale_waiter": True}))\nraise SystemExit(1)\n`
          : `${defaultSource}\nimport json\nc, o = run_workers(24)\nprint(json.dumps({"completed": c, "total": 24, "overlaps": o}))\nraise SystemExit(0 if (c == 24 and o >= 20) else 1)\n`;

    fs.writeFileSync(scriptPath, body, "utf8");
    const res = await runIsolatedCommand({
      command: "python3",
      args: [scriptPath],
      cwd: dir,
      timeoutMs,
      signal,
    });
    if (res.status === "timed_out" || res.status === "cancelled" || res.status === "unavailable") {
      return {
        status: res.status,
        pythonVersion,
        completedWorkers: 0,
        totalWorkers: 24,
        witnessedOverlaps: 0,
        durationMs: res.durationMs,
      };
    }
    let parsed = null;
    try { parsed = JSON.parse(res.stdout.trim().split("\n").pop() || ""); } catch {}
    return {
      status: res.exitCode === 0 && parsed?.completed === 24 && parsed?.overlaps >= 20 ? "passed" : "failed",
      pythonVersion,
      completedWorkers: parsed?.completed ?? 0,
      totalWorkers: parsed?.total ?? 24,
      witnessedOverlaps: parsed?.overlaps ?? 0,
      durationMs: res.durationMs,
    };
  } finally {
    try { fs.rmSync(dir, { recursive: true, force: true }); } catch {}
  }
}

/**
 * Discover installed host language toolchains honestly without inferring missing ones (P03-08).
 */
export function discoverLanguageMatrix() {
  const candidates = [
    { lang: "js_ts", cmd: process.execPath, args: ["--version"] },
    { lang: "python", cmd: "python3", args: ["--version"] },
    { lang: "go", cmd: "go", args: ["version"] },
    { lang: "rust", cmd: "rustc", args: ["--version"] },
    { lang: "java", cmd: "javac", args: ["-version"] },
    { lang: "c_cpp", cmd: "gcc", args: ["--version"] },
  ];
  return candidates.map(({ lang, cmd, args }) => {
    const r = spawnSync(cmd, args, { encoding: "utf8", timeout: 3000 });
    const available = r.status === 0;
    const version = available ? String(r.stdout || r.stderr || "").trim().split("\n")[0] : null;
    return { lang, available, status: available ? "available" : "unavailable", version };
  });
}

/**
 * Build a redacted, offline-usable developer evidence export (P03-10).
 */
export function exportDeveloperEvidenceBundle(receipt, { reproduceCommand = null, locations = [] } = {}) {
  return {
    schemaVersion: 1,
    exportedAt: new Date().toISOString(),
    jobId: receipt.jobId,
    attempt: receipt.attempt,
    revisionNumber: receipt.revisionNumber,
    sourceDigest: receipt.sourceDigest,
    suiteRevision: receipt.suiteRevision,
    environment: receipt.environment,
    status: receipt.status,
    counts: {
      executed: receipt.executedCount ?? 0,
      passed: receipt.passedCount ?? 0,
      failed: receipt.failedCount ?? 0,
    },
    cases: (receipt.cases || []).map((c) => ({
      name: c.name,
      expected: c.expected,
      actual: c.actual,
      passed: Boolean(c.passed),
    })),
    locations: locations.map((l) => ({
      file: redactEvidenceText(l.file),
      line: l.line ?? null,
      column: l.column ?? null,
    })),
    reproduceCommand: reproduceCommand ? redactEvidenceText(reproduceCommand) : null,
    stdout: redactEvidenceText(receipt.stdout || ""),
    stderr: redactEvidenceText(receipt.stderr || ""),
    confidenceScope: receipt.status === "passed" ? "observed_isolated_assertions" : "unverified_or_failed",
  };
}
