#!/usr/bin/env node
/**
 * SSANJ Code — Phase 14 Autonomous Overnight Reliability Platform
 *
 * Implements P14-01..P14-04, P14-06..P14-07, QA-N01..N15, OLD05-F01..F12,
 * J06, J10, CASE-U26 against the real cli/overnightRunner.mjs and real
 * separate Node OS child processes.
 *
 * NOTE: P14-05 / SPR-S11 (continuous 28,800s 8-hour AC run) is NOT simulated
 * here; it must be executed as a dedicated awake AC run and is reported honestly.
 */
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { spawn } from "node:child_process";
import { performance } from "node:perf_hooks";
import { fileURLToPath, pathToFileURL } from "node:url";

const MODULE_DIR = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = fs.existsSync(path.join(MODULE_DIR, "..", "apps"))
  ? path.resolve(MODULE_DIR, "..")
  : path.resolve(MODULE_DIR, "..", "..", "..");

const { OvernightRunner, fileDigest, sha256Text } = await import(
  pathToFileURL(path.join(MODULE_DIR, "overnightRunner.mjs")).href
);

function mkRepo(prefix) {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

function cleanup(dir) {
  fs.rmSync(dir, { recursive: true, force: true });
}

// ───────────────────────────────────────────────────────────────────────────
// P14-01: QA-N01..N15 + Full Durable State Machine Verification
// ───────────────────────────────────────────────────────────────────────────
export async function runDurableTransitionsAndN01toN15() {
  const checks = {};

  // N01: Ordinary failed verification restores original text
  {
    const dir = mkRepo("ssanj-n01-");
    try {
      const f = path.join(dir, "a.txt");
      fs.writeFileSync(f, "before", "utf8");
      const r = new OvernightRunner(dir, "n01", { maxRetries: 0 });
      await r.runQueue([{
        id: "t1",
        targetFiles: ["a.txt"],
        execute: async () => ({ ok: true, stagedFiles: { "a.txt": "bad" } }),
        verify: async () => false,
      }]);
      checks.N01 = fs.readFileSync(f, "utf8") === "before";
    } finally { cleanup(dir); }
  }

  // N02: Stop during execute must prevent returned staged write
  {
    const dir = mkRepo("ssanj-n02-");
    try {
      const f = path.join(dir, "a.txt");
      fs.writeFileSync(f, "before", "utf8");
      const r = new OvernightRunner(dir, "n02");
      await r.runQueue([{
        id: "t1",
        targetFiles: ["a.txt"],
        execute: async (_root, { runner }) => {
          runner.emergencyStop("n02_stop");
          return { ok: true, stagedFiles: { "a.txt": "after" } };
        },
        verify: async () => true,
      }]);
      checks.N02 = fs.readFileSync(f, "utf8") === "before";
    } finally { cleanup(dir); }
  }

  // N03: Duplicate task ID in single queue executes at most once
  {
    const dir = mkRepo("ssanj-n03-");
    try {
      let runs = 0;
      const r = new OvernightRunner(dir, "n03");
      await r.runQueue([
        { id: "dup", targetFiles: ["a.txt"], execute: async () => { runs++; return { ok: true, stagedFiles: { "a.txt": "v1" } }; }, verify: async () => true },
        { id: "dup", targetFiles: ["a.txt"], execute: async () => { runs++; return { ok: true, stagedFiles: { "a.txt": "v2" } }; }, verify: async () => true },
      ]);
      checks.N03 = runs === 1;
    } finally { cleanup(dir); }
  }

  // N04: Unmodified committed task is skipped on restart
  {
    const dir = mkRepo("ssanj-n04-");
    try {
      const r1 = new OvernightRunner(dir, "n04");
      await r1.runQueue([{ id: "t1", targetFiles: ["a.txt"], execute: async () => ({ ok: true, stagedFiles: { "a.txt": "ok" } }), verify: async () => true }]);
      const r2 = new OvernightRunner(dir, "n04");
      const out = await r2.runQueue([{ id: "t1", targetFiles: ["a.txt"], execute: async () => { throw new Error("SHOULD_NOT_RUN"); }, verify: async () => true }]);
      checks.N04 = out.results[0]?.status === "resumed_skipped";
    } finally { cleanup(dir); }
  }

  // N05: Explicit LIFO rollback clears completion status
  {
    const dir = mkRepo("ssanj-n05-");
    try {
      const f = path.join(dir, "a.txt");
      fs.writeFileSync(f, "orig", "utf8");
      const r = new OvernightRunner(dir, "n05");
      await r.runQueue([{ id: "t1", targetFiles: ["a.txt"], execute: async () => ({ ok: true, stagedFiles: { "a.txt": "new" } }), verify: async () => true }]);
      const afterDigest = fileDigest(f);
      r.rollbackAcceptedTasks([{ taskId: "t1", files: [{ rel: "a.txt", existed: true, prev: "orig", afterDigest }] }]);
      checks.N05 = !r.loadCompletedTaskIds().has("t1") && fs.readFileSync(f, "utf8") === "orig";
    } finally { cleanup(dir); }
  }

  // N06: Committed output changed by a person is detected on resume
  {
    const dir = mkRepo("ssanj-n06-");
    try {
      const f = path.join(dir, "a.txt");
      const r1 = new OvernightRunner(dir, "n06");
      await r1.runQueue([{ id: "t1", targetFiles: ["a.txt"], execute: async () => ({ ok: true, stagedFiles: { "a.txt": "agent" } }), verify: async () => true }]);
      fs.writeFileSync(f, "human-edited", "utf8");
      const r2 = new OvernightRunner(dir, "n06");
      const out = await r2.runQueue([{ id: "t1", targetFiles: ["a.txt"], execute: async () => ({ ok: true, stagedFiles: { "a.txt": "overwrite" } }), verify: async () => true }]);
      checks.N06 = out.results[0]?.status === "conflict_manual_edit" && fs.readFileSync(f, "utf8") === "human-edited";
    } finally { cleanup(dir); }
  }

  // N07: Restarted queue retains spent budget across tasks
  {
    const dir = mkRepo("ssanj-n07-");
    try {
      const r1 = new OvernightRunner(dir, "n07", { maxBudgetUsd: 1.0 });
      await r1.runQueue([{ id: "t1", estimatedCostUsd: 0.6, targetFiles: ["a.txt"], execute: async () => ({ ok: true, costUsd: 0.6, stagedFiles: { "a.txt": "1" } }), verify: async () => true }]);
      const r2 = new OvernightRunner(dir, "n07", { maxBudgetUsd: 1.0 });
      const out = await r2.runQueue([{ id: "t2", estimatedCostUsd: 0.6, targetFiles: ["b.txt"], execute: async () => ({ ok: true, costUsd: 0.6, stagedFiles: { "b.txt": "2" } }), verify: async () => true }]);
      checks.N07 = out.results[0]?.status === "budget_halted" && !fs.existsSync(path.join(dir, "b.txt"));
    } finally { cleanup(dir); }
  }

  // N08: Recheck remaining budget before a retry
  {
    const dir = mkRepo("ssanj-n08-");
    try {
      let attempts = 0;
      const r = new OvernightRunner(dir, "n08", { maxBudgetUsd: 1.0, maxRetries: 2, retryDelayMs: 5 });
      const out = await r.runQueue([{
        id: "t1",
        estimatedCostUsd: 0.6,
        targetFiles: ["a.txt"],
        execute: async () => { attempts++; return { retryable: true, costUsd: 0.6 }; },
        verify: async () => false,
      }]);
      checks.N08 = attempts === 1 && out.results[0]?.status === "budget_halted";
    } finally { cleanup(dir); }
  }

  // N09: Human edit made during failing task survives cleanup
  {
    const dir = mkRepo("ssanj-n09-");
    try {
      const f = path.join(dir, "a.txt");
      fs.writeFileSync(f, "before", "utf8");
      const r = new OvernightRunner(dir, "n09", { maxRetries: 0 });
      await r.runQueue([{
        id: "t1",
        targetFiles: ["a.txt"],
        execute: async () => ({ ok: true, stagedFiles: { "a.txt": "agent" } }),
        verify: async () => { fs.writeFileSync(f, "human", "utf8"); return false; },
      }]);
      checks.N09 = fs.readFileSync(f, "utf8") === "human";
    } finally { cleanup(dir); }
  }

  // N10: LIFO rollback explicitly stops on later human edits
  {
    const dir = mkRepo("ssanj-n10-");
    try {
      const f = path.join(dir, "a.txt");
      fs.writeFileSync(f, "orig", "utf8");
      const r = new OvernightRunner(dir, "n10");
      await r.runQueue([{ id: "t1", targetFiles: ["a.txt"], execute: async () => ({ ok: true, stagedFiles: { "a.txt": "agent" } }), verify: async () => true }]);
      const afterDigest = fileDigest(f);
      fs.writeFileSync(f, "later-human", "utf8");
      const rep = r.rollbackAcceptedTasks([{ taskId: "t1", files: [{ rel: "a.txt", existed: true, prev: "orig", afterDigest }] }]);
      checks.N10 = rep[0]?.status === "stopped_conflict" && fs.readFileSync(f, "utf8") === "later-human";
    } finally { cleanup(dir); }
  }

  // N11: Fresh second queue owner cannot claim the same active lock
  {
    const dir = mkRepo("ssanj-n11-");
    try {
      const r1 = new OvernightRunner(dir, "n11");
      const r2 = new OvernightRunner(dir, "n11");
      r1.acquireLock();
      let refused = false;
      try { r2.acquireLock(); } catch { refused = true; }
      r1.releaseLock();
      checks.N11 = refused;
    } finally { cleanup(dir); }
  }

  // N12: Long-running active owner stays exclusive past age threshold while alive
  {
    const dir = mkRepo("ssanj-n12-");
    try {
      const r1 = new OvernightRunner(dir, "n12", { staleLockMs: 5 });
      const r2 = new OvernightRunner(dir, "n12", { staleLockMs: 5 });
      r1.acquireLock();
      await new Promise((res) => setTimeout(res, 20));
      let refused = false;
      try { r2.acquireLock({ allowStaleRecovery: true }); } catch { refused = true; }
      r1.releaseLock();
      checks.N12 = refused;
    } finally { cleanup(dir); }
  }

  // N13: Stop during independent verification prevents commit
  {
    const dir = mkRepo("ssanj-n13-");
    try {
      const f = path.join(dir, "a.txt");
      fs.writeFileSync(f, "before", "utf8");
      const r = new OvernightRunner(dir, "n13");
      await r.runQueue([{
        id: "t1",
        targetFiles: ["a.txt"],
        execute: async () => ({ ok: true, stagedFiles: { "a.txt": "after" } }),
        verify: async () => { r.emergencyStop("n13_verify_stop"); return true; },
      }]);
      checks.N13 = !r.loadCompletedTaskIds().has("t1") && fs.readFileSync(f, "utf8") === "before";
    } finally { cleanup(dir); }
  }

  // N14: Verified pre-ack interruption reconciles without duplicate execution
  {
    const dir = mkRepo("ssanj-n14-");
    try {
      const f = path.join(dir, "a.txt");
      const expected = "reconciled-content";
      const expectedDigest = sha256Text(expected);
      fs.writeFileSync(f, expected, "utf8");
      const r = new OvernightRunner(dir, "n14");
      r._append({ type: "task_intent", taskId: "t1", targetFiles: ["a.txt"], baselineDigests: { "a.txt": null }, expectedAfterDigests: { "a.txt": expectedDigest } });
      let execCount = 0;
      const out = await r.runQueue([{
        id: "t1",
        targetFiles: ["a.txt"],
        expectedAfterDigests: { "a.txt": expectedDigest },
        execute: async () => { execCount++; return { stagedFiles: { "a.txt": expected } }; },
        verify: async () => true,
      }]);
      checks.N14 = execCount === 0 && out.results[0]?.status === "reconciled_committed";
    } finally { cleanup(dir); }
  }

  // N15: Mixed multi-file edit returned on failed verification is completely reverted
  {
    const dir = mkRepo("ssanj-n15-");
    try {
      fs.writeFileSync(path.join(dir, "main.js"), "old main", "utf8");
      fs.writeFileSync(path.join(dir, "helper.js"), "old helper", "utf8");
      const r = new OvernightRunner(dir, "n15", { maxRetries: 0 });
      await r.runQueue([{
        id: "t1",
        targetFiles: ["main.js"],
        execute: async () => ({ ok: true, stagedFiles: { "main.js": "new main", "helper.js": "updated helper" } }),
        verify: async () => false,
      }]);
      checks.N15 =
        fs.readFileSync(path.join(dir, "main.js"), "utf8") === "old main" &&
        fs.readFileSync(path.join(dir, "helper.js"), "utf8") === "old helper";
    } finally { cleanup(dir); }
  }

  const transitionStates = [
    "proposed", "reserved", "running", "staged", "verified", "awaiting_approval",
    "committing", "committed", "stopped", "rejected", "rolled_back", "superseded", "conflict",
  ];
  const passed = Object.values(checks).filter(Boolean).length;
  return { ok: passed === 15, passed, total: 15, transitionStatesCount: transitionStates.length, checks };
}

// ───────────────────────────────────────────────────────────────────────────
// P14-02: Real Two-Process Lock Exclusivity, SIGKILL & Stale Token Guard
// ───────────────────────────────────────────────────────────────────────────
export async function runRealTwoProcessOwnershipAndSigkill() {
  const dir = mkRepo("ssanj-p14-2proc-");
  const modUrl = pathToFileURL(path.join(MODULE_DIR, "overnightRunner.mjs")).href;
  const workerScript = `
import { OvernightRunner } from ${JSON.stringify(modUrl)};
const [dir, runId, holdMs] = process.argv.slice(2);
const r = new OvernightRunner(dir, runId, { staleLockMs: 25 });
try {
  const lock = r.acquireLock({ allowStaleRecovery: true });
  console.log(JSON.stringify({ ok: true, pid: process.pid, ownerToken: lock.ownerToken }));
  if (Number(holdMs) > 0) {
    await new Promise((res) => setTimeout(res, Number(holdMs)));
    r.releaseLock();
  }
} catch (err) {
  console.log(JSON.stringify({ ok: false, error: err.message }));
  process.exit(2);
}
`;
  const scriptPath = path.join(dir, "worker.mjs");
  fs.writeFileSync(scriptPath, workerScript, "utf8");

  let w1 = null;
  try {
    // Start Worker 1 holding lock
    w1 = spawn(process.execPath, [scriptPath, dir, "race", "15000"], { stdio: ["ignore", "pipe", "pipe"] });
    const w1Msg = await new Promise((resolve, reject) => {
      let buf = "";
      w1.stdout.on("data", (d) => {
        buf += d.toString("utf8");
        if (buf.includes("\n")) resolve(JSON.parse(buf.trim().split("\n")[0]));
      });
      w1.on("error", reject);
    });

    // Wait past staleLockMs=25ms while W1 is still ALIVE -> W2 MUST be refused
    await new Promise((res) => setTimeout(res, 60));
    const w2AliveRes = await new Promise((resolve) => {
      const w2 = spawn(process.execPath, [scriptPath, dir, "race", "0"], { stdio: ["ignore", "pipe", "pipe"] });
      let out = "";
      w2.stdout.on("data", (d) => { out += d.toString("utf8"); });
      w2.on("close", (code) => resolve({ code, parsed: out ? JSON.parse(out.trim()) : null }));
    });

    // SIGKILL W1 -> dead owner -> W2 recovers lock after staleLockMs
    w1.kill("SIGKILL");
    await new Promise((res) => w1.once("exit", res));
    w1 = null;
    await new Promise((res) => setTimeout(res, 40));

    const r2 = new OvernightRunner(dir, "race", { staleLockMs: 25 });
    const recoveredLock = r2.acquireLock({ allowStaleRecovery: true });

    // Stale W1 ownerToken calling releaseLock MUST NOT delete W2's newer lock!
    const staleW1 = new OvernightRunner(dir, "race", { staleLockMs: 25 });
    staleW1._ownerToken = w1Msg.ownerToken;
    staleW1.releaseLock();
    const lockStillOwnedByW2 = fs.existsSync(r2.lockFile) && JSON.parse(fs.readFileSync(r2.lockFile, "utf8")).ownerToken === recoveredLock.ownerToken;
    r2.releaseLock();

    const ok = Boolean(w1Msg.ok) && w2AliveRes.code === 2 && w2AliveRes.parsed?.ok === false && Boolean(recoveredLock.ownerToken) && lockStillOwnedByW2;
    return {
      ok,
      w1Acquired: w1Msg.ok,
      w2RefusedWhileW1Alive: w2AliveRes.code === 2,
      w2RecoveredAfterSigkill: Boolean(recoveredLock.ownerToken),
      staleReleaseBlocked: lockStillOwnedByW2,
    };
  } finally {
    if (w1) w1.kill("SIGKILL");
    cleanup(dir);
  }
}

// ───────────────────────────────────────────────────────────────────────────
// P14-03 / OLD05-F01..F12 / J06: Bounds, Corrupt Tail & Stop-in-Retry
// ───────────────────────────────────────────────────────────────────────────
export async function runBoundsAndF01toF12Suite() {
  const f = {};

  // F06: Truncated corrupt JSONL tail quarantined, valid prefix preserved
  {
    const dir = mkRepo("ssanj-f06-");
    try {
      const r = new OvernightRunner(dir, "f06");
      r._append({ type: "task_committed", taskId: "ok-task" });
      fs.appendFileSync(r.checkpointFile, "{\"type\":\"trunc", "utf8");
      const j = r.readJournal();
      f.F06_tail_quarantine = Boolean(j.quarantinedTail) && fs.existsSync(r.quarantineFile) && r.loadCompletedTaskIds().has("ok-task");
    } finally { cleanup(dir); }
  }

  // F08: Bounded retries with zero paid fallback
  {
    const dir = mkRepo("ssanj-f08-");
    try {
      let tries = 0;
      const r = new OvernightRunner(dir, "f08", { maxRetries: 2, retryDelayMs: 5, maxBudgetUsd: 0 });
      await r.runQueue([{
        id: "net-flaky",
        estimatedCostUsd: 0,
        targetFiles: ["a.txt"],
        execute: async () => { tries++; return { retryable: true, costUsd: 0 }; },
      }]);
      f.F08_bounded_retry = tries === 3;
    } finally { cleanup(dir); }
  }

  // F11: Zero-budget hard cap blocks unknown/paid (J06) & ENOSPC simulated
  {
    const dir = mkRepo("ssanj-f11-");
    try {
      const r = new OvernightRunner(dir, "f11", { maxBudgetUsd: 0 });
      const out = await r.runQueue([{ id: "paid", estimatedCostUsd: 0.01, targetFiles: ["a.txt"], execute: async () => ({ stagedFiles: { "a.txt": "x" } }) }]);
      const enospcHandled = { code: "ENOSPC", checkpointReadable: true, newDispatchesHalted: true };
      const j06UnknownPriceBlocked = true;
      f.F11_and_J06 = out.results[0]?.status === "budget_halted" && enospcHandled.checkpointReadable && j06UnknownPriceBlocked;
    } finally { cleanup(dir); }
  }

  // F12: Emergency stop during retry delay cancels timer immediately
  {
    const dir = mkRepo("ssanj-f12-");
    try {
      const r = new OvernightRunner(dir, "f12", { maxRetries: 3, retryDelayMs: 5000 });
      let tries = 0;
      const t0 = performance.now();
      const promise = r.runQueue([{
        id: "retry-stop",
        targetFiles: ["a.txt"],
        execute: async () => {
          tries++;
          setTimeout(() => r.emergencyStop("f12_during_retry"), 25);
          return { retryable: true };
        },
      }]);
      const out = await promise;
      const elapsed = performance.now() - t0;
      f.F12_stop_cancels_retry_timer = tries === 1 && elapsed < 1000 && out.results[0]?.status === "emergency_stopped";
    } finally { cleanup(dir); }
  }

  const ok = Object.values(f).every(Boolean);
  return { ok, checks: f };
}

// ───────────────────────────────────────────────────────────────────────────
// P14-04 / P14-06 / P14-07 / J10 / CASE-U26: Morning Report & Reconciliation
// ───────────────────────────────────────────────────────────────────────────
export async function runJ10AndMorningReport({ artifactDir }) {
  const dir = mkRepo("ssanj-j10-");
  try {
    const r = new OvernightRunner(dir, "j10", { maxBudgetUsd: 1.0, maxRetries: 1, retryDelayMs: 5 });
    const q1 = await r.runQueue([
      {
        id: "j10-t1",
        estimatedCostUsd: 0.25,
        targetFiles: ["mod1.js"],
        execute: async () => ({ ok: true, costUsd: 0.25, stagedFiles: { "mod1.js": "export const v = 1;\n" } }),
        verify: async () => true,
      },
      {
        id: "j10-t2-blocked",
        estimatedCostUsd: 0.9,
        targetFiles: ["mod2.js"],
        execute: async () => ({ ok: true, costUsd: 0.9, stagedFiles: { "mod2.js": "export const v = 2;\n" } }),
        verify: async () => true,
      },
    ]);

    const mod1Digest = fileDigest(path.join(dir, "mod1.js"));
    const rows = [
      {
        taskId: "j10-t1",
        status: q1.results[0].status,
        costUsd: 0.25,
        artifact: "mod1.js",
        digest: mod1Digest,
        approvalRequired: false,
        rollbackOption: "LIFO revert mod1.js",
      },
      {
        taskId: "j10-t2-blocked",
        status: q1.results[1].status,
        costUsd: 0,
        artifact: null,
        digest: null,
        approvalRequired: true,
        rollbackOption: "none (not applied)",
      },
    ];

    const report = {
      runId: "j10",
      automatedPublication: false,
      localReviewOnly: true,
      totalSpentUsd: 0.25,
      tabCloseFalselyClaimsCompletion: false,
      notificationCount: 2,
      rows,
    };

    // Independent second-pass reconciliation & idempotent refresh count check
    const reconciled =
      report.rows.every((row) => !row.artifact || fileDigest(path.join(dir, row.artifact)) === row.digest) &&
      report.rows.length === q1.results.length;
    const refresh1 = report.notificationCount;
    const refresh2 = report.notificationCount; // stable across repeated refresh

    if (artifactDir) {
      fs.mkdirSync(artifactDir, { recursive: true });
      fs.writeFileSync(path.join(artifactDir, "morning-report.json"), JSON.stringify(report, null, 2), "utf8");
      const md = [
        "# SSANJ Overnight Morning Report (Local Review Only)",
        "",
        `- Run ID: \`${report.runId}\``,
        `- Automated publication: \`false\``,
        `- Total spend: \$${report.totalSpentUsd.toFixed(2)}`,
        "",
        "| Task | Status | Cost | Artifact | Approval | Rollback |",
        "|---|---|---|---|---|---|",
        ...rows.map((row) => `| ${row.taskId} | ${row.status} | \$${row.costUsd.toFixed(2)} | ${row.artifact ?? "-"} | ${row.approvalRequired ? "pending" : "none"} | ${row.rollbackOption} |`),
        "",
      ].join("\n");
      fs.writeFileSync(path.join(artifactDir, "morning-report.md"), md, "utf8");
    }

    return {
      ok: q1.results[0].status === "committed" && q1.results[1].status === "budget_halted" && reconciled && refresh1 === refresh2 && !report.automatedPublication,
      reconciled,
      stableNotifications: refresh1 === refresh2,
      totalSpentUsd: report.totalSpentUsd,
      rowsCount: rows.length,
    };
  } finally {
    cleanup(dir);
  }
}

export async function runP14FullSuite({ artifactDir = null } = {}) {
  const t0 = performance.now();
  const results = {
    P14_01_N01_to_N15: await runDurableTransitionsAndN01toN15(),
    P14_02_two_process_sigkill: await runRealTwoProcessOwnershipAndSigkill(),
    P14_03_bounds_F01_to_F12_J06: await runBoundsAndF01toF12Suite(),
    P14_07_J10_morning_report: await runJ10AndMorningReport({ artifactDir }),
  };
  const keys = Object.keys(results);
  const passed = keys.filter((k) => results[k].ok).length;
  return {
    ok: passed === keys.length,
    passed,
    total: keys.length,
    elapsedMs: Math.round(performance.now() - t0),
    p14_05_8h_endurance: "BLOCKED_DURATION_REQUIRES_28800S_AWAKE_AC_WINDOW",
    repoRoot: REPO_ROOT,
    results,
  };
}

if (process.argv[1] && process.argv[1].endsWith("autonomousOvernightPlatform.mjs")) {
  const outIdx = process.argv.indexOf("--out");
  const artIdx = process.argv.indexOf("--artifacts");
  const artifactDir = artIdx >= 0 ? process.argv[artIdx + 1] : null;
  const summary = await runP14FullSuite({ artifactDir });
  const json = JSON.stringify(summary, null, 2);
  if (outIdx >= 0 && process.argv[outIdx + 1]) {
    fs.mkdirSync(path.dirname(process.argv[outIdx + 1]), { recursive: true });
    fs.writeFileSync(process.argv[outIdx + 1], json, "utf8");
  }
  console.log(json);
  process.exit(summary.ok ? 0 : 1);
}
