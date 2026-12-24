#!/usr/bin/env node
/**
 * SSANJ Code — Autonomous Overnight Mode (Phase 05D/05E: Recover + Build + Protect)
 *
 * Durable JSONL checkpoint journal with:
 *  - Exclusive controller lockfile (refuses simultaneous ownership; supports stale-lock recovery)
 *  - Truncated journal tail quarantine (preserves earlier valid entries, surfaces recovery state)
 *  - Atomic multi-file staging (no partial writes reach accepted workspace)
 *  - Restart reconciliation by output digest (avoids duplicate application after pre-ack crash)
 *  - Manual-edit conflict detection (preserves user edits, never silently overwrites)
 *  - Reverse-dependency LIFO rollback (preserves unrelated edits, stops at conflicting revision)
 *  - Bounded retry/backoff with zero paid fallback + emergency stop cancelling retry timers
 *  - Budget & synthetic storage-space guardrails
 */
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { validateTargetPath } from "./safePublisher.mjs";

export function sha256Text(text) {
  return crypto.createHash("sha256").update(String(text), "utf8").digest("hex");
}

export function fileDigest(fullPath) {
  if (!fs.existsSync(fullPath)) return null;
  return crypto.createHash("sha256").update(fs.readFileSync(fullPath)).digest("hex");
}

export class OvernightRunner {
  constructor(repoRoot, runId, options = {}) {
    this.repoRoot = repoRoot;
    this.runId = runId || `overnight-${Date.now()}`;
    this.maxBudgetUsd = options.maxBudgetUsd ?? 0;
    this.maxRetries = options.maxRetries ?? 2;
    this.retryDelayMs = options.retryDelayMs ?? 100;
    this.staleLockMs = options.staleLockMs ?? 60_000;
    this.allowUndeclaredFiles = Boolean(options.allowUndeclaredFiles);
    this.spentUsd = 0;
    this.emergencyStopped = false;
    this._activeTimer = null;
    this._activeTimerReject = null;
    this.checkpointDir = path.join(repoRoot, ".ssanj", "overnight");
    this.checkpointFile = path.join(this.checkpointDir, `${this.runId}.jsonl`);
    this.lockFile = path.join(this.checkpointDir, `${this.runId}.lock.json`);
    this.quarantineFile = path.join(this.checkpointDir, `${this.runId}.quarantine.txt`);
    fs.mkdirSync(this.checkpointDir, { recursive: true });
  }

  _append(event) {
    const line = JSON.stringify({ ts: new Date().toISOString(), runId: this.runId, ...event });
    fs.appendFileSync(this.checkpointFile, line + "\n", "utf8");
  }

  _isPidAlive(pid) {
    const num = Number(pid);
    if (!Number.isInteger(num) || num <= 0) return false;
    try {
      process.kill(num, 0);
      return true;
    } catch (err) {
      return err?.code === "EPERM";
    }
  }

  acquireLock({ allowStaleRecovery = true } = {}) {
    const ownerToken = crypto.randomUUID();
    const payload = { pid: process.pid, ownerToken, runId: this.runId, acquiredAtMs: Date.now() };
    for (let tries = 0; tries < 2; tries++) {
      try {
        fs.writeFileSync(this.lockFile, JSON.stringify(payload, null, 2), { encoding: "utf8", flag: "wx" });
        this._ownerToken = ownerToken;
        return payload;
      } catch (err) {
        if (err?.code !== "EEXIST") throw err;
        let existing = null;
        try {
          existing = JSON.parse(fs.readFileSync(this.lockFile, "utf8"));
        } catch {}
        const ageMs = existing?.acquiredAtMs ? Date.now() - Number(existing.acquiredAtMs) : 0;
        const ownerAlive = existing?.pid ? this._isPidAlive(existing.pid) : false;
        const isStale = allowStaleRecovery && existing && (existing.stale === true || (ageMs > this.staleLockMs && !ownerAlive));
        if (!isStale) {
          throw new Error(`Controller lock held by active owner (pid=${existing?.pid ?? "unknown"})`);
        }
        this._append({ type: "stale_lock_recovered", previousOwner: existing });
        try { fs.unlinkSync(this.lockFile); } catch {}
      }
    }
    throw new Error("Controller lock contention could not be resolved");
  }

  releaseLock() {
    if (!fs.existsSync(this.lockFile)) return;
    try {
      const existing = JSON.parse(fs.readFileSync(this.lockFile, "utf8"));
      if (existing?.ownerToken && this._ownerToken && existing.ownerToken !== this._ownerToken) {
        return;
      }
    } catch {}
    try { fs.unlinkSync(this.lockFile); } catch {}
    this._ownerToken = null;
  }

  emergencyStop(reason = "operator_emergency_stop") {
    this.emergencyStopped = true;
    if (this._activeTimer) {
      clearTimeout(this._activeTimer);
      this._activeTimer = null;
    }
    if (this._activeTimerReject) {
      const rej = this._activeTimerReject;
      this._activeTimerReject = null;
      rej(new Error(`EMERGENCY_STOP:${reason}`));
    }
    this._append({ type: "emergency_stop", reason });
  }

  _cancellableSleep(ms) {
    if (this.emergencyStopped) return Promise.reject(new Error("EMERGENCY_STOP:already_stopped"));
    return new Promise((resolve, reject) => {
      this._activeTimerReject = reject;
      this._activeTimer = setTimeout(() => {
        this._activeTimer = null;
        this._activeTimerReject = null;
        resolve();
      }, ms);
    });
  }

  readJournal() {
    if (!fs.existsSync(this.checkpointFile)) return { events: [], quarantinedTail: null };
    const raw = fs.readFileSync(this.checkpointFile, "utf8");
    const lines = raw.split(/\r?\n/).filter((l) => l.length > 0);
    const events = [];
    let quarantinedTail = null;
    for (let i = 0; i < lines.length; i++) {
      try {
        events.push(JSON.parse(lines[i]));
      } catch {
        // Truncated/corrupt final record: quarantine ambiguity while preserving earlier valid entries
        quarantinedTail = lines.slice(i).join("\n");
        fs.writeFileSync(this.quarantineFile, quarantinedTail + "\n", "utf8");
        const cleanBody = events.map((e) => JSON.stringify(e)).join("\n") + (events.length ? "\n" : "");
        fs.writeFileSync(this.checkpointFile, cleanBody, "utf8");
        this._append({ type: "journal_tail_quarantined", quarantinedBytes: quarantinedTail.length });
        break;
      }
    }
    return { events, quarantinedTail };
  }

  _replayState(events) {
    const completed = new Set();
    const committedDigestsByTask = new Map();
    const lastIntentByTask = new Map();
    let maxSpentUsd = 0;
    let sumTaskCosts = 0;
    let hasTaskSpendEvents = false;
    for (const ev of events) {
      if (ev.type === "task_spend" && Number.isFinite(Number(ev.costUsd))) {
        hasTaskSpendEvents = true;
        sumTaskCosts += Number(ev.costUsd);
      }
      if (Number.isFinite(Number(ev.spentUsd))) {
        maxSpentUsd = Math.max(maxSpentUsd, Number(ev.spentUsd));
      }
      if (ev.type === "task_committed" && ev.taskId) {
        completed.add(ev.taskId);
        committedDigestsByTask.set(ev.taskId, ev.afterDigests || null);
      } else if (ev.type === "task_rolled_back_lifo" && ev.taskId) {
        completed.delete(ev.taskId);
        committedDigestsByTask.delete(ev.taskId);
      }
      if (ev.taskId) lastIntentByTask.set(ev.taskId, ev);
    }
    const spentUsd = hasTaskSpendEvents ? Math.max(maxSpentUsd, sumTaskCosts) : maxSpentUsd;
    return { completed, committedDigestsByTask, lastIntentByTask, spentUsd };
  }

  _safeRollbackWal(wal) {
    for (let i = wal.length - 1; i >= 0; i--) {
      const entry = wal[i];
      if (!entry.written) continue;
      const full = path.join(this.repoRoot, entry.rel);
      const curDigest = fileDigest(full);
      if (entry.afterDigest !== null && curDigest !== entry.afterDigest) {
        this._append({ type: "rollback_conflict_skipped", file: entry.rel, expected: entry.afterDigest, actual: curDigest });
        continue;
      }
      if (!entry.existed) {
        if (fs.existsSync(full)) fs.unlinkSync(full);
      } else {
        fs.writeFileSync(full, entry.prev, "utf8");
      }
    }
  }

  loadCompletedTaskIds() {
    const { events } = this.readJournal();
    return this._replayState(events).completed;
  }

  rollbackAcceptedTasks(acceptedRecords) {
    const reversed = [...acceptedRecords].reverse();
    const report = [];
    for (const rec of reversed) {
      let conflict = false;
      for (const f of rec.files || []) {
        const full = path.join(this.repoRoot, f.rel);
        const curDigest = fileDigest(full);
        if (f.afterDigest && curDigest !== f.afterDigest) {
          conflict = true;
          this._append({ type: "rollback_conflict_stopped", taskId: rec.taskId, file: f.rel, expected: f.afterDigest, actual: curDigest });
          report.push({ taskId: rec.taskId, status: "stopped_conflict", file: f.rel });
          break;
        }
      }
      if (conflict) break;
      for (let i = (rec.files || []).length - 1; i >= 0; i--) {
        const f = rec.files[i];
        const full = path.join(this.repoRoot, f.rel);
        if (!f.existed) {
          if (fs.existsSync(full)) fs.unlinkSync(full);
        } else {
          fs.writeFileSync(full, f.prev, "utf8");
        }
      }
      this._append({ type: "task_rolled_back_lifo", taskId: rec.taskId });
      report.push({ taskId: rec.taskId, status: "rolled_back" });
    }
    return report;
  }

  async runQueue(tasks) {
    this.acquireLock();
    const { events, quarantinedTail } = this.readJournal();
    const { completed, committedDigestsByTask, lastIntentByTask, spentUsd } = this._replayState(events);
    this.spentUsd = Math.max(this.spentUsd, spentUsd);

    const results = [];
    const acceptedRecords = [];

    try {
      for (const task of tasks) {
        if (this.emergencyStopped) {
          results.push({ id: task.id, status: "emergency_stopped" });
          break;
        }
        if (completed.has(task.id)) {
          const expectedDigests = committedDigestsByTask.get(task.id);
          if (expectedDigests && typeof expectedDigests === "object") {
            const diverged = Object.entries(expectedDigests).find(
              ([rel, dig]) => dig !== null && fileDigest(path.join(this.repoRoot, rel)) !== dig,
            );
            if (diverged) {
              this._append({ type: "manual_edit_conflict", taskId: task.id, file: diverged[0], expected: diverged[1] });
              results.push({ id: task.id, status: "conflict_manual_edit", file: diverged[0] });
              continue;
            }
          }
          this._append({ type: "task_skipped_resumed", taskId: task.id });
          results.push({ id: task.id, status: "resumed_skipped" });
          continue;
        }

        const estCost = Number(task.estimatedCostUsd || 0);
        if (this.spentUsd + estCost > this.maxBudgetUsd + 1e-9) {
          this._append({ type: "budget_halted", taskId: task.id, spentUsd: this.spentUsd, maxBudgetUsd: this.maxBudgetUsd });
          results.push({ id: task.id, status: "budget_halted" });
          break;
        }

        // Reconcile against previous interrupted attempt (F03, F04, F09)
        const prevEv = lastIntentByTask.get(task.id);
        if (prevEv && prevEv.expectedAfterDigests && Object.keys(prevEv.expectedAfterDigests).length > 0) {
          const allMatchExpected = Object.entries(prevEv.expectedAfterDigests).every(
            ([rel, dig]) => fileDigest(path.join(this.repoRoot, rel)) === dig,
          );
          if (allMatchExpected) {
            const verified = task.verify ? await task.verify(this.repoRoot) : true;
            if (verified) {
              this._append({
                type: "task_committed",
                taskId: task.id,
                reconciledWithoutDuplicateApply: true,
                spentUsd: this.spentUsd,
                afterDigests: prevEv.expectedAfterDigests,
              });
              completed.add(task.id);
              committedDigestsByTask.set(task.id, prevEv.expectedAfterDigests);
              results.push({ id: task.id, status: "reconciled_committed" });
              continue;
            }
          }
        }
        if (prevEv && prevEv.baselineDigests) {
          const manualEdited = Object.entries(prevEv.baselineDigests).find(([rel, baseDig]) => {
            const cur = fileDigest(path.join(this.repoRoot, rel));
            const expAfter = prevEv.expectedAfterDigests?.[rel];
            return cur !== baseDig && cur !== expAfter;
          });
          if (manualEdited) {
            this._append({ type: "manual_edit_conflict", taskId: task.id, file: manualEdited[0] });
            results.push({ id: task.id, status: "conflict_manual_edit", file: manualEdited[0] });
            continue;
          }
        }

        const wal = [];
        const walByRel = new Map();
        const baselineDigests = {};
        const snapshotFile = (rel) => {
          if (walByRel.has(rel)) return walByRel.get(rel);
          const full = path.join(this.repoRoot, rel);
          const existed = fs.existsSync(full);
          const prev = existed ? fs.readFileSync(full, "utf8") : null;
          const entry = { rel, existed, prev, afterDigest: null, written: false };
          wal.push(entry);
          walByRel.set(rel, entry);
          baselineDigests[rel] = fileDigest(full);
          return entry;
        };
        for (const rel of task.targetFiles || []) {
          snapshotFile(rel);
        }

        this._append({
          type: "task_intent",
          taskId: task.id,
          targetFiles: task.targetFiles || [],
          baselineDigests,
          expectedAfterDigests: task.expectedAfterDigests || null,
        });

        let attempt = 0;
        let finalOutcome = null;
        while (attempt <= this.maxRetries) {
          if (this.emergencyStopped) {
            finalOutcome = { id: task.id, status: "emergency_stopped", attempts: attempt };
            break;
          }
          if (this.spentUsd + estCost > this.maxBudgetUsd + 1e-9) {
            this._append({ type: "budget_halted", taskId: task.id, attempt, spentUsd: this.spentUsd, maxBudgetUsd: this.maxBudgetUsd });
            finalOutcome = { id: task.id, status: "budget_halted", attempts: attempt };
            break;
          }
          attempt += 1;
          try {
            // Atomic staging: if task returns stagedFiles map, snapshot all keys before writing
            const res = await task.execute(this.repoRoot, { attempt, runner: this });
            const callCost = Number(res?.costUsd || 0);
            if (callCost > 0) {
              this.spentUsd += callCost;
              this._append({ type: "task_spend", taskId: task.id, attempt, costUsd: callCost, spentUsd: this.spentUsd });
            }
            if (this.emergencyStopped) {
              finalOutcome = { id: task.id, status: "emergency_stopped", attempts: attempt };
              break;
            }
            if (res?.retryable && attempt <= this.maxRetries) {
              if (this.spentUsd + estCost > this.maxBudgetUsd + 1e-9) {
                this._append({ type: "budget_halted", taskId: task.id, attempt, spentUsd: this.spentUsd, maxBudgetUsd: this.maxBudgetUsd });
                finalOutcome = { id: task.id, status: "budget_halted", attempts: attempt };
                break;
              }
              this._append({ type: "task_retry_scheduled", taskId: task.id, attempt, reason: res.reason });
              await this._cancellableSleep(this.retryDelayMs * attempt);
              continue;
            }
            if (res && res.ok) {
              if (res.stagedFiles) {
                const resolvedRoot = path.resolve(this.repoRoot) + path.sep;
                const declaredSet = new Set((task.targetFiles || []).map((f) => path.normalize(f)));
                const permitUndeclared = this.allowUndeclaredFiles || Boolean(task.allowUndeclaredFiles);
                for (const rel of Object.keys(res.stagedFiles)) {
                  const v = validateTargetPath(this.repoRoot, rel, {
                    allowedTargets: permitUndeclared ? null : task.targetFiles || [],
                  });
                  if (!v.ok) {
                    if (v.reason === "out_of_scope_target") {
                      this._append({
                        type: "undeclared_file_rejected",
                        taskId: task.id,
                        file: rel,
                        declaredTargets: task.targetFiles || [],
                      });
                      throw new Error(`undeclared_target_file:${rel}`);
                    }
                    throw new Error(`${v.reason}:${rel}`);
                  }
                  snapshotFile(rel);
                  const expectedBase = baselineDigests[rel] ?? null;
                  const curDigest = fileDigest(path.join(this.repoRoot, rel));
                  if (expectedBase !== curDigest) {
                    this._append({
                      type: "manual_edit_conflict",
                      taskId: task.id,
                      file: rel,
                      expected: expectedBase,
                      actual: curDigest,
                    });
                    throw new Error(`manual_edit_conflict:${rel}`);
                  }
                }
                for (const [rel, content] of Object.entries(res.stagedFiles)) {
                  const full = path.join(this.repoRoot, rel);
                  fs.mkdirSync(path.dirname(full), { recursive: true });
                  fs.writeFileSync(full, content, "utf8");
                  const entry = walByRel.get(rel);
                  entry.written = true;
                  entry.afterDigest = fileDigest(full);
                }
              }
              for (const entry of wal) {
                if (entry.written || entry.afterDigest === null) {
                  entry.afterDigest = fileDigest(path.join(this.repoRoot, entry.rel));
                }
              }
              const verified = task.verify ? await task.verify(this.repoRoot) : true;
              if (this.emergencyStopped) {
                this._safeRollbackWal(wal);
                finalOutcome = { id: task.id, status: "emergency_stopped", attempts: attempt };
                break;
              }
              if (!verified) {
                throw new Error("independent_verification_failed");
              }
              if (res.simulateCrashBeforeAck) {
                this._append({
                  type: "task_applied_pre_ack",
                  taskId: task.id,
                  baselineDigests,
                  expectedAfterDigests: Object.fromEntries(wal.map((w) => [w.rel, w.afterDigest])),
                });
                finalOutcome = { id: task.id, status: "interrupted_pre_ack", attempts: attempt };
                break;
              }
              if (res.simulateCrashAfterVerifyBeforeCommit) {
                this._append({
                  type: "task_verified_pre_commit",
                  taskId: task.id,
                  baselineDigests,
                  expectedAfterDigests: Object.fromEntries(wal.map((w) => [w.rel, w.afterDigest])),
                });
                finalOutcome = { id: task.id, status: "interrupted_pre_commit", attempts: attempt };
                break;
              }
              const afterDigests = Object.fromEntries(wal.map((w) => [w.rel, w.afterDigest]));
              this._append({
                type: "task_committed",
                taskId: task.id,
                attempts: attempt,
                spentUsd: this.spentUsd,
                afterDigests,
              });
              completed.add(task.id);
              committedDigestsByTask.set(task.id, afterDigests);
              acceptedRecords.push({ taskId: task.id, files: wal });
              finalOutcome = { id: task.id, status: "committed", attempts: attempt };
              break;
            } else {
              this._safeRollbackWal(wal);
              this._append({ type: "task_rolled_back", taskId: task.id, attempts: attempt, reason: res?.reason || "verification_failed" });
              finalOutcome = { id: task.id, status: "rolled_back", attempts: attempt, reason: res?.reason || "verification_failed" };
              break;
            }
          } catch (err) {
            const msg = String(err?.message || err);
            this._safeRollbackWal(wal);
            if (msg.startsWith("EMERGENCY_STOP:")) {
              finalOutcome = { id: task.id, status: "emergency_stopped", attempts: attempt, reason: msg };
              break;
            }
            if (err?.code === "ENOSPC") {
              this._append({ type: "storage_halted", taskId: task.id, reason: "ENOSPC" });
              finalOutcome = { id: task.id, status: "storage_halted", attempts: attempt, reason: "ENOSPC" };
              break;
            }
            this._append({ type: "task_rolled_back", taskId: task.id, attempts: attempt, reason: msg });
            finalOutcome = { id: task.id, status: "rolled_back", attempts: attempt, reason: msg };
            break;
          }
        }
        results.push(finalOutcome);
        if (finalOutcome?.status === "emergency_stopped" || finalOutcome?.status === "storage_halted" || finalOutcome?.status === "budget_halted") break;
      }
    } finally {
      this.releaseLock();
    }

    return {
      runId: this.runId,
      checkpointFile: this.checkpointFile,
      quarantinedTail: Boolean(quarantinedTail),
      spentUsd: this.spentUsd,
      acceptedRecords,
      results,
    };
  }
}

if (process.argv[1] && process.argv[1].endsWith("overnightRunner.mjs")) {
  const os = await import("node:os");
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "ssanj-overnight-"));
  try {
    fs.writeFileSync(path.join(dir, "USER_NOTES.md"), "UNRELATED_INTACT\n", "utf8");
    fs.writeFileSync(path.join(dir, "a.txt"), "orig-a\n", "utf8");
    fs.writeFileSync(path.join(dir, "b.txt"), "orig-b\n", "utf8");
    const runId = "selftest-1";
    const r1 = new OvernightRunner(dir, runId, { maxBudgetUsd: 0 });
    const pass1 = await r1.runQueue([
      { id: "T1", targetFiles: ["a.txt"], execute: async () => ({ ok: true, stagedFiles: { "a.txt": "fixed-a\n" }, costUsd: 0 }) },
      { id: "T2", targetFiles: ["b.txt"], execute: async () => ({ ok: false, reason: "test_failed", costUsd: 0 }) },
    ]);
    const r2 = new OvernightRunner(dir, runId, { maxBudgetUsd: 0 });
    const pass2 = await r2.runQueue([
      { id: "T1", targetFiles: ["a.txt"], execute: async () => { throw new Error("Should not re-run T1"); } },
      { id: "T2", targetFiles: ["b.txt"], execute: async () => ({ ok: true, stagedFiles: { "b.txt": "fixed-b\n" }, costUsd: 0 }) },
    ]);
    const ok =
      fs.readFileSync(path.join(dir, "a.txt"), "utf8") === "fixed-a\n" &&
      fs.readFileSync(path.join(dir, "b.txt"), "utf8") === "fixed-b\n" &&
      fs.readFileSync(path.join(dir, "USER_NOTES.md"), "utf8") === "UNRELATED_INTACT\n" &&
      pass1.results[1].status === "rolled_back" &&
      pass2.results[0].status === "resumed_skipped" &&
      pass2.results[1].status === "committed";
    console.log(JSON.stringify({ ok, pass1: pass1.results, pass2: pass2.results }, null, 2));
    if (!ok) process.exit(1);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}
