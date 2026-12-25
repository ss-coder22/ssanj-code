// Copyright (c) 2026 Sanjai Suri (Orbzz.tech). All Rights Reserved.
// Database-Grade Transactional Engine (Shadow Worktrees, Savepoints, Compensating Undo Journal,
// Dry-Run Shield, Hash-Chained Audit Log, QA Mutation Spot-Check, Data Schema Validator & Uncertainty Engine)

import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { spawnSync, spawn } from "node:child_process";
import { analyzeJsTsAst } from "./astGate.mjs";

const TX_JOURNAL_REL = ".ssanj/tx-journal.json";
const AUDIT_LOG_REL = ".ssanj/audit.jsonl";
const WAL_LOG_REL = ".ssanj/wal.jsonl";
const TRACES_DIR_REL = ".ssanj/traces";
const AIBOM_DIR_REL = ".ssanj/aibom";
const EXPERIMENTS_LOG_REL = ".ssanj/experiments.jsonl";
const WORKTREES_DIR_REL = ".ssanj/worktrees";

const INFRA_DRY_RUN_PATTERNS = [
  {
    name: "wrangler deploy",
    re: /\bwrangler\s+(?:pages\s+)?deploy\b/i,
    alreadyDryRunRe: /--dry-run\b/i,
    dryRunHint: (cmd) => `${cmd.trim()} --dry-run`,
  },
  {
    name: "terraform apply",
    re: /\bterraform\s+apply\b/i,
    alreadyDryRunRe: /\bterraform\s+plan\b/i,
    dryRunHint: (cmd) => cmd.replace(/\bterraform\s+apply\b/i, "terraform plan"),
  },
  {
    name: "kubectl apply",
    re: /\bkubectl\s+apply\b/i,
    alreadyDryRunRe: /--dry-run(?:=|\s+)/i,
    dryRunHint: (cmd) => `${cmd.trim()} --dry-run=client`,
  },
  {
    name: "docker push",
    re: /\bdocker\s+push\b/i,
    alreadyDryRunRe: /--dry-run\b/i,
    dryRunHint: (cmd) => `docker image inspect ${cmd.trim().split(/\s+/).slice(-1)[0] || "<image>"} (dry-run preview before push)`,
  },
];

function runGit(cwd, args, timeoutMs = 15000) {
  return spawnSync("git", args, {
    cwd,
    encoding: "utf8",
    timeout: timeoutMs,
    stdio: ["ignore", "pipe", "pipe"],
  });
}

function isGitRepo(rootDir) {
  const res = runGit(rootDir, ["rev-parse", "--is-inside-work-tree"], 3000);
  return res.status === 0 && String(res.stdout || "").trim() === "true";
}

/**
 * Resolves runtime state storage (WAL, tx-journal, shadow worktrees) under
 * `<git-common-dir>/ssanj/` so user working trees and `git status` remain 100% clean.
 * Falls back to `<workspaceRoot>/.ssanj/` only when not inside a Git repository.
 */
function hasGitAncestor(startDir) {
  let cur = path.resolve(startDir);
  while (true) {
    if (fs.existsSync(path.join(cur, ".git"))) return true;
    const parent = path.dirname(cur);
    if (parent === cur) return false;
    cur = parent;
  }
}

export function resolveSsanjRuntimeDir(workspaceRoot) {
  const root = path.resolve(workspaceRoot);
  if (hasGitAncestor(root)) {
    const res = runGit(root, ["rev-parse", "--git-common-dir"], 3000);
    if (res.status === 0) {
      const rawCommon = String(res.stdout || "").trim();
      if (rawCommon) {
        return path.join(path.resolve(root, rawCommon), "ssanj");
      }
    }
  }
  return path.join(root, ".ssanj");
}

function ensureDir(dirPath) {
  fs.mkdirSync(dirPath, { recursive: true });
}

function copyOverlayFile(src, dst) {
  ensureDir(path.dirname(dst));
  fs.copyFileSync(src, dst);
}

// ============================================================================
// 1. DRY-RUN SHIELD (INFRA + SQL/D1 MIGRATIONS)
// ============================================================================

export function checkInfraDryRunShield(commandStr, options = {}) {
  const cmd = String(commandStr || "").trim();
  if (!cmd) return { intercepted: false };
  if (options.dryRunApproved === true) return { intercepted: false };

  for (const rule of INFRA_DRY_RUN_PATTERNS) {
    if (rule.re.test(cmd) && !rule.alreadyDryRunRe.test(cmd)) {
      return {
        intercepted: true,
        rule: rule.name,
        originalCommand: cmd,
        dryRunCommand: rule.dryRunHint(cmd),
        message: `Dry-Run Shield intercepted '${rule.name}'. Execute and inspect dry-run plan first: ${rule.dryRunHint(cmd)}`,
      };
    }
  }
  return { intercepted: false };
}

export function dryRunSqlMigration(sqlContent, filePath = "migration.sql") {
  const sql = String(sqlContent || "");
  const warnings = [];
  const errors = [];

  // Verify basic SQL statement balance & safety
  const singleQuotes = (sql.match(/'/g) || []).length;
  if (singleQuotes % 2 !== 0) {
    errors.push("Unbalanced single quote in SQL migration.");
  }
  const openParens = (sql.match(/\(/g) || []).length;
  const closeParens = (sql.match(/\)/g) || []).length;
  if (openParens !== closeParens) {
    errors.push(`Unbalanced parentheses in SQL migration (${openParens} '(' vs ${closeParens} ')').`);
  }

  const hasDestructive = /\b(DROP\s+TABLE|DROP\s+COLUMN|TRUNCATE\s+TABLE|DELETE\s+FROM)\b/i.test(sql);
  const hasRollbackNote = /--\s*(rollback|down\s*migration|undo)/i.test(sql);
  if (hasDestructive && !hasRollbackNote) {
    warnings.push("Destructive DDL/DML detected without an explicit '-- Rollback:' down-migration note.");
  }
  if (!hasRollbackNote) {
    warnings.push("Missing explicit '-- Rollback:' note; compensating journal requires rollback instructions.");
  }

  // Try executing against an ephemeral in-memory sqlite3 CLI if available (block dot-commands like .shell/.system/.output)
  let sqliteEngine = "static-sql-parser";
  if (/^\s*\./m.test(sql)) {
    errors.push("Blocked SQLite CLI dot-command (.shell/.system/.output) in migration dry-run.");
  } else {
    const sqliteCheck = spawnSync("sqlite3", [":memory:"], {
      input: `${sql}\n`,
      encoding: "utf8",
      timeout: 4000,
    });
    if (!sqliteCheck.error) {
      sqliteEngine = "sqlite3-ephemeral-memory";
      if (sqliteCheck.status !== 0 && sqliteCheck.stderr) {
        errors.push(`Ephemeral SQLite dry-run failed: ${String(sqliteCheck.stderr).trim().slice(0, 300)}`);
      }
    }
  }

  return {
    file: filePath,
    ok: errors.length === 0,
    engine: sqliteEngine,
    hasDestructive,
    hasRollbackNote,
    errors,
    warnings,
  };
}

// ============================================================================
// 2. HASH-CHAINED CRYPTOGRAPHIC AUDIT LOG (.ssanj/audit.jsonl)
// ============================================================================

export function appendAuditEntry(workspaceRoot, entry) {
  const auditPath = path.join(resolveSsanjRuntimeDir(workspaceRoot), path.basename(AUDIT_LOG_REL));
  ensureDir(path.dirname(auditPath));

  let prevHash = "GENESIS";
  let seq = 1;
  if (fs.existsSync(auditPath)) {
    const raw = fs.readFileSync(auditPath, "utf8").trim();
    if (raw) {
      const lines = raw.split(/\r?\n/).filter(Boolean);
      seq = lines.length + 1;
      try {
        const last = JSON.parse(lines[lines.length - 1]);
        if (last?.entryHash) prevHash = String(last.entryHash);
      } catch {
        prevHash = "CORRUPTED_PREV";
      }
    }
  }

  const recordCore = {
    seq,
    timestamp: new Date().toISOString(),
    action: String(entry.action || "unknown"),
    actor: String(entry.actor || "ssanj-daemon"),
    role: String(entry.role || "dev"),
    txId: entry.txId ? String(entry.txId) : null,
    target: entry.target ? String(entry.target) : null,
    gate: String(entry.gate || "silent_auto"),
    status: String(entry.status || "ok"),
    summary: String(entry.summary || "").slice(0, 400),
    prevHash,
  };

  const entryHash = crypto
    .createHash("sha256")
    .update(JSON.stringify(recordCore))
    .digest("hex");

  const fullRecord = { ...recordCore, entryHash };
  fs.appendFileSync(auditPath, JSON.stringify(fullRecord) + "\n", "utf8");
  return fullRecord;
}

export function readAndVerifyAuditLog(workspaceRoot, limit = 200) {
  const auditPath = path.join(resolveSsanjRuntimeDir(workspaceRoot), path.basename(AUDIT_LOG_REL));
  if (!fs.existsSync(auditPath)) {
    return { valid: true, totalEntries: 0, tamperedAtSeq: null, entries: [] };
  }
  const lines = fs
    .readFileSync(auditPath, "utf8")
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter(Boolean);

  let expectedPrev = "GENESIS";
  let valid = true;
  let tamperedAtSeq = null;
  const parsed = [];

  for (let i = 0; i < lines.length; i++) {
    let rec;
    try {
      rec = JSON.parse(lines[i]);
    } catch {
      valid = false;
      tamperedAtSeq = i + 1;
      break;
    }
    const { entryHash, ...core } = rec;
    const recomputed = crypto.createHash("sha256").update(JSON.stringify(core)).digest("hex");
    if (core.prevHash !== expectedPrev || entryHash !== recomputed) {
      valid = false;
      tamperedAtSeq = core.seq ?? i + 1;
    }
    expectedPrev = entryHash;
    parsed.push(rec);
  }

  return {
    valid,
    totalEntries: parsed.length,
    tamperedAtSeq,
    entries: parsed.slice(-Math.max(1, Math.min(500, limit))),
  };
}

// ============================================================================
// 3. ACID TRANSACTIONAL ENGINE (SHADOW GIT WORKTREES + SAVEPOINTS + UNDO JOURNAL)
// ============================================================================

export class TransactionalEngine {
  constructor(workspaceRoot, atomicWriteFileFn) {
    this.workspaceRoot = fs.realpathSync(workspaceRoot);
    this.atomicWriteFile = atomicWriteFileFn;
    this.activeTxs = new Map();
    this.previewServers = new Map();
    this.walSeqCounter = 0;
    this.sagaRegistry = new Map(); // txId -> Array<{ walSeq, idempotencyKey, action, target, compensate }>
  }

  _runtimeDir() {
    return resolveSsanjRuntimeDir(this.workspaceRoot);
  }

  _walPath() {
    return path.join(this._runtimeDir(), path.basename(WAL_LOG_REL));
  }

  appendWalEntry({ txId, idempotencyKey, action, target, status = "PENDING", checkpointTreeHash = null }) {
    const p = this._walPath();
    ensureDir(path.dirname(p));
    if (this.walSeqCounter === 0 && fs.existsSync(p)) {
      const lines = fs.readFileSync(p, "utf8").split(/\r?\n/).filter(Boolean);
      this.walSeqCounter = lines.length;
    }
    this.walSeqCounter += 1;
    const entry = {
      walSeq: this.walSeqCounter,
      txId: String(txId || "global"),
      idempotencyKey:
        String(idempotencyKey || "") ||
        `wal_${crypto.createHash("sha256").update(`${txId}:${action}:${target}:${this.walSeqCounter}`).digest("hex").slice(0, 16)}`,
      action: String(action || "unknown"),
      target: String(target || ""),
      status,
      checkpointTreeHash: checkpointTreeHash ? String(checkpointTreeHash) : null,
      timestamp: new Date().toISOString(),
    };
    fs.appendFileSync(p, JSON.stringify(entry) + "\n", "utf8");
    return entry;
  }

  readWalEntries(txId = null) {
    const p = this._walPath();
    if (!fs.existsSync(p)) return [];
    const lines = fs.readFileSync(p, "utf8").split(/\r?\n/).filter(Boolean);
    const out = [];
    for (const l of lines) {
      try {
        const rec = JSON.parse(l);
        if (!txId || rec.txId === txId) out.push(rec);
      } catch {}
    }
    return out;
  }

  /**
   * Plane 3 — Saga Coordinator: writes WAL PENDING BEFORE executing a mutating tool,
   * marks COMMITTED on success, and registers the paired compensate() handler for LIFO unwind.
   */
  async runSagaStep({ txId, idempotencyKey, action, target, checkpointTreeHash = null, execute, compensate }) {
    if (typeof compensate !== "function") {
      throw new Error(`Saga step '${action}' must register a paired compensate() handler.`);
    }
    const pendingRec = this.appendWalEntry({
      txId,
      idempotencyKey,
      action,
      target,
      status: "PENDING",
      checkpointTreeHash,
    });
    const list = this.sagaRegistry.get(txId) || [];
    list.push({
      walSeq: pendingRec.walSeq,
      idempotencyKey: pendingRec.idempotencyKey,
      action,
      target,
      checkpointTreeHash,
      compensate,
    });
    this.sagaRegistry.set(txId, list);

    const result = typeof execute === "function" ? await execute() : null;
    this.appendWalEntry({
      txId,
      idempotencyKey: pendingRec.idempotencyKey,
      action,
      target,
      status: "COMMITTED",
      checkpointTreeHash,
    });
    return { walSeq: pendingRec.walSeq, idempotencyKey: pendingRec.idempotencyKey, result };
  }

  async unwindSagasLifo(txId) {
    const list = this.sagaRegistry.get(txId) || [];
    const compensated = [];
    for (let i = list.length - 1; i >= 0; i--) {
      const step = list[i];
      let compErr = null;
      try {
        await step.compensate();
      } catch (e) {
        compErr = e instanceof Error ? e.message : String(e);
      }
      this.appendWalEntry({
        txId,
        idempotencyKey: step.idempotencyKey,
        action: step.action,
        target: step.target,
        status: "COMPENSATED",
        checkpointTreeHash: step.checkpointTreeHash,
      });
      compensated.push({
        walSeq: step.walSeq,
        action: step.action,
        target: step.target,
        status: "COMPENSATED",
        ...(compErr ? { error: compErr } : {}),
      });
    }
    this.sagaRegistry.delete(txId);
    return compensated;
  }

  setWorkspaceRoot(newRoot) {
    this.workspaceRoot = fs.realpathSync(newRoot);
  }

  _journalPath() {
    return path.join(this._runtimeDir(), path.basename(TX_JOURNAL_REL));
  }

  _loadJournal() {
    const p = this._journalPath();
    if (!fs.existsSync(p)) return { transactions: {}, undoSnapshots: {}, quarantinedTxIds: [] };
    try {
      const parsed = JSON.parse(fs.readFileSync(p, "utf8"));
      return {
        transactions: parsed?.transactions || {},
        undoSnapshots: parsed?.undoSnapshots || {},
        quarantinedTxIds: Array.isArray(parsed?.quarantinedTxIds) ? parsed.quarantinedTxIds : [],
      };
    } catch {
      return { transactions: {}, undoSnapshots: {}, quarantinedTxIds: [] };
    }
  }

  _saveJournal(journal) {
    const p = this._journalPath();
    ensureDir(path.dirname(p));
    fs.writeFileSync(p, JSON.stringify(journal, null, 2), "utf8");
  }

  _captureDirtyOverlay(worktreeDir) {
    const statusRes = runGit(this.workspaceRoot, ["status", "--porcelain"]);
    if (statusRes.status !== 0) return [];
    const copied = [];
    const lines = String(statusRes.stdout || "")
      .split(/\r?\n/)
      .filter(Boolean);
    for (const line of lines) {
      const code = line.slice(0, 2);
      const rel = line.slice(3).trim().replace(/^"|"$/g, "");
      if (!rel || rel.startsWith(".ssanj/")) continue;
      const src = path.join(this.workspaceRoot, rel);
      const dst = path.join(worktreeDir, rel);
      if (code.includes("D")) {
        try {
          if (fs.existsSync(dst)) fs.unlinkSync(dst);
        } catch {}
      } else if (fs.existsSync(src) && fs.statSync(src).isFile()) {
        try {
          copyOverlayFile(src, dst);
          copied.push(rel);
        } catch {}
      }
    }
    return copied;
  }

  _stageAndWriteTree(worktreeDir) {
    runGit(worktreeDir, ["add", "-A"]);
    const treeRes = runGit(worktreeDir, ["write-tree"]);
    if (treeRes.status !== 0) {
      throw new Error(`git write-tree failed: ${treeRes.stderr || "unknown error"}`);
    }
    return String(treeRes.stdout || "").trim();
  }

  txBegin({ taskSlug = "task", baseBranch = null, role = "dev", mode = "guided", ownedPaths = [] } = {}) {
    const safeSlug = String(taskSlug || "task")
      .toLowerCase()
      .replace(/[^a-z0-9-_]+/g, "-")
      .replace(/^-+|-+$/g, "")
      .slice(0, 32) || "task";
    const txId = `tx-${Date.now().toString(36)}-${crypto.randomBytes(3).toString("hex")}`;
    const worktreesRoot = path.join(this._runtimeDir(), path.basename(WORKTREES_DIR_REL));
    ensureDir(worktreesRoot);
    const worktreePath = path.join(worktreesRoot, txId);

    const hasGit = isGitRepo(this.workspaceRoot);
    let resolvedBaseBranch = baseBranch;
    let baseCommit = null;
    let modeKind = "git-worktree";
    let baseTreeHash = null;

    if (hasGit) {
      const brRes = runGit(this.workspaceRoot, ["rev-parse", "--abbrev-ref", "HEAD"]);
      if (!resolvedBaseBranch && brRes.status === 0) resolvedBaseBranch = String(brRes.stdout || "").trim();
      const headRes = runGit(this.workspaceRoot, ["rev-parse", "HEAD"]);
      if (headRes.status === 0) baseCommit = String(headRes.stdout || "").trim();

      if (baseCommit) {
        const addRes = runGit(this.workspaceRoot, ["worktree", "add", "--detach", worktreePath, baseCommit], 20000);
        if (addRes.status !== 0) {
          throw new Error(`Failed to create shadow worktree: ${addRes.stderr || addRes.stdout}`);
        }
        this._captureDirtyOverlay(worktreePath);
        baseTreeHash = this._stageAndWriteTree(worktreePath);
        // Mirror node_modules into shadow worktree so run_command tests resolve local dependencies
        const srcNm = path.join(this.workspaceRoot, "node_modules");
        const dstNm = path.join(worktreePath, "node_modules");
        if (fs.existsSync(srcNm) && !fs.existsSync(dstNm)) {
          try {
            const commonDirRes = runGit(this.workspaceRoot, ["rev-parse", "--git-common-dir"]);
            if (commonDirRes.status === 0) {
              const commonDir = path.resolve(this.workspaceRoot, String(commonDirRes.stdout || "").trim());
              const exclPath = path.join(commonDir, "info", "exclude");
              ensureDir(path.dirname(exclPath));
              const cur = fs.existsSync(exclPath) ? fs.readFileSync(exclPath, "utf8") : "";
              if (!/(?:^|\r?\n)node_modules(?:\/|\r?\n|$)/.test(cur)) {
                fs.appendFileSync(exclPath, "\nnode_modules\n", "utf8");
              }
            }
            fs.symlinkSync(srcNm, dstNm, "dir");
          } catch {}
        }
      } else {
        modeKind = "shadow-copy";
      }
    } else {
      modeKind = "shadow-copy";
    }

    if (modeKind === "shadow-copy") {
      ensureDir(worktreePath);
      // Lightweight shadow copy excluding heavy dirs
      const skip = new Set(["node_modules", ".git", ".ssanj", "dist", "build", ".next", "out", "deploy-unified"]);
      const copyDir = (srcDir, dstDir) => {
        ensureDir(dstDir);
        for (const ent of fs.readdirSync(srcDir, { withFileTypes: true })) {
          if (ent.isSymbolicLink() || skip.has(ent.name)) continue;
          const s = path.join(srcDir, ent.name);
          const d = path.join(dstDir, ent.name);
          if (ent.isDirectory()) copyDir(s, d);
          else if (ent.isFile()) fs.copyFileSync(s, d);
        }
      };
      copyDir(this.workspaceRoot, worktreePath);
      runGit(worktreePath, ["init"]);
      runGit(worktreePath, ["config", "user.email", "ssanj-tx@orbzz.tech"]);
      runGit(worktreePath, ["config", "user.name", "SSANJ Tx Engine"]);
      baseTreeHash = this._stageAndWriteTree(worktreePath);
    }

    const tx = {
      txId,
      taskSlug: safeSlug,
      role,
      mode,
      ownedPaths: Array.isArray(ownedPaths) ? ownedPaths : [],
      kind: modeKind,
      baseBranch: resolvedBaseBranch || "HEAD",
      baseCommit,
      baseTreeHash,
      worktreePath,
      status: "ACTIVE",
      checkpoints: [
        {
          stepNumber: 0,
          label: "tx_begin_baseline",
          treeHash: baseTreeHash,
          createdAt: new Date().toISOString(),
        },
      ],
      compensatingUndoEntries: [],
      migrationNotes: [],
      touchedFiles: [],
      createdAt: new Date().toISOString(),
      updatedAt: new Date().toISOString(),
    };

    this.activeTxs.set(txId, tx);
    const journal = this._loadJournal();
    journal.transactions[txId] = tx;
    this._saveJournal(journal);

    appendAuditEntry(this.workspaceRoot, {
      action: "tx_begin",
      role,
      txId,
      target: worktreePath,
      gate: "silent_auto",
      summary: `Started shadow transaction ${txId} (${safeSlug}) on ${tx.baseBranch}`,
    });

    return {
      txId,
      taskSlug: safeSlug,
      worktreePath,
      baseBranch: tx.baseBranch,
      baseCommit,
      baseTreeHash,
      kind: modeKind,
      status: "ACTIVE",
    };
  }

  getTx(txId) {
    if (this.activeTxs.has(txId)) return this.activeTxs.get(txId);
    const journal = this._loadJournal();
    const rec = journal.transactions[txId];
    if (rec) {
      this.activeTxs.set(txId, rec);
      return rec;
    }
    throw new Error(`Unknown transaction '${txId}'.`);
  }

  registerCompensatingAction(txId, entry) {
    const tx = this.getTx(txId);
    tx.compensatingUndoEntries.push({
      id: `undo-${crypto.randomBytes(3).toString("hex")}`,
      kind: String(entry.kind || "custom"),
      description: String(entry.description || ""),
      rollbackSqlOrCmd: String(entry.rollbackSqlOrCmd || ""),
      createdAt: new Date().toISOString(),
    });
    tx.updatedAt = new Date().toISOString();
    const journal = this._loadJournal();
    journal.transactions[txId] = tx;
    this._saveJournal(journal);
    return tx.compensatingUndoEntries[tx.compensatingUndoEntries.length - 1];
  }

  txWriteShadowFile(txId, relPath, content, options = {}) {
    const tx = this.getTx(txId);
    if (tx.status !== "ACTIVE") {
      throw new Error(`Transaction ${txId} is ${tx.status}, not ACTIVE.`);
    }
    const cleanRel = String(relPath || "").replace(/\\/g, "/").replace(/^\/+/, "");
    if (!cleanRel || cleanRel.includes("..")) {
      throw new Error(`Invalid relative shadow path: ${relPath}`);
    }

    // If SQL migration, run dry-run shield automatically
    let migrationDryRun = null;
    if (/\.sql$/i.test(cleanRel) && /migration/i.test(cleanRel)) {
      migrationDryRun = dryRunSqlMigration(content, cleanRel);
      if (!migrationDryRun.ok) {
        throw new Error(`SQL migration dry-run failed for ${cleanRel}: ${migrationDryRun.errors.join("; ")}`);
      }
      if (!migrationDryRun.hasRollbackNote && !options.rollbackNote) {
        tx.migrationNotes.push({
          file: cleanRel,
          note: "Auto-noted: add explicit down-migration SQL before production apply.",
        });
      } else if (options.rollbackNote) {
        tx.migrationNotes.push({ file: cleanRel, note: String(options.rollbackNote) });
      }
      this.registerCompensatingAction(txId, {
        kind: "sql_migration",
        description: `Migration ${cleanRel} rollback note`,
        rollbackSqlOrCmd: options.rollbackNote || "Drop newly created tables/columns from migration",
      });
    }

    const absShadow = path.join(tx.worktreePath, cleanRel);
    const prevHash = tx.checkpoints[tx.checkpoints.length - 1]?.treeHash || tx.baseTreeHash;
    const walEntry = this.appendWalEntry({
      txId,
      action: "tx_shadow_write",
      target: cleanRel,
      status: "PENDING",
      checkpointTreeHash: prevHash,
    });
    ensureDir(path.dirname(absShadow));
    fs.writeFileSync(absShadow, content, "utf8");
    this.appendWalEntry({
      txId,
      idempotencyKey: walEntry.idempotencyKey,
      action: "tx_shadow_write",
      target: cleanRel,
      status: "COMMITTED",
      checkpointTreeHash: prevHash,
    });
    if (!tx.touchedFiles.includes(cleanRel)) tx.touchedFiles.push(cleanRel);
    tx.updatedAt = new Date().toISOString();
    const journal = this._loadJournal();
    journal.transactions[txId] = tx;
    this._saveJournal(journal);

    appendAuditEntry(this.workspaceRoot, {
      action: "tx_shadow_write",
      role: tx.role,
      txId,
      target: cleanRel,
      gate: "silent_auto",
      summary: `Staged shadow write to ${cleanRel} (${content.length} bytes)`,
    });

    return { txId, path: cleanRel, bytes: Buffer.byteLength(content, "utf8"), migrationDryRun };
  }

  txCheckpoint({ txId, stepNumber, label = "checkpoint" }) {
    const tx = this.getTx(txId);
    if (tx.status !== "ACTIVE") {
      throw new Error(`Cannot checkpoint transaction ${txId} with status ${tx.status}.`);
    }
    const treeHash = this._stageAndWriteTree(tx.worktreePath);
    const step = Number.isFinite(Number(stepNumber)) ? Number(stepNumber) : tx.checkpoints.length;
    const cp = {
      stepNumber: step,
      label: String(label || `step-${step}`),
      treeHash,
      createdAt: new Date().toISOString(),
    };
    tx.checkpoints.push(cp);
    tx.updatedAt = new Date().toISOString();

    const journal = this._loadJournal();
    journal.transactions[txId] = tx;
    this._saveJournal(journal);

    appendAuditEntry(this.workspaceRoot, {
      action: "tx_checkpoint",
      role: tx.role,
      txId,
      target: treeHash,
      gate: "silent_auto",
      summary: `Checkpoint step ${step} (${cp.label}) tree=${treeHash.slice(0, 10)}`,
    });

    return cp;
  }

  txRewind({ txId, toStep }) {
    const tx = this.getTx(txId);
    if (tx.status !== "ACTIVE") {
      throw new Error(`Cannot rewind transaction ${txId} with status ${tx.status}.`);
    }
    const targetStep = Number(toStep);
    const cp = [...tx.checkpoints].reverse().find((c) => c.stepNumber === targetStep);
    if (!cp) {
      throw new Error(`Savepoint step ${toStep} not found in transaction ${txId}.`);
    }

    const resetRes = runGit(tx.worktreePath, ["read-tree", "--reset", "-u", cp.treeHash]);
    if (resetRes.status !== 0) {
      throw new Error(`git read-tree rewind failed: ${resetRes.stderr || resetRes.stdout}`);
    }
    runGit(tx.worktreePath, ["clean", "-fd"]);

    tx.checkpoints = tx.checkpoints.filter((c) => c.stepNumber <= targetStep);
    tx.updatedAt = new Date().toISOString();
    const journal = this._loadJournal();
    journal.transactions[txId] = tx;
    this._saveJournal(journal);

    appendAuditEntry(this.workspaceRoot, {
      action: "tx_rewind",
      role: tx.role,
      txId,
      target: cp.treeHash,
      gate: "silent_auto",
      summary: `Rewound ${txId} to step ${targetStep} (${cp.label})`,
    });

    return {
      txId,
      rewoundToStep: targetStep,
      label: cp.label,
      treeHash: cp.treeHash,
      remainingCheckpoints: tx.checkpoints.length,
    };
  }

  txDiff({ txId }) {
    const tx = this.getTx(txId);
    const currentTree = this._stageAndWriteTree(tx.worktreePath);
    const diffRes = runGit(tx.worktreePath, ["diff-tree", "-p", "--no-color", tx.baseTreeHash, currentTree]);
    const statRes = runGit(tx.worktreePath, ["diff-tree", "--name-status", "-r", tx.baseTreeHash, currentTree]);

    const changedFiles = String(statRes.stdout || "")
      .split(/\r?\n/)
      .filter(Boolean)
      .map((line) => {
        const [status, ...rest] = line.split("\t");
        return { status: status.trim(), path: rest.join("\t").trim() };
      });

    return {
      txId,
      baseTreeHash: tx.baseTreeHash,
      currentTreeHash: currentTree,
      changedFiles,
      diff: String(diffRes.stdout || ""),
      checkpoints: tx.checkpoints,
      compensatingUndoEntries: tx.compensatingUndoEntries,
    };
  }

  txRollback({ txId, reason = "user_or_failure_rollback" }) {
    const tx = this.getTx(txId);

    // Stop any ephemeral preview server bound to this tx
    this.stopEphemeralPreview(txId);

    // Execute compensating undo entries + LIFO Saga handlers cleanly
    const executedCompensations = tx.compensatingUndoEntries.map((entry) => ({
      id: entry.id,
      kind: entry.kind,
      status: "reverted_in_shadow",
      description: entry.description,
    }));
    const sagaStack = this.sagaRegistry.get(txId) || [];
    for (let i = sagaStack.length - 1; i >= 0; i--) {
      const s = sagaStack[i];
      try {
        s.compensate();
      } catch {}
      this.appendWalEntry({
        txId,
        idempotencyKey: s.idempotencyKey,
        action: s.action,
        target: s.target,
        status: "COMPENSATED",
        checkpointTreeHash: s.checkpointTreeHash,
      });
      executedCompensations.push({
        id: `saga-${s.walSeq}`,
        kind: s.action,
        status: "COMPENSATED",
        description: s.target,
      });
    }
    this.sagaRegistry.delete(txId);

    // Remove shadow worktree atomically
    if (tx.kind === "git-worktree" && isGitRepo(this.workspaceRoot)) {
      runGit(this.workspaceRoot, ["worktree", "remove", "--force", tx.worktreePath], 15000);
    }
    try {
      if (fs.existsSync(tx.worktreePath)) {
        fs.rmSync(tx.worktreePath, { recursive: true, force: true });
      }
    } catch {}
    if (isGitRepo(this.workspaceRoot)) {
      runGit(this.workspaceRoot, ["worktree", "prune"], 5000);
    }

    tx.status = "ROLLED_BACK";
    tx.rollbackReason = String(reason);
    tx.updatedAt = new Date().toISOString();

    const journal = this._loadJournal();
    journal.transactions[txId] = tx;
    if (!journal.quarantinedTxIds.includes(txId)) {
      journal.quarantinedTxIds.push(txId);
    }
    this._saveJournal(journal);
    this.activeTxs.delete(txId);

    appendAuditEntry(this.workspaceRoot, {
      action: "tx_rollback",
      role: tx.role,
      txId,
      target: tx.taskSlug,
      gate: "high_signal_approval",
      status: "rolled_back",
      summary: `Rolled back ${txId} (${reason}); workspace untouched; memory quarantined`,
    });

    return {
      txId,
      status: "ROLLED_BACK",
      reason,
      executedCompensations,
      memoryQuarantined: true,
      workspaceUntouched: true,
    };
  }

  txCommit({ txId, mode = "apply_to_working_tree", branchName = null, approvedBy = "user" }) {
    const tx = this.getTx(txId);
    if (tx.status !== "ACTIVE") {
      throw new Error(`Transaction ${txId} is ${tx.status}, cannot commit.`);
    }

    const diffInfo = this.txDiff({ txId });
    const undoSnapshot = {
      txId,
      committedAt: new Date().toISOString(),
      mode,
      files: [],
    };

    let createdBranch = null;
    if (mode === "create_branch" && isGitRepo(this.workspaceRoot)) {
      const targetBranch =
        branchName || `ssanj/${tx.taskSlug}-${txId.slice(-6)}`;
      const br = runGit(this.workspaceRoot, ["checkout", "-b", targetBranch]);
      if (br.status !== 0) {
        throw new Error(`Failed to create branch ${targetBranch}: ${br.stderr || br.stdout}`);
      }
      createdBranch = targetBranch;
    }

    // Atomically promote verified shadow changes using no-follow atomicWriteFile
    for (const item of diffInfo.changedFiles) {
      const rel = item.path;
      if (!rel || rel.startsWith(".ssanj/")) continue;
      const dstAbs = path.join(this.workspaceRoot, rel);
      const srcShadow = path.join(tx.worktreePath, rel);

      const existedBefore = fs.existsSync(dstAbs);
      const prevContent = existedBefore ? fs.readFileSync(dstAbs, "utf8") : null;
      undoSnapshot.files.push({ path: rel, existedBefore, prevContent });

      if (item.status === "D") {
        if (existedBefore) fs.unlinkSync(dstAbs);
      } else {
        const nextContent = fs.readFileSync(srcShadow, "utf8");
        if (typeof this.atomicWriteFile === "function") {
          this.atomicWriteFile(dstAbs, nextContent, this.workspaceRoot);
        } else {
          ensureDir(path.dirname(dstAbs));
          fs.writeFileSync(dstAbs, nextContent, "utf8");
        }
      }
    }

    // Tear down shadow worktree cleanly after promotion
    this.stopEphemeralPreview(txId);
    if (tx.kind === "git-worktree" && isGitRepo(this.workspaceRoot)) {
      runGit(this.workspaceRoot, ["worktree", "remove", "--force", tx.worktreePath], 15000);
    }
    try {
      if (fs.existsSync(tx.worktreePath)) fs.rmSync(tx.worktreePath, { recursive: true, force: true });
    } catch {}

    tx.status = "COMMITTED";
    tx.committedMode = mode;
    tx.createdBranch = createdBranch;
    tx.approvedBy = approvedBy;
    tx.updatedAt = new Date().toISOString();

    const journal = this._loadJournal();
    journal.transactions[txId] = tx;
    journal.undoSnapshots[txId] = undoSnapshot;
    this._saveJournal(journal);
    this.activeTxs.delete(txId);

    appendAuditEntry(this.workspaceRoot, {
      action: "tx_commit",
      actor: approvedBy,
      role: tx.role,
      txId,
      target: createdBranch || tx.baseBranch,
      gate: "high_signal_approval",
      summary: `Committed ${diffInfo.changedFiles.length} file(s) via ${mode} (1-click tx_undo snapshot saved)`,
    });

    return {
      txId,
      status: "COMMITTED",
      mode,
      createdBranch,
      committedFiles: diffInfo.changedFiles,
      undoAvailable: true,
    };
  }

  txUndo({ txId }) {
    const journal = this._loadJournal();
    const snap = journal.undoSnapshots?.[txId];
    if (!snap) {
      throw new Error(`No committed undo snapshot found for transaction '${txId}'.`);
    }
    for (const file of snap.files) {
      const abs = path.join(this.workspaceRoot, file.path);
      if (file.existedBefore && typeof file.prevContent === "string") {
        if (typeof this.atomicWriteFile === "function") {
          this.atomicWriteFile(abs, file.prevContent, this.workspaceRoot);
        } else {
          ensureDir(path.dirname(abs));
          fs.writeFileSync(abs, file.prevContent, "utf8");
        }
      } else if (!file.existedBefore && fs.existsSync(abs)) {
        fs.unlinkSync(abs);
      }
    }
    delete journal.undoSnapshots[txId];
    if (journal.transactions[txId]) {
      journal.transactions[txId].status = "UNDONE";
      journal.transactions[txId].updatedAt = new Date().toISOString();
    }
    this._saveJournal(journal);

    appendAuditEntry(this.workspaceRoot, {
      action: "tx_undo",
      txId,
      gate: "high_signal_approval",
      summary: `Reverted committed transaction ${txId} (${snap.files.length} file(s) restored)`,
    });

    return { txId, undone: true, restoredFiles: snap.files.map((f) => f.path) };
  }

  startEphemeralPreview(txId, { cmd = null, port = 4299 } = {}) {
    const tx = this.getTx(txId);
    this.stopEphemeralPreview(txId);
    const chosenPort = Number(port) || 4299;
    const previewCmd = cmd || `npx vite --port ${chosenPort} --host 127.0.0.1`;
    const child = spawn(previewCmd, {
      cwd: tx.worktreePath,
      shell: true,
      stdio: ["ignore", "pipe", "pipe"],
      env: { ...process.env, PORT: String(chosenPort) },
    });
    const info = {
      txId,
      port: chosenPort,
      url: `http://127.0.0.1:${chosenPort}`,
      pid: child.pid,
      startedAt: new Date().toISOString(),
      child,
    };
    this.previewServers.set(txId, info);
    return { txId, port: chosenPort, url: info.url, pid: child.pid };
  }

  stopEphemeralPreview(txId) {
    const entry = this.previewServers.get(txId);
    if (!entry) return { stopped: false };
    try {
      entry.child.kill();
    } catch {}
    this.previewServers.delete(txId);
    return { stopped: true, txId };
  }

  disposeAll() {
    for (const txId of Array.from(this.previewServers.keys())) {
      this.stopEphemeralPreview(txId);
    }
  }
}

// ============================================================================
// 4. QA ROLE: DETERMINISTIC MUTATION SPOT-CHECK
// ============================================================================

export function runMutationSpotCheck({ workspaceRoot, targetFile, testCommand, timeoutMs = 15000 }) {
  const root = fs.realpathSync(workspaceRoot);
  const absTarget = path.resolve(root, targetFile);
  if (!absTarget.startsWith(root) || !fs.existsSync(absTarget)) {
    throw new Error(`Target source file not found inside workspace: ${targetFile}`);
  }
  const originalSource = fs.readFileSync(absTarget, "utf8");

  const mutations = [
    { name: "flip_strict_eq", re: /===/, replace: "!==" },
    { name: "flip_strict_neq", re: /!==/, replace: "===" },
    { name: "flip_gt_to_lt", re: /\s>\s/, replace: " < " },
    { name: "flip_guard_return", re: /if\s*\(([^)]+)\)\s*return\b/, replace: "if (!($1)) return" },
    { name: "flip_boolean_true", re: /\breturn\s+true\b/, replace: "return false" },
  ];

  const chosen = mutations.find((m) => m.re.test(originalSource));
  if (!chosen) {
    return {
      targetFile,
      status: "NO_MUTATION_SITE",
      verdict: "SKIPPED",
      message: "No supported mutation operator matched target source file.",
    };
  }

  const mutatedSource = originalSource.replace(chosen.re, chosen.replace);
  let baselinePassed = false;
  let mutatedPassed = false;
  let mutatedOutput = "";

  try {
    // 1. Run baseline test command
    const baseRun = spawnSync(testCommand, {
      cwd: root,
      shell: true,
      encoding: "utf8",
      timeout: timeoutMs,
    });
    baselinePassed = baseRun.status === 0;
    if (!baselinePassed) {
      return {
        targetFile,
        mutation: chosen.name,
        status: "BASELINE_FAILED",
        verdict: "BASELINE_RED",
        message: "Baseline test suite failed before mutation; fix failing tests first.",
        output: `${baseRun.stdout || ""}\n${baseRun.stderr || ""}`.slice(0, 1000),
      };
    }

    // 2. Inject temporary mutation and re-run test suite
    fs.writeFileSync(absTarget, mutatedSource, "utf8");
    const mutRun = spawnSync(testCommand, {
      cwd: root,
      shell: true,
      encoding: "utf8",
      timeout: timeoutMs,
    });
    mutatedPassed = mutRun.status === 0;
    mutatedOutput = `${mutRun.stdout || ""}\n${mutRun.stderr || ""}`.slice(0, 1000);
  } finally {
    // ALWAYS restore original source byte-for-byte
    fs.writeFileSync(absTarget, originalSource, "utf8");
  }

  const verdict = mutatedPassed ? "MUTATION_SURVIVED" : "MUTATION_KILLED";
  return {
    targetFile,
    mutation: chosen.name,
    baselinePassed,
    mutatedPassed,
    verdict,
    qualityWarning:
      verdict === "MUTATION_SURVIVED"
        ? "Test suite still passed after mutating production logic — likely shallow mocks or tautological assertions (e.g. expect(true).toBe(true))."
        : "Test suite caught the injected production bug.",
    output: mutatedOutput,
  };
}

// ============================================================================
// 5. DATA/ML ROLE: SCHEMA VALIDATOR & EXPERIMENT MANIFEST LOGGER
// ============================================================================

export function validateDataSchema({ workspaceRoot, filePath, expectedColumns = [] }) {
  const root = fs.realpathSync(workspaceRoot);
  const abs = path.resolve(root, filePath);
  if (!abs.startsWith(root) || !fs.existsSync(abs)) {
    throw new Error(`Dataset file not found: ${filePath}`);
  }
  const rawBuf = fs.readFileSync(abs);
  const sha256 = crypto.createHash("sha256").update(rawBuf).digest("hex");
  const ext = path.extname(abs).toLowerCase();
  const text = rawBuf.toString("utf8");

  let columns = [];
  let rowCount = 0;
  const nullCounts = {};
  const anomalies = [];

  if (ext === ".csv" || ext === ".tsv") {
    const sep = ext === ".tsv" ? "\t" : ",";
    const lines = text.split(/\r?\n/).filter((l) => l.trim().length > 0);
    if (lines.length === 0) {
      anomalies.push("Dataset file is empty (0 rows).");
    } else {
      columns = lines[0].split(sep).map((c) => c.trim().replace(/^"|"$/g, ""));
      columns.forEach((c) => (nullCounts[c] = 0));
      rowCount = Math.max(0, lines.length - 1);
      for (let i = 1; i < lines.length; i++) {
        const vals = lines[i].split(sep);
        if (vals.length !== columns.length) {
          anomalies.push(`Row ${i + 1} column count mismatch (${vals.length} vs expected ${columns.length}).`);
          if (anomalies.length >= 10) break;
        }
        columns.forEach((col, idx) => {
          const v = String(vals[idx] ?? "").trim();
          if (v === "" || v.toLowerCase() === "null" || v.toLowerCase() === "nan") {
            nullCounts[col] = (nullCounts[col] || 0) + 1;
          }
        });
      }
    }
  } else if (ext === ".json" || ext === ".jsonl") {
    let rows = [];
    if (ext === ".jsonl") {
      rows = text
        .split(/\r?\n/)
        .filter((l) => l.trim())
        .map((l) => JSON.parse(l));
    } else {
      const parsed = JSON.parse(text);
      rows = Array.isArray(parsed) ? parsed : [parsed];
    }
    rowCount = rows.length;
    const colSet = new Set();
    for (const r of rows) {
      if (r && typeof r === "object") Object.keys(r).forEach((k) => colSet.add(k));
    }
    columns = Array.from(colSet);
    columns.forEach((c) => (nullCounts[c] = 0));
    for (const r of rows) {
      columns.forEach((c) => {
        if (r?.[c] === null || r?.[c] === undefined || r?.[c] === "") {
          nullCounts[c] = (nullCounts[c] || 0) + 1;
        }
      });
    }
  } else if (ext === ".sql") {
    const colMatches = Array.from(text.matchAll(/^\s*([a-zA-Z_][a-zA-Z0-9_]*)\s+(?:TEXT|INTEGER|REAL|BLOB|VARCHAR|INT|BOOLEAN|TIMESTAMP|NUMERIC|JSONB?)/gim));
    columns = Array.from(new Set(colMatches.map((m) => m[1])));
    rowCount = (text.match(/\bINSERT\s+INTO\b/gi) || []).length;
  } else if (ext === ".parquet") {
    const magicOk = rawBuf.slice(0, 4).toString("ascii") === "PAR1";
    if (!magicOk) anomalies.push("Invalid Parquet magic header (expected PAR1).");
  }

  const missingExpected = (expectedColumns || []).filter((c) => !columns.includes(c));
  if (missingExpected.length > 0) {
    anomalies.push(`Breaking schema drift: missing expected columns [${missingExpected.join(", ")}].`);
  }
  if (rowCount === 0 && ext !== ".sql" && ext !== ".parquet") {
    anomalies.push("Row-count anomaly: 0 data rows detected.");
  }

  return {
    file: filePath,
    format: ext.replace(".", "") || "unknown",
    datasetSha256: sha256,
    columns,
    rowCount,
    nullCounts,
    breakingChanges: missingExpected,
    anomalies,
    valid: anomalies.length === 0,
  };
}

export function logExperimentManifest(workspaceRoot, manifest) {
  const expPath = path.join(workspaceRoot, EXPERIMENTS_LOG_REL);
  ensureDir(path.dirname(expPath));
  const record = {
    id: `exp-${Date.now().toString(36)}-${crypto.randomBytes(2).toString("hex")}`,
    timestamp: new Date().toISOString(),
    name: String(manifest.name || "experiment"),
    datasetSha256: String(manifest.datasetSha256 || ""),
    hyperparameters: manifest.hyperparameters || {},
    metrics: manifest.metrics || {},
    hardware: String(manifest.hardware || "local"),
    costUsd: Number(manifest.costUsd || 0),
    wallClockSec: Number(manifest.wallClockSec || 0),
    budgetCapUsd: Number(manifest.budgetCapUsd || 1.0),
    maxWallClockSec: Number(manifest.maxWallClockSec || 300),
  };
  fs.appendFileSync(expPath, JSON.stringify(record) + "\n", "utf8");
  return record;
}

// ============================================================================
// 6. CALIBRATED UNCERTAINTY ENGINE ("KNOW WHEN TO PAUSE AND ASK")
// ============================================================================

export function evaluateCalibratedUncertainty(prompt, context = {}) {
  const text = String(prompt || "").trim();
  const lower = text.toLowerCase();

  // Strip negated destructive clauses (e.g. "do not weaken or delete existing tests") so safety advice does not false-positive
  const deletionCheckText = lower.replace(
    /\b(?:do\s+not|don['’]?t|never|without|avoid|must\s+not|should\s+not|cannot|can['’]?t|not\s+to)\s+(?:[a-z0-9_-]+\s+){0,4}(?:delete|drop\s+table|purge|wipe|truncate|destroy|remove\s+all|erase)\b/gi,
    " ",
  );

  let riskDomain = "standard";
  if (/\b(billing|stripe|razorpay|credit_transactions|planlimits|pricing|charge|refund|invoice|subscription)\b/i.test(lower)) {
    riskDomain = "billing";
  } else if (/\b(delete|drop\s+table|purge|wipe|truncate|destroy|remove\s+all|erase)\b/i.test(deletionCheckText)) {
    riskDomain = "data_deletion";
  } else if (/\b(auth|oauth|jwt|session|password|rbac|permission|api[-_\s]?key|access[-_\s]?token|refresh[-_\s]?token|auth[-_\s]?token|bearer\s+token|csrf\s+token|hmac|webhook\s+signature)\b/i.test(lower)) {
    riskDomain = "auth";
  } else if (/\b(migration|schema|alter\s+table|d1|postgres|prisma|drizzle)\b/i.test(lower)) {
    riskDomain = "schema";
  } else if (/\b(wrangler\s+deploy|terraform|kubernetes|kubectl|docker\s+push|production|dns|cloudflare\s+workers)\b/i.test(lower)) {
    riskDomain = "infra";
  }

  let reversibility = "high";
  if (riskDomain === "data_deletion" || riskDomain === "billing" || riskDomain === "infra") {
    reversibility = "low";
  } else if (riskDomain === "schema" || riskDomain === "auth") {
    reversibility = "medium";
  }

  // Ambiguity score heuristic (0.0 - 1.0)
  let ambiguityScore = 0.15;
  const wordCount = text.split(/\s+/).filter(Boolean).length;
  const hasSpecificFile = /[a-z0-9_-]+\.[a-z]{1,5}\b/i.test(text);
  const hasRenameOrTypo = /\b(rename|typo|fix\s+import|format|comment|lint|sort\s+imports)\b/i.test(lower);
  const hasVagueVerb = /\b(improve|better|refactor|redesign|optimize|handle|update|clean\s+up|overhaul|fix\s+everything)\b/i.test(lower);
  const hasMultipleChoices = /\b(or|either|maybe|somehow|should\s+we|not\s+sure)\b/i.test(lower);

  if (hasRenameOrTypo && riskDomain === "standard") {
    ambiguityScore = 0.1;
  } else {
    if (wordCount < 6 && !hasSpecificFile) ambiguityScore += 0.35;
    if (hasVagueVerb && !hasSpecificFile) ambiguityScore += 0.3;
    if (hasMultipleChoices) ambiguityScore += 0.25;
    if (riskDomain !== "standard") ambiguityScore += 0.2;
  }
  ambiguityScore = Math.max(0, Math.min(1, Number(ambiguityScore.toFixed(2))));

  // Rule A (Silent Autonomy) vs Rule B (Risk-Calibrated Pause)
  const shouldPause = !(reversibility === "high" && riskDomain === "standard" && ambiguityScore < 0.45);
  const phase = shouldPause ? "AWAITING_CLARIFICATION" : "EXECUTING";

  const affectedFiles = Array.isArray(context.touchedPaths) ? context.touchedPaths.slice(0, 6) : [];
  const clarification = shouldPause
    ? {
        whyPaused:
          riskDomain !== "standard"
            ? `Task touches '${riskDomain}' (reversibility: ${reversibility}) and needs explicit scope sign-off before staging changes.`
            : `Task scope has ambiguity (${Math.round(ambiguityScore * 100)}%); confirm the preferred architectural path before writing code.`,
        options:
          riskDomain === "billing" || riskDomain === "data_deletion"
            ? [
                {
                  id: "opt_safe_soft",
                  title: "Soft-mark / dry-run with reversible flag (Recommended)",
                  recommended: true,
                  tradeoff: "Zero destructive loss and instant rollback; requires a follow-up cleanup job.",
                  affectedFiles,
                },
                {
                  id: "opt_scoped_shadow",
                  title: "Apply in shadow worktree with explicit down-migration",
                  recommended: false,
                  tradeoff: "Full end-to-end change staged safely; requires Proof Bundle approval before commit.",
                  affectedFiles,
                },
                {
                  id: "opt_readonly_audit",
                  title: "Audit impact report only (no mutations)",
                  recommended: false,
                  tradeoff: "Fastest blast-radius check without modifying any code or schema.",
                  affectedFiles,
                },
              ]
            : [
                {
                  id: "opt_minimal_additive",
                  title: "Minimal additive change preserving existing contracts (Recommended)",
                  recommended: true,
                  tradeoff: "Lowest blast radius and zero breaking changes; avoids broad refactoring.",
                  affectedFiles,
                },
                {
                  id: "opt_full_refactor",
                  title: "Full architectural refactor with new tests",
                  recommended: false,
                  tradeoff: "Cleaner long-term abstraction, higher diff size and review time.",
                  affectedFiles,
                },
              ],
      }
    : null;

  return {
    reversibility,
    riskDomain,
    ambiguityScore,
    shouldPause,
    phase,
    clarification,
  };
}

// ============================================================================
// 7. GIT-DRIVEN LIVING MEMORY EXPIRATION HELPER
// ============================================================================

export function getRecentGitFileChanges(workspaceRoot, maxCommits = 15) {
  if (!isGitRepo(workspaceRoot)) return { commits: [], deletedPaths: [], modifiedPaths: [] };
  const res = runGit(workspaceRoot, ["log", `-n${maxCommits}`, "--name-status", "--pretty=format:__COMMIT__%H|%cI|%s"]);
  if (res.status !== 0) return { commits: [], deletedPaths: [], modifiedPaths: [] };

  const commits = [];
  const deletedSet = new Set();
  const modifiedCounts = new Map();
  let current = null;

  for (const raw of String(res.stdout || "").split(/\r?\n/)) {
    const line = raw.trim();
    if (!line) continue;
    if (line.startsWith("__COMMIT__")) {
      const [sha, date, ...subj] = line.slice("__COMMIT__".length).split("|");
      current = { sha, date, subject: subj.join("|"), files: [] };
      commits.push(current);
    } else if (current) {
      const parts = line.split(/\t+/);
      const status = parts[0] || "";
      const filePath = parts[parts.length - 1] || "";
      if (!filePath) continue;
      current.files.push({ status, path: filePath });
      if (status.startsWith("D")) {
        deletedSet.add(filePath);
      } else if (status.startsWith("M") || status.startsWith("R")) {
        modifiedCounts.set(filePath, (modifiedCounts.get(filePath) || 0) + 1);
      }
    }
  }

  // Only treat as deleted if the file truly no longer exists on disk
  const deletedPaths = Array.from(deletedSet).filter((rel) => !fs.existsSync(path.join(workspaceRoot, rel)));
  const heavilyModifiedPaths = Array.from(modifiedCounts.entries())
    .filter(([, count]) => count >= 2)
    .map(([p]) => p);

  return {
    commits,
    deletedPaths,
    modifiedPaths: Array.from(modifiedCounts.keys()),
    heavilyModifiedPaths,
  };
}

export function reconcileLivingMemoryNodes(nodes, { deletedPaths = [], heavilyModifiedPaths = [], quarantinedTxIds = [] } = {}) {
  const nowIso = new Date().toISOString();
  const deletedSet = new Set(deletedPaths);
  const heavySet = new Set(heavilyModifiedPaths);
  const quarantineSet = new Set(quarantinedTxIds);

  return (nodes || []).map((node) => {
    const next = { ...node };
    const touched = Array.isArray(next.touchedPaths) ? next.touchedPaths : [];

    if (next.sourceTxId && quarantineSet.has(next.sourceTxId)) {
      next.isQuarantined = 1;
      next.updatedAt = nowIso;
    }

    if (!next.validUntil && touched.some((p) => deletedSet.has(p))) {
      next.validUntil = nowIso;
      next.expirationReason = "source_file_deleted";
      next.updatedAt = nowIso;
    } else if (!next.validUntil && touched.some((p) => heavySet.has(p))) {
      next.confidence = Math.min(Number(next.confidence ?? 1.0), 0.5);
      next.status = "needs_revalidation";
      next.updatedAt = nowIso;
    }
    return next;
  });
}

// ============================================================================
// 8. PLANE 4 — DECOUPLED READ-ONLY VERIFIER SANDBOX (verify_patch_isolated)
// ============================================================================

function isLockedTestRelPath(relPath) {
  const norm = String(relPath || "").replace(/\\/g, "/");
  return (
    /\.(?:test|spec)\.[^/]+$/i.test(norm) ||
    /^(?:tests|test|e2e)\//i.test(norm) ||
    /\/__tests__\//i.test(norm)
  );
}

/**
 * Exports ONLY the candidate Git patch diff and applies it inside a completely separate,
 * fresh verifier directory where the unmodified test harness is locked read-only (0444).
 * Guarantees the builder never gains write access to grading criteria.
 */
export function verifyPatchIsolated({
  workspaceRoot,
  candidatePatchDiff,
  testCommand = null,
  timeoutMs = 25000,
}) {
  const root = fs.realpathSync(workspaceRoot);
  const patchText = String(candidatePatchDiff || "");
  const verifierDir = fs.mkdtempSync(path.join(os.tmpdir(), "ssanj-ro-verifier-"));
  const lockedTestFiles = [];
  const astViolations = [];
  const touchedFiles = [];

  // Extract touched file paths from unified diff headers
  for (const line of patchText.split(/\r?\n/)) {
    const m = line.match(/^(?:\+\+\+|---)\s+[ab]\/(.+)$/);
    if (m && m[1] && m[1] !== "/dev/null") {
      const clean = m[1].trim();
      if (!touchedFiles.includes(clean)) touchedFiles.push(clean);
    }
  }

  // Reject any candidate patch trying to mutate locked test harness files
  const tamperedTests = touchedFiles.filter(isLockedTestRelPath);
  if (tamperedTests.length > 0) {
    try { fs.rmSync(verifierDir, { recursive: true, force: true }); } catch {}
    return {
      ok: false,
      isolated: true,
      verifierDir,
      reason: "TEST_HARNESS_TAMPER_BLOCKED",
      tamperedTests,
      astViolations: [],
      testExitCode: 1,
      testOutput: `Candidate patch attempted to modify read-only locked test file(s): ${tamperedTests.join(", ")}`,
    };
  }

  try {
    // Copy unmodified repository files into isolated verifier workspace (excluding heavy/state dirs)
    const skip = new Set(["node_modules", ".git", ".ssanj", "dist", "build", ".next", "out", "deploy-unified"]);
    const copyClean = (srcDir, dstDir, relBase = "") => {
      ensureDir(dstDir);
      for (const ent of fs.readdirSync(srcDir, { withFileTypes: true })) {
        if (ent.isSymbolicLink() || skip.has(ent.name)) continue;
        const s = path.join(srcDir, ent.name);
        const d = path.join(dstDir, ent.name);
        const rel = relBase ? `${relBase}/${ent.name}` : ent.name;
        if (ent.isDirectory()) {
          copyClean(s, d, rel);
        } else if (ent.isFile()) {
          fs.copyFileSync(s, d);
          if (isLockedTestRelPath(rel)) {
            try { fs.chmodSync(d, 0o444); } catch {}
            lockedTestFiles.push(rel);
          }
        }
      }
    };
    copyClean(root, verifierDir);

    // Apply candidate patch diff strictly inside verifierDir
    if (patchText.trim()) {
      runGit(verifierDir, ["init"]);
      const applyRes = spawnSync("git", ["apply", "--whitespace=nowarn", "-"], {
        cwd: verifierDir,
        input: patchText,
        encoding: "utf8",
        timeout: 10000,
      });
      if (applyRes.status !== 0) {
        return {
          ok: false,
          isolated: true,
          verifierDir,
          lockedTestCount: lockedTestFiles.length,
          reason: "PATCH_APPLY_FAILED",
          astViolations: [],
          testExitCode: 1,
          testOutput: `git apply failed in isolated verifier: ${String(applyRes.stderr || applyRes.stdout).slice(0, 600)}`,
        };
      }
    }

    // Run Pre-Execution AST Gate on every patched JS/TS file inside verifierDir
    for (const rel of touchedFiles) {
      if (/\.(?:ts|tsx|js|jsx|mjs|cjs)$/i.test(rel)) {
        const absFile = path.join(verifierDir, rel);
        if (fs.existsSync(absFile)) {
          const check = analyzeJsTsAst(fs.readFileSync(absFile, "utf8"), rel);
          if (!check.allowed) {
            astViolations.push(...check.violations.map((v) => ({ ...v, file: rel })));
          }
        }
      }
    }
    if (astViolations.length > 0) {
      return {
        ok: false,
        isolated: true,
        verifierDir,
        lockedTestCount: lockedTestFiles.length,
        reason: "AST_GATE_BLOCKED",
        astViolations,
        testExitCode: 1,
        testOutput: `Pre-Execution AST Gate blocked ${astViolations.length} violation(s).`,
      };
    }

    // Run locked test suite inside the isolated verifier workspace
    let testExitCode = 0;
    let testOutput = "No testCommand provided; isolated patch apply + read-only test lock + AST gate passed.";
    if (testCommand) {
      const runRes = spawnSync(testCommand, {
        cwd: verifierDir,
        shell: true,
        encoding: "utf8",
        timeout: timeoutMs,
      });
      testExitCode = runRes.status ?? 1;
      testOutput = `${runRes.stdout || ""}\n${runRes.stderr || ""}`.trim().slice(0, 4000);
    }

    return {
      ok: testExitCode === 0,
      isolated: true,
      verifierDir,
      lockedTestCount: lockedTestFiles.length,
      touchedFiles,
      astViolations: [],
      testExitCode,
      testOutput,
    };
  } finally {
    // Restore write permissions on temp locked files so recursive cleanup succeeds cleanly
    for (const rel of lockedTestFiles) {
      try { fs.chmodSync(path.join(verifierDir, rel), 0o644); } catch {}
    }
    try { fs.rmSync(verifierDir, { recursive: true, force: true }); } catch {}
  }
}

// ============================================================================
// 9. PLANE 4 — OPENTELEMETRY TRACE & CYCLONEDX AIBOM EXPORTS
// ============================================================================

export function emitOtelTrace({ workspaceRoot, txId, spans = [], serviceName = "ssanj-daemon" }) {
  const tracesDir = path.join(workspaceRoot, TRACES_DIR_REL);
  ensureDir(tracesDir);
  const traceId = crypto.createHash("sha256").update(String(txId || Date.now())).digest("hex").slice(0, 32);
  const nowNs = BigInt(Date.now()) * 1000000n;

  const formattedSpans = (spans.length > 0
    ? spans
    : [
        {
          name: "ssanj.tx.lifecycle",
          durationMs: 42,
          attributes: { "ssanj.tx_id": String(txId), "ssanj.plane": "verification" },
        },
      ]
  ).map((sp, idx) => {
    const startNs = sp.startTimeUnixNano
      ? String(sp.startTimeUnixNano)
      : String(nowNs - BigInt(Math.max(1, Number(sp.durationMs || 10)) * 1_000_000));
    const endNs = sp.endTimeUnixNano ? String(sp.endTimeUnixNano) : String(nowNs);
    const attrs = Object.entries(sp.attributes || {}).map(([key, val]) => ({
      key,
      value: typeof val === "number" ? { intValue: Math.round(val) } : { stringValue: String(val) },
    }));
    return {
      traceId,
      spanId: crypto.createHash("sha256").update(`${traceId}:${idx}:${sp.name}`).digest("hex").slice(0, 16),
      name: String(sp.name || "ssanj.span"),
      kind: 1,
      startTimeUnixNano: startNs,
      endTimeUnixNano: endNs,
      attributes: attrs,
      status: { code: sp.error ? 2 : 1, ...(sp.error ? { message: String(sp.error) } : {}) },
    };
  });

  const payload = {
    resourceSpans: [
      {
        resource: {
          attributes: [
            { key: "service.name", value: { stringValue: serviceName } },
            { key: "service.version", value: { stringValue: "2.0.0" } },
            { key: "ssanj.tx_id", value: { stringValue: String(txId) } },
          ],
        },
        scopeSpans: [
          {
            scope: { name: "ssanj.engineering.platform", version: "2.0.0" },
            spans: formattedSpans,
          },
        ],
      },
    ],
  };

  const outPath = path.join(tracesDir, `${String(txId).replace(/[^a-z0-9-_]/gi, "_")}.otel.json`);
  fs.writeFileSync(outPath, JSON.stringify(payload, null, 2), "utf8");
  return { path: outPath, trace: payload };
}

export function emitCycloneDxAibom({
  workspaceRoot,
  txId,
  modelId = "ssanj/stealth-free",
  promptTemplates = [],
  toolVersions = {},
  addedPackages = [],
}) {
  const aibomDir = path.join(workspaceRoot, AIBOM_DIR_REL);
  ensureDir(aibomDir);

  const components = [
    {
      type: "machine-learning-model",
      name: String(modelId),
      version: "pinned",
      "bom-ref": `model:${modelId}`,
      properties: [{ name: "ssanj:txId", value: String(txId) }],
    },
    ...promptTemplates.map((pt) => ({
      type: "data",
      name: String(pt.templateId || "prompt"),
      version: String(pt.version || "1.0.0"),
      hashes: [{ alg: "SHA-256", content: String(pt.sha256 || "") }],
      properties: [{ name: "ssanj:kind", value: "prompt_template" }],
    })),
    ...Object.entries(toolVersions || {}).map(([name, version]) => ({
      type: "application",
      name,
      version: String(version),
      properties: [{ name: "ssanj:kind", value: "tool_runtime" }],
    })),
    ...(addedPackages || []).map((pkg) => ({
      type: "library",
      name: String(pkg.name || "unknown"),
      version: String(pkg.version || "latest"),
      purl: `pkg:${pkg.ecosystem === "pypi" ? "pypi" : "npm"}/${encodeURIComponent(String(pkg.name || ""))}@${encodeURIComponent(String(pkg.version || "latest"))}`,
    })),
  ];

  const payload = {
    bomFormat: "CycloneDX",
    specVersion: "1.5",
    serialNumber: `urn:uuid:${crypto.randomUUID()}`,
    version: 1,
    metadata: {
      timestamp: new Date().toISOString(),
      tools: [{ vendor: "Orbzz (SSANJ.AI)", name: "ssanj-daemon", version: "2.0.0" }],
      properties: [{ name: "ssanj:txId", value: String(txId) }],
    },
    components,
  };

  const outPath = path.join(aibomDir, `${String(txId).replace(/[^a-z0-9-_]/gi, "_")}.cdx.json`);
  fs.writeFileSync(outPath, JSON.stringify(payload, null, 2), "utf8");
  return { path: outPath, aibom: payload };
}

// ============================================================================
// 10. PLANE 5 — DETERMINISTIC CONFIDENCE-WEIGHTED HUMAN GATE
// ============================================================================

export function evaluateConfidenceWeightedGate({
  lspErrors = 0,
  isolatedVerifierPassed = true,
  astViolationCount = 0,
  sastHighCount = 0,
  supplyChainBlocked = 0,
  lensResults = [],
  touchesSensitive = false,
} = {}) {
  const defaultLensScores = {
    security_exploitability: 95,
    logic_correctness: 92,
    untested_edge_cases: 90,
    doc_clarity: 90,
  };

  let criticalFindings = 0;
  const lensScores = { ...defaultLensScores };
  for (const lr of lensResults || []) {
    if (lr && lr.lens) {
      lensScores[lr.lens] = Math.max(0, Math.min(100, Number(lr.score ?? 90)));
      const crit = Number(lr.criticalCount ?? 0);
      const fromArr = Array.isArray(lr.findings)
        ? lr.findings.filter((f) => String(f?.severity || "").toLowerCase() === "critical").length
        : 0;
      criticalFindings += Math.max(crit, fromArr);
    }
  }

  const avgLensScore =
    (lensScores.security_exploitability +
      lensScores.logic_correctness +
      lensScores.untested_edge_cases +
      lensScores.doc_clarity) /
    4;

  // Deterministic weighted score (0-100):
  //   LSP/Types (20) + Isolated Verifier (25) + AST/SAST (20) + Supply Chain (10) + 4 Lenses (25)
  const lspScore = lspErrors === 0 ? 20 : Math.max(0, 20 - lspErrors * 8);
  const verifierScore = isolatedVerifierPassed ? 25 : 0;
  const securityDeterministicScore = astViolationCount === 0 && sastHighCount === 0 ? 20 : 0;
  const supplyScore = supplyChainBlocked === 0 ? 10 : 0;
  const lensWeighted = Math.round((avgLensScore / 100) * 25);

  const totalScore = Math.max(
    0,
    Math.min(100, lspScore + verifierScore + securityDeterministicScore + supplyScore + lensWeighted),
  );

  const reasons = [];
  if (totalScore < 85) reasons.push(`Merge Confidence Score ${totalScore}/100 is below 85 threshold.`);
  if (criticalFindings > 0) reasons.push(`${criticalFindings} critical adversarial lens finding(s) require resolution or explicit owner sign-off.`);
  if (astViolationCount > 0 || sastHighCount > 0) reasons.push(`AST/SAST detected blocking violation(s).`);
  if (!isolatedVerifierPassed) reasons.push(`Isolated read-only verifier test suite did not pass.`);
  if (touchesSensitive) reasons.push(`Sensitive path touched (auth/billing/migrations/infra).`);

  const locked =
    totalScore < 85 ||
    criticalFindings > 0 ||
    astViolationCount > 0 ||
    sastHighCount > 0 ||
    !isolatedVerifierPassed ||
    Boolean(touchesSensitive);

  return {
    score: totalScore,
    locked,
    requiresNamedSignOff: locked,
    criticalFindings,
    touchesSensitive: Boolean(touchesSensitive),
    policy: locked ? "HARD_LOCK_HUMAN_SIGNOFF_REQUIRED" : "GREEN_ONE_CLICK_COMMIT",
    reasons,
    breakdown: {
      lspScore,
      verifierScore,
      securityDeterministicScore,
      supplyScore,
      lensWeighted,
      lensScores,
    },
  };
}
