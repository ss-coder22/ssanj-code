#!/usr/bin/env node
/**
 * SSANJ Code — Unified Transactional Staging, Conflict-Safe Publication & Recovery Runtime (P02)
 *
 * Shared publisher used by:
 *   - cli/parallelRoleOrchestrator.mjs
 *   - cli/autonomousRepoAgent.mjs
 *   - cli/overnightRunner.mjs
 *   - cli/postPatchVerifier.mjs
 *   - cli/txRuntime.mjs (facade)
 *
 * Invariants:
 *   1. Candidate generation, verification, and review run in an isolated temp workspace.
 *      No failed or throwing proposal ever writes to repoRoot, even transiently.
 *   2. Scope, protected-file, path-containment, symlink, binary, and case-collision checks
 *      run atomically before any file is published.
 *   3. Preimages (existence, sha256, mode, CRLF/LF, trailing newline) and Git branch/HEAD
 *      are re-validated immediately before publication under an exclusive lockfile.
 *   4. Concurrent human edits are never silently overwritten; disjoint hunks can 3-way merge
 *      when opted in, and overlapping edits pause with an explicit conflict preserving user bytes.
 *   5. Durable journal transitions (.ssanj/tx/<txId>.json) allow crash recovery from an
 *      interruption before, between, or after any file write without double-applying or
 *      clobbering later human changes.
 *   6. Selective Time-Machine undo removes only agent-owned hunks and preserves later human work.
 */
import { execFileSync } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

export const DELETE_SENTINEL = Symbol.for("ssanj.delete_file");

const DEFAULT_PROTECTED_PREFIXES = [".git/", ".ssanj/"];
const DEFAULT_PROTECTED_FILES = new Set(["USER_NOTES.md", ".env", ".env.local", ".env.production"]);

export function sha256Buffer(buf) {
  return crypto.createHash("sha256").update(buf).digest("hex");
}

export function sha256Text(text) {
  return crypto.createHash("sha256").update(String(text), "utf8").digest("hex");
}

export function normalizeRelPath(p) {
  return String(p || "")
    .trim()
    .replace(/^[`'"\s]+|[`'"\s]+$/g, "")
    .replace(/\\/g, "/")
    .replace(/^\.\//, "");
}

export function isBinaryBuffer(buf) {
  const sampleLen = Math.min(buf.length, 8192);
  for (let i = 0; i < sampleLen; i++) {
    if (buf[i] === 0) return true;
  }
  return false;
}

export function isPidAlive(pid) {
  const num = Number(pid);
  if (!Number.isInteger(num) || num <= 0) return false;
  try {
    process.kill(num, 0);
    return true;
  } catch (err) {
    return err?.code === "EPERM";
  }
}

export function preserveFormatting(originalText, candidateText) {
  if (typeof originalText !== "string") return String(candidateText);
  const origHasCrlf = originalText.includes("\r\n");
  const origEndsNewline = originalText.endsWith("\n");
  let next = String(candidateText).replace(/\r\n/g, "\n");
  if (originalText.length > 0 && !origEndsNewline && next.endsWith("\n") && !next.endsWith("\n\n")) {
    // Only strip trailing newline when original deliberately had none and candidate added a single trailing newline
    next = next.slice(0, -1);
  }
  return origHasCrlf ? next.replace(/\n/g, "\r\n") : next;
}

/**
 * Inspect Git state without mutating repository or index.
 */
export function captureGitState(repoRoot) {
  const resolved = path.resolve(repoRoot);
  if (!fs.existsSync(path.join(resolved, ".git"))) {
    return { isGitRepo: false, branch: null, headSha: null, detached: false, worktreeRoot: resolved };
  }
  const runGit = (args) => {
    try {
      return execFileSync("git", args, { cwd: resolved, encoding: "utf8", stdio: ["ignore", "pipe", "pipe"], timeout: 4000 }).trim();
    } catch {
      return null;
    }
  };
  const top = runGit(["rev-parse", "--show-toplevel"]);
  const headSha = runGit(["rev-parse", "HEAD"]);
  const symBranch = runGit(["symbolic-ref", "--short", "HEAD"]);
  const statusShort = runGit(["status", "--porcelain"]);
  return {
    isGitRepo: Boolean(top),
    worktreeRoot: top || resolved,
    branch: symBranch || "DETACHED",
    detached: !symBranch && Boolean(headSha),
    headSha: headSha || null,
    stagedSnapshot: statusShort ?? "",
  };
}

/**
 * Validate a relative path against workspace containment, protected patterns, and symlinks.
 */
export function validateTargetPath(repoRoot, rawRel, { allowedTargets = null, protectedFiles = [] } = {}) {
  const rel = normalizeRelPath(rawRel);
  if (!rel || rel.startsWith("/") || /^[a-zA-Z]:/.test(rel) || rel.split("/").includes("..")) {
    return { ok: false, rel, reason: "invalid_or_escaping_path", detail: `Unsafe path: ${rawRel}` };
  }
  const resolvedRoot = path.resolve(repoRoot);
  const abs = path.resolve(resolvedRoot, rel);
  if (abs !== resolvedRoot && !abs.startsWith(resolvedRoot + path.sep)) {
    return { ok: false, rel, reason: "path_outside_workspace", detail: rel };
  }
  for (const prefix of DEFAULT_PROTECTED_PREFIXES) {
    if (rel === prefix.slice(0, -1) || rel.startsWith(prefix)) {
      return { ok: false, rel, reason: "protected_path_violation", detail: rel };
    }
  }
  const protectedSet = new Set([...DEFAULT_PROTECTED_FILES, ...protectedFiles.map(normalizeRelPath)]);
  if (protectedSet.has(rel)) {
    return { ok: false, rel, reason: "protected_file_violation", detail: rel };
  }
  if (allowedTargets !== null) {
    const allowedSet = new Set(allowedTargets.map(normalizeRelPath));
    if (!allowedSet.has(rel)) {
      return { ok: false, rel, reason: "out_of_scope_target", detail: rel };
    }
  }
  // Check symlink along existing path components
  const parts = rel.split("/");
  let cur = resolvedRoot;
  for (const part of parts) {
    cur = path.join(cur, part);
    if (fs.existsSync(cur)) {
      const lst = fs.lstatSync(cur);
      if (lst.isSymbolicLink()) {
        return {
          ok: false,
          rel,
          reason: "symlink_not_supported",
          detail: `Refusing to write through symlink: ${rel}. Resolve target manually before retrying.`,
        };
      }
    }
  }
  return { ok: true, rel, abs };
}

/**
 * Capture full preimages for a set of relative paths without modifying disk.
 */
export function capturePreimages(repoRoot, relPaths) {
  const resolvedRoot = path.resolve(repoRoot);
  const preimages = new Map();
  for (const rawRel of relPaths) {
    const rel = normalizeRelPath(rawRel);
    if (!rel || preimages.has(rel)) continue;
    const abs = path.resolve(resolvedRoot, rel);
    if (!abs.startsWith(resolvedRoot + path.sep)) continue;
    if (!fs.existsSync(abs)) {
      preimages.set(rel, {
        rel,
        existed: false,
        sha256: null,
        content: null,
        mode: null,
        isSymlink: false,
        isBinary: false,
      });
      continue;
    }
    const lst = fs.lstatSync(abs);
    if (lst.isSymbolicLink()) {
      preimages.set(rel, {
        rel,
        existed: true,
        sha256: null,
        content: null,
        mode: lst.mode,
        isSymlink: true,
        isBinary: false,
      });
      continue;
    }
    const buf = fs.readFileSync(abs);
    const binary = isBinaryBuffer(buf);
    preimages.set(rel, {
      rel,
      existed: true,
      sha256: sha256Buffer(buf),
      content: binary ? null : buf.toString("utf8"),
      mode: lst.mode,
      isSymlink: false,
      isBinary: binary,
    });
  }
  return preimages;
}

/**
 * Line-based 3-way merge for disjoint edits.
 * Returns { ok: true, merged } when edits are disjoint or identical,
 * or { ok: false, conflict: true, base, agent, human } on any overlapping change.
 */
export function reconcileThreeWay(baseText, agentText, humanText) {
  if (humanText === baseText) return { ok: true, merged: agentText, mergedHumanEdits: false };
  if (agentText === baseText) return { ok: true, merged: humanText, mergedHumanEdits: false };
  if (agentText === humanText) return { ok: true, merged: agentText, mergedHumanEdits: false };

  const normBase = String(baseText).replace(/\r\n/g, "\n");
  const normAgent = String(agentText).replace(/\r\n/g, "\n");
  const normHuman = String(humanText).replace(/\r\n/g, "\n");

  const splitLines = (s) => (s === "" ? [] : s.split("\n"));
  const baseL = splitLines(normBase);
  const agentL = splitLines(normAgent);
  const humanL = splitLines(normHuman);

  // Compute exact changed line spans [start, end) relative to base using minimal prefix/suffix diff per change block
  const computeSingleSpan = (a, b) => {
    let prefix = 0;
    const minLen = Math.min(a.length, b.length);
    while (prefix < minLen && a[prefix] === b[prefix]) prefix++;
    let suffix = 0;
    while (
      suffix < a.length - prefix &&
      suffix < b.length - prefix &&
      a[a.length - 1 - suffix] === b[b.length - 1 - suffix]
    ) {
      suffix++;
    }
    return {
      start: prefix,
      end: a.length - suffix,
      replacement: b.slice(prefix, b.length - suffix),
    };
  };

  const agentSpan = computeSingleSpan(baseL, agentL);
  const humanSpan = computeSingleSpan(baseL, humanL);

  // Disjointness requires strict non-overlap (and non-adjacent insertion at identical point)
  const agentBeforeHuman =
    agentSpan.end <= humanSpan.start &&
    !(agentSpan.start === agentSpan.end && humanSpan.start === humanSpan.end && agentSpan.start === humanSpan.start);
  const humanBeforeAgent =
    humanSpan.end <= agentSpan.start &&
    !(agentSpan.start === agentSpan.end && humanSpan.start === humanSpan.end && agentSpan.start === humanSpan.start);

  if (!agentBeforeHuman && !humanBeforeAgent) {
    return { ok: false, conflict: true, base: baseText, agent: agentText, human: humanText };
  }

  const first = agentBeforeHuman ? agentSpan : humanSpan;
  const second = agentBeforeHuman ? humanSpan : agentSpan;

  const mergedLines = [
    ...baseL.slice(0, first.start),
    ...first.replacement,
    ...baseL.slice(first.end, second.start),
    ...second.replacement,
    ...baseL.slice(second.end),
  ];

  let merged = mergedLines.join("\n");
  if (String(humanText).includes("\r\n") || String(baseText).includes("\r\n")) {
    merged = merged.replace(/\n/g, "\r\n");
  }
  return { ok: true, merged, mergedHumanEdits: true };
}

/**
 * Selective Time-Machine undo: reverses ONLY the agent's contribution (agentAfter -> base)
 * while preserving any disjoint human edits made after publication.
 * On overlapping edits, returns { ok: false, conflict: true } without overwriting disk.
 */
export function selectiveUndoFile({ repoRoot, rel, baseExisted, baseContent, agentAfterContent, agentAfterSha256 }) {
  const v = validateTargetPath(repoRoot, rel);
  if (!v.ok) return { ok: false, reason: v.reason, detail: v.detail };
  const abs = v.abs;
  const existsNow = fs.existsSync(abs);

  if (!existsNow) {
    // Human deleted the file already; do not resurrect without explicit confirmation
    return { ok: true, action: "already_absent_preserved" };
  }

  const curBuf = fs.readFileSync(abs);
  const curSha = sha256Buffer(curBuf);

  if (!baseExisted) {
    // Agent created this file; only delete if untouched by human since publication
    if (agentAfterSha256 && curSha !== agentAfterSha256) {
      return {
        ok: false,
        conflict: true,
        reason: "human_modified_agent_created_file",
        file: rel,
      };
    }
    fs.unlinkSync(abs);
    return { ok: true, action: "deleted_agent_created_file" };
  }

  if (agentAfterSha256 && curSha === agentAfterSha256) {
    atomicWriteFile(abs, baseContent);
    return { ok: true, action: "restored_exact_preimage" };
  }

  if (isBinaryBuffer(curBuf)) {
    return { ok: false, conflict: true, reason: "binary_conflict_preserved", file: rel };
  }

  // Reconcile undo: base is agentAfterContent, agent-undo target is baseContent, human is curText
  const curText = curBuf.toString("utf8");
  const merged = reconcileThreeWay(agentAfterContent, baseContent, curText);
  if (!merged.ok) {
    return {
      ok: false,
      conflict: true,
      reason: "overlapping_human_edit_preserved",
      file: rel,
      base: baseContent,
      agentAfter: agentAfterContent,
      humanCurrent: curText,
    };
  }
  atomicWriteFile(abs, merged.merged);
  return { ok: true, action: "selective_undo_merged_human_edits" };
}

function atomicWriteFile(absPath, content, mode = null) {
  fs.mkdirSync(path.dirname(absPath), { recursive: true });
  const tmpPath = `${absPath}.ssanj-tmp-${process.pid}-${crypto.randomBytes(6).toString("hex")}`;
  const fd = fs.openSync(tmpPath, "w", mode ?? 0o666);
  try {
    fs.writeFileSync(fd, content, "utf8");
    try { fs.fsyncSync(fd); } catch {}
  } finally {
    fs.closeSync(fd);
  }
  if (mode !== null && mode !== undefined) {
    try { fs.chmodSync(tmpPath, mode & 0o777); } catch {}
  }
  fs.renameSync(tmpPath, absPath);
}

function writeJournalAtomic(journalPath, record) {
  fs.mkdirSync(path.dirname(journalPath), { recursive: true });
  atomicWriteFile(journalPath, JSON.stringify(record, null, 2) + "\n");
}

function copyWorkspaceForCandidate(srcRoot, dstRoot) {
  const skipNames = new Set([".git", "node_modules", ".ssanj", ".next", "dist", "out"]);
  const walk = (src, dst) => {
    fs.mkdirSync(dst, { recursive: true });
    for (const entry of fs.readdirSync(src, { withFileTypes: true })) {
      if (skipNames.has(entry.name)) continue;
      const sp = path.join(src, entry.name);
      const dp = path.join(dst, entry.name);
      if (entry.isSymbolicLink()) continue;
      if (entry.isDirectory()) {
        walk(sp, dp);
      } else if (entry.isFile()) {
        fs.copyFileSync(sp, dp);
      }
    }
  };
  walk(srcRoot, dstRoot);
}

/**
 * Create an isolated candidate workspace containing repoRoot's files plus the proposed patch.
 * Does NOT touch repoRoot.
 */
export function createIsolatedCandidate({
  repoRoot,
  patch,
  allowedTargets,
  protectedFiles = [],
  preimages = null,
}) {
  const resolvedRoot = path.resolve(repoRoot);
  const entries = Object.entries(patch || {});
  if (entries.length === 0) {
    return { ok: false, reason: "empty_patch", detail: "Candidate patch contains no file operations" };
  }

  // Case-collision detection across proposed paths
  const lowerSeen = new Map();
  const normalizedOps = [];
  for (const [rawRel, rawVal] of entries) {
    const v = validateTargetPath(resolvedRoot, rawRel, { allowedTargets, protectedFiles });
    if (!v.ok) {
      return { ok: false, reason: v.reason, detail: v.detail, rejectedFile: rawRel };
    }
    const lower = v.rel.toLowerCase();
    if (lowerSeen.has(lower) && lowerSeen.get(lower) !== v.rel) {
      return {
        ok: false,
        reason: "case_collision_target",
        detail: `Conflicting case paths: ${lowerSeen.get(lower)} vs ${v.rel}`,
      };
    }
    lowerSeen.set(lower, v.rel);

    const isDelete = rawVal === DELETE_SENTINEL || rawVal === null || (rawVal && typeof rawVal === "object" && rawVal.delete === true);
    if (!isDelete && typeof rawVal !== "string") {
      return { ok: false, reason: "invalid_patch_value", detail: `Non-string content for ${v.rel}` };
    }
    if (!isDelete && isBinaryBuffer(Buffer.from(rawVal, "utf8"))) {
      return {
        ok: false,
        reason: "binary_content_not_supported",
        detail: `Refusing binary/NUL bytes in text patch for ${v.rel}`,
      };
    }

    const pre = preimages?.get(v.rel);
    if (pre?.isSymlink) {
      return { ok: false, reason: "symlink_not_supported", detail: v.rel };
    }
    if (pre?.isBinary) {
      return { ok: false, reason: "binary_file_not_supported", detail: `Refusing to patch binary file: ${v.rel}` };
    }

    const finalContent = isDelete
      ? DELETE_SENTINEL
      : pre?.existed && typeof pre.content === "string"
        ? preserveFormatting(pre.content, rawVal)
        : rawVal;

    normalizedOps.push({
      rel: v.rel,
      abs: v.abs,
      isDelete,
      content: finalContent,
      afterSha256: isDelete ? null : sha256Text(finalContent),
      mode: pre?.mode ?? null,
    });
  }

  const candidateDir = fs.mkdtempSync(path.join(os.tmpdir(), "ssanj-candidate-"));
  try {
    copyWorkspaceForCandidate(resolvedRoot, candidateDir);
    for (const op of normalizedOps) {
      const stageAbs = path.join(candidateDir, op.rel);
      if (op.isDelete) {
        if (fs.existsSync(stageAbs)) fs.unlinkSync(stageAbs);
      } else {
        fs.mkdirSync(path.dirname(stageAbs), { recursive: true });
        fs.writeFileSync(stageAbs, op.content, "utf8");
        if (op.mode !== null && op.mode !== undefined) {
          try { fs.chmodSync(stageAbs, op.mode & 0o777); } catch {}
        }
      }
    }
    return {
      ok: true,
      candidateDir,
      ops: normalizedOps,
      cleanup: () => {
        try { fs.rmSync(candidateDir, { recursive: true, force: true }); } catch {}
      },
    };
  } catch (err) {
    try { fs.rmSync(candidateDir, { recursive: true, force: true }); } catch {}
    return { ok: false, reason: "staging_failed", detail: String(err?.message || err) };
  }
}

/**
 * Acquire exclusive per-repo publication lock with stale-owner recovery.
 */
export function acquirePublishLock(repoRoot, { staleLockMs = 60_000 } = {}) {
  const txDir = path.join(path.resolve(repoRoot), ".ssanj", "tx");
  fs.mkdirSync(txDir, { recursive: true });
  const lockPath = path.join(txDir, "publish.lock.json");
  const ownerToken = crypto.randomUUID();
  const payload = { pid: process.pid, ownerToken, acquiredAtMs: Date.now() };

  for (let attempt = 0; attempt < 2; attempt++) {
    try {
      fs.writeFileSync(lockPath, JSON.stringify(payload, null, 2), { encoding: "utf8", flag: "wx" });
      return {
        lockPath,
        ownerToken,
        release: () => {
          if (!fs.existsSync(lockPath)) return;
          try {
            const cur = JSON.parse(fs.readFileSync(lockPath, "utf8"));
            if (cur?.ownerToken && cur.ownerToken !== ownerToken) return;
          } catch {}
          try { fs.unlinkSync(lockPath); } catch {}
        },
      };
    } catch (err) {
      if (err?.code !== "EEXIST") throw err;
      let existing = null;
      try { existing = JSON.parse(fs.readFileSync(lockPath, "utf8")); } catch {}
      const ageMs = existing?.acquiredAtMs ? Date.now() - Number(existing.acquiredAtMs) : 0;
      const alive = existing?.pid ? isPidAlive(existing.pid) : false;
      if (existing && (existing.stale === true || (ageMs > staleLockMs && !alive))) {
        try { fs.unlinkSync(lockPath); } catch {}
        continue;
      }
      throw new Error(`Publish lock held by active owner (pid=${existing?.pid ?? "unknown"})`);
    }
  }
  throw new Error("Could not acquire publish lock");
}

/**
 * Durable, conflict-safe atomic publication from an approved candidate into repoRoot.
 *
 * Checks before writing a single byte to repoRoot:
 *   1. Exclusive lock acquired
 *   2. Git branch & HEAD unchanged (if started in a Git repo)
 *   3. Every target path still matches its captured preimage (or 3-way merges cleanly if reconcileMode === 'three-way')
 *   4. Durable journal written (.ssanj/tx/<txId>.json) BEFORE modifying repoRoot
 *   5. Atomic temp+rename per file, updating journal state to 'committed'
 *   6. On any write error/interruption, rolls back ONLY agent-written files whose current digest still matches afterSha256
 */
export function publishCandidateTransaction({
  repoRoot,
  ops,
  preimages,
  initialGitState = null,
  reconcileMode = "strict", // "strict" | "three-way"
  persistJournal = true,
  faultHook = null, // optional test hook: (stage, detail) => void
}) {
  const resolvedRoot = path.resolve(repoRoot);
  const txId = `tx-${Date.now().toString(36)}-${crypto.randomBytes(4).toString("hex")}`;
  const txDir = path.join(resolvedRoot, ".ssanj", "tx");
  const journalPath = path.join(txDir, `${txId}.json`);

  // Check read-only directory / files before acquiring lock
  let lock = null;
  if (persistJournal) {
    lock = acquirePublishLock(resolvedRoot);
  }

  try {
    // 1. Re-validate Git branch & HEAD if applicable
    if (initialGitState?.isGitRepo) {
      const currentGit = captureGitState(resolvedRoot);
      if (
        currentGit.branch !== initialGitState.branch ||
        currentGit.headSha !== initialGitState.headSha
      ) {
        return {
          ok: false,
          txId,
          conflict: true,
          reason: "git_branch_or_head_changed",
          detail: `Expected ${initialGitState.branch}@${initialGitState.headSha}, found ${currentGit.branch}@${currentGit.headSha}`,
        };
      }
    }

    // 2. Re-validate every target file against its captured preimage immediately before publication
    const conflicts = [];
    const resolvedOps = [];

    for (const op of ops) {
      const pre = preimages.get(op.rel) || {
        rel: op.rel,
        existed: false,
        sha256: null,
        content: null,
        mode: null,
      };
      const existsNow = fs.existsSync(op.abs);

      if (existsNow) {
        const lst = fs.lstatSync(op.abs);
        if (lst.isSymbolicLink()) {
          conflicts.push({ file: op.rel, reason: "symlink_appeared_before_publish" });
          continue;
        }
      }

      const curBuf = existsNow ? fs.readFileSync(op.abs) : null;
      const curSha = curBuf ? sha256Buffer(curBuf) : null;

      // Check read-only target before writing
      if (existsNow) {
        try {
          fs.accessSync(op.abs, fs.constants.W_OK);
        } catch {
          conflicts.push({ file: op.rel, reason: "read_only_file" });
          continue;
        }
      }

      const baseUnchanged = pre.existed === existsNow && pre.sha256 === curSha;
      if (baseUnchanged) {
        resolvedOps.push({
          ...op,
          preExisted: pre.existed,
          preSha256: pre.sha256,
          preContent: pre.content,
          preMode: pre.mode,
          finalContent: op.content,
          finalSha256: op.afterSha256,
          mergedHumanEdits: false,
        });
        continue;
      }

      // Base changed concurrently by human or external tool!
      if (reconcileMode === "three-way" && pre.existed && existsNow && !op.isDelete && !isBinaryBuffer(curBuf)) {
        const humanText = curBuf.toString("utf8");
        const merged = reconcileThreeWay(pre.content, op.content, humanText);
        if (merged.ok) {
          resolvedOps.push({
            ...op,
            preExisted: true,
            preSha256: curSha,
            preContent: humanText,
            preMode: pre.mode,
            finalContent: merged.merged,
            finalSha256: sha256Text(merged.merged),
            mergedHumanEdits: true,
          });
          continue;
        }
      }

      conflicts.push({
        file: op.rel,
        reason: !pre.existed && existsNow ? "concurrent_human_file_created" : "concurrent_human_edit",
        expectedSha256: pre.sha256,
        actualSha256: curSha,
      });
    }

    if (conflicts.length > 0) {
      return {
        ok: false,
        txId,
        conflict: true,
        reason: "concurrent_human_edit_preserved",
        conflicts,
      };
    }

    // 3. Write durable intent journal BEFORE mutating any file in repoRoot
    const journal = {
      txId,
      ownerPid: process.pid,
      ownerToken: lock?.ownerToken || null,
      state: "committing",
      createdAt: new Date().toISOString(),
      git: initialGitState,
      files: resolvedOps.map((op) => ({
        rel: op.rel,
        isDelete: op.isDelete,
        preExisted: op.preExisted,
        preSha256: op.preSha256,
        preContent: op.preContent,
        preMode: op.preMode,
        afterSha256: op.finalSha256,
        afterContent: op.isDelete ? null : op.finalContent,
        written: false,
      })),
    };

    if (persistJournal) {
      writeJournalAtomic(journalPath, journal);
    }
    if (typeof faultHook === "function") faultHook("after_intent", { txId, journalPath });

    // 4. Apply atomic file writes with rollback on mid-flight error
    const writtenIndices = [];
    try {
      for (let i = 0; i < resolvedOps.length; i++) {
        const op = resolvedOps[i];
        if (typeof faultHook === "function") faultHook("before_file", { index: i, rel: op.rel, txId });
        if (op.isDelete) {
          if (fs.existsSync(op.abs)) fs.unlinkSync(op.abs);
        } else {
          atomicWriteFile(op.abs, op.finalContent, op.preMode);
        }
        journal.files[i].written = true;
        writtenIndices.push(i);
        if (persistJournal) writeJournalAtomic(journalPath, journal);
        if (typeof faultHook === "function") faultHook("after_file", { index: i, rel: op.rel, txId });
      }
      if (typeof faultHook === "function") faultHook("before_ack", { txId, journalPath });
      journal.state = "committed";
      journal.committedAt = new Date().toISOString();
      if (persistJournal) writeJournalAtomic(journalPath, journal);

      return {
        ok: true,
        txId,
        conflict: false,
        journalPath: persistJournal ? journalPath : null,
        publishedFiles: resolvedOps.map((op) => ({
          rel: op.rel,
          isDelete: op.isDelete,
          preExisted: op.preExisted,
          preContent: op.preContent,
          afterContent: op.isDelete ? null : op.finalContent,
          afterSha256: op.finalSha256,
          mergedHumanEdits: op.mergedHumanEdits,
        })),
      };
    } catch (writeErr) {
      // Safe rollback ONLY of files we actually wrote AND whose on-disk bytes still match what we wrote
      for (let idx = writtenIndices.length - 1; idx >= 0; idx--) {
        const i = writtenIndices[idx];
        const f = journal.files[i];
        const abs = path.resolve(resolvedRoot, f.rel);
        const curSha = fs.existsSync(abs) ? sha256Buffer(fs.readFileSync(abs)) : null;
        if (f.afterSha256 !== null && curSha !== f.afterSha256) {
          // Human modified it concurrently — preserve human bytes!
          continue;
        }
        if (!f.preExisted) {
          if (fs.existsSync(abs)) fs.unlinkSync(abs);
        } else {
          atomicWriteFile(abs, f.preContent, f.preMode);
        }
      }
      journal.state = "rolled_back";
      journal.error = String(writeErr?.message || writeErr);
      if (persistJournal) {
        try { writeJournalAtomic(journalPath, journal); } catch {}
      }
      return {
        ok: false,
        txId,
        rolledBack: true,
        reason: "publish_interrupted_rolled_back",
        detail: String(writeErr?.message || writeErr),
      };
    }
  } finally {
    if (lock) lock.release();
  }
}

/**
 * Crash recovery for interrupted transactions in .ssanj/tx/*.json.
 * - If every file on disk already matches afterSha256 (crash happened right before final ack),
 *   marks the transaction 'committed' without re-writing (idempotent, zero duplicate writes).
 * - Otherwise rolls back ONLY agent-written files that still match afterSha256, preserving any
 *   human-modified file and marking 'conflict' if divergence occurred.
 */
export function recoverInterruptedTransactions(repoRoot) {
  const resolvedRoot = path.resolve(repoRoot);
  const txDir = path.join(resolvedRoot, ".ssanj", "tx");
  if (!fs.existsSync(txDir)) return { recovered: [] };

  const lock = acquirePublishLock(resolvedRoot);
  const recovered = [];
  try {
    const files = fs.readdirSync(txDir).filter((f) => f.startsWith("tx-") && f.endsWith(".json")).sort();
    for (const name of files) {
      const jp = path.join(txDir, name);
      let rec;
      try {
        rec = JSON.parse(fs.readFileSync(jp, "utf8"));
      } catch {
        continue;
      }
      if (rec.state !== "committing") continue;
      if (rec.ownerPid && rec.ownerPid !== process.pid && isPidAlive(rec.ownerPid)) {
        continue; // Live owner still running
      }

      // Check whether all files already reached afterSha256 (pre-ack crash)
      const allReachedAfter = (rec.files || []).every((f) => {
        const abs = path.resolve(resolvedRoot, f.rel);
        const exists = fs.existsSync(abs);
        if (f.isDelete) return !exists;
        if (!exists) return false;
        return sha256Buffer(fs.readFileSync(abs)) === f.afterSha256;
      });

      if (allReachedAfter && (rec.files || []).length > 0) {
        rec.state = "committed";
        rec.recoveredAt = new Date().toISOString();
        rec.recoveryAction = "reconciled_pre_ack_commit";
        writeJournalAtomic(jp, rec);
        recovered.push({ txId: rec.txId, action: "reconciled_pre_ack_commit" });
        continue;
      }

      // Partial write crash: roll back ONLY files that match our afterSha256; preserve any human divergence
      let hadConflict = false;
      for (let i = (rec.files || []).length - 1; i >= 0; i--) {
        const f = rec.files[i];
        const abs = path.resolve(resolvedRoot, f.rel);
        const exists = fs.existsSync(abs);
        const curSha = exists ? sha256Buffer(fs.readFileSync(abs)) : null;

        if (!f.written) {
          // Never written by this tx — do NOT touch!
          continue;
        }
        if (f.isDelete) {
          if (!exists && f.preExisted) {
            atomicWriteFile(abs, f.preContent, f.preMode);
          } else if (exists && curSha !== f.preSha256) {
            hadConflict = true;
          }
          continue;
        }
        if (curSha === f.afterSha256) {
          if (!f.preExisted) {
            if (exists) fs.unlinkSync(abs);
          } else {
            atomicWriteFile(abs, f.preContent, f.preMode);
          }
        } else if (curSha !== f.preSha256) {
          // File was modified by human after partial crash — preserve human bytes and flag conflict
          hadConflict = true;
        }
      }

      rec.state = hadConflict ? "conflict" : "rolled_back";
      rec.recoveredAt = new Date().toISOString();
      rec.recoveryAction = hadConflict ? "partial_rollback_with_human_conflict_preserved" : "rolled_back_partial_write";
      writeJournalAtomic(jp, rec);
      recovered.push({ txId: rec.txId, action: rec.recoveryAction });
    }
    return { recovered };
  } finally {
    lock.release();
  }
}
